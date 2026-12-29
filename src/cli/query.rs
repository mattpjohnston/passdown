use super::{
    current_unix_secs, current_utc_date, invalid_value_err, log_event_best_effort, next_arg_inline,
    next_checked_arg_inline, note_err, parse_audience, parse_date_arg, parse_format, project_err,
    read_text_file_bounded, reject_inline_value, require_project, resolve_data_root,
    resolve_repo_dir, resolve_version_assignments, split_eq_pair, split_flag_inline, store_err,
    unknown_arg_err, usage_err, write_stderr_warning, write_stdout, CliResult, Parsed,
};
use crate::print_subcommand_help;
use passdown::note::{
    load_note_by_id, CalendarDate, Evidence, Note, NoteId, Sharing, SourceKind, Status,
};
use passdown::project::{discover_repo, load_project};
use passdown::receipts::{
    load_note_with_sha256, normalize_external_source_locations, ExternalReceiptCache,
    RECEIPTS_FILE_NAME,
};
use passdown::render::{render_outcome, OutputFormat};
use passdown::sanitize::sanitize_single_line_capped;
use passdown::secrets::{redact_if_secret, sanitize_or_redact_secret};
use passdown::store::{
    extra_notes_dirs, search_notes, EventEntry, EventKind, EventLog, NoteStore, StoreError,
};
use passdown::truth_check::{
    check_note, Audience, CheckOptions, CheckOutcome, ExternalSnapshot, Verdict, MAX_SOURCE_BYTES,
};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

// ---------------------------------------------------------------------------
// 5. passdown show (100% backwards-compatible + project store ID lookup)
// ---------------------------------------------------------------------------

struct ShowArgs {
    target: String,
    repo_root: Option<PathBuf>,
    no_repo: bool,
    notes_dir: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    today: Option<CalendarDate>,
    now_unix: Option<u64>,
    format: OutputFormat,
    audience: Audience,
    blind_review: bool,
    external_texts: Vec<(String, PathBuf)>,
    external_versions: Vec<String>,
}

struct LoadedTarget {
    note: Note,
    project_worktree: Option<PathBuf>,
    receipt_ctx: Option<(PathBuf, String)>,
    event_state_dir: Option<PathBuf>,
}

pub(crate) fn run_show(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_show_args(args)? else {
        return print_subcommand_help("show");
    };
    let loaded = load_target_note(&parsed)?;
    let note = loaded.note;
    let today = match parsed.today {
        Some(date) => date,
        None => current_utc_date()?,
    };

    let repo_root = if parsed.no_repo {
        None
    } else if let Some(worktree) = loaded.project_worktree {
        Some(worktree)
    } else if let Some(dir) = &parsed.repo_root {
        Some(dir.clone())
    } else {
        std::env::current_dir().ok().map(|cwd| {
            discover_repo(&cwd)
                .ok()
                .flatten()
                .map_or(cwd, |info| info.worktree_root)
        })
    };

    let ext_sources: Vec<(SourceKind, String)> = parsed
        .external_texts
        .iter()
        .map(|(loc, _)| (SourceKind::External, loc.clone()))
        .collect();
    let resolved_versions = resolve_version_assignments(
        &ext_sources,
        &parsed.external_versions,
        "--external-version",
        "--external-text",
    )?;
    let mut snapshots = Vec::new();
    for (idx, (location, path)) in parsed.external_texts.iter().enumerate() {
        let text = read_text_file_bounded(path, MAX_SOURCE_BYTES, "external snapshot")?;
        let version = resolved_versions.get(idx).and_then(Clone::clone);
        snapshots.push(ExternalSnapshot {
            location: location.clone(),
            text,
            version,
        });
    }

    let opts = CheckOptions {
        repo_root: repo_root.as_deref(),
        today,
        audience: parsed.audience,
        blind_review: parsed.blind_review,
        external_snapshots: &snapshots,
    };
    let mut outcome = check_note(&note, &opts);
    apply_external_receipt_if_eligible(&note, &parsed, today, loaded.receipt_ctx, &mut outcome);
    let mut rendered = render_outcome(&outcome, parsed.format)
        .map_err(|err| (ExitCode::from(1), format!("failed to render note: {err}")))?;
    if matches!(parsed.format, OutputFormat::Json) {
        rendered.push('\n');
    }
    if let Some(state_dir) = loaded.event_state_dir {
        let format_name = match parsed.format {
            OutputFormat::Framed => "framed",
            OutputFormat::Plain => "plain",
            OutputFormat::Json => "json",
        };
        let event_log = EventLog::new(state_dir.join("events.jsonl"));
        log_event_best_effort(
            &event_log,
            EventEntry {
                timestamp_unix: parsed.now_unix.unwrap_or_else(current_unix_secs),
                kind: EventKind::ManualShow,
                note_id: Some(note.header.id.as_str().to_owned()),
                agent: None,
                event: Some("cli:show".to_owned()),
                detail: format!("verdict={} format={format_name}", outcome.verdict.as_str()),
            },
        );
    }
    write_stdout(&rendered)
}

fn apply_external_receipt_if_eligible(
    note: &Note,
    parsed: &ShowArgs,
    today: CalendarDate,
    receipt_ctx: Option<(PathBuf, String)>,
    outcome: &mut CheckOutcome,
) {
    let Some((state_dir, note_sha256)) = receipt_ctx else {
        return;
    };
    let is_external = note
        .header
        .sources
        .iter()
        .any(|src| src.kind == SourceKind::External);
    let eligible = parsed.external_texts.is_empty()
        && is_external
        && note.header.status == Status::Active
        && !parsed.blind_review
        && !(parsed.audience == Audience::Team && note.header.sharing != Sharing::Team)
        && !(parsed.audience == Audience::Team && note.header.evidence == Evidence::Inferred)
        && note.header.expires.is_none_or(|exp| today <= exp)
        && matches!(outcome.verdict, Verdict::PointersOnly { .. });
    if !eligible {
        return;
    }
    let now_unix = parsed.now_unix.unwrap_or_else(current_unix_secs);
    let source_locations = normalize_external_source_locations(note);
    let cache = ExternalReceiptCache::load_fail_open(&state_dir.join(RECEIPTS_FILE_NAME), now_unix);
    if let Some(receipt) = cache.lookup(&note.header.id, &note_sha256, &source_locations, now_unix)
    {
        outcome.verdict = receipt.verdict_kind.to_verdict();
        outcome.body = Some(note.body.clone());
    }
}

fn load_target_note(parsed: &ShowArgs) -> CliResult<LoadedTarget> {
    if let Some(notes_dir) = &parsed.notes_dir {
        if parsed.target.contains('/')
            || parsed.target.contains('\\')
            || Path::new(&parsed.target)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
        {
            return Err(usage_err(
                "cannot combine --notes-dir with a file path; pass a note ID or omit --notes-dir",
            ));
        }
        let id = NoteId::parse(&parsed.target).map_err(|_| {
            usage_err(format!(
                "invalid note id {:?}",
                sanitize_or_redact_secret("id", &parsed.target, 120, "[redacted]")
            ))
        })?;
        let note = load_note_by_id(notes_dir, &id).map_err(|e| note_err(&e))?;
        return Ok(LoadedTarget {
            note,
            project_worktree: None,
            receipt_ctx: None,
            event_state_dir: None,
        });
    }

    let target_path = Path::new(&parsed.target);
    if !parsed.no_repo {
        if let Ok(id) = NoteId::parse(&parsed.target) {
            let repo_dir = resolve_repo_dir(parsed.repo_root.as_deref())?;
            let data_dir = resolve_data_root(parsed.data_dir.as_deref())?;
            if let Some((repo, cfg, paths)) =
                load_project(&repo_dir, &data_dir).map_err(|e| project_err(&e))?
            {
                let store = NoteStore::new(paths.notes_dir, paths.state_dir);
                let extra_dirs =
                    extra_notes_dirs(&repo.worktree_root, cfg.external_notes_dir.as_deref());
                match store
                    .load_by_id_layered_for_audience_with_sha256(
                        &id,
                        &extra_dirs,
                        parsed.audience == Audience::Team,
                    )
                    .map_err(|e| store_err(&e))?
                {
                    Some((note, sha256)) => {
                        let state_dir = store.state_dir().to_path_buf();
                        return Ok(LoadedTarget {
                            note,
                            project_worktree: Some(repo.worktree_root),
                            receipt_ctx: Some((state_dir.clone(), sha256)),
                            event_state_dir: Some(state_dir),
                        });
                    }
                    None => {
                        if !target_path.is_file() {
                            return Err(usage_err(
                                StoreError::note_not_found(id.as_str()).to_string(),
                            ));
                        }
                    }
                }
            } else if !target_path.is_file() {
                let safe_id = redact_if_secret("id", id.as_str());
                if discover_repo(&repo_dir)
                    .map_err(|e| project_err(&e))?
                    .is_some()
                {
                    return Err(usage_err(format!(
                        "note {safe_id} not found (Passdown is not turned on for this repository; run `passdown init` or pass a note file path)"
                    )));
                }
                return Err(usage_err(format!(
                    "note {safe_id} not found (not inside a git repository; pass a note file path or run `passdown init` inside a repo)"
                )));
            }
        }
    }

    let (note, sha256) = load_note_with_sha256(target_path).map_err(|e| note_err(&e))?;
    let event_state_dir = if parsed.no_repo {
        None
    } else {
        resolve_store_state_dir_for_file(target_path, &note.header.id, parsed)
    };
    let receipt_ctx = if note
        .header
        .sources
        .iter()
        .any(|src| src.kind == SourceKind::External)
    {
        event_state_dir.clone().map(|state_dir| (state_dir, sha256))
    } else {
        None
    };
    Ok(LoadedTarget {
        note,
        project_worktree: None,
        receipt_ctx,
        event_state_dir,
    })
}

fn resolve_store_state_dir_for_file(
    target_path: &Path,
    note_id: &NoteId,
    parsed: &ShowArgs,
) -> Option<PathBuf> {
    let repo_dir = resolve_repo_dir(parsed.repo_root.as_deref()).ok()?;
    let data_dir = resolve_data_root(parsed.data_dir.as_deref()).ok()?;
    let (repo, cfg, paths) = load_project(&repo_dir, &data_dir).ok()??;
    let canon_target = fs::canonicalize(target_path).ok()?;
    let file_name = format!("{}.md", note_id.as_str());
    let extra_dirs = extra_notes_dirs(&repo.worktree_root, cfg.external_notes_dir.as_deref());
    let in_store = std::iter::once(&paths.notes_dir)
        .chain(extra_dirs.iter())
        .any(|dir| fs::canonicalize(dir.join(&file_name)).is_ok_and(|p| p == canon_target));
    in_store.then_some(paths.state_dir)
}

fn parse_show_args(args: &[String]) -> CliResult<Parsed<ShowArgs>> {
    let mut parsed = ShowArgs {
        target: String::new(),
        repo_root: None,
        no_repo: false,
        notes_dir: None,
        data_dir: None,
        today: None,
        now_unix: None,
        format: OutputFormat::Framed,
        audience: Audience::SelfAuthor,
        blind_review: false,
        external_texts: Vec::new(),
        external_versions: Vec::new(),
    };

    let mut i = 0usize;
    let mut after_double_dash = false;
    while let Some(arg) = args.get(i) {
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if after_double_dash {
            if !parsed.target.is_empty() {
                return Err(usage_err(
                    "usage: passdown show <note-path-or-id> [options]",
                ));
            }
            arg.clone_into(&mut parsed.target);
        } else {
            let (flag, inline) = split_flag_inline(arg);
            if matches!(flag, "--help" | "-h") {
                reject_inline_value(flag, inline)?;
                return Ok(Parsed::Help);
            }
            apply_show_arg(flag, inline, args, &mut i, &mut parsed)?;
        }
        i += 1;
    }

    if parsed.target.is_empty() {
        return Err(usage_err(
            "usage: passdown show <note-path-or-id> [options]",
        ));
    }
    if parsed.repo_root.is_some() && parsed.no_repo {
        return Err(usage_err("cannot pass both --repo and --no-repo"));
    }

    Ok(Parsed::Value(parsed))
}

fn apply_show_arg(
    flag: &str,
    inline: Option<&str>,
    args: &[String],
    index: &mut usize,
    parsed: &mut ShowArgs,
) -> CliResult<()> {
    match flag {
        "--repo" => {
            parsed.repo_root = Some(PathBuf::from(next_checked_arg_inline(
                args, index, inline, "--repo", false,
            )?));
        }
        "--no-repo" => {
            reject_inline_value(flag, inline)?;
            parsed.no_repo = true;
        }
        "--notes-dir" => {
            parsed.notes_dir = Some(PathBuf::from(next_checked_arg_inline(
                args,
                index,
                inline,
                "--notes-dir",
                false,
            )?));
        }
        "--data-dir" => {
            parsed.data_dir = Some(PathBuf::from(next_checked_arg_inline(
                args,
                index,
                inline,
                "--data-dir",
                false,
            )?));
        }
        "--today" => {
            parsed.today = Some(parse_date_arg(next_checked_arg_inline(
                args, index, inline, "--today", false,
            )?)?);
        }
        "--now-unix" => {
            let raw = next_checked_arg_inline(args, index, inline, "--now-unix", false)?;
            parsed.now_unix = Some(
                raw.parse::<u64>()
                    .map_err(|_| invalid_value_err("--now-unix", raw))?,
            );
        }
        "--format" => {
            parsed.format = parse_format(next_checked_arg_inline(
                args, index, inline, "--format", false,
            )?)?;
        }
        "--audience" => {
            parsed.audience = parse_audience(next_checked_arg_inline(
                args,
                index,
                inline,
                "--audience",
                false,
            )?)?;
        }
        "--blind-review" => {
            reject_inline_value(flag, inline)?;
            parsed.blind_review = true;
        }
        "--external-text" => {
            let (loc, path) = split_eq_pair(
                next_arg_inline(args, index, inline, "--external-text")?,
                "--external-text",
            )?;
            parsed
                .external_texts
                .push((loc.to_owned(), PathBuf::from(path)));
        }
        "--external-version" => {
            parsed
                .external_versions
                .push(next_arg_inline(args, index, inline, "--external-version")?.to_owned());
        }
        other if other.starts_with('-') => {
            return Err(unknown_arg_err("show", other));
        }
        other => {
            if !parsed.target.is_empty() {
                return Err(usage_err(
                    "usage: passdown show <note-path-or-id> [options]",
                ));
            }
            other.clone_into(&mut parsed.target);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 6. passdown search
// ---------------------------------------------------------------------------

struct SearchArgs {
    query: String,
    limit: usize,
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    today: Option<CalendarDate>,
    format: OutputFormat,
    blind_review: bool,
}

pub(crate) fn run_search(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_search_args(args)? else {
        return print_subcommand_help("search");
    };
    let repo_dir = resolve_repo_dir(parsed.repo.as_deref())?;
    let data_dir = resolve_data_root(parsed.data_dir.as_deref())?;
    let (repo, cfg, paths) = require_project(&repo_dir, &data_dir)?;
    let today = match parsed.today {
        Some(date) => date,
        None => current_utc_date()?,
    };

    let store = NoteStore::new(paths.notes_dir, paths.state_dir);
    let extra_dirs = extra_notes_dirs(&repo.worktree_root, cfg.external_notes_dir.as_deref());
    let report = store
        .load_all_layered(&extra_dirs)
        .map_err(|err| (ExitCode::from(1), err.to_string()))?;

    let hits = search_notes(&report.notes, &parsed.query, parsed.limit);
    let opts = CheckOptions {
        repo_root: Some(&repo.worktree_root),
        today,
        audience: Audience::SelfAuthor,
        blind_review: parsed.blind_review,
        external_snapshots: &[],
    };
    let outcomes: Vec<CheckOutcome> = hits.iter().map(|note| check_note(note, &opts)).collect();

    if matches!(parsed.format, OutputFormat::Json) {
        let mut rendered_items = Vec::with_capacity(outcomes.len());
        for outcome in &outcomes {
            let raw = render_outcome(outcome, OutputFormat::Json)
                .map_err(|err| (ExitCode::from(1), format!("failed to render note: {err}")))?;
            let val: Value = serde_json::from_str(&raw)
                .map_err(|err| (ExitCode::from(1), format!("failed to encode json: {err}")))?;
            rendered_items.push(val);
        }
        let corrupt_files: Vec<String> = report
            .corrupt
            .iter()
            .map(|c| sanitize_single_line_capped(&c.file_name, 120))
            .collect();
        let payload = json!({
            "query": parsed.query,
            "results": rendered_items,
            "corrupt_count": corrupt_files.len(),
            "corrupt_files": corrupt_files,
        });
        return write_stdout(&format!("{payload}\n"));
    }

    if !report.corrupt.is_empty() {
        write_stderr_warning(&format!(
            "skipped {} corrupt note file(s); run `passdown status` for details",
            report.corrupt.len()
        ));
    }

    let mut rendered_blocks = Vec::with_capacity(outcomes.len());
    for outcome in &outcomes {
        let block = render_outcome(outcome, parsed.format)
            .map_err(|err| (ExitCode::from(1), format!("failed to render note: {err}")))?;
        if !block.is_empty() {
            rendered_blocks.push(block);
        }
    }

    if rendered_blocks.is_empty() {
        return write_stdout("No matching notes.\n");
    }
    write_stdout(&rendered_blocks.join("\n"))
}

fn parse_search_args(args: &[String]) -> CliResult<Parsed<SearchArgs>> {
    let mut parsed = SearchArgs {
        query: String::new(),
        limit: 10,
        repo: None,
        data_dir: None,
        today: None,
        format: OutputFormat::Framed,
        blind_review: false,
    };
    let mut i = 0usize;
    let mut after_double_dash = false;
    while let Some(arg) = args.get(i) {
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if after_double_dash {
            if !parsed.query.is_empty() {
                return Err(usage_err(
                    "usage: passdown search \"<query>\" [options] (quote multi-word queries)",
                ));
            }
            arg.clone_into(&mut parsed.query);
        } else {
            let (flag, inline) = split_flag_inline(arg);
            match flag {
                "--help" | "-h" => {
                    reject_inline_value(flag, inline)?;
                    return Ok(Parsed::Help);
                }
                "--limit" => {
                    let raw = next_checked_arg_inline(args, &mut i, inline, "--limit", false)?;
                    parsed.limit = raw
                        .parse::<usize>()
                        .map_err(|_| invalid_value_err("--limit", raw))?;
                }
                "--repo" => {
                    parsed.repo = Some(PathBuf::from(next_checked_arg_inline(
                        args, &mut i, inline, "--repo", false,
                    )?));
                }
                "--data-dir" => {
                    parsed.data_dir = Some(PathBuf::from(next_checked_arg_inline(
                        args,
                        &mut i,
                        inline,
                        "--data-dir",
                        false,
                    )?));
                }
                "--today" => {
                    parsed.today = Some(parse_date_arg(next_checked_arg_inline(
                        args, &mut i, inline, "--today", false,
                    )?)?);
                }
                "--format" => {
                    parsed.format = parse_format(next_checked_arg_inline(
                        args, &mut i, inline, "--format", false,
                    )?)?;
                }
                "--blind-review" => {
                    reject_inline_value(flag, inline)?;
                    parsed.blind_review = true;
                }
                other if other.starts_with('-') => {
                    return Err(unknown_arg_err("search", other));
                }
                other => {
                    if !parsed.query.is_empty() {
                        return Err(usage_err(
                            "usage: passdown search \"<query>\" [options] (quote multi-word queries)",
                        ));
                    }
                    other.clone_into(&mut parsed.query);
                }
            }
        }
        i += 1;
    }
    if parsed.query.trim().is_empty() {
        return Err(usage_err("usage: passdown search \"<query>\" [options]"));
    }
    Ok(Parsed::Value(parsed))
}
