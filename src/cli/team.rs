use super::{
    current_unix_secs, current_utc_date, io_err, log_event_best_effort, next_arg_inline,
    next_checked_arg_inline, parse_date_arg, parse_plain_json_format, project_err,
    read_text_file_bounded, reject_inline_value, require_project, resolve_data_root,
    resolve_repo_dir, split_flag_inline, store_err, unknown_arg_err, usage_err, write_stdout,
    CliError, CliResult, Parsed, StatusFormat,
};
use crate::print_subcommand_help;
use passdown::handover::{
    render_agents_index_plain, render_handover_plain, run_agents_index as exec_agents_index,
    run_handover as exec_handover, AgentsIndexMode, AgentsIndexOutcome, AgentsIndexRequest,
    HandoverAction, HandoverError, HandoverOutcome, HandoverRequest,
};
use passdown::hooks::quote_shell_arg;
use passdown::note::{CalendarDate, NoteId, Sharing, Status};
use passdown::pr_check::{
    evaluate_pr_check, parse_unified_diff, render_pr_check_json, render_pr_check_plain,
    validate_changed_path, MAX_DIFF_BYTES,
};
use passdown::project::{discover_repo, load_project};
use passdown::read_bounded;
use passdown::sanitize::{sanitize_single_line_capped, sanitize_text};
use passdown::secrets::scan_note;
use passdown::share::{
    build_reverify_report, build_review_report, dismiss_review_note, execute_share, prepare_share,
    ReverifyReport, ReviewReport, ShareOutcome, SharePlan, ShareRequest,
};
use passdown::store::{
    extra_notes_dirs, load_extra_notes_dir, EventEntry, EventKind, EventLog, NoteStore, StoreError,
};
use serde_json::json;
use std::fmt::Write as _;
use std::io::{self};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

// ---------------------------------------------------------------------------
// 7. passdown review / passdown share / passdown pr-check
// ---------------------------------------------------------------------------

struct ReviewArgs {
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    dismiss: Option<NoteId>,
    today: Option<CalendarDate>,
    format: StatusFormat,
}

pub(crate) fn run_review(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_review_args(args)? else {
        return print_subcommand_help("review");
    };
    let repo_dir = resolve_repo_dir(parsed.repo.as_deref())?;
    let data_dir = resolve_data_root(parsed.data_dir.as_deref())?;
    let (repo, cfg, paths) = require_project(&repo_dir, &data_dir)?;

    if let Some(dismiss_id) = &parsed.dismiss {
        let store = NoteStore::new(paths.notes_dir.clone(), paths.state_dir.clone());
        let extra_dirs = extra_notes_dirs(&repo.worktree_root, cfg.external_notes_dir.as_deref());
        let exists = store
            .load_by_id_layered(dismiss_id, &extra_dirs)
            .map_err(|e| store_err(&e))?
            .is_some();
        if !exists {
            return Err(usage_err(
                StoreError::note_not_found(dismiss_id.as_str()).to_string(),
            ));
        }
        let (already_dismissed, updated_ids) =
            dismiss_review_note(&paths, dismiss_id).map_err(|err| usage_err(err.to_string()))?;
        return match parsed.format {
            StatusFormat::Json => {
                let payload = json!({
                    "dismissed": dismiss_id.as_str(),
                    "already_dismissed": already_dismissed,
                    "dismissed_review_ids": updated_ids,
                });
                write_stdout(&format!("{payload}\n"))
            }
            StatusFormat::Plain => {
                let msg = if already_dismissed {
                    format!("Note {dismiss_id} was already dismissed from review.\n")
                } else {
                    format!("Dismissed note {dismiss_id} from review.\n")
                };
                write_stdout(&msg)
            }
        };
    }

    let today = match parsed.today {
        Some(date) => date,
        None => current_utc_date()?,
    };
    let store = NoteStore::new(paths.notes_dir, paths.state_dir);
    let extra_dirs = extra_notes_dirs(&repo.worktree_root, cfg.external_notes_dir.as_deref());
    let load_report = store
        .load_all_layered(&extra_dirs)
        .map_err(|err| (ExitCode::from(1), err.to_string()))?;
    let already_shared_ids = store
        .active_team_note_ids(&extra_dirs)
        .map_err(|err| (ExitCode::from(1), err.to_string()))?;
    let report = build_review_report(
        &load_report.notes,
        &load_report.corrupt,
        &cfg.dismissed_review_ids,
        &already_shared_ids,
        &repo.worktree_root,
        today,
    );

    match parsed.format {
        StatusFormat::Json => {
            let output = serde_json::to_string(&report).map_err(|err| {
                (
                    ExitCode::from(1),
                    format!("failed to serialize review report: {err}"),
                )
            })?;
            write_stdout(&format!("{output}\n"))
        }
        StatusFormat::Plain => write_stdout(&render_plain_review(&report)),
    }
}

fn render_plain_review(report: &ReviewReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Shareable private notes: {}", report.shareable.len());
    for item in &report.shareable {
        let _ = writeln!(
            out,
            "- {} ({}, {}, target={})",
            item.id,
            item.label,
            item.evidence,
            item.target_kind.as_str()
        );
        if !item.pointers.is_empty() {
            let _ = writeln!(out, "  Where to look: {}", item.pointers.join(", "));
        }
    }
    let _ = writeln!(
        out,
        "Notes needing attention: {}",
        report.needs_attention.len()
    );
    for item in &report.needs_attention {
        let _ = writeln!(out, "- {} ({}) [{}]", item.id, item.label, item.verdict);
        for reason in &item.reasons {
            let _ = writeln!(out, "  Reason: {reason}");
        }
        if let Some(cmd) = &item.reverify_command {
            let _ = writeln!(out, "  Next step: {cmd}");
        }
    }
    if report.dismissed_count > 0 {
        let _ = writeln!(out, "Dismissed from review: {}", report.dismissed_count);
    }
    if report.corrupt_count > 0 {
        let _ = writeln!(out, "Corrupt note files: {}", report.corrupt_count);
        for item in &report.corrupt_files {
            let _ = writeln!(out, "- {}: {}", item.file_name, item.error);
        }
        out.push_str("Run `passdown status` for details.\n");
    }
    out
}

fn parse_review_args(args: &[String]) -> CliResult<Parsed<ReviewArgs>> {
    let mut parsed = ReviewArgs {
        repo: None,
        data_dir: None,
        dismiss: None,
        today: None,
        format: StatusFormat::Plain,
    };
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        let (flag, inline) = split_flag_inline(arg);
        match flag {
            "--help" | "-h" => {
                reject_inline_value(flag, inline)?;
                return Ok(Parsed::Help);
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
            "--dismiss" => {
                let raw = next_checked_arg_inline(args, &mut i, inline, "--dismiss", false)?;
                parsed.dismiss =
                    Some(NoteId::parse(raw).map_err(|err| usage_err(err.to_string()))?);
            }
            "--today" => {
                parsed.today = Some(parse_date_arg(next_checked_arg_inline(
                    args, &mut i, inline, "--today", false,
                )?)?);
            }
            "--format" => {
                parsed.format = parse_plain_json_format(
                    next_checked_arg_inline(args, &mut i, inline, "--format", false)?,
                    "review",
                )?;
            }
            other => {
                return Err(unknown_arg_err("review", other));
            }
        }
        i += 1;
    }
    Ok(Parsed::Value(parsed))
}

struct ReverifyArgs {
    id: Option<NoteId>,
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    today: Option<CalendarDate>,
    format: StatusFormat,
}

pub(crate) fn run_reverify(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_reverify_args(args)? else {
        return print_subcommand_help("reverify");
    };
    let id = parsed
        .id
        .ok_or_else(|| usage_err("usage: passdown reverify <id> [options]"))?;
    let repo_dir = resolve_repo_dir(parsed.repo.as_deref())?;
    let data_dir = resolve_data_root(parsed.data_dir.as_deref())?;
    let (repo, cfg, paths) = require_project(&repo_dir, &data_dir)?;
    let today = match parsed.today {
        Some(date) => date,
        None => current_utc_date()?,
    };

    let store = NoteStore::new(paths.notes_dir, paths.state_dir);
    let extra_dirs = extra_notes_dirs(&repo.worktree_root, cfg.external_notes_dir.as_deref());
    let private_note = store
        .load_by_id_layered_for_audience(&id, &[], false)
        .map_err(|e| store_err(&e))?;
    let team_view = store
        .load_by_id_layered_for_audience(&id, &extra_dirs, true)
        .map_err(|e| store_err(&e))?;
    let Some(preferred) = team_view else {
        return Err(usage_err(
            StoreError::note_not_found(id.as_str()).to_string(),
        ));
    };

    let mut report = build_layered_reverify_report(
        private_note.as_ref(),
        &preferred,
        &repo.worktree_root,
        today,
    );
    append_explicit_reverify_paths(
        &mut report,
        parsed.repo.as_deref(),
        parsed.data_dir.as_deref(),
    );
    match parsed.format {
        StatusFormat::Json => {
            let output = serde_json::to_string(&report).map_err(|err| {
                (
                    ExitCode::from(1),
                    format!("failed to serialize reverify report: {err}"),
                )
            })?;
            write_stdout(&format!("{output}\n"))
        }
        StatusFormat::Plain => write_stdout(&render_plain_reverify(&report)),
    }
}

fn build_layered_reverify_report(
    private_note: Option<&passdown::note::Note>,
    preferred: &passdown::note::Note,
    repo_root: &Path,
    today: CalendarDate,
) -> ReverifyReport {
    if matches!(preferred.header.status, Status::Wrong | Status::Withdrawn)
        || preferred.header.sharing != Sharing::Team
    {
        return build_reverify_report(preferred, repo_root, today);
    }
    let Some(priv_note) = private_note else {
        return build_reverify_report(preferred, repo_root, today);
    };
    let mut report = build_reverify_report(priv_note, repo_root, today);
    "team".clone_into(&mut report.sharing);
    if scan_note(priv_note).has_secrets() {
        report.notices = vec!["blocked: secret detected in private copy; fields hidden".to_owned()];
        return report;
    }
    let team_report = build_reverify_report(preferred, repo_root, today);
    let team_has_secret = scan_note(preferred).has_secrets();
    if report.needs_refresh {
        if team_has_secret {
            report.command_ready = false;
            report.suggested_command = None;
            report.follow_up = None;
            report.notices.push(
                "team copy was blocked by secret detection; review both copies before refreshing or sharing"
                    .to_owned(),
            );
            return report;
        }
        if !team_report.needs_refresh {
            report.command_ready = false;
            report.suggested_command = None;
            report.follow_up = None;
            report.notices.push(
                "team copy is already valid while the private copy is stale; review both before overwriting or sharing"
                    .to_owned(),
            );
            return report;
        }
        if priv_note.body != preferred.body {
            report.command_ready = false;
            report.notices.push(
                "private and team copies both need refresh and have different bodies; review both before refreshing or sharing"
                    .to_owned(),
            );
        }
        report.follow_up = Some(format!(
            "After refreshing the private note, update the team copy with: passdown share {}",
            priv_note.header.id.as_str()
        ));
        return report;
    }
    if team_report.needs_refresh {
        report.needs_refresh = true;
        report.command_ready = false;
        report.suggested_command = None;
        let team_notice = if team_has_secret {
            "private note is already valid, but the team copy was blocked by secret detection"
        } else {
            "private note is already valid, but the team copy needs updating"
        };
        report.notices.push(team_notice.to_owned());
        report.follow_up = Some(format!(
            "Private note is already current; update the team copy with: passdown share {}",
            priv_note.header.id.as_str()
        ));
    }
    report
}

fn format_explicit_path_suffix(repo_arg: Option<&Path>, data_dir_arg: Option<&Path>) -> String {
    let mut suffix = String::new();
    if let Some(repo_path) = repo_arg {
        let _ = write!(
            suffix,
            " --repo {}",
            quote_shell_arg(&repo_path.to_string_lossy())
        );
    }
    if let Some(data_path) = data_dir_arg {
        let _ = write!(
            suffix,
            " --data-dir {}",
            quote_shell_arg(&data_path.to_string_lossy())
        );
    }
    suffix
}

fn append_explicit_reverify_paths(
    report: &mut ReverifyReport,
    repo_arg: Option<&Path>,
    data_dir_arg: Option<&Path>,
) {
    let suffix = format_explicit_path_suffix(repo_arg, data_dir_arg);
    if suffix.is_empty() {
        return;
    }
    if let Some(mut cmd) = report.suggested_command.take() {
        cmd.push_str(&suffix);
        if sanitize_text(&cmd) == cmd {
            report.suggested_command = Some(cmd);
        } else {
            report.command_ready = false;
            report.notices.push(
                "suggested command omitted because note text contains control characters or escape sequences"
                    .to_owned(),
            );
        }
    }
    if let Some(mut follow_up) = report.follow_up.take() {
        if follow_up.contains("passdown share ") {
            follow_up.push_str(&suffix);
        }
        if sanitize_text(&follow_up) == follow_up {
            report.follow_up = Some(follow_up);
        } else {
            report.notices.push(
                "follow-up command omitted because path contains control characters or escape sequences"
                    .to_owned(),
            );
        }
    }
}

fn render_plain_reverify(report: &ReverifyReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Note: {} ({}, status={}, sharing={}, verdict={})",
        report.id, report.label, report.status, report.sharing, report.verdict
    );
    let _ = writeln!(
        out,
        "Needs refresh: {}",
        if report.needs_refresh { "yes" } else { "no" }
    );
    for notice in &report.notices {
        let _ = writeln!(out, "Notice: {notice}");
    }
    if !report.sources.is_empty() {
        out.push_str("Sources:\n");
        for src in &report.sources {
            let _ = writeln!(out, "- {}:{} [{}]", src.kind, src.location, src.state);
            let _ = writeln!(out, "  Detail: {}", src.detail);
            if let Some(section) = &src.recorded_section {
                let _ = writeln!(out, "  Recorded section: {section}");
            }
            for quote in &src.recorded_quotes {
                let _ = writeln!(out, "  Recorded quote: {quote}");
            }
            if let Some(notice) = &src.snippet_notice {
                let _ = writeln!(out, "  Snippet notice: {notice}");
            }
            if let Some(snippet) = &src.current_snippet {
                let _ = writeln!(
                    out,
                    "  Current snippet (lines {}-{} of {}):",
                    snippet.start_line, snippet.end_line, snippet.total_lines
                );
                for (idx, line) in snippet.text.split('\n').enumerate() {
                    let _ = writeln!(out, "    L{}: {line}", snippet.start_line + idx);
                }
            }
        }
    }
    if let Some(cmd) = &report.suggested_command {
        if report.command_ready {
            out.push_str("Suggested command (ready to run after confirming body):\n");
        } else {
            out.push_str("Suggested command (review and adjust placeholders before running):\n");
        }
        let _ = writeln!(out, "  {cmd}");
    }
    if let Some(follow_up) = &report.follow_up {
        let _ = writeln!(out, "Follow-up: {follow_up}");
    }
    out
}

fn parse_reverify_args(args: &[String]) -> CliResult<Parsed<ReverifyArgs>> {
    let mut parsed = ReverifyArgs {
        id: None,
        repo: None,
        data_dir: None,
        today: None,
        format: StatusFormat::Plain,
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
            if parsed.id.is_some() {
                return Err(usage_err("usage: passdown reverify <id> [options]"));
            }
            parsed.id = Some(NoteId::parse(arg).map_err(|err| usage_err(err.to_string()))?);
        } else {
            let (flag, inline) = split_flag_inline(arg);
            match flag {
                "--help" | "-h" => {
                    reject_inline_value(flag, inline)?;
                    return Ok(Parsed::Help);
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
                    parsed.format = parse_plain_json_format(
                        next_checked_arg_inline(args, &mut i, inline, "--format", false)?,
                        "reverify",
                    )?;
                }
                other if other.starts_with('-') => {
                    return Err(unknown_arg_err("reverify", other));
                }
                other => {
                    if parsed.id.is_some() {
                        return Err(usage_err("usage: passdown reverify <id> [options]"));
                    }
                    parsed.id =
                        Some(NoteId::parse(other).map_err(|err| usage_err(err.to_string()))?);
                }
            }
        }
        i += 1;
    }
    Ok(Parsed::Value(parsed))
}

struct ShareArgs {
    id: Option<NoteId>,
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    external_repo: Option<PathBuf>,
    confirm: Option<String>,
    today: Option<CalendarDate>,
    dry_run: bool,
    allow_personal: bool,
    allow_expired: bool,
}

pub(crate) fn run_share(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_share_args(args)? else {
        return print_subcommand_help("share");
    };
    let id = parsed
        .id
        .ok_or_else(|| usage_err("usage: passdown share <id> [options]"))?;
    let repo_dir = resolve_repo_dir(parsed.repo.as_deref())?;
    let data_dir = resolve_data_root(parsed.data_dir.as_deref())?;
    let (repo, cfg, paths) = require_project(&repo_dir, &data_dir)?;
    let today = match parsed.today {
        Some(date) => date,
        None => current_utc_date()?,
    };

    let store = NoteStore::new(paths.notes_dir.clone(), paths.state_dir.clone());
    let extra_dirs = extra_notes_dirs(&repo.worktree_root, cfg.external_notes_dir.as_deref());
    let note = store
        .load_by_id_layered(&id, &extra_dirs)
        .map_err(|e| store_err(&e))?
        .ok_or_else(|| usage_err(StoreError::note_not_found(id.as_str()).to_string()))?;

    let plan = prepare_share(&ShareRequest {
        note: &note,
        repo_root: &repo.worktree_root,
        external_repo_arg: parsed.external_repo.as_deref(),
        configured_external_dir: cfg.external_notes_dir.as_deref(),
        allow_personal: parsed.allow_personal,
        today,
        allow_expired: parsed.allow_expired,
    })
    .map_err(|e| share_err(&e))?;

    let outcome = execute_share(
        plan,
        &repo.worktree_root,
        &paths.state_dir,
        parsed.confirm.as_deref(),
        parsed.dry_run,
    )
    .map_err(|e| share_err(&e))?;

    match outcome {
        ShareOutcome::Preview(plan) => {
            write_stdout(&format_share_preview(&plan, today, parsed.today.is_some()))
        }
        ShareOutcome::Shared(plan) => {
            let event_log = EventLog::new(paths.state_dir.join("events.jsonl"));
            log_event_best_effort(
                &event_log,
                EventEntry {
                    timestamp_unix: current_unix_secs(),
                    kind: EventKind::Saved,
                    note_id: Some(plan.note.header.id.as_str().to_owned()),
                    agent: None,
                    event: Some("share".to_owned()),
                    detail: format!("shared {} note to team", plan.target_kind.as_str()),
                },
            );
            let mut out = String::new();
            let _ = writeln!(out, "Status: shared");
            let _ = writeln!(out, "ID: {}", plan.note.header.id);
            let _ = writeln!(out, "Target: {}", plan.target_kind.as_str());
            let _ = writeln!(out, "Destination: {}", plan.destination.display());
            if let Some(prev_sha) = &plan.replaced_content_sha256 {
                let _ = writeln!(
                    out,
                    "Action: overwrite existing team note (previous sha256: {prev_sha})"
                );
            }
            let _ = writeln!(out, "Digest: {}", plan.digest);
            write_stdout(&out)
        }
    }
}

fn format_share_preview(plan: &SharePlan, today: CalendarDate, today_overridden: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Status: preview (nothing written)");
    let _ = writeln!(out, "ID: {}", plan.note.header.id);
    let _ = writeln!(
        out,
        "Owner: {}",
        sanitize_single_line_capped(&plan.note.header.owner, 120)
    );
    let _ = writeln!(out, "Sharing: team");
    let _ = writeln!(out, "Target: {}", plan.target_kind.as_str());
    let _ = writeln!(out, "Destination: {}", plan.destination.display());
    if today_overridden {
        let _ = writeln!(out, "Date: {today} (overridden via --today)");
    }
    if let Some(prev_sha) = &plan.replaced_content_sha256 {
        let _ = writeln!(
            out,
            "Action: overwrite existing team note (previous sha256: {prev_sha})"
        );
    }
    let _ = writeln!(out, "Digest: {}", plan.digest);
    if let Some(exp) = plan.note.header.expires {
        if exp < today {
            let _ = writeln!(out, "Warning: sharing expired note (expired on {exp})");
        }
    }
    for warn in &plan.personal_detail_warnings {
        let _ = writeln!(out, "Warning: personal detail allowed: {warn}");
    }
    for warn in &plan.failed_command_warnings {
        let _ = writeln!(out, "Warning: {warn}");
    }
    let _ = writeln!(
        out,
        "To approve and write, re-run with: --confirm {}",
        plan.digest
    );
    out.push_str("\n---\n");
    out.push_str(&sanitize_text(&plan.serialized_content));
    out
}

fn share_err(err: &passdown::share::ShareError) -> CliError {
    match err {
        passdown::share::ShareError::Destination(msg)
            if msg.contains("require --external-repo")
                || msg.contains("only valid for external notes") =>
        {
            usage_err(err.to_string())
        }
        passdown::share::ShareError::Store(_)
        | passdown::share::ShareError::Destination(_)
        | passdown::share::ShareError::Project(_) => io_err(err.to_string()),
        _ => usage_err(err.to_string()),
    }
}

fn parse_share_args(args: &[String]) -> CliResult<Parsed<ShareArgs>> {
    let mut parsed = ShareArgs {
        id: None,
        repo: None,
        data_dir: None,
        external_repo: None,
        confirm: None,
        today: None,
        dry_run: false,
        allow_personal: false,
        allow_expired: false,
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
            if parsed.id.is_some() {
                return Err(usage_err("usage: passdown share <id> [options]"));
            }
            parsed.id = Some(NoteId::parse(arg).map_err(|err| usage_err(err.to_string()))?);
        } else {
            let (flag, inline) = split_flag_inline(arg);
            match flag {
                "--help" | "-h" => {
                    reject_inline_value(flag, inline)?;
                    return Ok(Parsed::Help);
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
                "--external-repo" => {
                    parsed.external_repo = Some(PathBuf::from(next_checked_arg_inline(
                        args,
                        &mut i,
                        inline,
                        "--external-repo",
                        false,
                    )?));
                }
                "--confirm" => {
                    parsed.confirm =
                        Some(next_arg_inline(args, &mut i, inline, "--confirm")?.to_owned());
                }
                "--today" => {
                    parsed.today = Some(parse_date_arg(next_checked_arg_inline(
                        args, &mut i, inline, "--today", false,
                    )?)?);
                }
                "--dry-run" => {
                    reject_inline_value(flag, inline)?;
                    parsed.dry_run = true;
                }
                "--allow-personal" => {
                    reject_inline_value(flag, inline)?;
                    parsed.allow_personal = true;
                }
                "--allow-expired" => {
                    reject_inline_value(flag, inline)?;
                    parsed.allow_expired = true;
                }
                other if other.starts_with('-') => {
                    return Err(unknown_arg_err("share", other));
                }
                other => {
                    if parsed.id.is_some() {
                        return Err(usage_err("usage: passdown share <id> [options]"));
                    }
                    parsed.id =
                        Some(NoteId::parse(other).map_err(|err| usage_err(err.to_string()))?);
                }
            }
        }
        i += 1;
    }
    Ok(Parsed::Value(parsed))
}

struct PrCheckArgs {
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    notes_dir: Option<PathBuf>,
    diff: Option<String>,
    changed_files: Vec<String>,
    today: Option<CalendarDate>,
    warn_only: bool,
    format: StatusFormat,
}

pub(crate) fn run_pr_check(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_pr_check_args(args)? else {
        return print_subcommand_help("pr-check");
    };
    if parsed.diff.is_none() && parsed.changed_files.is_empty() {
        return Err(usage_err(
            "provide --diff <path>|- or at least one --changed-file <path>",
        ));
    }

    let mut changed_files = Vec::new();
    if let Some(diff_src) = &parsed.diff {
        let diff_text = if diff_src == "-" {
            let bytes = read_bounded(io::stdin().lock(), MAX_DIFF_BYTES)
                .map_err(|err| usage_err(format!("failed to read diff from stdin: {err}")))?;
            String::from_utf8(bytes).map_err(|_| usage_err("diff on stdin is not valid UTF-8"))?
        } else {
            read_text_file_bounded(Path::new(diff_src), MAX_DIFF_BYTES, "diff file")?
        };
        let parsed_paths =
            parse_unified_diff(&diff_text).map_err(|err| usage_err(err.to_string()))?;
        changed_files.extend(parsed_paths);
    }
    for raw_path in &parsed.changed_files {
        let clean = validate_changed_path(raw_path).map_err(|err| usage_err(err.to_string()))?;
        changed_files.push(clean);
    }

    let repo_dir = resolve_repo_dir(parsed.repo.as_deref())?;
    let today = match parsed.today {
        Some(date) => date,
        None => current_utc_date()?,
    };

    let (load_report, eval_repo_root) = load_pr_check_notes(&parsed, &repo_dir)?;
    let report = evaluate_pr_check(
        &load_report.notes,
        &load_report.corrupt,
        changed_files,
        Some(&eval_repo_root),
        today,
        parsed.warn_only,
    );

    match parsed.format {
        StatusFormat::Json => {
            let json_out = render_pr_check_json(&report).map_err(|err| {
                (
                    ExitCode::from(1),
                    format!("failed to serialize pr-check report: {err}"),
                )
            })?;
            write_stdout(&format!("{json_out}\n"))?;
        }
        StatusFormat::Plain => {
            write_stdout(&render_pr_check_plain(&report))?;
        }
    }

    if report.should_fail() {
        return Err((
            ExitCode::from(1),
            format!(
                "{} affected note(s) broken or stale; {} corrupt note file(s)",
                report.broken_count, report.corrupt_count
            ),
        ));
    }
    Ok(())
}

fn load_pr_check_notes(
    parsed: &PrCheckArgs,
    repo_dir: &Path,
) -> CliResult<(passdown::store::LoadReport, PathBuf)> {
    let eval_root = discover_repo(repo_dir)
        .map_err(|err| project_err(&err))?
        .map_or_else(|| repo_dir.to_path_buf(), |info| info.worktree_root);

    if let Some(notes_dir) = &parsed.notes_dir {
        if !notes_dir.is_dir() {
            return Err(usage_err(format!(
                "--notes-dir does not exist or is not a directory: {}",
                notes_dir.display()
            )));
        }
        if parsed.data_dir.is_none() {
            let report = load_extra_notes_dir(notes_dir)
                .map_err(|err| (ExitCode::from(1), err.to_string()))?;
            return Ok((report, eval_root));
        }
        let data_dir = resolve_data_root(parsed.data_dir.as_deref())?;
        if let Some((repo, cfg, paths)) =
            load_project(&eval_root, &data_dir).map_err(|err| project_err(&err))?
        {
            let store = NoteStore::new(paths.notes_dir, paths.state_dir);
            let mut extra_dirs =
                extra_notes_dirs(&repo.worktree_root, cfg.external_notes_dir.as_deref());
            extra_dirs.push(notes_dir.clone());
            let report = store
                .load_all_layered(&extra_dirs)
                .map_err(|err| (ExitCode::from(1), err.to_string()))?;
            return Ok((report, repo.worktree_root));
        }
        let report =
            load_extra_notes_dir(notes_dir).map_err(|err| (ExitCode::from(1), err.to_string()))?;
        return Ok((report, eval_root));
    }

    let data_dir = resolve_data_root(parsed.data_dir.as_deref())?;
    let (repo, cfg, paths) = require_project(&eval_root, &data_dir)?;
    let store = NoteStore::new(paths.notes_dir, paths.state_dir);
    let extra_dirs = extra_notes_dirs(&repo.worktree_root, cfg.external_notes_dir.as_deref());
    let report = store
        .load_all_layered(&extra_dirs)
        .map_err(|err| (ExitCode::from(1), err.to_string()))?;
    Ok((report, repo.worktree_root))
}

fn parse_pr_check_args(args: &[String]) -> CliResult<Parsed<PrCheckArgs>> {
    let mut parsed = PrCheckArgs {
        repo: None,
        data_dir: None,
        notes_dir: None,
        diff: None,
        changed_files: Vec::new(),
        today: None,
        warn_only: false,
        format: StatusFormat::Plain,
    };
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        let (flag, inline) = split_flag_inline(arg);
        match flag {
            "--help" | "-h" => {
                reject_inline_value(flag, inline)?;
                return Ok(Parsed::Help);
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
            "--notes-dir" => {
                parsed.notes_dir = Some(PathBuf::from(next_checked_arg_inline(
                    args,
                    &mut i,
                    inline,
                    "--notes-dir",
                    false,
                )?));
            }
            "--diff" => {
                parsed.diff =
                    Some(next_checked_arg_inline(args, &mut i, inline, "--diff", true)?.to_owned());
            }
            "--changed-file" => parsed.changed_files.push(
                next_checked_arg_inline(args, &mut i, inline, "--changed-file", false)?.to_owned(),
            ),
            "--today" => {
                parsed.today = Some(parse_date_arg(next_checked_arg_inline(
                    args, &mut i, inline, "--today", false,
                )?)?);
            }
            "--warn-only" => {
                reject_inline_value(flag, inline)?;
                parsed.warn_only = true;
            }
            "--format" => {
                parsed.format = parse_plain_json_format(
                    next_checked_arg_inline(args, &mut i, inline, "--format", false)?,
                    "pr-check",
                )?;
            }
            other => {
                return Err(unknown_arg_err("pr-check", other));
            }
        }
        i += 1;
    }
    Ok(Parsed::Value(parsed))
}

// ---------------------------------------------------------------------------
// 12b. passdown handover & passdown agents-index
// ---------------------------------------------------------------------------

struct HandoverCliArgs {
    from: Option<String>,
    to: Option<String>,
    archive: bool,
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    external_repo: Option<PathBuf>,
    confirm: Option<String>,
    dry_run: bool,
    allow_personal: bool,
    format: StatusFormat,
}

pub(crate) fn run_handover(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_handover_args(args)? else {
        return print_subcommand_help("handover");
    };
    let from = parsed
        .from
        .ok_or_else(|| usage_err("missing required --from <owner>"))?;
    let action = match (parsed.to, parsed.archive) {
        (Some(new_owner), false) => HandoverAction::Transfer { new_owner },
        (None, true) => HandoverAction::Archive,
        (Some(_), true) => return Err(usage_err("cannot pass both --to and --archive")),
        (None, false) => {
            return Err(usage_err("specify either --to <new-owner> or --archive"));
        }
    };
    let repo_dir = resolve_repo_dir(parsed.repo.as_deref())?;
    let data_dir = resolve_data_root(parsed.data_dir.as_deref())?;
    let (repo, cfg, paths) = require_project(&repo_dir, &data_dir)?;

    let req = HandoverRequest {
        paths: &paths,
        repo_root: &repo.worktree_root,
        configured_external_dir: cfg.external_notes_dir.as_deref(),
        external_repo_arg: parsed.external_repo.as_deref(),
        from_owner: &from,
        action,
        confirm: parsed.confirm.as_deref(),
        dry_run: parsed.dry_run,
        allow_personal: parsed.allow_personal,
    };
    let outcome = exec_handover(&req).map_err(|err| handover_cli_err(&err))?;
    let (report, exit_err) = match outcome {
        HandoverOutcome::Complete(r) => (r, None),
        HandoverOutcome::Incomplete(r) => {
            let count = r.corrupt_files.len();
            (
                r,
                Some((
                    ExitCode::from(1),
                    format!(
                        "handover inventory incomplete: {count} corrupt file(s); nothing was changed"
                    ),
                )),
            )
        }
        HandoverOutcome::Partial(r) => {
            let msg = format_partial_handover_stderr(&r);
            (r, Some((ExitCode::from(1), msg)))
        }
    };
    let logged_items = handover_logged_items(&report);
    if !logged_items.is_empty() {
        let event_log = EventLog::new(paths.state_dir.join("events.jsonl"));
        for item in logged_items {
            let kind = if report.action == "archive" {
                EventKind::Withdrawn
            } else {
                EventKind::Saved
            };
            log_event_best_effort(
                &event_log,
                EventEntry {
                    timestamp_unix: current_unix_secs(),
                    kind,
                    note_id: Some(item.id.clone()),
                    agent: None,
                    event: Some("handover".to_owned()),
                    detail: format!("handover {}", report.action),
                },
            );
        }
    }
    match parsed.format {
        StatusFormat::Plain => write_stdout(&render_handover_plain(&report))?,
        StatusFormat::Json => {
            let text = serde_json::to_string(&report)
                .map_err(|err| (ExitCode::from(1), format!("json error: {err}")))?;
            write_stdout(&format!("{text}\n"))?;
        }
    }
    if let Some(err) = exit_err {
        return Err(err);
    }
    Ok(())
}

fn handover_logged_items(
    report: &passdown::handover::HandoverReport,
) -> Vec<&passdown::handover::HandoverItem> {
    match report.status.as_str() {
        "applied" => report.notes.iter().collect(),
        "partial" => report.written_notes.iter().collect(),
        _ => Vec::new(),
    }
}

fn format_partial_handover_stderr(report: &passdown::handover::HandoverReport) -> String {
    let written = report.written_notes.len();
    let skipped = report.rollback_skipped_notes.len();
    let unwritten = report.unwritten_notes.len();
    if skipped > 0 {
        format!(
            "handover partially applied: {written} written, {skipped} rollback skipped, {unwritten} unwritten"
        )
    } else {
        format!("handover partially applied: {written} written, {unwritten} unwritten")
    }
}

fn handover_cli_err(err: &HandoverError) -> CliError {
    match err {
        HandoverError::Usage(_)
        | HandoverError::SecretBlocked(_)
        | HandoverError::PersonalDetailBlocked(_) => usage_err(err.to_string()),
        HandoverError::DigestMismatch { .. }
        | HandoverError::UnsafePath(_)
        | HandoverError::MalformedMarkers(_)
        | HandoverError::Store(_) => io_err(err.to_string()),
    }
}

fn parse_handover_args(args: &[String]) -> CliResult<Parsed<HandoverCliArgs>> {
    let mut parsed = HandoverCliArgs {
        from: None,
        to: None,
        archive: false,
        repo: None,
        data_dir: None,
        external_repo: None,
        confirm: None,
        dry_run: false,
        allow_personal: false,
        format: StatusFormat::Plain,
    };
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        let (flag, inline) = split_flag_inline(arg);
        match flag {
            "--help" | "-h" => {
                reject_inline_value(flag, inline)?;
                return Ok(Parsed::Help);
            }
            "--from" => {
                parsed.from = Some(
                    next_checked_arg_inline(args, &mut i, inline, "--from", false)?.to_owned(),
                );
            }
            "--to" => {
                parsed.to =
                    Some(next_checked_arg_inline(args, &mut i, inline, "--to", false)?.to_owned());
            }
            "--archive" => {
                reject_inline_value(flag, inline)?;
                parsed.archive = true;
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
            "--external-repo" => {
                parsed.external_repo = Some(PathBuf::from(next_checked_arg_inline(
                    args,
                    &mut i,
                    inline,
                    "--external-repo",
                    false,
                )?));
            }
            "--confirm" => {
                parsed.confirm =
                    Some(next_arg_inline(args, &mut i, inline, "--confirm")?.to_owned());
            }
            "--dry-run" => {
                reject_inline_value(flag, inline)?;
                parsed.dry_run = true;
            }
            "--allow-personal" => {
                reject_inline_value(flag, inline)?;
                parsed.allow_personal = true;
            }
            "--format" => {
                parsed.format = parse_plain_json_format(
                    next_checked_arg_inline(args, &mut i, inline, "--format", false)?,
                    "handover",
                )?;
            }
            other => {
                return Err(unknown_arg_err("handover", other));
            }
        }
        i += 1;
    }
    Ok(Parsed::Value(parsed))
}

struct AgentsIndexCliArgs {
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    external_repo: Option<PathBuf>,
    write: bool,
    check: bool,
    format: StatusFormat,
}

pub(crate) fn run_agents_index(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_agents_index_args(args)? else {
        return print_subcommand_help("agents-index");
    };
    let mode = match (parsed.write, parsed.check) {
        (true, true) => return Err(usage_err("cannot pass both --write and --check")),
        (true, false) => AgentsIndexMode::Write,
        (false, true) => AgentsIndexMode::Check,
        (false, false) => AgentsIndexMode::Preview,
    };
    let repo_dir = resolve_repo_dir(parsed.repo.as_deref())?;
    let data_dir = resolve_data_root(parsed.data_dir.as_deref())?;
    let (repo, cfg, _paths) = require_project(&repo_dir, &data_dir)?;

    let req = AgentsIndexRequest {
        repo_root: &repo.worktree_root,
        configured_external_dir: cfg.external_notes_dir.as_deref(),
        external_repo_arg: parsed.external_repo.as_deref(),
        mode,
    };
    let outcome = exec_agents_index(&req).map_err(|err| handover_cli_err(&err))?;
    let (report, exit_err) = match outcome {
        AgentsIndexOutcome::Ok(r) => (r, None),
        AgentsIndexOutcome::Drift(r) => (
            r,
            Some((
                ExitCode::from(1),
                "AGENTS.md how index is out of date".to_owned(),
            )),
        ),
        AgentsIndexOutcome::Incomplete(r) => {
            let count = r.corrupt_files.len();
            (
                r,
                Some((
                    ExitCode::from(1),
                    format!("cannot build agents index: {count} corrupt file(s)"),
                )),
            )
        }
    };
    match parsed.format {
        StatusFormat::Plain => write_stdout(&render_agents_index_plain(&report))?,
        StatusFormat::Json => {
            let text = serde_json::to_string(&report)
                .map_err(|err| (ExitCode::from(1), format!("json error: {err}")))?;
            write_stdout(&format!("{text}\n"))?;
        }
    }
    if let Some(err) = exit_err {
        return Err(err);
    }
    Ok(())
}

fn parse_agents_index_args(args: &[String]) -> CliResult<Parsed<AgentsIndexCliArgs>> {
    let mut parsed = AgentsIndexCliArgs {
        repo: None,
        data_dir: None,
        external_repo: None,
        write: false,
        check: false,
        format: StatusFormat::Plain,
    };
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        let (flag, inline) = split_flag_inline(arg);
        match flag {
            "--help" | "-h" => {
                reject_inline_value(flag, inline)?;
                return Ok(Parsed::Help);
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
            "--external-repo" => {
                parsed.external_repo = Some(PathBuf::from(next_checked_arg_inline(
                    args,
                    &mut i,
                    inline,
                    "--external-repo",
                    false,
                )?));
            }
            "--write" => {
                reject_inline_value(flag, inline)?;
                parsed.write = true;
            }
            "--check" => {
                reject_inline_value(flag, inline)?;
                parsed.check = true;
            }
            "--format" => {
                parsed.format = parse_plain_json_format(
                    next_checked_arg_inline(args, &mut i, inline, "--format", false)?,
                    "agents-index",
                )?;
            }
            other => {
                return Err(unknown_arg_err("agents-index", other));
            }
        }
        i += 1;
    }
    Ok(Parsed::Value(parsed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use passdown::handover::{HandoverItem, HandoverReport, NoteLayer};

    #[test]
    fn partial_handover_excludes_rollback_skipped_from_events_and_stderr_written() {
        let mk = |layer: NoteLayer, id: &str| HandoverItem {
            layer,
            id: id.to_owned(),
            label: "why".to_owned(),
            status: "active".to_owned(),
            relative_path: format!("notes/{id}.md"),
            file_sha256: "deadbeef01234567".to_owned(),
            new_status: "active".to_owned(),
        };
        let skipped = mk(NoteLayer::Private, "n0");
        let written = mk(NoteLayer::Repo, "n1");
        let unwritten = mk(NoteLayer::External, "n2");
        let report = HandoverReport {
            status: "partial".to_owned(),
            action: "transfer".to_owned(),
            from: "alice".to_owned(),
            to: Some("bob".to_owned()),
            layers_scanned: vec![NoteLayer::Private, NoteLayer::Repo, NoteLayer::External],
            matched_count: 3,
            updated_count: 1,
            digest: Some("abcd".to_owned()),
            notes: vec![skipped.clone(), written.clone(), unwritten.clone()],
            corrupt_files: Vec::new(),
            written_notes: vec![written],
            rollback_skipped_notes: vec![skipped],
            unwritten_notes: vec![unwritten],
            partial_error: Some("partial".to_owned()),
        };
        assert_eq!(
            format_partial_handover_stderr(&report),
            "handover partially applied: 1 written, 1 rollback skipped, 1 unwritten"
        );
        let logged: Vec<&str> = handover_logged_items(&report)
            .into_iter()
            .map(|item| item.id.as_str())
            .collect();
        assert_eq!(logged, vec!["n1"]);
    }
}
