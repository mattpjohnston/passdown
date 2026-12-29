use super::{
    current_utc_date, load_hooks_seen_markers, next_checked_arg_inline, parse_date_arg,
    parse_plain_json_format, project_err, reject_inline_value, require_project, resolve_data_root,
    resolve_repo_dir, split_flag_inline, store_err, unknown_arg_err, usage_err,
    write_stderr_warning, write_stdout, CliResult, Parsed, StatusFormat,
};
use crate::print_subcommand_help;
use passdown::guards::load_guard_stats;
use passdown::hooks::{
    codex_hook_trust_guidance, inspect_hooks_file, AgentKind, HookFileDiagnostic,
};
use passdown::note::{CalendarDate, Status};
use passdown::open_hub::{
    format_guard_review_warning, guards_needing_review, write_hub_html_with_guards,
    GuardNeedingReview, HubOptions,
};
use passdown::project::{load_project, ProjectPaths, RepoInfo};
use passdown::sanitize::sanitize_single_line_capped;
use passdown::secrets::sanitize_or_redact_secret;
use passdown::self_test::{
    format_self_test_json, format_self_test_plain, run_self_test, SelfTestFormat,
};
use passdown::store::{extra_notes_dirs, EventKind, EventLog, EventSummary, NoteStore};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

// ---------------------------------------------------------------------------
// 8. passdown status
// ---------------------------------------------------------------------------

struct StatusArgs {
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    format: StatusFormat,
}

pub(crate) fn run_status(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_status_args(args)? else {
        return print_subcommand_help("status");
    };
    let repo_dir = resolve_repo_dir(parsed.repo.as_deref())?;
    let data_dir = resolve_data_root(parsed.data_dir.as_deref())?;

    let Some((repo, cfg, paths)) =
        load_project(&repo_dir, &data_dir).map_err(|err| project_err(&err))?
    else {
        return render_uninitialized_status(parsed.format);
    };

    let store = NoteStore::new(paths.notes_dir.clone(), paths.state_dir.clone());
    let extra_dirs = extra_notes_dirs(&repo.worktree_root, cfg.external_notes_dir.as_deref());
    let report = store
        .load_all_layered(&extra_dirs)
        .map_err(|err| (ExitCode::from(1), err.to_string()))?;

    let mut active = 0usize;
    let mut wrong = 0usize;
    let mut withdrawn = 0usize;
    for note in &report.notes {
        match note.header.status {
            Status::Active => active += 1,
            Status::Wrong => wrong += 1,
            Status::Withdrawn => withdrawn += 1,
        }
    }

    let event_log = EventLog::new(paths.state_dir.join("events.jsonl"));
    let (mut events, event_log_error) = match event_log.summarize() {
        Ok(summary) => (summary, None),
        Err(err) => (
            EventSummary::default(),
            Some(sanitize_single_line_capped(&err.to_string(), 200)),
        ),
    };
    events.recent_hook_without_save = events.recent_hook_without_save && report.notes.is_empty();

    let (guards_review, guard_stats_error) = load_guards_for_status(&paths.state_dir);

    let mut warnings = collect_status_warnings(
        &events,
        event_log_error.as_deref(),
        guard_stats_error.as_deref(),
        &guards_review,
        &paths.state_dir,
    );
    let hook_diags = collect_hook_diagnostics(
        &repo.worktree_root,
        &paths.state_dir,
        &event_log,
        &mut warnings,
    );

    match parsed.format {
        StatusFormat::Json => {
            let corrupt_entries: Vec<Value> = report
                .corrupt
                .iter()
                .map(|c| {
                    json!({
                        "file_name": sanitize_single_line_capped(&c.file_name, 120),
                        "error": sanitize_single_line_capped(&c.error, 200),
                    })
                })
                .collect();
            let payload = json!({
                "initialized": true,
                "project_id": repo.project_id,
                "branch": repo
                    .branch
                    .as_deref()
                    .map(|b| sanitize_or_redact_secret("branch", b, 160, "[redacted]")),
                "notes_dir": paths.notes_dir.display().to_string(),
                "notes": {
                    "total": report.notes.len(),
                    "active": active,
                    "wrong": wrong,
                    "withdrawn": withdrawn,
                },
                "corrupt_count": corrupt_entries.len(),
                "corrupt_files": corrupt_entries,
                "events": events,
                "guards_needing_review": guards_review,
                "hooks": hook_diags.to_json(),
                "warnings": warnings,
            });
            write_stdout(&format!("{payload}\n"))
        }
        StatusFormat::Plain => render_plain_status(&PlainStatusContext {
            repo: &repo,
            paths: &paths,
            counts: (report.notes.len(), active, wrong, withdrawn),
            corrupt: &report.corrupt,
            events: &events,
            guards_review: &guards_review,
            hook_diags: &hook_diags,
            warnings: &warnings,
        }),
    }
}

struct RepoHookDiagnostics {
    claude: HookFileDiagnostic,
    claude_hook_seen: usize,
    claude_last_seen_unix: Option<u64>,
    agy: HookFileDiagnostic,
    agy_hook_seen: usize,
    agy_last_seen_unix: Option<u64>,
    codex: HookFileDiagnostic,
    codex_hook_seen: usize,
    codex_last_seen_unix: Option<u64>,
    codex_needs_trust_approval: bool,
}

impl RepoHookDiagnostics {
    fn to_json(&self) -> Value {
        json!({
            "claude": {
                "path": self.claude.path,
                "exists": self.claude.exists,
                "installed": self.claude.installed,
                "events": self.claude.events,
                "missing_binaries": self.claude.missing_binaries,
                "hook_seen_count": self.claude_hook_seen,
                "last_seen_unix": self.claude_last_seen_unix,
                "parse_error": self.claude.parse_error,
            },
            "agy": {
                "path": self.agy.path,
                "exists": self.agy.exists,
                "installed": self.agy.installed,
                "events": self.agy.events,
                "missing_binaries": self.agy.missing_binaries,
                "hook_seen_count": self.agy_hook_seen,
                "last_seen_unix": self.agy_last_seen_unix,
                "parse_error": self.agy.parse_error,
            },
            "codex": {
                "path": self.codex.path,
                "exists": self.codex.exists,
                "installed": self.codex.installed,
                "events": self.codex.events,
                "missing_binaries": self.codex.missing_binaries,
                "hook_seen_count": self.codex_hook_seen,
                "last_seen_unix": self.codex_last_seen_unix,
                "needs_trust_approval": self.codex_needs_trust_approval,
                "parse_error": self.codex.parse_error,
            },
        })
    }
}

fn load_guards_for_status(state_dir: &Path) -> (Vec<GuardNeedingReview>, Option<String>) {
    match load_guard_stats(state_dir) {
        Ok(stats) => (guards_needing_review(&stats), None),
        Err(err) => (
            Vec::new(),
            Some(sanitize_or_redact_secret(
                "error",
                &err.to_string(),
                200,
                "error redacted (secret detected)",
            )),
        ),
    }
}

fn collect_status_warnings(
    events: &EventSummary,
    event_log_error: Option<&str>,
    guard_stats_error: Option<&str>,
    guards_review: &[GuardNeedingReview],
    state_dir: &Path,
) -> Vec<String> {
    let mut warnings = Vec::new();
    if events.recent_hook_without_save {
        warnings.push(
            "Hooks have fired for this repository, but no notes have been saved yet. Run `passdown keep` to record a note."
                .to_owned(),
        );
    }
    if events.corrupt_lines > 0 {
        warnings.push(format!(
            "Skipped {} corrupt line(s) in event log.",
            events.corrupt_lines
        ));
    }
    if let Some(err) = event_log_error {
        warnings.push(format!("Could not read event log: {err}"));
    }
    if let Some(err) = guard_stats_error {
        warnings.push(format!("Could not read guard stats: {err}"));
    }
    for guard in guards_review {
        warnings.push(format_guard_review_warning(guard));
    }
    if state_dir.join("events.jsonl.corrupt").exists() {
        warnings.push(
            "Corrupt event log lines were preserved in events.jsonl.corrupt. Delete that file to dismiss this warning."
                .to_owned(),
        );
    }
    if state_dir.join("deliveries.json.corrupt").exists() {
        warnings.push(
            "A corrupt deliveries.json was moved aside to deliveries.json.corrupt; delivery state reset. Delete that file to dismiss this warning."
                .to_owned(),
        );
    }
    warnings
}

fn collect_hook_diagnostics(
    repo_root: &Path,
    state_dir: &Path,
    event_log: &EventLog,
    warnings: &mut Vec<String>,
) -> RepoHookDiagnostics {
    let claude = inspect_hooks_file(AgentKind::Claude, repo_root, ".claude/settings.json");
    let agy = inspect_hooks_file(AgentKind::Agy, repo_root, ".agents/hooks.json");
    let codex = inspect_hooks_file(AgentKind::Codex, repo_root, ".codex/hooks.json");
    let seen_markers = load_hooks_seen_markers(state_dir);

    let (mut claude_seen, mut agy_seen, mut codex_seen) = (0usize, 0usize, 0usize);
    if let Ok(entries) = event_log.read_all() {
        for entry in entries {
            if entry.kind != EventKind::HookSeen {
                continue;
            }
            match entry.agent.as_deref() {
                Some("claude") => claude_seen += 1,
                Some("agy") => agy_seen += 1,
                Some("codex") => codex_seen += 1,
                _ => {}
            }
        }
    }

    for (agent_name, diag) in [("claude", &claude), ("agy", &agy), ("codex", &codex)] {
        if let Some(err) = &diag.parse_error {
            warnings.push(format!(
                "Could not parse {agent_name} hook config ({}): {err}",
                diag.path
            ));
        }
        for bin in &diag.missing_binaries {
            warnings.push(format!(
                "Passdown hook for {agent_name} ({}) references missing binary: {bin}",
                diag.path
            ));
        }
    }

    let codex_seen_ever = codex_seen > 0 || seen_markers.contains_key("codex");
    let codex_needs_trust_approval = codex.installed && !codex_seen_ever;
    if codex_needs_trust_approval {
        let root_display = repo_root.display().to_string();
        warnings.push(format!(
            "Codex hooks are installed in .codex/hooks.json, but zero Codex hook_seen events have been recorded. {}",
            codex_hook_trust_guidance(&root_display)
        ));
    }

    RepoHookDiagnostics {
        claude,
        claude_hook_seen: claude_seen,
        claude_last_seen_unix: seen_markers.get("claude").copied(),
        agy,
        agy_hook_seen: agy_seen,
        agy_last_seen_unix: seen_markers.get("agy").copied(),
        codex,
        codex_hook_seen: codex_seen,
        codex_last_seen_unix: seen_markers.get("codex").copied(),
        codex_needs_trust_approval,
    }
}

fn render_uninitialized_status(format: StatusFormat) -> CliResult<()> {
    let msg = "Passdown is not turned on for this repository. Run `passdown init`.";
    match format {
        StatusFormat::Json => {
            let payload = json!({
                "initialized": false,
                "message": msg,
            });
            write_stdout(&format!("{payload}\n"))
        }
        StatusFormat::Plain => write_stdout(&format!("{msg}\n")),
    }
}

struct PlainStatusContext<'a> {
    repo: &'a RepoInfo,
    paths: &'a ProjectPaths,
    counts: (usize, usize, usize, usize),
    corrupt: &'a [passdown::store::CorruptNote],
    events: &'a EventSummary,
    guards_review: &'a [GuardNeedingReview],
    hook_diags: &'a RepoHookDiagnostics,
    warnings: &'a [String],
}

fn render_plain_status(ctx: &PlainStatusContext<'_>) -> CliResult<()> {
    let (total, active, wrong, withdrawn) = ctx.counts;
    let events = ctx.events;
    let branch_display = ctx.repo.branch.as_deref().map_or_else(
        || "(detached)".to_owned(),
        |b| sanitize_or_redact_secret("branch", b, 160, "[redacted]"),
    );
    let mut out = String::new();
    let _ = writeln!(out, "Project: {}", ctx.repo.project_id);
    let _ = writeln!(out, "Branch: {branch_display}");
    let _ = writeln!(out, "Notes directory: {}", ctx.paths.notes_dir.display());
    let _ = writeln!(
        out,
        "Notes: {total} total ({active} active, {wrong} wrong, {withdrawn} withdrawn)"
    );
    if ctx.corrupt.is_empty() {
        if total == 0 {
            out.push_str("Store: empty (0 notes, 0 corrupt files)\n");
        } else {
            out.push_str("Corrupt files: 0\n");
        }
    } else {
        let _ = writeln!(out, "Corrupt files: {}", ctx.corrupt.len());
        for item in ctx.corrupt {
            let name = sanitize_single_line_capped(&item.file_name, 120);
            let err = sanitize_single_line_capped(&item.error, 200);
            let _ = writeln!(out, "- {name}: {err}");
        }
    }
    let _ = writeln!(
        out,
        "Events: {} total (saved={}, shown={}, manual_show={}, pointers_emitted={}, pointers_without_show={}, drift_pointers_only={}, silent={}, skipped={}, wrong={}, withdrawn={}, hook_seen={}, error={})",
        events.total,
        events.saved,
        events.shown,
        events.manual_show,
        events.pointers_emitted,
        events.pointers_without_show,
        events.drift_pointers_only,
        events.silent,
        events.skipped,
        events.wrong,
        events.withdrawn,
        events.hook_seen,
        events.error,
    );
    write_count_map_line(&mut out, "Silence reasons", &events.silent_reasons);
    write_count_map_line(&mut out, "Tool classes", &events.by_tool_class);
    write_count_map_line(&mut out, "Match sources", &events.by_match_source);
    write_count_map_line(&mut out, "Hold-once skips", &events.hold_skip_reasons);
    if events.corrupt_lines > 0 {
        let _ = writeln!(out, "Corrupt event log lines: {}", events.corrupt_lines);
    }
    let _ = writeln!(out, "Guards needing review: {}", ctx.guards_review.len());
    for guard in ctx.guards_review {
        let _ = writeln!(
            out,
            "- {} (overridden={}, accepted={}, fired={})",
            guard.id, guard.overridden, guard.accepted, guard.fired
        );
    }
    out.push_str("Hooks:\n");
    for (name, diag, seen) in [
        (
            "claude",
            &ctx.hook_diags.claude,
            ctx.hook_diags.claude_hook_seen,
        ),
        ("agy", &ctx.hook_diags.agy, ctx.hook_diags.agy_hook_seen),
        (
            "codex",
            &ctx.hook_diags.codex,
            ctx.hook_diags.codex_hook_seen,
        ),
    ] {
        let state = if let Some(err) = &diag.parse_error {
            format!("parse error ({err})")
        } else if diag.installed {
            format!("installed [{}] (hook_seen={seen})", diag.events.join(", "))
        } else if diag.exists {
            "not installed".to_owned()
        } else {
            "config absent".to_owned()
        };
        let _ = writeln!(out, "- {name} ({}): {state}", diag.path);
        if !diag.missing_binaries.is_empty() {
            let _ = writeln!(
                out,
                "  Missing binary: {}",
                diag.missing_binaries.join(", ")
            );
        }
    }
    for warning in ctx.warnings {
        let _ = writeln!(out, "Warning: {warning}");
    }
    write_stdout(&out)
}

fn write_count_map_line(out: &mut String, label: &str, counts: &BTreeMap<String, usize>) {
    if counts.is_empty() {
        return;
    }
    let items: Vec<String> = counts
        .iter()
        .map(|(key, count)| format!("{key}={count}"))
        .collect();
    let _ = writeln!(out, "{label}: {}", items.join(", "));
}

fn parse_status_args(args: &[String]) -> CliResult<Parsed<StatusArgs>> {
    let mut parsed = StatusArgs {
        repo: None,
        data_dir: None,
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
            "--format" => {
                parsed.format = parse_plain_json_format(
                    next_checked_arg_inline(args, &mut i, inline, "--format", false)?,
                    "status",
                )?;
            }
            other => {
                return Err(unknown_arg_err("status", other));
            }
        }
        i += 1;
    }
    Ok(Parsed::Value(parsed))
}

// ---------------------------------------------------------------------------
// 12. passdown open
// ---------------------------------------------------------------------------

struct OpenArgs {
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    output: Option<PathBuf>,
    today: Option<CalendarDate>,
}

pub(crate) fn run_open(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_open_args(args)? else {
        return print_subcommand_help("open");
    };
    let repo_dir = resolve_repo_dir(parsed.repo.as_deref())?;
    let data_dir = resolve_data_root(parsed.data_dir.as_deref())?;
    let (repo, cfg, paths) = require_project(&repo_dir, &data_dir)?;
    let today = match parsed.today {
        Some(date) => date,
        None => current_utc_date()?,
    };

    let store = NoteStore::new(paths.notes_dir, paths.state_dir.clone());
    let extra_dirs = extra_notes_dirs(&repo.worktree_root, cfg.external_notes_dir.as_deref());
    let report = store
        .load_all_layered(&extra_dirs)
        .map_err(|err| (ExitCode::from(1), err.to_string()))?;

    let event_log = EventLog::new(paths.state_dir.join("events.jsonl"));
    let (events, mut event_summary) = match event_log.read_all_with_summary() {
        Ok(pair) => pair,
        Err(err) => {
            write_stderr_warning(&format!("could not read event log: {err}"));
            (Vec::new(), EventSummary::default())
        }
    };
    event_summary.recent_hook_without_save =
        event_summary.recent_hook_without_save && report.notes.is_empty();

    let guard_stats = match load_guard_stats(&paths.state_dir) {
        Ok(stats) => Some(stats),
        Err(err) => {
            let safe_err = sanitize_or_redact_secret(
                "error",
                &err.to_string(),
                200,
                "error redacted (secret detected)",
            );
            write_stderr_warning(&format!("could not read guard stats: {safe_err}"));
            None
        }
    };

    let output_path = parsed
        .output
        .unwrap_or_else(|| paths.state_dir.join("hub.html"));
    let opts = HubOptions {
        repo: &repo,
        notes: &report.notes,
        corrupt: &report.corrupt,
        events: &events,
        event_summary: &event_summary,
        today,
    };
    write_hub_html_with_guards(&output_path, &opts, guard_stats.as_ref())
        .map_err(|e| store_err(&e))?;
    write_stdout(&format!("{}\n", output_path.display()))
}

fn parse_open_args(args: &[String]) -> CliResult<Parsed<OpenArgs>> {
    let mut parsed = OpenArgs {
        repo: None,
        data_dir: None,
        output: None,
        today: None,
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
            "--output" => {
                parsed.output = Some(PathBuf::from(next_checked_arg_inline(
                    args, &mut i, inline, "--output", false,
                )?));
            }
            "--today" => {
                parsed.today = Some(parse_date_arg(next_checked_arg_inline(
                    args, &mut i, inline, "--today", false,
                )?)?);
            }
            "--no-open" => {
                reject_inline_value(flag, inline)?;
            }
            other => {
                return Err(unknown_arg_err("open", other));
            }
        }
        i += 1;
    }
    Ok(Parsed::Value(parsed))
}

// ---------------------------------------------------------------------------
// passdown self-test
// ---------------------------------------------------------------------------

pub(crate) fn run_self_test_cmd(args: &[String]) -> CliResult<()> {
    let Parsed::Value(format) = parse_self_test_args(args)? else {
        return print_subcommand_help("self-test");
    };
    let report = run_self_test();
    let rendered = match format {
        SelfTestFormat::Plain => format_self_test_plain(&report),
        SelfTestFormat::Json => {
            let text = format_self_test_json(&report)
                .map_err(|err| (ExitCode::from(1), format!("json error: {err}")))?;
            format!("{text}\n")
        }
    };
    write_stdout(&rendered)?;
    if !report.passed {
        return Err((
            ExitCode::from(1),
            format!(
                "{} of {} self-test check(s) failed (isolated={}, temp_dir_cleaned={})",
                report.failed_count,
                report.checks.len(),
                report.isolated,
                report.temp_dir_cleaned
            ),
        ));
    }
    Ok(())
}

fn parse_self_test_args(args: &[String]) -> CliResult<Parsed<SelfTestFormat>> {
    let mut format = SelfTestFormat::Plain;
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        let (flag, inline) = split_flag_inline(arg);
        match flag {
            "--help" | "-h" => {
                reject_inline_value(flag, inline)?;
                return Ok(Parsed::Help);
            }
            "--format" => {
                let raw = next_checked_arg_inline(args, &mut i, inline, "--format", false)?;
                format = match raw {
                    "plain" => SelfTestFormat::Plain,
                    "json" => SelfTestFormat::Json,
                    other => {
                        return Err(usage_err(format!(
                            "invalid --format {:?}; expected plain or json",
                            sanitize_or_redact_secret("format", other, 80, "[redacted]")
                        )));
                    }
                };
            }
            other => {
                return Err(unknown_arg_err("self-test", other));
            }
        }
        i += 1;
    }
    Ok(Parsed::Value(format))
}
