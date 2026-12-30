use std::fmt::Write as _;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use passdown::draft::{
    approve_draft, dismiss_draft, list_drafts, load_draft, stage_draft, ApproveAction,
    ApproveOutcome, DismissOutcome, DraftError, DraftId, DraftStatus, ProposalEnvelope,
    StageOutcome, MAX_DRAFT_BYTES,
};
use passdown::note::CalendarDate;
use passdown::read_bounded;
use passdown::sanitize::{sanitize_single_line_capped, sanitize_text};
use passdown::secrets::sanitize_or_redact_secret;
use passdown::store::{extra_notes_dirs, EventEntry, EventKind, EventLog, NoteStore};
use passdown::HookInputError;
use serde_json::json;

use super::{
    current_unix_secs, current_utc_date, io_err, log_event_best_effort, next_checked_arg_inline,
    parse_date_arg, parse_plain_json_format, reject_inline_value, require_project,
    resolve_data_root, resolve_repo_dir, split_flag_inline, unknown_arg_err, usage_err,
    write_stdout, CliError, CliResult, Parsed, StatusFormat,
};
use crate::print_subcommand_help;

const DRAFT_USAGE_ADD: &str = "Usage: passdown draft add --json <path|-> [--repo <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>] [--format plain|json]\n";
const DRAFT_USAGE_LIST: &str = "Usage: passdown draft list [--status pending|approved|dismissed|all] [--repo <dir>] [--data-dir <dir>] [--format plain|json]\n";
const DRAFT_USAGE_SHOW: &str = "Usage: passdown draft show [--repo <dir>] [--data-dir <dir>] [--format plain|json] [--] <draft_id>\n";
const DRAFT_USAGE_APPROVE: &str = "Usage: passdown draft approve [--repo <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>] [--format plain|json] [--] <draft_id>\n";
const DRAFT_USAGE_DISMISS: &str = "Usage: passdown draft dismiss [--repo <dir>] [--data-dir <dir>] [--format plain|json] [--] <draft_id>\n";

pub(crate) fn print_draft_help() -> CliResult<()> {
    let mut out =
        String::from("Usage: passdown draft <add|list|show|approve|dismiss> [options]\n\n");
    for line in [
        DRAFT_USAGE_ADD,
        DRAFT_USAGE_LIST,
        DRAFT_USAGE_SHOW,
        DRAFT_USAGE_APPROVE,
        DRAFT_USAGE_DISMISS,
    ] {
        out.push_str(line);
    }
    write_stdout(&out)
}

pub(crate) fn run_draft(args: &[String]) -> CliResult<()> {
    match args {
        [flag] if matches!(flag.as_str(), "--help" | "-h" | "help") => {
            print_subcommand_help("draft")
        }
        [help, sub] if help == "help" => print_draft_subcommand_help(sub),
        [sub, rest @ ..] => match sub.as_str() {
            "add" => run_draft_add(rest),
            "list" => run_draft_list(rest),
            "show" => run_draft_show(rest),
            "approve" => run_draft_approve(rest),
            "dismiss" => run_draft_dismiss(rest),
            other => Err(usage_err(format!(
                "unknown `draft` subcommand {:?}; expected add, list, show, approve, or dismiss",
                sanitize_or_redact_secret("subcommand", other, 80, "[redacted]")
            ))),
        },
        [] => Err(usage_err(
            "missing `draft` subcommand; expected add, list, show, approve, or dismiss",
        )),
    }
}

fn print_draft_subcommand_help(sub: &str) -> CliResult<()> {
    let text = match sub {
        "add" => DRAFT_USAGE_ADD,
        "list" => DRAFT_USAGE_LIST,
        "show" => DRAFT_USAGE_SHOW,
        "approve" => DRAFT_USAGE_APPROVE,
        "dismiss" => DRAFT_USAGE_DISMISS,
        other => {
            return Err(usage_err(format!(
                "unknown `draft` subcommand {:?}; expected add, list, show, approve, or dismiss",
                sanitize_or_redact_secret("subcommand", other, 80, "[redacted]")
            )));
        }
    };
    write_stdout(text)
}

fn draft_err(err: &DraftError) -> CliError {
    match err {
        DraftError::Io(_)
        | DraftError::Store(
            passdown::store::StoreError::Io(_) | passdown::store::StoreError::LockTimeout { .. },
        ) => io_err(err.to_string()),
        _ => usage_err(err.to_string()),
    }
}

// ---------------------------------------------------------------------------
// draft add
// ---------------------------------------------------------------------------

struct DraftAddArgs {
    json_path: Option<String>,
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    today: Option<CalendarDate>,
    format: StatusFormat,
}

fn run_draft_add(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_draft_add_args(args)? else {
        return write_stdout(DRAFT_USAGE_ADD);
    };
    let json_source = parsed
        .json_path
        .as_deref()
        .ok_or_else(|| usage_err("missing required --json <path|->"))?;
    let raw_bytes = read_draft_json_input(json_source)?;
    let repo_dir = resolve_repo_dir(parsed.repo.as_deref())?;
    let data_dir = resolve_data_root(parsed.data_dir.as_deref())?;
    let (repo, cfg, paths) = require_project(&repo_dir, &data_dir)?;
    let today = match parsed.today {
        Some(date) => date,
        None => current_utc_date()?,
    };
    let extra_dirs = extra_notes_dirs(&repo.worktree_root, cfg.external_notes_dir.as_deref());
    let event_log = EventLog::new(paths.state_dir.join("events.jsonl"));
    let store = NoteStore::new(paths.notes_dir, paths.state_dir);

    let outcome = stage_draft(
        &repo.worktree_root,
        &paths.project_id,
        &store,
        &extra_dirs,
        &raw_bytes,
        today,
    )
    .map_err(|err| {
        if let DraftError::SensitiveContent(ref summary) = err {
            log_event_best_effort(
                &event_log,
                EventEntry::new(
                    current_unix_secs(),
                    EventKind::Skipped,
                    None,
                    None,
                    Some("draft".to_owned()),
                    format!("blocked sensitive draft: {summary}"),
                ),
            );
        }
        draft_err(&err)
    })?;

    emit_stage_outcome(&outcome, parsed.format)
}

fn parse_draft_add_args(args: &[String]) -> CliResult<Parsed<DraftAddArgs>> {
    let mut parsed = DraftAddArgs {
        json_path: None,
        repo: None,
        data_dir: None,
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
            "--json" => {
                parsed.json_path =
                    Some(next_checked_arg_inline(args, &mut i, inline, "--json", true)?.to_owned());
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
                    "draft add",
                )?;
            }
            other => return Err(unknown_arg_err("draft add", other)),
        }
        i += 1;
    }
    Ok(Parsed::Value(parsed))
}

fn read_draft_json_input(source: &str) -> CliResult<Vec<u8>> {
    if source == "-" {
        return read_bounded(io::stdin().lock(), MAX_DRAFT_BYTES).map_err(|err| match err {
            HookInputError::PayloadTooLarge { max_bytes } => usage_err(format!(
                "draft JSON stdin exceeds maximum size of {max_bytes} bytes"
            )),
            other => io_err(format!("failed to read draft JSON from stdin: {other}")),
        });
    }
    let path = Path::new(source);
    let display = sanitize_or_redact_secret("path", source, 160, "[redacted]");
    let file = File::open(path)
        .map_err(|err| io_err(format!("failed to open draft JSON {display}: {err}")))?;
    read_bounded(file, MAX_DRAFT_BYTES).map_err(|err| match err {
        HookInputError::PayloadTooLarge { max_bytes } => usage_err(format!(
            "draft JSON {display} exceeds maximum size of {max_bytes} bytes"
        )),
        other => io_err(format!("failed to read draft JSON {display}: {other}")),
    })
}

fn emit_stage_outcome(outcome: &StageOutcome, format: StatusFormat) -> CliResult<()> {
    let (label, draft) = match outcome {
        StageOutcome::Staged(d) => ("staged", d),
        StageOutcome::UpdatedPending(d) => ("updated_pending", d),
        StageOutcome::SkippedAlreadyTriaged(d) => ("skipped_already_triaged", d),
    };
    match format {
        StatusFormat::Json => {
            let payload = json!({
                "outcome": label,
                "draft": draft,
            });
            write_json_line(&payload)
        }
        StatusFormat::Plain => match outcome {
            StageOutcome::Staged(d) => write_stdout(&format!(
                "Staged draft {} ({}, status={}, trust_tier={}).\n",
                d.draft_id,
                d.proposal_kind.as_str(),
                d.status.as_str(),
                d.trust_tier.as_str()
            )),
            StageOutcome::UpdatedPending(d) => write_stdout(&format!(
                "Updated pending draft {} ({}, status={}, trust_tier={}).\n",
                d.draft_id,
                d.proposal_kind.as_str(),
                d.status.as_str(),
                d.trust_tier.as_str()
            )),
            StageOutcome::SkippedAlreadyTriaged(d) => write_stdout(&format!(
                "Skipped draft {} (already {}).\n",
                d.draft_id,
                d.status.as_str()
            )),
        },
    }
}

// ---------------------------------------------------------------------------
// draft list
// ---------------------------------------------------------------------------

struct DraftListArgs {
    status_filter: Option<DraftStatus>,
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    format: StatusFormat,
}

fn run_draft_list(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_draft_list_args(args)? else {
        return write_stdout(DRAFT_USAGE_LIST);
    };
    let repo_dir = resolve_repo_dir(parsed.repo.as_deref())?;
    let data_dir = resolve_data_root(parsed.data_dir.as_deref())?;
    let (_repo, _cfg, paths) = require_project(&repo_dir, &data_dir)?;
    let report = list_drafts(&paths.state_dir, parsed.status_filter).map_err(|e| draft_err(&e))?;
    match parsed.format {
        StatusFormat::Json => write_json_line(&report),
        StatusFormat::Plain => {
            if report.drafts.is_empty() && report.corrupt.is_empty() {
                return write_stdout("No drafts found.\n");
            }
            let mut out = String::new();
            for d in &report.drafts {
                let origin_type = sanitize_single_line_capped(&d.provenance.origin_type, 40);
                let origin_ref = sanitize_single_line_capped(&d.provenance.origin_ref, 80);
                let _ = writeln!(
                    out,
                    "{}\t{}\t{}\t{}\t{}:{}",
                    d.draft_id,
                    d.status.as_str(),
                    d.proposal_kind.as_str(),
                    sanitize_single_line_capped(&d.note.id, 64),
                    origin_type,
                    origin_ref
                );
            }
            for bad in &report.corrupt {
                let _ = writeln!(
                    out,
                    "CORRUPT\t{}\t{}",
                    sanitize_single_line_capped(&bad.file_name, 80),
                    sanitize_single_line_capped(&bad.error, 200)
                );
            }
            write_stdout(&out)
        }
    }
}

fn parse_draft_list_args(args: &[String]) -> CliResult<Parsed<DraftListArgs>> {
    let mut parsed = DraftListArgs {
        status_filter: None,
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
            "--status" => {
                let raw = next_checked_arg_inline(args, &mut i, inline, "--status", false)?;
                parsed.status_filter = parse_status_filter(raw)?;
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
                    "draft list",
                )?;
            }
            other => return Err(unknown_arg_err("draft list", other)),
        }
        i += 1;
    }
    Ok(Parsed::Value(parsed))
}

fn parse_status_filter(raw: &str) -> CliResult<Option<DraftStatus>> {
    match raw {
        "pending" => Ok(Some(DraftStatus::Pending)),
        "approved" => Ok(Some(DraftStatus::Approved)),
        "dismissed" => Ok(Some(DraftStatus::Dismissed)),
        "all" => Ok(None),
        other => Err(usage_err(format!(
            "invalid --status {:?}; expected pending, approved, dismissed, or all",
            sanitize_or_redact_secret("status", other, 80, "[redacted]")
        ))),
    }
}

// ---------------------------------------------------------------------------
// draft show / draft approve / draft dismiss
// ---------------------------------------------------------------------------

struct DraftIdArgs {
    draft_id: Option<String>,
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    today: Option<CalendarDate>,
    format: StatusFormat,
}

fn run_draft_show(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_draft_id_args(args, "draft show", false)? else {
        return write_stdout(DRAFT_USAGE_SHOW);
    };
    let raw_id = parsed
        .draft_id
        .as_deref()
        .ok_or_else(|| usage_err(DRAFT_USAGE_SHOW.trim()))?;
    let _ = DraftId::parse(raw_id).map_err(|e| draft_err(&e))?;
    let repo_dir = resolve_repo_dir(parsed.repo.as_deref())?;
    let data_dir = resolve_data_root(parsed.data_dir.as_deref())?;
    let (_repo, _cfg, paths) = require_project(&repo_dir, &data_dir)?;
    let draft = load_draft(&paths.state_dir, raw_id).map_err(|e| draft_err(&e))?;
    match parsed.format {
        StatusFormat::Json => write_json_line(&draft),
        StatusFormat::Plain => write_stdout(&render_draft_plain(&draft)),
    }
}

fn run_draft_approve(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_draft_id_args(args, "draft approve", true)? else {
        return write_stdout(DRAFT_USAGE_APPROVE);
    };
    let raw_id = parsed
        .draft_id
        .as_deref()
        .ok_or_else(|| usage_err(DRAFT_USAGE_APPROVE.trim()))?;
    let _ = DraftId::parse(raw_id).map_err(|e| draft_err(&e))?;
    let repo_dir = resolve_repo_dir(parsed.repo.as_deref())?;
    let data_dir = resolve_data_root(parsed.data_dir.as_deref())?;
    let (repo, cfg, paths) = require_project(&repo_dir, &data_dir)?;
    let today = match parsed.today {
        Some(date) => date,
        None => current_utc_date()?,
    };
    let extra_dirs = extra_notes_dirs(&repo.worktree_root, cfg.external_notes_dir.as_deref());
    let event_log = EventLog::new(paths.state_dir.join("events.jsonl"));
    let store = NoteStore::new(paths.notes_dir, paths.state_dir);

    let outcome: ApproveOutcome =
        approve_draft(&repo.worktree_root, &store, &extra_dirs, raw_id, today)
            .map_err(|e| draft_err(&e))?;

    let (ev_kind, msg) = match outcome.action {
        ApproveAction::Saved => (
            EventKind::Saved,
            format!(
                "approved draft {} (saved note {})",
                outcome.draft.draft_id,
                outcome.applied_note_id.as_str()
            ),
        ),
        ApproveAction::Replaced => (
            EventKind::Saved,
            format!(
                "approved draft {} (replaced note {})",
                outcome.draft.draft_id,
                outcome.applied_note_id.as_str()
            ),
        ),
        ApproveAction::Withdrawn => (
            EventKind::Withdrawn,
            format!(
                "approved draft {} (withdrew note {})",
                outcome.draft.draft_id,
                outcome.applied_note_id.as_str()
            ),
        ),
    };
    log_event_best_effort(
        &event_log,
        EventEntry::new(
            current_unix_secs(),
            ev_kind,
            Some(outcome.applied_note_id.as_str().to_owned()),
            None,
            Some("draft".to_owned()),
            msg,
        ),
    );

    match parsed.format {
        StatusFormat::Json => {
            let payload = json!({
                "outcome": "approved",
                "applied_note_id": outcome.applied_note_id.as_str(),
                "action": outcome.action.as_str(),
                "draft": outcome.draft,
            });
            write_json_line(&payload)
        }
        StatusFormat::Plain => write_stdout(&format!(
            "Approved draft {} ({} note {}).\n",
            outcome.draft.draft_id,
            outcome.action.as_str(),
            outcome.applied_note_id.as_str()
        )),
    }
}

fn run_draft_dismiss(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_draft_id_args(args, "draft dismiss", false)? else {
        return write_stdout(DRAFT_USAGE_DISMISS);
    };
    let raw_id = parsed
        .draft_id
        .as_deref()
        .ok_or_else(|| usage_err(DRAFT_USAGE_DISMISS.trim()))?;
    let _ = DraftId::parse(raw_id).map_err(|e| draft_err(&e))?;
    let repo_dir = resolve_repo_dir(parsed.repo.as_deref())?;
    let data_dir = resolve_data_root(parsed.data_dir.as_deref())?;
    let (_repo, _cfg, paths) = require_project(&repo_dir, &data_dir)?;
    let outcome = dismiss_draft(&paths.state_dir, raw_id).map_err(|e| draft_err(&e))?;
    let (label, draft) = match &outcome {
        DismissOutcome::Dismissed(d) => ("dismissed", d),
        DismissOutcome::AlreadyDismissed(d) => ("already_dismissed", d),
    };
    match parsed.format {
        StatusFormat::Json => {
            let payload = json!({
                "outcome": label,
                "draft": draft,
            });
            write_json_line(&payload)
        }
        StatusFormat::Plain => match outcome {
            DismissOutcome::Dismissed(d) => {
                write_stdout(&format!("Dismissed draft {}.\n", d.draft_id))
            }
            DismissOutcome::AlreadyDismissed(d) => {
                write_stdout(&format!("Draft {} was already dismissed.\n", d.draft_id))
            }
        },
    }
}

fn parse_draft_id_args(
    args: &[String],
    cmd_name: &str,
    allow_today: bool,
) -> CliResult<Parsed<DraftIdArgs>> {
    let mut parsed = DraftIdArgs {
        draft_id: None,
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
            set_positional_draft_id(&mut parsed.draft_id, arg, cmd_name)?;
            i += 1;
            continue;
        }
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
            "--today" if allow_today => {
                parsed.today = Some(parse_date_arg(next_checked_arg_inline(
                    args, &mut i, inline, "--today", false,
                )?)?);
            }
            "--format" => {
                parsed.format = parse_plain_json_format(
                    next_checked_arg_inline(args, &mut i, inline, "--format", false)?,
                    cmd_name,
                )?;
            }
            other if other.starts_with('-') => return Err(unknown_arg_err(cmd_name, other)),
            other => set_positional_draft_id(&mut parsed.draft_id, other, cmd_name)?,
        }
        i += 1;
    }
    Ok(Parsed::Value(parsed))
}

fn set_positional_draft_id(slot: &mut Option<String>, raw: &str, cmd_name: &str) -> CliResult<()> {
    if slot.is_some() {
        return Err(usage_err(format!(
            "unexpected extra argument for `passdown {cmd_name}`"
        )));
    }
    *slot = Some(raw.to_owned());
    Ok(())
}

fn render_draft_plain(draft: &ProposalEnvelope) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "draft_id: {}",
        sanitize_single_line_capped(&draft.draft_id, 64)
    );
    let _ = writeln!(out, "schema_version: {}", draft.schema_version);
    let _ = writeln!(out, "proposal_kind: {}", draft.proposal_kind.as_str());
    let _ = writeln!(out, "trust_tier: {}", draft.trust_tier.as_str());
    let _ = writeln!(out, "status: {}", draft.status.as_str());
    let _ = writeln!(
        out,
        "created_at_utc: {}",
        sanitize_single_line_capped(&draft.created_at_utc, 40)
    );
    let _ = writeln!(
        out,
        "origin: {}:{}",
        sanitize_single_line_capped(&draft.provenance.origin_type, 80),
        sanitize_single_line_capped(&draft.provenance.origin_ref, 160)
    );
    let _ = writeln!(
        out,
        "why_non_obvious: {}",
        sanitize_single_line_capped(&draft.provenance.why_non_obvious, 240)
    );
    let _ = writeln!(
        out,
        "anchor_source: {}",
        sanitize_single_line_capped(&draft.anchor.source, 200)
    );
    if let Some(symbol) = &draft.anchor.symbol {
        let _ = writeln!(
            out,
            "anchor_symbol: {}",
            sanitize_single_line_capped(symbol, 160)
        );
    }
    if let Some(g) = &draft.grounding {
        let _ = writeln!(
            out,
            "grounding: verified={} verdict={} version={} verified_at={}",
            g.verified,
            sanitize_single_line_capped(&g.verdict, 64),
            sanitize_single_line_capped(&g.passdown_version, 32),
            g.verified_at
        );
    }
    let _ = writeln!(
        out,
        "note_id: {}",
        sanitize_single_line_capped(&draft.note.id, 64)
    );
    let _ = writeln!(out, "label: {}", draft.note.label.as_str());
    let _ = writeln!(
        out,
        "source: {}",
        sanitize_single_line_capped(&draft.note.source, 200)
    );
    let _ = writeln!(
        out,
        "pin: {}",
        sanitize_single_line_capped(&draft.note.pin, 200)
    );
    if let Some(target) = &draft.note.target_note_id {
        let _ = writeln!(
            out,
            "target_note_id: {}",
            sanitize_single_line_capped(target, 64)
        );
    }
    if let Some(phrase) = &draft.note.trigger_phrase {
        let _ = writeln!(
            out,
            "trigger_phrase: {}",
            sanitize_single_line_capped(phrase, 160)
        );
    }
    if let Some(quote) = &draft.note.quote {
        let _ = writeln!(out, "quote: {}", sanitize_single_line_capped(quote, 240));
    }
    let body = sanitize_text(&draft.note.body);
    if !body.trim().is_empty() {
        let _ = writeln!(out, "body:\n{body}");
    }
    out
}

fn write_json_line<T: serde::Serialize>(value: &T) -> CliResult<()> {
    let text = serde_json::to_string(value)
        .map_err(|err| (ExitCode::from(1), format!("json error: {err}")))?;
    write_stdout(&format!("{text}\n"))
}
