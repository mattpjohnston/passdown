use super::{
    current_utc_date, next_arg_inline, next_checked_arg_inline, parse_date_arg,
    parse_plain_json_format, project_err, read_text_file_bounded, reject_inline_value,
    require_project, resolve_data_root, resolve_repo_dir, split_flag_inline, usage_err,
    write_stdout, CliError, CliResult, Parsed, StatusFormat,
};
use crate::print_subcommand_help;
use passdown::guards::{
    check_diff_with_guards_in_repo, load_guard_from_path, load_guard_stats, load_guards_dir,
    private_guards_dir, reset_guard_stats, run_admission_gate, save_guard, scan_guard,
    update_guard_stats, AdmissionReport, Guard, GuardCondition, GuardError, GuardLanguage,
    GuardMode, GuardOutcome, GuardStats,
};
use passdown::note::{CalendarDate, Label, NoteError, NoteId, Status};
use passdown::pr_check::MAX_DIFF_BYTES;
use passdown::project::{discover_repo, load_project};
use passdown::read_bounded;
use passdown::secrets::{
    format_findings_summary, redact_if_secret, sanitize_or_redact_secret, Finding, Severity,
};
use passdown::store::{extra_notes_dirs, NoteStore};
use serde_json::{json, Value};
use std::fmt::Write as _;
use std::io::{self};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

// ---------------------------------------------------------------------------
// 13. passdown guard
// ---------------------------------------------------------------------------

const GUARD_USAGE_ADD: &str = "Usage: passdown guard add (--from <path> | --id <id> --note-id <id> --path <glob>... --pattern <text> --bad-example <text> --bad-variant <text> --reason <text> --evidence <text>) [--language <lang>] [--safe-example <text>]... [--reverted-hunk-hash <hash>]... [--also-contains <pattern>]... [--unless-contains <pattern>]... [--required-path <glob>]... [--owner <name>] [--created <YYYY-MM-DD>] [--repo <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>] [--allow-personal] [--format plain|json]\n";
const GUARD_USAGE_TEST: &str = "Usage: passdown guard test <id-or-path> [--guards-dir <dir>] [--repo <dir>] [--data-dir <dir>] [--format plain|json]\n";
const GUARD_USAGE_CHECK: &str = "Usage: passdown guard check --diff <path>|- [--guards-dir <dir>] [--repo <dir>] [--data-dir <dir>] [--record-stats] [--format plain|json]\n";
const GUARD_USAGE_PROMOTE: &str = "Usage: passdown guard promote <id> [--guards-dir <dir>] [--repo <dir>] [--data-dir <dir>] [--format plain|json]\n";
const GUARD_USAGE_RECORD: &str = "Usage: passdown guard record <id> (--outcome <accepted|overridden> | --reset) [--repo <dir>] [--data-dir <dir>] [--format plain|json]\n";
const GUARD_USAGE_LIST: &str = "Usage: passdown guard list [--guards-dir <dir>] [--repo <dir>] [--data-dir <dir>] [--format plain|json]\n";

pub(crate) fn print_guard_help() -> CliResult<()> {
    let mut out =
        String::from("Usage: passdown guard <add|test|check|promote|record|list> [options]\n\n");
    for line in [
        GUARD_USAGE_ADD,
        GUARD_USAGE_TEST,
        GUARD_USAGE_CHECK,
        GUARD_USAGE_PROMOTE,
        GUARD_USAGE_RECORD,
        GUARD_USAGE_LIST,
    ] {
        out.push_str(line);
    }
    write_stdout(&out)
}

pub(crate) fn run_guard(args: &[String]) -> CliResult<()> {
    match args {
        [flag] if matches!(flag.as_str(), "--help" | "-h" | "help") => {
            print_subcommand_help("guard")
        }
        [help, sub] if help == "help" => print_guard_subcommand_help(sub),
        [help, sub, extra, ..] if help == "help" => Err(usage_err(format!(
            "unexpected argument {:?} for guard help {}",
            sanitize_or_redact_secret("arg", extra, 120, "[redacted]"),
            sanitize_or_redact_secret("subcommand", sub, 120, "[redacted]")
        ))),
        [flag, extra, ..] if matches!(flag.as_str(), "--help" | "-h") => Err(usage_err(format!(
            "unexpected argument {:?} for guard {flag}",
            sanitize_or_redact_secret("arg", extra, 120, "[redacted]")
        ))),
        [sub, rest @ ..] => match sub.as_str() {
            "add" => run_guard_add(rest),
            "test" => run_guard_test(rest),
            "check" => run_guard_check(rest),
            "promote" => run_guard_promote(rest),
            "record" => run_guard_record(rest),
            "list" => run_guard_list(rest),
            other => Err(usage_err(format!(
                "unknown `guard` subcommand {:?}; expected add, test, check, promote, record, or list",
                sanitize_or_redact_secret("subcommand", other, 120, "[redacted]")
            ))),
        },
        [] => Err(usage_err(
            "missing `guard` subcommand; expected add, test, check, promote, record, or list",
        )),
    }
}

fn print_guard_subcommand_help(sub: &str) -> CliResult<()> {
    let text = match sub {
        "add" => GUARD_USAGE_ADD,
        "test" => GUARD_USAGE_TEST,
        "check" => GUARD_USAGE_CHECK,
        "promote" => GUARD_USAGE_PROMOTE,
        "record" => GUARD_USAGE_RECORD,
        "list" => GUARD_USAGE_LIST,
        other => {
            return Err(usage_err(format!(
                "unknown `guard` subcommand {:?}; expected add, test, check, promote, record, or list",
                sanitize_or_redact_secret("subcommand", other, 120, "[redacted]")
            )));
        }
    };
    write_stdout(text)
}

fn guard_err(err: impl std::fmt::Display) -> CliError {
    (ExitCode::from(1), err.to_string())
}

fn resolve_guards_context(
    guards_dir: Option<&Path>,
    repo: Option<&Path>,
    data_dir: Option<&Path>,
    need_state_dir: bool,
) -> CliResult<(PathBuf, bool, Option<PathBuf>)> {
    if let Some(dir) = guards_dir {
        let state_dir = if need_state_dir && (repo.is_some() || data_dir.is_some()) {
            let repo_dir = resolve_repo_dir(repo)?;
            let data_root = resolve_data_root(data_dir)?;
            load_project(&repo_dir, &data_root)
                .map_err(|err| project_err(&err))?
                .map(|(_, _, paths)| paths.state_dir)
        } else {
            None
        };
        return Ok((dir.to_path_buf(), true, state_dir));
    }
    let repo_dir = resolve_repo_dir(repo)?;
    let data_root = resolve_data_root(data_dir)?;
    let (_, _, paths) = require_project(&repo_dir, &data_root)?;
    Ok((
        private_guards_dir(&paths.root_dir),
        false,
        Some(paths.state_dir),
    ))
}

fn emit_admission_report(
    report: &AdmissionReport,
    format: StatusFormat,
    not_saved_note_id: Option<&str>,
) -> CliResult<()> {
    match format {
        StatusFormat::Json => {
            let mut val = serde_json::to_value(report)
                .map_err(|err| (ExitCode::from(1), format!("json error: {err}")))?;
            if let (Some(note_id), Some(obj)) = (not_saved_note_id, val.as_object_mut()) {
                obj.insert("saved".to_owned(), json!(false));
                obj.insert(
                    "message".to_owned(),
                    json!(format!("Guard not saved; {note_id} stays a dont note.")),
                );
            }
            let text = serde_json::to_string(&val)
                .map_err(|err| (ExitCode::from(1), format!("json error: {err}")))?;
            write_stdout(&format!("{text}\n"))
        }
        StatusFormat::Plain => {
            let mut out = String::new();
            let verdict = if report.passed { "PASS" } else { "FAIL" };
            let _ = writeln!(
                out,
                "Guard test [{verdict}]: {} (note {})",
                report.guard_id, report.note_id
            );
            for check in &report.checks {
                let mark = if check.passed { "PASS" } else { "FAIL" };
                let _ = writeln!(out, "- [{mark}] {}: {}", check.name, check.detail);
            }
            if let Some(note_id) = not_saved_note_id {
                let _ = writeln!(out, "Guard not saved; {note_id} stays a dont note.");
            }
            write_stdout(&out)
        }
    }
}

fn check_guard_secrets(guard: &Guard, allow_personal: bool) -> CliResult<()> {
    let report = scan_guard(guard);
    let secrets: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Secret)
        .collect();
    if !secrets.is_empty() {
        return Err(usage_err(format!(
            "refused to save guard; secret detected: {}",
            format_findings_summary(&secrets)
        )));
    }
    if !allow_personal {
        let personal: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.severity == Severity::PersonalDetail)
            .collect();
        if !personal.is_empty() {
            return Err(usage_err(format!(
                "refused to save guard (pass --allow-personal for private guards); personal detail detected: {}",
                format_findings_summary(&personal)
            )));
        }
    }
    Ok(())
}

#[derive(Default)]
struct GuardAddArgs {
    from: Option<PathBuf>,
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    today: Option<CalendarDate>,
    allow_personal: bool,
    format: Option<StatusFormat>,
    id: Option<String>,
    note_id: Option<String>,
    paths: Vec<String>,
    language: Option<GuardLanguage>,
    pattern: Option<String>,
    bad_example: Option<String>,
    bad_variant: Option<String>,
    safe_examples: Vec<String>,
    hashes: Vec<String>,
    reason: Option<String>,
    evidence: Option<String>,
    conditions: Vec<GuardCondition>,
    owner: Option<String>,
    created: Option<CalendarDate>,
}

fn parse_guard_add_args(args: &[String]) -> CliResult<Parsed<GuardAddArgs>> {
    let mut a = GuardAddArgs::default();
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        let (flag, inline) = split_flag_inline(arg);
        if matches!(flag, "--help" | "-h") {
            reject_inline_value(flag, inline)?;
            return Ok(Parsed::Help);
        }
        apply_guard_add_flag(flag, inline, args, &mut i, &mut a)?;
        i += 1;
    }
    Ok(Parsed::Value(a))
}

fn apply_guard_add_flag(
    flag: &str,
    inline: Option<&str>,
    args: &[String],
    i: &mut usize,
    a: &mut GuardAddArgs,
) -> CliResult<()> {
    match flag {
        "--from" => {
            a.from = Some(PathBuf::from(next_checked_arg_inline(
                args, i, inline, "--from", false,
            )?));
        }
        "--id" => {
            a.id = Some(next_checked_arg_inline(args, i, inline, "--id", false)?.to_owned());
        }
        "--note-id" => {
            a.note_id =
                Some(next_checked_arg_inline(args, i, inline, "--note-id", false)?.to_owned());
        }
        "--path" => {
            a.paths
                .push(next_checked_arg_inline(args, i, inline, "--path", false)?.to_owned());
        }
        "--language" => {
            a.language = Some(
                next_checked_arg_inline(args, i, inline, "--language", false)?
                    .parse::<GuardLanguage>()
                    .map_err(|e| usage_err(e.to_string()))?,
            );
        }
        "--pattern" => {
            a.pattern = Some(next_arg_inline(args, i, inline, "--pattern")?.to_owned());
        }
        "--bad-example" => {
            a.bad_example = Some(next_arg_inline(args, i, inline, "--bad-example")?.to_owned());
        }
        "--bad-variant" => {
            a.bad_variant = Some(next_arg_inline(args, i, inline, "--bad-variant")?.to_owned());
        }
        "--safe-example" => {
            a.safe_examples
                .push(next_arg_inline(args, i, inline, "--safe-example")?.to_owned());
        }
        "--reverted-hunk-hash" => {
            a.hashes
                .push(next_arg_inline(args, i, inline, "--reverted-hunk-hash")?.to_owned());
        }
        "--reason" => {
            a.reason = Some(next_arg_inline(args, i, inline, "--reason")?.to_owned());
        }
        "--evidence" => {
            a.evidence = Some(next_arg_inline(args, i, inline, "--evidence")?.to_owned());
        }
        _ => return apply_guard_add_option_flag(flag, inline, args, i, a),
    }
    Ok(())
}

fn apply_guard_add_option_flag(
    flag: &str,
    inline: Option<&str>,
    args: &[String],
    i: &mut usize,
    a: &mut GuardAddArgs,
) -> CliResult<()> {
    match flag {
        "--also-contains" => a.conditions.push(GuardCondition::AlsoContains {
            pattern: next_arg_inline(args, i, inline, "--also-contains")?.to_owned(),
        }),
        "--unless-contains" => a.conditions.push(GuardCondition::UnlessContains {
            pattern: next_arg_inline(args, i, inline, "--unless-contains")?.to_owned(),
        }),
        "--required-path" => a.conditions.push(GuardCondition::RequiredPath {
            glob: next_checked_arg_inline(args, i, inline, "--required-path", false)?.to_owned(),
        }),
        "--owner" => a.owner = Some(next_arg_inline(args, i, inline, "--owner")?.to_owned()),
        "--created" => {
            a.created = Some(parse_date_arg(next_checked_arg_inline(
                args,
                i,
                inline,
                "--created",
                false,
            )?)?);
        }
        "--repo" => {
            a.repo = Some(PathBuf::from(next_checked_arg_inline(
                args, i, inline, "--repo", false,
            )?));
        }
        "--data-dir" => {
            a.data_dir = Some(PathBuf::from(next_checked_arg_inline(
                args,
                i,
                inline,
                "--data-dir",
                false,
            )?));
        }
        "--today" => {
            a.today = Some(parse_date_arg(next_checked_arg_inline(
                args, i, inline, "--today", false,
            )?)?);
        }
        "--allow-personal" => {
            reject_inline_value(flag, inline)?;
            a.allow_personal = true;
        }
        "--format" => {
            a.format = Some(parse_plain_json_format(
                next_checked_arg_inline(args, i, inline, "--format", false)?,
                "guard add",
            )?);
        }
        other => {
            return Err(usage_err(format!(
                "unknown argument {:?} for `passdown guard add`",
                sanitize_or_redact_secret("arg", other, 120, "[redacted]")
            )));
        }
    }
    Ok(())
}

fn assemble_guard(mut a: GuardAddArgs) -> CliResult<(Guard, GuardAddArgs)> {
    let mut guard = if let Some(from_path) = &a.from {
        load_guard_from_path(from_path).map_err(guard_err)?
    } else {
        let req = |opt: Option<String>, flag: &str| -> CliResult<String> {
            opt.ok_or_else(|| usage_err(format!("missing required {flag} for `guard add`")))
        };
        let created = match a.created.or(a.today) {
            Some(d) => d,
            None => current_utc_date()?,
        };
        Guard {
            id: req(a.id.take(), "--id")?
                .parse()
                .map_err(|e: NoteError| usage_err(e.to_string()))?,
            note_id: req(a.note_id.take(), "--note-id")?
                .parse()
                .map_err(|e: NoteError| usage_err(e.to_string()))?,
            mode: GuardMode::Warn,
            paths: std::mem::take(&mut a.paths),
            language: a.language.take().unwrap_or(GuardLanguage::Auto),
            pattern: req(a.pattern.take(), "--pattern")?,
            bad_example: req(a.bad_example.take(), "--bad-example")?,
            bad_variant: req(a.bad_variant.take(), "--bad-variant")?,
            safe_examples: std::mem::take(&mut a.safe_examples),
            reverted_hunk_hashes: std::mem::take(&mut a.hashes),
            reason: req(a.reason.take(), "--reason")?,
            evidence: req(a.evidence.take(), "--evidence")?,
            conditions: std::mem::take(&mut a.conditions),
            created,
            owner: a.owner.take().unwrap_or_else(|| "local".to_owned()),
        }
    };
    if let Some(v) = a.id.take() {
        guard.id = v.parse().map_err(|e: NoteError| usage_err(e.to_string()))?;
    }
    if let Some(v) = a.note_id.take() {
        guard.note_id = v.parse().map_err(|e: NoteError| usage_err(e.to_string()))?;
    }
    if !a.paths.is_empty() {
        guard.paths = std::mem::take(&mut a.paths);
    }
    if let Some(v) = a.language.take() {
        guard.language = v;
    }
    if let Some(v) = a.pattern.take() {
        guard.pattern = v;
    }
    if let Some(v) = a.bad_example.take() {
        guard.bad_example = v;
    }
    if let Some(v) = a.bad_variant.take() {
        guard.bad_variant = v;
    }
    if !a.safe_examples.is_empty() {
        guard.safe_examples = std::mem::take(&mut a.safe_examples);
    }
    if !a.hashes.is_empty() {
        guard.reverted_hunk_hashes = std::mem::take(&mut a.hashes);
    }
    if let Some(v) = a.reason.take() {
        guard.reason = v;
    }
    if let Some(v) = a.evidence.take() {
        guard.evidence = v;
    }
    if !a.conditions.is_empty() {
        guard.conditions = std::mem::take(&mut a.conditions);
    }
    if let Some(v) = a.owner.take() {
        guard.owner = v;
    }
    if let Some(v) = a.created.take() {
        guard.created = v;
    }
    guard.mode = GuardMode::Warn;
    Ok((guard, a))
}

fn run_guard_add(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_guard_add_args(args)? else {
        return print_guard_subcommand_help("add");
    };
    let (mut guard, opts) = assemble_guard(parsed)?;
    let format = opts.format.unwrap_or(StatusFormat::Plain);
    passdown::guards::validate_guard(&mut guard).map_err(guard_err)?;
    check_guard_secrets(&guard, opts.allow_personal)?;

    let repo_dir = resolve_repo_dir(opts.repo.as_deref())?;
    let data_dir = resolve_data_root(opts.data_dir.as_deref())?;
    let (repo, cfg, paths) = require_project(&repo_dir, &data_dir)?;
    let store = NoteStore::new(paths.notes_dir, paths.state_dir);
    let extra = extra_notes_dirs(&repo.worktree_root, cfg.external_notes_dir.as_deref());
    let linked = store
        .load_by_id_layered(&guard.note_id, &extra)
        .map_err(|err| (ExitCode::from(1), err.to_string()))?
        .ok_or_else(|| {
            usage_err(format!(
                "linked note {:?} not found",
                redact_if_secret("id", guard.note_id.as_str())
            ))
        })?;
    if linked.header.label != Label::Dont || linked.header.status == Status::Withdrawn {
        return Err(usage_err(format!(
            "guard must link to a non-withdrawn dont note (found label {}, status {:?})",
            linked.header.label.as_str(),
            linked.header.status
        )));
    }

    let guards_dir = private_guards_dir(&paths.root_dir);
    let existing = load_guards_dir(&guards_dir, false).map_err(guard_err)?;
    if !existing.corrupt.is_empty() {
        return Err((
            ExitCode::from(1),
            format!(
                "{} corrupt guard file(s) in {}",
                existing.corrupt.len(),
                guards_dir.display()
            ),
        ));
    }
    let report = run_admission_gate(&guard, &existing.guards);
    if !report.passed {
        emit_admission_report(&report, format, Some(guard.note_id.as_str()))?;
        return Err((
            ExitCode::from(1),
            format!(
                "guard admission failed; {} stays a dont note",
                guard.note_id.as_str()
            ),
        ));
    }
    let saved = save_guard(&guards_dir, &guard, false).map_err(guard_err)?;
    match format {
        StatusFormat::Json => {
            let text = serde_json::to_string(&json!({
                "saved": true,
                "path": saved.display().to_string(),
                "guard": guard,
                "admission": report,
            }))
            .map_err(|err| (ExitCode::from(1), format!("json error: {err}")))?;
            write_stdout(&format!("{text}\n"))
        }
        StatusFormat::Plain => write_stdout(&format!(
            "Saved guard {} (mode: warn) for dont note {}\n",
            guard.id, guard.note_id
        )),
    }
}

fn load_clean_guards(dir: &Path, require_exists: bool) -> CliResult<Vec<Guard>> {
    let loaded = load_guards_dir(dir, require_exists).map_err(guard_err)?;
    if !loaded.corrupt.is_empty() {
        return Err((
            ExitCode::from(1),
            format!(
                "{} corrupt guard file(s) in {}",
                loaded.corrupt.len(),
                dir.display()
            ),
        ));
    }
    Ok(loaded.guards)
}

fn run_guard_test(args: &[String]) -> CliResult<()> {
    let Parsed::Value(pos) = parse_guard_pos_args(args, "guard test")? else {
        return print_guard_subcommand_help("test");
    };
    let target = pos.target;
    let looks_like_id = !target.contains('/')
        && !target.contains('\\')
        && Path::new(&target).extension().is_none_or(|e| e != "toml")
        && NoteId::parse(&target).is_ok();

    let (guard, other_guards) = if looks_like_id {
        let (dir, req, _) = resolve_guards_context(
            pos.guards_dir.as_deref(),
            pos.repo.as_deref(),
            pos.data_dir.as_deref(),
            false,
        )?;
        let guards = load_clean_guards(&dir, req)?;
        let guard = guards
            .iter()
            .find(|g| g.id.as_str() == target)
            .cloned()
            .ok_or_else(|| guard_err(GuardError::not_found(&target)))?;
        (guard, guards)
    } else {
        let guard = load_guard_from_path(Path::new(&target)).map_err(guard_err)?;
        let others = if let Some(dir) = pos.guards_dir.as_deref() {
            load_clean_guards(dir, true)?
        } else {
            let repo_dir = resolve_repo_dir(pos.repo.as_deref())?;
            let data_root = resolve_data_root(pos.data_dir.as_deref())?;
            if let Some((_, _, paths)) =
                load_project(&repo_dir, &data_root).map_err(|e| project_err(&e))?
            {
                load_clean_guards(&private_guards_dir(&paths.root_dir), false)?
            } else {
                Vec::new()
            }
        };
        (guard, others)
    };
    let report = run_admission_gate(&guard, &other_guards);
    emit_admission_report(&report, pos.format, None)?;
    if report.passed {
        Ok(())
    } else {
        Err((
            ExitCode::from(1),
            format!(
                "guard {:?} failed admission gate",
                redact_if_secret("id", &report.guard_id)
            ),
        ))
    }
}

struct GuardPosArgs {
    target: String,
    guards_dir: Option<PathBuf>,
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    format: StatusFormat,
}

fn parse_guard_pos_args(args: &[String], cmd: &str) -> CliResult<Parsed<GuardPosArgs>> {
    let mut target: Option<String> = None;
    let (mut guards_dir, mut repo, mut data_dir) = (None, None, None);
    let mut format = StatusFormat::Plain;
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        let (flag, inline) = split_flag_inline(arg);
        match flag {
            "--help" | "-h" => {
                reject_inline_value(flag, inline)?;
                return Ok(Parsed::Help);
            }
            "--guards-dir" => {
                guards_dir = Some(PathBuf::from(next_checked_arg_inline(
                    args,
                    &mut i,
                    inline,
                    "--guards-dir",
                    false,
                )?));
            }
            "--repo" => {
                repo = Some(PathBuf::from(next_checked_arg_inline(
                    args, &mut i, inline, "--repo", false,
                )?));
            }
            "--data-dir" => {
                data_dir = Some(PathBuf::from(next_checked_arg_inline(
                    args,
                    &mut i,
                    inline,
                    "--data-dir",
                    false,
                )?));
            }
            "--format" => {
                format = parse_plain_json_format(
                    next_checked_arg_inline(args, &mut i, inline, "--format", false)?,
                    cmd,
                )?;
            }
            other if !other.starts_with('-') && target.is_none() => target = Some(other.to_owned()),
            other => {
                return Err(usage_err(format!(
                    "unknown argument {:?} for `passdown {cmd}`",
                    sanitize_or_redact_secret("arg", other, 120, "[redacted]")
                )));
            }
        }
        i += 1;
    }
    Ok(Parsed::Value(GuardPosArgs {
        target: target.ok_or_else(|| usage_err(format!("missing target for `{cmd}`")))?,
        guards_dir,
        repo,
        data_dir,
        format,
    }))
}

struct GuardCheckArgs {
    guards_dir: Option<PathBuf>,
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    diff_src: String,
    format: StatusFormat,
    record_stats: bool,
}

fn parse_guard_check_args(args: &[String]) -> CliResult<Parsed<GuardCheckArgs>> {
    let (mut guards_dir, mut repo, mut data_dir, mut diff_src) = (None, None, None, None);
    let mut format = StatusFormat::Plain;
    let mut record_stats = false;
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        let (flag, inline) = split_flag_inline(arg);
        match flag {
            "--help" | "-h" => {
                reject_inline_value(flag, inline)?;
                return Ok(Parsed::Help);
            }
            "--guards-dir" => {
                guards_dir = Some(PathBuf::from(next_checked_arg_inline(
                    args,
                    &mut i,
                    inline,
                    "--guards-dir",
                    false,
                )?));
            }
            "--diff" => {
                diff_src =
                    Some(next_checked_arg_inline(args, &mut i, inline, "--diff", true)?.to_owned());
            }
            "--repo" => {
                repo = Some(PathBuf::from(next_checked_arg_inline(
                    args, &mut i, inline, "--repo", false,
                )?));
            }
            "--data-dir" => {
                data_dir = Some(PathBuf::from(next_checked_arg_inline(
                    args,
                    &mut i,
                    inline,
                    "--data-dir",
                    false,
                )?));
            }
            "--record-stats" => {
                reject_inline_value(flag, inline)?;
                record_stats = true;
            }
            "--format" => {
                format = parse_plain_json_format(
                    next_checked_arg_inline(args, &mut i, inline, "--format", false)?,
                    "guard check",
                )?;
            }
            other => {
                return Err(usage_err(format!(
                    "unknown argument {:?} for `passdown guard check`",
                    sanitize_or_redact_secret("arg", other, 120, "[redacted]")
                )));
            }
        }
        i += 1;
    }
    let diff_src =
        diff_src.ok_or_else(|| usage_err("provide --diff <path>|- for `guard check`"))?;
    Ok(Parsed::Value(GuardCheckArgs {
        guards_dir,
        repo,
        data_dir,
        diff_src,
        format,
        record_stats,
    }))
}

fn run_guard_check(args: &[String]) -> CliResult<()> {
    let Parsed::Value(GuardCheckArgs {
        guards_dir,
        repo,
        data_dir,
        diff_src,
        format,
        record_stats,
    }) = parse_guard_check_args(args)?
    else {
        return print_guard_subcommand_help("check");
    };
    let diff_text = if diff_src == "-" {
        let bytes = read_bounded(io::stdin().lock(), MAX_DIFF_BYTES)
            .map_err(|err| usage_err(format!("failed to read diff from stdin: {err}")))?;
        String::from_utf8(bytes).map_err(|_| usage_err("diff on stdin is not valid UTF-8"))?
    } else {
        read_text_file_bounded(Path::new(&diff_src), MAX_DIFF_BYTES, "diff file")?
    };

    let (dir, require_exists, state_dir) = resolve_guards_context(
        guards_dir.as_deref(),
        repo.as_deref(),
        data_dir.as_deref(),
        record_stats,
    )?;
    if record_stats && state_dir.is_none() {
        return Err(usage_err(
            "--record-stats requires an initialized project (--repo/--data-dir)",
        ));
    }
    let loaded = load_guards_dir(&dir, require_exists).map_err(guard_err)?;
    let repo_root = if let Some(repo_dir) = repo.as_deref() {
        match discover_repo(repo_dir).map_err(|err| project_err(&err))? {
            Some(info) => Some(info.worktree_root),
            None => Some(std::fs::canonicalize(repo_dir).map_err(guard_err)?),
        }
    } else {
        std::env::current_dir()
            .ok()
            .and_then(|cwd| discover_repo(&cwd).ok().flatten())
            .map(|info| info.worktree_root)
    };
    let report = check_diff_with_guards_in_repo(
        &loaded.guards,
        loaded.corrupt,
        &diff_text,
        repo_root.as_deref(),
    )
    .map_err(guard_err)?;

    if record_stats {
        if let Some(sdir) = state_dir.as_deref() {
            let mut fired_ids: Vec<NoteId> = report
                .findings
                .iter()
                .filter(|f| f.match_kind != "ambiguous_lex_state")
                .filter_map(|f| NoteId::parse(&f.guard_id).ok())
                .collect();
            fired_ids.sort();
            fired_ids.dedup();
            if !fired_ids.is_empty() {
                update_guard_stats(sdir, &fired_ids, None).map_err(guard_err)?;
            }
        }
    }

    emit_guard_check_report(&report, format)?;
    if report.should_fail() {
        return Err((
            ExitCode::from(1),
            format!(
                "{} blocking finding(s), {} corrupt guard file(s)",
                report.block_count,
                report.corrupt_files.len()
            ),
        ));
    }
    Ok(())
}

fn emit_guard_check_report(
    report: &passdown::guards::GuardCheckReport,
    format: StatusFormat,
) -> CliResult<()> {
    let safe_findings: Vec<passdown::guards::GuardFinding> = report
        .findings
        .iter()
        .map(|f| {
            let mut safe = f.clone();
            safe.guard_id = sanitize_or_redact_secret("guard_id", &f.guard_id, 120, "[redacted]");
            safe.note_id = sanitize_or_redact_secret("note_id", &f.note_id, 120, "[redacted]");
            safe.path = sanitize_or_redact_secret("path", &f.path, 240, "[redacted]");
            safe.reason = sanitize_or_redact_secret(
                "reason",
                &f.reason,
                240,
                "reason redacted (secret detected)",
            );
            safe.evidence = sanitize_or_redact_secret(
                "evidence",
                &f.evidence,
                240,
                "evidence redacted (secret detected)",
            );
            safe
        })
        .collect();
    let safe_report = passdown::guards::GuardCheckReport {
        changed_files: report
            .changed_files
            .iter()
            .map(|p| sanitize_or_redact_secret("path", p, 240, "[redacted]"))
            .collect(),
        guard_count: report.guard_count,
        findings: safe_findings,
        warn_count: report.warn_count,
        block_count: report.block_count,
        corrupt_files: report.corrupt_files.clone(),
    };
    match format {
        StatusFormat::Json => {
            let text = serde_json::to_string(&safe_report)
                .map_err(|err| (ExitCode::from(1), format!("json error: {err}")))?;
            write_stdout(&format!("{text}\n"))
        }
        StatusFormat::Plain => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "Guard check: {} guard(s), {} changed file(s), {} warning(s), {} block(s)",
                safe_report.guard_count,
                safe_report.changed_files.len(),
                safe_report.warn_count,
                safe_report.block_count
            );
            for f in &safe_report.findings {
                let _ = writeln!(
                    out,
                    "- [{}] {} ({}:{}) [{}]: {}",
                    f.mode.as_str().to_ascii_uppercase(),
                    f.guard_id,
                    f.path,
                    f.line,
                    f.match_kind,
                    f.reason
                );
            }
            for c in &safe_report.corrupt_files {
                let _ = writeln!(out, "- [CORRUPT] {}: {}", c.file_name, c.error);
            }
            write_stdout(&out)
        }
    }
}

fn run_guard_promote(args: &[String]) -> CliResult<()> {
    let Parsed::Value(pos) = parse_guard_pos_args(args, "guard promote")? else {
        return print_guard_subcommand_help("promote");
    };
    let id = pos
        .target
        .parse::<NoteId>()
        .map_err(|e| usage_err(e.to_string()))?;
    let (dir, req, _) = resolve_guards_context(
        pos.guards_dir.as_deref(),
        pos.repo.as_deref(),
        pos.data_dir.as_deref(),
        true,
    )?;
    let guards = load_clean_guards(&dir, req)?;
    let mut guard = guards
        .iter()
        .find(|g| g.id == id)
        .cloned()
        .ok_or_else(|| guard_err(GuardError::not_found(id.as_str())))?;
    let report = run_admission_gate(&guard, &guards);
    if !report.passed {
        emit_admission_report(&report, pos.format, None)?;
        return Err((
            ExitCode::from(1),
            format!(
                "guard {:?} failed admission gate; remains {}",
                redact_if_secret("id", id.as_str()),
                guard.mode.as_str()
            ),
        ));
    }
    guard.mode = GuardMode::Block;
    save_guard(&dir, &guard, true).map_err(guard_err)?;
    match pos.format {
        StatusFormat::Json => {
            let text = serde_json::to_string(&json!({
                "promoted": true,
                "guard_id": guard.id,
                "mode": guard.mode,
                "admission": report,
            }))
            .map_err(|err| (ExitCode::from(1), format!("json error: {err}")))?;
            write_stdout(&format!("{text}\n"))
        }
        StatusFormat::Plain => write_stdout(&format!("Promoted guard {} to block\n", guard.id)),
    }
}

struct GuardRecordArgs {
    id_raw: String,
    outcome_raw: Option<String>,
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    reset: bool,
    format: StatusFormat,
}

fn parse_guard_record_args(args: &[String]) -> CliResult<Parsed<GuardRecordArgs>> {
    let (mut id_raw, mut outcome_raw) = (None, None);
    let (mut repo, mut data_dir) = (None, None);
    let mut reset = false;
    let mut format = StatusFormat::Plain;
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        let (flag, inline) = split_flag_inline(arg);
        match flag {
            "--help" | "-h" => {
                reject_inline_value(flag, inline)?;
                return Ok(Parsed::Help);
            }
            "--outcome" => {
                outcome_raw = Some(
                    next_checked_arg_inline(args, &mut i, inline, "--outcome", false)?.to_owned(),
                );
            }
            "--reset" => {
                reject_inline_value(flag, inline)?;
                reset = true;
            }
            "--repo" => {
                repo = Some(PathBuf::from(next_checked_arg_inline(
                    args, &mut i, inline, "--repo", false,
                )?));
            }
            "--data-dir" => {
                data_dir = Some(PathBuf::from(next_checked_arg_inline(
                    args,
                    &mut i,
                    inline,
                    "--data-dir",
                    false,
                )?));
            }
            "--format" => {
                format = parse_plain_json_format(
                    next_checked_arg_inline(args, &mut i, inline, "--format", false)?,
                    "guard record",
                )?;
            }
            other if !other.starts_with('-') && id_raw.is_none() => id_raw = Some(other.to_owned()),
            other => {
                return Err(usage_err(format!(
                    "unknown argument {:?} for `passdown guard record`",
                    sanitize_or_redact_secret("arg", other, 120, "[redacted]")
                )));
            }
        }
        i += 1;
    }
    let id_raw = id_raw.ok_or_else(|| usage_err("missing <id> for `guard record`"))?;
    Ok(Parsed::Value(GuardRecordArgs {
        id_raw,
        outcome_raw,
        repo,
        data_dir,
        reset,
        format,
    }))
}

fn run_guard_record(args: &[String]) -> CliResult<()> {
    let Parsed::Value(GuardRecordArgs {
        id_raw,
        outcome_raw,
        repo,
        data_dir,
        reset,
        format,
    }) = parse_guard_record_args(args)?
    else {
        return print_guard_subcommand_help("record");
    };
    let id = id_raw
        .parse::<NoteId>()
        .map_err(|e| usage_err(e.to_string()))?;
    if reset && outcome_raw.is_some() {
        return Err(usage_err("--reset cannot be combined with --outcome"));
    }
    let safe_id = redact_if_secret("id", id.as_str());
    let repo_dir = resolve_repo_dir(repo.as_deref())?;
    let data_root = resolve_data_root(data_dir.as_deref())?;
    let (_, _, paths) = require_project(&repo_dir, &data_root)?;
    if reset {
        let (_, removed) = reset_guard_stats(&paths.state_dir, &id).map_err(guard_err)?;
        return match format {
            StatusFormat::Json => {
                let text = serde_json::to_string(&json!({
                    "id": safe_id,
                    "reset": true,
                    "removed": removed,
                }))
                .map_err(|err| (ExitCode::from(1), format!("json error: {err}")))?;
                write_stdout(&format!("{text}\n"))
            }
            StatusFormat::Plain => {
                let msg = if removed {
                    format!("Reset guard stats for {safe_id}\n")
                } else {
                    format!("No recorded guard stats for {safe_id}\n")
                };
                write_stdout(&msg)
            }
        };
    }
    let (outcome, outcome_label) = match outcome_raw.as_deref() {
        Some("accepted") => (GuardOutcome::Accepted, "accepted"),
        Some("overridden") => (GuardOutcome::Overridden, "overridden"),
        Some(other) => {
            return Err(usage_err(format!(
                "invalid --outcome {:?}; expected accepted or overridden",
                sanitize_or_redact_secret("outcome", other, 120, "[redacted]")
            )));
        }
        None => {
            return Err(usage_err(
                "missing --outcome <accepted|overridden> or --reset",
            ));
        }
    };
    let stats =
        update_guard_stats(&paths.state_dir, &[], Some((&id, outcome))).map_err(guard_err)?;
    let counters = stats.guards.get(id.as_str()).cloned().unwrap_or_default();
    match format {
        StatusFormat::Json => {
            let text = serde_json::to_string(&json!({
                "id": safe_id,
                "outcome": outcome_label,
                "fired": counters.fired,
                "accepted": counters.accepted,
                "overridden": counters.overridden,
            }))
            .map_err(|err| (ExitCode::from(1), format!("json error: {err}")))?;
            write_stdout(&format!("{text}\n"))
        }
        StatusFormat::Plain => write_stdout(&format!(
            "Recorded {safe_id}: fired={} accepted={} overridden={}\n",
            counters.fired, counters.accepted, counters.overridden
        )),
    }
}

fn emit_guard_list(
    loaded: &passdown::guards::GuardLoadReport,
    stats: &GuardStats,
    format: StatusFormat,
) -> CliResult<()> {
    match format {
        StatusFormat::Json => {
            let entries: Vec<Value> = loaded
                .guards
                .iter()
                .map(|g| {
                    let c = stats.guards.get(g.id.as_str()).cloned().unwrap_or_default();
                    let has_secret = scan_guard(g).has_secrets();
                    let safe_paths: Vec<String> = if has_secret {
                        vec!["[redacted]".to_owned()]
                    } else {
                        g.paths.clone()
                    };
                    let safe_pattern = if has_secret {
                        "[redacted]".to_owned()
                    } else {
                        g.pattern.clone()
                    };
                    json!({
                        "id": redact_if_secret("id", g.id.as_str()),
                        "note_id": redact_if_secret("note_id", g.note_id.as_str()),
                        "mode": g.mode,
                        "language": g.language,
                        "paths": safe_paths,
                        "pattern": safe_pattern,
                        "fired": c.fired,
                        "accepted": c.accepted,
                        "overridden": c.overridden,
                    })
                })
                .collect();
            let text = serde_json::to_string(&json!({
                "guards": entries,
                "corrupt_files": loaded.corrupt,
            }))
            .map_err(|err| (ExitCode::from(1), format!("json error: {err}")))?;
            write_stdout(&format!("{text}\n"))
        }
        StatusFormat::Plain => {
            let mut out = String::new();
            let _ = writeln!(out, "Guards: {}", loaded.guards.len());
            for g in &loaded.guards {
                let c = stats.guards.get(g.id.as_str()).cloned().unwrap_or_default();
                let _ = writeln!(
                    out,
                    "- {} [{}] note={} lang={} fired={} accepted={} overridden={}",
                    redact_if_secret("id", g.id.as_str()),
                    g.mode.as_str(),
                    redact_if_secret("note_id", g.note_id.as_str()),
                    g.language.as_str(),
                    c.fired,
                    c.accepted,
                    c.overridden
                );
            }
            for c in &loaded.corrupt {
                let _ = writeln!(out, "- [CORRUPT] {}: {}", c.file_name, c.error);
            }
            write_stdout(&out)
        }
    }
}

fn run_guard_list(args: &[String]) -> CliResult<()> {
    let (mut guards_dir, mut repo, mut data_dir) = (None, None, None);
    let mut format = StatusFormat::Plain;
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        let (flag, inline) = split_flag_inline(arg);
        match flag {
            "--help" | "-h" => {
                reject_inline_value(flag, inline)?;
                return print_guard_subcommand_help("list");
            }
            "--guards-dir" => {
                guards_dir = Some(PathBuf::from(next_checked_arg_inline(
                    args,
                    &mut i,
                    inline,
                    "--guards-dir",
                    false,
                )?));
            }
            "--repo" => {
                repo = Some(PathBuf::from(next_checked_arg_inline(
                    args, &mut i, inline, "--repo", false,
                )?));
            }
            "--data-dir" => {
                data_dir = Some(PathBuf::from(next_checked_arg_inline(
                    args,
                    &mut i,
                    inline,
                    "--data-dir",
                    false,
                )?));
            }
            "--format" => {
                format = parse_plain_json_format(
                    next_checked_arg_inline(args, &mut i, inline, "--format", false)?,
                    "guard list",
                )?;
            }
            other => {
                return Err(usage_err(format!(
                    "unknown argument {:?} for `passdown guard list`",
                    sanitize_or_redact_secret("arg", other, 120, "[redacted]")
                )));
            }
        }
        i += 1;
    }
    let (dir, req, state_dir) = resolve_guards_context(
        guards_dir.as_deref(),
        repo.as_deref(),
        data_dir.as_deref(),
        true,
    )?;
    let loaded = load_guards_dir(&dir, req).map_err(guard_err)?;
    let stats: GuardStats = match state_dir.as_deref() {
        Some(sdir) => load_guard_stats(sdir).map_err(guard_err)?,
        None => GuardStats::default(),
    };
    emit_guard_list(&loaded, &stats, format)?;
    if !loaded.corrupt.is_empty() {
        return Err((
            ExitCode::from(1),
            format!("{} corrupt guard file(s)", loaded.corrupt.len()),
        ));
    }
    Ok(())
}
