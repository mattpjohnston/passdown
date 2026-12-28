#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use passdown::guards::{
    check_diff_with_guards_in_repo, load_guard_from_path, load_guard_stats, load_guards_dir,
    private_guards_dir, reset_guard_stats, run_admission_gate, save_guard, scan_guard,
    update_guard_stats, AdmissionReport, Guard, GuardCondition, GuardError, GuardLanguage,
    GuardMode, GuardOutcome, GuardStats,
};
use passdown::handover::{
    render_agents_index_plain, render_handover_plain, run_agents_index as exec_agents_index,
    run_handover as exec_handover, AgentsIndexMode, AgentsIndexOutcome, AgentsIndexRequest,
    HandoverAction, HandoverError, HandoverOutcome, HandoverRequest,
};
use passdown::hook_input::parse_hook_json;
use passdown::hooks::{
    codex_hook_trust_guidance, extract_targets, format_codex_pointer_with_bin_and_data_dir,
    format_command_binary, format_context_injection, format_data_dir_arg, format_fail_open,
    format_hold_once, inspect_hooks_file, is_cursor_env, is_cursor_payload, parse_hook_event,
    setup_hooks_in_file_with_data_dir, AgentKind, ExtractedTargets, HookFileDiagnostic,
    NormalizedHookEvent, DEFAULT_HOOK_TIMEOUT_SECS,
};
use passdown::mcp::{serve_stdio, McpConfig};
use passdown::note::{
    contains_self_output, is_safe_repo_relative_path, load_note_by_id, validate_keep_inputs,
    validate_quotes_for_source, CalendarDate, Evidence, Label, Note, NoteError, NoteHeader, NoteId,
    PinKind, PinTarget, Sharing, Source, SourceKind, Status, MAX_NOTE_BYTES,
};
use passdown::open_hub::{
    format_guard_review_warning, guards_needing_review, write_hub_html_with_guards,
    GuardNeedingReview, HubOptions,
};
use passdown::pr_check::{
    evaluate_pr_check, parse_unified_diff, render_pr_check_json, render_pr_check_plain,
    validate_changed_path, MAX_DIFF_BYTES,
};
use passdown::project::{
    discover_repo, init_project, load_project, resolve_data_dir, ProjectConfig, ProjectError,
    ProjectPaths, RepoInfo,
};
use passdown::receipts::{
    load_note_with_sha256, normalize_external_source_locations, ExternalReceipt,
    ExternalReceiptCache, DEFAULT_RECEIPT_TTL_SECS, RECEIPTS_FILE_NAME,
};
use passdown::render::{render_outcome, OutputFormat};
use passdown::sanitize::{sanitize_single_line_capped, sanitize_text};
use passdown::secrets::{
    format_findings_summary, redact_if_secret, sanitize_or_redact_secret, scan_note, scan_text,
    Finding, Severity,
};
use passdown::section::{normalize_line_endings, sha256_hex};
use passdown::self_test::{
    format_self_test_json, format_self_test_plain, run_self_test, SelfTestFormat,
};
use passdown::share::{
    build_review_report, dismiss_review_note, execute_share, prepare_share, ReviewReport,
    ShareOutcome, ShareRequest,
};
use passdown::store::{
    extra_notes_dirs, load_extra_notes_dir, match_notes_exact_all, search_notes, write_atomic,
    DeliveryLevel, DeliveryState, EventEntry, EventKind, EventLog, EventSummary, ExactMatchQuery,
    NoteStore, ProjectLock, StoreError, MAX_NOTES_PER_TARGET,
};
use passdown::truth_check::{
    check_note, Audience, CheckOptions, CheckOutcome, ExternalSnapshot, Verdict, MAX_SOURCE_BYTES,
};
use passdown::{parse_hook_payload, read_bounded, HookInputError, DEFAULT_MAX_HOOK_BYTES};

type CliError = (ExitCode, String);
type CliResult<T> = Result<T, CliError>;

const HOLD_ONCE_MIN_LINES: usize = 200;
const HOLD_ONCE_MIN_BYTES: u64 = 10_240;
const HOOK_LOCK_TIMEOUT: Duration = Duration::from_millis(500);
const HOLD_ONCE_REPEAT_NOTICE: &str =
    "Read held once to show the map above. Repeat the read to open the full file.";
const CODEX_HOLD_ONCE_REPEAT_NOTICE: &str =
    "Read held once so you can view the map first. Repeat the read to open the full file.";

const HELP_TEXT: &str = "\
passdown - pass what one coding agent learns to the next

Usage:
  passdown init [--repo <dir>] [--data-dir <dir>]
  passdown keep --label <why|dont|how|map|handoff> --pin <kind>=<value> --source <kind>:<loc> (--body <text> | --body-file <path>) [options]
  passdown show [--] <note-path-or-id> [options]
  passdown search [--] \"<query>\" [--limit <N>] [--format framed|plain|json] [--blind-review] [--repo <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>]
  passdown wrong [--] <id> [--reason <text>] [--allow-personal] [--repo <dir>] [--data-dir <dir>]
  passdown withdraw [--] <id> [--reason <text>] [--allow-personal] [--repo <dir>] [--data-dir <dir>]
  passdown review [--repo <dir>] [--data-dir <dir>] [--dismiss <id>] [--today <YYYY-MM-DD>] [--format plain|json]
  passdown share [--] <id> [--repo <dir>] [--data-dir <dir>] [--external-repo <dir>] [--confirm <digest>] [--dry-run] [--allow-personal] [--allow-expired]
  passdown handover --from <owner> (--to <new-owner> | --archive) [--repo <dir>] [--data-dir <dir>] [--external-repo <dir>] [--confirm <digest>] [--dry-run] [--allow-personal] [--format plain|json]
  passdown agents-index [--repo <dir>] [--data-dir <dir>] [--external-repo <dir>] [--write] [--check] [--format plain|json]
  passdown pr-check [--repo <dir>] [--data-dir <dir>] [--notes-dir <dir>] [--diff <path>|-] [--changed-file <path>]... [--today <YYYY-MM-DD>] [--warn-only] [--format plain|json]
  passdown guard <add|test|check|promote|record|list> [options]
  passdown status [--format plain|json] [--repo <dir>] [--data-dir <dir>]
  passdown hook <claude|agy|codex> <event> [--data-dir <dir>] [--today <YYYY-MM-DD>] [--blind-review] [--max-bytes <N>]
  passdown setup-hooks --agent <claude|agy|codex> --settings <path> [--bin <path>] [--data-dir <dir>] [--timeout <1..600>] [--uninstall]
  passdown inspect-hook [--max-bytes <N>]
  passdown mcp [--repo <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>]
  passdown open [--repo <dir>] [--data-dir <dir>] [--output <path>] [--today <YYYY-MM-DD>] [--no-open]
  passdown self-test [--format plain|json]
  passdown help [<command>]
  passdown --version
  passdown --help

Options for `keep`:
  --id <id>                       Explicit note ID ([a-z0-9_-], cannot start with '-')
  --label <label>                 why, dont (or don't), how, map, or handoff
  --pin <kind>=<value>            Pin target (file, folder, document, web_page, command, workflow, branch)
  --source <kind>:<loc>           Source backing the note (code, script, command, external)
  --source-version <loc>=<ver>    Record source version string for <loc>
  --quote <text>                  Verbatim quote from source (repeatable)
  --section <heading>             Markdown section heading containing the quote (.md/.markdown)
  --evidence <level>              measured (default), reported, or inferred
  --owner <name>                  Note owner (default: self)
  --author <name>                 Note author (default: agent)
  --expires <YYYY-MM-DD>          Expiry date (required for command-only how notes)
  --last-worked-on <YYYY-MM-DD>   Last date a workflow was known to work
  --trigger-phrase <phrase>       Exact prompt phrase for how notes (repeatable)
  --not-read <entry>              Sibling file or section not read (map notes, repeatable)
  --body <text>                   Note body text
  --body-file <path>              Read note body text from file
  --repo <dir>                    Repository root (defaults to current directory)
  --data-dir <dir>                Override Passdown data directory
  --today <YYYY-MM-DD>            Override current UTC date
  --replace-wrong                 Allow replacing an existing note marked wrong
  --allow-personal                Allow personal details in private notes

Options for `show`:
  --repo <dir>                    Repository root (defaults to discovered git root or cwd)
  --no-repo                       Evaluate without a repository root
  --notes-dir <dir>               Directory to resolve note IDs (<dir>/<id>.md)
  --data-dir <dir>                Override Passdown data directory
  --today <YYYY-MM-DD>            Override current UTC date for expiry checks
  --now-unix <secs>               Override current Unix timestamp for receipt checks
  --format framed|plain|json      Output format (default: framed)
  --audience self|team            Viewer audience (default: self; team hides non-team notes)
  --blind-review                  Return pointers only without answers
  --external-text <loc>=<path>    Captured text file for an outside source
  --external-version <loc>=<ver>  Captured version string for an outside source

Options for `search`:
  --limit <N>                     Maximum number of results (default: 10)
  --format framed|plain|json      Output format (default: framed)
  --blind-review                  Return pointers only without answers
  --repo <dir>                    Repository root (defaults to current directory)
  --data-dir <dir>                Override Passdown data directory
  --today <YYYY-MM-DD>            Override current UTC date for expiry checks

Options for `open`:
  --output <path>                 Output file path (default: <state-dir>/hub.html)
  --no-open                       Accepted for compatibility; `open` never launches a browser
";

fn main() -> ExitCode {
    let raw_args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if raw_args.first().is_some_and(|arg| arg == "hook") {
        return run_hook_os(&raw_args[1..]);
    }
    match collect_args(raw_args).and_then(|args| run(&args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, message)) => {
            let safe_msg = sanitize_single_line_capped(&message, 400);
            let _ = writeln!(io::stderr().lock(), "error: {safe_msg}");
            code
        }
    }
}

fn collect_args(raw_args: Vec<OsString>) -> CliResult<Vec<String>> {
    let mut args = Vec::with_capacity(raw_args.len());
    for raw in raw_args {
        let arg = raw
            .into_string()
            .map_err(|_| (ExitCode::from(2), "argument is not valid UTF-8".to_owned()))?;
        args.push(arg);
    }
    Ok(args)
}

fn write_stdout(text: &str) -> CliResult<()> {
    let mut out = io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err((ExitCode::from(1), format!("failed to write stdout: {err}"))),
    }
}

fn write_stderr_warning(message: &str) {
    let safe_msg = sanitize_single_line_capped(message, 400);
    let _ = writeln!(io::stderr().lock(), "warning: {safe_msg}");
}

fn run(args: &[String]) -> CliResult<()> {
    let Some(cmd) = args.first().map(String::as_str) else {
        return write_stdout(HELP_TEXT);
    };
    let rest = &args[1..];
    match cmd {
        "--version" | "-V" if rest.is_empty() => {
            write_stdout(&format!("passdown {}\n", env!("CARGO_PKG_VERSION")))
        }
        "--help" | "-h" if rest.is_empty() => write_stdout(HELP_TEXT),
        "--version" | "-V" | "--help" | "-h" => Err(usage_err(format!(
            "unexpected argument {:?} for {cmd}",
            rest[0]
        ))),
        "help" => run_help(rest),
        // `hook` is dispatched in `main()` before UTF-8 conversion so bad args always fail open.
        "init" => run_init(rest),
        "keep" => run_keep(rest),
        "wrong" => run_mark_status(rest, false),
        "withdraw" => run_mark_status(rest, true),
        "show" => run_show(rest),
        "search" => run_search(rest),
        "review" => run_review(rest),
        "share" => run_share(rest),
        "handover" => run_handover(rest),
        "agents-index" => run_agents_index(rest),
        "pr-check" => run_pr_check(rest),
        "guard" => run_guard(rest),
        "status" => run_status(rest),
        "setup-hooks" => run_setup_hooks(rest),
        "inspect-hook" => run_inspect_hook(rest),
        "mcp" => run_mcp(rest),
        "open" => run_open(rest),
        "self-test" => run_self_test_cmd(rest),
        other => Err((
            ExitCode::from(2),
            format!("unknown command {other:?}; run `passdown --help`"),
        )),
    }
}

enum Parsed<T> {
    Value(T),
    Help,
}

fn run_help(args: &[String]) -> CliResult<()> {
    match args {
        [] => write_stdout(HELP_TEXT),
        [sub] => print_subcommand_help(sub),
        _ => Err(usage_err("usage: passdown help [<command>]")),
    }
}

fn print_subcommand_help(cmd: &str) -> CliResult<()> {
    let text = match cmd {
        "init" => "Usage: passdown init [--repo <dir>] [--data-dir <dir>]\n",
        "keep" => "Usage: passdown keep --label <why|dont|how|map|handoff> --pin <kind>=<value> --source <kind>:<loc> (--body <text> | --body-file <path>) [--id <id>] [--quote <text>]... [--section <heading>] [--source-version <loc>=<ver>]... [--evidence measured|reported|inferred] [--owner <name>] [--author <name>] [--expires <YYYY-MM-DD>] [--last-worked-on <YYYY-MM-DD>] [--trigger-phrase <phrase>]... [--not-read <entry>]... [--replace-wrong] [--allow-personal] [--repo <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>]\n",
        "show" => "Usage: passdown show [--] <note-path-or-id> [--repo <dir> | --no-repo] [--notes-dir <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>] [--now-unix <secs>] [--format framed|plain|json] [--audience self|team] [--blind-review] [--external-text <loc>=<path>]... [--external-version <loc>=<ver>]...\n",
        "search" => "Usage: passdown search [--] \"<query>\" [--limit <N>] [--format framed|plain|json] [--blind-review] [--repo <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>]\n",
        "wrong" => "Usage: passdown wrong [--] <id> [--reason <text>] [--allow-personal] [--repo <dir>] [--data-dir <dir>]\n",
        "withdraw" => "Usage: passdown withdraw [--] <id> [--reason <text>] [--allow-personal] [--repo <dir>] [--data-dir <dir>]\n",
        "review" => "Usage: passdown review [--repo <dir>] [--data-dir <dir>] [--dismiss <id>] [--today <YYYY-MM-DD>] [--format plain|json]\n",
        "share" => "Usage: passdown share [--] <id> [--repo <dir>] [--data-dir <dir>] [--external-repo <dir>] [--confirm <digest>] [--dry-run] [--allow-personal] [--allow-expired]\n",
        "handover" => "Usage: passdown handover --from <owner> (--to <new-owner> | --archive) [--repo <dir>] [--data-dir <dir>] [--external-repo <dir>] [--confirm <digest>] [--dry-run] [--allow-personal] [--format plain|json]\n",
        "agents-index" => "Usage: passdown agents-index [--repo <dir>] [--data-dir <dir>] [--external-repo <dir>] [--write] [--check] [--format plain|json]\n  Reads team-shared layers only (.passdown/notes/ and optional external repo); private notes are excluded.\n",
        "pr-check" => "Usage: passdown pr-check [--repo <dir>] [--data-dir <dir>] [--notes-dir <dir>] [--diff <path>|-] [--changed-file <path>]... [--today <YYYY-MM-DD>] [--warn-only] [--format plain|json]\n",
        "guard" => "Usage: passdown guard <add|test|check|promote|record|list> [options]\n",
        "status" => "Usage: passdown status [--format plain|json] [--repo <dir>] [--data-dir <dir>]\n",
        "hook" => "Usage: passdown hook <claude|agy|codex> <event> [--data-dir <dir>] [--today <YYYY-MM-DD>] [--blind-review] [--max-bytes <N>]\n",
        "setup-hooks" => "Usage: passdown setup-hooks --agent <claude|agy|codex> --settings <path> [--bin <path>] [--data-dir <dir>] [--timeout <1..600>] [--uninstall]\n",
        "inspect-hook" => "Usage: passdown inspect-hook [--max-bytes <N>]\n",
        "mcp" => "Usage: passdown mcp [--repo <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>]\n",
        "open" => "Usage: passdown open [--repo <dir>] [--data-dir <dir>] [--output <path>] [--today <YYYY-MM-DD>] [--no-open]\n",
        "self-test" => "Usage: passdown self-test [--format plain|json]\n",
        other => {
            return Err(usage_err(format!(
                "unknown command {other:?}; run `passdown --help`"
            )));
        }
    };
    write_stdout(text)
}

// ---------------------------------------------------------------------------
// Shared CLI utilities
// ---------------------------------------------------------------------------

fn usage_err(msg: impl Into<String>) -> CliError {
    (ExitCode::from(2), msg.into())
}

fn io_err(msg: impl Into<String>) -> CliError {
    (ExitCode::from(1), msg.into())
}

fn project_err(err: &ProjectError) -> CliError {
    match err {
        ProjectError::Io(_) => io_err(err.to_string()),
        _ => usage_err(err.to_string()),
    }
}

fn store_err(err: &StoreError) -> CliError {
    match err {
        StoreError::Io(_) | StoreError::LockTimeout { .. } => io_err(err.to_string()),
        _ => usage_err(err.to_string()),
    }
}

fn note_err(err: &NoteError) -> CliError {
    match err {
        NoteError::Io(_) => io_err(err.to_string()),
        _ => usage_err(err.to_string()),
    }
}

fn split_flag_inline(arg: &str) -> (&str, Option<&str>) {
    if arg.starts_with("--") {
        if let Some((flag, val)) = arg.split_once('=') {
            return (flag, Some(val));
        }
    }
    (arg, None)
}

fn reject_inline_value(flag: &str, inline: Option<&str>) -> CliResult<()> {
    if inline.is_some() {
        return Err(usage_err(format!("{flag} does not accept a value")));
    }
    Ok(())
}

fn next_arg_inline<'a>(
    args: &'a [String],
    index: &mut usize,
    inline: Option<&'a str>,
    flag: &str,
) -> CliResult<&'a str> {
    if let Some(val) = inline {
        return Ok(val);
    }
    next_arg(args, index, flag)
}

fn next_checked_arg_inline<'a>(
    args: &'a [String],
    index: &mut usize,
    inline: Option<&'a str>,
    flag: &str,
    allow_single_dash: bool,
) -> CliResult<&'a str> {
    if let Some(val) = inline {
        return Ok(val);
    }
    next_checked_arg(args, index, flag, allow_single_dash)
}

fn resolve_repo_dir(repo_arg: Option<&Path>) -> CliResult<PathBuf> {
    match repo_arg {
        Some(dir) => Ok(dir.to_path_buf()),
        None => std::env::current_dir()
            .map_err(|err| (ExitCode::from(1), format!("cannot determine cwd: {err}"))),
    }
}

fn resolve_data_root(data_dir_arg: Option<&Path>) -> CliResult<PathBuf> {
    resolve_data_dir(data_dir_arg).map_err(|err| usage_err(err.to_string()))
}

fn require_project(
    repo_dir: &Path,
    data_dir: &Path,
) -> CliResult<(RepoInfo, ProjectConfig, ProjectPaths)> {
    match load_project(repo_dir, data_dir).map_err(|err| usage_err(err.to_string()))? {
        Some(found) => Ok(found),
        None => {
            if discover_repo(repo_dir)
                .map_err(|err| usage_err(err.to_string()))?
                .is_none()
            {
                Err(usage_err(
                    "not inside a git repository; run `passdown init` inside a git repository",
                ))
            } else {
                Err(usage_err(
                    "Passdown is not turned on for this repository. Run `passdown init` first.",
                ))
            }
        }
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn current_utc_date() -> CliResult<CalendarDate> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| (ExitCode::from(1), format!("system clock error: {err}")))?
        .as_secs();
    let days = i64::try_from(secs / 86_400)
        .map_err(|_| (ExitCode::from(1), "system clock out of range".to_owned()))?;
    CalendarDate::from_unix_days(days)
        .ok_or_else(|| (ExitCode::from(1), "system date out of range".to_owned()))
}

fn next_arg<'a>(args: &'a [String], index: &mut usize, flag: &str) -> CliResult<&'a str> {
    *index += 1;
    args.get(*index)
        .map(String::as_str)
        .ok_or_else(|| usage_err(format!("missing value for {flag}")))
}

fn next_checked_arg<'a>(
    args: &'a [String],
    index: &mut usize,
    flag: &str,
    allow_single_dash: bool,
) -> CliResult<&'a str> {
    let val = next_arg(args, index, flag)?;
    if val.starts_with('-') && !(allow_single_dash && val == "-") {
        return Err(usage_err(format!(
            "missing value for {flag} (got flag-like value {val:?}; use `{flag}={val}` if intentional)"
        )));
    }
    Ok(val)
}

fn parse_date_arg(raw: &str) -> CliResult<CalendarDate> {
    raw.parse()
        .map_err(|err: NoteError| usage_err(err.to_string()))
}

fn parse_format(raw: &str) -> CliResult<OutputFormat> {
    match raw {
        "framed" => Ok(OutputFormat::Framed),
        "plain" => Ok(OutputFormat::Plain),
        "json" => Ok(OutputFormat::Json),
        other => Err(usage_err(format!(
            "invalid --format {other:?}; expected framed, plain, or json"
        ))),
    }
}

fn parse_audience(raw: &str) -> CliResult<Audience> {
    match raw {
        "self" => Ok(Audience::SelfAuthor),
        "team" => Ok(Audience::Team),
        other => Err(usage_err(format!(
            "invalid --audience {other:?}; expected self or team"
        ))),
    }
}

fn split_eq_pair<'a>(raw: &'a str, flag: &str) -> CliResult<(&'a str, &'a str)> {
    raw.rsplit_once('=')
        .ok_or_else(|| usage_err(format!("invalid {flag} value; expected <location>=<value>")))
}

fn log_event_best_effort(log: &EventLog, entry: EventEntry) {
    let _ = log.append(entry);
}

fn resolve_repo_file_checked(repo_root: &Path, rel_path: &str) -> CliResult<PathBuf> {
    if !is_safe_repo_relative_path(rel_path) {
        return Err(usage_err(
            NoteError::UnsafePath(rel_path.to_owned()).to_string(),
        ));
    }
    let canon_root = fs::canonicalize(repo_root)
        .map_err(|err| usage_err(format!("cannot resolve repository root: {err}")))?;
    let candidate = canon_root.join(rel_path);
    let meta = fs::symlink_metadata(&candidate).map_err(|err| {
        let display = sanitize_single_line_capped(rel_path, 160);
        usage_err(format!("cannot inspect source {display}: {err}"))
    })?;
    let canon_target = fs::canonicalize(&candidate).map_err(|err| {
        let display = sanitize_single_line_capped(rel_path, 160);
        if err.kind() == io::ErrorKind::NotFound && meta.file_type().is_symlink() {
            usage_err(format!("source {display} is a dangling symlink"))
        } else {
            usage_err(format!("cannot resolve source {display}: {err}"))
        }
    })?;
    if !canon_target.starts_with(&canon_root) {
        let display = sanitize_single_line_capped(rel_path, 160);
        return Err(usage_err(format!(
            "source {display} escapes repository root"
        )));
    }
    if !canon_target.is_file() {
        let display = sanitize_single_line_capped(rel_path, 160);
        return Err(usage_err(format!("source {display} is not a regular file")));
    }
    Ok(canon_target)
}

fn read_text_file_bounded(path: &Path, max_bytes: usize, label: &str) -> CliResult<String> {
    let display = sanitize_single_line_capped(&path.display().to_string(), 160);
    let file = fs::File::open(path)
        .map_err(|err| io_err(format!("failed to read {label} {display}: {err}")))?;
    let bytes = read_bounded(file, max_bytes).map_err(|err| match err {
        HookInputError::PayloadTooLarge { max_bytes: limit } => usage_err(format!(
            "{label} {display} exceeds maximum size of {limit} bytes"
        )),
        HookInputError::Io(io_e) => io_err(format!("failed to read {label} {display}: {io_e}")),
        other => io_err(format!("failed to read {label} {display}: {other}")),
    })?;
    String::from_utf8(bytes).map_err(|_| usage_err(format!("{label} {display} is not valid UTF-8")))
}

// ---------------------------------------------------------------------------
// 1. passdown init
// ---------------------------------------------------------------------------

struct InitArgs {
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
}

fn run_init(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_init_args(args)? else {
        return print_subcommand_help("init");
    };
    let repo_dir = resolve_repo_dir(parsed.repo.as_deref())?;
    let data_dir = resolve_data_root(parsed.data_dir.as_deref())?;
    let discovered_id = discover_repo(&repo_dir)
        .map_err(|e| project_err(&e))?
        .map(|repo| repo.project_id);
    let paths = init_project(&repo_dir, &data_dir).map_err(|e| project_err(&e))?;
    let reused_legacy = discovered_id
        .as_deref()
        .is_some_and(|primary_id| primary_id != paths.project_id);
    let heading = if reused_legacy {
        "Reused existing legacy Passdown project"
    } else {
        "Initialized Passdown for project"
    };
    write_stdout(&format!(
        "{heading} {}.\nNotes directory: {}\n",
        paths.project_id,
        paths.notes_dir.display()
    ))
}

fn parse_init_args(args: &[String]) -> CliResult<Parsed<InitArgs>> {
    let mut parsed = InitArgs {
        repo: None,
        data_dir: None,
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
            other => {
                return Err(usage_err(format!(
                    "unknown argument {other:?} for `passdown init`"
                )));
            }
        }
        i += 1;
    }
    Ok(Parsed::Value(parsed))
}

// ---------------------------------------------------------------------------
// 2. passdown keep
// ---------------------------------------------------------------------------

struct KeepArgs {
    label: Option<Label>,
    id: Option<String>,
    pins: Vec<PinTarget>,
    sources: Vec<(SourceKind, String)>,
    source_versions: Vec<String>,
    quotes: Vec<String>,
    section: Option<String>,
    evidence: Evidence,
    owner: String,
    author: String,
    expires: Option<CalendarDate>,
    last_worked_on: Option<CalendarDate>,
    trigger_phrases: Vec<String>,
    not_read: Vec<String>,
    body: Option<String>,
    body_file: Option<PathBuf>,
    allow_personal: bool,
    replace_wrong: bool,
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    today: Option<CalendarDate>,
}

fn run_keep(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_keep_args(args)? else {
        return print_subcommand_help("keep");
    };
    let label = parsed
        .label
        .ok_or_else(|| usage_err("missing required --label <why|dont|how|map|handoff>"))?;
    if parsed.pins.is_empty() {
        return Err(usage_err("at least one --pin <kind>=<value> is required"));
    }
    if parsed.sources.is_empty() {
        return Err(usage_err("at least one --source <kind>:<loc> is required"));
    }
    let body = resolve_keep_body(&parsed)?;
    let repo_dir = resolve_repo_dir(parsed.repo.as_deref())?;
    let data_dir = resolve_data_root(parsed.data_dir.as_deref())?;
    let (repo, _cfg, paths) = require_project(&repo_dir, &data_dir)?;
    let today = match parsed.today {
        Some(date) => date,
        None => current_utc_date()?,
    };
    warn_keep_dates(today, parsed.expires, parsed.last_worked_on);

    let event_log = EventLog::new(paths.state_dir.join("events.jsonl"));
    let raw_findings = scan_keep_raw_inputs(&parsed, &body);
    let id_has_finding = raw_findings.iter().any(|f| f.field == "id");
    let safe_raw_id = if id_has_finding {
        None
    } else {
        parsed.id.as_deref().and_then(|raw| NoteId::parse(raw).ok())
    };
    enforce_findings_policy(
        &raw_findings,
        safe_raw_id.as_ref().map(NoteId::as_str),
        parsed.allow_personal,
        &event_log,
    )?;
    validate_cli_keep_inputs(label, &parsed.pins, &parsed.sources)?;

    let explicit_id = parsed
        .id
        .as_deref()
        .map(NoteId::parse)
        .transpose()
        .map_err(|err| usage_err(err.to_string()))?;

    let sources = build_keep_sources(&repo.worktree_root, label, &parsed)?;
    let id = match explicit_id {
        Some(explicit) => explicit,
        None => generate_note_id(label, &body, &parsed.pins, &sources)?,
    };

    let note = Note {
        header: NoteHeader {
            id: id.clone(),
            label,
            evidence: parsed.evidence,
            owner: parsed.owner,
            author: parsed.author,
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Private,
            created: today,
            last_worked_on: parsed.last_worked_on,
            expires: parsed.expires,
            links: Vec::new(),
            trigger_phrases: parsed.trigger_phrases,
            not_read: parsed.not_read,
            pinned_to: parsed.pins,
            sources,
        },
        body,
    };

    enforce_secret_policy(&note, parsed.allow_personal, &event_log)?;

    let store = NoteStore::new(paths.notes_dir, paths.state_dir);
    let save_res = if parsed.replace_wrong {
        store.replace_note(&note)
    } else {
        store.save_note(&note)
    };
    let saved_path = save_res.map_err(|err| match err {
        StoreError::CannotOverwriteWrong(note_id) => usage_err(format!(
            "cannot overwrite note {note_id:?} marked wrong without --replace-wrong"
        )),
        other => store_err(&other),
    })?;

    log_event_best_effort(
        &event_log,
        EventEntry {
            timestamp_unix: current_unix_secs(),
            kind: EventKind::Saved,
            note_id: Some(id.as_str().to_owned()),
            agent: None,
            event: Some("keep".to_owned()),
            detail: format!("saved {} note", label.as_str()),
        },
    );

    write_stdout(&format!(
        "Saved note {} to {}\n",
        id.as_str(),
        saved_path.display()
    ))
}

fn scan_keep_raw_inputs(parsed: &KeepArgs, body: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    if let Some(raw_id) = &parsed.id {
        findings.extend(scan_text("id", raw_id));
    }
    findings.extend(scan_text("owner", &parsed.owner));
    findings.extend(scan_text("author", &parsed.author));
    for (idx, pin) in parsed.pins.iter().enumerate() {
        findings.extend(scan_text(&format!("pinned_to[{idx}].value"), &pin.value));
    }
    for (idx, (_, loc)) in parsed.sources.iter().enumerate() {
        findings.extend(scan_text(&format!("sources[{idx}].location"), loc));
    }
    for (idx, raw_ver) in parsed.source_versions.iter().enumerate() {
        findings.extend(scan_text(&format!("source_versions[{idx}]"), raw_ver));
    }
    if let Some(heading) = &parsed.section {
        findings.extend(scan_text("section", heading));
    }
    for (idx, quote) in parsed.quotes.iter().enumerate() {
        findings.extend(scan_text(&format!("quotes[{idx}]"), quote));
    }
    for (idx, phrase) in parsed.trigger_phrases.iter().enumerate() {
        findings.extend(scan_text(&format!("trigger_phrases[{idx}]"), phrase));
    }
    for (idx, item) in parsed.not_read.iter().enumerate() {
        findings.extend(scan_text(&format!("not_read[{idx}]"), item));
    }
    findings.extend(scan_text("body", body));
    findings
}

fn warn_keep_dates(
    today: CalendarDate,
    expires: Option<CalendarDate>,
    last_worked_on: Option<CalendarDate>,
) {
    if let Some(exp) = expires {
        if exp < today {
            write_stderr_warning(&format!(
                "--expires {exp} is earlier than {today}; note will immediately be treated as expired"
            ));
        }
    }
    if let Some(worked) = last_worked_on {
        if worked > today {
            write_stderr_warning(&format!("--last-worked-on {worked} is later than {today}"));
        }
    }
}

fn validate_cli_keep_inputs(
    label: Label,
    pins: &[PinTarget],
    sources: &[(SourceKind, String)],
) -> CliResult<()> {
    let source_refs: Vec<(SourceKind, &str)> = sources
        .iter()
        .map(|(kind, loc)| (*kind, loc.as_str()))
        .collect();
    validate_keep_inputs(label, pins, &source_refs).map_err(|err| match err {
        NoteError::DuplicatePin(val) => usage_err(format!("duplicate --pin value {val:?}")),
        NoteError::DuplicateSource(loc) => {
            usage_err(format!("duplicate --source location {loc:?}"))
        }
        NoteError::HandoffRequiresBranchPin => {
            usage_err("handoff notes require at least one --pin branch=<name>")
        }
        other => note_err(&other),
    })
}

fn resolve_keep_body(parsed: &KeepArgs) -> CliResult<String> {
    let raw = match (&parsed.body, &parsed.body_file) {
        (Some(_), Some(_)) => return Err(usage_err("cannot pass both --body and --body-file")),
        (Some(text), None) => text.clone(),
        (None, Some(path)) => read_text_file_bounded(path, MAX_NOTE_BYTES, "body file")?,
        (None, None) => return Err(usage_err("either --body or --body-file is required")),
    };
    let clean = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
    if clean.trim().is_empty() {
        return Err(usage_err(NoteError::EmptyBody.to_string()));
    }
    Ok(clean.to_owned())
}

fn build_keep_sources(repo_root: &Path, label: Label, parsed: &KeepArgs) -> CliResult<Vec<Source>> {
    let has_local = parsed
        .sources
        .iter()
        .any(|(kind, _)| matches!(kind, SourceKind::Code | SourceKind::Script));
    let has_external = parsed
        .sources
        .iter()
        .any(|(kind, _)| *kind == SourceKind::External);
    if has_local && has_external {
        return Err(usage_err(NoteError::MixedSourceKinds.to_string()));
    }

    let local_count = parsed
        .sources
        .iter()
        .filter(|(kind, _)| matches!(kind, SourceKind::Code | SourceKind::Script))
        .count();
    let has_non_command = has_local || has_external;
    let resolved_versions = resolve_source_versions(&parsed.sources, &parsed.source_versions)?;
    let mut built = Vec::with_capacity(parsed.sources.len());
    let mut matched_quote_flags = vec![false; parsed.quotes.len()];

    for (src_idx, (kind, location)) in parsed.sources.iter().enumerate() {
        let source_version = resolved_versions.get(src_idx).and_then(Clone::clone);
        match kind {
            SourceKind::Code | SourceKind::Script => {
                let source = build_local_source(
                    repo_root,
                    *kind,
                    location,
                    source_version,
                    parsed.section.as_deref(),
                    &parsed.quotes,
                    local_count > 1,
                    &mut matched_quote_flags,
                )?;
                built.push(source);
            }
            SourceKind::External => {
                let source = build_external_source(location, source_version, &parsed.quotes)?;
                matched_quote_flags.fill(true);
                built.push(source);
            }
            SourceKind::Command => {
                if label != Label::How {
                    return Err(usage_err(NoteError::CommandSourceNotHow.to_string()));
                }
                if !has_non_command && parsed.expires.is_none() {
                    return Err(usage_err(
                        NoteError::ExpiryRequiredForUnquotedHow.to_string(),
                    ));
                }
                let quotes = if has_non_command {
                    Vec::new()
                } else {
                    for q in &parsed.quotes {
                        if contains_self_output(q) {
                            return Err(usage_err(NoteError::SelfOutputEvidence.to_string()));
                        }
                    }
                    matched_quote_flags.fill(true);
                    parsed.quotes.clone()
                };
                built.push(Source {
                    kind: SourceKind::Command,
                    location: location.clone(),
                    version: None,
                    file_sha256: None,
                    quotes,
                    section: None,
                });
            }
        }
    }

    if local_count > 1 {
        if let Some((idx, _)) = matched_quote_flags
            .iter()
            .enumerate()
            .find(|(_, matched)| !**matched)
        {
            return Err(usage_err(
                NoteError::QuoteNotFound(format!("quote #{}", idx + 1)).to_string(),
            ));
        }
    }

    Ok(built)
}

fn resolve_source_versions(
    sources: &[(SourceKind, String)],
    raw_versions: &[String],
) -> CliResult<Vec<Option<String>>> {
    resolve_version_assignments(
        sources,
        raw_versions,
        "--source-version",
        "non-command --source",
    )
}

fn resolve_version_assignments(
    sources: &[(SourceKind, String)],
    raw_versions: &[String],
    flag: &str,
    target_desc: &str,
) -> CliResult<Vec<Option<String>>> {
    let mut resolved = vec![None; sources.len()];
    for raw in raw_versions {
        let Some((indices, ver_raw)) = match_raw_source_version_prefix(sources, raw) else {
            let Some((loc, _)) = raw.split_once('=') else {
                return Err(usage_err(format!(
                    "invalid {flag} value; expected <location>=<value>"
                )));
            };
            return Err(usage_err(format!(
                "{flag} location {:?} does not match any {target_desc}",
                sanitize_single_line_capped(loc, 160)
            )));
        };
        let ver = ver_raw.trim();
        if ver.is_empty() {
            return Err(usage_err(format!(
                "invalid {flag} value; expected non-empty <location>=<version>"
            )));
        }
        for idx in indices {
            if let Some(slot) = resolved.get_mut(idx) {
                *slot = Some(ver.to_owned());
            }
        }
    }
    Ok(resolved)
}

fn match_raw_source_version_prefix<'a>(
    sources: &[(SourceKind, String)],
    raw: &'a str,
) -> Option<(Vec<usize>, &'a str)> {
    let mut best: Option<(Vec<usize>, usize, &'a str)> = None;
    for (idx, (kind, loc)) in sources.iter().enumerate() {
        if *kind == SourceKind::Command {
            continue;
        }
        let matched = if *kind == SourceKind::External {
            let norm = loc.trim().trim_end_matches('/');
            raw.strip_prefix(norm).and_then(|rest| {
                rest.strip_prefix("/=")
                    .or_else(|| rest.strip_prefix('='))
                    .map(|ver| (norm.len(), ver))
            })
        } else {
            raw.strip_prefix(loc.as_str())
                .and_then(|rest| rest.strip_prefix('=').map(|ver| (loc.len(), ver)))
        };
        if let Some((prefix_len, ver)) = matched {
            match &mut best {
                None => best = Some((vec![idx], prefix_len, ver)),
                Some((indices, best_len, best_ver)) if prefix_len > *best_len => {
                    *indices = vec![idx];
                    *best_len = prefix_len;
                    *best_ver = ver;
                }
                Some((indices, best_len, _)) if prefix_len == *best_len => {
                    indices.push(idx);
                }
                Some(_) => {}
            }
        }
    }
    best.map(|(indices, _, ver)| (indices, ver))
}

#[allow(clippy::too_many_arguments)]
fn build_local_source(
    repo_root: &Path,
    kind: SourceKind,
    location: &str,
    version: Option<String>,
    section_heading: Option<&str>,
    all_quotes: &[String],
    multi_local: bool,
    matched_quote_flags: &mut [bool],
) -> CliResult<Source> {
    let resolved = resolve_repo_file_checked(repo_root, location)?;
    let raw_text = read_text_file_bounded(&resolved, MAX_SOURCE_BYTES, "source file")?;
    let normalized = normalize_line_endings(&raw_text);
    let file_hash = sha256_hex(normalized.as_bytes());

    let mut selected_indices = Vec::new();
    let source_quotes: Vec<String> = if multi_local {
        let mut selected = Vec::new();
        for (idx, quote) in all_quotes.iter().enumerate() {
            if contains_self_output(quote) {
                return Err(usage_err(NoteError::SelfOutputEvidence.to_string()));
            }
            if !quote.trim().is_empty() && normalized.contains(&normalize_line_endings(quote)) {
                selected.push(quote.clone());
                selected_indices.push(idx);
                if let Some(flag) = matched_quote_flags.get_mut(idx) {
                    *flag = true;
                }
            }
        }
        selected
    } else {
        matched_quote_flags.fill(true);
        all_quotes.to_vec()
    };

    let section =
        validate_quotes_for_source(location, &normalized, section_heading, &source_quotes)
            .map_err(|err| {
                let mapped = if multi_local {
                    remap_quote_not_found_index(err, &selected_indices)
                } else {
                    err
                };
                usage_err(mapped.to_string())
            })?;

    Ok(Source {
        kind,
        location: location.to_owned(),
        version,
        file_sha256: Some(file_hash),
        quotes: source_quotes,
        section,
    })
}

fn remap_quote_not_found_index(err: NoteError, selected_indices: &[usize]) -> NoteError {
    if let NoteError::QuoteNotFound(ref detail) = err {
        if let Some(num_str) = detail
            .strip_prefix("quote #")
            .and_then(|rest| rest.split_whitespace().next())
        {
            if let Ok(local_one_based) = num_str.parse::<usize>() {
                if let Some(&orig_idx) = local_one_based
                    .checked_sub(1)
                    .and_then(|pos| selected_indices.get(pos))
                {
                    return NoteError::QuoteNotFound(format!("quote #{}", orig_idx + 1));
                }
            }
        }
    }
    err
}

fn build_external_source(
    location: &str,
    version: Option<String>,
    quotes: &[String],
) -> CliResult<Source> {
    if quotes.is_empty() || quotes.iter().any(|q| q.trim().is_empty()) {
        return Err(usage_err(
            NoteError::MissingQuote(sanitize_single_line_capped(location, 160)).to_string(),
        ));
    }
    if quotes.iter().any(|q| contains_self_output(q)) {
        return Err(usage_err(NoteError::SelfOutputEvidence.to_string()));
    }
    Ok(Source {
        kind: SourceKind::External,
        location: location.to_owned(),
        version,
        file_sha256: None,
        quotes: quotes.to_vec(),
        section: None,
    })
}

fn generate_note_id(
    label: Label,
    body: &str,
    pins: &[PinTarget],
    sources: &[Source],
) -> CliResult<NoteId> {
    let mut seed = String::new();
    seed.push_str(label.as_str());
    seed.push('\0');
    seed.push_str(&normalize_line_endings(body));
    for source in sources {
        seed.push('\0');
        let _ = write!(seed, "{:?}:{}", source.kind, source.location);
        for quote in &source.quotes {
            seed.push('\x1f');
            seed.push_str(&normalize_line_endings(quote));
        }
    }
    for pin in pins {
        seed.push('\0');
        let _ = write!(seed, "{:?}={}", pin.kind, pin.value);
    }
    let digest = sha256_hex(seed.as_bytes());
    let short_hex: String = digest.chars().take(12).collect();
    NoteId::parse(&format!("{}-{short_hex}", label.as_str()))
        .map_err(|err| usage_err(err.to_string()))
}

fn enforce_secret_policy(note: &Note, allow_personal: bool, event_log: &EventLog) -> CliResult<()> {
    let report = scan_note(note);
    enforce_findings_policy(
        &report.findings,
        Some(note.header.id.as_str()),
        allow_personal,
        event_log,
    )
}

fn enforce_findings_policy(
    findings: &[Finding],
    note_id: Option<&str>,
    allow_personal: bool,
    event_log: &EventLog,
) -> CliResult<()> {
    let secret_findings: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.severity == Severity::Secret)
        .collect();
    if !secret_findings.is_empty() {
        let summary = format_findings_summary(&secret_findings);
        log_event_best_effort(
            event_log,
            EventEntry {
                timestamp_unix: current_unix_secs(),
                kind: EventKind::Skipped,
                note_id: note_id.map(str::to_owned),
                agent: None,
                event: Some("keep".to_owned()),
                detail: format!("blocked secret: {summary}"),
            },
        );
        return Err(usage_err(format!(
            "refused to save note; secret detected: {summary}"
        )));
    }
    if !allow_personal {
        let personal_findings: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.severity == Severity::PersonalDetail)
            .collect();
        if !personal_findings.is_empty() {
            let summary = format_findings_summary(&personal_findings);
            log_event_best_effort(
                event_log,
                EventEntry {
                    timestamp_unix: current_unix_secs(),
                    kind: EventKind::Skipped,
                    note_id: note_id.map(str::to_owned),
                    agent: None,
                    event: Some("keep".to_owned()),
                    detail: format!("blocked personal detail: {summary}"),
                },
            );
            return Err(usage_err(format!(
                "refused to save note (pass --allow-personal for private notes); personal detail detected: {summary}"
            )));
        }
    }
    Ok(())
}

fn parse_keep_args(args: &[String]) -> CliResult<Parsed<KeepArgs>> {
    let mut parsed = KeepArgs {
        label: None,
        id: None,
        pins: Vec::new(),
        sources: Vec::new(),
        source_versions: Vec::new(),
        quotes: Vec::new(),
        section: None,
        evidence: Evidence::Measured,
        owner: "self".to_owned(),
        author: "agent".to_owned(),
        expires: None,
        last_worked_on: None,
        trigger_phrases: Vec::new(),
        not_read: Vec::new(),
        body: None,
        body_file: None,
        allow_personal: false,
        replace_wrong: false,
        repo: None,
        data_dir: None,
        today: None,
    };

    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        let (flag, inline) = split_flag_inline(arg);
        if matches!(flag, "--help" | "-h") {
            reject_inline_value(flag, inline)?;
            return Ok(Parsed::Help);
        }
        apply_keep_arg(flag, inline, args, &mut i, &mut parsed)?;
        i += 1;
    }
    Ok(Parsed::Value(parsed))
}

fn apply_keep_arg(
    flag: &str,
    inline: Option<&str>,
    args: &[String],
    index: &mut usize,
    parsed: &mut KeepArgs,
) -> CliResult<()> {
    match flag {
        "--label" => {
            parsed.label = Some(parse_label_arg(next_checked_arg_inline(
                args, index, inline, "--label", false,
            )?)?);
        }
        "--id" => {
            parsed.id =
                Some(next_checked_arg_inline(args, index, inline, "--id", false)?.to_owned());
        }
        "--pin" => parsed.pins.push(parse_pin_arg(next_arg_inline(
            args, index, inline, "--pin",
        )?)?),
        "--source" => parsed.sources.push(parse_source_arg(next_arg_inline(
            args, index, inline, "--source",
        )?)?),
        "--source-version" => parsed
            .source_versions
            .push(next_arg_inline(args, index, inline, "--source-version")?.to_owned()),
        "--quote" => parsed
            .quotes
            .push(next_arg_inline(args, index, inline, "--quote")?.to_owned()),
        "--section" => {
            parsed.section = Some(next_arg_inline(args, index, inline, "--section")?.to_owned());
        }
        "--evidence" => {
            parsed.evidence = parse_evidence_arg(next_checked_arg_inline(
                args,
                index,
                inline,
                "--evidence",
                false,
            )?)?;
        }
        "--owner" => next_arg_inline(args, index, inline, "--owner")?.clone_into(&mut parsed.owner),
        "--author" => {
            next_arg_inline(args, index, inline, "--author")?.clone_into(&mut parsed.author);
        }
        "--expires" => {
            parsed.expires = Some(parse_date_arg(next_checked_arg_inline(
                args,
                index,
                inline,
                "--expires",
                false,
            )?)?);
        }
        "--last-worked-on" => {
            parsed.last_worked_on = Some(parse_date_arg(next_checked_arg_inline(
                args,
                index,
                inline,
                "--last-worked-on",
                false,
            )?)?);
        }
        "--trigger-phrase" => parsed
            .trigger_phrases
            .push(next_arg_inline(args, index, inline, "--trigger-phrase")?.to_owned()),
        "--not-read" => parsed
            .not_read
            .push(next_arg_inline(args, index, inline, "--not-read")?.to_owned()),
        "--body" => parsed.body = Some(next_arg_inline(args, index, inline, "--body")?.to_owned()),
        _ => return apply_keep_option_arg(flag, inline, args, index, parsed),
    }
    Ok(())
}

fn apply_keep_option_arg(
    flag: &str,
    inline: Option<&str>,
    args: &[String],
    index: &mut usize,
    parsed: &mut KeepArgs,
) -> CliResult<()> {
    match flag {
        "--body-file" => {
            parsed.body_file = Some(PathBuf::from(next_checked_arg_inline(
                args,
                index,
                inline,
                "--body-file",
                false,
            )?));
        }
        "--allow-personal" => {
            reject_inline_value(flag, inline)?;
            parsed.allow_personal = true;
        }
        "--replace-wrong" => {
            reject_inline_value(flag, inline)?;
            parsed.replace_wrong = true;
        }
        "--repo" => {
            parsed.repo = Some(PathBuf::from(next_checked_arg_inline(
                args, index, inline, "--repo", false,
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
        other => {
            return Err(usage_err(format!(
                "unknown argument {other:?} for `passdown keep`"
            )));
        }
    }
    Ok(())
}

fn parse_label_arg(raw: &str) -> CliResult<Label> {
    match raw {
        "why" => Ok(Label::Why),
        "dont" | "don't" => Ok(Label::Dont),
        "how" => Ok(Label::How),
        "map" => Ok(Label::Map),
        "handoff" => Ok(Label::Handoff),
        other => Err(usage_err(format!(
            "invalid --label {other:?}; expected why, dont, how, map, or handoff"
        ))),
    }
}

fn parse_evidence_arg(raw: &str) -> CliResult<Evidence> {
    match raw {
        "measured" => Ok(Evidence::Measured),
        "reported" => Ok(Evidence::Reported),
        "inferred" => Ok(Evidence::Inferred),
        other => Err(usage_err(format!(
            "invalid --evidence {other:?}; expected measured, reported, or inferred"
        ))),
    }
}

fn parse_pin_arg(raw: &str) -> CliResult<PinTarget> {
    let (kind_raw, value) = raw
        .split_once('=')
        .ok_or_else(|| usage_err("invalid --pin value; expected <kind>=<value>"))?;
    let kind = match kind_raw {
        "file" => PinKind::File,
        "folder" => PinKind::Folder,
        "document" => PinKind::Document,
        "web_page" => PinKind::WebPage,
        "command" => PinKind::Command,
        "workflow" => PinKind::Workflow,
        "branch" => PinKind::Branch,
        _ => {
            return Err(usage_err(
                "invalid --pin kind; expected file, folder, document, web_page, command, workflow, or branch",
            ));
        }
    };
    if value.trim().is_empty() {
        return Err(usage_err("pin value must not be empty"));
    }
    Ok(PinTarget {
        kind,
        value: value.to_owned(),
    })
}

fn parse_source_arg(raw: &str) -> CliResult<(SourceKind, String)> {
    let (kind_raw, loc) = raw
        .split_once(':')
        .ok_or_else(|| usage_err("invalid --source value; expected <kind>:<location>"))?;
    let kind = match kind_raw {
        "code" => SourceKind::Code,
        "script" => SourceKind::Script,
        "command" => SourceKind::Command,
        "external" => SourceKind::External,
        _ => {
            return Err(usage_err(
                "invalid --source kind; expected code, script, command, or external",
            ));
        }
    };
    if loc.trim().is_empty() {
        return Err(usage_err("source location must not be empty"));
    }
    Ok((kind, loc.to_owned()))
}

// ---------------------------------------------------------------------------
// 3 & 4. passdown wrong / passdown withdraw
// ---------------------------------------------------------------------------

struct MarkStatusArgs {
    id: Option<NoteId>,
    reason: Option<String>,
    allow_personal: bool,
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
}

fn run_mark_status(args: &[String], withdraw: bool) -> CliResult<()> {
    let cmd_name = if withdraw { "withdraw" } else { "wrong" };
    let Parsed::Value(parsed) = parse_mark_status_args(args, cmd_name)? else {
        return print_subcommand_help(cmd_name);
    };
    let id = parsed
        .id
        .ok_or_else(|| usage_err(format!("usage: passdown {cmd_name} <id> [options]")))?;

    if let Some(reason) = &parsed.reason {
        let findings = scan_text("status_reason", reason);
        let secret_findings: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.severity == Severity::Secret)
            .collect();
        if !secret_findings.is_empty() {
            let summary = format_findings_summary(&secret_findings);
            return Err(usage_err(format!(
                "refused to record reason; secret detected: {summary}"
            )));
        }
        if !parsed.allow_personal {
            let personal_findings: Vec<&Finding> = findings
                .iter()
                .filter(|f| f.severity == Severity::PersonalDetail)
                .collect();
            if !personal_findings.is_empty() {
                let summary = format_findings_summary(&personal_findings);
                return Err(usage_err(format!(
                    "refused to record reason (pass --allow-personal for private notes); personal detail detected: {summary}"
                )));
            }
        }
    }

    let repo_dir = resolve_repo_dir(parsed.repo.as_deref())?;
    let data_dir = resolve_data_root(parsed.data_dir.as_deref())?;
    let (repo, cfg, paths) = require_project(&repo_dir, &data_dir)?;

    let event_log = EventLog::new(paths.state_dir.join("events.jsonl"));
    let store = NoteStore::new(paths.notes_dir, paths.state_dir);
    let extra_dirs = extra_notes_dirs(&repo.worktree_root, cfg.external_notes_dir.as_deref());

    if withdraw {
        store
            .withdraw_note_layered(&id, parsed.reason, &extra_dirs)
            .map_err(|e| store_err(&e))?;
        log_event_best_effort(
            &event_log,
            EventEntry {
                timestamp_unix: current_unix_secs(),
                kind: EventKind::Withdrawn,
                note_id: Some(id.as_str().to_owned()),
                agent: None,
                event: Some("withdraw".to_owned()),
                detail: format!("withdrew note {}", id.as_str()),
            },
        );
        write_stdout(&format!("Withdrew note {}.\n", id.as_str()))
    } else {
        store
            .mark_wrong_layered(&id, parsed.reason, &extra_dirs)
            .map_err(|e| store_err(&e))?;
        log_event_best_effort(
            &event_log,
            EventEntry {
                timestamp_unix: current_unix_secs(),
                kind: EventKind::Wrong,
                note_id: Some(id.as_str().to_owned()),
                agent: None,
                event: Some("wrong".to_owned()),
                detail: format!("marked note {} as wrong", id.as_str()),
            },
        );
        write_stdout(&format!("Marked note {} as wrong.\n", id.as_str()))
    }
}

fn parse_mark_status_args(args: &[String], cmd_name: &str) -> CliResult<Parsed<MarkStatusArgs>> {
    let mut parsed = MarkStatusArgs {
        id: None,
        reason: None,
        allow_personal: false,
        repo: None,
        data_dir: None,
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
                return Err(usage_err(format!(
                    "usage: passdown {cmd_name} <id> [options]"
                )));
            }
            parsed.id = Some(NoteId::parse(arg).map_err(|err| usage_err(err.to_string()))?);
        } else {
            let (flag, inline) = split_flag_inline(arg);
            match flag {
                "--help" | "-h" => {
                    reject_inline_value(flag, inline)?;
                    return Ok(Parsed::Help);
                }
                "--reason" => {
                    parsed.reason =
                        Some(next_arg_inline(args, &mut i, inline, "--reason")?.to_owned());
                }
                "--allow-personal" => {
                    reject_inline_value(flag, inline)?;
                    parsed.allow_personal = true;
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
                other if other.starts_with('-') => {
                    return Err(usage_err(format!(
                        "unknown option {other:?} for `passdown {cmd_name}`"
                    )));
                }
                other => {
                    if parsed.id.is_some() {
                        return Err(usage_err(format!(
                            "usage: passdown {cmd_name} <id> [options]"
                        )));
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

fn run_show(args: &[String]) -> CliResult<()> {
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
        let id = NoteId::parse(&parsed.target)
            .map_err(|_| usage_err(format!("invalid note id {:?}", parsed.target)))?;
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
                                StoreError::NoteNotFound(id.as_str().to_owned()).to_string(),
                            ));
                        }
                    }
                }
            } else if !target_path.is_file() {
                if discover_repo(&repo_dir)
                    .map_err(|e| project_err(&e))?
                    .is_some()
                {
                    return Err(usage_err(format!(
                        "note {id} not found (Passdown is not turned on for this repository; run `passdown init` or pass a note file path)"
                    )));
                }
                return Err(usage_err(format!(
                    "note {id} not found (not inside a git repository; pass a note file path or run `passdown init` inside a repo)"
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
                    .map_err(|_| usage_err(format!("invalid --now-unix value {raw:?}")))?,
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
            return Err(usage_err(format!(
                "unknown option {other:?} for `passdown show`"
            )));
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

fn run_search(args: &[String]) -> CliResult<()> {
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
                        .map_err(|_| usage_err(format!("invalid --limit value {raw:?}")))?;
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
                    return Err(usage_err(format!(
                        "unknown option {other:?} for `passdown search`"
                    )));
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

fn run_review(args: &[String]) -> CliResult<()> {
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
                StoreError::NoteNotFound(dismiss_id.as_str().to_owned()).to_string(),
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
                return Err(usage_err(format!(
                    "unknown argument {other:?} for `passdown review`"
                )));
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
    dry_run: bool,
    allow_personal: bool,
    allow_expired: bool,
}

fn run_share(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_share_args(args)? else {
        return print_subcommand_help("share");
    };
    let id = parsed
        .id
        .ok_or_else(|| usage_err("usage: passdown share <id> [options]"))?;
    let repo_dir = resolve_repo_dir(parsed.repo.as_deref())?;
    let data_dir = resolve_data_root(parsed.data_dir.as_deref())?;
    let (repo, cfg, paths) = require_project(&repo_dir, &data_dir)?;
    let today = current_utc_date()?;

    let store = NoteStore::new(paths.notes_dir.clone(), paths.state_dir.clone());
    let extra_dirs = extra_notes_dirs(&repo.worktree_root, cfg.external_notes_dir.as_deref());
    let note = store
        .load_by_id_layered(&id, &extra_dirs)
        .map_err(|e| store_err(&e))?
        .ok_or_else(|| usage_err(StoreError::NoteNotFound(id.as_str().to_owned()).to_string()))?;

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
            let _ = writeln!(
                out,
                "To approve and write, re-run with: --confirm {}",
                plan.digest
            );
            out.push_str("\n---\n");
            out.push_str(&sanitize_text(&plan.serialized_content));
            write_stdout(&out)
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
                    return Err(usage_err(format!(
                        "unknown option {other:?} for `passdown share`"
                    )));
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

fn run_pr_check(args: &[String]) -> CliResult<()> {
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
        .map_err(|err| usage_err(err.to_string()))?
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
            load_project(&eval_root, &data_dir).map_err(|err| usage_err(err.to_string()))?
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
                return Err(usage_err(format!(
                    "unknown argument {other:?} for `passdown pr-check`"
                )));
            }
        }
        i += 1;
    }
    Ok(Parsed::Value(parsed))
}

fn parse_plain_json_format(raw: &str, cmd_name: &str) -> CliResult<StatusFormat> {
    match raw {
        "plain" => Ok(StatusFormat::Plain),
        "json" => Ok(StatusFormat::Json),
        other => Err(usage_err(format!(
            "invalid --format {other:?} for `passdown {cmd_name}`; expected plain or json"
        ))),
    }
}

// ---------------------------------------------------------------------------
// 8. passdown status
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum StatusFormat {
    Plain,
    Json,
}

struct StatusArgs {
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    format: StatusFormat,
}

fn run_status(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_status_args(args)? else {
        return print_subcommand_help("status");
    };
    let repo_dir = resolve_repo_dir(parsed.repo.as_deref())?;
    let data_dir = resolve_data_root(parsed.data_dir.as_deref())?;

    let Some((repo, cfg, paths)) =
        load_project(&repo_dir, &data_dir).map_err(|err| usage_err(err.to_string()))?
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

const HOOKS_SEEN_FILE: &str = "hooks_seen.json";
const MAX_HOOKS_SEEN_BYTES: usize = 16 * 1024;

fn load_hooks_seen_markers(state_dir: &Path) -> BTreeMap<String, u64> {
    let path = state_dir.join(HOOKS_SEEN_FILE);
    let Ok(file) = fs::File::open(&path) else {
        return BTreeMap::new();
    };
    let Ok(bytes) = read_bounded(file, MAX_HOOKS_SEEN_BYTES) else {
        return BTreeMap::new();
    };
    serde_json::from_slice::<BTreeMap<String, u64>>(&bytes).unwrap_or_default()
}

fn record_hook_seen_marker_unlocked(state_dir: &Path, agent: AgentKind, timestamp_unix: u64) {
    let mut markers = load_hooks_seen_markers(state_dir);
    let key = agent.as_str();
    let should_update = markers.get(key).is_none_or(|&prev| timestamp_unix > prev);
    if !should_update {
        return;
    }
    markers.insert(key.to_owned(), timestamp_unix);
    let Ok(mut bytes) = serde_json::to_vec(&markers) else {
        return;
    };
    bytes.push(b'\n');
    if let Err(err) = write_atomic(&state_dir.join(HOOKS_SEEN_FILE), &bytes) {
        write_stderr_warning(&format!("failed to update {HOOKS_SEEN_FILE}: {err}"));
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
        "Events: {} total (saved={}, shown={}, manual_show={}, pointers_emitted={}, pointers_without_show={}, silent={}, skipped={}, wrong={}, withdrawn={}, hook_seen={}, error={})",
        events.total,
        events.saved,
        events.shown,
        events.manual_show,
        events.pointers_emitted,
        events.pointers_without_show,
        events.silent,
        events.skipped,
        events.wrong,
        events.withdrawn,
        events.hook_seen,
        events.error,
    );
    if !events.silent_reasons.is_empty() {
        let reasons: Vec<String> = events
            .silent_reasons
            .iter()
            .map(|(reason, count)| format!("{reason}={count}"))
            .collect();
        let _ = writeln!(out, "Silence reasons: {}", reasons.join(", "));
    }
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
                return Err(usage_err(format!(
                    "unknown argument {other:?} for `passdown status`"
                )));
            }
        }
        i += 1;
    }
    Ok(Parsed::Value(parsed))
}

// ---------------------------------------------------------------------------
// 8. passdown hook (ALWAYS fail open)
// ---------------------------------------------------------------------------

struct HookArgs {
    agent: AgentKind,
    event: String,
    data_dir: Option<PathBuf>,
    today: Option<CalendarDate>,
    blind_review: bool,
    max_bytes: usize,
}

fn run_hook_os(raw_args: &[OsString]) -> ExitCode {
    let fallback_agent = raw_args
        .first()
        .and_then(|raw| raw.to_str())
        .and_then(|text| text.parse::<AgentKind>().ok())
        .unwrap_or(AgentKind::Claude);
    let fallback_event = raw_args.get(1).and_then(|raw| raw.to_str()).unwrap_or("");

    let parsed = match collect_args(raw_args.to_vec()).and_then(|args| parse_hook_args(&args)) {
        Ok(parsed) => parsed,
        Err((_, message)) => {
            write_stderr_warning(&format!("hook args failed open: {message}"));
            write_hook_stdout(&format_fail_open(fallback_agent, fallback_event));
            return ExitCode::SUCCESS;
        }
    };

    let response = execute_hook_fail_open(&parsed);
    write_hook_stdout(&response);
    ExitCode::SUCCESS
}

fn write_hook_stdout(response: &str) {
    let mut out = io::stdout().lock();
    if let Err(err) = out
        .write_all(response.as_bytes())
        .and_then(|()| out.write_all(b"\n"))
        .and_then(|()| out.flush())
    {
        write_stderr_warning(&format!("failed to write hook output: {err}"));
    }
}

struct HookContext<'a> {
    parsed: &'a HookArgs,
    ev: NormalizedHookEvent,
    repo: RepoInfo,
    today: CalendarDate,
    event_log: EventLog,
    deliveries_path: PathBuf,
    delivery: DeliveryState,
    pending_events: Vec<EventEntry>,
    _project_lock: ProjectLock,
}

impl HookContext<'_> {
    fn fallback(&self) -> String {
        format_fail_open(self.parsed.agent, &self.ev.event_name)
    }

    fn log(&mut self, kind: EventKind, note_id: Option<&str>, detail: String) {
        self.pending_events.push(EventEntry {
            timestamp_unix: current_unix_secs(),
            kind,
            note_id: note_id.map(str::to_owned),
            agent: Some(self.parsed.agent.as_str().to_owned()),
            event: Some(self.ev.event_name.clone()),
            detail,
        });
    }

    fn flush_events(&mut self) {
        if self.pending_events.is_empty() {
            return;
        }
        let batch = std::mem::take(&mut self.pending_events);
        if let Err(err) = self.event_log.append_batch_unlocked(&batch) {
            write_stderr_warning(&format!("failed to flush hook events: {err}"));
        }
    }
}

fn parse_hook_from_stdin(parsed: &HookArgs) -> Option<NormalizedHookEvent> {
    if is_cursor_env(|key| std::env::var(key).ok()) {
        return None;
    }
    let raw = read_bounded(io::stdin().lock(), parsed.max_bytes).ok()?;
    let raw_obj = parse_hook_json(&raw, parsed.max_bytes).ok()?;
    if is_cursor_payload(&raw_obj) {
        return None;
    }
    parse_hook_event(parsed.agent, &parsed.event, &raw, parsed.max_bytes).ok()
}

fn execute_hook_fail_open(parsed: &HookArgs) -> String {
    let Some(ev) = parse_hook_from_stdin(parsed) else {
        return format_fail_open(parsed.agent, &parsed.event);
    };
    let event_fallback = format_fail_open(parsed.agent, &ev.event_name);

    let Some(hint_dir) = ev.project_hint_dir.as_deref() else {
        return event_fallback;
    };
    let Ok(data_dir) = resolve_data_dir(parsed.data_dir.as_deref()) else {
        return event_fallback;
    };
    let Ok(Some((repo, cfg, paths))) = load_project(hint_dir, &data_dir) else {
        return event_fallback;
    };
    let Ok(today) = parsed.today.map_or_else(current_utc_date, Ok) else {
        return event_fallback;
    };

    let project_lock = match ProjectLock::acquire(&paths.state_dir, HOOK_LOCK_TIMEOUT) {
        Ok(lock) => lock,
        Err(err) => {
            write_stderr_warning(&format!("hook lock failed open: {err}"));
            return event_fallback;
        }
    };

    let event_log = EventLog::new(paths.state_dir.join("events.jsonl"));
    let deliveries_path = paths.state_dir.join("deliveries.json");
    let hook_seen_ts = current_unix_secs();
    record_hook_seen_marker_unlocked(&paths.state_dir, parsed.agent, hook_seen_ts);
    let mut pending_events = vec![EventEntry {
        timestamp_unix: hook_seen_ts,
        kind: EventKind::HookSeen,
        note_id: None,
        agent: Some(parsed.agent.as_str().to_owned()),
        event: Some(ev.event_name.clone()),
        detail: format!("hook {} {}", parsed.agent.as_str(), ev.event_name),
    }];

    let delivery = match DeliveryState::load(&deliveries_path) {
        Ok(state) => state,
        Err(err @ (StoreError::Json(_) | StoreError::StateTooLarge { .. })) => {
            let corrupt_backup = paths.state_dir.join("deliveries.json.corrupt");
            let moved_note = match std::fs::rename(&deliveries_path, &corrupt_backup) {
                Ok(()) => "moved aside to deliveries.json.corrupt",
                Err(_) => "could not move corrupt file aside",
            };
            write_stderr_warning(&format!("corrupt delivery state ({moved_note}): {err}"));
            pending_events.push(EventEntry {
                timestamp_unix: current_unix_secs(),
                kind: EventKind::Error,
                note_id: None,
                agent: Some(parsed.agent.as_str().to_owned()),
                event: Some(ev.event_name.clone()),
                detail: format!("corrupt delivery state ({moved_note}): {err}"),
            });
            DeliveryState::default()
        }
        Err(err) => {
            write_stderr_warning(&format!("failed to read delivery state: {err}"));
            pending_events.push(EventEntry {
                timestamp_unix: current_unix_secs(),
                kind: EventKind::Error,
                note_id: None,
                agent: Some(parsed.agent.as_str().to_owned()),
                event: Some(ev.event_name.clone()),
                detail: format!("failed to read delivery state: {err}"),
            });
            let _ = event_log.append_batch_unlocked(&pending_events);
            return event_fallback;
        }
    };

    let mut ctx = HookContext {
        parsed,
        ev,
        repo,
        today,
        event_log,
        deliveries_path,
        delivery,
        pending_events,
        _project_lock: project_lock,
    };

    let response = execute_hook_with_ctx(
        &mut ctx,
        paths.notes_dir,
        paths.state_dir,
        cfg.external_notes_dir.as_deref(),
    );
    ctx.flush_events();
    response
}

fn execute_hook_with_ctx(
    ctx: &mut HookContext<'_>,
    notes_dir: PathBuf,
    state_dir: PathBuf,
    external_notes_dir: Option<&str>,
) -> String {
    if ctx.ev.is_compaction {
        if ctx.ev.has_session_id {
            ctx.delivery.reset_session(&ctx.ev.session_id);
            if let Err(err) = ctx.delivery.save(&ctx.deliveries_path) {
                ctx.log(
                    EventKind::Error,
                    None,
                    format!("failed to persist compaction reset: {err}"),
                );
            }
        }
        return ctx.fallback();
    }

    let store = NoteStore::new(notes_dir, state_dir);
    let extra_dirs = extra_notes_dirs(&ctx.repo.worktree_root, external_notes_dir);
    let load_report = match store.load_all_layered(&extra_dirs) {
        Ok(report) => report,
        Err(err) => {
            ctx.log(
                EventKind::Error,
                None,
                format!("failed to load notes: {err}"),
            );
            return ctx.fallback();
        }
    };

    let targets = extract_targets(&ctx.ev, Some(&ctx.repo.worktree_root));
    if let Some(held) = try_hold_once_for_large_read(ctx, &targets, &load_report.notes) {
        return held;
    }
    // Live probes confirmed Antigravity ignores PreToolUse context and Codex ignores
    // PreToolUse additionalContext with permissionDecision "allow"; skip general delivery
    // here so deliveries.json is not consumed before PostToolUse.
    if matches!(ctx.parsed.agent, AgentKind::Agy | AgentKind::Codex)
        && ctx.ev.event_name == "PreToolUse"
    {
        return ctx.fallback();
    }
    deliver_general_hook_notes(ctx, &targets, &load_report.notes, &store, &extra_dirs)
}

fn try_hold_once_for_large_read(
    ctx: &mut HookContext<'_>,
    targets: &ExtractedTargets,
    all_notes: &[Note],
) -> Option<String> {
    if ctx.ev.event_name != "PreToolUse" || !ctx.ev.has_session_id {
        return None;
    }
    let rel_path = targets.local_read_path.as_deref()?;
    if !is_large_local_file(&ctx.repo.worktree_root, rel_path) {
        return None;
    }

    let map_notes: Vec<Note> = all_notes
        .iter()
        .filter(|note| note.header.label == Label::Map && note.header.status != Status::Withdrawn)
        .cloned()
        .collect();
    if map_notes.is_empty() {
        return None;
    }

    let map_query = ExactMatchQuery {
        paths: vec![rel_path.to_owned()],
        ..ExactMatchQuery::default()
    };
    let matching = match_notes_exact_all(&map_notes, &map_query);
    let opts = build_hook_check_options(ctx, &[]);
    let mut outcomes = Vec::new();
    for note in matching {
        let outcome = evaluate_single_hook_outcome(ctx, note, &opts);
        let level = delivery_level(ctx.parsed.agent, &outcome);
        if outcome.body.is_some()
            && ctx.delivery.should_show(
                &ctx.ev.session_id,
                &ctx.ev.agent_key,
                note.header.id.as_str(),
                level,
            )
        {
            outcomes.push(outcome);
            if outcomes.len() >= MAX_NOTES_PER_TARGET {
                break;
            }
        }
    }
    if outcomes.is_empty() {
        return None;
    }

    let map_text =
        format_hold_map_text(ctx.parsed.agent, &outcomes, ctx.parsed.data_dir.as_deref())?;
    if !ctx
        .delivery
        .check_and_mark_hold_once(&ctx.ev.session_id, &ctx.ev.agent_key, rel_path)
    {
        return None;
    }
    for outcome in &outcomes {
        let level = delivery_level(ctx.parsed.agent, outcome);
        ctx.delivery.mark_shown_level(
            &ctx.ev.session_id,
            &ctx.ev.agent_key,
            outcome.note_id.as_str(),
            level,
        );
    }
    if let Err(err) = ctx.delivery.save(&ctx.deliveries_path) {
        ctx.log(
            EventKind::Error,
            None,
            format!("failed to save hold-once state: {err}"),
        );
        return None;
    }

    for outcome in &outcomes {
        let level = delivery_level(ctx.parsed.agent, outcome);
        let safe_path = sanitize_or_redact_secret("path", rel_path, 160, "[redacted]");
        ctx.log(
            EventKind::Shown,
            Some(outcome.note_id.as_str()),
            format!("delivery={} hold-once map for {safe_path}", level.as_str()),
        );
    }
    Some(format_hold_once(ctx.parsed.agent, &map_text))
}

fn format_hold_map_text(
    agent: AgentKind,
    outcomes: &[CheckOutcome],
    data_dir: Option<&Path>,
) -> Option<String> {
    match agent {
        AgentKind::Codex => {
            let bin_cmd = resolve_display_passdown_bin();
            let data_dir_suffix = data_dir
                .and_then(|dir| format_data_dir_arg(dir).ok())
                .map_or_else(String::new, |quoted| format!(" --data-dir {quoted}"));
            let cmds: Vec<String> = outcomes
                .iter()
                .map(|o| format!("`{bin_cmd} show {}{data_dir_suffix}`", o.note_id.as_str()))
                .collect();
            if cmds.is_empty() {
                return None;
            }
            Some(format!(
                "Passdown has a map note for this file. Run {} to read the map before reading the full file.\n\n{CODEX_HOLD_ONCE_REPEAT_NOTICE}",
                cmds.join(", ")
            ))
        }
        AgentKind::Claude | AgentKind::Agy => {
            let rendered: Vec<String> = outcomes
                .iter()
                .filter_map(|o| render_outcome(o, OutputFormat::Framed).ok())
                .filter(|s| !s.is_empty())
                .collect();
            if rendered.is_empty() {
                None
            } else {
                Some(format!(
                    "{}\n{HOLD_ONCE_REPEAT_NOTICE}",
                    rendered.join("\n")
                ))
            }
        }
    }
}

fn delivery_level(agent: AgentKind, outcome: &CheckOutcome) -> DeliveryLevel {
    if agent == AgentKind::Codex {
        // Codex hooks emit pointer-only instructions (`passdown show <id>`) without raw note bodies.
        DeliveryLevel::PointersOnly
    } else if outcome.body.is_some() {
        DeliveryLevel::FullBody
    } else {
        DeliveryLevel::PointersOnly
    }
}

fn deliver_general_hook_notes(
    ctx: &mut HookContext<'_>,
    targets: &ExtractedTargets,
    all_notes: &[Note],
    store: &NoteStore,
    extra_dirs: &[PathBuf],
) -> String {
    if ctx.ev.agent == AgentKind::Agy
        && ctx.ev.event_name == "PostToolUse"
        && ctx
            .ev
            .overwrite_base_text
            .as_deref()
            .is_none_or(str::is_empty)
    {
        ctx.log(
            EventKind::Silent,
            None,
            "agy PostToolUse missing overwrite base text".to_owned(),
        );
        return ctx.fallback();
    }

    let query = build_hook_query(ctx, targets);
    let matched = match_notes_exact_all(all_notes, &query);
    if matched.is_empty() {
        ctx.log(EventKind::Silent, None, "no matching notes".to_owned());
        return ctx.fallback();
    }

    let snapshots = collect_hook_external_snapshots(&ctx.ev, &matched);
    let now_unix = current_unix_secs();
    let (selected, receipt_updates) =
        select_hook_outcomes_and_receipts(ctx, store, extra_dirs, &matched, &snapshots, now_unix);

    if !receipt_updates.is_empty() {
        save_codex_receipts(ctx, store.state_dir(), &receipt_updates, now_unix);
    }

    if selected.is_empty() {
        ctx.log(
            EventKind::Silent,
            None,
            "no unshown matching notes".to_owned(),
        );
        return ctx.fallback();
    }

    let matched_notes: Vec<&Note> = selected.iter().map(|(note, _, _)| *note).collect();
    let outcomes: Vec<CheckOutcome> = selected.iter().map(|(_, o, _)| o.clone()).collect();
    let levels: Vec<DeliveryLevel> = selected.iter().map(|(_, _, lvl)| *lvl).collect();

    let Some(response) = format_hook_delivery_response(ctx, &query, &matched_notes, &outcomes)
    else {
        return ctx.fallback();
    };
    record_hook_deliveries(ctx, &outcomes, &levels);
    response
}

enum ReceiptUpdate {
    Upsert(ExternalReceipt),
    Remove(NoteId),
}

fn select_hook_outcomes_and_receipts<'a>(
    ctx: &HookContext<'_>,
    store: &NoteStore,
    extra_dirs: &[PathBuf],
    matched: &[&'a Note],
    snapshots: &[ExternalSnapshot],
    now_unix: u64,
) -> (
    Vec<(&'a Note, CheckOutcome, DeliveryLevel)>,
    Vec<ReceiptUpdate>,
) {
    let is_blind_or_reviewer = ctx.parsed.blind_review || ctx.ev.is_reviewer;
    let track_codex_receipts = ctx.parsed.agent == AgentKind::Codex
        && ctx.ev.event_name == "PostToolUse"
        && !ctx.ev.is_search_web
        && !is_blind_or_reviewer
        && !snapshots.is_empty();
    let mut receipt_updates: Vec<ReceiptUpdate> = Vec::new();
    let opts = build_hook_check_options(ctx, snapshots);
    let mut selected: Vec<(&'a Note, CheckOutcome, DeliveryLevel)> = Vec::new();

    for &note in matched {
        let already_full_shown = ctx.ev.has_session_id
            && ctx.delivery.was_shown(
                &ctx.ev.session_id,
                &ctx.ev.agent_key,
                note.header.id.as_str(),
            );
        if already_full_shown {
            if track_codex_receipts && note_has_snapshot(note, snapshots) {
                let outcome = evaluate_single_hook_outcome(ctx, note, &opts);
                record_codex_receipt_update(
                    store,
                    extra_dirs,
                    note,
                    &outcome.verdict,
                    now_unix,
                    &mut receipt_updates,
                );
            }
            continue;
        }
        let outcome = evaluate_single_hook_outcome(ctx, note, &opts);
        if track_codex_receipts && note_has_snapshot(note, snapshots) {
            record_codex_receipt_update(
                store,
                extra_dirs,
                note,
                &outcome.verdict,
                now_unix,
                &mut receipt_updates,
            );
        }
        if matches!(outcome.verdict, Verdict::Withdrawn) {
            continue;
        }
        if selected.len() >= MAX_NOTES_PER_TARGET {
            if track_codex_receipts {
                continue;
            }
            break;
        }
        let level = delivery_level(ctx.parsed.agent, &outcome);
        if ctx.ev.has_session_id
            && !ctx.delivery.should_show(
                &ctx.ev.session_id,
                &ctx.ev.agent_key,
                outcome.note_id.as_str(),
                level,
            )
        {
            continue;
        }
        selected.push((note, outcome, level));
        if selected.len() >= MAX_NOTES_PER_TARGET && !track_codex_receipts {
            break;
        }
    }

    (selected, receipt_updates)
}

fn build_hook_query(ctx: &HookContext<'_>, targets: &ExtractedTargets) -> ExactMatchQuery {
    let include_handoff = (ctx.ev.event_name == "SessionStart"
        || (ctx.ev.agent == AgentKind::Agy
            && ctx.ev.event_name == "PreInvocation"
            && ctx.ev.prompt_text.is_some())
        || ctx.ev.event_name == "UserPromptSubmit")
        && !ctx.ev.is_helper
        && !ctx.ev.is_reviewer
        && !ctx.parsed.blind_review
        && ctx
            .repo
            .branch
            .as_deref()
            .is_some_and(|b| !b.is_empty() && b != "main" && b != "master");

    ExactMatchQuery {
        paths: targets.paths.clone(),
        urls: targets.urls.clone(),
        commands: targets.commands.clone(),
        errors: targets.errors.clone(),
        prompt_text: targets.prompt_text.clone(),
        branch: ctx.repo.branch.clone(),
        include_handoff,
    }
}

fn build_hook_check_options<'a>(
    ctx: &'a HookContext<'_>,
    snapshots: &'a [ExternalSnapshot],
) -> CheckOptions<'a> {
    CheckOptions {
        repo_root: Some(&ctx.repo.worktree_root),
        today: ctx.today,
        audience: Audience::SelfAuthor,
        blind_review: ctx.parsed.blind_review || ctx.ev.is_reviewer,
        external_snapshots: snapshots,
    }
}

fn evaluate_single_hook_outcome(
    ctx: &HookContext<'_>,
    note: &Note,
    opts: &CheckOptions<'_>,
) -> CheckOutcome {
    let mut outcome = check_note(note, opts);
    if ctx.ev.is_search_web && !matches!(outcome.verdict, Verdict::Withdrawn | Verdict::MarkedWrong)
    {
        outcome.verdict = Verdict::PointersOnly {
            reason: "web search summary is unstable; open the page directly to verify".to_owned(),
        };
        outcome.body = None;
    }
    outcome
}

fn format_hook_delivery_response(
    ctx: &HookContext<'_>,
    query: &ExactMatchQuery,
    matched_notes: &[&Note],
    outcomes: &[CheckOutcome],
) -> Option<String> {
    match ctx.parsed.agent {
        AgentKind::Codex => {
            let ids: Vec<NoteId> = outcomes.iter().map(|o| o.note_id.clone()).collect();
            let target_label = select_codex_target_label(matched_notes, query);
            let bin_cmd = resolve_display_passdown_bin();
            Some(format_codex_pointer_with_bin_and_data_dir(
                &ctx.ev.event_name,
                &ids,
                target_label,
                ctx.parsed.blind_review || ctx.ev.is_reviewer,
                &bin_cmd,
                ctx.parsed.data_dir.as_deref(),
            ))
        }
        AgentKind::Claude | AgentKind::Agy => {
            if ctx.ev.agent == AgentKind::Agy
                && ctx.ev.event_name == "PostToolUse"
                && ctx
                    .ev
                    .overwrite_base_text
                    .as_deref()
                    .is_none_or(str::is_empty)
            {
                return None;
            }
            let rendered: Vec<String> = outcomes
                .iter()
                .filter_map(|o| render_outcome(o, OutputFormat::Framed).ok())
                .filter(|s| !s.is_empty())
                .collect();
            if rendered.is_empty() {
                return None;
            }
            let joined = rendered.join("\n");
            Some(format_context_injection(
                ctx.ev.agent,
                &ctx.ev.event_name,
                &joined,
                ctx.ev.overwrite_base_text.as_deref(),
            ))
        }
    }
}

fn record_hook_deliveries(
    ctx: &mut HookContext<'_>,
    outcomes: &[CheckOutcome],
    levels: &[DeliveryLevel],
) {
    if ctx.ev.has_session_id {
        for (outcome, &level) in outcomes.iter().zip(levels.iter()) {
            ctx.delivery.mark_shown_level(
                &ctx.ev.session_id,
                &ctx.ev.agent_key,
                outcome.note_id.as_str(),
                level,
            );
        }
        if let Err(err) = ctx.delivery.save(&ctx.deliveries_path) {
            ctx.log(
                EventKind::Error,
                None,
                format!("failed to save delivery state: {err}"),
            );
        }
    }
    for (outcome, &level) in outcomes.iter().zip(levels.iter()) {
        ctx.log(
            EventKind::Shown,
            Some(outcome.note_id.as_str()),
            format!(
                "verdict={} delivery={}",
                outcome.verdict.as_str(),
                level.as_str()
            ),
        );
    }
}

fn note_has_snapshot(note: &Note, snapshots: &[ExternalSnapshot]) -> bool {
    note.header.sources.iter().any(|src| {
        src.kind == SourceKind::External
            && snapshots.iter().any(|snap| snap.location == src.location)
    })
}

fn record_codex_receipt_update(
    store: &NoteStore,
    extra_dirs: &[PathBuf],
    note: &Note,
    verdict: &Verdict,
    now_unix: u64,
    out: &mut Vec<ReceiptUpdate>,
) {
    if !matches!(verdict, Verdict::Valid | Verdict::FileChangedSince { .. }) {
        out.push(ReceiptUpdate::Remove(note.header.id.clone()));
        return;
    }
    let Ok(Some((disk_note, note_sha256))) =
        store.load_by_id_layered_for_audience_with_sha256(&note.header.id, extra_dirs, false)
    else {
        return;
    };
    if disk_note != *note {
        return;
    }
    if let Some(receipt) = ExternalReceipt::from_outcome(
        note,
        &note_sha256,
        verdict,
        now_unix,
        DEFAULT_RECEIPT_TTL_SECS,
    ) {
        out.push(ReceiptUpdate::Upsert(receipt));
    }
}

fn save_codex_receipts(
    ctx: &mut HookContext<'_>,
    state_dir: &Path,
    updates: &[ReceiptUpdate],
    now_unix: u64,
) {
    let path = state_dir.join(RECEIPTS_FILE_NAME);
    let mut cache = ExternalReceiptCache::load_fail_open(&path, now_unix);
    let mut changed = false;
    for update in updates {
        match update {
            ReceiptUpdate::Upsert(receipt) => {
                cache.upsert(receipt.clone(), now_unix);
                changed = true;
            }
            ReceiptUpdate::Remove(note_id) => {
                changed |= cache.remove(note_id);
            }
        }
    }
    if !changed {
        return;
    }
    if let Err(err) = cache.save(&path, now_unix) {
        ctx.log(
            EventKind::Error,
            None,
            format!("failed to save external receipts: {err}"),
        );
    }
}

fn collect_hook_external_snapshots(
    ev: &NormalizedHookEvent,
    notes: &[&Note],
) -> Vec<ExternalSnapshot> {
    if ev.event_name != "PostToolUse" || ev.is_search_web {
        return Vec::new();
    }
    let Some(fetch_url) = ev.fetch_url.as_deref() else {
        return Vec::new();
    };
    let fetch_norm = fetch_url.trim().trim_end_matches('/');
    if fetch_norm.is_empty() {
        return Vec::new();
    }
    let Some(result_text) = ev.tool_result_text.as_deref() else {
        return Vec::new();
    };

    let mut snapshots = Vec::new();
    for note in notes {
        for source in &note.header.sources {
            if source.kind != SourceKind::External {
                continue;
            }
            let src_norm = source.location.trim().trim_end_matches('/');
            if src_norm == fetch_norm
                && !snapshots
                    .iter()
                    .any(|s: &ExternalSnapshot| s.location == source.location)
            {
                snapshots.push(ExternalSnapshot {
                    location: source.location.clone(),
                    text: result_text.to_owned(),
                    version: ev.tool_result_version.clone(),
                });
            }
        }
    }
    snapshots
}

fn select_codex_target_label(matched_notes: &[&Note], query: &ExactMatchQuery) -> &'static str {
    let mut relevant_kind: Option<PinKind> = None;
    let mut relevant_mixed = false;
    let mut any_kind: Option<PinKind> = None;
    let mut any_mixed = false;

    for note in matched_notes {
        for pin in &note.header.pinned_to {
            record_pin_kind(pin.kind, &mut any_kind, &mut any_mixed);
            if pin_kind_relevant_to_query(pin.kind, note.header.label, query) {
                record_pin_kind(pin.kind, &mut relevant_kind, &mut relevant_mixed);
            }
        }
    }

    let chosen = if relevant_mixed {
        None
    } else if relevant_kind.is_some() {
        relevant_kind
    } else if any_mixed {
        None
    } else {
        any_kind
    };

    match chosen {
        Some(PinKind::File) => "this file",
        Some(PinKind::Folder) => "this folder",
        Some(PinKind::Document) => "this document",
        Some(PinKind::WebPage) => "this web page",
        Some(PinKind::Command) => "this command",
        Some(PinKind::Workflow) => "this workflow",
        Some(PinKind::Branch) => "this branch",
        None => "this target",
    }
}

fn record_pin_kind(kind: PinKind, slot: &mut Option<PinKind>, mixed: &mut bool) {
    match *slot {
        None => *slot = Some(kind),
        Some(existing) if existing != kind => *mixed = true,
        Some(_) => {}
    }
}

fn pin_kind_relevant_to_query(kind: PinKind, label: Label, query: &ExactMatchQuery) -> bool {
    match kind {
        PinKind::File => !query.paths.is_empty() || query.prompt_text.is_some(),
        PinKind::Folder => !query.paths.is_empty(),
        PinKind::Document => {
            !query.paths.is_empty() || !query.urls.is_empty() || query.prompt_text.is_some()
        }
        PinKind::WebPage => !query.urls.is_empty() || query.prompt_text.is_some(),
        PinKind::Command | PinKind::Workflow => {
            !query.commands.is_empty() || !query.errors.is_empty()
        }
        PinKind::Branch => query.include_handoff && label == Label::Handoff,
    }
}

fn is_large_local_file(repo_root: &Path, rel_path: &str) -> bool {
    let Ok(canon_target) = resolve_repo_file_checked(repo_root, rel_path) else {
        return false;
    };
    let Ok(meta) = fs::metadata(&canon_target) else {
        return false;
    };
    if meta.len() >= HOLD_ONCE_MIN_BYTES {
        return true;
    }
    let Ok(file) = fs::File::open(&canon_target) else {
        return false;
    };
    let mut buf = Vec::new();
    if file
        .take(HOLD_ONCE_MIN_BYTES)
        .read_to_end(&mut buf)
        .is_err()
    {
        return false;
    }
    count_lines_bytes(&buf) >= HOLD_ONCE_MIN_LINES
}

fn count_lines_bytes(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    let mut newlines = 0usize;
    for &b in bytes {
        if b == b'\n' {
            newlines += 1;
        }
    }
    if bytes.last() == Some(&b'\n') {
        newlines
    } else {
        newlines + 1
    }
}

fn parse_hook_args(args: &[String]) -> CliResult<HookArgs> {
    let Some(agent_raw) = args.first() else {
        return Err(usage_err(
            "usage: passdown hook <claude|agy|codex> <event> [options]",
        ));
    };
    let agent: AgentKind = agent_raw
        .parse()
        .map_err(|err: passdown::hooks::ParseAgentError| usage_err(err.to_string()))?;
    let Some(event_raw) = args.get(1) else {
        return Err(usage_err(
            "usage: passdown hook <claude|agy|codex> <event> [options]",
        ));
    };

    let mut parsed = HookArgs {
        agent,
        event: event_raw.clone(),
        data_dir: None,
        today: None,
        blind_review: false,
        max_bytes: DEFAULT_MAX_HOOK_BYTES,
    };

    let expected_marker = format!("passdown-hook:{}", agent.as_str());
    let mut i = 2usize;
    while let Some(arg) = args.get(i) {
        if arg == "#"
            && args.get(i + 1).map(String::as_str) == Some(expected_marker.as_str())
            && i + 2 == args.len()
        {
            break;
        }
        match arg.as_str() {
            "--data-dir" => {
                parsed.data_dir = Some(PathBuf::from(next_arg(args, &mut i, "--data-dir")?));
            }
            "--today" => parsed.today = Some(parse_date_arg(next_arg(args, &mut i, "--today")?)?),
            "--blind-review" => parsed.blind_review = true,
            "--max-bytes" => {
                let raw = next_arg(args, &mut i, "--max-bytes")?;
                parsed.max_bytes = raw
                    .parse::<usize>()
                    .map_err(|_| usage_err(format!("invalid --max-bytes value {raw:?}")))?;
            }
            other => {
                return Err(usage_err(format!(
                    "unknown argument {other:?} for `passdown hook`"
                )));
            }
        }
        i += 1;
    }
    Ok(parsed)
}

// ---------------------------------------------------------------------------
// 9. passdown setup-hooks
// ---------------------------------------------------------------------------

struct SetupHooksArgs {
    agent: Option<AgentKind>,
    settings: Option<PathBuf>,
    bin: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    timeout: u64,
    uninstall: bool,
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.is_file() && fs::metadata(path).is_ok_and(|meta| meta.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

fn find_executable_in_path(name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    let exe_suffix = std::env::consts::EXE_SUFFIX;
    std::env::split_paths(&path_var).any(|dir| {
        is_executable_file(&dir.join(name))
            || (!exe_suffix.is_empty()
                && !name.to_ascii_lowercase().ends_with(exe_suffix)
                && is_executable_file(&dir.join(format!("{name}{exe_suffix}"))))
    })
}

fn resolve_display_passdown_bin() -> String {
    if find_executable_in_path("passdown") {
        return "passdown".to_owned();
    }
    std::env::current_exe()
        .ok()
        .and_then(|exe| format_command_binary(&exe).ok())
        .unwrap_or_else(|| "passdown".to_owned())
}

fn run_setup_hooks(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_setup_hooks_args(args)? else {
        return print_subcommand_help("setup-hooks");
    };
    let agent = parsed
        .agent
        .ok_or_else(|| usage_err("missing required --agent <claude|agy|codex>"))?;
    let settings = parsed
        .settings
        .ok_or_else(|| usage_err("missing required --settings <path>"))?;
    let bin = if let Some(explicit) = parsed.bin {
        explicit
    } else if parsed.uninstall {
        PathBuf::new()
    } else {
        std::env::current_exe().map_err(|err| {
            (
                ExitCode::from(1),
                format!("cannot determine passdown binary path: {err}"),
            )
        })?
    };

    if !parsed.uninstall {
        let bin_str = bin.to_string_lossy();
        let has_sep = bin_str.contains('/') || bin_str.contains('\\');
        let ok = if has_sep {
            is_executable_file(&bin)
        } else {
            find_executable_in_path(&bin_str)
        };
        if !ok {
            write_stderr_warning(&format!(
                "configured binary {} is not an executable file or not found on PATH",
                bin.display()
            ));
        }
    }

    let result = setup_hooks_in_file_with_data_dir(
        agent,
        &settings,
        &bin,
        parsed.timeout,
        parsed.uninstall,
        parsed.data_dir.as_deref(),
    )
    .map_err(|err| usage_err(err.to_string()))?;
    let status = if result.changed {
        "changed"
    } else {
        "unchanged"
    };
    write_stdout(&format!("{}\nStatus: {status}\n", result.message))
}

fn parse_setup_hooks_args(args: &[String]) -> CliResult<Parsed<SetupHooksArgs>> {
    let mut parsed = SetupHooksArgs {
        agent: None,
        settings: None,
        bin: None,
        data_dir: None,
        timeout: DEFAULT_HOOK_TIMEOUT_SECS,
        uninstall: false,
    };
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        let (flag, inline) = split_flag_inline(arg);
        match flag {
            "--help" | "-h" => {
                reject_inline_value(flag, inline)?;
                return Ok(Parsed::Help);
            }
            "--agent" => {
                let raw = next_checked_arg_inline(args, &mut i, inline, "--agent", false)?;
                parsed.agent = Some(
                    raw.parse()
                        .map_err(|err: passdown::hooks::ParseAgentError| {
                            usage_err(err.to_string())
                        })?,
                );
            }
            "--settings" => {
                parsed.settings = Some(PathBuf::from(next_checked_arg_inline(
                    args,
                    &mut i,
                    inline,
                    "--settings",
                    false,
                )?));
            }
            "--bin" => {
                parsed.bin = Some(PathBuf::from(next_checked_arg_inline(
                    args, &mut i, inline, "--bin", false,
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
            "--timeout" => {
                let raw = next_checked_arg_inline(args, &mut i, inline, "--timeout", false)?;
                parsed.timeout = raw
                    .parse::<u64>()
                    .map_err(|_| usage_err(format!("invalid --timeout value {raw:?}")))?;
            }
            "--uninstall" => {
                reject_inline_value(flag, inline)?;
                parsed.uninstall = true;
            }
            other => {
                return Err(usage_err(format!(
                    "unknown argument {other:?} for `passdown setup-hooks`"
                )));
            }
        }
        i += 1;
    }
    Ok(Parsed::Value(parsed))
}

// ---------------------------------------------------------------------------
// 10. passdown inspect-hook (preserved)
// ---------------------------------------------------------------------------

fn run_inspect_hook(args: &[String]) -> CliResult<()> {
    let Parsed::Value(max_bytes) = parse_max_bytes(args)? else {
        return print_subcommand_help("inspect-hook");
    };
    let raw =
        read_bounded(io::stdin().lock(), max_bytes).map_err(|err| usage_err(err.to_string()))?;
    let envelope = parse_hook_payload(&raw, max_bytes).map_err(|err| usage_err(err.to_string()))?;
    let output = serde_json::to_string(&envelope).map_err(|err| {
        (
            ExitCode::from(1),
            format!("failed to serialize output: {err}"),
        )
    })?;
    write_stdout(&format!("{output}\n"))
}

fn parse_max_bytes(args: &[String]) -> CliResult<Parsed<usize>> {
    match args {
        [] => Ok(Parsed::Value(DEFAULT_MAX_HOOK_BYTES)),
        [flag] if matches!(flag.as_str(), "--help" | "-h") => Ok(Parsed::Help),
        [raw] => {
            let (flag, inline) = split_flag_inline(raw);
            if flag == "--max-bytes" {
                let value = inline.ok_or_else(|| usage_err("missing value for --max-bytes"))?;
                return value
                    .parse::<usize>()
                    .map(Parsed::Value)
                    .map_err(|_| usage_err(format!("invalid --max-bytes value {value:?}")));
            }
            Err(usage_err("usage: passdown inspect-hook [--max-bytes <N>]"))
        }
        [flag, value] if flag == "--max-bytes" => value
            .parse::<usize>()
            .map(Parsed::Value)
            .map_err(|_| usage_err(format!("invalid --max-bytes value {value:?}"))),
        _ => Err(usage_err("usage: passdown inspect-hook [--max-bytes <N>]")),
    }
}

// ---------------------------------------------------------------------------
// 11. passdown mcp
// ---------------------------------------------------------------------------

struct McpArgs {
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    today: Option<CalendarDate>,
}

fn run_mcp(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_mcp_args(args)? else {
        return print_subcommand_help("mcp");
    };
    let repo_dir = resolve_repo_dir(parsed.repo.as_deref())?;
    let config = McpConfig::new(repo_dir, parsed.data_dir, parsed.today);
    serve_stdio(io::stdin().lock(), io::stdout().lock(), &config)
        .map_err(|err| (ExitCode::from(1), format!("mcp stdio error: {err}")))
}

fn parse_mcp_args(args: &[String]) -> CliResult<Parsed<McpArgs>> {
    let mut parsed = McpArgs {
        repo: None,
        data_dir: None,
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
            "--today" => {
                parsed.today = Some(parse_date_arg(next_checked_arg_inline(
                    args, &mut i, inline, "--today", false,
                )?)?);
            }
            other => {
                return Err(usage_err(format!(
                    "unknown argument {other:?} for `passdown mcp`"
                )));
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

fn run_open(args: &[String]) -> CliResult<()> {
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
                return Err(usage_err(format!(
                    "unknown argument {other:?} for `passdown open`"
                )));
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

fn run_handover(args: &[String]) -> CliResult<()> {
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
                return Err(usage_err(format!(
                    "unknown argument {other:?} for `passdown handover`"
                )));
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

fn run_agents_index(args: &[String]) -> CliResult<()> {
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
                return Err(usage_err(format!(
                    "unknown argument {other:?} for `passdown agents-index`"
                )));
            }
        }
        i += 1;
    }
    Ok(Parsed::Value(parsed))
}

// ---------------------------------------------------------------------------
// 13. passdown guard
// ---------------------------------------------------------------------------

fn run_guard(args: &[String]) -> CliResult<()> {
    match args {
        [flag] if matches!(flag.as_str(), "--help" | "-h" | "help") => {
            print_subcommand_help("guard")
        }
        [help, sub] if help == "help" => print_guard_subcommand_help(sub),
        [help, sub, extra, ..] if help == "help" => Err(usage_err(format!(
            "unexpected argument {extra:?} for guard help {sub}"
        ))),
        [flag, extra, ..] if matches!(flag.as_str(), "--help" | "-h") => Err(usage_err(format!(
            "unexpected argument {extra:?} for guard {flag}"
        ))),
        [sub, rest @ ..] => match sub.as_str() {
            "add" => run_guard_add(rest),
            "test" => run_guard_test(rest),
            "check" => run_guard_check(rest),
            "promote" => run_guard_promote(rest),
            "record" => run_guard_record(rest),
            "list" => run_guard_list(rest),
            other => Err(usage_err(format!(
                "unknown `guard` subcommand {other:?}; expected add, test, check, promote, record, or list"
            ))),
        },
        [] => Err(usage_err(
            "missing `guard` subcommand; expected add, test, check, promote, record, or list",
        )),
    }
}

fn print_guard_subcommand_help(sub: &str) -> CliResult<()> {
    let text = match sub {
        "add" => "Usage: passdown guard add (--from <path> | --id <id> --note-id <id> --path <glob>... --pattern <text> --bad-example <text> --bad-variant <text> --reason <text> --evidence <text>) [--language <lang>] [--safe-example <text>]... [--reverted-hunk-hash <hash>]... [--also-contains <pattern>]... [--unless-contains <pattern>]... [--required-path <glob>]... [--owner <name>] [--created <YYYY-MM-DD>] [--repo <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>] [--allow-personal] [--format plain|json]\n",
        "test" => "Usage: passdown guard test <id-or-path> [--guards-dir <dir>] [--repo <dir>] [--data-dir <dir>] [--format plain|json]\n",
        "check" => "Usage: passdown guard check --diff <path>|- [--guards-dir <dir>] [--repo <dir>] [--data-dir <dir>] [--record-stats] [--format plain|json]\n",
        "promote" => "Usage: passdown guard promote <id> [--guards-dir <dir>] [--repo <dir>] [--data-dir <dir>] [--format plain|json]\n",
        "record" => "Usage: passdown guard record <id> (--outcome <accepted|overridden> | --reset) [--repo <dir>] [--data-dir <dir>] [--format plain|json]\n",
        "list" => "Usage: passdown guard list [--guards-dir <dir>] [--repo <dir>] [--data-dir <dir>] [--format plain|json]\n",
        other => {
            return Err(usage_err(format!(
                "unknown `guard` subcommand {other:?}; expected add, test, check, promote, record, or list"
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
                .map_err(|err| usage_err(err.to_string()))?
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
        match arg.as_str() {
            "--from" => a.from = Some(PathBuf::from(next_arg(args, &mut i, "--from")?)),
            "--id" => a.id = Some(next_arg(args, &mut i, "--id")?.to_owned()),
            "--note-id" => a.note_id = Some(next_arg(args, &mut i, "--note-id")?.to_owned()),
            "--path" => a.paths.push(next_arg(args, &mut i, "--path")?.to_owned()),
            "--language" => {
                a.language = Some(
                    next_arg(args, &mut i, "--language")?
                        .parse::<GuardLanguage>()
                        .map_err(|e| usage_err(e.to_string()))?,
                );
            }
            "--pattern" => a.pattern = Some(next_arg(args, &mut i, "--pattern")?.to_owned()),
            "--bad-example" => {
                a.bad_example = Some(next_arg(args, &mut i, "--bad-example")?.to_owned());
            }
            "--bad-variant" => {
                a.bad_variant = Some(next_arg(args, &mut i, "--bad-variant")?.to_owned());
            }
            "--safe-example" => {
                a.safe_examples
                    .push(next_arg(args, &mut i, "--safe-example")?.to_owned());
            }
            "--reverted-hunk-hash" => {
                a.hashes
                    .push(next_arg(args, &mut i, "--reverted-hunk-hash")?.to_owned());
            }
            "--reason" => a.reason = Some(next_arg(args, &mut i, "--reason")?.to_owned()),
            "--evidence" => a.evidence = Some(next_arg(args, &mut i, "--evidence")?.to_owned()),
            "--also-contains" => a.conditions.push(GuardCondition::AlsoContains {
                pattern: next_arg(args, &mut i, "--also-contains")?.to_owned(),
            }),
            "--unless-contains" => a.conditions.push(GuardCondition::UnlessContains {
                pattern: next_arg(args, &mut i, "--unless-contains")?.to_owned(),
            }),
            "--required-path" => a.conditions.push(GuardCondition::RequiredPath {
                glob: next_arg(args, &mut i, "--required-path")?.to_owned(),
            }),
            "--owner" => a.owner = Some(next_arg(args, &mut i, "--owner")?.to_owned()),
            "--created" => a.created = Some(parse_date_arg(next_arg(args, &mut i, "--created")?)?),
            "--repo" => a.repo = Some(PathBuf::from(next_arg(args, &mut i, "--repo")?)),
            "--data-dir" => {
                a.data_dir = Some(PathBuf::from(next_arg(args, &mut i, "--data-dir")?));
            }
            "--today" => a.today = Some(parse_date_arg(next_arg(args, &mut i, "--today")?)?),
            "--allow-personal" => a.allow_personal = true,
            "--format" => {
                a.format = Some(parse_plain_json_format(
                    next_arg(args, &mut i, "--format")?,
                    "guard add",
                )?);
            }
            other => {
                return Err(usage_err(format!(
                    "unknown argument {other:?} for `passdown guard add`"
                )));
            }
        }
        i += 1;
    }
    Ok(Parsed::Value(a))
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
                guard.note_id.as_str()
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
            .ok_or_else(|| guard_err(GuardError::NotFound(target)))?;
        (guard, guards)
    } else {
        let guard = load_guard_from_path(Path::new(&target)).map_err(guard_err)?;
        let others = if let Some(dir) = pos.guards_dir.as_deref() {
            load_clean_guards(dir, true)?
        } else {
            let repo_dir = resolve_repo_dir(pos.repo.as_deref())?;
            let data_root = resolve_data_root(pos.data_dir.as_deref())?;
            if let Some((_, _, paths)) =
                load_project(&repo_dir, &data_root).map_err(|e| usage_err(e.to_string()))?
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
            format!("guard {:?} failed admission gate", report.guard_id),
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
        if matches!(flag, "--help" | "-h") {
            reject_inline_value(flag, inline)?;
            return Ok(Parsed::Help);
        }
        match arg.as_str() {
            "--guards-dir" => {
                guards_dir = Some(PathBuf::from(next_arg(args, &mut i, "--guards-dir")?));
            }
            "--repo" => repo = Some(PathBuf::from(next_arg(args, &mut i, "--repo")?)),
            "--data-dir" => data_dir = Some(PathBuf::from(next_arg(args, &mut i, "--data-dir")?)),
            "--format" => {
                format = parse_plain_json_format(next_arg(args, &mut i, "--format")?, cmd)?;
            }
            other if !other.starts_with('-') && target.is_none() => target = Some(other.to_owned()),
            other => {
                return Err(usage_err(format!(
                    "unknown argument {other:?} for `passdown {cmd}`"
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

fn run_guard_check(args: &[String]) -> CliResult<()> {
    let (mut guards_dir, mut repo, mut data_dir, mut diff_src) = (None, None, None, None);
    let mut format = StatusFormat::Plain;
    let mut record_stats = false;
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        let (flag, inline) = split_flag_inline(arg);
        if matches!(flag, "--help" | "-h") {
            reject_inline_value(flag, inline)?;
            return print_guard_subcommand_help("check");
        }
        match arg.as_str() {
            "--guards-dir" => {
                guards_dir = Some(PathBuf::from(next_arg(args, &mut i, "--guards-dir")?));
            }
            "--diff" => diff_src = Some(next_arg(args, &mut i, "--diff")?.to_owned()),
            "--repo" => repo = Some(PathBuf::from(next_arg(args, &mut i, "--repo")?)),
            "--data-dir" => data_dir = Some(PathBuf::from(next_arg(args, &mut i, "--data-dir")?)),
            "--record-stats" => record_stats = true,
            "--format" => {
                format =
                    parse_plain_json_format(next_arg(args, &mut i, "--format")?, "guard check")?;
            }
            other => {
                return Err(usage_err(format!(
                    "unknown argument {other:?} for `passdown guard check`"
                )));
            }
        }
        i += 1;
    }
    let diff_src =
        diff_src.ok_or_else(|| usage_err("provide --diff <path>|- for `guard check`"))?;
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
        match discover_repo(repo_dir).map_err(guard_err)? {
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
        .ok_or_else(|| guard_err(GuardError::NotFound(id.as_str().to_owned())))?;
    let report = run_admission_gate(&guard, &guards);
    if !report.passed {
        emit_admission_report(&report, pos.format, None)?;
        return Err((
            ExitCode::from(1),
            format!(
                "guard {:?} failed admission gate; remains {}",
                id.as_str(),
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

fn run_guard_record(args: &[String]) -> CliResult<()> {
    let (mut id_raw, mut outcome_raw) = (None, None);
    let (mut repo, mut data_dir) = (None, None);
    let mut reset = false;
    let mut format = StatusFormat::Plain;
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        let (flag, inline) = split_flag_inline(arg);
        if matches!(flag, "--help" | "-h") {
            reject_inline_value(flag, inline)?;
            return print_guard_subcommand_help("record");
        }
        match arg.as_str() {
            "--outcome" => outcome_raw = Some(next_arg(args, &mut i, "--outcome")?.to_owned()),
            "--reset" => reset = true,
            "--repo" => repo = Some(PathBuf::from(next_arg(args, &mut i, "--repo")?)),
            "--data-dir" => data_dir = Some(PathBuf::from(next_arg(args, &mut i, "--data-dir")?)),
            "--format" => {
                format =
                    parse_plain_json_format(next_arg(args, &mut i, "--format")?, "guard record")?;
            }
            other if !other.starts_with('-') && id_raw.is_none() => id_raw = Some(other.to_owned()),
            other => {
                return Err(usage_err(format!(
                    "unknown argument {other:?} for `passdown guard record`"
                )));
            }
        }
        i += 1;
    }
    let id = id_raw
        .ok_or_else(|| usage_err("missing <id> for `guard record`"))?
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
                "invalid --outcome {other:?}; expected accepted or overridden"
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
        if matches!(flag, "--help" | "-h") {
            reject_inline_value(flag, inline)?;
            return print_guard_subcommand_help("list");
        }
        match arg.as_str() {
            "--guards-dir" => {
                guards_dir = Some(PathBuf::from(next_arg(args, &mut i, "--guards-dir")?));
            }
            "--repo" => repo = Some(PathBuf::from(next_arg(args, &mut i, "--repo")?)),
            "--data-dir" => data_dir = Some(PathBuf::from(next_arg(args, &mut i, "--data-dir")?)),
            "--format" => {
                format =
                    parse_plain_json_format(next_arg(args, &mut i, "--format")?, "guard list")?;
            }
            other => {
                return Err(usage_err(format!(
                    "unknown argument {other:?} for `passdown guard list`"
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

// ---------------------------------------------------------------------------
// passdown self-test
// ---------------------------------------------------------------------------

fn run_self_test_cmd(args: &[String]) -> CliResult<()> {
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
                            "invalid --format {other:?}; expected plain or json"
                        )));
                    }
                };
            }
            other => {
                return Err(usage_err(format!(
                    "unknown argument {other:?} for `passdown self-test`"
                )));
            }
        }
        i += 1;
    }
    Ok(Parsed::Value(format))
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
