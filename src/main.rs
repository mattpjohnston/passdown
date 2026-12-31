#![forbid(unsafe_code)]

mod cli;

use std::ffi::OsString;
use std::io::{self, Write as _};
use std::process::ExitCode;

use passdown::sanitize::sanitize_single_line_capped;
use passdown::secrets::sanitize_or_redact_secret;

use crate::cli::audit_md::run_audit_md;
use crate::cli::draft::run_draft;
use crate::cli::guard::run_guard;
use crate::cli::hooks_cmd::{run_hook_os, run_inspect_hook, run_mcp, run_setup_hooks};
use crate::cli::inbox::run_inbox;
use crate::cli::init_keep::{run_init, run_keep, run_mark_status};
use crate::cli::query::{run_list, run_search, run_show};
use crate::cli::scan::run_scan;
use crate::cli::status_open::{run_open, run_self_test_cmd, run_status};
use crate::cli::team::{
    run_agents_index, run_handover, run_pr_check, run_reverify, run_review, run_share,
};
use crate::cli::{collect_args, usage_err, write_stdout, CliResult};

const HELP_TEXT: &str = "\
passdown - pass what one coding agent learns to the next

Usage:
  passdown init [--repo <dir>] [--data-dir <dir>]
  passdown keep --label <why|dont|how|map|handoff> --source <kind>:<loc> (--body <text> | --body-file <path>) [--pin <kind>=<value>]... [options]
  passdown show [options] [--] <note-path-or-id>
  passdown list [--status active|wrong|withdrawn|all] [--label why|dont|how|map|handoff] [--verdict valid|unchecked_how|file_changed_since|pointers_only|stale|all] [--sharing private|team|restricted|all] [--repo <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>] [--format plain|json]
  passdown search [--limit <N>] [--format framed|plain|json] [--blind-review] [--repo <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>] [--] \"<query>\"
  passdown scan [--json | --format json|plain] [--kind text|note|draft] [--allow-personal] [--field <name>] (--file <path> | --stdin | [--] <path|->)
  passdown audit-md [--repo <dir>] [--format plain|json] [--] <path>
  passdown wrong [--reason <text>] [--allow-personal] [--repo <dir>] [--data-dir <dir>] [--] <id>
  passdown withdraw [--reason <text>] [--allow-personal] [--repo <dir>] [--data-dir <dir>] [--] <id>
  passdown review [--repo <dir>] [--data-dir <dir>] [--dismiss <id>] [--today <YYYY-MM-DD>] [--format plain|json]
  passdown reverify [--repo <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>] [--format plain|json] [--] <id>
  passdown share [--repo <dir>] [--data-dir <dir>] [--external-repo <dir>] [--confirm <digest>] [--today <YYYY-MM-DD>] [--dry-run] [--allow-personal] [--allow-expired] [--] <id>
  passdown handover --from <owner> (--to <new-owner> | --archive) [--repo <dir>] [--data-dir <dir>] [--external-repo <dir>] [--confirm <digest>] [--dry-run] [--allow-personal] [--format plain|json]
  passdown agents-index [--repo <dir>] [--data-dir <dir>] [--external-repo <dir>] [--write | --check] [--format plain|json]
  passdown pr-check [--repo <dir>] [--data-dir <dir>] [--notes-dir <dir>] (--diff <path>|- | --changed-file <path>...) [--today <YYYY-MM-DD>] [--warn-only] [--format plain|json]
  passdown draft <add|list|show|approve|dismiss> [options]
  passdown inbox [--list] [--status pending|approved|dismissed|all] [--format plain|json] [--repo <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>]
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
  --pin <kind>=<value>            Pin target (file, folder, glob, document, web_page, command, workflow, branch; inferred from --source when omitted)
  --source <kind>:<loc>           Source backing the note (code, script, command, external)
  --source-version <loc>=<ver>    Record source version string for <loc>
  --quote <text>                  Verbatim quote from source (repeatable)
  --lines <line>|<start>-<end>    Read verbatim quote lines (1-indexed) from local source
  --section <heading>             Markdown section heading containing the quote (.md/.markdown)
  --symbol <name>                 Anchor to a code symbol (.rs/.go by default; optional --features extra-langs adds .py/.js/.ts/.jsx/.tsx/.mjs/.cjs; other files use --quote/--lines/--section)
  --evidence <level>              measured (default), reported, or inferred
  --owner <name>                  Note owner (default: self)
  --author <name>                 Note author (default: agent)
  --expires <YYYY-MM-DD>          Expiry date (required for unverified command-only how notes)
  --exit-code <int>               Recorded exit code for command sources (pins git tree hash)
  --git-tree-hash <sha256>        Optional explicit git tree hash for --exit-code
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
            sanitize_or_redact_secret("arg", &rest[0], 80, "[redacted]")
        ))),
        "help" => run_help(rest),
        // `hook` is dispatched in `main()` before UTF-8 conversion so bad args always fail open.
        "init" => run_init(rest),
        "keep" => run_keep(rest),
        "wrong" => run_mark_status(rest, false),
        "withdraw" => run_mark_status(rest, true),
        "show" => run_show(rest),
        "list" => run_list(rest),
        "search" => run_search(rest),
        "scan" => run_scan(rest),
        "audit-md" => run_audit_md(rest),
        "review" => run_review(rest),
        "reverify" => run_reverify(rest),
        "share" => run_share(rest),
        "handover" => run_handover(rest),
        "agents-index" => run_agents_index(rest),
        "pr-check" => run_pr_check(rest),
        "draft" => run_draft(rest),
        "inbox" => run_inbox(rest),
        "guard" => run_guard(rest),
        "status" => run_status(rest),
        "setup-hooks" => run_setup_hooks(rest),
        "inspect-hook" => run_inspect_hook(rest),
        "mcp" => run_mcp(rest),
        "open" => run_open(rest),
        "self-test" => run_self_test_cmd(rest),
        other => Err((
            ExitCode::from(2),
            format!(
                "unknown command {:?}; run `passdown --help`",
                sanitize_or_redact_secret("command", other, 80, "[redacted]")
            ),
        )),
    }
}

fn run_help(args: &[String]) -> CliResult<()> {
    match args {
        [] => write_stdout(HELP_TEXT),
        [sub] => print_subcommand_help(sub),
        _ => Err(usage_err("usage: passdown help [<command>]")),
    }
}

pub(crate) fn print_subcommand_help(cmd: &str) -> CliResult<()> {
    let text = match cmd {
        "init" => "Usage: passdown init [--repo <dir>] [--data-dir <dir>]\n",
        "keep" => "Usage: passdown keep --label <why|dont|how|map|handoff> --source <kind>:<loc> (--body <text> | --body-file <path>) [--pin <kind>=<value>]... [--id <id>] [--quote <text>... | --lines <line>|<start>-<end>] [--section <heading>] [--symbol <name>] [--source-version <loc>=<ver>]... [--evidence measured|reported|inferred] [--owner <name>] [--author <name>] [--expires <YYYY-MM-DD>] [--last-worked-on <YYYY-MM-DD>] [--trigger-phrase <phrase>]... [--not-read <entry>]... [--replace-wrong] [--allow-personal] [--repo <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>]\n",
        "show" => "Usage: passdown show [--repo <dir> | --no-repo] [--notes-dir <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>] [--now-unix <secs>] [--format framed|plain|json] [--audience self|team] [--blind-review] [--external-text <loc>=<path>]... [--external-version <loc>=<ver>]... [--] <note-path-or-id>\n",
        "list" => "Usage: passdown list [--status active|wrong|withdrawn|all] [--label why|dont|how|map|handoff] [--verdict valid|unchecked_how|file_changed_since|pointers_only|stale|all] [--sharing private|team|restricted|all] [--repo <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>] [--format plain|json]\n  `--verdict stale` matches drifted, expired, failed-command, or non-offline pointers-only active notes (excluding unexpired `unchecked_how` and offline-only external notes).\n",
        "search" => "Usage: passdown search [--limit <N>] [--format framed|plain|json] [--blind-review] [--repo <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>] [--] \"<query>\"\n",
        "scan" => return crate::cli::scan::print_scan_help(),
        "audit-md" => return crate::cli::audit_md::print_audit_md_help(),
        "wrong" => "Usage: passdown wrong [--reason <text>] [--allow-personal] [--repo <dir>] [--data-dir <dir>] [--] <id>\n",
        "withdraw" => "Usage: passdown withdraw [--reason <text>] [--allow-personal] [--repo <dir>] [--data-dir <dir>] [--] <id>\n",
        "review" => "Usage: passdown review [--repo <dir>] [--data-dir <dir>] [--dismiss <id>] [--today <YYYY-MM-DD>] [--format plain|json]\n",
        "reverify" => "Usage: passdown reverify [--repo <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>] [--format plain|json] [--] <id>\n",
        "share" => "Usage: passdown share [--repo <dir>] [--data-dir <dir>] [--external-repo <dir>] [--confirm <digest>] [--today <YYYY-MM-DD>] [--dry-run] [--allow-personal] [--allow-expired] [--] <id>\n",
        "handover" => "Usage: passdown handover --from <owner> (--to <new-owner> | --archive) [--repo <dir>] [--data-dir <dir>] [--external-repo <dir>] [--confirm <digest>] [--dry-run] [--allow-personal] [--format plain|json]\n",
        "agents-index" => "Usage: passdown agents-index [--repo <dir>] [--data-dir <dir>] [--external-repo <dir>] [--write | --check] [--format plain|json]\n  Reads team-shared layers only (.passdown/notes/ and optional external repo); private notes are excluded.\n",
        "pr-check" => "Usage: passdown pr-check [--repo <dir>] [--data-dir <dir>] [--notes-dir <dir>] (--diff <path>|- | --changed-file <path>...) [--today <YYYY-MM-DD>] [--warn-only] [--format plain|json]\n",
        "draft" => return crate::cli::draft::print_draft_help(),
        "inbox" => return crate::cli::inbox::print_inbox_help(),
        "guard" => return crate::cli::guard::print_guard_help(),
        "status" => "Usage: passdown status [--format plain|json] [--repo <dir>] [--data-dir <dir>]\n",
        "hook" => "Usage: passdown hook <claude|agy|codex> <event> [--data-dir <dir>] [--today <YYYY-MM-DD>] [--blind-review] [--max-bytes <N>]\n",
        "setup-hooks" => "Usage: passdown setup-hooks --agent <claude|agy|codex> --settings <path> [--bin <path>] [--data-dir <dir>] [--timeout <1..600>] [--uninstall]\n",
        "inspect-hook" => "Usage: passdown inspect-hook [--max-bytes <N>]\n",
        "mcp" => "Usage: passdown mcp [--repo <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>]\n",
        "open" => "Usage: passdown open [--repo <dir>] [--data-dir <dir>] [--output <path>] [--today <YYYY-MM-DD>] [--no-open]\n",
        "self-test" => "Usage: passdown self-test [--format plain|json]\n",
        other => {
            return Err(usage_err(format!(
                "unknown command {:?}; run `passdown --help`",
                sanitize_or_redact_secret("command", other, 80, "[redacted]")
            )));
        }
    };
    write_stdout(text)
}
