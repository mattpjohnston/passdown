#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use passdown::audit_md::{audit_markdown_file, render_audit_md_plain, AuditMdError};

use super::{
    parse_plain_json_format, reject_inline_value, resolve_repo_dir, split_flag_inline,
    take_redacted_arg, take_redacted_path_arg, unknown_arg_err, usage_err, write_stdout, CliResult,
    Parsed, StatusFormat,
};

const AUDIT_MD_USAGE: &str = "\
Usage: passdown audit-md [--repo <dir>] [--format plain|json] [--] <path>

Audits a single repo-relative Markdown file strictly offline and read-only.
Works without `passdown init`.
";

struct AuditMdArgs {
    repo: Option<PathBuf>,
    format: StatusFormat,
    path: String,
}

pub(crate) fn print_audit_md_help() -> CliResult<()> {
    write_stdout(AUDIT_MD_USAGE)
}

pub(crate) fn run_audit_md(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_audit_md_args(args)? else {
        return print_audit_md_help();
    };
    let repo_dir = resolve_repo_dir(parsed.repo.as_deref())?;
    let report = audit_markdown_file(&repo_dir, &parsed.path).map_err(|err| match err {
        AuditMdError::Usage(msg) => (ExitCode::from(2), msg),
        AuditMdError::Io(msg) => (ExitCode::from(1), msg),
    })?;

    match parsed.format {
        StatusFormat::Plain => write_stdout(&render_audit_md_plain(&report)),
        StatusFormat::Json => {
            let encoded = serde_json::to_string(&report)
                .map_err(|err| (ExitCode::from(1), format!("json error: {err}")))?;
            write_stdout(&format!("{encoded}\n"))
        }
    }
}

fn parse_audit_md_args(args: &[String]) -> CliResult<Parsed<AuditMdArgs>> {
    let mut repo: Option<PathBuf> = None;
    let mut format = StatusFormat::Plain;
    let mut path: Option<String> = None;

    let mut i = 0usize;
    let mut after_double_dash = false;
    while let Some(arg) = args.get(i) {
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if after_double_dash {
            set_target_path(&mut path, arg)?;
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
                repo = Some(take_redacted_path_arg(args, &mut i, inline, "--repo")?);
            }
            "--format" => {
                let raw = take_redacted_arg(args, &mut i, inline, "--format", false)?;
                format = parse_plain_json_format(raw, "audit-md")?;
            }
            other if other.starts_with('-') => {
                return Err(unknown_arg_err("audit-md", other));
            }
            other => set_target_path(&mut path, other)?,
        }
        i += 1;
    }

    let Some(path) = path else {
        return Err(usage_err(
            "missing target markdown path; usage: passdown audit-md [--repo <dir>] [--format plain|json] [--] <path>",
        ));
    };

    Ok(Parsed::Value(AuditMdArgs { repo, format, path }))
}

fn set_target_path(slot: &mut Option<String>, raw: &str) -> CliResult<()> {
    if slot.is_some() {
        return Err(usage_err("specify only one target markdown path"));
    }
    if raw.trim().is_empty() {
        return Err(usage_err("target markdown path must not be empty"));
    }
    *slot = Some(raw.to_owned());
    Ok(())
}
