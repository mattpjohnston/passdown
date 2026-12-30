use std::collections::HashMap;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use passdown::draft::{
    collect_envelope_findings, redact_if_sensitive, DraftStatus, ProposalEnvelope, ProposalInput,
    MAX_DRAFT_BYTES,
};
use passdown::hook_input::parse_hook_json;
use passdown::note::{parse_note, MAX_NOTE_BYTES};
use passdown::read_bounded;
use passdown::secrets::{scan_note, scan_text, Finding, Severity};
use passdown::HookInputError;
use serde_json::{json, Value};

use super::{
    next_checked_arg_inline, parse_plain_json_format, reject_inline_value, split_flag_inline,
    usage_err, write_stdout, CliResult, Parsed, StatusFormat,
};

const SCAN_USAGE: &str = "Usage: passdown scan [--json | --format json|plain] [--kind text|note|draft] [--allow-personal] [--field <name>] (--file <path> | --stdin | [--] <path|->)\n";

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScanKind {
    Text,
    Note,
    Draft,
}

enum ScanSource {
    Stdin,
    File(PathBuf),
}

struct ScanArgs {
    format: StatusFormat,
    kind: ScanKind,
    allow_personal: bool,
    field: Option<String>,
    source: ScanSource,
}

pub(crate) fn print_scan_help() -> CliResult<()> {
    write_stdout(SCAN_USAGE)
}

pub(crate) fn run_scan(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_scan_args(args)? else {
        return print_scan_help();
    };
    let max_bytes = match parsed.kind {
        ScanKind::Draft => MAX_DRAFT_BYTES,
        ScanKind::Text | ScanKind::Note => MAX_NOTE_BYTES,
    };
    let raw_bytes = read_scan_input(&parsed.source, max_bytes)?;
    let text = String::from_utf8(raw_bytes).map_err(|_| usage_err("input is not valid UTF-8"))?;

    let findings = match parsed.kind {
        ScanKind::Text => {
            let field_raw = parsed.field.as_deref().unwrap_or("text");
            let safe_field = redact_if_sensitive("field", field_raw, 120);
            scan_text(&safe_field, &text)
        }
        ScanKind::Note => scan_note_and_raw(&text)?,
        ScanKind::Draft => scan_draft_payload(text.as_bytes())?,
    };

    let has_secrets = findings.iter().any(|f| f.severity == Severity::Secret);
    let has_personal_details = findings
        .iter()
        .any(|f| f.severity == Severity::PersonalDetail);
    let clean = findings.is_empty();
    let blocked = has_secrets || (has_personal_details && !parsed.allow_personal);

    match parsed.format {
        StatusFormat::Json => {
            let payload = json!({
                "clean": clean,
                "blocked": blocked,
                "has_secrets": has_secrets,
                "has_personal_details": has_personal_details,
                "allow_personal": parsed.allow_personal,
                "finding_count": findings.len(),
                "findings": findings,
            });
            let encoded = serde_json::to_string(&payload)
                .map_err(|err| (ExitCode::from(1), format!("json error: {err}")))?;
            write_stdout(&format!("{encoded}\n"))?;
        }
        StatusFormat::Plain => {
            if clean {
                write_stdout("clean\n")?;
            } else {
                let mut out = String::new();
                for finding in &findings {
                    out.push_str(&finding.to_string());
                    out.push('\n');
                }
                write_stdout(&out)?;
            }
        }
    }

    if blocked {
        return Err((
            ExitCode::from(1),
            format!("scan blocked: {} finding(s) detected", findings.len()),
        ));
    }
    Ok(())
}

fn parse_scan_args(args: &[String]) -> CliResult<Parsed<ScanArgs>> {
    let mut saw_json = false;
    let mut format_flag: Option<StatusFormat> = None;
    let mut kind = ScanKind::Text;
    let mut allow_personal = false;
    let mut field: Option<String> = None;
    let mut source: Option<ScanSource> = None;

    let mut i = 0usize;
    let mut after_double_dash = false;
    while let Some(arg) = args.get(i) {
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if after_double_dash {
            set_positional_source(&mut source, arg)?;
            i += 1;
            continue;
        }
        let (flag, inline) = split_flag_inline(arg);
        match flag {
            "--help" | "-h" => {
                reject_inline_value(flag, inline)?;
                return Ok(Parsed::Help);
            }
            "--json" => {
                reject_inline_value(flag, inline)?;
                saw_json = true;
            }
            "--format" => {
                let raw = next_checked_arg_inline(args, &mut i, inline, "--format", false)?;
                format_flag = Some(parse_plain_json_format(raw, "scan")?);
            }
            "--kind" => {
                let raw = next_checked_arg_inline(args, &mut i, inline, "--kind", false)?;
                kind = parse_scan_kind(raw)?;
            }
            "--allow-personal" => {
                reject_inline_value(flag, inline)?;
                allow_personal = true;
            }
            "--field" => {
                let raw = next_checked_arg_inline(args, &mut i, inline, "--field", false)?;
                if raw.trim().is_empty() {
                    return Err(usage_err("--field must not be empty"));
                }
                field = Some(raw.to_owned());
            }
            "--stdin" => {
                reject_inline_value(flag, inline)?;
                set_source(&mut source, ScanSource::Stdin)?;
            }
            "--file" => {
                let raw = next_checked_arg_inline(args, &mut i, inline, "--file", false)?;
                if raw.trim().is_empty() {
                    return Err(usage_err("--file must not be empty"));
                }
                set_source(&mut source, ScanSource::File(PathBuf::from(raw)))?;
            }
            "-" => set_source(&mut source, ScanSource::Stdin)?,
            other if other.starts_with('-') => {
                return Err(usage_err(format!(
                    "unknown argument {:?} for `passdown scan`",
                    redact_if_sensitive("arg", other, 80)
                )));
            }
            other => set_positional_source(&mut source, other)?,
        }
        i += 1;
    }

    if saw_json && matches!(format_flag, Some(StatusFormat::Plain)) {
        return Err(usage_err("cannot combine --json with --format plain"));
    }
    if allow_personal && kind == ScanKind::Draft {
        return Err(usage_err(
            "--allow-personal cannot be used with --kind draft",
        ));
    }
    let Some(source) = source else {
        return Err(usage_err(
            "missing input source; pass --file <path>, --stdin, or <path|->",
        ));
    };
    let format = if saw_json {
        StatusFormat::Json
    } else {
        format_flag.unwrap_or(StatusFormat::Plain)
    };

    Ok(Parsed::Value(ScanArgs {
        format,
        kind,
        allow_personal,
        field,
        source,
    }))
}

fn parse_scan_kind(raw: &str) -> CliResult<ScanKind> {
    match raw {
        "text" => Ok(ScanKind::Text),
        "note" => Ok(ScanKind::Note),
        "draft" => Ok(ScanKind::Draft),
        other => Err(usage_err(format!(
            "invalid --kind {:?}; expected text, note, or draft",
            redact_if_sensitive("kind", other, 80)
        ))),
    }
}

fn set_source(slot: &mut Option<ScanSource>, next: ScanSource) -> CliResult<()> {
    if slot.is_some() {
        return Err(usage_err(
            "specify only one input source (--file, --stdin, or <path|->)",
        ));
    }
    *slot = Some(next);
    Ok(())
}

fn set_positional_source(slot: &mut Option<ScanSource>, raw: &str) -> CliResult<()> {
    if raw == "-" {
        return set_source(slot, ScanSource::Stdin);
    }
    if raw.trim().is_empty() {
        return Err(usage_err("input path must not be empty"));
    }
    set_source(slot, ScanSource::File(PathBuf::from(raw)))
}

fn read_scan_input(source: &ScanSource, max_bytes: usize) -> CliResult<Vec<u8>> {
    match source {
        ScanSource::Stdin => read_bounded(io::stdin().lock(), max_bytes).map_err(|err| match err {
            HookInputError::PayloadTooLarge { max_bytes: limit } => {
                usage_err(format!("stdin input exceeds maximum size of {limit} bytes"))
            }
            other => usage_err(format!(
                "failed to read stdin: {}",
                redact_if_sensitive("error", &other.to_string(), 200)
            )),
        }),
        ScanSource::File(path) => read_scan_file_checked(path, max_bytes),
    }
}

fn read_scan_file_checked(path: &Path, max_bytes: usize) -> CliResult<Vec<u8>> {
    let display = redact_if_sensitive("path", &path.display().to_string(), 160);
    let pre_meta = fs::symlink_metadata(path).map_err(|err| {
        usage_err(format!(
            "cannot inspect input file {display}: {}",
            redact_if_sensitive("error", &err.to_string(), 200)
        ))
    })?;
    if pre_meta.file_type().is_symlink() {
        return Err(usage_err(format!("refusing symlink input file {display}")));
    }
    if !pre_meta.file_type().is_file() {
        return Err(usage_err(format!(
            "refusing non-regular input file {display}"
        )));
    }
    let file = File::open(path).map_err(|err| {
        usage_err(format!(
            "failed to open input file {display}: {}",
            redact_if_sensitive("error", &err.to_string(), 200)
        ))
    })?;
    let open_meta = file.metadata().map_err(|err| {
        usage_err(format!(
            "cannot inspect open input file {display}: {}",
            redact_if_sensitive("error", &err.to_string(), 200)
        ))
    })?;
    if !open_meta.is_file() {
        return Err(usage_err(format!(
            "refusing non-regular input file {display}"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if open_meta.dev() != pre_meta.dev() || open_meta.ino() != pre_meta.ino() {
            return Err(usage_err(format!(
                "input file {display} changed during open"
            )));
        }
    }
    read_bounded(file, max_bytes).map_err(|err| match err {
        HookInputError::PayloadTooLarge { max_bytes: limit } => usage_err(format!(
            "input file {display} exceeds maximum size of {limit} bytes"
        )),
        other => usage_err(format!(
            "failed to read input file {display}: {}",
            redact_if_sensitive("error", &other.to_string(), 200)
        )),
    })
}

fn scan_note_and_raw(text: &str) -> CliResult<Vec<Finding>> {
    let note = parse_note(text).map_err(|err| {
        usage_err(format!(
            "invalid note: {}",
            redact_if_sensitive("error", &err.to_string(), 200)
        ))
    })?;
    let mut findings = scan_note(&note).findings;
    let mut counts: HashMap<(&'static str, Severity, String), usize> = HashMap::new();
    for finding in &findings {
        *counts
            .entry((finding.rule, finding.severity, finding.preview.clone()))
            .or_insert(0) += 1;
    }
    for raw_finding in scan_text("raw", text) {
        let key = (
            raw_finding.rule,
            raw_finding.severity,
            raw_finding.preview.clone(),
        );
        if let Some(remaining) = counts.get_mut(&key) {
            if *remaining > 0 {
                *remaining -= 1;
                continue;
            }
        }
        findings.push(raw_finding);
    }
    Ok(findings)
}

fn scan_draft_payload(raw: &[u8]) -> CliResult<Vec<Finding>> {
    let map = parse_hook_json(raw, MAX_DRAFT_BYTES).map_err(|err| match err {
        HookInputError::PayloadTooLarge { max_bytes: limit } => {
            usage_err(format!("draft JSON exceeds maximum size of {limit} bytes"))
        }
        other => usage_err(format!(
            "invalid draft JSON: {}",
            redact_if_sensitive("error", &other.to_string(), 200)
        )),
    })?;
    let has_envelope_shape = map.contains_key("dismiss_reason")
        || (map.contains_key("draft_id")
            && map.contains_key("created_at_utc")
            && map.contains_key("status"));
    let envelope = if has_envelope_shape {
        serde_json::from_value::<ProposalEnvelope>(Value::Object(map)).map_err(|err| {
            usage_err(format!(
                "invalid draft JSON: {}",
                redact_if_sensitive("error", &err.to_string(), 200)
            ))
        })?
    } else {
        let input = serde_json::from_value::<ProposalInput>(Value::Object(map)).map_err(|err| {
            usage_err(format!(
                "invalid draft JSON: {}",
                redact_if_sensitive("error", &err.to_string(), 200)
            ))
        })?;
        ProposalEnvelope {
            schema_version: input.schema_version,
            draft_id: input.draft_id.unwrap_or_default(),
            proposal_kind: input.proposal_kind,
            trust_tier: input.trust_tier,
            status: input.status.unwrap_or(DraftStatus::Pending),
            created_at_utc: input.created_at_utc.unwrap_or_default(),
            triage_elapsed_s: input.triage_elapsed_s,
            dismiss_reason: None,
            provenance: input.provenance,
            anchor: input.anchor,
            grounding: input.grounding,
            note: input.note,
        }
    };
    Ok(collect_envelope_findings(&envelope))
}
