use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use passdown::draft::{
    collect_envelope_findings, redact_if_sensitive, DraftStatus, ProposalEnvelope, ProposalInput,
    MAX_DRAFT_BYTES,
};
use passdown::hook_input::parse_hook_json;
use passdown::note::{parse_note_with_unparsed, NoteError, MAX_NOTE_BYTES};
use passdown::read_bounded;
use passdown::secrets::{scan_note, scan_text, Finding, Severity};
use passdown::store::open_readonly_nofollow_nonblock;
use passdown::HookInputError;
use serde_json::{json, Value};

use super::{
    parse_plain_json_format, reject_inline_value, split_flag_inline, take_redacted_arg,
    take_redacted_path_arg, usage_err, CliResult, Parsed, StatusFormat,
};

const SCAN_USAGE: &str = "\
Usage: passdown scan [--json | --format json|plain] [--kind text|note|draft] [--allow-personal] [--field <name>] (--file <path> | --stdin | [--] <path|->)

Note: `--kind draft` performs strict JSON deserialization (rejecting duplicate keys and unknown
fields) and sensitive-content scanning; it does not enforce full draft lifecycle/status validation.
";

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
    write_scan_stdout(SCAN_USAGE)
}

fn write_scan_stdout(text: &str) -> CliResult<()> {
    let mut out = io::stdout().lock();
    write_scan_stdout_to(&mut out, text)
}

fn write_scan_stdout_to(out: &mut impl io::Write, text: &str) -> CliResult<()> {
    // Map every output error (including BrokenPipe) to exit 2 so exit 1 is reserved
    // strictly for blocked scan findings.
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|err| (ExitCode::from(2), format!("failed to write stdout: {err}")))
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
                .map_err(|err| usage_err(format!("json error: {err}")))?;
            write_scan_stdout(&format!("{encoded}\n"))?;
        }
        StatusFormat::Plain => {
            if clean {
                write_scan_stdout("clean\n")?;
            } else {
                let mut out = String::new();
                for finding in &findings {
                    out.push_str(&finding.to_string());
                    out.push('\n');
                }
                write_scan_stdout(&out)?;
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
                let raw = take_redacted_arg(args, &mut i, inline, "--format", false)?;
                format_flag = Some(parse_plain_json_format(raw, "scan")?);
            }
            "--kind" => {
                let raw = take_redacted_arg(args, &mut i, inline, "--kind", false)?;
                kind = parse_scan_kind(raw)?;
            }
            "--allow-personal" => {
                reject_inline_value(flag, inline)?;
                allow_personal = true;
            }
            "--field" => {
                let raw = take_redacted_arg(args, &mut i, inline, "--field", false)?;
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
                let path = take_redacted_path_arg(args, &mut i, inline, "--file")?;
                set_source(&mut source, ScanSource::File(path))?;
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

#[cfg(target_os = "macos")]
fn is_macos_system_root_alias(path: &Path) -> bool {
    let expected = match path.to_str() {
        Some("/var") => "private/var",
        Some("/tmp") => "private/tmp",
        Some("/etc") => "private/etc",
        _ => return false,
    };
    fs::read_link(path).is_ok_and(|target| target == Path::new(expected))
}

#[cfg(not(target_os = "macos"))]
fn is_macos_system_root_alias(_path: &Path) -> bool {
    false
}

fn reject_symlink_ancestors(path: &Path, display: &str) -> CliResult<()> {
    let mut prefix = PathBuf::new();
    for comp in path.components() {
        prefix.push(comp);
        if !matches!(comp, Component::Normal(_)) || is_macos_system_root_alias(&prefix) {
            continue;
        }
        let meta = fs::symlink_metadata(&prefix).map_err(|err| {
            usage_err(format!(
                "cannot inspect input path {display}: {}",
                redact_if_sensitive("error", &err.to_string(), 200)
            ))
        })?;
        if meta.file_type().is_symlink() {
            return Err(usage_err(format!(
                "refusing symlink in input path {display}"
            )));
        }
    }
    Ok(())
}

fn read_scan_file_checked(path: &Path, max_bytes: usize) -> CliResult<Vec<u8>> {
    let display = redact_if_sensitive("path", &path.display().to_string(), 160);
    reject_symlink_ancestors(path, &display)?;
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
    let file = open_readonly_nofollow_nonblock(path).map_err(|err| {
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
    // Emit fixed input-value-free categories so malformed note content never leaks on stderr.
    let (note, unparsed) = parse_note_with_unparsed(text).map_err(|err| {
        let category = match err {
            NoteError::MissingFrontmatter => "missing or malformed frontmatter delimiters",
            NoteError::InvalidFrontmatter(_) => "invalid note frontmatter",
            NoteError::InvalidNoteId(_) => "invalid note id",
            NoteError::InvalidDate(_) => "invalid date in note frontmatter",
            NoteError::EmptyBody => "note body is empty",
            _ => "note validation failed",
        };
        usage_err(format!("invalid note: {category}"))
    })?;
    let mut findings = scan_note(&note).findings;
    for region in unparsed {
        findings.extend(scan_text("raw", &region));
    }
    Ok(findings)
}

fn invalid_draft_json_err(err: &serde_json::Error) -> super::CliError {
    let category = match err.classify() {
        serde_json::error::Category::Syntax => "syntax error",
        serde_json::error::Category::Data => "schema or field-type mismatch",
        serde_json::error::Category::Eof => "unexpected end of input",
        serde_json::error::Category::Io => "I/O error",
    };
    usage_err(format!("invalid draft JSON: {category}"))
}

fn scan_draft_payload(raw: &[u8]) -> CliResult<Vec<Finding>> {
    let map = parse_hook_json(raw, MAX_DRAFT_BYTES).map_err(|err| match err {
        HookInputError::PayloadTooLarge { max_bytes: limit } => {
            usage_err(format!("draft JSON exceeds maximum size of {limit} bytes"))
        }
        HookInputError::DuplicateKey(_) => usage_err("invalid draft JSON: duplicate key detected"),
        HookInputError::InvalidUtf8 => usage_err("invalid draft JSON: invalid UTF-8"),
        HookInputError::NotAnObject => usage_err("invalid draft JSON: root must be a JSON object"),
        _ => usage_err("invalid draft JSON: malformed JSON"),
    })?;
    let has_dismiss_reason = map.contains_key("dismiss_reason");
    let value = Value::Object(map);
    let envelope = if has_dismiss_reason {
        serde_json::from_value::<ProposalEnvelope>(value)
            .map_err(|err| invalid_draft_json_err(&err))?
    } else if let Ok(env) = serde_json::from_value::<ProposalEnvelope>(value.clone()) {
        env
    } else {
        let input = serde_json::from_value::<ProposalInput>(value)
            .map_err(|err| invalid_draft_json_err(&err))?;
        proposal_input_to_envelope(input)
    };
    Ok(collect_envelope_findings(&envelope))
}

fn proposal_input_to_envelope(input: ProposalInput) -> ProposalEnvelope {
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
}

#[cfg(test)]
mod tests {
    use super::write_scan_stdout_to;
    use std::io::{self, Write};
    use std::process::ExitCode;

    struct FailingWriter(io::ErrorKind);

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(self.0, "simulated write failure"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn write_scan_stdout_maps_all_io_errors_including_broken_pipe_to_two() {
        for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::BrokenPipe] {
            let mut writer = FailingWriter(kind);
            let err = write_scan_stdout_to(&mut writer, "clean\n");
            assert!(
                matches!(err, Err((code, _)) if code == ExitCode::from(2)),
                "expected exit 2 for {kind:?}, got {err:?}"
            );
        }
    }
}
