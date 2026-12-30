use super::{
    current_unix_secs, current_utc_date, log_event_best_effort, next_arg_inline,
    next_checked_arg_inline, note_err, parse_date_arg, project_err, read_text_file_bounded,
    reject_inline_value, require_project, resolve_data_root, resolve_repo_dir,
    resolve_repo_file_checked, resolve_version_assignments, split_flag_inline, store_err,
    unknown_arg_err, usage_err, write_stderr_warning, write_stdout, CliResult, Parsed,
};
use crate::print_subcommand_help;
use passdown::note::{
    contains_self_output, validate_keep_inputs, validate_quotes_for_source, CalendarDate,
    CommandClaim, Evidence, Label, Note, NoteError, NoteHeader, NoteId, PinKind, PinTarget,
    Sharing, Source, SourceKind, Status, SymbolRef, MAX_NOTE_BYTES,
};
use passdown::project::{discover_repo, init_project};
use passdown::sanitize::sanitize_single_line_capped;
use passdown::secrets::{
    format_findings_summary, sanitize_or_redact_secret, scan_note, scan_text, Finding, Severity,
};
use passdown::section::{normalize_line_endings, sha256_hex};
use passdown::store::{extra_notes_dirs, EventEntry, EventKind, EventLog, NoteStore, StoreError};
use passdown::symbol::extract_symbol;
use passdown::truth_check::{resolve_command_claim, MAX_SOURCE_BYTES};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// 1. passdown init
// ---------------------------------------------------------------------------

struct InitArgs {
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
}

pub(crate) fn run_init(args: &[String]) -> CliResult<()> {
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
                return Err(unknown_arg_err("init", other));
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
    lines: Option<(usize, usize)>,
    section: Option<String>,
    symbol: Option<String>,
    evidence: Evidence,
    owner: String,
    author: String,
    expires: Option<CalendarDate>,
    last_worked_on: Option<CalendarDate>,
    exit_code: Option<i32>,
    git_tree_hash: Option<String>,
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

pub(crate) fn run_keep(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_keep_args(args)? else {
        return print_subcommand_help("keep");
    };
    let label = parsed
        .label
        .ok_or_else(|| usage_err("missing required --label <why|dont|how|map|handoff>"))?;
    if parsed.sources.is_empty() {
        return Err(usage_err("at least one --source <kind>:<loc> is required"));
    }
    if parsed.lines.is_some() && !parsed.quotes.is_empty() {
        return Err(usage_err("cannot combine --lines and --quote"));
    }
    if parsed.symbol.is_some() && parsed.section.is_some() {
        return Err(usage_err("cannot combine --symbol and --section"));
    }
    let pins = if parsed.pins.is_empty() {
        infer_pins_from_sources(&parsed.sources)
    } else {
        parsed.pins.clone()
    };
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
    validate_cli_keep_inputs(label, &pins, &parsed.sources)?;

    let explicit_id = parsed
        .id
        .as_deref()
        .map(NoteId::parse)
        .transpose()
        .map_err(|err| usage_err(err.to_string()))?;

    let (effective_quotes, preloaded_local) = resolve_keep_quotes(
        &repo.worktree_root,
        &parsed,
        safe_raw_id.as_ref().map(NoteId::as_str),
        &event_log,
    )?;
    let sources = prepare_keep_sources(
        &repo.worktree_root,
        label,
        &parsed,
        &effective_quotes,
        preloaded_local.as_ref(),
    )?;
    let id = match explicit_id {
        Some(explicit) => explicit,
        None => generate_note_id(label, &body, &pins, &sources)?,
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
            pinned_to: pins,
            sources,
        },
        body,
    };

    enforce_secret_policy(&note, parsed.allow_personal, &event_log)?;
    persist_keep_note(
        &note,
        parsed.replace_wrong,
        paths.notes_dir,
        paths.state_dir,
        &event_log,
    )
}

fn persist_keep_note(
    note: &Note,
    replace_wrong: bool,
    notes_dir: PathBuf,
    state_dir: PathBuf,
    event_log: &EventLog,
) -> CliResult<()> {
    let store = NoteStore::new(notes_dir, state_dir);
    let save_res = if replace_wrong {
        store.replace_note(note)
    } else {
        store.save_note(note)
    };
    let saved_path = save_res.map_err(|err| match err {
        StoreError::CannotOverwriteWrong(note_id) => usage_err(format!(
            "cannot overwrite note {note_id:?} marked wrong without --replace-wrong"
        )),
        other => store_err(&other),
    })?;

    log_event_best_effort(
        event_log,
        EventEntry::new(
            current_unix_secs(),
            EventKind::Saved,
            Some(note.header.id.as_str().to_owned()),
            None,
            Some("keep".to_owned()),
            format!("saved {} note", note.header.label.as_str()),
        ),
    );

    write_stdout(&format!(
        "Saved note {} to {}\n",
        note.header.id.as_str(),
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
    if let Some(sym) = &parsed.symbol {
        findings.extend(scan_text("symbol", sym));
    }
    for (idx, quote) in parsed.quotes.iter().enumerate() {
        findings.extend(scan_text(&format!("quotes[{idx}]"), quote));
    }
    if let Some(raw_hash) = &parsed.git_tree_hash {
        findings.extend(scan_text("git_tree_hash", raw_hash));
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

struct PreloadedLocalSource {
    location: String,
    normalized: String,
    file_sha256: String,
}

fn infer_pins_from_sources(sources: &[(SourceKind, String)]) -> Vec<PinTarget> {
    let mut seen = BTreeSet::new();
    let mut inferred = Vec::with_capacity(sources.len());
    for (kind, loc) in sources {
        let pin_kind = match kind {
            SourceKind::Code | SourceKind::Script => PinKind::File,
            SourceKind::Command => PinKind::Command,
            SourceKind::External => PinKind::Document,
        };
        if seen.insert((pin_kind, loc.trim())) {
            inferred.push(PinTarget {
                kind: pin_kind,
                value: loc.clone(),
            });
        }
    }
    inferred
}

fn read_local_source_checked(repo_root: &Path, location: &str) -> CliResult<(String, String)> {
    let resolved = resolve_repo_file_checked(repo_root, location)?;
    let raw_text = read_text_file_bounded(&resolved, MAX_SOURCE_BYTES, "source file")?;
    let normalized = normalize_line_endings(&raw_text);
    let file_hash = sha256_hex(normalized.as_bytes());
    Ok((normalized, file_hash))
}

fn resolve_keep_quotes(
    repo_root: &Path,
    parsed: &KeepArgs,
    safe_raw_id: Option<&str>,
    event_log: &EventLog,
) -> CliResult<(Vec<String>, Option<PreloadedLocalSource>)> {
    let Some((start, end)) = parsed.lines else {
        return Ok((parsed.quotes.clone(), None));
    };
    let has_external = parsed
        .sources
        .iter()
        .any(|(kind, _)| *kind == SourceKind::External);
    let local_sources: Vec<&str> = parsed
        .sources
        .iter()
        .filter(|(kind, _)| matches!(kind, SourceKind::Code | SourceKind::Script))
        .map(|(_, loc)| loc.as_str())
        .collect();
    if !local_sources.is_empty() && has_external {
        return Err(usage_err(NoteError::MixedSourceKinds.to_string()));
    }
    let [location] = local_sources.as_slice() else {
        return Err(usage_err(if local_sources.is_empty() {
            "--lines requires a local code: or script: --source"
        } else {
            "--lines cannot be used with multiple local code:/script: sources; use --quote to disambiguate"
        }));
    };
    let (normalized, file_sha256) = read_local_source_checked(repo_root, location)?;
    let extracted = extract_line_range(&normalized, location, start, end)?;
    let findings = scan_text("quotes[0]", &extracted);
    enforce_findings_policy(&findings, safe_raw_id, parsed.allow_personal, event_log)?;
    Ok((
        vec![extracted],
        Some(PreloadedLocalSource {
            location: (*location).to_owned(),
            normalized,
            file_sha256,
        }),
    ))
}

fn extract_line_range(
    normalized: &str,
    location: &str,
    start: usize,
    end: usize,
) -> CliResult<String> {
    let lines: Vec<&str> = normalized.lines().collect();
    if start == 0 || end < start || end > lines.len() {
        let display = sanitize_or_redact_secret("source", location, 160, "[redacted]");
        return Err(usage_err(format!(
            "--lines {start}-{end} is out of range for source {display} (file has {} lines)",
            lines.len()
        )));
    }
    let slice = lines
        .get(start - 1..end)
        .ok_or_else(|| usage_err(format!("--lines {start}-{end} is out of range")))?;
    Ok(slice.join("\n"))
}

fn prepare_keep_sources(
    repo_root: &Path,
    label: Label,
    parsed: &KeepArgs,
    quotes: &[String],
    preloaded: Option<&PreloadedLocalSource>,
) -> CliResult<Vec<Source>> {
    let has_command = parsed
        .sources
        .iter()
        .any(|(kind, _)| *kind == SourceKind::Command);
    let command_claim = resolve_command_claim(
        repo_root,
        label,
        has_command,
        parsed.exit_code,
        parsed.git_tree_hash.as_deref(),
    )
    .map_err(usage_err)?;
    build_keep_sources(
        repo_root,
        label,
        parsed,
        quotes,
        preloaded,
        command_claim.as_ref(),
    )
}

fn build_keep_sources(
    repo_root: &Path,
    label: Label,
    parsed: &KeepArgs,
    quotes: &[String],
    preloaded: Option<&PreloadedLocalSource>,
    command_claim: Option<&CommandClaim>,
) -> CliResult<Vec<Source>> {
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
    validate_symbol_source_count(parsed.symbol.is_some(), local_count)?;
    let has_non_command = has_local || has_external;
    let resolved_versions = resolve_source_versions(&parsed.sources, &parsed.source_versions)?;
    let mut built = Vec::with_capacity(parsed.sources.len());
    let mut matched_quote_flags = vec![false; quotes.len()];

    for (src_idx, (kind, location)) in parsed.sources.iter().enumerate() {
        let source_version = resolved_versions.get(src_idx).and_then(Clone::clone);
        match kind {
            SourceKind::Code | SourceKind::Script => {
                let cached = preloaded.filter(|item| item.location == *location);
                let source = build_local_source(
                    repo_root,
                    *kind,
                    location,
                    source_version,
                    parsed.section.as_deref(),
                    parsed.symbol.as_deref(),
                    quotes,
                    cached,
                    local_count > 1,
                    &mut matched_quote_flags,
                )?;
                built.push(source);
            }
            SourceKind::External => {
                let source = build_external_source(location, source_version, quotes)?;
                matched_quote_flags.fill(true);
                built.push(source);
            }
            SourceKind::Command => {
                let allowed_label = if command_claim.is_some() {
                    matches!(label, Label::How | Label::Handoff)
                } else {
                    label == Label::How
                };
                if !allowed_label {
                    return Err(usage_err(NoteError::CommandSourceNotHow.to_string()));
                }
                if !has_non_command && command_claim.is_none() && parsed.expires.is_none() {
                    return Err(usage_err(
                        NoteError::ExpiryRequiredForUnquotedHow.to_string(),
                    ));
                }
                let cmd_quotes = if has_non_command {
                    Vec::new()
                } else {
                    for q in quotes {
                        if contains_self_output(q) {
                            return Err(usage_err(NoteError::SelfOutputEvidence.to_string()));
                        }
                    }
                    matched_quote_flags.fill(true);
                    quotes.to_vec()
                };
                built.push(Source {
                    kind: SourceKind::Command,
                    location: location.clone(),
                    version: None,
                    file_sha256: None,
                    quotes: cmd_quotes,
                    section: None,
                    command_claim: command_claim.cloned(),
                    symbol: None,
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

fn validate_symbol_source_count(has_symbol: bool, local_count: usize) -> CliResult<()> {
    if has_symbol && local_count != 1 {
        return Err(usage_err(if local_count == 0 {
            "--symbol requires a local code: or script: --source"
        } else {
            "--symbol cannot be used with multiple local code:/script: sources"
        }));
    }
    Ok(())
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

#[allow(clippy::too_many_arguments)]
fn build_local_source(
    repo_root: &Path,
    kind: SourceKind,
    location: &str,
    version: Option<String>,
    section_heading: Option<&str>,
    symbol_query: Option<&str>,
    all_quotes: &[String],
    preloaded: Option<&PreloadedLocalSource>,
    multi_local: bool,
    matched_quote_flags: &mut [bool],
) -> CliResult<Source> {
    let owned_loaded;
    let (normalized, file_hash) = if let Some(item) = preloaded {
        (item.normalized.as_str(), item.file_sha256.clone())
    } else {
        owned_loaded = read_local_source_checked(repo_root, location)?;
        (owned_loaded.0.as_str(), owned_loaded.1)
    };

    let symbol = match symbol_query {
        Some(query) => {
            let extracted = extract_symbol(location, normalized, query)
                .map_err(|err| usage_err(err.to_string()))?;
            Some(SymbolRef {
                name: extracted.qualified_name,
                sha256: extracted.sha256,
                normalized_sha256: extracted.normalized_sha256,
            })
        }
        None => None,
    };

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

    let section = if symbol.is_some() && source_quotes.is_empty() {
        None
    } else {
        validate_quotes_for_source(location, normalized, section_heading, &source_quotes).map_err(
            |err| {
                let mapped = if multi_local {
                    remap_quote_not_found_index(err, &selected_indices)
                } else {
                    err
                };
                usage_err(mapped.to_string())
            },
        )?
    };

    Ok(Source {
        kind,
        location: location.to_owned(),
        version,
        file_sha256: Some(file_hash),
        quotes: source_quotes,
        section,
        command_claim: None,
        symbol,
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
        command_claim: None,
        symbol: None,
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
        if let Some(sym) = &source.symbol {
            seed.push('#');
            seed.push_str(&sym.name);
        }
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
            EventEntry::new(
                current_unix_secs(),
                EventKind::Skipped,
                note_id.map(str::to_owned),
                None,
                Some("keep".to_owned()),
                format!("blocked secret: {summary}"),
            ),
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
                EventEntry::new(
                    current_unix_secs(),
                    EventKind::Skipped,
                    note_id.map(str::to_owned),
                    None,
                    Some("keep".to_owned()),
                    format!("blocked personal detail: {summary}"),
                ),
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
        lines: None,
        section: None,
        symbol: None,
        evidence: Evidence::Measured,
        owner: "self".to_owned(),
        author: "agent".to_owned(),
        expires: None,
        last_worked_on: None,
        exit_code: None,
        git_tree_hash: None,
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
        "--lines" => {
            if parsed.lines.is_some() {
                return Err(usage_err("cannot pass --lines more than once"));
            }
            parsed.lines = Some(parse_lines_arg(next_checked_arg_inline(
                args, index, inline, "--lines", false,
            )?)?);
        }
        "--section" => {
            parsed.section = Some(next_arg_inline(args, index, inline, "--section")?.to_owned());
        }
        "--symbol" => {
            if parsed.symbol.is_some() {
                return Err(usage_err("cannot pass --symbol more than once"));
            }
            parsed.symbol =
                Some(next_checked_arg_inline(args, index, inline, "--symbol", false)?.to_owned());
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
        "--exit-code" => {
            let raw = next_checked_arg_inline(args, index, inline, "--exit-code", false)?;
            parsed.exit_code = Some(raw.parse::<i32>().map_err(|_| {
                usage_err(format!(
                    "invalid --exit-code {:?}; expected integer",
                    sanitize_or_redact_secret("exit_code", raw, 80, "[redacted]")
                ))
            })?);
        }
        "--git-tree-hash" => {
            parsed.git_tree_hash = Some(
                next_checked_arg_inline(args, index, inline, "--git-tree-hash", false)?.to_owned(),
            );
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
            return Err(unknown_arg_err("keep", other));
        }
    }
    Ok(())
}

fn parse_lines_arg(raw: &str) -> CliResult<(usize, usize)> {
    let invalid = || {
        usage_err(format!(
            "invalid --lines {:?}; expected <line> or <start>-<end> (1-indexed)",
            sanitize_or_redact_secret("lines", raw, 80, "[redacted]")
        ))
    };
    let (start_s, end_s) = match raw.split_once('-') {
        Some((s, e)) => {
            if e.contains('-') {
                return Err(invalid());
            }
            (s, e)
        }
        None => (raw, raw),
    };
    if start_s.is_empty()
        || end_s.is_empty()
        || !start_s.bytes().all(|b| b.is_ascii_digit())
        || !end_s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(invalid());
    }
    let start = start_s.parse::<usize>().map_err(|_| invalid())?;
    let end = end_s.parse::<usize>().map_err(|_| invalid())?;
    if start == 0 || end == 0 || end < start {
        return Err(invalid());
    }
    Ok((start, end))
}

fn parse_label_arg(raw: &str) -> CliResult<Label> {
    match raw {
        "why" => Ok(Label::Why),
        "dont" | "don't" => Ok(Label::Dont),
        "how" => Ok(Label::How),
        "map" => Ok(Label::Map),
        "handoff" => Ok(Label::Handoff),
        other => {
            let safe = sanitize_or_redact_secret("label", other, 120, "[redacted]");
            Err(usage_err(format!(
                "invalid --label {safe:?}; expected why, dont, how, map, or handoff"
            )))
        }
    }
}

fn parse_evidence_arg(raw: &str) -> CliResult<Evidence> {
    match raw {
        "measured" => Ok(Evidence::Measured),
        "reported" => Ok(Evidence::Reported),
        "inferred" => Ok(Evidence::Inferred),
        other => {
            let safe = sanitize_or_redact_secret("evidence", other, 120, "[redacted]");
            Err(usage_err(format!(
                "invalid --evidence {safe:?}; expected measured, reported, or inferred"
            )))
        }
    }
}

fn parse_pin_arg(raw: &str) -> CliResult<PinTarget> {
    let (kind_raw, value) = raw
        .split_once('=')
        .ok_or_else(|| usage_err("invalid --pin value; expected <kind>=<value>"))?;
    let kind = match kind_raw {
        "file" => PinKind::File,
        "folder" => PinKind::Folder,
        "glob" => PinKind::Glob,
        "document" => PinKind::Document,
        "web_page" => PinKind::WebPage,
        "command" => PinKind::Command,
        "workflow" => PinKind::Workflow,
        "branch" => PinKind::Branch,
        _ => {
            return Err(usage_err(
                "invalid --pin kind; expected file, folder, glob, document, web_page, command, workflow, or branch",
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

pub(crate) fn run_mark_status(args: &[String], withdraw: bool) -> CliResult<()> {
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
            EventEntry::new(
                current_unix_secs(),
                EventKind::Withdrawn,
                Some(id.as_str().to_owned()),
                None,
                Some("withdraw".to_owned()),
                format!("withdrew note {}", id.as_str()),
            ),
        );
        write_stdout(&format!("Withdrew note {}.\n", id.as_str()))
    } else {
        store
            .mark_wrong_layered(&id, parsed.reason, &extra_dirs)
            .map_err(|e| store_err(&e))?;
        log_event_best_effort(
            &event_log,
            EventEntry::new(
                current_unix_secs(),
                EventKind::Wrong,
                Some(id.as_str().to_owned()),
                None,
                Some("wrong".to_owned()),
                format!("marked note {} as wrong", id.as_str()),
            ),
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
                    return Err(unknown_arg_err(cmd_name, other));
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
