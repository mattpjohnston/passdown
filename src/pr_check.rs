#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

use serde::Serialize;

use crate::note::{is_safe_repo_relative_path, CalendarDate, Note, SourceKind, Status};
use crate::sanitize::sanitize_single_line_capped;
use crate::secrets::{redact_if_secret, sanitize_or_redact_secret, scan_note};
use crate::store::{match_notes_exact_all, CorruptNote, ExactMatchQuery};
use crate::truth_check::{check_note, is_only_offline_external, Audience, CheckOptions, Verdict};

/// Maximum unified-diff payload size accepted from stdin or a file (16 MiB).
pub const MAX_DIFF_BYTES: usize = 16 * 1024 * 1024;

/// Errors returned while parsing diffs or validating changed paths.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PrCheckError {
    #[error("unsafe changed file path {0:?}")]
    UnsafePath(String),

    #[error("malformed diff header: {0}")]
    MalformedDiff(String),
}

/// Truth-check result for a single affected note in `passdown pr-check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AffectedNoteReport {
    pub id: String,
    pub label: String,
    pub verdict: String,
    pub broken: bool,
    pub notices: Vec<String>,
    pub pointers: Vec<String>,
}

/// Corrupt note file entry included in `passdown pr-check` reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CorruptCheckItem {
    pub file_name: String,
    pub error: String,
}

/// Aggregate result of running `passdown pr-check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PrCheckReport {
    pub changed_files: Vec<String>,
    pub affected_count: usize,
    pub broken_count: usize,
    pub warn_only: bool,
    pub corrupt_count: usize,
    pub corrupt_files: Vec<CorruptCheckItem>,
    pub notes: Vec<AffectedNoteReport>,
}

impl PrCheckReport {
    /// Return `true` when the CLI should exit with non-zero status (`1`).
    #[must_use]
    pub fn should_fail(&self) -> bool {
        (self.broken_count > 0 || self.corrupt_count > 0) && !self.warn_only
    }
}

/// Validate and normalize a repo-relative changed file path, rejecting empty
/// strings, control characters, backslashes, absolute paths, Windows drives,
/// and `..` traversal components.
///
/// # Errors
///
/// Returns [`PrCheckError::UnsafePath`] if `raw` is invalid or escapes the repo.
pub fn validate_changed_path(raw: &str) -> Result<String, PrCheckError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}'))
    {
        return Err(PrCheckError::UnsafePath(sanitize_or_redact_secret(
            "path",
            raw,
            160,
            "[redacted]",
        )));
    }
    if !is_safe_repo_relative_path(trimmed) {
        return Err(PrCheckError::UnsafePath(sanitize_or_redact_secret(
            "path",
            raw,
            160,
            "[redacted]",
        )));
    }
    let mut normalized = trimmed;
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest;
    }
    if normalized.is_empty() || normalized == "." {
        return Err(PrCheckError::UnsafePath(sanitize_or_redact_secret(
            "path",
            raw,
            160,
            "[redacted]",
        )));
    }
    Ok(normalized.to_owned())
}

/// Parse a unified diff offline, extracting deduplicated, validated
/// repo-relative changed file paths while ignoring hunk bodies.
///
/// Handles `diff --git`, `---`, `+++`, `rename from/to`, and `copy from/to`
/// headers, skips `/dev/null`, and rejects traversal (`..`) or absolute paths.
///
/// # Errors
///
/// Returns [`PrCheckError`] if any header is malformed or references an unsafe
/// path.
pub fn parse_unified_diff(diff_text: &str) -> Result<Vec<String>, PrCheckError> {
    let without_bom = diff_text.strip_prefix('\u{FEFF}').unwrap_or(diff_text);
    let mut files = BTreeSet::new();
    let mut old_remaining = 0usize;
    let mut new_remaining = 0usize;
    let mut pending_ambiguous: Option<(String, bool, bool)> = None;

    for raw_line in without_bom.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if old_remaining > 0 || new_remaining > 0 {
            if line.starts_with('+') {
                new_remaining = new_remaining.saturating_sub(1);
            } else if line.starts_with('-') {
                old_remaining = old_remaining.saturating_sub(1);
            } else if line.starts_with(' ') || line.is_empty() {
                old_remaining = old_remaining.saturating_sub(1);
                new_remaining = new_remaining.saturating_sub(1);
            }
            // `\ No newline at end of file` leaves both counters unchanged.
            continue;
        }

        if let Some((old_count, new_count)) = parse_hunk_header(line) {
            ensure_ambiguous_resolved(pending_ambiguous.as_ref())?;
            old_remaining = old_count;
            new_remaining = new_count;
            continue;
        }

        if let Some(rest) = line.strip_prefix("diff --git ") {
            ensure_ambiguous_resolved(pending_ambiguous.as_ref())?;
            pending_ambiguous = None;
            match parse_diff_git_paths(rest)? {
                DiffGitHeader::Paths(old_path, new_path) => {
                    if let Some(path) = old_path {
                        files.insert(path);
                    }
                    if let Some(path) = new_path {
                        files.insert(path);
                    }
                }
                DiffGitHeader::Ambiguous => {
                    pending_ambiguous = Some((
                        sanitize_or_redact_secret("diff_header", rest, 160, "[redacted]"),
                        false,
                        false,
                    ));
                }
            }
            continue;
        }

        for prefix in ["--- ", "+++ "] {
            if let Some(rest) = line.strip_prefix(prefix) {
                let raw_target = rest.split('\t').next().unwrap_or(rest).trim();
                if let Some(path) = parse_header_path(raw_target, true)? {
                    files.insert(path);
                }
                break;
            }
        }

        for (prefix, is_from) in [
            ("rename from ", true),
            ("rename to ", false),
            ("copy from ", true),
            ("copy to ", false),
        ] {
            if let Some(rest) = line.strip_prefix(prefix) {
                if let Some(path) = parse_header_path(rest.trim(), false)? {
                    files.insert(path);
                }
                if let Some((_, saw_from, saw_to)) = &mut pending_ambiguous {
                    if is_from {
                        *saw_from = true;
                    } else {
                        *saw_to = true;
                    }
                    if *saw_from && *saw_to {
                        pending_ambiguous = None;
                    }
                }
                break;
            }
        }
    }

    ensure_ambiguous_resolved(pending_ambiguous.as_ref())?;
    Ok(files.into_iter().collect())
}

fn ensure_ambiguous_resolved(pending: Option<&(String, bool, bool)>) -> Result<(), PrCheckError> {
    if let Some((header, _, _)) = pending {
        return Err(PrCheckError::MalformedDiff(format!(
            "ambiguous unquoted `diff --git` header without rename/copy paths: {header}"
        )));
    }
    Ok(())
}

/// Find all non-withdrawn notes affected by `changed_files`, matching both
/// pin targets (file/folder/document path pins) and local (`code`/`script`)
/// source locations.
#[must_use]
pub fn find_affected_notes<'a>(notes: &'a [Note], changed_files: &[String]) -> Vec<&'a Note> {
    if changed_files.is_empty() {
        return Vec::new();
    }
    let query = ExactMatchQuery {
        paths: changed_files.to_vec(),
        ..ExactMatchQuery::default()
    };
    let mut seen = BTreeSet::new();
    let mut affected = Vec::new();

    for note in match_notes_exact_all(notes, &query) {
        if seen.insert(note.header.id.as_str()) {
            affected.push(note);
        }
    }

    let changed_set: BTreeSet<&str> = changed_files.iter().map(String::as_str).collect();
    for note in notes {
        if note.header.status == Status::Withdrawn || seen.contains(note.header.id.as_str()) {
            continue;
        }
        let cites_changed_local_source = note.header.sources.iter().any(|src| {
            matches!(src.kind, SourceKind::Code | SourceKind::Script)
                && normalize_rel(&src.location).is_some_and(|loc| changed_set.contains(loc))
        });
        if cites_changed_local_source && seen.insert(note.header.id.as_str()) {
            affected.push(note);
        }
    }

    affected.sort_by(|a, b| a.header.id.as_str().cmp(b.header.id.as_str()));
    affected
}

/// Evaluate all notes affected by `changed_files` offline against `repo_root`.
#[must_use]
pub fn evaluate_pr_check(
    notes: &[Note],
    corrupt: &[CorruptNote],
    mut changed_files: Vec<String>,
    repo_root: Option<&Path>,
    today: CalendarDate,
    warn_only: bool,
) -> PrCheckReport {
    changed_files.sort();
    changed_files.dedup();

    let affected = find_affected_notes(notes, &changed_files);
    let opts = CheckOptions {
        repo_root,
        today,
        audience: Audience::SelfAuthor,
        blind_review: false,
        external_snapshots: &[],
    };

    let mut report_notes = Vec::with_capacity(affected.len());
    let mut broken_count = 0usize;

    for note in affected {
        let outcome = check_note(note, &opts);
        let broken = !is_only_offline_external(note, &outcome)
            && matches!(
                outcome.verdict,
                Verdict::PointersOnly { .. }
                    | Verdict::FileChangedSince { .. }
                    | Verdict::MarkedWrong
            );
        if broken {
            broken_count += 1;
        }
        let note_has_secret = scan_note(note).has_secrets();
        let notices = if note_has_secret {
            vec!["blocked: secret detected; fields hidden".to_owned()]
        } else {
            verdict_notices(&outcome.verdict)
        };
        let pointers = if note_has_secret {
            Vec::new()
        } else {
            outcome
                .pointers
                .iter()
                .map(|p| sanitize_single_line_capped(p, 200))
                .collect()
        };
        let safe_id = redact_if_secret("id", note.header.id.as_str());
        report_notes.push(AffectedNoteReport {
            id: safe_id,
            label: note.header.label.as_str().to_owned(),
            verdict: outcome.verdict.as_str().to_owned(),
            broken,
            notices,
            pointers,
        });
    }

    let safe_changed_files: Vec<String> = changed_files
        .into_iter()
        .map(|p| sanitize_or_redact_secret("path", &p, 240, "[redacted]"))
        .collect();
    let corrupt_files: Vec<CorruptCheckItem> = corrupt
        .iter()
        .map(|c| CorruptCheckItem {
            file_name: sanitize_or_redact_secret(
                "file_name",
                &c.file_name,
                120,
                "[redacted filename]",
            ),
            error: sanitize_or_redact_secret(
                "error",
                &c.error,
                200,
                "error redacted (secret detected)",
            ),
        })
        .collect();

    PrCheckReport {
        changed_files: safe_changed_files,
        affected_count: report_notes.len(),
        broken_count,
        warn_only,
        corrupt_count: corrupt_files.len(),
        corrupt_files,
        notes: report_notes,
    }
}

/// Format a [`PrCheckReport`] for human-readable terminal output.
#[must_use]
pub fn render_pr_check_plain(report: &PrCheckReport) -> String {
    let mut out = String::new();
    let mode = if report.warn_only {
        "warn-only"
    } else {
        "strict"
    };
    let _ = writeln!(
        out,
        "PR check ({mode}): {} changed file(s), {} affected note(s), {} broken",
        report.changed_files.len(),
        report.affected_count,
        report.broken_count
    );
    for note in &report.notes {
        let state = if note.broken { "BROKEN" } else { "OK" };
        let _ = writeln!(
            out,
            "- [{state}] {} ({}) [{}]",
            note.id, note.label, note.verdict
        );
        for notice in &note.notices {
            let _ = writeln!(out, "  Reason: {notice}");
        }
        if !note.pointers.is_empty() {
            let _ = writeln!(out, "  Where to look: {}", note.pointers.join(", "));
        }
    }
    if report.corrupt_count > 0 {
        let _ = writeln!(out, "Corrupt note files: {}", report.corrupt_count);
    }
    out
}

/// Format a [`PrCheckReport`] as compact JSON.
///
/// # Errors
///
/// Returns [`serde_json::Error`] if serialization fails.
pub fn render_pr_check_json(report: &PrCheckReport) -> Result<String, serde_json::Error> {
    serde_json::to_string(report)
}

fn normalize_rel(raw: &str) -> Option<&str> {
    let mut s = raw.trim();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn verdict_notices(verdict: &Verdict) -> Vec<String> {
    match verdict {
        Verdict::Valid | Verdict::Withdrawn => Vec::new(),
        Verdict::FileChangedSince { warnings } => warnings
            .iter()
            .map(|w| sanitize_single_line_capped(w, 240))
            .collect(),
        Verdict::UncheckedHow { last_worked_on } => {
            vec![format!("not checked, last worked on {last_worked_on}")]
        }
        Verdict::PointersOnly { reason } => vec![sanitize_single_line_capped(reason, 240)],
        Verdict::MarkedWrong => vec!["marked as wrong; answer hidden".to_owned()],
    }
}

fn parse_hunk_header(line: &str) -> Option<(usize, usize)> {
    let rest = line.strip_prefix("@@ -")?;
    let end = rest.find(" @@")?;
    let ranges = rest.get(..end)?;
    let (old_part, new_part) = ranges.split_once(" +")?;
    let old_count = parse_hunk_count(old_part)?;
    let new_count = parse_hunk_count(new_part)?;
    Some((old_count, new_count))
}

fn parse_hunk_count(range: &str) -> Option<usize> {
    if let Some((start, count)) = range.split_once(',') {
        if !start.bytes().all(|b| b.is_ascii_digit()) || start.is_empty() {
            return None;
        }
        count.parse::<usize>().ok()
    } else {
        if range.is_empty() || !range.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(1)
    }
}

enum DiffGitHeader {
    Ambiguous,
    Paths(Option<String>, Option<String>),
}

fn parse_diff_git_paths(rest: &str) -> Result<DiffGitHeader, PrCheckError> {
    let trimmed = rest.trim_start();
    let (first, second) = if trimmed.starts_with('"') {
        let (tok1, rem) = parse_diff_token(trimmed)?;
        let rem_trimmed = rem.trim_start();
        if rem_trimmed.is_empty() {
            return Err(PrCheckError::MalformedDiff(
                "expected destination path in `diff --git` header".to_owned(),
            ));
        }
        let tok2 = if rem_trimmed.starts_with('"') {
            let (decoded, tail) = parse_diff_token(rem_trimmed)?;
            if !tail.trim().is_empty() {
                return Err(PrCheckError::MalformedDiff(
                    "unexpected trailing tokens in `diff --git` header".to_owned(),
                ));
            }
            decoded
        } else {
            rem_trimmed.to_owned()
        };
        (tok1, tok2)
    } else if let Some(quote_pos) = trimmed.find(" \"") {
        let tok1 = trimmed.get(..quote_pos).unwrap_or("");
        let (tok2, tail) = parse_diff_token(trimmed.get(quote_pos + 1..).unwrap_or(""))?;
        if !tail.trim().is_empty() {
            return Err(PrCheckError::MalformedDiff(
                "unexpected trailing tokens in `diff --git` header".to_owned(),
            ));
        }
        (tok1.to_owned(), tok2)
    } else {
        let Some(pair) = split_unquoted_diff_git_pair(trimmed)? else {
            return Ok(DiffGitHeader::Ambiguous);
        };
        pair
    };
    let old_path = parse_header_path(&first, true)?;
    let new_path = parse_header_path(&second, true)?;
    Ok(DiffGitHeader::Paths(old_path, new_path))
}

fn split_unquoted_diff_git_pair(trimmed: &str) -> Result<Option<(String, String)>, PrCheckError> {
    let candidates: Vec<usize> = trimmed.match_indices(" b/").map(|(idx, _)| idx).collect();
    if candidates.len() == 1 {
        let split_at = candidates[0];
        let old_tok = trimmed.get(..split_at).unwrap_or("");
        let new_tok = trimmed.get(split_at + 1..).unwrap_or("");
        return Ok(Some((old_tok.to_owned(), new_tok.to_owned())));
    }
    if candidates.len() > 1 {
        for &split_at in &candidates {
            let old_tok = trimmed.get(..split_at).unwrap_or("");
            let new_tok = trimmed.get(split_at + 1..).unwrap_or("");
            let old_rel = old_tok.strip_prefix("a/").unwrap_or(old_tok);
            let new_rel = new_tok.strip_prefix("b/").unwrap_or(new_tok);
            if old_rel == new_rel {
                return Ok(Some((old_tok.to_owned(), new_tok.to_owned())));
            }
        }
        // Ambiguous unquoted rename (e.g. directory ending in ` b`): defer to
        // `rename from`/`rename to` or `copy from`/`copy to` headers.
        return Ok(None);
    }
    let (tok1, rem) = parse_diff_token(trimmed)?;
    let (tok2, _) = parse_diff_token(rem.trim_start())?;
    Ok(Some((tok1, tok2)))
}

fn parse_diff_token(input: &str) -> Result<(String, &str), PrCheckError> {
    let trimmed = input.trim_start();
    if trimmed.is_empty() {
        return Err(PrCheckError::MalformedDiff(
            "expected path in `diff --git` header".to_owned(),
        ));
    }
    if let Some(after_quote) = trimmed.strip_prefix('"') {
        return decode_quoted_git_path(after_quote);
    }
    match trimmed.split_once(' ') {
        Some((tok, tail)) => Ok((tok.to_owned(), tail)),
        None => Ok((trimmed.to_owned(), "")),
    }
}

fn decode_quoted_git_path(after_quote: &str) -> Result<(String, &str), PrCheckError> {
    let bytes = after_quote.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            let decoded = String::from_utf8(out).map_err(|_| {
                PrCheckError::MalformedDiff("quoted diff path is not valid UTF-8".to_owned())
            })?;
            let tail = after_quote.get(i + 1..).unwrap_or("");
            return Ok((decoded, tail));
        }
        if b == b'\\' {
            let &esc = bytes.get(i + 1).ok_or_else(|| {
                PrCheckError::MalformedDiff("unterminated escape in quoted path".to_owned())
            })?;
            if (b'0'..=b'7').contains(&esc) {
                let d2 = *bytes.get(i + 2).ok_or_else(|| {
                    PrCheckError::MalformedDiff("truncated octal escape in quoted path".to_owned())
                })?;
                let d3 = *bytes.get(i + 3).ok_or_else(|| {
                    PrCheckError::MalformedDiff("truncated octal escape in quoted path".to_owned())
                })?;
                if !(b'0'..=b'7').contains(&d2) || !(b'0'..=b'7').contains(&d3) {
                    return Err(PrCheckError::MalformedDiff(
                        "invalid octal escape in quoted path".to_owned(),
                    ));
                }
                let val =
                    u16::from(esc - b'0') * 64 + u16::from(d2 - b'0') * 8 + u16::from(d3 - b'0');
                let byte = u8::try_from(val).map_err(|_| {
                    PrCheckError::MalformedDiff("octal escape out of byte range".to_owned())
                })?;
                out.push(byte);
                i += 4;
                continue;
            }
            let mapped = match esc {
                b'a' => 0x07,
                b'b' => 0x08,
                b'f' => 0x0c,
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'v' => 0x0b,
                b'"' => b'"',
                b'\\' => b'\\',
                other => other,
            };
            out.push(mapped);
            i += 2;
        } else {
            out.push(b);
            i += 1;
        }
    }
    Err(PrCheckError::MalformedDiff(
        "unterminated quote in `diff --git` header".to_owned(),
    ))
}

fn parse_header_path(raw: &str, strip_ab_prefix: bool) -> Result<Option<String>, PrCheckError> {
    let unquoted = if raw.starts_with('"') {
        let (decoded, tail) = parse_diff_token(raw)?;
        if !tail.trim().is_empty() {
            return Err(PrCheckError::MalformedDiff(
                "unexpected trailing tokens after quoted diff path".to_owned(),
            ));
        }
        decoded
    } else {
        raw.to_owned()
    };

    if unquoted == "/dev/null" {
        return Ok(None);
    }

    let candidate = if strip_ab_prefix {
        unquoted
            .strip_prefix("a/")
            .or_else(|| unquoted.strip_prefix("b/"))
            .unwrap_or(&unquoted)
    } else {
        &unquoted
    };

    validate_changed_path(candidate).map(Some)
}
