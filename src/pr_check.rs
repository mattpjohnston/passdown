#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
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
/// Handles `diff --git`, `diff --cc`, `diff --combined`, `---`, `+++`,
/// `rename from/to`, `copy from/to`, `Binary files`, and `GIT binary patch`
/// headers, preserves real `a/`/`b/` paths under `diff.noprefix`, strips
/// distinct `diff.mnemonicPrefix` pairs, skips `/dev/null`, rejects truncated
/// hunks, and rejects traversal (`..`) or absolute paths.
///
/// # Errors
///
/// Returns [`PrCheckError`] if any header or hunk is malformed or references
/// an unsafe path.
pub fn parse_unified_diff(diff_text: &str) -> Result<Vec<String>, PrCheckError> {
    parse_diff_sections(diff_text, DiffParseMode::PathsOnly).map(|parsed| parsed.changed_files)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiffParseMode {
    PathsOnly,
    GuardInspection,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedHunk {
    pub old_start: usize,
    pub new_start: usize,
    pub old_lines: Vec<String>,
    pub new_lines: Vec<String>,
    pub new_is_added: Vec<bool>,
    pub added_lines: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedDiffFile {
    pub path: String,
    pub hunks: Vec<ParsedHunk>,
    pub is_binary: bool,
    pub is_rename: bool,
    pub renamed_from: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedDiff {
    pub changed_files: Vec<String>,
    pub files: BTreeMap<String, ParsedDiffFile>,
}

const MNEMONIC_PREFIXES: &[u8] = b"abciwo12";

fn has_mnemonic_prefix(path: &str) -> Option<(u8, &str)> {
    let bytes = path.as_bytes();
    let &prefix = bytes.first()?;
    if MNEMONIC_PREFIXES.contains(&prefix) && bytes.get(1) == Some(&b'/') {
        Some((prefix, path.get(2..)?))
    } else {
        None
    }
}

fn detect_prefix_pair(old_raw: &str, new_raw: &str) -> Option<(u8, u8)> {
    let (p1, _) = has_mnemonic_prefix(old_raw)?;
    let (p2, _) = has_mnemonic_prefix(new_raw)?;
    (p1 != p2).then_some((p1, p2))
}

fn strip_expected_prefix(path: &str, expected: u8) -> &str {
    match has_mnemonic_prefix(path) {
        Some((prefix, rest)) if prefix == expected => rest,
        _ => path,
    }
}

#[derive(Default)]
enum GitDest {
    #[default]
    None,
    Header(String),
    Explicit(String),
}

impl GitDest {
    fn as_deref(&self) -> Option<&str> {
        match self {
            Self::None => None,
            Self::Header(p) | Self::Explicit(p) => Some(p.as_str()),
        }
    }

    fn explicit(&self) -> Option<&str> {
        match self {
            Self::Explicit(p) => Some(p.as_str()),
            Self::None | Self::Header(_) => None,
        }
    }
}

#[derive(Default, PartialEq, Eq)]
enum SectionKind {
    #[default]
    Plain,
    DiffGit,
    Combined,
}

#[derive(Default, PartialEq, Eq)]
enum SectionPhase {
    #[default]
    Initial,
    AfterPlus,
    AfterCombinedHunk,
    InBinaryPatch,
}

type PrefixPair = (u8, u8);

struct RawDiffPair {
    old_raw: String,
    new_raw: String,
    prefix_pair: Option<PrefixPair>,
}

struct RawDiffPairRef<'a> {
    old_raw: &'a str,
    new_raw: &'a str,
    prefix_pair: Option<PrefixPair>,
}

struct PendingGitHeader {
    raw: Option<RawDiffPair>,
    line: String,
    quoted: bool,
}

enum ExplicitPrefixMatch {
    NoPrefix,
    Pair(PrefixPair),
}

#[derive(Default)]
struct DiffSectionState {
    kind: SectionKind,
    phase: SectionPhase,
    cur_path: Option<String>,
    combined_path: Option<String>,
    git_dest: GitDest,
    pending_git: Option<PendingGitHeader>,
    pending_ambiguous: Option<(String, bool, bool)>,
    pending_minus_raw: Option<String>,
    prefix_pair: Option<PrefixPair>,
    pair_from: Option<String>,
    pair_to: Option<String>,
    rename_from: Option<String>,
    rename_to: Option<String>,
    is_deleted: bool,
    is_binary_section: bool,
    saw_any_hunk: bool,
}

impl DiffSectionState {
    fn reset(&mut self, kind: SectionKind) {
        *self = Self {
            kind,
            ..Self::default()
        };
    }

    fn clear_after_first_hunk(&mut self) {
        self.kind = SectionKind::Plain;
        self.git_dest = GitDest::None;
        self.pending_git = None;
        self.pending_ambiguous = None;
        self.pending_minus_raw = None;
        self.prefix_pair = None;
        self.pair_from = None;
        self.pair_to = None;
        self.rename_from = None;
        self.rename_to = None;
        self.combined_path = None;
        self.is_deleted = false;
        self.saw_any_hunk = true;
    }
}

struct DiffParserCtx {
    mode: DiffParseMode,
    changed: BTreeSet<String>,
    files: BTreeMap<String, ParsedDiffFile>,
    state: DiffSectionState,
    cur_hunk: Option<ParsedHunk>,
    old_rem: usize,
    new_rem: usize,
    combined_old_rem: Vec<usize>,
}

impl DiffParserCtx {
    fn new(mode: DiffParseMode) -> Self {
        Self {
            mode,
            changed: BTreeSet::new(),
            files: BTreeMap::new(),
            state: DiffSectionState::default(),
            cur_hunk: None,
            old_rem: 0,
            new_rem: 0,
            combined_old_rem: Vec::new(),
        }
    }

    fn in_hunk(&self) -> bool {
        self.old_rem > 0 || self.new_rem > 0 || self.combined_old_rem.iter().any(|&c| c > 0)
    }

    fn in_combined_hunk(&self) -> bool {
        !self.combined_old_rem.is_empty()
    }

    fn file_entry(&mut self, path: &str) -> &mut ParsedDiffFile {
        self.files
            .entry(path.to_owned())
            .or_insert_with(|| ParsedDiffFile {
                path: path.to_owned(),
                hunks: Vec::new(),
                is_binary: false,
                is_rename: false,
                renamed_from: None,
            })
    }

    fn flush_hunk(&mut self) {
        let Some(hunk) = self.cur_hunk.take() else {
            return;
        };
        if self.mode == DiffParseMode::GuardInspection {
            if let Some(path) = self.state.cur_path.clone() {
                self.file_entry(&path).hunks.push(hunk);
            }
        }
    }

    fn mark_binary(&mut self, path: &str) {
        self.changed.insert(path.to_owned());
        self.state.is_binary_section = true;
        if self.mode == DiffParseMode::GuardInspection {
            self.file_entry(path).is_binary = true;
        }
    }

    fn resolve_pending_git_header(&mut self) -> Result<(), PrCheckError> {
        let Some(pending) = self.state.pending_git.take() else {
            return Ok(());
        };
        let PendingGitHeader {
            raw: maybe_raw,
            line: raw_line,
            quoted: was_quoted,
        } = pending;

        if let (Some(pf), Some(pt)) = (
            self.state.pair_from.as_deref(),
            self.state.pair_to.as_deref(),
        ) {
            if let Some(explicit_match) = match_prefix_pair_against_explicit(&raw_line, pf, pt) {
                self.state.prefix_pair = match explicit_match {
                    ExplicitPrefixMatch::NoPrefix => None,
                    ExplicitPrefixMatch::Pair(pair) => Some(pair),
                };
                return Ok(());
            }
            if !was_quoted {
                if let Some(RawDiffPair {
                    old_raw,
                    new_raw,
                    prefix_pair: candidate_pair,
                }) = maybe_raw
                {
                    if old_raw == pf && new_raw == pt {
                        self.state.prefix_pair = None;
                    } else if candidate_pair.is_some_and(|(p1, p2)| {
                        strip_expected_prefix(&old_raw, p1) == pf
                            && strip_expected_prefix(&new_raw, p2) == pt
                    }) {
                        self.state.prefix_pair = candidate_pair;
                    }
                }
                return Ok(());
            }
        }

        let Some(RawDiffPair {
            old_raw: raw_old,
            new_raw: raw_new,
            prefix_pair: candidate_pair,
        }) = maybe_raw
        else {
            return Ok(());
        };
        let resolved_pair = match (
            self.state.pair_from.as_deref(),
            self.state.pair_to.as_deref(),
        ) {
            (Some(pf), Some(pt)) if raw_old == pf && raw_new == pt => None,
            (Some(pf), Some(pt))
                if candidate_pair.is_some_and(|(p1, p2)| {
                    strip_expected_prefix(&raw_old, p1) == pf
                        && strip_expected_prefix(&raw_new, p2) == pt
                }) =>
            {
                candidate_pair
            }
            _ => candidate_pair,
        };
        self.state.prefix_pair = resolved_pair;

        let (old_candidate, new_candidate) = match resolved_pair {
            Some((p1, p2)) => (
                strip_expected_prefix(&raw_old, p1),
                strip_expected_prefix(&raw_new, p2),
            ),
            None => (raw_old.as_str(), raw_new.as_str()),
        };
        if let Some(old_path) = validate_non_null_path(old_candidate)? {
            self.changed.insert(old_path);
        }
        if let Some(new_path) = validate_non_null_path(new_candidate)? {
            self.changed.insert(new_path.clone());
            if matches!(self.state.git_dest, GitDest::None) {
                self.state.git_dest = GitDest::Header(new_path);
            }
        }
        Ok(())
    }

    fn flush_pending_minus(&mut self) -> Result<(), PrCheckError> {
        let Some(minus_raw) = self.state.pending_minus_raw.take() else {
            return Ok(());
        };
        let stripped = match self.state.kind {
            SectionKind::DiffGit => match self.state.prefix_pair {
                Some((p1, _)) => strip_expected_prefix(&minus_raw, p1),
                None => minus_raw.as_str(),
            },
            SectionKind::Combined => {
                strip_for_combined(&minus_raw, self.state.combined_path.as_deref())
            }
            SectionKind::Plain => minus_raw
                .strip_prefix("a/")
                .or_else(|| minus_raw.strip_prefix("b/"))
                .unwrap_or(&minus_raw),
        };
        if let Some(path) = validate_non_null_path(stripped)? {
            self.changed.insert(path);
        }
        Ok(())
    }

    fn record_moved_file(&mut self) {
        if self.mode == DiffParseMode::GuardInspection
            && !self.state.is_binary_section
            && !self.state.is_deleted
        {
            if let Some(dst) = self.state.pair_to.clone() {
                let src = self.state.pair_from.clone();
                let entry = self.file_entry(&dst);
                entry.is_rename = true;
                if entry.renamed_from.is_none() {
                    entry.renamed_from = src;
                }
            }
        }
    }

    fn reject_unmatched_minus(&self) -> Result<(), PrCheckError> {
        if self.state.kind != SectionKind::Combined && self.state.pending_minus_raw.is_some() {
            return Err(PrCheckError::MalformedDiff(
                "unexpected --- header without matching +++ header".to_owned(),
            ));
        }
        Ok(())
    }

    fn finalize_section(&mut self) -> Result<(), PrCheckError> {
        if self.in_hunk() {
            return Err(PrCheckError::MalformedDiff(
                "truncated diff hunk: unexpected end of section".to_owned(),
            ));
        }
        self.reject_unmatched_minus()?;
        ensure_ambiguous_resolved(self.state.pending_ambiguous.as_ref())?;
        self.flush_hunk();
        self.resolve_pending_git_header()?;
        self.flush_pending_minus()?;
        self.record_moved_file();
        Ok(())
    }

    fn consume_hunk_line(&mut self, line: &str) -> Result<(), PrCheckError> {
        if starts_section_header(line) {
            return Err(PrCheckError::MalformedDiff(
                "truncated diff hunk before next diff section".to_owned(),
            ));
        }
        if self.in_combined_hunk() {
            return self.consume_combined_hunk_line(line);
        }
        if let Some(content) = line.strip_prefix('+') {
            if self.new_rem == 0 {
                return Err(PrCheckError::MalformedDiff(
                    "truncated diff hunk: unexpected added line past hunk count".to_owned(),
                ));
            }
            if let Some(h) = self.cur_hunk.as_mut() {
                h.new_lines.push(content.to_owned());
                h.new_is_added.push(true);
                h.added_lines.push(content.to_owned());
            }
            self.new_rem = self.new_rem.saturating_sub(1);
        } else if let Some(content) = line.strip_prefix('-') {
            if self.old_rem == 0 {
                return Err(PrCheckError::MalformedDiff(
                    "truncated diff hunk: unexpected removed line past hunk count".to_owned(),
                ));
            }
            if let Some(h) = self.cur_hunk.as_mut() {
                h.old_lines.push(content.to_owned());
            }
            self.old_rem = self.old_rem.saturating_sub(1);
        } else if line.starts_with(' ') || line.is_empty() {
            if self.old_rem == 0 || self.new_rem == 0 {
                return Err(PrCheckError::MalformedDiff(
                    "truncated diff hunk: unexpected context line past hunk count".to_owned(),
                ));
            }
            if let Some(h) = self.cur_hunk.as_mut() {
                let content = line.strip_prefix(' ').unwrap_or("");
                h.old_lines.push(content.to_owned());
                h.new_lines.push(content.to_owned());
                h.new_is_added.push(false);
            }
            self.old_rem = self.old_rem.saturating_sub(1);
            self.new_rem = self.new_rem.saturating_sub(1);
        } else if !line.starts_with('\\') {
            return Err(PrCheckError::MalformedDiff(
                "truncated diff hunk: malformed line inside hunk".to_owned(),
            ));
        }
        // `\ No newline at end of file` leaves both counters unchanged.
        if self.old_rem == 0 && self.new_rem == 0 {
            self.flush_hunk();
            self.record_moved_file();
            self.state.clear_after_first_hunk();
        }
        Ok(())
    }

    fn consume_combined_hunk_line(&mut self, line: &str) -> Result<(), PrCheckError> {
        if line.starts_with('\\') {
            return Ok(());
        }
        let num_parents = self.combined_old_rem.len();
        if line.is_empty() {
            if self.new_rem == 0 || self.combined_old_rem.contains(&0) {
                return Err(PrCheckError::MalformedDiff(
                    "truncated combined hunk: unexpected context line".to_owned(),
                ));
            }
            for rem in &mut self.combined_old_rem {
                *rem = rem.saturating_sub(1);
            }
            self.new_rem = self.new_rem.saturating_sub(1);
        } else {
            let Some(prefix) = line.as_bytes().get(..num_parents) else {
                return Err(PrCheckError::MalformedDiff(
                    "truncated combined hunk: malformed line inside hunk".to_owned(),
                ));
            };
            if !prefix.iter().all(|b| matches!(*b, b'+' | b'-' | b' ')) {
                return Err(PrCheckError::MalformedDiff(
                    "truncated combined hunk: malformed line inside hunk".to_owned(),
                ));
            }
            let has_minus = prefix.contains(&b'-');
            if !has_minus {
                if self.new_rem == 0 {
                    return Err(PrCheckError::MalformedDiff(
                        "truncated combined hunk: unexpected added line".to_owned(),
                    ));
                }
                self.new_rem = self.new_rem.saturating_sub(1);
            }
            for (rem, &col) in self.combined_old_rem.iter_mut().zip(prefix.iter()) {
                if (has_minus && col == b'-') || (!has_minus && col == b' ') {
                    if *rem == 0 {
                        return Err(PrCheckError::MalformedDiff(
                            "truncated combined hunk: unexpected parent line".to_owned(),
                        ));
                    }
                    *rem = rem.saturating_sub(1);
                }
            }
        }
        if self.new_rem == 0 && self.combined_old_rem.iter().all(|&c| c == 0) {
            self.combined_old_rem.clear();
            self.state.clear_after_first_hunk();
            self.state.phase = SectionPhase::AfterCombinedHunk;
        }
        Ok(())
    }

    fn handle_diff_git(&mut self, rest: &str) -> Result<(), PrCheckError> {
        self.finalize_section()?;
        self.state.reset(SectionKind::DiffGit);
        let trimmed = rest.trim_start();
        let raw = match parse_diff_git_paths(rest)? {
            DiffGitHeader::Paths(pair) => Some(pair),
            DiffGitHeader::Ambiguous => {
                self.state.pending_ambiguous = Some((
                    sanitize_or_redact_secret("diff_header", rest, 160, "[redacted]"),
                    false,
                    false,
                ));
                None
            }
        };
        self.state.pending_git = Some(PendingGitHeader {
            raw,
            line: trimmed.to_owned(),
            quoted: trimmed.starts_with('"') || trimmed.contains(" \""),
        });
        Ok(())
    }

    fn handle_combined_header(&mut self, rest: &str) -> Result<(), PrCheckError> {
        self.finalize_section()?;
        self.state.reset(SectionKind::Combined);
        let path = parse_combined_header_path(rest)?;
        self.changed.insert(path.clone());
        self.state.combined_path = Some(path);
        Ok(())
    }

    fn matches_rename_from(&self, decoded: &str) -> bool {
        self.state.rename_from.as_deref().is_some_and(|rf| {
            let candidate = match self.state.prefix_pair {
                Some((p1, _)) => strip_expected_prefix(decoded, p1),
                None => decoded,
            };
            candidate == rf
        })
    }

    fn handle_minus_header(&mut self, rest: &str) -> Result<(), PrCheckError> {
        let raw_target = rest.split('\t').next().unwrap_or(rest).trim();
        let decoded = decode_header_raw_path(raw_target)?;
        if self.state.phase == SectionPhase::AfterPlus || self.state.saw_any_hunk {
            self.finalize_section()?;
            self.state.reset(SectionKind::Plain);
        } else {
            self.reject_unmatched_minus()?;
            if self
                .state
                .pending_git
                .as_ref()
                .is_some_and(|p| p.raw.is_some())
            {
                self.resolve_pending_git_header()?;
                if self.state.rename_from.is_some() && !self.matches_rename_from(&decoded) {
                    self.finalize_section()?;
                    self.state.reset(SectionKind::Plain);
                }
            } else if self.state.rename_to.is_some() {
                if !self.matches_rename_from(&decoded) {
                    self.finalize_section()?;
                    self.state.reset(SectionKind::Plain);
                }
            } else {
                self.flush_pending_minus()?;
            }
        }
        self.state.pending_minus_raw = Some(decoded);
        Ok(())
    }

    fn handle_plus_header(&mut self, rest: &str) -> Result<(), PrCheckError> {
        if self.state.phase == SectionPhase::AfterPlus {
            return Err(PrCheckError::MalformedDiff(
                "unexpected duplicate +++ header".to_owned(),
            ));
        }
        if self.state.pending_minus_raw.is_none() && self.state.saw_any_hunk {
            return Err(PrCheckError::MalformedDiff(
                "unexpected +++ header without preceding --- header".to_owned(),
            ));
        }
        self.flush_hunk();
        self.resolve_pending_git_header()?;
        let raw_target = rest.split('\t').next().unwrap_or(rest).trim();
        let plus_raw = decode_header_raw_path(raw_target)?;
        let minus_raw = self.state.pending_minus_raw.take();

        let (old_rel, new_rel) =
            normalize_minus_plus_pair(minus_raw.as_deref(), &plus_raw, &self.state);
        if let Some(old_path) = old_rel.map(validate_changed_path).transpose()? {
            self.changed.insert(old_path);
        }
        let new_path = new_rel.map(validate_changed_path).transpose()?;
        if let Some(path) = &new_path {
            self.changed.insert(path.clone());
        }
        self.state.cur_path = new_path;
        self.state.phase = SectionPhase::AfterPlus;
        Ok(())
    }

    fn handle_rename_or_copy(
        &mut self,
        rest: &str,
        is_from: bool,
        is_rename: bool,
    ) -> Result<(), PrCheckError> {
        let decoded = decode_header_raw_path(rest.trim())?;
        let Some(path) = validate_non_null_path(&decoded)? else {
            return Ok(());
        };
        self.changed.insert(path.clone());
        if is_from {
            self.state.pair_from = Some(path.clone());
            if is_rename {
                self.state.rename_from = Some(path);
            }
        } else {
            self.state.pair_to = Some(path.clone());
            self.state.git_dest = GitDest::Explicit(path.clone());
            if is_rename {
                self.state.rename_to = Some(path);
            }
        }
        if let Some((_, saw_from, saw_to)) = &mut self.state.pending_ambiguous {
            if is_from {
                *saw_from = true;
            } else {
                *saw_to = true;
            }
            if *saw_from && *saw_to {
                self.state.pending_ambiguous = None;
            }
        }
        Ok(())
    }

    fn handle_binary_files_summary(&mut self, rest: &str) -> Result<(), PrCheckError> {
        self.reject_unmatched_minus()?;
        self.flush_hunk();
        self.resolve_pending_git_header()?;
        if self.state.git_dest.explicit().is_some() && !binary_rest_matches_pair(rest, &self.state)
        {
            self.finalize_section()?;
            self.state.reset(SectionKind::Plain);
        }
        let (old_path, new_path) = resolve_binary_diff_paths(rest, &self.state)?;
        if let Some(old) = old_path {
            if self.mode == DiffParseMode::PathsOnly {
                self.changed.insert(old);
            }
        }
        if let Some(new) = new_path {
            self.mark_binary(&new);
        }
        self.state.reset(SectionKind::Plain);
        Ok(())
    }

    fn handle_bare_binary_differ(&mut self) -> Result<(), PrCheckError> {
        self.reject_unmatched_minus()?;
        if self.state.saw_any_hunk {
            return Err(PrCheckError::MalformedDiff(
                "binary diff missing file header".to_owned(),
            ));
        }
        self.flush_hunk();
        self.resolve_pending_git_header()?;
        if self.mode == DiffParseMode::GuardInspection {
            return Err(PrCheckError::MalformedDiff(
                "combined binary diff without paths cannot be inspected offline".to_owned(),
            ));
        }
        let target = self
            .state
            .combined_path
            .as_deref()
            .or_else(|| self.state.git_dest.as_deref())
            .or(self.state.cur_path.as_deref())
            .map(str::to_owned)
            .ok_or_else(|| {
                PrCheckError::MalformedDiff("binary diff missing file header".to_owned())
            })?;
        self.mark_binary(&target);
        self.state.reset(SectionKind::Plain);
        Ok(())
    }

    fn handle_git_binary_patch(&mut self) -> Result<(), PrCheckError> {
        self.reject_unmatched_minus()?;
        if self.state.saw_any_hunk || self.state.phase == SectionPhase::AfterPlus {
            return Err(PrCheckError::MalformedDiff(
                "binary patch missing file header".to_owned(),
            ));
        }
        self.flush_hunk();
        self.resolve_pending_git_header()?;
        self.state.phase = SectionPhase::InBinaryPatch;
        self.state.is_binary_section = true;
        if !self.state.is_deleted {
            let path = self
                .state
                .git_dest
                .as_deref()
                .or(self.state.combined_path.as_deref())
                .map(str::to_owned)
                .ok_or_else(|| {
                    PrCheckError::MalformedDiff("binary patch missing file header".to_owned())
                })?;
            self.mark_binary(&path);
        }
        Ok(())
    }

    fn handle_hunk_header_line(&mut self, line: &str) -> Result<bool, PrCheckError> {
        if let Some((parent_counts, new_count)) = parse_combined_hunk_header(line) {
            if self.state.combined_path.is_none()
                && !matches!(
                    self.state.phase,
                    SectionPhase::AfterPlus | SectionPhase::AfterCombinedHunk
                )
            {
                return Err(PrCheckError::MalformedDiff(
                    "missing file header before combined diff hunk".to_owned(),
                ));
            }
            self.resolve_pending_git_header()?;
            self.flush_pending_minus()?;
            ensure_ambiguous_resolved(self.state.pending_ambiguous.as_ref())?;
            if self.mode == DiffParseMode::GuardInspection {
                return Err(PrCheckError::MalformedDiff(
                    "combined diff hunk (@@@) cannot be inspected offline".to_owned(),
                ));
            }
            self.combined_old_rem = parent_counts;
            self.new_rem = new_count;
            if self.new_rem == 0 && self.combined_old_rem.iter().all(|&c| c == 0) {
                self.combined_old_rem.clear();
                self.state.clear_after_first_hunk();
                self.state.phase = SectionPhase::AfterCombinedHunk;
            }
            return Ok(true);
        }
        if let Some((old_start, old_count, new_start, new_count)) = parse_hunk_header(line) {
            if self.state.pending_minus_raw.is_some() {
                return Err(PrCheckError::MalformedDiff(
                    "missing +++ header before diff hunk".to_owned(),
                ));
            }
            if self.state.phase != SectionPhase::AfterPlus {
                return Err(PrCheckError::MalformedDiff(
                    "missing file header before diff hunk".to_owned(),
                ));
            }
            self.resolve_pending_git_header()?;
            self.flush_pending_minus()?;
            ensure_ambiguous_resolved(self.state.pending_ambiguous.as_ref())?;
            self.flush_hunk();
            if self.mode == DiffParseMode::GuardInspection && self.state.cur_path.is_some() {
                self.cur_hunk = Some(ParsedHunk {
                    old_start,
                    new_start,
                    old_lines: Vec::new(),
                    new_lines: Vec::new(),
                    new_is_added: Vec::new(),
                    added_lines: Vec::new(),
                });
            }
            self.old_rem = old_count;
            self.new_rem = new_count;
            if self.old_rem == 0 && self.new_rem == 0 {
                self.flush_hunk();
                self.state.clear_after_first_hunk();
            }
            return Ok(true);
        }
        Ok(false)
    }

    fn handle_line(&mut self, line: &str) -> Result<(), PrCheckError> {
        if self.in_hunk() {
            return self.consume_hunk_line(line);
        }
        if self.state.phase == SectionPhase::InBinaryPatch {
            if !starts_next_diff_section(line) {
                return Ok(());
            }
            self.finalize_section()?;
            self.state.reset(SectionKind::Plain);
        }
        if self.handle_hunk_header_line(line)? {
            return Ok(());
        }
        if line.starts_with("@@") {
            return Err(PrCheckError::MalformedDiff(
                "malformed hunk header".to_owned(),
            ));
        }
        if let Some(rest) = line.strip_prefix("diff --git ") {
            return self.handle_diff_git(rest);
        }
        if let Some(rest) = line
            .strip_prefix("diff --cc ")
            .or_else(|| line.strip_prefix("diff --combined "))
        {
            return self.handle_combined_header(rest);
        }
        if line.starts_with("deleted file mode ") {
            self.state.is_deleted = true;
            return Ok(());
        }
        if let Some(rest) = line.strip_prefix("--- ") {
            return self.handle_minus_header(rest);
        }
        if let Some(rest) = line.strip_prefix("+++ ") {
            return self.handle_plus_header(rest);
        }
        if let Some(rest) = line.strip_prefix("rename from ") {
            return self.handle_rename_or_copy(rest, true, true);
        }
        if let Some(rest) = line.strip_prefix("rename to ") {
            return self.handle_rename_or_copy(rest, false, true);
        }
        if let Some(rest) = line.strip_prefix("copy from ") {
            return self.handle_rename_or_copy(rest, true, false);
        }
        if let Some(rest) = line.strip_prefix("copy to ") {
            return self.handle_rename_or_copy(rest, false, false);
        }
        if line == "Binary files differ" {
            return self.handle_bare_binary_differ();
        }
        if let Some(rest) = line
            .strip_prefix("Binary files ")
            .and_then(|s| s.strip_suffix(" differ"))
        {
            return self.handle_binary_files_summary(rest);
        }
        if line == "GIT binary patch" {
            return self.handle_git_binary_patch();
        }
        if self.state.saw_any_hunk && is_commit_or_patch_boundary(line) {
            self.finalize_section()?;
            self.state.reset(SectionKind::Plain);
            return Ok(());
        }
        // Allow git format-patch's `-- ` signature delimiter without clearing `saw_any_hunk`,
        // so stray hunk lines after `-- ` remain rejected.
        if self.state.saw_any_hunk
            && line != "-- "
            && (line.starts_with('+')
                || line.starts_with('-')
                || line.starts_with(' ')
                || line.starts_with("@@"))
        {
            return Err(PrCheckError::MalformedDiff(
                "unexpected hunk line outside declared hunk count".to_owned(),
            ));
        }
        Ok(())
    }
}

fn is_commit_or_patch_boundary(line: &str) -> bool {
    if let Some(rest) = line.strip_prefix("commit ") {
        let sha = rest.split_ascii_whitespace().next().unwrap_or("");
        return sha.len() >= 7 && sha.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if let Some(rest) = line.strip_prefix("From ") {
        let Some((sha, _)) = rest.split_once(' ') else {
            return false;
        };
        return sha.len() >= 40 && sha.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

fn match_prefix_pair_against_explicit(
    raw_line: &str,
    pf: &str,
    pt: &str,
) -> Option<ExplicitPrefixMatch> {
    if raw_line == format!("{pf} {pt}") {
        return Some(ExplicitPrefixMatch::NoPrefix);
    }
    for &p1 in MNEMONIC_PREFIXES {
        for &p2 in MNEMONIC_PREFIXES {
            if p1 != p2 && raw_line == format!("{}/{pf} {}/{pt}", char::from(p1), char::from(p2)) {
                return Some(ExplicitPrefixMatch::Pair((p1, p2)));
            }
        }
    }
    None
}

pub(crate) fn parse_diff_sections(
    diff_text: &str,
    mode: DiffParseMode,
) -> Result<ParsedDiff, PrCheckError> {
    let without_bom = diff_text.strip_prefix('\u{FEFF}').unwrap_or(diff_text);
    let body = without_bom.strip_suffix('\n').unwrap_or(without_bom);
    let mut ctx = DiffParserCtx::new(mode);
    if !body.is_empty() {
        for raw_line in body.split('\n') {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            ctx.handle_line(line)?;
        }
    }
    ctx.finalize_section()?;
    Ok(ParsedDiff {
        changed_files: ctx.changed.into_iter().collect(),
        files: ctx.files,
    })
}

fn starts_section_header(line: &str) -> bool {
    line.starts_with("diff --git ")
        || line.starts_with("diff --cc ")
        || line.starts_with("diff --combined ")
}

fn starts_next_diff_section(line: &str) -> bool {
    starts_section_header(line) || line.starts_with("--- ") || line.starts_with("Binary files ")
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

fn parse_hunk_header(line: &str) -> Option<(usize, usize, usize, usize)> {
    let rest = line.strip_prefix("@@ -")?;
    let end = rest.find(" @@")?;
    let ranges = rest.get(..end)?;
    let (old_part, new_part) = ranges.split_once(" +")?;
    let (old_start, old_count) = parse_hunk_range(old_part)?;
    let (new_start, new_count) = parse_hunk_range(new_part)?;
    Some((old_start, old_count, new_start, new_count))
}

fn parse_combined_hunk_header(line: &str) -> Option<(Vec<usize>, usize)> {
    let at_count = line.bytes().take_while(|&b| b == b'@').count();
    if at_count < 3 {
        return None;
    }
    let after_open = line.get(at_count..)?.strip_prefix(' ')?;
    let close_marker = format!(" {}", "@".repeat(at_count));
    let end = after_open.find(&close_marker)?;
    let ranges = after_open.get(..end)?;
    let parts: Vec<&str> = ranges.split_whitespace().collect();
    if parts.len() != at_count {
        return None;
    }
    let mut parent_counts = Vec::with_capacity(at_count - 1);
    for &part in parts.get(..at_count - 1)? {
        let spec = part.strip_prefix('-')?;
        let (_, count) = parse_hunk_range(spec)?;
        parent_counts.push(count);
    }
    let new_spec = parts.last()?.strip_prefix('+')?;
    let (_, new_count) = parse_hunk_range(new_spec)?;
    Some((parent_counts, new_count))
}

fn parse_hunk_range(range: &str) -> Option<(usize, usize)> {
    if let Some((start, count)) = range.split_once(',') {
        if start.is_empty() || !start.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if count.is_empty() || !count.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some((start.parse().ok()?, count.parse().ok()?))
    } else {
        if range.is_empty() || !range.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some((range.parse().ok()?, 1))
    }
}

enum DiffGitHeader {
    Ambiguous,
    Paths(RawDiffPair),
}

fn parse_combined_header_path(rest: &str) -> Result<String, PrCheckError> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return Err(PrCheckError::MalformedDiff(
            "expected path in combined diff header".to_owned(),
        ));
    }
    let raw = if trimmed.starts_with('"') {
        let (decoded, tail) = parse_diff_token(trimmed)?;
        if !tail.trim().is_empty() {
            return Err(PrCheckError::MalformedDiff(
                "unexpected trailing tokens in combined diff header".to_owned(),
            ));
        }
        decoded
    } else {
        trimmed.to_owned()
    };
    validate_changed_path(&raw)
}

fn parse_diff_git_paths(rest: &str) -> Result<DiffGitHeader, PrCheckError> {
    let trimmed = rest.trim_start();
    let (old_raw, new_raw, prefix_pair) = if trimmed.starts_with('"') {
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
        let pair = detect_prefix_pair(&tok1, &tok2);
        (tok1, tok2, pair)
    } else if let Some(quote_pos) = trimmed.find(" \"") {
        let tok1 = trimmed.get(..quote_pos).unwrap_or("").to_owned();
        let (tok2, tail) = parse_diff_token(trimmed.get(quote_pos + 1..).unwrap_or(""))?;
        if !tail.trim().is_empty() {
            return Err(PrCheckError::MalformedDiff(
                "unexpected trailing tokens in `diff --git` header".to_owned(),
            ));
        }
        let pair = detect_prefix_pair(&tok1, &tok2);
        (tok1, tok2, pair)
    } else {
        let Some(pair) = split_unquoted_diff_git_pair(trimmed)? else {
            return Ok(DiffGitHeader::Ambiguous);
        };
        (pair.old_raw, pair.new_raw, pair.prefix_pair)
    };
    Ok(DiffGitHeader::Paths(RawDiffPair {
        old_raw,
        new_raw,
        prefix_pair,
    }))
}

fn split_identical_halves<'a>(text: &'a str, sep: &str) -> Option<&'a str> {
    let rem = text.len().checked_sub(sep.len())?;
    if rem == 0 || rem % 2 != 0 {
        return None;
    }
    let mid = rem / 2;
    if text.get(mid..mid + sep.len()) != Some(sep) {
        return None;
    }
    let right = text.get(mid + sep.len()..)?;
    (text.get(..mid) == Some(right)).then_some(right)
}

fn find_mnemonic_split_candidates(text: &str, sep: &str) -> Vec<usize> {
    text.match_indices(sep)
        .filter_map(|(idx, _)| {
            let right = text.get(idx + sep.len()..)?;
            has_mnemonic_prefix(right).map(|_| idx)
        })
        .collect()
}

fn split_unquoted_pair_mnemonic<'a>(text: &'a str, sep: &str) -> Option<RawDiffPairRef<'a>> {
    if let Some(same) = split_identical_halves(text, sep) {
        return Some(RawDiffPairRef {
            old_raw: same,
            new_raw: same,
            prefix_pair: None,
        });
    }
    let candidates = find_mnemonic_split_candidates(text, sep);
    if candidates.len() == 1 {
        let idx = candidates[0];
        let old_raw = text.get(..idx)?;
        let new_raw = text.get(idx + sep.len()..)?;
        let prefix_pair = detect_prefix_pair(old_raw, new_raw)?;
        return Some(RawDiffPairRef {
            old_raw,
            new_raw,
            prefix_pair: Some(prefix_pair),
        });
    }
    for idx in candidates {
        let old_raw = text.get(..idx)?;
        let new_raw = text.get(idx + sep.len()..)?;
        if let Some((p1, p2)) = detect_prefix_pair(old_raw, new_raw) {
            if strip_expected_prefix(old_raw, p1) == strip_expected_prefix(new_raw, p2) {
                return Some(RawDiffPairRef {
                    old_raw,
                    new_raw,
                    prefix_pair: Some((p1, p2)),
                });
            }
        }
    }
    None
}

fn split_unquoted_diff_git_pair(trimmed: &str) -> Result<Option<RawDiffPair>, PrCheckError> {
    if let Some(pair) = split_unquoted_pair_mnemonic(trimmed, " ") {
        return Ok(Some(RawDiffPair {
            old_raw: pair.old_raw.to_owned(),
            new_raw: pair.new_raw.to_owned(),
            prefix_pair: pair.prefix_pair,
        }));
    }
    if !find_mnemonic_split_candidates(trimmed, " ").is_empty() {
        // Ambiguous unquoted rename (e.g. directory ending in ` b`): defer to
        // `rename from`/`rename to` or `copy from`/`copy to` headers.
        return Ok(None);
    }
    let (tok1, rem) = parse_diff_token(trimmed)?;
    let (tok2, tail) = parse_diff_token(rem.trim_start())?;
    if !tail.trim().is_empty() {
        return Ok(None);
    }
    let pair = detect_prefix_pair(&tok1, &tok2);
    Ok(Some(RawDiffPair {
        old_raw: tok1,
        new_raw: tok2,
        prefix_pair: pair,
    }))
}

fn strip_for_combined<'a>(raw: &'a str, combined_path: Option<&str>) -> &'a str {
    if combined_path == Some(raw) {
        return raw;
    }
    if let Some((prefix, rest)) = has_mnemonic_prefix(raw) {
        if matches!(prefix, b'a' | b'b') || combined_path == Some(rest) {
            return rest;
        }
    }
    raw
}

fn normalize_minus_plus_pair<'a>(
    minus_raw: Option<&'a str>,
    plus_raw: &'a str,
    state: &DiffSectionState,
) -> (Option<&'a str>, Option<&'a str>) {
    let old_is_null = minus_raw == Some("/dev/null");
    let new_is_null = plus_raw == "/dev/null";
    let minus_non_null = minus_raw.filter(|&s| s != "/dev/null");
    let plus_non_null = (!new_is_null).then_some(plus_raw);

    match state.kind {
        SectionKind::DiffGit => match state.prefix_pair {
            Some((p1, p2)) => (
                minus_non_null.map(|s| strip_expected_prefix(s, p1)),
                plus_non_null.map(|s| strip_expected_prefix(s, p2)),
            ),
            None => (minus_non_null, plus_non_null),
        },
        SectionKind::Combined => match (minus_non_null, plus_non_null) {
            (Some(m), Some(p)) => {
                if let Some((p1, p2)) = detect_prefix_pair(m, p) {
                    (
                        Some(strip_expected_prefix(m, p1)),
                        Some(strip_expected_prefix(p, p2)),
                    )
                } else {
                    (
                        Some(strip_for_combined(m, state.combined_path.as_deref())),
                        Some(strip_for_combined(p, state.combined_path.as_deref())),
                    )
                }
            }
            (Some(m), None) => (
                Some(strip_for_combined(m, state.combined_path.as_deref())),
                None,
            ),
            (None, Some(p)) => (
                None,
                Some(strip_for_combined(p, state.combined_path.as_deref())),
            ),
            (None, None) => (None, None),
        },
        SectionKind::Plain => match (minus_non_null, plus_non_null) {
            (Some(m), Some(p)) => {
                if let Some((p1, p2)) = detect_prefix_pair(m, p) {
                    (
                        Some(strip_expected_prefix(m, p1)),
                        Some(strip_expected_prefix(p, p2)),
                    )
                } else {
                    (Some(m), Some(p))
                }
            }
            (None, Some(p)) if old_is_null || minus_raw.is_none() => (
                None,
                Some(
                    p.strip_prefix("b/")
                        .or_else(|| p.strip_prefix("a/"))
                        .unwrap_or(p),
                ),
            ),
            (Some(m), None) if new_is_null => (
                Some(
                    m.strip_prefix("a/")
                        .or_else(|| m.strip_prefix("b/"))
                        .unwrap_or(m),
                ),
                None,
            ),
            (o, n) => (o, n),
        },
    }
}

fn binary_rest_matches_pair(rest: &str, state: &DiffSectionState) -> bool {
    let Some(pt) = state.pair_to.as_deref() else {
        return false;
    };
    let Some(pf) = state.pair_from.as_deref() else {
        return false;
    };
    let end_suffix = format!(" and {pt}");
    let matched_end = rest.ends_with(&end_suffix)
        || state
            .prefix_pair
            .is_some_and(|(_, p2)| rest.ends_with(&format!(" and {}/{pt}", char::from(p2))));
    let start_prefix = format!("{pf} and ");
    let matched_start = rest.starts_with(&start_prefix)
        || state
            .prefix_pair
            .is_some_and(|(p1, _)| rest.starts_with(&format!("{}/{pf} and ", char::from(p1))));
    matched_start && matched_end
}

fn resolve_binary_diff_paths(
    rest: &str,
    state: &DiffSectionState,
) -> Result<(Option<String>, Option<String>), PrCheckError> {
    // Check `/dev/null` on the old side first so a new file ending in ` and /dev/null`
    // is never mistaken for a deletion.
    if let Some(after_null) = rest.strip_prefix("/dev/null and ") {
        let decoded = decode_header_raw_path(after_null.trim())?;
        let candidate = match state.kind {
            SectionKind::DiffGit => match state.prefix_pair {
                Some((_, p2)) => strip_expected_prefix(&decoded, p2),
                None => decoded.as_str(),
            },
            SectionKind::Combined => strip_for_combined(&decoded, state.combined_path.as_deref()),
            SectionKind::Plain => decoded
                .strip_prefix("b/")
                .or_else(|| decoded.strip_prefix("a/"))
                .unwrap_or(&decoded),
        };
        return Ok((None, validate_non_null_path(candidate)?));
    }
    if (state.is_deleted || state.kind != SectionKind::DiffGit) && rest.ends_with(" and /dev/null")
    {
        let old_raw = rest.strip_suffix(" and /dev/null").unwrap_or("");
        let decoded = decode_header_raw_path(old_raw.trim())?;
        let candidate = match state.kind {
            SectionKind::DiffGit => match state.prefix_pair {
                Some((p1, _)) => strip_expected_prefix(&decoded, p1),
                None => decoded.as_str(),
            },
            SectionKind::Combined => strip_for_combined(&decoded, state.combined_path.as_deref()),
            SectionKind::Plain => decoded
                .strip_prefix("a/")
                .or_else(|| decoded.strip_prefix("b/"))
                .unwrap_or(&decoded),
        };
        return Ok((validate_non_null_path(candidate)?, None));
    }
    if let Some(dest) = state.git_dest.explicit() {
        return Ok((None, Some(dest.to_owned())));
    }
    let (old_raw, new_raw, detected_pair) = if rest.starts_with('"') {
        let (tok1, tail) = parse_diff_token(rest)?;
        let right = tail.strip_prefix(" and ").ok_or_else(|| {
            PrCheckError::MalformedDiff("malformed binary diff header".to_owned())
        })?;
        let tok2 = decode_header_raw_path(right.trim())?;
        let pair = detect_prefix_pair(&tok1, &tok2);
        (tok1, tok2, pair)
    } else if let Some(idx) = rest.find(" and \"") {
        let tok1 = rest.get(..idx).unwrap_or("").to_owned();
        let right = rest.get(idx + " and ".len()..).unwrap_or("");
        let tok2 = decode_header_raw_path(right.trim())?;
        let pair = detect_prefix_pair(&tok1, &tok2);
        (tok1, tok2, pair)
    } else if let Some(pair) = split_unquoted_pair_mnemonic(rest, " and ") {
        (
            pair.old_raw.to_owned(),
            pair.new_raw.to_owned(),
            pair.prefix_pair,
        )
    } else if let Some(fallback) = state.git_dest.as_deref() {
        return Ok((None, Some(fallback.to_owned())));
    } else {
        return Err(PrCheckError::MalformedDiff(
            "ambiguous or malformed binary diff header".to_owned(),
        ));
    };

    let active_pair = if state.kind == SectionKind::DiffGit {
        state.prefix_pair
    } else {
        detected_pair
    };
    let (old_cand, new_cand) = match active_pair {
        Some((p1, p2)) => (
            strip_expected_prefix(&old_raw, p1),
            strip_expected_prefix(&new_raw, p2),
        ),
        None => (old_raw.as_str(), new_raw.as_str()),
    };
    Ok((
        validate_non_null_path(old_cand)?,
        validate_non_null_path(new_cand)?,
    ))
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

fn decode_header_raw_path(raw: &str) -> Result<String, PrCheckError> {
    if raw.starts_with('"') {
        let (decoded, tail) = parse_diff_token(raw)?;
        if !tail.trim().is_empty() {
            return Err(PrCheckError::MalformedDiff(
                "unexpected trailing tokens after quoted diff path".to_owned(),
            ));
        }
        Ok(decoded)
    } else {
        Ok(raw.to_owned())
    }
}

fn validate_non_null_path(raw: &str) -> Result<Option<String>, PrCheckError> {
    if raw == "/dev/null" {
        return Ok(None);
    }
    validate_changed_path(raw).map(Some)
}
