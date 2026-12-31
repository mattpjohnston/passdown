#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use crate::git_tree::compute_repo_tree_hash as compute_tree_hash;
use crate::note::{
    is_safe_repo_relative_path, CalendarDate, CommandClaim, Evidence, Label, Note, NoteError,
    NoteId, Sharing, Source, SourceKind, Status,
};
use crate::sanitize::push_unique;
use crate::secrets::{redact_if_secret, sanitize_or_redact_secret};
use crate::section::{
    find_section, is_valid_sha256_hex, normalize_line_endings, sha256_normalized, split_sections,
};
use crate::symbol::{extract_symbol_exact, extract_symbol_exact_legacy_go_v020, SymbolError};

pub use crate::git_tree::compute_repo_tree_hash;

/// Validate and build a [`CommandClaim`] for `keep` (CLI and MCP).
///
/// Computes the offline git tree hash from `repo_root` when `explicit_tree_hash`
/// is `None`.
///
/// # Errors
///
/// Returns a descriptive message when arguments are inconsistent, the label is
/// not `how` or `handoff`, the explicit digest is invalid, or the git index
/// cannot be hashed.
pub fn resolve_command_claim(
    repo_root: &Path,
    label: Label,
    has_command_source: bool,
    exit_code: Option<i32>,
    explicit_tree_hash: Option<&str>,
) -> Result<Option<CommandClaim>, String> {
    if explicit_tree_hash.is_some() && exit_code.is_none() {
        return Err("git_tree_hash requires exit_code".to_owned());
    }
    let Some(code) = exit_code else {
        return Ok(None);
    };
    if !has_command_source {
        return Err("exit_code requires at least one command source".to_owned());
    }
    if !matches!(label, Label::How | Label::Handoff) {
        return Err("exit_code is only valid on how or handoff notes".to_owned());
    }
    let git_tree_hash = match explicit_tree_hash {
        Some(raw) => {
            if !is_valid_sha256_hex(raw) {
                return Err(NoteError::InvalidSha256(sanitize_or_redact_secret(
                    "git_tree_hash",
                    raw,
                    160,
                    "[redacted]",
                ))
                .to_string());
            }
            raw.to_owned()
        }
        None => compute_tree_hash(repo_root).map_err(|err| {
            format!(
                "cannot compute git tree hash (a git index is required, or pass git_tree_hash): {err}"
            )
        })?,
    };
    Ok(Some(CommandClaim {
        exit_code: code,
        git_tree_hash,
    }))
}

/// Validate and canonicalize a repo-relative source file path.
///
/// Rejects unsafe relative paths, escaping symlinks, dangling symlinks, and
/// non-regular files. Redacts secret-shaped paths and error messages.
///
/// # Errors
///
/// Returns a descriptive redacted error when the path is unsafe, missing,
/// unreadable, a dangling symlink, escapes `repo_root`, or is not a regular
/// file.
pub fn resolve_repo_file_checked(repo_root: &Path, rel_path: &str) -> Result<PathBuf, String> {
    let safe_display = || sanitize_or_redact_secret("path", rel_path, 160, "[redacted]");
    if !is_safe_repo_relative_path(rel_path) {
        return Err(NoteError::UnsafePath(safe_display()).to_string());
    }
    let canon_root = std::fs::canonicalize(repo_root).map_err(|err| {
        let err_msg = sanitize_or_redact_secret("error", &err.to_string(), 200, "[redacted]");
        format!("cannot resolve repository root: {err_msg}")
    })?;
    let candidate = canon_root.join(rel_path);
    let meta = std::fs::symlink_metadata(&candidate).map_err(|err| {
        let display = safe_display();
        let err_msg = sanitize_or_redact_secret("error", &err.to_string(), 200, "[redacted]");
        format!("cannot inspect source {display}: {err_msg}")
    })?;
    let canon_target = std::fs::canonicalize(&candidate).map_err(|err| {
        let display = safe_display();
        if err.kind() == ErrorKind::NotFound && meta.file_type().is_symlink() {
            format!("source {display} is a dangling symlink")
        } else {
            let err_msg = sanitize_or_redact_secret("error", &err.to_string(), 200, "[redacted]");
            format!("cannot resolve source {display}: {err_msg}")
        }
    })?;
    if !canon_target.starts_with(&canon_root) {
        let display = safe_display();
        return Err(format!("source {display} escapes repository root"));
    }
    if !canon_target.is_file() {
        let display = safe_display();
        return Err(format!("source {display} is not a regular file"));
    }
    Ok(canon_target)
}

/// Maximum local source file size read during truth checks (16 MiB).
pub const MAX_SOURCE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of sources evaluated for a single note during truth checks.
pub const MAX_SOURCES_PER_NOTE: usize = 64;

/// Maximum aggregate bytes retained in the per-call local source read cache (32 MiB).
const MAX_CACHED_SOURCE_BYTES: usize = 32 * 1024 * 1024;

/// Who is viewing the note.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Audience {
    SelfAuthor,
    Team,
}

/// Caller-supplied text capture for an outside source (Passdown performs no network I/O).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalSnapshot {
    pub location: String,
    pub text: String,
    pub version: Option<String>,
}

/// Inputs governing a deterministic offline truth check.
#[derive(Debug, Clone)]
pub struct CheckOptions<'a> {
    pub repo_root: Option<&'a Path>,
    pub today: CalendarDate,
    pub audience: Audience,
    pub blind_review: bool,
    pub external_snapshots: &'a [ExternalSnapshot],
}

/// Result for an individual source inside a note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceState {
    Unchanged,
    FileChangedSectionIntact { warning: String },
    Changed { reason: String },
    Unknown { reason: String },
    UncheckedCommand,
    VerifiedCommand { exit_code: i32 },
}

/// Paired source identity and its evaluated state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceCheck {
    pub location: String,
    pub kind: SourceKind,
    pub state: SourceState,
}

/// Overall decision determining whether a note's answer may be shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Valid,
    FileChangedSince { warnings: Vec<String> },
    UncheckedHow { last_worked_on: CalendarDate },
    PointersOnly { reason: String },
    MarkedWrong,
    Withdrawn,
}

impl Verdict {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::FileChangedSince { .. } => "file_changed_since",
            Self::UncheckedHow { .. } => "unchecked_how",
            Self::PointersOnly { .. } => "pointers_only",
            Self::MarkedWrong => "marked_wrong",
            Self::Withdrawn => "withdrawn",
        }
    }
}

/// Output of checking a note against current local/snapshot evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckOutcome {
    pub note_id: NoteId,
    pub label: Label,
    pub evidence: Evidence,
    pub sharing: Sharing,
    pub verdict: Verdict,
    pub pointers: Vec<String>,
    pub not_read: Vec<String>,
    pub body: Option<String>,
    pub source_checks: Vec<SourceCheck>,
}

impl CheckOutcome {
    /// Returns `true` when any verified command claim on the current git tree
    /// recorded a non-zero exit code.
    #[must_use]
    pub fn has_failed_command_claim(&self) -> bool {
        self.source_checks.iter().any(
            |sc| matches!(sc.state, SourceState::VerifiedCommand { exit_code } if exit_code != 0),
        )
    }
}

/// Deterministically verify whether `note` still applies under `opts`.
///
/// Never makes network requests, never writes to disk, and never runs commands.
#[must_use]
pub fn check_note(note: &Note, opts: &CheckOptions<'_>) -> CheckOutcome {
    let header = &note.header;
    if header.status == Status::Withdrawn {
        return CheckOutcome {
            note_id: header.id.clone(),
            label: header.label,
            evidence: header.evidence,
            sharing: header.sharing,
            verdict: Verdict::Withdrawn,
            pointers: Vec::new(),
            not_read: Vec::new(),
            body: None,
            source_checks: Vec::new(),
        };
    }

    let pointers = collect_pointers(note);

    if let Some(early) = check_preconditions(note, &pointers, opts) {
        return early;
    }

    if header.sources.len() > MAX_SOURCES_PER_NOTE {
        return pointers_only_outcome(
            note,
            pointers,
            Verdict::PointersOnly {
                reason: format!(
                    "note lists {} sources (maximum is {MAX_SOURCES_PER_NOTE})",
                    header.sources.len()
                ),
            },
            Vec::new(),
        );
    }

    let mut cache = LocalSourceCache::default();
    let source_checks: Vec<SourceCheck> = header
        .sources
        .iter()
        .map(|source| SourceCheck {
            location: source.location.clone(),
            kind: source.kind,
            state: check_source(header.label, source, opts, &mut cache, read_bounded_utf8),
        })
        .collect();

    if let Some(reason) = first_failure_reason(&source_checks) {
        return pointers_only_outcome(
            note,
            pointers,
            Verdict::PointersOnly { reason },
            source_checks,
        );
    }

    let any_command = source_checks
        .iter()
        .any(|sc| matches!(sc.state, SourceState::UncheckedCommand));
    let mut warnings: Vec<String> = source_checks
        .iter()
        .filter_map(|sc| match &sc.state {
            SourceState::FileChangedSectionIntact { warning } => Some(warning.clone()),
            _ => None,
        })
        .collect();
    let verdict = if any_command {
        let last_worked_on = header.last_worked_on.unwrap_or(header.created);
        if warnings.is_empty() {
            Verdict::UncheckedHow { last_worked_on }
        } else {
            warnings.push(format!("not checked, last worked on {last_worked_on}"));
            Verdict::FileChangedSince { warnings }
        }
    } else if warnings.is_empty() {
        Verdict::Valid
    } else {
        Verdict::FileChangedSince { warnings }
    };

    CheckOutcome {
        note_id: header.id.clone(),
        label: header.label,
        evidence: header.evidence,
        sharing: header.sharing,
        verdict,
        pointers,
        not_read: header.not_read.clone(),
        body: Some(note.body.clone()),
        source_checks,
    }
}

fn check_preconditions(
    note: &Note,
    pointers: &[String],
    opts: &CheckOptions<'_>,
) -> Option<CheckOutcome> {
    let header = &note.header;
    if opts.audience == Audience::Team && header.sharing != Sharing::Team {
        return Some(pointers_only_outcome(
            note,
            Vec::new(),
            Verdict::PointersOnly {
                reason: "note is not shared with team".to_owned(),
            },
            Vec::new(),
        ));
    }
    if header.status == Status::Wrong {
        return Some(pointers_only_outcome(
            note,
            pointers.to_vec(),
            Verdict::MarkedWrong,
            Vec::new(),
        ));
    }
    if opts.blind_review {
        return Some(pointers_only_outcome(
            note,
            pointers.to_vec(),
            Verdict::PointersOnly {
                reason: "blind review mode: showing places to look only".to_owned(),
            },
            Vec::new(),
        ));
    }
    if opts.audience == Audience::Team && header.evidence == Evidence::Inferred {
        return Some(pointers_only_outcome(
            note,
            pointers.to_vec(),
            Verdict::PointersOnly {
                reason: "inferred claim shared with team: showing places to look only".to_owned(),
            },
            Vec::new(),
        ));
    }
    if let Some(exp) = header.expires {
        if opts.today > exp {
            return Some(pointers_only_outcome(
                note,
                pointers.to_vec(),
                Verdict::PointersOnly {
                    reason: format!("note expired on {exp}"),
                },
                Vec::new(),
            ));
        }
    }
    None
}

fn pointers_only_outcome(
    note: &Note,
    pointers: Vec<String>,
    verdict: Verdict,
    source_checks: Vec<SourceCheck>,
) -> CheckOutcome {
    let expose_not_read = !pointers.is_empty() && !matches!(verdict, Verdict::MarkedWrong);
    CheckOutcome {
        note_id: note.header.id.clone(),
        label: note.header.label,
        evidence: note.header.evidence,
        sharing: note.header.sharing,
        verdict,
        pointers,
        not_read: if expose_not_read {
            note.header.not_read.clone()
        } else {
            Vec::new()
        },
        body: None,
        source_checks,
    }
}

fn collect_pointers(note: &Note) -> Vec<String> {
    let mut pointers: Vec<String> = Vec::new();
    for pin in &note.header.pinned_to {
        push_unique(&mut pointers, pin.value.clone());
    }
    for source in &note.header.sources {
        let entry = match (
            source.section.as_ref().and_then(|s| s.heading.as_deref()),
            source.symbol.as_ref(),
        ) {
            (Some(heading), _) => format!("{}#{heading}", source.location),
            (None, Some(sym)) => {
                format!(
                    "{}#{}",
                    source.location,
                    redact_if_secret("symbol", &sym.name)
                )
            }
            (None, None) => source.location.clone(),
        };
        push_unique(&mut pointers, entry);
    }
    pointers
}

fn first_failure_reason(checks: &[SourceCheck]) -> Option<String> {
    checks.iter().find_map(|sc| match &sc.state {
        SourceState::Changed { reason } | SourceState::Unknown { reason } => {
            Some(format!("{}: {reason}", sc.location))
        }
        SourceState::Unchanged
        | SourceState::FileChangedSectionIntact { .. }
        | SourceState::UncheckedCommand
        | SourceState::VerifiedCommand { .. } => None,
    })
}

#[derive(Default)]
struct LocalSourceCache {
    entries: BTreeMap<PathBuf, Result<(String, String), String>>,
    cached_bytes: usize,
    tree_hash: Option<Result<String, String>>,
}

impl LocalSourceCache {
    fn repo_tree_hash(&mut self, repo_root: &Path) -> Result<&str, &str> {
        let entry = self
            .tree_hash
            .get_or_insert_with(|| compute_tree_hash(repo_root));
        entry.as_ref().map(String::as_str).map_err(String::as_str)
    }
    fn evaluate<R, F>(&mut self, path: &Path, mut read_fn: R, f: F) -> SourceState
    where
        R: FnMut(&Path) -> Result<String, String>,
        F: FnOnce(&str, &str) -> SourceState,
    {
        if let Some(cached) = self.entries.get(path) {
            return match cached {
                Ok((normalized, hash)) => f(normalized, hash),
                Err(reason) => SourceState::Unknown {
                    reason: reason.clone(),
                },
            };
        }

        let loaded = read_fn(path).map(|text| {
            let normalized = normalize_line_endings(&text);
            let actual_file_hash = sha256_normalized(&normalized);
            (normalized, actual_file_hash)
        });
        match loaded {
            Ok((normalized, hash)) => {
                let state = f(&normalized, &hash);
                let entry_bytes = normalized.len();
                if self.cached_bytes.saturating_add(entry_bytes) <= MAX_CACHED_SOURCE_BYTES {
                    self.cached_bytes = self.cached_bytes.saturating_add(entry_bytes);
                    self.entries
                        .insert(path.to_path_buf(), Ok((normalized, hash)));
                }
                state
            }
            Err(reason) => {
                let state = SourceState::Unknown {
                    reason: reason.clone(),
                };
                self.entries.insert(path.to_path_buf(), Err(reason));
                state
            }
        }
    }
}

fn check_command_source(
    source: &Source,
    opts: &CheckOptions<'_>,
    cache: &mut LocalSourceCache,
) -> SourceState {
    let Some(claim) = &source.command_claim else {
        return SourceState::UncheckedCommand;
    };
    let Some(repo_root) = opts.repo_root else {
        return SourceState::Unknown {
            reason: "repository root required to verify command claim".to_owned(),
        };
    };
    match cache.repo_tree_hash(repo_root) {
        Ok(actual) if actual == claim.git_tree_hash => SourceState::VerifiedCommand {
            exit_code: claim.exit_code,
        },
        Ok(_) => SourceState::Changed {
            reason: format!(
                "git tree changed since command ran (recorded exit_code={})",
                claim.exit_code
            ),
        },
        Err(err) => SourceState::Unknown {
            reason: format!("cannot verify git tree hash: {err}"),
        },
    }
}

fn check_source<R>(
    label: Label,
    source: &Source,
    opts: &CheckOptions<'_>,
    cache: &mut LocalSourceCache,
    read_fn: R,
) -> SourceState
where
    R: FnMut(&Path) -> Result<String, String>,
{
    match source.kind {
        SourceKind::Command => check_command_source(source, opts, cache),
        SourceKind::Code | SourceKind::Script => {
            check_local_source(label, source, opts, cache, read_fn)
        }
        SourceKind::External => check_external_source(source, opts),
    }
}

fn resolve_repo_file(
    repo_root: &Path,
    rel_location: &str,
) -> Result<std::path::PathBuf, SourceState> {
    let canon_root = std::fs::canonicalize(repo_root).map_err(|err| SourceState::Unknown {
        reason: format!("cannot resolve repository root: {err}"),
    })?;
    let candidate = canon_root.join(rel_location);
    let meta = std::fs::symlink_metadata(&candidate).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            SourceState::Changed {
                reason: "file deleted".to_owned(),
            }
        } else {
            SourceState::Unknown {
                reason: format!("cannot inspect file: {err}"),
            }
        }
    })?;
    let canon_target = std::fs::canonicalize(&candidate).map_err(|err| {
        if err.kind() == ErrorKind::NotFound && meta.file_type().is_symlink() {
            SourceState::Unknown {
                reason: "dangling symlink".to_owned(),
            }
        } else if err.kind() == ErrorKind::NotFound {
            SourceState::Changed {
                reason: "file deleted".to_owned(),
            }
        } else {
            SourceState::Unknown {
                reason: format!("cannot resolve file path: {err}"),
            }
        }
    })?;
    if !canon_target.starts_with(&canon_root) {
        return Err(SourceState::Unknown {
            reason: "path escapes repository root".to_owned(),
        });
    }
    Ok(canon_target)
}

fn check_local_source<R>(
    label: Label,
    source: &Source,
    opts: &CheckOptions<'_>,
    cache: &mut LocalSourceCache,
    read_fn: R,
) -> SourceState
where
    R: FnMut(&Path) -> Result<String, String>,
{
    let Some(repo_root) = opts.repo_root else {
        return SourceState::Unknown {
            reason: "no repository root provided".to_owned(),
        };
    };
    let canon_target = match resolve_repo_file(repo_root, &source.location) {
        Ok(path) => path,
        Err(state) => return state,
    };

    cache.evaluate(&canon_target, read_fn, |normalized, actual_file_hash| {
        if let Some(sym_ref) = &source.symbol {
            return check_symbol_anchor(label, source, sym_ref, normalized, actual_file_hash);
        }

        let sections = split_sections(&source.location, normalized);

        if let Some(sec_ref) = &source.section {
            let Some(section) = find_section(&sections, sec_ref.heading.as_deref()) else {
                return SourceState::Changed {
                    reason: "section not found".to_owned(),
                };
            };
            if !all_quotes_present(&section.content, &source.quotes) {
                return SourceState::Changed {
                    reason: "quote no longer present in section".to_owned(),
                };
            }
            if section.sha256 != sec_ref.sha256 {
                return SourceState::Changed {
                    reason: "section changed".to_owned(),
                };
            }
            if source.file_sha256.as_deref() == Some(actual_file_hash) {
                SourceState::Unchanged
            } else {
                let warning = if source.kind == SourceKind::Script && label == Label::How {
                    "script changed since"
                } else {
                    "file changed since"
                };
                SourceState::FileChangedSectionIntact {
                    warning: warning.to_owned(),
                }
            }
        } else {
            if !all_quotes_present(normalized, &source.quotes) {
                return SourceState::Changed {
                    reason: "quote no longer present".to_owned(),
                };
            }
            if source.file_sha256.as_deref() == Some(actual_file_hash) {
                SourceState::Unchanged
            } else if source.kind == SourceKind::Script && label == Label::How {
                SourceState::FileChangedSectionIntact {
                    warning: "script changed since".to_owned(),
                }
            } else {
                SourceState::Changed {
                    reason: "section changed (whole file is one section)".to_owned(),
                }
            }
        }
    })
}

fn check_symbol_anchor(
    label: Label,
    source: &Source,
    sym_ref: &crate::note::SymbolRef,
    normalized: &str,
    actual_file_hash: &str,
) -> SourceState {
    let safe_sym = sanitize_or_redact_secret("symbol", &sym_ref.name, 128, "[redacted]");
    let extracted = match extract_symbol_exact(&source.location, normalized, &sym_ref.name) {
        Ok(sym) => sym,
        Err(SymbolError::NotFound(_)) => {
            return SourceState::Changed {
                reason: format!("symbol {safe_sym} no longer found"),
            };
        }
        Err(SymbolError::Ambiguous { candidates, .. }) => {
            return SourceState::Changed {
                reason: format!("symbol {safe_sym} is ambiguous ({})", candidates.join(", ")),
            };
        }
        Err(SymbolError::UnsupportedLanguage(_)) => {
            return SourceState::Changed {
                reason: format!("symbol {safe_sym} unsupported language"),
            };
        }
        Err(SymbolError::InvalidName(_)) => {
            return SourceState::Changed {
                reason: format!("symbol {safe_sym} invalid name"),
            };
        }
        Err(SymbolError::ParseLimitExceeded(_)) => {
            return SourceState::Changed {
                reason: format!("symbol {safe_sym} parse limit exceeded"),
            };
        }
    };
    let hash_matches = extracted.sha256 == sym_ref.sha256
        || extracted.normalized_sha256 == sym_ref.normalized_sha256;
    let legacy_v020_matches = !hash_matches
        && source.file_sha256.as_deref() == Some(actual_file_hash)
        && extract_symbol_exact_legacy_go_v020(&source.location, normalized, &sym_ref.name)
            .is_ok_and(|legacy| {
                legacy.sha256 == sym_ref.sha256
                    && legacy.normalized_sha256 == sym_ref.normalized_sha256
            });
    if !hash_matches && !legacy_v020_matches {
        return SourceState::Changed {
            reason: format!("symbol {safe_sym} changed"),
        };
    }
    if !all_quotes_present(normalized, &source.quotes) {
        return SourceState::Changed {
            reason: "quote no longer present".to_owned(),
        };
    }
    if source.kind == SourceKind::Script
        && label == Label::How
        && source.file_sha256.as_deref() != Some(actual_file_hash)
    {
        return SourceState::FileChangedSectionIntact {
            warning: "script changed since".to_owned(),
        };
    }
    SourceState::Unchanged
}

fn normalize_external_location(raw: &str) -> &str {
    raw.trim().trim_end_matches('/')
}

fn check_external_source(source: &Source, opts: &CheckOptions<'_>) -> SourceState {
    let src_norm = normalize_external_location(&source.location);
    let Some(snapshot) = (!src_norm.is_empty())
        .then(|| {
            opts.external_snapshots
                .iter()
                .find(|snap| normalize_external_location(&snap.location) == src_norm)
        })
        .flatten()
    else {
        return SourceState::Unknown {
            reason: "outside source cannot be checked offline".to_owned(),
        };
    };

    let normalized = normalize_line_endings(&snapshot.text);
    let actual_page_hash = sha256_normalized(&normalized);
    let sections = split_sections(&source.location, &normalized);

    if let Some(sec_ref) = &source.section {
        let Some(section) = find_section(&sections, sec_ref.heading.as_deref()) else {
            return SourceState::Changed {
                reason: "section not found".to_owned(),
            };
        };
        if !all_quotes_present(&section.content, &source.quotes) {
            return SourceState::Changed {
                reason: "quote no longer present in section".to_owned(),
            };
        }
        if section.sha256 != sec_ref.sha256 {
            return SourceState::Changed {
                reason: "section changed".to_owned(),
            };
        }
    } else if !all_quotes_present(&normalized, &source.quotes) {
        return SourceState::Changed {
            reason: "quote no longer present".to_owned(),
        };
    }

    let version_changed = match (&source.version, &snapshot.version) {
        (Some(expected), Some(actual)) => expected != actual,
        (Some(_), None) => true,
        (None, _) => false,
    };
    let hash_changed = match &source.file_sha256 {
        Some(expected) => expected != &actual_page_hash,
        None => false,
    };

    if version_changed || hash_changed {
        SourceState::FileChangedSectionIntact {
            warning: "page changed since".to_owned(),
        }
    } else {
        SourceState::Unchanged
    }
}

fn all_quotes_present(haystack: &str, quotes: &[String]) -> bool {
    quotes
        .iter()
        .all(|quote| haystack.contains(&normalize_line_endings(quote)))
}

pub(crate) fn read_bounded_utf8(path: &Path) -> Result<String, String> {
    let file = std::fs::File::open(path).map_err(|err| format!("cannot open file: {err}"))?;
    let limit = MAX_SOURCE_BYTES.saturating_add(1);
    let mut buf = Vec::new();
    let limit_u64 = u64::try_from(limit).unwrap_or(u64::MAX);
    file.take(limit_u64)
        .read_to_end(&mut buf)
        .map_err(|err| format!("cannot read file: {err}"))?;
    if buf.len() > MAX_SOURCE_BYTES {
        return Err(format!("file exceeds {MAX_SOURCE_BYTES} bytes"));
    }
    String::from_utf8(buf).map_err(|_| "file is not valid UTF-8".to_owned())
}

/// Return `true` when `outcome` is `PointersOnly` solely because an external
/// source cannot be fetched offline (no precondition failure, expiry, wrong
/// status, local source change, or failed command claim).
#[must_use]
pub fn is_only_offline_external(note: &Note, outcome: &CheckOutcome) -> bool {
    let has_external = note
        .header
        .sources
        .iter()
        .any(|s| s.kind == SourceKind::External);
    if !has_external || !matches!(outcome.verdict, Verdict::PointersOnly { .. }) {
        return false;
    }
    if outcome.source_checks.is_empty() {
        return false;
    }
    outcome.source_checks.iter().all(|sc| match &sc.state {
        SourceState::Unknown { reason } => {
            sc.kind == SourceKind::External && reason == "outside source cannot be checked offline"
        }
        SourceState::Unchanged
        | SourceState::UncheckedCommand
        | SourceState::VerifiedCommand { exit_code: 0 } => true,
        SourceState::VerifiedCommand { .. }
        | SourceState::FileChangedSectionIntact { .. }
        | SourceState::Changed { .. } => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_source_cache_reads_canonical_path_once() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("lib.rs");
        let content = "pub fn one() {}\npub fn two() {}\n";
        std::fs::write(&file, content)?;
        let hash = sha256_normalized(content);

        let mk_source = |loc: &str, quote: &str| Source {
            kind: SourceKind::Code,
            location: loc.to_owned(),
            version: None,
            file_sha256: Some(hash.clone()),
            quotes: vec![quote.to_owned()],
            section: None,
            command_claim: None,
            symbol: None,
        };
        let opts = CheckOptions {
            repo_root: Some(dir.path()),
            today: CalendarDate::new(2026, 12, 28)?,
            audience: Audience::SelfAuthor,
            blind_review: false,
            external_snapshots: &[],
        };

        let mut reads = 0usize;
        let mut cache = LocalSourceCache::default();
        let s1 = check_source(
            Label::Why,
            &mk_source("lib.rs", "pub fn one()"),
            &opts,
            &mut cache,
            |p| {
                reads += 1;
                read_bounded_utf8(p)
            },
        );
        let s2 = check_source(
            Label::Why,
            &mk_source("./lib.rs", "pub fn two()"),
            &opts,
            &mut cache,
            |p| {
                reads += 1;
                read_bounded_utf8(p)
            },
        );
        assert_eq!(s1, SourceState::Unchanged);
        assert_eq!(s2, SourceState::Unchanged);
        assert_eq!(reads, 1);
        Ok(())
    }

    #[test]
    fn resolve_repo_file_checked_validates_and_redacts() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let src_dir = dir.path().join("src");
        std::fs::create_dir(&src_dir)?;
        let file = src_dir.join("lib.rs");
        std::fs::write(&file, "pub fn ok() {}\n")?;

        let resolved = resolve_repo_file_checked(dir.path(), "src/lib.rs")?;
        assert_eq!(resolved, std::fs::canonicalize(&file)?);

        let dir_err = resolve_repo_file_checked(dir.path(), "src")
            .err()
            .ok_or("directory must fail")?;
        assert!(dir_err.contains("not a regular file"), "{dir_err}");

        let secret = ["gh", "p_", "a1b2c3d4e5f6g7h8i9j0k1l2"].concat();

        let missing_err = resolve_repo_file_checked(dir.path(), &format!("src/{secret}.rs"))
            .err()
            .ok_or("missing secret path must fail")?;
        assert!(!missing_err.contains(&secret), "{missing_err}");
        assert!(missing_err.contains("[redacted]"), "{missing_err}");

        let traversal_err = resolve_repo_file_checked(dir.path(), &format!("../{secret}.rs"))
            .err()
            .ok_or("traversal secret path must fail")?;
        assert!(!traversal_err.contains(&secret), "{traversal_err}");
        assert!(traversal_err.contains("[redacted]"), "{traversal_err}");

        #[cfg(unix)]
        {
            let outside = tempfile::tempdir()?;
            let outside_file = outside.path().join("secret.txt");
            std::fs::write(&outside_file, "outside")?;
            let escape_name = format!("escape-{secret}");
            std::os::unix::fs::symlink(&outside_file, dir.path().join(&escape_name))?;
            let escape_err = resolve_repo_file_checked(dir.path(), &escape_name)
                .err()
                .ok_or("escaping symlink must fail")?;
            assert!(!escape_err.contains(&secret), "{escape_err}");
            assert!(
                escape_err.contains("escapes repository root"),
                "{escape_err}"
            );
            assert!(escape_err.contains("[redacted]"), "{escape_err}");

            let dangling_name = format!("dangling-{secret}");
            std::os::unix::fs::symlink(dir.path().join("absent"), dir.path().join(&dangling_name))?;
            let dangling_err = resolve_repo_file_checked(dir.path(), &dangling_name)
                .err()
                .ok_or("dangling symlink must fail")?;
            assert!(!dangling_err.contains(&secret), "{dangling_err}");
            assert!(dangling_err.contains("dangling symlink"), "{dangling_err}");
            assert!(dangling_err.contains("[redacted]"), "{dangling_err}");
        }
        Ok(())
    }
}
