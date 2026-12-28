#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::note::{is_safe_repo_relative_path, CalendarDate, NoteId};
use crate::pr_check::{parse_unified_diff, validate_changed_path};
use crate::sanitize::sanitize_single_line_capped;
use crate::secrets::{
    redact_if_secret, sanitize_or_redact_secret, scan_text, ScanReport, Severity,
};
use crate::section::{is_valid_sha256_hex, normalize_line_endings, sha256_hex};
use crate::store::{ProjectLock, StoreError};

/// Maximum accepted guard TOML file size (256 KiB).
pub const MAX_GUARD_BYTES: usize = 256 * 1024;
/// Maximum accepted `guard_stats.json` file size (1 MiB).
pub const MAX_GUARD_STATS_BYTES: usize = 1024 * 1024;
/// File name for local aggregate guard counters inside `state_dir`.
pub const GUARD_STATS_FILE_NAME: &str = "guard_stats.json";

const GUARD_LOCK_TIMEOUT: Duration = Duration::from_millis(500);
static GUARD_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Enforcement mode for a guard. New guards always start in [`GuardMode::Warn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardMode {
    #[default]
    Warn,
    Block,
}

impl GuardMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Warn => "warn",
            Self::Block => "block",
        }
    }
}

/// Source language used when stripping comments and string literals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardLanguage {
    #[default]
    Auto,
    Rust,
    Typescript,
    Python,
    Go,
    Text,
}

impl GuardLanguage {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Rust => "rust",
            Self::Typescript => "typescript",
            Self::Python => "python",
            Self::Go => "go",
            Self::Text => "text",
        }
    }

    /// Resolve [`Self::Auto`] from a file path extension.
    #[must_use]
    pub fn resolve(self, path: &str) -> Self {
        if self != Self::Auto {
            return self;
        }
        let ext = Path::new(path)
            .extension()
            .and_then(std::ffi::OsStr::to_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        match ext.as_str() {
            "rs" => Self::Rust,
            "ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs" => Self::Typescript,
            "py" | "pyi" => Self::Python,
            "go" => Self::Go,
            _ => Self::Text,
        }
    }

    #[must_use]
    pub const fn is_syntax_aware(self) -> bool {
        matches!(
            self,
            Self::Rust | Self::Typescript | Self::Python | Self::Go
        )
    }

    const fn comment_prefix(self) -> Option<&'static str> {
        match self {
            Self::Rust | Self::Typescript | Self::Go => Some("// "),
            Self::Python => Some("# "),
            Self::Auto | Self::Text => None,
        }
    }

    const fn sample_ext(self) -> &'static str {
        match self {
            Self::Rust => "rs",
            Self::Typescript => "ts",
            Self::Python => "py",
            Self::Go => "go",
            Self::Auto | Self::Text => "txt",
        }
    }
}

impl FromStr for GuardLanguage {
    type Err = GuardError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "auto" => Ok(Self::Auto),
            "rust" | "rs" => Ok(Self::Rust),
            "typescript" | "ts" | "js" | "javascript" => Ok(Self::Typescript),
            "python" | "py" => Ok(Self::Python),
            "go" => Ok(Self::Go),
            "text" => Ok(Self::Text),
            other => Err(GuardError::InvalidField {
                field: "language",
                reason: format!(
                    "unknown language {:?}",
                    sanitize_or_redact_secret("language", other, 80, "[redacted]")
                ),
            }),
        }
    }
}

/// Optional programmatic precondition evaluated alongside the guard pattern.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum GuardCondition {
    AlsoContains { pattern: String },
    UnlessContains { pattern: String },
    RequiredPath { glob: String },
}

/// Tested guard record stored in `<guards_dir>/<id>.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Guard {
    pub id: NoteId,
    pub note_id: NoteId,
    #[serde(default)]
    pub mode: GuardMode,
    pub paths: Vec<String>,
    #[serde(default)]
    pub language: GuardLanguage,
    pub pattern: String,
    pub bad_example: String,
    pub bad_variant: String,
    pub safe_examples: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reverted_hunk_hashes: Vec<String>,
    pub reason: String,
    pub evidence: String,
    pub created: CalendarDate,
    pub owner: String,
    // Keep array-of-tables field last so TOML emits all scalar keys first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<GuardCondition>,
}

/// Corrupt or unsafe guard entry encountered while reading a guards directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CorruptGuard {
    pub file_name: String,
    pub error: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuardLoadReport {
    pub guards: Vec<Guard>,
    pub corrupt: Vec<CorruptGuard>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdmissionCheck {
    pub name: &'static str,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdmissionReport {
    pub guard_id: String,
    pub note_id: String,
    pub passed: bool,
    pub checks: Vec<AdmissionCheck>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GuardFinding {
    pub guard_id: String,
    pub note_id: String,
    pub mode: GuardMode,
    pub path: String,
    pub line: usize,
    pub match_kind: &'static str,
    pub reason: String,
    pub evidence: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GuardCheckReport {
    pub changed_files: Vec<String>,
    pub guard_count: usize,
    pub findings: Vec<GuardFinding>,
    pub warn_count: usize,
    pub block_count: usize,
    pub corrupt_files: Vec<CorruptGuard>,
}

impl GuardCheckReport {
    /// Fail closed on corrupt guard files or any matching `block` guard.
    #[must_use]
    pub fn should_fail(&self) -> bool {
        self.block_count > 0 || !self.corrupt_files.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardOutcome {
    Accepted,
    Overridden,
}

/// Aggregate counters for a single guard (never per-person metrics).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardCounters {
    pub fired: u64,
    pub accepted: u64,
    pub overridden: u64,
}

/// Per-guard aggregate counters stored in `<state_dir>/guard_stats.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardStats {
    #[serde(default)]
    pub guards: BTreeMap<String, GuardCounters>,
}

#[derive(Debug, thiserror::Error)]
pub enum GuardError {
    #[error("guard I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("guard file exceeds maximum size of {max_bytes} bytes")]
    GuardTooLarge { max_bytes: usize },
    #[error("guard file is not valid UTF-8")]
    InvalidUtf8,
    #[error("invalid guard TOML: {0}")]
    InvalidToml(String),
    #[error("invalid guard field {field:?}: {reason}")]
    InvalidField { field: &'static str, reason: String },
    #[error("unsafe path or glob {0:?}")]
    UnsafePath(String),
    #[error("guard id {found:?} does not match filename {expected:?}")]
    IdMismatch { expected: String, found: String },
    #[error("secret detected in guard: {0}")]
    SecretDetected(String),
    #[error("guard {0:?} already exists")]
    AlreadyExists(String),
    #[error("guard {0:?} not found")]
    NotFound(String),
    #[error("malformed diff: {0}")]
    MalformedDiff(String),
    #[error("corrupt guard stats JSON: {0}")]
    StatsJson(String),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
}

/// Canonical private guards directory inside a project's data slot.
#[must_use]
pub fn private_guards_dir(project_root: &Path) -> PathBuf {
    fs::canonicalize(project_root)
        .unwrap_or_else(|_| project_root.to_path_buf())
        .join("guards")
}

/// Validate a safe repo-relative path or `*`/`**` glob pattern.
///
/// # Errors
///
/// Returns [`GuardError::UnsafePath`] if `raw` is empty, has control chars,
/// backslashes, leading `/`, a Windows drive, or `..` traversal components.
pub fn validate_path_glob(raw: &str) -> Result<String, GuardError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}'))
        || !is_safe_repo_relative_path(trimmed)
    {
        return Err(GuardError::UnsafePath(sanitize_or_redact_secret(
            "path",
            raw,
            160,
            "[redacted]",
        )));
    }
    let mut norm = trimmed;
    while let Some(rest) = norm.strip_prefix("./") {
        norm = rest;
    }
    let norm = norm.trim_end_matches('/');
    if norm.is_empty() || norm == "." {
        return Err(GuardError::UnsafePath(sanitize_or_redact_secret(
            "path",
            raw,
            160,
            "[redacted]",
        )));
    }
    Ok(norm.to_owned())
}

/// Match a validated repo-relative path against a validated path prefix or glob.
#[must_use]
pub fn glob_matches(glob: &str, path: &str) -> bool {
    let glob_segs: Vec<&str> = glob.split('/').filter(|s| !s.is_empty()).collect();
    let file_segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if glob_segs.is_empty() {
        return false;
    }
    if !glob.contains('*') {
        return file_segs == glob_segs
            || (file_segs.len() > glob_segs.len() && file_segs.starts_with(&glob_segs));
    }
    let (m, n) = (glob_segs.len(), file_segs.len());
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[m][n] = true;
    for i in (0..m).rev() {
        if glob_segs[i] == "**" {
            dp[i][n] = dp[i + 1][n];
        }
        for j in (0..n).rev() {
            dp[i][j] = if glob_segs[i] == "**" {
                dp[i + 1][j] || dp[i][j + 1]
            } else {
                match_segment(glob_segs[i], file_segs[j]) && dp[i + 1][j + 1]
            };
        }
    }
    dp[0][0]
}

fn match_segment(pat: &str, text: &str) -> bool {
    let (p, t) = (pat.as_bytes(), text.as_bytes());
    let (mut pi, mut ti, mut match_ti, mut star) = (0usize, 0usize, 0usize, None);
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            match_ti = ti;
        } else if let Some(s) = star {
            pi = s + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Scan every field on a [`Guard`] for secrets and personal details.
#[must_use]
pub fn scan_guard(guard: &Guard) -> ScanReport {
    let mut f = Vec::new();
    f.extend(scan_text("id", guard.id.as_str()));
    f.extend(scan_text("note_id", guard.note_id.as_str()));
    for (i, p) in guard.paths.iter().enumerate() {
        f.extend(scan_text(&format!("paths[{i}]"), p));
    }
    f.extend(scan_text("pattern", &guard.pattern));
    f.extend(scan_text("bad_example", &guard.bad_example));
    f.extend(scan_text("bad_variant", &guard.bad_variant));
    for (i, ex) in guard.safe_examples.iter().enumerate() {
        f.extend(scan_text(&format!("safe_examples[{i}]"), ex));
    }
    for (i, h) in guard.reverted_hunk_hashes.iter().enumerate() {
        f.extend(scan_text(&format!("reverted_hunk_hashes[{i}]"), h));
    }
    f.extend(scan_text("reason", &guard.reason));
    f.extend(scan_text("evidence", &guard.evidence));
    f.extend(scan_text("owner", &guard.owner));
    for (i, cond) in guard.conditions.iter().enumerate() {
        match cond {
            GuardCondition::AlsoContains { pattern }
            | GuardCondition::UnlessContains { pattern } => {
                f.extend(scan_text(&format!("conditions[{i}].pattern"), pattern));
            }
            GuardCondition::RequiredPath { glob } => {
                f.extend(scan_text(&format!("conditions[{i}].glob"), glob));
            }
        }
    }
    ScanReport { findings: f }
}

/// Validate structural invariants on a [`Guard`].
///
/// # Errors
///
/// Returns [`GuardError`] if any field is empty, unsafe, or invalid.
pub fn validate_guard(guard: &mut Guard) -> Result<(), GuardError> {
    if guard.paths.is_empty() {
        return Err(GuardError::InvalidField {
            field: "paths",
            reason: "must contain at least one path or glob".to_owned(),
        });
    }
    for path in &mut guard.paths {
        *path = validate_path_glob(path)?;
    }
    for (field, val) in [
        ("pattern", guard.pattern.as_str()),
        ("bad_example", &guard.bad_example),
        ("bad_variant", &guard.bad_variant),
        ("reason", &guard.reason),
        ("evidence", &guard.evidence),
        ("owner", &guard.owner),
    ] {
        if val.trim().is_empty() {
            return Err(GuardError::InvalidField {
                field,
                reason: "must not be empty".to_owned(),
            });
        }
    }
    if guard
        .owner
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return Err(GuardError::InvalidField {
            field: "owner",
            reason: "must not contain control or line-break characters".to_owned(),
        });
    }
    if guard.safe_examples.iter().any(|ex| ex.trim().is_empty()) {
        return Err(GuardError::InvalidField {
            field: "safe_examples",
            reason: "safe examples must not be empty strings".to_owned(),
        });
    }
    for (idx, hash) in guard.reverted_hunk_hashes.iter().enumerate() {
        if !is_valid_sha256_hex(hash) {
            return Err(GuardError::InvalidField {
                field: "reverted_hunk_hashes",
                reason: format!(
                    "entry {idx} is not a valid 64-character lowercase hex sha256 digest"
                ),
            });
        }
    }
    for cond in &mut guard.conditions {
        match cond {
            GuardCondition::AlsoContains { pattern }
            | GuardCondition::UnlessContains { pattern }
                if pattern.trim().is_empty() =>
            {
                return Err(GuardError::InvalidField {
                    field: "conditions.pattern",
                    reason: "must not be empty".to_owned(),
                });
            }
            GuardCondition::RequiredPath { glob } => *glob = validate_path_glob(glob)?,
            _ => {}
        }
    }
    let samples = sample_paths_for_guard(guard)?;
    for (lang, _) in &samples {
        validate_pattern_for_lang("pattern", &guard.pattern, *lang)?;
        for cond in &guard.conditions {
            if let GuardCondition::AlsoContains { pattern }
            | GuardCondition::UnlessContains { pattern } = cond
            {
                validate_pattern_for_lang("conditions.pattern", pattern, *lang)?;
            }
        }
    }
    Ok(())
}

fn validate_pattern_for_lang(
    field: &'static str,
    pattern: &str,
    lang: GuardLanguage,
) -> Result<(), GuardError> {
    let toks = lex_code_from_state(pattern, lang, false, LexState::default()).tokens;
    if toks.is_empty() {
        return Err(GuardError::InvalidField {
            field,
            reason: format!(
                "pattern produces no matchable code tokens for language {:?}",
                lang.as_str()
            ),
        });
    }
    if lang != GuardLanguage::Text && toks.iter().any(|t| matches!(t, Token::StringLit)) {
        return Err(GuardError::InvalidField {
            field,
            reason: format!(
                "pattern contains a string or char literal, which is ignored in syntax-aware language {:?}; match code tokens outside literals or use language = \"text\"",
                lang.as_str()
            ),
        });
    }
    Ok(())
}

/// Parse and structurally validate a guard TOML document.
///
/// # Errors
///
/// Returns [`GuardError`] on TOML syntax or validation failure.
pub fn parse_guard(raw: &str) -> Result<Guard, GuardError> {
    let norm = normalize_line_endings(raw.strip_prefix('\u{FEFF}').unwrap_or(raw));
    let mut guard: Guard = toml::from_str(&norm).map_err(|e| {
        GuardError::InvalidToml(sanitize_or_redact_secret(
            "guard",
            e.message(),
            240,
            "redacted (secret detected)",
        ))
    })?;
    validate_guard(&mut guard)?;
    Ok(guard)
}

/// Validate, secret-scan, and serialize a guard to canonical TOML.
///
/// # Errors
///
/// Returns [`GuardError`] on validation, secret detection, or TOML failure.
pub fn serialize_guard(guard: &Guard) -> Result<String, GuardError> {
    let mut validated = guard.clone();
    validate_guard(&mut validated)?;
    let report = scan_guard(&validated);
    if report.has_secrets() {
        let previews: Vec<String> = report
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Secret)
            .map(ToString::to_string)
            .collect();
        return Err(GuardError::SecretDetected(previews.join("; ")));
    }
    toml::to_string(&validated)
        .map_err(|e| GuardError::InvalidToml(sanitize_single_line_capped(&e.to_string(), 240)))
}

/// Reject any supplied path containing `..` traversal components.
///
/// # Errors
///
/// Returns [`GuardError::UnsafePath`] if `path` contains `..`.
pub fn reject_traversal_components(path: &Path) -> Result<(), GuardError> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(GuardError::UnsafePath(sanitize_or_redact_secret(
            "path",
            &path.display().to_string(),
            160,
            "[redacted]",
        )));
    }
    Ok(())
}

fn normalize_no_traversal(path: &Path) -> Result<PathBuf, GuardError> {
    reject_traversal_components(path)?;
    let mut out: PathBuf = path
        .components()
        .filter(|c| *c != Component::CurDir)
        .collect();
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    Ok(out)
}

fn validate_guards_dir(
    dir: &Path,
    require_exists: bool,
) -> Result<Option<(PathBuf, PathBuf)>, GuardError> {
    let norm = normalize_no_traversal(dir)?;
    match fs::symlink_metadata(&norm) {
        Ok(meta) if meta.file_type().is_symlink() => Err(GuardError::UnsafePath(format!(
            "refusing symlinked guards directory {}",
            norm.display()
        ))),
        Ok(meta) if !meta.file_type().is_dir() => Err(GuardError::UnsafePath(format!(
            "guards path is not a directory: {}",
            norm.display()
        ))),
        Ok(_) => Ok(Some((norm.clone(), fs::canonicalize(&norm)?))),
        Err(e) if e.kind() == ErrorKind::NotFound && !require_exists => Ok(None),
        Err(e) if e.kind() == ErrorKind::NotFound => Err(GuardError::UnsafePath(format!(
            "guards directory does not exist: {}",
            norm.display()
        ))),
        Err(e) => Err(GuardError::Io(e)),
    }
}

fn reject_symlink_or_non_file(path: &Path, label: &str) -> Result<(), GuardError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(GuardError::UnsafePath(format!(
            "refusing symlinked or non-regular {label} {}",
            path.display()
        )));
    }
    Ok(())
}

/// Load and validate a single guard file, rejecting symlinks and oversized files.
///
/// # Errors
///
/// Returns [`GuardError`] on traversal, symlink, size, UTF-8, or validation error.
pub fn load_guard_from_path(path: &Path) -> Result<Guard, GuardError> {
    let norm = normalize_no_traversal(path)?;
    reject_symlink_or_non_file(&norm, "guard file")?;
    let bytes = read_file_bounded(&norm, MAX_GUARD_BYTES)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| GuardError::InvalidUtf8)?;
    parse_guard(text)
}

/// Load all `.toml` guard files from `dir` without following symlinks.
///
/// # Errors
///
/// Returns [`GuardError`] if `dir` is invalid, symlinked, contains `..`, or
/// is required and missing.
pub fn load_guards_dir(dir: &Path, require_exists: bool) -> Result<GuardLoadReport, GuardError> {
    let Some((norm_dir, canon_dir)) = validate_guards_dir(dir, require_exists)? else {
        return Ok(GuardLoadReport::default());
    };
    let mut entries: Vec<_> = fs::read_dir(&norm_dir)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(fs::DirEntry::file_name);
    let mut report = GuardLoadReport::default();
    for entry in entries {
        let file_name = entry.file_name().to_string_lossy().into_owned();
        if file_name.starts_with('.')
            || Path::new(&file_name)
                .extension()
                .is_none_or(|e| e != "toml")
        {
            continue;
        }
        let path = entry.path();
        let expected_stem = file_name
            .strip_suffix(".toml")
            .unwrap_or(&file_name)
            .to_owned();
        let loaded = reject_symlink_or_non_file(&path, "guard file")
            .and_then(|()| {
                let canon = fs::canonicalize(&path)?;
                if !canon.starts_with(&canon_dir) {
                    return Err(GuardError::UnsafePath(
                        "guard file escapes guards directory".to_owned(),
                    ));
                }
                load_guard_from_path(&path)
            })
            .and_then(|guard| {
                if guard.id.as_str() == expected_stem {
                    Ok(guard)
                } else {
                    Err(GuardError::IdMismatch {
                        expected: redact_if_secret("id", &expected_stem),
                        found: redact_if_secret("id", guard.id.as_str()),
                    })
                }
            });
        match loaded {
            Ok(guard) => report.guards.push(guard),
            Err(err) => report.corrupt.push(CorruptGuard {
                file_name: sanitize_or_redact_secret(
                    "file_name",
                    &file_name,
                    120,
                    "[redacted filename]",
                ),
                error: sanitize_or_redact_secret(
                    "error",
                    &err.to_string(),
                    240,
                    "error redacted (secret detected)",
                ),
            }),
        }
    }
    report.guards.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(report)
}

/// Save a guard atomically to `<dir>/<id>.toml` with `0600` permissions on Unix.
///
/// # Errors
///
/// Returns [`GuardError`] on validation, secret, symlink, collision, or I/O error.
pub fn save_guard(dir: &Path, guard: &Guard, allow_overwrite: bool) -> Result<PathBuf, GuardError> {
    let norm_dir = normalize_no_traversal(dir)?;
    let maybe_canon = validate_guards_dir(&norm_dir, false)?;
    let target = norm_dir.join(format!("{}.toml", guard.id.as_str()));
    if let Some((_, canon_dir)) = maybe_canon {
        match fs::symlink_metadata(&target) {
            Ok(_) => {
                reject_symlink_or_non_file(&target, "guard file")?;
                if !allow_overwrite {
                    return Err(GuardError::AlreadyExists(guard.id.as_str().to_owned()));
                }
                if !fs::canonicalize(&target)?.starts_with(&canon_dir) {
                    return Err(GuardError::UnsafePath(
                        "guard path escapes guards directory".to_owned(),
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(GuardError::Io(e)),
        }
    }
    let toml_text = serialize_guard(guard)?;
    write_atomic_private(&target, toml_text.as_bytes())?;
    Ok(target)
}

/// Load aggregate counters from `<state_dir>/guard_stats.json`, rejecting symlinks.
///
/// # Errors
///
/// Returns [`GuardError`] if the file is symlinked, oversized, or corrupt JSON.
pub fn load_guard_stats(state_dir: &Path) -> Result<GuardStats, GuardError> {
    let norm_state = checked_state_dir(state_dir)?;
    read_stats(&norm_state)
}

fn checked_state_dir(state_dir: &Path) -> Result<PathBuf, GuardError> {
    let state = normalize_no_traversal(state_dir)?;
    match fs::symlink_metadata(&state) {
        Ok(meta) if !meta.is_dir() => Err(GuardError::UnsafePath(format!(
            "refusing symlinked or invalid state directory {}",
            state.display()
        ))),
        Ok(_) => Ok(fs::canonicalize(state)?),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(state),
        Err(e) => Err(GuardError::Io(e)),
    }
}

fn read_stats(norm_state: &Path) -> Result<GuardStats, GuardError> {
    let path = norm_state.join(GUARD_STATS_FILE_NAME);
    match fs::symlink_metadata(&path) {
        Ok(_) => reject_symlink_or_non_file(&path, "stats file")?,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(GuardStats::default()),
        Err(e) => return Err(GuardError::Io(e)),
    }
    let bytes = read_file_bounded(&path, MAX_GUARD_STATS_BYTES)?;
    serde_json::from_slice(&bytes).map_err(|e| GuardError::StatsJson(e.to_string()))
}

fn write_stats(state_dir: &Path, stats: &GuardStats) -> Result<(), GuardError> {
    let mut bytes =
        serde_json::to_vec_pretty(stats).map_err(|e| GuardError::StatsJson(e.to_string()))?;
    bytes.push(b'\n');
    write_atomic_private(&state_dir.join(GUARD_STATS_FILE_NAME), &bytes)
}

/// Atomically increment local aggregate counters under the project lock.
///
/// # Errors
///
/// Returns [`GuardError`] on lock, symlink, parse, or write failure.
pub fn update_guard_stats(
    state_dir: &Path,
    fired_ids: &[NoteId],
    outcome: Option<(&NoteId, GuardOutcome)>,
) -> Result<GuardStats, GuardError> {
    let state_dir = checked_state_dir(state_dir)?;
    let _lock = ProjectLock::acquire(&state_dir, GUARD_LOCK_TIMEOUT)?;
    let mut stats = read_stats(&state_dir)?;
    for id in fired_ids {
        let entry = stats.guards.entry(id.as_str().to_owned()).or_default();
        entry.fired = entry.fired.saturating_add(1);
    }
    if let Some((id, kind)) = outcome {
        let entry = stats.guards.entry(id.as_str().to_owned()).or_default();
        match kind {
            GuardOutcome::Accepted => entry.accepted = entry.accepted.saturating_add(1),
            GuardOutcome::Overridden => entry.overridden = entry.overridden.saturating_add(1),
        }
    }
    write_stats(&state_dir, &stats)?;
    Ok(stats)
}

/// Atomically remove a guard's counter entry from `<state_dir>/guard_stats.json`
/// under the project lock.
///
/// Returns the updated stats and whether an entry was removed.
///
/// # Errors
///
/// Returns [`GuardError`] on lock, symlink, parse, or write failure.
pub fn reset_guard_stats(state_dir: &Path, id: &NoteId) -> Result<(GuardStats, bool), GuardError> {
    let state_dir = checked_state_dir(state_dir)?;
    let _lock = ProjectLock::acquire(&state_dir, GUARD_LOCK_TIMEOUT)?;
    let mut stats = read_stats(&state_dir)?;
    let removed = stats.guards.remove(id.as_str()).is_some();
    if removed {
        write_stats(&state_dir, &stats)?;
    }
    Ok((stats, removed))
}

// ---------------------------------------------------------------------------
// Unified syntax-aware lexer (Rust, TypeScript/JS, Python, Go, Text fallback)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Text(String),
    StringLit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InterpFrame {
    Js {
        brace_depth: usize,
    },
    Py {
        quote: u8,
        triple: bool,
        brace_depth: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum LexMode {
    #[default]
    Normal,
    BlockComment(usize),
    RustRaw(usize),
    RustQuoted,
    GoRaw,
    JsTemplate,
    PyTriple {
        quote: u8,
        fstring: bool,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct LexState {
    mode: LexMode,
    frames: Vec<InterpFrame>,
}

impl LexState {
    fn is_unclosed(&self) -> bool {
        self.mode != LexMode::Normal || !self.frames.is_empty()
    }
}

struct LexOutput {
    tokens: Vec<Token>,
    token_lines: Vec<usize>,
    source: String,
    end_state: LexState,
    unmatched_block_close: bool,
}

/// Single stateful lexer serving both comment+string-stripping tokenization
/// (`keep_source = false`) and comment-only stripping (`keep_source = true`).
fn lex_code_from_state(
    input: &str,
    lang: GuardLanguage,
    keep_source: bool,
    mut state: LexState,
) -> LexOutput {
    let bytes = input.as_bytes();
    let mut tokens = Vec::new();
    let mut token_lines = Vec::new();
    let mut out = if keep_source {
        String::with_capacity(input.len())
    } else {
        String::new()
    };
    let mut unmatched_block_close = false;
    let mut line_no = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        if lang == GuardLanguage::Text {
            if keep_source {
                out.push_str(input);
                break;
            }
            let b = bytes[i];
            if b == b'\n' {
                line_no += 1;
                i += 1;
            } else if b.is_ascii_whitespace() {
                i += 1;
            } else {
                let before = tokens.len();
                i = push_word_or_punct(input, i, &mut tokens);
                if tokens.len() > before {
                    token_lines.push(line_no);
                }
            }
            continue;
        }
        if state.mode != LexMode::Normal {
            let (next_i, next_mode) =
                resume_lex_mode(bytes, i, lang, state.mode, &mut state.frames);
            let seg = input.get(i..next_i).unwrap_or("");
            if keep_source && !matches!(state.mode, LexMode::BlockComment(_)) {
                out.push_str(seg);
            } else if keep_source {
                for &cb in seg.as_bytes() {
                    if cb == b'\n' {
                        out.push('\n');
                    }
                }
            }
            line_no += seg.bytes().filter(|&cb| cb == b'\n').count();
            state.mode = next_mode;
            i = next_i;
            continue;
        }
        let b = bytes[i];
        if b == b'\n' {
            if keep_source {
                out.push('\n');
            }
            line_no += 1;
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            if keep_source {
                out.push(char::from(b));
            }
            i += 1;
            continue;
        }
        if lang == GuardLanguage::Python && b == b'#' {
            i = skip_to_newline(bytes, i + 1);
            continue;
        }
        i = lex_code_step(
            input,
            lang,
            keep_source,
            i,
            &mut line_no,
            &mut state,
            &mut tokens,
            &mut token_lines,
            &mut out,
            &mut unmatched_block_close,
        );
    }
    LexOutput {
        tokens,
        token_lines,
        source: out,
        end_state: state,
        unmatched_block_close,
    }
}

fn append_newlines(out: &mut String, seg: &[u8], keep_source: bool) -> usize {
    let mut n = 0usize;
    for &cb in seg {
        if cb == b'\n' {
            n += 1;
            if keep_source {
                out.push('\n');
            }
        }
    }
    n
}

#[allow(clippy::too_many_arguments)]
fn lex_code_step(
    input: &str,
    lang: GuardLanguage,
    keep_source: bool,
    i: usize,
    line_no: &mut usize,
    state: &mut LexState,
    tokens: &mut Vec<Token>,
    token_lines: &mut Vec<usize>,
    out: &mut String,
    unmatched_block_close: &mut bool,
) -> usize {
    let bytes = input.as_bytes();
    let b = bytes[i];
    if matches!(
        lang,
        GuardLanguage::Rust | GuardLanguage::Typescript | GuardLanguage::Go
    ) && b == b'/'
    {
        if bytes.get(i + 1) == Some(&b'/') {
            if lang == GuardLanguage::Go {
                if let Some(dir_end) = go_directive_end(bytes, i) {
                    if keep_source {
                        out.push_str(input.get(i..dir_end).unwrap_or(""));
                    } else {
                        tokens.push(Token::Text("//".to_owned()));
                        token_lines.push(*line_no);
                        let dir_slice = input.get(..dir_end).unwrap_or(input);
                        let mut cur = i + 2;
                        while cur < dir_end {
                            let before = tokens.len();
                            cur = push_word_or_punct(dir_slice, cur, tokens);
                            if tokens.len() > before {
                                token_lines.push(*line_no);
                            }
                        }
                    }
                    return skip_to_newline(bytes, dir_end);
                }
            }
            return skip_to_newline(bytes, i + 2);
        }
        if bytes.get(i + 1) == Some(&b'*') {
            let (end, rem_depth) = skip_block_comment(bytes, i + 2, 1, lang == GuardLanguage::Rust);
            *line_no += append_newlines(out, bytes.get(i..end).unwrap_or(&[]), keep_source);
            if rem_depth > 0 {
                state.mode = LexMode::BlockComment(rem_depth);
            }
            return end;
        }
    }
    if matches!(
        lang,
        GuardLanguage::Rust | GuardLanguage::Typescript | GuardLanguage::Go
    ) && b == b'*'
        && bytes.get(i + 1) == Some(&b'/')
    {
        *unmatched_block_close = true;
    }
    if let Some((next_i, next_mode)) =
        handle_interp_brace(bytes, i, &mut state.frames, tokens, token_lines, *line_no)
    {
        let seg = input.get(i..next_i).unwrap_or("");
        if keep_source {
            out.push_str(seg);
        }
        *line_no += seg.bytes().filter(|&cb| cb == b'\n').count();
        state.mode = next_mode;
        return next_i;
    }
    if let Some((end, next_mode)) = scan_language_literal(
        input,
        i,
        lang,
        tokens,
        token_lines,
        *line_no,
        &mut state.frames,
    ) {
        let seg = input.get(i..end).unwrap_or("");
        if keep_source {
            out.push_str(seg);
        }
        *line_no += seg.bytes().filter(|&cb| cb == b'\n').count();
        state.mode = next_mode;
        return end;
    }
    if keep_source && lang != GuardLanguage::Typescript {
        if let Some(ch) = input.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            return i + ch.len_utf8();
        }
        return bytes.len();
    }
    let before = tokens.len();
    let next_i = push_word_or_punct(input, i, tokens);
    if keep_source {
        out.push_str(input.get(i..next_i).unwrap_or(""));
    }
    if tokens.len() > before {
        token_lines.push(*line_no);
    }
    next_i
}

fn resume_lex_mode(
    bytes: &[u8],
    i: usize,
    lang: GuardLanguage,
    mode: LexMode,
    frames: &mut Vec<InterpFrame>,
) -> (usize, LexMode) {
    match mode {
        LexMode::Normal => (i, LexMode::Normal),
        LexMode::BlockComment(depth) => {
            let (end, rem) = skip_block_comment(bytes, i, depth, lang == GuardLanguage::Rust);
            let next = if rem > 0 {
                LexMode::BlockComment(rem)
            } else {
                LexMode::Normal
            };
            (end, next)
        }
        LexMode::RustRaw(hashes) => {
            let (end, closed) = scan_rust_raw_body(bytes, i, hashes);
            (end, if closed { LexMode::Normal } else { mode })
        }
        LexMode::RustQuoted => {
            let (end, closed) = scan_quoted(bytes, i, b'"', true);
            (end, if closed { LexMode::Normal } else { mode })
        }
        LexMode::GoRaw => match bytes[i..].iter().position(|&c| c == b'`') {
            Some(p) => (i + p + 1, LexMode::Normal),
            None => (bytes.len(), mode),
        },
        LexMode::JsTemplate => {
            let (end, closed, interp) = scan_js_template_body(bytes, i, frames);
            if interp || closed {
                (end, LexMode::Normal)
            } else {
                (end, mode)
            }
        }
        LexMode::PyTriple { quote, fstring } => {
            let (end, closed, interp) = scan_py_string_body(bytes, i, quote, true, fstring, frames);
            if interp || closed {
                (end, LexMode::Normal)
            } else {
                (end, mode)
            }
        }
    }
}

fn handle_interp_brace(
    bytes: &[u8],
    i: usize,
    frames: &mut Vec<InterpFrame>,
    tokens: &mut Vec<Token>,
    token_lines: &mut Vec<usize>,
    line_no: usize,
) -> Option<(usize, LexMode)> {
    let b = *bytes.get(i)?;
    let frame = frames.last_mut()?;
    match (frame, b) {
        (InterpFrame::Js { brace_depth } | InterpFrame::Py { brace_depth, .. }, b'{') => {
            *brace_depth += 1;
            tokens.push(Token::Text("{".to_owned()));
            token_lines.push(line_no);
            Some((i + 1, LexMode::Normal))
        }
        (InterpFrame::Js { brace_depth } | InterpFrame::Py { brace_depth, .. }, b'}')
            if *brace_depth > 0 =>
        {
            *brace_depth -= 1;
            tokens.push(Token::Text("}".to_owned()));
            token_lines.push(line_no);
            Some((i + 1, LexMode::Normal))
        }
        (InterpFrame::Js { .. }, b'}') => {
            frames.pop();
            tokens.push(Token::StringLit);
            token_lines.push(line_no);
            let (end, closed, interp) = scan_js_template_body(bytes, i + 1, frames);
            let next = if closed || interp {
                LexMode::Normal
            } else {
                LexMode::JsTemplate
            };
            Some((end, next))
        }
        (InterpFrame::Py { quote, triple, .. }, b'}') => {
            let (q, tr) = (*quote, *triple);
            frames.pop();
            tokens.push(Token::StringLit);
            token_lines.push(line_no);
            let (end, closed, interp) = scan_py_string_body(bytes, i + 1, q, tr, true, frames);
            let next = if tr && !closed && !interp {
                LexMode::PyTriple {
                    quote: q,
                    fstring: true,
                }
            } else {
                LexMode::Normal
            };
            Some((end, next))
        }
        _ => None,
    }
}

fn scan_language_literal(
    input: &str,
    i: usize,
    lang: GuardLanguage,
    tokens: &mut Vec<Token>,
    token_lines: &mut Vec<usize>,
    line_no: usize,
    frames: &mut Vec<InterpFrame>,
) -> Option<(usize, LexMode)> {
    let bytes = input.as_bytes();
    let b = *bytes.get(i)?;
    let (end, mode) = match lang {
        GuardLanguage::Rust => try_scan_rust_literal(input, i)?,
        GuardLanguage::Typescript if b == b'/' => {
            (scan_js_regex(bytes, i + 1, tokens.last())?, LexMode::Normal)
        }
        GuardLanguage::Typescript | GuardLanguage::Go if b == b'\'' || b == b'"' => {
            (scan_quoted(bytes, i + 1, b, false).0, LexMode::Normal)
        }
        GuardLanguage::Typescript if b == b'`' => {
            let (end, closed, interp) = scan_js_template_body(bytes, i + 1, frames);
            let m = if closed || interp {
                LexMode::Normal
            } else {
                LexMode::JsTemplate
            };
            (end, m)
        }
        GuardLanguage::Python => try_scan_py_string(bytes, i, frames)?,
        GuardLanguage::Go if b == b'`' => match bytes[i + 1..].iter().position(|&c| c == b'`') {
            Some(p) => (i + 2 + p, LexMode::Normal),
            None => (bytes.len(), LexMode::GoRaw),
        },
        _ => return None,
    };
    tokens.push(Token::StringLit);
    token_lines.push(line_no);
    Some((end, mode))
}

fn go_directive_end(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i) != Some(&b'/') || bytes.get(i + 1) != Some(&b'/') {
        return None;
    }
    let rest = bytes.get(i + 2..)?;
    let is_nolint = rest.strip_prefix(b"nolint").is_some_and(|after| {
        after
            .first()
            .is_none_or(|b| b.is_ascii_whitespace() || *b == b':')
    });
    let is_go_pragma = rest
        .strip_prefix(b"go:")
        .is_some_and(|after| after.first().is_some_and(u8::is_ascii_lowercase));
    if !is_nolint && !is_go_pragma {
        return None;
    }
    let mut j = i + 2;
    if is_nolint {
        while j < bytes.len() {
            if bytes[j].is_ascii_whitespace()
                || (bytes[j] == b'/' && bytes.get(j + 1) == Some(&b'/'))
            {
                break;
            }
            j += 1;
        }
        return Some(j);
    }
    // Go pragmas (`//go:build linux`, `//go:embed a.txt`, etc.) carry arguments after spaces.
    while j < bytes.len() && !matches!(bytes[j], b'\n' | b'\r') {
        if bytes[j] == b'/'
            && bytes.get(j + 1) == Some(&b'/')
            && bytes
                .get(j.saturating_sub(1))
                .is_some_and(u8::is_ascii_whitespace)
        {
            break;
        }
        j += 1;
    }
    while j > i + 2 && bytes[j - 1].is_ascii_whitespace() {
        j -= 1;
    }
    Some(j)
}

fn skip_to_newline(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && !matches!(bytes[i], b'\n' | b'\r') {
        i += 1;
    }
    i
}

fn skip_block_comment(
    bytes: &[u8],
    mut i: usize,
    mut depth: usize,
    nested: bool,
) -> (usize, usize) {
    while i < bytes.len() {
        if nested && bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
            depth -= 1;
            i += 2;
            if depth == 0 {
                return (i, 0);
            }
        } else {
            i += 1;
        }
    }
    (bytes.len(), depth)
}

fn scan_quoted(bytes: &[u8], mut i: usize, quote: u8, multiline: bool) -> (usize, bool) {
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i = (i + 2).min(bytes.len()),
            c if c == quote => return (i + 1, true),
            b'\n' if !multiline => return (i, true),
            _ => i += 1,
        }
    }
    (bytes.len(), false)
}

fn scan_rust_raw_body(bytes: &[u8], mut k: usize, hashes: usize) -> (usize, bool) {
    while k < bytes.len() {
        if bytes[k] == b'"' && (0..hashes).all(|h| bytes.get(k + 1 + h) == Some(&b'#')) {
            return (k + 1 + hashes, true);
        }
        k += 1;
    }
    (bytes.len(), false)
}

fn try_scan_rust_literal(input: &str, i: usize) -> Option<(usize, LexMode)> {
    let bytes = input.as_bytes();
    let b = *bytes.get(i)?;
    let raw_start = match (b, bytes.get(i + 1), bytes.get(i + 2)) {
        (b'r', Some(b'"' | b'#'), _) => Some(i + 1),
        (b'b' | b'c', Some(b'r'), Some(b'"' | b'#')) => Some(i + 2),
        _ => None,
    };
    if let Some(mut j) = raw_start {
        let mut hashes = 0usize;
        while bytes.get(j) == Some(&b'#') {
            hashes += 1;
            j += 1;
        }
        if bytes.get(j) == Some(&b'"') {
            let (end, closed) = scan_rust_raw_body(bytes, j + 1, hashes);
            let mode = if closed {
                LexMode::Normal
            } else {
                LexMode::RustRaw(hashes)
            };
            return Some((end, mode));
        }
    }
    if b == b'"' || (matches!(b, b'b' | b'c') && bytes.get(i + 1) == Some(&b'"')) {
        let start = if b == b'"' { i + 1 } else { i + 2 };
        let (end, closed) = scan_quoted(bytes, start, b'"', true);
        let mode = if closed {
            LexMode::Normal
        } else {
            LexMode::RustQuoted
        };
        return Some((end, mode));
    }
    let char_start = if b == b'\'' {
        Some(i + 1)
    } else if b == b'b' && bytes.get(i + 1) == Some(&b'\'') {
        Some(i + 2)
    } else {
        None
    }?;
    let mut chars = input.get(char_start..)?.char_indices();
    let (_, first) = chars.next()?;
    if first == '\\' {
        let (end, _) = scan_quoted(bytes, char_start, b'\'', false);
        return (end > char_start && bytes.get(end - 1) == Some(&b'\''))
            .then_some((end, LexMode::Normal));
    }
    let (off, next) = (first != '\n').then(|| chars.next()).flatten()?;
    (next == '\'').then_some((char_start + off + 1, LexMode::Normal))
}

fn scan_js_regex(bytes: &[u8], mut i: usize, previous: Option<&Token>) -> Option<usize> {
    const BEFORE_REGEX: &[&str] = &[
        "(", "[", "{", ",", ";", ":", "=", "!", "?", "&", "|", "^", "~", "+", "-", "*", "%", "=>",
        "==", "!=", "<=", ">=", "&&", "||", "return", "case", "throw", "typeof", "void", "delete",
        "in", "of", "new", "else", "do", "await", "yield",
    ];
    if let Some(token) = previous {
        if !matches!(token, Token::Text(t) if BEFORE_REGEX.contains(&t.as_str())) {
            return None;
        }
    }
    let mut in_class = false;
    while let Some(&b) = bytes.get(i) {
        i += 1;
        match b {
            b'\n' | b'\r' => return None,
            b'\\' => {
                if matches!(bytes.get(i)?, b'\n' | b'\r') {
                    return None;
                }
                i += 1;
            }
            b'[' => in_class = true,
            b']' => in_class = false,
            b'/' if !in_class => {
                while bytes.get(i).is_some_and(u8::is_ascii_alphabetic) {
                    i += 1;
                }
                return Some(i);
            }
            _ => {}
        }
    }
    None
}

fn scan_js_template_body(
    bytes: &[u8],
    mut i: usize,
    frames: &mut Vec<InterpFrame>,
) -> (usize, bool, bool) {
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i = (i + 2).min(bytes.len()),
            b'`' => return (i + 1, true, false),
            b'$' if bytes.get(i + 1) == Some(&b'{') => {
                frames.push(InterpFrame::Js { brace_depth: 0 });
                return (i + 2, false, true);
            }
            _ => i += 1,
        }
    }
    (bytes.len(), false, false)
}

fn try_scan_py_string(
    bytes: &[u8],
    i: usize,
    frames: &mut Vec<InterpFrame>,
) -> Option<(usize, LexMode)> {
    let (mut j, mut fstring, mut raw, mut count) = (i, false, false, 0usize);
    while count < 2 {
        match bytes.get(j) {
            Some(b'r' | b'R') if !raw => {
                raw = true;
                j += 1;
                count += 1;
            }
            Some(b'f' | b'F') if !fstring => {
                fstring = true;
                j += 1;
                count += 1;
            }
            Some(b'b' | b'B' | b'u' | b'U') if !fstring => {
                j += 1;
                count += 1;
            }
            _ => break,
        }
    }
    let &quote = bytes.get(j)?;
    if quote != b'\'' && quote != b'"' {
        return None;
    }
    let triple = bytes.get(j + 1) == Some(&quote) && bytes.get(j + 2) == Some(&quote);
    let start = if triple { j + 3 } else { j + 1 };
    let (end, closed, interp) = scan_py_string_body(bytes, start, quote, triple, fstring, frames);
    let mode = if triple && !closed && !interp {
        LexMode::PyTriple { quote, fstring }
    } else {
        LexMode::Normal
    };
    Some((end, mode))
}

fn scan_py_string_body(
    bytes: &[u8],
    mut i: usize,
    quote: u8,
    triple: bool,
    fstring: bool,
    frames: &mut Vec<InterpFrame>,
) -> (usize, bool, bool) {
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if fstring && b == b'{' {
            if bytes.get(i + 1) == Some(&b'{') {
                i += 2;
                continue;
            }
            frames.push(InterpFrame::Py {
                quote,
                triple,
                brace_depth: 0,
            });
            return (i + 1, false, true);
        }
        if fstring && b == b'}' && bytes.get(i + 1) == Some(&b'}') {
            i += 2;
            continue;
        }
        if triple
            && b == quote
            && bytes.get(i + 1) == Some(&quote)
            && bytes.get(i + 2) == Some(&quote)
        {
            return (i + 3, true, false);
        }
        if !triple && b == quote {
            return (i + 1, true, false);
        }
        if !triple && b == b'\n' {
            return (i, true, false);
        }
        i += 1;
    }
    (bytes.len(), false, false)
}

fn push_word_or_punct(input: &str, i: usize, tokens: &mut Vec<Token>) -> usize {
    let bytes = input.as_bytes();
    let Some(slice) = input.get(i..) else {
        return bytes.len();
    };
    let Some(first) = slice.chars().next() else {
        return bytes.len();
    };
    if first.is_alphanumeric() || first == '_' {
        let mut end = i;
        for (off, ch) in slice.char_indices() {
            if ch.is_alphanumeric() || ch == '_' {
                end = i + off + ch.len_utf8();
            } else {
                break;
            }
        }
        if let Some(word) = input.get(i..end) {
            tokens.push(Token::Text(word.to_owned()));
        }
        return end;
    }
    if let Some(two) = bytes.get(i..i + 2) {
        if matches!(
            two,
            b"::" | b"->" | b"=>" | b"==" | b"!=" | b"<=" | b">=" | b"&&" | b"||" | b":="
        ) {
            if let Some(op) = input.get(i..i + 2) {
                tokens.push(Token::Text(op.to_owned()));
                return i + 2;
            }
        }
    }
    tokens.push(Token::Text(first.to_string()));
    i + first.len_utf8()
}

fn match_positions(tokens: &[Token], pattern: &[Token]) -> Vec<usize> {
    if pattern.is_empty() || tokens.len() < pattern.len() {
        return Vec::new();
    }
    let (mut hits, mut i) = (Vec::new(), 0usize);
    while i + pattern.len() <= tokens.len() {
        let hit = tokens[i..i + pattern.len()]
            .iter()
            .zip(pattern)
            .all(|(t, p)| matches!((t, p), (Token::Text(a), Token::Text(b)) if a == b));
        if hit {
            hits.push(i);
            i += pattern.len();
        } else {
            i += 1;
        }
    }
    hits
}

/// Compute SHA-256 of normalized non-comment code lines (`None` when empty).
#[must_use]
pub fn hash_normalized_code_lines(code: &str, language: GuardLanguage) -> Option<String> {
    let norm_input = normalize_line_endings(code);
    let stripped = if matches!(language, GuardLanguage::Auto | GuardLanguage::Text) {
        norm_input
    } else {
        lex_code_from_state(&norm_input, language, true, LexState::default()).source
    };
    let lines: Vec<String> = stripped
        .split('\n')
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|l| !l.is_empty())
        .collect();
    (!lines.is_empty()).then(|| sha256_hex(lines.join("\n").as_bytes()))
}

// ---------------------------------------------------------------------------
// Diff hunk parsing, evaluation, and admission gate
// ---------------------------------------------------------------------------

struct DiffHunk {
    old_start: usize,
    new_start: usize,
    old_lines: Vec<String>,
    new_lines: Vec<String>,
    new_is_added: Vec<bool>,
    added_lines: Vec<String>,
}

impl DiffHunk {
    fn pattern_line(&self, hits: &[usize], old_count: usize, token_lines: &[usize]) -> usize {
        let offset = hits
            .iter()
            .filter_map(|&idx| token_lines.get(idx))
            .find(|&&off| self.new_is_added.get(off) == Some(&true))
            .or_else(|| hits.get(old_count).and_then(|&idx| token_lines.get(idx)))
            .or_else(|| hits.first().and_then(|&idx| token_lines.get(idx)));
        offset.map_or(self.new_start, |&off| self.new_start.saturating_add(off))
    }

    fn added_pattern_matches(&self, lang: GuardLanguage, pattern: &[Token]) -> bool {
        let added = lex_code_from_state(
            &self.added_lines.join("\n"),
            lang,
            false,
            LexState::default(),
        );
        !match_positions(&added.tokens, pattern).is_empty()
    }
}

struct DiffFile {
    path: String,
    hunks: Vec<DiffHunk>,
    is_binary: bool,
}

fn split_diff_lines(text: &str) -> Vec<&str> {
    let body = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    body.split('\n')
        .map(|raw| raw.strip_suffix('\r').unwrap_or(raw))
        .collect()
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

#[derive(Default)]
struct DiffHeaderState {
    cur_path: Option<String>,
    git_dest: GitDest,
    in_diff_git: bool,
    is_deleted: bool,
    in_binary_patch: bool,
}

impl DiffHeaderState {
    fn reset(&mut self, in_diff_git: bool) {
        self.cur_path = None;
        self.git_dest = GitDest::None;
        self.in_diff_git = in_diff_git;
        self.is_deleted = false;
        self.in_binary_patch = false;
    }
}

fn parse_diff_hunks(diff_text: &str) -> Result<(Vec<String>, Vec<DiffFile>), GuardError> {
    let mut changed_files =
        parse_unified_diff(diff_text).map_err(|e| GuardError::MalformedDiff(e.to_string()))?;
    let mut files = Vec::new();
    let mut hdr = DiffHeaderState::default();
    let mut cur_hunk: Option<DiffHunk> = None;
    let (mut old_rem, mut new_rem) = (0usize, 0usize);
    let mut changed_dirty = false;

    for line in split_diff_lines(diff_text) {
        if old_rem > 0 || new_rem > 0 {
            if let Some(h) = cur_hunk.as_mut() {
                push_hunk_line(h, line, &mut old_rem, &mut new_rem);
            }
            if old_rem == 0 && new_rem == 0 {
                flush_hunk(&mut files, hdr.cur_path.as_deref(), cur_hunk.take());
            }
            continue;
        }
        if hdr.in_binary_patch {
            if !starts_next_diff_section(line) {
                continue;
            }
            hdr.reset(false);
        }
        if let Some((old_s, old_c, new_s, new_c)) = parse_hunk_hdr(line) {
            flush_hunk(&mut files, hdr.cur_path.as_deref(), cur_hunk.take());
            if hdr.cur_path.is_some() {
                cur_hunk = Some(DiffHunk {
                    old_start: old_s,
                    new_start: new_s,
                    old_lines: Vec::new(),
                    new_lines: Vec::new(),
                    new_is_added: Vec::new(),
                    added_lines: Vec::new(),
                });
                old_rem = old_c;
                new_rem = new_c;
            }
        } else if let Some(rest) = line.strip_prefix("diff --git ") {
            flush_hunk(&mut files, hdr.cur_path.as_deref(), cur_hunk.take());
            hdr.reset(true);
            hdr.git_dest = parse_diff_git_new_path(rest)?.map_or(GitDest::None, GitDest::Header);
        } else if line.starts_with("deleted file mode ") {
            hdr.is_deleted = true;
        } else if let Some(rest) = line
            .strip_prefix("rename to ")
            .or_else(|| line.strip_prefix("copy to "))
        {
            let decoded = decode_diff_path(rest.trim())?;
            hdr.git_dest =
                normalize_diff_rel_path(&decoded, false)?.map_or(GitDest::None, GitDest::Explicit);
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            flush_hunk(&mut files, hdr.cur_path.as_deref(), cur_hunk.take());
            let decoded = decode_diff_path(rest.split('\t').next().unwrap_or(rest).trim())?;
            hdr.cur_path = normalize_diff_rel_path(&decoded, true)?;
        } else if line == "Binary files differ" {
            return Err(GuardError::MalformedDiff(
                "combined binary diff without paths cannot be inspected offline".to_owned(),
            ));
        } else if let Some(rest) = line
            .strip_prefix("Binary files ")
            .and_then(|s| s.strip_suffix(" differ"))
        {
            flush_hunk(&mut files, hdr.cur_path.as_deref(), cur_hunk.take());
            if let Some(path) = resolve_binary_diff_path(rest, &hdr)? {
                mark_binary_file(&mut files, &mut changed_files, &mut changed_dirty, &path);
            }
        } else if line == "GIT binary patch" {
            flush_hunk(&mut files, hdr.cur_path.as_deref(), cur_hunk.take());
            hdr.in_binary_patch = true;
            if !hdr.is_deleted {
                let path = hdr
                    .cur_path
                    .as_deref()
                    .or_else(|| hdr.git_dest.as_deref())
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        GuardError::MalformedDiff("binary patch missing file header".to_owned())
                    })?;
                mark_binary_file(&mut files, &mut changed_files, &mut changed_dirty, &path);
            }
        }
    }
    flush_hunk(&mut files, hdr.cur_path.as_deref(), cur_hunk.take());
    if changed_dirty {
        changed_files.sort();
        changed_files.dedup();
    }
    Ok((changed_files, files))
}

fn starts_next_diff_section(line: &str) -> bool {
    line.starts_with("diff --git ")
        || line.starts_with("diff --cc ")
        || line.starts_with("diff --combined ")
        || line.starts_with("--- ")
        || line.starts_with("Binary files ")
}

fn push_hunk_line(h: &mut DiffHunk, line: &str, old_rem: &mut usize, new_rem: &mut usize) {
    if let Some(s) = line.strip_prefix('+') {
        h.new_lines.push(s.to_owned());
        h.new_is_added.push(true);
        h.added_lines.push(s.to_owned());
        *new_rem = new_rem.saturating_sub(1);
    } else if let Some(s) = line.strip_prefix('-') {
        h.old_lines.push(s.to_owned());
        *old_rem = old_rem.saturating_sub(1);
    } else if line.starts_with(' ') || line.is_empty() {
        let s = line.strip_prefix(' ').unwrap_or("");
        h.old_lines.push(s.to_owned());
        h.new_lines.push(s.to_owned());
        h.new_is_added.push(false);
        *old_rem = old_rem.saturating_sub(1);
        *new_rem = new_rem.saturating_sub(1);
    }
}

fn normalize_diff_rel_path(decoded: &str, strip_ab: bool) -> Result<Option<String>, GuardError> {
    if decoded == "/dev/null" {
        return Ok(None);
    }
    let rel = if strip_ab {
        decoded
            .strip_prefix("b/")
            .or_else(|| decoded.strip_prefix("a/"))
            .unwrap_or(decoded)
    } else {
        decoded
    };
    validate_changed_path(rel)
        .map(Some)
        .map_err(|e| GuardError::UnsafePath(e.to_string()))
}

fn scan_quoted_token(input: &str) -> Result<(&str, &str), GuardError> {
    let bytes = input.as_bytes();
    if bytes.first() != Some(&b'"') {
        return Err(GuardError::MalformedDiff(
            "expected quoted diff path".to_owned(),
        ));
    }
    let mut i = 1usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i = i.saturating_add(2),
            b'"' => {
                let (Some(tok), Some(tail)) = (input.get(..=i), input.get(i + 1..)) else {
                    return Err(GuardError::MalformedDiff(
                        "invalid UTF-8 boundary in quoted diff path".to_owned(),
                    ));
                };
                return Ok((tok, tail));
            }
            _ => i += 1,
        }
    }
    Err(GuardError::MalformedDiff(
        "unterminated quote in diff path".to_owned(),
    ))
}

fn split_unquoted_pair<'a>(text: &'a str, sep: &str) -> Option<(&'a str, &'a str)> {
    let prefix = sep.strip_suffix("b/")?;
    let candidates: Vec<usize> = text.match_indices(sep).map(|(idx, _)| idx).collect();
    if candidates.len() == 1 {
        let idx = candidates[0];
        return Some((text.get(..idx)?, text.get(idx + prefix.len()..)?));
    }
    for idx in candidates {
        let old_tok = text.get(..idx)?;
        let new_tok = text.get(idx + prefix.len()..)?;
        let old_rel = old_tok.strip_prefix("a/").unwrap_or(old_tok);
        let new_rel = new_tok.strip_prefix("b/").unwrap_or(new_tok);
        if old_rel == new_rel {
            return Some((old_tok, new_tok));
        }
    }
    None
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

fn parse_diff_git_new_path(rest: &str) -> Result<Option<String>, GuardError> {
    let trimmed = rest.trim_start();
    let new_raw = if trimmed.starts_with('"') {
        let (_, tail) = scan_quoted_token(trimmed)?;
        tail.trim_start()
    } else if let Some(q) = trimmed.find(" \"") {
        trimmed.get(q + 1..).unwrap_or("")
    } else if let Some((_, new_tok)) = split_unquoted_pair(trimmed, " b/") {
        new_tok
    } else if let Some(same) = split_identical_halves(trimmed, " ") {
        same
    } else {
        return Ok(None);
    };
    let decoded = decode_diff_path(new_raw.trim())?;
    normalize_diff_rel_path(&decoded, true)
}

fn resolve_binary_diff_path(
    rest: &str,
    hdr: &DiffHeaderState,
) -> Result<Option<String>, GuardError> {
    // Check `/dev/null` on the old side first so a new file ending in ` and /dev/null`
    // is never mistaken for a deletion.
    if let Some(after_null) = rest.strip_prefix("/dev/null and ") {
        let decoded = decode_diff_path(after_null.trim())?;
        return normalize_diff_rel_path(&decoded, true);
    }
    if (hdr.is_deleted || !hdr.in_diff_git) && rest.ends_with(" and /dev/null") {
        return Ok(None);
    }
    if let Some(dest) = hdr.git_dest.explicit() {
        return Ok(Some(dest.to_owned()));
    }
    let new_raw = if rest.starts_with('"') {
        let (_, tail) = scan_quoted_token(rest)?;
        tail.strip_prefix(" and ")
            .ok_or_else(|| GuardError::MalformedDiff("malformed binary diff header".to_owned()))?
    } else if let Some(idx) = rest.find(" and \"") {
        rest.get(idx + " and ".len()..).unwrap_or("")
    } else if let Some((_, new_tok)) = split_unquoted_pair(rest, " and b/") {
        new_tok
    } else if let Some(same) = split_identical_halves(rest, " and ") {
        same
    } else if let Some(fallback) = hdr.git_dest.as_deref() {
        return Ok(Some(fallback.to_owned()));
    } else {
        return Err(GuardError::MalformedDiff(
            "ambiguous or malformed binary diff header".to_owned(),
        ));
    };
    let decoded = decode_diff_path(new_raw.trim())?;
    normalize_diff_rel_path(&decoded, true)
}

fn mark_binary_file(
    files: &mut Vec<DiffFile>,
    changed_files: &mut Vec<String>,
    changed_dirty: &mut bool,
    path: &str,
) {
    if let Some(existing) = files.iter_mut().find(|f| f.path == path) {
        existing.is_binary = true;
    } else {
        files.push(DiffFile {
            path: path.to_owned(),
            hunks: Vec::new(),
            is_binary: true,
        });
    }
    if !changed_files.iter().any(|p| p == path) {
        changed_files.push(path.to_owned());
        *changed_dirty = true;
    }
}

fn decode_diff_path(raw: &str) -> Result<String, GuardError> {
    let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return Ok(raw.to_owned());
    };
    let (bytes, mut out, mut i) = (inner.as_bytes(), Vec::new(), 0usize);
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let &esc = bytes
                .get(i + 1)
                .ok_or_else(|| GuardError::MalformedDiff("unterminated escape".to_owned()))?;
            if (b'0'..=b'7').contains(&esc) {
                let (Some(&d2), Some(&d3)) = (bytes.get(i + 2), bytes.get(i + 3)) else {
                    return Err(GuardError::MalformedDiff(
                        "truncated octal escape".to_owned(),
                    ));
                };
                if !(b'0'..=b'7').contains(&d2) || !(b'0'..=b'7').contains(&d3) {
                    return Err(GuardError::MalformedDiff("invalid octal escape".to_owned()));
                }
                let v = u16::from(esc.saturating_sub(b'0')) * 64
                    + u16::from(d2.saturating_sub(b'0')) * 8
                    + u16::from(d3.saturating_sub(b'0'));
                out.push(
                    u8::try_from(v)
                        .map_err(|_| GuardError::MalformedDiff("octal out of range".to_owned()))?,
                );
                i += 4;
                continue;
            }
            out.push(match esc {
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
            });
            i += 2;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| GuardError::MalformedDiff("invalid UTF-8 path".to_owned()))
}

fn flush_hunk(files: &mut Vec<DiffFile>, path: Option<&str>, hunk: Option<DiffHunk>) {
    let (Some(p), Some(h)) = (path, hunk) else {
        return;
    };
    if let Some(existing) = files.iter_mut().find(|f| f.path == p) {
        existing.hunks.push(h);
    } else {
        files.push(DiffFile {
            path: p.to_owned(),
            hunks: vec![h],
            is_binary: false,
        });
    }
}

fn parse_hunk_hdr(line: &str) -> Option<(usize, usize, usize, usize)> {
    let rest = line.strip_prefix("@@ -")?;
    let (old_p, new_p) = rest.get(..rest.find(" @@")?)?.split_once(" +")?;
    let parse_r = |p: &str| -> Option<(usize, usize)> {
        match p.split_once(',') {
            Some((s, c)) => Some((s.parse().ok()?, c.parse().ok()?)),
            None => Some((p.parse().ok()?, 1)),
        }
    };
    let (old_s, old_c) = parse_r(old_p)?;
    let (new_s, new_c) = parse_r(new_p)?;
    Some((old_s, old_c, new_s, new_c))
}

fn read_repo_file_lines(repo_root: &Path, rel_path: &str) -> Option<Vec<String>> {
    let norm_root = normalize_no_traversal(repo_root).ok()?;
    let canon_root = fs::canonicalize(&norm_root).ok()?;
    let rel = normalize_no_traversal(Path::new(rel_path)).ok()?;
    let mut full = canon_root.clone();
    for component in rel.components() {
        let Component::Normal(name) = component else {
            return None;
        };
        full.push(name);
        if fs::symlink_metadata(&full).ok()?.is_symlink() {
            return None;
        }
    }
    reject_symlink_or_non_file(&full, "repo file").ok()?;
    let canon_full = fs::canonicalize(&full).ok()?;
    if !canon_full.starts_with(&canon_root) {
        return None;
    }
    let bytes = read_file_bounded(&full, crate::pr_check::MAX_DIFF_BYTES).ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    Some(
        split_diff_lines(text)
            .into_iter()
            .map(str::to_owned)
            .collect(),
    )
}

fn slice_matches_lines(file_lines: &[String], start_1based: usize, expected: &[String]) -> bool {
    if expected.is_empty() {
        return start_1based <= file_lines.len();
    }
    let Some(start) = start_1based.checked_sub(1) else {
        return false;
    };
    let Some(end) = start.checked_add(expected.len()) else {
        return false;
    };
    file_lines.get(start..end) == Some(expected)
}

fn apply_hunks(base: &[String], hunks: &[DiffHunk], reverse: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    for h in hunks {
        let (src_start, src_lines, dst_lines) = if reverse {
            (h.new_start, &h.new_lines, &h.old_lines)
        } else {
            (h.old_start, &h.old_lines, &h.new_lines)
        };
        let pos = if src_lines.is_empty() {
            src_start.min(base.len())
        } else {
            src_start.saturating_sub(1).min(base.len())
        };
        if pos > cursor {
            out.extend_from_slice(&base[cursor..pos]);
        }
        out.extend_from_slice(dst_lines);
        cursor = pos.saturating_add(src_lines.len()).min(base.len());
    }
    if cursor < base.len() {
        out.extend_from_slice(&base[cursor..]);
    }
    out
}

#[derive(Default)]
struct HunkStates {
    old: LexState,
    new: LexState,
    conflicting: bool,
}

fn prefix_state(lines: &[String], start: usize, empty: bool, lang: GuardLanguage) -> LexState {
    // A zero-length range names the line before the insertion point.
    let len = if empty {
        start
    } else {
        start.saturating_sub(1)
    };
    let mut prefix = lines[..len.min(lines.len())].join("\n");
    prefix.push('\n');
    lex_code_from_state(&prefix, lang, false, LexState::default()).end_state
}

fn compute_hunk_states(
    file: &DiffFile,
    lang: GuardLanguage,
    repo_root: Option<&Path>,
) -> Option<Vec<HunkStates>> {
    if !lang.is_syntax_aware() {
        return None;
    }
    let root = repo_root?;
    let file_lines = read_repo_file_lines(root, &file.path)?;
    let pre_ok = file
        .hunks
        .iter()
        .all(|h| slice_matches_lines(&file_lines, h.old_start, &h.old_lines));
    let post_ok = file
        .hunks
        .iter()
        .all(|h| slice_matches_lines(&file_lines, h.new_start, &h.new_lines));
    if !pre_ok && !post_ok {
        return None;
    }

    // Empty ranges establish bounds, but only nonempty lines identify a checkout.
    let compare_both = pre_ok
        && post_ok
        && file.hunks.iter().any(|h| !h.old_lines.is_empty())
        && file.hunks.iter().any(|h| !h.new_lines.is_empty());
    let reconstructed = apply_hunks(&file_lines, &file.hunks, post_ok);
    let (old_full, new_full) = if post_ok {
        (&reconstructed, &file_lines)
    } else {
        (&file_lines, &reconstructed)
    };
    let alternate = compare_both.then(|| apply_hunks(&file_lines, &file.hunks, false));
    let mut states = Vec::with_capacity(file.hunks.len());
    for h in &file.hunks {
        let old_prefix =
            |lines: &[String]| prefix_state(lines, h.old_start, h.old_lines.is_empty(), lang);
        let new_prefix =
            |lines: &[String]| prefix_state(lines, h.new_start, h.new_lines.is_empty(), lang);
        let old = old_prefix(old_full);
        let new = new_prefix(new_full);
        let conflicting = alternate
            .as_ref()
            .is_some_and(|patched| old != old_prefix(&file_lines) || new != new_prefix(patched));
        states.push(HunkStates {
            old,
            new,
            conflicting,
        });
    }
    Some(states)
}

fn conditions_match(
    conditions: &[GuardCondition],
    lang: GuardLanguage,
    changed: &[String],
    tokens: &[Token],
) -> bool {
    conditions.iter().all(|c| match c {
        GuardCondition::AlsoContains { pattern } => {
            let c_toks = lex_code_from_state(pattern, lang, false, LexState::default()).tokens;
            !match_positions(tokens, &c_toks).is_empty()
        }
        GuardCondition::UnlessContains { pattern } => {
            let c_toks = lex_code_from_state(pattern, lang, false, LexState::default()).tokens;
            match_positions(tokens, &c_toks).is_empty()
        }
        GuardCondition::RequiredPath { glob } => changed.iter().any(|p| glob_matches(glob, p)),
    })
}

fn binary_diff_finding(guard: &Guard, path: &str, changed: &[String]) -> Option<GuardFinding> {
    let required_paths_ok = guard.conditions.iter().all(|c| match c {
        GuardCondition::RequiredPath { glob } => changed.iter().any(|p| glob_matches(glob, p)),
        GuardCondition::AlsoContains { .. } | GuardCondition::UnlessContains { .. } => true,
    });
    required_paths_ok.then(|| GuardFinding {
        guard_id: guard.id.as_str().to_owned(),
        note_id: guard.note_id.as_str().to_owned(),
        mode: guard.mode,
        path: path.to_owned(),
        line: 0,
        match_kind: "binary_diff",
        reason: sanitize_single_line_capped(
            &format!("binary diff cannot be inspected offline: {}", guard.reason),
            240,
        ),
        evidence: sanitize_single_line_capped(&guard.evidence, 240),
    })
}

fn evaluate_guard(
    guard: &Guard,
    changed: &[String],
    files: &[DiffFile],
    include_hashes: bool,
    repo_root: Option<&Path>,
    check_ambiguity: bool,
) -> Vec<GuardFinding> {
    let mut findings = Vec::new();
    for file in files {
        if !guard.paths.iter().any(|g| glob_matches(g, &file.path)) {
            continue;
        }
        if file.is_binary {
            if let Some(finding) = binary_diff_finding(guard, &file.path, changed) {
                findings.push(finding);
            }
        }
        let lang = guard.language.resolve(&file.path);
        let pat_toks = lex_code_from_state(&guard.pattern, lang, false, LexState::default()).tokens;
        let hunk_states = compute_hunk_states(file, lang, repo_root);
        let has_context = hunk_states.is_some();

        let mut hunk_states = hunk_states.into_iter().flatten();
        for hunk in &file.hunks {
            let states = hunk_states.next().unwrap_or_default();
            let check_added = !has_context || states.new.is_unclosed();
            let old_lex = lex_code_from_state(&hunk.old_lines.join("\n"), lang, false, states.old);
            let new_lex = lex_code_from_state(&hunk.new_lines.join("\n"), lang, false, states.new);
            let old_hits = match_positions(&old_lex.tokens, &pat_toks);
            let new_hits = match_positions(&new_lex.tokens, &pat_toks);
            let old_conds_ok = conditions_match(&guard.conditions, lang, changed, &old_lex.tokens);
            let new_conds_ok = conditions_match(&guard.conditions, lang, changed, &new_lex.tokens);
            let pattern_increased = new_hits.len() > old_hits.len() && new_conds_ok;
            let condition_regressed = !new_hits.is_empty() && new_conds_ok && !old_conds_ok;
            let pattern_triggered = pattern_increased || condition_regressed;
            let pat_hit = pattern_triggered && !states.conflicting;
            let hash_hit = include_hashes
                && !guard.reverted_hunk_hashes.is_empty()
                && hash_normalized_code_lines(&hunk.added_lines.join("\n"), lang)
                    .is_some_and(|d| guard.reverted_hunk_hashes.contains(&d));
            let (kind, mode) = match (pat_hit, hash_hit) {
                (true, true) => ("pattern+reverted_hunk", guard.mode),
                (true, false) => ("pattern", guard.mode),
                (false, true) => ("reverted_hunk", guard.mode),
                (false, false) => {
                    if !check_ambiguity || !lang.is_syntax_aware() {
                        continue;
                    }
                    let uncertain_boundary = !has_context
                        && (new_lex.end_state.is_unclosed()
                            || old_lex.end_state.is_unclosed()
                            || new_lex.unmatched_block_close);
                    let fresh_hit = check_added
                        && new_hits.is_empty()
                        && hunk.added_pattern_matches(lang, &pat_toks);
                    let disputed_hit = states.conflicting && pattern_triggered;
                    let raw_hit = (states.conflicting || uncertain_boundary)
                        && raw_pattern_increased(hunk, &guard.pattern);
                    if !(fresh_hit || disputed_hit || raw_hit) {
                        continue;
                    }
                    ("ambiguous_lex_state", GuardMode::Warn)
                }
            };
            let line = if pat_hit {
                hunk.pattern_line(&new_hits, old_hits.len(), &new_lex.token_lines)
            } else {
                hunk.new_is_added
                    .iter()
                    .position(|&a| a)
                    .map_or(hunk.new_start, |off| hunk.new_start.saturating_add(off))
            };
            let reason = if kind == "ambiguous_lex_state" {
                format!(
                    "ambiguous multiline string or comment boundary: {}",
                    guard.reason
                )
            } else {
                guard.reason.clone()
            };
            findings.push(GuardFinding {
                guard_id: guard.id.as_str().to_owned(),
                note_id: guard.note_id.as_str().to_owned(),
                mode,
                path: file.path.clone(),
                line,
                match_kind: kind,
                reason: sanitize_single_line_capped(&reason, 240),
                evidence: sanitize_single_line_capped(&guard.evidence, 240),
            });
        }
    }
    findings
}

fn raw_pattern_increased(hunk: &DiffHunk, pattern: &str) -> bool {
    let raw_tokens =
        |s: &str| lex_code_from_state(s, GuardLanguage::Text, false, LexState::default()).tokens;
    let pat = raw_tokens(pattern);
    let count = |lines: &[String]| match_positions(&raw_tokens(&lines.join("\n")), &pat).len();
    count(&hunk.new_lines) > count(&hunk.old_lines)
}

/// Evaluate all loaded guards against a unified diff offline without repo context.
///
/// # Errors
///
/// Returns [`GuardError`] if the diff contains malformed headers or unsafe paths.
pub fn check_diff_with_guards(
    guards: &[Guard],
    corrupt_files: Vec<CorruptGuard>,
    diff_text: &str,
) -> Result<GuardCheckReport, GuardError> {
    check_diff_with_guards_in_repo(guards, corrupt_files, diff_text, None)
}

/// Evaluate all loaded guards against a unified diff offline, optionally reading
/// full files from `repo_root` to resolve exact starting lexer state for hunks.
///
/// # Errors
///
/// Returns [`GuardError`] if the diff contains malformed headers or unsafe paths.
pub fn check_diff_with_guards_in_repo(
    guards: &[Guard],
    corrupt_files: Vec<CorruptGuard>,
    diff_text: &str,
    repo_root: Option<&Path>,
) -> Result<GuardCheckReport, GuardError> {
    let (changed_files, files) = parse_diff_hunks(diff_text)?;
    let findings: Vec<GuardFinding> = guards
        .iter()
        .flat_map(|g| evaluate_guard(g, &changed_files, &files, true, repo_root, true))
        .collect();
    let warn_count = findings
        .iter()
        .filter(|f| f.mode == GuardMode::Warn)
        .count();
    let block_count = findings
        .iter()
        .filter(|f| f.mode == GuardMode::Block)
        .count();
    Ok(GuardCheckReport {
        changed_files,
        guard_count: guards.len(),
        findings,
        warn_count,
        block_count,
        corrupt_files,
    })
}

/// Run the full admission gate against `guard` across every distinct language
/// resolved from `guard.paths`, with `other_guards` for the guard-off control run.
#[must_use]
pub fn run_admission_gate(guard: &Guard, other_guards: &[Guard]) -> AdmissionReport {
    let samples = match sample_paths_for_guard(guard) {
        Ok(list) => list,
        Err(err) => {
            return AdmissionReport {
                guard_id: guard.id.as_str().to_owned(),
                note_id: guard.note_id.as_str().to_owned(),
                passed: false,
                checks: vec![AdmissionCheck {
                    name: "paths_language",
                    passed: false,
                    detail: err.to_string(),
                }],
            };
        }
    };
    let multi = samples.len() > 1;
    let mut checks = Vec::new();
    for (lang, sample_path) in samples {
        let suffix = if multi {
            format!(" ({})", lang.as_str())
        } else {
            String::new()
        };
        checks.extend(run_admission_for_lang(
            guard,
            other_guards,
            lang,
            &sample_path,
            &suffix,
        ));
    }

    let passed = checks.iter().all(|c| c.passed);
    AdmissionReport {
        guard_id: guard.id.as_str().to_owned(),
        note_id: guard.note_id.as_str().to_owned(),
        passed,
        checks,
    }
}

fn run_admission_for_lang(
    guard: &Guard,
    other_guards: &[Guard],
    lang: GuardLanguage,
    sample_path: &str,
    suffix: &str,
) -> Vec<AdmissionCheck> {
    if let Err(err) = validate_pattern_for_lang("pattern", &guard.pattern, lang) {
        return vec![AdmissionCheck {
            name: "pattern",
            passed: false,
            detail: format!("{err}{suffix}"),
        }];
    }
    let bad_diff = example_to_diff(&guard.bad_example, sample_path);
    let mut bad_chk = check_example(guard, lang, "bad_example", &bad_diff, false);
    bad_chk.detail.push_str(suffix);
    let mut var_chk = check_example(
        guard,
        lang,
        "bad_variant",
        &example_to_diff(&guard.bad_variant, sample_path),
        false,
    );
    var_chk.detail.push_str(suffix);
    let mut checks = vec![
        bad_chk,
        var_chk,
        check_safe_examples(guard, sample_path, suffix),
    ];

    let other_hits: Vec<String> = parse_diff_hunks(&bad_diff)
        .map(|(cf, files)| {
            other_guards
                .iter()
                .filter(|o| {
                    o.id != guard.id
                        && !evaluate_guard(o, &cf, &files, true, None, false).is_empty()
                })
                .map(|o| o.id.as_str().to_owned())
                .collect()
        })
        .unwrap_or_default();
    checks.push(AdmissionCheck {
        name: "guard_off_control",
        passed: other_hits.is_empty(),
        detail: if other_hits.is_empty() {
            format!("no other loaded guard flagged bad_example{suffix}")
        } else {
            format!(
                "already flagged without this guard by: {}{suffix}",
                other_hits.join(", ")
            )
        },
    });

    if let Some(prefix) = lang.comment_prefix() {
        let commented_ok = parse_diff_hunks(&transform_added(&bad_diff, prefix, false)).is_ok_and(
            |(cf, files)| evaluate_guard(guard, &cf, &files, false, None, false).is_empty(),
        );
        let unmasked_ok =
            parse_diff_hunks(&transform_added(&bad_diff, prefix, true)).is_ok_and(|(cf, files)| {
                !evaluate_guard(guard, &cf, &files, false, None, false).is_empty()
            });
        checks.push(AdmissionCheck {
            name: "comment_to_code",
            passed: commented_ok && unmasked_ok,
            detail: match (commented_ok, unmasked_ok) {
                (true, true) => {
                    format!("ignored commented code and caught uncommented code{suffix}")
                }
                (false, true) => format!("falsely flagged commented-out bad_example{suffix}"),
                (true, false) => format!("missed uncommented bad_example{suffix}"),
                (false, false) => format!("failed both commented and uncommented checks{suffix}"),
            },
        });
    }
    checks
}

fn check_safe_examples(guard: &Guard, sample_path: &str, suffix: &str) -> AdmissionCheck {
    if guard.safe_examples.is_empty() {
        return AdmissionCheck {
            name: "safe_examples",
            passed: false,
            detail: format!("must provide at least one safe_examples entry{suffix}"),
        };
    }
    let flagged: Vec<String> = guard
        .safe_examples
        .iter()
        .enumerate()
        .filter_map(|(i, ex)| {
            let d = example_to_diff(ex, sample_path);
            match parse_diff_hunks(&d) {
                Ok((cf, files))
                    if evaluate_guard(guard, &cf, &files, true, None, false).is_empty() =>
                {
                    None
                }
                Ok(_) => Some(format!("safe_examples[{i}]")),
                Err(e) => Some(format!("safe_examples[{i}] ({e})")),
            }
        })
        .collect();
    AdmissionCheck {
        name: "safe_examples",
        passed: flagged.is_empty(),
        detail: if flagged.is_empty() {
            format!(
                "allowed all {} safe example(s){suffix}",
                guard.safe_examples.len()
            )
        } else {
            format!("flagged safe example(s): {}{suffix}", flagged.join(", "))
        },
    }
}

fn check_example(
    guard: &Guard,
    lang: GuardLanguage,
    name: &'static str,
    diff: &str,
    include_hashes: bool,
) -> AdmissionCheck {
    match parse_diff_hunks(diff) {
        Ok((cf, files))
            if !evaluate_guard(guard, &cf, &files, include_hashes, None, false).is_empty() =>
        {
            AdmissionCheck {
                name,
                passed: true,
                detail: format!("caught {name}"),
            }
        }
        Ok((cf, files)) => {
            let matched_as_text = if lang.is_syntax_aware() {
                let mut text_guard = guard.clone();
                text_guard.language = GuardLanguage::Text;
                !evaluate_guard(&text_guard, &cf, &files, include_hashes, None, false).is_empty()
            } else {
                false
            };
            let detail = if matched_as_text {
                format!(
                    "did not flag {name} (pattern or condition only matched inside a string/template literal or comment in syntax-aware language {:?}; match code tokens outside literals or set language = \"text\")",
                    lang.as_str()
                )
            } else {
                format!("did not flag {name}")
            };
            AdmissionCheck {
                name,
                passed: false,
                detail,
            }
        }
        Err(e) => AdmissionCheck {
            name,
            passed: false,
            detail: format!("invalid {name} diff: {e}"),
        },
    }
}

fn sample_path_for_glob(raw: &str, explicit_lang: GuardLanguage) -> String {
    let mut segs: Vec<String> = raw
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s == "**" {
                "sub".to_owned()
            } else {
                s.replace('*', "sample")
            }
        })
        .collect();
    if segs.is_empty() {
        segs.push("sample".to_owned());
    }
    let has_ext = segs
        .last()
        .is_some_and(|l| Path::new(l).extension().is_some());
    if !has_ext && (raw.ends_with("**") || !raw.contains('*')) {
        segs.push(format!("sample.{}", explicit_lang.sample_ext()));
    }
    segs.join("/")
}

fn sample_paths_for_guard(guard: &Guard) -> Result<Vec<(GuardLanguage, String)>, GuardError> {
    if guard.language != GuardLanguage::Auto {
        let first = guard.paths.first().map_or("sample.txt", String::as_str);
        return Ok(vec![(
            guard.language,
            sample_path_for_glob(first, guard.language),
        )]);
    }
    let mut out: Vec<(GuardLanguage, String)> = Vec::new();
    for raw in &guard.paths {
        let last = raw.rsplit('/').next().unwrap_or(raw);
        let ext = Path::new(last)
            .extension()
            .and_then(std::ffi::OsStr::to_str)
            .unwrap_or("");
        if last == "**" || ext.is_empty() || ext.contains('*') {
            return Err(GuardError::InvalidField {
                field: "paths",
                reason: format!(
                    "path glob {:?} has no concrete file extension for language = \"auto\"; set an explicit language",
                    sanitize_or_redact_secret("path", raw, 160, "[redacted]")
                ),
            });
        }
        let sample = sample_path_for_glob(raw, GuardLanguage::Auto);
        let resolved = GuardLanguage::Auto.resolve(&sample);
        if !out.iter().any(|(l, _)| *l == resolved) {
            out.push((resolved, sample));
        }
    }
    Ok(out)
}

fn example_to_diff(example: &str, sample_path: &str) -> String {
    let lines = split_diff_lines(example);
    if lines.iter().any(|l| l.starts_with("@@ -")) && lines.iter().any(|l| l.starts_with("+++ ")) {
        return example.to_owned();
    }
    let norm = normalize_line_endings(example);
    let body_lines: Vec<&str> = norm.trim_end_matches('\n').split('\n').collect();
    let mut out = format!(
        "--- /dev/null\n+++ b/{sample_path}\n@@ -0,0 +1,{} @@\n",
        body_lines.len()
    );
    for line in body_lines {
        out.push('+');
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn transform_added(diff_text: &str, prefix: &str, unmask: bool) -> String {
    let Ok((_, files)) = parse_diff_hunks(diff_text) else {
        return String::new();
    };
    let mut out = String::new();
    for file in files {
        let _ = write!(out, "--- a/{}\n+++ b/{}\n", file.path, file.path);
        for hunk in file.hunks {
            let mut old_out: Vec<String> = hunk.old_lines.iter().map(|l| format!("-{l}")).collect();
            let mut new_out = Vec::new();
            for (line, &added) in hunk.new_lines.iter().zip(&hunk.new_is_added) {
                if added && unmask {
                    old_out.push(format!("-{prefix}{line}"));
                    new_out.push(format!("+{line}"));
                } else if !unmask {
                    new_out.push(format!("+{prefix}{line}"));
                } else {
                    new_out.push(format!("+{line}"));
                }
            }
            let (old_s, new_s) = (
                usize::from(!old_out.is_empty()),
                hunk.new_start.max(usize::from(!new_out.is_empty())),
            );
            let _ = writeln!(
                out,
                "@@ -{old_s},{} +{new_s},{} @@",
                old_out.len(),
                new_out.len()
            );
            for l in old_out.into_iter().chain(new_out) {
                out.push_str(&l);
                out.push('\n');
            }
        }
    }
    out
}

fn read_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, GuardError> {
    let mut buf = Vec::new();
    let limit = u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX);
    File::open(path)?.take(limit).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(GuardError::GuardTooLarge { max_bytes });
    }
    Ok(buf)
}

fn write_atomic_private(path: &Path, content: &[u8]) -> Result<(), GuardError> {
    let file_name = path
        .file_name()
        .ok_or_else(|| GuardError::UnsafePath(path.display().to_string()))?;
    let parent = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let pid = std::process::id();
    for _ in 0..32 {
        let seq = GUARD_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".{}.tmp.{pid}.{seq}", file_name.to_string_lossy()));
        match open_private_new(&tmp) {
            Ok(mut file) => {
                let res = file
                    .write_all(content)
                    .and_then(|()| file.sync_all())
                    .and_then(|()| {
                        drop(file);
                        fs::rename(&tmp, path)
                    });
                if let Err(err) = res {
                    let _ = fs::remove_file(&tmp);
                    return Err(GuardError::Io(err));
                }
                return Ok(());
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
            Err(err) => return Err(GuardError::Io(err)),
        }
    }
    Err(GuardError::Io(std::io::Error::new(
        ErrorKind::AlreadyExists,
        "failed to allocate unique temp file",
    )))
}

#[cfg(unix)]
fn open_private_new(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(err);
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_private_new(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}
