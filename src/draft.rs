#![forbid(unsafe_code)]

use std::fmt::{self, Write as _};
use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::hook_input::{parse_hook_json, read_bounded, HookInputError};
use crate::note::{
    is_safe_repo_relative_path, validate_keep_inputs, validate_quotes_for_source, CalendarDate,
    Evidence, Label, Note, NoteError, NoteHeader, NoteId, PinKind, PinTarget, Sharing, Source,
    SourceKind, Status, SymbolRef, MAX_NOTE_BYTES,
};
use crate::sanitize::sanitize_single_line_capped;
use crate::secrets::{format_findings_summary, scan_note, scan_text, Finding};
use crate::section::{
    extract_line_range, is_valid_sha256_hex, normalize_line_endings, parse_line_range, sha256_hex,
};
use crate::store::{write_atomic_private, NoteStore, ProjectLock, StoreError};
use crate::symbol::{detect_language, extract_symbol, extract_symbol_exact, SymbolError};
use crate::truth_check::{
    check_note, resolve_repo_file_checked, Audience, CheckOptions, Verdict, MAX_SOURCE_BYTES,
};

/// Current proposal envelope schema version.
pub const DRAFT_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted size of a single draft JSON payload or file (256 KiB).
pub const MAX_DRAFT_BYTES: usize = 262_144;

const DRAFT_LOCK_TIMEOUT: Duration = Duration::from_millis(500);
const DRAFT_ID_PREFIX: &str = "draft-";
const MAX_DRAFT_ID_LEN: usize = 64;
/// Maximum permitted character length for a draft dismissal reason.
pub const MAX_DISMISS_REASON_CHARS: usize = 500;

/// Action proposed by a staged draft envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalKind {
    NewNote,
    RefreshNote,
    RetireNote,
}

impl ProposalKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NewNote => "new_note",
            Self::RefreshNote => "refresh_note",
            Self::RetireNote => "retire_note",
        }
    }
}

/// Trust tier assigned to staged drafts.
///
/// Staged proposals are always untrusted until explicitly approved into
/// `notes/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    #[default]
    UntrustedDraft,
}

impl TrustTier {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UntrustedDraft => "untrusted_draft",
        }
    }
}

/// Lifecycle state of a draft in the private queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DraftStatus {
    #[default]
    Pending,
    Approved,
    Dismissed,
}

impl DraftStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Dismissed => "dismissed",
        }
    }
}

/// Validated draft identifier (`draft-[a-z0-9_-]{1,58}`, total length <= 64).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DraftId(String);

impl DraftId {
    /// Parse and validate a draft identifier as a safe single-component name.
    ///
    /// # Errors
    ///
    /// Returns [`DraftError::InvalidDraftId`] when the prefix, length, or
    /// character set is invalid. Secrets and personal details are redacted.
    pub fn parse(raw: &str) -> Result<Self, DraftError> {
        let valid_len = raw.len() > DRAFT_ID_PREFIX.len() && raw.len() <= MAX_DRAFT_ID_LEN;
        let suffix = raw.strip_prefix(DRAFT_ID_PREFIX).unwrap_or("");
        let valid_suffix = !suffix.is_empty()
            && suffix
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
        if !valid_len || !raw.starts_with(DRAFT_ID_PREFIX) || !valid_suffix {
            return Err(DraftError::InvalidDraftId(redact_if_sensitive(
                "draft_id", raw, 80,
            )));
        }
        Ok(Self(raw.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DraftId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for DraftId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for DraftId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(de::Error::custom)
    }
}

/// Origin metadata describing why a proposal was suggested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DraftProvenance {
    pub origin_type: String,
    pub origin_ref: String,
    pub why_non_obvious: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_commit: Option<String>,
}

/// Source anchor metadata preserved on a proposal envelope for later wiring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DraftAnchor {
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_hash_normalized: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_range: Option<String>,
}

/// Grounding evidence computed by running Passdown verification against the repo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DraftGrounding {
    pub verified: bool,
    pub verdict: String,
    pub pointers: Vec<String>,
    pub passdown_version: String,
    pub verified_at: CalendarDate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<String>,
}

/// Proposed note specification inside a [`ProposalEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DraftNoteSpec {
    pub id: String,
    pub label: Label,
    pub source: String,
    pub pin: String,
    #[serde(default)]
    pub extra_pins: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quote: Option<String>,
    pub body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<CalendarDate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger_phrase: Option<String>,
    #[serde(default)]
    pub not_read: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_note_id: Option<String>,
}

/// Stored unified `schema_version: 1` proposal envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalEnvelope {
    pub schema_version: u32,
    pub draft_id: String,
    pub proposal_kind: ProposalKind,
    pub trust_tier: TrustTier,
    pub status: DraftStatus,
    pub created_at_utc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triage_elapsed_s: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dismiss_reason: Option<String>,
    pub provenance: DraftProvenance,
    pub anchor: DraftAnchor,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grounding: Option<DraftGrounding>,
    pub note: DraftNoteSpec,
}

/// Caller-supplied proposal JSON accepted by `passdown draft add`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalInput {
    pub schema_version: u32,
    #[serde(default)]
    pub draft_id: Option<String>,
    pub proposal_kind: ProposalKind,
    #[serde(default)]
    pub trust_tier: TrustTier,
    #[serde(default)]
    pub status: Option<DraftStatus>,
    #[serde(default)]
    pub created_at_utc: Option<String>,
    #[serde(default)]
    pub triage_elapsed_s: Option<f64>,
    pub provenance: DraftProvenance,
    pub anchor: DraftAnchor,
    #[serde(default)]
    pub grounding: Option<DraftGrounding>,
    pub note: DraftNoteSpec,
}

/// Summary of a corrupt, sensitive, or unsafe file discovered while listing `drafts/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CorruptDraft {
    pub file_name: String,
    pub error: String,
}

/// Result of listing drafts from `<state-dir>/drafts/`.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct DraftListReport {
    pub drafts: Vec<ProposalEnvelope>,
    pub corrupt: Vec<CorruptDraft>,
}

/// Outcome of staging a proposal in the draft queue.
#[derive(Debug, Clone, PartialEq)]
pub enum StageOutcome {
    Staged(ProposalEnvelope),
    UpdatedPending(ProposalEnvelope),
    SkippedAlreadyTriaged(ProposalEnvelope),
}

/// Store mutation performed when approving a draft.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApproveAction {
    Saved,
    Replaced,
    Withdrawn,
}

impl ApproveAction {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Saved => "saved",
            Self::Replaced => "replaced",
            Self::Withdrawn => "withdrawn",
        }
    }
}

/// Outcome of approving a pending draft.
#[derive(Debug, Clone, PartialEq)]
pub struct ApproveOutcome {
    pub draft: ProposalEnvelope,
    pub applied_note_id: NoteId,
    pub action: ApproveAction,
}

/// Outcome of dismissing a draft.
#[derive(Debug, Clone, PartialEq)]
pub enum DismissOutcome {
    Dismissed(ProposalEnvelope),
    AlreadyDismissed(ProposalEnvelope),
}

/// Errors returned by draft queue operations.
#[derive(Debug, thiserror::Error)]
pub enum DraftError {
    #[error("draft I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("store error: {0}")]
    Store(#[from] StoreError),

    #[error("note error: {0}")]
    Note(#[from] NoteError),

    #[error("invalid draft id {0:?}; expected draft-[a-z0-9_-]{{1,58}}")]
    InvalidDraftId(String),

    #[error("draft {0:?} not found")]
    NotFound(String),

    #[error("draft payload exceeds maximum size of {max_bytes} bytes")]
    TooLarge { max_bytes: usize },

    #[error("invalid draft JSON: {0}")]
    InvalidJson(String),

    #[error("unsupported draft schema_version {0}; expected {DRAFT_SCHEMA_VERSION}")]
    UnsupportedSchemaVersion(u32),

    #[error("refused draft due to sensitive content: {0}")]
    SensitiveContent(String),

    #[error("unsafe draft path: {0}")]
    UnsafePath(String),

    #[error("draft validation failed: {0}")]
    Validation(String),

    #[error("draft grounding failed: {0}")]
    GroundingFailed(String),

    #[error("draft cannot be approved because source drifted: {0}")]
    DriftDetected(String),

    #[error("draft changed since it was displayed: {0}")]
    Conflict(String),

    #[error("invalid draft transition: {0}")]
    InvalidTransition(String),

    #[error("draft id mismatch: expected {expected:?}, found {found:?}")]
    IdMismatch { expected: String, found: String },
}

fn is_sensitive_diagnostic(field: &str, raw: &str) -> bool {
    if raw.contains("/home/") || raw.contains("/Users/") {
        return true;
    }
    if !scan_text(field, raw).is_empty()
        || !scan_text(field, raw.trim_start_matches('-')).is_empty()
    {
        return true;
    }
    raw.split(['=', ':', ',']).any(|part| {
        !part.is_empty()
            && (!scan_text(field, part).is_empty()
                || !scan_text(field, part.trim_start_matches('-')).is_empty())
    })
}

/// Return `"[redacted]"` if `raw` contains any secret, personal detail, or
/// home-path marker (including after stripping leading `-` or splitting on
/// `=`, `:`, `,`); otherwise return a sanitized single-line preview capped to
/// `max_chars`.
#[must_use]
pub fn redact_if_sensitive(field: &str, raw: &str, max_chars: usize) -> String {
    if is_sensitive_diagnostic(field, raw) {
        "[redacted]".to_owned()
    } else {
        sanitize_single_line_capped(raw, max_chars)
    }
}

/// Return the private draft queue directory (`<state-dir>/drafts`).
#[must_use]
pub fn drafts_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("drafts")
}

/// Compute deterministic `draft-<12 hex>` using unambiguous length-prefixed
/// fields including the effective target note ID for refresh/retire proposals.
#[must_use]
pub fn compute_draft_id(
    project_id: &str,
    proposal_kind: ProposalKind,
    note: &DraftNoteSpec,
) -> DraftId {
    let effective_target = match proposal_kind {
        ProposalKind::RefreshNote | ProposalKind::RetireNote => {
            note.target_note_id.as_deref().unwrap_or(&note.id)
        }
        ProposalKind::NewNote => "",
    };
    let mut seed = String::new();
    for part in [
        project_id,
        proposal_kind.as_str(),
        &note.id,
        effective_target,
        &note.source,
        note.quote.as_deref().unwrap_or(""),
    ] {
        let _ = write!(seed, "{}:{part}\0", part.len());
    }
    let digest = sha256_hex(seed.as_bytes());
    let short_hex = digest.get(..12).unwrap_or(&digest);
    DraftId(format!("{DRAFT_ID_PREFIX}{short_hex}"))
}

/// Parse raw draft JSON bytes into a [`ProposalInput`], rejecting oversized
/// payloads, invalid UTF-8, duplicate keys, trailing bytes, and unknown fields.
///
/// # Errors
///
/// Returns [`DraftError::TooLarge`] or [`DraftError::InvalidJson`] on failure.
pub fn parse_proposal_input(raw: &[u8]) -> Result<ProposalInput, DraftError> {
    parse_strict_json_struct(raw)
}

/// Parse raw draft JSON bytes into a [`ProposalEnvelope`], rejecting oversized
/// payloads, invalid UTF-8, duplicate keys, trailing bytes, and unknown fields.
///
/// # Errors
///
/// Returns [`DraftError::TooLarge`] or [`DraftError::InvalidJson`] on failure.
pub fn parse_proposal_envelope(raw: &[u8]) -> Result<ProposalEnvelope, DraftError> {
    parse_strict_json_struct(raw)
}

/// Validate, ground, and stage a draft proposal into `<state-dir>/drafts/`.
///
/// If a draft with the same `draft_id` already exists with status `approved` or
/// `dismissed`, it is left untouched and [`StageOutcome::SkippedAlreadyTriaged`]
/// is returned.
///
/// # Errors
///
/// Returns [`DraftError`] if schema validation, secret/PII scanning, symlink or
/// permission checks, grounding verification, destination conflict checks, or
/// atomic persistence fails.
pub fn stage_draft(
    repo_root: &Path,
    project_id: &str,
    store: &NoteStore,
    extra_dirs: &[PathBuf],
    raw_json: &[u8],
    today: CalendarDate,
) -> Result<StageOutcome, DraftError> {
    let input = parse_proposal_input(raw_json)?;
    if input.schema_version != DRAFT_SCHEMA_VERSION {
        return Err(DraftError::UnsupportedSchemaVersion(input.schema_version));
    }
    if matches!(
        input.status,
        Some(DraftStatus::Approved | DraftStatus::Dismissed)
    ) {
        return Err(DraftError::Validation(
            "newly staged drafts must have status \"pending\"".to_owned(),
        ));
    }
    let draft_id = match &input.draft_id {
        Some(raw) => DraftId::parse(raw)?,
        None => compute_draft_id(project_id, input.proposal_kind, &input.note),
    };
    let input_omitted_created_at = input.created_at_utc.is_none();
    let created_at_utc = match input.created_at_utc {
        Some(ts) => {
            validate_utc_rfc3339(&ts)?;
            ts
        }
        None => format_utc_rfc3339(current_unix_secs())?,
    };
    let envelope = ProposalEnvelope {
        schema_version: input.schema_version,
        draft_id: draft_id.as_str().to_owned(),
        proposal_kind: input.proposal_kind,
        trust_tier: input.trust_tier,
        status: DraftStatus::Pending,
        created_at_utc,
        triage_elapsed_s: input.triage_elapsed_s,
        dismiss_reason: None,
        provenance: input.provenance,
        anchor: input.anchor,
        grounding: input.grounding,
        note: input.note,
    };

    scan_envelope_fail_closed(&envelope)?;
    validate_envelope_static(&envelope)?;

    // Validate private directories BEFORE acquiring ProjectLock so `.passdown.lock`
    // can never be created through a symlinked state directory.
    let _ = ensure_safe_drafts_dir(store.state_dir(), false)?;
    ensure_safe_dir_if_exists(store.notes_dir(), "notes directory")?;

    let _lock = ProjectLock::acquire(store.state_dir(), DRAFT_LOCK_TIMEOUT)?;
    let Some(dir) = ensure_safe_drafts_dir(store.state_dir(), true)? else {
        return Err(DraftError::UnsafePath(
            "could not initialize drafts directory".to_owned(),
        ));
    };
    ensure_safe_dir_if_exists(store.notes_dir(), "notes directory")?;

    let path = draft_file_path(&dir, &draft_id);
    let existing = read_existing_draft_if_present(&path, &draft_id)?;
    if let Some(ref prev) = existing {
        if matches!(prev.status, DraftStatus::Approved | DraftStatus::Dismissed) {
            return Ok(StageOutcome::SkippedAlreadyTriaged(prev.clone()));
        }
    }

    let mut staged = envelope;
    if let Some(ref prev) = existing {
        if input_omitted_created_at {
            staged.created_at_utc.clone_from(&prev.created_at_utc);
        }
    }

    let grounding = match staged.proposal_kind {
        ProposalKind::NewNote => {
            let note = build_note_from_spec(repo_root, &staged.note, &staged.anchor, today, false)?;
            scan_constructed_note_fail_closed(&note)?;
            ensure_unused_destination(store, extra_dirs, &note.header.id)?;
            sync_staged_symbol_anchor(&mut staged.anchor, &note);
            verify_note_valid(&note, repo_root, today, false)?
        }
        ProposalKind::RefreshNote => {
            let note = build_note_from_spec(repo_root, &staged.note, &staged.anchor, today, false)?;
            scan_constructed_note_fail_closed(&note)?;
            let target_id = resolve_target_note_id(&staged.note)?;
            verify_refresh_target(store, extra_dirs, &target_id, &note.header.id)?;
            sync_staged_symbol_anchor(&mut staged.anchor, &note);
            verify_note_valid(&note, repo_root, today, false)?
        }
        ProposalKind::RetireNote => {
            let target_id = resolve_target_note_id(&staged.note)?;
            let target_note = verify_target_exists(store, extra_dirs, &target_id)?;
            let reason = build_retire_reason(&staged);
            scan_constructed_note_fail_closed(&build_retire_tombstone(&target_note, reason))?;
            ground_retire_target(&target_note, repo_root, today)
        }
    };
    staged.grounding = Some(grounding);
    // Scan the FINAL grounded envelope before persisting so derived pointers
    // from existing `--allow-personal` notes cannot leak into `drafts/`.
    scan_envelope_fail_closed(&staged)?;

    let bytes = serialize_draft_envelope(&staged)?;
    write_atomic_private(&path, &bytes)?;

    if existing.is_some() {
        Ok(StageOutcome::UpdatedPending(staged))
    } else {
        Ok(StageOutcome::Staged(staged))
    }
}

/// List drafts from `<state-dir>/drafts/`, optionally filtered by `status`.
///
/// Returns drafts sorted deterministically by `draft_id`, along with safe
/// redacted entries for any corrupt, sensitive, symlinked, or oversized files.
///
/// # Errors
///
/// Returns [`DraftError::UnsafePath`] if `state_dir` or `drafts/` is a symlink,
/// non-directory, or not owner-only (`0700` on Unix), or [`DraftError::Io`] if
/// directory reading fails.
pub fn list_drafts(
    state_dir: &Path,
    status_filter: Option<DraftStatus>,
) -> Result<DraftListReport, DraftError> {
    let Some(dir) = ensure_safe_drafts_dir(state_dir, false)? else {
        return Ok(DraftListReport::default());
    };
    let entries = match fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(DraftListReport::default()),
        Err(err) => return Err(DraftError::Io(err)),
    };

    let mut drafts = Vec::new();
    let mut corrupt = Vec::new();
    for entry_res in entries {
        let entry = entry_res?;
        let file_name = entry.file_name().to_string_lossy().into_owned();
        if file_name.starts_with('.') {
            continue;
        }
        let Some(stem) = file_name.strip_suffix(".json") else {
            continue;
        };
        let safe_name = if scan_text("file_name", &file_name).is_empty() {
            sanitize_single_line_capped(&file_name, 80)
        } else {
            "[redacted filename]".to_owned()
        };
        let expected_id = match DraftId::parse(stem) {
            Ok(id) => id,
            Err(err) => {
                corrupt.push(CorruptDraft {
                    file_name: safe_name,
                    error: safe_error_text(&err.to_string()),
                });
                continue;
            }
        };
        match read_draft_file_checked(&entry.path(), &expected_id) {
            Ok(draft) => {
                if status_filter.is_none_or(|want| draft.status == want) {
                    drafts.push(draft);
                }
            }
            Err(err) => {
                corrupt.push(CorruptDraft {
                    file_name: safe_name,
                    error: safe_error_text(&err.to_string()),
                });
            }
        }
    }

    drafts.sort_by(|a, b| a.draft_id.cmp(&b.draft_id));
    corrupt.sort_by(|a, b| a.file_name.cmp(&b.file_name));
    Ok(DraftListReport { drafts, corrupt })
}

/// Load and validate a single draft by `raw_id`.
///
/// # Errors
///
/// Returns [`DraftError`] if the ID is invalid, the draft is missing, the file
/// or directory is unsafe, contains sensitive content, or fails validation.
pub fn load_draft(state_dir: &Path, raw_id: &str) -> Result<ProposalEnvelope, DraftError> {
    let draft_id = DraftId::parse(raw_id)?;
    let Some(dir) = ensure_safe_drafts_dir(state_dir, false)? else {
        return Err(DraftError::NotFound(draft_id.as_str().to_owned()));
    };
    let path = draft_file_path(&dir, &draft_id);
    read_existing_draft_if_present(&path, &draft_id)?
        .ok_or_else(|| DraftError::NotFound(draft_id.as_str().to_owned()))
}

/// Re-verify a pending draft live against `repo_root`, pre-validate and size-check
/// the final `approved` envelope, apply it to `store`, and persist the draft
/// atomically under [`ProjectLock`] (rolling back the note change if updating
/// the draft file fails).
///
/// # Errors
///
/// Returns [`DraftError`] on validation, safety, drift, conflict, size,
/// transition, or I/O failure.
pub fn approve_draft(
    repo_root: &Path,
    store: &NoteStore,
    extra_dirs: &[PathBuf],
    raw_id: &str,
    today: CalendarDate,
) -> Result<ApproveOutcome, DraftError> {
    approve_draft_impl(repo_root, store, extra_dirs, raw_id, today, None)
}

/// Same as [`approve_draft`], but fails closed with [`DraftError::Conflict`]
/// under [`ProjectLock`] if the stored draft no longer matches `expected`.
///
/// # Errors
///
/// Returns [`DraftError`] on conflict, validation, safety, drift, size,
/// transition, or I/O failure.
pub fn approve_draft_expected(
    repo_root: &Path,
    store: &NoteStore,
    extra_dirs: &[PathBuf],
    raw_id: &str,
    today: CalendarDate,
    expected: &ProposalEnvelope,
) -> Result<ApproveOutcome, DraftError> {
    approve_draft_impl(repo_root, store, extra_dirs, raw_id, today, Some(expected))
}

fn approve_draft_impl(
    repo_root: &Path,
    store: &NoteStore,
    extra_dirs: &[PathBuf],
    raw_id: &str,
    today: CalendarDate,
    expected: Option<&ProposalEnvelope>,
) -> Result<ApproveOutcome, DraftError> {
    let draft_id = DraftId::parse(raw_id)?;
    let _ = ensure_safe_drafts_dir(store.state_dir(), false)?;
    ensure_safe_dir_if_exists(store.notes_dir(), "notes directory")?;

    let lock = ProjectLock::acquire(store.state_dir(), DRAFT_LOCK_TIMEOUT)?;
    let Some(dir) = ensure_safe_drafts_dir(store.state_dir(), false)? else {
        return Err(DraftError::NotFound(draft_id.as_str().to_owned()));
    };
    ensure_safe_dir_if_exists(store.notes_dir(), "notes directory")?;

    let path = draft_file_path(&dir, &draft_id);
    let draft = read_existing_draft_if_present(&path, &draft_id)?
        .ok_or_else(|| DraftError::NotFound(draft_id.as_str().to_owned()))?;
    ensure_matches_expected(&draft, expected)?;
    ensure_pending_for_approve(&draft)?;

    let plan = prepare_approve_plan(&draft, repo_root, store, extra_dirs, today)?;
    let mut approved_draft = draft;
    approved_draft.status = DraftStatus::Approved;
    approved_draft.grounding = Some(plan.grounding);

    // Scan and pre-serialize the FINAL approved envelope BEFORE mutating `notes/`
    // so sensitive derived pointers or `MAX_DRAFT_BYTES` growth fail cleanly.
    scan_envelope_fail_closed(&approved_draft)?;
    let approved_bytes = serialize_draft_envelope(&approved_draft)?;

    let prev = snapshot_note_file(
        &store
            .notes_dir()
            .join(format!("{}.md", plan.applied_note_id)),
    )?;
    match &plan.mutation {
        ApproveMutation::Save(note) => {
            store.save_note_locked(&lock, note)?;
        }
        ApproveMutation::Replace(note) => {
            store.replace_note_locked(&lock, note)?;
        }
        ApproveMutation::Withdraw(tombstone) => {
            store.write_tombstone_locked(&lock, tombstone)?;
        }
    }

    if let Err(err) = write_atomic_private(&path, &approved_bytes) {
        if let Err(rb_err) = restore_note_snapshot(&prev) {
            return Err(DraftError::Validation(format!(
                "failed to persist approved draft ({err}) and failed to roll back note ({rb_err})"
            )));
        }
        return Err(DraftError::Store(err));
    }

    Ok(ApproveOutcome {
        draft: approved_draft,
        applied_note_id: plan.applied_note_id,
        action: plan.action,
    })
}

/// Mark a pending draft as `dismissed` under [`ProjectLock`].
///
/// # Errors
///
/// Returns [`DraftError`] if the draft is missing, unsafe, sensitive, invalid,
/// or already `approved`.
pub fn dismiss_draft(state_dir: &Path, raw_id: &str) -> Result<DismissOutcome, DraftError> {
    dismiss_draft_with_reason(state_dir, raw_id, None)
}

/// Mark a pending draft as `dismissed` with an optional redacted reason under
/// [`ProjectLock`].
///
/// # Errors
///
/// Returns [`DraftError`] if `reason` is invalid or sensitive, or if the draft
/// is missing, unsafe, sensitive, invalid, already `approved`, or already
/// `dismissed` with a newly supplied `reason`.
pub fn dismiss_draft_with_reason(
    state_dir: &Path,
    raw_id: &str,
    reason: Option<&str>,
) -> Result<DismissOutcome, DraftError> {
    dismiss_draft_impl(state_dir, raw_id, None, reason)
}

/// Same as [`dismiss_draft`], but fails closed with [`DraftError::Conflict`]
/// under [`ProjectLock`] if the stored draft no longer matches `expected`.
///
/// # Errors
///
/// Returns [`DraftError`] on conflict, missing/unsafe/sensitive/invalid draft,
/// or invalid transition.
pub fn dismiss_draft_expected(
    state_dir: &Path,
    raw_id: &str,
    expected: &ProposalEnvelope,
) -> Result<DismissOutcome, DraftError> {
    dismiss_draft_expected_with_reason(state_dir, raw_id, expected, None)
}

/// Same as [`dismiss_draft_expected`], attaching an optional validated and
/// fail-closed scanned dismissal reason.
///
/// # Errors
///
/// Returns [`DraftError`] if `reason` is invalid or sensitive, on conflict, on
/// missing/unsafe/sensitive/invalid draft, or on invalid transition.
pub fn dismiss_draft_expected_with_reason(
    state_dir: &Path,
    raw_id: &str,
    expected: &ProposalEnvelope,
    reason: Option<&str>,
) -> Result<DismissOutcome, DraftError> {
    dismiss_draft_impl(state_dir, raw_id, Some(expected), reason)
}

fn normalize_dismiss_reason(raw: Option<&str>) -> Result<Option<String>, DraftError> {
    let Some(raw_text) = raw else {
        return Ok(None);
    };
    let trimmed = raw_text.trim();
    validate_single_line_field(trimmed, "dismiss_reason")?;
    if trimmed.chars().count() > MAX_DISMISS_REASON_CHARS {
        return Err(DraftError::Validation(format!(
            "dismiss_reason must be at most {MAX_DISMISS_REASON_CHARS} characters"
        )));
    }
    scan_text_fail_closed("dismiss_reason", trimmed)?;
    Ok(Some(trimmed.to_owned()))
}

fn dismiss_draft_impl(
    state_dir: &Path,
    raw_id: &str,
    expected: Option<&ProposalEnvelope>,
    reason: Option<&str>,
) -> Result<DismissOutcome, DraftError> {
    let draft_id = DraftId::parse(raw_id)?;
    let clean_reason = normalize_dismiss_reason(reason)?;
    let _ = ensure_safe_drafts_dir(state_dir, false)?;

    let _lock = ProjectLock::acquire(state_dir, DRAFT_LOCK_TIMEOUT)?;
    let Some(dir) = ensure_safe_drafts_dir(state_dir, false)? else {
        return Err(DraftError::NotFound(draft_id.as_str().to_owned()));
    };
    let path = draft_file_path(&dir, &draft_id);
    let mut draft = read_existing_draft_if_present(&path, &draft_id)?
        .ok_or_else(|| DraftError::NotFound(draft_id.as_str().to_owned()))?;
    ensure_matches_expected(&draft, expected)?;

    match draft.status {
        DraftStatus::Dismissed if clean_reason.is_some() => {
            Err(DraftError::InvalidTransition(format!(
                "draft {} is already dismissed; cannot attach or overwrite dismiss_reason",
                draft.draft_id
            )))
        }
        DraftStatus::Dismissed => Ok(DismissOutcome::AlreadyDismissed(draft)),
        DraftStatus::Approved => Err(DraftError::InvalidTransition(format!(
            "cannot dismiss approved draft {}",
            draft.draft_id
        ))),
        DraftStatus::Pending => {
            draft.status = DraftStatus::Dismissed;
            draft.dismiss_reason = clean_reason;
            let bytes = serialize_draft_envelope(&draft)?;
            write_atomic_private(&path, &bytes)?;
            Ok(DismissOutcome::Dismissed(draft))
        }
    }
}

fn ensure_matches_expected(
    current: &ProposalEnvelope,
    expected: Option<&ProposalEnvelope>,
) -> Result<(), DraftError> {
    if let Some(exp) = expected {
        if exp != current {
            return Err(DraftError::Conflict(format!(
                "draft {} changed on disk; re-run `passdown inbox` to review the latest version",
                current.draft_id
            )));
        }
    }
    Ok(())
}

enum ApproveMutation {
    Save(Note),
    Replace(Note),
    Withdraw(Note),
}

struct ApprovePlan {
    applied_note_id: NoteId,
    action: ApproveAction,
    grounding: DraftGrounding,
    mutation: ApproveMutation,
}

fn ensure_pending_for_approve(draft: &ProposalEnvelope) -> Result<(), DraftError> {
    match draft.status {
        DraftStatus::Pending => Ok(()),
        DraftStatus::Approved => Err(DraftError::InvalidTransition(format!(
            "draft {} is already approved",
            draft.draft_id
        ))),
        DraftStatus::Dismissed => Err(DraftError::InvalidTransition(format!(
            "cannot approve dismissed draft {}",
            draft.draft_id
        ))),
    }
}

fn prepare_approve_plan(
    draft: &ProposalEnvelope,
    repo_root: &Path,
    store: &NoteStore,
    extra_dirs: &[PathBuf],
    today: CalendarDate,
) -> Result<ApprovePlan, DraftError> {
    match draft.proposal_kind {
        ProposalKind::NewNote => {
            let note = build_note_from_spec(repo_root, &draft.note, &draft.anchor, today, true)?;
            scan_constructed_note_fail_closed(&note)?;
            let grounding = verify_note_valid(&note, repo_root, today, true)?;
            verify_source_hash_matches_staged(draft, &grounding)?;
            ensure_unused_destination(store, extra_dirs, &note.header.id)?;
            Ok(ApprovePlan {
                applied_note_id: note.header.id.clone(),
                action: ApproveAction::Saved,
                grounding,
                mutation: ApproveMutation::Save(note),
            })
        }
        ProposalKind::RefreshNote => {
            // Omitting `anchor.symbol` on a same-ID refresh intentionally clears any existing
            // `[sources.symbol]` anchor in favor of the refreshed quote anchor.
            let note = build_note_from_spec(repo_root, &draft.note, &draft.anchor, today, true)?;
            scan_constructed_note_fail_closed(&note)?;
            let grounding = verify_note_valid(&note, repo_root, today, true)?;
            verify_source_hash_matches_staged(draft, &grounding)?;
            let target_id = resolve_target_note_id(&draft.note)?;
            verify_refresh_target(store, extra_dirs, &target_id, &note.header.id)?;
            let (action, mutation) = if target_id == note.header.id {
                (ApproveAction::Replaced, ApproveMutation::Replace(note))
            } else {
                (ApproveAction::Saved, ApproveMutation::Save(note))
            };
            Ok(ApprovePlan {
                applied_note_id: match &mutation {
                    ApproveMutation::Save(n)
                    | ApproveMutation::Replace(n)
                    | ApproveMutation::Withdraw(n) => n.header.id.clone(),
                },
                action,
                grounding,
                mutation,
            })
        }
        ProposalKind::RetireNote => {
            let target_id = resolve_target_note_id(&draft.note)?;
            let target_note = verify_target_exists(store, extra_dirs, &target_id)?;
            let grounding = ground_retire_target(&target_note, repo_root, today);
            let reason = build_retire_reason(draft);
            let tombstone = build_retire_tombstone(&target_note, reason);
            scan_constructed_note_fail_closed(&tombstone)?;
            Ok(ApprovePlan {
                applied_note_id: target_id,
                action: ApproveAction::Withdrawn,
                grounding,
                mutation: ApproveMutation::Withdraw(tombstone),
            })
        }
    }
}

fn verify_source_hash_matches_staged(
    draft: &ProposalEnvelope,
    live_grounding: &DraftGrounding,
) -> Result<(), DraftError> {
    let expected = draft
        .grounding
        .as_ref()
        .and_then(|g| g.source_sha256.as_deref())
        .filter(|h| is_valid_sha256_hex(h))
        .ok_or_else(|| {
            DraftError::DriftDetected(
                "missing or invalid staged grounding.source_sha256; re-stage draft before approving"
                    .to_owned(),
            )
        })?;
    let actual = live_grounding.source_sha256.as_deref().ok_or_else(|| {
        DraftError::DriftDetected("live source file hash could not be computed".to_owned())
    })?;
    if actual != expected {
        return Err(DraftError::DriftDetected(
            "source file content changed since draft was staged".to_owned(),
        ));
    }
    Ok(())
}

fn build_retire_tombstone(target: &Note, reason: String) -> Note {
    let mut tombstone = target.clone();
    tombstone.header.status = Status::Withdrawn;
    tombstone.body.clear();
    tombstone.header.trigger_phrases.clear();
    tombstone.header.not_read.clear();
    for source in &mut tombstone.header.sources {
        source.quotes.clear();
        source.section = None;
        source.symbol = None;
    }
    tombstone.header.status_reason = crate::store::normalize_status_reason(Some(reason));
    tombstone
}

fn build_retire_reason(draft: &ProposalEnvelope) -> String {
    sanitize_single_line_capped(
        &format!(
            "retired via draft {}: {} ({})",
            draft.draft_id, draft.provenance.origin_type, draft.provenance.origin_ref
        ),
        240,
    )
}

struct SavedNoteState {
    bytes: Vec<u8>,
    #[cfg(unix)]
    permissions: fs::Permissions,
}

struct NoteFileSnapshot {
    path: PathBuf,
    state: Option<SavedNoteState>,
}

fn snapshot_note_file(path: &Path) -> Result<NoteFileSnapshot, DraftError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => Err(
            DraftError::UnsafePath("refusing symlinked or non-regular note file".to_owned()),
        ),
        Ok(meta) => {
            #[cfg(unix)]
            let permissions = meta.permissions();
            #[cfg(not(unix))]
            let _ = meta;
            let file = File::open(path)?;
            let bytes = read_bounded(file, MAX_NOTE_BYTES)
                .map_err(|err| DraftError::Io(std::io::Error::other(err.to_string())))?;
            Ok(NoteFileSnapshot {
                path: path.to_path_buf(),
                state: Some(SavedNoteState {
                    bytes,
                    #[cfg(unix)]
                    permissions,
                }),
            })
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(NoteFileSnapshot {
            path: path.to_path_buf(),
            state: None,
        }),
        Err(err) => Err(DraftError::Io(err)),
    }
}

fn restore_note_snapshot(snapshot: &NoteFileSnapshot) -> Result<(), DraftError> {
    match &snapshot.state {
        Some(old) => {
            write_atomic_private(&snapshot.path, &old.bytes)?;
            #[cfg(unix)]
            fs::set_permissions(&snapshot.path, old.permissions.clone())?;
            Ok(())
        }
        None => match fs::remove_file(&snapshot.path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(DraftError::Io(err)),
        },
    }
}

fn validate_envelope_static(env: &ProposalEnvelope) -> Result<(), DraftError> {
    if env.schema_version != DRAFT_SCHEMA_VERSION {
        return Err(DraftError::UnsupportedSchemaVersion(env.schema_version));
    }
    let _ = DraftId::parse(&env.draft_id)?;
    if let Some(elapsed) = env.triage_elapsed_s {
        if !elapsed.is_finite() || elapsed < 0.0 {
            return Err(DraftError::Validation(
                "triage_elapsed_s must be a non-negative finite number".to_owned(),
            ));
        }
    }
    validate_utc_rfc3339(&env.created_at_utc)?;
    if let Some(reason) = &env.dismiss_reason {
        if env.status != DraftStatus::Dismissed {
            return Err(DraftError::Validation(
                "dismiss_reason is only valid when status is \"dismissed\"".to_owned(),
            ));
        }
        validate_single_line_field(reason, "dismiss_reason")?;
        if reason.chars().count() > MAX_DISMISS_REASON_CHARS {
            return Err(DraftError::Validation(format!(
                "dismiss_reason must be at most {MAX_DISMISS_REASON_CHARS} characters"
            )));
        }
    }
    validate_single_line_field(&env.provenance.origin_type, "provenance.origin_type")?;
    validate_single_line_field(&env.provenance.origin_ref, "provenance.origin_ref")?;
    validate_text_field(
        &env.provenance.why_non_obvious,
        "provenance.why_non_obvious",
    )?;
    if let Some(actor) = &env.provenance.actor {
        validate_single_line_field(actor, "provenance.actor")?;
    }
    if let Some(commit) = &env.provenance.anchor_commit {
        validate_single_line_field(commit, "provenance.anchor_commit")?;
    }
    validate_single_line_field(&env.anchor.source, "anchor.source")?;
    if let Some(symbol) = &env.anchor.symbol {
        validate_single_line_field(symbol, "anchor.symbol")?;
    }
    if let Some(hash) = &env.anchor.symbol_hash_normalized {
        if env.anchor.symbol.is_none() {
            return Err(DraftError::Validation(
                "anchor.symbol_hash_normalized requires anchor.symbol".to_owned(),
            ));
        }
        if !is_valid_sha256_hex(hash) {
            return Err(DraftError::Validation(
                "anchor.symbol_hash_normalized must be 64 lowercase hex characters".to_owned(),
            ));
        }
    }
    if let Some(range) = &env.anchor.line_range {
        validate_single_line_field(range, "anchor.line_range")?;
        let _ = parse_line_range(range).map_err(|msg| {
            DraftError::Validation(format!(
                "invalid anchor.line_range {:?}: {msg}",
                redact_if_sensitive("anchor.line_range", range, 80)
            ))
        })?;
    }
    if let Some(hash) = env
        .grounding
        .as_ref()
        .and_then(|g| g.source_sha256.as_deref())
    {
        if !is_valid_sha256_hex(hash) {
            return Err(DraftError::Validation(
                "grounding.source_sha256 must be 64 lowercase hex characters".to_owned(),
            ));
        }
    }
    validate_note_spec_static(env.proposal_kind, &env.note, &env.anchor)
}

fn validate_note_spec_static(
    kind: ProposalKind,
    spec: &DraftNoteSpec,
    anchor: &DraftAnchor,
) -> Result<(), DraftError> {
    let _ = parse_note_id_redacted("note.id", &spec.id)?;
    if let Some(target_id) = &spec.target_note_id {
        let _ = parse_note_id_redacted("note.target_note_id", target_id)?;
    }
    if let Some(phrase) = &spec.trigger_phrase {
        if spec.label != Label::How {
            return Err(DraftError::Note(NoteError::TriggerPhraseNotHow));
        }
        validate_single_line_field(phrase, "note.trigger_phrase")?;
    }
    if !spec.not_read.is_empty() {
        if spec.label != Label::Map {
            return Err(DraftError::Note(NoteError::NotReadNotMap));
        }
        for entry in &spec.not_read {
            validate_single_line_field(entry, "note.not_read")?;
        }
    }

    if kind == ProposalKind::RetireNote {
        if anchor.symbol.is_some() || anchor.symbol_hash_normalized.is_some() {
            return Err(DraftError::Validation(
                "retire_note targets a note ID; omit anchor.symbol and anchor.symbol_hash_normalized"
                    .to_owned(),
            ));
        }
        if anchor.line_range.is_some() {
            return Err(DraftError::Validation(
                "retire_note targets a note ID; omit anchor.line_range".to_owned(),
            ));
        }
        if !spec.source.is_empty() {
            validate_single_line_field(&spec.source, "note.source")?;
        }
        if !spec.pin.is_empty() {
            validate_single_line_field(&spec.pin, "note.pin")?;
        }
        for pin in &spec.extra_pins {
            validate_single_line_field(pin, "note.extra_pins")?;
        }
        if let Some(quote) = &spec.quote {
            validate_text_field(quote, "note.quote")?;
        }
        return Ok(());
    }

    let (src_kind, src_loc) = parse_source_spec(&spec.source)?;
    validate_anchor_for_source(src_kind, &src_loc, anchor)?;
    let pins = parse_all_pins(spec)?;
    validate_keep_inputs(spec.label, &pins, &[(src_kind, src_loc.as_str())])?;
    let quote = spec
        .quote
        .as_deref()
        .filter(|q| !q.trim().is_empty())
        .ok_or_else(|| DraftError::Note(NoteError::MissingQuote(safe_error_text(&src_loc))))?;
    validate_text_field(quote, "note.quote")?;
    if spec
        .body
        .strip_prefix('\u{FEFF}')
        .unwrap_or(&spec.body)
        .trim()
        .is_empty()
    {
        return Err(DraftError::Note(NoteError::EmptyBody));
    }
    Ok(())
}

fn validate_anchor_for_source(
    src_kind: SourceKind,
    src_loc: &str,
    anchor: &DraftAnchor,
) -> Result<(), DraftError> {
    let has_symbol_anchor = anchor.symbol.is_some() || anchor.symbol_hash_normalized.is_some();
    if has_symbol_anchor && !matches!(src_kind, SourceKind::Code | SourceKind::Script) {
        return Err(DraftError::Validation(
            "anchor.symbol is only valid for local code or script sources (.rs and .go only in M1); use quote anchoring for other sources".to_owned(),
        ));
    }
    if anchor.line_range.is_some() && !matches!(src_kind, SourceKind::Code | SourceKind::Script) {
        return Err(DraftError::Validation(
            "anchor.line_range is only valid for local code or script sources".to_owned(),
        ));
    }
    if matches!(src_kind, SourceKind::Code | SourceKind::Script) {
        if !is_safe_repo_relative_path(src_loc) {
            return Err(DraftError::UnsafePath(safe_error_text(src_loc)));
        }
        let anchor_loc = strip_local_source_prefix(&anchor.source);
        if !is_safe_repo_relative_path(anchor_loc) {
            return Err(DraftError::UnsafePath(safe_error_text(&anchor.source)));
        }
        if anchor.line_range.is_some() && anchor_loc != src_loc {
            return Err(DraftError::Validation(
                "anchor.source must match note.source path when anchor.line_range is set"
                    .to_owned(),
            ));
        }
        if has_symbol_anchor {
            detect_language(anchor_loc).map_err(|_| {
                DraftError::Validation(format!(
                    "anchor.symbol only supports .rs and .go sources in M1; use quote/lines anchoring for other languages ({})",
                    safe_error_text(anchor_loc)
                ))
            })?;
            if anchor_loc != src_loc {
                return Err(DraftError::Validation(
                    "anchor.source must match note.source path when anchor.symbol is set"
                        .to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn parse_note_id_redacted(field: &str, raw: &str) -> Result<NoteId, DraftError> {
    scan_text_fail_closed(field, raw)?;
    Ok(NoteId::parse(raw)?)
}

fn scan_text_fail_closed(field: &str, value: &str) -> Result<(), DraftError> {
    let findings = scan_text(field, value);
    if !findings.is_empty() {
        let refs: Vec<&Finding> = findings.iter().collect();
        return Err(DraftError::SensitiveContent(format_findings_summary(&refs)));
    }
    Ok(())
}

fn scan_constructed_note_fail_closed(note: &Note) -> Result<(), DraftError> {
    let report = scan_note(note);
    if !report.findings.is_empty() {
        let refs: Vec<&Finding> = report.findings.iter().collect();
        return Err(DraftError::SensitiveContent(format_findings_summary(&refs)));
    }
    Ok(())
}

/// Collect all secret and personal-detail findings across every text field on
/// a [`ProposalEnvelope`] without truncation.
#[must_use]
pub fn collect_envelope_findings(env: &ProposalEnvelope) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    let mut scan = |field: &str, value: &str| {
        findings.extend(scan_text(field, value));
    };

    scan("draft_id", &env.draft_id);
    scan("created_at_utc", &env.created_at_utc);
    if let Some(reason) = &env.dismiss_reason {
        scan("dismiss_reason", reason);
    }
    scan("provenance.origin_type", &env.provenance.origin_type);
    scan("provenance.origin_ref", &env.provenance.origin_ref);
    scan(
        "provenance.why_non_obvious",
        &env.provenance.why_non_obvious,
    );
    if let Some(actor) = &env.provenance.actor {
        scan("provenance.actor", actor);
    }
    if let Some(commit) = &env.provenance.anchor_commit {
        scan("provenance.anchor_commit", commit);
    }
    scan("anchor.source", &env.anchor.source);
    if let Some(symbol) = &env.anchor.symbol {
        scan("anchor.symbol", symbol);
    }
    if let Some(hash) = &env.anchor.symbol_hash_normalized {
        scan("anchor.symbol_hash_normalized", hash);
    }
    if let Some(range) = &env.anchor.line_range {
        scan("anchor.line_range", range);
    }
    if let Some(grounding) = &env.grounding {
        scan("grounding.verdict", &grounding.verdict);
        scan("grounding.passdown_version", &grounding.passdown_version);
        if let Some(hash) = &grounding.source_sha256 {
            scan("grounding.source_sha256", hash);
        }
        for (idx, ptr) in grounding.pointers.iter().enumerate() {
            scan(&format!("grounding.pointers[{idx}]"), ptr);
        }
    }
    scan("note.id", &env.note.id);
    scan("note.source", &env.note.source);
    scan("note.pin", &env.note.pin);
    for (idx, pin) in env.note.extra_pins.iter().enumerate() {
        scan(&format!("note.extra_pins[{idx}]"), pin);
    }
    if let Some(quote) = &env.note.quote {
        scan("note.quote", quote);
    }
    scan("note.body", &env.note.body);
    if let Some(phrase) = &env.note.trigger_phrase {
        scan("note.trigger_phrase", phrase);
    }
    for (idx, item) in env.note.not_read.iter().enumerate() {
        scan(&format!("note.not_read[{idx}]"), item);
    }
    if let Some(target) = &env.note.target_note_id {
        scan("note.target_note_id", target);
    }

    findings
}

fn scan_envelope_fail_closed(env: &ProposalEnvelope) -> Result<(), DraftError> {
    let findings = collect_envelope_findings(env);
    if !findings.is_empty() {
        let refs: Vec<&Finding> = findings.iter().collect();
        return Err(DraftError::SensitiveContent(format_findings_summary(&refs)));
    }
    Ok(())
}

fn validate_anchor_line_range(
    src_loc: &str,
    normalized: &str,
    anchor: &DraftAnchor,
    quote: &str,
    is_approve: bool,
) -> Result<(), DraftError> {
    let Some(range_raw) = anchor.line_range.as_deref() else {
        return Ok(());
    };
    let (start, end) = parse_line_range(range_raw).map_err(|msg| {
        DraftError::Validation(format!(
            "invalid anchor.line_range {:?}: {msg}",
            redact_if_sensitive("anchor.line_range", range_raw, 80)
        ))
    })?;
    let slice = extract_line_range(normalized, start, end).map_err(|total_lines| {
        let msg = format!(
            "anchor.line_range {start}-{end} is out of range for source {} (file has {total_lines} lines)",
            safe_error_text(src_loc)
        );
        if is_approve {
            DraftError::DriftDetected(msg)
        } else {
            DraftError::GroundingFailed(msg)
        }
    })?;
    let norm_quote = normalize_line_endings(quote);
    if !slice.contains(&norm_quote) {
        let msg = format!(
            "quote was not found within anchor.line_range {start}-{end} of {}",
            safe_error_text(src_loc)
        );
        return Err(if is_approve {
            DraftError::DriftDetected(msg)
        } else {
            DraftError::GroundingFailed(msg)
        });
    }
    Ok(())
}

fn sync_staged_symbol_anchor(anchor: &mut DraftAnchor, note: &Note) {
    if let Some(sym) = note.header.sources.first().and_then(|s| s.symbol.as_ref()) {
        anchor.symbol = Some(sym.name.clone());
        anchor.symbol_hash_normalized = Some(sym.normalized_sha256.clone());
    }
}

fn resolve_note_symbol(
    src_loc: &str,
    normalized: &str,
    anchor: &DraftAnchor,
    is_approve: bool,
) -> Result<Option<SymbolRef>, DraftError> {
    let Some(sym_query) = anchor.symbol.as_deref() else {
        return Ok(None);
    };
    let extracted = if is_approve {
        extract_symbol_exact(src_loc, normalized, sym_query).map_err(|err| {
            DraftError::DriftDetected(safe_error_text(&format!("symbol anchor failed: {err}")))
        })?
    } else {
        extract_symbol(src_loc, normalized, sym_query).map_err(|err| match err {
            SymbolError::UnsupportedLanguage(_) => DraftError::Validation(format!(
                "anchor.symbol only supports .rs and .go sources in M1; use quote/lines anchoring for other languages ({})",
                safe_error_text(src_loc)
            )),
            other => DraftError::GroundingFailed(safe_error_text(&other.to_string())),
        })?
    };

    if is_approve {
        let expected = anchor
            .symbol_hash_normalized
            .as_deref()
            .filter(|h| is_valid_sha256_hex(h))
            .ok_or_else(|| {
                DraftError::DriftDetected(
                    "missing or invalid staged anchor.symbol_hash_normalized; re-stage draft before approving"
                        .to_owned(),
                )
            })?;
        if extracted.normalized_sha256 != expected {
            return Err(DraftError::DriftDetected(
                "symbol normalized hash changed since draft was staged".to_owned(),
            ));
        }
    } else if let Some(supplied) = anchor.symbol_hash_normalized.as_deref() {
        if extracted.normalized_sha256 != supplied {
            return Err(DraftError::GroundingFailed(
                "anchor.symbol_hash_normalized does not match live symbol".to_owned(),
            ));
        }
    }

    Ok(Some(SymbolRef {
        name: extracted.qualified_name,
        sha256: extracted.sha256,
        normalized_sha256: extracted.normalized_sha256,
    }))
}

fn build_note_from_spec(
    repo_root: &Path,
    spec: &DraftNoteSpec,
    anchor: &DraftAnchor,
    today: CalendarDate,
    is_approve: bool,
) -> Result<Note, DraftError> {
    let id = parse_note_id_redacted("note.id", &spec.id)?;
    let (src_kind, src_loc) = parse_source_spec(&spec.source)?;
    let pins = parse_all_pins(spec)?;
    let quote = spec
        .quote
        .as_deref()
        .filter(|q| !q.trim().is_empty())
        .ok_or_else(|| DraftError::Note(NoteError::MissingQuote(safe_error_text(&src_loc))))?
        .to_owned();
    let quotes = vec![quote];

    let (file_sha256, symbol) = match src_kind {
        SourceKind::Code | SourceKind::Script => {
            let resolved = resolve_repo_file_checked(repo_root, &src_loc)
                .map_err(|msg| DraftError::GroundingFailed(safe_error_text(&msg)))?;
            let text = read_source_bounded_utf8(&resolved)?;
            let normalized = normalize_line_endings(&text);
            let hash = sha256_hex(normalized.as_bytes());
            let sym = resolve_note_symbol(&src_loc, &normalized, anchor, is_approve)?;
            let _ = validate_quotes_for_source(&src_loc, &normalized, None, &quotes)?;
            validate_anchor_line_range(&src_loc, &normalized, anchor, &quotes[0], is_approve)?;
            (Some(hash), sym)
        }
        SourceKind::External | SourceKind::Command => (None, None),
    };

    let trigger_phrases = spec
        .trigger_phrase
        .as_ref()
        .map(|p| vec![p.clone()])
        .unwrap_or_default();
    let clean_body = spec
        .body
        .strip_prefix('\u{FEFF}')
        .unwrap_or(&spec.body)
        .to_owned();

    let note = Note {
        header: NoteHeader {
            id,
            label: spec.label,
            evidence: Evidence::Measured,
            owner: "self".to_owned(),
            author: "agent".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Private,
            created: today,
            last_worked_on: None,
            expires: spec.expires,
            links: Vec::new(),
            trigger_phrases,
            not_read: spec.not_read.clone(),
            pinned_to: pins,
            sources: vec![Source {
                kind: src_kind,
                location: src_loc,
                version: None,
                file_sha256,
                quotes,
                section: None,
                command_claim: None,
                symbol,
            }],
        },
        body: clean_body,
    };
    let _ = crate::note::serialize_note(&note)?;
    Ok(note)
}

fn verify_note_valid(
    note: &Note,
    repo_root: &Path,
    today: CalendarDate,
    is_approve: bool,
) -> Result<DraftGrounding, DraftError> {
    let opts = CheckOptions {
        repo_root: Some(repo_root),
        today,
        audience: Audience::SelfAuthor,
        blind_review: false,
        external_snapshots: &[],
    };
    let outcome = check_note(note, &opts);
    if outcome.verdict != Verdict::Valid {
        let detail = match &outcome.verdict {
            Verdict::PointersOnly { reason } => reason.clone(),
            Verdict::FileChangedSince { warnings } => warnings.join("; "),
            other => other.as_str().to_owned(),
        };
        let msg = format!(
            "expected verdict \"valid\", got {}: {}",
            outcome.verdict.as_str(),
            safe_error_text(&detail)
        );
        return Err(if is_approve {
            DraftError::DriftDetected(msg)
        } else {
            DraftError::GroundingFailed(msg)
        });
    }
    Ok(DraftGrounding {
        verified: true,
        verdict: outcome.verdict.as_str().to_owned(),
        pointers: outcome.pointers,
        passdown_version: env!("CARGO_PKG_VERSION").to_owned(),
        verified_at: today,
        source_sha256: note
            .header
            .sources
            .first()
            .and_then(|s| s.file_sha256.clone()),
    })
}

fn ground_retire_target(note: &Note, repo_root: &Path, today: CalendarDate) -> DraftGrounding {
    let opts = CheckOptions {
        repo_root: Some(repo_root),
        today,
        audience: Audience::SelfAuthor,
        blind_review: false,
        external_snapshots: &[],
    };
    let outcome = check_note(note, &opts);
    DraftGrounding {
        verified: outcome.verdict == Verdict::Valid,
        verdict: outcome.verdict.as_str().to_owned(),
        pointers: outcome.pointers,
        passdown_version: env!("CARGO_PKG_VERSION").to_owned(),
        verified_at: today,
        source_sha256: None,
    }
}

fn resolve_target_note_id(spec: &DraftNoteSpec) -> Result<NoteId, DraftError> {
    let raw = spec.target_note_id.as_deref().unwrap_or(&spec.id);
    parse_note_id_redacted("note.target_note_id", raw)
}

fn verify_target_exists(
    store: &NoteStore,
    extra_dirs: &[PathBuf],
    target_id: &NoteId,
) -> Result<Note, DraftError> {
    let Some(target) = store.load_by_id_layered(target_id, extra_dirs)? else {
        return Err(DraftError::Store(StoreError::note_not_found(
            target_id.as_str(),
        )));
    };
    if target.header.status == Status::Withdrawn {
        return Err(DraftError::Store(StoreError::CannotReviveWithdrawn(
            target_id.as_str().to_owned(),
        )));
    }
    Ok(target)
}

fn verify_refresh_target(
    store: &NoteStore,
    extra_dirs: &[PathBuf],
    target_id: &NoteId,
    dest_id: &NoteId,
) -> Result<(), DraftError> {
    let _ = verify_target_exists(store, extra_dirs, target_id)?;
    if target_id == dest_id {
        if let Some(shared_status) = NoteStore::shared_override_status(target_id, extra_dirs)? {
            return Err(match shared_status {
                Status::Withdrawn => {
                    DraftError::Store(StoreError::CannotReviveWithdrawn(target_id.to_string()))
                }
                Status::Wrong => DraftError::Validation(format!(
                    "cannot refresh note {target_id} in private store because a shared layer marks it wrong; share an updated copy or refresh into a new id"
                )),
                Status::Active => DraftError::Validation("unexpected shared override".to_owned()),
            });
        }
        Ok(())
    } else {
        ensure_unused_destination(store, extra_dirs, dest_id)
    }
}

fn ensure_unused_destination(
    store: &NoteStore,
    extra_dirs: &[PathBuf],
    dest_id: &NoteId,
) -> Result<(), DraftError> {
    let local_path = store.notes_dir().join(format!("{}.md", dest_id.as_str()));
    match fs::symlink_metadata(&local_path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(DraftError::UnsafePath(
                "refusing symlinked or non-regular note file at destination".to_owned(),
            ));
        }
        Ok(_) => {
            if let Ok(existing) = store.load_by_id(dest_id) {
                if existing.header.status == Status::Withdrawn {
                    return Err(DraftError::Store(StoreError::CannotReviveWithdrawn(
                        dest_id.to_string(),
                    )));
                }
            }
            return Err(DraftError::Validation(format!(
                "destination note {dest_id} already exists; use refresh_note with target_note_id={dest_id} to replace it"
            )));
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(DraftError::Io(err)),
    }
    if let Some(existing) = store.load_by_id_layered(dest_id, extra_dirs)? {
        if existing.header.status == Status::Withdrawn {
            return Err(DraftError::Store(StoreError::CannotReviveWithdrawn(
                dest_id.to_string(),
            )));
        }
        return Err(DraftError::Validation(format!(
            "destination note {dest_id} already exists in a shared layer; use a distinct note id"
        )));
    }
    Ok(())
}

fn parse_source_spec(raw: &str) -> Result<(SourceKind, String), DraftError> {
    let (kind_raw, loc) = raw.split_once(':').ok_or_else(|| {
        DraftError::Validation("note.source must have format <kind>:<location>".to_owned())
    })?;
    let kind: SourceKind =
        serde_json::from_value(Value::String(kind_raw.to_owned())).map_err(|_| {
            DraftError::Validation(
                "invalid note.source kind; expected code, script, command, or external".to_owned(),
            )
        })?;
    if loc.trim().is_empty() {
        return Err(DraftError::Validation(
            "note.source location must not be empty".to_owned(),
        ));
    }
    Ok((kind, loc.to_owned()))
}

fn parse_pin_spec(raw: &str) -> Result<PinTarget, DraftError> {
    let (kind_raw, value) = raw
        .split_once('=')
        .ok_or_else(|| DraftError::Validation("pin must have format <kind>=<value>".to_owned()))?;
    let kind: PinKind = serde_json::from_value(Value::String(kind_raw.to_owned())).map_err(|_| {
        DraftError::Validation(
            "invalid pin kind; expected file, folder, glob, document, web_page, command, workflow, or branch".to_owned(),
        )
    })?;
    if value.trim().is_empty() {
        return Err(DraftError::Validation(
            "pin value must not be empty".to_owned(),
        ));
    }
    Ok(PinTarget {
        kind,
        value: value.to_owned(),
    })
}

fn parse_all_pins(spec: &DraftNoteSpec) -> Result<Vec<PinTarget>, DraftError> {
    let mut pins = Vec::with_capacity(1 + spec.extra_pins.len());
    pins.push(parse_pin_spec(&spec.pin)?);
    for extra in &spec.extra_pins {
        pins.push(parse_pin_spec(extra)?);
    }
    Ok(pins)
}

fn strip_local_source_prefix(raw: &str) -> &str {
    raw.strip_prefix("code:")
        .or_else(|| raw.strip_prefix("script:"))
        .unwrap_or(raw)
}

fn validate_single_line_field(value: &str, field: &'static str) -> Result<(), DraftError> {
    if value.trim().is_empty() {
        return Err(DraftError::Validation(format!("{field} must not be empty")));
    }
    if value
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}'))
    {
        return Err(DraftError::Validation(format!(
            "{field} must not contain control or line-break characters"
        )));
    }
    Ok(())
}

fn validate_text_field(value: &str, field: &'static str) -> Result<(), DraftError> {
    if value.trim().is_empty() {
        return Err(DraftError::Validation(format!("{field} must not be empty")));
    }
    if value
        .chars()
        .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
    {
        return Err(DraftError::Validation(format!(
            "{field} must not contain control characters"
        )));
    }
    Ok(())
}

fn validate_utc_rfc3339(raw: &str) -> Result<(), DraftError> {
    let bytes = raw.as_bytes();
    if bytes.len() != 20
        || bytes.get(10) != Some(&b'T')
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
        || bytes.get(19) != Some(&b'Z')
    {
        return Err(DraftError::Validation(
            "created_at_utc must be YYYY-MM-DDTHH:MM:SSZ".to_owned(),
        ));
    }
    let date_part = raw
        .get(..10)
        .ok_or_else(|| DraftError::Validation("invalid created_at_utc date".to_owned()))?;
    let _date: CalendarDate = date_part.parse()?;
    let hour_s = raw
        .get(11..13)
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| DraftError::Validation("invalid created_at_utc hour".to_owned()))?;
    let minute_s = raw
        .get(14..16)
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| DraftError::Validation("invalid created_at_utc minute".to_owned()))?;
    let second_s = raw
        .get(17..19)
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| DraftError::Validation("invalid created_at_utc second".to_owned()))?;
    let hour: u8 = hour_s
        .parse()
        .map_err(|_| DraftError::Validation("invalid created_at_utc hour".to_owned()))?;
    let minute: u8 = minute_s
        .parse()
        .map_err(|_| DraftError::Validation("invalid created_at_utc minute".to_owned()))?;
    let second: u8 = second_s
        .parse()
        .map_err(|_| DraftError::Validation("invalid created_at_utc second".to_owned()))?;
    if hour > 23 || minute > 59 || second > 59 {
        return Err(DraftError::Validation(
            "created_at_utc time component out of range".to_owned(),
        ));
    }
    Ok(())
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn format_utc_rfc3339(unix_secs: u64) -> Result<String, DraftError> {
    let days = i64::try_from(unix_secs / 86_400)
        .map_err(|_| DraftError::Validation("system clock out of range".to_owned()))?;
    let date = CalendarDate::from_unix_days(days)
        .ok_or_else(|| DraftError::Validation("system date out of range".to_owned()))?;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    Ok(format!("{date}T{hour:02}:{minute:02}:{second:02}Z"))
}

fn ensure_safe_dir_if_exists(dir: &Path, label: &str) -> Result<(), DraftError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => Err(
            DraftError::UnsafePath(format!("refusing symlinked or non-directory {label}")),
        ),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(DraftError::Io(err)),
    }
}

fn ensure_safe_drafts_dir(state_dir: &Path, create: bool) -> Result<Option<PathBuf>, DraftError> {
    match fs::symlink_metadata(state_dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
            return Err(DraftError::UnsafePath(
                "refusing symlinked or non-directory state directory".to_owned(),
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if !create {
                return Ok(None);
            }
            if let Some(parent) = state_dir.parent().filter(|p| !p.as_os_str().is_empty()) {
                ensure_safe_dir_if_exists(parent, "state parent directory")?;
            }
            create_private_dir(state_dir)?;
        }
        Err(err) => return Err(DraftError::Io(err)),
    }

    let dir = drafts_dir(state_dir);
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(DraftError::UnsafePath(
                "refusing symlinked drafts directory".to_owned(),
            ));
        }
        Ok(meta) if !meta.file_type().is_dir() => {
            return Err(DraftError::UnsafePath(
                "drafts path is not a directory".to_owned(),
            ));
        }
        Ok(meta) => {
            #[cfg(unix)]
            check_owner_only_dir(&meta)?;
            #[cfg(not(unix))]
            let _ = meta;
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if !create {
                return Ok(None);
            }
            create_private_dir(&dir)?;
        }
        Err(err) => return Err(DraftError::Io(err)),
    }

    let canon_state = fs::canonicalize(state_dir)?;
    let canon_drafts = fs::canonicalize(&dir)?;
    if !canon_drafts.starts_with(&canon_state) {
        return Err(DraftError::UnsafePath(
            "drafts directory escapes state directory".to_owned(),
        ));
    }
    Ok(Some(canon_drafts))
}

#[cfg(unix)]
fn check_owner_only_dir(meta: &fs::Metadata) -> Result<(), DraftError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(DraftError::UnsafePath(format!(
            "drafts directory permissions {mode:o} are too broad; expected owner-only (0700)"
        )));
    }
    Ok(())
}

fn create_private_dir(dir: &Path) -> Result<(), DraftError> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    Ok(())
}

fn draft_file_path(dir: &Path, draft_id: &DraftId) -> PathBuf {
    dir.join(format!("{}.json", draft_id.as_str()))
}

fn read_existing_draft_if_present(
    path: &Path,
    expected_id: &DraftId,
) -> Result<Option<ProposalEnvelope>, DraftError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(DraftError::UnsafePath(
                    "refusing symlinked or non-regular draft file".to_owned(),
                ));
            }
            Ok(Some(read_draft_file_with_meta(path, expected_id, &meta)?))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(DraftError::Io(err)),
    }
}

fn read_draft_file_checked(
    path: &Path,
    expected_id: &DraftId,
) -> Result<ProposalEnvelope, DraftError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(DraftError::UnsafePath(
            "refusing symlinked or non-regular draft file".to_owned(),
        ));
    }
    read_draft_file_with_meta(path, expected_id, &meta)
}

fn read_draft_file_with_meta(
    path: &Path,
    expected_id: &DraftId,
    pre_meta: &fs::Metadata,
) -> Result<ProposalEnvelope, DraftError> {
    let file = File::open(path)?;
    let open_meta = file.metadata()?;
    if !open_meta.is_file() {
        return Err(DraftError::UnsafePath(
            "refusing non-regular draft file".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if open_meta.dev() != pre_meta.dev() || open_meta.ino() != pre_meta.ino() {
            return Err(DraftError::UnsafePath(
                "draft file changed during open".to_owned(),
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = pre_meta;

    let bytes = read_bounded(file, MAX_DRAFT_BYTES).map_err(map_bounded_read_err)?;
    let envelope = parse_proposal_envelope(&bytes)?;
    if envelope.schema_version != DRAFT_SCHEMA_VERSION {
        return Err(DraftError::UnsupportedSchemaVersion(
            envelope.schema_version,
        ));
    }
    // Fail closed on secrets/PII at the common read boundary so `list`, `show`,
    // `dismiss`, `approve`, and idempotent re-add never return tampered data.
    scan_envelope_fail_closed(&envelope)?;
    let parsed_id = DraftId::parse(&envelope.draft_id)?;
    if parsed_id != *expected_id {
        return Err(DraftError::IdMismatch {
            expected: expected_id.as_str().to_owned(),
            found: parsed_id.as_str().to_owned(),
        });
    }
    validate_envelope_static(&envelope)?;
    Ok(envelope)
}

fn serialize_draft_envelope(envelope: &ProposalEnvelope) -> Result<Vec<u8>, DraftError> {
    let mut bytes = serde_json::to_vec_pretty(envelope)
        .map_err(|err| DraftError::InvalidJson(safe_error_text(&err.to_string())))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_DRAFT_BYTES {
        return Err(DraftError::TooLarge {
            max_bytes: MAX_DRAFT_BYTES,
        });
    }
    Ok(bytes)
}

fn read_source_bounded_utf8(path: &Path) -> Result<String, DraftError> {
    let file = File::open(path)?;
    let bytes = read_bounded(file, MAX_SOURCE_BYTES).map_err(|err| match err {
        HookInputError::PayloadTooLarge { max_bytes } => DraftError::GroundingFailed(format!(
            "source file exceeds maximum size of {max_bytes} bytes"
        )),
        other => DraftError::GroundingFailed(safe_error_text(&other.to_string())),
    })?;
    String::from_utf8(bytes)
        .map_err(|_| DraftError::GroundingFailed("source file is not valid UTF-8".to_owned()))
}

fn parse_strict_json_struct<T>(raw: &[u8]) -> Result<T, DraftError>
where
    T: for<'de> Deserialize<'de>,
{
    let map = parse_hook_json(raw, MAX_DRAFT_BYTES).map_err(|err| match err {
        HookInputError::PayloadTooLarge { max_bytes } => DraftError::TooLarge { max_bytes },
        other => DraftError::InvalidJson(safe_error_text(&other.to_string())),
    })?;
    serde_json::from_value(Value::Object(map))
        .map_err(|err| DraftError::InvalidJson(safe_error_text(&err.to_string())))
}

fn map_bounded_read_err(err: HookInputError) -> DraftError {
    match err {
        HookInputError::PayloadTooLarge { max_bytes } => DraftError::TooLarge { max_bytes },
        other => DraftError::InvalidJson(safe_error_text(&other.to_string())),
    }
}

fn safe_error_text(raw: &str) -> String {
    if scan_text("error", raw).is_empty() {
        sanitize_single_line_capped(raw, 200)
    } else {
        "redacted (sensitive content detected)".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_shared_note() -> Result<Note, NoteError> {
        Ok(Note {
            header: NoteHeader {
                id: NoteId::parse("why-shared")?,
                label: Label::Why,
                evidence: Evidence::Measured,
                owner: "clean-owner".to_owned(),
                author: "agent".to_owned(),
                status: Status::Active,
                status_reason: None,
                sharing: Sharing::Team,
                created: CalendarDate::new(2026, 2, 1)?,
                last_worked_on: None,
                expires: None,
                links: Vec::new(),
                trigger_phrases: Vec::new(),
                not_read: Vec::new(),
                pinned_to: vec![PinTarget {
                    kind: PinKind::File,
                    value: "src/lib.rs".to_owned(),
                }],
                sources: vec![Source {
                    kind: SourceKind::Code,
                    location: "src/lib.rs".to_owned(),
                    version: None,
                    file_sha256: Some(sha256_hex(b"pub fn entry() {}\n")),
                    quotes: vec!["pub fn entry() {}".to_owned()],
                    section: None,
                    command_claim: None,
                    symbol: None,
                }],
            },
            body: "Shared rationale.".to_owned(),
        })
    }

    fn sample_retire_draft() -> ProposalEnvelope {
        ProposalEnvelope {
            schema_version: DRAFT_SCHEMA_VERSION,
            draft_id: "draft-retire-noreload".to_owned(),
            proposal_kind: ProposalKind::RetireNote,
            trust_tier: TrustTier::UntrustedDraft,
            status: DraftStatus::Pending,
            created_at_utc: "2026-02-01T00:00:00Z".to_owned(),
            triage_elapsed_s: None,
            dismiss_reason: None,
            provenance: DraftProvenance {
                origin_type: "audit".to_owned(),
                origin_ref: "a-1".to_owned(),
                why_non_obvious: "Obsolete.".to_owned(),
                actor: None,
                anchor_commit: None,
            },
            anchor: DraftAnchor {
                source: "src/lib.rs".to_owned(),
                symbol: None,
                symbol_hash_normalized: None,
                line_range: None,
            },
            grounding: None,
            note: DraftNoteSpec {
                id: "why-shared".to_owned(),
                label: Label::Why,
                source: "code:src/lib.rs".to_owned(),
                pin: "file=src/lib.rs".to_owned(),
                extra_pins: Vec::new(),
                quote: None,
                body: "Retire.".to_owned(),
                expires: None,
                trigger_phrase: None,
                not_read: Vec::new(),
                target_note_id: Some("why-shared".to_owned()),
            },
        }
    }

    #[test]
    fn retire_plan_writes_scanned_tombstone_without_reloading_shared_layer(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let repo = tmp.path().join("repo");
        let shared_notes = repo.join(".passdown").join("notes");
        let notes_dir = tmp.path().join("notes");
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&shared_notes)?;
        fs::create_dir_all(&notes_dir)?;
        create_private_dir(&state_dir)?;
        let src_path = repo.join("src/lib.rs");
        fs::create_dir_all(src_path.parent().ok_or("missing parent")?)?;
        fs::write(&src_path, "pub fn entry() {}\n")?;

        let serialized = crate::note::serialize_note(&sample_shared_note()?)?;
        let shared_file = shared_notes.join("why-shared.md");
        fs::write(&shared_file, &serialized)?;

        let store = NoteStore::new(notes_dir.clone(), state_dir.clone());
        let extra = vec![shared_notes];
        let plan = prepare_approve_plan(
            &sample_retire_draft(),
            &repo,
            &store,
            &extra,
            CalendarDate::new(2026, 2, 2)?,
        )?;

        // Mutate the shared layer file after `prepare_approve_plan` scanned the tombstone.
        let tampered = serialized.replace("clean-owner", "alice@example.com");
        fs::write(&shared_file, tampered)?;

        let lock = ProjectLock::acquire(&state_dir, DRAFT_LOCK_TIMEOUT)?;
        match plan.mutation {
            ApproveMutation::Withdraw(tombstone) => {
                store.write_tombstone_locked(&lock, &tombstone)?;
            }
            _ => return Err("expected withdraw mutation".into()),
        }
        let persisted = fs::read_to_string(notes_dir.join("why-shared.md"))?;
        assert!(persisted.contains("clean-owner"), "{persisted}");
        assert!(!persisted.contains("alice@example.com"), "{persisted}");
        Ok(())
    }
}
