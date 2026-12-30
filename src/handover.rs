#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::note::{
    parse_note, serialize_note, CalendarDate, Label, Note, NoteError, NoteId, PinKind, Sharing,
    SourceKind, Status, MAX_NOTE_BYTES,
};
use crate::project::{discover_repo, normalize_lexically, ProjectPaths, RepoInfo};
use crate::sanitize::{sanitize_single_line, sanitize_single_line_capped};
use crate::secrets::{has_secret_text, redact_if_secret, scan_note, scan_text, Finding, Severity};
use crate::section::{normalize_line_endings, sha256_hex};
use crate::share::digests_equal_ct;
use crate::store::{write_atomic, write_atomic_private, ProjectLock};
use crate::truth_check::{check_note, Audience, CheckOptions, Verdict};

pub const INDEX_START_MARKER: &str = "<!-- passdown:how-index:start -->";
pub const INDEX_END_MARKER: &str = "<!-- passdown:how-index:end -->";
pub const MAX_INDEX_ENTRIES: usize = 10;

const LOCK_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_AGENTS_MD_BYTES: usize = 2 * 1024 * 1024;
const REDACTED: &str = "<redacted>";
const REDACTED_ARCHIVE_REASON: &str = "Archived during handover (previous owner redacted)";
static STAGE_COUNTER: AtomicU64 = AtomicU64::new(0);
const GIT_META_NAMES: &str = "|.git|HEAD|COMMIT_EDITMSG|FETCH_HEAD|ORIG_HEAD|MERGE_HEAD|\
CHERRY_PICK_HEAD|REVERT_HEAD|branches|config|description|hooks|index|info|logs|modules|\
objects|packed-refs|refs|shallow|worktrees|";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteLayer {
    Private,
    Repo,
    External,
}

impl NoteLayer {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Repo => "repo",
            Self::External => "external",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandoverAction {
    Transfer { new_owner: String },
    Archive,
}

impl HandoverAction {
    #[must_use]
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::Transfer { .. } => "transfer",
            Self::Archive => "archive",
        }
    }
}

#[derive(Debug, Clone)]
pub struct HandoverRequest<'a> {
    pub paths: &'a ProjectPaths,
    pub repo_root: &'a Path,
    pub configured_external_dir: Option<&'a str>,
    pub external_repo_arg: Option<&'a Path>,
    pub from_owner: &'a str,
    pub action: HandoverAction,
    pub confirm: Option<&'a str>,
    pub dry_run: bool,
    pub allow_personal: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LayerCorruptFile {
    pub layer: NoteLayer,
    pub relative_path: String,
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HandoverItem {
    pub layer: NoteLayer,
    pub id: String,
    pub label: String,
    pub status: String,
    pub relative_path: String,
    pub file_sha256: String,
    pub new_status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HandoverReport {
    pub status: String,
    pub action: String,
    pub from: String,
    pub to: Option<String>,
    pub layers_scanned: Vec<NoteLayer>,
    pub matched_count: usize,
    pub updated_count: usize,
    pub digest: Option<String>,
    pub notes: Vec<HandoverItem>,
    pub corrupt_files: Vec<LayerCorruptFile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub written_notes: Vec<HandoverItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rollback_skipped_notes: Vec<HandoverItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unwritten_notes: Vec<HandoverItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandoverOutcome {
    Complete(HandoverReport),
    Incomplete(HandoverReport),
    Partial(HandoverReport),
}

#[derive(Debug, thiserror::Error)]
pub enum HandoverError {
    #[error("{0}")]
    Usage(String),
    #[error("blocked secret detected: {0}")]
    SecretBlocked(String),
    #[error("blocked personal detail (pass --allow-personal if intended): {0}")]
    PersonalDetailBlocked(String),
    #[error("approval digest mismatch for {got}. Nothing was changed; re-run preview to get the current digest.")]
    DigestMismatch { got: String },
    #[error("unsafe path or symlink: {0}")]
    UnsafePath(String),
    #[error("malformed AGENTS.md index markers: {0}")]
    MalformedMarkers(String),
    #[error("store error: {0}")]
    Store(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentsIndexMode {
    Preview,
    Write,
    Check,
}

#[derive(Debug, Clone)]
pub struct AgentsIndexRequest<'a> {
    pub repo_root: &'a Path,
    pub configured_external_dir: Option<&'a str>,
    pub external_repo_arg: Option<&'a Path>,
    pub mode: AgentsIndexMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AgentsIndexReport {
    pub status: String,
    pub scope: &'static str,
    pub layers_scanned: Vec<NoteLayer>,
    pub agents_md: String,
    pub note_count: usize,
    pub shown_count: usize,
    pub omitted_count: usize,
    pub excluded_secret_count: usize,
    pub excluded_personal_count: usize,
    pub block: Option<String>,
    pub corrupt_files: Vec<LayerCorruptFile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentsIndexOutcome {
    Ok(AgentsIndexReport),
    Drift(AgentsIndexReport),
    Incomplete(AgentsIndexReport),
}

struct ScannedNote {
    layer: NoteLayer,
    path: PathBuf,
    relative_path: String,
    file_sha256: String,
    note: Note,
}

struct LayerTarget {
    layer: NoteLayer,
    root: PathBuf,
    notes_dir: PathBuf,
    rel_prefix: &'static str,
}

#[derive(Default)]
struct LayerScan {
    layers_scanned: Vec<NoteLayer>,
    notes: Vec<ScannedNote>,
    corrupt: Vec<LayerCorruptFile>,
}

struct RepoContext {
    canon_repo: PathBuf,
    code_repo: Option<RepoInfo>,
}

struct PreparedWrite {
    item: HandoverItem,
    path: PathBuf,
    serialized: String,
}

/// Validate, preview, or apply a fail-closed ownership handover across all configured layers.
///
/// # Errors
///
/// Returns [`HandoverError`] for invalid inputs, secret/PII violations, unsafe paths or
/// symlinks, lock timeouts, digest mismatches, or I/O errors.
pub fn run_handover(req: &HandoverRequest<'_>) -> Result<HandoverOutcome, HandoverError> {
    let (safe_from, safe_to) = validate_handover_inputs(req)?;
    let apply = !req.dry_run && req.confirm.is_some();
    let _lock = apply
        .then(|| ProjectLock::acquire(&req.paths.state_dir, LOCK_TIMEOUT))
        .transpose()
        .map_err(|e| HandoverError::Store(e.to_string()))?;

    let ctx = resolve_repo_context(req.repo_root)?;
    let mut targets = vec![LayerTarget {
        layer: NoteLayer::Private,
        root: req.paths.root_dir.clone(),
        notes_dir: req.paths.notes_dir.clone(),
        rel_prefix: "notes",
    }];
    targets.extend(resolve_team_targets(
        &ctx,
        req.configured_external_dir,
        req.external_repo_arg,
    )?);

    let scan = scan_layers(&targets, &ctx)?;
    let make = |status: &str, digest, notes: Vec<HandoverItem>, updated_count, corrupt_files| {
        HandoverReport {
            status: status.to_owned(),
            action: req.action.kind_str().to_owned(),
            from: safe_from.clone(),
            to: safe_to.clone(),
            layers_scanned: scan.layers_scanned.clone(),
            matched_count: notes.len(),
            updated_count,
            digest,
            notes,
            corrupt_files,
            written_notes: Vec::new(),
            rollback_skipped_notes: Vec::new(),
            unwritten_notes: Vec::new(),
            partial_error: None,
        }
    };
    if !scan.corrupt.is_empty() {
        return Ok(HandoverOutcome::Incomplete(make(
            "incomplete",
            None,
            Vec::new(),
            0,
            scan.corrupt,
        )));
    }
    let matched: Vec<&ScannedNote> = scan
        .notes
        .iter()
        .filter(|e| {
            e.note.header.status != Status::Withdrawn && e.note.header.owner == req.from_owner
        })
        .collect();
    if matched.is_empty() {
        return if let Some(given) = req.confirm.filter(|_| !req.dry_run) {
            Err(digest_mismatch_err(given))
        } else {
            Ok(HandoverOutcome::Complete(make(
                "empty",
                None,
                Vec::new(),
                0,
                Vec::new(),
            )))
        };
    }

    let digest = compute_handover_digest(&req.action, req.from_owner, &matched);
    let prepared = prepare_writes(&matched, req.from_owner, &req.action, req.allow_personal)?;
    if !apply {
        let items = prepared.into_iter().map(|w| w.item).collect();
        return Ok(HandoverOutcome::Complete(make(
            "preview",
            Some(digest),
            items,
            0,
            Vec::new(),
        )));
    }
    let given = req.confirm.unwrap_or("").trim();
    if !digests_equal_ct(given, &digest) {
        return Err(digest_mismatch_err(given));
    }
    let target_map: BTreeMap<NoteLayer, &LayerTarget> =
        targets.iter().map(|t| (t.layer, t)).collect();
    Ok(finalize_handover(
        apply_writes(prepared, &target_map, &ctx)?,
        req.action.kind_str(),
        safe_from,
        safe_to,
        scan.layers_scanned,
        digest,
    ))
}

fn finalize_handover(
    result: ApplyResult,
    action: &str,
    from: String,
    to: Option<String>,
    layers_scanned: Vec<NoteLayer>,
    digest: String,
) -> HandoverOutcome {
    match result {
        ApplyResult::Applied(items) => {
            let count = items.len();
            HandoverOutcome::Complete(HandoverReport {
                status: "applied".to_owned(),
                action: action.to_owned(),
                from,
                to,
                layers_scanned,
                matched_count: count,
                updated_count: count,
                digest: Some(digest),
                notes: items,
                corrupt_files: Vec::new(),
                written_notes: Vec::new(),
                rollback_skipped_notes: Vec::new(),
                unwritten_notes: Vec::new(),
                partial_error: None,
            })
        }
        ApplyResult::Partial {
            all,
            written,
            rollback_skipped,
            unwritten,
            error,
        } => HandoverOutcome::Partial(HandoverReport {
            status: "partial".to_owned(),
            action: action.to_owned(),
            from,
            to,
            layers_scanned,
            matched_count: all.len(),
            updated_count: written.len(),
            digest: Some(digest),
            notes: all,
            corrupt_files: Vec::new(),
            written_notes: written,
            rollback_skipped_notes: rollback_skipped,
            unwritten_notes: unwritten,
            partial_error: Some(error),
        }),
    }
}

/// Preview, write, or check the bounded team-shared `how`-note index in `<worktree_root>/AGENTS.md`.
///
/// Inspects `.passdown/notes/` and external repo `notes/` only; private notes are never read.
/// Uses the current UTC calendar date for expiry and truth checks.
///
/// # Errors
///
/// Returns [`HandoverError`] for unsafe paths/symlinks, malformed markers, clock errors, or I/O errors.
pub fn run_agents_index(req: &AgentsIndexRequest<'_>) -> Result<AgentsIndexOutcome, HandoverError> {
    let today = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs() / 86_400).ok())
        .and_then(CalendarDate::from_unix_days)
        .ok_or_else(|| HandoverError::Store("system clock out of range".to_owned()))?;
    run_agents_index_on(req, today)
}

/// Preview, write, or check the bounded team-shared `how`-note index in
/// `<worktree_root>/AGENTS.md` evaluated against `today`.
///
/// Inspects `.passdown/notes/` and external repo `notes/` only; private notes are never read.
/// Expired or stale notes emit pointer-only lines with no body text.
///
/// # Errors
///
/// Returns [`HandoverError`] for unsafe paths/symlinks, malformed markers, or I/O errors.
pub fn run_agents_index_on(
    req: &AgentsIndexRequest<'_>,
    today: CalendarDate,
) -> Result<AgentsIndexOutcome, HandoverError> {
    let ctx = resolve_repo_context(req.repo_root)?;
    let targets = resolve_team_targets(&ctx, req.configured_external_dir, req.external_repo_arg)?;
    let agents_md = ctx.canon_repo.join("AGENTS.md");
    let scan = scan_layers(&targets, &ctx)?;
    if !scan.corrupt.is_empty() {
        return Ok(AgentsIndexOutcome::Incomplete(AgentsIndexReport {
            status: "incomplete".to_owned(),
            scope: "team_only",
            layers_scanned: scan.layers_scanned,
            agents_md: agents_md.display().to_string(),
            note_count: 0,
            shown_count: 0,
            omitted_count: 0,
            excluded_secret_count: 0,
            excluded_personal_count: 0,
            block: None,
            corrupt_files: scan.corrupt,
        }));
    }

    let (eligible, excluded_secret_count, excluded_personal_count) =
        select_team_how_notes(&scan.notes);
    let note_count = eligible.len();
    let shown_count = note_count.min(MAX_INDEX_ENTRIES);
    let block = format_index_block(&eligible, &ctx.canon_repo, &agents_md, today);
    let make = |status: &str| AgentsIndexReport {
        status: status.to_owned(),
        scope: "team_only",
        layers_scanned: scan.layers_scanned.clone(),
        agents_md: agents_md.display().to_string(),
        note_count,
        shown_count,
        omitted_count: note_count.saturating_sub(shown_count),
        excluded_secret_count,
        excluded_personal_count,
        block: block.clone(),
        corrupt_files: Vec::new(),
    };
    match req.mode {
        AgentsIndexMode::Preview => Ok(AgentsIndexOutcome::Ok(make("preview"))),
        AgentsIndexMode::Check => {
            let existing = read_agents_md_checked(&agents_md, &ctx)?;
            if is_agents_md_in_sync(existing.as_deref(), block.as_deref())? {
                Ok(AgentsIndexOutcome::Ok(make("ok")))
            } else {
                Ok(AgentsIndexOutcome::Drift(make("drift")))
            }
        }
        AgentsIndexMode::Write => {
            let status = apply_agents_md_write(&agents_md, &ctx, block.as_deref())?;
            Ok(AgentsIndexOutcome::Ok(make(status)))
        }
    }
}

/// Format a [`HandoverReport`] as human-readable plain text.
#[must_use]
pub fn render_handover_plain(report: &HandoverReport) -> String {
    let mut out = String::new();
    let label = match report.status.as_str() {
        "preview" => "preview (nothing written)",
        "empty" => "empty (nothing written)",
        "incomplete" => "incomplete (nothing written)",
        other => other,
    };
    let _ = writeln!(
        out,
        "Status: {label}\nAction: {}\nFrom: {}",
        report.action, report.from
    );
    if let Some(to) = &report.to {
        let _ = writeln!(out, "To: {to}");
    }
    let layers: Vec<&str> = report.layers_scanned.iter().map(|l| l.as_str()).collect();
    let _ = writeln!(out, "Layers scanned: {}", layers.join(", "));
    if !report.corrupt_files.is_empty() {
        write_corrupt_files(&mut out, &report.corrupt_files);
        return out;
    }
    let _ = writeln!(out, "Matched notes: {}", report.matched_count);
    for item in &report.notes {
        let short_sha: String = item.file_sha256.chars().take(12).collect();
        let _ = writeln!(
            out,
            "- [{}] {} ({} -> {}, {}, sha256: {short_sha})",
            item.layer.as_str(),
            item.id,
            item.status,
            item.new_status,
            item.relative_path
        );
    }
    if let Some(digest) = &report.digest {
        let _ = writeln!(out, "Digest: {digest}");
        if report.status == "preview" {
            let _ = writeln!(out, "To approve and apply, re-run with: --confirm {digest}");
        }
    }
    if report.status == "applied" {
        let _ = writeln!(out, "Updated notes: {}", report.updated_count);
    } else if report.status == "partial" {
        if report.rollback_skipped_notes.is_empty() {
            let _ = writeln!(
                out,
                "Written notes: {} | Unwritten notes: {}",
                report.written_notes.len(),
                report.unwritten_notes.len()
            );
        } else {
            let _ = writeln!(
                out,
                "Written notes: {} | Rollback skipped: {} | Unwritten notes: {}",
                report.written_notes.len(),
                report.rollback_skipped_notes.len(),
                report.unwritten_notes.len()
            );
        }
        for item in &report.written_notes {
            let _ = writeln!(out, "  written: [{}] {}", item.layer.as_str(), item.id);
        }
        for item in &report.rollback_skipped_notes {
            let _ = writeln!(
                out,
                "  rollback skipped: [{}] {} ({})",
                item.layer.as_str(),
                item.id,
                sanitize_single_line(&item.relative_path)
            );
        }
        for item in &report.unwritten_notes {
            let _ = writeln!(out, "  unwritten: [{}] {}", item.layer.as_str(), item.id);
        }
        if let Some(err) = &report.partial_error {
            let _ = writeln!(out, "Error: {}", sanitize_single_line(err));
        }
    } else if report.status == "empty" {
        let _ = writeln!(out, "Nothing to update.");
    }
    out
}

/// Format an [`AgentsIndexReport`] as human-readable plain text.
#[must_use]
pub fn render_agents_index_plain(report: &AgentsIndexReport) -> String {
    let mut out = String::new();
    if !report.corrupt_files.is_empty() {
        let _ = writeln!(
            out,
            "Status: incomplete (team layers only; nothing written)"
        );
        write_corrupt_files(&mut out, &report.corrupt_files);
        return out;
    }
    match report.status.as_str() {
        "preview" => match &report.block {
            Some(block) => {
                out.push_str(block);
                out.push('\n');
            }
            None => {
                let _ = writeln!(
                    out,
                    "No active team-shared how notes found (private notes are excluded)."
                );
            }
        },
        other => {
            let (prefix, suffix) = match other {
                "ok" => ("OK:", "matches expected team how index"),
                "drift" => ("Drift:", "is out of date"),
                "updated" => ("Updated", "team how index"),
                "removed" => ("Removed stale index from", "team how index"),
                "unchanged" => ("Unchanged", "team how index"),
                _ => (other, "team how index"),
            };
            let _ = writeln!(
                out,
                "{prefix} {} {suffix} ({}/{} shown; private notes excluded).",
                report.agents_md, report.shown_count, report.note_count
            );
        }
    }
    if report.excluded_secret_count > 0 {
        let _ = writeln!(
            out,
            "Excluded {} team how note(s) flagged by secret scanner.",
            report.excluded_secret_count
        );
    }
    if report.excluded_personal_count > 0 {
        let _ = writeln!(
            out,
            "Excluded {} team how note(s) flagged for personal details.",
            report.excluded_personal_count
        );
    }
    out
}

fn write_corrupt_files(out: &mut String, corrupt: &[LayerCorruptFile]) {
    let _ = writeln!(out, "Corrupt files: {}", corrupt.len());
    for c in corrupt {
        let _ = writeln!(
            out,
            "- [{}] {}: {}",
            c.layer.as_str(),
            sanitize_single_line_capped(&c.relative_path, 160),
            sanitize_single_line_capped(&c.error, 200)
        );
    }
}

fn validate_handover_inputs(
    req: &HandoverRequest<'_>,
) -> Result<(String, Option<String>), HandoverError> {
    validate_single_line_arg("--from", req.from_owner)?;
    let safe_to = match &req.action {
        HandoverAction::Transfer { new_owner } => {
            validate_single_line_arg("--to", new_owner)?;
            if new_owner == req.from_owner {
                return Err(HandoverError::Usage(
                    "--to owner must differ from --from".to_owned(),
                ));
            }
            enforce_findings("--to", &scan_text("owner", new_owner), req.allow_personal)?;
            Some(safe_owner_display(new_owner, req.allow_personal))
        }
        HandoverAction::Archive => None,
    };
    Ok((
        safe_owner_display(req.from_owner, req.allow_personal),
        safe_to,
    ))
}

fn compute_handover_digest(
    action: &HandoverAction,
    from: &str,
    matched: &[&ScannedNote],
) -> String {
    let mut input = Vec::new();
    let tag = match action {
        HandoverAction::Transfer { new_owner } => format!("transfer:{new_owner}"),
        HandoverAction::Archive => "archive".to_owned(),
    };
    let mut push = |b: &[u8]| {
        input.extend_from_slice(&u64::try_from(b.len()).unwrap_or(u64::MAX).to_be_bytes());
        input.extend_from_slice(b);
    };
    push(b"passdown-handover-v1");
    push(tag.as_bytes());
    push(from.as_bytes());
    for e in matched {
        push(e.layer.as_str().as_bytes());
        push(e.note.header.id.as_str().as_bytes());
        push(e.relative_path.as_bytes());
        push(e.file_sha256.as_bytes());
    }
    sha256_hex(&input)
}

fn prepare_writes(
    matched: &[&ScannedNote],
    from_owner: &str,
    action: &HandoverAction,
    allow_personal: bool,
) -> Result<Vec<PreparedWrite>, HandoverError> {
    let archive_reason = matches!(action, HandoverAction::Archive)
        .then(|| build_archive_reason(from_owner, allow_personal));
    let mut out = Vec::with_capacity(matched.len());
    for e in matched {
        let mut updated = e.note.clone();
        match action {
            HandoverAction::Transfer { new_owner } => updated.header.owner.clone_from(new_owner),
            HandoverAction::Archive => {
                updated.header.status = Status::Withdrawn;
                updated.body.clear();
                updated.header.trigger_phrases.clear();
                updated.header.not_read.clear();
                for s in &mut updated.header.sources {
                    s.quotes.clear();
                    s.section = None;
                    s.symbol = None;
                }
                updated.header.status_reason.clone_from(&archive_reason);
            }
        }
        let safe_id = redact_if_secret("id", e.note.header.id.as_str());
        enforce_findings(
            &format!("note {safe_id}"),
            &scan_note(&updated).findings,
            allow_personal,
        )?;
        let serialized = serialize_note(&updated)
            .map_err(|err| HandoverError::Store(format!("serialize {safe_id}: {err}")))?;
        if serialized.len() > MAX_NOTE_BYTES {
            return Err(HandoverError::Store(format!(
                "updated note {safe_id} exceeds {MAX_NOTE_BYTES} bytes"
            )));
        }
        let reparsed = parse_note(&serialized)
            .map_err(|err| HandoverError::Store(format!("validate {safe_id}: {err}")))?;
        if reparsed.header != updated.header {
            return Err(HandoverError::Store(format!(
                "round-trip mismatch for {safe_id}"
            )));
        }
        out.push(PreparedWrite {
            item: HandoverItem {
                layer: e.layer,
                id: e.note.header.id.as_str().to_owned(),
                label: e.note.header.label.as_str().to_owned(),
                status: status_str(e.note.header.status).to_owned(),
                relative_path: e.relative_path.clone(),
                file_sha256: e.file_sha256.clone(),
                new_status: status_str(updated.header.status).to_owned(),
            },
            path: e.path.clone(),
            serialized,
        });
    }
    Ok(out)
}

enum ApplyResult {
    Applied(Vec<HandoverItem>),
    Partial {
        all: Vec<HandoverItem>,
        written: Vec<HandoverItem>,
        rollback_skipped: Vec<HandoverItem>,
        unwritten: Vec<HandoverItem>,
        error: String,
    },
}

struct PreflightWrite {
    write: PreparedWrite,
    orig_bytes: Vec<u8>,
}

struct StagedWrite {
    item: HandoverItem,
    dest: PathBuf,
    tmp_path: PathBuf,
    orig_bytes: Vec<u8>,
    new_bytes: Vec<u8>,
    private: bool,
    renamed: bool,
}

impl Drop for StagedWrite {
    fn drop(&mut self) {
        if !self.renamed {
            let _ = fs::remove_file(&self.tmp_path);
        }
    }
}

fn apply_writes(
    prepared: Vec<PreparedWrite>,
    target_map: &BTreeMap<NoteLayer, &LayerTarget>,
    ctx: &RepoContext,
) -> Result<ApplyResult, HandoverError> {
    let preflight = preflight_writes(prepared, target_map, ctx)?;
    let staged = stage_temp_files(preflight)?;
    commit_staged_writes(staged)
}

fn preflight_writes(
    prepared: Vec<PreparedWrite>,
    target_map: &BTreeMap<NoteLayer, &LayerTarget>,
    ctx: &RepoContext,
) -> Result<Vec<PreflightWrite>, HandoverError> {
    let mut out = Vec::with_capacity(prepared.len());
    for w in prepared {
        let target = target_map
            .get(&w.item.layer)
            .ok_or_else(|| HandoverError::Store("missing layer metadata".to_owned()))?;
        let Some(canon_dir) = check_layer_dir_safe(target, ctx)? else {
            return Err(HandoverError::UnsafePath(format!(
                "{} notes directory disappeared",
                target.layer.as_str()
            )));
        };
        let file_name =
            w.path.file_name().and_then(OsStr::to_str).ok_or_else(|| {
                HandoverError::UnsafePath("invalid destination file name".to_owned())
            })?;
        if w.path != target.notes_dir.join(file_name) {
            return Err(HandoverError::UnsafePath(
                "destination path changed unexpectedly".to_owned(),
            ));
        }
        let canon_file = check_file_and_canon(&w.path, "note file")?;
        if !canon_file.starts_with(&canon_dir) {
            return Err(HandoverError::UnsafePath(
                "note file escapes its layer directory".to_owned(),
            ));
        }
        let orig_bytes = read_regular_file_bounded(&w.path, MAX_NOTE_BYTES)?;
        if sha256_hex(&orig_bytes) != w.item.file_sha256 {
            return Err(HandoverError::UnsafePath(format!(
                "note {} changed concurrently before write; nothing was modified",
                w.item.relative_path
            )));
        }
        out.push(PreflightWrite {
            write: w,
            orig_bytes,
        });
    }
    Ok(out)
}

fn stage_temp_files(preflight: Vec<PreflightWrite>) -> Result<Vec<StagedWrite>, HandoverError> {
    let pid = std::process::id();
    let mut staged = Vec::with_capacity(preflight.len());
    for pf in preflight {
        let private = pf.write.item.layer == NoteLayer::Private;
        let (tmp_path, mut file) = create_staged_temp(&pf.write.path, pid, private)?;
        let new_bytes = pf.write.serialized.into_bytes();
        let entry = StagedWrite {
            item: pf.write.item,
            dest: pf.write.path,
            tmp_path,
            orig_bytes: pf.orig_bytes,
            new_bytes,
            private,
            renamed: false,
        };
        let write_res = file
            .write_all(&entry.new_bytes)
            .and_then(|()| file.sync_all());
        drop(file);
        if let Err(err) = write_res {
            return Err(HandoverError::Store(format!(
                "failed to stage {}: {err}; nothing was modified",
                entry.item.relative_path
            )));
        }
        // Ensure nothing mutated the staged entry away from a regular file.
        let _ = check_file_and_canon(&entry.tmp_path, "staged note temp file")?;
        staged.push(entry);
    }
    Ok(staged)
}

fn create_staged_temp(
    dest: &Path,
    pid: u32,
    private: bool,
) -> Result<(PathBuf, fs::File), HandoverError> {
    let file_name = dest
        .file_name()
        .ok_or_else(|| HandoverError::UnsafePath("invalid destination file name".to_owned()))?;
    let parent = dest
        .parent()
        .ok_or_else(|| HandoverError::UnsafePath("invalid destination parent".to_owned()))?;
    for _ in 0..32 {
        let seq = STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut tmp_name = OsString::from(".");
        tmp_name.push(file_name);
        tmp_name.push(format!(".handover.tmp.{pid}.{seq}"));
        let tmp_path = parent.join(tmp_name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = private;
        match opts.open(&tmp_path) {
            Ok(file) => return Ok((tmp_path, file)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(HandoverError::Store(format!(
                    "failed to create staging file in {}: {err}; nothing was modified",
                    parent.display()
                )));
            }
        }
    }
    Err(HandoverError::Store(
        "failed to allocate unique staging file name; nothing was modified".to_owned(),
    ))
}

fn commit_staged_writes(staged: Vec<StagedWrite>) -> Result<ApplyResult, HandoverError> {
    commit_staged_writes_with_hook(staged, |_| {})
}

fn commit_staged_writes_with_hook<F: FnMut(usize)>(
    mut staged: Vec<StagedWrite>,
    mut after_rename: F,
) -> Result<ApplyResult, HandoverError> {
    let mut failed: Option<(usize, String)> = None;
    for (idx, entry) in staged.iter_mut().enumerate() {
        match read_regular_file_bounded(&entry.dest, MAX_NOTE_BYTES) {
            Ok(current) if current == entry.orig_bytes => {}
            Ok(_) => {
                failed = Some((
                    idx,
                    format!(
                        "note {} changed concurrently before rename",
                        entry.item.relative_path
                    ),
                ));
                break;
            }
            Err(err) => {
                failed = Some((
                    idx,
                    format!("failed to re-check {}: {err}", entry.item.relative_path),
                ));
                break;
            }
        }
        match fs::rename(&entry.tmp_path, &entry.dest) {
            Ok(()) => {
                entry.renamed = true;
                after_rename(idx);
            }
            Err(err) => {
                failed = Some((
                    idx,
                    format!("failed to replace {}: {err}", entry.item.relative_path),
                ));
                break;
            }
        }
    }
    let Some((fail_idx, error)) = failed else {
        return Ok(ApplyResult::Applied(
            staged.iter().map(|s| s.item.clone()).collect(),
        ));
    };

    rollback_staged_writes(staged, fail_idx, error)
}

fn rollback_staged_writes(
    staged: Vec<StagedWrite>,
    fail_idx: usize,
    error: String,
) -> Result<ApplyResult, HandoverError> {
    let all: Vec<HandoverItem> = staged.iter().map(|s| s.item.clone()).collect();
    let mut written = Vec::new();
    let mut rollback_skipped = Vec::new();
    let mut unwritten = Vec::new();
    let mut rollback_notes = Vec::new();
    for (idx, entry) in staged.iter().enumerate().rev() {
        if idx >= fail_idx {
            unwritten.push(entry.item.clone());
            continue;
        }
        let matches_new = match read_regular_file_bounded(&entry.dest, MAX_NOTE_BYTES) {
            Ok(current) if current == entry.new_bytes => true,
            Ok(_) => {
                rollback_notes.push(format!(
                    "skipped rollback for {} (modified concurrently)",
                    entry.item.relative_path
                ));
                false
            }
            Err(err) => {
                rollback_notes.push(format!(
                    "skipped rollback for {} ({err})",
                    entry.item.relative_path
                ));
                false
            }
        };
        if !matches_new {
            rollback_skipped.push(entry.item.clone());
            continue;
        }
        let restore_res = if entry.private {
            write_atomic_private(&entry.dest, &entry.orig_bytes)
        } else {
            write_atomic(&entry.dest, &entry.orig_bytes)
        };
        match restore_res {
            Ok(()) => unwritten.push(entry.item.clone()),
            Err(err) => {
                rollback_notes.push(format!(
                    "failed to roll back {} ({err})",
                    entry.item.relative_path
                ));
                written.push(entry.item.clone());
            }
        }
    }
    // Remaining un-renamed temp files are removed when `staged` drops.
    drop(staged);
    let combined_error = if rollback_notes.is_empty() {
        error
    } else {
        format!("{error}; {}", rollback_notes.join("; "))
    };
    if written.is_empty() && rollback_skipped.is_empty() {
        return Err(HandoverError::Store(format!(
            "handover aborted and rolled back cleanly: {combined_error}"
        )));
    }
    written.reverse();
    rollback_skipped.reverse();
    unwritten.reverse();
    Ok(ApplyResult::Partial {
        all,
        written,
        rollback_skipped,
        unwritten,
        error: combined_error,
    })
}

fn build_archive_reason(from_owner: &str, allow_personal: bool) -> String {
    let raw = format!("Archived during handover from {from_owner}");
    let redact = scan_text("status_reason", &raw)
        .into_iter()
        .chain(scan_text("from", from_owner))
        .any(|f| {
            f.severity == Severity::Secret
                || (!allow_personal && f.severity == Severity::PersonalDetail)
        });
    if redact {
        REDACTED_ARCHIVE_REASON.to_owned()
    } else {
        sanitize_single_line_capped(&raw, 200)
    }
}

fn safe_owner_display(raw: &str, allow_personal: bool) -> String {
    let redact = scan_text("owner", raw).into_iter().any(|f| {
        f.severity == Severity::Secret
            || (!allow_personal && f.severity == Severity::PersonalDetail)
    });
    if redact {
        REDACTED.to_owned()
    } else {
        sanitize_single_line_capped(raw, 120)
    }
}

fn validate_single_line_arg(flag: &str, value: &str) -> Result<(), HandoverError> {
    if value.trim().is_empty() {
        return Err(HandoverError::Usage(format!("{flag} must not be empty")));
    }
    if value
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return Err(HandoverError::Usage(format!(
            "{flag} must not contain control or line-break characters"
        )));
    }
    Ok(())
}

fn enforce_findings(
    context: &str,
    findings: &[Finding],
    allow_personal: bool,
) -> Result<(), HandoverError> {
    let fmt = |items: &[&Finding]| {
        items
            .iter()
            .map(|f| format!("{} ({}): {}", f.field, f.rule, f.preview))
            .collect::<Vec<_>>()
            .join("; ")
    };
    let secrets: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.severity == Severity::Secret)
        .collect();
    if !secrets.is_empty() {
        return Err(HandoverError::SecretBlocked(format!(
            "{context}: {}",
            fmt(&secrets)
        )));
    }
    if !allow_personal {
        let personal: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.severity == Severity::PersonalDetail)
            .collect();
        if !personal.is_empty() {
            return Err(HandoverError::PersonalDetailBlocked(format!(
                "{context}: {}",
                fmt(&personal)
            )));
        }
    }
    Ok(())
}

fn digest_mismatch_err(given: &str) -> HandoverError {
    let trimmed = given.trim();
    let got = if trimmed.is_empty() {
        "<empty>".to_owned()
    } else if scan_text("confirm", trimmed)
        .iter()
        .any(|f| f.severity == Severity::Secret)
    {
        REDACTED.to_owned()
    } else {
        sanitize_single_line_capped(trimmed, 128)
    };
    HandoverError::DigestMismatch { got }
}

pub(crate) const fn status_str(status: Status) -> &'static str {
    match status {
        Status::Active => "active",
        Status::Wrong => "wrong",
        Status::Withdrawn => "withdrawn",
    }
}

fn resolve_repo_context(repo_root: &Path) -> Result<RepoContext, HandoverError> {
    let canon_repo = canonicalize_checked(repo_root, "repo root")?;
    let code_repo = discover_repo(&canon_repo)
        .map_err(|e| HandoverError::UnsafePath(format!("cannot inspect code repo: {e}")))?;
    Ok(RepoContext {
        canon_repo,
        code_repo,
    })
}

fn resolve_team_targets(
    ctx: &RepoContext,
    configured_external_dir: Option<&str>,
    external_repo_arg: Option<&Path>,
) -> Result<Vec<LayerTarget>, HandoverError> {
    let mut targets = vec![LayerTarget {
        layer: NoteLayer::Repo,
        root: ctx.canon_repo.clone(),
        notes_dir: ctx.canon_repo.join(".passdown").join("notes"),
        rel_prefix: ".passdown/notes",
    }];
    let ext_base = external_repo_arg.map(Path::to_path_buf).or_else(|| {
        configured_external_dir
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|raw| {
                let p = Path::new(raw);
                if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    ctx.canon_repo.join(p)
                }
            })
    });
    if let Some(raw_base) = ext_base {
        let base = strip_trailing_separators(&raw_base);
        let meta = fs::symlink_metadata(&base).map_err(|e| {
            HandoverError::UnsafePath(format!("cannot access external repository: {e}"))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(HandoverError::UnsafePath(
                "refusing symlinked or non-directory external repository".to_owned(),
            ));
        }
        let canon_ext = canonicalize_checked(&base, "external repository")?;
        if canon_ext.starts_with(&ctx.canon_repo) || is_inside_git_metadata(&canon_ext, ctx, false)
        {
            return Err(HandoverError::UnsafePath(
                "external repository must not reside inside the code repository or git metadata"
                    .to_owned(),
            ));
        }
        if let Some(code_info) = &ctx.code_repo {
            if let Some(ext_info) = discover_repo(&canon_ext).map_err(|e| {
                HandoverError::UnsafePath(format!("cannot inspect external repository: {e}"))
            })? {
                if ext_info.common_dir == code_info.common_dir
                    || ext_info.project_id == code_info.project_id
                {
                    return Err(HandoverError::UnsafePath(
                        "external repository belongs to the same git repository".to_owned(),
                    ));
                }
            }
        }
        targets.push(LayerTarget {
            layer: NoteLayer::External,
            notes_dir: canon_ext.join("notes"),
            root: canon_ext,
            rel_prefix: "notes",
        });
    }
    Ok(targets)
}

fn scan_layers(targets: &[LayerTarget], ctx: &RepoContext) -> Result<LayerScan, HandoverError> {
    let mut scan = LayerScan::default();
    let mut seen = BTreeSet::new();
    for target in targets {
        scan.layers_scanned.push(target.layer);
        if let Some(canon_dir) = check_layer_dir_safe(target, ctx)? {
            if seen.insert(canon_dir) {
                scan_single_dir(target, &mut scan)?;
            }
        }
    }
    scan.corrupt.sort_by(|a, b| {
        a.layer
            .cmp(&b.layer)
            .then_with(|| a.relative_path.cmp(&b.relative_path))
    });
    scan.notes.sort_by(|a, b| {
        a.layer
            .cmp(&b.layer)
            .then_with(|| a.note.header.id.as_str().cmp(b.note.header.id.as_str()))
    });
    Ok(scan)
}

fn check_layer_dir_safe(
    target: &LayerTarget,
    ctx: &RepoContext,
) -> Result<Option<PathBuf>, HandoverError> {
    match target.layer {
        NoteLayer::Repo => reject_symlink_components(&ctx.canon_repo, &[".passdown", "notes"])?,
        NoteLayer::External => {
            let meta = fs::symlink_metadata(&target.root).map_err(|e| {
                HandoverError::UnsafePath(format!("cannot inspect external root: {e}"))
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(HandoverError::UnsafePath(
                    "refusing symlinked or non-directory external root".to_owned(),
                ));
            }
            reject_symlink_components(&target.root, &["notes"])?;
        }
        NoteLayer::Private => {}
    }
    match fs::symlink_metadata(&target.notes_dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
            return Err(HandoverError::UnsafePath(format!(
                "refusing symlinked or non-directory {} notes path",
                target.layer.as_str()
            )));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) if err.kind() == ErrorKind::NotADirectory => {
            return Err(HandoverError::UnsafePath(format!(
                "{} notes parent path is not a directory",
                target.layer.as_str()
            )));
        }
        Err(err) => {
            return Err(HandoverError::Store(format!(
                "cannot inspect {} notes directory: {err}",
                target.layer.as_str()
            )))
        }
    }
    let canon_dir = canonicalize_checked(&target.notes_dir, "notes directory")?;
    let bad = match target.layer {
        NoteLayer::Private => false,
        NoteLayer::Repo => {
            !canon_dir.starts_with(&ctx.canon_repo) || is_inside_git_metadata(&canon_dir, ctx, true)
        }
        NoteLayer::External => {
            !canon_dir.starts_with(&target.root)
                || canon_dir.starts_with(&ctx.canon_repo)
                || is_inside_git_metadata(&canon_dir, ctx, false)
        }
    };
    if bad {
        return Err(HandoverError::UnsafePath(format!(
            "{} notes directory escapes root or enters git metadata",
            target.layer.as_str()
        )));
    }
    Ok(Some(canon_dir))
}

fn scan_single_dir(target: &LayerTarget, scan: &mut LayerScan) -> Result<(), HandoverError> {
    for entry_res in fs::read_dir(&target.notes_dir)
        .map_err(|e| HandoverError::Store(format!("failed to read notes dir: {e}")))?
    {
        let entry = entry_res
            .map_err(|e| HandoverError::Store(format!("failed to read dir entry: {e}")))?;
        let file_name = entry.file_name().to_string_lossy().into_owned();
        if file_name.starts_with('.') {
            continue;
        }
        let Some(stem) = file_name.strip_suffix(".md") else {
            continue;
        };
        let safe_file_name = if has_secret_text("file_name", &file_name) {
            "[redacted filename]".to_owned()
        } else {
            file_name.clone()
        };
        let relative_path = format!("{}/{safe_file_name}", target.rel_prefix);
        let safe_err = |msg: String| {
            if has_secret_text("error", &msg) {
                "error redacted (secret detected)".to_owned()
            } else {
                msg
            }
        };
        match NoteId::parse(stem) {
            Ok(id) => match read_and_parse_note(&entry.path(), &id) {
                Ok((note, file_sha256)) => scan.notes.push(ScannedNote {
                    layer: target.layer,
                    path: entry.path(),
                    relative_path,
                    file_sha256,
                    note,
                }),
                Err(error) => scan.corrupt.push(LayerCorruptFile {
                    layer: target.layer,
                    relative_path,
                    error: safe_err(error),
                }),
            },
            Err(err) => scan.corrupt.push(LayerCorruptFile {
                layer: target.layer,
                relative_path,
                error: safe_err(err.to_string()),
            }),
        }
    }
    Ok(())
}

fn read_and_parse_note(path: &Path, expected_id: &NoteId) -> Result<(Note, String), String> {
    let bytes = read_regular_file_bounded(path, MAX_NOTE_BYTES).map_err(|e| e.to_string())?;
    let sha256 = sha256_hex(&bytes);
    let text = std::str::from_utf8(&bytes).map_err(|_| NoteError::InvalidUtf8.to_string())?;
    let note = parse_note(text).map_err(|e| e.to_string())?;
    if note.header.id != *expected_id {
        return Err(NoteError::IdMismatch {
            expected: redact_if_secret("id", expected_id.as_str()),
            found: redact_if_secret("id", note.header.id.as_str()),
        }
        .to_string());
    }
    Ok((note, sha256))
}

fn display_file_name(path: &Path) -> &str {
    path.file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("note file")
}

fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, HandoverError> {
    let _ = check_file_and_canon(path, "file")?;
    let name = display_file_name(path);
    let pre_meta = fs::symlink_metadata(path)
        .map_err(|e| HandoverError::UnsafePath(format!("cannot inspect file: {e}")))?;
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(HandoverError::UnsafePath(
            "refusing symlink or non-regular file".to_owned(),
        ));
    }
    let file = fs::File::open(path)
        .map_err(|e| HandoverError::Store(format!("cannot open {name}: {e}")))?;
    let open_meta = file
        .metadata()
        .map_err(|e| HandoverError::Store(format!("cannot stat {name}: {e}")))?;
    if !open_meta.is_file() {
        return Err(HandoverError::UnsafePath(
            "refusing non-regular file".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if open_meta.dev() != pre_meta.dev() || open_meta.ino() != pre_meta.ino() {
            return Err(HandoverError::UnsafePath(
                "file changed during open (possible symlink swap)".to_owned(),
            ));
        }
    }
    let mut bytes = Vec::new();
    file.take(u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX))
        .read_to_end(&mut bytes)
        .map_err(|e| HandoverError::Store(format!("cannot read {name}: {e}")))?;
    if bytes.len() > max_bytes {
        return Err(HandoverError::Store(format!(
            "file {name} exceeds maximum size of {max_bytes} bytes"
        )));
    }
    Ok(bytes)
}

fn select_team_how_notes(notes: &[ScannedNote]) -> (Vec<&Note>, usize, usize) {
    let rank = |s: Status| match s {
        Status::Active => 0u8,
        Status::Wrong => 1u8,
        Status::Withdrawn => 2u8,
    };
    let mut merged: BTreeMap<&str, &Note> = BTreeMap::new();
    for entry in notes {
        let id = entry.note.header.id.as_str();
        if merged
            .get(id)
            .is_none_or(|cur| rank(entry.note.header.status) > rank(cur.header.status))
        {
            merged.insert(id, &entry.note);
        }
    }
    let (mut eligible, mut excluded_secrets, mut excluded_personal) = (Vec::new(), 0usize, 0usize);
    for note in merged.into_values() {
        if note.header.status == Status::Active
            && note.header.sharing == Sharing::Team
            && note.header.label == Label::How
        {
            let report = scan_note(note);
            if report.has_secrets() {
                excluded_secrets += 1;
            } else if report.has_personal_details() {
                excluded_personal += 1;
            } else {
                eligible.push(note);
            }
        }
    }
    (eligible, excluded_secrets, excluded_personal)
}

fn cites_agents_md(note: &Note, repo_root: &Path, agents_md: &Path) -> bool {
    let canon_agents = fs::canonicalize(agents_md).ok();
    note.header.sources.iter().any(|src| {
        if matches!(src.kind, SourceKind::External | SourceKind::Command) {
            return false;
        }
        let norm = normalize_lexically(Path::new(&src.location));
        if norm
            .to_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("AGENTS.md"))
        {
            return true;
        }
        if let Some(canon_target) = &canon_agents {
            if let Ok(resolved) = fs::canonicalize(repo_root.join(&src.location)) {
                return &resolved == canon_target;
            }
        }
        false
    })
}

fn format_index_block(
    notes: &[&Note],
    repo_root: &Path,
    agents_md: &Path,
    today: CalendarDate,
) -> Option<String> {
    if notes.is_empty() {
        return None;
    }
    let esc = |s: &str| s.replace("<!--", "&lt;!--").replace("-->", "--&gt;");
    let mut lines = vec![
        INDEX_START_MARKER.to_owned(),
        "## Passdown how notes (team-shared)".to_owned(),
    ];
    for note in notes.iter().take(MAX_INDEX_ENTRIES) {
        let raw_hint = if !note.header.trigger_phrases.is_empty() {
            note.header
                .trigger_phrases
                .iter()
                .take(2)
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        } else if let Some(pin) = note.header.pinned_to.first() {
            format!("{}: {}", pin_kind_str(pin.kind), pin.value)
        } else {
            "how".to_owned()
        };
        let hint = esc(&sanitize_single_line_capped(&raw_hint, 60));
        // Notes citing the root AGENTS.md itself always render as pointers so
        // writing the managed index block cannot invalidate its own hash check.
        let show_body = !cites_agents_md(note, repo_root, agents_md)
            && matches!(
                check_note(
                    note,
                    &CheckOptions {
                        repo_root: Some(repo_root),
                        today,
                        audience: Audience::Team,
                        blind_review: false,
                        external_snapshots: &[],
                    },
                )
                .verdict,
                Verdict::Valid | Verdict::UncheckedHow { .. }
            );
        if show_body {
            let first_line = note
                .body
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("See note for steps.");
            let stripped = first_line.trim_start_matches('#').trim();
            let summary_base = if stripped.is_empty() {
                first_line
            } else {
                stripped
            };
            lines.push(format!(
                "- `{}` ({hint}): {}",
                note.header.id,
                esc(&sanitize_single_line_capped(summary_base, 90))
            ));
        } else {
            lines.push(format!(
                "- `{}` ({hint}): run `passdown show {}`",
                note.header.id, note.header.id
            ));
        }
    }
    if notes.len() > MAX_INDEX_ENTRIES {
        lines.push(format!(
            "- + {} more; run `passdown search`",
            notes.len() - MAX_INDEX_ENTRIES
        ));
    }
    lines.push(INDEX_END_MARKER.to_owned());
    Some(lines.join("\n"))
}

pub(crate) const fn pin_kind_str(kind: PinKind) -> &'static str {
    match kind {
        PinKind::File => "file",
        PinKind::Folder => "folder",
        PinKind::Glob => "glob",
        PinKind::Document => "document",
        PinKind::WebPage => "web_page",
        PinKind::Command => "command",
        PinKind::Workflow => "workflow",
        PinKind::Branch => "branch",
    }
}

fn read_agents_md_checked(path: &Path, ctx: &RepoContext) -> Result<Option<String>, HandoverError> {
    if is_inside_git_metadata(path, ctx, true) {
        return Err(HandoverError::UnsafePath(
            "AGENTS.md path must not reside inside git metadata".to_owned(),
        ));
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(HandoverError::UnsafePath(
                "refusing symlinked or non-regular AGENTS.md".to_owned(),
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(HandoverError::Store(format!(
                "cannot inspect AGENTS.md: {err}"
            )))
        }
    }
    let bytes = read_regular_file_bounded(path, MAX_AGENTS_MD_BYTES)?;
    std::str::from_utf8(&bytes)
        .map(|s| Some(s.to_owned()))
        .map_err(|_| HandoverError::Store("AGENTS.md is not valid UTF-8".to_owned()))
}

fn find_index_block_span(content: &str) -> Result<Option<(usize, usize)>, HandoverError> {
    let (mut starts, mut ends, mut offset) = (Vec::new(), Vec::new(), 0usize);
    for line in content.split_inclusive('\n') {
        let no_lf = line.strip_suffix('\n').unwrap_or(line);
        let stripped = no_lf.strip_suffix('\r').unwrap_or(no_lf);
        match stripped.trim() {
            INDEX_START_MARKER => starts.push(offset),
            INDEX_END_MARKER => ends.push((offset, offset + stripped.len())),
            _ => {}
        }
        offset += line.len();
    }
    match (starts.as_slice(), ends.as_slice()) {
        ([], []) => Ok(None),
        ([s], [(e_start, e_end)]) if s < e_start => Ok(Some((*s, *e_end))),
        ([_], []) => Err(HandoverError::MalformedMarkers(
            "start marker without matching end marker".to_owned(),
        )),
        ([], [_]) => Err(HandoverError::MalformedMarkers(
            "end marker without matching start marker".to_owned(),
        )),
        ([_], [(_e, _)]) => Err(HandoverError::MalformedMarkers(
            "end marker appears before start marker".to_owned(),
        )),
        _ => Err(HandoverError::MalformedMarkers(
            "duplicate start or end markers".to_owned(),
        )),
    }
}

fn is_agents_md_in_sync(
    existing: Option<&str>,
    expected: Option<&str>,
) -> Result<bool, HandoverError> {
    let Some(content) = existing else {
        return Ok(expected.is_none());
    };
    match (find_index_block_span(content)?, expected) {
        (None, None) => Ok(true),
        (Some((s, e)), Some(block)) => {
            Ok(normalize_line_endings(content.get(s..e).unwrap_or("")) == block)
        }
        _ => Ok(false),
    }
}

fn apply_agents_md_write(
    path: &Path,
    ctx: &RepoContext,
    expected: Option<&str>,
) -> Result<&'static str, HandoverError> {
    let existing = read_agents_md_checked(path, ctx)?;
    let (next, status) = match (existing.as_deref(), expected) {
        (None, None) => return Ok("unchanged"),
        (None, Some(block)) => (format!("{block}\n"), "updated"),
        (Some(content), expected_opt) => match (find_index_block_span(content)?, expected_opt) {
            (None, None) => return Ok("unchanged"),
            (Some((s, e)), Some(block)) => {
                if normalize_line_endings(content.get(s..e).unwrap_or("")) == block {
                    return Ok("unchanged");
                }
                (
                    format!(
                        "{}{block}{}",
                        content.get(..s).unwrap_or(""),
                        content.get(e..).unwrap_or("")
                    ),
                    "updated",
                )
            }
            (None, Some(block)) => {
                let sep = if content.is_empty() || ends_with_blank_line(content) {
                    ""
                } else if content.ends_with("\r\n") {
                    "\r\n"
                } else if content.ends_with('\n') {
                    "\n"
                } else {
                    "\n\n"
                };
                (format!("{content}{sep}{block}\n"), "updated")
            }
            (Some((s, e)), None) => {
                let prefix = content.get(..s).unwrap_or("");
                let raw_suffix = content.get(e..).unwrap_or("");
                let suffix = raw_suffix
                    .strip_prefix("\r\n")
                    .or_else(|| raw_suffix.strip_prefix('\n'))
                    .unwrap_or(raw_suffix);
                let out = if suffix.is_empty() {
                    strip_eof_blank_line(prefix)
                } else {
                    format!("{prefix}{suffix}")
                };
                (out, "removed")
            }
        },
    };
    let recheck = read_agents_md_checked(path, ctx)?;
    if recheck != existing {
        return Err(HandoverError::UnsafePath(
            "AGENTS.md changed concurrently before write; aborting".to_owned(),
        ));
    }
    write_atomic(path, next.as_bytes()).map_err(|e| HandoverError::Store(e.to_string()))?;
    Ok(status)
}

fn ends_with_blank_line(content: &str) -> bool {
    content
        .strip_suffix("\r\n")
        .or_else(|| content.strip_suffix('\n'))
        .is_some_and(|rest| rest.ends_with('\n'))
}

fn strip_eof_blank_line(prefix: &str) -> String {
    if let Some(without_last) = prefix
        .strip_suffix("\r\n")
        .or_else(|| prefix.strip_suffix('\n'))
    {
        if without_last.ends_with('\n') {
            return without_last.to_owned();
        }
    }
    prefix.to_owned()
}

fn strip_trailing_separators(path: &Path) -> PathBuf {
    let normalized: PathBuf = path.components().collect();
    if normalized.as_os_str().is_empty() {
        path.to_path_buf()
    } else {
        normalized
    }
}

fn canonicalize_checked(path: &Path, label: &str) -> Result<PathBuf, HandoverError> {
    fs::canonicalize(path)
        .map_err(|e| HandoverError::UnsafePath(format!("cannot resolve {label}: {e}")))
}

fn check_file_and_canon(path: &Path, label: &str) -> Result<PathBuf, HandoverError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| HandoverError::UnsafePath(format!("cannot inspect {label}: {e}")))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(HandoverError::UnsafePath(format!(
            "refusing symlink or non-regular {label}"
        )));
    }
    canonicalize_checked(path, label)
}

fn reject_symlink_components(base: &Path, rel_parts: &[&str]) -> Result<(), HandoverError> {
    let mut current = base.to_path_buf();
    for part in rel_parts {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(HandoverError::UnsafePath(format!(
                    "refusing symlinked path component {}",
                    current.display()
                )));
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(HandoverError::UnsafePath(format!(
                    "cannot inspect {}: {err}",
                    current.display()
                )))
            }
        }
    }
    Ok(())
}

fn is_inside_git_metadata(
    path: &Path,
    ctx: &RepoContext,
    allow_worktree_under_common: bool,
) -> bool {
    if path.starts_with(ctx.canon_repo.join(".git"))
        || path
            .components()
            .any(|c| c == Component::Normal(OsStr::new(".git")))
    {
        return true;
    }
    if let Some(info) = &ctx.code_repo {
        if path.starts_with(&info.git_dir) {
            return true;
        }
        if path.starts_with(&info.common_dir)
            && !(allow_worktree_under_common && is_bare_worktree_path(path, &ctx.canon_repo, info))
        {
            return true;
        }
    }
    false
}

fn is_bare_worktree_path(path: &Path, canon_repo: &Path, info: &RepoInfo) -> bool {
    if !canon_repo.starts_with(&info.common_dir)
        || canon_repo == info.common_dir
        || canon_repo.starts_with(&info.git_dir)
        || !path.starts_with(canon_repo)
    {
        return false;
    }
    let Some(Component::Normal(first)) = canon_repo
        .strip_prefix(&info.common_dir)
        .ok()
        .and_then(|r| r.components().next())
    else {
        return false;
    };
    first.to_str().is_some_and(|name| {
        !GIT_META_NAMES
            .split('|')
            .any(|entry| !entry.is_empty() && entry == name)
            && !name.starts_with("BISECT_")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_staged_pair(
        dir: &Path,
    ) -> Result<(PathBuf, PathBuf, Vec<StagedWrite>), Box<dyn std::error::Error>> {
        let p0 = dir.join("n0.md");
        let p1 = dir.join("n1.md");
        fs::write(&p0, b"orig-0")?;
        fs::write(&p1, b"orig-1")?;
        let mk = |id: &str, path: &Path, orig: &[u8], new_s: &str| PreparedWrite {
            item: HandoverItem {
                layer: NoteLayer::Repo,
                id: id.to_owned(),
                label: "why".to_owned(),
                status: "active".to_owned(),
                relative_path: format!(".passdown/notes/{id}.md"),
                file_sha256: sha256_hex(orig),
                new_status: "active".to_owned(),
            },
            path: path.to_path_buf(),
            serialized: new_s.to_owned(),
        };
        let staged = stage_temp_files(vec![
            PreflightWrite {
                write: mk("n0", &p0, b"orig-0", "new-0"),
                orig_bytes: b"orig-0".to_vec(),
            },
            PreflightWrite {
                write: mk("n1", &p1, b"orig-1", "new-1"),
                orig_bytes: b"orig-1".to_vec(),
            },
        ])?;
        Ok((p0, p1, staged))
    }

    #[test]
    fn commit_rolls_back_when_later_note_changes_before_rename(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let (p0, p1, staged) = test_staged_pair(tmp.path())?;
        fs::write(&p1, b"concurrent-1")?;
        let err = commit_staged_writes(staged)
            .err()
            .ok_or("expected rollback error")?;
        assert!(err.to_string().contains("rolled back cleanly"), "{err}");
        assert!(
            err.to_string()
                .contains("changed concurrently before rename"),
            "{err}"
        );
        assert_eq!(fs::read(&p0)?, b"orig-0");
        assert_eq!(fs::read(&p1)?, b"concurrent-1");
        assert_eq!(fs::read_dir(tmp.path())?.count(), 2);
        Ok(())
    }

    #[test]
    fn commit_skips_rollback_if_renamed_note_was_modified_concurrently(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let (p0, p1, staged) = test_staged_pair(tmp.path())?;
        let res = commit_staged_writes_with_hook(staged, |idx| {
            if idx == 0 {
                let _ = fs::write(&p0, b"external-edit-0");
                let _ = fs::write(&p1, b"concurrent-1");
            }
        })?;
        match res {
            ApplyResult::Partial {
                written,
                rollback_skipped,
                unwritten,
                error,
                ..
            } => {
                assert_eq!(written, [] as [HandoverItem; 0]);
                assert_eq!(rollback_skipped.len(), 1);
                assert_eq!(rollback_skipped[0].id, "n0");
                assert_eq!(unwritten.len(), 1);
                assert_eq!(unwritten[0].id, "n1");
                assert!(
                    error.contains("skipped rollback for .passdown/notes/n0.md"),
                    "{error}"
                );
            }
            ApplyResult::Applied(_) => return Err("expected partial outcome".into()),
        }
        assert_eq!(fs::read(&p0)?, b"external-edit-0");
        assert_eq!(fs::read(&p1)?, b"concurrent-1");
        assert_eq!(fs::read_dir(tmp.path())?.count(), 2);
        Ok(())
    }

    #[test]
    fn render_handover_plain_keeps_all_partial_rollback_paths_and_separates_skipped() {
        let mk = |layer: NoteLayer, id: &str, rel: &str| HandoverItem {
            layer,
            id: id.to_owned(),
            label: "why".to_owned(),
            status: "active".to_owned(),
            relative_path: rel.to_owned(),
            file_sha256: "deadbeef01234567".to_owned(),
            new_status: "active".to_owned(),
        };
        let n0 = mk(
            NoteLayer::Private,
            "note-alpha",
            "notes/note-alpha-with-a-very-long-relative-path-segment-one.md",
        );
        let n1 = mk(
            NoteLayer::Repo,
            "note-beta",
            ".passdown/notes/note-beta-with-a-very-long-relative-path-segment-two.md",
        );
        let n2 = mk(
            NoteLayer::External,
            "note-gamma",
            "notes/note-gamma-with-a-very-long-relative-path-segment-three.md",
        );
        let n3 = mk(
            NoteLayer::External,
            "note-delta",
            "notes/note-delta-with-a-very-long-relative-path-segment-four.md",
        );
        let partial_error = format!(
            "failed to replace {}; skipped rollback for {} (modified concurrently); \
             skipped rollback for {} (modified concurrently); failed to roll back {} (disk full)",
            n3.relative_path, n0.relative_path, n1.relative_path, n2.relative_path
        );
        assert!(partial_error.len() > 240);
        let report = HandoverReport {
            status: "partial".to_owned(),
            action: "transfer".to_owned(),
            from: "alice".to_owned(),
            to: Some("bob".to_owned()),
            layers_scanned: vec![NoteLayer::Private, NoteLayer::Repo, NoteLayer::External],
            matched_count: 4,
            updated_count: 1,
            digest: Some("abcd".to_owned()),
            notes: vec![n0.clone(), n1.clone(), n2.clone(), n3.clone()],
            corrupt_files: Vec::new(),
            written_notes: vec![n2.clone()],
            rollback_skipped_notes: vec![n0.clone(), n1.clone()],
            unwritten_notes: vec![n3.clone()],
            partial_error: Some(partial_error),
        };
        let rendered = render_handover_plain(&report);
        assert!(
            rendered.contains("Written notes: 1 | Rollback skipped: 2 | Unwritten notes: 1"),
            "{rendered}"
        );
        assert!(
            rendered.contains("  written: [external] note-gamma\n"),
            "{rendered}"
        );
        assert!(
            !rendered.contains("  written: [private] note-alpha"),
            "{rendered}"
        );
        assert!(
            !rendered.contains("  written: [repo] note-beta"),
            "{rendered}"
        );
        assert!(
            rendered.contains(&format!(
                "  rollback skipped: [private] note-alpha ({})",
                n0.relative_path
            )),
            "{rendered}"
        );
        assert!(
            rendered.contains(&format!(
                "  rollback skipped: [repo] note-beta ({})",
                n1.relative_path
            )),
            "{rendered}"
        );
        for item in [&n0, &n1, &n2, &n3] {
            assert!(
                rendered.contains(&item.relative_path),
                "missing {} in:\n{rendered}",
                item.relative_path
            );
        }
    }

    #[test]
    fn stage_temp_files_cleans_up_earlier_temp_when_later_parent_missing(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let p0 = tmp.path().join("n0.md");
        fs::write(&p0, b"orig-0")?;
        let missing_p1 = tmp.path().join("vanished-dir").join("n1.md");
        let mk = |id: &str, path: &Path, orig: &[u8], new_s: &str| PreparedWrite {
            item: HandoverItem {
                layer: NoteLayer::External,
                id: id.to_owned(),
                label: "why".to_owned(),
                status: "active".to_owned(),
                relative_path: format!("notes/{id}.md"),
                file_sha256: sha256_hex(orig),
                new_status: "active".to_owned(),
            },
            path: path.to_path_buf(),
            serialized: new_s.to_owned(),
        };
        let err = stage_temp_files(vec![
            PreflightWrite {
                write: mk("n0", &p0, b"orig-0", "new-0"),
                orig_bytes: b"orig-0".to_vec(),
            },
            PreflightWrite {
                write: mk("n1", &missing_p1, b"orig-1", "new-1"),
                orig_bytes: b"orig-1".to_vec(),
            },
        ])
        .err()
        .ok_or("expected staging error")?;
        assert!(
            err.to_string().contains("failed to create staging file"),
            "{err}"
        );
        assert_eq!(fs::read(&p0)?, b"orig-0");
        assert_eq!(fs::read_dir(tmp.path())?.count(), 1);
        Ok(())
    }
}
