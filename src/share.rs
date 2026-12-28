#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde::Serialize;

use crate::note::{
    parse_note, serialize_note, CalendarDate, Note, NoteId, Sharing, SourceKind, Status,
    MAX_NOTE_BYTES,
};
use crate::project::{
    discover_repo, load_project_config, save_project_config, ProjectPaths, RepoInfo,
};
use crate::sanitize::sanitize_single_line_capped;
use crate::secrets::{redact_if_secret, sanitize_or_redact_secret, scan_note, Finding, Severity};
use crate::section::sha256_hex;
use crate::store::{write_atomic, CorruptNote, ProjectLock};
use crate::truth_check::{check_note, is_only_offline_external, Audience, CheckOptions, Verdict};

const REVIEW_LOCK_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_SYMLINK_HOPS: usize = 40;

/// Destination category for a shared note.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareTargetKind {
    Code,
    External,
}

impl ShareTargetKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::External => "external",
        }
    }
}

/// Shareable active private note returned by `passdown review`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReviewItem {
    pub id: String,
    pub label: String,
    pub evidence: String,
    pub owner: String,
    pub target_kind: ShareTargetKind,
    pub pointers: Vec<String>,
}

/// Wrong, expired, or stale note needing attention in `passdown review`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AttentionItem {
    pub id: String,
    pub label: String,
    pub verdict: String,
    pub reasons: Vec<String>,
    pub pointers: Vec<String>,
}

/// Corrupt note file entry included in review output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CorruptReviewItem {
    pub file_name: String,
    pub error: String,
}

/// Full structured report produced by [`build_review_report`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReviewReport {
    pub shareable: Vec<ReviewItem>,
    pub needs_attention: Vec<AttentionItem>,
    pub dismissed_count: usize,
    pub corrupt_count: usize,
    pub corrupt_files: Vec<CorruptReviewItem>,
}

/// Errors returned while dismissing review items or sharing notes.
#[derive(Debug, thiserror::Error)]
pub enum ShareError {
    #[error("project error: {0}")]
    Project(String),

    #[error("store error: {0}")]
    Store(String),

    #[error("note {0:?} is not eligible to share: {1}")]
    Ineligible(String, String),

    #[error("refused to share note {id:?}; secret detected: {summary}")]
    SecretBlocked { id: String, summary: String },

    #[error(
        "refused to share note {id:?} (pass --allow-personal to include personal details): {summary}"
    )]
    PersonalDetailBlocked { id: String, summary: String },

    #[error(
        "refused to share note {id:?}: expired on {expires} (pass --allow-expired to share anyway)"
    )]
    Expired { id: String, expires: CalendarDate },

    #[error("destination error: {0}")]
    Destination(String),

    #[error(
        "approval digest mismatch for {got}. Nothing was written; re-run preview to see the current digest."
    )]
    DigestMismatch { got: String },

    #[error("note {id:?} is already shared with identical content at {destination}")]
    AlreadyShared { id: String, destination: String },

    #[error("cannot revive withdrawn note at destination {0}")]
    CannotReviveWithdrawn(String),

    #[error("cannot overwrite note marked wrong at destination {0}")]
    CannotOverwriteWrong(String),
}

/// Inputs for preparing a note share preview/plan.
#[derive(Debug, Clone)]
pub struct ShareRequest<'a> {
    pub note: &'a Note,
    pub repo_root: &'a Path,
    pub external_repo_arg: Option<&'a Path>,
    pub configured_external_dir: Option<&'a str>,
    pub allow_personal: bool,
    pub today: CalendarDate,
    pub allow_expired: bool,
}

/// Validated share preview containing the exact bytes and approval digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharePlan {
    pub note: Note,
    pub target_kind: ShareTargetKind,
    pub destination: PathBuf,
    pub serialized_content: String,
    pub digest: String,
    pub replaces_existing: bool,
    pub replaced_content_sha256: Option<String>,
    pub personal_detail_warnings: Vec<String>,
}

/// Result of running [`execute_share`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareOutcome {
    Preview(SharePlan),
    Shared(SharePlan),
}

/// Classify notes into shareable private active notes and stale/wrong notes
/// needing attention.
#[must_use]
pub fn build_review_report(
    notes: &[Note],
    corrupt: &[CorruptNote],
    dismissed_ids: &[String],
    already_shared_ids: &BTreeSet<String>,
    repo_root: &Path,
    today: CalendarDate,
) -> ReviewReport {
    let dismissed: BTreeSet<&str> = dismissed_ids.iter().map(String::as_str).collect();
    let opts = CheckOptions {
        repo_root: Some(repo_root),
        today,
        audience: Audience::SelfAuthor,
        blind_review: false,
        external_snapshots: &[],
    };

    let mut shareable = Vec::new();
    let mut needs_attention = Vec::new();
    let mut dismissed_count = 0usize;

    for note in notes {
        if note.header.status == Status::Withdrawn {
            continue;
        }
        let outcome = check_note(note, &opts);
        if scan_note(note).has_secrets() {
            needs_attention.push(AttentionItem {
                id: redact_if_secret("id", note.header.id.as_str()),
                label: note.header.label.as_str().to_owned(),
                verdict: outcome.verdict.as_str().to_owned(),
                reasons: vec!["blocked: secret detected; fields hidden".to_owned()],
                pointers: Vec::new(),
            });
            continue;
        }
        let pointers: Vec<String> = outcome
            .pointers
            .iter()
            .map(|p| sanitize_single_line_capped(p, 200))
            .collect();

        if note.header.status == Status::Wrong {
            let mut reasons = vec!["marked as wrong".to_owned()];
            if let Some(reason) = &note.header.status_reason {
                reasons.push(sanitize_single_line_capped(reason, 200));
            }
            needs_attention.push(AttentionItem {
                id: note.header.id.as_str().to_owned(),
                label: note.header.label.as_str().to_owned(),
                verdict: outcome.verdict.as_str().to_owned(),
                reasons,
                pointers,
            });
            continue;
        }

        let is_offline_external = is_only_offline_external(note, &outcome);
        let is_broken_or_stale = !is_offline_external
            && matches!(
                outcome.verdict,
                Verdict::PointersOnly { .. } | Verdict::FileChangedSince { .. }
            );
        if is_broken_or_stale {
            needs_attention.push(AttentionItem {
                id: note.header.id.as_str().to_owned(),
                label: note.header.label.as_str().to_owned(),
                verdict: outcome.verdict.as_str().to_owned(),
                reasons: attention_reasons(&outcome.verdict),
                pointers,
            });
            continue;
        }

        if note.header.sharing != Sharing::Private
            || already_shared_ids.contains(note.header.id.as_str())
        {
            continue;
        }
        if dismissed.contains(note.header.id.as_str()) {
            dismissed_count += 1;
            continue;
        }

        let target_kind = if has_external_source(note) {
            ShareTargetKind::External
        } else {
            ShareTargetKind::Code
        };
        shareable.push(ReviewItem {
            id: note.header.id.as_str().to_owned(),
            label: note.header.label.as_str().to_owned(),
            evidence: note.header.evidence.as_str().to_owned(),
            owner: sanitize_single_line_capped(&note.header.owner, 120),
            target_kind,
            pointers,
        });
    }

    let corrupt_files = sanitize_corrupt_review_items(corrupt);

    ReviewReport {
        shareable,
        needs_attention,
        dismissed_count,
        corrupt_count: corrupt_files.len(),
        corrupt_files,
    }
}

fn sanitize_corrupt_review_items(corrupt: &[CorruptNote]) -> Vec<CorruptReviewItem> {
    corrupt
        .iter()
        .map(|c| CorruptReviewItem {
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
        .collect()
}

/// Atomically add `note_id` to `dismissed_review_ids` in `project.toml` under
/// the per-project lock.
///
/// Returns `(already_dismissed, updated_ids)`.
///
/// # Errors
///
/// Returns [`ShareError`] if locking, reading, or saving `project.toml` fails.
pub fn dismiss_review_note(
    paths: &ProjectPaths,
    note_id: &NoteId,
) -> Result<(bool, Vec<String>), ShareError> {
    let _lock = ProjectLock::acquire(&paths.state_dir, REVIEW_LOCK_TIMEOUT)
        .map_err(|err| ShareError::Store(err.to_string()))?;
    let mut cfg = load_project_config(paths)
        .map_err(|err| ShareError::Project(err.to_string()))?
        .ok_or_else(|| ShareError::Project("project.toml not found".to_owned()))?;

    let id_str = note_id.as_str();
    let already_dismissed = cfg.dismissed_review_ids.iter().any(|item| item == id_str);
    if !already_dismissed {
        cfg.dismissed_review_ids.push(id_str.to_owned());
        cfg.dismissed_review_ids.sort();
        cfg.dismissed_review_ids.dedup();
        save_project_config(paths, &cfg).map_err(|err| ShareError::Project(err.to_string()))?;
    }
    Ok((already_dismissed, cfg.dismissed_review_ids))
}

/// Validate eligibility, destination isolation, secrets/PII, and compute the
/// approval digest for sharing a note with the team.
///
/// Never writes any files.
///
/// # Errors
///
/// Returns [`ShareError`] when the note is ineligible, contains secrets or
/// disallowed personal details, targets an unsafe destination, or would
/// overwrite a withdrawn/wrong destination file.
pub fn prepare_share(req: &ShareRequest<'_>) -> Result<SharePlan, ShareError> {
    let note = req.note;
    let id_str = note.header.id.as_str();
    let target_kind = validate_share_eligibility(note, req.today, req.allow_expired)?;

    let canon_repo = fs::canonicalize(req.repo_root)
        .map_err(|err| ShareError::Destination(format!("cannot resolve repo root: {err}")))?;
    let code_repo = discover_repo(&canon_repo)
        .map_err(|err| ShareError::Destination(format!("cannot inspect code repository: {err}")))?;
    let destination = resolve_share_destination(
        target_kind,
        &note.header.id,
        &canon_repo,
        code_repo.as_ref(),
        req.external_repo_arg,
        req.configured_external_dir,
    )?;

    let mut team_note = note.clone();
    team_note.header.sharing = Sharing::Team;
    let serialized_content = serialize_note(&team_note)
        .map_err(|err| ShareError::Ineligible(redact_if_secret("id", id_str), err.to_string()))?;

    let personal_detail_warnings = enforce_share_scan(&team_note, id_str, req.allow_personal)?;
    let replaced_content_sha256 = check_destination_existing_status(&destination)?;
    let replaces_existing = replaced_content_sha256.is_some();

    let digest = compute_share_digest(
        &team_note.header.id,
        &team_note.header.owner,
        &destination,
        &serialized_content,
        replaced_content_sha256.as_deref(),
    );

    Ok(SharePlan {
        note: team_note,
        target_kind,
        destination,
        serialized_content,
        digest,
        replaces_existing,
        replaced_content_sha256,
        personal_detail_warnings,
    })
}

fn validate_share_eligibility(
    note: &Note,
    today: CalendarDate,
    allow_expired: bool,
) -> Result<ShareTargetKind, ShareError> {
    let id_str = note.header.id.as_str();
    if note.header.status == Status::Withdrawn {
        return Err(ShareError::Ineligible(
            redact_if_secret("id", id_str),
            "note is withdrawn".to_owned(),
        ));
    }
    if note.header.status == Status::Wrong {
        return Err(ShareError::Ineligible(
            redact_if_secret("id", id_str),
            "note is marked wrong".to_owned(),
        ));
    }
    if note.header.sharing == Sharing::Restricted {
        return Err(ShareError::Ineligible(
            redact_if_secret("id", id_str),
            "note is restricted".to_owned(),
        ));
    }
    if !allow_expired {
        if let Some(expires) = note.header.expires {
            if expires < today {
                return Err(ShareError::Expired {
                    id: redact_if_secret("id", id_str),
                    expires,
                });
            }
        }
    }
    if note.header.sources.is_empty() {
        return Err(ShareError::Ineligible(
            redact_if_secret("id", id_str),
            "note has no sources".to_owned(),
        ));
    }
    let has_local = note
        .header
        .sources
        .iter()
        .any(|s| matches!(s.kind, SourceKind::Code | SourceKind::Script));
    let has_external = has_external_source(note);
    if has_local && has_external {
        return Err(ShareError::Ineligible(
            redact_if_secret("id", id_str),
            "note mixes local and external sources".to_owned(),
        ));
    }
    Ok(if has_external {
        ShareTargetKind::External
    } else {
        ShareTargetKind::Code
    })
}

fn enforce_share_scan(
    team_note: &Note,
    id_str: &str,
    allow_personal: bool,
) -> Result<Vec<String>, ShareError> {
    let scan_report = scan_note(team_note);
    let secret_findings: Vec<&Finding> = scan_report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Secret)
        .collect();
    if !secret_findings.is_empty() {
        return Err(ShareError::SecretBlocked {
            id: redact_if_secret("id", id_str),
            summary: format_findings(&secret_findings),
        });
    }
    let personal_findings: Vec<&Finding> = scan_report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::PersonalDetail)
        .collect();
    let personal_detail_warnings: Vec<String> = personal_findings
        .iter()
        .map(|f| format!("{} ({}): {}", f.field, f.rule, f.preview))
        .collect();
    if !allow_personal && !personal_findings.is_empty() {
        return Err(ShareError::PersonalDetailBlocked {
            id: redact_if_secret("id", id_str),
            summary: personal_detail_warnings.join("; "),
        });
    }
    Ok(personal_detail_warnings)
}

/// Execute a prepared [`SharePlan`], writing atomically only when
/// `dry_run == false` and `confirm` matches `plan.digest` in constant time.
///
/// # Errors
///
/// Returns [`ShareError`] on digest mismatch, lock timeout, unsafe destination
/// symlink, existing withdrawn/wrong tombstone, concurrent destination edit,
/// round-trip failure, or I/O error.
pub fn execute_share(
    plan: SharePlan,
    repo_root: &Path,
    state_dir: &Path,
    confirm: Option<&str>,
    dry_run: bool,
) -> Result<ShareOutcome, ShareError> {
    if dry_run {
        return Ok(ShareOutcome::Preview(plan));
    }
    let Some(given) = confirm else {
        return Ok(ShareOutcome::Preview(plan));
    };
    let trimmed = given.trim();
    let new_sha = sha256_hex(plan.serialized_content.as_bytes());
    let already_identical = plan.replaced_content_sha256.as_deref() == Some(new_sha.as_str());
    if !digests_equal_ct(trimmed, &plan.digest) {
        if already_identical {
            return Err(ShareError::AlreadyShared {
                id: redact_if_secret("id", plan.note.header.id.as_str()),
                destination: plan.destination.display().to_string(),
            });
        }
        let got = if trimmed.is_empty() {
            "<empty>".to_owned()
        } else {
            sanitize_or_redact_secret("confirm", trimmed, 128, "<redacted>")
        };
        return Err(ShareError::DigestMismatch { got });
    }

    let _lock = ProjectLock::acquire(state_dir, REVIEW_LOCK_TIMEOUT)
        .map_err(|err| ShareError::Store(err.to_string()))?;

    let canon_repo = fs::canonicalize(repo_root)
        .map_err(|err| ShareError::Destination(format!("cannot resolve repo root: {err}")))?;
    let code_repo = discover_repo(&canon_repo)
        .map_err(|err| ShareError::Destination(format!("cannot inspect code repository: {err}")))?;
    revalidate_destination_before_write(
        plan.target_kind,
        &plan.destination,
        &canon_repo,
        code_repo.as_ref(),
    )?;
    let current_sha = check_destination_existing_status(&plan.destination)?;
    if current_sha != plan.replaced_content_sha256 {
        return Err(ShareError::Destination(
            "destination note changed after preview; re-run preview to approve the update"
                .to_owned(),
        ));
    }

    let reparsed = parse_note(&plan.serialized_content)
        .map_err(|err| ShareError::Store(format!("serialized note failed validation: {err}")))?;
    if reparsed.header != plan.note.header || reparsed.header.sharing != Sharing::Team {
        return Err(ShareError::Store(
            "serialized team note failed round-trip check".to_owned(),
        ));
    }

    write_atomic(&plan.destination, plan.serialized_content.as_bytes())
        .map_err(|err| ShareError::Store(err.to_string()))?;

    Ok(ShareOutcome::Shared(plan))
}

/// Compute the SHA-256 approval digest over `(id, owner, destination, sharing=team, serialized_content, replaced_sha256)`
/// using length-prefixed domain separation.
#[must_use]
pub fn compute_share_digest(
    id: &NoteId,
    owner: &str,
    destination: &Path,
    serialized_content: &str,
    replaced_content_sha256: Option<&str>,
) -> String {
    let mut input = Vec::new();
    push_len_prefixed(&mut input, b"passdown-share-v1");
    push_len_prefixed(&mut input, id.as_str().as_bytes());
    push_len_prefixed(&mut input, owner.as_bytes());
    push_len_prefixed(&mut input, destination.to_string_lossy().as_bytes());
    push_len_prefixed(&mut input, b"team");
    push_len_prefixed(&mut input, serialized_content.as_bytes());
    if let Some(prev_sha) = replaced_content_sha256 {
        push_len_prefixed(&mut input, b"replace");
        push_len_prefixed(&mut input, prev_sha.as_bytes());
    } else {
        push_len_prefixed(&mut input, b"new");
    }
    sha256_hex(&input)
}

/// Constant-time comparison for equal-length approval digests.
#[must_use]
pub fn digests_equal_ct(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn has_external_source(note: &Note) -> bool {
    note.header
        .sources
        .iter()
        .any(|s| s.kind == SourceKind::External)
}

fn attention_reasons(verdict: &Verdict) -> Vec<String> {
    match verdict {
        Verdict::PointersOnly { reason } => vec![sanitize_single_line_capped(reason, 240)],
        Verdict::FileChangedSince { warnings } => warnings
            .iter()
            .map(|w| sanitize_single_line_capped(w, 240))
            .collect(),
        Verdict::MarkedWrong => vec!["marked as wrong".to_owned()],
        Verdict::UncheckedHow { last_worked_on } => {
            vec![format!("not checked, last worked on {last_worked_on}")]
        }
        Verdict::Valid | Verdict::Withdrawn => Vec::new(),
    }
}

fn format_findings(findings: &[&Finding]) -> String {
    findings
        .iter()
        .map(|f| format!("{} ({}): {}", f.field, f.rule, f.preview))
        .collect::<Vec<_>>()
        .join("; ")
}

fn resolve_share_destination(
    target_kind: ShareTargetKind,
    id: &NoteId,
    canon_repo: &Path,
    code_repo: Option<&RepoInfo>,
    external_repo_arg: Option<&Path>,
    configured_external_dir: Option<&str>,
) -> Result<PathBuf, ShareError> {
    let file_name = format!("{}.md", id.as_str());
    match target_kind {
        ShareTargetKind::Code => {
            if external_repo_arg.is_some() {
                return Err(ShareError::Destination(
                    "--external-repo is only valid for external notes".to_owned(),
                ));
            }
            let rel_parts = [".passdown", "notes", file_name.as_str()];
            reject_any_symlink_component(canon_repo, &rel_parts)?;
            let dest = canon_repo.join(".passdown").join("notes").join(file_name);
            if is_inside_git_metadata(&dest, canon_repo, code_repo, true) {
                return Err(ShareError::Destination(
                    "destination must not reside inside git metadata".to_owned(),
                ));
            }
            Ok(dest)
        }
        ShareTargetKind::External => {
            let ext_base = if let Some(explicit) = external_repo_arg {
                explicit.to_path_buf()
            } else if let Some(cfg_dir) = configured_external_dir
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let p = Path::new(cfg_dir);
                if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    canon_repo.join(p)
                }
            } else {
                return Err(ShareError::Destination(
                    "external notes require --external-repo <dir> (or external_notes_dir in project.toml)".to_owned(),
                ));
            };

            if path_leaf_is_symlink(&ext_base)? {
                return Err(ShareError::Destination(format!(
                    "refusing symlinked external repository path {}",
                    ext_base.display()
                )));
            }
            let resolved_ext = resolve_path_preserving_missing_suffix(&ext_base)?;
            if resolved_ext.starts_with(canon_repo)
                || is_inside_git_metadata(&resolved_ext, canon_repo, code_repo, false)
            {
                return Err(ShareError::Destination(
                    "external notes must not be written inside the code repository".to_owned(),
                ));
            }
            let dest_dir = resolved_ext.join("notes");
            let dest = dest_dir.join(file_name);
            ensure_external_destination_safe(
                &resolved_ext,
                &dest_dir,
                &dest,
                canon_repo,
                code_repo,
            )?;
            Ok(dest)
        }
    }
}

fn revalidate_destination_before_write(
    target_kind: ShareTargetKind,
    destination: &Path,
    canon_repo: &Path,
    code_repo: Option<&RepoInfo>,
) -> Result<(), ShareError> {
    let Some(file_name) = destination.file_name().and_then(|n| n.to_str()) else {
        return Err(ShareError::Destination(
            "invalid destination file name".to_owned(),
        ));
    };
    match target_kind {
        ShareTargetKind::Code => {
            let rel_parts = [".passdown", "notes", file_name];
            reject_any_symlink_component(canon_repo, &rel_parts)?;
            let expected = canon_repo.join(".passdown").join("notes").join(file_name);
            if destination != expected
                || is_inside_git_metadata(destination, canon_repo, code_repo, true)
            {
                return Err(ShareError::Destination(
                    "code note destination changed unexpectedly".to_owned(),
                ));
            }
            Ok(())
        }
        ShareTargetKind::External => {
            let Some(dest_dir) = destination.parent() else {
                return Err(ShareError::Destination(
                    "invalid external destination directory".to_owned(),
                ));
            };
            let Some(ext_root) = dest_dir.parent() else {
                return Err(ShareError::Destination(
                    "invalid external repository path".to_owned(),
                ));
            };
            ensure_external_destination_safe(ext_root, dest_dir, destination, canon_repo, code_repo)
        }
    }
}

fn path_leaf_is_symlink(path: &Path) -> Result<bool, ShareError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(meta.file_type().is_symlink()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(ShareError::Destination(format!(
            "cannot inspect {}: {err}",
            path.display()
        ))),
    }
}

fn is_inside_git_metadata(
    path: &Path,
    canon_repo: &Path,
    code_repo: Option<&RepoInfo>,
    allow_worktree_under_common: bool,
) -> bool {
    if path.starts_with(canon_repo.join(".git")) {
        return true;
    }
    if path
        .components()
        .any(|comp| comp == Component::Normal(OsStr::new(".git")))
    {
        return true;
    }
    if let Some(repo_info) = code_repo {
        if path.starts_with(&repo_info.git_dir) {
            return true;
        }
        if path.starts_with(&repo_info.common_dir)
            && !(allow_worktree_under_common
                && is_bare_worktree_code_dest(path, canon_repo, repo_info))
        {
            return true;
        }
    }
    false
}

fn is_bare_worktree_code_dest(path: &Path, canon_repo: &Path, repo_info: &RepoInfo) -> bool {
    if !canon_repo.starts_with(&repo_info.common_dir)
        || canon_repo == repo_info.common_dir
        || canon_repo.starts_with(&repo_info.git_dir)
        || !path.starts_with(canon_repo.join(".passdown").join("notes"))
    {
        return false;
    }
    let Ok(rel) = canon_repo.strip_prefix(&repo_info.common_dir) else {
        return false;
    };
    let Some(Component::Normal(first)) = rel.components().next() else {
        return false;
    };
    let Some(name) = first.to_str() else {
        return false;
    };
    !is_git_metadata_entry_name(name)
}

fn is_git_metadata_entry_name(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "HEAD"
            | "COMMIT_EDITMSG"
            | "FETCH_HEAD"
            | "ORIG_HEAD"
            | "MERGE_HEAD"
            | "CHERRY_PICK_HEAD"
            | "REVERT_HEAD"
            | "branches"
            | "config"
            | "description"
            | "hooks"
            | "index"
            | "info"
            | "logs"
            | "modules"
            | "objects"
            | "packed-refs"
            | "refs"
            | "shallow"
            | "worktrees"
    ) || name.starts_with("BISECT_")
}

fn reject_any_symlink_component(base: &Path, rel_parts: &[&str]) -> Result<(), ShareError> {
    let mut current = base.to_path_buf();
    for part in rel_parts {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(ShareError::Destination(format!(
                        "refusing symlinked destination component {}",
                        current.display()
                    )));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(ShareError::Destination(format!(
                    "cannot inspect {}: {err}",
                    current.display()
                )));
            }
        }
    }
    Ok(())
}

fn ensure_external_destination_safe(
    ext_root: &Path,
    dest_dir: &Path,
    dest: &Path,
    canon_repo: &Path,
    code_repo: Option<&RepoInfo>,
) -> Result<(), ShareError> {
    if path_leaf_is_symlink(ext_root)? {
        return Err(ShareError::Destination(format!(
            "refusing symlinked external repository {}",
            ext_root.display()
        )));
    }
    if path_leaf_is_symlink(dest_dir)? {
        return Err(ShareError::Destination(format!(
            "refusing symlinked external notes directory {}",
            dest_dir.display()
        )));
    }
    if path_leaf_is_symlink(dest)? {
        return Err(ShareError::Destination(format!(
            "refusing to overwrite symlink {}",
            dest.display()
        )));
    }

    let resolved_root = resolve_path_preserving_missing_suffix(ext_root)?;
    let resolved_dir = resolve_path_preserving_missing_suffix(dest_dir)?;
    let resolved_dest = resolve_path_preserving_missing_suffix(dest)?;

    for candidate in [&resolved_root, &resolved_dir, &resolved_dest] {
        if candidate.starts_with(canon_repo)
            || is_inside_git_metadata(candidate, canon_repo, code_repo, false)
        {
            return Err(ShareError::Destination(
                "external notes destination resolves inside the code repository or git metadata"
                    .to_owned(),
            ));
        }
    }
    if !resolved_dir.starts_with(&resolved_root) || !resolved_dest.starts_with(&resolved_dir) {
        return Err(ShareError::Destination(
            "external notes destination escapes external repository".to_owned(),
        ));
    }

    let probe = deepest_existing_ancestor(&resolved_root);
    let Some(probe_dir) = probe else {
        return Err(ShareError::Destination(
            "external notes repository does not exist or is not a git repository".to_owned(),
        ));
    };
    let ext_info = discover_repo(&probe_dir)
        .map_err(|err| {
            ShareError::Destination(format!("cannot inspect external notes repository: {err}"))
        })?
        .ok_or_else(|| {
            ShareError::Destination(
                "external notes destination must be a separate git repository".to_owned(),
            )
        })?;
    // Reject linked worktrees or alternate clones sharing the same repository identity.
    if let Some(code_info) = code_repo {
        if ext_info.common_dir == code_info.common_dir
            || ext_info.project_id == code_info.project_id
        {
            return Err(ShareError::Destination(
                "external notes destination belongs to the same git repository".to_owned(),
            ));
        }
    }
    Ok(())
}

fn deepest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = path.to_path_buf();
    for _ in 0..MAX_SYMLINK_HOPS {
        if cur.exists() {
            return Some(cur);
        }
        if !cur.pop() {
            return None;
        }
    }
    None
}

fn resolve_path_preserving_missing_suffix(path: &Path) -> Result<PathBuf, ShareError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let cwd = std::env::current_dir()
            .map_err(|err| ShareError::Destination(format!("cannot determine cwd: {err}")))?;
        cwd.join(path)
    };
    let normalized = normalize_lexically(&abs);

    let mut current = normalized;
    let mut suffix = Vec::new();

    for _ in 0..MAX_SYMLINK_HOPS {
        match fs::canonicalize(&current) {
            Ok(mut canon) => {
                for comp in suffix.into_iter().rev() {
                    canon.push(comp);
                }
                return Ok(canon);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let Some(name) = current.file_name() else {
                    return Ok(current);
                };
                suffix.push(name.to_os_string());
                if !current.pop() {
                    break;
                }
            }
            Err(err) => {
                return Err(ShareError::Destination(format!(
                    "cannot resolve path {}: {err}",
                    path.display()
                )));
            }
        }
    }
    Err(ShareError::Destination(format!(
        "cannot resolve path {}",
        path.display()
    )))
}

fn normalize_lexically(path: &Path) -> PathBuf {
    let mut comps: Vec<Component<'_>> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match comps.last() {
                Some(Component::Normal(_)) => {
                    comps.pop();
                }
                Some(Component::RootDir | Component::Prefix(_) | Component::CurDir) => {}
                Some(Component::ParentDir) | None => {
                    comps.push(Component::ParentDir);
                }
            },
            other => comps.push(other),
        }
    }
    let mut out = PathBuf::new();
    for comp in comps {
        out.push(comp.as_os_str());
    }
    out
}

fn check_destination_existing_status(destination: &Path) -> Result<Option<String>, ShareError> {
    match fs::symlink_metadata(destination) {
        Ok(meta) if meta.file_type().is_symlink() => Err(ShareError::Destination(format!(
            "refusing to overwrite symlink {}",
            destination.display()
        ))),
        Ok(meta) if !meta.file_type().is_file() => Err(ShareError::Destination(format!(
            "destination {} is not a regular file",
            destination.display()
        ))),
        Ok(_) => {
            let file = fs::File::open(destination).map_err(|err| {
                ShareError::Destination(format!(
                    "cannot open existing destination {}: {err}",
                    destination.display()
                ))
            })?;
            let limit = u64::try_from(MAX_NOTE_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
            let mut bytes = Vec::new();
            file.take(limit).read_to_end(&mut bytes).map_err(|err| {
                ShareError::Destination(format!(
                    "cannot read existing destination {}: {err}",
                    destination.display()
                ))
            })?;
            if bytes.len() > MAX_NOTE_BYTES {
                return Err(ShareError::Destination(format!(
                    "existing destination note {} exceeds {MAX_NOTE_BYTES} bytes",
                    destination.display()
                )));
            }
            let text = std::str::from_utf8(&bytes).map_err(|_| {
                ShareError::Destination(format!(
                    "existing destination note {} is not valid UTF-8",
                    destination.display()
                ))
            })?;
            let existing = parse_note(text).map_err(|err| {
                ShareError::Destination(format!(
                    "existing destination note {} is invalid: {err}",
                    destination.display()
                ))
            })?;
            if existing.header.status == Status::Withdrawn {
                return Err(ShareError::CannotReviveWithdrawn(
                    destination.display().to_string(),
                ));
            }
            if existing.header.status == Status::Wrong {
                return Err(ShareError::CannotOverwriteWrong(
                    destination.display().to_string(),
                ));
            }
            Ok(Some(sha256_hex(&bytes)))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(ShareError::Destination(format!(
            "cannot inspect destination {}: {err}",
            destination.display()
        ))),
    }
}
