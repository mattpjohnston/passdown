#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde::Serialize;

use crate::handover::{pin_kind_str, status_str};
use crate::hooks::quote_shell_arg;
use crate::note::{
    parse_note, serialize_note, CalendarDate, Evidence, Note, NoteId, Sharing, Source, SourceKind,
    Status, MAX_NOTE_BYTES,
};
use crate::project::{
    discover_repo, load_project_config, normalize_lexically, save_project_config, ProjectPaths,
    RepoInfo,
};
use crate::render::collect_attention_notices;
use crate::sanitize::{push_unique, sanitize_single_line_capped, sanitize_text};
use crate::secrets::{
    format_findings_summary, redact_if_secret, sanitize_or_redact_secret, scan_note, scan_text,
    Finding, Severity,
};
use crate::section::{
    find_section_line_range, is_markdown_path, normalize_line_endings, sha256_hex,
};
use crate::store::{write_atomic, CorruptNote, ProjectLock};
use crate::symbol::extract_symbol_exact;
use crate::truth_check::{
    check_note, is_only_offline_external, read_bounded_utf8, resolve_repo_file_checked, Audience,
    CheckOptions, SourceState, Verdict, MAX_SOURCES_PER_NOTE,
};

const REVIEW_LOCK_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_SYMLINK_HOPS: usize = 40;
const MAX_RECORDED_QUOTE_BYTES: usize = 400;
const MAX_SNIPPET_BYTES: usize = 1600;
const MAX_SNIPPET_LINES: usize = 20;
const OVERLAP_WINDOW_LINES: usize = 12;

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverify_command: Option<String>,
}

/// Sanitized, line-bounded excerpt from a current local source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CurrentSourceSnippet {
    pub start_line: usize,
    pub end_line: usize,
    pub total_lines: usize,
    pub text: String,
}

/// Per-source diagnostic details emitted by `passdown reverify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReverifySourceDetail {
    pub kind: String,
    pub location: String,
    pub state: String,
    pub detail: String,
    pub recorded_section: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_symbol: Option<String>,
    pub recorded_quotes: Vec<String>,
    pub current_snippet: Option<CurrentSourceSnippet>,
    pub snippet_notice: Option<String>,
}

/// Read-only refresh report produced by [`build_reverify_report`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReverifyReport {
    pub id: String,
    pub label: String,
    pub status: String,
    pub sharing: String,
    pub verdict: String,
    pub needs_refresh: bool,
    pub command_ready: bool,
    pub notices: Vec<String>,
    pub sources: Vec<ReverifySourceDetail>,
    pub suggested_command: Option<String>,
    pub follow_up: Option<String>,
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
    pub failed_command_warnings: Vec<String>,
}

/// Result of running [`execute_share`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareOutcome {
    Preview(SharePlan),
    Shared(SharePlan),
}

/// Classify notes into shareable private active notes and stale,
/// failed-command, or wrong notes needing attention. Attention items stay
/// visible regardless of `dismissed_ids`.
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
                reverify_command: None,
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
                reverify_command: Some(format!("passdown reverify {}", note.header.id.as_str())),
            });
            continue;
        }

        let is_offline_external = is_only_offline_external(note, &outcome);
        let is_broken_or_stale = outcome.has_failed_command_claim()
            || (!is_offline_external
                && matches!(
                    outcome.verdict,
                    Verdict::PointersOnly { .. } | Verdict::FileChangedSince { .. }
                ));
        if is_broken_or_stale {
            let reasons = collect_attention_notices(&outcome)
                .into_iter()
                .map(|r| sanitize_single_line_capped(&r, 240))
                .collect();
            needs_attention.push(AttentionItem {
                id: note.header.id.as_str().to_owned(),
                label: note.header.label.as_str().to_owned(),
                verdict: outcome.verdict.as_str().to_owned(),
                reasons,
                pointers,
                reverify_command: Some(format!("passdown reverify {}", note.header.id.as_str())),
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

/// Build a read-only refresh report showing why `note` needs updating,
/// current local source context, and a shell-quoted `passdown keep` command.
///
/// Never writes to disk and fails closed when secrets appear in the note or in
/// an extracted current file snippet.
#[must_use]
pub fn build_reverify_report(note: &Note, repo_root: &Path, today: CalendarDate) -> ReverifyReport {
    let outcome = check_note(
        note,
        &CheckOptions {
            repo_root: Some(repo_root),
            today,
            audience: Audience::SelfAuthor,
            blind_review: false,
            external_snapshots: &[],
        },
    );
    let label = note.header.label.as_str().to_owned();
    let status = status_str(note.header.status).to_owned();
    let sharing = sharing_str(note.header.sharing).to_owned();
    let verdict = outcome.verdict.as_str().to_owned();

    let scan_report = scan_note(note);
    if scan_report.has_secrets() {
        return ReverifyReport {
            id: redact_if_secret("id", note.header.id.as_str()),
            label,
            status,
            sharing,
            verdict,
            needs_refresh: true,
            command_ready: false,
            notices: vec!["blocked: secret detected; fields hidden".to_owned()],
            sources: Vec::new(),
            suggested_command: None,
            follow_up: None,
        };
    }
    let has_personal_details = scan_report.has_personal_details();

    if note.header.status == Status::Withdrawn {
        return ReverifyReport {
            id: note.header.id.as_str().to_owned(),
            label,
            status,
            sharing,
            verdict,
            needs_refresh: false,
            command_ready: false,
            notices: vec![
                "withdrawn notes are permanently tombstoned and cannot be refreshed".to_owned(),
            ],
            sources: Vec::new(),
            suggested_command: None,
            follow_up: None,
        };
    }

    let needs_refresh = note.header.status == Status::Wrong
        || outcome.has_failed_command_claim()
        || (!is_only_offline_external(note, &outcome)
            && matches!(
                outcome.verdict,
                Verdict::PointersOnly { .. } | Verdict::FileChangedSince { .. }
            ));

    let mut notices = collect_reverify_notices(note, &outcome);
    let analyses: Vec<SourceAnalysis> = note
        .header
        .sources
        .iter()
        .enumerate()
        .map(|(idx, source)| {
            analyze_reverify_source(source, outcome.source_checks.get(idx), repo_root)
        })
        .collect();

    let (suggested_command, command_ready, follow_up) = if needs_refresh {
        finalize_reverify_command(note, &analyses, today, has_personal_details, &mut notices)
    } else {
        (None, false, None)
    };

    ReverifyReport {
        id: note.header.id.as_str().to_owned(),
        label,
        status,
        sharing,
        verdict,
        needs_refresh,
        command_ready,
        notices,
        sources: analyses.into_iter().map(|a| a.detail).collect(),
        suggested_command,
        follow_up,
    }
}

fn finalize_reverify_command(
    note: &Note,
    analyses: &[SourceAnalysis],
    today: CalendarDate,
    has_personal_details: bool,
    notices: &mut Vec<String>,
) -> (Option<String>, bool, Option<String>) {
    let (cmd, mut ready) = build_suggested_command(note, analyses, today);
    let follow = (note.header.sharing == Sharing::Team).then(|| {
        format!(
            "After refreshing the private note, update the team copy with: passdown share {}",
            note.header.id.as_str()
        )
    });
    if note.header.status == Status::Wrong {
        ready = false;
        notices.push(
            "note is marked wrong; review and replace the body before running the suggested command"
                .to_owned(),
        );
    }
    if has_personal_details {
        ready = false;
        notices.push(
            "note contains personal details; review and pass --allow-personal explicitly when refreshing with passdown keep"
                .to_owned(),
        );
    }
    if sanitize_text(&cmd) == cmd {
        (Some(cmd), ready, follow)
    } else {
        notices.push(
            "suggested command omitted because note text contains control characters or escape sequences"
                .to_owned(),
        );
        (None, false, follow)
    }
}

const fn sharing_str(sharing: Sharing) -> &'static str {
    match sharing {
        Sharing::Private => "private",
        Sharing::Team => "team",
        Sharing::Restricted => "restricted",
    }
}

const fn source_kind_str(kind: SourceKind) -> &'static str {
    match kind {
        SourceKind::Code => "code",
        SourceKind::Script => "script",
        SourceKind::Command => "command",
        SourceKind::External => "external",
    }
}

fn collect_reverify_notices(
    note: &Note,
    outcome: &crate::truth_check::CheckOutcome,
) -> Vec<String> {
    if note.header.status == Status::Wrong {
        let mut notices = vec!["marked as wrong".to_owned()];
        if let Some(reason) = &note.header.status_reason {
            notices.push(sanitize_single_line_capped(reason, 240));
        }
        return notices;
    }
    collect_attention_notices(outcome)
        .into_iter()
        .map(|n| sanitize_single_line_capped(&n, 240))
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum QuoteMatch {
    None,
    AllVerbatim,
    ExactWholeLines(usize, usize),
    ExactSubstring,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LocalSourceStatus {
    Ready,
    SecretSnippet,
    NeedsManualRecheck,
}

struct SourceAnalysis {
    detail: ReverifySourceDetail,
    is_local: bool,
    quote_match: QuoteMatch,
    snippet_range: Option<(usize, usize)>,
    section_found: Option<bool>,
    symbol_found: Option<bool>,
    local_status: LocalSourceStatus,
}

fn analyze_reverify_source(
    source: &Source,
    source_check: Option<&crate::truth_check::SourceCheck>,
    repo_root: &Path,
) -> SourceAnalysis {
    let (state, detail_text) = match source_check {
        Some(sc) => match &sc.state {
            SourceState::Unchanged => (
                "unchanged",
                match (&source.symbol, source.quotes.is_empty()) {
                    (Some(_), true) => "matches recorded symbol".to_owned(),
                    (Some(_), false) => "matches recorded symbol and quote".to_owned(),
                    (None, _) => "matches recorded quote and hash".to_owned(),
                },
            ),
            SourceState::FileChangedSectionIntact { warning } => (
                "file_changed_section_intact",
                sanitize_single_line_capped(warning, 240),
            ),
            SourceState::Changed { reason } => {
                ("changed", sanitize_single_line_capped(reason, 240))
            }
            SourceState::Unknown { reason } => {
                ("unknown", sanitize_single_line_capped(reason, 240))
            }
            SourceState::UncheckedCommand => (
                "unchecked_command",
                "command source (not verified automatically)".to_owned(),
            ),
            SourceState::VerifiedCommand { exit_code } => (
                "verified_command",
                format!("command claim verified on current git tree (exit_code={exit_code})"),
            ),
        },
        None => match source.kind {
            SourceKind::Command if source.command_claim.is_none() => (
                "unchecked_command",
                "command source (not verified automatically)".to_owned(),
            ),
            SourceKind::External => (
                "unknown",
                "outside source cannot be checked offline".to_owned(),
            ),
            SourceKind::Code | SourceKind::Script | SourceKind::Command => (
                "unchecked",
                "not checked (note precondition short-circuit)".to_owned(),
            ),
        },
    };

    let recorded_section = source
        .section
        .as_ref()
        .and_then(|s| s.heading.as_deref())
        .map(|h| sanitize_single_line_capped(h, 200));
    let recorded_symbol = source
        .symbol
        .as_ref()
        .map(|s| sanitize_single_line_capped(&s.name, 200));
    let recorded_quotes: Vec<String> = source
        .quotes
        .iter()
        .map(|q| truncate_utf8_bytes(&sanitize_text(q), MAX_RECORDED_QUOTE_BYTES))
        .collect();
    let is_local = matches!(source.kind, SourceKind::Code | SourceKind::Script);

    let mut analysis = SourceAnalysis {
        detail: ReverifySourceDetail {
            kind: source_kind_str(source.kind).to_owned(),
            location: sanitize_single_line_capped(&source.location, 240),
            state: state.to_owned(),
            detail: detail_text,
            recorded_section,
            recorded_symbol,
            recorded_quotes,
            current_snippet: None,
            snippet_notice: None,
        },
        is_local,
        quote_match: QuoteMatch::None,
        snippet_range: None,
        section_found: None,
        symbol_found: None,
        local_status: if is_local {
            LocalSourceStatus::Ready
        } else {
            LocalSourceStatus::NeedsManualRecheck
        },
    };

    if is_local {
        populate_local_source_analysis(source, repo_root, &mut analysis);
    }
    analysis
}

fn populate_local_source_analysis(
    source: &Source,
    repo_root: &Path,
    analysis: &mut SourceAnalysis,
) {
    let resolved = match resolve_repo_file_checked(repo_root, &source.location) {
        Ok(path) => path,
        Err(reason) => {
            analysis.detail.snippet_notice = Some(format!(
                "current file snippet unavailable ({})",
                sanitize_single_line_capped(&reason, 160)
            ));
            analysis.local_status = LocalSourceStatus::NeedsManualRecheck;
            return;
        }
    };
    let raw_text = match read_bounded_utf8(&resolved) {
        Ok(text) => text,
        Err(reason) => {
            analysis.detail.snippet_notice = Some(format!(
                "current file snippet unavailable ({})",
                sanitize_single_line_capped(&reason, 160)
            ));
            analysis.local_status = LocalSourceStatus::NeedsManualRecheck;
            return;
        }
    };

    let normalized = normalize_line_endings(&raw_text);
    if scan_text("current_source", &raw_text)
        .iter()
        .any(|f| f.severity == Severity::Secret)
    {
        analysis.detail.snippet_notice =
            Some("current file snippet hidden (secret detected in source file)".to_owned());
        analysis.local_status = LocalSourceStatus::SecretSnippet;
        return;
    }
    let lines: Vec<&str> = normalized.lines().collect();
    if lines.is_empty() {
        analysis.detail.snippet_notice = Some("current file is empty".to_owned());
        analysis.local_status = LocalSourceStatus::NeedsManualRecheck;
        return;
    }

    let section_scope = match source.section.as_ref() {
        Some(sec) => {
            match find_section_line_range(&source.location, &normalized, sec.heading.as_deref()) {
                Some((start, end)) => SectionScope::Found(start, end),
                None => SectionScope::Missing,
            }
        }
        None => SectionScope::None,
    };
    if source.section.as_ref().is_some_and(|s| s.heading.is_some()) {
        analysis.section_found = Some(matches!(section_scope, SectionScope::Found(_, _)));
    }

    let (sym_found, sym_changed, sym_window) =
        locate_symbol_window(source, &normalized, lines.len());
    analysis.symbol_found = sym_found;

    let search_range = match section_scope {
        SectionScope::Found(start, end) => Some((start, end)),
        SectionScope::Missing => None,
        SectionScope::None => Some((1, lines.len())),
    };

    let (quote_match, raw_window) = select_source_window(
        &lines,
        normalized.ends_with('\n'),
        search_range,
        section_scope,
        &source.quotes,
    );
    let (used_sym_window, (win_start, win_end, scan_end)) =
        match (quote_match, sym_changed, sym_window) {
            (_, true, Some(win)) | (QuoteMatch::None, _, Some(win)) => (true, win),
            _ => (false, raw_window),
        };
    analysis.quote_match = quote_match;
    analysis.snippet_range = Some((win_start, win_end));

    let (snippet, notice, has_secret, trunc) =
        build_snippet_from_range(&lines, win_start, win_end, scan_end);
    analysis.detail.current_snippet = snippet;
    analysis.detail.snippet_notice = if has_secret || notice.is_some() {
        notice
    } else if used_sym_window {
        symbol_truncation_notice(
            analysis.detail.current_snippet.as_ref(),
            win_start,
            scan_end,
            trunc,
        )
    } else {
        None
    };
    if has_secret {
        analysis.local_status = LocalSourceStatus::SecretSnippet;
    }
}

#[derive(Clone, Copy, Default)]
struct SnippetTruncation {
    first_line_truncated: bool,
    stopped_by_bytes: bool,
}

fn symbol_truncation_notice(
    snippet: Option<&CurrentSourceSnippet>,
    win_start: usize,
    scan_end: usize,
    trunc: SnippetTruncation,
) -> Option<String> {
    let shown_end = snippet?.end_line;
    if trunc.first_line_truncated {
        return Some(if scan_end > win_start {
            format!(
                "showing truncated prefix of line {win_start} (byte cap {MAX_SNIPPET_BYTES} bytes) of symbol (lines {win_start}-{scan_end}); inspect full symbol for remaining text"
            )
        } else {
            format!(
                "showing truncated prefix of line {win_start} (byte cap {MAX_SNIPPET_BYTES} bytes) of symbol; inspect full symbol for remaining text"
            )
        });
    }
    let shown_lines = shown_end.saturating_sub(win_start).saturating_add(1);
    let unit = if shown_lines == 1 { "line" } else { "lines" };
    if trunc.stopped_by_bytes {
        return Some(format!(
            "showing first {shown_lines} {unit} of symbol (lines {win_start}-{scan_end}; byte cap {MAX_SNIPPET_BYTES} bytes); inspect full symbol if the edit is below line {shown_end}"
        ));
    }
    (scan_end > shown_end).then(|| {
        format!(
            "showing first {shown_lines} {unit} of symbol (lines {win_start}-{scan_end}); inspect full symbol if the edit is below line {shown_end}"
        )
    })
}

fn locate_symbol_window(
    source: &Source,
    normalized: &str,
    total_lines: usize,
) -> (Option<bool>, bool, Option<(usize, usize, usize)>) {
    let Some(sym_ref) = &source.symbol else {
        return (None, false, None);
    };
    match extract_symbol_exact(&source.location, normalized, &sym_ref.name) {
        Ok(sym) => {
            let changed =
                sym.sha256 != sym_ref.sha256 && sym.normalized_sha256 != sym_ref.normalized_sha256;
            let clamped_start = sym.start_line.min(total_lines).max(1);
            let clamped_end = sym.end_line.min(total_lines).max(clamped_start);
            let disp_end = clamped_end.min(clamped_start + MAX_SNIPPET_LINES - 1);
            (
                Some(true),
                changed,
                Some((clamped_start, disp_end, clamped_end)),
            )
        }
        Err(_) => (Some(false), false, None),
    }
}

#[derive(Clone, Copy)]
enum SectionScope {
    None,
    Missing,
    Found(usize, usize),
}

fn select_source_window(
    lines: &[&str],
    file_ends_with_nl: bool,
    search_range: Option<(usize, usize)>,
    section_scope: SectionScope,
    quotes: &[String],
) -> (QuoteMatch, (usize, usize, usize)) {
    let total = lines.len();
    if let Some((base_line, end_bound)) = search_range {
        let bounded_end = end_bound.min(total);
        if let Some(region_slice) = lines.get(base_line.saturating_sub(1)..bounded_end) {
            let region_has_trailing_nl = bounded_end < total || file_ends_with_nl;
            let region_text = region_slice.join("\n");
            // Priority 1: exact verbatim match for a single recorded quote inside the active region,
            // preferring full-line matches before mid-line substrings.
            if let [single] = quotes {
                let norm_quote = normalize_line_endings(single);
                if !norm_quote.is_empty() {
                    if let Some((q_match, start_line, end_line)) = find_single_quote_match(
                        region_slice,
                        &region_text,
                        base_line,
                        total,
                        region_has_trailing_nl,
                        &norm_quote,
                    ) {
                        let disp_end = end_line.min(start_line + MAX_SNIPPET_LINES - 1);
                        return (q_match, (start_line, disp_end, end_line));
                    }
                }
            } else if !quotes.is_empty() {
                let haystack = if region_has_trailing_nl {
                    format!("{region_text}\n")
                } else {
                    region_text
                };
                if quotes
                    .iter()
                    .all(|q| !q.is_empty() && haystack.contains(&normalize_line_endings(q)))
                {
                    let disp_end = bounded_end.min(base_line + MAX_SNIPPET_LINES - 1);
                    return (QuoteMatch::AllVerbatim, (base_line, disp_end, disp_end));
                }
            }
        }
    }

    // Priority 2: recorded section still exists; show up to 20 lines from its heading.
    if let SectionScope::Found(sec_start, sec_end) = section_scope {
        let clamped_start = sec_start.min(total).max(1);
        let disp_end = sec_end
            .min(total)
            .min(clamped_start + MAX_SNIPPET_LINES - 1);
        return (QuoteMatch::None, (clamped_start, disp_end, disp_end));
    }

    // Priority 3: deterministic line-window token overlap with first recorded quote.
    if let Some(first_quote) = quotes.first() {
        if let Some((start, end)) = find_best_overlap_window(lines, first_quote) {
            return (QuoteMatch::None, (start, end, end));
        }
    }
    let fallback_end = total.min(MAX_SNIPPET_LINES);
    (QuoteMatch::None, (1, fallback_end, fallback_end))
}

fn find_single_quote_match(
    region_slice: &[&str],
    region_text: &str,
    base_line: usize,
    total_lines: usize,
    region_has_trailing_nl: bool,
    norm_quote: &str,
) -> Option<(QuoteMatch, usize, usize)> {
    let has_trailing_nl = norm_quote.ends_with('\n');
    let effective = norm_quote.strip_suffix('\n').unwrap_or(norm_quote);
    if !effective.is_empty() {
        let quote_lines: Vec<&str> = effective.split('\n').collect();
        for (offset, window) in region_slice.windows(quote_lines.len()).enumerate() {
            if window == quote_lines.as_slice() {
                let start_line = base_line + offset;
                let end_line = start_line + quote_lines.len() - 1;
                if has_trailing_nl && !(end_line < total_lines || region_has_trailing_nl) {
                    continue;
                }
                return Some((
                    QuoteMatch::ExactWholeLines(start_line, end_line),
                    start_line,
                    end_line,
                ));
            }
        }
    }

    let haystack = if region_has_trailing_nl {
        format!("{region_text}\n")
    } else {
        region_text.to_owned()
    };
    let byte_pos = haystack.find(norm_quote)?;
    let prefix = haystack.get(..byte_pos).unwrap_or_default();
    let start_line = base_line + prefix.bytes().filter(|&b| b == b'\n').count();
    let end_line =
        (start_line + effective.bytes().filter(|&b| b == b'\n').count()).min(total_lines);
    Some((QuoteMatch::ExactSubstring, start_line, end_line))
}

fn find_best_overlap_window(lines: &[&str], quote: &str) -> Option<(usize, usize)> {
    let total = lines.len();
    if total == 0 {
        return None;
    }
    let quote_tokens: BTreeSet<String> = tokenize_overlap_words(quote).collect();
    if quote_tokens.is_empty() {
        return None;
    }
    let mut scores = Vec::with_capacity(total);
    for line in lines {
        let mut seen_on_line = BTreeSet::new();
        for tok in tokenize_overlap_words(line) {
            if quote_tokens.contains(&tok) {
                seen_on_line.insert(tok);
            }
        }
        scores.push(seen_on_line.len());
    }

    let win = total.min(OVERLAP_WINDOW_LINES);
    let mut window_sum: usize = scores.iter().take(win).sum();
    let mut best_score = window_sum;
    let mut best_start = 0usize;
    for start in 1..=(total - win) {
        window_sum = window_sum
            .saturating_sub(scores.get(start - 1).copied().unwrap_or(0))
            .saturating_add(scores.get(start + win - 1).copied().unwrap_or(0));
        if window_sum > best_score {
            best_score = window_sum;
            best_start = start;
        }
    }
    if best_score == 0 {
        return None;
    }
    Some((best_start + 1, best_start + win))
}

fn tokenize_overlap_words(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| tok.len() >= 2)
        .map(str::to_ascii_lowercase)
}

fn build_snippet_from_range(
    lines: &[&str],
    start_line: usize,
    disp_end_line: usize,
    scan_end_line: usize,
) -> (
    Option<CurrentSourceSnippet>,
    Option<String>,
    bool,
    SnippetTruncation,
) {
    let scan_slice = lines
        .get(start_line.saturating_sub(1)..scan_end_line.min(lines.len()))
        .unwrap_or_default();
    let full_raw = scan_slice.join("\n");
    if scan_text("current_snippet", &full_raw)
        .iter()
        .any(|f| f.severity == Severity::Secret)
    {
        return (
            None,
            Some("current file snippet hidden (secret detected)".to_owned()),
            true,
            SnippetTruncation::default(),
        );
    }

    let disp_slice = lines
        .get(start_line.saturating_sub(1)..disp_end_line.min(lines.len()))
        .unwrap_or_default();
    let mut kept = Vec::new();
    let mut used_bytes = 0usize;
    let mut trunc = SnippetTruncation::default();
    for (idx, line) in disp_slice.iter().enumerate() {
        let sep = usize::from(idx > 0);
        let candidate_bytes = used_bytes.saturating_add(sep).saturating_add(line.len());
        if idx == 0 && candidate_bytes > MAX_SNIPPET_BYTES {
            trunc.first_line_truncated = true;
            trunc.stopped_by_bytes = true;
            kept.push(truncate_utf8_bytes(line, MAX_SNIPPET_BYTES));
            break;
        }
        if candidate_bytes > MAX_SNIPPET_BYTES {
            trunc.stopped_by_bytes = true;
            break;
        }
        kept.push((*line).to_owned());
        used_bytes = candidate_bytes;
    }

    let actual_end = start_line.saturating_add(kept.len().saturating_sub(1));
    let clean = sanitize_text(&kept.join("\n"));
    if scan_text("current_snippet", &clean)
        .iter()
        .any(|f| f.severity == Severity::Secret)
    {
        return (
            None,
            Some("current file snippet hidden (secret detected)".to_owned()),
            true,
            SnippetTruncation::default(),
        );
    }

    (
        Some(CurrentSourceSnippet {
            start_line,
            end_line: actual_end,
            total_lines: lines.len(),
            text: clean,
        }),
        None,
        false,
        trunc,
    )
}

fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = 0usize;
    for (idx, ch) in text.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    text.get(..end).unwrap_or_default().to_owned()
}

fn build_suggested_command(
    note: &Note,
    analyses: &[SourceAnalysis],
    today: CalendarDate,
) -> (String, bool) {
    let header = &note.header;
    let mut parts = vec![
        "passdown".to_owned(),
        "keep".to_owned(),
        "--id".to_owned(),
        quote_shell_arg(header.id.as_str()),
        "--label".to_owned(),
        header.label.as_str().to_owned(),
    ];

    for pin in &header.pinned_to {
        parts.push("--pin".to_owned());
        parts.push(quote_shell_arg(&format!(
            "{}={}",
            pin_kind_str(pin.kind),
            pin.value
        )));
    }
    for source in &header.sources {
        parts.push("--source".to_owned());
        parts.push(quote_shell_arg(&format!(
            "{}:{}",
            source_kind_str(source.kind),
            source.location
        )));
        if let Some(ver) = &source.version {
            parts.push("--source-version".to_owned());
            parts.push(quote_shell_arg(&format!("{}={ver}", source.location)));
        }
    }

    if let Some(heading) = header
        .sources
        .iter()
        .find_map(|s| s.section.as_ref().and_then(|sec| sec.heading.as_deref()))
    {
        if header.sources.iter().any(|s| is_markdown_path(&s.location)) {
            parts.push("--section".to_owned());
            parts.push(quote_shell_arg(heading));
        }
    }
    if let Some(sym_name) = header
        .sources
        .iter()
        .find_map(|s| s.symbol.as_ref().map(|sym| sym.name.as_str()))
    {
        parts.push("--symbol".to_owned());
        parts.push(quote_shell_arg(sym_name));
    }

    let local_indices: Vec<usize> = analyses
        .iter()
        .enumerate()
        .filter_map(|(idx, a)| a.is_local.then_some(idx))
        .collect();
    let has_external = has_external_source(note);
    let has_any_command = header.sources.iter().any(|s| s.kind == SourceKind::Command);
    let mut quote_ready = append_quote_or_line_flags(
        &mut parts,
        &header.sources,
        analyses,
        &local_indices,
        has_external,
    );

    if let Some(claim) = header.sources.iter().find_map(|s| s.command_claim.as_ref()) {
        parts.push("--exit-code".to_owned());
        parts.push(claim.exit_code.to_string());
        quote_ready = false;
    }

    let is_expired = append_command_metadata(&mut parts, note, today);

    let any_section_missing = analyses.iter().any(|a| a.section_found == Some(false));
    let any_symbol_missing = analyses.iter().any(|a| a.symbol_found == Some(false));
    let any_local_issue = analyses
        .iter()
        .filter(|a| a.is_local)
        .any(|a| a.local_status != LocalSourceStatus::Ready);
    let command_ready = quote_ready
        && !is_expired
        && !has_any_command
        && !has_external
        && !any_section_missing
        && !any_symbol_missing
        && !any_local_issue
        && header.sources.len() <= MAX_SOURCES_PER_NOTE;
    (parts.join(" "), command_ready)
}

fn append_command_metadata(parts: &mut Vec<String>, note: &Note, today: CalendarDate) -> bool {
    let header = &note.header;
    if header.evidence != Evidence::Measured {
        parts.push("--evidence".to_owned());
        parts.push(header.evidence.as_str().to_owned());
    }
    if header.owner != "self" {
        parts.push("--owner".to_owned());
        parts.push(quote_shell_arg(&header.owner));
    }
    if header.author != "agent" {
        parts.push("--author".to_owned());
        parts.push(quote_shell_arg(&header.author));
    }
    if let Some(last_worked_on) = header.last_worked_on {
        parts.push("--last-worked-on".to_owned());
        parts.push(last_worked_on.to_string());
    }
    let mut is_expired = false;
    if let Some(expires) = header.expires {
        parts.push("--expires".to_owned());
        parts.push(expires.to_string());
        if expires < today {
            is_expired = true;
        }
    }
    for phrase in &header.trigger_phrases {
        parts.push("--trigger-phrase".to_owned());
        parts.push(quote_shell_arg(phrase));
    }
    for entry in &header.not_read {
        parts.push("--not-read".to_owned());
        parts.push(quote_shell_arg(entry));
    }
    if header.status == Status::Wrong {
        parts.push("--replace-wrong".to_owned());
    }
    parts.push("--body".to_owned());
    parts.push(quote_shell_arg(&normalize_line_endings(&note.body)));
    is_expired
}

fn append_quote_or_line_flags(
    parts: &mut Vec<String>,
    sources: &[Source],
    analyses: &[SourceAnalysis],
    local_indices: &[usize],
    has_external: bool,
) -> bool {
    if let ([local_idx], false) = (local_indices, has_external) {
        let Some(source) = sources.get(*local_idx) else {
            return false;
        };
        let Some(item) = analyses.get(*local_idx) else {
            return false;
        };
        if source.symbol.is_some() && source.quotes.is_empty() {
            return item.symbol_found == Some(true);
        }
        match item.quote_match {
            QuoteMatch::ExactWholeLines(start, end) => {
                parts.push("--lines".to_owned());
                parts.push(format!("{start}-{end}"));
                true
            }
            QuoteMatch::ExactSubstring => {
                if let Some(q) = source.quotes.first() {
                    parts.push("--quote".to_owned());
                    parts.push(quote_shell_arg(&normalize_line_endings(q)));
                    true
                } else {
                    parts.push("--lines".to_owned());
                    parts.push("<START>-<END>".to_owned());
                    false
                }
            }
            QuoteMatch::AllVerbatim => {
                for q in &source.quotes {
                    parts.push("--quote".to_owned());
                    parts.push(quote_shell_arg(&normalize_line_endings(q)));
                }
                true
            }
            QuoteMatch::None if source.quotes.len() > 1 => {
                for q in &source.quotes {
                    parts.push("--quote".to_owned());
                    parts.push(quote_shell_arg(&normalize_line_endings(q)));
                }
                false
            }
            QuoteMatch::None => {
                parts.push("--lines".to_owned());
                if let Some((start, end)) = item.snippet_range {
                    parts.push(format!("{start}-{end}"));
                } else {
                    parts.push("<START>-<END>".to_owned());
                }
                false
            }
        }
    } else if !local_indices.is_empty() || has_external {
        let mut emitted = Vec::new();
        for source in sources.iter().filter(|s| s.kind != SourceKind::Command) {
            for q in &source.quotes {
                push_unique(&mut emitted, normalize_line_endings(q));
            }
        }
        for q in &emitted {
            parts.push("--quote".to_owned());
            parts.push(quote_shell_arg(q));
        }
        !has_external
            && analyses.iter().filter(|a| a.is_local).all(|a| {
                a.local_status == LocalSourceStatus::Ready
                    && matches!(
                        a.quote_match,
                        QuoteMatch::ExactWholeLines(_, _)
                            | QuoteMatch::ExactSubstring
                            | QuoteMatch::AllVerbatim
                    )
            })
    } else {
        for source in sources {
            for q in &source.quotes {
                parts.push("--quote".to_owned());
                parts.push(quote_shell_arg(&normalize_line_endings(q)));
            }
        }
        false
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
    let failed_command_warnings = team_note
        .header
        .sources
        .iter()
        .filter(|s| s.kind == SourceKind::Command)
        .filter_map(|s| {
            let code = s.command_claim.as_ref()?.exit_code;
            if code == 0 {
                return None;
            }
            let loc = sanitize_single_line_capped(&s.location, 200);
            Some(format!(
                "command claim recorded non-zero exit_code={code}: {loc}"
            ))
        })
        .collect();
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
        failed_command_warnings,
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
            summary: format_findings_summary(&secret_findings),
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
