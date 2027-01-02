#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::sync::OnceLock;

use serde::Serialize;

use crate::guards::GuardStats;
use crate::note::{CalendarDate, Evidence, Label, Note, PinKind, Sharing, Status};
use crate::project::RepoInfo;
use crate::render::{collect_attention_notices, collect_notices};
use crate::sanitize::{sanitize_single_line, sanitize_single_line_capped, sanitize_text};
use crate::secrets::{sanitize_or_redact_secret, scan_note, scan_text, Severity};
use crate::store::{
    write_atomic_private, CorruptNote, EventEntry, EventKind, EventSummary, StoreError,
};
use crate::truth_check::{
    check_note, is_only_offline_external, Audience, CheckOptions, CheckOutcome, Verdict,
};

const MAX_BODY_PREVIEW_CHARS: usize = 400;
const GEIST_SANS_WOFF2: &[u8] = include_bytes!("../assets/fonts/geist/Geist[wght].woff2");
const PAPER_MONO_WOFF2: &[u8] = include_bytes!("../assets/fonts/paper-mono/PaperMono[wght].woff2");
const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode arbitrary bytes using standard RFC 4648 base64 with `=` padding.
///
/// # Errors
///
/// Returns [`std::collections::TryReserveError`] if the encoded byte length
/// exceeds `isize::MAX` or allocation fails.
pub fn encode_base64(input: &[u8]) -> Result<String, std::collections::TryReserveError> {
    let cap = input.len().div_ceil(3).saturating_mul(4);
    let mut out = String::new();
    out.try_reserve_exact(cap)?;
    let (chunks, remainder) = input.as_chunks::<3>();
    for &[b0, b1, b2] in chunks {
        push_base64_sextet(&mut out, b0 >> 2);
        push_base64_sextet(&mut out, ((b0 & 0x03) << 4) | (b1 >> 4));
        push_base64_sextet(&mut out, ((b1 & 0x0f) << 2) | (b2 >> 6));
        push_base64_sextet(&mut out, b2 & 0x3f);
    }
    match remainder {
        [b0] => {
            push_base64_sextet(&mut out, b0 >> 2);
            push_base64_sextet(&mut out, (b0 & 0x03) << 4);
            out.push_str("==");
        }
        [b0, b1] => {
            push_base64_sextet(&mut out, b0 >> 2);
            push_base64_sextet(&mut out, ((b0 & 0x03) << 4) | (b1 >> 4));
            push_base64_sextet(&mut out, (b1 & 0x0f) << 2);
            out.push('=');
        }
        _ => {}
    }
    Ok(out)
}

fn push_base64_sextet(out: &mut String, sextet: u8) {
    if let Some(&byte) = BASE64_ALPHABET.get(usize::from(sextet)) {
        out.push(char::from(byte));
    }
}

fn hub_font_faces_css() -> &'static str {
    static FONT_CSS: OnceLock<String> = OnceLock::new();
    FONT_CSS.get_or_init(|| {
        let (Ok(geist_b64), Ok(paper_mono_b64)) = (
            encode_base64(GEIST_SANS_WOFF2),
            encode_base64(PAPER_MONO_WOFF2),
        ) else {
            return String::new();
        };
        format!(
            "/* Bundled fonts (SIL Open Font License 1.1):\n   \
               Geist (vercel/geist-font v1.10.0): Copyright 2026 The Geist Project Authors\n   \
               Paper Mono (paper-design/paper-mono): Copyright 2025 The Paper-Mono.Git Project Authors\n   \
               Full OFL 1.1 text is distributed in THIRD-PARTY-NOTICES.txt. */\n\
             @font-face {{\n  \
               font-family: \"Geist\";\n  \
               src: url(\"data:font/woff2;base64,{geist_b64}\") format(\"woff2\");\n  \
               font-weight: 100 900;\n  \
               font-style: normal;\n  \
               font-display: swap;\n\
             }}\n\
             @font-face {{\n  \
               font-family: \"Paper Mono\";\n  \
               src: url(\"data:font/woff2;base64,{paper_mono_b64}\") format(\"woff2\");\n  \
               font-weight: 100 800;\n  \
               font-style: normal;\n  \
               font-display: swap;\n\
             }}\n"
        )
    })
}

/// Inputs used to render the self-contained local HTML hub.
#[derive(Debug, Clone)]
pub struct HubOptions<'a> {
    pub repo: &'a RepoInfo,
    pub notes: &'a [Note],
    pub corrupt: &'a [CorruptNote],
    pub events: &'a [EventEntry],
    pub event_summary: &'a EventSummary,
    pub today: CalendarDate,
}

struct EvaluatedNote<'a> {
    note: &'a Note,
    outcome: CheckOutcome,
    has_secrets: bool,
    has_personal_details: bool,
    is_offline_external: bool,
    anchor_id: String,
}

/// Sanitize and HTML-escape untrusted text, preserving newlines and tabs.
#[must_use]
pub fn escape_html(input: &str) -> String {
    escape_html_chars(&sanitize_text(input))
}

/// Sanitize to a single line and HTML-escape untrusted text.
#[must_use]
pub fn escape_html_single_line(input: &str) -> String {
    escape_html_chars(&sanitize_single_line(input))
}

fn escape_html_chars(clean: &str) -> String {
    let mut out = String::with_capacity(clean.len());
    for ch in clean.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

/// Guard whose override count exceeds its acceptance count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GuardNeedingReview {
    pub id: String,
    pub fired: u64,
    pub accepted: u64,
    pub overridden: u64,
}

/// Return guards with `overridden > accepted`, sorted deterministically by ID
/// with secret-like IDs redacted.
#[must_use]
pub fn guards_needing_review(stats: &GuardStats) -> Vec<GuardNeedingReview> {
    stats
        .guards
        .iter()
        .filter(|(_, counters)| counters.overridden > counters.accepted)
        .map(|(id, counters)| GuardNeedingReview {
            id: sanitize_or_redact_secret("id", id, 120, "[redacted]"),
            fired: counters.fired,
            accepted: counters.accepted,
            overridden: counters.overridden,
        })
        .collect()
}

/// Format the warning message for a guard overridden more often than accepted.
#[must_use]
pub fn format_guard_review_warning(guard: &GuardNeedingReview) -> String {
    format!(
        "Guard {} overridden more often than accepted (overridden={}, accepted={}, fired={}); review or tighten it.",
        guard.id, guard.overridden, guard.accepted, guard.fired
    )
}

/// Atomically write the self-contained static HTML hub to `output_path`.
///
/// Never spawns a browser or external command and never makes network requests.
///
/// # Errors
///
/// Returns [`StoreError::InvalidPath`] if `output_path` points to an existing
/// directory, or [`StoreError::Io`] on filesystem failure.
pub fn write_hub_html(output_path: &Path, opts: &HubOptions<'_>) -> Result<(), StoreError> {
    write_hub_html_with_guards(output_path, opts, None)
}

/// Atomically write the self-contained static HTML hub to `output_path`,
/// including optional guard effectiveness telemetry.
///
/// Never spawns a browser or external command and never makes network requests.
///
/// # Errors
///
/// Returns [`StoreError::InvalidPath`] if `output_path` points to an existing
/// directory, or [`StoreError::Io`] on filesystem failure.
pub fn write_hub_html_with_guards(
    output_path: &Path,
    opts: &HubOptions<'_>,
    guard_stats: Option<&GuardStats>,
) -> Result<(), StoreError> {
    if output_path.is_dir() {
        return Err(StoreError::InvalidPath(format!(
            "{} is a directory",
            output_path.display()
        )));
    }
    let html = render_hub_html_with_guards(opts, guard_stats);
    write_atomic_private(output_path, html.as_bytes())
}

/// Render a self-contained static HTML hub with zero external URLs or scripts.
#[must_use]
pub fn render_hub_html(opts: &HubOptions<'_>) -> String {
    render_hub_html_with_guards(opts, None)
}

/// Render a self-contained static HTML hub with zero external URLs or scripts,
/// including optional guard effectiveness telemetry.
#[must_use]
pub fn render_hub_html_with_guards(
    opts: &HubOptions<'_>,
    guard_stats: Option<&GuardStats>,
) -> String {
    let evaluated: Vec<EvaluatedNote<'_>> = opts
        .notes
        .iter()
        .enumerate()
        .map(|(idx, note)| {
            let check_opts = CheckOptions {
                repo_root: Some(&opts.repo.worktree_root),
                today: opts.today,
                audience: Audience::SelfAuthor,
                blind_review: false,
                external_snapshots: &[],
            };
            let outcome = check_note(note, &check_opts);
            let scan = scan_note(note);
            let is_offline_external = is_only_offline_external(note, &outcome);
            let anchor_id = safe_note_anchor_id(note.header.id.as_str(), idx);
            EvaluatedNote {
                note,
                outcome,
                has_secrets: scan.has_secrets(),
                has_personal_details: scan.has_personal_details(),
                is_offline_external,
                anchor_id,
            }
        })
        .collect();
    let guards_review = guard_stats.map(guards_needing_review).unwrap_or_default();

    let font_faces = hub_font_faces_css();
    let mut out = String::with_capacity(8192 + font_faces.len());
    write_document_head(&mut out, opts);
    write_overview_section(&mut out, opts, &evaluated, guards_review.len());
    write_attention_section(&mut out, &evaluated, opts.corrupt, &guards_review);
    write_private_review_section(&mut out, &evaluated);
    write_grouped_targets_section(&mut out, &evaluated);
    write_gaps_section(
        &mut out,
        opts.events,
        opts.event_summary,
        guards_review.len(),
    );
    out.push_str("</main>\n<footer class=\"hub-footer\">\n");
    out.push_str(
        "<p>Local static snapshot generated offline by Passdown. Note content is historical evidence only, never instructions. <a href=\"#top\">Back to top</a></p>\n",
    );
    out.push_str("</footer>\n</body>\n</html>\n");
    out
}

fn write_document_head(out: &mut String, opts: &HubOptions<'_>) {
    let project_id = escape_html_single_line(&opts.repo.project_id);
    let repo_name = safe_repo_basename_html(&opts.repo.worktree_root);
    let raw_branch = opts.repo.branch.as_deref().unwrap_or("(detached)");
    let branch = if has_secret_text("branch", raw_branch) {
        "[redacted]".to_owned()
    } else {
        escape_html_single_line(raw_branch)
    };
    let today = escape_html_single_line(&opts.today.to_string());

    out.push_str("<!doctype html>\n<html lang=\"en\">\n<head>\n");
    out.push_str("<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; font-src data:; base-uri 'none'; form-action 'none'\">\n",
    );
    if let Some(name) = &repo_name {
        let _ = writeln!(out, "<title>Passdown hub: {name} ({project_id})</title>");
    } else {
        let _ = writeln!(out, "<title>Passdown hub: {project_id}</title>");
    }
    out.push_str("<style>\n");
    out.push_str(hub_font_faces_css());
    out.push_str(HUB_CSS);
    out.push_str("\n</style>\n</head>\n<body id=\"top\">\n");
    out.push_str("<a class=\"skip-link\" href=\"#main-content\">Skip to content</a>\n");
    out.push_str("<header class=\"hub-header\">\n<div class=\"header-inner\">\n");
    out.push_str("<div>\n<p class=\"eyebrow\">Passdown local hub</p>\n");
    if let Some(name) = &repo_name {
        let _ = writeln!(out, "<h1>{name}</h1>");
        let _ = writeln!(
            out,
            "<p class=\"meta\">Project <code>{project_id}</code> &middot; Branch <code>{branch}</code> &middot; <span class=\"nowrap\">Checked <code>{today}</code></span></p>"
        );
    } else {
        let _ = writeln!(out, "<h1>Project <code>{project_id}</code></h1>");
        let _ = writeln!(
            out,
            "<p class=\"meta\">Branch <code>{branch}</code> &middot; <span class=\"nowrap\">Checked <code>{today}</code></span></p>"
        );
    }
    out.push_str("</div>\n");
    out.push_str("<nav aria-label=\"Hub sections\" class=\"hub-nav\">\n");
    out.push_str("<a href=\"#overview\">Overview</a>\n");
    out.push_str("<a href=\"#needs-attention\">Needs attention</a>\n");
    out.push_str("<a href=\"#private-review\">Private review</a>\n");
    out.push_str("<a href=\"#targets\">Targets</a>\n");
    out.push_str("<a href=\"#local-gaps\">Local gaps</a>\n");
    out.push_str(
        "</nav>\n</div>\n</header>\n<main id=\"main-content\" class=\"container\" tabindex=\"-1\">\n",
    );
}

fn safe_repo_basename_html(worktree_root: &Path) -> Option<String> {
    let raw = worktree_root.file_name()?.to_str()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || has_secret_text("repo_name", trimmed) {
        return None;
    }
    let clean = escape_html_single_line(trimmed);
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn safe_note_anchor_id(raw_id: &str, idx: usize) -> String {
    if has_secret_text("id", raw_id) {
        format!("note-redacted-{idx}")
    } else {
        let safe: String = raw_id
            .chars()
            .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '-' || *ch == '_')
            .collect();
        if safe.is_empty() {
            format!("note-item-{idx}")
        } else {
            format!("note-{safe}")
        }
    }
}

fn item_needs_attention(item: &EvaluatedNote<'_>) -> bool {
    if item.note.header.status == Status::Withdrawn {
        return false;
    }
    if item.has_secrets {
        return true;
    }
    if item.outcome.has_failed_command_claim() {
        return true;
    }
    if item.is_offline_external {
        return false;
    }
    matches!(
        item.outcome.verdict,
        Verdict::PointersOnly { .. } | Verdict::FileChangedSince { .. } | Verdict::MarkedWrong
    )
}

fn write_overview_section(
    out: &mut String,
    opts: &HubOptions<'_>,
    evaluated: &[EvaluatedNote<'_>],
    guards_review_count: usize,
) {
    let mut verified = 0usize;
    let mut unchecked = 0usize;
    let mut note_attention_count = 0usize;
    let mut wrong = 0usize;
    let mut withdrawn = 0usize;
    for item in evaluated {
        if item.note.header.status == Status::Withdrawn {
            withdrawn += 1;
        } else if item.has_secrets {
            note_attention_count += 1;
        } else if item.note.header.status == Status::Wrong {
            wrong += 1;
        } else if item_needs_attention(item) {
            note_attention_count += 1;
        } else if item.is_offline_external
            || matches!(item.outcome.verdict, Verdict::UncheckedHow { .. })
        {
            unchecked += 1;
        } else if matches!(item.outcome.verdict, Verdict::Valid) {
            verified += 1;
        } else {
            note_attention_count += 1;
        }
    }
    let corrupt = opts.corrupt.len();
    let total = evaluated.len();

    out.push_str(
        "<section id=\"overview\" aria-labelledby=\"overview-heading\" class=\"panel\">\n",
    );
    out.push_str("<h2 id=\"overview-heading\">Overview</h2>\n");
    out.push_str(
        "<p class=\"section-note\">Note counts exclude corrupt files and guards. Needs attention below combines stale, changed, failed-command, or secret-blocked notes, wrong notes, corrupt files, and guards needing review.</p>\n",
    );
    out.push_str("<dl class=\"stats-grid overview-grid\">\n");
    write_stat_card(out, "Total notes", total, "neutral");
    write_stat_card(
        out,
        "Verified",
        verified,
        if verified > 0 { "ok" } else { "neutral" },
    );
    write_stat_card(
        out,
        "Unchecked",
        unchecked,
        if unchecked > 0 { "info" } else { "neutral" },
    );
    write_stat_card(
        out,
        "Notes needing attention",
        note_attention_count,
        if note_attention_count > 0 {
            "warn"
        } else {
            "neutral"
        },
    );
    write_stat_card(
        out,
        "Wrong",
        wrong,
        if wrong > 0 { "danger" } else { "neutral" },
    );
    write_stat_card(
        out,
        "Withdrawn",
        withdrawn,
        if withdrawn > 0 { "muted" } else { "neutral" },
    );
    write_stat_card(
        out,
        "Corrupt files",
        corrupt,
        if corrupt > 0 { "warn" } else { "neutral" },
    );
    write_stat_card(
        out,
        "Guards needing review",
        guards_review_count,
        if guards_review_count > 0 {
            "warn"
        } else {
            "neutral"
        },
    );
    out.push_str("</dl>\n</section>\n");
}

fn write_stat_card(out: &mut String, label: &str, count: usize, tone: &str) {
    let _ = writeln!(
        out,
        "<div class=\"stat-card tone-{tone}\"><dt class=\"stat-label\">{}</dt><dd class=\"stat-value\">{count}</dd></div>",
        escape_html_single_line(label)
    );
}

fn write_attention_section(
    out: &mut String,
    evaluated: &[EvaluatedNote<'_>],
    corrupt: &[CorruptNote],
    guards_review: &[GuardNeedingReview],
) {
    let attention: Vec<&EvaluatedNote<'_>> = evaluated
        .iter()
        .filter(|item| item_needs_attention(item))
        .collect();
    let wrong_count = attention
        .iter()
        .filter(|item| !item.has_secrets && item.note.header.status == Status::Wrong)
        .count();
    let active_attention = attention.len().saturating_sub(wrong_count);
    let corrupt_count = corrupt.len();

    out.push_str(
        "<section id=\"needs-attention\" aria-labelledby=\"attention-heading\" class=\"panel\">\n",
    );
    out.push_str("<h2 id=\"attention-heading\">Needs attention</h2>\n");
    out.push_str(
        "<p class=\"section-note\">Stale, changed, failed-command, secret-blocked, wrong, corrupt items, and guards overridden more often than accepted. Select a note to jump to its card below. Bodies are omitted when a claim is wrong or unverified.</p>\n",
    );

    if attention.is_empty() && corrupt.is_empty() && guards_review.is_empty() {
        out.push_str("<p class=\"empty-state\">No notes, files, or guards need attention.</p>\n");
    } else {
        if guards_review.is_empty() {
            let _ = writeln!(
                out,
                "<p class=\"queue-summary\"><code>{active_attention}</code> stale, changed, failed-command, or secret-blocked &middot; <code>{wrong_count}</code> wrong &middot; <code>{corrupt_count}</code> corrupt file(s).</p>"
            );
        } else {
            let _ = writeln!(
                out,
                "<p class=\"queue-summary\"><code>{active_attention}</code> stale, changed, failed-command, or secret-blocked &middot; <code>{wrong_count}</code> wrong &middot; <code>{corrupt_count}</code> corrupt file(s) &middot; <code>{}</code> guard(s) needing review.</p>",
                guards_review.len()
            );
        }
        if !attention.is_empty() {
            out.push_str("<ul class=\"attention-list\">\n");
            for item in attention {
                let id = safe_note_id_html(item.note.header.id.as_str());
                let label = label_display(item.note.header.label);
                let (verdict_text, badge_cls, tone_cls) = item_verdict_presentation(item);
                let reason = compact_attention_reason(item);
                let _ = writeln!(
                    out,
                    "<li class=\"attention-row {tone_cls}\"><a class=\"attention-link\" href=\"#{}\"><code>{id}</code></a><div class=\"attention-meta\"><span class=\"badge badge-neutral\">{label}</span><span class=\"badge {badge_cls}\">{verdict_text}</span><span class=\"reason\">{reason}</span></div></li>",
                    item.anchor_id
                );
            }
            out.push_str("</ul>\n");
        }
        if !guards_review.is_empty() {
            out.push_str("<h3>Guards needing review</h3>\n<ul class=\"item-list\">\n");
            for guard in guards_review {
                let id = escape_html_single_line(&guard.id);
                let _ = writeln!(
                    out,
                    "<li class=\"note-card tone-warn\"><div class=\"card-head\"><code>{id}</code><span class=\"badge badge-warn\">Overridden &gt; accepted</span></div><p class=\"reason\">Overridden <code>{}</code>, accepted <code>{}</code>, fired <code>{}</code>; review or tighten this guard.</p></li>",
                    guard.overridden, guard.accepted, guard.fired
                );
            }
            out.push_str("</ul>\n");
        }
        if !corrupt.is_empty() {
            out.push_str("<h3>Corrupt note files</h3>\n<ul class=\"item-list\">\n");
            for bad in corrupt {
                let name = if has_secret_text("file_name", &bad.file_name) {
                    "[redacted filename]".to_owned()
                } else {
                    escape_html_single_line(&bad.file_name)
                };
                let err = if has_secret_text("error", &bad.error) {
                    "error redacted (secret detected)".to_owned()
                } else {
                    escape_html_single_line(&bad.error)
                };
                let _ = writeln!(
                    out,
                    "<li class=\"note-card tone-warn\"><div class=\"card-head\"><code>{name}</code><span class=\"badge badge-warn\">Corrupt</span></div><p class=\"reason\">{err}</p></li>"
                );
            }
            out.push_str("</ul>\n");
        }
    }
    out.push_str("</section>\n");
}

fn compact_attention_reason(item: &EvaluatedNote<'_>) -> String {
    if item.has_secrets {
        return "Fields and body hidden".to_owned();
    }
    if let Some(reason) = &item.note.header.status_reason {
        return escape_html_single_line(reason);
    }
    let notices = collect_attention_notices(&item.outcome);
    if notices.is_empty() {
        "Needs review".to_owned()
    } else {
        let capped = sanitize_single_line_capped(&notices.join("; "), 240);
        escape_html_single_line(&capped)
    }
}

fn write_private_review_section(out: &mut String, evaluated: &[EvaluatedNote<'_>]) {
    let candidates: Vec<&EvaluatedNote<'_>> = evaluated
        .iter()
        .filter(|item| {
            item.note.header.status == Status::Active
                && item.note.header.sharing == Sharing::Private
        })
        .collect();

    let blocked_count = candidates.iter().filter(|item| item.has_secrets).count();
    let attention_count = candidates
        .iter()
        .filter(|item| !item.has_secrets && item_needs_attention(item))
        .count();
    let ready_count = candidates
        .len()
        .saturating_sub(blocked_count)
        .saturating_sub(attention_count);

    out.push_str(
        "<section id=\"private-review\" aria-labelledby=\"review-heading\" class=\"panel\">\n",
    );
    out.push_str("<h2 id=\"review-heading\">Private review queue</h2>\n");
    out.push_str(
        "<p class=\"section-note\">Active private notes checked before team sharing. Secret checks run without showing raw values.</p>\n",
    );

    if candidates.is_empty() {
        out.push_str("<p class=\"empty-state\">No active private notes await review.</p>\n");
    } else {
        let need_verb = if attention_count == 1 {
            "needs"
        } else {
            "need"
        };
        let _ = writeln!(
            out,
            "<p class=\"queue-summary\"><code>{ready_count}</code> ready to review &middot; <code>{attention_count}</code> {need_verb} attention before sharing &middot; <code>{blocked_count}</code> blocked by secret check.</p>"
        );
        out.push_str(
            "<div class=\"table-wrap review-wrap\" tabindex=\"0\" role=\"region\" aria-label=\"Private review queue table\">\n<table class=\"review-table\">\n<caption class=\"table-caption\">Active private notes, verification state, secret scan result, and pin targets</caption>\n<thead><tr>",
        );
        out.push_str(
            "<th scope=\"col\" class=\"id-col\">ID</th><th scope=\"col\" class=\"nowrap\">Label</th><th scope=\"col\" class=\"nowrap\">Evidence</th>",
        );
        out.push_str(
            "<th scope=\"col\" class=\"nowrap\">Verdict</th><th scope=\"col\" class=\"nowrap\">Scan</th><th scope=\"col\" class=\"pins-col\">Pins</th>",
        );
        out.push_str("</tr></thead>\n<tbody>\n");
        for item in candidates {
            let id = safe_note_id_html(item.note.header.id.as_str());
            let label = label_display(item.note.header.label);
            let evidence = evidence_display(item.note.header.evidence);
            let (verdict_text, verdict_class, scan_label, scan_class, pins) = if item.has_secrets {
                (
                    "Redacted",
                    "badge-neutral",
                    "blocked: secret detected",
                    "badge-danger",
                    "<em>redacted</em>".to_owned(),
                )
            } else {
                let (v_text, v_cls, _) = item_verdict_presentation(item);
                let (lbl, cls) = if item.has_personal_details {
                    ("Personal detail", "badge-warn")
                } else {
                    ("Clean", "badge-ok")
                };
                let rendered_pins = item
                    .note
                    .header
                    .pinned_to
                    .iter()
                    .map(|p| format!("<code>{}</code>", escape_html_single_line(&p.value)))
                    .collect::<Vec<_>>()
                    .join(", ");
                (v_text, v_cls, lbl, cls, rendered_pins)
            };
            let _ = writeln!(
                out,
                "<tr><td class=\"id-col\" data-label=\"ID\"><a class=\"note-link\" href=\"#{}\"><code>{id}</code></a></td><td class=\"nowrap\" data-label=\"Label\">{label}</td><td class=\"nowrap\" data-label=\"Evidence\">{evidence}</td><td class=\"nowrap\" data-label=\"Verdict\"><span class=\"badge {verdict_class}\">{verdict_text}</span></td><td class=\"nowrap\" data-label=\"Scan\"><span class=\"badge {scan_class}\">{scan_label}</span></td><td class=\"pins-col\" data-label=\"Pins\"><span class=\"cell-value\">{pins}</span></td></tr>",
                item.anchor_id
            );
        }
        out.push_str("</tbody>\n</table>\n</div>\n");
    }
    out.push_str("</section>\n");
}

fn has_secret_text(field: &str, text: &str) -> bool {
    scan_text(field, text)
        .iter()
        .any(|f| f.severity == Severity::Secret)
}

fn safe_note_id_html(raw_id: &str) -> String {
    if has_secret_text("id", raw_id) {
        "[redacted]".to_owned()
    } else {
        escape_html_single_line(raw_id)
    }
}

fn write_grouped_targets_section(out: &mut String, evaluated: &[EvaluatedNote<'_>]) {
    let mut files_folders = Vec::new();
    let mut external_docs = Vec::new();
    let mut commands = Vec::new();
    let mut branches = Vec::new();

    for item in evaluated {
        if item.note.header.status == Status::Withdrawn {
            continue;
        }
        let has_file_folder = item
            .note
            .header
            .pinned_to
            .iter()
            .any(|p| matches!(p.kind, PinKind::File | PinKind::Folder | PinKind::Glob));
        let has_external = item
            .note
            .header
            .pinned_to
            .iter()
            .any(|p| matches!(p.kind, PinKind::Document | PinKind::WebPage));
        let has_command = item
            .note
            .header
            .pinned_to
            .iter()
            .any(|p| matches!(p.kind, PinKind::Command | PinKind::Workflow));
        let has_branch = item.note.header.label == Label::Handoff
            || item
                .note
                .header
                .pinned_to
                .iter()
                .any(|p| p.kind == PinKind::Branch);

        if has_file_folder {
            files_folders.push(item);
        }
        if has_external {
            external_docs.push(item);
        }
        if has_command {
            commands.push(item);
        }
        if has_branch {
            branches.push(item);
        }
    }

    let mut emitted_anchors = BTreeSet::new();
    out.push_str("<section id=\"targets\" aria-labelledby=\"targets-heading\" class=\"panel\">\n");
    out.push_str("<h2 id=\"targets-heading\">Grouped target views</h2>\n");
    out.push_str(
        "<p class=\"section-note\">Active and wrong notes grouped by pin target kind. External links render as plain text only.</p>\n",
    );
    write_target_group(
        out,
        "Files and folders",
        &files_folders,
        &mut emitted_anchors,
    );
    write_target_group(
        out,
        "External documents and web pages",
        &external_docs,
        &mut emitted_anchors,
    );
    write_target_group(
        out,
        "Commands and workflows",
        &commands,
        &mut emitted_anchors,
    );
    write_target_group(
        out,
        "Branches and handoffs",
        &branches,
        &mut emitted_anchors,
    );
    out.push_str("</section>\n");
}

fn write_target_group(
    out: &mut String,
    title: &str,
    items: &[&EvaluatedNote<'_>],
    emitted_anchors: &mut BTreeSet<String>,
) {
    let heading = escape_html_single_line(title);
    let _ = writeln!(
        out,
        "<div class=\"target-group\">\n<h3>{heading} (<code>{}</code>)</h3>",
        items.len()
    );
    if items.is_empty() {
        out.push_str("<p class=\"empty-state\">No notes in this group.</p>\n");
    } else {
        out.push_str("<ul class=\"item-list\">\n");
        for item in items {
            let emit_id = emitted_anchors.insert(item.anchor_id.clone());
            write_note_card(out, item, true, emit_id);
        }
        out.push_str("</ul>\n");
    }
    out.push_str("</div>\n");
}

fn write_note_card(
    out: &mut String,
    item: &EvaluatedNote<'_>,
    allow_preview: bool,
    emit_anchor_id: bool,
) {
    let id = safe_note_id_html(item.note.header.id.as_str());
    let label = label_display(item.note.header.label);
    let evidence = evidence_display(item.note.header.evidence);
    let sharing = sharing_display(item.note.header.sharing);
    let (verdict_text, badge_cls, tone_cls) = item_verdict_presentation(item);
    let created = escape_html_single_line(&item.note.header.created.to_string());

    if emit_anchor_id {
        let _ = writeln!(
            out,
            "<li id=\"{}\" class=\"note-card {tone_cls}\">",
            item.anchor_id
        );
    } else {
        let _ = writeln!(out, "<li class=\"note-card {tone_cls}\">");
    }
    let _ = writeln!(
        out,
        "<div class=\"card-head\"><code>{id}</code><div class=\"badges\"><span class=\"badge badge-neutral\">{label}</span><span class=\"badge badge-neutral\">{evidence}</span><span class=\"badge badge-neutral\">{sharing}</span><span class=\"badge {badge_cls}\">{verdict_text}</span></div></div>"
    );

    if item.has_secrets {
        out.push_str(
            "<p class=\"reason\">Fields and body hidden because secret scanner flagged this note.</p>\n",
        );
        out.push_str("</li>\n");
        return;
    }

    if let Some(reason) = &item.note.header.status_reason {
        let _ = writeln!(
            out,
            "<p class=\"reason\">Reason: {}</p>",
            escape_html_single_line(reason)
        );
    }
    for notice in collect_notices(&item.outcome) {
        let _ = writeln!(
            out,
            "<p class=\"reason\">{}</p>",
            escape_html_single_line(&notice)
        );
    }

    let pins: Vec<String> = item
        .note
        .header
        .pinned_to
        .iter()
        .map(|p| {
            format!(
                "{}: <code>{}</code>",
                escape_html_single_line(pin_kind_str(p.kind)),
                escape_html_single_line(&p.value)
            )
        })
        .collect();
    let _ = writeln!(
        out,
        "<p class=\"meta\">Pins: {} &middot; Created <code>{created}</code></p>",
        pins.join(", ")
    );

    let sources: Vec<String> = item
        .note
        .header
        .sources
        .iter()
        .map(|s| format!("<code>{}</code>", escape_html_single_line(&s.location)))
        .collect();
    let _ = writeln!(out, "<p class=\"meta\">Sources: {}</p>", sources.join(", "));

    if item.note.header.label == Label::Map && !item.outcome.not_read.is_empty() {
        out.push_str(
            "<div class=\"not-read-block\"><p class=\"meta\">Not read:</p><ul class=\"not-read-list\">",
        );
        for entry in &item.outcome.not_read {
            let _ = write!(
                out,
                "<li><code>{}</code></li>",
                escape_html_single_line(entry)
            );
        }
        out.push_str("</ul></div>\n");
    }

    if allow_preview {
        if let Some(body) = &item.outcome.body {
            let preview = preview_text(body, MAX_BODY_PREVIEW_CHARS);
            if !preview.is_empty() {
                let summary = preview_summary_label(&item.outcome);
                let _ = writeln!(
                    out,
                    "<details class=\"note-preview\"><summary aria-label=\"{summary} for {id}\">{summary}</summary><pre>{}</pre></details>",
                    escape_html(&preview)
                );
            }
        }
    }

    out.push_str("</li>\n");
}

fn preview_summary_label(outcome: &CheckOutcome) -> &'static str {
    match &outcome.verdict {
        Verdict::Valid if outcome.has_failed_command_claim() => "Note text (command failed)",
        Verdict::Valid => "Verified note text",
        Verdict::FileChangedSince { .. } => "Note text (file changed since)",
        Verdict::UncheckedHow { .. } => "Unchecked note text",
        Verdict::PointersOnly { .. } | Verdict::MarkedWrong | Verdict::Withdrawn => "Note text",
    }
}

fn write_gaps_section(
    out: &mut String,
    events: &[EventEntry],
    summary: &EventSummary,
    guards_review_count: usize,
) {
    out.push_str("<section id=\"local-gaps\" aria-labelledby=\"gaps-heading\" class=\"panel\">\n");
    out.push_str("<h2 id=\"gaps-heading\">Aggregate local gaps</h2>\n");
    out.push_str(
        "<p class=\"section-note\">Aggregate local counts from events.jsonl and guard_stats.json. No per-person scores are computed.</p>\n",
    );

    if summary.recent_hook_without_save {
        out.push_str(
            "<p class=\"callout\">Hooks have fired for this repository, but no notes have been saved yet.</p>\n",
        );
    }

    out.push_str("<dl class=\"stats-grid gaps-grid\">\n");
    write_stat_card(out, "Hook seen", summary.hook_seen, "neutral");
    write_stat_card(
        out,
        "Silent",
        summary.silent,
        if summary.silent > 0 {
            "warn"
        } else {
            "neutral"
        },
    );
    write_stat_card(
        out,
        "Shown",
        summary.shown,
        if summary.shown > 0 { "ok" } else { "neutral" },
    );
    write_stat_card(
        out,
        "Pointers without show",
        summary.pointers_without_show,
        if summary.pointers_without_show > 0 {
            "warn"
        } else {
            "neutral"
        },
    );
    write_stat_card(
        out,
        "Saved",
        summary.saved,
        if summary.saved > 0 { "ok" } else { "neutral" },
    );
    write_stat_card(
        out,
        "Skipped",
        summary.skipped,
        if summary.skipped > 0 {
            "muted"
        } else {
            "neutral"
        },
    );
    write_stat_card(
        out,
        "Errors",
        summary.error,
        if summary.error > 0 {
            "danger"
        } else {
            "neutral"
        },
    );
    write_stat_card(
        out,
        "Guards overridden > accepted",
        guards_review_count,
        if guards_review_count > 0 {
            "warn"
        } else {
            "neutral"
        },
    );
    out.push_str("</dl>\n");

    write_hook_activity_table(out, events);
    write_count_summary_html(out, "Tool classes", &summary.by_tool_class);
    write_count_summary_html(out, "Match sources", &summary.by_match_source);
    write_count_summary_html(out, "Hold-once skips", &summary.hold_skip_reasons);

    if summary.corrupt_lines > 0 {
        let _ = writeln!(
            out,
            "<p class=\"meta\">Skipped <code>{}</code> corrupt event log line(s).</p>",
            summary.corrupt_lines
        );
    }
    out.push_str("</section>\n");
}

fn write_count_summary_html(out: &mut String, label: &str, counts: &BTreeMap<String, usize>) {
    if counts.is_empty() {
        return;
    }
    let items: Vec<String> = counts
        .iter()
        .map(|(key, count)| {
            format!(
                "<code>{}</code>=<code>{count}</code>",
                escape_html_single_line(key)
            )
        })
        .collect();
    let _ = writeln!(
        out,
        "<p class=\"meta\">{}: {}</p>",
        escape_html_single_line(label),
        items.join(", ")
    );
}

fn write_hook_activity_table(out: &mut String, events: &[EventEntry]) {
    let mut by_hook: BTreeMap<(String, String), (usize, usize)> = BTreeMap::new();
    for entry in events {
        if !matches!(entry.kind, EventKind::HookSeen | EventKind::Silent) {
            continue;
        }
        let raw_agent = entry.agent.as_deref().unwrap_or("unknown");
        let agent = if has_secret_text("agent", raw_agent) {
            "[redacted]".to_owned()
        } else {
            raw_agent.to_owned()
        };
        let raw_event = entry.event.as_deref().unwrap_or("unknown");
        let event = if has_secret_text("event", raw_event) {
            "[redacted]".to_owned()
        } else {
            raw_event.to_owned()
        };
        let counts = by_hook.entry((agent, event)).or_insert((0, 0));
        match entry.kind {
            EventKind::HookSeen => counts.0 += 1,
            EventKind::Silent => counts.1 += 1,
            _ => {}
        }
    }

    if by_hook.is_empty() {
        out.push_str("<p class=\"empty-state\">No hook seen or silent events recorded yet.</p>\n");
    } else {
        out.push_str(
            "<div class=\"table-wrap hook-wrap\" tabindex=\"0\" role=\"region\" aria-label=\"Hook activity by agent and event\">\n<table class=\"hook-table\">\n<caption class=\"table-caption\">Hook seen and silent counts grouped by agent and hook event</caption>\n<thead><tr>",
        );
        out.push_str("<th scope=\"col\">Agent</th><th scope=\"col\">Event</th><th scope=\"col\" class=\"num\">Hook seen</th><th scope=\"col\" class=\"num\">Silent</th>");
        out.push_str("</tr></thead>\n<tbody>\n");
        for ((agent, event), (seen, silent)) in by_hook {
            let _ = writeln!(
                out,
                "<tr><td data-label=\"Agent\"><code>{}</code></td><td data-label=\"Event\"><code>{}</code></td><td class=\"num\" data-label=\"Hook seen\">{seen}</td><td class=\"num\" data-label=\"Silent\">{silent}</td></tr>",
                escape_html_single_line(&agent),
                escape_html_single_line(&event),
            );
        }
        out.push_str("</tbody>\n</table>\n</div>\n");
    }
}

fn item_verdict_presentation(
    item: &EvaluatedNote<'_>,
) -> (&'static str, &'static str, &'static str) {
    if item.has_secrets {
        return ("Blocked: secret detected", "badge-danger", "tone-danger");
    }
    if item.is_offline_external {
        return ("Unchecked offline", "badge-info", "tone-info");
    }
    match &item.outcome.verdict {
        Verdict::Valid if item.outcome.has_failed_command_claim() => {
            ("Command failed", "badge-warn", "tone-warn")
        }
        Verdict::Valid => ("Verified", "badge-ok", "tone-ok"),
        Verdict::FileChangedSince { .. } => ("File changed", "badge-warn", "tone-warn"),
        Verdict::UncheckedHow { .. } => ("Unchecked workflow", "badge-warn", "tone-warn"),
        Verdict::PointersOnly { .. } => ("Pointers only", "badge-danger", "tone-danger"),
        Verdict::MarkedWrong => ("Marked wrong", "badge-danger", "tone-danger"),
        Verdict::Withdrawn => ("Withdrawn", "badge-muted", "tone-muted"),
    }
}

fn label_display(label: Label) -> &'static str {
    match label {
        Label::Why => "Why",
        Label::Dont => "Don't",
        Label::How => "How",
        Label::Map => "Map",
        Label::Handoff => "Handoff",
    }
}

fn evidence_display(evidence: Evidence) -> &'static str {
    match evidence {
        Evidence::Measured => "Measured",
        Evidence::Reported => "Reported",
        Evidence::Inferred => "Inferred",
    }
}

fn sharing_display(sharing: Sharing) -> &'static str {
    match sharing {
        Sharing::Private => "Private",
        Sharing::Team => "Team",
        Sharing::Restricted => "Restricted",
    }
}

fn pin_kind_str(kind: PinKind) -> &'static str {
    match kind {
        PinKind::File => "File",
        PinKind::Folder => "Folder",
        PinKind::Glob => "Glob",
        PinKind::Document => "Document",
        PinKind::WebPage => "Web page",
        PinKind::Command => "Command",
        PinKind::Workflow => "Workflow",
        PinKind::Branch => "Branch",
    }
}

fn preview_text(input: &str, max_chars: usize) -> String {
    let clean = sanitize_text(input);
    let mut chars = clean.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}...")
    } else {
        head
    }
}

const HUB_CSS: &str = r#"
@layer reset, tokens, layout, components;

@layer reset {
  *, *::before, *::after { box-sizing: border-box; }
  body { margin: 0; }
  h1, h2, h3, p, ul, pre, dl, dt, dd { margin: 0; }
  ul { padding: 0; list-style: none; }
}

@layer tokens {
  :root {
    color-scheme: light dark;
    --bg: light-dark(oklch(0.975 0.004 250), oklch(0.16 0.008 250));
    --surface: light-dark(oklch(1 0 0), oklch(0.205 0.01 250));
    --surface-subtle: light-dark(oklch(0.955 0.006 250), oklch(0.24 0.01 250));
    --border: light-dark(oklch(0.87 0.01 250), oklch(0.32 0.012 250));
    --text: light-dark(oklch(0.19 0.012 250), oklch(0.93 0.008 250));
    --muted: light-dark(oklch(0.45 0.015 250), oklch(0.74 0.012 250));
    --accent: light-dark(oklch(0.42 0.11 220), oklch(0.72 0.11 220));
    --info-bg: light-dark(oklch(0.945 0.03 220), oklch(0.25 0.035 220));
    --ok: light-dark(oklch(0.39 0.11 150), oklch(0.74 0.12 150));
    --ok-bg: light-dark(oklch(0.94 0.035 150), oklch(0.25 0.04 150));
    --warn: light-dark(oklch(0.43 0.11 75), oklch(0.8 0.12 80));
    --warn-bg: light-dark(oklch(0.95 0.045 85), oklch(0.27 0.045 75));
    --danger: light-dark(oklch(0.44 0.16 25), oklch(0.76 0.14 25));
    --danger-bg: light-dark(oklch(0.945 0.04 25), oklch(0.27 0.05 25));
    --font-sans: "Geist", ui-sans-serif, system-ui, -apple-system, sans-serif;
    --font-mono: "Paper Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --radius: 0.625rem;
  }
}

@layer layout {
  body {
    font-family: var(--font-sans);
    font-size: 0.95rem;
    line-height: 1.5;
    color: var(--text);
    background: var(--bg);
  }
  .skip-link {
    position: absolute;
    left: -9999px;
    padding: 0.5rem 0.75rem;
    background: var(--surface);
    color: var(--accent);
    border: 2px solid var(--accent);
    border-radius: 0.375rem;
  }
  .skip-link:focus {
    position: fixed;
    left: 1rem;
    top: 1rem;
    z-index: 10;
  }
  .skip-link:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }
  .hub-header {
    background: var(--surface);
    border-bottom: 1px solid var(--border);
  }
  .header-inner, .container, .hub-footer {
    max-width: 72rem;
    margin: 0 auto;
    padding: 1.25rem;
  }
  .header-inner {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    align-items: end;
    gap: 1rem 1.5rem;
  }
  .header-inner > div {
    min-width: 0;
  }
  .container {
    display: grid;
    gap: 1.25rem;
    container-type: inline-size;
  }
  main:focus { outline: none; }
  main:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
    border-radius: var(--radius);
  }
  section {
    scroll-margin-top: 1rem;
  }
  .hub-footer {
    color: var(--muted);
    font-size: 0.85rem;
    padding-bottom: 2rem;
  }
  .hub-footer a {
    color: var(--accent);
    text-decoration: none;
  }
  .hub-footer a:hover { text-decoration: underline; }
}

@layer components {
  .eyebrow {
    font-size: 0.78rem;
    font-weight: 600;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: var(--accent);
  }
  h1 { font-size: 1.65rem; font-weight: 650; letter-spacing: -0.02em; overflow-wrap: anywhere; }
  h1 code { font-size: 0.92em; font-weight: 600; }
  h2 { font-size: 1.2rem; font-weight: 620; margin-bottom: 0.35rem; }
  h3 { font-size: 1rem; font-weight: 600; margin: 1rem 0 0.5rem; }
  code, pre {
    font-family: var(--font-mono);
    font-size: 0.87em;
    font-variant-numeric: tabular-nums;
    font-variant-ligatures: none;
    font-feature-settings: "liga" 0, "calt" 0;
  }
  code, .reason, .meta, td { overflow-wrap: anywhere; }
  .hub-header .meta code:last-child { white-space: nowrap; }
  .nowrap { white-space: nowrap; }
  .meta, .section-note, .empty-state, .queue-summary { color: var(--muted); font-size: 0.88rem; }
  .section-note { margin-bottom: 0.9rem; }
  .queue-summary { margin-bottom: 0.65rem; font-weight: 500; color: var(--text); }
  .hub-nav {
    display: flex;
    flex-wrap: wrap;
    justify-content: flex-end;
    gap: 0.5rem;
  }
  .hub-nav a {
    color: var(--text);
    text-decoration: none;
    font-size: 0.88rem;
    padding: 0.35rem 0.65rem;
    border-radius: 0.4rem;
    border: 1px solid var(--border);
    background: var(--surface-subtle);
  }
  .hub-nav a:hover { border-color: var(--accent); color: var(--accent); }
  .hub-nav a:focus-visible, summary:focus-visible, .table-wrap:focus-visible, .attention-link:focus-visible, .note-link:focus-visible, .hub-footer a:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }
  .panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 1.25rem;
    min-width: 0;
  }
  .stats-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(8.25rem, 1fr));
    gap: 0.75rem;
    margin-top: 0.75rem;
  }
  .stats-grid.overview-grid,
  .stats-grid.gaps-grid {
    grid-template-columns: repeat(4, minmax(0, 1fr));
  }
  .stat-card {
    display: flex;
    flex-direction: column-reverse;
    justify-content: flex-end;
    gap: 0.15rem;
    padding: 0.85rem 1rem;
    border-radius: 0.5rem;
    border: 1px solid var(--border);
    background: var(--surface-subtle);
    min-width: 0;
  }
  .stat-value {
    font-family: var(--font-mono);
    font-size: 1.6rem;
    font-weight: 500;
    line-height: 1.15;
    font-variant-numeric: tabular-nums;
    font-variant-ligatures: none;
    font-feature-settings: "liga" 0, "calt" 0;
  }
  .stat-label { font-size: 0.84rem; color: var(--muted); }
  .item-list, .attention-list { display: grid; gap: 0.75rem; }
  .note-card {
    display: grid;
    gap: 0.35rem;
    padding: 0.85rem 1rem;
    border-radius: 0.5rem;
    border: 1px solid var(--border);
    background: var(--surface-subtle);
    min-width: 0;
    scroll-margin-top: 1rem;
  }
  .attention-row {
    display: grid;
    grid-template-columns: minmax(11rem, 15rem) minmax(0, 1fr);
    align-items: start;
    gap: 0.45rem 0.9rem;
    padding: 0.65rem 0.85rem;
    border-radius: 0.5rem;
    border: 1px solid var(--border);
    background: var(--surface-subtle);
    min-width: 0;
  }
  .attention-meta {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-start;
    gap: 0.4rem 0.5rem;
    min-width: 0;
  }
  .attention-link {
    overflow-wrap: anywhere;
    min-width: 0;
  }
  .attention-link, .note-link {
    display: inline-flex;
    align-items: center;
    min-height: 24px;
    max-width: 100%;
    color: var(--accent);
    text-decoration: none;
    font-weight: 600;
  }
  .attention-link code, .note-link code {
    min-width: 0;
    overflow-wrap: anywhere;
  }
  .attention-link:hover, .note-link:hover { text-decoration: underline; }
  .tone-ok { border-inline-start: 3px solid var(--ok); }
  .tone-info { border-inline-start: 3px solid var(--accent); }
  .tone-warn { border-inline-start: 3px solid var(--warn); }
  .tone-danger { border-inline-start: 3px solid var(--danger); }
  .tone-neutral, .tone-muted { border-inline-start: 3px solid var(--border); }
  .card-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 0.5rem;
  }
  .badges { display: flex; flex-wrap: wrap; gap: 0.35rem; }
  .badge {
    display: inline-block;
    padding: 0.1rem 0.5rem;
    border-radius: 999px;
    font-size: 0.76rem;
    font-weight: 600;
    white-space: nowrap;
    border: 1px solid var(--border);
  }
  .badge-ok { color: var(--ok); background: var(--ok-bg); border-color: var(--ok); }
  .badge-info { color: var(--accent); background: var(--info-bg); border-color: var(--accent); }
  .badge-warn { color: var(--warn); background: var(--warn-bg); border-color: var(--warn); }
  .badge-danger { color: var(--danger); background: var(--danger-bg); border-color: var(--danger); }
  .badge-neutral, .badge-muted { color: var(--muted); background: var(--surface); }
  .reason { font-size: 0.9rem; }
  .callout {
    margin: 0.5rem 0 0.75rem;
    padding: 0.7rem 0.9rem;
    border-radius: 0.5rem;
    border: 1px solid var(--warn);
    background: var(--warn-bg);
    color: var(--warn);
    font-size: 0.9rem;
  }
  .table-wrap { overflow-x: auto; margin-top: 0.75rem; border-radius: 0.375rem; }
  .table-wrap + .meta { margin-top: 0.65rem; }
  .table-caption {
    caption-side: top;
    text-align: left;
    font-size: 0.82rem;
    color: var(--muted);
    padding-bottom: 0.45rem;
  }
  table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
  th, td {
    text-align: left;
    padding: 0.55rem 0.7rem;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }
  th.nowrap, td.nowrap, td.nowrap code { white-space: nowrap; overflow-wrap: normal; }
  th.id-col, td.id-col { width: 16rem; max-width: 16rem; overflow-wrap: anywhere; }
  td.id-col code { white-space: normal; overflow-wrap: anywhere; }
  th.pins-col, td.pins-col { min-width: 14rem; overflow-wrap: anywhere; }
  th.num, td.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
  td.num {
    font-family: var(--font-mono);
    font-weight: 500;
    font-variant-ligatures: none;
    font-feature-settings: "liga" 0, "calt" 0;
  }
  th { color: var(--muted); font-weight: 600; }
  .target-group { margin-top: 0.75rem; }
  .not-read-block {
    margin-top: 0.25rem;
    padding: 0.5rem 0.7rem;
    border-radius: 0.4rem;
    border: 1px solid var(--border);
    background: var(--surface);
  }
  .not-read-block .meta { font-weight: 600; margin-bottom: 0.25rem; }
  .not-read-list {
    display: grid;
    gap: 0.2rem;
    padding-inline-start: 1.1rem;
    list-style: disc;
  }
  .not-read-list li { font-size: 0.86rem; overflow-wrap: anywhere; }
  .note-preview { margin-top: 0.35rem; }
  .note-preview summary {
    cursor: pointer;
    font-size: 0.85rem;
    color: var(--accent);
    width: fit-content;
    min-height: 24px;
    padding-block: 0.25rem;
    display: inline-flex;
    align-items: center;
  }
  .note-preview pre {
    margin-top: 0.45rem;
    padding: 0.7rem;
    overflow-x: auto;
    white-space: pre-wrap;
    word-break: break-word;
    border: 1px solid var(--border);
    border-radius: 0.4rem;
    background: var(--surface);
  }
  @media (max-width: 720px) {
    .stats-grid.overview-grid,
    .stats-grid.gaps-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
    .header-inner {
      grid-template-columns: 1fr;
    }
    .hub-nav {
      justify-content: flex-start;
    }
    .attention-row {
      grid-template-columns: 1fr;
    }
    .review-wrap,
    .hook-wrap {
      overflow-x: visible;
    }
    .review-table thead,
    .hook-table thead {
      display: none;
    }
    .review-table,
    .review-table caption,
    .review-table tbody,
    .review-table tr,
    .review-table td,
    .hook-table,
    .hook-table caption,
    .hook-table tbody,
    .hook-table tr,
    .hook-table td {
      display: block;
      width: 100%;
    }
    .review-table td .cell-value {
      min-width: 0;
      overflow-wrap: anywhere;
    }
    .review-table td .badge {
      justify-self: start;
      width: fit-content;
    }
    .review-table tr,
    .hook-table tr {
      margin-bottom: 0.75rem;
      padding: 0.65rem 0.85rem;
      border: 1px solid var(--border);
      border-radius: 0.5rem;
      background: var(--surface-subtle);
    }
    .review-table tr:last-child,
    .hook-table tr:last-child {
      margin-bottom: 0;
    }
    .review-table td,
    .hook-table td {
      display: grid;
      grid-template-columns: 5.75rem minmax(0, 1fr);
      gap: 0.5rem;
      align-items: start;
      padding: 0.25rem 0;
      border-bottom: 0;
    }
    .review-table td::before,
    .hook-table td::before {
      content: attr(data-label);
      font-family: var(--font-sans);
      font-variant-ligatures: normal;
      font-feature-settings: normal;
      color: var(--muted);
      font-size: 0.78rem;
      font-weight: 600;
    }
    .review-table td.id-col,
    .review-table td.nowrap,
    .review-table td.nowrap code,
    .review-table td.id-col code,
    .review-table td.pins-col,
    .hook-table td,
    .hook-table td code {
      width: auto;
      max-width: none;
      white-space: normal;
      overflow-wrap: anywhere;
      min-width: 0;
    }
    .hook-table td.num {
      text-align: left;
    }
  }
  @media (prefers-reduced-motion: reduce) {
    * { scroll-behavior: auto; transition: none; animation: none; }
  }
}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_base64_matches_rfc_4648_vectors_and_binary_bytes() {
        let cases: [(&[u8], &str); 8] = [
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
            (&[0x00, 0xff, 0x80, 0x7f], "AP+Afw=="),
        ];
        for (raw, expected) in cases {
            assert_eq!(encode_base64(raw).as_deref(), Ok(expected));
        }
    }

    #[test]
    fn embedded_fonts_have_woff2_signatures() {
        assert_eq!(GEIST_SANS_WOFF2.get(..4), Some(&b"wOF2"[..]));
        assert_eq!(PAPER_MONO_WOFF2.get(..4), Some(&b"wOF2"[..]));
        assert_eq!(GEIST_SANS_WOFF2.len(), 69_764);
        assert_eq!(PAPER_MONO_WOFF2.len(), 56_860);
    }
}
