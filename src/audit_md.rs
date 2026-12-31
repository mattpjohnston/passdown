#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::ops::RangeInclusive;
use std::path::{Component, Path, PathBuf};

use serde::Serialize;
use thiserror::Error;

use crate::handover::{INDEX_END_MARKER, INDEX_START_MARKER};
use crate::hook_input::{read_bounded, HookInputError};
use crate::note::is_safe_repo_relative_path;
use crate::sanitize::sanitize_single_line_capped;
use crate::secrets::{is_sensitive_diagnostic, redact_if_sensitive};
use crate::section::{
    is_closing_fence, normalize_line_endings, parse_atx_heading, parse_opening_fence,
};
use crate::store::open_readonly_nofollow_nonblock;

/// Maximum Markdown file size read by `audit-md` (1 MiB).
pub const MAX_AUDIT_MD_BYTES: usize = 1_048_576;

/// Maximum items retained in each report list (`stale_paths`, `bare_or_runtime_refs`, `constraint_candidates`).
pub const MAX_REPORT_ITEMS: usize = 25;

/// Effective line limit above which `bloat_warning` is set.
pub const BLOAT_LINE_LIMIT: usize = 200;

/// Byte limit above which `bloat_warning` is set.
pub const BLOAT_BYTE_LIMIT: usize = 12_288;

const RUNTIME_DOTDIRS: &[&str] = &[".passdown", ".claude", ".codex", ".agents"];

// Common generated build/dependency output dirs whose names collide with
// prose slashes (e.g. `target/test`); explicit file paths with extensions
// under them are still checked.
const IGNORED_BUILD_ROOT_DIRS: &[&str] = &["target", "node_modules"];

const INSTRUCTION_BASENAMES: &[&str] = &[
    "agents.md",
    "claude.md",
    "claude.local.md",
    "memory.md",
    "gemini.md",
    "copilot.md",
];

const RECOGNIZED_EXTENSIONS: &[&str] = &[
    "md", "markdown", "rs", "go", "py", "js", "jsx", "ts", "tsx", "mjs", "cjs", "toml", "yaml",
    "yml", "json", "jsonl", "sh", "bash", "ps1", "sql", "txt", "html", "css", "scss", "xml", "cfg",
    "ini", "conf", "lock", "c", "h", "cpp", "hpp", "java", "kt", "swift", "rb", "php", "zig",
    "nix", "proto", "graphql", "gql", "csv", "tsv", "wasm", "diff", "patch",
];

/// Maximum bracket nesting depth tracked when parsing inline Markdown links.
const MAX_LINK_DEPTH: usize = 64;

const KNOWN_PRODUCT_JS_NAMES: &[&str] = &[
    "node.js",
    "next.js",
    "nuxt.js",
    "vue.js",
    "react.js",
    "express.js",
    "three.js",
    "chart.js",
    "d3.js",
    "p5.js",
    "bun.js",
    "deno.js",
    "alpine.js",
    "astro.js",
    "svelte.js",
    "solid.js",
    "ember.js",
    "backbone.js",
    "angular.js",
    "jquery.js",
    "highlight.js",
    "prism.js",
    "decimal.js",
    "day.js",
    "moment.js",
    "lodash.js",
    "zone.js",
    "rx.js",
    "pdf.js",
    "reveal.js",
    "mermaid.js",
    "rollup.js",
    "esbuild.js",
    "vite.js",
    "webpack.js",
    "babel.js",
    "eslint.js",
    "prettier.js",
];

const KNOWN_EXTENSIONLESS_FILENAMES: &[&str] = &[
    "Makefile",
    "Dockerfile",
    "Containerfile",
    "LICENSE",
    "README",
    "CHANGELOG",
    "Justfile",
    "Gemfile",
    "Rakefile",
];

const DESCRIPTIVE_SUBJECT_HEADS: &[&str] = &[
    "it",
    "this",
    "that",
    "these",
    "those",
    "passdown",
    "code",
    "library",
    "binary",
    "output",
    "notes",
    "hooks",
    "detected",
    "untracked",
    "stale",
    "expired",
    "wrong",
    "withdrawn",
    "shared",
];

const NORMATIVE_LEAD_SUBJECTS: &[&str] = &[
    "you",
    "we",
    "agents",
    "contributors",
    "users",
    "developers",
    "authors",
    "reviewers",
    "maintainers",
    "everyone",
    "please",
    "should",
    "shall",
    "must",
    "do",
    "to",
];

/// Errors returned while validating, loading, or reading an audited Markdown file.
#[derive(Debug, Error)]
pub enum AuditMdError {
    /// Invalid usage, unsafe path, symlink, non-regular file, missing target, oversize, or invalid UTF-8 (CLI exit 2).
    #[error("{0}")]
    Usage(String),
    /// Underlying OS I/O error (CLI exit 1).
    #[error("{0}")]
    Io(String),
}

/// A missing, escaping, dangling, or redacted sensitive path reference found in Markdown prose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PathFinding {
    pub line: usize,
    pub path: String,
    pub reason: String,
}

/// An imperative or normative rule candidate extracted from Markdown prose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConstraintCandidate {
    pub line: usize,
    pub heading: Option<String>,
    pub text: String,
}

/// Structured offline audit report for a single repository-relative Markdown file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditMdReport {
    pub path: String,
    pub instruction_file: bool,
    pub lines: usize,
    pub managed_index_lines: usize,
    pub effective_lines: usize,
    pub bytes: usize,
    pub estimated_tokens: usize,
    pub bloat_warning: bool,
    pub has_code_precedence_rule: bool,
    pub stale_path_count: usize,
    pub stale_paths: Vec<PathFinding>,
    pub bare_or_runtime_ref_count: usize,
    pub bare_or_runtime_refs: Vec<PathFinding>,
    pub constraint_candidate_count: usize,
    pub constraint_candidates: Vec<ConstraintCandidate>,
}

/// Audit a single repo-relative Markdown file strictly read-only and offline.
///
/// Rejects invalid/traversal paths, direct symlinks, symlink ancestors inside
/// `repo_root`, non-regular files (opened with `O_NOFOLLOW | O_NONBLOCK` on
/// Linux/macOS), files exceeding [`MAX_AUDIT_MD_BYTES`], and invalid UTF-8.
///
/// # Errors
///
/// Returns [`AuditMdError::Usage`] for boundary/path/content rejections or
/// [`AuditMdError::Io`] for unexpected OS read failures.
pub fn audit_markdown_file(
    repo_root: &Path,
    rel_path: &str,
) -> Result<AuditMdReport, AuditMdError> {
    if !is_safe_repo_relative_path(rel_path) {
        let safe = redact_if_sensitive("path", rel_path, 160);
        return Err(AuditMdError::Usage(format!(
            "unsafe or invalid repo-relative path {safe:?}"
        )));
    }
    let normalized_rel = normalize_normal_segments(rel_path)?;
    let safe_display = redact_if_sensitive("path", &normalized_rel, 240);

    let canon_root = fs::canonicalize(repo_root).map_err(|err| {
        let safe_err = redact_if_sensitive("error", &err.to_string(), 200);
        if err.kind() == io::ErrorKind::NotFound {
            AuditMdError::Usage(format!("repository root not found: {safe_err}"))
        } else {
            AuditMdError::Io(format!("cannot resolve repository root: {safe_err}"))
        }
    })?;

    let (target_path, pre_meta) =
        walk_and_verify_regular_file(&canon_root, &normalized_rel, &safe_display)?;

    let file = open_readonly_nofollow_nonblock(&target_path).map_err(|err| {
        let safe_err = redact_if_sensitive("error", &err.to_string(), 200);
        if err.kind() == io::ErrorKind::NotFound || is_symlink_loop_err(&err) {
            AuditMdError::Usage(format!("cannot open audit file {safe_display}: {safe_err}"))
        } else {
            AuditMdError::Io(format!(
                "failed to open audit file {safe_display}: {safe_err}"
            ))
        }
    })?;
    let open_meta = file.metadata().map_err(|err| {
        let safe_err = redact_if_sensitive("error", &err.to_string(), 200);
        AuditMdError::Io(format!(
            "cannot inspect open audit file {safe_display}: {safe_err}"
        ))
    })?;
    if !open_meta.is_file() {
        return Err(AuditMdError::Usage(format!(
            "refusing non-regular audit file {safe_display}"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if open_meta.dev() != pre_meta.dev() || open_meta.ino() != pre_meta.ino() {
            return Err(AuditMdError::Usage(format!(
                "audit file {safe_display} changed during open"
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = &pre_meta;

    let bytes = read_bounded(file, MAX_AUDIT_MD_BYTES).map_err(|err| match err {
        HookInputError::PayloadTooLarge { max_bytes } => AuditMdError::Usage(format!(
            "audit file {safe_display} exceeds maximum size of {max_bytes} bytes"
        )),
        HookInputError::Io(msg) => AuditMdError::Io(format!(
            "failed to read audit file {safe_display}: {}",
            redact_if_sensitive("error", &msg, 200)
        )),
        other => AuditMdError::Io(format!(
            "failed to read audit file {safe_display}: {}",
            redact_if_sensitive("error", &other.to_string(), 200)
        )),
    })?;
    let byte_len = bytes.len();
    let text = String::from_utf8(bytes).map_err(|_| {
        AuditMdError::Usage(format!("audit file {safe_display} is not valid UTF-8"))
    })?;

    Ok(audit_markdown_content(
        &canon_root,
        &normalized_rel,
        &text,
        byte_len,
    ))
}

/// Render an [`AuditMdReport`] as concise plain text.
#[must_use]
pub fn render_audit_md_plain(report: &AuditMdReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "path: {}", report.path);
    let _ = writeln!(out, "instruction_file: {}", yes_no(report.instruction_file));
    if !report.instruction_file {
        out.push_str(
            "scope: non-instruction markdown file (instruction heuristics are tailored for AGENTS.md, CLAUDE.md, MEMORY.md, and similar files)\n",
        );
    }
    let _ = writeln!(
        out,
        "lines: {} (managed_index: {}, effective: {})",
        report.lines, report.managed_index_lines, report.effective_lines
    );
    let _ = writeln!(
        out,
        "bytes: {} (estimated_tokens: ~{})",
        report.bytes, report.estimated_tokens
    );
    let _ = writeln!(
        out,
        "bloat_warning: {} (limits: >{} effective lines or >{} effective bytes)",
        yes_no(report.bloat_warning),
        BLOAT_LINE_LIMIT,
        BLOAT_BYTE_LIMIT
    );
    let _ = writeln!(
        out,
        "code_precedence_rule: {} (instruct the agent to follow live/existing code when prose conflicts with code)",
        if report.has_code_precedence_rule {
            "present"
        } else {
            "missing"
        }
    );

    render_path_section(
        &mut out,
        "stale_paths",
        report.stale_path_count,
        &report.stale_paths,
    );
    render_path_section(
        &mut out,
        "bare_or_runtime_refs",
        report.bare_or_runtime_ref_count,
        &report.bare_or_runtime_refs,
    );

    let _ = writeln!(
        out,
        "constraint_candidates: {}",
        report.constraint_candidate_count
    );
    for item in &report.constraint_candidates {
        match &item.heading {
            Some(heading) => {
                let _ = writeln!(out, "  - L{} [{}]: {}", item.line, heading, item.text);
            }
            None => {
                let _ = writeln!(out, "  - L{}: {}", item.line, item.text);
            }
        }
    }
    append_omitted(
        &mut out,
        report.constraint_candidate_count,
        report.constraint_candidates.len(),
    );
    out
}

fn yes_no(val: bool) -> &'static str {
    if val {
        "yes"
    } else {
        "no"
    }
}

fn render_path_section(out: &mut String, label: &str, total: usize, items: &[PathFinding]) {
    let _ = writeln!(out, "{label}: {total}");
    for item in items {
        let _ = writeln!(out, "  - L{}: {} ({})", item.line, item.path, item.reason);
    }
    append_omitted(out, total, items.len());
}

fn append_omitted(out: &mut String, total: usize, shown: usize) {
    if total > shown {
        let _ = writeln!(out, "  ... {} more omitted", total - shown);
    }
}

fn normalize_normal_segments(rel_path: &str) -> Result<String, AuditMdError> {
    let mut parts = Vec::new();
    for comp in Path::new(rel_path).components() {
        if let Component::Normal(seg) = comp {
            let s = seg
                .to_str()
                .ok_or_else(|| AuditMdError::Usage("audit path must be valid UTF-8".to_owned()))?;
            parts.push(s);
        }
    }
    if parts.is_empty() {
        return Err(AuditMdError::Usage(
            "audit path must not be empty".to_owned(),
        ));
    }
    Ok(parts.join("/"))
}

fn walk_and_verify_regular_file(
    canon_root: &Path,
    normalized_rel: &str,
    safe_display: &str,
) -> Result<(PathBuf, fs::Metadata), AuditMdError> {
    let segments: Vec<&str> = normalized_rel.split('/').collect();
    let mut cur = canon_root.to_path_buf();
    let last_idx = segments.len().saturating_sub(1);

    for (idx, seg) in segments.iter().enumerate() {
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                AuditMdError::Usage(format!("audit file not found: {safe_display}"))
            } else {
                let safe_err = redact_if_sensitive("error", &err.to_string(), 200);
                AuditMdError::Io(format!(
                    "cannot inspect audit path {safe_display}: {safe_err}"
                ))
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(AuditMdError::Usage(format!(
                "refusing symlink in audit path {safe_display}"
            )));
        }
        if idx < last_idx {
            if !meta.file_type().is_dir() {
                return Err(AuditMdError::Usage(format!(
                    "audit path ancestor is not a directory: {safe_display}"
                )));
            }
        } else if !meta.file_type().is_file() {
            return Err(AuditMdError::Usage(format!(
                "refusing non-regular audit file {safe_display}"
            )));
        } else {
            return Ok((cur, meta));
        }
    }
    Err(AuditMdError::Usage(format!(
        "audit path must not be empty: {safe_display}"
    )))
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "aarch64",
        target_arch = "arm"
    )
))]
fn is_symlink_loop_err(err: &io::Error) -> bool {
    err.raw_os_error() == Some(40)
}

#[cfg(target_os = "macos")]
fn is_symlink_loop_err(err: &io::Error) -> bool {
    err.raw_os_error() == Some(62)
}

#[cfg(not(any(
    all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "aarch64",
            target_arch = "arm"
        )
    ),
    target_os = "macos"
)))]
fn is_symlink_loop_err(_err: &io::Error) -> bool {
    false
}

fn is_instruction_file(normalized_rel: &str) -> bool {
    let lower = normalized_rel.to_ascii_lowercase();
    if INSTRUCTION_BASENAMES
        .iter()
        .any(|name| lower == *name || lower.ends_with(&format!("/{name}")))
    {
        return true;
    }
    if lower == ".github/copilot-instructions.md"
        || lower.ends_with("/.github/copilot-instructions.md")
    {
        return true;
    }
    let rules_suffix = lower
        .strip_prefix(".claude/rules/")
        .or_else(|| lower.split_once("/.claude/rules/").map(|(_, rest)| rest));
    rules_suffix.is_some_and(|rest| {
        Path::new(rest)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
    })
}

#[derive(Default)]
struct CappedFindings {
    total: usize,
    items: Vec<PathFinding>,
    seen: HashSet<String>,
}

impl CappedFindings {
    fn record(&mut self, dedup_key: String, finding: PathFinding) {
        if self.seen.insert(dedup_key) {
            self.total += 1;
            if self.items.len() < MAX_REPORT_ITEMS {
                self.items.push(finding);
            }
        }
    }
}

fn audit_markdown_content(
    canon_root: &Path,
    normalized_rel: &str,
    text: &str,
    byte_len: usize,
) -> AuditMdReport {
    let normalized_text = normalize_line_endings(text);
    let lines_vec: Vec<&str> = normalized_text.lines().collect();
    let total_lines = lines_vec.len();
    let managed_ranges = find_managed_index_ranges(&lines_vec);
    let managed_index_lines: usize = managed_ranges
        .iter()
        .map(|range| range.end().saturating_sub(*range.start()).saturating_add(1))
        .sum();
    let managed_index_bytes = compute_managed_index_bytes(text, &managed_ranges);
    let effective_lines = total_lines.saturating_sub(managed_index_lines);
    let effective_bytes = byte_len.saturating_sub(managed_index_bytes);
    let bloat_warning = effective_lines > BLOAT_LINE_LIMIT || effective_bytes > BLOAT_BYTE_LIMIT;

    let file_dir = match Path::new(normalized_rel).parent() {
        Some(parent) if !parent.as_os_str().is_empty() => canon_root.join(parent),
        _ => canon_root.to_path_buf(),
    };

    let mut fence: Option<(u8, usize)> = None;
    let mut range_cursor = 0usize;
    let mut current_heading: Option<String> = None;
    let mut current_paragraph: Vec<&str> = Vec::new();
    let mut prev_descriptive_continuation = false;
    let mut has_code_precedence_rule = false;
    let mut stale = CappedFindings::default();
    let mut bare = CappedFindings::default();
    let mut constraint_candidate_count = 0usize;
    let mut constraint_candidates: Vec<ConstraintCandidate> = Vec::new();

    for (idx, line) in lines_vec.iter().enumerate() {
        let line_no = idx + 1;
        if let Some((fence_byte, fence_len)) = fence {
            if is_closing_fence(line, fence_byte, fence_len) {
                fence = None;
            }
            flush_paragraph(&mut current_paragraph, &mut has_code_precedence_rule);
            prev_descriptive_continuation = false;
            continue;
        }
        if let Some(open) = parse_opening_fence(line) {
            fence = Some(open);
            flush_paragraph(&mut current_paragraph, &mut has_code_precedence_rule);
            prev_descriptive_continuation = false;
            continue;
        }
        if advance_range_cursor(&managed_ranges, &mut range_cursor, line_no) {
            flush_paragraph(&mut current_paragraph, &mut has_code_precedence_rule);
            prev_descriptive_continuation = false;
            continue;
        }
        if let Some(heading) = parse_atx_heading(line) {
            flush_paragraph(&mut current_paragraph, &mut has_code_precedence_rule);
            current_heading = Some(redact_if_sensitive("heading", heading, 120));
            prev_descriptive_continuation = false;
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || is_comment_or_separator_line(trimmed) {
            flush_paragraph(&mut current_paragraph, &mut has_code_precedence_rule);
            prev_descriptive_continuation = false;
            continue;
        }
        if !has_code_precedence_rule {
            current_paragraph.push(trimmed);
        }
        collect_line_path_findings(line, line_no, canon_root, &file_dir, &mut stale, &mut bare);
        let is_wrapped_desc = prev_descriptive_continuation && is_continuation_line(trimmed);
        if is_constraint_candidate_line(trimmed, is_wrapped_desc) {
            constraint_candidate_count += 1;
            if constraint_candidates.len() < MAX_REPORT_ITEMS {
                let text = redact_if_sensitive("constraint", strip_list_marker(trimmed), 240);
                constraint_candidates.push(ConstraintCandidate {
                    line: line_no,
                    heading: current_heading.clone(),
                    text,
                });
            }
        }
        prev_descriptive_continuation = is_unterminated_descriptive_line(trimmed, is_wrapped_desc);
    }
    flush_paragraph(&mut current_paragraph, &mut has_code_precedence_rule);

    AuditMdReport {
        path: redact_if_sensitive("path", normalized_rel, 512),
        instruction_file: is_instruction_file(normalized_rel),
        lines: total_lines,
        managed_index_lines,
        effective_lines,
        bytes: byte_len,
        estimated_tokens: byte_len.div_ceil(4),
        bloat_warning,
        has_code_precedence_rule,
        stale_path_count: stale.total,
        stale_paths: stale.items,
        bare_or_runtime_ref_count: bare.total,
        bare_or_runtime_refs: bare.items,
        constraint_candidate_count,
        constraint_candidates,
    }
}

fn compute_managed_index_bytes(raw_text: &str, ranges: &[RangeInclusive<usize>]) -> usize {
    if ranges.is_empty() {
        return 0;
    }
    let bytes = raw_text.as_bytes();
    let mut i = 0usize;
    let mut line_no = 1usize;
    let mut cursor = 0usize;
    let mut total = 0usize;

    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
            i += 1;
        }
        if i < bytes.len() {
            if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
                i += 2;
            } else {
                i += 1;
            }
        }
        if advance_range_cursor(ranges, &mut cursor, line_no) {
            total = total.saturating_add(i - start);
        }
        line_no += 1;
    }
    total.min(raw_text.len())
}

fn collect_line_path_findings(
    line: &str,
    line_no: usize,
    canon_root: &Path,
    file_dir: &Path,
    stale: &mut CappedFindings,
    bare: &mut CappedFindings,
) {
    for token in extract_line_path_tokens(line) {
        for (bucket, dedup_key, finding) in
            classify_path_token(token, line_no, canon_root, file_dir)
        {
            match bucket {
                RefBucket::Stale => stale.record(dedup_key, finding),
                RefBucket::BareOrRuntime => bare.record(dedup_key, finding),
            }
        }
    }
}

fn find_managed_index_ranges(lines: &[&str]) -> Vec<RangeInclusive<usize>> {
    let mut ranges = Vec::new();
    let mut fence: Option<(u8, usize)> = None;
    let mut pending_start: Option<usize> = None;

    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        if let Some((fence_byte, fence_len)) = fence {
            if is_closing_fence(line, fence_byte, fence_len) {
                fence = None;
            }
            continue;
        }
        if let Some(open) = parse_opening_fence(line) {
            fence = Some(open);
            continue;
        }
        let trimmed = line.trim();
        if trimmed == INDEX_START_MARKER {
            pending_start = Some(line_no);
        } else if trimmed == INDEX_END_MARKER {
            if let Some(start) = pending_start.take() {
                ranges.push(start..=line_no);
            }
        }
    }
    ranges
}

fn advance_range_cursor(
    ranges: &[RangeInclusive<usize>],
    cursor: &mut usize,
    line_no: usize,
) -> bool {
    while let Some(range) = ranges.get(*cursor) {
        if line_no > *range.end() {
            *cursor += 1;
        } else {
            return line_no >= *range.start();
        }
    }
    false
}

fn flush_paragraph(lines: &mut Vec<&str>, has_rule: &mut bool) {
    if lines.is_empty() {
        return;
    }
    if !*has_rule {
        let joined = lines.join(" ");
        if paragraph_has_code_precedence_rule(&joined) {
            *has_rule = true;
        }
    }
    lines.clear();
}

fn is_comment_or_separator_line(trimmed: &str) -> bool {
    if trimmed.starts_with("<!--") && trimmed.ends_with("-->") {
        return true;
    }
    let no_pipes = trimmed.trim_matches('|').trim();
    if !no_pipes.is_empty()
        && trimmed.contains('|')
        && no_pipes
            .bytes()
            .all(|b| matches!(b, b'-' | b':' | b'|' | b' ' | b'\t'))
    {
        return true;
    }
    trimmed.len() >= 3
        && trimmed
            .bytes()
            .all(|b| matches!(b, b'-' | b'*' | b'_' | b' '))
}

fn normalize_apostrophes_lower(text: &str) -> String {
    let lowered = text.to_ascii_lowercase();
    if lowered.contains('\u{2019}') {
        lowered.replace('\u{2019}', "'")
    } else {
        lowered
    }
}

const HARD_BOUNDARY: &str = ";";
const COMMA_BOUNDARY: &str = ",";
const OPEN_PAREN: &str = "(";
const CLOSE_PAREN: &str = ")";

fn is_sentence_period(bytes: &[u8], dot_idx: usize) -> bool {
    let mut j = dot_idx + 1;
    while let Some(&b) = bytes.get(j) {
        if matches!(b, b'*' | b'_' | b'"' | b'\'' | b')' | b'`') {
            j += 1;
        } else {
            return b.is_ascii_whitespace();
        }
    }
    true
}

fn tokenize_precedence_words(lower: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    let mut word_start: Option<usize> = None;

    while i < bytes.len() {
        let Some(ch) = lower[i..].chars().next() else {
            break;
        };
        if ch.is_ascii_alphanumeric() || ch == '\'' || ch == '.' {
            // Treat sentence-ending `.` (including before closing Markdown punctuation)
            // as a hard boundary while keeping filenames like `AGENTS.md` intact.
            if ch == '.' && is_sentence_period(bytes, i) {
                if let Some(start) = word_start.take() {
                    let trimmed = lower[start..i].trim_matches('.');
                    if !trimmed.is_empty() {
                        out.push(trimmed);
                    }
                }
                out.push(HARD_BOUNDARY);
                i += 1;
                continue;
            }
            if word_start.is_none() {
                word_start = Some(i);
            }
            i += ch.len_utf8();
            continue;
        }
        if let Some(start) = word_start.take() {
            let trimmed = lower[start..i].trim_matches('.');
            if !trimmed.is_empty() {
                out.push(trimmed);
            }
        }
        match ch {
            ',' => out.push(COMMA_BOUNDARY),
            ';' | ':' | '!' | '?' | '\u{2014}' => out.push(HARD_BOUNDARY),
            '(' => out.push(OPEN_PAREN),
            ')' => out.push(CLOSE_PAREN),
            '-' if bytes.get(i + 1) == Some(&b'-') => {
                out.push(HARD_BOUNDARY);
                i += 2;
                continue;
            }
            _ => {}
        }
        i += ch.len_utf8();
    }
    if let Some(start) = word_start {
        let trimmed = lower[start..].trim_matches('.');
        if !trimmed.is_empty() {
            out.push(trimmed);
        }
    }
    out
}

fn paragraph_has_code_precedence_rule(paragraph: &str) -> bool {
    let lower = normalize_apostrophes_lower(paragraph);
    let words = tokenize_precedence_words(&lower);

    let mentions_doc = words.iter().any(|w| is_doc_word(w));
    let mentions_code = words.iter().any(|w| is_code_noun(w));
    let mentions_conflict = words.iter().any(|w| {
        matches!(
            *w,
            "disagree"
                | "disagrees"
                | "disagreed"
                | "conflict"
                | "conflicts"
                | "conflicting"
                | "contradict"
                | "contradicts"
                | "contradiction"
                | "mismatch"
                | "mismatches"
                | "diverge"
                | "diverges"
                | "differ"
                | "differs"
                | "outdated"
                | "stale"
                | "inconsistent"
        )
    }) || lower.contains("out of date");
    if !mentions_doc || !mentions_code || !mentions_conflict {
        return false;
    }

    for (idx, word) in words.iter().enumerate() {
        if is_precedence_verb(word) {
            if is_negated_before(&words, idx, 3) {
                continue;
            }
            if first_object_is_code(&words[idx + 1..]) {
                return true;
            }
        }
        let pred_start = if matches!(
            *word,
            "win" | "wins" | "prevail" | "prevails" | "authoritative"
        ) {
            Some(idx)
        } else if *word == "precedence" && idx > 0 && matches!(words[idx - 1], "take" | "takes") {
            Some(idx - 1)
        } else if *word == "truth"
            && idx >= 2
            && words[idx - 2] == "source"
            && words[idx - 1] == "of"
        {
            Some(idx - 2)
        } else {
            None
        };
        if let Some(start) = pred_start {
            if is_negated_before(&words, start, 4) {
                continue;
            }
            if closest_subject_is_code(&words[start.saturating_sub(6)..start]) {
                return true;
            }
        }
    }
    false
}

fn is_doc_word(w: &str) -> bool {
    matches!(
        w,
        "doc"
            | "docs"
            | "documentation"
            | "instruction"
            | "instructions"
            | "prose"
            | "guideline"
            | "guidelines"
            | "agents.md"
            | "claude.md"
    )
}

fn is_code_noun(w: &str) -> bool {
    matches!(w, "code" | "codebase" | "implementation")
}

fn is_precedence_verb(w: &str) -> bool {
    matches!(
        w,
        "follow"
            | "follows"
            | "trust"
            | "trusts"
            | "prefer"
            | "prefers"
            | "defer"
            | "defers"
            | "prioritize"
            | "prioritizes"
            | "prioritise"
            | "prioritises"
            | "favor"
            | "favors"
            | "favour"
            | "favours"
            | "obey"
    )
}

fn is_negator(w: &str) -> bool {
    matches!(
        w,
        "not"
            | "never"
            | "no"
            | "don't"
            | "dont"
            | "won't"
            | "doesn't"
            | "shouldn't"
            | "wouldn't"
            | "couldn't"
            | "wasn't"
            | "weren't"
            | "isn't"
            | "aren't"
            | "mustn't"
            | "neither"
            | "nor"
            | "cannot"
            | "can't"
    )
}

fn skip_paren_backward(words: &[&str], pos: &mut usize) -> bool {
    let mut depth = 0usize;
    let mut scanned = 0usize;
    loop {
        if scanned >= 12 {
            return false;
        }
        scanned += 1;
        match words[*pos] {
            CLOSE_PAREN => depth += 1,
            OPEN_PAREN => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return true;
                }
            }
            _ => {}
        }
        if *pos == 0 {
            return false;
        }
        *pos -= 1;
    }
}

fn skip_paren_forward(words: &[&str], pos: &mut usize) -> bool {
    let mut depth = 0usize;
    let mut scanned = 0usize;
    while *pos < words.len() {
        if scanned >= 12 {
            return false;
        }
        scanned += 1;
        match words[*pos] {
            OPEN_PAREN => depth += 1,
            CLOSE_PAREN => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return true;
                }
            }
            _ => {}
        }
        *pos += 1;
    }
    false
}

fn skip_comma_aside_backward(words: &[&str], comma_idx: usize) -> Option<usize> {
    if comma_idx == 0 {
        return None;
    }
    let start_limit = comma_idx.saturating_sub(5);
    let mut j = comma_idx - 1;
    loop {
        let w = words[j];
        if matches!(w, HARD_BOUNDARY | OPEN_PAREN | CLOSE_PAREN)
            || is_doc_word(w)
            || is_precedence_verb(w)
        {
            return None;
        }
        if w == COMMA_BOUNDARY {
            let inner = &words[j + 1..comma_idx];
            if inner.is_empty()
                || inner.first().is_some_and(|first| {
                    matches!(*first, "and" | "or" | "but" | "if" | "when" | "while")
                })
            {
                return None;
            }
            return Some(j);
        }
        if j == start_limit {
            return None;
        }
        j -= 1;
    }
}

fn is_negated_before(words: &[&str], idx: usize, window: usize) -> bool {
    let mut remaining = window;
    let mut steps_left = 12usize;
    let mut prev_was_coord = false;
    let mut prev_was_list_verb = false;
    let mut pos = idx;
    while pos > 0 && steps_left > 0 {
        pos -= 1;
        steps_left -= 1;
        let w = words[pos];
        if w == HARD_BOUNDARY || is_doc_word(w) {
            return false;
        }
        if is_negator(w) {
            return true;
        }
        if w == CLOSE_PAREN {
            if !skip_paren_backward(words, &mut pos) {
                return false;
            }
            continue;
        }
        if w == COMMA_BOUNDARY {
            let verb_list_sep = prev_was_coord
                || prev_was_list_verb
                || (is_precedence_verb(words[idx])
                    && pos > 0
                    && is_precedence_verb(words[pos - 1]));
            if verb_list_sep {
                prev_was_coord = true;
                prev_was_list_verb = false;
                continue;
            }
            if pos > 0 && is_negator(words[pos - 1]) {
                return true;
            }
            if let Some(open_comma) = skip_comma_aside_backward(words, pos) {
                pos = open_comma;
                continue;
            }
            return false;
        }
        if is_precedence_verb(w) {
            if prev_was_coord {
                prev_was_coord = false;
                prev_was_list_verb = true;
                continue;
            }
            return false;
        }
        if remaining == 0 {
            return false;
        }
        remaining -= 1;
        prev_was_coord = matches!(w, "or" | "and");
        prev_was_list_verb = false;
    }
    false
}

fn first_object_is_code(after_verb: &[&str]) -> bool {
    let mut pos = 0usize;
    let mut checked = 0usize;
    let mut steps_left = 24usize;
    while pos < after_verb.len() && checked < 12 && steps_left > 0 {
        steps_left -= 1;
        let w = after_verb[pos];
        if w == OPEN_PAREN {
            if !skip_paren_forward(after_verb, &mut pos) {
                return false;
            }
            pos += 1;
            continue;
        }
        if w == COMMA_BOUNDARY {
            let next = after_verb.get(pos + 1).copied();
            if next.is_some_and(|n| {
                matches!(
                    n,
                    HARD_BOUNDARY
                        | "not"
                        | "never"
                        | "nor"
                        | "neither"
                        | "and"
                        | "or"
                        | "but"
                        | "then"
                        | "so"
                        | "while"
                        | "when"
                        | "if"
                        | "unless"
                        | "rather"
                        | "instead"
                        | "because"
                        | "since"
                        | "as"
                ) || is_precedence_verb(n)
            }) {
                return false;
            }
            pos += 1;
            continue;
        }
        if w == "and"
            && after_verb.get(pos + 1).is_some_and(|n| {
                matches!(
                    *n,
                    "fix" | "update" | "change" | "modify" | "edit" | "rewrite" | "align"
                )
            })
        {
            return false;
        }
        if matches!(
            w,
            HARD_BOUNDARY
                | "over"
                | "instead"
                | "rather"
                | "than"
                | "but"
                | "when"
                | "if"
                | "not"
                | "never"
                | "nor"
                | "neither"
                | "because"
                | "since"
                | "as"
        ) || is_doc_word(w)
        {
            return false;
        }
        if is_code_noun(w) {
            return true;
        }
        pos += 1;
        checked += 1;
    }
    false
}

fn closest_subject_is_code(before_pred: &[&str]) -> bool {
    let mut pos = before_pred.len();
    let mut steps_left = 12usize;
    while pos > 0 && steps_left > 0 {
        pos -= 1;
        steps_left -= 1;
        let w = before_pred[pos];
        if w == HARD_BOUNDARY || is_doc_word(w) {
            return false;
        }
        if w == CLOSE_PAREN {
            if !skip_paren_backward(before_pred, &mut pos) {
                return false;
            }
            continue;
        }
        if w == COMMA_BOUNDARY {
            if let Some(open_comma) = skip_comma_aside_backward(before_pred, pos) {
                pos = open_comma;
                continue;
            }
            return false;
        }
        if is_code_noun(w) {
            return true;
        }
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RefBucket {
    Stale,
    BareOrRuntime,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TokenOrigin {
    LinkTarget,
    PlainOrCode,
}

#[derive(Clone, Copy)]
struct ExtractedToken<'a> {
    text: &'a str,
    origin: TokenOrigin,
}

struct LinkTargetState {
    start: usize,
    saw_ws: bool,
    in_quote: bool,
    paren_depth: usize,
}

fn step_link_target<'a>(
    line: &'a str,
    bytes: &[u8],
    i: usize,
    target_state: &mut Option<LinkTargetState>,
    open_brackets: &mut usize,
    plain_start: &mut usize,
    tokens: &mut Vec<ExtractedToken<'a>>,
) {
    let Some(state) = target_state.as_mut() else {
        return;
    };
    match bytes[i] {
        b' ' | b'\t' => state.saw_ws = true,
        b'"' if state.saw_ws => state.in_quote = !state.in_quote,
        b'[' if state.saw_ws && !state.in_quote => {
            push_whitespace_tokens(tokens, &line[state.start..i], TokenOrigin::PlainOrCode);
            *target_state = None;
            *open_brackets = open_brackets.saturating_add(1).min(MAX_LINK_DEPTH);
            *plain_start = i + 1;
        }
        b'(' => state.paren_depth = state.paren_depth.saturating_add(1),
        b')' => {
            state.paren_depth = state.paren_depth.saturating_sub(1);
            if state.paren_depth == 0 {
                if let Some(dest) = line[state.start..i].split_whitespace().next() {
                    if !dest.is_empty() {
                        tokens.push(ExtractedToken {
                            text: dest,
                            origin: TokenOrigin::LinkTarget,
                        });
                    }
                }
                *target_state = None;
                *plain_start = i + 1;
            }
        }
        _ => {}
    }
}

fn extract_line_path_tokens(line: &str) -> Vec<ExtractedToken<'_>> {
    let bytes = line.as_bytes();
    let tick_matches = compute_backtick_matches(bytes);
    let mut tokens = Vec::new();
    let mut i = 0usize;
    let mut plain_start = 0usize;
    let mut open_brackets = 0usize;
    let mut target_state: Option<LinkTargetState> = None;

    while i < bytes.len() {
        if target_state.is_some() {
            step_link_target(
                line,
                bytes,
                i,
                &mut target_state,
                &mut open_brackets,
                &mut plain_start,
                &mut tokens,
            );
            i += 1;
            continue;
        }

        match bytes[i] {
            b'`' => {
                push_whitespace_tokens(
                    &mut tokens,
                    &line[plain_start..i],
                    TokenOrigin::PlainOrCode,
                );
                let run_len = bytes[i..].iter().take_while(|&&b| b == b'`').count();
                if let Some(&close_pos) = tick_matches.get(&i) {
                    push_whitespace_tokens(
                        &mut tokens,
                        &line[i + run_len..close_pos],
                        TokenOrigin::PlainOrCode,
                    );
                    i = close_pos + run_len;
                } else {
                    i += run_len;
                }
                plain_start = i;
            }
            b'[' => {
                push_whitespace_tokens(
                    &mut tokens,
                    &line[plain_start..i],
                    TokenOrigin::PlainOrCode,
                );
                open_brackets = open_brackets.saturating_add(1).min(MAX_LINK_DEPTH);
                i += 1;
                plain_start = i;
            }
            b']' => {
                push_whitespace_tokens(
                    &mut tokens,
                    &line[plain_start..i],
                    TokenOrigin::PlainOrCode,
                );
                if open_brackets > 0 && bytes.get(i + 1) == Some(&b'(') {
                    open_brackets -= 1;
                    target_state = Some(LinkTargetState {
                        start: i + 2,
                        saw_ws: false,
                        in_quote: false,
                        paren_depth: 1,
                    });
                    i += 2;
                } else {
                    open_brackets = open_brackets.saturating_sub(1);
                    i += 1;
                }
                plain_start = i;
            }
            _ => i += 1,
        }
    }

    let tail_start = target_state.map_or(plain_start, |state| state.start);
    push_whitespace_tokens(&mut tokens, &line[tail_start..], TokenOrigin::PlainOrCode);
    tokens
}

fn compute_backtick_matches(bytes: &[u8]) -> HashMap<usize, usize> {
    let mut runs: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let start = i;
            while i < bytes.len() && bytes[i] == b'`' {
                i += 1;
            }
            runs.push((start, i - start));
        } else {
            i += 1;
        }
    }
    let mut matches = HashMap::new();
    let mut next_by_len: HashMap<usize, usize> = HashMap::new();
    for &(start, len) in runs.iter().rev() {
        if let Some(&close_pos) = next_by_len.get(&len) {
            matches.insert(start, close_pos);
        }
        next_by_len.insert(len, start);
    }
    matches
}

fn push_whitespace_tokens<'a>(
    out: &mut Vec<ExtractedToken<'a>>,
    segment: &'a str,
    origin: TokenOrigin,
) {
    for tok in segment.split_whitespace() {
        out.push(ExtractedToken { text: tok, origin });
    }
}

fn classify_path_token(
    token: ExtractedToken<'_>,
    line_no: usize,
    canon_root: &Path,
    file_dir: &Path,
) -> Vec<(RefBucket, String, PathFinding)> {
    let trimmed = trim_token_punctuation(token.text);
    if contains_placeholder_or_glob(trimmed) || should_skip_raw_token(trimmed) {
        return Vec::new();
    }

    let without_fragment = trimmed.split('#').next().unwrap_or(trimmed);
    let without_line = strip_line_suffix(without_fragment);
    if without_line.is_empty() || without_line.contains(':') {
        return Vec::new();
    }
    let had_dot_slash = without_line.starts_with("./");
    let candidate = strip_leading_dot_slashes(without_line);
    if candidate.is_empty() || candidate == "." || candidate.contains('=') {
        return Vec::new();
    }

    let no_trailing = candidate.strip_suffix('/').unwrap_or(candidate);
    if no_trailing.is_empty() || no_trailing.contains("//") {
        return Vec::new();
    }

    let has_internal_slash = no_trailing.contains('/');
    if !has_internal_slash && candidate.ends_with('/') {
        return Vec::new();
    }

    if has_internal_slash {
        classify_slash_path(no_trailing, line_no, canon_root, file_dir, token.origin)
    } else {
        classify_bare_filename(
            no_trailing,
            line_no,
            canon_root,
            file_dir,
            token.origin,
            had_dot_slash,
        )
        .into_iter()
        .collect()
    }
}

fn classify_slash_path(
    no_trailing: &str,
    line_no: usize,
    canon_root: &Path,
    file_dir: &Path,
    origin: TokenOrigin,
) -> Vec<(RefBucket, String, PathFinding)> {
    let Some((first, _)) = no_trailing.split_once('/') else {
        return Vec::new();
    };
    if first.is_empty() || first == ".git" {
        return Vec::new();
    }
    let is_runtime = RUNTIME_DOTDIRS.contains(&first);
    let bucket = if is_runtime {
        RefBucket::BareOrRuntime
    } else {
        RefBucket::Stale
    };

    if is_sensitive_diagnostic("path", no_trailing) {
        return vec![(
            bucket,
            format!("redacted:{no_trailing}"),
            PathFinding {
                line: line_no,
                path: "[redacted]".to_owned(),
                reason: "sensitive_path_not_probed".to_owned(),
            },
        )];
    }

    if no_trailing.contains('@') {
        return Vec::new();
    }

    let is_traversal = first == ".." || no_trailing.split('/').any(|s| s == "..");
    let first_is_dir = !is_runtime
        && !is_traversal
        && !IGNORED_BUILD_ROOT_DIRS.contains(&first)
        && (dir_or_link_exists(canon_root, first)
            || (file_dir != canon_root && dir_or_link_exists(file_dir, first)));

    // Split prose file pairs like `AGENTS.md/CLAUDE.md` when the first segment is not a directory.
    if origin == TokenOrigin::PlainOrCode
        && !is_runtime
        && !is_traversal
        && !first_is_dir
        && is_prose_file_pair(no_trailing)
    {
        return no_trailing
            .split('/')
            .filter_map(|seg| {
                classify_bare_filename(seg, line_no, canon_root, file_dir, origin, false)
            })
            .collect();
    }

    let last_seg = no_trailing.rsplit('/').next().unwrap_or(no_trailing);
    let has_file_shape =
        has_recognized_extension(last_seg) || KNOWN_EXTENSIONLESS_FILENAMES.contains(&last_seg);

    if !is_runtime && !is_traversal && !has_file_shape && !first_is_dir {
        return Vec::new();
    }

    let Some(reason) = resolve_path_reason(canon_root, file_dir, no_trailing, origin) else {
        return Vec::new();
    };
    vec![(
        bucket,
        no_trailing.to_owned(),
        PathFinding {
            line: line_no,
            path: sanitize_single_line_capped(no_trailing, 240),
            reason: reason.to_owned(),
        },
    )]
}

fn dir_or_link_exists(base: &Path, name: &str) -> bool {
    fs::symlink_metadata(base.join(name))
        .is_ok_and(|meta| meta.file_type().is_dir() || meta.file_type().is_symlink())
}

fn is_prose_file_pair(path: &str) -> bool {
    let mut count = 0usize;
    for seg in path.split('/') {
        if !has_recognized_extension(seg) {
            return false;
        }
        count += 1;
    }
    count >= 2
}

fn classify_bare_filename(
    name: &str,
    line_no: usize,
    canon_root: &Path,
    file_dir: &Path,
    origin: TokenOrigin,
    had_dot_slash: bool,
) -> Option<(RefBucket, String, PathFinding)> {
    if !has_recognized_extension(name) {
        return None;
    }
    if is_sensitive_diagnostic("path", name) {
        return Some((
            RefBucket::BareOrRuntime,
            format!("redacted:{name}"),
            PathFinding {
                line: line_no,
                path: "[redacted]".to_owned(),
                reason: "sensitive_path_not_probed".to_owned(),
            },
        ));
    }
    if name.contains('@') {
        return None;
    }
    if origin == TokenOrigin::PlainOrCode
        && !had_dot_slash
        && KNOWN_PRODUCT_JS_NAMES.contains(&name.to_ascii_lowercase().as_str())
    {
        return None;
    }
    let reason = resolve_path_reason(canon_root, file_dir, name, origin)?;
    Some((
        RefBucket::BareOrRuntime,
        name.to_owned(),
        PathFinding {
            line: line_no,
            path: sanitize_single_line_capped(name, 240),
            reason: reason.to_owned(),
        },
    ))
}

fn resolve_path_reason(
    canon_root: &Path,
    file_dir: &Path,
    candidate: &str,
    origin: TokenOrigin,
) -> Option<&'static str> {
    if origin == TokenOrigin::LinkTarget {
        return check_path_against_repo_from(canon_root, file_dir, candidate);
    }
    let root_res = check_path_against_repo_from(canon_root, canon_root, candidate);
    if root_res.is_none() || file_dir == canon_root {
        return root_res;
    }
    let rel_res = check_path_against_repo_from(canon_root, file_dir, candidate);
    rel_res?;
    if matches!(rel_res, Some("escapes_repo_root" | "dangling_symlink")) {
        return rel_res;
    }
    root_res
        .filter(|reason| *reason != "escapes_repo_root")
        .or(rel_res)
}

fn contains_placeholder_or_glob(tok: &str) -> bool {
    tok.bytes()
        .any(|b| matches!(b, b'<' | b'>' | b'{' | b'}' | b'$' | b'*' | b'?' | b'|'))
}

fn trim_token_punctuation(tok: &str) -> &str {
    let outer = tok
        .trim_start_matches(['(', '[', '"', '\''])
        .trim_end_matches([')', ']', '"', '\'', ',', ';', '.', ':', '!']);
    // Peel trailing sentence `?` outside symmetric emphasis (e.g. `**docs/old.md's**?`).
    let (candidate_emph, had_outer_q) = outer
        .strip_suffix('?')
        .map_or((outer, false), |stripped| (stripped, true));
    let unwrapped = unwrap_symmetric_emphasis(candidate_emph);
    let inner_trimmed = if unwrapped.len() < candidate_emph.len() {
        unwrapped.trim_end_matches([',', ';', '.', ':', '!'])
    } else {
        unwrapped
    };
    let (without_q, had_q) = inner_trimmed
        .strip_suffix('?')
        .map_or((inner_trimmed, had_outer_q), |stripped| (stripped, true));
    let stem = strip_possessive_after_ext(without_q);
    if had_q {
        let base = stem.rsplit('/').next().unwrap_or(stem);
        if !stem.contains('?') && has_recognized_extension(base) {
            stem
        } else {
            outer
        }
    } else {
        stem
    }
}

fn unwrap_symmetric_emphasis(s: &str) -> &str {
    if let Some(inner) = s.strip_prefix("**").and_then(|t| t.strip_suffix("**")) {
        inner
    } else if let Some(inner) = s.strip_prefix('*').and_then(|t| t.strip_suffix('*')) {
        inner
    } else {
        s
    }
}

fn strip_possessive_after_ext(s: &str) -> &str {
    if let Some(stem) = s.strip_suffix("'s").or_else(|| s.strip_suffix("\u{2019}s")) {
        let base = stem.rsplit('/').next().unwrap_or(stem);
        if has_recognized_extension(base) {
            return stem;
        }
    }
    s
}

fn should_skip_raw_token(tok: &str) -> bool {
    if tok.is_empty()
        || tok.starts_with('-')
        || tok.starts_with('~')
        || tok.starts_with('/')
        || tok.starts_with('\\')
        || tok.contains('\0')
        || tok.contains('\\')
        || tok.contains('%')
        || tok.contains("...")
        || tok.contains('`')
        || tok.contains('(')
        || tok.contains(')')
        || tok.contains('[')
        || tok.contains(']')
        || tok.contains("://")
        || tok.bytes().any(|b| b.is_ascii_control())
    {
        return true;
    }
    let bytes = tok.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    let lower = tok.to_ascii_lowercase();
    [
        "http:", "https:", "file:", "mailto:", "ftp:", "ssh:", "git:", "data:",
    ]
    .iter()
    .any(|scheme| lower.starts_with(scheme))
}

fn strip_line_suffix(s: &str) -> &str {
    let Some((base, tail)) = s.rsplit_once(':') else {
        return s;
    };
    if base.is_empty() {
        return s;
    }
    let is_digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    let is_range = tail
        .split_once('-')
        .is_some_and(|(a, b)| is_digits(a) && is_digits(b));
    if is_digits(tail) || is_range {
        base
    } else {
        s
    }
}

fn strip_leading_dot_slashes(mut s: &str) -> &str {
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s
}

fn has_recognized_extension(name: &str) -> bool {
    let Some((stem, ext)) = name.rsplit_once('.') else {
        return false;
    };
    if stem.is_empty() || stem.ends_with('/') {
        return false;
    }
    let lower = ext.to_ascii_lowercase();
    RECOGNIZED_EXTENSIONS.contains(&lower.as_str())
}

fn check_path_against_repo_from(
    canon_root: &Path,
    start_dir: &Path,
    candidate: &str,
) -> Option<&'static str> {
    let Ok(rel_start) = start_dir.strip_prefix(canon_root) else {
        return Some("escapes_repo_root");
    };
    let base_depth = rel_start
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count();
    let mut depth = isize::try_from(base_depth).unwrap_or(isize::MAX);
    for seg in candidate.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                depth = depth.saturating_sub(1);
                if depth < 0 {
                    return Some("escapes_repo_root");
                }
            }
            _ => depth = depth.saturating_add(1),
        }
    }

    let mut cur = start_dir.to_path_buf();
    for seg in candidate.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !cur.pop() || !cur.starts_with(canon_root) {
                    return Some("escapes_repo_root");
                }
            }
            other => {
                cur.push(other);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() => match fs::canonicalize(&cur) {
                        Ok(target) => {
                            if !target.starts_with(canon_root) {
                                return Some("escapes_repo_root");
                            }
                            cur = target;
                        }
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            if symlink_target_escapes_root(&cur, canon_root) {
                                return Some("escapes_repo_root");
                            }
                            return Some("dangling_symlink");
                        }
                        Err(_) => return Some("unreadable"),
                    },
                    Ok(_) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => return Some("missing"),
                    Err(_) => return Some("unreadable"),
                }
            }
        }
    }
    None
}

fn symlink_target_escapes_root(link_path: &Path, canon_root: &Path) -> bool {
    let Ok(target) = fs::read_link(link_path) else {
        return false;
    };
    let base = if target.is_absolute() {
        PathBuf::new()
    } else {
        link_path.parent().unwrap_or(canon_root).to_path_buf()
    };
    let normalized = normalize_lexical_join(&base, &target);
    !normalized.starts_with(canon_root)
}

fn normalize_lexical_join(base: &Path, target: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in base.components().chain(target.components()) {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => {
                out.clear();
                out.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

fn strip_list_marker(trimmed: &str) -> &str {
    let mut s = trimmed;
    while let Some(rest) = s.strip_prefix('>') {
        s = rest.trim_start();
    }
    if let Some(rest) = s
        .strip_prefix("- ")
        .or_else(|| s.strip_prefix("* "))
        .or_else(|| s.strip_prefix("+ "))
    {
        s = rest.trim_start();
    } else {
        let digits = s.bytes().take_while(u8::is_ascii_digit).count();
        if digits > 0 {
            if let Some(after_num) = s.get(digits..) {
                if let Some(rest) = after_num
                    .strip_prefix(". ")
                    .or_else(|| after_num.strip_prefix(") "))
                {
                    s = rest.trim_start();
                }
            }
        }
    }
    for checkbox in ["[ ] ", "[x] ", "[X] "] {
        if let Some(rest) = s.strip_prefix(checkbox) {
            return rest.trim_start();
        }
    }
    s
}

fn strip_bold_label(text: &str) -> &str {
    if let Some(rest) = text.strip_prefix("**") {
        if let Some((label, after)) = rest.split_once(":**") {
            if !label.is_empty() && label.len() <= 80 {
                return after.trim_start();
            }
        }
        if let Some((label, after)) = rest.split_once("**:") {
            if !label.is_empty() && label.len() <= 80 {
                return after.trim_start();
            }
        }
    }
    text
}

fn is_constraint_candidate_line(trimmed: &str, is_wrapped_desc: bool) -> bool {
    let body = strip_bold_label(strip_list_marker(trimmed));
    if body.is_empty() {
        return false;
    }
    let lower = normalize_apostrophes_lower(body);
    for (idx, sentence) in split_sentences(&lower).into_iter().enumerate() {
        if sentence_is_normative_constraint(sentence, is_wrapped_desc && idx == 0) {
            return true;
        }
    }
    false
}

fn is_continuation_line(trimmed: &str) -> bool {
    if strip_list_marker(trimmed) != trimmed {
        return false;
    }
    let lower = normalize_apostrophes_lower(trimmed);
    ["and ", "or ", "nor ", "but ", "so ", "yet "]
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

fn is_unterminated_descriptive_line(trimmed: &str, was_wrapped_desc: bool) -> bool {
    let ends_sentence = trimmed.ends_with(['.', '!', '?', ';', ':']);
    if ends_sentence {
        return false;
    }
    let body = strip_bold_label(strip_list_marker(trimmed));
    let lower = normalize_apostrophes_lower(body);
    let sentences = split_sentences(&lower);
    if was_wrapped_desc && sentences.len() <= 1 && is_continuation_line(trimmed) {
        return true;
    }
    let last_sentence = sentences.last().copied().unwrap_or(&lower);
    let raw_trimmed = last_sentence.trim_start();
    let cleaned = raw_trimmed.trim_start_matches(['"', '\'', '(', '`']);
    let words: Vec<&str> = cleaned
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '\'')
        .filter(|w| !w.is_empty())
        .collect();
    !words.is_empty() && is_descriptive_product_subject(raw_trimmed, &words)
}

fn split_sentences(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if matches!(bytes[i], b';' | b'!' | b'?')
            || (bytes[i] == b'.' && bytes.get(i + 1).is_none_or(u8::is_ascii_whitespace))
        {
            let piece = text[start..i].trim();
            if !piece.is_empty() {
                out.push(piece);
            }
            start = i + 1;
        }
        i += 1;
    }
    let tail = text[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn sentence_is_normative_constraint(sentence: &str, is_wrapped_desc: bool) -> bool {
    let raw_trimmed = sentence.trim_start();
    let cleaned = raw_trimmed.trim_start_matches(['"', '\'', '(', '`']);
    let words: Vec<&str> = cleaned
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '\'')
        .filter(|w| !w.is_empty())
        .collect();
    if words.is_empty() {
        return false;
    }

    let has_strong_modal = words
        .iter()
        .any(|w| matches!(*w, "must" | "don't" | "forbid" | "forbidden"))
        || words
            .windows(2)
            .any(|w| w == ["do", "not"] || w == ["must", "not"])
        || has_keep_out_of(&words);
    if has_strong_modal {
        return true;
    }

    if is_wrapped_desc {
        return false;
    }

    let starts_with_avoid = words.first() == Some(&"avoid")
        || words
            .windows(2)
            .any(|w| matches!(w[0], "should" | "shall" | "please") && w[1] == "avoid");
    if starts_with_avoid {
        return true;
    }

    if words
        .iter()
        .any(|w| matches!(*w, "require" | "requires" | "required"))
    {
        return !is_descriptive_product_subject(raw_trimmed, &words);
    }

    let sentence_ctx = SentenceAdverbContext::new(raw_trimmed, &words);
    words
        .iter()
        .enumerate()
        .filter(|(_, w)| matches!(**w, "never" | "always"))
        .any(|(pos, _)| !is_descriptive_adverb_use(&sentence_ctx, &words, pos))
}

fn has_keep_out_of(words: &[&str]) -> bool {
    let Some(first_keep) = words.iter().position(|w| *w == "keep") else {
        return false;
    };
    words[first_keep + 1..]
        .windows(2)
        .any(|pair| pair == ["out", "of"])
}

fn is_descriptive_product_subject(raw_sentence: &str, words: &[&str]) -> bool {
    let first = words[0];
    if DESCRIPTIVE_SUBJECT_HEADS.contains(&first) {
        return true;
    }
    if first == "the"
        && words.get(1).is_some_and(|w| {
            matches!(
                *w,
                "cli"
                    | "tool"
                    | "hook"
                    | "server"
                    | "command"
                    | "binary"
                    | "parser"
                    | "scanner"
                    | "dreamer"
                    | "core"
                    | "hub"
            )
        })
    {
        return true;
    }
    raw_sentence.starts_with('`') || raw_sentence.starts_with("passdown ")
}

enum CommaClauseKind {
    None,
    Adverb,
    Descriptive,
}

enum SentenceLead {
    Descriptive,
    Normative,
    Other,
}

struct SentenceAdverbContext {
    lead: SentenceLead,
    comma_clause: CommaClauseKind,
    has_tick_adverb: bool,
}

impl SentenceAdverbContext {
    fn new(raw_sentence: &str, words: &[&str]) -> Self {
        let mut comma_clause = CommaClauseKind::None;
        if let Some((lead, after)) = raw_sentence.split_once(',') {
            let lead_first = lead
                .split(|c: char| !c.is_ascii_alphanumeric())
                .find(|w| !w.is_empty());
            let after_trimmed = after.trim_start();
            let after_first = after_trimmed
                .trim_start_matches(['"', '\'', '(', '`'])
                .split(|c: char| !c.is_ascii_alphanumeric())
                .find(|w| !w.is_empty());
            if after_first.is_some_and(|w| matches!(w, "never" | "always"))
                && lead_first.is_none_or(|w| !DESCRIPTIVE_SUBJECT_HEADS.contains(&w))
            {
                comma_clause = CommaClauseKind::Adverb;
            } else if after_first.is_some_and(|subj| DESCRIPTIVE_SUBJECT_HEADS.contains(&subj))
                || after_trimmed.starts_with('`')
            {
                comma_clause = CommaClauseKind::Descriptive;
            }
        }
        let lead = if is_descriptive_product_subject(raw_sentence, words) {
            SentenceLead::Descriptive
        } else if NORMATIVE_LEAD_SUBJECTS.contains(&words[0]) {
            SentenceLead::Normative
        } else {
            SentenceLead::Other
        };
        Self {
            lead,
            comma_clause,
            has_tick_adverb: raw_sentence.contains("` always ")
                || raw_sentence.contains("` never "),
        }
    }
}

fn is_descriptive_adverb_use(ctx: &SentenceAdverbContext, words: &[&str], pos: usize) -> bool {
    if pos == 0 {
        return false;
    }
    let prev = words[pos - 1];
    if matches!(
        prev,
        "should" | "shall" | "must" | "please" | "to" | "you" | "we" | "agents" | "contributors"
    ) {
        return false;
    }
    if matches!(prev, "is" | "are" | "was" | "were" | "stays" | "stay") {
        return true;
    }
    if matches!(ctx.lead, SentenceLead::Descriptive) {
        return true;
    }
    match ctx.comma_clause {
        CommaClauseKind::Adverb => return false,
        CommaClauseKind::Descriptive => return true,
        CommaClauseKind::None => {}
    }
    if matches!(ctx.lead, SentenceLead::Normative) {
        return false;
    }
    words
        .get(pos + 1)
        .is_some_and(|next| is_third_person_verb(next))
        || ctx.has_tick_adverb
}

fn is_third_person_verb(word: &str) -> bool {
    if word == "has" {
        return true;
    }
    if !word.ends_with('s') {
        return false;
    }
    !(word.ends_with("ss") || word.ends_with("us") || word.ends_with("is") || word.ends_with("as"))
}
