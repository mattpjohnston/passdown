#![forbid(unsafe_code)]

use std::collections::HashSet;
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
use crate::secrets::{is_sensitive_diagnostic, redact_if_sensitive, scan_text};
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

const KNOWN_EXTENSIONLESS_FILENAMES: &[&str] = &[
    "Makefile",
    "Dockerfile",
    "Containerfile",
    "LICENSE",
    "README",
    "CHANGELOG",
    "Cargo",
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
    "private",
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
        "bloat_warning: {} (limits: >{} effective lines or >{} bytes)",
        yes_no(report.bloat_warning),
        BLOAT_LINE_LIMIT,
        BLOAT_BYTE_LIMIT
    );
    let _ = writeln!(
        out,
        "code_precedence_rule: {} (Xu & Wu conflict rule: instruct the agent to follow live/existing code when prose conflicts with code)",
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

fn redact_field(field: &str, raw: &str, max_chars: usize) -> String {
    if !scan_text(field, raw).is_empty() || is_sensitive_diagnostic(field, raw) {
        "[redacted]".to_owned()
    } else {
        sanitize_single_line_capped(raw, max_chars)
    }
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
    let effective_lines = total_lines.saturating_sub(managed_index_lines);
    let bloat_warning = effective_lines > BLOAT_LINE_LIMIT || byte_len > BLOAT_BYTE_LIMIT;

    let mut fence: Option<(u8, usize)> = None;
    let mut current_heading: Option<String> = None;
    let mut current_paragraph: Vec<&str> = Vec::new();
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
            continue;
        }
        if let Some(open) = parse_opening_fence(line) {
            fence = Some(open);
            flush_paragraph(&mut current_paragraph, &mut has_code_precedence_rule);
            continue;
        }
        if in_ranges(&managed_ranges, line_no) {
            flush_paragraph(&mut current_paragraph, &mut has_code_precedence_rule);
            continue;
        }
        if let Some(heading) = parse_atx_heading(line) {
            flush_paragraph(&mut current_paragraph, &mut has_code_precedence_rule);
            current_heading = Some(redact_field("heading", heading, 120));
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || is_comment_or_separator_line(trimmed) {
            flush_paragraph(&mut current_paragraph, &mut has_code_precedence_rule);
            continue;
        }
        if !has_code_precedence_rule {
            current_paragraph.push(trimmed);
        }
        collect_line_path_findings(line, line_no, canon_root, &mut stale, &mut bare);
        if is_constraint_candidate_line(trimmed) {
            constraint_candidate_count += 1;
            if constraint_candidates.len() < MAX_REPORT_ITEMS {
                let text = redact_field("constraint", strip_list_marker(trimmed), 240);
                constraint_candidates.push(ConstraintCandidate {
                    line: line_no,
                    heading: current_heading.clone(),
                    text,
                });
            }
        }
    }
    flush_paragraph(&mut current_paragraph, &mut has_code_precedence_rule);

    AuditMdReport {
        path: redact_field("path", normalized_rel, 512),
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

fn collect_line_path_findings(
    line: &str,
    line_no: usize,
    canon_root: &Path,
    stale: &mut CappedFindings,
    bare: &mut CappedFindings,
) {
    for token in extract_line_path_tokens(line) {
        if let Some((bucket, dedup_key, finding)) = classify_path_token(token, line_no, canon_root)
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
        if trimmed == INDEX_START_MARKER && pending_start.is_none() {
            pending_start = Some(line_no);
        } else if trimmed == INDEX_END_MARKER {
            if let Some(start) = pending_start.take() {
                ranges.push(start..=line_no);
            }
        }
    }
    ranges
}

fn in_ranges(ranges: &[RangeInclusive<usize>], line_no: usize) -> bool {
    ranges.iter().any(|range| range.contains(&line_no))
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

fn paragraph_has_code_precedence_rule(paragraph: &str) -> bool {
    let lower = paragraph.to_ascii_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '\'')
        .filter(|w| !w.is_empty())
        .collect();

    let mentions_doc = words.iter().any(|w| {
        matches!(
            *w,
            "doc"
                | "docs"
                | "documentation"
                | "instruction"
                | "instructions"
                | "prose"
                | "guideline"
                | "guidelines"
        )
    }) || lower.contains("agents.md")
        || lower.contains("claude.md");
    if !mentions_doc {
        return false;
    }

    let mentions_code = words
        .iter()
        .any(|w| matches!(*w, "code" | "codebase" | "implementation"));
    if !mentions_code {
        return false;
    }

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
    if !mentions_conflict {
        return false;
    }

    let is_code_word = |w: &str| {
        matches!(
            w,
            "code" | "codebase" | "implementation" | "existing" | "live"
        )
    };

    for (idx, word) in words.iter().enumerate() {
        if matches!(
            *word,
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
        ) {
            let end = (idx + 7).min(words.len());
            if words[idx + 1..end].iter().any(|w| is_code_word(w)) {
                return true;
            }
        }
        if matches!(*word, "wins" | "prevails" | "authoritative")
            || (*word == "precedence" && idx > 0 && matches!(words[idx - 1], "takes" | "take"))
            || (*word == "truth"
                && idx >= 2
                && words[idx - 2] == "source"
                && words[idx - 1] == "of")
        {
            let start = idx.saturating_sub(5);
            if words[start..idx].iter().any(|w| is_code_word(w)) {
                return true;
            }
        }
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RefBucket {
    Stale,
    BareOrRuntime,
}

fn extract_line_path_tokens(line: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut plain_start = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'`' {
            push_whitespace_tokens(&mut tokens, &line[plain_start..i]);
            let tick_count = bytes[i..].iter().take_while(|&&b| b == b'`').count();
            let content_start = i + tick_count;
            if let Some(rel_end) = find_closing_backticks(&line[content_start..], tick_count) {
                let code = &line[content_start..content_start + rel_end];
                push_whitespace_tokens(&mut tokens, code);
                i = content_start + rel_end + tick_count;
                plain_start = i;
                continue;
            }
            i = content_start;
            plain_start = i;
            continue;
        }
        if bytes[i] == b'[' {
            if let Some((label, target, consumed)) = parse_markdown_link(&line[i..]) {
                push_whitespace_tokens(&mut tokens, &line[plain_start..i]);
                tokens.extend(extract_line_path_tokens(label));
                if let Some(dest) = target.split_whitespace().next() {
                    if !dest.is_empty() {
                        tokens.push(dest);
                    }
                }
                i += consumed;
                plain_start = i;
                continue;
            }
        }
        i += 1;
    }
    push_whitespace_tokens(&mut tokens, &line[plain_start..]);
    tokens
}

fn find_closing_backticks(s: &str, tick_count: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let run = bytes[i..].iter().take_while(|&&b| b == b'`').count();
            if run == tick_count {
                return Some(i);
            }
            i += run;
        } else {
            i += 1;
        }
    }
    None
}

fn parse_markdown_link(s: &str) -> Option<(&str, &str, usize)> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'[') {
        return None;
    }
    let mut depth = 1usize;
    let mut i = 1usize;
    let mut close_bracket = None;
    while i < bytes.len() {
        match bytes[i] {
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    close_bracket = Some(i);
                    break;
                }
            }
            _ => {}
        }
        i += 1;
    }
    let close_b = close_bracket?;
    if bytes.get(close_b + 1) != Some(&b'(') {
        return None;
    }
    let mut p_depth = 1usize;
    let mut j = close_b + 2;
    while j < bytes.len() {
        match bytes[j] {
            b'(' => p_depth += 1,
            b')' => {
                p_depth -= 1;
                if p_depth == 0 {
                    return Some((&s[1..close_b], &s[close_b + 2..j], j + 1));
                }
            }
            _ => {}
        }
        j += 1;
    }
    None
}

fn push_whitespace_tokens<'a>(out: &mut Vec<&'a str>, segment: &'a str) {
    for tok in segment.split_whitespace() {
        out.push(tok);
    }
}

fn classify_path_token(
    raw_token: &str,
    line_no: usize,
    canon_root: &Path,
) -> Option<(RefBucket, String, PathFinding)> {
    if contains_placeholder_or_glob(raw_token) {
        return None;
    }
    let trimmed = trim_token_punctuation(raw_token);
    if should_skip_raw_token(trimmed) {
        return None;
    }

    let without_fragment = trimmed.split('#').next().unwrap_or(trimmed);
    let without_line = strip_line_suffix(without_fragment);
    if without_line.is_empty() || without_line.contains(':') {
        return None;
    }
    let candidate = strip_leading_dot_slashes(without_line);
    if candidate.is_empty() || candidate == "." || candidate.contains('=') {
        return None;
    }

    let no_trailing = candidate.strip_suffix('/').unwrap_or(candidate);
    if no_trailing.is_empty() || no_trailing.contains("//") {
        return None;
    }

    let has_internal_slash = no_trailing.contains('/');
    if !has_internal_slash && candidate.ends_with('/') {
        return None;
    }

    if has_internal_slash {
        classify_slash_path(no_trailing, line_no, canon_root)
    } else {
        classify_bare_filename(no_trailing, line_no, canon_root)
    }
}

fn classify_slash_path(
    no_trailing: &str,
    line_no: usize,
    canon_root: &Path,
) -> Option<(RefBucket, String, PathFinding)> {
    let (first, _) = no_trailing.split_once('/')?;
    if first.is_empty() || first == ".git" {
        return None;
    }
    let is_runtime = RUNTIME_DOTDIRS.contains(&first);
    let bucket = if is_runtime {
        RefBucket::BareOrRuntime
    } else {
        RefBucket::Stale
    };

    if is_sensitive_diagnostic("path", no_trailing) {
        return Some((
            bucket,
            format!("redacted:{no_trailing}"),
            PathFinding {
                line: line_no,
                path: "[redacted]".to_owned(),
                reason: "sensitive_path_not_probed".to_owned(),
            },
        ));
    }

    if no_trailing.contains('@') {
        return None;
    }
    let is_traversal = first == ".." || no_trailing.split('/').any(|s| s == "..");
    let last_seg = no_trailing.rsplit('/').next().unwrap_or(no_trailing);
    let has_file_shape =
        has_recognized_extension(last_seg) || KNOWN_EXTENSIONLESS_FILENAMES.contains(&last_seg);
    let first_is_root_dir = !is_runtime
        && !is_traversal
        && !IGNORED_BUILD_ROOT_DIRS.contains(&first)
        && fs::symlink_metadata(canon_root.join(first))
            .is_ok_and(|meta| meta.file_type().is_dir() || meta.file_type().is_symlink());

    if !is_runtime && !is_traversal && !has_file_shape && !first_is_root_dir {
        return None;
    }

    let reason = check_path_against_repo(canon_root, no_trailing)?;
    Some((
        bucket,
        no_trailing.to_owned(),
        PathFinding {
            line: line_no,
            path: sanitize_single_line_capped(no_trailing, 240),
            reason: reason.to_owned(),
        },
    ))
}

fn classify_bare_filename(
    name: &str,
    line_no: usize,
    canon_root: &Path,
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
    let reason = check_path_against_repo(canon_root, name)?;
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

fn contains_placeholder_or_glob(tok: &str) -> bool {
    tok.bytes()
        .any(|b| matches!(b, b'<' | b'>' | b'{' | b'}' | b'$' | b'*' | b'?' | b'|'))
}

fn trim_token_punctuation(tok: &str) -> &str {
    let trimmed_start = tok.trim_start_matches(['(', '[', '"', '\'']);
    trimmed_start.trim_end_matches([')', ']', '"', '\'', ',', ';', '.', ':', '!'])
}

fn should_skip_raw_token(tok: &str) -> bool {
    if tok.is_empty()
        || tok.starts_with('-')
        || tok.starts_with('~')
        || tok.starts_with('/')
        || tok.starts_with('\\')
        || tok.starts_with("/*")
        || tok.starts_with("*/")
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

fn check_path_against_repo(canon_root: &Path, candidate: &str) -> Option<&'static str> {
    let mut depth = 0isize;
    for seg in candidate.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return Some("escapes_repo_root");
                }
            }
            _ => depth += 1,
        }
    }

    let mut cur = canon_root.to_path_buf();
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

fn is_constraint_candidate_line(trimmed: &str) -> bool {
    let body = strip_bold_label(strip_list_marker(trimmed));
    if body.is_empty() {
        return false;
    }
    let lower = body.to_ascii_lowercase();
    for sentence in split_sentences(&lower) {
        if sentence_is_normative_constraint(sentence) {
            return true;
        }
    }
    false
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

fn sentence_is_normative_constraint(sentence: &str) -> bool {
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

    words
        .iter()
        .enumerate()
        .filter(|(_, w)| matches!(**w, "never" | "always"))
        .any(|(pos, _)| !is_descriptive_adverb_use(raw_trimmed, &words, pos))
}

fn has_keep_out_of(words: &[&str]) -> bool {
    words.iter().enumerate().any(|(idx, word)| {
        *word == "keep"
            && words[idx + 1..]
                .windows(2)
                .any(|pair| pair == ["out", "of"])
    })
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

fn is_descriptive_adverb_use(raw_sentence: &str, words: &[&str], pos: usize) -> bool {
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
    if is_descriptive_product_subject(raw_sentence, words) {
        return true;
    }
    if let Some((lead, after)) = raw_sentence.split_once(',') {
        let lead_first = lead
            .split(|c: char| !c.is_ascii_alphanumeric())
            .find(|w| !w.is_empty());
        let after_first = after
            .trim_start()
            .trim_start_matches(['"', '\'', '(', '`'])
            .split(|c: char| !c.is_ascii_alphanumeric())
            .find(|w| !w.is_empty());
        if after_first.is_some_and(|w| matches!(w, "never" | "always"))
            && lead_first.is_none_or(|w| !DESCRIPTIVE_SUBJECT_HEADS.contains(&w))
        {
            return false;
        }
        if let Some(subj) = after_first {
            if DESCRIPTIVE_SUBJECT_HEADS.contains(&subj) || after.trim_start().starts_with('`') {
                return true;
            }
        }
    }
    if NORMATIVE_LEAD_SUBJECTS.contains(&words[0]) {
        return false;
    }
    // Check if the verb immediately following `never`/`always` is third-person singular or passive.
    words
        .get(pos + 1)
        .is_some_and(|next| next.ends_with('s') || next.ends_with("ed"))
        || raw_sentence.contains("` always ")
        || raw_sentence.contains("` never ")
}
