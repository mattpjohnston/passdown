#![forbid(unsafe_code)]

use std::fmt::Write as _;

use sha2::{Digest, Sha256};

/// A deterministic document section extracted from normalized text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub heading: Option<String>,
    pub content: String,
    pub sha256: String,
}

/// Normalize CRLF and bare CR line endings to LF.
#[must_use]
pub fn normalize_line_endings(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Compute lowercase 64-character hex SHA-256 of raw bytes.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Compute SHA-256 of text after normalizing line endings to LF.
#[must_use]
pub fn sha256_normalized(text: &str) -> String {
    sha256_hex(normalize_line_endings(text).as_bytes())
}

/// Return true if `s` is exactly 64 lowercase ASCII hexadecimal characters.
#[must_use]
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Split normalized text into sections.
///
/// Markdown files (`.md`, `.markdown`) are split on ATX headings outside fenced
/// code blocks. All other files are treated as a single section.
#[must_use]
pub fn split_sections(path_hint: &str, text: &str) -> Vec<Section> {
    split_sections_with_lines(path_hint, text)
        .into_iter()
        .map(|(section, _)| section)
        .collect()
}

/// Return the 1-based inclusive line range `(start_line, end_line)` for the
/// section matching `heading` (or the single/preamble section when `None`).
pub(crate) fn find_section_line_range(
    path_hint: &str,
    text: &str,
    heading: Option<&str>,
) -> Option<(usize, usize)> {
    let entries = split_sections_with_lines(path_hint, text);
    let idx = match heading {
        Some(target) => {
            let trimmed = target.trim();
            if trimmed.is_empty() {
                return None;
            }
            entries
                .iter()
                .position(|(section, _)| section.heading.as_deref() == Some(trimmed))?
        }
        None => {
            if entries.len() == 1 {
                0
            } else {
                entries
                    .iter()
                    .position(|(section, _)| section.heading.is_none())?
            }
        }
    };
    entries.get(idx).map(|(_, range)| *range)
}

fn split_sections_with_lines(path_hint: &str, text: &str) -> Vec<(Section, (usize, usize))> {
    let normalized = normalize_line_endings(text);
    let total_lines = normalized.lines().count();
    if !is_markdown_path(path_hint) {
        let sha256 = sha256_hex(normalized.as_bytes());
        return vec![(
            Section {
                heading: None,
                content: normalized,
                sha256,
            },
            (1, total_lines.max(1)),
        )];
    }

    let mut sections: Vec<(Section, (usize, usize))> = Vec::new();
    let mut current_heading: Option<String> = None;
    let mut current_start_line = 1usize;
    let mut current_lines: Vec<&str> = Vec::new();
    let mut fence: Option<(u8, usize)> = None;

    for (idx, line) in normalized.split('\n').enumerate() {
        let line_no = idx + 1;
        if let Some((fence_byte, fence_len)) = fence {
            if is_closing_fence(line, fence_byte, fence_len) {
                fence = None;
            }
            current_lines.push(line);
            continue;
        }

        if let Some(open) = parse_opening_fence(line) {
            fence = Some(open);
            current_lines.push(line);
            continue;
        }

        if let Some(heading_text) = parse_atx_heading(line) {
            flush_section_with_lines(
                &mut sections,
                current_heading.take(),
                current_start_line,
                &mut current_lines,
                total_lines,
            );
            current_heading = Some(heading_text.to_owned());
            current_start_line = line_no;
            current_lines.push(line);
        } else {
            current_lines.push(line);
        }
    }

    flush_section_with_lines(
        &mut sections,
        current_heading,
        current_start_line,
        &mut current_lines,
        total_lines,
    );

    if sections.is_empty() {
        let sha256 = sha256_hex(normalized.as_bytes());
        return vec![(
            Section {
                heading: None,
                content: normalized,
                sha256,
            },
            (1, total_lines.max(1)),
        )];
    }

    sections
}

/// Locate a section by exact trimmed heading, or fall back to the single/preamble section.
#[must_use]
pub fn find_section<'a>(sections: &'a [Section], heading: Option<&str>) -> Option<&'a Section> {
    match heading {
        Some(target) => {
            let trimmed = target.trim();
            if trimmed.is_empty() {
                return None;
            }
            sections
                .iter()
                .find(|section| section.heading.as_deref() == Some(trimmed))
        }
        None => {
            if sections.len() == 1 {
                sections.first()
            } else {
                sections.first().filter(|section| section.heading.is_none())
            }
        }
    }
}

pub(crate) fn normalize_heading_query(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let hashes = trimmed.bytes().take_while(|b| *b == b'#').count();
    let normalized = if (1..=6).contains(&hashes) {
        let after_hashes = trimmed.get(hashes..)?;
        if after_hashes.is_empty() {
            return None;
        }
        if after_hashes.starts_with(char::is_whitespace) {
            after_hashes.trim_start()
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    (!normalized.is_empty()).then_some(normalized)
}

/// Return true if `path_hint` has a Markdown file extension (`.md` or `.markdown`),
/// ignoring any trailing query or fragment component.
#[must_use]
pub fn is_markdown_path(path_hint: &str) -> bool {
    let lower = path_hint.to_ascii_lowercase();
    let without_query = lower.split(['?', '#']).next().unwrap_or(&lower);
    let path = std::path::Path::new(without_query);
    path.extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|ext| ext == "md" || ext == "markdown")
}

fn flush_section_with_lines(
    sections: &mut Vec<(Section, (usize, usize))>,
    heading: Option<String>,
    start_line: usize,
    lines: &mut Vec<&str>,
    total_lines: usize,
) {
    if heading.is_none() && lines.iter().all(|line| line.trim().is_empty()) {
        lines.clear();
        return;
    }
    let raw_len = lines.len();
    let end_line = start_line
        .saturating_add(raw_len.saturating_sub(1))
        .min(total_lines.max(start_line));
    let joined = lines.join("\n");
    let content = joined.trim_end_matches('\n').to_owned();
    let sha256 = sha256_hex(content.as_bytes());
    lines.clear();
    sections.push((
        Section {
            heading,
            content,
            sha256,
        },
        (start_line, end_line),
    ));
}

fn strip_up_to_three_spaces(line: &str) -> Option<&str> {
    let spaces = line.bytes().take_while(|b| *b == b' ').count();
    if spaces > 3 {
        return None;
    }
    line.get(spaces..)
}

fn parse_opening_fence(line: &str) -> Option<(u8, usize)> {
    let rest = strip_up_to_three_spaces(line)?;
    let first = *rest.as_bytes().first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let count = rest.bytes().take_while(|b| *b == first).count();
    if count < 3 {
        return None;
    }
    let info = rest.get(count..)?;
    if first == b'`' && info.contains('`') {
        return None;
    }
    Some((first, count))
}

fn is_closing_fence(line: &str, fence_byte: u8, open_len: usize) -> bool {
    let Some(rest) = strip_up_to_three_spaces(line) else {
        return false;
    };
    let count = rest.bytes().take_while(|b| *b == fence_byte).count();
    if count < open_len {
        return false;
    }
    rest.get(count..)
        .is_some_and(|tail| tail.bytes().all(|b| b == b' ' || b == b'\t'))
}

fn parse_atx_heading(line: &str) -> Option<&str> {
    let rest = strip_up_to_three_spaces(line)?;
    let hashes = rest.bytes().take_while(|b| *b == b'#').count();
    if hashes == 0 || hashes > 6 {
        return None;
    }
    let after_hashes = rest.get(hashes..)?;
    let first = after_hashes.bytes().next()?;
    if first != b' ' && first != b'\t' {
        return None;
    }
    let trimmed = after_hashes.trim();
    if trimmed.is_empty() || trimmed.bytes().all(|b| b == b'#') {
        return None;
    }
    let cleaned = strip_closing_hashes(trimmed);
    if cleaned.is_empty() || is_decorative_divider(cleaned) {
        return None;
    }
    Some(cleaned)
}

fn is_decorative_divider(heading: &str) -> bool {
    let mut ruler_count = 0usize;
    for b in heading.bytes() {
        match b {
            b'=' | b'-' | b'*' | b'_' | b'~' => ruler_count += 1,
            b' ' | b'\t' => {}
            _ => return false,
        }
    }
    ruler_count >= 3
}

fn strip_closing_hashes(heading: &str) -> &str {
    let without_hashes = heading.trim_end_matches('#');
    if without_hashes.len() < heading.len()
        && without_hashes
            .bytes()
            .last()
            .is_some_and(|b| b == b' ' || b == b'\t')
    {
        without_hashes.trim_end()
    } else {
        heading
    }
}
