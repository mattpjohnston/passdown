#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::path::Path;

use crate::secrets::sanitize_or_redact_secret;
use crate::section::{normalize_line_endings, sha256_normalized};

/// Supported languages for pure-Rust lexer-aware symbol anchoring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolLang {
    Rust,
    Go,
    JsTs,
    Python,
}

/// Extracted symbol body, location, and raw/normalized SHA-256 digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolExtraction {
    pub name: String,
    pub qualified_name: String,
    pub start_line: usize,
    pub end_line: usize,
    pub raw_body: String,
    pub sha256: String,
    pub normalized_sha256: String,
}

/// Errors produced when validating, detecting, or extracting a symbol anchor.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SymbolError {
    #[error("unsupported language for symbol anchoring: {0}")]
    UnsupportedLanguage(String),

    #[error("symbol {0} not found")]
    NotFound(String),

    #[error("symbol {name} is ambiguous; matches: {}", candidates.join(", "))]
    Ambiguous {
        name: String,
        candidates: Vec<String>,
    },

    #[error("invalid symbol name: {0}")]
    InvalidName(String),
}

fn redact_symbol(raw: &str) -> String {
    sanitize_or_redact_secret("symbol", raw, 128, "[redacted]")
}

fn redact_path(raw: &str) -> String {
    sanitize_or_redact_secret("path", raw, 160, "[redacted]")
}

/// Validate a symbol query or stored symbol name.
///
/// Requires 1..=128 bytes, no leading `-`, no control characters, no whitespace,
/// and only ASCII bytes in `[A-Za-z0-9_.:<>-]`.
///
/// # Errors
///
/// Returns [`SymbolError::InvalidName`] (with secret-shaped input redacted) if
/// the name violates any rule.
pub fn validate_symbol_name(raw: &str) -> Result<(), SymbolError> {
    let valid_len = !raw.is_empty() && raw.len() <= 128;
    let valid_lead = !raw.starts_with('-');
    let valid_chars = raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'<' | b'>' | b'-'));
    if !valid_len || !valid_lead || !valid_chars {
        return Err(SymbolError::InvalidName(redact_symbol(raw)));
    }
    Ok(())
}

/// Detect the supported [`SymbolLang`] from a file path or extension string.
///
/// # Errors
///
/// Returns [`SymbolError::UnsupportedLanguage`] if the extension is unsupported.
pub fn detect_language(path_or_ext: &str) -> Result<SymbolLang, SymbolError> {
    let lower = path_or_ext.to_ascii_lowercase();
    let clean = lower.split(['?', '#']).next().unwrap_or(&lower).trim();
    let ext = Path::new(clean)
        .extension()
        .and_then(OsStr::to_str)
        .or_else(|| clean.strip_prefix('.'))
        .unwrap_or(clean);
    match ext {
        "rs" => Ok(SymbolLang::Rust),
        "go" => Ok(SymbolLang::Go),
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => Ok(SymbolLang::JsTs),
        "py" => Ok(SymbolLang::Python),
        _ => Err(SymbolError::UnsupportedLanguage(redact_path(path_or_ext))),
    }
}

/// Normalize a symbol body for formatting-tolerant hash comparison.
///
/// Strips comments outside string literals (preserving string literal contents
/// verbatim), collapses whitespace runs to a single ASCII space, trims ends,
/// and strips trailing commas directly before `)`, `]`, or `}`.
#[must_use]
pub fn normalize_symbol_body(lang: SymbolLang, raw: &str) -> String {
    let normalized = normalize_line_endings(raw);
    let tokens = lex(lang, &normalized);

    let mut kept: Vec<(Token, bool)> = Vec::with_capacity(tokens.len());
    let mut ws_pending = false;
    for tok in tokens {
        match tok.kind {
            TokenKind::Whitespace | TokenKind::Comment => ws_pending = true,
            _ => {
                kept.push((tok, ws_pending));
                ws_pending = false;
            }
        }
    }

    let mut out = String::with_capacity(normalized.len());
    let mut prev_emitted: Option<&str> = None;
    for (idx, (tok, ws_before)) in kept.iter().enumerate() {
        let slice = tok.slice(&normalized);
        let next_slice = kept.get(idx + 1).map(|(next, _)| next.slice(&normalized));
        if slice == "," && matches!(next_slice, Some(")" | "]" | "}")) {
            continue;
        }
        let prev_open = matches!(prev_emitted, Some("(" | "[" | "{"));
        let curr_close_or_sep = matches!(slice, ")" | "]" | "}" | "," | ";");
        if !out.is_empty() && *ws_before && !prev_open && !curr_close_or_sep {
            out.push(' ');
        }
        out.push_str(slice);
        prev_emitted = Some(slice);
    }
    out
}

/// Extract all top-level and member symbols supported for `path_or_ext`.
///
/// # Errors
///
/// Returns [`SymbolError::UnsupportedLanguage`] when the language is unsupported.
pub fn list_symbols(
    path_or_ext: &str,
    source_text: &str,
) -> Result<Vec<SymbolExtraction>, SymbolError> {
    let lang = detect_language(path_or_ext)?;
    let normalized = normalize_line_endings(source_text);
    let lines = LineIndex::new(&normalized);
    let raw_items = match lang {
        SymbolLang::Rust => extract_rust(&normalized, &lines),
        SymbolLang::Go => extract_go(&normalized, &lines),
        SymbolLang::JsTs => extract_jsts(&normalized, &lines),
        SymbolLang::Python => extract_python(&normalized, &lines),
    };
    Ok(raw_items
        .into_iter()
        .map(|item| finalize_extraction(lang, &normalized, item))
        .collect())
}

/// Extract a single symbol matching `query` (exact `qualified_name` preferred,
/// falling back to unique bare `name`).
///
/// # Errors
///
/// Returns [`SymbolError::InvalidName`], [`SymbolError::UnsupportedLanguage`],
/// [`SymbolError::NotFound`], or [`SymbolError::Ambiguous`].
pub fn extract_symbol(
    path_or_ext: &str,
    source_text: &str,
    query: &str,
) -> Result<SymbolExtraction, SymbolError> {
    validate_symbol_name(query)?;
    let symbols = list_symbols(path_or_ext, source_text)?;

    let exact: Vec<SymbolExtraction> = symbols
        .iter()
        .filter(|sym| sym.qualified_name == query)
        .cloned()
        .collect();
    if let Some(result) = resolve_matches(query, exact) {
        return result;
    }

    let bare: Vec<SymbolExtraction> = symbols
        .into_iter()
        .filter(|sym| sym.name == query)
        .collect();
    resolve_matches(query, bare).unwrap_or_else(|| Err(SymbolError::NotFound(redact_symbol(query))))
}

fn resolve_matches(
    query: &str,
    mut matches: Vec<SymbolExtraction>,
) -> Option<Result<SymbolExtraction, SymbolError>> {
    match matches.len() {
        0 => None,
        1 => matches.pop().map(Ok),
        _ => {
            let mut candidates: Vec<String> = matches
                .into_iter()
                .map(|sym| redact_symbol(&sym.qualified_name))
                .collect();
            candidates.sort();
            candidates.dedup();
            Some(Err(SymbolError::Ambiguous {
                name: redact_symbol(query),
                candidates,
            }))
        }
    }
}

struct RawSymbol {
    name: String,
    qualified_name: String,
    start_line: usize,
    end_line: usize,
    start_byte: usize,
    end_byte: usize,
}

fn finalize_extraction(lang: SymbolLang, text: &str, item: RawSymbol) -> SymbolExtraction {
    let raw_body = text
        .get(item.start_byte..item.end_byte)
        .unwrap_or_default()
        .to_owned();
    let sha256 = sha256_normalized(&raw_body);
    let norm_body = normalize_symbol_body(lang, &raw_body);
    let normalized_sha256 = sha256_normalized(&norm_body);
    SymbolExtraction {
        name: item.name,
        qualified_name: item.qualified_name,
        start_line: item.start_line,
        end_line: item.end_line,
        raw_body,
        sha256,
        normalized_sha256,
    }
}

struct LineIndex {
    starts: Vec<usize>,
}

impl LineIndex {
    fn new(text: &str) -> Self {
        let mut starts = vec![0usize];
        for (idx, b) in text.bytes().enumerate() {
            if b == b'\n' {
                starts.push(idx + 1);
            }
        }
        Self { starts }
    }

    fn line_of(&self, byte_offset: usize) -> usize {
        match self.starts.binary_search(&byte_offset) {
            Ok(idx) => idx + 1,
            Err(idx) => idx.max(1),
        }
    }

    fn span_lines(&self, start_byte: usize, end_byte: usize) -> (usize, usize) {
        let start_line = self.line_of(start_byte);
        let last_byte = end_byte.saturating_sub(1).max(start_byte);
        let end_line = self.line_of(last_byte);
        (start_line, end_line)
    }
}

// ---------------------------------------------------------------------------
// Shared lexer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenKind {
    Ident,
    Punct,
    StringLit,
    Comment,
    Whitespace,
    Other,
}

#[derive(Debug, Clone, Copy)]
struct Token {
    kind: TokenKind,
    start: usize,
    end: usize,
}

impl Token {
    fn slice(self, text: &str) -> &str {
        text.get(self.start..self.end).unwrap_or_default()
    }
}

fn try_lex_js_template(
    bytes: &[u8],
    i: usize,
    b: u8,
    template_braces: &mut Vec<usize>,
) -> Option<usize> {
    if b == b'`' {
        return Some(scan_js_template_segment(bytes, i + 1, template_braces));
    }
    if b == b'{' && !template_braces.is_empty() {
        if let Some(top) = template_braces.last_mut() {
            *top = top.saturating_add(1);
        }
        return None;
    }
    if b == b'}' && !template_braces.is_empty() {
        if let Some(top) = template_braces.last_mut() {
            if *top > 0 {
                *top -= 1;
            } else {
                template_braces.pop();
                return Some(scan_js_template_segment(bytes, i + 1, template_braces));
            }
        }
    }
    None
}

fn lex(lang: SymbolLang, text: &str) -> Vec<Token> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    let mut template_braces: Vec<usize> = Vec::new();

    while i < bytes.len() {
        let start = i;
        let b = bytes[i];
        let (kind, end) = if b.is_ascii_whitespace() {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            (TokenKind::Whitespace, i)
        } else if let Some(comment) = try_lex_comment(lang, bytes, i) {
            comment
        } else if let Some(end) = (lang == SymbolLang::JsTs)
            .then(|| try_lex_js_template(bytes, i, b, &mut template_braces))
            .flatten()
        {
            (TokenKind::StringLit, end)
        } else if let Some(end) = try_lex_string(lang, bytes, i) {
            (TokenKind::StringLit, end)
        } else if is_ident_start(b) {
            i += 1;
            while i < bytes.len() && is_ident_continue(bytes[i]) {
                i += 1;
            }
            (TokenKind::Ident, i)
        } else if b.is_ascii_digit() {
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            (TokenKind::Other, i)
        } else if lang != SymbolLang::Python
            && matches!(bytes.get(i..i + 2), Some(b"=>" | b"&&" | b"||"))
        {
            (TokenKind::Punct, i + 2)
        } else {
            let step = text
                .get(i..)
                .and_then(|s| s.chars().next())
                .map_or(1, char::len_utf8);
            let k = if b.is_ascii_punctuation() {
                TokenKind::Punct
            } else {
                TokenKind::Other
            };
            (k, i + step)
        };
        tokens.push(Token { kind, start, end });
        i = end;
    }

    tokens
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || (b == b'$')
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn try_lex_comment(lang: SymbolLang, bytes: &[u8], i: usize) -> Option<(TokenKind, usize)> {
    let b = *bytes.get(i)?;
    match lang {
        SymbolLang::Python => {
            if b == b'#' {
                Some((TokenKind::Comment, scan_to_eol(bytes, i + 1)))
            } else {
                None
            }
        }
        SymbolLang::Rust => {
            if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
                Some((TokenKind::Comment, scan_to_eol(bytes, i + 2)))
            } else if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                Some((TokenKind::Comment, scan_nested_block_comment(bytes, i + 2)))
            } else {
                None
            }
        }
        SymbolLang::Go | SymbolLang::JsTs => {
            if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
                Some((TokenKind::Comment, scan_to_eol(bytes, i + 2)))
            } else if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                Some((TokenKind::Comment, scan_flat_block_comment(bytes, i + 2)))
            } else {
                None
            }
        }
    }
}

fn scan_to_eol(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

fn scan_flat_block_comment(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
            return i + 2;
        }
        i += 1;
    }
    bytes.len()
}

fn scan_nested_block_comment(bytes: &[u8], mut i: usize) -> usize {
    let mut depth = 1usize;
    while i < bytes.len() {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            depth += 1;
            i += 2;
            continue;
        }
        if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
            depth -= 1;
            i += 2;
            if depth == 0 {
                return i;
            }
            continue;
        }
        i += 1;
    }
    bytes.len()
}

fn try_lex_string(lang: SymbolLang, bytes: &[u8], i: usize) -> Option<usize> {
    match lang {
        SymbolLang::Rust => try_lex_rust_string(bytes, i),
        SymbolLang::Go => try_lex_go_string(bytes, i),
        SymbolLang::JsTs => try_lex_quoted_pair(bytes, i),
        SymbolLang::Python => try_lex_python_string(bytes, i),
    }
}

fn try_lex_rust_string(bytes: &[u8], i: usize) -> Option<usize> {
    let prev_is_ident = i > 0 && is_ident_continue(bytes[i - 1]);
    let b = *bytes.get(i)?;
    if !prev_is_ident {
        if matches!(b, b'b' | b'c') && bytes.get(i + 1) == Some(&b'r') {
            if let Some(end) = try_lex_rust_raw_string(bytes, i + 2) {
                return Some(end);
            }
        }
        if b == b'r' {
            if let Some(end) = try_lex_rust_raw_string(bytes, i + 1) {
                return Some(end);
            }
        }
        if matches!(b, b'b' | b'c') && bytes.get(i + 1) == Some(&b'"') {
            return Some(scan_escaped_quote(bytes, i + 2, b'"'));
        }
        if b == b'b' && bytes.get(i + 1) == Some(&b'\'') {
            return Some(scan_escaped_quote(bytes, i + 2, b'\''));
        }
    }
    if b == b'"' {
        return Some(scan_escaped_quote(bytes, i + 1, b'"'));
    }
    if b == b'\'' {
        return try_lex_rust_char_literal(bytes, i);
    }
    None
}

fn try_lex_rust_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    let mut j = start;
    while bytes.get(j) == Some(&b'#') {
        j += 1;
    }
    if bytes.get(j) != Some(&b'"') {
        return None;
    }
    let hashes = j - start;
    let mut k = j + 1;
    while k < bytes.len() {
        if bytes[k] == b'"'
            && k + 1 + hashes <= bytes.len()
            && bytes[k + 1..k + 1 + hashes].iter().all(|c| *c == b'#')
        {
            return Some(k + 1 + hashes);
        }
        k += 1;
    }
    Some(bytes.len())
}

fn try_lex_rust_char_literal(bytes: &[u8], i: usize) -> Option<usize> {
    let next = *bytes.get(i + 1)?;
    if next == b'\\' {
        return Some(scan_escaped_quote(bytes, i + 1, b'\''));
    }
    let rest = bytes.get(i + 1..)?;
    let ch = std::str::from_utf8(rest)
        .ok()
        .and_then(|s| s.chars().next())?;
    if ch == '\'' {
        return None;
    }
    let close_idx = i + 1 + ch.len_utf8();
    if bytes.get(close_idx) == Some(&b'\'') {
        Some(close_idx + 1)
    } else {
        None
    }
}

fn try_lex_go_string(bytes: &[u8], i: usize) -> Option<usize> {
    let b = *bytes.get(i)?;
    if b == b'`' {
        let mut j = i + 1;
        while j < bytes.len() && bytes[j] != b'`' {
            j += 1;
        }
        return Some((j + 1).min(bytes.len()));
    }
    try_lex_quoted_pair(bytes, i)
}

fn try_lex_quoted_pair(bytes: &[u8], i: usize) -> Option<usize> {
    let b = *bytes.get(i)?;
    if b == b'"' || b == b'\'' {
        Some(scan_escaped_quote(bytes, i + 1, b))
    } else {
        None
    }
}

fn try_lex_python_string(bytes: &[u8], i: usize) -> Option<usize> {
    let b = *bytes.get(i)?;
    if b != b'"' && b != b'\'' {
        return None;
    }
    if bytes.get(i..i + 3) == Some(&[b, b, b]) {
        let mut j = i + 3;
        while j < bytes.len() {
            if bytes[j] == b'\\' {
                j = (j + 2).min(bytes.len());
                continue;
            }
            if bytes.get(j..j + 3) == Some(&[b, b, b]) {
                return Some(j + 3);
            }
            j += 1;
        }
        return Some(bytes.len());
    }
    Some(scan_escaped_quote(bytes, i + 1, b))
}

fn scan_escaped_quote(bytes: &[u8], mut i: usize, quote: u8) -> usize {
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == quote {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn scan_js_template_segment(bytes: &[u8], mut i: usize, stack: &mut Vec<usize>) -> usize {
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b'`' {
            return i + 1;
        }
        if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'{') {
            stack.push(0);
            return i + 2;
        }
        i += 1;
    }
    bytes.len()
}

fn significant_tokens(tokens: &[Token]) -> Vec<Token> {
    tokens
        .iter()
        .copied()
        .filter(|t| !matches!(t.kind, TokenKind::Whitespace | TokenKind::Comment))
        .collect()
}

fn find_matching_delim(
    text: &str,
    toks: &[Token],
    open_idx: usize,
    open: &str,
    close: &str,
) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, tok) in toks.iter().enumerate().skip(open_idx) {
        let s = tok.slice(text);
        if s == open {
            depth += 1;
        } else if s == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

fn skip_angle_group(text: &str, toks: &[Token], open_idx: usize) -> usize {
    if toks.get(open_idx).map(|t| t.slice(text)) != Some("<") {
        return open_idx;
    }
    let mut depth = 0usize;
    for (idx, tok) in toks.iter().enumerate().skip(open_idx) {
        let s = tok.slice(text);
        if s == "<" {
            depth += 1;
        } else if s == ">" && toks.get(idx.wrapping_sub(1)).map(|t| t.slice(text)) != Some("-") {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return idx + 1;
            }
        }
    }
    toks.len()
}

fn make_raw_symbol(
    lines: &LineIndex,
    name: String,
    qualified_name: String,
    start_byte: usize,
    end_byte: usize,
) -> RawSymbol {
    let (start_line, end_line) = lines.span_lines(start_byte, end_byte);
    RawSymbol {
        name,
        qualified_name,
        start_line,
        end_line,
        start_byte,
        end_byte,
    }
}

// ---------------------------------------------------------------------------
// Rust extractor
// ---------------------------------------------------------------------------

fn extract_rust(text: &str, lines: &LineIndex) -> Vec<RawSymbol> {
    let toks = significant_tokens(&lex(SymbolLang::Rust, text));
    let mut out = Vec::new();
    scan_rust_scope(text, lines, &toks, 0, toks.len(), None, &mut out);
    out
}

fn scan_rust_scope(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    start: usize,
    end: usize,
    impl_type: Option<&str>,
    out: &mut Vec<RawSymbol>,
) {
    let mut i = start;
    while i < end {
        let head = toks[i].slice(text);
        if head == "#" && toks.get(i + 1).map(|t| t.slice(text)) == Some("[") {
            i = find_matching_delim(text, toks, i + 1, "[", "]").map_or(end, |close| close + 1);
            continue;
        }
        let item_start_idx = i;
        let Some((kw_idx, kw)) = parse_rust_item_prefix(text, toks, i, end) else {
            i += 1;
            continue;
        };
        let item_start_byte = toks[item_start_idx].start;
        if kw == "impl" {
            i = handle_rust_impl(text, lines, toks, kw_idx, end, item_start_byte, out);
            continue;
        }
        if kw == "mod" {
            i = handle_rust_mod(text, lines, toks, kw_idx, end, out);
            continue;
        }
        i = handle_rust_named_item(
            text,
            lines,
            toks,
            kw_idx,
            kw,
            end,
            item_start_byte,
            impl_type,
            out,
        );
    }
}

fn parse_rust_item_prefix<'a>(
    text: &'a str,
    toks: &[Token],
    mut i: usize,
    end: usize,
) -> Option<(usize, &'a str)> {
    while i < end {
        let s = toks[i].slice(text);
        match s {
            "pub" => {
                i += 1;
                if toks.get(i).map(|t| t.slice(text)) == Some("(") {
                    i = find_matching_delim(text, toks, i, "(", ")").map_or(end, |c| c + 1);
                }
            }
            "default" | "async" | "unsafe" => i += 1,
            "const" => {
                let next_s = toks.get(i + 1).map(|t| t.slice(text));
                if matches!(next_s, Some("fn" | "unsafe" | "async")) {
                    i += 1;
                } else {
                    return Some((i, "const"));
                }
            }
            "extern" => {
                i += 1;
                if toks.get(i).is_some_and(|t| t.kind == TokenKind::StringLit) {
                    i += 1;
                }
                if toks.get(i).map(|t| t.slice(text)) == Some("{") {
                    return None;
                }
            }
            "fn" | "struct" | "enum" | "trait" | "static" | "type" | "impl" | "mod" => {
                return Some((i, s));
            }
            _ => return None,
        }
    }
    None
}

fn handle_rust_mod(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    kw_idx: usize,
    end: usize,
    out: &mut Vec<RawSymbol>,
) -> usize {
    let Some(term_idx) = find_rust_item_terminator(text, toks, kw_idx + 1, end, false) else {
        return end;
    };
    if toks[term_idx].slice(text) == "{" {
        if let Some(close_idx) = find_matching_delim(text, toks, term_idx, "{", "}") {
            scan_rust_scope(text, lines, toks, term_idx + 1, close_idx, None, out);
            return close_idx + 1;
        }
        return end;
    }
    term_idx + 1
}

fn handle_rust_impl(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    kw_idx: usize,
    end: usize,
    item_start_byte: usize,
    out: &mut Vec<RawSymbol>,
) -> usize {
    let Some(open_idx) = find_rust_item_terminator(text, toks, kw_idx + 1, end, false) else {
        return end;
    };
    if toks[open_idx].slice(text) != "{" {
        return open_idx + 1;
    }
    let Some(close_idx) = find_matching_delim(text, toks, open_idx, "{", "}") else {
        return end;
    };
    let target_name = parse_rust_impl_target(text, toks, kw_idx + 1, open_idx);
    let label = format!("impl {target_name}");
    out.push(make_raw_symbol(
        lines,
        label.clone(),
        label,
        item_start_byte,
        toks[close_idx].end,
    ));
    let impl_scope = (!target_name.is_empty()).then_some(target_name.as_str());
    scan_rust_scope(text, lines, toks, open_idx + 1, close_idx, impl_scope, out);
    close_idx + 1
}

fn parse_rust_impl_target(text: &str, toks: &[Token], mut i: usize, open_idx: usize) -> String {
    if i < open_idx && toks[i].slice(text) == "<" {
        i = skip_angle_group(text, toks, i).min(open_idx);
    }
    let mut header_end = open_idx;
    let mut for_idx = None;
    let mut angle = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    for (idx, tok) in toks.iter().enumerate().take(open_idx).skip(i) {
        match tok.slice(text) {
            "<" => angle += 1,
            ">" if toks.get(idx.wrapping_sub(1)).map(|t| t.slice(text)) != Some("-") => {
                angle = angle.saturating_sub(1);
            }
            "(" => paren += 1,
            ")" => paren = paren.saturating_sub(1),
            "[" => bracket += 1,
            "]" => bracket = bracket.saturating_sub(1),
            "for" if angle == 0 && paren == 0 && bracket == 0 => for_idx = Some(idx),
            "where" if angle == 0 && paren == 0 && bracket == 0 => {
                header_end = idx;
                break;
            }
            _ => {}
        }
    }
    let target_start = for_idx.map_or(i, |idx| idx + 1);
    let mut segments = String::new();
    let mut j = target_start;
    while j < header_end {
        let s = toks[j].slice(text);
        if s == "<" {
            j = skip_angle_group(text, toks, j).min(header_end);
            continue;
        }
        if toks[j].kind == TokenKind::Ident || s == ":" {
            segments.push_str(s);
        }
        j += 1;
    }
    segments
}

#[allow(clippy::too_many_arguments)]
fn handle_rust_named_item(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    kw_idx: usize,
    kw: &str,
    end: usize,
    item_start_byte: usize,
    impl_type: Option<&str>,
    out: &mut Vec<RawSymbol>,
) -> usize {
    let mut name_idx = kw_idx + 1;
    if kw == "static" && toks.get(name_idx).map(|t| t.slice(text)) == Some("mut") {
        name_idx += 1;
    }
    let Some(name_tok) = toks.get(name_idx).filter(|t| t.kind == TokenKind::Ident) else {
        return kw_idx + 1;
    };
    let name = name_tok.slice(text).to_owned();
    let is_value_item = matches!(kw, "const" | "static" | "type");
    let Some(term_idx) = find_rust_item_terminator(text, toks, name_idx + 1, end, is_value_item)
    else {
        return end;
    };
    let (end_idx, next_idx) = if toks[term_idx].slice(text) == "{" {
        let Some(close_idx) = find_matching_delim(text, toks, term_idx, "{", "}") else {
            return end;
        };
        (close_idx, close_idx + 1)
    } else {
        (term_idx, term_idx + 1)
    };
    let qualified_name = match impl_type {
        Some(ty) => format!("{ty}::{name}"),
        None => name.clone(),
    };
    out.push(make_raw_symbol(
        lines,
        name,
        qualified_name,
        item_start_byte,
        toks[end_idx].end,
    ));
    next_idx
}

fn find_rust_item_terminator(
    text: &str,
    toks: &[Token],
    start: usize,
    end: usize,
    wait_for_semi_after_eq: bool,
) -> Option<usize> {
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut angle = 0usize;
    let mut brace = 0usize;
    let mut saw_eq = false;
    for (idx, tok) in toks.iter().enumerate().take(end).skip(start) {
        let s = tok.slice(text);
        match s {
            "(" => paren += 1,
            ")" => paren = paren.saturating_sub(1),
            "[" => bracket += 1,
            "]" => bracket = bracket.saturating_sub(1),
            "<" if paren == 0 && bracket == 0 && brace == 0 && !saw_eq => angle += 1,
            ">" if paren == 0
                && bracket == 0
                && brace == 0
                && !saw_eq
                && toks.get(idx.wrapping_sub(1)).map(|t| t.slice(text)) != Some("-") =>
            {
                angle = angle.saturating_sub(1);
            }
            "=" if wait_for_semi_after_eq
                && paren == 0
                && bracket == 0
                && angle == 0
                && brace == 0 =>
            {
                saw_eq = true;
            }
            "{" if paren == 0 && bracket == 0 && angle == 0 => {
                if wait_for_semi_after_eq && saw_eq {
                    brace += 1;
                } else {
                    return Some(idx);
                }
            }
            "}" if wait_for_semi_after_eq && saw_eq && brace > 0 => {
                brace -= 1;
            }
            ";" if paren == 0 && bracket == 0 && angle == 0 && brace == 0 => return Some(idx),
            _ => {}
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Go extractor
// ---------------------------------------------------------------------------

fn extract_go(text: &str, lines: &LineIndex) -> Vec<RawSymbol> {
    let toks = significant_tokens(&lex(SymbolLang::Go, text));
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < toks.len() {
        let kw = toks[i].slice(text);
        match kw {
            "func" => i = handle_go_func(text, lines, &toks, i, &mut out),
            "type" => i = handle_go_group_or_single(text, lines, &toks, i, true, &mut out),
            "const" | "var" => {
                i = handle_go_group_or_single(text, lines, &toks, i, false, &mut out);
            }
            "{" => {
                i = find_matching_delim(text, &toks, i, "{", "}").map_or(toks.len(), |c| c + 1);
            }
            _ => i += 1,
        }
    }
    out
}

fn handle_go_func(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    kw_idx: usize,
    out: &mut Vec<RawSymbol>,
) -> usize {
    let start_byte = toks[kw_idx].start;
    let mut idx = kw_idx + 1;
    let mut receiver: Option<String> = None;
    if toks.get(idx).map(|t| t.slice(text)) == Some("(") {
        let Some(close_recv) = find_matching_delim(text, toks, idx, "(", ")") else {
            return toks.len();
        };
        receiver = parse_go_receiver_type(text, toks, idx + 1, close_recv);
        idx = close_recv + 1;
    }
    let Some(name_tok) = toks.get(idx).filter(|t| t.kind == TokenKind::Ident) else {
        return idx;
    };
    let name = name_tok.slice(text).to_owned();
    let qualified_name = match receiver {
        Some(recv) => format!("{recv}.{name}"),
        None => name.clone(),
    };
    let end_idx = find_go_decl_end(text, lines, toks, idx + 1, true);
    out.push(make_raw_symbol(
        lines,
        name,
        qualified_name,
        start_byte,
        toks[end_idx].end,
    ));
    end_idx + 1
}

fn parse_go_receiver_type(text: &str, toks: &[Token], start: usize, end: usize) -> Option<String> {
    let mut i = start;
    let mut last_ident: Option<String> = None;
    while i < end {
        let s = toks[i].slice(text);
        if s == "[" {
            i = find_matching_delim(text, toks, i, "[", "]").map_or(end, |c| c + 1);
            continue;
        }
        if toks[i].kind == TokenKind::Ident {
            last_ident = Some(s.to_owned());
        }
        i += 1;
    }
    last_ident
}

fn handle_go_group_or_single(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    kw_idx: usize,
    is_type: bool,
    out: &mut Vec<RawSymbol>,
) -> usize {
    if toks.get(kw_idx + 1).map(|t| t.slice(text)) == Some("(") {
        let Some(close_idx) = find_matching_delim(text, toks, kw_idx + 1, "(", ")") else {
            return toks.len();
        };
        let mut i = kw_idx + 2;
        while i < close_idx {
            if toks[i].kind == TokenKind::Ident {
                let name = toks[i].slice(text).to_owned();
                let spec_start = toks[i].start;
                let spec_end = find_go_spec_end(text, lines, toks, i, close_idx, is_type);
                out.push(make_raw_symbol(
                    lines,
                    name.clone(),
                    name,
                    spec_start,
                    toks[spec_end].end,
                ));
                i = spec_end + 1;
            } else {
                i += 1;
            }
        }
        return close_idx + 1;
    }
    let Some(name_tok) = toks.get(kw_idx + 1).filter(|t| t.kind == TokenKind::Ident) else {
        return kw_idx + 1;
    };
    let name = name_tok.slice(text).to_owned();
    let end_idx = find_go_decl_end(text, lines, toks, kw_idx + 2, is_type);
    out.push(make_raw_symbol(
        lines,
        name.clone(),
        name,
        toks[kw_idx].start,
        toks[end_idx].end,
    ));
    end_idx + 1
}

fn find_go_decl_end(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    start: usize,
    stop_at_body_brace: bool,
) -> usize {
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut prev_line = toks
        .get(start.saturating_sub(1))
        .map_or(1, |t| lines.line_of(t.end));
    for (idx, tok) in toks.iter().enumerate().skip(start) {
        let s = tok.slice(text);
        let cur_line = lines.line_of(tok.start);
        if paren == 0 && bracket == 0 && brace == 0 && cur_line > prev_line {
            let prev_s = toks[idx - 1].slice(text);
            if !matches!(
                prev_s,
                "=" | "," | "+" | "-" | "*" | "/" | "&&" | "||" | "(" | "[" | "{"
            ) && s != "{"
            {
                return idx - 1;
            }
        }
        match s {
            "(" => paren += 1,
            ")" => paren = paren.saturating_sub(1),
            "[" => bracket += 1,
            "]" => bracket = bracket.saturating_sub(1),
            "{" => {
                if stop_at_body_brace && paren == 0 && bracket == 0 && brace == 0 {
                    return find_matching_delim(text, toks, idx, "{", "}")
                        .unwrap_or(toks.len() - 1);
                }
                brace += 1;
            }
            "}" if brace > 0 => brace -= 1,
            ";" if paren == 0 && bracket == 0 && brace == 0 => return idx,
            _ => {}
        }
        prev_line = lines.line_of(tok.end.saturating_sub(1).max(tok.start));
    }
    toks.len().saturating_sub(1).max(start.saturating_sub(1))
}

fn find_go_spec_end(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    start: usize,
    limit: usize,
    is_type: bool,
) -> usize {
    let slice = &toks[..limit];
    find_go_decl_end(text, lines, slice, start + 1, is_type).min(limit.saturating_sub(1))
}

// ---------------------------------------------------------------------------
// JS/TS extractor
// ---------------------------------------------------------------------------

fn extract_jsts(text: &str, lines: &LineIndex) -> Vec<RawSymbol> {
    let toks = significant_tokens(&lex(SymbolLang::JsTs, text));
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < toks.len() {
        let item_start = i;
        let Some((kw_idx, kw)) = parse_jsts_prefix(text, &toks, i) else {
            if toks[i].slice(text) == "{" {
                i = find_matching_delim(text, &toks, i, "{", "}").map_or(toks.len(), |c| c + 1);
            } else {
                i += 1;
            }
            continue;
        };
        let start_byte = toks[item_start].start;
        match kw {
            "function" => {
                i = handle_jsts_function(text, lines, &toks, kw_idx, start_byte, &mut out);
            }
            "class" => i = handle_jsts_class(text, lines, &toks, kw_idx, start_byte, &mut out),
            "interface" => {
                i = handle_jsts_braced_decl(text, lines, &toks, kw_idx, start_byte, &mut out);
            }
            "type" => i = handle_jsts_type_alias(text, lines, &toks, kw_idx, start_byte, &mut out),
            "const" | "let" | "var" => {
                i = handle_jsts_var_fn(text, lines, &toks, kw_idx, start_byte, &mut out);
            }
            _ => i += 1,
        }
    }
    out
}

fn parse_jsts_prefix<'a>(text: &'a str, toks: &[Token], mut i: usize) -> Option<(usize, &'a str)> {
    while i < toks.len() {
        let s = toks[i].slice(text);
        match s {
            "export" | "default" | "declare" | "abstract" | "async" => i += 1,
            "function" | "class" | "interface" | "type" | "const" | "let" | "var" => {
                return Some((i, s));
            }
            _ => return None,
        }
    }
    None
}

fn handle_jsts_function(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    kw_idx: usize,
    start_byte: usize,
    out: &mut Vec<RawSymbol>,
) -> usize {
    let mut name_idx = kw_idx + 1;
    if toks.get(name_idx).map(|t| t.slice(text)) == Some("*") {
        name_idx += 1;
    }
    let Some(name_tok) = toks.get(name_idx).filter(|t| t.kind == TokenKind::Ident) else {
        return kw_idx + 1;
    };
    let name = name_tok.slice(text).to_owned();
    let Some(term_idx) = find_rust_item_terminator(text, toks, name_idx + 1, toks.len(), false)
    else {
        return toks.len();
    };
    let (end_idx, next_idx) = if toks[term_idx].slice(text) == "{" {
        let Some(close_idx) = find_matching_delim(text, toks, term_idx, "{", "}") else {
            return toks.len();
        };
        (close_idx, close_idx + 1)
    } else {
        (term_idx, term_idx + 1)
    };
    out.push(make_raw_symbol(
        lines,
        name.clone(),
        name,
        start_byte,
        toks[end_idx].end,
    ));
    next_idx
}

fn handle_jsts_braced_decl(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    kw_idx: usize,
    start_byte: usize,
    out: &mut Vec<RawSymbol>,
) -> usize {
    let Some(name_tok) = toks.get(kw_idx + 1).filter(|t| t.kind == TokenKind::Ident) else {
        return kw_idx + 1;
    };
    let name = name_tok.slice(text).to_owned();
    let Some(open_idx) = find_rust_item_terminator(text, toks, kw_idx + 2, toks.len(), false)
    else {
        return toks.len();
    };
    if toks[open_idx].slice(text) != "{" {
        return open_idx + 1;
    }
    let Some(close_idx) = find_matching_delim(text, toks, open_idx, "{", "}") else {
        return toks.len();
    };
    out.push(make_raw_symbol(
        lines,
        name.clone(),
        name,
        start_byte,
        toks[close_idx].end,
    ));
    close_idx + 1
}

fn handle_jsts_class(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    kw_idx: usize,
    start_byte: usize,
    out: &mut Vec<RawSymbol>,
) -> usize {
    let Some(name_tok) = toks.get(kw_idx + 1).filter(|t| t.kind == TokenKind::Ident) else {
        return kw_idx + 1;
    };
    let class_name = name_tok.slice(text).to_owned();
    let Some(open_idx) = find_rust_item_terminator(text, toks, kw_idx + 2, toks.len(), false)
    else {
        return toks.len();
    };
    if toks[open_idx].slice(text) != "{" {
        return open_idx + 1;
    }
    let Some(close_idx) = find_matching_delim(text, toks, open_idx, "{", "}") else {
        return toks.len();
    };
    out.push(make_raw_symbol(
        lines,
        class_name.clone(),
        class_name.clone(),
        start_byte,
        toks[close_idx].end,
    ));
    scan_jsts_class_members(text, lines, toks, open_idx + 1, close_idx, &class_name, out);
    close_idx + 1
}

fn scan_jsts_class_members(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    start: usize,
    end: usize,
    class_name: &str,
    out: &mut Vec<RawSymbol>,
) {
    let mut i = start;
    while i < end {
        let member_start = i;
        while i < end
            && matches!(
                toks[i].slice(text),
                "public"
                    | "private"
                    | "protected"
                    | "static"
                    | "readonly"
                    | "override"
                    | "abstract"
                    | "async"
                    | "get"
                    | "set"
                    | "*"
            )
        {
            i += 1;
        }
        let Some(name_tok) = toks
            .get(i)
            .filter(|t| t.kind == TokenKind::Ident && i < end)
        else {
            i = i.max(member_start) + 1;
            continue;
        };
        let member_name = name_tok.slice(text).to_owned();
        let after_name = skip_angle_group(text, toks, i + 1).min(end);
        if toks.get(after_name).map(|t| t.slice(text)) == Some("(") {
            let Some(close_paren) = find_matching_delim(text, toks, after_name, "(", ")") else {
                break;
            };
            let Some(term_idx) = find_rust_item_terminator(text, toks, close_paren + 1, end, false)
            else {
                break;
            };
            let (end_idx, next_idx) = if toks[term_idx].slice(text) == "{" {
                let Some(close_brace) = find_matching_delim(text, toks, term_idx, "{", "}") else {
                    break;
                };
                (close_brace, close_brace + 1)
            } else {
                (term_idx, term_idx + 1)
            };
            out.push(make_raw_symbol(
                lines,
                member_name.clone(),
                format!("{class_name}.{member_name}"),
                toks[member_start].start,
                toks[end_idx].end,
            ));
            i = next_idx;
            continue;
        }
        if toks.get(after_name).map(|t| t.slice(text)) == Some("=") {
            if let Some(end_idx) = is_jsts_function_rhs(text, lines, toks, after_name + 1, end) {
                out.push(make_raw_symbol(
                    lines,
                    member_name.clone(),
                    format!("{class_name}.{member_name}"),
                    toks[member_start].start,
                    toks[end_idx].end,
                ));
                i = end_idx + 1;
                continue;
            }
        }
        i += 1;
    }
}

fn handle_jsts_type_alias(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    kw_idx: usize,
    start_byte: usize,
    out: &mut Vec<RawSymbol>,
) -> usize {
    let Some(name_tok) = toks.get(kw_idx + 1).filter(|t| t.kind == TokenKind::Ident) else {
        return kw_idx + 1;
    };
    let name = name_tok.slice(text).to_owned();
    let mut i = skip_angle_group(text, toks, kw_idx + 2);
    if toks.get(i).map(|t| t.slice(text)) != Some("=") {
        return kw_idx + 1;
    }
    i += 1;
    let end_idx = find_jsts_stmt_end(text, lines, toks, i, toks.len());
    out.push(make_raw_symbol(
        lines,
        name.clone(),
        name,
        start_byte,
        toks[end_idx].end,
    ));
    end_idx + 1
}

fn handle_jsts_var_fn(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    kw_idx: usize,
    start_byte: usize,
    out: &mut Vec<RawSymbol>,
) -> usize {
    let Some(name_tok) = toks.get(kw_idx + 1).filter(|t| t.kind == TokenKind::Ident) else {
        return kw_idx + 1;
    };
    let name = name_tok.slice(text).to_owned();
    let mut i = kw_idx + 2;
    if toks.get(i).map(|t| t.slice(text)) == Some(":") {
        i = skip_jsts_type_annotation(text, toks, i + 1);
    }
    if toks.get(i).map(|t| t.slice(text)) != Some("=") {
        return kw_idx + 1;
    }
    if let Some(end_idx) = is_jsts_function_rhs(text, lines, toks, i + 1, toks.len()) {
        out.push(make_raw_symbol(
            lines,
            name.clone(),
            name,
            start_byte,
            toks[end_idx].end,
        ));
        return end_idx + 1;
    }
    kw_idx + 1
}

fn skip_jsts_type_annotation(text: &str, toks: &[Token], start: usize) -> usize {
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut angle = 0usize;
    for (idx, tok) in toks.iter().enumerate().skip(start) {
        let s = tok.slice(text);
        match s {
            "(" => paren += 1,
            ")" => paren = paren.saturating_sub(1),
            "[" => bracket += 1,
            "]" => bracket = bracket.saturating_sub(1),
            "{" => brace += 1,
            "}" => brace = brace.saturating_sub(1),
            "<" => angle += 1,
            ">" => angle = angle.saturating_sub(1),
            "=" | ";" if paren == 0 && bracket == 0 && brace == 0 && angle == 0 => return idx,
            _ => {}
        }
    }
    toks.len()
}

fn is_jsts_function_rhs(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    mut i: usize,
    limit: usize,
) -> Option<usize> {
    if i >= limit {
        return None;
    }
    if toks[i].slice(text) == "async" {
        i += 1;
    }
    if i >= limit {
        return None;
    }
    if toks[i].slice(text) == "function" {
        let open = find_rust_item_terminator(text, toks, i + 1, limit, false)?;
        return if toks[open].slice(text) == "{" {
            let close = find_matching_delim(text, toks, open, "{", "}")?;
            let after =
                if toks.get(close + 1).map(|t| t.slice(text)) == Some(";") && close + 1 < limit {
                    close + 1
                } else {
                    close
                };
            Some(after)
        } else {
            Some(open)
        };
    }
    if toks[i].slice(text) == "<" {
        i = skip_angle_group(text, toks, i).min(limit);
    }
    let body_start = if toks.get(i).map(|t| t.slice(text)) == Some("(") {
        let close_paren = find_matching_delim(text, toks, i, "(", ")")?;
        let mut after_paren = close_paren + 1;
        if toks.get(after_paren).map(|t| t.slice(text)) == Some(":") {
            let mut paren = 0usize;
            let mut bracket = 0usize;
            let mut brace = 0usize;
            let mut angle = 0usize;
            while after_paren < limit {
                let s = toks[after_paren].slice(text);
                let top = paren == 0 && bracket == 0 && brace == 0 && angle == 0;
                if s == "=>" && top {
                    break;
                }
                if s == ";" && top {
                    return None;
                }
                match s {
                    "(" => paren += 1,
                    ")" => paren = paren.saturating_sub(1),
                    "[" => bracket += 1,
                    "]" => bracket = bracket.saturating_sub(1),
                    "{" => brace += 1,
                    "}" => brace = brace.saturating_sub(1),
                    "<" => angle += 1,
                    ">" => angle = angle.saturating_sub(1),
                    _ => {}
                }
                after_paren += 1;
            }
        }
        if toks.get(after_paren).map(|t| t.slice(text)) != Some("=>") || after_paren >= limit {
            return None;
        }
        after_paren + 1
    } else if toks.get(i).is_some_and(|t| t.kind == TokenKind::Ident)
        && toks.get(i + 1).map(|t| t.slice(text)) == Some("=>")
        && i + 1 < limit
    {
        i + 2
    } else {
        return None;
    };
    if toks.get(body_start).map(|t| t.slice(text)) == Some("{") {
        let close = find_matching_delim(text, toks, body_start, "{", "}")?;
        let after = if toks.get(close + 1).map(|t| t.slice(text)) == Some(";") && close + 1 < limit
        {
            close + 1
        } else {
            close
        };
        Some(after)
    } else {
        Some(find_jsts_stmt_end(text, lines, toks, body_start, limit))
    }
}

fn find_jsts_stmt_end(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    start: usize,
    limit: usize,
) -> usize {
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut prev_line = toks
        .get(start.saturating_sub(1))
        .map_or(1, |t| lines.line_of(t.end));
    for (idx, tok) in toks.iter().enumerate().take(limit).skip(start) {
        let s = tok.slice(text);
        let cur_line = lines.line_of(tok.start);
        if paren == 0 && bracket == 0 && brace == 0 && cur_line > prev_line && idx > start {
            let prev_s = toks[idx - 1].slice(text);
            let continued_prev =
                matches!(prev_s, "=" | "|" | "&" | "?" | ":" | "," | "+" | "-" | "=>");
            let continued_curr = matches!(s, "|" | "&" | "?" | ":" | ".");
            if !continued_prev && !continued_curr {
                return idx - 1;
            }
        }
        match s {
            "(" => paren += 1,
            ")" => paren = paren.saturating_sub(1),
            "[" => bracket += 1,
            "]" => bracket = bracket.saturating_sub(1),
            "{" => brace += 1,
            "}" => brace = brace.saturating_sub(1),
            ";" if paren == 0 && bracket == 0 && brace == 0 => return idx,
            _ => {}
        }
        prev_line = lines.line_of(tok.end.saturating_sub(1).max(tok.start));
    }
    limit.saturating_sub(1).max(start.saturating_sub(1))
}

// ---------------------------------------------------------------------------
// Python extractor
// ---------------------------------------------------------------------------

struct PyLine {
    start_byte: usize,
    end_byte: usize,
    indent: usize,
    first_tokens: Vec<String>,
    is_blank_or_comment: bool,
    continues_string: bool,
    paren_delta: isize,
}

fn extract_python(text: &str, lines: &LineIndex) -> Vec<RawSymbol> {
    let toks = lex(SymbolLang::Python, text);
    let py_lines = build_python_lines(text, &toks);
    let mut out = Vec::new();
    let mut class_stack: Vec<(usize, String)> = Vec::new();
    let mut paren_depth = 0isize;

    for (idx, line) in py_lines.iter().enumerate() {
        let at_top_expr = paren_depth <= 0;
        paren_depth = (paren_depth + line.paren_delta).max(0);
        if !at_top_expr || line.is_blank_or_comment || line.continues_string {
            continue;
        }
        while class_stack
            .last()
            .is_some_and(|(cls_indent, _)| line.indent <= *cls_indent)
        {
            class_stack.pop();
        }
        let Some((is_class, name)) = parse_python_header(&line.first_tokens) else {
            continue;
        };
        let end_idx = find_python_block_end(&py_lines, idx);
        let start_byte = line.start_byte;
        let end_byte = py_lines[end_idx].end_byte;
        let qualified_name = if class_stack.is_empty() {
            name.clone()
        } else {
            let prefix: Vec<&str> = class_stack.iter().map(|(_, cls)| cls.as_str()).collect();
            format!("{}.{name}", prefix.join("."))
        };
        out.push(make_raw_symbol(
            lines,
            name.clone(),
            qualified_name,
            start_byte,
            end_byte,
        ));
        if is_class {
            class_stack.push((line.indent, name));
        }
    }
    out
}

fn build_python_lines(text: &str, toks: &[Token]) -> Vec<PyLine> {
    let mut line_bounds: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;
    for chunk in text.split('\n') {
        let end = cursor + chunk.len();
        line_bounds.push((cursor, end));
        cursor = end + 1;
    }

    let mut tok_idx = 0usize;
    let mut py_lines = Vec::with_capacity(line_bounds.len());
    for (start_byte, end_byte) in line_bounds {
        let raw_line = text.get(start_byte..end_byte).unwrap_or_default();
        let mut indent = 0usize;
        for b in raw_line.bytes() {
            match b {
                b' ' => indent += 1,
                b'\t' => indent = (indent / 8 + 1) * 8,
                _ => break,
            }
        }
        let mut first_tokens = Vec::new();
        let mut is_blank_or_comment = true;
        let mut continues_string = false;
        let mut paren_delta = 0isize;
        while tok_idx < toks.len() && toks[tok_idx].start < end_byte {
            let tok = toks[tok_idx];
            if tok.end <= start_byte {
                tok_idx += 1;
                continue;
            }
            if tok.start < start_byte {
                // Continuation of a multiline string literal started on an earlier line.
                if tok.kind == TokenKind::StringLit {
                    is_blank_or_comment = false;
                    continues_string = true;
                }
                if tok.end <= end_byte {
                    tok_idx += 1;
                    continue;
                }
                break;
            }
            match tok.kind {
                TokenKind::Whitespace | TokenKind::Comment => {}
                _ => {
                    is_blank_or_comment = false;
                    let s = tok.slice(text);
                    if first_tokens.len() < 4 {
                        first_tokens.push(s.to_owned());
                    }
                    match s {
                        "(" | "[" | "{" => paren_delta += 1,
                        ")" | "]" | "}" => paren_delta -= 1,
                        _ => {}
                    }
                }
            }
            if tok.end <= end_byte {
                tok_idx += 1;
            } else {
                break;
            }
        }
        py_lines.push(PyLine {
            start_byte,
            end_byte,
            indent,
            first_tokens,
            is_blank_or_comment,
            continues_string,
            paren_delta,
        });
    }
    py_lines
}

fn parse_python_header(tokens: &[String]) -> Option<(bool, String)> {
    match tokens {
        [kw, name, ..] if kw == "def" => Some((false, name.clone())),
        [async_kw, def_kw, name, ..] if async_kw == "async" && def_kw == "def" => {
            Some((false, name.clone()))
        }
        [kw, name, ..] if kw == "class" => Some((true, name.clone())),
        _ => None,
    }
}

fn find_python_block_end(py_lines: &[PyLine], header_idx: usize) -> usize {
    let base_indent = py_lines[header_idx].indent;
    let mut last_content = header_idx;
    let mut paren_depth = py_lines[header_idx].paren_delta.max(0);
    for (idx, line) in py_lines.iter().enumerate().skip(header_idx + 1) {
        if line.is_blank_or_comment {
            continue;
        }
        if line.continues_string {
            paren_depth = (paren_depth + line.paren_delta).max(0);
            last_content = idx;
            continue;
        }
        if paren_depth <= 0 && line.indent <= base_indent {
            break;
        }
        paren_depth = (paren_depth + line.paren_delta).max(0);
        last_content = idx;
    }
    last_content
}
