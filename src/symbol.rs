#![forbid(unsafe_code)]
//! Pure-Rust lexer-aware symbol anchoring (`--symbol`).
//!
//! Note on compatibility: `v0.2.0` reads legacy `v0.1.x` notes unchanged, while
//! team-shared notes containing `[sources.symbol]` require `v0.2.0+` because
//! `v0.1.3` deserializes `Source` with `#[serde(deny_unknown_fields)]`.

use std::ffi::OsStr;
use std::path::Path;

use crate::secrets::sanitize_or_redact_secret;
use crate::section::{normalize_line_endings, sha256_normalized};

/// Maximum nesting depth permitted by symbol extractors (fail closed above this).
pub const MAX_NESTING_DEPTH: usize = 128;

/// Maximum cumulative raw symbol bytes copied by [`list_symbols`] (32 MiB).
const MAX_LIST_BODY_BYTES: usize = 32 * 1024 * 1024;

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

    #[error("symbol parse limit exceeded: {0}")]
    ParseLimitExceeded(String),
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
/// and only ASCII bytes in `[A-Za-z0-9_.:<>-$#]`.
///
/// # Errors
///
/// Returns [`SymbolError::InvalidName`] (with secret-shaped input redacted) if
/// the name violates any rule.
pub fn validate_symbol_name(raw: &str) -> Result<(), SymbolError> {
    let valid_len = !raw.is_empty() && raw.len() <= 128;
    let valid_lead = !raw.starts_with('-');
    let valid_chars = raw.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'_' | b'.' | b':' | b'<' | b'>' | b'-' | b'$' | b'#')
    });
    if !valid_len || !valid_lead || !valid_chars {
        return Err(SymbolError::InvalidName(redact_symbol(raw)));
    }
    Ok(())
}

/// Detect the supported [`SymbolLang`] from a file path or extension string.
///
/// `.jsx` and `.tsx` are intentionally rejected so JSX text cannot cause false
/// `Valid` or false `NotFound` results.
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
        "ts" | "js" | "mjs" | "cjs" => Ok(SymbolLang::JsTs),
        "py" => Ok(SymbolLang::Python),
        _ => Err(SymbolError::UnsupportedLanguage(redact_path(path_or_ext))),
    }
}

/// Normalize a symbol body for semantics-preserving, formatting-tolerant hashing.
///
/// Never strips commas in any language:
/// - **Rust:** strips comments and collapses whitespace runs outside strings
///   and char literals to a single ASCII space.
/// - **Python:** strips `#` comments, drops blank/comment-only lines, trims
///   trailing horizontal whitespace, collapses internal horizontal whitespace
///   after indentation, and preserves exact leading indentation and `\n`.
/// - **Go and JS/TS:** strips comments (replacing multiline block comments with
///   `\n`), drops blank/comment-only lines, trims leading/trailing horizontal
///   whitespace per line, collapses internal horizontal whitespace, and
///   preserves `\n` line boundaries for ASI semantics.
#[must_use]
pub fn normalize_symbol_body(lang: SymbolLang, raw: &str) -> String {
    let normalized = normalize_line_endings(raw);
    match lang {
        SymbolLang::Rust => normalize_rust(&normalized),
        SymbolLang::Python => normalize_line_preserving(lang, &normalized, true),
        SymbolLang::Go | SymbolLang::JsTs => normalize_line_preserving(lang, &normalized, false),
    }
}

fn normalize_rust(text: &str) -> String {
    let tokens = lex(SymbolLang::Rust, text);
    let mut out = String::with_capacity(text.len());
    let mut ws_pending = false;
    for tok in tokens {
        match tok.kind {
            TokenKind::Whitespace | TokenKind::Comment => ws_pending = true,
            _ => {
                if !out.is_empty() && ws_pending {
                    out.push(' ');
                }
                out.push_str(tok.slice(text));
                ws_pending = false;
            }
        }
    }
    out
}

fn normalize_line_preserving(lang: SymbolLang, text: &str, keep_indent: bool) -> String {
    let tokens = lex(lang, text);
    let mut out = String::with_capacity(text.len());
    let mut state = LineNormState::default();

    for tok in tokens {
        let slice = tok.slice(text);
        match tok.kind {
            TokenKind::Comment => {
                if slice.contains('\n') {
                    state.flush(&mut out, keep_indent);
                } else if state.has_code {
                    state.pending_hws = true;
                }
            }
            TokenKind::Whitespace => {
                for (seg_idx, seg) in slice.split('\n').enumerate() {
                    if seg_idx > 0 {
                        state.flush(&mut out, keep_indent);
                    }
                    if !seg.is_empty() {
                        if state.at_line_start {
                            if keep_indent {
                                state.indent.push_str(seg);
                            }
                        } else if state.has_code {
                            state.pending_hws = true;
                        }
                    }
                }
            }
            _ => {
                if state.has_code && state.pending_hws {
                    state.buf.push(' ');
                }
                state.buf.push_str(slice);
                state.at_line_start = false;
                state.has_code = true;
                state.pending_hws = false;
            }
        }
    }
    state.flush(&mut out, keep_indent);
    out
}

struct LineNormState {
    at_line_start: bool,
    has_code: bool,
    pending_hws: bool,
    indent: String,
    buf: String,
}

impl Default for LineNormState {
    fn default() -> Self {
        Self {
            at_line_start: true,
            has_code: false,
            pending_hws: false,
            indent: String::new(),
            buf: String::new(),
        }
    }
}

impl LineNormState {
    fn flush(&mut self, out: &mut String, keep_indent: bool) {
        if self.has_code {
            if !out.is_empty() {
                out.push('\n');
            }
            if keep_indent {
                out.push_str(&self.indent);
            }
            out.push_str(self.buf.trim_end_matches([' ', '\t']));
        }
        self.at_line_start = true;
        self.has_code = false;
        self.pending_hws = false;
        self.indent.clear();
        self.buf.clear();
    }
}

/// Extract all top-level and member symbols supported for `path_or_ext`.
///
/// # Errors
///
/// Returns [`SymbolError::UnsupportedLanguage`] or
/// [`SymbolError::ParseLimitExceeded`].
pub fn list_symbols(
    path_or_ext: &str,
    source_text: &str,
) -> Result<Vec<SymbolExtraction>, SymbolError> {
    let lang = detect_language(path_or_ext)?;
    let normalized = normalize_line_endings(source_text);
    let raw_items = scan_raw_symbols(lang, &normalized)?;
    let mut total_bytes = 0usize;
    let mut out = Vec::with_capacity(raw_items.len());
    for item in raw_items {
        let body_len = item.end_byte.saturating_sub(item.start_byte);
        total_bytes = total_bytes.saturating_add(body_len);
        if total_bytes > MAX_LIST_BODY_BYTES {
            return Err(SymbolError::ParseLimitExceeded(
                "cumulative extracted symbol bodies exceed 32 MiB".to_owned(),
            ));
        }
        out.push(finalize_extraction(lang, &normalized, item));
    }
    Ok(out)
}

/// Extract a single symbol matching `query` (exact `qualified_name` preferred,
/// falling back to unique bare `name`).
///
/// Finalizes (copies and hashes) only the single matched symbol.
///
/// # Errors
///
/// Returns [`SymbolError::InvalidName`], [`SymbolError::UnsupportedLanguage`],
/// [`SymbolError::NotFound`], [`SymbolError::Ambiguous`], or
/// [`SymbolError::ParseLimitExceeded`].
pub fn extract_symbol(
    path_or_ext: &str,
    source_text: &str,
    query: &str,
) -> Result<SymbolExtraction, SymbolError> {
    extract_symbol_impl(path_or_ext, source_text, query, true)
}

/// Extract a single symbol matching `qualified_name` exactly (no bare-name
/// fallback). Used during verification and `reverify` so deleting a top-level
/// symbol never silently resolves to an unrelated type's method with the same
/// bare name.
///
/// # Errors
///
/// Returns [`SymbolError::InvalidName`], [`SymbolError::UnsupportedLanguage`],
/// [`SymbolError::NotFound`], [`SymbolError::Ambiguous`], or
/// [`SymbolError::ParseLimitExceeded`].
pub fn extract_symbol_exact(
    path_or_ext: &str,
    source_text: &str,
    qualified_name: &str,
) -> Result<SymbolExtraction, SymbolError> {
    extract_symbol_impl(path_or_ext, source_text, qualified_name, false)
}

fn extract_symbol_impl(
    path_or_ext: &str,
    source_text: &str,
    query: &str,
    allow_bare_fallback: bool,
) -> Result<SymbolExtraction, SymbolError> {
    validate_symbol_name(query)?;
    let lang = detect_language(path_or_ext)?;
    let normalized = normalize_line_endings(source_text);
    let raw_items = scan_raw_symbols(lang, &normalized)?;

    let exact: Vec<&RawSymbol> = raw_items
        .iter()
        .filter(|sym| sym.qualified_name == query)
        .collect();
    if let Some(res) = resolve_raw_matches(lang, &normalized, query, exact) {
        return res;
    }

    if allow_bare_fallback {
        let bare: Vec<&RawSymbol> = raw_items.iter().filter(|sym| sym.name == query).collect();
        if let Some(res) = resolve_raw_matches(lang, &normalized, query, bare) {
            return res;
        }
    }

    Err(SymbolError::NotFound(redact_symbol(query)))
}

fn resolve_raw_matches(
    lang: SymbolLang,
    normalized: &str,
    query: &str,
    matches: Vec<&RawSymbol>,
) -> Option<Result<SymbolExtraction, SymbolError>> {
    match matches.len() {
        0 => None,
        1 => matches
            .into_iter()
            .next()
            .map(|sym| Ok(finalize_extraction(lang, normalized, sym.clone()))),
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

fn scan_raw_symbols(lang: SymbolLang, normalized: &str) -> Result<Vec<RawSymbol>, SymbolError> {
    let lines = LineIndex::new(normalized);
    match lang {
        SymbolLang::Rust => extract_rust(normalized, &lines),
        SymbolLang::Go => extract_go(normalized, &lines),
        SymbolLang::JsTs => extract_jsts(normalized, &lines),
        SymbolLang::Python => extract_python(normalized, &lines),
    }
}

#[derive(Clone)]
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

fn check_depth(depth: usize) -> Result<(), SymbolError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(SymbolError::ParseLimitExceeded(format!(
            "nesting depth exceeds {MAX_NESTING_DEPTH}"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Shared lexer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenKind {
    Ident,
    Punct,
    StringLit,
    RegexLit,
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

#[derive(Default)]
struct LexState {
    template_braces: Vec<usize>,
    fstring_stack: Vec<(u8, bool, usize)>,
}

fn lex(lang: SymbolLang, text: &str) -> Vec<Token> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut state = LexState::default();
    let mut i = 0usize;

    while i < bytes.len() {
        let start = i;
        let b = bytes[i];
        let (kind, end) = lex_one(lang, text, bytes, i, b, &tokens, &mut state);
        tokens.push(Token { kind, start, end });
        i = end.max(start + 1);
    }
    tokens
}

fn lex_one(
    lang: SymbolLang,
    text: &str,
    bytes: &[u8],
    i: usize,
    b: u8,
    tokens: &[Token],
    state: &mut LexState,
) -> (TokenKind, usize) {
    if b.is_ascii_whitespace() {
        let mut j = i + 1;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        return (TokenKind::Whitespace, j);
    }
    if let Some(comment) = try_lex_comment(lang, bytes, i) {
        return comment;
    }
    if lang == SymbolLang::JsTs {
        if let Some(end) = try_lex_js_template(bytes, i, b, &mut state.template_braces) {
            return (TokenKind::StringLit, end);
        }
        if b == b'/' && is_js_regex_start(text, tokens) {
            if let Some(end) = try_lex_js_regex(bytes, i) {
                return (TokenKind::RegexLit, end);
            }
        }
    }
    if lang == SymbolLang::Python {
        if let Some(end) = try_lex_python_fstring_brace(bytes, i, b, &mut state.fstring_stack) {
            return (TokenKind::StringLit, end);
        }
        if let Some(end) = try_lex_python_string_or_fstring(bytes, i, &mut state.fstring_stack) {
            return (TokenKind::StringLit, end);
        }
    } else if let Some(end) = try_lex_string(lang, text, bytes, i) {
        return (TokenKind::StringLit, end);
    }
    if lang == SymbolLang::Rust {
        if let Some(end) = try_lex_rust_raw_ident(bytes, i) {
            return (TokenKind::Ident, end);
        }
    }
    if is_ident_start(lang, b) {
        let mut j = i + 1;
        while j < bytes.len() && is_ident_continue(lang, bytes[j]) {
            j += 1;
        }
        return (TokenKind::Ident, j);
    }
    if b.is_ascii_digit() {
        let mut j = i + 1;
        while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
            j += 1;
        }
        return (TokenKind::Other, j);
    }
    if let Some(end) = try_lex_multi_punct(lang, bytes, i) {
        return (TokenKind::Punct, end);
    }
    let step = text
        .get(i..)
        .and_then(|s| s.chars().next())
        .map_or(1, char::len_utf8);
    let kind = if b.is_ascii_punctuation() {
        TokenKind::Punct
    } else {
        TokenKind::Other
    };
    (kind, i + step)
}

fn is_ident_start(lang: SymbolLang, b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || (lang == SymbolLang::JsTs && b == b'$')
}

fn is_ident_continue(lang: SymbolLang, b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || (lang == SymbolLang::JsTs && b == b'$')
}

fn try_lex_rust_raw_ident(bytes: &[u8], i: usize) -> Option<usize> {
    let prev_is_ident = i > 0 && is_ident_continue(SymbolLang::Rust, bytes[i - 1]);
    if prev_is_ident || bytes.get(i..i + 2) != Some(b"r#") {
        return None;
    }
    let first = *bytes.get(i + 2)?;
    if !is_ident_start(SymbolLang::Rust, first) {
        return None;
    }
    let mut j = i + 3;
    while j < bytes.len() && is_ident_continue(SymbolLang::Rust, bytes[j]) {
        j += 1;
    }
    Some(j)
}

fn try_lex_multi_punct(lang: SymbolLang, bytes: &[u8], i: usize) -> Option<usize> {
    match lang {
        SymbolLang::JsTs => {
            if matches!(bytes.get(i..i + 3), Some(b"===" | b"!==")) {
                return Some(i + 3);
            }
            if matches!(
                bytes.get(i..i + 2),
                Some(b"=>" | b"&&" | b"||" | b"??" | b"?." | b"**" | b"<=" | b">=" | b"==" | b"!=")
            ) {
                return Some(i + 2);
            }
            None
        }
        SymbolLang::Go => {
            if matches!(bytes.get(i..i + 2), Some(b"&&" | b"||" | b"++" | b"--")) {
                Some(i + 2)
            } else {
                None
            }
        }
        SymbolLang::Rust => {
            if matches!(bytes.get(i..i + 2), Some(b"=>" | b"&&" | b"||")) {
                Some(i + 2)
            } else {
                None
            }
        }
        SymbolLang::Python => None,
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

fn is_js_regex_start(text: &str, tokens: &[Token]) -> bool {
    let Some(prev_idx) = tokens
        .iter()
        .rposition(|t| !matches!(t.kind, TokenKind::Whitespace | TokenKind::Comment))
    else {
        return true;
    };
    let prev = tokens[prev_idx];
    let ps = prev.slice(text);
    if prev.kind == TokenKind::Punct {
        if ps == ")" {
            return paren_preceded_by_condition_kw(text, tokens, prev_idx);
        }
        return matches!(
            ps,
            "(" | "["
                | "{"
                | ","
                | ";"
                | ":"
                | "?"
                | "="
                | "!"
                | "&"
                | "|"
                | "^"
                | "~"
                | "+"
                | "-"
                | "*"
                | "/"
                | "%"
                | "<"
                | ">"
                | "=>"
                | "&&"
                | "||"
                | "??"
                | "<="
                | ">="
                | "=="
                | "!="
                | "==="
                | "!=="
                | "**"
        );
    }
    prev.kind == TokenKind::Ident
        && matches!(
            ps,
            "return"
                | "throw"
                | "case"
                | "delete"
                | "void"
                | "typeof"
                | "in"
                | "instanceof"
                | "new"
                | "of"
                | "await"
                | "yield"
                | "do"
                | "else"
        )
}

fn paren_preceded_by_condition_kw(text: &str, tokens: &[Token], close_idx: usize) -> bool {
    let mut depth = 0usize;
    let mut idx = close_idx + 1;
    while idx > 0 {
        idx -= 1;
        let tok = tokens[idx];
        if matches!(tok.kind, TokenKind::Whitespace | TokenKind::Comment) {
            continue;
        }
        let s = tok.slice(text);
        if s == ")" {
            depth += 1;
        } else if s == "(" {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                let before = tokens[..idx]
                    .iter()
                    .rev()
                    .find(|t| !matches!(t.kind, TokenKind::Whitespace | TokenKind::Comment));
                return before.is_some_and(|t| {
                    t.kind == TokenKind::Ident
                        && matches!(t.slice(text), "if" | "while" | "for" | "with")
                });
            }
        }
    }
    false
}

fn try_lex_js_regex(bytes: &[u8], i: usize) -> Option<usize> {
    let mut j = i + 1;
    let mut in_class = false;
    while j < bytes.len() {
        let ch = bytes[j];
        if ch == b'\n' {
            return None;
        }
        if ch == b'\\' {
            if j + 1 >= bytes.len() || bytes[j + 1] == b'\n' {
                return None;
            }
            j += 2;
            continue;
        }
        if ch == b'[' && !in_class {
            in_class = true;
        } else if ch == b']' && in_class {
            in_class = false;
        } else if ch == b'/' && !in_class {
            j += 1;
            while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                j += 1;
            }
            return Some(j);
        }
        j += 1;
    }
    None
}

fn try_lex_comment(lang: SymbolLang, bytes: &[u8], i: usize) -> Option<(TokenKind, usize)> {
    let b = *bytes.get(i)?;
    match lang {
        SymbolLang::Python => (b == b'#').then(|| (TokenKind::Comment, scan_to_eol(bytes, i + 1))),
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

fn try_lex_string(lang: SymbolLang, text: &str, bytes: &[u8], i: usize) -> Option<usize> {
    match lang {
        SymbolLang::Rust => try_lex_rust_string(text, bytes, i),
        SymbolLang::Go => try_lex_go_string(bytes, i),
        SymbolLang::JsTs => try_lex_quoted_pair(bytes, i),
        SymbolLang::Python => None,
    }
}

fn try_lex_rust_string(text: &str, bytes: &[u8], i: usize) -> Option<usize> {
    let prev_is_ident = i > 0 && is_ident_continue(SymbolLang::Rust, bytes[i - 1]);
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
        return try_lex_rust_char_literal(text, bytes, i);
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

fn try_lex_rust_char_literal(text: &str, bytes: &[u8], i: usize) -> Option<usize> {
    let next = *bytes.get(i + 1)?;
    if next == b'\\' {
        return Some(scan_escaped_quote(bytes, i + 1, b'\''));
    }
    let ch = text.get(i + 1..)?.chars().next()?;
    if ch == '\'' {
        return None;
    }
    let close_idx = i + 1 + ch.len_utf8();
    (bytes.get(close_idx) == Some(&b'\'')).then_some(close_idx + 1)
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

fn try_lex_python_fstring_brace(
    bytes: &[u8],
    i: usize,
    b: u8,
    stack: &mut Vec<(u8, bool, usize)>,
) -> Option<usize> {
    if stack.is_empty() {
        return None;
    }
    if b == b'{' {
        if let Some(top) = stack.last_mut() {
            top.2 = top.2.saturating_add(1);
        }
        return None;
    }
    if b == b'}' {
        if let Some(top) = stack.last_mut() {
            if top.2 > 0 {
                top.2 -= 1;
                return None;
            }
        }
        let (quote, is_triple, _) = stack.pop()?;
        return Some(scan_python_fstring_segment(
            bytes,
            i + 1,
            quote,
            is_triple,
            stack,
        ));
    }
    None
}

fn try_lex_python_string_or_fstring(
    bytes: &[u8],
    i: usize,
    stack: &mut Vec<(u8, bool, usize)>,
) -> Option<usize> {
    let prev_is_ident = i > 0 && is_ident_continue(SymbolLang::Python, bytes[i - 1]);
    let (quote_idx, is_fstring) = if prev_is_ident {
        (i, false)
    } else {
        parse_python_string_prefix(bytes, i)
    };
    let b = *bytes.get(quote_idx)?;
    if b != b'"' && b != b'\'' {
        return None;
    }
    let is_triple = bytes.get(quote_idx..quote_idx + 3) == Some(&[b, b, b]);
    let body_start = quote_idx + if is_triple { 3 } else { 1 };
    if is_fstring {
        return Some(scan_python_fstring_segment(
            bytes, body_start, b, is_triple, stack,
        ));
    }
    if is_triple {
        let mut j = body_start;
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
    Some(scan_escaped_quote(bytes, body_start, b))
}

fn parse_python_string_prefix(bytes: &[u8], i: usize) -> (usize, bool) {
    let b0 = bytes.get(i).copied().map(|c| c.to_ascii_lowercase());
    let b1 = bytes.get(i + 1).copied().map(|c| c.to_ascii_lowercase());
    let is_quote = |idx: usize| matches!(bytes.get(idx), Some(b'"' | b'\''));
    if matches!(
        (b0, b1),
        (Some(b'r'), Some(b'f')) | (Some(b'f'), Some(b'r'))
    ) && is_quote(i + 2)
    {
        return (i + 2, true);
    }
    if matches!(
        (b0, b1),
        (Some(b'r'), Some(b'b')) | (Some(b'b'), Some(b'r'))
    ) && is_quote(i + 2)
    {
        return (i + 2, false);
    }
    if matches!(b0, Some(b'f')) && is_quote(i + 1) {
        return (i + 1, true);
    }
    if matches!(b0, Some(b'r' | b'b' | b'u')) && is_quote(i + 1) {
        return (i + 1, false);
    }
    (i, false)
}

fn scan_python_fstring_segment(
    bytes: &[u8],
    mut i: usize,
    quote: u8,
    is_triple: bool,
    stack: &mut Vec<(u8, bool, usize)>,
) -> usize {
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if is_triple && bytes.get(i..i + 3) == Some(&[quote, quote, quote]) {
            return i + 3;
        }
        if !is_triple && bytes[i] == quote {
            return i + 1;
        }
        if bytes[i] == b'{' {
            if bytes.get(i + 1) == Some(&b'{') {
                i += 2;
                continue;
            }
            stack.push((quote, is_triple, 0));
            return i + 1;
        }
        if bytes[i] == b'}' && bytes.get(i + 1) == Some(&b'}') {
            i += 2;
            continue;
        }
        i += 1;
    }
    bytes.len()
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
) -> Result<Option<usize>, SymbolError> {
    let mut depth = 0usize;
    for (idx, tok) in toks.iter().enumerate().skip(open_idx) {
        let s = tok.slice(text);
        if s == open {
            depth += 1;
            check_depth(depth)?;
        } else if s == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Ok(Some(idx));
            }
        }
    }
    Ok(None)
}

fn skip_angle_group(text: &str, toks: &[Token], open_idx: usize) -> Result<usize, SymbolError> {
    if toks.get(open_idx).map(|t| t.slice(text)) != Some("<") {
        return Ok(open_idx);
    }
    let mut depth = 0usize;
    for (idx, tok) in toks.iter().enumerate().skip(open_idx) {
        let s = tok.slice(text);
        if s == "<" {
            depth += 1;
            check_depth(depth)?;
        } else if s == ">" && toks.get(idx.wrapping_sub(1)).map(|t| t.slice(text)) != Some("-") {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Ok(idx + 1);
            }
        }
    }
    Ok(toks.len())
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

fn join_rust_path(prefix: Option<&str>, name: &str) -> String {
    match prefix {
        Some(p) if !p.is_empty() => format!("{p}::{name}"),
        _ => name.to_owned(),
    }
}

// ---------------------------------------------------------------------------
// Rust extractor (iterative worklist with explicit depth cap)
// ---------------------------------------------------------------------------

struct RustFrame {
    cursor: usize,
    end: usize,
    mod_prefix: Option<String>,
    impl_type: Option<String>,
    attr_start_byte: Option<usize>,
}

fn extract_rust(text: &str, lines: &LineIndex) -> Result<Vec<RawSymbol>, SymbolError> {
    let toks = significant_tokens(&lex(SymbolLang::Rust, text));
    let mut out = Vec::new();
    let mut stack = vec![RustFrame {
        cursor: 0,
        end: toks.len(),
        mod_prefix: None,
        impl_type: None,
        attr_start_byte: None,
    }];

    while let Some(frame) = stack.last_mut() {
        if frame.cursor >= frame.end {
            stack.pop();
            continue;
        }
        let i = frame.cursor;
        let head = toks[i].slice(text);
        if head == "#" && toks.get(i + 1).map(|t| t.slice(text)) == Some("[") {
            if frame.attr_start_byte.is_none() {
                frame.attr_start_byte = Some(toks[i].start);
            }
            frame.cursor = find_matching_delim(text, &toks, i + 1, "[", "]")?
                .map_or(frame.end, |close| close + 1);
            continue;
        }
        let Some((kw_idx, kw)) = parse_rust_item_prefix(text, &toks, i, frame.end)? else {
            frame.attr_start_byte = None;
            frame.cursor += 1;
            continue;
        };
        let item_start_byte = frame.attr_start_byte.take().unwrap_or(toks[i].start);
        let frame_end = frame.end;
        let mod_prefix = frame.mod_prefix.clone();
        let impl_type = frame.impl_type.clone();

        if kw == "impl" {
            let (next_cursor, child) =
                step_rust_impl(text, &toks, kw_idx, frame_end, mod_prefix.as_deref())?;
            frame.cursor = next_cursor;
            if let Some(child_frame) = child {
                check_depth(stack.len() + 1)?;
                stack.push(child_frame);
            }
            continue;
        }
        if kw == "mod" {
            let (next_cursor, child) =
                step_rust_mod(text, &toks, kw_idx, frame_end, mod_prefix.as_deref())?;
            frame.cursor = next_cursor;
            if let Some(child_frame) = child {
                check_depth(stack.len() + 1)?;
                stack.push(child_frame);
            }
            continue;
        }
        frame.cursor = handle_rust_named_item(
            text,
            lines,
            &toks,
            kw_idx,
            kw,
            frame_end,
            item_start_byte,
            mod_prefix.as_deref(),
            impl_type.as_deref(),
            &mut out,
        )?;
    }
    Ok(out)
}

fn parse_rust_item_prefix<'a>(
    text: &'a str,
    toks: &[Token],
    mut i: usize,
    end: usize,
) -> Result<Option<(usize, &'a str)>, SymbolError> {
    while i < end {
        let s = toks[i].slice(text);
        match s {
            "pub" => {
                i += 1;
                if toks.get(i).map(|t| t.slice(text)) == Some("(") {
                    i = find_matching_delim(text, toks, i, "(", ")")?.map_or(end, |c| c + 1);
                }
            }
            "default" | "async" | "unsafe" => i += 1,
            "const" => {
                let next_s = toks.get(i + 1).map(|t| t.slice(text));
                if matches!(next_s, Some("fn" | "unsafe" | "async")) {
                    i += 1;
                } else {
                    return Ok(Some((i, "const")));
                }
            }
            "extern" => {
                i += 1;
                if toks.get(i).is_some_and(|t| t.kind == TokenKind::StringLit) {
                    i += 1;
                }
                if toks.get(i).map(|t| t.slice(text)) == Some("{") {
                    return Ok(None);
                }
            }
            "fn" | "struct" | "enum" | "union" | "trait" | "static" | "type" | "impl" | "mod" => {
                return Ok(Some((i, s)));
            }
            _ => return Ok(None),
        }
    }
    Ok(None)
}

fn step_rust_mod(
    text: &str,
    toks: &[Token],
    kw_idx: usize,
    end: usize,
    mod_prefix: Option<&str>,
) -> Result<(usize, Option<RustFrame>), SymbolError> {
    let mod_name = toks
        .get(kw_idx + 1)
        .filter(|t| t.kind == TokenKind::Ident)
        .map(|t| t.slice(text));
    let Some(term_idx) = find_rust_item_terminator(text, toks, kw_idx + 1, end, false)? else {
        return Ok((end, None));
    };
    if toks[term_idx].slice(text) == "{" {
        let Some(close_idx) = find_matching_delim(text, toks, term_idx, "{", "}")? else {
            return Ok((end, None));
        };
        let next_prefix = mod_name.map(|n| join_rust_path(mod_prefix, n));
        return Ok((
            close_idx + 1,
            Some(RustFrame {
                cursor: term_idx + 1,
                end: close_idx,
                mod_prefix: next_prefix.or_else(|| mod_prefix.map(str::to_owned)),
                impl_type: None,
                attr_start_byte: None,
            }),
        ));
    }
    Ok((term_idx + 1, None))
}

fn step_rust_impl(
    text: &str,
    toks: &[Token],
    kw_idx: usize,
    end: usize,
    mod_prefix: Option<&str>,
) -> Result<(usize, Option<RustFrame>), SymbolError> {
    let Some(open_idx) = find_rust_item_terminator(text, toks, kw_idx + 1, end, false)? else {
        return Ok((end, None));
    };
    if toks[open_idx].slice(text) != "{" {
        return Ok((open_idx + 1, None));
    }
    let Some(close_idx) = find_matching_delim(text, toks, open_idx, "{", "}")? else {
        return Ok((end, None));
    };
    let target_name = parse_rust_impl_target(text, toks, kw_idx + 1, open_idx)?;
    let qualified_target =
        (!target_name.is_empty()).then(|| join_rust_path(mod_prefix, &target_name));
    Ok((
        close_idx + 1,
        Some(RustFrame {
            cursor: open_idx + 1,
            end: close_idx,
            mod_prefix: mod_prefix.map(str::to_owned),
            impl_type: qualified_target,
            attr_start_byte: None,
        }),
    ))
}

fn parse_rust_impl_target(
    text: &str,
    toks: &[Token],
    mut i: usize,
    open_idx: usize,
) -> Result<String, SymbolError> {
    if i < open_idx && toks[i].slice(text) == "<" {
        i = skip_angle_group(text, toks, i)?.min(open_idx);
    }
    let mut header_end = open_idx;
    let mut for_idx = None;
    let mut angle = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    for (idx, tok) in toks.iter().enumerate().take(open_idx).skip(i) {
        match tok.slice(text) {
            "<" => {
                angle += 1;
                check_depth(angle)?;
            }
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
            j = skip_angle_group(text, toks, j)?.min(header_end);
            continue;
        }
        if toks[j].kind == TokenKind::Ident || s == ":" {
            segments.push_str(s);
        }
        j += 1;
    }
    Ok(segments)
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
    mod_prefix: Option<&str>,
    impl_type: Option<&str>,
    out: &mut Vec<RawSymbol>,
) -> Result<usize, SymbolError> {
    let mut name_idx = kw_idx + 1;
    if kw == "static" && toks.get(name_idx).map(|t| t.slice(text)) == Some("mut") {
        name_idx += 1;
    }
    let Some(name_tok) = toks.get(name_idx).filter(|t| t.kind == TokenKind::Ident) else {
        return Ok(kw_idx + 1);
    };
    let name = name_tok.slice(text).to_owned();
    let is_value_item = matches!(kw, "const" | "static" | "type");
    let Some(term_idx) = find_rust_item_terminator(text, toks, name_idx + 1, end, is_value_item)?
    else {
        return Ok(end);
    };
    let (end_idx, next_idx) = if toks[term_idx].slice(text) == "{" {
        let Some(close_idx) = find_matching_delim(text, toks, term_idx, "{", "}")? else {
            return Ok(end);
        };
        (close_idx, close_idx + 1)
    } else {
        (term_idx, term_idx + 1)
    };
    let qualified_name = match impl_type {
        Some(ty) => format!("{ty}::{name}"),
        None => join_rust_path(mod_prefix, &name),
    };
    out.push(make_raw_symbol(
        lines,
        name,
        qualified_name,
        item_start_byte,
        toks[end_idx].end,
    ));
    Ok(next_idx)
}

fn find_rust_item_terminator(
    text: &str,
    toks: &[Token],
    start: usize,
    end: usize,
    wait_for_semi_after_eq: bool,
) -> Result<Option<usize>, SymbolError> {
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut angle = 0usize;
    let mut brace = 0usize;
    let mut saw_eq = false;
    for (idx, tok) in toks.iter().enumerate().take(end).skip(start) {
        let s = tok.slice(text);
        match s {
            "(" => {
                paren += 1;
                check_depth(paren)?;
            }
            ")" => paren = paren.saturating_sub(1),
            "[" => {
                bracket += 1;
                check_depth(bracket)?;
            }
            "]" => bracket = bracket.saturating_sub(1),
            "<" if paren == 0 && bracket == 0 && brace == 0 && !saw_eq => {
                angle += 1;
                check_depth(angle)?;
            }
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
                    check_depth(brace)?;
                } else {
                    return Ok(Some(idx));
                }
            }
            "}" if wait_for_semi_after_eq && saw_eq && brace > 0 => brace -= 1,
            ";" if paren == 0 && bracket == 0 && angle == 0 && brace == 0 => {
                return Ok(Some(idx));
            }
            _ => {}
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// Go extractor
// ---------------------------------------------------------------------------

fn extract_go(text: &str, lines: &LineIndex) -> Result<Vec<RawSymbol>, SymbolError> {
    let toks = significant_tokens(&lex(SymbolLang::Go, text));
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < toks.len() {
        let kw = toks[i].slice(text);
        match kw {
            "func" => i = handle_go_func(text, lines, &toks, i, &mut out)?,
            "type" => i = handle_go_group_or_single(text, lines, &toks, i, GoDecl::Type, &mut out)?,
            "const" => {
                i = handle_go_group_or_single(text, lines, &toks, i, GoDecl::Const, &mut out)?;
            }
            "var" => i = handle_go_group_or_single(text, lines, &toks, i, GoDecl::Var, &mut out)?,
            "{" => {
                i = find_matching_delim(text, &toks, i, "{", "}")?.map_or(toks.len(), |c| c + 1);
            }
            _ => i += 1,
        }
    }
    Ok(out)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GoDecl {
    Type,
    Const,
    Var,
}

fn is_go_asi_terminator(tok: Token, s: &str) -> bool {
    match tok.kind {
        TokenKind::Ident => !matches!(
            s,
            "func"
                | "struct"
                | "interface"
                | "map"
                | "chan"
                | "const"
                | "var"
                | "type"
                | "package"
                | "import"
                | "range"
                | "select"
                | "case"
                | "default"
                | "else"
                | "defer"
                | "go"
        ),
        TokenKind::StringLit | TokenKind::Other => true,
        _ => matches!(s, ")" | "]" | "}" | "++" | "--"),
    }
}

fn handle_go_func(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    kw_idx: usize,
    out: &mut Vec<RawSymbol>,
) -> Result<usize, SymbolError> {
    let start_byte = toks[kw_idx].start;
    let mut idx = kw_idx + 1;
    let mut receiver: Option<String> = None;
    if toks.get(idx).map(|t| t.slice(text)) == Some("(") {
        let Some(close_recv) = find_matching_delim(text, toks, idx, "(", ")")? else {
            return Ok(toks.len());
        };
        receiver = parse_go_receiver_type(text, toks, idx + 1, close_recv)?;
        idx = close_recv + 1;
    }
    let Some(name_tok) = toks.get(idx).filter(|t| t.kind == TokenKind::Ident) else {
        return Ok(idx);
    };
    let name = name_tok.slice(text).to_owned();
    let qualified_name = match receiver {
        Some(recv) => format!("{recv}.{name}"),
        None => name.clone(),
    };
    let mut sig_idx = idx + 1;
    if toks.get(sig_idx).map(|t| t.slice(text)) == Some("[") {
        sig_idx = find_matching_delim(text, toks, sig_idx, "[", "]")?.map_or(toks.len(), |c| c + 1);
    }
    if toks.get(sig_idx).map(|t| t.slice(text)) == Some("(") {
        sig_idx = find_matching_delim(text, toks, sig_idx, "(", ")")?.map_or(toks.len(), |c| c + 1);
    }
    let end_idx = find_go_func_end(text, lines, toks, sig_idx)?;
    out.push(make_raw_symbol(
        lines,
        name,
        qualified_name,
        start_byte,
        toks[end_idx].end,
    ));
    Ok(end_idx + 1)
}

fn find_go_func_end(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    start: usize,
) -> Result<usize, SymbolError> {
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut prev_line = toks
        .get(start.saturating_sub(1))
        .map_or(1, |t| lines.line_of(t.end.saturating_sub(1).max(t.start)));
    let mut idx = start;
    while idx < toks.len() {
        let tok = toks[idx];
        let s = tok.slice(text);
        let cur_line = lines.line_of(tok.start);
        if paren == 0 && bracket == 0 && cur_line > prev_line && idx > 0 {
            let prev_tok = toks[idx - 1];
            if s != "{" && is_go_asi_terminator(prev_tok, prev_tok.slice(text)) {
                return Ok(idx - 1);
            }
        }
        match s {
            "(" => {
                paren += 1;
                check_depth(paren)?;
            }
            ")" => paren = paren.saturating_sub(1),
            "[" => {
                bracket += 1;
                check_depth(bracket)?;
            }
            "]" => bracket = bracket.saturating_sub(1),
            "{" if paren == 0 && bracket == 0 => {
                let prev_s = toks
                    .get(idx.wrapping_sub(1))
                    .map(|t| t.slice(text))
                    .unwrap_or_default();
                let close = find_matching_delim(text, toks, idx, "{", "}")?
                    .unwrap_or_else(|| toks.len().saturating_sub(1));
                if matches!(prev_s, "interface" | "struct") {
                    prev_line =
                        lines.line_of(toks[close].end.saturating_sub(1).max(toks[close].start));
                    idx = close + 1;
                    continue;
                }
                return Ok(close);
            }
            ";" if paren == 0 && bracket == 0 => return Ok(idx),
            _ => {}
        }
        prev_line = lines.line_of(tok.end.saturating_sub(1).max(tok.start));
        idx += 1;
    }
    Ok(toks.len().saturating_sub(1).max(start.saturating_sub(1)))
}

fn parse_go_receiver_type(
    text: &str,
    toks: &[Token],
    start: usize,
    end: usize,
) -> Result<Option<String>, SymbolError> {
    let mut i = start;
    let mut last_ident: Option<String> = None;
    while i < end {
        let s = toks[i].slice(text);
        if s == "[" {
            i = find_matching_delim(text, toks, i, "[", "]")?.map_or(end, |c| c + 1);
            continue;
        }
        if toks[i].kind == TokenKind::Ident {
            last_ident = Some(s.to_owned());
        }
        i += 1;
    }
    Ok(last_ident)
}

fn handle_go_group_or_single(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    kw_idx: usize,
    decl: GoDecl,
    out: &mut Vec<RawSymbol>,
) -> Result<usize, SymbolError> {
    let is_type = decl == GoDecl::Type;
    if toks.get(kw_idx + 1).map(|t| t.slice(text)) == Some("(") {
        let Some(close_idx) = find_matching_delim(text, toks, kw_idx + 1, "(", ")")? else {
            return Ok(toks.len());
        };
        let uses_iota = decl == GoDecl::Const
            && toks[kw_idx + 2..close_idx]
                .iter()
                .any(|t| t.kind == TokenKind::Ident && t.slice(text) == "iota");
        let mut i = kw_idx + 2;
        while i < close_idx {
            if toks[i].kind == TokenKind::Ident {
                let name = toks[i].slice(text).to_owned();
                let spec_end = find_go_decl_end(text, lines, &toks[..close_idx], i + 1, is_type)?
                    .min(close_idx.saturating_sub(1));
                if name != "_" {
                    let (start_byte, end_byte) = if uses_iota {
                        (toks[kw_idx].start, toks[close_idx].end)
                    } else {
                        (toks[i].start, toks[spec_end].end)
                    };
                    out.push(make_raw_symbol(
                        lines,
                        name.clone(),
                        name,
                        start_byte,
                        end_byte,
                    ));
                }
                i = spec_end + 1;
            } else {
                i += 1;
            }
        }
        return Ok(close_idx + 1);
    }
    let Some(name_tok) = toks.get(kw_idx + 1).filter(|t| t.kind == TokenKind::Ident) else {
        return Ok(kw_idx + 1);
    };
    let name = name_tok.slice(text).to_owned();
    let end_idx = find_go_decl_end(text, lines, toks, kw_idx + 2, is_type)?;
    out.push(make_raw_symbol(
        lines,
        name.clone(),
        name,
        toks[kw_idx].start,
        toks[end_idx].end,
    ));
    Ok(end_idx + 1)
}

fn find_go_decl_end(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    start: usize,
    stop_at_body_brace: bool,
) -> Result<usize, SymbolError> {
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut prev_line = toks
        .get(start.saturating_sub(1))
        .map_or(1, |t| lines.line_of(t.end.saturating_sub(1).max(t.start)));
    for (idx, tok) in toks.iter().enumerate().skip(start) {
        let s = tok.slice(text);
        let cur_line = lines.line_of(tok.start);
        if paren == 0 && bracket == 0 && brace == 0 && cur_line > prev_line && idx > 0 {
            let prev_tok = toks[idx - 1];
            if s != "{" && is_go_asi_terminator(prev_tok, prev_tok.slice(text)) {
                return Ok(idx - 1);
            }
        }
        match s {
            "(" => {
                paren += 1;
                check_depth(paren)?;
            }
            ")" => paren = paren.saturating_sub(1),
            "[" => {
                bracket += 1;
                check_depth(bracket)?;
            }
            "]" => bracket = bracket.saturating_sub(1),
            "{" => {
                if stop_at_body_brace && paren == 0 && bracket == 0 && brace == 0 {
                    return Ok(find_matching_delim(text, toks, idx, "{", "}")?
                        .unwrap_or_else(|| toks.len().saturating_sub(1)));
                }
                brace += 1;
                check_depth(brace)?;
            }
            "}" if brace > 0 => brace -= 1,
            ";" if paren == 0 && bracket == 0 && brace == 0 => return Ok(idx),
            _ => {}
        }
        prev_line = lines.line_of(tok.end.saturating_sub(1).max(tok.start));
    }
    Ok(toks.len().saturating_sub(1).max(start.saturating_sub(1)))
}

// ---------------------------------------------------------------------------
// JS/TS extractor
// ---------------------------------------------------------------------------

fn extract_jsts(text: &str, lines: &LineIndex) -> Result<Vec<RawSymbol>, SymbolError> {
    let toks = significant_tokens(&lex(SymbolLang::JsTs, text));
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut decorator_start: Option<usize> = None;

    while i < toks.len() {
        if toks[i].slice(text) == "@" {
            if decorator_start.is_none() {
                decorator_start = Some(toks[i].start);
            }
            i = skip_jsts_decorator(text, &toks, i, toks.len())?;
            continue;
        }
        let Some((kw_idx, kw)) = parse_jsts_prefix(text, &toks, i) else {
            decorator_start = None;
            if toks[i].slice(text) == "{" {
                i = find_matching_delim(text, &toks, i, "{", "}")?.map_or(toks.len(), |c| c + 1);
            } else {
                i += 1;
            }
            continue;
        };
        let start_byte = decorator_start.take().unwrap_or(toks[i].start);
        match kw {
            "function" => {
                i = handle_jsts_function(text, lines, &toks, kw_idx, start_byte, &mut out)?;
            }
            "class" => i = handle_jsts_class(text, lines, &toks, kw_idx, start_byte, &mut out)?,
            "interface" | "enum" | "namespace" => {
                i = handle_jsts_braced_decl(text, lines, &toks, kw_idx, start_byte, &mut out)?;
            }
            "type" => i = handle_jsts_type_alias(text, lines, &toks, kw_idx, start_byte, &mut out)?,
            "const" | "let" | "var" => {
                i = handle_jsts_var_fn(text, lines, &toks, kw_idx, start_byte, &mut out)?;
            }
            _ => i += 1,
        }
    }
    Ok(out)
}

fn skip_jsts_decorator(
    text: &str,
    toks: &[Token],
    mut i: usize,
    limit: usize,
) -> Result<usize, SymbolError> {
    i += 1;
    if i < limit && toks[i].kind == TokenKind::Ident {
        i += 1;
        while i + 1 < limit && toks[i].slice(text) == "." && toks[i + 1].kind == TokenKind::Ident {
            i += 2;
        }
    }
    if i < limit && toks[i].slice(text) == "(" {
        i = find_matching_delim(text, &toks[..limit], i, "(", ")")?.map_or(limit, |c| c + 1);
    }
    Ok(i)
}

fn parse_jsts_prefix<'a>(text: &'a str, toks: &[Token], mut i: usize) -> Option<(usize, &'a str)> {
    while i < toks.len() {
        let s = toks[i].slice(text);
        match s {
            "export" | "default" | "declare" | "abstract" | "async" => i += 1,
            "function" | "class" | "interface" | "enum" | "namespace" | "type" | "const"
            | "let" | "var" => return Some((i, s)),
            _ => return None,
        }
    }
    None
}

fn is_ts_return_type_prefix(prev_s: &str) -> bool {
    matches!(
        prev_s,
        ":" | "|"
            | "&"
            | "=>"
            | "keyof"
            | "readonly"
            | "extends"
            | "?"
            | "is"
            | "asserts"
            | "("
            | "["
            | "<"
            | ","
            | "="
    )
}

fn find_jsts_func_terminator(
    text: &str,
    toks: &[Token],
    params_idx: usize,
    limit: usize,
) -> Result<Option<usize>, SymbolError> {
    let mut i = skip_angle_group(text, &toks[..limit], params_idx)?.min(limit);
    if toks.get(i).map(|t| t.slice(text)) != Some("(") {
        return Ok(None);
    }
    let Some(close_paren) = find_matching_delim(text, &toks[..limit], i, "(", ")")? else {
        return Ok(None);
    };
    i = close_paren + 1;
    if i >= limit {
        return Ok(None);
    }
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut angle = 0usize;
    let mut brace = 0usize;
    let has_ret_type = toks[i].slice(text) == ":";
    if has_ret_type {
        i += 1;
    }
    for (idx, tok) in toks.iter().enumerate().take(limit).skip(i) {
        let s = tok.slice(text);
        let top = paren == 0 && bracket == 0 && angle == 0 && brace == 0;
        match s {
            "(" => {
                paren += 1;
                check_depth(paren)?;
            }
            ")" => paren = paren.saturating_sub(1),
            "[" => {
                bracket += 1;
                check_depth(bracket)?;
            }
            "]" => bracket = bracket.saturating_sub(1),
            "<" if brace == 0 => {
                angle += 1;
                check_depth(angle)?;
            }
            ">" if brace == 0 && angle > 0 => angle -= 1,
            "{" if top => {
                let prev_s = toks
                    .get(idx.wrapping_sub(1))
                    .map(|t| t.slice(text))
                    .unwrap_or_default();
                if has_ret_type && is_ts_return_type_prefix(prev_s) {
                    brace += 1;
                    check_depth(brace)?;
                } else {
                    return Ok(Some(idx));
                }
            }
            "{" => {
                brace += 1;
                check_depth(brace)?;
            }
            "}" if brace > 0 => brace -= 1,
            ";" if top => return Ok(Some(idx)),
            _ => {}
        }
    }
    Ok(None)
}

fn handle_jsts_function(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    kw_idx: usize,
    start_byte: usize,
    out: &mut Vec<RawSymbol>,
) -> Result<usize, SymbolError> {
    let mut name_idx = kw_idx + 1;
    if toks.get(name_idx).map(|t| t.slice(text)) == Some("*") {
        name_idx += 1;
    }
    let Some(name_tok) = toks.get(name_idx).filter(|t| t.kind == TokenKind::Ident) else {
        return Ok(kw_idx + 1);
    };
    let name = name_tok.slice(text).to_owned();
    let Some(term_idx) = find_jsts_func_terminator(text, toks, name_idx + 1, toks.len())? else {
        return Ok(toks.len());
    };
    let (end_idx, next_idx) = if toks[term_idx].slice(text) == "{" {
        let Some(close_idx) = find_matching_delim(text, toks, term_idx, "{", "}")? else {
            return Ok(toks.len());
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
    Ok(next_idx)
}

fn handle_jsts_braced_decl(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    kw_idx: usize,
    start_byte: usize,
    out: &mut Vec<RawSymbol>,
) -> Result<usize, SymbolError> {
    let Some(name_tok) = toks.get(kw_idx + 1).filter(|t| t.kind == TokenKind::Ident) else {
        return Ok(kw_idx + 1);
    };
    let name = name_tok.slice(text).to_owned();
    let Some(open_idx) = find_rust_item_terminator(text, toks, kw_idx + 2, toks.len(), false)?
    else {
        return Ok(toks.len());
    };
    if toks[open_idx].slice(text) != "{" {
        return Ok(open_idx + 1);
    }
    let Some(close_idx) = find_matching_delim(text, toks, open_idx, "{", "}")? else {
        return Ok(toks.len());
    };
    out.push(make_raw_symbol(
        lines,
        name.clone(),
        name,
        start_byte,
        toks[close_idx].end,
    ));
    Ok(close_idx + 1)
}

fn handle_jsts_class(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    kw_idx: usize,
    start_byte: usize,
    out: &mut Vec<RawSymbol>,
) -> Result<usize, SymbolError> {
    let Some(name_tok) = toks.get(kw_idx + 1).filter(|t| t.kind == TokenKind::Ident) else {
        return Ok(kw_idx + 1);
    };
    let class_name = name_tok.slice(text).to_owned();
    let Some(open_idx) = find_rust_item_terminator(text, toks, kw_idx + 2, toks.len(), false)?
    else {
        return Ok(toks.len());
    };
    if toks[open_idx].slice(text) != "{" {
        return Ok(open_idx + 1);
    }
    let Some(close_idx) = find_matching_delim(text, toks, open_idx, "{", "}")? else {
        return Ok(toks.len());
    };
    out.push(make_raw_symbol(
        lines,
        class_name.clone(),
        class_name.clone(),
        start_byte,
        toks[close_idx].end,
    ));
    scan_jsts_class_members(text, lines, toks, open_idx + 1, close_idx, &class_name, out)?;
    Ok(close_idx + 1)
}

fn is_jsts_ignored_class_kw(s: &str) -> bool {
    matches!(
        s,
        "if" | "for"
            | "while"
            | "switch"
            | "catch"
            | "return"
            | "throw"
            | "new"
            | "delete"
            | "typeof"
            | "void"
            | "await"
            | "yield"
            | "case"
            | "super"
    )
}

fn scan_jsts_class_members(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    start: usize,
    end: usize,
    class_name: &str,
    out: &mut Vec<RawSymbol>,
) -> Result<(), SymbolError> {
    let mut i = start;
    let mut decorator_start: Option<usize> = None;
    while i < end {
        if toks[i].slice(text) == "@" {
            if decorator_start.is_none() {
                decorator_start = Some(toks[i].start);
            }
            i = skip_jsts_decorator(text, toks, i, end)?;
            continue;
        }
        let member_start = decorator_start.take().unwrap_or(toks[i].start);
        while i < end {
            let s = toks[i].slice(text);
            let is_accessor_mod = matches!(s, "get" | "set")
                && !matches!(
                    toks.get(i + 1).map(|t| t.slice(text)),
                    Some("(" | "<" | "=" | ":" | ";")
                );
            let is_mod = is_accessor_mod
                || matches!(
                    s,
                    "public"
                        | "private"
                        | "protected"
                        | "static"
                        | "readonly"
                        | "override"
                        | "abstract"
                        | "async"
                        | "*"
                );
            if !is_mod {
                break;
            }
            i += 1;
        }
        let Some(name_tok) = toks
            .get(i)
            .filter(|t| t.kind == TokenKind::Ident && i < end)
        else {
            i += 1;
            continue;
        };
        let member_name = name_tok.slice(text).to_owned();
        if is_jsts_ignored_class_kw(&member_name) {
            i += 1;
            continue;
        }
        let mut after_name = skip_angle_group(text, &toks[..end], i + 1)?.min(end);
        if toks.get(after_name).map(|t| t.slice(text)) == Some("(") {
            let Some(term_idx) = find_jsts_func_terminator(text, toks, i + 1, end)? else {
                break;
            };
            let (end_idx, next_idx) = if toks[term_idx].slice(text) == "{" {
                let Some(close_brace) =
                    find_matching_delim(text, &toks[..end], term_idx, "{", "}")?
                else {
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
                member_start,
                toks[end_idx].end,
            ));
            i = next_idx;
            continue;
        }
        if toks.get(after_name).map(|t| t.slice(text)) == Some(":") {
            after_name = skip_jsts_type_annotation(text, &toks[..end], after_name + 1)?;
        }
        if toks.get(after_name).map(|t| t.slice(text)) == Some("=") {
            if let Some(end_idx) = is_jsts_function_rhs(text, lines, toks, after_name + 1, end)? {
                out.push(make_raw_symbol(
                    lines,
                    member_name.clone(),
                    format!("{class_name}.{member_name}"),
                    member_start,
                    toks[end_idx].end,
                ));
                i = end_idx + 1;
            } else {
                i = find_jsts_stmt_end(text, lines, toks, after_name + 1, end, false)? + 1;
            }
            continue;
        }
        i += 1;
    }
    Ok(())
}

fn handle_jsts_type_alias(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    kw_idx: usize,
    start_byte: usize,
    out: &mut Vec<RawSymbol>,
) -> Result<usize, SymbolError> {
    let Some(name_tok) = toks.get(kw_idx + 1).filter(|t| t.kind == TokenKind::Ident) else {
        return Ok(kw_idx + 1);
    };
    let name = name_tok.slice(text).to_owned();
    let mut i = skip_angle_group(text, toks, kw_idx + 2)?;
    if toks.get(i).map(|t| t.slice(text)) != Some("=") {
        return Ok(kw_idx + 1);
    }
    i += 1;
    let end_idx = find_jsts_stmt_end(text, lines, toks, i, toks.len(), true)?;
    out.push(make_raw_symbol(
        lines,
        name.clone(),
        name,
        start_byte,
        toks[end_idx].end,
    ));
    Ok(end_idx + 1)
}

fn handle_jsts_var_fn(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    kw_idx: usize,
    start_byte: usize,
    out: &mut Vec<RawSymbol>,
) -> Result<usize, SymbolError> {
    let Some(name_tok) = toks.get(kw_idx + 1).filter(|t| t.kind == TokenKind::Ident) else {
        return Ok(kw_idx + 1);
    };
    let name = name_tok.slice(text).to_owned();
    let mut i = kw_idx + 2;
    if toks.get(i).map(|t| t.slice(text)) == Some(":") {
        i = skip_jsts_type_annotation(text, toks, i + 1)?;
    }
    if toks.get(i).map(|t| t.slice(text)) != Some("=") {
        return Ok(kw_idx + 1);
    }
    if let Some(end_idx) = is_jsts_function_rhs(text, lines, toks, i + 1, toks.len())? {
        out.push(make_raw_symbol(
            lines,
            name.clone(),
            name,
            start_byte,
            toks[end_idx].end,
        ));
        return Ok(end_idx + 1);
    }
    Ok(kw_idx + 1)
}

fn skip_jsts_type_annotation(
    text: &str,
    toks: &[Token],
    start: usize,
) -> Result<usize, SymbolError> {
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut angle = 0usize;
    for (idx, tok) in toks.iter().enumerate().skip(start) {
        let s = tok.slice(text);
        match s {
            "(" => {
                paren += 1;
                check_depth(paren)?;
            }
            ")" => paren = paren.saturating_sub(1),
            "[" => {
                bracket += 1;
                check_depth(bracket)?;
            }
            "]" => bracket = bracket.saturating_sub(1),
            "{" => {
                brace += 1;
                check_depth(brace)?;
            }
            "}" => brace = brace.saturating_sub(1),
            "<" => {
                angle += 1;
                check_depth(angle)?;
            }
            ">" => angle = angle.saturating_sub(1),
            "=" | ";" if paren == 0 && bracket == 0 && brace == 0 && angle == 0 => return Ok(idx),
            _ => {}
        }
    }
    Ok(toks.len())
}

fn is_jsts_function_rhs(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    mut i: usize,
    limit: usize,
) -> Result<Option<usize>, SymbolError> {
    if i >= limit {
        return Ok(None);
    }
    if toks[i].slice(text) == "async" {
        i += 1;
    }
    if i >= limit {
        return Ok(None);
    }
    if toks[i].slice(text) == "function" {
        let mut params_idx = i + 1;
        if toks.get(params_idx).map(|t| t.slice(text)) == Some("*") {
            params_idx += 1;
        }
        if toks
            .get(params_idx)
            .is_some_and(|t| t.kind == TokenKind::Ident)
        {
            params_idx += 1;
        }
        let Some(open) = find_jsts_func_terminator(text, toks, params_idx, limit)? else {
            return Ok(None);
        };
        return if toks[open].slice(text) == "{" {
            let Some(close) = find_matching_delim(text, &toks[..limit], open, "{", "}")? else {
                return Ok(None);
            };
            let after =
                if close + 1 < limit && toks.get(close + 1).map(|t| t.slice(text)) == Some(";") {
                    close + 1
                } else {
                    close
                };
            Ok(Some(after))
        } else {
            Ok(Some(open))
        };
    }
    if toks[i].slice(text) == "<" {
        i = skip_angle_group(text, &toks[..limit], i)?.min(limit);
    }
    let Some(body_start) = find_arrow_body_start(text, toks, i, limit)? else {
        return Ok(None);
    };
    if toks.get(body_start).map(|t| t.slice(text)) == Some("{") {
        let Some(close) = find_matching_delim(text, &toks[..limit], body_start, "{", "}")? else {
            return Ok(None);
        };
        let after = if close + 1 < limit && toks.get(close + 1).map(|t| t.slice(text)) == Some(";")
        {
            close + 1
        } else {
            close
        };
        Ok(Some(after))
    } else {
        Ok(Some(find_jsts_stmt_end(
            text, lines, toks, body_start, limit, false,
        )?))
    }
}

fn find_arrow_body_start(
    text: &str,
    toks: &[Token],
    i: usize,
    limit: usize,
) -> Result<Option<usize>, SymbolError> {
    if toks.get(i).map(|t| t.slice(text)) == Some("(") {
        let Some(close_paren) = find_matching_delim(text, &toks[..limit], i, "(", ")")? else {
            return Ok(None);
        };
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
                    return Ok(None);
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
        if after_paren < limit && toks.get(after_paren).map(|t| t.slice(text)) == Some("=>") {
            return Ok(Some(after_paren + 1));
        }
        return Ok(None);
    }
    if i + 1 < limit
        && toks.get(i).is_some_and(|t| t.kind == TokenKind::Ident)
        && toks.get(i + 1).map(|t| t.slice(text)) == Some("=>")
    {
        return Ok(Some(i + 2));
    }
    Ok(None)
}

fn find_jsts_stmt_end(
    text: &str,
    lines: &LineIndex,
    toks: &[Token],
    start: usize,
    limit: usize,
    track_angle: bool,
) -> Result<usize, SymbolError> {
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut angle = 0usize;
    let mut prev_line = toks
        .get(start.saturating_sub(1))
        .map_or(1, |t| lines.line_of(t.end.saturating_sub(1).max(t.start)));
    for (idx, tok) in toks.iter().enumerate().take(limit).skip(start) {
        let s = tok.slice(text);
        let cur_line = lines.line_of(tok.start);
        if paren == 0
            && bracket == 0
            && brace == 0
            && angle == 0
            && cur_line > prev_line
            && idx > start
        {
            let prev_s = toks[idx - 1].slice(text);
            let continued_prev = matches!(
                prev_s,
                "=" | "|"
                    | "&"
                    | "^"
                    | "?"
                    | ":"
                    | ","
                    | "+"
                    | "-"
                    | "*"
                    | "/"
                    | "%"
                    | "**"
                    | "<"
                    | "<="
                    | ">"
                    | ">="
                    | "=="
                    | "!="
                    | "==="
                    | "!=="
                    | "."
                    | "?."
                    | "=>"
                    | "&&"
                    | "||"
                    | "??"
            );
            let continued_curr =
                matches!(s, "|" | "&" | "?" | ":" | "." | "?." | "&&" | "||" | "??");
            if !continued_prev && !continued_curr {
                return Ok(idx - 1);
            }
        }
        match s {
            "(" => {
                paren += 1;
                check_depth(paren)?;
            }
            ")" => paren = paren.saturating_sub(1),
            "[" => {
                bracket += 1;
                check_depth(bracket)?;
            }
            "]" => bracket = bracket.saturating_sub(1),
            "{" => {
                brace += 1;
                check_depth(brace)?;
            }
            "}" => brace = brace.saturating_sub(1),
            "<" if track_angle => {
                angle += 1;
                check_depth(angle)?;
            }
            ">" if track_angle && angle > 0 => angle -= 1,
            ";" if paren == 0 && bracket == 0 && brace == 0 && angle == 0 => return Ok(idx),
            _ => {}
        }
        prev_line = lines.line_of(tok.end.saturating_sub(1).max(tok.start));
    }
    Ok(limit.saturating_sub(1).max(start.saturating_sub(1)))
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
    ends_with_backslash: bool,
    paren_delta: isize,
}

fn extract_python(text: &str, lines: &LineIndex) -> Result<Vec<RawSymbol>, SymbolError> {
    let toks = lex(SymbolLang::Python, text);
    let py_lines = build_python_lines(text, &toks);
    let mut out = Vec::new();
    let mut scope_stack: Vec<(usize, bool, String)> = Vec::new();
    let mut decorator_start: Option<usize> = None;
    let mut paren_depth = 0isize;
    let mut prev_backslash = false;

    for (idx, line) in py_lines.iter().enumerate() {
        let is_cont = prev_backslash || line.continues_string || paren_depth > 0;
        prev_backslash = line.ends_with_backslash;
        paren_depth = (paren_depth + line.paren_delta).max(0);
        if usize::try_from(paren_depth).unwrap_or(usize::MAX) > MAX_NESTING_DEPTH {
            return Err(SymbolError::ParseLimitExceeded(format!(
                "nesting depth exceeds {MAX_NESTING_DEPTH}"
            )));
        }
        if is_cont || line.is_blank_or_comment {
            continue;
        }
        while scope_stack
            .last()
            .is_some_and(|(s_indent, _, _)| line.indent <= *s_indent)
        {
            scope_stack.pop();
        }
        if line.first_tokens.first().map(String::as_str) == Some("@") {
            if decorator_start.is_none() {
                decorator_start = Some(line.start_byte);
            }
            continue;
        }
        let Some((is_class, name)) = parse_python_header(&line.first_tokens) else {
            decorator_start = None;
            continue;
        };
        let start_byte = decorator_start.take().unwrap_or(line.start_byte);
        let end_idx = find_python_block_end(&py_lines, idx);
        let end_byte = py_lines[end_idx].end_byte;
        let class_prefix: Vec<&str> = scope_stack
            .iter()
            .filter(|(_, is_cls, _)| *is_cls)
            .map(|(_, _, cls)| cls.as_str())
            .collect();
        let qualified_name = if class_prefix.is_empty() {
            name.clone()
        } else {
            format!("{}.{name}", class_prefix.join("."))
        };
        out.push(make_raw_symbol(
            lines,
            name.clone(),
            qualified_name,
            start_byte,
            end_byte,
        ));
        scope_stack.push((line.indent, is_class, name));
        check_depth(scope_stack.len())?;
    }
    Ok(out)
}

fn line_has_trailing_backslash(raw_line: &str, last_tok_kind: Option<TokenKind>) -> bool {
    if last_tok_kind == Some(TokenKind::Comment) {
        return false;
    }
    let trimmed = raw_line.trim_end_matches([' ', '\t']);
    let slashes = trimmed.bytes().rev().take_while(|b| *b == b'\\').count();
    slashes % 2 == 1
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
        let mut last_non_ws_kind = None;
        let mut paren_delta = 0isize;
        while tok_idx < toks.len() && toks[tok_idx].start < end_byte {
            let tok = toks[tok_idx];
            if tok.end <= start_byte {
                tok_idx += 1;
                continue;
            }
            if tok.start < start_byte {
                if tok.kind == TokenKind::StringLit {
                    is_blank_or_comment = false;
                    continues_string = true;
                    last_non_ws_kind = Some(tok.kind);
                }
                if tok.end <= end_byte {
                    tok_idx += 1;
                    continue;
                }
                break;
            }
            match tok.kind {
                TokenKind::Whitespace => {}
                TokenKind::Comment => last_non_ws_kind = Some(tok.kind),
                _ => {
                    is_blank_or_comment = false;
                    last_non_ws_kind = Some(tok.kind);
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
            ends_with_backslash: line_has_trailing_backslash(raw_line, last_non_ws_kind),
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
    let mut prev_backslash = py_lines[header_idx].ends_with_backslash;
    for (idx, line) in py_lines.iter().enumerate().skip(header_idx + 1) {
        let is_cont = prev_backslash || line.continues_string;
        prev_backslash = line.ends_with_backslash;
        if line.is_blank_or_comment {
            continue;
        }
        if is_cont {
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
