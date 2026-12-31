#![forbid(unsafe_code)]
//! Symbol anchoring (`--symbol`) for Rust (`.rs`) and Go (`.go`) via a pure-Rust
//! lexer, and optionally Python (`.py`) and JS/TS/JSX/TSX (`.js`, `.mjs`, `.cjs`,
//! `.jsx`, `.ts`, `.tsx`) via `tree-sitter` when built with `--features extra-langs`.
//!
//! Unsupported extensions fail closed with [`SymbolError::UnsupportedLanguage`];
//! users anchor those with `--quote`, `--lines`, or `--section`.
//!
//! Note on compatibility: `v0.2.0` reads legacy `v0.1.x` notes unchanged, while
//! team-shared notes containing `[sources.symbol]` require `v0.2.0+` because
//! `v0.1.3` deserializes `Source` with `#[serde(deny_unknown_fields)]`.

#[cfg(feature = "extra-langs")]
#[path = "symbol_extra.rs"]
mod extra;

use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::Path;
use std::rc::Rc;

use crate::sanitize::sanitize_single_line_capped;
use crate::secrets::{sanitize_or_redact_secret, scan_text};
use crate::section::{normalize_line_endings, sha256_normalized};

/// Maximum nesting depth permitted by symbol extractors (fail closed above this).
pub const MAX_NESTING_DEPTH: usize = 128;

/// Maximum symbol query or qualified name length in UTF-8 bytes.
pub const MAX_SYMBOL_NAME_LEN: usize = 128;

/// Maximum cumulative raw symbol bytes copied by [`list_symbols`] (32 MiB).
const MAX_LIST_BODY_BYTES: usize = 32 * 1024 * 1024;

/// Hard linear scan step budget across extractors (fail closed on adversarial inputs).
const MAX_SCAN_STEPS: usize = 4_000_000;

/// Maximum tokens allocated by [`lex`] before failing closed (prevents 16 MiB
/// punctuation floods from allocating ~1 GiB of token structs).
const MAX_LEX_TOKENS: usize = 2_000_000;

/// Maximum ambiguity candidates formatted into [`SymbolError::Ambiguous`].
const MAX_AMBIGUITY_CANDIDATES: usize = 16;

/// Sentinel stored in delimiter match tables for unmatched brackets.
const UNMATCHED: usize = usize::MAX;

/// Supported languages for symbol anchoring in the current build configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolLang {
    Rust,
    Go,
    #[cfg(feature = "extra-langs")]
    Python,
    #[cfg(feature = "extra-langs")]
    Js,
    #[cfg(feature = "extra-langs")]
    Ts,
    #[cfg(feature = "extra-langs")]
    Jsx,
    #[cfg(feature = "extra-langs")]
    Tsx,
}

/// Return a comma-separated list of file extensions supported by `--symbol`
/// in the current build configuration.
#[must_use]
pub fn supported_extensions_summary() -> &'static str {
    #[cfg(feature = "extra-langs")]
    {
        ".rs, .go, .py, .js, .ts, .jsx, .tsx, .mjs, .cjs"
    }
    #[cfg(not(feature = "extra-langs"))]
    {
        ".rs, .go"
    }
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
    sanitize_or_redact_secret("symbol", raw, MAX_SYMBOL_NAME_LEN, "[redacted]")
}

fn redact_candidate(raw: &str) -> String {
    let has_path_marker =
        raw.contains(concat!("/ho", "me/")) || raw.contains(concat!("/Us", "ers/"));
    if has_path_marker || raw.contains('@') || !scan_text("symbol", raw).is_empty() {
        "[redacted]".to_owned()
    } else {
        sanitize_single_line_capped(raw, MAX_SYMBOL_NAME_LEN)
    }
}

fn redact_path(raw: &str) -> String {
    sanitize_or_redact_secret("path", raw, 160, "[redacted]")
}

/// Validate a symbol query or stored symbol name.
///
/// Requires `1..=128` bytes, no leading `-`, no control characters, no whitespace,
/// and only ASCII bytes in `[A-Za-z0-9_.:<>-#]`.
///
/// # Errors
///
/// Returns [`SymbolError::InvalidName`] (with secret-shaped input redacted) if
/// the name violates any rule.
pub fn validate_symbol_name(raw: &str) -> Result<(), SymbolError> {
    let valid_len = !raw.is_empty() && raw.len() <= MAX_SYMBOL_NAME_LEN;
    let valid_lead = !raw.starts_with('-');
    let valid_chars = raw.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'<' | b'>' | b'-' | b'#')
    });
    if !valid_len || !valid_lead || !valid_chars {
        return Err(SymbolError::InvalidName(redact_symbol(raw)));
    }
    Ok(())
}

/// Detect the supported [`SymbolLang`] from a file path or extension string.
///
/// Supports `.rs` and `.go` by default, plus `.py`, `.js`, `.mjs`, `.cjs`, `.jsx`,
/// `.ts`, and `.tsx` when compiled with `--features extra-langs`. Unsupported
/// extensions fail closed with [`SymbolError::UnsupportedLanguage`].
///
/// # Errors
///
/// Returns [`SymbolError::UnsupportedLanguage`] if the extension is unsupported.
pub fn detect_language(path_or_ext: &str) -> Result<SymbolLang, SymbolError> {
    let lower = path_or_ext.to_ascii_lowercase();
    let clean = lower.trim();
    let ext = Path::new(clean)
        .extension()
        .and_then(OsStr::to_str)
        .or_else(|| clean.strip_prefix('.'))
        .unwrap_or(clean);
    match ext {
        "rs" => Ok(SymbolLang::Rust),
        "go" => Ok(SymbolLang::Go),
        #[cfg(feature = "extra-langs")]
        "py" => Ok(SymbolLang::Python),
        #[cfg(feature = "extra-langs")]
        "js" | "mjs" | "cjs" => Ok(SymbolLang::Js),
        #[cfg(feature = "extra-langs")]
        "jsx" => Ok(SymbolLang::Jsx),
        #[cfg(feature = "extra-langs")]
        "ts" => Ok(SymbolLang::Ts),
        #[cfg(feature = "extra-langs")]
        "tsx" => Ok(SymbolLang::Tsx),
        _ => Err(SymbolError::UnsupportedLanguage(redact_path(path_or_ext))),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GoDirectiveMode {
    Current,
    LegacyV020,
}

/// Normalize a symbol body for semantics-preserving, formatting-tolerant hashing.
///
/// Never strips commas in any language:
/// - **Rust:** strips ordinary comments (`//`, `/* */`) while preserving
///   `DocComment` tokens (`///`, `//!`, `/** */`, emitting `\n` after line doc
///   comments), string/char literals verbatim, and collapses other whitespace
///   runs to a single ASCII space.
/// - **Go:** strips ordinary comments (replacing multiline block comments with
///   `\n` for ASI semantics), preserves declaration-bound leading `//go:`
///   directives (excluding foreign targeted `//go:linkname` /
///   `//go:linknamestd` directives when normalizing a specific symbol) and all
///   in-body `//go:` directives, drops leading file/tool directives
///   (`//go:build`, `//go:debug`, `//go:generate`, and file-level cgo linker
///   directives), preserves string/rune literals verbatim, drops
///   blank/comment-only lines, trims leading/trailing horizontal whitespace per
///   line, collapses internal horizontal whitespace, and preserves `\n` line
///   boundaries.
/// - **Python (`extra-langs`):** skips ordinary `#` comments, preserves
///   docstrings and decorators verbatim, emits raw slices inside f-string
///   `interpolation` and `format_specifier` nodes (skipping `comment` subtrees
///   only), preserves logical-line boundaries and CST block indentation depth
///   outside parens/brackets/braces, and falls back to the line-normalized
///   input if parsing hits a safety limit.
/// - **JS/TS/JSX/TSX (`extra-langs`):** skips ordinary comments (emitting `\n`
///   for multiline comments), emits `\n` across source rows for ASI semantics,
///   preserves `string`, `regex`, `jsx_text`, and `template_string` (skipping
///   `comment` subtrees inside substitutions) verbatim, omits extra spaces
///   around `{`/`}` inside `jsx_expression` nodes, and falls back to the
///   line-normalized input if parsing hits a safety limit.
fn normalize_line_endings_cow(text: &str) -> Cow<'_, str> {
    if !text.contains('\r') {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(normalize_line_endings(text))
    }
}

#[must_use]
pub fn normalize_symbol_body(lang: SymbolLang, raw: &str) -> String {
    let normalized = normalize_line_endings_cow(raw);
    match lang {
        SymbolLang::Rust => normalize_rust(&normalized),
        SymbolLang::Go => normalize_go_for_symbol(&normalized, None, GoDirectiveMode::Current),
        #[cfg(feature = "extra-langs")]
        other => extra::normalize_extra_checked(other, &normalized)
            .unwrap_or_else(|_| normalized.into_owned()),
    }
}

fn normalize_rust(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut ws_pending = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let (kind, end) = lex_one(SymbolLang::Rust, text, bytes, i, bytes[i]);
        let next = end.max(i + 1);
        let slice = text.get(i..next).unwrap_or_default();
        match kind {
            TokenKind::Whitespace | TokenKind::Comment => ws_pending = true,
            TokenKind::DocComment => {
                if !out.is_empty() && !out.ends_with('\n') && ws_pending {
                    out.push(' ');
                }
                out.push_str(slice);
                if slice.starts_with("///") || slice.starts_with("//!") {
                    out.push('\n');
                }
                ws_pending = false;
            }
            _ => {
                if !out.is_empty() && !out.ends_with('\n') && ws_pending {
                    out.push(' ');
                }
                out.push_str(slice);
                ws_pending = false;
            }
        }
        i = next;
    }
    out
}

fn normalize_go_for_symbol(text: &str, symbol_name: Option<&str>, mode: GoDirectiveMode) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut state = LineNormState::default();
    let mut saw_code = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let (kind, end) = lex_one(SymbolLang::Go, text, bytes, i, bytes[i]);
        let next = end.max(i + 1);
        let slice = text.get(i..next).unwrap_or_default();
        match kind {
            TokenKind::Comment => {
                if slice.contains('\n') {
                    state.flush(&mut out);
                } else if state.has_code {
                    state.pending_hws = true;
                }
            }
            // Drop excluded directives and foreign targeted linknames before the
            // declaration's first code token, while preserving in-body directives.
            // LegacyV020 retains all directives verbatim to validate v0.2.0 anchors.
            TokenKind::Directive
                if mode == GoDirectiveMode::Current
                    && !saw_code
                    && (!is_go_declaration_directive(slice)
                        || symbol_name.is_some_and(|sym| {
                            go_linkname_target(slice).is_some_and(|target| target.as_ref() != sym)
                        })) => {}
            TokenKind::Whitespace => {
                for (seg_idx, seg) in slice.split('\n').enumerate() {
                    if seg_idx > 0 {
                        state.flush(&mut out);
                    }
                    if !seg.is_empty() && state.has_code {
                        state.pending_hws = true;
                    }
                }
            }
            _ => {
                if kind != TokenKind::Directive {
                    saw_code = true;
                }
                if state.has_code && state.pending_hws {
                    state.buf.push(' ');
                }
                state.buf.push_str(slice);
                state.has_code = true;
                state.pending_hws = false;
            }
        }
        i = next;
    }
    state.flush(&mut out);
    out
}

#[derive(Default)]
struct LineNormState {
    has_code: bool,
    pending_hws: bool,
    buf: String,
}

impl LineNormState {
    fn flush(&mut self, out: &mut String) {
        if self.has_code {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(self.buf.trim_end_matches([' ', '\t']));
        }
        self.has_code = false;
        self.pending_hws = false;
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
    let normalized = normalize_line_endings_cow(source_text);
    #[cfg(feature = "extra-langs")]
    if !matches!(lang, SymbolLang::Rust | SymbolLang::Go) {
        return extra::extract_extra_symbols_finalized(lang, &normalized, MAX_LIST_BODY_BYTES);
    }
    let raw_items = scan_raw_symbols_with_mode(lang, &normalized, GoDirectiveMode::Current)?;
    let mut total_bytes = 0usize;
    let mut out = Vec::with_capacity(raw_items.len());
    let mut last_hashes: Option<((usize, usize), String, String)> = None;
    for item in raw_items {
        let body_len = raw_symbol_body_len(&item);
        total_bytes = total_bytes.saturating_add(body_len);
        if total_bytes > MAX_LIST_BODY_BYTES {
            return Err(SymbolError::ParseLimitExceeded(
                "cumulative extracted symbol bodies exceed 32 MiB".to_owned(),
            ));
        }
        // attach_go_linknames sets linkname_leading = Some(...) on every symbol targeted by
        // //go:linkname(std), so items sharing a span with None drop the same linknames.
        let extraction = if item.shared_leading.is_none() && item.linkname_leading.is_none() {
            let span = (item.start_byte, item.end_byte);
            if let Some((_, prev_sha, prev_norm)) =
                last_hashes.as_ref().filter(|(s, _, _)| *s == span)
            {
                let raw_body = build_raw_body(&normalized, &item);
                SymbolExtraction {
                    name: item.name,
                    qualified_name: item.qualified_name,
                    start_line: item.start_line,
                    end_line: item.end_line,
                    raw_body,
                    sha256: prev_sha.clone(),
                    normalized_sha256: prev_norm.clone(),
                }
            } else {
                let ext = finalize_extraction(lang, &normalized, item, GoDirectiveMode::Current)?;
                last_hashes = Some((span, ext.sha256.clone(), ext.normalized_sha256.clone()));
                ext
            }
        } else {
            last_hashes = None;
            finalize_extraction(lang, &normalized, item, GoDirectiveMode::Current)?
        };
        out.push(extraction);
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
    extract_symbol_impl(
        path_or_ext,
        source_text,
        query,
        true,
        GoDirectiveMode::Current,
    )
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
    extract_symbol_impl(
        path_or_ext,
        source_text,
        qualified_name,
        false,
        GoDirectiveMode::Current,
    )
}

/// Extract a Go symbol using `v0.2.0` directive-attachment and normalization
/// semantics so unchanged files anchored by `v0.2.0` remain valid after the
/// fail-safe denylist and file-wide `//go:linkname` change.
pub(crate) fn extract_symbol_exact_legacy_go_v020(
    path_or_ext: &str,
    source_text: &str,
    qualified_name: &str,
) -> Result<SymbolExtraction, SymbolError> {
    if detect_language(path_or_ext)? != SymbolLang::Go {
        return Err(SymbolError::UnsupportedLanguage(redact_path(path_or_ext)));
    }
    extract_symbol_impl(
        path_or_ext,
        source_text,
        qualified_name,
        false,
        GoDirectiveMode::LegacyV020,
    )
}

fn extract_symbol_impl(
    path_or_ext: &str,
    source_text: &str,
    query: &str,
    allow_bare_fallback: bool,
    mode: GoDirectiveMode,
) -> Result<SymbolExtraction, SymbolError> {
    validate_symbol_name(query)?;
    let lang = detect_language(path_or_ext)?;
    let normalized = normalize_line_endings_cow(source_text);
    #[cfg(feature = "extra-langs")]
    if !matches!(lang, SymbolLang::Rust | SymbolLang::Go) {
        return extra::extract_extra_symbol_finalized(
            lang,
            &normalized,
            query,
            allow_bare_fallback,
        );
    }
    let raw_items = scan_raw_symbols_with_mode(lang, &normalized, mode)?;

    let exact: Vec<&RawSymbol> = raw_items
        .iter()
        .filter(|sym| sym.qualified_name == query)
        .collect();
    if let Some(res) = resolve_raw_matches(lang, &normalized, query, exact, mode) {
        return res;
    }

    if allow_bare_fallback {
        let bare: Vec<&RawSymbol> = raw_items.iter().filter(|sym| sym.name == query).collect();
        if let Some(res) = resolve_raw_matches(lang, &normalized, query, bare, mode) {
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
    mode: GoDirectiveMode,
) -> Option<Result<SymbolExtraction, SymbolError>> {
    match matches.len() {
        0 => None,
        1 => matches
            .into_iter()
            .next()
            .map(|sym| finalize_extraction(lang, normalized, sym.clone(), mode)),
        _ => {
            let mut candidates: Vec<String> = matches
                .into_iter()
                .map(|sym| redact_candidate(&sym.qualified_name))
                .collect();
            candidates.sort();
            candidates.dedup();
            if candidates.len() > MAX_AMBIGUITY_CANDIDATES {
                let extra = candidates.len() - MAX_AMBIGUITY_CANDIDATES;
                candidates.truncate(MAX_AMBIGUITY_CANDIDATES);
                candidates.push(format!("... (+{extra} more)"));
            }
            Some(Err(SymbolError::Ambiguous {
                name: redact_symbol(query),
                candidates,
            }))
        }
    }
}

fn scan_raw_symbols_with_mode(
    lang: SymbolLang,
    normalized: &str,
    mode: GoDirectiveMode,
) -> Result<Vec<RawSymbol>, SymbolError> {
    let lines = LineIndex::new(normalized);
    let all_tokens = lex(lang, normalized)?;
    let toks = build_significant_tokens(lang, normalized, &all_tokens, mode);
    let delim_matches = compute_delim_matches(normalized, &toks)?;
    let mut budget = ScanBudget::new();
    match lang {
        SymbolLang::Rust => extract_rust(normalized, &lines, &toks, &delim_matches, &mut budget),
        SymbolLang::Go => {
            let mut items =
                extract_go(normalized, &lines, &toks, &delim_matches, mode, &mut budget)?;
            if mode == GoDirectiveMode::Current {
                attach_go_linknames(normalized, &lines, &all_tokens, &mut items);
            }
            Ok(items)
        }
        #[cfg(feature = "extra-langs")]
        _ => Ok(Vec::new()),
    }
}

type ByteSpan = (usize, usize);

#[derive(Clone)]
struct SharedDirectives {
    spans: Rc<[ByteSpan]>,
    byte_len: usize,
}

impl SharedDirectives {
    fn from_spans(spans: Vec<ByteSpan>) -> Option<Self> {
        if spans.is_empty() {
            return None;
        }
        let mut byte_len = 0usize;
        for &(s, e) in &spans {
            byte_len = byte_len
                .saturating_add(e.saturating_sub(s))
                .saturating_add(1);
        }
        Some(Self {
            spans: Rc::from(spans),
            byte_len,
        })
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
    shared_leading: Option<SharedDirectives>,
    linkname_leading: Option<SharedDirectives>,
}

fn for_each_extra_leading_span(item: &RawSymbol, mut f: impl FnMut(ByteSpan)) {
    let a = item.shared_leading.as_ref().map_or(&[][..], |d| &d.spans);
    let b = item.linkname_leading.as_ref().map_or(&[][..], |d| &d.spans);
    let mut last_span: Option<ByteSpan> = None;
    let mut emit = |span: ByteSpan| {
        if (span.0 >= item.start_byte && span.1 <= item.end_byte) || last_span == Some(span) {
            return;
        }
        last_span = Some(span);
        f(span);
    };
    let (mut ai, mut bi) = (0usize, 0usize);
    while ai < a.len() && bi < b.len() {
        if a[ai] <= b[bi] {
            emit(a[ai]);
            ai += 1;
        } else {
            emit(b[bi]);
            bi += 1;
        }
    }
    for &span in &a[ai..] {
        emit(span);
    }
    for &span in &b[bi..] {
        emit(span);
    }
}

fn raw_symbol_body_len(item: &RawSymbol) -> usize {
    let base = item.end_byte.saturating_sub(item.start_byte);
    match (&item.shared_leading, &item.linkname_leading) {
        (None, None) => base,
        (Some(shared), None) => base.saturating_add(shared.byte_len),
        (None, Some(linkname))
            if linkname
                .spans
                .last()
                .is_none_or(|&(_, e)| e <= item.start_byte)
                || linkname
                    .spans
                    .first()
                    .is_none_or(|&(s, _)| s >= item.end_byte) =>
        {
            base.saturating_add(linkname.byte_len)
        }
        _ => {
            let mut len = base;
            for_each_extra_leading_span(item, |(s, e)| {
                len = len.saturating_add(e.saturating_sub(s)).saturating_add(1);
            });
            len
        }
    }
}

fn build_raw_body(text: &str, item: &RawSymbol) -> String {
    let body = text.get(item.start_byte..item.end_byte).unwrap_or_default();
    if item.shared_leading.is_none() && item.linkname_leading.is_none() {
        return body.to_owned();
    }
    let mut raw_body = String::with_capacity(raw_symbol_body_len(item));
    for_each_extra_leading_span(item, |(s, e)| {
        raw_body.push_str(text.get(s..e).unwrap_or_default());
        raw_body.push('\n');
    });
    raw_body.push_str(body);
    raw_body
}

fn finalize_extraction(
    lang: SymbolLang,
    text: &str,
    item: RawSymbol,
    mode: GoDirectiveMode,
) -> Result<SymbolExtraction, SymbolError> {
    let raw_body = build_raw_body(text, &item);
    let sha256 = sha256_normalized(&raw_body);
    let norm_body = match lang {
        SymbolLang::Rust => normalize_rust(&raw_body),
        SymbolLang::Go => normalize_go_for_symbol(&raw_body, Some(&item.qualified_name), mode),
        #[cfg(feature = "extra-langs")]
        other => extra::normalize_extra_checked(other, &raw_body)?,
    };
    let normalized_sha256 = sha256_normalized(&norm_body);
    Ok(SymbolExtraction {
        name: item.name,
        qualified_name: item.qualified_name,
        start_line: item.start_line,
        end_line: item.end_line,
        raw_body,
        sha256,
        normalized_sha256,
    })
}

struct LineIndex {
    starts: Vec<usize>,
}

impl LineIndex {
    fn new(text: &str) -> Self {
        let mut starts = vec![0usize];
        for (idx, _) in text.match_indices('\n') {
            starts.push(idx + 1);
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

struct ScanBudget {
    remaining: usize,
}

impl ScanBudget {
    fn new() -> Self {
        Self {
            remaining: MAX_SCAN_STEPS,
        }
    }

    fn step(&mut self) -> Result<(), SymbolError> {
        self.charge(1)
    }

    fn charge(&mut self, steps: usize) -> Result<(), SymbolError> {
        if steps > self.remaining {
            self.remaining = 0;
            return Err(SymbolError::ParseLimitExceeded(format!(
                "scan exceeded {MAX_SCAN_STEPS} steps"
            )));
        }
        self.remaining -= steps;
        Ok(())
    }

    #[cfg(feature = "extra-langs")]
    fn remaining(&self) -> usize {
        self.remaining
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

fn join_path_bounded(prefix: Option<&str>, sep: &str, name: &str) -> Option<String> {
    if name.len() > MAX_SYMBOL_NAME_LEN {
        return None;
    }
    match prefix {
        Some(p) if !p.is_empty() => {
            let total = p.len().saturating_add(sep.len()).saturating_add(name.len());
            if total > MAX_SYMBOL_NAME_LEN {
                return None;
            }
            Some(format!("{p}{sep}{name}"))
        }
        _ => Some(name.to_owned()),
    }
}

fn push_bounded_symbol(
    lines: &LineIndex,
    prefix: Option<&str>,
    sep: &str,
    name: &str,
    start_byte: usize,
    end_byte: usize,
    out: &mut Vec<RawSymbol>,
) {
    push_bounded_symbol_with_leading(lines, prefix, sep, name, (start_byte, end_byte), None, out);
}

fn push_bounded_symbol_with_leading(
    lines: &LineIndex,
    prefix: Option<&str>,
    sep: &str,
    name: &str,
    span: ByteSpan,
    shared_leading: Option<SharedDirectives>,
    out: &mut Vec<RawSymbol>,
) {
    let Some(qualified_name) = join_path_bounded(prefix, sep, name) else {
        return;
    };
    let (start_byte, end_byte) = span;
    let line_start = shared_leading
        .as_ref()
        .and_then(|d| d.spans.first())
        .map_or(start_byte, |&(s, _)| s.min(start_byte));
    let start_line = lines.line_of(line_start);
    let end_line = lines.span_lines(start_byte, end_byte).1;
    out.push(RawSymbol {
        name: name.to_owned(),
        qualified_name,
        start_line,
        end_line,
        start_byte,
        end_byte,
        shared_leading,
        linkname_leading: None,
    });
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
    DocComment,
    Directive,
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

#[derive(Clone, Copy)]
struct SigTok {
    tok: Token,
    attached_start: usize,
}

impl SigTok {
    fn slice(self, text: &str) -> &str {
        self.tok.slice(text)
    }

    fn start(self) -> usize {
        self.tok.start
    }

    fn end(self) -> usize {
        self.tok.end
    }

    fn kind(self) -> TokenKind {
        self.tok.kind
    }
}

fn lex(lang: SymbolLang, text: &str) -> Result<Vec<Token>, SymbolError> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if tokens.len() >= MAX_LEX_TOKENS {
            return Err(SymbolError::ParseLimitExceeded(format!(
                "token count exceeds {MAX_LEX_TOKENS}"
            )));
        }
        let start = i;
        let b = bytes[i];
        let (kind, end) = lex_one(lang, text, bytes, i, b);
        tokens.push(Token { kind, start, end });
        i = end.max(start + 1);
    }
    Ok(tokens)
}

fn is_rust_pattern_whitespace(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n'
            | '\x0B'
            | '\x0C'
            | '\r'
            | ' '
            | '\u{0085}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

fn lex_one(lang: SymbolLang, text: &str, bytes: &[u8], i: usize, b: u8) -> (TokenKind, usize) {
    if lang == SymbolLang::Rust {
        if let Some(rest) = text.get(i..) {
            let mut end = 0usize;
            for ch in rest.chars() {
                if !is_rust_pattern_whitespace(ch) {
                    break;
                }
                end += ch.len_utf8();
            }
            if end > 0 {
                return (TokenKind::Whitespace, i + end);
            }
        }
    } else if b.is_ascii_whitespace() {
        let mut j = i + 1;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        return (TokenKind::Whitespace, j);
    }
    if let Some(comment) = try_lex_comment(lang, bytes, i) {
        return comment;
    }
    if let Some(end) = try_lex_string(lang, text, bytes, i) {
        return (TokenKind::StringLit, end);
    }
    if lang == SymbolLang::Rust {
        if let Some(end) = try_lex_rust_raw_ident(bytes, i) {
            return (TokenKind::Ident, end);
        }
    }
    if is_ident_start(b) {
        let mut j = i + 1;
        while j < bytes.len() && is_ident_continue(bytes[j]) {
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

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn try_lex_rust_raw_ident(bytes: &[u8], i: usize) -> Option<usize> {
    let prev_is_ident = i > 0 && is_ident_continue(bytes[i - 1]);
    if prev_is_ident || bytes.get(i..i + 2) != Some(b"r#") {
        return None;
    }
    let first = *bytes.get(i + 2)?;
    if !is_ident_start(first) {
        return None;
    }
    let mut j = i + 3;
    while j < bytes.len() && is_ident_continue(bytes[j]) {
        j += 1;
    }
    Some(j)
}

fn try_lex_multi_punct(lang: SymbolLang, bytes: &[u8], i: usize) -> Option<usize> {
    match lang {
        SymbolLang::Go => {
            matches!(bytes.get(i..i + 2), Some(b"&&" | b"||" | b"++" | b"--")).then_some(i + 2)
        }
        SymbolLang::Rust => {
            matches!(bytes.get(i..i + 2), Some(b"=>" | b"&&" | b"||")).then_some(i + 2)
        }
        #[cfg(feature = "extra-langs")]
        _ => None,
    }
}

fn try_lex_comment(lang: SymbolLang, bytes: &[u8], i: usize) -> Option<(TokenKind, usize)> {
    let b = *bytes.get(i)?;
    if b != b'/' {
        return None;
    }
    match lang {
        SymbolLang::Rust => {
            if bytes.get(i + 1) == Some(&b'/') {
                let end = scan_to_eol(bytes, i + 2);
                let third = bytes.get(i + 2).copied();
                let is_outer_doc = third == Some(b'/') && bytes.get(i + 3) != Some(&b'/');
                let is_inner_doc = third == Some(b'!');
                let kind = if is_outer_doc || is_inner_doc {
                    TokenKind::DocComment
                } else {
                    TokenKind::Comment
                };
                return Some((kind, end));
            }
            if bytes.get(i + 1) == Some(&b'*') {
                let end = scan_nested_block_comment(bytes, i + 2);
                let is_empty_doc = bytes.get(i..i + 4) == Some(b"/**/");
                let third = bytes.get(i + 2).copied();
                let is_outer_doc =
                    !is_empty_doc && third == Some(b'*') && bytes.get(i + 3) != Some(&b'*');
                let is_inner_doc = third == Some(b'!');
                let kind = if is_outer_doc || is_inner_doc {
                    TokenKind::DocComment
                } else {
                    TokenKind::Comment
                };
                return Some((kind, end));
            }
            None
        }
        SymbolLang::Go => {
            if bytes.get(i + 1) == Some(&b'/') {
                let end = scan_to_eol(bytes, i + 2);
                let kind = if bytes.get(i..i + 5) == Some(b"//go:") {
                    TokenKind::Directive
                } else {
                    TokenKind::Comment
                };
                return Some((kind, end));
            }
            if bytes.get(i + 1) == Some(&b'*') {
                return Some((TokenKind::Comment, scan_flat_block_comment(bytes, i + 2)));
            }
            None
        }
        #[cfg(feature = "extra-langs")]
        _ => None,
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
        #[cfg(feature = "extra-langs")]
        _ => None,
    }
}

fn try_lex_rust_string(text: &str, bytes: &[u8], i: usize) -> Option<usize> {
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
    if b == b'"' || b == b'\'' {
        return Some(scan_escaped_quote(bytes, i + 1, b));
    }
    None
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

/// Filter tokens to code tokens in one linear pass while attaching leading
/// Rust outer doc comments (`///`, `/** */`) or Go declaration-bound `//go:`
/// directives across intervening blank lines and ordinary comments.
fn build_significant_tokens(
    lang: SymbolLang,
    text: &str,
    tokens: &[Token],
    mode: GoDirectiveMode,
) -> Vec<SigTok> {
    let mut out = Vec::with_capacity(tokens.len());
    let mut pending_start: Option<usize> = None;

    for &tok in tokens {
        match tok.kind {
            TokenKind::DocComment if lang == SymbolLang::Rust => {
                let s = tok.slice(text);
                if !s.starts_with("//!") && !s.starts_with("/*!") && pending_start.is_none() {
                    pending_start = Some(tok.start);
                }
            }
            TokenKind::Directive
                if lang == SymbolLang::Go
                    && (mode == GoDirectiveMode::LegacyV020
                        || (is_go_declaration_directive(tok.slice(text))
                            && go_linkname_target(tok.slice(text)).is_none())) =>
            {
                if pending_start.is_none() {
                    pending_start = Some(tok.start);
                }
            }
            TokenKind::Whitespace
            | TokenKind::Comment
            | TokenKind::DocComment
            | TokenKind::Directive => {}
            _ => {
                let attached_start = pending_start.take().unwrap_or(tok.start);
                out.push(SigTok {
                    tok,
                    attached_start,
                });
            }
        }
    }
    out
}

fn is_go_file_or_tool_directive(s: &str) -> bool {
    const EXCLUDED: &[&str] = &[
        "//go:build",
        "//go:debug",
        "//go:generate",
        "//go:cgo_export_static",
        "//go:cgo_export_dynamic",
        "//go:cgo_import_static",
        "//go:cgo_import_dynamic",
        "//go:cgo_dynamic_linker",
        "//go:cgo_ldflag",
    ];
    EXCLUDED.iter().any(|prefix| {
        s.strip_prefix(prefix)
            .is_some_and(|rest| rest.bytes().next().is_none_or(|b| b.is_ascii_whitespace()))
    })
}

fn is_go_declaration_directive(s: &str) -> bool {
    s.starts_with("//go:") && !is_go_file_or_tool_directive(s)
}

/// Precompute matching indices for `(`, `[`, `{` in a single linear stack pass,
/// enforcing [`MAX_NESTING_DEPTH`] so every delimiter lookup is `O(1)`.
fn compute_delim_matches(text: &str, toks: &[SigTok]) -> Result<Vec<usize>, SymbolError> {
    let mut matches = vec![UNMATCHED; toks.len()];
    let mut stack: Vec<(u8, usize)> = Vec::new();
    for (idx, st) in toks.iter().enumerate() {
        match st.slice(text) {
            "(" => {
                check_depth(stack.len() + 1)?;
                stack.push((b'(', idx));
            }
            "[" => {
                check_depth(stack.len() + 1)?;
                stack.push((b'[', idx));
            }
            "{" => {
                check_depth(stack.len() + 1)?;
                stack.push((b'{', idx));
            }
            ")" => pair_delim(&mut stack, &mut matches, b'(', idx),
            "]" => pair_delim(&mut stack, &mut matches, b'[', idx),
            "}" => pair_delim(&mut stack, &mut matches, b'{', idx),
            _ => {}
        }
    }
    Ok(matches)
}

fn pair_delim(stack: &mut Vec<(u8, usize)>, matches: &mut [usize], open: u8, close_idx: usize) {
    if stack.last().is_some_and(|&(b, _)| b == open) {
        if let Some((_, open_idx)) = stack.pop() {
            if let Some(slot) = matches.get_mut(open_idx) {
                *slot = close_idx;
            }
            if let Some(slot) = matches.get_mut(close_idx) {
                *slot = open_idx;
            }
        }
    }
}

fn lookup_match(delim_matches: &[usize], open_idx: usize) -> Option<usize> {
    delim_matches
        .get(open_idx)
        .copied()
        .filter(|&m| m != UNMATCHED)
}

fn skip_angle_group(
    text: &str,
    toks: &[SigTok],
    delim_matches: &[usize],
    open_idx: usize,
    budget: &mut ScanBudget,
) -> Result<usize, SymbolError> {
    if toks.get(open_idx).map(|t| t.slice(text)) != Some("<") {
        return Ok(open_idx);
    }
    let mut depth = 0usize;
    let mut idx = open_idx;
    while idx < toks.len() {
        budget.step()?;
        let s = toks[idx].slice(text);
        if depth > 0 && matches!(s, "{" | "(" | "[") {
            idx = lookup_match(delim_matches, idx).map_or(toks.len(), |c| c + 1);
            continue;
        }
        if s == "<" {
            depth += 1;
            check_depth(depth)?;
        } else if s == ">" && toks.get(idx.wrapping_sub(1)).map(|t| t.slice(text)) != Some("-") {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Ok(idx + 1);
            }
        }
        idx += 1;
    }
    Ok(toks.len())
}

// ---------------------------------------------------------------------------
// Rust extractor (iterative worklist, O(1) delim lookup, bounded names)
// ---------------------------------------------------------------------------

struct RustFrame {
    cursor: usize,
    end: usize,
    mod_prefix: Option<String>,
    impl_type: Option<String>,
    overflowed: bool,
    attr_start_byte: Option<usize>,
}

fn extract_rust(
    text: &str,
    lines: &LineIndex,
    toks: &[SigTok],
    delim_matches: &[usize],
    budget: &mut ScanBudget,
) -> Result<Vec<RawSymbol>, SymbolError> {
    let mut out = Vec::new();
    let mut stack = vec![RustFrame {
        cursor: 0,
        end: toks.len(),
        mod_prefix: None,
        impl_type: None,
        overflowed: false,
        attr_start_byte: None,
    }];

    while let Some(frame) = stack.last_mut() {
        budget.step()?;
        if frame.cursor >= frame.end {
            stack.pop();
            continue;
        }
        let i = frame.cursor;
        if toks[i].slice(text) == "#" && toks.get(i + 1).map(|t| t.slice(text)) == Some("[") {
            if frame.attr_start_byte.is_none() {
                frame.attr_start_byte = Some(toks[i].attached_start);
            }
            frame.cursor = lookup_match(delim_matches, i + 1).map_or(frame.end, |close| close + 1);
            continue;
        }
        if toks[i].slice(text) == "macro_rules"
            && toks.get(i + 1).map(|t| t.slice(text)) == Some("!")
        {
            frame.attr_start_byte = None;
            frame.cursor = skip_rust_macro_rules(text, toks, delim_matches, i, frame.end);
            continue;
        }
        let (kw_idx, kw) =
            match parse_rust_item_prefix(text, toks, delim_matches, i, frame.end, budget)? {
                Ok(found) => found,
                Err(stop_idx) => {
                    frame.attr_start_byte = None;
                    frame.cursor = stop_idx.max(i + 1);
                    continue;
                }
            };
        let item_start_byte = frame
            .attr_start_byte
            .take()
            .unwrap_or(toks[i].attached_start);
        let frame_end = frame.end;
        let mod_prefix = frame.mod_prefix.clone();
        let impl_type = frame.impl_type.clone();
        let overflowed = frame.overflowed;

        if kw == "impl" {
            let (next_cursor, child) = step_rust_impl(
                text,
                toks,
                delim_matches,
                kw_idx,
                frame_end,
                mod_prefix.as_deref(),
                overflowed,
                budget,
            )?;
            frame.cursor = next_cursor;
            if let Some(child_frame) = child {
                check_depth(stack.len() + 1)?;
                stack.push(child_frame);
            }
            continue;
        }
        if kw == "mod" {
            let (next_cursor, child) = step_rust_mod(
                text,
                toks,
                delim_matches,
                kw_idx,
                frame_end,
                mod_prefix.as_deref(),
                overflowed,
                budget,
            )?;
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
            toks,
            delim_matches,
            kw_idx,
            kw,
            frame_end,
            item_start_byte,
            mod_prefix.as_deref(),
            impl_type.as_deref(),
            overflowed,
            budget,
            &mut out,
        )?;
    }
    Ok(out)
}

fn is_ident_like_fragment(s: &str) -> bool {
    !s.is_empty()
        && s.chars().all(|c| {
            c == '_'
                || c.is_ascii_alphanumeric()
                || (!c.is_ascii() && !c.is_whitespace() && !is_rust_pattern_whitespace(c))
        })
}

fn starts_ident_like(s: &str) -> bool {
    s.chars().next().is_some_and(|c| {
        c == '_'
            || c.is_ascii_alphabetic()
            || (!c.is_ascii() && !c.is_whitespace() && !is_rust_pattern_whitespace(c))
    })
}

fn skip_rust_macro_name(text: &str, toks: &[SigTok], start: usize, end: usize) -> usize {
    if start >= end {
        return start;
    }
    let first = toks[start].slice(text);
    let mut k = if first == "r"
        && start + 2 < end
        && toks[start + 1].slice(text) == "#"
        && toks[start + 1].start() == toks[start].end()
        && toks[start + 2].start() == toks[start + 1].end()
        && is_ident_like_fragment(toks[start + 2].slice(text))
        && starts_ident_like(toks[start + 2].slice(text))
    {
        start + 3
    } else if toks[start].kind() == TokenKind::Ident
        || (toks[start].kind() == TokenKind::Other
            && is_ident_like_fragment(first)
            && starts_ident_like(first))
    {
        start + 1
    } else {
        return start;
    };
    while k < end
        && toks[k].start() == toks[k - 1].end()
        && matches!(toks[k].kind(), TokenKind::Ident | TokenKind::Other)
        && is_ident_like_fragment(toks[k].slice(text))
    {
        k += 1;
    }
    k
}

fn skip_rust_macro_rules(
    text: &str,
    toks: &[SigTok],
    delim_matches: &[usize],
    i: usize,
    end: usize,
) -> usize {
    let body_start = i + 2;
    let cand = skip_rust_macro_name(text, toks, body_start, end);
    // Require a macro delimiter immediately after the candidate name so malformed
    // inputs like `macro_rules! fn after() {}` do not swallow `fn`.
    let j = if cand < end && matches!(toks[cand].slice(text), "(" | "[" | "{") {
        cand
    } else {
        return body_start.max(i + 1).min(end);
    };
    let next = match lookup_match(delim_matches, j) {
        Some(close) => {
            let after = close + 1;
            if toks[j].slice(text) != "{" && after < end && toks[after].slice(text) == ";" {
                after + 1
            } else {
                after
            }
        }
        None => end,
    };
    next.max(i + 1).min(end)
}

fn parse_rust_item_prefix<'a>(
    text: &'a str,
    toks: &[SigTok],
    delim_matches: &[usize],
    mut i: usize,
    end: usize,
    budget: &mut ScanBudget,
) -> Result<Result<(usize, &'a str), usize>, SymbolError> {
    while i < end {
        budget.step()?;
        let s = toks[i].slice(text);
        match s {
            "pub" => {
                i += 1;
                if toks.get(i).map(|t| t.slice(text)) == Some("(") {
                    i = lookup_match(delim_matches, i).map_or(end, |c| c + 1);
                }
            }
            "default" | "async" | "unsafe" => i += 1,
            "safe"
                if matches!(
                    toks.get(i + 1).map(|t| t.slice(text)),
                    Some("fn" | "static")
                ) =>
            {
                i += 1;
            }
            "const" => {
                let next_s = toks.get(i + 1).map(|t| t.slice(text));
                if matches!(next_s, Some("fn" | "unsafe" | "async" | "extern")) {
                    i += 1;
                } else {
                    return Ok(Ok((i, "const")));
                }
            }
            "extern" => {
                i += 1;
                if toks
                    .get(i)
                    .is_some_and(|t| t.kind() == TokenKind::StringLit)
                {
                    i += 1;
                }
                if toks.get(i).map(|t| t.slice(text)) == Some("{") {
                    return Ok(Err(i));
                }
            }
            "fn" | "struct" | "enum" | "union" | "trait" | "static" | "type" | "impl" | "mod" => {
                return Ok(Ok((i, s)));
            }
            _ => return Ok(Err(i)),
        }
    }
    Ok(Err(end))
}

#[allow(clippy::too_many_arguments)]
fn step_rust_mod(
    text: &str,
    toks: &[SigTok],
    delim_matches: &[usize],
    kw_idx: usize,
    end: usize,
    mod_prefix: Option<&str>,
    parent_overflowed: bool,
    budget: &mut ScanBudget,
) -> Result<(usize, Option<RustFrame>), SymbolError> {
    let mod_name = toks
        .get(kw_idx + 1)
        .filter(|t| t.kind() == TokenKind::Ident)
        .map(|t| t.slice(text));
    let Some(term_idx) =
        find_rust_item_terminator(text, toks, delim_matches, kw_idx + 1, end, false, budget)?
    else {
        return Ok((end, None));
    };
    if toks[term_idx].slice(text) == "{" {
        let Some(close_idx) = lookup_match(delim_matches, term_idx) else {
            return Ok((end, None));
        };
        let (next_prefix, overflowed) = if parent_overflowed {
            (None, true)
        } else if let Some(name) = mod_name {
            match join_path_bounded(mod_prefix, "::", name) {
                Some(joined) => (Some(joined), false),
                None => (None, true),
            }
        } else {
            (mod_prefix.map(str::to_owned), false)
        };
        return Ok((
            close_idx + 1,
            Some(RustFrame {
                cursor: term_idx + 1,
                end: close_idx,
                mod_prefix: next_prefix,
                impl_type: None,
                overflowed,
                attr_start_byte: None,
            }),
        ));
    }
    Ok((term_idx + 1, None))
}

#[allow(clippy::too_many_arguments)]
fn step_rust_impl(
    text: &str,
    toks: &[SigTok],
    delim_matches: &[usize],
    kw_idx: usize,
    end: usize,
    mod_prefix: Option<&str>,
    parent_overflowed: bool,
    budget: &mut ScanBudget,
) -> Result<(usize, Option<RustFrame>), SymbolError> {
    let Some(open_idx) =
        find_rust_item_terminator(text, toks, delim_matches, kw_idx + 1, end, false, budget)?
    else {
        return Ok((end, None));
    };
    if toks[open_idx].slice(text) != "{" {
        return Ok((open_idx + 1, None));
    }
    let Some(close_idx) = lookup_match(delim_matches, open_idx) else {
        return Ok((end, None));
    };
    let (impl_type, overflowed) = if parent_overflowed {
        (None, true)
    } else {
        match parse_rust_impl_target(text, toks, delim_matches, kw_idx + 1, open_idx, budget)? {
            Some(target) => match join_path_bounded(mod_prefix, "::", &target) {
                Some(qualified) => (Some(qualified), false),
                None => (None, true),
            },
            None => (None, true),
        }
    };
    Ok((
        close_idx + 1,
        Some(RustFrame {
            cursor: open_idx + 1,
            end: close_idx,
            mod_prefix: mod_prefix.map(str::to_owned),
            impl_type,
            overflowed,
            attr_start_byte: None,
        }),
    ))
}

fn parse_rust_impl_target(
    text: &str,
    toks: &[SigTok],
    delim_matches: &[usize],
    mut i: usize,
    open_idx: usize,
    budget: &mut ScanBudget,
) -> Result<Option<String>, SymbolError> {
    if i < open_idx && toks[i].slice(text) == "<" {
        i = skip_angle_group(text, toks, delim_matches, i, budget)?.min(open_idx);
    }
    let mut header_end = open_idx;
    let mut for_idx = None;
    let mut angle = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut idx = i;
    while idx < open_idx {
        budget.step()?;
        let s = toks[idx].slice(text);
        if angle > 0 && matches!(s, "{" | "(" | "[") {
            idx = lookup_match(delim_matches, idx).map_or(open_idx, |c| c + 1);
            continue;
        }
        match s {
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
        idx += 1;
    }
    let target_start = for_idx.map_or(i, |for_pos| for_pos + 1);
    let mut segments = String::new();
    let mut j = target_start;
    while j < header_end {
        budget.step()?;
        let s = toks[j].slice(text);
        if s == "<" {
            j = skip_angle_group(text, toks, delim_matches, j, budget)?.min(header_end);
            continue;
        }
        if toks[j].kind() == TokenKind::Ident || s == ":" {
            if segments.len().saturating_add(s.len()) > MAX_SYMBOL_NAME_LEN {
                return Ok(None);
            }
            segments.push_str(s);
        }
        j += 1;
    }
    Ok((!segments.is_empty()).then_some(segments))
}

#[allow(clippy::too_many_arguments)]
fn handle_rust_named_item(
    text: &str,
    lines: &LineIndex,
    toks: &[SigTok],
    delim_matches: &[usize],
    kw_idx: usize,
    kw: &str,
    end: usize,
    item_start_byte: usize,
    mod_prefix: Option<&str>,
    impl_type: Option<&str>,
    overflowed: bool,
    budget: &mut ScanBudget,
    out: &mut Vec<RawSymbol>,
) -> Result<usize, SymbolError> {
    let mut name_idx = kw_idx + 1;
    if kw == "static" && toks.get(name_idx).map(|t| t.slice(text)) == Some("mut") {
        name_idx += 1;
    }
    let Some(name_tok) = toks.get(name_idx).filter(|t| t.kind() == TokenKind::Ident) else {
        return Ok(kw_idx + 1);
    };
    let name = name_tok.slice(text);
    let is_value_item = matches!(kw, "const" | "static" | "type");
    let Some(term_idx) = find_rust_item_terminator(
        text,
        toks,
        delim_matches,
        name_idx + 1,
        end,
        is_value_item,
        budget,
    )?
    else {
        return Ok(end);
    };
    let (end_idx, next_idx) = if toks[term_idx].slice(text) == "{" {
        let Some(close_idx) = lookup_match(delim_matches, term_idx) else {
            return Ok(end);
        };
        (close_idx, close_idx + 1)
    } else {
        (term_idx, term_idx + 1)
    };
    if !overflowed {
        let prefix = impl_type.or(mod_prefix);
        push_bounded_symbol(
            lines,
            prefix,
            "::",
            name,
            item_start_byte,
            toks[end_idx].end(),
            out,
        );
    }
    Ok(next_idx)
}

fn find_rust_item_terminator(
    text: &str,
    toks: &[SigTok],
    delim_matches: &[usize],
    start: usize,
    end: usize,
    wait_for_semi_after_eq: bool,
    budget: &mut ScanBudget,
) -> Result<Option<usize>, SymbolError> {
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut angle = 0usize;
    let mut brace = 0usize;
    let mut saw_eq = false;
    let mut idx = start;
    while idx < end {
        budget.step()?;
        let s = toks[idx].slice(text);
        if angle > 0 && matches!(s, "{" | "(" | "[") {
            idx = lookup_match(delim_matches, idx).map_or(end, |c| c + 1);
            continue;
        }
        match s {
            "(" => paren += 1,
            ")" => paren = paren.saturating_sub(1),
            "[" => bracket += 1,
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
        idx += 1;
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// Go extractor (O(1) delim lookup, bounded names, exact ASI, implicit const)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum GoDecl {
    Type,
    Const,
    Var,
}

fn extract_go(
    text: &str,
    lines: &LineIndex,
    toks: &[SigTok],
    delim_matches: &[usize],
    mode: GoDirectiveMode,
    budget: &mut ScanBudget,
) -> Result<Vec<RawSymbol>, SymbolError> {
    let ctx = GoScanCtx {
        text,
        lines,
        toks,
        mode,
    };
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < toks.len() {
        budget.step()?;
        let kw = toks[i].slice(text);
        match kw {
            "func" => i = handle_go_func(text, lines, toks, delim_matches, i, budget, &mut out)?,
            "type" => {
                i = handle_go_group_or_single(
                    &ctx,
                    delim_matches,
                    i,
                    GoDecl::Type,
                    budget,
                    &mut out,
                )?;
            }
            "const" => {
                i = handle_go_group_or_single(
                    &ctx,
                    delim_matches,
                    i,
                    GoDecl::Const,
                    budget,
                    &mut out,
                )?;
            }
            "var" => {
                i = handle_go_group_or_single(
                    &ctx,
                    delim_matches,
                    i,
                    GoDecl::Var,
                    budget,
                    &mut out,
                )?;
            }
            "{" => i = lookup_match(delim_matches, i).map_or(toks.len(), |c| c + 1),
            _ => i += 1,
        }
    }
    Ok(out)
}

fn is_go_asi_terminator(st: SigTok, s: &str) -> bool {
    match st.kind() {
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
    toks: &[SigTok],
    delim_matches: &[usize],
    kw_idx: usize,
    budget: &mut ScanBudget,
    out: &mut Vec<RawSymbol>,
) -> Result<usize, SymbolError> {
    let start_byte = toks[kw_idx].attached_start;
    let mut idx = kw_idx + 1;
    let mut receiver: Option<&str> = None;
    if toks.get(idx).map(|t| t.slice(text)) == Some("(") {
        let Some(close_recv) = lookup_match(delim_matches, idx) else {
            return Ok(toks.len());
        };
        receiver = parse_go_receiver_type(text, toks, delim_matches, idx + 1, close_recv, budget)?;
        idx = close_recv + 1;
    }
    let Some(name_tok) = toks.get(idx).filter(|t| t.kind() == TokenKind::Ident) else {
        return Ok(idx);
    };
    let name = name_tok.slice(text);
    let mut sig_idx = idx + 1;
    if toks.get(sig_idx).map(|t| t.slice(text)) == Some("[") {
        sig_idx = lookup_match(delim_matches, sig_idx).map_or(toks.len(), |c| c + 1);
    }
    if toks.get(sig_idx).map(|t| t.slice(text)) == Some("(") {
        sig_idx = lookup_match(delim_matches, sig_idx).map_or(toks.len(), |c| c + 1);
    }
    let end_idx = find_go_func_end(text, lines, toks, delim_matches, sig_idx, budget)?;
    push_bounded_symbol(
        lines,
        receiver,
        ".",
        name,
        start_byte,
        toks[end_idx].end(),
        out,
    );
    Ok(end_idx + 1)
}

fn find_go_func_end(
    text: &str,
    lines: &LineIndex,
    toks: &[SigTok],
    delim_matches: &[usize],
    start: usize,
    budget: &mut ScanBudget,
) -> Result<usize, SymbolError> {
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut prev_line = toks.get(start.saturating_sub(1)).map_or(1, |t| {
        lines.line_of(t.end().saturating_sub(1).max(t.start()))
    });
    let mut idx = start;
    while idx < toks.len() {
        budget.step()?;
        let tok = toks[idx];
        let s = tok.slice(text);
        let cur_line = lines.line_of(tok.start());
        if paren == 0 && bracket == 0 && cur_line > prev_line && idx > 0 {
            let prev_tok = toks[idx - 1];
            if s != "{" && is_go_asi_terminator(prev_tok, prev_tok.slice(text)) {
                return Ok(idx - 1);
            }
        }
        match s {
            "(" => paren += 1,
            ")" => paren = paren.saturating_sub(1),
            "[" => bracket += 1,
            "]" => bracket = bracket.saturating_sub(1),
            "{" if paren == 0 && bracket == 0 => {
                let prev_s = toks
                    .get(idx.wrapping_sub(1))
                    .map(|t| t.slice(text))
                    .unwrap_or_default();
                let close = lookup_match(delim_matches, idx)
                    .unwrap_or_else(|| toks.len().saturating_sub(1));
                if matches!(prev_s, "interface" | "struct") {
                    prev_line =
                        lines.line_of(toks[close].end().saturating_sub(1).max(toks[close].start()));
                    idx = close + 1;
                    continue;
                }
                return Ok(close);
            }
            ";" if paren == 0 && bracket == 0 => return Ok(idx),
            _ => {}
        }
        prev_line = lines.line_of(tok.end().saturating_sub(1).max(tok.start()));
        idx += 1;
    }
    Ok(toks.len().saturating_sub(1).max(start.saturating_sub(1)))
}

fn parse_go_receiver_type<'a>(
    text: &'a str,
    toks: &[SigTok],
    delim_matches: &[usize],
    start: usize,
    end: usize,
    budget: &mut ScanBudget,
) -> Result<Option<&'a str>, SymbolError> {
    let mut i = start;
    let mut last_ident: Option<&'a str> = None;
    while i < end {
        budget.step()?;
        let s = toks[i].slice(text);
        if s == "[" {
            i = lookup_match(delim_matches, i).map_or(end, |c| c + 1);
            continue;
        }
        if toks[i].kind() == TokenKind::Ident {
            last_ident = Some(s);
        }
        i += 1;
    }
    Ok(last_ident)
}

fn go_linkname_target(directive: &str) -> Option<Cow<'_, str>> {
    for prefix in ["//go:linknamestd", "//go:linkname"] {
        if let Some(rest) = directive.strip_prefix(prefix) {
            if rest.chars().next().is_some_and(char::is_whitespace) {
                let local = rest.split_whitespace().next()?;
                if let Some(inner) = local.strip_prefix("(*") {
                    if let Some((recv, method)) = inner.split_once(").") {
                        if !recv.is_empty() && !method.is_empty() {
                            return Some(Cow::Owned(format!("{recv}.{method}")));
                        }
                    }
                }
                return Some(Cow::Borrowed(local));
            }
        }
    }
    None
}

fn attach_go_linknames(
    text: &str,
    lines: &LineIndex,
    all_tokens: &[Token],
    items: &mut [RawSymbol],
) {
    let mut map: HashMap<String, Vec<ByteSpan>> = HashMap::new();
    for &tok in all_tokens {
        if tok.kind != TokenKind::Directive {
            continue;
        }
        let slice = tok.slice(text);
        if !is_go_declaration_directive(slice) {
            continue;
        }
        if let Some(target) = go_linkname_target(slice) {
            map.entry(target.into_owned())
                .or_default()
                .push((tok.start, tok.end));
        }
    }
    if map.is_empty() {
        return;
    }
    let shared_map: HashMap<String, SharedDirectives> = map
        .into_iter()
        .filter_map(|(k, spans)| SharedDirectives::from_spans(spans).map(|dirs| (k, dirs)))
        .collect();
    for sym in items {
        if let Some(dirs) = shared_map.get(&sym.qualified_name) {
            sym.linkname_leading = Some(dirs.clone());
            if let Some(&(first_s, _)) = dirs.spans.first() {
                if first_s < sym.start_byte {
                    sym.start_line = sym.start_line.min(lines.line_of(first_s));
                }
            }
            if let Some(&(last_s, last_e)) = dirs.spans.last() {
                if last_e > sym.end_byte {
                    sym.end_line = sym.end_line.max(lines.span_lines(last_s, last_e).1);
                }
            }
        }
    }
}

struct GoScanCtx<'a> {
    text: &'a str,
    lines: &'a LineIndex,
    toks: &'a [SigTok],
    mode: GoDirectiveMode,
}

fn collect_go_group_shared_directives(
    text: &str,
    block_start: usize,
    kw_start: usize,
) -> Result<Option<SharedDirectives>, SymbolError> {
    let mut spans = Vec::new();
    let prefix = text.get(block_start..kw_start).unwrap_or_default();
    for tok in lex(SymbolLang::Go, prefix)? {
        if tok.kind != TokenKind::Directive {
            continue;
        }
        let slice = prefix.get(tok.start..tok.end).unwrap_or_default();
        if is_go_declaration_directive(slice) && go_linkname_target(slice).is_none() {
            spans.push((block_start + tok.start, block_start + tok.end));
        }
    }
    Ok(SharedDirectives::from_spans(spans))
}

fn emit_go_group_specs(
    ctx: &GoScanCtx<'_>,
    specs: &[(usize, usize, bool)],
    block_span: ByteSpan,
    anchor_whole_block: bool,
    shared: Option<&SharedDirectives>,
    out: &mut Vec<RawSymbol>,
) {
    for &(spec_idx, spec_end, _) in specs {
        let name = ctx.toks[spec_idx].slice(ctx.text);
        if name == "_" {
            continue;
        }
        if anchor_whole_block {
            push_bounded_symbol(ctx.lines, None, "", name, block_span.0, block_span.1, out);
        } else {
            push_bounded_symbol_with_leading(
                ctx.lines,
                None,
                "",
                name,
                (ctx.toks[spec_idx].attached_start, ctx.toks[spec_end].end()),
                shared.cloned(),
                out,
            );
        }
    }
}

fn handle_go_group_or_single(
    ctx: &GoScanCtx<'_>,
    delim_matches: &[usize],
    kw_idx: usize,
    decl: GoDecl,
    budget: &mut ScanBudget,
    out: &mut Vec<RawSymbol>,
) -> Result<usize, SymbolError> {
    let text = ctx.text;
    let lines = ctx.lines;
    let toks = ctx.toks;
    let is_type = decl == GoDecl::Type;
    let block_start = toks[kw_idx].attached_start;
    if toks.get(kw_idx + 1).map(|t| t.slice(text)) == Some("(") {
        let Some(close_idx) = lookup_match(delim_matches, kw_idx + 1) else {
            return Ok(toks.len());
        };
        let mut specs = Vec::new();
        let mut i = kw_idx + 2;
        while i < close_idx {
            budget.step()?;
            if toks[i].kind() == TokenKind::Ident {
                let spec_end = find_go_decl_end(
                    text,
                    lines,
                    &toks[..close_idx],
                    delim_matches,
                    i + 1,
                    is_type,
                    budget,
                )?
                .min(close_idx.saturating_sub(1));
                let has_eq = spec_end > i
                    && toks
                        .get(i + 1..=spec_end)
                        .is_some_and(|slice| slice.iter().any(|t| t.slice(text) == "="));
                specs.push((i, spec_end, has_eq));
                i = spec_end + 1;
            } else {
                i += 1;
            }
        }
        let anchor_whole_block = decl == GoDecl::Const
            && (toks[kw_idx + 2..close_idx]
                .iter()
                .any(|t| t.kind() == TokenKind::Ident && t.slice(text) == "iota")
                || specs.iter().any(|(_, _, has_eq)| !has_eq));
        let shared = if ctx.mode == GoDirectiveMode::Current
            && !anchor_whole_block
            && block_start < toks[kw_idx].start()
        {
            collect_go_group_shared_directives(text, block_start, toks[kw_idx].start())?
        } else {
            None
        };
        emit_go_group_specs(
            ctx,
            &specs,
            (block_start, toks[close_idx].end()),
            anchor_whole_block,
            shared.as_ref(),
            out,
        );
        return Ok(close_idx + 1);
    }
    let Some(name_tok) = toks
        .get(kw_idx + 1)
        .filter(|t| t.kind() == TokenKind::Ident)
    else {
        return Ok(kw_idx + 1);
    };
    let name = name_tok.slice(text);
    let end_idx = find_go_decl_end(
        text,
        lines,
        toks,
        delim_matches,
        kw_idx + 2,
        is_type,
        budget,
    )?;
    push_bounded_symbol(lines, None, "", name, block_start, toks[end_idx].end(), out);
    Ok(end_idx + 1)
}

fn find_go_decl_end(
    text: &str,
    lines: &LineIndex,
    toks: &[SigTok],
    delim_matches: &[usize],
    start: usize,
    stop_at_body_brace: bool,
    budget: &mut ScanBudget,
) -> Result<usize, SymbolError> {
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    let mut prev_line = toks.get(start.saturating_sub(1)).map_or(1, |t| {
        lines.line_of(t.end().saturating_sub(1).max(t.start()))
    });
    for (idx, tok) in toks.iter().enumerate().skip(start) {
        budget.step()?;
        let s = tok.slice(text);
        let cur_line = lines.line_of(tok.start());
        if paren == 0 && bracket == 0 && brace == 0 && cur_line > prev_line && idx > 0 {
            let prev_tok = toks[idx - 1];
            if s != "{" && is_go_asi_terminator(prev_tok, prev_tok.slice(text)) {
                return Ok(idx - 1);
            }
        }
        match s {
            "(" => paren += 1,
            ")" => paren = paren.saturating_sub(1),
            "[" => bracket += 1,
            "]" => bracket = bracket.saturating_sub(1),
            "{" => {
                if stop_at_body_brace && paren == 0 && bracket == 0 && brace == 0 {
                    return Ok(lookup_match(delim_matches, idx)
                        .unwrap_or_else(|| toks.len().saturating_sub(1)));
                }
                brace += 1;
            }
            "}" if brace > 0 => brace -= 1,
            ";" if paren == 0 && bracket == 0 && brace == 0 => return Ok(idx),
            _ => {}
        }
        prev_line = lines.line_of(tok.end().saturating_sub(1).max(tok.start()));
    }
    Ok(toks.len().saturating_sub(1).max(start.saturating_sub(1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_symbol_body_len_matches_build_raw_body_exact() -> Result<(), SymbolError> {
        let cases = [
            (
                "embedded_linkname",
                "package p\n//go:noinline\n//go:linkname F q.Old\nfunc F() {}\n",
            ),
            (
                "shared_and_linkname",
                "package p\n//go:notinheap\n//go:linkname F q.Old\nvar (\n    //go:embed a.txt\n    F string\n)\n",
            ),
            (
                "trailing_linkname",
                "package p\nfunc F() int { return 1 }\n//go:linkname F q.Old\n",
            ),
            (
                "iota_with_foreign_linkname",
                "package p\n//go:noinline\n//go:linkname B q.Old\nconst (\n    A = iota\n    B\n)\n",
            ),
        ];
        for (label, src) in cases {
            let items = scan_raw_symbols_with_mode(SymbolLang::Go, src, GoDirectiveMode::Current)?;
            assert!(!items.is_empty(), "{label}");
            for item in items {
                assert_eq!(
                    raw_symbol_body_len(&item),
                    build_raw_body(src, &item).len(),
                    "{label}:{}",
                    item.qualified_name
                );
            }
        }
        Ok(())
    }

    #[test]
    fn redact_candidate_redacts_secrets_emails_and_home_paths() {
        assert_eq!(redact_candidate("A.person@example.org.B"), "[redacted]");
        let fake_home = concat!("ns./ho", "me/alice/repo");
        assert_eq!(redact_candidate(fake_home), "[redacted]");
        let fake_tok = ["ghp_", "0123456789abcdef01234567"].concat();
        assert_eq!(redact_candidate(&fake_tok), "[redacted]");
        assert_eq!(redact_candidate("Worker.run"), "Worker.run");
    }
}
