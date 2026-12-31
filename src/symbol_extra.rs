#![forbid(unsafe_code)]
//! `tree-sitter`-backed symbol extraction and normalization for Python and
//! JS/TS/JSX/TSX, enabled strictly behind the `extra-langs` Cargo feature.
//!
//! All tree traversals are strictly iterative (`TreeCursor`) with hard caps on
//! nesting depth, scan steps, symbol name lengths, and a cooperative 50 ms
//! deadline (progress callback, 64 KiB chunk callback, and post-parse elapsed
//! check — not an OS-preemptive timer). Trees containing `ERROR` or `MISSING`
//! nodes fail closed.
//!
//! Note: anonymous `module.exports = class { ... }` is unsupported for method
//! anchoring (use a named class, `exports.Name = class`, or `const Name = class`).

use std::cell::Cell;
use std::ops::ControlFlow;
use std::time::{Duration, Instant};

use tree_sitter::{Language, Node, ParseOptions, Parser, Point, Tree, TreeCursor};

use crate::section::sha256_normalized;

use super::{
    check_depth, join_path_bounded, redact_candidate, redact_symbol, ByteSpan, LineIndex,
    ScanBudget, SymbolError, SymbolExtraction, SymbolLang, MAX_AMBIGUITY_CANDIDATES,
    MAX_NESTING_DEPTH,
};

/// Cooperative wall-clock deadline enforced via progress callback, chunk reads,
/// and post-parse elapsed checks (not an OS-preemptive timer).
const PARSE_TIMEOUT: Duration = Duration::from_millis(50);

/// Chunk size fed to `tree-sitter` so large single lexer tokens (such as a
/// multi-MiB string literal) still observe the cooperative deadline.
const PARSE_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum wrapper nodes peeled when inspecting a JS/TS initializer.
const MAX_CALLABLE_UNWRAP_STEPS: usize = 16;

/// Shared aggregate traversal budget and cooperative deadline across parsing,
/// full-tree validation, symbol extraction, and normalization.
struct ExtraBudget {
    scan: ScanBudget,
    deadline: Instant,
    ticks: usize,
}

impl ExtraBudget {
    fn new(deadline: Instant) -> Self {
        Self {
            scan: ScanBudget::new(),
            deadline,
            ticks: 0,
        }
    }

    fn step(&mut self) -> Result<(), SymbolError> {
        self.scan.step()?;
        self.ticks = self.ticks.wrapping_add(1);
        if self.ticks.trailing_zeros() >= 12 && Instant::now() >= self.deadline {
            return Err(SymbolError::ParseLimitExceeded(format!(
                "parse exceeded {} ms deadline",
                PARSE_TIMEOUT.as_millis()
            )));
        }
        Ok(())
    }
}

struct ExtraSymbolRecord {
    name: String,
    qualified_name: String,
    start_line: usize,
    end_line: usize,
    prefix_span: Option<ByteSpan>,
    start_byte: usize,
    end_byte: usize,
}

fn ts_language(lang: SymbolLang) -> Language {
    match lang {
        SymbolLang::Python => Language::new(tree_sitter_python::LANGUAGE),
        SymbolLang::Js | SymbolLang::Jsx => Language::new(tree_sitter_javascript::LANGUAGE),
        SymbolLang::Ts => Language::new(tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
        SymbolLang::Tsx => Language::new(tree_sitter_typescript::LANGUAGE_TSX),
        SymbolLang::Rust | SymbolLang::Go => {
            // Unreachable via internal dispatch; Python fallback avoids panic macros.
            Language::new(tree_sitter_python::LANGUAGE)
        }
    }
}

fn parse_with_timeout(
    lang: SymbolLang,
    text: &str,
    budget: &mut ExtraBudget,
) -> Result<Tree, SymbolError> {
    let bytes = text.as_bytes();
    if bytes.len() > u32::MAX as usize {
        return Err(SymbolError::ParseLimitExceeded(
            "source exceeds 32-bit parser byte offset limit".to_owned(),
        ));
    }
    let deadline = budget.deadline;
    if Instant::now() >= deadline {
        return Err(SymbolError::ParseLimitExceeded(format!(
            "parse exceeded {} ms deadline",
            PARSE_TIMEOUT.as_millis()
        )));
    }
    let mut parser = Parser::new();
    let ts_lang = ts_language(lang);
    parser.set_language(&ts_lang).map_err(|err| {
        SymbolError::ParseLimitExceeded(format!("failed to configure parser: {err}"))
    })?;
    let max_steps = budget.scan.remaining();
    let steps = Cell::new(0usize);
    let timed_out = Cell::new(false);
    let mut progress_cb = |_state: &tree_sitter::ParseState| {
        let next = steps.get().saturating_add(1);
        steps.set(next);
        if next > max_steps {
            ControlFlow::Break(())
        } else if Instant::now() >= deadline {
            timed_out.set(true);
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    let options = ParseOptions::new().progress_callback(&mut progress_cb);
    let mut read_cb = |byte_offset: usize, _point: Point| -> &[u8] {
        let next = steps.get().saturating_add(1);
        steps.set(next);
        if next > max_steps {
            return &[];
        }
        if Instant::now() >= deadline {
            timed_out.set(true);
            return &[];
        }
        let Some(rest) = bytes.get(byte_offset..) else {
            return &[];
        };
        let end = rest.len().min(PARSE_CHUNK_BYTES);
        rest.get(..end).unwrap_or(&[])
    };
    let parsed = parser.parse_with_options(&mut read_cb, None, Some(options));
    let used_steps = steps.get();
    budget.scan.charge(used_steps)?;
    budget.ticks = budget.ticks.saturating_add(used_steps);
    if timed_out.get() || Instant::now() >= deadline {
        return Err(SymbolError::ParseLimitExceeded(format!(
            "parse exceeded {} ms deadline",
            PARSE_TIMEOUT.as_millis()
        )));
    }
    parsed.ok_or_else(|| {
        SymbolError::ParseLimitExceeded("parser cancelled or failed before completion".to_owned())
    })
}

/// Full-tree iterative validation: fails closed on any `ERROR` or `MISSING`
/// node and enforces `MAX_NESTING_DEPTH` across every subtree (including
/// strings, interpolations, regexes, and type annotations).
fn validate_tree(tree: &Tree, budget: &mut ExtraBudget) -> Result<(), SymbolError> {
    if tree.root_node().has_error() {
        return Err(SymbolError::ParseLimitExceeded(
            "syntax error or incomplete construct in source".to_owned(),
        ));
    }
    let mut cursor = tree.walk();
    let mut depth = 0usize;
    loop {
        budget.step()?;
        let node = cursor.node();
        if node.is_error() || node.is_missing() || node.kind() == "ERROR" {
            return Err(SymbolError::ParseLimitExceeded(
                "syntax error or missing token in source".to_owned(),
            ));
        }
        if !cursor_step(&mut cursor, &mut depth, true, |_| {})? {
            break;
        }
    }
    Ok(())
}

fn parse_and_validate(lang: SymbolLang, text: &str) -> Result<(Tree, ExtraBudget), SymbolError> {
    let deadline = Instant::now() + PARSE_TIMEOUT;
    let mut budget = ExtraBudget::new(deadline);
    let tree = parse_with_timeout(lang, text, &mut budget)?;
    validate_tree(&tree, &mut budget)?;
    Ok((tree, budget))
}

fn extract_records(
    lang: SymbolLang,
    tree: &Tree,
    text: &str,
    lines: &LineIndex,
    budget: &mut ExtraBudget,
) -> Result<Vec<ExtraSymbolRecord>, SymbolError> {
    match lang {
        SymbolLang::Python => extract_python(tree, text, lines, budget),
        SymbolLang::Js | SymbolLang::Ts | SymbolLang::Jsx | SymbolLang::Tsx => {
            extract_js_like(tree, text, lines, budget)
        }
        SymbolLang::Rust | SymbolLang::Go => Ok(Vec::new()),
    }
}

fn build_raw_body(text: &str, rec: &ExtraSymbolRecord) -> String {
    let body = text.get(rec.start_byte..rec.end_byte).unwrap_or_default();
    match rec.prefix_span {
        Some((ps, pe)) => {
            let prefix = text.get(ps..pe).unwrap_or_default();
            let mut out = String::with_capacity(prefix.len().saturating_add(body.len()));
            out.push_str(prefix);
            out.push_str(body);
            out
        }
        None => body.to_owned(),
    }
}

fn finalize_extra_record(
    lang: SymbolLang,
    tree: &Tree,
    text: &str,
    rec: ExtraSymbolRecord,
    budget: &mut ExtraBudget,
) -> Result<SymbolExtraction, SymbolError> {
    let raw_body = build_raw_body(text, &rec);
    let sha256 = sha256_normalized(&raw_body);
    let spans: [Option<ByteSpan>; 2] = [rec.prefix_span, Some((rec.start_byte, rec.end_byte))];
    let norm_body = match lang {
        SymbolLang::Python => normalize_python_spans(tree, text, &spans, budget)?,
        SymbolLang::Js | SymbolLang::Ts | SymbolLang::Jsx | SymbolLang::Tsx => {
            normalize_js_like_spans(tree, text, &spans, budget)?
        }
        SymbolLang::Rust | SymbolLang::Go => raw_body.clone(),
    };
    let normalized_sha256 = sha256_normalized(&norm_body);
    Ok(SymbolExtraction {
        name: rec.name,
        qualified_name: rec.qualified_name,
        start_line: rec.start_line,
        end_line: rec.end_line,
        raw_body,
        sha256,
        normalized_sha256,
    })
}

/// Extract and finalize all symbols for an `extra-langs` source file in one
/// parse with a single shared budget and deadline.
pub(super) fn extract_extra_symbols_finalized(
    lang: SymbolLang,
    text: &str,
    max_list_bytes: usize,
) -> Result<Vec<SymbolExtraction>, SymbolError> {
    let (tree, mut budget) = parse_and_validate(lang, text)?;
    let lines = LineIndex::new(text);
    let records = extract_records(lang, &tree, text, &lines, &mut budget)?;
    let mut total_bytes = 0usize;
    let mut out = Vec::with_capacity(records.len());
    for rec in records {
        let prefix_len = rec.prefix_span.map_or(0, |(ps, pe)| pe.saturating_sub(ps));
        let body_len = rec
            .end_byte
            .saturating_sub(rec.start_byte)
            .saturating_add(prefix_len);
        total_bytes = total_bytes.saturating_add(body_len);
        if total_bytes > max_list_bytes {
            return Err(SymbolError::ParseLimitExceeded(
                "cumulative extracted symbol bodies exceed 32 MiB".to_owned(),
            ));
        }
        out.push(finalize_extra_record(lang, &tree, text, rec, &mut budget)?);
    }
    Ok(out)
}

/// Extract and finalize a single symbol matching `query` from an `extra-langs`
/// source file in one parse with a single shared budget and deadline.
pub(super) fn extract_extra_symbol_finalized(
    lang: SymbolLang,
    text: &str,
    query: &str,
    allow_bare_fallback: bool,
) -> Result<SymbolExtraction, SymbolError> {
    let (tree, mut budget) = parse_and_validate(lang, text)?;
    let lines = LineIndex::new(text);
    let records = extract_records(lang, &tree, text, &lines, &mut budget)?;

    let exact: Vec<&ExtraSymbolRecord> = records
        .iter()
        .filter(|sym| sym.qualified_name == query)
        .collect();
    if let Some(res) = resolve_extra_matches(lang, &tree, text, query, exact, &mut budget) {
        return res;
    }
    if allow_bare_fallback {
        let bare: Vec<&ExtraSymbolRecord> =
            records.iter().filter(|sym| sym.name == query).collect();
        if let Some(res) = resolve_extra_matches(lang, &tree, text, query, bare, &mut budget) {
            return res;
        }
    }
    Err(SymbolError::NotFound(redact_symbol(query)))
}

fn resolve_extra_matches(
    lang: SymbolLang,
    tree: &Tree,
    text: &str,
    query: &str,
    matches: Vec<&ExtraSymbolRecord>,
    budget: &mut ExtraBudget,
) -> Option<Result<SymbolExtraction, SymbolError>> {
    match matches.len() {
        0 => None,
        1 => matches.into_iter().next().map(|sym| {
            let owned = ExtraSymbolRecord {
                name: sym.name.clone(),
                qualified_name: sym.qualified_name.clone(),
                start_line: sym.start_line,
                end_line: sym.end_line,
                prefix_span: sym.prefix_span,
                start_byte: sym.start_byte,
                end_byte: sym.end_byte,
            };
            finalize_extra_record(lang, tree, text, owned, budget)
        }),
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

/// Normalize an `extra-langs` symbol body iteratively with hard safety bounds.
pub(super) fn normalize_extra_checked(lang: SymbolLang, text: &str) -> Result<String, SymbolError> {
    let (tree, mut budget) = parse_and_validate(lang, text)?;
    let spans: [Option<ByteSpan>; 2] = [Some((0, text.len())), None];
    match lang {
        SymbolLang::Python => normalize_python_spans(&tree, text, &spans, &mut budget),
        SymbolLang::Js | SymbolLang::Ts | SymbolLang::Jsx | SymbolLang::Tsx => {
            normalize_js_like_spans(&tree, text, &spans, &mut budget)
        }
        SymbolLang::Rust | SymbolLang::Go => Ok(text.to_owned()),
    }
}

/// Scope frame tracked in parallel with the iterative `TreeCursor` depth.
struct ScopeFrame {
    depth: usize,
    prefix: Option<String>,
    overflowed: bool,
}

/// Span override when a wrapper node (`decorated_definition`, `export_statement`,
/// single-declarator `lexical_declaration`) owns the symbol's outer span.
struct PendingSpan {
    owner_depth: usize,
    target_depth: usize,
    node_id: usize,
    start_byte: usize,
    end_byte: usize,
}

/// Prefix span carried from `export_statement` / multi-declarator
/// `lexical_declaration` onto each `variable_declarator`.
struct DeclPrefix {
    owner_depth: usize,
    start_byte: usize,
    end_byte: usize,
    first_declarator_seen: bool,
}

/// Owner binding carried from `variable_declarator` / `assignment_expression`
/// onto an assigned `class` expression.
struct PendingClassOwner {
    owner_depth: usize,
    target_node_id: usize,
}

struct ClassFrame {
    depth: Option<usize>,
    has_owner_name: bool,
    pending_decorator_start: Option<usize>,
}

fn clear_pending_span_on_leave(pending: &mut Option<PendingSpan>, leaving_depth: usize) {
    if pending
        .as_ref()
        .is_some_and(|p| p.owner_depth == leaving_depth)
    {
        *pending = None;
    }
}

fn current_scope(scopes: &[ScopeFrame]) -> (Option<&str>, bool) {
    match scopes.last() {
        Some(frame) => (frame.prefix.as_deref(), frame.overflowed),
        None => (None, false),
    }
}

fn push_child_scope(scopes: &mut Vec<ScopeFrame>, depth: usize, name: &str) {
    let (parent_prefix, parent_overflowed) = current_scope(scopes);
    if parent_overflowed {
        scopes.push(ScopeFrame {
            depth,
            prefix: None,
            overflowed: true,
        });
        return;
    }
    match join_path_bounded(parent_prefix, ".", name) {
        Some(joined) => scopes.push(ScopeFrame {
            depth,
            prefix: Some(joined),
            overflowed: false,
        }),
        None => scopes.push(ScopeFrame {
            depth,
            prefix: None,
            overflowed: true,
        }),
    }
}

fn push_extra_symbol(
    lines: &LineIndex,
    scopes: &[ScopeFrame],
    name: &str,
    prefix_span: Option<ByteSpan>,
    include_prefix_in_line: bool,
    span: ByteSpan,
    out: &mut Vec<ExtraSymbolRecord>,
) {
    let (prefix, overflowed) = current_scope(scopes);
    if overflowed || name.is_empty() {
        return;
    }
    let Some(qualified_name) = join_path_bounded(prefix, ".", name) else {
        return;
    };
    let (start_byte, end_byte) = span;
    let report_start = if include_prefix_in_line {
        prefix_span.map_or(start_byte, |(ps, _)| ps.min(start_byte))
    } else {
        start_byte
    };
    let (start_line, end_line) = lines.span_lines(report_start, end_byte);
    out.push(ExtraSymbolRecord {
        name: name.to_owned(),
        qualified_name,
        start_line,
        end_line,
        prefix_span,
        start_byte,
        end_byte,
    });
}

fn node_text<'a>(node: Node<'_>, text: &'a str) -> &'a str {
    text.get(node.start_byte()..node.end_byte())
        .unwrap_or_default()
}

fn has_js_line_terminator(s: &str) -> bool {
    s.contains(['\n', '\r', '\u{2028}', '\u{2029}'])
}

/// Advance an iterative `TreeCursor` to the next node in pre-order.
fn cursor_step(
    cursor: &mut TreeCursor<'_>,
    depth: &mut usize,
    descend: bool,
    mut on_leave: impl FnMut(usize),
) -> Result<bool, SymbolError> {
    if descend && cursor.goto_first_child() {
        *depth += 1;
        check_depth(*depth)?;
        return Ok(true);
    }
    loop {
        on_leave(*depth);
        if cursor.goto_next_sibling() {
            return Ok(true);
        }
        if !cursor.goto_parent() {
            return Ok(false);
        }
        *depth = depth.saturating_sub(1);
    }
}

/// Advance an iterative `TreeCursor` bounded to the subtree rooted at `root_depth`.
fn cursor_step_within(
    cursor: &mut TreeCursor<'_>,
    depth: &mut usize,
    root_depth: usize,
    span_start: usize,
    descend: bool,
    mut on_leave: impl FnMut(usize),
) -> Result<bool, SymbolError> {
    if descend {
        let entered = if *depth == root_depth {
            cursor.goto_first_child_for_byte(span_start).is_some()
        } else {
            cursor.goto_first_child()
        };
        if entered {
            *depth += 1;
            check_depth(*depth)?;
            return Ok(true);
        }
    }
    loop {
        on_leave(*depth);
        if *depth == root_depth {
            return Ok(false);
        }
        if cursor.goto_next_sibling() {
            return Ok(true);
        }
        if !cursor.goto_parent() {
            return Ok(false);
        }
        *depth = depth.saturating_sub(1);
    }
}

fn descend_to_covering_node(
    cursor: &mut TreeCursor<'_>,
    span: ByteSpan,
    budget: &mut ExtraBudget,
) -> Result<usize, SymbolError> {
    let (s, e) = span;
    let mut depth = 0usize;
    while cursor.goto_first_child_for_byte(s).is_some() {
        budget.step()?;
        let child = cursor.node();
        if child.start_byte() <= s && child.end_byte() >= e {
            depth += 1;
            check_depth(depth)?;
        } else {
            cursor.goto_parent();
            break;
        }
    }
    Ok(depth)
}

fn extract_python(
    tree: &Tree,
    text: &str,
    lines: &LineIndex,
    budget: &mut ExtraBudget,
) -> Result<Vec<ExtraSymbolRecord>, SymbolError> {
    let mut out = Vec::new();
    let mut cursor = tree.walk();
    let mut depth = 0usize;
    let mut scopes: Vec<ScopeFrame> = Vec::new();
    let mut pending_span: Option<PendingSpan> = None;

    loop {
        budget.step()?;
        let node = cursor.node();
        let kind = node.kind();
        let mut descend = true;

        match kind {
            "decorated_definition" => {
                if let Some(def) = node.child_by_field_name("definition") {
                    if matches!(def.kind(), "function_definition" | "class_definition") {
                        pending_span = Some(PendingSpan {
                            owner_depth: depth,
                            target_depth: depth + 1,
                            node_id: def.id(),
                            start_byte: node.start_byte(),
                            end_byte: node.end_byte(),
                        });
                    }
                }
            }
            "function_definition" | "class_definition" => {
                let span = consume_pending_span(&mut pending_span, depth, node);
                if let Some(name_node) = node.child_by_field_name("name") {
                    let name = node_text(name_node, text);
                    push_extra_symbol(lines, &scopes, name, None, false, span, &mut out);
                    push_child_scope(&mut scopes, depth, name);
                } else {
                    descend = false;
                }
            }
            "comment" | "string" | "interpolation" | "format_specifier" => {
                // Depth and ERROR/MISSING checks already ran in `validate_tree`.
                descend = false;
            }
            _ => {}
        }

        if !cursor_step(&mut cursor, &mut depth, descend, |leaving_depth| {
            while scopes.last().is_some_and(|f| f.depth == leaving_depth) {
                scopes.pop();
            }
            clear_pending_span_on_leave(&mut pending_span, leaving_depth);
        })? {
            break;
        }
    }

    Ok(out)
}

fn first_non_comment_named_child<'a>(
    node: Node<'a>,
    budget: &mut ExtraBudget,
) -> Result<Option<Node<'a>>, SymbolError> {
    let mut cur = node.walk();
    if !cur.goto_first_child() {
        return Ok(None);
    }
    loop {
        budget.step()?;
        let child = cur.node();
        if child.is_named() && child.kind() != "comment" {
            return Ok(Some(child));
        }
        if !cur.goto_next_sibling() {
            break;
        }
    }
    Ok(None)
}

fn unwrap_expr_skip_comments<'a>(
    mut node: Node<'a>,
    budget: &mut ExtraBudget,
) -> Result<Node<'a>, SymbolError> {
    for _ in 0..MAX_CALLABLE_UNWRAP_STEPS {
        budget.step()?;
        if matches!(
            node.kind(),
            "parenthesized_expression" | "as_expression" | "satisfies_expression"
        ) {
            let Some(inner) = first_non_comment_named_child(node, budget)? else {
                return Ok(node);
            };
            node = inner;
        } else {
            return Ok(node);
        }
    }
    Ok(node)
}

fn find_callable_init_node<'a>(
    node: Node<'a>,
    budget: &mut ExtraBudget,
) -> Result<Option<Node<'a>>, SymbolError> {
    let mut cur = node;
    for _ in 0..MAX_CALLABLE_UNWRAP_STEPS {
        budget.step()?;
        match cur.kind() {
            "arrow_function" | "function_expression" | "generator_function" | "function" => {
                return Ok(Some(cur));
            }
            "call_expression" => {
                let Some(func) = cur.child_by_field_name("function") else {
                    return Ok(None);
                };
                cur = func;
            }
            "member_expression" => {
                let Some(obj) = cur.child_by_field_name("object") else {
                    return Ok(None);
                };
                cur = obj;
            }
            "parenthesized_expression" | "as_expression" | "satisfies_expression" => {
                let Some(inner) = first_non_comment_named_child(cur, budget)? else {
                    return Ok(None);
                };
                cur = inner;
            }
            _ => return Ok(None),
        }
    }
    Ok(None)
}

fn cjs_export_name<'a>(lhs: Node<'_>, text: &'a str) -> Option<&'a str> {
    if lhs.kind() != "member_expression" {
        return None;
    }
    let obj = lhs.child_by_field_name("object")?;
    let prop = lhs.child_by_field_name("property")?;
    if prop.kind() != "property_identifier" {
        return None;
    }
    let is_exports_obj = obj.kind() == "identifier" && node_text(obj, text) == "exports";
    let is_module_exports = obj.kind() == "member_expression"
        && obj
            .child_by_field_name("object")
            .is_some_and(|m| m.kind() == "identifier" && node_text(m, text) == "module")
        && obj
            .child_by_field_name("property")
            .is_some_and(|p| node_text(p, text) == "exports");
    (is_exports_obj || is_module_exports).then(|| node_text(prop, text))
}

fn find_first_child_by_kind<'a>(
    parent: Node<'a>,
    target_kind: &str,
    budget: &mut ExtraBudget,
) -> Result<Option<Node<'a>>, SymbolError> {
    let mut cur = parent.walk();
    if cur.goto_first_child() {
        loop {
            budget.step()?;
            let n = cur.node();
            if n.kind() == target_kind {
                return Ok(Some(n));
            }
            if !cur.goto_next_sibling() {
                break;
            }
        }
    }
    Ok(None)
}

fn extract_ts_namespace_name(
    name_node: Node<'_>,
    text: &str,
    budget: &mut ExtraBudget,
) -> Result<String, SymbolError> {
    let mut parts = Vec::new();
    let mut cursor = name_node.walk();
    let mut depth = 0usize;
    loop {
        budget.step()?;
        let n = cursor.node();
        let kind = n.kind();
        let descend = kind != "comment";
        if matches!(
            kind,
            "identifier" | "property_identifier" | "type_identifier"
        ) {
            let part = node_text(n, text);
            if !part.is_empty() {
                parts.push(part);
            }
        }
        if !cursor_step(&mut cursor, &mut depth, descend, |_| {})? {
            break;
        }
    }
    Ok(parts.join("."))
}

fn is_js_decl_kind(kind: &str) -> bool {
    matches!(
        kind,
        "function_declaration"
            | "generator_function_declaration"
            | "class_declaration"
            | "abstract_class_declaration"
            | "interface_declaration"
            | "type_alias_declaration"
            | "enum_declaration"
            | "internal_module"
    )
}

fn consume_pending_span(
    pending: &mut Option<PendingSpan>,
    depth: usize,
    node: Node<'_>,
) -> ByteSpan {
    match pending.as_ref() {
        Some(p) if p.target_depth == depth && p.node_id == node.id() => {
            let span = (p.start_byte, p.end_byte);
            *pending = None;
            span
        }
        _ => (node.start_byte(), node.end_byte()),
    }
}

struct JsWalkState<'a> {
    text: &'a str,
    lines: &'a LineIndex,
    out: Vec<ExtraSymbolRecord>,
    scopes: Vec<ScopeFrame>,
    class_frames: Vec<ClassFrame>,
    pending_span: Option<PendingSpan>,
    export_prefix_starts: Vec<(usize, usize)>,
    decl_prefixes: Vec<DeclPrefix>,
    ambient_depths: Vec<usize>,
    pending_class_owner: Option<PendingClassOwner>,
    pending_fn_owner: Option<PendingClassOwner>,
}

impl JsWalkState<'_> {
    fn clear_decorator_if_sibling(&mut self, node: Node<'_>, depth: usize) {
        if let Some(frame) = self.class_frames.last_mut() {
            if frame.depth.is_some_and(|d| depth == d + 1) {
                let kind = node.kind();
                if kind == "decorator" {
                    if frame.pending_decorator_start.is_none() {
                        frame.pending_decorator_start = Some(node.start_byte());
                    }
                } else if kind != "method_definition" && kind != "comment" && node.is_named() {
                    frame.pending_decorator_start = None;
                }
            }
        }
    }

    fn visit_node(
        &mut self,
        node: Node<'_>,
        depth: usize,
        budget: &mut ExtraBudget,
    ) -> Result<bool, SymbolError> {
        self.clear_decorator_if_sibling(node, depth);
        let kind = node.kind();
        match kind {
            "class_body" => {
                // Paired with the enclosing class frame pushed right before class_body.
                if let Some(frame) = self.class_frames.last_mut() {
                    frame.depth = Some(depth);
                    frame.pending_decorator_start = None;
                }
            }
            "export_statement" => self.visit_export_statement(node, depth),
            "ambient_declaration" => self.visit_ambient_declaration(node, depth, budget)?,
            "lexical_declaration" | "variable_declaration" => {
                self.visit_var_decl(node, depth, budget)?;
            }
            "expression_statement" => {
                if let Some(expr) = first_non_comment_named_child(node, budget)? {
                    if expr.kind() == "assignment_expression" {
                        self.pending_span = Some(PendingSpan {
                            owner_depth: depth,
                            target_depth: depth + 1,
                            node_id: expr.id(),
                            start_byte: node.start_byte(),
                            end_byte: node.end_byte(),
                        });
                    }
                }
            }
            "function_declaration"
            | "generator_function_declaration"
            | "class_declaration"
            | "abstract_class_declaration"
            | "interface_declaration"
            | "type_alias_declaration"
            | "enum_declaration" => return Ok(self.visit_named_decl(node, kind, depth)),
            "class" | "class_expression" if node.is_named() => {
                return Ok(self.visit_class_expr(node, depth));
            }
            "function_expression" | "generator_function" | "arrow_function" if node.is_named() => {
                let matched_owner = self
                    .pending_fn_owner
                    .as_ref()
                    .is_some_and(|p| p.target_node_id == node.id());
                if matched_owner {
                    self.pending_fn_owner = None;
                    return Ok(true);
                }
                return Ok(false);
            }
            "internal_module" => {
                let span = consume_pending_span(&mut self.pending_span, depth, node);
                if let Some(name_node) = node.child_by_field_name("name") {
                    let name = extract_ts_namespace_name(name_node, self.text, budget)?;
                    push_extra_symbol(
                        self.lines,
                        &self.scopes,
                        &name,
                        None,
                        false,
                        span,
                        &mut self.out,
                    );
                    push_child_scope(&mut self.scopes, depth, &name);
                }
            }
            "method_definition" => return Ok(self.visit_method_def(node, depth)),
            "variable_declarator" => self.visit_var_declarator(node, depth, budget)?,
            "assignment_expression" => self.visit_cjs_assignment(node, depth, budget)?,
            "module" | "comment" | "string" | "regex" | "jsx_text" if node.is_named() => {
                return Ok(false);
            }
            _ => {}
        }
        Ok(true)
    }

    fn wrap_decl_or_vars(
        &mut self,
        owner_depth: usize,
        outer_start: usize,
        outer_end: usize,
        decl: Node<'_>,
    ) {
        let dk = decl.kind();
        if is_js_decl_kind(dk) || dk == "ambient_declaration" {
            self.pending_span = Some(PendingSpan {
                owner_depth,
                target_depth: owner_depth + 1,
                node_id: decl.id(),
                start_byte: outer_start,
                end_byte: outer_end,
            });
        } else if matches!(dk, "lexical_declaration" | "variable_declaration") {
            self.export_prefix_starts.push((owner_depth, outer_start));
        }
    }

    fn visit_export_statement(&mut self, node: Node<'_>, depth: usize) {
        if let Some(decl) = node.child_by_field_name("declaration") {
            self.wrap_decl_or_vars(depth, node.start_byte(), node.end_byte(), decl);
        } else if let Some(val) = node.child_by_field_name("value") {
            if is_js_decl_kind(val.kind()) || val.kind() == "ambient_declaration" {
                self.pending_span = Some(PendingSpan {
                    owner_depth: depth,
                    target_depth: depth + 1,
                    node_id: val.id(),
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                });
            }
        }
    }

    fn visit_ambient_declaration(
        &mut self,
        node: Node<'_>,
        depth: usize,
        budget: &mut ExtraBudget,
    ) -> Result<(), SymbolError> {
        self.ambient_depths.push(depth);
        let (outer_start, outer_end) = consume_pending_span(&mut self.pending_span, depth, node);
        if let Some(inner) = first_non_comment_named_child(node, budget)? {
            self.wrap_decl_or_vars(depth, outer_start, outer_end, inner);
        }
        Ok(())
    }

    fn visit_var_decl(
        &mut self,
        node: Node<'_>,
        depth: usize,
        budget: &mut ExtraBudget,
    ) -> Result<(), SymbolError> {
        let (outer_start, _outer_end) = consume_pending_span(&mut self.pending_span, depth, node);
        let Some(first_decl) = find_first_child_by_kind(node, "variable_declarator", budget)?
        else {
            return Ok(());
        };
        let prefix_start = self
            .export_prefix_starts
            .last()
            .filter(|&&(d, _)| d + 1 == depth)
            .map_or(outer_start, |&(_, ps)| ps);
        self.decl_prefixes.push(DeclPrefix {
            owner_depth: depth,
            start_byte: prefix_start,
            end_byte: first_decl.start_byte(),
            first_declarator_seen: false,
        });
        Ok(())
    }

    fn visit_named_decl(&mut self, node: Node<'_>, kind: &str, depth: usize) -> bool {
        let span = consume_pending_span(&mut self.pending_span, depth, node);
        let Some(name_node) = node.child_by_field_name("name") else {
            if matches!(kind, "class_declaration" | "abstract_class_declaration") {
                self.class_frames.push(ClassFrame {
                    depth: None,
                    has_owner_name: false,
                    pending_decorator_start: None,
                });
            }
            return matches!(kind, "class_declaration" | "abstract_class_declaration");
        };
        let name = node_text(name_node, self.text);
        push_extra_symbol(
            self.lines,
            &self.scopes,
            name,
            None,
            false,
            span,
            &mut self.out,
        );
        if matches!(kind, "class_declaration" | "abstract_class_declaration") {
            self.class_frames.push(ClassFrame {
                depth: None,
                has_owner_name: true,
                pending_decorator_start: None,
            });
        }
        if matches!(
            kind,
            "function_declaration"
                | "generator_function_declaration"
                | "class_declaration"
                | "abstract_class_declaration"
        ) {
            push_child_scope(&mut self.scopes, depth, name);
            true
        } else {
            false
        }
    }

    fn visit_class_expr(&mut self, node: Node<'_>, depth: usize) -> bool {
        let matched_owner = self
            .pending_class_owner
            .as_ref()
            .is_some_and(|p| p.target_node_id == node.id());
        if matched_owner {
            self.pending_class_owner = None;
            self.class_frames.push(ClassFrame {
                depth: None,
                has_owner_name: true,
                pending_decorator_start: None,
            });
            return true;
        }
        if let Some(name_node) = node.child_by_field_name("name") {
            let name = node_text(name_node, self.text);
            if !name.is_empty() {
                push_child_scope(&mut self.scopes, depth, name);
                self.class_frames.push(ClassFrame {
                    depth: None,
                    has_owner_name: true,
                    pending_decorator_start: None,
                });
                return true;
            }
        }
        // Skip anonymous unassigned class subtrees so static blocks, field
        // functions, or methods cannot leak into the enclosing scope.
        false
    }

    fn visit_method_def(&mut self, node: Node<'_>, depth: usize) -> bool {
        let (has_owner, dec_start) = match self.class_frames.last_mut() {
            Some(frame) if frame.depth.is_some_and(|d| depth == d + 1) => {
                (frame.has_owner_name, frame.pending_decorator_start.take())
            }
            _ => (false, None),
        };
        if !has_owner {
            return false;
        }
        let Some(name_node) = node.child_by_field_name("name") else {
            return false;
        };
        if !matches!(
            name_node.kind(),
            "property_identifier" | "private_property_identifier"
        ) {
            return false;
        }
        let name = node_text(name_node, self.text);
        let start_byte = dec_start.unwrap_or_else(|| node.start_byte());
        push_extra_symbol(
            self.lines,
            &self.scopes,
            name,
            None,
            false,
            (start_byte, node.end_byte()),
            &mut self.out,
        );
        push_child_scope(&mut self.scopes, depth, name);
        true
    }

    fn visit_var_declarator(
        &mut self,
        node: Node<'_>,
        depth: usize,
        budget: &mut ExtraBudget,
    ) -> Result<(), SymbolError> {
        let span = consume_pending_span(&mut self.pending_span, depth, node);
        let (prefix_span, include_prefix_in_line) = match self
            .decl_prefixes
            .last_mut()
            .filter(|p| p.owner_depth + 1 == depth)
        {
            Some(p) => {
                let is_first = !p.first_declarator_seen;
                p.first_declarator_seen = true;
                (Some((p.start_byte, p.end_byte)), is_first)
            }
            None => (None, false),
        };
        let Some(name_node) = node.child_by_field_name("name") else {
            return Ok(());
        };
        if name_node.kind() != "identifier" {
            return Ok(());
        }
        let name = node_text(name_node, self.text);
        let Some(val_node) = node.child_by_field_name("value") else {
            if !self.ambient_depths.is_empty() && node.child_by_field_name("type").is_some() {
                push_extra_symbol(
                    self.lines,
                    &self.scopes,
                    name,
                    prefix_span,
                    include_prefix_in_line,
                    span,
                    &mut self.out,
                );
            }
            return Ok(());
        };
        let unwrapped = unwrap_expr_skip_comments(val_node, budget)?;
        if matches!(unwrapped.kind(), "class" | "class_expression") {
            push_extra_symbol(
                self.lines,
                &self.scopes,
                name,
                prefix_span,
                include_prefix_in_line,
                span,
                &mut self.out,
            );
            push_child_scope(&mut self.scopes, depth, name);
            self.pending_class_owner = Some(PendingClassOwner {
                owner_depth: depth,
                target_node_id: unwrapped.id(),
            });
        } else if let Some(fn_node) = find_callable_init_node(val_node, budget)? {
            push_extra_symbol(
                self.lines,
                &self.scopes,
                name,
                prefix_span,
                include_prefix_in_line,
                span,
                &mut self.out,
            );
            push_child_scope(&mut self.scopes, depth, name);
            self.pending_fn_owner = Some(PendingClassOwner {
                owner_depth: depth,
                target_node_id: fn_node.id(),
            });
        }
        Ok(())
    }

    fn visit_cjs_assignment(
        &mut self,
        node: Node<'_>,
        depth: usize,
        budget: &mut ExtraBudget,
    ) -> Result<(), SymbolError> {
        let span = consume_pending_span(&mut self.pending_span, depth, node);
        let (Some(lhs), Some(rhs)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return Ok(());
        };
        let Some(name) = cjs_export_name(lhs, self.text) else {
            return Ok(());
        };
        let unwrapped = unwrap_expr_skip_comments(rhs, budget)?;
        if matches!(unwrapped.kind(), "class" | "class_expression") {
            push_extra_symbol(
                self.lines,
                &self.scopes,
                name,
                None,
                false,
                span,
                &mut self.out,
            );
            push_child_scope(&mut self.scopes, depth, name);
            self.pending_class_owner = Some(PendingClassOwner {
                owner_depth: depth,
                target_node_id: unwrapped.id(),
            });
        } else if let Some(fn_node) = find_callable_init_node(rhs, budget)? {
            push_extra_symbol(
                self.lines,
                &self.scopes,
                name,
                None,
                false,
                span,
                &mut self.out,
            );
            push_child_scope(&mut self.scopes, depth, name);
            self.pending_fn_owner = Some(PendingClassOwner {
                owner_depth: depth,
                target_node_id: fn_node.id(),
            });
        }
        Ok(())
    }
}

fn extract_js_like(
    tree: &Tree,
    text: &str,
    lines: &LineIndex,
    budget: &mut ExtraBudget,
) -> Result<Vec<ExtraSymbolRecord>, SymbolError> {
    let mut state = JsWalkState {
        text,
        lines,
        out: Vec::new(),
        scopes: Vec::new(),
        class_frames: Vec::new(),
        pending_span: None,
        export_prefix_starts: Vec::new(),
        decl_prefixes: Vec::new(),
        ambient_depths: Vec::new(),
        pending_class_owner: None,
        pending_fn_owner: None,
    };
    let mut cursor = tree.walk();
    let mut depth = 0usize;

    loop {
        budget.step()?;
        let descend = state.visit_node(cursor.node(), depth, budget)?;
        if !cursor_step(&mut cursor, &mut depth, descend, |leaving_depth| {
            while state
                .scopes
                .last()
                .is_some_and(|f| f.depth == leaving_depth)
            {
                state.scopes.pop();
            }
            while state
                .class_frames
                .last()
                .is_some_and(|f| f.depth == Some(leaving_depth))
            {
                state.class_frames.pop();
            }
            while state
                .export_prefix_starts
                .last()
                .is_some_and(|&(d, _)| d == leaving_depth)
            {
                state.export_prefix_starts.pop();
            }
            while state
                .decl_prefixes
                .last()
                .is_some_and(|p| p.owner_depth == leaving_depth)
            {
                state.decl_prefixes.pop();
            }
            while state.ambient_depths.last() == Some(&leaving_depth) {
                state.ambient_depths.pop();
            }
            if state
                .pending_class_owner
                .as_ref()
                .is_some_and(|p| p.owner_depth == leaving_depth)
            {
                state.pending_class_owner = None;
            }
            if state
                .pending_fn_owner
                .as_ref()
                .is_some_and(|p| p.owner_depth == leaving_depth)
            {
                state.pending_fn_owner = None;
            }
            clear_pending_span_on_leave(&mut state.pending_span, leaving_depth);
        })? {
            break;
        }
    }

    Ok(state.out)
}

/// Active raw-slice state used to emit source verbatim inside nodes such as
/// Python `interpolation`/`format_specifier` or JS `template_string` while
/// skipping nested `comment` subtrees.
struct RawSliceState {
    depth: usize,
    emit_pos: usize,
    end_byte: usize,
}

fn flush_raw_comment_gap(
    out: &mut String,
    text: &str,
    raw: &mut RawSliceState,
    comment: Node<'_>,
    js_line_terms: bool,
) {
    let c_start = comment.start_byte();
    let c_end = comment.end_byte().max(raw.emit_pos);
    if c_start > raw.emit_pos {
        out.push_str(text.get(raw.emit_pos..c_start).unwrap_or_default());
    }
    let c_text = node_text(comment, text);
    if js_line_terms && has_js_line_terminator(c_text) {
        out.push('\n');
    } else if !out.ends_with([' ', '\t', '\n']) {
        let prev_non_ws = out.chars().next_back().is_some_and(|c| !c.is_whitespace());
        let next_non_ws = text
            .get(c_end..)
            .and_then(|s| s.chars().next())
            .is_some_and(|c| !c.is_whitespace());
        if prev_non_ws && next_non_ws {
            out.push(' ');
        }
    }
    raw.emit_pos = c_end;
}

fn push_python_indent(out: &mut String, block_depth: usize) {
    let capped = block_depth.min(MAX_NESTING_DEPTH);
    for _ in 0..capped {
        out.push_str("  ");
    }
}

struct PyNormState<'a> {
    text: &'a str,
    out: String,
    paren_depth: usize,
    block_depth: usize,
    block_depths: Vec<usize>,
    string_depths: Vec<usize>,
    prev_end_row: Option<usize>,
    raw_state: Option<RawSliceState>,
}

impl PyNormState<'_> {
    fn emit_line_or_space(&mut self, start_row: usize, slice: &str, in_string: bool) {
        if in_string {
            return;
        }
        if self.paren_depth == 0 && self.prev_end_row.is_some_and(|r| start_row > r) {
            if !self.out.is_empty() && !self.out.ends_with('\n') {
                self.out.push('\n');
                push_python_indent(&mut self.out, self.block_depth);
            }
        } else if !self.out.is_empty()
            && !self.out.ends_with('\n')
            && !self.out.ends_with(' ')
            && slice != ":"
            && slice != ","
        {
            self.out.push(' ');
        }
    }

    fn visit_node(&mut self, node: Node<'_>, depth: usize) -> bool {
        let kind = node.kind();
        if let Some(raw) = self.raw_state.as_mut() {
            if kind == "comment" {
                flush_raw_comment_gap(&mut self.out, self.text, raw, node, false);
                return false;
            }
            return true;
        }
        if kind == "comment" {
            return false;
        }
        if matches!(kind, "interpolation" | "format_specifier") {
            let in_string = !self.string_depths.is_empty();
            self.emit_line_or_space(node.start_position().row, "", in_string);
            self.raw_state = Some(RawSliceState {
                depth,
                emit_pos: node.start_byte(),
                end_byte: node.end_byte(),
            });
            self.prev_end_row = Some(node.end_position().row);
            return true;
        }
        if kind == "string" {
            let in_string = !self.string_depths.is_empty();
            self.emit_line_or_space(node.start_position().row, "", in_string);
            self.string_depths.push(depth);
            return true;
        }
        if kind == "string_content" {
            // Hidden `_string_content` text lives in the parent span rather than
            // as child nodes; emit verbatim to preserve all literal bytes and spaces.
            self.out.push_str(node_text(node, self.text));
            self.prev_end_row = Some(node.end_position().row);
            return false;
        }
        if kind == "block" {
            self.block_depth += 1;
            self.block_depths.push(depth);
        }
        if node.child_count() == 0 {
            let slice = node_text(node, self.text);
            if !slice.is_empty() {
                let in_string = !self.string_depths.is_empty();
                self.emit_line_or_space(node.start_position().row, slice, in_string);
                // Update delimiter depth strictly on syntactic delimiter tokens,
                // never on characters inside string literals or comments.
                if !in_string && !node.is_named() && matches!(kind, "(" | "[" | "{") {
                    self.paren_depth += 1;
                }
                self.out.push_str(slice);
                if !in_string && !node.is_named() && matches!(kind, ")" | "]" | "}") {
                    self.paren_depth = self.paren_depth.saturating_sub(1);
                }
                self.prev_end_row = Some(node.end_position().row);
            }
            return false;
        }
        true
    }
}

fn normalize_python_spans(
    tree: &Tree,
    text: &str,
    spans: &[Option<ByteSpan>; 2],
    budget: &mut ExtraBudget,
) -> Result<String, SymbolError> {
    let mut state = PyNormState {
        text,
        out: String::new(),
        paren_depth: 0,
        block_depth: 0,
        block_depths: Vec::new(),
        string_depths: Vec::new(),
        prev_end_row: None,
        raw_state: None,
    };
    for (span_idx, &(span_s, span_e)) in spans.iter().flatten().enumerate() {
        if span_s >= span_e {
            continue;
        }
        if span_idx > 0 {
            state.prev_end_row = None;
            if !state.out.is_empty() && !state.out.ends_with([' ', '\n']) {
                state.out.push(' ');
            }
        }
        let mut cursor = tree.walk();
        let root_depth = descend_to_covering_node(&mut cursor, (span_s, span_e), budget)?;
        let mut depth = root_depth;
        loop {
            budget.step()?;
            let node = cursor.node();
            if node.start_byte() >= span_e {
                if let Some(raw) = state.raw_state.take() {
                    if raw.end_byte > raw.emit_pos {
                        state.out.push_str(
                            state
                                .text
                                .get(raw.emit_pos..raw.end_byte)
                                .unwrap_or_default(),
                        );
                    }
                }
                break;
            }
            let descend = if node.end_byte() <= span_s {
                false
            } else if node.start_byte() < span_s || node.end_byte() > span_e {
                true
            } else {
                state.visit_node(node, depth)
            };
            if !cursor_step_within(&mut cursor, &mut depth, root_depth, span_s, descend, |ld| {
                if state.raw_state.as_ref().is_some_and(|r| r.depth == ld) {
                    if let Some(raw) = state.raw_state.take() {
                        if raw.end_byte > raw.emit_pos {
                            state.out.push_str(
                                state
                                    .text
                                    .get(raw.emit_pos..raw.end_byte)
                                    .unwrap_or_default(),
                            );
                        }
                    }
                }
                while state.block_depths.last() == Some(&ld) {
                    state.block_depths.pop();
                    state.block_depth = state.block_depth.saturating_sub(1);
                }
                while state.string_depths.last() == Some(&ld) {
                    state.string_depths.pop();
                }
            })? {
                break;
            }
        }
        state.block_depths.clear();
        state.string_depths.clear();
        state.block_depth = 0;
    }
    Ok(state.out)
}

fn is_comment_only_jsx_expression(
    node: Node<'_>,
    budget: &mut ExtraBudget,
) -> Result<bool, SymbolError> {
    let mut cur = node.walk();
    if !cur.goto_first_child() {
        return Ok(false);
    }
    let mut saw_comment = false;
    loop {
        budget.step()?;
        let child = cur.node();
        match child.kind() {
            "comment" => saw_comment = true,
            "{" | "}" => {}
            _ => return Ok(false),
        }
        if !cur.goto_next_sibling() {
            break;
        }
    }
    Ok(saw_comment)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JsxChildState {
    None,
    AfterChild,
    AfterText,
    NeedsSep,
}

struct JsNormState<'a> {
    text: &'a str,
    out: String,
    prev_end_row: Option<usize>,
    prev_end_byte: Option<usize>,
    pending_newline: bool,
    prev_was_jsx_open_brace: bool,
    jsx_child: JsxChildState,
    jsx_expr_depths: Vec<usize>,
    raw_state: Option<RawSliceState>,
}

impl JsNormState<'_> {
    fn emit_separator(
        &mut self,
        start_row: usize,
        start_byte: usize,
        suppress_space: bool,
        suppress_newline: bool,
    ) {
        let gap_has_lt = self.prev_end_byte.is_some_and(|prev| {
            prev < start_byte
                && self
                    .text
                    .get(prev..start_byte)
                    .is_some_and(has_js_line_terminator)
        });
        if self.pending_newline || self.prev_end_row.is_some_and(|r| start_row > r) || gap_has_lt {
            if !self.out.is_empty() && !self.out.ends_with('\n') && !suppress_newline {
                self.out.push('\n');
            }
            self.pending_newline = false;
        } else if !self.out.is_empty() && !self.out.ends_with([' ', '\n']) && !suppress_space {
            self.out.push(' ');
        }
    }

    fn visit_node(
        &mut self,
        node: Node<'_>,
        depth: usize,
        budget: &mut ExtraBudget,
    ) -> Result<bool, SymbolError> {
        let kind = node.kind();
        if let Some(raw) = self.raw_state.as_mut() {
            if kind == "comment" {
                flush_raw_comment_gap(&mut self.out, self.text, raw, node, true);
                return Ok(false);
            }
            return Ok(true);
        }
        if kind == "comment" {
            if has_js_line_terminator(node_text(node, self.text)) {
                self.pending_newline = true;
            }
            return Ok(false);
        }
        if kind == "jsx_expression" && is_comment_only_jsx_expression(node, budget)? {
            if self.jsx_child == JsxChildState::AfterText {
                self.jsx_child = JsxChildState::NeedsSep;
            }
            // Advance past multiline JSX comments so internal newlines do not
            // trigger ASI line-break detection on the next node.
            self.prev_end_row = Some(node.end_position().row);
            self.prev_end_byte = Some(node.end_byte());
            return Ok(false);
        }
        if kind == "template_string" {
            self.emit_separator(
                node.start_position().row,
                node.start_byte(),
                self.prev_was_jsx_open_brace,
                false,
            );
            self.prev_was_jsx_open_brace = false;
            self.jsx_child = JsxChildState::None;
            self.raw_state = Some(RawSliceState {
                depth,
                emit_pos: node.start_byte(),
                end_byte: node.end_byte(),
            });
            self.prev_end_row = Some(node.end_position().row);
            self.prev_end_byte = Some(node.end_byte());
            return Ok(true);
        }
        if matches!(
            kind,
            "string" | "regex" | "jsx_text" | "html_character_reference"
        ) {
            if matches!(kind, "jsx_text" | "html_character_reference") {
                if self.jsx_child == JsxChildState::NeedsSep {
                    self.out.push('\x1f');
                }
                self.jsx_child = JsxChildState::AfterText;
            } else {
                self.emit_separator(
                    node.start_position().row,
                    node.start_byte(),
                    self.prev_was_jsx_open_brace,
                    false,
                );
                self.jsx_child = JsxChildState::None;
            }
            self.out.push_str(node_text(node, self.text));
            self.prev_was_jsx_open_brace = false;
            self.prev_end_row = Some(node.end_position().row);
            self.prev_end_byte = Some(node.end_byte());
            return Ok(false);
        }
        if kind == "jsx_expression" {
            self.jsx_expr_depths.push(depth);
        }
        if node.child_count() == 0 {
            self.visit_leaf(node, depth);
            return Ok(false);
        }
        Ok(true)
    }

    fn visit_leaf(&mut self, node: Node<'_>, depth: usize) {
        let slice = node_text(node, self.text);
        if slice.is_empty() {
            return;
        }
        let in_jsx_expr_brace = self.jsx_expr_depths.last() == Some(&depth.saturating_sub(1));
        let is_jsx_open = in_jsx_expr_brace && slice == "{";
        let is_jsx_close = in_jsx_expr_brace && slice == "}";
        let is_jsx_tag_tok = matches!(slice, "<" | "</" | ">" | "/>");
        let in_jsx_tag = is_jsx_tag_tok
            && node.parent().is_some_and(|p| {
                matches!(
                    p.kind(),
                    "jsx_opening_element"
                        | "jsx_closing_element"
                        | "jsx_self_closing_element"
                        | "jsx_fragment"
                )
            });
        let is_jsx_boundary = self.jsx_child != JsxChildState::None
            && (is_jsx_open || (in_jsx_tag && matches!(slice, "<" | "</")));
        let tight = self.prev_was_jsx_open_brace || is_jsx_close || is_jsx_boundary;
        self.emit_separator(node.start_position().row, node.start_byte(), tight, tight);
        self.out.push_str(slice);
        self.prev_was_jsx_open_brace = is_jsx_open;
        self.jsx_child = if is_jsx_close || (in_jsx_tag && matches!(slice, ">" | "/>")) {
            JsxChildState::AfterChild
        } else {
            JsxChildState::None
        };
        self.prev_end_row = Some(node.end_position().row);
        self.prev_end_byte = Some(node.end_byte());
    }
}

fn normalize_js_like_spans(
    tree: &Tree,
    text: &str,
    spans: &[Option<ByteSpan>; 2],
    budget: &mut ExtraBudget,
) -> Result<String, SymbolError> {
    let mut state = JsNormState {
        text,
        out: String::new(),
        prev_end_row: None,
        prev_end_byte: None,
        pending_newline: false,
        prev_was_jsx_open_brace: false,
        jsx_child: JsxChildState::None,
        jsx_expr_depths: Vec::new(),
        raw_state: None,
    };
    for (span_idx, &(span_s, span_e)) in spans.iter().flatten().enumerate() {
        if span_s >= span_e {
            continue;
        }
        if span_idx > 0 {
            state.prev_end_row = None;
            state.prev_end_byte = None;
            state.pending_newline = false;
        }
        let mut cursor = tree.walk();
        let root_depth = descend_to_covering_node(&mut cursor, (span_s, span_e), budget)?;
        let mut depth = root_depth;
        loop {
            budget.step()?;
            let node = cursor.node();
            if node.start_byte() >= span_e {
                if let Some(raw) = state.raw_state.take() {
                    if raw.end_byte > raw.emit_pos {
                        state.out.push_str(
                            state
                                .text
                                .get(raw.emit_pos..raw.end_byte)
                                .unwrap_or_default(),
                        );
                    }
                }
                break;
            }
            let descend = if node.end_byte() <= span_s {
                false
            } else if node.start_byte() < span_s || node.end_byte() > span_e {
                true
            } else {
                state.visit_node(node, depth, budget)?
            };
            if !cursor_step_within(&mut cursor, &mut depth, root_depth, span_s, descend, |ld| {
                if state.raw_state.as_ref().is_some_and(|r| r.depth == ld) {
                    if let Some(raw) = state.raw_state.take() {
                        if raw.end_byte > raw.emit_pos {
                            state.out.push_str(
                                state
                                    .text
                                    .get(raw.emit_pos..raw.end_byte)
                                    .unwrap_or_default(),
                            );
                        }
                    }
                }
                while state.jsx_expr_depths.last() == Some(&ld) {
                    state.jsx_expr_depths.pop();
                }
            })? {
                break;
            }
        }
        state.jsx_expr_depths.clear();
    }
    Ok(state.out)
}
