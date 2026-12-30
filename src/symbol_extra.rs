#![forbid(unsafe_code)]
//! `tree-sitter`-backed symbol extraction and normalization for Python and
//! JS/TS/JSX/TSX, enabled strictly behind the `extra-langs` Cargo feature.
//!
//! All tree traversals are strictly iterative (`TreeCursor`) with hard caps on
//! nesting depth, scan steps, parse time (50 ms progress callback), and symbol
//! name lengths so malformed or adversarial inputs fail closed without aborting.

use std::ops::ControlFlow;
use std::time::{Duration, Instant};

use tree_sitter::{Language, Node, ParseOptions, Parser, Point, Tree, TreeCursor};

use super::{
    check_depth, join_path_bounded, push_bounded_symbol, LineIndex, RawSymbol, ScanBudget,
    SymbolError, SymbolLang, MAX_NESTING_DEPTH,
};

/// Hard wall-clock deadline passed to `tree-sitter`'s progress callback.
const PARSE_TIMEOUT: Duration = Duration::from_millis(50);

/// Maximum wrapper nodes peeled when inspecting a JS/TS callable initializer.
const MAX_CALLABLE_UNWRAP_STEPS: usize = 16;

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

fn parse_with_timeout(lang: SymbolLang, text: &str) -> Result<Tree, SymbolError> {
    let bytes = text.as_bytes();
    if bytes.len() > u32::MAX as usize {
        return Err(SymbolError::ParseLimitExceeded(
            "source exceeds 32-bit parser byte offset limit".to_owned(),
        ));
    }
    let mut parser = Parser::new();
    let ts_lang = ts_language(lang);
    parser.set_language(&ts_lang).map_err(|err| {
        SymbolError::ParseLimitExceeded(format!("failed to configure parser: {err}"))
    })?;
    let deadline = Instant::now() + PARSE_TIMEOUT;
    let mut progress_cb = |_state: &tree_sitter::ParseState| {
        if Instant::now() >= deadline {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    let options = ParseOptions::new().progress_callback(&mut progress_cb);
    let mut read_cb =
        |byte_offset: usize, _point: Point| -> &[u8] { bytes.get(byte_offset..).unwrap_or(&[]) };
    parser
        .parse_with_options(&mut read_cb, None, Some(options))
        .ok_or_else(|| {
            SymbolError::ParseLimitExceeded(format!(
                "parse exceeded {} ms deadline",
                PARSE_TIMEOUT.as_millis()
            ))
        })
}

/// Extract raw symbol spans for an `extra-langs` source file.
pub(super) fn extract_extra_symbols(
    lang: SymbolLang,
    text: &str,
) -> Result<Vec<RawSymbol>, SymbolError> {
    let tree = parse_with_timeout(lang, text)?;
    let lines = LineIndex::new(text);
    let mut budget = ScanBudget::new();
    match lang {
        SymbolLang::Python => extract_python(&tree, text, &lines, &mut budget),
        SymbolLang::Js | SymbolLang::Ts | SymbolLang::Jsx | SymbolLang::Tsx => {
            extract_js_like(&tree, text, &lines, &mut budget)
        }
        SymbolLang::Rust | SymbolLang::Go => Ok(Vec::new()),
    }
}

/// Normalize an `extra-langs` symbol body iteratively with hard safety bounds.
pub(super) fn normalize_extra_checked(lang: SymbolLang, text: &str) -> Result<String, SymbolError> {
    let tree = parse_with_timeout(lang, text)?;
    let mut budget = ScanBudget::new();
    match lang {
        SymbolLang::Python => normalize_python(&tree, text, &mut budget),
        SymbolLang::Js | SymbolLang::Ts | SymbolLang::Jsx | SymbolLang::Tsx => {
            normalize_js_like(&tree, text, &mut budget)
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

fn node_text<'a>(node: Node<'_>, text: &'a str) -> &'a str {
    text.get(node.start_byte()..node.end_byte())
        .unwrap_or_default()
}

/// Advance an iterative `TreeCursor` to the next node in pre-order.
///
/// When `descend` is `true`, attempts `goto_first_child` first (checking
/// `MAX_NESTING_DEPTH`); otherwise skips the current node's subtree.
/// Returns `Ok(true)` if moved to a new node, or `Ok(false)` when traversal ends.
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

fn extract_python(
    tree: &Tree,
    text: &str,
    lines: &LineIndex,
    budget: &mut ScanBudget,
) -> Result<Vec<RawSymbol>, SymbolError> {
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
                let (start_byte, end_byte) = consume_pending_span(&mut pending_span, depth, node);
                if let Some(name_node) = node.child_by_field_name("name") {
                    let name = node_text(name_node, text);
                    let (prefix, overflowed) = current_scope(&scopes);
                    if !overflowed && !name.is_empty() {
                        push_bounded_symbol(
                            lines, prefix, ".", name, start_byte, end_byte, &mut out,
                        );
                    }
                    push_child_scope(&mut scopes, depth, name);
                } else {
                    descend = false;
                }
            }
            "comment" | "string" | "interpolation" | "format_specifier" => {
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

fn is_callable_init(node: Node<'_>) -> bool {
    let mut cur = node;
    for _ in 0..MAX_CALLABLE_UNWRAP_STEPS {
        match cur.kind() {
            "arrow_function" | "function_expression" | "generator_function" | "function" => {
                return true;
            }
            "call_expression" => {
                let Some(func) = cur.child_by_field_name("function") else {
                    return false;
                };
                cur = func;
            }
            "member_expression" => {
                let Some(obj) = cur.child_by_field_name("object") else {
                    return false;
                };
                cur = obj;
            }
            "parenthesized_expression" | "as_expression" | "satisfies_expression" => {
                let Some(inner) = cur.named_child(0) else {
                    return false;
                };
                cur = inner;
            }
            _ => return false,
        }
    }
    false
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

fn count_named_kind(parent: Node<'_>, target_kind: &str) -> usize {
    let mut count = 0usize;
    let mut cur = parent.walk();
    if cur.goto_first_child() {
        loop {
            if cur.node().kind() == target_kind {
                count += 1;
            }
            if !cur.goto_next_sibling() {
                break;
            }
        }
    }
    count
}

fn find_single_child_by_kind<'a>(parent: Node<'a>, target_kind: &str) -> Option<Node<'a>> {
    let mut cur = parent.walk();
    let mut found = None;
    if cur.goto_first_child() {
        loop {
            let n = cur.node();
            if n.kind() == target_kind {
                if found.is_some() {
                    return None;
                }
                found = Some(n);
            }
            if !cur.goto_next_sibling() {
                break;
            }
        }
    }
    found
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
    )
}

fn consume_pending_span(
    pending: &mut Option<PendingSpan>,
    depth: usize,
    node: Node<'_>,
) -> (usize, usize) {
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
    out: Vec<RawSymbol>,
    scopes: Vec<ScopeFrame>,
    pending_span: Option<PendingSpan>,
}

impl JsWalkState<'_> {
    fn record_symbol(&mut self, depth: usize, name: &str, start_byte: usize, end_byte: usize) {
        let (prefix, overflowed) = current_scope(&self.scopes);
        if !overflowed && !name.is_empty() {
            push_bounded_symbol(
                self.lines,
                prefix,
                ".",
                name,
                start_byte,
                end_byte,
                &mut self.out,
            );
        }
        push_child_scope(&mut self.scopes, depth, name);
    }

    fn visit_node(&mut self, node: Node<'_>, depth: usize) -> bool {
        let kind = node.kind();
        match kind {
            "export_statement" => self.visit_export_statement(node, depth),
            "lexical_declaration" | "variable_declaration" => {
                let (outer_start, outer_end) =
                    consume_pending_span(&mut self.pending_span, depth, node);
                if count_named_kind(node, "variable_declarator") == 1 {
                    if let Some(decl) = find_single_child_by_kind(node, "variable_declarator") {
                        self.pending_span = Some(PendingSpan {
                            owner_depth: depth,
                            target_depth: depth + 1,
                            node_id: decl.id(),
                            start_byte: outer_start,
                            end_byte: outer_end,
                        });
                    }
                }
            }
            "expression_statement" => {
                if let Some(expr) = node.named_child(0) {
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
            | "enum_declaration" => return self.visit_named_decl(node, kind, depth),
            "internal_module" => {
                let (start_byte, end_byte) =
                    consume_pending_span(&mut self.pending_span, depth, node);
                if let Some(name_node) = node.child_by_field_name("name") {
                    self.record_symbol(
                        depth,
                        node_text(name_node, self.text),
                        start_byte,
                        end_byte,
                    );
                }
            }
            "method_definition" => self.visit_method_def(node, depth),
            "variable_declarator" => self.visit_var_declarator(node, depth),
            "assignment_expression" => self.visit_cjs_assignment(node, depth),
            "comment" | "string" | "regex" | "jsx_text" => return false,
            _ => {}
        }
        true
    }

    fn visit_named_decl(&mut self, node: Node<'_>, kind: &str, depth: usize) -> bool {
        let (start_byte, end_byte) = consume_pending_span(&mut self.pending_span, depth, node);
        let Some(name_node) = node.child_by_field_name("name") else {
            return false;
        };
        let name = node_text(name_node, self.text);
        let (prefix, overflowed) = current_scope(&self.scopes);
        if !overflowed && !name.is_empty() {
            push_bounded_symbol(
                self.lines,
                prefix,
                ".",
                name,
                start_byte,
                end_byte,
                &mut self.out,
            );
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

    fn visit_method_def(&mut self, node: Node<'_>, depth: usize) {
        if let Some(name_node) = node.child_by_field_name("name") {
            if matches!(
                name_node.kind(),
                "property_identifier" | "private_property_identifier"
            ) {
                self.record_symbol(
                    depth,
                    node_text(name_node, self.text),
                    node.start_byte(),
                    node.end_byte(),
                );
            }
        }
    }

    fn visit_var_declarator(&mut self, node: Node<'_>, depth: usize) {
        let (start_byte, end_byte) = consume_pending_span(&mut self.pending_span, depth, node);
        if let (Some(name_node), Some(val_node)) = (
            node.child_by_field_name("name"),
            node.child_by_field_name("value"),
        ) {
            if name_node.kind() == "identifier" && is_callable_init(val_node) {
                self.record_symbol(depth, node_text(name_node, self.text), start_byte, end_byte);
            }
        }
    }

    fn visit_cjs_assignment(&mut self, node: Node<'_>, depth: usize) {
        let (start_byte, end_byte) = consume_pending_span(&mut self.pending_span, depth, node);
        if let (Some(lhs), Some(rhs)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            if is_callable_init(rhs) {
                if let Some(name) = cjs_export_name(lhs, self.text) {
                    self.record_symbol(depth, name, start_byte, end_byte);
                }
            }
        }
    }

    fn visit_export_statement(&mut self, node: Node<'_>, depth: usize) {
        let target = if let Some(decl) = node.child_by_field_name("declaration") {
            let dk = decl.kind();
            let wrap = is_js_decl_kind(dk)
                || (matches!(dk, "lexical_declaration" | "variable_declaration")
                    && count_named_kind(decl, "variable_declarator") == 1);
            wrap.then_some(decl)
        } else {
            node.child_by_field_name("value")
                .filter(|val| is_js_decl_kind(val.kind()))
        };
        if let Some(inner) = target {
            self.pending_span = Some(PendingSpan {
                owner_depth: depth,
                target_depth: depth + 1,
                node_id: inner.id(),
                start_byte: node.start_byte(),
                end_byte: node.end_byte(),
            });
        }
    }
}

fn extract_js_like(
    tree: &Tree,
    text: &str,
    lines: &LineIndex,
    budget: &mut ScanBudget,
) -> Result<Vec<RawSymbol>, SymbolError> {
    let mut state = JsWalkState {
        text,
        lines,
        out: Vec::new(),
        scopes: Vec::new(),
        pending_span: None,
    };
    let mut cursor = tree.walk();
    let mut depth = 0usize;

    loop {
        budget.step()?;
        let descend = state.visit_node(cursor.node(), depth);
        if !cursor_step(&mut cursor, &mut depth, descend, |leaving_depth| {
            while state
                .scopes
                .last()
                .is_some_and(|f| f.depth == leaving_depth)
            {
                state.scopes.pop();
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

fn push_python_indent(out: &mut String, block_depth: usize) {
    let capped = block_depth.min(MAX_NESTING_DEPTH);
    for _ in 0..capped {
        out.push_str("  ");
    }
}

fn normalize_python(
    tree: &Tree,
    text: &str,
    budget: &mut ScanBudget,
) -> Result<String, SymbolError> {
    let mut out = String::with_capacity(text.len());
    let mut cursor = tree.walk();
    let mut depth = 0usize;
    let mut paren_depth = 0usize;
    let mut block_depth = 0usize;
    let mut block_depths: Vec<usize> = Vec::new();
    let mut prev_end_row: Option<usize> = None;
    let mut raw_state: Option<RawSliceState> = None;

    loop {
        budget.step()?;
        let node = cursor.node();
        let kind = node.kind();
        let mut descend = true;

        if let Some(raw) = raw_state.as_mut() {
            if kind == "comment" {
                let c_start = node.start_byte();
                if c_start > raw.emit_pos {
                    out.push_str(text.get(raw.emit_pos..c_start).unwrap_or_default());
                }
                raw.emit_pos = node.end_byte().max(raw.emit_pos);
                descend = false;
            }
        } else if kind == "comment" {
            descend = false;
        } else if matches!(kind, "interpolation" | "format_specifier") {
            let start_row = node.start_position().row;
            if paren_depth == 0
                && prev_end_row.is_some_and(|r| start_row > r)
                && !out.is_empty()
                && !out.ends_with('\n')
            {
                out.push('\n');
                push_python_indent(&mut out, block_depth);
            }
            raw_state = Some(RawSliceState {
                depth,
                emit_pos: node.start_byte(),
                end_byte: node.end_byte(),
            });
            prev_end_row = Some(node.end_position().row);
        } else {
            if kind == "block" {
                block_depth += 1;
                block_depths.push(depth);
            }
            if node.child_count() == 0 {
                let slice = node_text(node, text);
                if !slice.is_empty() {
                    let start_row = node.start_position().row;
                    if paren_depth == 0 && prev_end_row.is_some_and(|r| start_row > r) {
                        if !out.is_empty() && !out.ends_with('\n') {
                            out.push('\n');
                            push_python_indent(&mut out, block_depth);
                        }
                    } else if !out.is_empty()
                        && !out.ends_with('\n')
                        && !out.ends_with(' ')
                        && slice != ":"
                        && slice != ","
                    {
                        out.push(' ');
                    }
                    if matches!(slice, "(" | "[" | "{") {
                        paren_depth += 1;
                    }
                    out.push_str(slice);
                    // Decrement AFTER the logical-newline check so multiline
                    // closing delimiters stay inside the parenthesized expression.
                    if matches!(slice, ")" | "]" | "}") {
                        paren_depth = paren_depth.saturating_sub(1);
                    }
                    prev_end_row = Some(node.end_position().row);
                }
                descend = false;
            }
        }

        if !cursor_step(&mut cursor, &mut depth, descend, |leaving_depth| {
            if raw_state.as_ref().is_some_and(|r| r.depth == leaving_depth) {
                if let Some(raw) = raw_state.take() {
                    if raw.end_byte > raw.emit_pos {
                        out.push_str(text.get(raw.emit_pos..raw.end_byte).unwrap_or_default());
                    }
                }
            }
            while block_depths.last() == Some(&leaving_depth) {
                block_depths.pop();
                block_depth = block_depth.saturating_sub(1);
            }
        })? {
            break;
        }
    }

    Ok(out)
}

fn is_comment_only_jsx_expression(
    node: Node<'_>,
    budget: &mut ScanBudget,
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

struct JsNormState<'a> {
    text: &'a str,
    out: String,
    prev_end_row: Option<usize>,
    pending_newline: bool,
    prev_was_jsx_open_brace: bool,
    jsx_expr_depths: Vec<usize>,
    raw_state: Option<RawSliceState>,
}

impl JsNormState<'_> {
    fn emit_separator(&mut self, start_row: usize, suppress_space: bool, suppress_newline: bool) {
        if self.pending_newline || self.prev_end_row.is_some_and(|r| start_row > r) {
            if !self.out.is_empty() && !self.out.ends_with('\n') && !suppress_newline {
                self.out.push('\n');
            }
            self.pending_newline = false;
        } else if !self.out.is_empty() && !self.out.ends_with('\n') && !suppress_space {
            self.out.push(' ');
        }
    }

    fn visit_node(
        &mut self,
        node: Node<'_>,
        depth: usize,
        budget: &mut ScanBudget,
    ) -> Result<bool, SymbolError> {
        let kind = node.kind();
        if let Some(raw) = self.raw_state.as_mut() {
            if kind == "comment" {
                let c_start = node.start_byte();
                if c_start > raw.emit_pos {
                    self.out
                        .push_str(self.text.get(raw.emit_pos..c_start).unwrap_or_default());
                }
                if node.end_position().row > node.start_position().row {
                    self.out.push('\n');
                }
                raw.emit_pos = node.end_byte().max(raw.emit_pos);
                return Ok(false);
            }
            return Ok(true);
        }
        if kind == "comment" {
            if node.end_position().row > node.start_position().row {
                self.pending_newline = true;
            }
            return Ok(false);
        }
        if kind == "jsx_expression" && is_comment_only_jsx_expression(node, budget)? {
            return Ok(false);
        }
        if kind == "template_string" {
            self.emit_separator(
                node.start_position().row,
                self.prev_was_jsx_open_brace,
                false,
            );
            self.prev_was_jsx_open_brace = false;
            self.raw_state = Some(RawSliceState {
                depth,
                emit_pos: node.start_byte(),
                end_byte: node.end_byte(),
            });
            self.prev_end_row = Some(node.end_position().row);
            return Ok(true);
        }
        if matches!(kind, "string" | "regex" | "jsx_text") {
            if kind != "jsx_text" {
                self.emit_separator(
                    node.start_position().row,
                    self.prev_was_jsx_open_brace,
                    false,
                );
            }
            self.out.push_str(node_text(node, self.text));
            self.prev_was_jsx_open_brace = false;
            self.prev_end_row = Some(node.end_position().row);
            return Ok(false);
        }
        if kind == "jsx_expression" {
            self.jsx_expr_depths.push(depth);
        }
        if node.child_count() == 0 {
            let slice = node_text(node, self.text);
            if !slice.is_empty() {
                let in_jsx_expr_brace =
                    self.jsx_expr_depths.last() == Some(&depth.saturating_sub(1));
                let is_jsx_open = in_jsx_expr_brace && slice == "{";
                let is_jsx_close = in_jsx_expr_brace && slice == "}";
                let tight = self.prev_was_jsx_open_brace || is_jsx_close;
                self.emit_separator(node.start_position().row, tight, tight);
                self.out.push_str(slice);
                self.prev_was_jsx_open_brace = is_jsx_open;
                self.prev_end_row = Some(node.end_position().row);
            }
            return Ok(false);
        }
        Ok(true)
    }
}

fn normalize_js_like(
    tree: &Tree,
    text: &str,
    budget: &mut ScanBudget,
) -> Result<String, SymbolError> {
    let mut state = JsNormState {
        text,
        out: String::with_capacity(text.len()),
        prev_end_row: None,
        pending_newline: false,
        prev_was_jsx_open_brace: false,
        jsx_expr_depths: Vec::new(),
        raw_state: None,
    };
    let mut cursor = tree.walk();
    let mut depth = 0usize;

    loop {
        budget.step()?;
        let descend = state.visit_node(cursor.node(), depth, budget)?;
        if !cursor_step(&mut cursor, &mut depth, descend, |leaving_depth| {
            if state
                .raw_state
                .as_ref()
                .is_some_and(|r| r.depth == leaving_depth)
            {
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
            while state.jsx_expr_depths.last() == Some(&leaving_depth) {
                state.jsx_expr_depths.pop();
            }
        })? {
            break;
        }
    }

    Ok(state.out)
}
