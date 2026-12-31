#![forbid(unsafe_code)]
#![cfg(feature = "extra-langs")]

use std::error::Error;
use std::time::{Duration, Instant};

use passdown::symbol::{
    detect_language, extract_symbol, extract_symbol_exact, list_symbols, normalize_symbol_body,
    supported_extensions_summary, SymbolError, SymbolLang,
};

type TestResult = Result<(), Box<dyn Error>>;

fn assert_norm_eq(path: &str, sym: &str, before: &str, after: &str) -> TestResult {
    let a = extract_symbol(path, before, sym)?;
    let b = extract_symbol(path, after, sym)?;
    assert_eq!(
        a.normalized_sha256, b.normalized_sha256,
        "{path}::{sym} should keep identical normalized_sha256:\n  before={:?}\n  after={:?}",
        a.raw_body, b.raw_body
    );
    Ok(())
}

fn assert_norm_ne(path: &str, sym: &str, before: &str, after: &str) -> TestResult {
    let a = extract_symbol(path, before, sym)?;
    let b = extract_symbol(path, after, sym)?;
    assert_ne!(
        a.normalized_sha256, b.normalized_sha256,
        "{path}::{sym} should differ in normalized_sha256:\n  before={:?}\n  after={:?}",
        a.raw_body, b.raw_body
    );
    Ok(())
}

#[test]
fn extra_langs_detection_and_summary() -> TestResult {
    assert_eq!(
        supported_extensions_summary(),
        ".rs, .go, .py, .js, .ts, .jsx, .tsx, .mjs, .cjs"
    );
    for (path, expected) in [
        ("a.py", SymbolLang::Python),
        ("a.js", SymbolLang::Js),
        ("a.mjs", SymbolLang::Js),
        ("a.cjs", SymbolLang::Js),
        ("a.jsx", SymbolLang::Jsx),
        ("a.ts", SymbolLang::Ts),
        ("a.tsx", SymbolLang::Tsx),
        ("a.rs", SymbolLang::Rust),
        ("a.go", SymbolLang::Go),
    ] {
        assert_eq!(detect_language(path)?, expected, "path={path}");
    }
    assert!(matches!(
        detect_language("script.rb"),
        Err(SymbolError::UnsupportedLanguage(_))
    ));
    Ok(())
}

#[test]
fn python_all_15_semantic_cases() -> TestResult {
    // 1. R2-1 #010x format spec
    assert_norm_ne(
        "m.py",
        "fmt_hex",
        "def fmt_hex(n, key):\n    return f\"{n:#010x}\" + sign(n, key)\n",
        "def fmt_hex(n, key):\n    return f\"{n:#010x}\" + key\n",
    )?;
    assert_norm_ne(
        "m.py",
        "fmt_hex",
        "def fmt_hex(n, key):\n    return f\"{n:#010x}\" + key\n",
        "def fmt_hex(n, key):\n    return f\"{n:#08x}\" + key\n",
    )?;

    // 2. R2-1 format spec whitespace
    assert_norm_ne(
        "m.py",
        "fmt_date",
        "def fmt_date(d):\n    return f\"{d:%d  %m}\"\n",
        "def fmt_date(d):\n    return f\"{d:%d %m}\"\n",
    )?;

    // 3. R2-1 debug '=' whitespace
    assert_norm_ne(
        "m.py",
        "dbg",
        "def dbg(d):\n    return f\"{d  =}\"\n",
        "def dbg(d):\n    return f\"{d =}\"\n",
    )?;

    // 4. R2-1 quote fill
    assert_norm_ne(
        "m.py",
        "fill",
        "def fill(d):\n    return f\"{d:'>4}\" + 'x'\n",
        "def fill(d):\n    return f\"{d:'>4}\" + 'y'\n",
    )?;

    // 5. PEP 701 raw nested quote
    assert_norm_ne(
        "m.py",
        "nested_q",
        "def nested_q(d):\n    return rf\"\\{d[\"#a\"]}\"\n",
        "def nested_q(d):\n    return rf\"\\{d[\"#b\"]}\"\n",
    )?;

    // 6. R2-2 multiline triple-quoted f-string with '}' at col 0
    assert_norm_ne(
        "m.py",
        "multi_f",
        "def multi_f(x):\n    return f\"\"\"{\nx\n}\"\"\" + 'a'\n",
        "def multi_f(x):\n    return f\"\"\"{\nx\n}\"\"\" + 'b'\n",
    )?;

    // 7. Docstring vs ordinary comment formatting edit
    assert_norm_eq(
        "m.py",
        "doc_ok",
        "def doc_ok(x):\n    \"\"\"Keep timeout.\"\"\"\n    # old note\n    return x + 1\n",
        "def doc_ok(x):\n    \"\"\"Keep timeout.\"\"\"\n    # rewritten note\n    return  x  +  1\n",
    )?;

    // 8. Docstring semantic edit
    assert_norm_ne(
        "m.py",
        "doc_chg",
        "def doc_chg(x):\n    \"\"\"Retries 3 times.\"\"\"\n    return x\n",
        "def doc_chg(x):\n    \"\"\"Retries 5 times.\"\"\"\n    return x\n",
    )?;

    // 9. Async def decorator edit (decorator in span and hash)
    let dec_before = "@cache(ttl=10)\nasync def fetch(url):\n    return url\n";
    let dec_after = "@cache(ttl=60)\nasync def fetch(url):\n    return url\n";
    assert!(extract_symbol("m.py", dec_before, "fetch")?
        .raw_body
        .starts_with("@cache(ttl=10)"));
    assert_norm_ne("m.py", "fetch", dec_before, dec_after)?;
    Ok(())
}

#[test]
fn python_structure_nesting_and_pep695_cases() -> TestResult {
    // 10. Single-element tuple (x,) vs (x)
    assert_norm_ne(
        "m.py",
        "tup",
        "def tup(x):\n    return (x,)\n",
        "def tup(x):\n    return (x)\n",
    )?;

    // 11. Nested def, sibling classes, and class methods
    let nested = "class Cls:\n    @staticmethod\n    def method():\n        return 1\n\ndef outer():\n    def inner():\n        return 2\n    return inner()\n\nclass Other:\n    def m(self):\n        return 3\n";
    assert_eq!(
        extract_symbol_exact("m.py", nested, "Cls.method")?.qualified_name,
        "Cls.method"
    );
    assert!(extract_symbol_exact("m.py", nested, "Cls.method")?
        .raw_body
        .starts_with("@staticmethod"));
    assert_eq!(
        extract_symbol_exact("m.py", nested, "outer.inner")?.qualified_name,
        "outer.inner"
    );
    assert_eq!(
        extract_symbol_exact("m.py", nested, "Other.m")?.qualified_name,
        "Other.m"
    );

    // 12. Indent/dedent control flow vs indentation width reformat
    assert_norm_ne(
        "m.py",
        "flow",
        "def flow(c):\n    if c:\n        a()\n    b()\n",
        "def flow(c):\n    if c:\n        a()\n        b()\n",
    )?;
    assert_norm_eq(
        "m.py",
        "flow",
        "def flow(c):\n    if c:\n        return 1\n    return 2\n",
        "def flow(c):\n  if c:\n    return 1\n  return 2\n",
    )?;

    // 13. Multiline paren wrap
    assert_norm_eq(
        "m.py",
        "wrap",
        "def wrap(a, b):\n    return (\n        a + b\n    )\n",
        "def wrap(a, b):\n    return (a + b)\n",
    )?;

    // 14. PEP 701 comment inside multiline f-string expr
    assert_norm_eq(
        "m.py",
        "f_cmt",
        "def f_cmt(x):\n    return f\"\"\"{\n        x # first\n        + 1\n    }\"\"\"\n",
        "def f_cmt(x):\n    return f\"\"\"{\n        x # second comment\n        + 1\n    }\"\"\"\n",
    )?;
    assert_norm_ne(
        "m.py",
        "f_cmt",
        "def f_cmt(x):\n    return f\"\"\"{\n        x # first\n        + 1\n    }\"\"\"\n",
        "def f_cmt(x):\n    return f\"\"\"{\n        x # first\n        + 2\n    }\"\"\"\n",
    )?;

    // 15. PEP 695 generic def and class
    let pep695 = "class Box[T]:\n    def get(self) -> T:\n        return self.val\n\ndef identity[T](x: T) -> T:\n    return x\n";
    assert_eq!(
        extract_symbol("m.py", pep695, "identity")?.qualified_name,
        "identity"
    );
    assert_eq!(
        extract_symbol_exact("m.py", pep695, "Box.get")?.qualified_name,
        "Box.get"
    );
    assert_norm_ne(
        "m.py",
        "identity",
        pep695,
        &pep695.replace("return x", "return x  # noop\n    pass"),
    )?;
    Ok(())
}

#[test]
fn js_ts_jsx_tsx_all_19_semantic_cases() -> TestResult {
    // 1. R2-5 non-null div vs regex
    assert_norm_ne(
        "a.ts",
        "ratio",
        "export function ratio(w: number | null, h: number | null) {\n  return w! / h! + \"/\" + \"https://a.example\";\n}\n",
        "export function ratio(w: number | null, h: number | null) {\n  return w! / h! + \"/\" + \"https://b.example\";\n}\n",
    )?;

    // 2. R2-5 post-increment division and slash inside line comment
    assert_norm_ne(
        "a.js",
        "step",
        "function step(i, h) {\n  const v = i++ / 2; if (h > 1) { // half/round\n    return v;\n  }\n  return 0;\n}\n",
        "function step(i, h) {\n  const v = i++ / 3; if (h > 1) { // half/round\n    return v;\n  }\n  return 0;\n}\n",
    )?;

    // 3. R2-4 .bind(prod) vs .bind(test)
    let bind_a = "export const bound = function() { return this.url; }.bind(prod);\n";
    let bind_b = "export const bound = function() { return this.url; }.bind(test);\n";
    let bound_body = extract_symbol("a.js", bind_a, "bound")?.raw_body;
    assert!(
        bound_body.starts_with("export const bound") && bound_body.contains(".bind(prod)"),
        "unexpected bound body: {bound_body:?}"
    );
    assert_norm_ne("a.js", "bound", bind_a, bind_b)?;

    // 4. R2-4 IIFE (1) vs (2)
    let iife_a = "const val = (function(n) { return n; })(1);\n";
    let iife_b = "const val = (function(n) { return n; })(2);\n";
    let iife_body = extract_symbol("a.js", iife_a, "val")?.raw_body;
    assert!(
        iife_body.starts_with("const val") && iife_body.contains("(1)"),
        "unexpected iife body: {iife_body:?}"
    );
    assert_norm_ne("a.js", "val", iife_a, iife_b)?;

    // 5. R2-3 multiline arrow === vs !==
    assert_norm_ne(
        "a.js",
        "owns",
        "export const owns = (u, r) =>\n  u.id\n  === r.owner;\n",
        "export const owns = (u, r) =>\n  u.id\n  !== r.owner;\n",
    )?;

    // 6. JSX text verbatim with apostrophe and URL
    assert_norm_ne(
        "v.jsx",
        "View",
        "export function View({ x }) { return <p>Don't visit https://a.example/{x}</p>; }\n",
        "export function View({ x }) { return <p>Don't visit https://b.example/{x}</p>; }\n",
    )?;

    // 7. JSX comment + spacing ({x} vs { x })
    assert_norm_eq(
        "v.jsx",
        "View",
        "export function View({ x }) { return <p>{/* old */}{x}</p>; }\n",
        "export function View({ x }) { return <p>{/* new */}{ x }</p>; }\n",
    )?;
    assert_norm_eq(
        "v.jsx",
        "View",
        "export function View({ x }) { return <p>{/* old */}{x}</p>; }\n",
        "export function View({ x }) { return <p>{ x }</p>; }\n",
    )?;

    // 8. Regex /\//g
    assert_norm_ne(
        "r.js",
        "reSlash",
        "function reSlash(s) { return s.replace(/\\//g, '-'); }\n",
        "function reSlash(s) { return s.replace(/\\//g, '_'); }\n",
    )?;

    // 9. Regex /}/g
    assert_norm_ne(
        "r.js",
        "reBrace",
        "function reBrace(s) { return s.replace(/}/g, 'a'); }\n",
        "function reBrace(s) { return s.replace(/}/g, 'b'); }\n",
    )?;

    // 10. Regex /"/g
    assert_norm_ne(
        "r.js",
        "reQuote",
        "function reQuote(s) { return s.replace(/\"/g, 'a'); }\n",
        "function reQuote(s) { return s.replace(/\"/g, 'b'); }\n",
    )?;
    Ok(())
}

#[test]
fn js_ts_jsx_tsx_regex_template_asi_and_module_cases() -> TestResult {
    // 11. Regex after block '}'
    assert_norm_ne(
        "r.js",
        "reAfterBlock",
        "function reAfterBlock(s) { if (s) { noop(); } /foo/g.test(s); return 1; }\n",
        "function reAfterBlock(s) { if (s) { noop(); } /bar/g.test(s); return 1; }\n",
    )?;

    // 12. Nested templates (comment ignored, text change caught)
    assert_norm_eq(
        "t.js",
        "tpl",
        "function tpl(a, b) { return `outer ${`inner ${/* c1 */ a}`} ${b}`; }\n",
        "function tpl(a, b) { return `outer ${`inner ${/* c2 */ a}`} ${b}`; }\n",
    )?;
    assert_norm_ne(
        "t.js",
        "tpl",
        "function tpl(a, b) { return `outer ${`inner ${a}`} ${b}`; }\n",
        "function tpl(a, b) { return `outer ${`inner  ${a}`} ${b}`; }\n",
    )?;

    // 13. TSX generic arrow
    let tsx_a = "export const Card = <T,>(x: T) => <p>https://a.example/{String(x)}</p>;\n";
    let tsx_b = "export const Card = <T,>(x: T) => <p>https://b.example/{String(x)}</p>;\n";
    assert_eq!(extract_symbol("c.tsx", tsx_a, "Card")?.name, "Card");
    assert_norm_ne("c.tsx", "Card", tsx_a, tsx_b)?;

    // 14. TS object return type
    assert_norm_ne(
        "t.ts",
        "make",
        "export function make(): { a: number } { return { a: 1 }; }\n",
        "export function make(): { a: string } { return { a: '1' as never }; }\n",
    )?;

    // 15. ASI return x vs return\nx
    assert_norm_ne(
        "a.js",
        "asi",
        "function asi(x) {\n  return x;\n}\n",
        "function asi(x) {\n  return\n  x;\n}\n",
    )?;

    // 16. ASI return /* c */ x vs return /*\n*/ x
    assert_norm_ne(
        "a.js",
        "asiCmt",
        "function asiCmt(x) {\n  return /* c */ x;\n}\n",
        "function asiCmt(x) {\n  return /*\n*/ x;\n}\n",
    )?;

    // 17. JS comment + horizontal whitespace formatting
    assert_norm_eq(
        "a.js",
        "fmt",
        "function fmt(a, b) {\n  // note one\n  return a  +  /* mid */  b;\n}\n",
        "function fmt(a, b) {\n  // note two\n  return a + b;\n}\n",
    )?;

    // 18. Sparse array [,] vs []
    assert_norm_ne(
        "a.js",
        "arr",
        "function arr() { return [,]; }\n",
        "function arr() { return []; }\n",
    )?;

    // 19. TS async #run, .mjs export, .cjs module.exports & exports
    let ts_cls =
        "export class Worker {\n  async #run(x: number): Promise<number> { return x; }\n}\n";
    assert_eq!(
        extract_symbol_exact("w.ts", ts_cls, "Worker.#run")?.qualified_name,
        "Worker.#run"
    );
    assert_norm_ne(
        "w.ts",
        "Worker.#run",
        ts_cls,
        &ts_cls.replace("return x", "return x + 1"),
    )?;
    let ts_types = "export interface Opts { a: number }\nexport type Id = string;\nexport enum Mode { A, B }\nexport default function main() { return 1; }\n";
    let syms: Vec<String> = list_symbols("types.ts", ts_types)?
        .into_iter()
        .map(|s| s.qualified_name)
        .collect();
    for expected in ["Opts", "Id", "Mode", "main"] {
        assert!(
            syms.iter().any(|s| s == expected),
            "missing {expected} in {syms:?}"
        );
    }
    assert!(
        extract_symbol("m.mjs", "export function go() { return 1; }\n", "go")?
            .raw_body
            .starts_with("export function go")
    );
    assert!(
        extract_symbol("c.cjs", "exports.run = function() { return 1; };\n", "run")?
            .raw_body
            .contains("return 1")
    );
    assert!(extract_symbol(
        "c.cjs",
        "module.exports.run = () => { return 2; };\n",
        "run"
    )?
    .raw_body
    .contains("return 2"));
    Ok(())
}

fn assert_dos_fixture_bounded(path: &str, src: &str, expect_limit: bool) -> TestResult {
    let start = Instant::now();
    let res = list_symbols(path, src);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "{path} took too long: {elapsed:?}"
    );
    match res {
        Ok(_) => assert!(
            !expect_limit,
            "{path} should fail closed with ParseLimitExceeded"
        ),
        Err(SymbolError::ParseLimitExceeded(_)) => {}
        Err(other) => {
            return Err(format!("{path} returned unexpected error: {other}").into());
        }
    }
    Ok(())
}

#[test]
fn all_27_dos_and_nesting_fixtures_fail_closed_or_finish_safely() -> TestResult {
    // 1-3. Python deep brace/bracket/paren 60k
    let py_deep_brace = format!("{}{}", "{".repeat(60_000), "}".repeat(60_000));
    let py_deep_bracket = format!("{}{}", "[".repeat(60_000), "]".repeat(60_000));
    let py_deep_paren = format!("{}{}", "(".repeat(60_000), ")".repeat(60_000));
    assert_dos_fixture_bounded("py_deep_brace_60k.py", &py_deep_brace, true)?;
    assert_dos_fixture_bounded("py_deep_bracket_60k.py", &py_deep_bracket, true)?;
    assert_dos_fixture_bounded("py_deep_paren_60k.py", &py_deep_paren, true)?;

    // 4. Python deep indented class 700
    let mut py_cls_700 = String::new();
    for i in 0..700 {
        py_cls_700.push_str(&" ".repeat(i * 4));
        py_cls_700.push_str("class C:\n");
    }
    py_cls_700.push_str(&" ".repeat(700 * 4));
    py_cls_700.push_str("pass\n");
    assert_dos_fixture_bounded("py_deep_class_indented_700.py", &py_cls_700, true)?;

    // 5. Python deep indented def 2k
    let mut py_def_2k = String::new();
    for i in 0..2_000 {
        py_def_2k.push_str(&" ".repeat(i));
        py_def_2k.push_str("def f():\n");
    }
    py_def_2k.push_str(&" ".repeat(2_000));
    py_def_2k.push_str("pass\n");
    assert_dos_fixture_bounded("py_deep_def_indented_2k.py", &py_def_2k, true)?;

    // 6. Python flat repeated def 60k
    let py_def_60k = "def a():\n    ".repeat(60_000);
    assert_dos_fixture_bounded("py_deep_def_60k.py", &py_def_60k, false)?;

    // 7-8. Python huge ident 256k & unclosed f-string 256k
    let py_huge_ident = "a".repeat(256 * 1024);
    let py_unclosed_fstr = format!("f\"{}", "x".repeat(256 * 1024));
    assert_dos_fixture_bounded("py_huge_ident_256k.py", &py_huge_ident, false)?;
    assert_dos_fixture_bounded("py_unclosed_fstr_256k.py", &py_unclosed_fstr, false)?;

    // 9-12. JS deep brace/bracket/paren/fn 60k
    let js_deep_brace = format!("{}{}", "{".repeat(60_000), "}".repeat(60_000));
    let js_deep_bracket = format!("{}{}", "[".repeat(60_000), "]".repeat(60_000));
    let js_deep_paren = format!("{}{}", "(".repeat(60_000), ")".repeat(60_000));
    let js_deep_fn = format!("{}1{}", "function f(){".repeat(60_000), "}".repeat(60_000));
    assert_dos_fixture_bounded("js_deep_brace_60k.js", &js_deep_brace, true)?;
    assert_dos_fixture_bounded("js_deep_bracket_60k.js", &js_deep_bracket, true)?;
    assert_dos_fixture_bounded("js_deep_paren_60k.js", &js_deep_paren, true)?;
    assert_dos_fixture_bounded("js_deep_fn_60k.js", &js_deep_fn, true)?;

    // 13. JS R2 nested div 256k (40k '(')
    let js_nested_div = format!("{}1/2{}", "(".repeat(40_000), ")".repeat(40_000));
    assert_dos_fixture_bounded("js_r2_nested_div_256k.js", &js_nested_div, true)?;

    // 14. JS R2 assign-brack 256k ('=/[' x 87k) MUST cancel via progress callback
    let js_assign_brack = "=/[".repeat(87_000);
    assert_dos_fixture_bounded("js_r2_assign_brack_256k.js", &js_assign_brack, true)?;

    // 15. JS R2 div flood 256k (')/1' x 87k)
    let js_div_flood = ")/1".repeat(87_000);
    assert_dos_fixture_bounded("js_r2_div_flood_256k.js", &js_div_flood, false)?;

    // 16. TS R2 let colon 256k ('let a:b' x 32k)
    let ts_let_colon = "let a:b;".repeat(32_000);
    assert_dos_fixture_bounded("ts_r2_let_colon_256k.ts", &ts_let_colon, false)?;

    // 17-19. JS huge ident, unclosed block comment, unclosed regex 256k
    let js_huge_ident = "x".repeat(256 * 1024);
    let js_unclosed_cmt = format!("/*{}", "a".repeat(256 * 1024));
    let js_unclosed_re = format!("/{}", "a".repeat(256 * 1024));
    assert_dos_fixture_bounded("js_huge_ident_256k.js", &js_huge_ident, false)?;
    assert_dos_fixture_bounded("js_unclosed_block_comment_256k.js", &js_unclosed_cmt, false)?;
    assert_dos_fixture_bounded("js_unclosed_regex_256k.js", &js_unclosed_re, false)?;

    // 20-27. All 8 bracket-less recursion attacks
    let py_not = format!("x = {}1\n", "not ".repeat(60_000));
    let py_lambda = format!("x = {}1\n", "lambda a: ".repeat(20_000));
    let js_bang = format!("let x = {}1;\n", "!".repeat(60_000));
    let js_if = format!("{}a();\n", "if (1) ".repeat(20_000));
    let js_arrow = format!("const f = {}1;\n", "a => ".repeat(20_000));
    let jsx_tag = format!(
        "const x = {}{};\n",
        "<div>".repeat(20_000),
        "</div>".repeat(20_000)
    );
    let ts_generic = format!(
        "type X = {}number{};\n",
        "A<".repeat(20_000),
        ">".repeat(20_000)
    );
    let js_template = format!(
        "const s = {}{};\n",
        "`${".repeat(20_000),
        "}`".repeat(20_000)
    );
    assert_dos_fixture_bounded("py_deep_not_60k.py", &py_not, true)?;
    assert_dos_fixture_bounded("py_deep_lambda_20k.py", &py_lambda, true)?;
    assert_dos_fixture_bounded("js_deep_bang_60k.js", &js_bang, true)?;
    assert_dos_fixture_bounded("js_deep_if_20k.js", &js_if, true)?;
    assert_dos_fixture_bounded("js_deep_arrow_20k.js", &js_arrow, true)?;
    assert_dos_fixture_bounded("jsx_deep_tag_20k.jsx", &jsx_tag, true)?;
    assert_dos_fixture_bounded("ts_deep_generic_20k.ts", &ts_generic, true)?;
    assert_dos_fixture_bounded("js_deep_template_20k.js", &js_template, true)?;

    // Also confirm direct normalize_symbol_body returns safely on deep input without aborting.
    let norm_start = Instant::now();
    let fallback = normalize_symbol_body(SymbolLang::Js, &js_bang);
    assert!(norm_start.elapsed() < Duration::from_secs(2));
    assert_eq!(fallback, js_bang);
    Ok(())
}

#[test]
fn python_review_regressions_strings_delims_errors_and_deep_fstring() -> TestResult {
    // Finding 1: string_content text, escapes, and trailing whitespace preserved.
    assert_norm_ne(
        "s.py",
        "decision",
        "def decision():\n    return \"allow\\n\"\n",
        "def decision():\n    return \"deny\\n\"\n",
    )?;
    assert_norm_ne(
        "s.py",
        "pad",
        "def pad():\n    return \"a\"\n",
        "def pad():\n    return \"a \"\n",
    )?;
    assert_norm_ne(
        "s.py",
        "fpad",
        "def fpad(x):\n    return f\"{x}a\"\n",
        "def fpad(x):\n    return f\"{x}a \"\n",
    )?;

    // Finding 2: delimiter characters inside strings never corrupt paren_depth.
    assert_norm_ne(
        "d.py",
        "flow",
        "def flow(c):\n    x = \"(\"\n    if c:\n        a()\n    b()\n",
        "def flow(c):\n    x = \"(\"\n    if c:\n        a()\n        b()\n",
    )?;

    // Finding 5: unterminated triple-quoted string producing ERROR/MISSING fails closed.
    let py_err = "def keep():\n    return 1\n\"\"\"unterminated\n";
    assert!(
        matches!(
            extract_symbol("e.py", py_err, "keep"),
            Err(SymbolError::ParseLimitExceeded(_))
        ),
        "expected ParseLimitExceeded on recovered Python ERROR tree"
    );

    // Finding 12: deep nesting inside an f-string interpolation fails closed (> 128).
    let deep_fstr = format!(
        "def f(x):\n    return f\"{{{}{}x{}{}}}\"\n",
        "(".repeat(140),
        "",
        "",
        ")".repeat(140)
    );
    assert!(
        matches!(
            extract_symbol("deep_f.py", &deep_fstr, "f"),
            Err(SymbolError::ParseLimitExceeded(_))
        ),
        "expected ParseLimitExceeded for 140-deep f-string interpolation"
    );
    Ok(())
}

#[test]
fn js_ts_review_regressions_comments_asi_errors_and_exports() -> TestResult {
    // Finding 3: removing comment inside template substitution must not merge tokens.
    assert_norm_ne(
        "t.js",
        "tpl",
        "function tpl(x) { return `${typeof/**/x}`; }\n",
        "function tpl(x) { return `${typeofx}`; }\n",
    )?;

    // Finding 4: U+2028 and U+2029 act as JS ASI line terminators (raw and in comments).
    assert_norm_ne(
        "asi.js",
        "f",
        "function f(x) { return x; }\n",
        "function f(x) { return\u{2028}x; }\n",
    )?;
    assert_norm_ne(
        "asi.js",
        "f",
        "function f(x) { return x; }\n",
        "function f(x) { return\u{2029}x; }\n",
    )?;
    assert_norm_ne(
        "asi.js",
        "f",
        "function f(x) { return /* c */ x; }\n",
        "function f(x) { return /*\u{2028}*/ x; }\n",
    )?;
    assert_norm_ne(
        "asi.js",
        "f",
        "function f(x) { return /* c */ x; }\n",
        "function f(x) { return /*\u{2029}*/ x; }\n",
    )?;

    // Finding 5: unterminated leading block comment producing ERROR tree fails closed.
    let js_err = "/* unterminated\nfunction keep() { return 1; }\n";
    assert!(
        matches!(
            extract_symbol("e.js", js_err, "keep"),
            Err(SymbolError::ParseLimitExceeded(_))
        ),
        "expected ParseLimitExceeded on recovered JS ERROR tree"
    );

    // Finding 6: multi-variable export const/let prefix propagates to both f and g.
    let mv_const = "export const f = () => 1, g = () => 2;\n";
    let mv_let = "export let f = () => 1, g = () => 2;\n";
    let mv_no_export = "const f = () => 1, g = () => 2;\n";
    let mv_wrapped = "export const\n  f = () => 1,\n  g = () => 2;\n";
    for sym in ["f", "g"] {
        assert_norm_ne("mv.js", sym, mv_const, mv_let)?;
        assert_norm_ne("mv.js", sym, mv_const, mv_no_export)?;
    }
    assert_norm_eq("mv.js", "g", mv_const, mv_wrapped)?;

    // Finding 6: exported TS internal_module includes export wrapper.
    let ns_exp = "export namespace N { export function f() { return 1; } }\n";
    let ns_priv = "namespace N { export function f() { return 1; } }\n";
    assert!(extract_symbol("ns.ts", ns_exp, "N")?
        .raw_body
        .starts_with("export namespace N"));
    assert_norm_ne("ns.ts", "N", ns_exp, ns_priv)?;
    Ok(())
}

#[test]
fn ts_decorators_class_exprs_paren_comments_ns_redaction_and_chunk_deadline() -> TestResult {
    // Finding 7: TS method decorators are included in span and hash.
    let dec_a = "class Svc {\n  @authorize()\n  handle() { return 1; }\n}\n";
    let dec_b = "class Svc {\n  @publicAccess()\n  handle() { return 1; }\n}\n";
    assert!(extract_symbol_exact("svc.ts", dec_a, "Svc.handle")?
        .raw_body
        .starts_with("@authorize()"));
    assert_norm_ne("svc.ts", "Svc.handle", dec_a, dec_b)?;

    // Finding 8: class expressions inherit owner scope; anonymous unassigned omit methods.
    let ce = "const Worker = class { run() { return 1; } };\nconst W2 = (/* c */ class { run() { return 2; } });\n(class { run() { return 3; } });\n";
    assert_eq!(
        extract_symbol_exact("ce.js", ce, "Worker.run")?.qualified_name,
        "Worker.run"
    );
    assert_eq!(
        extract_symbol_exact("ce.js", ce, "W2.run")?.qualified_name,
        "W2.run"
    );
    assert!(matches!(
        extract_symbol_exact("ce.js", ce, "run"),
        Err(SymbolError::NotFound(_))
    ));

    // Finding 9: comment inside parenthesized callable does not hide symbol.
    let paren_cmt = "const f = (/* explanation */ () => 1);\n";
    assert_eq!(extract_symbol("p.js", paren_cmt, "f")?.name, "f");

    // Finding 10: huge single valid string literal respects cooperative 50 ms chunk deadline.
    for (label, terminator) in [("LF", "\n"), ("CRLF", "\r\n")] {
        let huge_str = format!(
            "const s = \"{}\";{terminator}",
            "a".repeat(16 * 1024 * 1024)
        );
        let start = Instant::now();
        let huge_res = list_symbols("huge_str.js", &huge_str);
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "16 MiB {label} string literal took {elapsed:?} (cooperative deadline did not fire promptly)"
        );
        assert!(
            matches!(huge_res, Ok(_) | Err(SymbolError::ParseLimitExceeded(_))),
            "unexpected result for huge {label} string literal: {huge_res:?}"
        );
    }

    // Finding 12: deep TS type annotation nesting fails closed (> 128).
    let deep_ts = format!(
        "type X = {}number{};\n",
        "Array<".repeat(140),
        ">".repeat(140)
    );
    assert!(
        matches!(
            list_symbols("deep_ts.ts", &deep_ts),
            Err(SymbolError::ParseLimitExceeded(_))
        ),
        "expected ParseLimitExceeded for 140-deep TS type annotation"
    );

    // Finding 13: TS namespace comments stripped from qualified_name (no email leak).
    let ns_cmt = "namespace A /*person@example.org*/.B { export function f() { return 1; } }\n";
    let syms = list_symbols("ns_cmt.ts", ns_cmt)?;
    let qnames: Vec<&str> = syms.iter().map(|s| s.qualified_name.as_str()).collect();
    assert!(qnames.contains(&"A.B"), "missing A.B in {qnames:?}");
    assert!(qnames.contains(&"A.B.f"), "missing A.B.f in {qnames:?}");
    assert!(
        qnames.iter().all(|q| !q.contains("person@example.org")),
        "comment leaked into qualified_name: {qnames:?}"
    );
    Ok(())
}

#[test]
fn round2_regressions_unowned_leaks_ambient_exports_jsx_sep_and_var_splits() -> TestResult {
    // Round 2 #1: unowned class methods and object-literal methods never leak nested declarations.
    let anon_cls = "(class { run() { function helper() { return 1; } } });\n";
    let obj_method = "const obj = { run() { function helper() { return 1; } } };\n";
    for (path, src) in [("anon.js", anon_cls), ("obj.js", obj_method)] {
        assert!(
            matches!(
                extract_symbol_exact(path, src, "helper"),
                Err(SymbolError::NotFound(_))
            ),
            "{path}: unowned helper leaked to exact lookup"
        );
        assert!(
            matches!(
                extract_symbol(path, src, "helper"),
                Err(SymbolError::NotFound(_))
            ),
            "{path}: unowned helper leaked to bare lookup"
        );
    }

    // Round 2 #2: export/declare propagate through ambient_declaration.
    let exp_ns = "export declare namespace N { export function f(): number; }\n";
    let priv_ns = "declare namespace N { export function f(): number; }\n";
    assert!(extract_symbol("amb.ts", exp_ns, "N")?
        .raw_body
        .starts_with("export declare namespace N"));
    assert_norm_ne("amb.ts", "N", exp_ns, priv_ns)?;

    let exp_cls = "export declare class C { run(): void; }\n";
    let priv_cls = "declare class C { run(): void; }\n";
    assert!(extract_symbol("amb.ts", exp_cls, "C")?
        .raw_body
        .starts_with("export declare class C"));
    assert_norm_ne("amb.ts", "C", exp_cls, priv_cls)?;

    let exp_var = "export declare const f: () => number;\n";
    let priv_var = "declare const f: () => number;\n";
    assert!(extract_symbol("amb.ts", exp_var, "f")?
        .raw_body
        .starts_with("export declare const f"));
    assert_norm_ne("amb.ts", "f", exp_var, priv_var)?;
    assert!(
        extract_symbol("amb.ts", "export declare const f = () => 1;\n", "f")?
            .raw_body
            .starts_with("export declare const f")
    );
    assert_norm_ne(
        "amb.ts",
        "f",
        "export declare const f = () => 1;\n",
        "declare const f = () => 1;\n",
    )?;

    // Round 2 #3: adjacent jsx_text boundaries stay distinct across comment-only jsx_expression.
    assert_norm_ne(
        "j.jsx",
        "View",
        "function View() { return <Box>A{/* note */}B</Box>; }\n",
        "function View() { return <Box>AB</Box>; }\n",
    )?;
    assert_norm_eq(
        "j.jsx",
        "View",
        "function View() { return <Box>A{/* a */}B</Box>; }\n",
        "function View() { return <Box>A{/* b */}B</Box>; }\n",
    )?;
    assert_norm_eq(
        "j.jsx",
        "View",
        "function View({ x }) { return <p>Hi {/* note */}{x}</p>; }\n",
        "function View({ x }) { return <p>Hi {x}</p>; }\n",
    )?;

    // Round 2 #4 + Round 3 #5: semicolon-terminated multi-to-single splits normalize identically.
    for kw in ["const", "let", "var"] {
        let multi = format!("export {kw} f=()=>1,g=()=>2;\n");
        let single = format!("export {kw} g=()=>2;\n");
        assert_norm_eq("split.js", "g", &multi, &single)?;
        let no_exp = format!("{kw} g=()=>2;\n");
        assert_norm_ne("split.js", "g", &multi, &no_exp)?;
    }
    assert_norm_ne(
        "split.js",
        "g",
        "export const f=()=>1,g=()=>2;\n",
        "export let f=()=>1,g=()=>2;\n",
    )?;
    Ok(())
}

#[test]
fn round3_regressions_modules_jsx_refs_multiline_cmt_and_unowned_fns() -> TestResult {
    // Round 3 #2: declare module "a" subtrees do not leak unqualified declarations.
    let mod_decl = "declare module \"a\" { export interface C { x: number } }\n";
    assert!(matches!(
        extract_symbol_exact("m.d.ts", mod_decl, "C"),
        Err(SymbolError::NotFound(_))
    ));
    assert!(matches!(
        extract_symbol("m.d.ts", mod_decl, "C"),
        Err(SymbolError::NotFound(_))
    ));

    // Round 3 #3: JSX whitespace preserved (including nested elements and fragments).
    assert_norm_ne(
        "ws.jsx",
        "View",
        "function View({ x }) { return <p>Hi {x}</p>; }\n",
        "function View({ x }) { return <p>Hi{x}</p>; }\n",
    )?;
    assert_norm_ne(
        "ws.jsx",
        "View",
        "function View({ x }) { return <>Hi {x}</>; }\n",
        "function View({ x }) { return <>Hi{x}</>; }\n",
    )?;
    assert_norm_ne(
        "ws.jsx",
        "View",
        "function View() { return <p><span>a</span> <span>b</span></p>; }\n",
        "function View() { return <p><span>a</span><span>b</span></p>; }\n",
    )?;
    assert_norm_eq(
        "ws.jsx",
        "View",
        "function View({ x }) { return <p>{x}</p>; }\n",
        "function View({ x }) { return <p>{ x }</p>; }\n",
    )?;

    // Round 3 #4: html_character_reference preserves NeedsSep boundary across comment-only expr.
    assert_norm_ne(
        "ent.jsx",
        "View",
        "function View() { return <Box>A{/* note */}&amp;B</Box>; }\n",
        "function View() { return <Box>A&amp;B</Box>; }\n",
    )?;
    assert_norm_eq(
        "ent.jsx",
        "View",
        "function View() { return <Box>A{/* a */}&amp;B</Box>; }\n",
        "function View() { return <Box>A{/* b */}&amp;B</Box>; }\n",
    )?;

    // Round 3 #7: multiline JSX comments do not inject ASI newlines.
    assert_norm_eq(
        "ml.jsx",
        "View",
        "function View({ x }) { return <p>Hi {/* note */}{x}</p>; }\n",
        "function View({ x }) { return <p>Hi {/*\n note \n*/}{x}</p>; }\n",
    )?;

    // Round 3 #6: unowned function expressions and arrow callbacks do not leak helper functions.
    for (path, src) in [
        (
            "obj_fn.js",
            "const obj = { run: function() { function helper() { return 1; } } };\n",
        ),
        (
            "cb.js",
            "arr.map(() => { function helper() { return 1; } });\n",
        ),
    ] {
        assert!(
            matches!(
                extract_symbol_exact(path, src, "helper"),
                Err(SymbolError::NotFound(_))
            ),
            "{path}: unowned helper leaked to exact lookup"
        );
        assert!(
            matches!(
                extract_symbol(path, src, "helper"),
                Err(SymbolError::NotFound(_))
            ),
            "{path}: unowned helper leaked to bare lookup"
        );
    }
    // Owned wrapped callable still permits nested helper extraction.
    let owned = "const f = (/* c */ () => { function inner() { return 1; } return inner(); });\n";
    assert_eq!(
        extract_symbol_exact("own.js", owned, "f.inner")?.qualified_name,
        "f.inner"
    );
    Ok(())
}

fn reverify_after_edit(
    id: &str,
    rel: &str,
    sym: &str,
    before: &str,
    after: &str,
) -> Result<String, Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let data = tmp.path().join("data");
    std::fs::create_dir_all(&repo)?;
    std::fs::create_dir_all(&data)?;
    let init_status = std::process::Command::new("git")
        .args(["init", "-q", "-b", "main"])
        .current_dir(&repo)
        .status()?;
    assert!(init_status.success());
    let file_path = repo.join(rel);
    std::fs::write(&file_path, before)?;
    let bin = env!("CARGO_BIN_EXE_passdown");
    let run = |args: &[&str]| -> Result<std::process::Output, Box<dyn Error>> {
        Ok(std::process::Command::new(bin)
            .args(args)
            .current_dir(&repo)
            .env("PASSDOWN_DATA_DIR", &data)
            .env("TZ", "UTC")
            .output()?)
    };
    assert!(run(&["init"])?.status.success());
    let source = format!("code:{rel}");
    let kept = run(&[
        "keep",
        "--id",
        id,
        "--label",
        "why",
        "--source",
        &source,
        "--symbol",
        sym,
        "--body",
        "Regression anchor.",
        "--today",
        "2026-12-30",
    ])?;
    assert!(
        kept.status.success(),
        "keep failed: {}",
        String::from_utf8_lossy(&kept.stderr)
    );
    std::fs::write(&file_path, after)?;
    let rev = run(&["reverify", "--today", "2026-12-30", id])?;
    assert!(
        rev.status.success(),
        "reverify failed: {}",
        String::from_utf8_lossy(&rev.stderr)
    );
    Ok(String::from_utf8(rev.stdout)?)
}

#[test]
fn round4_regressions_self_closing_jsx_and_multiline_prefix_lines() -> TestResult {
    // Round 4 #1: self-closing JSX elements preserve spacing in both JSX and TSX.
    for path in ["sc.jsx", "sc.tsx"] {
        assert_norm_ne(
            path,
            "View",
            "function View() { return <p><A/> <B/></p>; }\n",
            "function View() { return <p><A/><B/></p>; }\n",
        )?;
        assert_norm_ne(
            path,
            "View",
            "function View({ x }) { return <p><A/> {x}</p>; }\n",
            "function View({ x }) { return <p><A/>{x}</p>; }\n",
        )?;
    }

    // Round 4 #2: multiline prefix_span sets start_line to line 1 for reverify snippet selection.
    let ml_before = "export const\n  g = () => 2;\n";
    let ml_after = "export let\n  g = () => 2;\n";
    let sym_before = extract_symbol("ml.js", ml_before, "g")?;
    let sym_after = extract_symbol("ml.js", ml_after, "g")?;
    assert_eq!(sym_before.start_line, 1);
    assert_eq!(sym_before.end_line, 2);
    assert_eq!(sym_after.start_line, 1);
    assert_eq!(sym_after.end_line, 2);
    assert_ne!(sym_before.normalized_sha256, sym_after.normalized_sha256);

    let rev_out = reverify_after_edit("ml-mod-1", "ml.js", "g", ml_before, ml_after)?;
    assert!(
        rev_out.contains("export let"),
        "expected reverify snippet to include line 1 'export let', got:\n{rev_out}"
    );
    Ok(())
}

#[test]
fn round5_regression_multi_declarator_subsequent_start_line() -> TestResult {
    // Round 5: subsequent declarators in multi-declarator statements report their own start_line
    // (not line 1) so reverify's 20-line snippet window includes them.
    let pad = "  // filler\n".repeat(25);
    let multi_before =
        format!("export const f = () => {{\n{pad}  return 1;\n}},\n  g = () => 2;\n");
    let multi_after = multi_before.replace("g = () => 2;", "g = () => 3;");
    let sym_f = extract_symbol("multi.js", &multi_before, "f")?;
    let sym_g_before = extract_symbol("multi.js", &multi_before, "g")?;
    let sym_g_after = extract_symbol("multi.js", &multi_after, "g")?;
    assert_eq!(sym_f.start_line, 1);
    assert_eq!(sym_g_before.start_line, 29);
    assert_eq!(sym_g_after.start_line, 29);
    assert_ne!(
        sym_g_before.normalized_sha256,
        sym_g_after.normalized_sha256
    );

    let rev_g_out = reverify_after_edit("multi-g-1", "multi.js", "g", &multi_before, &multi_after)?;
    assert!(
        rev_g_out.contains("g = () => 3;"),
        "expected reverify snippet to include g on line 29, got:\n{rev_g_out}"
    );
    Ok(())
}
