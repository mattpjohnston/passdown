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
