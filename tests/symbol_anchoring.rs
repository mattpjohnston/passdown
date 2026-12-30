#![forbid(unsafe_code)]

use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use passdown::note::{
    parse_note, serialize_note, CalendarDate, Evidence, Label, Note, NoteError, NoteHeader, NoteId,
    PinKind, PinTarget, Sharing, Source, SourceKind, Status, SymbolRef,
};
use passdown::section::sha256_normalized;
use passdown::store::NoteStore;
use passdown::symbol::{
    extract_symbol, extract_symbol_exact, list_symbols, normalize_symbol_body, SymbolError,
    SymbolLang,
};
use passdown::truth_check::{check_note, Audience, CheckOptions, Verdict};

type TestResult = Result<(), Box<dyn Error>>;

fn passdown_bin() -> &'static str {
    env!("CARGO_BIN_EXE_passdown")
}

fn run_cli(args: &[&str], data_dir: &Path, cwd: &Path) -> Result<Output, Box<dyn Error>> {
    Ok(Command::new(passdown_bin())
        .args(args)
        .current_dir(cwd)
        .env("PASSDOWN_DATA_DIR", data_dir)
        .env("TZ", "UTC")
        .output()?)
}

fn run_cli_stdin(
    args: &[&str],
    data_dir: &Path,
    cwd: &Path,
    input: &str,
) -> Result<Output, Box<dyn Error>> {
    let mut child = Command::new(passdown_bin())
        .args(args)
        .current_dir(cwd)
        .env("PASSDOWN_DATA_DIR", data_dir)
        .env("TZ", "UTC")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input.as_bytes())?;
    }
    Ok(child.wait_with_output()?)
}

fn run_ok(args: &[&str], data_dir: &Path, cwd: &Path) -> Result<String, Box<dyn Error>> {
    let out = run_cli(args, data_dir, cwd)?;
    let stdout = String::from_utf8(out.stdout)?;
    let stderr = String::from_utf8(out.stderr)?;
    assert!(
        out.status.success(),
        "command {args:?} failed (status={}):\nstdout={stdout}\nstderr={stderr}",
        out.status
    );
    Ok(stdout)
}

fn run_err(args: &[&str], data_dir: &Path, cwd: &Path) -> Result<String, Box<dyn Error>> {
    let out = run_cli(args, data_dir, cwd)?;
    let stdout = String::from_utf8(out.stdout)?;
    let stderr = String::from_utf8(out.stderr)?;
    assert!(
        !out.status.success(),
        "command {args:?} unexpectedly succeeded:\nstdout={stdout}\nstderr={stderr}"
    );
    Ok(stderr)
}

fn init_git_repo(dir: &Path) -> TestResult {
    let status = Command::new("git")
        .args(["init", "-q", "-b", "main"])
        .current_dir(dir)
        .status()?;
    assert!(status.success(), "git init failed");
    Ok(())
}

fn extract_saved_id(stdout: &str) -> Result<String, Box<dyn Error>> {
    stdout
        .split_whitespace()
        .nth(2)
        .map(str::to_owned)
        .ok_or_else(|| format!("cannot parse saved note id from {stdout:?}").into())
}

fn build_sample_note(
    kind: SourceKind,
    location: &str,
    file_hash: &str,
    quotes: Vec<String>,
    symbol: Option<SymbolRef>,
    label: Label,
) -> Result<Note, Box<dyn Error>> {
    Ok(Note {
        header: NoteHeader {
            id: NoteId::parse("sym-sample-1")?,
            label,
            evidence: Evidence::Measured,
            owner: "self".to_owned(),
            author: "agent".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Private,
            created: CalendarDate::new(2026, 12, 30)?,
            last_worked_on: None,
            expires: None,
            links: Vec::new(),
            trigger_phrases: Vec::new(),
            not_read: Vec::new(),
            pinned_to: vec![PinTarget {
                kind: PinKind::File,
                value: location.to_owned(),
            }],
            sources: vec![Source {
                kind,
                location: location.to_owned(),
                version: None,
                file_sha256: Some(file_hash.to_owned()),
                quotes,
                section: None,
                command_claim: None,
                symbol,
            }],
        },
        body: "sample body".to_owned(),
    })
}

fn symbol_ref_from(path: &str, src: &str, query: &str) -> Result<SymbolRef, Box<dyn Error>> {
    let ext = extract_symbol(path, src, query)?;
    Ok(SymbolRef {
        name: ext.qualified_name,
        sha256: ext.sha256,
        normalized_sha256: ext.normalized_sha256,
    })
}

fn check_at(repo_root: &Path, note: &Note) -> Result<Verdict, Box<dyn Error>> {
    Ok(check_note(
        note,
        &CheckOptions {
            repo_root: Some(repo_root),
            today: CalendarDate::new(2026, 12, 30)?,
            audience: Audience::SelfAuthor,
            blind_review: false,
            external_snapshots: &[],
        },
    )
    .verdict)
}

fn split_shell_words(cmd: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut chars = cmd.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                if cmd_is_escaped_single(&mut chars) {
                    cur.push('\'');
                } else {
                    in_single = false;
                }
            } else {
                cur.push(ch);
            }
        } else if ch == '\'' {
            in_single = true;
        } else if ch.is_ascii_whitespace() {
            if !cur.is_empty() {
                args.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        args.push(cur);
    }
    args
}

fn cmd_is_escaped_single(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> bool {
    let mut clone = chars.clone();
    if clone.next() == Some('\\') && clone.next() == Some('\'') && clone.next() == Some('\'') {
        let _ = chars.next();
        let _ = chars.next();
        let _ = chars.next();
        true
    } else {
        false
    }
}

#[test]
fn rust_lexer_handles_strings_chars_lifetimes_comments_mods_unions_and_raw_idents() -> TestResult {
    let src = r##"
pub struct Foo { pub count: usize }
pub struct Bar;
pub union RawBits { pub i: u32, pub f: f32 }
pub enum Mode { Fast, Safe }
pub trait Runner { fn run(&self) -> usize; }
pub const LIMIT: Foo = Foo { count: 42 };
pub static GLOBAL_FLAG: bool = false;
pub type Alias = Vec<u8>;

pub(crate) async fn tricky<'a, 'b>(input: &'a str, _other: &'b str) -> char {
    let _raw = r#" } ; fn fake_raw() {} "#;
    let _braw = br#" } ; "#;
    let _craw = cr#" } ; "#;
    let _bstr = b" } ";
    let _cstr = c" } ";
    let _brace: char = '}';
    let _quote: char = '\'';
    // } ; fn fake_line() {}
    /* outer /* inner } ; fn fake_nested() {} */ still comment } */
    let _s = if input.is_empty() { 'a' } else { 'b' };
    _brace
}

impl Foo { pub fn bar(&self) -> usize { self.count } }
impl Bar { pub fn bar(&self) -> usize { 1 } }
impl<T> Runner for Vec<T> { fn run(&self) -> usize { self.len() } }

mod inner {
    pub struct S;
    impl S { pub fn go(&self) {} }
}

pub fn r#type() -> usize { 5 }
pub const fn compute(x: usize) -> usize { x + 1 }
pub unsafe fn danger(x: usize) -> usize { x }
"##;

    let tricky = extract_symbol("src/lib.rs", src, "tricky")?;
    assert!(tricky.raw_body.trim_end().ends_with('}'));
    assert!(extract_symbol("src/lib.rs", src, "LIMIT")?
        .raw_body
        .ends_with("Foo { count: 42 };"));
    assert!(extract_symbol("src/lib.rs", src, "Foo")?
        .raw_body
        .starts_with("pub struct Foo"));
    assert!(extract_symbol("src/lib.rs", src, "RawBits")?
        .raw_body
        .contains("union RawBits"));
    assert_eq!(
        extract_symbol("src/lib.rs", src, "r#type")?.qualified_name,
        "r#type"
    );
    assert_eq!(
        extract_symbol("src/lib.rs", src, "inner::S::go")?.qualified_name,
        "inner::S::go"
    );
    assert!(matches!(
        extract_symbol("src/lib.rs", src, "impl Foo"),
        Err(SymbolError::InvalidName(_))
    ));
    assert_eq!(
        extract_symbol("src/lib.rs", src, "bar"),
        Err(SymbolError::Ambiguous {
            name: "bar".to_owned(),
            candidates: vec!["Bar::bar".to_owned(), "Foo::bar".to_owned()],
        })
    );
    assert_eq!(
        extract_symbol("src/lib.rs", src, "Foo::bar")?.qualified_name,
        "Foo::bar"
    );
    assert_eq!(
        extract_symbol("src/lib.rs", src, "Vec::run")?.qualified_name,
        "Vec::run"
    );
    let names: Vec<String> = list_symbols("src/lib.rs", src)?
        .into_iter()
        .map(|s| s.qualified_name)
        .collect();
    assert!(!names
        .iter()
        .any(|n| n.starts_with("impl ") || n.starts_with("fake_")));
    Ok(())
}

#[test]
fn go_extractor_handles_receivers_type_braces_asi_and_iota() -> TestResult {
    let go_src = r#"
package srv

type Srv struct { addr string }

const (
    _ = iota
    ModeA
    ModeB
)

const Flag = A |
    B

var Call = foo.
    Bar()

func EmptyIface() interface{} {
    return 1
}

func EmptyStructMap() map[string]struct{} {
    return map[string]struct{}{}
}

func (r *Srv) Handle(raw string) string {
    s := `} func fakeRaw() {}`
    q := "} \""
    ch := '}'
    // }
    /* } */
    _ = q
    _ = ch
    return r.addr + s
}
"#;
    assert_eq!(
        extract_symbol("srv.go", go_src, "Srv.Handle")?.qualified_name,
        "Srv.Handle"
    );
    assert!(extract_symbol("srv.go", go_src, "EmptyIface")?
        .raw_body
        .contains("return 1"));
    assert!(extract_symbol("srv.go", go_src, "EmptyStructMap")?
        .raw_body
        .contains("map[string]struct{}{}"));
    assert!(extract_symbol("srv.go", go_src, "Flag")?
        .raw_body
        .contains('B'));
    assert!(extract_symbol("srv.go", go_src, "Call")?
        .raw_body
        .contains("Bar()"));
    assert!(extract_symbol("srv.go", go_src, "fakeRaw").is_err());

    let mode_b_before = extract_symbol("srv.go", go_src, "ModeB")?;
    let go_shifted = go_src.replace("ModeA\n    ModeB", "ModeA\n    ModeInserted\n    ModeB");
    let mode_b_after = extract_symbol("srv.go", &go_shifted, "ModeB")?;
    assert_ne!(
        mode_b_before.normalized_sha256,
        mode_b_after.normalized_sha256
    );
    Ok(())
}

#[test]
fn jsts_extractor_handles_return_types_regexes_decorators_and_class_fields() -> TestResult {
    let ts_src = r#"
export interface Config { host: string; }
export enum Kind { A, B }
export namespace Ns { export const x = 1; }

export type T = Pick<
    Config,
    "host"
>;

export function retObj(): { a: number } {
    return { a: 1 };
}

export const exprFn = function(): { ok: boolean } {
    return { ok: true };
};

export const chain = (a: { x: boolean; y: boolean }) => a.x &&
    a.y;

export function regexOps(s: string): string {
    const a = s.replace(/\//, "-");
    const b = /}/g;
    const c = /"/g;
    return a + String(b) + String(c);
}

@sealed
export class Worker {
    field = compute(1);

    @log
    get() { return 1; }

    m(): { a: number } {
        return { a: 2 };
    }
}

export function $afterRegex() { return 42; }
"#;
    for ext in ["ts", "js", "mjs", "cjs"] {
        assert!(extract_symbol(&format!("mod.{ext}"), ts_src, "regexOps")?
            .raw_body
            .contains("String(c)"));
    }
    assert!(matches!(
        extract_symbol("App.tsx", ts_src, "retObj"),
        Err(SymbolError::UnsupportedLanguage(_))
    ));
    assert!(matches!(
        extract_symbol("App.jsx", ts_src, "retObj"),
        Err(SymbolError::UnsupportedLanguage(_))
    ));
    assert!(extract_symbol("mod.ts", ts_src, "retObj")?
        .raw_body
        .contains("return { a: 1 };"));
    assert!(extract_symbol("mod.ts", ts_src, "exprFn")?
        .raw_body
        .contains("return { ok: true };"));
    assert!(extract_symbol("mod.ts", ts_src, "T")?
        .raw_body
        .contains("\"host\""));
    assert!(extract_symbol("mod.ts", ts_src, "chain")?
        .raw_body
        .contains("a.y"));
    assert!(extract_symbol("mod.ts", ts_src, "Worker.m")?
        .raw_body
        .contains("return { a: 2 };"));
    assert!(extract_symbol("mod.ts", ts_src, "Worker.get")?
        .raw_body
        .contains("return 1;"));
    assert!(extract_symbol("mod.ts", ts_src, "Worker.get")?
        .raw_body
        .contains("@log"));
    assert!(extract_symbol("mod.ts", ts_src, "Worker")?
        .raw_body
        .contains("@sealed"));
    assert!(extract_symbol("mod.ts", ts_src, "Worker.compute").is_err());
    assert_eq!(extract_symbol("mod.ts", ts_src, "Kind")?.name, "Kind");
    assert_eq!(extract_symbol("mod.ts", ts_src, "Ns")?.name, "Ns");
    assert!(extract_symbol("mod.ts", ts_src, "$afterRegex")?
        .raw_body
        .contains("42"));
    Ok(())
}

#[test]
fn python_extractor_handles_decorators_fstrings_and_backslash_continuations() -> TestResult {
    let py_src = r#"
class Service:
    @requires_admin
    def act(self, user):
        msg = f"{user['#']}" # real comment
        total = 1 + \
2
        return msg + str(total)
"#;
    let act = extract_symbol("app.py", py_src, "Service.act")?;
    assert!(act.raw_body.contains("@requires_admin"));
    assert!(act.raw_body.contains("return msg + str(total)"));
    let no_dec = py_src.replace("    @requires_admin\n", "");
    assert_ne!(
        act.normalized_sha256,
        extract_symbol("app.py", &no_dec, "Service.act")?.normalized_sha256
    );
    Ok(())
}

#[test]
fn normalization_preserves_semantics_across_all_languages() -> TestResult {
    let dir = tempfile::tempdir()?;
    let assert_drift = |name: &str, before: &str, after: &str, sym: &str| -> TestResult {
        let p = dir.path().join(name);
        fs::write(&p, before)?;
        let note = build_sample_note(
            SourceKind::Code,
            name,
            &sha256_normalized(before),
            Vec::new(),
            Some(symbol_ref_from(name, before, sym)?),
            Label::Why,
        )?;
        fs::write(&p, after)?;
        assert!(
            matches!(check_at(dir.path(), &note)?, Verdict::PointersOnly { .. }),
            "{name} {sym}"
        );
        Ok(())
    };

    assert_drift(
        "dedent.py",
        "def f(cond):\n    if cond:\n        save()\n",
        "def f(cond):\n    if cond:\n        pass\n    save()\n",
        "f",
    )?;
    assert_drift(
        "tup.py",
        "def f():\n    return (x,)\n",
        "def f():\n    return (x)\n",
        "f",
    )?;
    assert_drift(
        "tup.rs",
        "fn f() { let _ = (1,); }\n",
        "fn f() { let _ = (1); }\n",
        "f",
    )?;
    assert_drift(
        "hole.js",
        "function f() { return [,]; }\n",
        "function f() { return []; }\n",
        "f",
    )?;
    assert_drift(
        "asi.js",
        "function f(x) {\n  return x\n}\n",
        "function f(x) {\n  return\n  x\n}\n",
        "f",
    )?;
    assert_drift(
        "asi_cmt.js",
        "function f(x) {\n  return /* c */ x\n}\n",
        "function f(x) {\n  return /*\n*/ x\n}\n",
        "f",
    )?;
    assert_drift(
        "asi.go",
        "func f() int {\n\treturn g()\n}\n",
        "func f() int {\n\treturn\n\tg()\n}\n",
        "f",
    )?;

    assert_eq!(
        normalize_symbol_body(SymbolLang::Python, "def f():\n    # c\n\n    x  =  1\n"),
        normalize_symbol_body(SymbolLang::Python, "def f():\n    x = 1\n")
    );
    Ok(())
}

#[test]
fn b2_b3_b4_and_nb_regressions_fail_closed_safely() -> TestResult {
    let dir = tempfile::tempdir()?;

    // B3: regex literal replacement string change degrades to PointersOnly.
    let rx_before = "function r(s) { return s.replace(/\\//, \"-\"); }\n";
    let rx_after = "function r(s) { return s.replace(/\\//, \"_\"); }\n";
    fs::write(dir.path().join("rx.js"), rx_before)?;
    let rx_note = build_sample_note(
        SourceKind::Code,
        "rx.js",
        &sha256_normalized(rx_before),
        Vec::new(),
        Some(symbol_ref_from("rx.js", rx_before, "r")?),
        Label::Why,
    )?;
    fs::write(dir.path().join("rx.js"), rx_after)?;
    assert!(matches!(
        check_at(dir.path(), &rx_note)?,
        Verdict::PointersOnly { .. }
    ));

    // NB1: Rust #[cfg(...)] change degrades to PointersOnly.
    let cfg_before = "#[cfg(unix)]\npub fn f() -> usize { 1 }\n";
    let cfg_after = "#[cfg(windows)]\npub fn f() -> usize { 1 }\n";
    fs::write(dir.path().join("cfg.rs"), cfg_before)?;
    let cfg_note = build_sample_note(
        SourceKind::Code,
        "cfg.rs",
        &sha256_normalized(cfg_before),
        Vec::new(),
        Some(symbol_ref_from("cfg.rs", cfg_before, "f")?),
        Label::Why,
    )?;
    fs::write(dir.path().join("cfg.rs"), cfg_after)?;
    assert!(matches!(
        check_at(dir.path(), &cfg_note)?,
        Verdict::PointersOnly { .. }
    ));

    // NB3: Deleted top-level `f` must NOT silently match `Unrelated::f`.
    let exact_src = "pub fn f() {}\npub struct Unrelated;\nimpl Unrelated { pub fn f() {} }\n";
    assert!(matches!(
        extract_symbol_exact(
            "e.rs",
            "pub struct Unrelated;\nimpl Unrelated { pub fn f() {} }\n",
            "f"
        ),
        Err(SymbolError::NotFound(_))
    ));
    assert_eq!(
        extract_symbol_exact("e.rs", exact_src, "f")?.qualified_name,
        "f"
    );

    // NB9: Script `how` note emits "script changed since" when other lines change.
    let script_before = "def keep_me():\n    return 1\ndef other():\n    return 2\n";
    fs::write(dir.path().join("job.py"), script_before)?;
    let script_note = build_sample_note(
        SourceKind::Script,
        "job.py",
        &sha256_normalized(script_before),
        Vec::new(),
        Some(symbol_ref_from("job.py", script_before, "keep_me")?),
        Label::How,
    )?;
    fs::write(
        dir.path().join("job.py"),
        "def keep_me():\n    return 1\ndef other():\n    return 3\n",
    )?;
    assert_eq!(
        check_at(dir.path(), &script_note)?,
        Verdict::FileChangedSince {
            warnings: vec!["script changed since".to_owned()],
        }
    );

    // B4: 60,000 nested `mod a{` fails closed with ParseLimitExceeded (no stack overflow).
    let deep_rust = format!(
        "{}fn x(){}{}",
        "mod a{".repeat(60_000),
        "}",
        "}".repeat(60_000)
    );
    assert!(matches!(
        extract_symbol("deep.rs", &deep_rust, "x"),
        Err(SymbolError::ParseLimitExceeded(_))
    ));
    // B4: 6,000 nested Python `def`s returns ParseLimitExceeded cleanly.
    let mut deep_py = String::new();
    for lvl in 0..6_000usize {
        deep_py.push_str(&" ".repeat(lvl));
        let _ = writeln!(deep_py, "def f{lvl}():");
    }
    assert!(matches!(
        list_symbols("deep.py", &deep_py),
        Err(SymbolError::ParseLimitExceeded(_))
    ));
    Ok(())
}

#[test]
fn b4_deeply_nested_source_fails_closed_in_show_pr_check_and_hooks() -> TestResult {
    let repo = tempfile::tempdir()?;
    let data = tempfile::tempdir()?;
    init_git_repo(repo.path())?;
    let deep_rs = repo.path().join("deep.rs");
    fs::write(&deep_rs, "pub fn target() -> usize { 1 }\n")?;
    run_ok(&["init"], data.path(), repo.path())?;
    let saved = run_ok(
        &[
            "keep",
            "--label",
            "why",
            "--source",
            "code:deep.rs",
            "--symbol",
            "target",
            "--body",
            "deep test",
            "--today",
            "2026-12-30",
        ],
        data.path(),
        repo.path(),
    )?;
    let id = extract_saved_id(&saved)?;
    let deep = format!(
        "{}pub fn target(){}{}",
        "mod a{".repeat(60_000),
        "{1}",
        "}".repeat(60_000)
    );
    fs::write(&deep_rs, deep)?;

    let show_json: serde_json::Value = serde_json::from_str(&run_ok(
        &["show", "--format", "json", "--today", "2026-12-30", &id],
        data.path(),
        repo.path(),
    )?)?;
    assert_eq!(show_json["verdict"], "pointers_only");
    assert!(show_json["notices"][0]
        .as_str()
        .unwrap_or_default()
        .contains("parse limit exceeded"));

    let pr_out = run_cli(
        &[
            "pr-check",
            "--changed-file",
            "deep.rs",
            "--today",
            "2026-12-30",
            "--format",
            "json",
        ],
        data.path(),
        repo.path(),
    )?;
    let pr_json: serde_json::Value = serde_json::from_slice(&pr_out.stdout)?;
    assert_eq!(pr_json["broken_count"], 1);

    let cwd_s = repo.path().to_string_lossy();
    let file_s = deep_rs.to_string_lossy();
    for (event, payload) in [
        (
            "SessionStart",
            serde_json::json!({ "cwd": cwd_s, "session_id": "s1" }),
        ),
        (
            "UserPromptSubmit",
            serde_json::json!({ "cwd": cwd_s, "session_id": "s1", "prompt": "check deep.rs" }),
        ),
        (
            "PreToolUse",
            serde_json::json!({ "cwd": cwd_s, "session_id": "s1", "tool_name": "Read", "tool_input": { "file_path": file_s } }),
        ),
        (
            "PostToolUse",
            serde_json::json!({ "cwd": cwd_s, "session_id": "s1", "tool_name": "Read", "tool_input": { "file_path": file_s }, "tool_response": "ok" }),
        ),
    ] {
        let out = run_cli_stdin(
            &[
                "hook",
                "claude",
                event,
                "--data-dir",
                &data.path().to_string_lossy(),
                "--today",
                "2026-12-30",
            ],
            data.path(),
            repo.path(),
            &payload.to_string(),
        )?;
        assert!(
            out.status.success(),
            "hook {event} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

fn verify_reverify_round_trip(
    data: &Path,
    repo: &Path,
    note_id: &str,
    expect_quote_flag: bool,
) -> TestResult {
    let rev_json: serde_json::Value = serde_json::from_str(&run_ok(
        &[
            "reverify",
            "--format",
            "json",
            "--today",
            "2026-12-30",
            note_id,
        ],
        data,
        repo,
    )?)?;
    assert_eq!(rev_json["sources"][0]["recorded_symbol"], "target");
    assert_eq!(rev_json["command_ready"], true, "rev={rev_json}");
    let start_line = rev_json["sources"][0]["current_snippet"]["start_line"]
        .as_u64()
        .unwrap_or(0);
    if !expect_quote_flag {
        assert!(
            start_line > 10,
            "snippet should center on symbol, got {start_line}"
        );
    }
    let suggested = rev_json["suggested_command"].as_str().unwrap_or_default();
    assert!(suggested.contains("--symbol"), "suggested={suggested}");
    if !expect_quote_flag {
        assert!(!suggested.contains("--lines"), "suggested={suggested}");
    }
    let plain = run_ok(&["reverify", "--today", "2026-12-30", note_id], data, repo)?;
    assert!(plain.contains("Recorded symbol: target"), "plain={plain}");

    let owned_args = split_shell_words(suggested);
    let arg_refs: Vec<&str> = owned_args.iter().skip(1).map(String::as_str).collect();
    run_ok(&arg_refs, data, repo)?;
    let show_json: serde_json::Value = serde_json::from_str(&run_ok(
        &["show", "--format", "json", "--today", "2026-12-30", note_id],
        data,
        repo,
    )?)?;
    assert_eq!(show_json["verdict"], "valid");
    let note_file = fs::read_dir(data.join("projects"))?
        .filter_map(Result::ok)
        .map(|e| e.path().join("notes").join(format!("{note_id}.md")))
        .find(|p| p.exists())
        .ok_or("saved note file missing")?;
    assert!(
        parse_note(&fs::read_to_string(note_file)?)?.header.sources[0]
            .symbol
            .is_some()
    );
    Ok(())
}

#[test]
fn b5_reverify_round_trip_for_symbol_only_and_symbol_plus_quote() -> TestResult {
    let repo = tempfile::tempdir()?;
    let data = tempfile::tempdir()?;
    init_git_repo(repo.path())?;
    let lib_rs = repo.path().join("src/lib.rs");
    fs::create_dir_all(repo.path().join("src"))?;
    let padding = (0..15).fold(String::new(), |mut acc, i| {
        let _ = writeln!(acc, "pub fn pad_{i}() {{}}");
        acc
    });
    fs::write(
        &lib_rs,
        format!("{padding}pub fn target() -> i32 {{ 1 }}\npub fn companion() -> i32 {{ 2 }}\n"),
    )?;
    run_ok(&["init"], data.path(), repo.path())?;

    let sym_id = extract_saved_id(&run_ok(
        &[
            "keep",
            "--label",
            "why",
            "--source",
            "code:src/lib.rs",
            "--symbol",
            "target",
            "--body",
            "target returns 1",
            "--today",
            "2026-12-30",
        ],
        data.path(),
        repo.path(),
    )?)?;
    let combo_id = extract_saved_id(&run_ok(
        &[
            "keep",
            "--label",
            "why",
            "--source",
            "code:src/lib.rs",
            "--symbol",
            "target",
            "--quote",
            "pub fn companion() -> i32 { 2 }",
            "--body",
            "target with companion",
            "--today",
            "2026-12-30",
        ],
        data.path(),
        repo.path(),
    )?)?;

    fs::write(
        &lib_rs,
        format!("{padding}pub fn target() -> i32 {{ 9 }}\npub fn companion() -> i32 {{ 2 }}\n"),
    )?;
    for (note_id, expect_quote_flag) in [(&sym_id, false), (&combo_id, true)] {
        verify_reverify_round_trip(data.path(), repo.path(), note_id, expect_quote_flag)?;
    }
    // Missing symbol sets command_ready=false while preserving --symbol and omitting --lines.
    fs::write(
        &lib_rs,
        format!("{padding}pub fn renamed() -> i32 {{ 9 }}\n"),
    )?;
    let missing_rev: serde_json::Value = serde_json::from_str(&run_ok(
        &[
            "reverify",
            "--format",
            "json",
            "--today",
            "2026-12-30",
            &sym_id,
        ],
        data.path(),
        repo.path(),
    )?)?;
    assert_eq!(missing_rev["command_ready"], false);
    let missing_cmd = missing_rev["suggested_command"]
        .as_str()
        .unwrap_or_default();
    assert!(missing_cmd.contains("--symbol"), "cmd={missing_cmd}");
    assert!(!missing_cmd.contains("--lines"), "cmd={missing_cmd}");
    Ok(())
}

#[test]
fn invalid_names_unsupported_lang_and_secret_redaction() -> TestResult {
    let secret = ["gh", "p_", "a1b2c3d4e5f6g7h8i9j0k1l2"].concat();
    let err = extract_symbol("src/lib.rs", "fn ok() {}", &secret)
        .err()
        .ok_or("expected missing error")?;
    assert_eq!(err, SymbolError::NotFound("[redacted]".to_owned()));
    assert!(!err.to_string().contains(&secret));
    let too_long = "a".repeat(129);
    for bad in ["", "foo bar", "foo\nbar", "-flag", too_long.as_str()] {
        assert!(matches!(
            extract_symbol("src/lib.rs", "fn ok() {}", bad),
            Err(SymbolError::InvalidName(_))
        ));
    }
    assert!(matches!(
        extract_symbol("README.md", "# Title\n", "Title"),
        Err(SymbolError::UnsupportedLanguage(_))
    ));
    Ok(())
}

#[test]
fn note_validation_toml_ordering_legacy_and_withdraw() -> TestResult {
    let sample = "pub fn alpha(x: i32) -> i32 { x + 1 }\n";
    let note = build_sample_note(
        SourceKind::Code,
        "src/lib.rs",
        &sha256_normalized(sample),
        Vec::new(),
        Some(symbol_ref_from("src/lib.rs", sample, "alpha")?),
        Label::Why,
    )?;
    let serialized = serialize_note(&note)?;
    assert!(
        serialized
            .find("file_sha256 =")
            .ok_or("missing file_sha256")?
            < serialized
                .find("[sources.symbol]")
                .ok_or("missing symbol table")?
    );
    assert_eq!(parse_note(&serialized)?, note);

    let mut on_external = note.clone();
    on_external.header.sources[0].kind = SourceKind::External;
    on_external.header.sources[0].file_sha256 = None;
    on_external.header.sources[0].quotes = vec!["quote".to_owned()];
    assert!(matches!(
        serialize_note(&on_external),
        Err(NoteError::SymbolNotLocal)
    ));

    let dir = tempfile::tempdir()?;
    let notes_dir = dir.path().join("notes");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&notes_dir)?;
    fs::create_dir_all(&state_dir)?;
    let store = NoteStore::new(notes_dir, state_dir);
    store.save_note(&note)?;
    assert!(
        store.withdraw_note(&note.header.id, None)?.header.sources[0]
            .symbol
            .is_none()
    );

    let src_dir = dir.path().join("src");
    fs::create_dir(&src_dir)?;
    let legacy_before = "pub fn legacy() -> i32 { 1 }\n";
    fs::write(src_dir.join("lib.rs"), legacy_before)?;
    let legacy = build_sample_note(
        SourceKind::Code,
        "src/lib.rs",
        &sha256_normalized(legacy_before),
        vec!["pub fn legacy()".to_owned()],
        None,
        Label::Why,
    )?;
    fs::write(
        src_dir.join("lib.rs"),
        "pub fn legacy() -> i32 { 1 }\npub fn extra() {}\n",
    )?;
    assert!(matches!(
        check_at(dir.path(), &legacy)?,
        Verdict::PointersOnly { .. }
    ));
    Ok(())
}

#[test]
fn cli_keep_symbol_end_to_end_drift_lifecycle() -> TestResult {
    let repo = tempfile::tempdir()?;
    let data = tempfile::tempdir()?;
    init_git_repo(repo.path())?;
    let lib_rs = repo.path().join("src/lib.rs");
    fs::create_dir_all(repo.path().join("src"))?;
    fs::write(
        &lib_rs,
        "pub fn alpha(x: i32) -> i32 {\n    x + 1\n}\n\npub fn beta() -> i32 {\n    2\n}\n",
    )?;
    run_ok(&["init"], data.path(), repo.path())?;
    let id = extract_saved_id(&run_ok(
        &[
            "keep",
            "--label",
            "why",
            "--source",
            "code:src/lib.rs",
            "--symbol",
            "alpha",
            "--body",
            "alpha+1",
            "--today",
            "2026-12-30",
        ],
        data.path(),
        repo.path(),
    )?)?;
    let show = || -> Result<serde_json::Value, Box<dyn Error>> {
        Ok(serde_json::from_str(&run_ok(
            &["show", "--format", "json", "--today", "2026-12-30", &id],
            data.path(),
            repo.path(),
        )?)?)
    };
    assert_eq!(show()?["verdict"], "valid");
    fs::write(
        &lib_rs,
        "pub fn alpha(x: i32) -> i32 {\n    x + 1\n}\n\npub fn beta() -> i32 {\n    999\n}\n",
    )?;
    assert_eq!(show()?["verdict"], "valid");
    fs::write(&lib_rs, "pub fn alpha(x: i32) -> i32 {\n    // comment\n    x   +   1\n}\n\npub fn beta() -> i32 {\n    999\n}\n")?;
    assert_eq!(show()?["verdict"], "valid");
    fs::write(
        &lib_rs,
        "pub fn alpha(x: i32) -> i32 {\n    x + 2\n}\n\npub fn beta() -> i32 {\n    999\n}\n",
    )?;
    assert_eq!(show()?["verdict"], "pointers_only");
    fs::write(&lib_rs, "pub fn alpha_v2(x: i32) -> i32 {\n    x + 1\n}\n")?;
    assert_eq!(show()?["verdict"], "pointers_only");
    Ok(())
}

fn keep_symbol_error_cases() -> &'static [(&'static [&'static str], &'static str)] {
    &[
        (
            &[
                "keep",
                "--label",
                "why",
                "--source",
                "code:src/lib.rs",
                "--symbol",
                "alpha",
                "--section",
                "Intro",
                "--body",
                "bad",
            ],
            "cannot combine --symbol and --section",
        ),
        (
            &[
                "keep",
                "--label",
                "why",
                "--source",
                "external:https://example.com/doc",
                "--symbol",
                "alpha",
                "--quote",
                "hi",
                "--body",
                "bad",
            ],
            "--symbol requires a local code: or script: --source",
        ),
        (
            &[
                "keep",
                "--label",
                "how",
                "--source",
                "command:cargo test",
                "--symbol",
                "alpha",
                "--expires",
                "2027-01-01",
                "--body",
                "bad",
            ],
            "--symbol requires a local code: or script: --source",
        ),
        (
            &[
                "keep",
                "--label",
                "why",
                "--source",
                "code:src/lib.rs",
                "--symbol",
                "alpha",
                "--symbol",
                "beta",
                "--body",
                "bad",
            ],
            "cannot pass --symbol more than once",
        ),
        (
            &[
                "keep",
                "--label",
                "why",
                "--source",
                "code:src/lib.rs",
                "--source",
                "code:src/other.rs",
                "--symbol",
                "alpha",
                "--body",
                "bad",
            ],
            "--symbol cannot be used with multiple local code:/script: sources",
        ),
    ]
}

#[test]
fn cli_keep_symbol_error_paths_and_secret_redaction() -> TestResult {
    let repo = tempfile::tempdir()?;
    let data = tempfile::tempdir()?;
    init_git_repo(repo.path())?;
    let src_dir = repo.path().join("src");
    fs::create_dir(&src_dir)?;
    fs::write(src_dir.join("lib.rs"), "pub fn alpha() -> i32 { 1 }\n")?;
    fs::write(src_dir.join("other.rs"), "pub fn alpha() -> i32 { 1 }\n")?;
    run_ok(&["init"], data.path(), repo.path())?;
    for (args, expected) in keep_symbol_error_cases() {
        assert!(run_err(args, data.path(), repo.path())?.contains(expected));
    }
    let secret = ["gh", "p_", "a1b2c3d4e5f6g7h8i9j0k1l2"].concat();
    let secret_err = run_err(
        &[
            "keep",
            "--label",
            "why",
            "--source",
            "code:src/lib.rs",
            "--symbol",
            &secret,
            "--body",
            "secret test",
        ],
        data.path(),
        repo.path(),
    )?;
    assert!(!secret_err.contains(&secret));
    assert!(secret_err.contains("secret detected"));
    Ok(())
}
