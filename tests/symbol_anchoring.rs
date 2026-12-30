#![forbid(unsafe_code)]

use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Instant;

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

fn assert_symbol_drift(
    dir: &Path,
    name: &str,
    before: &str,
    after: &str,
    sym: &str,
    expect_valid: bool,
) -> TestResult {
    let p = dir.join(name);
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
    let verdict = check_at(dir, &note)?;
    if expect_valid {
        assert_eq!(verdict, Verdict::Valid, "{name} {sym}");
    } else {
        assert!(
            matches!(verdict, Verdict::PointersOnly { .. }),
            "{name} {sym}"
        );
    }
    Ok(())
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
fn unsupported_extensions_fail_closed_in_m1() {
    #[cfg(not(feature = "extra-langs"))]
    for path in [
        "app.py",
        "mod.js",
        "mod.ts",
        "App.jsx",
        "App.tsx",
        "mod.mjs",
        "mod.cjs",
        "a.rs#x.py",
        "a.go?x.js",
    ] {
        assert!(
            matches!(
                extract_symbol(path, "def f():\n    pass\n", "f"),
                Err(SymbolError::UnsupportedLanguage(_))
            ),
            "expected UnsupportedLanguage for {path}"
        );
    }

    for path in ["README.md", "notes.txt", "script.rb", "Main.java"] {
        assert!(
            matches!(
                extract_symbol(path, "def f():\n    pass\n", "f"),
                Err(SymbolError::UnsupportedLanguage(_))
            ),
            "expected UnsupportedLanguage for {path}"
        );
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

    assert!(extract_symbol("src/lib.rs", src, "tricky")?
        .raw_body
        .trim_end()
        .ends_with('}'));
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
fn go_extractor_handles_receivers_type_braces_asi_iota_and_implicit_consts() -> TestResult {
    let go_src = r#"
package srv

type Srv struct { addr string }

const (
    _ = iota
    ModeA
    ModeB
)

const (
    Timeout = 30
    RetryTimeout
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
    let go_iota_shifted = go_src.replace("ModeA\n    ModeB", "ModeA\n    ModeInserted\n    ModeB");
    assert_ne!(
        mode_b_before.normalized_sha256,
        extract_symbol("srv.go", &go_iota_shifted, "ModeB")?.normalized_sha256
    );

    let dir = tempfile::tempdir()?;
    let implicit_before = "package p\nconst (\n\tA = 30\n\tB\n)\n";
    let implicit_after = "package p\nconst (\n\tA = 60\n\tB\n)\n";
    assert_symbol_drift(
        dir.path(),
        "imp.go",
        implicit_before,
        implicit_after,
        "B",
        false,
    )?;
    Ok(())
}

#[test]
fn semantic_comments_and_directives_are_preserved_while_ordinary_comments_ignored() -> TestResult {
    let dir = tempfile::tempdir()?;

    // Rust doc-comments (///, /** */) invalidate while ordinary comments (//, ////, /**/) stay Valid.
    assert_symbol_drift(
        dir.path(),
        "doc.rs",
        "/// Doc v1\npub fn f() -> i32 { 1 }\n",
        "/// Doc v2\npub fn f() -> i32 { 1 }\n",
        "f",
        false,
    )?;
    assert_symbol_drift(
        dir.path(),
        "block_doc.rs",
        "/** Block doc v1 */\npub fn f() -> i32 { 1 }\n",
        "/** Block doc v2 */\npub fn f() -> i32 { 1 }\n",
        "f",
        false,
    )?;
    assert_symbol_drift(
        dir.path(),
        "ord.rs",
        "pub fn f() -> i32 {\n    // note a\n    //// four slashes\n    /**/ 1\n}\n",
        "pub fn f() -> i32 {\n    // note b\n    //// changed\n    /**/ 1\n}\n",
        "f",
        true,
    )?;
    assert_eq!(
        normalize_symbol_body(SymbolLang::Rust, "/// doc\nfn f() { // hi\n 1 }"),
        "/// doc\nfn f() { 1 }"
    );
    assert_symbol_drift(
        dir.path(),
        "doc_nl.rs",
        "/// note\nfn f() { let mut x = 1; x = 2; }\n",
        "/// note { let mut x = 1; x = 2; }\nfn f() {}\n",
        "f",
        false,
    )?;
    assert_ne!(
        normalize_symbol_body(SymbolLang::Rust, "/// note\n{ x = 2; }"),
        normalize_symbol_body(SymbolLang::Rust, "/// note { x = 2; }")
    );
    Ok(())
}

#[test]
fn go_directives_and_asi_preserved_while_ordinary_comments_ignored() -> TestResult {
    let dir = tempfile::tempdir()?;
    // Go //go: directives invalidate (including across blank lines, comments, and var groups)
    // while ordinary // comments stay Valid.
    assert_symbol_drift(
        dir.path(),
        "embed.go",
        "package p\n//go:embed a.txt\nvar data string\n",
        "package p\n//go:embed b.txt\nvar data string\n",
        "data",
        false,
    )?;
    assert_symbol_drift(
        dir.path(),
        "embed_blank.go",
        "package p\n//go:embed a.txt\n\nvar data string\n",
        "package p\n//go:embed b.txt\n\nvar data string\n",
        "data",
        false,
    )?;
    assert_symbol_drift(
        dir.path(),
        "embed_cmt.go",
        "package p\n//go:embed a.txt\n// data doc.\nvar data string\n",
        "package p\n//go:embed b.txt\n// data doc.\nvar data string\n",
        "data",
        false,
    )?;
    assert_symbol_drift(
        dir.path(),
        "embed_group.go",
        "package p\nvar (\n//go:embed a.txt\nX string\n)\n",
        "package p\nvar (\n//go:embed b.txt\nX string\n)\n",
        "X",
        false,
    )?;
    assert_symbol_drift(
        dir.path(),
        "go_ord.go",
        "package p\nfunc f() int {\n\t// ordinary a\n\treturn 1\n}\n",
        "package p\nfunc f() int {\n\t// ordinary b\n\treturn 1\n}\n",
        "f",
        true,
    )?;

    // Rust #[cfg] attribute change and trailing-comma / Go ASI preservation.
    assert_symbol_drift(
        dir.path(),
        "cfg.rs",
        "#[cfg(unix)]\npub fn f() -> usize { 1 }\n",
        "#[cfg(windows)]\npub fn f() -> usize { 1 }\n",
        "f",
        false,
    )?;
    assert_symbol_drift(
        dir.path(),
        "tup.rs",
        "fn f() { let _ = (1,); }\n",
        "fn f() { let _ = (1); }\n",
        "f",
        false,
    )?;
    assert_symbol_drift(
        dir.path(),
        "asi.go",
        "func f() int {\n\treturn g()\n}\n",
        "func f() int {\n\treturn\n\tg()\n}\n",
        "f",
        false,
    )?;
    assert_symbol_drift(
        dir.path(),
        "asi_cmt.go",
        "func f() int {\n\treturn /* c */ g()\n}\n",
        "func f() int {\n\treturn /*\n*/ g()\n}\n",
        "f",
        false,
    )?;
    Ok(())
}

#[test]
fn go_declaration_directives_are_narrowed_while_body_directives_stay_preserved() -> TestResult {
    let dir = tempfile::tempdir()?;
    // Leading Go //go: directives attach across blank lines except file/tool directives
    // (//go:build, //go:debug, //go:generate, file-level cgo linker directives); directives
    // inside symbol bodies remain preserved.
    assert_symbol_drift(
        dir.path(),
        "go_noinline.go",
        "package p\n//go:noinline\n\nfunc F() int { return 1 }\n",
        "package p\nfunc F() int { return 1 }\n",
        "F",
        false,
    )?;
    assert_symbol_drift(
        dir.path(),
        "go_linkname.go",
        "package p\n//go:linkname F pkg.old\n\nfunc F() int { return 1 }\n",
        "package p\n//go:linkname F pkg.new\n\nfunc F() int { return 1 }\n",
        "F",
        false,
    )?;
    assert_symbol_drift(
        dir.path(),
        "go_generate.go",
        "package p\nfunc F() int { return 1 }\n",
        "package p\n//go:generate go run gen.go\nfunc F() int { return 1 }\n",
        "F",
        true,
    )?;
    assert_symbol_drift(
        dir.path(),
        "go_cgo.go",
        "package p\n//go:cgo_import_dynamic libc_open open \"libc.so\"\nfunc F() int { return 1 }\n",
        "package p\n//go:cgo_import_dynamic libc_open open2 \"libc.so\"\nfunc F() int { return 1 }\n",
        "F",
        true,
    )?;
    // Fail-safe boundary check: unknown/custom/non-denylisted directives attach and invalidate,
    // while exact file/tool directives do not attach.
    assert_symbol_drift(
        dir.path(),
        "go_denylist_boundary.go",
        "package p\n//go:generatefoo\nfunc F() int { return 1 }\n",
        "package p\n//go:generatebar\nfunc F() int { return 1 }\n",
        "F",
        false,
    )?;
    assert_symbol_drift(
        dir.path(),
        "go_debug.go",
        "package p\n//go:debug httpmuxgo121=0\nfunc F() int { return 1 }\n",
        "package p\n//go:debug httpmuxgo121=1\nfunc F() int { return 1 }\n",
        "F",
        true,
    )?;
    assert_symbol_drift(
        dir.path(),
        "go_body_dir.go",
        "package p\nfunc F() int {\n\t//go:generate a\n\treturn 1\n}\n",
        "package p\nfunc F() int {\n\t//go:generate b\n\treturn 1\n}\n",
        "F",
        false,
    )?;
    assert_eq!(
        normalize_symbol_body(SymbolLang::Go, "func F() {\n\t//go:generate a\n}"),
        "func F() {\n//go:generate a\n}"
    );
    Ok(())
}

#[test]
fn go_mixed_directives_and_added_compiler_pragmas() -> TestResult {
    let dir = tempfile::tempdir()?;
    // Mixed leading directives in both orderings ignore excluded directives.
    assert_symbol_drift(
        dir.path(),
        "go_mix_allow_first.go",
        "package p\n//go:noinline\n//go:generate go run old.go\nfunc F() int { return 1 }\n",
        "package p\n//go:noinline\n//go:generate go run new.go\nfunc F() int { return 1 }\n",
        "F",
        true,
    )?;
    assert_symbol_drift(
        dir.path(),
        "go_mix_excl_first.go",
        "package p\n//go:generate go run old.go\n//go:noinline\nfunc F() int { return 1 }\n",
        "package p\n//go:generate go run new.go\n//go:noinline\nfunc F() int { return 1 }\n",
        "F",
        true,
    )?;
    // Fail-safe compiler pragmas, //go:build/debug exclusion, mixed orderings, tab args, CRLF.
    for (name, directive) in [
        ("go_nocheckptr.go", "//go:nocheckptr"),
        ("go_uintptrkeepalive.go", "//go:uintptrkeepalive"),
        ("go_registerparams.go", "//go:registerparams"),
        ("go_nointerface.go", "//go:nointerface"),
        ("go_linknamestd.go", "//go:linknamestd F pkg.f"),
        ("go_cgo_unsafe_args.go", "//go:cgo_unsafe_args"),
    ] {
        assert_symbol_drift(
            dir.path(),
            name,
            &format!("package p\n{directive}\nfunc F() int {{ return 1 }}\n"),
            "package p\nfunc F() int { return 1 }\n",
            "F",
            false,
        )?;
    }
    assert_symbol_drift(
        dir.path(),
        "go_mix_debug.go",
        "package p\n//go:noinline\n//go:debug gctrace=0\nfunc F() int { return 1 }\n",
        "package p\n//go:noinline\n//go:debug gctrace=1\nfunc F() int { return 1 }\n",
        "F",
        true,
    )?;
    assert_symbol_drift(
        dir.path(),
        "go_build.go",
        "package p\n//go:build linux\nfunc F() int { return 1 }\n",
        "package p\n//go:build darwin\nfunc F() int { return 1 }\n",
        "F",
        true,
    )?;
    assert_symbol_drift(
        dir.path(),
        "go_tab_crlf.go",
        "package p\r\n//go:embed\ta.txt\r\n\r\nvar data string\r\n",
        "package p\r\n//go:embed\tb.txt\r\n\r\nvar data string\r\n",
        "data",
        false,
    )?;
    // Grouped var (...) block preserves leading declaration directives and ignores file/tool ones.
    assert_symbol_drift(
        dir.path(),
        "go_group_linkname.go",
        "package p\n//go:linkname F example.com/q.Old\nvar (\n    F int\n)\n",
        "package p\n//go:linkname F example.com/q.New\nvar (\n    F int\n)\n",
        "F",
        false,
    )?;
    assert_symbol_drift(
        dir.path(),
        "go_group_generate.go",
        "package p\n//go:generate go run old.go\nvar (\n    F int\n)\n",
        "package p\n//go:generate go run new.go\nvar (\n    F int\n)\n",
        "F",
        true,
    )?;
    assert_symbol_drift(
        dir.path(),
        "go_group_mixed.go",
        "package p\n//go:linkname F example.com/q.Old\n//go:generate go run old.go\nvar (\n    F int\n)\n",
        "package p\n//go:linkname F example.com/q.Old\n//go:generate go run new.go\nvar (\n    F int\n)\n",
        "F",
        true,
    )?;
    Ok(())
}

#[test]
fn go_large_directive_group_scales_linearly_and_isolates_linkname_targets() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut members = String::new();
    for i in 0..2000 {
        let _ = writeln!(members, "    V{i} int");
    }
    let targeted_before = format!(
        "package p\n//go:linkname V0 example.com/q.Old\n//go:linkname V1999 example.com/q.Other\nvar (\n{members})\n"
    );
    assert!(targeted_before.len() > 20_000);
    assert_eq!(list_symbols("big_link.go", &targeted_before)?.len(), 2000);

    let link_changed = targeted_before.replace("q.Old", "q.New");
    assert_symbol_drift(
        dir.path(),
        "big_link_v0.go",
        &targeted_before,
        &link_changed,
        "V0",
        false,
    )?;
    assert_symbol_drift(
        dir.path(),
        "big_link_v1.go",
        &targeted_before,
        &link_changed,
        "V1",
        true,
    )?;
    assert_symbol_drift(
        dir.path(),
        "big_link_v1999.go",
        &targeted_before,
        &link_changed,
        "V1999",
        true,
    )?;
    let v1_changed = targeted_before.replace("    V1 int", "    V1 string");
    assert_symbol_drift(
        dir.path(),
        "big_link_v0_iso.go",
        &targeted_before,
        &v1_changed,
        "V0",
        true,
    )?;

    let shared_before = format!("package p\n//go:notinheap\nvar (\n{members})\n");
    let shared_after = format!("package p\n//go:notinheap updated\nvar (\n{members})\n");
    assert_eq!(list_symbols("big_shared.go", &shared_before)?.len(), 2000);
    assert_symbol_drift(
        dir.path(),
        "big_shared_v0.go",
        &shared_before,
        &shared_after,
        "V0",
        false,
    )?;
    assert_symbol_drift(
        dir.path(),
        "big_shared_v1999.go",
        &shared_before,
        &shared_after,
        "V1999",
        false,
    )?;
    Ok(())
}

#[test]
fn go_file_wide_linkname_and_shared_directive_flood() -> TestResult {
    let dir = tempfile::tempdir()?;
    // File-wide //go:linkname targeting: sibling inside var (, Unicode NBSP, pointer receiver,
    // and combined group + linkname + member directives.
    let sib_before =
        "package p\n//go:linkname A q.A\nvar (\n    //go:linkname B q.Old\n    A int\n    B int\n)\n";
    let edited_second_link = sib_before.replace("q.Old", "q.New");
    let edited_first_link = sib_before.replace("q.A", "q.A2");
    assert_symbol_drift(
        dir.path(),
        "sib_b.go",
        sib_before,
        &edited_second_link,
        "B",
        false,
    )?;
    assert_symbol_drift(
        dir.path(),
        "sib_a_ok.go",
        sib_before,
        &edited_second_link,
        "A",
        true,
    )?;
    assert_symbol_drift(
        dir.path(),
        "sib_a.go",
        sib_before,
        &edited_first_link,
        "A",
        false,
    )?;
    assert_symbol_drift(
        dir.path(),
        "sib_b_ok.go",
        sib_before,
        &edited_first_link,
        "B",
        true,
    )?;

    let nbsp_before = "package p\n//go:linkname B\u{00A0}q.Old\nvar (\n    A int\n    B int\n)\n";
    let nbsp_after = nbsp_before.replace("q.Old", "q.New");
    assert_symbol_drift(
        dir.path(),
        "nbsp_b.go",
        nbsp_before,
        &nbsp_after,
        "B",
        false,
    )?;
    assert_symbol_drift(dir.path(), "nbsp_a.go", nbsp_before, &nbsp_after, "A", true)?;

    let recv_before = "package p\ntype Srv struct{}\n//go:linkname (*Srv).Handle q.Old\nfunc (s *Srv) Handle() int { return 1 }\n";
    assert_symbol_drift(
        dir.path(),
        "recv_link.go",
        recv_before,
        &recv_before.replace("q.Old", "q.New"),
        "Srv.Handle",
        false,
    )?;

    let combo_before = "package p\n//go:notinheap\n//go:linkname F q.Old\nvar (\n    //go:embed a.txt\n    F string\n)\n";
    assert_symbol_drift(
        dir.path(),
        "combo_shared.go",
        combo_before,
        &combo_before.replace("notinheap", "notinheap2"),
        "F",
        false,
    )?;
    assert_symbol_drift(
        dir.path(),
        "combo_link.go",
        combo_before,
        &combo_before.replace("q.Old", "q.New"),
        "F",
        false,
    )?;
    assert_symbol_drift(
        dir.path(),
        "combo_embed.go",
        combo_before,
        &combo_before.replace("a.txt", "b.txt"),
        "F",
        false,
    )?;

    // 2,000 shared directives x 2,000 var specs must stay linear (zero ParseLimitExceeded).
    let mut members = String::new();
    for i in 0..2000 {
        let _ = writeln!(members, "    V{i} int");
    }
    let shared_flood = format!("package p\n{}var (\n{members})\n", "//go:x\n".repeat(2000));
    assert_eq!(extract_symbol("flood.go", &shared_flood, "V0")?.name, "V0");
    assert_eq!(list_symbols("flood.go", &shared_flood)?.len(), 2000);
    Ok(())
}

#[test]
fn go_foreign_linkname_embedded_dedup_and_trailing_linkname_reverify() -> TestResult {
    let dir = tempfile::tempdir()?;
    // Sibling linkname inside pending_start does not invalidate A when edited.
    let pending_before =
        "package p\n//go:noinline\n//go:linkname B q.Old\nfunc A() {}\nvar B int\n";
    let pending_link_edited = pending_before.replace("q.Old", "q.New");
    assert_symbol_drift(
        dir.path(),
        "pend_a_ok.go",
        pending_before,
        &pending_link_edited,
        "A",
        true,
    )?;
    assert_symbol_drift(
        dir.path(),
        "pend_b_drift.go",
        pending_before,
        &pending_link_edited,
        "B",
        false,
    )?;
    assert_symbol_drift(
        dir.path(),
        "pend_a_noinline.go",
        pending_before,
        &pending_before.replace("//go:noinline\n", ""),
        "A",
        false,
    )?;

    // Embedded linkname inside raw_body is not duplicated.
    let embedded = "package p\n//go:noinline\n//go:linkname F q.Old\nfunc F() {}\n";
    let emb_sym = extract_symbol("emb.go", embedded, "F")?;
    assert_eq!(emb_sym.raw_body.matches("//go:linkname F q.Old").count(), 1);

    // iota const block with foreign leading linkname targeting C lets consecutive eligible
    // members A and B reuse last_hashes while C keeps its distinct normalized_sha256.
    let iota_src =
        "package p\n//go:noinline\n//go:linkname C q.Old\nconst (\n    A = iota\n    B\n    C\n)\n";
    let iota_syms = list_symbols("iota_link.go", iota_src)?;
    assert_eq!(iota_syms.len(), 3);
    assert_eq!(
        iota_syms[0].normalized_sha256, iota_syms[1].normalized_sha256,
        "iota A and B should share normalized hash when linkname targets only C"
    );
    assert_ne!(
        iota_syms[0].normalized_sha256, iota_syms[2].normalized_sha256,
        "iota A and C must not share normalized hash when linkname targets C"
    );
    Ok(())
}

#[test]
fn v020_go_anchor_with_leading_generate_stays_valid_when_file_unchanged() -> TestResult {
    let dir = tempfile::tempdir()?;
    let before = "package p\n//go:generate go run gen.go\nfunc F() {}\n";
    let legacy_sha = "217f2662c5c39dfe5b161c04a156e75777278490d90eaeb8e7219e90adb34ccc";
    let file_hash = sha256_normalized(before);
    let file_path = dir.path().join("gen.go");
    fs::write(&file_path, before)?;

    let valid_note = build_sample_note(
        SourceKind::Code,
        "gen.go",
        &file_hash,
        Vec::new(),
        Some(SymbolRef {
            name: "F".to_owned(),
            sha256: legacy_sha.to_owned(),
            normalized_sha256: legacy_sha.to_owned(),
        }),
        Label::Why,
    )?;
    assert_eq!(check_at(dir.path(), &valid_note)?, Verdict::Valid);

    // Tampered hashes (both, raw-only, or normalized-only) on an unchanged file fail closed.
    let zero = "0".repeat(64);
    for (raw, norm) in [
        (zero.as_str(), zero.as_str()),
        (zero.as_str(), legacy_sha),
        (legacy_sha, zero.as_str()),
    ] {
        let tampered_note = build_sample_note(
            SourceKind::Code,
            "gen.go",
            &file_hash,
            Vec::new(),
            Some(SymbolRef {
                name: "F".to_owned(),
                sha256: raw.to_owned(),
                normalized_sha256: norm.to_owned(),
            }),
            Label::Why,
        )?;
        assert!(
            matches!(
                check_at(dir.path(), &tampered_note)?,
                Verdict::PointersOnly { .. }
            ),
            "expected PointersOnly for raw={raw} norm={norm}"
        );
    }

    // An unrelated edit changes file_sha256 so the legacy fallback does not trigger.
    fs::write(&file_path, format!("{before}\nfunc Other() {{}}\n"))?;
    assert!(matches!(
        check_at(dir.path(), &valid_note)?,
        Verdict::PointersOnly { .. }
    ));

    // Editing the function invalidates the v0.2.0 anchor.
    fs::write(
        &file_path,
        "package p\n//go:generate go run gen.go\nfunc F() { _ = 1 }\n",
    )?;
    assert!(matches!(
        check_at(dir.path(), &valid_note)?,
        Verdict::PointersOnly { .. }
    ));
    Ok(())
}

#[test]
fn go_trailing_linkname_reverify_visibility() -> TestResult {
    // Nearby and distant trailing //go:linkname directives stay visible via reverify.
    let repo = tempfile::tempdir()?;
    let data = tempfile::tempdir()?;
    init_git_repo(repo.path())?;
    let go_file = repo.path().join("src/f.go");
    fs::create_dir_all(repo.path().join("src"))?;
    run_ok(&["init"], data.path(), repo.path())?;

    let near_before = "package p\nfunc F() int { return 1 }\n//go:linkname F q.Old\n";
    let near_after = near_before.replace("q.Old", "q.New");
    fs::write(&go_file, near_before)?;
    let near_id = extract_saved_id(&run_ok(
        &[
            "keep",
            "--label",
            "why",
            "--source",
            "code:src/f.go",
            "--symbol",
            "F",
            "--body",
            "nearby trailing linkname",
            "--today",
            "2026-12-30",
        ],
        data.path(),
        repo.path(),
    )?)?;
    fs::write(&go_file, near_after)?;
    let near_rev: serde_json::Value = serde_json::from_str(&run_ok(
        &[
            "reverify",
            "--format",
            "json",
            "--today",
            "2026-12-30",
            &near_id,
        ],
        data.path(),
        repo.path(),
    )?)?;
    assert_eq!(near_rev["command_ready"], true, "near_rev={near_rev}");
    assert!(
        near_rev["sources"][0]["current_snippet"]["text"]
            .as_str()
            .unwrap_or_default()
            .contains("//go:linkname F q.New"),
        "near_rev={near_rev}"
    );

    let gap = "\n".repeat(26);
    let far_before =
        format!("package p\nfunc F() int {{ return 1 }}{gap}\n//go:linkname F q.Old\n");
    let far_after = far_before.replace("q.Old", "q.New");
    fs::write(&go_file, &far_before)?;
    let far_id = extract_saved_id(&run_ok(
        &[
            "keep",
            "--label",
            "why",
            "--source",
            "code:src/f.go",
            "--symbol",
            "F",
            "--body",
            "distant trailing linkname",
            "--today",
            "2026-12-30",
        ],
        data.path(),
        repo.path(),
    )?)?;
    fs::write(&go_file, &far_after)?;
    let far_rev: serde_json::Value = serde_json::from_str(&run_ok(
        &[
            "reverify",
            "--format",
            "json",
            "--today",
            "2026-12-30",
            &far_id,
        ],
        data.path(),
        repo.path(),
    )?)?;
    assert_eq!(far_rev["command_ready"], true, "far_rev={far_rev}");
    assert_eq!(
        far_rev["sources"][0]["snippet_notice"],
        "showing first 20 lines of symbol (lines 2-29); inspect full symbol if the edit is below line 21"
    );
    Ok(())
}

#[test]
fn rust_macro_rules_bodies_are_skipped_without_leaking_attrs_or_swallowing_items() -> TestResult {
    let dir = tempfile::tempdir()?;
    let src = r"#[macro_export]
macro_rules! make_impl {
    ($($desc:tt)+) => {
        impl <$($desc)+ {
            fn inside_macro() {}
        }
    };
}
macro_rules! paren_m ( () => { fn hidden_paren() {} } );
macro_rules! bracket_m [ () => { fn hidden_bracket() {} } ];
macro_rules! { fn hidden_anon() {} }
pub fn after_macro() -> u32 { 7 }
";
    let after = extract_symbol("m.rs", src, "after_macro")?;
    assert_eq!(after.qualified_name, "after_macro");
    assert_eq!(after.raw_body, "pub fn after_macro() -> u32 { 7 }");
    assert!(!after.raw_body.contains("macro_export"));
    for hidden in [
        "inside_macro",
        "hidden_paren",
        "hidden_bracket",
        "hidden_anon",
    ] {
        assert!(matches!(
            extract_symbol("m.rs", src, hidden),
            Err(SymbolError::NotFound(_))
        ));
    }
    let edited = src.replace("inside_macro()", "changed_macro()");
    assert_symbol_drift(
        dir.path(),
        "macro_drift.rs",
        src,
        &edited,
        "after_macro",
        true,
    )?;
    for edge in [
        "macro_rules!",
        "macro_rules! name_only",
        "macro_rules! unclosed {",
        "mod inner { macro_rules! }",
    ] {
        assert!(matches!(
            extract_symbol("edge.rs", edge, "after_macro"),
            Err(SymbolError::NotFound(_))
        ));
    }
    Ok(())
}

#[test]
fn rust_macro_rules_unicode_raw_and_nested_scopes() -> TestResult {
    // Unicode and raw macro names skip cleanly without leaking ghosts or swallowing items.
    for (file, src) in [
        (
            "uni.rs",
            "macro_rules! café { () => { fn ghost() {} }; }\npub fn after() {}\n",
        ),
        (
            "raw.rs",
            "macro_rules! r#match { () => { fn ghost() {} }; }\npub fn after() {}\n",
        ),
        (
            "raw_uni.rs",
            "macro_rules! r#café { () => { fn ghost() {} }; }\npub fn after() {}\n",
        ),
        (
            "raw_uni_start.rs",
            "macro_rules! r#α { () => { fn ghost() {} }; }\npub fn after() {}\n",
        ),
        (
            "mid_dot.rs",
            "macro_rules! a·b { () => { fn ghost() {} }; }\npub fn after() {}\n",
        ),
        (
            "combining.rs",
            "macro_rules! e\u{0301} { () => { fn ghost() {} }; }\npub fn after() {}\n",
        ),
        (
            "raw_mid_dot.rs",
            "macro_rules! r#a·b { () => { fn ghost() {} }; }\npub fn after() {}\n",
        ),
        (
            "raw_combining.rs",
            "macro_rules! r#e\u{0301} { () => { fn ghost() {} }; }\npub fn after() {}\n",
        ),
        (
            "pat_ws_ls.rs",
            "macro_rules! m\u{2028}{ () => { fn ghost() {} }; }\npub fn after() {}\n",
        ),
        (
            "pat_ws_lrm.rs",
            "macro_rules!\u{200E} m { () => { fn ghost() {} }; }\npub fn after() {}\n",
        ),
        ("malformed.rs", "macro_rules! fn after() {}\n"),
    ] {
        assert_eq!(
            extract_symbol(file, src, "after")?.qualified_name,
            "after",
            "file={file}"
        );
        assert!(
            matches!(
                extract_symbol(file, src, "ghost"),
                Err(SymbolError::NotFound(_))
            ),
            "file={file}"
        );
    }

    // Nested mod/impl macro_rules!, leading doc comment, and ordinary macro_rules identifiers.
    let nested = "/// macro doc\nmacro_rules! top { () => { fn ghost() {} }; }\nmod m {\n    macro_rules! in_mod { () => { fn ghost_mod() {} }; }\n    pub struct S;\n    impl S {\n        macro_rules! in_impl { () => { fn ghost_impl() {} }; }\n        pub fn method(&self) -> u32 { 1 }\n    }\n}\npub fn macro_rules() -> u32 {\n    let macro_rules = 1;\n    macro_rules\n}\n";
    let mr_sym = extract_symbol("nested.rs", nested, "macro_rules")?;
    assert_eq!(mr_sym.qualified_name, "macro_rules");
    assert!(!mr_sym.raw_body.contains("macro doc"));
    assert_eq!(
        extract_symbol("nested.rs", nested, "m::S::method")?.qualified_name,
        "m::S::method"
    );
    for hidden in ["ghost", "ghost_mod", "ghost_impl"] {
        assert!(matches!(
            extract_symbol("nested.rs", nested, hidden),
            Err(SymbolError::NotFound(_))
        ));
    }
    Ok(())
}

#[test]
fn reverify_long_symbol_emits_truncation_notice_and_preserves_secret_priority() -> TestResult {
    let repo = tempfile::tempdir()?;
    let data = tempfile::tempdir()?;
    init_git_repo(repo.path())?;
    let lib_rs = repo.path().join("src/lib.rs");
    fs::create_dir_all(repo.path().join("src"))?;

    let mut body_lines = Vec::new();
    for i in 0..26 {
        body_lines.push(format!("    let _v{i} = {i};"));
    }
    let render_file = |last_line: &str| {
        format!(
            "pub fn pad_a() {{}}\npub fn pad_b() {{}}\npub fn long_fn() -> i32 {{\n{}\n{last_line}\n}}\n",
            body_lines.join("\n")
        )
    };
    fs::write(&lib_rs, render_file("    0"))?;
    run_ok(&["init"], data.path(), repo.path())?;
    let id = extract_saved_id(&run_ok(
        &[
            "keep",
            "--label",
            "why",
            "--source",
            "code:src/lib.rs",
            "--symbol",
            "long_fn",
            "--body",
            "long function returns 0",
            "--today",
            "2026-12-30",
        ],
        data.path(),
        repo.path(),
    )?)?;

    // Edit below line 22 (the 20th line of long_fn on lines 3-31).
    fs::write(&lib_rs, render_file("    1"))?;
    let rev_json: serde_json::Value = serde_json::from_str(&run_ok(
        &["reverify", "--format", "json", "--today", "2026-12-30", &id],
        data.path(),
        repo.path(),
    )?)?;
    assert_eq!(rev_json["command_ready"], true, "rev={rev_json}");
    assert_eq!(rev_json["sources"][0]["current_snippet"]["start_line"], 3);
    assert_eq!(rev_json["sources"][0]["current_snippet"]["end_line"], 22);
    let expected_notice =
        "showing first 20 lines of symbol (lines 3-31); inspect full symbol if the edit is below line 22";
    assert_eq!(rev_json["sources"][0]["snippet_notice"], expected_notice);
    let plain = run_ok(
        &["reverify", "--today", "2026-12-30", &id],
        data.path(),
        repo.path(),
    )?;
    assert!(
        plain.contains(&format!("Snippet notice: {expected_notice}")),
        "plain={plain}"
    );

    // Secret below the 20-line window keeps the secret notice and hides the snippet.
    let secret = ["gh", "p_", "a1b2c3d4e5f6g7h8i9j0k1l2"].concat();
    let secret_line = format!("    let _tok = \"{secret}\"; 1");
    fs::write(&lib_rs, render_file(&secret_line))?;
    let out = run_cli(
        &["reverify", "--format", "json", "--today", "2026-12-30", &id],
        data.path(),
        repo.path(),
    )?;
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout)?;
    let stderr = String::from_utf8(out.stderr)?;
    assert!(!stdout.contains(&secret) && !stderr.contains(&secret));
    let secret_json: serde_json::Value = serde_json::from_str(&stdout)?;
    assert_eq!(secret_json["command_ready"], false, "secret={secret_json}");
    assert!(secret_json["sources"][0]["current_snippet"].is_null());
    let notice = secret_json["sources"][0]["snippet_notice"]
        .as_str()
        .unwrap_or_default();
    assert!(notice.contains("secret detected"), "notice={notice}");
    assert!(
        !notice.contains("showing first 20 lines"),
        "notice={notice}"
    );
    Ok(())
}

fn keep_and_reverify_symbol(
    data: &Path,
    repo: &Path,
    file: &Path,
    symbol: &str,
    before: &str,
    after: &str,
) -> Result<serde_json::Value, Box<dyn Error>> {
    fs::write(file, before)?;
    let id = extract_saved_id(&run_ok(
        &[
            "keep",
            "--label",
            "why",
            "--source",
            "code:src/lib.rs",
            "--symbol",
            symbol,
            "--body",
            "byte-cap truncation check",
            "--today",
            "2026-12-30",
        ],
        data,
        repo,
    )?)?;
    fs::write(file, after)?;
    Ok(serde_json::from_str(&run_ok(
        &["reverify", "--format", "json", "--today", "2026-12-30", &id],
        data,
        repo,
    )?)?)
}

#[test]
fn reverify_byte_capped_symbol_snippets_emit_accurate_truncation_notices() -> TestResult {
    let repo = tempfile::tempdir()?;
    let data = tempfile::tempdir()?;
    init_git_repo(repo.path())?;
    let lib_rs = repo.path().join("src/lib.rs");
    fs::create_dir_all(repo.path().join("src"))?;
    run_ok(&["init"], data.path(), repo.path())?;

    // Case A: 15-line symbol exceeding 1,600 bytes stops cleanly on a line boundary.
    let wide = "x".repeat(140);
    let render_15 = |ret: &str| {
        let mut lines = vec!["pub fn wide_15() -> i32 {".to_owned()];
        for i in 0..12 {
            lines.push(format!("    let _w{i} = \"{wide}\";"));
        }
        lines.push(format!("    {ret}\n}}"));
        format!("{}\n", lines.join("\n"))
    };
    let rev_15 = keep_and_reverify_symbol(
        data.path(),
        repo.path(),
        &lib_rs,
        "wide_15",
        &render_15("0"),
        &render_15("1"),
    )?;
    assert_eq!(rev_15["command_ready"], true, "rev_15={rev_15}");
    assert_eq!(rev_15["sources"][0]["current_snippet"]["end_line"], 10);
    assert_eq!(
        rev_15["sources"][0]["snippet_notice"]
            .as_str()
            .unwrap_or_default(),
        "showing first 10 lines of symbol (lines 1-15; byte cap 1600 bytes); inspect full symbol if the edit is below line 10"
    );

    // Case B: >20-line symbol whose first line alone exceeds 1,600 bytes reports partial-line truncation.
    let huge_first = "y".repeat(1700);
    let render_huge_line = |ret: &str| {
        let mut lines = vec![format!("pub fn huge_first() -> i32 {{ // {huge_first}")];
        for i in 0..21 {
            lines.push(format!("    let _h{i} = {i};"));
        }
        lines.push(format!("    {ret}\n}}"));
        format!("{}\n", lines.join("\n"))
    };
    let rev_huge = keep_and_reverify_symbol(
        data.path(),
        repo.path(),
        &lib_rs,
        "huge_first",
        &render_huge_line("0"),
        &render_huge_line("1"),
    )?;
    assert_eq!(rev_huge["command_ready"], true, "rev_huge={rev_huge}");
    let notice_huge = rev_huge["sources"][0]["snippet_notice"]
        .as_str()
        .unwrap_or_default();
    assert_eq!(
        notice_huge,
        "showing truncated prefix of line 1 (byte cap 1600 bytes) of symbol (lines 1-24); inspect full symbol for remaining text"
    );
    assert!(
        !notice_huge.contains("first 1 line"),
        "notice={notice_huge}"
    );
    Ok(())
}

#[test]
fn reverify_byte_cap_exact_single_line_and_utf8_boundaries() -> TestResult {
    let repo = tempfile::tempdir()?;
    let data = tempfile::tempdir()?;
    init_git_repo(repo.path())?;
    let lib_rs = repo.path().join("src/lib.rs");
    fs::create_dir_all(repo.path().join("src"))?;
    run_ok(&["init"], data.path(), repo.path())?;

    // Exact 1,600-byte single-line symbol emits no truncation notice.
    let exact_prefix = "pub fn exact_1600() -> i32 { 0 } // ";
    let exact_pad = "z".repeat(1600 - exact_prefix.len());
    let exact_before = format!("{exact_prefix}{exact_pad}\n");
    let exact_after = exact_before.replace("0 }", "1 }");
    assert_eq!(exact_before.trim_end().len(), 1600);
    let rev_exact = keep_and_reverify_symbol(
        data.path(),
        repo.path(),
        &lib_rs,
        "exact_1600",
        &exact_before,
        &exact_after,
    )?;
    assert_eq!(rev_exact["command_ready"], true, "rev_exact={rev_exact}");
    assert_eq!(
        rev_exact["sources"][0]["current_snippet"]["text"]
            .as_str()
            .unwrap_or_default()
            .len(),
        1600
    );
    assert!(
        rev_exact["sources"][0]["snippet_notice"].is_null(),
        "rev_exact={rev_exact}"
    );

    // Single-line >1,600-byte symbol omits "(lines ...)" from the prefix notice.
    let one_before = format!(
        "pub fn one_line_long() -> i32 {{ 0 }} // {}\n",
        "w".repeat(1620)
    );
    let one_after = one_before.replace("0 }", "1 }");
    let rev_one = keep_and_reverify_symbol(
        data.path(),
        repo.path(),
        &lib_rs,
        "one_line_long",
        &one_before,
        &one_after,
    )?;
    assert_eq!(rev_one["command_ready"], true, "rev_one={rev_one}");
    assert_eq!(
        rev_one["sources"][0]["current_snippet"]["text"]
            .as_str()
            .unwrap_or_default()
            .len(),
        1600
    );
    assert_eq!(
        rev_one["sources"][0]["snippet_notice"],
        "showing truncated prefix of line 1 (byte cap 1600 bytes) of symbol; inspect full symbol for remaining text"
    );

    // Multibyte UTF-8 line >1,600 bytes (odd prefix places byte 1,600 mid-codepoint).
    let utf8_before = format!("pub fn utf8_long() -> i32 {{ 0 }} // {}\n", "é".repeat(820));
    let utf8_after = utf8_before.replace("0 }", "1 }");
    let rev_utf8 = keep_and_reverify_symbol(
        data.path(),
        repo.path(),
        &lib_rs,
        "utf8_long",
        &utf8_before,
        &utf8_after,
    )?;
    assert_eq!(rev_utf8["command_ready"], true, "rev_utf8={rev_utf8}");
    let utf8_text = rev_utf8["sources"][0]["current_snippet"]["text"]
        .as_str()
        .unwrap_or_default();
    assert_eq!(utf8_text.len(), 1599);
    assert!(utf8_text.ends_with('é'));
    assert_eq!(
        rev_utf8["sources"][0]["snippet_notice"],
        "showing truncated prefix of line 1 (byte cap 1600 bytes) of symbol; inspect full symbol for remaining text"
    );
    Ok(())
}

#[test]
fn exact_matching_script_warning_and_sha256_fast_path() -> TestResult {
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

    let dir = tempfile::tempdir()?;
    let script_before =
        "package main\nfunc keep() int { return 1 }\nfunc other() int { return 2 }\n";
    fs::write(dir.path().join("job.go"), script_before)?;
    let script_note = build_sample_note(
        SourceKind::Script,
        "job.go",
        &sha256_normalized(script_before),
        Vec::new(),
        Some(symbol_ref_from("job.go", script_before, "keep")?),
        Label::How,
    )?;
    fs::write(
        dir.path().join("job.go"),
        "package main\nfunc keep() int { return 1 }\nfunc other() int { return 3 }\n",
    )?;
    assert_eq!(
        check_at(dir.path(), &script_note)?,
        Verdict::FileChangedSince {
            warnings: vec!["script changed since".to_owned()],
        }
    );

    // Raw sha256 fast path still validates when normalized_sha256 is untouched.
    let rs_src = "pub fn fast() -> i32 { 7 }\n";
    fs::write(dir.path().join("fast.rs"), rs_src)?;
    let mut fast_ref = symbol_ref_from("fast.rs", rs_src, "fast")?;
    fast_ref.normalized_sha256 = "0".repeat(64);
    let fast_note = build_sample_note(
        SourceKind::Code,
        "fast.rs",
        &sha256_normalized(rs_src),
        Vec::new(),
        Some(fast_ref),
        Label::Why,
    )?;
    assert_eq!(check_at(dir.path(), &fast_note)?, Verdict::Valid);
    Ok(())
}

#[test]
fn b4_depth_huge_names_and_adversarial_linear_budget() -> TestResult {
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

    // 256 KB adversarial Rust and Go files with huge names complete quickly and cap names at 128 bytes.
    let huge_name = "a".repeat(256 * 1024);
    let huge_rs = format!("pub mod {huge_name} {{ pub fn inside() {{}} }}\npub fn ok() {{}}\n");
    let start_rs = Instant::now();
    let rs_syms = list_symbols("huge.rs", &huge_rs)?;
    assert!(start_rs.elapsed().as_secs_f64() < 1.0);
    assert!(rs_syms.iter().all(|s| s.qualified_name.len() <= 128));
    assert_eq!(extract_symbol("huge.rs", &huge_rs, "ok")?.name, "ok");
    assert!(matches!(
        extract_symbol("huge.rs", &huge_rs, "inside"),
        Err(SymbolError::NotFound(_))
    ));

    let huge_go = format!("package p\nfunc (r *{huge_name}) Handle() {{}}\nfunc ok() {{}}\n");
    let start_go = Instant::now();
    let go_syms = list_symbols("huge.go", &huge_go)?;
    assert!(start_go.elapsed().as_secs_f64() < 1.0);
    assert!(go_syms.iter().all(|s| s.qualified_name.len() <= 128));
    assert_eq!(extract_symbol("huge.go", &huge_go, "ok")?.name, "ok");

    // 256 KB repeated unclosed angle brackets / generic noise completes quickly.
    let adv_rs = format!("{}pub fn tail() {{}}", "fn g<".repeat(50_000));
    let start_adv = Instant::now();
    let _ = extract_symbol("adv.rs", &adv_rs, "tail");
    assert!(start_adv.elapsed().as_secs_f64() < 1.0);

    // B1: 256 KB repeated "pub " ending in `;` completes in well under 1 s (no O(N^2)).
    let pub_flood = format!("{};", "pub ".repeat(64 * 1024));
    let start_pub = Instant::now();
    assert!(matches!(
        extract_symbol("pub_flood.rs", &pub_flood, "x"),
        Err(SymbolError::NotFound(_))
    ));
    assert!(start_pub.elapsed().as_secs_f64() < 1.0);

    // Safety cleanup: > 2,000,000 tokens fails closed before huge token-vec allocation.
    let token_flood = ";".repeat(2_000_001);
    assert!(matches!(
        extract_symbol("tok_flood.rs", &token_flood, "x"),
        Err(SymbolError::ParseLimitExceeded(_))
    ));

    // Safety cleanup: ambiguity error caps candidates at 16 with "(+N more)".
    let mut many_impls = String::new();
    for i in 0..25 {
        let _ = writeln!(many_impls, "impl T{i} {{ fn dup() {{}} }}");
    }
    match extract_symbol("amb.rs", &many_impls, "dup") {
        Err(SymbolError::Ambiguous { candidates, .. }) => {
            assert_eq!(candidates.len(), 17);
            assert_eq!(candidates.last().map(String::as_str), Some("... (+9 more)"));
        }
        other => return Err(format!("expected capped Ambiguous error, got {other:?}").into()),
    }
    Ok(())
}

#[test]
fn b4_const_generics_and_b5_safe_const_extern_qualifiers() -> TestResult {
    let dir = tempfile::tempdir()?;
    // B4: const-generic `{ ... }` blocks containing `<<` or `>` do not corrupt angle tracking.
    assert_symbol_drift(
        dir.path(),
        "shift.rs",
        "fn f(a: i32, b: i32) -> Buf<{ 1 << 4 }> { if a > 0 && b > 0 { return Buf(0); } Buf(1) }\n",
        "fn f(a: i32, b: i32) -> Buf<{ 1 << 4 }> { if a > 0 && b > 0 { return Buf(0); } Buf(2) }\n",
        "f",
        false,
    )?;
    assert_symbol_drift(
        dir.path(),
        "cmp.rs",
        "fn f() -> Buf<{ if 2 > 1 { 4 } else { 8 } }> { Buf(1) }\n",
        "fn f() -> Buf<{ if 2 > 1 { 4 } else { 8 } }> { Buf(2) }\n",
        "f",
        false,
    )?;
    // B5: `unsafe extern "C" { #[link_name = "abs"] pub safe fn f(...); }` and `pub const extern "C" fn`.
    assert_symbol_drift(
        dir.path(),
        "ext.rs",
        "unsafe extern \"C\" { #[link_name = \"abs\"] pub safe fn f(x: i32) -> i32; }\n",
        "unsafe extern \"C\" { #[link_name = \"toascii\"] pub safe fn f(x: i32) -> i32; }\n",
        "f",
        false,
    )?;
    assert_eq!(
        extract_symbol("cext.rs", "pub const extern \"C\" fn foo() {}\n", "foo")?.qualified_name,
        "foo"
    );
    Ok(())
}

#[test]
fn b4_deep_and_huge_name_sources_exit_zero_in_show_pr_check_and_hooks() -> TestResult {
    let repo = tempfile::tempdir()?;
    let data = tempfile::tempdir()?;
    init_git_repo(repo.path())?;
    let deep_rs = repo.path().join("deep.rs");
    fs::write(&deep_rs, "pub fn target() -> usize { 1 }\n")?;
    run_ok(&["init"], data.path(), repo.path())?;
    let id = extract_saved_id(&run_ok(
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
    )?)?;

    let huge_mod = format!(
        "pub mod {} {{ pub fn target() {{}} }}\n",
        "m".repeat(500 * 1024)
    );
    fs::write(&deep_rs, &huge_mod)?;
    let show_huge: serde_json::Value = serde_json::from_str(&run_ok(
        &["show", "--format", "json", "--today", "2026-12-30", &id],
        data.path(),
        repo.path(),
    )?)?;
    assert_eq!(show_huge["verdict"], "pointers_only");
    assert_claude_hooks_exit_zero(data.path(), repo.path(), &deep_rs)?;
    fs::write(&deep_rs, format!("{};", "pub ".repeat(64 * 1024)))?;
    assert_claude_hooks_exit_zero(data.path(), repo.path(), &deep_rs)?;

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
    assert_claude_hooks_exit_zero(data.path(), repo.path(), &deep_rs)
}

fn assert_claude_hooks_exit_zero(
    data_dir: &Path,
    repo_root: &Path,
    file_path: &Path,
) -> TestResult {
    let cwd_s = repo_root.to_string_lossy();
    let file_s = file_path.to_string_lossy();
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
                &data_dir.to_string_lossy(),
                "--today",
                "2026-12-30",
            ],
            data_dir,
            repo_root,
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
    min_start_line: u64,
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
    assert!(
        start_line >= min_start_line,
        "snippet should center on changed symbol (>= {min_start_line}), got {start_line}: {rev_json}"
    );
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
fn b5_reverify_round_trip_centers_snippet_on_changed_symbol() -> TestResult {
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
        format!("pub fn companion() -> i32 {{ 2 }}\n{padding}pub fn target() -> i32 {{ 1 }}\n"),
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
            "target with unchanged companion quote",
            "--today",
            "2026-12-30",
        ],
        data.path(),
        repo.path(),
    )?)?;

    // Unchanged quote sits on line 1; changed symbol sits on line 17.
    fs::write(
        &lib_rs,
        format!("pub fn companion() -> i32 {{ 2 }}\n{padding}pub fn target() -> i32 {{ 9 }}\n"),
    )?;
    verify_reverify_round_trip(data.path(), repo.path(), &sym_id, false, 15)?;
    verify_reverify_round_trip(data.path(), repo.path(), &combo_id, true, 15)?;

    fs::write(
        &lib_rs,
        format!("pub fn companion() -> i32 {{ 2 }}\n{padding}pub fn renamed() -> i32 {{ 9 }}\n"),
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
fn invalid_names_and_secret_redaction() -> TestResult {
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
    fs::write(
        &lib_rs,
        "pub fn alpha(x: i32) -> i32 {\n    // comment\n    x   +   1\n}\n\npub fn beta() -> i32 {\n    999\n}\n",
    )?;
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
