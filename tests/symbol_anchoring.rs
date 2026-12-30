#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use passdown::note::{
    parse_note, serialize_note, CalendarDate, Evidence, Label, Note, NoteError, NoteHeader, NoteId,
    PinKind, PinTarget, Sharing, Source, SourceKind, Status, SymbolRef,
};
use passdown::section::sha256_normalized;
use passdown::store::NoteStore;
use passdown::symbol::{
    extract_symbol, list_symbols, normalize_symbol_body, SymbolError, SymbolLang,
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

#[test]
fn rust_lexer_handles_raw_strings_chars_lifetimes_nested_comments_and_impls() -> TestResult {
    let src = r##"
pub struct Foo {
    pub count: usize,
}

pub struct Bar;

pub enum Mode {
    Fast,
    Safe,
}

pub trait Runner {
    fn run(&self) -> usize;
}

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

impl Foo {
    pub fn bar(&self) -> usize {
        self.count
    }
}

impl Bar {
    pub fn bar(&self) -> usize {
        1
    }
}

impl<T> Runner for Vec<T> {
    fn run(&self) -> usize {
        self.len()
    }
}

pub const fn compute(x: usize) -> usize {
    x + 1
}

pub unsafe fn danger(x: usize) -> usize {
    x
}
"##;

    let tricky = extract_symbol("src/lib.rs", src, "tricky")?;
    assert!(tricky.raw_body.contains("_brace"));
    assert!(tricky.raw_body.trim_end().ends_with('}'));

    let limit = extract_symbol("src/lib.rs", src, "LIMIT")?;
    assert!(limit.raw_body.ends_with("Foo { count: 42 };"));

    let foo_struct = extract_symbol("src/lib.rs", src, "Foo")?;
    assert!(foo_struct.raw_body.starts_with("pub struct Foo"));

    let amb = extract_symbol("src/lib.rs", src, "bar");
    assert_eq!(
        amb,
        Err(SymbolError::Ambiguous {
            name: "bar".to_owned(),
            candidates: vec!["Bar::bar".to_owned(), "Foo::bar".to_owned()],
        })
    );

    let foo_bar = extract_symbol("src/lib.rs", src, "Foo::bar")?;
    assert_eq!(foo_bar.qualified_name, "Foo::bar");
    assert!(foo_bar.raw_body.contains("self.count"));

    let bar_bar = extract_symbol("src/lib.rs", src, "Bar::bar")?;
    assert_eq!(bar_bar.qualified_name, "Bar::bar");
    assert!(bar_bar.raw_body.contains('1'));

    let vec_run = extract_symbol("src/lib.rs", src, "Vec::run")?;
    assert!(vec_run.raw_body.contains("self.len()"));

    for name in [
        "Mode",
        "Runner",
        "GLOBAL_FLAG",
        "Alias",
        "compute",
        "danger",
    ] {
        let extracted = extract_symbol("src/lib.rs", src, name)?;
        assert_eq!(extracted.name, name);
    }

    let names: Vec<String> = list_symbols("src/lib.rs", src)?
        .into_iter()
        .map(|s| s.qualified_name)
        .collect();
    assert!(!names.contains(&"fake_raw".to_owned()));
    assert!(!names.contains(&"fake_line".to_owned()));
    assert!(!names.contains(&"fake_nested".to_owned()));
    Ok(())
}

#[test]
fn go_extractor_handles_receivers_groups_and_raw_strings() -> TestResult {
    let go_src = r#"
package srv

// func fakeLine() {}
/* func fakeBlock() {} */
type Srv struct {
    addr string
}

const (
    DefaultPort = 8080
    MaxRetries  = 3
)

var GlobalName = "ok"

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

func Helper() int {
    return DefaultPort
}
"#;
    let handle = extract_symbol("srv.go", go_src, "Srv.Handle")?;
    assert_eq!(handle.qualified_name, "Srv.Handle");
    assert_eq!(extract_symbol("srv.go", go_src, "Handle")?, handle);
    assert!(handle.raw_body.contains("return r.addr + s"));
    assert_eq!(
        extract_symbol("srv.go", go_src, "DefaultPort")?.name,
        "DefaultPort"
    );
    assert_eq!(
        extract_symbol("srv.go", go_src, "GlobalName")?.name,
        "GlobalName"
    );
    assert_eq!(extract_symbol("srv.go", go_src, "Srv")?.name, "Srv");
    assert!(extract_symbol("srv.go", go_src, "fakeRaw").is_err());
    Ok(())
}

#[test]
fn jsts_extractor_handles_exports_arrows_classes_and_templates() -> TestResult {
    let ts_src = r#"
export interface Config {
    host: string;
}

export type Mode = "fast" | "safe";

export async function fetchItem(id: string): Promise<string> {
    const msg = `hello ${(() => { /* } */ const inner = { a: `}` }; return inner.a; })()} world`;
    // }
    /* } */
    return id + msg;
}

export const transform = (x: number): { value: number; ok: boolean } => {
    return { value: x + 1, ok: true };
};

export const add = (a: number, b: number) => a + b;

export class Worker {
    async run(v: number): Promise<number> {
        return transform(v).value;
    }

    static label(): string {
        return "worker";
    }
}
"#;
    for ext in ["ts", "tsx", "js", "jsx", "mjs", "cjs"] {
        let fetched = extract_symbol(&format!("mod.{ext}"), ts_src, "fetchItem")?;
        assert!(fetched.raw_body.contains("return id + msg;"));
    }
    let transform = extract_symbol("mod.ts", ts_src, "transform")?;
    assert!(transform.raw_body.contains("ok: true"));
    let add = extract_symbol("mod.ts", ts_src, "add")?;
    assert!(add.raw_body.contains("a + b"));
    let run = extract_symbol("mod.ts", ts_src, "Worker.run")?;
    assert_eq!(run.qualified_name, "Worker.run");
    assert!(run.raw_body.contains("transform(v).value"));
    assert_eq!(
        extract_symbol("mod.ts", ts_src, "Worker.label")?.name,
        "label"
    );
    assert_eq!(extract_symbol("mod.ts", ts_src, "Config")?.name, "Config");
    assert_eq!(extract_symbol("mod.ts", ts_src, "Mode")?.name, "Mode");
    Ok(())
}

#[test]
fn python_extractor_handles_classes_multiline_strings_and_indents() -> TestResult {
    let py_src = r#"
"""
def fake_doc():
    pass
"""

# def fake_comment():
#     pass

class Foo:
    def bar(self, x):
        doc = '''
def fake_inner():
    pass
'''
        return x + len(doc)

    async def baz(self):
        return 2


def outside():
    return 99

def tiny(): return 1
"#;
    let method = extract_symbol("app.py", py_src, "Foo.bar")?;
    assert_eq!(method.qualified_name, "Foo.bar");
    assert!(method.raw_body.contains("return x + len(doc)"));
    assert!(!method.raw_body.contains("async def baz"));

    let async_method = extract_symbol("app.py", py_src, "Foo.baz")?;
    assert!(async_method.raw_body.contains("return 2"));
    assert!(!async_method.raw_body.contains("outside"));

    let py_outside = extract_symbol("app.py", py_src, "outside")?;
    assert!(py_outside.raw_body.ends_with("return 99"));
    assert_eq!(
        extract_symbol("app.py", py_src, "tiny")?.start_line,
        extract_symbol("app.py", py_src, "tiny")?.end_line
    );
    assert!(extract_symbol("app.py", py_src, "fake_doc").is_err());
    assert!(extract_symbol("app.py", py_src, "fake_comment").is_err());
    assert!(extract_symbol("app.py", py_src, "fake_inner").is_err());
    Ok(())
}

#[test]
fn normalization_ignores_comments_whitespace_and_trailing_commas_but_keeps_strings_and_logic(
) -> TestResult {
    let base = r#"
fn calc(a: usize, b: usize) -> usize {
    let arr = [a, b];
    let msg = "keep  // comment, }";
    let _ = msg;
    arr[0] + arr[1]
}
"#;
    let formatted = r#"
fn calc(
    a: usize,
    b: usize,
) -> usize {
    // compute array
    let arr = [
        a,
        b,
    ];
    let msg = "keep  // comment, }"; /* inline note */
    let _ = msg;
    arr[0] + arr[1]
}
"#;
    let changed_string = r#"
fn calc(a: usize, b: usize) -> usize {
    let arr = [a, b];
    let msg = "keep // comment, }";
    let _ = msg;
    arr[0] + arr[1]
}
"#;
    let changed_logic = r#"
fn calc(a: usize, b: usize) -> usize {
    let arr = [a, b];
    let msg = "keep  // comment, }";
    let _ = msg;
    arr[0] + arr[1] + 1
}
"#;
    let s_base = extract_symbol("a.rs", base, "calc")?;
    let s_fmt = extract_symbol("a.rs", formatted, "calc")?;
    let s_str = extract_symbol("a.rs", changed_string, "calc")?;
    let s_logic = extract_symbol("a.rs", changed_logic, "calc")?;

    assert_ne!(s_base.sha256, s_fmt.sha256);
    assert_eq!(s_base.normalized_sha256, s_fmt.normalized_sha256);
    assert_ne!(s_base.normalized_sha256, s_str.normalized_sha256);
    assert_ne!(s_base.normalized_sha256, s_logic.normalized_sha256);

    assert_eq!(
        normalize_symbol_body(SymbolLang::Rust, "Foo { a: 1, /* c */ }"),
        normalize_symbol_body(SymbolLang::Rust, "Foo { a: 1 }")
    );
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

fn build_sample_note(
    id: &str,
    file_hash: &str,
    quotes: Vec<String>,
    symbol: Option<SymbolRef>,
    body: &str,
) -> Result<Note, Box<dyn Error>> {
    Ok(Note {
        header: NoteHeader {
            id: NoteId::parse(id)?,
            label: Label::Why,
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
                value: "src/lib.rs".to_owned(),
            }],
            sources: vec![Source {
                kind: SourceKind::Code,
                location: "src/lib.rs".to_owned(),
                version: None,
                file_sha256: Some(file_hash.to_owned()),
                quotes,
                section: None,
                command_claim: None,
                symbol,
            }],
        },
        body: body.to_owned(),
    })
}

#[test]
fn note_validation_and_toml_ordering() -> TestResult {
    let sample = "pub fn alpha(x: i32) -> i32 { x + 1 }\n";
    let ext = extract_symbol("src/lib.rs", sample, "alpha")?;
    let note = build_sample_note(
        "sym-note-1",
        &sha256_normalized(sample),
        Vec::new(),
        Some(SymbolRef {
            name: ext.qualified_name,
            sha256: ext.sha256,
            normalized_sha256: ext.normalized_sha256,
        }),
        "alpha adds 1",
    )?;
    let serialized = serialize_note(&note)?;
    let file_sha_pos = serialized
        .find("file_sha256 =")
        .ok_or("missing file_sha256")?;
    let sym_table_pos = serialized
        .find("[sources.symbol]")
        .ok_or("missing symbol table")?;
    assert!(
        file_sha_pos < sym_table_pos,
        "scalar keys must precede [sources.symbol]"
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

    let mut bad_hash = note.clone();
    if let Some(sym) = bad_hash.header.sources[0].symbol.as_mut() {
        sym.normalized_sha256 = "nope".to_owned();
    }
    assert!(matches!(
        serialize_note(&bad_hash),
        Err(NoteError::InvalidSha256(_))
    ));
    Ok(())
}

#[test]
fn legacy_note_backward_compat_and_withdraw_clears_symbol() -> TestResult {
    let dir = tempfile::tempdir()?;
    let src_dir = dir.path().join("src");
    fs::create_dir(&src_dir)?;
    let legacy_before = "pub fn legacy() -> i32 { 1 }\n";
    fs::write(src_dir.join("lib.rs"), legacy_before)?;
    let legacy_note = build_sample_note(
        "legacy-1",
        &sha256_normalized(legacy_before),
        vec!["pub fn legacy()".to_owned()],
        None,
        "legacy note",
    )?;
    let legacy_text = serialize_note(&legacy_note)?;
    assert!(!legacy_text.contains("[sources.symbol]"));
    let legacy_parsed = parse_note(&legacy_text)?;
    fs::write(
        src_dir.join("lib.rs"),
        "pub fn legacy() -> i32 { 1 }\npub fn unrelated() {}\n",
    )?;
    let outcome = check_note(
        &legacy_parsed,
        &CheckOptions {
            repo_root: Some(dir.path()),
            today: CalendarDate::new(2026, 12, 30)?,
            audience: Audience::SelfAuthor,
            blind_review: false,
            external_snapshots: &[],
        },
    );
    assert_eq!(outcome.verdict.as_str(), "pointers_only");

    let ext = extract_symbol("src/lib.rs", legacy_before, "legacy")?;
    let sym_note = build_sample_note(
        "sym-withdraw-1",
        &sha256_normalized(legacy_before),
        Vec::new(),
        Some(SymbolRef {
            name: ext.qualified_name,
            sha256: ext.sha256,
            normalized_sha256: ext.normalized_sha256,
        }),
        "symbol note",
    )?;
    let notes_dir = dir.path().join("notes");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&notes_dir)?;
    fs::create_dir_all(&state_dir)?;
    let store = NoteStore::new(notes_dir, state_dir);
    store.save_note(&sym_note)?;
    let withdrawn = store.withdraw_note(&sym_note.header.id, None)?;
    assert!(withdrawn.header.sources[0].symbol.is_none());
    Ok(())
}

#[test]
fn cli_keep_symbol_end_to_end_drift_lifecycle() -> TestResult {
    let repo = tempfile::tempdir()?;
    let data = tempfile::tempdir()?;
    init_git_repo(repo.path())?;
    let src_dir = repo.path().join("src");
    fs::create_dir(&src_dir)?;
    let lib_rs = src_dir.join("lib.rs");
    fs::write(
        &lib_rs,
        "pub fn alpha(x: i32) -> i32 {\n    x + 1\n}\n\npub fn beta() -> i32 {\n    2\n}\n",
    )?;
    run_ok(&["init"], data.path(), repo.path())?;

    let saved = run_ok(
        &[
            "keep",
            "--label",
            "why",
            "--source",
            "code:src/lib.rs",
            "--symbol",
            "alpha",
            "--body",
            "alpha increments x by 1",
            "--today",
            "2026-12-30",
        ],
        data.path(),
        repo.path(),
    )?;
    let id = extract_saved_id(&saved)?;
    let show_json = |note_id: &str| -> Result<serde_json::Value, Box<dyn Error>> {
        let out = run_ok(
            &["show", "--format", "json", "--today", "2026-12-30", note_id],
            data.path(),
            repo.path(),
        )?;
        Ok(serde_json::from_str(&out)?)
    };
    assert_eq!(show_json(&id)?["verdict"], "valid");

    // Unrelated edit outside the pinned symbol keeps verdict valid (and pr-check clean).
    fs::write(
        &lib_rs,
        "pub fn alpha(x: i32) -> i32 {\n    x + 1\n}\n\npub fn beta() -> i32 {\n    999\n}\n",
    )?;
    assert_eq!(show_json(&id)?["verdict"], "valid");
    let pr_json: serde_json::Value = serde_json::from_str(&run_ok(
        &[
            "pr-check",
            "--changed-file",
            "src/lib.rs",
            "--today",
            "2026-12-30",
            "--format",
            "json",
        ],
        data.path(),
        repo.path(),
    )?)?;
    assert_eq!(pr_json["broken_count"], 0, "pr-check output: {pr_json}");
    assert_eq!(pr_json["notes"][0]["verdict"], "valid");

    // Comment, formatting, and trailing-comma edit inside the pinned symbol keeps verdict valid.
    fs::write(
        &lib_rs,
        "pub fn alpha(\n    x: i32,\n) -> i32 {\n    // increment input\n    x + 1\n}\n\npub fn beta() -> i32 {\n    999\n}\n",
    )?;
    assert_eq!(show_json(&id)?["verdict"], "valid");

    // Logic edit inside the pinned symbol degrades to pointers_only.
    fs::write(
        &lib_rs,
        "pub fn alpha(\n    x: i32,\n) -> i32 {\n    x + 2\n}\n\npub fn beta() -> i32 {\n    999\n}\n",
    )?;
    let changed = show_json(&id)?;
    assert_eq!(changed["verdict"], "pointers_only");
    assert!(changed["notices"][0]
        .as_str()
        .unwrap_or_default()
        .contains("symbol alpha changed"));

    // Rename/delete of pinned symbol degrades to pointers_only.
    fs::write(&lib_rs, "pub fn alpha_v2(x: i32) -> i32 {\n    x + 1\n}\n")?;
    let missing = show_json(&id)?;
    assert_eq!(missing["verdict"], "pointers_only");
    assert!(missing["notices"][0]
        .as_str()
        .unwrap_or_default()
        .contains("symbol alpha no longer found"));
    Ok(())
}

#[test]
fn cli_keep_symbol_companion_quote() -> TestResult {
    let repo = tempfile::tempdir()?;
    let data = tempfile::tempdir()?;
    init_git_repo(repo.path())?;
    let src_dir = repo.path().join("src");
    fs::create_dir(&src_dir)?;
    let lib_rs = src_dir.join("lib.rs");
    fs::write(
        &lib_rs,
        "pub fn alpha() -> i32 { 1 }\npub fn gamma() -> i32 { 2 }\n",
    )?;
    run_ok(&["init"], data.path(), repo.path())?;

    let combo_saved = run_ok(
        &[
            "keep",
            "--label",
            "why",
            "--source",
            "code:src/lib.rs",
            "--symbol",
            "alpha",
            "--quote",
            "pub fn gamma() -> i32 { 2 }",
            "--body",
            "alpha with companion quote",
            "--today",
            "2026-12-30",
        ],
        data.path(),
        repo.path(),
    )?;
    let combo_id = extract_saved_id(&combo_saved)?;
    fs::write(
        &lib_rs,
        "pub fn alpha() -> i32 { 1 }\npub fn gamma() -> i32 { 3 }\n",
    )?;
    let combo_json: serde_json::Value = serde_json::from_str(&run_ok(
        &[
            "show",
            "--format",
            "json",
            "--today",
            "2026-12-30",
            &combo_id,
        ],
        data.path(),
        repo.path(),
    )?)?;
    assert_eq!(combo_json["verdict"], "pointers_only");
    assert!(combo_json["notices"][0]
        .as_str()
        .unwrap_or_default()
        .contains("quote no longer present"));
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
                "bad combo",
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
                "bad source kind",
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
                "bad command source",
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
                "gamma",
                "--body",
                "dup symbol flag",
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
                "multi local",
            ],
            "--symbol cannot be used with multiple local code:/script: sources",
        ),
    ]
}

#[test]
fn cli_keep_symbol_error_paths() -> TestResult {
    let repo = tempfile::tempdir()?;
    let data = tempfile::tempdir()?;
    init_git_repo(repo.path())?;
    let src_dir = repo.path().join("src");
    fs::create_dir(&src_dir)?;
    fs::write(src_dir.join("lib.rs"), "pub fn alpha() -> i32 { 1 }\n")?;
    run_ok(&["init"], data.path(), repo.path())?;
    fs::write(src_dir.join("other.rs"), "pub fn alpha() -> i32 { 1 }\n")?;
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
            "secret symbol test",
        ],
        data.path(),
        repo.path(),
    )?;
    assert!(!secret_err.contains(&secret), "secret leaked: {secret_err}");
    assert!(secret_err.contains("secret detected"));
    Ok(())
}

#[test]
fn check_note_verifies_symbol_without_relying_on_file_sha256() -> TestResult {
    let dir = tempfile::tempdir()?;
    let src_dir = dir.path().join("src");
    fs::create_dir(&src_dir)?;
    let before = "pub fn target() -> i32 { 7 }\n";
    let file = src_dir.join("lib.rs");
    fs::write(&file, before)?;
    let ext = extract_symbol("src/lib.rs", before, "target")?;

    let note = build_sample_note(
        "sym-direct-1",
        &sha256_normalized(before),
        Vec::new(),
        Some(SymbolRef {
            name: ext.qualified_name,
            sha256: ext.sha256,
            normalized_sha256: ext.normalized_sha256,
        }),
        "target returns 7",
    )?;

    fs::write(&file, "pub fn extra() {}\npub fn target() -> i32 { 7 }\n")?;
    let outcome = check_note(
        &note,
        &CheckOptions {
            repo_root: Some(dir.path()),
            today: CalendarDate::new(2026, 12, 30)?,
            audience: Audience::SelfAuthor,
            blind_review: false,
            external_snapshots: &[],
        },
    );
    assert_eq!(outcome.verdict, Verdict::Valid);
    Ok(())
}
