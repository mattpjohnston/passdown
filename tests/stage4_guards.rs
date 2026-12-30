#![forbid(unsafe_code)]

mod common;

use std::error::Error;
use std::fs;
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::Value;

use passdown::guards::{
    check_diff_with_guards, check_diff_with_guards_in_repo, glob_matches,
    hash_normalized_code_lines, load_guard_stats, load_guards_dir, parse_guard, reset_guard_stats,
    run_admission_gate, save_guard, scan_guard, serialize_guard, update_guard_stats,
    validate_guard, validate_path_glob, Guard, GuardCondition, GuardLanguage, GuardMode,
    GuardOutcome, MAX_GUARD_BYTES,
};
use passdown::note::{
    serialize_note, CalendarDate, Evidence, Label, Note, NoteHeader, NoteId, PinKind, PinTarget,
    Sharing, Source, SourceKind, Status,
};
use passdown::project::init_project;
use passdown::section::sha256_normalized;
use passdown::store::NoteStore;

const TODAY: &str = "2026-12-26";

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_passdown")
}

fn run_cli(args: &[&str], stdin_bytes: Option<&[u8]>) -> Result<Output, Box<dyn Error>> {
    run_cli_in(args, stdin_bytes, Path::new("."))
}

fn run_cli_in(
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
    cwd: &Path,
) -> Result<Output, Box<dyn Error>> {
    let mut cmd = Command::new(bin());
    cmd.current_dir(cwd);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn()?;
    if let Some(bytes) = stdin_bytes {
        if let Some(mut sin) = child.stdin.take() {
            sin.write_all(bytes)?;
        }
    }
    Ok(child.wait_with_output()?)
}

fn make_git_repo(root: &Path) -> Result<(), Box<dyn Error>> {
    common::make_git_repo(root, "main", Some("https://github.com/example/stage4.git"))
}

fn save_note_fixture(
    repo: &Path,
    data_dir: &Path,
    id: &str,
    label: Label,
) -> Result<(), Box<dyn Error>> {
    let paths = init_project(repo, data_dir)?;
    let src_rel = "src/lib.rs";
    let src_path = repo.join(src_rel);
    if let Some(parent) = src_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let src_text = "pub fn safe_op() {}\n";
    fs::write(&src_path, src_text)?;
    let note = Note {
        header: NoteHeader {
            id: NoteId::parse(id)?,
            label,
            evidence: Evidence::Measured,
            owner: "backend".to_owned(),
            author: "backend".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Private,
            created: TODAY.parse()?,
            last_worked_on: None,
            expires: None,
            links: Vec::new(),
            trigger_phrases: Vec::new(),
            not_read: Vec::new(),
            pinned_to: vec![PinTarget {
                kind: PinKind::File,
                value: src_rel.to_owned(),
            }],
            sources: vec![Source {
                kind: SourceKind::Code,
                location: src_rel.to_owned(),
                version: None,
                file_sha256: Some(sha256_normalized(src_text)),
                quotes: vec!["pub fn safe_op() {}".to_owned()],
                section: None,
                command_claim: None,
                symbol: None,
            }],
        },
        body: "Avoid unsafe shortcut.".to_owned(),
    };
    let store = NoteStore::new(paths.notes_dir, paths.state_dir);
    let _ = serialize_note(&note)?;
    store.save_note(&note)?;
    Ok(())
}

fn sample_rust_guard(id: &str, note_id: &str) -> Result<Guard, Box<dyn Error>> {
    Ok(Guard {
        id: NoteId::parse(id)?,
        note_id: NoteId::parse(note_id)?,
        mode: GuardMode::Warn,
        paths: vec!["src/**/*.rs".to_owned()],
        language: GuardLanguage::Rust,
        pattern: "fs::remove_dir_all(".to_owned(),
        bad_example: "let _ = fs::remove_dir_all(target);".to_owned(),
        bad_variant: "let res = fs :: remove_dir_all (\n    other_dir\n);".to_owned(),
        safe_examples: vec![
            "let _ = fs::remove_file(target);".to_owned(),
            "let msg = \"never call fs::remove_dir_all(x)\";".to_owned(),
        ],
        reverted_hunk_hashes: Vec::new(),
        reason: "Avoid recursive deletion in runtime code".to_owned(),
        evidence: "Incident report #42".to_owned(),
        created: TODAY.parse::<CalendarDate>()?,
        owner: "backend".to_owned(),
        conditions: Vec::new(),
    })
}

fn single_file_diff(path: &str, old_lines: &[&str], new_lines: &[&str]) -> String {
    let mut out = format!(
        "--- a/{path}\n+++ b/{path}\n@@ -1,{} +1,{} @@\n",
        old_lines.len(),
        new_lines.len()
    );
    for l in old_lines {
        out.push('-');
        out.push_str(l);
        out.push('\n');
    }
    for l in new_lines {
        out.push('+');
        out.push_str(l);
        out.push('\n');
    }
    out
}

fn assert_no_findings(guard: &Guard, diff: &str) -> Result<(), Box<dyn Error>> {
    let report = check_diff_with_guards(std::slice::from_ref(guard), vec![], diff)?;
    assert_eq!(
        report.findings.len(),
        0,
        "unexpected: {:?}",
        report.findings
    );
    Ok(())
}

#[test]
fn rust_tokenizer_handles_comments_raw_strings_lifetimes_and_unterminated(
) -> Result<(), Box<dyn Error>> {
    let rs = sample_rust_guard("no-rmdir", "dont-rmdir")?;
    let rs_safe = single_file_diff(
        "src/sub/mod.rs",
        &[],
        &[
            "// fs::remove_dir_all(a);",
            "/* outer /* inner */ fs::remove_dir_all(b); */",
            "let s = \"fs::remove_dir_all(c)\";",
            "let raw = r##\"fs::remove_dir_all(d)\"##;",
            "let ch = '\\''; let raw2 = br#\"fs::remove_dir_all(e)\"#;",
            "let _ = \"http://example.com\";",
        ],
    );
    assert_no_findings(&rs, &rs_safe)?;

    let rs_lifetime = single_file_diff(
        "src/lib.rs",
        &[],
        &[
            "pub fn wipe<'a, 'b>(p: &'a str, _q: &'b str) {",
            "    let _ = fs::remove_dir_all(p);",
            "}",
        ],
    );
    assert_eq!(
        check_diff_with_guards(std::slice::from_ref(&rs), vec![], &rs_lifetime)?
            .findings
            .len(),
        1
    );

    for unterminated in [
        "/* unclosed /* nested",
        "let s = \"unclosed",
        "let r = r#\"unclosed",
        "let c = '\\",
        "let x = '",
    ] {
        let d = single_file_diff("src/lib.rs", &[], &[unterminated]);
        let _ = check_diff_with_guards(std::slice::from_ref(&rs), vec![], &d)?;
    }
    Ok(())
}

#[test]
fn ts_and_python_tokenizers() -> Result<(), Box<dyn Error>> {
    let ts = Guard {
        id: NoteId::parse("no-eval-ts")?,
        note_id: NoteId::parse("dont-eval")?,
        mode: GuardMode::Warn,
        paths: vec!["web/**/*.ts".to_owned()],
        language: GuardLanguage::Auto,
        pattern: "eval(".to_owned(),
        bad_example: "const out = eval(input);".to_owned(),
        bad_variant: "const res = eval(\n  payload\n);".to_owned(),
        safe_examples: vec![
            "const msg = `do not run eval(x)`;".to_owned(),
            "const esc = `\\${eval(x)}`;".to_owned(),
            "const ok = `${safeFn(x)} eval(ignored)`;".to_owned(),
            "/* eval(commented) */ const y = 'eval(str)';".to_owned(),
        ],
        reverted_hunk_hashes: Vec::new(),
        reason: "Do not call eval".to_owned(),
        evidence: "Security review".to_owned(),
        created: TODAY.parse()?,
        owner: "web".to_owned(),
        conditions: Vec::new(),
    };
    assert!(run_admission_gate(&ts, &[]).passed);
    let ts_interp = single_file_diff(
        "web/app.ts",
        &[],
        &["const s = `val=${ { k: eval(userInput) } }`;"],
    );
    assert_eq!(
        check_diff_with_guards(std::slice::from_ref(&ts), vec![], &ts_interp)?
            .findings
            .len(),
        1
    );
    let ts_unterm = single_file_diff("web/app.ts", &[], &["const s = `unterminated ${eval(x)"]);
    assert_eq!(
        check_diff_with_guards(&[ts], vec![], &ts_unterm)?
            .findings
            .len(),
        1
    );

    let py = Guard {
        id: NoteId::parse("no-sys-py")?,
        note_id: NoteId::parse("dont-sys")?,
        mode: GuardMode::Warn,
        paths: vec!["scripts/**/*.py".to_owned()],
        language: GuardLanguage::Auto,
        pattern: "os.system(".to_owned(),
        bad_example: "os.system(cmd)".to_owned(),
        bad_variant: "os . system (\n    other_cmd\n)".to_owned(),
        safe_examples: vec![
            "# os.system(cmd)".to_owned(),
            "doc = \"\"\"\nos.system(cmd)\n\"\"\"".to_owned(),
            "doc2 = '''\nos.system(cmd)\n'''".to_owned(),
            "raw = r\"os.system(cmd)\"".to_owned(),
            "esc = f\"{{os.system(cmd)}}\"".to_owned(),
            "lit = f\"text os.system(cmd) {safe}\"".to_owned(),
        ],
        reverted_hunk_hashes: Vec::new(),
        reason: "Use subprocess with argv list".to_owned(),
        evidence: "Shell injection incident".to_owned(),
        created: TODAY.parse()?,
        owner: "ops".to_owned(),
        conditions: Vec::new(),
    };
    assert!(run_admission_gate(&py, &[]).passed);
    let py_fstr = single_file_diff(
        "scripts/run.py",
        &[],
        &["msg = rf\"\"\"rc={ { 'a': os.system(arg) } }\"\"\""],
    );
    assert_eq!(
        check_diff_with_guards(&[py], vec![], &py_fstr)?
            .findings
            .len(),
        1
    );
    Ok(())
}

#[test]
fn go_and_text_tokenizers() -> Result<(), Box<dyn Error>> {
    let go = Guard {
        id: NoteId::parse("no-exec-go")?,
        note_id: NoteId::parse("dont-exec")?,
        mode: GuardMode::Warn,
        paths: vec!["cmd/**/*.go".to_owned()],
        language: GuardLanguage::Auto,
        pattern: "exec.Command(".to_owned(),
        bad_example: "exec.Command(bin, arg)".to_owned(),
        bad_variant: "cmd := exec . Command (\n    tool,\n    flag,\n)".to_owned(),
        safe_examples: vec![
            "// exec.Command(bin)".to_owned(),
            "/* exec.Command(bin) */".to_owned(),
            "s := \"exec.Command(bin)\"".to_owned(),
            "raw := `trailing slash \\\nexec.Command(bin)`".to_owned(),
        ],
        reverted_hunk_hashes: Vec::new(),
        reason: "Use validated runner helper".to_owned(),
        evidence: "Audit note".to_owned(),
        created: TODAY.parse()?,
        owner: "core".to_owned(),
        conditions: Vec::new(),
    };
    assert!(run_admission_gate(&go, &[]).passed);
    let go_after_raw = single_file_diff(
        "cmd/tool/main.go",
        &[],
        &["raw := `line1 \\`", "exec.Command(bin)"],
    );
    assert_eq!(
        check_diff_with_guards(&[go], vec![], &go_after_raw)?
            .findings
            .len(),
        1
    );

    let txt = Guard {
        id: NoteId::parse("no-legacy-flag")?,
        note_id: NoteId::parse("dont-flag")?,
        mode: GuardMode::Warn,
        paths: vec!["docs/**/*.md".to_owned()],
        language: GuardLanguage::Text,
        pattern: "--legacy-mode".to_owned(),
        bad_example: "run --legacy-mode now".to_owned(),
        bad_variant: "invoke   --legacy-mode\nsoon".to_owned(),
        safe_examples: vec!["run --modern-mode now".to_owned()],
        reverted_hunk_hashes: Vec::new(),
        reason: "Removed flag".to_owned(),
        evidence: "Release notes".to_owned(),
        created: TODAY.parse()?,
        owner: "docs".to_owned(),
        conditions: Vec::new(),
    };
    let txt_report = run_admission_gate(&txt, &[]);
    assert!(txt_report.passed);
    assert!(txt_report
        .checks
        .iter()
        .all(|c| c.name != "comment_to_code"));
    let txt_diff = single_file_diff("docs/guide.md", &[], &["// \"--legacy-mode\""]);
    assert_eq!(
        check_diff_with_guards(&[txt], vec![], &txt_diff)?
            .findings
            .len(),
        1
    );
    Ok(())
}

#[test]
fn diff_unmasking_quoted_paths_and_globs() -> Result<(), Box<dyn Error>> {
    let guard = sample_rust_guard("no-rmdir", "dont-rmdir")?;
    let untouched = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,2 +1,3 @@\n let _ = fs::remove_dir_all(x);\n+let ok = 1;\n let y = 2;\n";
    assert_no_findings(&guard, untouched)?;

    let unmasked = single_file_diff(
        "src/lib.rs",
        &["// let _ = fs::remove_dir_all(x);"],
        &["let _ = fs::remove_dir_all(x);"],
    );
    assert_eq!(
        check_diff_with_guards(std::slice::from_ref(&guard), vec![], &unmasked)?
            .findings
            .len(),
        1
    );

    let deleted =
        "--- a/src/lib.rs\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-let _ = fs::remove_dir_all(x);\n";
    assert_no_findings(&guard, deleted)?;

    let spaced = "--- \"a/src/my file.rs\"\n+++ \"b/src/my file.rs\"\n@@ -0,0 +1,1 @@\n+let _ = fs::remove_dir_all(x);\n";
    assert_eq!(
        check_diff_with_guards(&[guard], vec![], spaced)?.findings[0].path,
        "src/my file.rs"
    );

    assert!(glob_matches("**/*.rs", "lib.rs"));
    assert!(glob_matches("**/*.rs", "src/a/lib.rs"));
    assert!(glob_matches("src/**", "src/a.rs"));
    assert!(glob_matches("src/", "src/a.rs"));
    assert!(!glob_matches("src", "src2/a.rs"));
    assert!(!glob_matches("src/*.rs", "src/a/b.rs"));
    for bad_glob in [
        "",
        "../a.rs",
        "src/../a.rs",
        "/etc/passwd",
        "C:\\x.rs",
        "src\\a.rs",
    ] {
        assert!(
            validate_path_glob(bad_glob).is_err(),
            "expected reject: {bad_glob}"
        );
    }
    Ok(())
}

#[test]
fn hashes_and_conditions_behave_accurately() -> Result<(), Box<dyn Error>> {
    let mut guard = sample_rust_guard("no-rmdir", "dont-rmdir")?;
    let h1 = hash_normalized_code_lines("let _ = fs::remove_dir_all(tmp);", GuardLanguage::Rust)
        .ok_or("expected hash")?;
    let h2 = hash_normalized_code_lines(
        "  let   _  =  fs::remove_dir_all(tmp); // note",
        GuardLanguage::Rust,
    )
    .ok_or("expected hash")?;
    assert_eq!(h1, h2);

    assert_ne!(
        hash_normalized_code_lines("let u = \"https://a.test\"; // c", GuardLanguage::Rust),
        hash_normalized_code_lines("let u = \"https://b.test\";", GuardLanguage::Rust)
    );
    assert_ne!(
        hash_normalized_code_lines("s = f\"#fff {x} # tail\" # c", GuardLanguage::Python),
        hash_normalized_code_lines("s = f\"#000 {x} # tail\"", GuardLanguage::Python)
    );
    assert_eq!(
        hash_normalized_code_lines("s = f\"#fff {x} # tail\" # c", GuardLanguage::Python),
        hash_normalized_code_lines("s = f\"#fff {x} # tail\"", GuardLanguage::Python)
    );

    let repeat_snippet = "call_reverted_helper(42);";
    guard.reverted_hunk_hashes =
        vec![
            hash_normalized_code_lines(repeat_snippet, GuardLanguage::Rust)
                .ok_or("expected repeat hash")?,
        ];
    let repeat_diff =
        single_file_diff("src/lib.rs", &[], &["  call_reverted_helper(42); // again"]);
    let found = check_diff_with_guards(std::slice::from_ref(&guard), vec![], &repeat_diff)?;
    assert_eq!(found.findings.len(), 1);
    assert_eq!(found.findings[0].match_kind, "reverted_hunk");

    let mut hash_only = guard.clone();
    hash_only.pattern = "never_present_token".to_owned();
    hash_only.bad_example = repeat_snippet.to_owned();
    let hash_gate = run_admission_gate(&hash_only, &[]);
    assert!(!hash_gate.passed);
    assert!(hash_gate
        .checks
        .iter()
        .any(|c| c.name == "bad_example" && !c.passed));

    let mut hash_fp = sample_rust_guard("hash-fp", "dont-rmdir")?;
    hash_fp.reverted_hunk_hashes =
        vec![
            hash_normalized_code_lines(&hash_fp.safe_examples[0], GuardLanguage::Rust)
                .ok_or("expected safe hash")?,
        ];
    assert!(run_admission_gate(&hash_fp, &[])
        .checks
        .iter()
        .any(|c| c.name == "safe_examples" && !c.passed));

    guard.conditions = vec![
        GuardCondition::UnlessContains {
            pattern: "allow_cleanup".to_owned(),
        },
        GuardCondition::RequiredPath {
            glob: "src/**/*.rs".to_owned(),
        },
    ];
    let parsed = parse_guard(&serialize_guard(&guard)?)?;
    assert_eq!(parsed.conditions, guard.conditions);
    assert_no_findings(
        &parsed,
        &single_file_diff(
            "src/lib.rs",
            &[],
            &["let _ = fs::remove_dir_all(x); allow_cleanup();"],
        ),
    )?;

    let mut also = sample_rust_guard("no-rmdir-also", "dont-rmdir")?;
    also.conditions = vec![GuardCondition::AlsoContains {
        pattern: "env::temp_dir".to_owned(),
    }];
    assert_no_findings(
        &also,
        &single_file_diff("src/lib.rs", &[], &["fs::remove_dir_all(x);"]),
    )?;
    assert_eq!(
        check_diff_with_guards(
            &[also],
            vec![],
            &single_file_diff("src/lib.rs", &[], &["fs::remove_dir_all(env::temp_dir());"]),
        )?
        .findings
        .len(),
        1
    );
    Ok(())
}

#[test]
fn admission_gate_rejects_bad_safe_empty_safe_and_guard_off_overlap() -> Result<(), Box<dyn Error>>
{
    let mut empty_safe = sample_rust_guard("g-empty", "dont-1")?;
    empty_safe.safe_examples.clear();
    let r = run_admission_gate(&empty_safe, &[]);
    assert!(!r.passed);
    assert!(r
        .checks
        .iter()
        .any(|c| c.name == "safe_examples" && !c.passed));

    let mut flagged_safe = sample_rust_guard("g-fp", "dont-1")?;
    flagged_safe
        .safe_examples
        .push("fs::remove_dir_all(tmp);".to_owned());
    let r = run_admission_gate(&flagged_safe, &[]);
    assert!(!r.passed);
    assert!(r
        .checks
        .iter()
        .any(|c| c.name == "safe_examples" && !c.passed));

    let mut miss_variant = sample_rust_guard("g-var", "dont-1")?;
    miss_variant.bad_variant = "fs::remove_file(tmp);".to_owned();
    let r = run_admission_gate(&miss_variant, &[]);
    assert!(!r.passed);
    assert!(r
        .checks
        .iter()
        .any(|c| c.name == "bad_variant" && !c.passed));

    let other = sample_rust_guard("existing-rmdir", "dont-0")?;
    let dup = sample_rust_guard("new-rmdir", "dont-1")?;
    let r = run_admission_gate(&dup, &[other]);
    assert!(!r.passed);
    assert!(r.checks.iter().any(|c| c.name == "guard_off_control"
        && !c.passed
        && c.detail.contains("existing-rmdir")));
    Ok(())
}

#[test]
fn secret_scanning_blocks_all_fields_without_leaking_values() -> Result<(), Box<dyn Error>> {
    let secret = format!("ghp_{}", "A1b2C3d4E5f6G7h8I9j0K1L2");
    let aws = format!("AKIA{}", "IOSFODNN7EXAMPLE");
    let base = sample_rust_guard("sec-test", "dont-sec")?;
    let tmp = tempfile::tempdir()?;

    let mut cases: Vec<(&str, Guard)> = Vec::new();
    let mut g = base.clone();
    g.paths = vec![format!("src/{secret}.rs")];
    cases.push(("paths", g));
    let mut g = base.clone();
    g.pattern.clone_from(&secret);
    cases.push(("pattern", g));
    let mut g = base.clone();
    g.bad_example = format!("call(\"{secret}\");");
    cases.push(("bad_example", g));
    let mut g = base.clone();
    g.bad_variant = format!("call(\"{aws}\");");
    cases.push(("bad_variant", g));
    let mut g = base.clone();
    g.safe_examples = vec![format!("let k = \"{secret}\";")];
    cases.push(("safe_examples", g));
    let mut g = base.clone();
    g.reason.clone_from(&secret);
    cases.push(("reason", g));
    let mut g = base.clone();
    g.evidence.clone_from(&secret);
    cases.push(("evidence", g));
    let mut g = base.clone();
    g.owner.clone_from(&secret);
    cases.push(("owner", g));
    let mut g = base.clone();
    g.conditions = vec![GuardCondition::AlsoContains {
        pattern: secret.clone(),
    }];
    cases.push(("conditions", g));

    for (name, candidate) in cases {
        assert!(
            scan_guard(&candidate).has_secrets(),
            "missing secret in {name}"
        );
        let err = save_guard(tmp.path(), &candidate, false)
            .err()
            .ok_or_else(|| format!("expected save_guard error for {name}"))?;
        let msg = err.to_string();
        assert!(!msg.contains(&secret), "secret leaked in {name}: {msg}");
        assert!(!msg.contains(&aws), "aws key leaked in {name}: {msg}");
    }
    Ok(())
}

#[test]
fn cli_add_validates_note_privacy_and_admission() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let data_dir = tmp.path().join("data");
    make_git_repo(&repo)?;
    save_note_fixture(&repo, &data_dir, "dont-rmdir", Label::Dont)?;
    save_note_fixture(&repo, &data_dir, "why-info", Label::Why)?;
    let (repo_s, data_s) = (
        repo.to_str().ok_or("path")?,
        data_dir.to_str().ok_or("path")?,
    );
    let common = [
        "--repo",
        repo_s,
        "--data-dir",
        data_s,
        "--path",
        "src/**/*.rs",
        "--language",
        "rust",
        "--pattern",
        "fs::remove_dir_all(",
        "--bad-example",
        "fs::remove_dir_all(a);",
        "--bad-variant",
        "fs :: remove_dir_all (b);",
        "--reason",
        "No rmdir",
        "--evidence",
        "Incident",
        "--today",
        TODAY,
    ];
    let bad_link = run_cli(
        &[
            &[
                "guard",
                "add",
                "--id",
                "bad-link",
                "--note-id",
                "why-info",
                "--safe-example",
                "fs::remove_file(a);",
            ][..],
            &common,
        ]
        .concat(),
        None,
    )?;
    assert_eq!(bad_link.status.code(), Some(2));
    let email_add = run_cli(
        &[
            &[
                "guard",
                "add",
                "--id",
                "email-g",
                "--note-id",
                "dont-rmdir",
                "--safe-example",
                "fs::remove_file(a);",
                "--owner",
                "alice@example.com",
            ][..],
            &common,
        ]
        .concat(),
        None,
    )?;
    assert_eq!(email_add.status.code(), Some(2));
    let failed_add = run_cli(
        &[
            &["guard", "add", "--id", "fail-g", "--note-id", "dont-rmdir"][..],
            &common,
        ]
        .concat(),
        None,
    )?;
    assert_eq!(failed_add.status.code(), Some(1));
    let failed_out = String::from_utf8_lossy(&failed_add.stdout);
    assert!(failed_out.contains("stays a dont note") && failed_out.contains("safe_examples"));
    Ok(())
}

#[test]
fn cli_check_stats_promote_and_list_lifecycle() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let data_dir = tmp.path().join("data");
    make_git_repo(&repo)?;
    save_note_fixture(&repo, &data_dir, "dont-rmdir", Label::Dont)?;
    let (repo_s, data_s) = (
        repo.to_str().ok_or("path")?,
        data_dir.to_str().ok_or("path")?,
    );
    // Bait guard inside untrusted repo `.passdown/guards/` must NEVER auto-load.
    save_guard(
        &repo.join(".passdown").join("guards"),
        &sample_rust_guard("bait-guard", "dont-rmdir")?,
        false,
    )?;
    let mut from_guard = sample_rust_guard("no-rmdir", "dont-rmdir")?;
    from_guard.mode = GuardMode::Block;
    let from_path = tmp.path().join("candidate.toml");
    fs::write(&from_path, serialize_guard(&from_guard)?)?;
    let from_s = from_path.to_str().ok_or("path")?;
    let added = run_cli(
        &[
            "guard",
            "add",
            "--repo",
            repo_s,
            "--data-dir",
            data_s,
            "--from",
            from_s,
            "--format",
            "json",
        ],
        None,
    )?;
    assert_eq!(added.status.code(), Some(0));
    assert_eq!(
        serde_json::from_slice::<Value>(&added.stdout)?["guard"]["mode"],
        "warn"
    );
    assert_eq!(
        run_cli(
            &[
                "guard",
                "test",
                "no-rmdir",
                "--repo",
                repo_s,
                "--data-dir",
                data_s
            ],
            None
        )?
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_cli(&["guard", "test", from_s], None)?.status.code(),
        Some(0)
    );
    let dup_add = run_cli(
        &[
            "guard",
            "add",
            "--repo",
            repo_s,
            "--data-dir",
            data_s,
            "--from",
            from_s,
            "--id",
            "dup-rmdir",
        ],
        None,
    )?;
    assert_eq!(dup_add.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&dup_add.stdout).contains("guard_off_control"));
    check_stats_and_promote(tmp.path(), &repo, &data_dir)?;
    Ok(())
}

fn check_stats_and_promote(tmp: &Path, repo: &Path, data_dir: &Path) -> Result<(), Box<dyn Error>> {
    let (repo_s, data_s) = (
        repo.to_str().ok_or("path")?,
        data_dir.to_str().ok_or("path")?,
    );
    let bad_diff = single_file_diff(
        "src/lib.rs",
        &[],
        &["fs::remove_dir_all(a);", "fs::remove_dir_all(b);"],
    );
    let diff_file = tmp.join("change.diff");
    fs::write(&diff_file, &bad_diff)?;
    assert_eq!(
        run_cli(
            &[
                "guard",
                "check",
                "--repo",
                repo_s,
                "--data-dir",
                data_s,
                "--diff",
                diff_file.to_str().ok_or("path")?
            ],
            None
        )?
        .status
        .code(),
        Some(0)
    );
    let wc = run_cli(
        &[
            "guard",
            "check",
            "--repo",
            repo_s,
            "--data-dir",
            data_s,
            "--diff",
            "-",
            "--record-stats",
            "--format",
            "json",
        ],
        Some(bad_diff.as_bytes()),
    )?;
    assert_eq!(wc.status.code(), Some(0));
    let wc_json: Value = serde_json::from_slice(&wc.stdout)?;
    assert_eq!(
        (
            &wc_json["guard_count"],
            &wc_json["warn_count"],
            &wc_json["block_count"]
        ),
        (&Value::from(1), &Value::from(1), &Value::from(0))
    );
    for outcome in ["accepted", "overridden"] {
        assert_eq!(
            run_cli(
                &[
                    "guard",
                    "record",
                    "no-rmdir",
                    "--outcome",
                    outcome,
                    "--repo",
                    repo_s,
                    "--data-dir",
                    data_s
                ],
                None
            )?
            .status
            .code(),
            Some(0)
        );
    }
    verify_list_and_promote(repo, data_dir, &bad_diff)
}

fn verify_list_and_promote(
    repo: &Path,
    data_dir: &Path,
    bad_diff: &str,
) -> Result<(), Box<dyn Error>> {
    let (repo_s, data_s) = (
        repo.to_str().ok_or("path")?,
        data_dir.to_str().ok_or("path")?,
    );
    let paths = init_project(repo, data_dir)?;
    let stats_path = paths.state_dir.join("guard_stats.json");
    assert_eq!(
        serde_json::from_str::<Value>(&fs::read_to_string(&stats_path)?)?,
        serde_json::json!({ "guards": { "no-rmdir": { "fired": 1, "accepted": 1, "overridden": 1 } } })
    );
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&stats_path)?.permissions().mode() & 0o777,
        0o600
    );
    let list_json: Value = serde_json::from_slice(
        &run_cli(
            &[
                "guard",
                "list",
                "--repo",
                repo_s,
                "--data-dir",
                data_s,
                "--format",
                "json",
            ],
            None,
        )?
        .stdout,
    )?;
    assert_eq!(
        (
            &list_json["guards"][0]["fired"],
            &list_json["guards"][0]["accepted"],
            &list_json["guards"][0]["overridden"]
        ),
        (&Value::from(1), &Value::from(1), &Value::from(1))
    );
    assert_eq!(
        run_cli(
            &[
                "guard",
                "promote",
                "no-rmdir",
                "--repo",
                repo_s,
                "--data-dir",
                data_s
            ],
            None
        )?
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_cli(
            &[
                "guard",
                "check",
                "--repo",
                repo_s,
                "--data-dir",
                data_s,
                "--diff",
                "-"
            ],
            Some(bad_diff.as_bytes())
        )?
        .status
        .code(),
        Some(1)
    );
    Ok(())
}

#[test]
fn cli_and_loader_fail_closed_on_corrupt_and_traversal() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let guards_dir = tmp.path().join("guards");
    let mut bad_promo = sample_rust_guard("weak-promo", "dont-rmdir")?;
    bad_promo.safe_examples.clear();
    save_guard(&guards_dir, &bad_promo, false)?;
    let gd_s = guards_dir.to_str().ok_or("path")?;
    assert_eq!(
        run_cli(
            &["guard", "promote", "weak-promo", "--guards-dir", gd_s],
            None
        )?
        .status
        .code(),
        Some(1)
    );
    assert_eq!(
        load_guards_dir(&guards_dir, true)?.guards[0].mode,
        GuardMode::Warn
    );
    assert_eq!(
        run_cli(
            &[
                "guard",
                "check",
                "--guards-dir",
                gd_s,
                "--diff",
                "-",
                "--record-stats"
            ],
            Some(b"")
        )?
        .status
        .code(),
        Some(2)
    );
    assert_eq!(
        run_cli(
            &["guard", "check", "--guards-dir", gd_s, "--diff", "-"],
            Some(b"--- a/../evil.rs\n+++ b/../evil.rs\n@@ -0,0 +1,1 @@\n+x\n")
        )?
        .status
        .code(),
        Some(1)
    );

    let corrupt = guards_dir.join("broken.toml");
    fs::write(&corrupt, "not valid = [toml")?;
    assert_eq!(
        run_cli(
            &["guard", "check", "--guards-dir", gd_s, "--diff", "-"],
            Some(b"")
        )?
        .status
        .code(),
        Some(1)
    );
    assert_eq!(
        run_cli(&["guard", "list", "--guards-dir", gd_s], None)?
            .status
            .code(),
        Some(1)
    );
    fs::remove_file(&corrupt)?;

    assert!(load_guards_dir(&guards_dir.join("..").join("guards"), true).is_err());
    let big_dir = tmp.path().join("big");
    fs::create_dir_all(&big_dir)?;
    fs::write(big_dir.join("big.toml"), vec![b'a'; MAX_GUARD_BYTES + 1])?;
    fs::write(
        big_dir.join("wrong-name.toml"),
        serialize_guard(&sample_rust_guard("actual-id", "dont-rmdir")?)?,
    )?;
    assert_eq!(load_guards_dir(&big_dir, true)?.corrupt.len(), 2);
    Ok(())
}

#[cfg(unix)]
#[test]
fn loader_and_stats_reject_symlinks() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let guards_dir = tmp.path().join("guards");
    save_guard(
        &guards_dir,
        &sample_rust_guard("weak-promo", "dont-rmdir")?,
        false,
    )?;
    let link_dir = tmp.path().join("link-guards");
    std::os::unix::fs::symlink(&guards_dir, &link_dir)?;
    assert!(load_guards_dir(&link_dir, true).is_err());
    assert_eq!(
        run_cli(
            &[
                "guard",
                "check",
                "--guards-dir",
                link_dir.to_str().ok_or("path")?,
                "--diff",
                "-"
            ],
            Some(b"")
        )?
        .status
        .code(),
        Some(1)
    );

    let sym_dir = tmp.path().join("sym-file-guards");
    fs::create_dir_all(&sym_dir)?;
    std::os::unix::fs::symlink(
        guards_dir.join("weak-promo.toml"),
        sym_dir.join("weak-promo.toml"),
    )?;
    assert_eq!(load_guards_dir(&sym_dir, true)?.corrupt.len(), 1);

    let sym_state = tmp.path().join("sym-state");
    fs::create_dir_all(&sym_state)?;
    let target_stats = tmp.path().join("real-stats.json");
    fs::write(&target_stats, "{}\n")?;
    std::os::unix::fs::symlink(&target_stats, sym_state.join("guard_stats.json"))?;
    assert!(load_guard_stats(&sym_state).is_err());
    assert!(update_guard_stats(
        &sym_state,
        &[],
        Some((&NoteId::parse("weak-promo")?, GuardOutcome::Accepted))
    )
    .is_err());
    assert!(reset_guard_stats(&sym_state, &NoteId::parse("weak-promo")?).is_err());
    Ok(())
}

fn python_guard() -> Result<Guard, Box<dyn Error>> {
    Ok(Guard {
        id: NoteId::parse("no-sys-py")?,
        note_id: NoteId::parse("dont-sys")?,
        mode: GuardMode::Block,
        paths: vec!["scripts/**/*.py".to_owned()],
        language: GuardLanguage::Python,
        pattern: "os.system(".to_owned(),
        bad_example: "os.system(cmd)".to_owned(),
        bad_variant: "os . system (other)".to_owned(),
        safe_examples: vec!["subprocess.run([cmd])".to_owned()],
        reverted_hunk_hashes: Vec::new(),
        reason: "Use subprocess".to_owned(),
        evidence: "Security".to_owned(),
        created: TODAY.parse()?,
        owner: "ops".to_owned(),
        conditions: Vec::new(),
    })
}

#[test]
fn zero_context_insertions_use_the_patched_python_file_once() -> Result<(), Box<dyn Error>> {
    let repo = tempfile::tempdir()?;
    fs::create_dir(repo.path().join("scripts"))?;
    let doc = "\"\"\"\nd1\nd2\nd3\n\"\"\"\n";
    let diff = "--- a/scripts/run.py\n+++ b/scripts/run.py\n@@ -0,0 +1,3 @@\n+import os\n+import sys\n+import re\n@@ -5,0 +9 @@\n+os.system(cmd)\n";
    for contents in [
        format!("import os\nimport sys\nimport re\n{doc}os.system(cmd)\n"),
        doc.to_owned(),
    ] {
        fs::write(repo.path().join("scripts/run.py"), contents)?;
        let report =
            check_diff_with_guards_in_repo(&[python_guard()?], vec![], diff, Some(repo.path()))?;
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].match_kind, "pattern");
        assert_eq!(report.findings[0].line, 9);
        assert_eq!(report.block_count, 1);
    }
    Ok(())
}

#[test]
fn conflicting_checkout_prefixes_warn_instead_of_guessing() -> Result<(), Box<dyn Error>> {
    let repo = tempfile::tempdir()?;
    fs::create_dir(repo.path().join("scripts"))?;
    let diff = "--- a/scripts/run.py\n+++ b/scripts/run.py\n@@ -1 +1,2 @@\n x\n+\"\"\"\n@@ -3,0 +5 @@\n+os.system(cmd)\n";
    for middle in ["d1", "\"\"\""] {
        fs::write(
            repo.path().join("scripts/run.py"),
            format!("x\n\"\"\"\n{middle}\nd2\nos.system(cmd)\n\"\"\"\n"),
        )?;
        let report =
            check_diff_with_guards_in_repo(&[python_guard()?], vec![], diff, Some(repo.path()))?;
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].match_kind, "ambiguous_lex_state");
        assert_eq!(report.findings[0].mode, GuardMode::Warn);
    }
    Ok(())
}

#[test]
fn js_regex_literals_do_not_hide_the_next_hunk() -> Result<(), Box<dyn Error>> {
    let repo = tempfile::tempdir()?;
    let guard = Guard {
        language: GuardLanguage::Auto,
        paths: vec!["app.*".to_owned()],
        pattern: "eval(".to_owned(),
        ..sample_rust_guard("no-eval", "dont-eval")?
    };
    for (file, regex) in [
        ("app.ts", r#"s.replace(/`/g, "");"#),
        ("app.js", r"const re = /^\/*/;"),
        ("app.ts", "const re = await /`/;"),
        ("app.js", "function* f() { yield /`/; }"),
    ] {
        fs::write(
            repo.path().join(file),
            format!("{regex}\nconst x = 1;\neval(x);\n"),
        )?;
        let diff = format!("--- a/{file}\n+++ b/{file}\n@@ -1 +1 @@\n-old();\n+{regex}\n@@ -2,0 +3 @@\n+eval(x);\n");
        let report = check_diff_with_guards_in_repo(
            std::slice::from_ref(&guard),
            vec![],
            &diff,
            Some(repo.path()),
        )?;
        assert_eq!(report.findings.len(), 1, "{regex}");
        assert_eq!(report.findings[0].match_kind, "pattern");
        assert_eq!(report.findings[0].line, 3);
    }
    assert_no_findings(
        &guard,
        &single_file_diff("app.js", &[], &[r"return /[/]eval(x)/gi;"]),
    )?;
    let divided = single_file_diff("app.ts", &[], &["const result = a / eval(x) / b;"]);
    assert_eq!(
        check_diff_with_guards(std::slice::from_ref(&guard), vec![], &divided)?.findings[0]
            .match_kind,
        "pattern"
    );
    let jsx_diff = single_file_diff(
        "app.tsx",
        &[],
        &["<td>{row.name}</td><td>{eval(row.expr)}</td>"],
    );
    let jsx_report = check_diff_with_guards(&[guard], vec![], &jsx_diff)?;
    assert_eq!(jsx_report.findings.len(), 1);
    assert_eq!(jsx_report.findings[0].match_kind, "pattern");
    assert_eq!(jsx_report.findings[0].line, 1);
    Ok(())
}

#[test]
fn bare_cr_ends_line_comments_without_splitting_diff_lines() -> Result<(), Box<dyn Error>> {
    for (path, line, pattern) in [
        ("run.py", "# note\ros.system(cmd)", "os.system("),
        ("app.ts", "// note\reval(x)", "eval("),
    ] {
        let guard = Guard {
            language: GuardLanguage::Auto,
            paths: vec![path.to_owned()],
            pattern: pattern.to_owned(),
            ..python_guard()?
        };
        let diff = single_file_diff(path, &[], &[line]);
        let report = check_diff_with_guards(&[guard], vec![], &diff)?;
        assert_eq!(report.block_count, 1, "{path}");
        assert_eq!(report.findings[0].line, 1);
    }
    Ok(())
}

#[test]
fn balanced_docstring_boundaries_without_a_file_warn() -> Result<(), Box<dyn Error>> {
    let diff = "--- a/scripts/run.py\n+++ b/scripts/run.py\n@@ -4,2 +4,3 @@\n \"\"\"\n+os.system(cmd)\n X = \"\"\"\n";
    let report = check_diff_with_guards(&[python_guard()?], vec![], diff)?;
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].match_kind, "ambiguous_lex_state");
    assert_eq!(report.findings[0].mode, GuardMode::Warn);
    assert_eq!(report.findings[0].line, 5);
    Ok(())
}

#[test]
fn guard_check_resolves_explicit_repo_to_the_worktree() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    make_git_repo(&repo)?;
    let guards = tmp.path().join("guards");
    save_guard(&guards, &python_guard()?, false)?;
    fs::create_dir_all(repo.join("packages/foo"))?;
    fs::create_dir(repo.join("scripts"))?;
    fs::write(
        repo.join("scripts/run.py"),
        "\"\"\"\ndoc\n\"\"\"\nos.system(cmd)\n",
    )?;
    let diff =
        b"--- a/scripts/run.py\n+++ b/scripts/run.py\n@@ -3 +3,2 @@\n \"\"\"\n+os.system(cmd)\n";
    let check = |cwd: &Path, arg: &str| -> Result<(), Box<dyn Error>> {
        let out = run_cli_in(
            &[
                "guard",
                "check",
                "--guards-dir",
                guards.to_str().ok_or("path")?,
                "--repo",
                arg,
                "--diff",
                "-",
                "--format",
                "json",
            ],
            Some(diff),
            cwd,
        )?;
        let report: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(report["block_count"], 1, "{arg}: {report}");
        assert_eq!(report["findings"][0]["line"], 4);
        assert_eq!(out.status.code(), Some(1));
        Ok(())
    };
    check(&repo, "packages/foo")?;
    check(&repo.join("packages"), "..")?;
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&repo, tmp.path().join("alias"))?;
        check(tmp.path(), "alias")?;
    }
    Ok(())
}

#[test]
fn added_call_before_identical_context_reports_the_added_line() -> Result<(), Box<dyn Error>> {
    let guard = Guard {
        pattern: "banned_call(".to_owned(),
        ..sample_rust_guard("no-call", "dont-call")?
    };
    let diff = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -9,2 +9,3 @@\n fn f() {\n+banned_call();\n banned_call();\n";
    let report = check_diff_with_guards(&[guard], vec![], diff)?;
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].line, 10);
    Ok(())
}

#[test]
fn mid_docstring_and_block_comment_hunks_with_and_without_repo_context(
) -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let py = python_guard()?;
    let scripts_dir = tmp.path().join("scripts");
    fs::create_dir_all(&scripts_dir)?;

    // Post-patch file: bad call immediately after closing `"""` MUST fire at exact line 5.
    let close_file = scripts_dir.join("close.py");
    fs::write(
        &close_file,
        "def f():\n    \"\"\"\n    doc\n    \"\"\"\n    os.system(cmd)\n",
    )?;
    let close_diff = "--- a/scripts/close.py\n+++ b/scripts/close.py\n@@ -3,2 +3,3 @@\n     doc\n     \"\"\"\n+    os.system(cmd)\n";
    let with_ctx = check_diff_with_guards_in_repo(
        std::slice::from_ref(&py),
        vec![],
        close_diff,
        Some(tmp.path()),
    )?;
    assert_eq!(with_ctx.findings.len(), 1);
    assert_eq!(with_ctx.findings[0].match_kind, "pattern");
    assert_eq!(with_ctx.findings[0].mode, GuardMode::Block);
    assert_eq!(with_ctx.findings[0].line, 5);

    // Pre-patch checkout (CI base) also resolves exact starting state and fires at line 5.
    fs::write(&close_file, "def f():\n    \"\"\"\n    doc\n    \"\"\"\n")?;
    let pre_ctx = check_diff_with_guards_in_repo(
        std::slice::from_ref(&py),
        vec![],
        close_diff,
        Some(tmp.path()),
    )?;
    assert_eq!(pre_ctx.findings.len(), 1);
    assert_eq!(pre_ctx.findings[0].line, 5);

    // Without repo context: MUST NOT silently pass; emits ambiguous_lex_state warning.
    let no_ctx = check_diff_with_guards(std::slice::from_ref(&py), vec![], close_diff)?;
    assert_eq!(no_ctx.findings.len(), 1);
    assert_eq!(no_ctx.findings[0].match_kind, "ambiguous_lex_state");
    assert_eq!(no_ctx.findings[0].mode, GuardMode::Warn);

    let doc_file = scripts_dir.join("doc.py");
    fs::write(
        &doc_file,
        "def f():\n    \"\"\"\n    line1\n    os.system(cmd)\n    \"\"\"\n    pass\n",
    )?;
    let doc_diff = "--- a/scripts/doc.py\n+++ b/scripts/doc.py\n@@ -3,2 +3,3 @@\n     line1\n+    os.system(cmd)\n     \"\"\"\n";
    let doc_res = check_diff_with_guards_in_repo(&[py], vec![], doc_diff, Some(tmp.path()))?;
    assert_eq!(doc_res.findings.len(), 1);
    assert_eq!(doc_res.findings[0].match_kind, "ambiguous_lex_state");
    assert_eq!(doc_res.findings[0].mode, GuardMode::Warn);
    assert!(!doc_res.should_fail());
    Ok(())
}

#[test]
fn mid_rust_block_comment_and_exact_line_numbers() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let src_dir = tmp.path().join("src");
    fs::create_dir_all(&src_dir)?;
    let guard = sample_rust_guard("no-rmdir", "dont-rmdir")?;

    fs::write(
        src_dir.join("c.rs"),
        "fn f() {\n/*\nline\nfs::remove_dir_all(x);\n*/\n}\n",
    )?;
    let inside_diff =
        "--- a/src/c.rs\n+++ b/src/c.rs\n@@ -3,2 +3,3 @@\n line\n+fs::remove_dir_all(x);\n */\n";
    let inside = check_diff_with_guards_in_repo(
        std::slice::from_ref(&guard),
        vec![],
        inside_diff,
        Some(tmp.path()),
    )?;
    assert_eq!(inside.findings.len(), 1);
    assert_eq!(inside.findings[0].match_kind, "ambiguous_lex_state");
    assert_eq!(inside.findings[0].mode, GuardMode::Warn);

    // Closing `*/` followed by bad call MUST fire at exact line 5.
    fs::write(
        src_dir.join("u.rs"),
        "fn f() {\n/*\nline\n*/\nfs::remove_dir_all(x);\n}\n",
    )?;
    let after_diff =
        "--- a/src/u.rs\n+++ b/src/u.rs\n@@ -3,2 +3,3 @@\n line\n */\n+fs::remove_dir_all(x);\n";
    let found = check_diff_with_guards_in_repo(
        std::slice::from_ref(&guard),
        vec![],
        after_diff,
        Some(tmp.path()),
    )?;
    assert_eq!(found.findings.len(), 1);
    assert_eq!(found.findings[0].line, 5);

    // Exact line number inside a multi-line hunk with leading context.
    let ctx_diff = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -10,2 +10,3 @@\n let a = 1;\n let b = 2;\n+let _ = fs::remove_dir_all(x);\n";
    let res = check_diff_with_guards(&[guard], vec![], ctx_diff)?;
    assert_eq!(res.findings.len(), 1);
    assert_eq!(res.findings[0].line, 12);
    Ok(())
}

#[test]
fn admission_gate_enforces_auto_extensions_literals_and_mixed_globs() -> Result<(), Box<dyn Error>>
{
    for ambiguous_glob in ["src/**", "src/*", "src", "src/*.r*"] {
        let mut g = sample_rust_guard("auto-ambig", "dont-1")?;
        g.language = GuardLanguage::Auto;
        g.paths = vec![ambiguous_glob.to_owned()];
        assert!(
            validate_guard(&mut g).is_err(),
            "expected reject: {ambiguous_glob}"
        );
        assert!(!run_admission_gate(&g, &[]).passed);
    }

    // Dead pattern containing a string literal must be rejected in syntax-aware mode.
    let mut lit_pat = sample_rust_guard("lit-pat", "dont-1")?;
    lit_pat.pattern = "Command::new(\"rm\")".to_owned();
    lit_pat.bad_example = "Command::new(\"rm\");".to_owned();
    lit_pat.bad_variant = "Command :: new (\"rm\");".to_owned();
    assert!(validate_guard(&mut lit_pat).is_err());
    assert!(!run_admission_gate(&lit_pat, &[]).passed);

    // Mixed globs gate BOTH Markdown (text) and Rust (including comment_to_code).
    let mut mixed = sample_rust_guard("mixed-g", "dont-1")?;
    mixed.language = GuardLanguage::Auto;
    mixed.paths = vec!["docs/**/*.md".to_owned(), "src/**/*.rs".to_owned()];
    validate_guard(&mut mixed)?;
    // `safe_examples[1]` is a string literal: passes Rust, caught in Markdown (text).
    let lit_safe_report = run_admission_gate(&mixed, &[]);
    assert!(!lit_safe_report.passed);
    assert!(lit_safe_report
        .checks
        .iter()
        .any(|c| c.name == "safe_examples" && !c.passed && c.detail.contains("(text)")));
    assert!(lit_safe_report
        .checks
        .iter()
        .any(|c| c.name == "safe_examples" && c.passed && c.detail.contains("(rust)")));
    mixed.safe_examples = vec!["let _ = fs::remove_file(target);".to_owned()];
    let report = run_admission_gate(&mixed, &[]);
    assert!(report.passed, "{:?}", report.checks);
    assert!(report
        .checks
        .iter()
        .any(|c| c.name == "comment_to_code" && c.detail.contains("(rust)")));
    assert!(report
        .checks
        .iter()
        .any(|c| c.name == "bad_example" && c.detail.contains("(text)")));
    assert!(report
        .checks
        .iter()
        .any(|c| c.name == "bad_example" && c.detail.contains("(rust)")));

    let mut mixed_lit = mixed;
    mixed_lit.pattern = "Command::new(\"rm\")".to_owned();
    assert!(validate_guard(&mut mixed_lit).is_err());
    Ok(())
}

#[test]
fn bare_cr_and_bad_octal_never_panic_and_invalid_hash_redacts_secret() -> Result<(), Box<dyn Error>>
{
    let tmp = tempfile::tempdir()?;
    let guards_dir = tmp.path().join("guards");
    save_guard(
        &guards_dir,
        &sample_rust_guard("no-rmdir", "dont-rmdir")?,
        false,
    )?;
    let gd_s = guards_dir.to_str().ok_or("path")?;

    // Exact bare-CR + malformed octal input from review must never panic (exit != 101).
    let poisoned = b"--- a/x.rs\n+++ b/x.rs\n@@ -0,0 +1,2 @@\n+a\r+b\n+++ \"b/\\0  \"\n";
    let out = run_cli(
        &["guard", "check", "--guards-dir", gd_s, "--diff", "-"],
        Some(poisoned),
    )?;
    assert_ne!(out.status.code(), Some(101));

    // Malformed octal header outside hunk returns MalformedDiff cleanly without panic.
    let bad_octal = "--- a/x.rs\n+++ \"b/\\0  \"\n@@ -0,0 +1,1 @@\n+a\n";
    assert!(check_diff_with_guards(&[], vec![], bad_octal).is_err());

    // Invalid reverted_hunk_hash must never echo a pasted secret.
    let secret = format!("ghp_{}", "A1b2C3d4E5f6G7h8I9j0K1L2");
    let mut g = sample_rust_guard("bad-hash", "dont-1")?;
    g.reverted_hunk_hashes = vec![secret.clone()];
    let err = validate_guard(&mut g)
        .err()
        .ok_or("expected invalid hash error")?;
    assert!(!err.to_string().contains(&secret));
    Ok(())
}

#[cfg(unix)]
#[test]
fn symlinked_ancestors_allow_real_guards_but_link_targets_fail() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let real_dir = tmp.path().join("real");
    let sub_dir = real_dir.join("sub");
    fs::create_dir_all(&sub_dir)?;
    let link_dir = tmp.path().join("link");
    std::os::unix::fs::symlink(&real_dir, &link_dir)?;

    let link_s = link_dir.to_str().ok_or("path")?;
    let link_sub = format!("{link_s}/sub");

    let guards = Path::new(&link_sub);
    let guard = sample_rust_guard("weak-promo", "dont-rmdir")?;
    save_guard(guards, &guard, false)?;
    assert_eq!(load_guards_dir(guards, true)?.guards.len(), 1);
    let result = run_cli(
        &["guard", "check", "--guards-dir", &link_sub, "--diff", "-"],
        Some(b""),
    )?;
    assert!(result.status.success());
    let file = guards.join("weak-promo.toml");
    let result = run_cli(
        &[
            "guard",
            "test",
            file.to_str().ok_or("path")?,
            "--guards-dir",
            &link_sub,
        ],
        None,
    )?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let linked_file = guards.join("linked.toml");
    std::os::unix::fs::symlink(&file, &linked_file)?;
    std::os::unix::fs::symlink(&file, guards.join(".hidden"))?;
    std::os::unix::fs::symlink(&file, guards.join(".#weak-promo.toml"))?;
    std::os::unix::fs::symlink(&file, guards.join("README.md"))?;
    let loaded = load_guards_dir(guards, true)?;
    assert_eq!(loaded.corrupt.len(), 1);
    assert_eq!(loaded.corrupt[0].file_name, "linked.toml");
    for suffix in ["", "/", "/."] {
        let candidate = format!("{}{suffix}", linked_file.display());
        let out = run_cli(&["guard", "test", &candidate], None)?;
        assert_eq!(out.status.code(), Some(1), "{candidate}");
    }

    let mut targets = vec![link_s];
    if Path::new("/bin").is_symlink() {
        targets.push("/bin");
    }
    for target in targets {
        for suffix in ["", "/", "/."] {
            let candidate = format!("{target}{suffix}");
            assert!(
                load_guards_dir(Path::new(&candidate), true).is_err(),
                "{candidate}"
            );
            let res = run_cli(
                &["guard", "check", "--guards-dir", &candidate, "--diff", "-"],
                Some(b""),
            )?;
            assert_eq!(res.status.code(), Some(1), "{candidate}");
        }
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn private_guards_and_stats_allow_symlinked_data_ancestors() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let link_dir = tmp.path().join("link");
    std::os::unix::fs::symlink(tmp.path(), &link_dir)?;
    let guard = sample_rust_guard("weak-promo", "dont-rmdir")?;
    let repo = tmp.path().join("repo");
    make_git_repo(&repo)?;
    let data = link_dir.join("data");
    let paths = init_project(&repo, &data)?;
    save_guard(&paths.root_dir.join("guards"), &guard, false)?;
    let diff = single_file_diff("src/lib.rs", &[], &["fs::remove_dir_all(x);"]);
    let out = run_cli(
        &[
            "guard",
            "check",
            "--repo",
            repo.to_str().ok_or("path")?,
            "--data-dir",
            data.to_str().ok_or("path")?,
            "--diff",
            "-",
            "--record-stats",
        ],
        Some(diff.as_bytes()),
    )?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        load_guard_stats(&paths.state_dir)?.guards["weak-promo"].fired,
        1
    );
    let linked_state = data.join("linked-state");
    let target = tmp.path().join("other");
    fs::create_dir(&target)?;
    std::os::unix::fs::symlink(&target, &linked_state)?;
    assert!(load_guard_stats(&linked_state).is_err());
    assert!(update_guard_stats(&linked_state, &[], None).is_err());
    assert_eq!(fs::read_dir(&target)?.count(), 0);
    Ok(())
}

#[test]
fn guard_check_record_stats_excludes_ambiguous_lex_state_warnings() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    make_git_repo(&repo)?;
    let data = tmp.path().join("data");
    let paths = init_project(&repo, &data)?;
    let guard = python_guard()?;
    let guard_id = guard.id.as_str().to_owned();
    save_guard(&paths.root_dir.join("guards"), &guard, false)?;

    fs::create_dir_all(repo.join("scripts"))?;
    fs::write(
        repo.join("scripts/run.py"),
        "x\n\"\"\"\nd1\nd2\nos.system(cmd)\n\"\"\"\n",
    )?;
    let ambiguous_diff = "--- a/scripts/run.py\n+++ b/scripts/run.py\n@@ -1 +1,2 @@\n x\n+\"\"\"\n@@ -3,0 +5 @@\n+os.system(cmd)\n";
    let amb_out = run_cli(
        &[
            "guard",
            "check",
            "--repo",
            repo.to_str().ok_or("path")?,
            "--data-dir",
            data.to_str().ok_or("path")?,
            "--diff",
            "-",
            "--record-stats",
            "--format",
            "json",
        ],
        Some(ambiguous_diff.as_bytes()),
    )?;
    assert!(
        amb_out.status.success(),
        "{}",
        String::from_utf8_lossy(&amb_out.stderr)
    );
    let amb_json: serde_json::Value = serde_json::from_slice(&amb_out.stdout)?;
    assert_eq!(amb_json["findings"][0]["match_kind"], "ambiguous_lex_state");
    assert_eq!(
        load_guard_stats(&paths.state_dir)?
            .guards
            .get(&guard_id)
            .map_or(0, |c| c.fired),
        0
    );

    let real_diff = single_file_diff("scripts/run.py", &[], &["os.system(cmd)"]);
    let real_out = run_cli(
        &[
            "guard",
            "check",
            "--repo",
            repo.to_str().ok_or("path")?,
            "--data-dir",
            data.to_str().ok_or("path")?,
            "--diff",
            "-",
            "--record-stats",
        ],
        Some(real_diff.as_bytes()),
    )?;
    assert_eq!(real_out.status.code(), Some(1));
    assert_eq!(
        load_guard_stats(&paths.state_dir)?.guards[&guard_id].fired,
        1
    );
    Ok(())
}

#[test]
fn condition_regression_catches_removed_safety_check_and_added_risk() -> Result<(), Box<dyn Error>>
{
    let sizes_guard = Guard {
        id: NoteId::parse("sizes-auto-lazy")?,
        note_id: NoteId::parse("dont-sizes-auto")?,
        mode: GuardMode::Warn,
        paths: vec!["src/lib/photo-sizes.ts".to_owned()],
        language: GuardLanguage::Text,
        pattern: "`auto, ${sizes}`".to_owned(),
        bad_example: "return view === \"gallery\" ? `auto, ${sizes}` : sizes;".to_owned(),
        bad_variant: "return view === 'gallery' ? `auto, ${sizes}` : sizes;".to_owned(),
        safe_examples: vec![
            "return view === \"gallery\" && loading === \"lazy\" ? `auto, ${sizes}` : sizes;"
                .to_owned(),
        ],
        reverted_hunk_hashes: Vec::new(),
        reason: "sizes=auto requires loading=\"lazy\"".to_owned(),
        evidence: "photo-sizes regression".to_owned(),
        created: TODAY.parse()?,
        owner: "core".to_owned(),
        conditions: vec![GuardCondition::UnlessContains {
            pattern: "loading === \"lazy\"".to_owned(),
        }],
    };
    assert!(run_admission_gate(&sizes_guard, &[]).passed);

    let mistake = single_file_diff(
        "src/lib/photo-sizes.ts",
        &["  return view === \"gallery\" && scale === 1 && loading === \"lazy\" ? `auto, ${sizes}` : sizes;"],
        &["  return view === \"gallery\" && scale === 1 ? `auto, ${sizes}` : sizes;"],
    );
    let mistake_report =
        check_diff_with_guards(std::slice::from_ref(&sizes_guard), vec![], &mistake)?;
    assert_eq!(mistake_report.findings.len(), 1);
    assert_eq!(mistake_report.findings[0].match_kind, "pattern");

    let fix = single_file_diff(
        "src/lib/photo-sizes.ts",
        &["  return view === \"gallery\" && scale === 1 ? `auto, ${sizes}` : sizes;"],
        &["  return view === \"gallery\" && scale === 1 && loading === \"lazy\" ? `auto, ${sizes}` : sizes;"],
    );
    assert_no_findings(&sizes_guard, &fix)?;

    let untouched = "--- a/src/lib/photo-sizes.ts\n+++ b/src/lib/photo-sizes.ts\n@@ -1,2 +1,3 @@\n return view === \"gallery\" ? `auto, ${sizes}` : sizes;\n+const note = 1;\n return sizes;\n";
    assert_no_findings(&sizes_guard, untouched)?;

    let mut unless_rust = sample_rust_guard("no-rmdir-unless", "dont-rmdir")?;
    unless_rust.conditions = vec![GuardCondition::UnlessContains {
        pattern: "allow_cleanup".to_owned(),
    }];
    unless_rust.bad_example =
        "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -10,3 +10,2 @@\n fs::remove_dir_all(tmp);\n-allow_cleanup();\n }\n"
            .to_owned();
    unless_rust.bad_variant =
        "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -2,1 +2,1 @@\n-fs::remove_dir_all(tmp); allow_cleanup();\n+fs::remove_dir_all(tmp);\n"
            .to_owned();
    let unless_gate = run_admission_gate(&unless_rust, &[]);
    assert!(unless_gate.passed, "{:?}", unless_gate.checks);
    assert!(unless_gate
        .checks
        .iter()
        .any(|c| c.name == "comment_to_code" && c.passed));
    let pure_delete = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -10,4 +10,3 @@\n fn f() {\n   fs::remove_dir_all(tmp);\n-  allow_cleanup();\n }\n";
    let del_report = check_diff_with_guards(&[unless_rust], vec![], pure_delete)?;
    assert_eq!(del_report.findings.len(), 1);
    assert_eq!(del_report.findings[0].line, 11);

    let mut also_rust = sample_rust_guard("no-rmdir-also-reg", "dont-rmdir")?;
    also_rust.conditions = vec![GuardCondition::AlsoContains {
        pattern: "env::temp_dir".to_owned(),
    }];
    let added_risk = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -5,2 +5,3 @@\n fs::remove_dir_all(target);\n+let _ = env::temp_dir();\n }\n";
    let also_report = check_diff_with_guards(&[also_rust], vec![], added_risk)?;
    assert_eq!(also_report.findings.len(), 1);
    Ok(())
}

#[test]
fn go_directives_preserved_while_prose_comments_ignored() -> Result<(), Box<dyn Error>> {
    let nolint = Guard {
        id: NoteId::parse("no-nolint-gosec")?,
        note_id: NoteId::parse("dont-nolint")?,
        mode: GuardMode::Warn,
        paths: vec!["**/*_test.go".to_owned()],
        language: GuardLanguage::Go,
        pattern: "//nolint:gosec".to_owned(),
        bad_example: "cmd := exec.CommandContext(ctx, \"git\", args...) //nolint:gosec // test"
            .to_owned(),
        bad_variant: "cmd := exec.CommandContext(ctx, \"go\", \"build\")  //nolint:gosec"
            .to_owned(),
        safe_examples: vec![
            "cmd := exec.CommandContext(ctx, \"git\", args...)".to_owned(),
            "// Note: never add //nolint:gosec directives in tests.".to_owned(),
            "/* //nolint:gosec */".to_owned(),
            "s := \"//nolint:gosec\"".to_owned(),
            "raw := `//nolint:gosec`".to_owned(),
        ],
        reverted_hunk_hashes: Vec::new(),
        reason: "Use path-scoped linter exclusions.".to_owned(),
        evidence: "Go test lint rule".to_owned(),
        created: TODAY.parse()?,
        owner: "core".to_owned(),
        conditions: Vec::new(),
    };
    let nolint_gate = run_admission_gate(&nolint, &[]);
    assert!(nolint_gate.passed, "{:?}", nolint_gate.checks);
    assert!(nolint_gate
        .checks
        .iter()
        .any(|c| c.name == "comment_to_code" && c.passed));

    let go_diff = single_file_diff(
        "internal/harness/harness_test.go",
        &["cmd := exec.CommandContext(ctx, \"go\", \"build\")"],
        &["cmd := exec.CommandContext(ctx, \"go\", \"build\") //nolint:gosec // reason"],
    );
    assert_eq!(
        check_diff_with_guards(std::slice::from_ref(&nolint), vec![], &go_diff)?
            .findings
            .len(),
        1
    );
    assert_no_findings(
        &nolint,
        &single_file_diff(
            "internal/harness/harness_test.go",
            &[],
            &["// Note: never add //nolint:gosec directives in tests."],
        ),
    )?;
    assert_ne!(
        hash_normalized_code_lines("cmd := f() //nolint:gosec // one", GuardLanguage::Go),
        hash_normalized_code_lines("cmd := f()", GuardLanguage::Go)
    );
    assert_eq!(
        hash_normalized_code_lines("cmd := f() //nolint:gosec // one", GuardLanguage::Go),
        hash_normalized_code_lines("cmd := f() //nolint:gosec // two", GuardLanguage::Go)
    );

    let pragma = Guard {
        id: NoteId::parse("no-go-noinline")?,
        note_id: NoteId::parse("dont-pragma")?,
        mode: GuardMode::Warn,
        paths: vec!["**/*.go".to_owned()],
        language: GuardLanguage::Go,
        pattern: "//go:noinline".to_owned(),
        bad_example: "//go:noinline".to_owned(),
        bad_variant: "//go:noinline // keep frame".to_owned(),
        safe_examples: vec!["// note about //go:noinline".to_owned()],
        reverted_hunk_hashes: Vec::new(),
        reason: "Avoid disabling inlining on hot path.".to_owned(),
        evidence: "Go pragma check".to_owned(),
        created: TODAY.parse()?,
        owner: "core".to_owned(),
        conditions: Vec::new(),
    };
    let pragma_gate = run_admission_gate(&pragma, &[]);
    assert!(pragma_gate.passed, "{:?}", pragma_gate.checks);

    let build_linux = Guard {
        id: NoteId::parse("no-go-build-linux")?,
        note_id: NoteId::parse("dont-pragma")?,
        mode: GuardMode::Warn,
        paths: vec!["**/*.go".to_owned()],
        language: GuardLanguage::Go,
        pattern: "//go:build linux".to_owned(),
        bad_example: "//go:build linux".to_owned(),
        bad_variant: "//go:build linux // linux only".to_owned(),
        safe_examples: vec![
            "//go:build windows".to_owned(),
            "// note about //go:build linux".to_owned(),
        ],
        reverted_hunk_hashes: Vec::new(),
        reason: "Avoid linux-only build tag here.".to_owned(),
        evidence: "Go build tag check".to_owned(),
        created: TODAY.parse()?,
        owner: "core".to_owned(),
        conditions: Vec::new(),
    };
    let build_gate = run_admission_gate(&build_linux, &[]);
    assert!(build_gate.passed, "{:?}", build_gate.checks);
    assert_no_findings(
        &build_linux,
        &single_file_diff("pkg/run.go", &[], &["//go:build windows"]),
    )?;
    assert_eq!(
        check_diff_with_guards(
            &[build_linux],
            vec![],
            &single_file_diff("pkg/run.go", &[], &["//go:build linux // trailing"]),
        )?
        .findings
        .len(),
        1
    );
    assert_ne!(
        hash_normalized_code_lines("//go:embed a.txt", GuardLanguage::Go),
        hash_normalized_code_lines("//go:embed b.txt", GuardLanguage::Go)
    );
    assert_eq!(
        hash_normalized_code_lines("//go:build linux // one", GuardLanguage::Go),
        hash_normalized_code_lines("//go:build linux // two", GuardLanguage::Go)
    );
    Ok(())
}

#[test]
fn admission_gate_explains_syntax_aware_literal_mismatch() -> Result<(), Box<dyn Error>> {
    let ts_guard = Guard {
        id: NoteId::parse("no-emdash-env")?,
        note_id: NoteId::parse("dont-emdash-env")?,
        mode: GuardMode::Warn,
        paths: vec!["src/cms/*.ts".to_owned()],
        language: GuardLanguage::Typescript,
        pattern: "emdash-env".to_owned(),
        bad_example: "import type { Photo } from \"../../emdash-env\";".to_owned(),
        bad_variant: "import type { Photo } from \"emdash\";".to_owned(),
        safe_examples: vec!["export const ok = true;".to_owned()],
        reverted_hunk_hashes: Vec::new(),
        reason: "Use public types instead of generated declarations.".to_owned(),
        evidence: "clean checkout failure".to_owned(),
        created: TODAY.parse()?,
        owner: "core".to_owned(),
        conditions: Vec::new(),
    };
    let report = run_admission_gate(&ts_guard, &[]);
    assert!(!report.passed);
    let bad_chk = report
        .checks
        .iter()
        .find(|c| c.name == "bad_example")
        .ok_or("missing bad_example check")?;
    assert!(!bad_chk.passed);
    assert!(
        bad_chk
            .detail
            .contains("string/template literal or comment")
            && bad_chk.detail.contains("language = \"text\""),
        "unexpected bad_example detail: {}",
        bad_chk.detail
    );

    let var_chk = report
        .checks
        .iter()
        .find(|c| c.name == "bad_variant")
        .ok_or("missing bad_variant check")?;
    assert!(!var_chk.passed);
    assert!(
        !var_chk
            .detail
            .contains("string/template literal or comment"),
        "unexpected literal hint on non-matching variant: {}",
        var_chk.detail
    );
    Ok(())
}

fn run_cli_with_data_env(args: &[&str], data_dir: &Path) -> Result<Output, Box<dyn Error>> {
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .env("PASSDOWN_DATA_DIR", data_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    Ok(cmd.spawn()?.wait_with_output()?)
}

fn is_yaml_block_scalar(value: &str) -> bool {
    let head = value.split('#').next().unwrap_or(value).trim();
    let Some(rest) = head.strip_prefix('|').or_else(|| head.strip_prefix('>')) else {
        return false;
    };
    rest.chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '-' | '+'))
}

fn extract_run_lines(yaml: &str) -> Vec<&str> {
    let mut run_lines = Vec::new();
    let mut block_indent: Option<usize> = None;
    for line in yaml.lines() {
        let trimmed_end = line.trim_end();
        let trimmed = trimmed_end.trim_start();
        let indent = trimmed_end.len() - trimmed.len();
        if let Some(base_indent) = block_indent {
            if trimmed.is_empty() || indent > base_indent {
                run_lines.push(line);
                continue;
            }
            block_indent = None;
        }
        let content = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        let key_indent = indent + (trimmed.len() - content.len());
        if let Some(rest) = content.strip_prefix("run:") {
            let value = rest.trim_start();
            run_lines.push(value);
            if is_yaml_block_scalar(value) {
                block_indent = Some(key_indent);
            }
        }
    }
    run_lines
}

fn pipes_to_shell(line: &str) -> bool {
    if line.contains("<(curl") || line.contains("<(wget") {
        return true;
    }
    let scrubbed = line.replace("||", " ").replace("|&", "|");
    scrubbed.split('|').skip(1).any(|segment| {
        let mut tokens = segment.split_whitespace();
        let mut cmd = tokens.next();
        while matches!(cmd, Some("env" | "sudo" | "command")) {
            cmd = tokens.next();
        }
        matches!(
            cmd,
            Some("sh" | "bash" | "/bin/sh" | "/bin/bash" | "/usr/bin/sh" | "/usr/bin/bash")
        )
    })
}

#[test]
fn ci_template_enforces_base_sha_policy_and_safe_workflow_guards() -> Result<(), Box<dyn Error>> {
    let template_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("integrations")
        .join("github-actions")
        .join("passdown-pr-check.yml");
    let raw = fs::read_to_string(&template_path)?;
    let yaml = raw.replace("\r\n", "\n");

    assert!(
        yaml.contains("pull_request:") && !yaml.contains("pull_request_target"),
        "template must use pull_request and never pull_request_target"
    );
    for event_type in [
        "opened",
        "synchronize",
        "reopened",
        "ready_for_review",
        "edited",
    ] {
        assert!(yaml.contains(event_type), "missing event type {event_type}");
    }
    assert_eq!(
        yaml.matches("permissions:").count(),
        1,
        "template must declare only a single read-only permissions block"
    );
    for required in [
        "permissions:\n  contents: read",
        "concurrency:",
        "cancel-in-progress: true",
        "runs-on: ubuntu-latest",
        "fetch-depth: 0",
        "rm -rf -- .passdown-base",
        "ref: ${{ github.event.pull_request.base.sha }}",
        "path: .passdown-base",
        "sparse-checkout:",
        ".passdown/guards",
        ".passdown/notes",
        "sparse-checkout-cone-mode: false",
        "PASSDOWN_VERSION: \"<PINNED_VERSION>\"",
        "PASSDOWN_SHA256: \"<PINNED_SHA256>\"",
        "sha256sum -c -",
        "BASE_SHA: ${{ github.event.pull_request.base.sha }}",
        "HEAD_SHA: ${{ github.event.pull_request.head.sha }}",
        "DIFF_FILE=\"$(mktemp)\"",
        "trap 'rm -f -- \"$DIFF_FILE\"' EXIT",
        "if [ -L .passdown-base ] || [ ! -d .passdown-base ] || [ -L .passdown-base/.git ] || [ ! -d .passdown-base/.git ]; then",
        "base_checkout_sha=\"$(git -C .passdown-base rev-parse HEAD)\"",
        "if [ \"$base_checkout_sha\" != \"$BASE_SHA\" ]; then",
        "git --attr-source=HEAD^1 diff --no-color --no-ext-diff --no-textconv HEAD^1 HEAD -- > \"$DIFF_FILE\"",
        "git --attr-source=\"$BASE_SHA\" diff --no-color --no-ext-diff --no-textconv \"${BASE_SHA}...${HEAD_SHA}\" -- > \"$DIFF_FILE\"",
        "passdown pr-check --repo . --notes-dir .passdown-base/.passdown/notes --diff \"$DIFF_FILE\" || status=$?",
        "passdown guard check --repo . --guards-dir .passdown-base/.passdown/guards --diff \"$DIFF_FILE\" || status=$?",
        "exit \"$status\"",
    ] {
        assert!(yaml.contains(required), "missing required snippet: {required}");
    }
    let first_checkout = yaml
        .find("fetch-depth: 0")
        .ok_or("missing first checkout")?;
    let clear_base = yaml
        .find("rm -rf -- .passdown-base")
        .ok_or("missing .passdown-base cleanup")?;
    let second_checkout = yaml
        .find("path: .passdown-base")
        .ok_or("missing second checkout")?;
    assert!(
        first_checkout < clear_base && clear_base < second_checkout,
        "rm -rf -- .passdown-base must run between the two checkouts"
    );
    assert!(
        !yaml.contains("rm -rf -- .passdown-base/"),
        "rm -rf -- .passdown-base must not have a trailing slash"
    );
    assert!(
        yaml.matches("persist-credentials: false").count() >= 2,
        "both checkouts must set persist-credentials: false"
    );
    assert!(
        !yaml.contains("continue-on-error: true") && !yaml.contains("|| true"),
        "template must remain fail-closed"
    );
    assert!(
        !yaml.lines().any(pipes_to_shell),
        "template must not pipe downloads into a shell"
    );

    let run_lines = extract_run_lines(&yaml);
    assert!(!run_lines.is_empty(), "expected at least one run: step");
    for line in run_lines {
        assert!(
            !line.contains("${{"),
            "raw workflow expression inside run: line: {line}"
        );
    }
    Ok(())
}

fn git_ok(repo: &Path, args: &[&str]) -> Result<Vec<u8>, Box<dyn Error>> {
    let out = Command::new("git")
        .arg("-c")
        .arg("core.autocrlf=false")
        .arg("-c")
        .arg("commit.gpgsign=false")
        .arg("-C")
        .arg(repo)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(out.stdout)
}

#[test]
fn git_attr_source_blocks_pr_gitattributes_diff_bypass() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let empty_data = tmp.path().join("empty-data");
    fs::create_dir_all(repo.join("src"))?;

    let _ = git_ok(&repo, &["init", "-b", "main"])?;
    let _ = git_ok(&repo, &["config", "user.name", "Test User"])?;
    let _ = git_ok(&repo, &["config", "user.email", "test@example.com"])?;
    fs::write(repo.join("src/lib.rs"), "pub fn safe_op() {}\n")?;
    let _ = git_ok(&repo, &["add", "."])?;
    let _ = git_ok(&repo, &["commit", "-m", "base"])?;
    let base_sha = String::from_utf8(git_ok(&repo, &["rev-parse", "HEAD"])?)?
        .trim()
        .to_owned();

    // PR branch disables diff output for Rust files and introduces the banned call.
    let _ = git_ok(&repo, &["checkout", "-b", "pr"])?;
    fs::write(repo.join(".gitattributes"), "*.rs -diff\n")?;
    fs::write(
        repo.join("src/lib.rs"),
        "pub fn safe_op() {\n    let _ = fs::remove_dir_all(target);\n}\n",
    )?;
    let _ = git_ok(&repo, &["add", "."])?;
    let _ = git_ok(&repo, &["commit", "-m", "pr"])?;
    let head_sha = String::from_utf8(git_ok(&repo, &["rev-parse", "HEAD"])?)?
        .trim()
        .to_owned();

    let base_guards = tmp.path().join("base-guards");
    let mut block_guard = sample_rust_guard("no-rmdir", "dont-rmdir")?;
    block_guard.mode = GuardMode::Block;
    save_guard(&base_guards, &block_guard, false)?;

    let range = format!("{base_sha}...{head_sha}");
    let attr_arg = format!("--attr-source={base_sha}");
    let bypassed_diff = git_ok(
        &repo,
        &[
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            &range,
            "--",
        ],
    )?;
    let protected_diff = git_ok(
        &repo,
        &[
            &attr_arg,
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            &range,
            "--",
        ],
    )?;

    let (bypass_path, protect_path) = (
        tmp.path().join("bypass.diff"),
        tmp.path().join("protect.diff"),
    );
    fs::write(&bypass_path, bypassed_diff)?;
    fs::write(&protect_path, protected_diff)?;

    let (repo_s, guards_s, bypass_s, protect_s) = (
        repo.to_str().ok_or("repo utf8")?,
        base_guards.to_str().ok_or("guards utf8")?,
        bypass_path.to_str().ok_or("bypass utf8")?,
        protect_path.to_str().ok_or("protect utf8")?,
    );
    let check_diff = |diff_s: &str| {
        run_cli_with_data_env(
            &[
                "guard",
                "check",
                "--repo",
                repo_s,
                "--guards-dir",
                guards_s,
                "--diff",
                diff_s,
                "--format",
                "json",
            ],
            &empty_data,
        )
    };

    // Without --attr-source, PR `.gitattributes` `-diff` turns the hunk into a
    // binary summary, which `guard check` now fails closed on as `binary_diff`.
    let suppressed = check_diff(bypass_s)?;
    assert_eq!(suppressed.status.code(), Some(1));
    let suppressed_json: Value = serde_json::from_slice(&suppressed.stdout)?;
    assert_eq!(suppressed_json["block_count"], 1);
    assert_eq!(suppressed_json["findings"][0]["guard_id"], "no-rmdir");
    assert_eq!(suppressed_json["findings"][0]["match_kind"], "binary_diff");

    // With --attr-source=<base>, guard check inspects the real text hunk and matches the pattern.
    let caught = check_diff(protect_s)?;
    assert_eq!(caught.status.code(), Some(1));
    let caught_json: Value = serde_json::from_slice(&caught.stdout)?;
    assert_eq!(caught_json["block_count"], 1);
    assert_eq!(caught_json["findings"][0]["guard_id"], "no-rmdir");
    assert_eq!(caught_json["findings"][0]["match_kind"], "pattern");
    Ok(())
}

fn write_shared_note_fixture(
    notes_dir: &Path,
    src_rel: &str,
    src_text: &str,
) -> Result<(), Box<dyn Error>> {
    fs::create_dir_all(notes_dir)?;
    let note = Note {
        header: NoteHeader {
            id: NoteId::parse("dont-rmdir")?,
            label: Label::Dont,
            evidence: Evidence::Measured,
            owner: "backend".to_owned(),
            author: "backend".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Team,
            created: TODAY.parse()?,
            last_worked_on: None,
            expires: None,
            links: Vec::new(),
            trigger_phrases: Vec::new(),
            not_read: Vec::new(),
            pinned_to: vec![PinTarget {
                kind: PinKind::File,
                value: src_rel.to_owned(),
            }],
            sources: vec![Source {
                kind: SourceKind::Code,
                location: src_rel.to_owned(),
                version: None,
                file_sha256: Some(sha256_normalized(src_text)),
                quotes: vec!["pub fn safe_op() {}".to_owned()],
                section: None,
                command_claim: None,
                symbol: None,
            }],
        },
        body: "Avoid recursive directory deletion.".to_owned(),
    };
    fs::write(notes_dir.join("dont-rmdir.md"), serialize_note(&note)?)?;
    Ok(())
}

fn verify_base_notes_pr_check(
    pr_repo: &Path,
    base_notes: &Path,
    src_path: &Path,
    diff_path: &Path,
    empty_data: &Path,
) -> Result<(), Box<dyn Error>> {
    let (pr_repo_s, base_notes_s, diff_s) = (
        pr_repo.to_str().ok_or("pr_repo utf8")?,
        base_notes.to_str().ok_or("base_notes utf8")?,
        diff_path.to_str().ok_or("diff utf8")?,
    );
    let args = [
        "pr-check",
        "--repo",
        pr_repo_s,
        "--notes-dir",
        base_notes_s,
        "--diff",
        diff_s,
        "--today",
        TODAY,
        "--format",
        "json",
    ];
    let ok_out = run_cli_with_data_env(&args, empty_data)?;
    assert_eq!(ok_out.status.code(), Some(0));
    let ok_json: Value = serde_json::from_slice(&ok_out.stdout)?;
    assert_eq!(ok_json["affected_count"], 1);
    assert_eq!(ok_json["broken_count"], 0);
    assert_eq!(ok_json["notes"][0]["id"], "dont-rmdir");
    assert_eq!(ok_json["notes"][0]["verdict"], "valid");

    // Modifying the quoted line breaks the base note and exits 1 without passdown init.
    fs::write(src_path, "pub fn renamed_op() {}\n")?;
    let broken_out = run_cli_with_data_env(&args, empty_data)?;
    assert_eq!(broken_out.status.code(), Some(1));
    let broken_json: Value = serde_json::from_slice(&broken_out.stdout)?;
    assert_eq!(broken_json["broken_count"], 1);
    assert_eq!(broken_json["notes"][0]["id"], "dont-rmdir");
    assert_eq!(broken_json["notes"][0]["broken"], true);
    Ok(())
}

#[test]
fn base_policy_catches_guard_weakening_pr_on_uninitialized_checkout() -> Result<(), Box<dyn Error>>
{
    let tmp = tempfile::tempdir()?;
    let pr_repo = tmp.path().join("pr-checkout");
    let empty_data = tmp.path().join("empty-data");
    make_git_repo(&pr_repo)?;

    let src_rel = "src/lib.rs";
    let src_path = pr_repo.join(src_rel);
    fs::create_dir_all(src_path.parent().ok_or("missing src parent")?)?;
    let src_text = "pub fn safe_op() {}\n";
    fs::write(&src_path, src_text)?;

    // Base checkout carries the trusted block-mode guard and shared note.
    let base_dir = pr_repo.join(".passdown-base").join(".passdown");
    let base_guards = base_dir.join("guards");
    let base_notes = base_dir.join("notes");
    let mut block_guard = sample_rust_guard("no-rmdir", "dont-rmdir")?;
    block_guard.mode = GuardMode::Block;
    save_guard(&base_guards, &block_guard, false)?;
    write_shared_note_fixture(&base_notes, src_rel, src_text)?;

    // PR checkout tampers with .passdown/guards (downgrades block -> warn) and adds the banned call.
    let pr_guards = pr_repo.join(".passdown").join("guards");
    save_guard(
        &pr_guards,
        &sample_rust_guard("no-rmdir", "dont-rmdir")?,
        false,
    )?;
    let diff_path = tmp.path().join("pr.diff");
    fs::write(
        &diff_path,
        single_file_diff(src_rel, &[], &["let _ = fs::remove_dir_all(target);"]),
    )?;

    let (pr_repo_s, base_guards_s, pr_guards_s, diff_s) = (
        pr_repo.to_str().ok_or("pr_repo utf8")?,
        base_guards.to_str().ok_or("base_guards utf8")?,
        pr_guards.to_str().ok_or("pr_guards utf8")?,
        diff_path.to_str().ok_or("diff utf8")?,
    );
    let check_guard = |dir: &str| {
        run_cli_with_data_env(
            &[
                "guard",
                "check",
                "--repo",
                pr_repo_s,
                "--guards-dir",
                dir,
                "--diff",
                diff_s,
                "--format",
                "json",
            ],
            &empty_data,
        )
    };

    // Uninitialized checkout checked against base guards still exits 1 and flags the violation.
    let base_out = check_guard(base_guards_s)?;
    assert_eq!(base_out.status.code(), Some(1));
    let base_json: Value = serde_json::from_slice(&base_out.stdout)?;
    assert_eq!(base_json["block_count"], 1);
    assert_eq!(base_json["findings"][0]["guard_id"], "no-rmdir");
    assert_eq!(base_json["findings"][0]["mode"], "block");

    // Weakened PR guard (warn) exits 0, showing why base.sha matters.
    let weakened_out = check_guard(pr_guards_s)?;
    assert_eq!(weakened_out.status.code(), Some(0));
    let weakened_json: Value = serde_json::from_slice(&weakened_out.stdout)?;
    assert_eq!(weakened_json["block_count"], 0);
    assert_eq!(weakened_json["warn_count"], 1);

    // Deleting the guard file from the PR checkout also exits 0 against the PR guards dir.
    fs::remove_file(pr_guards.join("no-rmdir.toml"))?;
    let deleted_out = check_guard(pr_guards_s)?;
    assert_eq!(deleted_out.status.code(), Some(0));
    let deleted_json: Value = serde_json::from_slice(&deleted_out.stdout)?;
    assert_eq!(deleted_json["block_count"], 0);
    assert_eq!(deleted_json["warn_count"], 0);

    verify_base_notes_pr_check(&pr_repo, &base_notes, &src_path, &diff_path, &empty_data)?;
    assert!(
        !empty_data.exists(),
        "uninitialized CI checks must not create or write PASSDOWN_DATA_DIR"
    );
    Ok(())
}

#[test]
fn guard_help_flags_exit_zero_and_print_usage() -> Result<(), Box<dyn Error>> {
    for flag in ["--help", "-h", "help"] {
        let out = common::run_cli(&["guard", flag])?;
        assert!(out.status.success(), "guard {flag} failed");
        let stdout = String::from_utf8(out.stdout)?;
        assert!(stdout.contains("Usage: passdown guard <add|test|check|promote|record|list>"));
        assert_eq!(out.stderr, [] as [u8; 0]);
    }
    let extra = common::run_cli(&["guard", "--help", "extra"])?;
    assert_eq!(extra.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&extra.stderr).contains("unexpected argument"));

    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_git_repo(&repo)?;
    init_project(&repo, &data)?;
    let (repo_s, data_s) = (common::path_str(&repo)?, common::path_str(&data)?);
    let (before_repo, before_data) = (common::snapshot_tree(&repo)?, common::snapshot_tree(&data)?);

    for sub in ["add", "test", "check", "promote", "record", "list"] {
        let prefix = format!("Usage: passdown guard {sub} ");
        for args in [
            vec!["guard", sub, "--help"],
            vec!["guard", sub, "-h"],
            vec!["guard", "help", sub],
            vec![
                "guard",
                sub,
                "--repo",
                repo_s,
                "--data-dir",
                data_s,
                "--help",
            ],
        ] {
            let out = common::run_cli(&args)?;
            assert!(out.status.success(), "{args:?} failed");
            let stdout = String::from_utf8(out.stdout)?;
            assert!(stdout.starts_with(&prefix), "{args:?}: {stdout}");
            assert_eq!(out.stderr, [] as [u8; 0], "{args:?} wrote to stderr");
        }
        assert_eq!(
            common::run_cli(&["guard", sub, "--help=yes"])?
                .status
                .code(),
            Some(2)
        );
    }

    for args in [
        vec![
            "guard",
            "add",
            "--from",
            "/nonexistent-guard.toml",
            "--help",
        ],
        vec!["guard", "check", "--diff", "-", "--help"],
        vec![
            "guard",
            "record",
            "my-guard",
            "--outcome",
            "accepted",
            "--repo",
            repo_s,
            "--data-dir",
            data_s,
            "--help",
        ],
    ] {
        let out = common::run_cli(&args)?;
        assert!(out.status.success(), "{args:?} failed");
        assert_eq!(out.stderr, [] as [u8; 0]);
    }

    let bad_help = common::run_cli(&["guard", "help", "bogus"])?;
    assert_eq!(bad_help.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_help.stderr).contains("unknown `guard` subcommand"));

    let help_extra = common::run_cli(&["guard", "help", "add", "extra"])?;
    assert_eq!(help_extra.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&help_extra.stderr)
        .contains("unexpected argument \"extra\" for guard help add"));

    assert_eq!(common::snapshot_tree(&repo)?, before_repo);
    assert_eq!(common::snapshot_tree(&data)?, before_data);
    Ok(())
}

#[cfg(unix)]
#[test]
fn snapshot_tree_detects_symlink_mutations() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("dir");
    fs::create_dir_all(&root)?;
    fs::write(root.join("target-a"), "a\n")?;
    fs::write(root.join("target-b"), "b\n")?;

    let before = common::snapshot_tree(&root)?;
    std::os::unix::fs::symlink(root.join("target-a"), root.join("link"))?;
    let after_create = common::snapshot_tree(&root)?;
    assert_ne!(
        after_create, before,
        "creating a symlink must change the snapshot"
    );

    fs::remove_file(root.join("link"))?;
    std::os::unix::fs::symlink(root.join("target-b"), root.join("link"))?;
    let after_retarget = common::snapshot_tree(&root)?;
    assert_ne!(
        after_retarget, after_create,
        "retargeting a symlink must change the snapshot"
    );
    Ok(())
}

#[test]
fn binary_diffs_fail_closed_for_guarded_paths_only() -> Result<(), Box<dyn Error>> {
    let mut block_guard = sample_rust_guard("no-rmdir", "dont-rmdir")?;
    block_guard.mode = GuardMode::Block;
    let warn_guard = sample_rust_guard("warn-rmdir", "dont-rmdir")?;

    // Standard `Binary files` summary on a guarded path respects Block vs Warn.
    let mod_diff = "diff --git a/src/lib.rs b/src/lib.rs\nindex 1111111..2222222 100644\nBinary files a/src/lib.rs and b/src/lib.rs differ\n";
    let block_rep = check_diff_with_guards(std::slice::from_ref(&block_guard), vec![], mod_diff)?;
    assert_eq!(block_rep.block_count, 1);
    assert_eq!(block_rep.warn_count, 0);
    assert!(block_rep.should_fail());
    assert_eq!(block_rep.findings[0].match_kind, "binary_diff");
    assert_eq!(block_rep.findings[0].path, "src/lib.rs");
    assert_eq!(block_rep.findings[0].line, 0);
    assert!(block_rep.findings[0].reason.contains("binary diff"));

    let warn_rep = check_diff_with_guards(&[warn_guard], vec![], mod_diff)?;
    assert_eq!(warn_rep.block_count, 0);
    assert_eq!(warn_rep.warn_count, 1);
    assert!(!warn_rep.should_fail());
    assert_eq!(warn_rep.findings[0].match_kind, "binary_diff");

    // Non-matching binary file produces zero findings.
    let asset_diff = "diff --git a/assets/logo.png b/assets/logo.png\nindex 1111111..2222222 100644\nBinary files a/assets/logo.png and b/assets/logo.png differ\n";
    assert_no_findings(&block_guard, asset_diff)?;

    // New binary file from /dev/null is flagged (with or without `diff --git`).
    let new_diff = "diff --git a/src/new.rs b/src/new.rs\nnew file mode 100644\nindex 0000000..1111111\nBinary files /dev/null and b/src/new.rs differ\n";
    let new_rep = check_diff_with_guards(std::slice::from_ref(&block_guard), vec![], new_diff)?;
    assert_eq!(new_rep.block_count, 1);
    assert_eq!(new_rep.findings[0].path, "src/new.rs");
    let bare_new = "Binary files /dev/null and b/src/bare.rs differ\n";
    let bare_rep = check_diff_with_guards(std::slice::from_ref(&block_guard), vec![], bare_new)?;
    assert_eq!(bare_rep.block_count, 1);
    assert_eq!(bare_rep.changed_files, vec!["src/bare.rs"]);

    // Deleted binary files are ignored (matches text `+++ /dev/null` behavior).
    let del_summary = "diff --git a/src/old.rs b/src/old.rs\ndeleted file mode 100644\nindex 1111111..0000000\nBinary files a/src/old.rs and /dev/null differ\n";
    assert_no_findings(&block_guard, del_summary)?;
    let del_patch = "diff --git a/src/old.rs b/src/old.rs\ndeleted file mode 100644\nindex 1111111..0000000\nGIT binary patch\nliteral 0\nHcmV?d00001\n";
    assert_no_findings(&block_guard, del_patch)?;

    // `GIT binary patch` flags guarded file and resets cleanly for subsequent text hunks.
    let patch_then_text = "diff --git a/src/bin.rs b/src/bin.rs\nnew file mode 100644\nindex 0000000..1111111\nGIT binary patch\nliteral 4\nLcmZQ%;6!#00031\n\ndiff --git a/src/text.rs b/src/text.rs\n--- a/src/text.rs\n+++ b/src/text.rs\n@@ -0,0 +1,1 @@\n+let _ = fs::remove_dir_all(target);\n";
    let combo_rep =
        check_diff_with_guards(std::slice::from_ref(&block_guard), vec![], patch_then_text)?;
    assert_eq!(combo_rep.block_count, 2);
    assert_eq!(combo_rep.findings[0].path, "src/bin.rs");
    assert_eq!(combo_rep.findings[0].match_kind, "binary_diff");
    assert_eq!(combo_rep.findings[1].path, "src/text.rs");
    assert_eq!(combo_rep.findings[1].match_kind, "pattern");

    // Quoted/renamed binary diff uses the destination path.
    let renamed = "diff --git a/docs/raw.bin b/src/my file.rs\nsimilarity index 50%\nrename from docs/raw.bin\nrename to src/my file.rs\nGIT binary patch\nliteral 4\nLcmZQ%;6!#00031\n";
    let ren_rep = check_diff_with_guards(std::slice::from_ref(&block_guard), vec![], renamed)?;
    assert_eq!(ren_rep.block_count, 1);
    assert_eq!(ren_rep.findings[0].path, "src/my file.rs");

    // Literal marker text inside a normal hunk must not trigger `binary_diff`.
    let text_hunk = single_file_diff(
        "src/lib.rs",
        &[],
        &["let msg = \"Binary files a/src/lib.rs and b/src/lib.rs differ\";"],
    );
    assert_no_findings(&block_guard, &text_hunk)?;

    // Unsafe traversal path inside `Binary files` fails closed.
    assert!(check_diff_with_guards(
        std::slice::from_ref(&block_guard),
        vec![],
        "Binary files a/src/ok.rs and b/../evil.rs differ\n"
    )
    .is_err());

    // Quoted `Binary files` path with spaces is decoded and matched.
    let quoted_bin = "diff --git \"a/src/a and b.rs\" \"b/src/a and b.rs\"\nBinary files \"a/src/a and b.rs\" and \"b/src/a and b.rs\" differ\n";
    let quoted_rep = check_diff_with_guards(&[block_guard], vec![], quoted_bin)?;
    assert_eq!(quoted_rep.block_count, 1);
    assert_eq!(quoted_rep.findings[0].path, "src/a and b.rs");
    Ok(())
}

#[test]
fn binary_diffs_from_real_git_and_secret_paths_fail_closed_and_redact() -> Result<(), Box<dyn Error>>
{
    let mut block_guard = sample_rust_guard("no-rmdir", "dont-rmdir")?;
    block_guard.mode = GuardMode::Block;
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("src"))?;
    let _ = git_ok(&repo, &["init", "-b", "main"])?;
    let _ = git_ok(&repo, &["config", "user.name", "Test User"])?;
    let _ = git_ok(&repo, &["config", "user.email", "test@example.com"])?;
    fs::write(repo.join("src/lib.rs"), "pub fn ok() {}\n")?;
    let _ = git_ok(&repo, &["add", "."])?;
    let _ = git_ok(&repo, &["commit", "-m", "init"])?;
    fs::write(repo.join("src/lib.rs"), b"pub fn ok() {}\0\n")?;
    let guards_dir = tmp.path().join("guards");
    save_guard(&guards_dir, &block_guard, false)?;
    let (repo_s, gd_s) = (
        repo.to_str().ok_or("repo")?,
        guards_dir.to_str().ok_or("guards")?,
    );
    for git_args in [vec!["diff"], vec!["diff", "--binary"]] {
        let diff_bytes = git_ok(&repo, &git_args)?;
        let out = run_cli(
            &[
                "guard",
                "check",
                "--repo",
                repo_s,
                "--guards-dir",
                gd_s,
                "--diff",
                "-",
                "--format",
                "json",
            ],
            Some(&diff_bytes),
        )?;
        assert_eq!(out.status.code(), Some(1), "{git_args:?}");
        let json: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(json["block_count"], 1, "{git_args:?}: {json}");
        assert_eq!(json["findings"][0]["match_kind"], "binary_diff");
    }

    // Secret-bearing path in a binary diff is redacted in both plain and JSON output.
    let secret = format!("ghp_{}", "A1b2C3d4E5f6G7h8I9j0K1L2");
    let secret_diff = format!("Binary files /dev/null and b/src/{secret}.rs differ\n");
    for fmt in ["plain", "json"] {
        let out = run_cli(
            &[
                "guard",
                "check",
                "--guards-dir",
                gd_s,
                "--diff",
                "-",
                "--format",
                fmt,
            ],
            Some(secret_diff.as_bytes()),
        )?;
        assert_eq!(out.status.code(), Some(1), "{fmt}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains(&secret) && !stderr.contains(&secret),
            "secret leaked in {fmt}: stdout={stdout} stderr={stderr}"
        );
        assert!(stdout.contains("[redacted]"), "{fmt}: {stdout}");
    }
    Ok(())
}

#[test]
fn guard_check_with_guards_dir_ignores_all_data_dir_env_vars() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("uninit-repo");
    make_git_repo(&repo)?;
    fs::create_dir_all(repo.join("scripts"))?;
    fs::write(
        repo.join("scripts/run.py"),
        "\"\"\"\ndoc\n\"\"\"\nos.system(cmd)\n",
    )?;
    let guards_dir = tmp.path().join("guards");
    save_guard(&guards_dir, &python_guard()?, false)?;
    let diff_path = tmp.path().join("pr.diff");
    fs::write(
        &diff_path,
        "--- a/scripts/run.py\n+++ b/scripts/run.py\n@@ -3 +3,2 @@\n \"\"\"\n+os.system(cmd)\n",
    )?;
    let clean_diff = tmp.path().join("clean.diff");
    fs::write(
        &clean_diff,
        single_file_diff("scripts/run.py", &[], &["x = 1"]),
    )?;

    let run_env_free = |diff: &Path| -> Result<Output, Box<dyn Error>> {
        let mut cmd = Command::new(bin());
        cmd.args([
            "guard",
            "check",
            "--repo",
            repo.to_str().ok_or("repo")?,
            "--guards-dir",
            guards_dir.to_str().ok_or("guards")?,
            "--diff",
            diff.to_str().ok_or("diff")?,
            "--format",
            "json",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        for var in [
            "PASSDOWN_DATA_DIR",
            "XDG_DATA_HOME",
            "HOME",
            "LOCALAPPDATA",
            "APPDATA",
        ] {
            cmd.env_remove(var);
        }
        Ok(cmd.spawn()?.wait_with_output()?)
    };

    let clean_out = run_env_free(&clean_diff)?;
    assert_eq!(
        clean_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&clean_out.stderr)
    );

    let hit_out = run_env_free(&diff_path)?;
    assert_eq!(
        hit_out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&hit_out.stderr)
    );
    let hit_json: Value = serde_json::from_slice(&hit_out.stdout)?;
    assert_eq!(hit_json["block_count"], 1);
    assert_eq!(hit_json["findings"][0]["match_kind"], "pattern");
    assert_eq!(hit_json["findings"][0]["line"], 4);
    Ok(())
}

fn status_json(repo_s: &str, data_s: &str) -> Result<Value, Box<dyn Error>> {
    Ok(serde_json::from_slice(
        &run_cli(
            &[
                "status",
                "--repo",
                repo_s,
                "--data-dir",
                data_s,
                "--format",
                "json",
            ],
            None,
        )?
        .stdout,
    )?)
}

fn check_guard_record_reset_idempotence_and_errors(
    repo_s: &str,
    data_s: &str,
) -> Result<(), Box<dyn Error>> {
    let second_json: Value = serde_json::from_slice(
        &run_cli(
            &[
                "guard",
                "record",
                "stale-guard",
                "--reset",
                "--repo",
                repo_s,
                "--data-dir",
                data_s,
                "--format",
                "json",
            ],
            None,
        )?
        .stdout,
    )?;
    assert_eq!(
        second_json,
        serde_json::json!({ "id": "stale-guard", "reset": true, "removed": false })
    );
    let second_plain = run_cli(
        &[
            "guard",
            "record",
            "stale-guard",
            "--reset",
            "--repo",
            repo_s,
            "--data-dir",
            data_s,
        ],
        None,
    )?;
    assert_eq!(second_plain.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&second_plain.stdout).contains("No recorded guard stats"));

    let outcome_json: Value = serde_json::from_slice(
        &run_cli(
            &[
                "guard",
                "record",
                "keep-guard",
                "--outcome",
                "accepted",
                "--repo",
                repo_s,
                "--data-dir",
                data_s,
                "--format",
                "json",
            ],
            None,
        )?
        .stdout,
    )?;
    assert_eq!(
        outcome_json,
        serde_json::json!({
            "id": "keep-guard",
            "outcome": "accepted",
            "fired": 1,
            "accepted": 2,
            "overridden": 0,
        })
    );
    check_guard_record_errors(repo_s, data_s)
}

fn check_guard_record_errors(repo_s: &str, data_s: &str) -> Result<(), Box<dyn Error>> {
    let conflict = [
        "guard",
        "record",
        "keep-guard",
        "--outcome",
        "accepted",
        "--reset",
        "--repo",
        repo_s,
        "--data-dir",
        data_s,
    ];
    let missing = [
        "guard",
        "record",
        "keep-guard",
        "--repo",
        repo_s,
        "--data-dir",
        data_s,
    ];
    assert_eq!(run_cli(&conflict, None)?.status.code(), Some(2));
    assert_eq!(run_cli(&missing, None)?.status.code(), Some(2));

    let secret = format!("ghp_{}", "A1b2C3d4E5f6G7h8I9j0K1L2");
    let secret_args = [
        "guard",
        "record",
        &secret,
        "--reset",
        "--repo",
        repo_s,
        "--data-dir",
        data_s,
    ];
    let secret_out = run_cli(&secret_args, None)?;
    assert_eq!(secret_out.status.code(), Some(2));
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&secret_out.stdout),
        String::from_utf8_lossy(&secret_out.stderr)
    );
    assert!(!combined.contains(&secret), "secret leaked: {combined}");
    assert!(combined.contains("[redacted]"), "{combined}");
    Ok(())
}

#[test]
fn binary_diff_edge_cases_and_required_path() -> Result<(), Box<dyn Error>> {
    let mut block_guard = sample_rust_guard("no-rmdir", "dont-rmdir")?;
    block_guard.mode = GuardMode::Block;
    let mut broad_guard = block_guard.clone();
    broad_guard.paths = vec!["src/**".to_owned()];
    broad_guard.language = GuardLanguage::Rust;

    // File ending in ` and /dev/null` is NOT misclassified as a deletion.
    let tricky_new = "Binary files /dev/null and b/src/x and /dev/null differ\n";
    let tricky_rep =
        check_diff_with_guards(std::slice::from_ref(&broad_guard), vec![], tricky_new)?;
    assert_eq!(tricky_rep.block_count, 1);
    assert_eq!(tricky_rep.findings[0].path, "src/x and /dev/null");
    let tricky_mod = "diff --git a/src/x and /dev/null b/src/x and /dev/null\nBinary files a/src/x and /dev/null and b/src/x and /dev/null differ\n";
    let mod_rep = check_diff_with_guards(&[broad_guard], vec![], tricky_mod)?;
    assert_eq!(mod_rep.block_count, 1);
    assert_eq!(mod_rep.findings[0].path, "src/x and /dev/null");

    // Crafted rename with ` and b/` in the old name still attributes the finding to `rename to`.
    let crafted_rename = "diff --git a/z and b/src/evil.rs and b/z b/src/evil.rs\nrename from z and b/src/evil.rs and b/z\nrename to src/evil.rs\nBinary files a/z and b/src/evil.rs and b/z and b/src/evil.rs differ\n";
    let ren_rep =
        check_diff_with_guards(std::slice::from_ref(&block_guard), vec![], crafted_rename)?;
    assert_eq!(ren_rep.block_count, 1);
    assert_eq!(ren_rep.findings[0].path, "src/evil.rs");

    // `diff.noprefix` binary diffs ignore unguarded files and catch guarded files.
    let noprefix_asset = "diff --git assets/logo.png assets/logo.png\nBinary files assets/logo.png and assets/logo.png differ\n";
    assert_no_findings(&block_guard, noprefix_asset)?;
    let noprefix_patch = "diff --git assets/logo.png assets/logo.png\nGIT binary patch\nliteral 4\nLcmZQ%;6!#00031\n";
    assert_no_findings(&block_guard, noprefix_patch)?;
    let noprefix_rs =
        "diff --git src/lib.rs src/lib.rs\nBinary files src/lib.rs and src/lib.rs differ\n";
    assert_eq!(
        check_diff_with_guards(std::slice::from_ref(&block_guard), vec![], noprefix_rs)?
            .block_count,
        1
    );

    // Combined binary diffs without paths fail closed (even after a `GIT binary patch`).
    assert!(check_diff_with_guards(
        std::slice::from_ref(&block_guard),
        vec![],
        "diff --cc src/lib.rs\nBinary files differ\n"
    )
    .is_err());
    assert!(check_diff_with_guards(
        std::slice::from_ref(&block_guard),
        vec![],
        "diff --git a/assets/logo.png b/assets/logo.png\nGIT binary patch\nliteral 4\nLcmZQ%;6!#00031\n\ndiff --cc src/lib.rs\nBinary files differ\n"
    )
    .is_err());
    // `GIT binary patch` directly after a completed text/combined hunk or `+++` header without a
    // fresh diff header must fail closed, while a fresh `diff --git` header still parses cleanly.
    let patch_after_text_hunk = "diff --git a/src/text.rs b/src/text.rs\n--- a/src/text.rs\n+++ b/src/text.rs\n@@ -0,0 +1,1 @@\n+let safe = 1;\nGIT binary patch\nliteral 4\nLcmZQ%;6!#00031\n";
    let patch_after_combined_hunk = "diff --cc src/lib.rs\n@@@ -1,1 -1,1 +1,1 @@@\n++let safe = 1;\nGIT binary patch\nliteral 4\nLcmZQ%;6!#00031\n";
    let patch_after_plus_header = "diff --git a/src/text.rs b/src/text.rs\n--- a/src/text.rs\n+++ b/src/text.rs\nGIT binary patch\nliteral 4\nLcmZQ%;6!#00031\n";
    for bad in [
        patch_after_text_hunk,
        patch_after_combined_hunk,
        patch_after_plus_header,
    ] {
        assert!(
            matches!(
                passdown::pr_check::parse_unified_diff(bad),
                Err(passdown::pr_check::PrCheckError::MalformedDiff(_))
            ),
            "expected MalformedDiff from parse_unified_diff for:\n{bad}"
        );
        assert!(
            check_diff_with_guards(std::slice::from_ref(&block_guard), vec![], bad).is_err(),
            "expected error from check_diff_with_guards for:\n{bad}"
        );
    }
    let text_then_fresh_patch = "diff --git a/src/text.rs b/src/text.rs\n--- a/src/text.rs\n+++ b/src/text.rs\n@@ -0,0 +1,1 @@\n+let safe = 1;\n\ndiff --git a/src/bin.rs b/src/bin.rs\nGIT binary patch\nliteral 4\nLcmZQ%;6!#00031\n";
    let fresh_paths = passdown::pr_check::parse_unified_diff(text_then_fresh_patch)?;
    assert_eq!(fresh_paths, vec!["src/bin.rs", "src/text.rs"]);
    let fresh_rep = check_diff_with_guards(
        std::slice::from_ref(&block_guard),
        vec![],
        text_then_fresh_patch,
    )?;
    assert_eq!(fresh_rep.block_count, 1);
    assert_eq!(fresh_rep.findings[0].path, "src/bin.rs");
    assert_eq!(fresh_rep.findings[0].match_kind, "binary_diff");

    // Plain `Binary files` and plain unified hunks after a `GIT binary patch` are not skipped.
    let patch_then_summary = "diff --git a/assets/logo.png b/assets/logo.png\nGIT binary patch\nliteral 4\nLcmZQ%;6!#00031\n\nBinary files a/src/lib.rs and b/src/lib.rs differ\n";
    let sum_rep = check_diff_with_guards(
        std::slice::from_ref(&block_guard),
        vec![],
        patch_then_summary,
    )?;
    assert_eq!(sum_rep.block_count, 1);
    assert_eq!(sum_rep.findings[0].path, "src/lib.rs");
    let patch_then_plain = "diff --git a/assets/logo.png b/assets/logo.png\nGIT binary patch\nliteral 4\nLcmZQ%;6!#00031\n\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -0,0 +1,1 @@\n+let _ = fs::remove_dir_all(target);\n";
    let plain_rep =
        check_diff_with_guards(std::slice::from_ref(&block_guard), vec![], patch_then_plain)?;
    assert_eq!(plain_rep.block_count, 1);
    assert_eq!(plain_rep.findings[0].match_kind, "pattern");

    // Unquoted ` and b/` and octal-escaped UTF-8 binary paths resolve accurately.
    let and_b = "Binary files a/src/a and b/c.rs and b/src/a and b/c.rs differ\n";
    assert_eq!(
        check_diff_with_guards(std::slice::from_ref(&block_guard), vec![], and_b)?.findings[0].path,
        "src/a and b/c.rs"
    );
    let octal = "Binary files \"a/src/caf\\303\\251.rs\" and \"b/src/caf\\303\\251.rs\" differ\n";
    assert_eq!(
        check_diff_with_guards(std::slice::from_ref(&block_guard), vec![], octal)?.findings[0].path,
        "src/caf\u{00e9}.rs"
    );

    // `RequiredPath` still gates binary-diff findings.
    let mut req_guard = block_guard;
    req_guard.conditions = vec![GuardCondition::RequiredPath {
        glob: "Cargo.toml".to_owned(),
    }];
    let only_rs =
        "diff --git a/src/lib.rs b/src/lib.rs\nBinary files a/src/lib.rs and b/src/lib.rs differ\n";
    assert_no_findings(&req_guard, only_rs)?;
    let with_cargo = format!("{only_rs}--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -1 +1 @@\n-a\n+b\n");
    assert_eq!(
        check_diff_with_guards(&[req_guard], vec![], &with_cargo)?.block_count,
        1
    );
    Ok(())
}

#[test]
fn reset_guard_stats_fails_cleanly_while_project_lock_is_held() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let data = tmp.path().join("data");
    make_git_repo(&repo)?;
    let paths = init_project(&repo, &data)?;
    let id = NoteId::parse("locked-guard")?;
    let _ = update_guard_stats(&paths.state_dir, std::slice::from_ref(&id), None)?;
    let _held =
        passdown::store::ProjectLock::acquire(&paths.state_dir, std::time::Duration::from_secs(1))?;
    assert!(reset_guard_stats(&paths.state_dir, &id).is_err());
    assert!(load_guard_stats(&paths.state_dir)?
        .guards
        .contains_key("locked-guard"));
    Ok(())
}

#[test]
fn guard_record_reset_clears_status_warning_and_is_idempotent() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let data = tmp.path().join("data");
    make_git_repo(&repo)?;
    let paths = init_project(&repo, &data)?;
    let stale_id = NoteId::parse("stale-guard")?;
    let keep_id = NoteId::parse("keep-guard")?;

    // Missing stats file: reset returns (empty, false) without creating the file.
    let (empty_stats, removed_missing) = reset_guard_stats(&paths.state_dir, &stale_id)?;
    assert!(!removed_missing);
    assert!(empty_stats.guards.is_empty());
    assert!(!paths.state_dir.join("guard_stats.json").exists());

    // Record outcomes for two guards; stale-guard has overridden > accepted.
    let _ = update_guard_stats(
        &paths.state_dir,
        &[stale_id.clone(), keep_id.clone()],
        Some((&stale_id, GuardOutcome::Overridden)),
    )?;
    let _ = update_guard_stats(
        &paths.state_dir,
        &[],
        Some((&keep_id, GuardOutcome::Accepted)),
    )?;

    let (repo_s, data_s) = (repo.to_str().ok_or("repo")?, data.to_str().ok_or("data")?);
    assert_eq!(
        status_json(repo_s, data_s)?["guards_needing_review"][0]["id"],
        "stale-guard"
    );

    // CLI --reset removes only stale-guard and returns JSON metadata.
    let reset_out = run_cli(
        &[
            "guard",
            "record",
            "stale-guard",
            "--reset",
            "--repo",
            repo_s,
            "--data-dir",
            data_s,
            "--format",
            "json",
        ],
        None,
    )?;
    assert_eq!(reset_out.status.code(), Some(0));
    assert_eq!(
        serde_json::from_slice::<Value>(&reset_out.stdout)?,
        serde_json::json!({ "id": "stale-guard", "reset": true, "removed": true })
    );
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(paths.state_dir.join("guard_stats.json"))?
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let after_stats = load_guard_stats(&paths.state_dir)?;
    assert!(!after_stats.guards.contains_key("stale-guard"));
    assert_eq!(after_stats.guards["keep-guard"].accepted, 1);
    assert_eq!(
        status_json(repo_s, data_s)?["guards_needing_review"],
        serde_json::json!([])
    );

    check_guard_record_reset_idempotence_and_errors(repo_s, data_s)
}

#[test]
fn guard_diff_mnemonic_noprefix_combined_stale_dest_and_truncated() -> Result<(), Box<dyn Error>> {
    let mut block_guard = sample_rust_guard("no-rmdir", "dont-rmdir")?;
    block_guard.mode = GuardMode::Block;

    // P1 #1: mnemonic prefix text and binary diffs are normalized and blocked.
    let mnemonic_text = "diff --git c/src/lib.rs w/src/lib.rs\n--- c/src/lib.rs\n+++ w/src/lib.rs\n@@ -0,0 +1,1 @@\n+let _ = fs::remove_dir_all(target);\n";
    let rep = check_diff_with_guards(std::slice::from_ref(&block_guard), vec![], mnemonic_text)?;
    assert_eq!(rep.block_count, 1);
    assert_eq!(rep.findings[0].path, "src/lib.rs");

    let mnemonic_bin =
        "diff --git c/src/lib.rs w/src/lib.rs\nBinary files c/src/lib.rs and w/src/lib.rs differ\n";
    let rep = check_diff_with_guards(std::slice::from_ref(&block_guard), vec![], mnemonic_bin)?;
    assert_eq!(rep.block_count, 1);
    assert_eq!(rep.findings[0].path, "src/lib.rs");
    assert_eq!(rep.findings[0].match_kind, "binary_diff");

    // P3 #12: noprefix preserves real b/ directory paths.
    let mut b_guard = block_guard.clone();
    b_guard.paths = vec!["b/**/*.rs".to_owned()];
    let noprefix_b = "diff --git b/api.rs b/api.rs\n--- b/api.rs\n+++ b/api.rs\n@@ -0,0 +1,1 @@\n+fs::remove_dir_all(target);\n";
    let rep = check_diff_with_guards(&[b_guard], vec![], noprefix_b)?;
    assert_eq!(rep.block_count, 1);
    assert_eq!(rep.findings[0].path, "b/api.rs");

    let noprefix_b_src = "diff --git b/src/api.rs b/src/api.rs\n--- b/src/api.rs\n+++ b/src/api.rs\n@@ -0,0 +1,1 @@\n+fs::remove_dir_all(target);\n";
    assert_no_findings(&block_guard, noprefix_b_src)?;

    // P1 #2: combined diff hunks (@@@) fail closed in guards.
    for combined in [
        "diff --cc src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@@ -1,1 -1,1 +1,2 @@@\n ok\n++fs::remove_dir_all(x);\n",
        "diff --combined src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@@ -1,1 -1,1 +1,2 @@@\n ok\n++fs::remove_dir_all(x);\n",
    ] {
        assert!(
            matches!(
                check_diff_with_guards(std::slice::from_ref(&block_guard), vec![], combined),
                Err(passdown::guards::GuardError::MalformedDiff(_))
            ),
            "expected MalformedDiff for {combined:?}"
        );
    }

    // P2 #4: rename with text hunk does not leak git_dest to a following standalone Binary files line.
    let stale_dest = "\
diff --git a/docs/old.md b/docs/new.md
similarity index 80%
rename from docs/old.md
rename to docs/new.md
--- a/docs/old.md
+++ b/docs/new.md
@@ -1,1 +1,1 @@
-old
+new
Binary files a/src/lib.rs and b/src/lib.rs differ
";
    let rep = check_diff_with_guards(std::slice::from_ref(&block_guard), vec![], stale_dest)?;
    assert!(rep.changed_files.iter().any(|p| p == "src/lib.rs"));
    assert_eq!(rep.block_count, 1);
    assert_eq!(rep.findings[0].path, "src/lib.rs");
    assert_eq!(rep.findings[0].match_kind, "binary_diff");

    // P3 #13: truncated hunk fails closed in guards.
    let truncated = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,4 @@\n-old\n+new\n";
    assert!(matches!(
        check_diff_with_guards(&[block_guard], vec![], truncated),
        Err(passdown::guards::GuardError::MalformedDiff(_))
    ));
    Ok(())
}

#[test]
fn pure_rename_into_guarded_path_inspects_or_fails_closed() -> Result<(), Box<dyn Error>> {
    let mut block_guard = sample_rust_guard("no-rmdir", "dont-rmdir")?;
    block_guard.mode = GuardMode::Block;
    let pure_rename = "\
diff --git a/scratch/bad.rs b/src/bad.rs
similarity index 100%
rename from scratch/bad.rs
rename to src/bad.rs
";

    // Without repo_root: fails closed as rename_uninspected respecting Block mode.
    let no_repo = check_diff_with_guards(std::slice::from_ref(&block_guard), vec![], pure_rename)?;
    assert_eq!(no_repo.block_count, 1);
    assert_eq!(no_repo.findings[0].match_kind, "rename_uninspected");
    assert_eq!(no_repo.findings[0].path, "src/bad.rs");

    // With warn guard and missing file: respects Warn mode.
    let mut warn_guard = block_guard.clone();
    warn_guard.mode = GuardMode::Warn;
    let tmp = tempfile::tempdir()?;
    let missing =
        check_diff_with_guards_in_repo(&[warn_guard], vec![], pure_rename, Some(tmp.path()))?;
    assert_eq!(missing.warn_count, 1);
    assert_eq!(missing.block_count, 0);
    assert_eq!(missing.findings[0].match_kind, "rename_uninspected");

    // With repo_root containing bad code: catches exact line number as pattern.
    fs::create_dir_all(tmp.path().join("src"))?;
    fs::write(
        tmp.path().join("src/bad.rs"),
        "pub fn clean() {}\npub fn boom(p: &str) {\n    let _ = fs::remove_dir_all(p);\n}\n",
    )?;
    let hit = check_diff_with_guards_in_repo(
        std::slice::from_ref(&block_guard),
        vec![],
        pure_rename,
        Some(tmp.path()),
    )?;
    assert_eq!(hit.block_count, 1);
    assert_eq!(hit.findings[0].match_kind, "pattern");
    assert_eq!(hit.findings[0].line, 3);

    // With repo_root containing clean code: zero findings.
    fs::write(tmp.path().join("src/bad.rs"), "pub fn clean() {}\n")?;
    let clean = check_diff_with_guards_in_repo(
        std::slice::from_ref(&block_guard),
        vec![],
        pure_rename,
        Some(tmp.path()),
    )?;
    assert_eq!(clean.findings, []);

    // Rename already inside guarded path does not re-scan whole file.
    let intra_rename = "\
diff --git a/src/a.rs b/src/b.rs
similarity index 100%
rename from src/a.rs
rename to src/b.rs
";
    let intra = check_diff_with_guards_in_repo(
        std::slice::from_ref(&block_guard),
        vec![],
        intra_rename,
        Some(tmp.path()),
    )?;
    assert_eq!(intra.findings, []);

    // Partial rename with hunk and pure copy into guarded path both inspect destination file.
    fs::write(
        tmp.path().join("src/bad.rs"),
        "pub fn head() {}\npub fn body(p: &str) {\n    fs::remove_dir_all(p);\n}\n",
    )?;
    let partial_rename = "\
diff --git a/scratch/bad.rs b/src/bad.rs
similarity index 90%
rename from scratch/bad.rs
rename to src/bad.rs
--- a/scratch/bad.rs
+++ b/src/bad.rs
@@ -1,1 +1,1 @@
-pub fn old_head() {}
+pub fn head() {}
";
    let partial = check_diff_with_guards_in_repo(
        std::slice::from_ref(&block_guard),
        vec![],
        partial_rename,
        Some(tmp.path()),
    )?;
    assert_eq!(partial.block_count, 1);
    assert_eq!(partial.findings[0].line, 3);

    let pure_copy = "\
diff --git a/scratch/bad.rs b/src/bad.rs
similarity index 100%
copy from scratch/bad.rs
copy to src/bad.rs
";
    let copied =
        check_diff_with_guards_in_repo(&[block_guard], vec![], pure_copy, Some(tmp.path()))?;
    assert_eq!(copied.block_count, 1);
    assert_eq!(copied.findings[0].line, 3);
    Ok(())
}

#[test]
fn jsx_text_apostrophes_and_urls_do_not_hide_code_expressions() -> Result<(), Box<dyn Error>> {
    let guard = Guard {
        id: NoteId::parse("no-eval-jsx")?,
        note_id: NoteId::parse("dont-eval")?,
        mode: GuardMode::Block,
        paths: vec!["web/**/*.tsx".to_owned(), "web/**/*.jsx".to_owned()],
        language: GuardLanguage::Auto,
        pattern: "eval(".to_owned(),
        bad_example: "const out = eval(input);".to_owned(),
        bad_variant: "const res = eval(\n  payload\n);".to_owned(),
        safe_examples: vec!["const s = 'eval(x)';".to_owned()],
        reverted_hunk_hashes: Vec::new(),
        reason: "Do not call eval".to_owned(),
        evidence: "Security review".to_owned(),
        created: TODAY.parse()?,
        owner: "web".to_owned(),
        conditions: Vec::new(),
    };

    for path in ["web/view.tsx", "web/view.jsx"] {
        for expr in [
            "<p>Don't {eval(x)}</p>",
            "<a>https://x.test {eval(x)}</a>",
            "<p>Say \"hi\" {eval(x)}</p>",
            "<div title=\"a > b\">It's ok {eval(x)}</div>",
            "<>Don't {eval(x)}</>",
        ] {
            let rep = check_diff_with_guards(
                std::slice::from_ref(&guard),
                vec![],
                &single_file_diff(path, &[], &[expr]),
            )?;
            assert_eq!(rep.block_count, 1, "{path}: {expr}: {:?}", rep.findings);
            assert_eq!(rep.findings[0].match_kind, "pattern", "{path}: {expr}");
        }
        // Mid-JSX hunk without repo context handles apostrophes and URLs.
        let paired_rep = check_diff_with_guards(
            std::slice::from_ref(&guard),
            vec![],
            &single_file_diff(path, &[], &["Don't {eval(x)} can't"]),
        )?;
        assert_eq!(paired_rep.block_count, 1, "{path}: paired apostrophes");
        assert_eq!(paired_rep.findings[0].match_kind, "pattern");

        let url_rep = check_diff_with_guards(
            std::slice::from_ref(&guard),
            vec![],
            &single_file_diff(path, &[], &["https://x.test {eval(x)}"]),
        )?;
        assert_eq!(url_rep.findings.len(), 1, "{path}: mid-jsx url");
        assert_eq!(url_rep.findings[0].match_kind, "ambiguous_lex_state");
    }

    // JSX tag and attribute guards continue to fire on tag names and `{{`.
    let tag_guard = Guard {
        id: NoteId::parse("no-old-btn")?,
        pattern: "<OldButton".to_owned(),
        bad_example: "<OldButton />".to_owned(),
        bad_variant: "<OldButton id=\"x\" />".to_owned(),
        safe_examples: vec!["<NewButton />".to_owned()],
        ..guard.clone()
    };
    assert_eq!(
        check_diff_with_guards(
            &[tag_guard],
            vec![],
            &single_file_diff("web/view.tsx", &[], &["<OldButton />"]),
        )?
        .block_count,
        1
    );
    let inner_html_guard = Guard {
        id: NoteId::parse("no-danger")?,
        pattern: "dangerouslySetInnerHTML={{".to_owned(),
        bad_example: "<div dangerouslySetInnerHTML={{__html: x}} />".to_owned(),
        bad_variant: "<span dangerouslySetInnerHTML={{ __html: y }} />".to_owned(),
        safe_examples: vec!["<div>{x}</div>".to_owned()],
        ..guard.clone()
    };
    assert_eq!(
        check_diff_with_guards(
            &[inner_html_guard],
            vec![],
            &single_file_diff(
                "web/view.tsx",
                &[],
                &["<div dangerouslySetInnerHTML={{__html: x}} />"],
            ),
        )?
        .block_count,
        1
    );

    // Preserve JSX string, comment, generic arrow, and literal-text negative controls.
    for safe_line in [
        "const s = \"eval(x)\";",
        "const s = 'eval(x)';",
        "// https://x.test eval(x)",
        "const u = \"https://x.test\"; // eval(x)",
        "<div>{\"eval(x)\"}</div>",
        "<div>{/* eval(x) */}</div>",
        "<p>Don't eval(x)</p>",
        "const f = <T>(x: T) => x; // eval(x)",
    ] {
        assert_no_findings(&guard, &single_file_diff("web/view.tsx", &[], &[safe_line]))?;
    }
    Ok(())
}

#[test]
fn large_diff_processing_and_incremental_lexer_stay_fast_and_accurate() -> Result<(), Box<dyn Error>>
{
    use std::fmt::Write as _;
    use std::time::{Duration, Instant};

    let mut guard = sample_rust_guard("no-rmdir", "dont-rmdir")?;
    guard.mode = GuardMode::Block;
    let mut second_guard = sample_rust_guard("no-rmdir-2", "dont-rmdir")?;
    second_guard.paths = vec!["src/**/*.rs".to_owned()];

    // P2 #10: 20,000 binary entries finish quickly without O(n^2) scans.
    let mut bin_diff = String::with_capacity(20_000 * 50);
    for idx in 0..20_000 {
        let _ = writeln!(
            bin_diff,
            "Binary files a/assets/f{idx}.bin and b/assets/f{idx}.bin differ"
        );
    }
    let start = Instant::now();
    let rep = check_diff_with_guards(std::slice::from_ref(&guard), vec![], &bin_diff)?;
    assert_eq!(rep.changed_files.len(), 20_000);
    assert_eq!(rep.findings, []);
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "binary diff took too long: {:?}",
        start.elapsed()
    );

    // Incremental lexer state across multiple hunks with block comment spanning hunk 1->2.
    let tmp = tempfile::tempdir()?;
    fs::create_dir_all(tmp.path().join("src"))?;
    let mut lines: Vec<String> = vec!["pub fn f() {".to_owned()];
    lines.extend((0..10).map(|i| format!("    let v{i} = {i};")));
    lines.push("    /* start".to_owned()); // line 12
    lines.push("    fs::remove_dir_all(commented);".to_owned()); // line 13 (in comment)
    lines.push("    end */".to_owned()); // line 14
    lines.extend((10..20).map(|i| format!("    let v{i} = {i};")));
    lines.push("    fs::remove_dir_all(live);".to_owned()); // line 25 (live)
    lines.push("}".to_owned());
    fs::write(
        tmp.path().join("src/multi.rs"),
        format!("{}\n", lines.join("\n")),
    )?;

    let multi_hunk = "\
--- a/src/multi.rs
+++ b/src/multi.rs
@@ -12,2 +12,2 @@
     /* start
-    let old = 1;
+    fs::remove_dir_all(commented);
@@ -24,2 +24,2 @@
     let v19 = 19;
-    let live = 0;
+    fs::remove_dir_all(live);
";
    let multi_rep = check_diff_with_guards_in_repo(
        &[guard, second_guard],
        vec![],
        multi_hunk,
        Some(tmp.path()),
    )?;
    assert_eq!(multi_rep.findings.len(), 2, "{:?}", multi_rep.findings);
    assert!(multi_rep.findings.iter().all(|f| f.line == 25));
    Ok(())
}

#[cfg(unix)]
#[test]
fn guards_loader_errors_omit_absolute_parent_paths() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let guards_dir = tmp.path().join("private-slot").join("guards");
    fs::create_dir_all(&guards_dir)?;
    let outside = tmp.path().join("outside.toml");
    fs::write(&outside, "id = \"x\"\n")?;
    std::os::unix::fs::symlink(&outside, guards_dir.join("link.toml"))?;

    let loaded = load_guards_dir(&guards_dir, true)?;
    assert_eq!(loaded.corrupt.len(), 1);
    let err_msg = &loaded.corrupt[0].error;
    let parent_str = tmp.path().to_string_lossy();
    assert!(
        err_msg.contains("link.toml"),
        "expected file name in error: {err_msg}"
    );
    assert!(
        !err_msg.contains(parent_str.as_ref()),
        "absolute parent path leaked in corrupt guard error: {err_msg}"
    );

    let missing_dir = tmp.path().join("missing-parent").join("missing-guards");
    let missing_err = load_guards_dir(&missing_dir, true)
        .err()
        .ok_or("expected missing guards dir error")?
        .to_string();
    assert!(missing_err.contains("missing-guards"), "{missing_err}");
    assert!(!missing_err.contains(parent_str.as_ref()), "{missing_err}");
    Ok(())
}

#[test]
fn partial_rename_still_checks_staged_hunks_when_dest_is_clean() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    fs::create_dir_all(tmp.path().join("src/auth"))?;
    fs::write(
        tmp.path().join("src/auth/moved.rs"),
        "pub fn clean() -> u32 { 1 }\n",
    )?;
    let guard = Guard {
        id: NoteId::parse("no-eval-auth")?,
        note_id: NoteId::parse("dont-eval")?,
        mode: GuardMode::Block,
        paths: vec!["src/auth/**".to_owned()],
        language: GuardLanguage::Rust,
        pattern: "eval(".to_owned(),
        bad_example: "eval(1);".to_owned(),
        bad_variant: "eval(2);".to_owned(),
        safe_examples: vec!["safe(1);".to_owned()],
        ..sample_rust_guard("no-eval-auth", "dont-eval")?
    };
    let diff = "\
diff --git a/src/misc/old.rs b/src/auth/moved.rs
similarity index 80%
rename from src/misc/old.rs
rename to src/auth/moved.rs
--- a/src/misc/old.rs
+++ b/src/auth/moved.rs
@@ -1,1 +1,1 @@
-pub fn clean() -> u32 { 1 }
+pub fn bad() { eval(1); }
";
    let rep = check_diff_with_guards_in_repo(&[guard], vec![], diff, Some(tmp.path()))?;
    assert_eq!(rep.findings.len(), 1, "{:?}", rep.findings);
    assert_eq!(rep.findings[0].path, "src/auth/moved.rs");
    assert_eq!(rep.findings[0].line, 1);
    assert_eq!(rep.findings[0].mode, GuardMode::Block);
    Ok(())
}

#[test]
fn tsx_generic_arrows_and_js_keyword_quotes_stay_accurate() -> Result<(), Box<dyn Error>> {
    let guard = Guard {
        id: NoteId::parse("no-eval-tsx")?,
        note_id: NoteId::parse("dont-eval")?,
        mode: GuardMode::Block,
        paths: vec!["**/*.tsx".to_owned()],
        language: GuardLanguage::Auto,
        pattern: "eval(".to_owned(),
        bad_example: "const out = eval(input);".to_owned(),
        bad_variant: "eval(x)".to_owned(),
        safe_examples: vec!["const out = safe(input);".to_owned()],
        ..sample_rust_guard("no-eval-tsx", "dont-eval")?
    };
    for (path, added, should_flag) in [
        (
            "src/a.tsx",
            "const f = <T extends { id: string }>(x: T) => eval(x);",
            true,
        ),
        (
            "src/b.tsx",
            "const f = <T extends {}>(x: T) => eval(x);",
            true,
        ),
        (
            "src/c.tsx",
            "const f = <T = \"a\">(x: T) => x;\neval(z);",
            true,
        ),
        ("src/d.tsx", "const g = () => { return'eval(x)'; };", false),
        ("src/e.tsx", "<p>Don't {eval(x)} can't</p>", true),
        (
            "src/f.tsx",
            "const label = <Label title=\"a,b\">(eval(x))</Label>;",
            false,
        ),
        (
            "src/g.tsx",
            "const label = <Label title=\"a extends b\">(eval(x))</Label>;",
            false,
        ),
        (
            "src/h.tsx",
            "const f = <T extends { id: string; key: number }>(x: T) => eval(x);",
            true,
        ),
        ("src/i.tsx", "const g = <T,>\n  (x: T) => eval(x);", true),
        (
            "src/j.tsx",
            "const label = <Label>(eval(x)\nmore)</Label>;",
            false,
        ),
        (
            "src/k.tsx",
            "const label = <Label data-extends=\"a\">(eval(x))</Label>;",
            false,
        ),
        (
            "src/l.tsx",
            "const f = <T = string>(\n  x: T\n) => eval(x);",
            true,
        ),
        (
            "src/m.tsx",
            "const label = <Label>(\n  eval(x)\n): example</Label>;",
            false,
        ),
        (
            "src/n.tsx",
            "const label = <Label>(eval(x)): note</Label>;",
            false,
        ),
        (
            "src/o.tsx",
            "const f = <T = string>(\n  x: T\n): T => eval(x);",
            true,
        ),
        (
            "src/p.tsx",
            "const f = <T = string>(x: T): { a: T; b: T } => eval(x);",
            true,
        ),
        (
            "src/q.tsx",
            "const f = <T = string>(x: T): {\n  a: T\n} => eval(x);",
            true,
        ),
        (
            "src/r.tsx",
            "const f = <T = string>(\n  x: T\n): Promise<\n  T\n> => eval(x);",
            true,
        ),
        (
            "src/s.tsx",
            "const f = <T = string>(\n  x: T\n):\n  T => eval(x);",
            true,
        ),
        (
            "src/t.tsx",
            "const f = <T = string>(\n  x: T\n):\n  Promise<\n    T\n  > => eval(x);",
            true,
        ),
        (
            "src/u.tsx",
            "const f = <T = string>(x: T):\n  {\n    a: T\n  } => eval(x);",
            true,
        ),
        (
            "src/v.tsx",
            "const label = <Label>(eval(x)):\n  example</Label>;",
            false,
        ),
        (
            "src/w.tsx",
            "const label = <Label>(eval(x)):\n  example\n  => ok</Label>;",
            false,
        ),
        (
            "src/x.tsx",
            "const label = <Label>(eval(x)):\n  => ok</Label>;",
            false,
        ),
        (
            "src/y.tsx",
            "const label = <Label>(eval(x)):\n</Label>;",
            false,
        ),
    ] {
        let lines: Vec<&str> = added.lines().collect();
        let diff = single_file_diff(path, &[], &lines);
        let rep = check_diff_with_guards(std::slice::from_ref(&guard), vec![], &diff)?;
        if should_flag {
            assert_eq!(
                rep.block_count, 1,
                "path={path} added={added:?} findings={:?}",
                rep.findings
            );
            assert_eq!(
                rep.findings[0].match_kind, "pattern",
                "path={path} added={added:?} findings={:?}",
                rep.findings
            );
        } else {
            assert!(
                rep.findings.is_empty(),
                "path={path} added={added:?} findings={:?}",
                rep.findings
            );
        }
    }
    Ok(())
}

#[test]
fn guard_test_and_promote_redact_secret_shaped_ids() -> Result<(), Box<dyn Error>> {
    use passdown::guards::GuardError;

    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    let guards_dir = tmp.path().join("guards");
    fs::create_dir_all(&guards_dir)?;
    common::make_git_repo(&repo, "main", None)?;
    init_project(&repo, &data)?;

    let secret = common::synthetic_gh_token();
    let redacted = GuardError::not_found(&secret).to_string();
    assert!(
        !redacted.contains(&secret) && redacted.contains("[redacted]"),
        "{redacted}"
    );
    assert_eq!(
        GuardError::not_found("my-guard").to_string(),
        "guard \"my-guard\" not found"
    );

    let r = common::path_str(&repo)?;
    let d = common::path_str(&data)?;
    let g = common::path_str(&guards_dir)?;
    for args in [
        vec!["guard", "test", &secret, "--repo", r, "--data-dir", d],
        vec!["guard", "promote", &secret, "--guards-dir", g],
    ] {
        let out = Command::new(bin()).args(&args).output()?;
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains(&secret) && stderr.contains("[redacted]"),
            "args={args:?} stderr={stderr}"
        );
    }

    let mut failing = sample_rust_guard(&secret, &secret)?;
    failing.safe_examples = vec!["let _ = fs::remove_dir_all(safe_path);".to_owned()];
    let mut benign = failing.clone();
    benign.id = NoteId::parse("placeholder-guard")?;
    benign.note_id = NoteId::parse("placeholder-note")?;
    let raw_toml = serialize_guard(&benign)?
        .replace("placeholder-guard", &secret)
        .replace("placeholder-note", &secret);
    fs::write(guards_dir.join(format!("{secret}.toml")), raw_toml)?;
    let dup_err = save_guard(&guards_dir, &failing, false)
        .err()
        .ok_or("expected AlreadyExists error")?
        .to_string();
    assert!(
        !dup_err.contains(&secret) && dup_err.contains("[redacted]"),
        "{dup_err}"
    );
    let overlap = sample_rust_guard("overlap-guard", "dont-rmdir")?;
    fs::write(
        guards_dir.join("overlap-guard.toml"),
        serialize_guard(&overlap)?,
    )?;

    for (check_stderr, args) in [
        (true, vec!["guard", "test", &secret, "--guards-dir", g]),
        (
            true,
            vec![
                "guard",
                "test",
                &secret,
                "--guards-dir",
                g,
                "--format",
                "json",
            ],
        ),
        (true, vec!["guard", "promote", &secret, "--guards-dir", g]),
        (
            true,
            vec![
                "guard",
                "promote",
                &secret,
                "--guards-dir",
                g,
                "--format",
                "json",
            ],
        ),
        (
            false,
            vec!["guard", "test", "overlap-guard", "--guards-dir", g],
        ),
    ] {
        let out = Command::new(bin()).args(&args).output()?;
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains(&secret) && !stderr.contains(&secret),
            "args={args:?} stdout={stdout} stderr={stderr}"
        );
        assert!(
            stdout.contains("[redacted]") && (!check_stderr || stderr.contains("[redacted]")),
            "args={args:?} stdout={stdout} stderr={stderr}"
        );
    }
    Ok(())
}
