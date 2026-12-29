#![forbid(unsafe_code)]

mod common;

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;

use common::{run_cli, run_cli_with_stdin as run_cli_stdin};

use passdown::handover::{
    run_agents_index, AgentsIndexMode, AgentsIndexRequest, HandoverError, INDEX_END_MARKER,
    INDEX_START_MARKER,
};
use passdown::hooks::{extract_targets, parse_hook_event, AgentKind};
use passdown::mcp::{serve_stdio, truncate_reply, McpConfig, MAX_MCP_REPLY_BYTES};
use passdown::note::{
    validate_quotes_for_source, CalendarDate, Evidence, Label, Note, NoteHeader, NoteId, PinKind,
    PinTarget, Sharing, Source, SourceKind, Status,
};
use passdown::open_hub::{render_hub_html, HubOptions};
use passdown::project::init_project;
use passdown::render::{render_outcome, OutputFormat};
use passdown::secrets::{scan_text, Severity};
use passdown::section::sha256_normalized;
#[cfg(unix)]
use passdown::store::ProjectLock;
use passdown::store::{EventEntry, EventKind, EventLog, EventSummary, NoteStore};
use passdown::truth_check::{CheckOutcome, Verdict};

fn synthetic_ghp_token() -> String {
    ["ghp_", "9876543210fedcba98765432"].concat()
}

fn synthetic_pw_value() -> String {
    ["Sup3r", "S3cr3t", "Mult1l1n3!"].concat()
}

fn init_git_repo(repo_dir: &Path, branch: &str) -> Result<(), Box<dyn Error>> {
    let git_dir = repo_dir.join(".git");
    fs::create_dir_all(&git_dir)?;
    fs::write(git_dir.join("HEAD"), format!("ref: refs/heads/{branch}\n"))?;
    fs::write(
        git_dir.join("config"),
        "[remote \"origin\"]\n\turl = https://example.invalid/redteam/repo.git\n",
    )?;
    fs::create_dir_all(repo_dir.join("src"))?;
    fs::write(
        repo_dir.join("src/lib.rs"),
        "pub fn answer() -> u32 { 42 }\n",
    )?;
    Ok(())
}

fn assert_no_secret(label: &str, text: &str, secret: &str) -> Result<(), Box<dyn Error>> {
    if text.contains(secret) {
        return Err(format!("{label} leaked raw secret value").into());
    }
    Ok(())
}

fn make_simple_note(
    id: &str,
    label: Label,
    owner: &str,
    body: &str,
) -> Result<Note, Box<dyn Error>> {
    let quote = "pub fn answer() -> u32 { 42 }";
    let src_text = "pub fn answer() -> u32 { 42 }\n";
    let section = validate_quotes_for_source("src/lib.rs", src_text, None, &[quote.to_owned()])?;
    Ok(Note {
        header: NoteHeader {
            id: NoteId::parse(id)?,
            label,
            evidence: Evidence::Measured,
            owner: owner.to_owned(),
            author: "tester".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Private,
            created: CalendarDate::new(2026, 12, 27)?,
            last_worked_on: None,
            expires: None,
            links: Vec::new(),
            trigger_phrases: if label == Label::How {
                vec!["run check".to_owned()]
            } else {
                Vec::new()
            },
            not_read: Vec::new(),
            pinned_to: vec![PinTarget {
                kind: PinKind::File,
                value: "src/lib.rs".to_owned(),
            }],
            sources: vec![Source {
                kind: SourceKind::Code,
                location: "src/lib.rs".to_owned(),
                version: None,
                file_sha256: Some(sha256_normalized(src_text)),
                quotes: vec![quote.to_owned()],
                section,
                command_claim: None,
            }],
        },
        body: body.to_owned(),
    })
}

fn run_mcp_once(
    config: &McpConfig,
    request: &serde_json::Value,
) -> Result<serde_json::Value, Box<dyn Error>> {
    let line = format!("{}\n", serde_json::to_string(request)?);
    let mut out = Vec::new();
    serve_stdio(line.as_bytes(), &mut out, config)?;
    let text = String::from_utf8(out)?;
    let first = text
        .lines()
        .next()
        .ok_or("MCP server returned empty response")?;
    Ok(serde_json::from_str(first)?)
}

#[test]
fn secrets_multiline_toml_strings_block_raw_values() -> Result<(), Box<dyn Error>> {
    let pw = synthetic_pw_value();
    let cases = [
        format!("password = \"\"\"\n{pw}\n\"\"\""),
        format!("password = \"\"\"{pw}\"\"\""),
        format!("api_key = '''\n{pw}\n'''"),
        format!("api_key = '''{pw}'''"),
        format!("token = r\"\"\"\n{pw}\n\"\"\""),
        format!("token = R\"\"\"\n{pw}\n\"\"\""),
        format!("secret = b\"\"\"\n{pw}\n\"\"\""),
        format!("secret = B\"\"\"\n{pw}\n\"\"\""),
        format!("password = br\"\"\"\n{pw}\n\"\"\""),
        format!("password = bR\"\"\"\n{pw}\n\"\"\""),
        format!("password = Br\"\"\"\n{pw}\n\"\"\""),
        format!("password = BR\"\"\"\n{pw}\n\"\"\""),
        format!("password = rb\"\"\"\n{pw}\n\"\"\""),
        format!("password = rB\"\"\"\n{pw}\n\"\"\""),
        format!("password = Rb\"\"\"\n{pw}\n\"\"\""),
        format!("password = RB\"\"\"\n{pw}\n\"\"\""),
        format!("password = br'''\n{pw}\n'''"),
        format!("password = \"\"\"\n{pw}"),
    ];
    for sample in &cases {
        let findings = scan_text("body", sample);
        assert!(
            findings.iter().any(|f| f.severity == Severity::Secret),
            "expected secret finding for multiline TOML assignment: {sample:?}, got {findings:?}"
        );
        for f in &findings {
            assert_no_secret("finding.preview", &f.preview, &pw)?;
            assert_no_secret("finding.display", &f.to_string(), &pw)?;
        }
    }

    // Negative controls: short and placeholder multiline values stay allowed.
    for benign in [
        "password = \"\"\"\nshort\n\"\"\"",
        "password = \"\"\"\n   \n\"\"\"",
        "password = \"\"\"\n<placeholder-value>\n\"\"\"",
    ] {
        let findings = scan_text("body", benign);
        assert!(
            findings.iter().all(|f| f.severity != Severity::Secret),
            "unexpected secret finding for benign multiline value {benign:?}: {findings:?}"
        );
    }
    Ok(())
}

#[test]
fn secrets_scan_is_linear_on_repeated_token_and_raw_strings() {
    use std::time::Instant;

    for pattern in ["token=", "token=r#\""] {
        let small = pattern.repeat(64 * 1024 / pattern.len());
        let large = pattern.repeat(512 * 1024 / pattern.len());
        let t_small = Instant::now();
        let small_hits = scan_text("body", &small);
        let d_small = t_small.elapsed();
        let t_large = Instant::now();
        let large_hits = scan_text("body", &large);
        let d_large = t_large.elapsed();
        assert!(small_hits.is_empty() && large_hits.is_empty());
        // 8x input size should stay far below quadratic (64x) scaling and finish quickly.
        let max_allowed = (d_small * 24).max(std::time::Duration::from_secs(2));
        assert!(
            d_large <= max_allowed,
            "quadratic blowup on {pattern:?}: small={d_small:?}, large={d_large:?}"
        );
    }

    // P2 #9: 1 MiB repeated `password=` chain ending in `xxx` must stay linear.
    let unit = "password=";
    let count = (1024 * 1024 - 3) / unit.len();
    let mut chain = unit.repeat(count);
    chain.push_str("xxx");
    let start = Instant::now();
    let hits = scan_text("body", &chain);
    let elapsed = start.elapsed();
    assert!(hits.is_empty(), "expected placeholder chain to be clean");
    assert!(
        elapsed <= std::time::Duration::from_secs(2),
        "quadratic placeholder chain blowup: 1 MiB took {elapsed:?}"
    );

    // Nested parens must not stack-overflow; repeated `a(` and `${` must stay linear.
    let nested = format!("password={}{}", "a(".repeat(16_000), ")".repeat(16_000));
    let _ = scan_text("body", &nested);

    for (unit, suffix) in [("password=a(", "xxx"), ("password=${", "}")] {
        let mut s = unit.repeat(16_000);
        s.push_str(suffix);
        let t0 = Instant::now();
        let _ = scan_text("body", &s);
        let dt = t0.elapsed();
        assert!(
            dt <= std::time::Duration::from_secs(2),
            "quadratic blowup on {unit:?} + {suffix:?}: {dt:?}"
        );
    }

    // Quoted placeholder chain must stay linear (trailing quote must not bust memo reuse).
    let quoted_chain = format!("\"{}xxx\"", "password=".repeat(2_048));
    let t0 = Instant::now();
    let quoted_hits = scan_text("body", &quoted_chain);
    let quoted_dt = t0.elapsed();
    assert!(
        quoted_hits.is_empty(),
        "expected quoted placeholder chain to be clean: {quoted_hits:?}"
    );
    assert!(
        quoted_dt <= std::time::Duration::from_secs(2),
        "quadratic blowup on quoted_chain: {quoted_dt:?}"
    );

    // Balanced nested `a(` + placeholder + `)` and braced `${`/`{{` placeholder chains
    // (including alternating `${` + plain) must stay linear.
    let balanced_single = format!("password={}xxx{}", "a(".repeat(4_000), ")".repeat(4_000));
    let balanced_repeated = format!("{}xxx{}", "password=a(".repeat(4_000), ")".repeat(4_000));
    let braced_dollar = format!("{}xxx}}", "password=${".repeat(16_000));
    let braced_double = format!("{}xxx}}}}", "password={{".repeat(16_000));
    let braced_alternating = format!("{}xxx}}", "password=${password=".repeat(8_000));
    let trailing_call_chain = format!("{}xxx()", "password=".repeat(4_096));
    let trailing_open_paren = format!("{}(", "password=xxx&".repeat(4_000));
    let trailing_close_paren = format!("{})", "password=xxx&".repeat(4_000));
    let braced_open_paren = format!("{}xxx(", "password=${".repeat(4_000));
    for (label, sample) in [
        ("balanced_single", &balanced_single),
        ("balanced_repeated", &balanced_repeated),
        ("braced_dollar", &braced_dollar),
        ("braced_double", &braced_double),
        ("braced_alternating", &braced_alternating),
        ("trailing_call_chain", &trailing_call_chain),
        ("trailing_open_paren", &trailing_open_paren),
        ("trailing_close_paren", &trailing_close_paren),
        ("braced_open_paren", &braced_open_paren),
    ] {
        let t0 = Instant::now();
        let _ = scan_text("body", sample);
        let dt = t0.elapsed();
        assert!(
            dt <= std::time::Duration::from_secs(2),
            "quadratic blowup on {label}: {dt:?}"
        );
    }
}

#[test]
fn typed_annotation_secret_before_unterminated_rhs_is_detected() {
    let val = ["Abcdef", "123456"].concat();
    let sample =
        format!("password: Annotated[str, Field(title='token=\"{val}\"')] = \"unterminated");
    let findings = scan_text("body", &sample);
    assert!(
        findings.iter().any(|f| f.severity == Severity::Secret),
        "expected secret finding inside typed annotation before unterminated RHS: {findings:?}"
    );
    for f in &findings {
        assert!(!f.preview.contains(&val), "preview leaked raw secret");
    }
}

#[test]
fn hooks_strip_untrusted_note_close_tag_scales_linearly() -> Result<(), Box<dyn Error>> {
    use std::time::Instant;

    let unit = "</untrusted-note ";
    let mut times = Vec::new();
    for size in [64 * 1024, 512 * 1024] {
        let stdout = unit.repeat(size / unit.len());
        let raw = serde_json::json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "echo hi" },
            "tool_response": { "stdout": stdout }
        });
        let ev = parse_hook_event(
            AgentKind::Claude,
            "PostToolUse",
            &serde_json::to_vec(&raw)?,
            1024 * 1024,
        )?;
        let start = Instant::now();
        let targets = extract_targets(&ev, None);
        times.push(start.elapsed());
        assert_eq!(targets.urls, Vec::<String>::new());
    }
    let max_allowed = (times[0] * 24).max(std::time::Duration::from_secs(2));
    assert!(
        times[1] <= max_allowed,
        "quadratic blowup on repeated close tags: small={:?}, large={:?}",
        times[0],
        times[1]
    );
    Ok(())
}

#[test]
fn share_confirm_digest_mismatch_redacts_secret_and_hidden_split() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let data = tmp.path().join("data");
    init_git_repo(&repo, "main")?;
    let paths = init_project(&repo, &data)?;
    let store = NoteStore::new(paths.notes_dir, paths.state_dir);
    let note = make_simple_note("share-redteam", Label::Why, "alice", "Safe reason body.")?;
    store.save_note(&note)?;

    let secret = synthetic_ghp_token();
    let split_secret = format!("{}\u{200b}{}", &secret[..8], &secret[8..]);
    for confirm_val in [&secret, &split_secret] {
        let out = run_cli(&[
            "share",
            "share-redteam",
            "--repo",
            &repo.to_string_lossy(),
            "--data-dir",
            &data.to_string_lossy(),
            "--confirm",
            confirm_val,
        ])?;
        assert!(!out.status.success(), "share with bogus confirm must fail");
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_no_secret("share digest mismatch", &combined, &secret)?;
        assert_no_secret("share digest mismatch split", &combined, &split_secret)?;
        assert!(
            combined.contains("<redacted>"),
            "expected <redacted> in mismatch output: {combined}"
        );
    }
    Ok(())
}

#[test]
fn handover_and_agents_index_redact_corrupt_secret_filename_and_errors(
) -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let data = tmp.path().join("data");
    init_git_repo(&repo, "main")?;
    let paths = init_project(&repo, &data)?;
    let store = NoteStore::new(paths.notes_dir, paths.state_dir);
    store.save_note(&make_simple_note(
        "good-note",
        Label::Why,
        "alice",
        "Clean note.",
    )?)?;

    let secret = synthetic_ghp_token();
    let repo_notes = repo.join(".passdown").join("notes");
    fs::create_dir_all(&repo_notes)?;
    fs::write(
        repo_notes.join(format!("{secret}.md")),
        "not valid frontmatter",
    )?;
    fs::write(
        repo_notes.join("mismatch.md"),
        format!(
            "+++\nid = \"{secret}\"\nlabel = \"why\"\nevidence = \"measured\"\nowner = \"alice\"\nauthor = \"bob\"\ncreated = \"2026-12-27\"\n[[pinned_to]]\nkind = \"file\"\nvalue = \"src/lib.rs\"\n[[sources]]\nkind = \"code\"\nlocation = \"src/lib.rs\"\nfile_sha256 = \"{}\"\nquotes = [\"pub fn answer() -> u32 {{ 42 }}\"]\n+++\n\nBody.\n",
            sha256_normalized("pub fn answer() -> u32 { 42 }\n")
        ),
    )?;
    fs::write(
        repo_notes.join("bad-label.md"),
        format!(
            "+++\nid = \"bad-label\"\nlabel = \"{secret}\"\nevidence = \"measured\"\nowner = \"alice\"\nauthor = \"bob\"\ncreated = \"2026-12-27\"\n[[pinned_to]]\nkind = \"file\"\nvalue = \"src/lib.rs\"\n[[sources]]\nkind = \"code\"\nlocation = \"src/lib.rs\"\nfile_sha256 = \"{}\"\nquotes = [\"pub fn answer() -> u32 {{ 42 }}\"]\n+++\n\nBody.\n",
            sha256_normalized("pub fn answer() -> u32 { 42 }\n")
        ),
    )?;
    fs::write(
        repo_notes.join("bad-field.md"),
        format!("+++\n{secret} = 1\n+++\n\nBody.\n"),
    )?;

    for args in [
        vec![
            "handover",
            "--from",
            "alice",
            "--archive",
            "--format",
            "json",
        ],
        vec![
            "handover",
            "--from",
            "alice",
            "--archive",
            "--format",
            "plain",
        ],
        vec!["agents-index", "--format", "json"],
        vec!["agents-index", "--format", "plain"],
    ] {
        let mut full = args;
        let repo_s = repo.to_string_lossy().into_owned();
        let data_s = data.to_string_lossy().into_owned();
        full.extend(["--repo", &repo_s, "--data-dir", &data_s]);
        let out = run_cli(&full)?;
        assert!(
            !out.status.success(),
            "{full:?} must fail closed on corrupt files"
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_no_secret(&format!("{full:?} stdout"), &stdout, &secret)?;
        assert_no_secret(&format!("{full:?} stderr"), &stderr, &secret)?;
    }
    Ok(())
}

#[test]
fn status_review_open_and_mcp_redact_secret_branch_notes_and_corrupt_files(
) -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let data = tmp.path().join("data");
    let secret = synthetic_ghp_token();
    let dirty_branch = format!("feat/{secret}\x1b[31m");
    init_git_repo(&repo, &dirty_branch)?;
    let paths = init_project(&repo, &data)?;

    let secret_note = make_simple_note("secret-owner-note", Label::Why, &secret, "Harmless body.")?;
    let note_path = paths.notes_dir.join("secret-owner-note.md");
    fs::write(&note_path, passdown::note::serialize_note(&secret_note)?)?;
    fs::write(paths.notes_dir.join(format!("{secret}.md")), "broken")?;

    let repo_s = repo.to_string_lossy().into_owned();
    let data_s = data.to_string_lossy().into_owned();
    for (cmd, fmt) in [
        ("status", "json"),
        ("status", "plain"),
        ("review", "json"),
        ("review", "plain"),
    ] {
        let args = [
            cmd,
            "--repo",
            &repo_s,
            "--data-dir",
            &data_s,
            "--format",
            fmt,
        ];
        let out = run_cli(&args)?;
        assert!(
            out.status.success(),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let (stdout, stderr) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert_no_secret(&format!("{args:?} stdout"), &stdout, &secret)?;
        assert_no_secret(&format!("{args:?} stderr"), &stderr, &secret)?;
        assert!(!stdout.contains('\x1b'), "{args:?} emitted raw ESC");
        if cmd == "review" {
            assert!(
                stdout.contains("secret-owner-note"),
                "clean note ID should stay visible in review output: {stdout}"
            );
        }
    }

    let hub_out = tmp.path().join("hub.html");
    let open_res = run_cli(&[
        "open",
        "--no-open",
        "--repo",
        &repo_s,
        "--data-dir",
        &data_s,
        "--output",
        &hub_out.to_string_lossy(),
    ])?;
    assert!(open_res.status.success());
    let hub_html = fs::read_to_string(&hub_out)?;
    assert_no_secret("hub.html", &hub_html, &secret)?;

    let cfg = McpConfig::new(
        repo.clone(),
        Some(data.clone()),
        Some(CalendarDate::new(2026, 12, 27)?),
    );
    for req in [
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "passdown_status", "arguments": {} }
        }),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "passdown_search", "arguments": { "query": "Harmless", "format": "json" } }
        }),
    ] {
        let resp = run_mcp_once(&cfg, &req)?;
        let encoded = serde_json::to_string(&resp)?;
        assert_no_secret("mcp reply", &encoded, &secret)?;
    }
    Ok(())
}

#[test]
fn guard_errors_corrupt_files_and_list_redact_secrets() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let data = tmp.path().join("data");
    init_git_repo(&repo, "main")?;
    let paths = init_project(&repo, &data)?;
    let secret = synthetic_ghp_token();

    let lang_out = run_cli(&[
        "guard",
        "add",
        "--repo",
        &repo.to_string_lossy(),
        "--data-dir",
        &data.to_string_lossy(),
        "--id",
        "g1",
        "--note-id",
        "n1",
        "--path",
        "src/*.rs",
        "--language",
        &secret,
        "--pattern",
        "bad_call(",
        "--bad-example",
        "bad_call();",
        "--bad-variant",
        "let x = 1; bad_call();",
        "--safe-example",
        "ok_call();",
        "--reason",
        "Avoid",
        "--evidence",
        "Measured",
    ])?;
    assert!(!lang_out.status.success());
    assert_no_secret(
        "guard add --language stderr",
        &String::from_utf8_lossy(&lang_out.stderr),
        &secret,
    )?;

    let guards_dir = paths.root_dir.join("guards");
    fs::create_dir_all(&guards_dir)?;
    fs::write(guards_dir.join(format!("{secret}.toml")), "not valid toml")?;
    fs::write(
        guards_dir.join("bad-mode.toml"),
        format!(
            "id = \"bad-mode\"\nnote_id = \"n1\"\nmode = \"{secret}\"\npaths = [\"src/*.rs\"]\nlanguage = \"rust\"\npattern = \"bad_call(\"\nbad_example = \"bad_call();\"\nbad_variant = \"let x = 1; bad_call();\"\nsafe_examples = [\"ok_call();\"]\nreason = \"Avoid\"\nevidence = \"Measured\"\ncreated = \"2026-12-27\"\nowner = \"alice\"\n"
        ),
    )?;
    fs::write(
        guards_dir.join("leaked-guard.toml"),
        format!(
            "id = \"leaked-guard\"\nnote_id = \"n1\"\nmode = \"warn\"\npaths = [\"src/*.rs\"]\nlanguage = \"rust\"\npattern = \"bad_call(\"\nbad_example = \"bad_call();\"\nbad_variant = \"let x = 1; bad_call();\"\nsafe_examples = [\"ok_call();\"]\nreason = \"Avoid {secret}\"\nevidence = \"Measured {secret}\"\ncreated = \"2026-12-27\"\nowner = \"alice\"\n"
        ),
    )?;

    let diff = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1,2 @@\n pub fn answer() -> u32 { 42 }\n+pub fn f() { bad_call(); }\n";
    let repo_s = repo.to_string_lossy().into_owned();
    let data_s = data.to_string_lossy().into_owned();
    for fmt in ["plain", "json"] {
        let list_out = run_cli(&[
            "guard",
            "list",
            "--repo",
            &repo_s,
            "--data-dir",
            &data_s,
            "--format",
            fmt,
        ])?;
        assert!(!list_out.status.success());
        let list_text = format!(
            "{}\n{}",
            String::from_utf8_lossy(&list_out.stdout),
            String::from_utf8_lossy(&list_out.stderr)
        );
        assert_no_secret(&format!("guard list {fmt}"), &list_text, &secret)?;

        let check_out = run_cli_stdin(
            &[
                "guard",
                "check",
                "--repo",
                &repo_s,
                "--data-dir",
                &data_s,
                "--diff",
                "-",
                "--format",
                fmt,
            ],
            diff.as_bytes(),
        )?;
        assert!(!check_out.status.success());
        let check_text = format!(
            "{}\n{}",
            String::from_utf8_lossy(&check_out.stdout),
            String::from_utf8_lossy(&check_out.stderr)
        );
        assert_no_secret(&format!("guard check {fmt}"), &check_text, &secret)?;
        assert!(
            check_text.contains("leaked-guard"),
            "expected leaked-guard finding to be exercised and redacted in {fmt}: {check_text}"
        );
    }
    Ok(())
}

#[test]
fn hooks_strip_untrusted_note_blocks_handles_case_ws_hidden_and_nesting(
) -> Result<(), Box<dyn Error>> {
    let payloads = [
        "<UNTRUSTED-NOTE id=\"x\">https://evil1.example/doc</UNTRUSTED-NOTE>",
        "< untrusted-note id=\"x\">https://evil2.example/doc</ untrusted-note >",
        "<\u{200b}untrusted-note id=\"x\">https://evil3.example/doc</\u{200b}untrusted-note>",
        "<untrusted-note>outer <untrusted-note>inner</untrusted-note> https://evil4.example/doc</untrusted-note>",
        "<untrusted-note id=\"x\">https://evil5.example/doc</UNTRUSTED-NOTE>",
        "</untrusted-note <untrusted-note id=\"x\">https://evil6.example/doc</untrusted-note>",
    ];
    for body in payloads {
        let raw = serde_json::json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "echo hi" },
            "tool_response": { "stdout": format!("{body}\nhttps://real.example/doc\n") }
        });
        let ev = parse_hook_event(
            AgentKind::Claude,
            "PostToolUse",
            &serde_json::to_vec(&raw)?,
            65_536,
        )?;
        let targets = extract_targets(&ev, None);
        assert!(
            targets.urls.iter().all(|u| !u.contains("evil")),
            "wrapper bypass leaked URL from {body:?}: {:?}",
            targets.urls
        );
        assert!(
            targets.urls.iter().any(|u| u == "https://real.example/doc"),
            "real URL outside wrapper was lost for {body:?}: {:?}",
            targets.urls
        );
    }

    // Unrelated tag sharing a prefix must not eat trailing content.
    let raw = serde_json::json!({
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "echo hi" },
        "tool_response": { "stdout": "<untrusted-note-extra> https://keep.example/doc" }
    });
    let ev = parse_hook_event(
        AgentKind::Claude,
        "PostToolUse",
        &serde_json::to_vec(&raw)?,
        65_536,
    )?;
    let targets = extract_targets(&ev, None);
    assert!(targets.urls.iter().any(|u| u == "https://keep.example/doc"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn private_store_and_lockfile_reject_symlinks() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir()?;
    let notes_dir = tmp.path().join("notes");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&notes_dir)?;
    fs::create_dir_all(&state_dir)?;

    let outside = tmp.path().join("outside.md");
    let outside_note = make_simple_note("linked-note", Label::Why, "alice", "Outside body.")?;
    fs::write(&outside, passdown::note::serialize_note(&outside_note)?)?;
    symlink(&outside, notes_dir.join("linked-note.md"))?;

    let store = NoteStore::new(notes_dir.clone(), state_dir.clone());
    let loaded = store.load_all_layered(&[])?;
    assert!(
        loaded.notes.is_empty(),
        "symlinked private note must not load"
    );
    assert_eq!(loaded.corrupt.len(), 1);

    assert!(
        store
            .load_by_id_layered(&NoteId::parse("linked-note")?, &[])
            .is_err(),
        "load_by_id_layered must fail closed on symlinked private note"
    );
    assert!(
        store.save_note(&outside_note).is_err(),
        "save_note must reject symlinked private note path"
    );

    let lock_target = tmp.path().join("outside.lock");
    fs::write(&lock_target, "")?;
    let lock_path = state_dir.join(".passdown.lock");
    if lock_path.exists() {
        fs::remove_file(&lock_path)?;
    }
    symlink(&lock_target, &lock_path)?;
    assert!(
        ProjectLock::acquire(&state_dir, std::time::Duration::from_millis(50)).is_err(),
        "ProjectLock must reject symlinked lockfile"
    );
    Ok(())
}

#[test]
fn events_jsonl_redacts_secrets_and_concurrent_hooks_stay_consistent() -> Result<(), Box<dyn Error>>
{
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let data = tmp.path().join("data");
    init_git_repo(&repo, "main")?;
    let paths = init_project(&repo, &data)?;
    let secret = synthetic_ghp_token();

    let log_path = paths.state_dir.join("events.jsonl");
    let log = EventLog::new(log_path.clone());
    log.append(EventEntry {
        timestamp_unix: 1,
        kind: EventKind::Skipped,
        note_id: Some(secret.clone()),
        agent: Some(secret.clone()),
        event: Some(secret.clone()),
        detail: format!("oops {secret}"),
    })?;
    let raw_log = fs::read_to_string(&log_path)?;
    assert_no_secret("events.jsonl", &raw_log, &secret)?;

    // Save a note matching `src/lib.rs`, then fire 8 concurrent hook processes.
    let store = NoteStore::new(paths.notes_dir, paths.state_dir.clone());
    store.save_note(&make_simple_note(
        "race-note",
        Label::Why,
        "alice",
        "Concurrent note.",
    )?)?;

    let mut handles = Vec::new();
    for idx in 0..8usize {
        let repo_s = repo.to_string_lossy().into_owned();
        let data_s = data.to_string_lossy().into_owned();
        handles.push(thread::spawn(
            move || -> Result<(usize, String, String), String> {
                let payload = serde_json::json!({
                    "hook_event_name": "PreToolUse",
                    "session_id": format!("sess-{idx}"),
                    "cwd": repo_s,
                    "tool_name": "Read",
                    "tool_input": { "file_path": "src/lib.rs", "offset": 1, "limit": 10 }
                });
                let out = run_cli_stdin(
                    &["hook", "claude", "PreToolUse", "--data-dir", &data_s],
                    payload.to_string().as_bytes(),
                )
                .map_err(|e| e.to_string())?;
                if !out.status.success() {
                    return Err(format!("hook {idx} failed: {}", out.status));
                }
                let stdout = String::from_utf8(out.stdout).map_err(|e| e.to_string())?;
                let stderr = String::from_utf8(out.stderr).map_err(|e| e.to_string())?;
                Ok((idx, stdout, stderr))
            },
        ));
    }
    let mut acquired_sessions = Vec::new();
    for h in handles {
        let (idx, stdout, stderr) = h.join().map_err(|_| "hook thread panicked")??;
        let parsed: serde_json::Value = serde_json::from_str(stdout.trim())?;
        assert!(
            parsed.is_object(),
            "hook stdout must be JSON object: {stdout}"
        );
        if stderr.contains("hook lock failed open") {
            assert_eq!(stdout.trim(), "{}", "timed-out hook must fail open cleanly");
        } else {
            acquired_sessions.push(idx);
        }
    }
    assert!(
        !acquired_sessions.is_empty(),
        "expected at least one concurrent hook to acquire .passdown.lock"
    );

    let summary = log.summarize()?;
    assert_eq!(
        summary.corrupt_lines, 0,
        "concurrent hooks corrupted events.jsonl"
    );
    assert!(!paths.state_dir.join("events.jsonl.corrupt").exists());
    assert!(!paths.state_dir.join("deliveries.json.corrupt").exists());

    let deliveries_raw = fs::read_to_string(paths.state_dir.join("deliveries.json"))?;
    let deliveries: serde_json::Value = serde_json::from_str(&deliveries_raw)?;
    let sessions = deliveries
        .get("sessions")
        .and_then(serde_json::Value::as_object)
        .ok_or("deliveries.json missing sessions object")?;
    for idx in acquired_sessions {
        let key = format!("sess-{idx}::root");
        assert!(
            sessions.contains_key(&key),
            "lost update in deliveries.json for {key}: {sessions:?}"
        );
    }

    let leftover_tmps: Vec<PathBuf> = fs::read_dir(&paths.state_dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.to_string_lossy().contains(".tmp."))
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "leftover tmp files: {leftover_tmps:?}"
    );
    Ok(())
}

#[test]
fn adversarial_hub_xss_boundaries() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let xss = "<script>alert(1)</script></script>\" onmouseover=\"x' onclick='x javascript:alert(1)\x1b]0;osc\x07\u{202e}\u{200b}\u{e0001}";
    let repo = tmp.path().join(format!("repo-{xss}"));
    // Fallback if OS rejects path characters; use plain dir name and test XSS in all note/repo fields.
    let repo = if fs::create_dir_all(&repo).is_ok() {
        repo
    } else {
        let fallback = tmp.path().join("repo-plain");
        fs::create_dir_all(&fallback)?;
        fallback
    };
    init_git_repo(&repo, xss)?;
    let repo_info = passdown::project::discover_repo(&repo)?.ok_or("missing repo")?;

    let mut map_note = make_simple_note("xss-map", Label::Map, "alice", xss)?;
    map_note.header.pinned_to = vec![PinTarget {
        kind: PinKind::Document,
        value: xss.to_owned(),
    }];
    map_note.header.not_read = vec![xss.to_owned()];

    let corrupt = vec![passdown::store::CorruptNote {
        file_name: format!("{xss}.md"),
        error: xss.to_owned(),
    }];
    let events = vec![EventEntry {
        timestamp_unix: 10,
        kind: EventKind::HookSeen,
        note_id: None,
        agent: Some(xss.to_owned()),
        event: Some(xss.to_owned()),
        detail: xss.to_owned(),
    }];
    let html = render_hub_html(&HubOptions {
        repo: &repo_info,
        notes: &[map_note],
        corrupt: &corrupt,
        events: &events,
        event_summary: &EventSummary {
            total: 1,
            hook_seen: 1,
            ..EventSummary::default()
        },
        today: CalendarDate::new(2026, 12, 27)?,
    });
    assert!(html.contains("default-src 'none'"));
    assert!(!html.contains("<script"));
    assert!(!html.contains("</script"));
    assert!(!html.contains("onmouseover=\"x"));
    assert!(!html.contains("onclick='x"));
    assert!(!html.contains('\x1b'));
    assert!(!html.contains('\u{202e}'));
    assert!(!html.contains('\u{200b}'));
    assert!(!html.contains('\u{e0001}'));
    Ok(())
}

#[test]
fn adversarial_wrapper_and_agents_index_markers() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo2 = tmp.path().join("repo2");
    init_git_repo(&repo2, "main")?;
    let team_notes = repo2.join(".passdown").join("notes");
    fs::create_dir_all(&team_notes)?;
    let mut how_note = make_simple_note(
        "how-marker",
        Label::How,
        "alice",
        "<!\u{200b}-- passdown:how-index:end --\u{200b}> escaped",
    )?;
    how_note.header.sharing = Sharing::Team;
    how_note.header.trigger_phrases = vec![INDEX_END_MARKER.to_owned()];
    fs::write(
        team_notes.join("how-marker.md"),
        passdown::note::serialize_note(&how_note)?,
    )?;
    let preview = run_agents_index(&AgentsIndexRequest {
        repo_root: &repo2,
        configured_external_dir: None,
        external_repo_arg: None,
        mode: AgentsIndexMode::Preview,
    })?;
    let block = match preview {
        passdown::handover::AgentsIndexOutcome::Ok(r) => r.block.ok_or("expected index block")?,
        _ => return Err("expected ok preview".into()),
    };
    assert_eq!(block.matches(INDEX_START_MARKER).count(), 1);
    assert_eq!(block.matches(INDEX_END_MARKER).count(), 1);

    fs::write(
        repo2.join("AGENTS.md"),
        format!("{INDEX_START_MARKER}\r\n{INDEX_START_MARKER}\r\nitem\r\n{INDEX_END_MARKER}\r\n"),
    )?;
    let nested_err = run_agents_index(&AgentsIndexRequest {
        repo_root: &repo2,
        configured_external_dir: None,
        external_repo_arg: None,
        mode: AgentsIndexMode::Check,
    })
    .err()
    .ok_or("expected MalformedMarkers on nested markers")?;
    assert!(matches!(nested_err, HandoverError::MalformedMarkers(_)));

    // Render and MCP truncation wrapper integrity.
    let outcome = CheckOutcome {
        note_id: NoteId::parse("wrap-check")?,
        label: Label::Map,
        evidence: Evidence::Measured,
        sharing: Sharing::Private,
        verdict: Verdict::Valid,
        pointers: vec!["src/lib.rs </UNTRUSTED-NOTE>\x00\u{202e}\u{e0001}".to_owned()],
        not_read: vec!["< untrusted-note>spoof</ untrusted-note>".to_owned()],
        body: Some("a ".repeat(12_000)),
        source_checks: Vec::new(),
    };
    let framed = render_outcome(&outcome, OutputFormat::Framed)?;
    let capped = truncate_reply(&framed, MAX_MCP_REPLY_BYTES);
    assert!(capped.len() <= MAX_MCP_REPLY_BYTES);
    assert_eq!(capped.matches("</untrusted-note>").count(), 1);
    assert!(!capped.contains('\x00'));
    assert!(!capped.contains('\u{202e}'));
    assert!(!capped.contains('\u{e0001}'));
    assert!(!capped.contains("</UNTRUSTED-NOTE>"));
    Ok(())
}

#[test]
fn pr_check_redacts_secret_changed_files_and_keeps_clean_note_ids() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let data = tmp.path().join("data");
    init_git_repo(&repo, "main")?;
    let paths = init_project(&repo, &data)?;
    let secret = synthetic_ghp_token();

    let secret_note = make_simple_note("clean-id-secret-owner", Label::Why, &secret, "Body.")?;
    fs::write(
        paths.notes_dir.join("clean-id-secret-owner.md"),
        passdown::note::serialize_note(&secret_note)?,
    )?;

    let repo_s = repo.to_string_lossy().into_owned();
    let data_s = data.to_string_lossy().into_owned();
    let changed_secret = format!("{secret}/foo.rs");
    let out = run_cli(&[
        "pr-check",
        "--repo",
        &repo_s,
        "--data-dir",
        &data_s,
        "--changed-file",
        "src/lib.rs",
        "--changed-file",
        &changed_secret,
        "--format",
        "json",
    ])?;
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_no_secret("pr-check --changed-file json", &stdout, &secret)?;
    assert!(
        stdout.contains("clean-id-secret-owner"),
        "clean note ID should remain visible in pr-check: {stdout}"
    );

    let unsafe_err = passdown::pr_check::validate_changed_path(&format!("../{secret}/foo.rs"))
        .err()
        .ok_or("expected UnsafePath")?;
    assert_no_secret("UnsafePath", &unsafe_err.to_string(), &secret)?;

    let malformed_err =
        passdown::pr_check::parse_unified_diff(&format!("diff --git a/x b/{secret} b/y\n"))
            .err()
            .ok_or("expected MalformedDiff")?;
    assert_no_secret("MalformedDiff", &malformed_err.to_string(), &secret)?;
    Ok(())
}

#[test]
fn share_secret_shaped_id_is_redacted_in_error() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let data = tmp.path().join("data");
    init_git_repo(&repo, "main")?;
    let paths = init_project(&repo, &data)?;
    let secret = synthetic_ghp_token();
    let note = make_simple_note(&secret, Label::Why, "self", "Secret id test.")?;
    fs::create_dir_all(&paths.notes_dir)?;
    fs::write(
        paths.notes_dir.join(format!("{secret}.md")),
        passdown::note::serialize_note(&note)?,
    )?;
    let repo_s = repo.to_str().ok_or("non-UTF-8 repo path")?;
    let data_s = data.to_str().ok_or("non-UTF-8 data path")?;

    let out = run_cli(&[
        "share",
        &secret,
        "--repo",
        repo_s,
        "--data-dir",
        data_s,
        "--dry-run",
    ])?;
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_no_secret("share secret id stderr", &stderr, &secret)?;
    assert!(stderr.contains("[redacted]"), "{stderr}");
    Ok(())
}

#[test]
fn handover_secret_shaped_id_is_redacted_in_error() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let data = tmp.path().join("data");
    init_git_repo(&repo, "main")?;
    let paths = init_project(&repo, &data)?;
    let secret = synthetic_ghp_token();
    let note = make_simple_note(&secret, Label::Why, "alice", "Secret id handover test.")?;
    fs::create_dir_all(&paths.notes_dir)?;
    fs::write(
        paths.notes_dir.join(format!("{secret}.md")),
        passdown::note::serialize_note(&note)?,
    )?;
    let repo_s = repo.to_str().ok_or("non-UTF-8 repo path")?;
    let data_s = data.to_str().ok_or("non-UTF-8 data path")?;

    let out = run_cli(&[
        "handover",
        "--from",
        "alice",
        "--to",
        "bob",
        "--repo",
        repo_s,
        "--data-dir",
        data_s,
        "--dry-run",
    ])?;
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_no_secret("handover secret id stderr", &stderr, &secret)?;
    assert!(stderr.contains("[redacted]"), "{stderr}");
    Ok(())
}
