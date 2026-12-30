#![forbid(unsafe_code)]

mod common;

use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::Command;

use common::{
    make_git_repo, path_str, run_cli, setup_project, snapshot_tree, synthetic_gh_token, write_file,
};
use passdown::hooks::quote_shell_arg;
use passdown::note::{
    CalendarDate, Evidence, Label, Note, NoteHeader, NoteId, PinKind, PinTarget, Sharing, Source,
    SourceKind, Status,
};
use passdown::project::load_project;
use passdown::section::sha256_normalized;
use passdown::store::NoteStore;
use serde_json::Value;

const TODAY: &str = "2026-12-29";

fn parse_json(bytes: &[u8]) -> Result<Value, Box<dyn Error>> {
    Ok(serde_json::from_slice(bytes)?)
}

fn show_verdict_json(id: &str, repo: &Path, data: &Path) -> Result<String, Box<dyn Error>> {
    let out = run_cli(&[
        "show",
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
        "--today",
        TODAY,
        "--format",
        "json",
        id,
    ])?;
    assert!(
        out.status.success(),
        "show failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val = parse_json(&out.stdout)?;
    Ok(val["verdict"].as_str().unwrap_or_default().to_owned())
}

fn reverify_json(id: &str, repo: &Path, data: &Path) -> Result<Value, Box<dyn Error>> {
    let out = run_cli(&[
        "reverify",
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
        "--today",
        TODAY,
        "--format",
        "json",
        id,
    ])?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "reverify failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    parse_json(&out.stdout)
}

fn prepend_bin_to_path() -> Result<std::ffi::OsString, Box<dyn Error>> {
    let bin_path = Path::new(env!("CARGO_BIN_EXE_passdown"));
    let bin_dir = bin_path
        .parent()
        .ok_or("missing parent directory for passdown binary")?;
    let existing_path = std::env::var_os("PATH").unwrap_or_default();
    Ok(std::env::join_paths(
        std::iter::once(bin_dir.to_path_buf()).chain(std::env::split_paths(&existing_path)),
    )?)
}

fn run_suggested_command(cmd: &str, repo: &Path, data: &Path) -> Result<(), Box<dyn Error>> {
    let new_path = prepend_bin_to_path()?;
    let output = Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .current_dir(repo)
        .env("PASSDOWN_DATA_DIR", data)
        .env("PATH", new_path)
        .output()?;
    assert!(
        output.status.success(),
        "suggested command failed: {cmd}\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

fn init_real_git_repo(repo: &Path, data: &Path) -> Result<(), Box<dyn Error>> {
    fs::create_dir_all(repo.join("src"))?;
    write_file(&repo.join("src/app.rs"), "pub fn run() {}\n")?;
    for args in [
        &["init", "-b", "main"][..],
        &["add", "src/app.rs"][..],
        &["commit", "-m", "init"][..],
    ] {
        let status = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .status()?;
        assert!(status.success(), "git {args:?} failed");
    }
    let init = run_cli(&[
        "init",
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
    ])?;
    assert!(init.status.success());
    Ok(())
}

fn write_raw_private_note(repo: &Path, data: &Path, note: &Note) -> Result<(), Box<dyn Error>> {
    let (_, _, paths) =
        load_project(repo, data)?.ok_or("expected initialized project for raw note")?;
    let store = NoteStore::new(paths.notes_dir, paths.state_dir);
    store.save_note(note)?;
    Ok(())
}

#[test]
fn reverify_valid_note_is_read_only_and_needs_no_refresh() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(&repo.join("src/lib.rs"), "line one\npub fn stable() {}\n")?;

    let keep = run_cli(&[
        "keep",
        "--id",
        "valid-note",
        "--label",
        "why",
        "--source",
        "code:src/lib.rs",
        "--lines",
        "2-2",
        "--body",
        "Stable helper.",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
    ])?;
    assert!(keep.status.success());

    let repo_before = snapshot_tree(&repo)?;
    let data_before = snapshot_tree(&data)?;

    let report = reverify_json("valid-note", &repo, &data)?;
    assert_eq!(report["id"], "valid-note");
    assert_eq!(report["verdict"], "valid");
    assert_eq!(report["needs_refresh"], false);
    assert_eq!(report["command_ready"], false);
    assert!(report["suggested_command"].is_null());
    assert!(report["follow_up"].is_null());

    let plain = run_cli(&[
        "reverify",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
        "valid-note",
    ])?;
    assert!(plain.status.success());
    let plain_text = String::from_utf8_lossy(&plain.stdout);
    assert!(plain_text.contains("Needs refresh: no"), "{plain_text}");

    assert_eq!(snapshot_tree(&repo)?, repo_before);
    assert_eq!(snapshot_tree(&data)?, data_before);
    Ok(())
}

#[test]
fn reverify_whole_file_drift_exact_lines_command_restores_valid() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(
        &repo.join("src/calc.rs"),
        "pub fn alpha() {}\npub fn keep_me() {}\npub fn beta() {}\n",
    )?;

    let keep = run_cli(&[
        "keep",
        "--id",
        "whole-drift",
        "--label",
        "why",
        "--source",
        "code:src/calc.rs",
        "--lines",
        "2-2",
        "--evidence",
        "reported",
        "--owner",
        "alice",
        "--author",
        "reviewer",
        "--body",
        "Why we keep 'alpha' & $vars.",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
    ])?;
    assert!(keep.status.success());

    // Shift the quoted line down by inserting new lines above it.
    write_file(
        &repo.join("src/calc.rs"),
        "// header 1\n// header 2\npub fn alpha() {}\npub fn keep_me() {}\npub fn beta() {}\n",
    )?;
    assert_eq!(
        show_verdict_json("whole-drift", &repo, &data)?,
        "pointers_only"
    );

    let report = reverify_json("whole-drift", &repo, &data)?;
    assert_eq!(report["needs_refresh"], true);
    assert_eq!(report["command_ready"], true);
    let cmd = report["suggested_command"]
        .as_str()
        .ok_or("missing suggested_command")?;
    assert!(cmd.contains("--lines 4-4"), "{cmd}");
    assert!(cmd.contains("--evidence reported"), "{cmd}");
    assert!(cmd.contains("--owner alice"), "{cmd}");
    assert!(cmd.contains("--author reviewer"), "{cmd}");

    let plain = run_cli(&[
        "reverify",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
        "whole-drift",
    ])?;
    assert!(plain.status.success());
    let plain_text = String::from_utf8_lossy(&plain.stdout);
    assert!(
        plain_text.contains("ready to run after confirming body"),
        "{plain_text}"
    );
    assert!(
        plain_text.contains("L4: pub fn keep_me() {}"),
        "{plain_text}"
    );

    run_suggested_command(cmd, &repo, &data)?;
    assert_eq!(show_verdict_json("whole-drift", &repo, &data)?, "valid");
    Ok(())
}

#[test]
fn reverify_midline_substring_quote_uses_quote_flag_and_restores_valid(
) -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(
        &repo.join("src/mid.rs"),
        "pub fn entry() { let retry_limit = 5; }\n",
    )?;

    let keep = run_cli(&[
        "keep",
        "--id",
        "midline-drift",
        "--label",
        "dont",
        "--source",
        "code:src/mid.rs",
        "--quote",
        "retry_limit = 5",
        "--body",
        "Do not bump retry_limit blindly.",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
    ])?;
    assert!(keep.status.success());

    write_file(
        &repo.join("src/mid.rs"),
        "// moved\npub fn entry() { let retry_limit = 5; }\n",
    )?;
    assert_eq!(
        show_verdict_json("midline-drift", &repo, &data)?,
        "pointers_only"
    );

    let report = reverify_json("midline-drift", &repo, &data)?;
    assert_eq!(report["needs_refresh"], true);
    assert_eq!(report["command_ready"], true);
    let cmd = report["suggested_command"]
        .as_str()
        .ok_or("missing suggested_command")?;
    assert!(cmd.contains("--quote"), "{cmd}");
    assert!(!cmd.contains("--lines"), "{cmd}");

    run_suggested_command(cmd, &repo, &data)?;
    assert_eq!(show_verdict_json("midline-drift", &repo, &data)?, "valid");
    Ok(())
}

#[test]
fn reverify_drifted_quote_and_deleted_section_require_manual_review() -> Result<(), Box<dyn Error>>
{
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(
        &repo.join("src/drift.rs"),
        "fn header() {}\nfn old_sentinel_token() {}\nfn tail() {}\n",
    )?;
    let keep = run_cli(&[
        "keep",
        "--id",
        "drifted-quote",
        "--label",
        "why",
        "--source",
        "code:src/drift.rs",
        "--quote",
        "fn old_sentinel_token() {}",
        "--body",
        "Sentinel rationale.",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
    ])?;
    assert!(keep.status.success());

    write_file(
        &repo.join("src/drift.rs"),
        "fn header() {}\nfn renamed_sentinel_token() {}\nfn tail() {}\n",
    )?;
    let report = reverify_json("drifted-quote", &repo, &data)?;
    assert_eq!(report["needs_refresh"], true);
    assert_eq!(report["command_ready"], false);
    assert_eq!(
        report["sources"][0]["recorded_quotes"][0],
        "fn old_sentinel_token() {}"
    );
    assert!(report["sources"][0]["current_snippet"]["text"]
        .as_str()
        .unwrap_or_default()
        .contains("renamed_sentinel_token"));
    let plain = run_cli(&[
        "reverify",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
        "drifted-quote",
    ])?;
    let plain_text = String::from_utf8_lossy(&plain.stdout);
    assert!(
        plain_text.contains("review and adjust placeholders before running"),
        "{plain_text}"
    );
    assert!(plain_text.contains("L1: fn header() {}"), "{plain_text}");
    assert!(
        plain_text.contains("Recorded quote: fn old_sentinel_token() {}"),
        "{plain_text}"
    );

    // Markdown section deleted -> command_ready must stay false.
    write_file(
        &repo.join("docs/guide.md"),
        "# Intro\nwelcome\n\n# Setup\nrun cargo test\n",
    )?;
    let keep_md = run_cli(&[
        "keep",
        "--id",
        "deleted-sec",
        "--label",
        "how",
        "--source",
        "code:docs/guide.md",
        "--section",
        "Setup",
        "--quote",
        "run cargo test",
        "--body",
        "Run setup test command.",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
    ])?;
    assert!(keep_md.status.success());
    write_file(&repo.join("docs/guide.md"), "# Intro\nrun cargo test\n")?;
    let md_report = reverify_json("deleted-sec", &repo, &data)?;
    assert_eq!(md_report["needs_refresh"], true);
    assert_eq!(md_report["command_ready"], false);
    assert!(md_report["suggested_command"]
        .as_str()
        .unwrap_or_default()
        .contains("--section Setup"));
    Ok(())
}

#[test]
fn reverify_marked_wrong_includes_replace_wrong() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(
        &repo.join("src/cfg.rs"),
        "pub const TIMEOUT_SECS: u64 = 10;\n",
    )?;

    let keep = run_cli(&[
        "keep",
        "--id",
        "wrong-note",
        "--label",
        "why",
        "--source",
        "code:src/cfg.rs",
        "--lines",
        "1-1",
        "--body",
        "Old timeout note.",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
    ])?;
    assert!(keep.status.success());

    let wrong = run_cli(&[
        "wrong",
        "--reason",
        "timeout explanation outdated",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "wrong-note",
    ])?;
    assert!(wrong.status.success());

    let report = reverify_json("wrong-note", &repo, &data)?;
    assert_eq!(report["needs_refresh"], true);
    assert_eq!(report["status"], "wrong");
    assert_eq!(report["command_ready"], false);
    assert!(report["notices"].as_array().is_some_and(|arr| arr
        .iter()
        .any(|v| v.as_str().unwrap_or_default().contains("marked wrong"))));
    let cmd = report["suggested_command"]
        .as_str()
        .ok_or("missing suggested_command")?;
    assert!(cmd.contains("--replace-wrong"), "{cmd}");
    Ok(())
}

#[test]
fn reverify_team_note_drift_emits_share_follow_up() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(
        &repo.join("src/cfg.rs"),
        "pub const TIMEOUT_SECS: u64 = 10;\n",
    )?;

    let keep_team = run_cli(&[
        "keep",
        "--id",
        "team-note",
        "--label",
        "why",
        "--source",
        "code:src/cfg.rs",
        "--lines",
        "1-1",
        "--body",
        "Shared timeout note.",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
    ])?;
    assert!(keep_team.status.success());

    let preview = run_cli(&[
        "share",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
        "team-note",
    ])?;
    assert!(preview.status.success());
    let digest = String::from_utf8_lossy(&preview.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("Digest: "))
        .ok_or("missing digest")?
        .to_owned();
    let share = run_cli(&[
        "share",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
        "--confirm",
        &digest,
        "team-note",
    ])?;
    assert!(share.status.success());

    write_file(
        &repo.join("src/cfg.rs"),
        "// updated\npub const TIMEOUT_SECS: u64 = 10;\n",
    )?;
    let team_report = reverify_json("team-note", &repo, &data)?;
    assert_eq!(team_report["sharing"], "team");
    assert_eq!(team_report["needs_refresh"], true);
    let expected_follow_up = format!(
        "After refreshing the private note, update the team copy with: passdown share team-note --repo {} --data-dir {}",
        quote_shell_arg(path_str(&repo)?),
        quote_shell_arg(path_str(&data)?)
    );
    assert_eq!(team_report["follow_up"], expected_follow_up);
    Ok(())
}

#[test]
fn reverify_command_exit_code_drift_after_git_commit() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let data = tmp.path().join("data");
    init_real_git_repo(&repo, &data)?;

    let keep = run_cli(&[
        "keep",
        "--id",
        "cmd-note",
        "--label",
        "how",
        "--pin",
        "command=cargo test",
        "--source",
        "command:cargo test",
        "--exit-code",
        "0",
        "--body",
        "Tests passed on initial commit.",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
    ])?;
    assert!(keep.status.success());

    write_file(&repo.join("src/app.rs"), "pub fn run() { let _ = 1; }\n")?;
    for args in [
        &["add", "src/app.rs"][..],
        &["commit", "-m", "edit app"][..],
    ] {
        let status = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .status()?;
        assert!(status.success(), "git {args:?} failed");
    }

    let report = reverify_json("cmd-note", &repo, &data)?;
    assert_eq!(report["needs_refresh"], true);
    assert_eq!(report["command_ready"], false);
    let cmd = report["suggested_command"]
        .as_str()
        .ok_or("missing suggested_command")?;
    assert!(cmd.contains("--exit-code 0"), "{cmd}");
    Ok(())
}

fn save_secret_note(repo: &Path, data: &Path, secret: &str) -> Result<(), Box<dyn Error>> {
    let src_text = "pub fn safe_line() {}\n";
    write_file(&repo.join("src/safe.rs"), src_text)?;
    let secret_note = Note {
        header: NoteHeader {
            id: NoteId::parse("secret-note")?,
            label: Label::Why,
            evidence: Evidence::Measured,
            owner: "self".to_owned(),
            author: "agent".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Private,
            created: CalendarDate::new(2026, 12, 29)?,
            last_worked_on: None,
            expires: None,
            links: Vec::new(),
            trigger_phrases: Vec::new(),
            not_read: Vec::new(),
            pinned_to: vec![PinTarget {
                kind: PinKind::File,
                value: "src/safe.rs".to_owned(),
            }],
            sources: vec![Source {
                kind: SourceKind::Code,
                location: "src/safe.rs".to_owned(),
                version: None,
                file_sha256: Some(sha256_normalized(src_text)),
                quotes: vec!["pub fn safe_line() {}".to_owned()],
                section: None,
                command_claim: None,
                symbol: None,
            }],
        },
        body: format!("do not leak {secret}"),
    };
    write_raw_private_note(repo, data, &secret_note)
}

#[test]
fn reverify_secret_in_note_fails_closed() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let secret = synthetic_gh_token();
    save_secret_note(&repo, &data, &secret)?;

    let secret_json = reverify_json("secret-note", &repo, &data)?;
    assert_eq!(secret_json["needs_refresh"], true);
    assert_eq!(secret_json["command_ready"], false);
    assert!(secret_json["suggested_command"].is_null());
    assert_eq!(secret_json["sources"], serde_json::json!([]));
    assert!(!secret_json.to_string().contains(&secret));

    let secret_plain = run_cli(&[
        "reverify",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
        "secret-note",
    ])?;
    assert!(secret_plain.status.success());
    let plain_out = String::from_utf8_lossy(&secret_plain.stdout);
    assert!(!plain_out.contains(&secret), "{plain_out}");
    assert!(plain_out.contains("secret detected"), "{plain_out}");
    Ok(())
}

#[test]
fn reverify_source_secret_and_review_commands() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let secret = synthetic_gh_token();
    save_secret_note(&repo, &data, &secret)?;

    write_file(&repo.join("src/target.rs"), "pub fn init() {}\n")?;
    let keep = run_cli(&[
        "keep",
        "--id",
        "source-secret",
        "--label",
        "why",
        "--source",
        "code:src/target.rs",
        "--lines",
        "1-1",
        "--body",
        "Init helper note.",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
    ])?;
    assert!(keep.status.success());

    write_file(
        &repo.join("src/target.rs"),
        &format!("const TOKEN: &str = \"{secret}\";\npub fn init_changed() {{}}\n"),
    )?;
    let wrong = run_cli(&[
        "wrong",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "source-secret",
    ])?;
    assert!(wrong.status.success());

    let src_secret_json = reverify_json("source-secret", &repo, &data)?;
    assert_eq!(src_secret_json["needs_refresh"], true);
    assert_eq!(src_secret_json["command_ready"], false);
    assert!(src_secret_json["sources"][0]["current_snippet"].is_null());
    assert_eq!(
        src_secret_json["sources"][0]["snippet_notice"],
        "current file snippet hidden (secret detected in source file)"
    );
    assert!(!src_secret_json.to_string().contains(&secret));

    let src_secret_plain = run_cli(&[
        "reverify",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
        "source-secret",
    ])?;
    assert!(src_secret_plain.status.success());
    let src_plain_out = String::from_utf8_lossy(&src_secret_plain.stdout);
    assert!(!src_plain_out.contains(&secret), "{src_plain_out}");
    assert!(
        src_plain_out.contains("current file snippet hidden (secret detected in source file)"),
        "{src_plain_out}"
    );

    assert_review_reverify_commands(&repo, &data, &secret)
}

fn assert_review_reverify_commands(
    repo: &Path,
    data: &Path,
    secret: &str,
) -> Result<(), Box<dyn Error>> {
    let review_json_out = run_cli(&[
        "review",
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
        "--today",
        TODAY,
        "--format",
        "json",
    ])?;
    assert!(review_json_out.status.success());
    let review_val = parse_json(&review_json_out.stdout)?;
    let attn = review_val["needs_attention"]
        .as_array()
        .ok_or("missing needs_attention array")?;
    let secret_item = attn
        .iter()
        .find(|item| item["id"] == "secret-note")
        .ok_or("missing secret-note in review")?;
    assert!(secret_item.get("reverify_command").is_none());
    let wrong_item = attn
        .iter()
        .find(|item| item["id"] == "source-secret")
        .ok_or("missing source-secret in review")?;
    assert_eq!(
        wrong_item["reverify_command"],
        "passdown reverify source-secret"
    );

    let review_plain_out = run_cli(&[
        "review",
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
        "--today",
        TODAY,
    ])?;
    assert!(review_plain_out.status.success());
    let review_plain = String::from_utf8_lossy(&review_plain_out.stdout);
    assert!(
        review_plain.contains("Next step: passdown reverify source-secret"),
        "{review_plain}"
    );
    assert!(
        !review_plain.contains("Next step: passdown reverify secret-note"),
        "{review_plain}"
    );
    assert!(!review_plain.contains(secret), "{review_plain}");
    Ok(())
}

#[test]
fn reverify_withdrawn_note_and_cli_usage_errors() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(&repo.join("src/w.rs"), "pub fn old() {}\n")?;

    let keep = run_cli(&[
        "keep",
        "--id",
        "gone-note",
        "--label",
        "why",
        "--source",
        "code:src/w.rs",
        "--lines",
        "1-1",
        "--body",
        "To withdraw.",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
    ])?;
    assert!(keep.status.success());
    let wd = run_cli(&[
        "withdraw",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "gone-note",
    ])?;
    assert!(wd.status.success());

    let report = reverify_json("gone-note", &repo, &data)?;
    assert_eq!(report["needs_refresh"], false);
    assert_eq!(report["command_ready"], false);
    assert!(report["suggested_command"].is_null());
    assert_eq!(report["status"], "withdrawn");

    let missing = run_cli(&[
        "reverify",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "no-such-note",
    ])?;
    assert_eq!(missing.status.code(), Some(2));

    let no_id = run_cli(&[
        "reverify",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
    ])?;
    assert_eq!(no_id.status.code(), Some(2));

    let help = run_cli(&["help", "reverify"])?;
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help.stdout).contains("passdown reverify"));

    let uninit_repo = tmp.path().join("uninit");
    fs::create_dir_all(&uninit_repo)?;
    let uninit = run_cli(&[
        "reverify",
        "--repo",
        path_str(&uninit_repo)?,
        "--data-dir",
        path_str(&data)?,
        "gone-note",
    ])?;
    assert_eq!(uninit.status.code(), Some(2));
    Ok(())
}

#[test]
fn reverify_hides_multiline_pem_private_key_mid_window() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let pem_begin = ["-----BEGIN ", "RSA PRIVATE KEY-----"].concat();
    let pem_end = ["-----END ", "RSA PRIVATE KEY-----"].concat();
    let mut pem_lines = vec![pem_begin];
    for i in 0..22 {
        pem_lines.push(format!("SYNTHKEYLINE{i:02}AAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
    }
    pem_lines.push(pem_end.clone());
    let key_marker = "SYNTHKEYLINE18AAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let initial = "pub fn placeholder() {}\n";
    write_file(&repo.join("src/key.txt"), initial)?;

    let keep = run_cli(&[
        "keep",
        "--id",
        "pem-note",
        "--label",
        "why",
        "--source",
        "code:src/key.txt",
        "--lines",
        "1-1",
        "--body",
        "Key format note.",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
    ])?;
    assert!(keep.status.success());

    // Place a 24-line PEM block so a window starting mid-key (line 16) would miss the header line.
    let mut body = pem_lines.join("\n");
    body.push('\n');
    write_file(&repo.join("src/key.txt"), &body)?;

    let json = reverify_json("pem-note", &repo, &data)?;
    assert_eq!(json["needs_refresh"], true);
    assert_eq!(json["command_ready"], false);
    assert!(json["sources"][0]["current_snippet"].is_null());
    assert_eq!(
        json["sources"][0]["snippet_notice"],
        "current file snippet hidden (secret detected in source file)"
    );
    let json_text = json.to_string();
    assert!(!json_text.contains(key_marker), "{json_text}");
    assert!(!json_text.contains(&pem_end), "{json_text}");

    let plain = run_cli(&[
        "reverify",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
        "pem-note",
    ])?;
    assert!(plain.status.success());
    let plain_text = String::from_utf8_lossy(&plain.stdout);
    assert!(!plain_text.contains(key_marker), "{plain_text}");
    assert!(!plain_text.contains(&pem_end), "{plain_text}");
    Ok(())
}

fn share_note_confirmed(id: &str, repo: &Path, data: &Path) -> Result<(), Box<dyn Error>> {
    let preview = run_cli(&[
        "share",
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
        "--today",
        TODAY,
        id,
    ])?;
    assert!(preview.status.success());
    let digest = String::from_utf8_lossy(&preview.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("Digest: "))
        .ok_or("missing digest")?
        .to_owned();
    let share = run_cli(&[
        "share",
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
        "--today",
        TODAY,
        "--confirm",
        &digest,
        id,
    ])?;
    assert!(share.status.success());
    Ok(())
}

#[test]
fn reverify_divergent_private_and_team_copies() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let src_v1 = "pub fn v() { let x = 1; }\n";
    let src_v2 = "pub fn v() { let x = 2; }\n";
    let src_v3 = "pub fn v() { let x = 3; }\n";
    write_file(&repo.join("src/ver.rs"), src_v1)?;

    // Save private v1 and share to team copy.
    let keep = run_cli(&[
        "keep",
        "--id",
        "div-note",
        "--label",
        "why",
        "--source",
        "code:src/ver.rs",
        "--lines",
        "1-1",
        "--body",
        "Old team body.",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
    ])?;
    assert!(keep.status.success());
    share_note_confirmed("div-note", &repo, &data)?;

    // Refresh private copy to v2 with a new body while leaving team copy on v1.
    write_file(&repo.join("src/ver.rs"), src_v2)?;
    let keep_v2 = run_cli(&[
        "keep",
        "--id",
        "div-note",
        "--label",
        "why",
        "--source",
        "code:src/ver.rs",
        "--lines",
        "1-1",
        "--body",
        "New private body.",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
    ])?;
    assert!(keep_v2.status.success());

    // Case A: valid private + stale team -> suggest passdown share only (no overwrite command).
    let fresh_priv = reverify_json("div-note", &repo, &data)?;
    assert_eq!(fresh_priv["sharing"], "team");
    assert_eq!(fresh_priv["needs_refresh"], true);
    assert_eq!(fresh_priv["command_ready"], false);
    assert!(fresh_priv["suggested_command"].is_null());
    assert_eq!(
        fresh_priv["follow_up"],
        format!(
            "Private note is already current; update the team copy with: passdown share div-note --repo {} --data-dir {}",
            quote_shell_arg(path_str(&repo)?),
            quote_shell_arg(path_str(&data)?)
        )
    );

    // Case B: both stale (file advances to v3) with divergent bodies -> command_ready=false, uses newer private body.
    write_file(&repo.join("src/ver.rs"), src_v3)?;
    let both_stale = reverify_json("div-note", &repo, &data)?;
    assert_eq!(both_stale["sharing"], "team");
    assert_eq!(both_stale["needs_refresh"], true);
    assert_eq!(both_stale["command_ready"], false);
    assert!(both_stale["notices"].as_array().is_some_and(|arr| arr
        .iter()
        .any(|v| v.as_str().unwrap_or_default().contains("different bodies"))));
    let cmd = both_stale["suggested_command"]
        .as_str()
        .ok_or("missing suggested_command")?;
    assert!(cmd.contains("New private body."), "{cmd}");
    assert!(!cmd.contains("Old team body."), "{cmd}");
    assert_eq!(
        both_stale["follow_up"],
        format!(
            "After refreshing the private note, update the team copy with: passdown share div-note --repo {} --data-dir {}",
            quote_shell_arg(path_str(&repo)?),
            quote_shell_arg(path_str(&data)?)
        )
    );
    Ok(())
}

#[test]
fn reverify_team_valid_private_stale_refuses_overwrite() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let src_v1 = "pub fn shared() { let n = 1; }\n";
    let src_v2 = "pub fn shared() { let n = 2; }\n";
    write_file(&repo.join("src/shared.rs"), src_v1)?;

    // Save older private copy at v1.
    let keep_old = run_cli(&[
        "keep",
        "--id",
        "team-ahead",
        "--label",
        "why",
        "--source",
        "code:src/shared.rs",
        "--lines",
        "1-1",
        "--body",
        "Older private body.",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
    ])?;
    assert!(keep_old.status.success());

    // Simulate a teammate updating the source and committing a valid team copy at v2.
    write_file(&repo.join("src/shared.rs"), src_v2)?;
    let team_note = Note {
        header: NoteHeader {
            id: NoteId::parse("team-ahead")?,
            label: Label::Why,
            evidence: Evidence::Measured,
            owner: "teammate".to_owned(),
            author: "agent".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Team,
            created: CalendarDate::new(2026, 12, 29)?,
            last_worked_on: None,
            expires: None,
            links: Vec::new(),
            trigger_phrases: Vec::new(),
            not_read: Vec::new(),
            pinned_to: vec![PinTarget {
                kind: PinKind::File,
                value: "src/shared.rs".to_owned(),
            }],
            sources: vec![Source {
                kind: SourceKind::Code,
                location: "src/shared.rs".to_owned(),
                version: None,
                file_sha256: Some(sha256_normalized(src_v2)),
                quotes: vec!["pub fn shared() { let n = 2; }".to_owned()],
                section: None,
                command_claim: None,
                symbol: None,
            }],
        },
        body: "Valid team body from teammate.".to_owned(),
    };
    let serialized = passdown::note::serialize_note(&team_note)?;
    write_file(&repo.join(".passdown/notes/team-ahead.md"), &serialized)?;

    let report = reverify_json("team-ahead", &repo, &data)?;
    assert_eq!(report["sharing"], "team");
    assert_eq!(report["needs_refresh"], true);
    assert_eq!(report["command_ready"], false);
    assert!(report["suggested_command"].is_null());
    assert!(report["follow_up"].is_null());
    assert!(report["notices"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|v| v
            .as_str()
            .unwrap_or_default()
            .contains("team copy is already valid"))));
    Ok(())
}

#[test]
fn reverify_omits_command_with_escapes_and_bidi_overrides() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let src_text = "pub fn target() {}\n";
    write_file(&repo.join("src/esc.rs"), src_text)?;

    let poisoned = Note {
        header: NoteHeader {
            id: NoteId::parse("esc-note")?,
            label: Label::Why,
            evidence: Evidence::Measured,
            owner: "self".to_owned(),
            author: "agent".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Private,
            created: CalendarDate::new(2026, 12, 29)?,
            last_worked_on: None,
            expires: None,
            links: Vec::new(),
            trigger_phrases: Vec::new(),
            not_read: Vec::new(),
            pinned_to: vec![PinTarget {
                kind: PinKind::File,
                value: "src/esc.rs".to_owned(),
            }],
            sources: vec![Source {
                kind: SourceKind::Code,
                location: "src/esc.rs".to_owned(),
                version: None,
                file_sha256: Some(sha256_normalized(src_text)),
                quotes: vec!["pub fn target() {}".to_owned()],
                section: None,
                command_claim: None,
                symbol: None,
            }],
        },
        body: "ok \x1b[31mred\x1b]0;title\x07\u{202e}spoof".to_owned(),
    };
    write_raw_private_note(&repo, &data, &poisoned)?;
    write_file(&repo.join("src/esc.rs"), "// drift\npub fn target() {}\n")?;

    let json = reverify_json("esc-note", &repo, &data)?;
    assert_eq!(json["needs_refresh"], true);
    assert_eq!(json["command_ready"], false);
    assert!(json["suggested_command"].is_null());
    assert!(json["notices"].as_array().is_some_and(|arr| arr
        .iter()
        .any(|v| v.as_str().unwrap_or_default().contains("escape sequences"))));

    let plain = run_cli(&[
        "reverify",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
        "esc-note",
    ])?;
    assert!(plain.status.success());
    let plain_text = String::from_utf8_lossy(&plain.stdout);
    assert!(!plain_text.contains('\x1b'), "{plain_text:?}");
    assert!(!plain_text.contains('\u{202e}'), "{plain_text:?}");
    Ok(())
}

#[test]
fn reverify_personal_detail_note_is_not_command_ready() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(&repo.join("src/pii.rs"), "pub fn contact() {}\n")?;

    let keep = run_cli(&[
        "keep",
        "--id",
        "pii-note",
        "--label",
        "why",
        "--source",
        "code:src/pii.rs",
        "--lines",
        "1-1",
        "--allow-personal",
        "--body",
        "Ask owner@example.invalid before changing.",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
    ])?;
    assert!(keep.status.success());

    write_file(&repo.join("src/pii.rs"), "// moved\npub fn contact() {}\n")?;
    let report = reverify_json("pii-note", &repo, &data)?;
    assert_eq!(report["needs_refresh"], true);
    assert_eq!(report["command_ready"], false);
    assert!(report["notices"].as_array().is_some_and(|arr| arr
        .iter()
        .any(|v| v.as_str().unwrap_or_default().contains("--allow-personal"))));
    let cmd = report["suggested_command"]
        .as_str()
        .ok_or("missing suggested_command")?;
    assert!(!cmd.contains("--allow-personal"), "{cmd}");
    Ok(())
}

#[test]
fn reverify_prefers_whole_line_match_and_handles_eof_newline_quote() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(&repo.join("src/match.rs"), "let foobar;\nfoo\n")?;
    let keep = run_cli(&[
        "keep",
        "--id",
        "prefer-line",
        "--label",
        "why",
        "--source",
        "code:src/match.rs",
        "--quote",
        "foo",
        "--body",
        "Exact line quote.",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
    ])?;
    assert!(keep.status.success());

    write_file(&repo.join("src/match.rs"), "// shifted\nlet foobar;\nfoo\n")?;
    let report = reverify_json("prefer-line", &repo, &data)?;
    assert_eq!(report["command_ready"], true);
    let cmd = report["suggested_command"]
        .as_str()
        .ok_or("missing suggested_command")?;
    assert!(cmd.contains("--lines 3-3"), "{cmd}");

    // Quote with trailing newline at EOF still matches the final line cleanly.
    write_file(&repo.join("src/eof.rs"), "first\nlast\n")?;
    let keep_eof = run_cli(&[
        "keep",
        "--id",
        "eof-nl",
        "--label",
        "why",
        "--source",
        "code:src/eof.rs",
        "--quote",
        "last\n",
        "--body",
        "Trailing newline quote.",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
    ])?;
    assert!(keep_eof.status.success());
    write_file(&repo.join("src/eof.rs"), "// top\nfirst\nlast\n")?;
    let eof_report = reverify_json("eof-nl", &repo, &data)?;
    assert_eq!(eof_report["command_ready"], true);
    let eof_cmd = eof_report["suggested_command"]
        .as_str()
        .ok_or("missing suggested_command")?;
    assert!(eof_cmd.contains("--lines 3-3"), "{eof_cmd}");
    Ok(())
}

#[test]
fn reverify_drifted_note_is_read_only_and_echoes_explicit_paths() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(&repo.join("src/ro.rs"), "line one\nline two\n")?;

    let keep = run_cli(&[
        "keep",
        "--id",
        "ro-drift",
        "--label",
        "why",
        "--source",
        "code:src/ro.rs",
        "--lines",
        "2-2",
        "--body",
        "Read-only drift check.",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
    ])?;
    assert!(keep.status.success());
    write_file(&repo.join("src/ro.rs"), "// top\nline one\nline two\n")?;

    let repo_before = snapshot_tree(&repo)?;
    let data_before = snapshot_tree(&data)?;
    let report = reverify_json("ro-drift", &repo, &data)?;
    assert_eq!(snapshot_tree(&repo)?, repo_before);
    assert_eq!(snapshot_tree(&data)?, data_before);

    let cmd = report["suggested_command"]
        .as_str()
        .ok_or("missing suggested_command")?;
    let expected_repo = format!("--repo {}", quote_shell_arg(path_str(&repo)?));
    let expected_data = format!("--data-dir {}", quote_shell_arg(path_str(&data)?));
    assert!(cmd.contains(&expected_repo), "{cmd}");
    assert!(cmd.contains(&expected_data), "{cmd}");

    // Running the command from an unrelated cwd without PASSDOWN_DATA_DIR must succeed.
    let other_cwd = tmp.path().join("other");
    fs::create_dir_all(&other_cwd)?;
    let path_env = prepend_bin_to_path()?;
    let out = Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .current_dir(&other_cwd)
        .env_remove("PASSDOWN_DATA_DIR")
        .env("PATH", path_env)
        .output()?;
    assert!(
        out.status.success(),
        "cmd failed: {cmd}\nstderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(show_verdict_json("ro-drift", &repo, &data)?, "valid");
    Ok(())
}

fn setup_project_at(repo: &Path, data: &Path, branch: &str) -> Result<(), Box<dyn Error>> {
    make_git_repo(repo, branch, Some("ssh://git@example.test/org/demo.git"))?;
    let init = run_cli(&[
        "init",
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
    ])?;
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    Ok(())
}

fn build_code_note(
    id: &str,
    sharing: Sharing,
    owner: &str,
    src_rel: &str,
    src_text: &str,
    quote: &str,
    body: &str,
) -> Result<Note, Box<dyn Error>> {
    Ok(Note {
        header: NoteHeader {
            id: NoteId::parse(id)?,
            label: Label::Why,
            evidence: Evidence::Measured,
            owner: owner.to_owned(),
            author: "agent".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing,
            created: CalendarDate::new(2026, 12, 29)?,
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
                quotes: vec![quote.to_owned()],
                section: None,
                command_claim: None,
                symbol: None,
            }],
        },
        body: body.to_owned(),
    })
}

fn write_drifted_team_note(
    id: &str,
    src_rel: &str,
    repo: &Path,
    data: &Path,
    body: &str,
) -> Result<(), Box<dyn Error>> {
    write_file(&repo.join(src_rel), "pub fn entry() {}\n")?;
    let keep = run_cli(&[
        "keep",
        "--id",
        id,
        "--label",
        "why",
        "--source",
        &format!("code:{src_rel}"),
        "--lines",
        "1-1",
        "--body",
        body,
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
        "--today",
        TODAY,
    ])?;
    assert!(
        keep.status.success(),
        "keep failed: {}",
        String::from_utf8_lossy(&keep.stderr)
    );
    share_note_confirmed(id, repo, data)?;
    write_file(&repo.join(src_rel), "// shifted\npub fn entry() {}\n")?;
    Ok(())
}

#[test]
fn reverify_team_secret_with_private_stale_blocks_commands() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let secret = synthetic_gh_token();
    let src_v1 = "pub fn team_sec() { let v = 1; }\n";
    let src_v2 = "pub fn team_sec() { let v = 2; }\n";
    write_file(&repo.join("src/team_sec.rs"), src_v1)?;

    let keep = run_cli(&[
        "keep",
        "--id",
        "team-secret",
        "--label",
        "why",
        "--source",
        "code:src/team_sec.rs",
        "--lines",
        "1-1",
        "--body",
        "Clean private copy.",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
    ])?;
    assert!(keep.status.success());

    // Advance the source so the private copy is stale, and write a secret-bearing team copy.
    write_file(&repo.join("src/team_sec.rs"), src_v2)?;
    let team_note = build_code_note(
        "team-secret",
        Sharing::Team,
        "teammate",
        "src/team_sec.rs",
        src_v2,
        "pub fn team_sec() { let v = 2; }",
        &format!("leaked token {secret}"),
    )?;
    let serialized = passdown::note::serialize_note(&team_note)?;
    write_file(&repo.join(".passdown/notes/team-secret.md"), &serialized)?;

    let report = reverify_json("team-secret", &repo, &data)?;
    assert_eq!(report["sharing"], "team");
    assert_eq!(report["needs_refresh"], true);
    assert_eq!(report["command_ready"], false);
    assert!(report["suggested_command"].is_null());
    assert!(report["follow_up"].is_null());
    assert!(report["notices"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|v| v
            .as_str()
            .unwrap_or_default()
            .contains("team copy was blocked by secret detection"))));
    assert!(!report.to_string().contains(&secret));

    let plain = run_cli(&[
        "reverify",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
        "team-secret",
    ])?;
    assert!(plain.status.success());
    let plain_text = String::from_utf8_lossy(&plain.stdout);
    assert!(
        plain_text.contains("team copy was blocked by secret detection"),
        "{plain_text}"
    );
    assert!(!plain_text.contains(&secret), "{plain_text}");
    Ok(())
}

fn assert_secret_reverify_blocked(
    id: &str,
    expected_sharing: &str,
    expected_notice: &str,
    secret: &str,
    repo: &Path,
    data: &Path,
) -> Result<(), Box<dyn Error>> {
    let report = reverify_json(id, repo, data)?;
    assert_eq!(report["sharing"], expected_sharing);
    assert_eq!(report["needs_refresh"], true);
    assert_eq!(report["command_ready"], false);
    assert!(report["suggested_command"].is_null());
    assert!(report["follow_up"].is_null());
    assert_eq!(report["sources"], serde_json::json!([]));
    assert_eq!(report["notices"], serde_json::json!([expected_notice]));
    assert!(!report.to_string().contains(secret));

    let plain = run_cli(&[
        "reverify",
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
        "--today",
        TODAY,
        id,
    ])?;
    assert!(plain.status.success());
    let plain_text = String::from_utf8_lossy(&plain.stdout);
    assert!(
        plain_text.contains(&format!("Notice: {expected_notice}")),
        "{plain_text}"
    );
    assert!(!plain_text.contains(secret), "{plain_text}");
    Ok(())
}

#[test]
fn reverify_private_secret_wording_with_and_without_team_copy() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let secret = synthetic_gh_token();
    let src_text = "pub fn safe() {}\n";
    write_file(&repo.join("src/priv_sec.rs"), src_text)?;

    // Share a clean team copy, then overwrite the private copy with a synthetic secret.
    let keep = run_cli(&[
        "keep",
        "--id",
        "priv-sec-team",
        "--label",
        "why",
        "--source",
        "code:src/priv_sec.rs",
        "--lines",
        "1-1",
        "--body",
        "Clean team body.",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
    ])?;
    assert!(keep.status.success());
    share_note_confirmed("priv-sec-team", &repo, &data)?;

    let private_secret_team = build_code_note(
        "priv-sec-team",
        Sharing::Private,
        "self",
        "src/priv_sec.rs",
        src_text,
        "pub fn safe() {}",
        &format!("private copy secret {secret}"),
    )?;
    write_raw_private_note(&repo, &data, &private_secret_team)?;
    assert_secret_reverify_blocked(
        "priv-sec-team",
        "team",
        "blocked: secret detected in private copy; fields hidden",
        &secret,
        &repo,
        &data,
    )?;

    // Private-only secret note without a team copy keeps the generic wording.
    let private_only = build_code_note(
        "priv-sec-only",
        Sharing::Private,
        "self",
        "src/priv_sec.rs",
        src_text,
        "pub fn safe() {}",
        &format!("private only secret {secret}"),
    )?;
    write_raw_private_note(&repo, &data, &private_only)?;
    assert_secret_reverify_blocked(
        "priv-sec-only",
        "private",
        "blocked: secret detected; fields hidden",
        &secret,
        &repo,
        &data,
    )?;
    Ok(())
}

#[test]
fn reverify_quotes_paths_with_spaces_in_commands() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("my repo");
    let data = tmp.path().join("my data");
    setup_project_at(&repo, &data, "main")?;
    write_drifted_team_note(
        "space-note",
        "src/sp.rs",
        &repo,
        &data,
        "Spaced path team note.",
    )?;

    let report = reverify_json("space-note", &repo, &data)?;
    let expected_suffix = format!(
        " --repo {} --data-dir {}",
        quote_shell_arg(path_str(&repo)?),
        quote_shell_arg(path_str(&data)?)
    );
    let cmd = report["suggested_command"]
        .as_str()
        .ok_or("missing suggested_command")?;
    assert!(cmd.ends_with(&expected_suffix), "{cmd}");
    assert_eq!(
        report["follow_up"],
        format!(
            "After refreshing the private note, update the team copy with: passdown share space-note{expected_suffix}"
        )
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn reverify_shell_special_paths_execute_safely() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo 'a';$(touch injected_repo)");
    let data = tmp.path().join("data 'b';$(touch injected_data)");
    setup_project_at(&repo, &data, "main")?;
    write_drifted_team_note(
        "special-note",
        "src/spec.rs",
        &repo,
        &data,
        "Special path team note.",
    )?;

    let report = reverify_json("special-note", &repo, &data)?;
    let cmd = report["suggested_command"]
        .as_str()
        .ok_or("missing suggested_command")?;
    let follow_up = report["follow_up"].as_str().ok_or("missing follow_up")?;
    let share_cmd = follow_up
        .strip_prefix("After refreshing the private note, update the team copy with: ")
        .ok_or("unexpected follow_up prefix")?;

    let other_cwd = tmp.path().join("other");
    fs::create_dir_all(&other_cwd)?;
    let path_env = prepend_bin_to_path()?;
    for shell_cmd in [cmd, share_cmd] {
        let out = Command::new("sh")
            .arg("-c")
            .arg(shell_cmd)
            .current_dir(&other_cwd)
            .env_remove("PASSDOWN_DATA_DIR")
            .env("PATH", &path_env)
            .output()?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "shell command failed: {shell_cmd}\nstderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    assert!(!other_cwd.join("injected_repo").exists());
    assert!(!other_cwd.join("injected_data").exists());
    assert_eq!(show_verdict_json("special-note", &repo, &data)?, "valid");
    Ok(())
}

#[cfg(unix)]
#[test]
fn reverify_omits_commands_when_path_contains_bidi_override() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo-\u{202e}rtl");
    let data = tmp.path().join("data-\u{202e}rtl");
    setup_project_at(&repo, &data, "main")?;
    write_drifted_team_note(
        "bidi-path-note",
        "src/bidi.rs",
        &repo,
        &data,
        "Clean body with bidi path.",
    )?;

    let report = reverify_json("bidi-path-note", &repo, &data)?;
    assert_eq!(report["needs_refresh"], true);
    assert_eq!(report["command_ready"], false);
    assert!(report["suggested_command"].is_null());
    assert!(report["follow_up"].is_null());
    let notices = report["notices"]
        .as_array()
        .ok_or("missing notices array")?;
    assert!(
        notices.iter().any(|v| v.as_str()
            == Some(
                "suggested command omitted because path contains control characters or escape sequences"
            )),
        "{notices:?}"
    );
    assert!(
        notices.iter().any(|v| v.as_str()
            == Some(
                "follow-up command omitted because path contains control characters or escape sequences"
            )),
        "{notices:?}"
    );
    assert!(
        notices
            .iter()
            .all(|v| !v.as_str().unwrap_or_default().contains("note text")),
        "{notices:?}"
    );
    assert!(!report.to_string().contains('\u{202e}'));

    let plain = run_cli(&[
        "reverify",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        TODAY,
        "bidi-path-note",
    ])?;
    assert!(plain.status.success());
    let plain_text = String::from_utf8_lossy(&plain.stdout);
    assert!(
        plain_text.contains(
            "suggested command omitted because path contains control characters or escape sequences"
        ),
        "{plain_text}"
    );
    assert!(
        plain_text.contains(
            "follow-up command omitted because path contains control characters or escape sequences"
        ),
        "{plain_text}"
    );
    assert!(!plain_text.contains("note text"), "{plain_text}");
    assert!(!plain_text.contains('\u{202e}'), "{plain_text:?}");
    Ok(())
}
