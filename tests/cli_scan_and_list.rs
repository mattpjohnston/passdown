#![forbid(unsafe_code)]

mod common;

use common::{
    path_str, run_cli, run_cli_with_stdin, setup_project, synthetic_gh_token, write_file,
};
use passdown::draft::MAX_DRAFT_BYTES;
use passdown::note::{
    serialize_note, CalendarDate, Evidence, Label, Note, NoteHeader, NoteId, PinKind, PinTarget,
    Sharing, Source, SourceKind, Status, MAX_NOTE_BYTES,
};
use passdown::project::load_project;
use passdown::section::sha256_hex;
use serde_json::{json, Value};
use std::error::Error;
use std::fs;
use std::path::Path;

fn sample_note(body: &str, owner: &str) -> Result<String, Box<dyn Error>> {
    let note = Note {
        header: NoteHeader {
            id: NoteId::parse("why-scan-note")?,
            label: Label::Why,
            evidence: Evidence::Measured,
            owner: owner.to_owned(),
            author: "agent".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Private,
            created: CalendarDate::new(2026, 2, 1)?,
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
                file_sha256: Some(sha256_hex(b"pub fn entry() {}\n")),
                quotes: vec!["pub fn entry() {}".to_owned()],
                section: None,
                command_claim: None,
                symbol: None,
            }],
        },
        body: body.to_owned(),
    };
    Ok(serialize_note(&note)?)
}

fn sample_draft_input(body: &str) -> Value {
    json!({
        "schema_version": 1,
        "proposal_kind": "new_note",
        "provenance": {
            "origin_type": "review",
            "origin_ref": "r-1",
            "why_non_obvious": "Needed for safety."
        },
        "anchor": {
            "source": "src/lib.rs"
        },
        "note": {
            "id": "why-scan-draft",
            "label": "why",
            "source": "code:src/lib.rs",
            "pin": "file=src/lib.rs",
            "quote": "pub fn entry() {}",
            "body": body
        }
    })
}

fn sample_draft_envelope(body: &str, dismiss_reason: Option<&str>) -> Value {
    let mut env = sample_draft_input(body);
    env["draft_id"] = json!("draft-scan-env");
    env["trust_tier"] = json!("untrusted_draft");
    env["status"] = json!(if dismiss_reason.is_some() {
        "dismissed"
    } else {
        "pending"
    });
    env["created_at_utc"] = json!("2026-02-01T00:00:00Z");
    if let Some(reason) = dismiss_reason {
        env["dismiss_reason"] = json!(reason);
    }
    env
}

fn keep_note(repo: &Path, data: &Path, args: &[&str]) -> Result<(), Box<dyn Error>> {
    let mut full = vec![
        "keep",
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
    ];
    full.extend_from_slice(args);
    let out = run_cli(&full)?;
    assert!(
        out.status.success(),
        "keep failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[test]
fn scan_text_clean_secret_personal_and_allow_personal() -> Result<(), Box<dyn Error>> {
    let clean = run_cli_with_stdin(&["scan", "--json", "--stdin"], b"all clear here\n")?;
    assert_eq!(clean.status.code(), Some(0));
    let clean_json: Value = serde_json::from_slice(&clean.stdout)?;
    assert_eq!(clean_json["clean"], true);
    assert_eq!(clean_json["blocked"], false);
    assert_eq!(clean_json["has_secrets"], false);
    assert_eq!(clean_json["has_personal_details"], false);
    assert_eq!(clean_json["allow_personal"], false);
    assert_eq!(clean_json["finding_count"], 0);
    assert_eq!(clean_json["findings"], json!([]));

    let clean_plain = run_cli_with_stdin(&["scan", "-"], b"just plain text\n")?;
    assert_eq!(clean_plain.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&clean_plain.stdout), "clean\n");

    let secret = synthetic_gh_token();
    let sec_out = run_cli_with_stdin(
        &["scan", "--format", "json", "--field", "snippet", "--stdin"],
        format!("value {secret}\n").as_bytes(),
    )?;
    assert_eq!(sec_out.status.code(), Some(1));
    let sec_stdout = String::from_utf8_lossy(&sec_out.stdout);
    let sec_stderr = String::from_utf8_lossy(&sec_out.stderr);
    assert!(!sec_stdout.contains(&secret), "raw secret leaked on stdout");
    assert!(!sec_stderr.contains(&secret), "raw secret leaked on stderr");
    let sec_json: Value = serde_json::from_str(&sec_stdout)?;
    assert_eq!(sec_json["clean"], false);
    assert_eq!(sec_json["blocked"], true);
    assert_eq!(sec_json["has_secrets"], true);
    assert_eq!(sec_json["finding_count"], 1);
    assert_eq!(sec_json["findings"][0]["field"], "snippet");
    assert_eq!(sec_json["findings"][0]["severity"], "secret");

    let sec_plain = run_cli_with_stdin(
        &["scan", "--field", "snippet", "--stdin"],
        format!("value {secret}\n").as_bytes(),
    )?;
    assert_eq!(sec_plain.status.code(), Some(1));
    let sec_plain_out = String::from_utf8_lossy(&sec_plain.stdout);
    assert!(sec_plain_out.contains("[secret] snippet (github_token):"));
    assert!(!sec_plain_out.contains(&secret));

    // `--allow-personal` allows personal details, never secrets.
    let email = "dev@example.com";
    let pii_blocked = run_cli_with_stdin(
        &["scan", "--json", "--stdin"],
        format!("contact {email}").as_bytes(),
    )?;
    assert_eq!(pii_blocked.status.code(), Some(1));
    let pii_blocked_out = String::from_utf8_lossy(&pii_blocked.stdout);
    assert!(!pii_blocked_out.contains(email), "raw email leaked");
    let pii_blocked_json: Value = serde_json::from_str(&pii_blocked_out)?;
    assert_eq!(pii_blocked_json["has_personal_details"], true);
    assert_eq!(pii_blocked_json["blocked"], true);

    let pii_allowed = run_cli_with_stdin(
        &["scan", "--json", "--allow-personal", "--stdin"],
        format!("contact {email}").as_bytes(),
    )?;
    assert_eq!(pii_allowed.status.code(), Some(0));
    let pii_allowed_json: Value = serde_json::from_slice(&pii_allowed.stdout)?;
    assert_eq!(pii_allowed_json["clean"], false);
    assert_eq!(pii_allowed_json["blocked"], false);
    assert_eq!(pii_allowed_json["has_personal_details"], true);
    assert_eq!(pii_allowed_json["allow_personal"], true);

    let sec_with_allow = run_cli_with_stdin(
        &["scan", "--json", "--allow-personal", "--stdin"],
        format!("token={secret}").as_bytes(),
    )?;
    assert_eq!(sec_with_allow.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&sec_with_allow.stdout).contains(&secret));

    // Secret in `--field` must never be echoed.
    let field_leak = run_cli_with_stdin(
        &["scan", "--json", "--field", &secret, "--stdin"],
        format!("token={secret}").as_bytes(),
    )?;
    assert_eq!(field_leak.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&field_leak.stdout).contains(&secret));
    assert!(!String::from_utf8_lossy(&field_leak.stderr).contains(&secret));
    Ok(())
}

#[test]
fn scan_note_catches_comment_smuggling_without_false_dedup() -> Result<(), Box<dyn Error>> {
    let secret = synthetic_gh_token();
    let other_secret = ["sk-ant-", "api03-9999999999abcdefghijklmnop"].concat();
    let note_clean = sample_note("Clean rationale.", "self")?;
    let ok = run_cli_with_stdin(
        &["scan", "--kind", "note", "--json", "--stdin"],
        note_clean.as_bytes(),
    )?;
    assert_eq!(ok.status.code(), Some(0));
    assert_eq!(serde_json::from_slice::<Value>(&ok.stdout)?["clean"], true);

    // One email or secret in body is reported exactly once.
    let note_one_email = sample_note("contact dev@example.com", "self")?;
    let one_email_json: Value = serde_json::from_slice(
        &run_cli_with_stdin(
            &["scan", "--kind", "note", "--json", "--stdin"],
            note_one_email.as_bytes(),
        )?
        .stdout,
    )?;
    assert_eq!(one_email_json["finding_count"], 1);
    assert_eq!(one_email_json["findings"][0]["field"], "body");

    // Escaped TOML email + separate comment email must report BOTH findings (count == 2).
    let escaped_owner_note = sample_note("Clean rationale.", "other@example.org")?
        .replace("other@example.org", r"other\u0040example.org")
        .replace("+++\n\n", "# dev@example.com\n+++\n\n");
    let two_emails_out = run_cli_with_stdin(
        &["scan", "--kind", "note", "--json", "--stdin"],
        escaped_owner_note.as_bytes(),
    )?;
    assert_eq!(two_emails_out.status.code(), Some(1));
    let two_emails_text = String::from_utf8_lossy(&two_emails_out.stdout);
    assert!(!two_emails_text.contains("example.org"));
    assert!(!two_emails_text.contains("example.com"));
    let two_emails_json: Value = serde_json::from_str(&two_emails_text)?;
    assert_eq!(two_emails_json["finding_count"], 2);

    // Two distinct tokens (body + TOML comment) yield count == 2.
    let two_tok_note = sample_note(&format!("bad {secret}"), "self")?
        .replace("+++\n\n", &format!("# smuggled {other_secret}\n+++\n\n"));
    let two_tok_out = run_cli_with_stdin(
        &["scan", "--kind", "note", "--json", "--stdin"],
        two_tok_note.as_bytes(),
    )?;
    assert_eq!(two_tok_out.status.code(), Some(1));
    let two_tok_text = String::from_utf8_lossy(&two_tok_out.stdout);
    assert!(!two_tok_text.contains(&secret));
    assert!(!two_tok_text.contains(&other_secret));
    let two_tok_json: Value = serde_json::from_str(&two_tok_text)?;
    assert_eq!(two_tok_json["finding_count"], 2);

    // Leading HTML banner comment secret is caught via raw unparsed scan.
    let banner_note = note_clean.replace(
        "<!-- passdown: run `passdown show <id>` to verify this note before using it -->",
        &format!("<!-- passdown: {secret} -->"),
    );
    let banner_out = run_cli_with_stdin(
        &["scan", "--kind", "note", "--json", "--stdin"],
        banner_note.as_bytes(),
    )?;
    assert_eq!(banner_out.status.code(), Some(1));
    let banner_json: Value = serde_json::from_slice(&banner_out.stdout)?;
    assert_eq!(banner_json["finding_count"], 1);
    assert_eq!(banner_json["findings"][0]["field"], "raw");
    Ok(())
}

#[test]
fn scan_draft_handles_input_envelope_strict_json_and_errors() -> Result<(), Box<dyn Error>> {
    let secret = synthetic_gh_token();

    // ProposalInput clean (omitted trust_tier with draft_id/created_at_utc/status, and explicit nulls)
    let input_clean = serde_json::to_vec(&sample_draft_input("Safe body."))?;
    let ok = run_cli_with_stdin(
        &["scan", "--kind", "draft", "--json", "--stdin"],
        &input_clean,
    )?;
    assert_eq!(ok.status.code(), Some(0));
    assert_eq!(serde_json::from_slice::<Value>(&ok.stdout)?["clean"], true);

    let mut input_no_tier = sample_draft_input("Safe body.");
    input_no_tier["draft_id"] = json!("draft-input-notier");
    input_no_tier["created_at_utc"] = json!("2026-02-01T00:00:00Z");
    input_no_tier["status"] = json!("pending");
    let no_tier_out = run_cli_with_stdin(
        &["scan", "--kind", "draft", "--json", "--stdin"],
        &serde_json::to_vec(&input_no_tier)?,
    )?;
    assert_eq!(no_tier_out.status.code(), Some(0));

    let mut input_nulls = sample_draft_input("Safe body.");
    input_nulls["draft_id"] = Value::Null;
    input_nulls["created_at_utc"] = Value::Null;
    input_nulls["status"] = Value::Null;
    input_nulls["triage_elapsed_s"] = Value::Null;
    input_nulls["grounding"] = Value::Null;
    let nulls_out = run_cli_with_stdin(
        &["scan", "--kind", "draft", "--json", "--stdin"],
        &serde_json::to_vec(&input_nulls)?,
    )?;
    assert_eq!(nulls_out.status.code(), Some(0));

    // ProposalInput carrying dismiss_reason: null must still be rejected as invalid envelope.
    let mut bad_dismiss_null = sample_draft_input("Safe body.");
    bad_dismiss_null["dismiss_reason"] = Value::Null;
    assert_eq!(
        run_cli_with_stdin(
            &["scan", "--kind", "draft", "--stdin"],
            &serde_json::to_vec(&bad_dismiss_null)?,
        )?
        .status
        .code(),
        Some(2)
    );

    // ProposalEnvelope with secret in dismiss_reason
    let env_bad = serde_json::to_vec(&sample_draft_envelope(
        "Safe body.",
        Some(&format!("bad {secret}")),
    ))?;
    let bad = run_cli_with_stdin(&["scan", "--kind", "draft", "--json", "--stdin"], &env_bad)?;
    assert_eq!(bad.status.code(), Some(1));
    let bad_stdout = String::from_utf8_lossy(&bad.stdout);
    assert!(!bad_stdout.contains(&secret));
    let bad_json: Value = serde_json::from_str(&bad_stdout)?;
    assert_eq!(bad_json["findings"][0]["field"], "dismiss_reason");

    // Duplicate key rejected (exit 2)
    let dup = br#"{"schema_version":1,"schema_version":1,"proposal_kind":"new_note","provenance":{"origin_type":"a","origin_ref":"b","why_non_obvious":"c"},"anchor":{"source":"src/lib.rs"},"note":{"id":"why-a","label":"why","source":"code:src/lib.rs","pin":"file=src/lib.rs","quote":"x","body":"y"}}"#;
    assert_eq!(
        run_cli_with_stdin(&["scan", "--kind", "draft", "--stdin"], dup)?
            .status
            .code(),
        Some(2)
    );

    // Unknown field rejected (exit 2)
    let mut unknown = sample_draft_input("Safe.");
    unknown["extra"] = json!(true);
    assert_eq!(
        run_cli_with_stdin(
            &["scan", "--kind", "draft", "--stdin"],
            &serde_json::to_vec(&unknown)?,
        )?
        .status
        .code(),
        Some(2)
    );

    // --allow-personal rejected with --kind draft (exit 2)
    assert_eq!(
        run_cli_with_stdin(
            &["scan", "--kind", "draft", "--allow-personal", "--stdin"],
            &input_clean,
        )?
        .status
        .code(),
        Some(2)
    );

    // Conflicting --json and --format plain (exit 2)
    assert_eq!(
        run_cli_with_stdin(&["scan", "--json", "--format", "plain", "--stdin"], b"ok")?
            .status
            .code(),
        Some(2)
    );

    // Missing input source / multiple input sources / empty path (exit 2)
    assert_eq!(run_cli(&["scan"])?.status.code(), Some(2));
    assert_eq!(
        run_cli(&["scan", "--stdin", "file.txt"])?.status.code(),
        Some(2)
    );
    assert_eq!(run_cli(&["scan", "--file", ""])?.status.code(), Some(2));
    Ok(())
}

#[test]
fn scan_rejects_symlink_directory_oversize_and_invalid_utf8() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let real_file = tmp.path().join("real.txt");
    fs::write(&real_file, "hello\n")?;

    let ok_file = run_cli(&["scan", "--file", path_str(&real_file)?])?;
    assert_eq!(ok_file.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&ok_file.stdout), "clean\n");

    // Directory refused (non-regular)
    assert_eq!(
        run_cli(&["scan", "--file", path_str(tmp.path())?])?
            .status
            .code(),
        Some(2)
    );

    // Symlink file, symlink ancestor directory, /proc/self/cwd, and FIFO refused without blocking.
    #[cfg(unix)]
    {
        let link_path = tmp.path().join("link.txt");
        std::os::unix::fs::symlink(&real_file, &link_path)?;
        assert_eq!(
            run_cli(&["scan", "--file", path_str(&link_path)?])?
                .status
                .code(),
            Some(2)
        );

        let real_dir = tmp.path().join("realdir");
        fs::create_dir_all(&real_dir)?;
        fs::write(real_dir.join("inside.txt"), "hello\n")?;
        let link_dir = tmp.path().join("linkdir");
        std::os::unix::fs::symlink(&real_dir, &link_dir)?;
        assert_eq!(
            run_cli(&["scan", "--file", path_str(&link_dir.join("inside.txt"))?])?
                .status
                .code(),
            Some(2)
        );

        #[cfg(target_os = "linux")]
        assert_eq!(
            run_cli(&["scan", "--file", "/proc/self/cwd/Cargo.toml"])?
                .status
                .code(),
            Some(2)
        );

        let fifo_path = tmp.path().join("pipe.fifo");
        let mkfifo = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()?;
        assert!(mkfifo.success());
        assert_eq!(
            run_cli(&["scan", "--file", path_str(&fifo_path)?])?
                .status
                .code(),
            Some(2)
        );
    }

    // Invalid UTF-8 refused
    let bad_utf8 = tmp.path().join("bad.bin");
    fs::write(&bad_utf8, [0xff, 0xfe, 0x00])?;
    assert_eq!(
        run_cli(&["scan", "--file", path_str(&bad_utf8)?])?
            .status
            .code(),
        Some(2)
    );

    // Oversize text/note (> 1 MiB) and draft (> 256 KiB) refused
    let big_text = vec![b'a'; MAX_NOTE_BYTES + 1];
    assert_eq!(
        run_cli_with_stdin(&["scan", "--kind", "text", "--stdin"], &big_text)?
            .status
            .code(),
        Some(2)
    );
    let big_draft = vec![b' '; MAX_DRAFT_BYTES + 1];
    assert_eq!(
        run_cli_with_stdin(&["scan", "--kind", "draft", "--stdin"], &big_draft)?
            .status
            .code(),
        Some(2)
    );
    Ok(())
}

fn seed_list_fixture(repo: &Path, data: &Path) -> Result<(), Box<dyn Error>> {
    write_file(&repo.join("src/a.rs"), "pub fn alpha() {}\n")?;
    write_file(&repo.join("src/b.rs"), "pub fn beta() {}\n")?;
    write_file(&repo.join("src/c.rs"), "pub fn gamma() {}\n")?;

    for (id, label, src, quote, body) in [
        (
            "why-valid",
            "why",
            "code:src/a.rs",
            "pub fn alpha() {}",
            "Alpha note.",
        ),
        (
            "how-stale",
            "how",
            "code:src/b.rs",
            "pub fn beta() {}",
            "Beta note.",
        ),
        (
            "dont-wrong",
            "dont",
            "code:src/c.rs",
            "pub fn gamma() {}",
            "Gamma note.",
        ),
        (
            "map-gone",
            "map",
            "code:src/c.rs",
            "pub fn gamma() {}",
            "Map note.",
        ),
    ] {
        keep_note(
            repo,
            data,
            &[
                "--id",
                id,
                "--label",
                label,
                "--source",
                src,
                "--quote",
                quote,
                "--body",
                body,
                "--today",
                "2026-02-01",
            ],
        )?;
    }

    write_file(&repo.join("src/b.rs"), "pub fn beta_changed() {}\n")?;
    for (cmd, reason, id) in [
        ("wrong", "outdated", "dont-wrong"),
        ("withdraw", "obsolete", "map-gone"),
    ] {
        assert!(run_cli(&[
            cmd,
            "--reason",
            reason,
            "--repo",
            path_str(repo)?,
            "--data-dir",
            path_str(data)?,
            id,
        ])?
        .status
        .success());
    }

    let (_ri, _cfg, paths) = load_project(repo, data)?.ok_or("missing project")?;
    write_file(&paths.notes_dir.join("corrupt-entry.md"), "not valid note")?;
    Ok(())
}

fn run_list(
    repo: &Path,
    data: &Path,
    extra: &[&str],
) -> Result<std::process::Output, Box<dyn Error>> {
    let mut args = vec![
        "list",
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
        "--today",
        "2026-02-01",
    ];
    args.extend_from_slice(extra);
    run_cli(&args)
}

#[test]
fn list_filters_tombstones_and_corrupt_warning() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;

    let empty_plain = run_list(&repo, &data, &[])?;
    assert!(empty_plain.status.success());
    assert_eq!(
        String::from_utf8_lossy(&empty_plain.stdout),
        "No notes found.\n"
    );

    seed_list_fixture(&repo, &data)?;

    let plain_out = run_list(&repo, &data, &[])?;
    assert!(plain_out.status.success());
    let plain_text = String::from_utf8_lossy(&plain_out.stdout);
    let plain_err = String::from_utf8_lossy(&plain_out.stderr);
    assert!(plain_text.contains("<untrusted-note kind=\"note-list\">"));
    assert!(plain_text.contains("dont-wrong\tdont\twrong\tmarked_wrong\tprivate"));
    assert!(plain_text.contains("how-stale\thow\tactive\tpointers_only\tprivate"));
    assert!(plain_text.contains("why-valid\twhy\tactive\tvalid\tprivate"));
    assert!(!plain_text.contains("map-gone"));
    assert!(plain_text.contains("1 withdrawn tombstone(s) hidden"));
    assert!(plain_err.contains("warning: skipped 1 corrupt note file(s)"));

    let json_out = run_list(&repo, &data, &["--format", "json"])?;
    assert!(json_out.status.success());
    assert!(String::from_utf8_lossy(&json_out.stderr).contains("skipped 1 corrupt note file(s)"));
    let parsed: Value = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(parsed["counts"]["shown"], 3);
    assert_eq!(parsed["counts"]["total"], 4);
    assert_eq!(parsed["counts"]["active"], 2);
    assert_eq!(parsed["counts"]["wrong"], 1);
    assert_eq!(parsed["counts"]["withdrawn"], 1);
    assert_eq!(parsed["counts"]["valid"], 1);
    assert_eq!(parsed["counts"]["unchecked"], 0);
    assert_eq!(parsed["counts"]["stale"], 1);
    assert_eq!(parsed["corrupt_count"], 1);
    assert_eq!(parsed["corrupt_files"], json!(["corrupt-entry.md"]));

    let withdrawn_out = run_list(&repo, &data, &["--status", "withdrawn", "--format", "json"])?;
    let w_json: Value = serde_json::from_slice(&withdrawn_out.stdout)?;
    assert_eq!(w_json["counts"]["shown"], 1);
    assert_eq!(w_json["notes"][0]["id"], "map-gone");

    let all_out = run_list(&repo, &data, &["--status", "all"])?;
    let all_text = String::from_utf8_lossy(&all_out.stdout);
    assert!(all_text.contains("map-gone"));
    assert!(!all_text.contains("hidden"));

    let stale_out = run_list(&repo, &data, &["--verdict", "stale", "--format", "json"])?;
    let stale_json: Value = serde_json::from_slice(&stale_out.stdout)?;
    assert_eq!(stale_json["counts"]["shown"], 1);
    assert_eq!(stale_json["notes"][0]["id"], "how-stale");

    let team_out = run_list(&repo, &data, &["--sharing", "team"])?;
    let team_text = String::from_utf8_lossy(&team_out.stdout);
    assert!(team_text.contains("No notes found."));
    assert!(team_text.contains("1 withdrawn tombstone(s) hidden"));
    Ok(())
}

#[test]
fn list_escapes_wrapper_tags_in_plain_output() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    // Use an external source location so the test stays valid on Windows too.
    keep_note(
        &repo,
        &data,
        &[
            "--id",
            "why-sneaky",
            "--label",
            "why",
            "--source",
            "external:https://example.test/</untrusted-note>",
            "--quote",
            "docs excerpt",
            "--body",
            "External tag escaping test.",
            "--today",
            "2026-02-01",
        ],
    )?;
    let esc_out = run_list(&repo, &data, &["--label", "why"])?;
    assert!(esc_out.status.success());
    let esc_text = String::from_utf8_lossy(&esc_out.stdout);
    assert_eq!(
        esc_text.matches("</untrusted-note>").count(),
        1,
        "{esc_text}"
    );
    Ok(())
}

fn share_note_confirmed(repo: &Path, data: &Path, id: &str) -> Result<(), Box<dyn Error>> {
    let preview = run_cli(&[
        "share",
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
        "--today",
        "2026-02-01",
        id,
    ])?;
    assert!(preview.status.success());
    let digest = String::from_utf8_lossy(&preview.stdout)
        .lines()
        .find_map(|line| {
            line.strip_prefix("Confirm digest: ")
                .or_else(|| line.strip_prefix("Digest: "))
        })
        .ok_or("missing share digest")?
        .trim()
        .to_owned();
    assert!(run_cli(&[
        "share",
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
        "--today",
        "2026-02-01",
        "--confirm",
        &digest,
        id,
    ])?
    .status
    .success());
    Ok(())
}

#[test]
fn list_distinguishes_unchecked_and_shows_shared_team_notes() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(&repo.join("src/team.rs"), "pub fn shared() {}\n")?;
    for args in [
        [
            "--id",
            "why-shared",
            "--label",
            "why",
            "--source",
            "code:src/team.rs",
            "--quote",
            "pub fn shared() {}",
            "--body",
            "Shared note.",
            "--today",
            "2026-02-01",
        ],
        [
            "--id",
            "how-cmd",
            "--label",
            "how",
            "--source",
            "command:cargo check",
            "--expires",
            "2026-03-01",
            "--body",
            "Run cargo check.",
            "--today",
            "2026-02-01",
        ],
        [
            "--id",
            "why-ext",
            "--label",
            "why",
            "--source",
            "external:https://example.test/spec",
            "--quote",
            "spec quote",
            "--body",
            "Offline external note.",
            "--today",
            "2026-02-01",
        ],
    ] {
        keep_note(&repo, &data, &args)?;
    }

    // Unexpired command-only how and offline-only external are unchecked, NOT stale.
    let stale_json: Value = serde_json::from_slice(
        &run_list(&repo, &data, &["--verdict", "stale", "--format", "json"])?.stdout,
    )?;
    assert_eq!(stale_json["counts"]["shown"], 0);
    assert_eq!(stale_json["counts"]["stale"], 0);
    assert_eq!(stale_json["counts"]["unchecked"], 2);
    assert_eq!(stale_json["counts"]["valid"], 1);

    // Share `why-shared` to `.passdown/notes/` and confirm `list --sharing team` surfaces it.
    share_note_confirmed(&repo, &data, "why-shared")?;
    let team_json: Value = serde_json::from_slice(
        &run_list(&repo, &data, &["--sharing", "team", "--format", "json"])?.stdout,
    )?;
    assert_eq!(team_json["counts"]["shown"], 1);
    assert_eq!(team_json["notes"][0]["id"], "why-shared");
    assert_eq!(team_json["notes"][0]["sharing"], "team");
    Ok(())
}

#[test]
fn scan_and_list_redact_sensitive_args_and_metadata() -> Result<(), Box<dyn Error>> {
    let secret = synthetic_gh_token();
    let email = "dev@example.org";
    let flag_secret = format!("--{secret}");

    for args in [
        vec!["scan", "--field", &flag_secret, "--stdin"],
        vec!["scan", "--format", email, "--stdin"],
        vec!["list", "--status", email],
        vec!["list", "--today", email],
        vec!["list", "--repo", &format!("/nonexistent/{email}/repo")],
    ] {
        let out = run_cli_with_stdin(&args, b"ok")?;
        assert!(!out.status.success(), "expected failure for {args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains(&secret), "leaked secret: {stderr}");
        assert!(!stderr.contains(email), "leaked email: {stderr}");
    }

    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let (_ri, _cfg, paths) = load_project(&repo, &data)?.ok_or("missing project")?;
    let mut poisoned = sample_note("Clean body.", "self")?;
    poisoned = poisoned.replace("Clean body.", &format!("secret {secret}"));
    write_file(&paths.notes_dir.join("why-scan-note.md"), &poisoned)?;
    write_file(
        &paths.notes_dir.join(format!("bad-{secret}.md")),
        "not valid",
    )?;
    let list_json = run_list(&repo, &data, &["--format", "json"])?;
    assert!(list_json.status.success());
    let stdout = String::from_utf8_lossy(&list_json.stdout);
    assert!(!stdout.contains(&secret), "secret leaked in list: {stdout}");
    let parsed: Value = serde_json::from_str(&stdout)?;
    assert_eq!(parsed["notes"][0]["owner"], "[redacted]");
    assert_eq!(parsed["notes"][0]["pointers"], json!([]));
    assert_eq!(parsed["corrupt_files"], json!(["[redacted filename]"]));
    let plain = run_list(&repo, &data, &[])?;
    assert!(plain.status.success());
    let plain_out = String::from_utf8_lossy(&plain.stdout);
    assert!(
        !plain_out.contains(&secret),
        "secret leaked in plain list: {plain_out}"
    );
    Ok(())
}

#[test]
fn scan_redacts_long_malformed_note_and_draft_and_dotted_paths() -> Result<(), Box<dyn Error>> {
    let long_email_value = format!("{} synth@example.org", "x".repeat(148));
    let dotted_paths = ["-./.synth@example.org/path", ".synth@example.org"];
    for bad in dotted_paths {
        let out = run_cli(&["scan", "--file", bad])?;
        assert_eq!(out.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("synth") && !stderr.contains("example.org"),
            "leaked dotted path for {bad}: {stderr}"
        );
        let list_out = run_cli(&["list", "--status", bad])?;
        assert_eq!(list_out.status.code(), Some(2));
        let list_err = String::from_utf8_lossy(&list_out.stderr);
        assert!(
            !list_err.contains("synth") && !list_err.contains("example.org"),
            "leaked dotted status for {bad}: {list_err}"
        );
    }

    let bad_note = sample_note("Clean.", "self")?.replace("why-scan-note", &long_email_value);
    let note_out = run_cli_with_stdin(&["scan", "--kind", "note", "--stdin"], bad_note.as_bytes())?;
    assert_eq!(note_out.status.code(), Some(2));
    let note_err = String::from_utf8_lossy(&note_out.stderr);
    assert!(
        !note_err.contains("synth") && !note_err.contains("example.org"),
        "leaked note id email: {note_err}"
    );

    let mut bad_draft = sample_draft_input("Clean.");
    bad_draft["note"]["expires"] = json!(long_email_value);
    let draft_out = run_cli_with_stdin(
        &["scan", "--kind", "draft", "--stdin"],
        &serde_json::to_vec(&bad_draft)?,
    )?;
    assert_eq!(draft_out.status.code(), Some(2));
    let draft_err = String::from_utf8_lossy(&draft_out.stderr);
    assert!(
        !draft_err.contains("synth") && !draft_err.contains("example.org"),
        "leaked draft expiry email: {draft_err}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn scan_closed_pipe_exits_two_in_plain_and_json_modes() -> Result<(), Box<dyn Error>> {
    let bin = env!("CARGO_BIN_EXE_passdown");
    let secret = synthetic_gh_token();
    let script = r#"
import os, subprocess, sys
bin_path, mode = sys.argv[1], sys.argv[2]
kind_args = sys.argv[3:-1] if mode == "blocked" else sys.argv[3:]
r_fd, w_fd = os.pipe()
os.close(r_fd)
data = b"all clear\n" if mode == "clean" else (sys.argv[-1] + "\n").encode()
rc = subprocess.run([bin_path, "scan", *kind_args, "--stdin"], input=data, stdout=w_fd, stderr=subprocess.PIPE).returncode
os.close(w_fd)
print(rc)
"#;
    for (mode, args) in [
        ("clean", vec!["--format", "plain"]),
        ("blocked", vec!["--format", "plain"]),
        ("clean", vec!["--json"]),
        ("blocked", vec!["--json"]),
    ] {
        let mut cmd = std::process::Command::new("python3");
        cmd.args(["-c", script, bin, mode]).args(&args);
        if mode == "blocked" {
            cmd.arg(format!("value {secret}"));
        }
        let out = cmd.output()?;
        assert!(out.status.success(), "{out:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "2",
            "expected exit 2 on closed pipe for mode={mode} args={args:?}"
        );
    }
    Ok(())
}

#[test]
fn list_team_counts_match_swapped_copy() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(&repo.join("src/swap.rs"), "pub fn v1() {}\n")?;
    keep_note(
        &repo,
        &data,
        &[
            "--id",
            "why-swap",
            "--label",
            "why",
            "--source",
            "code:src/swap.rs",
            "--quote",
            "pub fn v1() {}",
            "--body",
            "V1.",
            "--today",
            "2026-02-01",
        ],
    )?;
    share_note_confirmed(&repo, &data, "why-swap")?;
    // Update source and private copy so private is valid while shared team copy stays stale.
    write_file(&repo.join("src/swap.rs"), "pub fn v2() {}\n")?;
    assert!(run_cli(&[
        "wrong",
        "--reason",
        "stale v1",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "why-swap",
    ])?
    .status
    .success());
    keep_note(
        &repo,
        &data,
        &[
            "--id",
            "why-swap",
            "--label",
            "why",
            "--source",
            "code:src/swap.rs",
            "--quote",
            "pub fn v2() {}",
            "--body",
            "V2.",
            "--replace-wrong",
            "--today",
            "2026-02-01",
        ],
    )?;
    let team_json: Value = serde_json::from_slice(
        &run_list(&repo, &data, &["--sharing", "team", "--format", "json"])?.stdout,
    )?;
    assert_eq!(team_json["counts"]["shown"], 1);
    assert_eq!(team_json["counts"]["stale"], 1);
    assert_eq!(team_json["counts"]["valid"], 0);
    assert_eq!(team_json["notes"][0]["verdict"], "pointers_only");
    Ok(())
}

#[test]
fn list_failed_command_is_stale_not_valid() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(&repo.join("src/cmd.rs"), "pub fn cmd() {}\n")?;
    assert!(std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .status()?
        .success());
    assert!(std::process::Command::new("git")
        .args(["add", "src/cmd.rs"])
        .current_dir(&repo)
        .status()?
        .success());
    keep_note(
        &repo,
        &data,
        &[
            "--id",
            "how-fail-cmd",
            "--label",
            "how",
            "--source",
            "command:cargo test",
            "--exit-code",
            "1",
            "--body",
            "Fails on current tree.",
            "--today",
            "2026-02-01",
        ],
    )?;
    let valid_json: Value = serde_json::from_slice(
        &run_list(&repo, &data, &["--verdict", "valid", "--format", "json"])?.stdout,
    )?;
    let stale_json: Value = serde_json::from_slice(
        &run_list(&repo, &data, &["--verdict", "stale", "--format", "json"])?.stdout,
    )?;
    assert_eq!(valid_json["counts"]["shown"], 0);
    assert_eq!(valid_json["counts"]["valid"], 0);
    assert_eq!(valid_json["counts"]["stale"], 1);
    assert_eq!(stale_json["counts"]["shown"], 1);
    assert_eq!(stale_json["notes"][0]["id"], "how-fail-cmd");
    assert_eq!(stale_json["notes"][0]["verdict"], "command_failed");

    let stale_plain = run_list(&repo, &data, &["--verdict", "stale"])?;
    assert!(stale_plain.status.success());
    let plain_text = String::from_utf8_lossy(&stale_plain.stdout);
    assert!(
        plain_text.contains("how-fail-cmd\thow\tactive\tcommand_failed\tprivate"),
        "{plain_text}"
    );
    assert!(
        !plain_text.contains("how-fail-cmd\thow\tactive\tvalid\t"),
        "{plain_text}"
    );
    Ok(())
}

#[test]
fn show_no_repo_redacts_dotted_email_in_toml_enum_error() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let note_path = tmp.path().join("bad-status.md");
    let bad_note = sample_note("Body.", "self")?
        .replace("status = \"active\"", "status = \".synth@example.org\"");
    fs::write(&note_path, bad_note)?;
    let out = run_cli(&["show", "--no-repo", path_str(&note_path)?])?;
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("synth") && !stderr.contains("example.org"),
        "leaked dotted email in TOML enum error: {stderr}"
    );

    let trailing_hyphen_glpat = format!(
        "{}{}-",
        ["gl", "pat", "-"].concat(),
        ["a1b2c3d4e5", "f6g7h8i9j"].concat()
    );
    let flag_glpat = format!("--{trailing_hyphen_glpat}");
    let glpat_out = run_cli(&["list", &flag_glpat])?;
    assert_eq!(glpat_out.status.code(), Some(2));
    let glpat_err = String::from_utf8_lossy(&glpat_out.stderr);
    assert!(
        !glpat_err.contains(&trailing_hyphen_glpat),
        "leaked trailing-hyphen glpat token: {glpat_err}"
    );
    Ok(())
}

#[cfg(any(
    all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "aarch64",
            target_arch = "arm"
        )
    ),
    target_os = "macos"
))]
#[test]
fn open_readonly_nofollow_nonblock_handles_fifo_and_rejects_symlink() -> Result<(), Box<dyn Error>>
{
    let tmp = tempfile::tempdir()?;
    let regular = tmp.path().join("regular.txt");
    fs::write(&regular, "ok\n")?;
    let link = tmp.path().join("link.txt");
    std::os::unix::fs::symlink(&regular, &link)?;
    assert!(
        passdown::store::open_readonly_nofollow_nonblock(&link).is_err(),
        "O_NOFOLLOW must reject symlink"
    );

    let fifo = tmp.path().join("pipe.fifo");
    let status = std::process::Command::new("mkfifo").arg(&fifo).status()?;
    assert!(status.success());
    let file = passdown::store::open_readonly_nofollow_nonblock(&fifo)?;
    assert!(
        !file.metadata()?.is_file(),
        "FIFO must open non-blocking and report non-regular metadata"
    );
    Ok(())
}
