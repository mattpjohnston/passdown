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
fn scan_note_dedups_and_catches_comment_smuggling() -> Result<(), Box<dyn Error>> {
    let secret = synthetic_gh_token();
    let note_clean = sample_note("Clean rationale.", "self")?;
    let ok = run_cli_with_stdin(
        &["scan", "--kind", "note", "--json", "--stdin"],
        note_clean.as_bytes(),
    )?;
    assert_eq!(ok.status.code(), Some(0));
    assert_eq!(serde_json::from_slice::<Value>(&ok.stdout)?["clean"], true);

    // One secret in body should be reported once (not duplicated by raw scan).
    let note_one = sample_note(&format!("bad {secret}"), "self")?;
    let one_out = run_cli_with_stdin(
        &["scan", "--kind", "note", "--json", "--stdin"],
        note_one.as_bytes(),
    )?;
    assert_eq!(one_out.status.code(), Some(1));
    let one_stdout = String::from_utf8_lossy(&one_out.stdout);
    assert!(!one_stdout.contains(&secret));
    let one_json: Value = serde_json::from_str(&one_stdout)?;
    assert_eq!(one_json["finding_count"], 1);
    assert_eq!(one_json["findings"][0]["field"], "body");

    // Smuggled secret in a TOML frontmatter comment outside parsed note fields is caught via raw scan.
    let smuggled = note_clean.replace("+++\n\n", &format!("# smuggled {secret}\n+++\n\n"));
    let smuggled_out = run_cli_with_stdin(
        &["scan", "--kind", "note", "--json", "--stdin"],
        smuggled.as_bytes(),
    )?;
    assert_eq!(smuggled_out.status.code(), Some(1));
    let smuggled_stdout = String::from_utf8_lossy(&smuggled_out.stdout);
    assert!(!smuggled_stdout.contains(&secret));
    let smuggled_json: Value = serde_json::from_str(&smuggled_stdout)?;
    assert_eq!(smuggled_json["finding_count"], 1);
    assert_eq!(smuggled_json["findings"][0]["field"], "raw");
    Ok(())
}

#[test]
fn scan_draft_handles_input_envelope_strict_json_and_errors() -> Result<(), Box<dyn Error>> {
    let secret = synthetic_gh_token();

    // ProposalInput clean
    let input_clean = serde_json::to_vec(&sample_draft_input("Safe body."))?;
    let ok = run_cli_with_stdin(
        &["scan", "--kind", "draft", "--json", "--stdin"],
        &input_clean,
    )?;
    assert_eq!(ok.status.code(), Some(0));
    assert_eq!(serde_json::from_slice::<Value>(&ok.stdout)?["clean"], true);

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

    // Symlink refused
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
    assert_eq!(parsed["counts"]["stale_or_pointers_only"], 1);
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
    let sneaky_name = "src/</untrusted-note>.rs";
    write_file(&repo.join(sneaky_name), "pub fn sneaky() {}\n")?;
    keep_note(
        &repo,
        &data,
        &[
            "--id",
            "why-sneaky",
            "--label",
            "why",
            "--source",
            &format!("code:{sneaky_name}"),
            "--quote",
            "pub fn sneaky() {}",
            "--body",
            "Sneaky path test.",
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
