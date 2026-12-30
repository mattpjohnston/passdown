#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use common::{path_str as pstr, run_cli, snapshot_tree_ignoring, write_file, TreeEntry};
use serde_json::Value;

use passdown::handover::{
    run_agents_index_on, AgentsIndexMode, AgentsIndexOutcome, AgentsIndexRequest, INDEX_END_MARKER,
    INDEX_START_MARKER,
};
use passdown::note::{
    load_note_from_path, serialize_note, CalendarDate, Evidence, Label, Note, NoteHeader, NoteId,
    PinKind, PinTarget, Sharing, Source, SourceKind, Status,
};
use passdown::project::{init_project, load_project_config, save_project_config, ProjectPaths};
use passdown::section::sha256_normalized;

const TODAY: &str = "2026-12-26";
const SRC_BODY: &str = "pub fn answer() -> u32 {\n    42\n}\n";

struct Workspace {
    tmp: tempfile::TempDir,
    repo: PathBuf,
    ext: PathBuf,
    data: PathBuf,
    paths: ProjectPaths,
}

fn today() -> Result<CalendarDate, Box<dyn Error>> {
    Ok(TODAY.parse()?)
}

fn make_git_repo(root: &Path, remote: &str) -> Result<(), Box<dyn Error>> {
    common::make_git_repo(root, "main", Some(remote))
}

fn setup_workspace() -> Result<Workspace, Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, ext, data) = (
        tmp.path().join("repo"),
        tmp.path().join("ext-notes"),
        tmp.path().join("data"),
    );
    make_git_repo(&repo, "https://github.com/example/handover-repo.git")?;
    make_git_repo(&ext, "https://github.com/example/handover-ext.git")?;
    write_file(&repo.join("src/lib.rs"), SRC_BODY)?;
    let paths = init_project(&repo, &data)?;
    let mut cfg = load_project_config(&paths)?.ok_or("missing config")?;
    cfg.external_notes_dir = Some(pstr(&ext)?.to_owned());
    save_project_config(&paths, &cfg)?;
    Ok(Workspace {
        tmp,
        repo,
        ext,
        data,
        paths,
    })
}

fn code_note(
    id: &str,
    label: Label,
    owner: &str,
    sharing: Sharing,
    status: Status,
    body: &str,
) -> Result<Note, Box<dyn Error>> {
    let withdrawn = status == Status::Withdrawn;
    Ok(Note {
        header: NoteHeader {
            id: NoteId::parse(id)?,
            label,
            evidence: Evidence::Measured,
            owner: owner.to_owned(),
            author: "agent".to_owned(),
            status,
            status_reason: (status != Status::Active).then(|| "prior status note".to_owned()),
            sharing,
            created: today()?,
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
                file_sha256: Some(sha256_normalized(SRC_BODY)),
                quotes: if withdrawn {
                    Vec::new()
                } else {
                    vec!["pub fn answer() -> u32 {".to_owned()]
                },
                section: None,
                command_claim: None,
                symbol: None,
            }],
        },
        body: if withdrawn {
            String::new()
        } else {
            body.to_owned()
        },
    })
}

fn ext_how_note(
    id: &str,
    owner: &str,
    sharing: Sharing,
    status: Status,
    triggers: Vec<String>,
    body: &str,
) -> Result<Note, Box<dyn Error>> {
    let withdrawn = status == Status::Withdrawn;
    Ok(Note {
        header: NoteHeader {
            id: NoteId::parse(id)?,
            label: Label::How,
            evidence: Evidence::Measured,
            owner: owner.to_owned(),
            author: "agent".to_owned(),
            status,
            status_reason: (status != Status::Active).then(|| "marked obsolete".to_owned()),
            sharing,
            created: today()?,
            last_worked_on: Some(today()?),
            expires: None,
            links: Vec::new(),
            trigger_phrases: triggers,
            not_read: Vec::new(),
            pinned_to: vec![PinTarget {
                kind: PinKind::WebPage,
                value: "https://example.org/runbook".to_owned(),
            }],
            sources: vec![Source {
                kind: SourceKind::External,
                location: "https://example.org/runbook".to_owned(),
                version: Some("v1".to_owned()),
                file_sha256: None,
                quotes: if withdrawn {
                    Vec::new()
                } else {
                    vec!["Release checklist step one".to_owned()]
                },
                section: None,
                command_claim: None,
                symbol: None,
            }],
        },
        body: if withdrawn {
            String::new()
        } else {
            body.to_owned()
        },
    })
}

fn put_note(dir: &Path, note: &Note) -> Result<PathBuf, Box<dyn Error>> {
    let path = dir.join(format!("{}.md", note.header.id));
    write_file(&path, &serialize_note(note)?)?;
    Ok(path)
}

fn run_ws(ws: &Workspace, sub: &str, extra: &[&str]) -> Result<Output, Box<dyn Error>> {
    let mut args = vec![
        sub,
        "--repo",
        pstr(&ws.repo)?,
        "--data-dir",
        pstr(&ws.data)?,
    ];
    args.extend_from_slice(extra);
    run_cli(&args)
}

fn preview_json(ws: &Workspace, extra: &[&str]) -> Result<(Value, String), Box<dyn Error>> {
    let mut args = vec!["--format", "json"];
    args.extend_from_slice(extra);
    let out = run_ws(ws, "handover", &args)?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout)?;
    let digest = val["digest"].as_str().ok_or("missing digest")?.to_owned();
    Ok((val, digest))
}

fn seed_three_layers(ws: &Workspace) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let p_a = put_note(
        &ws.paths.notes_dir,
        &code_note(
            "priv-a",
            Label::Why,
            "alice",
            Sharing::Private,
            Status::Active,
            "Private why",
        )?,
    )?;
    let p_w = put_note(
        &ws.paths.notes_dir,
        &code_note(
            "priv-w",
            Label::Dont,
            "alice",
            Sharing::Private,
            Status::Wrong,
            "Wrong note",
        )?,
    )?;
    let p_t = put_note(
        &ws.paths.notes_dir,
        &code_note(
            "priv-t",
            Label::Why,
            "alice",
            Sharing::Private,
            Status::Withdrawn,
            "",
        )?,
    )?;
    let p_b = put_note(
        &ws.paths.notes_dir,
        &code_note(
            "priv-b",
            Label::Why,
            "bob",
            Sharing::Private,
            Status::Active,
            "Bob note",
        )?,
    )?;
    let r_a = put_note(
        &ws.repo.join(".passdown/notes"),
        &code_note(
            "repo-a",
            Label::How,
            "alice",
            Sharing::Team,
            Status::Active,
            "Repo how",
        )?,
    )?;
    let e_a = put_note(
        &ws.ext.join("notes"),
        &ext_how_note(
            "ext-a",
            "alice",
            Sharing::Team,
            Status::Active,
            vec!["deploy".to_owned()],
            "Ext steps",
        )?,
    )?;
    Ok(vec![p_a, p_w, p_t, p_b, r_a, e_a])
}

fn snapshot_tree(root: &Path) -> Result<BTreeMap<PathBuf, TreeEntry>, Box<dyn Error>> {
    snapshot_tree_ignoring(root, &[".passdown.lock"])
}

fn synthetic_secret() -> String {
    format!("{}{}", "ghp_", "0123456789abcdefghijklmnopqrstuvwxyz")
}

// ---------------------------------------------------------------------------
// handover tests
// ---------------------------------------------------------------------------

#[test]
fn handover_empty_preview_and_dry_run_do_not_write() -> Result<(), Box<dyn Error>> {
    let ws = setup_workspace()?;
    seed_three_layers(&ws)?;
    let before = snapshot_tree(ws.tmp.path())?;

    let empty = run_ws(
        &ws,
        "handover",
        &["--from", "nobody", "--to", "carol", "--format", "json"],
    )?;
    assert_eq!(empty.status.code(), Some(0));
    let empty_json: Value = serde_json::from_slice(&empty.stdout)?;
    assert_eq!(empty_json["status"], "empty");
    assert_eq!(empty_json["matched_count"], 0);
    assert!(empty_json["digest"].is_null());

    let (prev, digest) = preview_json(&ws, &["--from", "alice", "--to", "carol"])?;
    assert_eq!(prev["status"], "preview");
    assert_eq!(prev["matched_count"], 4);
    assert_eq!(
        prev["layers_scanned"],
        serde_json::json!(["private", "repo", "external"])
    );
    let ids: Vec<String> = prev["notes"]
        .as_array()
        .ok_or("missing notes")?
        .iter()
        .map(|n| {
            format!(
                "{}:{}",
                n["layer"].as_str().unwrap_or(""),
                n["id"].as_str().unwrap_or("")
            )
        })
        .collect();
    assert_eq!(
        ids,
        vec![
            "private:priv-a",
            "private:priv-w",
            "repo:repo-a",
            "external:ext-a"
        ]
    );
    assert_eq!(digest.len(), 64);

    let plain = run_ws(&ws, "handover", &["--from", "alice", "--to", "carol"])?;
    let plain_text = String::from_utf8(plain.stdout)?;
    assert!(plain_text.contains(&digest) && plain_text.contains("preview (nothing written)"));

    let dry = run_ws(
        &ws,
        "handover",
        &[
            "--from",
            "alice",
            "--to",
            "carol",
            "--confirm",
            &digest,
            "--dry-run",
        ],
    )?;
    assert_eq!(dry.status.code(), Some(0));
    assert_eq!(snapshot_tree(ws.tmp.path())?, before);
    Ok(())
}

#[test]
fn handover_confirm_transfers_all_layers_and_blocks_replay() -> Result<(), Box<dyn Error>> {
    let ws = setup_workspace()?;
    let paths = seed_three_layers(&ws)?;
    let (p_a, p_w, p_t, p_b, r_a, e_a) = (
        &paths[0], &paths[1], &paths[2], &paths[3], &paths[4], &paths[5],
    );
    let (other_before, withdrawn_before, git_before) = (
        fs::read(p_b)?,
        fs::read(p_t)?,
        snapshot_tree(&ws.repo.join(".git"))?,
    );

    let (_, digest) = preview_json(&ws, &["--from", "alice", "--to", "carol"])?;
    let out = run_ws(
        &ws,
        "handover",
        &[
            "--from",
            "alice",
            "--to",
            "carol",
            "--confirm",
            &digest,
            "--format",
            "json",
        ],
    )?;
    assert_eq!(out.status.code(), Some(0));
    let json: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(
        (json["status"].as_str(), json["updated_count"].as_u64()),
        (Some("applied"), Some(4))
    );

    assert_eq!(load_note_from_path(p_a)?.header.owner, "carol");
    let wrong = load_note_from_path(p_w)?;
    assert_eq!(
        (wrong.header.owner.as_str(), wrong.header.status),
        ("carol", Status::Wrong)
    );
    assert_eq!(
        wrong.header.status_reason.as_deref(),
        Some("prior status note")
    );
    assert_eq!(load_note_from_path(r_a)?.header.owner, "carol");
    assert_eq!(load_note_from_path(e_a)?.header.owner, "carol");
    assert_eq!(
        (
            fs::read(p_b)?,
            fs::read(p_t)?,
            snapshot_tree(&ws.repo.join(".git"))?
        ),
        (other_before, withdrawn_before, git_before)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for priv_path in [p_a, p_w] {
            assert_eq!(fs::metadata(priv_path)?.permissions().mode() & 0o777, 0o600);
        }
    }
    assert_eq!(
        run_ws(
            &ws,
            "handover",
            &["--from", "alice", "--to", "carol", "--confirm", &digest]
        )?
        .status
        .code(),
        Some(1)
    );
    Ok(())
}

#[test]
fn handover_archive_writes_tombstones_and_purges_body_secret() -> Result<(), Box<dyn Error>> {
    let ws = setup_workspace()?;
    let secret = synthetic_secret();
    let p_note = put_note(
        &ws.paths.notes_dir,
        &code_note(
            "priv-arch",
            Label::How,
            "alice",
            Sharing::Private,
            Status::Active,
            &format!("Old {secret}"),
        )?,
    )?;
    let r_note = put_note(
        &ws.repo.join(".passdown/notes"),
        &code_note(
            "repo-arch",
            Label::Why,
            "alice",
            Sharing::Team,
            Status::Wrong,
            "Clear me",
        )?,
    )?;
    let e_note = put_note(
        &ws.ext.join("notes"),
        &ext_how_note(
            "ext-arch",
            "alice",
            Sharing::Team,
            Status::Active,
            vec!["trig".to_owned()],
            "Ext body",
        )?,
    )?;

    let (_, digest) = preview_json(&ws, &["--from", "alice", "--archive"])?;
    assert_eq!(
        run_ws(
            &ws,
            "handover",
            &["--from", "alice", "--archive", "--confirm", &digest]
        )?
        .status
        .code(),
        Some(0)
    );

    for path in [&p_note, &r_note, &e_note] {
        assert!(!fs::read_to_string(path)?.contains(&secret));
        let note = load_note_from_path(path)?;
        assert_eq!(note.header.status, Status::Withdrawn);
        assert_eq!(note.body, "");
        assert_eq!(note.header.trigger_phrases, Vec::<String>::new());
        assert!(note
            .header
            .sources
            .iter()
            .all(|s| s.quotes.is_empty() && s.section.is_none()));
        assert_eq!(
            note.header.status_reason.as_deref(),
            Some("Archived during handover from alice")
        );
    }
    Ok(())
}

#[test]
fn handover_fails_closed_on_toctou_mismatches() -> Result<(), Box<dyn Error>> {
    let ws = setup_workspace()?;
    let repo_notes = ws.repo.join(".passdown/notes");
    let p_note = put_note(
        &ws.paths.notes_dir,
        &code_note(
            "ok-priv",
            Label::Why,
            "alice",
            Sharing::Private,
            Status::Active,
            "Keep",
        )?,
    )?;
    let r_note = put_note(
        &repo_notes,
        &code_note(
            "ok-repo",
            Label::Why,
            "alice",
            Sharing::Team,
            Status::Active,
            "Keep",
        )?,
    )?;
    let (_, digest) = preview_json(&ws, &["--from", "alice", "--to", "bob"])?;
    let before = snapshot_tree(ws.tmp.path())?;

    assert_eq!(
        run_ws(
            &ws,
            "handover",
            &["--from", "alice", "--to", "dave", "--confirm", &digest]
        )?
        .status
        .code(),
        Some(1)
    );
    assert_eq!(
        run_ws(
            &ws,
            "handover",
            &["--from", "alice", "--archive", "--confirm", &digest]
        )?
        .status
        .code(),
        Some(1)
    );
    assert_eq!(snapshot_tree(ws.tmp.path())?, before);

    put_note(
        &repo_notes,
        &code_note(
            "ok-repo",
            Label::Why,
            "alice",
            Sharing::Team,
            Status::Active,
            "Edited",
        )?,
    )?;
    assert_eq!(
        run_ws(
            &ws,
            "handover",
            &["--from", "alice", "--to", "bob", "--confirm", &digest]
        )?
        .status
        .code(),
        Some(1)
    );

    let (_, fresh) = preview_json(&ws, &["--from", "alice", "--to", "bob"])?;
    put_note(
        &repo_notes,
        &code_note(
            "late-note",
            Label::Why,
            "alice",
            Sharing::Team,
            Status::Active,
            "Late",
        )?,
    )?;
    assert_eq!(
        run_ws(
            &ws,
            "handover",
            &["--from", "alice", "--to", "bob", "--confirm", &fresh]
        )?
        .status
        .code(),
        Some(1)
    );
    assert_eq!(
        (
            load_note_from_path(&p_note)?.header.owner,
            load_note_from_path(&r_note)?.header.owner
        ),
        ("alice".to_owned(), "alice".to_owned())
    );
    Ok(())
}

#[test]
fn handover_fails_closed_on_corrupt_files_across_all_layers() -> Result<(), Box<dyn Error>> {
    let ws = setup_workspace()?;
    let p_note = put_note(
        &ws.paths.notes_dir,
        &code_note(
            "ok-priv",
            Label::Why,
            "alice",
            Sharing::Private,
            Status::Active,
            "Keep",
        )?,
    )?;

    let bad_priv = ws.paths.notes_dir.join("bad-priv.md");
    write_file(&bad_priv, "broken")?;
    let r1 = run_ws(
        &ws,
        "handover",
        &["--from", "alice", "--to", "bob", "--format", "json"],
    )?;
    assert_eq!(r1.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&r1.stdout)?["corrupt_files"][0]["layer"],
        "private"
    );
    fs::remove_file(&bad_priv)?;

    let bad_repo = ws.repo.join(".passdown/notes/wrong-name.md");
    write_file(
        &bad_repo,
        &serialize_note(&code_note(
            "real-id",
            Label::Why,
            "alice",
            Sharing::Team,
            Status::Active,
            "B",
        )?)?,
    )?;
    assert_eq!(
        run_ws(&ws, "handover", &["--from", "alice", "--to", "bob"])?
            .status
            .code(),
        Some(1)
    );
    fs::remove_file(&bad_repo)?;

    let bad_ext = ws.ext.join("notes/broken.md");
    write_file(&bad_ext, "not valid frontmatter")?;
    let r3 = run_ws(
        &ws,
        "handover",
        &["--from", "alice", "--to", "bob", "--format", "json"],
    )?;
    assert_eq!(r3.status.code(), Some(1));
    let j3: Value = serde_json::from_slice(&r3.stdout)?;
    assert_eq!(j3["corrupt_files"][0]["layer"], "external");
    assert_eq!(j3["corrupt_files"][0]["relative_path"], "notes/broken.md");
    assert_eq!(load_note_from_path(&p_note)?.header.owner, "alice");
    Ok(())
}

#[test]
fn handover_rejects_symlinks_and_in_repo_external_dirs() -> Result<(), Box<dyn Error>> {
    let ws = setup_workspace()?;
    let inside_ext = ws.repo.join("nested-ext");
    make_git_repo(&inside_ext, "https://github.com/example/nested.git")?;
    assert_eq!(
        run_ws(
            &ws,
            "handover",
            &[
                "--from",
                "alice",
                "--to",
                "bob",
                "--external-repo",
                pstr(&inside_ext)?
            ]
        )?
        .status
        .code(),
        Some(1)
    );

    #[cfg(unix)]
    {
        let target = ws.tmp.path().join("outside.md");
        write_file(
            &target,
            &serialize_note(&code_note(
                "sym-priv",
                Label::Why,
                "alice",
                Sharing::Private,
                Status::Active,
                "x",
            )?)?,
        )?;
        let link = ws.paths.notes_dir.join("sym-priv.md");
        fs::create_dir_all(&ws.paths.notes_dir)?;
        std::os::unix::fs::symlink(&target, &link)?;
        let out = run_ws(&ws, "handover", &["--from", "alice", "--to", "bob"])?;
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8(out.stdout)?.contains("sym-priv.md"));
        fs::remove_file(&link)?;

        let pd_dir = ws.repo.join(".passdown");
        let fake_dir = ws.tmp.path().join("fake-pd");
        fs::create_dir_all(&fake_dir)?;
        std::os::unix::fs::symlink(&fake_dir, &pd_dir)?;
        assert_eq!(
            run_ws(&ws, "handover", &["--from", "alice", "--to", "bob"])?
                .status
                .code(),
            Some(1)
        );
        fs::remove_file(&pd_dir)?;
    }
    Ok(())
}

#[test]
fn handover_blocks_secrets_and_pii_in_targets_and_notes() -> Result<(), Box<dyn Error>> {
    let ws = setup_workspace()?;
    let secret = synthetic_secret();
    let note_path = put_note(
        &ws.paths.notes_dir,
        &code_note(
            "sec-check",
            Label::Why,
            "alice",
            Sharing::Private,
            Status::Active,
            "Clean",
        )?,
    )?;

    let bad_to = run_ws(&ws, "handover", &["--from", "alice", "--to", &secret])?;
    assert_eq!(bad_to.status.code(), Some(2));
    assert!(
        !String::from_utf8(bad_to.stderr)?.contains(&secret)
            && !String::from_utf8(bad_to.stdout)?.contains(&secret)
    );
    assert_eq!(
        run_ws(
            &ws,
            "handover",
            &["--from", "alice", "--to", "bob@example.com"]
        )?
        .status
        .code(),
        Some(2)
    );

    let (_, d1) = preview_json(
        &ws,
        &[
            "--from",
            "alice",
            "--to",
            "bob@example.com",
            "--allow-personal",
        ],
    )?;
    assert_eq!(
        run_ws(
            &ws,
            "handover",
            &[
                "--from",
                "alice",
                "--to",
                "bob@example.com",
                "--allow-personal",
                "--confirm",
                &d1
            ]
        )?
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        load_note_from_path(&note_path)?.header.owner,
        "bob@example.com"
    );

    // Transfer of a note containing a secret in body blocks all-or-nothing.
    let carol_clean = put_note(
        &ws.paths.notes_dir,
        &code_note(
            "carol-clean",
            Label::Why,
            "carol",
            Sharing::Private,
            Status::Active,
            "Clean",
        )?,
    )?;
    put_note(
        &ws.paths.notes_dir,
        &code_note(
            "carol-sec",
            Label::Why,
            "carol",
            Sharing::Private,
            Status::Active,
            &format!("Tok {secret}"),
        )?,
    )?;
    let blocked = run_ws(&ws, "handover", &["--from", "carol", "--to", "dave"])?;
    assert_eq!(blocked.status.code(), Some(2));
    assert!(!String::from_utf8(blocked.stderr)?.contains(&secret));
    assert_eq!(load_note_from_path(&carol_clean)?.header.owner, "carol");
    Ok(())
}

#[test]
fn handover_archive_redacts_secret_and_gates_pii_owner() -> Result<(), Box<dyn Error>> {
    let ws = setup_workspace()?;
    let secret = synthetic_secret();
    let note_path = put_note(
        &ws.paths.notes_dir,
        &code_note(
            "pii-owner",
            Label::Why,
            "bob@example.com",
            Sharing::Private,
            Status::Active,
            "Clean",
        )?,
    )?;
    put_note(
        &ws.paths.notes_dir,
        &code_note(
            "sec-owner",
            Label::Why,
            &secret,
            Sharing::Private,
            Status::Active,
            "B",
        )?,
    )?;
    let sec_arch = run_ws(&ws, "handover", &["--from", &secret, "--archive"])?;
    assert_eq!(sec_arch.status.code(), Some(2));
    assert!(
        !String::from_utf8(sec_arch.stderr)?.contains(&secret)
            && !String::from_utf8(sec_arch.stdout)?.contains(&secret)
    );

    assert_eq!(
        run_ws(&ws, "handover", &["--from", "bob@example.com", "--archive"])?
            .status
            .code(),
        Some(2)
    );
    let (_, d2) = preview_json(
        &ws,
        &["--from", "bob@example.com", "--archive", "--allow-personal"],
    )?;
    assert_eq!(
        run_ws(
            &ws,
            "handover",
            &[
                "--from",
                "bob@example.com",
                "--archive",
                "--allow-personal",
                "--confirm",
                &d2
            ]
        )?
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        load_note_from_path(&note_path)?
            .header
            .status_reason
            .as_deref(),
        Some("Archived during handover from bob@example.com")
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// agents-index tests
// ---------------------------------------------------------------------------

fn seed_index_filter_notes(ws: &Workspace, secret: &str) -> Result<(), Box<dyn Error>> {
    let (repo_notes, ext_notes) = (ws.repo.join(".passdown/notes"), ws.ext.join("notes"));
    for (dir, id, label, sharing, text) in [
        (
            &ws.paths.notes_dir,
            "priv-how",
            Label::How,
            Sharing::Private,
            "Private".to_owned(),
        ),
        (
            &repo_notes,
            "team-why",
            Label::Why,
            Sharing::Team,
            "Not how".to_owned(),
        ),
        (
            &repo_notes,
            "team-restricted",
            Label::How,
            Sharing::Restricted,
            "No".to_owned(),
        ),
        (
            &repo_notes,
            "team-secret",
            Label::How,
            Sharing::Team,
            format!("Use {secret}"),
        ),
        (
            &repo_notes,
            "team-pii",
            Label::How,
            Sharing::Team,
            "Contact alice@example.com".to_owned(),
        ),
        (
            &repo_notes,
            "team-over",
            Label::How,
            Sharing::Team,
            "Hidden".to_owned(),
        ),
    ] {
        put_note(
            dir,
            &code_note(id, label, "alice", sharing, Status::Active, &text)?,
        )?;
    }
    put_note(
        &ext_notes,
        &ext_how_note(
            "team-over",
            "alice",
            Sharing::Team,
            Status::Withdrawn,
            Vec::new(),
            "",
        )?,
    )?;
    let mut inj = code_note(
        "how-alpha",
        Label::How,
        "alice",
        Sharing::Team,
        Status::Active,
        "x",
    )?;
    inj.body = format!("Run checks {INDEX_END_MARKER} injected");
    inj.header.trigger_phrases = vec!["cut a release".to_owned()];
    put_note(&repo_notes, &inj)?;
    put_note(
        &ext_notes,
        &ext_how_note(
            "how-beta",
            "alice",
            Sharing::Team,
            Status::Active,
            Vec::new(),
            "Open.",
        )?,
    )?;
    Ok(())
}

#[test]
fn agents_index_filters_team_how_notes_and_escapes_markers() -> Result<(), Box<dyn Error>> {
    let ws = setup_workspace()?;
    let secret = synthetic_secret();
    seed_index_filter_notes(&ws, &secret)?;
    let out = run_ws(&ws, "agents-index", &["--format", "json"])?;
    assert_eq!(out.status.code(), Some(0));
    let json: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(json["scope"], "team_only");
    assert_eq!(
        (
            json["note_count"].as_u64(),
            json["excluded_secret_count"].as_u64(),
            json["excluded_personal_count"].as_u64()
        ),
        (Some(2), Some(1), Some(1))
    );
    let block = json["block"].as_str().ok_or("missing block")?;
    for want in [
        "how-alpha",
        "cut a release",
        "how-beta",
        "web_page: https://example.org/runbook",
    ] {
        assert!(block.contains(want), "missing {want}");
    }
    for skip in [
        "priv-how",
        "team-why",
        "team-restricted",
        "team-secret",
        "team-pii",
        "alice@example.com",
        "team-over",
        secret.as_str(),
    ] {
        assert!(!block.contains(skip), "unexpected {skip}");
    }
    assert_eq!(block.matches(INDEX_END_MARKER).count(), 1);
    assert!(!ws.repo.join("AGENTS.md").exists());
    Ok(())
}

#[test]
fn agents_index_caps_at_ten_is_idempotent_and_removes_stale_block() -> Result<(), Box<dyn Error>> {
    let ws = setup_workspace()?;
    let (repo_notes, agents_md) = (ws.repo.join(".passdown/notes"), ws.repo.join("AGENTS.md"));
    assert_eq!(
        run_ws(&ws, "agents-index", &["--check"])?.status.code(),
        Some(0)
    );
    assert_eq!(
        run_ws(&ws, "agents-index", &["--write"])?.status.code(),
        Some(0)
    );
    assert!(!agents_md.exists());

    for i in 0..12 {
        put_note(
            &repo_notes,
            &code_note(
                &format!("how-{i:02}"),
                Label::How,
                "alice",
                Sharing::Team,
                Status::Active,
                &format!("Summary {i}"),
            )?,
        )?;
    }
    assert_eq!(
        run_ws(&ws, "agents-index", &["--check"])?.status.code(),
        Some(1)
    );

    write_file(
        &agents_md,
        &format!("# Top\r\n{INDEX_START_MARKER}\nstale\n{INDEX_END_MARKER}\r\n# Bottom\r\n"),
    )?;
    let w1 = run_ws(&ws, "agents-index", &["--write", "--format", "json"])?;
    let j1: Value = serde_json::from_slice(&w1.stdout)?;
    assert_eq!(
        (
            j1["status"].as_str(),
            j1["shown_count"].as_u64(),
            j1["omitted_count"].as_u64()
        ),
        (Some("updated"), Some(10), Some(2))
    );
    let c1 = fs::read_to_string(&agents_md)?;
    assert!(c1.starts_with("# Top\r\n") && c1.ends_with("\r\n# Bottom\r\n"));
    assert!(
        c1.contains("+ 2 more; run `passdown search`")
            && c1.contains("how-09")
            && !c1.contains("how-10")
    );

    let w2 = run_ws(&ws, "agents-index", &["--write", "--format", "json"])?;
    assert_eq!(
        serde_json::from_slice::<Value>(&w2.stdout)?["status"],
        "unchanged"
    );
    assert_eq!(fs::read_to_string(&agents_md)?, c1);
    assert_eq!(
        run_ws(&ws, "agents-index", &["--check"])?.status.code(),
        Some(0)
    );

    fs::remove_dir_all(&repo_notes)?;
    assert_eq!(
        run_ws(&ws, "agents-index", &["--check"])?.status.code(),
        Some(1)
    );
    let rem = run_ws(&ws, "agents-index", &["--write", "--format", "json"])?;
    assert_eq!(
        serde_json::from_slice::<Value>(&rem.stdout)?["status"],
        "removed"
    );
    assert_eq!(fs::read_to_string(&agents_md)?, "# Top\r\n# Bottom\r\n");
    assert_eq!(
        run_ws(&ws, "agents-index", &["--check"])?.status.code(),
        Some(0)
    );
    Ok(())
}

#[test]
fn agents_index_fails_closed_on_bad_markers_corrupt_notes_symlinks_and_usage(
) -> Result<(), Box<dyn Error>> {
    let ws = setup_workspace()?;
    let agents_md = ws.repo.join("AGENTS.md");
    put_note(
        &ws.repo.join(".passdown/notes"),
        &code_note(
            "how-one",
            Label::How,
            "alice",
            Sharing::Team,
            Status::Active,
            "One step",
        )?,
    )?;

    for bad in [
        format!("# H\n{INDEX_START_MARKER}\nno end"),
        format!("# H\n{INDEX_END_MARKER}\nno start"),
        format!("{INDEX_END_MARKER}\n{INDEX_START_MARKER}\n"),
        format!("{INDEX_START_MARKER}\n{INDEX_START_MARKER}\n{INDEX_END_MARKER}\n"),
    ] {
        write_file(&agents_md, &bad)?;
        assert_eq!(
            run_ws(&ws, "agents-index", &["--write"])?.status.code(),
            Some(1)
        );
        assert_eq!(
            run_ws(&ws, "agents-index", &["--check"])?.status.code(),
            Some(1)
        );
        assert_eq!(fs::read_to_string(&agents_md)?, bad);
    }

    write_file(&agents_md, "# Valid\n")?;
    let corrupt_ext = ws.ext.join("notes/bad.md");
    write_file(&corrupt_ext, "broken external note")?;
    assert_eq!(
        run_ws(&ws, "agents-index", &["--write"])?.status.code(),
        Some(1)
    );
    assert_eq!(fs::read_to_string(&agents_md)?, "# Valid\n");
    fs::remove_file(&corrupt_ext)?;

    #[cfg(unix)]
    {
        fs::remove_file(&agents_md)?;
        let victim = ws.tmp.path().join("victim.md");
        write_file(&victim, "KEEP")?;
        std::os::unix::fs::symlink(&victim, &agents_md)?;
        assert_eq!(
            run_ws(&ws, "agents-index", &["--write"])?.status.code(),
            Some(1)
        );
        assert_eq!(fs::read_to_string(&victim)?, "KEEP");
        fs::remove_file(&agents_md)?;

        let sym_ext = ws.tmp.path().join("sym-ext");
        std::os::unix::fs::symlink(&ws.ext, &sym_ext)?;
        for suffix in ["", "/", "/."] {
            let arg = format!("{}{suffix}", pstr(&sym_ext)?);
            assert_eq!(
                run_ws(&ws, "agents-index", &["--external-repo", &arg])?
                    .status
                    .code(),
                Some(1),
                "expected rejection for {arg}"
            );
            assert_eq!(
                run_ws(
                    &ws,
                    "handover",
                    &["--from", "alice", "--to", "bob", "--external-repo", &arg]
                )?
                .status
                .code(),
                Some(1),
                "expected handover rejection for {arg}"
            );
        }
    }

    assert_eq!(run_cli(&["help", "handover"])?.status.code(), Some(0));
    assert_eq!(run_cli(&["help", "agents-index"])?.status.code(), Some(0));
    assert_eq!(
        run_cli(&["agents-index", "--write", "--check"])?
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        run_cli(&["handover", "--from", "alice", "--to", "alice"])?
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        run_cli(&["handover", "--from", "alice", "--to", "bob", "--archive"])?
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        run_cli(&["handover", "--from", "alice"])?.status.code(),
        Some(2)
    );
    Ok(())
}

fn assert_no_handover_temp_files(dirs: &[&Path]) -> Result<(), Box<dyn Error>> {
    for dir in dirs {
        if !dir.is_dir() {
            continue;
        }
        for entry in fs::read_dir(dir)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            assert!(!name.contains(".handover.tmp."), "leaked temp file {name}");
        }
    }
    Ok(())
}

fn assert_external_notes_replaced_aborts(
    ws: &Workspace,
    p_a: &Path,
    r_a: &Path,
    e_a: &Path,
    digest: &str,
) -> Result<(), Box<dyn Error>> {
    let ext_notes = ws.ext.join("notes");
    let backup_notes = ws.ext.join("notes.backup");
    fs::rename(&ext_notes, &backup_notes)?;
    fs::write(&ext_notes, "not-a-directory")?;
    let out_res = run_ws(
        ws,
        "handover",
        &["--from", "alice", "--to", "carol", "--confirm", digest],
    );
    let _ = fs::remove_file(&ext_notes);
    fs::rename(&backup_notes, &ext_notes)?;
    let out = out_res?;
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(load_note_from_path(p_a)?.header.owner, "alice");
    assert_eq!(load_note_from_path(r_a)?.header.owner, "alice");
    assert_eq!(load_note_from_path(e_a)?.header.owner, "alice");
    assert_no_handover_temp_files(&[
        &ws.paths.notes_dir,
        &ws.repo.join(".passdown/notes"),
        &ext_notes,
    ])?;
    Ok(())
}

#[test]
fn handover_aborts_atomically_when_external_notes_replaced_before_apply(
) -> Result<(), Box<dyn Error>> {
    let ws = setup_workspace()?;
    let paths = seed_three_layers(&ws)?;
    let (p_a, r_a, e_a) = (&paths[0], &paths[4], &paths[5]);
    let (_, digest) = preview_json(&ws, &["--from", "alice", "--to", "carol"])?;
    assert_external_notes_replaced_aborts(&ws, p_a, r_a, e_a, &digest)
}

#[cfg(unix)]
#[test]
fn handover_aborts_atomically_when_external_staging_fails() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;
    let ws = setup_workspace()?;
    let paths = seed_three_layers(&ws)?;
    let (p_a, r_a, e_a) = (&paths[0], &paths[4], &paths[5]);
    let (_, digest) = preview_json(&ws, &["--from", "alice", "--to", "carol"])?;
    let ext_notes = ws.ext.join("notes");
    let orig_mode = fs::metadata(&ext_notes)?.permissions();
    fs::set_permissions(&ext_notes, fs::Permissions::from_mode(0o555))?;
    let probe_path = ext_notes.join(".ro_probe");
    let root_bypass = fs::write(&probe_path, b"").is_ok();
    if root_bypass {
        let _ = fs::remove_file(&probe_path);
        fs::set_permissions(&ext_notes, orig_mode)?;
        return assert_external_notes_replaced_aborts(&ws, p_a, r_a, e_a, &digest);
    }
    let out_res = run_ws(
        &ws,
        "handover",
        &["--from", "alice", "--to", "carol", "--confirm", &digest],
    );
    fs::set_permissions(&ext_notes, orig_mode)?;
    let out = out_res?;
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(load_note_from_path(p_a)?.header.owner, "alice");
    assert_eq!(load_note_from_path(r_a)?.header.owner, "alice");
    assert_eq!(load_note_from_path(e_a)?.header.owner, "alice");
    assert_no_handover_temp_files(&[
        &ws.paths.notes_dir,
        &ws.repo.join(".passdown/notes"),
        &ext_notes,
    ])?;
    Ok(())
}

#[test]
fn agents_index_preserves_trailing_crlf_when_removing_eof_block() -> Result<(), Box<dyn Error>> {
    let ws = setup_workspace()?;
    let repo_notes = ws.repo.join(".passdown/notes");
    let agents_md = ws.repo.join("AGENTS.md");
    write_file(&agents_md, "# Top\r\n")?;
    let note_path = put_note(
        &repo_notes,
        &code_note(
            "how-crlf",
            Label::How,
            "alice",
            Sharing::Team,
            Status::Active,
            "One step",
        )?,
    )?;
    assert_eq!(
        run_ws(&ws, "agents-index", &["--write"])?.status.code(),
        Some(0)
    );
    assert!(fs::read_to_string(&agents_md)?.starts_with("# Top\r\n\r\n<!--"));
    fs::remove_file(&note_path)?;
    assert_eq!(
        run_ws(&ws, "agents-index", &["--write"])?.status.code(),
        Some(0)
    );
    assert_eq!(fs::read_to_string(&agents_md)?, "# Top\r\n");
    Ok(())
}

#[test]
fn agents_index_eof_separator_stripping_covers_lf_crlf_and_mixed() -> Result<(), Box<dyn Error>> {
    let ws = setup_workspace()?;
    let repo_notes = ws.repo.join(".passdown/notes");
    let agents_md = ws.repo.join("AGENTS.md");
    let cases = [
        ("", ""),
        ("# Top", "# Top\n"),
        ("# Top\n", "# Top\n"),
        ("# Top\r\n", "# Top\r\n"),
        ("# Top\n\n", "# Top\n"),
        ("# Top\r\n\r\n", "# Top\r\n"),
        ("# Top\r\n\n", "# Top\r\n"),
        ("# Top\n\r\n", "# Top\n"),
        ("# Top\n\n\n", "# Top\n\n"),
        ("# Top\r\n\r\n\r\n", "# Top\r\n\r\n"),
    ];
    for (idx, (initial, expected_after_remove)) in cases.iter().enumerate() {
        write_file(&agents_md, initial)?;
        let note_path = put_note(
            &repo_notes,
            &code_note(
                &format!("how-eof-{idx}"),
                Label::How,
                "alice",
                Sharing::Team,
                Status::Active,
                "One step",
            )?,
        )?;
        assert_eq!(
            run_ws(&ws, "agents-index", &["--write"])?.status.code(),
            Some(0),
            "write failed for case {idx}: {initial:?}"
        );
        let written = fs::read_to_string(&agents_md)?;
        if !matches!(*initial, "# Top\n\n\n" | "# Top\r\n\r\n\r\n") {
            assert!(
                !written.contains("\n\n\n") && !written.contains("\r\n\r\n\r\n"),
                "unexpected extra blank line for case {idx}: {written:?}"
            );
        }
        if matches!(*initial, "# Top\r\n\n" | "# Top\n\r\n") {
            assert!(
                written.starts_with(&format!("{initial}{INDEX_START_MARKER}")),
                "case {idx} added extra separator: {written:?}"
            );
        }
        fs::remove_file(&note_path)?;
        assert_eq!(
            run_ws(&ws, "agents-index", &["--write"])?.status.code(),
            Some(0),
            "remove failed for case {idx}: {initial:?}"
        );
        assert_eq!(
            fs::read_to_string(&agents_md)?,
            *expected_after_remove,
            "case {idx} initial={initial:?}"
        );
    }
    Ok(())
}

fn cmd_how_note(id: &str, exp: Option<&str>, body: &str) -> Result<Note, Box<dyn Error>> {
    Ok(Note {
        header: NoteHeader {
            id: NoteId::parse(id)?,
            label: Label::How,
            evidence: Evidence::Measured,
            owner: "alice".to_owned(),
            author: "agent".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Team,
            created: today()?,
            last_worked_on: Some(today()?),
            expires: exp.map(str::parse).transpose()?,
            links: Vec::new(),
            trigger_phrases: vec![id.to_owned()],
            not_read: Vec::new(),
            pinned_to: vec![PinTarget {
                kind: PinKind::Command,
                value: "cargo test".to_owned(),
            }],
            sources: vec![Source {
                kind: SourceKind::Command,
                location: "cargo test".to_owned(),
                version: None,
                file_sha256: None,
                quotes: Vec::new(),
                section: None,
                command_claim: None,
                symbol: None,
            }],
        },
        body: body.to_owned(),
    })
}

#[test]
fn agents_index_on_drops_expired_and_stale_how_notes_to_pointers_only() -> Result<(), Box<dyn Error>>
{
    let ws = setup_workspace()?;
    let repo_notes = ws.repo.join(".passdown/notes");
    let doc_text = "# Guide\n\n## Setup\nRun setup once.\n\n## Notes\nInitial note.\n";
    let doc_path = ws.repo.join("docs/guide.md");
    write_file(&doc_path, doc_text)?;
    let sections = passdown::section::split_sections("docs/guide.md", doc_text);
    let setup_sec = sections
        .iter()
        .find(|s| s.heading.as_deref() == Some("Setup"))
        .ok_or("missing Setup section")?;

    let team_how = |id: &str, body: &str| {
        code_note(id, Label::How, "alice", Sharing::Team, Status::Active, body)
    };
    put_note(&repo_notes, &team_how("how-valid", "VALID_BODY_MARKER")?)?;

    let mut expired = team_how("how-expired", "EXPIRED_BODY_MARKER")?;
    expired.header.expires = Some("2026-12-25".parse()?);
    put_note(&repo_notes, &expired)?;

    let mut stale = team_how("how-stale", "STALE_BODY_MARKER")?;
    stale.header.sources[0].quotes = vec!["missing_quote_after_change".to_owned()];
    put_note(&repo_notes, &stale)?;

    let mut section_intact = team_how("how-changed", "CHANGED_FILE_BODY_MARKER")?;
    section_intact.header.sources = vec![Source {
        kind: SourceKind::Code,
        location: "docs/guide.md".to_owned(),
        version: None,
        file_sha256: Some(sha256_normalized(doc_text)),
        quotes: vec!["Run setup once.".to_owned()],
        section: Some(passdown::note::SectionRef {
            heading: Some("Setup".to_owned()),
            sha256: setup_sec.sha256.clone(),
        }),
        command_claim: None,
        symbol: None,
    }];
    put_note(&repo_notes, &section_intact)?;
    write_file(
        &doc_path,
        "# Guide\n\n## Setup\nRun setup once.\n\n## Notes\nEdited later.\n",
    )?;
    put_note(
        &repo_notes,
        &cmd_how_note("how-cmd-ok", Some("2027-01-15"), "CMD_OK_BODY")?,
    )?;
    put_note(
        &repo_notes,
        &cmd_how_note("how-cmd-exp", Some("2026-12-25"), "CMD_EXP_BODY")?,
    )?;

    let outcome = run_agents_index_on(
        &AgentsIndexRequest {
            repo_root: &ws.repo,
            configured_external_dir: None,
            external_repo_arg: None,
            mode: AgentsIndexMode::Preview,
        },
        today()?,
    )?;
    let AgentsIndexOutcome::Ok(report) = outcome else {
        return Err(format!("unexpected outcome: {outcome:?}").into());
    };
    let block = report.block.ok_or("missing block")?;

    assert!(block.contains("VALID_BODY_MARKER"), "{block}");
    assert!(block.contains("CMD_OK_BODY"), "{block}");
    for (id, forbidden) in [
        ("how-expired", "EXPIRED_BODY_MARKER"),
        ("how-stale", "STALE_BODY_MARKER"),
        ("how-changed", "CHANGED_FILE_BODY_MARKER"),
        ("how-cmd-exp", "CMD_EXP_BODY"),
    ] {
        assert!(
            block.contains(&format!("run `passdown show {id}`")),
            "missing pointer for {id}: {block}"
        );
        assert!(!block.contains(forbidden), "leaked {forbidden}: {block}");
    }
    Ok(())
}

#[test]
fn handover_corrupt_file_error_omits_absolute_path() -> Result<(), Box<dyn Error>> {
    let ws = setup_workspace()?;
    let huge = ws.repo.join(".passdown/notes/huge-note.md");
    write_file(&huge, &"x".repeat(passdown::note::MAX_NOTE_BYTES + 1))?;

    let out = run_ws(
        &ws,
        "handover",
        &["--from", "alice", "--to", "bob", "--format", "json"],
    )?;
    assert_eq!(out.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&out.stdout)?;
    let corrupt = report["corrupt_files"]
        .as_array()
        .ok_or("missing corrupt_files")?;
    assert_eq!(corrupt.len(), 1);
    let err = corrupt[0]["error"].as_str().ok_or("missing error string")?;
    assert!(err.contains("huge-note.md"), "missing filename: {err}");
    assert!(
        !err.contains(pstr(ws.tmp.path())?),
        "leaked absolute path: {err}"
    );
    Ok(())
}

#[test]
fn agents_index_write_then_check_converges_for_note_citing_agents_md() -> Result<(), Box<dyn Error>>
{
    let ws = setup_workspace()?;
    let agents_md = ws.repo.join("AGENTS.md");
    let agents_text = "# Repo Agents\n\nRun checks before pushing.\n";
    write_file(&agents_md, agents_text)?;

    let mut self_citing = code_note(
        "how-agents",
        Label::How,
        "alice",
        Sharing::Team,
        Status::Active,
        "SELF_AGENTS_BODY",
    )?;
    self_citing.header.sources = vec![Source {
        kind: SourceKind::Code,
        location: "AGENTS.md".to_owned(),
        version: None,
        file_sha256: Some(sha256_normalized(agents_text)),
        quotes: vec!["Run checks before pushing.".to_owned()],
        section: None,
        command_claim: None,
        symbol: None,
    }];
    put_note(&ws.repo.join(".passdown/notes"), &self_citing)?;

    let write_res = run_agents_index_on(
        &AgentsIndexRequest {
            repo_root: &ws.repo,
            configured_external_dir: None,
            external_repo_arg: None,
            mode: AgentsIndexMode::Write,
        },
        today()?,
    )?;
    assert!(matches!(write_res, AgentsIndexOutcome::Ok(_)));
    let written = fs::read_to_string(&agents_md)?;
    assert!(
        written.contains("run `passdown show how-agents`"),
        "{written}"
    );
    assert!(!written.contains("SELF_AGENTS_BODY"), "{written}");

    let check_res = run_agents_index_on(
        &AgentsIndexRequest {
            repo_root: &ws.repo,
            configured_external_dir: None,
            external_repo_arg: None,
            mode: AgentsIndexMode::Check,
        },
        today()?,
    )?;
    assert!(matches!(check_res, AgentsIndexOutcome::Ok(_)));
    Ok(())
}
