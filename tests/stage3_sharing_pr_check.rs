#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::{path_str, run_cli_with_stdin as run_cli, snapshot_tree, write_file};
use serde_json::{json, Value};

use passdown::note::{
    load_note_from_path, parse_note, serialize_note, CalendarDate, Evidence, Label, Note,
    NoteHeader, NoteId, PinKind, PinTarget, Sharing, Source, SourceKind, Status,
    DIRECT_OPEN_BANNER,
};
use passdown::pr_check::{parse_unified_diff, validate_changed_path};
use passdown::project::{
    init_project, load_project, load_project_config, save_project_config, ProjectConfig,
    ProjectPaths,
};
use passdown::section::sha256_normalized;
use passdown::share::{
    compute_share_digest, digests_equal_ct, prepare_share, ShareError, ShareRequest,
};
use passdown::store::{extra_notes_dirs, NoteStore};

const TODAY: &str = "2026-12-26";

fn today_date() -> Result<CalendarDate, Box<dyn Error>> {
    Ok(TODAY.parse()?)
}

fn make_git_repo(root: &Path, branch: &str) -> Result<(), Box<dyn Error>> {
    common::make_git_repo(
        root,
        branch,
        Some("https://github.com/example/stage3-repo.git"),
    )
}

fn build_code_note(
    id: &str,
    rel_file: &str,
    content: &str,
    quote: &str,
    sharing: Sharing,
    status: Status,
    body: &str,
) -> Result<Note, Box<dyn Error>> {
    let created = today_date()?;
    Ok(Note {
        header: NoteHeader {
            id: NoteId::parse(id)?,
            label: Label::Why,
            evidence: Evidence::Measured,
            owner: "team-a".to_owned(),
            author: "agent".to_owned(),
            status,
            status_reason: None,
            sharing,
            created,
            last_worked_on: None,
            expires: None,
            links: Vec::new(),
            trigger_phrases: Vec::new(),
            not_read: Vec::new(),
            pinned_to: vec![PinTarget {
                kind: PinKind::File,
                value: rel_file.to_owned(),
            }],
            sources: vec![Source {
                kind: SourceKind::Code,
                location: rel_file.to_owned(),
                version: None,
                file_sha256: Some(sha256_normalized(content)),
                quotes: if status == Status::Withdrawn {
                    Vec::new()
                } else {
                    vec![quote.to_owned()]
                },
                section: None,
                command_claim: None,
                symbol: None,
            }],
        },
        body: if status == Status::Withdrawn {
            String::new()
        } else {
            body.to_owned()
        },
    })
}

fn build_external_note(
    id: &str,
    url: &str,
    quote: &str,
    sharing: Sharing,
    status: Status,
    body: &str,
) -> Result<Note, Box<dyn Error>> {
    let created = today_date()?;
    Ok(Note {
        header: NoteHeader {
            id: NoteId::parse(id)?,
            label: Label::Why,
            evidence: Evidence::Reported,
            owner: "team-docs".to_owned(),
            author: "agent".to_owned(),
            status,
            status_reason: None,
            sharing,
            created,
            last_worked_on: None,
            expires: None,
            links: Vec::new(),
            trigger_phrases: Vec::new(),
            not_read: Vec::new(),
            pinned_to: vec![PinTarget {
                kind: PinKind::WebPage,
                value: url.to_owned(),
            }],
            sources: vec![Source {
                kind: SourceKind::External,
                location: url.to_owned(),
                version: Some("v1".to_owned()),
                file_sha256: None,
                quotes: if status == Status::Withdrawn {
                    Vec::new()
                } else {
                    vec![quote.to_owned()]
                },
                section: None,
                command_claim: None,
                symbol: None,
            }],
        },
        body: if status == Status::Withdrawn {
            String::new()
        } else {
            body.to_owned()
        },
    })
}

fn build_command_how_note(id: &str, cmd: &str, body: &str) -> Result<Note, Box<dyn Error>> {
    let created = today_date()?;
    Ok(Note {
        header: NoteHeader {
            id: NoteId::parse(id)?,
            label: Label::How,
            evidence: Evidence::Measured,
            owner: "team-ops".to_owned(),
            author: "agent".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Private,
            created,
            last_worked_on: Some(created),
            expires: Some("2027-01-15".parse()?),
            links: Vec::new(),
            trigger_phrases: vec!["run checks".to_owned()],
            not_read: Vec::new(),
            pinned_to: vec![PinTarget {
                kind: PinKind::Command,
                value: cmd.to_owned(),
            }],
            sources: vec![Source {
                kind: SourceKind::Command,
                location: cmd.to_owned(),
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

fn write_note_file(notes_dir: &Path, note: &Note) -> Result<PathBuf, Box<dyn Error>> {
    let path = notes_dir.join(format!("{}.md", note.header.id.as_str()));
    write_file(&path, &serialize_note(note)?)?;
    Ok(path)
}

fn runtime_fake_secret() -> String {
    [
        "sk",
        "-",
        "ant",
        "-",
        "api03",
        "-",
        "ABCDEFGHIJ0123456789xyz",
    ]
    .concat()
}

fn runtime_fake_email() -> String {
    ["alice", "@", "corp-internal", ".test"].concat()
}

fn extract_digest(stdout: &str) -> Result<String, Box<dyn Error>> {
    stdout
        .lines()
        .find_map(|line| line.strip_prefix("Digest: "))
        .map(str::to_owned)
        .ok_or_else(|| format!("missing Digest line in output:\n{stdout}").into())
}

struct LayeredFixture {
    _tmp: tempfile::TempDir,
    repo: PathBuf,
    data: PathBuf,
    ext_repo: PathBuf,
    paths: ProjectPaths,
}

fn write_code_notes(
    dir: &Path,
    src_text: &str,
    specs: &[(&str, Sharing, Status, &str)],
) -> Result<(), Box<dyn Error>> {
    for &(id, sharing, status, body) in specs {
        write_note_file(
            dir,
            &build_code_note(
                id,
                "src/retry.rs",
                src_text,
                "pub fn retry()",
                sharing,
                status,
                body,
            )?,
        )?;
    }
    Ok(())
}

fn seed_layered_fixture(
    repo: &Path,
    paths: &ProjectPaths,
    ext_repo: &Path,
    src_text: &str,
) -> Result<(PathBuf, PathBuf), Box<dyn Error>> {
    let mut cfg = load_project_config(paths)?.ok_or("missing config")?;
    cfg.external_notes_dir = Some(path_str(ext_repo)?.to_owned());
    save_project_config(paths, &cfg)?;

    let shared_dir = repo.join(".passdown/notes");
    let ext_dir = ext_repo.join("notes");

    write_code_notes(
        &paths.notes_dir,
        src_text,
        &[
            (
                "wd-shared-wins",
                Sharing::Private,
                Status::Active,
                "secret-private-revival-attempt",
            ),
            (
                "wd-ext-wins",
                Sharing::Private,
                Status::Wrong,
                "local-wrong-body",
            ),
            (
                "wrong-local-wins",
                Sharing::Private,
                Status::Wrong,
                "bad-local-body",
            ),
            (
                "tie-private-first",
                Sharing::Private,
                Status::Active,
                "private-copy-body",
            ),
        ],
    )?;
    write_code_notes(
        &shared_dir,
        src_text,
        &[
            ("wd-shared-wins", Sharing::Team, Status::Withdrawn, ""),
            (
                "wd-ext-wins",
                Sharing::Team,
                Status::Active,
                "shared-active-body",
            ),
            (
                "wrong-local-wins",
                Sharing::Team,
                Status::Active,
                "shared-wrong-answer-must-hide",
            ),
            (
                "shared-only-ok",
                Sharing::Team,
                Status::Active,
                "Use exponential backoff in retry.",
            ),
            (
                "tie-private-first",
                Sharing::Team,
                Status::Active,
                "shared-copy-body",
            ),
        ],
    )?;
    write_code_notes(
        &ext_dir,
        src_text,
        &[("wd-ext-wins", Sharing::Team, Status::Withdrawn, "")],
    )?;
    write_note_file(
        &ext_dir,
        &build_external_note(
            "ext-only-ok",
            "https://docs.example.test/retry",
            "Retry policy uses jitter.",
            Sharing::Team,
            Status::Active,
            "External retry doc map.",
        )?,
    )?;
    write_file(&shared_dir.join("broken.md"), "not valid frontmatter")?;
    Ok((shared_dir, ext_dir))
}

fn seed_review_fixture(repo: &Path, notes_dir: &Path) -> Result<(), Box<dyn Error>> {
    write_file(&repo.join("src/live.rs"), "fn live() {}\n")?;
    write_file(&repo.join("src/stale.rs"), "fn moved() {}\n")?;

    let items = [
        build_code_note(
            "priv-share-me",
            "src/live.rs",
            "fn live() {}\n",
            "fn live()",
            Sharing::Private,
            Status::Active,
            "Shareable code note.",
        )?,
        build_external_note(
            "priv-ext-share",
            "https://docs.example.test/arch",
            "Arch decision quote.",
            Sharing::Private,
            Status::Active,
            "External private note stays shareable offline.",
        )?,
        build_code_note(
            "priv-dismiss-me",
            "src/live.rs",
            "fn live() {}\n",
            "fn live()",
            Sharing::Private,
            Status::Active,
            "Keep private.",
        )?,
        build_code_note(
            "restricted-skip",
            "src/live.rs",
            "fn live() {}\n",
            "fn live()",
            Sharing::Restricted,
            Status::Active,
            "Never suggest sharing.",
        )?,
        build_code_note(
            "team-already",
            "src/live.rs",
            "fn live() {}\n",
            "fn live()",
            Sharing::Team,
            Status::Active,
            "Already shared.",
        )?,
        build_code_note(
            "withdrawn-skip",
            "src/live.rs",
            "fn live() {}\n",
            "fn live()",
            Sharing::Private,
            Status::Withdrawn,
            "",
        )?,
        build_code_note(
            "wrong-attn",
            "src/live.rs",
            "fn live() {}\n",
            "fn live()",
            Sharing::Private,
            Status::Wrong,
            "Wrong note.",
        )?,
        build_code_note(
            "stale-attn",
            "src/stale.rs",
            "fn old_name() {}\n",
            "fn old_name()",
            Sharing::Private,
            Status::Active,
            "Stale note.",
        )?,
    ];
    for note in &items {
        write_note_file(notes_dir, note)?;
    }

    let mut expired = build_external_note(
        "expired-ext",
        "https://docs.example.test/old",
        "Old doc quote.",
        Sharing::Private,
        Status::Active,
        "Expired external note.",
    )?;
    expired.header.expires = Some("2026-12-25".parse()?);
    write_note_file(notes_dir, &expired)?;
    Ok(())
}

fn setup_layered_repo() -> Result<LayeredFixture, Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data, ext_repo) = (
        tmp.path().join("repo"),
        tmp.path().join("data"),
        tmp.path().join("ext-repo"),
    );
    make_git_repo(&repo, "main")?;
    let src_text = "pub fn retry() {}\n";
    write_file(&repo.join("src/retry.rs"), src_text)?;
    let paths = init_project(&repo, &data)?;
    seed_layered_fixture(&repo, &paths, &ext_repo, src_text)?;
    Ok(LayeredFixture {
        _tmp: tmp,
        repo,
        data,
        ext_repo,
        paths,
    })
}

#[test]
fn project_config_backward_compat_and_new_fields() -> Result<(), Box<dyn Error>> {
    let legacy_toml = "project_id = \"0123456789abcdef\"\nenabled = true\n";
    let parsed: ProjectConfig = toml::from_str(legacy_toml)?;
    assert_eq!(parsed.external_notes_dir, None);
    assert_eq!(parsed.dismissed_review_ids, Vec::<String>::new());

    let bad_toml = "project_id = \"0123456789abcdef\"\nenabled = true\nextra_field = 1\n";
    assert!(toml::from_str::<ProjectConfig>(bad_toml).is_err());

    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_git_repo(&repo, "main")?;
    let paths = init_project(&repo, &data)?;
    let mut cfg = load_project_config(&paths)?.ok_or("missing config")?;
    cfg.external_notes_dir = Some("/tmp/example-ext-notes".to_owned());
    cfg.dismissed_review_ids = vec!["why-old".to_owned()];
    save_project_config(&paths, &cfg)?;

    let reloaded = load_project_config(&paths)?.ok_or("missing reloaded config")?;
    assert_eq!(
        reloaded.external_notes_dir.as_deref(),
        Some("/tmp/example-ext-notes")
    );
    assert_eq!(reloaded.dismissed_review_ids, vec!["why-old".to_owned()]);
    Ok(())
}

#[test]
fn layered_store_precedence_rules() -> Result<(), Box<dyn Error>> {
    let fix = setup_layered_repo()?;
    let shared_dir = fix.repo.join(".passdown/notes");
    let store = NoteStore::new(fix.paths.notes_dir.clone(), fix.paths.state_dir.clone());
    let mut extra = extra_notes_dirs(&fix.repo, Some(path_str(&fix.ext_repo)?));
    extra.push(shared_dir.clone());

    let report = store.load_all_layered(&extra)?;
    assert_eq!(report.corrupt.len(), 1);
    assert!(report.corrupt[0]
        .file_name
        .contains(".passdown/notes/broken.md"));

    let by_id: BTreeMap<_, _> = report
        .notes
        .iter()
        .map(|n| (n.header.id.as_str(), n))
        .collect();
    assert_eq!(by_id["wd-shared-wins"].header.status, Status::Withdrawn);
    assert_eq!(by_id["wd-ext-wins"].header.status, Status::Withdrawn);
    assert_eq!(by_id["wrong-local-wins"].header.status, Status::Wrong);
    assert_eq!(by_id["tie-private-first"].body, "private-copy-body");
    assert_eq!(by_id["shared-only-ok"].header.status, Status::Active);
    assert_eq!(by_id["ext-only-ok"].header.status, Status::Active);

    let loaded_wd = store
        .load_by_id_layered(&NoteId::parse("wd-shared-wins")?, &extra)?
        .ok_or("expected withdrawn note")?;
    assert_eq!(loaded_wd.header.status, Status::Withdrawn);

    write_file(&shared_dir.join("tie-private-first.md"), "corrupt!!!")?;
    assert!(store
        .load_by_id_layered(&NoteId::parse("tie-private-first")?, &extra)
        .is_err());
    Ok(())
}

#[test]
fn layered_cli_show_hides_withdrawn_and_wrong() -> Result<(), Box<dyn Error>> {
    let fix = setup_layered_repo()?;
    let (repo, data) = (&fix.repo, &fix.data);
    let show_wd = run_cli(
        &[
            "show",
            "wd-shared-wins",
            "--repo",
            path_str(repo)?,
            "--data-dir",
            path_str(data)?,
            "--today",
            TODAY,
            "--format",
            "json",
        ],
        b"",
    )?;
    assert_eq!(
        serde_json::from_slice::<Value>(&show_wd.stdout)?["verdict"],
        json!("withdrawn")
    );

    let show_wrong = run_cli(
        &[
            "show",
            "wrong-local-wins",
            "--repo",
            path_str(repo)?,
            "--data-dir",
            path_str(data)?,
            "--today",
            TODAY,
            "--format",
            "json",
        ],
        b"",
    )?;
    let wrong_json: Value = serde_json::from_slice(&show_wrong.stdout)?;
    assert_eq!(wrong_json["verdict"], json!("marked_wrong"));
    assert_eq!(wrong_json["body"], Value::Null);
    assert!(!String::from_utf8_lossy(&show_wrong.stdout).contains("shared-wrong-answer-must-hide"));

    let show_shared = run_cli(
        &[
            "show",
            "shared-only-ok",
            "--repo",
            path_str(repo)?,
            "--data-dir",
            path_str(data)?,
            "--today",
            TODAY,
            "--format",
            "json",
        ],
        b"",
    )?;
    assert_eq!(
        serde_json::from_slice::<Value>(&show_shared.stdout)?["body"],
        json!("Use exponential backoff in retry.")
    );
    Ok(())
}

#[test]
fn layered_cli_search_status_and_hook() -> Result<(), Box<dyn Error>> {
    let fix = setup_layered_repo()?;
    let (repo, data) = (fix.repo, fix.data);
    let search_out = run_cli(
        &[
            "search",
            "retry",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
            "--today",
            TODAY,
            "--format",
            "json",
        ],
        b"",
    )?;
    let search_text = String::from_utf8(search_out.stdout)?;
    assert!(search_text.contains("shared-only-ok") && search_text.contains("ext-only-ok"));
    assert!(!search_text.contains("wd-shared-wins"));
    assert!(!search_text.contains("shared-wrong-answer-must-hide"));

    let status_out = run_cli(
        &[
            "status",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
            "--format",
            "json",
        ],
        b"",
    )?;
    let status_json: Value = serde_json::from_slice(&status_out.stdout)?;
    assert_eq!(status_json["notes"]["total"], json!(6));
    assert_eq!(status_json["notes"]["active"], json!(3));
    assert_eq!(status_json["notes"]["wrong"], json!(1));
    assert_eq!(status_json["notes"]["withdrawn"], json!(2));
    assert_eq!(status_json["corrupt_count"], json!(1));

    let hook_payload = json!({
        "hook_event_name": "PostToolUse",
        "session_id": "s-layered",
        "cwd": path_str(&repo)?,
        "tool_name": "Read",
        "tool_input": { "file_path": "src/retry.rs" },
        "tool_response": "pub fn retry() {}\n",
    });
    let hook_out = run_cli(
        &[
            "hook",
            "claude",
            "PostToolUse",
            "--data-dir",
            path_str(&data)?,
            "--today",
            TODAY,
        ],
        hook_payload.to_string().as_bytes(),
    )?;
    let hook_text = String::from_utf8(hook_out.stdout)?;
    assert!(hook_text.contains("shared-only-ok"));
    assert!(!hook_text.contains("wd-shared-wins"));
    assert!(!hook_text.contains("shared-wrong-answer-must-hide"));
    Ok(())
}

#[test]
fn review_lists_shareable_and_attention_items() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_git_repo(&repo, "main")?;
    let paths = init_project(&repo, &data)?;
    seed_review_fixture(&repo, &paths.notes_dir)?;

    let out = run_cli(
        &[
            "review",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
            "--today",
            TODAY,
            "--format",
            "json",
        ],
        b"",
    )?;
    assert!(out.status.success());
    let json_val: Value = serde_json::from_slice(&out.stdout)?;
    let shareable_ids: Vec<&str> = json_val["shareable"]
        .as_array()
        .ok_or("missing shareable")?
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    assert_eq!(
        shareable_ids,
        vec!["priv-dismiss-me", "priv-ext-share", "priv-share-me"]
    );
    let attn_ids: Vec<&str> = json_val["needs_attention"]
        .as_array()
        .ok_or("missing needs_attention")?
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    assert_eq!(attn_ids, vec!["expired-ext", "stale-attn", "wrong-attn"]);
    Ok(())
}

#[test]
fn review_dismiss_persists_and_is_idempotent() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_git_repo(&repo, "main")?;
    let paths = init_project(&repo, &data)?;
    seed_review_fixture(&repo, &paths.notes_dir)?;

    let d1 = run_cli(
        &[
            "review",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
            "--dismiss",
            "priv-dismiss-me",
            "--format",
            "json",
        ],
        b"",
    )?;
    assert_eq!(
        serde_json::from_slice::<Value>(&d1.stdout)?["already_dismissed"],
        json!(false)
    );

    let d2 = run_cli(
        &[
            "review",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
            "--dismiss",
            "priv-dismiss-me",
            "--format",
            "json",
        ],
        b"",
    )?;
    assert_eq!(
        serde_json::from_slice::<Value>(&d2.stdout)?["already_dismissed"],
        json!(true)
    );

    let plain = run_cli(
        &[
            "review",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
            "--today",
            TODAY,
            "--format",
            "plain",
        ],
        b"",
    )?;
    let plain_text = String::from_utf8(plain.stdout)?;
    assert!(plain_text.contains("priv-share-me") && plain_text.contains("priv-ext-share"));
    assert!(!plain_text.contains("priv-dismiss-me"));
    assert!(plain_text.contains("Dismissed from review: 1"));
    assert_eq!(
        load_project_config(&paths)?
            .ok_or("missing config")?
            .dismissed_review_ids,
        vec!["priv-dismiss-me".to_owned()]
    );
    Ok(())
}

#[test]
fn share_rejects_ineligible_notes() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data, ext_repo) = (
        tmp.path().join("repo"),
        tmp.path().join("data"),
        tmp.path().join("ext-repo"),
    );
    make_git_repo(&repo, "main")?;
    let src_text = "pub fn auth_mode() {}\n";
    write_file(&repo.join("src/auth.rs"), src_text)?;
    let paths = init_project(&repo, &data)?;

    let bad_notes = [
        build_code_note(
            "share-wd",
            "src/auth.rs",
            src_text,
            "pub fn auth_mode()",
            Sharing::Private,
            Status::Withdrawn,
            "",
        )?,
        build_code_note(
            "share-wrong",
            "src/auth.rs",
            src_text,
            "pub fn auth_mode()",
            Sharing::Private,
            Status::Wrong,
            "wrong",
        )?,
        build_code_note(
            "share-restricted",
            "src/auth.rs",
            src_text,
            "pub fn auth_mode()",
            Sharing::Restricted,
            Status::Active,
            "restricted",
        )?,
    ];
    for note in &bad_notes {
        write_note_file(&paths.notes_dir, note)?;
        let res = run_cli(
            &[
                "share",
                note.header.id.as_str(),
                "--repo",
                path_str(&repo)?,
                "--data-dir",
                path_str(&data)?,
            ],
            b"",
        )?;
        assert!(!res.status.success());
    }

    let today = today_date()?;
    let try_share = |note: &Note, ext: Option<&Path>| {
        prepare_share(&ShareRequest {
            note,
            repo_root: &repo,
            external_repo_arg: ext,
            configured_external_dir: None,
            allow_personal: false,
            today,
            allow_expired: false,
        })
    };
    let mut sourceless = build_code_note(
        "share-nosrc",
        "src/auth.rs",
        src_text,
        "pub fn auth_mode()",
        Sharing::Private,
        Status::Active,
        "body",
    )?;
    sourceless.header.sources.clear();
    assert!(try_share(&sourceless, None).is_err());

    let mut mixed = build_code_note(
        "share-mixed",
        "src/auth.rs",
        src_text,
        "pub fn auth_mode()",
        Sharing::Private,
        Status::Active,
        "body",
    )?;
    mixed.header.sources.push(Source {
        kind: SourceKind::External,
        location: "https://docs.example.test/mix".to_owned(),
        version: None,
        file_sha256: None,
        quotes: vec!["q".to_owned()],
        section: None,
        command_claim: None,
        symbol: None,
    });
    assert!(try_share(&mixed, Some(&ext_repo)).is_err());
    Ok(())
}

#[test]
fn share_blocks_expired_unless_allow_expired() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_git_repo(&repo, "main")?;
    let src_text = "pub fn auth_mode() {}\n";
    write_file(&repo.join("src/auth.rs"), src_text)?;
    let paths = init_project(&repo, &data)?;

    let mut expired = build_code_note(
        "share-expired",
        "src/auth.rs",
        src_text,
        "pub fn auth_mode()",
        Sharing::Private,
        Status::Active,
        "Old fact.",
    )?;
    let exp_date: CalendarDate = "2026-12-25".parse()?;
    expired.header.expires = Some(exp_date);
    let today = today_date()?;

    let blocked = prepare_share(&ShareRequest {
        note: &expired,
        repo_root: &repo,
        external_repo_arg: None,
        configured_external_dir: None,
        allow_personal: false,
        today,
        allow_expired: false,
    });
    assert!(matches!(
        blocked,
        Err(ShareError::Expired { expires, .. }) if expires == exp_date
    ));

    // Boundary: expires == today is still valid to share without --allow-expired.
    let mut due_today = expired.clone();
    due_today.header.expires = Some(today);
    assert!(prepare_share(&ShareRequest {
        note: &due_today,
        repo_root: &repo,
        external_repo_arg: None,
        configured_external_dir: None,
        allow_personal: false,
        today,
        allow_expired: false,
    })
    .is_ok());

    assert!(prepare_share(&ShareRequest {
        note: &expired,
        repo_root: &repo,
        external_repo_arg: None,
        configured_external_dir: None,
        allow_personal: false,
        today,
        allow_expired: true,
    })
    .is_ok());

    // CLI path refuses expired notes by default and succeeds with --allow-expired.
    expired.header.expires = Some("2000-01-01".parse()?);
    write_note_file(&paths.notes_dir, &expired)?;
    let cli_blocked = run_share_cmd(&repo, &data, "share-expired", &[])?;
    assert_eq!(cli_blocked.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&cli_blocked.stderr).contains("--allow-expired"));
    assert!(!repo.join(".passdown/notes/share-expired.md").exists());

    let preview = run_share_cmd(&repo, &data, "share-expired", &["--allow-expired"])?;
    assert!(
        preview.status.success(),
        "{}",
        String::from_utf8_lossy(&preview.stderr)
    );
    let preview_text = String::from_utf8(preview.stdout)?;
    assert!(preview_text.contains("Warning: sharing expired note (expired on 2000-01-01)"));
    let digest = preview_text
        .lines()
        .find_map(|line| line.strip_prefix("Digest: "))
        .ok_or("missing Digest line")?;
    let committed = run_share_cmd(
        &repo,
        &data,
        "share-expired",
        &["--allow-expired", "--confirm", digest],
    )?;
    assert!(
        committed.status.success(),
        "{}",
        String::from_utf8_lossy(&committed.stderr)
    );
    assert!(repo.join(".passdown/notes/share-expired.md").exists());
    assert_share_cli_today_boundary(&repo, &data, &paths.notes_dir, &expired)
}

fn assert_share_cli_today_boundary(
    repo: &Path,
    data: &Path,
    notes_dir: &Path,
    template: &Note,
) -> Result<(), Box<dyn Error>> {
    let mut dated = template.clone();
    dated.header.id = NoteId::parse("share-expired-dated")?;
    dated.header.expires = Some("2027-01-15".parse()?);
    write_note_file(notes_dir, &dated)?;

    let ok_on_expiry = run_share_cmd(
        repo,
        data,
        "share-expired-dated",
        &["--today", "2027-01-15"],
    )?;
    assert!(
        ok_on_expiry.status.success(),
        "{}",
        String::from_utf8_lossy(&ok_on_expiry.stderr)
    );
    assert!(
        String::from_utf8_lossy(&ok_on_expiry.stdout)
            .contains("Date: 2027-01-15 (overridden via --today)"),
        "{}",
        String::from_utf8_lossy(&ok_on_expiry.stdout)
    );

    let blocked_after = run_share_cmd(
        repo,
        data,
        "share-expired-dated",
        &["--today", "2027-01-16"],
    )?;
    assert_eq!(blocked_after.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&blocked_after.stderr).contains("--allow-expired"));
    assert!(!repo.join(".passdown/notes/share-expired-dated.md").exists());
    Ok(())
}

#[test]
fn share_blocks_secrets_and_gates_pii() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_git_repo(&repo, "main")?;
    let src_text = "pub fn auth_mode() {}\n";
    write_file(&repo.join("src/auth.rs"), src_text)?;
    let paths = init_project(&repo, &data)?;

    let fake_secret = runtime_fake_secret();
    write_note_file(
        &paths.notes_dir,
        &build_code_note(
            "share-secret",
            "src/auth.rs",
            src_text,
            "pub fn auth_mode()",
            Sharing::Private,
            Status::Active,
            &format!("token = {fake_secret}"),
        )?,
    )?;
    let sec_res = run_cli(
        &[
            "share",
            "share-secret",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
            "--allow-personal",
            "--dry-run",
        ],
        b"",
    )?;
    assert!(!sec_res.status.success());
    let blocked_output = format!(
        "{}{}",
        String::from_utf8_lossy(&sec_res.stdout),
        String::from_utf8_lossy(&sec_res.stderr)
    );
    assert!(!blocked_output.contains(&fake_secret));
    assert!(!repo.join(".passdown/notes/share-secret.md").exists());

    let fake_email = runtime_fake_email();
    write_note_file(
        &paths.notes_dir,
        &build_code_note(
            "share-pii",
            "src/auth.rs",
            src_text,
            "pub fn auth_mode()",
            Sharing::Private,
            Status::Active,
            &format!("Ask {fake_email} before changing."),
        )?,
    )?;
    let pii_blocked = run_cli(
        &[
            "share",
            "share-pii",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
        ],
        b"",
    )?;
    assert!(!pii_blocked.status.success());
    assert!(!String::from_utf8_lossy(&pii_blocked.stderr).contains(&fake_email));

    let pii_allowed = run_cli(
        &[
            "share",
            "share-pii",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
            "--allow-personal",
        ],
        b"",
    )?;
    assert!(pii_allowed.status.success());
    assert!(!repo.join(".passdown/notes/share-pii.md").exists());
    Ok(())
}

fn run_share_cmd(
    repo: &Path,
    data: &Path,
    id: &str,
    extra: &[&str],
) -> Result<Output, Box<dyn Error>> {
    let mut args = vec![
        "share",
        id,
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
    ];
    if !extra
        .iter()
        .any(|arg| *arg == "--today" || arg.starts_with("--today="))
    {
        args.extend(["--today", TODAY]);
    }
    args.extend_from_slice(extra);
    run_cli(&args, b"")
}

#[test]
fn share_digest_preview_dry_run_and_code_commit() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data, ext_repo) = (
        tmp.path().join("repo"),
        tmp.path().join("data"),
        tmp.path().join("ext-repo"),
    );
    make_git_repo(&repo, "main")?;
    let src_text = "pub fn auth_mode() {}\n";
    write_file(&repo.join("src/auth.rs"), src_text)?;
    let paths = init_project(&repo, &data)?;
    let git_before = snapshot_tree(&repo.join(".git"))?;

    write_note_file(
        &paths.notes_dir,
        &build_code_note(
            "share-code-ok",
            "src/auth.rs",
            src_text,
            "pub fn auth_mode()",
            Sharing::Private,
            Status::Active,
            "Always \x1b[31mkeep\x1b[0m strict auth.",
        )?,
    )?;
    write_note_file(
        &paths.notes_dir,
        &build_command_how_note("share-cmd-ok", "cargo test", "Run unit tests first.")?,
    )?;

    let preview = run_share_cmd(&repo, &data, "share-code-ok", &[])?;
    let preview_text = String::from_utf8(preview.stdout)?;
    assert!(preview.status.success() && !preview_text.contains('\x1b'));
    assert!(preview_text.contains(DIRECT_OPEN_BANNER));
    let digest = extract_digest(&preview_text)?;
    let code_dest = repo.join(".passdown/notes/share-code-ok.md");
    assert!(!code_dest.exists());

    let bad_confirm = run_share_cmd(
        &repo,
        &data,
        "share-code-ok",
        &[
            "--confirm",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ],
    )?;
    assert!(!bad_confirm.status.success() && !code_dest.exists());
    assert!(!String::from_utf8_lossy(&bad_confirm.stderr).contains(&digest));

    let dry_run = run_share_cmd(
        &repo,
        &data,
        "share-code-ok",
        &["--confirm", &digest, "--dry-run"],
    )?;
    assert!(dry_run.status.success() && !code_dest.exists());

    let shared = run_share_cmd(&repo, &data, "share-code-ok", &["--confirm", &digest])?;
    assert!(shared.status.success());
    let written = fs::read_to_string(&code_dest)?;
    assert!(written.starts_with(DIRECT_OPEN_BANNER));
    assert_eq!(parse_note(&written)?.header.sharing, Sharing::Team);

    let cmd_preview = run_share_cmd(&repo, &data, "share-cmd-ok", &[])?;
    let cmd_digest = extract_digest(&String::from_utf8(cmd_preview.stdout)?)?;
    assert!(
        run_share_cmd(&repo, &data, "share-cmd-ok", &["--confirm", &cmd_digest])?
            .status
            .success()
    );
    assert!(repo.join(".passdown/notes/share-cmd-ok.md").exists());
    assert!(!run_share_cmd(
        &repo,
        &data,
        "share-code-ok",
        &["--external-repo", path_str(&ext_repo)?]
    )?
    .status
    .success());

    let id = NoteId::parse("share-code-ok")?;
    let d_a = compute_share_digest(&id, "alice", &code_dest, "content", None);
    let d_b = compute_share_digest(&id, "bob", &code_dest, "content", None);
    let d_rep = compute_share_digest(&id, "alice", &code_dest, "content", Some("deadbeef"));
    assert_ne!(d_a, d_b);
    assert_ne!(d_a, d_rep);
    assert!(digests_equal_ct(&d_a, &d_a));
    assert!(!digests_equal_ct(&d_a, &d_b) && !digests_equal_ct(&d_a, "short"));
    assert_eq!(snapshot_tree(&repo.join(".git"))?, git_before);
    Ok(())
}

#[test]
fn share_external_isolation_and_destination_guards() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data, ext_repo) = (
        tmp.path().join("repo"),
        tmp.path().join("data"),
        tmp.path().join("external-notes-repo"),
    );
    make_git_repo(&repo, "main")?;
    let ext_git = ext_repo.join(".git");
    fs::create_dir_all(&ext_git)?;
    write_file(&ext_git.join("HEAD"), "ref: refs/heads/main\n")?;
    write_file(
        &ext_git.join("config"),
        "[remote \"origin\"]\n\turl = https://github.com/example/external-notes-repo.git\n",
    )?;
    let paths = init_project(&repo, &data)?;
    write_note_file(
        &paths.notes_dir,
        &build_external_note(
            "share-ext-ok",
            "https://docs.example.test/runbook",
            "Runbook quote.",
            Sharing::Private,
            Status::Active,
            "External runbook summary.",
        )?,
    )?;

    assert!(!run_share_cmd(&repo, &data, "share-ext-ok", &[])?
        .status
        .success());
    let inside = repo.join("docs-inside");
    assert!(!run_share_cmd(
        &repo,
        &data,
        "share-ext-ok",
        &["--external-repo", path_str(&inside)?]
    )?
    .status
    .success());
    #[cfg(unix)]
    {
        let link_to_repo = tmp.path().join("ext-symlink");
        std::os::unix::fs::symlink(&repo, &link_to_repo)?;
        assert!(!run_share_cmd(
            &repo,
            &data,
            "share-ext-ok",
            &["--external-repo", path_str(&link_to_repo)?]
        )?
        .status
        .success());
    }

    let ext_arg = ["--external-repo", path_str(&ext_repo)?];
    let ext_preview = run_share_cmd(&repo, &data, "share-ext-ok", &ext_arg)?;
    let ext_digest = extract_digest(&String::from_utf8(ext_preview.stdout)?)?;
    let ext_dest = ext_repo.join("notes/share-ext-ok.md");
    assert!(!ext_dest.exists());

    let confirm_args = [
        "--external-repo",
        path_str(&ext_repo)?,
        "--confirm",
        &ext_digest,
    ];
    assert!(run_share_cmd(&repo, &data, "share-ext-ok", &confirm_args)?
        .status
        .success());
    assert!(ext_dest.exists() && !repo.join(".passdown/notes/share-ext-ok.md").exists());
    assert_eq!(
        load_note_from_path(&ext_dest)?.header.sharing,
        Sharing::Team
    );

    write_note_file(
        &ext_repo.join("notes"),
        &build_external_note(
            "share-ext-ok",
            "https://docs.example.test/runbook",
            "Runbook quote.",
            Sharing::Team,
            Status::Withdrawn,
            "",
        )?,
    )?;
    assert!(!run_share_cmd(&repo, &data, "share-ext-ok", &ext_arg)?
        .status
        .success());
    Ok(())
}

#[test]
fn pr_check_parser_handles_hunks_and_rejects_traversal() -> Result<(), Box<dyn Error>> {
    let diff = "\
diff --git a/src/a.rs b/src/a.rs
--- a/src/a.rs\t2026-12-26 00:00:00
+++ b/src/a.rs\t2026-12-26 00:00:01
@@ -1,1 +1,2 @@
 fn a() {}
++++ b/spoofed_in_hunk.rs
diff --git a/src/new.rs b/src/new.rs
--- /dev/null
+++ b/src/new.rs
diff --git \"a/docs/my guide.md\" \"b/docs/my guide.md\"
rename from src/old_name.rs
rename to src/new_name.rs
";
    assert_eq!(
        parse_unified_diff(diff)?,
        vec![
            "docs/my guide.md",
            "src/a.rs",
            "src/new.rs",
            "src/new_name.rs",
            "src/old_name.rs",
        ]
    );

    for bad in [
        "diff --git a/../escape.rs b/../escape.rs\n",
        "--- /etc/passwd\n+++ /dev/null\n",
        "+++ b//abs/path.rs\n",
        "diff --git a/C:/win.rs b/C:/win.rs\n",
        "+++ b/src/../../secret\n",
    ] {
        assert!(
            parse_unified_diff(bad).is_err(),
            "expected error for {bad:?}"
        );
    }
    for bad_path in ["../x", "a/../../y", "/etc/hosts", "C:/x", "a\\b", ""] {
        assert!(validate_changed_path(bad_path).is_err());
    }
    Ok(())
}

fn run_pr_check_cmd(repo: &Path, extra: &[&str], stdin: &[u8]) -> Result<Output, Box<dyn Error>> {
    let mut args = vec!["pr-check", "--repo", path_str(repo)?];
    args.extend_from_slice(extra);
    run_cli(&args, stdin)
}

fn seed_pr_check_fixture(repo: &Path, paths: &ProjectPaths) -> Result<PathBuf, Box<dyn Error>> {
    let ok_src = "pub fn ok() {}\n";
    write_file(&repo.join("src/ok.rs"), ok_src)?;
    write_file(&repo.join("src/core.rs"), "pub fn changed_now() {}\n")?;
    write_note_file(
        &paths.notes_dir,
        &build_code_note(
            "ok-note",
            "src/ok.rs",
            ok_src,
            "pub fn ok()",
            Sharing::Private,
            Status::Active,
            "Still accurate.",
        )?,
    )?;
    let mut broken = build_code_note(
        "broken-via-source",
        "src/core.rs",
        "pub fn old_core() {}\n",
        "pub fn old_core()",
        Sharing::Team,
        Status::Active,
        "Outdated core note.",
    )?;
    broken.header.pinned_to = vec![PinTarget {
        kind: PinKind::File,
        value: "src/api.rs".to_owned(),
    }];
    let shared_dir = repo.join(".passdown/notes");
    write_note_file(&shared_dir, &broken)?;
    Ok(shared_dir)
}

#[test]
fn pr_check_cli_exit_codes_warn_only_and_ci_notes_dir() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_git_repo(&repo, "main")?;
    let paths = init_project(&repo, &data)?;
    let shared_dir = seed_pr_check_fixture(&repo, &paths)?;
    let data_s = path_str(&data)?;
    let shared_s = path_str(&shared_dir)?;

    let ok_diff = b"diff --git a/src/ok.rs b/src/ok.rs\n--- a/src/ok.rs\n+++ b/src/ok.rs\n";
    let ok_res = run_pr_check_cmd(
        &repo,
        &[
            "--data-dir",
            data_s,
            "--diff",
            "-",
            "--today",
            TODAY,
            "--format",
            "json",
        ],
        ok_diff,
    )?;
    assert!(ok_res.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&ok_res.stdout)?["broken_count"],
        json!(0)
    );

    let fail_res = run_pr_check_cmd(
        &repo,
        &[
            "--data-dir",
            data_s,
            "--changed-file",
            "src/core.rs",
            "--today",
            TODAY,
            "--format",
            "json",
        ],
        b"",
    )?;
    assert_eq!(fail_res.status.code(), Some(1));
    let fail_json: Value = serde_json::from_slice(&fail_res.stdout)?;
    assert_eq!(fail_json["broken_count"], json!(1));
    assert_eq!(fail_json["notes"][0]["id"], json!("broken-via-source"));

    let warn_res = run_pr_check_cmd(
        &repo,
        &[
            "--data-dir",
            data_s,
            "--changed-file",
            "src/core.rs",
            "--today",
            TODAY,
            "--warn-only",
            "--format",
            "plain",
        ],
        b"",
    )?;
    assert!(warn_res.status.success() && String::from_utf8(warn_res.stdout)?.contains("BROKEN"));

    let ci_res = run_pr_check_cmd(
        &repo,
        &[
            "--notes-dir",
            shared_s,
            "--changed-file",
            "src/core.rs",
            "--today",
            TODAY,
            "--format",
            "json",
        ],
        b"",
    )?;
    assert_eq!(ci_res.status.code(), Some(1));

    let bad_cli = run_pr_check_cmd(
        &repo,
        &["--notes-dir", shared_s, "--changed-file", "../outside.rs"],
        b"",
    )?;
    assert!(!bad_cli.status.success());
    Ok(())
}

fn setup_hook_diag_fixture(
    repo: &Path,
    data: &Path,
    missing_bin: &Path,
) -> Result<(), Box<dyn Error>> {
    let claude_settings = repo.join(".claude/settings.json");
    let codex_hooks = repo.join(".codex/hooks.json");
    assert!(run_cli(
        &[
            "setup-hooks",
            "--agent",
            "claude",
            "--settings",
            path_str(&claude_settings)?,
            "--bin",
            path_str(missing_bin)?
        ],
        b"",
    )?
    .status
    .success());
    assert!(run_cli(
        &[
            "setup-hooks",
            "--agent",
            "codex",
            "--settings",
            path_str(&codex_hooks)?,
            "--bin",
            env!("CARGO_BIN_EXE_passdown")
        ],
        b"",
    )?
    .status
    .success());
    write_file(&repo.join(".agents/hooks.json"), "{ invalid json")?;
    let claude_hook = json!({"hook_event_name": "SessionStart", "session_id": "s-claude-only", "cwd": path_str(repo)?});
    let _ = run_cli(
        &[
            "hook",
            "claude",
            "SessionStart",
            "--data-dir",
            path_str(data)?,
            "--today",
            TODAY,
        ],
        claude_hook.to_string().as_bytes(),
    )?;
    Ok(())
}

fn run_status_cmd(repo: &Path, data: &Path, fmt: &str) -> Result<Output, Box<dyn Error>> {
    run_cli(
        &[
            "status",
            "--repo",
            path_str(repo)?,
            "--data-dir",
            path_str(data)?,
            "--format",
            fmt,
        ],
        b"",
    )
}

#[test]
fn status_hook_and_trust_diagnostics() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_git_repo(&repo, "main")?;
    let paths = init_project(&repo, &data)?;
    let missing_bin = tmp.path().join("missing dir").join("passdown-gone");
    setup_hook_diag_fixture(&repo, &data, &missing_bin)?;

    let repo_before = snapshot_tree(&repo)?;
    let st_json: Value = serde_json::from_slice(&run_status_cmd(&repo, &data, "json")?.stdout)?;
    assert_eq!(st_json["initialized"], json!(true));
    assert!(st_json.get("project_id").is_some() && st_json.get("events").is_some());
    assert_eq!(st_json["hooks"]["claude"]["installed"], json!(true));
    assert_eq!(st_json["hooks"]["claude"]["hook_seen_count"], json!(1));
    assert_eq!(
        st_json["hooks"]["claude"]["missing_binaries"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
    assert!(st_json["hooks"]["agy"]["parse_error"].is_string());
    assert_eq!(st_json["hooks"]["codex"]["installed"], json!(true));
    assert_eq!(st_json["hooks"]["codex"]["hook_seen_count"], json!(0));
    assert_eq!(
        st_json["hooks"]["codex"]["needs_trust_approval"],
        json!(true)
    );
    assert_eq!(snapshot_tree(&repo)?, repo_before);

    let warnings = st_json["warnings"]
        .as_array()
        .ok_or("missing warnings array")?;
    assert!(warnings
        .iter()
        .any(|w| w.as_str().is_some_and(|s| s.contains("/hooks"))));
    assert!(warnings
        .iter()
        .any(|w| w.as_str().is_some_and(|s| s.contains("missing binary"))));

    let codex_hook = json!({"hook_event_name": "SessionStart", "session_id": "s-codex-seen", "cwd": path_str(&repo)?});
    let _ = run_cli(
        &[
            "hook",
            "codex",
            "SessionStart",
            "--data-dir",
            path_str(&data)?,
            "--today",
            TODAY,
        ],
        codex_hook.to_string().as_bytes(),
    )?;
    let after_json: Value = serde_json::from_slice(&run_status_cmd(&repo, &data, "json")?.stdout)?;
    assert_eq!(
        after_json["hooks"]["codex"]["needs_trust_approval"],
        json!(false)
    );

    let plain_text = String::from_utf8(run_status_cmd(&repo, &data, "plain")?.stdout)?;
    assert!(plain_text.contains("Hooks:") && plain_text.contains("Missing binary:"));
    assert!(load_project(&repo, &data)?.is_some() && paths.state_dir.exists());
    Ok(())
}

fn make_linked_worktree(
    primary: &Path,
    wt: &Path,
    name: &str,
    branch: &str,
) -> Result<(), Box<dyn Error>> {
    let wt_git = primary.join(".git/worktrees").join(name);
    fs::create_dir_all(&wt_git)?;
    write_file(&wt_git.join("HEAD"), &format!("ref: refs/heads/{branch}\n"))?;
    write_file(&wt_git.join("commondir"), "../..\n")?;
    let canon = fs::canonicalize(&wt_git)?;
    fs::create_dir_all(wt)?;
    write_file(&wt.join(".git"), &format!("gitdir: {}\n", canon.display()))?;
    Ok(())
}

#[test]
fn pr_check_octal_unicode_spaces_and_binary_diffs() -> Result<(), Box<dyn Error>> {
    let diff = "\
diff --git \"a/docs/caf\\303\\251.md\" \"b/docs/caf\\303\\251.md\"
new file mode 100644
diff --git a/assets/my icon.png b/assets/my icon.png
old mode 100644
new mode 100755
diff --git a/dir a/b file.rs b/dir a/b file.rs
Binary files differ
";
    assert_eq!(
        parse_unified_diff(diff)?,
        vec!["assets/my icon.png", "dir a/b file.rs", "docs/café.md"]
    );

    let rename_diff = "\
diff --git \"a/R\\303\\251sum\\303\\251 final.md\" b/Resume final.md
similarity index 90%
rename from \"R\\303\\251sum\\303\\251 final.md\"
rename to Resume final.md
diff --git a/plan b/old.md b/plan b/new.md
similarity index 80%
rename from plan b/old.md
rename to plan b/new.md
";
    assert_eq!(
        parse_unified_diff(rename_diff)?,
        vec![
            "Resume final.md",
            "Résumé final.md",
            "plan b/new.md",
            "plan b/old.md",
        ]
    );

    for ctrl in [
        "diff --git \"a/bad\\a.rs\" \"b/bad\\a.rs\"\n",
        "diff --git \"a/bad\\b.rs\" \"b/bad\\b.rs\"\n",
        "diff --git \"a/bad\\f.rs\" \"b/bad\\f.rs\"\n",
        "diff --git \"a/bad\\v.rs\" \"b/bad\\v.rs\"\n",
        "diff --git \"a/bad\\377.rs\" \"b/bad\\377.rs\"\n",
    ] {
        assert!(
            parse_unified_diff(ctrl).is_err(),
            "expected error for {ctrl:?}"
        );
    }
    Ok(())
}

#[test]
fn pr_check_external_offline_missing_notes_dir_subdir_and_corrupt() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_git_repo(&repo, "main")?;
    write_file(&repo.join("src/ext_target.rs"), "fn ext() {}\n")?;
    let paths = init_project(&repo, &data)?;

    let mut ext_note = build_external_note(
        "ext-on-file",
        "https://docs.example.test/ext",
        "External quote.",
        Sharing::Team,
        Status::Active,
        "External doc attached to file.",
    )?;
    ext_note.header.pinned_to.push(PinTarget {
        kind: PinKind::File,
        value: "src/ext_target.rs".to_owned(),
    });
    let shared_dir = repo.join(".passdown/notes");
    write_note_file(&shared_dir, &ext_note)?;

    let ext_ok = run_pr_check_cmd(
        &repo,
        &[
            "--data-dir",
            path_str(&data)?,
            "--changed-file",
            "src/ext_target.rs",
            "--today",
            TODAY,
            "--format",
            "json",
        ],
        b"",
    )?;
    assert!(ext_ok.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&ext_ok.stdout)?["broken_count"],
        json!(0)
    );

    let missing_dir = tmp.path().join("no-such-notes");
    assert!(!run_pr_check_cmd(
        &repo,
        &[
            "--notes-dir",
            path_str(&missing_dir)?,
            "--changed-file",
            "src/ext_target.rs"
        ],
        b"",
    )?
    .status
    .success());

    // Run from a subdirectory without --repo: discovers repo root automatically.
    let sub = repo.join("src");
    let sub_out = Command::new(env!("CARGO_BIN_EXE_passdown"))
        .current_dir(&sub)
        .args([
            "pr-check",
            "--notes-dir",
            path_str(&shared_dir)?,
            "--changed-file",
            "src/ext_target.rs",
            "--today",
            TODAY,
            "--format",
            "json",
        ])
        .output()?;
    assert!(sub_out.status.success());

    // Corrupt note in shared layer fails strict mode and passes --warn-only.
    write_file(&shared_dir.join("bad-note.md"), "not valid")?;
    let corrupt_strict = run_pr_check_cmd(
        &repo,
        &[
            "--notes-dir",
            path_str(&shared_dir)?,
            "--changed-file",
            "src/ext_target.rs",
            "--today",
            TODAY,
        ],
        b"",
    )?;
    assert_eq!(corrupt_strict.status.code(), Some(1));
    let corrupt_warn = run_pr_check_cmd(
        &repo,
        &[
            "--notes-dir",
            path_str(&shared_dir)?,
            "--changed-file",
            "src/ext_target.rs",
            "--today",
            TODAY,
            "--warn-only",
        ],
        b"",
    )?;
    assert!(corrupt_warn.status.success());
    assert!(paths.state_dir.exists());
    Ok(())
}

#[test]
fn layered_store_suppresses_corrupt_id_rejects_symlinks_and_enotdir() -> Result<(), Box<dyn Error>>
{
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_git_repo(&repo, "main")?;
    let src_text = "pub fn k() {}\n";
    write_file(&repo.join("src/k.rs"), src_text)?;
    let paths = init_project(&repo, &data)?;
    write_note_file(
        &paths.notes_dir,
        &build_code_note(
            "ghost",
            "src/k.rs",
            src_text,
            "pub fn k()",
            Sharing::Private,
            Status::Active,
            "must-hide",
        )?,
    )?;

    let shared_dir = repo.join(".passdown/notes");
    write_file(&shared_dir.join("ghost.md"), "corrupt-tombstone")?;
    let store = NoteStore::new(paths.notes_dir.clone(), paths.state_dir.clone());
    let extra = extra_notes_dirs(&repo, None);
    let report = store.load_all_layered(&extra)?;
    assert!(report.notes.iter().all(|n| n.header.id.as_str() != "ghost"));
    assert_eq!(report.corrupt.len(), 1);

    // `.passdown` as a regular file (ENOTDIR) keeps private notes readable.
    fs::remove_dir_all(repo.join(".passdown"))?;
    write_file(&repo.join(".passdown"), "not a directory")?;
    let enotdir_report = store.load_all_layered(&extra)?;
    assert_eq!(enotdir_report.notes.len(), 1);
    assert_eq!(enotdir_report.corrupt.len(), 1);
    assert!(store
        .load_by_id_layered(&NoteId::parse("ghost")?, &extra)?
        .is_some());

    #[cfg(unix)]
    {
        fs::remove_file(repo.join(".passdown"))?;
        let outside = tmp.path().join("outside-notes");
        fs::create_dir_all(&outside)?;
        std::os::unix::fs::symlink(&outside, repo.join(".passdown"))?;
        let sym_report = store.load_all_layered(&extra)?;
        assert_eq!(sym_report.corrupt.len(), 1);
        assert!(store
            .load_by_id_layered(&NoteId::parse("ghost")?, &extra)
            .is_err());

        fs::remove_file(repo.join(".passdown"))?;
        fs::create_dir_all(&shared_dir)?;
        let ext_file = outside.join("sym-note.md");
        write_file(&ext_file, "x")?;
        std::os::unix::fs::symlink(&ext_file, shared_dir.join("sym-note.md"))?;
        let file_sym_report = store.load_all_layered(&extra)?;
        assert!(file_sym_report
            .corrupt
            .iter()
            .any(|c| c.file_name.contains("sym-note.md")));
        assert!(store
            .load_by_id_layered(&NoteId::parse("sym-note")?, &extra)
            .is_err());
    }
    Ok(())
}

fn show_team_verdict(repo: &Path, data: &Path, id: &str) -> Result<Value, Box<dyn Error>> {
    Ok(serde_json::from_slice(
        &run_cli(
            &[
                "show",
                id,
                "--repo",
                path_str(repo)?,
                "--data-dir",
                path_str(data)?,
                "--audience",
                "team",
                "--today",
                TODAY,
                "--format",
                "json",
            ],
            b"",
        )?
        .stdout,
    )?)
}

#[test]
fn share_overwrite_digest_and_post_share_lifecycle() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_git_repo(&repo, "main")?;
    let src_text = "pub fn api() {}\n";
    write_file(&repo.join("src/api.rs"), src_text)?;
    let paths = init_project(&repo, &data)?;

    let v1 = build_code_note(
        "lifecycle",
        "src/api.rs",
        src_text,
        "pub fn api()",
        Sharing::Private,
        Status::Active,
        "v1 body",
    )?;
    write_note_file(&paths.notes_dir, &v1)?;
    let first_digest = extract_digest(&String::from_utf8(
        run_share_cmd(&repo, &data, "lifecycle", &[])?.stdout,
    )?)?;
    assert!(
        run_share_cmd(&repo, &data, "lifecycle", &["--confirm", &first_digest])?
            .status
            .success()
    );

    let review_json: Value = serde_json::from_slice(
        &run_cli(
            &[
                "review",
                "--repo",
                path_str(&repo)?,
                "--data-dir",
                path_str(&data)?,
                "--today",
                TODAY,
                "--format",
                "json",
            ],
            b"",
        )?
        .stdout,
    )?;
    assert_eq!(review_json["shareable"].as_array().map(Vec::len), Some(0));
    assert_eq!(
        show_team_verdict(&repo, &data, "lifecycle")?["verdict"],
        json!("valid")
    );

    let v2 = build_code_note(
        "lifecycle",
        "src/api.rs",
        src_text,
        "pub fn api()",
        Sharing::Private,
        Status::Active,
        "v2 body",
    )?;
    write_note_file(&paths.notes_dir, &v2)?;
    let ov_preview = String::from_utf8(run_share_cmd(&repo, &data, "lifecycle", &[])?.stdout)?;
    assert!(ov_preview.contains("overwrite existing team note"));
    assert_ne!(extract_digest(&ov_preview)?, first_digest);

    fs::remove_file(paths.notes_dir.join("lifecycle.md"))?;
    let shared_path = repo.join(".passdown/notes/lifecycle.md");
    let shared_before = fs::read_to_string(&shared_path)?;
    assert!(run_cli(
        &[
            "wrong",
            "lifecycle",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
            "--reason",
            "stale"
        ],
        b""
    )?
    .status
    .success());
    assert_eq!(fs::read_to_string(&shared_path)?, shared_before);
    assert_eq!(
        show_team_verdict(&repo, &data, "lifecycle")?["verdict"],
        json!("marked_wrong")
    );
    assert!(run_cli(
        &[
            "withdraw",
            "lifecycle",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?
        ],
        b""
    )?
    .status
    .success());
    assert_eq!(fs::read_to_string(&shared_path)?, shared_before);
    Ok(())
}

#[test]
fn share_rejects_worktree_and_git_symlink_destination() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data, wt2) = (
        tmp.path().join("repo"),
        tmp.path().join("data"),
        tmp.path().join("wt2"),
    );
    make_git_repo(&repo, "main")?;
    make_linked_worktree(&repo, &wt2, "wt2", "feat/wt2")?;
    let src_text = "pub fn api() {}\n";
    write_file(&repo.join("src/api.rs"), src_text)?;
    let paths = init_project(&repo, &data)?;

    write_note_file(
        &paths.notes_dir,
        &build_external_note(
            "ext-wt",
            "https://docs.example.test/wt",
            "q",
            Sharing::Private,
            Status::Active,
            "ext",
        )?,
    )?;
    assert!(!run_share_cmd(
        &repo,
        &data,
        "ext-wt",
        &["--external-repo", path_str(&wt2)?]
    )?
    .status
    .success());

    #[cfg(unix)]
    {
        write_note_file(
            &paths.notes_dir,
            &build_code_note(
                "code-git-sym",
                "src/api.rs",
                src_text,
                "pub fn api()",
                Sharing::Private,
                Status::Active,
                "body",
            )?,
        )?;
        std::os::unix::fs::symlink(repo.join(".git"), repo.join(".passdown"))?;
        assert!(!run_share_cmd(&repo, &data, "code-git-sym", &[])?
            .status
            .success());
    }
    Ok(())
}

#[test]
fn status_codex_seen_survives_event_log_rotation() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_git_repo(&repo, "main")?;
    let paths = init_project(&repo, &data)?;
    assert!(run_cli(
        &[
            "setup-hooks",
            "--agent",
            "codex",
            "--settings",
            path_str(&repo.join(".codex/hooks.json"))?,
            "--bin",
            env!("CARGO_BIN_EXE_passdown"),
        ],
        b"",
    )?
    .status
    .success());

    let codex_hook = json!({"hook_event_name": "SessionStart", "session_id": "s-codex-rot", "cwd": path_str(&repo)?});
    let _ = run_cli(
        &[
            "hook",
            "codex",
            "SessionStart",
            "--data-dir",
            path_str(&data)?,
            "--today",
            TODAY,
        ],
        codex_hook.to_string().as_bytes(),
    )?;

    // Simulate 200-entry event log rollover containing only Claude events.
    let mut rotated = String::new();
    for i in 0..200 {
        rotated.push_str(&json!({"timestamp_unix": 1_800_000_000 + i, "kind": "hook_seen", "agent": "claude", "event": "SessionStart", "detail": "rolled"}).to_string());
        rotated.push('\n');
    }
    write_file(&paths.state_dir.join("events.jsonl"), &rotated)?;

    let st_json: Value = serde_json::from_slice(&run_status_cmd(&repo, &data, "json")?.stdout)?;
    assert_eq!(st_json["hooks"]["codex"]["hook_seen_count"], json!(0));
    assert!(st_json["hooks"]["codex"]["last_seen_unix"].is_u64());
    assert_eq!(
        st_json["hooks"]["codex"]["needs_trust_approval"],
        json!(false)
    );
    assert!(!st_json["warnings"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|w| w
            .as_str()
            .is_some_and(|s| s.contains("Approve them in Codex")))));
    Ok(())
}

#[test]
fn share_allows_bare_repo_worktree_under_common_dir_and_blocks_metadata(
) -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let bare = tmp.path().join("bare");
    let wt = bare.join("wt-feat");
    let wt_gitdir = bare.join("worktrees/wt-feat");
    let data = tmp.path().join("data");
    fs::create_dir_all(bare.join("objects"))?;
    fs::create_dir_all(&wt_gitdir)?;
    fs::create_dir_all(&wt)?;
    write_file(&bare.join("config"), "[core]\n\tbare = true\n")?;
    write_file(&wt_gitdir.join("HEAD"), "ref: refs/heads/feat/bare\n")?;
    write_file(&wt_gitdir.join("commondir"), "../..\n")?;
    write_file(
        &wt.join(".git"),
        &format!("gitdir: {}\n", wt_gitdir.display()),
    )?;

    let src_text = "pub fn bare_api() {}\n";
    write_file(&wt.join("src/bare.rs"), src_text)?;
    let paths = init_project(&wt, &data)?;
    write_note_file(
        &paths.notes_dir,
        &build_code_note(
            "bare-code-note",
            "src/bare.rs",
            src_text,
            "pub fn bare_api()",
            Sharing::Private,
            Status::Active,
            "Note inside bare-repo worktree.",
        )?,
    )?;

    let preview = run_share_cmd(&wt, &data, "bare-code-note", &["--dry-run"])?;
    assert!(
        preview.status.success(),
        "{}",
        String::from_utf8_lossy(&preview.stderr)
    );
    let digest = extract_digest(&String::from_utf8(preview.stdout)?)?;
    let commit = run_share_cmd(&wt, &data, "bare-code-note", &["--confirm", &digest])?;
    assert!(
        commit.status.success(),
        "{}",
        String::from_utf8_lossy(&commit.stderr)
    );
    assert!(wt.join(".passdown/notes/bare-code-note.md").is_file());

    // External notes must still be refused inside `common_dir`.
    write_note_file(
        &paths.notes_dir,
        &build_external_note(
            "bare-ext-note",
            "https://docs.example.test/bare",
            "q",
            Sharing::Private,
            Status::Active,
            "ext",
        )?,
    )?;
    assert!(!run_share_cmd(
        &wt,
        &data,
        "bare-ext-note",
        &[
            "--external-repo",
            path_str(&bare.join("ext-inside-common"))?
        ]
    )?
    .status
    .success());

    // Worktree placed inside a git metadata directory (`objects/`) stays blocked.
    let meta_wt = bare.join("objects/wt-bad");
    let meta_gitdir = bare.join("worktrees/wt-bad");
    fs::create_dir_all(&meta_gitdir)?;
    fs::create_dir_all(&meta_wt)?;
    write_file(&meta_gitdir.join("HEAD"), "ref: refs/heads/feat/bad\n")?;
    write_file(&meta_gitdir.join("commondir"), "../..\n")?;
    write_file(
        &meta_wt.join(".git"),
        &format!("gitdir: {}\n", meta_gitdir.display()),
    )?;
    write_file(&meta_wt.join("src/bare.rs"), src_text)?;
    let meta_paths = init_project(&meta_wt, &data)?;
    write_note_file(
        &meta_paths.notes_dir,
        &build_code_note(
            "meta-wt-note",
            "src/bare.rs",
            src_text,
            "pub fn bare_api()",
            Sharing::Private,
            Status::Active,
            "Should be refused.",
        )?,
    )?;
    assert!(
        !run_share_cmd(&meta_wt, &data, "meta-wt-note", &["--dry-run"])?
            .status
            .success()
    );
    Ok(())
}

#[test]
fn pr_check_ambiguous_diff_mixed_traversal_symlinks_and_repo_subdir() -> Result<(), Box<dyn Error>>
{
    // Ambiguous unquoted `diff --git` header without rename/copy lines must error.
    for bad_diff in [
        "diff --git a/plan b/old.md b/plan b/new.md\n",
        "diff --git a/plan b/old.md b/plan b/new.md\n--- a/plan b/old.md\n+++ b/plan b/new.md\n",
        "diff --git a/plan b/old.md b/plan b/new.md\nrename from plan b/old.md\n",
        "diff --git a/plan b/old.md b/plan b/new.md\n@@ -1 +1 @@\n-old\n+new\n",
    ] {
        let err = parse_unified_diff(bad_diff)
            .err()
            .ok_or("expected parse error")?;
        assert!(
            matches!(err, passdown::pr_check::PrCheckError::MalformedDiff(_)),
            "expected MalformedDiff for {bad_diff:?}, got {err:?}"
        );
    }

    // Mixed quoted/unquoted rename headers must reject traversal in either path.
    for traversal_diff in [
        "diff --git \"a/x.md\" b/../escape file.md\n",
        "diff --git \"a/../escape.md\" b/safe file.md\n",
        "diff --git a/safe.md \"b/../escape file.md\"\n",
    ] {
        let err = parse_unified_diff(traversal_diff)
            .err()
            .ok_or("expected traversal error")?;
        assert!(
            matches!(err, passdown::pr_check::PrCheckError::UnsafePath(_)),
            "expected UnsafePath for {traversal_diff:?}, got {err:?}"
        );
    }

    Ok(())
}

#[test]
fn pr_check_notes_dir_symlinks_and_repo_subdir() -> Result<(), Box<dyn Error>> {
    // Explicit `--repo <subdir>` with `--notes-dir` resolves worktree root cleanly.
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let notes_dir = tmp.path().join("notes");
    make_git_repo(&repo, "main")?;
    let src_text = "pub fn subroot() {}\n";
    write_file(&repo.join("src/subroot.rs"), src_text)?;
    fs::create_dir_all(repo.join("crates/sub"))?;
    write_note_file(
        &notes_dir,
        &build_code_note(
            "subdir-note",
            "src/subroot.rs",
            src_text,
            "pub fn subroot()",
            Sharing::Team,
            Status::Active,
            "Valid relative to repo root.",
        )?,
    )?;
    let subdir_out = run_pr_check_cmd(
        &repo.join("crates/sub"),
        &[
            "--notes-dir",
            path_str(&notes_dir)?,
            "--changed-file",
            "src/subroot.rs",
            "--today",
            TODAY,
            "--format",
            "json",
        ],
        b"",
    )?;
    assert!(
        subdir_out.status.success(),
        "{}",
        String::from_utf8_lossy(&subdir_out.stderr)
    );
    let subdir_json: Value = serde_json::from_slice(&subdir_out.stdout)?;
    assert_eq!(subdir_json["affected_count"], json!(1));
    assert_eq!(subdir_json["broken_count"], json!(0));

    // `--notes-dir` without `--data-dir` rejects symlinked directories and symlinked note files.
    #[cfg(unix)]
    {
        let sym_dir = tmp.path().join("notes-symlink");
        std::os::unix::fs::symlink(&notes_dir, &sym_dir)?;
        let sym_dir_out = run_pr_check_cmd(
            &repo,
            &[
                "--notes-dir",
                path_str(&sym_dir)?,
                "--changed-file",
                "src/subroot.rs",
                "--today",
                TODAY,
                "--format",
                "json",
            ],
            b"",
        )?;
        assert_eq!(sym_dir_out.status.code(), Some(1));
        let sym_dir_json: Value = serde_json::from_slice(&sym_dir_out.stdout)?;
        assert_eq!(sym_dir_json["corrupt_count"], json!(1));

        let real_note_dir = tmp.path().join("notes-with-file-symlink");
        fs::create_dir_all(&real_note_dir)?;
        std::os::unix::fs::symlink(
            notes_dir.join("subdir-note.md"),
            real_note_dir.join("subdir-note.md"),
        )?;
        let sym_file_out = run_pr_check_cmd(
            &repo,
            &[
                "--notes-dir",
                path_str(&real_note_dir)?,
                "--changed-file",
                "src/subroot.rs",
                "--today",
                TODAY,
                "--format",
                "json",
            ],
            b"",
        )?;
        assert_eq!(sym_file_out.status.code(), Some(1));
        let sym_file_json: Value = serde_json::from_slice(&sym_file_out.stdout)?;
        assert_eq!(sym_file_json["corrupt_count"], json!(1));
    }
    Ok(())
}

#[test]
fn pr_check_mnemonic_noprefix_combined_binary_and_truncated_hunks() -> Result<(), Box<dyn Error>> {
    // P1 #1: diff.mnemonicPrefix pairs are stripped only when distinct.
    let mnemonic_diff = "\
diff --git c/src/main.rs w/src/main.rs
--- c/src/main.rs
+++ w/src/main.rs
@@ -1,1 +1,1 @@
-old
+new
diff --git i/src/new.rs w/src/new.rs
--- /dev/null
+++ w/src/new.rs
@@ -0,0 +1,1 @@
+added
diff --git c/src/old.rs w/src/old.rs
--- c/src/old.rs
+++ /dev/null
@@ -1,1 +0,0 @@
-gone
diff --git c/a/real.rs w/a/real.rs
--- c/a/real.rs
+++ w/a/real.rs
@@ -1,1 +1,1 @@
-x
+y
diff --git c/a/old.rs w/b/new.rs
similarity index 100%
rename from a/old.rs
rename to b/new.rs
";
    assert_eq!(
        parse_unified_diff(mnemonic_diff)?,
        vec![
            "a/old.rs",
            "a/real.rs",
            "b/new.rs",
            "src/main.rs",
            "src/new.rs",
            "src/old.rs",
        ]
    );

    // P3 #12: diff.noprefix preserves real a/ and b/ directories.
    let noprefix_diff = "\
diff --git b/api.rs b/api.rs
--- b/api.rs
+++ b/api.rs
@@ -1,1 +1,1 @@
-a
+b
diff --git a/api.rs a/api.rs
--- a/api.rs
+++ a/api.rs
@@ -1,1 +1,1 @@
-a
+b
diff --git b/new.rs b/new.rs
new file mode 100644
--- /dev/null
+++ b/new.rs
@@ -0,0 +1,1 @@
+x
diff --git a/from.rs b/to.rs
similarity index 100%
rename from a/from.rs
rename to b/to.rs
Binary files b/bin.dat and b/bin.dat differ
";
    assert_eq!(
        parse_unified_diff(noprefix_diff)?,
        vec![
            "a/api.rs",
            "a/from.rs",
            "b/api.rs",
            "b/bin.dat",
            "b/new.rs",
            "b/to.rs",
        ]
    );

    // P1 #2 & P2 #5: combined diffs ignore hunk body lines and resolve binary changes.
    check_combined_binary_truncated_and_real_git_mnemonic()
}

fn check_combined_binary_truncated_and_real_git_mnemonic() -> Result<(), Box<dyn Error>> {
    let combined = "\
diff --git a/docs/old.md b/docs/new.md
rename from docs/old.md
rename to docs/new.md
diff --cc src/lib.rs
index 1111111,2222222..3333333
--- a/src/lib.rs
+++ b/src/lib.rs
@@@ -1,1 -1,1 +1,3 @@@
  ok
++--- list item
++--- ../sibling
diff --combined docs/notes.md
--- a/docs/notes.md
+++ b/docs/notes.md
@@@@ -1,1 -1,1 -1,1 +1,2 @@@@
   keep
+++--- ../escape
diff --cc img.png
Binary files differ
diff --combined icon.png
Binary files differ
Binary files a/standalone.bin and b/standalone.bin differ
Binary files a/deleted.bin and /dev/null differ
";
    assert_eq!(
        parse_unified_diff(combined)?,
        vec![
            "deleted.bin",
            "docs/new.md",
            "docs/notes.md",
            "docs/old.md",
            "icon.png",
            "img.png",
            "src/lib.rs",
            "standalone.bin",
        ]
    );

    // P3 #13: truncated hunks fail closed at EOF and before the next diff section.
    for truncated in [
        "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,5 @@\n-a\n+b\n",
        "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,5 @@\n-a\ndiff --git a/src/b.rs b/src/b.rs\n",
        "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,5 @@\n-a\ndiff --cc src/b.rs\n",
        "--- a/docs/x.md\n+++ b/docs/x.md\n@@ -1,1 +1,3 @@\n-a\n+b\n--- a/src/lib.rs\n+++ b/src/lib.rs\n",
        "diff --cc src/lib.rs\n@@@ -1,2 -1,1 +1,2 @@@\n ok\n",
    ] {
        let err = parse_unified_diff(truncated)
            .err()
            .ok_or("expected truncated hunk error")?;
        assert!(
            matches!(err, passdown::pr_check::PrCheckError::MalformedDiff(_)),
            "expected MalformedDiff for {truncated:?}, got {err:?}"
        );
    }

    // No-prefix rename containing ` w/` and combined multi-parent `--- a/` headers.
    let noprefix_w = "\
diff --git src/lib.rs docs w/lib.rs
similarity index 100%
rename from src/lib.rs
rename to docs w/lib.rs
";
    assert_eq!(
        parse_unified_diff(noprefix_w)?,
        vec!["docs w/lib.rs", "src/lib.rs"]
    );
    let combined_parents = "\
diff --cc merged.rs
--- a/left.rs
--- a/right.rs
+++ b/merged.rs
@@@ -1 -1 +1 @@@
- old1
 -old2
++new
";
    assert_eq!(
        parse_unified_diff(combined_parents)?,
        vec!["left.rs", "merged.rs", "right.rs"]
    );

    // Round-2 regressions + real git mnemonicPrefix CLI check.
    check_round2_diff_regressions()?;
    check_real_git_mnemonic_pr_check()
}

fn check_round2_diff_regressions() -> Result<(), Box<dyn Error>> {
    let noprefix_real_a_rename = "\
diff --git a/lib.rs docs w/lib.rs
similarity index 100%
rename from a/lib.rs
rename to docs w/lib.rs
";
    assert_eq!(
        parse_unified_diff(noprefix_real_a_rename)?,
        vec!["a/lib.rs", "docs w/lib.rs"]
    );
    let prefixed_copy_with_w = "\
diff --git a/src/old.rs b/src/docs w/new.rs
copy from src/old.rs
copy to src/docs w/new.rs
--- a/src/old.rs
+++ b/src/docs w/new.rs
@@ -1,1 +1,1 @@
-old
+new
";
    assert_eq!(
        parse_unified_diff(prefixed_copy_with_w)?,
        vec!["src/docs w/new.rs", "src/old.rs"]
    );
    for malformed in [
        "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,2 +1,2 @@\n-old\n+new\n",
        "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-old\n+new\n+extra\n",
        "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,2 +1,2 @@\n-old\n@@ -5,1 +5,1 @@\n-x\n+y\n",
        "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,1 @@\n-old\n+new\n@@ -5,1 +5,1 @@\n-x\n",
        "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,1 @@\n-old\n+new\n stray\n",
        "--- a/f\n+++ b/f\n@@ -1 +1\n-old\n+new\n",
        "--- a/f\n+++ b/f\n@@ -1 +1 @@\n-old\n+new\n+++ extra\n",
        "--- a/f\n+++ b/f\n@@ -1 +1 @@\n-old\n+new\n--- extra\n",
        "--- a/f\n+++ b/f\n@@ -1 +1 @@\n-old\n+new\n--- extra\n--- second\n",
        "--- a/f\n+++ b/f\n@@ -1 +1 @@\n-old\n+new\n-- \n+extra\n",
        "diff --git a/f b/f\n--- a/f\n@@ -1 +1 @@\n-old\n+new\n",
        "diff --git a/f b/f\n--- a/f\n",
        "diff --git a/f b/f\n@@ -1 +1 @@\n-old\n+new\n",
        "--- a/f\nBinary files a/x and b/x differ\n",
        "diff --git a/src b/dst\nrename from src\nrename to dst\n--- a/src\n--- a/src\n+++ b/dst\n",
        "commit 0123456789abcdef0123456789abcdef01234567\n@@ -1 +1 @@\n-old\n+new\n",
        "diff --cc f\n--- a/f\n+++ b/f\n@@@ -1 -1 +1 @@@\n- old\n -old\n++new\nBinary files differ\n",
        "--- a/f\n+++ b/f\n+++ b/g\n@@ -1 +1 @@\n-old\n+new\n",
    ] {
        let err = parse_unified_diff(malformed)
            .err()
            .ok_or("expected malformed diff error")?;
        assert!(
            matches!(err, passdown::pr_check::PrCheckError::MalformedDiff(_)),
            "expected MalformedDiff for {malformed:?}, got {err:?}"
        );
    }
    assert_eq!(
        parse_unified_diff("--- a/f\n+++ b/f\n@@ -1 +1 @@\n-old\n+new\n-- \n2.47.0\n")?,
        vec!["f"]
    );
    check_multi_commit_patch_streams()
}

fn check_multi_commit_patch_streams() -> Result<(), Box<dyn Error>> {
    let multi_patch = "\
From 0123456789abcdef0123456789abcdef01234567 Mon Sep 17 00:00:00 2001
Subject: [PATCH 1/2] first

---
 a.rs | 2 +-
diff --git a/a.rs b/a.rs
--- a/a.rs
+++ b/a.rs
@@ -1 +1 @@
-old
+new
-- 
2.47.0

From fedcba9876543210fedcba9876543210fedcba98 Mon Sep 17 00:00:00 2001
Subject: [PATCH 2/2]
 folded subject

- bullet note
---
 b.rs | 2 +-
diff --git a/b.rs b/b.rs
--- a/b.rs
+++ b/b.rs
@@ -1 +1 @@
-x
+y
-- 
2.47.0
";
    assert_eq!(parse_unified_diff(multi_patch)?, vec!["a.rs", "b.rs"]);
    let multi_log = "\
commit 0123456789abcdef0123456789abcdef01234567
Author: Test <test@example.invalid>

    first commit

diff --git a/a.rs b/a.rs
--- a/a.rs
+++ b/a.rs
@@ -1 +1 @@
-old
+new

commit fedcba9876543210fedcba9876543210fedcba98
Author: Test <test@example.invalid>

    second commit

diff --git a/b.rs b/b.rs
--- a/b.rs
+++ b/b.rs
@@ -1 +1 @@
-x
+y
";
    assert_eq!(parse_unified_diff(multi_log)?, vec!["a.rs", "b.rs"]);
    let multi_hunk_cc = "\
diff --cc f
@@@ -1 -1 +1 @@@
- old
 -old
++new
@@@ -9 -9 +9 @@@
- old
 -old
++new
";
    assert_eq!(parse_unified_diff(multi_hunk_cc)?, vec!["f"]);
    Ok(())
}

fn check_real_git_mnemonic_pr_check() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    fs::create_dir_all(&repo)?;
    let initial = "pub fn entry() {}\n";
    write_file(&repo.join("src/main.rs"), initial)?;
    for args in [
        vec!["init", "-b", "main"],
        vec!["config", "user.name", "Test"],
        vec!["config", "user.email", "test@example.invalid"],
        vec![
            "remote",
            "add",
            "origin",
            "https://github.com/example/stage3-mnemonic.git",
        ],
        vec!["add", "."],
        vec!["commit", "-m", "init"],
    ] {
        let status = Command::new("git").current_dir(&repo).args(args).status()?;
        assert!(status.success());
    }
    let paths = init_project(&repo, &data)?;
    write_note_file(
        &paths.notes_dir,
        &build_code_note(
            "mnemonic-pin",
            "src/main.rs",
            initial,
            "pub fn entry()",
            Sharing::Private,
            Status::Active,
            "Keep entry stable.",
        )?,
    )?;
    write_file(&repo.join("src/main.rs"), "pub fn entry_changed() {}\n")?;
    let diff_out = Command::new("git")
        .current_dir(&repo)
        .args(["-c", "diff.mnemonicPrefix=true", "diff"])
        .output()?;
    assert!(diff_out.status.success());
    let pr_out = run_pr_check_cmd(
        &repo,
        &[
            "--data-dir",
            path_str(&data)?,
            "--diff",
            "-",
            "--today",
            TODAY,
            "--format",
            "json",
        ],
        &diff_out.stdout,
    )?;
    assert_eq!(pr_out.status.code(), Some(1));
    let json: Value = serde_json::from_slice(&pr_out.stdout)?;
    assert_eq!(json["changed_files"], json!(["src/main.rs"]));
    assert_eq!(json["affected_count"], json!(1));
    assert_eq!(json["broken_count"], json!(1));
    Ok(())
}

fn setup_real_git_repo(
    root: &Path,
) -> Result<(PathBuf, PathBuf, ProjectPaths, String), Box<dyn Error>> {
    let (repo, data) = (root.join("repo"), root.join("data"));
    write_file(&repo.join("src/app.rs"), "pub fn app() {}\n")?;
    for args in [
        vec!["init", "-b", "main"],
        vec!["config", "user.name", "Test"],
        vec!["config", "user.email", "test@example.invalid"],
        vec!["add", "src/app.rs"],
        vec!["commit", "-m", "init"],
    ] {
        let status = Command::new("git").current_dir(&repo).args(args).status()?;
        assert!(status.success());
    }
    let paths = init_project(&repo, &data)?;
    let tree_hash = passdown::truth_check::compute_repo_tree_hash(&repo)?;
    Ok((repo, data, paths, tree_hash))
}

#[test]
fn review_and_share_surface_failed_command_claims() -> Result<(), Box<dyn Error>> {
    use std::collections::BTreeSet;

    use passdown::note::CommandClaim;
    use passdown::share::build_review_report;

    let tmp = tempfile::tempdir()?;
    let (repo, data, paths, tree_hash) = setup_real_git_repo(tmp.path())?;
    let today = today_date()?;

    let mut fail_note = build_command_how_note("cmd-fail-share", "cargo test", "Repro failure.")?;
    fail_note.header.sources[0].command_claim = Some(CommandClaim {
        exit_code: 101,
        git_tree_hash: tree_hash.clone(),
    });
    let mut pass_note = build_command_how_note("cmd-pass-share", "cargo test", "Passes.")?;
    pass_note.header.sources[0].command_claim = Some(CommandClaim {
        exit_code: 0,
        git_tree_hash: tree_hash,
    });
    let mut ext_fail_note = fail_note.clone();
    ext_fail_note.header.id = NoteId::parse("ext-cmd-fail-share")?;
    ext_fail_note.header.sources.insert(
        0,
        Source {
            kind: SourceKind::External,
            location: "https://docs.example.test/ci".to_owned(),
            version: Some("v1".to_owned()),
            file_sha256: None,
            quotes: vec!["Check exit status.".to_owned()],
            section: None,
            command_claim: None,
            symbol: None,
        },
    );

    let report = build_review_report(
        &[fail_note.clone(), pass_note.clone(), ext_fail_note],
        &[],
        &[],
        &BTreeSet::new(),
        &repo,
        today,
    );
    assert_eq!(
        report
            .shareable
            .iter()
            .map(|i| i.id.as_str())
            .collect::<Vec<_>>(),
        vec!["cmd-pass-share"]
    );
    let attn_fail = report
        .needs_attention
        .iter()
        .find(|i| i.id == "cmd-fail-share")
        .ok_or("missing cmd-fail-share in needs_attention")?;
    assert!(
        attn_fail
            .reasons
            .iter()
            .any(|r| r.contains("command failed (exit_code=101)")),
        "{:?}",
        attn_fail.reasons
    );
    let attn_ext_fail = report
        .needs_attention
        .iter()
        .find(|i| i.id == "ext-cmd-fail-share")
        .ok_or("missing ext-cmd-fail-share in needs_attention")?;
    assert!(
        attn_ext_fail
            .reasons
            .iter()
            .any(|r| r.contains("outside source cannot be checked offline"))
            && attn_ext_fail
                .reasons
                .iter()
                .any(|r| r.contains("command failed (exit_code=101)")),
        "{:?}",
        attn_ext_fail.reasons
    );

    assert_share_preview_command_warning(&repo, &data, &paths, &fail_note, &pass_note, today)
}

fn assert_share_preview_command_warning(
    repo: &Path,
    data: &Path,
    paths: &ProjectPaths,
    fail_note: &Note,
    pass_note: &Note,
    today: CalendarDate,
) -> Result<(), Box<dyn Error>> {
    let fail_plan = prepare_share(&ShareRequest {
        note: fail_note,
        repo_root: repo,
        external_repo_arg: None,
        configured_external_dir: None,
        allow_personal: false,
        today,
        allow_expired: false,
    })?;
    assert_eq!(
        fail_plan.failed_command_warnings,
        vec!["command claim recorded non-zero exit_code=101: cargo test".to_owned()]
    );
    let pass_plan = prepare_share(&ShareRequest {
        note: pass_note,
        repo_root: repo,
        external_repo_arg: None,
        configured_external_dir: None,
        allow_personal: false,
        today,
        allow_expired: false,
    })?;
    assert_eq!(pass_plan.failed_command_warnings, Vec::<String>::new());

    write_note_file(&paths.notes_dir, fail_note)?;
    let preview = run_share_cmd(repo, data, "cmd-fail-share", &[])?;
    assert!(
        preview.status.success(),
        "{}",
        String::from_utf8_lossy(&preview.stderr)
    );
    let stdout = String::from_utf8(preview.stdout)?;
    assert!(
        stdout.contains("Warning: command claim recorded non-zero exit_code=101: cargo test"),
        "{stdout}"
    );
    Ok(())
}

fn write_drifted_md_source(
    repo: &Path,
    rel: &str,
    heading: &str,
    quote: &str,
) -> Result<Source, Box<dyn Error>> {
    use passdown::note::SectionRef;
    use passdown::section::{find_section, split_sections};

    let before = format!("# {heading}\n\n{quote}\n\n# Notes\n\nbefore\n");
    let after = format!("# {heading}\n\n{quote}\n\n# Notes\n\nafter\n");
    write_file(&repo.join(rel), &after)?;
    let sha = find_section(&split_sections(rel, &before), Some(heading))
        .ok_or("missing section")?
        .sha256
        .clone();
    Ok(Source {
        kind: SourceKind::Code,
        location: rel.to_owned(),
        version: None,
        file_sha256: Some(sha256_normalized(&before)),
        quotes: vec![quote.to_owned()],
        section: Some(SectionRef {
            heading: Some(heading.to_owned()),
            sha256: sha,
        }),
        command_claim: None,
        symbol: None,
    })
}

#[test]
fn review_report_deduplicates_omits_passing_cmd_and_keeps_dismissed_failed_cmd(
) -> Result<(), Box<dyn Error>> {
    use std::collections::BTreeSet;

    use passdown::note::CommandClaim;
    use passdown::share::build_review_report;

    let tmp = tempfile::tempdir()?;
    let (repo, _, _, tree_hash) = setup_real_git_repo(tmp.path())?;
    let today = today_date()?;

    let mut dup_and_pass = build_code_note(
        "dup-and-pass",
        "docs/alpha.md",
        "placeholder",
        "Alpha rule.",
        Sharing::Private,
        Status::Active,
        "Two changed sources plus passing command.",
    )?;
    dup_and_pass.header.sources = vec![
        write_drifted_md_source(&repo, "docs/alpha.md", "Intro", "Alpha rule.")?,
        write_drifted_md_source(&repo, "docs/beta.md", "Intro", "Beta rule.")?,
        Source {
            kind: SourceKind::Command,
            location: "cargo test".to_owned(),
            version: None,
            file_sha256: None,
            quotes: Vec::new(),
            section: None,
            command_claim: Some(CommandClaim {
                exit_code: 0,
                git_tree_hash: tree_hash.clone(),
            }),
            symbol: None,
        },
    ];

    let mut dismissed_fail = build_command_how_note("dismissed-cmd-fail", "cargo test", "Fails.")?;
    dismissed_fail.header.sources[0].command_claim = Some(CommandClaim {
        exit_code: 101,
        git_tree_hash: tree_hash,
    });

    let report = build_review_report(
        &[dup_and_pass, dismissed_fail],
        &[],
        &["dismissed-cmd-fail".to_owned()],
        &BTreeSet::new(),
        &repo,
        today,
    );
    let attn_dup = report
        .needs_attention
        .iter()
        .find(|i| i.id == "dup-and-pass")
        .ok_or("missing dup-and-pass")?;
    assert_eq!(
        attn_dup
            .reasons
            .iter()
            .filter(|r| r.as_str() == "file changed since")
            .count(),
        1,
        "{:?}",
        attn_dup.reasons
    );
    assert!(
        attn_dup
            .reasons
            .iter()
            .all(|r| !r.contains("command succeeded (exit_code=0)")),
        "{:?}",
        attn_dup.reasons
    );
    let attn_fail = report
        .needs_attention
        .iter()
        .find(|i| i.id == "dismissed-cmd-fail")
        .ok_or("dismissed failed-command note must remain in needs_attention")?;
    assert!(
        attn_fail
            .reasons
            .iter()
            .any(|r| r.contains("command failed (exit_code=101)")),
        "{:?}",
        attn_fail.reasons
    );
    assert_eq!(report.dismissed_count, 0);
    Ok(())
}

#[test]
fn pr_check_external_with_failed_command_is_broken_while_passing_stays_ok(
) -> Result<(), Box<dyn Error>> {
    use passdown::note::CommandClaim;
    use passdown::pr_check::evaluate_pr_check;

    let tmp = tempfile::tempdir()?;
    let (repo, _, _, tree_hash) = setup_real_git_repo(tmp.path())?;
    let today = today_date()?;

    let make_ext_cmd = |id: &str, exit_code: i32| -> Result<Note, Box<dyn Error>> {
        let mut note = build_external_note(
            id,
            "https://docs.example.test/ci",
            "Check exit status.",
            Sharing::Private,
            Status::Active,
            "External plus command claim.",
        )?;
        note.header.pinned_to = vec![PinTarget {
            kind: PinKind::File,
            value: "src/app.rs".to_owned(),
        }];
        note.header.sources.push(Source {
            kind: SourceKind::Command,
            location: "cargo test".to_owned(),
            version: None,
            file_sha256: None,
            quotes: Vec::new(),
            section: None,
            command_claim: Some(CommandClaim {
                exit_code,
                git_tree_hash: tree_hash.clone(),
            }),
            symbol: None,
        });
        Ok(note)
    };

    let failing = make_ext_cmd("ext-cmd-fail", 101)?;
    let passing = make_ext_cmd("ext-cmd-pass", 0)?;
    let changed = vec!["src/app.rs".to_owned()];

    let fail_report = evaluate_pr_check(
        std::slice::from_ref(&failing),
        &[],
        changed.clone(),
        Some(&repo),
        today,
        false,
    );
    assert_eq!(fail_report.broken_count, 1);
    assert!(fail_report.should_fail());

    let warn_report = evaluate_pr_check(&[failing], &[], changed.clone(), Some(&repo), today, true);
    assert_eq!(warn_report.broken_count, 1);
    assert!(!warn_report.should_fail());

    let pass_report = evaluate_pr_check(&[passing], &[], changed, Some(&repo), today, false);
    assert_eq!(pass_report.broken_count, 0);
    assert!(!pass_report.should_fail());
    Ok(())
}
