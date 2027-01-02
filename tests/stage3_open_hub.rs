#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use common::{path_str, run_cli, setup_project, synthetic_gh_token, write_file};
use passdown::guards::{GuardCounters, GuardStats};
use passdown::mcp::MAX_MCP_REPLY_BYTES;
use passdown::note::{
    CalendarDate, Evidence, Label, Note, NoteHeader, NoteId, PinKind, PinTarget, Sharing, Source,
    SourceKind, Status,
};
use passdown::open_hub::{
    encode_base64, escape_html, render_hub_html, render_hub_html_with_guards, HubOptions,
};
use passdown::project::{discover_repo, load_project, RepoInfo};
use passdown::store::{CorruptNote, EventEntry, EventKind, EventLog, EventSummary};
use serde_json::{json, Value};

const TODAY: &str = "2026-12-26";

struct HubFixture<'a> {
    id: &'a str,
    label: &'a str,
    pin: &'a str,
    source: &'a str,
    extra: &'a [&'a str],
    body: &'a str,
}

fn keep_fixture_note(repo: &str, data: &str, fx: &HubFixture<'_>) -> Result<(), Box<dyn Error>> {
    let mut args = vec![
        "keep",
        "--repo",
        repo,
        "--data-dir",
        data,
        "--today",
        TODAY,
        "--id",
        fx.id,
        "--label",
        fx.label,
        "--pin",
        fx.pin,
        "--source",
        fx.source,
    ];
    args.extend_from_slice(fx.extra);
    args.extend(["--body", fx.body]);
    let out = run_cli(&args)?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

fn seed_hub_notes(repo: &Path, data: &Path) -> Result<(), Box<dyn Error>> {
    let r = path_str(repo)?;
    let d = path_str(data)?;
    write_file(&repo.join("src/lib.rs"), "pub fn ok() {}\n")?;
    write_file(&repo.join("src/stale.rs"), "pub fn old() {}\n")?;
    write_file(&repo.join("scripts/build.sh"), "#!/bin/sh\necho build\n")?;

    let q_ok = ["--quote", "pub fn ok() {}"];
    write_file(
        &repo.join("docs/guide.md"),
        "# Intro\n\nKeep retry backoff.\n\n# Other\n\nInitial text.\n",
    )?;
    let fixtures = [
        HubFixture {
            id: "valid-note",
            label: "why",
            pin: "file=src/lib.rs",
            source: "code:src/lib.rs",
            extra: &q_ok,
            body: "<script>alert(1)</script> \"quoted\" 'single' & safe",
        },
        HubFixture {
            id: "stale-note",
            label: "map",
            pin: "file=src/stale.rs",
            source: "code:src/stale.rs",
            extra: &["--quote", "pub fn old() {}"],
            body: "SHOULD_NOT_APPEAR_WHEN_STALE",
        },
        HubFixture {
            id: "wrong-note",
            label: "dont",
            pin: "file=src/lib.rs",
            source: "code:src/lib.rs",
            extra: &q_ok,
            body: "SHOULD_NOT_APPEAR_WHEN_WRONG",
        },
        HubFixture {
            id: "gone-note",
            label: "why",
            pin: "file=src/lib.rs",
            source: "code:src/lib.rs",
            extra: &q_ok,
            body: "To withdraw.",
        },
        HubFixture {
            id: "doc-note",
            label: "map",
            pin: "document=https://docs.example.test/api",
            source: "external:https://docs.example.test/api",
            extra: &["--quote", "Rate limit is 60/min."],
            body: "API docs map.",
        },
        HubFixture {
            id: "cmd-note",
            label: "how",
            pin: "command=sh scripts/build.sh",
            source: "command:sh scripts/build.sh",
            extra: &["--expires", "2027-01-15"],
            body: "Run the build script.",
        },
        HubFixture {
            id: "handoff-note",
            label: "handoff",
            pin: "branch=feat/hub-xss",
            source: "code:src/lib.rs",
            extra: &q_ok,
            body: "Handoff ready.",
        },
        HubFixture {
            id: "changed-note",
            label: "why",
            pin: "file=docs/guide.md",
            source: "code:docs/guide.md",
            extra: &["--section", "Intro", "--quote", "Keep retry backoff."],
            body: "Changed outside Intro section.",
        },
    ];
    for fx in &fixtures {
        keep_fixture_note(r, d, fx)?;
    }

    write_file(&repo.join("src/stale.rs"), "pub fn changed() {}\n")?;
    write_file(
        &repo.join("docs/guide.md"),
        "# Intro\n\nKeep retry backoff.\n\n# Other\n\nUpdated text.\n",
    )?;
    finalize_hub_fixtures(repo, data, r, d)
}

fn finalize_hub_fixtures(repo: &Path, data: &Path, r: &str, d: &str) -> Result<(), Box<dyn Error>> {
    let wrong_out = run_cli(&[
        "wrong",
        "wrong-note",
        "--repo",
        r,
        "--data-dir",
        d,
        "--reason",
        "<script>alert(\"wrong\")</script>",
    ])?;
    assert!(wrong_out.status.success());
    let wd_out = run_cli(&["withdraw", "gone-note", "--repo", r, "--data-dir", d])?;
    assert!(wd_out.status.success());

    let repo_info = discover_repo(repo)?.ok_or("missing repo info")?;
    let project_root = data.join("projects").join(&repo_info.project_id);
    write_file(
        &project_root.join("notes/broken.md"),
        "not valid frontmatter",
    )?;
    let events_jsonl = format!(
        "{}\n{}\n",
        json!({"timestamp_unix": 1_700_000_001_u64, "kind": "hook_seen", "agent": "claude", "event": "PostToolUse", "detail": "seen"}),
        json!({"timestamp_unix": 1_700_000_002_u64, "kind": "silent", "agent": "codex", "event": "PostToolUse", "detail": "no match"})
    );
    write_file(&project_root.join("state/events.jsonl"), &events_jsonl)?;
    Ok(())
}

fn assert_hub_style_and_csp_safe(html: &str) {
    assert!(html.contains(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; font-src data:; base-uri 'none'; form-action 'none'\">"
    ));
    let style_start = html.find("<style>").unwrap_or(0);
    let style_end = html.find("</style>").unwrap_or(html.len());
    let style_block = &html[style_start..style_end];
    assert!(!style_block.contains("http://"));
    assert!(!style_block.contains("https://"));
    assert!(style_block.contains("font-family: \"Geist\";"));
    assert!(style_block.contains("font-family: \"Paper Mono\";"));
    assert!(style_block.contains("data:font/woff2;base64,"));
}

fn assert_hub_html_safe_and_complete(html: &str) {
    assert_hub_style_and_csp_safe(html);
    assert!(html.contains("light-dark("));
    assert!(html.contains("@layer "));
    assert!(!html.contains("<script"));
    assert!(!html.contains("<link "));
    assert!(!html.contains("<img "));
    assert!(!html.contains("@import"));
    assert!(!html.contains("url(http"));
    assert!(!html.contains("href=\"http"));
    assert!(!html.contains("src=\"http"));

    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(html.contains("&quot;quoted&quot;"));
    assert!(html.contains("&#x27;single&#x27;"));
    assert!(html.contains("&amp; safe"));
    assert!(html.contains("&lt;script&gt;alert(&quot;wrong&quot;)&lt;/script&gt;"));

    assert!(!html.contains("SHOULD_NOT_APPEAR_WHEN_STALE"));
    assert!(!html.contains("SHOULD_NOT_APPEAR_WHEN_WRONG"));

    assert!(html.contains("id=\"overview\""));
    assert!(html.contains("<dl class=\"stats-grid overview-grid\">"));
    assert!(html.contains(
        "<div class=\"stat-card tone-neutral\"><dt class=\"stat-label\">Total notes</dt><dd class=\"stat-value\">8</dd></div>"
    ));
    assert!(html.contains(
        "<div class=\"stat-card tone-ok\"><dt class=\"stat-label\">Verified</dt><dd class=\"stat-value\">2</dd></div>"
    ));
    assert!(html.contains(
        "<div class=\"stat-card tone-info\"><dt class=\"stat-label\">Unchecked</dt><dd class=\"stat-value\">2</dd></div>"
    ));
    assert!(html.contains(
        "<div class=\"stat-card tone-warn\"><dt class=\"stat-label\">Notes needing attention</dt><dd class=\"stat-value\">2</dd></div>"
    ));
    assert!(html.contains(
        "<div class=\"stat-card tone-danger\"><dt class=\"stat-label\">Wrong</dt><dd class=\"stat-value\">1</dd></div>"
    ));
    assert!(html.contains(
        "<div class=\"stat-card tone-muted\"><dt class=\"stat-label\">Withdrawn</dt><dd class=\"stat-value\">1</dd></div>"
    ));
    assert!(html.contains(
        "<div class=\"stat-card tone-warn\"><dt class=\"stat-label\">Corrupt files</dt><dd class=\"stat-value\">1</dd></div>"
    ));
    assert!(html.contains(
        "<div class=\"stat-card tone-neutral\"><dt class=\"stat-label\">Guards needing review</dt><dd class=\"stat-value\">0</dd></div>"
    ));
    assert!(html.contains(
        "<code>2</code> stale, changed, failed-command, or secret-blocked &middot; <code>1</code> wrong &middot; <code>1</code> corrupt file(s)."
    ));
    // Title and header show repo basename alongside project ID.
    assert!(html.contains("<h1>repo</h1>"));
    assert!(html.contains("<title>Passdown hub: repo ("));
    assert!(html.contains("<span class=\"nowrap\">Checked <code>"));
    // Accessibility landmarks and table captions.
    assert!(html.contains("<main id=\"main-content\" class=\"container\" tabindex=\"-1\">"));
    assert!(html.contains("role=\"region\" aria-label=\"Private review queue table\""));
    assert!(html.contains("role=\"region\" aria-label=\"Hook activity by agent and event\""));
    assert!(html.contains("<caption class=\"table-caption\">"));
    assert!(html.contains("<a href=\"#top\">Back to top</a>"));
    // Compact attention rows link to unique target cards instead of duplicating cards.
    assert!(html.contains(
        "<a class=\"attention-link\" href=\"#note-stale-note\"><code>stale-note</code></a>"
    ));
    assert!(html.contains("<li id=\"note-stale-note\" class=\"note-card"));
    assert_eq!(html.matches("id=\"note-stale-note\"").count(), 1);
    assert_eq!(html.matches("id=\"note-valid-note\"").count(), 1);
    // Offline external map uses calm info styling instead of danger styling.
    assert!(html.contains("<span class=\"badge badge-info\">Unchecked offline</span>"));
    // Plain-language labels replace raw enum tokens in rendered content.
    assert!(!html.contains(">pointers_only<"));
    assert!(!html.contains(">file_changed_since<"));
    assert!(!html.contains(">unchecked_how<"));
    assert!(!html.contains(">marked_wrong<"));
    assert!(!html.contains(">hook_seen<"));
    assert!(!html.contains("web_page:"));

    // Withdrawn note is excluded from private review table and grouped target cards.
    assert!(!html.contains("gone-note"));

    // UncheckedHow and FileChangedSince do not claim "Verified note text".
    assert!(html.contains(
        "<summary aria-label=\"Verified note text for valid-note\">Verified note text</summary>"
    ));
    assert!(html.contains(
        "<summary aria-label=\"Unchecked note text for cmd-note\">Unchecked note text</summary><pre>Run the build script.</pre>"
    ));
    assert!(html.contains(
        "<summary aria-label=\"Note text (file changed since) for changed-note\">Note text (file changed since)</summary><pre>Changed outside Intro section.</pre>"
    ));
    assert!(!html.contains("aria-label=\"Verified note text for cmd-note\""));
    assert!(!html.contains("aria-label=\"Verified note text for changed-note\""));
    assert!(html.contains("<code>2</code> need attention before sharing"));

    assert!(html.contains("id=\"needs-attention\""));
    assert!(html.contains("broken.md"));
    assert!(html.contains("id=\"private-review\""));
    assert!(html.contains("id=\"targets\""));
    assert!(html.contains("Files and folders"));
    assert!(html.contains("External documents and web pages"));
    assert!(html.contains("Commands and workflows"));
    assert!(html.contains("Branches and handoffs"));
    assert!(html.contains("id=\"local-gaps\""));
    assert!(html.contains("No per-person scores are computed."));
    assert!(html.contains("claude"));
    assert!(html.contains("codex"));
}

#[test]
fn open_hub_escapes_xss_has_zero_external_urls_and_all_sections() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "feat/hub-xss")?;
    seed_hub_notes(&repo, &data)?;

    let output_html = tmp.path().join("out/nested/hub.html");
    let open_out = run_cli(&[
        "open",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--output",
        path_str(&output_html)?,
        "--today",
        TODAY,
        "--no-open",
    ])?;
    assert!(
        open_out.status.success(),
        "open failed: {}",
        String::from_utf8_lossy(&open_out.stderr)
    );
    assert_eq!(
        String::from_utf8(open_out.stdout)?.trim(),
        path_str(&output_html)?
    );
    let html = fs::read_to_string(&output_html)?;
    assert_hub_html_safe_and_complete(&html);

    let dir_err = run_cli(&[
        "open",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--output",
        path_str(tmp.path())?,
        "--no-open",
    ])?;
    assert!(!dir_err.status.success());
    Ok(())
}

#[test]
fn open_hub_strips_control_chars_and_hides_secret_note_body() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    write_file(&repo.join("src/lib.rs"), "pub fn ok() {}\n")?;
    let secret = synthetic_gh_token();
    let checked_day: CalendarDate = TODAY.parse()?;
    let secret_note = Note {
        header: NoteHeader {
            id: NoteId::parse("manual-secret")?,
            label: Label::Why,
            evidence: Evidence::Measured,
            owner: "self".to_owned(),
            author: "agent".to_owned(),
            status: Status::Active,
            status_reason: Some("bad\x1b[31m\u{202e}reason".to_owned()),
            sharing: Sharing::Private,
            created: checked_day,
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
                file_sha256: Some("0".repeat(64)),
                quotes: vec!["pub fn ok() {}".to_owned()],
                section: None,
                command_claim: None,
                symbol: None,
            }],
        },
        body: format!("leaked {secret}"),
    };
    let repo_model = RepoInfo {
        worktree_root: repo,
        git_dir: tmp.path().join(".git"),
        common_dir: tmp.path().join(".git"),
        branch: Some("feat/\x1b[31mbidi\u{202e}".to_owned()),
        remote_url: None,
        project_id: "0123456789abcdef".to_owned(),
    };
    let rendered = render_hub_html(&HubOptions {
        repo: &repo_model,
        notes: &[secret_note],
        corrupt: &[CorruptNote {
            file_name: "bad\x1b[31m.md".to_owned(),
            error: "oops <img src=x>".to_owned(),
        }],
        events: &[EventEntry::new(
            1,
            EventKind::HookSeen,
            None,
            Some("claude\x1b[0m".to_owned()),
            Some("PostToolUse".to_owned()),
            "ok".to_owned(),
        )],
        event_summary: &EventSummary {
            total: 1,
            hook_seen: 1,
            ..EventSummary::default()
        },
        today: checked_day,
    });
    assert!(!rendered.contains('\x1b'));
    assert!(!rendered.contains('\u{202e}'));
    assert!(!rendered.contains(&secret));
    assert!(rendered.contains("blocked: secret detected"));
    assert!(!rendered.contains("blocked: secret detected; fields and body hidden"));
    assert!(rendered.contains("<span class=\"reason\">Fields and body hidden</span>"));
    assert!(rendered
        .contains("<td class=\"nowrap\" data-label=\"Verdict\"><span class=\"badge badge-neutral\">Redacted</span></td>"));
    assert!(rendered.contains("<td class=\"pins-col\" data-label=\"Pins\"><span class=\"cell-value\"><em>redacted</em></span></td>"));
    assert!(!rendered.contains("<span class=\"badge badge-ok\">Verified</span>"));
    assert!(rendered.contains("<code>1</code> blocked by secret check."));
    assert!(rendered.contains("Fields and body hidden because secret scanner flagged this note."));
    assert!(rendered.contains("&lt;img src=x&gt;"));
    assert_eq!(escape_html("<b>\x1b[31mhi</b>"), "&lt;b&gt;hi&lt;/b&gt;");
    Ok(())
}

#[test]
fn open_hub_redacts_secrets_in_header_metadata_and_corrupt_errors() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;
    let pin_secret = synthetic_gh_token();
    let src_secret = ["sk", "-", "ant-", "secretValue9876543210abcdef"].concat();
    let reason_secret = ["xoxb", "-", "1234567890", "-", "9876543210"].concat();
    let corrupt_secret = ["AKIA", "Q1W2E3R4T5Y6U7I8"].concat();
    let checked_day: CalendarDate = TODAY.parse()?;

    let header_secret_note = Note {
        header: NoteHeader {
            id: NoteId::parse("header-secret")?,
            label: Label::Why,
            evidence: Evidence::Measured,
            owner: "self".to_owned(),
            author: "agent".to_owned(),
            status: Status::Active,
            status_reason: Some(format!("reason {reason_secret}")),
            sharing: Sharing::Private,
            created: checked_day,
            last_worked_on: None,
            expires: None,
            links: Vec::new(),
            trigger_phrases: Vec::new(),
            not_read: Vec::new(),
            pinned_to: vec![PinTarget {
                kind: PinKind::Document,
                value: format!("https://example.test/{pin_secret}"),
            }],
            sources: vec![Source {
                kind: SourceKind::Code,
                // Missing file triggers PointersOnly with source location in reason.
                location: format!("src/{src_secret}.rs"),
                version: None,
                file_sha256: Some("0".repeat(64)),
                quotes: vec!["line".to_owned()],
                section: None,
                command_claim: None,
                symbol: None,
            }],
        },
        body: "ordinary body".to_owned(),
    };
    let repo_model = RepoInfo {
        worktree_root: repo,
        git_dir: tmp.path().join(".git"),
        common_dir: tmp.path().join(".git"),
        branch: Some("main".to_owned()),
        remote_url: None,
        project_id: "0123456789abcdef".to_owned(),
    };
    let rendered = render_hub_html(&HubOptions {
        repo: &repo_model,
        notes: &[header_secret_note],
        corrupt: &[CorruptNote {
            file_name: format!("{corrupt_secret}.md"),
            error: format!("bad token {corrupt_secret}"),
        }],
        events: &[],
        event_summary: &EventSummary::default(),
        today: checked_day,
    });
    assert!(!rendered.contains(&pin_secret));
    assert!(!rendered.contains(&src_secret));
    assert!(!rendered.contains(&reason_secret));
    assert!(!rendered.contains(&corrupt_secret));
    assert!(rendered.contains("<em>redacted</em>"));
    assert!(rendered.contains("Fields and body hidden because secret scanner flagged this note."));
    assert!(rendered.contains("error redacted (secret detected)"));
    assert!(rendered.contains("[redacted filename]"));
    Ok(())
}

#[test]
fn open_hub_layered_permissions_secret_id_branch_events_and_flags() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let src_text = "pub fn shared_open() {}\n";
    write_file(&repo.join("src/shared_open.rs"), src_text)?;

    let checked_day: CalendarDate = TODAY.parse()?;
    let shared_note = Note {
        header: NoteHeader {
            id: NoteId::parse("shared-open-note")?,
            label: Label::Why,
            evidence: Evidence::Measured,
            owner: "team".to_owned(),
            author: "teammate".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Team,
            created: checked_day,
            last_worked_on: None,
            expires: None,
            links: Vec::new(),
            trigger_phrases: Vec::new(),
            not_read: Vec::new(),
            pinned_to: vec![PinTarget {
                kind: PinKind::File,
                value: "src/shared_open.rs".to_owned(),
            }],
            sources: vec![Source {
                kind: SourceKind::Code,
                location: "src/shared_open.rs".to_owned(),
                version: None,
                file_sha256: Some(passdown::section::sha256_normalized(src_text)),
                quotes: vec!["pub fn shared_open() {}".to_owned()],
                section: None,
                command_claim: None,
                symbol: None,
            }],
        },
        body: "SHARED_OPEN_BODY".to_owned(),
    };
    write_file(
        &repo.join(".passdown/notes/shared-open-note.md"),
        &passdown::note::serialize_note(&shared_note)?,
    )?;

    let repo_info = discover_repo(&repo)?.ok_or("missing repo info")?;
    let state_dir = data
        .join("projects")
        .join(&repo_info.project_id)
        .join("state");
    let event_log = passdown::store::EventLog::new(state_dir.join("events.jsonl"));
    let (entries, summary) = event_log.read_all_with_summary()?;
    assert_eq!(entries.len(), summary.total);

    let out_path = tmp.path().join("hub-private.html");
    let open_out = run_cli(&[
        "open",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--output",
        path_str(&out_path)?,
        "--today",
        TODAY,
        "--no-open",
    ])?;
    assert!(
        open_out.status.success(),
        "{}",
        String::from_utf8_lossy(&open_out.stderr)
    );
    let html = fs::read_to_string(&out_path)?;
    assert!(html.contains("shared-open-note"));
    assert!(html.contains("SHARED_OPEN_BODY"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&out_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected hub.html mode 0600, got {mode:o}");
    }

    // Guard against flag-like `--output` values and clarify `--no-open` in `--help`.
    let bad_output = run_cli(&["open", "--output", "--no-open"])?;
    assert_eq!(bad_output.status.code(), Some(2));
    let help = run_cli(&["--help"])?;
    assert!(help.status.success());
    let help_text = String::from_utf8(help.stdout)?;
    assert!(help_text.contains("--no-open"));
    assert!(help_text.contains("never launches a browser"));
    Ok(())
}

#[test]
fn open_hub_redacts_secret_note_id_branch_and_event_names() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;
    let src_text = "pub fn shared_open() {}\n";
    let checked_day: CalendarDate = TODAY.parse()?;

    // Secret-flagged valid NoteId (`safe_note_id_html`), branch, agent, and event names.
    let secret_id_str = ["ghp_", "1234567890abcdefghij"].concat();
    let branch_secret = ["sk", "-", "ant-", "branchSecret9876543210abcd"].concat();
    let agent_secret = synthetic_gh_token();
    let event_secret = ["xoxb", "-", "9876543210", "-", "1234567890"].concat();
    let secret_id_note = Note {
        header: NoteHeader {
            id: NoteId::parse(&secret_id_str)?,
            label: Label::Why,
            evidence: Evidence::Measured,
            owner: "self".to_owned(),
            author: "agent".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Private,
            created: checked_day,
            last_worked_on: None,
            expires: None,
            links: Vec::new(),
            trigger_phrases: Vec::new(),
            not_read: Vec::new(),
            pinned_to: vec![PinTarget {
                kind: PinKind::File,
                value: "src/shared_open.rs".to_owned(),
            }],
            sources: vec![Source {
                kind: SourceKind::Code,
                location: "src/shared_open.rs".to_owned(),
                version: None,
                file_sha256: Some(passdown::section::sha256_normalized(src_text)),
                quotes: vec!["pub fn shared_open() {}".to_owned()],
                section: None,
                command_claim: None,
                symbol: None,
            }],
        },
        body: "Ordinary body.".to_owned(),
    };
    let secret_events = [EventEntry::new(
        1_800_000_001,
        EventKind::HookSeen,
        None,
        Some(agent_secret.clone()),
        Some(event_secret.clone()),
        "hook seen".to_owned(),
    )];
    let secret_summary = EventSummary {
        total: 1,
        hook_seen: 1,
        ..EventSummary::default()
    };
    let secret_repo = RepoInfo {
        worktree_root: repo,
        git_dir: tmp.path().join(".git"),
        common_dir: tmp.path().join(".git"),
        branch: Some(branch_secret.clone()),
        remote_url: None,
        project_id: "0123456789abcdef".to_owned(),
    };
    let rendered = render_hub_html(&HubOptions {
        repo: &secret_repo,
        notes: &[secret_id_note],
        corrupt: &[],
        events: &secret_events,
        event_summary: &secret_summary,
        today: checked_day,
    });
    assert!(!rendered.contains(&secret_id_str));
    assert!(!rendered.contains(&branch_secret));
    assert!(!rendered.contains(&agent_secret));
    assert!(!rendered.contains(&event_secret));
    assert!(rendered.contains("<td data-label=\"Agent\"><code>[redacted]</code></td>"));
    assert!(rendered.contains("<td data-label=\"Event\"><code>[redacted]</code></td>"));
    assert!(rendered.contains("Branch <code>[redacted]</code>"));
    Ok(())
}

#[test]
fn open_hub_renders_escaped_not_read_for_non_secret_map_notes_only() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;
    let src_text = "pub fn hub_map() {}\n";
    write_file(&repo.join("src/hub_map.rs"), src_text)?;
    let checked_day: CalendarDate = TODAY.parse()?;
    let secret = synthetic_gh_token();

    let make_map =
        |id: &str, status: Status, not_read: Vec<String>| -> Result<Note, Box<dyn Error>> {
            Ok(Note {
                header: NoteHeader {
                    id: NoteId::parse(id)?,
                    label: Label::Map,
                    evidence: Evidence::Measured,
                    owner: "self".to_owned(),
                    author: "agent".to_owned(),
                    status,
                    status_reason: None,
                    sharing: Sharing::Private,
                    created: checked_day,
                    last_worked_on: None,
                    expires: None,
                    links: Vec::new(),
                    trigger_phrases: Vec::new(),
                    not_read,
                    pinned_to: vec![PinTarget {
                        kind: PinKind::File,
                        value: "src/hub_map.rs".to_owned(),
                    }],
                    sources: vec![Source {
                        kind: SourceKind::Code,
                        location: "src/hub_map.rs".to_owned(),
                        version: None,
                        file_sha256: Some(passdown::section::sha256_normalized(src_text)),
                        quotes: vec!["pub fn hub_map() {}".to_owned()],
                        section: None,
                        command_claim: None,
                        symbol: None,
                    }],
                },
                body: "Map body.".to_owned(),
            })
        };

    let clean_map = make_map(
        "map-clean",
        Status::Active,
        vec!["src/<script>alert(1)</script>.rs".to_owned()],
    )?;
    let secret_map = make_map(
        "map-secret",
        Status::Active,
        vec![format!("src/hidden-{secret}.rs")],
    )?;
    let wrong_map = make_map(
        "map-wrong",
        Status::Wrong,
        vec!["src/wrong-not-read.rs".to_owned()],
    )?;

    let repo_info = RepoInfo {
        worktree_root: repo,
        git_dir: tmp.path().join(".git"),
        common_dir: tmp.path().join(".git"),
        branch: Some("main".to_owned()),
        remote_url: None,
        project_id: "0123456789abcdef".to_owned(),
    };
    let rendered = render_hub_html(&HubOptions {
        repo: &repo_info,
        notes: &[clean_map, secret_map, wrong_map],
        corrupt: &[],
        events: &[],
        event_summary: &EventSummary::default(),
        today: checked_day,
    });
    assert!(rendered.contains("class=\"not-read-block\""));
    assert!(rendered.contains("Not read:"));
    assert!(rendered.contains("src/&lt;script&gt;alert(1)&lt;/script&gt;.rs"));
    assert!(!rendered.contains("<script>"));
    assert!(!rendered.contains(&secret));
    assert!(!rendered.contains("src/hidden-"));
    assert!(!rendered.contains("src/wrong-not-read.rs"));
    Ok(())
}

#[test]
fn open_hub_review_table_wraps_multiple_pins_in_single_cell_value() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;
    let src_text = "pub fn ok() {}\n";
    write_file(&repo.join("src/a.rs"), src_text)?;
    write_file(&repo.join("src/b.rs"), src_text)?;
    let checked_day: CalendarDate = TODAY.parse()?;
    let note = Note {
        header: NoteHeader {
            id: NoteId::parse("multi-pin-note")?,
            label: Label::Why,
            evidence: Evidence::Measured,
            owner: "self".to_owned(),
            author: "agent".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Private,
            created: checked_day,
            last_worked_on: None,
            expires: None,
            links: Vec::new(),
            trigger_phrases: Vec::new(),
            not_read: Vec::new(),
            pinned_to: vec![
                PinTarget {
                    kind: PinKind::File,
                    value: "src/a.rs".to_owned(),
                },
                PinTarget {
                    kind: PinKind::File,
                    value: "src/b.rs".to_owned(),
                },
            ],
            sources: vec![Source {
                kind: SourceKind::Code,
                location: "src/a.rs".to_owned(),
                version: None,
                file_sha256: Some(passdown::section::sha256_normalized(src_text)),
                quotes: vec!["pub fn ok() {}".to_owned()],
                section: None,
                command_claim: None,
                symbol: None,
            }],
        },
        body: "Covers two files.".to_owned(),
    };
    let repo_info = RepoInfo {
        worktree_root: repo,
        git_dir: tmp.path().join(".git"),
        common_dir: tmp.path().join(".git"),
        branch: Some("main".to_owned()),
        remote_url: None,
        project_id: "0123456789abcdef".to_owned(),
    };
    let rendered = render_hub_html(&HubOptions {
        repo: &repo_info,
        notes: &[note],
        corrupt: &[],
        events: &[],
        event_summary: &EventSummary::default(),
        today: checked_day,
    });
    assert!(rendered.contains(
        "<td class=\"pins-col\" data-label=\"Pins\"><span class=\"cell-value\"><code>src/a.rs</code>, <code>src/b.rs</code></span></td>"
    ));
    Ok(())
}

fn call_mcp_tool(
    repo: &Path,
    data: &Path,
    tool_name: &str,
    arguments: &Value,
) -> Result<Value, Box<dyn Error>> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_passdown"))
        .args([
            "mcp",
            "--repo",
            path_str(repo)?,
            "--data-dir",
            path_str(data)?,
            "--today",
            TODAY,
        ])
        .env_remove("PASSDOWN_DATA_DIR")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "0.1" }
        }
    });
    let call_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": tool_name, "arguments": arguments }
    });
    {
        let stdin = child.stdin.as_mut().ok_or("missing mcp stdin")?;
        writeln!(stdin, "{init_req}")?;
        writeln!(stdin, "{call_req}")?;
        stdin.flush()?;
    }
    drop(child.stdin.take());
    let output = child.wait_with_output()?;
    assert!(
        output.status.success(),
        "mcp failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout)?;
    for line in stdout.lines() {
        let val: Value = serde_json::from_str(line)?;
        if val.get("id") == Some(&json!(2)) {
            return Ok(val);
        }
    }
    Err("missing MCP response for id=2".into())
}

struct TelemetryFixture {
    repo: PathBuf,
    data: PathBuf,
    notes_dir: PathBuf,
    state_dir: PathBuf,
    secret_id: String,
}

fn seed_telemetry_repo(tmp: &Path) -> Result<TelemetryFixture, Box<dyn Error>> {
    let (repo, data) = setup_project(tmp, "feat/telemetry")?;
    let r = path_str(&repo)?;
    let d = path_str(&data)?;
    write_file(&repo.join("src/lib.rs"), "pub fn ok() {}\n")?;
    for (id, body) in [("note-a", "Reason A."), ("note-b", "Reason B.")] {
        keep_fixture_note(
            r,
            d,
            &HubFixture {
                id,
                label: "why",
                pin: "file=src/lib.rs",
                source: "code:src/lib.rs",
                extra: &["--quote", "pub fn ok() {}"],
                body,
            },
        )?;
    }
    let (_, _, paths) = load_project(&repo, &data)?.ok_or("project not found")?;
    let log = EventLog::new(paths.state_dir.join("events.jsonl"));
    for (ts, agent, note_id, detail) in [
        (
            100,
            "codex",
            "note-a",
            "verdict=valid delivery=pointers_only",
        ),
        (
            101,
            "codex",
            "note-b",
            "verdict=valid delivery=pointers_only",
        ),
        (
            102,
            "codex",
            "note-c",
            "verdict=valid delivery=pointers_only",
        ),
        (103, "claude", "note-d", "verdict=valid delivery=full_body"),
    ] {
        log.append(EventEntry::new(
            ts,
            EventKind::Shown,
            Some(note_id.to_owned()),
            Some(agent.to_owned()),
            Some("PreToolUse".to_owned()),
            detail.to_owned(),
        ))?;
    }
    let secret_id = synthetic_gh_token();
    let xss_guard_id = "bad<script>&\"'guard";
    let gc = |fired, accepted, overridden| GuardCounters {
        fired,
        accepted,
        overridden,
    };
    let guards = BTreeMap::from([
        ("zeta-guard".to_owned(), gc(5, 1, 4)),
        ("alpha-guard".to_owned(), gc(4, 0, 2)),
        (xss_guard_id.to_owned(), gc(2, 0, 2)),
        ("balanced-guard".to_owned(), gc(4, 2, 2)),
        ("good-guard".to_owned(), gc(5, 4, 1)),
        (secret_id.clone(), gc(3, 0, 3)),
    ]);
    write_file(
        &paths.state_dir.join("guard_stats.json"),
        &serde_json::to_string(&GuardStats { guards })?,
    )?;
    Ok(TelemetryFixture {
        repo,
        data,
        notes_dir: paths.notes_dir,
        state_dir: paths.state_dir,
        secret_id,
    })
}

fn assert_status_surfaces_telemetry(
    repo: &Path,
    data: &Path,
    secret_id: &str,
) -> Result<(), Box<dyn Error>> {
    let r = path_str(repo)?;
    let d = path_str(data)?;
    let status_json_out = run_cli(&["status", "--repo", r, "--data-dir", d, "--format", "json"])?;
    assert!(status_json_out.status.success());
    let status_json: Value = serde_json::from_slice(&status_json_out.stdout)?;
    assert_eq!(status_json["events"]["shown"], json!(4));
    assert_eq!(status_json["events"]["manual_show"], json!(2));
    assert_eq!(status_json["events"]["pointers_emitted"], json!(3));
    assert_eq!(status_json["events"]["pointers_without_show"], json!(1));
    assert_eq!(status_json["events"]["silent_reasons"], json!({}));
    assert_eq!(
        status_json["guards_needing_review"],
        json!([
            { "id": "alpha-guard", "fired": 4, "accepted": 0, "overridden": 2 },
            { "id": "bad<script>&\"'guard", "fired": 2, "accepted": 0, "overridden": 2 },
            { "id": "[redacted]", "fired": 3, "accepted": 0, "overridden": 3 },
            { "id": "zeta-guard", "fired": 5, "accepted": 1, "overridden": 4 }
        ])
    );
    let expected_warn = "Guard alpha-guard overridden more often than accepted (overridden=2, accepted=0, fired=4); review or tighten it.";
    assert!(status_json["warnings"]
        .as_array()
        .ok_or("missing warnings array")?
        .iter()
        .any(|w| w.as_str() == Some(expected_warn)));
    assert!(!status_json.to_string().contains(secret_id));

    let status_plain_out = run_cli(&["status", "--repo", r, "--data-dir", d, "--format", "plain"])?;
    assert!(status_plain_out.status.success());
    let status_plain = String::from_utf8(status_plain_out.stdout)?;
    for needle in [
        "manual_show=2",
        "pointers_emitted=3",
        "pointers_without_show=1",
        "Guards needing review: 4",
        "- alpha-guard (overridden=2, accepted=0, fired=4)",
        expected_warn,
    ] {
        assert!(status_plain.contains(needle), "missing {needle:?}");
    }
    assert!(!status_plain.contains(secret_id));
    assert!(!status_plain.contains("Silence reasons:"));

    let mcp_status_rpc = call_mcp_tool(repo, data, "passdown_status", &json!({}))?;
    let mcp_status_text = mcp_status_rpc["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing MCP status text")?;
    let mcp_status: Value = serde_json::from_str(mcp_status_text)?;
    assert_eq!(mcp_status["events"], status_json["events"]);
    assert_eq!(
        mcp_status["guards_needing_review"],
        status_json["guards_needing_review"]
    );
    assert!(!mcp_status_text.contains(secret_id));
    Ok(())
}

#[test]
fn stage3_telemetry_status_mcp_show_and_hub_surface_warning_signals() -> Result<(), Box<dyn Error>>
{
    let tmp = tempfile::tempdir()?;
    let fx = seed_telemetry_repo(tmp.path())?;
    let r = path_str(&fx.repo)?;
    let d = path_str(&fx.data)?;
    let log = EventLog::new(fx.state_dir.join("events.jsonl"));

    // Standalone file, --no-repo, and --notes-dir must never log manual_show.
    let standalone_copy = tmp.path().join("standalone-note.md");
    fs::copy(fx.notes_dir.join("note-a.md"), &standalone_copy)?;
    let note_a_path = fx.notes_dir.join("note-a.md");
    let (sc, nb, nd) = (
        path_str(&standalone_copy)?,
        path_str(&note_a_path)?,
        path_str(&fx.notes_dir)?,
    );
    for args in [
        vec!["show", sc, "--repo", r, "--data-dir", d, "--today", TODAY],
        vec!["show", nb, "--no-repo", "--today", TODAY],
        vec!["show", "note-a", "--notes-dir", nd, "--today", TODAY],
    ] {
        assert!(run_cli(&args)?.status.success());
    }
    assert_eq!(log.summarize()?.manual_show, 0);

    // CLI `show` and MCP `passdown_show` log manual_show and clear note-a and note-b.
    assert!(run_cli(&[
        "show",
        "note-a",
        "--repo",
        r,
        "--data-dir",
        d,
        "--today",
        TODAY,
    ])?
    .status
    .success());
    let mcp_show = call_mcp_tool(
        &fx.repo,
        &fx.data,
        "passdown_show",
        &json!({ "id": "note-b" }),
    )?;
    assert_eq!(mcp_show["result"]["isError"], json!(false));

    assert_status_surfaces_telemetry(&fx.repo, &fx.data, &fx.secret_id)?;

    let hub_out = tmp.path().join("hub.html");
    let open_out = run_cli(&[
        "open",
        "--repo",
        r,
        "--data-dir",
        d,
        "--output",
        path_str(&hub_out)?,
        "--today",
        TODAY,
        "--no-open",
    ])?;
    assert!(open_out.status.success());
    let html = fs::read_to_string(&hub_out)?;
    for needle in [
        "<h3>Guards needing review</h3>",
        "<code>alpha-guard</code>",
        "<code>bad&lt;script&gt;&amp;&quot;&#x27;guard</code>",
        "<code>zeta-guard</code>",
        "<code>[redacted]</code>",
        "<div class=\"stat-card tone-warn\"><dt class=\"stat-label\">Pointers without show</dt><dd class=\"stat-value\">1</dd></div>",
        "<div class=\"stat-card tone-warn\"><dt class=\"stat-label\">Guards overridden &gt; accepted</dt><dd class=\"stat-value\">4</dd></div>",
        "<div class=\"stat-card tone-neutral\"><dt class=\"stat-label\">Notes needing attention</dt><dd class=\"stat-value\">0</dd></div>",
        "<div class=\"stat-card tone-warn\"><dt class=\"stat-label\">Guards needing review</dt><dd class=\"stat-value\">4</dd></div>",
    ] {
        assert!(html.contains(needle), "missing {needle:?}");
    }
    assert!(!html.contains("<script>"));
    assert!(!html.contains("balanced-guard"));
    assert!(!html.contains("good-guard"));
    assert!(!html.contains(&fx.secret_id));
    assert!(!html.contains("No notes, files, or guards need attention."));

    // Direct store file path inside the project logs manual_show.
    let before_direct = log.summarize()?.manual_show;
    assert!(run_cli(&[
        "show",
        path_str(&fx.notes_dir.join("note-b.md"))?,
        "--repo",
        r,
        "--data-dir",
        d,
        "--today",
        TODAY,
    ])?
    .status
    .success());
    assert_eq!(log.summarize()?.manual_show, before_direct + 1);
    Ok(())
}

#[test]
fn stage3_corrupt_guard_stats_fail_open_and_hub_none_parity() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let fx = seed_telemetry_repo(tmp.path())?;
    let r = path_str(&fx.repo)?;
    let d = path_str(&fx.data)?;

    let repo_info = discover_repo(&fx.repo)?.ok_or("repo not discovered")?;
    let empty_opts = HubOptions {
        repo: &repo_info,
        notes: &[],
        corrupt: &[],
        events: &[],
        event_summary: &EventSummary::default(),
        today: TODAY.parse()?,
    };
    assert_eq!(
        render_hub_html(&empty_opts),
        render_hub_html_with_guards(&empty_opts, None)
    );

    write_file(&fx.state_dir.join("guard_stats.json"), "{not-json")?;
    let corrupt_cli = run_cli(&["status", "--repo", r, "--data-dir", d, "--format", "json"])?;
    assert!(corrupt_cli.status.success());
    let corrupt_cli_json: Value = serde_json::from_slice(&corrupt_cli.stdout)?;
    assert_eq!(corrupt_cli_json["guards_needing_review"], json!([]));
    assert!(corrupt_cli_json["warnings"]
        .as_array()
        .ok_or("missing warnings")?
        .iter()
        .any(|w| w
            .as_str()
            .is_some_and(|s| s.starts_with("Could not read guard stats:"))));

    let corrupt_mcp_rpc = call_mcp_tool(&fx.repo, &fx.data, "passdown_status", &json!({}))?;
    let corrupt_mcp_text = corrupt_mcp_rpc["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing corrupt MCP status text")?;
    let corrupt_mcp_json: Value = serde_json::from_str(corrupt_mcp_text)?;
    assert_eq!(corrupt_mcp_json["guards_needing_review"], json!([]));
    assert!(corrupt_mcp_json["warnings"]
        .as_array()
        .ok_or("missing warnings")?
        .iter()
        .any(|w| w
            .as_str()
            .is_some_and(|s| s.starts_with("Could not read guard stats:"))));

    let corrupt_hub = tmp.path().join("hub-corrupt.html");
    let corrupt_open = run_cli(&[
        "open",
        "--repo",
        r,
        "--data-dir",
        d,
        "--output",
        path_str(&corrupt_hub)?,
        "--today",
        TODAY,
        "--no-open",
    ])?;
    assert!(corrupt_open.status.success());
    assert!(String::from_utf8_lossy(&corrupt_open.stderr).contains("could not read guard stats:"));
    assert!(corrupt_hub.is_file());
    Ok(())
}

fn run_hook_json(args: &[&str], payload: &Value) -> Result<(), Box<dyn Error>> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_passdown"))
        .args(args)
        .env_remove("PASSDOWN_DATA_DIR")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    {
        let stdin = child.stdin.as_mut().ok_or("missing hook stdin")?;
        write!(stdin, "{payload}")?;
        stdin.flush()?;
    }
    drop(child.stdin.take());
    let out = child.wait_with_output()?;
    assert!(
        out.status.success(),
        "hook failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

fn seed_hook_telemetry_repo(tmp: &Path) -> Result<(PathBuf, PathBuf, String), Box<dyn Error>> {
    let (repo, data) = setup_project(tmp, "feat/hook-telemetry")?;
    let (r, d) = (path_str(&repo)?, path_str(&data)?);
    let long_rel = format!(
        "src/{}/{}/mapped.rs",
        "dir_a_".repeat(15),
        "dir_b_".repeat(15)
    );
    assert!(long_rel.len() > 170);
    let mut big_lines = String::new();
    for i in 0..260 {
        use std::fmt::Write as _;
        let _ = writeln!(big_lines, "pub fn item_{i}() -> usize {{ {i} }}");
    }
    write_file(&repo.join(&long_rel), &big_lines)?;
    write_file(&repo.join("src/stale.rs"), "pub fn old_sig() {}\n")?;
    let (pin_long, src_long) = (format!("file={long_rel}"), format!("code:{long_rel}"));
    for fx in [
        HubFixture {
            id: "long-map",
            label: "map",
            pin: &pin_long,
            source: &src_long,
            extra: &["--quote", "pub fn item_0() -> usize { 0 }"],
            body: "Long-path map body.",
        },
        HubFixture {
            id: "stale-why",
            label: "why",
            pin: "file=src/stale.rs",
            source: "code:src/stale.rs",
            extra: &["--quote", "pub fn old_sig() {}"],
            body: "Old reason.",
        },
    ] {
        keep_fixture_note(r, d, &fx)?;
    }
    // Mutate stale.rs so Claude emits a framed stale notice (delivery=pointers_only, no `show`).
    write_file(&repo.join("src/stale.rs"), "pub fn new_sig() {}\n")?;
    Ok((repo, data, long_rel))
}

#[test]
fn real_hook_pointers_vs_claude_stale_and_long_path_hold_once() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data, long_rel) = seed_hook_telemetry_repo(tmp.path())?;
    let (r, d) = (path_str(&repo)?, path_str(&data)?);
    let (_, _, paths) = load_project(&repo, &data)?.ok_or("project not found")?;
    let log = EventLog::new(paths.state_dir.join("events.jsonl"));

    let status_json = || -> Result<Value, Box<dyn Error>> {
        Ok(serde_json::from_slice(
            &run_cli(&["status", "--repo", r, "--data-dir", d, "--format", "json"])?.stdout,
        )?)
    };
    let claude_payload = json!({
        "session_id": "sess-claude", "cwd": r, "hook_event_name": "PreToolUse",
        "tool_name": "Read", "tool_input": { "file_path": "src/stale.rs" }
    });
    run_hook_json(
        &[
            "hook",
            "claude",
            "PreToolUse",
            "--data-dir",
            d,
            "--today",
            TODAY,
        ],
        &claude_payload,
    )?;
    assert!(log
        .read_all()?
        .iter()
        .any(|e| e.kind == EventKind::Shown && e.detail.contains("delivery=pointers_only")));
    let st = status_json()?;
    assert_eq!(
        (
            &st["events"]["shown"],
            &st["events"]["pointers_emitted"],
            &st["events"]["pointers_without_show"]
        ),
        (&json!(1), &json!(0), &json!(0))
    );

    let codex_payload = json!({
        "session_id": "sess-codex", "cwd": r, "hook_event_name": "PreToolUse",
        "tool_name": "Bash", "tool_input": { "command": format!("cat {long_rel}") }
    });
    run_hook_json(
        &[
            "hook",
            "codex",
            "PreToolUse",
            "--data-dir",
            d,
            "--today",
            TODAY,
        ],
        &codex_payload,
    )?;
    let st = status_json()?;
    assert_eq!(
        (
            &st["events"]["shown"],
            &st["events"]["pointers_emitted"],
            &st["events"]["pointers_without_show"]
        ),
        (&json!(2), &json!(1), &json!(1))
    );

    assert!(run_cli(&[
        "show",
        "long-map",
        "--repo",
        r,
        "--data-dir",
        d,
        "--today",
        TODAY
    ])?
    .status
    .success());
    let st = status_json()?;
    assert_eq!(
        (
            &st["events"]["manual_show"],
            &st["events"]["pointers_without_show"]
        ),
        (&json!(1), &json!(0))
    );
    Ok(())
}

#[test]
fn status_and_mcp_surface_sanitized_silence_reasons_and_cap_preserves_them(
) -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "feat/silence-reasons")?;
    let (r, d) = (path_str(&repo)?, path_str(&data)?);
    let (_, _, paths) = load_project(&repo, &data)?.ok_or("project not found")?;

    let empty_json: Value = serde_json::from_slice(
        &run_cli(&["status", "--repo", r, "--data-dir", d, "--format", "json"])?.stdout,
    )?;
    assert_eq!(empty_json["events"]["silent_reasons"], json!({}));
    let empty_plain = String::from_utf8(
        run_cli(&["status", "--repo", r, "--data-dir", d, "--format", "plain"])?.stdout,
    )?;
    assert!(!empty_plain.contains("Silence reasons:"));

    let secret = synthetic_gh_token();
    let poisoned = format!("note=secret-note-id path=/abs/path/secret.rs token={secret}");
    let log = EventLog::new(paths.state_dir.join("events.jsonl"));
    for (ts, detail) in [
        (10, "no matching notes"),
        (11, "no matching notes"),
        (12, "no matching notes"),
        (13, "no unshown matching notes"),
        (14, "agy PostToolUse missing overwrite base text"),
        (15, poisoned.as_str()),
    ] {
        log.append(EventEntry::new(
            ts,
            EventKind::Silent,
            None,
            Some("claude".to_owned()),
            Some("PreToolUse".to_owned()),
            detail.to_owned(),
        ))?;
    }

    let expected = json!({
        "missing overwrite base text": 1,
        "no matching notes": 3,
        "no unshown matching notes": 1,
        "other": 1,
    });
    let status_out = run_cli(&["status", "--repo", r, "--data-dir", d, "--format", "json"])?;
    assert!(status_out.status.success());
    let status_str = String::from_utf8(status_out.stdout)?;
    let status_json: Value = serde_json::from_str(&status_str)?;
    assert_eq!(status_json["events"]["silent"], json!(6));
    assert_eq!(status_json["events"]["silent_reasons"], expected);

    let plain_out = run_cli(&["status", "--repo", r, "--data-dir", d, "--format", "plain"])?;
    assert!(plain_out.status.success());
    let plain = String::from_utf8(plain_out.stdout)?;
    let lines: Vec<&str> = plain.lines().collect();
    let events_idx = lines
        .iter()
        .position(|line| line.starts_with("Events:"))
        .ok_or("missing Events line")?;
    assert_eq!(
        lines.get(events_idx + 1).copied(),
        Some(
            "Silence reasons: missing overwrite base text=1, no matching notes=3, no unshown matching notes=1, other=1"
        )
    );

    let mcp_rpc = call_mcp_tool(&repo, &data, "passdown_status", &json!({}))?;
    let mcp_text = mcp_rpc["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing MCP status text")?;
    let mcp_json: Value = serde_json::from_str(mcp_text)?;
    assert_eq!(mcp_json["events"]["silent_reasons"], expected);

    for rendered in [&status_str, &plain, mcp_text] {
        for forbidden in [
            "secret-note-id",
            "/abs/path/secret.rs",
            "agy PostToolUse",
            secret.as_str(),
        ] {
            assert!(!rendered.contains(forbidden), "leaked {forbidden:?}");
        }
    }

    // Force `cap_status_json` truncation and confirm `events.silent_reasons` stays valid.
    for idx in 0..160 {
        let name = format!("corrupt-{idx:03}-{}.md", "x".repeat(48));
        write_file(&paths.notes_dir.join(name), "not valid frontmatter")?;
    }
    let capped_rpc = call_mcp_tool(&repo, &data, "passdown_status", &json!({}))?;
    let capped_text = capped_rpc["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing capped MCP status text")?;
    assert!(capped_text.len() <= MAX_MCP_REPLY_BYTES);
    let capped_json: Value = serde_json::from_str(capped_text)?;
    assert_eq!(capped_json["truncated"], json!(true));
    assert_eq!(capped_json["events"]["silent_reasons"], expected);
    Ok(())
}

#[test]
fn shared_note_by_path_logs_manual_show_and_clears_pointer() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "feat/shared-show")?;
    let (r, d) = (path_str(&repo)?, path_str(&data)?);
    let src_text = "pub fn shared_target() {}\n";
    write_file(&repo.join("src/shared.rs"), src_text)?;

    let checked_day: CalendarDate = TODAY.parse()?;
    let shared_note = Note {
        header: NoteHeader {
            id: NoteId::parse("shared-ptr")?,
            label: Label::Why,
            evidence: Evidence::Measured,
            owner: "team".to_owned(),
            author: "teammate".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Team,
            created: checked_day,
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
                file_sha256: Some(passdown::section::sha256_normalized(src_text)),
                quotes: vec!["pub fn shared_target() {}".to_owned()],
                section: None,
                command_claim: None,
                symbol: None,
            }],
        },
        body: "Shared reason body.".to_owned(),
    };
    let shared_path = repo.join(".passdown/notes/shared-ptr.md");
    write_file(&shared_path, &passdown::note::serialize_note(&shared_note)?)?;

    let (_, _, paths) = load_project(&repo, &data)?.ok_or("project not found")?;
    let log = EventLog::new(paths.state_dir.join("events.jsonl"));
    log.append(EventEntry::new(
        100,
        EventKind::Shown,
        Some("shared-ptr".to_owned()),
        Some("codex".to_owned()),
        Some("PreToolUse".to_owned()),
        "verdict=valid delivery=pointers_only".to_owned(),
    ))?;

    let before: Value = serde_json::from_slice(
        &run_cli(&["status", "--repo", r, "--data-dir", d, "--format", "json"])?.stdout,
    )?;
    assert_eq!(before["events"]["pointers_emitted"], json!(1));
    assert_eq!(before["events"]["pointers_without_show"], json!(1));
    assert_eq!(before["events"]["manual_show"], json!(0));

    let show_out = run_cli(&[
        "show",
        path_str(&shared_path)?,
        "--repo",
        r,
        "--data-dir",
        d,
        "--today",
        TODAY,
    ])?;
    assert!(show_out.status.success());

    let entries = log.read_all()?;
    assert!(entries
        .iter()
        .any(|e| e.kind == EventKind::ManualShow && e.note_id.as_deref() == Some("shared-ptr")));
    let after: Value = serde_json::from_slice(
        &run_cli(&["status", "--repo", r, "--data-dir", d, "--format", "json"])?.stdout,
    )?;
    assert_eq!(after["events"]["manual_show"], json!(1));
    assert_eq!(after["events"]["pointers_emitted"], json!(1));
    assert_eq!(after["events"]["pointers_without_show"], json!(0));
    Ok(())
}

#[test]
fn hub_empty_uses_neutral_tones_and_hides_secret_repo_name() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let secret = synthetic_gh_token();
    let repo_dir = tmp.path().join(&secret);
    fs::create_dir_all(&repo_dir)?;
    let repo = RepoInfo {
        worktree_root: repo_dir.clone(),
        git_dir: repo_dir.join(".git"),
        common_dir: repo_dir.join(".git"),
        branch: Some("main".to_owned()),
        remote_url: None,
        project_id: "0123456789abcdef".to_owned(),
    };
    let html = render_hub_html(&HubOptions {
        repo: &repo,
        notes: &[],
        corrupt: &[],
        events: &[],
        event_summary: &EventSummary::default(),
        today: TODAY.parse::<CalendarDate>()?,
    });
    assert!(!html.contains(&secret));
    assert!(html.contains("<h1>Project <code>0123456789abcdef</code></h1>"));
    assert!(html.contains(
        "tone-neutral\"><dt class=\"stat-label\">Verified</dt><dd class=\"stat-value\">0</dd>"
    ));
    assert!(html.contains(
        "tone-neutral\"><dt class=\"stat-label\">Shown</dt><dd class=\"stat-value\">0</dd>"
    ));
    assert!(html.contains(
        "tone-neutral\"><dt class=\"stat-label\">Saved</dt><dd class=\"stat-value\">0</dd>"
    ));
    assert!(!html.contains("class=\"stat-card tone-ok\""));
    assert!(!html.contains("class=\"note-card tone-ok\""));
    assert!(html.contains("min-width: 0;"));
    assert!(html.contains("overflow-wrap: anywhere;"));
    assert!(html.contains(".hub-header .meta code:last-child { white-space: nowrap; }"));
    assert!(html.contains("min-height: 24px;"));
    assert!(html.contains("tabular-nums"));
    assert!(html.contains("scroll-margin-top: 1rem;"));
    assert!(html.contains(".table-wrap + .meta { margin-top: 0.65rem; }"));
    assert!(html.contains("white-space: nowrap;"));
    assert!(html.contains("th.nowrap, td.nowrap, td.nowrap code"));
    assert!(html.contains("justify-content: flex-end;"));
    assert!(html.contains(".stats-grid.overview-grid"));
    assert!(html.contains("th.id-col, td.id-col"));
    assert!(html.contains(".hook-table td.num"));
    assert!(html.contains(".nowrap { white-space: nowrap; }"));
    Ok(())
}

#[test]
fn open_hub_singular_attention_grammar_and_hook_table_cards() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;
    let checked_day: CalendarDate = TODAY.parse()?;
    let stale_note = Note {
        header: NoteHeader {
            id: NoteId::parse("one-stale-note")?,
            label: Label::Why,
            evidence: Evidence::Measured,
            owner: "self".to_owned(),
            author: "agent".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Private,
            created: checked_day,
            last_worked_on: None,
            expires: None,
            links: Vec::new(),
            trigger_phrases: Vec::new(),
            not_read: Vec::new(),
            pinned_to: vec![PinTarget {
                kind: PinKind::File,
                value: "src/missing.rs".to_owned(),
            }],
            sources: vec![Source {
                kind: SourceKind::Code,
                location: "src/missing.rs".to_owned(),
                version: None,
                file_sha256: Some("0".repeat(64)),
                quotes: vec!["line".to_owned()],
                section: None,
                command_claim: None,
                symbol: None,
            }],
        },
        body: "Should stay hidden.".to_owned(),
    };
    let repo_info = RepoInfo {
        worktree_root: repo,
        git_dir: tmp.path().join(".git"),
        common_dir: tmp.path().join(".git"),
        branch: Some("main".to_owned()),
        remote_url: None,
        project_id: "0123456789abcdef".to_owned(),
    };
    let events = [EventEntry::new(
        1,
        EventKind::HookSeen,
        None,
        Some("claude".to_owned()),
        Some("PostToolUseFailure".to_owned()),
        "ok".to_owned(),
    )];
    let html = render_hub_html(&HubOptions {
        repo: &repo_info,
        notes: &[stale_note],
        corrupt: &[],
        events: &events,
        event_summary: &EventSummary {
            total: 1,
            hook_seen: 1,
            ..EventSummary::default()
        },
        today: checked_day,
    });
    assert!(html.contains("<code>0</code> ready to review &middot; <code>1</code> needs attention before sharing &middot; <code>0</code> blocked by secret check."));
    assert!(html.contains("class=\"table-wrap hook-wrap\""));
    assert!(html.contains("<table class=\"hook-table\">"));
    assert!(html.contains(
        "<tr><td data-label=\"Agent\"><code>claude</code></td><td data-label=\"Event\"><code>PostToolUseFailure</code></td><td class=\"num\" data-label=\"Hook seen\">1</td><td class=\"num\" data-label=\"Silent\">0</td></tr>"
    ));
    assert!(html.contains("<td class=\"id-col\" data-label=\"ID\">"));
    assert!(!html.contains("Should stay hidden."));
    Ok(())
}

fn make_cmd_claim_note(
    id: &str,
    sources: Vec<Source>,
    checked_day: CalendarDate,
) -> Result<Note, Box<dyn Error>> {
    Ok(Note {
        header: NoteHeader {
            id: NoteId::parse(id)?,
            label: Label::How,
            evidence: Evidence::Measured,
            owner: "self".to_owned(),
            author: "agent".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Private,
            created: checked_day,
            last_worked_on: Some(checked_day),
            expires: None,
            links: Vec::new(),
            trigger_phrases: Vec::new(),
            not_read: Vec::new(),
            pinned_to: vec![PinTarget {
                kind: PinKind::Command,
                value: "cargo test".to_owned(),
            }],
            sources,
        },
        body: "Check test failure output.".to_owned(),
    })
}

fn init_hub_git_repo(repo: &Path) -> Result<(RepoInfo, String), Box<dyn Error>> {
    write_file(&repo.join("src/a.rs"), "pub fn a() {}\n")?;
    for args in [
        &["init", "-b", "main"][..],
        &["add", "src/a.rs"][..],
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-m",
            "init",
        ][..],
    ] {
        let status = Command::new("git").current_dir(repo).args(args).status()?;
        assert!(status.success(), "git {args:?} failed");
    }
    let repo_info = discover_repo(repo)?.ok_or("missing repo info")?;
    let tree_hash = passdown::truth_check::compute_repo_tree_hash(repo)?;
    Ok((repo_info, tree_hash))
}

#[test]
fn open_hub_failed_command_preview_label_and_external_combo_attention() -> Result<(), Box<dyn Error>>
{
    use passdown::note::CommandClaim;

    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let (repo_info, tree_hash) = init_hub_git_repo(&repo)?;
    let checked_day: CalendarDate = TODAY.parse()?;

    let cmd_src = Source {
        kind: SourceKind::Command,
        location: "cargo test".to_owned(),
        version: None,
        file_sha256: None,
        quotes: Vec::new(),
        section: None,
        command_claim: Some(CommandClaim {
            exit_code: 101,
            git_tree_hash: tree_hash,
        }),
        symbol: None,
    };

    let cmd_fail = make_cmd_claim_note("cmd-fail-only", vec![cmd_src.clone()], checked_day)?;
    let cmd_html = render_hub_html(&HubOptions {
        repo: &repo_info,
        notes: &[cmd_fail],
        corrupt: &[],
        events: &[],
        event_summary: &EventSummary::default(),
        today: checked_day,
    });
    assert!(cmd_html.contains(
        "<summary aria-label=\"Note text (command failed) for cmd-fail-only\">Note text (command failed)</summary>"
    ));
    assert!(!cmd_html.contains("Verified note text"));
    assert!(cmd_html.contains(
        "<code>1</code> stale, changed, failed-command, or secret-blocked &middot; <code>0</code> wrong &middot; <code>0</code> corrupt file(s)."
    ));
    assert!(cmd_html.contains("<span class=\"badge badge-warn\">Command failed</span>"));

    let ext_combo = make_cmd_claim_note(
        "ext-and-cmd-fail",
        vec![
            Source {
                kind: SourceKind::External,
                location: "https://docs.example.test/runbook".to_owned(),
                version: Some("v1".to_owned()),
                file_sha256: None,
                quotes: vec!["Run tests before release.".to_owned()],
                section: None,
                command_claim: None,
                symbol: None,
            },
            cmd_src,
        ],
        checked_day,
    )?;
    let combo_html = render_hub_html(&HubOptions {
        repo: &repo_info,
        notes: &[ext_combo],
        corrupt: &[],
        events: &[],
        event_summary: &EventSummary::default(),
        today: checked_day,
    });
    assert!(!combo_html.contains("Unchecked offline"));
    assert!(combo_html.contains("<span class=\"badge badge-danger\">Pointers only</span>"));
    assert!(combo_html.contains(
        "<li class=\"attention-row tone-danger\"><a class=\"attention-link\" href=\"#note-ext-and-cmd-fail\">"
    ));
    assert!(combo_html.contains(
        "<span class=\"reason\">https://docs.example.test/runbook: outside source cannot be checked offline; command failed (exit_code=101) on current git tree: cargo test</span>"
    ));
    assert!(combo_html.contains(
        "<code>1</code> stale, changed, failed-command, or secret-blocked &middot; <code>0</code> wrong &middot; <code>0</code> corrupt file(s)."
    ));
    Ok(())
}

fn attention_row_reason(html: &str, note_id: &str) -> Result<String, Box<dyn Error>> {
    let marker = format!("href=\"#note-{note_id}\"");
    let row_start = html
        .find(&marker)
        .ok_or_else(|| format!("missing attention row for {note_id}"))?;
    let row_end = html[row_start..]
        .find("</li>")
        .map(|off| row_start + off)
        .ok_or("unclosed attention row")?;
    let row = &html[row_start..row_end];
    let reason_tag = "<span class=\"reason\">";
    let start = row
        .find(reason_tag)
        .map(|off| off + reason_tag.len())
        .ok_or("missing reason span")?;
    let end = row[start..]
        .find("</span>")
        .map(|off| start + off)
        .ok_or("unclosed reason span")?;
    Ok(row[start..end].to_owned())
}

fn changed_section_source(repo: &Path, rel: &str, quote: &str) -> Result<Source, Box<dyn Error>> {
    use passdown::note::SectionRef;
    use passdown::section::{find_section, sha256_normalized, split_sections};

    let initial = format!("# Intro\n\n{quote}\n\n# Other\n\nOld text.\n");
    write_file(
        &repo.join(rel),
        &format!("# Intro\n\n{quote}\n\n# Other\n\nUpdated text.\n"),
    )?;
    let sec_sha = find_section(&split_sections(rel, &initial), Some("Intro"))
        .ok_or("missing Intro section")?
        .sha256
        .clone();
    Ok(Source {
        kind: SourceKind::Code,
        location: rel.to_owned(),
        version: None,
        file_sha256: Some(sha256_normalized(&initial)),
        quotes: vec![quote.to_owned()],
        section: Some(SectionRef {
            heading: Some("Intro".to_owned()),
            sha256: sec_sha,
        }),
        command_claim: None,
        symbol: None,
    })
}

#[test]
fn open_hub_attention_dedupes_caps_and_omits_passing_command_notice() -> Result<(), Box<dyn Error>>
{
    use passdown::note::CommandClaim;

    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let (repo_info, tree_hash) = init_hub_git_repo(&repo)?;
    let checked_day: CalendarDate = TODAY.parse()?;

    let dup_and_pass = make_cmd_claim_note(
        "dup-pass-hub",
        vec![
            changed_section_source(&repo, "docs/alpha.md", "Alpha rule.")?,
            changed_section_source(&repo, "docs/beta.md", "Beta rule.")?,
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
        ],
        checked_day,
    )?;
    let long_fail = make_cmd_claim_note(
        "long-fail-hub",
        vec![Source {
            kind: SourceKind::Command,
            location: format!("cargo test -- {}", "segment/".repeat(40)),
            version: None,
            file_sha256: None,
            quotes: Vec::new(),
            section: None,
            command_claim: Some(CommandClaim {
                exit_code: 101,
                git_tree_hash: tree_hash,
            }),
            symbol: None,
        }],
        checked_day,
    )?;

    let html = render_hub_html(&HubOptions {
        repo: &repo_info,
        notes: &[dup_and_pass, long_fail],
        corrupt: &[],
        events: &[],
        event_summary: &EventSummary::default(),
        today: checked_day,
    });
    let dup_reason = attention_row_reason(&html, "dup-pass-hub")?;
    assert_eq!(
        dup_reason.matches("file changed since").count(),
        1,
        "{dup_reason}"
    );
    assert!(
        !dup_reason.contains("command succeeded (exit_code=0)"),
        "{dup_reason}"
    );
    let card_start = html
        .find("id=\"note-dup-pass-hub\"")
        .ok_or("missing dup-pass-hub card")?;
    let card_end = html[card_start..]
        .find("</li>")
        .map(|off| card_start + off)
        .ok_or("unclosed card")?;
    assert!(html[card_start..card_end].contains("command succeeded (exit_code=0)"));

    let long_reason = attention_row_reason(&html, "long-fail-hub")?;
    assert!(long_reason.ends_with("..."), "{long_reason}");
    assert!(
        long_reason.chars().count() <= 243,
        "len={} reason={long_reason}",
        long_reason.chars().count()
    );
    Ok(())
}

#[test]
fn open_hub_embeds_base64_geist_and_paper_mono_with_strict_csp_and_ofl_notice(
) -> Result<(), Box<dyn Error>> {
    assert_eq!(encode_base64(b"")?, "");
    assert_eq!(encode_base64(b"f")?, "Zg==");
    assert_eq!(encode_base64(b"fo")?, "Zm8=");
    assert_eq!(encode_base64(b"foo")?, "Zm9v");
    assert_eq!(encode_base64(b"foob")?, "Zm9vYg==");
    assert_eq!(encode_base64(b"fooba")?, "Zm9vYmE=");
    assert_eq!(encode_base64(b"foobar")?, "Zm9vYmFy");

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let geist_b64 = encode_base64(&fs::read(
        repo_root.join("assets/fonts/geist/Geist[wght].woff2"),
    )?)?;
    let paper_mono_b64 = encode_base64(&fs::read(
        repo_root.join("assets/fonts/paper-mono/PaperMono[wght].woff2"),
    )?)?;

    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;
    let repo_info = RepoInfo {
        worktree_root: repo.clone(),
        git_dir: repo.join(".git"),
        common_dir: repo.join(".git"),
        branch: Some("main".to_owned()),
        remote_url: None,
        project_id: "0123456789abcdef".to_owned(),
    };
    let html = render_hub_html(&HubOptions {
        repo: &repo_info,
        notes: &[],
        corrupt: &[],
        events: &[],
        event_summary: &EventSummary::default(),
        today: TODAY.parse()?,
    });

    assert!(html.contains(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; font-src data:; base-uri 'none'; form-action 'none'\">"
    ));
    let style_start = html.find("<style>").ok_or("missing <style>")?;
    let style_end = html.find("</style>").ok_or("missing </style>")?;
    let style = &html[style_start..style_end];
    assert!(style.contains("SIL Open Font License 1.1"));
    assert!(style.contains("THIRD-PARTY-NOTICES.txt"));
    assert!(style.contains(&format!(
        "font-family: \"Geist\";\n  src: url(\"data:font/woff2;base64,{geist_b64}\") format(\"woff2\");\n  font-weight: 100 900;"
    )));
    assert!(style.contains(&format!(
        "font-family: \"Paper Mono\";\n  src: url(\"data:font/woff2;base64,{paper_mono_b64}\") format(\"woff2\");\n  font-weight: 100 800;"
    )));
    assert!(style.contains("--font-sans: \"Geist\","));
    assert!(style.contains("--font-mono: \"Paper Mono\","));
    assert!(style.contains(".hook-table td::before {\n      content: attr(data-label);\n      font-family: var(--font-sans);"));
    assert!(!style.contains("http://"));
    assert!(!style.contains("https://"));
    Ok(())
}
