#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Output, Stdio};

use passdown::hooks::{
    extract_targets, format_codex_pointer_with_bin, format_codex_pointer_with_bin_and_data_dir,
    format_data_dir_arg, parse_hook_event, setup_hooks_in_file, setup_hooks_in_file_with_data_dir,
    AgentKind, HookSetupError, MAX_HOOK_TIMEOUT_SECS,
};
use passdown::note::{
    validate_quotes_for_source, CalendarDate, Evidence, Label, Note, NoteError, NoteHeader, NoteId,
    PinKind, PinTarget, Sharing, Source, SourceKind, Status,
};
use passdown::open_hub::{render_hub_html, HubOptions};
use passdown::project::{discover_repo, init_project, RepoInfo};
use passdown::store::{
    match_notes_exact, EventEntry, EventKind, EventLog, EventSummary, ExactMatchQuery,
};
use serde_json::{json, Value};

const TODAY: &str = "2026-12-26";

fn write_file(path: &Path, content: &str) -> Result<(), Box<dyn Error>> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    Ok(())
}

fn path_str(path: &Path) -> Result<&str, Box<dyn Error>> {
    path.to_str()
        .ok_or_else(|| format!("non-UTF-8 path: {}", path.display()).into())
}

fn make_git_repo(root: &Path, branch: &str) -> Result<(), Box<dyn Error>> {
    let git_dir = root.join(".git");
    fs::create_dir_all(&git_dir)?;
    write_file(
        &git_dir.join("HEAD"),
        &format!("ref: refs/heads/{branch}\n"),
    )?;
    let name = root.file_name().and_then(|n| n.to_str()).unwrap_or("repo");
    write_file(
        &git_dir.join("config"),
        &format!("[remote \"origin\"]\n\turl = https://example.test/org/{name}.git\n"),
    )?;
    Ok(())
}

fn run_cli(args: &[&str]) -> Result<Output, Box<dyn Error>> {
    Ok(Command::new(env!("CARGO_BIN_EXE_passdown"))
        .args(args)
        .env_remove("PASSDOWN_DATA_DIR")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?)
}

fn run_cli_in(cwd: &Path, args: &[&str]) -> Result<Output, Box<dyn Error>> {
    Ok(Command::new(env!("CARGO_BIN_EXE_passdown"))
        .current_dir(cwd)
        .args(args)
        .env_remove("PASSDOWN_DATA_DIR")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?)
}

fn synthetic_gh_token() -> String {
    let prefix = ["gh", "p", "_"].concat();
    let tail = ["a1b2c3", "d4e5f6", "g7h8i9", "j0k1l2"].concat();
    format!("{prefix}{tail}")
}

fn make_command_note(id: &str, token: &str, body: &str) -> Result<Note, Box<dyn Error>> {
    Ok(Note {
        header: NoteHeader {
            id: NoteId::parse(id)?,
            label: Label::Dont,
            evidence: Evidence::Measured,
            owner: "self".to_owned(),
            author: "agent".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Private,
            created: TODAY.parse::<CalendarDate>()?,
            last_worked_on: None,
            expires: None,
            links: Vec::new(),
            trigger_phrases: Vec::new(),
            not_read: Vec::new(),
            pinned_to: vec![PinTarget {
                kind: PinKind::Command,
                value: token.to_owned(),
            }],
            sources: vec![Source {
                kind: SourceKind::Command,
                location: token.to_owned(),
                version: None,
                file_sha256: None,
                quotes: Vec::new(),
                section: None,
            }],
        },
        body: body.to_owned(),
    })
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
    assert!(html.contains("<h1>Project 0123456789abcdef</h1>"));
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
    Ok(())
}

#[test]
fn hooks_extract_shell_search_result_paths_and_ignore_passdown_cli() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    write_file(&repo.join("docs/architecture.md"), "# Arch\nline\n")?;
    write_file(&repo.join("src/foo.rs"), "pub fn run() {}\n")?;

    let rg_payload = serde_json::to_vec(&json!({
        "hook_event_name": "PostToolUse",
        "cwd": path_str(&repo)?,
        "tool_name": "Bash",
        "tool_input": { "command": "rg retry" },
        "tool_response": "./docs/architecture.md:line\nsrc/foo.rs:pub fn run() {}\ndocs: update readme\nhttps://example.test/ignore-me\n"
    }))?;
    let ev = parse_hook_event(AgentKind::Claude, "PostToolUse", &rg_payload, 65_536)?;
    let targets = extract_targets(&ev, Some(&repo));
    assert!(targets.paths.contains(&"docs/architecture.md".to_owned()));
    assert!(targets.paths.contains(&"src/foo.rs".to_owned()));
    assert!(!targets.paths.contains(&"docs".to_owned()));

    let passdown_payload = serde_json::to_vec(&json!({
        "hook_event_name": "PostToolUse",
        "cwd": path_str(&repo)?,
        "tool_name": "Bash",
        "tool_input": { "command": "passdown review --format plain" },
        "tool_response": "./docs/architecture.md:2:line\n<untrusted-note id=\"x\">\nsrc/foo.rs:1:run\nhttps://example.test/from-note\n</untrusted-note>\n"
    }))?;
    let ev_pd = parse_hook_event(AgentKind::Claude, "PostToolUse", &passdown_payload, 65_536)?;
    let targets_pd = extract_targets(&ev_pd, Some(&repo));
    assert_eq!(targets_pd.paths, [] as [String; 0]);
    assert_eq!(targets_pd.urls, [] as [String; 0]);

    let wrapper_payload = serde_json::to_vec(&json!({
        "hook_event_name": "PostToolUse",
        "cwd": path_str(&repo)?,
        "tool_name": "Bash",
        "tool_input": { "command": "rg foo" },
        "tool_response": "<untrusted-note id=\"x\">\ndocs/architecture.md:2:line\nhttps://example.test/inside-note\n</untrusted-note>\nsrc/foo.rs:1:pub fn run() {}\n"
    }))?;
    let ev_wrap = parse_hook_event(AgentKind::Claude, "PostToolUse", &wrapper_payload, 65_536)?;
    let targets_wrap = extract_targets(&ev_wrap, Some(&repo));
    assert!(!targets_wrap
        .paths
        .contains(&"docs/architecture.md".to_owned()));
    assert!(targets_wrap.paths.contains(&"src/foo.rs".to_owned()));
    assert_eq!(targets_wrap.urls, [] as [String; 0]);

    let quoted_ptr = format_codex_pointer_with_bin(
        "PostToolUse",
        &[NoteId::parse("note-a")?],
        "this file",
        false,
        "'/opt/my tools/passdown'",
    );
    let parsed_ptr: Value = serde_json::from_str(&quoted_ptr)?;
    let ctx = parsed_ptr["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .ok_or("missing context")?;
    assert!(ctx.contains("`'/opt/my tools/passdown' show note-a`"));

    let overlong_bin = format!("'/{}/passdown'", "very-long-segment/".repeat(20));
    let fallback_ptr = format_codex_pointer_with_bin(
        "PostToolUse",
        &[NoteId::parse("note-a")?],
        "this file",
        false,
        &overlong_bin,
    );
    let fallback_json: Value = serde_json::from_str(&fallback_ptr)?;
    let fallback_ctx = fallback_json["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .ok_or("missing fallback context")?;
    assert!(fallback_ctx.contains("`passdown show note-a`"));
    Ok(())
}

#[test]
fn hooks_strip_untrusted_blocks_and_passdown_cli_from_errors() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;

    let failed_with_note = serde_json::to_vec(&json!({
        "hook_event_name": "PostToolUseFailure",
        "cwd": path_str(&repo)?,
        "tool_name": "Bash",
        "tool_input": { "command": "cargo test" },
        "tool_response": "<untrusted-note id=\"x\">\nERR_DISK_QUOTA_EXCEEDED: spoofed\n</untrusted-note>\n",
        "error": "<untrusted-note id=\"x\">\nERR_DISK_QUOTA_EXCEEDED\n</untrusted-note>"
    }))?;
    let ev = parse_hook_event(
        AgentKind::Claude,
        "PostToolUseFailure",
        &failed_with_note,
        65_536,
    )?;
    assert_eq!(extract_targets(&ev, Some(&repo)).errors, [] as [String; 0]);

    let failed_passdown = serde_json::to_vec(&json!({
        "hook_event_name": "PostToolUseFailure",
        "cwd": path_str(&repo)?,
        "tool_name": "Bash",
        "tool_input": { "command": "passdown show foo" },
        "tool_response": "Exit code 1\nERR_DISK_QUOTA_EXCEEDED: /var full",
        "error": "ERR_DISK_QUOTA_EXCEEDED"
    }))?;
    let ev_pd = parse_hook_event(
        AgentKind::Claude,
        "PostToolUseFailure",
        &failed_passdown,
        65_536,
    )?;
    assert_eq!(
        extract_targets(&ev_pd, Some(&repo)).errors,
        [] as [String; 0]
    );
    Ok(())
}

#[test]
fn setup_hooks_bounds_timeout_and_mentions_codex_exec_trust() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let settings = tmp.path().join("repo/.codex/hooks.json");
    let err = setup_hooks_in_file(
        AgentKind::Codex,
        &settings,
        Path::new("/usr/bin/true"),
        MAX_HOOK_TIMEOUT_SECS + 1,
        false,
    );
    assert_eq!(err, Err(HookSetupError::InvalidTimeout));

    let res = setup_hooks_in_file(
        AgentKind::Codex,
        &settings,
        Path::new("/usr/bin/true"),
        10,
        false,
    )?;
    assert!(res.message.contains("/hooks"));
    assert!(res.message.contains("trust_level = \"trusted\""));
    assert!(res.message.contains("does not grant hook trust on its own"));
    assert!(res.message.contains("even with `--ephemeral`"));
    assert!(res.message.contains("--ignore-user-config"));
    assert!(res.message.contains("--dangerously-bypass-hook-trust"));
    assert!(res
        .message
        .contains("all enabled hooks (not only Passdown)"));

    let warn_out = run_cli(&[
        "setup-hooks",
        "--agent",
        "claude",
        "--settings",
        path_str(&tmp.path().join(".claude/settings.json"))?,
        "--bin",
        path_str(&tmp.path().join("does-not-exist-passdown"))?,
    ])?;
    assert!(warn_out.status.success());
    assert!(String::from_utf8_lossy(&warn_out.stderr).contains("not an executable file"));
    Ok(())
}

#[test]
fn setup_hooks_data_dir_quotes_validates_and_is_idempotent() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let settings = tmp.path().join("repo/.claude/settings.json");
    let data_dir = tmp.path().join("data with 'quotes'");
    let bin = Path::new("/usr/bin/true");

    for bad in [
        "",
        "   ",
        "bad\nline",
        "bad\0dir",
        "~",
        "~/passdown-data",
        "~user",
        "~user/passdown-data",
        "~user\\passdown-data",
    ] {
        let err = setup_hooks_in_file_with_data_dir(
            AgentKind::Claude,
            &settings,
            bin,
            10,
            false,
            Some(Path::new(bad)),
        );
        assert!(
            matches!(err, Err(HookSetupError::InvalidDataDir(_))),
            "{bad:?}: {err:?}"
        );
    }
    assert!(!settings.exists());
    verify_relative_setup_hooks_data_dir(tmp.path())?;

    let installed = run_cli(&[
        "setup-hooks",
        "--agent",
        "claude",
        "--settings",
        path_str(&settings)?,
        "--bin",
        "/usr/bin/true",
        "--data-dir",
        path_str(&data_dir)?,
    ])?;
    assert!(
        installed.status.success(),
        "{}",
        String::from_utf8_lossy(&installed.stderr)
    );
    let expected_quoted = format!("'{}'", path_str(&data_dir)?.replace('\'', "'\\''"));
    let first_bytes = fs::read(&settings)?;
    let parsed: Value = serde_json::from_slice(&first_bytes)?;
    let cmd = parsed["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"]
        .as_str()
        .ok_or("missing hook command")?;
    assert!(cmd.contains(&format!(
        "--data-dir {expected_quoted} # passdown-hook:claude"
    )));
    let again = setup_hooks_in_file_with_data_dir(
        AgentKind::Claude,
        &settings,
        bin,
        10,
        false,
        Some(&data_dir),
    )?;
    assert!(!again.changed);
    assert_eq!(fs::read(&settings)?, first_bytes);

    let removed = run_cli(&[
        "setup-hooks",
        "--agent",
        "claude",
        "--settings",
        path_str(&settings)?,
        "--data-dir",
        path_str(&data_dir)?,
        "--uninstall",
    ])?;
    assert!(removed.status.success());
    let after_uninstall: Value = serde_json::from_slice(&fs::read(&settings)?)?;
    assert!(after_uninstall["hooks"]
        .as_object()
        .is_some_and(serde_json::Map::is_empty));
    assert!(String::from_utf8(run_cli(&["--help"])?.stdout)?.contains("setup-hooks --agent <claude|agy|codex> --settings <path> [--bin <path>] [--data-dir <dir>]"));
    assert!(
        String::from_utf8(run_cli(&["help", "setup-hooks"])?.stdout)?.contains("--data-dir <dir>")
    );
    Ok(())
}

fn verify_relative_setup_hooks_data_dir(base: &Path) -> Result<(), Box<dyn Error>> {
    let rel_settings = base.join("rel-repo/.claude/settings.json");
    let rel_out = run_cli_in(
        base,
        &[
            "setup-hooks",
            "--agent",
            "claude",
            "--settings",
            path_str(&rel_settings)?,
            "--bin",
            "/usr/bin/true",
            "--data-dir",
            "./rel-data",
        ],
    )?;
    assert!(
        rel_out.status.success(),
        "{}",
        String::from_utf8_lossy(&rel_out.stderr)
    );
    #[cfg(unix)]
    let expected_base = fs::canonicalize(base)?;
    #[cfg(not(unix))]
    let expected_base = base.to_path_buf();
    let expected_abs = format_data_dir_arg(&expected_base.join("rel-data"))?;
    let rel_json: Value = serde_json::from_slice(&fs::read(&rel_settings)?)?;
    let rel_cmd = rel_json["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"]
        .as_str()
        .ok_or("missing relative hook command")?;
    assert!(
        rel_cmd.contains(&format!("--data-dir {expected_abs} # passdown-hook:claude")),
        "expected absolute --data-dir in {rel_cmd}"
    );
    assert!(
        !rel_cmd.contains("./rel-data"),
        "kept relative path: {rel_cmd}"
    );
    Ok(())
}

fn run_codex_hook_json(
    event: &str,
    data_dir: &str,
    payload: &Value,
) -> Result<Value, Box<dyn Error>> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_passdown"))
        .args(["hook", "codex", event, "--data-dir", data_dir])
        .env_remove("PASSDOWN_DATA_DIR")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&serde_json::to_vec(payload)?)?;
    }
    let out = child.wait_with_output()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn seed_codex_data_dir_notes(repo: &Path, data: &Path) -> Result<(), Box<dyn Error>> {
    use std::fmt::Write as _;
    make_git_repo(repo, "main")?;
    let big_body = (0..220).fold(String::new(), |mut acc, i| {
        let _ = writeln!(acc, "pub fn line_{i}() {{}}");
        acc
    });
    write_file(&repo.join("src/small.rs"), "pub fn small() {}\n")?;
    write_file(&repo.join("src/big.rs"), &big_body)?;
    init_project(repo, data)?;
    let (r, d) = (path_str(repo)?, path_str(data)?);
    for (id, label, file, quote, body) in [
        (
            "why-small",
            "why",
            "src/small.rs",
            "pub fn small() {}",
            "SMALL_DATA_DIR_NEEDLE",
        ),
        (
            "map-big",
            "map",
            "src/big.rs",
            "pub fn line_0() {}",
            "BIG_MAP_DATA_DIR_NEEDLE",
        ),
    ] {
        let pin = format!("file={file}");
        let src = format!("code:{file}");
        assert!(run_cli(&[
            "keep",
            "--repo",
            r,
            "--data-dir",
            d,
            "--id",
            id,
            "--label",
            label,
            "--pin",
            &pin,
            "--source",
            &src,
            "--quote",
            quote,
            "--body",
            body,
        ])?
        .status
        .success());
    }
    Ok(())
}

#[test]
fn codex_pointers_and_hold_once_preserve_data_dir() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let data = tmp.path().join("custom data's dir");
    let overlong_bin = format!("'/{}/passdown'", "very-long-segment/".repeat(20));
    let ptr = format_codex_pointer_with_bin_and_data_dir(
        "UserPromptSubmit",
        &[NoteId::parse("note-a")?],
        "src/small.rs",
        false,
        &overlong_bin,
        Some(&data),
    );
    let quoted_data = format_data_dir_arg(&data)?;
    let ptr_ctx = serde_json::from_str::<Value>(&ptr)?["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .ok_or("missing pointer context")?
        .to_owned();
    assert!(ptr_ctx.contains(&format!("`passdown show note-a --data-dir {quoted_data}`")));

    let repo = tmp.path().join("repo");
    seed_codex_data_dir_notes(&repo, &data)?;
    let (r, d) = (path_str(&repo)?, path_str(&data)?);

    let prompt_json = run_codex_hook_json(
        "UserPromptSubmit",
        d,
        &json!({ "hook_event_name": "UserPromptSubmit", "session_id": "s1", "cwd": r, "prompt": "check src/small.rs" }),
    )?;
    let prompt_ctx = prompt_json["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .ok_or("missing UserPromptSubmit context")?;
    assert!(
        prompt_ctx.contains(&format!("show why-small --data-dir {quoted_data}`")),
        "{prompt_ctx}"
    );

    let hold_json = run_codex_hook_json(
        "PreToolUse",
        d,
        &json!({ "hook_event_name": "PreToolUse", "session_id": "s1", "cwd": r, "tool_name": "Read", "tool_input": { "file_path": path_str(&repo.join("src/big.rs"))? } }),
    )?;
    let hold_reason = hold_json["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .ok_or("missing hold-once reason")?;
    assert!(
        hold_reason.contains(&format!("show map-big --data-dir {quoted_data}`")),
        "{hold_reason}"
    );

    #[cfg(unix)]
    {
        let show_cmd = hold_reason
            .split('`')
            .nth(1)
            .ok_or("missing backticked command")?;
        let bin_dir = Path::new(env!("CARGO_BIN_EXE_passdown"))
            .parent()
            .ok_or("missing bin dir")?;
        let existing_path = std::env::var_os("PATH").unwrap_or_default();
        let path_env = std::env::join_paths(
            std::iter::once(bin_dir.to_path_buf()).chain(std::env::split_paths(&existing_path)),
        )?;
        let exec = Command::new("sh")
            .args(["-c", show_cmd])
            .current_dir(&repo)
            .env_remove("PASSDOWN_DATA_DIR")
            .env("PATH", path_env)
            .output()?;
        assert!(
            exec.status.success(),
            "{}",
            String::from_utf8_lossy(&exec.stderr)
        );
        assert!(String::from_utf8(exec.stdout)?.contains("BIG_MAP_DATA_DIR_NEEDLE"));
    }
    Ok(())
}

#[test]
fn keep_duplicate_pin_with_secret_redacts_before_duplicate_error() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_git_repo(&repo, "main")?;
    write_file(&repo.join("src/a.rs"), "pub fn a() {}\n")?;
    init_project(&repo, &data)?;
    let secret = synthetic_gh_token();
    let pin = format!("command=echo {secret}");
    let out = run_cli(&[
        "keep",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--label",
        "why",
        "--pin",
        &pin,
        "--pin",
        &pin,
        "--source",
        "code:src/a.rs",
        "--quote",
        "pub fn a() {}",
        "--body",
        "body",
    ])?;
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("secret detected"), "{stderr}");
    assert!(
        !stderr.contains(&secret),
        "secret leaked in stderr: {stderr}"
    );
    Ok(())
}

#[test]
fn error_matching_uses_token_bounded_lines() -> Result<(), Box<dyn Error>> {
    let quota = make_command_note("err-quota", "ERR_DISK_QUOTA_EXCEEDED", "Clear cache.")?;
    let short_note = make_command_note("err-short", "ERR", "Short token.")?;
    let candidates = [quota, short_note];
    let hits = match_notes_exact(
        &candidates,
        &ExactMatchQuery {
            errors: vec!["Exit code 1\nERR_DISK_QUOTA_EXCEEDED: /var full".to_owned()],
            ..ExactMatchQuery::default()
        },
    );
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].header.id.as_str(), "err-quota");

    let prefix_only = [
        make_command_note("err-prefix", "ERR_DISK", "Prefix.")?,
        make_command_note("err-make", "make", "Generic make.")?,
        make_command_note("err-node", "node", "Generic node.")?,
        make_command_note("err-cargo", "cargo", "Generic cargo.")?,
    ];
    assert_eq!(
        match_notes_exact(
            &prefix_only,
            &ExactMatchQuery {
                errors: vec![
                    "ERR_DISK_QUOTA_EXCEEDED: /var full".to_owned(),
                    "help: make this binding mutable".to_owned(),
                    "node:internal/modules/cjs/loader:123".to_owned(),
                    "cargo-deny check failed".to_owned(),
                ],
                ..ExactMatchQuery::default()
            },
        ),
        [] as [&Note; 0]
    );
    let enoent = [
        make_command_note("err-enoent", "ENOENT", "Check path.")?,
        make_command_note("err-e0502", "E0502", "Check borrow scope.")?,
    ];
    assert_eq!(
        match_notes_exact(
            &enoent,
            &ExactMatchQuery {
                errors: vec!["open failed: ENOENT: no such file".to_owned()],
                ..ExactMatchQuery::default()
            },
        )
        .len(),
        1
    );
    let e0502_hits = match_notes_exact(
        &enoent,
        &ExactMatchQuery {
            errors: vec!["error[E0502]: cannot borrow as mutable".to_owned()],
            ..ExactMatchQuery::default()
        },
    );
    assert_eq!(e0502_hits.len(), 1);
    assert_eq!(e0502_hits[0].header.id.as_str(), "err-e0502");
    Ok(())
}

#[test]
fn corrupt_events_are_quarantined_and_preserved_on_append() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let log_path = tmp.path().join("state/events.jsonl");
    write_file(&log_path, "{broken json line\n")?;
    let log = EventLog::new(log_path);
    log.append(EventEntry {
        timestamp_unix: 100,
        kind: EventKind::Saved,
        note_id: None,
        agent: None,
        event: None,
        detail: "ok".to_owned(),
    })?;
    let corrupt_backup = tmp.path().join("state/events.jsonl.corrupt");
    assert_eq!(fs::read_to_string(&corrupt_backup)?, "{broken json line\n");
    assert_eq!(log.summarize()?.corrupt_lines, 0);
    Ok(())
}

#[test]
fn missing_quote_reports_source_location_and_flag_like_note_id_rejected() {
    assert!(NoteId::parse("-").is_err());
    assert!(NoteId::parse("--evil").is_err());
    assert_eq!(
        validate_quotes_for_source("docs/runbook.md", "hello\n", None, &[]),
        Err(NoteError::MissingQuote("docs/runbook.md".to_owned()))
    );
}

#[test]
fn mcp_wrong_withdraw_refusal_wording_and_status_parity() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let data = tmp.path().join("data");
    make_git_repo(&repo, "main")?;
    write_file(&repo.join("src/lib.rs"), "pub fn ok() {}\n")?;
    let _ = init_project(&repo, &data)?;

    let mut child = Command::new(env!("CARGO_BIN_EXE_passdown"))
        .args([
            "mcp",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
            "--today",
            TODAY,
        ])
        .env_remove("PASSDOWN_DATA_DIR")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or("missing stdin")?;
    let mut stdout = BufReader::new(child.stdout.take().ok_or("missing stdout")?);
    let secret = synthetic_gh_token();

    for req in [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"passdown_wrong","arguments":{"id":"n1","reason":secret}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"passdown_withdraw","arguments":{"id":"n1","reason":secret}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"passdown_status","arguments":{}}}),
    ] {
        writeln!(stdin, "{}", serde_json::to_string(&req)?)?;
        stdin.flush()?;
    }
    drop(stdin);

    let mut lines = Vec::new();
    for _ in 0..4 {
        let mut line = String::new();
        stdout.read_line(&mut line)?;
        lines.push(serde_json::from_str::<Value>(line.trim())?);
    }
    let _ = child.wait()?;

    let wrong_text = lines[1]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing wrong text")?;
    let wd_text = lines[2]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing withdraw text")?;
    assert!(
        wrong_text.contains("refused to record reason"),
        "{wrong_text}"
    );
    assert!(wd_text.contains("refused to record reason"), "{wd_text}");
    assert!(!wrong_text.contains(&secret) && !wd_text.contains(&secret));

    let status_text = lines[3]["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing status text")?;
    let status_json: Value = serde_json::from_str(status_text)?;
    assert!(status_json.get("notes_dir").is_some());
    assert!(status_json["hooks"].get("claude").is_some());
    assert!(status_json["hooks"].get("agy").is_some());
    assert!(status_json["hooks"].get("codex").is_some());
    Ok(())
}

#[test]
fn cli_help_flag_eq_and_keep_validation() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_git_repo(&repo, "main")?;
    write_file(&repo.join("src/sub/file.rs"), "pub fn sub() {}\n")?;
    let _ = init_project(&repo, &data)?;

    assert!(run_cli(&["help", "keep"])?.status.success());
    assert!(run_cli(&["show", "--help"])?.status.success());
    assert!(run_cli(&["search", "-h"])?.status.success());
    assert_eq!(run_cli(&["--help", "extra"])?.status.code(), Some(2));
    let full_help = String::from_utf8(run_cli(&["--help"])?.stdout)?;
    assert!(full_help.contains("--body-file") && full_help.contains("Options for `search`:"));
    assert_eq!(
        run_cli(&["open", "--output", "--no-open"])?.status.code(),
        Some(2)
    );
    assert_eq!(
        run_cli(&["init", "--repo", "--data-dir"])?.status.code(),
        Some(2)
    );

    let bom_file = tmp.path().join("bom.txt");
    write_file(&bom_file, "\u{FEFF}   \n")?;
    let r = path_str(&repo)?;
    let d = path_str(&data)?;
    assert_eq!(
        run_cli(&[
            "keep",
            &format!("--repo={r}"),
            &format!("--data-dir={d}"),
            "--label=why",
            "--pin=file=src/sub/file.rs",
            "--source=code:src/sub/file.rs",
            "--quote=pub fn sub() {}",
            &format!("--body-file={}", path_str(&bom_file)?),
        ])?
        .status
        .code(),
        Some(2)
    );
    let dup_pin = run_cli(&[
        "keep",
        "--repo",
        r,
        "--data-dir",
        d,
        "--label",
        "why",
        "--pin",
        "file=src/sub/file.rs",
        "--pin",
        "file=src/sub/file.rs",
        "--source",
        "code:src/sub/file.rs",
        "--quote",
        "pub fn sub() {}",
        "--body",
        "body",
    ])?;
    assert!(String::from_utf8_lossy(&dup_pin.stderr).contains("duplicate --pin"));
    let dup_src = run_cli(&[
        "keep",
        "--repo",
        r,
        "--data-dir",
        d,
        "--label",
        "why",
        "--pin",
        "file=src/sub/file.rs",
        "--source",
        "code:src/sub/file.rs",
        "--source",
        "code:src/sub/file.rs",
        "--quote",
        "pub fn sub() {}",
        "--body",
        "body",
    ])?;
    assert!(String::from_utf8_lossy(&dup_src.stderr).contains("duplicate --source"));
    let bad_handoff = run_cli(&[
        "keep",
        "--repo",
        r,
        "--data-dir",
        d,
        "--label",
        "handoff",
        "--pin",
        "file=src/sub/file.rs",
        "--source",
        "code:src/sub/file.rs",
        "--quote",
        "pub fn sub() {}",
        "--body",
        "body",
    ])?;
    assert!(String::from_utf8_lossy(&bad_handoff.stderr).contains("branch="));
    Ok(())
}

#[test]
fn cli_show_search_review_share_and_broken_pipe() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_git_repo(&repo, "main")?;
    write_file(&repo.join("src/sub/file.rs"), "pub fn sub() {}\n")?;
    let paths = init_project(&repo, &data)?;
    let (r, d) = (path_str(&repo)?, path_str(&data)?);

    let keep_ok = run_cli(&[
        "keep",
        "--repo",
        r,
        "--data-dir",
        d,
        "--today",
        TODAY,
        "--id",
        "sub-note",
        "--label",
        "why",
        "--pin",
        "file=src/sub/file.rs",
        "--source",
        "code:src/sub/file.rs",
        "--quote",
        "pub fn sub() {}",
        "--expires",
        "2026-12-01",
        "--last-worked-on",
        "2027-01-01",
        "--body",
        "Subdir note.",
    ])?;
    assert!(keep_ok.status.success());
    let keep_warn = String::from_utf8_lossy(&keep_ok.stderr);
    assert!(keep_warn.contains("earlier than") && keep_warn.contains("later than"));

    let note_file = paths.notes_dir.join("sub-note.md");
    let show_sub = run_cli_in(
        &repo.join("src/sub"),
        &[
            "show",
            "--today",
            "2026-11-30",
            "--format=json",
            "--",
            path_str(&note_file)?,
        ],
    )?;
    assert_eq!(
        serde_json::from_slice::<Value>(&show_sub.stdout)?["verdict"],
        json!("valid")
    );

    let show_nd = run_cli(&[
        "show",
        "--notes-dir",
        path_str(&paths.notes_dir)?,
        path_str(&note_file)?,
    ])?;
    assert!(String::from_utf8_lossy(&show_nd.stderr).contains("cannot combine --notes-dir"));

    let search_q = run_cli(&["search", "--repo", r, "--data-dir", d, "two", "words"])?;
    assert!(String::from_utf8_lossy(&search_q.stderr).contains("quote multi-word queries"));

    let bad_dismiss = run_cli(&[
        "review",
        "--repo",
        r,
        "--data-dir",
        d,
        "--dismiss",
        "missing-id",
    ])?;
    assert_eq!(bad_dismiss.status.code(), Some(2));
    write_file(&paths.notes_dir.join("bad-review.md"), "not valid")?;
    let rev_text = String::from_utf8(
        run_cli(&[
            "review",
            "--repo",
            r,
            "--data-dir",
            d,
            "--today",
            TODAY,
            "--format=plain",
        ])?
        .stdout,
    )?;
    assert!(rev_text.contains("bad-review.md") && rev_text.contains("passdown status"));

    verify_share_and_pipe_polish(tmp.path(), &repo, &data)?;
    verify_uninit_and_broken_pipe(tmp.path(), &data)?;
    Ok(())
}

fn verify_share_and_pipe_polish(
    tmp: &Path,
    repo: &Path,
    data: &Path,
) -> Result<(), Box<dyn Error>> {
    let (r, d) = (path_str(repo)?, path_str(data)?);
    let empty_confirm = run_cli(&[
        "share",
        "--repo",
        r,
        "--data-dir",
        d,
        "sub-note",
        "--allow-expired",
        "--confirm",
        "",
    ])?;
    let empty_err = String::from_utf8_lossy(&empty_confirm.stderr);
    assert!(empty_err.contains("<empty>") && !empty_err.contains("for ."));

    let preview = String::from_utf8(
        run_cli(&[
            "share",
            "--repo",
            r,
            "--data-dir",
            d,
            "sub-note",
            "--allow-expired",
        ])?
        .stdout,
    )?;
    let digest = preview
        .lines()
        .find_map(|l| l.strip_prefix("Digest: "))
        .ok_or("missing digest")?
        .trim()
        .to_owned();
    assert!(run_cli(&[
        "share",
        "--repo",
        r,
        "--data-dir",
        d,
        "sub-note",
        "--allow-expired",
        "--confirm",
        &digest
    ])?
    .status
    .success());
    let reshare_bad = run_cli(&[
        "share",
        "--repo",
        r,
        "--data-dir",
        d,
        "sub-note",
        "--allow-expired",
        "--confirm",
        "deadbeef",
    ])?;
    assert!(String::from_utf8_lossy(&reshare_bad.stderr)
        .contains("already shared with identical content"));

    let ext_non_git = tmp.join("plain-ext-dir");
    fs::create_dir_all(&ext_non_git)?;
    assert!(run_cli(&[
        "keep",
        "--repo",
        r,
        "--data-dir",
        d,
        "--id",
        "ext-nongit",
        "--label",
        "map",
        "--pin",
        "web_page=https://docs.example.test/page",
        "--source",
        "external:https://docs.example.test/page",
        "--quote",
        "Quoted fact.",
        "--body",
        "Map body.",
    ])?
    .status
    .success());
    let share_missing_ext = run_cli(&["share", "--repo", r, "--data-dir", d, "ext-nongit"])?;
    assert_eq!(share_missing_ext.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&share_missing_ext.stderr).contains("require --external-repo"));

    let share_nongit = run_cli(&[
        "share",
        "--repo",
        r,
        "--data-dir",
        d,
        "ext-nongit",
        "--external-repo",
        path_str(&ext_non_git)?,
    ])?;
    assert_eq!(share_nongit.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&share_nongit.stderr).contains("separate git repository"));
    Ok(())
}

#[test]
fn cli_option_values_are_never_reread_as_flags() -> Result<(), Box<dyn Error>> {
    // 1. `--quote --help` consumes `--help` as quote text instead of printing help and exiting 0.
    let q_help = run_cli(&["keep", "--label", "why", "--quote", "--help"])?;
    assert_eq!(q_help.status.code(), Some(2));
    assert_eq!(q_help.stdout, [] as [u8; 0]);

    // 2. `--quote --repo=/srv/app` consumes `--repo=/srv/app` literally instead of splitting it.
    let q_repo = run_cli(&["keep", "--pin", "command=x", "--quote", "--repo=/srv/app"])?;
    assert_eq!(q_repo.status.code(), Some(2));
    let q_repo_err = String::from_utf8_lossy(&q_repo.stderr);
    assert!(
        !q_repo_err.contains("unknown argument \"/srv/app\""),
        "{q_repo_err}"
    );
    assert!(
        q_repo_err.contains("missing required --label"),
        "{q_repo_err}"
    );

    // 3. `--repo=-nope` passes `-nope` inline without failing the leading-dash check.
    let inline_dash = run_cli(&["init", "--repo=-nope"])?;
    assert_eq!(inline_dash.status.code(), Some(2));
    let inline_err = String::from_utf8_lossy(&inline_dash.stderr);
    assert!(!inline_err.contains("if intentional"), "{inline_err}");
    assert!(
        inline_err.contains("not inside a git repository"),
        "{inline_err}"
    );
    Ok(())
}

fn verify_uninit_and_broken_pipe(tmp: &Path, data: &Path) -> Result<(), Box<dyn Error>> {
    let d = path_str(data)?;
    let uninit = tmp.join("uninit");
    make_git_repo(&uninit, "main")?;
    let show_uninit = run_cli(&[
        "show",
        "no-such-note",
        "--repo",
        path_str(&uninit)?,
        "--data-dir",
        d,
    ])?;
    assert!(
        String::from_utf8_lossy(&show_uninit.stderr).contains("not turned on for this repository")
    );
    assert!(discover_repo(&uninit)?.is_some());

    let mut bp_child = Command::new(env!("CARGO_BIN_EXE_passdown"))
        .arg("--help")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    drop(bp_child.stdout.take());
    let bp_out = bp_child.wait_with_output()?;
    assert!(bp_out.status.success());
    assert_eq!(bp_out.stderr, [] as [u8; 0]);
    Ok(())
}

type DirSnapshot = Vec<(String, Vec<u8>)>;

fn snapshot_dir(dir: &Path) -> Result<DirSnapshot, Box<dyn Error>> {
    let mut entries = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for ent in fs::read_dir(&cur)? {
            let ent = ent?;
            let path = ent.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let rel = path.strip_prefix(dir)?.to_string_lossy().into_owned();
                entries.push((rel, fs::read(&path)?));
            }
        }
    }
    entries.sort();
    Ok(entries)
}

#[test]
fn guard_help_flags_exit_zero_and_print_usage() -> Result<(), Box<dyn Error>> {
    for flag in ["--help", "-h", "help"] {
        let out = run_cli(&["guard", flag])?;
        assert!(out.status.success(), "guard {flag} failed");
        let stdout = String::from_utf8(out.stdout)?;
        assert!(stdout.contains("Usage: passdown guard <add|test|check|promote|record|list>"));
        assert_eq!(out.stderr, [] as [u8; 0]);
    }
    let extra = run_cli(&["guard", "--help", "extra"])?;
    assert_eq!(extra.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&extra.stderr).contains("unexpected argument"));

    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_git_repo(&repo, "main")?;
    init_project(&repo, &data)?;
    let (repo_s, data_s) = (path_str(&repo)?, path_str(&data)?);
    let (before_repo, before_data) = (snapshot_dir(&repo)?, snapshot_dir(&data)?);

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
            let out = run_cli(&args)?;
            assert!(out.status.success(), "{args:?} failed");
            let stdout = String::from_utf8(out.stdout)?;
            assert!(stdout.starts_with(&prefix), "{args:?}: {stdout}");
            assert_eq!(out.stderr, [] as [u8; 0], "{args:?} wrote to stderr");
        }
        assert_eq!(
            run_cli(&["guard", sub, "--help=yes"])?.status.code(),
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
        let out = run_cli(&args)?;
        assert!(out.status.success(), "{args:?} failed");
        assert_eq!(out.stderr, [] as [u8; 0]);
    }

    let bad_help = run_cli(&["guard", "help", "bogus"])?;
    assert_eq!(bad_help.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_help.stderr).contains("unknown `guard` subcommand"));

    let help_extra = run_cli(&["guard", "help", "add", "extra"])?;
    assert_eq!(help_extra.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&help_extra.stderr)
        .contains("unexpected argument \"extra\" for guard help add"));

    assert_eq!(snapshot_dir(&repo)?, before_repo);
    assert_eq!(snapshot_dir(&data)?, before_data);
    Ok(())
}

#[test]
fn shell_whole_file_read_extracts_local_read_path_conservatively() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("docs/sub"))?;
    write_file(&repo.join("docs/guide.md"), "guide\n")?;
    write_file(&repo.join("docs/my guide.md"), "spaced\n")?;
    write_file(&repo.join("docs/sub/inner.md"), "inner\n")?;
    let outside = tmp.path().join("outside.md");
    write_file(&outside, "outside\n")?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, repo.join("docs/escape.md"))?;
    let real_repo = fs::canonicalize(&repo)?;

    let parse_bash = |agent: AgentKind, cwd: &Path, tool_name: &str, cmd: &str| {
        let raw = json!({
            "hook_event_name": "PreToolUse",
            "cwd": cwd.to_string_lossy(),
            "tool_name": tool_name,
            "tool_input": { "command": cmd }
        })
        .to_string();
        parse_hook_event(agent, "PreToolUse", raw.as_bytes(), 16 * 1024)
    };

    for (cmd, expected) in [
        ("cat docs/guide.md", "docs/guide.md"),
        ("cat -nE docs/guide.md", "docs/guide.md"),
        ("nl -ba docs/guide.md", "docs/guide.md"),
        ("nl -b a docs/guide.md", "docs/guide.md"),
        ("nl -n ln docs/guide.md", "docs/guide.md"),
        (
            "bat -pp --style=plain,numbers docs/guide.md",
            "docs/guide.md",
        ),
        (
            "batcat --paging=never --color=never docs/guide.md",
            "docs/guide.md",
        ),
        ("more -ds docs/guide.md", "docs/guide.md"),
        (
            "less -NR --quit-if-one-screen docs/guide.md",
            "docs/guide.md",
        ),
        ("/usr/bin/cat docs/guide.md", "docs/guide.md"),
        ("cat \"docs/my guide.md\"", "docs/my guide.md"),
        ("cat 'docs/my guide.md'", "docs/my guide.md"),
        ("cat -- docs/guide.md", "docs/guide.md"),
    ] {
        let ev = parse_bash(AgentKind::Claude, &real_repo, "Bash", cmd)?;
        assert!(
            !ev.is_unranged_local_read,
            "must not flip Dedicated Read flag: {cmd}"
        );
        let t = extract_targets(&ev, Some(&real_repo));
        assert_eq!(t.local_read_path.as_deref(), Some(expected), "cmd={cmd}");
    }

    // Subdirectory cwd resolves relative single-file read inside repo.
    let sub_ev = parse_bash(
        AgentKind::Codex,
        &real_repo.join("docs/sub"),
        "Bash",
        "cat inner.md",
    )?;
    assert_eq!(
        extract_targets(&sub_ev, Some(&real_repo))
            .local_read_path
            .as_deref(),
        Some("docs/sub/inner.md")
    );
    // Without repo_root, shell whole-file read never sets local_read_path.
    assert_eq!(extract_targets(&sub_ev, None).local_read_path, None);

    // apply_patch and passdown CLI never set local_read_path.
    let patch_ev = parse_bash(
        AgentKind::Codex,
        &real_repo,
        "apply_patch",
        "cat docs/guide.md",
    )?;
    assert_eq!(
        extract_targets(&patch_ev, Some(&real_repo)).local_read_path,
        None
    );
    let passdown_ev = parse_bash(
        AgentKind::Claude,
        &real_repo,
        "Bash",
        "passdown show guide-map",
    )?;
    assert_eq!(
        extract_targets(&passdown_ev, Some(&real_repo)).local_read_path,
        None
    );

    // Ambiguous, chained, redirected, globbed, ranged, prefixed, or escaping commands stay None.
    let outside_cmd = format!("cat '{}'", outside.display());
    for cmd in [
        "cat docs/guide.md docs/other.md",
        "cat docs/guide.md | head",
        "cat docs/guide.md && echo hi",
        "cat docs/guide.md || echo hi",
        "cat docs/guide.md; echo hi",
        "cat docs/guide.md\necho hi",
        "cat docs/guide.md > out.txt",
        "cat < docs/guide.md",
        "cat $(echo docs/guide.md)",
        "cat `echo docs/guide.md`",
        "cat \"$GUIDE\"",
        "cat docs/*.md",
        "cat docs/guid?.md",
        "cat docs/[g]uide.md",
        "cat docs/{a,b}.md",
        "cat ~/guide.md",
        "cat docs/guide.md # trailing comment",
        "FOO=bar cat docs/guide.md",
        "env cat docs/guide.md",
        "command cat docs/guide.md",
        "./cat docs/guide.md",
        "'cat' docs/guide.md",
        "cat 'docs/guide.md",
        "cat docs/guide\\ .md",
        "bat --line-range 1:20 docs/guide.md",
        "bat --line-range=1:20 docs/guide.md",
        "bat -r 1:20 docs/guide.md",
        "bat --pager=less docs/guide.md",
        "bat --style=snip docs/guide.md",
        "less +10 docs/guide.md",
        "less +/foo docs/guide.md",
        "less -p foo docs/guide.md",
        "more +5 docs/guide.md",
        "more -n 10 docs/guide.md",
        "nl -bpfoo docs/guide.md",
        "nl -b 'a' docs/guide.md",
        "cat -",
        "cat -- -",
        "cat .",
        "cat ..",
        "cat \"\"",
        "cat ../outside.md",
        outside_cmd.as_str(),
        #[cfg(unix)]
        "cat docs/escape.md",
    ] {
        let ev = parse_bash(AgentKind::Claude, &real_repo, "Bash", cmd)?;
        assert_eq!(
            extract_targets(&ev, Some(&real_repo)).local_read_path,
            None,
            "negative control should not set local_read_path: {cmd}"
        );
    }

    Ok(())
}

#[test]
fn agy_run_command_whole_file_read_uses_tool_cwd() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("docs/sub"))?;
    write_file(&repo.join("guide.md"), "root guide\n")?;
    write_file(&repo.join("docs/guide.md"), "docs guide\n")?;
    write_file(&repo.join("docs/sub/inner.md"), "inner\n")?;
    let real_repo = fs::canonicalize(&repo)?;

    let parse_agy_cmd = |cwd_arg: Value, cmd: &str| {
        let raw = json!({
            "hookEventName": "PreToolUse",
            "workspacePaths": [real_repo.to_string_lossy()],
            "toolCall": {
                "name": "run_command",
                "args": { "Cwd": cwd_arg, "CommandLine": cmd }
            }
        })
        .to_string();
        parse_hook_event(AgentKind::Agy, "PreToolUse", raw.as_bytes(), 16 * 1024)
    };

    let docs_ev = parse_agy_cmd(json!(real_repo.join("docs")), "cat guide.md")?;
    assert_eq!(
        extract_targets(&docs_ev, Some(&real_repo))
            .local_read_path
            .as_deref(),
        Some("docs/guide.md")
    );
    let sub_ev = parse_agy_cmd(json!(real_repo.join("docs")), "cat sub/inner.md")?;
    assert_eq!(
        extract_targets(&sub_ev, Some(&real_repo))
            .local_read_path
            .as_deref(),
        Some("docs/sub/inner.md")
    );
    let outside_rel = parse_agy_cmd(json!(tmp.path()), "cat guide.md")?;
    assert_eq!(
        extract_targets(&outside_rel, Some(&real_repo)).local_read_path,
        None
    );
    let outside_abs = parse_agy_cmd(
        json!(tmp.path()),
        &format!(
            "cat '{}'",
            real_repo
                .join("docs")
                .join("guide.md")
                .display()
                .to_string()
                .replace('\'', "'\\''")
        ),
    )?;
    assert_eq!(
        extract_targets(&outside_abs, Some(&real_repo))
            .local_read_path
            .as_deref(),
        Some("docs/guide.md")
    );
    for bad_cwd in [json!(""), json!("relative/dir"), json!(123)] {
        let bad_ev = parse_agy_cmd(bad_cwd, "cat guide.md")?;
        assert_eq!(
            extract_targets(&bad_ev, Some(&real_repo)).local_read_path,
            None
        );
    }
    let pipe_ev = parse_agy_cmd(json!(real_repo.join("docs")), "cat guide.md | head")?;
    assert_eq!(
        extract_targets(&pipe_ev, Some(&real_repo)).local_read_path,
        None
    );
    Ok(())
}

#[test]
fn agy_run_command_shell_paths_use_tool_cwd() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("docs/sub"))?;
    write_file(&repo.join("guide.md"), "root guide\n")?;
    write_file(&repo.join("docs/guide.md"), "docs guide\n")?;
    write_file(&repo.join("docs/a.md"), "a\n")?;
    write_file(&repo.join("docs/b.md"), "b\n")?;
    write_file(&repo.join("docs/Makefile"), "all:\n")?;
    write_file(&repo.join("docs/sub/inner.md"), "inner\n")?;
    let real_repo = fs::canonicalize(&repo)?;
    let docs_cwd = real_repo.join("docs");

    let parse_agy_cmd = |cwd_arg: Value, cmd: &str| {
        let raw = json!({
            "hookEventName": "PreToolUse",
            "workspacePaths": [real_repo.to_string_lossy()],
            "toolCall": {
                "name": "run_command",
                "args": { "Cwd": cwd_arg, "CommandLine": cmd }
            }
        })
        .to_string();
        parse_hook_event(AgentKind::Agy, "PreToolUse", raw.as_bytes(), 16 * 1024)
    };

    let rg_ev = parse_agy_cmd(json!(docs_cwd), "rg inner sub/inner.md")?;
    assert_eq!(
        extract_targets(&rg_ev, Some(&real_repo)).paths,
        vec!["docs/sub/inner.md"]
    );
    let rg_bare_ev = parse_agy_cmd(json!(docs_cwd), "rg all Makefile")?;
    assert_eq!(
        extract_targets(&rg_bare_ev, Some(&real_repo)).paths,
        vec!["docs/Makefile"]
    );
    let sed_ev = parse_agy_cmd(json!(docs_cwd), "sed -n '1,5p' guide.md")?;
    assert_eq!(
        extract_targets(&sed_ev, Some(&real_repo)).paths,
        vec!["docs/guide.md"]
    );
    let cat_multi_ev = parse_agy_cmd(json!(docs_cwd), "cat a.md b.md")?;
    let cat_multi_targets = extract_targets(&cat_multi_ev, Some(&real_repo));
    assert_eq!(cat_multi_targets.paths, vec!["docs/a.md", "docs/b.md"]);
    assert_eq!(cat_multi_targets.local_read_path, None);
    let parent_ev = parse_agy_cmd(json!(docs_cwd), "cat ../guide.md")?;
    assert_eq!(
        extract_targets(&parent_ev, Some(&real_repo)).paths,
        vec!["guide.md"]
    );
    let escape_ev = parse_agy_cmd(json!(docs_cwd), "cat ../../outside.md")?;
    assert_eq!(
        extract_targets(&escape_ev, Some(&real_repo)).paths,
        Vec::<String>::new()
    );
    let null_cwd_ev = parse_agy_cmd(Value::Null, "cat guide.md")?;
    assert_eq!(
        extract_targets(&null_cwd_ev, Some(&real_repo)).paths,
        vec!["guide.md"]
    );

    for bad_cwd in [
        json!(tmp.path()),
        json!(""),
        json!("relative/dir"),
        json!(123),
    ] {
        for cmd in [
            "rg inner sub/inner.md",
            "rg all Makefile",
            "sed -n '1,5p' guide.md",
            "cat a.md b.md",
        ] {
            let bad_ev = parse_agy_cmd(bad_cwd.clone(), cmd)?;
            let targets = extract_targets(&bad_ev, Some(&real_repo));
            assert_eq!(
                targets.paths,
                Vec::<String>::new(),
                "expected no relative paths for bad Cwd {bad_cwd} and cmd {cmd:?}"
            );
            assert_eq!(targets.local_read_path, None);
        }
    }

    let outside_abs_ev = parse_agy_cmd(
        json!(tmp.path()),
        &format!(
            "rg docs '{}'",
            real_repo
                .join("docs")
                .join("guide.md")
                .display()
                .to_string()
                .replace('\'', "'\\''")
        ),
    )?;
    assert_eq!(
        extract_targets(&outside_abs_ev, Some(&real_repo)).paths,
        vec!["docs/guide.md"]
    );
    Ok(())
}

#[test]
fn agy_run_command_windows_verbatim_prefix_and_globs() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("docs"))?;
    write_file(&repo.join("docs/guide.md"), "docs guide\n")?;
    let real_repo = fs::canonicalize(&repo)?;

    let parse_agy_cmd = |cwd_arg: Value, cmd: &str| {
        let raw = json!({
            "hookEventName": "PreToolUse",
            "workspacePaths": [real_repo.to_string_lossy()],
            "toolCall": {
                "name": "run_command",
                "args": { "Cwd": cwd_arg, "CommandLine": cmd }
            }
        })
        .to_string();
        parse_hook_event(AgentKind::Agy, "PreToolUse", raw.as_bytes(), 16 * 1024)
    };

    #[cfg(windows)]
    {
        let non_verbatim_abs = parse_agy_cmd(
            json!(tmp.path()),
            &format!(
                "cat '{}'",
                repo.join("docs")
                    .join("guide.md")
                    .display()
                    .to_string()
                    .replace('\'', "'\\''")
            ),
        )?;
        assert_eq!(
            extract_targets(&non_verbatim_abs, Some(&real_repo))
                .local_read_path
                .as_deref(),
            Some("docs/guide.md")
        );
        for verbatim_glob in [
            real_repo.join("docs").join("guid?.md"),
            real_repo.join("docs").join("*.md"),
        ] {
            let cmd = format!(
                "cat '{}'",
                verbatim_glob.display().to_string().replace('\'', "'\\''")
            );
            let bad_glob_ev = parse_agy_cmd(json!(real_repo.join("docs")), &cmd)?;
            let bad_glob_targets = extract_targets(&bad_glob_ev, Some(&real_repo));
            assert_eq!(
                bad_glob_targets.local_read_path, None,
                "real_repo verbatim glob negative control should not set local_read_path: {cmd}"
            );
            assert_eq!(
                bad_glob_targets.paths,
                Vec::<String>::new(),
                "real_repo verbatim glob negative control should not extract paths: {cmd}"
            );
        }
    }
    for bad_verbatim in [
        r"cat '\\?\'",
        r"cat '\\?\C:\repo\docs\guid?.md'",
        r"cat '\\?\C:\repo\docs\*.md'",
    ] {
        let bad_v_ev = parse_agy_cmd(json!(real_repo.join("docs")), bad_verbatim)?;
        let bad_v_targets = extract_targets(&bad_v_ev, Some(&real_repo));
        assert_eq!(
            bad_v_targets.local_read_path, None,
            "verbatim negative control should not set local_read_path: {bad_verbatim}"
        );
        assert_eq!(
            bad_v_targets.paths,
            Vec::<String>::new(),
            "verbatim negative control should not extract paths: {bad_verbatim}"
        );
    }
    Ok(())
}
