#![forbid(unsafe_code)]

mod common;

use common::{
    path_str, run_cli, run_cli_with_stdin, setup_project, synthetic_gh_token, write_file,
};
use passdown::project::load_project;
use passdown::store::{EventEntry, EventKind, EventLog, HoldSkipReason, MatchSource, ToolClass};
use serde_json::{json, Value};
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

struct NoteSpec<'a> {
    id: &'a str,
    label: &'a str,
    pin: &'a str,
    src: &'a str,
    quote: &'a str,
    body: &'a str,
}

fn make_large_source() -> Result<String, Box<dyn Error>> {
    let mut text = String::from("// Large module\n");
    for idx in 1..=220 {
        writeln!(text, "pub const LINE_{idx}: usize = {idx};")?;
    }
    Ok(text)
}

fn keep_note(repo: &Path, data: &Path, spec: &NoteSpec<'_>) -> Result<(), Box<dyn Error>> {
    let src_arg = format!("code:{}", spec.src);
    let out = run_cli(&[
        "keep",
        "--id",
        spec.id,
        "--label",
        spec.label,
        "--pin",
        spec.pin,
        "--source",
        &src_arg,
        "--quote",
        spec.quote,
        "--body",
        spec.body,
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
        "--today",
        "2026-01-10",
    ])?;
    assert!(
        out.status.success(),
        "keep failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

fn run_hook(
    agent: &str,
    event: &str,
    data: &Path,
    payload: &Value,
) -> Result<Value, Box<dyn Error>> {
    let bytes = serde_json::to_vec(payload)?;
    let out = run_cli_with_stdin(
        &[
            "hook",
            agent,
            event,
            "--data-dir",
            path_str(data)?,
            "--today",
            "2026-01-10",
        ],
        &bytes,
    )?;
    assert!(
        out.status.success(),
        "hook failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn read_events(repo: &Path, data: &Path) -> Result<Vec<EventEntry>, Box<dyn Error>> {
    let (_, _, paths) = load_project(repo, data)?.ok_or("project not found")?;
    Ok(EventLog::new(paths.state_dir.join("events.jsonl")).read_all()?)
}

fn read_status_json(repo: &Path, data: &Path) -> Result<Value, Box<dyn Error>> {
    let out = run_cli(&[
        "status",
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
        "--format",
        "json",
    ])?;
    assert!(out.status.success());
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn pre_read_payload(cwd: &str, session: Option<&str>, file_path: &str) -> Value {
    let mut obj = json!({
        "hook_event_name": "PreToolUse",
        "cwd": cwd,
        "tool_name": "Read",
        "tool_input": { "file_path": file_path }
    });
    if let Some(sid) = session {
        obj["session_id"] = json!(sid);
    }
    obj
}

fn tool_payload(cwd: &str, session: &str, tool_name: &str, tool_input: &Value) -> Value {
    json!({
        "hook_event_name": "PostToolUse",
        "session_id": session,
        "cwd": cwd,
        "tool_name": tool_name,
        "tool_input": tool_input,
    })
}

fn verify_plain_and_hub_counts(tmp: &Path, repo: &Path, data: &Path) -> Result<(), Box<dyn Error>> {
    let plain_out = run_cli(&[
        "status",
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
        "--format",
        "plain",
    ])?;
    assert!(plain_out.status.success());
    let plain = String::from_utf8(plain_out.stdout)?;
    assert!(plain.contains("Tool classes: file_read=6"), "{plain}");
    assert!(
        plain.contains("Match sources: hold_once_map=1, tool_args=2"),
        "{plain}"
    );
    assert!(
        plain.contains(
            "Hold-once skips: already_held=1, no_map_notes=1, no_session_id=1, no_valid_body=1, not_large_file=1"
        ),
        "{plain}"
    );

    let hub_path = tmp.join("hub.html");
    let open_out = run_cli(&[
        "open",
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
        "--output",
        path_str(&hub_path)?,
        "--today",
        "2026-01-10",
    ])?;
    assert!(open_out.status.success());
    let html = fs::read_to_string(&hub_path)?;
    assert!(
        html.contains("Tool classes: <code>file_read</code>=6"),
        "{html}"
    );
    assert!(
        html.contains("Match sources: <code>hold_once_map</code>=1, <code>tool_args</code>=2"),
        "{html}"
    );
    assert!(html.contains("Hold-once skips:"), "{html}");
    Ok(())
}

fn fire_matrix_hooks(data: &Path, cwd: &str, secret: &str) -> Result<(), Box<dyn Error>> {
    let events = [
        (
            "claude",
            "UserPromptSubmit",
            json!({
                "hook_event_name": "UserPromptSubmit",
                "session_id": "s-matrix",
                "cwd": cwd,
                "prompt": format!("check src/prompt.rs token={secret}")
            }),
        ),
        (
            "claude",
            "PostToolUse",
            tool_payload(
                cwd,
                "s-matrix",
                "Read",
                &json!({ "file_path": "src/tool.rs" }),
            ),
        ),
        (
            "codex",
            "PostToolUse",
            tool_payload(
                cwd,
                "s-codex-edit",
                "apply_patch",
                &json!({ "command": "*** Begin Patch\n*** Update File: src/chg.rs\n@@\n*** End Patch" }),
            ),
        ),
        (
            "claude",
            "PostToolUse",
            tool_payload(cwd, "s-matrix", "Grep", &json!({ "pattern": "hello" })),
        ),
        (
            "claude",
            "PostToolUse",
            json!({
                "hook_event_name": "PostToolUse",
                "session_id": "s-matrix",
                "cwd": cwd,
                "tool_name": "Bash",
                "tool_input": { "command": format!("echo {secret}") },
                "tool_response": "src/out.rs:1:pub fn shell_out() {}\n"
            }),
        ),
        (
            "claude",
            "PostToolUse",
            json!({
                "hook_event_name": "PostToolUse",
                "session_id": "s-matrix",
                "cwd": cwd,
                "tool_name": "Bash",
                "tool_input": { "command": "ls src" },
                "tool_response": "tool.rs\n"
            }),
        ),
        (
            "claude",
            "PostToolUse",
            tool_payload(
                cwd,
                "s-matrix",
                "WebFetch",
                &json!({ "url": "https://example.test/info" }),
            ),
        ),
        (
            "claude",
            "PostToolUse",
            tool_payload(
                cwd,
                "s-matrix",
                "WebSearch",
                &json!({ "query": "rust hooks" }),
            ),
        ),
        (
            "claude",
            "PostToolUse",
            tool_payload(
                cwd,
                "s-matrix",
                "mcp__docs__fetch",
                &json!({ "uri": "https://example.test/page" }),
            ),
        ),
    ];
    for (agent, event, payload) in events {
        let _ = run_hook(agent, event, data, &payload)?;
    }
    Ok(())
}

#[test]
fn prompt_submit_before_pre_tool_use_suppresses_hold_once_as_already_shown(
) -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "feat/obs-order")?;
    let cwd = path_str(&repo)?;
    write_file(&repo.join("src/big.rs"), &make_large_source()?)?;
    keep_note(
        &repo,
        &data,
        &NoteSpec {
            id: "big-map",
            label: "map",
            pin: "file=src/big.rs",
            src: "src/big.rs",
            quote: "pub const LINE_1: usize = 1;",
            body: "Map for big.rs.",
        },
    )?;

    for (agent, session) in [("claude", "s-claude"), ("codex", "s-codex")] {
        let prompt_ev = json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": session,
            "cwd": cwd,
            "prompt": "please inspect src/big.rs"
        });
        let prompt_out = run_hook(agent, "UserPromptSubmit", &data, &prompt_ev)?;
        assert!(
            prompt_out["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .is_some(),
            "expected {agent} UserPromptSubmit delivery: {prompt_out}"
        );
        let read_out = run_hook(
            agent,
            "PreToolUse",
            &data,
            &pre_read_payload(cwd, Some(session), "src/big.rs"),
        )?;
        assert_eq!(
            read_out,
            json!({}),
            "{agent} PreToolUse must not hold after UserPromptSubmit"
        );
    }

    let entries = read_events(&repo, &data)?;
    let prompt_shown: Vec<&EventEntry> = entries
        .iter()
        .filter(|e| e.kind == EventKind::Shown && e.event.as_deref() == Some("UserPromptSubmit"))
        .collect();
    assert_eq!(prompt_shown.len(), 2);
    for entry in prompt_shown {
        assert_eq!(entry.tool_class, Some(ToolClass::Prompt));
        assert_eq!(entry.match_source, Some(MatchSource::PromptPath));
    }
    let pre_hook_seen: Vec<&EventEntry> = entries
        .iter()
        .filter(|e| e.kind == EventKind::HookSeen && e.event.as_deref() == Some("PreToolUse"))
        .collect();
    assert_eq!(pre_hook_seen.len(), 2);
    for entry in pre_hook_seen {
        assert_eq!(entry.tool_class, Some(ToolClass::FileRead));
        assert_eq!(entry.hold_skip_reason, Some(HoldSkipReason::AlreadyShown));
    }
    let status = read_status_json(&repo, &data)?;
    assert_eq!(
        status["events"]["hold_skip_reasons"]["already_shown"],
        json!(2)
    );
    assert_eq!(status["events"]["by_match_source"]["prompt_path"], json!(2));
    Ok(())
}

#[test]
fn hold_once_and_all_skip_reasons_are_recorded_without_double_counting(
) -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "feat/obs-skips")?;
    let cwd = path_str(&repo)?;
    let big = make_large_source()?;
    write_file(&repo.join("src/big.rs"), &big)?;
    write_file(&repo.join("src/small.rs"), "pub fn tiny() {}\n")?;
    write_file(&repo.join("src/unmapped.rs"), &big)?;
    write_file(&repo.join("src/drifted.rs"), &big)?;
    for (id, file) in [("big-map", "src/big.rs"), ("drifted-map", "src/drifted.rs")] {
        keep_note(
            &repo,
            &data,
            &NoteSpec {
                id,
                label: "map",
                pin: &format!("file={file}"),
                src: file,
                quote: "pub const LINE_1: usize = 1;",
                body: "Map note.",
            },
        )?;
    }
    write_file(
        &repo.join("src/drifted.rs"),
        &big.replace("LINE_1: usize = 1", "LINE_1: usize = 999"),
    )?;

    let first_big = run_hook(
        "claude",
        "PreToolUse",
        &data,
        &pre_read_payload(cwd, Some("s-hold"), "src/big.rs"),
    )?;
    assert_eq!(
        first_big["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
    for (session, path, expect_no_deny_only) in [
        (Some("s-hold"), "src/big.rs", false),
        (Some("s-hold"), "src/small.rs", false),
        (Some("s-hold"), "src/unmapped.rs", false),
        (Some("s-hold"), "src/drifted.rs", true),
        (None, "src/big.rs", true),
    ] {
        let out = run_hook(
            "claude",
            "PreToolUse",
            &data,
            &pre_read_payload(cwd, session, path),
        )?;
        if expect_no_deny_only {
            assert!(
                out["hookSpecificOutput"]["permissionDecision"].is_null(),
                "expected no hold-once deny for {path}: {out}"
            );
            assert!(out["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .is_some());
        } else {
            assert_eq!(out, json!({}));
        }
    }

    let entries = read_events(&repo, &data)?;
    let held_shown: Vec<&EventEntry> = entries
        .iter()
        .filter(|e| e.kind == EventKind::Shown && e.match_source == Some(MatchSource::HoldOnceMap))
        .collect();
    assert_eq!(held_shown.len(), 1);
    assert_eq!(held_shown[0].tool_class, Some(ToolClass::FileRead));
    assert!(entries
        .iter()
        .any(|e| e.kind == EventKind::Silent
            && e.hold_skip_reason == Some(HoldSkipReason::AlreadyHeld)));

    let status = read_status_json(&repo, &data)?;
    assert_eq!(
        status["events"]["hold_skip_reasons"],
        json!({
            "already_held": 1,
            "no_map_notes": 1,
            "no_session_id": 1,
            "no_valid_body": 1,
            "not_large_file": 1,
        })
    );
    assert_eq!(
        status["events"]["by_match_source"]["hold_once_map"],
        json!(1)
    );
    assert_eq!(status["events"]["by_tool_class"]["file_read"], json!(6));
    verify_plain_and_hub_counts(tmp.path(), &repo, &data)
}

#[test]
fn tool_classes_match_sources_and_privacy_in_events_and_status() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "feat/obs-matrix")?;
    for (file, body) in [
        ("src/tool.rs", "pub fn tool_arg() {}\n"),
        ("src/out.rs", "pub fn shell_out() {}\n"),
        ("src/chg.rs", "pub fn changed() {}\n"),
        ("src/prompt.rs", "pub fn prompt_hit() {}\n"),
    ] {
        write_file(&repo.join(file), body)?;
    }
    for spec in [
        NoteSpec {
            id: "n-tool",
            label: "why",
            pin: "file=src/tool.rs",
            src: "src/tool.rs",
            quote: "pub fn tool_arg() {}",
            body: "tool note",
        },
        NoteSpec {
            id: "n-out",
            label: "why",
            pin: "file=src/out.rs",
            src: "src/out.rs",
            quote: "pub fn shell_out() {}",
            body: "out note",
        },
        NoteSpec {
            id: "n-chg",
            label: "why",
            pin: "file=src/chg.rs",
            src: "src/chg.rs",
            quote: "pub fn changed() {}",
            body: "chg note",
        },
        NoteSpec {
            id: "n-prompt",
            label: "why",
            pin: "file=src/prompt.rs",
            src: "src/prompt.rs",
            quote: "pub fn prompt_hit() {}",
            body: "prompt note",
        },
        NoteSpec {
            id: "n-handoff",
            label: "handoff",
            pin: "branch=feat/obs-matrix",
            src: "src/tool.rs",
            quote: "pub fn tool_arg() {}",
            body: "handoff note",
        },
    ] {
        keep_note(&repo, &data, &spec)?;
    }

    let secret = synthetic_gh_token();
    fire_matrix_hooks(&data, path_str(&repo)?, &secret)?;

    let status = read_status_json(&repo, &data)?;
    assert_eq!(
        status["events"]["by_tool_class"],
        json!({
            "file_edit": 1, "file_read": 1, "mcp": 1, "prompt": 1,
            "search": 1, "shell": 1, "shell_listing": 1, "web_fetch": 1, "web_search": 1,
        })
    );
    assert_eq!(
        status["events"]["by_match_source"],
        json!({
            "branch_handoff": 1, "changed_files": 1, "prompt_path": 1,
            "shell_output": 1, "tool_args": 1,
        })
    );
    let (_, _, paths) = load_project(&repo, &data)?.ok_or("project not found")?;
    let raw_events = fs::read_to_string(paths.state_dir.join("events.jsonl"))?;
    let status_text = serde_json::to_string(&status)?;
    for forbidden in [secret.as_str(), "prompt_hit"] {
        assert!(
            !raw_events.contains(forbidden),
            "leaked {forbidden} in events.jsonl"
        );
        assert!(
            !status_text.contains(forbidden),
            "leaked {forbidden} in status json"
        );
    }
    Ok(())
}

#[test]
fn status_skips_poisoned_unknown_enum_values_and_reads_legacy_lines() -> Result<(), Box<dyn Error>>
{
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let (_, _, paths) = load_project(&repo, &data)?.ok_or("project not found")?;
    fs::create_dir_all(&paths.state_dir)?;
    let lines = [
        r#"{"timestamp_unix":1,"kind":"hook_seen","agent":"claude","event":"PreToolUse","detail":"legacy"}"#,
        r#"{"timestamp_unix":2,"kind":"hook_seen","agent":"claude","event":"PreToolUse","detail":"bad","tool_class":"not_a_real_class"}"#,
        r#"{"timestamp_unix":3,"kind":"shown","agent":"claude","event":"PreToolUse","detail":"bad","match_source":"not_a_real_source"}"#,
        r#"{"timestamp_unix":4,"kind":"hook_seen","agent":"claude","event":"PreToolUse","detail":"bad","hold_skip_reason":"not_a_real_reason"}"#,
    ];
    fs::write(
        paths.state_dir.join("events.jsonl"),
        format!("{}\n", lines.join("\n")),
    )?;

    let status = read_status_json(&repo, &data)?;
    assert_eq!(status["events"]["total"], json!(1));
    assert!(status["events"]["corrupt_count"].is_null());
    assert_eq!(status["events"]["corrupt_lines"], json!(3));
    let status_text = serde_json::to_string(&status)?;
    for bad in ["not_a_real_class", "not_a_real_source", "not_a_real_reason"] {
        assert!(!status_text.contains(bad), "poisoned value leaked: {bad}");
    }
    Ok(())
}

#[test]
fn tool_output_vs_shell_output_distinguishes_non_shell_and_shell_sources(
) -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "feat/obs-tool-output")?;
    let cwd = path_str(&repo)?;
    write_file(&repo.join("src/ref.rs"), "pub fn ref_fn() {}\n")?;
    for spec in [
        NoteSpec {
            id: "web-note",
            label: "why",
            pin: "web_page=https://example.test/linked",
            src: "src/ref.rs",
            quote: "pub fn ref_fn() {}",
            body: "Linked page note.",
        },
        NoteSpec {
            id: "mcp-err-note",
            label: "why",
            pin: "command=ERR_MCP_BOOM",
            src: "src/ref.rs",
            quote: "pub fn ref_fn() {}",
            body: "MCP error note.",
        },
        NoteSpec {
            id: "bash-url-note",
            label: "why",
            pin: "web_page=https://example.test/bash-linked",
            src: "src/ref.rs",
            quote: "pub fn ref_fn() {}",
            body: "Bash URL note.",
        },
    ] {
        keep_note(&repo, &data, &spec)?;
    }

    let _ = run_hook(
        "claude",
        "PostToolUse",
        &data,
        &json!({
            "hook_event_name": "PostToolUse",
            "session_id": "s-out",
            "cwd": cwd,
            "tool_name": "WebFetch",
            "tool_input": { "url": "https://example.test/root" },
            "tool_response": "See https://example.test/linked for details."
        }),
    )?;
    let _ = run_hook(
        "claude",
        "PostToolUseFailure",
        &data,
        &json!({
            "hook_event_name": "PostToolUseFailure",
            "session_id": "s-out",
            "cwd": cwd,
            "tool_name": "mcp__docs__fetch",
            "tool_input": { "uri": "https://example.test/other" },
            "error": "ERR_MCP_BOOM: upstream failed"
        }),
    )?;
    let _ = run_hook(
        "claude",
        "PostToolUse",
        &data,
        &json!({
            "hook_event_name": "PostToolUse",
            "session_id": "s-out",
            "cwd": cwd,
            "tool_name": "Bash",
            "tool_input": { "command": "echo check" },
            "tool_response": "https://example.test/bash-linked\n"
        }),
    )?;

    let entries = read_events(&repo, &data)?;
    let by_note: Vec<(&str, Option<MatchSource>)> = entries
        .iter()
        .filter(|e| e.kind == EventKind::Shown)
        .filter_map(|e| Some((e.note_id.as_deref()?, e.match_source)))
        .collect();
    assert_eq!(
        by_note,
        vec![
            ("web-note", Some(MatchSource::ToolOutput)),
            ("mcp-err-note", Some(MatchSource::ToolOutput)),
            ("bash-url-note", Some(MatchSource::ShellOutput)),
        ]
    );
    let status = read_status_json(&repo, &data)?;
    assert_eq!(
        status["events"]["by_match_source"],
        json!({ "shell_output": 1, "tool_output": 2 })
    );
    Ok(())
}

#[test]
fn agy_pre_invocation_before_read_file_suppresses_hold_once_as_already_shown(
) -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "feat/obs-agy")?;
    let cwd = path_str(&repo)?;
    write_file(&repo.join("src/big.rs"), &make_large_source()?)?;
    keep_note(
        &repo,
        &data,
        &NoteSpec {
            id: "big-map",
            label: "map",
            pin: "file=src/big.rs",
            src: "src/big.rs",
            quote: "pub const LINE_1: usize = 1;",
            body: "Map for big.rs.",
        },
    )?;

    let pre_inv = run_hook(
        "agy",
        "PreInvocation",
        &data,
        &json!({
            "hookEventName": "PreInvocation",
            "rootConversationId": "agy-s1",
            "conversationId": "agy-s1",
            "workspacePaths": [cwd],
            "invocationNum": 0,
            "lastUserInput": "please inspect src/big.rs"
        }),
    )?;
    assert!(
        pre_inv["injectSteps"][0]["systemMessage"]["systemMessage"]
            .as_str()
            .is_some(),
        "expected Agy PreInvocation delivery: {pre_inv}"
    );

    let read_out = run_hook(
        "agy",
        "PreToolUse",
        &data,
        &json!({
            "hookEventName": "PreToolUse",
            "rootConversationId": "agy-s1",
            "conversationId": "agy-s1",
            "workspacePaths": [cwd],
            "toolCall": {
                "name": "read_file",
                "args": { "Path": "src/big.rs" }
            }
        }),
    )?;
    assert_eq!(read_out, json!({ "decision": "allow" }));

    let entries = read_events(&repo, &data)?;
    let pre_inv_shown: Vec<&EventEntry> = entries
        .iter()
        .filter(|e| e.kind == EventKind::Shown && e.event.as_deref() == Some("PreInvocation"))
        .collect();
    assert_eq!(pre_inv_shown.len(), 1);
    assert_eq!(pre_inv_shown[0].tool_class, Some(ToolClass::Prompt));
    assert_eq!(pre_inv_shown[0].match_source, Some(MatchSource::PromptPath));

    let pre_read_seen: Vec<&EventEntry> = entries
        .iter()
        .filter(|e| e.kind == EventKind::HookSeen && e.event.as_deref() == Some("PreToolUse"))
        .collect();
    assert_eq!(pre_read_seen.len(), 1);
    assert_eq!(pre_read_seen[0].tool_class, Some(ToolClass::FileRead));
    assert_eq!(
        pre_read_seen[0].hold_skip_reason,
        Some(HoldSkipReason::AlreadyShown)
    );
    Ok(())
}
