#![forbid(unsafe_code)]

mod common;

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use common::{path_str, run_cli_with_stdin as run_cli};

use passdown::hooks::{extract_targets, parse_hook_event, AgentKind};
use passdown::note::{
    CalendarDate, Evidence, Label, Note, NoteHeader, NoteId, PinKind, PinTarget, SectionRef,
    Sharing, Source, SourceKind, Status,
};
use passdown::receipts::{
    ExternalReceipt, ExternalReceiptCache, ReceiptVerdict, DEFAULT_RECEIPT_TTL_SECS,
    MAX_RECEIPT_ENTRIES, RECEIPTS_FILE_NAME,
};
use passdown::section::{sha256_hex, sha256_normalized, split_sections};
use passdown::store::NoteStore;
use passdown::truth_check::Verdict;
use passdown::DEFAULT_MAX_HOOK_BYTES;
use serde_json::{json, Value};

fn init_fake_repo(root: &Path) -> Result<(), Box<dyn Error>> {
    let git_dir = root.join(".git");
    fs::create_dir_all(&git_dir)?;
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/feat/doc-maps\n")?;
    fs::write(
        git_dir.join("config"),
        "[remote \"origin\"]\n\turl = https://example.test/org/stage2-repo.git\n",
    )?;
    Ok(())
}

fn setup_project() -> Result<(tempfile::TempDir, PathBuf, PathBuf), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    let repo = dir.path().join("repo");
    let data = dir.path().join("data");
    fs::create_dir_all(&repo)?;
    fs::create_dir_all(&data)?;
    init_fake_repo(&repo)?;
    let out = run_cli(
        &[
            "init",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
        ],
        b"",
    )?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok((dir, repo, data))
}

fn project_paths(data: &Path) -> Result<(PathBuf, PathBuf), Box<dyn Error>> {
    let entry = fs::read_dir(data.join("projects"))?
        .next()
        .ok_or("missing project directory")??;
    Ok((entry.path().join("notes"), entry.path().join("state")))
}

fn read_receipt_json(state_dir: &Path) -> Result<Value, Box<dyn Error>> {
    Ok(serde_json::from_str(&fs::read_to_string(
        state_dir.join(RECEIPTS_FILE_NAME),
    )?)?)
}

fn sample_external_note(id: &str, url: &str) -> Result<Note, Box<dyn Error>> {
    Ok(Note {
        header: NoteHeader {
            id: NoteId::parse(id)?,
            label: Label::Why,
            evidence: Evidence::Measured,
            owner: "self".to_owned(),
            author: "agent".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Private,
            created: CalendarDate::new(2026, 12, 26)?,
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
                quotes: vec!["WAL keeps writes sequential.".to_owned()],
                section: None,
                command_claim: None,
                symbol: None,
            }],
        },
        body: "Use WAL for concurrent readers.".to_owned(),
    })
}

fn save_sectioned_manual_note(
    data: &Path,
    doc_url: &str,
    quote: &str,
    body: &str,
) -> Result<(PathBuf, PathBuf, String, String), Box<dyn Error>> {
    let section_md = format!("## Concurrency\n{quote}\n");
    let full_page = format!("# Manual\n\n{section_md}\n## Notes\nOther text.\n");
    let sections = split_sections(doc_url, &full_page);
    let sec = sections
        .iter()
        .find(|s| s.heading.as_deref() == Some("Concurrency"))
        .ok_or("missing Concurrency section")?;
    let (notes_dir, state_dir) = project_paths(data)?;
    let store = NoteStore::new(notes_dir, state_dir.clone());
    store.save_note(&Note {
        header: NoteHeader {
            id: NoteId::parse("manual-sec-note")?,
            label: Label::Why,
            evidence: Evidence::Measured,
            owner: "self".to_owned(),
            author: "agent".to_owned(),
            status: Status::Active,
            status_reason: None,
            sharing: Sharing::Private,
            created: CalendarDate::new(2026, 12, 26)?,
            last_worked_on: None,
            expires: None,
            links: Vec::new(),
            trigger_phrases: Vec::new(),
            not_read: Vec::new(),
            pinned_to: vec![PinTarget {
                kind: PinKind::Document,
                value: doc_url.to_owned(),
            }],
            sources: vec![Source {
                kind: SourceKind::External,
                location: doc_url.to_owned(),
                version: Some("v1".to_owned()),
                file_sha256: Some(sha256_normalized(&full_page)),
                quotes: vec![quote.to_owned()],
                section: Some(SectionRef {
                    heading: Some("Concurrency".to_owned()),
                    sha256: sec.sha256.clone(),
                }),
                command_claim: None,
                symbol: None,
            }],
        },
        body: body.to_owned(),
    })?;
    Ok((state_dir, data.to_path_buf(), section_md, full_page))
}

fn keep_external_note(
    repo: &Path,
    data: &Path,
    id: &str,
    url: &str,
    version: &str,
    quote: &str,
    body: &str,
) -> Result<(), Box<dyn Error>> {
    let ver_arg = format!("{url}={version}");
    let pin_arg = format!("web_page={url}");
    let src_arg = format!("external:{url}");
    let out = run_cli(
        &[
            "keep",
            "--id",
            id,
            "--label",
            "why",
            "--pin",
            &pin_arg,
            "--source",
            &src_arg,
            "--source-version",
            &ver_arg,
            "--quote",
            quote,
            "--body",
            body,
            "--today",
            "2026-12-26",
            "--repo",
            path_str(repo)?,
            "--data-dir",
            path_str(data)?,
        ],
        b"",
    )?;
    assert!(
        out.status.success(),
        "{}",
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
    let raw = serde_json::to_vec(payload)?;
    let out = run_cli(
        &[
            "hook",
            agent,
            event,
            "--data-dir",
            path_str(data)?,
            "--today",
            "2026-12-26",
        ],
        &raw,
    )?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn show_json(
    target: &str,
    repo: &Path,
    data: &Path,
    today: &str,
    now_unix: u64,
    extra: &[&str],
) -> Result<Value, Box<dyn Error>> {
    let now_str = now_unix.to_string();
    let mut args = vec![
        "show",
        target,
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
        "--today",
        today,
        "--now-unix",
        &now_str,
        "--format",
        "json",
    ];
    args.extend_from_slice(extra);
    let out = run_cli(&args, b"")?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

#[test]
fn keep_source_version_stores_version_and_normalizes_trailing_slash() -> Result<(), Box<dyn Error>>
{
    let (_dir, repo, data) = setup_project()?;
    let url = "https://docs.example.test/api?tab=limits";
    keep_external_note(
        &repo,
        &data,
        "ext-ver-ok",
        url,
        "rev-7",
        "Rate limit is 100 rpm.",
        "Throttle callers below 100 rpm.",
    )?;

    let (notes_dir, _) = project_paths(&data)?;
    let store = NoteStore::new(notes_dir, data.join("unused"));
    assert_eq!(
        store
            .load_by_id(&NoteId::parse("ext-ver-ok")?)?
            .header
            .sources[0]
            .version
            .as_deref(),
        Some("rev-7")
    );

    let out_slash = run_cli(
        &[
            "keep",
            "--id",
            "ext-ver-slash",
            "--label",
            "why",
            "--pin",
            "web_page=https://docs.example.test/guide",
            "--source",
            "external:https://docs.example.test/guide",
            "--source-version",
            "https://docs.example.test/guide/=v3",
            "--quote",
            "Use retries.",
            "--body",
            "Retry transient 503 responses.",
            "--today",
            "2026-12-26",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
        ],
        b"",
    )?;
    assert!(
        out_slash.status.success(),
        "{}",
        String::from_utf8_lossy(&out_slash.stderr)
    );
    assert_eq!(
        store
            .load_by_id(&NoteId::parse("ext-ver-slash")?)?
            .header
            .sources[0]
            .version
            .as_deref(),
        Some("v3")
    );
    Ok(())
}

#[test]
fn keep_source_version_rejects_secrets_and_unmatched_locations() -> Result<(), Box<dyn Error>> {
    let (_dir, repo, data) = setup_project()?;
    let fake_secret = ["ghp_", "AbCdEfGhIjKlMnOpQrStUvWx"].concat();
    let secret_ver = format!("https://docs.example.test/guide={fake_secret}");
    let out_secret = run_cli(
        &[
            "keep",
            "--id",
            "ext-ver-secret",
            "--label",
            "why",
            "--pin",
            "web_page=https://docs.example.test/guide",
            "--source",
            "external:https://docs.example.test/guide",
            "--source-version",
            &secret_ver,
            "--quote",
            "Use retries.",
            "--body",
            "Should never save.",
            "--today",
            "2026-12-26",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
        ],
        b"",
    )?;
    assert_eq!(out_secret.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out_secret.stderr);
    assert!(stderr.contains("secret detected"), "stderr: {stderr}");
    assert!(
        !stderr.contains(&fake_secret),
        "raw secret leaked in stderr"
    );

    let out_mismatch = run_cli(
        &[
            "keep",
            "--id",
            "ext-ver-mismatch",
            "--label",
            "why",
            "--pin",
            "web_page=https://docs.example.test/guide",
            "--source",
            "external:https://docs.example.test/guide",
            "--source-version",
            "https://docs.example.test/other=v1",
            "--quote",
            "Use retries.",
            "--body",
            "Should never save.",
            "--today",
            "2026-12-26",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
        ],
        b"",
    )?;
    assert_eq!(out_mismatch.status.code(), Some(2));
    Ok(())
}

#[test]
fn moment1_and_2_claude_return_pointers_only() -> Result<(), Box<dyn Error>> {
    let (_dir, repo, data) = setup_project()?;
    let doc_url = "https://docs.example.test/storage/wal";
    let quote = "Readers do not block writers.";
    let body = "UNIQUE_BODY_NEVER_ON_MENTION_8812";
    keep_external_note(&repo, &data, "wal-ext-note", doc_url, "v1", quote, body)?;

    let prompt_out = run_hook(
        "claude",
        "UserPromptSubmit",
        &data,
        &json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "c-m1",
            "cwd": repo,
            "prompt": format!("Check {doc_url} before changing locking.")
        }),
    )?;
    let p_ctx = prompt_out["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .ok_or("missing claude context")?;
    assert!(p_ctx.contains("verdict=\"pointers_only\""));
    assert!(!p_ctx.contains(body));

    let search_out = run_hook(
        "claude",
        "PostToolUse",
        &data,
        &json!({
            "hook_event_name": "PostToolUse",
            "session_id": "c-m2",
            "cwd": repo,
            "tool_name": "WebSearch",
            "tool_input": { "query": doc_url },
            "tool_response": format!("Result for {doc_url}: {quote}")
        }),
    )?;
    let s_ctx = search_out["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .ok_or("missing claude search context")?;
    assert!(s_ctx.contains("verdict=\"pointers_only\""));
    assert!(s_ctx.contains("web search summary is unstable"));
    assert!(!s_ctx.contains(body));

    let mcp_search = run_hook(
        "claude",
        "PostToolUse",
        &data,
        &json!({
            "hook_event_name": "PostToolUse",
            "session_id": "c-m2-mcp",
            "cwd": repo,
            "tool_name": "mcp__kb__search_pages",
            "tool_input": { "document_url": doc_url, "query": "wal" },
            "tool_response": { "content": [{ "type": "text", "text": quote }], "version": "v1" }
        }),
    )?;
    let m_ctx = mcp_search["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .ok_or("missing claude mcp search context")?;
    assert!(m_ctx.contains("verdict=\"pointers_only\""));
    assert!(!m_ctx.contains(body));
    Ok(())
}

#[test]
fn moment1_and_2_codex_return_pointers_only_without_receipts() -> Result<(), Box<dyn Error>> {
    let (_dir, repo, data) = setup_project()?;
    let doc_url = "https://docs.example.test/storage/wal";
    let quote = "Readers do not block writers.";
    let body = "UNIQUE_BODY_NEVER_ON_MENTION_8812";
    keep_external_note(&repo, &data, "wal-ext-note", doc_url, "v1", quote, body)?;
    let (_, state_dir) = project_paths(&data)?;

    let cx_prompt = run_hook(
        "codex",
        "UserPromptSubmit",
        &data,
        &json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "x-m1",
            "cwd": repo,
            "prompt": format!("Review {doc_url}")
        }),
    )?;
    let cx_ctx = cx_prompt["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .ok_or("missing codex context")?;
    let quoted_data = passdown::hooks::format_data_dir_arg(&data)?;
    assert!(
        cx_ctx.contains(&format!(
            "passdown show wal-ext-note --data-dir {quoted_data}`"
        )),
        "unexpected codex pointer: {cx_ctx}"
    );
    assert!(!cx_ctx.contains(body));

    let _cx_search = run_hook(
        "codex",
        "PostToolUse",
        &data,
        &json!({
            "hook_event_name": "PostToolUse",
            "session_id": "x-m2",
            "cwd": repo,
            "tool_name": "webrun",
            "tool_input": { "search_query": [{ "q": doc_url }] },
            "tool_response": [{ "type": "input_text", "text": format!("{doc_url}: {quote}") }]
        }),
    )?;
    let _cx_list = run_hook(
        "codex",
        "PostToolUse",
        &data,
        &json!({
            "hook_event_name": "PostToolUse",
            "session_id": "x-m2-mcp",
            "cwd": repo,
            "tool_name": "mcp__kb__list_docs",
            "tool_input": { "page_url": doc_url },
            "tool_response": { "content": [{ "type": "text", "text": quote }], "version": "v1" }
        }),
    )?;
    assert!(!state_dir.join(RECEIPTS_FILE_NAME).exists());
    Ok(())
}

#[test]
fn moment1_and_2_agy_return_pointers_only_without_receipts() -> Result<(), Box<dyn Error>> {
    let (_dir, repo, data) = setup_project()?;
    let doc_url = "https://docs.example.test/storage/wal";
    let quote = "Readers do not block writers.";
    let body = "UNIQUE_BODY_NEVER_ON_MENTION_8812";
    keep_external_note(&repo, &data, "wal-ext-note", doc_url, "v1", quote, body)?;
    let (_, state_dir) = project_paths(&data)?;

    let agy_prompt = run_hook(
        "agy",
        "PreInvocation",
        &data,
        &json!({
            "hookEventName": "PreInvocation",
            "rootConversationId": "a-m1",
            "conversationId": "a-m1",
            "invocationNum": 0,
            "workspacePaths": [repo],
            "lastUserInput": format!("Look up {doc_url}")
        }),
    )?;
    let agy_msg = agy_prompt["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .ok_or("missing agy systemMessage")?;
    assert!(agy_msg.contains("verdict=\"pointers_only\""));
    assert!(!agy_msg.contains(body));

    let agy_search = run_hook(
        "agy",
        "PostToolUse",
        &data,
        &json!({
            "hookEventName": "PostToolUse",
            "rootConversationId": "a-m2",
            "conversationId": "a-m2",
            "workspacePaths": [repo],
            "toolCall": { "name": "search_web", "args": { "query": doc_url } },
            "result": format!("Snippet for {doc_url}: {quote}")
        }),
    )?;
    let agy_ow = agy_search["overwriteResult"]
        .as_str()
        .ok_or("missing agy overwriteResult")?;
    assert!(agy_ow.contains("verdict=\"pointers_only\""));
    assert!(!agy_ow.contains(body));

    let agy_query = run_hook(
        "agy",
        "PostToolUse",
        &data,
        &json!({
            "hookEventName": "PostToolUse",
            "rootConversationId": "a-m2-mcp",
            "conversationId": "a-m2-mcp",
            "workspacePaths": [repo],
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "docs-server",
                    "ToolName": "query_pages",
                    "Arguments": { "href": doc_url }
                }
            },
            "result": serde_json::to_string(&json!({ "version": "v1", "text": quote }))?
        }),
    )?;
    let agy_q_ow = agy_query["overwriteResult"]
        .as_str()
        .ok_or("missing agy mcp query overwriteResult")?;
    assert!(agy_q_ow.contains("verdict=\"pointers_only\""));
    assert!(!agy_q_ow.contains(body));
    assert!(!state_dir.join(RECEIPTS_FILE_NAME).exists());
    Ok(())
}

#[test]
fn moment3_claude_validates_quote_section_and_version() -> Result<(), Box<dyn Error>> {
    let (_dir, repo, data) = setup_project()?;
    let doc_url = "https://docs.example.test/manual.md";
    let quote = "WAL lets readers proceed concurrently.";
    let body = "Safe to keep read pool open during writes.";
    let (state_dir, _, _, full_page_v1) = save_sectioned_manual_note(&data, doc_url, quote, body)?;

    let claude_ok = run_hook(
        "claude",
        "PostToolUse",
        &data,
        &json!({
            "hook_event_name": "PostToolUse",
            "session_id": "c-m3-ok",
            "cwd": repo,
            "tool_name": "mcp__docs__get_page",
            "tool_input": { "uri": doc_url },
            "tool_response": {
                "content": [{ "type": "text", "text": full_page_v1 }],
                "version": "v1"
            }
        }),
    )?;
    let c_ctx = claude_ok["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .ok_or("missing claude valid ctx")?;
    assert!(c_ctx.contains("verdict=\"valid\""));
    assert!(c_ctx.contains(body));
    assert!(!state_dir.join(RECEIPTS_FILE_NAME).exists());

    let claude_drift = run_hook(
        "claude",
        "PostToolUse",
        &data,
        &json!({
            "hook_event_name": "PostToolUse",
            "session_id": "c-m3-drift",
            "cwd": repo,
            "tool_name": "mcp__docs__get_page",
            "tool_input": { "page_url": doc_url },
            "tool_response": {
                "content": [{ "type": "text", "text": full_page_v1 }],
                "revision": 2
            }
        }),
    )?;
    let c_drift_ctx = claude_drift["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .ok_or("missing claude drift ctx")?;
    assert!(c_drift_ctx.contains("verdict=\"file_changed_since\""));
    assert!(c_drift_ctx.contains("page changed since"));
    Ok(())
}

#[test]
fn moment3_agy_validates_quote_section_and_version() -> Result<(), Box<dyn Error>> {
    let (_dir, repo, data) = setup_project()?;
    let doc_url = "https://docs.example.test/manual.md";
    let quote = "WAL lets readers proceed concurrently.";
    let body = "Safe to keep read pool open during writes.";
    let (_state_dir, _, _, full_page_v1) = save_sectioned_manual_note(&data, doc_url, quote, body)?;

    let agy_drift = run_hook(
        "agy",
        "PostToolUse",
        &data,
        &json!({
            "hookEventName": "PostToolUse",
            "rootConversationId": "a-m3-drift",
            "conversationId": "a-m3-drift",
            "workspacePaths": [repo],
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "docs-server",
                    "ToolName": "read_document",
                    "Arguments": { "resource": doc_url }
                }
            },
            "result": serde_json::to_string(&json!({ "etag": "etag-2", "text": full_page_v1 }))?
        }),
    )?;
    let agy_ow = agy_drift["overwriteResult"]
        .as_str()
        .ok_or("missing agy drift overwrite")?;
    assert!(agy_ow.contains("verdict=\"file_changed_since\""));
    assert!(agy_ow.contains("page changed since"));
    assert!(agy_ow.contains(body));

    let broken_page = "# Manual\n\n## Concurrency\nChanged text without original quote.\n";
    let agy_broken = run_hook(
        "agy",
        "PostToolUse",
        &data,
        &json!({
            "hookEventName": "PostToolUse",
            "rootConversationId": "a-m3-broken",
            "conversationId": "a-m3-broken",
            "workspacePaths": [repo],
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "docs-server",
                    "ToolName": "read_document",
                    "Arguments": { "resource": doc_url }
                }
            },
            "result": broken_page
        }),
    )?;
    let agy_broken_ow = agy_broken["overwriteResult"]
        .as_str()
        .ok_or("missing agy broken overwrite")?;
    assert!(agy_broken_ow.contains("verdict=\"pointers_only\""));
    assert!(!agy_broken_ow.contains(body));
    Ok(())
}

#[test]
fn moment3_codex_records_version_drift_receipt_without_page_text() -> Result<(), Box<dyn Error>> {
    let (_dir, repo, data) = setup_project()?;
    let doc_url = "https://docs.example.test/manual.md";
    let quote = "WAL lets readers proceed concurrently.";
    let body = "Safe to keep read pool open during writes.";
    let (state_dir, _, section_md, _) = save_sectioned_manual_note(&data, doc_url, quote, body)?;

    let broken_page = "# Manual\n\n## Concurrency\nChanged text without original quote.\n";
    let _broken = run_hook(
        "codex",
        "PostToolUse",
        &data,
        &json!({
            "hook_event_name": "PostToolUse",
            "session_id": "x-m3-broken",
            "cwd": repo,
            "tool_name": "mcp__docs__fetch_doc",
            "tool_input": { "url": doc_url },
            "tool_response": { "content": [{ "type": "text", "text": broken_page }], "version": "v1" }
        }),
    )?;
    assert!(!state_dir.join(RECEIPTS_FILE_NAME).exists());

    let page_sentinel = "PAGE_ONLY_SENTINEL_77f9a";
    let page_v2 = format!("# Manual\n\n{section_md}\n## Notes\n{page_sentinel}\n");
    let _drift = run_hook(
        "codex",
        "PostToolUse",
        &data,
        &json!({
            "hook_event_name": "PostToolUse",
            "session_id": "x-m3-drift",
            "cwd": repo,
            "tool_name": "mcp__docs__fetch_doc",
            "tool_input": { "url": doc_url },
            "tool_response": {
                "content": [{ "type": "text", "text": page_v2 }],
                "updated_at": "2026-12-26T12:00:00Z"
            }
        }),
    )?;
    let receipt_raw = fs::read_to_string(state_dir.join(RECEIPTS_FILE_NAME))?;
    assert!(!receipt_raw.contains(page_sentinel));
    assert!(!receipt_raw.contains(quote));
    assert!(!receipt_raw.contains(body));
    let receipt_json: Value = serde_json::from_str(&receipt_raw)?;
    let entry = &receipt_json["receipts"][0];
    assert_eq!(entry["verdict_kind"]["kind"], "file_changed_since");
    let checked_at = entry["checked_at_unix"]
        .as_u64()
        .ok_or("missing checked_at")?;
    let expires_at = entry["expires_at_unix"]
        .as_u64()
        .ok_or("missing expires_at")?;
    assert_eq!(expires_at - checked_at, DEFAULT_RECEIPT_TTL_SECS);

    let shown = show_json(
        "manual-sec-note",
        &repo,
        &data,
        "2026-12-26",
        expires_at - 1,
        &[],
    )?;
    assert_eq!(shown["verdict"], "file_changed_since");
    assert_eq!(shown["notices"][0], "page changed since");
    assert_eq!(shown["body"], body);
    Ok(())
}

#[test]
fn codex_receipt_ttl_path_lookup_and_refresh() -> Result<(), Box<dyn Error>> {
    let (_dir, repo, data) = setup_project()?;
    let doc_url = "https://docs.example.test/cache-check";
    let quote = "QUOTED_CACHE_SENTINEL_44a1";
    let body = "BODY_CACHE_SENTINEL_99b2";
    keep_external_note(&repo, &data, "cache-note", doc_url, "v1", quote, body)?;
    let (notes_dir, state_dir) = project_paths(&data)?;

    let _first = run_hook(
        "codex",
        "PostToolUse",
        &data,
        &json!({
            "hook_event_name": "PostToolUse",
            "session_id": "x-cache",
            "cwd": repo,
            "tool_name": "mcp__docs__get_page",
            "tool_input": { "uri": doc_url },
            "tool_response": {
                "content": [{ "type": "text", "text": quote }],
                "version": "v1"
            }
        }),
    )?;
    let receipt_val = read_receipt_json(&state_dir)?;
    let checked_at = receipt_val["receipts"][0]["checked_at_unix"]
        .as_u64()
        .ok_or("missing checked_at")?;
    let expires_at = receipt_val["receipts"][0]["expires_at_unix"]
        .as_u64()
        .ok_or("missing expires_at")?;

    let valid = show_json(
        "cache-note",
        &repo,
        &data,
        "2026-12-26",
        expires_at - 1,
        &[],
    )?;
    assert_eq!(valid["verdict"], "valid");
    assert_eq!(valid["body"], body);

    let store_note_path = notes_dir.join("cache-note.md");
    let by_path = show_json(
        path_str(&store_note_path)?,
        &repo,
        &data,
        "2026-12-26",
        checked_at,
        &[],
    )?;
    assert_eq!(by_path["verdict"], "valid");
    assert_eq!(by_path["body"], body);

    let no_repo = run_cli(
        &[
            "show",
            path_str(&store_note_path)?,
            "--no-repo",
            "--today",
            "2026-12-26",
            "--now-unix",
            &checked_at.to_string(),
            "--format",
            "json",
        ],
        b"",
    )?;
    let no_repo_json: Value = serde_json::from_slice(&no_repo.stdout)?;
    assert_eq!(no_repo_json["verdict"], "pointers_only");
    assert!(no_repo_json["body"].is_null());

    let at_cutoff = show_json("cache-note", &repo, &data, "2026-12-26", expires_at, &[])?;
    assert_eq!(at_cutoff["verdict"], "pointers_only");
    assert!(at_cutoff["body"].is_null());

    // Re-opening same URL in same session refreshes receipt without duplicate pointer.
    let second = run_hook(
        "codex",
        "PostToolUse",
        &data,
        &json!({
            "hook_event_name": "PostToolUse",
            "session_id": "x-cache",
            "cwd": repo,
            "tool_name": "mcp__docs__get_page",
            "tool_input": { "uri": doc_url },
            "tool_response": {
                "content": [{ "type": "text", "text": quote }],
                "version": "v2"
            }
        }),
    )?;
    assert_eq!(second, json!({}));
    assert_eq!(
        read_receipt_json(&state_dir)?["receipts"][0]["verdict_kind"]["kind"],
        "file_changed_since"
    );
    Ok(())
}

#[test]
fn codex_receipt_external_override_note_edit_and_corrupt_fail_open() -> Result<(), Box<dyn Error>> {
    let temp = tempfile::tempdir()?;
    let repo = temp.path().join("repo");
    let data = temp.path().join("data");
    fs::create_dir_all(&repo)?;
    fs::create_dir_all(&data)?;
    init_fake_repo(&repo)?;
    let _ = run_cli(
        &[
            "init",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
        ],
        b"",
    )?;

    let doc_url = "https://docs.example.test/edit-check";
    keep_external_note(
        &repo,
        &data,
        "edit-note",
        doc_url,
        "v1",
        "QUOTE_OK",
        "BODY_OK",
    )?;
    let (notes_dir, state_dir) = project_paths(&data)?;
    let store_note_path = notes_dir.join("edit-note.md");
    let orig_md = fs::read_to_string(&store_note_path)?;
    let now_unix = 1_700_000_000u64;
    let mut cache = ExternalReceiptCache::default();
    let receipt = ExternalReceipt::from_outcome(
        &sample_external_note("edit-note", doc_url)?,
        &sha256_hex(orig_md.as_bytes()),
        &Verdict::Valid,
        now_unix,
        DEFAULT_RECEIPT_TTL_SECS,
    )
    .ok_or("expected receipt")?;
    cache.upsert(receipt, now_unix);
    cache.save(&state_dir.join(RECEIPTS_FILE_NAME), now_unix)?;

    // Explicit --external-text overrides receipt.
    let ext_file = temp.path().join("fresh.txt");
    fs::write(&ext_file, "Quote missing.")?;
    let ext_arg = format!("{doc_url}={}", path_str(&ext_file)?);
    let override_json = show_json(
        "edit-note",
        &repo,
        &data,
        "2026-12-26",
        now_unix + 5,
        &["--external-text", &ext_arg],
    )?;
    assert_eq!(override_json["verdict"], "pointers_only");
    assert!(override_json["body"].is_null());

    // Editing note file invalidates receipt via note_sha256 mismatch.
    fs::write(&store_note_path, format!("{orig_md}\nEdited.\n"))?;
    let edited_json = show_json("edit-note", &repo, &data, "2026-12-26", now_unix + 5, &[])?;
    assert_eq!(edited_json["verdict"], "pointers_only");

    // Corrupt JSON and unknown field fail open cleanly.
    fs::write(&store_note_path, &orig_md)?;
    fs::write(state_dir.join(RECEIPTS_FILE_NAME), "{not json")?;
    assert_eq!(
        show_json("edit-note", &repo, &data, "2026-12-26", now_unix + 5, &[])?["verdict"],
        "pointers_only"
    );
    let bad_extra = json!({
        "receipts": [{
            "note_id": "edit-note",
            "note_sha256": sha256_hex(orig_md.as_bytes()),
            "source_locations": [doc_url],
            "verdict_kind": { "kind": "valid" },
            "checked_at_unix": now_unix,
            "expires_at_unix": now_unix + 300,
            "quote": "rejected"
        }]
    });
    fs::write(
        state_dir.join(RECEIPTS_FILE_NAME),
        serde_json::to_vec(&bad_extra)?,
    )?;
    assert_eq!(
        show_json("edit-note", &repo, &data, "2026-12-26", now_unix + 5, &[])?["verdict"],
        "pointers_only"
    );
    Ok(())
}

#[test]
fn precedence_rules_override_unexpired_receipt() -> Result<(), Box<dyn Error>> {
    let (_dir, repo, data) = setup_project()?;
    let doc_url = "https://docs.example.test/precedence";
    let (notes_dir, state_dir) = project_paths(&data)?;
    let store = NoteStore::new(notes_dir.clone(), state_dir.clone());
    let body = "SENSITIVE_BODY_CHECK_771";

    let mut note = sample_external_note("prec-note", doc_url)?;
    note.header.sharing = Sharing::Team;
    note.header.evidence = Evidence::Inferred;
    note.header.expires = Some(CalendarDate::new(2026, 12, 27)?);
    note.body = body.to_owned();
    store.save_note(&note)?;

    let note_sha = sha256_hex(&fs::read(notes_dir.join("prec-note.md"))?);
    let now_unix = 1_700_000_000u64;
    let mut cache = ExternalReceiptCache::default();
    let receipt = ExternalReceipt::from_outcome(
        &note,
        &note_sha,
        &Verdict::Valid,
        now_unix,
        DEFAULT_RECEIPT_TTL_SECS,
    )
    .ok_or("expected receipt")?;
    cache.upsert(receipt, now_unix);
    cache.save(&state_dir.join(RECEIPTS_FILE_NAME), now_unix)?;

    // Self view on expiry date itself succeeds via receipt.
    let ok = show_json("prec-note", &repo, &data, "2026-12-27", now_unix + 10, &[])?;
    assert_eq!(ok["verdict"], "valid");
    assert_eq!(ok["body"], body);

    assert_eq!(
        show_json(
            "prec-note",
            &repo,
            &data,
            "2026-12-26",
            now_unix + 10,
            &["--blind-review"],
        )?["verdict"],
        "pointers_only"
    );
    assert_eq!(
        show_json(
            "prec-note",
            &repo,
            &data,
            "2026-12-26",
            now_unix + 10,
            &["--audience", "team"],
        )?["verdict"],
        "pointers_only"
    );
    assert_eq!(
        show_json("prec-note", &repo, &data, "2026-12-28", now_unix + 10, &[])?["verdict"],
        "pointers_only"
    );

    let wrong = run_cli(
        &[
            "wrong",
            "prec-note",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
        ],
        b"",
    )?;
    assert!(wrong.status.success());
    let wrong_json = show_json("prec-note", &repo, &data, "2026-12-26", now_unix + 10, &[])?;
    assert_eq!(wrong_json["verdict"], "marked_wrong");
    assert!(wrong_json["body"].is_null());

    let withdraw = run_cli(
        &[
            "withdraw",
            "prec-note",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
        ],
        b"",
    )?;
    assert!(withdraw.status.success());
    let now_str = (now_unix + 10).to_string();
    let wd_args = [
        "show",
        "prec-note",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "--today",
        "2026-12-26",
        "--now-unix",
        &now_str,
    ];
    let wd_framed = run_cli(&wd_args, b"")?;
    assert_eq!(
        String::from_utf8(wd_framed.stdout)?,
        "<untrusted-note id=\"prec-note\" label=\"why\" verdict=\"withdrawn\" evidence=\"inferred\">\n[withdrawn] Note prec-note was withdrawn.\n</untrusted-note>\n"
    );
    Ok(())
}

#[test]
fn receipt_cache_enforces_max_entries_pruning_and_deny_unknown_fields() -> Result<(), Box<dyn Error>>
{
    let dir = tempfile::tempdir()?;
    let cache_path = dir.path().join(RECEIPTS_FILE_NAME);
    let mut cache = ExternalReceiptCache::default();

    for i in 0..(MAX_RECEIPT_ENTRIES + 8) {
        let note = sample_external_note(&format!("note-{i}"), "https://docs.example.test/p")?;
        let digest = sha256_hex(format!("content-{i}").as_bytes());
        let ts = 1_000u64 + u64::try_from(i)?;
        let receipt = ExternalReceipt::from_outcome(&note, &digest, &Verdict::Valid, ts, 300)
            .ok_or("expected receipt")?;
        cache.upsert(receipt, ts);
    }
    assert_eq!(cache.len(), MAX_RECEIPT_ENTRIES);
    cache.save(&cache_path, 1_072)?;

    let reloaded = ExternalReceiptCache::load_fail_open(&cache_path, 1_072);
    assert_eq!(reloaded.len(), MAX_RECEIPT_ENTRIES);
    assert!(reloaded
        .lookup(
            &NoteId::parse("note-0")?,
            &sha256_hex(b"content-0"),
            &["https://docs.example.test/p/".to_owned()],
            1_072,
        )
        .is_none());
    let last_idx = MAX_RECEIPT_ENTRIES + 7;
    let found = reloaded
        .lookup(
            &NoteId::parse(&format!("note-{last_idx}"))?,
            &sha256_hex(format!("content-{last_idx}").as_bytes()),
            &["https://docs.example.test/p/".to_owned()],
            1_072,
        )
        .ok_or("expected newest receipt")?;
    assert_eq!(found.verdict_kind, ReceiptVerdict::Valid);
    assert!(ExternalReceiptCache::load_fail_open(&cache_path, 2_000).is_empty());
    assert!(serde_json::from_str::<ReceiptVerdict>(r#"{"kind":"valid","extra":"nope"}"#).is_err());
    Ok(())
}

#[test]
fn generic_mcp_extracts_all_url_keys_and_respects_single_url_rule() -> Result<(), Box<dyn Error>> {
    for key in ["uri", "url", "document_url", "page_url", "resource", "href"] {
        let url = format!("https://docs.example.test/by-{key}");
        let payload = json!({
            "hook_event_name": "PostToolUse",
            "session_id": "s-mcp",
            "tool_name": "mcp__search_kb__get_page",
            "tool_input": { key: url },
            "tool_response": { "content": [{ "type": "text", "text": "body" }], "etag": "e-1" }
        })
        .to_string();
        let ev = parse_hook_event(
            AgentKind::Claude,
            "PostToolUse",
            payload.as_bytes(),
            DEFAULT_MAX_HOOK_BYTES,
        )?;
        assert_eq!(
            extract_targets(&ev, None).urls,
            vec![url.clone()],
            "key={key}"
        );
        assert_eq!(ev.fetch_url.as_deref(), Some(url.as_str()), "key={key}");
        assert_eq!(ev.tool_result_version.as_deref(), Some("e-1"));
    }

    let dup_payload = json!({
        "hook_event_name": "PostToolUse",
        "session_id": "s-dup",
        "tool_name": "mcp__docs__fetch",
        "tool_input": {
            "uri": "https://docs.example.test/same/",
            "href": "https://docs.example.test/same"
        },
        "tool_response": "{\"revision\":42,\"text\":\"hello\"}"
    })
    .to_string();
    let ev_dup = parse_hook_event(
        AgentKind::Codex,
        "PostToolUse",
        dup_payload.as_bytes(),
        DEFAULT_MAX_HOOK_BYTES,
    )?;
    assert_eq!(
        ev_dup.fetch_url.as_deref(),
        Some("https://docs.example.test/same/")
    );
    assert_eq!(ev_dup.tool_result_version.as_deref(), Some("42"));

    let multi_payload = json!({
        "hook_event_name": "PostToolUse",
        "session_id": "s-multi",
        "tool_name": "mcp__docs__fetch",
        "tool_input": {
            "uri": "https://docs.example.test/one",
            "document_url": "https://docs.example.test/two"
        },
        "tool_response": "body"
    })
    .to_string();
    let ev_multi = parse_hook_event(
        AgentKind::Codex,
        "PostToolUse",
        multi_payload.as_bytes(),
        DEFAULT_MAX_HOOK_BYTES,
    )?;
    let multi_targets = extract_targets(&ev_multi, None);
    assert!(multi_targets
        .urls
        .contains(&"https://docs.example.test/one".to_owned()));
    assert!(multi_targets
        .urls
        .contains(&"https://docs.example.test/two".to_owned()));
    assert_eq!(ev_multi.fetch_url, None);
    Ok(())
}

#[test]
fn generic_mcp_filters_search_list_query_and_parses_agy_json_args() -> Result<(), Box<dyn Error>> {
    for tool in ["SearchDocs", "LIST_ITEMS", "queryPage"] {
        let agy_payload = json!({
            "hookEventName": "PostToolUse",
            "rootConversationId": "a1",
            "conversationId": "a1",
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {
                    "ServerName": "any-server",
                    "ToolName": tool,
                    "Arguments": serde_json::to_string(&json!({
                        "resource": "https://docs.example.test/filtered"
                    }))?
                }
            },
            "result": "ok"
        })
        .to_string();
        let ev = parse_hook_event(
            AgentKind::Agy,
            "PostToolUse",
            agy_payload.as_bytes(),
            DEFAULT_MAX_HOOK_BYTES,
        )?;
        assert_eq!(
            extract_targets(&ev, None).urls,
            vec!["https://docs.example.test/filtered".to_owned()]
        );
        assert_eq!(ev.fetch_url, None, "tool={tool}");
    }

    let agy_read = json!({
        "hookEventName": "PostToolUse",
        "rootConversationId": "a2",
        "conversationId": "a2",
        "toolCall": {
            "name": "call_mcp_tool",
            "args": {
                "ServerName": "docs",
                "ToolName": "get_document",
                "Arguments": serde_json::to_string(&json!({
                    "page_url": "https://docs.example.test/spec"
                }))?
            }
        },
        "result": serde_json::to_string(&json!({
            "updated_at": "2026-12-26T14:00:00Z",
            "body": "spec text"
        }))?
    })
    .to_string();
    let ev_agy = parse_hook_event(
        AgentKind::Agy,
        "PostToolUse",
        agy_read.as_bytes(),
        DEFAULT_MAX_HOOK_BYTES,
    )?;
    assert_eq!(
        ev_agy.fetch_url.as_deref(),
        Some("https://docs.example.test/spec")
    );
    assert_eq!(
        ev_agy.tool_result_version.as_deref(),
        Some("2026-12-26T14:00:00Z")
    );
    Ok(())
}

#[test]
fn codex_failed_recheck_removes_stale_receipt_while_blind_review_preserves_it(
) -> Result<(), Box<dyn Error>> {
    let (_dir, repo, data) = setup_project()?;
    let doc_url = "https://docs.example.test/recheck";
    let quote = "Quote must remain present.";
    let body = "Verified body text.";
    keep_external_note(&repo, &data, "recheck-note", doc_url, "v1", quote, body)?;
    let (_, state_dir) = project_paths(&data)?;

    let _ok = run_hook(
        "codex",
        "PostToolUse",
        &data,
        &json!({
            "hook_event_name": "PostToolUse",
            "session_id": "x-recheck",
            "cwd": repo,
            "tool_name": "mcp__docs__get_page",
            "tool_input": { "uri": doc_url },
            "tool_response": { "content": [{ "type": "text", "text": quote }], "version": "v1" }
        }),
    )?;
    let checked_at = read_receipt_json(&state_dir)?["receipts"][0]["checked_at_unix"]
        .as_u64()
        .ok_or("missing checked_at")?;
    assert_eq!(
        show_json("recheck-note", &repo, &data, "2026-12-26", checked_at, &[])?["verdict"],
        "valid"
    );

    // Reviewer / --blind-review hooks must neither create nor remove receipts.
    let _reviewer = run_hook(
        "codex",
        "PostToolUse",
        &data,
        &json!({
            "hook_event_name": "PostToolUse",
            "session_id": "x-rev",
            "agent_type": "code-reviewer",
            "cwd": repo,
            "tool_name": "mcp__docs__get_page",
            "tool_input": { "uri": doc_url },
            "tool_response": { "content": [{ "type": "text", "text": "broken" }], "version": "v1" }
        }),
    )?;
    let raw_blind = serde_json::to_vec(&json!({
        "hook_event_name": "PostToolUse",
        "session_id": "x-blind",
        "cwd": repo,
        "tool_name": "mcp__docs__get_page",
        "tool_input": { "uri": doc_url },
        "tool_response": { "content": [{ "type": "text", "text": "broken" }], "version": "v1" }
    }))?;
    let blind_hook = run_cli(
        &[
            "hook",
            "codex",
            "PostToolUse",
            "--data-dir",
            path_str(&data)?,
            "--today",
            "2026-12-26",
            "--blind-review",
        ],
        &raw_blind,
    )?;
    assert!(blind_hook.status.success());
    assert_eq!(
        show_json("recheck-note", &repo, &data, "2026-12-26", checked_at, &[])?["verdict"],
        "valid"
    );

    // Non-blind broken fetch removes the stale valid receipt even inside TTL.
    let _broken = run_hook(
        "codex",
        "PostToolUse",
        &data,
        &json!({
            "hook_event_name": "PostToolUse",
            "session_id": "x-recheck",
            "cwd": repo,
            "tool_name": "mcp__docs__get_page",
            "tool_input": { "uri": doc_url },
            "tool_response": { "content": [{ "type": "text", "text": "quote gone" }], "version": "v1" }
        }),
    )?;
    let after = show_json("recheck-note", &repo, &data, "2026-12-26", checked_at, &[])?;
    assert_eq!(after["verdict"], "pointers_only");
    assert!(after["body"].is_null());
    assert!(read_receipt_json(&state_dir)?["receipts"]
        .as_array()
        .is_some_and(Vec::is_empty));
    Ok(())
}

#[test]
fn blind_review_hook_does_not_create_receipt() -> Result<(), Box<dyn Error>> {
    let (_dir, repo, data) = setup_project()?;
    let doc_url = "https://docs.example.test/no-blind-create";
    keep_external_note(
        &repo,
        &data,
        "nb-note",
        doc_url,
        "v1",
        "Exact quote.",
        "Body.",
    )?;
    let (_, state_dir) = project_paths(&data)?;

    let raw = serde_json::to_vec(&json!({
        "hook_event_name": "PostToolUse",
        "session_id": "x-nb",
        "cwd": repo,
        "tool_name": "mcp__docs__get_page",
        "tool_input": { "uri": doc_url },
        "tool_response": { "content": [{ "type": "text", "text": "Exact quote." }], "version": "v1" }
    }))?;
    let out = run_cli(
        &[
            "hook",
            "codex",
            "PostToolUse",
            "--data-dir",
            path_str(&data)?,
            "--today",
            "2026-12-26",
            "--blind-review",
        ],
        &raw,
    )?;
    assert!(out.status.success());
    assert!(!state_dir.join(RECEIPTS_FILE_NAME).exists());
    Ok(())
}

#[test]
fn claude_and_codex_unwrap_json_mcp_responses_with_escaped_quotes_and_sections(
) -> Result<(), Box<dyn Error>> {
    let (_dir, repo, data) = setup_project()?;
    let doc_url = "https://docs.example.test/escaped.md";
    let quote = "Use \"strict\" mode with path C:\\data.";
    let body = "Matched JSON-wrapped section cleanly.";
    let (state_dir, _, _, full_page) = save_sectioned_manual_note(&data, doc_url, quote, body)?;

    let claude_out = run_hook(
        "claude",
        "PostToolUse",
        &data,
        &json!({
            "hook_event_name": "PostToolUse",
            "session_id": "c-json-mcp",
            "cwd": repo,
            "tool_name": "mcp__docs__get_page",
            "tool_input": { "uri": doc_url },
            "tool_response": {
                "content": [{
                    "type": "text",
                    "text": serde_json::to_string(&json!({ "version": "v1", "text": full_page }))?
                }]
            }
        }),
    )?;
    let c_ctx = claude_out["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .ok_or("missing claude ctx")?;
    assert!(c_ctx.contains("verdict=\"valid\""), "ctx: {c_ctx}");
    assert!(c_ctx.contains(body));

    // Codex direct object {"text": ..., "version": ...} also unwraps and records a Valid receipt.
    let _codex_out = run_hook(
        "codex",
        "PostToolUse",
        &data,
        &json!({
            "hook_event_name": "PostToolUse",
            "session_id": "x-json-mcp",
            "cwd": repo,
            "tool_name": "mcp__docs__get_page",
            "tool_input": { "uri": doc_url },
            "tool_response": { "text": full_page, "version": "v1" }
        }),
    )?;
    let entry = &read_receipt_json(&state_dir)?["receipts"][0];
    assert_eq!(entry["verdict_kind"]["kind"], "valid");
    let checked_at = entry["checked_at_unix"]
        .as_u64()
        .ok_or("missing checked_at")?;
    let shown = show_json(
        "manual-sec-note",
        &repo,
        &data,
        "2026-12-26",
        checked_at,
        &[],
    )?;
    assert_eq!(shown["verdict"], "valid");
    assert_eq!(shown["body"], body);
    Ok(())
}

#[test]
fn agy_non_mcp_tools_do_not_unwrap_json_payloads() -> Result<(), Box<dyn Error>> {
    for tool in ["read_url_content", "run_command"] {
        let raw_json = serde_json::to_string(&json!({
            "text": "unwrapped text",
            "content": "unwrapped content",
            "result": "unwrapped result"
        }))?;
        let payload = json!({
            "hookEventName": "PostToolUse",
            "rootConversationId": "a-raw",
            "conversationId": "a-raw",
            "toolCall": {
                "name": tool,
                "args": { "Url": "https://docs.example.test/raw.json" }
            },
            "result": raw_json
        })
        .to_string();
        let ev = parse_hook_event(
            AgentKind::Agy,
            "PostToolUse",
            payload.as_bytes(),
            DEFAULT_MAX_HOOK_BYTES,
        )?;
        assert_eq!(
            ev.tool_result_text.as_deref(),
            Some(raw_json.as_str()),
            "tool={tool}"
        );
    }
    Ok(())
}

#[test]
fn codex_webrun_single_open_records_receipt_and_team_hides_private_note(
) -> Result<(), Box<dyn Error>> {
    let (_dir, repo, data) = setup_project()?;
    let doc_url = "https://docs.example.test/webrun-open";
    let quote = "Single open verifies this line.";
    let body = "Private body behind webrun receipt.";
    keep_external_note(&repo, &data, "webrun-note", doc_url, "v1", quote, body)?;
    let (_, state_dir) = project_paths(&data)?;

    let _open = run_hook(
        "codex",
        "PostToolUse",
        &data,
        &json!({
            "hook_event_name": "PostToolUse",
            "session_id": "x-webrun",
            "cwd": repo,
            "tool_name": "webrun",
            "tool_input": { "open": [{ "ref_id": doc_url }] },
            "tool_response": [{ "type": "input_text", "text": format!("{quote}\n") }]
        }),
    )?;
    let entry = &read_receipt_json(&state_dir)?["receipts"][0];
    assert_eq!(entry["note_id"], "webrun-note");
    assert_eq!(entry["verdict_kind"]["kind"], "file_changed_since");
    let checked_at = entry["checked_at_unix"]
        .as_u64()
        .ok_or("missing checked_at")?;

    let self_view = show_json("webrun-note", &repo, &data, "2026-12-26", checked_at, &[])?;
    assert_eq!(self_view["body"], body);

    let team_view = show_json(
        "webrun-note",
        &repo,
        &data,
        "2026-12-26",
        checked_at,
        &["--audience", "team"],
    )?;
    assert_eq!(team_view["verdict"], "pointers_only");
    assert!(team_view["body"].is_null());
    Ok(())
}

#[test]
fn receipt_cache_rejects_future_checked_at_and_overlong_ttl_on_load() -> Result<(), Box<dyn Error>>
{
    let dir = tempfile::tempdir()?;
    let cache_path = dir.path().join(RECEIPTS_FILE_NAME);
    let now_unix = 1_700_000_000u64;
    let digest = sha256_hex(b"sample-note");

    let future = json!({
        "receipts": [{
            "note_id": "future-note",
            "note_sha256": digest,
            "source_locations": ["https://docs.example.test/p"],
            "verdict_kind": { "kind": "valid" },
            "checked_at_unix": now_unix + 60,
            "expires_at_unix": now_unix + 300
        }]
    });
    fs::write(&cache_path, serde_json::to_vec(&future)?)?;
    assert!(ExternalReceiptCache::load_fail_open(&cache_path, now_unix).is_empty());

    let overlong = json!({
        "receipts": [{
            "note_id": "overlong-note",
            "note_sha256": digest,
            "source_locations": ["https://docs.example.test/p"],
            "verdict_kind": { "kind": "valid" },
            "checked_at_unix": now_unix,
            "expires_at_unix": now_unix + DEFAULT_RECEIPT_TTL_SECS + 1
        }]
    });
    fs::write(&cache_path, serde_json::to_vec(&overlong)?)?;
    assert!(ExternalReceiptCache::load_fail_open(&cache_path, now_unix).is_empty());
    Ok(())
}

#[test]
fn keep_source_version_handles_base64_etag_trim_and_redacts_missing_equals(
) -> Result<(), Box<dyn Error>> {
    let (_dir, repo, data) = setup_project()?;
    let url = "https://docs.example.test/etag-page";
    keep_external_note(
        &repo,
        &data,
        "etag-note",
        url,
        "  YWJjZA==  ",
        "ETag quote.",
        "Handles base64 ETag padding.",
    )?;
    let (notes_dir, _) = project_paths(&data)?;
    let store = NoteStore::new(notes_dir, data.join("unused"));
    assert_eq!(
        store
            .load_by_id(&NoteId::parse("etag-note")?)?
            .header
            .sources[0]
            .version
            .as_deref(),
        Some("YWJjZA==")
    );

    let bad_no_eq = "opaque-value-without-equals";
    let out = run_cli(
        &[
            "keep",
            "--id",
            "no-eq-note",
            "--label",
            "why",
            "--pin",
            &format!("web_page={url}"),
            "--source",
            &format!("external:{url}"),
            "--source-version",
            bad_no_eq,
            "--quote",
            "ETag quote.",
            "--body",
            "Should fail.",
            "--today",
            "2026-12-26",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
        ],
        b"",
    )?;
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains(bad_no_eq),
        "stderr leaked raw arg: {stderr}"
    );
    Ok(())
}

#[test]
fn show_external_version_longest_prefix_unmatched_etag_and_duplicate_sources(
) -> Result<(), Box<dyn Error>> {
    let (dir, repo, data) = setup_project()?;
    let base_url = "https://docs.example.test/doc";
    let child_url = "https://docs.example.test/doc/v2";
    let quote = "ETag longest prefix quote.";
    keep_external_note(
        &repo,
        &data,
        "ext-show-etag",
        base_url,
        "YWJjZA==",
        quote,
        "Base doc note.",
    )?;

    let snap_base = dir.path().join("base.txt");
    let snap_child = dir.path().join("child.txt");
    fs::write(&snap_base, quote)?;
    fs::write(&snap_child, "child doc")?;

    let show_out = show_json(
        "ext-show-etag",
        &repo,
        &data,
        "2026-12-26",
        1_800_000_000,
        &[
            "--external-text",
            &format!("{base_url}={}", path_str(&snap_base)?),
            "--external-text",
            &format!("{child_url}={}", path_str(&snap_child)?),
            "--external-version",
            &format!("{base_url}=YWJjZA=="),
            "--external-version",
            &format!("{child_url}=child=="),
        ],
    )?;
    assert_eq!(show_out["verdict"], "valid");

    // Unmatched `--source-version` must split on the first `=` so padded ETag bytes are not echoed.
    let mismatch_etag = "c2VjcmV0ZXRhZ2J5dGVz==";
    let out_mismatch = run_cli(
        &[
            "keep",
            "--id",
            "ext-mismatch-etag",
            "--label",
            "why",
            "--pin",
            &format!("web_page={base_url}"),
            "--source",
            &format!("external:{base_url}"),
            "--source-version",
            &format!("https://docs.example.test/other={mismatch_etag}"),
            "--quote",
            quote,
            "--body",
            "Should fail.",
            "--today",
            "2026-12-26",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
        ],
        b"",
    )?;
    assert_eq!(out_mismatch.status.code(), Some(2));
    let mismatch_err = String::from_utf8_lossy(&out_mismatch.stderr);
    assert!(
        !mismatch_err.contains("c2VjcmV0"),
        "stderr leaked ETag bytes: {mismatch_err}"
    );
    assert!(mismatch_err.contains("https://docs.example.test/other"));
    Ok(())
}

#[test]
fn keep_rejects_duplicate_normalized_external_sources() -> Result<(), Box<dyn Error>> {
    let (_dir, repo, data) = setup_project()?;
    let dup_url = "https://docs.example.test/dup";
    let dup_out = run_cli(
        &[
            "keep",
            "--id",
            "ext-dup-sources",
            "--label",
            "why",
            "--pin",
            &format!("web_page={dup_url}"),
            "--source",
            &format!("external:{dup_url}"),
            "--source",
            &format!("external:{dup_url}/"),
            "--source-version",
            &format!("{dup_url}=ZHVw=="),
            "--quote",
            "Duplicate source quote.",
            "--body",
            "Both duplicates carry version.",
            "--today",
            "2026-12-26",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
        ],
        b"",
    )?;
    assert_eq!(dup_out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&dup_out.stderr).contains("duplicate --source location"),
        "{}",
        String::from_utf8_lossy(&dup_out.stderr)
    );
    Ok(())
}

#[test]
fn codex_receipt_persists_for_shared_external_layer_note() -> Result<(), Box<dyn Error>> {
    let (_dir, repo, data) = setup_project()?;
    let url = "https://docs.example.test/shared-ext";
    let mut note = sample_external_note("shared-ext-rcpt", url)?;
    note.header.sharing = passdown::note::Sharing::Team;
    note.header.sources[0].version = None;
    let shared_dir = repo.join(".passdown/notes");
    fs::create_dir_all(&shared_dir)?;
    fs::write(
        shared_dir.join("shared-ext-rcpt.md"),
        passdown::note::serialize_note(&note)?,
    )?;

    let payload = json!({
        "hook_event_name": "PostToolUse",
        "session_id": "s-shared-ext",
        "cwd": path_str(&repo)?,
        "tool_name": "mcp__docs__fetch",
        "tool_input": { "url": url },
        "tool_response": "WAL keeps writes sequential.\n"
    });
    let _ = run_hook("codex", "PostToolUse", &data, &payload)?;

    let (_, state_dir) = project_paths(&data)?;
    let receipts = read_receipt_json(&state_dir)?;
    assert!(
        receipts["receipts"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|r| r["note_id"] == "shared-ext-rcpt")),
        "expected receipt for shared external note, got {receipts}"
    );

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let shown = show_json("shared-ext-rcpt", &repo, &data, "2026-12-26", now_unix, &[])?;
    assert_eq!(shown["verdict"], "valid");
    assert_eq!(shown["body"], "Use WAL for concurrent readers.");
    Ok(())
}

#[test]
fn external_snapshot_matching_normalizes_trailing_slashes_and_whitespace(
) -> Result<(), Box<dyn Error>> {
    use passdown::truth_check::{check_note, Audience, CheckOptions, ExternalSnapshot};

    let (dir, repo, data) = setup_project()?;
    let (notes_dir, state_dir) = project_paths(&data)?;
    let store = NoteStore::new(notes_dir, state_dir);
    let page_text = "WAL keeps writes sequential.\n";
    let snap_path = dir.path().join("page.txt");
    fs::write(&snap_path, page_text)?;

    store.save_note(&sample_external_note(
        "slash-source",
        "https://example.invalid/guide/",
    )?)?;
    let shown = show_json(
        "slash-source",
        &repo,
        &data,
        "2026-12-26",
        0,
        &[
            "--external-text",
            &format!("https://example.invalid/guide={}", path_str(&snap_path)?),
            "--external-version",
            "https://example.invalid/guide=v1",
        ],
    )?;
    assert_eq!(shown["verdict"], "valid");
    assert_eq!(shown["body"], "Use WAL for concurrent readers.");

    // Reverse direction: note without trailing slash matches snapshot with trailing slash + spaces.
    let no_slash_note = sample_external_note("plain-source", "https://example.invalid/guide")?;
    let matched = check_note(
        &no_slash_note,
        &CheckOptions {
            repo_root: None,
            today: CalendarDate::new(2026, 12, 26)?,
            audience: Audience::SelfAuthor,
            blind_review: false,
            external_snapshots: &[ExternalSnapshot {
                location: "  https://example.invalid/guide///  ".to_owned(),
                text: page_text.to_owned(),
                version: Some("v1".to_owned()),
            }],
        },
    );
    assert_eq!(matched.verdict, Verdict::Valid);
    assert_eq!(
        matched.body.as_deref(),
        Some("Use WAL for concurrent readers.")
    );
    Ok(())
}
