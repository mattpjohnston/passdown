#![forbid(unsafe_code)]

mod common;

use std::error::Error;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use common::{make_git_repo, path_str, setup_project, synthetic_gh_token, write_file};
use passdown::mcp::{truncate_reply, MAX_MCP_REPLY_BYTES};
use passdown::project::{discover_repo, init_project};
use serde_json::{json, Value};

const TODAY: &str = "2026-12-26";

fn spawn_mcp(repo: &Path, data_dir: &Path) -> Result<McpClient, Box<dyn Error>> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_passdown"))
        .args([
            "mcp",
            "--repo",
            path_str(repo)?,
            "--data-dir",
            path_str(data_dir)?,
            "--today",
            TODAY,
        ])
        .env_remove("PASSDOWN_DATA_DIR")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdin = child.stdin.take().ok_or("missing child stdin")?;
    let stdout = child.stdout.take().ok_or("missing child stdout")?;
    Ok(McpClient {
        child,
        stdin: Some(stdin),
        stdout: BufReader::new(stdout),
    })
}

struct McpClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl McpClient {
    fn send_line(&mut self, line: &str) -> Result<(), Box<dyn Error>> {
        let stdin = self.stdin.as_mut().ok_or("stdin already closed")?;
        stdin.write_all(line.as_bytes())?;
        stdin.write_all(b"\n")?;
        stdin.flush()?;
        Ok(())
    }

    fn send_json_line(&mut self, msg: &Value) -> Result<(), Box<dyn Error>> {
        let encoded = serde_json::to_string(msg)?;
        self.send_line(&encoded)
    }

    fn read_json_line(&mut self) -> Result<Value, Box<dyn Error>> {
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line)?;
        if n == 0 {
            return Err("unexpected EOF reading MCP JSON line".into());
        }
        Ok(serde_json::from_str(line.trim())?)
    }

    fn send_content_length(
        &mut self,
        payload: &[u8],
        with_content_type: bool,
    ) -> Result<(), Box<dyn Error>> {
        let stdin = self.stdin.as_mut().ok_or("stdin already closed")?;
        if with_content_type {
            stdin.write_all(b"Content-Type: application/vscode-jsonrpc; charset=utf-8\r\n")?;
        }
        write!(stdin, "Content-Length: {}\r\n\r\n", payload.len())?;
        stdin.write_all(payload)?;
        stdin.flush()?;
        Ok(())
    }

    fn read_content_length(&mut self) -> Result<Value, Box<dyn Error>> {
        let mut content_len: Option<usize> = None;
        loop {
            let mut line = String::new();
            let n = self.stdout.read_line(&mut line)?;
            if n == 0 {
                return Err("unexpected EOF reading Content-Length header".into());
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = Some(v.trim().parse::<usize>()?);
                }
            }
        }
        let len = content_len.ok_or("missing Content-Length in server reply")?;
        let mut body = vec![0u8; len];
        self.stdout.read_exact(&mut body)?;
        Ok(serde_json::from_slice(&body)?)
    }

    fn finish_eof(mut self) -> Result<(std::process::ExitStatus, String), Box<dyn Error>> {
        drop(self.stdin.take());
        let status = self.child.wait()?;
        let mut stderr = String::new();
        if let Some(mut err_pipe) = self.child.stderr.take() {
            err_pipe.read_to_string(&mut stderr)?;
        }
        Ok((status, stderr))
    }
}

fn tool_text(resp: &Value) -> Result<(&str, bool), Box<dyn Error>> {
    let result = resp.get("result").ok_or("missing result")?;
    let is_error = result
        .get("isError")
        .and_then(Value::as_bool)
        .ok_or("missing isError")?;
    let text = result
        .get("content")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|item| item.get("text"))
        .and_then(Value::as_str)
        .ok_or("missing content[0].text")?;
    Ok((text, is_error))
}

fn call_tool(
    client: &mut McpClient,
    id: u64,
    name: &str,
    arguments: &Value,
) -> Result<(String, bool), Box<dyn Error>> {
    client.send_json_line(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    }))?;
    let resp = client.read_json_line()?;
    assert_eq!(resp["id"], id);
    let (text, is_err) = tool_text(&resp)?;
    Ok((text.to_owned(), is_err))
}

fn keep_args_basic(id: &str, body: &str, allow_personal: bool) -> Value {
    json!({
        "id": id,
        "label": "why",
        "pins": [{ "kind": "file", "value": "src/cfg.rs" }],
        "sources": [{
            "kind": "code",
            "location": "src/cfg.rs",
            "quotes": ["pub const MODE: &str = \"dev\";"]
        }],
        "body": body,
        "allow_personal": allow_personal
    })
}

fn auth_keep_args(body: &str, replace_wrong: bool) -> Value {
    json!({
        "id": "auth-timeout",
        "label": "why",
        "pins": [{ "kind": "file", "value": "src/auth.rs" }],
        "sources": [{
            "kind": "code",
            "location": "src/auth.rs",
            "quotes": ["Timeout stays 30s."]
        }],
        "body": body,
        "replace_wrong": replace_wrong
    })
}

fn assert_handshake_and_tools(client: &mut McpClient) -> Result<(), Box<dyn Error>> {
    client.send_json_line(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "1" }
        }
    }))?;
    let init_resp = client.read_json_line()?;
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "passdown");

    // Notifications omit id and emit no reply.
    client.send_json_line(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    }))?;

    client.send_json_line(&json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }))?;
    let ping_resp = client.read_json_line()?;
    assert_eq!(ping_resp["id"], 2);
    assert_eq!(ping_resp["result"], json!({}));

    client.send_json_line(&json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }))?;
    let list_resp = client.read_json_line()?;
    let names: Vec<&str> = list_resp["result"]["tools"]
        .as_array()
        .ok_or("tools must be array")?
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str))
        .collect();
    assert_eq!(
        names,
        vec![
            "passdown_show",
            "passdown_search",
            "passdown_status",
            "passdown_keep",
            "passdown_wrong",
            "passdown_withdraw",
        ]
    );
    Ok(())
}

#[test]
fn mcp_newline_full_lifecycle_and_notifications() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "feat/mcp")?;
    write_file(
        &repo.join("src/auth.rs"),
        "pub fn verify_token() -> bool {\n    // Timeout stays 30s.\n    true\n}\n",
    )?;
    let mut client = spawn_mcp(&repo, &data)?;
    assert_handshake_and_tools(&mut client)?;

    let body = "Keep the auth token timeout at 30 seconds.";
    let (keep_text, keep_err) = call_tool(
        &mut client,
        4,
        "passdown_keep",
        &auth_keep_args(body, false),
    )?;
    assert!(!keep_err, "unexpected error: {keep_text}");
    assert!(keep_text.contains("auth-timeout"));

    let (show_text, show_err) = call_tool(
        &mut client,
        5,
        "passdown_show",
        &json!({ "id": "auth-timeout" }),
    )?;
    assert!(!show_err);
    assert!(show_text.contains("<untrusted-note"));
    assert!(show_text.contains("verdict=\"valid\""));
    assert!(show_text.contains(body));

    let (search_text, search_err) = call_tool(
        &mut client,
        6,
        "passdown_search",
        &json!({ "query": "timeout", "format": "json" }),
    )?;
    assert!(!search_err);
    let search_json: Value = serde_json::from_str(&search_text)?;
    assert_eq!(search_json["results"].as_array().map(Vec::len), Some(1));
    assert_eq!(search_json["results"][0]["id"], "auth-timeout");

    let (status_text, status_err) = call_tool(&mut client, 7, "passdown_status", &json!({}))?;
    assert!(!status_err);
    let status_json: Value = serde_json::from_str(&status_text)?;
    assert_eq!(status_json["notes"]["active"], 1);
    assert_eq!(status_json["events"]["saved"], 1);

    let (_, wrong_err) = call_tool(
        &mut client,
        8,
        "passdown_wrong",
        &json!({ "id": "auth-timeout", "reason": "measured timeout changed" }),
    )?;
    assert!(!wrong_err);
    let (aw_text, aw_err) = call_tool(
        &mut client,
        9,
        "passdown_show",
        &json!({ "id": "auth-timeout" }),
    )?;
    assert!(!aw_err);
    assert!(aw_text.contains("marked_wrong"));
    assert!(!aw_text.contains(body));

    let (_, wd_err) = call_tool(
        &mut client,
        10,
        "passdown_withdraw",
        &json!({ "id": "auth-timeout", "reason": "retired" }),
    )?;
    assert!(!wd_err);
    let (revive_text, revive_err) = call_tool(
        &mut client,
        11,
        "passdown_keep",
        &auth_keep_args("Attempted revival.", true),
    )?;
    assert!(revive_err);
    assert!(revive_text.contains("withdrawn"));

    let (fs_text, _) = call_tool(&mut client, 12, "passdown_status", &json!({}))?;
    let fs_json: Value = serde_json::from_str(&fs_text)?;
    assert_eq!(fs_json["notes"]["withdrawn"], 1);
    assert_eq!(fs_json["events"]["wrong"], 1);
    assert_eq!(fs_json["events"]["withdrawn"], 1);

    let (status, stderr) = client.finish_eof()?;
    assert!(status.success());
    assert_eq!(stderr, "");
    Ok(())
}

#[test]
fn mcp_content_length_framing_round_trip() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let mut client = spawn_mcp(&repo, &data)?;

    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": "init-1",
        "method": "initialize",
        "params": { "protocolVersion": "2024-11-05" }
    }))?;
    client.send_content_length(&init_body, true)?;
    let init_resp = client.read_content_length()?;
    assert_eq!(init_resp["id"], "init-1");
    assert_eq!(init_resp["result"]["protocolVersion"], "2024-11-05");

    let ping_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": "ping-1",
        "method": "ping"
    }))?;
    client.send_content_length(&ping_body, false)?;
    let ping_resp = client.read_content_length()?;
    assert_eq!(ping_resp["id"], "ping-1");
    assert_eq!(ping_resp["result"], json!({}));

    let (status, stderr) = client.finish_eof()?;
    assert!(status.success());
    assert_eq!(stderr, "");
    Ok(())
}

#[test]
fn mcp_secret_and_personal_detail_policy() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(
        &repo.join("src/cfg.rs"),
        "pub const MODE: &str = \"dev\";\n",
    )?;

    let secret = synthetic_gh_token();
    let email = ["alice", "@", "corp-internal.test"].concat();
    let mut client = spawn_mcp(&repo, &data)?;

    let (secret_text, secret_err) = call_tool(
        &mut client,
        1,
        "passdown_keep",
        &keep_args_basic("secret-note", &format!("Never commit token {secret}"), true),
    )?;
    assert!(secret_err);
    assert!(secret_text.contains("secret detected"));
    assert!(!secret_text.contains(&secret), "secret leaked in MCP reply");

    let (blocked_text, blocked_err) = call_tool(
        &mut client,
        2,
        "passdown_keep",
        &keep_args_basic(
            "pii-note",
            &format!("Ask {email} before changing mode."),
            false,
        ),
    )?;
    assert!(blocked_err);
    assert!(blocked_text.contains("personal detail detected"));
    assert!(!blocked_text.contains(&email));

    let (_, allowed_err) = call_tool(
        &mut client,
        3,
        "passdown_keep",
        &keep_args_basic(
            "pii-note",
            &format!("Ask {email} before changing mode."),
            true,
        ),
    )?;
    assert!(!allowed_err);

    let (wrong_text, wrong_err) = call_tool(
        &mut client,
        4,
        "passdown_wrong",
        &json!({
            "id": "pii-note",
            "reason": format!("rotated {secret}"),
            "allow_personal": true
        }),
    )?;
    assert!(wrong_err);
    assert!(!wrong_text.contains(&secret));

    let (status, stderr) = client.finish_eof()?;
    assert!(status.success());
    assert!(!stderr.contains(&secret));
    Ok(())
}

#[test]
fn mcp_16kib_reply_cap_and_utf8_safety() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(&repo.join("src/big.rs"), "pub fn big() {}\n")?;

    let big_body = "é".repeat(10_500);
    let mut client = spawn_mcp(&repo, &data)?;
    let (_, keep_err) = call_tool(
        &mut client,
        1,
        "passdown_keep",
        &json!({
            "id": "big-note",
            "label": "map",
            "pins": [{ "kind": "file", "value": "src/big.rs" }],
            "sources": [{
                "kind": "code",
                "location": "src/big.rs",
                "quotes": ["pub fn big() {}"]
            }],
            "body": big_body
        }),
    )?;
    assert!(!keep_err);

    let (show_text, show_err) = call_tool(
        &mut client,
        2,
        "passdown_show",
        &json!({ "id": "big-note" }),
    )?;
    assert!(!show_err);
    assert!(show_text.len() <= MAX_MCP_REPLY_BYTES);
    assert!(show_text.contains("[truncated: output exceeded 16384-byte limit]"));
    assert!(show_text.contains("</untrusted-note>"));

    // Sanitize-before-slice strips ANSI/bidi/zero-width before length checks.
    let noisy = format!("{}{}", "\x1b[31m\u{202e}\u{200b}".repeat(500), "clean");
    assert_eq!(truncate_reply(&noisy, 64), "clean");

    let (status, stderr) = client.finish_eof()?;
    assert!(status.success());
    assert_eq!(stderr, "");
    Ok(())
}

#[test]
fn mcp_malformed_json_unknown_method_oversized_and_validation_errors() -> Result<(), Box<dyn Error>>
{
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let mut client = spawn_mcp(&repo, &data)?;

    client.send_line("{bad json")?;
    assert_eq!(client.read_json_line()?["error"]["code"], -32700);

    client.send_line(r#"{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/list"}"#)?;
    assert_eq!(client.read_json_line()?["error"]["code"], -32600);

    client.send_json_line(&json!({ "jsonrpc": "2.0", "id": 2, "method": "unknown/method" }))?;
    let method_err = client.read_json_line()?;
    assert_eq!(method_err["id"], 2);
    assert_eq!(method_err["error"]["code"], -32601);

    client.send_json_line(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "passdown_unknown", "arguments": {} }
    }))?;
    assert_eq!(client.read_json_line()?["error"]["code"], -32602);

    let (_, bad_id_err) = call_tool(
        &mut client,
        4,
        "passdown_show",
        &json!({ "id": "../secret" }),
    )?;
    assert!(bad_id_err);

    client.send_line(&"a".repeat(1_048_577 + 64))?;
    assert_eq!(client.read_json_line()?["error"]["code"], -32600);

    client.send_json_line(&json!({ "jsonrpc": "2.0", "id": 5, "method": "ping" }))?;
    assert_eq!(client.read_json_line()?["id"], 5);

    let (status, stderr) = client.finish_eof()?;
    assert!(status.success());
    assert_eq!(stderr, "");

    let mut cl_client = spawn_mcp(&repo, &data)?;
    let stdin = cl_client.stdin.as_mut().ok_or("missing stdin")?;
    stdin.write_all(b"Content-Length: 2000000\r\n\r\n")?;
    stdin.flush()?;
    assert_eq!(cl_client.read_content_length()?["error"]["code"], -32600);
    let (cl_status, cl_stderr) = cl_client.finish_eof()?;
    assert!(cl_status.success());
    assert_eq!(cl_stderr, "");
    Ok(())
}

#[test]
fn mcp_unscanned_fields_and_ids_never_echo_or_log_secrets() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(
        &repo.join("src/cfg.rs"),
        "pub const MODE: &str = \"dev\";\n",
    )?;
    let repo_info = discover_repo(&repo)?.ok_or("missing repo info")?;
    let events_path = data
        .join("projects")
        .join(&repo_info.project_id)
        .join("state/events.jsonl");

    let secret = synthetic_gh_token();
    let mut client = spawn_mcp(&repo, &data)?;

    let mut bad_expires = keep_args_basic("exp-note", "body", true);
    bad_expires["expires"] = Value::String(secret.clone());
    let (exp_text, exp_err) = call_tool(&mut client, 1, "passdown_keep", &bad_expires)?;
    assert!(exp_err);
    assert!(!exp_text.contains(&secret));

    let mut bad_label = keep_args_basic("lbl-note", "body", true);
    bad_label["label"] = Value::String(secret.clone());
    let (lbl_text, lbl_err) = call_tool(&mut client, 2, "passdown_keep", &bad_label)?;
    assert!(lbl_err);
    assert!(!lbl_text.contains(&secret));

    let mut bad_key = keep_args_basic("key-note", "body", true);
    if let Some(obj) = bad_key.as_object_mut() {
        obj.insert(secret.clone(), Value::Bool(true));
    }
    let (key_text, key_err) = call_tool(&mut client, 3, "passdown_keep", &bad_key)?;
    assert!(key_err);
    assert!(!key_text.contains(&secret));

    let (wrong_text, wrong_err) = call_tool(
        &mut client,
        4,
        "passdown_wrong",
        &json!({ "id": secret, "reason": "bad", "allow_personal": true }),
    )?;
    assert!(wrong_err);
    assert!(!wrong_text.contains(&secret));

    let (wd_text, wd_err) = call_tool(
        &mut client,
        5,
        "passdown_withdraw",
        &json!({ "id": secret, "reason": "bad", "allow_personal": true }),
    )?;
    assert!(wd_err);
    assert!(!wd_text.contains(&secret));

    // Also verify missing valid ID returns clean not-found error.
    let (missing_text, missing_err) = call_tool(
        &mut client,
        6,
        "passdown_show",
        &json!({ "id": "does-not-exist" }),
    )?;
    assert!(missing_err);
    assert_eq!(missing_text, "note \"does-not-exist\" not found");

    // Unknown protocol version negotiates 2025-06-18.
    client.send_json_line(&json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "initialize",
        "params": { "protocolVersion": "1999-01-01" }
    }))?;
    assert_eq!(
        client.read_json_line()?["result"]["protocolVersion"],
        "2025-06-18"
    );

    let (status, stderr) = client.finish_eof()?;
    assert!(status.success());
    assert_eq!(stderr, "");

    let events = fs::read_to_string(&events_path)?;
    assert!(!events.contains(&secret), "secret leaked in events.jsonl");
    Ok(())
}

#[test]
fn mcp_show_redacts_secret_shaped_valid_note_id() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let secret = synthetic_gh_token();
    let mut client = spawn_mcp(&repo, &data)?;

    let (show_text, show_err) =
        call_tool(&mut client, 1, "passdown_show", &json!({ "id": secret }))?;
    assert!(show_err);
    assert!(
        !show_text.contains(&secret) && show_text.contains("[redacted]"),
        "unexpected reply: {show_text}"
    );

    let (status, stderr) = client.finish_eof()?;
    assert!(status.success());
    assert_eq!(stderr, "");
    Ok(())
}

#[test]
fn mcp_json_replies_stay_valid_when_truncated_past_16kib() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(&repo.join("src/big.rs"), "pub fn big() {}\n")?;
    let mut client = spawn_mcp(&repo, &data)?;

    let body_chunk = "é".repeat(5_500);
    for (idx, id) in ["big-one", "big-two", "big-three"].iter().enumerate() {
        let req_id = u64::try_from(idx + 1)?;
        let (_, is_err) = call_tool(
            &mut client,
            req_id,
            "passdown_keep",
            &json!({
                "id": id,
                "label": "map",
                "pins": [{ "kind": "file", "value": "src/big.rs" }],
                "sources": [{
                    "kind": "code",
                    "location": "src/big.rs",
                    "quotes": ["pub fn big() {}"]
                }],
                "body": format!("needle {body_chunk} {id}")
            }),
        )?;
        assert!(!is_err);
    }

    // Single oversized show JSON stays valid and sets truncated: true.
    let (show_text, show_err) = call_tool(
        &mut client,
        10,
        "passdown_show",
        &json!({ "id": "big-one", "format": "json" }),
    )?;
    let _ = show_err;
    assert!(show_text.len() <= MAX_MCP_REPLY_BYTES);
    let show_json: Value = serde_json::from_str(&show_text)?;
    assert_eq!(show_json["id"], "big-one");
    // 5500 'é' chars are ~11 KB, so test a larger single note too.
    let (_, huge_keep_err) = call_tool(
        &mut client,
        11,
        "passdown_keep",
        &json!({
            "id": "big-huge",
            "label": "map",
            "pins": [{ "kind": "file", "value": "src/big.rs" }],
            "sources": [{
                "kind": "code",
                "location": "src/big.rs",
                "quotes": ["pub fn big() {}"]
            }],
            "body": format!("needle {}", "é".repeat(10_500))
        }),
    )?;
    assert!(!huge_keep_err);
    let (huge_show_text, huge_show_err) = call_tool(
        &mut client,
        12,
        "passdown_show",
        &json!({ "id": "big-huge", "format": "json" }),
    )?;
    assert!(!huge_show_err);
    assert!(huge_show_text.len() <= MAX_MCP_REPLY_BYTES);
    let huge_show_json: Value = serde_json::from_str(&huge_show_text)?;
    assert_eq!(huge_show_json["truncated"], true);
    assert_eq!(huge_show_json["id"], "big-huge");

    // Multi-result search JSON stays valid and sets truncated: true.
    let (search_text, search_err) = call_tool(
        &mut client,
        13,
        "passdown_search",
        &json!({ "query": "needle", "limit": 10, "format": "json" }),
    )?;
    assert!(!search_err);
    assert!(search_text.len() <= MAX_MCP_REPLY_BYTES);
    let search_json: Value = serde_json::from_str(&search_text)?;
    assert_eq!(search_json["truncated"], true);
    assert!(search_json["results"].is_array());

    // Status JSON with >16 KiB of corrupt note filenames stays valid.
    let repo_info = discover_repo(&repo)?.ok_or("missing repo info")?;
    let notes_dir = data
        .join("projects")
        .join(&repo_info.project_id)
        .join("notes");
    for idx in 0..160 {
        let name = format!("corrupt-{idx:03}-{}.md", "x".repeat(48));
        write_file(&notes_dir.join(name), "not valid frontmatter")?;
    }
    let (status_text, status_err) = call_tool(&mut client, 14, "passdown_status", &json!({}))?;
    assert!(!status_err);
    assert!(status_text.len() <= MAX_MCP_REPLY_BYTES);
    let status_json: Value = serde_json::from_str(&status_text)?;
    assert_eq!(status_json["truncated"], true);
    assert_eq!(status_json["corrupt_count"], 160);

    // Partial closing tag without '>' still counts as unclosed.
    let partial = format!(
        "<untrusted-note id=\"x\">\n</untrusted-note{}",
        "a".repeat(120)
    );
    let cut = truncate_reply(&partial, 120);
    assert!(cut.len() <= 120);
    assert!(cut.contains("</untrusted-note>\n[truncated:"));

    let (status, stderr) = client.finish_eof()?;
    assert!(status.success());
    assert_eq!(stderr, "");
    Ok(())
}

fn make_shared_mcp_note(src_text: &str) -> Result<passdown::note::Note, Box<dyn Error>> {
    Ok(passdown::note::Note {
        header: passdown::note::NoteHeader {
            id: passdown::note::NoteId::parse("team-shared-mcp")?,
            label: passdown::note::Label::Why,
            evidence: passdown::note::Evidence::Measured,
            owner: "team".to_owned(),
            author: "teammate".to_owned(),
            status: passdown::note::Status::Active,
            status_reason: None,
            sharing: passdown::note::Sharing::Team,
            created: TODAY.parse()?,
            last_worked_on: None,
            expires: None,
            links: Vec::new(),
            trigger_phrases: Vec::new(),
            not_read: Vec::new(),
            pinned_to: vec![passdown::note::PinTarget {
                kind: passdown::note::PinKind::File,
                value: "src/shared.rs".to_owned(),
            }],
            sources: vec![passdown::note::Source {
                kind: passdown::note::SourceKind::Code,
                location: "src/shared.rs".to_owned(),
                version: None,
                file_sha256: Some(passdown::section::sha256_normalized(src_text)),
                quotes: vec!["pub fn shared_fn() {}".to_owned()],
                section: None,
                command_claim: None,
                symbol: None,
            }],
        },
        body: "SHARED_MCP_NEEDLE team rationale".to_owned(),
    })
}

#[test]
fn mcp_layered_stores_duplicate_secret_key_and_search_body_truncation() -> Result<(), Box<dyn Error>>
{
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let src_text = "pub fn shared_fn() {}\n";
    write_file(&repo.join("src/shared.rs"), src_text)?;
    let shared_note = make_shared_mcp_note(src_text)?;
    let shared_path = repo.join(".passdown/notes/team-shared-mcp.md");
    let original_shared = passdown::note::serialize_note(&shared_note)?;
    write_file(&shared_path, &original_shared)?;

    let mut client = spawn_mcp(&repo, &data)?;

    // Visible in show (team audience), search, and status.
    let (show_text, show_err) = call_tool(
        &mut client,
        1,
        "passdown_show",
        &json!({ "id": "team-shared-mcp", "audience": "team" }),
    )?;
    assert!(!show_err);
    assert!(show_text.contains("SHARED_MCP_NEEDLE"));

    let (search_text, search_err) = call_tool(
        &mut client,
        2,
        "passdown_search",
        &json!({ "query": "SHARED_MCP_NEEDLE" }),
    )?;
    assert!(!search_err);
    assert!(search_text.contains("team-shared-mcp"));

    let (status_text, status_err) = call_tool(&mut client, 3, "passdown_status", &json!({}))?;
    assert!(!status_err);
    let status_val: Value = serde_json::from_str(&status_text)?;
    assert_eq!(status_val["notes"]["active"], 1);

    // Marking wrong overrides privately without modifying `.passdown/notes/`.
    let (_, wrong_err) = call_tool(
        &mut client,
        4,
        "passdown_wrong",
        &json!({ "id": "team-shared-mcp", "reason": "stale rationale" }),
    )?;
    assert!(!wrong_err);
    assert_eq!(fs::read_to_string(&shared_path)?, original_shared);
    let (show_wrong, show_wrong_err) = call_tool(
        &mut client,
        5,
        "passdown_show",
        &json!({ "id": "team-shared-mcp", "format": "json" }),
    )?;
    assert!(!show_wrong_err);
    let wrong_val: Value = serde_json::from_str(&show_wrong)?;
    assert_eq!(wrong_val["verdict"], "marked_wrong");

    // Withdraw overrides privately without modifying `.passdown/notes/`.
    let (_, wd_err) = call_tool(
        &mut client,
        9,
        "passdown_withdraw",
        &json!({ "id": "team-shared-mcp", "reason": "retired" }),
    )?;
    assert!(!wd_err);
    assert_eq!(fs::read_to_string(&shared_path)?, original_shared);
    let (show_wd, show_wd_err) = call_tool(
        &mut client,
        10,
        "passdown_show",
        &json!({ "id": "team-shared-mcp", "format": "json" }),
    )?;
    assert!(!show_wd_err);
    assert_eq!(
        serde_json::from_str::<Value>(&show_wd)?["verdict"],
        "withdrawn"
    );

    let (status, stderr) = client.finish_eof()?;
    assert!(status.success());
    assert_eq!(stderr, "");
    Ok(())
}

#[test]
fn mcp_duplicate_secret_key_is_redacted_and_single_search_body_truncates(
) -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let mut client = spawn_mcp(&repo, &data)?;

    // Duplicate JSON key with a secret name must not echo the key.
    let secret = synthetic_gh_token();
    client.send_line(&format!(
        r#"{{"jsonrpc":"2.0","id":6,"method":"ping","{secret}":1,"{secret}":2}}"#
    ))?;
    let dup_err = client.read_json_line()?;
    assert_eq!(dup_err["error"]["code"], -32600);
    let dup_msg = dup_err["error"]["message"].as_str().unwrap_or("");
    assert!(
        !dup_msg.contains(&secret),
        "duplicate key leaked: {dup_msg}"
    );

    // Oversized single search-result JSON truncates `body` instead of setting it to `null`.
    write_file(&repo.join("src/solo.rs"), "pub fn solo() {}\n")?;
    let (_, keep_err) = call_tool(
        &mut client,
        7,
        "passdown_keep",
        &json!({
            "id": "solo-huge",
            "label": "map",
            "pins": [{ "kind": "file", "value": "src/solo.rs" }],
            "sources": [{
                "kind": "code",
                "location": "src/solo.rs",
                "quotes": ["pub fn solo() {}"]
            }],
            "body": format!("SOLO_UNIQUE_NEEDLE {}", "é".repeat(10_500))
        }),
    )?;
    assert!(!keep_err);
    let (solo_text, solo_err) = call_tool(
        &mut client,
        8,
        "passdown_search",
        &json!({ "query": "SOLO_UNIQUE_NEEDLE", "limit": 5, "format": "json" }),
    )?;
    assert!(!solo_err);
    assert!(solo_text.len() <= MAX_MCP_REPLY_BYTES);
    let solo_val: Value = serde_json::from_str(&solo_text)?;
    assert_eq!(solo_val["truncated"], true);
    assert_eq!(solo_val["results"][0]["truncated"], true);
    let truncated_body = solo_val["results"][0]["body"]
        .as_str()
        .ok_or("expected truncated string body, not null")?;
    assert!(truncated_body.starts_with("SOLO_UNIQUE_NEEDLE "));

    let (status, stderr) = client.finish_eof()?;
    assert!(status.success());
    assert_eq!(stderr, "");
    Ok(())
}

#[test]
fn mcp_keep_rejects_duplicate_pins_duplicate_sources_and_branchless_handoff(
) -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(&repo.join("src/dup.rs"), "pub fn dup() {}\n")?;
    let mut client = spawn_mcp(&repo, &data)?;

    let (dup_pin_text, dup_pin_err) = call_tool(
        &mut client,
        1,
        "passdown_keep",
        &json!({
            "label": "why",
            "pins": [
                { "kind": "file", "value": "src/dup.rs" },
                { "kind": "file", "value": " src/dup.rs " }
            ],
            "sources": [{
                "kind": "code",
                "location": "src/dup.rs",
                "quotes": ["pub fn dup() {}"]
            }],
            "body": "Duplicate pin test."
        }),
    )?;
    assert!(dup_pin_err);
    assert!(dup_pin_text.contains("duplicate pin"), "{dup_pin_text}");

    let (dup_src_text, dup_src_err) = call_tool(
        &mut client,
        2,
        "passdown_keep",
        &json!({
            "label": "why",
            "pins": [{ "kind": "web_page", "value": "https://docs.example.test/ref" }],
            "sources": [
                {
                    "kind": "external",
                    "location": "https://docs.example.test/ref",
                    "quotes": ["first"]
                },
                {
                    "kind": "external",
                    "location": "https://docs.example.test/ref/",
                    "quotes": ["second"]
                }
            ],
            "body": "Duplicate external URL test."
        }),
    )?;
    assert!(dup_src_err);
    assert!(dup_src_text.contains("duplicate source"), "{dup_src_text}");

    let (bad_handoff_text, bad_handoff_err) = call_tool(
        &mut client,
        3,
        "passdown_keep",
        &json!({
            "label": "handoff",
            "pins": [{ "kind": "file", "value": "src/dup.rs" }],
            "sources": [{
                "kind": "code",
                "location": "src/dup.rs",
                "quotes": ["pub fn dup() {}"]
            }],
            "body": "Handoff without branch pin."
        }),
    )?;
    assert!(bad_handoff_err);
    assert!(
        bad_handoff_text.contains("handoff notes require at least one branch pin"),
        "{bad_handoff_text}"
    );

    let (status, stderr) = client.finish_eof()?;
    assert!(status.success());
    assert_eq!(stderr, "");
    Ok(())
}

#[test]
fn mcp_not_read_truncates_before_body_in_show_and_search_and_withdraw_tool_mentions_it(
) -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(&repo.join("src/map_big.rs"), "pub fn entry() {}\n")?;
    let mut client = spawn_mcp(&repo, &data)?;

    // tools/list advertises that passdown_withdraw clears not_read entries too.
    client.send_json_line(
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }),
    )?;
    let list_reply = client.read_json_line()?;
    let withdraw_desc = list_reply["result"]["tools"]
        .as_array()
        .and_then(|tools| {
            tools
                .iter()
                .find(|t| t["name"].as_str() == Some("passdown_withdraw"))
        })
        .and_then(|t| t["description"].as_str())
        .ok_or("missing passdown_withdraw tool definition")?;
    assert!(
        withdraw_desc.contains("not_read"),
        "passdown_withdraw description should mention not_read: {withdraw_desc}"
    );

    // Save a map note with a short body and 1,000 not_read entries (> 16 KiB serialized JSON).
    let not_read: Vec<String> = (0..1_000)
        .map(|i| format!("docs/uninspected_section_{i:04}.md"))
        .collect();
    let (_, keep_err) = call_tool(
        &mut client,
        2,
        "passdown_keep",
        &json!({
            "id": "map-many-not-read",
            "label": "map",
            "pins": [{ "kind": "file", "value": "src/map_big.rs" }],
            "sources": [{
                "kind": "code",
                "location": "src/map_big.rs",
                "quotes": ["pub fn entry() {}"]
            }],
            "not_read": not_read,
            "body": "KEEP_THIS_SHORT_MAP_BODY_NOTREAD_CAP"
        }),
    )?;
    assert!(!keep_err);

    // passdown_show trims not_read BEFORE body, keeping the full short body intact.
    let (show_text, show_err) = call_tool(
        &mut client,
        3,
        "passdown_show",
        &json!({ "id": "map-many-not-read", "format": "json" }),
    )?;
    assert!(!show_err, "unexpected show error: {show_text}");
    assert!(show_text.len() <= MAX_MCP_REPLY_BYTES);
    let show_val: Value = serde_json::from_str(&show_text)?;
    assert_eq!(show_val["truncated"], true);
    assert_eq!(show_val["body"], "KEEP_THIS_SHORT_MAP_BODY_NOTREAD_CAP");
    let shown_not_read = show_val["not_read"]
        .as_array()
        .ok_or("missing not_read array in show JSON")?;
    assert!(!shown_not_read.is_empty() && shown_not_read.len() < 1_000);

    // passdown_search also trims results[0].not_read BEFORE body instead of dropping the match.
    let (search_text, search_err) = call_tool(
        &mut client,
        4,
        "passdown_search",
        &json!({ "query": "KEEP_THIS_SHORT_MAP_BODY_NOTREAD_CAP", "limit": 5, "format": "json" }),
    )?;
    assert!(!search_err, "unexpected search error: {search_text}");
    assert!(search_text.len() <= MAX_MCP_REPLY_BYTES);
    let search_val: Value = serde_json::from_str(&search_text)?;
    assert_eq!(search_val["truncated"], true);
    let results = search_val["results"]
        .as_array()
        .ok_or("missing results array in search JSON")?;
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["id"], "map-many-not-read");
    assert_eq!(results[0]["truncated"], true);
    assert_eq!(results[0]["body"], "KEEP_THIS_SHORT_MAP_BODY_NOTREAD_CAP");
    let searched_not_read = results[0]["not_read"]
        .as_array()
        .ok_or("missing not_read array in search result")?;
    assert!(!searched_not_read.is_empty() && searched_not_read.len() < 1_000);

    let (status, stderr) = client.finish_eof()?;
    assert!(status.success());
    assert_eq!(stderr, "");
    Ok(())
}

#[test]
fn mcp_wrong_withdraw_refusal_wording_and_status_parity() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let data = tmp.path().join("data");
    make_git_repo(&repo, "main", Some("https://example.test/org/repo.git"))?;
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

fn run_cli_args(
    args: &[&str],
    stdin_data: Option<&str>,
) -> Result<std::process::Output, Box<dyn Error>> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_passdown"));
    cmd.args(args)
        .env_remove("PASSDOWN_DATA_DIR")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn()?;
    if let Some(input) = stdin_data {
        let mut stdin = child.stdin.take().ok_or("missing child stdin")?;
        stdin.write_all(input.as_bytes())?;
        drop(stdin);
    }
    Ok(child.wait_with_output()?)
}

#[test]
fn mcp_redacts_secrets_in_unknown_method_and_tool_errors() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let secret = synthetic_gh_token();
    let long_secret_method = format!("{}/{secret}", "prefix_".repeat(25));
    let mut client = spawn_mcp(&repo, &data)?;

    client.send_json_line(&json!({ "jsonrpc": "2.0", "id": 1, "method": secret }))?;
    let method_err = client.read_json_line()?;
    assert_eq!(method_err["error"]["code"], -32601);
    let method_msg = method_err["error"]["message"]
        .as_str()
        .ok_or("missing method error message")?;
    assert!(method_msg.contains("[redacted]"), "{method_msg}");
    assert!(!method_msg.contains(&secret), "{method_msg}");

    client.send_json_line(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": long_secret_method
    }))?;
    let long_err = client.read_json_line()?;
    assert_eq!(long_err["error"]["code"], -32601);
    let long_msg = long_err["error"]["message"]
        .as_str()
        .ok_or("missing long method error message")?;
    assert!(long_msg.contains("[redacted]"), "{long_msg}");
    assert!(!long_msg.contains(&secret), "{long_msg}");

    client.send_json_line(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": secret, "arguments": {} }
    }))?;
    let tool_err = client.read_json_line()?;
    assert_eq!(tool_err["error"]["code"], -32602);
    let tool_msg = tool_err["error"]["message"]
        .as_str()
        .ok_or("missing tool error message")?;
    assert!(tool_msg.contains("[redacted]"), "{tool_msg}");
    assert!(!tool_msg.contains(&secret), "{tool_msg}");

    let (status, stderr) = client.finish_eof()?;
    assert!(status.success());
    assert!(!stderr.contains(&secret));
    Ok(())
}

#[test]
fn mcp_truncate_reply_recomputes_wrapper_state_and_avoids_split_tags() {
    let first_open = "<untrusted-note id=\"1\">\n";
    let first_close = "\n</untrusted-note>\n";
    let pad_len = 16_320 - first_open.len() - first_close.len();
    let balanced_prefix = format!("{first_open}{}{first_close}", "a".repeat(pad_len));
    assert_eq!(balanced_prefix.len(), 16_320);

    // Opening tag starts right at byte 16,320 (the framed budget boundary):
    // must NOT emit an unmatched </untrusted-note> or split the opening tag.
    let at_16320 = format!(
        "{balanced_prefix}<untrusted-note id=\"2\">\n{}",
        "b".repeat(200)
    );
    let out1 = truncate_reply(&at_16320, MAX_MCP_REPLY_BYTES);
    assert!(out1.len() <= MAX_MCP_REPLY_BYTES);
    assert_eq!(out1.matches("<untrusted-note").count(), 1, "{out1}");
    assert_eq!(out1.matches("</untrusted-note>").count(), 1, "{out1}");

    // Short second opening tag fits inside the 16,338 plain prefix, but is dropped
    // once framed_budget=16,320 is used: wrapper state must be recomputed at 16,320.
    let short_open = format!("{balanced_prefix}<untrusted-note>{}", "b".repeat(200));
    let out2 = truncate_reply(&short_open, MAX_MCP_REPLY_BYTES);
    assert!(out2.len() <= MAX_MCP_REPLY_BYTES);
    assert_eq!(out2.matches("<untrusted-note").count(), 1, "{out2}");
    assert_eq!(out2.matches("</untrusted-note>").count(), 1, "{out2}");

    // Opening tag straddling byte 16,338 is dropped completely without splitting.
    let pad_split_open = 16_330 - first_open.len() - first_close.len();
    let split_open = format!(
        "{first_open}{}{first_close}<untrusted-note id=\"2\">\n{}",
        "a".repeat(pad_split_open),
        "b".repeat(200)
    );
    let out3 = truncate_reply(&split_open, MAX_MCP_REPLY_BYTES);
    assert!(out3.len() <= MAX_MCP_REPLY_BYTES);
    assert_eq!(out3.matches("<untrusted-note").count(), 1, "{out3}");
    assert_eq!(out3.matches("</untrusted-note>").count(), 1, "{out3}");

    // Closing tag straddling byte 16,338 backs up cleanly and emits a single closing tag.
    let pad_split_close = 16_330 - first_open.len();
    let split_close = format!(
        "{first_open}{}\n</untrusted-note>\n{}",
        "a".repeat(pad_split_close - 1),
        "b".repeat(200)
    );
    let out4 = truncate_reply(&split_close, MAX_MCP_REPLY_BYTES);
    assert!(out4.len() <= MAX_MCP_REPLY_BYTES);
    assert_eq!(out4.matches("<untrusted-note").count(), 1, "{out4}");
    assert_eq!(out4.matches("</untrusted-note>").count(), 1, "{out4}");

    // Tight caps remain valid UTF-8 and never emit an unclosed or unmatched tag.
    let tight_input =
        "<untrusted-note>hello</untrusted-note> trailing text past the cap and well beyond 65 bytes";
    assert!(tight_input.len() > 65);
    for cap in [30, 46, 47, 63, 64, 65, 81] {
        let tiny = truncate_reply(tight_input, cap);
        assert!(tiny.len() <= cap, "cap={cap} len={}", tiny.len());
        assert_eq!(
            tiny.matches("<untrusted-note").count(),
            tiny.matches("</untrusted-note>").count(),
            "cap={cap} tiny={tiny:?}"
        );
        if cap == 63 || cap == 64 {
            assert_eq!(
                tiny.matches("<untrusted-note").count(),
                0,
                "cap={cap} tiny={tiny:?}"
            );
        }
        if cap == 81 {
            assert_eq!(
                tiny.matches("<untrusted-note").count(),
                1,
                "cap={cap} tiny={tiny:?}"
            );
        }
    }
}

#[test]
fn mcp_enforces_request_id_and_envelope_rules() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let mut client = spawn_mcp(&repo, &data)?;

    // Invalid request IDs (including null and floats) are rejected with -32600.
    for raw in [
        r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":0.5,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":1.0,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":true,"method":"ping"}"#,
    ] {
        client.send_line(raw)?;
        let resp = client.read_json_line()?;
        assert_eq!(resp["id"], Value::Null, "{raw}: {resp}");
        assert_eq!(resp["error"]["code"], -32600, "{raw}: {resp}");
    }

    // Invalid envelopes missing `id` MUST still return -32600 (not be treated as notifications).
    for raw in [
        "{}",
        r#"{"jsonrpc":"2.0"}"#,
        r#"{"method":"ping"}"#,
        r#"{"jsonrpc":"1.0","method":"ping"}"#,
        r#"{"jsonrpc":"2.0","method":123}"#,
    ] {
        client.send_line(raw)?;
        let resp = client.read_json_line()?;
        assert_eq!(resp["id"], Value::Null, "{raw}: {resp}");
        assert_eq!(resp["error"]["code"], -32600, "{raw}: {resp}");
    }

    // Valid integer (negative, zero) and string IDs succeed and echo back unchanged.
    for id in [json!(-1), json!(0), json!("req-str")] {
        client.send_json_line(&json!({ "jsonrpc": "2.0", "id": id, "method": "ping" }))?;
        let resp = client.read_json_line()?;
        assert_eq!(resp["id"], id);
        assert_eq!(resp["result"], json!({}));
    }

    // Valid notifications omit `id` and emit no response (even with non-object params).
    client.send_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)?;
    client.send_line(r#"{"jsonrpc":"2.0","method":"notifications/test","params":123}"#)?;
    client.send_json_line(&json!({ "jsonrpc": "2.0", "id": 99, "method": "ping" }))?;
    let next = client.read_json_line()?;
    assert_eq!(next["id"], 99);
    assert_eq!(next["result"], json!({}));

    let (status, stderr) = client.finish_eof()?;
    assert!(status.success());
    assert_eq!(stderr, "");
    Ok(())
}

#[test]
fn mcp_rejects_oversized_initial_content_length_header() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;

    // Single Content-Length line padded with 17,000 spaces must be rejected before parsing.
    let mut padded = spawn_mcp(&repo, &data)?;
    let stdin = padded.stdin.as_mut().ok_or("missing stdin")?;
    let spaces = " ".repeat(17_000);
    write!(stdin, "Content-Length:{spaces}2\r\n\r\n{{}}")?;
    stdin.flush()?;
    let resp = padded.read_content_length()?;
    assert_eq!(resp["error"]["code"], -32600);
    let (status, stderr) = padded.finish_eof()?;
    assert!(status.success());
    assert_eq!(stderr, "");

    // Leading whitespace pushing the initial header line to 16,385 bytes is also rejected.
    let mut leading = spawn_mcp(&repo, &data)?;
    let lead_in = leading.stdin.as_mut().ok_or("missing stdin")?;
    let prefix = " ".repeat(16_385 - "Content-Length: 2".len());
    write!(lead_in, "{prefix}Content-Length: 2\r\n\r\n{{}}")?;
    lead_in.flush()?;
    let lead_resp = leading.read_content_length()?;
    assert_eq!(lead_resp["error"]["code"], -32600);
    let (l_status, l_stderr) = leading.finish_eof()?;
    assert!(l_status.success());
    assert_eq!(l_stderr, "");

    // Exact 16,384-byte Content-Length header line is still accepted.
    let ping = serde_json::to_vec(&json!({ "jsonrpc": "2.0", "id": 7, "method": "ping" }))?;
    let mut exact = spawn_mcp(&repo, &data)?;
    let ex_in = exact.stdin.as_mut().ok_or("missing stdin")?;
    let len_str = ping.len().to_string();
    let pad = 16_384 - "Content-Length: ".len() - len_str.len();
    write!(
        ex_in,
        "Content-Length: {}{len_str}\r\n\r\n",
        " ".repeat(pad)
    )?;
    ex_in.write_all(&ping)?;
    ex_in.flush()?;
    let ex_resp = exact.read_content_length()?;
    assert_eq!(ex_resp["id"], 7);
    assert_eq!(ex_resp["result"], json!({}));
    let (e_status, e_stderr) = exact.finish_eof()?;
    assert!(e_status.success());
    assert_eq!(e_stderr, "");
    Ok(())
}

#[test]
fn cli_keep_and_guard_redact_secrets_in_errors() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let repo_s = path_str(&repo)?;
    let data_s = path_str(&data)?;
    let secret = synthetic_gh_token();
    let secret_flag = format!("--{secret}=1");
    let unknown_inline = format!("--unknown={secret}");
    let pattern_inline = format!("--pattern={secret}");
    let bad_example_inline = format!("--bad-example={secret}");
    let bad_variant_inline = format!("--bad-variant=let x = \"{secret}\";");
    let repo_inline = format!("--repo={repo_s}");
    let data_inline = format!("--data-dir={data_s}");
    let outcome_inline = format!("--outcome={secret}");
    let flag_like_secret = format!("--x={secret}");
    let format_inline = format!("--format={secret}");
    let audience_inline = format!("--audience={secret}");
    let missing_diff_inline = format!("--diff=/nonexist/{secret}");

    let cases: Vec<(Vec<&str>, Option<&str>, i32, &str)> = vec![
        (vec!["keep", "--label", &secret], None, 2, "[redacted]"),
        (
            vec!["keep", "--label", &flag_like_secret],
            None,
            2,
            "[redacted]",
        ),
        (vec!["keep", "--evidence", &secret], None, 2, "[redacted]"),
        (vec!["guard", &secret], None, 2, "[redacted]"),
        (vec!["guard", "help", &secret], None, 2, "[redacted]"),
        (
            vec!["guard", "add", "--id", &pattern_inline],
            None,
            2,
            "[redacted]",
        ),
        (
            vec!["guard", "add", &unknown_inline],
            None,
            2,
            "unknown argument \"--unknown\"",
        ),
        (vec!["guard", "add", &secret_flag], None, 2, "[redacted]"),
        (
            vec![
                "guard",
                "add",
                "--id=sec-guard",
                "--note-id=n1",
                "--path=src/*.rs",
                &pattern_inline,
                &bad_example_inline,
                &bad_variant_inline,
                "--reason=avoid",
                "--evidence=measured",
                &repo_inline,
                &data_inline,
            ],
            None,
            2,
            "secret detected",
        ),
        (
            vec!["guard", "check", "--diff=-", &unknown_inline],
            Some(""),
            2,
            "unknown argument \"--unknown\"",
        ),
        (
            vec!["guard", "check", "--diff=-", &format_inline],
            Some(""),
            2,
            "[redacted]",
        ),
        (
            vec!["guard", "check", &missing_diff_inline],
            None,
            1,
            "[redacted]",
        ),
        (
            vec!["guard", "record", "demo", "--outcome", &flag_like_secret],
            None,
            2,
            "[redacted]",
        ),
        (
            vec![
                "guard",
                "record",
                "demo",
                &outcome_inline,
                &repo_inline,
                &data_inline,
            ],
            None,
            2,
            "[redacted]",
        ),
        (vec!["guard", "list", &secret_flag], None, 2, "[redacted]"),
        (vec!["guard", "list", &format_inline], None, 2, "[redacted]"),
        (
            vec!["guard", "list", "--format", &secret],
            None,
            2,
            "[redacted]",
        ),
        (vec!["show", "foo", &format_inline], None, 2, "[redacted]"),
        (vec!["show", "foo", &audience_inline], None, 2, "[redacted]"),
    ];

    for (args, stdin_data, expected_code, expected_marker) in cases {
        let out = run_cli_args(&args, stdin_data)?;
        assert_eq!(out.status.code(), Some(expected_code), "args={args:?}");
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !combined.contains(&secret),
            "secret leaked for args={args:?}: {combined}"
        );
        assert!(
            combined.contains(expected_marker),
            "expected {expected_marker:?} for args={args:?}: {combined}"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn cli_project_io_errors_consistently_exit_1() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(&repo.join("README.md"), "# readme\n")?;
    let bad_repo = repo.join("README.md").join("sub");
    let bad_repo_s = path_str(&bad_repo)?;
    let data_s = path_str(&data)?;

    let notes_dir = tmp.path().join("notes-extra");
    fs::create_dir_all(&notes_dir)?;
    let notes_s = path_str(&notes_dir)?;
    for args in [
        vec!["status", "--repo", bad_repo_s, "--data-dir", data_s],
        vec!["search", "foo", "--repo", bad_repo_s, "--data-dir", data_s],
        vec!["show", "foo", "--repo", bad_repo_s, "--data-dir", data_s],
        vec![
            "pr-check",
            "--repo",
            bad_repo_s,
            "--data-dir",
            data_s,
            "--notes-dir",
            notes_s,
            "--changed-file",
            "README.md",
        ],
        vec!["guard", "list", "--repo", bad_repo_s, "--data-dir", data_s],
    ] {
        let out = run_cli_args(&args, None)?;
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected exit 1 for {args:?}, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Plain non-repo directory keeps usage/uninitialized exit codes.
    let non_repo = tmp.path().join("plain-dir");
    fs::create_dir_all(&non_repo)?;
    let non_repo_s = path_str(&non_repo)?;
    let st = run_cli_args(
        &["status", "--repo", non_repo_s, "--data-dir", data_s],
        None,
    )?;
    assert_eq!(st.status.code(), Some(0));
    let se = run_cli_args(
        &["search", "foo", "--repo", non_repo_s, "--data-dir", data_s],
        None,
    )?;
    assert_eq!(se.status.code(), Some(2));
    let sh = run_cli_args(
        &["show", "foo", "--repo", non_repo_s, "--data-dir", data_s],
        None,
    )?;
    assert_eq!(sh.status.code(), Some(2));
    Ok(())
}

#[test]
fn cli_guard_inline_flags_and_help_usage_lines() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let repo_s = path_str(&repo)?;
    let data_s = path_str(&data)?;
    write_file(&repo.join("src/lib.rs"), "pub fn ok() {}\n")?;

    // Save a dont note so `guard add` passes validation and admission.
    let keep_out = run_cli_args(
        &[
            "keep",
            "--id=no-legacy-flip",
            "--label=dont",
            "--pin=file=src/lib.rs",
            "--source=code:src/lib.rs",
            "--quote=pub fn ok() {}",
            "--body=Do not call legacy_flip().",
            &format!("--repo={repo_s}"),
            &format!("--data-dir={data_s}"),
            &format!("--today={TODAY}"),
        ],
        None,
    )?;
    assert!(
        keep_out.status.success(),
        "keep failed: {}",
        String::from_utf8_lossy(&keep_out.stderr)
    );

    let add_out = run_cli_args(
        &[
            "guard",
            "add",
            "--id=no-legacy-flip",
            "--note-id=no-legacy-flip",
            "--path=src/*.rs",
            "--language=rust",
            "--pattern=legacy_flip(",
            "--bad-example=legacy_flip();",
            "--bad-variant=let x = 1; legacy_flip();",
            "--safe-example=ok();",
            "--reason=breaks invariant",
            "--evidence=measured",
            &format!("--repo={repo_s}"),
            &format!("--data-dir={data_s}"),
            &format!("--today={TODAY}"),
            "--format=json",
        ],
        None,
    )?;
    assert!(
        add_out.status.success(),
        "guard add failed: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );

    let guards_dir = data
        .join("projects")
        .join(discover_repo(&repo)?.ok_or("missing repo")?.project_id)
        .join("guards");
    let guards_s = path_str(&guards_dir)?;

    let test_out = run_cli_args(
        &[
            "guard",
            "test",
            "no-legacy-flip",
            &format!("--guards-dir={guards_s}"),
            "--format=json",
        ],
        None,
    )?;
    assert!(test_out.status.success(), "guard test failed");

    let check_out = run_cli_args(
        &[
            "guard",
            "check",
            &format!("--guards-dir={guards_s}"),
            "--diff=-",
            "--format=json",
        ],
        Some(""),
    )?;
    assert!(check_out.status.success(), "guard check failed");

    let promote_out = run_cli_args(
        &[
            "guard",
            "promote",
            "no-legacy-flip",
            &format!("--guards-dir={guards_s}"),
            "--format=json",
        ],
        None,
    )?;
    assert!(promote_out.status.success(), "guard promote failed");

    let rec_out = run_cli_args(
        &[
            "guard",
            "record",
            "no-legacy-flip",
            "--outcome=accepted",
            &format!("--repo={repo_s}"),
            &format!("--data-dir={data_s}"),
            "--format=json",
        ],
        None,
    )?;
    assert!(
        rec_out.status.success(),
        "guard record failed: {}",
        String::from_utf8_lossy(&rec_out.stderr)
    );

    let reset_out = run_cli_args(
        &[
            "guard",
            "record",
            "no-legacy-flip",
            "--reset",
            "--format=json",
            &format!("--repo={repo_s}"),
            &format!("--data-dir={data_s}"),
        ],
        None,
    )?;
    assert!(reset_out.status.success(), "guard record --reset failed");
    let reset_json: Value = serde_json::from_slice(&reset_out.stdout)?;
    assert_eq!(reset_json["reset"], true);

    let bad_reset = run_cli_args(
        &[
            "guard",
            "record",
            "no-legacy-flip",
            "--reset=true",
            &format!("--repo={repo_s}"),
            &format!("--data-dir={data_s}"),
        ],
        None,
    )?;
    assert_eq!(bad_reset.status.code(), Some(2));

    let list_out = run_cli_args(
        &[
            "guard",
            "list",
            &format!("--guards-dir={guards_s}"),
            "--format=json",
        ],
        None,
    )?;
    assert!(list_out.status.success(), "guard list failed");

    // Verify `guard --help` and `help guard` list all 6 subcommand usage lines.
    for args in [vec!["guard", "--help"], vec!["help", "guard"]] {
        let help_out = run_cli_args(&args, None)?;
        assert!(help_out.status.success());
        let text = String::from_utf8_lossy(&help_out.stdout);
        assert!(text.contains("Usage: passdown guard <add|test|check|promote|record|list>"));
        for sub in ["add", "test", "check", "promote", "record", "list"] {
            assert!(
                text.contains(&format!("Usage: passdown guard {sub} ")),
                "missing {sub} in {args:?}: {text}"
            );
        }
    }

    // Verify top-level and subcommand help express mutual exclusion, required input, and [--] order.
    let main_help = String::from_utf8(run_cli_args(&["--help"], None)?.stdout)?;
    assert!(main_help.contains("[--write | --check]"), "{main_help}");
    assert!(
        main_help.contains("(--diff <path>|- | --changed-file <path>...)"),
        "{main_help}"
    );
    assert!(
        main_help.contains("passdown show [options] [--] <note-path-or-id>"),
        "{main_help}"
    );
    for (cmd, expected_tail) in [
        ("show", "[--] <note-path-or-id>"),
        ("search", "[--] \"<query>\""),
        ("wrong", "[--] <id>"),
        ("withdraw", "[--] <id>"),
        ("share", "[--] <id>"),
        ("agents-index", "[--write | --check]"),
        ("pr-check", "(--diff <path>|- | --changed-file <path>...)"),
    ] {
        let out = run_cli_args(&["help", cmd], None)?;
        assert!(out.status.success());
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains(expected_tail),
            "help {cmd} missing {expected_tail:?}: {text}"
        );
    }
    Ok(())
}

#[test]
fn self_test_format_unknown_args_and_discover_repo_redact_secrets() -> Result<(), Box<dyn Error>> {
    let secret = ["ghp_", "0123456789abcdef0123456789abcdef0123"].concat();

    let fmt_out = run_cli_args(&["self-test", "--format", &secret], None)?;
    assert_eq!(fmt_out.status.code(), Some(2));
    let fmt_err = String::from_utf8_lossy(&fmt_out.stderr);
    assert!(
        !fmt_err.contains(&secret) && fmt_err.contains("[redacted]"),
        "self-test --format leaked secret: {fmt_err}"
    );

    let bad_flag_value = format!("--bogus={secret}");
    for subcmd in [
        "init",
        "keep",
        "status",
        "open",
        "self-test",
        "review",
        "pr-check",
        "handover",
        "agents-index",
        "hook",
        "setup-hooks",
        "mcp",
    ] {
        let expected_code = if subcmd == "hook" { 0 } else { 2 };
        let out_val = run_cli_args(&[subcmd, &bad_flag_value], None)?;
        assert_eq!(
            out_val.status.code(),
            Some(expected_code),
            "subcmd={subcmd}"
        );
        let err_val = String::from_utf8_lossy(&out_val.stderr);
        assert!(
            !err_val.contains(&secret),
            "subcmd={subcmd} leaked secret in --bogus=<secret>: {err_val}"
        );

        let out_bare = run_cli_args(&[subcmd, &secret], None)?;
        assert_eq!(
            out_bare.status.code(),
            Some(expected_code),
            "subcmd={subcmd}"
        );
        let err_bare = String::from_utf8_lossy(&out_bare.stderr);
        assert!(
            !err_bare.contains(&secret) && err_bare.contains("[redacted]"),
            "subcmd={subcmd} leaked bare secret arg: {err_bare}"
        );
    }

    #[cfg(unix)]
    {
        let tmp = tempfile::tempdir()?;
        let file = tmp.path().join("file");
        fs::write(&file, "x\n")?;
        let enotdir_path = file.join(&secret);
        let err = passdown::project::discover_repo(&enotdir_path)
            .err()
            .ok_or("expected ENOTDIR error from discover_repo")?;
        let msg = err.to_string();
        assert!(
            !msg.contains(&secret) && msg.contains("[redacted]"),
            "discover_repo leaked secret: {msg}"
        );
    }
    Ok(())
}

#[test]
fn mcp_keep_exit_code_verifies_and_degrades_on_git_edit() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let data = tmp.path().join("data");
    fs::create_dir_all(repo.join("src"))?;
    write_file(&repo.join("src/mod.rs"), "pub fn v() -> u8 { 1 }\n")?;
    for args in [
        &["init", "-b", "main"][..],
        &["add", "src/mod.rs"][..],
        &["commit", "-m", "init"][..],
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

    let init = run_cli_args(
        &[
            "init",
            "--repo",
            &repo.to_string_lossy(),
            "--data-dir",
            &data.to_string_lossy(),
        ],
        None,
    )?;
    assert!(init.status.success());

    let mut client = spawn_mcp(&repo, &data)?;
    assert_handshake_and_tools(&mut client)?;

    let (keep_text, keep_err) = call_tool(
        &mut client,
        10,
        "passdown_keep",
        &json!({
            "id": "mcp-cmd-claim",
            "label": "how",
            "pins": [{ "kind": "command", "value": "cargo test" }],
            "sources": [{ "kind": "command", "location": "cargo test" }],
            "exit_code": 0,
            "body": "Tests green on initial commit."
        }),
    )?;
    assert!(!keep_err, "unexpected error: {keep_text}");

    let (show_text, show_err) = call_tool(
        &mut client,
        11,
        "passdown_show",
        &json!({ "id": "mcp-cmd-claim", "format": "json" }),
    )?;
    assert!(!show_err, "unexpected error: {show_text}");
    assert_eq!(
        serde_json::from_str::<Value>(&show_text)?["verdict"],
        "valid"
    );

    write_file(&repo.join("src/mod.rs"), "pub fn v() -> u8 { 2 }\n")?;
    let (stale_text, stale_err) = call_tool(
        &mut client,
        12,
        "passdown_show",
        &json!({ "id": "mcp-cmd-claim", "format": "json" }),
    )?;
    assert!(!stale_err, "unexpected error: {stale_text}");
    assert_eq!(
        serde_json::from_str::<Value>(&stale_text)?["verdict"],
        "pointers_only"
    );

    let (_, bad_err) = call_tool(
        &mut client,
        13,
        "passdown_keep",
        &json!({
            "id": "bad-hash-claim",
            "label": "how",
            "pins": [{ "kind": "command", "value": "cargo test" }],
            "sources": [{ "kind": "command", "location": "cargo test" }],
            "exit_code": 0,
            "git_tree_hash": "bad-hash",
            "body": "Should fail."
        }),
    )?;
    assert!(bad_err);

    let (status, _) = client.finish_eof()?;
    assert!(status.success());
    Ok(())
}
