use std::error::Error;
use std::io::Write;
use std::process::{Command, Stdio};

use passdown::{parse_hook_payload, read_bounded, HookEnvelope, HookInputError};

const VALID_HOOK: &[u8] = include_bytes!("fixtures/valid-hook.json");
const VALID_BOM_HOOK: &[u8] = include_bytes!("fixtures/valid-bom-hook.json");
const FAILING_DUP_CWD: &[u8] = include_bytes!("fixtures/failing-duplicate-cwd.json");

fn run_cli(args: &[&str], stdin_bytes: &[u8]) -> Result<std::process::Output, Box<dyn Error>> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_passdown"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_bytes)?;
    }
    Ok(child.wait_with_output()?)
}

#[test]
fn accepts_valid_hook_payload() -> Result<(), Box<dyn Error>> {
    let parsed = parse_hook_payload(VALID_HOOK, 4096)?;
    assert_eq!(
        parsed,
        HookEnvelope {
            event_name: Some("PreToolUse".to_owned()),
            cwd: Some("/workspace/demo".to_owned()),
            tool_name: Some("Read".to_owned()),
            top_level_keys: 4,
        }
    );

    let output = run_cli(&["inspect-hook"], VALID_HOOK)?;
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(json["event_name"], "PreToolUse");
    assert_eq!(json["cwd"], "/workspace/demo");
    assert_eq!(json["tool_name"], "Read");
    assert_eq!(json["top_level_keys"], 4);
    Ok(())
}

#[test]
fn strips_utf8_bom_before_parsing() -> Result<(), Box<dyn Error>> {
    assert!(VALID_BOM_HOOK.starts_with(&[0xEF, 0xBB, 0xBF]));
    let parsed = parse_hook_payload(VALID_BOM_HOOK, 4096)?;
    assert_eq!(parsed.cwd.as_deref(), Some("/workspace/demo"));

    let output = run_cli(&["inspect-hook"], VALID_BOM_HOOK)?;
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn rejects_failing_duplicate_cwd_fixture() -> Result<(), Box<dyn Error>> {
    let err = parse_hook_payload(FAILING_DUP_CWD, 4096);
    assert_eq!(err, Err(HookInputError::DuplicateKey("cwd".to_owned())));

    let output = run_cli(&["inspect-hook"], FAILING_DUP_CWD)?;
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("duplicate"), "unexpected stderr: {stderr}");
    assert!(stderr.contains("cwd"), "unexpected stderr: {stderr}");
    Ok(())
}

#[test]
fn rejects_nested_duplicate_keys() {
    let raw = br#"{"hookEventName":"PreToolUse","toolCall":{"name":"read_file","args":{"Path":"a","Path":"b"}}}"#;
    let err = parse_hook_payload(raw, 4096);
    assert_eq!(err, Err(HookInputError::DuplicateKey("Path".to_owned())));
}

#[test]
fn rejects_truncated_utf8_half_emoji() -> Result<(), Box<dyn Error>> {
    let raw = b"{\"cwd\":\"/tmp/\xf0\x9f\"}";
    assert_eq!(
        parse_hook_payload(raw, 4096),
        Err(HookInputError::InvalidUtf8)
    );

    let output = run_cli(&["inspect-hook"], raw)?;
    assert_eq!(output.status.code(), Some(2));
    Ok(())
}

#[test]
fn rejects_oversized_payload_with_bounded_read() -> Result<(), Box<dyn Error>> {
    let raw = b"{\"cwd\":\"/workspace/too-large\"}";
    assert_eq!(
        read_bounded(&raw[..], 10),
        Err(HookInputError::PayloadTooLarge { max_bytes: 10 })
    );
    assert_eq!(
        parse_hook_payload(raw, 10),
        Err(HookInputError::PayloadTooLarge { max_bytes: 10 })
    );

    let output = run_cli(&["inspect-hook", "--max-bytes", "10"], raw)?;
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("maximum size"),
        "unexpected stderr: {stderr}"
    );
    Ok(())
}

#[test]
fn rejects_non_object_root_json() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        parse_hook_payload(b"[]", 4096),
        Err(HookInputError::NotAnObject)
    );
    let output = run_cli(&["inspect-hook"], b"[]")?;
    assert_eq!(output.status.code(), Some(2));
    Ok(())
}

#[test]
fn extracts_camel_case_tool_call_name() -> Result<(), Box<dyn Error>> {
    let raw = br#"{"hookEventName":"PostToolUse","cwd":"/repo","toolCall":{"name":"edit_file"}}"#;
    let parsed = parse_hook_payload(raw, 4096)?;
    assert_eq!(parsed.event_name.as_deref(), Some("PostToolUse"));
    assert_eq!(parsed.tool_name.as_deref(), Some("edit_file"));
    Ok(())
}

#[test]
fn rejects_escaped_duplicate_keys() {
    let raw = br#"{"cwd":"/safe","\\u0063wd":"/escaped"}"#;
    assert!(parse_hook_payload(raw, 4096).is_ok());

    let escaped_dup = br#"{"cwd":"/safe","\u0063wd":"/escaped"}"#;
    assert_eq!(
        parse_hook_payload(escaped_dup, 4096),
        Err(HookInputError::DuplicateKey("cwd".to_owned()))
    );
}

#[test]
fn rejects_excessive_nesting_and_trailing_garbage() {
    let nested = format!("{}{}", "[".repeat(512), "]".repeat(512));
    assert!(matches!(
        parse_hook_payload(nested.as_bytes(), 4096),
        Err(HookInputError::InvalidJson(_))
    ));

    let trailing = br#"{"cwd":"/repo"} trailing"#;
    assert!(matches!(
        parse_hook_payload(trailing, 4096),
        Err(HookInputError::InvalidJson(_))
    ));
}

#[test]
fn handles_many_unique_keys_without_quadratic_slowdown() -> Result<(), Box<dyn Error>> {
    use std::fmt::Write as _;
    let mut json = String::from("{");
    for i in 0..50_000 {
        if i > 0 {
            json.push(',');
        }
        let _ = write!(json, "\"k{i}\":1");
    }
    json.push('}');
    let parsed = parse_hook_payload(json.as_bytes(), passdown::DEFAULT_MAX_HOOK_BYTES)?;
    assert_eq!(parsed.top_level_keys, 50_000);
    Ok(())
}

#[test]
fn prints_version() -> Result<(), Box<dyn Error>> {
    let output = run_cli(&["--version"], b"")?;
    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout), "passdown 0.1.0\n");
    Ok(())
}
