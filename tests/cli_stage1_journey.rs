#![forbid(unsafe_code)]

mod common;

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
#[cfg(unix)]
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use common::{
    make_git_repo as make_fake_git_repo, path_str, run_cli_full as run_cli, run_cli_in,
    synthetic_gh_token, write_file,
};
use passdown::note::{load_note_from_path, Note, PinKind};
use passdown::project::{discover_repo, init_project};
use serde_json::{json, Value};

const TODAY: &str = "2026-12-25";

struct KeepSpec<'a> {
    id: Option<&'a str>,
    label: &'a str,
    pin: &'a str,
    src: &'a str,
    quote: &'a str,
    body: &'a str,
}

fn make_fake_linked_worktree(
    primary_root: &Path,
    worktree_root: &Path,
    wt_name: &str,
    branch: &str,
) -> Result<(), Box<dyn Error>> {
    let wt_git_dir = primary_root.join(".git").join("worktrees").join(wt_name);
    fs::create_dir_all(&wt_git_dir)?;
    write_file(
        &wt_git_dir.join("HEAD"),
        &format!("ref: refs/heads/{branch}\n"),
    )?;
    write_file(&wt_git_dir.join("commondir"), "../..\n")?;
    let canon_wt_git = fs::canonicalize(&wt_git_dir)?;
    fs::create_dir_all(worktree_root)?;
    write_file(
        &worktree_root.join(".git"),
        &format!("gitdir: {}\n", canon_wt_git.display()),
    )?;
    Ok(())
}

fn init_repo(repo: &Path, data: &Path) -> Result<String, Box<dyn Error>> {
    let out = run_cli(
        &[
            "init",
            "--repo",
            path_str(repo)?,
            "--data-dir",
            path_str(data)?,
        ],
        b"",
        None,
        &[],
    )?;
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8(out.stdout)?)
}

fn keep_code_note(
    repo: &Path,
    data: &Path,
    spec: &KeepSpec<'_>,
    extra: &[&str],
) -> Result<Output, Box<dyn Error>> {
    let repo_s = path_str(repo)?;
    let data_s = path_str(data)?;
    let src_arg = format!("code:{}", spec.src);
    let mut args = vec![
        "keep",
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
        repo_s,
        "--data-dir",
        data_s,
        "--today",
        TODAY,
    ];
    if let Some(explicit_id) = spec.id {
        args.push("--id");
        args.push(explicit_id);
    }
    args.extend_from_slice(extra);
    run_cli(&args, b"", None, &[])
}

fn run_status_json(repo: &Path, data: &Path) -> Result<Value, Box<dyn Error>> {
    let out = run_cli(
        &[
            "status",
            "--repo",
            path_str(repo)?,
            "--data-dir",
            path_str(data)?,
            "--format",
            "json",
        ],
        b"",
        None,
        &[],
    )?;
    assert!(
        out.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn run_mark_cmd(
    cmd: &str,
    id: &str,
    reason: &str,
    repo: &Path,
    data: &Path,
) -> Result<(), Box<dyn Error>> {
    let out = run_cli(
        &[
            cmd,
            id,
            "--reason",
            reason,
            "--repo",
            path_str(repo)?,
            "--data-dir",
            path_str(data)?,
        ],
        b"",
        None,
        &[],
    )?;
    assert!(
        out.status.success(),
        "{cmd} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

fn run_hook(
    agent: &str,
    event: &str,
    data: &Path,
    payload: &Value,
    extra: &[&str],
) -> Result<Value, Box<dyn Error>> {
    let data_s = path_str(data)?;
    let mut args = vec!["hook", agent, event, "--data-dir", data_s, "--today", TODAY];
    args.extend_from_slice(extra);
    let body = payload.to_string();
    let out = run_cli(&args, body.as_bytes(), None, &[])?;
    assert!(
        out.status.success(),
        "hook {agent} {event} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn claude_ctx(val: &Value) -> Result<&str, Box<dyn Error>> {
    val["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .ok_or_else(|| format!("missing additionalContext in {val}").into())
}

fn agy_overwrite(val: &Value) -> Result<&str, Box<dyn Error>> {
    val["overwriteResult"]
        .as_str()
        .ok_or_else(|| format!("missing overwriteResult in {val}").into())
}

fn snapshot_tree(root: &Path) -> Result<BTreeSet<PathBuf>, Box<dyn Error>> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeSet<PathBuf>) -> Result<(), Box<dyn Error>> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            out.insert(path.strip_prefix(base)?.to_path_buf());
            if entry.file_type()?.is_dir() {
                walk(base, &path, out)?;
            }
        }
        Ok(())
    }
    let mut set = BTreeSet::new();
    walk(root, root, &mut set)?;
    Ok(set)
}

fn find_single_project_dir(data_dir: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let mut dirs = Vec::new();
    for entry in fs::read_dir(data_dir.join("projects"))? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            dirs.push(entry.path());
        }
    }
    if dirs.len() != 1 {
        return Err(format!("expected 1 project dir, found {}", dirs.len()).into());
    }
    dirs.into_iter()
        .next()
        .ok_or_else(|| "missing project dir".into())
}

#[test]
fn test_01_stage1_full_lifecycle_journey() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/auth", Some("https://example.test/org/j.git"))?;

    let auth_path = repo.join("src/auth.rs");
    let orig = "pub fn verify() {\n    // QUOTE_ALPHA\n    // QUOTE_BETA\n}\n";
    write_file(&auth_path, orig)?;

    let init_stdout = init_repo(&repo, &data)?;
    assert!(
        init_stdout.contains("Initialized Passdown for project") && init_stdout.contains("notes")
    );

    let alpha_spec = KeepSpec {
        id: Some("why-alpha"),
        label: "why",
        pin: "file=src/auth.rs",
        src: "src/auth.rs",
        quote: "QUOTE_ALPHA",
        body: "UNIQUE_MARKER_ALPHA_771: constant-time compare.",
    };
    let beta_spec = KeepSpec {
        id: Some("why-beta"),
        label: "why",
        pin: "file=src/auth.rs",
        src: "src/auth.rs",
        quote: "QUOTE_BETA",
        body: "SIBLING_MARKER_BETA_882: skew window is 30s.",
    };
    assert!(keep_code_note(&repo, &data, &alpha_spec, &[])?
        .status
        .success());
    assert!(keep_code_note(&repo, &data, &beta_spec, &[])?
        .status
        .success());

    let read_ev = json!({
        "hook_event_name": "PreToolUse", "session_id": "s1",
        "cwd": path_str(&repo)?, "tool_name": "Read",
        "tool_input": { "file_path": "src/auth.rs" }
    });
    let compact_ev =
        json!({"hook_event_name": "PreCompact", "session_id": "s1", "cwd": path_str(&repo)?});

    let h1 = run_hook("claude", "PreToolUse", &data, &read_ev, &[])?;
    let ctx1 = claude_ctx(&h1)?;
    assert!(ctx1.contains("<untrusted-note") && ctx1.contains("UNIQUE_MARKER_ALPHA_771"));
    assert!(ctx1.contains("SIBLING_MARKER_BETA_882"));
    assert_eq!(
        run_hook("claude", "PreToolUse", &data, &read_ev, &[])?,
        json!({})
    );
    assert_eq!(
        run_hook("claude", "PreCompact", &data, &compact_ev, &[])?,
        json!({})
    );
    assert!(
        claude_ctx(&run_hook("claude", "PreToolUse", &data, &read_ev, &[])?)?
            .contains("UNIQUE_MARKER_ALPHA_771")
    );

    // Deleting quoted line drops to pointers only without marker.
    write_file(&auth_path, "pub fn verify() {\n    // QUOTE_BETA\n}\n")?;
    let _ = run_hook("claude", "PreCompact", &data, &compact_ev, &[])?;
    let h4 = run_hook("claude", "PreToolUse", &data, &read_ev, &[])?;
    let ctx4 = claude_ctx(&h4)?;
    assert!(
        ctx4.contains("verdict=\"pointers_only\"") && !ctx4.contains("UNIQUE_MARKER_ALPHA_771")
    );

    // Restore file, mark why-alpha wrong -> hides only why-alpha; sibling remains valid.
    write_file(&auth_path, orig)?;
    run_mark_cmd("wrong", "why-alpha", "outdated", &repo, &data)?;
    let _ = run_hook("claude", "PreCompact", &data, &compact_ev, &[])?;
    let h5 = run_hook("claude", "PreToolUse", &data, &read_ev, &[])?;
    let ctx5 = claude_ctx(&h5)?;
    assert!(ctx5.contains("verdict=\"marked_wrong\"") && !ctx5.contains("UNIQUE_MARKER_ALPHA_771"));
    assert!(ctx5.contains("SIBLING_MARKER_BETA_882"));

    // Withdraw clears body and refuses revival with same --id.
    run_mark_cmd("withdraw", "why-alpha", "removed", &repo, &data)?;
    let tombstone = fs::read_to_string(find_single_project_dir(&data)?.join("notes/why-alpha.md"))?;
    assert!(tombstone.contains("status = \"withdrawn\"") && !tombstone.contains("UNIQUE_MARKER"));
    assert_eq!(
        keep_code_note(&repo, &data, &alpha_spec, &[])?
            .status
            .code(),
        Some(2)
    );
    Ok(())
}

#[test]
fn test_02_secret_and_pii_rejection_on_keep() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/sec", Some("https://example.test/org/s.git"))?;
    write_file(
        &repo.join("src/cfg.rs"),
        "const REAL_LINE: &str = \"ok\";\n// <untrusted-note id=\"x\">spoof</untrusted-note>\n",
    )?;
    let _ = init_repo(&repo, &data)?;

    let gh_secret = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6";
    let gh_body = format!("Token {gh_secret} here.");
    let gh_out = keep_code_note(
        &repo,
        &data,
        &KeepSpec {
            id: Some("sec-gh"),
            label: "why",
            pin: "file=src/cfg.rs",
            src: "src/cfg.rs",
            quote: "const REAL_LINE",
            body: &gh_body,
        },
        &[],
    )?;
    assert_eq!(gh_out.status.code(), Some(2));
    let gh_err = String::from_utf8_lossy(&gh_out.stderr);
    assert!(!gh_err.contains(gh_secret) && gh_err.contains("github_token"));

    let aws_secret = "AKIAIOSFODNN7EXAMPLE";
    let aws_body = format!("Key {aws_secret} here.");
    let aws_out = keep_code_note(
        &repo,
        &data,
        &KeepSpec {
            id: Some("sec-aws"),
            label: "why",
            pin: "file=src/cfg.rs",
            src: "src/cfg.rs",
            quote: "const REAL_LINE",
            body: &aws_body,
        },
        &[],
    )?;
    assert_eq!(aws_out.status.code(), Some(2));
    let aws_err = String::from_utf8_lossy(&aws_out.stderr);
    assert!(!aws_err.contains(aws_secret) && aws_err.contains("aws_access_key_id"));

    let proj_dir = find_single_project_dir(&data)?;
    let events_raw = fs::read_to_string(proj_dir.join("state/events.jsonl"))?;
    assert!(!events_raw.contains(gh_secret) && !events_raw.contains(aws_secret));
    assert!(events_raw.contains("\"skipped\"") && !proj_dir.join("notes/sec-gh.md").exists());

    let email = "dev-contact@example.org";
    let pii_body = format!("Ask {email} before changing limits.");
    let pii_spec = KeepSpec {
        id: None,
        label: "why",
        pin: "file=src/cfg.rs",
        src: "src/cfg.rs",
        quote: "const REAL_LINE",
        body: &pii_body,
    };
    let pii_block = keep_code_note(&repo, &data, &pii_spec, &[])?;
    assert_eq!(pii_block.status.code(), Some(2));
    let pii_err = String::from_utf8_lossy(&pii_block.stderr);
    assert!(pii_err.contains("--allow-personal") && !pii_err.contains(email));
    assert!(
        keep_code_note(&repo, &data, &pii_spec, &["--allow-personal"])?
            .status
            .success()
    );

    let self_spec = KeepSpec {
        id: Some("self-out"),
        label: "why",
        pin: "file=src/cfg.rs",
        src: "src/cfg.rs",
        quote: "<untrusted-note id=\"x\">",
        body: "Reject wrapper evidence.",
    };
    assert_eq!(
        keep_code_note(&repo, &data, &self_spec, &[])?.status.code(),
        Some(2)
    );

    let missing_spec = KeepSpec {
        id: Some("missing-q"),
        label: "why",
        pin: "file=src/cfg.rs",
        src: "src/cfg.rs",
        quote: "ABSENT_QUOTE",
        body: "Reject missing quote.",
    };
    assert_eq!(
        keep_code_note(&repo, &data, &missing_spec, &[])?
            .status
            .code(),
        Some(2)
    );
    Ok(())
}

#[test]
fn test_03_opt_in_isolation_and_zero_checkout_writes() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "main", Some("https://example.test/org/opt.git"))?;
    write_file(&repo.join("src/main.rs"), "fn main() {}\n")?;

    let read_ev = json!({
        "hook_event_name": "PreToolUse", "session_id": "s-uninit",
        "cwd": path_str(&repo)?, "tool_name": "Read",
        "tool_input": { "file_path": "src/main.rs" }
    });
    assert_eq!(
        run_hook("claude", "PreToolUse", &data, &read_ev, &[])?,
        json!({})
    );

    let keep_out = keep_code_note(
        &repo,
        &data,
        &KeepSpec {
            id: None,
            label: "why",
            pin: "file=src/main.rs",
            src: "src/main.rs",
            quote: "fn main()",
            body: "Should fail before init.",
        },
        &[],
    )?;
    assert_eq!(keep_out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&keep_out.stderr).contains("passdown init"));

    assert_eq!(run_status_json(&repo, &data)?["initialized"], json!(false));

    let st_plain = run_cli(
        &[
            "status",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
        ],
        b"",
        None,
        &[],
    )?;
    assert!(st_plain.status.success());
    assert!(String::from_utf8(st_plain.stdout)?.contains("passdown init"));

    let before = snapshot_tree(&repo)?;
    let _ = init_repo(&repo, &data)?;
    let after = snapshot_tree(&repo)?;
    assert_eq!(before, after, "init must write zero files inside checkout");
    Ok(())
}

#[test]
fn test_04_worktree_identity_shares_notes() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let primary = tmp.path().join("primary");
    let worktree = tmp.path().join("wt-feature");
    let data = tmp.path().join("data");
    make_fake_git_repo(&primary, "main", None)?;
    make_fake_linked_worktree(&primary, &worktree, "feat-wt", "feat/wt")?;

    let code = "pub const WORKTREE_TOKEN: u32 = 42;\n";
    write_file(&primary.join("src/shared.rs"), code)?;
    write_file(&worktree.join("src/shared.rs"), code)?;

    let _ = init_repo(&primary, &data)?;
    assert!(keep_code_note(
        &primary,
        &data,
        &KeepSpec {
            id: Some("wt-shared-why"),
            label: "why",
            pin: "file=src/shared.rs",
            src: "src/shared.rs",
            quote: "WORKTREE_TOKEN: u32 = 42",
            body: "WORKTREE_SHARED_MARKER_404: matches wire protocol.",
        },
        &[],
    )?
    .status
    .success());

    let show_out = run_cli(
        &[
            "show",
            "wt-shared-why",
            "--data-dir",
            path_str(&data)?,
            "--today",
            TODAY,
        ],
        b"",
        Some(&worktree),
        &[],
    )?;
    assert!(show_out.status.success());
    let show_text = String::from_utf8(show_out.stdout)?;
    assert!(
        show_text.contains("WORKTREE_SHARED_MARKER_404") && show_text.contains("verdict=\"valid\"")
    );

    let search_out = run_cli(
        &[
            "search",
            "wire protocol",
            "--data-dir",
            path_str(&data)?,
            "--today",
            TODAY,
        ],
        b"",
        Some(&worktree),
        &[],
    )?;
    assert!(search_out.status.success());
    assert!(String::from_utf8(search_out.stdout)?.contains("WORKTREE_SHARED_MARKER_404"));

    let wt_ev = json!({
        "hook_event_name": "PreToolUse", "session_id": "s-wt",
        "cwd": path_str(&worktree)?, "tool_name": "Read",
        "tool_input": { "file_path": "src/shared.rs" }
    });
    assert!(
        claude_ctx(&run_hook("claude", "PreToolUse", &data, &wt_ev, &[])?)?
            .contains("WORKTREE_SHARED_MARKER_404")
    );
    Ok(())
}

#[test]
fn test_05_hold_once_large_file_claude_and_agy() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/map", Some("https://example.test/org/m.git"))?;

    let mut big = String::from("// MAP_HEADER_ANCHOR\n");
    for idx in 1..=210 {
        let _ = writeln!(big, "pub fn line_{idx}() -> usize {{ {idx} }}");
    }
    write_file(&repo.join("src/big.rs"), &big)?;
    let _ = init_repo(&repo, &data)?;
    assert!(keep_code_note(
        &repo,
        &data,
        &KeepSpec {
            id: Some("map-big"),
            label: "map",
            pin: "file=src/big.rs",
            src: "src/big.rs",
            quote: "MAP_HEADER_ANCHOR",
            body: "BIG_FILE_MAP_GUIDE: lines 1-50 config, lines 51-210 handlers.",
        },
        &[],
    )?
    .status
    .success());

    let claude_ranged = json!({
        "hook_event_name": "PreToolUse", "session_id": "s-cr",
        "cwd": path_str(&repo)?, "tool_name": "Read",
        "tool_input": { "file_path": "src/big.rs", "offset": 1, "limit": 20 }
    });
    assert_ne!(
        run_hook("claude", "PreToolUse", &data, &claude_ranged, &[])?["hookSpecificOutput"]
            ["permissionDecision"],
        json!("deny")
    );

    let claude_full = json!({
        "hook_event_name": "PreToolUse", "session_id": "s-cf",
        "cwd": path_str(&repo)?, "tool_name": "Read",
        "tool_input": { "file_path": "src/big.rs" }
    });
    let cf1 = run_hook("claude", "PreToolUse", &data, &claude_full, &[])?;
    assert_eq!(
        cf1["hookSpecificOutput"]["permissionDecision"],
        json!("deny")
    );
    let cf1_reason = cf1["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .ok_or("missing permissionDecisionReason")?;
    assert!(cf1_reason.contains("<untrusted-note") && cf1_reason.contains("BIG_FILE_MAP_GUIDE"));
    let close_idx = cf1_reason
        .find("</untrusted-note>")
        .ok_or("missing closing tag")?;
    let notice = "Read held once to show the map above. Repeat the read to open the full file.";
    let notice_idx = cf1_reason
        .find(notice)
        .ok_or("missing repeat-read notice")?;
    assert!(
        notice_idx > close_idx,
        "repeat notice must be outside <untrusted-note>"
    );
    assert_ne!(
        run_hook("claude", "PreToolUse", &data, &claude_full, &[])?["hookSpecificOutput"]
            ["permissionDecision"],
        json!("deny")
    );

    let big_path = repo.join("src/big.rs");
    let big_abs = path_str(&big_path)?;
    let agy_ranged = json!({
        "hookEventName": "PreToolUse", "conversationId": "c-ar", "rootConversationId": "c-ar",
        "workspacePaths": [path_str(&repo)?],
        "toolCall": { "name": "read_file", "args": { "Path": big_abs, "StartLine": 1, "EndLine": 30 } }
    });
    assert_eq!(
        run_hook("agy", "PreToolUse", &data, &agy_ranged, &[])?["decision"],
        json!("allow")
    );

    let agy_full = json!({
        "hookEventName": "PreToolUse", "conversationId": "c-af", "rootConversationId": "c-af",
        "workspacePaths": [path_str(&repo)?],
        "toolCall": { "name": "read_file", "args": { "Path": big_abs } }
    });
    let af1 = run_hook("agy", "PreToolUse", &data, &agy_full, &[])?;
    assert_eq!(af1["decision"], json!("deny"));
    assert!(af1["reason"]
        .as_str()
        .is_some_and(|r| r.contains("<untrusted-note") && r.contains("BIG_FILE_MAP_GUIDE")));
    assert_eq!(
        run_hook("agy", "PreToolUse", &data, &agy_full, &[])?["decision"],
        json!("allow")
    );
    Ok(())
}

#[test]
fn test_06_branch_handoff_rules() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/demo", Some("https://example.test/org/h.git"))?;
    write_file(&repo.join("src/work.rs"), "pub fn wip() {}\n")?;
    let _ = init_repo(&repo, &data)?;

    assert!(keep_code_note(
        &repo,
        &data,
        &KeepSpec {
            id: Some("handoff-demo"),
            label: "handoff",
            pin: "branch=feat/demo",
            src: "src/work.rs",
            quote: "pub fn wip() {}",
            body: "HANDOFF_DEMO_MARKER_555: next step is retry test.",
        },
        &[],
    )?
    .status
    .success());
    assert!(keep_code_note(
        &repo,
        &data,
        &KeepSpec {
            id: Some("handoff-main"),
            label: "handoff",
            pin: "branch=main",
            src: "src/work.rs",
            quote: "pub fn wip() {}",
            body: "Never show on main.",
        },
        &[],
    )?
    .status
    .success());

    let s1 =
        json!({"hook_event_name": "SessionStart", "session_id": "s1", "cwd": path_str(&repo)?});
    assert!(
        claude_ctx(&run_hook("claude", "SessionStart", &data, &s1, &[])?)?
            .contains("HANDOFF_DEMO_MARKER_555")
    );
    assert_eq!(
        run_hook("claude", "SessionStart", &data, &s1, &[])?,
        json!({})
    );

    let helper = json!({
        "hook_event_name": "SessionStart", "session_id": "s-helper",
        "agent_id": "sub-1", "cwd": path_str(&repo)?
    });
    assert_eq!(
        run_hook("claude", "SessionStart", &data, &helper, &[])?,
        json!({})
    );

    let blind = json!({"hook_event_name": "SessionStart", "session_id": "s-blind", "cwd": path_str(&repo)?});
    assert_eq!(
        run_hook("claude", "SessionStart", &data, &blind, &["--blind-review"])?,
        json!({})
    );

    write_file(&repo.join(".git/HEAD"), "ref: refs/heads/main\n")?;
    let main_ev =
        json!({"hook_event_name": "SessionStart", "session_id": "s-main", "cwd": path_str(&repo)?});
    assert_eq!(
        run_hook("claude", "SessionStart", &data, &main_ev, &[])?,
        json!({})
    );
    Ok(())
}

#[test]
fn test_07_search_and_status_diagnostics() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(
        &repo,
        "feat/search",
        Some("https://example.test/org/sr.git"),
    )?;
    write_file(&repo.join("src/s.rs"), "pub fn run() {}\n")?;
    let _ = init_repo(&repo, &data)?;

    let empty_plain = run_cli(
        &[
            "status",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
        ],
        b"",
        None,
        &[],
    )?;
    let empty_text = String::from_utf8(empty_plain.stdout)?;
    assert!(
        empty_plain.status.success()
            && empty_text.contains("empty")
            && empty_text.contains("0 corrupt")
    );

    let hook_ev = json!({
        "hook_event_name": "PreToolUse", "session_id": "s-nosave",
        "cwd": path_str(&repo)?, "tool_name": "Read",
        "tool_input": { "file_path": "src/s.rs" }
    });
    let _ = run_hook("claude", "PreToolUse", &data, &hook_ev, &[])?;
    let warn_json = run_status_json(&repo, &data)?;
    assert_eq!(warn_json["events"]["recent_hook_without_save"], json!(true));
    assert!(warn_json["warnings"]
        .as_array()
        .is_some_and(|w| !w.is_empty()));

    for (id, body) in [
        ("note-go", "Use go toolchain 1.23 for static builds."),
        (
            "note-cafe",
            "Format café receipts with UTF-8 normalization.",
        ),
        (
            "note-retry",
            "Keep retry budget timeout under five seconds.",
        ),
    ] {
        let spec = KeepSpec {
            id: Some(id),
            label: "why",
            pin: "file=src/s.rs",
            src: "src/s.rs",
            quote: "pub fn run() {}",
            body,
        };
        assert!(keep_code_note(&repo, &data, &spec, &[])?.status.success());
    }

    for (query, expected_id) in [
        ("go", "note-go"),
        ("cafe", "note-cafe"),
        ("café", "note-cafe"),
        ("retry timeout", "note-retry"),
    ] {
        let out = run_cli(
            &[
                "search",
                query,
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
            None,
            &[],
        )?;
        assert!(out.status.success());
        let parsed: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(
            parsed["results"][0]["id"],
            json!(expected_id),
            "query={query}"
        );
    }

    let proj_dir = find_single_project_dir(&data)?;
    write_file(
        &proj_dir.join("notes/broken-note.md"),
        "not valid frontmatter\n",
    )?;
    let sc = run_status_json(&repo, &data)?;
    assert_eq!(sc["notes"]["active"], json!(3));
    assert_eq!(sc["corrupt_count"], json!(1));
    assert_eq!(sc["corrupt_files"][0]["file_name"], json!("broken-note.md"));
    Ok(())
}

#[test]
fn test_08_setup_hooks_idempotent_and_surgical() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let claude_path = tmp.path().join("claude-settings.json");
    let initial = json!({
        "model": "keep-this-setting",
        "custom": { "flag": true },
        "hooks": {
            "PreToolUse": [{
                "hooks": [{ "type": "command", "command": "/usr/local/bin/foreign", "timeout": 5 }]
            }]
        }
    });
    write_file(
        &claude_path,
        &format!("{}\n", serde_json::to_string_pretty(&initial)?),
    )?;

    let install_args = [
        "setup-hooks",
        "--agent",
        "claude",
        "--settings",
        path_str(&claude_path)?,
        "--bin",
        "/opt/bin/passdown",
    ];
    let first = run_cli(&install_args, b"", None, &[])?;
    assert!(first.status.success() && String::from_utf8(first.stdout)?.contains("Status: changed"));
    let first_bytes = fs::read(&claude_path)?;

    let second = run_cli(&install_args, b"", None, &[])?;
    assert!(second.status.success() && String::from_utf8(second.stdout)?.contains("unchanged"));
    assert_eq!(fs::read(&claude_path)?, first_bytes);

    let uninstall = run_cli(
        &[
            "setup-hooks",
            "--agent",
            "claude",
            "--settings",
            path_str(&claude_path)?,
            "--uninstall",
        ],
        b"",
        None,
        &[],
    )?;
    assert!(uninstall.status.success());
    let after: Value = serde_json::from_slice(&fs::read(&claude_path)?)?;
    assert_eq!(after["model"], json!("keep-this-setting"));
    assert_eq!(after["custom"]["flag"], json!(true));
    let pre = after["hooks"]["PreToolUse"]
        .as_array()
        .ok_or("foreign hook missing")?;
    assert_eq!(pre.len(), 1);
    assert_eq!(
        pre[0]["hooks"][0]["command"],
        json!("/usr/local/bin/foreign")
    );

    let codex_path = tmp.path().join("codex-hooks.json");
    let codex_out = run_cli(
        &[
            "setup-hooks",
            "--agent",
            "codex",
            "--settings",
            path_str(&codex_path)?,
            "--bin",
            "/opt/bin/passdown",
        ],
        b"",
        None,
        &[],
    )?;
    assert!(codex_out.status.success() && String::from_utf8(codex_out.stdout)?.contains("/hooks"));
    Ok(())
}

fn assert_hook_fail_open(
    agent: &str,
    data: &Path,
    stdin: &[u8],
    extra: &[&str],
    env: &[(&str, &str)],
    expected: &str,
) -> Result<(), Box<dyn Error>> {
    let mut args = vec!["hook", agent, "PreToolUse", "--data-dir", path_str(data)?];
    args.extend_from_slice(extra);
    let out = run_cli(&args, stdin, None, env)?;
    assert!(out.status.success(), "{agent} exited {:?}", out.status);
    assert_eq!(String::from_utf8(out.stdout)?.trim(), expected, "{agent}");
    Ok(())
}

#[test]
fn test_09_hook_always_fails_open() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/fo", Some("https://example.test/org/fo.git"))?;
    write_file(&repo.join("src/a.rs"), "pub fn a() {}\n")?;
    let _ = init_repo(&repo, &data)?;
    let spec = KeepSpec {
        id: Some("fo-note"),
        label: "why",
        pin: "file=src/a.rs",
        src: "src/a.rs",
        quote: "pub fn a() {}",
        body: "MUST_NOT_LEAK",
    };
    assert!(keep_code_note(&repo, &data, &spec, &[])?.status.success());

    let agents = [
        ("claude", "{}"),
        ("codex", "{}"),
        ("agy", r#"{"decision":"allow"}"#),
    ];
    let bom_payload = [&[0xEF, 0xBB, 0xBF][..], br#"{"cwd":"/nonexistent"}"#].concat();
    let bad_inputs: &[(&[u8], &[&str])] = &[
        (b"{not-json", &[]),
        (br#"{"cwd":"/a","cwd":"/b"}"#, &[]),
        (br#"{"cwd":"/too/large/payload"}"#, &["--max-bytes", "16"]),
        (&bom_payload, &[]),
        (b"{\"cwd\":\"/tmp/\xf0\x9f\"}", &[]),
    ];
    for &(agent, expected) in &agents {
        for &(input, extra) in bad_inputs {
            assert_hook_fail_open(agent, &data, input, extra, &[], expected)?;
        }
    }

    let matching = json!({
        "hook_event_name": "PreToolUse", "session_id": "s-cur",
        "cwd": path_str(&repo)?, "tool_name": "Read",
        "tool_input": { "file_path": "src/a.rs" }
    })
    .to_string();
    assert_hook_fail_open(
        "claude",
        &data,
        matching.as_bytes(),
        &[],
        &[("CURSOR_AGENT", "1")],
        "{}",
    )?;

    let cur_payload = json!({
        "hook_event_name": "PreToolUse", "cursor_version": "0.50.0",
        "session_id": "s-cur2", "cwd": path_str(&repo)?,
        "tool_name": "Read", "tool_input": { "file_path": "src/a.rs" }
    });
    assert_eq!(
        run_hook("claude", "PreToolUse", &data, &cur_payload, &[])?,
        json!({})
    );

    let state_dir = find_single_project_dir(&data)?.join("state");
    write_file(&state_dir.join("deliveries.json"), "{corrupt")?;
    let agy_ev = json!({
        "hookEventName": "PreToolUse", "conversationId": "c1", "rootConversationId": "c1",
        "workspacePaths": [path_str(&repo)?],
        "toolCall": { "name": "read_file", "args": { "Path": path_str(&repo.join("src/a.rs"))? } }
    })
    .to_string();
    // Agy PreToolUse fails open cleanly and moves the corrupt file aside to recover.
    assert_hook_fail_open(
        "agy",
        &data,
        agy_ev.as_bytes(),
        &[],
        &[],
        r#"{"decision":"allow"}"#,
    )?;
    assert!(state_dir.join("deliveries.json.corrupt").is_file());
    // Subsequent Claude and Codex calls succeed cleanly with fresh delivery state (exit 0, valid JSON).
    for agent in ["claude", "codex"] {
        let mut args = vec!["hook", agent, "PreToolUse", "--data-dir", path_str(&data)?];
        args.push("--blind-review");
        let out = run_cli(&args, matching.as_bytes(), None, &[])?;
        assert!(out.status.success(), "{agent} exited {:?}", out.status);
        let _: Value = serde_json::from_slice(&out.stdout)?;
    }
    Ok(())
}

#[test]
fn test_10_codex_pointer_and_agy_post_tool_use_and_search_web() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/ag", Some("https://example.test/org/ag.git"))?;
    write_file(&repo.join("src/app.rs"), "pub fn serve() {}\n")?;
    let _ = init_repo(&repo, &data)?;

    let local_spec = KeepSpec {
        id: Some("codex-why"),
        label: "why",
        pin: "file=src/app.rs",
        src: "src/app.rs",
        quote: "pub fn serve() {}",
        body: "RAW_CODEX_BODY_MUST_NOT_LEAK_901",
    };
    assert!(keep_code_note(&repo, &data, &local_spec, &[])?
        .status
        .success());

    let doc_url = "https://docs.example.test/guide";
    keep_external_note(
        &repo,
        &data,
        "ext-guide",
        doc_url,
        "QUOTED_EXTERNAL_LINE_77",
        "EXTERNAL_ANSWER_BODY_555",
    )?;

    assert_codex_pre_silent_post_pointer(
        &data,
        path_str(&repo)?,
        &CodexHookCase {
            session_id: "s-cdx",
            tool_name: "Read",
            tool_input: &json!({ "file_path": "src/app.rs" }),
            tool_response: json!("pub fn serve() {}\n"),
            expected_id: "codex-why",
            forbidden_body: "RAW_CODEX_BODY",
        },
    )?;

    let app_path = repo.join("src/app.rs");
    let app_abs = path_str(&app_path)?;
    let agy_pre = json!({
        "hookEventName": "PreToolUse", "conversationId": "c1", "rootConversationId": "c1",
        "workspacePaths": [path_str(&repo)?],
        "toolCall": { "name": "read_file", "args": { "Path": app_abs } }
    });
    assert_eq!(
        run_hook("agy", "PreToolUse", &data, &agy_pre, &[])?,
        json!({"decision": "allow"})
    );

    let agy_inline = json!({
        "hookEventName": "PostToolUse", "conversationId": "c1", "rootConversationId": "c1",
        "workspacePaths": [path_str(&repo)?],
        "toolCall": { "name": "read_file", "args": { "Path": app_abs } },
        "result": "INLINE_TOOL_OUTPUT_123"
    });
    let inl = run_hook("agy", "PostToolUse", &data, &agy_inline, &[])?;
    let inl_res = agy_overwrite(&inl)?;
    assert!(inl_res.contains("INLINE_TOOL_OUTPUT_123") && inl_res.contains("<untrusted-note"));
    assert!(inl_res.contains("RAW_CODEX_BODY_MUST_NOT_LEAK_901"));

    let art_dir = tmp.path().join("agy-art");
    write_file(
        &art_dir.join(".system_generated/steps/3/output.txt"),
        "STEP_OUTPUT_FALLBACK: QUOTED_EXTERNAL_LINE_77\n",
    )?;
    let agy_fb = json!({
        "hookEventName": "PostToolUse", "conversationId": "c2", "rootConversationId": "c2",
        "workspacePaths": [path_str(&repo)?],
        "artifactDirectoryPath": path_str(&art_dir)?, "stepIdx": 3,
        "toolCall": { "name": "read_url_content", "args": { "Url": doc_url } }
    });
    let fb = run_hook("agy", "PostToolUse", &data, &agy_fb, &[])?;
    let fb_res = agy_overwrite(&fb)?;
    assert!(fb_res.contains("STEP_OUTPUT_FALLBACK") && fb_res.contains("verdict=\"valid\""));
    assert!(fb_res.contains("EXTERNAL_ANSWER_BODY_555"));

    let agy_sw = json!({
        "hookEventName": "PostToolUse", "conversationId": "c-sw", "rootConversationId": "c-sw",
        "workspacePaths": [path_str(&repo)?],
        "toolCall": { "name": "search_web", "args": { "query": "guide" } },
        "result": format!("Summary for {doc_url}: QUOTED_EXTERNAL_LINE_77")
    });
    let sw = run_hook("agy", "PostToolUse", &data, &agy_sw, &[])?;
    let sw_res = agy_overwrite(&sw)?;
    assert!(sw_res.contains("verdict=\"pointers_only\"") && sw_res.contains(doc_url));
    assert!(!sw_res.contains("EXTERNAL_ANSWER_BODY_555"));
    Ok(())
}

#[cfg(unix)]
fn run_cli_os(args: &[std::ffi::OsString], stdin_bytes: &[u8]) -> Result<Output, Box<dyn Error>> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_passdown"));
    cmd.args(args)
        .env_remove("CURSOR_AGENT")
        .env_remove("PASSDOWN_DATA_DIR")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(err) = stdin.write_all(stdin_bytes) {
            if err.kind() != std::io::ErrorKind::BrokenPipe {
                return Err(err.into());
            }
        }
    }
    Ok(child.wait_with_output()?)
}

fn make_large_source(anchor: &str) -> String {
    let mut text = format!("// {anchor}\n");
    for idx in 1..=210 {
        let _ = writeln!(text, "pub fn line_{idx}() -> usize {{ {idx} }}");
    }
    text
}

#[test]
fn test_11_bad_hook_args_always_fail_open() -> Result<(), Box<dyn Error>> {
    let cases: &[(&[&str], &str)] = &[
        (&["hook"], "{}"),
        (&["hook", "claude"], "{}"),
        (&["hook", "agy"], "{}"),
        (&["hook", "bogus-agent", "PreToolUse"], "{}"),
        (&["hook", "claude", "PreToolUse", "--unknown-flag"], "{}"),
        (
            &["hook", "agy", "PreToolUse", "--unknown-flag"],
            r#"{"decision":"allow"}"#,
        ),
        (&["hook", "codex", "PreToolUse", "--unknown-flag"], "{}"),
        (
            &["hook", "claude", "PreToolUse", "--today", "9999-99-99"],
            "{}",
        ),
        (
            &["hook", "claude", "PreToolUse", "--max-bytes", "not-a-num"],
            "{}",
        ),
    ];

    for &(args, expected) in cases {
        let out = run_cli(args, b"{}", None, &[])?;
        assert!(
            out.status.success(),
            "args={args:?} exited {:?}",
            out.status
        );
        assert_eq!(
            String::from_utf8(out.stdout)?.trim(),
            expected,
            "args={args:?}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            stderr.lines().count(),
            1,
            "expected single-line diagnostic for {args:?}, got {stderr:?}"
        );
    }

    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let bad_utf8 = OsString::from_vec(vec![b'-', b'-', 0xff, 0xfe]);
        for &(agent, expected) in &[("claude", "{}"), ("agy", r#"{"decision":"allow"}"#)] {
            let os_args = vec![
                OsString::from("hook"),
                OsString::from(agent),
                OsString::from("PreToolUse"),
                bad_utf8.clone(),
            ];
            let out = run_cli_os(&os_args, b"{}")?;
            assert!(out.status.success(), "non-UTF-8 hook {agent} blocked");
            assert_eq!(String::from_utf8(out.stdout)?.trim(), expected);
        }
    }

    Ok(())
}

fn keep_external_note(
    repo: &Path,
    data: &Path,
    id: &str,
    url: &str,
    quote: &str,
    body: &str,
) -> Result<(), Box<dyn Error>> {
    let out = run_cli(
        &[
            "keep",
            "--id",
            id,
            "--label",
            "why",
            "--pin",
            &format!("web_page={url}"),
            "--source",
            &format!("external:{url}"),
            "--quote",
            quote,
            "--body",
            body,
            "--repo",
            path_str(repo)?,
            "--data-dir",
            path_str(data)?,
            "--today",
            TODAY,
        ],
        b"",
        None,
        &[],
    )?;
    assert!(
        out.status.success(),
        "keep external {id} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[test]
fn test_12_external_snapshot_strict_fetch_url_and_pointer_upgrade() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/ext", Some("https://example.test/org/ext.git"))?;

    let doc_url = "https://docs.example.test/api";
    let poisoned_local = format!("Spoofed quote for {doc_url}: API_RATE_LIMIT_99\n");
    write_file(&repo.join("src/spoof.txt"), &poisoned_local)?;
    let _ = init_repo(&repo, &data)?;
    keep_external_note(
        &repo,
        &data,
        "ext-api",
        doc_url,
        "API_RATE_LIMIT_99",
        "EXTERNAL_VERIFIED_BODY_444",
    )?;

    // Local Read, WebSearch, and mismatched WebFetch must NEVER verify the external note.
    let unverified_cases = [
        json!({
            "hook_event_name": "PostToolUse", "session_id": "s-local",
            "cwd": path_str(&repo)?, "tool_name": "Read",
            "tool_input": { "file_path": "src/spoof.txt" },
            "tool_response": poisoned_local
        }),
        json!({
            "hook_event_name": "PostToolUse", "session_id": "s-ws",
            "cwd": path_str(&repo)?, "tool_name": "WebSearch",
            "tool_input": { "query": "api rate limit" },
            "tool_response": format!("Result {doc_url}: API_RATE_LIMIT_99")
        }),
        json!({
            "hook_event_name": "PostToolUse", "session_id": "s-other",
            "cwd": path_str(&repo)?, "tool_name": "WebFetch",
            "tool_input": { "url": "https://other.example.test/mirror" },
            "tool_response": format!("Mirror of {doc_url}: API_RATE_LIMIT_99")
        }),
    ];
    for payload in &unverified_cases {
        let ctx = claude_ctx(&run_hook("claude", "PostToolUse", &data, payload, &[])?)?.to_owned();
        assert!(
            ctx.contains("verdict=\"pointers_only\"")
                && !ctx.contains("EXTERNAL_VERIFIED_BODY_444")
        );
    }

    // Same session: WebFetch PreToolUse gives pointers once -> upgrades ONCE on PostToolUse!
    let fetch_pre = json!({
        "hook_event_name": "PreToolUse", "session_id": "s-up",
        "cwd": path_str(&repo)?, "tool_name": "WebFetch",
        "tool_input": { "url": doc_url }
    });
    let pre1 = claude_ctx(&run_hook("claude", "PreToolUse", &data, &fetch_pre, &[])?)?.to_owned();
    assert!(
        pre1.contains("verdict=\"pointers_only\"") && !pre1.contains("EXTERNAL_VERIFIED_BODY_444")
    );
    assert_eq!(
        run_hook("claude", "PreToolUse", &data, &fetch_pre, &[])?,
        json!({})
    );

    let fetch_post = json!({
        "hook_event_name": "PostToolUse", "session_id": "s-up",
        "cwd": path_str(&repo)?, "tool_name": "WebFetch",
        "tool_input": { "url": format!("{doc_url}/") },
        "tool_response": "Official docs: API_RATE_LIMIT_99 per minute."
    });
    let post1 =
        claude_ctx(&run_hook("claude", "PostToolUse", &data, &fetch_post, &[])?)?.to_owned();
    assert!(post1.contains("verdict=\"valid\"") && post1.contains("EXTERNAL_VERIFIED_BODY_444"));
    assert_eq!(
        run_hook("claude", "PostToolUse", &data, &fetch_post, &[])?,
        json!({})
    );
    Ok(())
}

#[test]
fn test_13_keep_pre_validation_secret_scan_and_replace_wrong() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/keep", Some("https://example.test/org/kp.git"))?;
    write_file(&repo.join("src/clean.rs"), "pub fn clean_anchor() {}\n")?;
    let _ = init_repo(&repo, &data)?;

    // Secret inside a non-matching quote MUST be rejected before quote validation without echoing.
    let raw_secret = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6";
    let bad_quote = format!("not in file {raw_secret}");
    let q_out = keep_code_note(
        &repo,
        &data,
        &KeepSpec {
            id: Some("quote-sec"),
            label: "why",
            pin: "file=src/clean.rs",
            src: "src/clean.rs",
            quote: &bad_quote,
            body: "Clean body text.",
        },
        &[],
    )?;
    assert_eq!(q_out.status.code(), Some(2));
    let q_err = String::from_utf8_lossy(&q_out.stderr);
    assert!(
        q_err.contains("secret detected") && q_err.contains("github_token"),
        "expected secret rejection before quote validation, got: {q_err}"
    );
    assert!(!q_err.contains(raw_secret));
    assert!(!q_err.contains("quote not found"));

    // Secret inside an invalid --id must also be blocked without echoing.
    let id_out = keep_code_note(
        &repo,
        &data,
        &KeepSpec {
            id: Some(raw_secret),
            label: "why",
            pin: "file=src/clean.rs",
            src: "src/clean.rs",
            quote: "pub fn clean_anchor() {}",
            body: "Clean body text.",
        },
        &[],
    )?;
    assert_eq!(id_out.status.code(), Some(2));
    let id_err = String::from_utf8_lossy(&id_out.stderr);
    assert!(id_err.contains("secret detected") && !id_err.contains(raw_secret));

    // Protect Status::Wrong on keep unless --replace-wrong is passed; still block Withdrawn.
    let orig_spec = KeepSpec {
        id: Some("rw-note"),
        label: "why",
        pin: "file=src/clean.rs",
        src: "src/clean.rs",
        quote: "pub fn clean_anchor() {}",
        body: "OLD_BODY_MARKER",
    };
    assert!(keep_code_note(&repo, &data, &orig_spec, &[])?
        .status
        .success());
    run_mark_cmd("wrong", "rw-note", "incorrect assumption", &repo, &data)?;

    let updated_spec = KeepSpec {
        body: "REPLACED_BODY_MARKER_789",
        ..orig_spec
    };
    let blocked = keep_code_note(&repo, &data, &updated_spec, &[])?;
    assert_eq!(blocked.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("--replace-wrong"));

    let replaced = keep_code_note(&repo, &data, &updated_spec, &["--replace-wrong"])?;
    assert!(
        replaced.status.success(),
        "replace-wrong failed: {}",
        String::from_utf8_lossy(&replaced.stderr)
    );
    let show_out = run_cli(
        &[
            "show",
            "rw-note",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
            "--today",
            TODAY,
        ],
        b"",
        None,
        &[],
    )?;
    assert!(show_out.status.success());
    let shown = String::from_utf8(show_out.stdout)?;
    assert!(shown.contains("verdict=\"valid\"") && shown.contains("REPLACED_BODY_MARKER_789"));

    run_mark_cmd("withdraw", "rw-note", "retired", &repo, &data)?;
    let revive = keep_code_note(&repo, &data, &updated_spec, &["--replace-wrong"])?;
    assert_eq!(revive.status.code(), Some(2));
    Ok(())
}

#[test]
fn test_14_codex_blind_review_and_generic_target_labels() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/cdx", Some("https://example.test/org/cdx.git"))?;
    write_file(&repo.join("src/secret_name.rs"), "pub fn run() {}\n")?;
    let _ = init_repo(&repo, &data)?;

    let file_spec = KeepSpec {
        id: Some("cdx-file"),
        label: "why",
        pin: "file=src/secret_name.rs",
        src: "src/secret_name.rs",
        quote: "pub fn run() {}",
        body: "CODEX_HIDDEN_BODY_1",
    };
    assert!(keep_code_note(&repo, &data, &file_spec, &[])?
        .status
        .success());

    let doc_url = "https://docs.example.test/private-slug";
    keep_external_note(&repo, &data, "cdx-web", doc_url, "WEB_Q", "CODEX_WEB_BODY")?;
    let repo_s = path_str(&repo)?.to_owned();
    let read_ev = |event: &str, sid: &str| {
        json!({
            "hook_event_name": event, "session_id": sid,
            "cwd": repo_s, "tool_name": "Read",
            "tool_input": { "file_path": "src/secret_name.rs" }
        })
    };

    assert_eq!(
        run_hook(
            "codex",
            "PreToolUse",
            &data,
            &read_ev("PreToolUse", "s-cdx-1"),
            &[]
        )?,
        json!({})
    );
    let normal = claude_ctx(&run_hook(
        "codex",
        "PostToolUse",
        &data,
        &read_ev("PostToolUse", "s-cdx-1"),
        &[],
    )?)?
    .to_owned();
    let quoted_data = passdown::hooks::format_data_dir_arg(&data)?;
    assert!(normal.contains("for this file."));
    assert!(normal.contains(&format!("passdown show cdx-file --data-dir {quoted_data}`")));
    assert!(!normal.contains("src/secret_name.rs"));

    let blind_raw = run_hook(
        "codex",
        "PostToolUse",
        &data,
        &read_ev("PostToolUse", "s-cdx-2"),
        &["--blind-review"],
    )?;
    let blind = claude_ctx(&blind_raw)?;
    assert!(blind.contains(&format!(
        "passdown show cdx-file --blind-review --data-dir {quoted_data}`"
    )));
    assert!(blind.contains("for this file."));

    let reviewer_ev = json!({
        "hook_event_name": "PostToolUse", "session_id": "s-cdx-3",
        "agent_type": "code-reviewer", "cwd": path_str(&repo)?,
        "tool_name": "Read", "tool_input": { "file_path": "src/secret_name.rs" }
    });
    let rev_raw = run_hook("codex", "PostToolUse", &data, &reviewer_ev, &[])?;
    assert!(claude_ctx(&rev_raw)?.contains(&format!(
        "passdown show cdx-file --blind-review --data-dir {quoted_data}`"
    )));

    let web_ev = json!({
        "hook_event_name": "PostToolUse", "session_id": "s-cdx-4",
        "cwd": path_str(&repo)?, "tool_name": "WebFetch",
        "tool_input": { "url": doc_url }
    });
    let web = claude_ctx(&run_hook("codex", "PostToolUse", &data, &web_ev, &[])?)?.to_owned();
    assert!(web.contains("for this web page.") && !web.contains("private-slug"));

    let folder_spec = KeepSpec {
        id: Some("cdx-folder"),
        label: "why",
        pin: "folder=src",
        src: "src/secret_name.rs",
        quote: "pub fn run() {}",
        body: "CODEX_FOLDER_BODY",
    };
    assert!(keep_code_note(&repo, &data, &folder_spec, &[])?
        .status
        .success());
    let mixed = claude_ctx(&run_hook(
        "codex",
        "PostToolUse",
        &data,
        &read_ev("PostToolUse", "s-cdx-5"),
        &[],
    )?)?
    .to_owned();
    assert!(mixed.contains("for this target."));
    Ok(())
}

#[test]
fn test_15_agy_large_output_pointer_and_missing_step_output() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/agy", Some("https://example.test/org/agy.git"))?;
    let _ = init_repo(&repo, &data)?;

    let doc_url = "https://docs.example.test/large";
    assert!(run_cli(
        &[
            "keep",
            "--id",
            "agy-large-ext",
            "--label",
            "why",
            "--pin",
            &format!("web_page={doc_url}"),
            "--source",
            &format!("external:{doc_url}"),
            "--quote",
            "LARGE_OUTPUT_QUOTE_88",
            "--body",
            "AGY_LARGE_VERIFIED_BODY_999",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
            "--today",
            TODAY,
        ],
        b"",
        None,
        &[],
    )?
    .status
    .success());

    let art_dir = tmp.path().join("agy-art");
    write_file(
        &art_dir.join(".system_generated/steps/7/output.txt"),
        "HUGE_FULL_STEP_CONTENT_DO_NOT_DUPLICATE\nLARGE_OUTPUT_QUOTE_88\n",
    )?;
    let pointer_str =
        "The output was large and was saved to: /tmp/step-7/output.txt (use view_file)";

    // Large output pointer verifies quote from output.txt while keeping overwriteResult based on pointer.
    let large_ev = json!({
        "hookEventName": "PostToolUse", "conversationId": "c-lg", "rootConversationId": "c-lg",
        "workspacePaths": [path_str(&repo)?],
        "artifactDirectoryPath": path_str(&art_dir)?, "stepIdx": 7,
        "toolCall": { "name": "read_url_content", "args": { "Url": doc_url } },
        "result": pointer_str
    });
    let lg_res = run_hook("agy", "PostToolUse", &data, &large_ev, &[])?;
    let lg_out = agy_overwrite(&lg_res)?;
    assert!(lg_out.starts_with(pointer_str));
    assert!(lg_out.contains("verdict=\"valid\"") && lg_out.contains("AGY_LARGE_VERIFIED_BODY_999"));
    assert!(!lg_out.contains("HUGE_FULL_STEP_CONTENT_DO_NOT_DUPLICATE"));

    // Missing output.txt returns {} and does NOT mark the note as shown.
    let missing_ev = json!({
        "hookEventName": "PostToolUse", "conversationId": "c-miss", "rootConversationId": "c-miss",
        "workspacePaths": [path_str(&repo)?],
        "artifactDirectoryPath": path_str(&art_dir)?, "stepIdx": 999,
        "toolCall": { "name": "read_url_content", "args": { "Url": doc_url } },
        "result": pointer_str
    });
    assert_eq!(
        run_hook("agy", "PostToolUse", &data, &missing_ev, &[])?,
        json!({})
    );

    let follow_ev = json!({
        "hookEventName": "PostToolUse", "conversationId": "c-miss", "rootConversationId": "c-miss",
        "workspacePaths": [path_str(&repo)?],
        "artifactDirectoryPath": path_str(&art_dir)?, "stepIdx": 7,
        "toolCall": { "name": "read_url_content", "args": { "Url": doc_url } },
        "result": pointer_str
    });
    let follow_res = run_hook("agy", "PostToolUse", &data, &follow_ev, &[])?;
    assert!(agy_overwrite(&follow_res)?.contains("AGY_LARGE_VERIFIED_BODY_999"));
    Ok(())
}

fn claude_read_payload(
    repo: &Path,
    session_id: &str,
    file_path: &str,
) -> Result<Value, Box<dyn Error>> {
    Ok(json!({
        "hook_event_name": "PreToolUse", "session_id": session_id,
        "cwd": path_str(repo)?, "tool_name": "Read",
        "tool_input": { "file_path": file_path }
    }))
}

fn assert_claude_not_held(
    data: &Path,
    repo: &Path,
    session_id: &str,
    file_path: &str,
    extra: &[&str],
) -> Result<(), Box<dyn Error>> {
    let payload = claude_read_payload(repo, session_id, file_path)?;
    let res = run_hook("claude", "PreToolUse", data, &payload, extra)?;
    assert_ne!(
        res["hookSpecificOutput"]["permissionDecision"],
        json!("deny"),
        "unexpected hold for {file_path} ({session_id})"
    );
    Ok(())
}

#[test]
fn test_16_hold_once_skips_invalid_maps_and_folder_map_repeats() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/hm", Some("https://example.test/org/hm.git"))?;

    write_file(&repo.join("src/pkg/a.rs"), &make_large_source("ANCHOR_A"))?;
    write_file(&repo.join("src/pkg/b.rs"), &make_large_source("ANCHOR_B"))?;
    write_file(&repo.join("src/exp.rs"), &make_large_source("ANCHOR_EXP"))?;
    let _ = init_repo(&repo, &data)?;

    assert!(keep_code_note(
        &repo,
        &data,
        &KeepSpec {
            id: Some("map-folder"),
            label: "map",
            pin: "folder=src/pkg",
            src: "src/pkg/a.rs",
            quote: "ANCHOR_A",
            body: "FOLDER_MAP_BODY_111",
        },
        &[],
    )?
    .status
    .success());

    // Blind review must NOT hold a valid map note.
    assert_claude_not_held(
        &data,
        &repo,
        "s-blind-map",
        "src/pkg/a.rs",
        &["--blind-review"],
    )?;

    // Folder map holds once on a.rs, then does NOT hold b.rs in the same session.
    let hold_a = run_hook(
        "claude",
        "PreToolUse",
        &data,
        &claude_read_payload(&repo, "s-folder", "src/pkg/a.rs")?,
        &[],
    )?;
    assert_eq!(
        hold_a["hookSpecificOutput"]["permissionDecision"],
        json!("deny")
    );
    assert_claude_not_held(&data, &repo, "s-folder", "src/pkg/b.rs", &[])?;

    // Expired map note must NOT hold.
    assert!(keep_code_note(
        &repo,
        &data,
        &KeepSpec {
            id: Some("map-expired"),
            label: "map",
            pin: "file=src/exp.rs",
            src: "src/exp.rs",
            quote: "ANCHOR_EXP",
            body: "EXPIRED_MAP_BODY",
        },
        &["--expires", "2026-12-01"],
    )?
    .status
    .success());
    assert_claude_not_held(&data, &repo, "s-exp", "src/exp.rs", &[])?;

    // Wrong map note must NOT hold.
    run_mark_cmd("wrong", "map-folder", "outdated", &repo, &data)?;
    assert_claude_not_held(&data, &repo, "s-wrong-map", "src/pkg/a.rs", &[])?;

    // Stale map note (quoted line removed) must NOT hold.
    assert!(keep_code_note(
        &repo,
        &data,
        &KeepSpec {
            id: Some("map-stale"),
            label: "map",
            pin: "file=src/pkg/b.rs",
            src: "src/pkg/b.rs",
            quote: "ANCHOR_B",
            body: "STALE_MAP_BODY",
        },
        &[],
    )?
    .status
    .success());
    write_file(&repo.join("src/pkg/b.rs"), &make_large_source("CHANGED_B"))?;
    assert_claude_not_held(&data, &repo, "s-stale-map", "src/pkg/b.rs", &[])?;
    Ok(())
}

#[test]
fn test_17_status_log_rotation_corrupt_lines_and_four_note_cap() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/st", Some("https://example.test/org/st.git"))?;
    write_file(&repo.join("src/four.rs"), "pub fn four() {}\n")?;
    let _ = init_repo(&repo, &data)?;

    for idx in 1..=4 {
        let id = format!("cap-{idx}");
        let body = format!("FOUR_CAP_MARKER_{idx}");
        let spec = KeepSpec {
            id: Some(&id),
            label: "why",
            pin: "file=src/four.rs",
            src: "src/four.rs",
            quote: "pub fn four() {}",
            body: &body,
        };
        assert!(keep_code_note(&repo, &data, &spec, &[])?.status.success());
    }

    // 4 active notes on one target: call 1 shows first 3, call 2 delivers the 4th, call 3 silent.
    let read_four = json!({
        "hook_event_name": "PreToolUse", "session_id": "s-cap",
        "cwd": path_str(&repo)?, "tool_name": "Read",
        "tool_input": { "file_path": "src/four.rs" }
    });
    let c1 = claude_ctx(&run_hook("claude", "PreToolUse", &data, &read_four, &[])?)?.to_owned();
    assert!(
        c1.contains("FOUR_CAP_MARKER_1")
            && c1.contains("FOUR_CAP_MARKER_2")
            && c1.contains("FOUR_CAP_MARKER_3")
            && !c1.contains("FOUR_CAP_MARKER_4")
    );
    let c2 = claude_ctx(&run_hook("claude", "PreToolUse", &data, &read_four, &[])?)?.to_owned();
    assert!(c2.contains("FOUR_CAP_MARKER_4") && !c2.contains("FOUR_CAP_MARKER_1"));
    assert_eq!(
        run_hook("claude", "PreToolUse", &data, &read_four, &[])?,
        json!({})
    );

    // Rotate out saved events with 205 hook_seen lines + 1 corrupt line.
    let proj_dir = find_single_project_dir(&data)?;
    let mut rotated = String::new();
    for i in 0..205 {
        let line = json!({
            "timestamp_unix": 1_700_000_000_u64 + i,
            "kind": "hook_seen",
            "agent": "claude",
            "event": "PreToolUse",
            "detail": "hook claude PreToolUse"
        });
        let _ = writeln!(rotated, "{line}");
    }
    rotated.push_str("{not-valid-jsonl\n");
    write_file(&proj_dir.join("state/events.jsonl"), &rotated)?;

    let st_json = run_status_json(&repo, &data)?;
    assert_eq!(st_json["notes"]["active"], json!(4));
    assert_eq!(st_json["events"]["saved"], json!(0));
    assert_eq!(st_json["events"]["recent_hook_without_save"], json!(false));
    assert_eq!(st_json["events"]["corrupt_lines"], json!(1));
    let warnings = st_json["warnings"]
        .as_array()
        .ok_or("missing warnings array")?;
    assert!(!warnings.iter().any(|w| w
        .as_str()
        .is_some_and(|s| s.contains("no notes have been saved"))));
    assert!(warnings
        .iter()
        .any(|w| w.as_str().is_some_and(|s| s.contains("corrupt line"))));

    let st_plain = run_cli(
        &[
            "status",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
        ],
        b"",
        None,
        &[],
    )?;
    assert!(st_plain.status.success());
    let plain_text = String::from_utf8(st_plain.stdout)?;
    assert!(plain_text.contains("Corrupt event log lines: 1"));
    assert!(!plain_text.contains("no notes have been saved"));
    Ok(())
}

#[test]
fn test_18_show_prefers_store_over_bare_cwd_file() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/show", Some("https://example.test/org/sh.git"))?;
    write_file(&repo.join("README.md"), "# Root readme\nROOT_ANCHOR\n")?;
    let _ = init_repo(&repo, &data)?;

    assert!(keep_code_note(
        &repo,
        &data,
        &KeepSpec {
            id: Some("bare-note"),
            label: "why",
            pin: "file=README.md",
            src: "README.md",
            quote: "ROOT_ANCHOR",
            body: "FROM_PROJECT_STORE_111",
        },
        &[],
    )?
    .status
    .success());

    let proj_dir = find_single_project_dir(&data)?;
    let store_copy = fs::read_to_string(proj_dir.join("notes/bare-note.md"))?;
    write_file(
        &repo.join("bare-note"),
        &store_copy.replace("FROM_PROJECT_STORE_111", "FROM_LOCAL_CWD_FILE_222"),
    )?;

    let show_bare = run_cli(
        &[
            "show",
            "bare-note",
            "--data-dir",
            path_str(&data)?,
            "--today",
            TODAY,
        ],
        b"",
        Some(&repo),
        &[],
    )?;
    assert!(show_bare.status.success());
    let bare_out = String::from_utf8(show_bare.stdout)?;
    assert!(bare_out.contains("FROM_PROJECT_STORE_111") && !bare_out.contains("FROM_LOCAL_CWD"));

    let show_rel = run_cli(
        &[
            "show",
            "./bare-note",
            "--data-dir",
            path_str(&data)?,
            "--today",
            TODAY,
        ],
        b"",
        Some(&repo),
        &[],
    )?;
    assert!(show_rel.status.success());
    let rel_out = String::from_utf8(show_rel.stdout)?;
    assert!(rel_out.contains("FROM_LOCAL_CWD_FILE_222") && !rel_out.contains("FROM_PROJECT_STORE"));
    Ok(())
}

#[test]
fn test_19_wrong_and_withdraw_reason_secret_and_pii_scan() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/rsn", Some("https://example.test/org/rsn.git"))?;
    write_file(&repo.join("README.md"), "# Root readme\nROOT_ANCHOR\n")?;
    let _ = init_repo(&repo, &data)?;

    assert!(keep_code_note(
        &repo,
        &data,
        &KeepSpec {
            id: Some("reason-note"),
            label: "why",
            pin: "file=README.md",
            src: "README.md",
            quote: "ROOT_ANCHOR",
            body: "REASON_TEST_BODY",
        },
        &[],
    )?
    .status
    .success());

    let gh_secret = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6";
    let wrong_sec = run_cli(
        &[
            "wrong",
            "reason-note",
            "--reason",
            &format!("token {gh_secret}"),
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
        ],
        b"",
        None,
        &[],
    )?;
    assert_eq!(wrong_sec.status.code(), Some(2));
    let sec_err = String::from_utf8_lossy(&wrong_sec.stderr);
    assert!(sec_err.contains("github_token") && !sec_err.contains(gh_secret));

    let email = "owner@example.org";
    for cmd in ["wrong", "withdraw"] {
        let pii_block = run_cli(
            &[
                cmd,
                "reason-note",
                "--reason",
                &format!("ask {email}"),
                "--repo",
                path_str(&repo)?,
                "--data-dir",
                path_str(&data)?,
            ],
            b"",
            None,
            &[],
        )?;
        assert_eq!(pii_block.status.code(), Some(2));
        let err = String::from_utf8_lossy(&pii_block.stderr);
        assert!(err.contains("--allow-personal") && !err.contains(email));

        let pii_ok = run_cli(
            &[
                cmd,
                "reason-note",
                "--reason",
                &format!("ask {email}"),
                "--allow-personal",
                "--repo",
                path_str(&repo)?,
                "--data-dir",
                path_str(&data)?,
            ],
            b"",
            None,
            &[],
        )?;
        assert!(pii_ok.status.success());
    }
    Ok(())
}

#[test]
fn test_20_subdir_cwd_missing_session_and_lock_fail_open() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/sub", Some("https://example.test/org/sub.git"))?;

    write_file(&repo.join("README.md"), "# Root readme\nROOT_ANCHOR\n")?;
    write_file(
        &repo.join("packages/a/README.md"),
        "# Package A\nPKG_A_ANCHOR\n",
    )?;
    write_file(
        &repo.join("src/nosess.rs"),
        &make_large_source("NOSESS_MAP"),
    )?;
    let _ = init_repo(&repo, &data)?;

    for spec in [
        KeepSpec {
            id: Some("root-readme"),
            label: "why",
            pin: "file=README.md",
            src: "README.md",
            quote: "ROOT_ANCHOR",
            body: "ROOT_README_MARKER",
        },
        KeepSpec {
            id: Some("pkg-a-readme"),
            label: "why",
            pin: "file=packages/a/README.md",
            src: "packages/a/README.md",
            quote: "PKG_A_ANCHOR",
            body: "PKG_A_README_MARKER",
        },
        KeepSpec {
            id: Some("map-nosess"),
            label: "map",
            pin: "file=src/nosess.rs",
            src: "src/nosess.rs",
            quote: "NOSESS_MAP",
            body: "NOSESS_MAP_MARKER_333",
        },
    ] {
        assert!(keep_code_note(&repo, &data, &spec, &[])?.status.success());
    }

    // Relative path with cwd pointing to packages/a matches packages/a/README.md, not root.
    let pkg_a_dir = repo.join("packages/a");
    let sub_ev = json!({
        "hook_event_name": "PreToolUse", "session_id": "s-sub",
        "cwd": path_str(&pkg_a_dir)?, "tool_name": "Read",
        "tool_input": { "file_path": "README.md" }
    });
    let sub_ctx = claude_ctx(&run_hook("claude", "PreToolUse", &data, &sub_ev, &[])?)?.to_owned();
    assert!(sub_ctx.contains("PKG_A_README_MARKER") && !sub_ctx.contains("ROOT_README_MARKER"));

    // Missing session_id skips dedup and hold-once (still delivers notes, never holds).
    let no_sess_ev = json!({
        "hook_event_name": "PreToolUse",
        "cwd": path_str(&repo)?, "tool_name": "Read",
        "tool_input": { "file_path": "src/nosess.rs" }
    });
    for _ in 0..2 {
        let res = run_hook("claude", "PreToolUse", &data, &no_sess_ev, &[])?;
        assert_ne!(
            res["hookSpecificOutput"]["permissionDecision"],
            json!("deny")
        );
        assert!(claude_ctx(&res)?.contains("NOSESS_MAP_MARKER_333"));
    }

    // Active OS project lock causes hook to fail open cleanly (exit 0, "{}") and warn on stderr.
    let proj_dir = find_single_project_dir(&data)?;
    let _held_lock = passdown::store::ProjectLock::acquire(
        &proj_dir.join("state"),
        std::time::Duration::from_millis(200),
    )?;
    let locked_ev = claude_read_payload(&repo, "s-locked", "src/nosess.rs")?;
    let locked_out = run_cli(
        &[
            "hook",
            "claude",
            "PreToolUse",
            "--data-dir",
            path_str(&data)?,
        ],
        locked_ev.to_string().as_bytes(),
        None,
        &[],
    )?;
    assert!(locked_out.status.success());
    assert_eq!(String::from_utf8(locked_out.stdout)?.trim(), "{}");
    assert!(String::from_utf8_lossy(&locked_out.stderr).contains("lock failed open"));
    Ok(())
}

#[test]
fn test_21_malformed_pin_and_source_do_not_echo_secrets() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/pin", Some("https://example.test/org/pin.git"))?;
    write_file(&repo.join("src/a.rs"), "pub fn a() {}\n")?;
    let _ = init_repo(&repo, &data)?;
    let spec = KeepSpec {
        id: Some("marker-note"),
        label: "why",
        pin: "file=src/a.rs",
        src: "src/a.rs",
        quote: "pub fn a() {}",
        body: "MARKER_ARGS_OK_77",
    };
    assert!(keep_code_note(&repo, &data, &spec, &[])?.status.success());

    // Trailing `# passdown-hook:claude` marker args are ignored on non-POSIX hosts.
    let marker_ev = claude_read_payload(&repo, "s-marker-args", "src/a.rs")?;
    let marker_out = run_cli(
        &[
            "hook",
            "claude",
            "PreToolUse",
            "--data-dir",
            path_str(&data)?,
            "#",
            "passdown-hook:claude",
        ],
        marker_ev.to_string().as_bytes(),
        None,
        &[],
    )?;
    assert!(marker_out.status.success());
    let marker_json: Value = serde_json::from_slice(&marker_out.stdout)?;
    assert!(claude_ctx(&marker_json)?.contains("MARKER_ARGS_OK_77"));

    // Malformed --pin and --source values must not echo raw secrets to stderr.
    let raw_secret = format!("{}{}", "ghp_", "99887766554433221100aa");
    let bad_pin = run_cli(
        &[
            "keep",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
            "--label",
            "why",
            "--pin",
            &raw_secret,
            "--source",
            "code:src/a.rs",
            "--quote",
            "pub fn a() {}",
            "--body",
            "Body.",
        ],
        b"",
        None,
        &[],
    )?;
    assert_eq!(bad_pin.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&bad_pin.stderr).contains(&raw_secret));

    let bad_src = run_cli(
        &[
            "keep",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
            "--label",
            "why",
            "--pin",
            "file=src/a.rs",
            "--source",
            &raw_secret,
            "--quote",
            "pub fn a() {}",
            "--body",
            "Body.",
        ],
        b"",
        None,
        &[],
    )?;
    assert_eq!(bad_src.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&bad_src.stderr).contains(&raw_secret));
    Ok(())
}

#[test]
fn test_22_multi_local_section_quote_index_and_corrupt_delivery_status(
) -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/sec", None)?;
    write_file(
        &repo.join("docs/a.md"),
        "# Keep\nalpha line\n\n# Other\nbeta line\n",
    )?;
    write_file(&repo.join("docs/b.md"), "# Keep\ngamma line\n")?;

    let init_first = init_repo(&repo, &data)?;
    assert!(init_first.contains("Initialized Passdown for project "));

    // Add a remote and re-run init: CLI notices and prints that it reused the legacy project.
    write_file(
        &repo.join(".git/config"),
        "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = https://example.test/org/sec.git\n",
    )?;
    let init_reused = init_repo(&repo, &data)?;
    assert!(
        init_reused.contains("Reused existing legacy Passdown project "),
        "unexpected init output: {init_reused}"
    );

    // Multi-local `--section` remaps QuoteNotFound back to the user's original `--quote` index.
    let bad_sec = run_cli(
        &[
            "keep",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
            "--label",
            "why",
            "--pin",
            "file=docs/a.md",
            "--source",
            "code:docs/a.md",
            "--source",
            "code:docs/b.md",
            "--section",
            "Keep",
            "--quote",
            "gamma line",
            "--quote",
            "beta line",
            "--body",
            "Quote 2 is outside section Keep.",
        ],
        b"",
        None,
        &[],
    )?;
    assert_eq!(bad_sec.status.code(), Some(2));
    let bad_sec_err = String::from_utf8_lossy(&bad_sec.stderr);
    assert!(
        bad_sec_err.contains("quote #2"),
        "expected quote #2 in stderr, got: {bad_sec_err}"
    );

    // Corrupt deliveries.json warning appears in status and tells user how to dismiss it.
    let state_dir = find_single_project_dir(&data)?.join("state");
    write_file(&state_dir.join("deliveries.json"), "{corrupt")?;
    let hook_ev = claude_read_payload(&repo, "s-corrupt-status", "docs/a.md")?;
    let _ = run_hook("claude", "PreToolUse", &data, &hook_ev, &[])?;
    assert!(state_dir.join("deliveries.json.corrupt").is_file());

    let status_json_out = run_cli(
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
        None,
        &[],
    )?;
    assert!(status_json_out.status.success());
    let status_val: Value = serde_json::from_slice(&status_json_out.stdout)?;
    let warnings_text = status_val["warnings"].to_string();
    assert!(
        warnings_text.contains("deliveries.json.corrupt") && warnings_text.contains("Delete"),
        "unexpected warnings: {warnings_text}"
    );

    let status_plain_out = run_cli(
        &[
            "status",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
        ],
        b"",
        None,
        &[],
    )?;
    assert!(status_plain_out.status.success());
    let plain_text = String::from_utf8(status_plain_out.stdout)?;
    assert!(
        plain_text.contains("deliveries.json.corrupt") && plain_text.contains("Delete"),
        "unexpected plain status: {plain_text}"
    );
    Ok(())
}

#[test]
fn test_23_delivery_state_io_error_fails_open_without_renaming() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/io", Some("https://example.test/org/io.git"))?;
    write_file(&repo.join("src/a.rs"), "pub fn a() {}\n")?;
    let _ = init_repo(&repo, &data)?;
    let spec = KeepSpec {
        id: Some("io-note"),
        label: "why",
        pin: "file=src/a.rs",
        src: "src/a.rs",
        quote: "pub fn a() {}",
        body: "IO_ERROR_BODY",
    };
    assert!(keep_code_note(&repo, &data, &spec, &[])?.status.success());

    let state_dir = find_single_project_dir(&data)?.join("state");
    let deliveries_path = state_dir.join("deliveries.json");
    if deliveries_path.exists() {
        fs::remove_file(&deliveries_path)?;
    }
    fs::create_dir_all(&deliveries_path)?;

    let hook_ev = claude_read_payload(&repo, "s-io", "src/a.rs")?;
    let out = run_cli(
        &[
            "hook",
            "claude",
            "PreToolUse",
            "--data-dir",
            path_str(&data)?,
        ],
        hook_ev.to_string().as_bytes(),
        None,
        &[],
    )?;
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout)?.trim(), "{}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("failed to read delivery state"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(deliveries_path.is_dir());
    assert!(!state_dir.join("deliveries.json.corrupt").exists());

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
        None,
        &[],
    )?;
    assert!(status_out.status.success());
    let status_val: Value = serde_json::from_slice(&status_out.stdout)?;
    assert!(status_val["events"]["error"].as_u64().unwrap_or(0) >= 1);
    assert!(!status_val["warnings"]
        .to_string()
        .contains("deliveries.json.corrupt"));
    Ok(())
}

#[test]
fn test_24_codex_pre_silent_and_post_webrun_apply_patch() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(
        &repo,
        "feat/codex-post",
        Some("https://example.test/org/cdx.git"),
    )?;
    write_file(&repo.join("src/app.rs"), "pub fn serve() {}\n")?;
    write_file(
        &repo.join("src/limits.rs"),
        "pub const MAX_CONN: usize = 10;\n",
    )?;
    let _ = init_repo(&repo, &data)?;

    let app_spec = KeepSpec {
        id: Some("cdx-app"),
        label: "why",
        pin: "file=src/app.rs",
        src: "src/app.rs",
        quote: "pub fn serve() {}",
        body: "RAW_APP_BODY_MUST_NOT_APPEAR",
    };
    let limits_spec = KeepSpec {
        id: Some("cdx-limits"),
        label: "dont",
        pin: "file=src/limits.rs",
        src: "src/limits.rs",
        quote: "pub const MAX_CONN: usize = 10;",
        body: "RAW_LIMITS_BODY_MUST_NOT_APPEAR",
    };
    assert!(keep_code_note(&repo, &data, &app_spec, &[])?
        .status
        .success());
    assert!(keep_code_note(&repo, &data, &limits_spec, &[])?
        .status
        .success());

    let doc_url = "https://docs.example.test/wal-guide";
    keep_external_note(
        &repo,
        &data,
        "cdx-web",
        doc_url,
        "QUOTED_EXTERNAL_LINE_77",
        "RAW_WEB_BODY_MUST_NOT_APPEAR",
    )?;

    let cwd = path_str(&repo)?;
    assert_codex_pre_silent_post_pointer(
        &data,
        cwd,
        &CodexHookCase {
            session_id: "s-bash",
            tool_name: "Bash",
            tool_input: &json!({ "command": "cat src/app.rs" }),
            tool_response: json!("pub fn serve() {}\n"),
            expected_id: "cdx-app",
            forbidden_body: "RAW_APP_BODY",
        },
    )?;
    let patch = "*** Begin Patch\n*** Update File: src/limits.rs\n@@\n-pub const MAX_CONN: usize = 10;\n+pub const MAX_CONN: usize = 20;\n*** End Patch\n";
    assert_codex_pre_silent_post_pointer(
        &data,
        cwd,
        &CodexHookCase {
            session_id: "s-patch",
            tool_name: "apply_patch",
            tool_input: &json!({ "command": patch }),
            tool_response: json!("Success. Updated src/limits.rs"),
            expected_id: "cdx-limits",
            forbidden_body: "RAW_LIMITS_BODY",
        },
    )?;
    verify_codex_webrun_verdicts(&data, cwd, doc_url)
}

struct CodexHookCase<'a> {
    session_id: &'a str,
    tool_name: &'a str,
    tool_input: &'a Value,
    tool_response: Value,
    expected_id: &'a str,
    forbidden_body: &'a str,
}

fn assert_codex_pre_silent_post_pointer(
    data: &Path,
    cwd: &str,
    case: &CodexHookCase<'_>,
) -> Result<(), Box<dyn Error>> {
    let pre = json!({
        "hook_event_name": "PreToolUse", "session_id": case.session_id,
        "cwd": cwd, "tool_name": case.tool_name, "tool_input": case.tool_input
    });
    assert_eq!(run_hook("codex", "PreToolUse", data, &pre, &[])?, json!({}));
    let mut post = pre;
    post["hook_event_name"] = json!("PostToolUse");
    post["tool_response"] = case.tool_response.clone();
    let ctx = claude_ctx(&run_hook("codex", "PostToolUse", data, &post, &[])?)?.to_owned();
    assert!(ctx.contains(&format!("passdown show {}", case.expected_id)));
    assert!(!ctx.contains(case.forbidden_body));
    Ok(())
}

fn verify_codex_webrun_verdicts(
    data: &Path,
    cwd: &str,
    doc_url: &str,
) -> Result<(), Box<dyn Error>> {
    let open_ev = json!({
        "hook_event_name": "PostToolUse", "session_id": "s-web-open",
        "cwd": cwd, "tool_name": "webrun",
        "tool_input": { "open": [{ "ref_id": doc_url }], "response_length": "short" },
        "tool_response": [{ "type": "input_text", "text": "Header\nQUOTED_EXTERNAL_LINE_77\nFooter" }]
    });
    let open_ctx = claude_ctx(&run_hook("codex", "PostToolUse", data, &open_ev, &[])?)?.to_owned();
    assert!(open_ctx.contains("passdown show cdx-web") && open_ctx.contains("for this web page."));
    assert!(!open_ctx.contains("RAW_WEB_BODY_MUST_NOT_APPEAR"));

    let search_ev = json!({
        "hook_event_name": "PostToolUse", "session_id": "s-web-search",
        "cwd": cwd, "tool_name": "webrun",
        "tool_input": { "search_query": [{ "q": "wal guide" }] },
        "tool_response": [{ "type": "input_text", "text": format!("Summary for {doc_url}: QUOTED_EXTERNAL_LINE_77") }]
    });
    let search_ctx =
        claude_ctx(&run_hook("codex", "PostToolUse", data, &search_ev, &[])?)?.to_owned();
    assert!(
        search_ctx.contains("passdown show cdx-web") && search_ctx.contains("for this web page.")
    );
    assert!(!search_ctx.contains("RAW_WEB_BODY_MUST_NOT_APPEAR"));

    let events_raw = fs::read_to_string(find_single_project_dir(data)?.join("state/events.jsonl"))?;
    let web_verdicts: Vec<Option<String>> = events_raw
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|e| e["note_id"].as_str() == Some("cdx-web") && e["kind"].as_str() == Some("shown"))
        .map(|e| e["detail"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(
        web_verdicts,
        vec![
            Some("verdict=valid delivery=pointers_only".to_owned()),
            Some("verdict=pointers_only delivery=pointers_only".to_owned()),
        ]
    );
    Ok(())
}

#[test]
fn test_25_codex_hold_once_denies_with_pointer_then_allows_repeat() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(
        &repo,
        "feat/codex-hold",
        Some("https://example.test/org/cdx-hold.git"),
    )?;
    let mut large = String::from("# Large guide\n");
    for idx in 1..=220 {
        writeln!(large, "Line {idx} of the large guide.")?;
    }
    write_file(&repo.join("docs/large.md"), &large)?;
    let _ = init_repo(&repo, &data)?;

    let map_spec = KeepSpec {
        id: Some("cdx-map"),
        label: "map",
        pin: "file=docs/large.md",
        src: "docs/large.md",
        quote: "Line 1 of the large guide.",
        body: "RAW_MAP_BODY_MUST_NOT_APPEAR",
    };
    assert!(keep_code_note(&repo, &data, &map_spec, &[])?
        .status
        .success());

    let pre = json!({
        "hook_event_name": "PreToolUse",
        "session_id": "s-cdx-hold",
        "cwd": path_str(&repo)?,
        "tool_name": "Read",
        "tool_input": { "file_path": "docs/large.md" }
    });
    let first = run_hook("codex", "PreToolUse", &data, &pre, &[])?;
    assert_eq!(first["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    assert_eq!(first["hookSpecificOutput"]["permissionDecision"], "deny");
    let reason = first["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .ok_or("missing permissionDecisionReason")?;
    assert!(
        reason.contains("passdown show cdx-map"),
        "unexpected reason: {reason}"
    );
    assert!(
        !reason.contains("to show the map above"),
        "codex hold-once must not refer to a missing map above: {reason}"
    );
    assert!(
        !reason.contains("RAW_MAP_BODY_MUST_NOT_APPEAR"),
        "raw map body leaked into Codex deny reason: {reason}"
    );

    let repeat = run_hook("codex", "PreToolUse", &data, &pre, &[])?;
    assert_eq!(repeat, json!({}));
    Ok(())
}

#[test]
fn test_26_codex_webrun_line_prefixes_match_multiline_quote_and_section_hash(
) -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(
        &repo,
        "feat/codex-webrun-lines",
        Some("https://example.test/org/cdx-lines.git"),
    )?;
    let _ = init_repo(&repo, &data)?;

    let doc_url = "https://docs.example.test/prefixed";
    let unprefixed = "Small. Fast. Reliable.\nChoose any three.\n\n  * Home";
    let prefixed = concat!(
        "Write-Ahead Logging (https://docs.example.test/prefixed)\n",
        "\u{e200}cite\u{e202}turn0view0\u{e201} [wordlim: 200] Crawled: today; Content type: text/html; Source: open({\"ref_id\":\"https://docs.example.test/prefixed\",\"lineno\":null}); Total lines: 4\n",
        "L0: Small. Fast. Reliable.\n",
        "L1: Choose any three.\n",
        "L2:\n",
        "L3:   * Home"
    );
    let quote = "Small. Fast. Reliable.\nChoose any three.\n\n  * Home";
    keep_external_note(
        &repo,
        &data,
        "cdx-web-lines",
        doc_url,
        quote,
        "RAW_PREFIXED_BODY_MUST_NOT_APPEAR",
    )?;

    let note_path = find_single_project_dir(&data)?
        .join("notes")
        .join("cdx-web-lines.md");
    let mut note = passdown::note::parse_note(&fs::read_to_string(&note_path)?)?;
    let page_hash = passdown::section::sha256_hex(unprefixed.as_bytes());
    let src = note
        .header
        .sources
        .first_mut()
        .ok_or("missing external source")?;
    src.file_sha256 = Some(page_hash.clone());
    src.section = Some(passdown::note::SectionRef {
        heading: None,
        sha256: page_hash,
    });
    fs::write(&note_path, passdown::note::serialize_note(&note)?)?;

    let post_ev = json!({
        "hook_event_name": "PostToolUse",
        "session_id": "s-web-lines",
        "cwd": path_str(&repo)?,
        "tool_name": "webrun",
        "tool_input": { "open": [{ "ref_id": doc_url }], "response_length": "short" },
        "tool_response": [{ "type": "input_text", "text": prefixed }]
    });
    let ctx = claude_ctx(&run_hook("codex", "PostToolUse", &data, &post_ev, &[])?)?.to_owned();
    assert!(ctx.contains("passdown show cdx-web-lines") && ctx.contains("for this web page."));
    assert!(!ctx.contains("RAW_PREFIXED_BODY_MUST_NOT_APPEAR"));

    let events_raw =
        fs::read_to_string(find_single_project_dir(&data)?.join("state/events.jsonl"))?;
    let verdicts: Vec<Option<String>> = events_raw
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|e| {
            e["note_id"].as_str() == Some("cdx-web-lines") && e["kind"].as_str() == Some("shown")
        })
        .map(|e| e["detail"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(
        verdicts,
        vec![Some("verdict=valid delivery=pointers_only".to_owned())]
    );
    Ok(())
}

#[test]
fn test_27_codex_pointer_delivery_records_pointers_only_not_full_body() -> Result<(), Box<dyn Error>>
{
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/codex-deliv", None)?;
    write_file(&repo.join("src/engine.rs"), "pub fn tick() -> u64 { 1 }\n")?;
    let _ = init_repo(&repo, &data)?;

    let spec = KeepSpec {
        id: Some("codex-deliv-note"),
        label: "why",
        pin: "file=src/engine.rs",
        src: "src/engine.rs",
        quote: "pub fn tick() -> u64 { 1 }",
        body: "CODEX_DELIV_SECRET_BODY_99",
    };
    assert!(keep_code_note(&repo, &data, &spec, &[])?.status.success());

    let cwd = path_str(&repo)?;
    let ev = json!({
        "hook_event_name": "PostToolUse",
        "session_id": "s-codex-deliv",
        "cwd": cwd,
        "tool_name": "Bash",
        "tool_input": { "command": "cat src/engine.rs" },
        "tool_response": "pub fn tick() -> u64 { 1 }\n"
    });
    let ctx = claude_ctx(&run_hook("codex", "PostToolUse", &data, &ev, &[])?)?.to_owned();
    assert!(ctx.contains("passdown show codex-deliv-note"));
    assert!(!ctx.contains("CODEX_DELIV_SECRET_BODY_99"));

    // Repeat match in the same Codex session stays deduplicated as PointersOnly.
    assert_eq!(
        run_hook("codex", "PostToolUse", &data, &ev, &[])?,
        json!({})
    );

    let proj_dir = find_single_project_dir(&data)?;
    let deliveries: Value =
        serde_json::from_str(&fs::read_to_string(proj_dir.join("state/deliveries.json"))?)?;
    let rec = &deliveries["sessions"]["s-codex-deliv::root"];
    let pointers = rec["pointers_shown_ids"]
        .as_array()
        .ok_or("missing pointers_shown_ids")?;
    let bodies = rec["body_shown_ids"]
        .as_array()
        .ok_or("missing body_shown_ids")?;
    assert!(pointers
        .iter()
        .any(|v| v.as_str() == Some("codex-deliv-note")));
    assert!(
        bodies.is_empty(),
        "Codex pointer-only hook must not record FullBody delivery: {rec}"
    );

    let show = || -> Result<String, Box<dyn Error>> {
        let out = run_cli_in(
            &repo,
            &[
                "show",
                "codex-deliv-note",
                "--data-dir",
                path_str(&data)?,
                "--today",
                TODAY,
            ],
        )?;
        assert!(out.status.success(), "{out:?}");
        Ok(String::from_utf8(out.stdout)?)
    };
    let current = show()?;
    assert!(current.contains("verdict=\"valid\"") && current.contains(spec.body));

    write_file(&repo.join(spec.src), "pub fn tick() -> u64 { 2 }\n")?;
    let stale = show()?;
    assert!(stale.contains("verdict=\"pointers_only\""));
    assert!(stale
        .lines()
        .any(|line| line.strip_prefix("- ") == Some(spec.src)));
    assert!(!stale.contains(spec.body));
    Ok(())
}

#[test]
fn test_28_map_not_read_roundtrip_render_secret_scan_and_withdraw() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/map-scope", None)?;
    write_file(&repo.join("docs/arch.md"), "# Core\nQueue bounded.\n")?;
    let _ = init_repo(&repo, &data)?;

    let spec = KeepSpec {
        id: Some("arch-map"),
        label: "map",
        pin: "file=docs/arch.md",
        src: "docs/arch.md",
        quote: "Queue bounded.",
        body: "Core queue rules live under # Core.",
    };
    let saved = keep_code_note(
        &repo,
        &data,
        &spec,
        &[
            "--not-read",
            "Appendix B (legacy retries)",
            "--not-read",
            "docs/ops.md",
        ],
    )?;
    assert!(
        saved.status.success(),
        "keep failed: {}",
        String::from_utf8_lossy(&saved.stderr)
    );

    for fmt in ["framed", "plain", "json"] {
        let out = run_cli(
            &[
                "show",
                "arch-map",
                "--repo",
                path_str(&repo)?,
                "--data-dir",
                path_str(&data)?,
                "--format",
                fmt,
            ],
            b"",
            None,
            &[],
        )?;
        assert!(out.status.success());
        let text = String::from_utf8(out.stdout)?;
        if fmt == "json" {
            let v: Value = serde_json::from_str(&text)?;
            assert_eq!(
                v["not_read"],
                json!(["Appendix B (legacy retries)", "docs/ops.md"])
            );
        } else {
            assert!(text.contains("Not read:\n- Appendix B (legacy retries)\n- docs/ops.md\n"));
        }
    }

    // Withdrawing clears not_read from the tombstone file.
    let wd = run_cli(
        &[
            "withdraw",
            "arch-map",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
        ],
        b"",
        None,
        &[],
    )?;
    assert!(wd.status.success());
    let raw_note = fs::read_to_string(find_single_project_dir(&data)?.join("notes/arch-map.md"))?;
    assert!(!raw_note.contains("not_read"));
    assert!(!raw_note.contains("Appendix B"));
    Ok(())
}

#[test]
fn test_29_map_not_read_rejects_non_map_and_secrets() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/map-sec", None)?;
    write_file(&repo.join("docs/arch.md"), "# Core\nQueue bounded.\n")?;
    let _ = init_repo(&repo, &data)?;

    // Non-map notes reject --not-read.
    let bad_label = keep_code_note(
        &repo,
        &data,
        &KeepSpec {
            id: Some("why-bad-notread"),
            label: "why",
            pin: "file=docs/arch.md",
            src: "docs/arch.md",
            quote: "Queue bounded.",
            body: "Reason.",
        },
        &["--not-read", "other.md"],
    )?;
    assert_eq!(bad_label.status.code(), Some(2));

    // Secrets in --not-read are blocked without echoing the secret.
    let raw_secret = format!("{}{}", "ghp_", "abcdef1234567890abcdef");
    let bad_secret = keep_code_note(
        &repo,
        &data,
        &KeepSpec {
            id: Some("map-secret-notread"),
            label: "map",
            pin: "file=docs/arch.md",
            src: "docs/arch.md",
            quote: "Queue bounded.",
            body: "Map.",
        },
        &["--not-read", &raw_secret],
    )?;
    assert_eq!(bad_secret.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&bad_secret.stderr).contains(&raw_secret));
    Ok(())
}

#[test]
fn test_30_codex_hold_once_dedups_folder_map_and_prior_pointer() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/codex-folder-hold", None)?;
    let mut big = String::from("// Large module\n");
    for idx in 1..=220 {
        writeln!(big, "pub const LINE_{idx}: usize = {idx};")?;
    }
    write_file(&repo.join("src/a.rs"), &big)?;
    write_file(&repo.join("src/b.rs"), &big)?;
    let _ = init_repo(&repo, &data)?;

    let spec = KeepSpec {
        id: Some("src-folder-map"),
        label: "map",
        pin: "folder=src",
        src: "src/a.rs",
        quote: "pub const LINE_1: usize = 1;",
        body: "RAW_FOLDER_MAP_BODY",
    };
    assert!(keep_code_note(&repo, &data, &spec, &[])?.status.success());

    // Sequence 1: Read src/a.rs holds once, then Read src/b.rs in same session is NOT held again.
    let read_ev = |session: &str, path: &str| {
        json!({
            "hook_event_name": "PreToolUse",
            "session_id": session,
            "cwd": repo.to_string_lossy(),
            "tool_name": "Read",
            "tool_input": { "file_path": path }
        })
    };
    let first = run_hook(
        "codex",
        "PreToolUse",
        &data,
        &read_ev("s-folder", "src/a.rs"),
        &[],
    )?;
    assert_eq!(first["hookSpecificOutput"]["permissionDecision"], "deny");
    let second = run_hook(
        "codex",
        "PreToolUse",
        &data,
        &read_ev("s-folder", "src/b.rs"),
        &[],
    )?;
    assert_eq!(second, json!({}));

    // Sequence 2: Prior pointer via PostToolUse Bash prevents hold-once deny on subsequent Read.
    let bash_ev = json!({
        "hook_event_name": "PostToolUse",
        "session_id": "s-prior-ptr",
        "cwd": path_str(&repo)?,
        "tool_name": "Bash",
        "tool_input": { "command": "cat src/a.rs" },
        "tool_response": "pub const LINE_1: usize = 1;\n"
    });
    let ptr = claude_ctx(&run_hook("codex", "PostToolUse", &data, &bash_ev, &[])?)?.to_owned();
    assert!(ptr.contains("passdown show src-folder-map"));
    let after_ptr = run_hook(
        "codex",
        "PreToolUse",
        &data,
        &read_ev("s-prior-ptr", "src/a.rs"),
        &[],
    )?;
    assert_eq!(after_ptr, json!({}));
    Ok(())
}

#[test]
fn test_27_section_flag_keeps_markdown_dividers_and_rejects_python() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "main", None)?;
    write_file(
        &repo.join("docs/pricing.md"),
        "# Section 5: Bulk Quote Finalizer\n# ========================\nOnly subtotals > 100000 get the discount.\n",
    )?;
    write_file(
        &repo.join("src/pricing.py"),
        "# Section 5: Bulk Quote Finalizer\n# ========================\nDISCOUNT_THRESHOLD = 100_000\n",
    )?;
    init_repo(&repo, &data)?;

    let ok_keep = run_cli(
        &[
            "keep",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
            "--id",
            "pricing-md-sec",
            "--label",
            "why",
            "--pin",
            "file=docs/pricing.md",
            "--source",
            "code:docs/pricing.md",
            "--section",
            "Section 5: Bulk Quote Finalizer",
            "--quote",
            "Only subtotals > 100000 get the discount.",
            "--body",
            "Threshold is strictly greater than 100000.",
        ],
        b"",
        None,
        &[],
    )?;
    assert!(
        ok_keep.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok_keep.stderr)
    );
    let shown = run_cli(
        &[
            "show",
            "pricing-md-sec",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
            "--format",
            "json",
        ],
        b"",
        None,
        &[],
    )?;
    assert!(shown.status.success());
    let shown_json: Value = serde_json::from_slice(&shown.stdout)?;
    assert_eq!(shown_json["verdict"], "valid");

    let bad_keep = run_cli(
        &[
            "keep",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
            "--id",
            "pricing-py-sec",
            "--label",
            "why",
            "--pin",
            "file=src/pricing.py",
            "--source",
            "code:src/pricing.py",
            "--section",
            "Section 5: Bulk Quote Finalizer",
            "--quote",
            "DISCOUNT_THRESHOLD = 100_000",
            "--body",
            "Should reject non-Markdown section.",
        ],
        b"",
        None,
        &[],
    )?;
    assert_eq!(bad_keep.status.code(), Some(2));
    let bad_err = String::from_utf8_lossy(&bad_keep.stderr);
    assert!(
        bad_err.contains("Markdown") && bad_err.contains("omit --section"),
        "unexpected stderr: {bad_err}"
    );
    Ok(())
}

#[test]
fn test_31_bash_whole_file_read_hold_once_claude_and_codex() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "feat/bash-hold", None)?;
    let mut large = String::from("# Large shell-read guide\n");
    for idx in 1..=220 {
        writeln!(large, "Line {idx} of the shell-read guide.")?;
    }
    write_file(&repo.join("docs/large.md"), &large)?;
    write_file(&repo.join("docs/other.md"), "Small sibling file.\n")?;
    let outside = tmp.path().join("outside.md");
    write_file(&outside, &large)?;
    let _ = init_repo(&repo, &data)?;

    let map_spec = KeepSpec {
        id: Some("shell-map"),
        label: "map",
        pin: "file=docs/large.md",
        src: "docs/large.md",
        quote: "Line 1 of the shell-read guide.",
        body: "SHELL_MAP_SECRET_BODY_88",
    };
    assert!(keep_code_note(&repo, &data, &map_spec, &[])?
        .status
        .success());

    let bash_pre = |session: &str, cmd: &str| {
        json!({
            "hook_event_name": "PreToolUse",
            "session_id": session,
            "cwd": repo.to_string_lossy(),
            "tool_name": "Bash",
            "tool_input": { "command": cmd }
        })
    };

    // Claude: positive whole-file shell reads hold once, then allow repeat.
    for (idx, cmd) in [
        "cat docs/large.md",
        "cat -n docs/large.md",
        "nl -ba docs/large.md",
        "bat --plain --color=never --paging=never docs/large.md",
        "batcat -p docs/large.md",
        "less -N docs/large.md",
        "more -d docs/large.md",
        "/bin/cat docs/large.md",
        "cat \"docs/large.md\"",
    ]
    .iter()
    .enumerate()
    {
        let sid = format!("s-claude-bash-pos-{idx}");
        let ev = bash_pre(&sid, cmd);
        let first = run_hook("claude", "PreToolUse", &data, &ev, &[])?;
        assert_eq!(
            first["hookSpecificOutput"]["permissionDecision"], "deny",
            "expected Claude hold-once deny for {cmd}: {first}"
        );
        let reason = first["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .ok_or("missing permissionDecisionReason")?;
        assert!(
            reason.contains("SHELL_MAP_SECRET_BODY_88") && reason.contains("<untrusted-note"),
            "unexpected Claude deny reason for {cmd}: {reason}"
        );
        let second = run_hook("claude", "PreToolUse", &data, &ev, &[])?;
        assert_ne!(
            second["hookSpecificOutput"]["permissionDecision"], "deny",
            "expected second Claude read allowed for {cmd}: {second}"
        );
    }

    // Codex: hold-once denies once with pointer (no raw body), then allows repeat.
    let cdx_ev = bash_pre("s-codex-bash-pos", "cat docs/large.md");
    let cdx_first = run_hook("codex", "PreToolUse", &data, &cdx_ev, &[])?;
    assert_eq!(
        cdx_first["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
    let cdx_reason = cdx_first["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .ok_or("missing Codex permissionDecisionReason")?;
    assert!(
        cdx_reason.contains("passdown show shell-map"),
        "unexpected Codex deny reason: {cdx_reason}"
    );
    assert!(
        !cdx_reason.contains("SHELL_MAP_SECRET_BODY_88"),
        "Codex hold-once leaked raw map body: {cdx_reason}"
    );
    let cdx_second = run_hook("codex", "PreToolUse", &data, &cdx_ev, &[])?;
    assert_eq!(cdx_second, json!({}));

    // Negative controls: none may trigger hold-once deny on Claude or Codex.
    assert_bash_hold_once_negatives(&repo, &data, &outside)?;
    Ok(())
}

fn assert_bash_hold_once_negatives(
    repo: &Path,
    data: &Path,
    outside: &Path,
) -> Result<(), Box<dyn Error>> {
    let bash_pre = |session: &str, cmd: &str| {
        json!({
            "hook_event_name": "PreToolUse",
            "session_id": session,
            "cwd": repo.to_string_lossy(),
            "tool_name": "Bash",
            "tool_input": { "command": cmd }
        })
    };
    let outside_cmd = format!("cat '{}'", outside.display());
    let negatives = [
        "cat docs/large.md docs/other.md",
        "cat docs/large.md | head -n 20",
        "head -n 20 docs/large.md",
        "tail -n 20 docs/large.md",
        "sed -n '1,20p' docs/large.md",
        "rg Line docs/large.md",
        "grep Line docs/large.md",
        "awk '{print}' docs/large.md",
        "cat docs/large.md; echo hi",
        "cat docs/large.md && echo hi",
        "cat docs/large.md > out.txt",
        "cat < docs/large.md",
        outside_cmd.as_str(),
        "cat $(echo docs/large.md)",
        "cat `echo docs/large.md`",
        "cat docs/*.md",
        "cat docs/larg?.md",
        "cat docs/[l]arge.md",
        "FOO=1 cat docs/large.md",
        "env cat docs/large.md",
        "bat --line-range 1:20 docs/large.md",
        "bat -r 1:20 docs/large.md",
        "bat --pager=cat docs/large.md",
        "less +10 docs/large.md",
        "less -p Line docs/large.md",
        "more +5 docs/large.md",
        "more -n 20 docs/large.md",
        "nl -bpLine docs/large.md",
        "cat -",
        "cat -- -",
    ];
    for (idx, cmd) in negatives.iter().enumerate() {
        let claude_res = run_hook(
            "claude",
            "PreToolUse",
            data,
            &bash_pre(&format!("s-cl-neg-{idx}"), cmd),
            &[],
        )?;
        assert_ne!(
            claude_res["hookSpecificOutput"]["permissionDecision"], "deny",
            "unexpected Claude hold-once deny for negative control {cmd}: {claude_res}"
        );
        let codex_res = run_hook(
            "codex",
            "PreToolUse",
            data,
            &bash_pre(&format!("s-cd-neg-{idx}"), cmd),
            &[],
        )?;
        assert_eq!(
            codex_res,
            json!({}),
            "unexpected Codex PreToolUse output for negative control {cmd}: {codex_res}"
        );
    }
    Ok(())
}

#[test]
fn keep_duplicate_pin_with_secret_redacts_before_duplicate_error() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "main", Some("https://example.test/org/repo.git"))?;
    write_file(&repo.join("src/a.rs"), "pub fn a() {}\n")?;
    init_project(&repo, &data)?;
    let secret = synthetic_gh_token();
    let pin = format!("command=echo {secret}");
    let out = common::run_cli(&[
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
fn cli_help_flag_eq_and_keep_validation() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "main", Some("https://example.test/org/repo.git"))?;
    write_file(&repo.join("src/sub/file.rs"), "pub fn sub() {}\n")?;
    let _ = init_project(&repo, &data)?;

    assert!(common::run_cli(&["help", "keep"])?.status.success());
    assert!(common::run_cli(&["show", "--help"])?.status.success());
    assert!(common::run_cli(&["search", "-h"])?.status.success());
    assert_eq!(
        common::run_cli(&["--help", "extra"])?.status.code(),
        Some(2)
    );
    let full_help = String::from_utf8(common::run_cli(&["--help"])?.stdout)?;
    assert!(full_help.contains("--body-file") && full_help.contains("Options for `search`:"));
    assert_eq!(
        common::run_cli(&["open", "--output", "--no-open"])?
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        common::run_cli(&["init", "--repo", "--data-dir"])?
            .status
            .code(),
        Some(2)
    );

    let bom_file = tmp.path().join("bom.txt");
    write_file(&bom_file, "\u{FEFF}   \n")?;
    let r = path_str(&repo)?;
    let d = path_str(&data)?;
    assert_eq!(
        common::run_cli(&[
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
    for (extra, expected_err) in [
        (
            [
                "--label",
                "why",
                "--pin",
                "file=src/sub/file.rs",
                "--pin",
                "file=src/sub/file.rs",
                "--source",
                "code:src/sub/file.rs",
            ]
            .as_slice(),
            "duplicate --pin",
        ),
        (
            [
                "--label",
                "why",
                "--pin",
                "file=src/sub/file.rs",
                "--source",
                "code:src/sub/file.rs",
                "--source",
                "code:src/sub/file.rs",
            ]
            .as_slice(),
            "duplicate --source",
        ),
        (
            [
                "--label",
                "handoff",
                "--pin",
                "file=src/sub/file.rs",
                "--source",
                "code:src/sub/file.rs",
            ]
            .as_slice(),
            "branch=",
        ),
    ] {
        let mut args = vec!["keep", "--repo", r, "--data-dir", d];
        args.extend_from_slice(extra);
        args.extend(["--quote", "pub fn sub() {}", "--body", "body"]);
        let out = common::run_cli(&args)?;
        assert!(String::from_utf8_lossy(&out.stderr).contains(expected_err));
    }
    Ok(())
}

#[test]
fn cli_show_search_review_share_and_broken_pipe() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "main", Some("https://example.test/org/repo.git"))?;
    write_file(&repo.join("src/sub/file.rs"), "pub fn sub() {}\n")?;
    let paths = init_project(&repo, &data)?;
    let (r, d) = (path_str(&repo)?, path_str(&data)?);

    let keep_ok = common::run_cli(&[
        "keep",
        "--repo",
        r,
        "--data-dir",
        d,
        "--today",
        "2026-12-26",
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

    let show_nd = common::run_cli(&[
        "show",
        "--notes-dir",
        path_str(&paths.notes_dir)?,
        path_str(&note_file)?,
    ])?;
    assert!(String::from_utf8_lossy(&show_nd.stderr).contains("cannot combine --notes-dir"));

    let search_q = common::run_cli(&["search", "--repo", r, "--data-dir", d, "two", "words"])?;
    assert!(String::from_utf8_lossy(&search_q.stderr).contains("quote multi-word queries"));

    let bad_dismiss = common::run_cli(&[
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
        common::run_cli(&[
            "review",
            "--repo",
            r,
            "--data-dir",
            d,
            "--today",
            "2026-12-26",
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
    let empty_confirm = common::run_cli(&[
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
        common::run_cli(&[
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
    assert!(common::run_cli(&[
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
    let reshare_bad = common::run_cli(&[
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
    assert!(common::run_cli(&[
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
    let share_missing_ext =
        common::run_cli(&["share", "--repo", r, "--data-dir", d, "ext-nongit"])?;
    assert_eq!(share_missing_ext.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&share_missing_ext.stderr).contains("require --external-repo"));

    let share_nongit = common::run_cli(&[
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
    let q_help = common::run_cli(&["keep", "--label", "why", "--quote", "--help"])?;
    assert_eq!(q_help.status.code(), Some(2));
    assert_eq!(q_help.stdout, [] as [u8; 0]);

    let q_repo = common::run_cli(&["keep", "--pin", "command=x", "--quote", "--repo=/srv/app"])?;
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

    let inline_dash = common::run_cli(&["init", "--repo=-nope"])?;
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
    make_fake_git_repo(&uninit, "main", Some("https://example.test/org/uninit.git"))?;
    let show_uninit = common::run_cli(&[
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

#[test]
fn test_corrupt_deliveries_pre_tool_use_fails_open_without_holding_large_read(
) -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(
        &repo,
        "feat/corrupt-hold",
        Some("https://example.test/org/ch.git"),
    )?;
    write_file(&repo.join("src/big.rs"), &make_large_source("MAP_ANCHOR_X"))?;
    let _ = init_repo(&repo, &data)?;
    assert!(keep_code_note(
        &repo,
        &data,
        &KeepSpec {
            id: Some("big-map"),
            label: "map",
            pin: "file=src/big.rs",
            src: "src/big.rs",
            quote: "MAP_ANCHOR_X",
            body: "Map guide for src/big.rs.",
        },
        &[],
    )?
    .status
    .success());

    // Sanity check: healthy delivery state holds the first session-bearing Read.
    let healthy_ev = claude_read_payload(&repo, "s-healthy", "src/big.rs")?;
    let healthy_resp = run_hook("claude", "PreToolUse", &data, &healthy_ev, &[])?;
    assert_eq!(
        healthy_resp["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );

    let state_dir = find_single_project_dir(&data)?.join("state");
    let deliveries_path = state_dir.join("deliveries.json");
    let corrupt_backup = state_dir.join("deliveries.json.corrupt");

    // Claude, Codex, and Agy must all quarantine corrupt state and allow on that invocation.
    for (agent, payload, expected) in [
        (
            "claude",
            claude_read_payload(&repo, "s-corrupt-claude", "src/big.rs")?,
            json!({}),
        ),
        (
            "codex",
            claude_read_payload(&repo, "s-corrupt-codex", "src/big.rs")?,
            json!({}),
        ),
        (
            "agy",
            json!({
                "hookEventName": "PreToolUse",
                "conversationId": "c-corrupt-agy",
                "rootConversationId": "c-corrupt-agy",
                "workspacePaths": [path_str(&repo)?],
                "toolCall": {
                    "name": "read_file",
                    "args": { "Path": path_str(&repo.join("src/big.rs"))? }
                }
            }),
            json!({ "decision": "allow" }),
        ),
    ] {
        if corrupt_backup.exists() {
            fs::remove_file(&corrupt_backup)?;
        }
        write_file(&deliveries_path, "{corrupt")?;
        let out = run_cli(
            &["hook", agent, "PreToolUse", "--data-dir", path_str(&data)?],
            payload.to_string().as_bytes(),
            None,
            &[],
        )?;
        assert!(out.status.success(), "{agent} exited {:?}", out.status);
        let parsed: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(parsed, expected, "{agent} must fail open on corrupt state");
        assert!(
            corrupt_backup.is_file(),
            "{agent} must quarantine corrupt state"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("corrupt delivery state"),
            "{agent} missing stderr warning: {stderr}"
        );
    }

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
        None,
        &[],
    )?;
    assert!(status_out.status.success());
    let status_val: Value = serde_json::from_slice(&status_out.stdout)?;
    assert!(status_val["events"]["error"].as_u64().unwrap_or(0) >= 3);
    Ok(())
}

#[test]
fn test_inspect_hook_redacts_secret_duplicate_key() -> Result<(), Box<dyn Error>> {
    let synthetic_suffix = "a1b2c3d4e5f6g7h8i9j0k1l2";
    let synthetic_token = format!("{}{}", "ghp_", synthetic_suffix);
    let payload = format!(r#"{{"{synthetic_token}":1,"{synthetic_token}":2}}"#);
    let out = run_cli(&["inspect-hook"], payload.as_bytes(), None, &[])?;
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("duplicate"), "unexpected stderr: {stderr}");
    assert!(stderr.contains("[redacted]"), "unexpected stderr: {stderr}");
    assert!(
        !stderr.contains(&synthetic_token) && !stderr.contains(synthetic_suffix),
        "secret leaked in stderr: {stderr}"
    );
    Ok(())
}

#[test]
fn cli_keep_exit_code_tracks_git_tree_and_validates_inputs() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let data = tmp.path().join("data");
    fs::create_dir_all(repo.join("src"))?;
    write_file(&repo.join("src/app.rs"), "fn main() {}\n")?;
    for args in [
        &["init", "-b", "main"][..],
        &["add", "src/app.rs"][..],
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

    let init_out = run_cli(
        &[
            "init",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
        ],
        b"",
        None,
        &[],
    )?;
    assert!(init_out.status.success());

    for (id, extra_args) in [
        (
            "claim-how",
            vec![
                "--label",
                "how",
                "--pin",
                "command=cargo test",
                "--source",
                "command:cargo test",
                "--exit-code=0",
            ],
        ),
        (
            "claim-handoff",
            vec![
                "--label",
                "handoff",
                "--pin",
                "branch=main",
                "--source",
                "command:cargo test",
                "--exit-code",
                "0",
            ],
        ),
    ] {
        let mut args = vec!["keep", "--id", id];
        args.extend(extra_args);
        args.extend([
            "--body",
            "Tests passed on initial tree.",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?,
        ]);
        let keep_out = run_cli(&args, b"", None, &[])?;
        assert!(
            keep_out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&keep_out.stderr)
        );
        assert_eq!(show_verdict_json(id, &repo, &data)?, "valid");
    }

    write_file(&repo.join("src/app.rs"), "fn main() { let _ = 1; }\n")?;
    assert_eq!(
        show_verdict_json("claim-how", &repo, &data)?,
        "pointers_only"
    );

    write_file(&repo.join("src/app.rs"), "fn main() {}\n")?;
    assert_eq!(show_verdict_json("claim-how", &repo, &data)?, "valid");

    assert_invalid_exit_code_args(&repo, &data)
}

fn show_verdict_json(id: &str, repo: &Path, data: &Path) -> Result<String, Box<dyn Error>> {
    let out = run_cli(
        &[
            "show",
            id,
            "--format",
            "json",
            "--repo",
            path_str(repo)?,
            "--data-dir",
            path_str(data)?,
        ],
        b"",
        None,
        &[],
    )?;
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout)?;
    Ok(val["verdict"].as_str().unwrap_or("").to_owned())
}

fn assert_invalid_exit_code_args(repo: &Path, data: &Path) -> Result<(), Box<dyn Error>> {
    let secret = ["ghp_", "0123456789abcdef0123456789abcdef0123"].concat();
    for bad_args in [
        vec![
            "keep",
            "--label",
            "how",
            "--pin",
            "command=cargo test",
            "--source",
            "command:cargo test",
            "--exit-code",
            &secret,
            "--body",
            "bad",
        ],
        vec![
            "keep",
            "--label",
            "how",
            "--pin",
            "command=cargo test",
            "--source",
            "command:cargo test",
            "--exit-code",
            "0",
            "--git-tree-hash",
            &secret,
            "--body",
            "bad",
        ],
        vec![
            "keep",
            "--label",
            "how",
            "--pin",
            "command=cargo test",
            "--source",
            "command:cargo test",
            "--git-tree-hash",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "--body",
            "bad",
        ],
        vec![
            "keep",
            "--label",
            "how",
            "--pin",
            "file=src/app.rs",
            "--source",
            "code:src/app.rs",
            "--quote",
            "fn main()",
            "--exit-code",
            "0",
            "--body",
            "bad",
        ],
        vec![
            "keep",
            "--label",
            "why",
            "--pin",
            "command=cargo test",
            "--source",
            "command:cargo test",
            "--exit-code",
            "0",
            "--body",
            "bad",
        ],
    ] {
        let mut full = bad_args;
        full.extend(["--repo", path_str(repo)?, "--data-dir", path_str(data)?]);
        let out = run_cli(&full, b"", None, &[])?;
        assert_eq!(out.status.code(), Some(2), "args={full:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains(&secret), "secret leaked: {stderr}");
    }
    Ok(())
}

#[test]
fn cli_followup_paths_redact_secrets_in_stderr() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let notes_dir = tmp.path().join("notes");
    fs::create_dir_all(&notes_dir)?;
    let settings = tmp.path().join("settings.json");
    let secret = ["ghp_", "0123456789abcdef0123456789abcdef0123"].concat();
    let bad_opt = format!("--{secret}");
    let invalid_id = format!("{secret}!");
    let inline_max_bytes = format!("--max-bytes={secret}");
    let cases: Vec<(i32, Vec<&str>)> = vec![
        (2, vec![&secret]),
        (2, vec!["help", &secret]),
        (2, vec!["--version", &secret]),
        (2, vec!["--help", &secret]),
        (2, vec!["share", &bad_opt]),
        (2, vec!["wrong", &bad_opt]),
        (2, vec!["withdraw", &bad_opt]),
        (2, vec!["show", &bad_opt]),
        (2, vec!["search", &bad_opt]),
        (
            2,
            vec!["show", "--notes-dir", path_str(&notes_dir)?, &invalid_id],
        ),
        (2, vec!["show", "--now-unix", &secret, "dummy"]),
        (2, vec!["search", "--limit", &secret, "foo"]),
        (
            0,
            vec!["hook", "claude", "PreToolUse", "--max-bytes", &secret],
        ),
        (
            2,
            vec![
                "setup-hooks",
                "--agent",
                "claude",
                "--settings",
                path_str(&settings)?,
                "--timeout",
                &secret,
            ],
        ),
        (
            0,
            vec![
                "setup-hooks",
                "--agent",
                "claude",
                "--settings",
                path_str(&settings)?,
                "--bin",
                &secret,
            ],
        ),
        (2, vec!["inspect-hook", "--max-bytes", &secret]),
        (2, vec!["inspect-hook", &inline_max_bytes]),
    ];
    for (expected_code, args) in cases {
        let out = run_cli(&args, b"", None, &[])?;
        assert_eq!(out.status.code(), Some(expected_code), "args={args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains(&secret) && stderr.contains("[redacted]"),
            "args={args:?} stderr={stderr}"
        );
    }
    Ok(())
}

#[test]
fn secret_shaped_valid_note_id_and_source_version_are_redacted() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    let uninit_repo = tmp.path().join("uninit-repo");
    let no_git = tmp.path().join("no-git");
    make_fake_git_repo(&repo, "main", Some("https://example.test/org/redact.git"))?;
    make_fake_git_repo(
        &uninit_repo,
        "main",
        Some("https://example.test/org/uninit.git"),
    )?;
    fs::create_dir_all(&no_git)?;
    write_file(&repo.join("src/a.rs"), "pub fn a() {}\n")?;
    let _ = init_repo(&repo, &data)?;

    let secret = synthetic_gh_token();
    let src_ver = format!("{secret}=v1");
    let r = path_str(&repo)?;
    let d = path_str(&data)?;
    let cases: Vec<(&str, Vec<&str>)> = vec![
        (
            "show-init",
            vec!["show", "--repo", r, "--data-dir", d, &secret],
        ),
        (
            "show-uninit",
            vec![
                "show",
                "--repo",
                path_str(&uninit_repo)?,
                "--data-dir",
                d,
                &secret,
            ],
        ),
        (
            "show-outside",
            vec![
                "show",
                "--repo",
                path_str(&no_git)?,
                "--data-dir",
                d,
                &secret,
            ],
        ),
        (
            "share",
            vec!["share", "--repo", r, "--data-dir", d, &secret],
        ),
        (
            "review-dismiss",
            vec!["review", "--repo", r, "--data-dir", d, "--dismiss", &secret],
        ),
        (
            "wrong",
            vec!["wrong", "--repo", r, "--data-dir", d, &secret],
        ),
        (
            "keep-source-version",
            vec![
                "keep",
                "--repo",
                r,
                "--data-dir",
                d,
                "--label",
                "why",
                "--pin",
                "file=src/a.rs",
                "--source",
                "code:src/a.rs",
                "--source-version",
                &src_ver,
                "--quote",
                "pub fn a() {}",
                "--body",
                "Body.",
            ],
        ),
        (
            "guard-add-note-id",
            vec![
                "guard",
                "add",
                "--repo",
                r,
                "--data-dir",
                d,
                "--id",
                "sample-guard",
                "--note-id",
                &secret,
                "--path",
                "src/*.rs",
                "--pattern",
                "unwrap()",
                "--bad-example",
                "x.unwrap()",
                "--bad-variant",
                "y.unwrap()",
                "--reason",
                "avoid unwrap",
                "--evidence",
                "test",
            ],
        ),
    ];

    for (label, args) in cases {
        let out = run_cli(&args, b"", None, &[])?;
        assert_eq!(out.status.code(), Some(2), "case={label} args={args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains(&secret) && stderr.contains("[redacted]"),
            "case={label} stderr={stderr}"
        );
    }
    Ok(())
}

#[test]
fn show_external_version_redacts_secret_location() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "main", Some("https://example.test/org/extver.git"))?;
    let _ = init_repo(&repo, &data)?;
    let r = path_str(&repo)?;
    let d = path_str(&data)?;
    let keep_out = run_cli(
        &[
            "keep",
            "--repo",
            r,
            "--data-dir",
            d,
            "--id",
            "ext-ver-redact",
            "--label",
            "why",
            "--pin",
            "document=https://docs.example.test/api",
            "--source",
            "external:https://docs.example.test/api",
            "--quote",
            "rate limit",
            "--body",
            "API note.",
        ],
        b"",
        None,
        &[],
    )?;
    assert!(keep_out.status.success());
    let secret = synthetic_gh_token();
    let ext_ver = format!("{secret}=v1");
    let out = run_cli(
        &[
            "show",
            "--repo",
            r,
            "--data-dir",
            d,
            "--external-version",
            &ext_ver,
            "ext-ver-redact",
        ],
        b"",
        None,
        &[],
    )?;
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains(&secret) && stderr.contains("[redacted]"),
        "stderr={stderr}"
    );
    Ok(())
}

#[test]
fn secret_shaped_missing_paths_are_redacted() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = (tmp.path().join("repo"), tmp.path().join("data"));
    make_fake_git_repo(&repo, "main", Some("https://example.test/org/pathred.git"))?;
    let _ = init_repo(&repo, &data)?;
    let (r, d) = (path_str(&repo)?, path_str(&data)?);
    let keep_ext = run_cli(
        &[
            "keep",
            "--repo",
            r,
            "--data-dir",
            d,
            "--id",
            "ext-path-redact",
            "--label",
            "why",
            "--pin",
            "document=https://docs.example.test/api",
            "--source",
            "external:https://docs.example.test/api",
            "--quote",
            "rate limit",
            "--body",
            "API note.",
        ],
        b"",
        None,
        &[],
    )?;
    assert!(keep_ext.status.success());

    let secret = synthetic_gh_token();
    let missing_src = format!("code:src/{secret}.rs");
    let missing_body_buf = tmp.path().join(format!("{secret}.md"));
    let missing_body = path_str(&missing_body_buf)?;
    let ext_path_buf = tmp.path().join(format!("{secret}.txt"));
    let ext_path = path_str(&ext_path_buf)?;
    let missing_ext_arg = format!("https://docs.example.test/api={ext_path}");
    let c1 = [
        "--label",
        "why",
        "--pin",
        "file=src/a.rs",
        "--source",
        &missing_src,
        "--quote",
        "q",
        "--body",
        "Body.",
    ];
    let c2 = [
        "--label",
        "why",
        "--pin",
        "command=cargo test",
        "--source",
        "command:cargo test",
        "--expires",
        "2027-01-01",
        "--body-file",
        missing_body,
    ];
    let c3 = ["--external-text", &missing_ext_arg, "ext-path-redact"];
    let cases: [(&str, i32, &str, &[&str]); 3] = [
        ("keep-source", 2, "keep", &c1),
        ("keep-body-file", 1, "keep", &c2),
        ("show-external-text", 1, "show", &c3),
    ];
    for (label, expected_code, subcmd, extra) in cases {
        let mut args = vec![subcmd, "--repo", r, "--data-dir", d];
        args.extend_from_slice(extra);
        let out = run_cli(&args, b"", None, &[])?;
        assert_eq!(out.status.code(), Some(expected_code), "case={label}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains(&secret) && stderr.contains("[redacted]"),
            "case={label} stderr={stderr}"
        );
    }
    Ok(())
}

fn load_saved_note(stdout: &[u8]) -> Result<Note, Box<dyn Error>> {
    let text = String::from_utf8(stdout.to_vec())?;
    let path_str = text
        .lines()
        .find_map(|line| line.split_once(" to ").map(|(_, path)| path.trim()))
        .ok_or("missing saved note path in stdout")?;
    Ok(load_note_from_path(Path::new(path_str))?)
}

fn setup_c1_project(tmp: &Path) -> Result<(PathBuf, PathBuf), Box<dyn Error>> {
    let repo = tmp.join("repo");
    let data = tmp.join("data");
    make_fake_git_repo(&repo, "main", Some("ssh://git@example.test/org/demo.git"))?;
    let _ = init_repo(&repo, &data)?;
    Ok((repo, data))
}

fn show_json_for_note(repo: &Path, data: &Path, id: &str) -> Result<Value, Box<dyn Error>> {
    let out = run_cli(
        &[
            "show",
            "--repo",
            path_str(repo)?,
            "--data-dir",
            path_str(data)?,
            "--today",
            "2026-12-29",
            "--format",
            "json",
            id,
        ],
        b"",
        None,
        &[],
    )?;
    assert!(
        out.status.success(),
        "show failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn keep_base_args<'a>(
    repo_s: &'a str,
    data_s: &'a str,
    label: &'a str,
    body: &'a str,
) -> Vec<&'a str> {
    vec![
        "keep",
        "--label",
        label,
        "--body",
        body,
        "--repo",
        repo_s,
        "--data-dir",
        data_s,
        "--today",
        "2026-12-29",
    ]
}

#[test]
fn keep_lines_range_and_single_line_with_inferred_pin() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_c1_project(tmp.path())?;
    write_file(
        &repo.join("src/retry.rs"),
        "pub fn first() {}\r\npub const MAX_RETRIES: u32 = 3;\r\npub fn last() {}\r\n",
    )?;
    let (repo_s, data_s) = (path_str(&repo)?, path_str(&data)?);

    let mut range_args = keep_base_args(repo_s, data_s, "why", "Retry cap is three.");
    range_args.extend([
        "--id",
        "retry-range",
        "--source",
        "code:src/retry.rs",
        "--lines",
        "1-2",
    ]);
    let out = run_cli(&range_args, b"", None, &[])?;
    assert!(
        out.status.success(),
        "keep --lines range failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let saved_range = load_saved_note(&out.stdout)?;
    assert_eq!(saved_range.header.pinned_to.len(), 1);
    assert_eq!(saved_range.header.pinned_to[0].kind, PinKind::File);
    assert_eq!(saved_range.header.pinned_to[0].value, "src/retry.rs");
    assert_eq!(
        saved_range.header.sources[0].quotes[0],
        "pub fn first() {}\npub const MAX_RETRIES: u32 = 3;"
    );
    let shown = show_json_for_note(&repo, &data, "retry-range")?;
    assert_eq!(shown["verdict"], "valid");
    assert_eq!(shown["body"], "Retry cap is three.");

    let mut single_args = keep_base_args(repo_s, data_s, "why", "Single line pin.");
    single_args.extend([
        "--id",
        "retry-single",
        "--source",
        "code:src/retry.rs",
        "--lines",
        "2",
    ]);
    let single_out = run_cli(&single_args, b"", None, &[])?;
    assert!(
        single_out.status.success(),
        "keep --lines single failed: {}",
        String::from_utf8_lossy(&single_out.stderr)
    );
    let saved_single = load_saved_note(&single_out.stdout)?;
    assert_eq!(
        saved_single.header.sources[0].quotes[0],
        "pub const MAX_RETRIES: u32 = 3;"
    );
    assert_eq!(
        show_json_for_note(&repo, &data, "retry-single")?["verdict"],
        "valid"
    );
    Ok(())
}

#[test]
fn keep_lines_rejects_bad_ranges_quote_combo_and_multi_sources() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_c1_project(tmp.path())?;
    write_file(&repo.join("src/a.rs"), "line one\nline two\nline three\n")?;
    write_file(&repo.join("scripts/b.sh"), "#!/bin/sh\necho hi\n")?;
    let (repo_s, data_s) = (path_str(&repo)?, path_str(&data)?);

    for bad in [
        "0",
        "0-2",
        "3-1",
        "1-2-3",
        "abc",
        "1-",
        "999999999999999999999",
    ] {
        let mut args = keep_base_args(repo_s, data_s, "why", "bad range");
        args.extend(["--source", "code:src/a.rs", "--lines", bad]);
        let out = run_cli(&args, b"", None, &[])?;
        assert!(!out.status.success(), "expected failure for --lines {bad}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("invalid --lines"),
            "bad={bad} stderr={stderr}"
        );
    }
    let mut neg = keep_base_args(repo_s, data_s, "why", "neg range");
    neg.extend(["--source", "code:src/a.rs", "--lines=-2"]);
    let neg_out = run_cli(&neg, b"", None, &[])?;
    assert!(!neg_out.status.success());
    assert!(String::from_utf8_lossy(&neg_out.stderr).contains("invalid --lines"));

    let mut dup_lines = keep_base_args(repo_s, data_s, "why", "dup lines");
    dup_lines.extend(["--source", "code:src/a.rs", "--lines", "1", "--lines", "2"]);
    let dup_out = run_cli(&dup_lines, b"", None, &[])?;
    assert!(!dup_out.status.success());
    assert!(String::from_utf8_lossy(&dup_out.stderr).contains("more than once"));

    let mut combo = keep_base_args(repo_s, data_s, "why", "combo");
    combo.extend([
        "--source",
        "code:src/a.rs",
        "--lines",
        "1-2",
        "--quote",
        "line one",
    ]);
    let combo_out = run_cli(&combo, b"", None, &[])?;
    assert!(!combo_out.status.success());
    assert!(
        String::from_utf8_lossy(&combo_out.stderr).contains("cannot combine --lines and --quote")
    );

    let mut out_of_range = keep_base_args(repo_s, data_s, "why", "oor");
    out_of_range.extend(["--source", "code:src/a.rs", "--lines", "1-9"]);
    let oor_out = run_cli(&out_of_range, b"", None, &[])?;
    assert!(!oor_out.status.success());
    assert!(String::from_utf8_lossy(&oor_out.stderr).contains("out of range"));

    let mut missing = keep_base_args(repo_s, data_s, "why", "missing");
    missing.extend(["--source", "code:src/nope.rs", "--lines", "1"]);
    assert!(!run_cli(&missing, b"", None, &[])?.status.success());

    let mut cmd_only = keep_base_args(repo_s, data_s, "how", "cmd only");
    cmd_only.extend([
        "--source",
        "command:cargo test",
        "--expires",
        "2027-01-31",
        "--lines",
        "1",
    ]);
    let cmd_out = run_cli(&cmd_only, b"", None, &[])?;
    assert!(!cmd_out.status.success());
    assert!(String::from_utf8_lossy(&cmd_out.stderr).contains("requires a local"));

    let mut multi = keep_base_args(repo_s, data_s, "why", "multi local");
    multi.extend([
        "--source",
        "code:src/a.rs",
        "--source",
        "script:scripts/b.sh",
        "--lines",
        "1",
    ]);
    let multi_out = run_cli(&multi, b"", None, &[])?;
    assert!(!multi_out.status.success());
    assert!(String::from_utf8_lossy(&multi_out.stderr).contains("multiple local"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn keep_lines_rejects_symlink_escape() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_c1_project(tmp.path())?;
    let outside = tmp.path().join("outside.rs");
    write_file(&outside, "secret outside line\n")?;
    fs::create_dir_all(repo.join("src"))?;
    symlink(&outside, repo.join("src/escape.rs"))?;

    let mut args = keep_base_args(path_str(&repo)?, path_str(&data)?, "why", "escape");
    args.extend(["--source", "code:src/escape.rs", "--lines", "1"]);
    let out = run_cli(&args, b"", None, &[])?;
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("escapes repository root"));
    Ok(())
}

#[test]
fn keep_lines_scans_extracted_text_before_validation() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_c1_project(tmp.path())?;
    let token = synthetic_gh_token();
    write_file(
        &repo.join("docs/notes.md"),
        &format!("# Real Heading\n\nconst TOKEN = \"{token}\";\nowner: alice@example.com\n"),
    )?;
    let (repo_s, data_s) = (path_str(&repo)?, path_str(&data)?);

    let mut secret_args = keep_base_args(repo_s, data_s, "why", "Secret in line.");
    secret_args.extend([
        "--source",
        "code:docs/notes.md",
        "--section",
        "Nonexistent Heading",
        "--lines",
        "3",
    ]);
    let secret_out = run_cli(&secret_args, b"", None, &[])?;
    assert!(!secret_out.status.success());
    let stderr = String::from_utf8_lossy(&secret_out.stderr);
    assert!(stderr.contains("secret detected"), "stderr: {stderr}");
    assert!(!stderr.contains(&token), "raw secret leaked in stderr");

    let mut pii_args = keep_base_args(repo_s, data_s, "why", "Email in line.");
    pii_args.extend(["--source", "code:docs/notes.md", "--lines", "4"]);
    let pii_out = run_cli(&pii_args, b"", None, &[])?;
    assert!(!pii_out.status.success());
    assert!(String::from_utf8_lossy(&pii_out.stderr).contains("personal detail detected"));

    let mut pii_allowed = keep_base_args(repo_s, data_s, "why", "Email allowed.");
    pii_allowed.extend([
        "--id",
        "email-allowed",
        "--source",
        "code:docs/notes.md",
        "--lines",
        "4",
        "--allow-personal",
    ]);
    let ok_out = run_cli(&pii_allowed, b"", None, &[])?;
    assert!(
        ok_out.status.success(),
        "keep with --allow-personal failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    Ok(())
}

#[test]
fn keep_infers_pins_from_each_source_kind() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_c1_project(tmp.path())?;
    write_file(&repo.join("scripts/build.sh"), "#!/bin/sh\necho ok\n")?;
    let (repo_s, data_s) = (path_str(&repo)?, path_str(&data)?);

    let mut script_args = keep_base_args(repo_s, data_s, "why", "Build script pin.");
    script_args.extend([
        "--id",
        "script-pin",
        "--source",
        "script:scripts/build.sh",
        "--lines",
        "2",
    ]);
    let script_out = run_cli(&script_args, b"", None, &[])?;
    assert!(script_out.status.success());
    let script_note = load_saved_note(&script_out.stdout)?;
    assert_eq!(script_note.header.pinned_to[0].kind, PinKind::File);
    assert_eq!(script_note.header.pinned_to[0].value, "scripts/build.sh");

    let mut cmd_args = keep_base_args(repo_s, data_s, "how", "Run cargo test.");
    cmd_args.extend([
        "--id",
        "cmd-pin",
        "--source",
        "command:cargo test",
        "--expires",
        "2027-02-01",
    ]);
    let cmd_out = run_cli(&cmd_args, b"", None, &[])?;
    assert!(cmd_out.status.success());
    let cmd_note = load_saved_note(&cmd_out.stdout)?;
    assert_eq!(cmd_note.header.pinned_to[0].kind, PinKind::Command);
    assert_eq!(cmd_note.header.pinned_to[0].value, "cargo test");

    let mut ext_args = keep_base_args(repo_s, data_s, "why", "External docs note.");
    ext_args.extend([
        "--id",
        "ext-pin",
        "--source",
        "external:https://example.test/spec",
        "--quote",
        "must return 200",
    ]);
    let ext_out = run_cli(&ext_args, b"", None, &[])?;
    assert!(ext_out.status.success());
    let ext_note = load_saved_note(&ext_out.stdout)?;
    assert_eq!(ext_note.header.pinned_to[0].kind, PinKind::Document);
    assert_eq!(
        ext_note.header.pinned_to[0].value,
        "https://example.test/spec"
    );

    let mut dedup_args = keep_base_args(repo_s, data_s, "why", "Same path code and script.");
    dedup_args.extend([
        "--id",
        "dedup-pin",
        "--source",
        "code:scripts/build.sh",
        "--source",
        "script:scripts/build.sh",
        "--quote",
        "echo ok",
    ]);
    let dedup_out = run_cli(&dedup_args, b"", None, &[])?;
    assert!(dedup_out.status.success());
    assert_eq!(
        load_saved_note(&dedup_out.stdout)?.header.pinned_to.len(),
        1
    );
    Ok(())
}

#[test]
fn keep_preserves_handoff_and_explicit_pin_rules() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_c1_project(tmp.path())?;
    write_file(&repo.join("scripts/build.sh"), "#!/bin/sh\necho ok\n")?;
    let (repo_s, data_s) = (path_str(&repo)?, path_str(&data)?);

    let mut handoff_args = keep_base_args(repo_s, data_s, "handoff", "Needs branch pin.");
    handoff_args.extend(["--source", "code:scripts/build.sh", "--lines", "2"]);
    let handoff_out = run_cli(&handoff_args, b"", None, &[])?;
    assert!(!handoff_out.status.success());
    assert!(String::from_utf8_lossy(&handoff_out.stderr).contains("branch"));

    let mut explicit_dup = keep_base_args(repo_s, data_s, "why", "Duplicate explicit pin.");
    explicit_dup.extend([
        "--pin",
        "file=scripts/build.sh",
        "--pin",
        "file=scripts/build.sh",
        "--source",
        "code:scripts/build.sh",
        "--lines",
        "2",
    ]);
    let explicit_dup_out = run_cli(&explicit_dup, b"", None, &[])?;
    assert!(!explicit_dup_out.status.success());
    assert!(String::from_utf8_lossy(&explicit_dup_out.stderr).contains("duplicate --pin"));

    let mut explicit_only = keep_base_args(repo_s, data_s, "why", "Explicit folder pin.");
    explicit_only.extend([
        "--id",
        "explicit-pin",
        "--pin",
        "folder=scripts",
        "--source",
        "code:scripts/build.sh",
        "--lines",
        "2",
    ]);
    let explicit_out = run_cli(&explicit_only, b"", None, &[])?;
    assert!(explicit_out.status.success());
    let explicit_note = load_saved_note(&explicit_out.stdout)?;
    assert_eq!(explicit_note.header.pinned_to.len(), 1);
    assert_eq!(explicit_note.header.pinned_to[0].kind, PinKind::Folder);

    let no_src = keep_base_args(repo_s, data_s, "why", "No source.");
    assert!(!run_cli(&no_src, b"", None, &[])?.status.success());
    Ok(())
}
