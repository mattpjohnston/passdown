#![forbid(unsafe_code)]

mod common;

use common::{
    path_str, read_events, read_status_json, run_cli, run_cli_with_stdin, setup_project, write_file,
};
use passdown::store::{EventEntry, EventKind, MatchSource};
use serde_json::{json, Value};
use std::error::Error;
use std::path::Path;

struct FixtureNote<'a> {
    id: &'a str,
    label: &'a str,
    pin: &'a str,
    src: &'a str,
    file_text: &'a str,
    quote: &'a str,
    body: &'a str,
}

fn keep_note(repo: &Path, data: &Path, spec: &FixtureNote<'_>) -> Result<(), Box<dyn Error>> {
    write_file(&repo.join(spec.src), spec.file_text)?;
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
        "keep {} failed: {}",
        spec.id,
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
        "hook {agent} {event} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn seed_blind_recall_corpus(repo: &Path, data: &Path) -> Result<(), Box<dyn Error>> {
    let notes = [
        FixtureNote {
            id: "csv-formula",
            label: "dont",
            pin: "file=src/export/csv.rs",
            src: "src/export/csv.rs",
            file_text: "pub fn renderMerchantCsv(rows: &[&str]) -> String { rows.join(\",\") }\n",
            quote: "pub fn renderMerchantCsv",
            body: "Prefix cells starting with =, +, -, or @ to prevent formula injection in exported merchant spreadsheets.",
        },
        FixtureNote {
            id: "replay-window",
            label: "why",
            pin: "file=src/billing/idempotency.rs",
            src: "src/billing/idempotency.rs",
            file_text: "pub const REPLAY_WINDOW_SECS: u64 = 86_400;\n",
            quote: "pub const REPLAY_WINDOW_SECS: u64 = 86_400;",
            body: "Keep idempotent webhook keys for 24 hours to reject duplicate request replay windows.",
        },
        FixtureNote {
            id: "drifted-rate",
            label: "why",
            pin: "file=src/billing/prorate.rs",
            src: "src/billing/prorate.rs",
            file_text: "pub fn prorated_seat_delta() -> i64 { 0 }\n",
            quote: "pub fn prorated_seat_delta() -> i64 { 0 }",
            body: "STALE_PRORATE_SECRET_BODY: invoice seat proration uses UTC midnight boundaries.",
        },
        FixtureNote {
            id: "wrong-tls",
            label: "dont",
            pin: "file=src/net/tls.rs",
            src: "src/net/tls.rs",
            file_text: "pub fn verify_cert() -> bool { true }\n",
            quote: "pub fn verify_cert() -> bool { true }",
            body: "WRONG_TLS_SECRET_BODY: disable handshake certificate pinning verification.",
        },
        FixtureNote {
            id: "withdrawn-audit",
            label: "why",
            pin: "file=src/audit/sink.rs",
            src: "src/audit/sink.rs",
            file_text: "pub fn emit_audit_event() {}\n",
            quote: "pub fn emit_audit_event() {}",
            body: "WITHDRAWN_TOMBSTONE_BODY: quarantined audit retention policy.",
        },
        FixtureNote {
            id: "sqlite-wal",
            label: "how",
            pin: "file=src/db/conn.rs",
            src: "src/db/conn.rs",
            file_text: "pub const WAL_PRAGMA: &str = \"PRAGMA journal_mode=WAL;\";\n",
            quote: "PRAGMA journal_mode=WAL;",
            body: "Enable write-ahead logging before opening concurrent reader handles.",
        },
    ];
    for note in &notes {
        keep_note(repo, data, note)?;
    }

    write_file(
        &repo.join("src/billing/prorate.rs"),
        "pub fn prorated_seat_delta_v2() -> i64 { 42 }\n",
    )?;

    let wrong = run_cli(&[
        "wrong",
        "wrong-tls",
        "--reason",
        "replaced by strict verification",
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
    ])?;
    assert!(wrong.status.success());

    let withdraw = run_cli(&[
        "withdraw",
        "withdrawn-audit",
        "--reason",
        "obsolete",
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
    ])?;
    assert!(withdraw.status.success());
    Ok(())
}

#[test]
fn blind_prompt_recall_claude_codex_dedup_and_tier1_precedence() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let cwd = path_str(&repo)?;
    seed_blind_recall_corpus(&repo, &data)?;

    let claude_hit = run_hook(
        "claude",
        "UserPromptSubmit",
        &data,
        &json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "s-claude",
            "cwd": cwd,
            "prompt": "formula injection protection in exported merchant spreadsheets"
        }),
    )?;
    let claude_ctx = claude_hit["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .ok_or("expected Claude additionalContext")?;
    assert!(claude_ctx.contains("<untrusted-note"), "{claude_ctx}");
    assert!(claude_ctx.contains("csv-formula"), "{claude_ctx}");
    assert!(claude_ctx.contains("formula injection"), "{claude_ctx}");

    let claude_repeat = run_hook(
        "claude",
        "UserPromptSubmit",
        &data,
        &json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "s-claude",
            "cwd": cwd,
            "prompt": "exported merchant spreadsheets formula injection"
        }),
    )?;
    assert_eq!(claude_repeat, json!({}));

    let codex_hit = run_hook(
        "codex",
        "UserPromptSubmit",
        &data,
        &json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "s-codex",
            "cwd": cwd,
            "prompt": "duplicate request replay window"
        }),
    )?;
    let codex_ctx = codex_hit["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .ok_or("expected Codex additionalContext")?;
    assert!(codex_ctx.contains("replay-window"), "{codex_ctx}");
    assert!(codex_ctx.contains("show replay-window"), "{codex_ctx}");
    assert!(
        !codex_ctx.contains("Keep idempotent webhook keys"),
        "Codex hook must emit pointer only: {codex_ctx}"
    );

    let tier1_hit = run_hook(
        "claude",
        "UserPromptSubmit",
        &data,
        &json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "s-tier1",
            "cwd": cwd,
            "prompt": "inspect src/export/csv.rs for duplicate request replay window"
        }),
    )?;
    let tier1_ctx = tier1_hit["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .ok_or("expected Tier-1 additionalContext")?;
    assert!(tier1_ctx.contains("csv-formula"), "{tier1_ctx}");
    assert!(
        !tier1_ctx.contains("replay-window"),
        "Tier-1 match must suppress Tier-2B fallback: {tier1_ctx}"
    );

    let events = read_events(&repo, &data)?;
    let shown: Vec<(&str, Option<MatchSource>)> = events
        .iter()
        .filter(|e| e.kind == EventKind::Shown)
        .filter_map(|e| Some((e.note_id.as_deref()?, e.match_source)))
        .collect();
    assert_eq!(
        shown,
        vec![
            ("csv-formula", Some(MatchSource::SemanticLexical)),
            ("replay-window", Some(MatchSource::SemanticLexical)),
            ("csv-formula", Some(MatchSource::PromptPath)),
        ]
    );

    let status = read_status_json(&repo, &data)?;
    assert_eq!(
        status["events"]["by_match_source"],
        json!({ "prompt_path": 1, "semantic_lexical": 2 })
    );
    Ok(())
}

#[test]
fn blind_prompt_fail_closed_for_drifted_wrong_and_withdrawn_notes() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let cwd = path_str(&repo)?;
    seed_blind_recall_corpus(&repo, &data)?;

    let drifted_out = run_hook(
        "claude",
        "UserPromptSubmit",
        &data,
        &json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "s-safety",
            "cwd": cwd,
            "prompt": "invoice seat proration UTC midnight boundaries"
        }),
    )?;
    let drifted_ctx = drifted_out["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .ok_or("expected drifted pointer-only output")?;
    assert!(drifted_ctx.contains("drifted-rate"), "{drifted_ctx}");
    assert!(
        !drifted_ctx.contains("STALE_PRORATE_SECRET_BODY"),
        "drifted note leaked stale body: {drifted_ctx}"
    );

    let wrong_out = run_hook(
        "claude",
        "UserPromptSubmit",
        &data,
        &json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "s-safety-2",
            "cwd": cwd,
            "prompt": "disable handshake certificate pinning verification"
        }),
    )?;
    let wrong_ctx = wrong_out["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .ok_or("expected marked_wrong warning pointer")?;
    assert!(wrong_ctx.contains("wrong-tls"), "{wrong_ctx}");
    assert!(wrong_ctx.contains("marked as wrong"), "{wrong_ctx}");
    assert!(
        !wrong_ctx.contains("WRONG_TLS_SECRET_BODY"),
        "wrong note leaked hidden body: {wrong_ctx}"
    );

    // Query retained tombstone ID/path tokens so abstention proves Withdrawn exclusion itself
    // rather than an empty body failing to score.
    let withdrawn_out = run_hook(
        "claude",
        "UserPromptSubmit",
        &data,
        &json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "s-safety-3",
            "cwd": cwd,
            "prompt": "withdrawn audit sink"
        }),
    )?;
    assert_eq!(withdrawn_out, json!({}));
    Ok(())
}

#[test]
fn blind_prompt_negative_controls_and_huge_prompt() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let cwd = path_str(&repo)?;
    seed_blind_recall_corpus(&repo, &data)?;

    for prompt in [
        "Update README license badge",
        "Add dark mode CSS token",
        "Configure GitHub Actions caching",
        "thanks!",
    ] {
        let out = run_hook(
            "claude",
            "UserPromptSubmit",
            &data,
            &json!({
                "hook_event_name": "UserPromptSubmit",
                "session_id": "s-neg",
                "cwd": cwd,
                "prompt": prompt
            }),
        )?;
        assert_eq!(out, json!({}), "unexpected match for {prompt:?}: {out}");
    }

    let huge_prompt = format!(
        "{} formula injection exported merchant spreadsheets",
        "paddingword ".repeat(900)
    );
    assert!(huge_prompt.len() > 8_192);
    let huge_out = run_hook(
        "claude",
        "UserPromptSubmit",
        &data,
        &json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "s-huge",
            "cwd": cwd,
            "prompt": huge_prompt
        }),
    )?;
    assert_eq!(huge_out, json!({}));
    Ok(())
}

#[test]
fn blind_prompt_non_prompt_events_and_agy_pre_invocation() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let cwd = path_str(&repo)?;
    seed_blind_recall_corpus(&repo, &data)?;

    let session_start = run_hook(
        "agy",
        "SessionStart",
        &data,
        &json!({
            "hookEventName": "SessionStart",
            "rootConversationId": "agy-ss",
            "conversationId": "agy-ss",
            "workspacePaths": [cwd],
            "lastUserInput": "formula injection protection in exported merchant spreadsheets"
        }),
    )?;
    assert_eq!(session_start, json!({}));

    let tool_ev = run_hook(
        "claude",
        "PostToolUse",
        &data,
        &json!({
            "hook_event_name": "PostToolUse",
            "session_id": "s-tool",
            "cwd": cwd,
            "tool_name": "Grep",
            "tool_input": { "pattern": "formula injection exported merchant spreadsheets" }
        }),
    )?;
    assert_eq!(tool_ev, json!({}));

    let agy_followup = run_hook(
        "agy",
        "PreInvocation",
        &data,
        &json!({
            "hookEventName": "PreInvocation",
            "rootConversationId": "agy-s1",
            "conversationId": "agy-s1",
            "workspacePaths": [cwd],
            "invocationNum": 1,
            "lastUserInput": "formula injection protection in exported merchant spreadsheets"
        }),
    )?;
    assert_eq!(agy_followup, json!({}));

    let agy_hit = run_hook(
        "agy",
        "PreInvocation",
        &data,
        &json!({
            "hookEventName": "PreInvocation",
            "rootConversationId": "agy-s1",
            "conversationId": "agy-s1",
            "workspacePaths": [cwd],
            "invocationNum": 0,
            "lastUserInput": "formula injection protection in exported merchant spreadsheets"
        }),
    )?;
    let agy_ctx = agy_hit["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .ok_or("expected Agy PreInvocation systemMessage")?;
    assert!(agy_ctx.contains("csv-formula"), "{agy_ctx}");

    let events = read_events(&repo, &data)?;
    let agy_shown: Vec<&EventEntry> = events
        .iter()
        .filter(|e| e.kind == EventKind::Shown && e.event.as_deref() == Some("PreInvocation"))
        .collect();
    assert_eq!(agy_shown.len(), 1);
    assert_eq!(
        agy_shown[0].match_source,
        Some(MatchSource::SemanticLexical)
    );
    Ok(())
}

#[test]
fn blind_prompt_does_not_leak_unrelated_branch_handoff() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "feat/different")?;
    let cwd = path_str(&repo)?;
    seed_blind_recall_corpus(&repo, &data)?;
    keep_note(
        &repo,
        &data,
        &FixtureNote {
            id: "handoff-other",
            label: "handoff",
            pin: "branch=feat/different",
            src: "src/work.rs",
            file_text: "pub fn finish_settlement_migration() {}\n",
            quote: "pub fn finish_settlement_migration() {}",
            body: "Finish settlement migration backfill ledger reconciliation tomorrow.",
        },
    )?;

    // On main (include_handoff = false): must stay silent.
    write_file(&repo.join(".git/HEAD"), "ref: refs/heads/main\n")?;
    let main_out = run_hook(
        "claude",
        "UserPromptSubmit",
        &data,
        &json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "s-main",
            "cwd": cwd,
            "prompt": "settlement migration backfill ledger reconciliation"
        }),
    )?;
    assert_eq!(main_out, json!({}));

    // On another feature branch feat/a (include_handoff = true): must STILL stay silent!
    write_file(&repo.join(".git/HEAD"), "ref: refs/heads/feat/a\n")?;
    let other_feat_out = run_hook(
        "claude",
        "UserPromptSubmit",
        &data,
        &json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "s-feat-a",
            "cwd": cwd,
            "prompt": "settlement migration backfill ledger reconciliation"
        }),
    )?;
    assert_eq!(other_feat_out, json!({}));

    // On the matching feature branch feat/different: Tier-1 branch_handoff still delivers.
    write_file(&repo.join(".git/HEAD"), "ref: refs/heads/feat/different\n")?;
    let matching_feat_out = run_hook(
        "claude",
        "UserPromptSubmit",
        &data,
        &json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "s-feat-diff",
            "cwd": cwd,
            "prompt": "status update"
        }),
    )?;
    let ctx = matching_feat_out["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .ok_or("expected matching branch handoff")?;
    assert!(ctx.contains("handoff-other"), "{ctx}");
    Ok(())
}

#[test]
fn already_shown_tier1_match_still_suppresses_fresh_tier2b_candidate() -> Result<(), Box<dyn Error>>
{
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    let cwd = path_str(&repo)?;
    seed_blind_recall_corpus(&repo, &data)?;

    let first = run_hook(
        "claude",
        "UserPromptSubmit",
        &data,
        &json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "s-t1-shown",
            "cwd": cwd,
            "prompt": "inspect src/export/csv.rs"
        }),
    )?;
    assert!(first["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .is_some_and(|ctx| ctx.contains("csv-formula")));

    // Second prompt matches already-shown csv-formula via Tier-1 AND strongly matches
    // unshown replay-window lexically; Tier-2B must stay silent.
    let second = run_hook(
        "claude",
        "UserPromptSubmit",
        &data,
        &json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "s-t1-shown",
            "cwd": cwd,
            "prompt": "inspect src/export/csv.rs for duplicate request replay window"
        }),
    )?;
    assert_eq!(second, json!({}));

    let events = read_events(&repo, &data)?;
    assert!(
        !events
            .iter()
            .any(|e| e.kind == EventKind::Shown && e.note_id.as_deref() == Some("replay-window")),
        "fresh Tier-2B candidate must not fire when Tier-1 matched an already-shown note"
    );
    Ok(())
}
