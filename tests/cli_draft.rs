#![forbid(unsafe_code)]

mod common;

use common::{
    path_str, run_cli, run_cli_with_stdin, setup_project, synthetic_gh_token, write_file,
};
use passdown::draft::{drafts_dir, MAX_DRAFT_BYTES};
use passdown::project::load_project;
use serde_json::{json, Value};
use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::Output;

fn sample_new_note_payload(note_id: &str, quote: &str, body: &str) -> Value {
    json!({
        "schema_version": 1,
        "proposal_kind": "new_note",
        "provenance": {
            "origin_type": "pr_review",
            "origin_ref": "pr-42",
            "why_non_obvious": "Retry cap prevents request storm during transient outage.",
            "actor": "reviewer-agent",
            "anchor_commit": "0123456789abcdef0123456789abcdef01234567"
        },
        "anchor": {
            "source": "src/retry.rs",
            "symbol": "retry_limit",
            "line_range": "1-3"
        },
        "note": {
            "id": note_id,
            "label": "why",
            "source": "code:src/retry.rs",
            "pin": "file=src/retry.rs",
            "quote": quote,
            "body": body
        }
    })
}

fn parse_stdout_json(bytes: &[u8]) -> Result<Value, Box<dyn Error>> {
    Ok(serde_json::from_slice(bytes)?)
}

fn draft_cmd(repo: &Path, data: &Path, extra: &[&str]) -> Result<Output, Box<dyn Error>> {
    let mut args = vec!["draft"];
    args.extend_from_slice(extra);
    let mut tail = vec!["--repo", path_str(repo)?, "--data-dir", path_str(data)?];
    if let Some(pos) = args.iter().position(|a| *a == "--") {
        let after = args.split_off(pos);
        args.append(&mut tail);
        args.extend(after);
    } else {
        args.append(&mut tail);
    }
    run_cli(&args)
}

fn add_draft_stdin(
    repo: &Path,
    data: &Path,
    payload: &Value,
    today: &str,
) -> Result<Output, Box<dyn Error>> {
    let raw = serde_json::to_vec(payload)?;
    run_cli_with_stdin(
        &[
            "draft",
            "add",
            "--json",
            "-",
            "--repo",
            path_str(repo)?,
            "--data-dir",
            path_str(data)?,
            "--today",
            today,
            "--format",
            "json",
        ],
        &raw,
    )
}

fn run_read_hook(
    repo: &Path,
    data: &Path,
    file_path: &str,
    today: &str,
) -> Result<String, Box<dyn Error>> {
    let payload = json!({
        "hook_event_name": "PreToolUse",
        "cwd": path_str(repo)?,
        "tool_name": "Read",
        "tool_input": { "file_path": file_path }
    });
    let out = run_cli_with_stdin(
        &[
            "hook",
            "claude",
            "PreToolUse",
            "--data-dir",
            path_str(data)?,
            "--today",
            today,
        ],
        &serde_json::to_vec(&payload)?,
    )?;
    assert!(out.status.success());
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn approve_json(
    repo: &Path,
    data: &Path,
    draft_id: &str,
    today: &str,
) -> Result<Value, Box<dyn Error>> {
    let out = draft_cmd(
        repo,
        data,
        &[
            "approve", "--today", today, "--format", "json", "--", draft_id,
        ],
    )?;
    assert!(
        out.status.success(),
        "draft approve failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    parse_stdout_json(&out.stdout)
}

fn search_text(
    repo: &Path,
    data: &Path,
    today: &str,
    query: &str,
) -> Result<String, Box<dyn Error>> {
    let out = run_cli(&[
        "search",
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
        "--today",
        today,
        query,
    ])?;
    assert!(out.status.success());
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn seed_cache_note(repo: &Path, data: &Path) -> Result<(), Box<dyn Error>> {
    write_file(
        &repo.join("src/cache.rs"),
        "pub const TTL_SECS: u64 = 60;\n",
    )?;
    let keep = run_cli(&[
        "keep",
        "--id",
        "why-cache-ttl",
        "--label",
        "why",
        "--pin",
        "file=src/cache.rs",
        "--source",
        "code:src/cache.rs",
        "--quote",
        "pub const TTL_SECS: u64 = 60;",
        "--body",
        "Initial TTL rationale.",
        "--repo",
        path_str(repo)?,
        "--data-dir",
        path_str(data)?,
        "--today",
        "2026-02-01",
    ])?;
    assert!(keep.status.success());
    Ok(())
}

#[test]
fn draft_new_note_stays_isolated_until_approved() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(
        &repo.join("src/retry.rs"),
        "pub fn retry_limit() -> usize {\n    3\n}\n",
    )?;
    let payload = sample_new_note_payload(
        "why-retry-cap",
        "pub fn retry_limit() -> usize {",
        "UniqueMarkerDraftBody: Keep retry_limit at 3 to avoid thundering herd.",
    );
    let json_file = tmp.path().join("proposal.json");
    write_file(&json_file, &serde_json::to_string_pretty(&payload)?)?;

    let added = draft_cmd(
        &repo,
        &data,
        &[
            "add",
            "--json",
            path_str(&json_file)?,
            "--today",
            "2026-02-01",
            "--format",
            "json",
        ],
    )?;
    assert!(
        added.status.success(),
        "{}",
        String::from_utf8_lossy(&added.stderr)
    );
    let added_json = parse_stdout_json(&added.stdout)?;
    assert_eq!(added_json["outcome"], "staged");
    let draft = &added_json["draft"];
    let draft_id = draft["draft_id"].as_str().ok_or("missing draft_id")?;
    assert!(draft_id.starts_with("draft-") && draft_id.len() == 18);
    assert_eq!(draft["schema_version"], 1);
    assert_eq!(draft["trust_tier"], "untrusted_draft");
    assert_eq!(draft["status"], "pending");
    assert_eq!(draft["anchor"]["symbol"], "retry_limit");
    assert_eq!(draft["grounding"]["verified"], true);
    assert_eq!(draft["grounding"]["verdict"], "valid");
    assert_eq!(
        draft["grounding"]["passdown_version"],
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(draft["grounding"]["verified_at"], "2026-02-01");

    let (_ri, _cfg, paths) = load_project(&repo, &data)?.ok_or("missing project")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(drafts_dir(&paths.state_dir).join(format!("{draft_id}.json")))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "draft file mode must be 0600, got {mode:o}");
    }
    assert!(!paths.notes_dir.join("why-retry-cap.md").exists());
    assert!(
        !search_text(&repo, &data, "2026-02-01", "UniqueMarkerDraftBody")?
            .contains("why-retry-cap")
    );
    assert!(!run_read_hook(&repo, &data, "src/retry.rs", "2026-02-01")?
        .contains("UniqueMarkerDraftBody"));

    let readded =
        parse_stdout_json(&add_draft_stdin(&repo, &data, &payload, "2026-02-02")?.stdout)?;
    assert_eq!(readded["outcome"], "updated_pending");
    assert_eq!(readded["draft"]["draft_id"], draft_id);

    let shown = draft_cmd(&repo, &data, &["show", "--format", "plain", "--", draft_id])?;
    assert!(shown.status.success());
    assert!(String::from_utf8_lossy(&shown.stdout).contains("anchor_symbol: retry_limit"));

    let listed = parse_stdout_json(
        &draft_cmd(
            &repo,
            &data,
            &["list", "--status", "pending", "--format", "json"],
        )?
        .stdout,
    )?;
    assert_eq!(listed["drafts"].as_array().map(Vec::len), Some(1));
    assert_eq!(listed["corrupt"].as_array().map(Vec::len), Some(0));
    Ok(())
}

#[test]
fn draft_approve_activates_and_blocks_reapproval_or_dismiss() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(
        &repo.join("src/retry.rs"),
        "pub fn retry_limit() -> usize {\n    3\n}\n",
    )?;
    let payload = sample_new_note_payload(
        "why-retry-cap",
        "pub fn retry_limit() -> usize {",
        "UniqueMarkerDraftBody: Keep retry_limit at 3 to avoid thundering herd.",
    );
    let draft_id =
        parse_stdout_json(&add_draft_stdin(&repo, &data, &payload, "2026-02-01")?.stdout)?["draft"]
            ["draft_id"]
            .as_str()
            .ok_or("missing draft_id")?
            .to_owned();

    let approved = approve_json(&repo, &data, &draft_id, "2026-02-02")?;
    assert_eq!(approved["outcome"], "approved");
    assert_eq!(approved["action"], "saved");
    assert_eq!(approved["applied_note_id"], "why-retry-cap");
    assert_eq!(approved["draft"]["status"], "approved");
    assert!(
        search_text(&repo, &data, "2026-02-02", "UniqueMarkerDraftBody")?.contains("why-retry-cap")
    );
    assert!(run_read_hook(&repo, &data, "src/retry.rs", "2026-02-02")?
        .contains("UniqueMarkerDraftBody"));

    // Idempotent re-add after drift keeps approved status untouched.
    write_file(
        &repo.join("src/retry.rs"),
        "pub fn retry_limit() -> usize {\n    5\n}\n",
    )?;
    let skipped =
        parse_stdout_json(&add_draft_stdin(&repo, &data, &payload, "2026-02-03")?.stdout)?;
    assert_eq!(skipped["outcome"], "skipped_already_triaged");
    assert_eq!(skipped["draft"]["status"], "approved");

    assert!(!draft_cmd(&repo, &data, &["dismiss", "--", &draft_id])?
        .status
        .success());
    assert!(!draft_cmd(
        &repo,
        &data,
        &["approve", "--today", "2026-02-03", "--", &draft_id]
    )?
    .status
    .success());
    Ok(())
}

#[test]
fn draft_refresh_replaces_active_wrong_and_split_targets() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    seed_cache_note(&repo, &data)?;

    let refresh_active = json!({
        "schema_version": 1,
        "draft_id": "draft-refresh-active",
        "proposal_kind": "refresh_note",
        "provenance": { "origin_type": "drift_check", "origin_ref": "c-1", "why_non_obvious": "Tuned TTL." },
        "anchor": { "source": "src/cache.rs" },
        "note": {
            "id": "why-cache-ttl",
            "label": "why",
            "source": "code:src/cache.rs",
            "pin": "file=src/cache.rs",
            "quote": "pub const TTL_SECS: u64 = 60;",
            "body": "Refreshed active rationale."
        }
    });
    assert!(
        add_draft_stdin(&repo, &data, &refresh_active, "2026-02-02")?
            .status
            .success()
    );
    assert_eq!(
        approve_json(&repo, &data, "draft-refresh-active", "2026-02-02")?["action"],
        "replaced"
    );

    let wrong = run_cli(&[
        "wrong",
        "--reason",
        "outdated",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
        "why-cache-ttl",
    ])?;
    assert!(wrong.status.success());

    write_file(
        &repo.join("src/cache.rs"),
        "pub const TTL_SECS: u64 = 120;\n",
    )?;
    let refresh_wrong = json!({
        "schema_version": 1,
        "draft_id": "draft-refresh-wrong",
        "proposal_kind": "refresh_note",
        "provenance": { "origin_type": "drift_check", "origin_ref": "c-2", "why_non_obvious": "Doubled TTL." },
        "anchor": { "source": "src/cache.rs" },
        "note": {
            "id": "why-cache-ttl",
            "label": "why",
            "source": "code:src/cache.rs",
            "pin": "file=src/cache.rs",
            "quote": "pub const TTL_SECS: u64 = 120;",
            "body": "Updated rationale after marking wrong."
        }
    });
    assert!(add_draft_stdin(&repo, &data, &refresh_wrong, "2026-02-03")?
        .status
        .success());
    assert_eq!(
        approve_json(&repo, &data, "draft-refresh-wrong", "2026-02-03")?["action"],
        "replaced"
    );

    let refresh_split = json!({
        "schema_version": 1,
        "draft_id": "draft-refresh-split",
        "proposal_kind": "refresh_note",
        "provenance": { "origin_type": "review", "origin_ref": "rev-9", "why_non_obvious": "Split ID." },
        "anchor": { "source": "src/cache.rs" },
        "note": {
            "id": "why-cache-ttl-v2",
            "target_note_id": "why-cache-ttl",
            "label": "why",
            "source": "code:src/cache.rs",
            "pin": "file=src/cache.rs",
            "quote": "pub const TTL_SECS: u64 = 120;",
            "body": "Replacement note with separate ID."
        }
    });
    assert!(add_draft_stdin(&repo, &data, &refresh_split, "2026-02-03")?
        .status
        .success());
    assert_eq!(
        approve_json(&repo, &data, "draft-refresh-split", "2026-02-03")?["action"],
        "saved"
    );
    Ok(())
}

#[test]
fn draft_retire_withdraws_target_and_blocks_revival() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    seed_cache_note(&repo, &data)?;
    write_file(
        &repo.join("src/cache.rs"),
        "pub const TTL_SECS: u64 = 300;\n",
    )?;

    let retire = json!({
        "schema_version": 1,
        "draft_id": "draft-retire-old",
        "proposal_kind": "retire_note",
        "provenance": {
            "origin_type": "cleanup_audit",
            "origin_ref": "issue-99",
            "why_non_obvious": "Superseded."
        },
        "anchor": { "source": "src/cache.rs" },
        "note": {
            "id": "why-cache-ttl",
            "target_note_id": "why-cache-ttl",
            "label": "why",
            "source": "code:src/cache.rs",
            "pin": "file=src/cache.rs",
            "body": "Retiring obsolete note."
        }
    });
    let staged = add_draft_stdin(&repo, &data, &retire, "2026-02-04")?;
    assert!(
        staged.status.success(),
        "{}",
        String::from_utf8_lossy(&staged.stderr)
    );
    let staged_json = parse_stdout_json(&staged.stdout)?;
    assert_eq!(staged_json["draft"]["grounding"]["verified"], false);
    assert_eq!(
        staged_json["draft"]["grounding"]["verdict"],
        "pointers_only"
    );

    assert_eq!(
        approve_json(&repo, &data, "draft-retire-old", "2026-02-04")?["action"],
        "withdrawn"
    );
    let (_ri, _cfg, paths) = load_project(&repo, &data)?.ok_or("missing project")?;
    let tombstone = fs::read_to_string(paths.notes_dir.join("why-cache-ttl.md"))?;
    assert!(
        tombstone.contains("withdrawn")
            && tombstone.contains("cleanup_audit")
            && tombstone.contains("issue-99")
    );

    let revive = json!({
        "schema_version": 1,
        "draft_id": "draft-revive-attempt",
        "proposal_kind": "new_note",
        "provenance": { "origin_type": "audit", "origin_ref": "a-1", "why_non_obvious": "Blocked." },
        "anchor": { "source": "src/cache.rs" },
        "note": {
            "id": "why-cache-ttl",
            "label": "why",
            "source": "code:src/cache.rs",
            "pin": "file=src/cache.rs",
            "quote": "pub const TTL_SECS: u64 = 300;",
            "body": "Should fail."
        }
    });
    assert!(add_draft_stdin(&repo, &data, &revive, "2026-02-04")?
        .status
        .success());
    assert!(!draft_cmd(
        &repo,
        &data,
        &[
            "approve",
            "--today",
            "2026-02-04",
            "--",
            "draft-revive-attempt"
        ]
    )?
    .status
    .success());
    Ok(())
}

#[test]
fn draft_rejects_trigger_phrase_on_non_how_and_accepts_on_how() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(&repo.join("src/build.rs"), "pub fn run_build() {}\n")?;

    let mut bad = sample_new_note_payload("why-build", "pub fn run_build() {}", "Build note.");
    bad["note"]["trigger_phrase"] = json!("run the build");
    let bad_out = add_draft_stdin(&repo, &data, &bad, "2026-02-01")?;
    assert!(!bad_out.status.success());
    assert!(String::from_utf8_lossy(&bad_out.stderr).contains("how"));

    let good = json!({
        "schema_version": 1,
        "draft_id": "draft-how-build",
        "proposal_kind": "new_note",
        "provenance": { "origin_type": "session", "origin_ref": "s-1", "why_non_obvious": "Packaging order." },
        "anchor": { "source": "src/build.rs" },
        "note": {
            "id": "how-build",
            "label": "how",
            "source": "code:src/build.rs",
            "pin": "file=src/build.rs",
            "quote": "pub fn run_build() {}",
            "trigger_phrase": "run the build",
            "body": "Call run_build before packaging."
        }
    });
    assert!(add_draft_stdin(&repo, &data, &good, "2026-02-01")?
        .status
        .success());
    assert_eq!(
        approve_json(&repo, &data, "draft-how-build", "2026-02-01")?["action"],
        "saved"
    );
    Ok(())
}

#[test]
fn draft_fails_closed_on_secrets_and_personal_details_without_echoing() -> Result<(), Box<dyn Error>>
{
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(&repo.join("src/cfg.rs"), "pub fn load_cfg() {}\n")?;
    let secret = synthetic_gh_token();
    let email = "alice@example.com";
    let home = "/home/alice/secret-repo";

    let cases: [(&str, Value, &str); 4] = [
        ("body", json!(format!("token={secret}")), &secret),
        ("symbol", json!(secret), &secret),
        (
            "email",
            json!(format!("Asked {email} about timeout")),
            email,
        ),
        ("home", json!(format!("Stored under {home}")), home),
    ];
    for (kind, val, needle) in cases {
        let mut p = sample_new_note_payload(
            &format!("why-bad-{kind}"),
            "pub fn load_cfg() {}",
            "Safe body.",
        );
        p["anchor"]["source"] = json!("src/cfg.rs");
        p["note"]["source"] = json!("code:src/cfg.rs");
        p["note"]["pin"] = json!("file=src/cfg.rs");
        match kind {
            "symbol" => p["anchor"]["symbol"] = val,
            "email" => p["provenance"]["why_non_obvious"] = val,
            _ => p["note"]["body"] = val,
        }
        let out = add_draft_stdin(&repo, &data, &p, "2026-02-01")?;
        assert!(!out.status.success(), "expected refusal for {kind}");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!combined.contains(needle), "leaked {kind}: {combined}");
    }

    let (_ri, _cfg, paths) = load_project(&repo, &data)?.ok_or("missing project")?;
    assert!(
        !drafts_dir(&paths.state_dir).exists()
            || fs::read_dir(drafts_dir(&paths.state_dir))?.next().is_none()
    );

    let mut clean = sample_new_note_payload("why-clean", "pub fn load_cfg() {}", "Clean body.");
    clean["draft_id"] = json!("draft-tamper-check");
    clean["anchor"]["source"] = json!("src/cfg.rs");
    clean["note"]["source"] = json!("code:src/cfg.rs");
    clean["note"]["pin"] = json!("file=src/cfg.rs");
    assert!(add_draft_stdin(&repo, &data, &clean, "2026-02-01")?
        .status
        .success());

    let draft_path = drafts_dir(&paths.state_dir).join("draft-tamper-check.json");
    let mut stored: Value = serde_json::from_slice(&fs::read(&draft_path)?)?;
    stored["note"]["body"] = json!(format!("injected {secret}"));
    write_file(&draft_path, &serde_json::to_string_pretty(&stored)?)?;

    let tamper = draft_cmd(
        &repo,
        &data,
        &[
            "approve",
            "--today",
            "2026-02-01",
            "--",
            "draft-tamper-check",
        ],
    )?;
    assert!(!tamper.status.success());
    assert!(!String::from_utf8_lossy(&tamper.stderr).contains(&secret));
    assert!(!paths.notes_dir.join("why-clean.md").exists());
    Ok(())
}

#[test]
fn draft_rejects_bad_quote_and_drift_between_add_and_approve() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(
        &repo.join("src/auth.rs"),
        "pub fn verify() -> bool { true }\n",
    )?;

    let bad_quote = json!({
        "schema_version": 1,
        "draft_id": "draft-bad-quote",
        "proposal_kind": "new_note",
        "provenance": { "origin_type": "agent", "origin_ref": "r-1", "why_non_obvious": "Important." },
        "anchor": { "source": "src/auth.rs" },
        "note": {
            "id": "why-auth",
            "label": "why",
            "source": "code:src/auth.rs",
            "pin": "file=src/auth.rs",
            "quote": "fn nonexistent_quote()",
            "body": "Hallucinated."
        }
    });
    assert!(!add_draft_stdin(&repo, &data, &bad_quote, "2026-02-01")?
        .status
        .success());
    let (_ri, _cfg, paths) = load_project(&repo, &data)?.ok_or("missing project")?;
    assert!(!drafts_dir(&paths.state_dir)
        .join("draft-bad-quote.json")
        .exists());

    let mut good = bad_quote;
    good["draft_id"] = json!("draft-will-drift");
    good["note"]["quote"] = json!("pub fn verify() -> bool { true }");
    assert!(add_draft_stdin(&repo, &data, &good, "2026-02-01")?
        .status
        .success());

    write_file(
        &repo.join("src/auth.rs"),
        "pub fn verify() -> bool { false }\n",
    )?;
    assert!(!draft_cmd(
        &repo,
        &data,
        &["approve", "--today", "2026-02-01", "--", "draft-will-drift"]
    )?
    .status
    .success());
    assert!(!paths.notes_dir.join("why-auth.md").exists());

    let shown = parse_stdout_json(
        &draft_cmd(
            &repo,
            &data,
            &["show", "--format", "json", "--", "draft-will-drift"],
        )?
        .stdout,
    )?;
    assert_eq!(shown["status"], "pending");
    Ok(())
}

#[test]
fn draft_dismiss_preserves_status_across_readd() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(&repo.join("src/lib.rs"), "pub fn entry() {}\n")?;
    let payload = json!({
        "schema_version": 1,
        "draft_id": "draft-to-dismiss",
        "proposal_kind": "new_note",
        "provenance": { "origin_type": "agent", "origin_ref": "r-1", "why_non_obvious": "Dismissed." },
        "anchor": { "source": "src/lib.rs" },
        "note": {
            "id": "why-entry",
            "label": "why",
            "source": "code:src/lib.rs",
            "pin": "file=src/lib.rs",
            "quote": "pub fn entry() {}",
            "body": "Entry note."
        }
    });
    assert!(add_draft_stdin(&repo, &data, &payload, "2026-02-01")?
        .status
        .success());

    let dis1 = parse_stdout_json(
        &draft_cmd(
            &repo,
            &data,
            &["dismiss", "--format", "json", "--", "draft-to-dismiss"],
        )?
        .stdout,
    )?;
    assert_eq!(dis1["outcome"], "dismissed");
    let dis2 = parse_stdout_json(
        &draft_cmd(
            &repo,
            &data,
            &["dismiss", "--format", "json", "--", "draft-to-dismiss"],
        )?
        .stdout,
    )?;
    assert_eq!(dis2["outcome"], "already_dismissed");

    let readd = parse_stdout_json(&add_draft_stdin(&repo, &data, &payload, "2026-02-02")?.stdout)?;
    assert_eq!(readd["outcome"], "skipped_already_triaged");
    assert_eq!(readd["draft"]["status"], "dismissed");
    assert!(!draft_cmd(
        &repo,
        &data,
        &["approve", "--today", "2026-02-02", "--", "draft-to-dismiss"]
    )?
    .status
    .success());

    let listed = parse_stdout_json(
        &draft_cmd(
            &repo,
            &data,
            &["list", "--status", "dismissed", "--format", "json"],
        )?
        .stdout,
    )?;
    assert_eq!(listed["drafts"].as_array().map(Vec::len), Some(1));
    Ok(())
}

#[test]
fn draft_rejects_malformed_inputs_and_oversized_payloads() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(&repo.join("src/lib.rs"), "pub fn entry() {}\n")?;
    let base = json!({
        "schema_version": 1,
        "draft_id": "draft-base",
        "proposal_kind": "new_note",
        "provenance": { "origin_type": "agent", "origin_ref": "r-1", "why_non_obvious": "Check." },
        "anchor": { "source": "src/lib.rs" },
        "note": {
            "id": "why-entry",
            "label": "why",
            "source": "code:src/lib.rs",
            "pin": "file=src/lib.rs",
            "quote": "pub fn entry() {}",
            "body": "Entry note."
        }
    });

    for bad_id in ["../draft-x", "draft-", "draft-UPPER", "-flag"] {
        assert!(!draft_cmd(&repo, &data, &["show", "--", bad_id])?
            .status
            .success());
    }

    let dup_json = br#"{"schema_version":1,"schema_version":1,"proposal_kind":"new_note"}"#;
    assert!(!run_cli_with_stdin(
        &[
            "draft",
            "add",
            "--json",
            "-",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?
        ],
        dup_json,
    )?
    .status
    .success());

    let mut variants = vec![
        base.clone(),
        base.clone(),
        base.clone(),
        base.clone(),
        base.clone(),
        base,
    ];
    variants[0]["trust_tier"] = json!("trusted");
    variants[1]["schema_version"] = json!(2);
    variants[2]["status"] = json!("approved");
    variants[3]["note"]["source"] = json!("code:../escape.rs");
    variants[4]["anchor"]["source"] = json!("../escape.rs");
    variants[5]["anchor"]["source"] = json!("https://example.test/docs");
    variants[5]["note"]["source"] = json!("external:https://example.test/docs");
    variants[5]["note"]["pin"] = json!("web_page=https://example.test/docs");
    for v in &variants {
        assert!(!add_draft_stdin(&repo, &data, v, "2026-02-02")?
            .status
            .success());
    }

    let huge = vec![b' '; MAX_DRAFT_BYTES + 1];
    assert!(!run_cli_with_stdin(
        &[
            "draft",
            "add",
            "--json",
            "-",
            "--repo",
            path_str(&repo)?,
            "--data-dir",
            path_str(&data)?
        ],
        &huge,
    )?
    .status
    .success());
    let huge_file = tmp.path().join("huge.json");
    fs::write(&huge_file, &huge)?;
    assert!(
        !draft_cmd(&repo, &data, &["add", "--json", path_str(&huge_file)?])?
            .status
            .success()
    );
    assert!(run_cli(&["draft", "--help"])?.status.success());
    assert!(run_cli(&["draft", "help", "add"])?.status.success());
    Ok(())
}

#[cfg(unix)]
#[test]
fn draft_rejects_symlinked_file_and_directory() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let (repo, data) = setup_project(tmp.path(), "main")?;
    write_file(&repo.join("src/lib.rs"), "pub fn entry() {}\n")?;
    let payload = json!({
        "schema_version": 1,
        "draft_id": "draft-symlinked",
        "proposal_kind": "new_note",
        "provenance": { "origin_type": "agent", "origin_ref": "r-1", "why_non_obvious": "Check." },
        "anchor": { "source": "src/lib.rs" },
        "note": {
            "id": "why-entry",
            "label": "why",
            "source": "code:src/lib.rs",
            "pin": "file=src/lib.rs",
            "quote": "pub fn entry() {}",
            "body": "Entry note."
        }
    });

    let (_ri, _cfg, paths) = load_project(&repo, &data)?.ok_or("missing project")?;
    let ddir = drafts_dir(&paths.state_dir);
    fs::create_dir_all(&ddir)?;
    let outside = tmp.path().join("outside.json");
    write_file(&outside, &serde_json::to_string(&payload)?)?;
    std::os::unix::fs::symlink(&outside, ddir.join("draft-symlinked.json"))?;

    assert!(
        !draft_cmd(&repo, &data, &["show", "--", "draft-symlinked"])?
            .status
            .success()
    );
    assert!(!draft_cmd(
        &repo,
        &data,
        &["approve", "--today", "2026-02-02", "--", "draft-symlinked"]
    )?
    .status
    .success());
    let listed = parse_stdout_json(
        &draft_cmd(
            &repo,
            &data,
            &["list", "--status", "all", "--format", "json"],
        )?
        .stdout,
    )?;
    assert_eq!(listed["corrupt"].as_array().map(Vec::len), Some(1));

    let (repo2, data2) = setup_project(&tmp.path().join("s2"), "main")?;
    let (_ri2, _cfg2, paths2) = load_project(&repo2, &data2)?.ok_or("missing project2")?;
    let ext_dir = tmp.path().join("ext-drafts");
    fs::create_dir_all(&ext_dir)?;
    std::os::unix::fs::symlink(&ext_dir, drafts_dir(&paths2.state_dir))?;
    assert!(!add_draft_stdin(&repo2, &data2, &payload, "2026-02-02")?
        .status
        .success());
    assert!(!draft_cmd(&repo2, &data2, &["list"])?.status.success());
    Ok(())
}
