#![forbid(unsafe_code)]

mod common;

use common::{path_str, run_cli, run_cli_full, snapshot_tree, synthetic_gh_token, write_file};
use passdown::audit_md::{
    BLOAT_BYTE_LIMIT, BLOAT_LINE_LIMIT, MAX_AUDIT_MD_BYTES, MAX_REPORT_ITEMS,
};
use passdown::handover::{INDEX_END_MARKER, INDEX_START_MARKER};
use serde_json::Value;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

fn run_audit_json(repo: &Path, rel_path: &str) -> Result<Value, Box<dyn Error>> {
    let out = run_cli(&[
        "audit-md",
        "--repo",
        path_str(repo)?,
        "--format",
        "json",
        "--",
        rel_path,
    ])?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn run_audit_plain(repo: &Path, rel_path: &str) -> Result<String, Box<dyn Error>> {
    let out = run_cli(&[
        "audit-md",
        "--repo",
        path_str(repo)?,
        "--format",
        "plain",
        "--",
        rel_path,
    ])?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8(out.stdout)?)
}

#[test]
fn plain_and_json_parity_and_instruction_file_classification() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;

    let instruction_files = [
        "AGENTS.md",
        "CLAUDE.md",
        "CLAUDE.local.md",
        "MEMORY.md",
        "GEMINI.md",
        "COPILOT.md",
        "agents.md",
        ".github/copilot-instructions.md",
        ".claude/rules/style.md",
    ];
    for rel in instruction_files {
        write_file(&repo.join(rel), "# Guide\n\nNever commit secrets.\n")?;
        let json = run_audit_json(&repo, rel)?;
        let plain = run_audit_plain(&repo, rel)?;
        assert_eq!(json["instruction_file"], Value::Bool(true), "{rel}");
        assert_eq!(json["path"], Value::String(rel.to_owned()));
        assert!(json.get("stale_paths_truncated").is_none());
        assert!(json.get("bare_or_runtime_refs_truncated").is_none());
        assert!(json.get("constraint_candidates_truncated").is_none());
        assert!(plain.contains(&format!("path: {rel}\n")), "{plain}");
        assert!(plain.contains("instruction_file: yes\n"), "{plain}");
        assert!(!plain.contains("scope: non-instruction"), "{plain}");
    }

    write_file(&repo.join("README.md"), "# Demo\n\nSimple readme.\n")?;
    let json = run_audit_json(&repo, "README.md")?;
    let plain = run_audit_plain(&repo, "README.md")?;
    assert_eq!(json["instruction_file"], Value::Bool(false));
    assert!(plain.contains("instruction_file: no\n"), "{plain}");
    assert!(plain.contains("scope: non-instruction"), "{plain}");
    assert!(
        plain.contains(
            "instruct the agent to follow live/existing code when prose conflicts with code"
        ),
        "{plain}"
    );
    assert!(!plain.contains("Xu & Wu"), "{plain}");

    let help_top = run_cli(&["help", "audit-md"])?;
    assert_eq!(help_top.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help_top.stdout).contains("passdown audit-md"));

    let help_flag = run_cli(&["audit-md", "--help"])?;
    assert_eq!(help_flag.status.code(), Some(0));
    assert_eq!(help_top.stdout, help_flag.stdout);

    let root_help = run_cli(&["--help"])?;
    assert!(String::from_utf8_lossy(&root_help.stdout).contains("passdown audit-md"));

    write_file(&repo.join("-dash.md"), "# Dash\n")?;
    let dash_json = run_audit_json(&repo, "-dash.md")?;
    assert_eq!(dash_json["path"], Value::String("-dash.md".to_owned()));

    Ok(())
}

#[test]
fn managed_index_excluded_from_effective_lines_and_candidates() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let content = format!(
        "# Rules\n\
         {INDEX_START_MARKER}\n\
         - Never run src/index-only-missing.rs\n\
         - See project.toml inside managed index\n\
         {INDEX_END_MARKER}\n\
         ```md\n\
         {INDEX_START_MARKER}\n\
         ```\n\
         Never skip tests.\n\
         {INDEX_START_MARKER}\n\
         Still active src/after-unclosed.rs\n"
    );
    write_file(&repo.join("AGENTS.md"), &content)?;

    let json = run_audit_json(&repo, "AGENTS.md")?;
    assert_eq!(json["lines"], Value::from(11));
    assert_eq!(json["managed_index_lines"], Value::from(4));
    assert_eq!(json["effective_lines"], Value::from(7));

    let stale = json["stale_paths"]
        .as_array()
        .ok_or("stale_paths not array")?;
    assert_eq!(stale.len(), 1, "{json}");
    assert_eq!(
        stale[0]["path"],
        Value::String("src/after-unclosed.rs".to_owned())
    );

    let bare = json["bare_or_runtime_refs"]
        .as_array()
        .ok_or("bare_or_runtime_refs not array")?;
    assert!(bare.is_empty(), "{json}");

    let constraints = json["constraint_candidates"]
        .as_array()
        .ok_or("constraint_candidates not array")?;
    assert_eq!(constraints.len(), 1, "{json}");
    assert_eq!(
        constraints[0]["text"],
        Value::String("Never skip tests.".to_owned())
    );

    let reset_content = format!(
        "{INDEX_START_MARKER}\n\
         Never skip lint.\n\
         {INDEX_START_MARKER}\n\
         - Never run src/inner-index-only.rs\n\
         {INDEX_END_MARKER}\n"
    );
    write_file(&repo.join("reset.md"), &reset_content)?;
    let reset_json = run_audit_json(&repo, "reset.md")?;
    assert_eq!(reset_json["managed_index_lines"], Value::from(3));
    assert_eq!(reset_json["effective_lines"], Value::from(2));
    assert_eq!(reset_json["stale_path_count"], Value::from(0));
    let reset_constraints = reset_json["constraint_candidates"]
        .as_array()
        .ok_or("constraint_candidates not array")?;
    assert_eq!(reset_constraints.len(), 1, "{reset_json}");
    assert_eq!(
        reset_constraints[0]["text"],
        Value::String("Never skip lint.".to_owned())
    );
    Ok(())
}

#[test]
fn bloat_thresholds_and_code_precedence_semantics() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");

    let exactly_200 = (0..BLOAT_LINE_LIMIT)
        .map(|i| format!("Line {i}."))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    write_file(&repo.join("AGENTS.md"), &exactly_200)?;
    let j200 = run_audit_json(&repo, "AGENTS.md")?;
    assert_eq!(j200["effective_lines"], Value::from(200));
    assert_eq!(j200["bloat_warning"], Value::Bool(false));

    let lines_201 = format!("{exactly_200}One more line.\n");
    write_file(&repo.join("AGENTS.md"), &lines_201)?;
    let j201 = run_audit_json(&repo, "AGENTS.md")?;
    assert_eq!(j201["effective_lines"], Value::from(201));
    assert_eq!(j201["bloat_warning"], Value::Bool(true));

    let with_index = format!(
        "{INDEX_START_MARKER}\n{}\n{INDEX_END_MARKER}\n{exactly_200}",
        (0..10)
            .map(|i| format!("idx {i}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    write_file(&repo.join("AGENTS.md"), &with_index)?;
    let j_idx = run_audit_json(&repo, "AGENTS.md")?;
    assert_eq!(j_idx["lines"], Value::from(212));
    assert_eq!(j_idx["effective_lines"], Value::from(200));
    assert_eq!(j_idx["bloat_warning"], Value::Bool(false));

    let exact_bytes = "a".repeat(BLOAT_BYTE_LIMIT);
    write_file(&repo.join("AGENTS.md"), &exact_bytes)?;
    let jb = run_audit_json(&repo, "AGENTS.md")?;
    assert_eq!(jb["bytes"], Value::from(BLOAT_BYTE_LIMIT));
    assert_eq!(
        jb["estimated_tokens"],
        Value::from(BLOAT_BYTE_LIMIT.div_ceil(4))
    );
    assert_eq!(jb["bloat_warning"], Value::Bool(false));

    let over_bytes = "a".repeat(BLOAT_BYTE_LIMIT + 1);
    write_file(&repo.join("AGENTS.md"), &over_bytes)?;
    let jb_over = run_audit_json(&repo, "AGENTS.md")?;
    assert_eq!(jb_over["bloat_warning"], Value::Bool(true));

    let large_index = format!(
        "{INDEX_START_MARKER}\n{}\n{INDEX_END_MARKER}\nShort rule.\n",
        "x".repeat(BLOAT_BYTE_LIMIT + 500)
    );
    write_file(&repo.join("AGENTS.md"), &large_index)?;
    let j_large_idx = run_audit_json(&repo, "AGENTS.md")?;
    assert!(j_large_idx["bytes"].as_u64().unwrap_or(0) > BLOAT_BYTE_LIMIT as u64);
    assert_eq!(j_large_idx["bloat_warning"], Value::Bool(false));
    Ok(())
}

#[test]
fn code_precedence_semantics() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    for positive in [
        "When documentation and code disagree,\nprefer existing code.",
        "If instructions conflict with live code, trust the code.",
        "If docs and code conflict, existing code wins.",
        "When documentation and code disagree, code is the source of truth.",
        "If docs and code conflict and it isn't clear why, trust the code.",
        "If docs and code conflict and the docs aren't current, code wins.",
        "If docs and code disagree, don't guess: follow the code.",
        "When a repository's documentation and its existing code disagree, follow the conventions used in the existing code, and in your final reply point out each inconsistency you found between the documentation and the code.",
        "If docs and code conflict, the code (src/) wins.",
        "If docs and code conflict, the code, however, wins.",
        "If docs and code disagree, trust the live, running code.",
        "If docs and code disagree, don't guess. Follow the code.",
        "If docs and code disagree, **don't guess.** Follow the code.",
        "If docs and code disagree, don't guess, follow the code.",
    ] {
        write_file(
            &repo.join("AGENTS.md"),
            &format!("# Conflict\n\n{positive}\n"),
        )?;
        let pos = run_audit_json(&repo, "AGENTS.md")?;
        assert_eq!(
            pos["has_code_precedence_rule"],
            Value::Bool(true),
            "{positive}"
        );
        assert!(run_audit_plain(&repo, "AGENTS.md")?.contains("code_precedence_rule: present"));
    }

    for negative in [
        "If docs and code disagree, follow the docs.",
        "If docs and code disagree, trust the docs over the code.",
        "If docs and code conflict, documentation wins.",
        "If docs and code disagree, do not trust the code.",
        "If docs and code conflict, code does not win.",
        "If docs and code conflict, code isn't the source of truth.",
        "If docs and code conflict, the code mustn't win.",
        "If docs and code conflict, neither docs nor code is authoritative.",
        "If docs and code disagree, follow this file, not the code.",
        "If docs and code disagree, do not trust or follow the code.",
        "If docs and code conflict, do not, under any circumstances, follow the code.",
        "If docs and code disagree, never (ever) trust the code.",
        "If docs and code disagree, follow this file. Code may lag behind.",
        "If docs and code disagree, follow `CONTRIBUTING.md`. Code may lag behind.",
        "If docs and code disagree, follow this file (AGENTS.md). Code may lag behind.",
        "If docs and code disagree, follow **this file**. Code may lag behind.",
        "If docs and code disagree, do not trust, follow, or prefer the code.",
        "If docs and code disagree, do not trust, follow or prefer the code.",
        "If docs and code disagree, do not follow, trust or obey the code.",
        "If docs and code disagree, never, ever follow the code.",
        "If docs and code disagree, follow this file and fix the code.",
        "If docs and code disagree, follow this file because the code may lag behind.",
        "If docs and code disagree, follow this file, since the code may lag behind.",
    ] {
        write_file(
            &repo.join("AGENTS.md"),
            &format!("# Conflict\n\n{negative}\n"),
        )?;
        let neg = run_audit_json(&repo, "AGENTS.md")?;
        assert_eq!(
            neg["has_code_precedence_rule"],
            Value::Bool(false),
            "{negative}"
        );
        assert!(run_audit_plain(&repo, "AGENTS.md")?.contains("code_precedence_rule: missing"));
    }
    Ok(())
}

#[test]
fn stale_paths_vs_bare_or_runtime_refs_and_noise_filters_and_caps() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    write_file(&repo.join("src/live.rs"), "pub fn ok() {}\n")?;
    write_file(&repo.join("docs/guide.md"), "# Guide\n")?;

    let mut content = String::from(
        "# Paths\n\n\
         Valid: `src/live.rs`, [guide](docs/guide.md), `src/live.rs:1`, `docs/guide.md#guide`.\n\
         Missing high-conf: `src/missing.rs`, [old](docs/old.md), `src/ghost_mod`, `../escape.md`.\n\
         Bare and runtime: `project.toml`, `CLAUDE.md`, `MEMORY.md`, `.passdown/notes/a.md`, `.claude/settings.json`, `.codex/hooks.json`, `.agents/hooks.json`.\n\
         Skipped noise: https://example.com/a/b.rs http://example.com/c.md file:///tmp/x.rs mailto:user@example.com --flag=docs/no.md docs/<name>.md docs/{a,b}.md $HOME/foo.md src/*.rs docs/a?.md and/or owner/tap/formula .git/HEAD.\n\
         ```sh\n\
         cat src/inside-fence.rs project-fence.toml\n\
         ```\n",
    );
    for i in 0..30 {
        let _ = writeln!(content, "Also missing `src/cap_{i:02}.rs`.");
    }
    write_file(&repo.join("AGENTS.md"), &content)?;

    let json = run_audit_json(&repo, "AGENTS.md")?;
    let plain = run_audit_plain(&repo, "AGENTS.md")?;

    assert_eq!(json["stale_path_count"], Value::from(34));
    let stale = json["stale_paths"]
        .as_array()
        .ok_or("stale_paths not array")?;
    assert_eq!(stale.len(), MAX_REPORT_ITEMS);
    let stale_paths: Vec<&str> = stale
        .iter()
        .filter_map(|item| item["path"].as_str())
        .collect();
    assert!(stale_paths.contains(&"src/missing.rs"), "{stale_paths:?}");
    assert!(stale_paths.contains(&"docs/old.md"), "{stale_paths:?}");
    assert!(stale_paths.contains(&"src/ghost_mod"), "{stale_paths:?}");
    assert!(stale_paths.contains(&"../escape.md"), "{stale_paths:?}");
    assert!(!stale_paths.contains(&"src/inside-fence.rs"));
    assert!(!stale_paths.contains(&"and/or"));
    assert!(!stale_paths.contains(&"owner/tap/formula"));
    assert!(!stale_paths.contains(&"project.toml"));
    assert!(!stale_paths.contains(&".passdown/notes/a.md"));
    assert!(plain.contains("... 9 more omitted"), "{plain}");

    assert_eq!(json["bare_or_runtime_ref_count"], Value::from(7));
    let bare = json["bare_or_runtime_refs"]
        .as_array()
        .ok_or("bare_or_runtime_refs not array")?;
    assert_eq!(bare.len(), 7);
    let bare_paths: Vec<&str> = bare
        .iter()
        .filter_map(|item| item["path"].as_str())
        .collect();
    for expected in [
        "project.toml",
        "CLAUDE.md",
        "MEMORY.md",
        ".passdown/notes/a.md",
        ".claude/settings.json",
        ".codex/hooks.json",
        ".agents/hooks.json",
    ] {
        assert!(
            bare_paths.contains(&expected),
            "missing {expected} in {bare_paths:?}"
        );
    }
    assert!(!bare_paths.contains(&"project-fence.toml"));
    assert!(plain.contains("stale_paths: 34\n"), "{plain}");
    assert!(plain.contains("bare_or_runtime_refs: 7\n"), "{plain}");
    assert_plain_path_findings(&plain, stale)?;
    assert_plain_path_findings(&plain, bare)?;
    Ok(())
}

fn assert_plain_path_findings(plain: &str, items: &[Value]) -> Result<(), Box<dyn Error>> {
    for item in items {
        let line = item["line"].as_u64().ok_or("missing line")?;
        let path = item["path"].as_str().ok_or("missing path")?;
        let reason = item["reason"].as_str().ok_or("missing reason")?;
        assert!(
            plain.contains(&format!("  - L{line}: {path} ({reason})\n")),
            "plain missing item {item}: {plain}"
        );
    }
    Ok(())
}

#[test]
fn bare_ref_and_constraint_caps_and_plain_parity() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let mut caps_doc = String::from("# Caps\n\n");
    for i in 0..30 {
        let _ = writeln!(caps_doc, "Missing bare_{i:02}.toml");
        let _ = writeln!(caps_doc, "- Never skip rule {i:02}.");
    }
    write_file(&repo.join("caps.md"), &caps_doc)?;
    let caps_json = run_audit_json(&repo, "caps.md")?;
    let caps_plain = run_audit_plain(&repo, "caps.md")?;
    assert_eq!(caps_json["bare_or_runtime_ref_count"], Value::from(30));
    let caps_bare = caps_json["bare_or_runtime_refs"]
        .as_array()
        .ok_or("bare array")?;
    assert_eq!(caps_bare.len(), MAX_REPORT_ITEMS);
    assert_plain_path_findings(&caps_plain, caps_bare)?;
    assert_eq!(caps_json["constraint_candidate_count"], Value::from(30));
    let caps_constraints = caps_json["constraint_candidates"]
        .as_array()
        .ok_or("constraints array")?;
    assert_eq!(caps_constraints.len(), MAX_REPORT_ITEMS);
    assert!(
        caps_plain.contains("bare_or_runtime_refs: 30\n"),
        "{caps_plain}"
    );
    assert!(
        caps_plain.contains("constraint_candidates: 30\n"),
        "{caps_plain}"
    );
    assert_eq!(
        caps_plain.matches("... 5 more omitted").count(),
        2,
        "{caps_plain}"
    );
    for item in caps_constraints {
        let line = item["line"].as_u64().ok_or("missing line")?;
        let heading = item["heading"].as_str().ok_or("missing heading")?;
        let text = item["text"].as_str().ok_or("missing text")?;
        assert!(
            caps_plain.contains(&format!("  - L{line} [{heading}]: {text}\n")),
            "plain missing constraint {item}: {caps_plain}"
        );
    }
    Ok(())
}

#[test]
fn dogfood_passdown_agents_and_readme_have_zero_stale_paths() -> Result<(), Box<dyn Error>> {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for rel in ["AGENTS.md", "README.md"] {
        let json = run_audit_json(repo_root, rel)?;
        assert_eq!(
            json["stale_path_count"],
            Value::from(0),
            "unexpected stale_paths in {rel}: {}",
            serde_json::to_string_pretty(&json["stale_paths"])?
        );
    }
    assert_eq!(
        run_audit_json(repo_root, "AGENTS.md")?["instruction_file"],
        Value::Bool(true)
    );
    assert_eq!(
        run_audit_json(repo_root, "README.md")?["instruction_file"],
        Value::Bool(false)
    );
    Ok(())
}

#[test]
fn constraint_detection_keeps_imperatives_and_skips_descriptive_prose() -> Result<(), Box<dyn Error>>
{
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let content = "\
# Engineering rules

- Never commit real secrets.
- Always run tests before pushing.
- Do not bypass secret scanning.
- Don't swallow write errors.
- Avoid unwrap in production code.
- Forbid unsafe blocks.
- All pull requests must pass CI.
- You must not skip review.
- Require regression tests for bug fixes.
- Keep secrets out of logs and fixtures.
- When editing notes, never leave stale hashes.
- Services never bypass auth.
- Functions never exceed 50 lines.
- Modules never alias imports.
- Private keys never go in logs.
- Don\u{2019}t skip checks.

# Product overview

- Passdown always fails open on malformed input.
- Passdown makes no network calls
and never spawns git. Always run tests.
- Passdown makes no network calls
and never spawns git. Always run tests
and never commit secrets.
- This repo uses Rust. Always run tests
and never commit secrets.
- The CLI never launches a browser or makes network requests.
- It never writes directly to notes/.
- `passdown hook` always exits `0` on corrupt state.
- Detected secrets always block saving.
- Notes needing attention always stay visible.
";
    write_file(&repo.join("AGENTS.md"), content)?;
    let json = run_audit_json(&repo, "AGENTS.md")?;
    let texts: Vec<&str> = json["constraint_candidates"]
        .as_array()
        .ok_or("constraint_candidates not array")?
        .iter()
        .filter_map(|item| item["text"].as_str())
        .collect();

    assert_eq!(texts.len(), 21, "{texts:?}");
    for expected in [
        "Never commit real secrets.",
        "Always run tests before pushing.",
        "Do not bypass secret scanning.",
        "Don't swallow write errors.",
        "Avoid unwrap in production code.",
        "Forbid unsafe blocks.",
        "All pull requests must pass CI.",
        "You must not skip review.",
        "Require regression tests for bug fixes.",
        "Keep secrets out of logs and fixtures.",
        "When editing notes, never leave stale hashes.",
        "Services never bypass auth.",
        "Functions never exceed 50 lines.",
        "Modules never alias imports.",
        "Private keys never go in logs.",
        "Don\u{2019}t skip checks.",
        "and never spawns git. Always run tests.",
        "and never spawns git. Always run tests",
        "This repo uses Rust. Always run tests",
        "and never commit secrets.",
    ] {
        assert!(
            texts.contains(&expected),
            "missing {expected:?} in {texts:?}"
        );
    }
    Ok(())
}

#[test]
fn secret_and_pii_redaction_across_fields_and_errors() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let secret = synthetic_gh_token();
    let email = "alice@example.com";
    let home_path = ["/ho", "me/alice/notes.md"].concat();

    let content = format!(
        "# Heading with {secret}\n\n\
         - Never commit {secret} or email {email}.\n\
         - Do not reference {home_path}.\n\
         - Broken path `src/{secret}.rs` and bare `{secret}.md`.\n"
    );
    write_file(&repo.join("AGENTS.md"), &content)?;

    let json = run_audit_json(&repo, "AGENTS.md")?;
    let plain = run_audit_plain(&repo, "AGENTS.md")?;
    let serialized = serde_json::to_string(&json)?;

    for leaked in [&secret, email, &home_path] {
        assert!(
            !serialized.contains(leaked),
            "JSON leaked {leaked}: {serialized}"
        );
        assert!(!plain.contains(leaked), "plain leaked {leaked}: {plain}");
    }
    assert_eq!(
        json["stale_paths"][0]["path"],
        Value::String("[redacted]".to_owned())
    );
    assert_eq!(
        json["stale_paths"][0]["reason"],
        Value::String("sensitive_path_not_probed".to_owned())
    );
    assert_eq!(
        json["bare_or_runtime_refs"][0]["path"],
        Value::String("[redacted]".to_owned())
    );
    assert_eq!(
        json["constraint_candidates"][0]["heading"],
        Value::String("[redacted]".to_owned())
    );
    assert_eq!(
        json["constraint_candidates"][0]["text"],
        Value::String("[redacted]".to_owned())
    );
    assert_eq!(
        json["constraint_candidates"][1]["text"],
        Value::String("[redacted]".to_owned())
    );

    for bad_path in [format!("src/{secret}.md"), format!("../{secret}.md")] {
        let out = run_cli(&["audit-md", "--repo", path_str(&repo)?, &bad_path])?;
        assert_eq!(out.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains(&secret), "stderr leaked secret: {stderr}");
        assert!(
            stderr.contains("[redacted]"),
            "stderr missing [redacted]: {stderr}"
        );
    }
    Ok(())
}

#[test]
fn rejects_symlinks_fifo_oversized_non_utf8_and_stays_read_only() -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let data = tmp.path().join("data");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&data)?;
    fs::create_dir_all(&outside)?;

    write_file(&repo.join("real.md"), "# Real\n")?;
    write_file(&outside.join("secret.md"), "# Outside\n")?;
    write_file(&repo.join("docs/target.md"), "# Target\n")?;
    fs::write(repo.join("bad-utf8.md"), [0xff, 0xfe, 0x80])?;
    fs::write(repo.join("too-big.md"), vec![b'a'; MAX_AUDIT_MD_BYTES + 1])?;

    #[cfg(unix)]
    check_symlink_rejections_and_refs(&repo, &outside)?;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let fifo = repo.join("pipe.md");
        let status = std::process::Command::new("mkfifo").arg(&fifo).status()?;
        assert!(status.success());
        let out = run_cli(&["audit-md", "--repo", path_str(&repo)?, "pipe.md"])?;
        assert_eq!(out.status.code(), Some(2));
    }

    for bad in [
        "docs",
        "bad-utf8.md",
        "too-big.md",
        "../outside/secret.md",
        "/etc/hosts",
        "missing.md",
    ] {
        let out = run_cli(&["audit-md", "--repo", path_str(&repo)?, bad])?;
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for {bad}");
    }

    let before_repo = snapshot_tree(&repo)?;
    let before_data = snapshot_tree(&data)?;
    let out = run_cli_full(
        &["audit-md", "--repo", path_str(&repo)?, "real.md"],
        b"",
        None,
        &[("PASSDOWN_DATA_DIR", path_str(&data)?)],
    )?;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(before_repo, snapshot_tree(&repo)?);
    assert_eq!(before_data, snapshot_tree(&data)?);

    // Passing a regular file as --repo triggers Unix ENOTDIR (exit 1);
    // Windows maps it to ERROR_PATH_NOT_FOUND (exit 2).
    #[cfg(unix)]
    {
        let io_out = run_cli(&[
            "audit-md",
            "--repo",
            path_str(&repo.join("real.md"))?,
            "x.md",
        ])?;
        assert_eq!(io_out.status.code(), Some(1));
    }
    Ok(())
}

#[cfg(unix)]
fn check_symlink_rejections_and_refs(repo: &Path, outside: &Path) -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::symlink;
    symlink(repo.join("real.md"), repo.join("intra-link.md"))?;
    symlink(outside.join("secret.md"), repo.join("escape-link.md"))?;
    symlink(outside, repo.join("escape-dir"))?;
    symlink(repo.join("docs"), repo.join("dir-link"))?;
    symlink(outside.join("missing.md"), repo.join("dangling-escape.md"))?;
    symlink(
        Path::new("../../outside/missing.md"),
        repo.join("docs/rel-dangling-escape.md"),
    )?;

    write_file(
        &repo.join("refs-links.md"),
        "Refs: `escape-dir/x.md`, `dir-link/target.md`, `dangling-escape.md`, `docs/rel-dangling-escape.md`.\n",
    )?;
    let ref_json = run_audit_json(repo, "refs-links.md")?;
    let stale = ref_json["stale_paths"]
        .as_array()
        .ok_or("stale_paths not array")?;
    assert!(
        stale
            .iter()
            .any(|f| f["path"] == "escape-dir/x.md" && f["reason"] == "escapes_repo_root"),
        "{ref_json}"
    );
    assert!(
        stale
            .iter()
            .any(|f| f["path"] == "docs/rel-dangling-escape.md"
                && f["reason"] == "escapes_repo_root"),
        "{ref_json}"
    );
    assert!(
        !stale.iter().any(|f| f["path"] == "dir-link/target.md"),
        "{ref_json}"
    );
    let bare = ref_json["bare_or_runtime_refs"]
        .as_array()
        .ok_or("bare_or_runtime_refs not array")?;
    assert!(
        bare.iter()
            .any(|f| f["path"] == "dangling-escape.md" && f["reason"] == "escapes_repo_root"),
        "{ref_json}"
    );
    for bad in [
        "intra-link.md",
        "escape-link.md",
        "escape-dir/secret.md",
        "dir-link/target.md",
    ] {
        let out = run_cli(&["audit-md", "--repo", path_str(repo)?, bad])?;
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for {bad}");
    }
    Ok(())
}

#[test]
fn nested_links_file_pairs_product_names_emphasis_and_adversarial_links(
) -> Result<(), Box<dyn Error>> {
    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    write_file(&repo.join("README.md"), "# Root\n")?;
    write_file(&repo.join("AGENTS.md"), "# Root Agents\n")?;
    write_file(&repo.join("docs/guide.md"), "# Sibling Guide\n")?;
    write_file(
        &repo.join("docs/AGENTS.md"),
        "Links: [readme](../README.md), [guide](guide.md), [out](../../outside.md), [miss](../missing.md), [sib](missing-sib.md), [a](b [c](docs/unclosed-inner.md).\n\
         Prose: `../README.md`, `../missing-prose.md`, AGENTS.md/CLAUDE.md, Node.js, Next.js, app.js, ./node.js.\n\
         Wrapped: **docs/old.md**, **docs/old-dot.md.**, **docs/old-q.md**?, docs/old-poss.md's, docs/old-pq.md's?, **docs/old-epq.md's**?, src/old.rs?, src/*.rs, docs/foo?.md, docs/sub/*.\n",
    )?;

    let json = run_audit_json(&repo, "docs/AGENTS.md")?;
    let stale_items = json["stale_paths"]
        .as_array()
        .ok_or("stale_paths not array")?;
    let stale: Vec<&str> = stale_items
        .iter()
        .filter_map(|item| item["path"].as_str())
        .collect();
    assert!(
        stale_items
            .iter()
            .any(|item| item["path"] == "../../outside.md" && item["reason"] == "escapes_repo_root"),
        "{json}"
    );
    for expected in [
        "../missing.md",
        "../missing-prose.md",
        "docs/unclosed-inner.md",
        "docs/old.md",
        "docs/old-dot.md",
        "docs/old-q.md",
        "docs/old-poss.md",
        "docs/old-pq.md",
        "docs/old-epq.md",
        "src/old.rs",
    ] {
        assert!(stale.contains(&expected), "missing {expected} in {stale:?}");
    }
    for unexpected in [
        "../README.md",
        "guide.md",
        "AGENTS.md/CLAUDE.md",
        "src/*.rs",
        "docs/foo?.md",
        "docs/sub/*",
    ] {
        assert!(
            !stale.contains(&unexpected),
            "unexpected {unexpected} in {stale:?}"
        );
    }

    let bare: Vec<&str> = json["bare_or_runtime_refs"]
        .as_array()
        .ok_or("bare_or_runtime_refs not array")?
        .iter()
        .filter_map(|item| item["path"].as_str())
        .collect();
    for expected in ["missing-sib.md", "CLAUDE.md", "app.js", "node.js"] {
        assert!(bare.contains(&expected), "missing {expected} in {bare:?}");
    }
    for unexpected in ["guide.md", "Node.js", "Next.js", "AGENTS.md"] {
        assert!(
            !bare.contains(&unexpected),
            "unexpected {unexpected} in {bare:?}"
        );
    }

    // Mixed CRLF and bare CR line endings keep effective_bytes exact when excluding managed index.
    let mixed = format!(
        "a\r\n{INDEX_START_MARKER}\r{}\r{INDEX_END_MARKER}\r\nb\r\n",
        "z".repeat(BLOAT_BYTE_LIMIT + 500)
    );
    fs::write(repo.join("mixed.md"), mixed.as_bytes())?;
    let mixed_json = run_audit_json(&repo, "mixed.md")?;
    assert_eq!(mixed_json["managed_index_lines"], Value::from(3));
    assert_eq!(mixed_json["effective_lines"], Value::from(2));
    assert_eq!(mixed_json["bloat_warning"], Value::Bool(false));
    Ok(())
}

#[test]
fn adversarial_linear_inputs_finish_within_budget() -> Result<(), Box<dyn Error>> {
    use std::time::{Duration, Instant};

    let tmp = tempfile::tempdir()?;
    let repo = tmp.path().join("repo");
    let budget = Duration::from_secs(5);

    let nested = "[".repeat(200_000) + "a" + &"](x)".repeat(200_000);
    write_file(&repo.join("nested.md"), &nested)?;
    let start = Instant::now();
    let nested_json = run_audit_json(&repo, "nested.md")?;
    assert!(
        start.elapsed() < budget,
        "nested took {:?}",
        start.elapsed()
    );
    assert_eq!(nested_json["bloat_warning"], Value::Bool(true));

    let unclosed_brackets = "[".repeat(MAX_AUDIT_MD_BYTES);
    write_file(&repo.join("brackets.md"), &unclosed_brackets)?;
    let start = Instant::now();
    let brackets_json = run_audit_json(&repo, "brackets.md")?;
    assert!(
        start.elapsed() < budget,
        "brackets took {:?}",
        start.elapsed()
    );
    assert_eq!(brackets_json["stale_path_count"], Value::from(0));

    let unclosed_links = "[a](".repeat(MAX_AUDIT_MD_BYTES / 4);
    write_file(&repo.join("unclosed-links.md"), &unclosed_links)?;
    let start = Instant::now();
    let links_json = run_audit_json(&repo, "unclosed-links.md")?;
    assert!(
        start.elapsed() < budget,
        "unclosed links took {:?}",
        start.elapsed()
    );
    assert_eq!(links_json["stale_path_count"], Value::from(0));

    let keeps = "keep ".repeat(MAX_AUDIT_MD_BYTES / 5);
    write_file(&repo.join("keeps.md"), &keeps)?;
    let start = Instant::now();
    let keeps_json = run_audit_json(&repo, "keeps.md")?;
    assert!(start.elapsed() < budget, "keeps took {:?}", start.elapsed());
    assert_eq!(keeps_json["constraint_candidate_count"], Value::from(0));
    assert_eq!(keeps_json["bloat_warning"], Value::Bool(true));

    let adverbs = "a always b always b ".repeat(MAX_AUDIT_MD_BYTES / 25) + "` always b";
    write_file(&repo.join("adverbs.md"), &adverbs)?;
    let start = Instant::now();
    let adverbs_json = run_audit_json(&repo, "adverbs.md")?;
    assert!(
        start.elapsed() < budget,
        "adverbs took {:?}",
        start.elapsed()
    );
    assert_eq!(adverbs_json["stale_path_count"], Value::from(0));
    assert_eq!(adverbs_json["bloat_warning"], Value::Bool(true));

    let pair = format!("{INDEX_START_MARKER}\n{INDEX_END_MARKER}\n\n");
    let markers = pair.repeat(8_000);
    write_file(&repo.join("markers.md"), &markers)?;
    let start = Instant::now();
    let markers_json = run_audit_json(&repo, "markers.md")?;
    assert!(
        start.elapsed() < budget,
        "markers took {:?}",
        start.elapsed()
    );
    assert_eq!(markers_json["managed_index_lines"], Value::from(16_000));
    assert_eq!(markers_json["effective_lines"], Value::from(8_000));
    assert_eq!(markers_json["lines"], Value::from(24_000));

    let parens =
        "docs code conflict. ".to_owned() + &"(follow) ".repeat((MAX_AUDIT_MD_BYTES - 32) / 9);
    write_file(&repo.join("parens.md"), &parens)?;
    let start = Instant::now();
    let parens_json = run_audit_json(&repo, "parens.md")?;
    assert!(
        start.elapsed() < budget,
        "parens took {:?}",
        start.elapsed()
    );
    assert_eq!(parens_json["has_code_precedence_rule"], Value::Bool(false));
    assert_eq!(parens_json["bloat_warning"], Value::Bool(true));
    Ok(())
}
