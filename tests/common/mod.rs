#![forbid(unsafe_code)]
#![allow(dead_code)] // REASON(2026-12-28): integration tests compile tests/common/mod.rs per test crate and each crate uses a subset of helpers.

use passdown::project::load_project;
use passdown::store::{EventEntry, EventLog};
use serde_json::Value;
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

pub(crate) fn read_events(repo: &Path, data: &Path) -> Result<Vec<EventEntry>, Box<dyn Error>> {
    let (_, _, paths) = load_project(repo, data)?.ok_or("project not found")?;
    Ok(EventLog::new(paths.state_dir.join("events.jsonl")).read_all()?)
}

pub(crate) fn read_status_json(repo: &Path, data: &Path) -> Result<Value, Box<dyn Error>> {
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

pub(crate) fn write_file(path: &Path, content: &str) -> Result<(), Box<dyn Error>> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    Ok(())
}

pub(crate) fn path_str(path: &Path) -> Result<&str, Box<dyn Error>> {
    path.to_str()
        .ok_or_else(|| format!("non-UTF-8 path: {}", path.display()).into())
}

pub(crate) fn make_git_repo(
    root: &Path,
    branch: &str,
    remote_url: Option<&str>,
) -> Result<(), Box<dyn Error>> {
    let git_dir = root.join(".git");
    fs::create_dir_all(&git_dir)?;
    write_file(
        &git_dir.join("HEAD"),
        &format!("ref: refs/heads/{branch}\n"),
    )?;
    if let Some(url) = remote_url {
        write_file(
            &git_dir.join("config"),
            &format!("[remote \"origin\"]\n\turl = {url}\n"),
        )?;
    }
    Ok(())
}

fn base_cli_cmd(args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_passdown"));
    cmd.args(args)
        .env_remove("CURSOR_VERSION")
        .env_remove("CURSOR_TRACE_ID")
        .env_remove("CURSOR_AGENT")
        .env_remove("PASSDOWN_DATA_DIR")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

pub(crate) fn run_cli(args: &[&str]) -> Result<Output, Box<dyn Error>> {
    Ok(base_cli_cmd(args).stdin(Stdio::null()).output()?)
}

pub(crate) fn run_cli_in(cwd: &Path, args: &[&str]) -> Result<Output, Box<dyn Error>> {
    Ok(base_cli_cmd(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .output()?)
}

pub(crate) fn run_cli_with_stdin(
    args: &[&str],
    stdin_bytes: &[u8],
) -> Result<Output, Box<dyn Error>> {
    run_cli_full(args, stdin_bytes, None, &[])
}

pub(crate) fn run_cli_full(
    args: &[&str],
    stdin_bytes: &[u8],
    cwd: Option<&Path>,
    extra_env: &[(&str, &str)],
) -> Result<Output, Box<dyn Error>> {
    let mut cmd = base_cli_cmd(args);
    cmd.stdin(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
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

pub(crate) fn setup_project(
    tmp: &Path,
    branch: &str,
) -> Result<(PathBuf, PathBuf), Box<dyn Error>> {
    let repo = tmp.join("repo");
    let data = tmp.join("data");
    make_git_repo(&repo, branch, Some("ssh://git@example.test/org/demo.git"))?;
    let init = run_cli(&[
        "init",
        "--repo",
        path_str(&repo)?,
        "--data-dir",
        path_str(&data)?,
    ])?;
    assert!(init.status.success());
    Ok((repo, data))
}

pub(crate) fn add_draft_stdin(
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

pub(crate) fn synthetic_gh_token() -> String {
    let prefix = ["gh", "p", "_"].concat();
    let tail = ["a1b2c3", "d4e5f6", "g7h8i9", "j0k1l2"].concat();
    format!("{prefix}{tail}")
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TreeEntry {
    File(Vec<u8>),
    Symlink(PathBuf),
}

pub(crate) fn snapshot_tree(root: &Path) -> Result<BTreeMap<PathBuf, TreeEntry>, Box<dyn Error>> {
    snapshot_tree_ignoring(root, &[])
}

pub(crate) fn snapshot_tree_ignoring(
    root: &Path,
    ignored_file_names: &[&str],
) -> Result<BTreeMap<PathBuf, TreeEntry>, Box<dyn Error>> {
    let mut out = BTreeMap::new();
    walk_tree(root, root, ignored_file_names, &mut out)?;
    Ok(out)
}

fn walk_tree(
    base: &Path,
    dir: &Path,
    ignored_file_names: &[&str],
    out: &mut BTreeMap<PathBuf, TreeEntry>,
) -> Result<(), Box<dyn Error>> {
    if !dir.exists() {
        return Ok(());
    }
    for entry_res in fs::read_dir(dir)? {
        let path = entry_res?.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_dir() {
            walk_tree(base, &path, ignored_file_names, out)?;
        } else if meta.file_type().is_symlink() {
            let rel = path.strip_prefix(base)?.to_path_buf();
            if rel
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| ignored_file_names.contains(&name))
            {
                continue;
            }
            out.insert(rel, TreeEntry::Symlink(fs::read_link(&path)?));
        } else if meta.file_type().is_file() {
            let rel = path.strip_prefix(base)?.to_path_buf();
            if rel
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| ignored_file_names.contains(&name))
            {
                continue;
            }
            out.insert(rel, TreeEntry::File(fs::read(&path)?));
        }
    }
    Ok(())
}
