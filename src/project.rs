#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::sanitize::sanitize_single_line_capped;
use crate::section::sha256_hex;

const MAX_ANCESTOR_WALK: usize = 128;
const MAX_GIT_META_BYTES: usize = 64 * 1024;
const MAX_GIT_CONFIG_BYTES: usize = 1_048_576;
const MAX_PROJECT_CONFIG_BYTES: usize = 64 * 1024;
const PROJECT_ID_HEX_LEN: usize = 16;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Errors returned while discovering repositories, validating storage paths,
/// or reading/writing the opt-in project registry.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProjectError {
    #[error("I/O error: {0}")]
    Io(String),

    #[error("path is not inside a git repository: {0}")]
    NotARepository(PathBuf),

    #[error("invalid git metadata at {path}: {reason}")]
    InvalidGitMetadata { path: PathBuf, reason: String },

    #[error("could not determine a Passdown data directory from arguments or environment")]
    DataDirUnavailable,

    #[error("refusing to store Passdown data on network filesystem ({fs_type}) at {path}")]
    NetworkFilesystem { path: PathBuf, fs_type: String },

    #[error("invalid project configuration at {path}: {reason}")]
    InvalidProjectConfig { path: PathBuf, reason: String },

    #[error("refusing to store Passdown data inside repository {repo_path} (resolved data directory: {data_path})")]
    DataDirInsideRepository {
        data_path: PathBuf,
        repo_path: PathBuf,
    },
}

/// Discovered git repository metadata computed purely from the filesystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoInfo {
    pub worktree_root: PathBuf,
    pub git_dir: PathBuf,
    pub common_dir: PathBuf,
    pub branch: Option<String>,
    /// Normalized remote URL (any embedded userinfo/credentials stripped).
    pub remote_url: Option<String>,
    pub project_id: String,
}

/// Opt-in project registry configuration stored in `<data_dir>/projects/<project_id>/project.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectConfig {
    pub project_id: String,
    pub enabled: bool,
    #[serde(default)]
    pub remote_url: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub external_notes_dir: Option<String>,
    #[serde(default)]
    pub dismissed_review_ids: Vec<String>,
}

/// Resolved data directory layout for a single Passdown project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectPaths {
    pub project_id: String,
    pub root_dir: PathBuf,
    pub notes_dir: PathBuf,
    pub state_dir: PathBuf,
}

impl ProjectPaths {
    /// Path to the project's opt-in `project.toml` file.
    #[must_use]
    pub fn config_path(&self) -> PathBuf {
        self.root_dir.join("project.toml")
    }
}

/// Discover git repository metadata starting at `start` without spawning `git`.
///
/// Walks upward through at most 128 ancestors looking for a `.git` directory
/// or `.git` file (`gitdir: ...`), resolves linked worktree `commondir`, reads
/// `<gitdir>/HEAD` for the active branch, and reads `<commondir>/config` for
/// the primary remote URL.
///
/// Returns `Ok(None)` when `start` does not exist or has no `.git` ancestor.
///
/// # Errors
///
/// Returns [`ProjectError`] on malformed `.git` pointers or unexpected I/O errors.
pub fn discover_repo(start: &Path) -> Result<Option<RepoInfo>, ProjectError> {
    let canonical_start = match fs::canonicalize(start) {
        Ok(path) => path,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(ProjectError::Io(format!(
                "cannot resolve path {}: {err}",
                crate::secrets::sanitize_or_redact_secret(
                    "path",
                    &start.display().to_string(),
                    240,
                    "[redacted]"
                )
            )));
        }
    };

    let start_dir = if canonical_start.is_file() {
        match canonical_start.parent() {
            Some(parent) => parent.to_path_buf(),
            None => return Ok(None),
        }
    } else {
        canonical_start
    };

    let mut current: Option<&Path> = Some(start_dir.as_path());
    for _ in 0..MAX_ANCESTOR_WALK {
        let Some(dir) = current else {
            break;
        };
        let dot_git = dir.join(".git");
        match fs::symlink_metadata(&dot_git) {
            Ok(_) => return load_repo_at(dir, &dot_git).map(Some),
            Err(err) if err.kind() == ErrorKind::NotFound => {
                current = dir.parent();
            }
            Err(err) => {
                return Err(ProjectError::Io(format!(
                    "cannot inspect {}: {err}",
                    crate::secrets::sanitize_or_redact_secret(
                        "path",
                        &dot_git.display().to_string(),
                        240,
                        "[redacted]"
                    )
                )));
            }
        }
    }

    Ok(None)
}

/// Canonicalize a git remote URL or already-normalized `host[:port]/path`
/// identifier so equivalent SSH, HTTPS, HTTP, and `git://` remotes yield the
/// exact same identifier.
///
/// Strips `userinfo@`, default ports (`:22` for `ssh`, `:443` for `https`,
/// `:80` for `http`), trailing `/`, and trailing `.git`, and lowercases host
/// and path on network URLs while preserving non-default ports. Recognized
/// local filesystem paths (including `file://` URLs and Windows drive paths)
/// preserve case. Raw Git config remotes are parsed via
/// `normalize_git_remote_url` so suffixless relative paths also preserve case.
#[must_use]
pub fn normalize_remote_url(raw: &str) -> String {
    normalize_remote_url_opt(raw, None, false)
}

/// Canonicalize a git remote URL or already-normalized `host[:port]/path`
/// identifier, resolving relative local remotes (such as `../origin.git` or
/// `./repo`) against `base_dir`.
///
/// Network URLs (`https://`, `http://`, `ssh://`, `git://`, SCP `user@host:path`)
/// are normalized identically to [`normalize_remote_url`]. Local filesystem paths
/// resolve via `fs::canonicalize` when present (falling back to lexical cleaning
/// when absent), strip optional trailing `/` and `.git`, and preserve case.
#[must_use]
pub fn normalize_remote_url_with_base(raw: &str, base_dir: &Path) -> String {
    let base = (!base_dir.as_os_str().is_empty()).then_some(base_dir);
    normalize_remote_url_opt(raw, base, false)
}

/// Parse a raw Git remote URL from `.git/config`, treating suffixless bare
/// paths (such as `vendor/Origin`) as local filesystem remotes relative to
/// `base_dir` while preserving case.
fn normalize_git_remote_url(raw: &str, base_dir: &Path) -> String {
    let base = (!base_dir.as_os_str().is_empty()).then_some(base_dir);
    normalize_remote_url_opt(raw, base, true)
}

/// Compute the path-based fallback project identifier for `common_dir`
/// (equivalent to [`compute_project_id`] with `remote_url = None`).
#[must_use]
pub fn legacy_path_project_id(common_dir: &Path) -> String {
    compute_project_id(None, common_dir)
}

/// Compute the stable 16-character lowercase hex project identifier.
///
/// Uses `remote:<normalized>` when a non-empty remote URL is available;
/// otherwise falls back to `path:<canonical-common-dir-utf8>`.
#[must_use]
pub fn compute_project_id(remote_url: Option<&str>, common_dir: &Path) -> String {
    let base_dir = remote_base_dir(common_dir, false);
    let normalized = remote_url
        .map(|raw| normalize_git_remote_url(raw, base_dir))
        .filter(|normalized| !normalized.is_empty());
    project_id_from_normalized_remote(normalized.as_deref(), common_dir)
}

fn project_id_from_normalized_remote(normalized_remote: Option<&str>, common_dir: &Path) -> String {
    let input = if let Some(normalized) = normalized_remote.filter(|s| !s.is_empty()) {
        format!("remote:{normalized}")
    } else {
        let resolved = fs::canonicalize(common_dir).unwrap_or_else(|_| common_dir.to_path_buf());
        format!("path:{}", resolved.to_string_lossy())
    };
    let digest = sha256_hex(input.as_bytes());
    digest.chars().take(PROJECT_ID_HEX_LEN).collect()
}

/// Resolve the Passdown data directory from an optional explicit override or
/// standard environment variables.
///
/// Precedence:
/// 1. `override_dir` (when provided and non-empty)
/// 2. `PASSDOWN_DATA_DIR` (when non-empty)
/// 3. `XDG_DATA_HOME/passdown` (when non-empty and absolute)
/// 4. Platform default (`$HOME/.local/share/passdown` on Linux/Unix,
///    `$HOME/Library/Application Support/passdown` on macOS,
///    `%LOCALAPPDATA%\passdown` or `%APPDATA%\passdown` on Windows)
///
/// # Errors
///
/// Returns [`ProjectError::DataDirUnavailable`] when no override or usable
/// environment variable is set.
pub fn resolve_data_dir(override_dir: Option<&Path>) -> Result<PathBuf, ProjectError> {
    resolve_data_dir_with_env(override_dir, |key| std::env::var_os(key))
}

/// Same as [`resolve_data_dir`], accepting a custom environment lookup for
/// deterministic testing without mutating process environment variables.
///
/// # Errors
///
/// Returns [`ProjectError::DataDirUnavailable`] when no override or usable
/// environment variable is set.
pub fn resolve_data_dir_with_env<F>(
    override_dir: Option<&Path>,
    lookup: F,
) -> Result<PathBuf, ProjectError>
where
    F: Fn(&str) -> Option<OsString>,
{
    if let Some(dir) = override_dir {
        if is_non_empty_os(dir.as_os_str()) {
            return Ok(dir.to_path_buf());
        }
    }

    if let Some(val) = lookup("PASSDOWN_DATA_DIR").filter(|v| is_non_empty_os(v)) {
        return Ok(PathBuf::from(val));
    }

    if let Some(val) = lookup("XDG_DATA_HOME").filter(|v| is_non_empty_os(v)) {
        let candidate = PathBuf::from(val);
        if candidate.is_absolute() {
            return Ok(candidate.join("passdown"));
        }
    }

    platform_default_data_dir(lookup).ok_or(ProjectError::DataDirUnavailable)
}

/// Verify that `path` is not located on a network filesystem (such as NFS,
/// CIFS/SMB, SSHFS, DAVFS, or 9P).
///
/// On Linux, inspects `/proc/mounts` using longest matching mount-point prefix.
/// On other platforms, returns `Ok(())`.
///
/// # Errors
///
/// Returns [`ProjectError::NetworkFilesystem`] when `path` resides on a
/// network mount, or [`ProjectError::Io`] on unexpected resolution errors.
pub fn check_not_network_fs(path: &Path) -> Result<(), ProjectError> {
    #[cfg(target_os = "linux")]
    {
        let (resolved, _) = resolve_intended_path(path)?;
        let mounts = match read_bounded_utf8(Path::new("/proc/mounts"), MAX_GIT_CONFIG_BYTES) {
            Ok(text) => text,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(ProjectError::Io(format!("cannot read /proc/mounts: {err}")));
            }
        };
        if let Some(fs_type) = parse_mounts_network_fs(&mounts, &resolved) {
            return Err(ProjectError::NetworkFilesystem {
                path: resolved,
                fs_type,
            });
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        Ok(())
    }
}

/// Parse `/proc/mounts`-formatted content and return `true` when the longest
/// matching mount-point prefix for `target` uses a network filesystem.
#[must_use]
pub fn parse_mounts_is_network(mounts_content: &str, target: &Path) -> bool {
    parse_mounts_network_fs(mounts_content, target).is_some()
}

/// Construct the canonical directory paths for a project under `data_dir`.
#[must_use]
pub fn project_paths(data_dir: &Path, project_id: &str) -> ProjectPaths {
    let root_dir = data_dir.join("projects").join(project_id);
    ProjectPaths {
        project_id: project_id.to_owned(),
        notes_dir: root_dir.join("notes"),
        state_dir: root_dir.join("state"),
        root_dir,
    }
}

/// Resolve the active project ID, paths, and existing config for `repo`.
///
/// When `repo` has a remote URL and a legacy path-based `project.toml` exists
/// for `repo.common_dir`, the legacy project takes precedence over the
/// remote-based ID so adding a remote or initializing a second clone does not
/// hide existing notes, wrong markers, or withdrawn tombstones.
fn select_project_slot(
    data_dir: &Path,
    repo: &RepoInfo,
) -> Result<(String, ProjectPaths, Option<ProjectConfig>), ProjectError> {
    if repo.remote_url.is_some() {
        let legacy_id = legacy_path_project_id(&repo.common_dir);
        if legacy_id != repo.project_id {
            let legacy_paths = project_paths(data_dir, &legacy_id);
            if let Some(legacy_cfg) = read_project_config(&legacy_paths.config_path(), &legacy_id)?
            {
                return Ok((legacy_id, legacy_paths, Some(legacy_cfg)));
            }
        }
    }
    let paths = project_paths(data_dir, &repo.project_id);
    let existing = read_project_config(&paths.config_path(), &repo.project_id)?;
    Ok((repo.project_id.clone(), paths, existing))
}

/// Opt a repository into Passdown storage under `data_dir`.
///
/// Validates that `repo_root` is inside a git repository and that `data_dir`
/// is not on a network filesystem, then atomically creates `project.toml`,
/// `notes/`, and `state/` under `<data_dir>/projects/<project_id>/`.
///
/// Idempotent when called again on an already-initialized project, and never
/// writes any file inside the repository checkout. When a legacy path-based
/// project already exists for this checkout (even after a remote is added),
/// reuses and re-enables it instead of creating a separate empty project.
///
/// # Errors
///
/// Returns [`ProjectError`] if `repo_root` is not a repository, `data_dir`
/// resolves inside the repository checkout or git directories, `data_dir` is
/// on a network mount, an existing `project.toml` is corrupt, or disk I/O fails.
pub fn init_project(repo_root: &Path, data_dir: &Path) -> Result<ProjectPaths, ProjectError> {
    let repo = discover_repo(repo_root)?
        .ok_or_else(|| ProjectError::NotARepository(repo_root.to_path_buf()))?;
    let resolved_data_dir = reject_path_inside_repo(&repo, data_dir)?;
    check_not_network_fs(&resolved_data_dir)?;

    let (active_id, paths, existing) = select_project_slot(&resolved_data_dir, &repo)?;
    let resolved_paths = ProjectPaths {
        project_id: paths.project_id.clone(),
        root_dir: reject_path_inside_repo(&repo, &paths.root_dir)?,
        notes_dir: reject_path_inside_repo(&repo, &paths.notes_dir)?,
        state_dir: reject_path_inside_repo(&repo, &paths.state_dir)?,
    };

    fs::create_dir_all(&resolved_paths.notes_dir).map_err(|err| {
        ProjectError::Io(format!(
            "cannot create {}: {err}",
            resolved_paths.notes_dir.display()
        ))
    })?;
    fs::create_dir_all(&resolved_paths.state_dir).map_err(|err| {
        ProjectError::Io(format!(
            "cannot create {}: {err}",
            resolved_paths.state_dir.display()
        ))
    })?;

    let config_to_write = match existing {
        Some(cfg) if cfg.enabled && (cfg.remote_url.is_some() || repo.remote_url.is_none()) => None,
        Some(mut cfg) => {
            cfg.enabled = true;
            if cfg.remote_url.is_none() {
                cfg.remote_url.clone_from(&repo.remote_url);
            }
            Some(cfg)
        }
        None => {
            let label = repo
                .worktree_root
                .file_name()
                .and_then(OsStr::to_str)
                .map(str::to_owned);
            Some(ProjectConfig {
                project_id: active_id,
                enabled: true,
                remote_url: repo.remote_url.clone(),
                label,
                external_notes_dir: None,
                dismissed_review_ids: Vec::new(),
            })
        }
    };

    if let Some(config) = config_to_write {
        save_project_config(&resolved_paths, &config)?;
    }

    Ok(project_paths(data_dir, &paths.project_id))
}

/// Read `project.toml` for `paths`, returning `Ok(None)` if it does not exist.
///
/// # Errors
///
/// Returns [`ProjectError`] if `project.toml` is corrupt, has a mismatched
/// `project_id`, or cannot be read.
pub fn load_project_config(paths: &ProjectPaths) -> Result<Option<ProjectConfig>, ProjectError> {
    read_project_config(&paths.config_path(), &paths.project_id)
}

/// Validate and atomically write `config` to `paths.config_path()`.
///
/// # Errors
///
/// Returns [`ProjectError::InvalidProjectConfig`] if `config.project_id` does
/// not match `paths.project_id` or serialization fails, or [`ProjectError::Io`]
/// on filesystem failure.
pub fn save_project_config(
    paths: &ProjectPaths,
    config: &ProjectConfig,
) -> Result<(), ProjectError> {
    let config_path = paths.config_path();
    if config.project_id != paths.project_id {
        return Err(ProjectError::InvalidProjectConfig {
            path: config_path,
            reason: format!(
                "project_id mismatch: expected {:?}, found {:?}",
                paths.project_id,
                sanitize_single_line_capped(&config.project_id, 64)
            ),
        });
    }
    let serialized =
        toml::to_string_pretty(config).map_err(|err| ProjectError::InvalidProjectConfig {
            path: config_path.clone(),
            reason: sanitize_single_line_capped(&err.to_string(), 200),
        })?;
    if serialized.len() > MAX_PROJECT_CONFIG_BYTES {
        return Err(ProjectError::InvalidProjectConfig {
            path: config_path,
            reason: format!(
                "serialized project configuration exceeds {MAX_PROJECT_CONFIG_BYTES} bytes"
            ),
        });
    }
    write_atomic(&config_path, serialized.as_bytes())
}

/// Load repository info, opt-in configuration, and storage paths for `repo_root`.
///
/// Returns `Ok(None)` when `repo_root` is not a git repository, has not been
/// initialized under `data_dir`, or has `enabled = false` in `project.toml`.
///
/// When a legacy path-based project exists for `repo.common_dir` and the
/// repository has a remote URL, prefers [`legacy_path_project_id`] even if a
/// separate clone has initialized the remote-based ID (changing from one
/// remote URL to another still computes a different ID).
///
/// # Errors
///
/// Returns [`ProjectError`] only on corrupt git metadata, corrupt `project.toml`,
/// or I/O errors other than `NotFound`.
pub fn load_project(
    repo_root: &Path,
    data_dir: &Path,
) -> Result<Option<(RepoInfo, ProjectConfig, ProjectPaths)>, ProjectError> {
    let Some(mut repo) = discover_repo(repo_root)? else {
        return Ok(None);
    };
    let (active_id, paths, Some(config)) = select_project_slot(data_dir, &repo)? else {
        return Ok(None);
    };
    if !config.enabled {
        return Ok(None);
    }
    repo.project_id = active_id;
    Ok(Some((repo, config, paths)))
}

fn load_repo_at(worktree_root: &Path, dot_git: &Path) -> Result<RepoInfo, ProjectError> {
    let meta = fs::metadata(dot_git).map_err(|err| ProjectError::InvalidGitMetadata {
        path: dot_git.to_path_buf(),
        reason: format!("cannot access .git entry: {err}"),
    })?;

    let git_dir = if meta.is_dir() {
        fs::canonicalize(dot_git).map_err(|err| {
            ProjectError::Io(format!("cannot canonicalize {}: {err}", dot_git.display()))
        })?
    } else if meta.is_file() {
        resolve_gitdir_file(worktree_root, dot_git)?
    } else {
        return Err(ProjectError::InvalidGitMetadata {
            path: dot_git.to_path_buf(),
            reason: ".git is neither a file nor a directory".to_owned(),
        });
    };

    let common_dir = resolve_common_dir(&git_dir)?;
    let branch = read_head_branch(&git_dir)?;
    let config_info = read_git_config_info(&common_dir)?;
    let base_dir = remote_base_dir(&common_dir, config_info.is_bare);
    let remote_url = config_info
        .remote_url
        .as_deref()
        .map(|raw| normalize_git_remote_url(raw, base_dir))
        .filter(|s| !s.is_empty());
    let project_id = project_id_from_normalized_remote(remote_url.as_deref(), &common_dir);

    Ok(RepoInfo {
        worktree_root: worktree_root.to_path_buf(),
        git_dir,
        common_dir,
        branch,
        remote_url,
        project_id,
    })
}

fn remote_base_dir(common_dir: &Path, is_bare: bool) -> &Path {
    if is_bare || common_dir.file_name() != Some(OsStr::new(".git")) {
        common_dir
    } else {
        common_dir.parent().unwrap_or(common_dir)
    }
}

fn resolve_gitdir_file(worktree_root: &Path, dot_git: &Path) -> Result<PathBuf, ProjectError> {
    let raw = read_bounded_utf8(dot_git, MAX_GIT_META_BYTES).map_err(|err| {
        ProjectError::InvalidGitMetadata {
            path: dot_git.to_path_buf(),
            reason: format!("cannot read .git file: {err}"),
        }
    })?;
    let trimmed = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw).trim();
    let Some(rest) = trimmed.strip_prefix("gitdir:") else {
        return Err(ProjectError::InvalidGitMetadata {
            path: dot_git.to_path_buf(),
            reason: "expected `gitdir: <path>` directive".to_owned(),
        });
    };
    let target_str = rest.lines().next().unwrap_or("").trim();
    if target_str.is_empty() {
        return Err(ProjectError::InvalidGitMetadata {
            path: dot_git.to_path_buf(),
            reason: "empty `gitdir:` target".to_owned(),
        });
    }
    let candidate = Path::new(target_str);
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        worktree_root.join(candidate)
    };
    let canonical = fs::canonicalize(&joined).map_err(|err| ProjectError::InvalidGitMetadata {
        path: dot_git.to_path_buf(),
        reason: format!("cannot resolve gitdir target: {err}"),
    })?;
    if !canonical.is_dir() {
        return Err(ProjectError::InvalidGitMetadata {
            path: dot_git.to_path_buf(),
            reason: "gitdir target is not a directory".to_owned(),
        });
    }
    Ok(canonical)
}

fn resolve_common_dir(git_dir: &Path) -> Result<PathBuf, ProjectError> {
    let commondir_file = git_dir.join("commondir");
    let raw = match read_bounded_utf8(&commondir_file, MAX_GIT_META_BYTES) {
        Ok(content) => content,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(git_dir.to_path_buf()),
        Err(err) => {
            return Err(ProjectError::InvalidGitMetadata {
                path: commondir_file,
                reason: format!("cannot read commondir: {err}"),
            });
        }
    };
    let target_str = raw
        .strip_prefix('\u{FEFF}')
        .unwrap_or(&raw)
        .lines()
        .next()
        .unwrap_or("")
        .trim();
    if target_str.is_empty() {
        return Err(ProjectError::InvalidGitMetadata {
            path: commondir_file,
            reason: "empty commondir file".to_owned(),
        });
    }
    let candidate = Path::new(target_str);
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        git_dir.join(candidate)
    };
    let canonical = fs::canonicalize(&joined).map_err(|err| ProjectError::InvalidGitMetadata {
        path: commondir_file.clone(),
        reason: format!("cannot resolve commondir target: {err}"),
    })?;
    if !canonical.is_dir() {
        return Err(ProjectError::InvalidGitMetadata {
            path: commondir_file,
            reason: "commondir target is not a directory".to_owned(),
        });
    }
    Ok(canonical)
}

fn read_head_branch(git_dir: &Path) -> Result<Option<String>, ProjectError> {
    let head_path = git_dir.join("HEAD");
    let raw = match read_bounded_utf8(&head_path, MAX_GIT_META_BYTES) {
        Ok(content) => content,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(ProjectError::InvalidGitMetadata {
                path: head_path,
                reason: format!("cannot read HEAD: {err}"),
            });
        }
    };
    let line = raw
        .strip_prefix('\u{FEFF}')
        .unwrap_or(&raw)
        .lines()
        .next()
        .unwrap_or("")
        .trim();
    let Some(rest) = line.strip_prefix("ref:") else {
        return Ok(None);
    };
    let target = rest.trim();
    let Some(branch) = target.strip_prefix("refs/heads/") else {
        return Ok(None);
    };
    if branch.is_empty() {
        Ok(None)
    } else {
        Ok(Some(branch.to_owned()))
    }
}

struct GitConfigInfo {
    remote_url: Option<String>,
    is_bare: bool,
    object_format_sha256: bool,
}

enum ConfigSection {
    Core,
    Extensions,
    Remote(String),
    Other,
}

pub(crate) fn read_git_object_format_oid_len(common_dir: &Path) -> Result<usize, ProjectError> {
    let info = read_git_config_info(common_dir)?;
    Ok(if info.object_format_sha256 { 32 } else { 20 })
}

fn read_git_config_info(common_dir: &Path) -> Result<GitConfigInfo, ProjectError> {
    let config_path = common_dir.join("config");
    let raw = match read_bounded_utf8(&config_path, MAX_GIT_CONFIG_BYTES) {
        Ok(content) => content,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Ok(GitConfigInfo {
                remote_url: None,
                is_bare: false,
                object_format_sha256: false,
            });
        }
        Err(err) => {
            return Err(ProjectError::InvalidGitMetadata {
                path: config_path,
                reason: format!("cannot read git config: {err}"),
            });
        }
    };
    Ok(extract_git_config_info(&raw))
}

fn extract_git_config_info(content: &str) -> GitConfigInfo {
    let without_bom = content.strip_prefix('\u{FEFF}').unwrap_or(content);
    let logical_lines = join_git_config_continuations(without_bom);

    let mut current_section = ConfigSection::Other;
    let mut origin_url: Option<String> = None;
    let mut fallback_url: Option<String> = None;
    let mut is_bare = false;
    let mut object_format_sha256 = false;

    for line in logical_lines {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') {
            let (section, remainder) = parse_config_section_header(trimmed);
            current_section = section;
            if let Some(rest) = remainder {
                if let Some((key, value)) = parse_git_config_entry(rest) {
                    apply_git_config_entry(
                        &current_section,
                        key,
                        value,
                        &mut origin_url,
                        &mut fallback_url,
                        &mut is_bare,
                        &mut object_format_sha256,
                    );
                }
            }
            continue;
        }
        let Some((key, value)) = parse_git_config_entry(trimmed) else {
            continue;
        };
        apply_git_config_entry(
            &current_section,
            key,
            value,
            &mut origin_url,
            &mut fallback_url,
            &mut is_bare,
            &mut object_format_sha256,
        );
    }

    GitConfigInfo {
        remote_url: origin_url.or(fallback_url),
        is_bare,
        object_format_sha256,
    }
}

fn apply_git_config_entry(
    section: &ConfigSection,
    key: &str,
    value: String,
    origin_url: &mut Option<String>,
    fallback_url: &mut Option<String>,
    is_bare: &mut bool,
    object_format_sha256: &mut bool,
) {
    match section {
        ConfigSection::Core => {
            if key.eq_ignore_ascii_case("bare") {
                if let Some(parsed) = parse_git_bool(&value) {
                    *is_bare = parsed;
                }
            }
        }
        ConfigSection::Extensions => {
            if key.eq_ignore_ascii_case("objectformat") {
                *object_format_sha256 = value.trim().eq_ignore_ascii_case("sha256");
            }
        }
        ConfigSection::Remote(remote_name) => {
            record_remote_url(remote_name, key, value, origin_url, fallback_url);
        }
        ConfigSection::Other => {}
    }
}

fn parse_git_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Some(true),
        "false" | "no" | "off" | "0" => Some(false),
        _ => None,
    }
}

fn record_remote_url(
    remote_name: &str,
    key: &str,
    value: String,
    origin_url: &mut Option<String>,
    fallback_url: &mut Option<String>,
) {
    if !key.eq_ignore_ascii_case("url") || value.is_empty() {
        return;
    }
    if remote_name == "origin" {
        if origin_url.is_none() {
            *origin_url = Some(value);
        }
    } else if fallback_url.is_none() {
        *fallback_url = Some(value);
    }
}

fn join_git_config_continuations(content: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut current = String::new();
    let mut continuing = false;

    for raw_line in content.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if continuing {
            current.push_str(line);
        } else {
            current.clear();
            current.push_str(line);
        }

        let trailing_backslashes = current.bytes().rev().take_while(|b| *b == b'\\').count();
        if trailing_backslashes % 2 == 1 {
            current.pop();
            continuing = true;
        } else {
            continuing = false;
            result.push(std::mem::take(&mut current));
        }
    }

    if continuing && !current.is_empty() {
        result.push(current);
    }

    result
}

fn parse_config_section_header(line: &str) -> (ConfigSection, Option<&str>) {
    let Some(after_open) = line.strip_prefix('[') else {
        return (ConfigSection::Other, None);
    };
    let mut in_quotes = false;
    let mut escaped = false;
    let mut close_idx = None;
    for (idx, ch) in after_open.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == ']' {
            close_idx = Some(idx);
            break;
        }
    }
    let Some(close_pos) = close_idx else {
        return (ConfigSection::Other, None);
    };
    let header_inner = after_open.get(..close_pos).unwrap_or("").trim();
    if header_inner.is_empty() {
        return (ConfigSection::Other, None);
    }
    let remainder = after_open
        .get(close_pos + 1..)
        .map(str::trim_start)
        .filter(|rest| !rest.is_empty() && !rest.starts_with('#') && !rest.starts_with(';'));

    if header_inner.eq_ignore_ascii_case("core") {
        return (ConfigSection::Core, remainder);
    }
    if header_inner.eq_ignore_ascii_case("extensions") {
        return (ConfigSection::Extensions, remainder);
    }

    // Standard `[remote "origin"]` form.
    if let Some(quote_pos) = header_inner.find('"') {
        let section = header_inner.get(..quote_pos).unwrap_or("").trim();
        if !section.eq_ignore_ascii_case("remote") {
            return (ConfigSection::Other, None);
        }
        let quoted = header_inner.get(quote_pos + 1..).unwrap_or("");
        let Some(subsection) = unescape_git_quoted(quoted) else {
            return (ConfigSection::Other, None);
        };
        if subsection.is_empty() {
            return (ConfigSection::Other, None);
        }
        return (ConfigSection::Remote(subsection), remainder);
    }

    // Deprecated `[remote.origin]` form.
    let Some((section, subsection)) = header_inner.split_once('.') else {
        return (ConfigSection::Other, None);
    };
    if !section.trim().eq_ignore_ascii_case("remote") {
        return (ConfigSection::Other, None);
    }
    let sub = subsection.trim();
    if sub.is_empty() {
        (ConfigSection::Other, None)
    } else {
        (ConfigSection::Remote(sub.to_ascii_lowercase()), remainder)
    }
}

fn unescape_git_quoted(after_open_quote: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = after_open_quote.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                if chars.as_str().trim().is_empty() {
                    return Some(out);
                }
                return None;
            }
            '\\' => {
                let next = chars.next()?;
                out.push(next);
            }
            other => out.push(other),
        }
    }
    None
}

fn parse_git_config_entry(line: &str) -> Option<(&str, String)> {
    let (raw_key, raw_value) = line.split_once('=')?;
    let key = raw_key.trim();
    if key.is_empty() {
        return None;
    }
    let value = parse_git_config_value(raw_value);
    Some((key, value))
}

fn parse_git_config_value(raw_value: &str) -> String {
    let mut out = String::new();
    let mut pending_ws = String::new();
    let mut in_quotes = false;
    let mut chars = raw_value.trim_start().chars();

    while let Some(ch) = chars.next() {
        if in_quotes {
            match ch {
                '"' => in_quotes = false,
                '\\' => match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('b') => out.push('\x08'),
                    Some(other) => out.push(other),
                    None => break,
                },
                other => out.push(other),
            }
        } else {
            match ch {
                '#' | ';' => break,
                '"' => {
                    out.push_str(&pending_ws);
                    pending_ws.clear();
                    in_quotes = true;
                }
                ' ' | '\t' => pending_ws.push(ch),
                '\\' => {
                    out.push_str(&pending_ws);
                    pending_ws.clear();
                    if let Some(next) = chars.next() {
                        match next {
                            'n' => out.push('\n'),
                            't' => out.push('\t'),
                            'b' => out.push('\x08'),
                            other => out.push(other),
                        }
                    }
                }
                other => {
                    out.push_str(&pending_ws);
                    pending_ws.clear();
                    out.push(other);
                }
            }
        }
    }

    out
}

fn normalize_remote_url_opt(
    raw: &str,
    base_dir: Option<&Path>,
    treat_bare_as_local: bool,
) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    if let Some((scheme, rest)) = split_url_scheme(trimmed) {
        if scheme.eq_ignore_ascii_case("file") {
            return normalize_file_url(rest, base_dir);
        }
        return normalize_scheme_url(scheme, rest);
    }

    if is_windows_drive_path(trimmed) {
        return normalize_windows_drive_path(trimmed);
    }

    if is_unc_path(trimmed) {
        return normalize_unc_path(trimmed);
    }

    match split_scp_url(trimmed) {
        ScpParse::Scp(host, path) => return format_normalized_host_path(host, path),
        ScpParse::HostPortPath => {
            let lower = trimmed.to_ascii_lowercase();
            return strip_trailing_git_and_slashes(&lower).to_owned();
        }
        ScpParse::NotScp => {}
    }

    if treat_bare_as_local || is_local_fs_path(trimmed) {
        return normalize_local_fs_path(trimmed, base_dir);
    }

    // Already-normalized `host[:port]/path`.
    let lower = trimmed.to_ascii_lowercase();
    strip_trailing_git_and_slashes(&lower).to_owned()
}

fn split_url_scheme(raw: &str) -> Option<(&str, &str)> {
    let idx = raw.find("://")?;
    let scheme = raw.get(..idx)?;
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let rest = raw.get(idx + 3..)?;
    Some((scheme, rest))
}

fn normalize_scheme_url(scheme: &str, rest: &str) -> String {
    let scheme_lower = scheme.to_ascii_lowercase();

    let (authority, path) = match rest.find('/') {
        Some(slash) => (
            rest.get(..slash).unwrap_or(""),
            rest.get(slash + 1..).unwrap_or(""),
        ),
        None => (rest, ""),
    };

    // Strip optional `userinfo@` (use rfind so `@` inside password is stripped).
    let host_port = authority
        .rfind('@')
        .and_then(|idx| authority.get(idx + 1..))
        .unwrap_or(authority);

    let normalized_host = strip_default_port(&scheme_lower, host_port);
    format_normalized_host_path(&normalized_host, path)
}

fn normalize_file_url(rest: &str, base_dir: Option<&Path>) -> String {
    if rest.is_empty() {
        return String::new();
    }

    let path_part = if let Some(after_lh) = strip_prefix_ignore_ascii_case(rest, "localhost/") {
        format!("/{after_lh}")
    } else if rest.eq_ignore_ascii_case("localhost") {
        "/".to_owned()
    } else {
        rest.to_owned()
    };

    if let Some(after_slash) = path_part.strip_prefix('/') {
        if is_windows_drive_path(after_slash) {
            return normalize_windows_drive_path(after_slash);
        }
    }

    if is_windows_drive_path(&path_part) {
        return normalize_windows_drive_path(&path_part);
    }

    if path_part.starts_with('/')
        || path_part == "."
        || path_part == ".."
        || path_part.starts_with("./")
        || path_part.starts_with("../")
        || path_part.starts_with(".\\")
        || path_part.starts_with("..\\")
    {
        return normalize_local_fs_path(&path_part, base_dir);
    }

    let unc = format!("//{path_part}");
    normalize_unc_path(&unc)
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        s.get(prefix.len()..)
    } else {
        None
    }
}

fn is_windows_drive_path(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() >= 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
}

fn is_unc_path(raw: &str) -> bool {
    raw.starts_with("\\\\")
        || (raw.starts_with("//") && raw.as_bytes().get(2).is_some_and(|&b| b != b'/'))
}

fn is_local_fs_path(raw: &str) -> bool {
    if raw == "."
        || raw == ".."
        || raw.starts_with('/')
        || raw.starts_with("./")
        || raw.starts_with("../")
        || raw.starts_with(".\\")
        || raw.starts_with("..\\")
        || raw.starts_with("~/")
        || raw.starts_with("~\\")
        || raw.contains('\\')
    {
        return true;
    }

    let without_slashes = raw.trim_end_matches('/');
    let has_git_suffix = without_slashes.eq_ignore_ascii_case(".git")
        || Path::new(without_slashes)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("git"));
    if has_git_suffix {
        return match without_slashes.split_once('/') {
            None => true,
            Some((first, _)) => {
                !first.contains('.')
                    && !first.contains(':')
                    && !first.starts_with('[')
                    && !first.eq_ignore_ascii_case("localhost")
            }
        };
    }

    false
}

fn normalize_windows_drive_path(raw: &str) -> String {
    let slash_norm = raw.replace('\\', "/");
    let (Some(drive), Some(rest)) = (slash_norm.get(..2), slash_norm.get(2..)) else {
        return strip_trailing_git_and_slashes(&slash_norm).to_owned();
    };
    let is_abs = rest.starts_with('/');
    let parts = clean_slash_segments(rest, is_abs);
    let joined = parts.join("/");
    if is_abs {
        format!("{drive}/{joined}")
    } else {
        format!("{drive}{joined}")
    }
}

fn strip_windows_verbatim_prefix(slash_path: &str) -> String {
    if let Some(after_q) = slash_path.strip_prefix("//?/") {
        if after_q
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("UNC/"))
        {
            if let Some(unc) = after_q.get(4..) {
                return format!("//{unc}");
            }
        }
        if is_windows_drive_path(after_q) {
            return after_q.to_owned();
        }
    }
    slash_path.to_owned()
}

fn normalize_unc_path(raw: &str) -> String {
    let slash_norm = strip_windows_verbatim_prefix(&raw.replace('\\', "/"));
    if is_windows_drive_path(&slash_norm) {
        return normalize_windows_drive_path(&slash_norm);
    }
    let rest = slash_norm.trim_start_matches('/');
    let parts = clean_slash_segments(rest, true);
    format!("//{}", parts.join("/"))
}

fn clean_slash_segments(rest: &str, is_abs: bool) -> Vec<&str> {
    let mut parts: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(&last) = parts.last() {
                    if last != ".." {
                        parts.pop();
                    } else if !is_abs {
                        parts.push("..");
                    }
                } else if !is_abs {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if let Some(last) = parts.last_mut() {
        if let Some(stripped) = last.strip_suffix(".git") {
            if stripped.is_empty() {
                parts.pop();
            } else {
                *last = stripped;
            }
        }
    }
    parts
}

fn normalize_local_fs_path(raw: &str, base_dir: Option<&Path>) -> String {
    let slash_norm = if raw.contains('\\') {
        raw.replace('\\', "/")
    } else {
        raw.to_owned()
    };

    if let Some(after_tilde) = slash_norm.strip_prefix("~/") {
        let parts = clean_slash_segments(after_tilde, false);
        if parts.is_empty() {
            return "~".to_owned();
        }
        return format!("~/{}", parts.join("/"));
    }

    let candidate = Path::new(&slash_norm);
    let resolved = if candidate.is_absolute() {
        fs::canonicalize(candidate).unwrap_or_else(|_| normalize_lexically(candidate))
    } else if let Some(base) = base_dir {
        let effective_base = fs::canonicalize(base).unwrap_or_else(|_| base.to_path_buf());
        let joined = effective_base.join(candidate);
        fs::canonicalize(&joined).unwrap_or_else(|_| normalize_lexically(&joined))
    } else {
        normalize_lexically(candidate)
    };

    let resolved_str = strip_windows_verbatim_prefix(&if std::path::MAIN_SEPARATOR == '\\' {
        resolved.to_string_lossy().replace('\\', "/")
    } else {
        resolved.to_string_lossy().into_owned()
    });
    if is_windows_drive_path(&resolved_str) {
        return normalize_windows_drive_path(&resolved_str);
    }
    if is_unc_path(&resolved_str) {
        return normalize_unc_path(&resolved_str);
    }
    let stripped = strip_trailing_git_and_slashes(&resolved_str);
    if resolved_str.starts_with('/') {
        if stripped.is_empty() {
            "/".to_owned()
        } else {
            stripped.to_owned()
        }
    } else if stripped.is_empty() {
        ".".to_owned()
    } else if base_dir.is_none()
        && !stripped.starts_with("../")
        && !stripped.starts_with("./")
        && stripped != "."
        && stripped != ".."
    {
        format!("./{stripped}")
    } else {
        stripped.to_owned()
    }
}

fn strip_default_port(scheme_lower: &str, host_port: &str) -> String {
    let default_port = match scheme_lower {
        "ssh" => Some("22"),
        "https" => Some("443"),
        "http" => Some("80"),
        _ => None,
    };

    let (host, port) = split_host_and_port(host_port);
    let host_lower = host.to_ascii_lowercase();
    match port {
        Some(p) if !p.is_empty() && default_port != Some(p) => format!("{host_lower}:{p}"),
        _ => host_lower,
    }
}

fn split_host_and_port(host_port: &str) -> (&str, Option<&str>) {
    if host_port.starts_with('[') {
        if let Some(close) = host_port.find(']') {
            let host = host_port.get(..=close).unwrap_or(host_port);
            let after = host_port.get(close + 1..).unwrap_or("");
            if let Some(port) = after.strip_prefix(':') {
                return (host, Some(port));
            }
            return (host, None);
        }
    }
    match host_port.rsplit_once(':') {
        Some((host, port))
            if !host.contains(':')
                && (port.is_empty() || port.bytes().all(|b| b.is_ascii_digit())) =>
        {
            (host, Some(port))
        }
        _ => (host_port, None),
    }
}

enum ScpParse<'a> {
    Scp(&'a str, &'a str),
    HostPortPath,
    NotScp,
}

fn split_scp_url(raw: &str) -> ScpParse<'_> {
    // Handle bracketed IPv6 literals such as `git@[2001:db8::1]:Org/Repo.git`.
    let colon = if let Some(open_bracket) = raw.find('[') {
        let Some(close_rel) = raw.get(open_bracket..).and_then(|s| s.find(']')) else {
            return ScpParse::NotScp;
        };
        let close_bracket = open_bracket + close_rel;
        let Some(rel_colon) = raw.get(close_bracket + 1..).and_then(|s| s.find(':')) else {
            return ScpParse::NotScp;
        };
        close_bracket + 1 + rel_colon
    } else {
        let Some(idx) = raw.find(':') else {
            return ScpParse::NotScp;
        };
        idx
    };
    let (Some(before), Some(after)) = (raw.get(..colon), raw.get(colon + 1..)) else {
        return ScpParse::NotScp;
    };

    // Reject paths containing slashes before `:` (local paths) or single-letter Windows drives.
    if before.is_empty() || before.contains('/') || before.contains('\\') {
        return ScpParse::NotScp;
    }

    let (has_userinfo, host) = match before.rfind('@') {
        Some(at) => match before.get(at + 1..) {
            Some(h) => (true, h),
            None => return ScpParse::NotScp,
        },
        None => (false, before),
    };
    if host.is_empty() {
        return ScpParse::NotScp;
    }
    if !has_userinfo && host.len() == 1 && host.bytes().all(|b| b.is_ascii_alphabetic()) {
        return ScpParse::NotScp;
    }

    // Preserve existing `host:port/path` behavior (including raw `work:1234/Repo.git`
    // remotes and already-normalized network IDs) instead of treating them as local paths.
    if !has_userinfo {
        let first_segment = after.split('/').next().unwrap_or("");
        if !first_segment.is_empty() && first_segment.bytes().all(|b| b.is_ascii_digit()) {
            return ScpParse::HostPortPath;
        }
    }

    ScpParse::Scp(host, after)
}

fn format_normalized_host_path(host: &str, path: &str) -> String {
    let host_lower = host.to_ascii_lowercase();
    let trimmed_path = path.trim_start_matches('/').to_ascii_lowercase();
    let clean_path = strip_trailing_git_and_slashes(&trimmed_path);
    if clean_path.is_empty() {
        host_lower
    } else {
        format!("{host_lower}/{clean_path}")
    }
}

fn strip_trailing_git_and_slashes(s: &str) -> &str {
    let without_slashes = s.trim_end_matches('/');
    let without_git = without_slashes
        .strip_suffix(".git")
        .unwrap_or(without_slashes);
    without_git.trim_end_matches('/')
}

fn is_non_empty_os(val: &OsStr) -> bool {
    if val.is_empty() {
        return false;
    }
    val.to_str().is_none_or(|s| !s.trim().is_empty())
}

fn platform_default_data_dir<F>(lookup: F) -> Option<PathBuf>
where
    F: Fn(&str) -> Option<OsString>,
{
    #[cfg(target_os = "macos")]
    {
        let home = lookup("HOME").filter(|v| is_non_empty_os(v))?;
        Some(PathBuf::from(home).join("Library/Application Support/passdown"))
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(local) = lookup("LOCALAPPDATA").filter(|v| is_non_empty_os(v)) {
            return Some(PathBuf::from(local).join("passdown"));
        }
        if let Some(roaming) = lookup("APPDATA").filter(|v| is_non_empty_os(v)) {
            return Some(PathBuf::from(roaming).join("passdown"));
        }
        let home = lookup("HOME").filter(|v| is_non_empty_os(v))?;
        Some(PathBuf::from(home).join(".local/share/passdown"))
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let home = lookup("HOME").filter(|v| is_non_empty_os(v))?;
        Some(PathBuf::from(home).join(".local/share/passdown"))
    }
}

fn reject_path_inside_repo(repo: &RepoInfo, path: &Path) -> Result<PathBuf, ProjectError> {
    let (resolved, invalid_parent) = resolve_intended_path(path)?;
    let primary_root = if repo.common_dir.file_name() == Some(OsStr::new(".git")) {
        repo.common_dir.parent()
    } else {
        None
    };
    for root in [
        Some(repo.worktree_root.as_path()),
        Some(repo.git_dir.as_path()),
        Some(repo.common_dir.as_path()),
        primary_root,
    ]
    .into_iter()
    .flatten()
    {
        if resolved.starts_with(root) {
            return Err(ProjectError::DataDirInsideRepository {
                data_path: resolved,
                repo_path: root.to_path_buf(),
            });
        }
    }
    if let Some(reason) = invalid_parent {
        return Err(ProjectError::Io(reason));
    }
    Ok(resolved)
}

enum PathStep {
    Prefix(OsString),
    Root,
    Parent,
    Normal(OsString),
}

fn push_path_steps_front(queue: &mut VecDeque<PathStep>, path: &Path) {
    for comp in path.components().rev() {
        let step = match comp {
            Component::Prefix(prefix) => PathStep::Prefix(prefix.as_os_str().to_os_string()),
            Component::RootDir => PathStep::Root,
            Component::CurDir => continue,
            Component::ParentDir => PathStep::Parent,
            Component::Normal(name) => PathStep::Normal(name.to_os_string()),
        };
        queue.push_front(step);
    }
}

fn resolve_intended_path(path: &Path) -> Result<(PathBuf, Option<String>), ProjectError> {
    let start = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let cwd = std::env::current_dir().map_err(|err| {
            ProjectError::Io(format!("cannot determine current directory: {err}"))
        })?;
        cwd.join(path)
    };

    let mut pending = VecDeque::new();
    push_path_steps_front(&mut pending, &start);
    let mut resolved = PathBuf::new();
    let mut invalid_parent: Option<String> = None;
    let mut symlink_hops = 0usize;

    while let Some(step) = pending.pop_front() {
        match step {
            PathStep::Prefix(prefix) => resolved.push(prefix),
            PathStep::Root => resolved.push(Component::RootDir.as_os_str()),
            PathStep::Parent => {
                if resolved.parent().is_some() {
                    match fs::metadata(&resolved) {
                        Ok(meta) if meta.is_dir() => {}
                        Ok(_) => {
                            invalid_parent.get_or_insert_with(|| {
                                format!(
                                    "cannot traverse '..' through non-directory path {}",
                                    resolved.display()
                                )
                            });
                        }
                        Err(err) if err.kind() == ErrorKind::NotFound => {
                            invalid_parent.get_or_insert_with(|| {
                                format!(
                                    "cannot traverse '..' through nonexistent path {}",
                                    resolved.display()
                                )
                            });
                        }
                        Err(err) => {
                            invalid_parent.get_or_insert_with(|| {
                                format!("cannot resolve {}: {err}", resolved.display())
                            });
                        }
                    }
                    resolved.pop();
                }
            }
            PathStep::Normal(name) => {
                resolved.push(name);
                match fs::symlink_metadata(&resolved) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        symlink_hops += 1;
                        if symlink_hops > 40 {
                            return Err(ProjectError::Io(format!(
                                "too many symlink levels resolving {}",
                                path.display()
                            )));
                        }
                        let target = fs::read_link(&resolved).map_err(|read_err| {
                            ProjectError::Io(format!(
                                "cannot resolve symlink {}: {read_err}",
                                resolved.display()
                            ))
                        })?;
                        if target.is_absolute() {
                            resolved.clear();
                        } else if target.has_root() {
                            resolved = resolved
                                .components()
                                .take_while(|c| matches!(c, Component::Prefix(_)))
                                .collect();
                        } else {
                            resolved.pop();
                        }
                        push_path_steps_front(&mut pending, &target);
                    }
                    Ok(_) => {
                        if let Ok(canon) = fs::canonicalize(&resolved) {
                            resolved = canon;
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(ProjectError::Io(format!(
                            "cannot resolve {}: {err}",
                            resolved.display()
                        )));
                    }
                }
            }
        }
    }

    Ok((resolved, invalid_parent))
}

fn parse_mounts_network_fs(mounts_content: &str, target: &Path) -> Option<String> {
    let normalized_target = normalize_lexically(target);
    let mut best_match: Option<(usize, usize, String)> = None;

    for raw_line in mounts_content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_ascii_whitespace();
        let Some(_device) = fields.next() else {
            continue;
        };
        let Some(raw_mount) = fields.next() else {
            continue;
        };
        let Some(raw_fs) = fields.next() else {
            continue;
        };

        let mount_str = unescape_proc_mount_field(raw_mount);
        let mount_path = normalize_lexically(Path::new(&mount_str));

        if !normalized_target.starts_with(&mount_path) {
            continue;
        }

        let comp_count = mount_path.components().count();
        let byte_len = mount_path.as_os_str().len();
        let is_better = match &best_match {
            None => true,
            Some((best_comps, best_len, _)) => (comp_count, byte_len) >= (*best_comps, *best_len),
        };
        if is_better {
            best_match = Some((comp_count, byte_len, unescape_proc_mount_field(raw_fs)));
        }
    }

    let (_, _, fs_type) = best_match?;
    if is_network_fs_type(&fs_type) {
        Some(fs_type)
    } else {
        None
    }
}

/// Collapse `.` and `..` components without touching the filesystem.
#[must_use]
pub fn normalize_lexically(path: &Path) -> PathBuf {
    let mut comps: Vec<Component<'_>> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match comps.last() {
                Some(Component::Normal(_)) => {
                    comps.pop();
                }
                Some(Component::RootDir | Component::Prefix(_) | Component::CurDir) => {}
                Some(Component::ParentDir) | None => {
                    comps.push(Component::ParentDir);
                }
            },
            other => comps.push(other),
        }
    }
    let mut out = PathBuf::new();
    for comp in comps {
        out.push(comp.as_os_str());
    }
    out
}

fn unescape_proc_mount_field(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes.get(i) == Some(&b'\\') {
            if let (Some(&d1), Some(&d2), Some(&d3)) =
                (bytes.get(i + 1), bytes.get(i + 2), bytes.get(i + 3))
            {
                if is_octal_digit(d1) && is_octal_digit(d2) && is_octal_digit(d3) {
                    let val =
                        u16::from(d1 - b'0') * 64 + u16::from(d2 - b'0') * 8 + u16::from(d3 - b'0');
                    if let Ok(byte) = u8::try_from(val) {
                        out.push(byte);
                        i += 4;
                        continue;
                    }
                }
            }
        }
        if let Some(&b) = bytes.get(i) {
            out.push(b);
        }
        i += 1;
    }

    String::from_utf8_lossy(&out).into_owned()
}

fn is_octal_digit(b: u8) -> bool {
    (b'0'..=b'7').contains(&b)
}

fn is_network_fs_type(fs_type: &str) -> bool {
    matches!(
        fs_type.to_ascii_lowercase().as_str(),
        "nfs"
            | "nfs4"
            | "cifs"
            | "smb3"
            | "smbfs"
            | "sshfs"
            | "fuse.sshfs"
            | "davfs"
            | "fuse.davfs"
            | "9p"
    )
}

fn read_project_config(
    config_path: &Path,
    expected_project_id: &str,
) -> Result<Option<ProjectConfig>, ProjectError> {
    let raw = match read_bounded_utf8(config_path, MAX_PROJECT_CONFIG_BYTES) {
        Ok(content) => content,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(ProjectError::Io(format!(
                "cannot read {}: {err}",
                config_path.display()
            )));
        }
    };

    let config: ProjectConfig =
        toml::from_str(&raw).map_err(|err| ProjectError::InvalidProjectConfig {
            path: config_path.to_path_buf(),
            reason: sanitize_single_line_capped(err.message(), 200),
        })?;

    if config.project_id != expected_project_id {
        return Err(ProjectError::InvalidProjectConfig {
            path: config_path.to_path_buf(),
            reason: format!(
                "project_id mismatch: expected {expected_project_id:?}, found {:?}",
                sanitize_single_line_capped(&config.project_id, 64)
            ),
        });
    }

    Ok(Some(config))
}

fn read_bounded_utf8(path: &Path, max_bytes: usize) -> std::io::Result<String> {
    let file = File::open(path)?;
    let limit = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    let limit_u64 = u64::try_from(limit).unwrap_or(u64::MAX);
    file.take(limit_u64).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!("file exceeds {max_bytes} bytes"),
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        std::io::Error::new(ErrorKind::InvalidData, "file does not contain valid UTF-8")
    })
}

fn write_atomic(target: &Path, bytes: &[u8]) -> Result<(), ProjectError> {
    let parent = target.parent().ok_or_else(|| {
        ProjectError::Io(format!(
            "cannot determine parent directory for {}",
            target.display()
        ))
    })?;
    let pid = std::process::id();
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());

    let mut tmp_path = None;
    let mut file = None;
    for _ in 0..32 {
        let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".project.toml.tmp.{pid}.{stamp}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(opened) => {
                tmp_path = Some(candidate);
                file = Some(opened);
                break;
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(ProjectError::Io(format!(
                    "cannot create temporary file in {}: {err}",
                    parent.display()
                )));
            }
        }
    }

    let (Some(tmp_path), Some(mut file)) = (tmp_path, file) else {
        return Err(ProjectError::Io(format!(
            "could not allocate unique temporary file in {}",
            parent.display()
        )));
    };

    let write_res = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(ProjectError::Io(format!(
            "cannot write temporary file {}: {err}",
            tmp_path.display()
        )));
    }

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ProjectError::Io(format!(
            "cannot atomically replace {}: {err}",
            target.display()
        )));
    }

    if let Ok(dir_handle) = File::open(parent) {
        let _ = dir_handle.sync_all();
    }

    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::discover_repo;
    use std::error::Error;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn discover_repo_redacts_secret_on_dot_git_metadata_error() -> Result<(), Box<dyn Error>> {
        let tmp = tempfile::tempdir()?;
        let secret = ["ghp_", "0123456789abcdef0123456789abcdef0123"].concat();
        let dir = tmp.path().join(&secret);
        fs::create_dir(&dir)?;
        let orig_mode = fs::metadata(&dir)?.permissions();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o000))?;
        let root_bypass = fs::symlink_metadata(dir.join(".git"))
            .err()
            .is_some_and(|err| err.kind() == std::io::ErrorKind::NotFound);
        if root_bypass {
            fs::set_permissions(&dir, orig_mode)?;
            return Ok(());
        }
        let result = discover_repo(&dir);
        fs::set_permissions(&dir, orig_mode)?;
        let err = result
            .err()
            .ok_or("expected symlink_metadata error from discover_repo")?;
        let msg = err.to_string();
        assert!(
            !msg.contains(&secret) && msg.contains("[redacted]"),
            "discover_repo leaked secret: {msg}"
        );
        Ok(())
    }
}
