#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::note::is_safe_repo_relative_path;
use crate::project::{discover_repo, read_git_object_format_oid_len};
use crate::secrets::sanitize_or_redact_secret;
use crate::truth_check::MAX_SOURCE_BYTES;

/// Maximum git index size read during offline tree hashing (32 MiB).
pub const MAX_GIT_INDEX_BYTES: usize = 32 * 1024 * 1024;

/// Maximum number of tracked index entries accepted during tree hashing.
pub const MAX_TREE_HASH_FILES: usize = 16_384;

/// Maximum aggregate file bytes read during tree hashing (64 MiB).
pub const MAX_TREE_HASH_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum length of a single expanded path in a git index (4 KiB).
const MAX_INDEX_PATH_BYTES: usize = 4096;

/// Maximum aggregate length of all expanded paths in a git index (16 MiB).
const MAX_TOTAL_INDEX_PATH_BYTES: usize = 16 * 1024 * 1024;

const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const MAX_SUBMODULE_HEAD_BYTES: usize = 4096;
const MAX_PACKED_REFS_BYTES: usize = 4 * 1024 * 1024;

struct IndexEntry {
    path: String,
    stage: u8,
    mode: u32,
    oid: Vec<u8>,
}

/// Compute a deterministic SHA-256 fingerprint of tracked files from `<git_dir>/index`
/// and the working tree without spawning `git` or using the network.
///
/// Supports git index versions 2, 3, and 4 (excluding split/sparse required
/// extensions), SHA-1 and SHA-256 object formats, linked git worktrees,
/// conflicted entries, and submodule `HEAD` resolution via loose and packed refs.
/// Excludes `.passdown/notes/` so sharing notes does not invalidate claims.
///
/// Untracked files, uncommitted edits inside submodules, and unstaged mode
/// (`chmod`) changes are not tracked by this hash.
///
/// # Errors
///
/// Returns a sanitized error message when the directory is not a git repository,
/// the git index is missing/corrupt/oversized or uses an unsupported required
/// extension, an entry escapes the repository root, or file limits are exceeded.
pub fn compute_repo_tree_hash(repo_root: &Path) -> Result<String, String> {
    let repo = discover_repo(repo_root)
        .map_err(|err| err.to_string())?
        .ok_or_else(|| "not a git repository".to_owned())?;
    let oid_len =
        read_git_object_format_oid_len(&repo.common_dir).map_err(|err| err.to_string())?;
    let index_bytes = read_git_index(&repo.git_dir)?;
    let mut entries = parse_git_index(&index_bytes, oid_len)?;
    entries.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.stage.cmp(&b.stage)));

    let canon_worktree = fs::canonicalize(&repo.worktree_root)
        .map_err(|err| format!("cannot resolve repository root: {err}"))?;
    let canon_common_dir = fs::canonicalize(&repo.common_dir)
        .map_err(|err| format!("cannot resolve git common dir: {err}"))?;
    let mut hasher = Sha256::new();
    hasher.update(b"passdown-git-tree-v1\0");
    let mut total_bytes = 0u64;
    let mut last_worktree_hashed: Option<&str> = None;

    for entry in &entries {
        if is_passdown_notes_path(&entry.path) {
            continue;
        }
        if entry.stage != 0 {
            hasher.update(b"C\0");
            feed_len_bytes(&mut hasher, entry.path.as_bytes());
            hasher.update([entry.stage]);
            hasher.update(entry.mode.to_be_bytes());
            hasher.update(&entry.oid);
        }
        if entry.stage == 0 || last_worktree_hashed != Some(entry.path.as_str()) {
            hash_worktree_entry(
                &mut hasher,
                &canon_worktree,
                &canon_common_dir,
                entry,
                &mut total_bytes,
            )?;
            last_worktree_hashed = Some(entry.path.as_str());
        }
    }

    Ok(format!("{:x}", hasher.finalize()))
}

fn is_passdown_notes_path(path: &str) -> bool {
    path.len() >= ".passdown/notes/".len()
        && path
            .get(..".passdown/notes/".len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(".passdown/notes/"))
}

fn safe_path_label(path: &str) -> String {
    sanitize_or_redact_secret("path", path, 160, "[redacted]")
}

fn hash_worktree_entry(
    hasher: &mut Sha256,
    canon_worktree: &Path,
    canon_common_dir: &Path,
    entry: &IndexEntry,
    total_bytes: &mut u64,
) -> Result<(), String> {
    if entry.mode == 0o160_000 {
        hasher.update(b"G\0");
        feed_len_bytes(hasher, entry.path.as_bytes());
        hasher.update(&entry.oid);
        if let Some(sub_ref) =
            read_submodule_head_oid(canon_worktree, canon_common_dir, &entry.path)?
        {
            hasher.update(b"H\0");
            feed_len_bytes(hasher, &sub_ref);
        }
        return Ok(());
    }

    let safe_path = safe_path_label(&entry.path);
    let candidate = join_git_path(canon_worktree, &entry.path);
    match fs::symlink_metadata(&candidate) {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            hasher.update(b"D\0");
            feed_len_bytes(hasher, entry.path.as_bytes());
        }
        Err(err) => {
            return Err(format!("cannot inspect tracked path {safe_path}: {err}"));
        }
        Ok(meta) if meta.file_type().is_symlink() => {
            let parent = candidate
                .parent()
                .ok_or_else(|| format!("tracked symlink has no parent: {safe_path}"))?;
            let canon_parent = fs::canonicalize(parent)
                .map_err(|err| format!("cannot resolve symlink parent {safe_path}: {err}"))?;
            if !canon_parent.starts_with(canon_worktree) {
                return Err(format!(
                    "tracked symlink escapes repository root: {safe_path}"
                ));
            }
            let target = fs::read_link(&candidate)
                .map_err(|err| format!("cannot read symlink {safe_path}: {err}"))?;
            hasher.update(b"L\0");
            feed_len_bytes(hasher, entry.path.as_bytes());
            feed_len_bytes(hasher, target.as_os_str().as_encoded_bytes());
        }
        Ok(meta) if meta.file_type().is_file() => {
            let canon_target = fs::canonicalize(&candidate)
                .map_err(|err| format!("cannot resolve tracked file {safe_path}: {err}"))?;
            if !canon_target.starts_with(canon_worktree) {
                return Err(format!("tracked file escapes repository root: {safe_path}"));
            }
            let digest = hash_regular_file(&canon_target, &safe_path, total_bytes)?;
            hasher.update(b"F\0");
            feed_len_bytes(hasher, entry.path.as_bytes());
            hasher.update(entry.mode.to_be_bytes());
            hasher.update(digest);
        }
        Ok(_) => {
            hasher.update(b"O\0");
            feed_len_bytes(hasher, entry.path.as_bytes());
        }
    }
    Ok(())
}

fn read_git_index(git_dir: &Path) -> Result<Vec<u8>, String> {
    let canon_git_dir =
        fs::canonicalize(git_dir).map_err(|err| format!("cannot resolve git dir: {err}"))?;
    let index_path = canon_git_dir.join("index");
    let meta = fs::symlink_metadata(&index_path).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            "git index not found".to_owned()
        } else {
            format!("cannot inspect git index: {err}")
        }
    })?;
    if meta.file_type().is_symlink() {
        let canon_index = fs::canonicalize(&index_path)
            .map_err(|err| format!("cannot resolve git index: {err}"))?;
        if !canon_index.starts_with(&canon_git_dir) {
            return Err("git index symlink escapes git directory".to_owned());
        }
    }
    let file = File::open(&index_path).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            "git index not found".to_owned()
        } else {
            format!("cannot open git index: {err}")
        }
    })?;
    let limit = u64::try_from(MAX_GIT_INDEX_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
    let mut buf = Vec::new();
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|err| format!("cannot read git index: {err}"))?;
    if buf.len() > MAX_GIT_INDEX_BYTES {
        return Err(format!("git index exceeds {MAX_GIT_INDEX_BYTES} bytes"));
    }
    Ok(buf)
}

fn parse_git_index(data: &[u8], oid_len: usize) -> Result<Vec<IndexEntry>, String> {
    if data.len() < 12 {
        return Err("truncated git index header".to_owned());
    }
    if data.get(0..4) != Some(b"DIRC") {
        return Err("invalid git index magic".to_owned());
    }
    let version = read_be_u32(data, 4).ok_or("truncated git index version")?;
    if !matches!(version, 2..=4) {
        return Err(format!("unsupported git index version {version}"));
    }
    let entry_count_u32 = read_be_u32(data, 8).ok_or("truncated git index entry count")?;
    let entry_count =
        usize::try_from(entry_count_u32).map_err(|_| "git index entry count overflow")?;
    if entry_count > MAX_TREE_HASH_FILES {
        return Err(format!(
            "git index has {entry_count} entries (maximum is {MAX_TREE_HASH_FILES})"
        ));
    }

    let mut pos = 12usize;
    let mut prev_path: Vec<u8> = Vec::new();
    let mut total_path_bytes = 0usize;
    let mut saw_empty_path = false;
    let mut entries = Vec::with_capacity(entry_count);

    for _ in 0..entry_count {
        let entry = parse_single_index_entry(
            data,
            version,
            oid_len,
            &mut pos,
            &mut prev_path,
            &mut total_path_bytes,
            &mut saw_empty_path,
        )?;
        entries.push(entry);
    }

    validate_index_extensions(data, pos, oid_len)?;
    if saw_empty_path {
        return Err("git index entry contains unsafe path".to_owned());
    }
    Ok(entries)
}

fn parse_single_index_entry(
    data: &[u8],
    version: u32,
    oid_len: usize,
    pos: &mut usize,
    prev_path: &mut Vec<u8>,
    total_path_bytes: &mut usize,
    saw_empty_path: &mut bool,
) -> Result<IndexEntry, String> {
    let entry_start = *pos;
    let mode = read_be_u32(data, entry_start.saturating_add(24))
        .ok_or("truncated git index entry stat block")?;
    let oid_start = entry_start
        .checked_add(40)
        .ok_or("git index entry offset overflow")?;
    let oid_end = oid_start
        .checked_add(oid_len)
        .ok_or("git index entry offset overflow")?;
    let oid = data
        .get(oid_start..oid_end)
        .ok_or("truncated git index entry object id")?
        .to_vec();
    let flags = read_be_u16(data, oid_end).ok_or("truncated git index entry flags")?;
    let stage = u8::try_from((flags >> 12) & 0x3).unwrap_or(0);
    let extended = version >= 3 && (flags & 0x4000) != 0;
    *pos = oid_end
        .checked_add(2)
        .ok_or("git index entry offset overflow")?;
    if extended {
        *pos = pos
            .checked_add(2)
            .ok_or("git index entry offset overflow")?;
        if *pos > data.len() {
            return Err("truncated git index extended flags".to_owned());
        }
    }

    let path_bytes = if version == 4 {
        let strip_len = read_v4_prefix_len(data, pos)?;
        let suffix = read_nul_terminated(data, pos)?;
        let keep_len = prev_path
            .len()
            .checked_sub(strip_len)
            .ok_or("invalid git index v4 path prefix length")?;
        let full_len = keep_len
            .checked_add(suffix.len())
            .ok_or("git index v4 path length overflow")?;
        check_index_path_bounds(full_len, total_path_bytes)?;
        let mut full = Vec::with_capacity(full_len);
        if let Some(prefix) = prev_path.get(..keep_len) {
            full.extend_from_slice(prefix);
        }
        full.extend_from_slice(suffix);
        prev_path.clone_from(&full);
        full
    } else {
        let raw_slice = read_nul_terminated(data, pos)?;
        check_index_path_bounds(raw_slice.len(), total_path_bytes)?;
        let raw = raw_slice.to_vec();
        let consumed = pos.saturating_sub(entry_start);
        let pad = (8 - (consumed % 8)) % 8;
        *pos = pos
            .checked_add(pad)
            .ok_or("git index entry padding overflow")?;
        if *pos > data.len() {
            return Err("truncated git index entry padding".to_owned());
        }
        raw
    };

    let path = String::from_utf8(path_bytes)
        .map_err(|_| "git index entry path is not valid UTF-8".to_owned())?;
    if path.is_empty() {
        // Split-index (`link` extension) entries can omit paths; validate extensions first
        // so callers get the explicit split-index diagnostic before rejecting empty paths.
        *saw_empty_path = true;
    } else if !is_safe_repo_relative_path(&path) {
        return Err("git index entry contains unsafe path".to_owned());
    }
    Ok(IndexEntry {
        path,
        stage,
        mode,
        oid,
    })
}

fn check_index_path_bounds(path_len: usize, total_path_bytes: &mut usize) -> Result<(), String> {
    if path_len > MAX_INDEX_PATH_BYTES {
        return Err(format!(
            "git index entry path exceeds {MAX_INDEX_PATH_BYTES} bytes"
        ));
    }
    *total_path_bytes = total_path_bytes.saturating_add(path_len);
    if *total_path_bytes > MAX_TOTAL_INDEX_PATH_BYTES {
        return Err(format!(
            "expanded git index paths exceed {MAX_TOTAL_INDEX_PATH_BYTES} bytes"
        ));
    }
    Ok(())
}

fn validate_index_extensions(data: &[u8], mut pos: usize, oid_len: usize) -> Result<(), String> {
    let checksum_start = data
        .len()
        .checked_sub(oid_len)
        .ok_or("truncated git index checksum")?;
    if pos > checksum_start {
        return Err("truncated git index checksum".to_owned());
    }
    while pos < checksum_start {
        let header_end = pos
            .checked_add(8)
            .ok_or("git index extension offset overflow")?;
        if header_end > checksum_start {
            return Err("truncated git index extension header".to_owned());
        }
        let sig = data
            .get(pos..pos + 4)
            .ok_or("truncated git index extension signature")?;
        let ext_len = usize::try_from(
            read_be_u32(data, pos + 4).ok_or("truncated git index extension length")?,
        )
        .map_err(|_| "git index extension length overflow")?;
        let next_pos = header_end
            .checked_add(ext_len)
            .ok_or("git index extension offset overflow")?;
        if next_pos > checksum_start {
            return Err("truncated git index extension body".to_owned());
        }
        if sig == b"link" {
            return Err(
                "split git index ('link' extension) is not supported for command claims".to_owned(),
            );
        }
        if sig.first().is_some_and(u8::is_ascii_lowercase) {
            let label = String::from_utf8_lossy(sig);
            return Err(format!(
                "unsupported required git index extension '{}'",
                sanitize_or_redact_secret("extension", &label, 16, "[redacted]")
            ));
        }
        pos = next_pos;
    }
    Ok(())
}

fn read_v4_prefix_len(data: &[u8], pos: &mut usize) -> Result<usize, String> {
    let mut byte = *data
        .get(*pos)
        .ok_or("truncated git index v4 path prefix length")?;
    *pos = pos.saturating_add(1);
    let mut val = usize::from(byte & 0x7f);
    while (byte & 0x80) != 0 {
        byte = *data
            .get(*pos)
            .ok_or("truncated git index v4 path prefix length")?;
        *pos = pos.saturating_add(1);
        val = val
            .checked_add(1)
            .and_then(|v| v.checked_mul(128))
            .and_then(|v| v.checked_add(usize::from(byte & 0x7f)))
            .ok_or("git index v4 path prefix length overflow")?;
    }
    Ok(val)
}

fn read_nul_terminated<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8], String> {
    let rest = data.get(*pos..).ok_or("truncated git index entry path")?;
    let rel_nul = rest
        .iter()
        .position(|&b| b == 0)
        .ok_or("unterminated git index entry path")?;
    let slice = rest
        .get(..rel_nul)
        .ok_or("truncated git index entry path")?;
    *pos = pos
        .checked_add(rel_nul)
        .and_then(|v| v.checked_add(1))
        .ok_or("git index entry offset overflow")?;
    Ok(slice)
}

fn hash_regular_file(
    path: &Path,
    safe_display_path: &str,
    total_bytes: &mut u64,
) -> Result<[u8; 32], String> {
    let mut file = File::open(path)
        .map_err(|err| format!("cannot open tracked file {safe_display_path}: {err}"))?;
    let mut file_hasher = Sha256::new();
    let mut file_bytes = 0usize;
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES].into_boxed_slice();
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| format!("cannot read tracked file {safe_display_path}: {err}"))?;
        if n == 0 {
            break;
        }
        file_bytes = file_bytes.saturating_add(n);
        if file_bytes > MAX_SOURCE_BYTES {
            return Err(format!(
                "tracked file {safe_display_path} exceeds {MAX_SOURCE_BYTES} bytes"
            ));
        }
        *total_bytes = total_bytes.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if *total_bytes > MAX_TREE_HASH_BYTES {
            return Err(format!(
                "tracked repository files exceed {MAX_TREE_HASH_BYTES} bytes"
            ));
        }
        if let Some(chunk) = buf.get(..n) {
            file_hasher.update(chunk);
        }
    }
    Ok(file_hasher.finalize().into())
}

fn join_git_path(base: &Path, raw: &str) -> PathBuf {
    let raw_path = Path::new(raw);
    if raw_path.is_absolute() {
        return raw_path.to_path_buf();
    }
    let mut out = base.to_path_buf();
    #[cfg(windows)]
    let parts = raw.split(['/', '\\']);
    #[cfg(not(windows))]
    let parts = raw.split('/');
    for seg in parts {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            out.pop();
        } else {
            out.push(seg);
        }
    }
    out
}

fn read_submodule_head_oid(
    canon_worktree: &Path,
    canon_common_dir: &Path,
    rel_path: &str,
) -> Result<Option<Vec<u8>>, String> {
    let safe_path = safe_path_label(rel_path);
    let sub_root = join_git_path(canon_worktree, rel_path);
    let sub_meta = match fs::symlink_metadata(&sub_root) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("cannot inspect submodule {safe_path}: {err}")),
        Ok(meta) => meta,
    };
    if sub_meta.file_type().is_symlink() || !sub_meta.is_dir() {
        return Err(format!("submodule path is not a directory: {safe_path}"));
    }
    let canon_sub_root = fs::canonicalize(&sub_root)
        .map_err(|err| format!("cannot resolve submodule {safe_path}: {err}"))?;
    if !canon_sub_root.starts_with(canon_worktree) {
        return Err(format!("submodule escapes repository root: {safe_path}"));
    }
    let dot_git = canon_sub_root.join(".git");
    let dot_git_meta = match fs::symlink_metadata(&dot_git) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("cannot inspect submodule .git {safe_path}: {err}")),
        Ok(meta) => meta,
    };
    if dot_git_meta.file_type().is_symlink() {
        return Err(format!("submodule .git must not be a symlink: {safe_path}"));
    }
    let sub_git_dir = if dot_git_meta.is_dir() {
        fs::canonicalize(&dot_git)
            .map_err(|err| format!("cannot resolve submodule git dir {safe_path}: {err}"))?
    } else if dot_git_meta.is_file() {
        let text = read_small_utf8(&dot_git, MAX_SUBMODULE_HEAD_BYTES, &safe_path)?;
        let target = text
            .strip_prefix('\u{FEFF}')
            .unwrap_or(&text)
            .trim()
            .strip_prefix("gitdir:")
            .and_then(|rest| rest.lines().next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("invalid submodule .git file: {safe_path}"))?;
        let candidate = join_git_path(&canon_sub_root, target);
        fs::canonicalize(candidate)
            .map_err(|err| format!("cannot resolve submodule gitdir {safe_path}: {err}"))?
    } else {
        return Err(format!("unsupported submodule .git entry: {safe_path}"));
    };
    if !sub_git_dir.starts_with(canon_worktree) && !sub_git_dir.starts_with(canon_common_dir) {
        return Err(format!("submodule gitdir escapes repository: {safe_path}"));
    }
    let sub_common_dir =
        resolve_submodule_common_dir(&sub_git_dir, canon_worktree, canon_common_dir, &safe_path)?;

    let mut current_ref = "HEAD".to_owned();
    for _ in 0..4 {
        let content =
            resolve_submodule_ref_content(&sub_git_dir, &sub_common_dir, &current_ref, &safe_path)?;
        let trimmed = content.trim();
        if let Some(next_ref) = trimmed.strip_prefix("ref:") {
            let clean = next_ref.trim();
            if !clean.starts_with("refs/") || !is_safe_repo_relative_path(clean) {
                return Err(format!("invalid submodule HEAD symref for {safe_path}"));
            }
            clean.clone_into(&mut current_ref);
        } else if is_valid_git_oid_hex(trimmed) {
            return Ok(Some(trimmed.as_bytes().to_vec()));
        } else {
            return Err(format!("invalid submodule HEAD object id for {safe_path}"));
        }
    }
    Err(format!("submodule HEAD symref chain too deep: {safe_path}"))
}

fn resolve_submodule_common_dir(
    sub_git_dir: &Path,
    canon_worktree: &Path,
    canon_common_dir: &Path,
    safe_path: &str,
) -> Result<std::path::PathBuf, String> {
    let commondir_path = sub_git_dir.join("commondir");
    let meta = match fs::symlink_metadata(&commondir_path) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(sub_git_dir.to_path_buf()),
        Err(err) => {
            return Err(format!(
                "cannot inspect submodule commondir {safe_path}: {err}"
            ));
        }
        Ok(meta) => meta,
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "submodule commondir must be a regular file: {safe_path}"
        ));
    }
    let raw = read_small_utf8(&commondir_path, MAX_SUBMODULE_HEAD_BYTES, safe_path)?;
    let target = raw
        .strip_prefix('\u{FEFF}')
        .unwrap_or(&raw)
        .lines()
        .next()
        .unwrap_or("")
        .trim();
    if target.is_empty() {
        return Err(format!("empty submodule commondir: {safe_path}"));
    }
    let candidate = join_git_path(sub_git_dir, target);
    let canon = fs::canonicalize(candidate)
        .map_err(|err| format!("cannot resolve submodule commondir {safe_path}: {err}"))?;
    if !canon.is_dir() {
        return Err(format!(
            "submodule commondir target is not a directory: {safe_path}"
        ));
    }
    if !canon.starts_with(canon_worktree) && !canon.starts_with(canon_common_dir) {
        return Err(format!(
            "submodule commondir escapes repository: {safe_path}"
        ));
    }
    Ok(canon)
}

fn is_valid_git_oid_hex(raw: &str) -> bool {
    (raw.len() == 40 || raw.len() == 64) && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

fn resolve_submodule_ref_content(
    sub_git_dir: &Path,
    sub_common_dir: &Path,
    rel_ref: &str,
    safe_path: &str,
) -> Result<String, String> {
    if let Some(content) = read_loose_submodule_ref(sub_git_dir, rel_ref, safe_path)? {
        return Ok(content);
    }
    if rel_ref.starts_with("refs/") && sub_common_dir != sub_git_dir {
        if let Some(content) = read_loose_submodule_ref(sub_common_dir, rel_ref, safe_path)? {
            return Ok(content);
        }
    }
    if rel_ref.starts_with("refs/") {
        if let Some(content) = read_packed_submodule_ref(sub_git_dir, rel_ref, safe_path)? {
            return Ok(content);
        }
        if sub_common_dir != sub_git_dir {
            if let Some(content) = read_packed_submodule_ref(sub_common_dir, rel_ref, safe_path)? {
                return Ok(content);
            }
        }
    }
    Err(format!("cannot resolve submodule HEAD ref for {safe_path}"))
}

fn read_loose_submodule_ref(
    base_dir: &Path,
    rel_ref: &str,
    safe_path: &str,
) -> Result<Option<String>, String> {
    let ref_path = join_git_path(base_dir, rel_ref);
    let meta = match fs::symlink_metadata(&ref_path) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "cannot inspect submodule ref for {safe_path}: {err}"
            ));
        }
        Ok(meta) => meta,
    };
    if meta.file_type().is_symlink() {
        let canon_ref = fs::canonicalize(&ref_path).map_err(|err| {
            format!("cannot resolve submodule ref symlink for {safe_path}: {err}")
        })?;
        if !canon_ref.starts_with(base_dir) {
            return Err(format!(
                "submodule ref symlink escapes git dir: {safe_path}"
            ));
        }
    } else if !meta.is_file() {
        return Err(format!("submodule ref is not a regular file: {safe_path}"));
    }
    read_small_utf8(&ref_path, MAX_SUBMODULE_HEAD_BYTES, safe_path).map(Some)
}

fn read_packed_submodule_ref(
    base_dir: &Path,
    rel_ref: &str,
    safe_path: &str,
) -> Result<Option<String>, String> {
    let packed_path = base_dir.join("packed-refs");
    let packed_meta = match fs::symlink_metadata(&packed_path) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "cannot inspect submodule packed-refs for {safe_path}: {err}"
            ));
        }
        Ok(meta) => meta,
    };
    if packed_meta.file_type().is_symlink() || !packed_meta.is_file() {
        return Err(format!(
            "submodule packed-refs must be a regular file: {safe_path}"
        ));
    }
    let packed = read_small_utf8(&packed_path, MAX_PACKED_REFS_BYTES, safe_path)?;
    for line in packed.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('^') {
            continue;
        }
        if let Some((oid, name)) = trimmed.split_once(' ') {
            if name == rel_ref {
                return Ok(Some(oid.to_owned()));
            }
        }
    }
    Ok(None)
}

fn read_small_utf8(path: &Path, max_bytes: usize, safe_path: &str) -> Result<String, String> {
    let mut raw = Vec::new();
    let limit = u64::try_from(max_bytes.saturating_add(1))
        .map_err(|err| format!("invalid submodule read limit for {safe_path}: {err}"))?;
    File::open(path)
        .map_err(|err| format!("cannot read submodule metadata for {safe_path}: {err}"))?
        .take(limit)
        .read_to_end(&mut raw)
        .map_err(|err| format!("cannot read submodule metadata for {safe_path}: {err}"))?;
    if raw.len() > max_bytes {
        return Err(format!(
            "submodule metadata exceeds {max_bytes} bytes: {safe_path}"
        ));
    }
    String::from_utf8(raw)
        .map_err(|_| format!("submodule metadata is not valid UTF-8: {safe_path}"))
}

fn feed_len_bytes(hasher: &mut Sha256, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
}

fn read_be_u32(data: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = data.get(offset..end)?;
    let arr: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

fn read_be_u16(data: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice = data.get(offset..end)?;
    let arr: [u8; 2] = slice.try_into().ok()?;
    Some(u16::from_be_bytes(arr))
}
