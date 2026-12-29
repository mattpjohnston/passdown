#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::note::is_safe_repo_relative_path;
use crate::project::{discover_repo, read_git_object_format_oid_len};
use crate::truth_check::MAX_SOURCE_BYTES;

/// Maximum git index size read during offline tree hashing (32 MiB).
pub const MAX_GIT_INDEX_BYTES: usize = 32 * 1024 * 1024;

/// Maximum number of tracked index entries accepted during tree hashing.
pub const MAX_TREE_HASH_FILES: usize = 16_384;

/// Maximum aggregate file bytes read during tree hashing (64 MiB).
pub const MAX_TREE_HASH_BYTES: u64 = 64 * 1024 * 1024;

const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const MAX_SUBMODULE_HEAD_BYTES: usize = 4096;

struct IndexEntry {
    path: String,
    stage: u8,
    mode: u32,
    oid: Vec<u8>,
}

/// Compute a deterministic SHA-256 fingerprint of tracked files from `<git_dir>/index`
/// and the working tree without spawning `git` or using the network.
///
/// Supports git index versions 2, 3, and 4 as well as SHA-1 and SHA-256 object formats
/// and linked git worktrees.
///
/// # Errors
///
/// Returns a descriptive error message when the directory is not a git repository,
/// the git index is missing/corrupt/oversized, an entry escapes the repository root,
/// or file limits are exceeded.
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

    for entry in &entries {
        hash_index_entry(
            &mut hasher,
            &canon_worktree,
            &canon_common_dir,
            entry,
            &mut total_bytes,
        )?;
    }

    Ok(format!("{:x}", hasher.finalize()))
}

fn hash_index_entry(
    hasher: &mut Sha256,
    canon_worktree: &Path,
    canon_common_dir: &Path,
    entry: &IndexEntry,
    total_bytes: &mut u64,
) -> Result<(), String> {
    if entry.stage != 0 {
        hasher.update(b"C\0");
        feed_len_bytes(hasher, entry.path.as_bytes());
        hasher.update([entry.stage]);
        hasher.update(entry.mode.to_be_bytes());
        hasher.update(&entry.oid);
        return Ok(());
    }
    if entry.mode == 0o160_000 {
        hasher.update(b"G\0");
        feed_len_bytes(hasher, entry.path.as_bytes());
        hasher.update(&entry.oid);
        if let Some(sub_head) = read_submodule_head(canon_worktree, canon_common_dir, &entry.path) {
            hasher.update(b"H\0");
            feed_len_bytes(hasher, &sub_head);
        }
        return Ok(());
    }

    let candidate = canon_worktree.join(&entry.path);
    match fs::symlink_metadata(&candidate) {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            hasher.update(b"D\0");
            feed_len_bytes(hasher, entry.path.as_bytes());
        }
        Err(err) => {
            return Err(format!("cannot inspect tracked path {}: {err}", entry.path));
        }
        Ok(meta) if meta.file_type().is_symlink() => {
            let parent = candidate
                .parent()
                .ok_or_else(|| format!("tracked symlink has no parent: {}", entry.path))?;
            let canon_parent = fs::canonicalize(parent)
                .map_err(|err| format!("cannot resolve symlink parent {}: {err}", entry.path))?;
            if !canon_parent.starts_with(canon_worktree) {
                return Err(format!(
                    "tracked symlink escapes repository root: {}",
                    entry.path
                ));
            }
            let target = fs::read_link(&candidate)
                .map_err(|err| format!("cannot read symlink {}: {err}", entry.path))?;
            hasher.update(b"L\0");
            feed_len_bytes(hasher, entry.path.as_bytes());
            feed_len_bytes(hasher, target.as_os_str().as_encoded_bytes());
        }
        Ok(meta) if meta.file_type().is_file() => {
            let canon_target = fs::canonicalize(&candidate)
                .map_err(|err| format!("cannot resolve tracked file {}: {err}", entry.path))?;
            if !canon_target.starts_with(canon_worktree) {
                return Err(format!(
                    "tracked file escapes repository root: {}",
                    entry.path
                ));
            }
            let digest = hash_regular_file(&canon_target, &entry.path, total_bytes)?;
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
    let mut entries = Vec::with_capacity(entry_count);

    for _ in 0..entry_count {
        let entry_start = pos;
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
        pos = oid_end
            .checked_add(2)
            .ok_or("git index entry offset overflow")?;
        if extended {
            pos = pos
                .checked_add(2)
                .ok_or("git index entry offset overflow")?;
            if pos > data.len() {
                return Err("truncated git index extended flags".to_owned());
            }
        }

        let path_bytes = if version == 4 {
            let strip_len = read_v4_prefix_len(data, &mut pos)?;
            let suffix = read_nul_terminated(data, &mut pos)?;
            let keep_len = prev_path
                .len()
                .checked_sub(strip_len)
                .ok_or("invalid git index v4 path prefix length")?;
            let mut full = Vec::with_capacity(keep_len.saturating_add(suffix.len()));
            if let Some(prefix) = prev_path.get(..keep_len) {
                full.extend_from_slice(prefix);
            }
            full.extend_from_slice(suffix);
            prev_path.clone_from(&full);
            full
        } else {
            let raw = read_nul_terminated(data, &mut pos)?.to_vec();
            let consumed = pos.saturating_sub(entry_start);
            let pad = (8 - (consumed % 8)) % 8;
            pos = pos
                .checked_add(pad)
                .ok_or("git index entry padding overflow")?;
            if pos > data.len() {
                return Err("truncated git index entry padding".to_owned());
            }
            raw
        };

        let path = String::from_utf8(path_bytes)
            .map_err(|_| "git index entry path is not valid UTF-8".to_owned())?;
        if !is_safe_repo_relative_path(&path) {
            return Err("git index entry contains unsafe path".to_owned());
        }
        entries.push(IndexEntry {
            path,
            stage,
            mode,
            oid,
        });
    }

    Ok(entries)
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
    display_path: &str,
    total_bytes: &mut u64,
) -> Result<[u8; 32], String> {
    let mut file = File::open(path)
        .map_err(|err| format!("cannot open tracked file {display_path}: {err}"))?;
    let mut file_hasher = Sha256::new();
    let mut file_bytes = 0usize;
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES].into_boxed_slice();
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| format!("cannot read tracked file {display_path}: {err}"))?;
        if n == 0 {
            break;
        }
        file_bytes = file_bytes.saturating_add(n);
        if file_bytes > MAX_SOURCE_BYTES {
            return Err(format!(
                "tracked file {display_path} exceeds {MAX_SOURCE_BYTES} bytes"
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

fn read_submodule_head(
    canon_worktree: &Path,
    canon_common_dir: &Path,
    rel_path: &str,
) -> Option<Vec<u8>> {
    let sub_root = canon_worktree.join(rel_path);
    let canon_sub_root = fs::canonicalize(&sub_root).ok()?;
    if !canon_sub_root.starts_with(canon_worktree) {
        return None;
    }
    let dot_git = canon_sub_root.join(".git");
    let meta = fs::symlink_metadata(&dot_git).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    let sub_git_dir = if meta.is_dir() {
        fs::canonicalize(&dot_git).ok()?
    } else if meta.is_file() {
        let mut raw = Vec::new();
        File::open(&dot_git)
            .ok()?
            .take(u64::try_from(MAX_SUBMODULE_HEAD_BYTES).ok()?)
            .read_to_end(&mut raw)
            .ok()?;
        let text = String::from_utf8(raw).ok()?;
        let target = text.trim().strip_prefix("gitdir:")?.trim();
        let target_path = Path::new(target);
        let candidate = if target_path.is_absolute() {
            target_path.to_path_buf()
        } else {
            canon_sub_root.join(target_path)
        };
        fs::canonicalize(candidate).ok()?
    } else {
        return None;
    };
    if !sub_git_dir.starts_with(canon_worktree) && !sub_git_dir.starts_with(canon_common_dir) {
        return None;
    }
    let head_path = sub_git_dir.join("HEAD");
    let head_meta = fs::symlink_metadata(&head_path).ok()?;
    if head_meta.file_type().is_symlink() {
        let canon_head = fs::canonicalize(&head_path).ok()?;
        if !canon_head.starts_with(&sub_git_dir) {
            return None;
        }
    } else if !head_meta.is_file() {
        return None;
    }
    let mut head_bytes = Vec::new();
    File::open(head_path)
        .ok()?
        .take(u64::try_from(MAX_SUBMODULE_HEAD_BYTES).ok()?)
        .read_to_end(&mut head_bytes)
        .ok()?;
    Some(head_bytes)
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
