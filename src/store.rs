#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::guards::{bounded_glob_matches, validate_bounded_pin_glob};
use crate::note::{
    load_note_by_id, load_note_from_path, parse_note, serialize_note, Label, Note, NoteError,
    NoteId, PinKind, Sharing, SourceKind, Status, MAX_NOTE_BYTES,
};
use crate::sanitize::sanitize_single_line;
use crate::secrets::{has_secret_text, redact_if_secret, sanitize_or_redact_secret};
use crate::section::normalize_line_endings;

/// Maximum number of notes surfaced for a single exact-match target.
pub const MAX_NOTES_PER_TARGET: usize = 3;

/// Maximum number of entries retained in `events.jsonl`.
pub const MAX_EVENT_LOG_ENTRIES: usize = 200;

/// Maximum number of `(session_id, agent_key)` entries retained in [`DeliveryState`].
pub const MAX_DELIVERY_ENTRIES: usize = 256;

/// Maximum number of IDs retained per set inside a [`DeliveryState`] entry.
pub const MAX_IDS_PER_ENTRY: usize = 512;

/// Default timeout used by store mutations when acquiring [`ProjectLock`].
const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_millis(500);

/// Lockfile name stored inside a project's `state_dir`.
const LOCK_FILE_NAME: &str = ".passdown.lock";

/// Maximum bytes read from JSON/JSONL state files (16 MiB).
const MAX_STATE_BYTES: usize = 16 * 1024 * 1024;

static ATOMIC_WRITE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Errors returned by note storage, delivery state, and event log operations.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("store I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("note error: {0}")]
    Note(#[from] NoteError),

    #[error("cannot revive withdrawn note {0:?}")]
    CannotReviveWithdrawn(String),

    #[error("cannot overwrite note {0:?} marked wrong without explicit replacement")]
    CannotOverwriteWrong(String),

    #[error("timed out waiting for project lock {0}")]
    LockTimeout(String),

    #[error("note {0:?} not found")]
    NoteNotFound(String),

    #[error("round-trip verification failed for note {id:?}: {reason}")]
    RoundTripMismatch { id: String, reason: String },

    #[error("invalid JSON state: {0}")]
    Json(#[from] serde_json::Error),

    #[error("state file exceeds maximum size of {max_bytes} bytes")]
    StateTooLarge { max_bytes: usize },

    #[error("invalid target path for atomic write: {0}")]
    InvalidPath(String),
}

impl StoreError {
    /// Construct [`StoreError::NoteNotFound`] with secret-shaped IDs redacted.
    #[must_use]
    pub fn note_not_found(id: &str) -> Self {
        Self::NoteNotFound(redact_if_secret("id", id))
    }
}

/// Cross-platform OS-managed advisory lock guard for per-project state mutations.
///
/// Acquires an exclusive lock on the persistent `<state_dir>/.passdown.lock`
/// file via [`File::try_lock`], so the OS releases it automatically when the
/// guard drops or the process exits unexpectedly.
#[derive(Debug)]
pub struct ProjectLock {
    _file: File,
    path: PathBuf,
}

impl ProjectLock {
    /// Acquire the exclusive per-project lock inside `state_dir`, retrying with
    /// short backoff up to `timeout`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::LockTimeout`] if the lock remains held past
    /// `timeout`, or [`StoreError::Io`] on filesystem failure.
    pub fn acquire(state_dir: &Path, timeout: Duration) -> Result<Self, StoreError> {
        ensure_not_symlink_dir(state_dir, "state directory")?;
        fs::create_dir_all(state_dir)?;
        let lock_path = state_dir.join(LOCK_FILE_NAME);
        let pre_meta = match fs::symlink_metadata(&lock_path) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                return Err(StoreError::InvalidPath(format!(
                    "refusing non-regular or symlinked lockfile {}",
                    lock_path.display()
                )));
            }
            Ok(meta) => Some(meta),
            Err(err) if err.kind() == ErrorKind::NotFound => None,
            Err(err) => return Err(StoreError::Io(err)),
        };
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;
        let open_meta = file.metadata()?;
        if !open_meta.is_file() {
            return Err(StoreError::InvalidPath(format!(
                "refusing non-regular lockfile {}",
                lock_path.display()
            )));
        }
        #[cfg(unix)]
        if let Some(before) = pre_meta {
            use std::os::unix::fs::MetadataExt;
            if open_meta.dev() != before.dev() || open_meta.ino() != before.ino() {
                return Err(StoreError::InvalidPath(format!(
                    "lockfile changed during open: {}",
                    lock_path.display()
                )));
            }
        }
        #[cfg(not(unix))]
        let _ = pre_meta;
        let deadline = Instant::now() + timeout;
        let mut sleep_ms = 5u64;

        loop {
            match file.try_lock() {
                Ok(()) => {
                    return Ok(Self {
                        _file: file,
                        path: lock_path,
                    });
                }
                Err(TryLockError::WouldBlock) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(StoreError::LockTimeout(lock_path.display().to_string()));
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    std::thread::sleep(Duration::from_millis(sleep_ms).min(remaining));
                    sleep_ms = (sleep_ms + 5).min(20);
                }
                Err(TryLockError::Error(err)) => return Err(StoreError::Io(err)),
            }
        }
    }

    /// Path to the persistent lockfile on disk.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Write `content` to `path` atomically via a unique sibling temp file,
/// `sync_all()`, and `rename`.
///
/// Creates missing parent directories automatically and removes the temp file
/// if any step fails.
///
/// # Errors
///
/// Returns [`StoreError::InvalidPath`] if `path` has no file name, or
/// [`StoreError::Io`] on filesystem failure.
pub fn write_atomic(path: &Path, content: &[u8]) -> Result<(), StoreError> {
    write_atomic_inner(path, content, false)
}

/// Same as [`write_atomic`], creating the temporary file with restrictive
/// owner-only permissions (`0600` on Unix) before writing and renaming.
///
/// # Errors
///
/// Returns [`StoreError::InvalidPath`] if `path` has no file name, or
/// [`StoreError::Io`] on filesystem failure.
pub fn write_atomic_private(path: &Path, content: &[u8]) -> Result<(), StoreError> {
    write_atomic_inner(path, content, true)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
))]
const UNIX_NONBLOCK_NOFOLLOW: i32 = 0o4000 | 0o400_000;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_NONBLOCK_NOFOLLOW: i32 = 0o4000 | 0o100_000;
#[cfg(target_os = "macos")]
const UNIX_NONBLOCK_NOFOLLOW: i32 = 0x0004 | 0x0100;

/// Open `path` read-only with `O_NONBLOCK | O_NOFOLLOW` on Linux and macOS so
/// callers cannot block on a FIFO swap or follow a final-component symlink race.
///
/// # Errors
///
/// Returns [`std::io::Error`] if opening fails (including `ELOOP` on symlinks
/// when `O_NOFOLLOW` is active).
pub fn open_readonly_nofollow_nonblock(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        ),
        target_os = "macos"
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_NONBLOCK_NOFOLLOW);
    }
    opts.open(path)
}

fn ensure_not_symlink_dir(dir: &Path, label: &str) -> Result<(), StoreError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
            Err(StoreError::InvalidPath(format!(
                "refusing symlinked or non-directory {label} {}",
                dir.display()
            )))
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(StoreError::Io(err)),
    }
}

fn write_atomic_inner(path: &Path, content: &[u8], private: bool) -> Result<(), StoreError> {
    let file_name = path
        .file_name()
        .ok_or_else(|| StoreError::InvalidPath(path.display().to_string()))?;
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)?;

    let pid = std::process::id();
    let (tmp_path, mut file) = create_unique_temp_file(parent, file_name, pid, private)?;

    let write_res = file
        .write_all(content)
        .and_then(|()| file.sync_all())
        .and_then(|()| {
            drop(file);
            fs::rename(&tmp_path, path)
        });

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(StoreError::Io(err));
    }

    Ok(())
}

fn create_unique_temp_file(
    parent: &Path,
    file_name: &std::ffi::OsStr,
    pid: u32,
    private: bool,
) -> Result<(PathBuf, fs::File), StoreError> {
    for _ in 0..32 {
        let seq = ATOMIC_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut tmp_name = OsString::from(".");
        tmp_name.push(file_name);
        tmp_name.push(format!(".tmp.{pid}.{seq}"));
        let tmp_path = parent.join(tmp_name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = private;
        match opts.open(&tmp_path) {
            Ok(file) => return Ok((tmp_path, file)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
            Err(err) => return Err(StoreError::Io(err)),
        }
    }
    Err(StoreError::Io(std::io::Error::new(
        ErrorKind::AlreadyExists,
        "failed to allocate unique temporary file name",
    )))
}

/// Summary of a corrupt, unreadable, or ID-mismatched note file in the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorruptNote {
    pub file_name: String,
    pub error: String,
}

/// Result of scanning all `.md` note files in a [`NoteStore`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadReport {
    pub notes: Vec<Note>,
    pub corrupt: Vec<CorruptNote>,
}

/// Persistent file-backed store for notes and per-project runtime state.
#[derive(Debug, Clone)]
pub struct NoteStore {
    notes_dir: PathBuf,
    state_dir: PathBuf,
}

impl NoteStore {
    /// Construct a [`NoteStore`] rooted at `notes_dir` and `state_dir`.
    #[must_use]
    pub fn new(notes_dir: PathBuf, state_dir: PathBuf) -> Self {
        Self {
            notes_dir,
            state_dir,
        }
    }

    #[must_use]
    pub fn notes_dir(&self) -> &Path {
        &self.notes_dir
    }

    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Save `note` atomically to `<notes_dir>/<id>.md` after validating and
    /// verifying a full serialize/parse round-trip.
    ///
    /// Refuses to overwrite a note whose existing file on disk has
    /// [`Status::Withdrawn`] or [`Status::Wrong`]. Use [`Self::replace_note`]
    /// to explicitly replace a note marked wrong.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CannotReviveWithdrawn`] when attempting to write
    /// over a withdrawn tombstone, [`StoreError::CannotOverwriteWrong`] when
    /// attempting to overwrite a note marked wrong, [`StoreError::LockTimeout`]
    /// if the project lock cannot be acquired, or [`StoreError::Note`] /
    /// [`StoreError::RoundTripMismatch`] / [`StoreError::Io`] on failure.
    pub fn save_note(&self, note: &Note) -> Result<PathBuf, StoreError> {
        self.save_note_with_policy(note, false)
    }

    /// Explicitly save `note`, allowing replacement of an existing
    /// [`Status::Wrong`] note while still refusing to revive a
    /// [`Status::Withdrawn`] tombstone.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::CannotReviveWithdrawn`] when attempting to write
    /// over a withdrawn tombstone, [`StoreError::LockTimeout`] if the project
    /// lock cannot be acquired, or [`StoreError::Note`] /
    /// [`StoreError::RoundTripMismatch`] / [`StoreError::Io`] on failure.
    pub fn replace_note(&self, note: &Note) -> Result<PathBuf, StoreError> {
        self.save_note_with_policy(note, true)
    }

    pub(crate) fn save_note_locked(
        &self,
        lock: &ProjectLock,
        note: &Note,
    ) -> Result<PathBuf, StoreError> {
        self.save_note_with_policy_locked(lock, note, false)
    }

    pub(crate) fn replace_note_locked(
        &self,
        lock: &ProjectLock,
        note: &Note,
    ) -> Result<PathBuf, StoreError> {
        self.save_note_with_policy_locked(lock, note, true)
    }

    fn save_note_with_policy(
        &self,
        note: &Note,
        allow_overwrite_wrong: bool,
    ) -> Result<PathBuf, StoreError> {
        let lock = ProjectLock::acquire(&self.state_dir, DEFAULT_LOCK_TIMEOUT)?;
        self.save_note_with_policy_locked(&lock, note, allow_overwrite_wrong)
    }

    fn save_note_with_policy_locked(
        &self,
        lock: &ProjectLock,
        note: &Note,
        allow_overwrite_wrong: bool,
    ) -> Result<PathBuf, StoreError> {
        self.assert_lock_matches(lock)?;
        ensure_not_symlink_dir(&self.notes_dir, "notes directory")?;
        let path = self.note_path(&note.header.id);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(StoreError::InvalidPath(format!(
                        "refusing non-regular or symlinked note file {}",
                        path.display()
                    )));
                }
                let existing = load_note_from_path(&path)?;
                if existing.header.status == Status::Withdrawn {
                    return Err(StoreError::CannotReviveWithdrawn(
                        note.header.id.as_str().to_owned(),
                    ));
                }
                if !allow_overwrite_wrong && existing.header.status == Status::Wrong {
                    return Err(StoreError::CannotOverwriteWrong(
                        note.header.id.as_str().to_owned(),
                    ));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(StoreError::Io(err)),
        }
        write_verified_note(&path, note)?;
        Ok(path)
    }

    /// Load a single note by validated [`NoteId`].
    ///
    /// # Errors
    ///
    /// Returns [`NoteError`] if the note cannot be read, fails validation, or
    /// its internal ID does not match `id`.
    pub fn load_by_id(&self, id: &NoteId) -> Result<Note, NoteError> {
        load_note_by_id(&self.notes_dir, id)
    }

    /// Scan `notes_dir` for all `.md` note files, separating valid notes from
    /// corrupt files and filename/ID mismatches.
    ///
    /// Ignores non-`.md` files and hidden files starting with `.`. A missing
    /// `notes_dir` is treated as an empty store (`notes: []`, `corrupt: []`).
    /// Valid notes are returned sorted deterministically by `id`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] if `notes_dir` cannot be enumerated for a
    /// reason other than `NotFound`.
    pub fn load_all(&self) -> Result<LoadReport, StoreError> {
        load_notes_dir(&self.notes_dir, None)
    }

    /// Scan `self.notes_dir` and each directory in `extra_notes_dirs`, merging
    /// duplicate note IDs with strict safety precedence:
    ///
    /// - Any note ID with a corrupt or invalid file in ANY layer is suppressed
    ///   so a damaged tombstone cannot revive an active copy.
    /// - [`Status::Withdrawn`] in ANY layer always wins (cannot be revived by
    ///   another layer regardless of order).
    /// - [`Status::Wrong`] beats [`Status::Active`] across layers (so marking
    ///   a shared note wrong locally hides its answer).
    /// - On equal status, the earlier layer wins (private before repo-shared
    ///   before external), keeping ordering deterministic.
    ///
    /// Rejects symlinks and non-regular files in every layer and records
    /// unreadable secondary layers (including `ENOTDIR` when `.passdown` is a
    /// regular file) in `corrupt` without disabling private notes. While a
    /// secondary layer is unreadable, any tombstones (`Withdrawn` or `Wrong`)
    /// inside it cannot be observed.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] if `self.notes_dir` cannot be enumerated for
    /// a reason other than `NotFound`.
    pub fn load_all_layered(&self, extra_notes_dirs: &[PathBuf]) -> Result<LoadReport, StoreError> {
        let mut seen_canon_dirs = BTreeSet::new();
        if let Ok(canon) = fs::canonicalize(&self.notes_dir) {
            seen_canon_dirs.insert(canon);
        }

        let (primary, mut corrupt_ids) = load_notes_dir_with_ids(&self.notes_dir, None)?;
        let mut merged: BTreeMap<String, Note> = BTreeMap::new();
        for note in primary.notes {
            merged.insert(note.header.id.as_str().to_owned(), note);
        }
        let mut corrupt = primary.corrupt;

        for extra_dir in extra_notes_dirs {
            let prefix = layer_corrupt_prefix(extra_dir);
            let canon = match validate_extra_layer_dir(extra_dir) {
                Ok(Some(path)) => path,
                Ok(None) => continue,
                Err(reason) => {
                    corrupt.push(CorruptNote {
                        file_name: prefix,
                        error: reason,
                    });
                    continue;
                }
            };
            if !seen_canon_dirs.insert(canon) {
                continue;
            }
            let (report, layer_corrupt_ids) =
                match load_notes_dir_with_ids(extra_dir, Some(&prefix)) {
                    Ok(loaded) => loaded,
                    Err(err) => {
                        let msg = err.to_string();
                        let error = if has_secret_text("error", &msg) {
                            "error redacted (secret detected)".to_owned()
                        } else {
                            msg
                        };
                        corrupt.push(CorruptNote {
                            file_name: prefix,
                            error,
                        });
                        continue;
                    }
                };
            corrupt_ids.extend(layer_corrupt_ids);
            for note in report.notes {
                merge_note_entry(&mut merged, note, false);
            }
            corrupt.extend(report.corrupt);
        }

        for id in &corrupt_ids {
            merged.remove(id);
        }

        corrupt.sort_by(|a, b| a.file_name.cmp(&b.file_name).then(a.error.cmp(&b.error)));
        Ok(LoadReport {
            notes: merged.into_values().collect(),
            corrupt,
        })
    }

    /// Return active [`Sharing::Team`] notes discovered across valid layers,
    /// keyed by note ID (first valid layer wins; corrupt notes excluded).
    ///
    /// Callers that display team notes should still enforce `Withdrawn` and
    /// `Wrong` precedence from [`Self::load_all_layered`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] if `self.notes_dir` cannot be enumerated for
    /// a reason other than `NotFound`.
    pub fn active_team_notes(
        &self,
        extra_notes_dirs: &[PathBuf],
    ) -> Result<BTreeMap<String, Note>, StoreError> {
        let mut seen_canon_dirs = BTreeSet::new();
        if let Ok(canon) = fs::canonicalize(&self.notes_dir) {
            seen_canon_dirs.insert(canon);
        }
        let mut team_notes = BTreeMap::new();
        let (primary, mut corrupt_ids) = load_notes_dir_with_ids(&self.notes_dir, None)?;
        for note in primary.notes {
            if note.header.status == Status::Active && note.header.sharing == Sharing::Team {
                team_notes
                    .entry(note.header.id.as_str().to_owned())
                    .or_insert(note);
            }
        }
        for extra_dir in extra_notes_dirs {
            let Ok(Some(canon)) = validate_extra_layer_dir(extra_dir) else {
                continue;
            };
            if !seen_canon_dirs.insert(canon) {
                continue;
            }
            let prefix = layer_corrupt_prefix(extra_dir);
            if let Ok((report, layer_corrupt_ids)) =
                load_notes_dir_with_ids(extra_dir, Some(&prefix))
            {
                corrupt_ids.extend(layer_corrupt_ids);
                for note in report.notes {
                    if note.header.status == Status::Active && note.header.sharing == Sharing::Team
                    {
                        team_notes
                            .entry(note.header.id.as_str().to_owned())
                            .or_insert(note);
                    }
                }
            }
        }
        for id in &corrupt_ids {
            team_notes.remove(id);
        }
        Ok(team_notes)
    }

    /// Return the set of note IDs that have an active [`Sharing::Team`] copy
    /// in any valid layer (used by `passdown review` to avoid re-suggesting
    /// already-shared notes).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] if `self.notes_dir` cannot be enumerated for
    /// a reason other than `NotFound`.
    pub fn active_team_note_ids(
        &self,
        extra_notes_dirs: &[PathBuf],
    ) -> Result<BTreeSet<String>, StoreError> {
        Ok(self
            .active_team_notes(extra_notes_dirs)?
            .into_keys()
            .collect())
    }

    /// Load a single note by [`NoteId`] across `self.notes_dir` and
    /// `extra_notes_dirs` using the same precedence as
    /// [`Self::load_all_layered`].
    ///
    /// Fails closed if `<id>.md` exists in any inspected layer and is a
    /// symlink, non-regular file, corrupt, or has a mismatched internal ID.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Note`], [`StoreError::InvalidPath`], or
    /// [`StoreError::Io`] on failure.
    pub fn load_by_id_layered(
        &self,
        id: &NoteId,
        extra_notes_dirs: &[PathBuf],
    ) -> Result<Option<Note>, StoreError> {
        self.load_by_id_layered_for_audience(id, extra_notes_dirs, false)
    }

    /// Same as [`Self::load_by_id_layered`], preferring an [`Status::Active`]
    /// [`Sharing::Team`] copy over an [`Status::Active`] [`Sharing::Private`]
    /// copy when `prefer_team` is `true`.
    ///
    /// [`Status::Withdrawn`] and [`Status::Wrong`] in ANY layer still win.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Note`], [`StoreError::InvalidPath`], or
    /// [`StoreError::Io`] on failure.
    pub fn load_by_id_layered_for_audience(
        &self,
        id: &NoteId,
        extra_notes_dirs: &[PathBuf],
        prefer_team: bool,
    ) -> Result<Option<Note>, StoreError> {
        Ok(self
            .load_by_id_layered_for_audience_with_sha256(id, extra_notes_dirs, prefer_team)?
            .map(|(note, _sha256)| note))
    }

    /// Same as [`Self::load_by_id_layered_for_audience`], also returning the
    /// raw file SHA-256 of the winning note layer for external receipt checks.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Note`], [`StoreError::InvalidPath`], or
    /// [`StoreError::Io`] on failure.
    pub fn load_by_id_layered_for_audience_with_sha256(
        &self,
        id: &NoteId,
        extra_notes_dirs: &[PathBuf],
        prefer_team: bool,
    ) -> Result<Option<(Note, String)>, StoreError> {
        let mut seen_canon_dirs = BTreeSet::new();
        let mut selected: Option<(Note, String)> = None;

        for (is_extra, dir) in std::iter::once((false, &self.notes_dir))
            .chain(extra_notes_dirs.iter().map(|d| (true, d)))
        {
            let canon = if is_extra {
                match validate_extra_layer_dir(dir) {
                    Ok(Some(path)) => path,
                    Ok(None) => continue,
                    Err(reason) => {
                        if is_not_directory_reason(&reason) {
                            continue;
                        }
                        return Err(StoreError::InvalidPath(format!(
                            "{}: {reason}",
                            dir.display()
                        )));
                    }
                }
            } else {
                match fs::canonicalize(dir) {
                    Ok(path) => path,
                    Err(err) if err.kind() == ErrorKind::NotFound => continue,
                    Err(err) => return Err(StoreError::Io(err)),
                }
            };
            if !seen_canon_dirs.insert(canon) {
                continue;
            }
            let candidate_path = dir.join(format!("{}.md", id.as_str()));
            match fs::symlink_metadata(&candidate_path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                        return Err(StoreError::InvalidPath(format!(
                            "refusing non-regular or symlinked note file {}",
                            candidate_path.display()
                        )));
                    }
                    let (note, sha256) = crate::receipts::load_note_with_sha256(&candidate_path)?;
                    if note.header.id != *id {
                        return Err(StoreError::Note(NoteError::IdMismatch {
                            expected: redact_if_secret("id", id.as_str()),
                            found: redact_if_secret("id", note.header.id.as_str()),
                        }));
                    }
                    match &mut selected {
                        None => selected = Some((note, sha256)),
                        Some((existing, existing_sha))
                            if should_replace_note(existing, &note, prefer_team) =>
                        {
                            *existing = note;
                            *existing_sha = sha256;
                        }
                        Some(_) => {}
                    }
                }
                Err(err)
                    if err.kind() == ErrorKind::NotFound
                        || err.kind() == ErrorKind::NotADirectory => {}
                Err(err) => return Err(StoreError::Io(err)),
            }
        }

        Ok(selected)
    }

    /// Mark a note as [`Status::Wrong`] across `self.notes_dir` and
    /// `extra_notes_dirs`, writing a local private override to
    /// `self.notes_dir` without modifying shared repositories.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NoteNotFound`], [`StoreError::CannotReviveWithdrawn`],
    /// [`StoreError::LockTimeout`], [`StoreError::Note`], [`StoreError::InvalidPath`],
    /// or [`StoreError::Io`].
    pub fn mark_wrong_layered(
        &self,
        id: &NoteId,
        reason: Option<String>,
        extra_notes_dirs: &[PathBuf],
    ) -> Result<Note, StoreError> {
        let _lock = ProjectLock::acquire(&self.state_dir, DEFAULT_LOCK_TIMEOUT)?;
        let mut note = self
            .load_by_id_layered(id, extra_notes_dirs)?
            .ok_or_else(|| StoreError::note_not_found(id.as_str()))?;
        if note.header.status == Status::Withdrawn {
            return Err(StoreError::CannotReviveWithdrawn(id.as_str().to_owned()));
        }
        note.header.status = Status::Wrong;
        note.header.status_reason = normalize_status_reason(reason);
        let path = self.note_path(id);
        write_verified_note(&path, &note)?;
        Ok(note)
    }

    /// Permanently withdraw a note visible across `self.notes_dir` and
    /// `extra_notes_dirs`, writing the tombstone into the private store
    /// without modifying shared repositories.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NoteNotFound`], [`StoreError::LockTimeout`],
    /// [`StoreError::Note`], [`StoreError::InvalidPath`], or [`StoreError::Io`].
    pub fn withdraw_note_layered(
        &self,
        id: &NoteId,
        reason: Option<String>,
        extra_notes_dirs: &[PathBuf],
    ) -> Result<Note, StoreError> {
        let lock = ProjectLock::acquire(&self.state_dir, DEFAULT_LOCK_TIMEOUT)?;
        self.withdraw_note_layered_locked(&lock, id, reason, extra_notes_dirs)
    }

    pub(crate) fn withdraw_note_layered_locked(
        &self,
        lock: &ProjectLock,
        id: &NoteId,
        reason: Option<String>,
        extra_notes_dirs: &[PathBuf],
    ) -> Result<Note, StoreError> {
        self.assert_lock_matches(lock)?;
        ensure_not_symlink_dir(&self.notes_dir, "notes directory")?;
        let mut note = self
            .load_by_id_layered(id, extra_notes_dirs)?
            .ok_or_else(|| StoreError::note_not_found(id.as_str()))?;
        note.header.status = Status::Withdrawn;
        note.body.clear();
        note.header.trigger_phrases.clear();
        note.header.not_read.clear();
        for source in &mut note.header.sources {
            source.quotes.clear();
            source.section = None;
            source.symbol = None;
        }
        note.header.status_reason = normalize_status_reason(reason);
        let path = self.note_path(id);
        write_verified_note(&path, &note)?;
        Ok(note)
    }

    pub(crate) fn write_tombstone_locked(
        &self,
        lock: &ProjectLock,
        tombstone: &Note,
    ) -> Result<PathBuf, StoreError> {
        self.assert_lock_matches(lock)?;
        ensure_not_symlink_dir(&self.notes_dir, "notes directory")?;
        if tombstone.header.status != Status::Withdrawn {
            return Err(StoreError::InvalidPath(
                "expected withdrawn tombstone note".to_owned(),
            ));
        }
        let path = self.note_path(&tombstone.header.id);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                return Err(StoreError::InvalidPath(format!(
                    "refusing non-regular or symlinked note file {}",
                    path.display()
                )));
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(StoreError::Io(err)),
        }
        write_verified_note(&path, tombstone)?;
        Ok(path)
    }

    pub(crate) fn shared_override_status(
        id: &NoteId,
        extra_notes_dirs: &[PathBuf],
    ) -> Result<Option<Status>, StoreError> {
        let mut highest: Option<Status> = None;
        for dir in extra_notes_dirs {
            let Ok(Some(_)) = validate_extra_layer_dir(dir) else {
                continue;
            };
            let candidate = dir.join(format!("{}.md", id.as_str()));
            match fs::symlink_metadata(&candidate) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                    return Err(StoreError::InvalidPath(format!(
                        "refusing non-regular or symlinked note file {}",
                        candidate.display()
                    )));
                }
                Ok(_) => {
                    let note = load_note_from_path(&candidate)?;
                    if note.header.id != *id {
                        return Err(StoreError::Note(NoteError::IdMismatch {
                            expected: redact_if_secret("id", id.as_str()),
                            found: redact_if_secret("id", note.header.id.as_str()),
                        }));
                    }
                    if matches!(note.header.status, Status::Wrong | Status::Withdrawn)
                        && highest.is_none_or(|prev| {
                            status_override_rank(note.header.status) > status_override_rank(prev)
                        })
                    {
                        highest = Some(note.header.status);
                    }
                }
                Err(err)
                    if err.kind() == ErrorKind::NotFound
                        || err.kind() == ErrorKind::NotADirectory => {}
                Err(err) => return Err(StoreError::Io(err)),
            }
        }
        Ok(highest)
    }

    fn assert_lock_matches(&self, lock: &ProjectLock) -> Result<(), StoreError> {
        if lock.path() != self.state_dir.join(LOCK_FILE_NAME) {
            return Err(StoreError::InvalidPath(
                "project lock does not match store state_dir".to_owned(),
            ));
        }
        Ok(())
    }

    /// Mark an existing note as [`Status::Wrong`] with an optional sanitized
    /// single-line reason, leaving every other note untouched.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NoteNotFound`] if the note does not exist,
    /// [`StoreError::CannotReviveWithdrawn`] if it is already withdrawn,
    /// [`StoreError::LockTimeout`] if the project lock cannot be acquired, or
    /// [`StoreError::Note`] / [`StoreError::Io`] on failure.
    pub fn mark_wrong(&self, id: &NoteId, reason: Option<String>) -> Result<Note, StoreError> {
        let _lock = ProjectLock::acquire(&self.state_dir, DEFAULT_LOCK_TIMEOUT)?;
        let mut note = self.load_existing_for_mutation(id)?;
        if note.header.status == Status::Withdrawn {
            return Err(StoreError::CannotReviveWithdrawn(id.as_str().to_owned()));
        }
        note.header.status = Status::Wrong;
        note.header.status_reason = normalize_status_reason(reason);
        let path = self.note_path(id);
        write_verified_note(&path, &note)?;
        Ok(note)
    }

    /// Permanently withdraw a note by setting [`Status::Withdrawn`], clearing
    /// its body, trigger phrases, `not_read` entries, and per-source quotes and
    /// sections, setting an optional sanitized single-line reason, and
    /// atomically writing the tombstone.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NoteNotFound`] if the note does not exist,
    /// [`StoreError::LockTimeout`] if the project lock cannot be acquired, or
    /// [`StoreError::Note`] / [`StoreError::Io`] on failure.
    pub fn withdraw_note(&self, id: &NoteId, reason: Option<String>) -> Result<Note, StoreError> {
        let _lock = ProjectLock::acquire(&self.state_dir, DEFAULT_LOCK_TIMEOUT)?;
        let mut note = self.load_existing_for_mutation(id)?;
        note.header.status = Status::Withdrawn;
        note.body.clear();
        note.header.trigger_phrases.clear();
        note.header.not_read.clear();
        for source in &mut note.header.sources {
            source.quotes.clear();
            source.section = None;
            source.symbol = None;
        }
        note.header.status_reason = normalize_status_reason(reason);
        let path = self.note_path(id);
        write_verified_note(&path, &note)?;
        Ok(note)
    }

    fn note_path(&self, id: &NoteId) -> PathBuf {
        self.notes_dir.join(format!("{}.md", id.as_str()))
    }

    fn load_existing_for_mutation(&self, id: &NoteId) -> Result<Note, StoreError> {
        let path = self.note_path(id);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(StoreError::InvalidPath(format!(
                        "refusing non-regular or symlinked note file {}",
                        path.display()
                    )));
                }
                Ok(self.load_by_id(id)?)
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                Err(StoreError::note_not_found(id.as_str()))
            }
            Err(err) => Err(StoreError::Io(err)),
        }
    }
}

/// Load a single secondary/external notes directory with the same symlink and
/// non-regular-file checks used by [`NoteStore::load_all_layered`].
///
/// # Errors
///
/// Returns [`StoreError::Io`] on unexpected directory read failures.
pub fn load_extra_notes_dir(notes_dir: &Path) -> Result<LoadReport, StoreError> {
    let prefix = layer_corrupt_prefix(notes_dir);
    match validate_extra_layer_dir(notes_dir) {
        Ok(Some(_)) => {
            let (mut report, corrupt_ids) = load_notes_dir_with_ids(notes_dir, Some(&prefix))?;
            report
                .notes
                .retain(|note| !corrupt_ids.contains(note.header.id.as_str()));
            Ok(report)
        }
        Ok(None) => Ok(LoadReport::default()),
        Err(reason) => Ok(LoadReport {
            notes: Vec::new(),
            corrupt: vec![CorruptNote {
                file_name: prefix,
                error: reason,
            }],
        }),
    }
}

/// Build the ordered list of secondary note directories for a project:
/// `<repo>/.passdown/notes` followed by `<external_notes_dir>/notes` when
/// configured.
#[must_use]
pub fn extra_notes_dirs(repo_root: &Path, external_notes_dir: Option<&str>) -> Vec<PathBuf> {
    let mut dirs = vec![repo_root.join(".passdown").join("notes")];
    if let Some(raw) = external_notes_dir.map(str::trim).filter(|s| !s.is_empty()) {
        let base = Path::new(raw);
        let resolved = if base.is_absolute() {
            base.to_path_buf()
        } else {
            repo_root.join(base)
        };
        dirs.push(resolved.join("notes"));
    }
    dirs
}

/// Merge rank when the same note ID appears in multiple layers.
/// Higher rank always wins regardless of layer order.
const fn status_override_rank(status: Status) -> u8 {
    match status {
        Status::Active => 0,
        Status::Wrong => 1,
        Status::Withdrawn => 2,
    }
}

fn should_replace_note(existing: &Note, candidate: &Note, prefer_team: bool) -> bool {
    let existing_rank = status_override_rank(existing.header.status);
    let candidate_rank = status_override_rank(candidate.header.status);
    if candidate_rank != existing_rank {
        return candidate_rank > existing_rank;
    }
    prefer_team
        && existing.header.status == Status::Active
        && existing.header.sharing == Sharing::Private
        && candidate.header.sharing == Sharing::Team
}

fn merge_note_entry(merged: &mut BTreeMap<String, Note>, candidate: Note, prefer_team: bool) {
    let key = candidate.header.id.as_str();
    if let Some(existing) = merged.get_mut(key) {
        if should_replace_note(existing, &candidate, prefer_team) {
            *existing = candidate;
        }
    } else {
        merged.insert(key.to_owned(), candidate);
    }
}

const NOT_A_DIR_MSG: &str = "secondary layer path is not a directory";

fn is_not_directory_reason(reason: &str) -> bool {
    reason == NOT_A_DIR_MSG
}

fn validate_extra_layer_dir(extra_dir: &Path) -> Result<Option<PathBuf>, String> {
    if let Some(parent) = extra_dir.parent() {
        if !parent.as_os_str().is_empty()
            && parent.file_name().and_then(|s| s.to_str()) == Some(".passdown")
        {
            match fs::symlink_metadata(parent) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err("refusing symlinked .passdown directory".to_owned());
                    }
                    if !meta.file_type().is_dir() {
                        return Err(NOT_A_DIR_MSG.to_owned());
                    }
                }
                Err(err)
                    if err.kind() == ErrorKind::NotFound
                        || err.kind() == ErrorKind::NotADirectory =>
                {
                    return Ok(None);
                }
                Err(err) => return Err(format!("cannot inspect .passdown: {err}")),
            }
        }
    }

    match fs::symlink_metadata(extra_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err("refusing symlinked notes directory".to_owned());
            }
            if !meta.file_type().is_dir() {
                return Err(NOT_A_DIR_MSG.to_owned());
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) if err.kind() == ErrorKind::NotADirectory => {
            return Err(NOT_A_DIR_MSG.to_owned());
        }
        Err(err) => return Err(format!("cannot inspect notes directory: {err}")),
    }

    let canon = fs::canonicalize(extra_dir)
        .map_err(|err| format!("cannot canonicalize notes directory: {err}"))?;
    if let Some(parent) = extra_dir.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(canon_parent) = fs::canonicalize(parent) {
                if !canon.starts_with(&canon_parent) {
                    return Err("notes directory escapes its parent directory".to_owned());
                }
            }
        }
    }
    Ok(Some(canon))
}

fn layer_corrupt_prefix(notes_dir: &Path) -> String {
    let leaf = notes_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("notes");
    let parent = notes_dir
        .parent()
        .and_then(Path::file_name)
        .and_then(|s| s.to_str())
        .unwrap_or("shared");
    format!("{parent}/{leaf}")
}

fn load_notes_dir(notes_dir: &Path, layer_prefix: Option<&str>) -> Result<LoadReport, StoreError> {
    let (report, _) = load_notes_dir_with_ids(notes_dir, layer_prefix)?;
    Ok(report)
}

fn load_notes_dir_with_ids(
    notes_dir: &Path,
    layer_prefix: Option<&str>,
) -> Result<(LoadReport, BTreeSet<String>), StoreError> {
    let entries = match fs::read_dir(notes_dir) {
        Ok(read_dir) => read_dir,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Ok((LoadReport::default(), BTreeSet::new()));
        }
        Err(err) => return Err(StoreError::Io(err)),
    };

    let format_name = |name: String| {
        let safe_name = if has_secret_text("file_name", &name) {
            "[redacted filename]".to_owned()
        } else {
            name
        };
        match layer_prefix {
            Some(prefix) => format!("{prefix}/{safe_name}"),
            None => safe_name,
        }
    };
    let safe_err = |msg: String| {
        if has_secret_text("error", &msg) {
            "error redacted (secret detected)".to_owned()
        } else {
            msg
        }
    };

    let mut notes = Vec::new();
    let mut corrupt = Vec::new();
    let mut corrupt_ids = BTreeSet::new();

    for entry_res in entries {
        let entry = entry_res?;
        let file_name = entry.file_name().to_string_lossy().into_owned();
        if file_name.starts_with('.') {
            continue;
        }
        let Some(stem) = file_name.strip_suffix(".md") else {
            continue;
        };

        let expected_id = match NoteId::parse(stem) {
            Ok(id) => id,
            Err(err) => {
                corrupt.push(CorruptNote {
                    file_name: format_name(file_name),
                    error: safe_err(err.to_string()),
                });
                continue;
            }
        };

        let is_regular = entry
            .file_type()
            .is_ok_and(|ft| ft.is_file() && !ft.is_symlink());
        if !is_regular {
            corrupt_ids.insert(expected_id.as_str().to_owned());
            corrupt.push(CorruptNote {
                file_name: format_name(file_name),
                error: "refusing symlink or non-regular note file".to_owned(),
            });
            continue;
        }

        match load_note_from_path(&entry.path()) {
            Ok(note) => {
                if note.header.id == expected_id {
                    notes.push(note);
                } else {
                    corrupt_ids.insert(expected_id.as_str().to_owned());
                    let mismatch = NoteError::IdMismatch {
                        expected: redact_if_secret("id", expected_id.as_str()),
                        found: redact_if_secret("id", note.header.id.as_str()),
                    };
                    corrupt.push(CorruptNote {
                        file_name: format_name(file_name),
                        error: safe_err(mismatch.to_string()),
                    });
                }
            }
            Err(err) => {
                corrupt_ids.insert(expected_id.as_str().to_owned());
                corrupt.push(CorruptNote {
                    file_name: format_name(file_name),
                    error: safe_err(err.to_string()),
                });
            }
        }
    }

    notes.sort_by(|a, b| a.header.id.as_str().cmp(b.header.id.as_str()));
    corrupt.sort_by(|a, b| a.file_name.cmp(&b.file_name));

    Ok((LoadReport { notes, corrupt }, corrupt_ids))
}

fn write_verified_note(path: &Path, note: &Note) -> Result<(), StoreError> {
    let serialized = serialize_note(note)?;
    if serialized.len() > MAX_NOTE_BYTES {
        return Err(StoreError::Note(NoteError::NoteTooLarge {
            max_bytes: MAX_NOTE_BYTES,
        }));
    }
    let reparsed = parse_note(&serialized)?;
    let expected_body = normalize_line_endings(&note.body).trim().to_owned();
    if reparsed.header != note.header || reparsed.body != expected_body {
        return Err(StoreError::RoundTripMismatch {
            id: note.header.id.as_str().to_owned(),
            reason: "serialized note did not match original after reparsing".to_owned(),
        });
    }
    write_atomic_private(path, serialized.as_bytes())
}

pub(crate) fn normalize_status_reason(reason: Option<String>) -> Option<String> {
    let raw = reason?;
    let cleaned = sanitize_single_line(&raw);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else if trimmed == raw {
        Some(raw)
    } else {
        Some(trimmed.to_owned())
    }
}

/// Full-text search across notes with Unicode lowercase + Latin diacritic
/// folding, hyphen-preserving tokenization, and half-AND / half-OR slot
/// reservation.
///
/// Excludes [`Status::Withdrawn`] notes. Returns an empty vector when `limit`
/// is `0` or `query` yields no searchable tokens.
#[must_use]
pub fn search_notes<'a>(notes: &'a [Note], query: &str, limit: usize) -> Vec<&'a Note> {
    if limit == 0 {
        return Vec::new();
    }
    let query_tokens = tokenize_unique(query);
    if query_tokens.is_empty() {
        return Vec::new();
    }

    let mut all_matches: Vec<(usize, &'a Note)> = Vec::new();
    let mut partial_matches: Vec<(usize, &'a Note)> = Vec::new();

    for note in notes {
        if note.header.status == Status::Withdrawn {
            continue;
        }
        let doc = SearchDocument::from_note(note);
        let matched_count = query_tokens
            .iter()
            .filter(|tok| doc.matches_token(tok))
            .count();
        if matched_count == 0 {
            continue;
        }
        if matched_count == query_tokens.len() {
            all_matches.push((matched_count, note));
        } else {
            partial_matches.push((matched_count, note));
        }
    }

    let cmp_hits = |a: &(usize, &Note), b: &(usize, &Note)| {
        b.0.cmp(&a.0)
            .then_with(|| {
                let a_non_dont = a.1.header.label != Label::Dont;
                let b_non_dont = b.1.header.label != Label::Dont;
                a_non_dont.cmp(&b_non_dont)
            })
            .then_with(|| a.1.header.id.as_str().cmp(b.1.header.id.as_str()))
    };

    all_matches.sort_by(cmp_hits);
    partial_matches.sort_by(cmp_hits);

    let and_reserved = limit.div_ceil(2);
    let or_reserved = limit.saturating_sub(and_reserved);
    let or_initial = partial_matches.len().min(or_reserved);
    let and_take = all_matches.len().min(limit.saturating_sub(or_initial));
    let or_take = partial_matches.len().min(limit.saturating_sub(and_take));

    let mut out = Vec::with_capacity(and_take + or_take);
    out.extend(all_matches.into_iter().take(and_take).map(|(_, n)| n));
    out.extend(partial_matches.into_iter().take(or_take).map(|(_, n)| n));
    out
}

struct SearchDocument {
    tokens: HashSet<String>,
    folded_text: String,
}

impl SearchDocument {
    fn from_note(note: &Note) -> Self {
        let mut combined = String::new();
        push_field(&mut combined, note.header.id.as_str());
        push_field(&mut combined, note.header.label.as_str());
        push_field(&mut combined, &note.header.owner);
        for pin in &note.header.pinned_to {
            push_field(&mut combined, &pin.value);
        }
        for source in &note.header.sources {
            push_field(&mut combined, &source.location);
            for quote in &source.quotes {
                push_field(&mut combined, quote);
            }
        }
        for phrase in &note.header.trigger_phrases {
            push_field(&mut combined, phrase);
        }
        push_field(&mut combined, &note.body);

        let folded_text = fold_for_search(&combined);
        let tokens = extract_tokens_from_folded(&folded_text)
            .into_iter()
            .collect();
        Self {
            tokens,
            folded_text,
        }
    }

    fn matches_token(&self, token: &str) -> bool {
        if self.tokens.contains(token) {
            return true;
        }
        // CJK/Kana scripts do not require spaces between words, so match as a
        // folded substring when the query token contains CJK/Kana characters.
        if token.chars().any(is_cjk_or_kana) {
            return self.folded_text.contains(token);
        }
        false
    }
}

fn push_field(buf: &mut String, text: &str) {
    if !text.is_empty() {
        if !buf.is_empty() {
            buf.push(' ');
        }
        buf.push_str(text);
    }
}

fn tokenize_unique(input: &str) -> Vec<String> {
    let folded = fold_for_search(input);
    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for tok in extract_tokens_from_folded(&folded) {
        if seen.insert(tok.clone()) {
            unique.push(tok);
        }
    }
    unique
}

fn extract_tokens_from_folded(folded: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut run = String::new();

    for ch in folded.chars() {
        if ch.is_alphanumeric() || ch == '-' {
            run.push(ch);
        } else if !run.is_empty() {
            flush_token_run(&run, &mut tokens);
            run.clear();
        }
    }
    if !run.is_empty() {
        flush_token_run(&run, &mut tokens);
    }
    tokens
}

fn flush_token_run(run: &str, tokens: &mut Vec<String>) {
    let parts: Vec<&str> = run.split('-').filter(|part| !part.is_empty()).collect();
    if parts.is_empty() {
        return;
    }
    if parts.len() > 1 {
        tokens.push(parts.join("-"));
    }
    for part in parts {
        tokens.push(part.to_owned());
    }
}

fn fold_for_search(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        for lower in ch.to_lowercase() {
            if is_combining_diacritic(lower) {
                continue;
            }
            if let Some(folded) = fold_latin_char(lower) {
                out.push_str(folded);
            } else {
                out.push(lower);
            }
        }
    }
    out
}

fn is_combining_diacritic(ch: char) -> bool {
    matches!(
        ch,
        '\u{0300}'..='\u{036f}'
            | '\u{1ab0}'..='\u{1aff}'
            | '\u{1dc0}'..='\u{1dff}'
            | '\u{fe20}'..='\u{fe2f}'
    )
}

fn is_cjk_or_kana(ch: char) -> bool {
    matches!(
        ch,
        '\u{3040}'..='\u{309f}'
            | '\u{30a0}'..='\u{30ff}'
            | '\u{31f0}'..='\u{31ff}'
            | '\u{3400}'..='\u{4dbf}'
            | '\u{4e00}'..='\u{9fff}'
            | '\u{f900}'..='\u{faff}'
            | '\u{ff65}'..='\u{ff9f}'
            | '\u{20000}'..='\u{2a6df}'
    )
}

fn fold_latin_char(ch: char) -> Option<&'static str> {
    let folded = match ch {
        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => "a",
        'æ' => "ae",
        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => "c",
        'ď' | 'đ' | 'ð' => "d",
        'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => "e",
        'ĝ' | 'ğ' | 'ġ' | 'ģ' => "g",
        'ĥ' | 'ħ' => "h",
        'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => "i",
        'ĳ' => "ij",
        'ĵ' => "j",
        'ķ' => "k",
        'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => "l",
        'ñ' | 'ń' | 'ņ' | 'ň' => "n",
        'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => "o",
        'œ' => "oe",
        'ŕ' | 'ŗ' | 'ř' => "r",
        'ś' | 'ŝ' | 'ş' | 'š' => "s",
        'ß' => "ss",
        'ţ' | 'ť' | 'ŧ' => "t",
        'þ' => "th",
        'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => "u",
        'ŵ' => "w",
        'ý' | 'ÿ' | 'ŷ' => "y",
        'ź' | 'ż' | 'ž' => "z",
        _ => return None,
    };
    Some(folded)
}

/// Structured exact-match lookup inputs for automatic hook surfacing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExactMatchQuery {
    pub paths: Vec<String>,
    pub urls: Vec<String>,
    pub commands: Vec<String>,
    pub errors: Vec<String>,
    pub prompt_text: Option<String>,
    pub branch: Option<String>,
    pub include_handoff: bool,
}

/// Categorical origin of an exact pin, trigger, or error match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExactMatchHit<'a> {
    Path(&'a str),
    Url(&'a str),
    PromptPath,
    PromptText,
    ShellCommand,
    Error,
    BranchHandoff,
}

struct NormalizedExactQuery<'a> {
    paths: Vec<String>,
    urls: Vec<&'a str>,
    errors: Vec<&'a str>,
    prompt_raw: Option<&'a str>,
    prompt_lower: Option<String>,
}

impl<'a> NormalizedExactQuery<'a> {
    fn from_query(query: &'a ExactMatchQuery) -> Self {
        let prompt_raw = query.prompt_text.as_deref();
        Self {
            paths: query
                .paths
                .iter()
                .map(|p| normalize_rel_path(p))
                .filter(|p| !p.is_empty())
                .collect(),
            urls: query
                .urls
                .iter()
                .map(|u| normalize_url(u))
                .filter(|u| !u.is_empty())
                .collect(),
            errors: query
                .errors
                .iter()
                .map(|e| e.trim())
                .filter(|e| !e.is_empty())
                .collect(),
            prompt_raw,
            prompt_lower: prompt_raw.map(str::to_lowercase),
        }
    }
}

/// Return all non-withdrawn notes matching `query` strictly on exact
/// pin/trigger/error rules.
///
/// Never performs fuzzy text search. Orders [`Status::Active`] before
/// [`Status::Wrong`], then [`Label::Dont`], `Handoff`, `Why`, `How`, `Map`,
/// and ascending `id`.
#[must_use]
pub fn match_notes_exact_all<'a>(notes: &'a [Note], query: &ExactMatchQuery) -> Vec<&'a Note> {
    let norm = NormalizedExactQuery::from_query(query);
    let mut matched: Vec<&'a Note> = notes
        .iter()
        .filter(|note| visit_exact_match_hits_with_norm(note, query, &norm, |_| true))
        .collect();

    matched.sort_by(|a, b| {
        status_priority(a.header.status)
            .cmp(&status_priority(b.header.status))
            .then_with(|| label_priority(a.header.label).cmp(&label_priority(b.header.label)))
            .then_with(|| a.header.id.as_str().cmp(b.header.id.as_str()))
    });
    matched
}

/// Visit every exact pin, trigger, or error hit between `note` and `query`.
///
/// Stops early as soon as `on_hit` returns `true`. Returns `true` if at least
/// one hit occurred.
pub(crate) fn visit_note_match_hits(
    note: &Note,
    query: &ExactMatchQuery,
    on_hit: impl FnMut(ExactMatchHit<'_>) -> bool,
) -> bool {
    let norm = NormalizedExactQuery::from_query(query);
    visit_exact_match_hits_with_norm(note, query, &norm, on_hit)
}

/// Return notes matching `query` strictly on exact pin/trigger/error rules,
/// capped at [`MAX_NOTES_PER_TARGET`].
///
/// Uses [`match_notes_exact_all`] ordering: [`Status::Active`] before
/// [`Status::Wrong`], then [`Label::Dont`], `Handoff`, `Why`, `How`, `Map`,
/// and ascending `id`.
#[must_use]
pub fn match_notes_exact<'a>(notes: &'a [Note], query: &ExactMatchQuery) -> Vec<&'a Note> {
    let mut matched = match_notes_exact_all(notes, query);
    matched.truncate(MAX_NOTES_PER_TARGET);
    matched
}

const fn status_priority(status: Status) -> u8 {
    match status {
        Status::Active => 0,
        Status::Wrong => 1,
        Status::Withdrawn => 2,
    }
}

const fn label_priority(label: Label) -> u8 {
    match label {
        Label::Dont => 0,
        Label::Handoff => 1,
        Label::Why => 2,
        Label::How => 3,
        Label::Map => 4,
    }
}

fn visit_exact_match_hits_with_norm(
    note: &Note,
    query: &ExactMatchQuery,
    norm: &NormalizedExactQuery<'_>,
    mut on_hit: impl FnMut(ExactMatchHit<'_>) -> bool,
) -> bool {
    if note.header.status == Status::Withdrawn {
        return false;
    }
    if note.header.label == Label::Handoff && !query.include_handoff {
        return false;
    }

    let mut matched = false;
    let mut record = |hit: ExactMatchHit<'_>| -> bool {
        matched = true;
        on_hit(hit)
    };

    if note.header.label == Label::How {
        if let Some(prompt_lc) = norm.prompt_lower.as_deref() {
            if note.header.trigger_phrases.iter().any(|phrase| {
                let phrase_lc = phrase.trim().to_lowercase();
                !phrase_lc.is_empty() && contains_word_bounded(prompt_lc, &phrase_lc)
            }) && record(ExactMatchHit::PromptText)
            {
                return true;
            }
        }
    }

    if !norm.errors.is_empty()
        && note.header.sources.iter().any(|src| {
            let loc = src.location.trim();
            if src.kind == SourceKind::Command {
                error_matches_pin(&norm.errors, loc)
            } else {
                norm.errors.contains(&loc)
            }
        })
        && record(ExactMatchHit::Error)
    {
        return true;
    }

    for pin in &note.header.pinned_to {
        let stop = match pin.kind {
            PinKind::File => visit_file_pin_hits(&pin.value, norm, &mut record),
            PinKind::Folder => visit_folder_pin_hits(&pin.value, &norm.paths, &mut record),
            PinKind::Glob => visit_glob_pin_hits(&pin.value, &norm.paths, &mut record),
            PinKind::Document => {
                visit_url_pin_hits(&pin.value, norm, &mut record)
                    || visit_file_pin_hits(&pin.value, norm, &mut record)
            }
            PinKind::WebPage => visit_url_pin_hits(&pin.value, norm, &mut record),
            PinKind::Command => {
                visit_command_pin_hits(&pin.value, &query.commands, &norm.errors, &mut record)
            }
            PinKind::Workflow => {
                visit_workflow_pin_hits(&pin.value, &query.commands, &norm.errors, &mut record)
            }
            PinKind::Branch => {
                match_branch_pin(&pin.value, note.header.label, query)
                    && record(ExactMatchHit::BranchHandoff)
            }
        };
        if stop {
            return true;
        }
    }

    matched
}

pub(crate) fn normalize_rel_path(raw: &str) -> String {
    let mut s = raw.trim();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s.to_owned()
}

fn normalize_folder_path(raw: &str) -> String {
    let mut s = raw.trim();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s.trim_end_matches('/').to_owned()
}

pub(crate) fn normalize_url(raw: &str) -> &str {
    raw.trim().trim_end_matches('/')
}

fn visit_file_pin_hits<'a>(
    pin_value: &str,
    norm: &'a NormalizedExactQuery<'_>,
    record: &mut impl FnMut(ExactMatchHit<'a>) -> bool,
) -> bool {
    let pin_path = normalize_rel_path(pin_value);
    if pin_path.is_empty() {
        return false;
    }
    let mut matched_path = false;
    for path in &norm.paths {
        if path == &pin_path {
            matched_path = true;
            if record(ExactMatchHit::Path(path.as_str())) {
                return true;
            }
        }
    }
    if !matched_path {
        if let Some(prompt) = norm.prompt_raw {
            if contains_path_bounded(prompt, &pin_path) {
                return record(ExactMatchHit::PromptPath);
            }
        }
    }
    false
}

const MAX_GLOB_PATHS_CHECKED: usize = 512;

fn visit_glob_pin_hits<'a>(
    pin_value: &str,
    norm_paths: &'a [String],
    record: &mut impl FnMut(ExactMatchHit<'a>) -> bool,
) -> bool {
    let Ok(glob) = validate_bounded_pin_glob(pin_value) else {
        return false;
    };
    for path in norm_paths.iter().take(MAX_GLOB_PATHS_CHECKED) {
        if bounded_glob_matches(&glob, path) && record(ExactMatchHit::Path(path.as_str())) {
            return true;
        }
    }
    false
}

fn visit_folder_pin_hits<'a>(
    pin_value: &str,
    norm_paths: &'a [String],
    record: &mut impl FnMut(ExactMatchHit<'a>) -> bool,
) -> bool {
    let folder = normalize_folder_path(pin_value);
    if folder.is_empty() {
        return false;
    }
    for path in norm_paths {
        let trimmed = path.trim_end_matches('/');
        let matches = trimmed == folder
            || trimmed
                .strip_prefix(&folder)
                .is_some_and(|rest| rest.starts_with('/'));
        if matches && record(ExactMatchHit::Path(path.as_str())) {
            return true;
        }
    }
    false
}

fn visit_url_pin_hits<'a>(
    pin_value: &str,
    norm: &'a NormalizedExactQuery<'_>,
    record: &mut impl FnMut(ExactMatchHit<'a>) -> bool,
) -> bool {
    let pin_url = normalize_url(pin_value);
    if pin_url.is_empty() {
        return false;
    }
    let mut matched_url = false;
    for &url in &norm.urls {
        if url == pin_url {
            matched_url = true;
            if record(ExactMatchHit::Url(url)) {
                return true;
            }
        }
    }
    if !matched_url {
        if let Some(prompt) = norm.prompt_raw {
            if contains_url_bounded(prompt, pin_url) {
                return record(ExactMatchHit::PromptText);
            }
        }
    }
    false
}

fn visit_command_pin_hits<'a>(
    pin_value: &str,
    commands: &[String],
    norm_errors: &[&str],
    record: &mut impl FnMut(ExactMatchHit<'a>) -> bool,
) -> bool {
    let pin_trimmed = pin_value.trim();
    if pin_trimmed.is_empty() {
        return false;
    }
    if error_matches_pin(norm_errors, pin_trimmed) && record(ExactMatchHit::Error) {
        return true;
    }
    let pin_tokens: Vec<&str> = pin_trimmed.split_whitespace().collect();
    if pin_tokens.is_empty() {
        return false;
    }
    commands
        .iter()
        .any(|cmd| command_matches_pin(cmd, pin_trimmed, &pin_tokens))
        && record(ExactMatchHit::ShellCommand)
}

fn visit_workflow_pin_hits<'a>(
    pin_value: &str,
    commands: &[String],
    norm_errors: &[&str],
    record: &mut impl FnMut(ExactMatchHit<'a>) -> bool,
) -> bool {
    let pin_trimmed = pin_value.trim();
    if pin_trimmed.is_empty() {
        return false;
    }
    if error_matches_pin(norm_errors, pin_trimmed) && record(ExactMatchHit::Error) {
        return true;
    }
    commands.iter().any(|cmd| cmd.trim() == pin_trimmed) && record(ExactMatchHit::ShellCommand)
}

fn error_matches_pin(norm_errors: &[&str], pin_trimmed: &str) -> bool {
    const MAX_ERROR_SCAN_BYTES: usize = 256 * 1024;
    if pin_trimmed.is_empty() {
        return false;
    }
    let allow_token_substring = is_specific_error_token(pin_trimmed);
    for err in norm_errors {
        if *err == pin_trimmed {
            return true;
        }
        let mut scanned = 0usize;
        for line in err.lines() {
            if scanned >= MAX_ERROR_SCAN_BYTES {
                break;
            }
            scanned = scanned.saturating_add(line.len()).saturating_add(1);
            let trimmed = line.trim();
            if trimmed == pin_trimmed {
                return true;
            }
            if allow_token_substring && contains_error_token_bounded(trimmed, pin_trimmed) {
                return true;
            }
        }
    }
    false
}

fn is_specific_error_token(token: &str) -> bool {
    if token.len() < 4 {
        return false;
    }
    if token.contains('_') || token.contains("::") {
        return true;
    }
    if token.contains(char::is_whitespace) && token.len() >= 8 {
        return true;
    }
    let upper_count = token.bytes().filter(u8::is_ascii_uppercase).count();
    let has_digit = token.bytes().any(|b| b.is_ascii_digit());
    let all_code_chars = token
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-');
    all_code_chars && (upper_count >= 2 || (upper_count >= 1 && has_digit))
}

fn contains_error_token_bounded(haystack: &str, needle: &str) -> bool {
    let is_token_char = |ch: char| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-';
    let check_start = needle.chars().next().is_some_and(is_token_char);
    let check_end = needle.chars().next_back().is_some_and(is_token_char);

    let mut search_from = 0usize;
    while let Some(slice) = haystack.get(search_from..) {
        let Some(rel_pos) = slice.find(needle) else {
            break;
        };
        let start = search_from + rel_pos;
        let end = start + needle.len();
        let start_ok = !check_start
            || haystack
                .get(..start)
                .and_then(|before| before.chars().next_back())
                .is_none_or(|ch| !is_token_char(ch));
        let end_ok = !check_end
            || haystack
                .get(end..)
                .and_then(|after| after.chars().next())
                .is_none_or(|ch| !is_token_char(ch));
        if start_ok && end_ok {
            return true;
        }
        let step = haystack
            .get(start..)
            .and_then(|s| s.chars().next())
            .map_or(1, char::len_utf8);
        search_from = start + step;
    }
    false
}

fn match_branch_pin(pin_value: &str, label: Label, query: &ExactMatchQuery) -> bool {
    if !query.include_handoff || label != Label::Handoff {
        return false;
    }
    let Some(branch) = query.branch.as_deref().map(str::trim) else {
        return false;
    };
    if branch.is_empty() || branch == "main" || branch == "master" {
        return false;
    }
    pin_value.trim() == branch
}

fn command_matches_pin(command: &str, pin_trimmed: &str, pin_tokens: &[&str]) -> bool {
    let cmd_trimmed = command.trim();
    if cmd_trimmed.is_empty() {
        return false;
    }
    if cmd_trimmed == pin_trimmed {
        return true;
    }
    for segment in split_shell_segments(cmd_trimmed) {
        let mut tokens: Vec<&str> = segment.split_whitespace().collect();
        strip_leading_env_assignments(&mut tokens);
        if tokens_match_prefix(&tokens, pin_tokens) {
            return true;
        }
        // Handle simple wrapper invocations like `env FOO=1 cargo test` or
        // `bash ./scripts/deploy.sh`.
        if let Some(first) = tokens.first().copied() {
            if matches!(first, "env" | "sh" | "bash" | "zsh") {
                tokens.remove(0);
                if first == "env" {
                    strip_leading_env_assignments(&mut tokens);
                }
                if tokens_match_prefix(&tokens, pin_tokens) {
                    return true;
                }
            }
        }
    }
    false
}

fn split_shell_segments(cmd: &str) -> Vec<&str> {
    let mut segments = Vec::new();
    let bytes = cmd.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && q == b'"' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = Some(b);
            i += 1;
            continue;
        }
        let sep_len = if b == b';' || b == b'\n' {
            1
        } else if b == b'|' {
            if bytes.get(i + 1) == Some(&b'|') {
                2
            } else {
                1
            }
        } else if b == b'&' && bytes.get(i + 1) == Some(&b'&') {
            2
        } else {
            0
        };
        if sep_len > 0 {
            if let Some(seg) = cmd.get(start..i) {
                segments.push(seg);
            }
            i += sep_len;
            start = i;
            continue;
        }
        i += 1;
    }
    if let Some(tail) = cmd.get(start..) {
        segments.push(tail);
    }
    segments
}

fn strip_leading_env_assignments(tokens: &mut Vec<&str>) {
    while let Some(first) = tokens.first().copied() {
        if is_env_assignment(first) {
            tokens.remove(0);
        } else {
            break;
        }
    }
}

fn is_env_assignment(token: &str) -> bool {
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn tokens_match_prefix(tokens: &[&str], pin_tokens: &[&str]) -> bool {
    if tokens.len() < pin_tokens.len() {
        return false;
    }
    for (idx, (tok, pin_tok)) in tokens.iter().zip(pin_tokens.iter()).enumerate() {
        let eq = if idx == 0 {
            normalize_rel_path(tok) == normalize_rel_path(pin_tok)
        } else {
            tok == pin_tok
        };
        if !eq {
            return false;
        }
    }
    true
}

fn contains_word_bounded(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let check_start = needle
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric);
    let check_end = needle
        .as_bytes()
        .last()
        .is_some_and(u8::is_ascii_alphanumeric);

    let mut search_from = 0usize;
    while let Some(slice) = haystack.get(search_from..) {
        let Some(rel_pos) = slice.find(needle) else {
            break;
        };
        let start = search_from + rel_pos;
        let end = start + needle.len();
        let start_ok = !check_start
            || haystack
                .get(..start)
                .and_then(|before| before.chars().next_back())
                .is_none_or(|ch| !ch.is_ascii_alphanumeric());
        let end_ok = !check_end
            || haystack
                .get(end..)
                .and_then(|after| after.chars().next())
                .is_none_or(|ch| !ch.is_ascii_alphanumeric());
        if start_ok && end_ok {
            return true;
        }
        let step = haystack
            .get(start..)
            .and_then(|s| s.chars().next())
            .map_or(1, char::len_utf8);
        search_from = start + step;
    }
    false
}

fn is_path_neighbor(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '/' | '.')
}

fn contains_path_bounded(haystack: &str, pin_path: &str) -> bool {
    let mut search_from = 0usize;
    while let Some(slice) = haystack.get(search_from..) {
        let Some(rel_pos) = slice.find(pin_path) else {
            break;
        };
        let start = search_from + rel_pos;
        let end = start + pin_path.len();

        let before_ok = match haystack.get(..start) {
            None | Some("") => true,
            Some(prefix) => {
                if let Some(before_dot_slash) = prefix.strip_suffix("./") {
                    before_dot_slash
                        .chars()
                        .next_back()
                        .is_none_or(|ch| !is_path_neighbor(ch))
                } else {
                    prefix
                        .chars()
                        .next_back()
                        .is_none_or(|ch| !is_path_neighbor(ch))
                }
            }
        };

        let after_ok = match haystack.get(end..) {
            None | Some("") => true,
            Some(suffix) => {
                let mut chars = suffix.chars();
                match chars.next() {
                    None => true,
                    Some('.') => chars.next().is_none_or(|ch| !ch.is_ascii_alphanumeric()),
                    Some(ch) => !is_path_neighbor(ch),
                }
            }
        };

        if before_ok && after_ok {
            return true;
        }
        let step = haystack
            .get(start..)
            .and_then(|s| s.chars().next())
            .map_or(1, char::len_utf8);
        search_from = start + step;
    }
    false
}

fn contains_url_bounded(haystack: &str, pin_url: &str) -> bool {
    let mut search_from = 0usize;
    while let Some(slice) = haystack.get(search_from..) {
        let Some(rel_pos) = slice.find(pin_url) else {
            break;
        };
        let start = search_from + rel_pos;
        let end = start + pin_url.len();

        let before_ok = haystack
            .get(..start)
            .and_then(|prefix| prefix.chars().next_back())
            .is_none_or(|ch| {
                !(ch.is_ascii_alphanumeric() || matches!(ch, '/' | ':' | '_' | '-' | '.'))
            });

        let after_ok = match haystack.get(end..) {
            None | Some("") => true,
            Some(suffix) => {
                // Allow an optional trailing `/` on the URL itself.
                let after_slash = suffix.strip_prefix('/').unwrap_or(suffix);
                let mut chars = after_slash.chars();
                match chars.next() {
                    None => true,
                    Some('.') => chars.next().is_none_or(|ch| !ch.is_ascii_alphanumeric()),
                    Some(ch) => {
                        ch.is_whitespace()
                            || matches!(ch, ')' | ']' | '>' | '"' | '\'' | '`' | ',' | ';')
                    }
                }
            }
        };

        if before_ok && after_ok {
            return true;
        }
        let step = haystack
            .get(start..)
            .and_then(|s| s.chars().next())
            .map_or(1, char::len_utf8);
        search_from = start + step;
    }
    false
}

/// Level of detail shown to an agent for a note during a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryLevel {
    PointersOnly,
    FullBody,
}

impl DeliveryLevel {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PointersOnly => "pointers_only",
            Self::FullBody => "full_body",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct AgentDeliveryRecord {
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    last_seen_seq: u64,
    #[serde(default)]
    pointers_shown_ids: BTreeSet<String>,
    #[serde(default, alias = "shown_ids")]
    body_shown_ids: BTreeSet<String>,
    #[serde(default)]
    held_full_reads: BTreeSet<String>,
}

/// Per-session, per-agent delivery deduplication and read-hold state persisted
/// atomically in `<state_dir>/deliveries.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryState {
    #[serde(default)]
    next_seq: u64,
    #[serde(default)]
    sessions: BTreeMap<String, AgentDeliveryRecord>,
}

impl DeliveryState {
    /// Load delivery state from `path`.
    ///
    /// Returns an empty [`DeliveryState`] when `path` does not exist yet.
    /// Returns [`StoreError::Json`] when the file is corrupt so callers can log
    /// and fail open.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`], [`StoreError::StateTooLarge`], or
    /// [`StoreError::Json`].
    pub fn load(path: &Path) -> Result<Self, StoreError> {
        let Some(bytes) = read_state_bounded(path)? else {
            return Ok(Self::default());
        };
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Persist delivery state atomically to `path`, pruning oversized state to
    /// [`MAX_DELIVERY_ENTRIES`] and [`MAX_IDS_PER_ENTRY`] before serialization.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Json`] or [`StoreError::Io`].
    pub fn save(&self, path: &Path) -> Result<(), StoreError> {
        let mut bytes = if self.needs_pruning() {
            let mut pruned = self.clone();
            pruned.prune_all();
            serde_json::to_vec_pretty(&pruned)?
        } else {
            serde_json::to_vec_pretty(self)?
        };
        bytes.push(b'\n');
        write_atomic_private(path, &bytes)
    }

    /// Return `true` if `note_id` should be shown at `level` to
    /// `(session_id, agent_key)`.
    ///
    /// Allows at most one upgrade from [`DeliveryLevel::PointersOnly`] to
    /// [`DeliveryLevel::FullBody`], and suppresses repeats at the same or lower
    /// level.
    #[must_use]
    pub fn should_show(
        &self,
        session_id: &str,
        agent_key: &str,
        note_id: &str,
        level: DeliveryLevel,
    ) -> bool {
        let key = delivery_key(session_id, agent_key);
        let Some(record) = self.sessions.get(&key) else {
            return true;
        };
        if record.body_shown_ids.contains(note_id) {
            return false;
        }
        match level {
            DeliveryLevel::PointersOnly => !record.pointers_shown_ids.contains(note_id),
            DeliveryLevel::FullBody => true,
        }
    }

    /// Return `true` if `note_id` has already been shown at
    /// [`DeliveryLevel::FullBody`] to `(session_id, agent_key)`.
    #[must_use]
    pub fn was_shown(&self, session_id: &str, agent_key: &str, note_id: &str) -> bool {
        !self.should_show(session_id, agent_key, note_id, DeliveryLevel::FullBody)
    }

    /// Record that `note_id` was shown at `level` to `(session_id, agent_key)`,
    /// updating the monotonic sequence counter and enforcing bounded caps.
    pub fn mark_shown_level(
        &mut self,
        session_id: &str,
        agent_key: &str,
        note_id: &str,
        level: DeliveryLevel,
    ) {
        let seq = self.next_sequence();
        let key = delivery_key(session_id, agent_key);
        let record = self
            .sessions
            .entry(key)
            .or_insert_with(|| AgentDeliveryRecord {
                session_id: session_id.to_owned(),
                ..AgentDeliveryRecord::default()
            });
        if record.session_id.is_empty() {
            session_id.clone_into(&mut record.session_id);
        }
        record.last_seen_seq = seq;
        match level {
            DeliveryLevel::PointersOnly => {
                if !record.body_shown_ids.contains(note_id) {
                    record.pointers_shown_ids.insert(note_id.to_owned());
                    prune_set_preserving(
                        &mut record.pointers_shown_ids,
                        MAX_IDS_PER_ENTRY,
                        note_id,
                    );
                }
            }
            DeliveryLevel::FullBody => {
                record.body_shown_ids.insert(note_id.to_owned());
                record.pointers_shown_ids.remove(note_id);
                prune_set_preserving(&mut record.body_shown_ids, MAX_IDS_PER_ENTRY, note_id);
            }
        }
        self.prune_sessions();
    }

    /// Record that `note_id` has been shown at [`DeliveryLevel::FullBody`] to
    /// `(session_id, agent_key)`.
    pub fn mark_shown(&mut self, session_id: &str, agent_key: &str, note_id: &str) {
        self.mark_shown_level(session_id, agent_key, note_id, DeliveryLevel::FullBody);
    }

    /// Clear `pointers_shown_ids` and `body_shown_ids` for all agents belonging
    /// to `session_id` (re-arming notes after context compaction).
    ///
    /// Preserves `held_full_reads` so previously held files are not repeatedly
    /// blocked after compaction.
    pub fn reset_session(&mut self, session_id: &str) {
        let prefix = format!("{session_id}::");
        for (key, record) in &mut self.sessions {
            let belongs = if record.session_id.is_empty() {
                key.starts_with(&prefix)
            } else {
                record.session_id == session_id
            };
            if belongs {
                record.pointers_shown_ids.clear();
                record.body_shown_ids.clear();
            }
        }
    }

    /// Return `true` if an unranged full read of `rel_path` has already been
    /// held once for `(session_id, agent_key)`.
    #[must_use]
    pub fn was_held_once(&self, session_id: &str, agent_key: &str, rel_path: &str) -> bool {
        let norm = normalize_rel_path(rel_path);
        let key = delivery_key(session_id, agent_key);
        self.sessions
            .get(&key)
            .is_some_and(|record| record.held_full_reads.contains(&norm))
    }

    /// Check whether an unranged full read of `rel_path` should be held once
    /// for `(session_id, agent_key)`.
    ///
    /// Returns `true` on the first call for that `(session_id, agent_key, rel_path)`
    /// and records it as held; returns `false` on every subsequent call.
    pub fn check_and_mark_hold_once(
        &mut self,
        session_id: &str,
        agent_key: &str,
        rel_path: &str,
    ) -> bool {
        let norm = normalize_rel_path(rel_path);
        let seq = self.next_sequence();
        let key = delivery_key(session_id, agent_key);
        let record = self
            .sessions
            .entry(key)
            .or_insert_with(|| AgentDeliveryRecord {
                session_id: session_id.to_owned(),
                ..AgentDeliveryRecord::default()
            });
        if record.session_id.is_empty() {
            session_id.clone_into(&mut record.session_id);
        }
        record.last_seen_seq = seq;
        let first_time = record.held_full_reads.insert(norm.clone());
        prune_set_preserving(&mut record.held_full_reads, MAX_IDS_PER_ENTRY, &norm);
        self.prune_sessions();
        first_time
    }

    fn next_sequence(&mut self) -> u64 {
        let max_existing = self
            .sessions
            .values()
            .map(|r| r.last_seen_seq)
            .max()
            .unwrap_or(0);
        let base = self.next_seq.max(max_existing);
        self.next_seq = base.saturating_add(1);
        self.next_seq
    }

    fn needs_pruning(&self) -> bool {
        self.sessions.len() > MAX_DELIVERY_ENTRIES
            || self.sessions.values().any(|record| {
                record.pointers_shown_ids.len() > MAX_IDS_PER_ENTRY
                    || record.body_shown_ids.len() > MAX_IDS_PER_ENTRY
                    || record.held_full_reads.len() > MAX_IDS_PER_ENTRY
            })
    }

    fn prune_all(&mut self) {
        self.prune_sessions();
        for record in self.sessions.values_mut() {
            prune_set(&mut record.pointers_shown_ids, MAX_IDS_PER_ENTRY);
            prune_set(&mut record.body_shown_ids, MAX_IDS_PER_ENTRY);
            prune_set(&mut record.held_full_reads, MAX_IDS_PER_ENTRY);
        }
    }

    fn prune_sessions(&mut self) {
        if self.sessions.len() <= MAX_DELIVERY_ENTRIES {
            return;
        }
        let excess = self.sessions.len() - MAX_DELIVERY_ENTRIES;
        let mut order: Vec<(u64, String)> = self
            .sessions
            .iter()
            .map(|(key, rec)| (rec.last_seen_seq, key.clone()))
            .collect();
        order.sort();
        for (_, key) in order.into_iter().take(excess) {
            self.sessions.remove(&key);
        }
    }
}

fn prune_set(set: &mut BTreeSet<String>, max_len: usize) {
    while set.len() > max_len {
        let _ = set.pop_first();
    }
}

fn prune_set_preserving(set: &mut BTreeSet<String>, max_len: usize, keep: &str) {
    while set.len() > max_len {
        let Some(evict) = set.iter().find(|item| item.as_str() != keep).cloned() else {
            break;
        };
        set.remove(&evict);
    }
}

fn delivery_key(session_id: &str, agent_key: &str) -> String {
    format!("{session_id}::{agent_key}")
}

/// Kind of lifecycle or hook event recorded in [`EventLog`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Saved,
    Skipped,
    Shown,
    ManualShow,
    Silent,
    Error,
    Wrong,
    Withdrawn,
    HookSeen,
}

/// Closed categorical classification of the tool or lifecycle event that triggered a hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolClass {
    Prompt,
    FileRead,
    FileEdit,
    Search,
    Shell,
    ShellListing,
    WebFetch,
    WebSearch,
    Mcp,
    Other,
}

impl ToolClass {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prompt => "prompt",
            Self::FileRead => "file_read",
            Self::FileEdit => "file_edit",
            Self::Search => "search",
            Self::Shell => "shell",
            Self::ShellListing => "shell_listing",
            Self::WebFetch => "web_fetch",
            Self::WebSearch => "web_search",
            Self::Mcp => "mcp",
            Self::Other => "other",
        }
    }
}

/// Closed categorical provenance indicating which input channel matched a surfaced note.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchSource {
    ToolArgs,
    ToolOutput,
    ChangedFiles,
    ShellCommand,
    ShellOutput,
    PromptPath,
    PromptText,
    BranchHandoff,
    HoldOnceMap,
    SemanticLexical,
    Multiple,
}

impl MatchSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ToolArgs => "tool_args",
            Self::ToolOutput => "tool_output",
            Self::ChangedFiles => "changed_files",
            Self::ShellCommand => "shell_command",
            Self::ShellOutput => "shell_output",
            Self::PromptPath => "prompt_path",
            Self::PromptText => "prompt_text",
            Self::BranchHandoff => "branch_handoff",
            Self::HoldOnceMap => "hold_once_map",
            Self::SemanticLexical => "semantic_lexical",
            Self::Multiple => "multiple",
        }
    }
}

/// Closed categorical reason why `PreToolUse` `hold_once` did not hold an unranged local read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldSkipReason {
    NoSessionId,
    /// File is below the hold-once threshold; also covers missing or unreadable files.
    NotLargeFile,
    NoMapNotes,
    AlreadyHeld,
    AlreadyShown,
    NoValidBody,
    /// Delivery state save failed; recorded only when `events.jsonl` remains writable.
    SaveFailed,
}

impl HoldSkipReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoSessionId => "no_session_id",
            Self::NotLargeFile => "not_large_file",
            Self::NoMapNotes => "no_map_notes",
            Self::AlreadyHeld => "already_held",
            Self::AlreadyShown => "already_shown",
            Self::NoValidBody => "no_valid_body",
            Self::SaveFailed => "save_failed",
        }
    }
}

/// Single JSONL entry stored in `<state_dir>/events.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventEntry {
    pub timestamp_unix: u64,
    pub kind: EventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<String>,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_class: Option<ToolClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_source: Option<MatchSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_skip_reason: Option<HoldSkipReason>,
}

impl EventEntry {
    /// Construct an [`EventEntry`] without optional hook observability metadata.
    #[must_use]
    pub fn new(
        timestamp_unix: u64,
        kind: EventKind,
        note_id: Option<String>,
        agent: Option<String>,
        event: Option<String>,
        detail: String,
    ) -> Self {
        Self {
            timestamp_unix,
            kind,
            note_id,
            agent,
            event,
            detail,
            tool_class: None,
            match_source: None,
            hold_skip_reason: None,
        }
    }
}

/// Aggregate counts derived from an [`EventLog`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventSummary {
    pub total: usize,
    pub saved: usize,
    pub skipped: usize,
    pub shown: usize,
    #[serde(default)]
    pub manual_show: usize,
    #[serde(default)]
    pub pointers_emitted: usize,
    #[serde(default)]
    pub pointers_without_show: usize,
    #[serde(default)]
    pub drift_pointers_only: usize,
    #[serde(default)]
    pub silent: usize,
    #[serde(default)]
    pub silent_reasons: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_tool_class: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_match_source: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hold_skip_reasons: BTreeMap<String, usize>,
    pub error: usize,
    pub wrong: usize,
    pub withdrawn: usize,
    pub hook_seen: usize,
    #[serde(default)]
    pub corrupt_lines: usize,
    pub recent_hook_without_save: bool,
}

/// Bounded JSONL event log stored atomically at `<state_dir>/events.jsonl`.
#[derive(Debug, Clone)]
pub struct EventLog {
    path: PathBuf,
}

impl EventLog {
    /// Create a handle for the JSONL event log at `path`.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Acquire [`ProjectLock`] in the log's parent directory, then append a
    /// sanitized entry and atomically rewrite the log, keeping at most
    /// [`MAX_EVENT_LOG_ENTRIES`] most recent entries.
    ///
    /// Corrupt lines in an existing log are skipped rather than blocking new
    /// writes. Callers that already hold [`ProjectLock`] should call
    /// [`Self::append_unlocked`] to avoid deadlocking on themselves.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::LockTimeout`], [`StoreError::Io`],
    /// [`StoreError::StateTooLarge`], or [`StoreError::Json`].
    pub fn append(&self, entry: EventEntry) -> Result<(), StoreError> {
        let lock_dir = match self.path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        let _lock = ProjectLock::acquire(lock_dir, DEFAULT_LOCK_TIMEOUT)?;
        self.append_unlocked(entry)
    }

    /// Append a sanitized entry and atomically rewrite the log without
    /// acquiring [`ProjectLock`].
    ///
    /// Intended for callers that already hold [`ProjectLock`] for the state
    /// directory. Corrupt lines in an existing log are skipped.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`], [`StoreError::StateTooLarge`], or
    /// [`StoreError::Json`].
    pub fn append_unlocked(&self, entry: EventEntry) -> Result<(), StoreError> {
        self.append_batch_unlocked(&[entry])
    }

    /// Append a batch of sanitized entries in a single atomic rewrite without
    /// acquiring [`ProjectLock`].
    ///
    /// Intended for callers that already hold [`ProjectLock`] for the state
    /// directory. Corrupt lines in an existing log are skipped.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`], [`StoreError::StateTooLarge`], or
    /// [`StoreError::Json`].
    pub fn append_batch_unlocked(&self, batch: &[EventEntry]) -> Result<(), StoreError> {
        if batch.is_empty() {
            return Ok(());
        }
        let parsed = self.read_entries_with_corrupt()?;
        let mut entries = parsed.entries;
        if !parsed.corrupt_raw.is_empty() {
            self.quarantine_corrupt_lines(&parsed.corrupt_raw)?;
        }
        for raw in batch {
            let mut entry = raw.clone();
            entry.detail = sanitize_or_redact_secret("detail", &entry.detail, 200, "[redacted]");
            entry.note_id = entry
                .note_id
                .map(|value| sanitize_or_redact_secret("note_id", &value, 120, "[redacted]"));
            entry.agent = entry
                .agent
                .map(|value| sanitize_or_redact_secret("agent", &value, 120, "[redacted]"));
            entry.event = entry
                .event
                .map(|value| sanitize_or_redact_secret("event", &value, 120, "[redacted]"));
            entries.push(entry);
        }
        if entries.len() > MAX_EVENT_LOG_ENTRIES {
            let excess = entries.len() - MAX_EVENT_LOG_ENTRIES;
            entries.drain(..excess);
        }

        let mut out = String::new();
        for item in &entries {
            let line = serde_json::to_string(item)?;
            out.push_str(&line);
            out.push('\n');
        }
        write_atomic_private(&self.path, out.as_bytes())
    }

    fn quarantine_corrupt_lines(&self, corrupt_raw: &[Vec<u8>]) -> Result<(), StoreError> {
        let mut corrupt_path = self.path.as_os_str().to_owned();
        corrupt_path.push(".corrupt");
        let corrupt_path = PathBuf::from(corrupt_path);
        let mut combined = read_state_bounded(&corrupt_path)?.unwrap_or_default();
        for line in corrupt_raw {
            combined.extend_from_slice(line);
            if !line.ends_with(b"\n") {
                combined.push(b'\n');
            }
        }
        if combined.len() > MAX_STATE_BYTES {
            let excess = combined.len() - MAX_STATE_BYTES;
            combined.drain(..excess);
        }
        write_atomic_private(&corrupt_path, &combined)
    }

    /// Read all valid entries currently stored in the JSONL event log, skipping
    /// any corrupt or unreadable lines.
    ///
    /// Returns an empty vector when the log file does not exist yet.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] or [`StoreError::StateTooLarge`].
    pub fn read_all(&self) -> Result<Vec<EventEntry>, StoreError> {
        Ok(self.read_entries_with_corrupt()?.entries)
    }

    /// Read all valid entries and compute their [`EventSummary`] in a single
    /// read so callers see a consistent snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] or [`StoreError::StateTooLarge`].
    pub fn read_all_with_summary(&self) -> Result<(Vec<EventEntry>, EventSummary), StoreError> {
        let parsed = self.read_entries_with_corrupt()?;
        let summary = summarize_entries(&parsed.entries, parsed.corrupt_lines);
        Ok((parsed.entries, summary))
    }

    /// Compute per-kind counts, skipped corrupt-line count, and diagnostic
    /// flags for all logged events.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] or [`StoreError::StateTooLarge`].
    pub fn summarize(&self) -> Result<EventSummary, StoreError> {
        let parsed = self.read_entries_with_corrupt()?;
        Ok(summarize_entries(&parsed.entries, parsed.corrupt_lines))
    }

    fn read_entries_with_corrupt(&self) -> Result<EventReadResult, StoreError> {
        let Some(raw_bytes) = read_state_bounded(&self.path)? else {
            return Ok(EventReadResult::default());
        };
        let bytes = raw_bytes
            .strip_prefix(&[0xEF, 0xBB, 0xBF])
            .unwrap_or(&raw_bytes);

        let mut parsed = EventReadResult::default();
        for raw_line in bytes.split(|b| *b == b'\n') {
            let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            if let Some(entry) = std::str::from_utf8(line)
                .ok()
                .and_then(|s| serde_json::from_str::<EventEntry>(s.trim()).ok())
            {
                parsed.entries.push(entry);
            } else {
                parsed.corrupt_lines += 1;
                parsed.corrupt_raw.push(line.to_vec());
            }
        }
        Ok(parsed)
    }
}

#[derive(Default)]
struct EventReadResult {
    entries: Vec<EventEntry>,
    corrupt_lines: usize,
    corrupt_raw: Vec<Vec<u8>>,
}

fn is_pointer_delivery_detail(detail: &str) -> bool {
    let mut tokens = detail.split_ascii_whitespace();
    match (tokens.next(), tokens.next()) {
        (Some("delivery=pointers_only"), _) => true,
        (Some(first), Some("delivery=pointers_only")) => first.starts_with("verdict="),
        _ => false,
    }
}

fn is_codex_pointer_delivery(entry: &EventEntry) -> bool {
    entry.agent.as_deref() == Some("codex") && is_pointer_delivery_detail(&entry.detail)
}

/// Collapse raw silent details to fixed labels so poisoned `events.jsonl`
/// lines cannot leak note IDs, paths, or secrets.
fn normalize_silent_reason(detail: &str) -> &'static str {
    match detail {
        "no matching notes" => "no matching notes",
        "no unshown matching notes" => "no unshown matching notes",
        "agy PostToolUse missing overwrite base text" => "missing overwrite base text",
        _ => "other",
    }
}

fn summarize_entries(entries: &[EventEntry], corrupt_lines: usize) -> EventSummary {
    let mut summary = EventSummary {
        total: entries.len(),
        corrupt_lines,
        ..EventSummary::default()
    };
    let mut pending_pointers: std::collections::BTreeMap<&str, usize> =
        std::collections::BTreeMap::new();
    let mut unattributed_pointers = 0usize;
    for entry in entries {
        match entry.kind {
            EventKind::Saved => summary.saved += 1,
            EventKind::Skipped => summary.skipped += 1,
            EventKind::Shown => {
                summary.shown += 1;
                if let Some(source) = entry.match_source {
                    *summary
                        .by_match_source
                        .entry(source.as_str().to_owned())
                        .or_insert(0) += 1;
                }
                if is_codex_pointer_delivery(entry) {
                    summary.pointers_emitted += 1;
                    match entry.note_id.as_deref() {
                        Some(id) if !id.is_empty() && id != "[redacted]" => {
                            *pending_pointers.entry(id).or_insert(0) += 1;
                        }
                        _ => {
                            unattributed_pointers += 1;
                        }
                    }
                } else if is_pointer_delivery_detail(&entry.detail) {
                    summary.drift_pointers_only += 1;
                }
            }
            EventKind::ManualShow => {
                summary.manual_show += 1;
                if let Some(id) = entry.note_id.as_deref() {
                    if !id.is_empty() && id != "[redacted]" {
                        pending_pointers.remove(id);
                    }
                }
            }
            EventKind::Silent => {
                summary.silent += 1;
                *summary
                    .silent_reasons
                    .entry(normalize_silent_reason(&entry.detail).to_owned())
                    .or_insert(0) += 1;
            }
            EventKind::Error => summary.error += 1,
            EventKind::Wrong => summary.wrong += 1,
            EventKind::Withdrawn => summary.withdrawn += 1,
            EventKind::HookSeen => {
                summary.hook_seen += 1;
                if let Some(tool_class) = entry.tool_class {
                    *summary
                        .by_tool_class
                        .entry(tool_class.as_str().to_owned())
                        .or_insert(0) += 1;
                }
                if let Some(reason) = entry.hold_skip_reason {
                    *summary
                        .hold_skip_reasons
                        .entry(reason.as_str().to_owned())
                        .or_insert(0) += 1;
                }
            }
        }
    }
    summary.pointers_without_show = pending_pointers
        .values()
        .copied()
        .fold(unattributed_pointers, usize::saturating_add);
    summary.recent_hook_without_save =
        (summary.hook_seen > 0 || summary.shown > 0 || summary.silent > 0) && summary.saved == 0;
    summary
}

fn read_state_bounded(path: &Path) -> Result<Option<Vec<u8>>, StoreError> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(StoreError::Io(err)),
    };
    let limit = MAX_STATE_BYTES.saturating_add(1);
    let mut buf = Vec::new();
    let limit_u64 = u64::try_from(limit).unwrap_or(u64::MAX);
    file.take(limit_u64).read_to_end(&mut buf)?;
    if buf.len() > MAX_STATE_BYTES {
        return Err(StoreError::StateTooLarge {
            max_bytes: MAX_STATE_BYTES,
        });
    }
    Ok(Some(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observability_enums_round_trip_and_as_str_match_serde(
    ) -> Result<(), Box<dyn std::error::Error>> {
        for (variant, expected) in [
            (ToolClass::Prompt, "prompt"),
            (ToolClass::FileRead, "file_read"),
            (ToolClass::FileEdit, "file_edit"),
            (ToolClass::Search, "search"),
            (ToolClass::Shell, "shell"),
            (ToolClass::ShellListing, "shell_listing"),
            (ToolClass::WebFetch, "web_fetch"),
            (ToolClass::WebSearch, "web_search"),
            (ToolClass::Mcp, "mcp"),
            (ToolClass::Other, "other"),
        ] {
            assert_eq!(variant.as_str(), expected);
            let encoded = serde_json::to_string(&variant)?;
            assert_eq!(encoded, format!("\"{expected}\""));
            assert_eq!(serde_json::from_str::<ToolClass>(&encoded)?, variant);
        }

        for (variant, expected) in [
            (MatchSource::ToolArgs, "tool_args"),
            (MatchSource::ToolOutput, "tool_output"),
            (MatchSource::ChangedFiles, "changed_files"),
            (MatchSource::ShellCommand, "shell_command"),
            (MatchSource::ShellOutput, "shell_output"),
            (MatchSource::PromptPath, "prompt_path"),
            (MatchSource::PromptText, "prompt_text"),
            (MatchSource::BranchHandoff, "branch_handoff"),
            (MatchSource::HoldOnceMap, "hold_once_map"),
            (MatchSource::SemanticLexical, "semantic_lexical"),
            (MatchSource::Multiple, "multiple"),
        ] {
            assert_eq!(variant.as_str(), expected);
            let encoded = serde_json::to_string(&variant)?;
            assert_eq!(encoded, format!("\"{expected}\""));
            assert_eq!(serde_json::from_str::<MatchSource>(&encoded)?, variant);
        }

        for (variant, expected) in [
            (HoldSkipReason::NoSessionId, "no_session_id"),
            (HoldSkipReason::NotLargeFile, "not_large_file"),
            (HoldSkipReason::NoMapNotes, "no_map_notes"),
            (HoldSkipReason::AlreadyHeld, "already_held"),
            (HoldSkipReason::AlreadyShown, "already_shown"),
            (HoldSkipReason::NoValidBody, "no_valid_body"),
            (HoldSkipReason::SaveFailed, "save_failed"),
        ] {
            assert_eq!(variant.as_str(), expected);
            let encoded = serde_json::to_string(&variant)?;
            assert_eq!(encoded, format!("\"{expected}\""));
            assert_eq!(serde_json::from_str::<HoldSkipReason>(&encoded)?, variant);
        }
        Ok(())
    }

    #[test]
    fn delivery_state_was_held_once_normalizes_and_persists_across_reset() {
        let mut state = DeliveryState::default();
        assert!(!state.was_held_once("s1", "root", "src/lib.rs"));
        assert!(state.check_and_mark_hold_once("s1", "root", "./src/lib.rs"));
        assert!(state.was_held_once("s1", "root", "src/lib.rs"));
        assert!(state.was_held_once("s1", "root", "./src/lib.rs"));
        assert!(!state.was_held_once("s1", "helper", "src/lib.rs"));
        assert!(!state.was_held_once("s2", "root", "src/lib.rs"));
        state.reset_session("s1");
        assert!(state.was_held_once("s1", "root", "src/lib.rs"));
    }

    #[test]
    fn event_log_legacy_compat_unknown_enums_and_strict_aggregation(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let log_path = tmp.path().join("events.jsonl");
        let lines = [
            r#"{"timestamp_unix":1,"kind":"hook_seen","agent":"claude","event":"PreToolUse","detail":"legacy"}"#,
            r#"{"timestamp_unix":2,"kind":"hook_seen","agent":"claude","event":"PreToolUse","detail":"bad tc","tool_class":"arbitrary_raw_text"}"#,
            r#"{"timestamp_unix":3,"kind":"shown","agent":"claude","event":"PreToolUse","detail":"bad ms","match_source":"raw_prompt"}"#,
            r#"{"timestamp_unix":4,"kind":"hook_seen","agent":"claude","event":"PreToolUse","detail":"bad hsr","hold_skip_reason":"raw_path"}"#,
            r#"{"timestamp_unix":5,"kind":"hook_seen","agent":"claude","event":"PreToolUse","detail":"ok","tool_class":"file_read","hold_skip_reason":"already_held"}"#,
            r#"{"timestamp_unix":6,"kind":"silent","agent":"claude","event":"PreToolUse","detail":"no unshown matching notes","tool_class":"file_read","hold_skip_reason":"already_held"}"#,
            r#"{"timestamp_unix":7,"kind":"shown","note_id":"n1","agent":"claude","event":"PreToolUse","detail":"verdict=valid delivery=full_body","tool_class":"file_read","match_source":"hold_once_map"}"#,
        ];
        fs::write(&log_path, format!("{}\n", lines.join("\n")))?;

        let log = EventLog::new(log_path);
        let (entries, summary) = log.read_all_with_summary()?;
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].tool_class, None);
        assert_eq!(entries[0].match_source, None);
        assert_eq!(entries[0].hold_skip_reason, None);
        assert_eq!(summary.corrupt_lines, 3);
        // Only HookSeen increments by_tool_class and hold_skip_reasons; only Shown increments by_match_source.
        assert_eq!(
            summary.by_tool_class,
            BTreeMap::from([("file_read".to_owned(), 1)])
        );
        assert_eq!(
            summary.hold_skip_reasons,
            BTreeMap::from([("already_held".to_owned(), 1)])
        );
        assert_eq!(
            summary.by_match_source,
            BTreeMap::from([("hold_once_map".to_owned(), 1)])
        );
        Ok(())
    }
}
