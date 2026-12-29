#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::note::{parse_note, Note, NoteError, NoteId, SourceKind, MAX_NOTE_BYTES};
use crate::sanitize::sanitize_single_line_capped;
use crate::section::{is_valid_sha256_hex, sha256_hex};
use crate::store::{write_atomic_private, StoreError};
use crate::truth_check::Verdict;

/// File name of the short-lived external-verification receipt cache inside `state_dir`.
pub const RECEIPTS_FILE_NAME: &str = "external_receipts.json";

/// Default receipt time-to-live in seconds (5 minutes).
pub const DEFAULT_RECEIPT_TTL_SECS: u64 = 300;

/// Maximum number of receipts retained in `external_receipts.json`.
pub const MAX_RECEIPT_ENTRIES: usize = 64;

/// Maximum size accepted when loading `external_receipts.json` (256 KiB).
const MAX_RECEIPTS_BYTES: usize = 256 * 1024;

/// Maximum character length kept per warning string inside a cached receipt.
const MAX_RECEIPT_WARNING_CHARS: usize = 240;

/// Cached verdict kind stored in an external-verification receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReceiptVerdict {
    Valid,
    FileChangedSince { warnings: Vec<String> },
}

impl<'de> Deserialize<'de> for ReceiptVerdict {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawReceiptVerdict {
            kind: String,
            warnings: Option<Vec<String>>,
        }

        let raw = RawReceiptVerdict::deserialize(deserializer)?;
        match raw.kind.as_str() {
            "valid" => {
                if raw.warnings.is_some() {
                    return Err(serde::de::Error::custom(
                        "valid verdict must not include warnings",
                    ));
                }
                Ok(Self::Valid)
            }
            "file_changed_since" => {
                let warnings = raw
                    .warnings
                    .ok_or_else(|| serde::de::Error::missing_field("warnings"))?;
                Ok(Self::FileChangedSince { warnings })
            }
            other => Err(serde::de::Error::unknown_variant(
                other,
                &["valid", "file_changed_since"],
            )),
        }
    }
}

impl ReceiptVerdict {
    /// Convert a [`Verdict`] into a cacheable [`ReceiptVerdict`], returning
    /// `None` for verdicts that must never be cached.
    #[must_use]
    pub fn from_verdict(verdict: &Verdict) -> Option<Self> {
        match verdict {
            Verdict::Valid => Some(Self::Valid),
            Verdict::FileChangedSince { warnings } => Some(Self::FileChangedSince {
                warnings: warnings
                    .iter()
                    .map(|w| sanitize_single_line_capped(w, MAX_RECEIPT_WARNING_CHARS))
                    .filter(|w| !w.is_empty())
                    .collect(),
            }),
            Verdict::UncheckedHow { .. }
            | Verdict::PointersOnly { .. }
            | Verdict::MarkedWrong
            | Verdict::Withdrawn => None,
        }
    }

    /// Convert back into a truth-check [`Verdict`].
    #[must_use]
    pub fn to_verdict(&self) -> Verdict {
        match self {
            Self::Valid => Verdict::Valid,
            Self::FileChangedSince { warnings } => Verdict::FileChangedSince {
                warnings: warnings.clone(),
            },
        }
    }
}

/// Short-lived receipt proving an external note passed verification during a
/// hook check.
///
/// Stores only identifiers, hashes, normalized source locations, verdict kind,
/// and timestamps — never external page text or quotes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalReceipt {
    pub note_id: NoteId,
    pub note_sha256: String,
    pub source_locations: Vec<String>,
    pub verdict_kind: ReceiptVerdict,
    pub checked_at_unix: u64,
    pub expires_at_unix: u64,
}

impl ExternalReceipt {
    /// Build a receipt from a verified external note check outcome.
    ///
    /// Returns `None` if `note` has no external sources, `verdict` is not
    /// `Valid` or `FileChangedSince`, `note_sha256` is malformed, or `ttl_secs`
    /// is zero / overflows `u64`.
    #[must_use]
    pub fn from_outcome(
        note: &Note,
        note_sha256: &str,
        verdict: &Verdict,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Option<Self> {
        if ttl_secs == 0 || !is_valid_sha256_hex(note_sha256) {
            return None;
        }
        let source_locations = normalize_external_source_locations(note);
        if source_locations.is_empty() {
            return None;
        }
        let expires_at_unix = now_unix.checked_add(ttl_secs)?;
        let verdict_kind = ReceiptVerdict::from_verdict(verdict)?;
        Some(Self {
            note_id: note.header.id.clone(),
            note_sha256: note_sha256.to_owned(),
            source_locations,
            verdict_kind,
            checked_at_unix: now_unix,
            expires_at_unix,
        })
    }

    #[must_use]
    pub fn is_unexpired_at(&self, now_unix: u64) -> bool {
        self.checked_at_unix < self.expires_at_unix
            && self.expires_at_unix - self.checked_at_unix <= DEFAULT_RECEIPT_TTL_SECS
            && self.checked_at_unix <= now_unix
            && now_unix < self.expires_at_unix
    }

    fn is_well_formed(&self) -> bool {
        self.checked_at_unix < self.expires_at_unix
            && self.expires_at_unix - self.checked_at_unix <= DEFAULT_RECEIPT_TTL_SECS
            && is_valid_sha256_hex(&self.note_sha256)
            && !self.source_locations.is_empty()
            && self
                .source_locations
                .iter()
                .all(|loc| !loc.trim().is_empty())
    }
}

/// Bounded TTL cache of external-verification receipts persisted atomically at
/// `<state_dir>/external_receipts.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalReceiptCache {
    #[serde(default)]
    receipts: Vec<ExternalReceipt>,
}

impl ExternalReceiptCache {
    /// Load receipts from `path`, pruning expired entries at `now_unix` and
    /// capping to [`MAX_RECEIPT_ENTRIES`].
    ///
    /// Fails open to an empty cache when the file is missing, unreadable,
    /// oversized, invalid JSON, contains unknown fields, or holds malformed
    /// entries.
    #[must_use]
    pub fn load_fail_open(path: &Path, now_unix: u64) -> Self {
        let Some(bytes) = read_receipts_bounded(path) else {
            return Self::default();
        };
        let Ok(mut cache) = serde_json::from_slice::<Self>(&bytes) else {
            return Self::default();
        };
        if !cache.receipts.iter().all(ExternalReceipt::is_well_formed) {
            return Self::default();
        }
        for entry in &mut cache.receipts {
            entry.source_locations = normalize_locations(&entry.source_locations);
        }
        cache.prune_at(now_unix);
        cache
    }

    /// Persist receipts atomically to `path` after pruning expired entries at
    /// `now_unix` and enforcing [`MAX_RECEIPT_ENTRIES`].
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Json`] or [`StoreError::Io`] on failure.
    pub fn save(&self, path: &Path, now_unix: u64) -> Result<(), StoreError> {
        let mut pruned = self.clone();
        pruned.prune_at(now_unix);
        let mut bytes = serde_json::to_vec_pretty(&pruned)?;
        bytes.push(b'\n');
        write_atomic_private(path, &bytes)
    }

    /// Insert or replace the receipt for `receipt.note_id`, pruning expired
    /// entries at `now_unix` and evicting the oldest entries past
    /// [`MAX_RECEIPT_ENTRIES`].
    pub fn upsert(&mut self, mut receipt: ExternalReceipt, now_unix: u64) {
        receipt.source_locations = normalize_locations(&receipt.source_locations);
        if !receipt.is_well_formed() || !receipt.is_unexpired_at(now_unix) {
            return;
        }
        self.receipts
            .retain(|existing| existing.note_id != receipt.note_id);
        self.receipts.push(receipt);
        self.prune_at(now_unix);
    }

    /// Remove any cached receipt for `note_id`, returning `true` if one existed.
    pub fn remove(&mut self, note_id: &NoteId) -> bool {
        let before = self.receipts.len();
        self.receipts.retain(|entry| &entry.note_id != note_id);
        self.receipts.len() != before
    }

    /// Look up an unexpired receipt matching `note_id`, `note_sha256`, and the
    /// normalized `source_locations` list.
    #[must_use]
    pub fn lookup(
        &self,
        note_id: &NoteId,
        note_sha256: &str,
        source_locations: &[String],
        now_unix: u64,
    ) -> Option<&ExternalReceipt> {
        if !is_valid_sha256_hex(note_sha256) {
            return None;
        }
        let expected_locs = normalize_locations(source_locations);
        if expected_locs.is_empty() {
            return None;
        }
        self.receipts.iter().find(|entry| {
            &entry.note_id == note_id
                && entry.note_sha256 == note_sha256
                && entry.is_unexpired_at(now_unix)
                && normalize_locations(&entry.source_locations) == expected_locs
        })
    }

    /// Current number of entries in memory.
    #[must_use]
    pub fn len(&self) -> usize {
        self.receipts.len()
    }

    /// Whether the cache holds zero entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.receipts.is_empty()
    }

    /// Drop expired entries and enforce [`MAX_RECEIPT_ENTRIES`] by keeping the
    /// most recently checked receipts.
    pub fn prune_at(&mut self, now_unix: u64) {
        self.receipts
            .retain(|entry| entry.is_well_formed() && entry.is_unexpired_at(now_unix));
        if self.receipts.len() > MAX_RECEIPT_ENTRIES {
            self.receipts.sort_by(|a, b| {
                a.checked_at_unix
                    .cmp(&b.checked_at_unix)
                    .then_with(|| a.expires_at_unix.cmp(&b.expires_at_unix))
                    .then_with(|| a.note_id.as_str().cmp(b.note_id.as_str()))
            });
            let excess = self.receipts.len() - MAX_RECEIPT_ENTRIES;
            self.receipts.drain(..excess);
        }
    }
}

/// Normalize, sort, and deduplicate external source locations for a note.
#[must_use]
pub fn normalize_external_source_locations(note: &Note) -> Vec<String> {
    let raw: Vec<String> = note
        .header
        .sources
        .iter()
        .filter(|src| src.kind == SourceKind::External)
        .map(|src| src.location.clone())
        .collect();
    normalize_locations(&raw)
}

/// Trim whitespace and trailing `/`, sort, and deduplicate source locations.
#[must_use]
pub fn normalize_locations(locations: &[String]) -> Vec<String> {
    let mut normalized: Vec<String> = locations
        .iter()
        .map(|loc| loc.trim().trim_end_matches('/').to_owned())
        .filter(|loc| !loc.is_empty())
        .collect();
    normalized.sort();
    normalized.dedup();
    normalized
}

/// Read, hash, and parse a note file in a single bounded read so the returned
/// digest matches the exact bytes parsed into [`Note`].
///
/// # Errors
///
/// Returns [`NoteError`] on I/O, size, UTF-8, or parse/validation failure.
pub fn load_note_with_sha256(path: &Path) -> Result<(Note, String), NoteError> {
    let file = File::open(path).map_err(|err| NoteError::Io(err.to_string()))?;
    let limit = MAX_NOTE_BYTES.saturating_add(1);
    let mut buf = Vec::new();
    let limit_u64 = u64::try_from(limit).unwrap_or(u64::MAX);
    file.take(limit_u64)
        .read_to_end(&mut buf)
        .map_err(|err| NoteError::Io(err.to_string()))?;
    if buf.len() > MAX_NOTE_BYTES {
        return Err(NoteError::NoteTooLarge {
            max_bytes: MAX_NOTE_BYTES,
        });
    }
    let sha256 = sha256_hex(&buf);
    let text = std::str::from_utf8(&buf).map_err(|_| NoteError::InvalidUtf8)?;
    let note = parse_note(text)?;
    Ok((note, sha256))
}

fn read_receipts_bounded(path: &Path) -> Option<Vec<u8>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return None,
        Err(_) => return None,
    };
    let limit = MAX_RECEIPTS_BYTES.saturating_add(1);
    let mut buf = Vec::new();
    let limit_u64 = u64::try_from(limit).unwrap_or(u64::MAX);
    file.take(limit_u64).read_to_end(&mut buf).ok()?;
    if buf.len() > MAX_RECEIPTS_BYTES {
        return None;
    }
    Some(buf)
}
