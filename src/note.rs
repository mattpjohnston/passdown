#![forbid(unsafe_code)]

use std::fmt::{self, Write as _};
use std::path::{Component, Path};
use std::str::FromStr;

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

use crate::guards::validate_bounded_pin_glob;
use crate::sanitize::{sanitize_single_line_capped, sanitize_text};
use crate::secrets::{redact_if_secret, sanitize_or_redact_secret};
use crate::section::{
    find_section, is_markdown_path, is_valid_sha256_hex, normalize_heading_query,
    normalize_line_endings, split_sections,
};
use crate::symbol::validate_symbol_name;

/// Maximum `PinKind::Glob` entries permitted on a single note.
pub const MAX_GLOB_PINS_PER_NOTE: usize = 16;

/// Maximum accepted note file size (1 MiB).
pub const MAX_NOTE_BYTES: usize = 1_048_576;

/// Direct-open reminder comment placed before TOML frontmatter.
pub const DIRECT_OPEN_BANNER: &str =
    "<!-- passdown: run `passdown show <id>` to verify this note before using it -->";

/// Validated note identifier (`[a-z0-9_-]`, 1..=64 bytes, no traversal chars).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NoteId(String);

impl NoteId {
    /// Parse and validate a note identifier.
    ///
    /// # Errors
    ///
    /// Returns [`NoteError::InvalidNoteId`] when the identifier is empty, too
    /// long, or contains disallowed characters.
    pub fn parse(raw: &str) -> Result<Self, NoteError> {
        let valid_len = !raw.is_empty() && raw.len() <= 64;
        let not_flag_like = !raw.starts_with('-');
        let valid_chars = raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
        if !valid_len || !not_flag_like || !valid_chars {
            return Err(NoteError::InvalidNoteId(sanitize_or_redact_secret(
                "id",
                raw,
                160,
                "[redacted]",
            )));
        }
        Ok(Self(raw.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for NoteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for NoteId {
    type Err = NoteError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for NoteId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for NoteId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(de::Error::custom)
    }
}

/// Strict calendar date in `YYYY-MM-DD` format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CalendarDate {
    year: u16,
    month: u8,
    day: u8,
}

impl CalendarDate {
    /// Construct a validated calendar date.
    ///
    /// # Errors
    ///
    /// Returns [`NoteError::InvalidDate`] if the month or day is out of range.
    pub fn new(year: u16, month: u8, day: u8) -> Result<Self, NoteError> {
        let max_day = days_in_month(year, month)
            .ok_or_else(|| NoteError::InvalidDate(format!("{year:04}-{month:02}-{day:02}")))?;
        if day == 0 || day > max_day {
            return Err(NoteError::InvalidDate(format!(
                "{year:04}-{month:02}-{day:02}"
            )));
        }
        Ok(Self { year, month, day })
    }

    /// Convert days since Unix epoch (`1970-01-01`) to a proleptic Gregorian date.
    ///
    /// Uses Howard Hinnant's `civil_from_days` algorithm.
    #[must_use]
    pub fn from_unix_days(days: i64) -> Option<Self> {
        let z = days.checked_add(719_468)?;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = if m <= 2 { y + 1 } else { y };
        let year_u16 = u16::try_from(year).ok()?;
        let month_u8 = u8::try_from(m).ok()?;
        let day_u8 = u8::try_from(d).ok()?;
        Self::new(year_u16, month_u8, day_u8).ok()
    }

    #[must_use]
    pub fn year(self) -> u16 {
        self.year
    }

    #[must_use]
    pub fn month(self) -> u8 {
        self.month
    }

    #[must_use]
    pub fn day(self) -> u8 {
        self.day
    }
}

fn is_leap_year(year: u16) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: u16, month: u8) -> Option<u8> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 if is_leap_year(year) => Some(29),
        2 => Some(28),
        _ => None,
    }
}

impl fmt::Display for CalendarDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl FromStr for CalendarDate {
    type Err = NoteError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = s.as_bytes();
        if bytes.len() != 10 || bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
            return Err(NoteError::InvalidDate(sanitize_or_redact_secret(
                "date",
                s,
                160,
                "[redacted]",
            )));
        }
        let year_str = s.get(0..4).ok_or_else(|| {
            NoteError::InvalidDate(sanitize_or_redact_secret("date", s, 160, "[redacted]"))
        })?;
        let month_str = s.get(5..7).ok_or_else(|| {
            NoteError::InvalidDate(sanitize_or_redact_secret("date", s, 160, "[redacted]"))
        })?;
        let day_str = s.get(8..10).ok_or_else(|| {
            NoteError::InvalidDate(sanitize_or_redact_secret("date", s, 160, "[redacted]"))
        })?;
        if !year_str.bytes().all(|b| b.is_ascii_digit())
            || !month_str.bytes().all(|b| b.is_ascii_digit())
            || !day_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(NoteError::InvalidDate(sanitize_or_redact_secret(
                "date",
                s,
                160,
                "[redacted]",
            )));
        }
        let year: u16 = year_str.parse().map_err(|_| {
            NoteError::InvalidDate(sanitize_or_redact_secret("date", s, 160, "[redacted]"))
        })?;
        let month: u8 = month_str.parse().map_err(|_| {
            NoteError::InvalidDate(sanitize_or_redact_secret("date", s, 160, "[redacted]"))
        })?;
        let day: u8 = day_str.parse().map_err(|_| {
            NoteError::InvalidDate(sanitize_or_redact_secret("date", s, 160, "[redacted]"))
        })?;
        Self::new(year, month, day)
    }
}

impl Serialize for CalendarDate {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for CalendarDate {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(de::Error::custom)
    }
}

/// Note label matching the five record roles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Label {
    Why,
    Dont,
    How,
    Map,
    Handoff,
}

impl Label {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Why => "why",
            Self::Dont => "dont",
            Self::How => "how",
            Self::Map => "map",
            Self::Handoff => "handoff",
        }
    }
}

impl<'de> Deserialize<'de> for Label {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        match raw.as_str() {
            "why" => Ok(Self::Why),
            "dont" | "don't" => Ok(Self::Dont),
            "how" => Ok(Self::How),
            "map" => Ok(Self::Map),
            "handoff" => Ok(Self::Handoff),
            other => Err(de::Error::custom(format!(
                "unknown label {:?}; expected why, dont, don't, how, map, or handoff",
                redact_if_secret("label", other)
            ))),
        }
    }
}

/// How the claim in the note is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    Measured,
    Reported,
    Inferred,
}

impl Evidence {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Measured => "measured",
            Self::Reported => "reported",
            Self::Inferred => "inferred",
        }
    }
}

/// Note lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    #[default]
    Active,
    Wrong,
    Withdrawn,
}

impl Status {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Wrong => "wrong",
            Self::Withdrawn => "withdrawn",
        }
    }
}

/// Sharing visibility level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sharing {
    #[default]
    Private,
    Team,
    Restricted,
}

impl Sharing {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Team => "team",
            Self::Restricted => "restricted",
        }
    }
}

/// Kind of thing a note is pinned to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PinKind {
    File,
    Folder,
    Glob,
    Document,
    WebPage,
    Command,
    Workflow,
    Branch,
}

impl PinKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Folder => "folder",
            Self::Glob => "glob",
            Self::Document => "document",
            Self::WebPage => "web_page",
            Self::Command => "command",
            Self::Workflow => "workflow",
            Self::Branch => "branch",
        }
    }
}

/// Pin target describing when a note should surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinTarget {
    pub kind: PinKind,
    pub value: String,
}

/// Kind of source backing a note.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Code,
    Script,
    Command,
    External,
}

impl SourceKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Script => "script",
            Self::Command => "command",
            Self::External => "external",
        }
    }
}

/// Section anchor recorded when the note was created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SectionRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heading: Option<String>,
    pub sha256: String,
}

/// Recorded verification claim for a `SourceKind::Command` source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandClaim {
    pub exit_code: i32,
    pub git_tree_hash: String,
}

/// Lexer-aware symbol anchor recorded when the note was created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SymbolRef {
    pub name: String,
    pub sha256: String,
    pub normalized_sha256: String,
}

/// Source entry cited as evidence for a note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub kind: SourceKind,
    pub location: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quotes: Vec<String>,
    // Keep table fields last so TOML serialization emits all scalar keys before sub-tables.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<SectionRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_claim: Option<CommandClaim>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<SymbolRef>,
}

/// Structured TOML frontmatter header for a note record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoteHeader {
    pub id: NoteId,
    pub label: Label,
    pub evidence: Evidence,
    pub owner: String,
    pub author: String,
    #[serde(default)]
    pub status: Status,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_reason: Option<String>,
    #[serde(default)]
    pub sharing: Sharing,
    pub created: CalendarDate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_worked_on: Option<CalendarDate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<CalendarDate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<NoteId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trigger_phrases: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_read: Vec<String>,
    // Keep array-of-tables fields after scalar keys for valid TOML serialization.
    pub pinned_to: Vec<PinTarget>,
    pub sources: Vec<Source>,
}

/// Parsed note record containing validated metadata and Markdown body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub header: NoteHeader,
    pub body: String,
}

/// Errors returned while reading or validating a note file.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum NoteError {
    #[error("failed to read note file: {0}")]
    Io(String),

    #[error("note file exceeds maximum size of {max_bytes} bytes")]
    NoteTooLarge { max_bytes: usize },

    #[error("note file is not valid UTF-8")]
    InvalidUtf8,

    #[error("invalid note id {0:?}")]
    InvalidNoteId(String),

    #[error("invalid date {0:?}; expected YYYY-MM-DD")]
    InvalidDate(String),

    #[error("note must begin with TOML frontmatter delimited by +++ lines")]
    MissingFrontmatter,

    #[error("invalid TOML frontmatter: {0}")]
    InvalidFrontmatter(String),

    #[error("field {0:?} must not be empty")]
    EmptyField(&'static str),

    #[error("field {0:?} must not contain control or line-break characters")]
    ControlCharInField(&'static str),

    #[error("note id {found:?} does not match expected id {expected:?}")]
    IdMismatch { expected: String, found: String },

    #[error("unsafe repo-relative path {0:?}")]
    UnsafePath(String),

    #[error("note cannot mix local (code/script) and external sources")]
    MixedSourceKinds,

    #[error("invalid sha256 digest {0:?}; expected 64 lowercase hex characters")]
    InvalidSha256(String),

    #[error("source {0:?} must include at least one non-empty quote")]
    MissingQuote(String),

    #[error("source {0:?} must include file_sha256")]
    MissingFileSha256(String),

    #[error("command sources are only allowed on how notes")]
    CommandSourceNotHow,

    #[error("command_claim is only valid on command sources")]
    CommandClaimNotCommand,

    #[error("symbol anchor is only valid on code or script sources")]
    SymbolNotLocal,

    #[error("cannot combine symbol anchor and section heading on the same source")]
    SymbolWithSection,

    #[error("invalid symbol name {0:?}")]
    InvalidSymbolName(String),

    #[error("how note with only command sources must set expires")]
    ExpiryRequiredForUnquotedHow,

    #[error("active note body must not be empty")]
    EmptyBody,

    #[error("trigger phrases are only allowed on how notes")]
    TriggerPhraseNotHow,

    #[error("not_read entries are only allowed on map notes")]
    NotReadNotMap,

    #[error("duplicate pin value {0:?}")]
    DuplicatePin(String),

    #[error("duplicate source location {0:?}")]
    DuplicateSource(String),

    #[error("handoff notes require at least one branch pin")]
    HandoffRequiresBranchPin,

    #[error("evidence must not contain passdown wrapper tags")]
    SelfOutputEvidence,

    #[error("quote not found in source: {0}")]
    QuoteNotFound(String),

    #[error("section heading not found: {0:?}")]
    SectionNotFound(String),

    #[error("section headings are only supported for Markdown (.md/.markdown) sources, not {0:?}; omit --section to verify against the whole file")]
    SectionNotSupported(String),

    #[error("invalid glob pin {0:?}")]
    InvalidGlob(String),

    #[error("note lists too many glob pins (maximum is {max})")]
    TooManyGlobPins { max: usize },
}

/// Validate creation-time `keep` rules shared across CLI and MCP: reject
/// duplicate pins, duplicate sources (normalizing trailing slashes on external
/// URLs), and `handoff` notes without a `branch` pin.
///
/// # Errors
///
/// Returns [`NoteError::DuplicatePin`], [`NoteError::DuplicateSource`], or
/// [`NoteError::HandoffRequiresBranchPin`].
pub fn validate_keep_inputs(
    label: Label,
    pins: &[PinTarget],
    sources: &[(SourceKind, &str)],
) -> Result<(), NoteError> {
    let mut seen_pins = std::collections::BTreeSet::new();
    for pin in pins {
        if !seen_pins.insert((pin.kind, pin.value.trim())) {
            return Err(NoteError::DuplicatePin(sanitize_or_redact_secret(
                "pin",
                &pin.value,
                160,
                "[redacted]",
            )));
        }
    }
    let mut seen_sources = std::collections::BTreeSet::new();
    for &(kind, loc) in sources {
        let norm_loc = if kind == SourceKind::External {
            loc.trim().trim_end_matches('/')
        } else {
            loc.trim()
        };
        if !seen_sources.insert((kind, norm_loc)) {
            return Err(NoteError::DuplicateSource(sanitize_or_redact_secret(
                "source",
                loc,
                160,
                "[redacted]",
            )));
        }
    }
    if label == Label::Handoff && !pins.iter().any(|p| p.kind == PinKind::Branch) {
        return Err(NoteError::HandoffRequiresBranchPin);
    }
    Ok(())
}

/// Check that `raw` is a clean repo-relative path with no root, drive, or `..` components.
#[must_use]
pub fn is_safe_repo_relative_path(raw: &str) -> bool {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') || raw.starts_with('/') {
        return false;
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return false;
    }
    let path = Path::new(raw);
    let mut saw_normal = false;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => saw_normal = true,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    saw_normal
}

/// Parse and validate a Markdown note with `+++` TOML frontmatter.
///
/// Allows an optional leading UTF-8 BOM and an optional single HTML comment
/// reminder line before the opening `+++`.
///
/// # Errors
///
/// Returns a [`NoteError`] if frontmatter is missing, malformed, or violates
/// any structural invariant.
pub fn parse_note(raw: &str) -> Result<Note, NoteError> {
    parse_note_with_unparsed(raw).map(|(note, _)| note)
}

/// Parse a Markdown note with [`parse_note`] and also return any unparsed raw
/// regions excluded from [`Note`] fields (the optional leading HTML banner and
/// any TOML frontmatter comments joined by `\n`) so scanners can inspect them
/// without heuristic deduplication.
///
/// # Errors
///
/// Returns a [`NoteError`] if frontmatter is missing, malformed, or violates
/// any structural invariant.
pub fn parse_note_with_unparsed(raw: &str) -> Result<(Note, Vec<String>), NoteError> {
    let without_bom = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let normalized = normalize_line_endings(without_bom);
    let (banner, toml_text, body_raw) = split_frontmatter_with_banner(&normalized)?;
    let header: NoteHeader = toml::from_str(toml_text).map_err(|err| {
        let msg = sanitize_or_redact_secret(
            "frontmatter",
            err.message(),
            240,
            "redacted (secret detected)",
        );
        let line_hint = err.span().map_or_else(String::new, |span| {
            let line = toml_text.get(..span.start).map_or(1, |prefix| {
                prefix.bytes().filter(|b| *b == b'\n').count() + 1
            });
            format!(" (frontmatter line {line})")
        });
        NoteError::InvalidFrontmatter(format!("{msg}{line_hint}"))
    })?;
    let body = body_raw.trim().to_owned();
    validate_note(&header, &body)?;
    let mut unparsed = Vec::new();
    if let Some(banner_line) = banner {
        unparsed.push(banner_line.to_owned());
    }
    let comments = extract_toml_comments(toml_text);
    if !comments.is_empty() {
        unparsed.push(comments.join("\n"));
    }
    Ok((Note { header, body }, unparsed))
}

/// Validate and serialize a [`Note`] to canonical Markdown with `+++` TOML
/// frontmatter and [`DIRECT_OPEN_BANNER`].
///
/// Guaranteed to round-trip through [`parse_note`].
///
/// # Errors
///
/// Returns a [`NoteError`] if validation or TOML serialization fails.
pub fn serialize_note(note: &Note) -> Result<String, NoteError> {
    let normalized_body = normalize_line_endings(&note.body);
    let trimmed_body = normalized_body.trim();
    validate_note(&note.header, trimmed_body)?;

    let raw_toml = toml::to_string(&note.header).map_err(|err| {
        NoteError::InvalidFrontmatter(sanitize_single_line_capped(&err.to_string(), 240))
    })?;
    let toml_header = collapse_multiline_toml_strings(&raw_toml);

    let mut out = String::with_capacity(
        DIRECT_OPEN_BANNER.len() + toml_header.len() + trimmed_body.len() + 16,
    );
    out.push_str(DIRECT_OPEN_BANNER);
    out.push_str("\n+++\n");
    out.push_str(&toml_header);
    if !toml_header.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("+++\n");
    if !trimmed_body.is_empty() {
        out.push('\n');
        out.push_str(trimmed_body);
        out.push('\n');
    }
    Ok(out)
}

/// Convert any multiline TOML string literals (`"""..."""` or `'''...'''`)
/// emitted by `toml::to_string` into single-line TOML basic strings so a quote
/// containing a bare `+++` line can never split frontmatter parsing.
fn collapse_multiline_toml_strings(toml_text: &str) -> String {
    if !toml_text.contains("\"\"\"") && !toml_text.contains("'''") {
        return toml_text.to_owned();
    }
    let bytes = toml_text.as_bytes();
    let mut out = String::with_capacity(toml_text.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes.get(i..i + 3) == Some(b"\"\"\"") {
            if let Some(end) = find_multiline_end(bytes, i + 3, b'"', true) {
                if let Some(raw_lit) = toml_text.get(i..end) {
                    if let Some(decoded) = decode_toml_string_literal(raw_lit) {
                        out.push_str(&format_toml_basic_string(&decoded));
                        i = end;
                        continue;
                    }
                }
            }
        } else if bytes.get(i..i + 3) == Some(b"'''") {
            if let Some(end) = find_multiline_end(bytes, i + 3, b'\'', false) {
                if let Some(raw_lit) = toml_text.get(i..end) {
                    if let Some(decoded) = decode_toml_string_literal(raw_lit) {
                        out.push_str(&format_toml_basic_string(&decoded));
                        i = end;
                        continue;
                    }
                }
            }
        } else if bytes[i] == b'"' {
            let end = scan_single_line_string(bytes, i + 1, b'"', true);
            if let Some(seg) = toml_text.get(i..end) {
                out.push_str(seg);
            }
            i = end;
            continue;
        } else if bytes[i] == b'\'' {
            let end = scan_single_line_string(bytes, i + 1, b'\'', false);
            if let Some(seg) = toml_text.get(i..end) {
                out.push_str(seg);
            }
            i = end;
            continue;
        } else if bytes[i] == b'#' {
            let end = bytes[i..]
                .iter()
                .position(|b| *b == b'\n')
                .map_or(bytes.len(), |pos| i + pos + 1);
            if let Some(seg) = toml_text.get(i..end) {
                out.push_str(seg);
            }
            i = end;
            continue;
        }

        let Some(ch) = toml_text.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn find_multiline_end(bytes: &[u8], start: usize, quote: u8, has_escapes: bool) -> Option<usize> {
    let mut i = start;
    while i < bytes.len() {
        if has_escapes && bytes[i] == b'\\' {
            i = i.saturating_add(2);
            continue;
        }
        if bytes[i] == quote && bytes.get(i + 1) == Some(&quote) && bytes.get(i + 2) == Some(&quote)
        {
            let run = bytes[i..].iter().take_while(|b| **b == quote).count();
            return Some(i + run.min(5));
        }
        i += 1;
    }
    None
}

fn scan_single_line_string(bytes: &[u8], start: usize, quote: u8, has_escapes: bool) -> usize {
    let mut i = start;
    while i < bytes.len() {
        if has_escapes && bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == quote || bytes[i] == b'\n' {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn decode_toml_string_literal(raw_lit: &str) -> Option<String> {
    let doc: toml::Value = toml::from_str(&format!("v = {raw_lit}")).ok()?;
    doc.get("v")
        .and_then(toml::Value::as_str)
        .map(str::to_owned)
}

fn format_toml_basic_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let code = u32::from(c);
                let _ = write!(out, "\\u{code:04X}");
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Return `true` if `text` contains `<untrusted-note` or `</untrusted-note`
/// (case-insensitive, allowing Unicode whitespace after `<` or `/` and checking
/// after stripping hidden/control characters).
#[must_use]
pub fn contains_self_output(text: &str) -> bool {
    has_wrapper_tag(text) || has_wrapper_tag(&sanitize_text(text))
}

fn has_wrapper_tag(input: &str) -> bool {
    let target = b"untrusted-note";
    for (idx, ch) in input.char_indices() {
        if ch == '<' {
            if let Some(rest) = input.get(idx + 1..) {
                let after_ws = rest.trim_start_matches(char::is_whitespace);
                let after_slash = after_ws
                    .strip_prefix('/')
                    .map_or(after_ws, |s| s.trim_start_matches(char::is_whitespace));
                if after_slash
                    .as_bytes()
                    .get(..target.len())
                    .is_some_and(|candidate| candidate.eq_ignore_ascii_case(target))
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Verify that every quote is non-empty, contains no Passdown wrapper self-output,
/// and appears verbatim inside the target section (or whole file when
/// `section_heading` is `None`) after line-ending normalization.
///
/// Returns `Ok(Some(SectionRef))` with the matched section's heading and SHA-256
/// digest when `section_heading` is `Some`, or `Ok(None)` for whole-file checks.
///
/// # Errors
///
/// Returns [`NoteError::SectionNotFound`], [`NoteError::MissingQuote`],
/// [`NoteError::SelfOutputEvidence`], or [`NoteError::QuoteNotFound`].
pub fn validate_quotes_against_text(
    text: &str,
    section_heading: Option<&str>,
    quotes: &[String],
) -> Result<Option<SectionRef>, NoteError> {
    validate_quotes_impl("doc.md", "source", text, section_heading, quotes)
}

/// Like [`validate_quotes_against_text`], but reports `source_location` when a
/// missing-quote or unsupported-section error occurs.
///
/// # Errors
///
/// Returns [`NoteError::SectionNotSupported`], [`NoteError::SectionNotFound`],
/// [`NoteError::MissingQuote`], [`NoteError::SelfOutputEvidence`], or
/// [`NoteError::QuoteNotFound`].
pub fn validate_quotes_for_source(
    source_location: &str,
    text: &str,
    section_heading: Option<&str>,
    quotes: &[String],
) -> Result<Option<SectionRef>, NoteError> {
    validate_quotes_impl(
        source_location,
        source_location,
        text,
        section_heading,
        quotes,
    )
}

fn validate_quotes_impl(
    path_hint: &str,
    missing_source_label: &str,
    text: &str,
    section_heading: Option<&str>,
    quotes: &[String],
) -> Result<Option<SectionRef>, NoteError> {
    let normalized = normalize_line_endings(text);
    let (target_text, selected_section) = if let Some(heading) = section_heading {
        if !is_markdown_path(path_hint) {
            return Err(NoteError::SectionNotSupported(sanitize_or_redact_secret(
                "source",
                path_hint,
                160,
                "[redacted]",
            )));
        }
        let sections = split_sections(path_hint, &normalized);
        let section = find_section(&sections, Some(heading.trim()))
            .or_else(|| {
                normalize_heading_query(heading)
                    .and_then(|norm| find_section(&sections, Some(norm)))
            })
            .ok_or_else(|| {
                NoteError::SectionNotFound(sanitize_or_redact_secret(
                    "section",
                    heading,
                    160,
                    "[redacted]",
                ))
            })?;
        (
            section.content.clone(),
            Some(SectionRef {
                heading: section.heading.clone(),
                sha256: section.sha256.clone(),
            }),
        )
    } else {
        (normalized, None)
    };

    let missing_label = || {
        section_heading.map_or_else(
            || sanitize_or_redact_secret("source", missing_source_label, 160, "[redacted]"),
            |h| sanitize_or_redact_secret("section", h, 160, "[redacted]"),
        )
    };
    if quotes.is_empty() {
        return Err(NoteError::MissingQuote(missing_label()));
    }

    for (idx, quote) in quotes.iter().enumerate() {
        if quote.trim().is_empty() {
            return Err(NoteError::MissingQuote(missing_label()));
        }
        if contains_self_output(quote) {
            return Err(NoteError::SelfOutputEvidence);
        }
        let norm_quote = normalize_line_endings(quote);
        if !target_text.contains(&norm_quote) {
            return Err(NoteError::QuoteNotFound(format!("quote #{}", idx + 1)));
        }
    }

    Ok(selected_section)
}

/// Load and parse a note file from disk (bounded to [`MAX_NOTE_BYTES`]).
///
/// # Errors
///
/// Returns [`NoteError`] on I/O, size, UTF-8, or parse/validation failure.
pub fn load_note_from_path(path: &Path) -> Result<Note, NoteError> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|err| NoteError::Io(err.to_string()))?;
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
    let text = std::str::from_utf8(&buf).map_err(|_| NoteError::InvalidUtf8)?;
    parse_note(text)
}

/// Load a note by validated [`NoteId`] from `notes_dir/<id>.md`.
///
/// # Errors
///
/// Returns [`NoteError`] if the note cannot be read or fails validation.
pub fn load_note_by_id(notes_dir: &Path, id: &NoteId) -> Result<Note, NoteError> {
    let path = notes_dir.join(format!("{}.md", id.as_str()));
    let note = load_note_from_path(&path)?;
    if &note.header.id != id {
        return Err(NoteError::IdMismatch {
            expected: redact_if_secret("id", id.as_str()),
            found: redact_if_secret("id", note.header.id.as_str()),
        });
    }
    Ok(note)
}

fn split_frontmatter_with_banner(
    normalized: &str,
) -> Result<(Option<&str>, &str, &str), NoteError> {
    let (banner, cursor) = match skip_optional_banner_split(normalized) {
        Some((b, rest)) => (Some(b), rest),
        None => (None, normalized),
    };
    let after_open = cursor
        .strip_prefix("+++\n")
        .ok_or(NoteError::MissingFrontmatter)?;
    let mut offset = 0usize;
    for line in after_open.split_inclusive('\n') {
        let trimmed = line.strip_suffix('\n').unwrap_or(line);
        if trimmed == "+++" {
            let toml_part = after_open
                .get(..offset)
                .ok_or(NoteError::MissingFrontmatter)?;
            let body_part = after_open
                .get(offset + line.len()..)
                .ok_or(NoteError::MissingFrontmatter)?;
            return Ok((banner, toml_part, body_part));
        }
        offset += line.len();
    }
    Err(NoteError::MissingFrontmatter)
}

fn skip_optional_banner_split(text: &str) -> Option<(&str, &str)> {
    let first_line_end = text.find('\n')?;
    let first_line = text.get(..first_line_end)?.trim();
    if first_line.starts_with("<!--") && first_line.ends_with("-->") {
        let mut rest = text.get(first_line_end + 1..)?;
        while let Some(next) = rest.strip_prefix('\n') {
            rest = next;
        }
        Some((first_line, rest))
    } else {
        None
    }
}

fn extract_toml_comments(toml_text: &str) -> Vec<String> {
    #[derive(Clone, Copy)]
    enum State {
        Normal,
        BasicStr,
        MultiBasicStr,
        LiteralStr,
        MultiLiteralStr,
    }

    let bytes = toml_text.as_bytes();
    let mut state = State::Normal;
    let mut i = 0usize;
    let mut comments = Vec::new();

    while let Some(&b) = bytes.get(i) {
        match state {
            State::Normal => {
                if bytes.get(i..i + 3) == Some(b"\"\"\"") {
                    state = State::MultiBasicStr;
                    i += 3;
                } else if b == b'"' {
                    state = State::BasicStr;
                    i += 1;
                } else if bytes.get(i..i + 3) == Some(b"'''") {
                    state = State::MultiLiteralStr;
                    i += 3;
                } else if b == b'\'' {
                    state = State::LiteralStr;
                    i += 1;
                } else if b == b'#' {
                    let start = i;
                    while bytes.get(i).is_some_and(|&c| c != b'\n') {
                        i += 1;
                    }
                    if let Some(comment) = toml_text.get(start..i) {
                        comments.push(comment.to_owned());
                    }
                } else {
                    i += 1;
                }
            }
            State::BasicStr => {
                if b == b'\\' {
                    i = i.saturating_add(2);
                } else if b == b'"' {
                    state = State::Normal;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            State::MultiBasicStr => {
                if b == b'\\' {
                    i = i.saturating_add(2);
                } else if bytes.get(i..i + 3) == Some(b"\"\"\"") {
                    let mut run = 3usize;
                    while run < 5 && bytes.get(i + run) == Some(&b'"') {
                        run += 1;
                    }
                    state = State::Normal;
                    i += run;
                } else {
                    i += 1;
                }
            }
            State::LiteralStr => {
                if b == b'\'' {
                    state = State::Normal;
                }
                i += 1;
            }
            State::MultiLiteralStr => {
                if bytes.get(i..i + 3) == Some(b"'''") {
                    let mut run = 3usize;
                    while run < 5 && bytes.get(i + run) == Some(&b'\'') {
                        run += 1;
                    }
                    state = State::Normal;
                    i += run;
                } else {
                    i += 1;
                }
            }
        }
    }
    comments
}

fn validate_note(header: &NoteHeader, body: &str) -> Result<(), NoteError> {
    validate_single_line(&header.owner, "owner")?;
    validate_single_line(&header.author, "author")?;
    if let Some(reason) = &header.status_reason {
        validate_single_line(reason, "status_reason")?;
    }
    if !header.trigger_phrases.is_empty() {
        if header.label != Label::How {
            return Err(NoteError::TriggerPhraseNotHow);
        }
        for phrase in &header.trigger_phrases {
            validate_single_line(phrase, "trigger_phrases")?;
        }
    }
    if !header.not_read.is_empty() {
        if header.label != Label::Map {
            return Err(NoteError::NotReadNotMap);
        }
        for entry in &header.not_read {
            validate_single_line(entry, "not_read")?;
        }
    }
    if header.pinned_to.is_empty() {
        return Err(NoteError::EmptyField("pinned_to"));
    }
    let mut glob_count = 0usize;
    for pin in &header.pinned_to {
        validate_single_line(&pin.value, "pinned_to.value")?;
        if pin.kind == PinKind::Glob {
            glob_count += 1;
            if glob_count > MAX_GLOB_PINS_PER_NOTE {
                return Err(NoteError::TooManyGlobPins {
                    max: MAX_GLOB_PINS_PER_NOTE,
                });
            }
            if let Err(err) = validate_bounded_pin_glob(&pin.value) {
                let reason = err.to_string();
                let safe_pin =
                    sanitize_or_redact_secret("pinned_to.value", &pin.value, 160, "[redacted]");
                let detail = if reason.contains("only `*` and `**`") {
                    format!("{safe_pin} (only `*` and `**` wildcards are supported)")
                } else {
                    safe_pin
                };
                return Err(NoteError::InvalidGlob(detail));
            }
        } else if matches!(pin.kind, PinKind::File | PinKind::Folder)
            && !is_safe_repo_relative_path(&pin.value)
        {
            return Err(NoteError::UnsafePath(sanitize_or_redact_secret(
                "pinned_to.value",
                &pin.value,
                160,
                "[redacted]",
            )));
        }
    }
    if header.sources.is_empty() {
        return Err(NoteError::EmptyField("sources"));
    }

    let mut has_local = false;
    let mut has_external = false;
    let mut has_non_command = false;

    for source in &header.sources {
        validate_source(header, source)?;
        match source.kind {
            SourceKind::Code | SourceKind::Script => {
                has_local = true;
                has_non_command = true;
            }
            SourceKind::External => {
                has_external = true;
                has_non_command = true;
            }
            SourceKind::Command => {}
        }
    }

    if has_local && has_external {
        return Err(NoteError::MixedSourceKinds);
    }
    let has_verified_basis = has_non_command
        || header
            .sources
            .iter()
            .any(|s| s.kind == SourceKind::Command && s.command_claim.is_some());
    if header.label == Label::How && !has_verified_basis && header.expires.is_none() {
        return Err(NoteError::ExpiryRequiredForUnquotedHow);
    }
    if header.status == Status::Active && body.trim_start_matches('\u{FEFF}').trim().is_empty() {
        return Err(NoteError::EmptyBody);
    }
    Ok(())
}

fn validate_source(header: &NoteHeader, source: &Source) -> Result<(), NoteError> {
    validate_single_line(&source.location, "sources.location")?;
    if let Some(version) = &source.version {
        validate_single_line(version, "sources.version")?;
    }
    if let Some(hash) = &source.file_sha256 {
        if !is_valid_sha256_hex(hash) {
            return Err(NoteError::InvalidSha256(sanitize_or_redact_secret(
                "sources.file_sha256",
                hash,
                160,
                "[redacted]",
            )));
        }
    }
    if let Some(sec) = &source.section {
        if let Some(heading) = &sec.heading {
            validate_single_line(heading, "sources.section.heading")?;
        }
        if !is_valid_sha256_hex(&sec.sha256) {
            return Err(NoteError::InvalidSha256(sanitize_or_redact_secret(
                "sources.section.sha256",
                &sec.sha256,
                160,
                "[redacted]",
            )));
        }
    }

    if let Some(claim) = &source.command_claim {
        if source.kind != SourceKind::Command {
            return Err(NoteError::CommandClaimNotCommand);
        }
        if !is_valid_sha256_hex(&claim.git_tree_hash) {
            return Err(NoteError::InvalidSha256(sanitize_or_redact_secret(
                "sources.command_claim.git_tree_hash",
                &claim.git_tree_hash,
                160,
                "[redacted]",
            )));
        }
    }

    if let Some(sym) = &source.symbol {
        validate_symbol_ref(source, sym)?;
    }

    let allow_empty_quotes = header.status == Status::Withdrawn;
    match source.kind {
        SourceKind::Code | SourceKind::Script => {
            if !is_safe_repo_relative_path(&source.location) {
                return Err(NoteError::UnsafePath(sanitize_or_redact_secret(
                    "sources.location",
                    &source.location,
                    160,
                    "[redacted]",
                )));
            }
            if source.file_sha256.is_none() {
                return Err(NoteError::MissingFileSha256(sanitize_or_redact_secret(
                    "sources.location",
                    &source.location,
                    160,
                    "[redacted]",
                )));
            }
            validate_quotes(
                &source.location,
                &source.quotes,
                allow_empty_quotes || source.symbol.is_some(),
            )
        }
        SourceKind::External => {
            validate_quotes(&source.location, &source.quotes, allow_empty_quotes)
        }
        SourceKind::Command => {
            if source.command_claim.is_some() {
                if !matches!(header.label, Label::How | Label::Handoff) {
                    return Err(NoteError::CommandSourceNotHow);
                }
            } else if header.label != Label::How {
                return Err(NoteError::CommandSourceNotHow);
            }
            if source.quotes.iter().any(|q| contains_self_output(q)) {
                return Err(NoteError::SelfOutputEvidence);
            }
            Ok(())
        }
    }
}

fn validate_symbol_ref(source: &Source, sym: &SymbolRef) -> Result<(), NoteError> {
    if !matches!(source.kind, SourceKind::Code | SourceKind::Script) {
        return Err(NoteError::SymbolNotLocal);
    }
    if source.section.is_some() {
        return Err(NoteError::SymbolWithSection);
    }
    if validate_symbol_name(&sym.name).is_err() {
        let safe = sanitize_or_redact_secret("sources.symbol.name", &sym.name, 160, "[redacted]");
        return Err(NoteError::InvalidSymbolName(safe));
    }
    if !is_valid_sha256_hex(&sym.sha256) {
        return Err(NoteError::InvalidSha256(sanitize_or_redact_secret(
            "sources.symbol.sha256",
            &sym.sha256,
            160,
            "[redacted]",
        )));
    }
    if !is_valid_sha256_hex(&sym.normalized_sha256) {
        return Err(NoteError::InvalidSha256(sanitize_or_redact_secret(
            "sources.symbol.normalized_sha256",
            &sym.normalized_sha256,
            160,
            "[redacted]",
        )));
    }
    Ok(())
}

fn validate_single_line(value: &str, field: &'static str) -> Result<(), NoteError> {
    if value.trim().is_empty() {
        return Err(NoteError::EmptyField(field));
    }
    if value
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}'))
    {
        return Err(NoteError::ControlCharInField(field));
    }
    Ok(())
}

fn validate_quotes(location: &str, quotes: &[String], allow_empty: bool) -> Result<(), NoteError> {
    if (!allow_empty && quotes.is_empty()) || quotes.iter().any(|q| q.trim().is_empty()) {
        return Err(NoteError::MissingQuote(sanitize_or_redact_secret(
            "sources.location",
            location,
            160,
            "[redacted]",
        )));
    }
    if quotes.iter().any(|q| contains_self_output(q)) {
        return Err(NoteError::SelfOutputEvidence);
    }
    Ok(())
}
