#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::hook_input::{parse_hook_json, read_bounded, HookInputError, DEFAULT_MAX_HOOK_BYTES};
use crate::note::{is_safe_repo_relative_path, NoteId};
use crate::sanitize::{
    push_unique, sanitize_single_line_capped, sanitize_text, starts_with_ascii_ci,
};
use crate::store::{
    normalize_rel_path, normalize_url, visit_note_match_hits, ExactMatchHit, ExactMatchQuery,
    MatchSource, ToolClass,
};

/// Maximum size of a tool result text loaded from a hook payload or step output file (16 MiB).
pub const MAX_HOOK_RESULT_BYTES: usize = 16 * 1024 * 1024;

/// Default per-hook execution timeout written by [`setup_hooks_in_file`] (10 seconds).
pub const DEFAULT_HOOK_TIMEOUT_SECS: u64 = 10;

/// Maximum per-hook execution timeout accepted by [`setup_hooks_in_file`] (10 minutes).
pub const MAX_HOOK_TIMEOUT_SECS: u64 = 600;

/// Maximum size of a step `output.txt` file echoed back as `overwriteResult`
/// when Antigravity omits inline `result` (16 KiB).
const AGY_MAX_INLINE_OVERWRITE_BYTES: usize = 16 * 1024;

/// Maximum settings file size accepted by [`setup_hooks_in_file`] (16 MiB).
const MAX_SETTINGS_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of distinct URLs extracted from a single hook event.
const MAX_EXTRACTED_URLS: usize = 256;

/// Maximum number of note IDs expanded inline in a Codex pointer notice.
const MAX_CODEX_INLINE_IDS: usize = 10;

/// Maximum symlink hops followed when resolving a dangling settings symlink.
const MAX_SYMLINK_HOPS: usize = 40;

/// Prefix emitted by Antigravity when a large tool result is saved to `output.txt`.
const AGY_LARGE_OUTPUT_PREFIX: &str = "The output was large and was saved to:";

/// Generic argument keys inspected for document URLs on MCP tool calls.
const MCP_URL_ARG_KEYS: &[&str] = &["uri", "url", "document_url", "page_url", "resource", "href"];

/// Generic JSON response keys inspected for external document versions.
const MCP_VERSION_KEYS: &[&str] = &["version", "revision", "etag", "updated_at"];

/// Maximum byte length accepted for an extracted external version string.
const MAX_EXTERNAL_VERSION_BYTES: usize = 256;

const CLAUDE_HOOK_EVENTS: &[&str] = &[
    "SessionStart",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
    "PostToolUseFailure",
    "PreCompact",
    "PostCompact",
];

const AGY_HOOK_EVENTS: &[&str] = &["SessionStart", "PreInvocation", "PreToolUse", "PostToolUse"];

const CODEX_HOOK_EVENTS: &[&str] = &[
    "SessionStart",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
];

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Supported coding-agent hook dialects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentKind {
    Claude,
    Agy,
    Codex,
}

impl AgentKind {
    /// Canonical lowercase identifier used in CLI flags and hook commands.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Agy => "agy",
            Self::Codex => "codex",
        }
    }

    /// Hook events registered by Passdown for this agent.
    #[must_use]
    pub fn hook_events(self) -> &'static [&'static str] {
        match self {
            Self::Claude => CLAUDE_HOOK_EVENTS,
            Self::Agy => AGY_HOOK_EVENTS,
            Self::Codex => CODEX_HOOK_EVENTS,
        }
    }
}

impl fmt::Display for AgentKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing an unrecognized [`AgentKind`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown agent {0:?}; expected claude, agy, or codex")]
pub struct ParseAgentError(pub String);

impl FromStr for AgentKind {
    type Err = ParseAgentError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Ok(Self::Claude),
            "agy" | "antigravity" => Ok(Self::Agy),
            "codex" => Ok(Self::Codex),
            _ => Err(ParseAgentError(crate::secrets::sanitize_or_redact_secret(
                "agent",
                s,
                80,
                "[redacted]",
            ))),
        }
    }
}

/// Detect whether a parsed hook JSON payload originated from Cursor.
///
/// Prevents Cursor running Claude-compatible hook schemas from being mistaken
/// for Claude Code.
#[must_use]
pub fn is_cursor_payload(obj: &Map<String, Value>) -> bool {
    let val = obj
        .get("cursor_version")
        .or_else(|| obj.get("cursorVersion"));
    match val {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.trim().is_empty(),
        Some(_) => true,
    }
}

/// Detect whether environment variables indicate a Cursor agent hook host.
///
/// Only checks `CURSOR_AGENT` rather than `CURSOR_TRACE_ID` or
/// `CURSOR_VERSION`, because Cursor's integrated terminal exports trace and
/// version variables to standalone Claude Code, Codex, and Antigravity
/// sessions running inside it.
#[must_use]
pub fn is_cursor_env<F>(lookup: F) -> bool
where
    F: Fn(&str) -> Option<String>,
{
    lookup("CURSOR_AGENT").is_some_and(|val| {
        let trimmed = val.trim();
        !trimmed.is_empty() && trimmed != "0" && !trimmed.eq_ignore_ascii_case("false")
    })
}

/// Normalized representation of an incoming hook event across all supported agents.
#[allow(clippy::struct_excessive_bools)] // Public normalized event flags match the hook contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedHookEvent {
    pub agent: AgentKind,
    pub event_name: String,
    pub cwd: Option<PathBuf>,
    pub project_hint_dir: Option<PathBuf>,
    pub session_id: String,
    pub has_session_id: bool,
    pub agent_key: String,
    pub is_helper: bool,
    pub is_reviewer: bool,
    pub is_compaction: bool,
    pub prompt_text: Option<String>,
    pub tool_name: Option<String>,
    pub tool_args: Map<String, Value>,
    pub fetch_url: Option<String>,
    pub tool_result_text: Option<String>,
    pub tool_result_version: Option<String>,
    pub overwrite_base_text: Option<String>,
    pub tool_error_text: Option<String>,
    pub changed_files: Vec<String>,
    pub is_unranged_local_read: bool,
    pub is_search_web: bool,
}

/// Parse and normalize an untrusted hook JSON payload for `agent`.
///
/// Falls back to `event_arg` when the payload omits `hook_event_name` /
/// `hookEventName`. Never spawns external commands or makes network requests.
///
/// # Errors
///
/// Returns [`HookInputError`] if `raw` exceeds `max_bytes`, is invalid UTF-8
/// or JSON, contains duplicate keys at any depth, or is not a JSON object.
pub fn parse_hook_event(
    agent: AgentKind,
    event_arg: &str,
    raw: &[u8],
    max_bytes: usize,
) -> Result<NormalizedHookEvent, HookInputError> {
    let obj = parse_hook_json(raw, max_bytes)?;

    let event_name = extract_event_name(agent, &obj, event_arg);
    let cwd = non_empty_str(&obj, "cwd").map(PathBuf::from);
    let project_hint_dir = extract_project_hint_dir(agent, &obj);
    let (session_id, has_session_id) = extract_session_id(agent, &obj);
    let agent_key = extract_agent_key(agent, &obj);
    let is_helper = detect_helper(agent, &obj);
    let is_reviewer = detect_reviewer(&obj);
    let is_compaction = detect_compaction(agent, &event_name, &obj);
    let prompt_text = extract_prompt_text(agent, &event_name, &obj);
    let (tool_name, tool_args) = extract_tool_call(agent, &obj);
    let fetch_url = extract_fetch_url(agent, tool_name.as_deref(), &tool_args);
    let tool_error_text = extract_tool_error(&obj);
    let (tool_result_text, overwrite_base_text, tool_result_version) =
        extract_tool_result_and_overwrite_base(agent, &event_name, tool_name.as_deref(), &obj);
    let changed_files = extract_changed_files(
        agent,
        &event_name,
        tool_name.as_deref(),
        &tool_args,
        &obj,
        tool_error_text.is_some(),
    );
    let is_unranged_local_read =
        detect_unranged_local_read(agent, tool_name.as_deref(), &tool_args);
    let is_search_web = detect_search_web(agent, tool_name.as_deref(), &tool_args);

    Ok(NormalizedHookEvent {
        agent,
        event_name,
        cwd,
        project_hint_dir,
        session_id,
        has_session_id,
        agent_key,
        is_helper,
        is_reviewer,
        is_compaction,
        prompt_text,
        tool_name,
        tool_args,
        fetch_url,
        tool_result_text,
        tool_result_version,
        overwrite_base_text,
        tool_error_text,
        changed_files,
        is_unranged_local_read,
        is_search_web,
    })
}

/// Targets extracted from a [`NormalizedHookEvent`] for note lookup and gating.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExtractedTargets {
    pub paths: Vec<String>,
    pub urls: Vec<String>,
    pub commands: Vec<String>,
    pub errors: Vec<String>,
    pub prompt_text: Option<String>,
    pub local_read_path: Option<String>,
    pub path_sources: BTreeMap<String, MatchSource>,
    pub url_sources: BTreeMap<String, MatchSource>,
    pub error_source: Option<MatchSource>,
}

fn is_listing_only_shell(commands: &[String], has_error: bool) -> bool {
    !has_error && !commands.is_empty() && commands.iter().all(|c| command_is_listing_only(c))
}

/// Classify a normalized hook event and its extracted targets into a closed
/// [`ToolClass`].
#[must_use]
pub fn classify_hook_tool(ev: &NormalizedHookEvent, targets: &ExtractedTargets) -> ToolClass {
    if ev.is_compaction
        || matches!(
            ev.event_name.as_str(),
            "SessionStart" | "UserPromptSubmit" | "PreInvocation" | "PostInvocation" | "Stop"
        )
    {
        return ToolClass::Prompt;
    }
    if ev.is_search_web {
        return ToolClass::WebSearch;
    }
    if mcp_effective_tool_and_args(ev.agent, ev.tool_name.as_deref(), &ev.tool_args).is_some() {
        return ToolClass::Mcp;
    }
    let tool = ev.tool_name.as_deref();
    if is_codex_apply_patch(ev.agent, tool)
        || matches!(
            tool,
            Some(
                "Edit"
                    | "Write"
                    | "MultiEdit"
                    | "NotebookEdit"
                    | "replace_file_content"
                    | "multi_replace_file_content"
                    | "write_to_file"
            )
        )
    {
        return ToolClass::FileEdit;
    }
    if matches!(tool, Some("Read" | "view_file" | "read_file")) || targets.local_read_path.is_some()
    {
        return ToolClass::FileRead;
    }
    if matches!(
        tool,
        Some("Grep" | "Glob" | "grep_search" | "find_by_name" | "list_dir")
    ) {
        return ToolClass::Search;
    }
    if matches!(tool, Some("WebFetch" | "read_url_content" | "webrun")) {
        return ToolClass::WebFetch;
    }
    if matches!(tool, Some("Bash" | "run_command")) {
        let has_error = ev.tool_error_text.is_some()
            || ev
                .tool_result_text
                .as_deref()
                .is_some_and(looks_like_failed_command_output);
        return if is_listing_only_shell(&targets.commands, has_error) {
            ToolClass::ShellListing
        } else {
            ToolClass::Shell
        };
    }
    ToolClass::Other
}

/// Classify which input channel caused `note` to match `query`, using the same
/// exact-matching semantics as [`crate::store::match_notes_exact_all`].
///
/// Returns `None` when no exact hit is found and `Some(MatchSource::Multiple)`
/// when more than one distinct source matched.
#[must_use]
pub fn classify_note_match_source(
    note: &crate::note::Note,
    targets: &ExtractedTargets,
    query: &ExactMatchQuery,
) -> Option<MatchSource> {
    let mut found: Option<MatchSource> = None;
    let _ = visit_note_match_hits(note, query, |hit| {
        let next = match hit {
            ExactMatchHit::Path(path) => targets
                .path_sources
                .get(path)
                .copied()
                .unwrap_or(MatchSource::ToolArgs),
            ExactMatchHit::Url(url) => targets
                .url_sources
                .get(url)
                .copied()
                .unwrap_or(MatchSource::ToolArgs),
            ExactMatchHit::PromptPath => MatchSource::PromptPath,
            ExactMatchHit::PromptText => MatchSource::PromptText,
            ExactMatchHit::ShellCommand => MatchSource::ShellCommand,
            ExactMatchHit::Error => match targets.error_source {
                Some(src) => src,
                None => return false,
            },
            ExactMatchHit::BranchHandoff => MatchSource::BranchHandoff,
        };
        match found {
            None => found = Some(next),
            Some(existing) if existing != next => {
                found = Some(MatchSource::Multiple);
                return true;
            }
            Some(_) => {}
        }
        false
    });
    found
}

/// Extract normalized repo-relative paths, URLs, commands, errors, prompt text,
/// and unranged local-read target from `ev`.
#[must_use]
pub fn extract_targets(ev: &NormalizedHookEvent, repo_root: Option<&Path>) -> ExtractedTargets {
    let canon_root = repo_root.and_then(|root| fs::canonicalize(root).ok());
    let cleaned_root = repo_root.and_then(clean_root_path);
    let rel_base = resolve_relative_base(
        ev.cwd.as_deref(),
        cleaned_root.as_deref(),
        canon_root.as_deref(),
    );
    let path_ctx = PathContext {
        rel_base: rel_base.as_deref(),
        cleaned_root: cleaned_root.as_deref(),
        canon_root: canon_root.as_deref(),
    };

    let mut targets = ExtractedTargets {
        prompt_text: ev.prompt_text.clone(),
        ..ExtractedTargets::default()
    };
    let is_codex_apply_patch = is_codex_apply_patch(ev.agent, ev.tool_name.as_deref());

    // 1-2. Direct file/folder path arguments and changed files from edits/diffs.
    extract_explicit_and_changed_paths(ev, path_ctx, is_codex_apply_patch, &mut targets);

    // 3. Unranged local read path (strictly inside repo_root, never web/MCP/shell).
    if ev.is_unranged_local_read {
        let read_arg_key = match ev.agent {
            AgentKind::Agy => "Path",
            AgentKind::Claude | AgentKind::Codex => "file_path",
        };
        if let Some(raw_path) = non_empty_str(&ev.tool_args, read_arg_key) {
            if let PathResolution::InsideRepo(rel) = normalize_path(raw_path, path_ctx) {
                targets.local_read_path = Some(rel);
            }
        }
    }

    // 4. Shell commands and shell-referenced relative/repo paths.
    // Codex apply_patch stores patch text under "command", not a shell command.
    let is_shell_tool = matches!(ev.tool_name.as_deref(), Some("Bash" | "run_command"));
    let result_source = if is_shell_tool {
        MatchSource::ShellOutput
    } else {
        MatchSource::ToolOutput
    };
    let ran_passdown_cli = if is_codex_apply_patch {
        false
    } else {
        extract_shell_targets(ev, path_ctx, is_shell_tool, &mut targets)
    };

    // 5. URLs from tool args, MCP args, prompt, tool result, and shell commands.
    extract_event_urls(
        ev,
        &targets.commands,
        ran_passdown_cli,
        result_source,
        &mut targets.urls,
        &mut targets.url_sources,
    );

    // 6. Error and failed command text (skip Passdown CLI output and strip wrapper blocks).
    if !ran_passdown_cli {
        extract_event_errors(ev, is_shell_tool, &mut targets.errors);
    }
    if !targets.errors.is_empty() {
        targets.error_source = Some(result_source);
    }

    // 7. Existing repo-relative paths (or new files under existing repo dirs)
    // mentioned in user prompts so glob and folder pins match on UserPromptSubmit.
    if let Some(prompt) = &ev.prompt_text {
        extract_prompt_paths(
            prompt,
            path_ctx,
            &mut targets.paths,
            &mut targets.path_sources,
        );
    }

    targets
}

fn extract_explicit_and_changed_paths(
    ev: &NormalizedHookEvent,
    path_ctx: PathContext<'_>,
    is_codex_apply_patch: bool,
    targets: &mut ExtractedTargets,
) {
    for key in [
        "file_path",
        "Path",
        "path",
        "TargetFile",
        "DirectoryPath",
        "SearchPath",
    ] {
        if let Some(raw_path) = non_empty_str(&ev.tool_args, key) {
            record_explicit_path(
                raw_path,
                path_ctx,
                MatchSource::ToolArgs,
                &mut targets.paths,
                &mut targets.path_sources,
            );
        }
    }
    for raw_path in &ev.changed_files {
        record_explicit_path(
            raw_path,
            path_ctx,
            MatchSource::ChangedFiles,
            &mut targets.paths,
            &mut targets.path_sources,
        );
    }
    if is_codex_apply_patch {
        if let Some(patch) = apply_patch_text(&ev.tool_args) {
            for raw_path in extract_apply_patch_paths(patch) {
                record_explicit_path(
                    &raw_path,
                    path_ctx,
                    MatchSource::ChangedFiles,
                    &mut targets.paths,
                    &mut targets.path_sources,
                );
            }
        }
    }
}

fn extract_shell_targets(
    ev: &NormalizedHookEvent,
    path_ctx: PathContext<'_>,
    is_shell_tool: bool,
    targets: &mut ExtractedTargets,
) -> bool {
    let mut scoped_shell_base = None;
    let shell_path_ctx = scoped_shell_path_context(ev, path_ctx, &mut scoped_shell_base);
    let mut ran_passdown_cli = false;
    for key in ["command", "CommandLine"] {
        if let Some(cmd) = non_empty_str(&ev.tool_args, key) {
            push_unique(&mut targets.commands, cmd.to_owned());
            if command_invokes_passdown_cli(cmd) {
                ran_passdown_cli = true;
            }
        }
    }
    for cmd in &targets.commands {
        extract_shell_paths(
            cmd,
            shell_path_ctx,
            &mut targets.paths,
            &mut targets.path_sources,
        );
    }

    // 4a. Conservative single-file whole-file shell reads (cat/nl/bat/batcat/more/less).
    if targets.local_read_path.is_none() && is_shell_tool && !ran_passdown_cli {
        if let [cmd] = targets.commands.as_slice() {
            targets.local_read_path = detect_shell_whole_file_read(cmd, shell_path_ctx);
        }
    }

    // 4b. Moment 2: extract safe existing repo-relative paths from shell search
    // and content output, keeping failing output and skipping pure listing
    // commands and Passdown's own CLI output.
    if ev.event_name == "PostToolUse" && is_shell_tool && !ran_passdown_cli {
        if let Some(res) = &ev.tool_result_text {
            let has_result_error =
                ev.tool_error_text.is_some() || looks_like_failed_command_output(res);
            if !is_listing_only_shell(&targets.commands, has_result_error) {
                extract_result_paths(
                    res,
                    shell_path_ctx,
                    &mut targets.paths,
                    &mut targets.path_sources,
                );
            }
        }
    }
    ran_passdown_cli
}

fn record_source(map: &mut BTreeMap<String, MatchSource>, key: &str, source: MatchSource) {
    if key.is_empty() {
        return;
    }
    match map.get_mut(key) {
        None => {
            map.insert(key.to_owned(), source);
        }
        Some(existing) if *existing != source => {
            *existing = MatchSource::Multiple;
        }
        Some(_) => {}
    }
}

fn push_path_with_source(
    paths: &mut Vec<String>,
    sources: &mut BTreeMap<String, MatchSource>,
    path: String,
    source: MatchSource,
) {
    record_source(sources, &normalize_rel_path(&path), source);
    push_unique(paths, path);
}

fn push_url_with_source(
    urls: &mut Vec<String>,
    sources: &mut BTreeMap<String, MatchSource>,
    url: String,
    source: MatchSource,
) {
    record_source(sources, normalize_url(&url), source);
    push_unique(urls, url);
}

fn extract_event_errors(ev: &NormalizedHookEvent, is_shell_tool: bool, out: &mut Vec<String>) {
    if let Some(err) = &ev.tool_error_text {
        let cleaned = strip_untrusted_note_blocks(err);
        if !cleaned.trim().is_empty() {
            push_unique(out, cleaned.into_owned());
        }
    }
    if let Some(res) = &ev.tool_result_text {
        let include_result_as_error = ev.event_name == "PostToolUseFailure"
            || (ev.event_name == "PostToolUse" && ev.tool_error_text.is_some())
            || (ev.event_name == "PostToolUse"
                && is_shell_tool
                && looks_like_failed_command_output(res));
        if include_result_as_error {
            let cleaned = strip_untrusted_note_blocks(res);
            if !cleaned.trim().is_empty() {
                push_unique(out, cleaned.into_owned());
            }
        }
    }
}

fn extract_event_urls(
    ev: &NormalizedHookEvent,
    commands: &[String],
    skip_result_urls: bool,
    result_source: MatchSource,
    out: &mut Vec<String>,
    sources: &mut BTreeMap<String, MatchSource>,
) {
    for key in ["url", "Url", "URL"] {
        if let Some(raw_url) = non_empty_str(&ev.tool_args, key) {
            extract_urls_from_text(raw_url, out, sources, MatchSource::ToolArgs);
        }
    }
    if let Some((_, mcp_args)) =
        mcp_effective_tool_and_args(ev.agent, ev.tool_name.as_deref(), &ev.tool_args)
    {
        for (key, value) in mcp_args.iter() {
            if is_mcp_url_arg_key(key) {
                if let Some(raw_url) = value.as_str() {
                    extract_urls_from_text(raw_url, out, sources, MatchSource::ToolArgs);
                }
            }
        }
    }
    if ev.agent == AgentKind::Codex && ev.tool_name.as_deref() == Some("webrun") {
        extract_codex_webrun_urls(&ev.tool_args, out, sources);
    }
    if let Some(query) = non_empty_str(&ev.tool_args, "query") {
        extract_urls_from_text(query, out, sources, MatchSource::ToolArgs);
    }
    if let Some(prompt) = &ev.prompt_text {
        extract_urls_from_text(prompt, out, sources, MatchSource::PromptText);
    }
    if !skip_result_urls {
        if let Some(result) = &ev.tool_result_text {
            let cleaned = strip_untrusted_note_blocks(result);
            extract_urls_from_text(&cleaned, out, sources, result_source);
        }
    }
    for cmd in commands {
        if !command_invokes_passdown_cli(cmd) {
            extract_urls_from_text(cmd, out, sources, MatchSource::ShellCommand);
        }
    }
}

/// Format a fail-open allow/no-op JSON response for `agent` and `event_name`.
#[must_use]
pub fn format_fail_open(agent: AgentKind, event_name: &str) -> String {
    match (agent, event_name) {
        (AgentKind::Agy, "PreToolUse") => r#"{"decision":"allow"}"#.to_owned(),
        (AgentKind::Agy, "Stop") => r#"{"decision":""}"#.to_owned(),
        _ => "{}".to_owned(),
    }
}

/// Format a single-turn hold/deny response showing a sanitized file map before
/// an unranged local read.
#[must_use]
pub fn format_hold_once(agent: AgentKind, map_text: &str) -> String {
    let clean = sanitize_text(map_text);
    match agent {
        AgentKind::Agy => json!({
            "decision": "deny",
            "reason": clean,
        })
        .to_string(),
        AgentKind::Claude | AgentKind::Codex => json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": clean,
            }
        })
        .to_string(),
    }
}

/// Format a fixed-sentence pointer response for Codex that never embeds raw note bodies.
#[must_use]
pub fn format_codex_pointer(
    event_name: &str,
    note_ids: &[NoteId],
    target_label: &str,
    blind_review: bool,
) -> String {
    format_codex_pointer_with_bin(event_name, note_ids, target_label, blind_review, "passdown")
}

/// Like [`format_codex_pointer`], using `bin_cmd` (already safely shell-quoted
/// when needed) so Codex can invoke Passdown even when it is not on `PATH`.
#[must_use]
pub fn format_codex_pointer_with_bin(
    event_name: &str,
    note_ids: &[NoteId],
    target_label: &str,
    blind_review: bool,
    bin_cmd: &str,
) -> String {
    format_codex_pointer_with_bin_and_data_dir(
        event_name,
        note_ids,
        target_label,
        blind_review,
        bin_cmd,
        None,
    )
}

/// Like [`format_codex_pointer_with_bin`], appending a shell-quoted
/// `--data-dir <dir>` argument after the note ID when `data_dir` is set so
/// Codex queries the same Passdown store even if `bin_cmd` falls back to
/// `"passdown"`.
#[must_use]
pub fn format_codex_pointer_with_bin_and_data_dir(
    event_name: &str,
    note_ids: &[NoteId],
    target_label: &str,
    blind_review: bool,
    bin_cmd: &str,
    data_dir: Option<&Path>,
) -> String {
    if note_ids.is_empty() {
        return format_fail_open(AgentKind::Codex, event_name);
    }

    let clean_target = sanitize_single_line_capped(target_label.trim(), 120);
    let label = if clean_target.is_empty() {
        "this target"
    } else {
        clean_target.as_str()
    };
    let sanitized_bin = sanitize_single_line_no_cap(bin_cmd.trim());
    let clean_bin = if sanitized_bin.is_empty() || sanitized_bin.len() > 260 {
        "passdown"
    } else {
        sanitized_bin.as_str()
    };
    let data_dir_suffix = data_dir
        .and_then(|dir| format_data_dir_arg(dir).ok())
        .map_or_else(String::new, |quoted| format!(" --data-dir {quoted}"));

    let commands: Vec<String> = note_ids
        .iter()
        .take(MAX_CODEX_INLINE_IDS)
        .map(|id| {
            if blind_review {
                format!(
                    "`{clean_bin} show {} --blind-review{data_dir_suffix}`",
                    id.as_str()
                )
            } else {
                format!("`{clean_bin} show {}{data_dir_suffix}`", id.as_str())
            }
        })
        .collect();
    let count = note_ids.len();
    let sentence = if count > MAX_CODEX_INLINE_IDS {
        format!(
            "Passdown has {count} note(s) for {label}. Run {} (and {} more) to verify and read.",
            commands.join(", "),
            count - MAX_CODEX_INLINE_IDS
        )
    } else {
        format!(
            "Passdown has {count} note(s) for {label}. Run {} to verify and read.",
            commands.join(", ")
        )
    };

    format_claude_like_context(event_name, &sentence)
}

/// Format a context-injection hook response for `agent` and `event_name`.
///
/// For [`AgentKind::Codex`], `formatted_notes` is never embedded directly; a
/// fixed-sentence placeholder instructing the agent to run `passdown show <id>`
/// is returned instead. For [`AgentKind::Agy`] `PreToolUse`, returns
/// `{"decision":"allow"}` because Antigravity drops `reason` on `allow`.
/// For [`AgentKind::Agy`] `PostToolUse`, returns `"{}"` whenever `orig_result`
/// is missing or empty so tool output is never replaced with notes alone.
#[must_use]
pub fn format_context_injection(
    agent: AgentKind,
    event_name: &str,
    formatted_notes: &str,
    orig_result: Option<&str>,
) -> String {
    if formatted_notes.trim().is_empty() {
        return format_fail_open(agent, event_name);
    }

    match agent {
        AgentKind::Claude => {
            let clean_notes = sanitize_text(formatted_notes);
            format_claude_like_context(event_name, &clean_notes)
        }
        AgentKind::Codex => {
            let fixed =
                "Passdown has relevant note(s). Run `passdown show <id>` to verify and read.";
            format_claude_like_context(event_name, fixed)
        }
        AgentKind::Agy => {
            let clean_notes = sanitize_text(formatted_notes);
            match event_name {
                "SessionStart" | "PreInvocation" => json!({
                    "injectSteps": [
                        {
                            "systemMessage": {
                                "systemMessage": clean_notes
                            }
                        }
                    ]
                })
                .to_string(),
                "PostToolUse" => match orig_result {
                    Some(orig) if !orig.is_empty() => {
                        let combined = format!("{orig}\n\n{clean_notes}");
                        json!({ "overwriteResult": combined }).to_string()
                    }
                    _ => format_fail_open(AgentKind::Agy, "PostToolUse"),
                },
                "PreToolUse" => format_fail_open(AgentKind::Agy, "PreToolUse"),
                other => format_fail_open(AgentKind::Agy, other),
            }
        }
    }
}

/// Outcome returned by [`setup_hooks_in_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupResult {
    pub changed: bool,
    pub settings_path: PathBuf,
    pub events_touched: usize,
    pub message: String,
}

/// Errors returned while reading, validating, or updating an agent settings file.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HookSetupError {
    #[error("settings file I/O error: {0}")]
    Io(String),

    #[error("settings file exceeds maximum size of {max_bytes} bytes")]
    SettingsTooLarge { max_bytes: usize },

    #[error("settings file is not valid UTF-8")]
    InvalidUtf8,

    #[error("settings file is not valid JSON: {0}")]
    InvalidJson(String),

    #[error("settings file root must be a JSON object")]
    NotAnObject,

    #[error("settings file has invalid hooks structure: {0}")]
    InvalidHooksField(String),

    #[error("hook timeout must be between 1 and {MAX_HOOK_TIMEOUT_SECS} seconds")]
    InvalidTimeout,

    #[error("invalid passdown binary path: {0}")]
    InvalidBinaryPath(String),

    #[error("invalid data directory path: {0}")]
    InvalidDataDir(String),
}

/// Idempotently install or uninstall Passdown hook entries in `settings_path`.
///
/// Preserves all unrelated top-level JSON keys and foreign hook entries.
/// Writes atomically (temporary file in the target directory + `sync_all` +
/// `rename`) only when changes are required, leaving the file byte-identical
/// on repeated installs or no-op uninstalls.
///
/// # Errors
///
/// Returns [`HookSetupError`] when inputs are invalid, the existing settings
/// file is malformed or has an unexpected `"hooks"` schema, or filesystem I/O
/// fails.
pub fn setup_hooks_in_file(
    agent: AgentKind,
    settings_path: &Path,
    binary_path: &Path,
    timeout_secs: u64,
    uninstall: bool,
) -> Result<SetupResult, HookSetupError> {
    setup_hooks_in_file_with_data_dir(
        agent,
        settings_path,
        binary_path,
        timeout_secs,
        uninstall,
        None,
    )
}

/// Like [`setup_hooks_in_file`], optionally pinning `--data-dir <quoted>` on
/// every installed hook command line.
///
/// # Errors
///
/// Returns [`HookSetupError`] when inputs (including `data_dir`) are invalid,
/// the existing settings file is malformed or has an unexpected `"hooks"`
/// schema, or filesystem I/O fails.
pub fn setup_hooks_in_file_with_data_dir(
    agent: AgentKind,
    settings_path: &Path,
    binary_path: &Path,
    timeout_secs: u64,
    uninstall: bool,
    data_dir: Option<&Path>,
) -> Result<SetupResult, HookSetupError> {
    let data_dir_arg = data_dir.map(format_data_dir_arg).transpose()?;
    if !uninstall {
        if timeout_secs == 0 || timeout_secs > MAX_HOOK_TIMEOUT_SECS {
            return Err(HookSetupError::InvalidTimeout);
        }
        validate_binary_path(binary_path)?;
    }

    let existing = load_existing_settings(settings_path)?;
    if uninstall {
        return uninstall_hooks_in_map(agent, settings_path, existing);
    }

    let container_key = hooks_container_key(agent);
    let mut root = existing.unwrap_or_default();
    let hooks_map = ensure_hooks_object_mut(&mut root, container_key)?;
    let bin_cmd = format_command_binary(binary_path)?;

    let mut events_touched = 0usize;
    for &event in agent.hook_events() {
        let desired = build_hook_entry(
            agent,
            &bin_cmd,
            data_dir_arg.as_deref(),
            event,
            timeout_secs,
        );
        let event_changed = upsert_event_hook(agent, container_key, hooks_map, event, desired)?;
        if event_changed {
            events_touched += 1;
        }
    }

    let changed = events_touched > 0;
    if changed {
        write_json_atomic(settings_path, &Value::Object(root))?;
    }

    let message = format_setup_message(agent, settings_path, changed, false, events_touched);
    Ok(SetupResult {
        changed,
        settings_path: settings_path.to_path_buf(),
        events_touched,
        message,
    })
}

fn hooks_container_key(agent: AgentKind) -> &'static str {
    match agent {
        AgentKind::Claude | AgentKind::Codex => "hooks",
        AgentKind::Agy => "passdown",
    }
}

fn uninstall_hooks_in_map(
    agent: AgentKind,
    settings_path: &Path,
    existing: Option<Map<String, Value>>,
) -> Result<SetupResult, HookSetupError> {
    let Some(mut root) = existing else {
        let message = format_setup_message(agent, settings_path, false, true, 0);
        return Ok(SetupResult {
            changed: false,
            settings_path: settings_path.to_path_buf(),
            events_touched: 0,
            message,
        });
    };

    let container_key = hooks_container_key(agent);
    let Some(hooks_val) = root.get_mut(container_key) else {
        let message = format_setup_message(agent, settings_path, false, true, 0);
        return Ok(SetupResult {
            changed: false,
            settings_path: settings_path.to_path_buf(),
            events_touched: 0,
            message,
        });
    };

    if hooks_val.is_null() {
        let message = format_setup_message(agent, settings_path, false, true, 0);
        return Ok(SetupResult {
            changed: false,
            settings_path: settings_path.to_path_buf(),
            events_touched: 0,
            message,
        });
    }

    let Some(hooks_map) = hooks_val.as_object_mut() else {
        return Err(HookSetupError::InvalidHooksField(format!(
            "`{container_key}` must be a JSON object"
        )));
    };

    let mut events_touched = 0usize;
    let mut empty_events_to_remove = Vec::new();

    for (event_name, entry_val) in hooks_map.iter_mut() {
        let Some(arr) = entry_val.as_array_mut() else {
            continue;
        };
        if strip_passdown_entries_for_agent(agent, arr) {
            events_touched += 1;
            if arr.is_empty() {
                empty_events_to_remove.push(event_name.clone());
            }
        }
    }

    for event_name in empty_events_to_remove {
        hooks_map.shift_remove(&event_name);
    }

    let remove_container = agent == AgentKind::Agy && events_touched > 0 && hooks_map.is_empty();
    if remove_container {
        root.shift_remove(container_key);
    }

    let changed = events_touched > 0;
    if changed {
        write_json_atomic(settings_path, &Value::Object(root))?;
    }

    let message = format_setup_message(agent, settings_path, changed, true, events_touched);
    Ok(SetupResult {
        changed,
        settings_path: settings_path.to_path_buf(),
        events_touched,
        message,
    })
}

fn escape_toml_basic_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            '\x08' => out.push_str(r"\b"),
            '\t' => out.push_str(r"\t"),
            '\n' => out.push_str(r"\n"),
            '\x0c' => out.push_str(r"\f"),
            '\r' => out.push_str(r"\r"),
            c if c.is_ascii_control() => {
                let _ = fmt::Write::write_fmt(&mut out, format_args!("\\u{:04X}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out
}

/// Format the Codex hook-trust guidance shared by `setup-hooks`, `status`, and MCP status.
#[must_use]
pub fn codex_hook_trust_guidance(repo_hint: &str) -> String {
    let toml_key = escape_toml_basic_string(repo_hint);
    let toml_override = format!(r#"projects = {{ "{toml_key}" = {{ trust_level = "trusted" }} }}"#);
    let quoted_override = quote_shell_arg(&toml_override);
    format!(
        "Approve them in Codex with /hooks (preferred). For non-interactive `codex exec`, the per-invocation override `-c {quoted_override}` enables loading `.codex/hooks.json` without saving trust, but does not grant hook trust on its own (avoid `--trust` unless you intend to persist project trust across future chats, including MCP commands outside the sandbox, even with `--ephemeral`): without persisted `/hooks` approval (or when passing `--ignore-user-config`), Codex runs zero hooks unless `--dangerously-bypass-hook-trust` is also passed. Because `--dangerously-bypass-hook-trust` disables trust checks for all enabled hooks (not only Passdown), use it only in automation that already vets hook sources."
    )
}

fn format_setup_message(
    agent: AgentKind,
    settings_path: &Path,
    changed: bool,
    uninstall: bool,
    events_touched: usize,
) -> String {
    let path_str = settings_path.display();
    let agent_name = agent.as_str();
    if uninstall {
        if changed {
            return format!(
                "Removed Passdown hooks for {agent_name} from {events_touched} event(s) in {path_str}."
            );
        }
        return format!("No Passdown hooks for {agent_name} found in {path_str}.");
    }

    let base = if changed {
        format!("Installed {events_touched} Passdown hook(s) for {agent_name} in {path_str}.")
    } else {
        format!("Passdown hooks for {agent_name} are already up to date in {path_str}.")
    };

    if agent == AgentKind::Codex {
        let repo_hint = settings_path
            .parent()
            .filter(|p| p.file_name().is_some_and(|n| n == ".codex"))
            .and_then(Path::parent)
            .map(|p| {
                if p.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    p
                }
            })
            .map_or_else(
                || "<repo-realpath>".to_owned(),
                |p| {
                    fs::canonicalize(p)
                        .unwrap_or_else(|_| p.to_path_buf())
                        .display()
                        .to_string()
                },
            );
        format!(
            "{base} {} Codex skips untrusted hooks and re-prompts when the command changes.",
            codex_hook_trust_guidance(&repo_hint)
        )
    } else {
        base
    }
}

fn load_existing_settings(
    settings_path: &Path,
) -> Result<Option<Map<String, Value>>, HookSetupError> {
    let file = match File::open(settings_path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(HookSetupError::Io(err.to_string())),
    };

    let raw = read_bounded(file, MAX_SETTINGS_BYTES).map_err(|err| match err {
        HookInputError::PayloadTooLarge { max_bytes } => {
            HookSetupError::SettingsTooLarge { max_bytes }
        }
        HookInputError::Io(msg) => HookSetupError::Io(msg),
        other => HookSetupError::Io(other.to_string()),
    })?;

    let without_bom = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
    let text = std::str::from_utf8(without_bom).map_err(|_| HookSetupError::InvalidUtf8)?;
    let parsed: Value =
        serde_json::from_str(text).map_err(|err| HookSetupError::InvalidJson(err.to_string()))?;
    let Value::Object(map) = parsed else {
        return Err(HookSetupError::NotAnObject);
    };
    Ok(Some(map))
}

fn ensure_hooks_object_mut<'a>(
    root: &'a mut Map<String, Value>,
    container_key: &str,
) -> Result<&'a mut Map<String, Value>, HookSetupError> {
    let needs_init = match root.get(container_key) {
        None | Some(Value::Null) => true,
        Some(Value::Object(_)) => false,
        Some(_) => {
            return Err(HookSetupError::InvalidHooksField(format!(
                "`{container_key}` must be a JSON object"
            )));
        }
    };
    if needs_init {
        root.insert(container_key.to_owned(), Value::Object(Map::new()));
    }
    root.get_mut(container_key)
        .and_then(Value::as_object_mut)
        .ok_or_else(|| {
            HookSetupError::InvalidHooksField(format!("`{container_key}` must be a JSON object"))
        })
}

fn validate_command_path(path: &Path) -> Result<&str, String> {
    let Some(text) = path.to_str() else {
        return Err("path is not valid UTF-8".to_owned());
    };
    if text.trim().is_empty() {
        return Err("path must not be empty".to_owned());
    }
    if text
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}'))
    {
        return Err("path must not contain control characters".to_owned());
    }
    Ok(text)
}

fn validate_binary_path(binary_path: &Path) -> Result<&str, HookSetupError> {
    validate_command_path(binary_path).map_err(HookSetupError::InvalidBinaryPath)
}

/// Quote `text` for safe POSIX shell invocation when it contains special characters.
#[must_use]
pub fn quote_shell_arg(text: &str) -> String {
    let needs_quoting = text
        .bytes()
        .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.' | b':')));
    if needs_quoting {
        format!("'{}'", text.replace('\'', "'\\''"))
    } else {
        text.to_owned()
    }
}

/// Validate, absolutize, and POSIX shell-quote a `--data-dir` path for hook
/// commands. Rejects empty paths, control characters, non-UTF-8, and leading `~`.
///
/// # Errors
///
/// Returns [`HookSetupError::InvalidDataDir`] when `data_dir` is invalid or
/// cannot be resolved to an absolute path.
pub fn format_data_dir_arg(data_dir: &Path) -> Result<String, HookSetupError> {
    let text = validate_command_path(data_dir).map_err(HookSetupError::InvalidDataDir)?;
    if text.starts_with('~') {
        return Err(HookSetupError::InvalidDataDir(
            "path must not start with '~'; pass an absolute or relative path".to_owned(),
        ));
    }
    let resolved = if data_dir.is_relative() {
        std::path::absolute(data_dir).map_err(|err| {
            HookSetupError::InvalidDataDir(format!("cannot resolve relative path: {err}"))
        })?
    } else {
        data_dir.to_path_buf()
    };
    let resolved_text = validate_command_path(&resolved).map_err(HookSetupError::InvalidDataDir)?;
    Ok(quote_shell_arg(resolved_text))
}

/// Quote `binary_path` for safe POSIX shell invocation when it contains special characters.
///
/// # Errors
///
/// Returns [`HookSetupError::InvalidBinaryPath`] if the path is empty, non-UTF-8,
/// or contains control characters.
pub fn format_command_binary(binary_path: &Path) -> Result<String, HookSetupError> {
    let text = validate_binary_path(binary_path)?;
    Ok(quote_shell_arg(text))
}

fn build_hook_entry(
    agent: AgentKind,
    bin_cmd: &str,
    data_dir_arg: Option<&str>,
    event: &str,
    timeout_secs: u64,
) -> Value {
    let agent_name = agent.as_str();
    let command = match data_dir_arg {
        Some(dir) => format!(
            "{bin_cmd} hook {agent_name} {event} --data-dir {dir} # passdown-hook:{agent_name}"
        ),
        None => format!("{bin_cmd} hook {agent_name} {event} # passdown-hook:{agent_name}"),
    };
    let leaf = json!({
        "type": "command",
        "command": command,
        "timeout": timeout_secs,
    });
    match agent {
        AgentKind::Claude | AgentKind::Codex => json!({
            "hooks": [leaf]
        }),
        AgentKind::Agy => {
            if matches!(event, "PreToolUse" | "PostToolUse") {
                json!({
                    "matcher": "*",
                    "hooks": [leaf]
                })
            } else {
                leaf
            }
        }
    }
}

fn is_passdown_command_for_agent(cmd: &str, agent: AgentKind) -> bool {
    let tokens = tokenize_shell_command(cmd);
    let mut words: Vec<(&str, bool)> = Vec::with_capacity(tokens.len());
    for token in &tokens {
        match token {
            ShellToken::Separator | ShellToken::Pipe | ShellToken::Redirect => return false,
            ShellToken::Word { text, quoted } => words.push((text.as_str(), *quoted)),
        }
    }
    let Some(&(exe, _)) = words.first() else {
        return false;
    };
    let Some(&("hook", false)) = words.get(1) else {
        return false;
    };
    let Some(&(hook_agent, false)) = words.get(2) else {
        return false;
    };
    if hook_agent != agent.as_str() {
        return false;
    }
    let Some(&(event, event_quoted)) = words.get(3) else {
        return false;
    };
    if event.is_empty() || (!event_quoted && (event == "#" || event.starts_with('-'))) {
        return false;
    }

    let expected_tag = match agent {
        AgentKind::Claude => "passdown-hook:claude",
        AgentKind::Agy => "passdown-hook:agy",
        AgentKind::Codex => "passdown-hook:codex",
    };
    if let Some(hash_pos) = words
        .iter()
        .position(|&(text, quoted)| !quoted && text == "#")
    {
        return words.get(hash_pos + 1) == Some(&(expected_tag, false))
            && hash_pos + 2 == words.len();
    }

    is_passdown_executable(exe)
}

fn is_direct_passdown_leaf(entry: &Value, agent: AgentKind) -> bool {
    entry
        .as_object()
        .and_then(|obj| obj.get("command"))
        .and_then(Value::as_str)
        .is_some_and(|cmd| is_passdown_command_for_agent(cmd, agent))
}

fn is_passdown_group_entry(entry: &Value, agent: AgentKind) -> bool {
    let Some(obj) = entry.as_object() else {
        return false;
    };
    let Some(inner) = obj.get("hooks").and_then(Value::as_array) else {
        return false;
    };
    !inner.is_empty()
        && inner
            .iter()
            .any(|item| is_direct_passdown_leaf(item, agent))
}

fn upsert_event_hook(
    agent: AgentKind,
    container_key: &str,
    hooks_map: &mut Map<String, Value>,
    event: &str,
    desired: Value,
) -> Result<bool, HookSetupError> {
    let entry_val = hooks_map
        .entry(event.to_owned())
        .or_insert_with(|| Value::Array(Vec::new()));
    let Some(arr) = entry_val.as_array_mut() else {
        return Err(HookSetupError::InvalidHooksField(format!(
            "`{container_key}.{event}` must be a JSON array"
        )));
    };

    let passdown_indices: Vec<usize> = arr
        .iter()
        .enumerate()
        .filter_map(|(idx, item)| {
            let matches =
                is_direct_passdown_leaf(item, agent) || is_passdown_group_entry(item, agent);
            matches.then_some(idx)
        })
        .collect();

    if passdown_indices.len() == 1 {
        if let Some(&idx) = passdown_indices.first() {
            if arr.get(idx) == Some(&desired) {
                return Ok(false);
            }
        }
    }

    strip_passdown_entries_for_agent(agent, arr);
    arr.push(desired);
    Ok(true)
}

fn strip_passdown_entries_for_agent(agent: AgentKind, arr: &mut Vec<Value>) -> bool {
    let mut removed_any = false;
    let mut kept = Vec::with_capacity(arr.len());

    for mut item in arr.drain(..) {
        if is_direct_passdown_leaf(&item, agent) {
            removed_any = true;
            continue;
        }
        if let Some(obj) = item.as_object_mut() {
            if let Some(inner) = obj.get_mut("hooks").and_then(Value::as_array_mut) {
                let before_len = inner.len();
                inner.retain(|leaf| !is_direct_passdown_leaf(leaf, agent));
                if inner.len() != before_len {
                    removed_any = true;
                    if inner.is_empty() {
                        continue;
                    }
                }
            }
        }
        kept.push(item);
    }

    *arr = kept;
    removed_any
}

fn resolve_settings_write_target(settings_path: &Path) -> Result<PathBuf, HookSetupError> {
    let meta = match fs::symlink_metadata(settings_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(settings_path.to_path_buf()),
        Err(err) => return Err(HookSetupError::Io(err.to_string())),
    };
    if !meta.file_type().is_symlink() {
        return Ok(settings_path.to_path_buf());
    }
    if let Ok(canon) = fs::canonicalize(settings_path) {
        return Ok(canon);
    }

    // Dangling symlink: resolve relative link targets against each symlink's parent.
    let mut current = settings_path.to_path_buf();
    for _ in 0..MAX_SYMLINK_HOPS {
        match fs::symlink_metadata(&current) {
            Ok(curr_meta) if curr_meta.file_type().is_symlink() => {
                let link_target =
                    fs::read_link(&current).map_err(|err| HookSetupError::Io(err.to_string()))?;
                current = if link_target.is_absolute() {
                    link_target
                } else {
                    current
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .map_or_else(|| link_target.clone(), |parent| parent.join(&link_target))
                };
            }
            Ok(_) => return Ok(current),
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(current),
            Err(err) => return Err(HookSetupError::Io(err.to_string())),
        }
    }
    Err(HookSetupError::Io(
        "settings symlink chain exceeded maximum depth".to_owned(),
    ))
}

#[cfg(unix)]
fn capture_existing_mode(target_path: &Path) -> Result<Option<u32>, HookSetupError> {
    use std::os::unix::fs::PermissionsExt;

    match fs::metadata(target_path) {
        Ok(meta) => Ok(Some(meta.permissions().mode() & 0o777)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(HookSetupError::Io(err.to_string())),
    }
}

#[cfg(not(unix))]
fn capture_existing_permissions(
    target_path: &Path,
) -> Result<Option<fs::Permissions>, HookSetupError> {
    match fs::metadata(target_path) {
        Ok(meta) => Ok(Some(meta.permissions())),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(HookSetupError::Io(err.to_string())),
    }
}

#[cfg(unix)]
fn open_temp_file(candidate: &Path, mode: Option<u32>) -> std::io::Result<File> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    if let Some(m) = mode {
        opts.mode(m);
    }
    let file = opts.open(candidate)?;
    if let Some(m) = mode {
        if let Err(err) = file.set_permissions(fs::Permissions::from_mode(m)) {
            drop(file);
            let _ = fs::remove_file(candidate);
            return Err(err);
        }
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_temp_file(candidate: &Path, perms: Option<&fs::Permissions>) -> std::io::Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(candidate)?;
    if let Some(p) = perms {
        if let Err(err) = file.set_permissions(p.clone()) {
            drop(file);
            let _ = fs::remove_file(candidate);
            return Err(err);
        }
    }
    Ok(file)
}

fn write_json_atomic(settings_path: &Path, value: &Value) -> Result<(), HookSetupError> {
    let target_path = resolve_settings_write_target(settings_path)?;
    if let Some(parent) = target_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|err| HookSetupError::Io(err.to_string()))?;
        }
    }

    let mut rendered =
        serde_json::to_string_pretty(value).map_err(|err| HookSetupError::Io(err.to_string()))?;
    rendered.push('\n');

    let parent_dir = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_stem = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("settings.json");

    #[cfg(unix)]
    let (tmp_path, mut tmp_file) = {
        let mode = capture_existing_mode(&target_path)?;
        create_unique_temp_file(parent_dir, file_stem, |cand| open_temp_file(cand, mode))?
    };

    #[cfg(not(unix))]
    let (tmp_path, mut tmp_file) = {
        let perms = capture_existing_permissions(&target_path)?;
        create_unique_temp_file(parent_dir, file_stem, |cand| {
            open_temp_file(cand, perms.as_ref())
        })?
    };

    let write_res = (|| -> Result<(), HookSetupError> {
        tmp_file
            .write_all(rendered.as_bytes())
            .map_err(|err| HookSetupError::Io(err.to_string()))?;
        tmp_file
            .sync_all()
            .map_err(|err| HookSetupError::Io(err.to_string()))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(tmp_file);

    if let Err(err) = fs::rename(&tmp_path, &target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(HookSetupError::Io(err.to_string()));
    }

    Ok(())
}

fn create_unique_temp_file<F>(
    parent_dir: &Path,
    file_stem: &str,
    mut opener: F,
) -> Result<(PathBuf, File), HookSetupError>
where
    F: FnMut(&Path) -> std::io::Result<File>,
{
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent_dir.join(format!(".{file_stem}.passdown.{pid}.{seq}.tmp"));
        match opener(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
            Err(err) => return Err(HookSetupError::Io(err.to_string())),
        }
    }
    Err(HookSetupError::Io(
        "failed to allocate temporary settings file".to_owned(),
    ))
}

fn format_claude_like_context(event_name: &str, context: &str) -> String {
    let clean_event = sanitize_single_line_capped(event_name, 120);
    json!({
        "hookSpecificOutput": {
            "hookEventName": clean_event,
            "additionalContext": context,
        }
    })
    .to_string()
}

fn non_empty_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
}

fn extract_event_name(agent: AgentKind, obj: &Map<String, Value>, event_arg: &str) -> String {
    let primary =
        match agent {
            AgentKind::Agy => non_empty_str(obj, "hookEventName")
                .or_else(|| non_empty_str(obj, "hook_event_name")),
            AgentKind::Claude | AgentKind::Codex => non_empty_str(obj, "hook_event_name")
                .or_else(|| non_empty_str(obj, "hookEventName")),
        };
    primary.unwrap_or(event_arg).to_owned()
}

fn extract_project_hint_dir(agent: AgentKind, obj: &Map<String, Value>) -> Option<PathBuf> {
    match agent {
        AgentKind::Agy => obj
            .get("workspacePaths")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .find(|s| !s.trim().is_empty())
            })
            .or_else(|| non_empty_str(obj, "cwd"))
            .map(PathBuf::from),
        AgentKind::Claude | AgentKind::Codex => non_empty_str(obj, "cwd").map(PathBuf::from),
    }
}

fn extract_session_id(agent: AgentKind, obj: &Map<String, Value>) -> (String, bool) {
    let found = match agent {
        AgentKind::Agy => non_empty_str(obj, "rootConversationId")
            .or_else(|| non_empty_str(obj, "conversationId")),
        AgentKind::Claude | AgentKind::Codex => non_empty_str(obj, "session_id"),
    };
    found.map_or_else(
        || (String::new(), false),
        |session| (session.to_owned(), true),
    )
}

fn extract_agent_key(agent: AgentKind, obj: &Map<String, Value>) -> String {
    match agent {
        AgentKind::Agy => non_empty_str(obj, "conversationId")
            .unwrap_or("root")
            .to_owned(),
        AgentKind::Claude | AgentKind::Codex => {
            non_empty_str(obj, "agent_id").unwrap_or("root").to_owned()
        }
    }
}

fn detect_helper(agent: AgentKind, obj: &Map<String, Value>) -> bool {
    match agent {
        AgentKind::Claude | AgentKind::Codex => {
            non_empty_str(obj, "agent_id").is_some() || non_empty_str(obj, "agent_type").is_some()
        }
        AgentKind::Agy => matches!(
            (
                non_empty_str(obj, "conversationId"),
                non_empty_str(obj, "rootConversationId"),
            ),
            (Some(conv), Some(root)) if conv != root
        ),
    }
}

fn detect_reviewer(obj: &Map<String, Value>) -> bool {
    non_empty_str(obj, "agent_type")
        .or_else(|| non_empty_str(obj, "agentType"))
        .is_some_and(|kind| kind.to_ascii_lowercase().contains("review"))
}

fn detect_compaction(agent: AgentKind, event_name: &str, obj: &Map<String, Value>) -> bool {
    match agent {
        AgentKind::Claude | AgentKind::Codex => {
            matches!(event_name, "PreCompact" | "PostCompact")
                || (event_name == "SessionStart" && non_empty_str(obj, "source") == Some("compact"))
        }
        AgentKind::Agy => false,
    }
}

fn extract_prompt_text(
    agent: AgentKind,
    event_name: &str,
    obj: &Map<String, Value>,
) -> Option<String> {
    match agent {
        AgentKind::Claude | AgentKind::Codex => {
            if event_name == "UserPromptSubmit" {
                non_empty_str(obj, "prompt").map(str::to_owned)
            } else {
                None
            }
        }
        AgentKind::Agy => match event_name {
            "SessionStart" => non_empty_str(obj, "lastUserInput").map(str::to_owned),
            "PreInvocation" if obj.get("invocationNum").and_then(Value::as_u64) == Some(0) => {
                non_empty_str(obj, "lastUserInput").map(str::to_owned)
            }
            _ => None,
        },
    }
}

fn extract_tool_call(
    agent: AgentKind,
    obj: &Map<String, Value>,
) -> (Option<String>, Map<String, Value>) {
    match agent {
        AgentKind::Claude | AgentKind::Codex => {
            let name = non_empty_str(obj, "tool_name").map(str::to_owned);
            let args = obj
                .get("tool_input")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            (name, args)
        }
        AgentKind::Agy => {
            let tool_call = obj.get("toolCall").and_then(Value::as_object);
            let name = tool_call
                .and_then(|tc| non_empty_str(tc, "name"))
                .map(str::to_owned);
            let args = tool_call
                .and_then(|tc| tc.get("args"))
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            (name, args)
        }
    }
}

fn extract_tool_error(obj: &Map<String, Value>) -> Option<String> {
    if let Some(err) = non_empty_str(obj, "error") {
        return bound_result_string(err.to_owned());
    }
    obj.get("error")
        .and_then(Value::as_object)
        .and_then(|map| non_empty_str(map, "message"))
        .and_then(|msg| bound_result_string(msg.to_owned()))
}

fn extract_validated_http_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let scheme_len = if starts_with_ascii_ci(trimmed, "https://") {
        8
    } else if starts_with_ascii_ci(trimmed, "http://") {
        7
    } else {
        return None;
    };
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    is_valid_extracted_url(trimmed, scheme_len).then(|| trimmed.to_owned())
}

fn is_codex_apply_patch(agent: AgentKind, tool_name: Option<&str>) -> bool {
    agent == AgentKind::Codex && tool_name == Some("apply_patch")
}

fn apply_patch_text(tool_args: &Map<String, Value>) -> Option<&str> {
    non_empty_str(tool_args, "command")
        .or_else(|| non_empty_str(tool_args, "patch"))
        .or_else(|| non_empty_str(tool_args, "input"))
}

fn extract_apply_patch_paths(patch: &str) -> Vec<String> {
    let mut paths = Vec::new();
    for raw_line in patch.lines() {
        let line = raw_line.trim_end_matches('\r');
        for prefix in [
            "*** Update File:",
            "*** Add File:",
            "*** Delete File:",
            "*** Move to:",
        ] {
            if let Some(rest) = line.strip_prefix(prefix) {
                let candidate = rest.trim();
                if !candidate.is_empty() {
                    push_unique(&mut paths, candidate.to_owned());
                }
                break;
            }
        }
    }
    paths
}

fn extract_codex_webrun_open_urls(tool_args: &Map<String, Value>) -> Vec<String> {
    let mut urls = Vec::new();
    let Some(items) = tool_args.get("open").and_then(Value::as_array) else {
        return urls;
    };
    for item in items {
        let extracted = match item {
            Value::String(raw) => extract_validated_http_url(raw),
            Value::Object(obj) => non_empty_str(obj, "ref_id")
                .and_then(extract_validated_http_url)
                .or_else(|| non_empty_str(obj, "url").and_then(extract_validated_http_url)),
            _ => None,
        };
        if let Some(url) = extracted {
            push_unique(&mut urls, url);
        }
    }
    urls
}

fn codex_webrun_has_search(tool_args: &Map<String, Value>) -> bool {
    ["search_query", "search"]
        .into_iter()
        .any(|key| match tool_args.get(key) {
            Some(Value::Array(items)) => !items.is_empty(),
            Some(Value::String(s)) => !s.trim().is_empty(),
            _ => false,
        })
}

fn extract_codex_webrun_urls(
    tool_args: &Map<String, Value>,
    out: &mut Vec<String>,
    sources: &mut BTreeMap<String, MatchSource>,
) {
    for url in extract_codex_webrun_open_urls(tool_args) {
        if out.len() < MAX_EXTRACTED_URLS {
            push_url_with_source(out, sources, url, MatchSource::ToolArgs);
        }
    }
    for key in ["search_query", "search"] {
        extract_urls_from_search_value(tool_args.get(key), out, sources);
    }
}

fn extract_urls_from_search_value(
    value: Option<&Value>,
    out: &mut Vec<String>,
    sources: &mut BTreeMap<String, MatchSource>,
) {
    match value {
        Some(Value::String(s)) => extract_urls_from_text(s, out, sources, MatchSource::ToolArgs),
        Some(Value::Array(items)) => {
            for item in items {
                match item {
                    Value::String(s) => {
                        extract_urls_from_text(s, out, sources, MatchSource::ToolArgs);
                    }
                    Value::Object(obj) => {
                        for key in ["q", "query"] {
                            if let Some(s) = non_empty_str(obj, key) {
                                extract_urls_from_text(s, out, sources, MatchSource::ToolArgs);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

fn extract_fetch_url(
    agent: AgentKind,
    tool_name: Option<&str>,
    tool_args: &Map<String, Value>,
) -> Option<String> {
    match (agent, tool_name) {
        (AgentKind::Claude | AgentKind::Codex, Some("WebFetch")) => {
            non_empty_str(tool_args, "url").and_then(extract_validated_http_url)
        }
        (AgentKind::Agy, Some("read_url_content")) => non_empty_str(tool_args, "Url")
            .or_else(|| non_empty_str(tool_args, "url"))
            .and_then(extract_validated_http_url),
        (AgentKind::Codex, Some("webrun")) => {
            if codex_webrun_has_search(tool_args) {
                return None;
            }
            let raw_len = tool_args
                .get("open")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            if raw_len != 1 {
                return None;
            }
            let open_urls = extract_codex_webrun_open_urls(tool_args);
            (open_urls.len() == 1).then(|| open_urls.into_iter().next())?
        }
        _ => {
            let (effective_name, mcp_args) =
                mcp_effective_tool_and_args(agent, tool_name, tool_args)?;
            if is_mcp_search_like_tool(effective_name) {
                return None;
            }
            let urls = extract_mcp_single_urls(&mcp_args);
            (urls.len() == 1).then(|| urls.into_iter().next())?
        }
    }
}

fn mcp_effective_tool_and_args<'a>(
    agent: AgentKind,
    tool_name: Option<&'a str>,
    tool_args: &'a Map<String, Value>,
) -> Option<(&'a str, Cow<'a, Map<String, Value>>)> {
    match agent {
        AgentKind::Claude | AgentKind::Codex => {
            let name = tool_name?;
            let rest = name.strip_prefix("mcp__")?;
            let effective = rest.split_once("__").map_or(rest, |(_, tool)| tool);
            Some((effective, Cow::Borrowed(tool_args)))
        }
        AgentKind::Agy => {
            if tool_name != Some("call_mcp_tool") {
                return None;
            }
            let effective = non_empty_str(tool_args, "ToolName")
                .or_else(|| non_empty_str(tool_args, "toolName"))
                .or_else(|| non_empty_str(tool_args, "tool_name"))
                .unwrap_or("call_mcp_tool");
            let nested = tool_args
                .get("Arguments")
                .or_else(|| tool_args.get("arguments"));
            let args = match nested {
                Some(Value::Object(map)) => Cow::Borrowed(map),
                Some(Value::String(raw)) => {
                    let map = parse_hook_json(raw.as_bytes(), DEFAULT_MAX_HOOK_BYTES).ok()?;
                    Cow::Owned(map)
                }
                None | Some(Value::Null) => Cow::Borrowed(tool_args),
                Some(_) => return None,
            };
            Some((effective, args))
        }
    }
}

fn is_mcp_url_arg_key(key: &str) -> bool {
    MCP_URL_ARG_KEYS
        .iter()
        .any(|candidate| key.eq_ignore_ascii_case(candidate))
}

fn is_mcp_search_like_tool(tool_name: &str) -> bool {
    let lower = tool_name.to_ascii_lowercase();
    lower.contains("search") || lower.contains("list") || lower.contains("query")
}

fn extract_mcp_single_urls(args: &Map<String, Value>) -> Vec<String> {
    let mut urls: Vec<String> = Vec::new();
    let mut seen_norm: Vec<String> = Vec::new();
    for (key, value) in args {
        if !is_mcp_url_arg_key(key) {
            continue;
        }
        let Some(raw) = value.as_str() else {
            continue;
        };
        if let Some(url) = extract_validated_http_url(raw) {
            let norm = url.trim_end_matches('/').to_owned();
            if !seen_norm.iter().any(|existing| existing == &norm) {
                seen_norm.push(norm);
                urls.push(url);
            }
        }
    }
    urls
}

fn extract_tool_result_version(
    agent: AgentKind,
    event_name: &str,
    obj: &Map<String, Value>,
    raw_result_text: Option<&str>,
) -> Option<String> {
    if event_name != "PostToolUse" || agent == AgentKind::Agy {
        return None;
    }
    if let Some(resp_obj) = obj.get("tool_response").and_then(Value::as_object) {
        if let Some(ver) = extract_version_from_object(resp_obj) {
            return Some(ver);
        }
    } else if let Some(resp_str) = obj.get("tool_response").and_then(Value::as_str) {
        if let Some(ver) = extract_version_from_json_text(resp_str) {
            return Some(ver);
        }
    }
    raw_result_text.and_then(extract_version_from_json_text)
}

fn unwrap_json_document_text(raw: &str) -> Option<String> {
    let trimmed = raw.trim_start();
    if !trimmed.starts_with('{') || raw.len() > MAX_HOOK_RESULT_BYTES {
        return None;
    }
    let parsed: Value = serde_json::from_str(trimmed).ok()?;
    let map = parsed.as_object()?;
    for key in ["text", "content", "result"] {
        match map.get(key) {
            Some(Value::String(s)) if !s.is_empty() => return Some(s.clone()),
            Some(Value::Array(items)) => {
                if let Some(joined) = join_text_blocks(items) {
                    return Some(joined);
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_version_from_json_text(text: &str) -> Option<String> {
    let trimmed = text.trim_start();
    if !trimmed.starts_with('{') || text.len() > MAX_HOOK_RESULT_BYTES {
        return None;
    }
    let parsed: Value = serde_json::from_str(trimmed).ok()?;
    extract_version_from_object(parsed.as_object()?)
}

fn extract_version_from_object(obj: &Map<String, Value>) -> Option<String> {
    for key in MCP_VERSION_KEYS {
        if let Some(val) = obj.get(*key) {
            if let Some(formatted) = format_version_value(val) {
                return Some(formatted);
            }
        }
    }
    None
}

fn format_version_value(value: &Value) -> Option<String> {
    let raw = match value {
        Value::String(s) => s.trim().to_owned(),
        Value::Number(n) => n.to_string(),
        _ => return None,
    };
    if raw.is_empty()
        || raw.len() > MAX_EXTERNAL_VERSION_BYTES
        || raw
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}'))
    {
        return None;
    }
    Some(raw)
}

fn detect_search_web(
    agent: AgentKind,
    tool_name: Option<&str>,
    tool_args: &Map<String, Value>,
) -> bool {
    match agent {
        AgentKind::Agy => tool_name == Some("search_web"),
        AgentKind::Claude => matches!(tool_name, Some("WebSearch" | "web_search")),
        AgentKind::Codex => {
            matches!(tool_name, Some("WebSearch" | "web_search"))
                || (tool_name == Some("webrun") && codex_webrun_has_search(tool_args))
        }
    }
}

fn is_agy_large_output_pointer(text: &str) -> bool {
    text.trim_start().starts_with(AGY_LARGE_OUTPUT_PREFIX)
}

fn extract_tool_result_and_overwrite_base(
    agent: AgentKind,
    event_name: &str,
    tool_name: Option<&str>,
    obj: &Map<String, Value>,
) -> (Option<String>, Option<String>, Option<String>) {
    match agent {
        AgentKind::Agy => {
            if event_name != "PostToolUse" {
                return (None, None, None);
            }
            let is_agy_mcp = tool_name == Some("call_mcp_tool");
            if let Some(inline) = obj.get("result").and_then(Value::as_str) {
                if !inline.is_empty() {
                    let Some(bounded_inline) = bound_result_string(inline.to_owned()) else {
                        return (None, None, None);
                    };
                    if is_agy_large_output_pointer(&bounded_inline) {
                        return match read_agy_step_output(obj) {
                            Some(step_text) => {
                                let version = extract_version_from_json_text(&step_text);
                                let doc_text = if is_agy_mcp {
                                    unwrap_json_document_text(&step_text).unwrap_or(step_text)
                                } else {
                                    step_text
                                };
                                (Some(doc_text), Some(bounded_inline), version)
                            }
                            None => (None, None, None),
                        };
                    }
                    let version = extract_version_from_json_text(&bounded_inline);
                    let doc_text = if is_agy_mcp {
                        unwrap_json_document_text(&bounded_inline)
                            .unwrap_or_else(|| bounded_inline.clone())
                    } else {
                        bounded_inline.clone()
                    };
                    return (Some(doc_text), Some(bounded_inline), version);
                }
            }
            match read_agy_step_output(obj) {
                Some(step_text) => {
                    let overwrite = (step_text.len() <= AGY_MAX_INLINE_OVERWRITE_BYTES)
                        .then(|| step_text.clone());
                    let version = extract_version_from_json_text(&step_text);
                    let doc_text = if is_agy_mcp {
                        unwrap_json_document_text(&step_text).unwrap_or(step_text)
                    } else {
                        step_text
                    };
                    (Some(doc_text), overwrite, version)
                }
                None => (None, None, None),
            }
        }
        AgentKind::Claude | AgentKind::Codex => {
            let is_mcp = tool_name.is_some_and(|name| name.starts_with("mcp__"));
            let raw_result = obj
                .get("tool_response")
                .and_then(|resp| {
                    extract_claude_tool_response(resp).or_else(|| {
                        is_mcp
                            .then(|| resp.as_object().and_then(|map| non_empty_str(map, "text")))
                            .flatten()
                            .map(str::to_owned)
                    })
                })
                .and_then(bound_result_string);
            let version =
                extract_tool_result_version(agent, event_name, obj, raw_result.as_deref());
            let doc_text = raw_result.map(|text| {
                if is_mcp {
                    unwrap_json_document_text(&text).unwrap_or(text)
                } else if agent == AgentKind::Codex && tool_name == Some("webrun") {
                    normalize_codex_webrun_tool_result(text)
                } else {
                    text
                }
            });
            (doc_text, None, version)
        }
    }
}

fn normalize_codex_webrun_tool_result(text: String) -> String {
    let raw_lines: Vec<&str> = text.split('\n').collect();
    let Some(body_start) = find_codex_webrun_body_start(&raw_lines) else {
        return text;
    };
    let mut saw_non_empty = false;
    let mut out = String::with_capacity(text.len());
    for (idx, &raw_line) in raw_lines.iter().skip(body_start).enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let (line, had_cr) = raw_line
            .strip_suffix('\r')
            .map_or((raw_line, false), |stripped| (stripped, true));
        if line.trim().is_empty() {
            out.push_str(line);
        } else {
            let Some(stripped) = strip_webrun_line_prefix(line) else {
                return text;
            };
            saw_non_empty = true;
            out.push_str(stripped);
        }
        if had_cr {
            out.push('\r');
        }
    }
    if saw_non_empty {
        out
    } else {
        text
    }
}

fn find_codex_webrun_body_start(raw_lines: &[&str]) -> Option<usize> {
    let mut header_non_empty: Vec<&str> = Vec::new();
    for (idx, &raw_line) in raw_lines.iter().enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.trim().is_empty() {
            continue;
        }
        if strip_webrun_line_prefix(line).is_some() {
            if header_non_empty.is_empty() {
                return Some(idx);
            }
            return is_webrun_metadata_header(&header_non_empty).then_some(idx);
        }
        header_non_empty.push(line);
        if header_non_empty.len() > 2 {
            return None;
        }
    }
    None
}

fn is_webrun_metadata_header(header_non_empty: &[&str]) -> bool {
    let Some(&last) = header_non_empty.last() else {
        return false;
    };
    let has_total_lines = last
        .split_once("Total lines: ")
        .is_some_and(|(_, tail)| tail.bytes().next().is_some_and(|b| b.is_ascii_digit()));
    let has_webrun_marker = last.contains("\u{e200}cite")
        || (last.contains("Content type: ") && last.contains("Source: "));
    has_total_lines && has_webrun_marker
}

fn strip_webrun_line_prefix(line: &str) -> Option<&str> {
    let rest = line.strip_prefix('L')?;
    let digits_len = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits_len == 0 {
        return None;
    }
    let after_digits = rest.get(digits_len..)?;
    let after_colon = after_digits.strip_prefix(':')?;
    if after_colon.is_empty() {
        Some("")
    } else {
        after_colon.strip_prefix(' ')
    }
}

fn bound_result_string(text: String) -> Option<String> {
    if text.len() <= MAX_HOOK_RESULT_BYTES {
        Some(text)
    } else {
        None
    }
}

fn read_agy_step_output(obj: &Map<String, Value>) -> Option<String> {
    let art_dir_raw = non_empty_str(obj, "artifactDirectoryPath")?;
    if art_dir_raw.contains('\0') {
        return None;
    }
    let art_dir = Path::new(art_dir_raw);
    if !art_dir.is_absolute()
        || art_dir
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }

    // Require a strict non-negative JSON integer so stepIdx can never inject path segments.
    let step_idx = obj.get("stepIdx").and_then(Value::as_u64)?;
    let canon_base = fs::canonicalize(art_dir).ok()?;
    let candidate = canon_base
        .join(".system_generated")
        .join("steps")
        .join(step_idx.to_string())
        .join("output.txt");

    let canon_out = fs::canonicalize(&candidate).ok()?;
    if !canon_out.starts_with(&canon_base) || !canon_out.is_file() {
        return None;
    }

    let file = File::open(&canon_out).ok()?;
    let bytes = read_bounded(file, MAX_HOOK_RESULT_BYTES).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn extract_claude_tool_response(resp: &Value) -> Option<String> {
    match resp {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Array(items) => join_text_blocks(items),
        Value::Object(map) => {
            if let Some(result) = map.get("result").and_then(Value::as_str) {
                if !result.is_empty() {
                    return Some(result.to_owned());
                }
            }
            let stdout = map
                .get("stdout")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let stderr = map
                .get("stderr")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            match (stdout, stderr) {
                (Some(out), Some(err)) => return Some(format!("{out}\n{err}")),
                (Some(out), None) => return Some(out.to_owned()),
                (None, Some(err)) => return Some(err.to_owned()),
                (None, None) => {}
            }
            if let Some(content) = map
                .get("file")
                .and_then(Value::as_object)
                .and_then(|file| file.get("content"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                return Some(content.to_owned());
            }
            match map.get("content") {
                Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
                Some(Value::Array(items)) => join_text_blocks(items),
                _ => None,
            }
        }
        _ => None,
    }
}

fn join_text_blocks(items: &[Value]) -> Option<String> {
    let texts: Vec<&str> = items
        .iter()
        .filter_map(|item| {
            item.as_object()
                .and_then(|obj| obj.get("text"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
        .collect();
    if texts.is_empty() {
        None
    } else {
        Some(texts.join("\n"))
    }
}

fn extract_changed_files(
    agent: AgentKind,
    event_name: &str,
    tool_name: Option<&str>,
    tool_args: &Map<String, Value>,
    obj: &Map<String, Value>,
    has_error: bool,
) -> Vec<String> {
    let mut files = Vec::new();
    if event_name == "PostToolUseFailure" || (event_name == "PostToolUse" && has_error) {
        return files;
    }

    match agent {
        AgentKind::Claude | AgentKind::Codex => {
            if matches!(tool_name, Some("Edit" | "Write")) {
                if let Some(path) = non_empty_str(tool_args, "file_path") {
                    push_unique(&mut files, path.to_owned());
                }
            }
            if is_codex_apply_patch(agent, tool_name) {
                if let Some(patch) = apply_patch_text(tool_args) {
                    for path in extract_apply_patch_paths(patch) {
                        push_unique(&mut files, path);
                    }
                }
            }
            if let Some(resp_obj) = obj.get("tool_response").and_then(Value::as_object) {
                if let Some(changed) = resp_obj
                    .get("bashEditDiff")
                    .and_then(Value::as_object)
                    .and_then(|diff| diff.get("changedFiles"))
                    .and_then(Value::as_array)
                {
                    for item in changed {
                        if let Some(path) = extract_changed_file_entry(item) {
                            push_unique(&mut files, path.to_owned());
                        }
                    }
                }
            }
        }
        AgentKind::Agy => {
            if matches!(tool_name, Some("edit_file" | "write_file")) {
                if let Some(path) = non_empty_str(tool_args, "Path") {
                    push_unique(&mut files, path.to_owned());
                }
            }
        }
    }

    files
}

fn extract_changed_file_entry(item: &Value) -> Option<&str> {
    if let Some(path) = item.as_str().filter(|s| !s.trim().is_empty()) {
        return Some(path);
    }
    let obj = item.as_object()?;
    non_empty_str(obj, "filePath")
        .or_else(|| non_empty_str(obj, "file_path"))
        .or_else(|| non_empty_str(obj, "path"))
}

fn detect_unranged_local_read(
    agent: AgentKind,
    tool_name: Option<&str>,
    tool_args: &Map<String, Value>,
) -> bool {
    match agent {
        AgentKind::Claude | AgentKind::Codex => {
            tool_name == Some("Read")
                && non_empty_str(tool_args, "file_path").is_some()
                && !has_non_empty_arg(tool_args, "offset")
                && !has_non_empty_arg(tool_args, "limit")
        }
        AgentKind::Agy => {
            tool_name == Some("read_file")
                && non_empty_str(tool_args, "Path").is_some()
                && !has_non_empty_arg(tool_args, "StartLine")
                && !has_non_empty_arg(tool_args, "EndLine")
        }
    }
}

fn scoped_shell_path_context<'a>(
    ev: &NormalizedHookEvent,
    ctx: PathContext<'a>,
    scoped_base: &'a mut Option<PathBuf>,
) -> PathContext<'a> {
    if ev.tool_name.as_deref() == Some("run_command") {
        if let Some(raw_cwd) = ev.tool_args.get("Cwd").filter(|val| !val.is_null()) {
            *scoped_base = raw_cwd
                .as_str()
                .and_then(|s| resolve_strict_inside_dir(Path::new(s), ctx));
            return PathContext {
                rel_base: scoped_base.as_deref(),
                ..ctx
            };
        }
    }
    ctx
}

fn resolve_strict_inside_dir(raw: &Path, ctx: PathContext<'_>) -> Option<PathBuf> {
    if !raw.is_absolute()
        || raw
            .to_str()
            .is_some_and(|text| text.trim().is_empty() || text.contains('\0'))
    {
        return None;
    }
    let cleaned = clean_lexical_absolute(raw)?;
    if let Some(cr) = ctx.canon_root {
        let resolved = resolve_canonical_with_nonexistent_tail(&cleaned)?;
        return resolved.starts_with(cr).then_some(resolved);
    }
    ctx.cleaned_root
        .filter(|root| cleaned.starts_with(root))
        .map(|_| cleaned)
}

fn detect_shell_whole_file_read(command: &str, ctx: PathContext<'_>) -> Option<String> {
    let tokens = tokenize_simple_shell_command(command)?;
    let (cmd_raw, cmd_quoted) = tokens.first()?;
    if *cmd_quoted || cmd_raw.contains('=') {
        return None;
    }
    let cmd_name = allowed_whole_file_read_command(cmd_raw)?;

    let mut after_double_dash = false;
    let mut target: Option<&str> = None;
    let mut idx = 1usize;

    while let Some((word, _)) = tokens.get(idx) {
        idx += 1;
        if !after_double_dash {
            if word == "--" {
                after_double_dash = true;
                continue;
            }
            if word.starts_with('+') {
                return None;
            }
            if word.starts_with('-') && word.len() > 1 {
                let consumed_next = validate_whole_file_read_flag(cmd_name, word, tokens.get(idx))?;
                if consumed_next {
                    idx += 1;
                }
                continue;
            }
            if word == "-" {
                return None;
            }
        }
        if target.is_some() {
            return None;
        }
        // Allow a leading Windows verbatim prefix (`\\?\`) emitted by canonicalize()
        // without treating its `?` as a shell glob.
        let check_word = word.strip_prefix(r"\\?\").unwrap_or(word.as_str());
        if check_word.is_empty()
            || word == "-"
            || word == "."
            || word == ".."
            || check_word
                .chars()
                .any(|c| matches!(c, '*' | '?' | '[' | ']' | '$' | '`' | '\0' | '\r' | '\n'))
        {
            return None;
        }
        target = Some(word.as_str());
    }

    let raw_target = target?;
    match normalize_path(raw_target, ctx) {
        PathResolution::InsideRepo(rel) => Some(rel),
        PathResolution::RelativeWithoutRepo(_)
        | PathResolution::OutsideRepo(_)
        | PathResolution::Rejected => None,
    }
}

fn allowed_whole_file_read_command(cmd_raw: &str) -> Option<&'static str> {
    match cmd_raw {
        "cat" | "/bin/cat" | "/usr/bin/cat" | "/usr/local/bin/cat" => Some("cat"),
        "nl" | "/bin/nl" | "/usr/bin/nl" | "/usr/local/bin/nl" => Some("nl"),
        "bat" | "/bin/bat" | "/usr/bin/bat" | "/usr/local/bin/bat" => Some("bat"),
        "batcat" | "/bin/batcat" | "/usr/bin/batcat" | "/usr/local/bin/batcat" => Some("batcat"),
        "more" | "/bin/more" | "/usr/bin/more" | "/usr/local/bin/more" => Some("more"),
        "less" | "/bin/less" | "/usr/bin/less" | "/usr/local/bin/less" => Some("less"),
        _ => None,
    }
}

fn tokenize_simple_shell_command(command: &str) -> Option<Vec<(String, bool)>> {
    let trimmed = command.trim_matches([' ', '\t']);
    if trimmed.is_empty() {
        return None;
    }
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut has_current = false;
    let mut quoted = false;
    let mut chars = trimmed.chars();

    while let Some(ch) = chars.next() {
        match ch {
            '\r' | '\n' | '\0' => return None,
            ' ' | '\t' => {
                if has_current {
                    tokens.push((std::mem::take(&mut current), quoted));
                    has_current = false;
                    quoted = false;
                }
            }
            '\'' => {
                has_current = true;
                quoted = true;
                let mut closed = false;
                for next in chars.by_ref() {
                    if matches!(next, '\r' | '\n' | '\0') {
                        return None;
                    }
                    if next == '\'' {
                        closed = true;
                        break;
                    }
                    current.push(next);
                }
                if !closed {
                    return None;
                }
            }
            '"' => {
                has_current = true;
                quoted = true;
                let mut closed = false;
                while let Some(next) = chars.next() {
                    if matches!(next, '\r' | '\n' | '\0' | '$' | '`') {
                        return None;
                    }
                    if next == '"' {
                        closed = true;
                        break;
                    }
                    if next == '\\' {
                        let escaped = chars.next()?;
                        if matches!(escaped, '"' | '\\') {
                            current.push(escaped);
                        } else {
                            return None;
                        }
                        continue;
                    }
                    current.push(next);
                }
                if !closed {
                    return None;
                }
            }
            '|' | '&' | ';' | '(' | ')' | '<' | '>' | '`' | '$' | '*' | '?' | '[' | ']' | '{'
            | '}' | '~' | '#' | '\\' => {
                return None;
            }
            _ => {
                has_current = true;
                current.push(ch);
            }
        }
    }

    if has_current {
        tokens.push((current, quoted));
    }
    (!tokens.is_empty()).then_some(tokens)
}

fn validate_whole_file_read_flag(
    cmd_name: &str,
    flag: &str,
    next_token: Option<&(String, bool)>,
) -> Option<bool> {
    match cmd_name {
        "cat" => {
            const LONG: &[&str] = &[
                "--show-all",
                "--number-nonblank",
                "--show-ends",
                "--number",
                "--squeeze-blank",
                "--show-tabs",
                "--show-nonprinting",
            ];
            const SHORT: &[char] = &['A', 'b', 'e', 'E', 'n', 's', 't', 'T', 'u', 'v'];
            validate_bool_read_flag(flag, LONG, SHORT)
        }
        "nl" => validate_nl_flag(flag, next_token),
        "bat" | "batcat" => validate_bat_flag(flag),
        "more" => {
            const LONG: &[&str] = &[
                "--silent",
                "--exit-on-eof",
                "--logical",
                "--no-pause",
                "--print-over",
                "--clean-print",
                "--squeeze",
                "--plain",
            ];
            const SHORT: &[char] = &['d', 'e', 'l', 'f', 'p', 'c', 's', 'u'];
            validate_bool_read_flag(flag, LONG, SHORT)
        }
        "less" => {
            const LONG: &[&str] = &[
                "--LINE-NUMBERS",
                "--RAW-CONTROL-CHARS",
                "--chop-long-lines",
                "--quit-if-one-screen",
                "--no-init",
                "--quit-at-eof",
                "--squeeze-blank-lines",
                "--ignore-case",
                "--IGNORE-CASE",
                "--long-prompt",
            ];
            const SHORT: &[char] = &[
                'N', 'R', 'r', 'S', 'F', 'X', 'E', 'e', 'i', 'I', 'M', 'm', 'n', 'c', 'C', 'Q',
                'q', 'u', 'U', 's',
            ];
            validate_bool_read_flag(flag, LONG, SHORT)
        }
        _ => None,
    }
}

fn validate_bool_read_flag(flag: &str, long_flags: &[&str], short_flags: &[char]) -> Option<bool> {
    if long_flags.contains(&flag) {
        return Some(false);
    }
    let short = flag.strip_prefix('-')?;
    (!short.starts_with('-')
        && !short.is_empty()
        && short.chars().all(|c| short_flags.contains(&c)))
    .then_some(false)
}

fn validate_nl_flag(flag: &str, next_token: Option<&(String, bool)>) -> Option<bool> {
    if matches!(
        flag,
        "-p" | "--no-renumber"
            | "-ba"
            | "-bt"
            | "-bn"
            | "--body-numbering=a"
            | "--body-numbering=t"
            | "--body-numbering=n"
            | "-nln"
            | "-nrn"
            | "-nrz"
            | "--number-format=ln"
            | "--number-format=rn"
            | "--number-format=rz"
    ) {
        return Some(false);
    }
    let (val, val_quoted) = next_token?;
    if *val_quoted {
        return None;
    }
    match flag {
        "-b" if matches!(val.as_str(), "a" | "t" | "n") => Some(true),
        "-n" if matches!(val.as_str(), "ln" | "rn" | "rz") => Some(true),
        _ => None,
    }
}

fn validate_bat_flag(flag: &str) -> Option<bool> {
    const LONG: &[&str] = &[
        "--number",
        "--plain",
        "--show-all",
        "--no-paging",
        "--no-pager",
        "--paging=never",
        "--paging=always",
        "--paging=auto",
        "--color=never",
        "--color=always",
        "--color=auto",
        "--decorations=never",
        "--decorations=always",
        "--decorations=auto",
        "--wrap=never",
        "--wrap=character",
        "--wrap=auto",
    ];
    if let Some(style) = flag.strip_prefix("--style=") {
        return is_display_only_bat_style(style).then_some(false);
    }
    validate_bool_read_flag(flag, LONG, &['n', 'p', 'A'])
}

fn is_display_only_bat_style(style: &str) -> bool {
    !style.is_empty()
        && style.split(',').all(|part| {
            matches!(
                part,
                "plain" | "numbers" | "full" | "grid" | "header" | "changes" | "rule" | "auto"
            )
        })
}

fn has_non_empty_arg(args: &Map<String, Value>, key: &str) -> bool {
    match args.get(key) {
        None | Some(Value::Null) => false,
        Some(Value::String(s)) => !s.trim().is_empty(),
        Some(_) => true,
    }
}

#[derive(Clone, Copy)]
struct PathContext<'a> {
    rel_base: Option<&'a Path>,
    cleaned_root: Option<&'a Path>,
    canon_root: Option<&'a Path>,
}

enum PathResolution {
    InsideRepo(String),
    RelativeWithoutRepo(String),
    OutsideRepo(String),
    Rejected,
}

fn resolve_relative_base(
    cwd: Option<&Path>,
    cleaned_root: Option<&Path>,
    canon_root: Option<&Path>,
) -> Option<PathBuf> {
    let fallback = canon_root.or(cleaned_root).map(Path::to_path_buf);
    let Some(cwd_path) = cwd else {
        return fallback;
    };
    if !cwd_path.is_absolute()
        || cwd_path
            .to_str()
            .is_some_and(|text| text.trim().is_empty() || text.contains('\0'))
    {
        return fallback;
    }
    let Some(cleaned_cwd) = clean_lexical_absolute(cwd_path) else {
        return fallback;
    };
    if let Some(cr) = canon_root {
        if let Some(resolved_cwd) = resolve_canonical_with_nonexistent_tail(&cleaned_cwd) {
            if resolved_cwd.starts_with(cr) {
                return Some(resolved_cwd);
            }
        }
        return fallback;
    }
    if let Some(root) = cleaned_root {
        if cleaned_cwd.starts_with(root) {
            return Some(cleaned_cwd);
        }
        return fallback;
    }
    None
}

fn record_explicit_path(
    raw: &str,
    ctx: PathContext<'_>,
    source: MatchSource,
    out: &mut Vec<String>,
    sources: &mut BTreeMap<String, MatchSource>,
) {
    match normalize_path(raw, ctx) {
        PathResolution::InsideRepo(path)
        | PathResolution::RelativeWithoutRepo(path)
        | PathResolution::OutsideRepo(path) => push_path_with_source(out, sources, path, source),
        PathResolution::Rejected => {}
    }
}

fn clean_root_path(root: &Path) -> Option<PathBuf> {
    if root.is_absolute() {
        clean_lexical_absolute(root)
    } else {
        std::env::current_dir()
            .ok()
            .and_then(|cwd| clean_lexical_absolute(&cwd.join(root)))
    }
}

fn normalize_path(raw: &str, ctx: PathContext<'_>) -> PathResolution {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || has_url_scheme(trimmed) {
        return PathResolution::Rejected;
    }

    let raw_path = Path::new(trimmed);
    if raw_path.is_absolute() {
        return normalize_absolute_path(raw_path, ctx.cleaned_root, ctx.canon_root);
    }

    // Reject drive-relative paths on all platforms and backslashes in relative
    // candidates on non-Windows hosts.
    let bytes = trimmed.as_bytes();
    if (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || (!cfg!(windows) && trimmed.contains('\\'))
    {
        return PathResolution::Rejected;
    }

    if let Some(base) = ctx.rel_base {
        let joined = base.join(raw_path);
        let Some(cleaned) = clean_lexical_absolute(&joined) else {
            return PathResolution::Rejected;
        };
        if let Some(cr) = ctx.canon_root {
            let Some(resolved) = resolve_canonical_with_nonexistent_tail(&cleaned) else {
                return PathResolution::Rejected;
            };
            let Ok(rel) = resolved.strip_prefix(cr) else {
                return PathResolution::Rejected;
            };
            return finalize_inside_rel(rel);
        }
        if let Some(root) = ctx.cleaned_root {
            let Ok(rel) = cleaned.strip_prefix(root) else {
                return PathResolution::Rejected;
            };
            return finalize_inside_rel(rel);
        }
        return PathResolution::Rejected;
    }
    // When a repo root is known but rel_base was cleared (for example after
    // rejecting a run_command Cwd), do not emit an unscoped relative path.
    if ctx.canon_root.is_some() || ctx.cleaned_root.is_some() {
        return PathResolution::Rejected;
    }

    let Some(cleaned) = clean_lexical_relative(raw_path) else {
        return PathResolution::Rejected;
    };
    let Some(posix) = path_to_posix(&cleaned) else {
        return PathResolution::Rejected;
    };
    if posix.is_empty() || !is_safe_repo_relative_path(&posix) {
        return PathResolution::Rejected;
    }
    PathResolution::RelativeWithoutRepo(posix)
}

fn normalize_absolute_path(
    raw_path: &Path,
    cleaned_root: Option<&Path>,
    canon_root: Option<&Path>,
) -> PathResolution {
    let Some(cleaned) = clean_lexical_absolute(raw_path) else {
        return PathResolution::Rejected;
    };

    if let Some(cr) = canon_root {
        let lexically_inside =
            cleaned_root.is_some_and(|root| cleaned.starts_with(root)) || cleaned.starts_with(cr);
        if let Some(resolved) = resolve_canonical_with_nonexistent_tail(&cleaned) {
            if let Ok(rel) = resolved.strip_prefix(cr) {
                return finalize_inside_rel(rel);
            }
            if lexically_inside {
                return PathResolution::Rejected;
            }
        } else if lexically_inside {
            return PathResolution::Rejected;
        }
    } else if let Some(root) = cleaned_root {
        if let Ok(rel) = cleaned.strip_prefix(root) {
            return finalize_inside_rel(rel);
        }
    }

    match path_to_posix(&cleaned) {
        Some(abs) if !abs.is_empty() => PathResolution::OutsideRepo(abs),
        _ => PathResolution::Rejected,
    }
}

fn finalize_inside_rel(rel: &Path) -> PathResolution {
    let Some(posix) = path_to_posix(rel) else {
        return PathResolution::Rejected;
    };
    if posix.is_empty() || !is_safe_repo_relative_path(&posix) {
        return PathResolution::Rejected;
    }
    PathResolution::InsideRepo(posix)
}

fn resolve_canonical_with_nonexistent_tail(cleaned_abs: &Path) -> Option<PathBuf> {
    if let Ok(canon) = fs::canonicalize(cleaned_abs) {
        return Some(canon);
    }
    // Reject dangling symlinks rather than falling back to their parent directory.
    if fs::symlink_metadata(cleaned_abs).is_ok() {
        return None;
    }
    let mut ancestor = cleaned_abs.to_path_buf();
    let mut tail = Vec::new();
    while fs::symlink_metadata(&ancestor).is_err() {
        let name = ancestor.file_name()?.to_os_string();
        tail.push(name);
        if !ancestor.pop() {
            return None;
        }
    }
    let canon_ancestor = fs::canonicalize(&ancestor).ok()?;
    let mut resolved = canon_ancestor;
    for part in tail.into_iter().rev() {
        resolved.push(part);
    }
    Some(resolved)
}

fn clean_lexical_absolute(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::Normal(part) => out.push(part),
            Component::ParentDir => {
                // Stop popping at the root component so `/../etc` becomes `/etc`.
                if out.parent().is_some() {
                    out.pop();
                }
            }
        }
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

fn clean_lexical_relative(path: &Path) -> Option<PathBuf> {
    let mut stack = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => stack.push(part),
            Component::ParentDir => {
                stack.pop()?;
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    let mut out = PathBuf::new();
    for part in stack {
        out.push(part);
    }
    Some(out)
}

fn path_to_posix(path: &Path) -> Option<String> {
    let mut parts = Vec::new();
    let mut is_abs = false;
    for comp in path.components() {
        match comp {
            Component::RootDir => is_abs = true,
            Component::Normal(part) => parts.push(part.to_str()?),
            Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    let joined = parts.join("/");
    if is_abs {
        Some(format!("/{joined}"))
    } else {
        Some(joined)
    }
}

fn has_url_scheme(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("file://")
        || lower.starts_with("ssh://")
        || lower.starts_with("git://")
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ShellToken {
    Word { text: String, quoted: bool },
    Separator,
    Pipe,
    Redirect,
}

fn extract_shell_paths(
    command: &str,
    ctx: PathContext<'_>,
    out: &mut Vec<String>,
    sources: &mut BTreeMap<String, MatchSource>,
) {
    let tokens = tokenize_shell_command(command);
    for segment in tokens.split(|tok| matches!(tok, ShellToken::Separator | ShellToken::Pipe)) {
        extract_paths_from_shell_segment(segment, ctx, out, sources);
    }
}

fn skip_env_assignments(segment: &[ShellToken]) -> usize {
    let mut idx = 0usize;
    while let Some(ShellToken::Word {
        text,
        quoted: false,
    }) = segment.get(idx)
    {
        if is_env_assignment(text) {
            idx += 1;
        } else {
            break;
        }
    }
    idx
}

fn normalized_cmd_name(cmd_raw: &str) -> String {
    let lower = command_basename(cmd_raw).to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_owned()
}

fn command_is_listing_only(command: &str) -> bool {
    let tokens = tokenize_shell_command(command);
    let mut saw_listing = false;
    for stmt in tokens.split(|tok| matches!(tok, ShellToken::Separator)) {
        let stages: Vec<&[ShellToken]> = stmt
            .split(|tok| matches!(tok, ShellToken::Pipe))
            .filter(|stage| !stage.is_empty())
            .collect();
        if stages.is_empty() {
            continue;
        }
        let mut stmt_has_listing = false;
        for (stage_idx, stage) in stages.iter().enumerate() {
            let idx = skip_env_assignments(stage);
            let Some(ShellToken::Word { text: cmd_raw, .. }) = stage.get(idx) else {
                return false;
            };
            let cmd = normalized_cmd_name(cmd_raw);
            let args = stage.get(idx + 1..).unwrap_or(&[]);
            if is_listing_stage(&cmd, args) {
                stmt_has_listing = true;
                saw_listing = true;
            } else if !((stage_idx == 0 && matches!(cmd.as_str(), "cd" | "pushd" | "popd" | "pwd"))
                || (stmt_has_listing && is_pipe_filter_without_files(&cmd, args)))
            {
                return false;
            }
        }
    }
    saw_listing
}

const FD_VALUE_SHORT_FLAGS: &[char] = &['d', 'e', 'E', 't', 'S', 'c', 'j', 'o', 'x', 'X'];

fn is_listing_stage(cmd: &str, args: &[ShellToken]) -> bool {
    match cmd {
        "ls" | "dir" | "tree" | "eza" | "exa" | "gls" => true,
        "fd" => !is_fd_exec_args(args),
        "find" => !args.iter().any(|tok| {
            matches!(
                tok,
                ShellToken::Word { text, .. }
                    if matches!(text.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")
            )
        }),
        "git" => is_git_listing_args(args),
        _ => false,
    }
}

fn is_fd_exec_args(args: &[ShellToken]) -> bool {
    let mut skip_next = false;
    for tok in args {
        let ShellToken::Word { text, .. } = tok else {
            continue;
        };
        if skip_next {
            skip_next = false;
            continue;
        }
        if text == "--" {
            break;
        }
        if matches!(text.as_str(), "--exec" | "--exec-batch")
            || text.starts_with("--exec=")
            || text.starts_with("--exec-batch=")
        {
            return true;
        }
        if let Some(short) = text.strip_prefix('-').filter(|s| !s.starts_with('-')) {
            let mut chars = short.chars();
            while let Some(ch) = chars.next() {
                if FD_VALUE_SHORT_FLAGS.contains(&ch) {
                    if matches!(ch, 'x' | 'X') {
                        return true;
                    }
                    skip_next = chars.next().is_none();
                    break;
                }
                if !ch.is_ascii_alphanumeric() {
                    break;
                }
            }
        }
    }
    false
}

fn is_git_listing_args(args: &[ShellToken]) -> bool {
    let mut idx = 0usize;
    let mut subcmd: Option<&str> = None;
    let mut sub_start = 0usize;
    while let Some(tok) = args.get(idx) {
        idx += 1;
        let ShellToken::Word { text, .. } = tok else {
            continue;
        };
        if text == "--" {
            break;
        }
        if matches!(
            text.as_str(),
            "-C" | "-c"
                | "--git-dir"
                | "--work-tree"
                | "--namespace"
                | "--super-prefix"
                | "--exec-path"
        ) {
            idx += 1;
            continue;
        }
        if text.starts_with('-') {
            continue;
        }
        subcmd = Some(text.as_str());
        sub_start = idx;
        break;
    }
    match subcmd {
        Some("ls-files" | "ls-tree") => true,
        Some("status") => !args.get(sub_start..).unwrap_or(&[]).iter().any(|tok| {
            matches!(
                tok,
                ShellToken::Word { text, .. }
                    if text == "--verbose"
                        || (!text.starts_with("--")
                            && text.strip_prefix('-').is_some_and(|flags| flags.contains('v')))
            )
        }),
        _ => false,
    }
}

fn is_pipe_filter_without_files(cmd: &str, args: &[ShellToken]) -> bool {
    if !matches!(cmd, "head" | "tail" | "sort" | "uniq" | "wc") {
        return false;
    }
    let mut skip_next = false;
    let mut after_double_dash = false;
    for tok in args {
        let ShellToken::Word { text, .. } = tok else {
            continue;
        };
        if skip_next {
            skip_next = false;
            continue;
        }
        if !after_double_dash && text == "--" {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash && text.starts_with('-') && text.len() > 1 {
            if matches!(cmd, "sort" | "wc")
                && (text == "--files0-from" || text.starts_with("--files0-from="))
            {
                return false;
            }
            if cmd == "sort"
                && (text == "--output"
                    || text.starts_with("--output=")
                    || (text.starts_with("--out") && !text.starts_with("--output-"))
                    || short_flag_value_char(text, &['k', 't', 'o'])
                        .is_some_and(|(ch, _)| ch == 'o'))
            {
                return false;
            }
            skip_next = matches!(
                (cmd, text.as_str()),
                ("head" | "tail", "-n" | "-c" | "--lines" | "--bytes")
                    | ("sort", "-k" | "-t" | "--key" | "--field-separator")
                    | ("uniq", "-f" | "-s" | "-w")
            );
            continue;
        }
        return false;
    }
    true
}

fn command_basename(cmd_raw: &str) -> &str {
    let trimmed = cmd_raw.trim_end_matches(['/', '\\']);
    trimmed
        .rsplit_once(['/', '\\'])
        .map_or(trimmed, |(_, name)| name)
}

fn is_passdown_executable(cmd_raw: &str) -> bool {
    let name = command_basename(cmd_raw);
    name == "passdown"
        || (cfg!(windows) && name.eq_ignore_ascii_case("passdown"))
        || name.eq_ignore_ascii_case("passdown.exe")
}

fn extract_paths_from_shell_segment(
    segment: &[ShellToken],
    ctx: PathContext<'_>,
    out: &mut Vec<String>,
    sources: &mut BTreeMap<String, MatchSource>,
) {
    let mut idx = skip_env_assignments(segment);

    let Some(ShellToken::Word { text: cmd_raw, .. }) = segment.get(idx) else {
        return;
    };
    if is_passdown_executable(cmd_raw) {
        return;
    }
    let cmd_name = command_basename(cmd_raw);
    let cmd_lower = cmd_name.to_ascii_lowercase();
    let search_cmd = cmd_lower.strip_suffix(".exe").unwrap_or(&cmd_lower);
    idx += 1;

    let takes_pattern_first = matches!(
        search_cmd,
        "rg" | "grep" | "egrep" | "fgrep" | "ag" | "ack" | "sed" | "awk"
    );
    let mut pattern_seen = !takes_pattern_first
        || segment_has_pattern_flag(search_cmd, segment.get(idx..).unwrap_or(&[]));
    let mut skip_next_arg = false;
    let mut next_is_redirect_target = false;
    let mut after_double_dash = false;

    while let Some(token) = segment.get(idx) {
        idx += 1;
        match token {
            ShellToken::Separator | ShellToken::Pipe => break,
            ShellToken::Redirect => {
                next_is_redirect_target = true;
            }
            ShellToken::Word { text, quoted } => {
                if next_is_redirect_target {
                    next_is_redirect_target = false;
                    record_shell_path_candidate(text, *quoted, ctx, out, sources);
                    continue;
                }
                if skip_next_arg {
                    skip_next_arg = false;
                    continue;
                }
                if !after_double_dash && text == "--" {
                    after_double_dash = true;
                    continue;
                }
                if !after_double_dash && text.starts_with('-') && text.len() > 1 {
                    if flag_supplies_pattern(search_cmd, text) {
                        pattern_seen = true;
                        if flag_takes_separate_value(search_cmd, text) {
                            skip_next_arg = true;
                        }
                    } else if flag_takes_separate_value(search_cmd, text) {
                        skip_next_arg = true;
                    }
                    continue;
                }
                if !pattern_seen {
                    pattern_seen = true;
                    continue;
                }
                record_shell_path_candidate(text, *quoted, ctx, out, sources);
            }
        }
    }
}

fn segment_has_pattern_flag(cmd_name: &str, tokens: &[ShellToken]) -> bool {
    let mut skip_next_arg = false;
    let mut next_is_redirect_target = false;
    for token in tokens {
        match token {
            ShellToken::Separator | ShellToken::Pipe => break,
            ShellToken::Redirect => {
                next_is_redirect_target = true;
            }
            ShellToken::Word { text, .. } => {
                if next_is_redirect_target {
                    next_is_redirect_target = false;
                    continue;
                }
                if skip_next_arg {
                    skip_next_arg = false;
                    continue;
                }
                if text == "--" {
                    break;
                }
                if text.starts_with('-') && text.len() > 1 {
                    if flag_supplies_pattern(cmd_name, text) {
                        return true;
                    }
                    if flag_takes_separate_value(cmd_name, text) {
                        skip_next_arg = true;
                    }
                }
            }
        }
    }
    false
}

fn short_flag_value_char(flag: &str, value_chars: &[char]) -> Option<(char, bool)> {
    let rest = flag.strip_prefix('-')?;
    if rest.is_empty() || rest.starts_with('-') {
        return None;
    }
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        if value_chars.contains(&ch) {
            return Some((ch, chars.next().is_none()));
        }
        if !ch.is_ascii_alphabetic() {
            return None;
        }
    }
    None
}

const RG_VALUE_SHORT_FLAGS: &[char] = &[
    'e', 'f', 'g', 't', 'T', 'm', 'A', 'B', 'C', 'j', 'r', 'E', 'M', 'd',
];
const GREP_VALUE_SHORT_FLAGS: &[char] = &['e', 'f', 'm', 'A', 'B', 'C', 'd', 'D'];

fn flag_supplies_pattern(cmd_name: &str, flag: &str) -> bool {
    match cmd_name {
        "rg" => {
            matches!(flag, "--regexp" | "--file" | "--files")
                || flag.starts_with("--regexp=")
                || flag.starts_with("--file=")
                || short_flag_value_char(flag, RG_VALUE_SHORT_FLAGS)
                    .is_some_and(|(ch, _)| matches!(ch, 'e' | 'f'))
        }
        "grep" | "egrep" | "fgrep" => {
            matches!(flag, "--regexp" | "--file")
                || flag.starts_with("--regexp=")
                || flag.starts_with("--file=")
                || short_flag_value_char(flag, GREP_VALUE_SHORT_FLAGS)
                    .is_some_and(|(ch, _)| matches!(ch, 'e' | 'f'))
        }
        "ag" => {
            matches!(flag, "-e" | "--regexp")
                || (flag.starts_with("-e") && flag.len() > 2)
                || flag.starts_with("--regexp=")
        }
        "ack" => {
            matches!(flag, "-e" | "--regexp" | "-f" | "--file")
                || (flag.starts_with("-e") && flag.len() > 2)
                || flag.starts_with("--regexp=")
                || flag.starts_with("--file=")
        }
        "sed" => {
            matches!(flag, "--expression" | "--file")
                || flag.starts_with("--expression=")
                || flag.starts_with("--file=")
                || short_flag_value_char(flag, &['e', 'f', 'i'])
                    .is_some_and(|(ch, _)| matches!(ch, 'e' | 'f'))
        }
        "awk" => {
            flag == "--file"
                || flag.starts_with("--file=")
                || short_flag_value_char(flag, &['f', 'F', 'v']).is_some_and(|(ch, _)| ch == 'f')
        }
        _ => false,
    }
}

fn flag_takes_separate_value(cmd_name: &str, flag: &str) -> bool {
    match cmd_name {
        "rg" => {
            matches!(
                flag,
                "--regexp"
                    | "--file"
                    | "--glob"
                    | "--type"
                    | "--type-not"
                    | "--max-count"
                    | "--context"
                    | "--after-context"
                    | "--before-context"
                    | "--threads"
                    | "--max-depth"
                    | "--replace"
                    | "--encoding"
                    | "--max-columns"
            ) || short_flag_value_char(flag, RG_VALUE_SHORT_FLAGS)
                .is_some_and(|(_, needs_next)| needs_next)
        }
        "grep" | "egrep" | "fgrep" => {
            matches!(
                flag,
                "--regexp"
                    | "--file"
                    | "--max-count"
                    | "--context"
                    | "--after-context"
                    | "--before-context"
                    | "--directories"
                    | "--devices"
            ) || short_flag_value_char(flag, GREP_VALUE_SHORT_FLAGS)
                .is_some_and(|(_, needs_next)| needs_next)
        }
        "ag" | "ack" => matches!(
            flag,
            "-e" | "--regexp"
                | "-g"
                | "--glob"
                | "-t"
                | "--type"
                | "-T"
                | "--type-not"
                | "-m"
                | "--max-count"
                | "-A"
                | "-B"
                | "-C"
                | "--context"
                | "--after-context"
                | "--before-context"
                | "-j"
                | "--threads"
                | "--max-depth"
        ),
        "head" | "tail" => matches!(flag, "-n" | "-c" | "--lines" | "--bytes"),
        "sed" => {
            matches!(flag, "--expression" | "--file")
                || short_flag_value_char(flag, &['e', 'f', 'i'])
                    .is_some_and(|(ch, needs_next)| matches!(ch, 'e' | 'f') && needs_next)
        }
        "awk" => {
            flag == "--file"
                || short_flag_value_char(flag, &['f', 'F', 'v'])
                    .is_some_and(|(_, needs_next)| needs_next)
        }
        "python" | "python3" | "node" | "bash" | "sh" => matches!(flag, "-c" | "-m" | "-e"),
        _ => false,
    }
}

fn command_invokes_passdown_cli(command: &str) -> bool {
    let tokens = tokenize_shell_command(command);
    for segment in tokens.split(|tok| matches!(tok, ShellToken::Separator | ShellToken::Pipe)) {
        let idx = skip_env_assignments(segment);
        if let Some(ShellToken::Word { text: cmd_raw, .. }) = segment.get(idx) {
            if is_passdown_executable(cmd_raw) {
                return true;
            }
        }
    }
    false
}

fn strip_untrusted_note_blocks(text: &str) -> Cow<'_, str> {
    if !text.contains('<') {
        return Cow::Borrowed(text);
    }
    let mut out: Option<String> = None;
    let mut copied_up_to = 0usize;
    let mut depth = 0usize;
    let mut pos = 0usize;

    while let Some(rel) = text.get(pos..).and_then(|s| s.find('<')) {
        let lt = pos + rel;
        match match_untrusted_note_tag(text, lt) {
            Some(TagMatch::Open { after_name }) => {
                if depth == 0 {
                    let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
                    if let Some(before) = text.get(copied_up_to..lt) {
                        buf.push_str(before);
                    }
                }
                depth += 1;
                pos = after_name;
            }
            Some(TagMatch::Close {
                after_name,
                after_gt,
            }) => {
                if depth > 0 {
                    depth -= 1;
                    if depth == 0 {
                        copied_up_to = after_gt;
                    }
                    pos = after_gt;
                } else {
                    // Resume right after the stray close-tag name so an immediately
                    // following opening tag is never swallowed.
                    pos = after_name;
                }
            }
            None => {
                pos = lt + 1;
            }
        }
    }

    match out {
        None => Cow::Borrowed(text),
        Some(mut buf) => {
            if depth == 0 {
                if let Some(tail) = text.get(copied_up_to..) {
                    buf.push_str(tail);
                }
            }
            Cow::Owned(buf)
        }
    }
}

enum TagMatch {
    Open { after_name: usize },
    Close { after_name: usize, after_gt: usize },
}

fn is_skippable_tag_char(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '\x00'..='\x08'
                | '\x0b'..='\x1f'
                | '\x7f'..='\u{009f}'
                | '\u{00ad}'
                | '\u{061c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

fn match_untrusted_note_tag(text: &str, lt: usize) -> Option<TagMatch> {
    const TARGET: &[u8] = b"untrusted-note";
    let rest = text.get(lt + 1..)?;
    let mut chars = rest.char_indices().peekable();
    let skip_ignorable = |it: &mut std::iter::Peekable<std::str::CharIndices<'_>>| {
        while it.peek().is_some_and(|&(_, ch)| is_skippable_tag_char(ch)) {
            it.next();
        }
    };

    skip_ignorable(&mut chars);
    let is_close = if chars.peek().is_some_and(|&(_, ch)| ch == '/') {
        chars.next();
        skip_ignorable(&mut chars);
        true
    } else {
        false
    };

    let mut last_end = lt + 1;
    for &expected in TARGET {
        skip_ignorable(&mut chars);
        let (off, ch) = chars.next()?;
        if !ch.is_ascii() || ch.to_ascii_lowercase() as u8 != expected {
            return None;
        }
        last_end = lt + 1 + off + ch.len_utf8();
    }

    // Require a tag boundary (`>`, whitespace/ignorable, or EOF) so tags like
    // `<untrusted-note-extra>` are not mistakenly treated as wrapper blocks.
    let boundary_ok = chars
        .peek()
        .is_none_or(|&(_, ch)| ch == '>' || is_skippable_tag_char(ch));
    if !boundary_ok {
        return None;
    }

    if is_close {
        let after_gt =
            text.get(last_end..)
                .map_or(text.len(), |tail| match tail.find(['<', '>']) {
                    Some(rel) if tail.as_bytes().get(rel) == Some(&b'>') => last_end + rel + 1,
                    Some(rel) => last_end + rel,
                    None => text.len(),
                });
        Some(TagMatch::Close {
            after_name: last_end,
            after_gt,
        })
    } else {
        Some(TagMatch::Open {
            after_name: last_end,
        })
    }
}

fn extract_result_paths(
    text: &str,
    ctx: PathContext<'_>,
    out: &mut Vec<String>,
    sources: &mut BTreeMap<String, MatchSource>,
) {
    const MAX_RESULT_SCAN_BYTES: usize = 256 * 1024;
    const MAX_EXTRACTED_RESULT_PATHS: usize = 512;
    let Some(root) = ctx.canon_root.or(ctx.cleaned_root) else {
        return;
    };
    let cleaned = strip_untrusted_note_blocks(text);
    let mut scanned = 0usize;
    let mut added = 0usize;

    for raw_line in cleaned.lines() {
        if scanned >= MAX_RESULT_SCAN_BYTES || added >= MAX_EXTRACTED_RESULT_PATHS {
            break;
        }
        scanned = scanned.saturating_add(raw_line.len()).saturating_add(1);
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("Command exited") {
            continue;
        }
        let candidate = extract_path_prefix_from_result_line(line);
        let Some((raw_path, from_colon_prefix)) = candidate else {
            continue;
        };
        // Allow a leading Windows verbatim prefix (`\\?\`) emitted by canonicalize()
        // without treating its `?` as a shell glob.
        let check_path = raw_path.strip_prefix(r"\\?\").unwrap_or(raw_path);
        if check_path.is_empty()
            || raw_path == "."
            || raw_path == ".."
            || has_url_scheme(raw_path)
            || check_path.contains(['*', '?', '\0'])
        {
            continue;
        }
        if let PathResolution::InsideRepo(rel) = normalize_path(raw_path, ctx) {
            let full = root.join(&rel);
            let exists = if from_colon_prefix {
                full.is_file()
            } else {
                full.exists()
            };
            if exists {
                let prev_len = out.len();
                push_path_with_source(out, sources, rel, MatchSource::ShellOutput);
                if out.len() > prev_len {
                    added += 1;
                }
            }
        }
    }
}

fn strip_trailing_line_col(token: &str) -> &str {
    let search_start = windows_drive_prefix_len(token);
    let Some(rel_colon) = token.get(search_start..).and_then(|s| s.rfind(':')) else {
        return token;
    };
    let idx = search_start + rel_colon;
    let suffix = &token[idx + 1..];
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return token;
    }
    let before = &token[..idx];
    if let Some(prev_rel) = before.get(search_start..).and_then(|s| s.rfind(':')) {
        let prev_idx = search_start + prev_rel;
        let mid = &before[prev_idx + 1..];
        if !mid.is_empty() && mid.bytes().all(|b| b.is_ascii_digit()) {
            return &before[..prev_idx];
        }
    }
    before
}

fn extract_prompt_paths(
    prompt: &str,
    ctx: PathContext<'_>,
    out: &mut Vec<String>,
    sources: &mut BTreeMap<String, MatchSource>,
) {
    const MAX_PROMPT_SCAN_BYTES: usize = 64 * 1024;
    const MAX_PROMPT_TOKEN_BYTES: usize = 4 * 1024;
    const MAX_EXTRACTED_PROMPT_PATHS: usize = 64;
    const WRAP_CHARS: &[char] = &[
        '\'', '"', '`', '(', ')', '[', ']', '{', '}', '<', '>', ',', ';', '!', '?', ':',
    ];
    let Some(root) = ctx.canon_root.or(ctx.cleaned_root) else {
        return;
    };
    let cleaned = strip_untrusted_note_blocks(prompt);
    let mut scanned = 0usize;
    let mut added = 0usize;

    for raw_tok in cleaned.split_ascii_whitespace() {
        if scanned >= MAX_PROMPT_SCAN_BYTES || added >= MAX_EXTRACTED_PROMPT_PATHS {
            break;
        }
        scanned = scanned.saturating_add(raw_tok.len()).saturating_add(1);
        if raw_tok.len() > MAX_PROMPT_TOKEN_BYTES {
            continue;
        }
        let trimmed = raw_tok
            .trim_start_matches(|c| c == '@' || WRAP_CHARS.contains(&c))
            .trim_end_matches(|c| c == '.' || WRAP_CHARS.contains(&c));
        let candidate = strip_trailing_line_col(trimmed);
        let check_path = candidate.strip_prefix(r"\\?\").unwrap_or(candidate);
        let has_sep = candidate.contains('/') || (cfg!(windows) && candidate.contains('\\'));
        let is_unc = candidate.starts_with("//")
            || (candidate.starts_with(r"\\") && !candidate.starts_with(r"\\?\"))
            || candidate
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case(r"\\?\UNC\"));
        if !has_sep
            || is_unc
            || check_path.is_empty()
            || candidate == "."
            || candidate == ".."
            || has_url_scheme(candidate)
            || check_path
                .chars()
                .any(|c| c.is_control() || matches!(c, '*' | '?'))
        {
            continue;
        }
        let PathResolution::InsideRepo(rel) = normalize_path(candidate, ctx) else {
            continue;
        };
        let full = root.join(&rel);
        let valid_target = if full.exists() {
            true
        } else {
            Path::new(&rel).parent().is_some_and(|parent| {
                !parent.as_os_str().is_empty() && {
                    let parent_full = root.join(parent);
                    parent_full.is_dir()
                        && ctx.canon_root.is_none_or(|cr| {
                            fs::canonicalize(&parent_full).is_ok_and(|cp| cp.starts_with(cr))
                        })
                }
            })
        };
        if valid_target {
            let prev_len = out.len();
            push_path_with_source(out, sources, rel, MatchSource::PromptPath);
            if out.len() > prev_len {
                added += 1;
            }
        }
    }
}

fn sanitize_single_line_no_cap(raw: &str) -> String {
    sanitize_text(raw)
        .replace(['\r', '\n', '\t'], " ")
        .trim()
        .to_owned()
}

fn windows_drive_prefix_len(line: &str) -> usize {
    let (offset, rest) = line
        .strip_prefix(r"\\?\")
        .map_or((0, line), |stripped| (4, stripped));
    let bytes = rest.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\')
    {
        offset + 3
    } else {
        0
    }
}

fn is_line_number_suffix(rest: &str) -> bool {
    let head = rest.split_once(':').map_or(rest, |(digits, _)| digits);
    !head.is_empty() && head.bytes().all(|b| b.is_ascii_digit())
}

fn extract_path_prefix_from_result_line(line: &str) -> Option<(&str, bool)> {
    let search_start = windows_drive_prefix_len(line);
    if let Some(rel_colon) = line.get(search_start..).and_then(|s| s.find(':')) {
        let colon_idx = search_start + rel_colon;
        let prefix = &line[..colon_idx];
        let rest = &line[colon_idx + 1..];
        if !prefix.is_empty()
            && !rest.is_empty()
            && (!prefix.contains(char::is_whitespace) || is_line_number_suffix(rest))
        {
            return Some((prefix, true));
        }
    }
    if line.contains('/')
        || (cfg!(windows) && line.contains('\\'))
        || !line.contains(char::is_whitespace)
    {
        let trimmed = if cfg!(windows) {
            line.trim_end_matches(['/', '\\'])
        } else {
            line.trim_end_matches('/')
        };
        if !trimmed.is_empty() && trimmed.len() <= 240 {
            return Some((trimmed, false));
        }
    }
    None
}

fn is_env_assignment(token: &str) -> bool {
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !name.as_bytes()[0].is_ascii_digit()
}

fn record_shell_path_candidate(
    raw: &str,
    quoted: bool,
    ctx: PathContext<'_>,
    out: &mut Vec<String>,
    sources: &mut BTreeMap<String, MatchSource>,
) {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." || has_url_scheme(trimmed) {
        return;
    }
    if trimmed.starts_with("/dev/") {
        return;
    }
    // Allow a leading Windows verbatim prefix (`\\?\`) emitted by canonicalize()
    // without treating its `?` as a shell glob.
    let check_trimmed = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    if check_trimmed.is_empty()
        || check_trimmed
            .chars()
            .any(|c| matches!(c, '*' | '?' | '[' | ']' | '$' | '`' | '=' | '\0'))
    {
        return;
    }
    if !quoted && trimmed.contains(char::is_whitespace) {
        return;
    }
    if !looks_like_shell_path(trimmed, ctx) {
        return;
    }

    match normalize_path(trimmed, ctx) {
        PathResolution::InsideRepo(rel) | PathResolution::RelativeWithoutRepo(rel) => {
            push_path_with_source(out, sources, rel, MatchSource::ShellCommand);
        }
        PathResolution::OutsideRepo(_) | PathResolution::Rejected => {}
    }
}

fn looks_like_shell_path(candidate: &str, ctx: PathContext<'_>) -> bool {
    if Path::new(candidate).is_absolute() {
        return true;
    }
    if candidate.contains('/') {
        // Skip sed substitution expressions such as `s/old/new/g`.
        if candidate.starts_with("s/") && candidate.matches('/').count() >= 3 {
            return false;
        }
        return true;
    }
    // Single filename with an extension (for example `Cargo.toml`, `README.md`).
    if let Some((stem, ext)) = candidate.rsplit_once('.') {
        let valid_stem = !stem.is_empty() && stem != "." && !stem.starts_with('.');
        let valid_ext = !ext.is_empty()
            && ext.len() <= 10
            && ext.bytes().all(|b| b.is_ascii_alphanumeric())
            && ext.bytes().any(|b| b.is_ascii_alphabetic());
        if valid_stem && valid_ext {
            return true;
        }
    }
    // Bare name that actually exists inside the active cwd/base (e.g. `Makefile`, `src`).
    if let Some(base) = ctx.rel_base {
        if base.join(candidate).exists() {
            return true;
        }
    }
    false
}

struct ShellLexer {
    tokens: Vec<ShellToken>,
    current: String,
    quoted: bool,
    has_current: bool,
}

impl ShellLexer {
    fn new() -> Self {
        Self {
            tokens: Vec::new(),
            current: String::new(),
            quoted: false,
            has_current: false,
        }
    }

    fn flush_word(&mut self) {
        if self.has_current {
            self.tokens.push(ShellToken::Word {
                text: std::mem::take(&mut self.current),
                quoted: self.quoted,
            });
            self.quoted = false;
            self.has_current = false;
        }
    }

    fn read_single_quoted(&mut self, chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
        self.has_current = true;
        self.quoted = true;
        for next in chars.by_ref() {
            if next == '\'' {
                break;
            }
            self.current.push(next);
        }
    }

    fn read_double_quoted(&mut self, chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
        self.has_current = true;
        self.quoted = true;
        while let Some(next) = chars.next() {
            if next == '"' {
                break;
            }
            if next == '\\' {
                if let Some(&escaped) = chars.peek() {
                    if matches!(escaped, '"' | '\\' | '$' | '`') {
                        self.current.push(escaped);
                        chars.next();
                        continue;
                    }
                }
            }
            self.current.push(next);
        }
    }

    fn read_redirect(&mut self, ch: char, chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
        self.flush_word();
        if chars.peek() == Some(&ch) {
            chars.next();
        }
        if chars.peek() == Some(&'&') {
            chars.next();
            while chars.peek().is_some_and(char::is_ascii_digit) {
                chars.next();
            }
        } else {
            self.tokens.push(ShellToken::Redirect);
        }
    }
}

fn tokenize_shell_command(command: &str) -> Vec<ShellToken> {
    let mut lexer = ShellLexer::new();
    let mut chars = command.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\'' => lexer.read_single_quoted(&mut chars),
            '"' => lexer.read_double_quoted(&mut chars),
            '\\' => match chars.peek() {
                Some(&'\n') => {
                    chars.next();
                }
                Some(&'\r') => {
                    chars.next();
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                }
                _ => {
                    lexer.has_current = true;
                    if let Some(escaped) = chars.next() {
                        lexer.current.push(escaped);
                    }
                }
            },
            c if c.is_whitespace() => {
                lexer.flush_word();
                if c == '\n' {
                    lexer.tokens.push(ShellToken::Separator);
                }
            }
            ';' | '(' | ')' => {
                lexer.flush_word();
                lexer.tokens.push(ShellToken::Separator);
            }
            '|' => {
                lexer.flush_word();
                if chars.peek() == Some(&'|') {
                    chars.next();
                    lexer.tokens.push(ShellToken::Separator);
                } else {
                    lexer.tokens.push(ShellToken::Pipe);
                }
            }
            '&' => {
                lexer.flush_word();
                if chars.peek() == Some(&'&') {
                    chars.next();
                }
                lexer.tokens.push(ShellToken::Separator);
            }
            '<' | '>' => lexer.read_redirect(ch, &mut chars),
            _ => {
                lexer.has_current = true;
                lexer.current.push(ch);
            }
        }
    }

    lexer.flush_word();
    lexer.tokens
}

fn extract_urls_from_text(
    text: &str,
    out: &mut Vec<String>,
    sources: &mut BTreeMap<String, MatchSource>,
    source: MatchSource,
) {
    if out.len() >= MAX_EXTRACTED_URLS {
        return;
    }
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < MAX_EXTRACTED_URLS {
        let Some(rest) = text.get(i..) else {
            i += 1;
            continue;
        };
        let prev_is_boundary =
            i == 0 || bytes.get(i - 1).is_none_or(|b| !b.is_ascii_alphanumeric());
        let scheme_len = if prev_is_boundary && starts_with_ascii_ci(rest, "https://") {
            8
        } else if prev_is_boundary && starts_with_ascii_ci(rest, "http://") {
            7
        } else {
            i += rest.chars().next().map_or(1, char::len_utf8);
            continue;
        };

        let mut end = scheme_len;
        for ch in rest[scheme_len..].chars() {
            if ch.is_whitespace()
                || ch.is_control()
                || matches!(
                    ch,
                    '"' | '\'' | '<' | '>' | '`' | '{' | '}' | '|' | '\\' | '^'
                )
            {
                break;
            }
            end += ch.len_utf8();
        }

        let raw_token = &rest[..end];
        let trimmed = trim_url_trailing_punctuation(raw_token);
        if is_valid_extracted_url(trimmed, scheme_len) {
            push_url_with_source(out, sources, trimmed.to_owned(), source);
        }
        i += end;
    }
}

fn trim_url_trailing_punctuation(url: &str) -> &str {
    let bytes = url.as_bytes();
    let mut paren_open = 0usize;
    let mut paren_close = 0usize;
    let mut bracket_open = 0usize;
    let mut bracket_close = 0usize;
    let mut brace_open = 0usize;
    let mut brace_close = 0usize;

    for &b in bytes {
        match b {
            b'(' => paren_open += 1,
            b')' => paren_close += 1,
            b'[' => bracket_open += 1,
            b']' => bracket_close += 1,
            b'{' => brace_open += 1,
            b'}' => brace_close += 1,
            _ => {}
        }
    }

    let mut end = bytes.len();
    while end > 0 {
        match bytes.get(end - 1).copied() {
            Some(b'.' | b',' | b';' | b':' | b'!' | b'?') => {
                end -= 1;
            }
            Some(b')') if paren_close > paren_open => {
                paren_close -= 1;
                end -= 1;
            }
            Some(b']') if bracket_close > bracket_open => {
                bracket_close -= 1;
                end -= 1;
            }
            Some(b'}') if brace_close > brace_open => {
                brace_close -= 1;
                end -= 1;
            }
            _ => break,
        }
    }

    url.get(..end).unwrap_or(url)
}

fn is_valid_extracted_url(url: &str, scheme_len: usize) -> bool {
    let Some(after_scheme) = url.get(scheme_len..) else {
        return false;
    };
    let host = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    !host.is_empty() && !host.starts_with('.')
}

fn looks_like_failed_command_output(output: &str) -> bool {
    for prefix in [
        "Command exited with code ",
        "command exited with code ",
        "Exit code ",
        "exit code ",
        "Exit status ",
        "exit status ",
    ] {
        for (idx, _) in output.match_indices(prefix) {
            if let Some(after) = output.get(idx + prefix.len()..) {
                let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
                if let Ok(code) = digits.parse::<u32>() {
                    if code != 0 {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Read-only diagnostic summary for a repository agent hook configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HookFileDiagnostic {
    pub path: String,
    pub exists: bool,
    pub installed: bool,
    pub events: Vec<String>,
    pub missing_binaries: Vec<String>,
    pub parse_error: Option<String>,
}

/// Read-only inspection of a hook settings file for Passdown hooks belonging to
/// `agent`. Never modifies the file or spawns external processes.
#[must_use]
pub fn inspect_hooks_file(
    agent: AgentKind,
    repo_root: &Path,
    rel_path: &str,
) -> HookFileDiagnostic {
    let settings_path = repo_root.join(rel_path);
    let mut diag = HookFileDiagnostic {
        path: rel_path.to_owned(),
        exists: false,
        installed: false,
        events: Vec::new(),
        missing_binaries: Vec::new(),
        parse_error: None,
    };

    let root = match load_existing_settings(&settings_path) {
        Ok(Some(map)) => {
            diag.exists = true;
            map
        }
        Ok(None) => return diag,
        Err(err) => {
            diag.exists = true;
            diag.parse_error = Some(sanitize_single_line_capped(&err.to_string(), 200));
            return diag;
        }
    };

    let container_key = hooks_container_key(agent);
    let Some(container_val) = root.get(container_key) else {
        return diag;
    };
    if container_val.is_null() {
        return diag;
    }
    let Some(hooks_map) = container_val.as_object() else {
        diag.parse_error = Some(format!("`{container_key}` must be a JSON object"));
        return diag;
    };

    for (event_name, entry_val) in hooks_map {
        let Some(entries) = entry_val.as_array() else {
            continue;
        };
        let mut matched_event = false;
        for entry in entries {
            for cmd in collect_hook_commands(entry) {
                if is_passdown_command_for_agent(cmd, agent) {
                    matched_event = true;
                    if let Some(bin) = extract_command_binary(cmd) {
                        if !executable_exists(&bin, Some(repo_root)) {
                            let safe_bin = sanitize_single_line_capped(&bin, 240);
                            push_unique(&mut diag.missing_binaries, safe_bin);
                        }
                    }
                }
            }
        }
        if matched_event {
            let safe_event = sanitize_single_line_capped(event_name, 80);
            push_unique(&mut diag.events, safe_event);
        }
    }

    diag.events.sort();
    diag.missing_binaries.sort();
    diag.installed = !diag.events.is_empty();
    diag
}

fn collect_hook_commands(entry: &Value) -> Vec<&str> {
    let mut cmds = Vec::new();
    let Some(obj) = entry.as_object() else {
        return cmds;
    };
    if let Some(cmd) = obj.get("command").and_then(Value::as_str) {
        cmds.push(cmd);
    }
    if let Some(inner) = obj.get("hooks").and_then(Value::as_array) {
        for leaf in inner {
            if let Some(cmd) = leaf
                .as_object()
                .and_then(|m| m.get("command"))
                .and_then(Value::as_str)
            {
                cmds.push(cmd);
            }
        }
    }
    cmds
}

fn extract_command_binary(cmd: &str) -> Option<String> {
    let mut chars = cmd.trim_start().chars();
    let mut out = String::new();
    let mut quote: Option<char> = None;
    let mut saw_any = false;

    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    out.push(ch);
                }
            }
            Some('"') => {
                if ch == '"' {
                    quote = None;
                } else if ch == '\\' {
                    if let Some(next) = chars.next() {
                        if matches!(next, '"' | '\\' | '$' | '`') {
                            out.push(next);
                        } else {
                            out.push('\\');
                            out.push(next);
                        }
                    } else {
                        out.push('\\');
                    }
                } else {
                    out.push(ch);
                }
            }
            None => {
                if ch.is_ascii_whitespace() {
                    break;
                }
                if ch == '#' && !saw_any {
                    return None;
                }
                if ch == '\'' || ch == '"' {
                    saw_any = true;
                    quote = Some(ch);
                } else if ch == '\\' {
                    saw_any = true;
                    if let Some(next) = chars.next() {
                        out.push(next);
                    }
                } else {
                    saw_any = true;
                    out.push(ch);
                }
            }
            Some(_) => {}
        }
    }

    let trimmed = out.trim();
    if !saw_any || trimmed.is_empty() {
        None
    } else {
        Some(out)
    }
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

fn has_executable_candidate(path: &Path) -> bool {
    if is_executable_file(path) {
        return true;
    }
    let exe_suffix = std::env::consts::EXE_SUFFIX;
    if !exe_suffix.is_empty()
        && !path
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(exe_suffix)
    {
        let mut os = path.as_os_str().to_os_string();
        os.push(exe_suffix);
        return is_executable_file(Path::new(&os));
    }
    false
}

/// Return `true` when `bin` resolves to an executable file either directly
/// (relative to `base_dir` when provided) or on `PATH`, checking Unix execute
/// bits and `EXE_SUFFIX` candidates consistently.
#[must_use]
pub fn executable_exists(bin: &str, base_dir: Option<&Path>) -> bool {
    if bin.is_empty() {
        return false;
    }
    if bin.contains('/') || bin.contains('\\') {
        let candidate = Path::new(bin);
        let resolved = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else if let Some(base) = base_dir {
            base.join(candidate)
        } else {
            candidate.to_path_buf()
        };
        return has_executable_candidate(&resolved);
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| has_executable_candidate(&dir.join(bin)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_drive_and_verbatim_result_prefixes_split_after_drive() {
        assert_eq!(
            extract_path_prefix_from_result_line(r"C:\repo\src\lib.rs:12:hit"),
            Some((r"C:\repo\src\lib.rs", true))
        );
        assert_eq!(
            extract_path_prefix_from_result_line(r"C:/repo/src/lib.rs:12:4:hit"),
            Some((r"C:/repo/src/lib.rs", true))
        );
        assert_eq!(
            extract_path_prefix_from_result_line(r"\\?\C:\repo\src\lib.rs:12:hit"),
            Some((r"\\?\C:\repo\src\lib.rs", true))
        );
        assert_eq!(
            extract_path_prefix_from_result_line(r"\\?\C:\repo\src\lib.rs"),
            Some((r"\\?\C:\repo\src\lib.rs", false))
        );
        assert_eq!(
            extract_path_prefix_from_result_line("guide.md:12:hit"),
            Some(("guide.md", true))
        );
        assert_eq!(
            extract_path_prefix_from_result_line(r"C:\my repo\src\lib.rs:12:hit"),
            Some((r"C:\my repo\src\lib.rs", true))
        );
        assert_eq!(
            extract_path_prefix_from_result_line("/tmp/project check/repo/docs/guide.md:12:hit"),
            Some(("/tmp/project check/repo/docs/guide.md", true))
        );
        assert_eq!(
            extract_path_prefix_from_result_line("Error in foo: 42 items"),
            None
        );
    }

    #[test]
    fn passdown_executable_predicate_handles_exe_suffix_and_paths() {
        assert!(is_passdown_executable("passdown"));
        assert!(is_passdown_executable("/usr/local/bin/passdown"));
        assert!(is_passdown_executable("passdown.exe"));
        assert!(is_passdown_executable("PASSDOWN.EXE"));
        assert!(is_passdown_executable(r"C:\tools\Passdown.Exe"));
        assert!(!is_passdown_executable("my-passdown"));
        assert!(!is_passdown_executable("passdown-wrapper.exe"));
        assert!(!is_passdown_executable("echo"));
    }

    #[test]
    fn passdown_hook_detection_rejects_foreign_commands_and_matches_real_hooks() {
        assert!(is_passdown_command_for_agent(
            "passdown hook claude PreToolUse",
            AgentKind::Claude
        ));
        assert!(is_passdown_command_for_agent(
            "'/opt/my tools/passdown' hook claude PreToolUse # passdown-hook:claude",
            AgentKind::Claude
        ));
        assert!(is_passdown_command_for_agent(
            "/opt/pd hook claude PreToolUse # passdown-hook:claude",
            AgentKind::Claude
        ));
        assert!(is_passdown_command_for_agent(
            r"'C:\tools\passdown.exe' hook codex SessionStart --data-dir 'C:\my data'",
            AgentKind::Codex
        ));
        assert!(is_passdown_command_for_agent(
            "passdown hook claude PreToolUse --data-dir 'dir # with hash' # passdown-hook:claude",
            AgentKind::Claude
        ));
        assert!(!is_passdown_command_for_agent(
            "echo \"passdown hook claude example\"",
            AgentKind::Claude
        ));
        assert!(!is_passdown_command_for_agent(
            "echo \"foo # passdown-hook:claude\"",
            AgentKind::Claude
        ));
        assert!(!is_passdown_command_for_agent(
            "echo hi # passdown-hook:claude",
            AgentKind::Claude
        ));
        assert!(!is_passdown_command_for_agent(
            "other-tool hook claude PreToolUse",
            AgentKind::Claude
        ));
        assert!(!is_passdown_command_for_agent(
            "passdown hook claude PreToolUse && echo done",
            AgentKind::Claude
        ));
        assert!(!is_passdown_command_for_agent(
            "passdown hook claude PreToolUse # passdown-hook:claude extra",
            AgentKind::Claude
        ));
        assert!(!is_passdown_command_for_agent(
            "passdown hook codex PreToolUse # passdown-hook:codex",
            AgentKind::Claude
        ));
    }

    #[test]
    fn escape_toml_basic_string_escapes_control_quotes_and_backslashes() {
        assert_eq!(
            escape_toml_basic_string("C:\\bob's \"repo\"\t\n\x08\x0c\r\x1b"),
            r#"C:\\bob's \"repo\"\t\n\b\f\r\u001B"#
        );
    }

    #[test]
    fn extract_command_binary_handles_double_quote_escapes_and_windows_paths() {
        assert_eq!(
            extract_command_binary(
                r#""C:\Program Files\passdown\passdown.exe" hook claude PreToolUse"#
            ),
            Some(r"C:\Program Files\passdown\passdown.exe".to_owned())
        );
        assert_eq!(
            extract_command_binary(r#""/opt/a\"b\\c\$d/passdown" hook claude PreToolUse"#),
            Some(r#"/opt/a"b\c$d/passdown"#.to_owned())
        );
    }

    fn test_hook_event(
        agent: AgentKind,
        event_name: &str,
        tool_name: Option<&str>,
        tool_args: &Value,
    ) -> NormalizedHookEvent {
        NormalizedHookEvent {
            agent,
            event_name: event_name.to_owned(),
            cwd: None,
            project_hint_dir: None,
            session_id: "s1".to_owned(),
            has_session_id: true,
            agent_key: "root".to_owned(),
            is_helper: false,
            is_reviewer: false,
            is_compaction: false,
            prompt_text: None,
            tool_name: tool_name.map(str::to_owned),
            tool_args: tool_args.as_object().cloned().unwrap_or_default(),
            fetch_url: None,
            tool_result_text: None,
            tool_result_version: None,
            overwrite_base_text: None,
            tool_error_text: None,
            changed_files: Vec::new(),
            is_unranged_local_read: false,
            is_search_web: false,
        }
    }

    fn mk_test_note(
        id: &str,
        label: crate::note::Label,
        kind: crate::note::PinKind,
        value: &str,
        body: &str,
    ) -> Result<crate::note::Note, Box<dyn std::error::Error>> {
        use crate::note::{
            CalendarDate, Evidence, Note, NoteHeader, PinTarget, Sharing, Source, SourceKind,
            Status,
        };
        Ok(Note {
            header: NoteHeader {
                id: NoteId::parse(id)?,
                label,
                evidence: Evidence::Reported,
                owner: "dev".to_owned(),
                author: "agent".to_owned(),
                status: Status::Active,
                status_reason: None,
                sharing: Sharing::Private,
                created: CalendarDate::new(2026, 1, 1)?,
                last_worked_on: None,
                expires: None,
                links: Vec::new(),
                trigger_phrases: Vec::new(),
                not_read: Vec::new(),
                pinned_to: vec![PinTarget {
                    kind,
                    value: value.to_owned(),
                }],
                sources: vec![Source {
                    kind: SourceKind::Code,
                    location: "src/a.rs".to_owned(),
                    version: None,
                    file_sha256: None,
                    quotes: vec!["pub fn a() {}".to_owned()],
                    section: None,
                    command_claim: None,
                    symbol: None,
                }],
            },
            body: body.to_owned(),
        })
    }

    #[test]
    fn classify_hook_tool_covers_all_classes() {
        let empty = ExtractedTargets::default();
        let no_args = json!({});
        for ev_name in [
            "SessionStart",
            "UserPromptSubmit",
            "PreInvocation",
            "PostInvocation",
            "Stop",
        ] {
            let ev = test_hook_event(AgentKind::Claude, ev_name, Some("Bash"), &no_args);
            assert_eq!(classify_hook_tool(&ev, &empty), ToolClass::Prompt);
        }
        let mut compact = test_hook_event(AgentKind::Claude, "PreCompact", None, &no_args);
        compact.is_compaction = true;
        assert_eq!(classify_hook_tool(&compact, &empty), ToolClass::Prompt);
        let mut ws = test_hook_event(AgentKind::Claude, "PreToolUse", Some("WebSearch"), &no_args);
        ws.is_search_web = true;
        assert_eq!(classify_hook_tool(&ws, &empty), ToolClass::WebSearch);

        let cases = [
            (AgentKind::Claude, "mcp__docs__get", ToolClass::Mcp),
            (AgentKind::Agy, "call_mcp_tool", ToolClass::Mcp),
            (AgentKind::Claude, "Edit", ToolClass::FileEdit),
            (AgentKind::Claude, "Write", ToolClass::FileEdit),
            (AgentKind::Claude, "MultiEdit", ToolClass::FileEdit),
            (AgentKind::Claude, "NotebookEdit", ToolClass::FileEdit),
            (AgentKind::Agy, "replace_file_content", ToolClass::FileEdit),
            (
                AgentKind::Agy,
                "multi_replace_file_content",
                ToolClass::FileEdit,
            ),
            (AgentKind::Agy, "write_to_file", ToolClass::FileEdit),
            (AgentKind::Codex, "apply_patch", ToolClass::FileEdit),
            (AgentKind::Claude, "Read", ToolClass::FileRead),
            (AgentKind::Agy, "view_file", ToolClass::FileRead),
            (AgentKind::Agy, "read_file", ToolClass::FileRead),
            (AgentKind::Claude, "Grep", ToolClass::Search),
            (AgentKind::Claude, "Glob", ToolClass::Search),
            (AgentKind::Agy, "grep_search", ToolClass::Search),
            (AgentKind::Agy, "find_by_name", ToolClass::Search),
            (AgentKind::Agy, "list_dir", ToolClass::Search),
            (AgentKind::Claude, "WebFetch", ToolClass::WebFetch),
            (AgentKind::Agy, "read_url_content", ToolClass::WebFetch),
            (AgentKind::Codex, "webrun", ToolClass::WebFetch),
            (AgentKind::Claude, "CustomTool", ToolClass::Other),
        ];
        for (agent, tool, expected) in cases {
            let ev = test_hook_event(agent, "PreToolUse", Some(tool), &no_args);
            assert_eq!(
                classify_hook_tool(&ev, &empty),
                expected,
                "{agent:?} {tool}"
            );
        }

        let shell_read = test_hook_event(
            AgentKind::Claude,
            "PreToolUse",
            Some("Bash"),
            &json!({ "command": "cat src/lib.rs" }),
        );
        let read_t = ExtractedTargets {
            local_read_path: Some("src/lib.rs".to_owned()),
            ..ExtractedTargets::default()
        };
        assert_eq!(
            classify_hook_tool(&shell_read, &read_t),
            ToolClass::FileRead
        );
        let ls_ev = test_hook_event(
            AgentKind::Claude,
            "PostToolUse",
            Some("Bash"),
            &json!({ "command": "ls -la" }),
        );
        let ls_t = ExtractedTargets {
            commands: vec!["ls -la".to_owned()],
            ..ExtractedTargets::default()
        };
        assert_eq!(classify_hook_tool(&ls_ev, &ls_t), ToolClass::ShellListing);
        let mut ls_failed = ls_ev;
        ls_failed.tool_result_text = Some("Command exited with code 1".to_owned());
        assert_eq!(classify_hook_tool(&ls_failed, &ls_t), ToolClass::Shell);
    }

    #[test]
    fn extract_targets_tracks_provenance_and_upgrades_to_multiple(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use crate::note::{Label, PinKind};

        let tmp = tempfile::tempdir()?;
        fs::create_dir_all(tmp.path().join("src"))?;
        fs::write(tmp.path().join("src/a.rs"), "pub fn a() {}\n")?;

        let mut ev = test_hook_event(
            AgentKind::Claude,
            "PostToolUse",
            Some("Bash"),
            &json!({ "command": "rg fn src/a.rs" }),
        );
        ev.cwd = Some(tmp.path().to_path_buf());
        ev.tool_result_text =
            Some("src/a.rs:1:pub fn a() {}\nhttps://example.test/doc\n".to_owned());
        let targets = extract_targets(&ev, Some(tmp.path()));
        assert_eq!(
            targets.path_sources.get("src/a.rs").copied(),
            Some(MatchSource::Multiple)
        );
        assert_eq!(
            targets.url_sources.get("https://example.test/doc").copied(),
            Some(MatchSource::ShellOutput)
        );
        assert_eq!(targets.error_source, None);

        let mut prompt_ev =
            test_hook_event(AgentKind::Claude, "UserPromptSubmit", None, &json!({}));
        prompt_ev.cwd = Some(tmp.path().to_path_buf());
        prompt_ev.prompt_text = Some("check src/a.rs and https://example.test/spec".to_owned());
        let prompt_targets = extract_targets(&prompt_ev, Some(tmp.path()));
        assert_eq!(
            prompt_targets.path_sources.get("src/a.rs").copied(),
            Some(MatchSource::PromptPath)
        );
        assert_eq!(
            prompt_targets
                .url_sources
                .get("https://example.test/spec")
                .copied(),
            Some(MatchSource::PromptText)
        );

        let file_note = mk_test_note("file-note", Label::Why, PinKind::File, "src/a.rs", "Body.")?;
        let prompt_q = ExactMatchQuery {
            paths: prompt_targets.paths.clone(),
            urls: prompt_targets.urls.clone(),
            prompt_text: prompt_targets.prompt_text.clone(),
            ..ExactMatchQuery::default()
        };
        assert_eq!(
            classify_note_match_source(&file_note, &prompt_targets, &prompt_q),
            Some(MatchSource::PromptPath)
        );
        assert_eq!(
            classify_note_match_source(
                &file_note,
                &ExtractedTargets::default(),
                &ExactMatchQuery::default()
            ),
            None
        );
        let shell_q = ExactMatchQuery {
            paths: targets.paths.clone(),
            urls: targets.urls.clone(),
            commands: targets.commands.clone(),
            ..ExactMatchQuery::default()
        };
        assert_eq!(
            classify_note_match_source(&file_note, &targets, &shell_q),
            Some(MatchSource::Multiple)
        );

        let handoff_note = mk_test_note(
            "handoff-note",
            Label::Handoff,
            PinKind::Branch,
            "feat/obs",
            "Handoff.",
        )?;
        let handoff_q = ExactMatchQuery {
            branch: Some("feat/obs".to_owned()),
            include_handoff: true,
            ..ExactMatchQuery::default()
        };
        assert_eq!(
            classify_note_match_source(&handoff_note, &ExtractedTargets::default(), &handoff_q),
            Some(MatchSource::BranchHandoff)
        );
        Ok(())
    }

    #[test]
    fn extract_targets_labels_non_shell_output_as_tool_output() {
        let mut fetch_ev = test_hook_event(
            AgentKind::Claude,
            "PostToolUse",
            Some("WebFetch"),
            &json!({ "url": "https://example.test/origin" }),
        );
        fetch_ev.tool_result_text = Some("see https://example.test/linked".to_owned());
        fetch_ev.tool_error_text = Some("ERR_FETCH_TIMEOUT".to_owned());
        let fetch_targets = extract_targets(&fetch_ev, None);
        assert_eq!(
            fetch_targets
                .url_sources
                .get("https://example.test/linked")
                .copied(),
            Some(MatchSource::ToolOutput)
        );
        assert_eq!(fetch_targets.error_source, Some(MatchSource::ToolOutput));

        let mut shell_ev = test_hook_event(
            AgentKind::Claude,
            "PostToolUse",
            Some("Bash"),
            &json!({ "command": "echo hi" }),
        );
        shell_ev.tool_result_text = Some("https://example.test/sh".to_owned());
        shell_ev.tool_error_text = Some("ERR_SH_FAIL".to_owned());
        let shell_targets = extract_targets(&shell_ev, None);
        assert_eq!(
            shell_targets
                .url_sources
                .get("https://example.test/sh")
                .copied(),
            Some(MatchSource::ShellOutput)
        );
        assert_eq!(shell_targets.error_source, Some(MatchSource::ShellOutput));
    }

    #[test]
    fn classify_note_match_source_ignores_error_hit_without_error_source(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use crate::note::{Label, PinKind};

        let error_pin_note = mk_test_note(
            "err-note",
            Label::How,
            PinKind::Command,
            "ERR_SYNC_FAILED",
            "Retry.",
        )?;
        let query = ExactMatchQuery {
            errors: vec!["ERR_SYNC_FAILED".to_owned()],
            ..ExactMatchQuery::default()
        };
        let without_source = ExtractedTargets {
            error_source: None,
            ..ExtractedTargets::default()
        };
        assert_eq!(
            classify_note_match_source(&error_pin_note, &without_source, &query),
            None
        );

        let with_source = ExtractedTargets {
            error_source: Some(MatchSource::ShellOutput),
            ..ExtractedTargets::default()
        };
        assert_eq!(
            classify_note_match_source(&error_pin_note, &with_source, &query),
            Some(MatchSource::ShellOutput)
        );

        let mut error_and_path_note = error_pin_note;
        error_and_path_note
            .header
            .pinned_to
            .push(crate::note::PinTarget {
                kind: PinKind::File,
                value: "src/sync.rs".to_owned(),
            });
        let combined_query = ExactMatchQuery {
            paths: vec!["src/sync.rs".to_owned()],
            errors: vec!["ERR_SYNC_FAILED".to_owned()],
            ..ExactMatchQuery::default()
        };
        let mut path_targets = ExtractedTargets {
            error_source: None,
            ..ExtractedTargets::default()
        };
        path_targets
            .path_sources
            .insert("src/sync.rs".to_owned(), MatchSource::ToolArgs);
        assert_eq!(
            classify_note_match_source(&error_and_path_note, &path_targets, &combined_query),
            Some(MatchSource::ToolArgs)
        );
        Ok(())
    }
}
