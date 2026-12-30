use super::{
    collect_args, current_unix_secs, current_utc_date, invalid_value_err, next_arg,
    next_checked_arg_inline, parse_date_arg, record_hook_seen_marker_unlocked, reject_inline_value,
    resolve_repo_dir, resolve_repo_file_checked, split_flag_inline, unknown_arg_err, usage_err,
    write_stderr_warning, write_stdout, CliResult, Parsed,
};
use crate::print_subcommand_help;
use passdown::hook_input::{parse_hook_json, HookInputError};
use passdown::hooks::{
    classify_hook_tool, classify_note_match_source, executable_exists, extract_targets,
    format_codex_pointer_with_bin_and_data_dir, format_command_binary, format_context_injection,
    format_data_dir_arg, format_fail_open, format_hold_once, is_cursor_env, is_cursor_payload,
    parse_hook_event, setup_hooks_in_file_with_data_dir, AgentKind, ExtractedTargets,
    NormalizedHookEvent, DEFAULT_HOOK_TIMEOUT_SECS,
};
use passdown::mcp::{serve_stdio, McpConfig};
use passdown::note::{CalendarDate, Label, Note, NoteId, PinKind, SourceKind, Status};
use passdown::project::{discover_repo, load_project, resolve_data_dir, RepoInfo};
use passdown::recall::{recall_blind_notes, MAX_CANDIDATE_NOTES, MAX_FALLBACK_MATCHES};
use passdown::receipts::{
    ExternalReceipt, ExternalReceiptCache, DEFAULT_RECEIPT_TTL_SECS, RECEIPTS_FILE_NAME,
};
use passdown::render::{render_outcome, OutputFormat};
use passdown::secrets::sanitize_or_redact_secret;
use passdown::store::{
    extra_notes_dirs, match_notes_exact_all, DeliveryLevel, DeliveryState, EventEntry, EventKind,
    EventLog, ExactMatchQuery, HoldSkipReason, MatchSource, NoteStore, ProjectLock, StoreError,
    ToolClass, MAX_NOTES_PER_TARGET,
};
use passdown::truth_check::{
    check_note, Audience, CheckOptions, CheckOutcome, ExternalSnapshot, Verdict,
};
use passdown::{parse_hook_payload, read_bounded, DEFAULT_MAX_HOOK_BYTES};
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

const HOLD_ONCE_MIN_LINES: usize = 200;
const HOLD_ONCE_MIN_BYTES: u64 = 10_240;
const HOOK_LOCK_TIMEOUT: Duration = Duration::from_millis(500);
const HOLD_ONCE_REPEAT_NOTICE: &str =
    "Read held once to show the map above. Repeat the read to open the full file.";
const CODEX_HOLD_ONCE_REPEAT_NOTICE: &str =
    "Read held once so you can view the map first. Repeat the read to open the full file.";

// ---------------------------------------------------------------------------
// 8. passdown hook (ALWAYS fail open)
// ---------------------------------------------------------------------------

struct HookArgs {
    agent: AgentKind,
    event: String,
    data_dir: Option<PathBuf>,
    today: Option<CalendarDate>,
    blind_review: bool,
    max_bytes: usize,
}

pub(crate) fn run_hook_os(raw_args: &[OsString]) -> ExitCode {
    let fallback_agent = raw_args
        .first()
        .and_then(|raw| raw.to_str())
        .and_then(|text| text.parse::<AgentKind>().ok())
        .unwrap_or(AgentKind::Claude);
    let fallback_event = raw_args.get(1).and_then(|raw| raw.to_str()).unwrap_or("");

    let parsed = match collect_args(raw_args.to_vec()).and_then(|args| parse_hook_args(&args)) {
        Ok(parsed) => parsed,
        Err((_, message)) => {
            write_stderr_warning(&format!("hook args failed open: {message}"));
            write_hook_stdout(&format_fail_open(fallback_agent, fallback_event));
            return ExitCode::SUCCESS;
        }
    };

    let response = execute_hook_fail_open(&parsed);
    write_hook_stdout(&response);
    ExitCode::SUCCESS
}

fn write_hook_stdout(response: &str) {
    let mut out = io::stdout().lock();
    if let Err(err) = out
        .write_all(response.as_bytes())
        .and_then(|()| out.write_all(b"\n"))
        .and_then(|()| out.flush())
    {
        write_stderr_warning(&format!("failed to write hook output: {err}"));
    }
}

struct HookContext<'a> {
    parsed: &'a HookArgs,
    ev: NormalizedHookEvent,
    repo: RepoInfo,
    today: CalendarDate,
    event_log: EventLog,
    deliveries_path: PathBuf,
    delivery: DeliveryState,
    pending_events: Vec<EventEntry>,
    tool_class: Option<ToolClass>,
    hold_skip_reason: Option<HoldSkipReason>,
    _project_lock: ProjectLock,
}

impl HookContext<'_> {
    fn fallback(&self) -> String {
        format_fail_open(self.parsed.agent, &self.ev.event_name)
    }

    fn set_hook_seen_tool_class(&mut self, tool_class: ToolClass) {
        self.tool_class = Some(tool_class);
        if let Some(first) = self
            .pending_events
            .first_mut()
            .filter(|entry| entry.kind == EventKind::HookSeen)
        {
            first.tool_class = Some(tool_class);
        }
    }

    fn set_hold_skip_reason(&mut self, reason: Option<HoldSkipReason>) {
        self.hold_skip_reason = reason;
        if let Some(reason) = reason {
            if let Some(first) = self
                .pending_events
                .first_mut()
                .filter(|entry| entry.kind == EventKind::HookSeen)
            {
                first.hold_skip_reason = Some(reason);
            }
        }
    }

    fn log(&mut self, kind: EventKind, note_id: Option<&str>, detail: String) {
        self.log_with_source(kind, note_id, detail, None);
    }

    fn log_with_source(
        &mut self,
        kind: EventKind,
        note_id: Option<&str>,
        detail: String,
        match_source: Option<MatchSource>,
    ) {
        let hold_skip_reason = if kind == EventKind::Silent {
            self.hold_skip_reason
        } else {
            None
        };
        self.pending_events.push(EventEntry {
            timestamp_unix: current_unix_secs(),
            kind,
            note_id: note_id.map(str::to_owned),
            agent: Some(self.parsed.agent.as_str().to_owned()),
            event: Some(self.ev.event_name.clone()),
            detail,
            tool_class: self.tool_class,
            match_source,
            hold_skip_reason,
        });
    }

    fn flush_events(&mut self) {
        if self.pending_events.is_empty() {
            return;
        }
        let batch = std::mem::take(&mut self.pending_events);
        if let Err(err) = self.event_log.append_batch_unlocked(&batch) {
            write_stderr_warning(&format!("failed to flush hook events: {err}"));
        }
    }
}

fn parse_hook_from_stdin(parsed: &HookArgs) -> Option<NormalizedHookEvent> {
    if is_cursor_env(|key| std::env::var(key).ok()) {
        return None;
    }
    let raw = read_bounded(io::stdin().lock(), parsed.max_bytes).ok()?;
    let raw_obj = parse_hook_json(&raw, parsed.max_bytes).ok()?;
    if is_cursor_payload(&raw_obj) {
        return None;
    }
    parse_hook_event(parsed.agent, &parsed.event, &raw, parsed.max_bytes).ok()
}

fn execute_hook_fail_open(parsed: &HookArgs) -> String {
    let Some(ev) = parse_hook_from_stdin(parsed) else {
        return format_fail_open(parsed.agent, &parsed.event);
    };
    let event_fallback = format_fail_open(parsed.agent, &ev.event_name);

    let Some(hint_dir) = ev.project_hint_dir.as_deref() else {
        return event_fallback;
    };
    let Ok(data_dir) = resolve_data_dir(parsed.data_dir.as_deref()) else {
        return event_fallback;
    };
    let Ok(Some((repo, cfg, paths))) = load_project(hint_dir, &data_dir) else {
        return event_fallback;
    };
    let Ok(today) = parsed.today.map_or_else(current_utc_date, Ok) else {
        return event_fallback;
    };

    let project_lock = match ProjectLock::acquire(&paths.state_dir, HOOK_LOCK_TIMEOUT) {
        Ok(lock) => lock,
        Err(err) => {
            write_stderr_warning(&format!("hook lock failed open: {err}"));
            return event_fallback;
        }
    };

    let event_log = EventLog::new(paths.state_dir.join("events.jsonl"));
    let deliveries_path = paths.state_dir.join("deliveries.json");
    let hook_seen_ts = current_unix_secs();
    record_hook_seen_marker_unlocked(&paths.state_dir, parsed.agent, hook_seen_ts);
    let mut pending_events = vec![EventEntry::new(
        hook_seen_ts,
        EventKind::HookSeen,
        None,
        Some(parsed.agent.as_str().to_owned()),
        Some(ev.event_name.clone()),
        format!("hook {} {}", parsed.agent.as_str(), ev.event_name),
    )];

    let delivery = match DeliveryState::load(&deliveries_path) {
        Ok(state) => state,
        Err(err @ (StoreError::Json(_) | StoreError::StateTooLarge { .. })) => {
            let corrupt_backup = paths.state_dir.join("deliveries.json.corrupt");
            let moved_note = match std::fs::rename(&deliveries_path, &corrupt_backup) {
                Ok(()) => "moved aside to deliveries.json.corrupt",
                Err(_) => "could not move corrupt file aside",
            };
            write_stderr_warning(&format!("corrupt delivery state ({moved_note}): {err}"));
            pending_events.push(EventEntry::new(
                current_unix_secs(),
                EventKind::Error,
                None,
                Some(parsed.agent.as_str().to_owned()),
                Some(ev.event_name.clone()),
                format!("corrupt delivery state ({moved_note}): {err}"),
            ));
            let _ = event_log.append_batch_unlocked(&pending_events);
            // Skip the triggering event for all hook events (not only PreToolUse):
            // failing open avoids duplicate delivery while resetting corrupt state.
            return event_fallback;
        }
        Err(err) => {
            write_stderr_warning(&format!("failed to read delivery state: {err}"));
            pending_events.push(EventEntry::new(
                current_unix_secs(),
                EventKind::Error,
                None,
                Some(parsed.agent.as_str().to_owned()),
                Some(ev.event_name.clone()),
                format!("failed to read delivery state: {err}"),
            ));
            let _ = event_log.append_batch_unlocked(&pending_events);
            return event_fallback;
        }
    };

    let mut ctx = HookContext {
        parsed,
        ev,
        repo,
        today,
        event_log,
        deliveries_path,
        delivery,
        pending_events,
        tool_class: None,
        hold_skip_reason: None,
        _project_lock: project_lock,
    };

    let response = execute_hook_with_ctx(
        &mut ctx,
        paths.notes_dir,
        paths.state_dir,
        cfg.external_notes_dir.as_deref(),
    );
    ctx.flush_events();
    response
}

fn execute_hook_with_ctx(
    ctx: &mut HookContext<'_>,
    notes_dir: PathBuf,
    state_dir: PathBuf,
    external_notes_dir: Option<&str>,
) -> String {
    if ctx.ev.is_compaction {
        ctx.set_hook_seen_tool_class(ToolClass::Prompt);
        if ctx.ev.has_session_id {
            ctx.delivery.reset_session(&ctx.ev.session_id);
            if let Err(err) = ctx.delivery.save(&ctx.deliveries_path) {
                ctx.log(
                    EventKind::Error,
                    None,
                    format!("failed to persist compaction reset: {err}"),
                );
            }
        }
        return ctx.fallback();
    }

    let store = NoteStore::new(notes_dir, state_dir);
    let extra_dirs = extra_notes_dirs(&ctx.repo.worktree_root, external_notes_dir);
    let load_report = match store.load_all_layered(&extra_dirs) {
        Ok(report) => report,
        Err(err) => {
            ctx.log(
                EventKind::Error,
                None,
                format!("failed to load notes: {err}"),
            );
            return ctx.fallback();
        }
    };

    let targets = extract_targets(&ctx.ev, Some(&ctx.repo.worktree_root));
    ctx.set_hook_seen_tool_class(classify_hook_tool(&ctx.ev, &targets));
    match try_hold_once_for_large_read(ctx, &targets, &load_report.notes) {
        HoldOnceOutcome::Held(held) => return held,
        HoldOnceOutcome::Skipped(reason) => ctx.set_hold_skip_reason(reason),
    }
    // Live probes confirmed Antigravity ignores PreToolUse context and Codex ignores
    // PreToolUse additionalContext with permissionDecision "allow"; skip general delivery
    // here so deliveries.json is not consumed before PostToolUse.
    if matches!(ctx.parsed.agent, AgentKind::Agy | AgentKind::Codex)
        && ctx.ev.event_name == "PreToolUse"
    {
        return ctx.fallback();
    }
    deliver_general_hook_notes(ctx, &targets, &load_report.notes, &store, &extra_dirs)
}

enum HoldOnceOutcome {
    Held(String),
    Skipped(Option<HoldSkipReason>),
}

/// Hold an unranged large-file `PreToolUse` read once to surface matching
/// `map` notes before the full file is opened.
///
/// Ordering policy across `UserPromptSubmit` / `PreInvocation` and `PreToolUse`:
/// - When a matching `map` note was already delivered in the same
///   `(session_id, agent_key)` (for example via `UserPromptSubmit` full body on
///   Claude, `PreInvocation` full body on Antigravity, or `UserPromptSubmit`
///   pointer + `passdown show` instruction on Codex), `hold_once` is suppressed
///   with [`HoldSkipReason::AlreadyShown`].
/// - When `UserPromptSubmit` did not deliver that `map` note, the first
///   unranged large-file `PreToolUse` read triggers `hold_once`, and any repeat
///   read of the same file in the same `(session_id, agent_key)` checks
///   [`DeliveryState::was_held_once`] before [`DeliveryState::should_show`] so
///   it reports [`HoldSkipReason::AlreadyHeld`].
fn try_hold_once_for_large_read(
    ctx: &mut HookContext<'_>,
    targets: &ExtractedTargets,
    all_notes: &[Note],
) -> HoldOnceOutcome {
    if ctx.ev.event_name != "PreToolUse" {
        return HoldOnceOutcome::Skipped(None);
    }
    let Some(rel_path) = targets.local_read_path.as_deref() else {
        return HoldOnceOutcome::Skipped(None);
    };
    if !ctx.ev.has_session_id {
        return HoldOnceOutcome::Skipped(Some(HoldSkipReason::NoSessionId));
    }
    if !is_large_local_file(&ctx.repo.worktree_root, rel_path) {
        return HoldOnceOutcome::Skipped(Some(HoldSkipReason::NotLargeFile));
    }

    let map_notes: Vec<Note> = all_notes
        .iter()
        .filter(|note| note.header.label == Label::Map && note.header.status != Status::Withdrawn)
        .cloned()
        .collect();
    if map_notes.is_empty() {
        return HoldOnceOutcome::Skipped(Some(HoldSkipReason::NoMapNotes));
    }

    let map_query = ExactMatchQuery {
        paths: vec![rel_path.to_owned()],
        ..ExactMatchQuery::default()
    };
    let matching = match_notes_exact_all(&map_notes, &map_query);
    if matching.is_empty() {
        return HoldOnceOutcome::Skipped(Some(HoldSkipReason::NoMapNotes));
    }
    if ctx
        .delivery
        .was_held_once(&ctx.ev.session_id, &ctx.ev.agent_key, rel_path)
    {
        return HoldOnceOutcome::Skipped(Some(HoldSkipReason::AlreadyHeld));
    }
    let outcomes = match collect_hold_once_outcomes(ctx, matching) {
        Ok(outcomes) => outcomes,
        Err(reason) => return HoldOnceOutcome::Skipped(Some(reason)),
    };

    let Some(map_text) =
        format_hold_map_text(ctx.parsed.agent, &outcomes, ctx.parsed.data_dir.as_deref())
    else {
        return HoldOnceOutcome::Skipped(Some(HoldSkipReason::NoValidBody));
    };
    if !ctx
        .delivery
        .check_and_mark_hold_once(&ctx.ev.session_id, &ctx.ev.agent_key, rel_path)
    {
        return HoldOnceOutcome::Skipped(Some(HoldSkipReason::AlreadyHeld));
    }
    for outcome in &outcomes {
        let level = delivery_level(ctx.parsed.agent, outcome);
        ctx.delivery.mark_shown_level(
            &ctx.ev.session_id,
            &ctx.ev.agent_key,
            outcome.note_id.as_str(),
            level,
        );
    }
    if let Err(err) = ctx.delivery.save(&ctx.deliveries_path) {
        ctx.log(
            EventKind::Error,
            None,
            format!("failed to save hold-once state: {err}"),
        );
        return HoldOnceOutcome::Skipped(Some(HoldSkipReason::SaveFailed));
    }

    for outcome in &outcomes {
        let level = delivery_level(ctx.parsed.agent, outcome);
        let safe_path = sanitize_or_redact_secret("path", rel_path, 160, "[redacted]");
        ctx.log_with_source(
            EventKind::Shown,
            Some(outcome.note_id.as_str()),
            format!("delivery={} hold-once map for {safe_path}", level.as_str()),
            Some(MatchSource::HoldOnceMap),
        );
    }
    HoldOnceOutcome::Held(format_hold_once(ctx.parsed.agent, &map_text))
}

fn collect_hold_once_outcomes(
    ctx: &HookContext<'_>,
    matching: Vec<&Note>,
) -> Result<Vec<CheckOutcome>, HoldSkipReason> {
    let opts = build_hook_check_options(ctx, &[]);
    let mut outcomes = Vec::new();
    let mut any_already_shown = false;
    for note in matching {
        let outcome = evaluate_single_hook_outcome(ctx, note, &opts);
        if outcome.body.is_none() {
            continue;
        }
        let level = delivery_level(ctx.parsed.agent, &outcome);
        if ctx.delivery.should_show(
            &ctx.ev.session_id,
            &ctx.ev.agent_key,
            note.header.id.as_str(),
            level,
        ) {
            outcomes.push(outcome);
            if outcomes.len() >= MAX_NOTES_PER_TARGET {
                break;
            }
        } else {
            any_already_shown = true;
        }
    }
    if outcomes.is_empty() {
        Err(if any_already_shown {
            HoldSkipReason::AlreadyShown
        } else {
            HoldSkipReason::NoValidBody
        })
    } else {
        Ok(outcomes)
    }
}

fn format_hold_map_text(
    agent: AgentKind,
    outcomes: &[CheckOutcome],
    data_dir: Option<&Path>,
) -> Option<String> {
    match agent {
        AgentKind::Codex => {
            let bin_cmd = resolve_display_passdown_bin();
            let data_dir_suffix = data_dir
                .and_then(|dir| format_data_dir_arg(dir).ok())
                .map_or_else(String::new, |quoted| format!(" --data-dir {quoted}"));
            let cmds: Vec<String> = outcomes
                .iter()
                .map(|o| format!("`{bin_cmd} show {}{data_dir_suffix}`", o.note_id.as_str()))
                .collect();
            if cmds.is_empty() {
                return None;
            }
            Some(format!(
                "Passdown has a map note for this file. Run {} to read the map before reading the full file.\n\n{CODEX_HOLD_ONCE_REPEAT_NOTICE}",
                cmds.join(", ")
            ))
        }
        AgentKind::Claude | AgentKind::Agy => {
            let rendered: Vec<String> = outcomes
                .iter()
                .filter_map(|o| render_outcome(o, OutputFormat::Framed).ok())
                .filter(|s| !s.is_empty())
                .collect();
            if rendered.is_empty() {
                None
            } else {
                Some(format!(
                    "{}\n{HOLD_ONCE_REPEAT_NOTICE}",
                    rendered.join("\n")
                ))
            }
        }
    }
}

fn delivery_level(agent: AgentKind, outcome: &CheckOutcome) -> DeliveryLevel {
    if agent == AgentKind::Codex {
        // Codex hooks emit pointer-only instructions (`passdown show <id>`) without raw note bodies.
        DeliveryLevel::PointersOnly
    } else if outcome.body.is_some() {
        DeliveryLevel::FullBody
    } else {
        DeliveryLevel::PointersOnly
    }
}

fn deliver_general_hook_notes(
    ctx: &mut HookContext<'_>,
    targets: &ExtractedTargets,
    all_notes: &[Note],
    store: &NoteStore,
    extra_dirs: &[PathBuf],
) -> String {
    if ctx.ev.agent == AgentKind::Agy
        && ctx.ev.event_name == "PostToolUse"
        && ctx
            .ev
            .overwrite_base_text
            .as_deref()
            .is_none_or(str::is_empty)
    {
        ctx.log(
            EventKind::Silent,
            None,
            "agy PostToolUse missing overwrite base text".to_owned(),
        );
        return ctx.fallback();
    }

    let query = build_hook_query(ctx, targets);
    let blind_pool: Vec<Note>;
    let mut matched = match_notes_exact_all(all_notes, &query);
    let mut used_blind_recall = false;
    if matched.is_empty() && is_blind_recall_event(&ctx.ev) {
        if let Some(prompt) = targets.prompt_text.as_deref() {
            let candidates: &[Note] = if query.include_handoff {
                all_notes
            } else {
                blind_pool = all_notes
                    .iter()
                    .filter(|note| {
                        note.header.status != Status::Withdrawn
                            && note.header.label != Label::Handoff
                    })
                    .take(MAX_CANDIDATE_NOTES)
                    .cloned()
                    .collect();
                &blind_pool
            };
            let hits = recall_blind_notes(candidates, prompt, MAX_FALLBACK_MATCHES);
            if !hits.is_empty() {
                matched = hits.into_iter().map(|hit| hit.note).collect();
                used_blind_recall = true;
            }
        }
    }
    if matched.is_empty() {
        ctx.log(EventKind::Silent, None, "no matching notes".to_owned());
        return ctx.fallback();
    }

    let snapshots = collect_hook_external_snapshots(&ctx.ev, &matched);
    let now_unix = current_unix_secs();
    let (selected, receipt_updates) =
        select_hook_outcomes_and_receipts(ctx, store, extra_dirs, &matched, &snapshots, now_unix);

    if !receipt_updates.is_empty() {
        save_codex_receipts(ctx, store.state_dir(), &receipt_updates, now_unix);
    }

    if selected.is_empty() {
        ctx.log(
            EventKind::Silent,
            None,
            "no unshown matching notes".to_owned(),
        );
        return ctx.fallback();
    }

    let matched_notes: Vec<&Note> = selected.iter().map(|(note, _, _)| *note).collect();
    let outcomes: Vec<CheckOutcome> = selected.iter().map(|(_, o, _)| o.clone()).collect();
    let levels: Vec<DeliveryLevel> = selected.iter().map(|(_, _, lvl)| *lvl).collect();

    let Some(response) = format_hook_delivery_response(ctx, &query, &matched_notes, &outcomes)
    else {
        return ctx.fallback();
    };
    let match_sources: Vec<Option<MatchSource>> = if used_blind_recall {
        vec![Some(MatchSource::SemanticLexical); matched_notes.len()]
    } else {
        matched_notes
            .iter()
            .map(|note| classify_note_match_source(note, targets, &query))
            .collect()
    };
    record_hook_deliveries(ctx, &outcomes, &levels, &match_sources);
    response
}

fn is_blind_recall_event(ev: &NormalizedHookEvent) -> bool {
    ev.event_name == "UserPromptSubmit"
        || (ev.agent == AgentKind::Agy && ev.event_name == "PreInvocation")
}

enum ReceiptUpdate {
    Upsert(ExternalReceipt),
    Remove(NoteId),
}

fn select_hook_outcomes_and_receipts<'a>(
    ctx: &HookContext<'_>,
    store: &NoteStore,
    extra_dirs: &[PathBuf],
    matched: &[&'a Note],
    snapshots: &[ExternalSnapshot],
    now_unix: u64,
) -> (
    Vec<(&'a Note, CheckOutcome, DeliveryLevel)>,
    Vec<ReceiptUpdate>,
) {
    let is_blind_or_reviewer = ctx.parsed.blind_review || ctx.ev.is_reviewer;
    let track_codex_receipts = ctx.parsed.agent == AgentKind::Codex
        && ctx.ev.event_name == "PostToolUse"
        && !ctx.ev.is_search_web
        && !is_blind_or_reviewer
        && !snapshots.is_empty();
    let mut receipt_updates: Vec<ReceiptUpdate> = Vec::new();
    let opts = build_hook_check_options(ctx, snapshots);
    let mut selected: Vec<(&'a Note, CheckOutcome, DeliveryLevel)> = Vec::new();

    for &note in matched {
        let already_full_shown = ctx.ev.has_session_id
            && ctx.delivery.was_shown(
                &ctx.ev.session_id,
                &ctx.ev.agent_key,
                note.header.id.as_str(),
            );
        if already_full_shown {
            if track_codex_receipts && note_has_snapshot(note, snapshots) {
                let outcome = evaluate_single_hook_outcome(ctx, note, &opts);
                record_codex_receipt_update(
                    store,
                    extra_dirs,
                    note,
                    &outcome.verdict,
                    now_unix,
                    &mut receipt_updates,
                );
            }
            continue;
        }
        let outcome = evaluate_single_hook_outcome(ctx, note, &opts);
        if track_codex_receipts && note_has_snapshot(note, snapshots) {
            record_codex_receipt_update(
                store,
                extra_dirs,
                note,
                &outcome.verdict,
                now_unix,
                &mut receipt_updates,
            );
        }
        if matches!(outcome.verdict, Verdict::Withdrawn) {
            continue;
        }
        if selected.len() >= MAX_NOTES_PER_TARGET {
            if track_codex_receipts {
                continue;
            }
            break;
        }
        let level = delivery_level(ctx.parsed.agent, &outcome);
        if ctx.ev.has_session_id
            && !ctx.delivery.should_show(
                &ctx.ev.session_id,
                &ctx.ev.agent_key,
                outcome.note_id.as_str(),
                level,
            )
        {
            continue;
        }
        selected.push((note, outcome, level));
        if selected.len() >= MAX_NOTES_PER_TARGET && !track_codex_receipts {
            break;
        }
    }

    (selected, receipt_updates)
}

fn build_hook_query(ctx: &HookContext<'_>, targets: &ExtractedTargets) -> ExactMatchQuery {
    let include_handoff = (ctx.ev.event_name == "SessionStart"
        || (ctx.ev.agent == AgentKind::Agy
            && ctx.ev.event_name == "PreInvocation"
            && ctx.ev.prompt_text.is_some())
        || ctx.ev.event_name == "UserPromptSubmit")
        && !ctx.ev.is_helper
        && !ctx.ev.is_reviewer
        && !ctx.parsed.blind_review
        && ctx
            .repo
            .branch
            .as_deref()
            .is_some_and(|b| !b.is_empty() && b != "main" && b != "master");

    ExactMatchQuery {
        paths: targets.paths.clone(),
        urls: targets.urls.clone(),
        commands: targets.commands.clone(),
        errors: targets.errors.clone(),
        prompt_text: targets.prompt_text.clone(),
        branch: ctx.repo.branch.clone(),
        include_handoff,
    }
}

fn build_hook_check_options<'a>(
    ctx: &'a HookContext<'_>,
    snapshots: &'a [ExternalSnapshot],
) -> CheckOptions<'a> {
    CheckOptions {
        repo_root: Some(&ctx.repo.worktree_root),
        today: ctx.today,
        audience: Audience::SelfAuthor,
        blind_review: ctx.parsed.blind_review || ctx.ev.is_reviewer,
        external_snapshots: snapshots,
    }
}

fn evaluate_single_hook_outcome(
    ctx: &HookContext<'_>,
    note: &Note,
    opts: &CheckOptions<'_>,
) -> CheckOutcome {
    let mut outcome = check_note(note, opts);
    if ctx.ev.is_search_web && !matches!(outcome.verdict, Verdict::Withdrawn | Verdict::MarkedWrong)
    {
        outcome.verdict = Verdict::PointersOnly {
            reason: "web search summary is unstable; open the page directly to verify".to_owned(),
        };
        outcome.body = None;
    }
    outcome
}

fn format_hook_delivery_response(
    ctx: &HookContext<'_>,
    query: &ExactMatchQuery,
    matched_notes: &[&Note],
    outcomes: &[CheckOutcome],
) -> Option<String> {
    match ctx.parsed.agent {
        AgentKind::Codex => {
            let ids: Vec<NoteId> = outcomes.iter().map(|o| o.note_id.clone()).collect();
            let target_label = select_codex_target_label(matched_notes, query);
            let bin_cmd = resolve_display_passdown_bin();
            Some(format_codex_pointer_with_bin_and_data_dir(
                &ctx.ev.event_name,
                &ids,
                target_label,
                ctx.parsed.blind_review || ctx.ev.is_reviewer,
                &bin_cmd,
                ctx.parsed.data_dir.as_deref(),
            ))
        }
        AgentKind::Claude | AgentKind::Agy => {
            if ctx.ev.agent == AgentKind::Agy
                && ctx.ev.event_name == "PostToolUse"
                && ctx
                    .ev
                    .overwrite_base_text
                    .as_deref()
                    .is_none_or(str::is_empty)
            {
                return None;
            }
            let rendered: Vec<String> = outcomes
                .iter()
                .filter_map(|o| render_outcome(o, OutputFormat::Framed).ok())
                .filter(|s| !s.is_empty())
                .collect();
            if rendered.is_empty() {
                return None;
            }
            let joined = rendered.join("\n");
            Some(format_context_injection(
                ctx.ev.agent,
                &ctx.ev.event_name,
                &joined,
                ctx.ev.overwrite_base_text.as_deref(),
            ))
        }
    }
}

fn record_hook_deliveries(
    ctx: &mut HookContext<'_>,
    outcomes: &[CheckOutcome],
    levels: &[DeliveryLevel],
    match_sources: &[Option<MatchSource>],
) {
    if ctx.ev.has_session_id {
        for (outcome, &level) in outcomes.iter().zip(levels.iter()) {
            ctx.delivery.mark_shown_level(
                &ctx.ev.session_id,
                &ctx.ev.agent_key,
                outcome.note_id.as_str(),
                level,
            );
        }
        if let Err(err) = ctx.delivery.save(&ctx.deliveries_path) {
            ctx.log(
                EventKind::Error,
                None,
                format!("failed to save delivery state: {err}"),
            );
        }
    }
    for ((outcome, &level), &match_source) in
        outcomes.iter().zip(levels.iter()).zip(match_sources.iter())
    {
        ctx.log_with_source(
            EventKind::Shown,
            Some(outcome.note_id.as_str()),
            format!(
                "verdict={} delivery={}",
                outcome.verdict.as_str(),
                level.as_str()
            ),
            match_source,
        );
    }
}

fn note_has_snapshot(note: &Note, snapshots: &[ExternalSnapshot]) -> bool {
    note.header.sources.iter().any(|src| {
        src.kind == SourceKind::External
            && snapshots.iter().any(|snap| snap.location == src.location)
    })
}

fn record_codex_receipt_update(
    store: &NoteStore,
    extra_dirs: &[PathBuf],
    note: &Note,
    verdict: &Verdict,
    now_unix: u64,
    out: &mut Vec<ReceiptUpdate>,
) {
    if !matches!(verdict, Verdict::Valid | Verdict::FileChangedSince { .. }) {
        out.push(ReceiptUpdate::Remove(note.header.id.clone()));
        return;
    }
    let Ok(Some((disk_note, note_sha256))) =
        store.load_by_id_layered_for_audience_with_sha256(&note.header.id, extra_dirs, false)
    else {
        return;
    };
    if disk_note != *note {
        return;
    }
    if let Some(receipt) = ExternalReceipt::from_outcome(
        note,
        &note_sha256,
        verdict,
        now_unix,
        DEFAULT_RECEIPT_TTL_SECS,
    ) {
        out.push(ReceiptUpdate::Upsert(receipt));
    }
}

fn save_codex_receipts(
    ctx: &mut HookContext<'_>,
    state_dir: &Path,
    updates: &[ReceiptUpdate],
    now_unix: u64,
) {
    let path = state_dir.join(RECEIPTS_FILE_NAME);
    let mut cache = ExternalReceiptCache::load_fail_open(&path, now_unix);
    let mut changed = false;
    for update in updates {
        match update {
            ReceiptUpdate::Upsert(receipt) => {
                cache.upsert(receipt.clone(), now_unix);
                changed = true;
            }
            ReceiptUpdate::Remove(note_id) => {
                changed |= cache.remove(note_id);
            }
        }
    }
    if !changed {
        return;
    }
    if let Err(err) = cache.save(&path, now_unix) {
        ctx.log(
            EventKind::Error,
            None,
            format!("failed to save external receipts: {err}"),
        );
    }
}

fn collect_hook_external_snapshots(
    ev: &NormalizedHookEvent,
    notes: &[&Note],
) -> Vec<ExternalSnapshot> {
    if ev.event_name != "PostToolUse" || ev.is_search_web {
        return Vec::new();
    }
    let Some(fetch_url) = ev.fetch_url.as_deref() else {
        return Vec::new();
    };
    let fetch_norm = fetch_url.trim().trim_end_matches('/');
    if fetch_norm.is_empty() {
        return Vec::new();
    }
    let Some(result_text) = ev.tool_result_text.as_deref() else {
        return Vec::new();
    };

    let mut snapshots = Vec::new();
    for note in notes {
        for source in &note.header.sources {
            if source.kind != SourceKind::External {
                continue;
            }
            let src_norm = source.location.trim().trim_end_matches('/');
            if src_norm == fetch_norm
                && !snapshots
                    .iter()
                    .any(|s: &ExternalSnapshot| s.location == source.location)
            {
                snapshots.push(ExternalSnapshot {
                    location: source.location.clone(),
                    text: result_text.to_owned(),
                    version: ev.tool_result_version.clone(),
                });
            }
        }
    }
    snapshots
}

fn select_codex_target_label(matched_notes: &[&Note], query: &ExactMatchQuery) -> &'static str {
    let mut relevant_kind: Option<PinKind> = None;
    let mut relevant_mixed = false;
    let mut any_kind: Option<PinKind> = None;
    let mut any_mixed = false;

    for note in matched_notes {
        for pin in &note.header.pinned_to {
            record_pin_kind(pin.kind, &mut any_kind, &mut any_mixed);
            if pin_kind_relevant_to_query(pin.kind, note.header.label, query) {
                record_pin_kind(pin.kind, &mut relevant_kind, &mut relevant_mixed);
            }
        }
    }

    let chosen = if relevant_mixed {
        None
    } else if relevant_kind.is_some() {
        relevant_kind
    } else if any_mixed {
        None
    } else {
        any_kind
    };

    match chosen {
        Some(PinKind::File) => "this file",
        Some(PinKind::Folder) => "this folder",
        Some(PinKind::Glob) => "this path pattern",
        Some(PinKind::Document) => "this document",
        Some(PinKind::WebPage) => "this web page",
        Some(PinKind::Command) => "this command",
        Some(PinKind::Workflow) => "this workflow",
        Some(PinKind::Branch) => "this branch",
        None => "this target",
    }
}

fn record_pin_kind(kind: PinKind, slot: &mut Option<PinKind>, mixed: &mut bool) {
    match *slot {
        None => *slot = Some(kind),
        Some(existing) if existing != kind => *mixed = true,
        Some(_) => {}
    }
}

fn pin_kind_relevant_to_query(kind: PinKind, label: Label, query: &ExactMatchQuery) -> bool {
    match kind {
        PinKind::File => !query.paths.is_empty() || query.prompt_text.is_some(),
        PinKind::Folder | PinKind::Glob => !query.paths.is_empty(),
        PinKind::Document => {
            !query.paths.is_empty() || !query.urls.is_empty() || query.prompt_text.is_some()
        }
        PinKind::WebPage => !query.urls.is_empty() || query.prompt_text.is_some(),
        PinKind::Command | PinKind::Workflow => {
            !query.commands.is_empty() || !query.errors.is_empty()
        }
        PinKind::Branch => query.include_handoff && label == Label::Handoff,
    }
}

fn is_large_local_file(repo_root: &Path, rel_path: &str) -> bool {
    let Ok(canon_target) = resolve_repo_file_checked(repo_root, rel_path) else {
        return false;
    };
    let Ok(meta) = fs::metadata(&canon_target) else {
        return false;
    };
    if meta.len() >= HOLD_ONCE_MIN_BYTES {
        return true;
    }
    let Ok(file) = fs::File::open(&canon_target) else {
        return false;
    };
    let mut buf = Vec::new();
    if file
        .take(HOLD_ONCE_MIN_BYTES)
        .read_to_end(&mut buf)
        .is_err()
    {
        return false;
    }
    count_lines_bytes(&buf) >= HOLD_ONCE_MIN_LINES
}

fn count_lines_bytes(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    let mut newlines = 0usize;
    for &b in bytes {
        if b == b'\n' {
            newlines += 1;
        }
    }
    if bytes.last() == Some(&b'\n') {
        newlines
    } else {
        newlines + 1
    }
}

fn parse_hook_args(args: &[String]) -> CliResult<HookArgs> {
    let Some(agent_raw) = args.first() else {
        return Err(usage_err(
            "usage: passdown hook <claude|agy|codex> <event> [options]",
        ));
    };
    let agent: AgentKind = agent_raw
        .parse()
        .map_err(|err: passdown::hooks::ParseAgentError| usage_err(err.to_string()))?;
    let Some(event_raw) = args.get(1) else {
        return Err(usage_err(
            "usage: passdown hook <claude|agy|codex> <event> [options]",
        ));
    };

    let mut parsed = HookArgs {
        agent,
        event: event_raw.clone(),
        data_dir: None,
        today: None,
        blind_review: false,
        max_bytes: DEFAULT_MAX_HOOK_BYTES,
    };

    let expected_marker = format!("passdown-hook:{}", agent.as_str());
    let mut i = 2usize;
    while let Some(arg) = args.get(i) {
        if arg == "#"
            && args.get(i + 1).map(String::as_str) == Some(expected_marker.as_str())
            && i + 2 == args.len()
        {
            break;
        }
        match arg.as_str() {
            "--data-dir" => {
                parsed.data_dir = Some(PathBuf::from(next_arg(args, &mut i, "--data-dir")?));
            }
            "--today" => parsed.today = Some(parse_date_arg(next_arg(args, &mut i, "--today")?)?),
            "--blind-review" => parsed.blind_review = true,
            "--max-bytes" => {
                let raw = next_arg(args, &mut i, "--max-bytes")?;
                parsed.max_bytes = raw
                    .parse::<usize>()
                    .map_err(|_| invalid_value_err("--max-bytes", raw))?;
            }
            other => {
                return Err(unknown_arg_err("hook", other));
            }
        }
        i += 1;
    }
    Ok(parsed)
}

// ---------------------------------------------------------------------------
// 9. passdown setup-hooks
// ---------------------------------------------------------------------------

struct SetupHooksArgs {
    agent: Option<AgentKind>,
    settings: Option<PathBuf>,
    bin: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    timeout: u64,
    uninstall: bool,
}

fn resolve_display_passdown_bin() -> String {
    if executable_exists("passdown", None) {
        return "passdown".to_owned();
    }
    std::env::current_exe()
        .ok()
        .and_then(|exe| format_command_binary(&exe).ok())
        .unwrap_or_else(|| "passdown".to_owned())
}

pub(crate) fn run_setup_hooks(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_setup_hooks_args(args)? else {
        return print_subcommand_help("setup-hooks");
    };
    let agent = parsed
        .agent
        .ok_or_else(|| usage_err("missing required --agent <claude|agy|codex>"))?;
    let settings = parsed
        .settings
        .ok_or_else(|| usage_err("missing required --settings <path>"))?;
    let bin = if let Some(explicit) = parsed.bin {
        explicit
    } else if parsed.uninstall {
        PathBuf::new()
    } else {
        std::env::current_exe().map_err(|err| {
            (
                ExitCode::from(1),
                format!("cannot determine passdown binary path: {err}"),
            )
        })?
    };

    let abs_settings = if settings.is_absolute() {
        settings.clone()
    } else {
        std::env::current_dir().map_or_else(|_| settings.clone(), |cwd| cwd.join(&settings))
    };
    let base_dir = abs_settings
        .ancestors()
        .skip(1)
        .find(|anc| !anc.as_os_str().is_empty() && anc.is_dir())
        .and_then(|probe| discover_repo(probe).ok().flatten())
        .map(|repo| repo.worktree_root);
    if !parsed.uninstall && !executable_exists(&bin.to_string_lossy(), base_dir.as_deref()) {
        write_stderr_warning(&format!(
            "configured binary {} is not an executable file or not found on PATH",
            sanitize_or_redact_secret("bin", &bin.display().to_string(), 240, "[redacted]")
        ));
    }

    let result = setup_hooks_in_file_with_data_dir(
        agent,
        &settings,
        &bin,
        parsed.timeout,
        parsed.uninstall,
        parsed.data_dir.as_deref(),
    )
    .map_err(|err| usage_err(err.to_string()))?;
    let status = if result.changed {
        "changed"
    } else {
        "unchanged"
    };
    write_stdout(&format!("{}\nStatus: {status}\n", result.message))
}

fn parse_setup_hooks_args(args: &[String]) -> CliResult<Parsed<SetupHooksArgs>> {
    let mut parsed = SetupHooksArgs {
        agent: None,
        settings: None,
        bin: None,
        data_dir: None,
        timeout: DEFAULT_HOOK_TIMEOUT_SECS,
        uninstall: false,
    };
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        let (flag, inline) = split_flag_inline(arg);
        match flag {
            "--help" | "-h" => {
                reject_inline_value(flag, inline)?;
                return Ok(Parsed::Help);
            }
            "--agent" => {
                let raw = next_checked_arg_inline(args, &mut i, inline, "--agent", false)?;
                parsed.agent = Some(
                    raw.parse()
                        .map_err(|err: passdown::hooks::ParseAgentError| {
                            usage_err(err.to_string())
                        })?,
                );
            }
            "--settings" => {
                parsed.settings = Some(PathBuf::from(next_checked_arg_inline(
                    args,
                    &mut i,
                    inline,
                    "--settings",
                    false,
                )?));
            }
            "--bin" => {
                parsed.bin = Some(PathBuf::from(next_checked_arg_inline(
                    args, &mut i, inline, "--bin", false,
                )?));
            }
            "--data-dir" => {
                parsed.data_dir = Some(PathBuf::from(next_checked_arg_inline(
                    args,
                    &mut i,
                    inline,
                    "--data-dir",
                    false,
                )?));
            }
            "--timeout" => {
                let raw = next_checked_arg_inline(args, &mut i, inline, "--timeout", false)?;
                parsed.timeout = raw
                    .parse::<u64>()
                    .map_err(|_| invalid_value_err("--timeout", raw))?;
            }
            "--uninstall" => {
                reject_inline_value(flag, inline)?;
                parsed.uninstall = true;
            }
            other => {
                return Err(unknown_arg_err("setup-hooks", other));
            }
        }
        i += 1;
    }
    Ok(Parsed::Value(parsed))
}

// ---------------------------------------------------------------------------
// 10. passdown inspect-hook (preserved)
// ---------------------------------------------------------------------------

pub(crate) fn run_inspect_hook(args: &[String]) -> CliResult<()> {
    let Parsed::Value(max_bytes) = parse_max_bytes(args)? else {
        return print_subcommand_help("inspect-hook");
    };
    let raw =
        read_bounded(io::stdin().lock(), max_bytes).map_err(|err| usage_err(err.to_string()))?;
    let envelope = parse_hook_payload(&raw, max_bytes).map_err(|err| match err {
        HookInputError::DuplicateKey(key) => {
            let safe_key = sanitize_or_redact_secret("json_key", &key, 120, "[redacted]");
            usage_err(format!(
                "hook payload contains duplicate JSON key {safe_key:?}"
            ))
        }
        other => usage_err(other.to_string()),
    })?;
    let output = serde_json::to_string(&envelope).map_err(|err| {
        (
            ExitCode::from(1),
            format!("failed to serialize output: {err}"),
        )
    })?;
    write_stdout(&format!("{output}\n"))
}

fn parse_max_bytes(args: &[String]) -> CliResult<Parsed<usize>> {
    match args {
        [] => Ok(Parsed::Value(DEFAULT_MAX_HOOK_BYTES)),
        [flag] if matches!(flag.as_str(), "--help" | "-h") => Ok(Parsed::Help),
        [raw] => {
            let (flag, inline) = split_flag_inline(raw);
            if flag == "--max-bytes" {
                let value = inline.ok_or_else(|| usage_err("missing value for --max-bytes"))?;
                return value
                    .parse::<usize>()
                    .map(Parsed::Value)
                    .map_err(|_| invalid_value_err("--max-bytes", value));
            }
            Err(usage_err("usage: passdown inspect-hook [--max-bytes <N>]"))
        }
        [flag, value] if flag == "--max-bytes" => value
            .parse::<usize>()
            .map(Parsed::Value)
            .map_err(|_| invalid_value_err("--max-bytes", value)),
        _ => Err(usage_err("usage: passdown inspect-hook [--max-bytes <N>]")),
    }
}

// ---------------------------------------------------------------------------
// 11. passdown mcp
// ---------------------------------------------------------------------------

struct McpArgs {
    repo: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    today: Option<CalendarDate>,
}

pub(crate) fn run_mcp(args: &[String]) -> CliResult<()> {
    let Parsed::Value(parsed) = parse_mcp_args(args)? else {
        return print_subcommand_help("mcp");
    };
    let repo_dir = resolve_repo_dir(parsed.repo.as_deref())?;
    let config = McpConfig::new(repo_dir, parsed.data_dir, parsed.today);
    serve_stdio(io::stdin().lock(), io::stdout().lock(), &config)
        .map_err(|err| (ExitCode::from(1), format!("mcp stdio error: {err}")))
}

fn parse_mcp_args(args: &[String]) -> CliResult<Parsed<McpArgs>> {
    let mut parsed = McpArgs {
        repo: None,
        data_dir: None,
        today: None,
    };
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        let (flag, inline) = split_flag_inline(arg);
        match flag {
            "--help" | "-h" => {
                reject_inline_value(flag, inline)?;
                return Ok(Parsed::Help);
            }
            "--repo" => {
                parsed.repo = Some(PathBuf::from(next_checked_arg_inline(
                    args, &mut i, inline, "--repo", false,
                )?));
            }
            "--data-dir" => {
                parsed.data_dir = Some(PathBuf::from(next_checked_arg_inline(
                    args,
                    &mut i,
                    inline,
                    "--data-dir",
                    false,
                )?));
            }
            "--today" => {
                parsed.today = Some(parse_date_arg(next_checked_arg_inline(
                    args, &mut i, inline, "--today", false,
                )?)?);
            }
            other => {
                return Err(unknown_arg_err("mcp", other));
            }
        }
        i += 1;
    }
    Ok(Parsed::Value(parsed))
}
