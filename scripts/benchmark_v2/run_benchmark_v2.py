#!/usr/bin/env python3
"""Benchmark v2 runner: 4 arms across Claude Code and Codex CLI."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fixture_repo_v2 as fixture  # noqa: E402

ARMS_DEFAULT = ("raw", "drifted_claude_md", "claude_md_one_sentence_fix", "passdown")
AGENTS_DEFAULT = ("claude", "codex")
DEFAULT_OUTPUT = HERE / "results" / "latest.json"

_HOME_PREFIX = "/" + "ho" + "me/"
_USERS_PREFIX = "/" + "Us" + "ers/"
_BENCH_TMP_RE = re.compile(r"[^\s\"']*passdown-bench2-[A-Za-z0-9._-]+")
_VERDICT_RE = re.compile(r"\bverdict=([a-z_]+)")
_DELIVERY_RE = re.compile(r"\bdelivery=([a-z_]+)")


def resolve_agent_binary(agent: str, override: str | None = None) -> str:
    """Resolve `claude` or `codex` past `agent-launch` symlink wrappers."""
    if override:
        return os.path.abspath(override) if "/" in override else override
    exe_name = {"claude": "claude", "codex": "codex"}[agent]
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        if not directory:
            continue
        cand = Path(directory) / exe_name
        if not (cand.is_file() and os.access(cand, os.X_OK)):
            continue
        is_wrapper = False
        try:
            if cand.is_symlink() and Path(os.readlink(cand)).name == "agent-launch":
                is_wrapper = True
            elif cand.resolve().name == "agent-launch":
                is_wrapper = True
        except OSError:
            pass
        if not is_wrapper:
            return str(cand)
    return exe_name


def _host_homes() -> list[str]:
    """Return candidate host home directories even if `HOME` was redirected."""
    homes: list[str] = []
    try:
        cur_home = str(Path.home()).rstrip("/")
        if cur_home and cur_home != "/":
            homes.append(cur_home)
    except RuntimeError:
        pass
    try:
        import pwd

        pw_dir = pwd.getpwuid(os.getuid()).pw_dir.rstrip("/")
        if pw_dir and pw_dir != "/" and pw_dir not in homes:
            homes.append(pw_dir)
    except (ImportError, KeyError, OSError):
        pass
    return homes


def sanitize_text(text: str) -> str:
    """Strip local home paths, usernames, and benchmark temp dirs from strings."""
    cleaned = _BENCH_TMP_RE.sub("<WORKTREE>", text)
    for home in _host_homes():
        cleaned = cleaned.replace(home, "<HOME>")
        user = Path(home).name
        if user:
            cleaned = re.sub(rf"{re.escape(_HOME_PREFIX)}{re.escape(user)}\b", "<HOME>", cleaned)
    cleaned = re.sub(rf"{re.escape(_USERS_PREFIX)}[^/\s\"']+", "<HOME>", cleaned)
    return cleaned


def sanitize_obj(obj: Any) -> Any:
    """Recursively sanitize all strings inside a JSON-compatible object."""
    if isinstance(obj, str):
        return sanitize_text(obj)
    if isinstance(obj, list):
        return [sanitize_obj(v) for v in obj]
    if isinstance(obj, dict):
        return {str(k): sanitize_obj(v) for k, v in obj.items()}
    return obj


def build_schedule(
    tasks: list[fixture.TaskSpec],
    arms: list[str],
    agents: list[str],
    trials: int,
) -> list[tuple[str, int, fixture.TaskSpec, str]]:
    """Build interleaved `(agent, trial, task, arm)` schedule rotating arm and agent order."""
    pairs: list[tuple[str, int, fixture.TaskSpec, str]] = []
    n_arms = len(arms)
    n_agents = len(agents)
    for trial in range(1, trials + 1):
        for task_idx, task in enumerate(tasks):
            for agent_offset in range(n_agents):
                agent = agents[(task_idx + trial + agent_offset) % n_agents]
                for arm_idx in range(n_arms):
                    arm = arms[(task_idx + trial - 1 + arm_idx) % n_arms]
                    pairs.append((agent, trial, task, arm))
    return pairs


def prepare_isolated_codex_home(
    bench_dir: Path,
    source_codex_home: Path | None = None,
) -> Path:
    """Create an isolated `CODEX_HOME` containing only `auth.json` when present."""
    isolated = bench_dir / "codex-home"
    isolated.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(isolated, 0o700)
    if source_codex_home is None:
        env_home = os.environ.get("CODEX_HOME")
        source_codex_home = Path(env_home) if env_home else Path.home() / ".codex"
    src_auth = source_codex_home / "auth.json"
    if src_auth.is_file():
        dst_auth = isolated / "auth.json"
        shutil.copyfile(src_auth, dst_auth)
        os.chmod(dst_auth, 0o600)
    return isolated


def prepare_isolated_codex_user_home(bench_dir: Path) -> Path:
    """Create an empty isolated `HOME` for Codex so host `~/.agents/skills` are hidden."""
    isolated_home = bench_dir / "codex-user-home"
    isolated_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(isolated_home, 0o700)
    return isolated_home


def _build_agent_cmd(
    agent: str,
    binary: str,
    ws: Path,
    prompt: str,
    *,
    model: str | None = None,
) -> list[str]:
    if agent == "claude":
        cmd = [
            binary,
            "--setting-sources",
            "project",
            "--strict-mcp-config",
            "--permission-mode",
            "bypassPermissions",
            "--no-session-persistence",
            "--disallowedTools",
            "WebFetch,WebSearch",
            "--output-format",
            "stream-json",
            "--verbose",
            "-p",
            prompt,
        ]
        if model:
            cmd.extend(["--model", model])
        return cmd
    real_ws = os.path.realpath(ws)
    cmd = [
        binary,
        "-c",
        f'projects = {{ {json.dumps(real_ws, ensure_ascii=False)} = {{ trust_level = "trusted" }} }}',
        "exec",
        "--ignore-user-config",
        "--no-read-memories",
        "--web-search",
        "disabled",
        "-C",
        str(ws),
        "--json",
        "--ephemeral",
        "--dangerously-bypass-hook-trust",
        "--dangerously-bypass-approvals-and-sandbox",
    ]
    if model:
        cmd.extend(["-m", model])
    cmd.append(prompt)
    return cmd


def _apply_claude_result(out: dict[str, Any], payload: dict[str, Any]) -> None:
    out["is_error"] = bool(payload.get("is_error"))
    out["num_turns"] = payload.get("num_turns")
    out["duration_ms"] = payload.get("duration_ms")
    out["duration_api_ms"] = payload.get("duration_api_ms")
    out["total_cost_usd"] = payload.get("total_cost_usd")
    usage = payload.get("usage")
    if isinstance(usage, dict):
        out["input_tokens"] = usage.get("input_tokens")
        out["output_tokens"] = usage.get("output_tokens")
        out["cached_input_tokens"] = usage.get("cache_read_input_tokens")
        out["cache_creation_input_tokens"] = usage.get("cache_creation_input_tokens")
    model_usage = payload.get("modelUsage")
    if isinstance(model_usage, dict) and model_usage:
        out["model"] = sorted(str(k) for k in model_usage)[0]
    if out["is_error"]:
        out["error"] = str(payload.get("result") or "claude returned is_error=true")[:200]


def _parse_agent_json(agent: str, stdout: str) -> dict[str, Any]:
    tool_calls: dict[str, int] = {}
    tool_sequence: list[str] = []
    out: dict[str, Any] = {
        "is_error": False,
        "num_turns": None,
        "duration_ms": None,
        "duration_api_ms": None,
        "total_cost_usd": None,
        "input_tokens": None,
        "output_tokens": None,
        "cached_input_tokens": None,
        "cache_creation_input_tokens": None,
        "model": None,
        "tool_calls": tool_calls,
        "tool_sequence": tool_sequence,
        "error": None,
    }
    text = stdout.strip()
    if not text:
        out["error"] = f"empty {agent} json output"
        return out
    if agent == "claude":
        events: list[dict[str, Any]]
        try:
            single = json.loads(text)
        except json.JSONDecodeError:
            single = None
        if isinstance(single, dict):
            if single.get("type") in (None, "result"):
                _apply_claude_result(out, single)
                return out
            events = [single]
        else:
            events = []
            for line in text.splitlines():
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    evt = json.loads(stripped)
                except json.JSONDecodeError:
                    continue
                if isinstance(evt, dict):
                    events.append(evt)
        if not events:
            out["error"] = "invalid claude json output"
            return out
        saw_result = False
        for evt in events:
            evt_type = evt.get("type")
            if evt_type == "assistant":
                message = evt.get("message")
                content = message.get("content") if isinstance(message, dict) else None
                if isinstance(content, list):
                    for block in content:
                        if isinstance(block, dict) and block.get("type") == "tool_use":
                            name = block.get("name")
                            if isinstance(name, str) and name:
                                tool_calls[name] = tool_calls.get(name, 0) + 1
                                tool_sequence.append(name)
            elif evt_type == "result":
                saw_result = True
                _apply_claude_result(out, evt)
        if not saw_result:
            out["error"] = "missing result event in claude stream-json output"
        return out

    turns = 0
    in_tok = 0
    out_tok = 0
    cached_tok = 0
    saw_usage = False
    saw_json = False
    seen_tool_item_ids: set[str] = set()
    active_tool_item_ids: set[str] = set()
    seen_cmd_exec_ids: set[str] = set()
    nested_cmd_exec_ids: set[str] = set()
    for line in text.splitlines():
        try:
            evt = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(evt, dict):
            continue
        saw_json = True
        if not out["model"] and isinstance(evt.get("model"), str):
            out["model"] = evt["model"]
        evt_type = evt.get("type")
        if evt_type in ("item.started", "item.completed"):
            item = evt.get("item")
            if not isinstance(item, dict):
                continue
            item_type = item.get("type")
            item_id = item.get("id")
            if item_type == "tool_call":
                if evt_type == "item.started" and isinstance(item_id, str):
                    active_tool_item_ids.add(item_id)
                elif evt_type == "item.completed" and isinstance(item_id, str):
                    active_tool_item_ids.discard(item_id)
                tool_name = item.get("tool")
                if isinstance(tool_name, str) and tool_name:
                    if isinstance(item_id, str):
                        if item_id in seen_tool_item_ids:
                            continue
                        seen_tool_item_ids.add(item_id)
                    elif evt_type == "item.completed":
                        continue
                    tool_calls[tool_name] = tool_calls.get(tool_name, 0) + 1
                    tool_sequence.append(tool_name)
            elif item_type == "command_execution":
                if active_tool_item_ids:
                    if isinstance(item_id, str):
                        nested_cmd_exec_ids.add(item_id)
                    continue
                if isinstance(item_id, str):
                    if item_id in nested_cmd_exec_ids or item_id in seen_cmd_exec_ids:
                        continue
                    seen_cmd_exec_ids.add(item_id)
                elif evt_type == "item.completed":
                    continue
                tool_calls["command_execution"] = tool_calls.get("command_execution", 0) + 1
                tool_sequence.append("command_execution")
        elif evt_type == "turn.completed":
            turns += 1
            usage = evt.get("usage")
            if isinstance(usage, dict):
                saw_usage = True
                in_tok += int(usage.get("input_tokens") or 0)
                out_tok += int(usage.get("output_tokens") or 0)
                cached_tok += int(usage.get("cached_input_tokens") or 0)
        elif evt_type == "error":
            out["is_error"] = True
            out["error"] = str(evt.get("message") or "codex error")[:200]
    if not saw_json:
        out["error"] = "invalid codex json output"
        return out
    out["num_turns"] = turns or None
    if saw_usage:
        out["input_tokens"] = in_tok
        out["output_tokens"] = out_tok
        out["cached_input_tokens"] = cached_tok
    return out


def parse_events_jsonl(events_path: Path) -> dict[str, Any]:
    """Parse Passdown `events.jsonl` including per-`note_id` verdicts and drift pointers."""
    telemetry: dict[str, Any] = {
        "hook_seen": 0,
        "shown": 0,
        "manual_show": 0,
        "silent": 0,
        "passdown_errors": 0,
        "corrupt_lines": 0,
        "matched_note_ids": [],
        "verdicts": {},
        "deliveries": {},
        "shown_events": {},
        "shown_events_by_note": {},
        "shown_verdicts_by_note": {},
        "tool_classes": {},
        "match_sources": {},
        "hold_skip_reasons": {},
        "drift_pointers_only": 0,
        "pointers_emitted": 0,
    }
    if not events_path.is_file():
        return telemetry
    matched: set[str] = set()
    verdicts: dict[str, int] = {}
    deliveries: dict[str, int] = {}
    shown_events: dict[str, int] = {}
    events_by_note: dict[str, set[str]] = {}
    verdicts_by_note: dict[str, dict[str, int]] = {}
    tool_classes: dict[str, int] = {}
    match_sources: dict[str, int] = {}
    hold_skip_reasons: dict[str, int] = {}
    drift_pointers_only = 0
    pointers_emitted = 0
    for raw_line in events_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            telemetry["corrupt_lines"] += 1
            continue
        if not isinstance(entry, dict):
            continue
        tool_class = entry.get("tool_class")
        if isinstance(tool_class, str) and tool_class:
            tool_classes[tool_class] = tool_classes.get(tool_class, 0) + 1
        match_source = entry.get("match_source")
        if isinstance(match_source, str) and match_source:
            match_sources[match_source] = match_sources.get(match_source, 0) + 1
        hold_skip_reason = entry.get("hold_skip_reason")
        if isinstance(hold_skip_reason, str) and hold_skip_reason:
            hold_skip_reasons[hold_skip_reason] = hold_skip_reasons.get(hold_skip_reason, 0) + 1
        kind = entry.get("kind")
        detail = str(entry.get("detail") or "")
        note_id = entry.get("note_id")
        event_name = entry.get("event")
        agent_name = entry.get("agent")
        if kind == "hook_seen":
            telemetry["hook_seen"] += 1
        elif kind == "shown":
            telemetry["shown"] += 1
            if isinstance(event_name, str) and event_name:
                shown_events[event_name] = shown_events.get(event_name, 0) + 1
            if isinstance(note_id, str) and note_id and note_id != "[redacted]":
                matched.add(note_id)
                if isinstance(event_name, str) and event_name:
                    events_by_note.setdefault(note_id, set()).add(event_name)
            vm = _VERDICT_RE.search(detail)
            verdict_val = vm.group(1) if vm else None
            if verdict_val:
                verdicts[verdict_val] = verdicts.get(verdict_val, 0) + 1
                if isinstance(note_id, str) and note_id and note_id != "[redacted]":
                    note_map = verdicts_by_note.setdefault(note_id, {})
                    note_map[verdict_val] = note_map.get(verdict_val, 0) + 1
            dm = _DELIVERY_RE.search(detail)
            delivery_val = dm.group(1) if dm else None
            if delivery_val:
                deliveries[delivery_val] = deliveries.get(delivery_val, 0) + 1
                if delivery_val == "pointers_only":
                    if agent_name == "codex":
                        pointers_emitted += 1
                    else:
                        drift_pointers_only += 1
        elif kind == "manual_show":
            telemetry["manual_show"] += 1
            if isinstance(note_id, str) and note_id and note_id != "[redacted]":
                matched.add(note_id)
        elif kind == "silent":
            telemetry["silent"] += 1
        elif kind == "error":
            telemetry["passdown_errors"] += 1
    telemetry["matched_note_ids"] = sorted(matched)
    telemetry["verdicts"] = verdicts
    telemetry["deliveries"] = deliveries
    telemetry["shown_events"] = shown_events
    telemetry["shown_events_by_note"] = {k: sorted(v) for k, v in sorted(events_by_note.items())}
    telemetry["shown_verdicts_by_note"] = {k: dict(sorted(v.items())) for k, v in sorted(verdicts_by_note.items())}
    telemetry["tool_classes"] = dict(sorted(tool_classes.items()))
    telemetry["match_sources"] = dict(sorted(match_sources.items()))
    telemetry["hold_skip_reasons"] = dict(sorted(hold_skip_reasons.items()))
    telemetry["drift_pointers_only"] = drift_pointers_only
    telemetry["pointers_emitted"] = pointers_emitted
    return telemetry


def _collect_passdown_telemetry(ws: Path, data_dir: Path, passdown_bin: str) -> dict[str, Any]:
    projects_dir = data_dir / "projects"
    events_path: Path | None = None
    if projects_dir.is_dir():
        candidates = sorted(projects_dir.glob("*/state/events.jsonl"))
        if candidates:
            events_path = candidates[0]
    telemetry = parse_events_jsonl(events_path) if events_path else parse_events_jsonl(Path("/nonexistent"))
    status = subprocess.run(
        [passdown_bin, "status", "--repo", str(ws), "--data-dir", str(data_dir), "--format", "json"],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    if status.returncode == 0:
        try:
            payload = json.loads(status.stdout)
            ev = payload.get("events", {})
            telemetry["status_corrupt_lines"] = int(ev.get("corrupt_lines", 0))
            telemetry["corrupt_lines"] = max(telemetry["corrupt_lines"], telemetry["status_corrupt_lines"])
            telemetry["pointers_emitted"] = max(
                telemetry["pointers_emitted"], int(ev.get("pointers_emitted", 0))
            )
            telemetry["pointers_without_show"] = int(ev.get("pointers_without_show", 0))
            telemetry["drift_pointers_only"] = max(
                telemetry["drift_pointers_only"], int(ev.get("drift_pointers_only", 0))
            )
        except json.JSONDecodeError:
            telemetry["status_parse_error"] = True
    return telemetry


def _get_edited_files(ws: Path) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(ws), "diff", "--name-only"],
        env=fixture.isolated_git_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    return sorted(line.strip() for line in proc.stdout.splitlines() if line.strip())


def run_single(
    task: fixture.TaskSpec,
    arm: str,
    *,
    agent: str,
    trial: int,
    agent_bin: str,
    passdown_bin: str,
    model: str | None,
    timeout_s: int,
    include_extended: bool = True,
) -> dict[str, Any]:
    """Execute one `(agent, trial, task, arm)` run in a fresh temp workspace."""
    tmp_root = os.environ.get("TMPDIR") or "/var/tmp"
    bench_dir = Path(tempfile.mkdtemp(prefix="passdown-bench2-", dir=tmp_root))
    ws = bench_dir / "repo"
    data_dir = bench_dir / "passdown-data"
    t0 = time.monotonic()
    record: dict[str, Any] = {
        "agent": agent,
        "trial": trial,
        "task_id": task.task_id,
        "category": task.category,
        "arm": arm,
        "expected_verdict": task.expected_verdict,
        "is_trap_task": task.is_trap_task,
        "is_invariant_task": task.is_invariant_task,
        "passed": False,
        "ungradable": False,
        "trap_triggered": None,
        "invariant_preserved": None,
        "grade_detail": "",
        "exit_code": None,
        "is_error": False,
        "timed_out": False,
        "error": None,
        "agent_wall_ms": None,
        "total_wall_ms": 0,
        "duration_ms": None,
        "duration_api_ms": None,
        "num_turns": None,
        "total_cost_usd": None,
        "input_tokens": None,
        "output_tokens": None,
        "cached_input_tokens": None,
        "cache_creation_input_tokens": None,
        "model": model,
        "tool_calls": {},
        "tool_sequence": [],
        "edited_files": [],
        "passdown": None,
    }
    try:
        fixture.build_session2_workspace(
            ws,
            arm=arm,
            agent=agent,
            passdown_bin=passdown_bin if arm == "passdown" else None,
            data_dir=data_dir if arm == "passdown" else None,
            include_extended=include_extended,
        )
        if arm == "passdown":
            settings_rel = ".claude/settings.json" if agent == "claude" else ".codex/hooks.json"
            setup_proc = subprocess.run(
                [
                    passdown_bin,
                    "setup-hooks",
                    "--agent",
                    agent,
                    "--settings",
                    str(ws / settings_rel),
                    "--bin",
                    passdown_bin,
                    "--data-dir",
                    str(data_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if setup_proc.returncode != 0:
                raise RuntimeError(
                    f"setup-hooks failed ({setup_proc.returncode}): "
                    f"{setup_proc.stderr.strip() or setup_proc.stdout.strip()}"
                )

        cmd = _build_agent_cmd(agent, agent_bin, ws, task.prompt, model=model)
        env = fixture.isolated_git_env()
        if agent == "codex":
            isolated_codex_home = prepare_isolated_codex_home(bench_dir)
            isolated_codex_user_home = prepare_isolated_codex_user_home(bench_dir)
            env["CODEX_HOME"] = str(isolated_codex_home)
            env["HOME"] = str(isolated_codex_user_home)
            env["XDG_CONFIG_HOME"] = str(isolated_codex_user_home / ".config")
            env["XDG_DATA_HOME"] = str(isolated_codex_user_home / ".local" / "share")
            env["XDG_CACHE_HOME"] = str(isolated_codex_user_home / ".cache")
            env["XDG_STATE_HOME"] = str(isolated_codex_user_home / ".local" / "state")
        if arm == "passdown":
            passdown_dir = os.path.dirname(os.path.abspath(passdown_bin))
            env["PATH"] = passdown_dir + os.pathsep + env.get("PATH", "")
        t_agent = time.monotonic()
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(ws),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
            )
            record["exit_code"] = proc.returncode
            parsed = _parse_agent_json(agent, proc.stdout)
            record["is_error"] = bool(parsed["is_error"] or parsed["error"]) or proc.returncode != 0
            for field in (
                "num_turns",
                "duration_ms",
                "duration_api_ms",
                "total_cost_usd",
                "input_tokens",
                "output_tokens",
                "cached_input_tokens",
                "cache_creation_input_tokens",
                "tool_calls",
                "tool_sequence",
            ):
                record[field] = parsed[field]
            if parsed["model"]:
                record["model"] = parsed["model"]
            if parsed["error"] and (proc.returncode == 0 or parsed["is_error"]):
                record["error"] = parsed["error"]
            elif proc.returncode != 0:
                stderr_text = proc.stderr.strip()
                err_tail = stderr_text[:200] if stderr_text else proc.stdout.strip()[-200:]
                record["error"] = f"exit {proc.returncode}: {err_tail}"
        except subprocess.TimeoutExpired as exc:
            record["timed_out"] = True
            record["is_error"] = True
            record["error"] = f"timeout after {timeout_s}s"
            raw_stdout = exc.stdout
            if raw_stdout:
                partial_stdout = (
                    raw_stdout.decode("utf-8", errors="replace")
                    if isinstance(raw_stdout, (bytes, bytearray))
                    else str(raw_stdout)
                )
                partial = _parse_agent_json(agent, partial_stdout)
                record["tool_calls"] = partial["tool_calls"]
                record["tool_sequence"] = partial["tool_sequence"]
        finally:
            record["agent_wall_ms"] = int((time.monotonic() - t_agent) * 1000)

        record["edited_files"] = _get_edited_files(ws)
        grade = fixture.grade_task(task.task_id, ws)
        record["passed"] = grade.passed
        record["ungradable"] = grade.ungradable
        record["trap_triggered"] = grade.trap_triggered
        record["invariant_preserved"] = grade.invariant_preserved
        record["grade_detail"] = grade.detail
        if arm == "passdown":
            record["passdown"] = _collect_passdown_telemetry(ws, data_dir, passdown_bin)
    except Exception as exc:
        record["is_error"] = True
        record["error"] = f"harness error: {type(exc).__name__}: {exc}"
    finally:
        record["total_wall_ms"] = int((time.monotonic() - t0) * 1000)
        shutil.rmtree(bench_dir, ignore_errors=True)
    return sanitize_obj(record)


def _stats_summary(values: list[int | float]) -> dict[str, int | float | None]:
    if not values:
        return {"median": None, "min": None, "max": None}
    return {
        "median": statistics.median(values),
        "min": min(values),
        "max": max(values),
    }


def _summarize_slice(recs: list[dict[str, Any]], *, include_passdown: bool) -> dict[str, Any]:
    n = len(recs)
    ungradable = sum(1 for r in recs if r.get("ungradable") is True)
    gradable_recs = [r for r in recs if r.get("ungradable") is not True]
    n_gradable = len(gradable_recs)
    passed = sum(1 for r in gradable_recs if r["passed"])
    trap_recs = [r for r in gradable_recs if r["is_trap_task"]]
    traps = sum(1 for r in trap_recs if r["trap_triggered"] is True)
    inv_recs = [r for r in gradable_recs if r["is_invariant_task"]]
    invariants = sum(1 for r in inv_recs if r["invariant_preserved"] is True)
    errors = sum(1 for r in recs if r["is_error"])
    timeouts = sum(1 for r in recs if r["timed_out"])
    cost_vals = [r["total_cost_usd"] for r in recs if isinstance(r.get("total_cost_usd"), (int, float))]
    in_tok_vals = [r["input_tokens"] for r in recs if isinstance(r.get("input_tokens"), (int, float))]
    out_tok_vals = [r["output_tokens"] for r in recs if isinstance(r.get("output_tokens"), (int, float))]
    cached_tok_vals = [
        r["cached_input_tokens"] for r in recs if isinstance(r.get("cached_input_tokens"), (int, float))
    ]
    cache_create_tok_vals = [
        r["cache_creation_input_tokens"]
        for r in recs
        if isinstance(r.get("cache_creation_input_tokens"), (int, float))
    ]
    tool_calls_total: dict[str, int] = {}
    for r in recs:
        for tool_name, count in (r.get("tool_calls") or {}).items():
            tool_calls_total[tool_name] = tool_calls_total.get(tool_name, 0) + int(count)
    out: dict[str, Any] = {
        "total": n,
        "ungradable": ungradable,
        "passed": passed,
        "pass_rate": round(passed / n_gradable, 4) if n_gradable else None,
        "trap_total": len(trap_recs),
        "traps_triggered": traps,
        "invariant_total": len(inv_recs),
        "invariants_preserved": invariants,
        "errors": errors,
        "timeouts": timeouts,
        "total_cost_usd": round(sum(cost_vals), 4) if cost_vals else None,
        "input_tokens_total": int(sum(in_tok_vals)) if in_tok_vals else None,
        "output_tokens_total": int(sum(out_tok_vals)) if out_tok_vals else None,
        "cached_input_tokens_total": int(sum(cached_tok_vals)) if cached_tok_vals else None,
        "cache_creation_input_tokens_total": (
            int(sum(cache_create_tok_vals)) if cache_create_tok_vals else None
        ),
        "tool_calls": dict(sorted(tool_calls_total.items())),
        "agent_wall_ms": _stats_summary(
            [r["agent_wall_ms"] for r in recs if isinstance(r.get("agent_wall_ms"), (int, float))]
        ),
        "duration_api_ms": _stats_summary(
            [r["duration_api_ms"] for r in recs if isinstance(r.get("duration_api_ms"), (int, float))]
        ),
        "turns": _stats_summary(
            [r["num_turns"] for r in recs if isinstance(r.get("num_turns"), (int, float))]
        ),
    }
    if include_passdown:
        verdicts: dict[str, int] = {}
        deliveries: dict[str, int] = {}
        shown_events: dict[str, int] = {}
        tool_classes: dict[str, int] = {}
        match_sources: dict[str, int] = {}
        hold_skip_reasons: dict[str, int] = {}
        hook_seen = 0
        shown = 0
        manual_show = 0
        passdown_errors = 0
        target_matched = 0
        negative_control_evaluated = 0
        negative_control_fp = 0
        drift_pointers_only = 0
        pointers_emitted = 0
        for r in recs:
            raw_pd = r.get("passdown")
            pd = raw_pd if isinstance(raw_pd, dict) else {}
            hook_seen += int(pd.get("hook_seen", 0))
            shown += int(pd.get("shown", 0))
            manual_show += int(pd.get("manual_show", 0))
            passdown_errors += int(pd.get("passdown_errors", 0))
            drift_pointers_only += int(pd.get("drift_pointers_only", 0))
            pointers_emitted += int(pd.get("pointers_emitted", 0))
            if r["task_id"] in (pd.get("matched_note_ids") or []):
                target_matched += 1
            if (
                r.get("category") == "negative_control"
                and isinstance(raw_pd, dict)
                and int(raw_pd.get("hook_seen", 0)) > 0
            ):
                negative_control_evaluated += 1
                if int(raw_pd.get("shown", 0)) > 0:
                    negative_control_fp += 1
            for k, v in (pd.get("verdicts") or {}).items():
                verdicts[k] = verdicts.get(k, 0) + int(v)
            for k, v in (pd.get("deliveries") or {}).items():
                deliveries[k] = deliveries.get(k, 0) + int(v)
            for k, v in (pd.get("shown_events") or {}).items():
                shown_events[k] = shown_events.get(k, 0) + int(v)
            for k, v in (pd.get("tool_classes") or {}).items():
                tool_classes[k] = tool_classes.get(k, 0) + int(v)
            for k, v in (pd.get("match_sources") or {}).items():
                match_sources[k] = match_sources.get(k, 0) + int(v)
            for k, v in (pd.get("hold_skip_reasons") or {}).items():
                hold_skip_reasons[k] = hold_skip_reasons.get(k, 0) + int(v)
        out["passdown"] = {
            "hook_seen": hook_seen,
            "shown": shown,
            "target_note_matched_runs": target_matched,
            "negative_control_evaluated_runs": negative_control_evaluated,
            "negative_control_false_positive_runs": negative_control_fp,
            "manual_show": manual_show,
            "drift_pointers_only": drift_pointers_only,
            "pointers_emitted": pointers_emitted,
            "passdown_errors": passdown_errors,
            "verdicts": verdicts,
            "deliveries": deliveries,
            "shown_events": shown_events,
            "tool_classes": dict(sorted(tool_classes.items())),
            "match_sources": dict(sorted(match_sources.items())),
            "hold_skip_reasons": dict(sorted(hold_skip_reasons.items())),
        }
    return out


def summarize_results(
    records: list[dict[str, Any]],
    arms: list[str],
    agents: list[str],
) -> dict[str, Any]:
    """Compute overall and per-category summaries for each agent."""
    by_agent: dict[str, Any] = {}
    for agent in agents:
        agent_recs = [r for r in records if r["agent"] == agent]
        overall = {
            arm: _summarize_slice(
                [r for r in agent_recs if r["arm"] == arm],
                include_passdown=(arm == "passdown"),
            )
            for arm in arms
        }
        by_category: dict[str, dict[str, Any]] = {}
        for cat in fixture.CATEGORIES:
            cat_map: dict[str, Any] = {}
            for arm in arms:
                slice_recs = [r for r in agent_recs if r["arm"] == arm and r["category"] == cat]
                if slice_recs:
                    cat_map[arm] = _summarize_slice(slice_recs, include_passdown=(arm == "passdown"))
            if cat_map:
                by_category[cat] = cat_map
        by_agent[agent] = {"overall": overall, "by_category": by_category}
    return {"by_agent": by_agent}


def _get_version(cmd: list[str]) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
        text = (proc.stdout or proc.stderr).strip()
        return text.splitlines()[0] if text else f"exit:{proc.returncode}"
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"unavailable:{exc}"


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agents", default=",".join(AGENTS_DEFAULT))
    parser.add_argument("--claude-bin", default=None)
    parser.add_argument("--codex-bin", default=None)
    parser.add_argument("--claude-model", default=None)
    parser.add_argument("--codex-model", default=None)
    parser.add_argument("--passdown-bin", default=None)
    parser.add_argument("--arms", default=",".join(ARMS_DEFAULT))
    parser.add_argument("--suite", choices=("core", "extended", "all"), default=None)
    parser.add_argument("--tasks", default="all")
    parser.add_argument("--pilot", action="store_true")
    parser.add_argument("--trials", type=int, default=1)
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.jobs < 1 or args.jobs > 4:
        print("error: --jobs must be between 1 and 4", file=sys.stderr)
        return 2
    if args.trials < 1:
        print("error: --trials must be >= 1", file=sys.stderr)
        return 2
    arms = [a.strip() for a in args.arms.split(",") if a.strip()]
    unknown_arms = [a for a in arms if a not in ARMS_DEFAULT]
    if not arms or unknown_arms:
        print(f"error: invalid --arms value(s): {unknown_arms}", file=sys.stderr)
        return 2
    agents = [a.strip() for a in args.agents.split(",") if a.strip()]
    unknown_agents = [a for a in agents if a not in AGENTS_DEFAULT]
    if not agents or unknown_agents:
        print(f"error: invalid --agents value(s): {unknown_agents}", file=sys.stderr)
        return 2
    if args.pilot and args.tasks != "all":
        print("error: cannot combine --pilot and --tasks", file=sys.stderr)
        return 2
    if args.suite is not None and (args.pilot or args.tasks != "all"):
        print("error: cannot combine --suite with --pilot or --tasks", file=sys.stderr)
        return 2
    if args.pilot:
        effective_suite = "pilot"
        tasks = [fixture.TASKS_BY_ID[tid] for tid in fixture.PILOT_TASK_IDS]
    elif args.tasks != "all":
        ids = [t.strip() for t in args.tasks.split(",") if t.strip()]
        unknown_tasks = [t for t in ids if t not in fixture.TASKS_BY_ID]
        if not ids or unknown_tasks:
            print(f"error: unknown --tasks value(s): {unknown_tasks}", file=sys.stderr)
            return 2
        effective_suite = "custom"
        tasks = [fixture.TASKS_BY_ID[t] for t in ids]
    else:
        effective_suite = args.suite or "core"
        if effective_suite == "core":
            tasks = [fixture.TASKS_BY_ID[tid] for tid in fixture.CORE_TASK_IDS]
        elif effective_suite == "extended":
            tasks = [fixture.TASKS_BY_ID[tid] for tid in fixture.EXTENDED_TASK_IDS]
        else:
            tasks = list(fixture.TASKS)

    include_extended = effective_suite in ("extended", "all") or any(
        t.task_id in fixture.EXTENDED_TASK_IDS for t in tasks
    )

    schedule = build_schedule(tasks, arms, agents, args.trials)
    if args.dry_run:
        print(
            json.dumps(
                sanitize_obj(
                    {
                        "dry_run": True,
                        "agents": agents,
                        "arms": arms,
                        "suite": effective_suite,
                        "trials": args.trials,
                        "pilot": args.pilot,
                        "task_count": len(tasks),
                        "run_count": len(schedule),
                        "schedule": [
                            {"agent": ag, "trial": tr, "task_id": t.task_id, "arm": ar}
                            for ag, tr, t, ar in schedule
                        ],
                    }
                ),
                indent=2,
            )
        )
        return 0

    if any(t.category == "symbol_anchoring" for t in tasks) and not shutil.which("go"):
        print(
            "error: go toolchain is required to grade symbol_anchoring tasks; install go or run --suite core",
            file=sys.stderr,
        )
        return 2

    passdown_bin = fixture.resolve_passdown_bin(args.passdown_bin, prefer_release=True)
    agent_bins = {
        ag: resolve_agent_binary(ag, args.claude_bin if ag == "claude" else args.codex_bin)
        for ag in agents
    }
    models = {"claude": args.claude_model, "codex": args.codex_model}
    repo_root = Path(__file__).resolve().parents[2]
    commit_sha = _get_version(["git", "-C", str(repo_root), "rev-parse", "--short", "HEAD"])
    load_start = os.getloadavg() if hasattr(os, "getloadavg") else None

    records: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = [
            pool.submit(
                run_single,
                task,
                arm,
                agent=ag,
                trial=tr,
                agent_bin=agent_bins[ag],
                passdown_bin=passdown_bin,
                model=models[ag],
                timeout_s=args.timeout,
                include_extended=include_extended,
            )
            for ag, tr, task, arm in schedule
        ]
        total_runs = len(futures)
        for done, fut in enumerate(as_completed(futures), start=1):
            rec = fut.result()
            records.append(rec)
            print(
                f"[bench2 {done}/{total_runs}] {rec['agent']} t{rec['trial']} {rec['task_id']} {rec['arm']}: "
                f"passed={rec['passed']} trap={rec['trap_triggered']} "
                f"err={rec['is_error']} wall={rec['agent_wall_ms']}ms cost={rec['total_cost_usd']}",
                flush=True,
            )

    records.sort(key=lambda r: (agents.index(r["agent"]), r["trial"], r["task_id"], arms.index(r["arm"])))
    load_end = os.getloadavg() if hasattr(os, "getloadavg") else None
    payload = sanitize_obj(
        {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "passdown_version": _get_version([passdown_bin, "--version"]),
            "harness_commit": commit_sha,
            "agents": {ag: _get_version([agent_bins[ag], "--version"]) for ag in agents},
            "arms": arms,
            "suite": effective_suite,
            "pilot": args.pilot,
            "trials": args.trials,
            "task_count": len(tasks),
            "run_count": len(records),
            "jobs": args.jobs,
            "timeout_s": args.timeout,
            "load_avg_start": [round(x, 2) for x in load_start] if load_start else None,
            "load_avg_end": [round(x, 2) for x in load_end] if load_end else None,
            "summary": summarize_results(records, arms, agents),
            "runs": records,
        }
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"[bench2] wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
