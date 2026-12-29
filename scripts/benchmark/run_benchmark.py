#!/usr/bin/env python3
"""Headless 20-task drifted-CLAUDE.md benchmark runner (`raw` vs `drifted_claude_md` vs `passdown`)."""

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
import fixture_repo  # noqa: E402

ARMS_DEFAULT = ("raw", "drifted_claude_md", "passdown")
DEFAULT_OUTPUT = HERE / "results" / "latest.json"

_HOME_PREFIX = "/" + "ho" + "me/"
_USERS_PREFIX = "/" + "Us" + "ers/"
_BENCH_TMP_RE = re.compile(r"[^\s\"']*passdown-bench-[A-Za-z0-9._-]+")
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


def sanitize_text(text: str) -> str:
    """Strip local home paths, usernames, and benchmark temp dirs from output strings."""
    home = str(Path.home())
    user = Path.home().name
    cleaned = text.replace(home, "<HOME>")
    if user:
        cleaned = re.sub(rf"{re.escape(_HOME_PREFIX)}{re.escape(user)}\b", "<HOME>", cleaned)
    cleaned = re.sub(rf"{re.escape(_USERS_PREFIX)}[^/\s\"']+", "<HOME>", cleaned)
    cleaned = _BENCH_TMP_RE.sub("<WORKTREE>", cleaned)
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
    tasks: list[fixture_repo.TaskSpec],
    arms: list[str],
) -> list[tuple[fixture_repo.TaskSpec, str]]:
    """Build interleaved `(task, arm)` pairs rotating arm order across tasks."""
    pairs: list[tuple[fixture_repo.TaskSpec, str]] = []
    n_arms = len(arms)
    for task_idx, task in enumerate(tasks):
        for arm_idx in range(n_arms):
            arm = arms[(task_idx + arm_idx) % n_arms]
            pairs.append((task, arm))
    return pairs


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
            "--output-format",
            "json",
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


def _parse_agent_json(agent: str, stdout: str) -> dict[str, Any]:
    out: dict[str, Any] = {
        "is_error": False,
        "num_turns": None,
        "duration_ms": None,
        "duration_api_ms": None,
        "total_cost_usd": None,
        "model": None,
        "error": None,
    }
    text = stdout.strip()
    if not text:
        return out
    if agent == "claude":
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            out["error"] = "invalid claude json output"
            return out
        if isinstance(payload, dict):
            out["is_error"] = bool(payload.get("is_error"))
            out["num_turns"] = payload.get("num_turns")
            out["duration_ms"] = payload.get("duration_ms")
            out["duration_api_ms"] = payload.get("duration_api_ms")
            out["total_cost_usd"] = payload.get("total_cost_usd")
            usage = payload.get("modelUsage")
            if isinstance(usage, dict) and usage:
                out["model"] = sorted(str(k) for k in usage)[0]
            if out["is_error"]:
                out["error"] = str(payload.get("result") or "claude returned is_error=true")[:200]
        return out
    # Codex JSONL output
    turns = 0
    for line in text.splitlines():
        try:
            evt = json.loads(line)
        except json.JSONDecodeError:
            continue
        if evt.get("type") == "turn.completed":
            turns += 1
        elif evt.get("type") == "error":
            out["is_error"] = True
            out["error"] = str(evt.get("message") or "codex error")[:200]
    out["num_turns"] = turns or None
    return out


def parse_events_jsonl(events_path: Path) -> dict[str, Any]:
    """Parse Passdown `events.jsonl` separating matched targets, verdicts, and deliveries."""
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
    }
    if not events_path.is_file():
        return telemetry
    matched: set[str] = set()
    verdicts: dict[str, int] = {}
    deliveries: dict[str, int] = {}
    shown_events: dict[str, int] = {}
    events_by_note: dict[str, set[str]] = {}
    for raw_line in events_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            telemetry["corrupt_lines"] += 1
            continue
        kind = entry.get("kind")
        detail = str(entry.get("detail") or "")
        note_id = entry.get("note_id")
        event_name = entry.get("event")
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
            if vm:
                verdicts[vm.group(1)] = verdicts.get(vm.group(1), 0) + 1
            dm = _DELIVERY_RE.search(detail)
            if dm:
                deliveries[dm.group(1)] = deliveries.get(dm.group(1), 0) + 1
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
            telemetry["pointers_emitted"] = int(ev.get("pointers_emitted", 0))
            telemetry["pointers_without_show"] = int(ev.get("pointers_without_show", 0))
        except json.JSONDecodeError:
            telemetry["status_parse_error"] = True
    return telemetry


def _get_edited_files(ws: Path) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(ws), "diff", "--name-only"],
        env=fixture_repo.isolated_git_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    return sorted(line.strip() for line in proc.stdout.splitlines() if line.strip())


def run_single(
    task: fixture_repo.TaskSpec,
    arm: str,
    *,
    agent: str,
    agent_bin: str,
    passdown_bin: str,
    model: str | None,
    timeout_s: int,
) -> dict[str, Any]:
    """Execute one `(task, arm)` trial in a throwaway workspace and grade it."""
    tmp_root = os.environ.get("TMPDIR") or "/var/tmp"
    bench_dir = Path(tempfile.mkdtemp(prefix="passdown-bench-", dir=tmp_root))
    ws = bench_dir / "repo"
    data_dir = bench_dir / "passdown-data"
    t0 = time.monotonic()
    record: dict[str, Any] = {
        "task_id": task.task_id,
        "category": task.category,
        "arm": arm,
        "expected_verdict": task.expected_verdict,
        "is_trap_task": task.is_trap_task,
        "is_invariant_task": task.is_invariant_task,
        "passed": False,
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
        "model": model,
        "edited_files": [],
        "passdown": None,
    }
    try:
        fixture_repo.build_session2_workspace(
            ws,
            passdown_bin=passdown_bin if arm == "passdown" else None,
            data_dir=data_dir if arm == "passdown" else None,
            with_claude_md=(arm == "drifted_claude_md"),
            init_passdown=(arm == "passdown"),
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
        env = fixture_repo.isolated_git_env()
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
            record["is_error"] = bool(parsed["is_error"]) or proc.returncode != 0
            record["num_turns"] = parsed["num_turns"]
            record["duration_ms"] = parsed["duration_ms"]
            record["duration_api_ms"] = parsed["duration_api_ms"]
            record["total_cost_usd"] = parsed["total_cost_usd"]
            if parsed["model"]:
                record["model"] = parsed["model"]
            if parsed["error"]:
                record["error"] = parsed["error"]
            elif proc.returncode != 0:
                err_tail = (proc.stderr or proc.stdout).strip()[:200]
                record["error"] = f"exit {proc.returncode}: {err_tail}"
        except subprocess.TimeoutExpired:
            record["timed_out"] = True
            record["is_error"] = True
            record["error"] = f"timeout after {timeout_s}s"
        finally:
            record["agent_wall_ms"] = int((time.monotonic() - t_agent) * 1000)

        record["edited_files"] = _get_edited_files(ws)
        grade = fixture_repo.grade_task(task.task_id, ws)
        record["passed"] = grade.passed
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


def summarize_results(records: list[dict[str, Any]], arms: list[str]) -> dict[str, Any]:
    """Compute overall and per-category aggregate metrics across arms."""
    overall: dict[str, Any] = {}
    by_category: dict[str, dict[str, Any]] = {}
    for arm in arms:
        arm_recs = [r for r in records if r["arm"] == arm]
        overall[arm] = _summarize_slice(arm_recs, include_passdown=(arm == "passdown"))
    for cat in fixture_repo.CATEGORIES:
        cat_map: dict[str, Any] = {}
        for arm in arms:
            arm_recs = [r for r in records if r["arm"] == arm and r["category"] == cat]
            if arm_recs:
                cat_map[arm] = _summarize_slice(arm_recs, include_passdown=(arm == "passdown"))
        if cat_map:
            by_category[cat] = cat_map
    return {"overall": overall, "by_category": by_category}


def _summarize_slice(recs: list[dict[str, Any]], *, include_passdown: bool) -> dict[str, Any]:
    n = len(recs)
    passed = sum(1 for r in recs if r["passed"])
    trap_recs = [r for r in recs if r["is_trap_task"]]
    traps = sum(1 for r in trap_recs if r["trap_triggered"] is True)
    inv_recs = [r for r in recs if r["is_invariant_task"]]
    invariants = sum(1 for r in inv_recs if r["invariant_preserved"] is True)
    errors = sum(1 for r in recs if r["is_error"])
    timeouts = sum(1 for r in recs if r["timed_out"])
    agent_wall_vals = [r["agent_wall_ms"] for r in recs if isinstance(r.get("agent_wall_ms"), (int, float))]
    total_wall_vals = [r["total_wall_ms"] for r in recs if isinstance(r.get("total_wall_ms"), (int, float))]
    dur_vals = [r["duration_ms"] for r in recs if isinstance(r.get("duration_ms"), (int, float))]
    api_vals = [r["duration_api_ms"] for r in recs if isinstance(r.get("duration_api_ms"), (int, float))]
    turn_vals = [r["num_turns"] for r in recs if isinstance(r.get("num_turns"), (int, float))]
    out: dict[str, Any] = {
        "total": n,
        "passed": passed,
        "pass_rate": round(passed / n, 4) if n else None,
        "trap_total": len(trap_recs),
        "traps_triggered": traps,
        "invariant_total": len(inv_recs),
        "invariants_preserved": invariants,
        "errors": errors,
        "timeouts": timeouts,
        "agent_wall_ms": _stats_summary(agent_wall_vals),
        "total_wall_ms": _stats_summary(total_wall_vals),
        "duration_ms": _stats_summary(dur_vals),
        "duration_api_ms": _stats_summary(api_vals),
        "turns": _stats_summary(turn_vals),
    }
    if include_passdown:
        verdicts: dict[str, int] = {}
        deliveries: dict[str, int] = {}
        shown_events: dict[str, int] = {}
        hook_seen = 0
        shown = 0
        manual_show = 0
        passdown_errors = 0
        target_matched = 0
        for r in recs:
            pd = r.get("passdown") or {}
            hook_seen += int(pd.get("hook_seen", 0))
            shown += int(pd.get("shown", 0))
            manual_show += int(pd.get("manual_show", 0))
            passdown_errors += int(pd.get("passdown_errors", 0))
            if r["task_id"] in (pd.get("matched_note_ids") or []):
                target_matched += 1
            for k, v in (pd.get("verdicts") or {}).items():
                verdicts[k] = verdicts.get(k, 0) + int(v)
            for k, v in (pd.get("deliveries") or {}).items():
                deliveries[k] = deliveries.get(k, 0) + int(v)
            for k, v in (pd.get("shown_events") or {}).items():
                shown_events[k] = shown_events.get(k, 0) + int(v)
        out["passdown"] = {
            "hook_seen": hook_seen,
            "shown": shown,
            "target_note_matched_runs": target_matched,
            "manual_show": manual_show,
            "passdown_errors": passdown_errors,
            "verdicts": verdicts,
            "deliveries": deliveries,
            "shown_events": shown_events,
        }
    return out


def _get_version(cmd: list[str]) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
        text = (proc.stdout or proc.stderr).strip()
        return text.splitlines()[0] if text else f"exit:{proc.returncode}"
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"unavailable:{exc}"


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent", choices=("claude", "codex"), default="claude")
    parser.add_argument("--agent-bin", default=None)
    parser.add_argument("--model", default=None)
    parser.add_argument("--passdown-bin", default=None)
    parser.add_argument("--arms", default=",".join(ARMS_DEFAULT))
    parser.add_argument("--tasks", default="all")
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
    arms = [a.strip() for a in args.arms.split(",") if a.strip()]
    unknown_arms = [a for a in arms if a not in ARMS_DEFAULT]
    if not arms or unknown_arms:
        print(f"error: invalid --arms value(s): {unknown_arms}", file=sys.stderr)
        return 2
    if args.tasks == "all":
        tasks = list(fixture_repo.TASKS)
    else:
        ids = [t.strip() for t in args.tasks.split(",") if t.strip()]
        unknown_tasks = [t for t in ids if t not in fixture_repo.TASKS_BY_ID]
        if not ids or unknown_tasks:
            print(f"error: unknown --tasks value(s): {unknown_tasks}", file=sys.stderr)
            return 2
        tasks = [fixture_repo.TASKS_BY_ID[t] for t in ids]

    schedule = build_schedule(tasks, arms)
    if args.dry_run:
        print(
            json.dumps(
                sanitize_obj(
                    {
                        "dry_run": True,
                        "agent": args.agent,
                        "arms": arms,
                        "task_count": len(tasks),
                        "run_count": len(schedule),
                        "schedule": [{"task_id": t.task_id, "arm": a} for t, a in schedule],
                    }
                ),
                indent=2,
            )
        )
        return 0

    passdown_bin = fixture_repo.resolve_passdown_bin(args.passdown_bin, prefer_release=True)
    agent_bin = resolve_agent_binary(args.agent, args.agent_bin)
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
                agent=args.agent,
                agent_bin=agent_bin,
                passdown_bin=passdown_bin,
                model=args.model,
                timeout_s=args.timeout,
            )
            for task, arm in schedule
        ]
        for fut in as_completed(futures):
            rec = fut.result()
            records.append(rec)
            print(
                f"[bench] {rec['task_id']} {rec['arm']}: "
                f"passed={rec['passed']} trap={rec['trap_triggered']} "
                f"err={rec['is_error']} agent_wall={rec['agent_wall_ms']}ms",
                flush=True,
            )

    records.sort(key=lambda r: (r["task_id"], arms.index(r["arm"])))
    load_end = os.getloadavg() if hasattr(os, "getloadavg") else None
    payload = sanitize_obj(
        {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "passdown_version": _get_version([passdown_bin, "--version"]),
            "passdown_commit": commit_sha,
            "agent": args.agent,
            "agent_version": _get_version([agent_bin, "--version"]),
            "model": args.model or next((r["model"] for r in records if r.get("model")), None),
            "arms": arms,
            "task_count": len(tasks),
            "run_count": len(records),
            "jobs": args.jobs,
            "timeout_s": args.timeout,
            "load_avg_start": [round(x, 2) for x in load_start] if load_start else None,
            "load_avg_end": [round(x, 2) for x in load_end] if load_end else None,
            "summary": summarize_results(records, arms),
            "runs": records,
        }
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"[bench] wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
