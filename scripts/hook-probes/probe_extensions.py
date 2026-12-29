#!/usr/bin/env python3
"""Repeatable isolated extension/plugin capability probe for Pi and OpenCode."""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SAFE_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "TERM", "SSL_CERT_FILE", "SSL_CERT_DIR")
GIT_SCRUB_KEYS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
)
AUTH_BLOCK_MARKERS = (
    "no models available",
    "no api key found",
)
HOME_USER_RE = re.compile(r"/home/[^/\s\"'\\:]+")
MAC_USER_RE = re.compile(r"/Users/[^/\s\"'\\:]+")


class ProbeBinaryError(RuntimeError):
    """Raised when the requested agent binary cannot be executed."""


def sanitize_text(
    text: str,
    extra_homes: tuple[str, ...] = (),
    extra_users: tuple[str, ...] = (),
) -> str:
    cleaned = text
    candidates = [str(Path.home()), os.environ.get("HOME", ""), *extra_homes]
    for home in sorted({c for c in candidates if c and c != "/"}, key=len, reverse=True):
        cleaned = cleaned.replace(home, "<HOME>")
    cleaned = HOME_USER_RE.sub("<HOME>", cleaned)
    cleaned = MAC_USER_RE.sub("<HOME>", cleaned)
    users = [
        Path.home().name,
        os.environ.get("USER", ""),
        os.environ.get("LOGNAME", ""),
        *extra_users,
    ]
    for user in sorted(
        {u for u in users if len(u) >= 3 and u not in {"root", "home", "tmp", "var"}},
        key=len,
        reverse=True,
    ):
        cleaned = re.sub(
            rf"(?<![A-Za-z0-9_-]){re.escape(user)}(?![A-Za-z0-9_-])",
            "<USER>",
            cleaned,
        )
    return cleaned


def sanitize_obj(
    obj: Any,
    extra_homes: tuple[str, ...] = (),
    extra_users: tuple[str, ...] = (),
) -> Any:
    if isinstance(obj, str):
        return sanitize_text(obj, extra_homes=extra_homes, extra_users=extra_users)
    if isinstance(obj, list):
        return [sanitize_obj(v, extra_homes=extra_homes, extra_users=extra_users) for v in obj]
    if isinstance(obj, dict):
        return {
            str(k): sanitize_obj(v, extra_homes=extra_homes, extra_users=extra_users)
            for k, v in obj.items()
        }
    return obj


def probe_base_tmp() -> Path:
    return Path(os.environ.get("TMPDIR") or "/var/tmp")


def _flag_for_agent(agent: str) -> str:
    return "--pi-bin" if agent == "pi" else "--opencode-bin"


def resolve_agent_binary(
    agent: str,
    override: str | None = None,
    path_env: str | None = None,
) -> str:
    if override:
        if "/" in override:
            return os.path.abspath(override)
        return override
    exe_name = {"pi": "pi", "opencode": "opencode"}[agent]
    raw_path = os.environ.get("PATH", "") if path_env is None else path_env
    for directory in raw_path.split(os.pathsep):
        if not directory:
            continue
        cand = Path(directory) / exe_name
        if not (os.path.isfile(cand) and os.access(cand, os.X_OK)):
            continue
        is_wrapper = False
        if os.path.islink(cand):
            try:
                if Path(os.readlink(cand)).name == "agent-launch":
                    is_wrapper = True
            except OSError:
                pass
        if not is_wrapper:
            try:
                if cand.resolve().name == "agent-launch":
                    is_wrapper = True
            except OSError:
                pass
        if not is_wrapper:
            return str(cand)
    return exe_name


def _ensure_executable(agent: str, binary: str, path_env: str | None = None) -> str:
    resolved = binary if "/" in binary else shutil.which(binary, path=path_env)
    if resolved and os.path.isfile(resolved) and os.access(resolved, os.X_OK):
        return resolved
    flag = _flag_for_agent(agent)
    raise ProbeBinaryError(
        f"agent binary not found or not executable: {sanitize_text(binary)} (pass {flag} <path>)"
    )


def isolated_git_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ if base_env is None else base_env)
    for key in GIT_SCRUB_KEYS:
        env.pop(key, None)
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    return env


def _run_with_timeout(
    cmd: list[str],
    cwd: Path,
    env: dict[str, str],
    timeout_s: int,
) -> tuple[int, str, str, bool]:
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        start_new_session=True,
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout_s)
        return proc.returncode, stdout, stderr, False
    except BaseException as exc:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        stdout, stderr = proc.communicate()
        if isinstance(exc, subprocess.TimeoutExpired):
            return -1, stdout, stderr, True
        raise


def make_pi_extension_source() -> str:
    return """import fs from "node:fs";

const LOG = process.env.PASSDOWN_PROBE_LOG;
const record = (entry: Record<string, unknown>) => {
  if (LOG) fs.appendFileSync(LOG, JSON.stringify(entry) + "\\n");
};

record({ phase: "module_top_level" });

export default function (pi: any) {
  record({
    phase: "factory_init",
    hasOn: typeof pi?.on === "function",
    apiMethods: Object.keys(pi || {}).sort(),
  });
  for (const ev of [
    "session_start",
    "before_agent_start",
    "tool_call",
    "tool_result",
    "session_before_compact",
    "session_compact",
    "session_compact_failed",
    "session_shutdown",
  ]) {
    pi.on(ev, async (event: any, _ctx: any) => {
      record({ phase: "event", event: ev, keys: Object.keys(event || {}).sort() });
    });
  }
}
"""


def make_opencode_plugin_source(hold_nonce: str, append_nonce: str) -> str:
    return f"""import fs from "node:fs";

const LOG = process.env.PASSDOWN_PROBE_LOG;
const HOLD_NONCE = {json.dumps(hold_nonce)};
const APPEND_NONCE = {json.dumps(append_nonce)};
const record = (entry) => {{
  if (LOG) fs.appendFileSync(LOG, JSON.stringify(entry) + "\\n");
}};

let heldOnce = false;

record({{ phase: "module_top_level" }});

export default {{
  id: "passdown-probe",
  async setup(ctx) {{
    record({{
      phase: "setup",
      ctxKeys: Object.keys(ctx || {{}}).sort(),
      toolKeys: ctx?.tool ? Object.keys(ctx.tool).sort() : [],
      sessionKeys: ctx?.session ? Object.keys(ctx.session).sort() : [],
      eventKeys: ctx?.event ? Object.keys(ctx.event).sort() : [],
      sessionInstructionsKeys: ctx?.session?.instructions
        ? Object.keys(ctx.session.instructions).sort()
        : [],
    }});

    if (typeof ctx?.event?.subscribe === "function") {{
      const sub = ctx.event.subscribe((ev) => {{
        record({{ phase: "event_sub", type: ev?.type, keys: Object.keys(ev || {{}}).sort() }});
      }});
      record({{
        phase: "event_sub_registered",
        retType: typeof sub,
        argLen: ctx.event.subscribe.length,
      }});
    }}

    if (typeof ctx?.tool?.hook === "function") {{
      await ctx.tool.hook("execute.before", async (event) => {{
        record({{
          phase: "execute.before",
          keys: Object.keys(event || {{}}).sort(),
          tool: event?.tool,
          inputKeys: event?.input ? Object.keys(event.input).sort() : null,
        }});
        if (!heldOnce && event?.tool === "read") {{
          heldOnce = true;
          throw new Error(`PASSDOWN_PROBE_HOLD_ONCE: retry reading alpha.txt (${{HOLD_NONCE}}).`);
        }}
      }});

      await ctx.tool.hook("execute.after", async (event) => {{
        const resultInfo = event?.result && typeof event.result === "object"
          ? {{
              keys: Object.keys(event.result).sort(),
              contentIsArray: Array.isArray(event.result.content),
            }}
          : typeof event?.result;
        record({{
          phase: "execute.after",
          keys: Object.keys(event || {{}}).sort(),
          tool: event?.tool,
          status: event?.status,
          hasOutput: "output" in (event || {{}}),
          hasResult: "result" in (event || {{}}),
          resultInfo,
        }});
        if (event?.tool === "read" && event?.result && Array.isArray(event.result.content)) {{
          event.result.content.push({{
            type: "text",
            text: `\\n${{APPEND_NONCE}}`,
          }});
        }}
      }});
    }}

    if (typeof ctx?.session?.hook === "function") {{
      try {{
        await ctx.session.hook("compaction", async (event) => {{
          record({{ phase: "session.compaction", keys: Object.keys(event || {{}}).sort() }});
        }});
        record({{ phase: "session.compaction_registered", ok: true }});
      }} catch (err) {{
        record({{ phase: "session.compaction_registered", ok: false, error: String(err) }});
      }}
    }}
  }},
}};
"""


def setup_workspace(
    agent: str,
    root: Path,
    hold_nonce: str,
    append_nonce: str,
) -> dict[str, Path]:
    repo = root / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "init", "-q"],
        cwd=repo,
        env=isolated_git_env(),
        stdin=subprocess.DEVNULL,
        check=True,
    )
    (repo / "alpha.txt").write_text("ORIGINAL_ALPHA_CONTENT\n", encoding="utf-8")

    logs = root / "logs"
    home = root / "home"
    xdg_config = root / "xdg_config"
    xdg_data = root / "xdg_data"
    xdg_state = root / "xdg_state"
    xdg_cache = root / "xdg_cache"
    tmp_dir = root / "tmp"
    for directory in (logs, home, xdg_config, xdg_data, xdg_state, xdg_cache, tmp_dir):
        directory.mkdir(parents=True, exist_ok=True)

    paths: dict[str, Path] = {
        "root": root,
        "repo": repo,
        "logs": logs,
        "home": home,
        "xdg_config": xdg_config,
        "xdg_data": xdg_data,
        "xdg_state": xdg_state,
        "xdg_cache": xdg_cache,
        "tmp": tmp_dir,
    }

    if agent == "pi":
        agent_dir = root / "pi-agent"
        session_dir = root / "pi-session"
        ext_path = repo / ".pi" / "extensions" / "probe.ts"
        agent_dir.mkdir(parents=True, exist_ok=True)
        session_dir.mkdir(parents=True, exist_ok=True)
        ext_path.parent.mkdir(parents=True, exist_ok=True)
        ext_path.write_text(make_pi_extension_source(), encoding="utf-8")
        paths.update(
            {
                "agent_dir": agent_dir,
                "session_dir": session_dir,
                "extension": ext_path,
            }
        )
    elif agent == "opencode":
        plugin_path = repo / ".opencode" / "plugins" / "probe" / "index.js"
        plugin_path.parent.mkdir(parents=True, exist_ok=True)
        plugin_path.write_text(
            make_opencode_plugin_source(hold_nonce, append_nonce),
            encoding="utf-8",
        )
        paths["plugin"] = plugin_path
    else:
        raise ValueError(f"Unsupported agent: {agent}")

    return paths


def build_base_env(agent: str, paths: dict[str, Path], log_path: Path) -> dict[str, str]:
    env = {k: os.environ[k] for k in SAFE_ENV_KEYS if k in os.environ}
    env["PASSDOWN_PROBE_LOG"] = str(log_path)
    env["HOME"] = str(paths["home"])
    env["XDG_CONFIG_HOME"] = str(paths["xdg_config"])
    env["XDG_DATA_HOME"] = str(paths["xdg_data"])
    env["XDG_STATE_HOME"] = str(paths["xdg_state"])
    env["XDG_CACHE_HOME"] = str(paths["xdg_cache"])
    env["TMPDIR"] = str(paths["tmp"])
    if agent == "pi":
        env["PI_CODING_AGENT_DIR"] = str(paths["agent_dir"])
        env["PI_CODING_AGENT_SESSION_DIR"] = str(paths["session_dir"])
        env["PI_OFFLINE"] = "1"
    elif agent != "opencode":
        raise ValueError(f"Unsupported agent: {agent}")
    return env


def build_cases(
    agent: str,
    binary: str,
    paths: dict[str, Path],
    hold_nonce: str,
    append_nonce: str,
) -> list[dict[str, Any]]:
    logs = paths["logs"]
    if agent == "pi":
        return [
            {
                "id": "default_untrusted",
                "description": "Project-local .pi/extensions/probe.ts without trust override.",
                "cmd": [binary, "-p", "--no-session", "ping"],
                "log_path": logs / "default_untrusted.jsonl",
                "expected_hold_token": None,
                "expected_token": None,
            },
            {
                "id": "approved",
                "description": "Project-local .pi/extensions/probe.ts with one-run --approve.",
                "cmd": [binary, "-p", "--no-session", "--approve", "ping"],
                "log_path": logs / "approved.jsonl",
                "expected_hold_token": None,
                "expected_token": None,
            },
            {
                "id": "no_approve",
                "description": "Project-local .pi/extensions/probe.ts with --no-approve.",
                "cmd": [binary, "-p", "--no-session", "--no-approve", "ping"],
                "log_path": logs / "no_approve.jsonl",
                "expected_hold_token": None,
                "expected_token": None,
            },
            {
                "id": "explicit_extension",
                "description": "Explicit -e extension path combined with --no-approve.",
                "cmd": [
                    binary,
                    "-p",
                    "--no-session",
                    "--no-approve",
                    "-e",
                    str(paths["extension"]),
                    "ping",
                ],
                "log_path": logs / "explicit_extension.jsonl",
                "expected_hold_token": None,
                "expected_token": None,
            },
        ]
    if agent == "opencode":
        return [
            {
                "id": "plugin_list",
                "description": "Check plugin list stdout vs debug loading log for local directory plugin.",
                "cmd": [
                    binary,
                    "plugin",
                    "list",
                    "--standalone",
                    "--print-logs",
                    "--log-level",
                    "debug",
                ],
                "log_path": logs / "plugin_list.jsonl",
                "expected_hold_token": None,
                "expected_token": None,
            },
            {
                "id": "run_without_auto",
                "description": "Single non-tool turn without --auto to check project-local plugin loading.",
                "cmd": [
                    binary,
                    "run",
                    "--standalone",
                    "--archived",
                    "Reply with only: OK",
                ],
                "log_path": logs / "run_without_auto.jsonl",
                "expected_hold_token": None,
                "expected_token": None,
            },
            {
                "id": "run_read_hooks",
                "description": "Single-turn read probe exercising execute.before hold-once and execute.after content append.",
                "cmd": [
                    binary,
                    "run",
                    "--standalone",
                    "--archived",
                    "--auto",
                    (
                        "Read alpha.txt using the read tool. If the read is blocked once, "
                        "retry reading alpha.txt once. Reply with the exact file contents "
                        f"and any {append_nonce.split('_')[0]} token you saw verbatim."
                    ),
                ],
                "log_path": logs / "run_read_hooks.jsonl",
                "expected_hold_token": hold_nonce,
                "expected_token": append_nonce,
            },
        ]
    raise ValueError(f"Unsupported agent: {agent}")


def parse_event_log(log_path: Path) -> tuple[list[dict[str, Any]], int]:
    if not log_path.is_file():
        return [], 0
    events: list[dict[str, Any]] = []
    parse_errors = 0
    for raw_line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            parse_errors += 1
            continue
        if isinstance(item, dict):
            events.append(item)
        else:
            parse_errors += 1
    return events, parse_errors


def _detect_version(binary: str, cwd: Path, env: dict[str, str], timeout_s: int) -> str:
    try:
        rc, stdout, stderr, timed_out = _run_with_timeout(
            [binary, "--version"],
            cwd=cwd,
            env=env,
            timeout_s=min(timeout_s, 15),
        )
    except OSError as exc:
        return f"unknown ({sanitize_text(str(exc))})"
    if timed_out:
        return "unknown (timeout)"
    out = (stdout or stderr).strip().splitlines()
    return out[0] if out else f"exit_{rc}"


def summarize_case(
    agent: str,
    case_id: str,
    exit_code: int,
    stdout: str,
    stderr: str,
    events: list[dict[str, Any]],
    parse_errors: int,
    expected_hold_token: str | None = None,
    expected_token: str | None = None,
) -> dict[str, Any]:
    phases = [str(ev.get("phase")) for ev in events if ev.get("phase")]
    combined = f"{stdout}\n{stderr}".lower()
    auth_blocked = any(marker in combined for marker in AUTH_BLOCK_MARKERS)

    summary: dict[str, Any] = {
        "id": case_id,
        "status": "ok" if exit_code == 0 else ("auth_blocked" if auth_blocked else "nonzero_exit"),
        "exit_code": exit_code,
        "event_count": len(events),
        "parse_errors": parse_errors,
        "phases": phases,
        "auth_blocked": auth_blocked,
        "stdout_preview": stdout[:400],
        "stderr_preview": stderr[:400],
    }

    if agent == "pi":
        events_seen = [str(ev.get("event")) for ev in events if ev.get("phase") == "event"]
        factory = next((ev for ev in events if ev.get("phase") == "factory_init"), None)
        summary["events_seen"] = events_seen
        summary["extension_loaded"] = "factory_init" in phases
        summary["api_methods_count"] = len(factory.get("apiMethods", [])) if factory else 0
    elif agent == "opencode":
        setup = next((ev for ev in events if ev.get("phase") == "setup"), None)
        before_events = [ev for ev in events if ev.get("phase") == "execute.before"]
        after_events = [ev for ev in events if ev.get("phase") == "execute.after"]
        compaction_reg = next(
            (ev for ev in events if ev.get("phase") == "session.compaction_registered"),
            None,
        )
        hold_marker = expected_hold_token.lower() if expected_hold_token else "hold_once"
        summary["setup_called"] = setup is not None
        summary["ctx_keys"] = setup.get("ctxKeys", []) if setup else []
        summary["tool_keys"] = setup.get("toolKeys", []) if setup else []
        summary["session_keys"] = setup.get("sessionKeys", []) if setup else []
        summary["event_keys"] = setup.get("eventKeys", []) if setup else []
        summary["execute_before_count"] = len(before_events)
        summary["execute_after_count"] = len(after_events)
        summary["execute_after_has_result"] = any(ev.get("hasResult") is True for ev in after_events)
        summary["execute_after_has_output"] = any(ev.get("hasOutput") is True for ev in after_events)
        summary["hold_once_triggered"] = len(before_events) >= 2 and hold_marker in combined
        summary["compaction_hook_registered"] = (
            bool(compaction_reg.get("ok")) if compaction_reg else False
        )
        summary["plugin_list_empty_output"] = "no plugins found" in combined
        summary["plugin_loading_logged"] = "loading plugin" in combined
        if expected_token:
            summary["injected_token_echoed"] = expected_token in stdout
        else:
            summary["injected_token_echoed"] = None

    return sanitize_obj(summary)


def run_probe(
    agent: str,
    binary: str,
    dry_run: bool = False,
    keep_tmp: bool = False,
    timeout_s: int = 60,
) -> dict[str, Any]:
    resolved_binary = binary if dry_run else _ensure_executable(agent, binary)
    hold_nonce = f"PDHOLD_{secrets.token_hex(4).upper()}"
    append_nonce = f"PDAPPEND_{secrets.token_hex(4).upper()}"
    base_tmp = probe_base_tmp()
    base_tmp.mkdir(parents=True, exist_ok=True)
    ws_root = Path(tempfile.mkdtemp(prefix=f"passdown-probe-{agent}-", dir=str(base_tmp)))
    try:
        paths = setup_workspace(agent, ws_root, hold_nonce, append_nonce)
        cases = build_cases(agent, resolved_binary, paths, hold_nonce, append_nonce)
        generated_files = sorted(
            str(p.relative_to(paths["repo"]))
            for p in paths["repo"].rglob("*")
            if p.is_file() and ".git" not in p.parts
        )
        if dry_run:
            return sanitize_obj(
                {
                    "schema_version": 1,
                    "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "agent": agent,
                    "binary": resolved_binary,
                    "dry_run": True,
                    "status": "not_run",
                    "workspace_kept": keep_tmp,
                    "workspace_root": str(ws_root) if keep_tmp else None,
                    "generated_files": generated_files,
                    "cases": [
                        {
                            "id": case["id"],
                            "status": "not_run",
                            "description": case["description"],
                            "cmd": case["cmd"],
                        }
                        for case in cases
                    ],
                }
            )

        version_env = build_base_env(agent, paths, paths["logs"] / "version.jsonl")
        version = _detect_version(resolved_binary, paths["repo"], version_env, timeout_s)
        results: list[dict[str, Any]] = []
        for case in cases:
            env = build_base_env(agent, paths, case["log_path"])
            try:
                rc, stdout, stderr, timed_out = _run_with_timeout(
                    case["cmd"],
                    cwd=paths["repo"],
                    env=env,
                    timeout_s=timeout_s,
                )
            except OSError as exc:
                flag = _flag_for_agent(agent)
                raise ProbeBinaryError(
                    f"failed to run agent binary {sanitize_text(resolved_binary)}: "
                    f"{sanitize_text(str(exc))} (pass {flag} <path>)"
                ) from exc
            events, parse_errors = parse_event_log(case["log_path"])
            result = summarize_case(
                agent=agent,
                case_id=case["id"],
                exit_code=rc,
                stdout=stdout,
                stderr=stderr,
                events=events,
                parse_errors=parse_errors,
                expected_hold_token=case["expected_hold_token"],
                expected_token=case["expected_token"],
            )
            if timed_out:
                result["status"] = "timeout"
            result["description"] = case["description"]
            results.append(result)

        return sanitize_obj(
            {
                "schema_version": 1,
                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "agent": agent,
                "version": version,
                "binary": resolved_binary,
                "dry_run": False,
                "workspace_kept": keep_tmp,
                "workspace_root": str(ws_root) if keep_tmp else None,
                "generated_files": generated_files,
                "cases": results,
            }
        )
    finally:
        if not keep_tmp:
            shutil.rmtree(ws_root, ignore_errors=True)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent", choices=("pi", "opencode"), required=True)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Generate throwaway files and print planned commands without invoking the agent CLI.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Write sanitized JSON output to this path (defaults to stdout).",
    )
    parser.add_argument(
        "--keep-tmp",
        action="store_true",
        help="Keep the temporary passdown-probe-* directory after exiting.",
    )
    parser.add_argument("--pi-bin", default=None, help="Override path to the pi executable.")
    parser.add_argument(
        "--opencode-bin",
        default=None,
        help="Override path to the opencode executable.",
    )
    parser.add_argument("--timeout", type=int, default=60, help="Per-case timeout in seconds.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.timeout <= 0:
        sys.stderr.write("--timeout must be positive\n")
        return 2
    override = args.pi_bin if args.agent == "pi" else args.opencode_bin
    binary = resolve_agent_binary(args.agent, override=override)
    try:
        report = run_probe(
            agent=args.agent,
            binary=binary,
            dry_run=args.dry_run,
            keep_tmp=args.keep_tmp,
            timeout_s=args.timeout,
        )
    except ProbeBinaryError as exc:
        sys.stderr.write(f"error: {sanitize_text(str(exc))}\n")
        return 2
    rendered = json.dumps(report, indent=2) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
        sys.stderr.write(f"[probe] wrote {sanitize_text(str(args.output))}\n")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
