#!/usr/bin/env python3
"""Universal hook executable driven by a declarative JSON spec."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _extract_tool_name(payload: dict[str, Any]) -> str:
    if isinstance(payload.get("tool_name"), str):
        return payload["tool_name"]
    tc = payload.get("toolCall")
    if isinstance(tc, dict) and isinstance(tc.get("name"), str):
        return tc["name"]
    return ""


def _extract_tool_args(payload: dict[str, Any]) -> dict[str, Any]:
    if isinstance(payload.get("tool_input"), dict):
        return payload["tool_input"]
    tc = payload.get("toolCall")
    if isinstance(tc, dict) and isinstance(tc.get("args"), dict):
        return tc["args"]
    return {}


def _matches_target(spec: dict[str, Any], payload: dict[str, Any]) -> bool:
    target_tool = spec.get("target_tool_regex")
    if target_tool:
        tool_name = _extract_tool_name(payload)
        if not re.search(target_tool, tool_name):
            return False
    target_arg = spec.get("target_arg_regex")
    if target_arg:
        args_text = json.dumps(_extract_tool_args(payload), sort_keys=True)
        if not re.search(target_arg, args_text):
            return False
    return True


def _check_agy_output_file(payload: dict[str, Any]) -> dict[str, Any] | None:
    art_dir = payload.get("artifactDirectoryPath")
    step_idx = payload.get("stepIdx")
    if not isinstance(art_dir, str) or step_idx is None:
        return None
    out_path = Path(art_dir) / ".system_generated" / "steps" / str(step_idx) / "output.txt"
    info: dict[str, Any] = {"path_suffix": f".system_generated/steps/{step_idx}/output.txt"}
    if out_path.is_file():
        data = out_path.read_text(encoding="utf-8", errors="replace")
        info["exists"] = True
        info["bytes"] = len(data.encode("utf-8"))
        info["preview"] = data[:500]
        return info
    info["exists"] = False
    return info


def _load_state(state_path: Path | None) -> dict[str, Any]:
    if state_path is None or not state_path.is_file():
        return {}
    try:
        return json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def _save_state(state_path: Path | None, state: dict[str, Any]) -> None:
    if state_path is None:
        return
    state_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = state_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state), encoding="utf-8")
    os.replace(tmp, state_path)


def _is_ranged_read(args: dict[str, Any]) -> bool:
    for key in ("offset", "limit", "StartLine", "EndLine"):
        val = args.get(key)
        if val is not None and val != "":
            return True
    return False


def _default_allow_output(agent: str, event: str) -> bytes:
    if agent == "agy":
        if event == "PreToolUse":
            return json.dumps({"decision": "allow"}).encode("utf-8")
        if event == "Stop":
            return json.dumps({"decision": ""}).encode("utf-8")
        return b"{}"
    return b"{}"


def _emit_json(obj: dict[str, Any]) -> bytes:
    return (json.dumps(obj) + "\n").encode("utf-8")


def _compute_response(
    spec: dict[str, Any],
    event: str,
    payload: dict[str, Any],
    agy_output_info: dict[str, Any] | None,
) -> tuple[int, bytes, bytes, dict[str, Any]]:
    agent = str(spec.get("agent", "claude"))
    mode = str(spec.get("mode", "observe"))
    active_events = spec.get("events")
    if isinstance(active_events, list) and event not in active_events:
        return 0, _default_allow_output(agent, event), b"", {"applied": False}

    if mode == "observe":
        return 0, _default_allow_output(agent, event), b"", {"applied": True, "mode": "observe"}

    if not _matches_target(spec, payload):
        return 0, _default_allow_output(agent, event), b"", {"applied": False, "reason": "target_mismatch"}

    nonce = str(spec.get("nonce", ""))
    note_text = str(spec.get("note_text", f"PROBE_NOTE {nonce}".strip()))
    reason_text = str(spec.get("reason_text", f"Blocked by probe ({nonce})".strip()))
    state_path = Path(spec["state_path"]) if spec.get("state_path") else None

    if mode == "failure_mode":
        kind = str(spec.get("failure_kind", "crash_exit_1"))
        if kind == "crash_exit_1":
            return 1, b"", f"HOOK_CRASH_STDERR_{nonce}\n".encode("utf-8"), {"applied": True, "failure_kind": kind}
        if kind == "crash_exit_2":
            return 2, b"", f"HOOK_EXIT2_STDERR_{nonce}\n".encode("utf-8"), {"applied": True, "failure_kind": kind}
        if kind == "sleep_timeout":
            sleep_s = float(spec.get("sleep_seconds", 5.0))
            time.sleep(sleep_s)
            return 0, _default_allow_output(agent, event), b"", {"applied": True, "failure_kind": kind}
        if kind == "bad_non_json":
            return 0, b"not json {{{", b"", {"applied": True, "failure_kind": kind}
        if kind == "bad_unknown_key":
            if agent == "agy":
                obj: dict[str, Any] = {
                    "unknownKey": 123,
                    "decision": spec.get("sibling_decision", "allow"),
                    "reason": f"PD_UNK_{nonce}",
                }
            else:
                obj = {
                    "unknownKey": 123,
                    "hookSpecificOutput": {
                        "hookEventName": event,
                        "additionalContext": f"PD_UNK_{nonce}",
                    },
                }
            return 0, _emit_json(obj), b"", {"applied": True, "failure_kind": kind}
        if kind == "bad_bom_json":
            if agent == "agy":
                if event == "PreToolUse":
                    obj = {"decision": "allow", "reason": f"PD_BOM_{nonce}"}
                elif event == "PreInvocation":
                    obj = {"injectSteps": [{"systemMessage": {"systemMessage": f"PD_BOM_{nonce}"}}]}
                else:
                    obj = {"overwriteResult": f"PD_BOM_{nonce}"}
            else:
                obj = {
                    "hookSpecificOutput": {
                        "hookEventName": event,
                        "additionalContext": f"PD_BOM_{nonce}",
                    }
                }
            return 0, b"\xef\xbb\xbf" + _emit_json(obj), b"", {"applied": True, "failure_kind": kind}
        if kind == "bad_half_emoji_bytes":
            return 0, b'{"note":"half-\xf0\x9f"}', b"", {"applied": True, "failure_kind": kind}
        if kind == "bad_large_100kb":
            pad = "A" * 100_000
            big = f"PD_LARGE_START_{nonce} {pad} PD_LARGE_END_{nonce}"
            if agent == "agy":
                if event == "PostToolUse":
                    return 0, _emit_json({"overwriteResult": big}), b"", {"applied": True, "failure_kind": kind}
                if event == "PreInvocation":
                    return (
                        0,
                        _emit_json({"injectSteps": [{"systemMessage": {"systemMessage": big}}]}),
                        b"",
                        {"applied": True, "failure_kind": kind},
                    )
                return 0, _emit_json({"decision": "allow", "reason": big}), b"", {"applied": True, "failure_kind": kind}
            return (
                0,
                _emit_json(
                    {
                        "hookSpecificOutput": {
                            "hookEventName": event,
                            "additionalContext": big,
                        }
                    }
                ),
                b"",
                {"applied": True, "failure_kind": kind},
            )

    if mode == "refuse":
        if agent == "agy":
            if event == "PreToolUse":
                return 0, _emit_json({"decision": "deny", "reason": reason_text}), b"", {"applied": True, "mode": "refuse"}
            if event == "PreInvocation":
                return (
                    0,
                    _emit_json(
                        {
                            "injectSteps": [{"errorMessage": {"userMessage": reason_text}}],
                            "terminationBehavior": "terminate",
                        }
                    ),
                    b"",
                    {"applied": True, "mode": "refuse"},
                )
            return 0, _default_allow_output(agent, event), b"", {"applied": False}
        # Claude Code & Codex dialect
        if event == "UserPromptSubmit":
            return 0, _emit_json({"decision": "block", "reason": reason_text}), b"", {"applied": True, "mode": "refuse"}
        if event == "PreToolUse":
            return (
                0,
                _emit_json(
                    {
                        "hookSpecificOutput": {
                            "hookEventName": "PreToolUse",
                            "permissionDecision": "deny",
                            "permissionDecisionReason": reason_text,
                        }
                    }
                ),
                b"",
                {"applied": True, "mode": "refuse"},
            )
        return 0, _default_allow_output(agent, event), b"", {"applied": False}

    if mode == "inject_note":
        once = bool(spec.get("once", False))
        state = _load_state(state_path)
        if once and state.get(f"injected_{event}"):
            return 0, _default_allow_output(agent, event), b"", {"applied": False, "reason": "already_injected"}
        if once:
            state[f"injected_{event}"] = True
            _save_state(state_path, state)

        if agent == "agy":
            channel = str(spec.get("agy_channel", "systemMessage"))
            if event == "PreInvocation":
                only_inv0 = bool(spec.get("only_invocation_zero", True))
                if only_inv0 and payload.get("invocationNum", 0) != 0:
                    return 0, b"{}", b"", {"applied": False, "reason": "invocation_gt_0"}
                after_tool = spec.get("only_invocation_eq")
                if after_tool is not None and payload.get("invocationNum") != after_tool:
                    return 0, b"{}", b"", {"applied": False, "reason": "invocation_mismatch"}
                if channel == "userMessage":
                    step: dict[str, Any] = {"userMessage": note_text}
                else:
                    step = {"systemMessage": {"systemMessage": note_text}}
                return 0, _emit_json({"injectSteps": [step]}), b"", {"applied": True, "channel": channel}
            if event == "SessionStart":
                if channel == "userMessage":
                    step = {"userMessage": note_text}
                else:
                    step = {"systemMessage": {"systemMessage": note_text}}
                return 0, _emit_json({"injectSteps": [step]}), b"", {"applied": True, "channel": channel}
            if event == "PreToolUse":
                return (
                    0,
                    _emit_json({"decision": "allow", "reason": note_text}),
                    b"",
                    {"applied": True, "channel": "PreToolUse.reason"},
                )
            if event == "PostToolUse":
                # Prefer direct payload["result"] (agy 1.6+), falling back to output.txt.
                if channel == "overwrite_append":
                    orig: str | None = None
                    if isinstance(payload.get("result"), str):
                        orig = payload["result"]
                    elif agy_output_info and agy_output_info.get("exists"):
                        art_dir = payload.get("artifactDirectoryPath", "")
                        step_idx = payload.get("stepIdx")
                        out_path = Path(art_dir) / ".system_generated" / "steps" / str(step_idx) / "output.txt"
                        orig = out_path.read_text(encoding="utf-8", errors="replace")
                    if orig is not None:
                        return (
                            0,
                            _emit_json({"overwriteResult": f"{orig}\n\n[HOOK NOTE]: {note_text}"}),
                            b"",
                            {"applied": True, "channel": "overwrite_append"},
                        )
                    return 0, b"{}", b"", {"applied": False, "reason": "no_output_to_append"}
                if channel == "overwrite_replace":
                    return (
                        0,
                        _emit_json({"overwriteResult": note_text}),
                        b"",
                        {"applied": True, "channel": "overwrite_replace"},
                    )
                return 0, b"{}", b"", {"applied": False, "reason": "no_output_to_append"}
            return 0, _default_allow_output(agent, event), b"", {"applied": False}

        # Claude Code & Codex dialect
        if event == "PreToolUse":
            return (
                0,
                _emit_json(
                    {
                        "hookSpecificOutput": {
                            "hookEventName": event,
                            "permissionDecision": "allow",
                            "additionalContext": note_text,
                        }
                    }
                ),
                b"",
                {"applied": True, "channel": "PreToolUse.additionalContext"},
            )
        return (
            0,
            _emit_json(
                {
                    "hookSpecificOutput": {
                        "hookEventName": event,
                        "additionalContext": note_text,
                    }
                }
            ),
            b"",
            {"applied": True, "channel": f"{event}.additionalContext"},
        )

    if mode == "modify_result":
        replacement = str(spec.get("replacement", f"PD_REPLACED_{nonce}"))
        field = str(spec.get("result_field", "auto"))
        if agent == "agy":
            if event == "PostToolUse":
                return (
                    0,
                    _emit_json({"overwriteResult": replacement}),
                    b"",
                    {"applied": True, "field": "overwriteResult"},
                )
            return 0, _default_allow_output(agent, event), b"", {"applied": False}

        if event in {"PostToolUse", "PostToolUseFailure"}:
            if field == "updatedMCPToolOutput":
                payload_out: dict[str, Any] = {
                    "hookSpecificOutput": {
                        "hookEventName": event,
                        "updatedMCPToolOutput": {"content": [{"type": "text", "text": replacement}]},
                    }
                }
            elif field == "updatedToolOutput_str":
                payload_out = {
                    "hookSpecificOutput": {
                        "hookEventName": event,
                        "updatedToolOutput": replacement,
                    }
                }
            elif field == "updatedMCPToolOutput_str":
                payload_out = {
                    "hookSpecificOutput": {
                        "hookEventName": event,
                        "updatedMCPToolOutput": replacement,
                    }
                }
            else:
                tool_name = _extract_tool_name(payload)
                if tool_name.startswith("mcp__"):
                    payload_out = {
                        "hookSpecificOutput": {
                            "hookEventName": event,
                            "updatedMCPToolOutput": replacement,
                        }
                    }
                else:
                    payload_out = {
                        "hookSpecificOutput": {
                            "hookEventName": event,
                            "updatedToolOutput": replacement,
                        }
                    }
            return 0, _emit_json(payload_out), b"", {"applied": True, "field": field}
        return 0, _default_allow_output(agent, event), b"", {"applied": False}

    if mode == "modify_input":
        overwrite_args = spec.get("overwrite_args") or {}
        if agent == "agy":
            if event == "PreToolUse":
                return (
                    0,
                    _emit_json({"decision": "allow", "overwrite": overwrite_args}),
                    b"",
                    {"applied": True, "field": "overwrite"},
                )
            return 0, _default_allow_output(agent, event), b"", {"applied": False}
        if event == "PreToolUse":
            merged = dict(_extract_tool_args(payload))
            merged.update(overwrite_args)
            return (
                0,
                _emit_json(
                    {
                        "hookSpecificOutput": {
                            "hookEventName": "PreToolUse",
                            "permissionDecision": "allow",
                            "updatedInput": merged,
                        }
                    }
                ),
                b"",
                {"applied": True, "field": "updatedInput"},
            )
        return 0, _default_allow_output(agent, event), b"", {"applied": False}

    if mode == "hold_once":
        if event != "PreToolUse":
            return 0, _default_allow_output(agent, event), b"", {"applied": False}
        args = _extract_tool_args(payload)
        if _is_ranged_read(args):
            return 0, _default_allow_output(agent, event), b"", {"applied": False, "reason": "ranged_read_allowed"}
        state = _load_state(state_path)
        count = int(state.get("full_reads", 0))
        if count == 0:
            state["full_reads"] = 1
            _save_state(state_path, state)
            map_msg = str(spec.get("map_text", reason_text))
            if agent == "agy":
                return (
                    0,
                    _emit_json({"decision": "deny", "reason": map_msg}),
                    b"",
                    {"applied": True, "action": "held_first_full_read"},
                )
            return (
                0,
                _emit_json(
                    {
                        "hookSpecificOutput": {
                            "hookEventName": "PreToolUse",
                            "permissionDecision": "deny",
                            "permissionDecisionReason": map_msg,
                        }
                    }
                ),
                b"",
                {"applied": True, "action": "held_first_full_read"},
            )
        state["full_reads"] = count + 1
        _save_state(state_path, state)
        return 0, _default_allow_output(agent, event), b"", {"applied": True, "action": "allowed_repeat_full_read"}

    return 0, _default_allow_output(agent, event), b"", {"applied": False, "reason": f"unknown_mode:{mode}"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Declarative hook probe driver")
    parser.add_argument("--spec", type=Path, required=True, help="JSON spec file")
    parser.add_argument("--event", required=True, help="Hook event name")
    args = parser.parse_args(argv)

    spec = json.loads(args.spec.read_text(encoding="utf-8"))
    raw_stdin = sys.stdin.buffer.read()

    parse_error: str | None = None
    payload: dict[str, Any] = {}
    try:
        decoded = raw_stdin.removeprefix(b"\xef\xbb\xbf").decode("utf-8")
        obj = json.loads(decoded) if decoded.strip() else {}
        if isinstance(obj, dict):
            payload = obj
        else:
            parse_error = f"expected object, got {type(obj).__name__}"
    except Exception as exc:  # noqa: BLE001
        parse_error = str(exc)

    agy_output_info = None
    if spec.get("agent") == "agy" and args.event == "PostToolUse":
        agy_output_info = _check_agy_output_file(payload)

    exit_code, stdout_bytes, stderr_bytes, meta = _compute_response(
        spec, args.event, payload, agy_output_info
    )
    capture_path = spec.get("capture_file_on_post")
    if args.event == "PostToolUse" and isinstance(capture_path, str) and _matches_target(spec, payload):
        try:
            meta["captured_file_text"] = Path(capture_path).read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            pass

    log_path_raw = spec.get("log_path")
    if log_path_raw:
        log_path = Path(log_path_raw)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "timestamp": _utc_now(),
            "agent": spec.get("agent"),
            "event": args.event,
            "stdin_bytes": len(raw_stdin),
            "parse_error": parse_error,
            "payload": payload,
            "agy_output_file": agy_output_info,
            "meta": meta,
            "exit_code": exit_code,
            "stdout_bytes": len(stdout_bytes),
            "stdout_preview": stdout_bytes[:800].decode("utf-8", errors="replace"),
            "stderr_preview": stderr_bytes[:400].decode("utf-8", errors="replace"),
        }
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")

    if stdout_bytes:
        sys.stdout.buffer.write(stdout_bytes)
        sys.stdout.buffer.flush()
    if stderr_bytes:
        sys.stderr.buffer.write(stderr_bytes)
        sys.stderr.buffer.flush()
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
