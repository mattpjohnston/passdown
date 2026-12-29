#!/usr/bin/env python3
"""Offline unit tests for probe_extensions.py (no network or LLM calls)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import probe_extensions  # noqa: E402


class SanitizeTests(unittest.TestCase):
    def test_sanitize_text_and_obj_redacts_home_paths(self) -> None:
        raw = {
            "linux": "/home/alice/.pi/agent/auth.json",
            "mac": "/Users/bob/Library/Application Support/opencode",
            "ls": "drwxr-xr-x. 1 alice alice 44 Dec 29 22:58 .",
            "custom": ["/srv/custom-home/work", "plain"],
        }
        cleaned = probe_extensions.sanitize_obj(
            raw,
            extra_homes=("/srv/custom-home",),
            extra_users=("alice",),
        )
        self.assertEqual(cleaned["linux"], "<HOME>/.pi/agent/auth.json")
        self.assertEqual(cleaned["mac"], "<HOME>/Library/Application Support/opencode")
        self.assertEqual(cleaned["ls"], "drwxr-xr-x. 1 <USER> <USER> 44 Dec 29 22:58 .")
        self.assertEqual(cleaned["custom"], ["<HOME>/work", "plain"])


class GeneratorTests(unittest.TestCase):
    def test_make_pi_extension_source_registers_expected_events(self) -> None:
        src = probe_extensions.make_pi_extension_source()
        for event_name in (
            "session_start",
            "before_agent_start",
            "tool_call",
            "tool_result",
            "session_before_compact",
            "session_compact",
            "session_compact_failed",
            "session_shutdown",
        ):
            self.assertIn(f'"{event_name}"', src)
        self.assertIn("PASSDOWN_PROBE_LOG", src)

    def test_make_opencode_plugin_source_uses_v2_shape_and_nonce(self) -> None:
        src = probe_extensions.make_opencode_plugin_source("PDPROBE_TEST1234")
        self.assertIn('id: "passdown-probe"', src)
        self.assertIn("async setup(ctx)", src)
        self.assertIn('ctx.tool.hook("execute.before"', src)
        self.assertIn('ctx.tool.hook("execute.after"', src)
        self.assertIn('ctx.session.hook("compaction"', src)
        self.assertIn("event.result.content.push", src)
        self.assertIn("PDPROBE_TEST1234", src)


class WorkspaceAndDryRunTests(unittest.TestCase):
    def test_resolve_agent_binary_skips_agent_launch_wrapper(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bin_a = Path(td) / "a"
            bin_b = Path(td) / "b"
            bin_a.mkdir()
            bin_b.mkdir()
            wrapper = bin_a / "agent-launch"
            wrapper.write_text("#!/bin/sh\n", encoding="utf-8")
            wrapper.chmod(wrapper.stat().st_mode | stat.S_IEXEC)
            (bin_a / "pi").symlink_to(wrapper)
            real = bin_b / "pi"
            real.write_text("#!/bin/sh\n", encoding="utf-8")
            real.chmod(real.stat().st_mode | stat.S_IEXEC)
            resolved = probe_extensions.resolve_agent_binary(
                "pi",
                path_env=os.pathsep.join((str(bin_a), str(bin_b))),
            )
            self.assertEqual(resolved, str(real))

    def test_dry_run_pi_creates_isolated_env_and_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {"TMPDIR": td}, clear=False):
                kept = probe_extensions.run_probe("pi", "/usr/bin/pi", dry_run=True, keep_tmp=True)
                kept_root = Path(kept["workspace_root"])
                self.assertTrue(kept_root.is_dir())
                self.assertIn(".pi/extensions/probe.ts", kept["generated_files"])
                self.assertEqual(kept["status"], "not_run")
                self.assertEqual(
                    [c["id"] for c in kept["cases"]],
                    ["default_untrusted", "approved", "no_approve", "explicit_extension"],
                )
                probe_extensions.shutil.rmtree(kept_root)

                cleaned = probe_extensions.run_probe("pi", "/usr/bin/pi", dry_run=True, keep_tmp=False)
                self.assertFalse(cleaned["workspace_kept"])
                self.assertIsNone(cleaned["workspace_root"])
                self.assertEqual(list(Path(td).glob("passdown-probe-pi-*")), [])

    def test_dry_run_opencode_isolates_xdg_dirs_and_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "ws"
            paths = probe_extensions.setup_workspace("opencode", root, "PDPROBE_ABCD1234")
            env = probe_extensions.build_base_env("opencode", paths, paths["logs"] / "events.jsonl")
            for key in ("HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "TMPDIR"):
                self.assertTrue(env[key].startswith(str(root)))
            self.assertNotIn("OPENAI_API_KEY", env)
            self.assertTrue(paths["plugin"].is_file())

            with mock.patch.dict(os.environ, {"TMPDIR": td}, clear=False):
                report = probe_extensions.run_probe("opencode", "/usr/bin/opencode", dry_run=True, keep_tmp=False)
            self.assertEqual(report["status"], "not_run")
            self.assertIn(".opencode/plugins/probe/index.js", report["generated_files"])
            self.assertEqual(list(Path(td).glob("passdown-probe-opencode-*")), [])


class ParsingAndSummaryTests(unittest.TestCase):
    def test_parse_event_log_handles_valid_and_malformed_lines(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "events.jsonl"
            log.write_text(
                '{"phase":"module_top_level"}\nnot-json\n[1,2]\n\n{"phase":"setup"}\n',
                encoding="utf-8",
            )
            events, errors = probe_extensions.parse_event_log(log)
            self.assertEqual(events, [{"phase": "module_top_level"}, {"phase": "setup"}])
            self.assertEqual(errors, 2)

    def test_summarize_case_pi_auth_blocked_and_approved(self) -> None:
        events = [
            {"phase": "module_top_level"},
            {"phase": "factory_init", "hasOn": True, "apiMethods": ["on", "registerTool"]},
            {"phase": "event", "event": "session_start", "keys": ["reason", "type"]},
            {"phase": "event", "event": "session_shutdown", "keys": ["reason", "type"]},
        ]
        summary = probe_extensions.summarize_case(
            agent="pi",
            case_id="approved",
            exit_code=1,
            stdout="",
            stderr="Warning: No models available.\nSee /home/alice/docs/providers.md",
            events=events,
            parse_errors=0,
        )
        self.assertEqual(summary["status"], "auth_blocked")
        self.assertTrue(summary["extension_loaded"])
        self.assertEqual(summary["events_seen"], ["session_start", "session_shutdown"])
        self.assertEqual(summary["api_methods_count"], 2)
        self.assertNotIn("/home/alice", summary["stderr_preview"])
        self.assertIn("<HOME>/docs/providers.md", summary["stderr_preview"])

    def test_summarize_case_opencode_hold_once_injection_and_plugin_list_quirk(self) -> None:
        plugin_list_summary = probe_extensions.summarize_case(
            agent="opencode",
            case_id="plugin_list",
            exit_code=0,
            stdout="No plugins found\n",
            stderr='msg="loading plugin" id=/home/alice/repo/.opencode/plugins/probe',
            events=[{"phase": "module_top_level"}],
            parse_errors=0,
        )
        self.assertTrue(plugin_list_summary["plugin_list_empty_output"])
        self.assertTrue(plugin_list_summary["plugin_loading_logged"])
        self.assertNotIn("/home/alice", plugin_list_summary["stderr_preview"])

        read_events = [
            {"phase": "setup", "ctxKeys": ["event", "session", "tool"], "toolKeys": ["hook"], "sessionKeys": ["hook"], "eventKeys": ["subscribe"]},
            {"phase": "session.compaction_registered", "ok": True},
            {"phase": "execute.before", "tool": "read"},
            {"phase": "execute.before", "tool": "read"},
            {"phase": "execute.after", "tool": "read", "hasResult": True, "hasOutput": False},
        ]
        read_summary = probe_extensions.summarize_case(
            agent="opencode",
            case_id="run_read_hooks",
            exit_code=0,
            stdout="ORIGINAL_ALPHA_CONTENT\nPDPROBE_9999AAAA\n",
            stderr="Error: PASSDOWN_PROBE_HOLD_ONCE: retry reading alpha.txt (PDPROBE_9999AAAA).",
            events=read_events,
            parse_errors=0,
            expected_token="PDPROBE_9999AAAA",
        )
        self.assertTrue(read_summary["setup_called"])
        self.assertTrue(read_summary["compaction_hook_registered"])
        self.assertTrue(read_summary["execute_after_has_result"])
        self.assertFalse(read_summary["execute_after_has_output"])
        self.assertTrue(read_summary["hold_once_triggered"])
        self.assertTrue(read_summary["injected_token_echoed"])


class CliTests(unittest.TestCase):
    def test_cli_dry_run_writes_sanitized_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = {**os.environ, "TMPDIR": td}
            for agent in ("pi", "opencode"):
                out_path = Path(td) / f"{agent}.json"
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(HERE / "probe_extensions.py"),
                        "--agent",
                        agent,
                        "--dry-run",
                        "--output",
                        str(out_path),
                    ],
                    env=env,
                    text=True,
                    capture_output=True,
                    check=True,
                )
                self.assertIn("wrote", proc.stderr)
                raw = out_path.read_text(encoding="utf-8")
                self.assertNotIn(str(Path.home()), raw)
                parsed = json.loads(raw)
                self.assertEqual(parsed["agent"], agent)
                self.assertEqual(parsed["status"], "not_run")


if __name__ == "__main__":
    unittest.main()
