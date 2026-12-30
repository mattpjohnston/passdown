#!/usr/bin/env python3
"""Offline unit tests for probe_extensions.py (no network or LLM calls)."""

from __future__ import annotations

import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import probe_extensions  # noqa: E402


def _write_exec(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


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

    def test_make_opencode_plugin_source_uses_distinct_nonces_and_v2_shape(self) -> None:
        src = probe_extensions.make_opencode_plugin_source("PDHOLD_1111AAAA", "PDAPPEND_2222BBBB")
        self.assertIn('id: "passdown-probe"', src)
        self.assertIn("async setup(ctx)", src)
        self.assertIn('ctx.tool.hook("execute.before"', src)
        self.assertIn('ctx.tool.hook("execute.after"', src)
        self.assertIn('ctx.session.hook("compaction"', src)
        self.assertIn("event.result.content.push", src)
        self.assertIn("PDHOLD_1111AAAA", src)
        self.assertIn("PDAPPEND_2222BBBB", src)
        self.assertIn("${HOLD_NONCE}", src)
        self.assertIn("${APPEND_NONCE}", src)


class WorkspaceAndIsolationTests(unittest.TestCase):
    def test_isolated_git_env_scrubs_git_vars(self) -> None:
        dirty = {
            "PATH": "/usr/bin",
            "GIT_DIR": "/some/repo/.git",
            "GIT_WORK_TREE": "/some/repo",
            "GIT_INDEX_FILE": "/some/index",
            "GIT_COMMON_DIR": "/some/common",
            "GIT_OBJECT_DIRECTORY": "/some/objs",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES": "/some/alt",
        }
        cleaned = probe_extensions.isolated_git_env(dirty)
        for key in probe_extensions.GIT_SCRUB_KEYS:
            self.assertNotIn(key, cleaned)
        self.assertEqual(cleaned["GIT_CONFIG_GLOBAL"], "/dev/null")
        self.assertEqual(cleaned["GIT_CONFIG_NOSYSTEM"], "1")

    def test_resolve_agent_binary_skips_agent_launch_wrapper(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bin_a = Path(td) / "a"
            bin_b = Path(td) / "b"
            bin_a.mkdir()
            bin_b.mkdir()
            wrapper = _write_exec(bin_a / "agent-launch", "#!/bin/sh\n")
            (bin_a / "pi").symlink_to(wrapper)
            real = _write_exec(bin_b / "pi", "#!/bin/sh\n")
            resolved = probe_extensions.resolve_agent_binary(
                "pi",
                path_env=os.pathsep.join((str(bin_a), str(bin_b))),
            )
            self.assertEqual(resolved, str(real))

    def test_dry_run_pi_isolates_home_and_xdg_dirs_and_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "ws"
            paths = probe_extensions.setup_workspace(
                "pi", root, "PDHOLD_AAAA1111", "PDAPPEND_BBBB2222"
            )
            with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "fake-not-passed"}, clear=False):
                env = probe_extensions.build_base_env("pi", paths, paths["logs"] / "events.jsonl")
            for key in (
                "HOME",
                "XDG_CONFIG_HOME",
                "XDG_DATA_HOME",
                "XDG_STATE_HOME",
                "XDG_CACHE_HOME",
                "TMPDIR",
                "PI_CODING_AGENT_DIR",
                "PI_CODING_AGENT_SESSION_DIR",
            ):
                self.assertTrue(env[key].startswith(str(root)), f"{key}={env[key]}")
            self.assertEqual(env["PI_OFFLINE"], "1")
            self.assertNotIn("OPENAI_API_KEY", env)

            with mock.patch.dict(os.environ, {"TMPDIR": td}, clear=False):
                kept = probe_extensions.run_probe("pi", "/usr/bin/pi", dry_run=True, keep_tmp=True)
                kept_dirs = list(Path(td).glob("passdown-probe-pi-*"))
                self.assertEqual(len(kept_dirs), 1)
                kept_root = kept_dirs[0]
                self.assertTrue(kept_root.is_dir())
                self.assertEqual(kept["workspace_root"], probe_extensions.sanitize_text(str(kept_root)))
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
            paths = probe_extensions.setup_workspace(
                "opencode", root, "PDHOLD_CCCC3333", "PDAPPEND_DDDD4444"
            )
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
        hold_only_summary = probe_extensions.summarize_case(
            agent="opencode",
            case_id="run_read_hooks",
            exit_code=0,
            stdout="ORIGINAL_ALPHA_CONTENT\nPDHOLD_1111AAAA\n",
            stderr="Error: PASSDOWN_PROBE_HOLD_ONCE: retry reading alpha.txt (PDHOLD_1111AAAA).",
            events=read_events,
            parse_errors=0,
            expected_hold_token="PDHOLD_1111AAAA",
            expected_token="PDAPPEND_2222BBBB",
        )
        self.assertTrue(hold_only_summary["hold_once_triggered"])
        self.assertFalse(hold_only_summary["injected_token_echoed"])

        append_summary = probe_extensions.summarize_case(
            agent="opencode",
            case_id="run_read_hooks",
            exit_code=0,
            stdout="ORIGINAL_ALPHA_CONTENT\nPDAPPEND_2222BBBB\n",
            stderr="Error: PASSDOWN_PROBE_HOLD_ONCE: retry reading alpha.txt (PDHOLD_1111AAAA).",
            events=read_events,
            parse_errors=0,
            expected_hold_token="PDHOLD_1111AAAA",
            expected_token="PDAPPEND_2222BBBB",
        )
        self.assertTrue(append_summary["setup_called"])
        self.assertTrue(append_summary["compaction_hook_registered"])
        self.assertTrue(append_summary["execute_after_has_result"])
        self.assertFalse(append_summary["execute_after_has_output"])
        self.assertTrue(append_summary["hold_once_triggered"])
        self.assertTrue(append_summary["injected_token_echoed"])


class CliAndSubprocessTests(unittest.TestCase):
    def _assert_pid_exited(self, pid: int, *, context: str, timeout_s: float = 2.0) -> None:
        reap_deadline = time.monotonic() + timeout_s
        while True:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            if time.monotonic() >= reap_deadline:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    return
                self.fail(f"orphaned child process {pid} still alive after {context}")
            time.sleep(0.02)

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

    def test_cli_missing_binary_fails_cleanly_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = {**os.environ, "TMPDIR": td}
            for agent, flag in (("pi", "--pi-bin"), ("opencode", "--opencode-bin")):
                missing = Path(td) / f"missing-{agent}"
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(HERE / "probe_extensions.py"),
                        "--agent",
                        agent,
                        flag,
                        str(missing),
                    ],
                    env=env,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2)
                self.assertIn(flag, proc.stderr)
                self.assertNotIn("Traceback", proc.stderr)
                self.assertNotIn(str(Path.home()), proc.stderr)
                self.assertEqual(len(proc.stderr.strip().splitlines()), 1)

    def test_run_probe_non_dry_handles_devnull_stdin_and_non_utf8(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake = _write_exec(
                Path(td) / "fake-pi",
                (
                    "#!/usr/bin/env python3\n"
                    "import json, os, sys\n"
                    "if sys.argv[1:] == ['--version']:\n"
                    "    sys.stdout.write('1.12.0-fake\\n')\n"
                    "    raise SystemExit(0)\n"
                    "data = sys.stdin.read()\n"
                    "assert data == '', f'expected EOF stdin, got {data!r}'\n"
                    "log = os.environ['PASSDOWN_PROBE_LOG']\n"
                    "with open(log, 'a', encoding='utf-8') as fh:\n"
                    "    fh.write(json.dumps({'phase': 'module_top_level'}) + '\\n')\n"
                    "    fh.write(json.dumps({'phase': 'factory_init', 'hasOn': True, 'apiMethods': ['on']}) + '\\n')\n"
                    "sys.stdout.buffer.write(b'ok \\xff\\xfe\\n')\n"
                    "sys.stderr.buffer.write(b'warn \\x80\\n')\n"
                ),
            )
            with mock.patch.dict(os.environ, {"TMPDIR": td}, clear=False):
                report = probe_extensions.run_probe("pi", str(fake), dry_run=False, keep_tmp=False, timeout_s=10)
            self.assertEqual(report["version"], "1.12.0-fake")
            self.assertEqual(len(report["cases"]), 4)
            for case in report["cases"]:
                self.assertEqual(case["status"], "ok")
                self.assertTrue(case["extension_loaded"])
                self.assertIn("\ufffd", case["stdout_preview"])
                self.assertIn("\ufffd", case["stderr_preview"])

    def test_run_probe_timeout_kills_process_group(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pid_file = Path(td) / "child.pid"
            fake = _write_exec(
                Path(td) / "fake-hang",
                (
                    "#!/usr/bin/env python3\n"
                    "import subprocess, sys, time\n"
                    "if sys.argv[1:] == ['--version']:\n"
                    "    sys.stdout.write('2.7.0-fake\\n')\n"
                    "    raise SystemExit(0)\n"
                    "child = subprocess.Popen(['sleep', '30'])\n"
                    f"open({str(pid_file)!r}, 'w', encoding='utf-8').write(str(child.pid))\n"
                    "time.sleep(30)\n"
                ),
            )
            with mock.patch.dict(os.environ, {"TMPDIR": td}, clear=False):
                report = probe_extensions.run_probe("opencode", str(fake), dry_run=False, keep_tmp=False, timeout_s=1)
            self.assertTrue(all(case["status"] == "timeout" for case in report["cases"]))
            child_pid = int(pid_file.read_text(encoding="utf-8").strip())
            self._assert_pid_exited(child_pid, context="timeout")

    def test_run_probe_sigint_kills_child_process_group(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pid_file = Path(td) / "child.pid"
            fake = _write_exec(
                Path(td) / "fake-sigint-hang",
                (
                    "#!/usr/bin/env python3\n"
                    "import subprocess, sys, time\n"
                    "if sys.argv[1:] == ['--version']:\n"
                    "    sys.stdout.write('2.7.0-fake\\n')\n"
                    "    raise SystemExit(0)\n"
                    "child = subprocess.Popen(['sleep', '30'])\n"
                    f"open({str(pid_file)!r}, 'w', encoding='utf-8').write(str(child.pid))\n"
                    "time.sleep(30)\n"
                ),
            )
            runner_code = (
                "import sys\n"
                f"sys.path.insert(0, {str(HERE)!r})\n"
                "import probe_extensions\n"
                f"probe_extensions.run_probe('opencode', {str(fake)!r}, dry_run=False, keep_tmp=False, timeout_s=30)\n"
            )
            runner = subprocess.Popen(
                [sys.executable, "-c", runner_code],
                env={**os.environ, "TMPDIR": td},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                start_new_session=True,
            )
            deadline = time.monotonic() + 5.0
            while not pid_file.is_file() or not pid_file.read_text(encoding="utf-8").strip():
                if runner.poll() is not None or time.monotonic() >= deadline:
                    _, stderr = runner.communicate()
                    self.fail(f"fake probe child did not start (rc={runner.returncode}): {stderr}")
                time.sleep(0.02)
            child_pid = int(pid_file.read_text(encoding="utf-8").strip())
            os.killpg(runner.pid, signal.SIGINT)
            runner.communicate(timeout=10)
            self.assertNotEqual(runner.returncode, 0)
            self.assertEqual(list(Path(td).glob("passdown-probe-opencode-*")), [])
            self._assert_pid_exited(child_pid, context="SIGINT")


if __name__ == "__main__":
    unittest.main()
