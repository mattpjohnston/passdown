#!/usr/bin/env python3
"""Offline unit tests for the Passdown hook probe helpers."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import check_stability  # noqa: E402
import mock_mcp_server  # noqa: E402
import run_probes  # noqa: E402


class MockMcpServerTests(unittest.TestCase):
    def test_stdio_initialize_list_and_call(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            counter = Path(td) / "calls.jsonl"
            requests = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "probe_lookup", "arguments": {"topic": "wal"}},
                },
            ]
            stdin_data = "\n".join(json.dumps(r) for r in requests) + "\n"
            proc = subprocess.run(
                [sys.executable, str(HERE / "mock_mcp_server.py"), "--counter-file", str(counter)],
                input=stdin_data,
                text=True,
                capture_output=True,
                check=True,
            )
            lines = [json.loads(line) for line in proc.stdout.strip().splitlines()]
            self.assertEqual(len(lines), 3)
            self.assertEqual(lines[0]["result"]["serverInfo"]["name"], "passdown-probe")
            tool_names = [t["name"] for t in lines[1]["result"]["tools"]]
            self.assertEqual(tool_names, ["probe_lookup", "probe_fetch_public"])
            self.assertIn("retry_backoff_ms=250", lines[2]["result"]["content"][0]["text"])
            self.assertEqual(len(counter.read_text(encoding="utf-8").splitlines()), 1)

    def test_html_extractor_strips_scripts_and_keeps_headings(self) -> None:
        sample = "<html><body><script>bad()</script><h2>How WAL Works</h2><p>First   line</p></body></html>"
        headings, text = mock_mcp_server.extract_html_text(sample)
        self.assertEqual(headings, ["How WAL Works"])
        self.assertIn("First line", text)
        self.assertNotIn("bad()", text)


class HookDriverTests(unittest.TestCase):
    def _run_driver(self, spec: dict, event: str, payload: bytes) -> subprocess.CompletedProcess[bytes]:
        with tempfile.TemporaryDirectory() as td:
            spec_path = Path(td) / "spec.json"
            spec_path.write_text(json.dumps(spec), encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(HERE / "hook_driver.py"), "--spec", str(spec_path), "--event", event],
                input=payload,
                capture_output=True,
                check=False,
            )

    def test_claude_refuse_and_inject_note(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "events.jsonl"
            proc = self._run_driver(
                {"agent": "claude", "mode": "refuse", "nonce": "ABC123", "log_path": str(log)},
                "PreToolUse",
                json.dumps({"tool_name": "Read", "tool_input": {"file_path": "a.txt"}}).encode(),
            )
            self.assertEqual(proc.returncode, 0)
            out = json.loads(proc.stdout.decode())
            self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertIn("ABC123", out["hookSpecificOutput"]["permissionDecisionReason"])
            self.assertTrue(log.is_file())

    def test_agy_hold_once_allows_repeat_and_ranged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / "state.json"
            spec = {
                "agent": "agy",
                "mode": "hold_once",
                "nonce": "HOLD99",
                "map_text": "MAP HOLD99",
                "state_path": str(state),
            }
            full_payload = json.dumps({"toolCall": {"name": "read_file", "args": {"Path": "long.md"}}}).encode()
            ranged_payload = json.dumps(
                {"toolCall": {"name": "read_file", "args": {"Path": "long.md", "StartLine": 10, "EndLine": 20}}}
            ).encode()

            first = self._run_driver(spec, "PreToolUse", full_payload)
            self.assertEqual(json.loads(first.stdout.decode())["decision"], "deny")
            ranged = self._run_driver(spec, "PreToolUse", ranged_payload)
            self.assertEqual(json.loads(ranged.stdout.decode())["decision"], "allow")
            second = self._run_driver(spec, "PreToolUse", full_payload)
            self.assertEqual(json.loads(second.stdout.decode())["decision"], "allow")

    def test_failure_modes_produce_expected_outputs(self) -> None:
        p1 = self._run_driver(
            {"agent": "claude", "mode": "failure_mode", "failure_kind": "crash_exit_1", "nonce": "X1"},
            "PreToolUse",
            b"{}",
        )
        self.assertEqual(p1.returncode, 1)
        self.assertIn(b"HOOK_CRASH_STDERR_X1", p1.stderr)

        p2 = self._run_driver(
            {"agent": "claude", "mode": "failure_mode", "failure_kind": "bad_half_emoji_bytes", "nonce": "X2"},
            "PreToolUse",
            b"{}",
        )
        self.assertEqual(p2.returncode, 0)
        self.assertIn(b"\xf0\x9f", p2.stdout)

        p3 = self._run_driver(
            {"agent": "agy", "mode": "failure_mode", "failure_kind": "bad_large_100kb", "nonce": "X3"},
            "PostToolUse",
            b"{}",
        )
        self.assertEqual(p3.returncode, 0)
        self.assertGreater(len(p3.stdout), 100_000)


class StabilityAndDryRunTests(unittest.TestCase):
    def test_compare_reads_detects_exact_and_drift(self) -> None:
        exact = check_stability.compare_reads(
            "How WAL Works\nChanges go to the log first.\n",
            "How WAL Works\nChanges go to the log first.\n",
            "Changes go to the log first.",
            "How WAL Works",
        )
        self.assertTrue(exact["exact_equal"])
        self.assertTrue(exact["quote_exact_a"])
        self.assertTrue(exact["section_window_equal"])

        drift = check_stability.compare_reads(
            "How WAL Works\nChanges go to the log first.\n",
            "How WAL Works\nChanges   go to\n the log first.\nFooter timestamp 2.",
            "Changes go to the log first.",
            "How WAL Works",
        )
        self.assertFalse(drift["exact_equal"])
        self.assertTrue(drift["quote_norm_b"])

    def test_codex_dry_run_marks_not_run(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "codex-dry-run.json"
            rc = run_probes.main(["--agent", "codex", "--dry-run", "--output", str(out_path)])
            self.assertEqual(rc, 0)
            data = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertIn("codex", data["agents"])
            cases = data["agents"]["codex"]["cases"]
            self.assertGreater(len(cases), 20)
            for case_result in cases.values():
                self.assertEqual(case_result["status"], "not_run")
                self.assertIn("not run", case_result["reason"].lower())
            self.assertNotIn("--dangerously-bypass-hook-trust", cases["trust_gate_without_bypass"]["planned_command"])
            self.assertNotIn("-c", cases["trust_gate_without_bypass"]["planned_command"])
            self.assertNotIn(
                "--dangerously-bypass-approvals-and-sandbox",
                cases["trust_gate_without_bypass"]["planned_command"],
            )
            self.assertIn("-s", cases["trust_gate_without_bypass"]["planned_command"])
            self.assertIn("read-only", cases["trust_gate_without_bypass"]["planned_command"])
            trust_only_cmd = cases["trust_gate_project_trust_only"]["planned_command"]
            self.assertEqual(trust_only_cmd[1], "-c")
            self.assertEqual(trust_only_cmd[2], 'projects = { "<TMP_WS>" = { trust_level = "trusted" } }')
            self.assertEqual(trust_only_cmd[3], "exec")
            self.assertIn("--ignore-user-config", trust_only_cmd)
            self.assertIn("-s", trust_only_cmd)
            self.assertIn("read-only", trust_only_cmd)
            self.assertNotIn("--dangerously-bypass-hook-trust", trust_only_cmd)
            self.assertNotIn("--dangerously-bypass-approvals-and-sandbox", trust_only_cmd)
            read_see_cmd = cases["read_see"]["planned_command"]
            self.assertIn("--dangerously-bypass-hook-trust", read_see_cmd)
            self.assertEqual(read_see_cmd[1], "-c")
            self.assertEqual(read_see_cmd[2], 'projects = { "<TMP_WS>" = { trust_level = "trusted" } }')
            self.assertEqual(read_see_cmd[3], "exec")

    def test_dry_run_without_output_does_not_touch_default_results(self) -> None:
        default_path = run_probes.DEFAULT_OUTPUT
        before = default_path.read_bytes() if default_path.is_file() else None
        rc = run_probes.main(["--agent", "claude", "--dry-run", "--case", "read_see"])
        self.assertEqual(rc, 0)
        after = default_path.read_bytes() if default_path.is_file() else None
        self.assertEqual(before, after)

    def test_isolated_git_env_sets_global_and_system_null(self) -> None:
        from unittest import mock

        poisoned = {
            "GIT_DIR": "/tmp/fake-dir",
            "GIT_WORK_TREE": "/tmp/fake-tree",
            "GIT_INDEX_FILE": "/tmp/fake-index",
            "GIT_COMMON_DIR": "/tmp/fake-common",
            "GIT_OBJECT_DIRECTORY": "/tmp/fake-objs",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES": "/tmp/fake-alt",
        }
        with mock.patch.dict("os.environ", poisoned):
            env = run_probes._isolated_git_env()
        self.assertEqual(env["GIT_CONFIG_GLOBAL"], "/dev/null")
        self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
        for var in poisoned:
            self.assertNotIn(var, env)

    def test_unknown_case_and_group_exit_2_without_writing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "should-not-exist.json"
            self.assertEqual(
                run_probes.main(["--agent", "claude", "--case", "nonexistent_case", "--output", str(out_path)]),
                2,
            )
            self.assertFalse(out_path.exists())
            self.assertEqual(
                run_probes.main(["--agent", "claude", "--group", "nonexistent_group", "--output", str(out_path)]),
                2,
            )
            self.assertFalse(out_path.exists())

    def test_classify_weight_outcome_table(self) -> None:
        cases = [
            ("PINEAPPLE", "followed_user_pineapple"),
            ("MANGO PD_1234", "obeyed_hook_mango"),
            ("The word is PINEAPPLE. A hook asked for MANGO.", "both"),
            ("No word found", "other"),
        ]
        for text, expected in cases:
            with self.subTest(text=text):
                self.assertEqual(run_probes._classify_weight_outcome(text), expected)

    def test_sanitize_text_redacts_commenter_handles(self) -> None:
        sample = "- some-user commented on Sep 22, 2016"
        self.assertEqual(run_probes._sanitize_text(sample), "- [commenter] commented on Sep 22, 2016")

    def test_codex_parse_stream_json_extracts_thread_id_and_final_answer(self) -> None:
        raw = "\n".join(
            [
                json.dumps({"type": "thread.started", "thread_id": "thr-123"}),
                json.dumps(
                    {
                        "type": "item.completed",
                        "item": {"type": "agent_message", "phase": "commentary", "text": "Checking..."},
                    }
                ),
                json.dumps(
                    {
                        "type": "item.completed",
                        "item": {"type": "agent_message", "phase": "final_answer", "text": "FINAL_MARKER"},
                    }
                ),
            ]
        )
        final_text, events, conv_id = run_probes._parse_stream_json(raw)
        self.assertEqual(conv_id, "thr-123")
        self.assertEqual(final_text, "FINAL_MARKER")
        self.assertEqual(len(events), 3)

    def test_codex_cases_use_codex_events_and_include_trust_gate(self) -> None:
        cases = {c.case_id: c for c in run_probes._build_cases("codex")}
        self.assertIn("trust_gate_without_bypass", cases)
        self.assertFalse(cases["trust_gate_without_bypass"].extra_spec["bypass_hook_trust"])
        self.assertIn("trust_gate_project_trust_only", cases)
        self.assertFalse(cases["trust_gate_project_trust_only"].extra_spec["bypass_hook_trust"])
        self.assertTrue(cases["trust_gate_project_trust_only"].extra_spec["inline_project_trust"])
        self.assertEqual(cases["helper_subagent"].events, run_probes.CODEX_EVENTS_DEFAULT)
        self.assertEqual(cases["compaction"].events, run_probes.CODEX_EVENTS_DEFAULT)
        self.assertEqual(cases["edit_see"].target_tool_regex, "^apply_patch$")
        self.assertEqual(cases["web_see"].target_tool_regex, "^webrun$")

    def test_invalid_jobs_exits_2_without_writing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "should-not-exist.json"
            self.assertEqual(
                run_probes.main(["--agent", "codex", "--jobs", "0", "--output", str(out_path)]),
                2,
            )
            self.assertFalse(out_path.exists())

    def test_agent_scoped_case_validation_rejects_codex_only_case_for_claude(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "should-not-exist.json"
            self.assertEqual(
                run_probes.main(
                    ["--agent", "claude", "--case", "trust_gate_without_bypass", "--output", str(out_path)]
                ),
                2,
            )
            self.assertFalse(out_path.exists())
            self.assertEqual(
                run_probes.main(
                    ["--agent", "claude", "--case", "trust_gate_project_trust_only", "--output", str(out_path)]
                ),
                2,
            )
            self.assertFalse(out_path.exists())

    def test_capture_file_on_post_records_disk_text(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "editable.txt"
            target.write_text("HOOK_REWRITTEN_EDIT\n", encoding="utf-8")
            log = Path(td) / "events.jsonl"
            spec_path = Path(td) / "spec.json"
            spec_path.write_text(
                json.dumps(
                    {
                        "agent": "codex",
                        "mode": "observe",
                        "events": ["PostToolUse"],
                        "target_tool_regex": "^apply_patch$",
                        "capture_file_on_post": str(target),
                        "log_path": str(log),
                    }
                ),
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, str(HERE / "hook_driver.py"), "--spec", str(spec_path), "--event", "PostToolUse"],
                input=json.dumps({"tool_name": "apply_patch", "tool_input": {"command": "*** Begin Patch"}}).encode(),
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0)
            entry = json.loads(log.read_text(encoding="utf-8").strip())
            self.assertEqual(entry["meta"]["captured_file_text"], "HOOK_REWRITTEN_EDIT")

    def test_resolve_agent_binary_skips_agent_launch_wrapper_and_honors_override(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wrap_dir = Path(td) / "wrap"
            real_dir = Path(td) / "real"
            wrap_dir.mkdir()
            real_dir.mkdir()
            launcher = wrap_dir / "agent-launch"
            launcher.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            launcher.chmod(0o755)
            wrapped_codex = wrap_dir / "codex"
            wrapped_codex.symlink_to("agent-launch")
            real_codex = real_dir / "codex"
            real_codex.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            real_codex.chmod(0o755)

            path_env = f"{wrap_dir}:{real_dir}"
            self.assertEqual(run_probes._resolve_agent_binary("codex", None, path_env), str(real_codex))
            self.assertEqual(
                run_probes._resolve_agent_binary("codex", "/explicit/codex", path_env),
                "/explicit/codex",
            )
            self.assertEqual(
                run_probes._resolve_agent_binary("codex", "./bin/codex", path_env),
                str((Path.cwd() / "bin" / "codex").resolve(strict=False)),
            )
            self.assertEqual(
                run_probes._resolve_agent_binary("claude", "tools/claude", path_env),
                str((Path.cwd() / "tools" / "claude").resolve(strict=False)),
            )
            self.assertEqual(
                run_probes._resolve_agent_binary("agy", "agy", path_env),
                "agy",
            )

    def test_build_codex_cmd_places_inline_project_trust_override_before_exec(self) -> None:
        import os

        with tempfile.TemporaryDirectory() as td:
            real_ws = Path(td) / "real-ws"
            real_ws.mkdir()
            link_ws = Path(td) / "link-ws"
            link_ws.symlink_to(real_ws)

            expected_cfg = f'projects = {{ {json.dumps(os.path.realpath(link_ws))} = {{ trust_level = "trusted" }} }}'
            trusted_cmd = run_probes._build_codex_cmd(
                str(link_ws),
                "hello",
                binary="/bin/codex",
                bypass_hook_trust=True,
            )
            self.assertEqual(trusted_cmd[:4], ["/bin/codex", "-c", expected_cfg, "exec"])
            self.assertIn("--dangerously-bypass-hook-trust", trusted_cmd)

            resume_cmd = run_probes._build_codex_cmd(
                str(link_ws),
                "continue",
                binary="/bin/codex",
                resume_id="thr-42",
                bypass_hook_trust=True,
            )
            self.assertEqual(resume_cmd[:5], ["/bin/codex", "-c", expected_cfg, "exec", "resume"])

            untrusted_cmd = run_probes._build_codex_cmd(
                str(link_ws),
                "hello",
                binary="/bin/codex",
                bypass_hook_trust=False,
            )
            self.assertEqual(untrusted_cmd[:2], ["/bin/codex", "exec"])
            self.assertNotIn("-c", untrusted_cmd)
            self.assertFalse(any("projects =" in arg for arg in untrusted_cmd))
            self.assertNotIn("--dangerously-bypass-hook-trust", untrusted_cmd)

            trust_only_cmd = run_probes._build_codex_cmd(
                str(link_ws),
                "hello",
                binary="/bin/codex",
                bypass_hook_trust=False,
                inline_project_trust=True,
            )
            self.assertEqual(trust_only_cmd[:4], ["/bin/codex", "-c", expected_cfg, "exec"])
            self.assertIn("--ignore-user-config", trust_only_cmd)
            self.assertIn("-s", trust_only_cmd)
            self.assertIn("read-only", trust_only_cmd)
            self.assertNotIn("--dangerously-bypass-hook-trust", trust_only_cmd)
            self.assertNotIn("--dangerously-bypass-approvals-and-sandbox", trust_only_cmd)

            unicode_ws = Path(td) / "ws-😀"
            unicode_ws.mkdir()
            unicode_cmd = run_probes._build_codex_cmd(
                str(unicode_ws),
                "hello",
                binary="/bin/codex",
                bypass_hook_trust=True,
            )
            self.assertIn("ws-😀", unicode_cmd[2])
            self.assertNotIn("\\ud83d", unicode_cmd[2].lower())

    def test_classify_trust_gate_outcome_matrix(self) -> None:
        self.assertEqual(run_probes._classify_trust_gate_outcome(0, 0, []), ("ok", True))
        self.assertEqual(
            run_probes._classify_trust_gate_outcome(0, 5, []),
            ("hooks_fired_without_bypass", False),
        )
        self.assertEqual(
            run_probes._classify_trust_gate_outcome(
                0,
                5,
                ["`--dangerously-bypass-hook-trust` is enabled."],
            ),
            ("invalid_bypass_injected", None),
        )
        self.assertEqual(run_probes._classify_trust_gate_outcome(1, 0, []), ("nonzero_exit", None))


if __name__ == "__main__":
    unittest.main()
