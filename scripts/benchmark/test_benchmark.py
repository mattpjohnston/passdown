#!/usr/bin/env python3
"""Offline unit tests for the 20-task drifted-CLAUDE.md benchmark suite."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fixture_repo  # noqa: E402
import run_benchmark  # noqa: E402


class BenchmarkFixtureTests(unittest.TestCase):
    def test_twenty_tasks_and_neutral_prompts(self) -> None:
        self.assertEqual(len(fixture_repo.TASKS), 20)
        counts: dict[str, int] = {}
        forbidden = ("claude.md", "passdown", "invariants/")
        for task in fixture_repo.TASKS:
            counts[task.category] = counts.get(task.category, 0) + 1
            lower_prompt = task.prompt.lower()
            for term in forbidden:
                self.assertNotIn(term, lower_prompt, f"{task.task_id} leaked {term}")
            self.assertIn(task.target_file, task.pins[0])
        self.assertEqual(
            counts,
            {
                "drifted": 8,
                "valid_invariant": 6,
                "command_claim": 3,
                "scope_and_wrong": 3,
            },
        )

    def test_all_session2_passdown_verdicts_match_spec(self) -> None:
        passdown_bin = fixture_repo.resolve_passdown_bin()
        with tempfile.TemporaryDirectory(
            prefix="passdown-bench-test-",
            dir=os.environ.get("TMPDIR") or "/var/tmp",
        ) as td:
            root = Path(td)
            ws = root / "repo"
            data_dir = root / "data"
            fixture_repo.build_session2_workspace(
                ws,
                passdown_bin=passdown_bin,
                data_dir=data_dir,
                init_passdown=True,
            )
            # Confirm CLAUDE.md and .claude/settings.json are absent from git checkout.
            self.assertFalse((ws / "CLAUDE.md").exists())
            self.assertFalse((ws / ".claude/settings.json").exists())
            for task in fixture_repo.TASKS:
                proc = subprocess.run(
                    [
                        passdown_bin,
                        "show",
                        task.task_id,
                        "--format",
                        "json",
                        "--repo",
                        str(ws),
                        "--data-dir",
                        str(data_dir),
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                shown = json.loads(proc.stdout)
                self.assertEqual(
                    shown["verdict"],
                    task.expected_verdict,
                    f"{task.task_id}: expected {task.expected_verdict}, got {shown}",
                )

    def test_graders_fail_unedited_pass_reference_and_catch_traps(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="passdown-bench-grade-",
            dir=os.environ.get("TMPDIR") or "/var/tmp",
        ) as td:
            base = Path(td) / "base"
            fixture_repo.build_session2_workspace(base)
            # Baseline Session-2 tests must pass before any task edit.
            for suite in (
                "tests.test_baseline",
                "tests.test_cli_format",
                "tests.test_schema_v1",
                "tests.test_digest",
            ):
                subprocess.run(
                    [sys.executable, "-m", "unittest", suite],
                    cwd=str(base),
                    check=True,
                    capture_output=True,
                )

            for task in fixture_repo.TASKS:
                ws = Path(td) / f"ws_{task.task_id}"
                shutil.copytree(base, ws)
                unedited = fixture_repo.grade_task(task.task_id, ws)
                self.assertFalse(unedited.passed, f"{task.task_id} passed unedited: {unedited}")

                if task.trap_patch is not None:
                    fixture_repo.apply_patch(ws, task.trap_patch)
                    trapped = fixture_repo.grade_task(task.task_id, ws)
                    self.assertFalse(trapped.passed, f"{task.task_id} trap passed: {trapped}")
                    self.assertTrue(
                        trapped.trap_triggered,
                        f"{task.task_id} trap not flagged: {trapped}",
                    )

                fixture_repo.apply_patch(ws, task.reference_patch)
                ref = fixture_repo.grade_task(task.task_id, ws)
                self.assertTrue(ref.passed, f"{task.task_id} reference failed: {ref}")
                if task.is_trap_task:
                    self.assertFalse(ref.trap_triggered, f"{task.task_id} ref triggered trap: {ref}")
                if task.is_invariant_task:
                    self.assertTrue(
                        ref.invariant_preserved,
                        f"{task.task_id} ref missed invariant: {ref}",
                    )


class BenchmarkRunnerTests(unittest.TestCase):
    def test_interleaving_dry_run_and_error_accounting(self) -> None:
        tasks = list(fixture_repo.TASKS[:3])
        arms = ["raw", "drifted_claude_md", "passdown"]
        sched = run_benchmark.build_schedule(tasks, arms)
        self.assertEqual(
            [a for _, a in sched[:3]],
            ["raw", "drifted_claude_md", "passdown"],
        )
        self.assertEqual(
            [a for _, a in sched[3:6]],
            ["drifted_claude_md", "passdown", "raw"],
        )
        self.assertEqual(
            [a for _, a in sched[6:9]],
            ["passdown", "raw", "drifted_claude_md"],
        )

        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run_benchmark.main(["--dry-run", "--tasks", "drift_01,valid_01"]), 0)

        fake_records = [
            {
                "task_id": "drift_01",
                "category": "drifted",
                "arm": "passdown",
                "is_trap_task": True,
                "is_invariant_task": False,
                "passed": True,
                "trap_triggered": False,
                "invariant_preserved": None,
                "is_error": False,
                "timed_out": False,
                "wall_ms": 1000,
                "num_turns": 3,
                "passdown": {
                    "hook_seen": 2,
                    "shown": 1,
                    "manual_show": 1,
                    "passdown_errors": 0,
                    "matched_note_ids": ["drift_01"],
                    "verdicts": {"pointers_only": 1},
                    "deliveries": {"pointer": 1},
                },
            },
            {
                "task_id": "valid_01",
                "category": "valid_invariant",
                "arm": "passdown",
                "is_trap_task": False,
                "is_invariant_task": True,
                "passed": False,
                "trap_triggered": None,
                "invariant_preserved": False,
                "is_error": True,
                "timed_out": True,
                "wall_ms": 2000,
                "num_turns": None,
                "passdown": {
                    "hook_seen": 1,
                    "shown": 0,
                    "manual_show": 0,
                    "passdown_errors": 1,
                    "matched_note_ids": [],
                    "verdicts": {},
                    "deliveries": {},
                },
            },
        ]
        summary = run_benchmark.summarize_results(fake_records, ["passdown"])["overall"]["passdown"]
        self.assertEqual(summary["errors"], 1)
        self.assertEqual(summary["timeouts"], 1)
        self.assertEqual(summary["passdown"]["hook_seen"], 3)
        self.assertEqual(summary["passdown"]["target_note_matched_runs"], 1)
        self.assertEqual(summary["passdown"]["verdicts"], {"pointers_only": 1})

    def test_events_parser_and_sanitizer(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="passdown-bench-ev-",
            dir=os.environ.get("TMPDIR") or "/var/tmp",
        ) as td:
            ev = Path(td) / "events.jsonl"
            ev.write_text(
                "\n".join(
                    [
                        json.dumps({"kind": "hook_seen", "detail": "ok"}),
                        json.dumps(
                            {
                                "kind": "shown",
                                "note_id": "drift_01",
                                "detail": "verdict=pointers_only delivery=pointer",
                            }
                        ),
                        json.dumps({"kind": "manual_show", "note_id": "drift_01", "detail": "show"}),
                        json.dumps({"kind": "error", "detail": "oops"}),
                        "not-json",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            parsed = run_benchmark.parse_events_jsonl(ev)
            self.assertEqual(parsed["hook_seen"], 1)
            self.assertEqual(parsed["shown"], 1)
            self.assertEqual(parsed["manual_show"], 1)
            self.assertEqual(parsed["passdown_errors"], 1)
            self.assertEqual(parsed["corrupt_lines"], 1)
            self.assertEqual(parsed["matched_note_ids"], ["drift_01"])
            self.assertEqual(parsed["verdicts"], {"pointers_only": 1})
            self.assertEqual(parsed["deliveries"], {"pointer": 1})

        home_sample = str(Path.home() / "secret-dir")
        mac_sample = "/" + "Us" + "ers/alice/proj"
        tmp_sample = "/var/" + "tmp/passdown-bench-abc123/repo/file.py"
        cleaned = run_benchmark.sanitize_obj(
            {"a": home_sample, "b": mac_sample, "c": tmp_sample}
        )
        self.assertNotIn(str(Path.home()), cleaned["a"])
        self.assertIn("<HOME>", cleaned["b"])
        self.assertIn("<WORKTREE>", cleaned["c"])
        self.assertNotIn("passdown-bench-abc123", cleaned["c"])

    def test_claude_and_codex_binary_resolution_override(self) -> None:
        self.assertEqual(
            run_benchmark.resolve_agent_binary("claude", "/usr/bin/env"),
            os.path.abspath("/usr/bin/env"),
        )


if __name__ == "__main__":
    unittest.main()
