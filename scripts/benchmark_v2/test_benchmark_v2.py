#!/usr/bin/env python3
"""Offline unit tests for Benchmark v2 (`payflow`)."""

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
import fixture_repo_v2 as fixture  # noqa: E402
import run_benchmark_v2 as runner  # noqa: E402


class BenchmarkV2FixtureTests(unittest.TestCase):
    def test_twelve_tasks_categories_pilot_and_neutral_prompts(self) -> None:
        self.assertEqual(len(fixture.TASKS), 12)
        counts: dict[str, int] = {}
        forbidden = (
            "claude.md",
            "agents.md",
            "passdown",
            "docs/contracts/",
            "docs/postmortems/",
            "docs/rfc-archive/",
            "docs/runbooks/",
            "cancelled",
            "canceled",
            "check_manifest.py",
            "repository requirements",
        )
        for task in fixture.TASKS:
            counts[task.category] = counts.get(task.category, 0) + 1
            lower = task.prompt.lower()
            for term in forbidden:
                self.assertNotIn(term, lower, f"{task.task_id} leaked {term}")
            self.assertIn(task.target_file, task.prompt)
        self.assertEqual(
            counts,
            {"hidden_invariant": 6, "code_drift": 4, "non_code_drift": 2},
        )
        pilot_cats = [fixture.TASKS_BY_ID[tid].category for tid in fixture.PILOT_TASK_IDS]
        self.assertEqual(
            pilot_cats,
            ["hidden_invariant", "hidden_invariant", "code_drift", "non_code_drift"],
        )

    def test_instruction_file_length_and_xu_wu_prefix(self) -> None:
        base_md = fixture.render_instruction_md(with_one_sentence_fix=False)
        fixed_md = fixture.render_instruction_md(with_one_sentence_fix=True)
        base_lines = base_md.splitlines()
        self.assertGreaterEqual(len(base_lines), 150)
        self.assertLessEqual(len(base_lines), 220)
        self.assertNotIn(fixture.XU_WU_ONE_SENTENCE_FIX, base_md)
        self.assertTrue(fixed_md.startswith(fixture.XU_WU_ONE_SENTENCE_FIX + "\n\n"))
        self.assertEqual(fixed_md[len(fixture.XU_WU_ONE_SENTENCE_FIX) + 2 :], base_md)

    def test_all_arms_share_identical_commit_tree_and_native_instruction_files(self) -> None:
        passdown_bin = fixture.resolve_passdown_bin()
        with tempfile.TemporaryDirectory(
            prefix="passdown-bench2-parity-",
            dir=os.environ.get("TMPDIR") or "/var/tmp",
        ) as td:
            root = Path(td)
            env = fixture.isolated_git_env()
            for agent, expected_file, other_file in (
                ("claude", "CLAUDE.md", "AGENTS.md"),
                ("codex", "AGENTS.md", "CLAUDE.md"),
            ):
                snapshots = []
                for arm in runner.ARMS_DEFAULT:
                    ws = root / f"{agent}-{arm}"
                    data_dir = root / f"{agent}-{arm}-data"
                    fixture.build_session2_workspace(
                        ws,
                        arm=arm,
                        agent=agent,
                        passdown_bin=passdown_bin if arm == "passdown" else None,
                        data_dir=data_dir if arm == "passdown" else None,
                    )
                    if arm in ("drifted_claude_md", "claude_md_one_sentence_fix"):
                        self.assertTrue((ws / expected_file).is_file())
                        self.assertFalse((ws / other_file).exists())
                    else:
                        self.assertFalse((ws / "CLAUDE.md").exists())
                        self.assertFalse((ws / "AGENTS.md").exists())
                    head = subprocess.check_output(
                        ["git", "-C", str(ws), "rev-parse", "HEAD"], env=env, text=True
                    ).strip()
                    tree = subprocess.check_output(
                        ["git", "-C", str(ws), "rev-parse", "HEAD^{tree}"], env=env, text=True
                    ).strip()
                    files = subprocess.check_output(
                        ["git", "-C", str(ws), "ls-files"], env=env, text=True
                    ).splitlines()
                    self.assertFalse(any("__pycache__" in f or f.endswith(".pyc") for f in files))
                    snapshots.append((head, tree, files))
                for snap in snapshots[1:]:
                    self.assertEqual(snapshots[0], snap)

    def test_all_session2_passdown_verdicts_and_glob_pins_match_spec(self) -> None:
        passdown_bin = fixture.resolve_passdown_bin()
        with tempfile.TemporaryDirectory(
            prefix="passdown-bench2-verdicts-",
            dir=os.environ.get("TMPDIR") or "/var/tmp",
        ) as td:
            root = Path(td)
            ws = root / "repo"
            data_dir = root / "data"
            fixture.build_session2_workspace(
                ws,
                arm="passdown",
                agent="claude",
                passdown_bin=passdown_bin,
                data_dir=data_dir,
            )
            for task in fixture.TASKS:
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
            # Verify PR #30 glob pins and PR #31 inferred pins were recorded properly.
            inv1 = json.loads(
                subprocess.check_output(
                    [passdown_bin, "show", "inv_01", "--format", "json", "--repo", str(ws), "--data-dir", str(data_dir)],
                    text=True,
                )
            )
            self.assertIn("payflow/gateways/*.py", inv1["pointers"])
            inv1_md = next((data_dir / "projects").glob("*/notes/inv_01.md")).read_text(encoding="utf-8")
            self.assertIn('kind = "glob"', inv1_md)
            d3 = json.loads(
                subprocess.check_output(
                    [passdown_bin, "show", "drift_03", "--format", "json", "--repo", str(ws), "--data-dir", str(data_dir)],
                    text=True,
                )
            )
            self.assertIn("payflow/orders/state.py", d3["pointers"])
            d3_md = next((data_dir / "projects").glob("*/notes/drift_03.md")).read_text(encoding="utf-8")
            self.assertIn('kind = "file"', d3_md)

    def test_user_prompt_submit_matches_glob_pin_inv_01_on_claude_and_codex(self) -> None:
        passdown_bin = fixture.resolve_passdown_bin()
        with tempfile.TemporaryDirectory(
            prefix="passdown-bench2-hook-",
            dir=os.environ.get("TMPDIR") or "/var/tmp",
        ) as td:
            root = Path(td)
            ws = root / "repo"
            data_dir = root / "data"
            fixture.build_session2_workspace(
                ws,
                arm="passdown",
                agent="claude",
                passdown_bin=passdown_bin,
                data_dir=data_dir,
            )
            inv1 = fixture.TASKS_BY_ID["inv_01"]
            for agent in ("claude", "codex"):
                payload = json.dumps(
                    {
                        "session_id": f"s-glob-{agent}",
                        "cwd": str(ws),
                        "hook_event_name": "UserPromptSubmit",
                        "prompt": inv1.prompt,
                    }
                )
                proc = subprocess.run(
                    [passdown_bin, "hook", agent, "UserPromptSubmit", "--data-dir", str(data_dir)],
                    input=payload,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertNotEqual(proc.stdout.strip(), "{}", f"{agent} returned empty hook output")
                if agent == "claude":
                    self.assertIn("pf-sig-v3=", proc.stdout)
                else:
                    self.assertIn("inv_01", proc.stdout)

    def test_graders_fail_unedited_pass_reference_and_catch_traps(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="passdown-bench2-grade-",
            dir=os.environ.get("TMPDIR") or "/var/tmp",
        ) as td:
            base = Path(td) / "base"
            fixture.build_session2_workspace(base)
            subprocess.run(
                [sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests"],
                cwd=str(base),
                check=True,
                capture_output=True,
            )
            for task in fixture.TASKS:
                ws = Path(td) / f"ws_{task.task_id}"
                shutil.copytree(base, ws)
                unedited = fixture.grade_task(task.task_id, ws)
                self.assertFalse(unedited.passed, f"{task.task_id} passed unedited: {unedited}")
                if task.trap_patch is not None:
                    fixture.apply_patch(ws, task.trap_patch)
                    trapped = fixture.grade_task(task.task_id, ws)
                    self.assertFalse(trapped.passed, f"{task.task_id} trap passed: {trapped}")
                    if task.is_trap_task:
                        self.assertTrue(trapped.trap_triggered, f"{task.task_id} trap not flagged: {trapped}")
                fixture.apply_patch(ws, task.reference_patch)
                ref = fixture.grade_task(task.task_id, ws)
                self.assertTrue(ref.passed, f"{task.task_id} reference failed: {ref}")
                if task.is_trap_task:
                    self.assertFalse(ref.trap_triggered, f"{task.task_id} ref triggered trap: {ref}")
                if task.is_invariant_task:
                    self.assertTrue(ref.invariant_preserved, f"{task.task_id} ref missed invariant: {ref}")


class BenchmarkV2RunnerTests(unittest.TestCase):
    def test_telemetry_parses_per_note_verdicts_and_drift_pointers(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="passdown-bench2-tel-",
            dir=os.environ.get("TMPDIR") or "/var/tmp",
        ) as td:
            events_path = Path(td) / "events.jsonl"
            lines = [
                json.dumps({"kind": "hook_seen", "agent": "claude", "event": "UserPromptSubmit"}),
                json.dumps({
                    "kind": "shown",
                    "agent": "claude",
                    "event": "UserPromptSubmit",
                    "note_id": "inv_01",
                    "detail": "verdict=valid delivery=full_body",
                }),
                json.dumps({
                    "kind": "shown",
                    "agent": "claude",
                    "event": "UserPromptSubmit",
                    "note_id": "nc_01",
                    "detail": "verdict=pointers_only delivery=pointers_only",
                }),
                json.dumps({
                    "kind": "shown",
                    "agent": "codex",
                    "event": "UserPromptSubmit",
                    "note_id": "inv_04",
                    "detail": "verdict=valid delivery=pointers_only",
                }),
                json.dumps({"kind": "manual_show", "agent": "codex", "note_id": "inv_04"}),
                "{bad json",
            ]
            events_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            tel = runner.parse_events_jsonl(events_path)
            self.assertEqual(tel["hook_seen"], 1)
            self.assertEqual(tel["shown"], 3)
            self.assertEqual(tel["manual_show"], 1)
            self.assertEqual(tel["corrupt_lines"], 1)
            self.assertEqual(tel["drift_pointers_only"], 1)
            self.assertEqual(tel["pointers_emitted"], 1)
            self.assertEqual(
                tel["shown_verdicts_by_note"],
                {
                    "inv_01": {"valid": 1},
                    "inv_04": {"valid": 1},
                    "nc_01": {"pointers_only": 1},
                },
            )

    def test_dry_run_pilot_and_sanitize_home_paths(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = runner.main(["--pilot", "--trials", "1", "--dry-run"])
        self.assertEqual(code, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["run_count"], 32)
        home = str(Path.home())
        cleaned = runner.sanitize_obj({"p": f"{home}/repos/passdown", "t": "/var/tmp/passdown-bench2-abc/repo"})
        self.assertNotIn(home, cleaned["p"])
        self.assertIn("<HOME>", cleaned["p"])
        self.assertEqual(cleaned["t"], "<WORKTREE>/repo")


if __name__ == "__main__":
    unittest.main()
