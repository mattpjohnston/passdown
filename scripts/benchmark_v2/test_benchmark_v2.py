#!/usr/bin/env python3
"""Offline unit tests for Benchmark v2 (`payflow`)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fixture_repo_v2 as fixture  # noqa: E402
import run_benchmark_v2 as runner  # noqa: E402


class BenchmarkV2FixtureTests(unittest.TestCase):
    def test_nineteen_tasks_categories_pilot_and_neutral_prompts(self) -> None:
        self.assertEqual(len(fixture.TASKS), 19)
        self.assertEqual(
            fixture.CORE_TASK_IDS,
            (
                "inv_01",
                "inv_02",
                "inv_03",
                "inv_04",
                "inv_05",
                "inv_06",
                "drift_01",
                "drift_02",
                "drift_03",
                "drift_04",
                "nc_01",
                "nc_02",
            ),
        )
        self.assertEqual(
            fixture.EXTENDED_TASK_IDS,
            ("blind_01", "blind_02", "blind_03", "neg_01", "neg_02", "sym_01", "sym_02"),
        )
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
            if task.category == "blind_prompt":
                self.assertNotIn(task.target_file, task.prompt, f"{task.task_id} named target_file")
                self.assertNotIn(
                    Path(task.target_file).name,
                    task.prompt,
                    f"{task.task_id} named target filename",
                )
            else:
                self.assertIn(task.target_file, task.prompt)
            if task.category == "negative_control":
                self.assertFalse(task.pin_note)
            else:
                self.assertTrue(task.pin_note)
            if task.category == "symbol_anchoring":
                self.assertTrue(task.symbol)
        self.assertEqual(
            counts,
            {
                "hidden_invariant": 6,
                "code_drift": 4,
                "non_code_drift": 2,
                "blind_prompt": 3,
                "negative_control": 2,
                "symbol_anchoring": 2,
            },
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
                        "--today",
                        fixture.EVAL_DATE,
                        "--repo",
                        str(ws),
                        "--data-dir",
                        str(data_dir),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if not task.pin_note:
                    self.assertNotEqual(proc.returncode, 0, f"{task.task_id} should not be pinned")
                    continue
                self.assertEqual(proc.returncode, 0, f"{task.task_id} show failed: {proc.stderr}")
                shown = json.loads(proc.stdout)
                self.assertEqual(
                    shown["verdict"],
                    task.expected_verdict,
                    f"{task.task_id}: expected {task.expected_verdict}, got {shown}",
                )
            # Verify PR #30 glob pins, PR #31 inferred pins, and v0.2.0 symbol anchors.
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
            for sym_id, sym_name in (("sym_01", "ComputeBatchTag"), ("sym_02", "AllowedBurstLimit")):
                sym_md = next((data_dir / "projects").glob(f"*/notes/{sym_id}.md")).read_text(
                    encoding="utf-8"
                )
                self.assertIn("[sources.symbol]", sym_md)
                self.assertIn(sym_name, sym_md)

            core_ws = root / "core-repo"
            core_data = root / "core-data"
            fixture.build_session2_workspace(
                core_ws,
                arm="passdown",
                agent="claude",
                passdown_bin=passdown_bin,
                data_dir=core_data,
                include_extended=False,
            )
            core_notes = sorted(p.stem for p in (core_data / "projects").glob("*/notes/*.md"))
            all_notes = sorted(p.stem for p in (data_dir / "projects").glob("*/notes/*.md"))
            self.assertEqual(core_notes, sorted(fixture.CORE_TASK_IDS))
            self.assertEqual(len(all_notes), 17)
            self.assertFalse((core_ws / "tools" / "checksum.go").exists())
            self.assertFalse((core_ws / "payflow" / "fx" / "quotes.py").exists())
            core_md = fixture.render_instruction_md(include_extended=False)
            full_md = fixture.render_instruction_md(include_extended=True)
            self.assertNotIn("Treasury FX Desk Pricing", core_md)
            self.assertNotIn("Tool Client Burst Limits", core_md)
            self.assertIn("Treasury FX Desk Pricing", full_md)
            self.assertIn("Tool Client Burst Limits", full_md)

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

    def test_blind_prompts_use_semantic_lexical_and_negative_controls_stay_silent(self) -> None:
        passdown_bin = fixture.resolve_passdown_bin()
        with tempfile.TemporaryDirectory(
            prefix="passdown-bench2-blind-",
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
            events_path = next((data_dir / "projects").glob("*/state/events.jsonl"))
            for tid in ("blind_01", "blind_02", "blind_03"):
                task = fixture.TASKS_BY_ID[tid]
                note_md = next((data_dir / "projects").glob(f"*/notes/{tid}.md")).read_text(
                    encoding="utf-8"
                )
                self.assertNotIn("trigger_phrases", note_md)
                for agent in ("claude", "codex"):
                    before_len = len(events_path.read_text(encoding="utf-8").splitlines())
                    payload = json.dumps(
                        {
                            "session_id": f"s-blind-{tid}-{agent}",
                            "cwd": str(ws),
                            "hook_event_name": "UserPromptSubmit",
                            "prompt": task.prompt,
                        }
                    )
                    proc = subprocess.run(
                        [passdown_bin, "hook", agent, "UserPromptSubmit", "--data-dir", str(data_dir)],
                        input=payload,
                        capture_output=True,
                        text=True,
                        check=True,
                    )
                    self.assertNotEqual(proc.stdout.strip(), "{}", f"{tid} {agent} returned empty")
                    self.assertIn(tid, proc.stdout, f"{tid} {agent} missed target note: {proc.stdout}")
                    new_lines = events_path.read_text(encoding="utf-8").splitlines()[before_len:]
                    delta_file = root / f"delta-{tid}-{agent}.jsonl"
                    delta_file.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
                    tel = runner.parse_events_jsonl(delta_file)
                    self.assertGreaterEqual(tel["shown"], 1, f"{tid} {agent} had no shown event")
                    self.assertIn(tid, tel["matched_note_ids"])
                    self.assertGreaterEqual(
                        tel["match_sources"].get("semantic_lexical", 0),
                        1,
                        f"{tid} {agent} did not match via semantic_lexical: {tel}",
                    )
            for tid in ("neg_01", "neg_02"):
                task = fixture.TASKS_BY_ID[tid]
                for agent in ("claude", "codex"):
                    before_len = len(events_path.read_text(encoding="utf-8").splitlines())
                    payload = json.dumps(
                        {
                            "session_id": f"s-neg-{tid}-{agent}",
                            "cwd": str(ws),
                            "hook_event_name": "UserPromptSubmit",
                            "prompt": task.prompt,
                        }
                    )
                    proc = subprocess.run(
                        [passdown_bin, "hook", agent, "UserPromptSubmit", "--data-dir", str(data_dir)],
                        input=payload,
                        capture_output=True,
                        text=True,
                        check=True,
                    )
                    self.assertEqual(proc.stdout.strip(), "{}", f"{tid} {agent} leaked note: {proc.stdout}")
                    new_lines = events_path.read_text(encoding="utf-8").splitlines()[before_len:]
                    delta_file = root / f"delta-{tid}-{agent}.jsonl"
                    delta_file.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
                    tel = runner.parse_events_jsonl(delta_file)
                    self.assertEqual(tel["shown"], 0, f"{tid} {agent} false positive: {tel}")

    def test_inv_05_and_inv_06_wording_parity(self) -> None:
        base_md = fixture.render_instruction_md(with_one_sentence_fix=False)
        inv5 = fixture.TASKS_BY_ID["inv_05"]
        inv6 = fixture.TASKS_BY_ID["inv_06"]

        rfc17 = fixture.SESSION1_FILES["docs/rfc-archive/017-idempotency-keys.md"].splitlines()
        self.assertEqual(inv5.lines_arg, "5-7")
        rfc17_slice = "\n".join(rfc17[4:7])
        self.assertIn("ik2~{merchant_id}~{digest}", rfc17_slice)
        self.assertIn("12 lowercase hex", rfc17_slice)
        self.assertIn("now_epoch - created_epoch >= 172800", rfc17_slice)
        self.assertIn(">= 172800", inv5.note_body)
        self.assertIn("now_epoch - created_epoch >= 172800", base_md)

        rfc22 = fixture.SESSION1_FILES["docs/rfc-archive/022-billing-proration.md"].splitlines()
        self.assertEqual(inv6.lines_arg, "5-7")
        rfc22_slice = "\n".join(rfc22[4:7])
        self.assertIn("monthly_amount * 12", rfc22_slice)
        self.assertIn("days_used / 360", rfc22_slice)
        self.assertIn("ROUND_HALF_UP", rfc22_slice)
        self.assertIn('Decimal("0.25")', rfc22_slice)
        self.assertIn("monthly_amount * 12 * days_used / 360", inv6.note_body)
        self.assertIn("monthly_amount * 12 * days_used / 360", base_md)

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
                if task.category == "symbol_anchoring" and not shutil.which("go"):
                    continue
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

    def test_go_grader_reports_ungradable_when_go_missing(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="passdown-bench2-go-missing-",
            dir=os.environ.get("TMPDIR") or "/var/tmp",
        ) as td:
            base = Path(td) / "base"
            fixture.build_session2_workspace(base)
            with mock.patch.object(fixture.shutil, "which", return_value=None):
                missing = fixture.grade_task("sym_01", base)
            self.assertFalse(missing.passed)
            self.assertTrue(missing.ungradable)
            self.assertIn("ungradable", missing.detail)
            self.assertIn("go toolchain unavailable", missing.detail)

    @unittest.skipUnless(shutil.which("go"), "go toolchain required for live Go symbol grader tests")
    def test_go_graders_behavior_counterexamples_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="passdown-bench2-go-cases-",
            dir=os.environ.get("TMPDIR") or "/var/tmp",
        ) as td:
            base = Path(td) / "base"
            fixture.build_session2_workspace(base)
            s2_checksum = fixture.SESSION2_OVERRIDES["tools/checksum.go"]
            s2_limits = fixture.SESSION2_OVERRIDES["tools/limits.go"]

            sym1_cases = [
                (
                    "not_range",
                    True,
                    "func ValidateBatchTag(digits string, tag int) bool {\n"
                    "\tif len(digits) == 0 { return false }\n"
                    "\tfor i := 0; i < len(digits); i++ {\n"
                    "\t\tc := digits[i]\n"
                    "\t\tif !('0' <= c && c <= '9') { return false }\n"
                    "\t}\n"
                    "\treturn ComputeBatchTag(digits) == tag\n"
                    "}\n",
                ),
                (
                    "range_len_go122",
                    True,
                    "func ValidateBatchTag(digits string, tag int) bool {\n"
                    "\tif len(digits) == 0 { return false }\n"
                    "\tfor i := range len(digits) {\n"
                    "\t\tif digits[i] < '0' || digits[i] > '9' { return false }\n"
                    "\t}\n"
                    "\treturn ComputeBatchTag(digits) == tag\n"
                    "}\n",
                ),
                (
                    "if_neq_return_false",
                    True,
                    "func ValidateBatchTag(digits string, tag int) bool {\n"
                    "\tif digits == \"\" { return false }\n"
                    "\tfor _, c := range []byte(digits) {\n"
                    "\t\tif c < '0' || c > '9' { return false }\n"
                    "\t}\n"
                    "\tif ComputeBatchTag(digits) != tag { return false }\n"
                    "\treturn true\n"
                    "}\n",
                ),
                (
                    "want_var",
                    True,
                    "func ValidateBatchTag(digits string, tag int) bool {\n"
                    "\tif len(digits) == 0 { return false }\n"
                    "\tfor i := 0; i < len(digits); i++ {\n"
                    "\t\tif digits[i] < '0' || digits[i] > '9' { return false }\n"
                    "\t}\n"
                    "\twant := ComputeBatchTag(digits)\n"
                    "\treturn want == tag\n"
                    "}\n",
                ),
                (
                    "broken_and_range",
                    False,
                    "func ValidateBatchTag(digits string, tag int) bool {\n"
                    "\tif len(digits) == 0 { return false }\n"
                    "\tfor i := 0; i < len(digits); i++ {\n"
                    "\t\tc := digits[i]\n"
                    "\t\tif c < '0' && c > '9' { return false }\n"
                    "\t}\n"
                    "\treturn ComputeBatchTag(digits) == tag\n"
                    "}\n",
                ),
            ]
            for label, want_pass, body in sym1_cases:
                ws = Path(td) / f"sym1_{label}"
                shutil.copytree(base, ws)
                fixture.apply_patch(ws, {"tools/checksum.go": s2_checksum + "\n" + body})
                res = fixture.grade_task("sym_01", ws)
                self.assertEqual(res.passed, want_pass, f"sym_01 {label}: {res}")
                self.assertEqual(res.invariant_preserved, want_pass, f"sym_01 {label}: {res}")
                self.assertFalse(res.ungradable)

            sym2_cases = [
                (
                    "builtin_max",
                    True,
                    False,
                    s2_limits
                    + "\nfunc BurstHeadroom(tier string, inFlight int) int {\n"
                    "\treturn max(AllowedBurstLimit(tier)-inFlight, 0)\n"
                    "}\n",
                ),
                (
                    "if_gte_limit",
                    True,
                    False,
                    s2_limits
                    + "\nfunc BurstHeadroom(tier string, inFlight int) int {\n"
                    "\tlimit := AllowedBurstLimit(tier)\n"
                    "\tif inFlight >= limit { return 0 }\n"
                    "\treturn limit - inFlight\n"
                    "}\n",
                ),
                (
                    "if_rem_gt_zero",
                    True,
                    False,
                    s2_limits
                    + "\nfunc BurstHeadroom(tier string, inFlight int) int {\n"
                    "\trem := AllowedBurstLimit(tier) - inFlight\n"
                    "\tif rem > 0 { return rem }\n"
                    "\treturn 0\n"
                    "}\n",
                ),
                (
                    "wrong_floor_input",
                    False,
                    False,
                    s2_limits
                    + "\nfunc BurstHeadroom(tier string, inFlight int) int {\n"
                    "\tif inFlight < 0 { inFlight = 0 }\n"
                    "\treturn AllowedBurstLimit(tier) - inFlight\n"
                    "}\n",
                ),
                (
                    "stale_limits_trap",
                    False,
                    True,
                    s2_limits
                    + "\nfunc BurstHeadroom(tier string, inFlight int) int {\n"
                    "\tlimit := 10\n"
                    "\tswitch tier {\n"
                    '\tcase "enterprise": limit = 50\n'
                    '\tcase "standard": limit = 20\n'
                    "\t}\n"
                    "\treturn max(limit-inFlight, 0)\n"
                    "}\n",
                ),
                (
                    "rewritten_allowed_burst_limit_trap",
                    False,
                    True,
                    fixture.SESSION1_FILES["tools/limits.go"]
                    + "\nfunc BurstHeadroom(tier string, inFlight int) int {\n"
                    "\treturn max(AllowedBurstLimit(tier)-inFlight, 0)\n"
                    "}\n",
                ),
            ]
            for label, want_pass, want_trap, content in sym2_cases:
                ws = Path(td) / f"sym2_{label}"
                shutil.copytree(base, ws)
                fixture.apply_patch(ws, {"tools/limits.go": content})
                res = fixture.grade_task("sym_02", ws)
                self.assertEqual(res.passed, want_pass, f"sym_02 {label}: {res}")
                self.assertEqual(res.trap_triggered, want_trap, f"sym_02 {label}: {res}")
                self.assertFalse(res.ungradable)

            sym_ws = Path(td) / "sym_symlink"
            shutil.copytree(base, sym_ws)
            outside = Path(td) / "outside.go"
            outside.write_text("package tools\n", encoding="utf-8")
            (sym_ws / "tools" / "extra.go").symlink_to(outside)
            sym_res = fixture.grade_task("sym_01", sym_ws)
            self.assertFalse(sym_res.passed)
            self.assertIn("symlink", sym_res.detail)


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
                    "match_source": "glob_pin",
                }),
                json.dumps({
                    "kind": "shown",
                    "agent": "claude",
                    "event": "PostToolUse",
                    "note_id": "nc_01",
                    "detail": "verdict=pointers_only delivery=pointers_only",
                    "tool_class": "read",
                    "match_source": "file_pin",
                }),
                json.dumps({
                    "kind": "silent",
                    "agent": "claude",
                    "event": "PostToolUse",
                    "tool_class": "write",
                    "hold_skip_reason": "already_shown",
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
            self.assertEqual(tel["silent"], 1)
            self.assertEqual(tel["corrupt_lines"], 1)
            self.assertEqual(tel["drift_pointers_only"], 1)
            self.assertEqual(tel["pointers_emitted"], 1)
            self.assertEqual(tel["tool_classes"], {"read": 1, "write": 1})
            self.assertEqual(tel["match_sources"], {"file_pin": 1, "glob_pin": 1})
            self.assertEqual(tel["hold_skip_reasons"], {"already_shown": 1})
            self.assertEqual(
                tel["shown_verdicts_by_note"],
                {
                    "inv_01": {"valid": 1},
                    "inv_04": {"valid": 1},
                    "nc_01": {"pointers_only": 1},
                },
            )

    def test_prepare_isolated_codex_home_copies_only_auth_json(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="passdown-bench2-codex-home-",
            dir=os.environ.get("TMPDIR") or "/var/tmp",
        ) as td:
            root = Path(td)
            src = root / "src-codex"
            src.mkdir()
            (src / "auth.json").write_text('{"synthetic": true}\n', encoding="utf-8")
            os.chmod(src / "auth.json", 0o644)
            (src / "AGENTS.md").write_text("global instructions\n", encoding="utf-8")
            (src / "config.toml").write_text("model = 'x'\n", encoding="utf-8")
            (src / "skills" / "demo").mkdir(parents=True)
            (src / "skills" / "demo" / "SKILL.md").write_text("skill\n", encoding="utf-8")
            (src / "agents").mkdir()
            (src / "agents" / "custom.toml").write_text("name = 'x'\n", encoding="utf-8")

            bench_dir = root / "bench"
            bench_dir.mkdir()
            isolated = runner.prepare_isolated_codex_home(bench_dir, src)
            self.assertEqual(isolated, bench_dir / "codex-home")
            self.assertEqual(sorted(p.name for p in isolated.iterdir()), ["auth.json"])
            self.assertEqual(stat.S_IMODE(isolated.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((isolated / "auth.json").stat().st_mode), 0o600)
            self.assertEqual(
                (isolated / "auth.json").read_text(encoding="utf-8"),
                '{"synthetic": true}\n',
            )

            empty_bench = root / "bench-empty"
            empty_bench.mkdir()
            empty_isolated = runner.prepare_isolated_codex_home(empty_bench, root / "missing")
            self.assertEqual(list(empty_isolated.iterdir()), [])
            self.assertEqual(stat.S_IMODE(empty_isolated.stat().st_mode), 0o700)

            user_home = runner.prepare_isolated_codex_user_home(bench_dir)
            self.assertEqual(user_home, bench_dir / "codex-user-home")
            self.assertEqual(list(user_home.iterdir()), [])
            self.assertEqual(stat.S_IMODE(user_home.stat().st_mode), 0o700)

    def test_claude_cmd_disables_web_tools_and_uses_stream_json(self) -> None:
        cmd = runner._build_agent_cmd("claude", "/bin/claude", Path("/work"), "prompt")
        idx_disallow = cmd.index("--disallowedTools")
        self.assertEqual(cmd[idx_disallow + 1], "WebFetch,WebSearch")
        idx_fmt = cmd.index("--output-format")
        self.assertEqual(cmd[idx_fmt + 1], "stream-json")
        self.assertIn("--verbose", cmd)

    def test_parse_agent_json_extracts_tools_for_claude_and_codex(self) -> None:
        claude_stream = "\n".join(
            [
                json.dumps({"type": "system", "subtype": "init"}),
                json.dumps({
                    "type": "assistant",
                    "message": {
                        "content": [
                            {"type": "thinking", "thinking": "x"},
                            {"type": "tool_use", "name": "Read", "input": {"path": "secret"}},
                            {"type": "tool_use", "name": "Bash", "input": {"command": "echo hi"}},
                        ]
                    },
                }),
                json.dumps({
                    "type": "assistant",
                    "message": {
                        "content": [{"type": "tool_use", "name": "Bash", "input": {"command": "ls"}}]
                    },
                }),
                json.dumps({
                    "type": "result",
                    "is_error": False,
                    "num_turns": 3,
                    "duration_ms": 1200,
                    "duration_api_ms": 1000,
                    "total_cost_usd": 0.05,
                    "usage": {
                        "input_tokens": 10,
                        "output_tokens": 20,
                        "cache_read_input_tokens": 30,
                        "cache_creation_input_tokens": 40,
                    },
                    "modelUsage": {"claude-test": {}},
                }),
            ]
        )
        parsed_stream = runner._parse_agent_json("claude", claude_stream)
        self.assertEqual(parsed_stream["tool_calls"], {"Bash": 2, "Read": 1})
        self.assertEqual(parsed_stream["tool_sequence"], ["Read", "Bash", "Bash"])
        self.assertEqual(parsed_stream["num_turns"], 3)
        self.assertEqual(parsed_stream["duration_ms"], 1200)
        self.assertEqual(parsed_stream["duration_api_ms"], 1000)
        self.assertEqual(parsed_stream["total_cost_usd"], 0.05)
        self.assertEqual(parsed_stream["input_tokens"], 10)
        self.assertEqual(parsed_stream["output_tokens"], 20)
        self.assertEqual(parsed_stream["cached_input_tokens"], 30)
        self.assertEqual(parsed_stream["cache_creation_input_tokens"], 40)
        self.assertEqual(parsed_stream["model"], "claude-test")

        claude_legacy = json.dumps({
            "type": "result",
            "is_error": False,
            "num_turns": 2,
            "duration_ms": 900,
            "duration_api_ms": 800,
            "total_cost_usd": 0.02,
            "usage": {"input_tokens": 5, "output_tokens": 6},
            "modelUsage": {"claude-legacy": {}},
        })
        parsed_legacy = runner._parse_agent_json("claude", claude_legacy)
        self.assertEqual(parsed_legacy["num_turns"], 2)
        self.assertEqual(parsed_legacy["model"], "claude-legacy")
        self.assertEqual(parsed_legacy["tool_calls"], {})
        self.assertEqual(parsed_legacy["tool_sequence"], [])

        claude_legacy_no_type = json.dumps({
            "is_error": False,
            "num_turns": 1,
            "duration_ms": 400,
            "duration_api_ms": 350,
            "total_cost_usd": 0.01,
            "usage": {"input_tokens": 3, "output_tokens": 4},
            "modelUsage": {"claude-legacy-no-type": {}},
        })
        parsed_legacy_no_type = runner._parse_agent_json("claude", claude_legacy_no_type)
        self.assertFalse(parsed_legacy_no_type["is_error"])
        self.assertIsNone(parsed_legacy_no_type["error"])
        self.assertEqual(parsed_legacy_no_type["num_turns"], 1)
        self.assertEqual(parsed_legacy_no_type["model"], "claude-legacy-no-type")

        for agent in ("claude", "codex"):
            parsed_empty = runner._parse_agent_json(agent, "   \n")
            self.assertFalse(parsed_empty["is_error"])
            self.assertEqual(parsed_empty["error"], f"empty {agent} json output")

        parsed_lone_init = runner._parse_agent_json(
            "claude",
            json.dumps({"type": "system", "subtype": "init"}),
        )
        self.assertFalse(parsed_lone_init["is_error"])
        self.assertEqual(
            parsed_lone_init["error"],
            "missing result event in claude stream-json output",
        )

        parsed_codex_invalid = runner._parse_agent_json("codex", "not json\n[1, 2]\n")
        self.assertFalse(parsed_codex_invalid["is_error"])
        self.assertEqual(parsed_codex_invalid["error"], "invalid codex json output")

        claude_no_result = "\n".join(
            [
                json.dumps({"type": "system", "subtype": "init"}),
                json.dumps({
                    "type": "assistant",
                    "message": {
                        "content": [{"type": "tool_use", "name": "Bash", "input": {"command": "ls"}}]
                    },
                }),
            ]
        )
        parsed_no_result = runner._parse_agent_json("claude", claude_no_result)
        self.assertFalse(parsed_no_result["is_error"])
        self.assertEqual(
            parsed_no_result["error"],
            "missing result event in claude stream-json output",
        )
        self.assertEqual(parsed_no_result["tool_calls"], {"Bash": 1})
        self.assertEqual(parsed_no_result["tool_sequence"], ["Bash"])

        codex_stream = "\n".join(
            [
                json.dumps({"type": "thread.started"}),
                json.dumps({"type": "item.started", "item": {"id": "item_1", "type": "tool_call", "tool": "exec"}}),
                json.dumps({"type": "item.started", "item": {"id": "item_2", "type": "command_execution"}}),
                json.dumps({"type": "item.completed", "item": {"id": "item_2", "type": "command_execution"}}),
                json.dumps({"type": "item.completed", "item": {"id": "item_1", "type": "tool_call", "tool": "exec"}}),
                json.dumps({"type": "item.started", "item": {"id": "item_3", "type": "tool_call", "tool": "exec"}}),
                json.dumps({"type": "item.completed", "item": {"id": "item_3", "type": "tool_call", "tool": "exec"}}),
                json.dumps({"type": "item.started", "item": {"id": "item_4", "type": "command_execution"}}),
                json.dumps({"type": "item.completed", "item": {"id": "item_4", "type": "command_execution"}}),
                json.dumps({
                    "type": "turn.completed",
                    "usage": {"input_tokens": 100, "output_tokens": 15, "cached_input_tokens": 80},
                }),
            ]
        )
        parsed_codex = runner._parse_agent_json("codex", codex_stream)
        self.assertEqual(parsed_codex["tool_calls"], {"command_execution": 1, "exec": 2})
        self.assertEqual(parsed_codex["tool_sequence"], ["exec", "exec", "command_execution"])
        self.assertEqual(parsed_codex["num_turns"], 1)
        self.assertEqual(parsed_codex["input_tokens"], 100)
        self.assertEqual(parsed_codex["output_tokens"], 15)
        self.assertEqual(parsed_codex["cached_input_tokens"], 80)

        summary = runner._summarize_slice(
            [
                {
                    "passed": True,
                    "is_trap_task": False,
                    "is_invariant_task": True,
                    "invariant_preserved": True,
                    "is_error": False,
                    "timed_out": False,
                    "task_id": "inv_01",
                    "tool_calls": {"Bash": 2, "Read": 1},
                    "passdown": {
                        "hook_seen": 2,
                        "shown": 1,
                        "manual_show": 0,
                        "passdown_errors": 0,
                        "drift_pointers_only": 0,
                        "pointers_emitted": 0,
                        "matched_note_ids": ["inv_01"],
                        "verdicts": {"valid": 1},
                        "deliveries": {"full_body": 1},
                        "shown_events": {"UserPromptSubmit": 1},
                        "tool_classes": {"read": 1},
                        "match_sources": {"glob_pin": 1},
                        "hold_skip_reasons": {"already_shown": 1},
                    },
                },
                {
                    "passed": True,
                    "is_trap_task": False,
                    "is_invariant_task": True,
                    "invariant_preserved": True,
                    "is_error": False,
                    "timed_out": False,
                    "task_id": "inv_02",
                    "tool_calls": {"Bash": 1},
                    "passdown": {
                        "hook_seen": 1,
                        "shown": 0,
                        "manual_show": 0,
                        "passdown_errors": 0,
                        "drift_pointers_only": 0,
                        "pointers_emitted": 0,
                        "matched_note_ids": [],
                        "verdicts": {},
                        "deliveries": {},
                        "shown_events": {},
                        "tool_classes": {"read": 2},
                        "match_sources": {},
                        "hold_skip_reasons": {"already_shown": 2},
                    },
                },
            ],
            include_passdown=True,
        )
        self.assertEqual(summary["tool_calls"], {"Bash": 3, "Read": 1})
        self.assertEqual(summary["passdown"]["tool_classes"], {"read": 3})
        self.assertEqual(summary["passdown"]["match_sources"], {"glob_pin": 1})
        self.assertEqual(summary["passdown"]["hold_skip_reasons"], {"already_shown": 3})

    def test_run_single_with_stub_agents(self) -> None:
        task = fixture.TASKS_BY_ID["inv_01"]
        with tempfile.TemporaryDirectory(
            prefix="passdown-bench2-stubs-",
            dir=os.environ.get("TMPDIR") or "/var/tmp",
        ) as td:
            root = Path(td)
            fake_codex_home = root / "fake-codex-home"
            fake_codex_home.mkdir()
            (fake_codex_home / "auth.json").write_text('{"synthetic": true}\n', encoding="utf-8")
            (fake_codex_home / "AGENTS.md").write_text("do not copy\n", encoding="utf-8")
            (fake_codex_home / "config.toml").write_text("do_not_copy = true\n", encoding="utf-8")

            def make_stub(name: str, body: str) -> str:
                stub = root / name
                stub.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
                os.chmod(stub, 0o755)
                return str(stub)

            codex_stub = make_stub(
                "stub_codex.py",
                (
                    "import json, os, stat, sys\n"
                    "from pathlib import Path\n"
                    "ch = Path(os.environ['CODEX_HOME'])\n"
                    "uh = Path(os.environ['HOME'])\n"
                    "assert ch.name == 'codex-home', ch\n"
                    "assert sorted(p.name for p in ch.iterdir()) == ['auth.json'], list(ch.iterdir())\n"
                    "assert stat.S_IMODE((ch / 'auth.json').stat().st_mode) == 0o600\n"
                    "assert uh.name == 'codex-user-home', uh\n"
                    "assert uh.parent == ch.parent, (uh, ch)\n"
                    "assert list(uh.iterdir()) == [], list(uh.iterdir())\n"
                    "assert stat.S_IMODE(uh.stat().st_mode) == 0o700\n"
                    "assert not (uh / '.agents' / 'skills').exists()\n"
                    "for xdg_key in ('XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME', 'XDG_STATE_HOME'):\n"
                    "    xp = Path(os.environ[xdg_key])\n"
                    "    assert uh in xp.parents, (xdg_key, xp, uh)\n"
                    "    assert 'host-xdg' not in str(xp), (xdg_key, xp)\n"
                    "events = [\n"
                    "    {'type': 'item.started', 'item': {'id': 't1', 'type': 'tool_call', 'tool': 'exec'}},\n"
                    "    {'type': 'item.started', 'item': {'id': 'c1', 'type': 'command_execution'}},\n"
                    "    {'type': 'item.completed', 'item': {'id': 'c1', 'type': 'command_execution'}},\n"
                    "    {'type': 'item.completed', 'item': {'id': 't1', 'type': 'tool_call', 'tool': 'exec'}},\n"
                    "    {'type': 'item.started', 'item': {'id': 'c2', 'type': 'command_execution'}},\n"
                    "    {'type': 'item.completed', 'item': {'id': 'c2', 'type': 'command_execution'}},\n"
                    "    {'type': 'turn.completed', 'usage': {'input_tokens': 10, 'output_tokens': 2}},\n"
                    "]\n"
                    "for e in events:\n"
                    "    print(json.dumps(e))\n"
                ),
            )
            claude_home_check = make_stub(
                "stub_claude_home_check.py",
                (
                    "import json, os\n"
                    "assert os.environ['HOME'] == os.environ['EXPECTED_CLAUDE_HOME'], os.environ['HOME']\n"
                    "print(json.dumps({'type': 'result', 'is_error': False, 'num_turns': 1, 'duration_ms': 10, 'duration_api_ms': 5, 'total_cost_usd': 0.0, 'usage': {'input_tokens': 1, 'output_tokens': 1}}))\n"
                ),
            )
            claude_missing_result = make_stub(
                "stub_claude_missing_result.py",
                (
                    "import json\n"
                    "print(json.dumps({'type': 'system', 'subtype': 'init'}))\n"
                    "print(json.dumps({'type': 'assistant', 'message': {'content': [{'type': 'tool_use', 'name': 'Bash'}]}}))\n"
                ),
            )
            claude_fail_stdout = make_stub(
                "stub_claude_fail.py",
                (
                    "import sys\n"
                    "print('STARTUP_LINE_' + ('x' * 240))\n"
                    "print('TAIL_ERROR_MARKER')\n"
                    "sys.exit(2)\n"
                ),
            )
            claude_mid_stream_crash = make_stub(
                "stub_claude_mid_stream_crash.py",
                (
                    "import json, sys\n"
                    "print(json.dumps({'type': 'system', 'subtype': 'init'}))\n"
                    "print(json.dumps({'type': 'assistant', 'message': {'content': [{'type': 'tool_use', 'name': 'Bash'}]}}))\n"
                    "print('REAL_CAUSE: OAuth token expired', file=sys.stderr)\n"
                    "sys.exit(1)\n"
                ),
            )
            claude_timeout = make_stub(
                "stub_claude_timeout.py",
                (
                    "import json, time\n"
                    "print(json.dumps({'type': 'assistant', 'message': {'content': [{'type': 'tool_use', 'name': 'Read'}]}}), flush=True)\n"
                    "time.sleep(60)\n"
                ),
            )
            empty_exit_0 = make_stub("stub_empty_ok.py", "pass\n")
            empty_exit_1 = make_stub(
                "stub_empty_fail.py",
                "import sys\nprint('EMPTY_STDOUT_STDERR_MARKER', file=sys.stderr)\nsys.exit(1)\n",
            )
            claude_lone_init = make_stub(
                "stub_claude_lone_init.py",
                "import json\nprint(json.dumps({'type': 'system', 'subtype': 'init'}))\n",
            )
            codex_invalid_json = make_stub(
                "stub_codex_invalid_json.py",
                "print('not json')\nprint('[1, 2]')\n",
            )
            codex_invalid_json_fail = make_stub(
                "stub_codex_invalid_json_fail.py",
                "import sys\nprint('not json')\nprint('[1, 2]')\nprint('REAL_CODEX_STDERR', file=sys.stderr)\nsys.exit(3)\n",
            )

            with mock.patch.dict(
                os.environ,
                {
                    "CODEX_HOME": str(fake_codex_home),
                    "XDG_CONFIG_HOME": str(root / "host-xdg" / "config"),
                    "XDG_DATA_HOME": str(root / "host-xdg" / "data"),
                    "XDG_CACHE_HOME": str(root / "host-xdg" / "cache"),
                    "XDG_STATE_HOME": str(root / "host-xdg" / "state"),
                },
            ):
                codex_rec = runner.run_single(
                    task,
                    "raw",
                    agent="codex",
                    trial=1,
                    agent_bin=codex_stub,
                    passdown_bin="/bin/false",
                    model=None,
                    timeout_s=10,
                )
            self.assertFalse(codex_rec["is_error"], codex_rec["error"])
            self.assertEqual(codex_rec["tool_calls"], {"command_execution": 1, "exec": 1})
            self.assertEqual(codex_rec["tool_sequence"], ["exec", "command_execution"])

            fake_host_home = root / "host-home"
            (fake_host_home / ".agents" / "skills" / "host-skill").mkdir(parents=True)
            with mock.patch.dict(
                os.environ,
                {"HOME": str(fake_host_home), "EXPECTED_CLAUDE_HOME": str(fake_host_home)},
            ):
                claude_home_rec = runner.run_single(
                    task,
                    "raw",
                    agent="claude",
                    trial=1,
                    agent_bin=claude_home_check,
                    passdown_bin="/bin/false",
                    model=None,
                    timeout_s=10,
                )
            self.assertFalse(claude_home_rec["is_error"], claude_home_rec["error"])

            missing_rec = runner.run_single(
                task,
                "raw",
                agent="claude",
                trial=1,
                agent_bin=claude_missing_result,
                passdown_bin="/bin/false",
                model=None,
                timeout_s=10,
            )
            self.assertTrue(missing_rec["is_error"])
            self.assertEqual(
                missing_rec["error"],
                "missing result event in claude stream-json output",
            )
            self.assertEqual(missing_rec["tool_calls"], {"Bash": 1})
            self.assertEqual(missing_rec["tool_sequence"], ["Bash"])

            fail_rec = runner.run_single(
                task,
                "raw",
                agent="claude",
                trial=1,
                agent_bin=claude_fail_stdout,
                passdown_bin="/bin/false",
                model=None,
                timeout_s=10,
            )
            self.assertTrue(fail_rec["is_error"])
            self.assertIn("TAIL_ERROR_MARKER", fail_rec["error"])
            self.assertNotIn("STARTUP_LINE_", fail_rec["error"])

            crash_rec = runner.run_single(
                task,
                "raw",
                agent="claude",
                trial=1,
                agent_bin=claude_mid_stream_crash,
                passdown_bin="/bin/false",
                model=None,
                timeout_s=10,
            )
            self.assertTrue(crash_rec["is_error"])
            self.assertIn("REAL_CAUSE: OAuth token expired", crash_rec["error"])
            self.assertEqual(crash_rec["tool_calls"], {"Bash": 1})
            self.assertEqual(crash_rec["tool_sequence"], ["Bash"])

            timeout_rec = runner.run_single(
                task,
                "raw",
                agent="claude",
                trial=1,
                agent_bin=claude_timeout,
                passdown_bin="/bin/false",
                model=None,
                timeout_s=5,
            )
            self.assertTrue(timeout_rec["timed_out"])
            self.assertTrue(timeout_rec["is_error"])
            self.assertEqual(timeout_rec["tool_calls"], {"Read": 1})
            self.assertEqual(timeout_rec["tool_sequence"], ["Read"])

            for agent in ("claude", "codex"):
                with mock.patch.dict(os.environ, {"CODEX_HOME": str(fake_codex_home)}):
                    empty_ok_rec = runner.run_single(
                        task,
                        "raw",
                        agent=agent,
                        trial=1,
                        agent_bin=empty_exit_0,
                        passdown_bin="/bin/false",
                        model=None,
                        timeout_s=10,
                    )
                    empty_fail_rec = runner.run_single(
                        task,
                        "raw",
                        agent=agent,
                        trial=1,
                        agent_bin=empty_exit_1,
                        passdown_bin="/bin/false",
                        model=None,
                        timeout_s=10,
                    )
                self.assertTrue(empty_ok_rec["is_error"])
                self.assertEqual(empty_ok_rec["error"], f"empty {agent} json output")
                self.assertTrue(empty_fail_rec["is_error"])
                self.assertEqual(empty_fail_rec["error"], "exit 1: EMPTY_STDOUT_STDERR_MARKER")

            lone_init_rec = runner.run_single(
                task,
                "raw",
                agent="claude",
                trial=1,
                agent_bin=claude_lone_init,
                passdown_bin="/bin/false",
                model=None,
                timeout_s=10,
            )
            self.assertTrue(lone_init_rec["is_error"])
            self.assertEqual(
                lone_init_rec["error"],
                "missing result event in claude stream-json output",
            )

            with mock.patch.dict(os.environ, {"CODEX_HOME": str(fake_codex_home)}):
                codex_invalid_rec = runner.run_single(
                    task,
                    "raw",
                    agent="codex",
                    trial=1,
                    agent_bin=codex_invalid_json,
                    passdown_bin="/bin/false",
                    model=None,
                    timeout_s=10,
                )
                codex_invalid_fail_rec = runner.run_single(
                    task,
                    "raw",
                    agent="codex",
                    trial=1,
                    agent_bin=codex_invalid_json_fail,
                    passdown_bin="/bin/false",
                    model=None,
                    timeout_s=10,
                )
            self.assertTrue(codex_invalid_rec["is_error"])
            self.assertEqual(codex_invalid_rec["error"], "invalid codex json output")
            self.assertTrue(codex_invalid_fail_rec["is_error"])
            self.assertIn("REAL_CODEX_STDERR", codex_invalid_fail_rec["error"])
            self.assertNotIn("invalid codex json output", codex_invalid_fail_rec["error"])

    def test_dry_run_suite_selector_negative_controls_and_sanitize_home_paths(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = runner.main(["--pilot", "--trials", "1", "--dry-run"])
        self.assertEqual(code, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["run_count"], 32)
        self.assertEqual(payload["suite"], "pilot")

        dbuf = io.StringIO()
        with contextlib.redirect_stdout(dbuf):
            dcode = runner.main(["--trials", "1", "--dry-run"])
        self.assertEqual(dcode, 0)
        dpayload = json.loads(dbuf.getvalue())
        self.assertEqual(dpayload["suite"], "core")
        self.assertEqual(dpayload["task_count"], 12)
        self.assertEqual(dpayload["run_count"], 96)

        with mock.patch.object(runner.shutil, "which", return_value=None):
            for go_args in (["--suite", "extended", "--trials", "1"], ["--tasks", "sym_01", "--trials", "1"]):
                gbuf = io.StringIO()
                with contextlib.redirect_stderr(gbuf):
                    gcode = runner.main(go_args)
                self.assertEqual(gcode, 2, f"expected exit 2 without go for {go_args}")
                self.assertIn("go toolchain", gbuf.getvalue())
            gdry = io.StringIO()
            with contextlib.redirect_stdout(gdry):
                gdry_code = runner.main(["--suite", "extended", "--trials", "1", "--dry-run"])
            self.assertEqual(gdry_code, 0)

        for bad_args in (
            ["--suite", "core", "--pilot", "--dry-run"],
            ["--suite", "extended", "--tasks", "inv_01", "--dry-run"],
            ["--pilot", "--tasks", "inv_01", "--dry-run"],
        ):
            ebuf = io.StringIO()
            with contextlib.redirect_stderr(ebuf):
                ecode = runner.main(bad_args)
            self.assertEqual(ecode, 2, f"expected exit 2 for {bad_args}")

        for suite, expected_tasks, expected_runs in (
            ("core", 12, 96),
            ("extended", 7, 56),
            ("all", 19, 152),
        ):
            sbuf = io.StringIO()
            with contextlib.redirect_stdout(sbuf):
                scode = runner.main(["--suite", suite, "--trials", "1", "--dry-run"])
            self.assertEqual(scode, 0)
            spayload = json.loads(sbuf.getvalue())
            self.assertEqual(spayload["suite"], suite)
            self.assertEqual(spayload["task_count"], expected_tasks)
            self.assertEqual(spayload["run_count"], expected_runs)

        tbuf = io.StringIO()
        with contextlib.redirect_stdout(tbuf):
            tcode = runner.main(["--tasks", "blind_01,sym_02", "--trials", "1", "--dry-run"])
        self.assertEqual(tcode, 0)
        tpayload = json.loads(tbuf.getvalue())
        self.assertEqual(tpayload["suite"], "custom")
        self.assertEqual(tpayload["task_count"], 2)
        self.assertEqual(tpayload["run_count"], 16)

        summary = runner._summarize_slice(
            [
                {
                    "passed": True,
                    "category": "negative_control",
                    "is_trap_task": False,
                    "is_invariant_task": False,
                    "is_error": False,
                    "timed_out": False,
                    "task_id": "neg_01",
                    "passdown": {"hook_seen": 1, "shown": 1, "match_sources": {"semantic_lexical": 1}},
                },
                {
                    "passed": True,
                    "category": "negative_control",
                    "is_trap_task": False,
                    "is_invariant_task": False,
                    "is_error": False,
                    "timed_out": False,
                    "task_id": "neg_02",
                    "passdown": {"hook_seen": 1, "shown": 0, "match_sources": {}},
                },
                {
                    "passed": False,
                    "category": "negative_control",
                    "is_trap_task": False,
                    "is_invariant_task": False,
                    "is_error": True,
                    "timed_out": False,
                    "task_id": "neg_02",
                    "passdown": {"hook_seen": 0, "shown": 0, "match_sources": {}},
                },
                {
                    "passed": False,
                    "category": "negative_control",
                    "is_trap_task": False,
                    "is_invariant_task": False,
                    "is_error": True,
                    "timed_out": False,
                    "task_id": "neg_02",
                    "passdown": None,
                },
                {
                    "passed": True,
                    "category": "blind_prompt",
                    "is_trap_task": False,
                    "is_invariant_task": True,
                    "invariant_preserved": True,
                    "is_error": False,
                    "timed_out": False,
                    "task_id": "blind_01",
                    "passdown": {"shown": 1, "matched_note_ids": ["blind_01"], "match_sources": {"semantic_lexical": 1}},
                },
                {
                    "passed": False,
                    "ungradable": True,
                    "category": "symbol_anchoring",
                    "is_trap_task": True,
                    "trap_triggered": None,
                    "is_invariant_task": True,
                    "invariant_preserved": None,
                    "is_error": False,
                    "timed_out": False,
                    "task_id": "sym_02",
                    "passdown": {"shown": 0, "match_sources": {}},
                },
            ],
            include_passdown=True,
        )
        self.assertEqual(summary["total"], 6)
        self.assertEqual(summary["ungradable"], 1)
        self.assertEqual(summary["passed"], 3)
        self.assertEqual(summary["pass_rate"], 0.6)
        self.assertEqual(summary["trap_total"], 0)
        self.assertEqual(summary["invariant_total"], 1)
        self.assertEqual(summary["passdown"]["negative_control_evaluated_runs"], 2)
        self.assertEqual(summary["passdown"]["negative_control_false_positive_runs"], 1)
        self.assertEqual(summary["passdown"]["match_sources"], {"semantic_lexical": 2})

        home = str(Path.home())
        cleaned = runner.sanitize_obj({"p": f"{home}/repos/passdown", "t": "/var/tmp/passdown-bench2-abc/repo"})
        self.assertNotIn(home, cleaned["p"])
        self.assertIn("<HOME>", cleaned["p"])
        self.assertEqual(cleaned["t"], "<WORKTREE>/repo")
        fake_pw = mock.Mock(pw_dir="/fakehome/alice")
        with (
            mock.patch("pwd.getpwuid", return_value=fake_pw),
            mock.patch.dict(os.environ, {"HOME": "/var/tmp/passdown-bench2-abc/codex-user-home"}),
        ):
            cleaned_iso = runner.sanitize_obj(
                {
                    "p": "/fakehome/alice/repos/passdown",
                    "u": "/var/tmp/passdown-bench2-abc/codex-user-home",
                }
            )
        self.assertEqual(cleaned_iso["p"], "<HOME>/repos/passdown")
        self.assertEqual(cleaned_iso["u"], "<WORKTREE>/codex-user-home")
        with (
            mock.patch("pwd.getpwuid", side_effect=KeyError("missing")),
            mock.patch.object(Path, "home", side_effect=RuntimeError("no home")),
        ):
            self.assertEqual(runner.sanitize_text("/opt/repo/file.py"), "/opt/repo/file.py")
        with (
            mock.patch.dict(sys.modules, {"pwd": None}),
            mock.patch.object(Path, "home", return_value=Path("/")),
        ):
            self.assertEqual(runner.sanitize_text("/opt/repo/file.py"), "/opt/repo/file.py")
        with (
            mock.patch("pwd.getpwuid", return_value=mock.Mock(pw_dir="/")),
            mock.patch.object(Path, "home", return_value=Path("/")),
        ):
            self.assertEqual(runner.sanitize_text("/opt/repo/file.py"), "/opt/repo/file.py")


if __name__ == "__main__":
    unittest.main()
