#!/usr/bin/env python3
"""Offline unit tests for integrations/dreamer/passdown_dream.py."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

DREAMER = Path(__file__).resolve().parent / "passdown_dream.py"


def make_executable(path: Path, body: str) -> Path:
    path.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "alice@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Alice"], check=True)
    src = repo / "src"
    src.mkdir()
    (src / "pool.rs").write_text("pub fn pool_cap() -> usize {\n    8\n}\n", encoding="utf-8")
    (src / "helper.py").write_text("def helper():\n    return 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init pool"], check=True, capture_output=True)


class TestPassdownDreamer(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = self.root / "repo"
        init_git_repo(self.repo)
        self.log_file = self.root / "staged.jsonl"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _make_fake_passdown(self, review_items: list[dict] | None = None, sharing: str = "team") -> Path:
        review_payload = json.dumps({"shareable": [], "needs_attention": review_items or []})
        reverify_payload = json.dumps(
            {
                "id": "why-pool-cap",
                "label": "why",
                "sharing": sharing,
                "verdict": "pointers_only",
                "sources": [
                    {
                        "kind": "code",
                        "location": "src/pool.rs",
                        "state": "changed",
                        "recorded_symbol": "pool_cap",
                        "recorded_quotes": ["pub fn pool_cap() -> usize {"],
                        "current_snippet": {"text": "pub fn pool_cap() -> usize {\n    16\n}"},
                    }
                ],
            }
        )
        return make_executable(
            self.root / "fake_passdown",
            f"""
import json, sys
from pathlib import Path
args = sys.argv[1:]
if args[0] == "review":
    print({review_payload!r})
elif args[0] == "reverify":
    print({reverify_payload!r})
elif args[0] == "draft" and args[1] == "add":
    data = json.loads(sys.stdin.read())
    with Path({str(self.log_file)!r}).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(data) + "\\n")
    print(json.dumps({{"outcome": "staged", "draft": {{"draft_id": "draft-123456abcdef"}}}}))
else:
    sys.exit(2)
""",
        )

    def _run(self, *extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(DREAMER), *extra],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_capture_dry_run_and_redaction(self) -> None:
        token = "gh" + "p_" + "a1b2c3d4e5f6g7h8i9j0k1l2"
        transcript = self.root / "transcript.txt"
        transcript.write_text(f"Saw {token} in /home/alice/work and alice@example.com\n", encoding="utf-8")
        proc = self._run(
            "--mode",
            "capture",
            "--repo",
            str(self.repo),
            "--transcript",
            str(transcript),
            "--dry-run",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["mode"], "capture")
        self.assertTrue(data["context_summary"]["has_transcript"])
        self.assertNotIn(token, data["prompt"])
        self.assertNotIn("/home/alice", data["prompt"])
        self.assertNotIn("alice@example.com", data["prompt"])
        self.assertIn("proposals", data["schema"]["required"])

    def test_capture_enforces_how_only_trigger_phrase_and_supported_symbol_exts(self) -> None:
        runner = make_executable(
            self.root / "fake_claude",
            """
import json
print(json.dumps({
    "structured_output": {
        "proposals": [
            {
                "proposal_kind": "new_note",
                "provenance": {"origin_type": "commit", "origin_ref": "abc", "why_non_obvious": "Cap prevents storm."},
                "anchor": {"source": "src/pool.rs", "symbol": "pool_cap"},
                "note": {
                    "id": "why-pool",
                    "label": "why",
                    "source": "code:src/pool.rs",
                    "pin": "file=src/pool.rs",
                    "quote": "pub fn pool_cap() -> usize {",
                    "trigger_phrase": "should be stripped",
                    "body": "Keep cap at 8."
                }
            },
            {
                "proposal_kind": "new_note",
                "provenance": {"origin_type": "commit", "origin_ref": "abc", "why_non_obvious": "Py helper."},
                "anchor": {"source": "src/helper.py", "symbol": "helper"},
                "note": {
                    "id": "how-helper",
                    "label": "how",
                    "source": "code:src/helper.py",
                    "pin": "file=src/helper.py",
                    "quote": "def helper():",
                    "trigger_phrase": "run helper",
                    "body": "Use helper."
                }
            }
        ]
    }
}))
""",
        )
        fake_pd = self._make_fake_passdown()
        proc = self._run(
            "--mode",
            "capture",
            "--repo",
            str(self.repo),
            "--passdown-bin",
            str(fake_pd),
            "--runner",
            "claude",
            "--runner-bin",
            str(runner),
            "--format",
            "json",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["staged"], 2)
        self.assertEqual(len(out["warnings"]), 2)
        staged = [json.loads(line) for line in self.log_file.read_text(encoding="utf-8").splitlines()]
        self.assertNotIn("trigger_phrase", staged[0]["note"])
        self.assertEqual(staged[0]["anchor"]["symbol"], "pool_cap")
        self.assertEqual(staged[1]["note"]["trigger_phrase"], "run helper")
        self.assertNotIn("symbol", staged[1]["anchor"])

    def test_heal_refresh_retire_and_emit_pr_suggestions(self) -> None:
        runner = make_executable(
            self.root / "fake_codex",
            """
import json, sys
out_idx = sys.argv.index("--output-last-message") + 1
payload = {
    "proposals": [
        {
            "proposal_kind": "refresh_note",
            "provenance": {"origin_type": "heal", "origin_ref": "rev-1", "why_non_obvious": "Cap doubled."},
            "anchor": {"source": "src/pool.rs", "symbol": "pool_cap"},
            "note": {
                "id": "why-pool-cap",
                "target_note_id": "why-pool-cap",
                "label": "why",
                "source": "code:src/pool.rs",
                "pin": "file=src/pool.rs",
                "quote": "pub fn pool_cap() -> usize {",
                "body": "Cap is now 16."
            }
        },
        {
            "proposal_kind": "retire_note",
            "provenance": {"origin_type": "heal", "origin_ref": "rev-2", "why_non_obvious": "No longer needed."},
            "anchor": {"source": "src/pool.rs", "symbol": "pool_cap"},
            "note": {
                "id": "why-pool-cap",
                "target_note_id": "why-pool-cap",
                "label": "why",
                "source": "code:src/pool.rs",
                "pin": "file=src/pool.rs",
                "body": "Retire."
            }
        }
    ]
}
with open(sys.argv[out_idx], "w", encoding="utf-8") as fh:
    json.dump(payload, fh)
""",
        )
        fake_pd = self._make_fake_passdown(
            review_items=[{"id": "why-pool-cap", "reasons": ["quote changed"]}],
            sharing="team",
        )
        out_md = self.root / "suggestions.md"
        proc = self._run(
            "--mode",
            "heal",
            "--repo",
            str(self.repo),
            "--passdown-bin",
            str(fake_pd),
            "--runner",
            "codex",
            "--runner-bin",
            str(runner),
            "--emit-pr-suggestions",
            "--output",
            str(out_md),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        md = out_md.read_text(encoding="utf-8")
        self.assertIn("```suggestion", md)
        self.assertIn("refresh_note", md)
        self.assertIn("retire_note", md)
        self.assertIn(".passdown/notes/why-pool-cap.md", md)
        staged = [json.loads(line) for line in self.log_file.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([s["proposal_kind"] for s in staged], ["refresh_note", "retire_note"])
        self.assertNotIn("symbol", staged[1]["anchor"])

    def test_error_paths_bad_json_exit_oversized_and_path_traversal(self) -> None:
        bad_json = make_executable(self.root / "bad_json", 'print("not json")\n')
        exit_one = make_executable(self.root / "exit_one", "import sys; sys.exit(1)\n")
        fake_pd = self._make_fake_passdown()
        for runner in (bad_json, exit_one):
            res = self._run(
                "--mode",
                "capture",
                "--repo",
                str(self.repo),
                "--passdown-bin",
                str(fake_pd),
                "--runner-bin",
                str(runner),
            )
            self.assertEqual(res.returncode, 1)

        huge = self.root / "huge.txt"
        huge.write_bytes(b"a" * (65 * 1024))
        res_huge = self._run("--mode", "capture", "--repo", str(self.repo), "--transcript", str(huge), "--dry-run")
        self.assertEqual(res_huge.returncode, 1)
        self.assertIn("exceeds maximum size", res_huge.stderr)

        res_since = self._run("--mode", "capture", "--repo", str(self.repo), "--since", "--exec=bad", "--dry-run")
        self.assertEqual(res_since.returncode, 2)
        res_since_eq = self._run("--mode", "capture", "--repo", str(self.repo), "--since=--exec=bad", "--dry-run")
        self.assertEqual(res_since_eq.returncode, 1)

        # Path traversal refusal and PR suggestion fence/ID hardening via direct import.
        sys.path.insert(0, str(DREAMER.parent))
        try:
            import passdown_dream  # type: ignore[import-not-found]

            with self.assertRaises(passdown_dream.DreamerError):
                passdown_dream.safe_repo_rel_path(self.repo, "../escape.rs")
            symlink = self.repo / "link.rs"
            outside = self.root / "outside.rs"
            outside.write_text("secret", encoding="utf-8")
            os.symlink(outside, symlink)
            with self.assertRaises(passdown_dream.DreamerError):
                passdown_dream.safe_repo_rel_path(self.repo, "link.rs")

            md = passdown_dream.render_pr_suggestions(
                [
                    {
                        "proposal_kind": "refresh_note",
                        "provenance": {"why_non_obvious": "Fence check."},
                        "note": {"id": "why-fence", "target_note_id": "why-fence", "body": "a\n```\nb"},
                    },
                    {
                        "proposal_kind": "refresh_note",
                        "provenance": {"why_non_obvious": "Traversal."},
                        "note": {"id": "../bad", "target_note_id": "../bad", "body": "nope"},
                    },
                ],
                {"why-fence": "team", "../bad": "team"},
            )
            self.assertIn("````suggestion", md)
            self.assertNotIn("../bad", md)
        finally:
            sys.path.remove(str(DREAMER.parent))


if __name__ == "__main__":
    unittest.main()
