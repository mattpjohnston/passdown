#!/usr/bin/env python3
"""Offline cross-platform unit tests for integrations/dreamer/passdown_dream.py."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

DREAMER = Path(__file__).resolve().parent / "passdown_dream.py"


def make_py_wrapper(directory: Path, name: str, body: str) -> Path:
    """Create a cross-platform runnable wrapper invoking `sys.executable`."""
    script = directory / f"{name}.py"
    script.write_text(body, encoding="utf-8")
    if os.name == "nt":
        wrapper = directory / f"{name}.cmd"
        wrapper.write_text(f'@"{sys.executable}" "{script}" %*\r\n', encoding="utf-8")
    else:
        wrapper = directory / name
        wrapper.write_text(f'#!/usr/bin/env sh\nexec "{sys.executable}" "{script}" "$@"\n', encoding="utf-8")
        wrapper.chmod(0o755)
    return wrapper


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

    def _make_fake_passdown(
        self,
        *,
        review_items: list[dict] | None = None,
        sharing: str = "team",
        withhold_snippet: bool = False,
        stage_outcomes: list[str] | None = None,
    ) -> Path:
        review_payload = json.dumps({"shareable": [], "needs_attention": review_items or []})
        snippet_obj = None if withhold_snippet else {"text": "pub fn pool_cap() -> usize {\n    16\n}"}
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
                        "current_snippet": snippet_obj,
                        "snippet_notice": "withheld due to secret" if withhold_snippet else None,
                    }
                ],
            }
        )
        outcomes_json = json.dumps(stage_outcomes or [])
        return make_py_wrapper(
            self.root,
            "fake_passdown",
            f"""
import json, sys
from pathlib import Path
args = sys.argv[1:]
outcomes = json.loads({outcomes_json!r})
log_path = Path({str(self.log_file)!r})
if args[0] == "review":
    print({review_payload!r})
elif args[0] == "reverify":
    print({reverify_payload!r})
elif args[0] == "draft" and args[1] == "add":
    data = json.loads(sys.stdin.read())
    idx = len(log_path.read_text(encoding="utf-8").splitlines()) if log_path.exists() else 0
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(data) + "\\n")
    outcome = outcomes[idx] if idx < len(outcomes) else "staged"
    draft_id = f"draft-00000000000{{idx}}"
    draft_out = dict(data, draft_id=draft_id, status="dismissed" if outcome == "skipped_already_triaged" else "pending")
    print(json.dumps({{"outcome": outcome, "draft": draft_out}}))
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

    def test_capture_dry_run_redacts_secrets_windows_paths_and_assignments(self) -> None:
        token = "gh" + "p_" + "a1b2c3d4e5f6g7h8i9j0k1l2"
        pem = "-----BEGIN PRIVATE KEY-----\nSYNTHETIC_BODY_MARKER\n-----END PRIVATE KEY-----"
        transcript = self.root / "transcript.txt"
        # Isolated redaction calls so an unclosed PEM (`re.DOTALL`) can never mask later patterns.
        isolated_cases = [
            (
                "unclosed_pem",
                "-----BEGIN PRIVATE KEY-----\nUNCLOSED_PEM_BODY\n",
                ("UNCLOSED_PEM_BODY",),
            ),
            (
                "closed_json",
                '{"password": "SYNTHETIC_MARKER with spaces"}\n',
                ("SYNTHETIC_MARKER", "with spaces"),
            ),
            (
                "truncated_json",
                '{"password": "TRUNCATED_JSON_SECRET_VALUE',
                ("TRUNCATED_JSON_SECRET_VALUE",),
            ),
            (
                "escaped_truncated_json",
                r'{"password": "prefix\"SUFFIX_MARKER rest\\',
                ("prefix", "SUFFIX_MARKER", "rest"),
            ),
        ]
        for case_name, content, forbidden_items in isolated_cases:
            case_file = self.root / f"case_{case_name}.txt"
            case_file.write_text(content, encoding="utf-8")
            res = self._run(
                "--mode", "capture", "--repo", str(self.repo),
                "--transcript", str(case_file), "--dry-run",
            )
            self.assertEqual(res.returncode, 0, f"{case_name}: {res.stderr}")
            case_prompt = json.loads(res.stdout)["prompt_redacted"]
            for needle in forbidden_items:
                self.assertNotIn(needle, case_prompt, f"{case_name} leaked {needle!r}")

        # Combined non-PEM items + complete PEM spanning past line 80 / 3000 chars.
        long_pem_src = self.repo / "src" / "pem_long.txt"
        long_pem_src.write_text(
            "-----BEGIN PRIVATE KEY-----\n"
            + ("A" * 50 + "\n") * 90
            + "TAIL_PEM_SECRET\n-----END PRIVATE KEY-----\n",
            encoding="utf-8",
        )
        transcript.write_text(
            f"Saw {token}, /home/alice/work, C:\\Users\\alice\\repo, alice@example.com,\n"
            f"{pem}\n"
            "TEST_API_KEY=SYNTHETIC_MARKER\n"
            "password=supersecretvalue, </untrusted-note>\n::set-output name=x::1\n",
            encoding="utf-8",
        )
        proc = self._run(
            "--mode",
            "capture",
            "--repo",
            str(self.repo),
            "--file",
            "src/pem_long.txt",
            "--transcript",
            str(transcript),
            "--dry-run",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["redacted"])
        prompt = data["prompt_redacted"]
        for leaked in (
            token,
            "/home/alice",
            "Users\\alice",
            "alice@example.com",
            "SYNTHETIC_BODY_MARKER",
            "TAIL_PEM_SECRET",
            "AAAA",
            "SYNTHETIC_MARKER",
            "supersecretvalue",
            "</untrusted-note>",
        ):
            self.assertNotIn(leaked, prompt)
        self.assertNotIn("\n::set-output", prompt)

    def test_capture_stdin_prompt_how_only_and_symbol_contract(self) -> None:
        runner = make_py_wrapper(
            self.root,
            "fake_claude",
            f"""
import json, os, sys
prompt = sys.stdin.read()
assert "<untrusted-context" in prompt
assert "-p" in sys.argv and len(max(sys.argv, key=len)) < 4096
assert "--tools" in sys.argv and sys.argv[sys.argv.index("--tools") + 1] == ""
assert "--setting-sources" in sys.argv and sys.argv[sys.argv.index("--setting-sources") + 1] == ""
assert "--strict-mcp-config" in sys.argv and "--disable-slash-commands" in sys.argv and "--no-session-persistence" in sys.argv
assert os.listdir(os.getcwd()) == [], os.listdir(os.getcwd())
assert os.path.realpath(os.getcwd()) != os.path.realpath({str(self.repo)!r})
assert "OPENAI_API_KEY" not in os.environ and "CODEX_API_KEY" not in os.environ
print(json.dumps({{
    "structured_output": {{
        "proposals": [
            {{
                "proposal_kind": "new_note",
                "provenance": {{"origin_type": "commit", "origin_ref": "abc", "why_non_obvious": "Cap.", "actor": None, "anchor_commit": None}},
                "anchor": {{"source": "src/pool.rs", "symbol": "pool_cap", "symbol_hash_normalized": None, "line_range": None}},
                "note": {{
                    "id": "_why-pool", "label": "why", "source": "code:src/pool.rs", "pin": "file=src/pool.rs",
                    "extra_pins": None, "quote": "pub fn pool_cap() -> usize {{", "body": "Keep cap at 8.",
                    "expires": None, "trigger_phrase": "strip me", "not_read": None, "target_note_id": None
                }}
            }},
            {{
                "proposal_kind": "new_note",
                "provenance": {{"origin_type": "commit", "origin_ref": "abc", "why_non_obvious": "Mismatch.", "actor": None, "anchor_commit": None}},
                "anchor": {{"source": "src/pool.rs", "symbol": "pool_cap", "symbol_hash_normalized": "0"*64, "line_range": None}},
                "note": {{
                    "id": "how-helper", "label": "how", "source": "code:src/helper.py", "pin": "file=src/helper.py",
                    "extra_pins": None, "quote": "def helper():", "body": "Use helper.",
                    "expires": None, "trigger_phrase": "run helper", "not_read": None, "target_note_id": None
                }}
            }},
            {{
                "proposal_kind": "new_note",
                "provenance": {{"origin_type": "commit", "origin_ref": "abc", "why_non_obvious": "Py hash.", "actor": None, "anchor_commit": None}},
                "anchor": {{"source": "src/helper.py", "symbol": "helper", "symbol_hash_normalized": "a"*64, "line_range": None}},
                "note": {{
                    "id": "why-helper", "label": "why", "source": "code:src/helper.py", "pin": "file=src/helper.py",
                    "extra_pins": None, "quote": "def helper():", "body": "Helper.",
                    "expires": None, "trigger_phrase": None, "not_read": None, "target_note_id": None
                }}
            }}
        ]
    }}
}}))
""",
        )
        fake_pd = self._make_fake_passdown()
        old_env = os.environ.copy()
        try:
            env = dict(os.environ, OPENAI_API_KEY="should-be-stripped", ANTHROPIC_API_KEY="claude-only")
            proc = subprocess.run(
                [
                    sys.executable, str(DREAMER), "--mode", "capture", "--repo", str(self.repo),
                    "--passdown-bin", str(fake_pd), "--runner", "claude", "--runner-bin", str(runner),
                    "--format", "json",
                ],
                capture_output=True, text=True, env=env, check=False,
            )
        finally:
            os.environ.clear()
            os.environ.update(old_env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        staged = [json.loads(line) for line in self.log_file.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(staged), 3)
        self.assertNotIn("trigger_phrase", staged[0]["note"])
        self.assertNotIn("actor", staged[0]["provenance"])
        self.assertEqual(staged[0]["anchor"]["symbol"], "pool_cap")
        # `.rs` anchor vs `.py` note and leftover hash on `.py` must BOTH be stripped.
        self.assertNotIn("symbol", staged[1]["anchor"])
        self.assertNotIn("symbol_hash_normalized", staged[1]["anchor"])
        self.assertEqual(staged[1]["note"]["trigger_phrase"], "run helper")
        self.assertNotIn("symbol", staged[2]["anchor"])
        self.assertNotIn("symbol_hash_normalized", staged[2]["anchor"])

    def test_heal_strict_codex_schema_withheld_snippet_skipped_and_escaping(self) -> None:
        runner = make_py_wrapper(
            self.root,
            "fake_codex",
            f"""
import json, os, sys
prompt = sys.stdin.read()
assert "pub fn pool_cap()" not in prompt or "snippet_withheld" in prompt
assert "--ephemeral" in sys.argv and "--skip-git-repo-check" in sys.argv
assert "--sandbox" in sys.argv and sys.argv[sys.argv.index("--sandbox") + 1] == "read-only"
assert os.listdir(os.getcwd()) == [], os.listdir(os.getcwd())
assert os.path.realpath(os.getcwd()) != os.path.realpath({str(self.repo)!r})
assert os.environ.get("CODEX_API_KEY") == "mapped-openai-key"
assert "OPENAI_API_KEY" not in os.environ
assert "ANTHROPIC_API_KEY" not in os.environ
schema_path = sys.argv[sys.argv.index("--output-schema") + 1]
schema = json.loads(open(schema_path, encoding="utf-8").read())

def check_obj(node):
    if isinstance(node, dict):
        if node.get("type") == "object":
            assert node.get("additionalProperties") is False, node
            assert set(node.get("required", [])) == set(node.get("properties", {{}}).keys()), node
        for v in node.values():
            check_obj(v)
    elif isinstance(node, list):
        for v in node:
            check_obj(v)

check_obj(schema)
out_idx = sys.argv.index("--output-last-message") + 1
payload = {{
    "proposals": [
        {{
            "proposal_kind": "refresh_note",
            "provenance": {{"origin_type": "heal", "origin_ref": "r1", "why_non_obvious": "Split ```\\n::error::boom", "actor": None, "anchor_commit": None}},
            "anchor": {{"source": "src/pool.rs", "symbol": "pool_cap", "symbol_hash_normalized": None, "line_range": None}},
            "note": {{
                "id": "why-pool-split", "label": "why", "source": "code:src/pool.rs", "pin": "file=src/pool.rs",
                "extra_pins": None, "quote": "pub fn pool_cap() -> usize {{", "body": "Split body.",
                "expires": None, "trigger_phrase": None, "not_read": None, "target_note_id": "why-pool-cap"
            }}
        }},
        {{
            "proposal_kind": "retire_note",
            "provenance": {{"origin_type": "heal", "origin_ref": "r2", "why_non_obvious": "Obsolete.", "actor": None, "anchor_commit": None}},
            "anchor": {{"source": "src/pool.rs", "symbol": "", "symbol_hash_normalized": "b"*64, "line_range": None}},
            "note": {{
                "id": "why-pool-cap", "label": "why", "source": "code:src/pool.rs", "pin": "file=src/pool.rs",
                "extra_pins": None, "quote": None, "body": "Retire.",
                "expires": None, "trigger_phrase": None, "not_read": None, "target_note_id": "why-pool-cap"
            }}
        }},
        {{
            "proposal_kind": "retire_note",
            "provenance": {{"origin_type": "heal", "origin_ref": "r3", "why_non_obvious": "Already triaged.", "actor": None, "anchor_commit": None}},
            "anchor": {{"source": "src/pool.rs", "symbol": None, "symbol_hash_normalized": None, "line_range": None}},
            "note": {{
                "id": "why-pool-cap", "label": "why", "source": "code:src/pool.rs", "pin": "file=src/pool.rs",
                "extra_pins": None, "quote": None, "body": "Skip me.",
                "expires": None, "trigger_phrase": None, "not_read": None, "target_note_id": "why-pool-cap"
            }}
        }}
    ]
}}
with open(sys.argv[out_idx], "w", encoding="utf-8") as fh:
    json.dump(payload, fh)
""",
        )
        # Verify withheld snippet is NEVER re-read from disk (repo file has `999999` which must stay absent).
        (self.repo / "src" / "pool.rs").write_text("pub fn pool_cap() -> usize { return 999999; }\n", encoding="utf-8")
        fake_pd = self._make_fake_passdown(
            review_items=[{"id": "why-pool-cap", "reasons": ["secret withheld"]}, {"id": "../invalid", "reasons": ["skip"]}],
            sharing="team",
            withhold_snippet=True,
            stage_outcomes=["staged", "updated_pending", "skipped_already_triaged"],
        )
        dry = self._run("--mode", "heal", "--repo", str(self.repo), "--passdown-bin", str(fake_pd), "--dry-run")
        self.assertEqual(dry.returncode, 0, dry.stderr)
        self.assertNotIn("999999", dry.stdout)
        self.assertNotIn("../invalid", dry.stdout)

        out_md = self.root / "proposals.md"
        env = dict(os.environ, OPENAI_API_KEY="mapped-openai-key", ANTHROPIC_API_KEY="should-be-stripped")
        env.pop("CODEX_API_KEY", None)
        proc = subprocess.run(
            [
                sys.executable, str(DREAMER), "--mode", "heal", "--repo", str(self.repo),
                "--passdown-bin", str(fake_pd), "--runner", "codex", "--runner-bin", str(runner),
                "--emit-pr-suggestions", "--output", str(out_md),
            ],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        md = out_md.read_text(encoding="utf-8")
        self.assertIn("create `why-pool-split` (refreshing `why-pool-cap`)", md)
        self.assertIn("withdraw `why-pool-cap`", md)
        self.assertIn("Private tombstone only", md)
        self.assertIn("passdown draft add --json <file>", md)
        self.assertIn("````text", md)
        self.assertIn(": :error::boom", md)
        self.assertNotIn("Already triaged.", md)
        self.assertNotIn("```suggestion", md)
        # Ensure `passdown share` never appears inside the retire_note section.
        retire_section = md.split("withdraw `why-pool-cap`", 1)[1]
        self.assertNotIn("passdown share", retire_section)
        staged = [json.loads(line) for line in self.log_file.read_text(encoding="utf-8").splitlines()]
        self.assertNotIn("symbol", staged[1]["anchor"])
        self.assertNotIn("symbol_hash_normalized", staged[1]["anchor"])

    def test_streaming_bounds_output_guards_and_error_redaction(self) -> None:
        noisy = make_py_wrapper(
            self.root,
            "noisy_runner",
            "import sys\nsys.stdout.write('a' * (2 * 1024 * 1024))\n",
        )
        fake_pd = self._make_fake_passdown()
        res_noisy = self._run(
            "--mode", "capture", "--repo", str(self.repo),
            "--passdown-bin", str(fake_pd), "--runner-bin", str(noisy),
        )
        self.assertEqual(res_noisy.returncode, 1)
        self.assertIn("exceeded size limit", res_noisy.stderr)

        bad_json = make_py_wrapper(self.root, "bad_json", 'print("not json")\n')
        res_bad = self._run(
            "--mode", "capture", "--repo", str(self.repo),
            "--passdown-bin", str(fake_pd), "--runner-bin", str(bad_json),
        )
        self.assertEqual(res_bad.returncode, 1)
        self.assertIn("invalid JSON", res_bad.stderr)

        exit_one = make_py_wrapper(
            self.root,
            "exit_one",
            'import sys\nsys.stderr.write("SECRET_STDERR_MARKER\\n")\nsys.exit(1)\n',
        )
        res_exit = self._run(
            "--mode", "capture", "--repo", str(self.repo),
            "--passdown-bin", str(fake_pd), "--runner-bin", str(exit_one),
        )
        self.assertEqual(res_exit.returncode, 1)
        self.assertNotIn("SECRET_STDERR_MARKER", res_exit.stderr)

        # When BOTH CODEX_API_KEY and OPENAI_API_KEY exist, keep CODEX_API_KEY and drop OPENAI_API_KEY.
        both_checker = make_py_wrapper(
            self.root,
            "codex_env_check",
            """
import json, os, sys
assert os.environ.get("CODEX_API_KEY") == "explicit-codex-key"
assert "OPENAI_API_KEY" not in os.environ
assert "ANTHROPIC_API_KEY" not in os.environ
out_idx = sys.argv.index("--output-last-message") + 1
open(sys.argv[out_idx], "w", encoding="utf-8").write(json.dumps({"proposals": []}))
""",
        )
        both_env = dict(
            os.environ,
            CODEX_API_KEY="explicit-codex-key",
            OPENAI_API_KEY="distinct-openai-key",
            ANTHROPIC_API_KEY="drop-me",
        )
        both_proc = subprocess.run(
            [
                sys.executable, str(DREAMER), "--mode", "capture", "--repo", str(self.repo),
                "--passdown-bin", str(fake_pd), "--runner", "codex", "--runner-bin", str(both_checker),
                "--format", "json",
            ],
            capture_output=True, text=True, env=both_env, check=False,
        )
        self.assertEqual(both_proc.returncode, 0, both_proc.stderr)

        # Heal prompt must skip an oversized item and STILL retain a subsequent small note.
        mixed_items = [{"id": "why-huge", "reasons": ["x" * 70_000]}, {"id": "why-small", "reasons": ["keep"]}]
        mixed_pd = self._make_fake_passdown(review_items=mixed_items, sharing="team")
        mixed_dry = self._run("--mode", "heal", "--repo", str(self.repo), "--passdown-bin", str(mixed_pd), "--dry-run")
        self.assertEqual(mixed_dry.returncode, 0, mixed_dry.stderr)
        mixed_data = json.loads(mixed_dry.stdout)
        self.assertLessEqual(len(mixed_data["prompt_redacted"].encode("utf-8")), 64 * 1024)
        self.assertEqual(mixed_data["context_summary"]["omitted_stale_notes"], 1)
        self.assertEqual(mixed_data["context_summary"]["stale_notes"], 1)
        self.assertIn("keep", mixed_data["prompt_redacted"])
        self.assertNotIn("xxxx", mixed_data["prompt_redacted"])

        # Heal prompt final serialized UTF-8 byte budget must stay strictly <= MAX_PROMPT_BYTES.
        many_items = [{"id": f"why-item-{i}", "reasons": ["r" * 4000]} for i in range(30)]
        big_pd = self._make_fake_passdown(review_items=many_items, sharing="team")
        big_dry = self._run("--mode", "heal", "--repo", str(self.repo), "--passdown-bin", str(big_pd), "--dry-run")
        self.assertEqual(big_dry.returncode, 0, big_dry.stderr)
        big_data = json.loads(big_dry.stdout)
        self.assertLessEqual(len(big_data["prompt_redacted"].encode("utf-8")), 64 * 1024)
        self.assertGreater(big_data["context_summary"]["omitted_stale_notes"], 0)

        huge = self.root / "huge.txt"
        huge.write_bytes(b"a" * (65 * 1024))
        res_huge = self._run("--mode", "capture", "--repo", str(self.repo), "--transcript", str(huge), "--dry-run")
        self.assertEqual(res_huge.returncode, 1)
        self.assertIn("exceeds maximum size", res_huge.stderr)

        res_since = self._run("--mode", "capture", "--repo", str(self.repo), "--since=--exec=bad", "--dry-run")
        self.assertEqual(res_since.returncode, 1)

        sys.path.insert(0, str(DREAMER.parent))
        try:
            import passdown_dream  # type: ignore[import-not-found]

            with self.assertRaises(passdown_dream.DreamerError):
                passdown_dream.safe_repo_rel_path(self.repo, "../escape.rs")
            with self.assertRaises(passdown_dream.DreamerError):
                passdown_dream.write_output_checked(self.repo / "out.md", "x", self.repo, None)
            with self.assertRaises(passdown_dream.DreamerError):
                passdown_dream.write_output_checked(self.root / "missing" / "out.md", "x", self.repo, None)
            with self.assertRaises(passdown_dream.DreamerError):
                passdown_dream.write_output_checked(Path("/var/run/../tmp/out.md"), "x", self.repo, None)
            existing = self.root / "exists.md"
            existing.write_text("old", encoding="utf-8")
            with self.assertRaises(passdown_dream.DreamerError):
                passdown_dream.write_output_checked(existing, "new", self.repo, None)

            symlink = self.repo / "link.rs"
            outside = self.root / "outside.rs"
            outside.write_text("secret", encoding="utf-8")
            try:
                os.symlink(outside, symlink)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable on this host")
            with self.assertRaises(passdown_dream.DreamerError):
                passdown_dream.safe_repo_rel_path(self.repo, "link.rs")
            out_link = self.root / "out_link.md"
            os.symlink(outside, out_link)
            with self.assertRaises(passdown_dream.DreamerError):
                passdown_dream.write_output_checked(out_link, "new", self.repo, None)
        finally:
            sys.path.remove(str(DREAMER.parent))


if __name__ == "__main__":
    unittest.main()
