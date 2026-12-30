#!/usr/bin/env python3
"""Unit and CLI tests for check_pr_blast_radius.py."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "check_pr_blast_radius.py"
sys.path.insert(0, str(HERE))

import check_pr_blast_radius as checker  # noqa: E402


def _isolated_git_env() -> dict[str, str]:
    env = dict(os.environ)
    for var in (
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    ):
        env.pop(var, None)
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    return env


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            *args,
        ],
        env=_isolated_git_env(),
        capture_output=True,
        text=True,
        check=True,
    )


def _init_temp_repo(root: Path, initial_files: dict[str, str]) -> str:
    _git(root, "init", "-b", "main")
    for rel, content in initial_files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-m", "initial")
    return _git(root, "rev-parse", "HEAD").stdout.strip()


def _commit_change(root: Path, branch: str, files: dict[str, str]) -> str:
    _git(root, "checkout", "-b", branch)
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-m", f"change {branch}")
    return _git(root, "rev-parse", "HEAD").stdout.strip()


class SensitivePathMatchingTests(unittest.TestCase):
    def test_matches_every_sensitive_boundary(self) -> None:
        sensitive_paths = [
            "src/secrets.rs",
            "src/share.rs",
            "src/handover.rs",
            "src/hooks.rs",
            "src/hook_input.rs",
            "src/guards.rs",
            "src/mcp.rs",
            "src/sanitize.rs",
            "src/truth_check.rs",
            "src/store.rs",
            "src/open_hub.rs",
            "src/note.rs",
            "src/project.rs",
            "src/cli/mod.rs",
            "src/cli/team.rs",
            "src/cli/hooks_cmd.rs",
            "scripts/check",
            "scripts/check-arch",
            "scripts/check_no_network.sh",
            "scripts/check_pr_blast_radius.py",
            "scripts/no-network-clippy/clippy.toml",
            "scripts/no-network-clippy/nested/extra.toml",
            "packaging/install.sh",
            "packaging/install.ps1",
            "packaging/homebrew/render-tap.py",
            ".github/workflows/release.yml",
            ".github/workflows/ci.yml",
            ".github/workflows/blast-radius.yml",
            "deny.toml",
            "nested/crate/deny.toml",
            "./deny.toml",
            "./src/hooks.rs",
            r"src\secrets.rs",
            r"src\cli\mod.rs",
            r"scripts\no-network-clippy\clippy.toml",
            r"packaging\homebrew\render-tap.py",
        ]
        for path in sensitive_paths:
            with self.subTest(path=path):
                self.assertEqual(checker.find_sensitive_paths([path]), (path,))

    def test_ignores_non_sensitive_paths(self) -> None:
        safe_paths = [
            "README.md",
            "Cargo.toml",
            "src/section.rs",
            "src/my_secrets.rs",
            "src/secrets.rs.bak",
            "src/cli/mod.rs.bak",
            "src/my_note.rs",
            "docs/src/secrets.rs",
            "my_deny.toml",
            "nested/my_deny.toml",
            "deny.toml.bak",
            "scripts/check_no_network.sh.bak",
            "scripts/check-arch.bak",
            "scripts/test-check-arch",
            "scripts/check.bak",
            "packaging/homebrew/render-tap.py.bak",
            "packaging/PKGBUILD",
            ".github/workflows/cross-os.yml",
            "src/auth.rs",
            "migrations/001.sql",
        ]
        self.assertEqual(checker.find_sensitive_paths(safe_paths), ())


class EvaluateBlastRadiusTests(unittest.TestCase):
    def test_non_sensitive_change_passes_without_line_or_with_unproven(self) -> None:
        result = checker.evaluate_blast_radius(["README.md"], "Still unproven.")
        self.assertTrue(result.passed)
        self.assertEqual(result.sensitive_files, ())

    def test_sensitive_change_rejects_missing_level_4_or_5(self) -> None:
        for body in [
            "",
            "Blast radius: safe, level 3, unit test.",
            "Blast radius: safe, level 45, unit test.",
            "Blast radius: safe, level 50, unit test.",
            "Blast radius: verified in review.",
            "Blast radius: checked, level 4.",
            "Blast radius: checked, level 4, .",
            "Blast radius: checked, level 4,   ",
            "Blast radius: x, level 4,\n\n## Proof",
        ]:
            with self.subTest(body=body):
                result = checker.evaluate_blast_radius(["deny.toml"], body)
                self.assertFalse(result.passed)
                self.assertEqual(result.sensitive_files, ("deny.toml",))

    def test_sensitive_change_rejects_unproven_even_with_level_4(self) -> None:
        body = (
            "Blast radius: cargo deny passes, level 4, cargo deny check.\n"
            "One edge case remains UNPROVEN."
        )
        result = checker.evaluate_blast_radius(["deny.toml"], body)
        self.assertFalse(result.passed)
        self.assertIn("unproven", result.reason.lower())

    def test_sensitive_change_accepts_level_4_and_level_5(self) -> None:
        for body in [
            "Blast radius: deny.toml allows only used licenses, level 4, cargo deny check.",
            "Blast radius: x, level 4, ./scripts/check.",
            "Blast radius: checked, level 5, verified.",
            "Blast-radius: verified live installer checksum failure path, level 5, manual run.",
        ]:
            with self.subTest(body=body):
                result = checker.evaluate_blast_radius(["deny.toml"], body)
                self.assertTrue(result.passed)
                self.assertEqual(result.sensitive_files, ("deny.toml",))


class CliExitCodeTests(unittest.TestCase):
    def _run_cli(
        self,
        *args: str,
        pr_body: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = _isolated_git_env()
        if pr_body is None:
            env.pop("PR_BODY", None)
        else:
            env["PR_BODY"] = pr_body
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_exit_0_non_sensitive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            base = _init_temp_repo(repo, {"README.md": "hello\n"})
            head = _commit_change(repo, "docs-only", {"README.md": "updated\n"})
            proc = self._run_cli("--repo", str(repo), "--base", base, "--head", head, "--body", "")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("PASS:", proc.stdout)

    def test_cli_exit_0_sensitive_with_body_and_body_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            base = _init_temp_repo(repo, {"deny.toml": "a = 1\n"})
            head = _commit_change(repo, "deny-change", {"deny.toml": "a = 2\n"})
            body = "Blast radius: license set checked, level 4, cargo deny check."

            via_flag = self._run_cli("--repo", str(repo), "--base", base, "--head", head, "--body", body)
            self.assertEqual(via_flag.returncode, 0, via_flag.stderr)
            self.assertIn("PASS:", via_flag.stdout)

            body_file = repo / "body.md"
            body_file.write_text(body, encoding="utf-8")
            via_file = self._run_cli(
                "--repo",
                str(repo),
                "--base",
                base,
                "--head",
                head,
                "--body-file",
                str(body_file),
            )
            self.assertEqual(via_file.returncode, 0, via_file.stderr)
            self.assertIn("PASS:", via_file.stdout)

    def test_cli_exit_1_sensitive_missing_line_and_unproven(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            base = _init_temp_repo(repo, {"src/guards.rs": "fn a() {}\n"})
            head = _commit_change(repo, "guard-change", {"src/guards.rs": "fn a() { /* changed */ }\n"})

            missing = self._run_cli(
                "--repo",
                str(repo),
                "--base",
                base,
                "--head",
                head,
                "--body",
                "Updated guards.",
            )
            self.assertEqual(missing.returncode, 1)
            self.assertIn("FAIL:", missing.stderr)
            self.assertIn("src/guards.rs", missing.stderr)

            unproven = self._run_cli(
                "--repo",
                str(repo),
                "--base",
                base,
                "--head",
                head,
                "--body",
                "Blast radius: checked, level 4, cargo test.\nStill unproven on Windows.",
            )
            self.assertEqual(unproven.returncode, 1)
            self.assertIn("unproven", unproven.stderr.lower())

    def test_cli_pr_body_env_var(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            base = _init_temp_repo(repo, {"src/store.rs": "fn load() {}\n"})
            head = _commit_change(repo, "store-change", {"src/store.rs": "fn load() { /* edit */ }\n"})

            missing = self._run_cli("--repo", str(repo), "--base", base, "--head", head, pr_body="")
            self.assertEqual(missing.returncode, 1)
            self.assertIn("src/store.rs", missing.stderr)

            passed = self._run_cli(
                "--repo",
                str(repo),
                "--base",
                base,
                "--head",
                head,
                pr_body="Blast radius: symlink check preserved, level 4, cargo test.",
            )
            self.assertEqual(passed.returncode, 0, passed.stderr)
            self.assertIn("PASS:", passed.stdout)

    def test_cli_detects_deleted_and_renamed_sensitive_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            base = _init_temp_repo(repo, {"src/guards.rs": "fn check() {}\n"})

            _git(repo, "checkout", "-b", "delete-guard")
            _git(repo, "rm", "src/guards.rs")
            _git(repo, "commit", "-m", "delete guard")
            delete_head = _git(repo, "rev-parse", "HEAD").stdout.strip()
            deleted = self._run_cli("--repo", str(repo), "--base", base, "--head", delete_head, pr_body="")
            self.assertEqual(deleted.returncode, 1)
            self.assertIn("src/guards.rs", deleted.stderr)

            _git(repo, "checkout", "main")
            _git(repo, "checkout", "-b", "rename-guard")
            _git(repo, "mv", "src/guards.rs", "src/moved.rs")
            _git(repo, "commit", "-m", "rename guard")
            rename_head = _git(repo, "rev-parse", "HEAD").stdout.strip()
            renamed = self._run_cli("--repo", str(repo), "--base", base, "--head", rename_head, pr_body="")
            self.assertEqual(renamed.returncode, 1)
            self.assertIn("src/guards.rs", renamed.stderr)

    def test_cli_exit_2_on_usage_and_git_errors(self) -> None:
        missing_base = self._run_cli()
        self.assertEqual(missing_base.returncode, 2)

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_temp_repo(repo, {"README.md": "hello\n"})
            bad_ref = self._run_cli("--repo", str(repo), "--base", "does-not-exist", "--head", "HEAD")
            self.assertEqual(bad_ref.returncode, 2)
            self.assertIn("ERROR:", bad_ref.stderr)


if __name__ == "__main__":
    unittest.main()
