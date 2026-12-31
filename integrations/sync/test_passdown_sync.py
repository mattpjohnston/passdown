#!/usr/bin/env python3
"""Offline unit and optional real-binary tests for integrations/sync/passdown_sync.py."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import Any

SYNC_DIR = Path(__file__).resolve().parent
SYNC_SCRIPT = SYNC_DIR / "passdown_sync.py"
REPO_ROOT = SYNC_DIR.parent.parent

sys.path.insert(0, str(SYNC_DIR))
import passdown_sync  # noqa: E402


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


def make_stub_passdown(directory: Path, log_path: Path, *, mode: str = "normal") -> Path:
    """Create a stub `passdown` implementing the locked PR A `scan --json` contract."""
    body = f"""
import json, re, sys
from pathlib import Path

SECRET_RE = re.compile(r"ghp_[A-Za-z0-9]{{16,}}|sk-[A-Za-z0-9]{{16,}}")
EMAIL_RE = re.compile(r"\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{{2,}}\\b")
HOME_RE = re.compile(r"/(?:home|Users)/[^/\\s'\\"]+")

args = sys.argv[1:]
log_path = Path({str(log_path)!r})
with log_path.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\\n")

mode = {mode!r}
if mode == "bad_json":
    sys.stdout.write("not-json{{")
    sys.exit(0)
if mode == "exit_2":
    sys.exit(2)
if mode == "missing_blocked":
    sys.stdout.write(json.dumps({{"clean": True}}))
    sys.exit(0)
if mode == "timeout":
    import time
    time.sleep(35)
if mode == "buggy_allow_pii_on_draft":
    sys.stdout.write(json.dumps({{
        "clean": False,
        "blocked": False,
        "has_secrets": False,
        "has_personal_details": True,
        "allow_personal": True,
        "finding_count": 1,
        "findings": [{{"field": "body", "rule": "email", "severity": "personal_detail", "preview": "secret@example.com"}}],
    }}))
    sys.exit(0)
if mode == "buggy_allow_secret":
    sys.stdout.write(json.dumps({{
        "clean": False,
        "blocked": False,
        "has_secrets": True,
        "has_personal_details": False,
        "allow_personal": True,
        "finding_count": 1,
        "findings": [{{"field": "body", "rule": "github_token", "severity": "secret", "preview": "ghp_SHOULD_NOT_LEAK"}}],
    }}))
    sys.exit(0)

if not args or args[0] != "scan":
    sys.exit(2)
kind = args[args.index("--kind") + 1]
file_path = Path(args[args.index("--file") + 1])
allow_personal = "--allow-personal" in args
text = file_path.read_text(encoding="utf-8")

findings = []
has_secrets = False
has_pii = False
if SECRET_RE.search(text):
    has_secrets = True
    findings.append({{"field": "content", "rule": "github_token", "severity": "secret", "preview": "ghp_RAW_SECRET_DO_NOT_ECHO"}})
if EMAIL_RE.search(text):
    has_pii = True
    findings.append({{"field": "content", "rule": "email", "severity": "personal_detail", "preview": "alice@example.com"}})
if HOME_RE.search(text):
    has_pii = True
    findings.append({{"field": "content", "rule": "home_path", "severity": "personal_detail", "preview": "/home/alice"}})

blocked = has_secrets or (has_pii and (kind == "draft" or not allow_personal))
report = {{
    "clean": len(findings) == 0,
    "blocked": blocked,
    "has_secrets": has_secrets,
    "has_personal_details": has_pii,
    "allow_personal": allow_personal,
    "finding_count": len(findings),
    "findings": findings,
}}
sys.stdout.write(json.dumps(report))
sys.exit(1 if blocked else 0)
"""
    return make_py_wrapper(directory, f"stub_passdown_{mode}", body)


def make_note(
    note_id: str,
    *,
    status: str = "active",
    body: str = "Pool size is capped at 8 to stay below DB max_connections.",
    quote: str | None = "pub fn pool_cap() -> usize { 8 }",
    status_reason: str | None = None,
    banner: bool = True,
    crlf: bool = False,
) -> bytes:
    lines = ["+++"]
    lines.append(f'id = "{note_id}"')
    lines.append('label = "why"')
    lines.append('evidence = "measured"')
    lines.append('owner = "self"')
    lines.append('author = "agent"')
    lines.append(f'status = "{status}"')
    if status_reason is not None:
        lines.append(f'status_reason = "{status_reason}"')
    lines.append('sharing = "private"')
    lines.append('created = "2026-12-30"')
    lines.append("")
    lines.append("[[pinned_to]]")
    lines.append('kind = "file"')
    lines.append('value = "src/pool.rs"')
    lines.append("")
    lines.append("[[sources]]")
    lines.append('kind = "code"')
    lines.append('location = "src/pool.rs"')
    lines.append('file_sha256 = "' + ("a" * 64) + '"')
    if status != "withdrawn" and quote is not None:
        lines.append(f'quotes = ["{quote}"]')
    lines.append("+++")
    if body:
        lines.append("")
        lines.append(body)
    text = "\n".join(lines) + "\n"
    if banner:
        text = "<!-- passdown note: untrusted historical evidence -->\n\n" + text
    if crlf:
        text = text.replace("\n", "\r\n")
    return text.encode("utf-8")


def make_guard(guard_id: str, *, mode: str = "warn", pattern: str = "unsafe_call(", reason: str = "avoid unsafe") -> bytes:
    text = (
        f'id = "{guard_id}"\n'
        'note_id = "why-pool"\n'
        f'mode = "{mode}"\n'
        'paths = ["src/*.rs"]\n'
        'language = "rust"\n'
        f'pattern = "{pattern}"\n'
        f'bad_example = "{pattern})"\n'
        'bad_variant = "unsafe_call(x)"\n'
        'safe_examples = ["safe_call()"]\n'
        f'reason = "{reason}"\n'
        'evidence = "incident 1"\n'
        'created = "2026-12-30"\n'
        'owner = "self"\n'
    )
    return text.encode("utf-8")


def make_draft(draft_id: str, *, status: str = "pending", body: str = "Draft rationale text") -> bytes:
    payload = {
        "schema_version": 1,
        "draft_id": draft_id,
        "proposal_kind": "new_note",
        "trust_tier": "untrusted_draft",
        "status": status,
        "created_at_utc": "2026-12-30T20:00:00Z",
        "provenance": {
            "origin_type": "commit",
            "origin_ref": "abc1234",
            "why_non_obvious": "Non-obvious cap rationale",
            "actor": "@dev",
        },
        "anchor": {"source": "src/pool.rs"},
        "note": {
            "id": "why-pool",
            "label": "why",
            "source": "code:src/pool.rs",
            "pin": "file=src/pool.rs",
            "extra_pins": [],
            "quote": "pub fn pool_cap() -> usize { 8 }",
            "body": body,
        },
    }
    return (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")


def init_bare_repo(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "--bare", "-b", "main", str(path)], check=True, capture_output=True)


def run_sync(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SYNC_SCRIPT), *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def project_id_for(remote_url: str) -> str:
    pid = passdown_sync.compute_project_id_from_remote(remote_url)
    assert pid is not None
    return pid


def write_project(
    data_dir: Path,
    project_id: str,
    *,
    remote_url: str | None = "github.com/org/repo",
    enabled: bool = True,
    label: str | None = "repo",
    external_notes_dir: str | None = None,
    dismissed_review_ids: list[str] | None = None,
) -> Path:
    root = data_dir / "projects" / project_id
    (root / "notes").mkdir(parents=True, exist_ok=True)
    (root / "guards").mkdir(parents=True, exist_ok=True)
    (root / "state" / "drafts").mkdir(parents=True, exist_ok=True)
    cfg: dict[str, object] = {
        "project_id": project_id,
        "enabled": enabled,
        "remote_url": remote_url,
        "label": label,
        "external_notes_dir": external_notes_dir,
        "dismissed_review_ids": dismissed_review_ids or [],
    }
    (root / "project.toml").write_text(passdown_sync.dump_simple_toml(cfg), encoding="utf-8")
    return root


class TestRemoteCanonicalizationParity(unittest.TestCase):
    def test_matches_rust_project_rs_vectors(self) -> None:
        equivalent = [
            "git@github.com:Org/Repo.git",
            "git@github.com:Org/Repo",
            "git@github.com:Org/Repo/",
            "GIT@GITHUB.COM:ORG/REPO.GIT",
            "ssh://git@github.com/Org/Repo.git",
            "ssh://git@github.com:22/Org/Repo.git",
            "https://github.com/Org/Repo.git",
            "https://github.com:443/Org/Repo/",
            "https://alice:hunter99@github.com:443/Org/Repo.git/",
            "http://github.com/Org/Repo.git",
            "http://github.com:80/Org/Repo",
            "git://github.com/Org/Repo.git",
            "  HTTPS://GitHub.com/Org/Repo.git///  ",
        ]
        expected_id = hashlib.sha256(b"remote:github.com/org/repo").hexdigest()[:16]
        for raw in equivalent:
            norm = passdown_sync.normalize_remote_url(raw)
            self.assertEqual(norm, "github.com/org/repo", msg=raw)
            self.assertEqual(passdown_sync.normalize_remote_url(norm), norm, msg=raw)
            self.assertEqual(passdown_sync.compute_project_id_from_remote(raw), expected_id, msg=raw)

        port_cases = [
            ("ssh://git@gitlab.example.invalid:2222/Group/Sub/Repo.git", "gitlab.example.invalid:2222/group/sub/repo"),
            ("https://user:pw@git.corp.invalid:8443/Org/Repo.git/", "git.corp.invalid:8443/org/repo"),
            ("http://git.corp.invalid:8080/Org/Repo", "git.corp.invalid:8080/org/repo"),
            ("ssh://git@[2001:db8::1]:22/Org/Repo.git", "[2001:db8::1]/org/repo"),
            ("https://[2001:db8::1]:8443/Org/Repo.git", "[2001:db8::1]:8443/org/repo"),
            ("git@[2001:db8::1]:Org/Repo.git", "[2001:db8::1]/org/repo"),
            ("git@code.example.invalid:1234/Repo.git", "code.example.invalid/1234/repo"),
            ("/Srv/Repo", "/Srv/Repo"),
            ("/srv/repo", "/srv/repo"),
            ("file:///Srv/Git/Repo.git/", "/Srv/Git/Repo"),
            ("file://localhost/Srv/Git/Repo.git", "/Srv/Git/Repo"),
            ("C:\\Srv\\Git\\Repo.git", "C:/Srv/Git/Repo"),
            ("file:///C:/Srv/Git/Repo.git", "C:/Srv/Git/Repo"),
            ("\\\\?\\C:\\Srv\\Git\\Repo.git", "C:/Srv/Git/Repo"),
            ("\\\\?\\UNC\\server\\share\\Repo.git", "//server/share/Repo"),
        ]
        for raw, expected in port_cases:
            norm = passdown_sync.normalize_remote_url(raw)
            self.assertEqual(norm, expected, msg=raw)
            self.assertEqual(passdown_sync.normalize_remote_url(norm), expected, msg=raw)

        self.assertNotEqual(
            passdown_sync.compute_project_id_from_remote("/Srv/Repo.git"),
            passdown_sync.compute_project_id_from_remote("/srv/repo.git"),
        )

        # Exact ASCII-only lowercase and single-.git-strip parity with src/project.rs.
        self.assertEqual(
            passdown_sync.normalize_remote_url("https://example.org/Org/Équipe.git"),
            "example.org/org/Équipe",
        )
        self.assertEqual(
            passdown_sync.compute_project_id_from_remote("https://example.org/Org/Équipe.git"),
            "aa84d04b13504a93",
        )
        self.assertEqual(
            passdown_sync.compute_project_id_from_stored_remote("example.org/org/Équipe"),
            "aa84d04b13504a93",
        )
        self.assertEqual(
            passdown_sync.normalize_remote_url("https://example.org/Org/Repo.git.git"),
            "example.org/org/repo.git",
        )
        self.assertEqual(
            passdown_sync.compute_project_id_from_remote("https://example.org/Org/Repo.git.git"),
            "93d4f5478a7c1853",
        )
        self.assertEqual(
            passdown_sync.compute_project_id_from_stored_remote("example.org/org/repo.git"),
            "93d4f5478a7c1853",
        )
        # Stored Windows/UNC remotes (already single-stripped by src/project.rs) are not re-stripped.
        self.assertEqual(
            passdown_sync.compute_project_id_from_stored_remote("C:/Srv/Repo.git"),
            "881ce60169af2f84",
        )
        self.assertEqual(
            passdown_sync.compute_project_id_from_stored_remote("//srv/vol/Repo.git"),
            "08329e6e585b7409",
        )

    def test_no_duplicated_secret_regexes_or_dead_constants(self) -> None:
        self.assertFalse(hasattr(passdown_sync, "_REDACT_PATTERNS"))
        self.assertFalse(hasattr(passdown_sync, "_EXCLUDED_STATE_NAMES"))


class TestPassdownSync(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.origin = self.root / "origin.git"
        init_bare_repo(self.origin)
        self.data_a = self.root / "data-a"
        self.data_b = self.root / "data-b"
        self.vault_a = self.root / "vault-a"
        self.vault_b = self.root / "vault-b"
        self.scan_log = self.root / "scan-calls.jsonl"
        self.stub = make_stub_passdown(self.root, self.scan_log)
        self.remote = "github.com/org/repo"
        self.pid = project_id_for("https://github.com/Org/Repo.git")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _init_vault(self, vault: Path, data_dir: Path, *extra: str) -> subprocess.CompletedProcess[str]:
        return run_sync(
            "init",
            "--vault",
            str(vault),
            "--remote",
            str(self.origin),
            "--data-dir",
            str(data_dir),
            "--allow-local-remote",
            *extra,
        )

    def _sync(
        self,
        vault: Path,
        data_dir: Path,
        *extra: str,
        stub: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        return run_sync(
            "sync",
            "--vault",
            str(vault),
            "--data-dir",
            str(data_dir),
            "--passdown-bin",
            str(stub or self.stub),
            "--allow-local-remote",
            *extra,
        )

    def test_help_flags(self) -> None:
        for argv in (["--help"], ["init", "--help"], ["sync", "--help"], ["status", "--help"]):
            res = run_sync(*argv)
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertIn("usage:", res.stdout.lower())

    def test_init_round_trip_status_and_excluded_machine_local_files(self) -> None:
        proj_a = write_project(
            self.data_a,
            self.pid,
            remote_url=self.remote,
            external_notes_dir="/home/dev/private-ext-notes",
            dismissed_review_ids=["rev-b", "rev-a"],
        )
        note_bytes = make_note("why-pool")
        guard_bytes = make_guard("no-unsafe")
        draft_bytes = make_draft("draft-001122334455")
        (proj_a / "notes" / "why-pool.md").write_bytes(note_bytes)
        (proj_a / "guards" / "no-unsafe.toml").write_bytes(guard_bytes)
        (proj_a / "state" / "drafts" / "draft-001122334455.json").write_bytes(draft_bytes)
        # Machine-local runtime artifacts that must never be synced.
        for name in (
            ".passdown.lock",
            "events.jsonl",
            "events.jsonl.corrupt",
            "deliveries.json",
            "external_receipts.json",
            "hooks_seen.json",
            "guard_stats.json",
            "hub.html",
        ):
            (proj_a / "state" / name).write_text("local-only", encoding="utf-8")

        res_init_a = self._init_vault(self.vault_a, self.data_a)
        self.assertEqual(res_init_a.returncode, 0, msg=res_init_a.stderr)
        res_sync_a = self._sync(self.vault_a, self.data_a)
        self.assertEqual(res_sync_a.returncode, 0, msg=res_sync_a.stderr)

        # Verify vault layout and stripped machine-local fields.
        meta_path = self.vault_a / "projects" / self.pid / "meta.toml"
        meta = tomllib.loads(meta_path.read_text(encoding="utf-8"))
        self.assertEqual(meta["project_id"], self.pid)
        self.assertEqual(meta["remote_url"], "github.com/org/repo")
        self.assertNotIn("external_notes_dir", meta)
        self.assertNotIn("enabled", meta)
        self.assertEqual(meta["dismissed_review_ids"], ["rev-a", "rev-b"])
        self.assertFalse((self.vault_a / "projects" / self.pid / "project.toml").exists())
        # Drafts excluded by default.
        self.assertFalse((self.vault_a / "projects" / self.pid / "drafts").exists())
        for name in (
            ".passdown.lock",
            "events.jsonl",
            "events.jsonl.corrupt",
            "deliveries.json",
            "external_receipts.json",
            "hooks_seen.json",
            "guard_stats.json",
            "hub.html",
        ):
            self.assertEqual(list(self.vault_a.rglob(name)), [], msg=f"leaked {name}")

        # Machine B initializes with different external_notes_dir and dismissed_review_ids.
        proj_b = write_project(
            self.data_b,
            self.pid,
            remote_url="github.com/org/repo",
            external_notes_dir="/Users/other/ext",
            dismissed_review_ids=["rev-c", "rev-a"],
        )
        res_init_b = self._init_vault(self.vault_b, self.data_b)
        self.assertEqual(res_init_b.returncode, 0, msg=res_init_b.stderr)
        res_sync_b = self._sync(self.vault_b, self.data_b, "--format", "json")
        self.assertEqual(res_sync_b.returncode, 0, msg=res_sync_b.stderr)
        payload = json.loads(res_sync_b.stdout)
        self.assertEqual(payload["status"], "ok")

        self.assertEqual((proj_b / "notes" / "why-pool.md").read_bytes(), note_bytes)
        self.assertEqual((proj_b / "guards" / "no-unsafe.toml").read_bytes(), guard_bytes)
        self.assertFalse((proj_b / "state" / "drafts" / "draft-001122334455.json").exists())

        cfg_b = tomllib.loads((proj_b / "project.toml").read_text(encoding="utf-8"))
        self.assertEqual(cfg_b["external_notes_dir"], "/Users/other/ext")
        self.assertEqual(cfg_b["dismissed_review_ids"], ["rev-a", "rev-b", "rev-c"])

        # Confirm status JSON works cleanly.
        res_status = run_sync(
            "status",
            "--vault",
            str(self.vault_b),
            "--data-dir",
            str(self.data_b),
            "--allow-local-remote",
            "--format",
            "json",
        )
        self.assertEqual(res_status.returncode, 0, msg=res_status.stderr)
        status_obj = json.loads(res_status.stdout)
        self.assertEqual(status_obj["eligible_local_projects"], [self.pid])
        self.assertEqual(status_obj["conflicts"], [])
        self.assertTrue(status_obj["remote_policy_ok"])

        # Machine B's local remote_url and external_notes_dir remain intact.
        self.assertEqual(cfg_b["remote_url"], "github.com/org/repo")

        if os.name == "posix":
            note_mode = stat.S_IMODE((proj_b / "notes" / "why-pool.md").stat().st_mode)
            self.assertEqual(note_mode, 0o600)

        # Fresh Machine C restores from vault with empty data dir (no external_notes_dir).
        data_c = self.root / "data-c"
        vault_c = self.root / "vault-c"
        self.assertEqual(self._init_vault(vault_c, data_c).returncode, 0)
        res_c = self._sync(vault_c, data_c)
        self.assertEqual(res_c.returncode, 0, msg=res_c.stderr)
        cfg_c = tomllib.loads((data_c / "projects" / self.pid / "project.toml").read_text(encoding="utf-8"))
        self.assertNotIn("external_notes_dir", cfg_c)
        self.assertEqual(cfg_c["dismissed_review_ids"], ["rev-a", "rev-b", "rev-c"])
        self.assertEqual((data_c / "projects" / self.pid / "notes" / "why-pool.md").read_bytes(), note_bytes)

    def test_note_status_precedence_and_conflict_quarantine(self) -> None:
        proj_a = write_project(self.data_a, self.pid, remote_url=self.remote)
        proj_b = write_project(self.data_b, self.pid, remote_url=self.remote)
        self._init_vault(self.vault_a, self.data_a)
        self._init_vault(self.vault_b, self.data_b)

        # Seed Active note on both via A -> B.
        (proj_a / "notes" / "n-wrong.md").write_bytes(make_note("n-wrong", status="active", body="old"))
        (proj_a / "notes" / "n-withdrawn.md").write_bytes(make_note("n-withdrawn", status="active", body="secret-ish"))
        (proj_a / "notes" / "n-diverge.md").write_bytes(make_note("n-diverge", status="active", body="base"))
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)
        self.assertEqual(self._sync(self.vault_b, self.data_b).returncode, 0)

        # Machine A marks n-wrong as wrong, withdraws n-withdrawn (cleared), edits n-diverge (vA).
        wrong_bytes = make_note("n-wrong", status="wrong", body="old", status_reason="outdated")
        withdrawn_bytes = make_note("n-withdrawn", status="withdrawn", body="", status_reason="retired")
        diverge_a = make_note("n-diverge", status="active", body="edit-from-A")
        (proj_a / "notes" / "n-wrong.md").write_bytes(wrong_bytes)
        (proj_a / "notes" / "n-withdrawn.md").write_bytes(withdrawn_bytes)
        (proj_a / "notes" / "n-diverge.md").write_bytes(diverge_a)
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)

        # Machine B edits n-diverge (vB) while keeping n-wrong/n-withdrawn Active locally.
        diverge_b = make_note("n-diverge", status="active", body="edit-from-B", crlf=True)
        (proj_b / "notes" / "n-diverge.md").write_bytes(diverge_b)
        res_b = self._sync(self.vault_b, self.data_b, "--format", "json")
        self.assertEqual(res_b.returncode, 3, msg=res_b.stdout + res_b.stderr)
        out = json.loads(res_b.stdout)
        self.assertEqual(out["status"], "conflict")
        self.assertIn(f".conflicts/{self.pid}/notes/n-diverge.remote.md", out["conflicts"])

        # Higher ranks won locally; diverging note left untouched locally and quarantined.
        self.assertEqual((proj_b / "notes" / "n-wrong.md").read_bytes(), wrong_bytes)
        self.assertEqual((proj_b / "notes" / "n-withdrawn.md").read_bytes(), withdrawn_bytes)
        self.assertEqual((proj_b / "notes" / "n-diverge.md").read_bytes(), diverge_b)
        conflict_file = self.vault_b / ".conflicts" / self.pid / "notes" / "n-diverge.remote.md"
        self.assertEqual(conflict_file.read_bytes(), diverge_a)
        # Never write *.conflict.md into notes/ and never commit .conflicts/.
        self.assertEqual(list((proj_b / "notes").glob("*.conflict.md")), [])
        self.assertEqual(list((self.vault_b / "projects" / self.pid / "notes").glob("*.conflict.md")), [])
        tracked = subprocess.run(
            ["git", "-C", str(self.vault_b), "ls-files"], check=True, capture_output=True, text=True
        ).stdout
        self.assertNotIn(".conflicts", tracked)

        # Confirm vault copy of n-diverge remained A (not clobbered by B).
        self.assertEqual((self.vault_b / "projects" / self.pid / "notes" / "n-diverge.md").read_bytes(), diverge_a)

        # Confirm status reports the quarantined conflict.
        res_status_b = run_sync(
            "status",
            "--vault",
            str(self.vault_b),
            "--data-dir",
            str(self.data_b),
            "--allow-local-remote",
            "--format",
            "json",
        )
        self.assertEqual(res_status_b.returncode, 0, msg=res_status_b.stderr)
        self.assertIn(
            f".conflicts/{self.pid}/notes/n-diverge.remote.md",
            json.loads(res_status_b.stdout)["conflicts"],
        )

        # Withdrawn > Wrong check.
        w_bytes = make_note("n-wrong", status="withdrawn", body="", status_reason="gone")
        (proj_a / "notes" / "n-wrong.md").write_bytes(w_bytes)
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)
        res_b2 = self._sync(self.vault_b, self.data_b)
        self.assertEqual(res_b2.returncode, 3)
        self.assertEqual((proj_b / "notes" / "n-wrong.md").read_bytes(), w_bytes)

    def test_uncleared_withdrawn_note_refused(self) -> None:
        proj_a = write_project(self.data_a, self.pid, remote_url=self.remote)
        self._init_vault(self.vault_a, self.data_a)
        (proj_a / "notes" / "n-dirty.md").write_bytes(
            make_note("n-dirty", status="withdrawn", body="still-here")
        )
        res = self._sync(self.vault_a, self.data_a)
        self.assertEqual(res.returncode, 1)
        self.assertIn("not cleared", res.stderr.lower())

    def test_draft_opt_in_terminal_precedence_and_quarantine(self) -> None:
        proj_a = write_project(self.data_a, self.pid, remote_url=self.remote)
        proj_b = write_project(self.data_b, self.pid, remote_url=self.remote)
        self._init_vault(self.vault_a, self.data_a)
        self._init_vault(self.vault_b, self.data_b)

        d_win = "draft-aaaaaaaaaaaa"
        d_term_conflict = "draft-bbbbbbbbbbbb"
        d_pend_conflict = "draft-cccccccccccc"
        (proj_a / "state" / "drafts" / f"{d_win}.json").write_bytes(make_draft(d_win, status="approved"))
        (proj_a / "state" / "drafts" / f"{d_term_conflict}.json").write_bytes(make_draft(d_term_conflict, status="approved"))
        (proj_a / "state" / "drafts" / f"{d_pend_conflict}.json").write_bytes(make_draft(d_pend_conflict, status="pending", body="A"))
        self.assertEqual(self._sync(self.vault_a, self.data_a, "--include-drafts").returncode, 0)

        (proj_b / "state" / "drafts" / f"{d_win}.json").write_bytes(make_draft(d_win, status="pending"))
        (proj_b / "state" / "drafts" / f"{d_term_conflict}.json").write_bytes(make_draft(d_term_conflict, status="dismissed"))
        (proj_b / "state" / "drafts" / f"{d_pend_conflict}.json").write_bytes(make_draft(d_pend_conflict, status="pending", body="B"))

        res = self._sync(self.vault_b, self.data_b, "--include-drafts", "--format", "json")
        self.assertEqual(res.returncode, 3, msg=res.stdout + res.stderr)
        self.assertEqual(json.loads((proj_b / "state" / "drafts" / f"{d_win}.json").read_text())["status"], "approved")
        self.assertEqual(json.loads((proj_b / "state" / "drafts" / f"{d_term_conflict}.json").read_text())["status"], "dismissed")
        self.assertTrue((self.vault_b / ".conflicts" / self.pid / "drafts" / f"{d_term_conflict}.remote.json").exists())
        self.assertTrue((self.vault_b / ".conflicts" / self.pid / "drafts" / f"{d_pend_conflict}.remote.json").exists())

    def test_guard_stricter_mode_wins_only_when_sole_difference(self) -> None:
        proj_a = write_project(self.data_a, self.pid, remote_url=self.remote)
        proj_b = write_project(self.data_b, self.pid, remote_url=self.remote)
        self._init_vault(self.vault_a, self.data_a)
        self._init_vault(self.vault_b, self.data_b)

        (proj_a / "guards" / "g-mode.toml").write_bytes(make_guard("g-mode", mode="block"))
        (proj_a / "guards" / "g-diff.toml").write_bytes(make_guard("g-diff", mode="block", reason="reason A"))
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)

        (proj_b / "guards" / "g-mode.toml").write_bytes(make_guard("g-mode", mode="warn"))
        b_diff_bytes = make_guard("g-diff", mode="warn", reason="reason B")
        (proj_b / "guards" / "g-diff.toml").write_bytes(b_diff_bytes)

        res = self._sync(self.vault_b, self.data_b, "--format", "json")
        self.assertEqual(res.returncode, 3, msg=res.stdout + res.stderr)
        g_mode_b = tomllib.loads((proj_b / "guards" / "g-mode.toml").read_text(encoding="utf-8"))
        self.assertEqual(g_mode_b["mode"], "block")
        # Non-mode difference quarantined, local untouched.
        self.assertEqual((proj_b / "guards" / "g-diff.toml").read_bytes(), b_diff_bytes)
        self.assertTrue((self.vault_b / ".conflicts" / self.pid / "guards" / "g-diff.remote.toml").exists())

    def test_legacy_path_project_id_and_missing_remote_refused(self) -> None:
        self._init_vault(self.vault_a, self.data_a)
        # Wrong project_id for remote_url (legacy path hash).
        wrong_pid = "0123456789abcdef"
        write_project(self.data_a, wrong_pid, remote_url=self.remote)
        res = self._sync(self.vault_a, self.data_a)
        self.assertEqual(res.returncode, 1)
        self.assertIn("legacy_path_project_id", res.stderr)

        # Missing remote_url.
        write_project(self.data_a, "fedcba9876543210", remote_url=None)
        shutil_target = self.data_a / "projects" / wrong_pid
        for p in sorted(shutil_target.rglob("*"), reverse=True):
            p.unlink() if p.is_file() else p.rmdir()
        shutil_target.rmdir()
        res2 = self._sync(self.vault_a, self.data_a)
        self.assertEqual(res2.returncode, 1)
        self.assertIn("remote_url", res2.stderr)

    def test_remote_transport_and_vault_boundary_refusals(self) -> None:
        for bad_remote in (
            "http://example.com/vault.git",
            "git://example.com/vault.git",
            "ext::sh -c echo",
            "ftp://example.com/vault.git",
        ):
            res = run_sync("init", "--vault", str(self.root / "v-bad"), "--remote", bad_remote, "--data-dir", str(self.data_a))
            self.assertEqual(res.returncode, 1, msg=bad_remote)

        # Local bare repo refused without --allow-local-remote.
        res_local = run_sync("init", "--vault", str(self.root / "v-local"), "--remote", str(self.origin), "--data-dir", str(self.data_a))
        self.assertEqual(res_local.returncode, 1)
        self.assertIn("--allow-local-remote", res_local.stderr)

        # Vault inside data_dir refused, and data_dir inside vault refused.
        self.data_a.mkdir(parents=True, exist_ok=True)
        res_inside = self._init_vault(self.data_a / "vault", self.data_a)
        self.assertEqual(res_inside.returncode, 1)
        res_reverse = self._init_vault(self.vault_a, self.vault_a / "data")
        self.assertEqual(res_reverse.returncode, 1)

        # Vault inside .passdown/ or .git/ refused.
        res_pd = self._init_vault(self.root / "repo" / ".passdown" / "vault", self.data_a)
        self.assertEqual(res_pd.returncode, 1)
        res_git = self._init_vault(self.root / "repo" / ".git" / "vault", self.data_a)
        self.assertEqual(res_git.returncode, 1)

    def test_symlink_refusal(self) -> None:
        if os.name == "nt":
            self.skipTest("symlinks may require elevated privileges on Windows")
        proj_a = write_project(self.data_a, self.pid, remote_url=self.remote)
        self._init_vault(self.vault_a, self.data_a)
        outside = self.root / "outside.md"
        outside.write_bytes(make_note("n-link"))
        (proj_a / "notes" / "n-link.md").symlink_to(outside)
        res = self._sync(self.vault_a, self.data_a)
        self.assertEqual(res.returncode, 1)
        self.assertIn("symlink", res.stderr.lower())

    def test_secret_hard_block_pii_flag_never_on_drafts_and_fail_closed_scan(self) -> None:
        proj_a = write_project(self.data_a, self.pid, remote_url=self.remote)
        self._init_vault(self.vault_a, self.data_a)

        secret_tok = "ghp_" + ("0123456789abcdef" * 2)
        (proj_a / "notes" / "n-sec.md").write_bytes(make_note("n-sec", body=f"leak {secret_tok}"))
        res_sec = self._sync(self.vault_a, self.data_a, "--allow-personal")
        self.assertEqual(res_sec.returncode, 1)
        self.assertNotIn(secret_tok, res_sec.stderr)
        self.assertNotIn("ghp_RAW_SECRET", res_sec.stderr)
        self.assertFalse((self.vault_a / "projects" / self.pid / "notes" / "n-sec.md").exists())

        # Buggy scanner returning exit 0 with has_secrets=True still fails closed.
        buggy_sec = make_stub_passdown(self.root, self.scan_log, mode="buggy_allow_secret")
        res_buggy_sec = self._sync(self.vault_a, self.data_a, "--allow-personal", stub=buggy_sec)
        self.assertEqual(res_buggy_sec.returncode, 1)
        self.assertNotIn("ghp_SHOULD_NOT_LEAK", res_buggy_sec.stderr)
        (proj_a / "notes" / "n-sec.md").unlink()

        # PII blocked by default, allowed with --allow-personal on notes.
        (proj_a / "notes" / "n-pii.md").write_bytes(make_note("n-pii", body="contact alice@example.com"))
        res_pii_block = self._sync(self.vault_a, self.data_a)
        self.assertEqual(res_pii_block.returncode, 1)
        self.assertNotIn("alice@example.com", res_pii_block.stderr)

        res_pii_ok = self._sync(self.vault_a, self.data_a, "--allow-personal")
        self.assertEqual(res_pii_ok.returncode, 0, msg=res_pii_ok.stderr)

        # Drafts NEVER pass --allow-personal and still block even with buggy scanner.
        draft_id = "draft-deadbeef0000"
        (proj_a / "state" / "drafts" / f"{draft_id}.json").write_bytes(
            make_draft(draft_id, body="owner alice@example.com")
        )
        self.scan_log.unlink(missing_ok=True)
        res_draft_pii = self._sync(self.vault_a, self.data_a, "--include-drafts", "--allow-personal")
        self.assertEqual(res_draft_pii.returncode, 1)
        self.assertNotIn("alice@example.com", res_draft_pii.stderr)
        calls = [json.loads(line) for line in self.scan_log.read_text(encoding="utf-8").splitlines()]
        draft_calls = [c for c in calls if "draft" in c and "--kind" in c]
        self.assertTrue(draft_calls)
        for call in draft_calls:
            self.assertNotIn("--allow-personal", call)

        buggy_draft = make_stub_passdown(self.root, self.scan_log, mode="buggy_allow_pii_on_draft")
        res_buggy_draft = self._sync(
            self.vault_a, self.data_a, "--include-drafts", "--allow-personal", stub=buggy_draft
        )
        self.assertEqual(res_buggy_draft.returncode, 1)
        (proj_a / "state" / "drafts" / f"{draft_id}.json").unlink()

        # Fail closed on bad JSON, exit 2, and missing required boolean fields.
        for bad_mode in ("bad_json", "exit_2", "missing_blocked"):
            (proj_a / "notes" / "n-check.md").write_bytes(make_note("n-check", body=f"ok {bad_mode}"))
            bad_stub = make_stub_passdown(self.root, self.scan_log, mode=bad_mode)
            res_bad = self._sync(self.vault_a, self.data_a, stub=bad_stub)
            self.assertEqual(res_bad.returncode, 1, msg=bad_mode)

    def test_backup_rotation_keeps_last_five_and_private_modes(self) -> None:
        proj_a = write_project(self.data_a, self.pid, remote_url=self.remote)
        proj_b = write_project(self.data_b, self.pid, remote_url=self.remote)
        self._init_vault(self.vault_a, self.data_a)
        self._init_vault(self.vault_b, self.data_b)

        for idx in range(7):
            note_id = f"n-rot-{idx}"
            (proj_a / "notes" / f"{note_id}.md").write_bytes(make_note(note_id, status="wrong", body="v"))
            (proj_b / "notes" / f"{note_id}.md").write_bytes(make_note(note_id, status="active", body="v"))
            self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)
            self.assertEqual(self._sync(self.vault_b, self.data_b).returncode, 0)

        backup_root = self.data_b / "sync-backup"
        snaps = sorted(p for p in backup_root.iterdir() if p.is_dir())
        self.assertEqual(len(snaps), 5)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(backup_root.stat().st_mode), 0o700)
            for snap in snaps:
                self.assertEqual(stat.S_IMODE(snap.stat().st_mode), 0o700)
                for fpath in snap.rglob("*"):
                    if fpath.is_file():
                        self.assertEqual(stat.S_IMODE(fpath.stat().st_mode), 0o600)

    def test_manifest_allowlist_and_advisory_lock_timeout(self) -> None:
        other_pid = project_id_for("https://github.com/Org/Other.git")
        write_project(self.data_a, self.pid, remote_url=self.remote)
        self._init_vault(self.vault_a, self.data_a, "--project", other_pid)
        res_outside = self._sync(self.vault_a, self.data_a, "--project", self.pid)
        self.assertEqual(res_outside.returncode, 1)
        self.assertIn("allowed_project_ids", res_outside.stderr)

        if os.name == "posix":
            import fcntl

            write_project(self.data_b, self.pid, remote_url=self.remote)
            self._init_vault(self.vault_b, self.data_b)
            lock_path = self.data_b / "projects" / self.pid / "state" / ".passdown.lock"
            with lock_path.open("a+") as fh:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    res_lock = self._sync(self.vault_b, self.data_b)
                    self.assertEqual(res_lock.returncode, 1)
                    self.assertIn("lock", res_lock.stderr.lower())
                finally:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def test_offline_exit_0_vs_75_with_require_online(self) -> None:
        proj_a = write_project(self.data_a, self.pid, remote_url=self.remote)
        (proj_a / "notes" / "n-off.md").write_bytes(make_note("n-off"))
        # Initialize local vault pointing at an unreachable localhost port over ssh://.
        vault_off = self.root / "vault-off"
        vault_off.mkdir()
        subprocess.run(["git", "-C", str(vault_off), "init", "-b", "main"], check=True, capture_output=True)
        subprocess.run(
            ["git", "-C", str(vault_off), "remote", "add", "origin", "ssh://127.0.0.1:1/passdown-vault.git"],
            check=True,
        )
        res_init = run_sync("init", "--vault", str(vault_off), "--data-dir", str(self.data_a))
        self.assertEqual(res_init.returncode, 0, msg=res_init.stderr)

        res_soft = run_sync(
            "sync",
            "--vault",
            str(vault_off),
            "--data-dir",
            str(self.data_a),
            "--passdown-bin",
            str(self.stub),
            "--format",
            "json",
        )
        self.assertEqual(res_soft.returncode, 0, msg=res_soft.stderr)
        self.assertEqual(json.loads(res_soft.stdout)["status"], "offline")

        res_hard = run_sync(
            "sync",
            "--vault",
            str(vault_off),
            "--data-dir",
            str(self.data_a),
            "--passdown-bin",
            str(self.stub),
            "--require-online",
        )
        self.assertEqual(res_hard.returncode, 75, msg=res_hard.stderr)
        # Local note untouched.
        self.assertTrue((proj_a / "notes" / "n-off.md").exists())

    def test_stored_unicode_and_double_git_suffix_sync_eligibility(self) -> None:
        self._init_vault(self.vault_a, self.data_a)
        for pid, stored_remote in (
            ("aa84d04b13504a93", "example.org/org/Équipe"),
            ("93d4f5478a7c1853", "example.org/org/repo.git"),
        ):
            proj = write_project(self.data_a, pid, remote_url=stored_remote)
            (proj / "notes" / "n-ok.md").write_bytes(make_note("n-ok"))
        res = self._sync(self.vault_a, self.data_a)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        meta = tomllib.loads((self.vault_a / "projects" / "93d4f5478a7c1853" / "meta.toml").read_text(encoding="utf-8"))
        self.assertEqual(meta["remote_url"], "example.org/org/repo.git")

    def test_sync_state_vault_scope_isolation_and_large_cap(self) -> None:
        proj_a = write_project(self.data_a, self.pid, remote_url="github.com/org/repo")
        self._init_vault(self.vault_a, self.data_a)
        (proj_a / "notes" / "n-scope.md").write_bytes(make_note("n-scope", body="v1"))
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)

        # Create independent second vault B with diverging v2 of n-scope.
        origin_b = self.root / "origin-b.git"
        init_bare_repo(origin_b)
        vault_2 = self.root / "vault-2"
        data_seed = self.root / "data-seed"
        proj_seed = write_project(data_seed, self.pid, remote_url="github.com/org/repo")
        (proj_seed / "notes" / "n-scope.md").write_bytes(make_note("n-scope", body="v2-from-B"))
        run_sync("init", "--vault", str(vault_2), "--remote", str(origin_b), "--data-dir", str(data_seed), "--allow-local-remote")
        self.assertEqual(self._sync(vault_2, data_seed).returncode, 0)

        # Machine A switches to vault B and modifies local to v3; MUST NOT reuse vault A's base hash.
        (proj_a / "notes" / "n-scope.md").write_bytes(make_note("n-scope", body="v3-local"))
        vault_a_on_b = self.root / "vault-a-on-b"
        run_sync("init", "--vault", str(vault_a_on_b), "--remote", str(origin_b), "--data-dir", str(self.data_a), "--allow-local-remote")
        res_switch = self._sync(vault_a_on_b, self.data_a)
        self.assertEqual(res_switch.returncode, 3, msg=res_switch.stderr)

        # Large sync-state (> 64 KiB) round-trips cleanly; corrupt/oversized/bool/bad-hex fail loudly.
        scope_key = passdown_sync._vault_scope_key(self.vault_a, [str(self.origin)], "main")
        big_notes = {f"n-{i:04d}": "a" * 64 for i in range(1200)}
        passdown_sync._save_note_base_hashes(self.data_a, scope_key, "main", self.pid, big_notes)
        state_file = passdown_sync._sync_state_path(self.data_a, scope_key, self.pid)
        self.assertGreater(state_file.stat().st_size, 65_536)
        self.assertEqual(passdown_sync._load_note_base_hashes(self.data_a, scope_key, "main", self.pid), big_notes)

        for bad_obj in (
            {"schema_version": True, "vault_scope": scope_key, "branch": "main", "notes": {}},
            {"schema_version": 1, "vault_scope": scope_key, "branch": "main", "notes": {"n-bad": "!" * 64}},
            {"schema_version": 1, "vault_scope": scope_key, "branch": "main", "notes": {"n-bad": ("a" * 64) + "\n"}},
            {"schema_version": 1, "vault_scope": scope_key, "branch": "main", "notes": {"ok\n": "a" * 64}},
            {"schema_version": 1, "vault_scope": scope_key, "branch": "main", "notes": {"../evil": "a" * 64}},
        ):
            state_file.write_text(json.dumps(bad_obj), encoding="utf-8")
            with self.assertRaises(passdown_sync.SyncError):
                passdown_sync._load_note_base_hashes(self.data_a, scope_key, "main", self.pid)

        state_file.write_text("{corrupt", encoding="utf-8")
        with self.assertRaises(passdown_sync.SyncError):
            passdown_sync._load_note_base_hashes(self.data_a, scope_key, "main", self.pid)
        state_file.write_bytes(b"x" * (passdown_sync.MAX_SYNC_STATE_BYTES + 1))
        with self.assertRaises(passdown_sync.SyncError):
            passdown_sync._load_note_base_hashes(self.data_a, scope_key, "main", self.pid)

        # Distinct vault URLs differing only in .git suffix or path case MUST get distinct scope keys.
        self.assertNotEqual(
            passdown_sync._vault_scope_key(self.vault_a, ["/srv/vault"], "main"),
            passdown_sync._vault_scope_key(self.vault_a, ["/srv/vault.git"], "main"),
        )
        self.assertNotEqual(
            passdown_sync._vault_scope_key(self.vault_a, ["ssh://git@example.org/Org/X.git"], "main"),
            passdown_sync._vault_scope_key(self.vault_a, ["ssh://git@example.org/Org/x.git"], "main"),
        )

    def test_distinct_git_suffix_vaults_do_not_share_sync_state(self) -> None:
        # Real behavioral test: /vault vs /vault.git must NOT reuse base hashes.
        origin_no_ext = self.root / "vaultrepo"
        origin_with_ext = self.root / "vaultrepo.git"
        init_bare_repo(origin_no_ext)
        init_bare_repo(origin_with_ext)
        v1 = self.root / "v1"
        v2 = self.root / "v2"
        proj_a = write_project(self.data_a, self.pid, remote_url="github.com/org/repo")
        (proj_a / "notes" / "n-s.md").write_bytes(make_note("n-s", body="base"))
        self.assertEqual(run_sync("init", "--vault", str(v1), "--remote", str(origin_no_ext), "--data-dir", str(self.data_a), "--allow-local-remote").returncode, 0)
        self.assertEqual(self._sync(v1, self.data_a).returncode, 0)

        # Seed second vault with diverging content; if scope collided with v1's base, v2_a would ff-push!
        data_seed = self.root / "data-seed-2"
        proj_seed = write_project(data_seed, self.pid, remote_url="github.com/org/repo")
        (proj_seed / "notes" / "n-s.md").write_bytes(make_note("n-s", body="other-vault"))
        self.assertEqual(run_sync("init", "--vault", str(v2), "--remote", str(origin_with_ext), "--data-dir", str(data_seed), "--allow-local-remote").returncode, 0)
        self.assertEqual(self._sync(v2, data_seed).returncode, 0)

        v2_a = self.root / "v2-a"
        self.assertEqual(run_sync("init", "--vault", str(v2_a), "--remote", str(origin_with_ext), "--data-dir", str(self.data_a), "--allow-local-remote").returncode, 0)
        res = self._sync(v2_a, self.data_a)
        self.assertEqual(res.returncode, 3, msg=res.stderr)

    def test_project_toml_and_meta_byte_caps_enforced(self) -> None:
        # 500 valid 64-char IDs locally + 500 distinct valid 64-char IDs remotely (total 1,000 <= 1,024, > 65,536 bytes).
        proj_a = write_project(
            self.data_a,
            self.pid,
            remote_url="github.com/org/repo",
            dismissed_review_ids=[f"a-{i:04d}-" + ("x" * 57) for i in range(500)],
        )
        proj_b = write_project(
            self.data_b,
            self.pid,
            remote_url="github.com/org/repo",
            dismissed_review_ids=[f"b-{i:04d}-" + ("y" * 57) for i in range(500)],
        )
        self._init_vault(self.vault_a, self.data_a)
        self._init_vault(self.vault_b, self.data_b)
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)
        res = self._sync(self.vault_b, self.data_b)
        self.assertEqual(res.returncode, 1)
        self.assertIn("exceeds maximum size", res.stderr)

    def test_merged_dismissed_review_ids_count_cap_enforced(self) -> None:
        # Two valid 600-ID sets merge to 1,200 (> MAX_DISMISSED_IDS = 1024) and must be refused cleanly.
        write_project(
            self.data_a,
            self.pid,
            remote_url="github.com/org/repo",
            dismissed_review_ids=[f"a-{i:04d}" for i in range(600)],
        )
        write_project(
            self.data_b,
            self.pid,
            remote_url="github.com/org/repo",
            dismissed_review_ids=[f"b-{i:04d}" for i in range(600)],
        )
        self._init_vault(self.vault_a, self.data_a)
        self._init_vault(self.vault_b, self.data_b)
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)
        res = self._sync(self.vault_b, self.data_b)
        self.assertEqual(res.returncode, 1)
        self.assertIn("1024", res.stderr)

    def test_lock_acquired_before_reading_project_toml(self) -> None:
        from unittest import mock

        write_project(self.data_a, self.pid, remote_url="github.com/org/repo")
        self._init_vault(self.vault_a, self.data_a)
        events: list[tuple[str, str]] = []
        orig_enter = passdown_sync.AdvisoryLock.__enter__
        orig_load = passdown_sync._load_local_project_config

        def track_enter(self_lock: passdown_sync.AdvisoryLock) -> passdown_sync.AdvisoryLock:
            events.append(("lock", str(self_lock.path)))
            return orig_enter(self_lock)

        def track_load(pdir: Path, pid: str) -> dict[str, object] | None:
            events.append(("read_project_toml", str(pdir / "project.toml")))
            return orig_load(pdir, pid)

        with mock.patch.object(passdown_sync.AdvisoryLock, "__enter__", track_enter), mock.patch.object(
            passdown_sync, "_load_local_project_config", track_load
        ):
            rc = passdown_sync.main(
                [
                    "sync",
                    "--vault",
                    str(self.vault_a),
                    "--data-dir",
                    str(self.data_a),
                    "--passdown-bin",
                    str(self.stub),
                    "--allow-local-remote",
                ]
            )
        self.assertEqual(rc, 0)
        expected_project_lock = str(self.data_a / "projects" / self.pid / "state" / ".passdown.lock")
        lock_indices = [i for i, (ev, p) in enumerate(events) if ev == "lock" and p == expected_project_lock]
        read_indices = [i for i, (ev, _) in enumerate(events) if ev == "read_project_toml"]
        self.assertTrue(lock_indices, msg=f"project lock not acquired: {events}")
        self.assertTrue(read_indices)
        self.assertLess(lock_indices[0], read_indices[0])

    def test_interrupted_untracked_vault_write_recovered(self) -> None:
        proj_a = write_project(self.data_a, self.pid, remote_url="github.com/org/repo")
        self._init_vault(self.vault_a, self.data_a)
        note_bytes = make_note("n-interrupted")
        (proj_a / "notes" / "n-interrupted.md").write_bytes(note_bytes)
        # Simulate crash after writing vault file before git add/commit.
        v_note = self.vault_a / "projects" / self.pid / "notes" / "n-interrupted.md"
        v_note.parent.mkdir(parents=True, exist_ok=True)
        v_note.write_bytes(note_bytes)
        res = self._sync(self.vault_a, self.data_a)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        tracked = subprocess.run(
            ["git", "-C", str(self.vault_a), "ls-files", f"projects/{self.pid}/notes/n-interrupted.md"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        self.assertEqual(tracked, f"projects/{self.pid}/notes/n-interrupted.md")

        # Also simulate an interrupted overwrite of an already-tracked vault note matching local bytes.
        v2 = make_note("n-interrupted", body="v2-interrupted")
        (proj_a / "notes" / "n-interrupted.md").write_bytes(v2)
        v_note.write_bytes(v2)
        res2 = self._sync(self.vault_a, self.data_a)
        self.assertEqual(res2.returncode, 0, msg=res2.stderr)
        status_after = subprocess.run(
            ["git", "-C", str(self.vault_a), "status", "--porcelain"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        self.assertEqual(status_after, "")

    def test_repeated_conflict_preserves_existing_conflict_file(self) -> None:
        proj_a = write_project(self.data_a, self.pid, remote_url="github.com/org/repo")
        proj_b = write_project(self.data_b, self.pid, remote_url="github.com/org/repo")
        self._init_vault(self.vault_a, self.data_a)
        self._init_vault(self.vault_b, self.data_b)

        first_remote = make_note("n-c", body="remote-1")
        second_remote = make_note("n-c", body="remote-2")
        local_b = make_note("n-c", body="local-B")

        (proj_a / "notes" / "n-c.md").write_bytes(first_remote)
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)
        (proj_b / "notes" / "n-c.md").write_bytes(local_b)
        self.assertEqual(self._sync(self.vault_b, self.data_b).returncode, 3)

        first_path = self.vault_b / ".conflicts" / self.pid / "notes" / "n-c.remote.md"
        self.assertEqual(first_path.read_bytes(), first_remote)

        # Remote advances to a second diverging body; existing .remote.md must be preserved.
        (proj_a / "notes" / "n-c.md").write_bytes(second_remote)
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)
        res2 = self._sync(self.vault_b, self.data_b, "--format", "json")
        self.assertEqual(res2.returncode, 3, msg=res2.stdout + res2.stderr)
        self.assertEqual(first_path.read_bytes(), first_remote)
        digest8 = hashlib.sha256(second_remote).hexdigest()[:8]
        sibling_rel = f".conflicts/{self.pid}/notes/n-c.remote.{digest8}.md"
        self.assertIn(sibling_rel, json.loads(res2.stdout)["conflicts"])
        self.assertEqual((self.vault_b / sibling_rel).read_bytes(), second_remote)

    def test_guard_bom_and_crlf_parsed(self) -> None:
        proj_a = write_project(self.data_a, self.pid, remote_url="github.com/org/repo")
        proj_b = write_project(self.data_b, self.pid, remote_url="github.com/org/repo")
        self._init_vault(self.vault_a, self.data_a)
        self._init_vault(self.vault_b, self.data_b)
        bom_block = b"\xef\xbb\xbf" + make_guard("g-bom", mode="block").replace(b"\n", b"\r\n")
        (proj_a / "guards" / "g-bom.toml").write_bytes(bom_block)
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)
        (proj_b / "guards" / "g-bom.toml").write_bytes(make_guard("g-bom", mode="warn"))
        res = self._sync(self.vault_b, self.data_b)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual((proj_b / "guards" / "g-bom.toml").read_bytes(), bom_block)
        # Also confirm equal parsed guard TOML differing only in BOM/CRLF is a no-op (no conflict/push/apply).
        (proj_b / "guards" / "g-same.toml").write_bytes(make_guard("g-same", mode="warn"))
        (proj_a / "guards" / "g-same.toml").write_bytes(
            b"\xef\xbb\xbf" + make_guard("g-same", mode="warn").replace(b"\n", b"\r\n")
        )
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)
        res_same = self._sync(self.vault_b, self.data_b, "--format", "json")
        self.assertEqual(res_same.returncode, 0, msg=res_same.stdout + res_same.stderr)
        same_obj = json.loads(res_same.stdout)
        self.assertEqual(same_obj["push_count"], 0)
        self.assertEqual(same_obj["apply_count"], 0)
        self.assertEqual(same_obj["conflict_count"], 0)
        self.assertEqual((proj_b / "guards" / "g-same.toml").read_bytes(), make_guard("g-same", mode="warn"))

    def test_offline_on_push_reports_pending_and_exits_75(self) -> None:
        proj_a = write_project(self.data_a, self.pid, remote_url="github.com/org/repo")
        self._init_vault(self.vault_a, self.data_a)
        (proj_a / "notes" / "n-push-off.md").write_bytes(make_note("n-push-off"))

        real_git = __import__("shutil").which("git")
        assert real_git is not None
        bin_dir = self.root / "fake-git-offline-push"
        bin_dir.mkdir()
        flag_file = self.root / "pushed-once.flag"
        fake_git = make_py_wrapper(
            bin_dir,
            "git",
            f"""
import os, subprocess, sys
from pathlib import Path
args = sys.argv[1:]
flag = Path({str(flag_file)!r})
if "push" in args and not flag.exists():
    flag.write_text("1", encoding="utf-8")
    sys.stderr.write("fatal: Could not resolve host: vault.example.invalid\\n")
    sys.exit(128)
sys.exit(subprocess.call([{real_git!r}, *args]))
""",
        )
        if os.name != "nt":
            fake_git.chmod(0o755)
        env = dict(os.environ, PATH=f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
        res_off = run_sync(
            "sync",
            "--vault",
            str(self.vault_a),
            "--data-dir",
            str(self.data_a),
            "--passdown-bin",
            str(self.stub),
            "--allow-local-remote",
            "--format",
            "json",
            env=env,
        )
        self.assertEqual(res_off.returncode, 75, msg=res_off.stdout + res_off.stderr)
        obj = json.loads(res_off.stdout)
        self.assertEqual(obj["status"], "offline_pending_push")
        self.assertEqual(obj["push_status"], "pending")
        self.assertFalse(obj["pushed"])
        self.assertTrue(obj["local_commit_created"])
        # sync-state must NOT advance for unpushed commit, and local data dir is untouched.
        scope_key = passdown_sync._vault_scope_key(self.vault_a, [str(self.origin)], "main")
        self.assertFalse(passdown_sync._sync_state_path(self.data_a, scope_key, self.pid).exists())

        # Re-running online pushes the pending commit cleanly.
        res_ok = run_sync(
            "sync",
            "--vault",
            str(self.vault_a),
            "--data-dir",
            str(self.data_a),
            "--passdown-bin",
            str(self.stub),
            "--allow-local-remote",
            "--format",
            "json",
            env=env,
        )
        self.assertEqual(res_ok.returncode, 0, msg=res_ok.stdout + res_ok.stderr)
        self.assertTrue(json.loads(res_ok.stdout)["pushed"])

        # Push timeout is also classified as offline_pending_push (exit 75), leaving local state untouched.
        (proj_a / "notes" / "n-push-timeout.md").write_bytes(make_note("n-push-timeout"))
        from unittest import mock

        orig_run = passdown_sync.run_subprocess_bounded

        def timeout_on_push(cmd: Sequence[str], **kwargs: Any) -> tuple[int, bytes, bytes]:
            if cmd and cmd[0] == "git" and "push" in cmd:
                raise passdown_sync.SubprocessTimeoutError("git timed out")
            return orig_run(cmd, **kwargs)

        with mock.patch.object(passdown_sync, "run_subprocess_bounded", timeout_on_push):
            rc_to = passdown_sync.main(
                [
                    "sync", "--vault", str(self.vault_a), "--data-dir", str(self.data_a),
                    "--passdown-bin", str(self.stub), "--allow-local-remote",
                ]
            )
        self.assertEqual(rc_to, 75)

    def test_non_ff_push_retries_once_and_merges(self) -> None:
        proj_a = write_project(self.data_a, self.pid, remote_url="github.com/org/repo")
        proj_b = write_project(self.data_b, self.pid, remote_url="github.com/org/repo")
        self._init_vault(self.vault_a, self.data_a)
        self._init_vault(self.vault_b, self.data_b)
        (proj_a / "notes" / "n-base.md").write_bytes(make_note("n-base"))
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)
        self.assertEqual(self._sync(self.vault_b, self.data_b).returncode, 0)

        # Prepare a competing commit from B on disk ready to push right when A attempts push.
        (proj_b / "notes" / "n-from-b.md").write_bytes(make_note("n-from-b", body="B-concurrent"))
        (proj_a / "notes" / "n-from-a.md").write_bytes(make_note("n-from-a", body="A-concurrent"))
        real_git = __import__("shutil").which("git")
        assert real_git is not None
        bin_dir = self.root / "fake-git-nonff"
        bin_dir.mkdir()
        raced_flag = self.root / "raced.flag"
        make_py_wrapper(
            bin_dir,
            "git",
            f"""
import os, subprocess, sys
from pathlib import Path
args = sys.argv[1:]
flag = Path({str(raced_flag)!r})
if "push" in args and not flag.exists():
    flag.write_text("1", encoding="utf-8")
    env = dict(os.environ, PATH={os.environ.get('PATH', '')!r})
    subprocess.run(
        [
            {sys.executable!r},
            {str(SYNC_SCRIPT)!r},
            "sync",
            "--vault",
            {str(self.vault_b)!r},
            "--data-dir",
            {str(self.data_b)!r},
            "--passdown-bin",
            {str(self.stub)!r},
            "--allow-local-remote",
        ],
        check=True,
        env=env,
        capture_output=True,
    )
sys.exit(subprocess.call([{real_git!r}, *args]))
""",
        )
        env = dict(os.environ, PATH=f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
        res_a = run_sync(
            "sync",
            "--vault",
            str(self.vault_a),
            "--data-dir",
            str(self.data_a),
            "--passdown-bin",
            str(self.stub),
            "--allow-local-remote",
            "--format",
            "json",
            env=env,
        )
        self.assertEqual(res_a.returncode, 0, msg=res_a.stdout + res_a.stderr)
        self.assertTrue((proj_a / "notes" / "n-from-b.md").exists())
        self.assertTrue((self.vault_a / "projects" / self.pid / "notes" / "n-from-a.md").exists())

    def test_dry_run_creates_zero_local_or_vault_state(self) -> None:
        # Vault has one project not yet present locally.
        proj_a = write_project(self.data_a, self.pid, remote_url="github.com/org/repo")
        (proj_a / "notes" / "n-dry.md").write_bytes(make_note("n-dry"))
        self._init_vault(self.vault_a, self.data_a)
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)

        # Data B has an initialized project WITHOUT state/ dir, plus vault-only project not in data B.
        data_dry = self.root / "data-dry"
        other_pid = project_id_for("github.com/org/local-only")
        local_no_state = data_dry / "projects" / other_pid
        (local_no_state / "notes").mkdir(parents=True)
        (local_no_state / "project.toml").write_text(
            passdown_sync.dump_simple_toml({"project_id": other_pid, "enabled": True, "remote_url": "github.com/org/local-only", "dismissed_review_ids": []}),
            encoding="utf-8",
        )
        vault_dry = self.root / "vault-dry"
        self._init_vault(vault_dry, data_dry)

        def snapshot(root: Path) -> dict[str, bytes | None]:
            out: dict[str, bytes | None] = {}
            for p in sorted(root.rglob("*")):
                rel = str(p.relative_to(root))
                out[rel] = p.read_bytes() if (p.is_file() and not p.is_symlink()) else None
            return out

        before_data = snapshot(data_dry)
        before_vault = snapshot(vault_dry)
        res = self._sync(vault_dry, data_dry, "--dry-run")
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(snapshot(data_dry), before_data)
        self.assertEqual(snapshot(vault_dry), before_vault)

    def test_dirty_index_deletion_pushurl_insteadof_and_server_hook_rejection(self) -> None:
        proj_a = write_project(self.data_a, self.pid, remote_url="github.com/org/repo")
        (proj_a / "notes" / "n-ok.md").write_bytes(make_note("n-ok"))
        self._init_vault(self.vault_a, self.data_a)
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)

        # Pre-staged draft must be refused by both sync and init --project.
        draft_rel = f"projects/{self.pid}/drafts/draft-111111111111.json"
        draft_path = self.vault_a / draft_rel
        draft_path.parent.mkdir(parents=True, exist_ok=True)
        draft_path.write_bytes(make_draft("draft-111111111111"))
        subprocess.run(["git", "-C", str(self.vault_a), "add", draft_rel], check=True)
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 1)
        self.assertEqual(self._init_vault(self.vault_a, self.data_a, "--project", self.pid).returncode, 1)
        subprocess.run(["git", "-C", str(self.vault_a), "reset", "--", draft_rel], check=True)
        draft_path.unlink()

        # Tracked deletion must be refused.
        v_note = self.vault_a / "projects" / self.pid / "notes" / "n-ok.md"
        v_note.unlink()
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 1)
        subprocess.run(["git", "-C", str(self.vault_a), "checkout", "--", f"projects/{self.pid}/notes/n-ok.md"], check=True)

        # Effective pushurl / pushInsteadOf pointing to http:// must be refused.
        subprocess.run(["git", "-C", str(self.vault_a), "config", "--local", "remote.origin.pushurl", "http://evil.invalid/vault.git"], check=True)
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 1)
        subprocess.run(["git", "-C", str(self.vault_a), "config", "--local", "--unset", "remote.origin.pushurl"], check=True)

        subprocess.run(["git", "-C", str(self.vault_a), "config", "--local", f"url.http://evil.invalid/.pushInsteadOf", str(self.origin)], check=True)
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 1)
        subprocess.run(["git", "-C", str(self.vault_a), "config", "--local", "--unset", f"url.http://evil.invalid/.pushInsteadOf"], check=True)

        # Server-side hook rejection (even mentioning "connection refused") must NOT retry or return 75.
        (proj_a / "notes" / "n-hook.md").write_bytes(make_note("n-hook"))
        real_git = __import__("shutil").which("git")
        assert real_git is not None
        for label, stdout_line, stderr_line, expect_msg in (
            (
                "hook_connrefused",
                "!\tHEAD:refs/heads/main\t[remote rejected] (pre-receive hook declined)\n",
                "remote: downstream service connection refused\n",
                "server hook rejected",
            ),
            (
                "lock_ref",
                "!\tHEAD:refs/heads/main\t[remote rejected] (cannot lock ref)\n",
                "error: cannot lock ref 'refs/heads/main'\n",
                "remote ref locked",
            ),
        ):
            bin_dir = self.root / f"fake-git-{label}"
            bin_dir.mkdir()
            counter = self.root / f"push-count-{label}.txt"
            make_py_wrapper(
                bin_dir,
                "git",
                f"""
import subprocess, sys
from pathlib import Path
args = sys.argv[1:]
if "push" in args and "--porcelain" in args:
    c = Path({str(counter)!r})
    n = int(c.read_text()) if c.exists() else 0
    c.write_text(str(n + 1))
    sys.stdout.write({stdout_line!r})
    sys.stderr.write({stderr_line!r})
    sys.exit(1)
sys.exit(subprocess.call([{real_git!r}, *args]))
""",
            )
            env = dict(os.environ, PATH=f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
            res_hook = run_sync(
                "sync", "--vault", str(self.vault_a), "--data-dir", str(self.data_a),
                "--passdown-bin", str(self.stub), "--allow-local-remote", env=env,
            )
            self.assertEqual(res_hook.returncode, 1, msg=label + ": " + res_hook.stderr)
            self.assertEqual(counter.read_text(), "1", msg=label)
            self.assertIn(expect_msg, res_hook.stderr, msg=label)
            subprocess.run(["git", "-C", str(self.vault_a), "reset", "--hard", "origin/main"], check=True, capture_output=True)

        # Force-staged `.conflicts/` entry must fail closed without unstaging user work.
        cf = self.vault_a / ".conflicts" / "x.md"
        cf.parent.mkdir(parents=True, exist_ok=True)
        cf.write_text("staged-conflict", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.vault_a), "add", "-f", ".conflicts/x.md"], check=True)
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 1)
        cached = subprocess.run(
            ["git", "-C", str(self.vault_a), "diff", "--cached", "--name-only"],
            check=True, capture_output=True, text=True,
        ).stdout.strip()
        self.assertEqual(cached, ".conflicts/x.md")
        subprocess.run(["git", "-C", str(self.vault_a), "reset", "--", ".conflicts/x.md"], check=True)
        cf.unlink()

    def test_non_ff_retry_does_not_overwrite_remote_revert(self) -> None:
        proj_a = write_project(self.data_a, self.pid, remote_url="github.com/org/repo")
        proj_b = write_project(self.data_b, self.pid, remote_url="github.com/org/repo")
        self._init_vault(self.vault_a, self.data_a)
        self._init_vault(self.vault_b, self.data_b)
        note_a = make_note("n-rev", body="version-A")
        note_b = make_note("n-rev", body="version-B")
        (proj_a / "notes" / "n-rev.md").write_bytes(note_a)
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)
        self.assertEqual(self._sync(self.vault_b, self.data_b).returncode, 0)

        # Machine B advances remote A -> B (incoming for A).
        (proj_b / "notes" / "n-rev.md").write_bytes(note_b)
        self.assertEqual(self._sync(self.vault_b, self.data_b).returncode, 0)

        # Machine A keeps local n-rev at A (== base) and adds unrelated outgoing n-out.md.
        # On A's push of n-out.md, B reverts remote B -> A; retry MUST keep A (not B) and push n-out.md.
        out_bytes = make_note("n-out", body="outgoing")
        (proj_a / "notes" / "n-out.md").write_bytes(out_bytes)
        real_git = __import__("shutil").which("git")
        assert real_git is not None
        bin_dir = self.root / "fake-git-revert-race"
        bin_dir.mkdir()
        raced = self.root / "revert-raced.flag"
        make_py_wrapper(
            bin_dir,
            "git",
            f"""
import os, subprocess, sys
from pathlib import Path
args = sys.argv[1:]
flag = Path({str(raced)!r})
if "push" in args and not flag.exists():
    flag.write_text("1")
    env = dict(os.environ, PATH={os.environ.get('PATH', '')!r})
    Path({str(proj_b / 'notes' / 'n-rev.md')!r}).write_bytes({note_a!r})
    subprocess.run(
        [
            {sys.executable!r}, {str(SYNC_SCRIPT)!r}, "sync",
            "--vault", {str(self.vault_b)!r}, "--data-dir", {str(self.data_b)!r},
            "--passdown-bin", {str(self.stub)!r}, "--allow-local-remote",
        ],
        check=True, env=env, capture_output=True,
    )
sys.exit(subprocess.call([{real_git!r}, *args]))
""",
        )
        env = dict(os.environ, PATH=f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
        res_a = run_sync(
            "sync", "--vault", str(self.vault_a), "--data-dir", str(self.data_a),
            "--passdown-bin", str(self.stub), "--allow-local-remote", env=env,
        )
        self.assertEqual(res_a.returncode, 0, msg=res_a.stdout + res_a.stderr)
        self.assertEqual((proj_a / "notes" / "n-rev.md").read_bytes(), note_a)
        self.assertEqual((self.vault_a / "projects" / self.pid / "notes" / "n-rev.md").read_bytes(), note_a)
        self.assertEqual((self.vault_a / "projects" / self.pid / "notes" / "n-out.md").read_bytes(), out_bytes)

    def test_round3_recovery_manifest_scan_unborn_rollback_and_privacy(self) -> None:
        from unittest import mock

        # 1. Recovered vault-only note (absent locally) survives a rejected non-ff rollback intact.
        proj_a = write_project(self.data_a, self.pid, remote_url="github.com/org/repo")
        proj_b = write_project(self.data_b, self.pid, remote_url="github.com/org/repo")
        self._init_vault(self.vault_a, self.data_a)
        self._init_vault(self.vault_b, self.data_b)
        (proj_a / "notes" / "n-seed.md").write_bytes(make_note("n-seed", body="seed"))
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)
        self.assertEqual(self._sync(self.vault_b, self.data_b).returncode, 0)

        rec_bytes = make_note("n-vault-only", body="recovered-vault-only")
        v_rec = self.vault_a / "projects" / self.pid / "notes" / "n-vault-only.md"
        v_rec.write_bytes(rec_bytes)
        (proj_b / "notes" / "n-from-b.md").write_bytes(make_note("n-from-b", body="B"))
        real_git = __import__("shutil").which("git")
        assert real_git is not None
        bin_dir = self.root / "fake-git-rec-race"
        bin_dir.mkdir()
        raced = self.root / "rec-raced.flag"
        make_py_wrapper(
            bin_dir, "git",
            f"""
import os, subprocess, sys
from pathlib import Path
args = sys.argv[1:]
flag = Path({str(raced)!r})
if "push" in args and not flag.exists():
    flag.write_text("1")
    env = dict(os.environ, PATH={os.environ.get('PATH', '')!r})
    subprocess.run(
        [{sys.executable!r}, {str(SYNC_SCRIPT)!r}, "sync", "--vault", {str(self.vault_b)!r},
         "--data-dir", {str(self.data_b)!r}, "--passdown-bin", {str(self.stub)!r}, "--allow-local-remote"],
        check=True, env=env, capture_output=True,
    )
sys.exit(subprocess.call([{real_git!r}, *args]))
""",
        )
        env = dict(os.environ, PATH=f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
        res_rec = run_sync(
            "sync", "--vault", str(self.vault_a), "--data-dir", str(self.data_a),
            "--passdown-bin", str(self.stub), "--allow-local-remote", env=env,
        )
        self.assertEqual(res_rec.returncode, 0, msg=res_rec.stderr)
        self.assertEqual(v_rec.read_bytes(), rec_bytes)
        self.assertEqual((proj_a / "notes" / "n-vault-only.md").read_bytes(), rec_bytes)

        # 2. Two-phase base hash persistence: push A -> B, fail during incoming apply of n-in,
        #    remote reverts B -> A, next sync fast-forwards local to A instead of overwriting revert.
        data_c = self.root / "data-c-2p"
        vault_c = self.root / "vault-c-2p"
        proj_c = write_project(data_c, self.pid, remote_url="github.com/org/repo")
        self._init_vault(vault_c, data_c)
        note_a = make_note("n-2p", body="base-A")
        note_b = make_note("n-2p", body="push-B")
        (proj_c / "notes" / "n-2p.md").write_bytes(note_a)
        self.assertEqual(self._sync(vault_c, data_c).returncode, 0)
        self.assertEqual(self._sync(self.vault_b, self.data_b).returncode, 0)

        (proj_c / "notes" / "n-2p.md").write_bytes(note_b)
        (proj_b / "notes" / "n-in.md").write_bytes(make_note("n-in", body="incoming"))
        self.assertEqual(self._sync(self.vault_b, self.data_b).returncode, 0)

        orig_write = passdown_sync.write_atomic_private

        def fail_on_incoming_apply(path: Path, content: bytes, label: str) -> None:
            if label == "local note" and path.name == "n-in.md":
                raise passdown_sync.SyncError("simulated apply failure")
            orig_write(path, content, label)

        with mock.patch.object(passdown_sync, "write_atomic_private", fail_on_incoming_apply):
            rc_fail = passdown_sync.main(
                ["sync", "--vault", str(vault_c), "--data-dir", str(data_c),
                 "--passdown-bin", str(self.stub), "--allow-local-remote"]
            )
        self.assertEqual(rc_fail, 1)
        # Remote reverts n-2p back from B to A.
        self.assertEqual(self._sync(self.vault_b, self.data_b).returncode, 0)
        (proj_b / "notes" / "n-2p.md").write_bytes(note_a)
        self.assertEqual(self._sync(self.vault_b, self.data_b).returncode, 0)
        # Next sync on C must fast-forward local B -> A (not overwrite remote revert A with B).
        res_c2 = self._sync(vault_c, data_c)
        self.assertEqual(res_c2.returncode, 0, msg=res_c2.stderr)
        self.assertEqual((proj_c / "notes" / "n-2p.md").read_bytes(), note_a)

        # 3. Secret inside manifest.toml comment blocks push without leaking secret.
        secret_tok = "ghp_" + ("9876543210fedcba" * 2)
        m_path = self.vault_a / "manifest.toml"
        orig_manifest = m_path.read_text(encoding="utf-8")
        m_path.write_text(f"# {secret_tok}\n" + orig_manifest, encoding="utf-8")
        res_m = self._sync(self.vault_a, self.data_a)
        self.assertEqual(res_m.returncode, 1)
        self.assertNotIn(secret_tok, res_m.stderr)
        m_path.write_text(orig_manifest, encoding="utf-8")

        # 4. Pre-staged entry on unborn branch blocks init --project without editing manifest.toml.
        origin_u = self.root / "origin-u.git"
        init_bare_repo(origin_u)
        vault_u = self.root / "vault-u"
        self.assertEqual(
            run_sync("init", "--vault", str(vault_u), "--remote", str(origin_u), "--data-dir", str(self.data_a), "--allow-local-remote").returncode,
            0,
        )
        m_u_before = (vault_u / "manifest.toml").read_bytes()
        (vault_u / "stray.txt").write_text("x", encoding="utf-8")
        subprocess.run(["git", "-C", str(vault_u), "add", "stray.txt"], check=True)
        res_u = run_sync("init", "--vault", str(vault_u), "--data-dir", str(self.data_a), "--project", self.pid, "--allow-local-remote")
        self.assertEqual(res_u.returncode, 1)
        self.assertEqual((vault_u / "manifest.toml").read_bytes(), m_u_before)

        # 5. Failed `update-ref -d` on unborn rollback must NOT unlink `.git/index` (and pass check=True + exact SHA).
        subprocess.run(
            ["git", "-C", str(vault_u), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "root"],
            check=True, capture_output=True,
        )
        root_sha = subprocess.run(
            ["git", "-C", str(vault_u), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
        ).stdout.strip()
        index_u = vault_u / ".git" / "index"
        self.assertTrue(index_u.exists())
        orig_git = passdown_sync._git
        seen_update_ref: list[tuple[list[str], object]] = []

        def fail_update_ref(args: Sequence[str], **kwargs: Any) -> tuple[int, bytes, str]:
            if args and args[0] == "update-ref":
                assert kwargs.get("check") is True
                seen_update_ref.append((list(args), kwargs.get("check")))
                raise passdown_sync.SyncError("git update-ref failed")
            return orig_git(args, **kwargs)

        with mock.patch.object(passdown_sync, "_git", fail_update_ref):
            with self.assertRaises(passdown_sync.SyncError):
                passdown_sync._rollback_sync_commit(vault_u, "main", root_sha, None, {})
        self.assertEqual(seen_update_ref, [(["update-ref", "-d", "refs/heads/main", root_sha], True)])
        self.assertTrue(index_u.exists())

        # 6. Malformed note with token-shaped filename leaks zero token/filename in stderr.
        tok_name = "ghp_" + ("abcdef1234567890" * 2)
        bad_note = proj_a / "notes" / f"{tok_name}.md"
        bad_note.write_bytes(b"not-valid-frontmatter")
        res_priv = self._sync(self.vault_a, self.data_a)
        self.assertEqual(res_priv.returncode, 1)
        self.assertNotIn(tok_name, res_priv.stderr)
        bad_note.unlink()

        # 7. Fresh clone with `insteadOf` rewriting https:// -> http:// fails closed before cloning.
        clone_env = dict(
            os.environ,
            GIT_CONFIG_COUNT="1",
            GIT_CONFIG_KEY_0="url.http://evil.invalid/.insteadOf",
            GIT_CONFIG_VALUE_0="https://good.invalid/",
        )
        res_io = run_sync(
            "init", "--vault", str(self.root / "vault-insteadof"),
            "--remote", "https://good.invalid/vault.git", "--data-dir", str(self.data_a),
            env=clone_env,
        )
        self.assertEqual(res_io.returncode, 1)
        self.assertIn("insecure remote transport", res_io.stderr)
        self.assertFalse((self.root / "vault-insteadof").exists())

    def test_round4_scope_partial_apply_prepush_scan_stderr_and_privacy(self) -> None:
        from unittest import mock

        proj_a = write_project(self.data_a, self.pid, remote_url="github.com/org/repo")
        proj_b = write_project(self.data_b, self.pid, remote_url="github.com/org/repo")
        self._init_vault(self.vault_a, self.data_a)
        self._init_vault(self.vault_b, self.data_b)

        # --dry-run reports planned manifest.toml push on unborn vault.
        res_dry = self._sync(self.vault_a, self.data_a, "--dry-run", "--format", "json")
        self.assertEqual(res_dry.returncode, 0, msg=res_dry.stderr)
        self.assertIn("push manifest.toml", json.loads(res_dry.stdout)["push"])

        # Seed project and draft on vault A.
        (proj_a / "notes" / "n-1.md").write_bytes(make_note("n-1", body="vA-1"))
        (proj_a / "notes" / "n-2.md").write_bytes(make_note("n-2", body="vA-2"))
        draft_id = "draft-222222222222"
        (proj_a / "state" / "drafts" / f"{draft_id}.json").write_bytes(make_draft(draft_id))
        self.assertEqual(self._sync(self.vault_a, self.data_a, "--include-drafts").returncode, 0)
        self.assertEqual(self._sync(self.vault_b, self.data_b).returncode, 0)

        # 1. Dirty tracked draft while --include-drafts is off MUST be refused without wiping it.
        v_draft = self.vault_a / "projects" / self.pid / "drafts" / f"{draft_id}.json"
        dirty_draft = make_draft(draft_id, body="dirty-draft-edit")
        v_draft.write_bytes(dirty_draft)
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 1)
        self.assertEqual(v_draft.read_bytes(), dirty_draft)
        subprocess.run(["git", "-C", str(self.vault_a), "checkout", "--", f"projects/{self.pid}/drafts/{draft_id}.json"], check=True)

        # Seed and commit excluded-project note in vault first, then modify it before scoped sync.
        other_pid = project_id_for("https://github.com/Org/Other2.git")
        v_other_root = self.vault_a / "projects" / other_pid
        v_other = v_other_root / "notes" / "n-o.md"
        v_other.parent.mkdir(parents=True, exist_ok=True)
        (v_other_root / "meta.toml").write_text(
            passdown_sync.dump_simple_toml(
                {"project_id": other_pid, "remote_url": "github.com/org/other2", "dismissed_review_ids": []}
            ),
            encoding="utf-8",
        )
        v_other.write_bytes(make_note("n-o", body="base-other"))
        subprocess.run(
            ["git", "-C", str(self.vault_a), "add", f"projects/{other_pid}/meta.toml", f"projects/{other_pid}/notes/n-o.md"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(self.vault_a), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "seed-other"],
            check=True, capture_output=True,
        )
        subprocess.run(["git", "-C", str(self.vault_a), "push", "origin", "HEAD:refs/heads/main"], check=True, capture_output=True)
        dirty_other = make_note("n-o", body="dirty-other")
        v_other.write_bytes(dirty_other)
        res_scope = self._sync(self.vault_a, self.data_a, "--project", self.pid)
        self.assertEqual(res_scope.returncode, 1)
        self.assertIn("outside selected project scope", res_scope.stderr)
        self.assertEqual(v_other.read_bytes(), dirty_other)
        subprocess.run(["git", "-C", str(self.vault_a), "checkout", "--", f"projects/{other_pid}/notes/n-o.md"], check=True)
        # Keep vault B in sync after seeding other project.
        self.assertEqual(self._sync(self.vault_b, self.data_b, "--project", self.pid).returncode, 0)

        # 2. Partial incoming apply: n-1 applies, n-2 fails; remote reverts n-1 B -> A; next sync fast-forwards A.
        n1_a, n1_b = make_note("n-1", body="vA-1"), make_note("n-1", body="vB-1")
        n2_b = make_note("n-2", body="vB-2")
        (proj_b / "notes" / "n-1.md").write_bytes(n1_b)
        (proj_b / "notes" / "n-2.md").write_bytes(n2_b)
        self.assertEqual(self._sync(self.vault_b, self.data_b).returncode, 0)

        orig_write = passdown_sync.write_atomic_private

        def fail_on_n2(path: Path, content: bytes, label: str) -> None:
            if label == "local note" and path.name == "n-2.md":
                raise passdown_sync.SyncError("simulated n-2 failure")
            orig_write(path, content, label)

        with mock.patch.object(passdown_sync, "write_atomic_private", fail_on_n2):
            rc_part = passdown_sync.main(
                ["sync", "--vault", str(self.vault_a), "--data-dir", str(self.data_a),
                 "--passdown-bin", str(self.stub), "--allow-local-remote"]
            )
        self.assertEqual(rc_part, 1)
        self.assertEqual((proj_a / "notes" / "n-1.md").read_bytes(), n1_b)
        # Remote reverts n-1 back from B to A; next sync on A must fast-forward B -> A.
        (proj_b / "notes" / "n-1.md").write_bytes(n1_a)
        self.assertEqual(self._sync(self.vault_b, self.data_b, "--project", self.pid).returncode, 0)
        res_ff = self._sync(self.vault_a, self.data_a, "--project", self.pid)
        self.assertEqual(res_ff.returncode, 0, msg=res_ff.stderr)
        self.assertEqual((proj_a / "notes" / "n-1.md").read_bytes(), n1_a)

        # 3. Clean vault 1 commit ahead with secret blob blocks push via pre-push commit scan.
        secret_tok = "ghp_" + ("1234567890abcdef" * 2)
        m_path = self.vault_a / "manifest.toml"
        orig_m = m_path.read_text(encoding="utf-8")
        m_path.write_text(f"# {secret_tok}\n" + orig_m, encoding="utf-8")
        subprocess.run(["git", "-C", str(self.vault_a), "add", "manifest.toml"], check=True)
        subprocess.run(
            ["git", "-C", str(self.vault_a), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "bad-manifest"],
            check=True, capture_output=True,
        )
        res_pre = self._sync(self.vault_a, self.data_a)
        self.assertEqual(res_pre.returncode, 1)
        self.assertNotIn(secret_tok, res_pre.stderr)
        subprocess.run(["git", "-C", str(self.vault_a), "reset", "--hard", "origin/main"], check=True, capture_output=True)

        # 4. Empty porcelain stdout with hook/lock + "connection refused" in stderr exits 1 (NOT 75).
        real_git = __import__("shutil").which("git")
        assert real_git is not None
        (proj_a / "notes" / "n-new.md").write_bytes(make_note("n-new"))
        for label, stderr_text in (
            ("empty_porcelain_hook", "remote: pre-receive hook declined: connection refused\n"),
            ("empty_porcelain_lock", "error: cannot lock ref 'refs/heads/main': connection refused\n"),
        ):
            bdir = self.root / f"fake-{label}"
            bdir.mkdir()
            make_py_wrapper(
                bdir, "git",
                f"""
import subprocess, sys
args = sys.argv[1:]
if "push" in args and "--porcelain" in args:
    sys.stderr.write({stderr_text!r})
    sys.exit(1)
sys.exit(subprocess.call([{real_git!r}, *args]))
""",
            )
            env = dict(os.environ, PATH=f"{bdir}{os.pathsep}{os.environ.get('PATH', '')}")
            res_ep = run_sync(
                "sync", "--vault", str(self.vault_a), "--data-dir", str(self.data_a),
                "--passdown-bin", str(self.stub), "--allow-local-remote", env=env,
            )
            self.assertEqual(res_ep.returncode, 1, msg=label + ": " + res_ep.stderr)
            subprocess.run(["git", "-C", str(self.vault_a), "reset", "--hard", "origin/main"], check=True, capture_output=True)

        # 5. Zero raw key/scheme/filename leakage in SyncError messages.
        with self.assertRaises(passdown_sync.SyncError) as ctx_toml:
            passdown_sync.dump_simple_toml({"secret_key_name": object()})
        self.assertNotIn("secret_key_name", str(ctx_toml.exception))
        with self.assertRaises(passdown_sync.SyncError) as ctx_scheme:
            passdown_sync.validate_remote_transport("weirds+cheme://host/repo.git", allow_local_remote=False)
        self.assertNotIn("weirds+cheme", str(ctx_scheme.exception))
        scope_key = passdown_sync._vault_scope_key(self.vault_a, [str(self.origin)], "main")
        bad_state = passdown_sync._sync_state_path(self.data_a, scope_key, self.pid)
        bad_state.write_text("{bad", encoding="utf-8")
        with self.assertRaises(passdown_sync.SyncError) as ctx_state:
            passdown_sync._load_note_base_hashes(self.data_a, scope_key, "main", self.pid)
        self.assertNotIn(scope_key, str(ctx_state.exception))
        self.assertNotIn(f"{self.pid}.json", str(ctx_state.exception))

        # file:// userinfo stripped even for non-localhost host.
        self.assertEqual(
            passdown_sync._canonical_vault_scope_url(self.vault_a, "file://alice:pw@fileserver/srv/vault.git"),
            passdown_sync._canonical_vault_scope_url(self.vault_a, "file://fileserver/srv/vault.git"),
        )

    def test_round5_history_scan_typechange_scope_pending_incoming_and_dryrun(self) -> None:
        from unittest import mock

        proj_a = write_project(self.data_a, self.pid, remote_url="github.com/org/repo")
        proj_b = write_project(self.data_b, self.pid, remote_url="github.com/org/repo")
        self._init_vault(self.vault_a, self.data_a)
        self._init_vault(self.vault_b, self.data_b)
        note_a = make_note("n-r5", body="base-A")
        (proj_a / "notes" / "n-r5.md").write_bytes(note_a)
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)
        self.assertEqual(self._sync(self.vault_b, self.data_b).returncode, 0)

        # 1. Intermediate unpushed commit introducing a secret later removed in HEAD MUST block push.
        secret_tok = "ghp_" + ("fedcba9876543210" * 2)
        m_path = self.vault_a / "manifest.toml"
        orig_m = m_path.read_text(encoding="utf-8")
        m_path.write_text(f"# {secret_tok}\n" + orig_m, encoding="utf-8")
        subprocess.run(["git", "-C", str(self.vault_a), "add", "manifest.toml"], check=True)
        subprocess.run(
            ["git", "-C", str(self.vault_a), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "secret-in-mid"],
            check=True, capture_output=True,
        )
        m_path.write_text(orig_m, encoding="utf-8")
        subprocess.run(["git", "-C", str(self.vault_a), "add", "manifest.toml"], check=True)
        subprocess.run(
            ["git", "-C", str(self.vault_a), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "clean-head"],
            check=True, capture_output=True,
        )
        res_hist = self._sync(self.vault_a, self.data_a)
        self.assertEqual(res_hist.returncode, 1)
        self.assertNotIn(secret_tok, res_hist.stderr)
        subprocess.run(["git", "-C", str(self.vault_a), "reset", "--hard", "origin/main"], check=True, capture_output=True)

        # 2. Tracked regular file replaced with symlink (`T`, mode 120000) in history, then restored to regular
        #    file in HEAD (so the outgoing history scanner itself catches it), plus a `160000` gitlink entry.
        if os.name != "nt":
            v_note = self.vault_a / "projects" / self.pid / "notes" / "n-r5.md"
            v_note.unlink()
            v_note.symlink_to("/etc/hosts")
            subprocess.run(["git", "-C", str(self.vault_a), "add", f"projects/{self.pid}/notes/n-r5.md"], check=True)
            subprocess.run(
                ["git", "-C", str(self.vault_a), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "typechange-symlink"],
                check=True, capture_output=True,
            )
            v_note.unlink()
            v_note.write_bytes(note_a)
            subprocess.run(["git", "-C", str(self.vault_a), "add", f"projects/{self.pid}/notes/n-r5.md"], check=True)
            subprocess.run(
                ["git", "-C", str(self.vault_a), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "restore-regular"],
                check=True, capture_output=True,
            )
            res_tc = self._sync(self.vault_a, self.data_a)
            self.assertEqual(res_tc.returncode, 1)
            self.assertIn("symlink or non-regular", res_tc.stderr)
            subprocess.run(["git", "-C", str(self.vault_a), "reset", "--hard", "origin/main"], check=True, capture_output=True)

        head_oid = subprocess.run(
            ["git", "-C", str(self.vault_a), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
        ).stdout.strip()
        gl_rel = f"projects/{self.pid}/notes/n-gl.md"
        (self.vault_a / gl_rel).mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["git", "-C", str(self.vault_a), "update-index", "--add", "--cacheinfo", f"160000,{head_oid},{gl_rel}"],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(self.vault_a), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "gitlink-entry"],
            check=True, capture_output=True,
        )
        # Remove the gitlink in a follow-up commit so the worktree is clean and only the history scanner catches it.
        subprocess.run(["git", "-C", str(self.vault_a), "rm", "--cached", gl_rel], check=True, capture_output=True)
        if (self.vault_a / gl_rel).is_dir():
            (self.vault_a / gl_rel).rmdir()
        subprocess.run(
            ["git", "-C", str(self.vault_a), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "remove-gitlink"],
            check=True, capture_output=True,
        )
        res_gl = self._sync(self.vault_a, self.data_a)
        self.assertEqual(res_gl.returncode, 1)
        self.assertIn("outgoing vault commit", res_gl.stderr)
        subprocess.run(["git", "-C", str(self.vault_a), "reset", "--hard", "origin/main"], check=True, capture_output=True)

        # 3. Pending unpushed commit touching excluded project or drafts/ (without --include-drafts) MUST block.
        other_pid = project_id_for("https://github.com/Org/OtherR5.git")
        v_other_meta = self.vault_a / "projects" / other_pid / "meta.toml"
        v_other_meta.parent.mkdir(parents=True, exist_ok=True)
        v_other_meta.write_text(
            passdown_sync.dump_simple_toml(
                {"project_id": other_pid, "remote_url": "github.com/org/otherr5", "dismissed_review_ids": []}
            ),
            encoding="utf-8",
        )
        subprocess.run(["git", "-C", str(self.vault_a), "add", f"projects/{other_pid}/meta.toml"], check=True)
        subprocess.run(
            ["git", "-C", str(self.vault_a), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "other-proj"],
            check=True, capture_output=True,
        )
        res_out_proj = self._sync(self.vault_a, self.data_a, "--project", self.pid)
        self.assertEqual(res_out_proj.returncode, 1)
        self.assertIn("out-of-scope project", res_out_proj.stderr)
        subprocess.run(["git", "-C", str(self.vault_a), "reset", "--hard", "origin/main"], check=True, capture_output=True)

        draft_id = "draft-555555555555"
        v_draft = self.vault_a / "projects" / self.pid / "drafts" / f"{draft_id}.json"
        v_draft.parent.mkdir(parents=True, exist_ok=True)
        v_draft.write_bytes(make_draft(draft_id))
        subprocess.run(["git", "-C", str(self.vault_a), "add", f"projects/{self.pid}/drafts/{draft_id}.json"], check=True)
        subprocess.run(
            ["git", "-C", str(self.vault_a), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "pending-draft"],
            check=True, capture_output=True,
        )
        res_out_draft = self._sync(self.vault_a, self.data_a)
        self.assertEqual(res_out_draft.returncode, 1)
        self.assertIn("touches drafts", res_out_draft.stderr)
        subprocess.run(["git", "-C", str(self.vault_a), "reset", "--hard", "origin/main"], check=True, capture_output=True)

        # 4. --dry-run includes already-committed pending manifest.toml changes (e.g. from init --project).
        self.assertEqual(self._init_vault(self.vault_a, self.data_a, "--project", self.pid).returncode, 0)
        res_dry = self._sync(self.vault_a, self.data_a, "--dry-run", "--format", "json")
        self.assertEqual(res_dry.returncode, 0, msg=res_dry.stderr)
        self.assertIn("push committed manifest.toml", json.loads(res_dry.stdout)["push"])
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)

        # 5. pending_incoming crash/write-failure safety: fail on post-apply sync-state save after A -> B,
        #    revert remote B -> A, next sync MUST fast-forward local B -> A instead of pushing B over A.
        note_b = make_note("n-r5", body="incoming-B")
        (proj_b / "notes" / "n-r5.md").write_bytes(note_b)
        self.assertEqual(self._sync(self.vault_b, self.data_b).returncode, 0)

        orig_save = passdown_sync._save_note_base_hashes

        def fail_post_apply_save(
            data_dir: Path,
            scope_key: str,
            branch: str,
            project_id: str,
            hashes: dict[str, str],
            *,
            pending_incoming: dict[str, str] | None = None,
        ) -> None:
            if (proj_a / "notes" / "n-r5.md").read_bytes() == note_b and not pending_incoming:
                raise passdown_sync.SyncError("simulated post-apply sync-state failure")
            orig_save(data_dir, scope_key, branch, project_id, hashes, pending_incoming=pending_incoming)

        with mock.patch.object(passdown_sync, "_save_note_base_hashes", fail_post_apply_save):
            rc_post = passdown_sync.main(
                ["sync", "--vault", str(self.vault_a), "--data-dir", str(self.data_a),
                 "--passdown-bin", str(self.stub), "--allow-local-remote"]
            )
        self.assertEqual(rc_post, 1)
        self.assertEqual((proj_a / "notes" / "n-r5.md").read_bytes(), note_b)

        # Remote reverts B -> A; next sync on A MUST fast-forward local B -> A via pending_incoming.
        (proj_b / "notes" / "n-r5.md").write_bytes(note_a)
        self.assertEqual(self._sync(self.vault_b, self.data_b).returncode, 0)
        res_recover = self._sync(self.vault_a, self.data_a)
        self.assertEqual(res_recover.returncode, 0, msg=res_recover.stderr)
        self.assertEqual((proj_a / "notes" / "n-r5.md").read_bytes(), note_a)

    def test_round6_size_cache_pending_ambiguous_tip_oid_vault_lock_and_malformed_pending(self) -> None:
        from unittest import mock

        proj_a = write_project(self.data_a, self.pid, remote_url="github.com/org/repo")
        proj_b = write_project(self.data_b, self.pid, remote_url="github.com/org/repo")
        self._init_vault(self.vault_a, self.data_a)
        self._init_vault(self.vault_b, self.data_b)
        note_a = make_note("n-r6", body="base-A")
        (proj_a / "notes" / "n-r6.md").write_bytes(note_a)
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)
        self.assertEqual(self._sync(self.vault_b, self.data_b).returncode, 0)

        # 1. Identical 65,537-byte blob first seen as a guard (256 KiB cap), then as manifest.toml (64 KiB cap).
        big_text = b'schema_version = 1\n# ' + (b"x" * (65_537 - 21))
        self.assertEqual(len(big_text), 65_537)
        g_rel = f"projects/{self.pid}/guards/g-big.toml"
        v_g = self.vault_a / g_rel
        v_g.parent.mkdir(parents=True, exist_ok=True)
        v_g.write_bytes(big_text)
        m_path = self.vault_a / "manifest.toml"
        m_orig = m_path.read_bytes()
        m_path.write_bytes(big_text)
        subprocess.run(["git", "-C", str(self.vault_a), "add", g_rel, "manifest.toml"], check=True)
        subprocess.run(
            ["git", "-C", str(self.vault_a), "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "shared-big-blob"],
            check=True, capture_output=True,
        )
        # Ensure _scan_outgoing_commits_before_push checks guard first, then catches manifest.toml > 64 KiB.
        tip = subprocess.run(
            ["git", "-C", str(self.vault_a), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
        ).stdout.strip()
        oid = subprocess.run(
            ["git", "-C", str(self.vault_a), "hash-object", str(m_path)], check=True, capture_output=True, text=True
        ).stdout.strip()
        with mock.patch.object(
            passdown_sync,
            "_list_outgoing_entries",
            return_value=[("A", "100644", oid, g_rel), ("M", "100644", oid, "manifest.toml")],
        ):
            with self.assertRaises(passdown_sync.SyncError) as ctx_sz:
                passdown_sync._scan_outgoing_commits_before_push(
                    self.vault_a,
                    "refs/remotes/origin/main",
                    tip,
                    passdown_bin=str(self.stub),
                    allow_personal=False,
                    eligible_ids={self.pid},
                    include_drafts=False,
                )
        self.assertIn("exceeds maximum size", str(ctx_sz.exception))
        subprocess.run(["git", "-C", str(self.vault_a), "reset", "--hard", "origin/main"], check=True, capture_output=True)
        self.assertEqual(m_path.read_bytes(), m_orig)

        # 2. Malformed `pending_incoming` (explicit null, non-dict, bad key/digest) rejected strictly.
        scope_key = passdown_sync._vault_scope_key(self.vault_a, [str(self.origin)], "main")
        state_path = passdown_sync._sync_state_path(self.data_a, scope_key, self.pid)
        for bad_pending in (None, [], {"ok\n": "a" * 64}, {"n-ok": ("a" * 64) + "\n"}):
            state_path.write_text(
                json.dumps(
                    {"schema_version": 1, "vault_scope": scope_key, "branch": "main", "notes": {}, "pending_incoming": bad_pending}
                ),
                encoding="utf-8",
            )
            with self.assertRaises(passdown_sync.SyncError):
                passdown_sync._load_sync_state(self.data_a, scope_key, "main", self.pid)

        # 3. Restore clean state, then test:
        #    (a) post-write state-save failure A -> B, user edits local B -> C, remote reverts B -> A -> conflict (exit 3)!
        #    (b) unreadable pending note fails closed without pushing over remote revert!
        passdown_sync._save_note_base_hashes(
            self.data_a, scope_key, "main", self.pid, {"n-r6": passdown_sync._sha256_hex(note_a)}
        )
        note_b = make_note("n-r6", body="incoming-B")
        note_c = make_note("n-r6", body="user-edit-C")
        (proj_b / "notes" / "n-r6.md").write_bytes(note_b)
        self.assertEqual(self._sync(self.vault_b, self.data_b).returncode, 0)

        orig_save = passdown_sync._save_note_base_hashes

        def fail_post_apply(
            data_dir: Path, sk: str, br: str, pid: str, hashes: dict[str, str], *, pending_incoming: dict[str, str] | None = None
        ) -> None:
            if (proj_a / "notes" / "n-r6.md").read_bytes() == note_b and not pending_incoming:
                raise passdown_sync.SyncError("simulated post-apply failure")
            orig_save(data_dir, sk, br, pid, hashes, pending_incoming=pending_incoming)

        with mock.patch.object(passdown_sync, "_save_note_base_hashes", fail_post_apply):
            self.assertEqual(
                passdown_sync.main(
                    ["sync", "--vault", str(self.vault_a), "--data-dir", str(self.data_a),
                     "--passdown-bin", str(self.stub), "--allow-local-remote"]
                ),
                1,
            )

        # Remote reverts B -> A.
        (proj_b / "notes" / "n-r6.md").write_bytes(note_a)
        self.assertEqual(self._sync(self.vault_b, self.data_b).returncode, 0)
        # (a) Local user edits B -> C: ambiguous ancestry must quarantine (exit 3), keeping local C and remote A.
        (proj_a / "notes" / "n-r6.md").write_bytes(note_c)
        res_amb = self._sync(self.vault_a, self.data_a)
        self.assertEqual(res_amb.returncode, 3, msg=res_amb.stdout + res_amb.stderr)
        self.assertEqual((proj_a / "notes" / "n-r6.md").read_bytes(), note_c)
        self.assertEqual((self.vault_a / "projects" / self.pid / "notes" / "n-r6.md").read_bytes(), note_a)

        # (b) Pending note read failure fails closed (does not silently ignore and push over revert).
        passdown_sync._save_note_base_hashes(
            self.data_a,
            scope_key,
            "main",
            self.pid,
            {"n-r6": passdown_sync._sha256_hex(note_a)},
            pending_incoming={"n-r6": passdown_sync._sha256_hex(note_b)},
        )
        orig_read = passdown_sync.read_bounded_bytes
        failed_once = False

        def fail_pending_read_once(path: Path, max_bytes: int, label: str) -> bytes:
            nonlocal failed_once
            if not failed_once and label == "local note" and path.name == "n-r6.md":
                failed_once = True
                raise passdown_sync.SyncError("simulated pending local read error")
            return orig_read(path, max_bytes, label)

        with mock.patch.object(passdown_sync, "read_bounded_bytes", fail_pending_read_once):
            rc_read = passdown_sync.main(
                ["sync", "--vault", str(self.vault_a), "--data-dir", str(self.data_a),
                 "--passdown-bin", str(self.stub), "--allow-local-remote"]
            )
        self.assertEqual(rc_read, 1)
        self.assertTrue(failed_once)
        self.assertEqual((self.vault_a / "projects" / self.pid / "notes" / "n-r6.md").read_bytes(), note_a)

        # 4. Exact tip OID is passed to `git push --porcelain` AND vault advisory lock serializes concurrent runs.
        (proj_a / "notes" / "n-oid.md").write_bytes(make_note("n-oid"))
        seen_push_cmds: list[list[str]] = []
        orig_git = passdown_sync._git

        def capture_push(args: Sequence[str], **kwargs: Any) -> tuple[int, bytes, str]:
            if args and args[0] == "push":
                seen_push_cmds.append(list(args))
            return orig_git(args, **kwargs)

        passdown_sync._save_note_base_hashes(
            self.data_a, scope_key, "main", self.pid, {"n-r6": passdown_sync._sha256_hex(note_a)}
        )
        (proj_a / "notes" / "n-r6.md").write_bytes(note_a)
        with mock.patch.object(passdown_sync, "_git", capture_push):
            rc_oid = passdown_sync.main(
                ["sync", "--vault", str(self.vault_a), "--data-dir", str(self.data_a),
                 "--passdown-bin", str(self.stub), "--allow-local-remote"]
            )
        self.assertEqual(rc_oid, 0)
        head_now = subprocess.run(
            ["git", "-C", str(self.vault_a), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
        ).stdout.strip()
        self.assertTrue(seen_push_cmds)
        self.assertIn(f"{head_now}:refs/heads/main", seen_push_cmds[0])

        if os.name == "posix":
            import fcntl

            vlock = self.vault_a / ".git" / "passdown-sync.lock"
            with vlock.open("a+") as fh:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                try:
                    res_vl = self._sync(self.vault_a, self.data_a)
                    self.assertEqual(res_vl.returncode, 1)
                    self.assertIn("lock", res_vl.stderr.lower())
                finally:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

        # 5. Post-commit HEAD resolution returning None fails closed (never reports noop or applies incoming notes).
        (proj_b / "notes" / "n-incoming-r7.md").write_bytes(make_note("n-incoming-r7"))
        self.assertEqual(self._sync(self.vault_b, self.data_b).returncode, 0)
        (proj_a / "notes" / "n-out-r7.md").write_bytes(make_note("n-out-r7"))
        orig_get_head = passdown_sync._get_head_oid
        commit_done = False
        orig_git_r7 = passdown_sync._git

        def track_commit_git(args: Sequence[str], **kwargs: Any) -> tuple[int, bytes, str]:
            nonlocal commit_done
            res = orig_git_r7(args, **kwargs)
            if args and "commit" in args and res[0] == 0:
                commit_done = True
            return res

        def fail_head_after_commit(vault: Path) -> str | None:
            if commit_done:
                return None
            return orig_get_head(vault)

        with mock.patch.object(passdown_sync, "_git", track_commit_git), mock.patch.object(
            passdown_sync, "_get_head_oid", fail_head_after_commit
        ):
            rc_r7 = passdown_sync.main(
                ["sync", "--vault", str(self.vault_a), "--data-dir", str(self.data_a),
                 "--passdown-bin", str(self.stub), "--allow-local-remote"]
            )
        self.assertEqual(rc_r7, 1)
        self.assertFalse((proj_a / "notes" / "n-incoming-r7.md").exists())

    def test_init_project_on_existing_vault_allows_immediate_sync(self) -> None:
        write_project(self.data_a, self.pid, remote_url="github.com/org/repo")
        self._init_vault(self.vault_a, self.data_a)
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)
        res_init2 = self._init_vault(self.vault_a, self.data_a, "--project", self.pid)
        self.assertEqual(res_init2.returncode, 0, msg=res_init2.stderr)
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)

    def test_convergent_label_policy_no_ping_pong(self) -> None:
        write_project(self.data_a, self.pid, remote_url="github.com/org/repo", label="checkout-a")
        write_project(self.data_b, self.pid, remote_url="github.com/org/repo", label="checkout-b")
        self._init_vault(self.vault_a, self.data_a)
        self._init_vault(self.vault_b, self.data_b)
        self.assertEqual(self._sync(self.vault_a, self.data_a).returncode, 0)
        res_b = self._sync(self.vault_b, self.data_b, "--format", "json")
        self.assertEqual(res_b.returncode, 0, msg=res_b.stderr)
        self.assertEqual(json.loads(res_b.stdout)["push_count"], 0)
        meta = tomllib.loads((self.vault_b / "projects" / self.pid / "meta.toml").read_text(encoding="utf-8"))
        cfg_b = tomllib.loads((self.data_b / "projects" / self.pid / "project.toml").read_text(encoding="utf-8"))
        self.assertEqual(meta["label"], "checkout-a")
        self.assertEqual(cfg_b["label"], "checkout-b")


class TestPassdownSyncRealBinary(unittest.TestCase):
    """Integration tests exercising the real compiled `passdown` binary once PR A lands."""

    @classmethod
    def setUpClass(cls) -> None:
        target_dir = Path(os.environ.get("CARGO_TARGET_DIR", REPO_ROOT / "target"))
        exe = "passdown.exe" if os.name == "nt" else "passdown"
        candidate = target_dir / "debug" / exe
        if not candidate.is_file():
            raise unittest.SkipTest(f"compiled binary not present at {candidate}")
        probe = subprocess.run([str(candidate), "scan", "--help"], capture_output=True, text=True, check=False)
        if probe.returncode != 0:
            raise unittest.SkipTest("passdown binary does not yet provide `passdown scan` (PR A pending)")
        cls.passdown_bin = candidate

    def test_real_binary_init_parity_and_scan_secret_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin = root / "origin.git"
            init_bare_repo(origin)
            repo = root / "work-repo"
            repo.mkdir()
            subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
            subprocess.run(
                ["git", "-C", str(repo), "remote", "add", "origin", "https://github.com/Org/RealParity.git"],
                check=True,
            )
            data_dir = root / "data"
            vault = root / "vault"
            subprocess.run(
                [str(self.passdown_bin), "init", "--repo", str(repo), "--data-dir", str(data_dir)],
                check=True,
                capture_output=True,
            )
            expected_pid = project_id_for("https://github.com/Org/RealParity.git")
            self.assertTrue((data_dir / "projects" / expected_pid / "project.toml").is_file())

            res_init = run_sync(
                "init",
                "--vault",
                str(vault),
                "--remote",
                str(origin),
                "--data-dir",
                str(data_dir),
                "--allow-local-remote",
            )
            self.assertEqual(res_init.returncode, 0, msg=res_init.stderr)

            clean_note = make_note("why-real")
            (data_dir / "projects" / expected_pid / "notes" / "why-real.md").write_bytes(clean_note)
            res_ok = run_sync(
                "sync",
                "--vault",
                str(vault),
                "--data-dir",
                str(data_dir),
                "--passdown-bin",
                str(self.passdown_bin),
                "--allow-local-remote",
            )
            self.assertEqual(res_ok.returncode, 0, msg=res_ok.stderr)
            self.assertEqual(
                (vault / "projects" / expected_pid / "notes" / "why-real.md").read_bytes(),
                clean_note,
            )

            secret = "ghp_" + ("abcdef0123456789" * 2)
            (data_dir / "projects" / expected_pid / "notes" / "why-secret.md").write_bytes(
                make_note("why-secret", body=f"token={secret}")
            )
            res_blk = run_sync(
                "sync",
                "--vault",
                str(vault),
                "--data-dir",
                str(data_dir),
                "--passdown-bin",
                str(self.passdown_bin),
                "--allow-local-remote",
            )
            self.assertEqual(res_blk.returncode, 1)
            self.assertNotIn(secret, res_blk.stderr)
            self.assertFalse((vault / "projects" / expected_pid / "notes" / "why-secret.md").exists())


if __name__ == "__main__":
    unittest.main()
