#!/usr/bin/env python3
"""Zero-infra private Git vault sync for Passdown (stdlib Python 3 only).

Runs strictly outside `src/` so the core Passdown binary remains offline with
zero subprocesses. Syncs portable per-project Passdown state between a local
`PASSDOWN_DATA_DIR` and a dedicated private Git vault checked out outside
`PASSDOWN_DATA_DIR`, project `.passdown/` directories, and repository `.git`
directories.

Note: on Windows, `os.O_NOFOLLOW` and `fcntl.flock` are unavailable; symlink
checks fall back to `lstat` and advisory locking uses best-effort `msvcrt`.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import errno
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from collections.abc import Sequence
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
MAX_PROJECT_CONFIG_BYTES = 64 * 1024
MAX_MANIFEST_BYTES = 64 * 1024
MAX_META_BYTES = 64 * 1024
MAX_NOTE_BYTES = 1024 * 1024
MAX_GUARD_BYTES = 256 * 1024
MAX_DRAFT_BYTES = 256 * 1024
MAX_SCAN_OUTPUT_BYTES = 512 * 1024
MAX_GIT_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_STDERR_BYTES = 128 * 1024
MAX_BACKUP_SNAPSHOTS = 5
MAX_DISMISSED_IDS = 1024
LOCK_TIMEOUT_SECS = 0.5
GIT_TIMEOUT_SECS = 60
SCAN_TIMEOUT_SECS = 30
READ_CHUNK_BYTES = 8192
EX_TEMPFAIL = 75
EXIT_CONFLICT = 3

PROJECT_ID_HEX_LEN = 16
_PROJECT_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_SAFE_NOTE_ID_RE = re.compile(r"^[a-z0-9_][a-z0-9_-]{0,63}$")
_SAFE_DRAFT_ID_RE = re.compile(r"^draft-[a-z0-9_-]{1,58}$")
_SCP_REMOTE_RE = re.compile(r"^[A-Za-z0-9._-]+@(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+):.+$")
_STAGED_PATH_RE = re.compile(
    r"^(?:manifest\.toml|projects/[0-9a-f]{16}/(?:"
    r"meta\.toml|"
    r"notes/[a-z0-9_][a-z0-9_-]{0,63}\.md|"
    r"guards/[a-z0-9_][a-z0-9_-]{0,63}\.toml|"
    r"drafts/draft-[a-z0-9_-]{1,58}\.json"
    r"))$"
)
_BACKUP_NAME_RE = re.compile(r"^\d{8}T\d{6}Z-\d{3,}$")
_MAC_PRIVATE_ALIASES = ("/var", "/tmp", "/etc")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_LOCK_FILE_NAME = ".passdown.lock"
_EXCLUDED_STATE_NAMES = frozenset(
    {
        ".passdown.lock",
        "events.jsonl",
        "events.jsonl.corrupt",
        "deliveries.json",
        "external_receipts.json",
        "hooks_seen.json",
        "guard_stats.json",
        "hub.html",
    }
)
_STATUS_RANK = {"active": 0, "wrong": 1, "withdrawn": 2}
_TERMINAL_DRAFT_STATUSES = frozenset({"approved", "dismissed"})
_VALID_DRAFT_STATUSES = frozenset({"pending", "approved", "dismissed"})
_GUARD_MODE_RANK = {"warn": 0, "block": 1}

_OFFLINE_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pat, re.IGNORECASE)
    for pat in (
        r"could not resolve host",
        r"temporary failure in name resolution",
        r"name or service not known",
        r"nodename nor servname provided",
        r"connection refused",
        r"connection timed out",
        r"operation timed out",
        r"network is unreachable",
        r"no route to host",
        r"host is unreachable",
        r"failed to connect",
        r"couldn't connect to server",
        r"unable to connect",
        r"kex_exchange_identification",
        r"connection closed by remote host",
        r"connection reset by peer",
        r"broken pipe",
        r"ssh: connect to host .+ port \d+: (?:connection|network|no route|operation|resource)",
        r"could not read from remote repository.*(?:network|timed out|resolve|refused)",
        r"unable to access .*: (?:failed to connect|could not resolve|couldn't connect|operation timed out|recv failure|empty reply)",
    )
)

_NON_OFFLINE_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pat, re.IGNORECASE)
    for pat in (
        r"permission denied",
        r"authentication failed",
        r"invalid username or password",
        r"repository not found",
        r"does not appear to be a git repository",
        r"fatal: '.*' does not appear to be a git repository",
        r"requested url returned error: 40[134]",
        r"host key verification failed",
    )
)

_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.DOTALL),
        "[redacted-pem-block]",
    ),
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*", re.DOTALL), "[redacted-pem-block]"),
    (re.compile(r"-----BEGIN [A-Z0-9 ]+-----"), "[redacted-pem]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{12,}\b"), "[redacted-token]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{12,}\b"), "[redacted-token]"),
    (re.compile(r"\b(?:sk-ant-|sk-|sk_live_|rk_live_)[A-Za-z0-9_-]{8,}\b"), "[redacted-token]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[redacted-token]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{8,}\b"), "[redacted-token]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "[redacted-token]"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{8,}"), "Bearer [redacted-token]"),
    (
        re.compile(
            r"""(?i)(\b[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY)\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;}\]]+)"""
        ),
        r"\1[redacted]",
    ),
    (re.compile(r"(?i)[a-z][a-z0-9+.-]*://[^/\s@]+@"), "[redacted-auth]://"),
    (re.compile(r"(?i)[A-Z]:[\\/]+Users[\\/]+[^\\/\s'\"]+"), r"C:\\Users\\[redacted]"),
    (re.compile(r"/(?:home|Users)/[^/\s'\"]+"), "/home/[redacted]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[redacted-email]"),
)

_STRIPPED_ENV_KEYS = frozenset(
    {
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_NAMESPACE",
        "GIT_EXTERNAL_DIFF",
        "GIT_PAGER",
        "PAGER",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "BASH_ENV",
        "ENV",
    }
)


class SyncError(RuntimeError):
    """Fail-closed operational, validation, or security error."""


class OfflineError(RuntimeError):
    """Remote repository could not be reached due to network/DNS/connect failure."""


class LockTimeoutError(SyncError):
    """Timed out waiting for advisory `.passdown.lock`."""


@dataclasses.dataclass(frozen=True)
class FileAction:
    kind: str  # "note" | "guard" | "draft" | "meta" | "project_toml"
    project_id: str
    item_id: str
    direction: str  # "push" | "apply" | "conflict"
    rel_vault: str | None
    local_path: Path | None
    vault_path: Path | None
    conflict_path: Path | None
    content: bytes
    overwrite_local: bool = False
    scan_kind: str = "text"  # "note" | "draft" | "text"
    scan_content: bytes | None = None
    summary: str = ""


def redact_diagnostic(text: str, limit: int = 240) -> str:
    """Strip control chars, redact tokens/credentials/PII/home paths, and cap length."""
    cleaned = "".join(ch if ch in ("\n", "\t") or ord(ch) >= 32 else " " for ch in text)
    for pat, repl in _REDACT_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    cleaned = cleaned.replace("\r", " ").replace("\n", " ").strip()
    return cleaned if len(cleaned) <= limit else cleaned[:limit] + "..."


def redact_remote_url(raw: str) -> str:
    """Strip any embedded userinfo from a URL before printing diagnostics."""
    trimmed = raw.strip()
    if "://" in trimmed:
        scheme, rest = trimmed.split("://", 1)
        if "/" in rest:
            authority, path = rest.split("/", 1)
            suffix = "/" + path
        else:
            authority, suffix = rest, ""
        if "@" in authority:
            authority = authority.rsplit("@", 1)[1]
        return redact_diagnostic(f"{scheme}://{authority}{suffix}", 160)
    return redact_diagnostic(trimmed, 160)


# ---------------------------------------------------------------------------
# Remote URL normalization & project_id parity with src/project.rs
# ---------------------------------------------------------------------------


def _split_url_scheme(raw: str) -> tuple[str, str] | None:
    idx = raw.find("://")
    if idx < 0:
        return None
    scheme = raw[:idx]
    if not scheme or not all(
        ch.isascii() and (ch.isalnum() or ch in "+-.") for ch in scheme
    ):
        return None
    return scheme, raw[idx + 3 :]


def _is_windows_drive_path(raw: str) -> bool:
    return len(raw) >= 2 and raw[0].isascii() and raw[0].isalpha() and raw[1] == ":"


def _is_unc_path(raw: str) -> bool:
    return raw.startswith("\\\\") or (
        raw.startswith("//") and len(raw) > 2 and raw[2] != "/"
    )


def _strip_prefix_ignore_ascii_case(s: str, prefix: str) -> str | None:
    if len(s) >= len(prefix) and s[: len(prefix)].lower() == prefix.lower():
        return s[len(prefix) :]
    return None


def _strip_trailing_git_and_slashes(s: str) -> str:
    without_slashes = s.rstrip("/")
    without_git = without_slashes[:-4] if without_slashes.endswith(".git") else without_slashes
    return without_git.rstrip("/")


def _clean_slash_segments(rest: str, *, is_abs: bool) -> list[str]:
    parts: list[str] = []
    for seg in rest.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts and parts[-1] != "..":
                parts.pop()
            elif not is_abs:
                parts.append("..")
        else:
            parts.append(seg)
    if parts and parts[-1].endswith(".git"):
        stripped = parts[-1][:-4]
        if stripped:
            parts[-1] = stripped
        else:
            parts.pop()
    return parts


def _strip_windows_verbatim_prefix(slash_path: str) -> str:
    if slash_path.startswith("//?/"):
        after_q = slash_path[4:]
        if after_q[:4].lower() == "unc/":
            return "//" + after_q[4:]
        if _is_windows_drive_path(after_q):
            return after_q
    return slash_path


def _normalize_windows_drive_path(raw: str) -> str:
    slash_norm = raw.replace("\\", "/")
    if len(slash_norm) < 2:
        return _strip_trailing_git_and_slashes(slash_norm)
    drive = slash_norm[:2]
    rest = slash_norm[2:]
    is_abs = rest.startswith("/")
    joined = "/".join(_clean_slash_segments(rest, is_abs=is_abs))
    return f"{drive}/{joined}" if is_abs else f"{drive}{joined}"


def _normalize_unc_path(raw: str) -> str:
    slash_norm = _strip_windows_verbatim_prefix(raw.replace("\\", "/"))
    if _is_windows_drive_path(slash_norm):
        return _normalize_windows_drive_path(slash_norm)
    rest = slash_norm.lstrip("/")
    return "//" + "/".join(_clean_slash_segments(rest, is_abs=True))


def _normalize_lexically(path_str: str) -> str:
    is_abs = path_str.startswith("/")
    parts: list[str] = []
    for seg in path_str.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts and parts[-1] != "..":
                parts.pop()
            elif not is_abs:
                parts.append("..")
        else:
            parts.append(seg)
    if is_abs:
        return "/" + "/".join(parts)
    return "/".join(parts) if parts else "."


def _normalize_local_fs_path(raw: str, base_dir: Path | None) -> str:
    slash_norm = raw.replace("\\", "/") if "\\" in raw else raw
    if slash_norm.startswith("~/"):
        parts = _clean_slash_segments(slash_norm[2:], is_abs=False)
        return "~" if not parts else "~/" + "/".join(parts)

    is_abs = slash_norm.startswith("/") or _is_windows_drive_path(slash_norm)
    if is_abs:
        if os.path.exists(slash_norm):
            resolved_str = os.path.realpath(slash_norm)
        else:
            resolved_str = _normalize_lexically(slash_norm)
    elif base_dir is not None:
        eff_base = os.path.realpath(str(base_dir)) if base_dir.exists() else str(base_dir)
        joined = eff_base.rstrip("/") + "/" + slash_norm
        resolved_str = os.path.realpath(joined) if os.path.exists(joined) else _normalize_lexically(joined)
    else:
        resolved_str = _normalize_lexically(slash_norm)

    if os.sep == "\\":
        resolved_str = resolved_str.replace("\\", "/")
    resolved_str = _strip_windows_verbatim_prefix(resolved_str)
    if _is_windows_drive_path(resolved_str):
        return _normalize_windows_drive_path(resolved_str)
    if _is_unc_path(resolved_str):
        return _normalize_unc_path(resolved_str)
    stripped = _strip_trailing_git_and_slashes(resolved_str)
    if resolved_str.startswith("/"):
        return stripped if stripped else "/"
    if not stripped:
        return "."
    if (
        base_dir is None
        and not stripped.startswith(("../", "./"))
        and stripped not in (".", "..")
    ):
        return f"./{stripped}"
    return stripped


def _split_host_and_port(host_port: str) -> tuple[str, str | None]:
    if host_port.startswith("["):
        close = host_port.find("]")
        if close >= 0:
            host = host_port[: close + 1]
            after = host_port[close + 1 :]
            if after.startswith(":"):
                return host, after[1:]
            return host, None
    if ":" in host_port:
        host, port = host_port.rsplit(":", 1)
        if ":" not in host and (port == "" or (port.isascii() and port.isdigit())):
            return host, port
    return host_port, None


def _strip_default_port(scheme_lower: str, host_port: str) -> str:
    default_port = {"ssh": "22", "https": "443", "http": "80"}.get(scheme_lower)
    host, port = _split_host_and_port(host_port)
    host_lower = host.lower()
    if port and port != default_port:
        return f"{host_lower}:{port}"
    return host_lower


def _format_normalized_host_path(host: str, path: str) -> str:
    host_lower = host.lower()
    trimmed_path = path.lstrip("/").lower()
    clean_path = _strip_trailing_git_and_slashes(trimmed_path)
    return host_lower if not clean_path else f"{host_lower}/{clean_path}"


def _normalize_scheme_url(scheme: str, rest: str) -> str:
    scheme_lower = scheme.lower()
    slash = rest.find("/")
    if slash >= 0:
        authority, path = rest[:slash], rest[slash + 1 :]
    else:
        authority, path = rest, ""
    at = authority.rfind("@")
    host_port = authority[at + 1 :] if at >= 0 else authority
    return _format_normalized_host_path(_strip_default_port(scheme_lower, host_port), path)


def _normalize_file_url(rest: str, base_dir: Path | None) -> str:
    if not rest:
        return ""
    after_lh = _strip_prefix_ignore_ascii_case(rest, "localhost/")
    if after_lh is not None:
        path_part = "/" + after_lh
    elif rest.lower() == "localhost":
        path_part = "/"
    else:
        path_part = rest

    if path_part.startswith("/") and _is_windows_drive_path(path_part[1:]):
        return _normalize_windows_drive_path(path_part[1:])
    if _is_windows_drive_path(path_part):
        return _normalize_windows_drive_path(path_part)
    if (
        path_part.startswith(("/", "./", "../", ".\\", "..\\"))
        or path_part in (".", "..")
    ):
        return _normalize_local_fs_path(path_part, base_dir)
    return _normalize_unc_path("//" + path_part)


def _split_scp_url(raw: str) -> tuple[str, str, str]:
    """Return ('scp', host, path), ('host_port_path', '', ''), or ('not_scp', '', '')."""
    open_bracket = raw.find("[")
    if open_bracket >= 0:
        close_rel = raw[open_bracket:].find("]")
        if close_rel < 0:
            return "not_scp", "", ""
        close_bracket = open_bracket + close_rel
        rel_colon = raw[close_bracket + 1 :].find(":")
        if rel_colon < 0:
            return "not_scp", "", ""
        colon = close_bracket + 1 + rel_colon
    else:
        colon = raw.find(":")
        if colon < 0:
            return "not_scp", "", ""

    before = raw[:colon]
    after = raw[colon + 1 :]
    if not before or "/" in before or "\\" in before:
        return "not_scp", "", ""
    at = before.rfind("@")
    if at >= 0:
        has_userinfo = True
        host = before[at + 1 :]
    else:
        has_userinfo = False
        host = before
    if not host:
        return "not_scp", "", ""
    if not has_userinfo and len(host) == 1 and host.isascii() and host.isalpha():
        return "not_scp", "", ""
    if not has_userinfo:
        first_segment = after.split("/", 1)[0]
        if first_segment and first_segment.isascii() and first_segment.isdigit():
            return "host_port_path", "", ""
    return "scp", host, after


def _is_local_fs_path(raw: str) -> bool:
    if (
        raw in (".", "..")
        or raw.startswith(("/", "./", "../", ".\\", "..\\", "~/", "~\\"))
        or "\\" in raw
    ):
        return True
    without_slashes = raw.rstrip("/")
    _, ext = os.path.splitext(without_slashes)
    has_git_suffix = without_slashes.lower() == ".git" or ext.lower() == ".git"
    if has_git_suffix:
        if "/" not in without_slashes:
            return True
        first = without_slashes.split("/", 1)[0]
        return (
            "." not in first
            and ":" not in first
            and not first.startswith("[")
            and first.lower() != "localhost"
        )
    return False


def normalize_remote_url(raw: str, base_dir: Path | None = None) -> str:
    """Canonicalize a remote URL identically to `src/project.rs`."""
    trimmed = raw.strip()
    if not trimmed:
        return ""
    scheme_pair = _split_url_scheme(trimmed)
    if scheme_pair is not None:
        scheme, rest = scheme_pair
        if scheme.lower() == "file":
            return _normalize_file_url(rest, base_dir)
        return _normalize_scheme_url(scheme, rest)
    if _is_windows_drive_path(trimmed):
        return _normalize_windows_drive_path(trimmed)
    if _is_unc_path(trimmed):
        return _normalize_unc_path(trimmed)
    kind, host, path = _split_scp_url(trimmed)
    if kind == "scp":
        return _format_normalized_host_path(host, path)
    if kind == "host_port_path":
        return _strip_trailing_git_and_slashes(trimmed.lower())
    if _is_local_fs_path(trimmed):
        return _normalize_local_fs_path(trimmed, base_dir)
    return _strip_trailing_git_and_slashes(trimmed.lower())


def compute_project_id_from_remote(remote_url: str) -> str | None:
    """Return `sha256("remote:<normalized>")[:16]` matching `src/project.rs`."""
    normalized = normalize_remote_url(remote_url)
    if not normalized:
        return None
    digest = hashlib.sha256(f"remote:{normalized}".encode("utf-8")).hexdigest()
    return digest[:PROJECT_ID_HEX_LEN]


# ---------------------------------------------------------------------------
# Filesystem safety, atomic I/O, locking, and TOML writer
# ---------------------------------------------------------------------------


def _is_macos_private_alias(path_str: str) -> bool:
    if sys.platform != "darwin" or path_str not in _MAC_PRIVATE_ALIASES:
        return False
    try:
        return os.path.realpath(path_str) == os.path.join("/private", path_str.lstrip("/"))
    except OSError:
        return False


def assert_no_symlink_components(
    path: Path, label: str, *, allow_missing_tail: bool = False
) -> None:
    """Reject traversal segments and symlinked components along `path`."""
    raw = str(path)
    if not raw or "\x00" in raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise SyncError(f"invalid control characters in {label}")
    if any(seg == ".." for seg in re.split(r"[\\/]+", raw)):
        raise SyncError(f"path traversal rejected in {label}")
    abs_path = Path(os.path.abspath(raw))
    current = Path(abs_path.anchor) if abs_path.anchor else Path(".")
    parts = abs_path.parts[1:] if abs_path.anchor else abs_path.parts
    missing_seen = False
    for part in parts:
        current = current / part
        if missing_seen:
            continue
        try:
            st = os.lstat(current)
        except FileNotFoundError as exc:
            if allow_missing_tail:
                missing_seen = True
                continue
            raise SyncError(f"{label} does not exist") from exc
        except OSError as exc:
            raise SyncError(f"cannot inspect {label}") from exc
        if stat.S_ISLNK(st.st_mode) and not _is_macos_private_alias(str(current)):
            raise SyncError(f"symlink component refused in {label}")


def _resolve_canonical_path(path: Path, label: str, *, allow_missing_tail: bool) -> Path:
    assert_no_symlink_components(path, label, allow_missing_tail=allow_missing_tail)
    try:
        return Path(os.path.realpath(os.path.abspath(str(path))))
    except OSError as exc:
        raise SyncError(f"cannot resolve {label}") from exc


def resolve_data_dir(override: Path | None) -> Path:
    """Resolve Passdown data dir with exact precedence of `src/project.rs`."""
    if override is not None and str(override).strip():
        return override
    env_dir = os.environ.get("PASSDOWN_DATA_DIR", "")
    if env_dir.strip():
        return Path(env_dir)
    xdg = os.environ.get("XDG_DATA_HOME", "")
    if xdg.strip():
        candidate = Path(xdg)
        if candidate.is_absolute():
            return candidate / "passdown"
    if sys.platform == "darwin":
        home = os.environ.get("HOME", "")
        if home.strip():
            return Path(home) / "Library/Application Support/passdown"
    elif os.name == "nt":
        for key in ("LOCALAPPDATA", "APPDATA"):
            val = os.environ.get(key, "")
            if val.strip():
                return Path(val) / "passdown"
        home = os.environ.get("HOME", "")
        if home.strip():
            return Path(home) / ".local/share/passdown"
    else:
        home = os.environ.get("HOME", "")
        if home.strip():
            return Path(home) / ".local/share/passdown"
    raise SyncError("could not determine Passdown data directory")


def _paths_overlap(a: Path, b: Path) -> bool:
    try:
        a.relative_to(b)
        return True
    except ValueError:
        pass
    try:
        b.relative_to(a)
        return True
    except ValueError:
        return False


def validate_vault_boundaries(vault: Path, data_dir: Path, *, allow_missing_vault: bool) -> tuple[Path, Path]:
    """Ensure vault and data_dir are disjoint and outside `.passdown/` and repo `.git`."""
    vault_res = _resolve_canonical_path(vault, "vault path", allow_missing_tail=allow_missing_vault)
    data_res = _resolve_canonical_path(data_dir, "data directory", allow_missing_tail=True)

    if _paths_overlap(vault_res, data_res):
        raise SyncError("vault path and PASSDOWN_DATA_DIR must not overlap")
    if ".passdown" in vault_res.parts:
        raise SyncError("vault path must not be inside a .passdown directory")
    if ".git" in vault_res.parts:
        raise SyncError("vault path must not be inside or equal to a .git directory")

    # Refuse nesting the vault inside another repository's working tree.
    for ancestor in vault_res.parents:
        dot_git = ancestor / ".git"
        try:
            os.lstat(dot_git)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise SyncError("cannot inspect vault parent for git repository overlap") from exc
        raise SyncError("vault path must not be nested inside another git repository")

    # If vault exists, ensure vault/.git is a real directory (not a symlink or gitdir file).
    if vault_res.exists():
        if not vault_res.is_dir():
            raise SyncError("vault path must be a directory")
        vault_git = vault_res / ".git"
        try:
            st = os.lstat(vault_git)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise SyncError("cannot inspect vault .git entry") from exc
        else:
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise SyncError("vault .git must be a real directory (not a symlink or worktree file)")

    return vault_res, data_res


def _ensure_private_dir(path: Path, label: str) -> None:
    assert_no_symlink_components(path, label, allow_missing_tail=True)
    abs_path = Path(os.path.abspath(str(path)))
    current = Path(abs_path.anchor) if abs_path.anchor else Path(".")
    for part in abs_path.parts[1:] if abs_path.anchor else abs_path.parts:
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            current.mkdir(mode=0o700)
            if os.name == "posix":
                os.chmod(current, 0o700)
            continue
        except OSError as exc:
            raise SyncError(f"cannot create {label}") from exc
        if stat.S_ISLNK(st.st_mode) and _is_macos_private_alias(str(current)):
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise SyncError(f"refusing symlinked or non-directory {label}")


def _set_dir_private_leaf(path: Path) -> None:
    if os.name == "posix":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass


def read_bounded_bytes(path: Path, max_bytes: int, label: str) -> bytes:
    """Open with `O_NOFOLLOW` on POSIX, reject non-regular files, and bound size."""
    assert_no_symlink_components(path, label, allow_missing_tail=False)
    flags = os.O_RDONLY | _O_NOFOLLOW
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SyncError(f"{label} must not be a symlink") from exc
        raise SyncError(f"failed to open {label}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SyncError(f"{label} must be a regular file")
        with os.fdopen(fd, "rb", closefd=True) as fh:
            fd = -1
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = fh.read(min(READ_CHUNK_BYTES, max_bytes + 1 - total))
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise SyncError(f"{label} exceeds maximum size of {max_bytes} bytes")
                chunks.append(chunk)
        return b"".join(chunks)
    except SyncError:
        raise
    except OSError as exc:
        raise SyncError(f"failed to read {label}") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def read_bounded_utf8(path: Path, max_bytes: int, label: str) -> str:
    raw = read_bounded_bytes(path, max_bytes, label)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SyncError(f"{label} is not valid UTF-8") from exc


def write_atomic_private(path: Path, content: bytes, label: str) -> None:
    """Atomically install `content` with mode `0600` temp file + `fsync` + `os.replace`."""
    parent = path.parent
    _ensure_private_dir(parent, f"{label} directory")
    try:
        existing_st = os.lstat(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise SyncError(f"cannot inspect {label}") from exc
    else:
        if stat.S_ISLNK(existing_st.st_mode) or not stat.S_ISREG(existing_st.st_mode):
            raise SyncError(f"refusing symlinked or non-regular {label}")

    pid = os.getpid()
    tmp_path: Path | None = None
    fd = -1
    for seq in range(64):
        candidate = parent / f".{path.name}.tmp.{pid}.{seq}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW
        try:
            fd = os.open(str(candidate), flags, 0o600)
            tmp_path = candidate
            break
        except FileExistsError:
            continue
        except OSError as exc:
            raise SyncError(f"cannot create temporary file for {label}") from exc
    if tmp_path is None or fd < 0:
        raise SyncError(f"could not allocate unique temporary file for {label}")

    try:
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb", closefd=True) as fh:
            fd = -1
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    except OSError as exc:
        raise SyncError(f"failed to atomically write {label}") from exc
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass

    if os.name == "posix":
        try:
            dir_fd = os.open(str(parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass


class AdvisoryLock:
    """Bounded non-blocking advisory lock matching `src/store.rs` `.passdown.lock`."""

    def __init__(self, state_dir: Path, timeout_secs: float = LOCK_TIMEOUT_SECS) -> None:
        self.state_dir = state_dir
        self.timeout_secs = timeout_secs
        self._fd: int | None = None
        self.path = state_dir / _LOCK_FILE_NAME

    def __enter__(self) -> AdvisoryLock:
        _ensure_private_dir(self.state_dir, "state directory")
        try:
            pre_st = os.lstat(self.path)
        except FileNotFoundError:
            pre_st = None
        except OSError as exc:
            raise SyncError("cannot inspect project lockfile") from exc
        else:
            if stat.S_ISLNK(pre_st.st_mode) or not stat.S_ISREG(pre_st.st_mode):
                raise SyncError("refusing non-regular or symlinked project lockfile")

        flags = os.O_RDWR | os.O_CREAT | _O_NOFOLLOW
        try:
            fd = os.open(str(self.path), flags, 0o600)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise SyncError("refusing symlinked project lockfile") from exc
            raise SyncError("cannot open project lockfile") from exc

        try:
            open_st = os.fstat(fd)
            if not stat.S_ISREG(open_st.st_mode):
                raise SyncError("refusing non-regular project lockfile")
            if os.name == "posix" and pre_st is not None:
                if open_st.st_dev != pre_st.st_dev or open_st.st_ino != pre_st.st_ino:
                    raise SyncError("project lockfile changed during open")
            self._acquire(fd)
        except BaseException:
            os.close(fd)
            raise
        self._fd = fd
        return self

    def _acquire(self, fd: int) -> None:
        deadline = time.monotonic() + self.timeout_secs
        sleep_s = 0.005
        if os.name == "posix":
            import fcntl

            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return
                except BlockingIOError:
                    now = time.monotonic()
                    if now >= deadline:
                        raise LockTimeoutError("timed out waiting for project lock") from None
                    time.sleep(min(sleep_s, max(0.001, deadline - now)))
                    sleep_s = min(sleep_s + 0.005, 0.02)
        elif os.name == "nt":
            try:
                import msvcrt
            except ImportError:
                return
            while True:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    return
                except OSError:
                    now = time.monotonic()
                    if now >= deadline:
                        raise LockTimeoutError("timed out waiting for project lock") from None
                    time.sleep(min(sleep_s, max(0.001, deadline - now)))
                    sleep_s = min(sleep_s + 0.005, 0.02)

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        if self._fd is None:
            return
        fd = self._fd
        self._fd = None
        try:
            if os.name == "posix":
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_UN)
            elif os.name == "nt":
                try:
                    import msvcrt

                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
        except OSError:
            pass
        finally:
            os.close(fd)


def _toml_escape_string(value: str) -> str:
    out = ['"']
    for ch in value:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 32 or ord(ch) == 127:
            out.append(f"\\u{ord(ch):04X}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def dump_simple_toml(mapping: dict[str, Any]) -> str:
    """Serialize a flat dict of scalars and string lists into valid TOML."""
    lines: list[str] = []
    for key, val in mapping.items():
        if val is None:
            continue
        if isinstance(val, bool):
            encoded = "true" if val else "false"
        elif isinstance(val, int):
            encoded = str(val)
        elif isinstance(val, str):
            encoded = _toml_escape_string(val)
        elif isinstance(val, list):
            encoded_items = [_toml_escape_string(str(item)) for item in val]
            encoded = "[" + ", ".join(encoded_items) + "]"
        else:
            raise SyncError(f"unsupported TOML value type for {key}")
        lines.append(f"{key} = {encoded}")
    rendered = "\n".join(lines) + "\n"
    tomllib.loads(rendered)
    return rendered


# ---------------------------------------------------------------------------
# Subprocess runner, remote transport policy, and Git helpers
# ---------------------------------------------------------------------------


def _drain_stream(
    stream: Any,
    max_bytes: int,
    overflow_flag: threading.Event,
    kill_cb: Any,
    out_buf: list[bytes],
) -> None:
    total = 0
    try:
        while True:
            chunk = stream.read(READ_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                overflow_flag.set()
                kill_cb()
                break
            out_buf.append(chunk)
    except OSError:
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


def run_subprocess_bounded(
    cmd: Sequence[str],
    *,
    timeout_secs: int,
    max_stdout_bytes: int,
    max_stderr_bytes: int,
    label: str,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
) -> tuple[int, bytes, bytes]:
    """Run a command with `shell=False`, bounded timeout, and bounded output."""
    try:
        proc = subprocess.Popen(
            list(cmd),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            env=env,
            shell=False,
        )
    except OSError as exc:
        raise SyncError(f"{label} could not be started") from exc

    overflow = threading.Event()
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []

    def kill_proc() -> None:
        try:
            proc.kill()
        except OSError:
            pass

    t_out = threading.Thread(
        target=_drain_stream,
        args=(proc.stdout, max_stdout_bytes, overflow, kill_proc, stdout_chunks),
        daemon=True,
    )
    t_err = threading.Thread(
        target=_drain_stream,
        args=(proc.stderr, max_stderr_bytes, overflow, kill_proc, stderr_chunks),
        daemon=True,
    )
    t_out.start()
    t_err.start()

    try:
        rc = proc.wait(timeout=timeout_secs)
    except subprocess.TimeoutExpired as exc:
        kill_proc()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        raise SyncError(f"{label} timed out") from exc
    finally:
        t_out.join(timeout=2)
        t_err.join(timeout=2)

    if overflow.is_set():
        raise SyncError(f"{label} output exceeded size limit")
    return rc, b"".join(stdout_chunks), b"".join(stderr_chunks)


def _sanitized_git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _STRIPPED_ENV_KEYS}
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["LC_ALL"] = "C"
    return env


def _sanitized_scan_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _STRIPPED_ENV_KEYS}
    env["LC_ALL"] = "C"
    return env


def validate_remote_transport(raw_remote: str, *, allow_local_remote: bool) -> str:
    """Validate remote URL policy: refuse plaintext `http://`/`git://`, gate local paths."""
    remote = raw_remote.strip()
    if not remote or remote.startswith("-"):
        raise SyncError("invalid remote URL")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in remote):
        raise SyncError("control characters rejected in remote URL")

    scheme_pair = _split_url_scheme(remote)
    if scheme_pair is not None:
        scheme = scheme_pair[0].lower()
        if scheme in ("http", "git"):
            raise SyncError(f"insecure remote transport '{scheme}://' refused")
        if scheme in ("https", "ssh"):
            return remote
        if scheme == "file":
            if not allow_local_remote:
                raise SyncError("local file:// remote refused without --allow-local-remote")
            return remote
        raise SyncError(f"unsupported remote transport '{scheme}://' refused")

    # Reject git remote helpers like `ext::...` or `fd::...`.
    prefix_before_slash = remote.split("/", 1)[0]
    if "::" in prefix_before_slash and not prefix_before_slash.startswith("[") and "@" not in prefix_before_slash:
        raise SyncError("git remote helper transport refused")

    if _SCP_REMOTE_RE.match(remote):
        return remote

    if (
        remote.startswith(("/", "./", "../", "~/", "~\\", "\\\\"))
        or _is_windows_drive_path(remote)
        or os.path.exists(remote)
    ):
        if not allow_local_remote:
            raise SyncError("local bare repository remote refused without --allow-local-remote")
        return remote

    raise SyncError("unrecognized or unsupported remote URL format")


def _is_offline_stderr(stderr_text: str) -> bool:
    if any(pat.search(stderr_text) for pat in _NON_OFFLINE_PATTERNS):
        return False
    return any(pat.search(stderr_text) for pat in _OFFLINE_PATTERNS)


def _git(
    args: Sequence[str],
    *,
    vault: Path | None = None,
    allow_offline: bool = False,
    check: bool = True,
) -> tuple[int, str, str]:
    cmd = [
        "git",
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "protocol.fd.allow=never",
        "-c",
        "core.autocrlf=false",
        "-c",
        "core.quotePath=false",
    ]
    if vault is not None:
        cmd.extend(["-C", str(vault)])
    cmd.extend(args)
    rc, stdout_b, stderr_b = run_subprocess_bounded(
        cmd,
        timeout_secs=GIT_TIMEOUT_SECS,
        max_stdout_bytes=MAX_GIT_OUTPUT_BYTES,
        max_stderr_bytes=MAX_STDERR_BYTES,
        label="git",
        env=_sanitized_git_env(),
    )
    stdout_s = stdout_b.decode("utf-8", errors="replace")
    stderr_s = stderr_b.decode("utf-8", errors="replace")
    if rc != 0:
        if allow_offline and _is_offline_stderr(stderr_s):
            raise OfflineError(redact_diagnostic(stderr_s) or "remote unreachable")
        if check:
            raise SyncError(f"git command failed (exit {rc}): {redact_diagnostic(stderr_s)}")
    return rc, stdout_s, stderr_s


def _get_vault_origin_url(vault: Path) -> str:
    rc, stdout_s, _ = _git(["config", "--local", "--get", "remote.origin.url"], vault=vault, check=False)
    if rc != 0:
        raise SyncError("vault repository has no configured 'origin' remote")
    url = stdout_s.strip()
    if not url:
        raise SyncError("vault repository has an empty 'origin' remote URL")
    return url


def _get_vault_branch(vault: Path) -> str:
    rc, stdout_s, _ = _git(["symbolic-ref", "--quiet", "--short", "HEAD"], vault=vault, check=False)
    if rc == 0 and stdout_s.strip():
        return stdout_s.strip()
    raise SyncError("vault HEAD is detached; checkout a branch before syncing")


def _ref_exists(vault: Path, ref: str) -> bool:
    rc, _, _ = _git(["show-ref", "--verify", "--quiet", ref], vault=vault, check=False)
    return rc == 0


def _ensure_conflicts_excluded(vault: Path) -> None:
    exclude_path = vault / ".git" / "info" / "exclude"
    assert_no_symlink_components(exclude_path, "git exclude file", allow_missing_tail=True)
    existing = ""
    if exclude_path.exists():
        existing = read_bounded_utf8(exclude_path, MAX_MANIFEST_BYTES, "git exclude file")
    lines = [line.strip() for line in existing.splitlines()]
    if ".conflicts/" in lines or ".conflicts" in lines:
        return
    prefix = "" if (not existing or existing.endswith("\n")) else "\n"
    write_atomic_private(
        exclude_path, (existing + prefix + ".conflicts/\n").encode("utf-8"), "git exclude file"
    )


def _check_vault_clean(vault: Path) -> None:
    _, status_out, _ = _git(["status", "--porcelain=v1", "--untracked-files=normal"], vault=vault)
    dirty: list[str] = []
    for line in status_out.splitlines():
        if len(line) < 4:
            continue
        code = line[:2]
        path_part = line[3:].strip()
        if path_part == ".conflicts/" or path_part.startswith(".conflicts/"):
            continue
        # Only refuse tracked changes or staged modifications; stray untracked files
        # are never added because staging uses an explicit allowlist.
        if code != "??":
            dirty.append(path_part)
    if dirty:
        raise SyncError("vault working tree has uncommitted tracked changes; resolve or commit first")


# ---------------------------------------------------------------------------
# Fail-closed passdown scan integration (PR A contract)
# ---------------------------------------------------------------------------


def scan_payload_fail_closed(
    passdown_bin: str,
    content: bytes,
    *,
    scan_kind: str,
    allow_personal: bool,
    label: str,
) -> None:
    """Invoke `passdown scan --json --kind <k> --file <p>` and fail closed on any issue."""
    if scan_kind not in ("note", "draft", "text"):
        raise SyncError(f"internal error: invalid scan kind '{scan_kind}'")
    # Drafts NEVER allow personal details regardless of caller flags.
    effective_allow_personal = allow_personal and (scan_kind != "draft")
    suffix = ".md" if scan_kind == "note" else (".json" if scan_kind == "draft" else ".txt")

    with tempfile.TemporaryDirectory(prefix="passdown-sync-scan-") as tmp_dir:
        tmp_path = Path(tmp_dir) / f"payload{suffix}"
        fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb", closefd=True) as fh:
                fd = -1
                fh.write(content)
                fh.flush()
        finally:
            if fd >= 0:
                os.close(fd)

        cmd = [passdown_bin, "scan", "--json", "--kind", scan_kind, "--file", str(tmp_path)]
        if effective_allow_personal:
            cmd.append("--allow-personal")

        rc, stdout_b, _stderr_b = run_subprocess_bounded(
            cmd,
            timeout_secs=SCAN_TIMEOUT_SECS,
            max_stdout_bytes=MAX_SCAN_OUTPUT_BYTES,
            max_stderr_bytes=MAX_STDERR_BYTES,
            label="passdown scan",
            env=_sanitized_scan_env(),
        )

    if rc not in (0, 1):
        raise SyncError(f"passdown scan failed for {label} (exit {rc})")
    try:
        report = json.loads(stdout_b.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SyncError(f"passdown scan returned invalid JSON for {label}") from exc
    if not isinstance(report, dict):
        raise SyncError(f"passdown scan returned non-object JSON for {label}")

    for key in ("clean", "blocked", "has_secrets", "has_personal_details", "allow_personal"):
        if not isinstance(report.get(key), bool):
            raise SyncError(f"passdown scan JSON missing boolean '{key}' for {label}")
    finding_count = report.get("finding_count")
    if isinstance(finding_count, bool) or not isinstance(finding_count, int):
        raise SyncError(f"passdown scan JSON missing integer 'finding_count' for {label}")
    findings = report.get("findings")
    if not isinstance(findings, list):
        raise SyncError(f"passdown scan JSON missing list 'findings' for {label}")

    has_secret_finding = False
    has_pii_finding = False
    finding_labels: list[str] = []
    for item in findings:
        if not isinstance(item, dict):
            raise SyncError(f"passdown scan returned malformed finding entry for {label}")
        sev = item.get("severity")
        field = item.get("field")
        rule = item.get("rule")
        if sev not in ("secret", "personal_detail") or not isinstance(field, str) or not isinstance(rule, str):
            raise SyncError(f"passdown scan returned invalid finding metadata for {label}")
        if sev == "secret":
            has_secret_finding = True
        elif sev == "personal_detail":
            has_pii_finding = True
        finding_labels.append(
            f"{redact_diagnostic(sev, 24)}:{redact_diagnostic(field, 40)}:{redact_diagnostic(rule, 48)}"
        )

    detail = ", ".join(finding_labels[:6]) if finding_labels else "blocked"
    if report["has_secrets"] or has_secret_finding:
        raise SyncError(f"secret blocked in {label} ({detail})")
    if scan_kind == "draft" and (report["has_personal_details"] or has_pii_finding):
        raise SyncError(f"personal detail blocked in {label} (drafts never allow --allow-personal) ({detail})")
    if not effective_allow_personal and (report["has_personal_details"] or has_pii_finding):
        raise SyncError(f"personal detail blocked in {label} ({detail})")
    if rc == 1 or report["blocked"]:
        raise SyncError(f"content blocked by passdown scan in {label} ({detail})")


# ---------------------------------------------------------------------------
# Artifact parsing, validation, and deterministic conflict resolution
# ---------------------------------------------------------------------------


def _validate_id(raw: str, pattern: re.Pattern[str], label: str) -> str:
    if (
        not raw
        or "/" in raw
        or "\\" in raw
        or ".." in raw
        or "\x00" in raw
        or raw.startswith("-")
        or not pattern.match(raw)
    ):
        raise SyncError(f"unsafe or invalid {label}")
    return raw


def _parse_note_frontmatter(raw_bytes: bytes, expected_id: str, label: str) -> tuple[dict[str, Any], str]:
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SyncError(f"{label} is not valid UTF-8") from exc
    if text.startswith("\ufeff"):
        text = text[1:]
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")

    cursor = normalized
    first_nl = cursor.find("\n")
    if first_nl >= 0:
        first_line = cursor[:first_nl].strip()
        if first_line.startswith("<!--") and first_line.endswith("-->"):
            cursor = cursor[first_nl + 1 :]
            while cursor.startswith("\n"):
                cursor = cursor[1:]

    if not cursor.startswith("+++\n"):
        raise SyncError(f"{label} missing +++ TOML frontmatter")
    after_open = cursor[4:]
    offset = 0
    toml_part: str | None = None
    body_part = ""
    for line in after_open.splitlines(keepends=True):
        trimmed = line[:-1] if line.endswith("\n") else line
        if trimmed == "+++":
            toml_part = after_open[:offset]
            body_part = after_open[offset + len(line) :]
            break
        offset += len(line)
    if toml_part is None:
        raise SyncError(f"{label} missing closing +++ delimiter")

    try:
        header = tomllib.loads(toml_part)
    except tomllib.TOMLDecodeError as exc:
        raise SyncError(f"{label} has invalid TOML frontmatter") from exc
    if header.get("id") != expected_id:
        raise SyncError(f"{label} frontmatter id does not match filename")
    status = header.get("status", "active")
    if not isinstance(status, str) or status not in _STATUS_RANK:
        raise SyncError(f"{label} has invalid status")
    return header, body_part.strip()


def _assert_withdrawn_cleared(header: dict[str, Any], body: str, label: str) -> None:
    if body:
        raise SyncError(f"{label} is marked withdrawn but body is not cleared; use passdown withdraw")
    if header.get("trigger_phrases"):
        raise SyncError(f"{label} is marked withdrawn but trigger_phrases is not cleared")
    if header.get("not_read"):
        raise SyncError(f"{label} is marked withdrawn but not_read is not cleared")
    sources = header.get("sources", [])
    if isinstance(sources, list):
        for src in sources:
            if not isinstance(src, dict):
                continue
            if src.get("quotes") or src.get("section") is not None or src.get("symbol") is not None:
                raise SyncError(f"{label} is marked withdrawn but source evidence is not cleared")


def _parse_draft(raw_bytes: bytes, expected_id: str, label: str) -> dict[str, Any]:
    try:
        obj = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SyncError(f"{label} is not valid UTF-8 JSON") from exc
    if not isinstance(obj, dict):
        raise SyncError(f"{label} must be a JSON object")
    if obj.get("schema_version") != 1 or isinstance(obj.get("schema_version"), bool):
        raise SyncError(f"{label} has unsupported draft schema_version")
    if obj.get("draft_id") != expected_id:
        raise SyncError(f"{label} draft_id does not match filename")
    status = obj.get("status")
    if not isinstance(status, str) or status not in _VALID_DRAFT_STATUSES:
        raise SyncError(f"{label} has invalid draft status")
    return obj


def _parse_guard(raw_bytes: bytes, expected_id: str, label: str) -> dict[str, Any]:
    try:
        obj = tomllib.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise SyncError(f"{label} is not valid UTF-8 TOML") from exc
    if obj.get("id") != expected_id:
        raise SyncError(f"{label} guard id does not match filename")
    mode = obj.get("mode", "warn")
    if not isinstance(mode, str) or mode not in _GUARD_MODE_RANK:
        raise SyncError(f"{label} has invalid guard mode")
    return obj


def _strict_equal(a: Any, b: Any) -> bool:
    """Deep equality distinguishing `bool` from `int` (unlike Python `==`)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_strict_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_strict_equal(x, y) for x, y in zip(a, b, strict=True))
    return bool(a == b)


def _list_subdir_entries(directory: Path, expected_ext: str, id_re: re.Pattern[str], label: str) -> dict[str, Path]:
    if not directory.exists():
        return {}
    try:
        st = os.lstat(directory)
    except OSError as exc:
        raise SyncError(f"cannot inspect {label}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise SyncError(f"refusing symlinked or non-directory {label}")

    found: dict[str, Path] = {}
    for entry in sorted(directory.iterdir(), key=lambda p: p.name):
        name = entry.name
        if name.startswith("."):
            continue
        est = os.lstat(entry)
        if stat.S_ISLNK(est.st_mode) or not stat.S_ISREG(est.st_mode):
            raise SyncError(f"refusing symlink or non-regular file in {label}")
        if not name.endswith(expected_ext):
            continue
        stem = name[: -len(expected_ext)]
        _validate_id(stem, id_re, f"{label} identifier")
        found[stem] = entry
    return found


def _validate_dismissed_ids(raw: Any, label: str) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > MAX_DISMISSED_IDS:
        raise SyncError(f"invalid dismissed_review_ids in {label}")
    cleaned: set[str] = set()
    for item in raw:
        if (
            not isinstance(item, str)
            or not item
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in item)
        ):
            raise SyncError(f"invalid entry in dismissed_review_ids in {label}")
        cleaned.add(item)
    return sorted(cleaned)


def _load_manifest(vault: Path) -> tuple[dict[str, Any], list[str] | None]:
    manifest_path = vault / "manifest.toml"
    if not manifest_path.exists():
        return {"schema_version": SCHEMA_VERSION}, None
    raw = read_bounded_utf8(manifest_path, MAX_MANIFEST_BYTES, "manifest.toml")
    try:
        doc = tomllib.loads(raw)
    except tomllib.TOMLDecodeError as exc:
        raise SyncError("manifest.toml is invalid TOML") from exc
    if doc.get("schema_version") != SCHEMA_VERSION or isinstance(doc.get("schema_version"), bool):
        raise SyncError("manifest.toml has unsupported schema_version")
    allowed_raw = doc.get("allowed_project_ids")
    allowed: list[str] | None = None
    if allowed_raw is not None:
        if not isinstance(allowed_raw, list):
            raise SyncError("manifest.toml allowed_project_ids must be a list")
        allowed = sorted(
            {_validate_id(str(pid), _PROJECT_ID_RE, "allowed project_id") for pid in allowed_raw if isinstance(pid, str)}
        )
        if len(allowed) != len(set(allowed_raw)):
            raise SyncError("manifest.toml allowed_project_ids must contain only valid project ID strings")
    return doc, allowed


def _load_local_project_config(project_dir: Path, project_id: str) -> dict[str, Any] | None:
    cfg_path = project_dir / "project.toml"
    if not cfg_path.exists():
        return None
    raw = read_bounded_utf8(cfg_path, MAX_PROJECT_CONFIG_BYTES, f"project.toml ({project_id})")
    try:
        cfg = tomllib.loads(raw)
    except tomllib.TOMLDecodeError as exc:
        raise SyncError(f"invalid project.toml for {project_id}") from exc
    if cfg.get("project_id") != project_id:
        raise SyncError(f"project_id mismatch in project.toml for {project_id}")
    if not isinstance(cfg.get("enabled"), bool):
        raise SyncError(f"missing boolean 'enabled' in project.toml for {project_id}")
    return cfg


def _load_vault_meta(project_dir: Path, project_id: str) -> dict[str, Any]:
    meta_path = project_dir / "meta.toml"
    if not meta_path.exists():
        raise SyncError(f"vault project {project_id} is missing meta.toml")
    raw = read_bounded_utf8(meta_path, MAX_META_BYTES, f"vault meta.toml ({project_id})")
    try:
        meta = tomllib.loads(raw)
    except tomllib.TOMLDecodeError as exc:
        raise SyncError(f"invalid vault meta.toml for {project_id}") from exc
    if "external_notes_dir" in meta or "enabled" in meta:
        raise SyncError(f"vault meta.toml for {project_id} contains forbidden machine-local fields")
    if meta.get("project_id") != project_id:
        raise SyncError(f"project_id mismatch in vault meta.toml for {project_id}")
    remote_url = meta.get("remote_url")
    if not isinstance(remote_url, str) or not remote_url.strip():
        raise SyncError(f"vault meta.toml for {project_id} is missing remote_url")
    expected_id = compute_project_id_from_remote(remote_url)
    if expected_id != project_id:
        raise SyncError(f"vault project {project_id} remote_url does not match remote-normalized project_id")
    meta["remote_url"] = normalize_remote_url(remote_url)
    label = meta.get("label")
    if label is not None and not isinstance(label, str):
        raise SyncError(f"vault meta.toml for {project_id} has invalid label")
    meta["dismissed_review_ids"] = _validate_dismissed_ids(
        meta.get("dismissed_review_ids"), f"vault meta.toml ({project_id})"
    )
    return meta


def _check_project_eligibility(project_id: str, cfg: dict[str, Any]) -> tuple[bool, str | None]:
    """Return `(eligible, refusal_reason)` rejecting missing remote or legacy path IDs."""
    if not cfg.get("enabled"):
        return False, None
    remote_url = cfg.get("remote_url")
    if not isinstance(remote_url, str) or not remote_url.strip():
        return False, f"project {project_id} lacks remote_url (refusing auto-sync for legacy path-based project)"
    expected_id = compute_project_id_from_remote(remote_url)
    if expected_id != project_id:
        return (
            False,
            f"project {project_id} does not match remote-normalized project_id {expected_id} "
            "(refusing auto-sync on legacy_path_project_id mismatch)",
        )
    return True, None


def _sync_state_path(data_dir: Path, project_id: str) -> Path:
    return data_dir / "sync-state" / f"{project_id}.json"


def _load_note_base_hashes(data_dir: Path, project_id: str) -> dict[str, str]:
    """Load last-agreed note SHA-256 hashes (fail-safe to empty on missing/corrupt state)."""
    path = _sync_state_path(data_dir, project_id)
    if not path.exists():
        return {}
    try:
        raw = read_bounded_utf8(path, MAX_META_BYTES, f"sync-state ({project_id})")
        data = json.loads(raw)
    except (SyncError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        return {}
    notes = data.get("notes")
    if not isinstance(notes, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in notes.items():
        if isinstance(k, str) and isinstance(v, str) and len(v) == 64:
            out[k] = v
    return out


def _save_note_base_hashes(data_dir: Path, project_id: str, hashes: dict[str, str]) -> None:
    payload = json.dumps(
        {"schema_version": SCHEMA_VERSION, "notes": dict(sorted(hashes.items()))},
        indent=2,
        sort_keys=True,
    ) + "\n"
    write_atomic_private(_sync_state_path(data_dir, project_id), payload.encode("utf-8"), f"sync-state ({project_id})")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _plan_note_sync(
    pid: str,
    local_dir: Path,
    vault_dir: Path,
    actions: list[FileAction],
    base_hashes: dict[str, str],
    next_base_hashes: dict[str, str],
) -> None:
    local_files = _list_subdir_entries(local_dir, ".md", _SAFE_NOTE_ID_RE, f"local notes ({pid})")
    vault_files = _list_subdir_entries(vault_dir, ".md", _SAFE_NOTE_ID_RE, f"vault notes ({pid})")
    for note_id in sorted(local_files.keys() | vault_files.keys()):
        lpath = local_files.get(note_id)
        vpath = vault_files.get(note_id)
        lbytes = read_bounded_bytes(lpath, MAX_NOTE_BYTES, f"local note {pid}/{note_id}") if lpath else None
        vbytes = read_bounded_bytes(vpath, MAX_NOTE_BYTES, f"vault note {pid}/{note_id}") if vpath else None
        lmeta = _parse_note_frontmatter(lbytes, note_id, f"local note {pid}/{note_id}") if lbytes is not None else None
        vmeta = _parse_note_frontmatter(vbytes, note_id, f"vault note {pid}/{note_id}") if vbytes is not None else None

        rel_vault = f"projects/{pid}/notes/{note_id}.md"
        target_local = local_dir / f"{note_id}.md"
        target_vault = vault_dir / f"{note_id}.md"

        if lbytes is not None and vbytes is None:
            assert lmeta is not None
            if lmeta[0].get("status", "active") == "withdrawn":
                _assert_withdrawn_cleared(lmeta[0], lmeta[1], f"local note {pid}/{note_id}")
            next_base_hashes[note_id] = _sha256_hex(lbytes)
            actions.append(
                FileAction(
                    kind="note",
                    project_id=pid,
                    item_id=note_id,
                    direction="push",
                    rel_vault=rel_vault,
                    local_path=target_local,
                    vault_path=target_vault,
                    conflict_path=None,
                    content=lbytes,
                    scan_kind="note",
                    summary=f"push note {pid}/{note_id}",
                )
            )
            continue

        if vbytes is not None and lbytes is None:
            assert vmeta is not None
            if vmeta[0].get("status", "active") == "withdrawn":
                _assert_withdrawn_cleared(vmeta[0], vmeta[1], f"vault note {pid}/{note_id}")
            next_base_hashes[note_id] = _sha256_hex(vbytes)
            actions.append(
                FileAction(
                    kind="note",
                    project_id=pid,
                    item_id=note_id,
                    direction="apply",
                    rel_vault=rel_vault,
                    local_path=target_local,
                    vault_path=target_vault,
                    conflict_path=None,
                    content=vbytes,
                    overwrite_local=False,
                    scan_kind="note",
                    summary=f"apply note {pid}/{note_id}",
                )
            )
            continue

        assert lbytes is not None and vbytes is not None and lmeta is not None and vmeta is not None
        lhash = _sha256_hex(lbytes)
        vhash = _sha256_hex(vbytes)
        if lbytes == vbytes:
            next_base_hashes[note_id] = lhash
            continue
        lstatus = str(lmeta[0].get("status", "active"))
        vstatus = str(vmeta[0].get("status", "active"))
        lrank = _STATUS_RANK[lstatus]
        vrank = _STATUS_RANK[vstatus]
        if lrank > vrank:
            if lstatus == "withdrawn":
                _assert_withdrawn_cleared(lmeta[0], lmeta[1], f"local note {pid}/{note_id}")
            next_base_hashes[note_id] = lhash
            actions.append(
                FileAction(
                    kind="note",
                    project_id=pid,
                    item_id=note_id,
                    direction="push",
                    rel_vault=rel_vault,
                    local_path=target_local,
                    vault_path=target_vault,
                    conflict_path=None,
                    content=lbytes,
                    scan_kind="note",
                    summary=f"push note {pid}/{note_id} ({lstatus} > {vstatus})",
                )
            )
        elif vrank > lrank:
            if vstatus == "withdrawn":
                _assert_withdrawn_cleared(vmeta[0], vmeta[1], f"vault note {pid}/{note_id}")
            next_base_hashes[note_id] = vhash
            actions.append(
                FileAction(
                    kind="note",
                    project_id=pid,
                    item_id=note_id,
                    direction="apply",
                    rel_vault=rel_vault,
                    local_path=target_local,
                    vault_path=target_vault,
                    conflict_path=None,
                    content=vbytes,
                    overwrite_local=True,
                    scan_kind="note",
                    summary=f"apply note {pid}/{note_id} ({vstatus} > {lstatus})",
                )
            )
        elif lstatus == "active" and base_hashes.get(note_id) == vhash:
            # Single-writer fast-forward: vault still matches last-agreed copy.
            next_base_hashes[note_id] = lhash
            actions.append(
                FileAction(
                    kind="note",
                    project_id=pid,
                    item_id=note_id,
                    direction="push",
                    rel_vault=rel_vault,
                    local_path=target_local,
                    vault_path=target_vault,
                    conflict_path=None,
                    content=lbytes,
                    scan_kind="note",
                    summary=f"push note {pid}/{note_id} (fast-forward from last sync)",
                )
            )
        elif lstatus == "active" and base_hashes.get(note_id) == lhash:
            # Local unchanged since last sync; fast-forward from remote.
            next_base_hashes[note_id] = vhash
            actions.append(
                FileAction(
                    kind="note",
                    project_id=pid,
                    item_id=note_id,
                    direction="apply",
                    rel_vault=rel_vault,
                    local_path=target_local,
                    vault_path=target_vault,
                    conflict_path=None,
                    content=vbytes,
                    overwrite_local=True,
                    scan_kind="note",
                    summary=f"apply note {pid}/{note_id} (fast-forward from remote)",
                )
            )
        else:
            if note_id in base_hashes:
                next_base_hashes[note_id] = base_hashes[note_id]
            conflict_rel = f".conflicts/{pid}/notes/{note_id}.remote.md"
            actions.append(
                FileAction(
                    kind="note",
                    project_id=pid,
                    item_id=note_id,
                    direction="conflict",
                    rel_vault=None,
                    local_path=target_local,
                    vault_path=target_vault,
                    conflict_path=Path(conflict_rel),
                    content=vbytes,
                    scan_kind="note",
                    summary=f"conflict note {pid}/{note_id} (both {lstatus}, diverging bytes) -> {conflict_rel}",
                )
            )


def _plan_guard_sync(
    pid: str,
    local_dir: Path,
    vault_dir: Path,
    actions: list[FileAction],
) -> None:
    local_files = _list_subdir_entries(local_dir, ".toml", _SAFE_NOTE_ID_RE, f"local guards ({pid})")
    vault_files = _list_subdir_entries(vault_dir, ".toml", _SAFE_NOTE_ID_RE, f"vault guards ({pid})")
    for guard_id in sorted(local_files.keys() | vault_files.keys()):
        lpath = local_files.get(guard_id)
        vpath = vault_files.get(guard_id)
        lbytes = read_bounded_bytes(lpath, MAX_GUARD_BYTES, f"local guard {pid}/{guard_id}") if lpath else None
        vbytes = read_bounded_bytes(vpath, MAX_GUARD_BYTES, f"vault guard {pid}/{guard_id}") if vpath else None
        ldoc = _parse_guard(lbytes, guard_id, f"local guard {pid}/{guard_id}") if lbytes is not None else None
        vdoc = _parse_guard(vbytes, guard_id, f"vault guard {pid}/{guard_id}") if vbytes is not None else None

        rel_vault = f"projects/{pid}/guards/{guard_id}.toml"
        target_local = local_dir / f"{guard_id}.toml"
        target_vault = vault_dir / f"{guard_id}.toml"

        if lbytes is not None and vbytes is None:
            actions.append(
                FileAction(
                    kind="guard",
                    project_id=pid,
                    item_id=guard_id,
                    direction="push",
                    rel_vault=rel_vault,
                    local_path=target_local,
                    vault_path=target_vault,
                    conflict_path=None,
                    content=lbytes,
                    scan_kind="text",
                    summary=f"push guard {pid}/{guard_id}",
                )
            )
            continue

        if vbytes is not None and lbytes is None:
            actions.append(
                FileAction(
                    kind="guard",
                    project_id=pid,
                    item_id=guard_id,
                    direction="apply",
                    rel_vault=rel_vault,
                    local_path=target_local,
                    vault_path=target_vault,
                    conflict_path=None,
                    content=vbytes,
                    overwrite_local=False,
                    scan_kind="text",
                    summary=f"apply guard {pid}/{guard_id}",
                )
            )
            continue

        assert lbytes is not None and vbytes is not None and ldoc is not None and vdoc is not None
        if lbytes == vbytes:
            continue
        lmode = str(ldoc.get("mode", "warn"))
        vmode = str(vdoc.get("mode", "warn"))
        l_rest = {k: v for k, v in ldoc.items() if k != "mode"}
        v_rest = {k: v for k, v in vdoc.items() if k != "mode"}
        if _strict_equal(l_rest, v_rest) and lmode != vmode:
            if _GUARD_MODE_RANK[lmode] > _GUARD_MODE_RANK[vmode]:
                actions.append(
                    FileAction(
                        kind="guard",
                        project_id=pid,
                        item_id=guard_id,
                        direction="push",
                        rel_vault=rel_vault,
                        local_path=target_local,
                        vault_path=target_vault,
                        conflict_path=None,
                        content=lbytes,
                        scan_kind="text",
                        summary=f"push guard {pid}/{guard_id} ({lmode} > {vmode})",
                    )
                )
            else:
                actions.append(
                    FileAction(
                        kind="guard",
                        project_id=pid,
                        item_id=guard_id,
                        direction="apply",
                        rel_vault=rel_vault,
                        local_path=target_local,
                        vault_path=target_vault,
                        conflict_path=None,
                        content=vbytes,
                        overwrite_local=True,
                        scan_kind="text",
                        summary=f"apply guard {pid}/{guard_id} ({vmode} > {lmode})",
                    )
                )
        else:
            conflict_rel = f".conflicts/{pid}/guards/{guard_id}.remote.toml"
            actions.append(
                FileAction(
                    kind="guard",
                    project_id=pid,
                    item_id=guard_id,
                    direction="conflict",
                    rel_vault=None,
                    local_path=target_local,
                    vault_path=target_vault,
                    conflict_path=Path(conflict_rel),
                    content=vbytes,
                    scan_kind="text",
                    summary=f"conflict guard {pid}/{guard_id} -> {conflict_rel}",
                )
            )


def _plan_draft_sync(
    pid: str,
    local_dir: Path,
    vault_dir: Path,
    actions: list[FileAction],
) -> None:
    local_files = _list_subdir_entries(local_dir, ".json", _SAFE_DRAFT_ID_RE, f"local drafts ({pid})")
    vault_files = _list_subdir_entries(vault_dir, ".json", _SAFE_DRAFT_ID_RE, f"vault drafts ({pid})")
    for draft_id in sorted(local_files.keys() | vault_files.keys()):
        lpath = local_files.get(draft_id)
        vpath = vault_files.get(draft_id)
        lbytes = read_bounded_bytes(lpath, MAX_DRAFT_BYTES, f"local draft {pid}/{draft_id}") if lpath else None
        vbytes = read_bounded_bytes(vpath, MAX_DRAFT_BYTES, f"vault draft {pid}/{draft_id}") if vpath else None
        ldoc = _parse_draft(lbytes, draft_id, f"local draft {pid}/{draft_id}") if lbytes is not None else None
        vdoc = _parse_draft(vbytes, draft_id, f"vault draft {pid}/{draft_id}") if vbytes is not None else None

        rel_vault = f"projects/{pid}/drafts/{draft_id}.json"
        target_local = local_dir / f"{draft_id}.json"
        target_vault = vault_dir / f"{draft_id}.json"

        if lbytes is not None and vbytes is None:
            actions.append(
                FileAction(
                    kind="draft",
                    project_id=pid,
                    item_id=draft_id,
                    direction="push",
                    rel_vault=rel_vault,
                    local_path=target_local,
                    vault_path=target_vault,
                    conflict_path=None,
                    content=lbytes,
                    scan_kind="draft",
                    summary=f"push draft {pid}/{draft_id}",
                )
            )
            continue

        if vbytes is not None and lbytes is None:
            actions.append(
                FileAction(
                    kind="draft",
                    project_id=pid,
                    item_id=draft_id,
                    direction="apply",
                    rel_vault=rel_vault,
                    local_path=target_local,
                    vault_path=target_vault,
                    conflict_path=None,
                    content=vbytes,
                    overwrite_local=False,
                    scan_kind="draft",
                    summary=f"apply draft {pid}/{draft_id}",
                )
            )
            continue

        assert lbytes is not None and vbytes is not None and ldoc is not None and vdoc is not None
        if lbytes == vbytes:
            continue
        lstatus = str(ldoc["status"])
        vstatus = str(vdoc["status"])
        l_term = lstatus in _TERMINAL_DRAFT_STATUSES
        v_term = vstatus in _TERMINAL_DRAFT_STATUSES
        if l_term and not v_term:
            actions.append(
                FileAction(
                    kind="draft",
                    project_id=pid,
                    item_id=draft_id,
                    direction="push",
                    rel_vault=rel_vault,
                    local_path=target_local,
                    vault_path=target_vault,
                    conflict_path=None,
                    content=lbytes,
                    scan_kind="draft",
                    summary=f"push draft {pid}/{draft_id} ({lstatus} > {vstatus})",
                )
            )
        elif v_term and not l_term:
            actions.append(
                FileAction(
                    kind="draft",
                    project_id=pid,
                    item_id=draft_id,
                    direction="apply",
                    rel_vault=rel_vault,
                    local_path=target_local,
                    vault_path=target_vault,
                    conflict_path=None,
                    content=vbytes,
                    overwrite_local=True,
                    scan_kind="draft",
                    summary=f"apply draft {pid}/{draft_id} ({vstatus} > {lstatus})",
                )
            )
        else:
            conflict_rel = f".conflicts/{pid}/drafts/{draft_id}.remote.json"
            actions.append(
                FileAction(
                    kind="draft",
                    project_id=pid,
                    item_id=draft_id,
                    direction="conflict",
                    rel_vault=None,
                    local_path=target_local,
                    vault_path=target_vault,
                    conflict_path=Path(conflict_rel),
                    content=vbytes,
                    scan_kind="draft",
                    summary=f"conflict draft {pid}/{draft_id} ({lstatus} vs {vstatus}) -> {conflict_rel}",
                )
            )


def _plan_project_meta_sync(
    pid: str,
    local_root: Path,
    vault_root: Path,
    local_cfg: dict[str, Any] | None,
    vault_meta: dict[str, Any] | None,
    actions: list[FileAction],
) -> None:
    local_dismissed = (
        _validate_dismissed_ids(local_cfg.get("dismissed_review_ids"), f"project.toml ({pid})")
        if local_cfg is not None
        else []
    )
    vault_dismissed = vault_meta["dismissed_review_ids"] if vault_meta is not None else []
    merged_dismissed = sorted(set(local_dismissed) | set(vault_dismissed))

    if local_cfg is not None:
        norm_remote = normalize_remote_url(str(local_cfg["remote_url"]))
        merged_label = local_cfg.get("label")
        if merged_label is None and vault_meta is not None:
            merged_label = vault_meta.get("label")
        if merged_label is not None and not isinstance(merged_label, str):
            raise SyncError(f"invalid label in project.toml ({pid})")
    else:
        assert vault_meta is not None
        norm_remote = vault_meta["remote_url"]
        merged_label = vault_meta.get("label")

    portable_meta: dict[str, Any] = {
        "project_id": pid,
        "remote_url": norm_remote,
        "label": merged_label,
        "dismissed_review_ids": merged_dismissed,
    }
    meta_bytes = dump_simple_toml(portable_meta).encode("utf-8")
    meta_path = vault_root / "meta.toml"
    existing_meta_bytes = (
        read_bounded_bytes(meta_path, MAX_META_BYTES, f"vault meta.toml ({pid})")
        if meta_path.exists()
        else None
    )
    if existing_meta_bytes != meta_bytes:
        actions.append(
            FileAction(
                kind="meta",
                project_id=pid,
                item_id="meta",
                direction="push",
                rel_vault=f"projects/{pid}/meta.toml",
                local_path=None,
                vault_path=meta_path,
                conflict_path=None,
                content=meta_bytes,
                scan_kind="text",
                summary=f"push meta {pid}",
            )
        )

    # Scan raw remote meta.toml (not machine-local external_notes_dir/remote_url in project.toml).
    remote_scan_bytes = existing_meta_bytes if existing_meta_bytes is not None else meta_bytes
    if local_cfg is None:
        new_cfg: dict[str, Any] = {
            "project_id": pid,
            "enabled": True,
            "remote_url": norm_remote,
            "label": merged_label,
            "dismissed_review_ids": merged_dismissed,
        }
        cfg_bytes = dump_simple_toml(new_cfg).encode("utf-8")
        actions.append(
            FileAction(
                kind="project_toml",
                project_id=pid,
                item_id="project",
                direction="apply",
                rel_vault=None,
                local_path=local_root / "project.toml",
                vault_path=meta_path,
                conflict_path=None,
                content=cfg_bytes,
                overwrite_local=False,
                scan_kind="text",
                scan_content=remote_scan_bytes,
                summary=f"create local project.toml {pid}",
            )
        )
    elif merged_dismissed != local_dismissed or (
        local_cfg.get("label") is None and merged_label is not None
    ):
        updated_cfg = dict(local_cfg)
        updated_cfg["dismissed_review_ids"] = merged_dismissed
        if updated_cfg.get("label") is None and merged_label is not None:
            updated_cfg["label"] = merged_label
        cfg_bytes = dump_simple_toml(updated_cfg).encode("utf-8")
        actions.append(
            FileAction(
                kind="project_toml",
                project_id=pid,
                item_id="project",
                direction="apply",
                rel_vault=None,
                local_path=local_root / "project.toml",
                vault_path=meta_path,
                conflict_path=None,
                content=cfg_bytes,
                overwrite_local=True,
                scan_kind="text",
                scan_content=remote_scan_bytes,
                summary=f"update local project.toml {pid}",
            )
        )


# ---------------------------------------------------------------------------
# Backup & rotation (retain last 5 snapshots)
# ---------------------------------------------------------------------------


def _create_backup_snapshot(
    data_dir: Path, overwrite_actions: Sequence[FileAction]
) -> Path | None:
    if not overwrite_actions:
        return None
    backup_root = data_dir / "sync-backup"
    _ensure_private_dir(backup_root, "sync-backup directory")

    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    existing_seqs: list[int] = []
    for entry in backup_root.iterdir():
        if entry.name.startswith(f"{ts}-"):
            suffix = entry.name[len(ts) + 1 :]
            if suffix.isdigit():
                existing_seqs.append(int(suffix))
    seq = max(existing_seqs, default=0) + 1
    snapshot_dir: Path | None = None
    for attempt in range(seq, seq + 64):
        candidate = backup_root / f"{ts}-{attempt:03d}"
        try:
            candidate.mkdir(mode=0o700)
            _set_dir_private_leaf(candidate)
            snapshot_dir = candidate
            break
        except FileExistsError:
            continue
    if snapshot_dir is None:
        raise SyncError("could not allocate unique sync-backup snapshot directory")

    for act in overwrite_actions:
        assert act.local_path is not None
        if not act.local_path.exists():
            continue
        rel = act.local_path.relative_to(data_dir)
        dest = snapshot_dir / rel
        limit = (
            MAX_NOTE_BYTES
            if act.kind == "note"
            else (MAX_PROJECT_CONFIG_BYTES if act.kind == "project_toml" else MAX_DRAFT_BYTES)
        )
        old_bytes = read_bounded_bytes(act.local_path, limit, f"backup source {act.project_id}/{act.item_id}")
        write_atomic_private(dest, old_bytes, "sync-backup file")

    _rotate_backups(backup_root, keep=MAX_BACKUP_SNAPSHOTS)
    return snapshot_dir


def _rotate_backups(backup_root: Path, *, keep: int) -> None:
    root_res = backup_root.resolve(strict=True)
    snapshots: list[Path] = []
    for entry in sorted(backup_root.iterdir(), key=lambda p: p.name):
        if not _BACKUP_NAME_RE.match(entry.name):
            continue
        st = os.lstat(entry)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            continue
        snapshots.append(entry)
    excess = len(snapshots) - keep
    for old_dir in snapshots[: max(0, excess)]:
        resolved = old_dir.resolve(strict=True)
        try:
            resolved.relative_to(root_res)
        except ValueError as exc:
            raise SyncError("backup rotation path escape detected") from exc
        if resolved == root_res:
            continue
        shutil.rmtree(resolved)


def _list_project_dirs(parent: Path, label: str) -> dict[str, Path]:
    if not parent.exists():
        return {}
    assert_no_symlink_components(parent, label, allow_missing_tail=False)
    st = os.lstat(parent)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise SyncError(f"refusing symlinked or non-directory {label}")
    result: dict[str, Path] = {}
    for entry in sorted(parent.iterdir(), key=lambda p: p.name):
        if entry.name.startswith("."):
            continue
        est = os.lstat(entry)
        if stat.S_ISLNK(est.st_mode) or not stat.S_ISDIR(est.st_mode):
            raise SyncError(f"refusing symlink or non-directory entry in {label}")
        _validate_id(entry.name, _PROJECT_ID_RE, f"{label} project_id")
        result[entry.name] = entry
    return result


def _list_conflicts(vault: Path) -> list[str]:
    conflicts_dir = vault / ".conflicts"
    if not conflicts_dir.exists():
        return []
    found: list[str] = []
    for path in sorted(conflicts_dir.rglob("*")):
        if path.is_file() and not path.is_symlink():
            found.append(str(path.relative_to(vault)).replace(os.sep, "/"))
    return found


def _list_backups(data_dir: Path) -> list[str]:
    backup_root = data_dir / "sync-backup"
    if not backup_root.exists():
        return []
    items: list[str] = []
    for entry in sorted(backup_root.iterdir(), key=lambda p: p.name):
        if _BACKUP_NAME_RE.match(entry.name) and entry.is_dir() and not entry.is_symlink():
            items.append(entry.name)
    return items


# ---------------------------------------------------------------------------
# Subcommand handlers
# ---------------------------------------------------------------------------


def _emit(args: argparse.Namespace, payload: dict[str, Any], plain_lines: Sequence[str]) -> None:
    if args.format == "json":
        sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    else:
        for line in plain_lines:
            sys.stdout.write(line + "\n")


def cmd_init(args: argparse.Namespace) -> int:
    data_dir = resolve_data_dir(args.data_dir)
    vault_res, _data_res = validate_vault_boundaries(args.vault, data_dir, allow_missing_vault=True)

    allowed_ids: list[str] | None = None
    if args.project:
        allowed_ids = sorted({_validate_id(p, _PROJECT_ID_RE, "--project") for p in args.project})

    if not vault_res.exists():
        if not args.remote:
            raise SyncError("--remote is required when initializing a new vault directory")
        remote_url = validate_remote_transport(args.remote, allow_local_remote=args.allow_local_remote)
        _ensure_private_dir(vault_res.parent, "vault parent directory")
        _git(["clone", "--", remote_url, str(vault_res)], vault=None)
        _set_dir_private_leaf(vault_res)
        # Re-validate after clone so .git is verified as a real directory.
        validate_vault_boundaries(vault_res, data_dir, allow_missing_vault=False)
    else:
        vault_git = vault_res / ".git"
        if not vault_git.exists():
            if any(vault_res.iterdir()):
                raise SyncError("existing vault directory is not empty and is not a git repository")
            if not args.remote:
                raise SyncError("--remote is required when initializing an empty vault directory")
            remote_url = validate_remote_transport(args.remote, allow_local_remote=args.allow_local_remote)
            _git(["clone", "--", remote_url, str(vault_res)], vault=None)
            _set_dir_private_leaf(vault_res)
            validate_vault_boundaries(vault_res, data_dir, allow_missing_vault=False)
        else:
            existing_origin = _get_vault_origin_url(vault_res)
            validated_origin = validate_remote_transport(
                existing_origin, allow_local_remote=args.allow_local_remote
            )
            if args.remote:
                validated_arg = validate_remote_transport(
                    args.remote, allow_local_remote=args.allow_local_remote
                )
                if normalize_remote_url(validated_arg) != normalize_remote_url(validated_origin):
                    raise SyncError("vault origin remote does not match --remote")
            remote_url = validated_origin

    _ensure_private_dir(vault_res / "projects", "vault projects directory")
    _ensure_conflicts_excluded(vault_res)

    manifest_path = vault_res / "manifest.toml"
    manifest_doc, existing_allowed = _load_manifest(vault_res)
    if not manifest_path.exists() or allowed_ids is not None:
        final_allowed = allowed_ids if allowed_ids is not None else existing_allowed
        manifest_payload: dict[str, Any] = {"schema_version": SCHEMA_VERSION}
        if final_allowed is not None:
            manifest_payload["allowed_project_ids"] = final_allowed
        write_atomic_private(
            manifest_path, dump_simple_toml(manifest_payload).encode("utf-8"), "manifest.toml"
        )
    else:
        final_allowed = existing_allowed

    payload = {
        "status": "initialized",
        "vault": redact_diagnostic(str(vault_res), 200),
        "remote": redact_remote_url(remote_url),
        "schema_version": int(manifest_doc.get("schema_version", SCHEMA_VERSION)),
        "allowed_project_ids": final_allowed,
    }
    lines = [
        f"Initialized Passdown sync vault (schema_version={payload['schema_version']}).",
        f"Remote: {payload['remote']}",
    ]
    if final_allowed is not None:
        lines.append(f"Allowed projects: {', '.join(final_allowed) or '(none)'}")
    _emit(args, payload, lines)
    return 0


def _verify_staged_paths(vault: Path) -> list[str]:
    _, staged_out, _ = _git(["diff", "--cached", "--name-only", "-z"], vault=vault)
    staged = [entry for entry in staged_out.split("\x00") if entry]
    for rel in staged:
        if not _STAGED_PATH_RE.match(rel) or rel.startswith(".conflicts/"):
            _git(["reset", "--", rel], vault=vault, check=False)
            raise SyncError("refusing to commit unexpected or disallowed path in vault")
    return staged


def _commit_and_push(vault: Path, branch: str, staged_files: Sequence[str], *, allow_offline: bool) -> bool:
    if staged_files:
        _git(["add", "--", *staged_files], vault=vault)
    verified = _verify_staged_paths(vault)
    committed = False
    if verified:
        commit_cmd = ["commit", "-m", "passdown-sync: update vault"]
        rc_name, name_out, _ = _git(["config", "--get", "user.name"], vault=vault, check=False)
        rc_email, email_out, _ = _git(["config", "--get", "user.email"], vault=vault, check=False)
        if rc_name != 0 or not name_out.strip() or rc_email != 0 or not email_out.strip():
            commit_cmd = [
                "-c",
                "user.name=passdown-sync",
                "-c",
                "user.email=passdown-sync@local.invalid",
                *commit_cmd,
            ]
        _git(commit_cmd, vault=vault)
        committed = True

    remote_ref = f"refs/remotes/origin/{branch}"
    needs_push = committed or not _ref_exists(vault, remote_ref)
    if not needs_push:
        _, ahead_out, _ = _git(["rev-list", "--count", f"{remote_ref}..HEAD"], vault=vault)
        needs_push = int(ahead_out.strip() or "0") > 0
    if not needs_push:
        return False

    try:
        _git(
            ["push", "--set-upstream", "origin", f"HEAD:refs/heads/{branch}"],
            vault=vault,
            allow_offline=allow_offline,
        )
    except OfflineError:
        raise
    except SyncError as exc:
        if "non-fast-forward" in str(exc).lower() or "rejected" in str(exc).lower():
            raise SyncError("git push rejected (remote moved); re-run sync to reconcile") from exc
        raise
    return True


def _ff_merge_with_untracked_manifest(vault: Path, remote_ref: str) -> None:
    manifest_path = vault / "manifest.toml"
    rc_tracked, _, _ = _git(["ls-files", "--error-unmatch", "--", "manifest.toml"], vault=vault, check=False)
    rc_remote_has, _, _ = _git(["cat-file", "-e", f"{remote_ref}:manifest.toml"], vault=vault, check=False)
    saved_manifest: bytes | None = None
    if rc_tracked != 0 and rc_remote_has == 0 and manifest_path.exists():
        local_bytes = read_bounded_bytes(manifest_path, MAX_MANIFEST_BYTES, "manifest.toml")
        _, remote_text, _ = _git(["show", f"{remote_ref}:manifest.toml"], vault=vault)
        if local_bytes != remote_text.encode("utf-8"):
            raise SyncError("local untracked manifest.toml differs from remote manifest.toml")
        saved_manifest = local_bytes
        manifest_path.unlink()
    try:
        _git(["merge", "--ff-only", remote_ref], vault=vault)
    except BaseException:
        if saved_manifest is not None and not manifest_path.exists():
            write_atomic_private(manifest_path, saved_manifest, "manifest.toml")
        raise


def _sync_fetch_and_ff(vault: Path, branch: str) -> None:
    _git(["fetch", "--prune", "origin"], vault=vault, allow_offline=True)
    remote_ref = f"refs/remotes/origin/{branch}"
    if not _ref_exists(vault, remote_ref):
        return
    rc_head, _, _ = _git(["rev-parse", "--verify", "--quiet", "HEAD"], vault=vault, check=False)
    if rc_head != 0:
        _ff_merge_with_untracked_manifest(vault, remote_ref)
        return
    rc_behind, _, _ = _git(["merge-base", "--is-ancestor", "HEAD", remote_ref], vault=vault, check=False)
    if rc_behind == 0:
        _ff_merge_with_untracked_manifest(vault, remote_ref)
        return
    rc_ahead, _, _ = _git(["merge-base", "--is-ancestor", remote_ref, "HEAD"], vault=vault, check=False)
    if rc_ahead == 0:
        return
    raise SyncError("vault branch diverged from origin; reconcile vault history before syncing")


def cmd_sync(args: argparse.Namespace) -> int:
    data_dir = resolve_data_dir(args.data_dir)
    vault_res, data_res = validate_vault_boundaries(args.vault, data_dir, allow_missing_vault=False)
    if not (vault_res / ".git").is_dir():
        raise SyncError("vault is not an initialized git repository; run init first")

    origin_url = _get_vault_origin_url(vault_res)
    validate_remote_transport(origin_url, allow_local_remote=args.allow_local_remote)
    _check_vault_clean(vault_res)
    branch = _get_vault_branch(vault_res)
    _manifest, manifest_allowed = _load_manifest(vault_res)

    filter_ids: set[str] | None = None
    if args.project:
        filter_ids = {_validate_id(p, _PROJECT_ID_RE, "--project") for p in args.project}
        if manifest_allowed is not None and not filter_ids.issubset(manifest_allowed):
            raise SyncError("requested --project is not in manifest.toml allowed_project_ids")

    if not args.dry_run:
        try:
            _sync_fetch_and_ff(vault_res, branch)
        except OfflineError as exc:
            code = EX_TEMPFAIL if args.require_online else 0
            payload = {"status": "offline", "detail": str(exc), "exit_code": code}
            _emit(args, payload, [f"Remote unreachable (offline); local state untouched. ({exc})"])
            return code
        _manifest, manifest_allowed = _load_manifest(vault_res)
        if filter_ids is not None and manifest_allowed is not None and not filter_ids.issubset(manifest_allowed):
            raise SyncError("requested --project is not in manifest.toml allowed_project_ids")

    local_projects = _list_project_dirs(data_res / "projects", "local projects")
    vault_projects = _list_project_dirs(vault_res / "projects", "vault projects")

    candidate_ids = sorted(local_projects.keys() | vault_projects.keys())
    if manifest_allowed is not None:
        candidate_ids = [pid for pid in candidate_ids if pid in manifest_allowed]
    if filter_ids is not None:
        candidate_ids = [pid for pid in candidate_ids if pid in filter_ids]

    refused_projects: list[str] = []
    eligible_ids: list[str] = []
    local_cfgs: dict[str, dict[str, Any] | None] = {}
    vault_metas: dict[str, dict[str, Any] | None] = {}

    for pid in candidate_ids:
        l_dir = local_projects.get(pid)
        v_dir = vault_projects.get(pid)
        l_cfg = _load_local_project_config(l_dir, pid) if l_dir is not None else None
        v_meta = _load_vault_meta(v_dir, pid) if v_dir is not None else None
        if l_cfg is not None:
            eligible, reason = _check_project_eligibility(pid, l_cfg)
            if not eligible:
                if reason is not None:
                    refused_projects.append(reason)
                continue
        elif v_meta is None:
            continue
        eligible_ids.append(pid)
        local_cfgs[pid] = l_cfg
        vault_metas[pid] = v_meta

    if refused_projects:
        raise SyncError("; ".join(refused_projects))

    actions: list[FileAction] = []
    next_base_by_pid: dict[str, dict[str, str]] = {}
    locks: list[AdvisoryLock] = []
    try:
        for pid in eligible_ids:
            state_dir = data_res / "projects" / pid / "state"
            lock = AdvisoryLock(state_dir)
            lock.__enter__()
            locks.append(lock)

        for pid in eligible_ids:
            l_root = data_res / "projects" / pid
            v_root = vault_res / "projects" / pid
            base_hashes = _load_note_base_hashes(data_res, pid)
            next_hashes: dict[str, str] = {}
            _plan_project_meta_sync(pid, l_root, v_root, local_cfgs[pid], vault_metas[pid], actions)
            _plan_note_sync(pid, l_root / "notes", v_root / "notes", actions, base_hashes, next_hashes)
            next_base_by_pid[pid] = next_hashes
            _plan_guard_sync(pid, l_root / "guards", v_root / "guards", actions)
            if args.include_drafts:
                _plan_draft_sync(pid, l_root / "state" / "drafts", v_root / "drafts", actions)

        # Fail-closed scan of EVERY push and apply (and quarantined) payload BEFORE any write.
        for act in actions:
            scan_payload_fail_closed(
                args.passdown_bin,
                act.scan_content if act.scan_content is not None else act.content,
                scan_kind=act.scan_kind,
                allow_personal=args.allow_personal,
                label=f"{act.direction} {act.kind} {act.project_id}/{act.item_id}",
            )

        push_actions = [a for a in actions if a.direction == "push"]
        apply_actions = [a for a in actions if a.direction == "apply"]
        conflict_actions = [a for a in actions if a.direction == "conflict"]

        if args.dry_run:
            exit_code = EXIT_CONFLICT if conflict_actions else 0
            payload = {
                "status": "dry_run",
                "projects": eligible_ids,
                "push": [a.summary for a in push_actions],
                "apply": [a.summary for a in apply_actions],
                "conflicts": [a.summary for a in conflict_actions],
                "exit_code": exit_code,
            }
            lines = [
                f"Dry run across {len(eligible_ids)} project(s): "
                f"{len(push_actions)} push, {len(apply_actions)} apply, {len(conflict_actions)} conflict(s)."
            ]
            lines.extend(f"  - {a.summary}" for a in actions)
            _emit(args, payload, lines)
            return exit_code

        overwrite_local = [a for a in apply_actions if a.overwrite_local and a.local_path is not None]
        backup_dir = _create_backup_snapshot(data_res, overwrite_local)

        for act in apply_actions:
            assert act.local_path is not None
            write_atomic_private(act.local_path, act.content, f"local {act.kind} {act.project_id}/{act.item_id}")

        _ensure_conflicts_excluded(vault_res)
        for act in conflict_actions:
            assert act.conflict_path is not None
            write_atomic_private(
                vault_res / act.conflict_path,
                act.content,
                f"conflict {act.kind} {act.project_id}/{act.item_id}",
            )

        staged_rel_paths: list[str] = []
        manifest_path = vault_res / "manifest.toml"
        if manifest_path.exists():
            staged_rel_paths.append("manifest.toml")
        for act in push_actions:
            assert act.vault_path is not None and act.rel_vault is not None
            write_atomic_private(act.vault_path, act.content, f"vault {act.kind} {act.project_id}/{act.item_id}")
            staged_rel_paths.append(act.rel_vault)

        pushed = False
        offline_after_apply = False
        try:
            pushed = _commit_and_push(vault_res, branch, sorted(set(staged_rel_paths)), allow_offline=True)
        except OfflineError as exc:
            offline_after_apply = True
            for pid, next_hashes in next_base_by_pid.items():
                _save_note_base_hashes(data_res, pid, next_hashes)
            if args.require_online:
                payload = {
                    "status": "offline",
                    "detail": str(exc),
                    "applied": len(apply_actions),
                    "conflicts": [a.summary for a in conflict_actions],
                    "exit_code": EX_TEMPFAIL,
                }
                _emit(args, payload, [f"Remote unreachable during push; committed locally. ({exc})"])
                return EX_TEMPFAIL
        else:
            # Persist last-agreed note SHA-256 hashes locally (never synced to vault).
            for pid, next_hashes in next_base_by_pid.items():
                _save_note_base_hashes(data_res, pid, next_hashes)

        exit_code = EXIT_CONFLICT if conflict_actions else 0
        payload = {
            "status": "conflict" if conflict_actions else ("offline" if offline_after_apply else "ok"),
            "projects": eligible_ids,
            "pushed": pushed,
            "push_count": len(push_actions),
            "apply_count": len(apply_actions),
            "conflict_count": len(conflict_actions),
            "conflicts": [str(a.conflict_path).replace(os.sep, "/") for a in conflict_actions],
            "backup": backup_dir.name if backup_dir is not None else None,
            "include_drafts": bool(args.include_drafts),
            "exit_code": exit_code,
        }
        lines = [
            f"Synced {len(eligible_ids)} project(s): "
            f"{len(push_actions)} pushed, {len(apply_actions)} applied, {len(conflict_actions)} conflict(s)."
        ]
        if backup_dir is not None:
            lines.append(f"Backup snapshot: {backup_dir.name}")
        for act in conflict_actions:
            lines.append(f"CONFLICT: {act.summary}")
        _emit(args, payload, lines)
        return exit_code
    finally:
        for lock in reversed(locks):
            lock.__exit__(None, None, None)


def cmd_status(args: argparse.Namespace) -> int:
    data_dir = resolve_data_dir(args.data_dir)
    vault_res, data_res = validate_vault_boundaries(args.vault, data_dir, allow_missing_vault=False)
    if not (vault_res / ".git").is_dir():
        raise SyncError("vault is not an initialized git repository; run init first")

    origin_url = _get_vault_origin_url(vault_res)
    remote_ok = True
    remote_note = "ok"
    try:
        validate_remote_transport(origin_url, allow_local_remote=args.allow_local_remote)
    except SyncError as exc:
        remote_ok = False
        remote_note = str(exc)

    _manifest, manifest_allowed = _load_manifest(vault_res)
    branch = _get_vault_branch(vault_res)
    local_projects = _list_project_dirs(data_res / "projects", "local projects")
    vault_projects = _list_project_dirs(vault_res / "projects", "vault projects")

    filter_ids = (
        {_validate_id(p, _PROJECT_ID_RE, "--project") for p in args.project} if args.project else None
    )

    eligible: list[str] = []
    refused: list[dict[str, str]] = []
    for pid, l_dir in local_projects.items():
        if filter_ids is not None and pid not in filter_ids:
            continue
        if manifest_allowed is not None and pid not in manifest_allowed:
            continue
        cfg = _load_local_project_config(l_dir, pid)
        if cfg is None:
            continue
        ok, reason = _check_project_eligibility(pid, cfg)
        if ok:
            eligible.append(pid)
        elif reason is not None:
            refused.append({"project_id": pid, "reason": reason})

    conflicts = _list_conflicts(vault_res)
    backups = _list_backups(data_res)
    _, status_out, _ = _git(["status", "--porcelain=v1", "--untracked-files=normal"], vault=vault_res)
    dirty_tracked = [
        line[3:].strip()
        for line in status_out.splitlines()
        if len(line) >= 4 and line[:2] != "??" and not line[3:].strip().startswith(".conflicts")
    ]

    payload = {
        "vault": redact_diagnostic(str(vault_res), 200),
        "branch": branch,
        "remote": redact_remote_url(origin_url),
        "remote_policy_ok": remote_ok,
        "remote_policy_note": remote_note,
        "allowed_project_ids": manifest_allowed,
        "eligible_local_projects": eligible,
        "vault_projects": sorted(vault_projects.keys()),
        "refused_local_projects": refused,
        "conflicts": conflicts,
        "backups": backups,
        "dirty_tracked_files": dirty_tracked,
    }
    lines = [
        f"Vault branch: {branch} (remote: {payload['remote']}, policy: {remote_note})",
        f"Eligible local projects: {len(eligible)}; vault projects: {len(vault_projects)}",
        f"Conflicts: {len(conflicts)}; backups: {len(backups)}; dirty tracked files: {len(dirty_tracked)}",
    ]
    for item in refused:
        lines.append(f"REFUSED {item['project_id']}: {item['reason']}")
    for conflict in conflicts:
        lines.append(f"CONFLICT: {conflict}")
    _emit(args, payload, lines)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="passdown-sync",
        description="Zero-infra private Git vault sync for Passdown (stdlib Python 3).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialize or verify a private Git sync vault.")
    p_init.add_argument("--vault", type=Path, required=True, help="Path to local vault checkout outside PASSDOWN_DATA_DIR.")
    p_init.add_argument("--remote", help="Private Git remote URL (ssh://, git@, https://, or local bare repo with --allow-local-remote).")
    p_init.add_argument("--data-dir", type=Path, help="Override PASSDOWN_DATA_DIR.")
    p_init.add_argument("--project", action="append", help="Restrict vault manifest allowed_project_ids (repeatable).")
    p_init.add_argument("--allow-local-remote", action="store_true", help="Allow local bare repository or file:// remotes.")
    p_init.add_argument("--passdown-bin", default="passdown", help="Path to passdown binary.")
    p_init.add_argument("--format", choices=("plain", "json"), default="plain")

    p_sync = sub.add_parser("sync", help="Bidirectionally sync portable Passdown state with the vault.")
    p_sync.add_argument("--vault", type=Path, required=True, help="Path to local vault checkout outside PASSDOWN_DATA_DIR.")
    p_sync.add_argument("--data-dir", type=Path, help="Override PASSDOWN_DATA_DIR.")
    p_sync.add_argument("--passdown-bin", default="passdown", help="Path to passdown binary.")
    p_sync.add_argument("--project", action="append", help="Sync only specified project_id (repeatable).")
    p_sync.add_argument("--include-drafts", action="store_true", help="Opt in to syncing state/drafts/*.json.")
    p_sync.add_argument("--allow-personal", action="store_true", help="Allow personal details on notes/guards/meta (never drafts).")
    p_sync.add_argument("--allow-local-remote", action="store_true", help="Allow local bare repository or file:// remotes.")
    p_sync.add_argument("--require-online", action="store_true", help="Exit 75 instead of 0 when the remote is unreachable.")
    p_sync.add_argument("--dry-run", action="store_true", help="Plan and scan without modifying local files or vault.")
    p_sync.add_argument("--format", choices=("plain", "json"), default="plain")

    p_status = sub.add_parser("status", help="Inspect vault health, eligible projects, conflicts, and backups.")
    p_status.add_argument("--vault", type=Path, required=True, help="Path to local vault checkout outside PASSDOWN_DATA_DIR.")
    p_status.add_argument("--data-dir", type=Path, help="Override PASSDOWN_DATA_DIR.")
    p_status.add_argument("--project", action="append", help="Filter local project inspection to project_id (repeatable).")
    p_status.add_argument("--allow-local-remote", action="store_true", help="Allow local bare repository or file:// remotes.")
    p_status.add_argument("--format", choices=("plain", "json"), default="plain")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            return cmd_init(args)
        if args.command == "sync":
            return cmd_sync(args)
        if args.command == "status":
            return cmd_status(args)
        parser.error("unknown subcommand")
        return 2
    except LockTimeoutError as exc:
        sys.stderr.write(f"error: {redact_diagnostic(str(exc))}\n")
        return 1
    except SyncError as exc:
        sys.stderr.write(f"error: {redact_diagnostic(str(exc))}\n")
        return 1
    except (OSError, UnicodeError):
        sys.stderr.write("error: unexpected local I/O or encoding error\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
