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
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
MAX_PROJECT_CONFIG_BYTES = 64 * 1024
MAX_MANIFEST_BYTES = 64 * 1024
MAX_META_BYTES = 64 * 1024
MAX_SYNC_STATE_BYTES = 1024 * 1024
MAX_NOTE_BYTES = 1024 * 1024
MAX_GUARD_BYTES = 256 * 1024
MAX_DRAFT_BYTES = 256 * 1024
MAX_SCAN_OUTPUT_BYTES = 512 * 1024
MAX_GIT_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_STDERR_BYTES = 128 * 1024
MAX_BACKUP_SNAPSHOTS = 5
MAX_DISMISSED_IDS = 1024
MAX_PUSH_RETRIES = 1
LOCK_TIMEOUT_SECS = 0.5
GIT_TIMEOUT_SECS = 60
SCAN_TIMEOUT_SECS = 30
READ_CHUNK_BYTES = 8192
EX_TEMPFAIL = 75
EXIT_CONFLICT = 3

PROJECT_ID_HEX_LEN = 16
_PROJECT_ID_RE = re.compile(r"[0-9a-f]{16}")
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")
_SAFE_RULE_RE = re.compile(r"[A-Za-z0-9_.:-]{1,48}")
_SAFE_NOTE_ID_RE = re.compile(r"[a-z0-9_][a-z0-9_-]{0,63}")
_SAFE_DRAFT_ID_RE = re.compile(r"draft-[a-z0-9_-]{1,58}")
_SCP_REMOTE_RE = re.compile(r"[A-Za-z0-9._-]+@(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+):.+")
_STAGED_PATH_RE = re.compile(
    r"(?:manifest\.toml|projects/[0-9a-f]{16}/(?:"
    r"meta\.toml|"
    r"notes/[a-z0-9_][a-z0-9_-]{0,63}\.md|"
    r"guards/[a-z0-9_][a-z0-9_-]{0,63}\.toml|"
    r"drafts/draft-[a-z0-9_-]{1,58}\.json"
    r"))"
)
_BACKUP_NAME_RE = re.compile(r"\d{8}T\d{6}Z-\d{3,}")
_MAC_PRIVATE_ALIASES = ("/var", "/tmp", "/etc")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_LOCK_FILE_NAME = ".passdown.lock"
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
        r"pre-receive hook",
        r"hook declined",
        r"cannot lock ref",
        r"remote rejected",
        r"permission denied",
        r"authentication failed",
        r"invalid username or password",
        r"repository not found",
        r"does not appear to be a git repository",
        r"requested url returned error: 40[134]",
        r"host key verification failed",
    )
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


class SubprocessTimeoutError(SyncError):
    """Subprocess exceeded its configured timeout."""


class NonFastForwardError(SyncError):
    """Remote branch advanced between fetch and push."""

    def __init__(
        self,
        message: str,
        *,
        committed: bool = False,
        created_commit_sha: str | None = None,
        pre_head: str | None = None,
        pre_vault_bytes: dict[str, bytes | None] | None = None,
    ) -> None:
        super().__init__(message)
        self.committed = committed
        self.created_commit_sha = created_commit_sha
        self.pre_head = pre_head
        self.pre_vault_bytes = pre_vault_bytes or {}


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
    write_vault: bool = True
    write_conflict: bool = True
    scan_kind: str = "text"  # "note" | "draft" | "text"
    scan_content: bytes | None = None
    summary: str = ""


@dataclasses.dataclass(frozen=True)
class ArtifactSpec:
    kind: str
    ext: str
    id_re: re.Pattern[str]
    max_bytes: int
    scan_kind: str
    subdir_name: str
    parse: Callable[[bytes, str, str], Any]
    resolve: Callable[[str, str, bytes, bytes, Any, Any, dict[str, str], dict[str, str]], tuple[str, str]]


def _safe_token(text: str, limit: int = 80) -> str:
    """Strip control characters and cap length for fixed/validated metadata labels."""
    cleaned = "".join(ch if ord(ch) >= 32 and ord(ch) != 127 else " " for ch in text).strip()
    return cleaned if len(cleaned) <= limit else cleaned[:limit] + "..."


def _strip_query_and_fragment(text: str) -> str:
    for sep in ("?", "#"):
        idx = text.find(sep)
        if idx >= 0:
            text = text[:idx]
    return text


def _describe_remote(raw: str) -> str:
    """Return a credential-free, query/fragment-free, path-safe remote description."""
    trimmed = raw.strip()
    scheme_pair = _split_url_scheme(trimmed)
    if scheme_pair is not None:
        scheme, rest = scheme_pair
        scheme_l = _ascii_lower(scheme)
        if scheme_l == "file":
            return "file://<local>"
        rest_clean = _strip_query_and_fragment(rest)
        authority, _, path = rest_clean.partition("/")
        host_port = authority.rsplit("@", 1)[-1]
        if path:
            return f"{scheme_l}://{_safe_token(host_port, 64)}/{_safe_token(path, 80)}"
        return f"{scheme_l}://{_safe_token(host_port, 64)}"
    if _SCP_REMOTE_RE.fullmatch(trimmed):
        after_at = _strip_query_and_fragment(trimmed.split("@", 1)[1])
        return _safe_token(after_at, 120)
    return "<local-remote>"


def _parse_porcelain_push_rejections(stdout_text: str) -> tuple[bool, bool, str | None]:
    """Return `(saw_rejection, is_non_ff, reason)` from `git push --porcelain` stdout."""
    saw_rejection = False
    saw_non_ff = False
    saw_non_retryable = False
    first_reason: str | None = None
    for raw_line in stdout_text.splitlines():
        parts = raw_line.split("\t")
        if len(parts) < 3 or parts[0] != "!":
            continue
        saw_rejection = True
        summary = parts[2].strip()
        summary_low = _ascii_lower(summary)
        if summary_low in ("[rejected] (non-fast-forward)", "[rejected] (fetch first)"):
            saw_non_ff = True
            first_reason = first_reason or "non-fast-forward"
        else:
            saw_non_retryable = True
            if "hook declined" in summary_low or "pre-receive" in summary_low:
                first_reason = first_reason or "server hook rejected"
            elif "cannot lock ref" in summary_low:
                first_reason = first_reason or "remote ref locked"
            else:
                first_reason = first_reason or "push rejected"
    return saw_rejection, (saw_non_ff and not saw_non_retryable), first_reason


def _classify_git_error(stderr_text: str) -> str:
    low = _ascii_lower(stderr_text)
    if "permission denied" in low or "authentication failed" in low or "invalid username or password" in low:
        return "authentication failed"
    if "host key verification failed" in low:
        return "host key verification failed"
    if "repository not found" in low or "does not appear to be a git repository" in low:
        return "repository not found"
    if "pre-receive hook" in low or "hook declined" in low:
        return "server hook rejected"
    if "cannot lock ref" in low:
        return "remote ref locked"
    if "rejected" in low:
        return "push rejected"
    if "would be overwritten" in low:
        return "working tree file would be overwritten"
    if "not possible to fast-forward" in low:
        return "cannot fast-forward"
    if "no such ref" in low or "couldn't find remote ref" in low:
        return "remote ref not found"
    return "unexpected error"


def _ascii_lower(text: str) -> str:
    """Lowercase ASCII A-Z only, matching Rust `str::to_ascii_lowercase`."""
    return "".join(chr(ord(ch) + 32) if "A" <= ch <= "Z" else ch for ch in text)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Remote URL normalization & project_id parity with src/project.rs
# ---------------------------------------------------------------------------


def _split_url_scheme(raw: str) -> tuple[str, str] | None:
    idx = raw.find("://")
    if idx < 0:
        return None
    scheme = raw[:idx]
    if not scheme or not all(ch.isascii() and (ch.isalnum() or ch in "+-.") for ch in scheme):
        return None
    return scheme, raw[idx + 3 :]


def _is_windows_drive_path(raw: str) -> bool:
    return len(raw) >= 2 and raw[0].isascii() and raw[0].isalpha() and raw[1] == ":"


def _is_unc_path(raw: str) -> bool:
    return raw.startswith("\\\\") or (raw.startswith("//") and len(raw) > 2 and raw[2] != "/")


def _strip_prefix_ignore_ascii_case(s: str, prefix: str) -> str | None:
    if len(s) >= len(prefix) and _ascii_lower(s[: len(prefix)]) == _ascii_lower(prefix):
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
        if _ascii_lower(after_q[:4]) == "unc/":
            return "//" + after_q[4:]
        if _is_windows_drive_path(after_q):
            return after_q
    return slash_path


def _normalize_windows_drive_path(raw: str) -> str:
    slash_norm = raw.replace("\\", "/")
    if len(slash_norm) < 2:
        return _strip_trailing_git_and_slashes(slash_norm)
    drive, rest = slash_norm[:2], slash_norm[2:]
    is_abs = rest.startswith("/")
    joined = "/".join(_clean_slash_segments(rest, is_abs=is_abs))
    return f"{drive}/{joined}" if is_abs else f"{drive}{joined}"


def _normalize_unc_path(raw: str) -> str:
    slash_norm = _strip_windows_verbatim_prefix(raw.replace("\\", "/"))
    if _is_windows_drive_path(slash_norm):
        return _normalize_windows_drive_path(slash_norm)
    return "//" + "/".join(_clean_slash_segments(slash_norm.lstrip("/"), is_abs=True))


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
        resolved_str = os.path.realpath(slash_norm) if os.path.exists(slash_norm) else _normalize_lexically(slash_norm)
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
    if base_dir is None and not stripped.startswith(("../", "./")) and stripped not in (".", ".."):
        return f"./{stripped}"
    return stripped


def _split_host_and_port(host_port: str) -> tuple[str, str | None]:
    if host_port.startswith("["):
        close = host_port.find("]")
        if close >= 0:
            host = host_port[: close + 1]
            after = host_port[close + 1 :]
            return (host, after[1:]) if after.startswith(":") else (host, None)
    if ":" in host_port:
        host, port = host_port.rsplit(":", 1)
        if ":" not in host and (port == "" or (port.isascii() and port.isdigit())):
            return host, port
    return host_port, None


def _strip_default_port(scheme_lower: str, host_port: str) -> str:
    default_port = {"ssh": "22", "https": "443", "http": "80"}.get(scheme_lower)
    host, port = _split_host_and_port(host_port)
    host_lower = _ascii_lower(host)
    return f"{host_lower}:{port}" if (port and port != default_port) else host_lower


def _format_normalized_host_path(host: str, path: str) -> str:
    host_lower = _ascii_lower(host)
    clean_path = _strip_trailing_git_and_slashes(_ascii_lower(path.lstrip("/")))
    return host_lower if not clean_path else f"{host_lower}/{clean_path}"


def _normalize_scheme_url(scheme: str, rest: str) -> str:
    scheme_lower = _ascii_lower(scheme)
    slash = rest.find("/")
    authority, path = (rest[:slash], rest[slash + 1 :]) if slash >= 0 else (rest, "")
    at = authority.rfind("@")
    host_port = authority[at + 1 :] if at >= 0 else authority
    return _format_normalized_host_path(_strip_default_port(scheme_lower, host_port), path)


def _normalize_file_url(rest: str, base_dir: Path | None) -> str:
    if not rest:
        return ""
    after_lh = _strip_prefix_ignore_ascii_case(rest, "localhost/")
    if after_lh is not None:
        path_part = "/" + after_lh
    elif _ascii_lower(rest) == "localhost":
        path_part = "/"
    else:
        path_part = rest

    if path_part.startswith("/") and _is_windows_drive_path(path_part[1:]):
        return _normalize_windows_drive_path(path_part[1:])
    if _is_windows_drive_path(path_part):
        return _normalize_windows_drive_path(path_part)
    if path_part.startswith(("/", "./", "../", ".\\", "..\\")) or path_part in (".", ".."):
        return _normalize_local_fs_path(path_part, base_dir)
    return _normalize_unc_path("//" + path_part)


def _split_scp_url(raw: str) -> tuple[str, str, str]:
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

    before, after = raw[:colon], raw[colon + 1 :]
    if not before or "/" in before or "\\" in before:
        return "not_scp", "", ""
    at = before.rfind("@")
    has_userinfo = at >= 0
    host = before[at + 1 :] if has_userinfo else before
    if not host or (not has_userinfo and len(host) == 1 and host.isascii() and host.isalpha()):
        return "not_scp", "", ""
    if not has_userinfo:
        first_segment = after.split("/", 1)[0]
        if first_segment and first_segment.isascii() and first_segment.isdigit():
            return "host_port_path", "", ""
    return "scp", host, after


def _is_local_fs_path(raw: str) -> bool:
    if raw in (".", "..") or raw.startswith(("/", "./", "../", ".\\", "..\\", "~/", "~\\")) or "\\" in raw:
        return True
    without_slashes = raw.rstrip("/")
    _, ext = os.path.splitext(without_slashes)
    if _ascii_lower(without_slashes) == ".git" or _ascii_lower(ext) == ".git":
        if "/" not in without_slashes:
            return True
        first = without_slashes.split("/", 1)[0]
        return "." not in first and ":" not in first and not first.startswith("[") and _ascii_lower(first) != "localhost"
    return False


def normalize_remote_url(raw: str, base_dir: Path | None = None) -> str:
    """Canonicalize a raw remote URL identically to `src/project.rs`."""
    trimmed = raw.strip()
    if not trimmed:
        return ""
    scheme_pair = _split_url_scheme(trimmed)
    if scheme_pair is not None:
        scheme, rest = scheme_pair
        return _normalize_file_url(rest, base_dir) if _ascii_lower(scheme) == "file" else _normalize_scheme_url(scheme, rest)
    if _is_windows_drive_path(trimmed):
        return _normalize_windows_drive_path(trimmed)
    if _is_unc_path(trimmed):
        return _normalize_unc_path(trimmed)
    kind, host, path = _split_scp_url(trimmed)
    if kind == "scp":
        return _format_normalized_host_path(host, path)
    if kind == "host_port_path":
        return _strip_trailing_git_and_slashes(_ascii_lower(trimmed))
    if _is_local_fs_path(trimmed):
        return _normalize_local_fs_path(trimmed, base_dir)
    return _strip_trailing_git_and_slashes(_ascii_lower(trimmed))


def compute_project_id_from_remote(remote_url: str) -> str | None:
    """Return `sha256("remote:<normalized>")[:16]` matching `src/project.rs`."""
    normalized = normalize_remote_url(remote_url)
    if not normalized:
        return None
    return _sha256_hex(f"remote:{normalized}".encode("utf-8"))[:PROJECT_ID_HEX_LEN]


def compute_project_id_from_stored_remote(stored_remote_url: str) -> str | None:
    """Compute `project_id` verbatim from stored `project.toml`/`meta.toml` `remote_url` (matching `src/project.rs`)."""
    if not stored_remote_url or not stored_remote_url.strip():
        return None
    return _sha256_hex(f"remote:{stored_remote_url}".encode("utf-8"))[:PROJECT_ID_HEX_LEN]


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


def assert_no_symlink_components(path: Path, label: str, *, allow_missing_tail: bool = False) -> None:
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
    if xdg.strip() and Path(xdg).is_absolute():
        return Path(xdg) / "passdown"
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
    raise SyncError("could not determine Passdown data directory")


def _paths_overlap(a: Path, b: Path) -> bool:
    for left, right in ((a, b), (b, a)):
        try:
            left.relative_to(right)
            return True
        except ValueError:
            continue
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

    for ancestor in vault_res.parents:
        try:
            os.lstat(ancestor / ".git")
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise SyncError("cannot inspect vault parent for git repository overlap") from exc
        raise SyncError("vault path must not be nested inside another git repository")

    if vault_res.exists():
        if not vault_res.is_dir():
            raise SyncError("vault path must be a directory")
        try:
            st = os.lstat(vault_res / ".git")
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
    try:
        fd = os.open(str(path), os.O_RDONLY | _O_NOFOLLOW)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SyncError(f"{label} must not be a symlink") from exc
        raise SyncError(f"failed to open {label}") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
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
    try:
        return read_bounded_bytes(path, max_bytes, label).decode("utf-8")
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
        try:
            fd = os.open(str(candidate), os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, 0o600)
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

    def __init__(self, lock_dir: Path, timeout_secs: float = LOCK_TIMEOUT_SECS, *, lock_name: str = _LOCK_FILE_NAME) -> None:
        self.state_dir = lock_dir
        self.timeout_secs = timeout_secs
        self._fd: int | None = None
        self.path = lock_dir / lock_name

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

        try:
            fd = os.open(str(self.path), os.O_RDWR | os.O_CREAT | _O_NOFOLLOW, 0o600)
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
    escapes = {"\\": "\\\\", '"': '\\"', "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}
    out = ['"']
    for ch in value:
        if ch in escapes:
            out.append(escapes[ch])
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
            encoded = "[" + ", ".join(_toml_escape_string(str(item)) for item in val) + "]"
        else:
            raise SyncError("unsupported TOML value type")
        lines.append(f"{key} = {encoded}")
    rendered = "\n".join(lines) + "\n"
    tomllib.loads(rendered)
    return rendered


# ---------------------------------------------------------------------------
# Subprocess runner, remote transport policy, and Git helpers
# ---------------------------------------------------------------------------


def _drain_stream(stream: Any, max_bytes: int, overflow_flag: threading.Event, kill_cb: Any, out_buf: list[bytes]) -> None:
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

    t_out = threading.Thread(target=_drain_stream, args=(proc.stdout, max_stdout_bytes, overflow, kill_proc, stdout_chunks), daemon=True)
    t_err = threading.Thread(target=_drain_stream, args=(proc.stderr, max_stderr_bytes, overflow, kill_proc, stderr_chunks), daemon=True)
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
        raise SubprocessTimeoutError(f"{label} timed out") from exc
    finally:
        t_out.join(timeout=2)
        t_err.join(timeout=2)
    if overflow.is_set():
        raise SyncError(f"{label} output exceeded size limit")
    return rc, b"".join(stdout_chunks), b"".join(stderr_chunks)


def _sanitized_env(*, for_git: bool) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _STRIPPED_ENV_KEYS}
    env["LC_ALL"] = "C"
    if for_git:
        env["GIT_TERMINAL_PROMPT"] = "0"
        env["GIT_OPTIONAL_LOCKS"] = "0"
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
        scheme = _ascii_lower(scheme_pair[0])
        if scheme in ("http", "git"):
            raise SyncError("insecure remote transport refused")
        if scheme in ("https", "ssh"):
            return remote
        if scheme == "file":
            if not allow_local_remote:
                raise SyncError("local file:// remote refused without --allow-local-remote")
            return remote
        raise SyncError("unsupported remote transport scheme refused")

    prefix_before_slash = remote.split("/", 1)[0]
    if "::" in prefix_before_slash and not prefix_before_slash.startswith("[") and "@" not in prefix_before_slash:
        raise SyncError("git remote helper transport refused")
    if _SCP_REMOTE_RE.fullmatch(remote):
        return remote
    if remote.startswith(("/", "./", "../", "~/", "~\\", "\\\\")) or _is_windows_drive_path(remote) or os.path.exists(remote):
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
) -> tuple[int, bytes, str]:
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
    try:
        rc, stdout_b, stderr_b = run_subprocess_bounded(
            cmd,
            timeout_secs=GIT_TIMEOUT_SECS,
            max_stdout_bytes=MAX_GIT_OUTPUT_BYTES,
            max_stderr_bytes=MAX_STDERR_BYTES,
            label="git",
            env=_sanitized_env(for_git=True),
        )
    except SubprocessTimeoutError as exc:
        if allow_offline:
            raise OfflineError("remote operation timed out") from exc
        raise
    stderr_s = stderr_b.decode("utf-8", errors="replace")
    if rc != 0:
        if allow_offline and _is_offline_stderr(stderr_s):
            raise OfflineError("remote unreachable (network/DNS/connect error)")
        if check:
            sub = _safe_token(args[0], 24) if args else "command"
            raise SyncError(f"git {sub} failed (exit {rc}): {_classify_git_error(stderr_s)}")
    return rc, stdout_b, stderr_s


def _get_vault_effective_urls(vault: Path) -> tuple[list[str], list[str]]:
    """Return resolved `(fetch_urls, push_urls)` for `origin` (honoring pushurl/insteadOf/pushInsteadOf)."""
    rc_f, fetch_b, _ = _git(["remote", "get-url", "--all", "origin"], vault=vault, check=False)
    fetch_urls = [line.strip() for line in fetch_b.decode("utf-8", errors="replace").splitlines() if line.strip()] if rc_f == 0 else []
    if not fetch_urls:
        raise SyncError("vault repository has no configured 'origin' fetch URL")
    rc_p, push_b, _ = _git(["remote", "get-url", "--push", "--all", "origin"], vault=vault, check=False)
    push_urls = [line.strip() for line in push_b.decode("utf-8", errors="replace").splitlines() if line.strip()] if rc_p == 0 else []
    if not push_urls:
        raise SyncError("vault repository has no configured 'origin' push URL")
    return fetch_urls, push_urls


def _validate_clone_remote(raw_remote: str, *, allow_local_remote: bool) -> str:
    """Validate raw remote AND offline `insteadOf`-resolved URL before running `git clone`."""
    remote_url = validate_remote_transport(raw_remote, allow_local_remote=allow_local_remote)
    rc, out_b, _ = _git(["ls-remote", "--get-url", "--", remote_url], vault=None, check=False)
    effective = out_b.decode("utf-8", errors="replace").strip() if rc == 0 else ""
    if not effective:
        raise SyncError("could not resolve effective remote URL before clone")
    validate_remote_transport(effective, allow_local_remote=allow_local_remote)
    return remote_url


def _validate_vault_remotes(vault: Path, *, allow_local_remote: bool) -> tuple[list[str], list[str]]:
    fetch_urls, push_urls = _get_vault_effective_urls(vault)
    for url in fetch_urls:
        validate_remote_transport(url, allow_local_remote=allow_local_remote)
    for url in push_urls:
        validate_remote_transport(url, allow_local_remote=allow_local_remote)
    return fetch_urls, push_urls


def _get_vault_branch(vault: Path) -> str:
    rc, stdout_b, _ = _git(["symbolic-ref", "--quiet", "--short", "HEAD"], vault=vault, check=False)
    if rc == 0:
        branch = stdout_b.decode("utf-8", errors="replace").strip()
        if branch:
            return branch
    raise SyncError("vault HEAD is detached; checkout a branch before syncing")


def _get_head_oid(vault: Path) -> str | None:
    rc, stdout_b, _ = _git(["rev-parse", "--verify", "--quiet", "HEAD"], vault=vault, check=False)
    if rc != 0:
        return None
    oid = stdout_b.decode("utf-8", errors="replace").strip()
    return oid or None


def _ref_exists(vault: Path, ref: str) -> bool:
    rc, _, _ = _git(["show-ref", "--verify", "--quiet", ref], vault=vault, check=False)
    return rc == 0


def _ensure_conflicts_excluded(vault: Path) -> None:
    exclude_path = vault / ".git" / "info" / "exclude"
    assert_no_symlink_components(exclude_path, "git exclude file", allow_missing_tail=True)
    existing = read_bounded_utf8(exclude_path, MAX_MANIFEST_BYTES, "git exclude file") if exclude_path.exists() else ""
    lines = [line.strip() for line in existing.splitlines()]
    if ".conflicts/" in lines or ".conflicts" in lines:
        return
    prefix = "" if (not existing or existing.endswith("\n")) else "\n"
    write_atomic_private(exclude_path, (existing + prefix + ".conflicts/\n").encode("utf-8"), "git exclude file")


def _parse_porcelain_z(raw: bytes) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    tokens = raw.split(b"\x00")
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        idx += 1
        if len(tok) < 4:
            continue
        code = tok[:2].decode("ascii", errors="replace")
        path_str = tok[3:].decode("utf-8", errors="replace")
        if "R" in code or "C" in code:
            idx += 1  # skip rename/copy source path
        entries.append((code, path_str))
    return entries


def _inspect_vault_status(vault: Path) -> tuple[list[str], set[str]]:
    """Return `(disallowed_dirty, allowlisted_recoverable)` from strict porcelain-z parsing."""
    _, status_b, _ = _git(["status", "--porcelain=v1", "-z", "--untracked-files=all"], vault=vault)
    disallowed: list[str] = []
    allowlisted_recoverable: set[str] = set()
    for code, rel in _parse_porcelain_z(status_b):
        # Exempt `.conflicts/` ONLY when genuinely untracked (`??`).
        if (rel == ".conflicts" or rel.startswith(".conflicts/")) and code == "??":
            continue
        x_code = code[0] if len(code) >= 1 else " "
        # Refuse any pre-staged index entry, deletion, rename, copy, or unmerged state.
        if x_code not in (" ", "?") or "D" in code or "R" in code or "C" in code or "U" in code or code in ("AA", "DD"):
            disallowed.append(rel)
            continue
        if code in ("??", " M") and _STAGED_PATH_RE.fullmatch(rel):
            allowlisted_recoverable.add(rel)
            continue
        if code != "??":
            disallowed.append(rel)
    return disallowed, allowlisted_recoverable


def _check_vault_clean(vault: Path, *, allow_recoverable: bool = True) -> set[str]:
    disallowed, allowlisted_recoverable = _inspect_vault_status(vault)
    if disallowed:
        raise SyncError("vault working tree has disallowed staged, deleted, renamed, or uncommitted changes")
    if not allow_recoverable:
        tracked_mod = [p for p in allowlisted_recoverable if _is_tracked_in_index(vault, p)]
        if tracked_mod:
            raise SyncError("vault working tree has uncommitted tracked changes")
    return allowlisted_recoverable


def _is_tracked_in_index(vault: Path, rel_path: str) -> bool:
    rc, _, _ = _git(["ls-files", "--error-unmatch", "--", rel_path], vault=vault, check=False)
    return rc == 0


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
        raise SyncError("internal error: invalid scan kind")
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
            env=_sanitized_env(for_git=False),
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
        sev, field, rule = item.get("severity"), item.get("field"), item.get("rule")
        if sev not in ("secret", "personal_detail") or not isinstance(field, str) or not isinstance(rule, str):
            raise SyncError(f"passdown scan returned invalid finding metadata for {label}")
        if sev == "secret":
            has_secret_finding = True
        else:
            has_pii_finding = True
        safe_rule = rule if _SAFE_RULE_RE.fullmatch(rule) else "rule"
        finding_labels.append(f"{sev}:{safe_rule}")

    summary_suffix = ", ".join(finding_labels[:6]) if finding_labels else "blocked"
    detail = f"{len(findings)} finding(s): {summary_suffix}"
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
    if not raw or "/" in raw or "\\" in raw or ".." in raw or "\x00" in raw or raw.startswith("-") or not pattern.fullmatch(raw):
        raise SyncError(f"unsafe or invalid {label}")
    return raw


def _decode_and_normalize_text(raw_bytes: bytes, label: str) -> str:
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SyncError(f"{label} is not valid UTF-8") from exc
    if text.startswith("\ufeff"):
        text = text[1:]
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _parse_note_frontmatter(raw_bytes: bytes, expected_id: str, label: str) -> tuple[dict[str, Any], str]:
    cursor = _decode_and_normalize_text(raw_bytes, label)
    first_nl = cursor.find("\n")
    if first_nl >= 0:
        first_line = cursor[:first_nl].strip()
        if first_line.startswith("<!--") and first_line.endswith("-->"):
            cursor = cursor[first_nl + 1 :].lstrip("\n")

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
    if header.get("trigger_phrases") or header.get("not_read"):
        raise SyncError(f"{label} is marked withdrawn but metadata is not cleared")
    sources = header.get("sources", [])
    if isinstance(sources, list):
        for src in sources:
            if isinstance(src, dict) and (src.get("quotes") or src.get("section") is not None or src.get("symbol") is not None):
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
    normalized = _decode_and_normalize_text(raw_bytes, label)
    try:
        obj = tomllib.loads(normalized)
    except tomllib.TOMLDecodeError as exc:
        raise SyncError(f"{label} is not valid UTF-8 TOML") from exc
    if obj.get("id") != expected_id:
        raise SyncError(f"{label} guard id does not match filename")
    mode = obj.get("mode", "warn")
    if not isinstance(mode, str) or mode not in _GUARD_MODE_RANK:
        raise SyncError(f"{label} has invalid guard mode")
    return obj


def _strict_equal(a: Any, b: Any) -> bool:
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_strict_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_strict_equal(x, y) for x, y in zip(a, b, strict=True))
    return bool(a == b)


def _resolve_note(
    _pid: str, item_id: str, lbytes: bytes, vbytes: bytes, lmeta: Any, vmeta: Any, base: dict[str, str], next_base: dict[str, str]
) -> tuple[str, str]:
    lstatus = str(lmeta[0].get("status", "active"))
    vstatus = str(vmeta[0].get("status", "active"))
    lrank, vrank = _STATUS_RANK[lstatus], _STATUS_RANK[vstatus]
    lhash, vhash = _sha256_hex(lbytes), _sha256_hex(vbytes)
    if lrank > vrank:
        if lstatus == "withdrawn":
            _assert_withdrawn_cleared(lmeta[0], lmeta[1], "local note")
        next_base[item_id] = lhash
        return "push", f"{lstatus} > {vstatus}"
    if vrank > lrank:
        if vstatus == "withdrawn":
            _assert_withdrawn_cleared(vmeta[0], vmeta[1], "vault note")
        next_base[item_id] = vhash
        return "apply", f"{vstatus} > {lstatus}"
    if lstatus == "active" and base.get(item_id) == vhash:
        next_base[item_id] = lhash
        return "push", "fast-forward from last sync"
    if lstatus == "active" and base.get(item_id) == lhash:
        next_base[item_id] = vhash
        return "apply", "fast-forward from remote"
    if item_id in base:
        next_base[item_id] = base[item_id]
    return "conflict", f"both {lstatus}, diverging bytes"


def _resolve_guard(
    _pid: str, _item_id: str, _lbytes: bytes, _vbytes: bytes, ldoc: Any, vdoc: Any, _base: dict[str, str], _next_base: dict[str, str]
) -> tuple[str, str]:
    lmode, vmode = str(ldoc.get("mode", "warn")), str(vdoc.get("mode", "warn"))
    l_rest = {k: v for k, v in ldoc.items() if k != "mode"}
    v_rest = {k: v for k, v in vdoc.items() if k != "mode"}
    if _strict_equal(l_rest, v_rest) and lmode != vmode:
        if _GUARD_MODE_RANK[lmode] > _GUARD_MODE_RANK[vmode]:
            return "push", f"{lmode} > {vmode}"
        return "apply", f"{vmode} > {lmode}"
    return "conflict", "diverging guard definition"


def _resolve_draft(
    _pid: str, _item_id: str, _lbytes: bytes, _vbytes: bytes, ldoc: Any, vdoc: Any, _base: dict[str, str], _next_base: dict[str, str]
) -> tuple[str, str]:
    lstatus, vstatus = str(ldoc["status"]), str(vdoc["status"])
    l_term, v_term = lstatus in _TERMINAL_DRAFT_STATUSES, vstatus in _TERMINAL_DRAFT_STATUSES
    if l_term and not v_term:
        return "push", f"{lstatus} > {vstatus}"
    if v_term and not l_term:
        return "apply", f"{vstatus} > {lstatus}"
    return "conflict", f"{lstatus} vs {vstatus}"


_ARTIFACT_SPECS = (
    ArtifactSpec("note", ".md", _SAFE_NOTE_ID_RE, MAX_NOTE_BYTES, "note", "notes", _parse_note_frontmatter, _resolve_note),
    ArtifactSpec("guard", ".toml", _SAFE_NOTE_ID_RE, MAX_GUARD_BYTES, "text", "guards", _parse_guard, _resolve_guard),
)
_DRAFT_SPEC = ArtifactSpec("draft", ".json", _SAFE_DRAFT_ID_RE, MAX_DRAFT_BYTES, "draft", "drafts", _parse_draft, _resolve_draft)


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


def _resolve_conflict_target(vault: Path, pid: str, subdir_name: str, item_id: str, ext: str, content: bytes) -> tuple[str, bool]:
    """Never overwrite an existing differing `.conflicts/` file."""
    base_rel = f".conflicts/{pid}/{subdir_name}/{item_id}.remote{ext}"
    digest = _sha256_hex(content)
    candidates = [base_rel] + [f".conflicts/{pid}/{subdir_name}/{item_id}.remote.{digest[:n]}{ext}" for n in (8, 16, 24, 64)]
    for rel in candidates:
        path = vault / rel
        if not path.exists():
            return rel, True
        existing = read_bounded_bytes(path, max(MAX_NOTE_BYTES, MAX_GUARD_BYTES, MAX_DRAFT_BYTES), "conflict file")
        if existing == content:
            return rel, False
    raise SyncError(f"could not allocate non-colliding conflict filename for {pid}")


def _plan_artifact_dir(
    spec: ArtifactSpec,
    pid: str,
    local_dir: Path,
    vault_dir: Path,
    vault_root: Path,
    allowlisted_dirty: set[str],
    actions: list[FileAction],
    base_hashes: dict[str, str],
    pushed_base_hashes: dict[str, str],
    final_base_hashes: dict[str, str],
    pending_incoming: dict[str, str] | None = None,
) -> None:
    local_files = _list_subdir_entries(local_dir, spec.ext, spec.id_re, f"local {spec.subdir_name} ({pid})")
    vault_files = _list_subdir_entries(vault_dir, spec.ext, spec.id_re, f"vault {spec.subdir_name} ({pid})")
    all_ids = sorted(local_files.keys() | vault_files.keys())
    if spec.kind == "note" and pending_incoming:
        for stale_id in list(pending_incoming.keys()):
            if stale_id not in local_files:
                pending_incoming.pop(stale_id, None)
                base_hashes.pop(stale_id, None)
    for item_id in all_ids:
        lpath, vpath = local_files.get(item_id), vault_files.get(item_id)
        lbytes = read_bounded_bytes(lpath, spec.max_bytes, f"local {spec.kind}") if lpath else None
        vbytes = read_bounded_bytes(vpath, spec.max_bytes, f"vault {spec.kind}") if vpath else None
        if spec.kind == "note" and pending_incoming is not None and item_id in pending_incoming:
            pending_sha = pending_incoming.pop(item_id)
            if lbytes is None:
                base_hashes.pop(item_id, None)
            else:
                lsha = _sha256_hex(lbytes)
                prev_base = base_hashes.get(item_id)
                if lsha == pending_sha:
                    base_hashes[item_id] = pending_sha
                elif prev_base is not None and lsha == prev_base:
                    base_hashes[item_id] = prev_base
                else:
                    # Ambiguous ancestry (edited after state-save failure); force conflict on divergence.
                    base_hashes.pop(item_id, None)
        lmeta = spec.parse(lbytes, item_id, f"local {spec.kind}") if lbytes is not None else None
        vmeta = spec.parse(vbytes, item_id, f"vault {spec.kind}") if vbytes is not None else None
        rel_vault = f"projects/{pid}/{spec.subdir_name}/{item_id}{spec.ext}"
        target_local = local_dir / f"{item_id}{spec.ext}"
        target_vault = vault_dir / f"{item_id}{spec.ext}"

        if lbytes is not None and vbytes is None:
            if spec.kind == "note" and lmeta[0].get("status", "active") == "withdrawn":
                _assert_withdrawn_cleared(lmeta[0], lmeta[1], "local note")
            if spec.kind == "note":
                h = _sha256_hex(lbytes)
                pushed_base_hashes[item_id] = h
                final_base_hashes[item_id] = h
            actions.append(
                FileAction(spec.kind, pid, item_id, "push", rel_vault, target_local, target_vault, None, lbytes, scan_kind=spec.scan_kind, summary=f"push {spec.kind} {pid}/{item_id}")
            )
            continue

        if vbytes is not None and lbytes is None:
            if spec.kind == "note" and vmeta[0].get("status", "active") == "withdrawn":
                _assert_withdrawn_cleared(vmeta[0], vmeta[1], "vault note")
            if spec.kind == "note":
                final_base_hashes[item_id] = _sha256_hex(vbytes)
            actions.append(
                FileAction(spec.kind, pid, item_id, "apply", rel_vault, target_local, target_vault, None, vbytes, overwrite_local=False, scan_kind=spec.scan_kind, summary=f"apply {spec.kind} {pid}/{item_id}")
            )
            if rel_vault in allowlisted_dirty:
                actions.append(
                    FileAction(spec.kind, pid, item_id, "push", rel_vault, target_local, target_vault, None, vbytes, write_vault=False, scan_kind=spec.scan_kind, summary=f"stage {spec.kind} {pid}/{item_id} (interrupted vault write)")
                )
            continue

        assert lbytes is not None and vbytes is not None
        if lbytes == vbytes or (spec.kind == "guard" and _strict_equal(lmeta, vmeta)):
            if spec.kind == "note":
                h = _sha256_hex(lbytes)
                pushed_base_hashes[item_id] = h
                final_base_hashes[item_id] = h
            if rel_vault in allowlisted_dirty:
                actions.append(
                    FileAction(spec.kind, pid, item_id, "push", rel_vault, target_local, target_vault, None, vbytes if spec.kind == "guard" else lbytes, write_vault=False, scan_kind=spec.scan_kind, summary=f"stage {spec.kind} {pid}/{item_id} (interrupted vault write)")
                )
            continue

        temp_next: dict[str, str] = {}
        direction, detail = spec.resolve(pid, item_id, lbytes, vbytes, lmeta, vmeta, base_hashes, temp_next)
        if spec.kind == "note" and item_id in temp_next:
            final_base_hashes[item_id] = temp_next[item_id]
            if direction == "push":
                pushed_base_hashes[item_id] = temp_next[item_id]
            elif item_id in base_hashes:
                pushed_base_hashes[item_id] = base_hashes[item_id]
        if direction == "push":
            actions.append(
                FileAction(spec.kind, pid, item_id, "push", rel_vault, target_local, target_vault, None, lbytes, scan_kind=spec.scan_kind, summary=f"push {spec.kind} {pid}/{item_id} ({detail})")
            )
        elif direction == "apply":
            actions.append(
                FileAction(spec.kind, pid, item_id, "apply", rel_vault, target_local, target_vault, None, vbytes, overwrite_local=True, scan_kind=spec.scan_kind, summary=f"apply {spec.kind} {pid}/{item_id} ({detail})")
            )
            if rel_vault in allowlisted_dirty:
                actions.append(
                    FileAction(spec.kind, pid, item_id, "push", rel_vault, target_local, target_vault, None, vbytes, write_vault=False, scan_kind=spec.scan_kind, summary=f"stage {spec.kind} {pid}/{item_id} (interrupted vault write)")
                )
        else:
            conflict_rel, needs_write = _resolve_conflict_target(vault_root, pid, spec.subdir_name, item_id, spec.ext, vbytes)
            actions.append(
                FileAction(spec.kind, pid, item_id, "conflict", None, target_local, target_vault, Path(conflict_rel), vbytes, write_conflict=needs_write, scan_kind=spec.scan_kind, summary=f"conflict {spec.kind} {pid}/{item_id} ({detail}) -> {conflict_rel}")
            )


def _validate_dismissed_ids(raw: Any, label: str) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > MAX_DISMISSED_IDS:
        raise SyncError(f"invalid dismissed_review_ids in {label}")
    cleaned: set[str] = set()
    for item in raw:
        if not isinstance(item, str) or not item or any(ord(ch) < 32 or ord(ch) == 127 for ch in item):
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
        if not isinstance(allowed_raw, list) or not all(isinstance(pid, str) for pid in allowed_raw):
            raise SyncError("manifest.toml allowed_project_ids must be a list of project ID strings")
        allowed = sorted({_validate_id(pid, _PROJECT_ID_RE, "allowed project_id") for pid in allowed_raw})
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


def _load_vault_meta(project_dir: Path, project_id: str) -> tuple[dict[str, Any], bytes]:
    meta_path = project_dir / "meta.toml"
    if not meta_path.exists():
        raise SyncError(f"vault project {project_id} is missing meta.toml")
    raw_bytes = read_bounded_bytes(meta_path, MAX_META_BYTES, f"vault meta.toml ({project_id})")
    try:
        meta = tomllib.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise SyncError(f"invalid vault meta.toml for {project_id}") from exc
    if "external_notes_dir" in meta or "enabled" in meta:
        raise SyncError(f"vault meta.toml for {project_id} contains forbidden machine-local fields")
    if meta.get("project_id") != project_id:
        raise SyncError(f"project_id mismatch in vault meta.toml for {project_id}")
    remote_url = meta.get("remote_url")
    if not isinstance(remote_url, str) or not remote_url.strip():
        raise SyncError(f"vault meta.toml for {project_id} is missing remote_url")
    if compute_project_id_from_stored_remote(remote_url) != project_id:
        raise SyncError(f"vault project {project_id} remote_url does not match remote-normalized project_id")
    meta["remote_url"] = remote_url
    if meta.get("label") is not None and not isinstance(meta.get("label"), str):
        raise SyncError(f"vault meta.toml for {project_id} has invalid label")
    meta["dismissed_review_ids"] = _validate_dismissed_ids(meta.get("dismissed_review_ids"), f"vault meta.toml ({project_id})")
    return meta, raw_bytes


def _check_project_eligibility(project_id: str, cfg: dict[str, Any]) -> tuple[bool, str | None]:
    if not cfg.get("enabled"):
        return False, None
    remote_url = cfg.get("remote_url")
    if not isinstance(remote_url, str) or not remote_url.strip():
        return False, f"project {project_id} lacks remote_url (refusing auto-sync for legacy path-based project)"
    expected_id = compute_project_id_from_stored_remote(remote_url)
    if expected_id != project_id:
        return (
            False,
            f"project {project_id} does not match remote-normalized project_id {expected_id} "
            "(refusing auto-sync on legacy_path_project_id mismatch)",
        )
    return True, None


def _canonical_vault_scope_url(vault_dir: Path, raw_url: str) -> str:
    """Compute vault identity preserving exact case and `.git` suffix (never project URL normalization)."""
    trimmed = raw_url.strip()
    scheme_pair = _split_url_scheme(trimmed)
    if scheme_pair is not None:
        scheme, rest = scheme_pair
        scheme_l = _ascii_lower(scheme)
        if scheme_l == "file":
            rest_clean = _strip_query_and_fragment(rest)
            if rest_clean.startswith("/"):
                path_part = rest_clean
            else:
                authority, slash, tail = rest_clean.partition("/")
                # Strip optional userinfo on all `file://user@host/path` URLs.
                host = authority.rsplit("@", 1)[-1]
                if not host or _ascii_lower(host) == "localhost":
                    path_part = (slash + tail) if slash else "/"
                else:
                    path_part = f"{host}{slash}{tail}"
            resolved = os.path.realpath(path_part if os.path.isabs(path_part) else os.path.join(str(vault_dir), path_part))
            return f"file://{resolved}"
        rest_clean = _strip_query_and_fragment(rest)
        authority, slash, path = rest_clean.partition("/")
        host_port = authority.rsplit("@", 1)[-1]
        return f"{scheme_l}://{host_port}{slash}{path}"
    if _SCP_REMOTE_RE.fullmatch(trimmed):
        cleaned = _strip_query_and_fragment(trimmed)
        return cleaned.split("@", 1)[1]
    resolved = os.path.realpath(trimmed if os.path.isabs(trimmed) else os.path.join(str(vault_dir), trimmed))
    return resolved


def _vault_scope_key(vault_dir: Path, fetch_urls: Sequence[str], branch: str) -> str:
    canonical_urls = "\n".join(_canonical_vault_scope_url(vault_dir, u) for u in fetch_urls)
    return _sha256_hex(f"{canonical_urls}\0{branch}".encode("utf-8"))[:16]


def _sync_state_path(data_dir: Path, scope_key: str, project_id: str) -> Path:
    return data_dir / "sync-state" / scope_key / f"{project_id}.json"


def _load_sync_state(data_dir: Path, scope_key: str, branch: str, project_id: str) -> tuple[dict[str, str], dict[str, str]]:
    """Return `(notes, pending_incoming)` with strict fullmatch validation."""
    path = _sync_state_path(data_dir, scope_key, project_id)
    if not path.exists():
        return {}, {}
    raw = read_bounded_utf8(path, MAX_SYNC_STATE_BYTES, f"sync-state ({project_id})")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SyncError(f"corrupt sync-state for {project_id}; remove project sync-state file to fall back to conflict quarantine") from exc
    if not isinstance(data, dict):
        raise SyncError(f"invalid sync-state object for {project_id}")
    sv = data.get("schema_version")
    if type(sv) is not int or sv != SCHEMA_VERSION:
        raise SyncError(f"invalid sync-state schema_version for {project_id}")
    if data.get("vault_scope") != scope_key or data.get("branch") != branch:
        raise SyncError(f"sync-state scope mismatch for {project_id}")

    def _validate_hash_map(raw_map: Any, field_name: str) -> dict[str, str]:
        if not isinstance(raw_map, dict):
            raise SyncError(f"invalid sync-state {field_name} map for {project_id}")
        out: dict[str, str] = {}
        for k, v in raw_map.items():
            if not isinstance(k, str) or not isinstance(v, str) or not _SHA256_HEX_RE.fullmatch(v):
                raise SyncError(f"invalid sync-state entry for {project_id}")
            _validate_id(k, _SAFE_NOTE_ID_RE, f"sync-state note id ({project_id})")
            out[k] = v
        return out

    notes = _validate_hash_map(data.get("notes"), "notes")
    pending = _validate_hash_map(data["pending_incoming"], "pending_incoming") if "pending_incoming" in data else {}
    return notes, pending


def _load_note_base_hashes(
    data_dir: Path,
    scope_key: str,
    branch: str,
    project_id: str,
    local_notes_dir: Path | None = None,
) -> dict[str, str]:
    notes, pending = _load_sync_state(data_dir, scope_key, branch, project_id)
    if local_notes_dir is not None and pending:
        for note_id, pending_sha in pending.items():
            candidate = local_notes_dir / f"{note_id}.md"
            if candidate.exists():
                try:
                    raw = read_bounded_bytes(candidate, MAX_NOTE_BYTES, "local note")
                except SyncError:
                    continue
                if _sha256_hex(raw) == pending_sha:
                    notes[note_id] = pending_sha
    return notes


def _save_note_base_hashes(
    data_dir: Path,
    scope_key: str,
    branch: str,
    project_id: str,
    hashes: dict[str, str],
    *,
    pending_incoming: dict[str, str] | None = None,
) -> None:
    doc: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "vault_scope": scope_key,
        "branch": branch,
        "notes": dict(sorted(hashes.items())),
    }
    if pending_incoming:
        doc["pending_incoming"] = dict(sorted(pending_incoming.items()))
    payload = (json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
    if len(payload) > MAX_SYNC_STATE_BYTES:
        raise SyncError(f"sync-state for {project_id} exceeds maximum size of {MAX_SYNC_STATE_BYTES} bytes")
    write_atomic_private(_sync_state_path(data_dir, scope_key, project_id), payload, f"sync-state ({project_id})")


def _plan_project_meta_sync(
    pid: str,
    local_root: Path,
    vault_root: Path,
    local_cfg: dict[str, Any] | None,
    vault_meta_pair: tuple[dict[str, Any], bytes] | None,
    allowlisted_dirty: set[str],
    actions: list[FileAction],
) -> None:
    vault_meta, vault_meta_raw = vault_meta_pair if vault_meta_pair is not None else (None, None)
    local_dismissed = _validate_dismissed_ids(local_cfg.get("dismissed_review_ids"), f"project.toml ({pid})") if local_cfg is not None else []
    vault_dismissed = vault_meta["dismissed_review_ids"] if vault_meta is not None else []
    merged_dismissed = sorted(set(local_dismissed) | set(vault_dismissed))
    if len(merged_dismissed) > MAX_DISMISSED_IDS:
        raise SyncError(f"merged dismissed_review_ids for {pid} exceeds maximum count of {MAX_DISMISSED_IDS}")

    local_label = local_cfg.get("label") if local_cfg is not None else None
    if local_label is not None and not isinstance(local_label, str):
        raise SyncError(f"invalid label in project.toml ({pid})")
    vault_label = vault_meta.get("label") if vault_meta is not None else None

    # Convergent label policy: keep an existing non-empty vault label; only seed when vault has none.
    eff_vault_label = vault_label if (isinstance(vault_label, str) and vault_label) else (local_label if (isinstance(local_label, str) and local_label) else None)
    eff_local_label = local_label if (isinstance(local_label, str) and local_label) else eff_vault_label

    if local_cfg is not None:
        canonical_remote = str(local_cfg["remote_url"])
    else:
        assert vault_meta is not None
        canonical_remote = vault_meta["remote_url"]

    meta_bytes = dump_simple_toml(
        {"project_id": pid, "remote_url": canonical_remote, "label": eff_vault_label, "dismissed_review_ids": merged_dismissed}
    ).encode("utf-8")
    if len(meta_bytes) > MAX_META_BYTES:
        raise SyncError(f"merged meta.toml for {pid} exceeds maximum size of {MAX_META_BYTES} bytes")

    rel_meta = f"projects/{pid}/meta.toml"
    meta_path = vault_root / "meta.toml"
    if vault_meta_raw != meta_bytes or rel_meta in allowlisted_dirty:
        actions.append(
            FileAction(
                "meta", pid, "meta", "push", rel_meta, None, meta_path, None, meta_bytes,
                write_vault=(vault_meta_raw != meta_bytes),
                scan_kind="text",
                summary=f"push meta {pid}",
            )
        )

    remote_scan_bytes = vault_meta_raw if vault_meta_raw is not None else meta_bytes
    if local_cfg is None:
        cfg_bytes = dump_simple_toml(
            {"project_id": pid, "enabled": True, "remote_url": canonical_remote, "label": eff_local_label, "dismissed_review_ids": merged_dismissed}
        ).encode("utf-8")
        if len(cfg_bytes) > MAX_PROJECT_CONFIG_BYTES:
            raise SyncError(f"merged project.toml for {pid} exceeds maximum size of {MAX_PROJECT_CONFIG_BYTES} bytes")
        actions.append(
            FileAction("project_toml", pid, "project", "apply", None, local_root / "project.toml", meta_path, None, cfg_bytes, overwrite_local=False, scan_kind="text", scan_content=remote_scan_bytes, summary=f"create local project.toml {pid}")
        )
    elif merged_dismissed != local_dismissed or (not local_label and eff_local_label is not None):
        updated_cfg = dict(local_cfg)
        updated_cfg["dismissed_review_ids"] = merged_dismissed
        if not local_label and eff_local_label is not None:
            updated_cfg["label"] = eff_local_label
        cfg_bytes = dump_simple_toml(updated_cfg).encode("utf-8")
        if len(cfg_bytes) > MAX_PROJECT_CONFIG_BYTES:
            raise SyncError(f"merged project.toml for {pid} exceeds maximum size of {MAX_PROJECT_CONFIG_BYTES} bytes")
        actions.append(
            FileAction("project_toml", pid, "project", "apply", None, local_root / "project.toml", meta_path, None, cfg_bytes, overwrite_local=True, scan_kind="text", scan_content=remote_scan_bytes, summary=f"update local project.toml {pid}")
        )


# ---------------------------------------------------------------------------
# Backup & rotation (retain last 5 snapshots)
# ---------------------------------------------------------------------------


def _create_backup_snapshot(data_dir: Path, overwrite_actions: Sequence[FileAction]) -> Path | None:
    if not overwrite_actions:
        return None
    backup_root = data_dir / "sync-backup"
    _ensure_private_dir(backup_root, "sync-backup directory")

    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    existing_seqs = [
        int(entry.name[len(ts) + 1 :])
        for entry in backup_root.iterdir()
        if entry.name.startswith(f"{ts}-") and entry.name[len(ts) + 1 :].isdigit()
    ]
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
        limit = MAX_NOTE_BYTES if act.kind == "note" else (MAX_PROJECT_CONFIG_BYTES if act.kind == "project_toml" else MAX_DRAFT_BYTES)
        old_bytes = read_bounded_bytes(act.local_path, limit, "backup source")
        write_atomic_private(snapshot_dir / act.local_path.relative_to(data_dir), old_bytes, "sync-backup file")

    _rotate_backups(backup_root, keep=MAX_BACKUP_SNAPSHOTS)
    return snapshot_dir


def _rotate_backups(backup_root: Path, *, keep: int) -> None:
    root_res = backup_root.resolve(strict=True)
    snapshots = [
        entry
        for entry in sorted(backup_root.iterdir(), key=lambda p: p.name)
        if _BACKUP_NAME_RE.fullmatch(entry.name) and not stat.S_ISLNK(os.lstat(entry).st_mode) and stat.S_ISDIR(os.lstat(entry).st_mode)
    ]
    for old_dir in snapshots[: max(0, len(snapshots) - keep)]:
        resolved = old_dir.resolve(strict=True)
        try:
            resolved.relative_to(root_res)
        except ValueError as exc:
            raise SyncError("backup rotation path escape detected") from exc
        if resolved != root_res:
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
    return [str(p.relative_to(vault)).replace(os.sep, "/") for p in sorted(conflicts_dir.rglob("*")) if p.is_file() and not p.is_symlink()]


def _list_backups(data_dir: Path) -> list[str]:
    backup_root = data_dir / "sync-backup"
    if not backup_root.exists():
        return []
    return [e.name for e in sorted(backup_root.iterdir(), key=lambda p: p.name) if _BACKUP_NAME_RE.fullmatch(e.name) and e.is_dir() and not e.is_symlink()]


def _verify_staged_paths(vault: Path, allowed_set: set[str]) -> list[str]:
    _, staged_b, _ = _git(["diff", "--cached", "--name-only", "-z"], vault=vault)
    staged = [entry.decode("utf-8", errors="replace") for entry in staged_b.split(b"\x00") if entry]
    for rel in staged:
        if not _STAGED_PATH_RE.fullmatch(rel) or rel.startswith(".conflicts/") or rel not in allowed_set:
            _git(["reset", "--", rel], vault=vault, check=False)
            raise SyncError("refusing to commit unexpected or disallowed path in vault")
    if set(staged) != allowed_set:
        raise SyncError("staged file set does not match exact planned set")
    return sorted(staged)


def _commit_cmd_with_identity(vault: Path, message: str, paths: Sequence[str]) -> list[str]:
    cmd = ["commit", "--only", "-m", message, "--", *paths]
    rc_n, name_b, _ = _git(["config", "--get", "user.name"], vault=vault, check=False)
    rc_e, email_b, _ = _git(["config", "--get", "user.email"], vault=vault, check=False)
    if rc_n != 0 or not name_b.strip() or rc_e != 0 or not email_b.strip():
        cmd = ["-c", "user.name=passdown-sync", "-c", "user.email=passdown-sync@local.invalid", *cmd]
    return cmd


def _outgoing_blob_spec(rel: str) -> tuple[str, int]:
    if rel == "manifest.toml":
        return "text", MAX_MANIFEST_BYTES
    if rel.endswith("/meta.toml"):
        return "text", MAX_META_BYTES
    if "/notes/" in rel:
        return "note", MAX_NOTE_BYTES
    if "/guards/" in rel:
        return "text", MAX_GUARD_BYTES
    if "/drafts/" in rel:
        return "draft", MAX_DRAFT_BYTES
    raise SyncError("refusing to push unexpected vault path")


def _list_outgoing_entries(vault: Path, remote_ref: str, tip_oid: str) -> list[tuple[str, str, str, str]]:
    """Return `(status, new_mode, new_oid, rel_path)` across EVERY outgoing commit up to `tip_oid`."""
    rev_args = ["rev-list", "--reverse", f"{remote_ref}..{tip_oid}"] if _ref_exists(vault, remote_ref) else ["rev-list", "--reverse", tip_oid]
    _, revs_b, _ = _git(rev_args, vault=vault)
    commits = [line.strip() for line in revs_b.decode("ascii", errors="replace").splitlines() if line.strip()]
    entries: list[tuple[str, str, str, str]] = []
    for sha in commits:
        _, raw_b, _ = _git(
            ["diff-tree", "--root", "-r", "-m", "-z", "--no-renames", "--no-commit-id", "--raw", sha],
            vault=vault,
        )
        tokens = [t for t in raw_b.split(b"\x00") if t]
        if len(tokens) % 2 != 0:
            raise SyncError("unexpected git diff-tree output")
        for idx in range(0, len(tokens), 2):
            meta = tokens[idx].decode("ascii", errors="replace")
            rel = tokens[idx + 1].decode("utf-8", errors="replace")
            parts = meta.split()
            if len(parts) < 5 or not parts[0].startswith(":"):
                raise SyncError("unexpected git diff-tree metadata")
            new_mode, new_oid, status = parts[1], parts[3], parts[4]
            entries.append((status, new_mode, new_oid, rel))
    return entries


def _check_outgoing_scope(rel: str, *, eligible_ids: set[str], include_drafts: bool) -> None:
    if rel == "manifest.toml":
        return
    parts = rel.split("/")
    if len(parts) < 3 or parts[0] != "projects" or parts[1] not in eligible_ids:
        raise SyncError("pending outgoing vault commit touches out-of-scope project; re-run with matching --project or reconcile vault")
    if parts[2] == "drafts" and not include_drafts:
        raise SyncError("pending outgoing vault commit touches drafts; re-run with --include-drafts or reconcile vault")


def _scan_outgoing_commits_before_push(
    vault: Path,
    remote_ref: str,
    tip_oid: str,
    *,
    passdown_bin: str,
    allow_personal: bool,
    eligible_ids: set[str],
    include_drafts: bool,
) -> list[str]:
    """Scan every blob across every outgoing commit up to `tip_oid` before pushing."""
    scanned: set[tuple[str, str, bool]] = set()
    blob_sizes: dict[str, int] = {}
    summary_paths: list[str] = []
    seen_summary: set[str] = set()
    for status, new_mode, new_oid, rel in _list_outgoing_entries(vault, remote_ref, tip_oid):
        if not _STAGED_PATH_RE.fullmatch(rel) or rel.startswith(".conflicts/"):
            raise SyncError("refusing unexpected or disallowed path in outgoing vault commit")
        _check_outgoing_scope(rel, eligible_ids=eligible_ids, include_drafts=include_drafts)
        if rel not in seen_summary:
            seen_summary.add(rel)
            summary_paths.append(rel)
        if status[:1] not in ("A", "M", "T", "R", "C"):
            continue
        if new_mode not in ("100644", "100755"):
            raise SyncError("refusing symlink or non-regular file in outgoing vault commit")
        scan_kind, max_bytes = _outgoing_blob_spec(rel)
        # Enforce per-path max_bytes unconditionally BEFORE consulting the scan dedup cache.
        if new_oid in blob_sizes:
            blob_size = blob_sizes[new_oid]
        else:
            _, size_b, _ = _git(["cat-file", "-s", new_oid], vault=vault)
            try:
                blob_size = int(size_b.decode("ascii").strip())
            except ValueError as exc:
                raise SyncError("invalid outgoing blob size metadata") from exc
            blob_sizes[new_oid] = blob_size
        if blob_size > max_bytes:
            raise SyncError("outgoing vault object exceeds maximum size")
        eff_allow_personal = allow_personal and (scan_kind != "draft")
        dedup_key = (new_oid, scan_kind, eff_allow_personal)
        if dedup_key in scanned:
            continue
        scanned.add(dedup_key)
        _, blob_bytes, _ = _git(["cat-file", "blob", new_oid], vault=vault)
        if len(blob_bytes) > max_bytes:
            raise SyncError("outgoing vault object exceeds maximum size")
        scan_payload_fail_closed(
            passdown_bin,
            blob_bytes,
            scan_kind=scan_kind,
            allow_personal=allow_personal,
            label=f"outgoing {scan_kind}",
        )
    return summary_paths


def _commit_and_push(
    vault: Path,
    branch: str,
    staged_files: Sequence[str],
    pre_vault_bytes: dict[str, bytes | None],
    *,
    passdown_bin: str,
    allow_personal: bool,
    eligible_ids: set[str],
    include_drafts: bool,
    allow_offline: bool,
) -> tuple[str, bool, str | None, str | None]:
    """Return `(push_status, committed_this_run, created_commit_sha, pre_commit_head)`."""
    pre_head = _get_head_oid(vault)
    allowed_set = set(staged_files)
    if staged_files:
        _git(["add", "--", *staged_files], vault=vault)
    verified = _verify_staged_paths(vault, allowed_set)
    committed = False
    created_sha: str | None = None
    if verified:
        _git(_commit_cmd_with_identity(vault, "passdown-sync: update vault", verified), vault=vault)
        committed = True
        created_sha = _get_head_oid(vault)

    tip_oid = created_sha if committed else _get_head_oid(vault)
    remote_ref = f"refs/remotes/origin/{branch}"
    if tip_oid is None:
        if committed or pre_head is not None or not _ref_exists(vault, remote_ref):
            raise SyncError("cannot resolve vault HEAD commit before push")
        return "noop", committed, created_sha, pre_head

    needs_push = committed or not _ref_exists(vault, remote_ref)
    if not needs_push:
        _, ahead_b, _ = _git(["rev-list", "--count", f"{remote_ref}..{tip_oid}"], vault=vault)
        needs_push = int(ahead_b.decode("utf-8").strip() or "0") > 0
    if not needs_push:
        return "noop", committed, created_sha, pre_head

    # Scan every blob up to exact `tip_oid` and push that exact `tip_oid` (never literal HEAD).
    _scan_outgoing_commits_before_push(
        vault,
        remote_ref,
        tip_oid,
        passdown_bin=passdown_bin,
        allow_personal=allow_personal,
        eligible_ids=eligible_ids,
        include_drafts=include_drafts,
    )

    try:
        rc, stdout_b, stderr_s = _git(
            ["push", "--porcelain", "--set-upstream", "origin", f"{tip_oid}:refs/heads/{branch}"],
            vault=vault,
            allow_offline=False,
            check=False,
        )
    except SubprocessTimeoutError:
        if allow_offline:
            return "pending", committed, created_sha, pre_head
        raise
    if rc == 0:
        return "pushed", committed, created_sha, pre_head
    stdout_s = stdout_b.decode("utf-8", errors="replace")
    saw_rej, is_non_ff, rej_reason = _parse_porcelain_push_rejections(stdout_s)
    if saw_rej:
        if is_non_ff:
            raise NonFastForwardError(
                "git push rejected (non-fast-forward)",
                committed=committed,
                created_commit_sha=created_sha,
                pre_head=pre_head,
                pre_vault_bytes=pre_vault_bytes,
            )
        raise SyncError(f"git push failed (exit {rc}): {rej_reason or 'push rejected'}")
    if allow_offline and _is_offline_stderr(stderr_s):
        return "pending", committed, created_sha, pre_head
    err_kind = _classify_git_error(stderr_s)
    raise SyncError(f"git push failed (exit {rc}): {err_kind}")


def _rollback_sync_commit(
    vault: Path,
    branch: str,
    created_commit_sha: str | None,
    pre_head: str | None,
    pre_vault_bytes: dict[str, bytes | None],
) -> None:
    current_head = _get_head_oid(vault)
    if created_commit_sha is None or current_head != created_commit_sha:
        raise SyncError("refusing to undo unexpected vault commit")
    if pre_head is None:
        rc_p, _, _ = _git(["rev-parse", "--verify", "--quiet", "HEAD^"], vault=vault, check=False)
        if rc_p == 0:
            raise SyncError("refusing to undo commit with unexpected parent")
        _git(["update-ref", "-d", f"refs/heads/{branch}", created_commit_sha], vault=vault, check=True)
        index_path = vault / ".git" / "index"
        if index_path.exists() and not index_path.is_symlink():
            index_path.unlink()
    else:
        rc_p, parent_b, _ = _git(["rev-parse", "--verify", "--quiet", "HEAD^"], vault=vault, check=False)
        if rc_p != 0 or parent_b.decode("utf-8").strip() != pre_head:
            raise SyncError("refusing to undo unexpected vault commits")
        _git(["reset", "--hard", pre_head], vault=vault)
    for rel, old_bytes in pre_vault_bytes.items():
        target = vault / rel
        if old_bytes is None:
            if target.exists() and not target.is_symlink():
                target.unlink()
        else:
            write_atomic_private(target, old_bytes, "restore vault file")


def _ff_merge_with_untracked_manifest(vault: Path, remote_ref: str) -> None:
    manifest_path = vault / "manifest.toml"
    rc_tracked, _, _ = _git(["ls-files", "--error-unmatch", "--", "manifest.toml"], vault=vault, check=False)
    rc_remote_has, _, _ = _git(["cat-file", "-e", f"{remote_ref}:manifest.toml"], vault=vault, check=False)
    saved_manifest: bytes | None = None
    if rc_tracked != 0 and rc_remote_has == 0 and manifest_path.exists():
        local_bytes = read_bounded_bytes(manifest_path, MAX_MANIFEST_BYTES, "manifest.toml")
        _, remote_bytes, _ = _git(["show", f"{remote_ref}:manifest.toml"], vault=vault)
        if local_bytes != remote_bytes:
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
    if _get_head_oid(vault) is None:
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
    allowed_ids = sorted({_validate_id(p, _PROJECT_ID_RE, "--project") for p in args.project}) if args.project else None

    if not vault_res.exists():
        if not args.remote:
            raise SyncError("--remote is required when initializing a new vault directory")
        remote_url = _validate_clone_remote(args.remote, allow_local_remote=args.allow_local_remote)
        _ensure_private_dir(vault_res.parent, "vault parent directory")
        _git(["clone", "--", remote_url, str(vault_res)], vault=None)
        _set_dir_private_leaf(vault_res)
        validate_vault_boundaries(vault_res, data_dir, allow_missing_vault=False)
        _validate_vault_remotes(vault_res, allow_local_remote=args.allow_local_remote)
    elif not (vault_res / ".git").exists():
        if any(vault_res.iterdir()):
            raise SyncError("existing vault directory is not empty and is not a git repository")
        if not args.remote:
            raise SyncError("--remote is required when initializing an empty vault directory")
        remote_url = _validate_clone_remote(args.remote, allow_local_remote=args.allow_local_remote)
        _git(["clone", "--", remote_url, str(vault_res)], vault=None)
        _set_dir_private_leaf(vault_res)
        validate_vault_boundaries(vault_res, data_dir, allow_missing_vault=False)
        _validate_vault_remotes(vault_res, allow_local_remote=args.allow_local_remote)
    else:
        fetch_urls, _push_urls = _validate_vault_remotes(vault_res, allow_local_remote=args.allow_local_remote)
        existing_origin = fetch_urls[0]
        if args.remote:
            validated_arg = validate_remote_transport(args.remote, allow_local_remote=args.allow_local_remote)
            if _canonical_vault_scope_url(vault_res, validated_arg) != _canonical_vault_scope_url(vault_res, existing_origin):
                raise SyncError("vault origin remote does not match --remote")
        remote_url = existing_origin

    _ensure_private_dir(vault_res / "projects", "vault projects directory")
    _ensure_conflicts_excluded(vault_res)

    manifest_path = vault_res / "manifest.toml"
    manifest_doc, existing_allowed = _load_manifest(vault_res)
    needs_manifest_write = not manifest_path.exists() or (allowed_ids is not None and allowed_ids != existing_allowed)
    has_head = _get_head_oid(vault_res) is not None
    if needs_manifest_write:
        # Check vault index/worktree cleanliness unconditionally (including unborn branches).
        _check_vault_clean(vault_res, allow_recoverable=False)

    manifest_updated = False
    if needs_manifest_write:
        final_allowed = allowed_ids if allowed_ids is not None else existing_allowed
        manifest_payload: dict[str, Any] = {"schema_version": SCHEMA_VERSION}
        if final_allowed is not None:
            manifest_payload["allowed_project_ids"] = final_allowed
        write_atomic_private(manifest_path, dump_simple_toml(manifest_payload).encode("utf-8"), "manifest.toml")
        manifest_updated = True
    else:
        final_allowed = existing_allowed

    manifest_committed = False
    if manifest_updated and has_head:
        _git(["add", "--", "manifest.toml"], vault=vault_res)
        verified = _verify_staged_paths(vault_res, {"manifest.toml"})
        if verified == ["manifest.toml"]:
            _git(_commit_cmd_with_identity(vault_res, "passdown-sync: update manifest.toml", ["manifest.toml"]), vault=vault_res)
            manifest_committed = True

    payload = {
        "status": "initialized",
        "remote": _describe_remote(remote_url),
        "schema_version": int(manifest_doc.get("schema_version", SCHEMA_VERSION)),
        "allowed_project_ids": final_allowed,
        "manifest_committed": manifest_committed,
    }
    lines = [f"Initialized Passdown sync vault (schema_version={payload['schema_version']}).", f"Remote: {payload['remote']}"]
    if final_allowed is not None:
        lines.append(f"Allowed projects: {', '.join(final_allowed) or '(none)'}")
    if manifest_committed:
        lines.append("Committed updated manifest.toml to vault.")
    _emit(args, payload, lines)
    return 0


def _snapshot_vault_files(vault: Path, rel_paths: Sequence[str]) -> dict[str, bytes | None]:
    snap: dict[str, bytes | None] = {}
    for rel in rel_paths:
        path = vault / rel
        if path.exists():
            snap[rel] = read_bounded_bytes(path, max(MAX_NOTE_BYTES, MAX_GUARD_BYTES, MAX_DRAFT_BYTES), "vault snapshot")
        else:
            snap[rel] = None
    return snap


def _run_sync_attempt(
    args: argparse.Namespace,
    vault_res: Path,
    data_res: Path,
    fetch_urls: Sequence[str],
    branch: str,
    filter_ids: set[str] | None,
) -> tuple[dict[str, Any], list[str], int]:
    allowlisted_dirty = _check_vault_clean(vault_res)
    _manifest, manifest_allowed = _load_manifest(vault_res)
    if filter_ids is not None and manifest_allowed is not None and not filter_ids.issubset(manifest_allowed):
        raise SyncError("requested --project is not in manifest.toml allowed_project_ids")

    scope_key = _vault_scope_key(vault_res, fetch_urls, branch)
    local_projects = _list_project_dirs(data_res / "projects", "local projects")
    vault_projects = _list_project_dirs(vault_res / "projects", "vault projects")
    candidate_ids = sorted(local_projects.keys() | vault_projects.keys())
    if manifest_allowed is not None:
        candidate_ids = [pid for pid in candidate_ids if pid in manifest_allowed]
    if filter_ids is not None:
        candidate_ids = [pid for pid in candidate_ids if pid in filter_ids]

    locks: list[AdvisoryLock] = []
    locked_pids: set[str] = set()
    try:
        # Acquire .passdown.lock BEFORE reading any existing local project.toml (never in --dry-run).
        if not args.dry_run:
            for pid in candidate_ids:
                l_dir = local_projects.get(pid)
                if l_dir is not None and (l_dir / "project.toml").exists():
                    lock = AdvisoryLock(l_dir / "state")
                    lock.__enter__()
                    locks.append(lock)
                    locked_pids.add(pid)

        refused_projects: list[str] = []
        eligible_ids: list[str] = []
        local_cfgs: dict[str, dict[str, Any] | None] = {}
        vault_meta_pairs: dict[str, tuple[dict[str, Any], bytes] | None] = {}
        for pid in candidate_ids:
            l_dir = local_projects.get(pid)
            v_dir = vault_projects.get(pid)
            l_cfg = _load_local_project_config(l_dir, pid) if l_dir is not None else None
            v_pair = (
                _load_vault_meta(v_dir, pid)
                if (v_dir is not None and (l_cfg is None or (v_dir / "meta.toml").exists()))
                else None
            )
            if l_cfg is not None:
                eligible, reason = _check_project_eligibility(pid, l_cfg)
                if not eligible:
                    if reason is not None:
                        refused_projects.append(reason)
                    continue
            elif v_pair is None:
                continue
            eligible_ids.append(pid)
            local_cfgs[pid] = l_cfg
            vault_meta_pairs[pid] = v_pair

        if refused_projects:
            raise SyncError("; ".join(refused_projects))

        # Refuse any dirty worktree entry outside this run's project/draft scope so rollback never wipes it.
        eligible_set = set(eligible_ids)
        for rel in sorted(allowlisted_dirty):
            if rel == "manifest.toml":
                continue
            parts = rel.split("/")
            if len(parts) < 3 or parts[0] != "projects" or parts[1] not in eligible_set:
                raise SyncError("vault working tree has uncommitted changes outside selected project scope")
            if parts[2] == "drafts" and not args.include_drafts:
                raise SyncError("vault working tree has uncommitted draft changes while --include-drafts is disabled")

        actions: list[FileAction] = []
        pushed_base_by_pid: dict[str, dict[str, str]] = {}
        final_base_by_pid: dict[str, dict[str, str]] = {}
        pending_by_pid: dict[str, dict[str, str]] = {}
        for pid in eligible_ids:
            l_root = data_res / "projects" / pid
            v_root = vault_res / "projects" / pid
            base_hashes, raw_pending = _load_sync_state(data_res, scope_key, branch, pid)
            pending_for_plan = dict(raw_pending)
            pushed_hashes: dict[str, str] = {}
            final_hashes: dict[str, str] = {}
            _plan_project_meta_sync(pid, l_root, v_root, local_cfgs[pid], vault_meta_pairs[pid], allowlisted_dirty, actions)
            for spec in _ARTIFACT_SPECS:
                _plan_artifact_dir(
                    spec,
                    pid,
                    l_root / spec.subdir_name,
                    v_root / spec.subdir_name,
                    vault_res,
                    allowlisted_dirty,
                    actions,
                    base_hashes,
                    pushed_hashes,
                    final_hashes,
                    pending_incoming=pending_for_plan if spec.kind == "note" else None,
                )
            if args.include_drafts:
                _plan_artifact_dir(_DRAFT_SPEC, pid, l_root / "state" / "drafts", v_root / "drafts", vault_res, allowlisted_dirty, actions, base_hashes, pushed_hashes, final_hashes)
            pending_by_pid[pid] = pending_for_plan
            pushed_base_by_pid[pid] = pushed_hashes
            final_base_by_pid[pid] = final_hashes

        stage_manifest = "manifest.toml" in allowlisted_dirty or (
            (vault_res / "manifest.toml").exists() and _get_head_oid(vault_res) is None
        )
        manifest_bytes = (
            read_bounded_bytes(vault_res / "manifest.toml", MAX_MANIFEST_BYTES, "manifest.toml")
            if stage_manifest
            else None
        )

        # Fail-closed scan of manifest.toml (if staged) and EVERY push/apply/conflict payload BEFORE any mutation.
        # Labels use fixed direction/kind only (no raw IDs or filenames in scan diagnostics).
        if manifest_bytes is not None:
            scan_payload_fail_closed(
                args.passdown_bin,
                manifest_bytes,
                scan_kind="text",
                allow_personal=args.allow_personal,
                label="push manifest",
            )
        for act in actions:
            scan_payload_fail_closed(
                args.passdown_bin,
                act.scan_content if act.scan_content is not None else act.content,
                scan_kind=act.scan_kind,
                allow_personal=args.allow_personal,
                label=f"{act.direction} {act.kind}",
            )

        push_actions = [a for a in actions if a.direction == "push"]
        apply_actions = [a for a in actions if a.direction == "apply"]
        conflict_actions = [a for a in actions if a.direction == "conflict"]

        if args.dry_run:
            pending_commit_paths: list[str] = []
            remote_ref = f"refs/remotes/origin/{branch}"
            tip_oid = _get_head_oid(vault_res)
            if tip_oid is not None:
                needs_pending_scan = not _ref_exists(vault_res, remote_ref)
                if not needs_pending_scan:
                    _, ahead_b, _ = _git(["rev-list", "--count", f"{remote_ref}..{tip_oid}"], vault=vault_res)
                    needs_pending_scan = int(ahead_b.decode("utf-8").strip() or "0") > 0
                if needs_pending_scan:
                    pending_commit_paths = _scan_outgoing_commits_before_push(
                        vault_res,
                        remote_ref,
                        tip_oid,
                        passdown_bin=args.passdown_bin,
                        allow_personal=args.allow_personal,
                        eligible_ids=eligible_set,
                        include_drafts=bool(args.include_drafts),
                    )
            push_summaries = (
                [f"push committed {rel}" for rel in pending_commit_paths]
                + (["push manifest.toml"] if stage_manifest else [])
                + [a.summary for a in push_actions]
            )
            exit_code = EXIT_CONFLICT if conflict_actions else 0
            payload = {
                "status": "dry_run",
                "projects": eligible_ids,
                "push": push_summaries,
                "apply": [a.summary for a in apply_actions],
                "conflicts": [a.summary for a in conflict_actions],
                "exit_code": exit_code,
            }
            lines = [f"Dry run across {len(eligible_ids)} project(s): {len(push_summaries)} push, {len(apply_actions)} apply, {len(conflict_actions)} conflict(s)."]
            lines.extend(f"  - {item}" for item in push_summaries)
            lines.extend(f"  - {a.summary}" for a in actions if a.direction != "push")
            return payload, lines, exit_code

        # Stage, commit, and PUSH to vault BEFORE mutating local <data_dir>.
        staged_rel_paths: list[str] = []
        if stage_manifest:
            staged_rel_paths.append("manifest.toml")
        for act in push_actions:
            assert act.rel_vault is not None
            staged_rel_paths.append(act.rel_vault)
        staged_rel_paths = sorted(set(staged_rel_paths))
        # Snapshot EVERY planned staged path AND every remaining recoverable dirty file.
        snapshot_paths = sorted(set(staged_rel_paths) | allowlisted_dirty)
        pre_vault_bytes = _snapshot_vault_files(vault_res, snapshot_paths)
        for act in push_actions:
            assert act.vault_path is not None and act.rel_vault is not None
            if act.write_vault:
                write_atomic_private(act.vault_path, act.content, f"vault {act.kind}")

        push_status, committed, _created_sha, _pre_head = _commit_and_push(
            vault_res,
            branch,
            staged_rel_paths,
            pre_vault_bytes,
            passdown_bin=args.passdown_bin,
            allow_personal=args.allow_personal,
            eligible_ids=eligible_set,
            include_drafts=bool(args.include_drafts),
            allow_offline=True,
        )
        if push_status == "pending":
            payload = {
                "status": "offline_pending_push",
                "push_status": "pending",
                "pushed": False,
                "local_commit_created": committed,
                "projects": eligible_ids,
                "push_count": len(push_actions),
                "apply_count": 0,
                "conflict_count": len(conflict_actions),
                "conflicts": [],
                "backup": None,
                "include_drafts": bool(args.include_drafts),
                "exit_code": EX_TEMPFAIL,
            }
            lines = [
                f"Remote unreachable during push (push_status=pending, local_commit_created={committed}); "
                "local data directory untouched. Re-run sync when online."
            ]
            return payload, lines, EX_TEMPFAIL

        # Step 1: persist pushed base hashes immediately after push succeeds (before local apply).
        live_base_by_pid = {pid: dict(p_hashes) for pid, p_hashes in pushed_base_by_pid.items()}
        live_pending_by_pid = {pid: dict(pend) for pid, pend in pending_by_pid.items()}
        for pid, p_hashes in live_base_by_pid.items():
            for nid in p_hashes:
                live_pending_by_pid[pid].pop(nid, None)
            _save_note_base_hashes(
                data_res, scope_key, branch, pid, p_hashes, pending_incoming=live_pending_by_pid[pid]
            )

        # Push succeeded (or noop): now acquire locks for vault-only restores and apply locally.
        for pid in sorted({a.project_id for a in apply_actions if a.project_id not in locked_pids}):
            lock = AdvisoryLock(data_res / "projects" / pid / "state")
            lock.__enter__()
            locks.append(lock)
            locked_pids.add(pid)
            if (data_res / "projects" / pid / "project.toml").exists():
                raise SyncError(f"local project.toml appeared concurrently for {pid}; re-run sync")

        overwrite_local = [a for a in apply_actions if a.overwrite_local and a.local_path is not None]
        backup_dir = _create_backup_snapshot(data_res, overwrite_local)
        for act in apply_actions:
            assert act.local_path is not None
            if act.kind == "note":
                incoming_sha = _sha256_hex(act.content)
                # Step 2a: intent-log pending_incoming BEFORE replacing local note file.
                live_pending_by_pid[act.project_id][act.item_id] = incoming_sha
                _save_note_base_hashes(
                    data_res,
                    scope_key,
                    branch,
                    act.project_id,
                    live_base_by_pid[act.project_id],
                    pending_incoming=live_pending_by_pid[act.project_id],
                )
                # Step 2b: atomically write local note file.
                write_atomic_private(act.local_path, act.content, "local note")
                # Step 2c: promote to agreed notes map and clear pending_incoming.
                live_base_by_pid[act.project_id][act.item_id] = incoming_sha
                live_pending_by_pid[act.project_id].pop(act.item_id, None)
                _save_note_base_hashes(
                    data_res,
                    scope_key,
                    branch,
                    act.project_id,
                    live_base_by_pid[act.project_id],
                    pending_incoming=live_pending_by_pid[act.project_id],
                )
            else:
                write_atomic_private(act.local_path, act.content, f"local {act.kind}")

        _ensure_conflicts_excluded(vault_res)
        for act in conflict_actions:
            if act.write_conflict:
                assert act.conflict_path is not None
                write_atomic_private(vault_res / act.conflict_path, act.content, f"conflict {act.kind}")

        # Finalize any remaining note hash entries (e.g. conflict baselines) and clear pending_incoming.
        for pid, f_hashes in final_base_by_pid.items():
            _save_note_base_hashes(data_res, scope_key, branch, pid, f_hashes)

        exit_code = EXIT_CONFLICT if conflict_actions else 0
        status_label = "conflict" if conflict_actions else "ok"
        payload = {
            "status": status_label,
            "push_status": push_status,
            "pushed": push_status == "pushed",
            "local_commit_created": committed,
            "projects": eligible_ids,
            "push_count": len(push_actions),
            "apply_count": len(apply_actions),
            "conflict_count": len(conflict_actions),
            "conflicts": [str(a.conflict_path).replace(os.sep, "/") for a in conflict_actions],
            "backup": backup_dir.name if backup_dir is not None else None,
            "include_drafts": bool(args.include_drafts),
            "exit_code": exit_code,
        }
        lines = [
            f"Synced {len(eligible_ids)} project(s): {len(push_actions)} push action(s), {len(apply_actions)} applied, {len(conflict_actions)} conflict(s) (push_status={push_status})."
        ]
        if backup_dir is not None:
            lines.append(f"Backup snapshot: {backup_dir.name}")
        lines.extend(f"CONFLICT: {a.summary}" for a in conflict_actions)
        return payload, lines, exit_code
    finally:
        for lock in reversed(locks):
            lock.__exit__(None, None, None)


def cmd_sync(args: argparse.Namespace) -> int:
    data_dir = resolve_data_dir(args.data_dir)
    vault_res, data_res = validate_vault_boundaries(args.vault, data_dir, allow_missing_vault=False)
    if not (vault_res / ".git").is_dir():
        raise SyncError("vault is not an initialized git repository; run init first")

    vault_lock: AdvisoryLock | None = None
    try:
        # Serialize concurrent passdown-sync runs on the same vault (skipped on --dry-run).
        if not args.dry_run:
            vault_lock = AdvisoryLock(vault_res / ".git", lock_name="passdown-sync.lock")
            vault_lock.__enter__()

        fetch_urls, _push_urls = _validate_vault_remotes(vault_res, allow_local_remote=args.allow_local_remote)
        _check_vault_clean(vault_res)
        branch = _get_vault_branch(vault_res)
        _manifest, manifest_allowed = _load_manifest(vault_res)

        filter_ids = {_validate_id(p, _PROJECT_ID_RE, "--project") for p in args.project} if args.project else None
        if filter_ids is not None and manifest_allowed is not None and not filter_ids.issubset(manifest_allowed):
            raise SyncError("requested --project is not in manifest.toml allowed_project_ids")

        if not args.dry_run:
            try:
                _sync_fetch_and_ff(vault_res, branch)
            except OfflineError:
                code = EX_TEMPFAIL if args.require_online else 0
                payload = {"status": "offline", "push_status": "not_attempted", "pushed": False, "exit_code": code}
                _emit(args, payload, ["Remote unreachable during fetch; local state untouched."])
                return code

        for attempt in range(MAX_PUSH_RETRIES + 1):
            try:
                payload, lines, exit_code = _run_sync_attempt(args, vault_res, data_res, fetch_urls, branch, filter_ids)
                _emit(args, payload, lines)
                return exit_code
            except NonFastForwardError as exc:
                if not exc.committed:
                    raise SyncError("existing unpushed vault commit rejected (non-fast-forward); reconcile vault history before syncing") from exc
                _rollback_sync_commit(vault_res, branch, exc.created_commit_sha, exc.pre_head, exc.pre_vault_bytes)
                if attempt >= MAX_PUSH_RETRIES:
                    raise SyncError("git push rejected after retry (remote kept advancing); rolled back local commit, re-run sync") from exc
                try:
                    _sync_fetch_and_ff(vault_res, branch)
                except (OfflineError, SubprocessTimeoutError):
                    payload = {
                        "status": "offline_pending_push",
                        "push_status": "pending",
                        "pushed": False,
                        "local_commit_created": False,
                        "exit_code": EX_TEMPFAIL,
                    }
                    _emit(args, payload, ["Remote unreachable during retry fetch; rolled back unpushed commit, local state untouched."])
                    return EX_TEMPFAIL
        raise SyncError("sync failed unexpectedly")
    finally:
        if vault_lock is not None:
            vault_lock.__exit__(None, None, None)


def cmd_status(args: argparse.Namespace) -> int:
    data_dir = resolve_data_dir(args.data_dir)
    vault_res, data_res = validate_vault_boundaries(args.vault, data_dir, allow_missing_vault=False)
    if not (vault_res / ".git").is_dir():
        raise SyncError("vault is not an initialized git repository; run init first")

    fetch_urls, _push_urls = _get_vault_effective_urls(vault_res)
    origin_url = fetch_urls[0]
    remote_ok, remote_note = True, "ok"
    try:
        _validate_vault_remotes(vault_res, allow_local_remote=args.allow_local_remote)
    except SyncError as exc:
        remote_ok, remote_note = False, str(exc)

    _manifest, manifest_allowed = _load_manifest(vault_res)
    branch = _get_vault_branch(vault_res)
    local_projects = _list_project_dirs(data_res / "projects", "local projects")
    vault_projects = _list_project_dirs(vault_res / "projects", "vault projects")
    filter_ids = {_validate_id(p, _PROJECT_ID_RE, "--project") for p in args.project} if args.project else None

    eligible: list[str] = []
    refused: list[dict[str, str]] = []
    for pid, l_dir in local_projects.items():
        if (filter_ids is not None and pid not in filter_ids) or (manifest_allowed is not None and pid not in manifest_allowed):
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
    disallowed_dirty, allowlisted_dirty = _inspect_vault_status(vault_res)
    dirty_all = sorted(set(disallowed_dirty) | allowlisted_dirty)

    payload = {
        "branch": branch,
        "remote": _describe_remote(origin_url),
        "remote_policy_ok": remote_ok,
        "remote_policy_note": remote_note,
        "allowed_project_ids": manifest_allowed,
        "eligible_local_projects": eligible,
        "vault_projects": sorted(vault_projects.keys()),
        "refused_local_projects": refused,
        "conflicts": conflicts,
        "backups": backups,
        "dirty_files": dirty_all,
    }
    lines = [
        f"Vault branch: {branch} (remote: {payload['remote']}, policy: {remote_note})",
        f"Eligible local projects: {len(eligible)}; vault projects: {len(vault_projects)}",
        f"Conflicts: {len(conflicts)}; backups: {len(backups)}; dirty files: {len(dirty_all)}",
    ]
    lines.extend(f"REFUSED {item['project_id']}: {item['reason']}" for item in refused)
    lines.extend(f"CONFLICT: {conflict}" for conflict in conflicts)
    _emit(args, payload, lines)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="passdown-sync", description="Zero-infra private Git vault sync for Passdown (stdlib Python 3).")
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
    p_sync.add_argument("--allow-personal", action="store_true", help="Allow personal details on notes/guards/meta/manifest.toml (never drafts).")
    p_sync.add_argument("--allow-local-remote", action="store_true", help="Allow local bare repository or file:// remotes.")
    p_sync.add_argument("--require-online", action="store_true", help="Exit 75 instead of 0 when remote is unreachable during fetch.")
    p_sync.add_argument("--dry-run", action="store_true", help="Plan and scan without creating or modifying local files or vault.")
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
    except SyncError as exc:
        sys.stderr.write(f"error: {_safe_token(str(exc), 400)}\n")
        return 1
    except (OSError, UnicodeError):
        sys.stderr.write("error: unexpected local I/O or encoding error\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
