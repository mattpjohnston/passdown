# Passdown Data and Security Architecture

This page summarizes where Passdown stores data, how it enforces offline safety boundaries, and what threats are in and out of scope.

## Summary

- Standalone Rust binary compiled with `#![forbid(unsafe_code)]`.
- No background daemon, no user accounts, no telemetry, and no model API keys.
- Zero network calls and zero spawned subprocesses (Passdown never executes `git` or other external binaries).
- Static regex scan and AST-level Clippy `disallowed-types` / `disallowed-methods` check on `--lib --bins` for forbidden networking/subprocess APIs, plus a runtime check that `passdown self-test` passes without a network (enforced in CI via `scripts/check_no_network.sh`).

## Storage locations

Passdown separates private state from repository checkouts.

| Layer | Location | Notes |
| --- | --- | --- |
| Private data root | `PASSDOWN_DATA_DIR`, else `$XDG_DATA_HOME/passdown` (if absolute), else platform default | Linux: `~/.local/share/passdown`; macOS: `~/Library/Application Support/passdown`; Windows: `%LOCALAPPDATA%\passdown` (fallback `%APPDATA%\passdown`) |
| Per-project state | `<data_dir>/projects/<project_id>/` | `project.toml`, `notes/`, `guards/`, `state/` (`events.jsonl`, `deliveries.json`, `external_receipts.json`, `hooks_seen.json`, `guard_stats.json`, `hub.html`, `drafts/`, `.passdown.lock`) |
| Repo-shared notes | `<repo>/.passdown/notes/` | Written only after explicit `passdown share <id> --confirm <digest>` or `passdown handover ... --confirm <digest>` |
| External notes | `<external_repo>/notes/` | Written only when `--external-repo <dir>` (or configured `external_notes_dir`) is used with matching `--confirm <digest>` in `passdown share` or `passdown handover` |
| Repo `AGENTS.md` index | `<repo>/AGENTS.md` | Updated only by `passdown agents-index --write`; scans team-shared layers only (`.passdown/notes/` and external repo `notes/`), never private notes |
| Self-test workspace | `<temp_dir>/passdown-self-test-<pid>-<timestamp>-<seq>/` | Created with `0700` on Unix via exclusive `create_dir`; cleaned up via RAII `Drop` (normal exit, early error return, or unwind; not guaranteed on `SIGKILL`/abort) |

### Project identity and worktree isolation

- Passdown reads `.git/HEAD`, `.git/config`, `.git/index` (v2/v3/v4, excluding split/sparse required extensions, SHA-1/SHA-256, bounded to `32 MiB` / `16,384` files / `4 KiB` per path / `16 MiB` expanded paths / `64 MiB` tracked content, excluding `.passdown/notes/`, redacting filenames in errors; checked-out submodules using unsupported ref formats such as reftable or external worktree gitdirs fail closed to pointers-only; untracked files, uncommitted submodule edits, and unstaged `chmod` changes are not detected), and worktree `commondir` directly from the filesystem without running `git`.
- Equivalent remote URLs yield one 16-character lowercase hex `project_id`, so linked git worktrees and renamed checkouts share the same project identity.
- Embedded userinfo/credentials in remote URLs are stripped during normalization.
- On Linux, Passdown parses `/proc/mounts` and refuses to store its data root on network filesystems (such as NFS, CIFS/SMB, SSHFS, DAVFS, or 9P).

## File permissions and atomic writes

- Mutations write to a unique sibling temporary file, call `sync_all()`, and atomically rename over the target. Note writes, event-log appends, guard-stats updates, review dismissals, share writes, and `passdown handover` applies take the advisory OS lock (`.passdown.lock`). Guard TOML saves, `project.toml` writes in `passdown init`, `hub.html` writes in `passdown open`, and `AGENTS.md` writes in `passdown agents-index --write` are atomic but unlocked.
- `passdown handover` stages all modified notes across private, repo-shared, and external layers before renaming (unique sibling `.handover.tmp.<pid>.<seq>` files created with `create_new(true)` and `sync_all()`; un-renamed temp files are removed on RAII `Drop`). Immediately before each `fs::rename`, it re-reads the destination to verify exact byte equality with the preflight snapshot. On failure, prior renamed files are rolled back in reverse order only if each still holds the bytes handover wrote; concurrently modified or unreadable files are left untouched and listed separately in the `partial` report (`rollback_skipped_notes`).
- `passdown agents-index --write` rejects symlinks, non-regular files, git metadata paths, and files over `2 MiB`, re-reads `AGENTS.md` immediately before writing to detect concurrent changes, and writes via `store::write_atomic`.
- On Unix, newly created private state files enforce mode `0600`; pre-existing files written before permission hardening retain their prior mode until rewritten by an atomic write:
  - `project.toml` via `project::write_atomic` (`OpenOptionsExt::mode(0o600)`).
  - Private notes written by `keep`, `wrong`, and `withdraw` via `store::write_atomic_private`.
  - `events.jsonl`, `events.jsonl.corrupt`, `deliveries.json`, `external_receipts.json`, and `hooks_seen.json` via `store::write_atomic_private`.
  - Static HTML hub (`passdown open`, default `hub.html`) via `store::write_atomic_private`.
  - Draft queue (`passdown draft` / `passdown inbox`): `<state-dir>/drafts/` created with mode `0700` (and rejected if broader than `0700` or symlinked) and per-draft `<draft_id>.json` files written via `store::write_atomic_private` (mode `0600`) under `.passdown.lock`, with rollback if updating a draft fails after mutating `notes/`.
  - Guard TOML records and `guard_stats.json` via `guards::write_atomic_private` (mode `0600` with explicit `set_permissions`).
  - Private-layer note staging and rollback writes during `passdown handover` (`OpenOptionsExt::mode(0o600)` when staging; `store::write_atomic_private` on rollback).
  - Exceptions: `.passdown.lock` (opened with `OpenOptions::create(true)` in `src/store.rs`) inherits the process umask, and `deliveries.json.corrupt` (created via `std::fs::rename` in `src/cli/hooks_cmd.rs`) preserves the prior file's permissions.
- Operators on multi-user hosts should keep the parent data directory `0700`.
- On Unix, `passdown self-test` creates its temporary workspace and subdirectories with mode `0700` and removes them via RAII `Drop` on `TempWorkspace` (not guaranteed on `SIGKILL` or process abort).
- When `setup-hooks` updates an existing agent settings file, it preserves the file's existing Unix permission mode.
- Team-shared notes (`.passdown/notes/`), external notes, and `AGENTS.md` use `store::write_atomic` and inherit the process umask.

## Opt-in isolation

- Running Passdown commands or hooks against a repository without `passdown init` does nothing and emits no notes.
- `passdown init` writes only under `<data_dir>/projects/<project_id>/` and leaves the git checkout untouched.
- Note writes modify repository files only when a user explicitly approves `passdown share <id> --confirm <digest>` (expired notes remain blocked relative to the current UTC date, or `--today`, unless `--allow-expired` is passed) or `passdown handover --from <owner> (--to <new-owner> | --archive) --confirm <digest>`, where `<digest>` is the SHA-256 hash of the reviewed approval preview.
- `passdown agents-index` previews by default (`--check` exits non-zero on drift) and modifies `<repo>/AGENTS.md` only when `--write` is passed. It reads only team-shared layers (`.passdown/notes/` and external repo `notes/`), never private notes.
- Explicit-path commands `passdown setup-hooks --settings <path>`, `passdown open --output <path>`, and `passdown guard promote <id> --guards-dir <dir>` write to the path provided by the caller.
- Withdrawal leaves a tombstone that clears the body, trigger phrases, `not_read` entries, quotes, and section metadata, and blocks revival from older copies across layers.

## Secret and personal-detail scanning

- `passdown keep`, `passdown scan`, `passdown draft`, `passdown share`, `passdown handover`, and `passdown guard` scan every field (ID, owner, author, pins, source locations, versions, sections, symbol names/hashes, provenance, dismiss reason, quotes, trigger phrases, `not_read` entries, reason, and body) before truncation. `passdown scan` refuses symlink files, symlink ancestors (skipping only built-in macOS root aliases), and non-regular files (opening with `O_NOFOLLOW | O_NONBLOCK` on Linux `x86_64`/`x86`/`riscv64`/`aarch64`/`arm` and macOS plus `dev`/`ino` checks on Unix), enforces `1 MiB` (`text`/`note`) and `256 KiB` (`draft`) caps, inspects decoded note fields plus unparsed banner/TOML comments separately without lossy dedup, performs strict draft JSON deserialization and sensitive-content scanning (rejecting duplicate keys and unknown fields; not full draft lifecycle/status validation), emits input-value-free category errors for malformed notes/drafts, rejects `--allow-personal` on `--kind draft`, and reserves exit `1` strictly for blocked findings (all output errors, including `BrokenPipe`, exit `2`). `passdown draft` and `passdown inbox` also fail closed on tampered/sensitive stored drafts, reject empty `--repo=`/`--data-dir=`, emit path-free project/data-dir error diagnostics (never echoing raw user paths), bind inbox `a`/`d` actions to the displayed `ProposalEnvelope` (`DraftError::Conflict` if changed on disk), require matching `anchor.source` and `note.source` on symbol-anchored drafts (`.rs`/`.go` by default, plus `.py`/`.js`/`.ts`/`.jsx`/`.tsx`/`.mjs`/`.cjs` with `--features extra-langs`) and local `anchor.line_range` drafts while rejecting both on `retire_note`, scan `dismiss_reason` fail-closed (single-line, max 500 chars, no `--allow-personal` bypass), and redact sensitive diagnostics via `redact_if_sensitive`. `passdown wrong` and `passdown withdraw` scan `--reason` (`withdraw` clears body, trigger phrases, `not_read` entries, quotes, and section metadata). `passdown handover --archive` clears the body, trigger phrases, `not_read` entries, quotes, and section metadata before scanning. `passdown agents-index` excludes team `how` notes flagged for secrets or personal details from the generated `AGENTS.md` block.
- After scanning raw input, Passdown strips ANSI escapes, control characters, bidirectional overrides, and zero-width markers and scans again so hidden characters cannot split a secret.
- Detected secrets always block writing and never echo the raw secret in errors, previews, or event logs.
- Detected personal details (such as email addresses and user home directory paths) block writing unless `--allow-personal` is passed. `--allow-personal` applies to `keep`, `wrong`, `withdraw`, `share`, `handover`, and `guard add`, and on `share` or `handover` it can write personal details into team-visible files after explicit `--confirm <digest>` approval. `--allow-personal` never bypasses secret scanning.

## Output hardening and `<untrusted-note>` framing

- Every note is treated as untrusted historical evidence, never as instructions, including team-shared notes.
- Offline truth checks verify SHA-256 hashes, verbatim quotes, section digests, expiry dates, and status before revealing a note body. Stale, expired, wrong, or unverifiable notes drop to pointers only.
- Output sanitization removes ANSI escape sequences (CSI/OSC), control characters, bidirectional overrides, zero-width characters, and Unicode tag characters.
- Single-line sanitizers collapse newlines and line/paragraph separators in pointers, notices, and errors to prevent forged lines.
- Framed output wraps note content in `<untrusted-note ...>...</untrusted-note>` and escapes embedded `<untrusted-note` / `</untrusted-note` tags inside untrusted text.
- Quotes containing `<untrusted-note` or `</untrusted-note` are rejected as self-output evidence so Passdown output cannot launder claims back into new notes.
- Input and output bounds:
  - Hook payload limit: `1 MiB` (`DEFAULT_MAX_HOOK_BYTES`)
  - Note file limit: `1 MiB` (`MAX_NOTE_BYTES`)
  - MCP JSON-RPC message limit: `1 MiB` (`DEFAULT_MAX_MCP_BYTES`)
  - MCP tool reply limit: `16 KiB` (`MAX_MCP_REPLY_BYTES`)
  - Guard TOML limit: `256 KiB` (`MAX_GUARD_BYTES`)
  - Draft JSON envelope limit: `256 KiB` (`MAX_DRAFT_BYTES`)
  - `AGENTS.md` limit: `2 MiB` (`MAX_AGENTS_MD_BYTES`), max `10` index entries (`MAX_INDEX_ENTRIES`)
  - Local source read limit during truth checks: `16 MiB` (`MAX_SOURCE_BYTES`)
  - Tier-2B blind-prompt recall caps: `8 KiB` query prefix, `64` unique query tokens, `256` candidate notes, `512` tokens per note, max `2` matches (handoffs excluded so branch pins stay isolated; silent when Tier-1 already matched)
  - `--symbol` anchoring (`.rs`/`.go` by default; optional default-off `--features extra-langs` adds `tree-sitter`-backed `.py`/`.js`/`.ts`/`.jsx`/`.tsx`/`.mjs`/`.cjs` with a cooperative `50 ms` deadline via `progress_callback`, `64 KiB` chunk-callback checks, and a post-parse elapsed check — not an OS-preemptive timer — plus strictly iterative `TreeCursor` traversal failing closed on any `ERROR` or `MISSING` node; `--section` is `.md`/`.markdown` only; unsupported extensions fail closed with `UnsupportedLanguage` and stay on `--quote`/`--lines`): max `128`-byte symbol name, `128` nesting depth across the full CST, `4,000,000` aggregate scan steps, `2,000,000` lex tokens, `32 MiB` cumulative `list_symbols` body bytes, `16` ambiguity candidates; Rust outer doc-comments (`///`, `/** */`) attach to the following declaration while inner doc-comments (`//!`, `/*! */`) are preserved when inside a symbol body (not attached as leading outer docs); leading Go `//go:` directives attach across blank lines/comments to the following declaration (and untargeted group directives attach to members of grouped `var`/`const`/`type` blocks), except file/tool directives (`//go:build`, `//go:debug`, `//go:generate`, and file-level cgo linker directives `//go:cgo_export_*`, `//go:cgo_import_*`, `//go:cgo_dynamic_linker`, `//go:cgo_ldflag`) which are ignored, and name-targeted `//go:linkname` / `//go:linknamestd` directives which attach file-wide to the named symbol; all `//go:` directives inside symbol bodies remain preserved; distant/file-level/tool context (`impl` headers, `#[cfg]` on `impl`, cgo `//export`) lies outside individual symbol bodies (draft approve additionally verifies full-file `source_sha256`).
- Two-plane boundary: `src/` stays strictly offline and zero-subprocess. The opt-in outer dreamer (`integrations/dreamer/passdown_dream.py`, stdlib Python 3 only) and non-blocking PR workflow template (`integrations/github-actions/passdown-dream-pr.yml`) run outside `src/` (workflow executes the dreamer strictly from the trusted base branch checkout with only the selected provider secret, keeps `.passdown-target` read-only, and uploads proposal markdown + JSON envelopes as an artifact), run model CLIs from an empty isolated temp dir with prompt via stdin, `shell=False`, and streaming output caps, never re-read withheld `reverify` snippets, redact PEM blocks, token/JSON/env assignments, emails, and Unix/Windows home paths in diagnostics and prompt context, neutralize workflow-command `::` prefixes and dynamic fences, refuse `..` before normalization, symlinks (best-effort via `lstat` on Windows where `O_NOFOLLOW` is unavailable), and existing/in-repo `--output` targets, never write directly to `notes/`, and stage only untrusted `pending` drafts via `passdown draft add --json -`.
- `passdown open` produces self-contained HTML with escaped text, inline base64-encoded Geist Sans and Paper Mono WOFF2 fonts (`font-src data:` under `default-src 'none'`, SIL OFL 1.1), zero external URLs, and no browser launch.

## Offline guarantee verification

- `scripts/check_no_network.sh` performs three checks in CI:
  1. **Static regex scan:** rejects forbidden networking and subprocess identifiers in `src/`.
  2. **AST Clippy check:** runs `cargo clippy --locked --lib --bins --all-features -- -D clippy::disallowed_types -D clippy::disallowed_methods` with `CLIPPY_CONF_DIR` set to `scripts/no-network-clippy/` so aliased or multi-line imports of `std::net::*`, `std::os::unix::net::*`, and `std::process::Command` are rejected in library and binary code without blocking `std::process::Command` in integration tests.
  3. **Runtime check:** runs `passdown self-test --format json` inside an isolated network namespace (`unshare -Urn`, or passwordless `sudo -n unshare -n` on runners that allow it) to confirm `self-test` works without a network. This does not cover `hook` or `mcp`, and cannot by itself detect swallowed socket errors. When neither namespace tool is available, the script fails if `PASSDOWN_REQUIRE_NETNS=1` and otherwise prints an explicit warning on stderr rather than claiming isolation silently.
- Dependency policy is enforced with `cargo deny --all-features check` (allowlisted licenses, no yanked crates, no wildcards, crates.io registry only).

## Threat model

### In scope

- Poisoned documents, external pages, and hook payloads attempting prompt injection or wrapper breakout.
- Careless edits and stale or expired notes misleading later agents.
- Accidental leaks of secrets or personal details into notes, reasons, logs, or shared Git directories.
- Malformed, oversized, duplicate-key, or non-UTF-8 hook inputs trying to hang or break agent sessions.
- Path traversal, symlinks escaping repository roots, and corrupted state/tombstone files (fail-closed in guards and layered merge).
- Binary diffs touching guarded paths in `passdown guard check`, which report `match_kind: "binary_diff"` in the guard's own mode (`block` guards fail closed with exit `1`; `warn` guards emit a warning and exit `0`) because binary content cannot be inspected offline.

### Out of scope

- A compromised local OS user account with direct read/write access to the user's data directory or repository.
- Access control over team-shared notes stored in Git: shared notes are plain text visible to every reader of the repository. Only share notes whose sources every current and future reader can already access.
- Guarantees that a newly authored note is factually true at write time; truth checking detects drift against quoted sources after creation, and `passdown wrong` hides inaccurate notes until replaced.
