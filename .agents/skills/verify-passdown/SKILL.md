---
name: verify-passdown
description: Run an isolated local real-CLI verification journey for Passdown covering opt-in isolation, secret blocking, truth-check drift, fail-open hooks, recovery, tombstones, redacted evidence, and cleanup.
---

# Verify Passdown

Exercise the real `passdown` binary in a throwaway directory with isolated `--repo` and `--data-dir`. Never install or modify hooks on the host (`~/.claude`, `~/.codex`, `~/.agents`) and never run against a live user repository or default data directory.

## Prerequisites

Build the binary (on shared hosts, cap parallelism and use `bg-compute` if available):

```bash
cargo build --locked
BIN="${CARGO_TARGET_DIR:-target}/debug/passdown"
```

## Isolated real journey

Run inside a throwaway `mktemp -d` workspace with a guaranteed `EXIT` cleanup trap, writing redacted evidence outside the repository:

1. **Built-in self-test & version:**
   - Run `"$BIN" --version` and `"$BIN" self-test --format json`.
   - Confirm `passed == true`, `failed_count == 0`, `isolated == true`, and `temp_dir_cleaned == true`.
2. **Opt-in isolation (`init`):**
   - Create a throwaway git repo (`$WORK/repo`) with a tracked source file (`src/pool.rs`) and separate `$WORK/data`.
   - Run `"$BIN" init --repo "$WORK/repo" --data-dir "$WORK/data"`.
   - Confirm zero files were written inside `$WORK/repo` (`git -C "$WORK/repo" status --porcelain` is empty).
3. **Happy path (`keep`, `show`, `search`, `status`, `open`):**
   - Save a `why` note pinned to `src/pool.rs` with a verbatim `--quote` and fixed `--today 2026-12-26`.
   - Run `show --format framed` and `show --format json`: confirm `<untrusted-note ...>` framing and `verdict == "valid"`.
   - Run `search --format json` and `status --format json`: confirm the note is indexed and `corrupt_count == 0`.
   - Run `open --no-open --output "$WORK/hub.html"`: confirm mode `0600` (on Unix) and CSP `default-src 'none'`.
4. **Failure & fail-closed boundaries:**
   - **Secret rejection:** attempt `keep` containing a synthetic token (`ghp_` + 24 synthetic hex chars constructed at runtime); confirm non-zero exit and that neither stdout nor stderr echoes the raw token.
   - **Source drift:** edit the quoted line in `src/pool.rs`; confirm `show --format json` downgrades to `verdict == "pointers_only"` with `body == null` and `show --format framed` hides the body.
   - **Hook fail-open vs inspect fail-closed:** pipe a duplicate-key JSON payload (`{"cwd":"/a","cwd":"/b"}`) into `hook claude PreToolUse --data-dir "$WORK/data"` and confirm exit `0` with `{}`; pipe the same payload into `inspect-hook` and confirm exit `2`.
5. **Recovery (`reverify`, `keep`, `wrong`, `--replace-wrong`, `withdraw`):**
   - Run `reverify --format json` on the drifted note and confirm it reports drift read-only with a refresh command.
   - Refresh the note with `keep` against the updated line; confirm `show --format json` recovers to `verdict == "valid"`.
   - Mark wrong (`wrong --reason "superseded"`), confirm `show --format json` returns `verdict == "marked_wrong"` with `body == null`, confirm plain `keep` fails closed, then recover via `keep --replace-wrong` (`verdict == "valid"`).
   - Permanently retire via `withdraw --reason "retired"`, confirm `show --format json` returns `verdict == "withdrawn"` with `body == null`, and confirm `keep --replace-wrong` fails closed on the tombstone.
6. **Evidence & cleanup:**
   - Save redacted outputs and step exit codes outside Git (strip any personal home path; never record raw synthetic secrets).
   - Remove `$WORK` in an `EXIT` trap and verify `$WORK` no longer exists and the source checkout (`git status`) is clean.
