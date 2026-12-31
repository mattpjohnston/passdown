# Contributing to Passdown

Passdown is a standalone, offline Rust CLI that passes what one coding agent learns to the next, with no daemon, network access, account, or extra model key. It is licensed under Apache-2.0.

## Architecture and invariants

- **No unsafe code:** `#![forbid(unsafe_code)]` across the crate and tests.
- **Zero network and zero subprocesses:** library and binary code (`src/`) make no network calls and never spawn `git` or other external binaries. Enforced by `scripts/check_no_network.sh` (static scan, AST Clippy `disallowed-types` / `disallowed-methods` via `scripts/no-network-clippy/clippy.toml`, and a `self-test` run in an isolated Linux network namespace).
- **Opt-in and privacy:** Passdown does nothing on a repository until `passdown init` runs, writes zero files into the checkout during `init`, and updates repo files only on explicit `passdown share --confirm <digest>`, `passdown handover --confirm <digest>`, or `passdown agents-index --write`.
- **Fail-open hooks, fail-closed safety:** `passdown hook` always exits `0` on bad input or corrupt state so agent sessions are not blocked. Secret scanning, digest approvals, symlink/path checks, and guard admissions fail closed.
- **Untrusted evidence:** notes are historical evidence, never instructions. Output is sanitized and framed in `<untrusted-note>` tags; stale, expired, or wrong notes drop to pointers only.

## Threat model

- **In scope:** poisoned documents, external pages, and hook payloads attempting prompt injection or wrapper breakout; careless edits and stale or expired notes; accidental leaks of secrets or personal details into notes, reasons, logs, or shared Git directories; malformed, oversized, duplicate-key, or non-UTF-8 hook inputs; path traversal, symlinks escaping repository roots, and corrupted state or tombstone files.
- **Out of scope:** a compromised local OS user account; access control over plain-text team-shared notes stored in Git; factual accuracy of a newly authored note at write time (truth checking detects drift after creation, and `passdown wrong` hides inaccurate notes until replaced).

## Engineering standards

- Fix root causes at the boundary rather than patching symptoms. Keep changes minimal, readable, and single-purpose.
- Avoid `unwrap`, `expect`, `panic`, `todo`, and `unimplemented` (enforced by `Cargo.toml` lints). Silence a Clippy lint only with a dated reason on the line.
- Isolate writable state per test (use `tempfile`) and avoid wall-clock or timezone assumptions.
- Never commit real secrets, tokens, or personal home paths; use synthetic values in tests and fixtures.
- Write clear, concise text in docs, error messages, help output, commit messages, and pull requests. Preserve literal commands and machine-readable output.

## Checks and tooling

Requires Rust >= 1.89 (`rustfmt`, `clippy`), `cargo-deny`, a local C toolchain (required when compiling `--all-features` / `--features extra-langs`, including `./scripts/check`), and Python 3 (stdlib only, for `scripts/check-arch`, `scripts/check_pr_blast_radius.py`, `scripts/hook-probes/`, `scripts/benchmark/`, `scripts/benchmark_v2/`, `packaging/homebrew/render-tap.py`, and `integrations/dreamer/`).

### Verification tiers

- **Focused (single target/test while iterating):**
  ```bash
  cargo test --locked --test note_truth_check <test_filter>
  python3 -m unittest scripts/test_check_pr_blast_radius.py
  ```
- **Fast local loop (deterministic core subset; not a merge gate):**
  ```bash
  ./scripts/test-fast
  ./scripts/project-check --run --fast
  ```
  Runs shell syntax checks, `cargo fmt --check`, static zero-network scan (`scripts/check_no_network.sh --static-only src`), library/binary unit tests, and fast core boundary suites (`hook_boundary`, `note_truth_check`, `project_and_secrets`, `hooks_engine`, `stage4_guards`).
- **Full merge gate (exact CI check suite):**
  ```bash
  ./scripts/check
  ./scripts/project-check --plan
  ./scripts/project-check --run
  PASSDOWN_REQUIRE_NETNS=1 ./scripts/project-check --run --probe
  ```
  `./scripts/check` runs:
  1. `bash -n` single-operand syntax checks on `scripts/check`, `scripts/test-fast`, `scripts/project-check`, `scripts/check_no_network.sh`, `packaging/install.sh`, `scripts/check-arch`, and `scripts/test-check-arch`
  2. `cargo fmt --check`
  3. `cargo clippy --locked --workspace --all-targets --all-features -- -W clippy::pedantic -D warnings`
  4. `cargo deny --all-features check`
  5. `cargo test --locked --workspace` and `cargo test --locked --workspace --all-features`
  6. `scripts/check_no_network.sh` (static scan, AST Clippy `disallowed-types`/`disallowed-methods`, and runtime netns `self-test`)
  7. `scripts/check-arch` and `scripts/test-check-arch` (architecture and duplicate-code gates)
  8. `python3 -m py_compile` and `unittest` for `scripts/check_pr_blast_radius.py`, `scripts/hook-probes/`, `scripts/benchmark/`, `scripts/benchmark_v2/`, `packaging/homebrew/render-tap.py`, and `integrations/dreamer/`
- **Real-app CLI QA:** Follow `.agents/skills/verify-passdown/SKILL.md` to run an isolated local CLI round-trip (init, keep/show/search/open, secret block, source drift, fail-open hook vs fail-closed inspect-hook, reverify/wrong/replace-wrong/withdraw recovery, cleanup) in a throwaway temp workspace without installing hooks on the host.

Note: `Cargo.toml` keeps `publish = false` until a crates.io release is explicitly approved.
