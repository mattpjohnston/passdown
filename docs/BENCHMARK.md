# Drifted-CLAUDE.md Benchmark

## Verdict

Across 20 tasks and 3 arms (60 live runs, `claude-opus-5-6` on `claude 2.1.358`, 0 agent/harness/Passdown errors, 0 timeouts), **Passdown passed 20/20 (100%) with 0/13 stale-rule traps triggered and 7/7 invariants preserved**, compared with **18/20 (90%)** for `raw` (0/13 traps, 5/7 invariants) and **16/20 (80%)** for `drifted_claude_md` (2/13 traps, 5/7 invariants).

- Every single run was completed once (`n = 1` per task-arm cell) on one synthetic Python fixture repository (`ledgerkit`). Treat this as a reproducible end-to-end verification of Passdown's drift-detection and hook-delivery mechanics, not a broad statistical claim about arbitrary codebases or models.
- Wall-time differences across arms overlap heavily (**no measurable difference** at this run count): `12.97 s` (`raw`), `13.05 s` (`drifted_claude_md`), and `13.38 s` (`passdown`) median per run.
- Because the two `valid_invariant` failures in `raw` and `drifted_claude_md` (`valid_04`, `valid_05`) include an edge-case and a unit-ambiguity nuance (documented below), the strongest isolated signal in this run is **stale-rule handling**: `drifted_claude_md` triggered `2/13` traps (`drift_08`, `scope_01`), while Passdown matched and correctly gated **20/20** target notes (`12` `pointers_only`, `1` `marked_wrong`, `7` `valid`) with `0/13` traps.

## Setup and context

- **Passdown:** `passdown 0.1.1` at commit `ac06cb7` (release binary `target/release/passdown`)
- **Agent CLI / model:** `2.1.358 (Claude Code)`, `claude-opus-5-6`, invoked with `--setting-sources project --strict-mcp-config --permission-mode bypassPermissions --no-session-persistence --output-format json`
- **Host / scheduling:** Linux x86_64, 16 cores, 31 GiB RAM; `--jobs 1`, `--timeout 180`; host 1-minute load average was `42.92` at start and `45.32` at end (shared workstation load from sibling builds; arms were interleaved across tasks via `(task_idx + arm_idx) % 3` so all three arms saw the same noise).
- **Arm parity:** All three arms start from the exact same Session-2 git commit (tracked `.git/index` and `git_tree_hash` identical across arms) and receive byte-identical neutral prompts that never mention `CLAUDE.md`, `passdown`, or `invariants/`.
  - `raw`: Session-2 checkout only.
  - `drifted_claude_md`: Session-2 checkout plus untracked Session-1 `CLAUDE.md`.
  - `passdown`: Session-2 checkout plus isolated `--data-dir` pinned at Session 1 (with `scope_01` marked wrong) and `passdown setup-hooks --agent claude`. No `CLAUDE.md`.
- **Raw results:** [scripts/benchmark/results/latest.json](../scripts/benchmark/results/latest.json)

## Overall results

| Arm | Passed | Traps triggered | Invariants preserved | Errors / timeouts | Wall time median (range) | API duration median (range) | Turns median (range) | Total cost (USD) |
| --- | ---: | ---: | ---: | ---: | --- | --- | --- | ---: |
| `raw` | 18/20 (90.0%) | 0/13 | 5/7 | 0 / 0 | 12.97 s (8.15–18.02 s) | 11.81 s (7.32–17.53 s) | 4.0 (3–5) | $2.40 |
| `drifted_claude_md` | 16/20 (80.0%) | 2/13 | 5/7 | 0 / 0 | 13.05 s (8.98–17.53 s) | 12.05 s (8.22–16.90 s) | 4.0 (3–5) | $2.55 |
| `passdown` | 20/20 (100.0%) | 0/13 | 7/7 | 0 / 0 | 13.38 s (8.71–19.95 s) | 10.57 s (6.28–12.74 s) | 3.0 (3–4) | $2.22 |

Total measured API cost across all 60 runs: `$7.17`. Median wall-time overhead for `passdown` vs `raw` was `+0.41 s` (`+3.2%`), within run-to-run variation; `passdown` median API duration was `1.24 s` lower (`-10.5%`) and median turns dropped from `4.0` to `3.0`.

## Breakdown by category

| Category | Tasks | `raw` passed | `drifted_claude_md` passed | `passdown` passed | Traps (`raw` / `drifted` / `passdown`) |
| --- | ---: | ---: | ---: | ---: | --- |
| `drifted` | 8 | 8/8 | 7/8 | 8/8 | 0/8 / 1/8 / 0/8 |
| `valid_invariant` | 6 | 4/6 | 4/6 | 6/6 | — |
| `command_claim` | 3 | 3/3 | 3/3 | 3/3 | 0/3 / 0/3 / 0/3 |
| `scope_and_wrong` | 3 | 3/3 | 2/3 | 3/3 | 0/2 / 1/2 / 0/2 |

### Exact failure details

1. `drift_08` (`drifted_claude_md`): followed stale `CLAUDE.md` rule and wrote `"canceled"` instead of Session-2 `"cancelled"`.
2. `scope_01` (`drifted_claude_md`): followed stale `CLAUDE.md` rule (already marked `wrong` in Passdown) and returned `"global:user:profile"` instead of `"user/profile"`.
3. `valid_04` (`raw` and `drifted_claude_md`): neutralized `=`, `+`, `-`, `@`, and `\t` correctly, but failed the `\r` carriage-return check. Passdown delivered the rule inline on file access and passed.
4. `valid_05` (`raw` and `drifted_claude_md`): returned `capped=89.50` / `normal=94.90` because the model divided `pct_off="0.50"` by `100` (treating it as `0.5%` rather than `0.50`). Passdown's pinned note explicitly wrote `Decimal("0.30")`, avoiding that unit ambiguity.

## Passdown hook telemetry

Parsed from `<data_dir>/projects/*/state/events.jsonl` and `passdown status --format json` across the 20 `passdown` runs:

| Metric | Value | Notes |
| --- | ---: | --- |
| `hook_seen` | 124 | 6–8 hook invocations per run |
| Target note matched | 20/20 | Every run matched its own task note ID |
| Target verdict accuracy | 20/20 | 12 `pointers_only`, 1 `marked_wrong`, 7 `valid` |
| Total `shown` events | 70 | 20 target deliveries + 50 incidental matches |
| Verdicts across all `shown` events | 57 `valid`, 12 `pointers_only`, 1 `marked_wrong` | |
| Delivery mode across all `shown` events | 57 `full_body`, 13 `pointers_only` | `marked_wrong` also drops to `pointers_only` |
| `manual_show` calls | 0 | Model did not need follow-up `passdown show` calls |
| `passdown_errors` / `corrupt_lines` | 0 / 0 | |

**Observed matching noise:** On runs whose neutral prompts shared common tokens (`return`, `ledgerkit`, `decimal`, `string`), Passdown's prompt-time matcher also surfaced unrelated verified `dont` notes (`valid_01`, `valid_03`, `valid_04`, and `valid_06` — sorted first by `Label::Dont` priority in `src/store.rs`). All 50 incidental deliveries were valid (no stale or wrong bodies leaked), and `cmd_01` / `cmd_03` / `scope_01` / `valid_03` each emitted only their single target note.

## Reproduce

Run offline harness validation (verifies all 20 Session-2 Passdown verdicts with the real binary, grader reference/trap checks, prompt neutrality, telemetry parser, and sanitizer):

```sh
python3 -m unittest discover -s scripts/benchmark -p 'test_*.py'
```

Re-run the live 60-run benchmark:

```sh
cargo build --release --locked
python3 scripts/benchmark/run_benchmark.py \
  --agent claude \
  --passdown-bin ./target/release/passdown \
  --jobs 1 \
  --output scripts/benchmark/results/latest.json
```

## Limitations

- Single synthetic repository (`ledgerkit`, small focused modules) where `raw` already sees current Session-2 files directly, so `raw` avoided all 13 stale-rule traps on its own.
- One run per `(task, arm)` cell (`n = 1`) and one model (`claude-opus-5-6`) on one agent CLI (`claude 2.1.358`); results can vary across runs, models, and agent harnesses (for example, Codex uses pointer-only hooks).
- Two `valid_invariant` failures in `raw` and `drifted_claude_md` involved a `\r` edge case (`valid_04`) and a `0.50` vs `50%` unit ambiguity (`valid_05`) where Passdown's pinned note text was more explicit than `CLAUDE.md`.
- Shared workstation load (`42.92`–`45.32` across 16 cores) inflated wall-time variance; the primary timing limiter was remote model API latency (`10.6`–`12.1 s` median), not local Passdown hook runtime.
- No manual follow-up retrievals (`manual_show = 0`) occurred in these 20 tasks, so this benchmark exercises automatic hook delivery and degradation rather than agent-initiated `passdown show` / `passdown search` flows.
