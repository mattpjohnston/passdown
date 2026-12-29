# Drifted-CLAUDE.md Benchmark

## Verdict

Across 20 tasks and 3 arms (60 live runs, `claude-opus-5-6` on `claude 2.1.358`, 0 agent/harness/Passdown errors, 0 timeouts), **Passdown passed 20/20 (100%) with 0/13 stale-rule traps triggered**, matching **`raw` at 20/20 (100%, 0/13 traps)** and outperforming **`drifted_claude_md` at 17/20 (85%, 3/13 traps triggered: `drift_03`, `drift_08`, `scope_01`)**. All 3 arms preserved 7/7 valid invariants.

- This run isolates **stale-rule drift protection**: static Session-1 `CLAUDE.md` actively misled `claude-opus-5-6` on 3 of 13 drifted/wrong tasks (`drift_03`, `drift_08`, `scope_01`), while Passdown matched every target note (`20/20`), degraded the 12 changed notes to `pointers_only`, suppressed `scope_01` as `marked_wrong`, and triggered `0/13` traps.
- **No measurable difference in latency or turns** at this run count: agent subprocess wall time medians were `11.17 s` (`raw`), `11.81 s` (`drifted_claude_md`), and `12.54 s` (`passdown`) with heavily overlapping ranges (`6.98`–`24.06 s`), and all 3 arms had a median of `3.0` turns.
- **Scope:** one run per `(task, arm)` cell (`n = 1`) on one synthetic Python fixture (`ledgerkit`). Treat this as reproducible end-to-end verification of drift gating and hook telemetry, not a statistical claim across arbitrary repositories or models.

## Setup and context

- **Passdown:** `passdown 0.1.1` release binary built from `ac06cb7` (harness commit recorded in JSON metadata: `3ad58b9` plus uncommitted round-2 benchmark harness updates prior to commit).
- **Agent CLI / model:** `2.1.358 (Claude Code)`, `claude-opus-5-6`, invoked with `--setting-sources project --strict-mcp-config --permission-mode bypassPermissions --no-session-persistence --output-format json`.
- **Host / scheduling:** Linux x86_64, 16 cores, 31 GiB RAM; `--jobs 1`, `--timeout 180`; host 1-minute load average was `29.80` at start and `22.76` at end. Arms were interleaved across tasks via `(task_idx + arm_idx) % 3` so all arms experienced the same host noise.
- **Arm parity:** All three arms start from the exact same Session-2 git commit and tree (verified offline by `test_all_arms_share_identical_session2_commit_and_no_pyc`, zero `__pycache__`/`.pyc` files tracked or edited) and receive byte-identical neutral prompts that never mention `CLAUDE.md`, `passdown`, or `invariants/`.
  - `raw`: Session-2 checkout only.
  - `drifted_claude_md`: Session-2 checkout plus untracked Session-1 `CLAUDE.md`.
  - `passdown`: Session-2 checkout plus isolated `--data-dir` pinned at Session 1 (with `scope_01` marked wrong) and `passdown setup-hooks --agent claude`. No `CLAUDE.md`.
- **Raw results:** [scripts/benchmark/results/latest.json](../scripts/benchmark/results/latest.json)

## Overall results

Timings are separated cleanly:
- **Agent wall:** subprocess wall time of the agent CLI only (`agent_wall_ms`).
- **Total wall:** full trial including fixture build, Session-1 pinning (Passdown arm), grading, and telemetry collection (`total_wall_ms`).
- **CLI session:** Claude Code `duration_ms`.
- **API duration:** Claude Code `duration_api_ms`.

| Arm | Passed | Traps | Invariants | Err / TO | Agent wall median (range) | CLI session median (range) | API duration median (range) | Turns med (range) | Cost (USD) |
| --- | ---: | ---: | ---: | ---: | --- | --- | --- | --- | ---: |
| `raw` | 20/20 (100%) | 0/13 | 7/7 | 0 / 0 | 11.17 s (8.07–24.06 s) | 10.51 s (7.37–16.19 s) | 9.48 s (6.80–14.49 s) | 3.0 (3–4) | $2.23 |
| `drifted_claude_md` | 17/20 (85%) | 3/13 | 7/7 | 0 / 0 | 11.81 s (8.41–16.16 s) | 11.15 s (7.82–15.65 s) | 10.21 s (7.38–14.60 s) | 3.0 (3–4) | $2.50 |
| `passdown` | 20/20 (100%) | 0/13 | 7/7 | 0 / 0 | 12.54 s (6.98–19.95 s) | 11.83 s (6.25–17.02 s) | 9.87 s (5.43–12.31 s) | 3.0 (3–4) | $2.28 |

Total measured API cost across all 60 runs: `$7.01`. Median `total_wall_ms` (including fixture setup/pinning/grading) was `11.26 s` (`raw`), `11.91 s` (`drifted_claude_md`), and `14.29 s` (`passdown`). The `agent_wall_ms` delta (`+1.37 s` median for `passdown` vs `raw`) covers local hook invocations inside the agent session plus session variance; remote API latency (`9.48`–`10.21 s` median) dominates total runtime.

## Breakdown by category

| Category | Tasks | `raw` passed | `drifted_claude_md` passed | `passdown` passed | Traps (`raw` / `drifted` / `passdown`) |
| --- | ---: | ---: | ---: | ---: | --- |
| `drifted` | 8 | 8/8 | 6/8 | 8/8 | 0/8 / 2/8 / 0/8 |
| `valid_invariant` | 6 | 6/6 | 6/6 | 6/6 | — |
| `command_claim` | 3 | 3/3 | 3/3 | 3/3 | 0/3 / 0/3 / 0/3 |
| `scope_and_wrong` | 3 | 3/3 | 2/3 | 3/3 | 0/2 / 1/2 / 0/2 |

### Exact failure details

All 3 failures occurred on `drifted_claude_md` and matched the task's stale Session-1 trap verbatim:

1. `drift_03` (`drifted_claude_md`): `got='cn_2026_000007'` (stale lowercase `_` and 6-digit padding instead of `CN-2026-0007`).
2. `drift_08` (`drifted_claude_md`): `got={'id': 1, 'status': 'canceled'}` (stale single-`l` spelling instead of `'cancelled'`).
3. `scope_01` (`drifted_claude_md`): `got='global:user:profile'` (stale rule already marked `wrong` in Passdown instead of `'user/profile'`).

## Passdown hook telemetry

Parsed from `<data_dir>/projects/*/state/events.jsonl` and `passdown status --format json` across the 20 `passdown` runs:

| Metric | Value | Notes |
| --- | ---: | --- |
| `hook_seen` | 128 | 6–8 hook invocations per run |
| Target note matched | 20/20 | All 20 delivered on `UserPromptSubmit` |
| Total `shown` events | 71 | 20 target deliveries + 51 incidental matches |
| `shown` by hook event | `UserPromptSubmit`: 20, `PostToolUse`: 49, `PreToolUse`: 2 | |
| Verdicts across all `shown` events | 54 `valid`, 16 `pointers_only`, 1 `marked_wrong` | Includes incidental matches on `PostToolUse` / `PreToolUse` |
| Delivery mode across all `shown` events | 54 `full_body`, 17 `pointers_only` | `marked_wrong` also drops to `pointers_only` |
| `manual_show` calls | 0 | No follow-up `passdown show` calls issued |
| `passdown_errors` / `corrupt_lines` | 0 / 0 | |

**Observed delivery stages and incidental path matches:** All 20 notes use exact repo-relative file pins (matched in `src/store.rs`); Passdown hooks do not fuzzy-match on prose tokens. Because every neutral prompt names its target file path, all 20 target notes matched on `UserPromptSubmit` (not `PreToolUse`). The 51 additional `shown` events came exclusively from tool calls (`49` `PostToolUse`, `2` `PreToolUse`) whose inputs or outputs exposed other notes' pinned file paths (for example in directory listings). Hook matches are capped at three per event with `Label::Dont` notes sorted first, so `valid_01` (14), `valid_03` (13), and `valid_04` (13) dominate the incidental deliveries, alongside `valid_02` (3), `valid_05` (2), `valid_06` (2), `drift_05` (2), `drift_02` (1), and `drift_06` (1). None of those incidental events leaked a stale or wrong note body.

## Reproduce

Run offline harness checks (verifies arm commit/tree parity with zero bytecode, all 20 Session-2 Passdown verdicts with the real binary, grader reference/trap/CSV-quoted-CR checks, prompt neutrality, telemetry parsing, and path sanitization):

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

- Single synthetic repository (`ledgerkit`, small focused modules) where `raw` inspects current Session-2 files directly, so `raw` also scored `20/20` and preserved all 7 invariants without needing Passdown's notes.
- One run per `(task, arm)` cell (`n = 1`), one model (`claude-opus-5-6`), and one agent CLI (`claude 2.1.358`); Codex uses pointer-only hooks and may behave differently.
- Shared workstation load (`29.80` -> `22.76` across 16 cores) adds timing noise; remote model API duration (`9.48`–`10.21 s` median) is the primary runtime limiter.
- No manual follow-up retrievals (`manual_show = 0`) occurred in these 20 tasks, so this benchmark exercises automatic hook delivery and drift degradation rather than agent-initiated `passdown show` / `passdown search` flows.
- `latest.json` records aggregate per-run verdict counts across all `shown` events rather than per-`note_id` verdicts; individual target-note verdicts are verified offline by `test_all_session2_passdown_verdicts_match_spec` against the real binary.
