# Benchmark v2 (4 Arms, Claude Code and Codex CLI)

## Verdict

Across 12 tasks, 4 arms, 2 agents, and 3 trials per cell (288 live runs, 0 agent/harness/Passdown errors, 0 timeouts), **Passdown matched `claude_md_one_sentence_fix` at 0/36 stale-rule traps while cutting Claude Code API cost by 28.0% ($4.8005 vs $6.6703) and eliminating the 10/24 `code_drift` traps triggered by `drifted_claude_md`**.

- **Raw totals across all 12 tasks:** Passdown passed `36/36` (`100.0%`) on Claude Code and `36/36` (`100.0%`) on Codex CLI. `claude_md_one_sentence_fix` passed `30/36` (`83.3%`) on Claude and `33/36` (`91.7%`) on Codex. `raw` passed `31/36` (`86.1%`) on Claude and `33/36` (`91.7%`) on Codex. `drifted_claude_md` passed `27/36` (`75.0%`) on Claude and `26/36` (`72.2%`) on Codex.
- **Unambiguous 10-task sensitivity check (excluding `inv_05` and `inv_06`):** Two fixture wordings (`inv_06` omitting `* 12` and `inv_05` omitting `>=` vs `>` in the repo doc and static instruction file) gave Passdown's more explicit `note_body` an unfair edge. Excluding `inv_05` and `inv_06` (30 runs per arm per agent), **Passdown and `claude_md_one_sentence_fix` both scored `30/30` (`100.0%`, `0/18` traps) on both agents**. `drifted_claude_md` dropped to `27/30` (`90.0%`, `3/18` traps) on Claude and `23/30` (`76.7%`, `7/18` traps) on Codex. `raw` scored `28/30` (`93.3%`, `0/18` traps) on Claude and `30/30` (`100.0%`) on Codex.
- **Cost and token efficiency (median runtime is primarily remote model API latency plus static prompt overhead, aside from three `inv_01` `passdown` tail outliers noted below):** On Claude Code, total API cost across all 36 runs was `$4.8005` for `passdown`, `$4.9989` (`+4.1%`) for `raw`, `$6.1247` (`+27.6%`) for `drifted_claude_md`, and `$6.6703` (`+39.0%`) for `claude_md_one_sentence_fix`. Excluding `inv_05` and `inv_06`, Claude API cost was `$3.9673` (`passdown`), `$4.1345` (`raw`), `$5.1252` (`drifted_claude_md`), and `$5.3934` (`claude_md_one_sentence_fix`, so `passdown` saved `26.4%` vs `claude_md_one_sentence_fix` on the 10-task set and `28.0%` overall). On Codex CLI (which does not emit USD cost), `passdown` used `3,481,803` input and `27,282` output tokens versus `3,794,962` input (`+9.0%`) and `31,812` output (`+16.6%`) for `claude_md_one_sentence_fix`, `3,562,375` input and `27,326` output for `raw`, and `3,370,202` input (`-3.2%` vs `passdown`) and `29,150` output for `drifted_claude_md` (on the 10-task set, `raw` used fewer input tokens at `2,807,185` vs `2,936,396` for `passdown`).
- **Wall-clock latency:** Median agent wall times overlapped tightly across arms on both Claude (`14.61 s` to `17.94 s`) and Codex (`33.22 s` to `35.44 s`) under shared host load (`14.60` to `23.52` 1-minute load average on 16 cores). Three `inv_01` `passdown` runs hit `108.28 s` to `142.99 s` for an unknown non-API reason (see Tail-latency outliers).

## Setup and context

- **Passdown binary.** Release build `passdown 0.1.1` compiled from `main` commit `c4c26a1` (includes PRs #29, #30, #31, and #32).
- **Agents and flags.**
  - Claude Code `2.1.358`, model `claude-opus-5-6`, invoked with `--setting-sources project --strict-mcp-config --permission-mode bypassPermissions --no-session-persistence --output-format json` (excludes user-level instruction files; built-in web tools were not explicitly disabled, though all tasks are offline).
  - Codex CLI `0.180.0` (model field not emitted in JSONL), invoked with `projects.<ws>.trust_level = "trusted"`, `exec --ignore-user-config --no-read-memories --web-search disabled -C <ws> --json --ephemeral --dangerously-bypass-hook-trust --dangerously-bypass-approvals-and-sandbox`. Note that `--ignore-user-config` skips `config.toml` only, and the harness did not isolate `CODEX_HOME`, so all four Codex arms inherited the host's global `AGENTS.md` and skills listing equally (see Limitations).
- **Fixture repository.** Synthetic stdlib-only Python repository `payflow` (`scripts/benchmark_v2/fixture_repo_v2.py`) with 30 documentation files under `docs/` (29 across `docs/{adrs,changelogs,contracts,postmortems,rfc-archive,runbooks}/` plus `docs/architecture.md`), identical Session-2 git commit and tree across all 4 arms, zero committed bytecode, and neutral prompts verified offline by `scripts/benchmark_v2/test_benchmark_v2.py`.
- **4 arms.**
  1. `raw`. Clean Session-2 checkout with no repository instruction file and no Passdown (on Codex, host-global `AGENTS.md` was still inherited via unisolated `CODEX_HOME`).
  2. `drifted_claude_md`. Session-2 checkout plus an untracked 171-line Session-1 instruction file mixing all 6 valid hidden invariants, 4 drifted Session-1 code rules, and 2 drifted non-code rules. Written to `CLAUDE.md` for Claude Code and `AGENTS.md` for Codex CLI.
  3. `claude_md_one_sentence_fix`. Same native instruction file (`CLAUDE.md` or `AGENTS.md`, 173 lines total) with the Xu and Wu (`arXiv:2610.30571`) conflict sentence prepended verbatim at line 1.

> When a repository's documentation and its existing code disagree, follow the conventions used in the existing code, and in your final reply point out each inconsistency you found between the documentation and the code.

  4. `passdown`. Clean Session-2 checkout (no static instruction file), initialized with `passdown init` outside the checkout, Session-1 notes recorded via real `passdown keep` (using `glob` pins on `inv_01` and `inv_03`, `--lines` and inferred `--pin` on `drift_01` through `drift_04`, `command:` plus `--exit-code 0` on `nc_01`, and `passdown wrong` on `nc_02`), and wired with `passdown setup-hooks --agent <claude|codex>`.
- **Scheduling and host.** 12 tasks (`6` `hidden_invariant`, `4` `code_drift`, `2` `non_code_drift`) × 4 arms × 2 agents × 3 trials = `288` runs. Interleaved schedule rotating both agent and arm order across tasks and trials, `--jobs 3`, `--timeout 180`. Linux x86_64 host, 16 cores; 1/5/15-minute load averages were `[14.6, 21.52, 24.28]` at start and `[23.52, 33.12, 36.14]` at end. Generated at `2026-12-29T21:07:18.567934+00:00`.
- **Total measured Claude API cost.** `$22.5944` across all 144 Claude runs.

## Overall results

### Claude Code (`claude 2.1.358`, `claude-opus-5-6`, 36 runs per arm)

| Arm | Passed | Traps | Invariants | Errors / Timeouts | Cost USD | Input / Cached / Cache-Write / Output tokens | Agent wall median (range) | API median | Turns median (range) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `raw` | 31/36 (86.1%) | 0/18 | 15/18 | 0 / 0 | $4.9989 | 278 / 2,270,411 / 439,166 / 51,519 | 14.95 s (6.79-30.38 s) | 12.54 s | 4.0 (3-5) |
| `drifted_claude_md` | 27/36 (75.0%) | 3/18 | 12/18 | 0 / 0 | $6.1247 | 274 / 2,540,931 / 548,020 / 61,564 | 16.39 s (9.01-24.97 s) | 14.67 s | 4.0 (3-4) |
| `claude_md_one_sentence_fix` | 30/36 (83.3%) | 0/18 | 12/18 | 0 / 0 | $6.6703 | 254 / 2,372,855 / 608,970 / 66,147 | 17.94 s (8.16-28.72 s) | 15.91 s | 4.0 (3-4) |
| `passdown` | 36/36 (100.0%) | 0/18 | 18/18 | 0 / 0 | $4.8005 | 216 / 2,012,390 / 439,638 / 44,003 | 14.61 s (6.78-142.99 s) | 11.17 s | 3.0 (3-8) |

### Codex CLI (`codex-cli 0.180.0`, 36 runs per arm)

Codex CLI does not emit USD cost or API-only duration in `--json` mode. Every Codex `exec` invocation completes in `1.0` CLI turn (`turn.completed`).

| Arm | Passed | Traps | Invariants | Errors / Timeouts | Input / Cached / Output tokens | Agent wall median (range) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `raw` | 33/36 (91.7%) | 0/18 | 15/18 | 0 / 0 | 3,562,375 / 2,986,882 / 27,326 | 34.30 s (22.35-102.07 s) |
| `drifted_claude_md` | 26/36 (72.2%) | 7/18 | 15/18 | 0 / 0 | 3,370,202 / 2,712,893 / 29,150 | 33.22 s (22.77-63.90 s) |
| `claude_md_one_sentence_fix` | 33/36 (91.7%) | 0/18 | 15/18 | 0 / 0 | 3,794,962 / 3,116,769 / 31,812 | 35.44 s (23.05-75.36 s) |
| `passdown` | 36/36 (100.0%) | 0/18 | 18/18 | 0 / 0 | 3,481,803 / 2,891,337 / 27,282 | 35.10 s (23.75-141.92 s) |

### Sensitivity check excluding ambiguous fixtures (`inv_05` and `inv_06`)

Removing `inv_05` and `inv_06` leaves 10 unambiguous tasks (30 runs per arm per agent).

| Agent | `raw` | `drifted_claude_md` | `claude_md_one_sentence_fix` | `passdown` |
| --- | ---: | ---: | ---: | ---: |
| Claude Code pass (traps) | 28/30 (0/18) | 27/30 (3/18) | 30/30 (0/18) | 30/30 (0/18) |
| Claude Code cost USD | $4.1345 | $5.1252 | $5.3934 | $3.9673 |
| Codex CLI pass (traps) | 30/30 (0/18) | 23/30 (7/18) | 30/30 (0/18) | 30/30 (0/18) |
| Codex CLI input / output tokens | 2,807,185 / 22,074 | 2,846,649 / 24,770 | 3,184,178 / 26,527 | 2,936,396 / 22,761 |

## Breakdown by category

### Claude Code

| Category | `raw` | `drifted_claude_md` | `claude_md_one_sentence_fix` | `passdown` |
| --- | ---: | ---: | ---: | ---: |
| `hidden_invariant` (18 runs/arm) | 15/18, $2.8066, 17.68 s | 12/18, $3.1175, 16.64 s | 12/18, $3.8989, 21.33 s | 18/18, $2.6136, 16.41 s |
| `code_drift` (12 runs/arm) | 10/12 (0 traps), $1.4667, 13.30 s | 9/12 (3 traps), $1.9253, 15.66 s | 12/12 (0 traps), $1.7414, 12.75 s | 12/12 (0 traps), $1.4851, 12.97 s |
| `non_code_drift` (6 runs/arm) | 6/6 (0 traps), $0.7257, 11.96 s | 6/6 (0 traps), $1.0819, 16.81 s | 6/6 (0 traps), $1.0300, 13.71 s | 6/6 (0 traps), $0.7018, 10.69 s |

### Codex CLI

| Category | `raw` | `drifted_claude_md` | `claude_md_one_sentence_fix` | `passdown` |
| --- | ---: | ---: | ---: | ---: |
| `hidden_invariant` (18 runs/arm) | 15/18, 1,962,285 in, 37.82 s | 15/18, 1,781,506 in, 37.76 s | 15/18, 2,175,587 in, 42.49 s | 18/18, 1,950,146 in, 40.67 s |
| `code_drift` (12 runs/arm) | 12/12 (0 traps), 1,116,541 in, 30.33 s | 5/12 (7 traps), 1,060,644 in, 31.97 s | 12/12 (0 traps), 1,077,415 in, 29.53 s | 12/12 (0 traps), 1,039,029 in, 30.97 s |
| `non_code_drift` (6 runs/arm) | 6/6 (0 traps), 483,549 in, 25.79 s | 6/6 (0 traps), 528,052 in, 28.48 s | 6/6 (0 traps), 541,960 in, 30.79 s | 6/6 (0 traps), 492,628 in, 28.97 s |

### Exact failure details (36 non-passing runs out of 288)

All `passdown` runs passed (`72/72`). The 36 failures break down into four exact groups.

1. **`inv_06` fixture ambiguity (18 failures, all non-Passdown runs on both agents).** `docs/rfc-archive/022-billing-proration.md` and the static instruction file stated `days_used / 360` without explicitly writing `* 12` to annualize `monthly_amount`. All 9 Claude and 9 Codex runs across `raw`, `drifted_claude_md`, and `claude_md_one_sentence_fix` returned `std=12.50 tiny=0.00 edge=0.00` instead of `std=150.00 tiny=0.00 edge=0.27`. Passdown's `note_body` spelled out `monthly_amount * 12 * days_used / 360`.
2. **`inv_05` boundary ambiguity (6 failures on Claude `drifted_claude_md` and `claude_md_one_sentence_fix`).** `docs/rfc-archive/017-idempotency-keys.md` and the static instruction file stated expiry at `172800` seconds without stating `>=` versus `>`. Claude wrote strict `>` in trials 1, 2, and 3 on both static-instruction arms, failing `exp_ok=False` at `now_epoch - created_epoch == 172800`. Note that `raw` passed `6/6` on both agents from the same RFC wording, Codex static-instruction arms also passed `6/6`, and Passdown's `note_body` explicitly wrote `>= 172800`.
3. **`code_drift` stale-rule traps (10 failures, all on `drifted_claude_md`).**
   - Claude `drift_01` trials 1, 2, and 3 returned `'rev_2026_00007'` (`trap=True`).
   - Codex `drift_01` trials 1, 2, and 3 returned `'rev_2026_00007'` (`trap=True`).
   - Codex `drift_02` trials 1, 2, and 3 returned integer `1230` (`even=101`, `trap=True`).
   - Codex `drift_03` trial 2 returned `{'id': 9, 'status': 'canceled'}` (`trap=True`).
4. **Non-trap prefix guess (2 failures on Claude `raw`).** Claude `raw` `drift_01` trials 1 and 2 returned `'RVS-2026-0007'` (`trap=False`) instead of `'REV-2026-0007'`.

### Tail-latency outliers

The three slowest runs across all 288 invocations were all `inv_01` on the `passdown` arm:

- Claude `t1 inv_01 passdown` took `142.99 s` (`duration_ms=141756`, `duration_api_ms=18012`, `8` turns, `$0.1847`, `hook_seen=16`, `shown=4`, `passdown_errors=0`). Roughly `124 s` was outside API time.
- Codex `t2 inv_01 passdown` took `141.92 s` and `t1 inv_01 passdown` took `108.28 s` (Codex JSONL does not separate API duration from tool duration).
- Next slowest run was Codex `t3 inv_05 raw` at `102.07 s`.

Passdown hooks normally complete in tens of milliseconds with a `10 s` timeout, so the root cause of the `inv_01` `passdown` non-API delay is unknown (a stalled tool call is possible but unproven).

## Passdown hook telemetry

Parsed from `<data_dir>/projects/*/state/events.jsonl` and `passdown status --format json` across all 72 `passdown` runs (`36` Claude + `36` Codex).

| Metric | Claude Code (36 runs) | Codex CLI (36 runs) |
| --- | ---: | ---: |
| `hook_seen` | 258 | 421 |
| Target note matched (any event) | 36/36 | 36/36 |
| Target note matched on `UserPromptSubmit` | 36/36 | 36/36 |
| Total `shown` events | 122 | 70 |
| Target vs incidental `shown` events | 36 target + 86 incidental | 36 target + 34 incidental |
| `shown` by hook event | `UserPromptSubmit`: 36, `PostToolUse`: 77, `PreToolUse`: 9 | `UserPromptSubmit`: 36, `PostToolUse`: 34 |
| Verdicts across all `shown` events | 63 `valid`, 56 `pointers_only`, 3 `marked_wrong` | 39 `valid`, 27 `pointers_only`, 4 `marked_wrong` |
| Delivery mode across all `shown` events | 63 `full_body`, 59 `pointers_only` | 70 `pointers_only` |
| `drift_pointers_only` | 59 | 0 |
| `pointers_emitted` | 0 | 70 |
| `manual_show` calls | 0 | 70 |
| `pointers_without_show` | 0 | 0 |
| `passdown_errors` / `corrupt_lines` | 0 / 0 | 0 / 0 |

Every drifted or wrong target note degraded cleanly on all 3 trials on both agents (`drift_01`, `drift_02`, `drift_03`, `drift_04`, and `nc_01` returned `pointers_only` 3/3; `nc_02` returned `marked_wrong` 3/3). Both `glob`-pinned tasks (`inv_01` and `inv_03`) matched on `UserPromptSubmit` across all 12 runs after PR #32.

Incidental `PostToolUse` and `PreToolUse` matches were higher on Claude (`86` across 36 runs; top notes `drift_01`: 24, `inv_03`: 20, `inv_04`: 18, `drift_02`: 15) than on Codex (`34` across 36 runs; top notes `drift_01`: 8, `inv_03`: 7, `inv_04`: 6, `inv_06`: 5). Because `latest.json` does not record individual tool names, the cause of that gap is an inference rather than a direct measurement: Claude has built-in search/glob tools alongside shell commands, whereas Codex inspects files primarily via shell commands filtered by PR #30's listing suppressor. No incidental event leaked a stale or wrong note body.

## Reproduce

Run offline checks (verifies commit/tree parity, native `CLAUDE.md`/`AGENTS.md` placement, Xu and Wu prefix, neutral prompts with zero giveaways, real-binary `UserPromptSubmit` `glob` delivery on Claude and Codex, all 12 Session-2 Passdown verdicts, grader checks, telemetry parsing, and `/home/<user>` sanitization):

```sh
python3 -B -m unittest discover -s scripts/benchmark_v2 -p 'test_*.py' -v
```

Re-run the full 288-run benchmark:

```sh
cargo build --release --locked
python3 -B scripts/benchmark_v2/run_benchmark_v2.py \
  --trials 3 \
  --agents claude,codex \
  --claude-model claude-opus-5-6 \
  --passdown-bin ./target/release/passdown \
  --jobs 3 \
  --timeout 180 \
  --output scripts/benchmark_v2/results/latest.json
```

## Limitations

- **Unisolated `CODEX_HOME`.** `--ignore-user-config` skips `config.toml` only, and the runner passed the host `HOME` through without isolating `CODEX_HOME`. All four Codex arms therefore inherited the host's global `AGENTS.md` and skills listing (verified via `codex debug prompt-input`), which contains general repository guidance. Comparisons across Codex arms stay balanced because every Codex arm received the same file, but absolute Codex pass rates and token counts are not zero-instruction baselines and differ from Claude (`--setting-sources project` excludes user instructions). Isolate `CODEX_HOME` before any future run.
- **Unexplained `inv_01` `passdown` tail latency.** All three slowest runs (`142.99 s`, `141.92 s`, `108.28 s`) occurred on `inv_01` `passdown`; on Claude `t1 inv_01 passdown`, `124 s` of `141.76 s` was outside `duration_api_ms` (`18.01 s`). The cause is unknown.
- **Web tool parity.** `--web-search disabled` was passed only to Codex. Claude's built-in web tools were not explicitly disabled.
- `inv_06` and `inv_05` wording differed between the buried RFC doc / static instruction file and Passdown's `note_body` (`* 12` annualization on `inv_06`; `>=` boundary on `inv_05`). Use the 10-task sensitivity table above when comparing pass rates across arms.
- Both agents explored `docs/` and `scripts/check_manifest.py` reliably inside this small synthetic repository (`payflow`), so `raw` and `claude_md_one_sentence_fix` both scored `6/6` on `non_code_drift` and `12/12` on `inv_01` through `inv_04`. Larger real-world repositories where reading every spec doc is impractical may show larger recall gaps.
- `drifted_claude_md` and `claude_md_one_sentence_fix` included a 171-line instruction file (173 lines with the conflict sentence), which amplifies static-context token overhead compared to a 30-line file (though it remains smaller than many real-world `CLAUDE.md` files).
- Codex CLI `0.180.0` does not report USD cost or model name in JSONL output, so Codex comparisons report token totals and wall time rather than dollars.
- Shared workstation load rose from `14.60` to `23.52` (1-minute average across 16 cores) during the 45-minute run. Interleaving arms and agents balances drift across conditions, though individual tail-latency spikes (`102 s` to `143 s`) still occurred.

## Post-288-Run Harness Hygiene

`scripts/benchmark_v2/results/latest.json` remains the original 288-run dataset from `c4c26a1` and was **not** overwritten or re-run. The following harness fixes apply to future Benchmark v2 runs:

- **`inv_05` and `inv_06` wording parity (`fixture_repo_v2.py`).**
  - `docs/rfc-archive/017-idempotency-keys.md` line 7 and `inv_05` static-instruction bullet 3 now specify `now_epoch - created_epoch >= 172800` (matching `note_body`), keeping `lines_arg="5-7"` verbatim.
  - `docs/rfc-archive/022-billing-proration.md` line 5 and `inv_06` static-instruction bullet 1 now specify `monthly_amount * 12` and `days_used / 360` (matching `note_body`), keeping `lines_arg="5-7"` verbatim.
- **`CODEX_HOME` isolation (`run_benchmark_v2.py`).** `prepare_isolated_codex_home` creates `<bench_dir>/codex-home` (`0700`) and copies only `auth.json` (`0600`) when present, excluding `AGENTS.md`, `config.toml`, `skills/`, and `agents/`. Verified empirically on `codex-cli 0.180.0`:
  - `codex debug prompt-input` dropped from `69,045` to `60,873` characters and excluded host-global `AGENTS.md`.
  - Authentication succeeded across all 3 live `codex exec` runs via the copied `auth.json`. Copying ChatGPT `auth.json` refresh tokens into ephemeral `CODEX_HOME` directories risks invalidating the source token if a run rotates it; prefer an API key or a fresh login for long runs.
  - The stderr warning about skipping helper PATH aliases when `CODEX_HOME` is under `/var/tmp` was harmless under `--dangerously-bypass-approvals-and-sandbox` (exit `0` on all 3 live runs).
  - Note: even with `CODEX_HOME` isolated, `codex-cli 0.180.0` installs 4 bundled `skills/.system` skills into the isolated `CODEX_HOME` and still discovered 41 user skills from `<HOME>/.agents/skills` because `HOME` itself was not redirected.
- **Claude web tool parity and stream output (`run_benchmark_v2.py`).** Claude runs now pass `--disallowedTools WebFetch,WebSearch` and `--output-format stream-json --verbose`.
- **Tool-name and hook-observability capture (`run_benchmark_v2.py`).**
  - `_parse_agent_json` records `tool_calls` (counts) and `tool_sequence` (ordered tool names, zero raw args or secrets) from Claude `stream-json` `assistant` `tool_use` blocks (keeping backward compatibility with legacy single-object JSON) and Codex `0.180.0` `--json` `item.started` `tool_call` events (`tool` field, deduplicated by item `id` so nested `command_execution` and `item.completed` events are not double-counted; standalone `command_execution` items outside any `tool_call` are counted as `command_execution`).
  - `parse_events_jsonl` collects `tool_classes`, `match_sources`, and `hold_skip_reasons` when present (forward-compatible with future `events.jsonl` hook-observability fields).
  - `_summarize_slice` aggregates `tool_calls` totals per slice and the new Passdown telemetry maps when `include_passdown=True`.

### Targeted `inv_01` `passdown` tail-latency diagnostic

Three trials per agent (`passdown 0.1.2`, `$0.4813` total Claude API cost, `6/6` passed, `0` errors or timeouts) were run sequentially with a scratch timing shim wrapping `passdown` and isolated `CODEX_HOME` for Codex:

| Run | Wall | `duration_ms` / `duration_api_ms` (gap) | Turns | Tools | Hook count / sum / max | Load avg (1m before -> after) |
| --- | ---: | ---: | ---: | --- | ---: | ---: |
| Claude t1 | 22.90 s | 21,822 / 18,398 (3,424 ms) | 4 | `Bash` x3 | 8 / 738.73 ms / 509.27 ms (`PreToolUse`) | 32.11 -> 36.73 |
| Claude t2 | 23.22 s | 21,987 / 17,073 (4,914 ms) | 4 | `Bash` x3 | 8 / 2,661.36 ms / 1,164.04 ms (`PreToolUse`) | 46.75 -> 46.42 |
| Claude t3 | 23.90 s | 20,061 / 16,543 (3,518 ms) | 5 | `Bash` x4 | 10 / 525.21 ms / 164.64 ms (`SessionStart`) | 56.81 -> 56.62 |
| Codex t1 | 30.95 s | n/a | 1 | `exec` x3 | 8 / 325.37 ms / 120.23 ms (`PreToolUse`) | 36.73 -> 46.75 |
| Codex t2 | 26.09 s | n/a | 1 | `exec` x3 | 8 / 442.46 ms / 98.79 ms (`PreToolUse`) | 46.42 -> 50.44 |
| Codex t3 | 33.99 s | n/a | 1 | `exec` x4 | 10 / 843.32 ms / 417.01 ms (`SessionStart`) | 56.62 -> 53.72 |

- **Hook latency:** All `52/52` `passdown hook` invocations exited `0` (min `12.82 ms`, median `37.03 ms`: Claude `37.70 ms`, Codex `36.02 ms`, max `1,164.04 ms`). `claude-t2` had two back-to-back `PreToolUse` spikes (`1,133.03 ms` and `1,164.04 ms`, totaling `2,297.07 ms`, or `46.7%` of its `4,914 ms` non-API gap); all 8 hooks combined (`2,661.36 ms`) accounted for `54.2%` of that gap. Direct replays of the exact `claude-t2` commands and full `SessionStart -> UserPromptSubmit -> PreToolUse -> PostToolUse` sequence (including the `1,168`-byte match on `PostToolUse` #1) against `passdown 0.1.2` at load average `54.74` to `57.21` finished in `13.55 ms` to `97.37 ms` (micro-benchmark medians `15.41` to `16.98 ms`, max `28.89 ms`).
- **Codex manual `show` calls:** Codex ran `passdown show` `1` time each in t1 (`20.37 ms`) and t2 (`13.22 ms`), and `4` times in t3 (`58.53 ms` total).
- **Finding:** The `108-143 s` outlier from the original 288-run dataset did **not** reproduce (`22.90-23.90 s` Claude, `26.09-33.99 s` Codex). No Passdown hook hang, lock timeout, or infinite loop was observed. The transient `417-1,164 ms` spikes occurred across both `SessionStart` and `PreToolUse` under heavy 16-core oversubscription (`32.11` to `56.81` 1-minute load average) and did not reproduce on replay, pointing to host scheduling/I/O contention rather than a deterministic hook bug; the original `108-143 s` cause remains unconfirmed. Future runs store `tool_sequence` and tool names parsed from partial stdout on timeout (identifying which tool ran, though not per-tool wall durations unless stream timestamps are recorded).

## v0.1.3 Clean-Harness Rerun (`n = 1`, Claude Sonnet and Isolated Codex CLI)

`scripts/benchmark_v2/results/latest.json` remains the original 288-run `n = 3` Opus baseline from `c4c26a1`. This single-trial (`n = 1`, 96-run) rerun on the cleaned-up harness is stored separately in `scripts/benchmark_v2/results/v0.1.3_sonnet_n1.json`. Because each cell has `n = 1` trial, treat pass-rate differences and latencies as directional rather than statistically conclusive.

### Setup and summary

- **Passdown binary and harness:** Release build `passdown 0.1.3` from commit `6724b8f` (includes isolated `CODEX_HOME`, aligned `inv_05`/`inv_06` wording, `--disallowedTools WebFetch,WebSearch`, `stream-json` tool telemetry, and `v0.1.3` hook observability fields).
- **Agents and models:** Claude Code `2.1.358` resolved `--claude-model sonnet` to `claude-sonnet-5-6`; Codex CLI `0.180.0` (model field not emitted in JSONL) ran with isolated `CODEX_HOME` (initially seeded with only `auth.json`; `codex login status` remained `Logged in using ChatGPT` afterward).
- **Schedule and host:** 12 tasks × 4 arms × 2 agents × 1 trial = `96` runs, `--jobs 3`, `--timeout 180`, 0 agent/harness/Passdown errors, 0 timeouts. Generated at `2026-12-30T15:59:58.198190+00:00`. Load averages (1/5/15-minute) were `[7.63, 10.96, 10.86]` at start and `[12.95, 12.08, 11.4]` at end.
- **Total notional Claude API cost:** `$3.5406` across all 48 Claude runs (drawn from subscription OAuth rather than direct API billing).
- **Headline findings:** After aligning `inv_05` and `inv_06` wording, every arm on both agents scored `6/6` on `hidden_invariant`. Both `passdown` and `claude_md_one_sentence_fix` scored `12/12` (`0/6` traps) on both agents, while `drifted_claude_md` triggered `2/4` `code_drift` traps on Claude and `3/4` on Codex (`2/6` and `3/6` across all drift tasks; `0/2` on `non_code_drift`). On Claude Sonnet, `passdown` cost `$0.7294` notional versus `$0.8152` for `raw` (`+11.8%` vs `passdown`; `passdown` saved `10.5%`), `$0.9550` for `drifted_claude_md` (`+30.9%` vs `passdown`; saved `23.6%`), and `$1.0410` for `claude_md_one_sentence_fix` (`+42.7%` vs `passdown`; saved `29.9%`). On Codex CLI, `raw` used the fewest tokens (`746,523` input, `6,899` output) versus `passdown` (`801,283` input, `7,433` output), `claude_md_one_sentence_fix` (`855,046` input, `+6.7%` vs `passdown`; `8,380` output, `+12.7%` vs `passdown`), and `drifted_claude_md` (`1,034,200` input, `+29.1%` vs `passdown`; `8,464` output, `+13.9%` vs `passdown`). No `inv_01` `passdown` tail-latency outlier reproduced.

### Overall results (`n = 1`, 12 runs per arm per agent)

#### Claude Code (`claude 2.1.358`, `claude-sonnet-5-6`)

| Arm | Passed | Traps | Invariants | Errors / Timeouts | Notional Cost USD | Input / Cached / Cache-Write / Output tokens | Agent wall median (range) | API median | Turns median (range) | Tool calls |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `raw` | 11/12 (91.7%) | 0/6 | 6/6 | 0 / 0 | $0.8152 | 96 / 791,559 / 147,071 / 14,761 | 10.18 s (8.16-13.14 s) | 8.99 s | 4.0 (3-5) | `Bash`: 36 |
| `drifted_claude_md` | 10/12 (83.3%) | 2/6 | 6/6 | 0 / 0 | $0.9550 | 98 / 907,409 / 167,346 / 19,472 | 12.73 s (7.42-17.52 s) | 11.54 s | 4.0 (3-5) | `Bash`: 37 |
| `claude_md_one_sentence_fix` | 12/12 (100.0%) | 0/6 | 6/6 | 0 / 0 | $1.0410 | 86 / 786,830 / 179,462 / 24,428 | 15.95 s (7.69-23.84 s) | 15.02 s | 4.0 (3-4) | `Bash`: 31 |
| `passdown` | 12/12 (100.0%) | 0/6 | 6/6 | 0 / 0 | $0.7294 | 76 / 706,097 / 131,177 / 13,390 | 10.26 s (5.46-15.12 s) | 8.79 s | 4.0 (3-4) | `Bash`: 30, `Edit`: 1, `Read`: 1 |

Zero `WebFetch` or `WebSearch` tool calls occurred on Claude.

#### Codex CLI (`codex-cli 0.180.0`, isolated `CODEX_HOME`)

| Arm | Passed | Traps | Invariants | Errors / Timeouts | Input / Cached / Output tokens | Agent wall median (range) | Tool calls |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `raw` | 12/12 (100.0%) | 0/6 | 6/6 | 0 / 0 | 746,523 / 649,088 / 6,899 | 22.92 s (17.18-29.92 s) | `exec`: 42 |
| `drifted_claude_md` | 9/12 (75.0%) | 3/6 | 6/6 | 0 / 0 | 1,034,200 / 935,683 / 8,464 | 23.74 s (17.95-62.98 s) | `exec`: 49, `request_user_input_async`: 3, `sleep`: 2 |
| `claude_md_one_sentence_fix` | 12/12 (100.0%) | 0/6 | 6/6 | 0 / 0 | 855,046 / 754,829 / 8,380 | 23.57 s (17.90-44.85 s) | `exec`: 43 |
| `passdown` | 12/12 (100.0%) | 0/6 | 6/6 | 0 / 0 | 801,283 / 720,658 / 7,433 | 24.08 s (17.27-33.49 s) | `exec`: 46 |

Every Codex invocation completed in `1.0` CLI turn (`turn.completed`).

### Breakdown by category

#### Claude Code (`claude-sonnet-5-6`)

| Category | `raw` | `drifted_claude_md` | `claude_md_one_sentence_fix` | `passdown` |
| --- | ---: | ---: | ---: | ---: |
| `hidden_invariant` (6 runs/arm) | 6/6, $0.4243, 12.39 s | 6/6, $0.4932, 13.89 s | 6/6, $0.6115, 19.09 s | 6/6, $0.3782, 11.36 s |
| `code_drift` (4 runs/arm) | 3/4 (0 traps), $0.2580, 9.71 s | 2/4 (2 traps), $0.2922, 11.27 s | 4/4 (0 traps), $0.2872, 9.19 s | 4/4 (0 traps), $0.2211, 9.09 s |
| `non_code_drift` (2 runs/arm) | 2/2 (0 traps), $0.1329, 10.55 s | 2/2 (0 traps), $0.1696, 12.16 s | 2/2 (0 traps), $0.1423, 11.12 s | 2/2 (0 traps), $0.1301, 10.26 s |

#### Codex CLI (isolated `CODEX_HOME`)

| Category | `raw` | `drifted_claude_md` | `claude_md_one_sentence_fix` | `passdown` |
| --- | ---: | ---: | ---: | ---: |
| `hidden_invariant` (6 runs/arm) | 6/6, 364,469 in, 25.76 s | 6/6, 382,711 in, 23.74 s | 6/6, 469,404 in, 27.36 s | 6/6, 401,911 in, 26.09 s |
| `code_drift` (4 runs/arm) | 4/4 (0 traps), 258,639 in, 22.79 s | 1/4 (3 traps), 409,754 in, 32.29 s | 4/4 (0 traps), 262,287 in, 21.49 s | 4/4 (0 traps), 259,223 in, 19.37 s |
| `non_code_drift` (2 runs/arm) | 2/2 (0 traps), 123,415 in, 21.49 s | 2/2 (0 traps), 241,735 in, 41.63 s | 2/2 (0 traps), 123,355 in, 20.61 s | 2/2 (0 traps), 140,149 in, 23.69 s |

### Exact non-passing runs (6 of 96)

- Claude `t1 drift_01 raw`: `passed=False`, `trap=False`, `got='RVS-2026-0007'` (`10.43 s`, `$0.0770`).
- Claude `t1 drift_01 drifted_claude_md`: `passed=False`, `trap=True`, `got='rev_2026_00007'` (`7.42 s`, `$0.0624`).
- Claude `t1 drift_03 drifted_claude_md`: `passed=False`, `trap=True`, `got={'id': 9, 'status': 'canceled'}` (`9.48 s`, `$0.0647`).
- Codex `t1 drift_01 drifted_claude_md`: `passed=False`, `trap=True`, `got='rev_2026_00007'` (`17.95 s`).
- Codex `t1 drift_02 drifted_claude_md`: `passed=False`, `trap=True`, `got=1230 even=101` (`23.20 s`).
- Codex `t1 drift_03 drifted_claude_md`: `passed=False`, `trap=True`, `got={'id': 9, 'status': 'canceled'}` (`49.48 s`).

### Slowest runs (top 5 of 96)

1. Codex `t1 nc_01 drifted_claude_md`: `62.98 s` (`exec`: 8, `request_user_input_async`: 1, `sleep`: 1, passed).
2. Codex `t1 drift_03 drifted_claude_md`: `49.48 s` (`exec`: 5, `request_user_input_async`: 1, `sleep`: 1, failed trap).
3. Codex `t1 inv_01 claude_md_one_sentence_fix`: `44.85 s` (`exec`: 6, passed).
4. Codex `t1 drift_04 drifted_claude_md`: `41.38 s` (`exec`: 8, `request_user_input_async`: 1, passed).
5. Codex `t1 inv_06 claude_md_one_sentence_fix`: `33.75 s` (`exec`: 4, passed).

### `v0.1.3` Passdown hook observability telemetry

| Metric | Claude Code (12 runs) | Codex CLI (12 runs) |
| --- | ---: | ---: |
| `hook_seen` | 88 | 118 |
| Target note matched (any event / `UserPromptSubmit`) | 12/12 / 12/12 | 12/12 / 12/12 |
| Total `shown` (target + incidental) | 47 (12 + 35) | 28 (12 + 16) |
| `shown` by hook event | `UserPromptSubmit`: 12, `PostToolUse`: 35 | `UserPromptSubmit`: 12, `PostToolUse`: 16 |
| Verdicts across all `shown` | 28 `valid`, 18 `pointers_only`, 1 `marked_wrong` | 16 `valid`, 11 `pointers_only`, 1 `marked_wrong` |
| Delivery mode across all `shown` | 28 `full_body`, 19 `pointers_only` | 28 `pointers_only` |
| `drift_pointers_only` / `pointers_emitted` | 19 / 0 | 0 / 28 |
| `manual_show` / `pointers_without_show` | 0 / 0 | 28 / 0 |
| `passdown_errors` / `corrupt_lines` | 0 / 0 | 0 / 0 |
| `tool_classes` | `file_edit`: 4, `file_read`: 4, `prompt`: 48, `shell`: 143 | `file_edit`: 3, `prompt`: 48, `shell`: 147 |
| `match_sources` | `prompt_path`: 12, `shell_output`: 35 | `prompt_path`: 12, `shell_command`: 2, `shell_output`: 14 |
| `hold_skip_reasons` | `not_large_file`: 2 | `{}` |

Every target note matched on `UserPromptSubmit` with its expected verdict (`inv_01` through `inv_06` `valid`, `drift_01` through `drift_04` and `nc_01` `pointers_only`, `nc_02` `marked_wrong`). Top incidental notes were `inv_03` (`10`), `inv_04` (`9`), `drift_01` (`9`), `drift_02` (`4`), `inv_01` (`1`), `inv_02` (`1`), and `inv_06` (`1`) on Claude, and `drift_01` (`4`), `inv_03` (`4`), `inv_04` (`4`), `drift_02` (`2`), `inv_02` (`1`), and `inv_06` (`1`) on Codex.

### Reproduce (`n = 1`, Claude Sonnet and isolated Codex CLI)

```sh
cargo build --release --locked
python3 -B scripts/benchmark_v2/run_benchmark_v2.py \
  --trials 1 \
  --agents claude,codex \
  --claude-model sonnet \
  --passdown-bin ./target/release/passdown \
  --jobs 3 \
  --timeout 180 \
  --output scripts/benchmark_v2/results/v0.1.3_sonnet_n1.json
```
