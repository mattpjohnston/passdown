# Coexistence and non-goals

Run Passdown alongside `AGENTS.md`, `CLAUDE.md`, Claude Code Auto Memory, and Codex Memories without duplicating facts. Give every fact exactly one owner.

## Single-owner layers

| Layer | Keep here | Keep out |
| --- | --- | --- |
| `AGENTS.md` | Universal build, test, and check commands. Non-standard team rules with no file quote to drift. The code-precedence rule below. Optional bounded `passdown agents-index` block. | Codebase overviews, file-level invariants, failed debugging attempts, personal style preferences. |
| `CLAUDE.md` and `.claude/rules/` | One-line `@AGENTS.md` import plus Claude-only tool notes. `.claude/rules/` with `paths:` only for style rules without verifiable source quotes. Gitignored `CLAUDE.local.md` for personal flags. | Copies of `AGENTS.md`, code-level facts that drift, team invariants already tracked in Passdown. |
| Native agent memory (`MEMORY.md`, Codex Memories) | Personal working style, reply formatting, editor habits, and non-repo preferences that cannot be checked against code. | File-path gotchas, `command:` recipes, branch handoffs, API quirks, team conventions, secrets. |
| Repo-external synced project charters (`brief.md`, `progress.md`, `prompt.md`) | Multi-session, cross-host pause/resume plans, next-step checklists, and harness-agnostic resume prompts kept outside git checkouts so users can bounce between CLI agents, Amp, and Grok Build cleanly. | Code-pinned invariants, file/symbol gotchas, verified `command:` recipes (store those in Passdown so drift is caught offline). |
| Passdown (private store and `.passdown/notes/`) | `why` rationales, `dont` dead ends, `how` verified commands (`--exit-code`), `map` large-file notes (`--not-read`), and branch-pinned code `handoff` notes. Team-shared notes promoted via `share --confirm <digest>`. | Personal reply preferences, multi-project task charters, raw chat transcripts, unverified guesses without a source. |

## Two-step boundary rule

Check every new fact before saving it.

1. Ask whether a local file hash, verbatim quote, Markdown section digest, git tree hash recorded with a command's exit code, or expiry date can detect when the fact changes (except universal build, test, and check commands, which stay in `AGENTS.md`). If yes, store it in Passdown only and delete any copy in `MEMORY.md`, `CLAUDE.md`, or `AGENTS.md`.
2. If no local check applies, ask whether the rule binds every contributor and agent. If yes, add one concise line to `AGENTS.md`. If no, keep it in native agent memory or gitignored `CLAUDE.local.md`.

## Keeping static instruction files lean

Keep `AGENTS.md` short (roughly 50 to 80 lines outside the delimited `passdown agents-index` block) to avoid static-context token overhead. In [Benchmark v2](BENCHMARK_V2.md), Passdown saved `26.4%` to `28.0%` of Claude Code API cost versus a 173-line static instruction file carrying the conflict sentence below.

Include the Xu and Wu (`arXiv:2610.30571`) conflict rule in `AGENTS.md` so any static prose that slips out of date yields to live code.

> When a repository's documentation and its existing code disagree, follow the conventions used in the existing code, and in your final reply point out each inconsistency you found between the documentation and the code.

Review `MEMORY.md` periodically or whenever it nears 150 lines. Move any file-path gotcha, area-specific test command, or debugging dead end into `passdown keep`, then remove the old line from `MEMORY.md`. On cross-agent repositories where unverified auto-notes are unwanted, set `"autoMemoryEnabled": false` in `.claude/settings.json`.

## Explicit non-goals

Passdown rejects these additions to preserve its small, offline, auditable design.

1. No embedding databases, graph databases, or background daemons.
2. No LLM calls, API keys, cloud accounts, or network access in `src/` (enforced by `scripts/check_no_network.sh`). Opt-in proposal drafting lives strictly outside `src/` in `integrations/dreamer/passdown_dream.py`, uses your own `claude`/`codex` CLI, stages untrusted drafts only via `passdown draft add --json -`, and never bypasses `passdown inbox` / `draft approve`.
3. No unverified auto-memory prose dumps.
4. No issue tracker, task graph, or sprint state (use dedicated task tools instead).
5. No always-loaded codebase overviews or full `AGENTS.md` replacement (`agents-index` stays capped at 10 team-shared `how` notes).
6. No silent writes into git-tracked files. Writes need `share --confirm <digest>`, `handover --confirm <digest>`, or an explicit `agents-index --write`.
7. No multi-tenant API server, web dashboard daemon, or hosted sync service in this repository. Any optional hosted team control plane (Path 3) lives in a separate service repository (`passdown-cloud`), keeps Git-committed `.passdown/notes/*.md` canonical with zero lock-in, and never adds network, account, or daemon dependencies to `src/` or the core CLI binary (while opt-in external helpers in `integrations/` and `integrations/sync/passdown_sync.py` stay strictly outside `src/`).

See [VISION.md](VISION.md), [ARCHITECTURE.md](ARCHITECTURE.md), and [ROADMAP.md](ROADMAP.md) for product strategy, system boundaries, and milestone gates.
