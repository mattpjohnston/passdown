# Passdown

Passdown passes what one coding agent learns to the next. It is a standalone Rust CLI with no server, account, or extra model key.

## Install

Homebrew (macOS and Linux, arm64 and x86-64):

```sh
brew install mattpjohnston/tap/passdown
```

Release binary installer (Linux and macOS, verifies SHA-256 over HTTPS):

```sh
curl -fsSL https://raw.githubusercontent.com/mattpjohnston/passdown/v0.3.0/packaging/install.sh | sh
```

Windows (PowerShell; `v0.3.0` binaries are unsigned; Authenticode signing is tracked in Issue #13):

```powershell
irm https://raw.githubusercontent.com/mattpjohnston/passdown/v0.3.0/packaging/install.ps1 | iex
```

From a trusted source checkout (Rust >= 1.89; add `--features extra-langs` for `.py`, `.js`, `.ts`, `.jsx`, `.tsx`, `.mjs`, and `.cjs` `--symbol` support, which compiles bundled `tree-sitter` C grammars via a local C toolchain):

```sh
cargo install --path . --locked
```

Verify the installed binary without touching any repository or agent configuration:

```sh
passdown self-test --format plain
```

The release installers write to `~/.local/bin` (Linux/macOS) and `%LOCALAPPDATA%\Programs\passdown\bin` (Windows) without modifying `PATH`. Add that directory to `PATH` or run the full-path command printed by the installer.

## Status

Local storage, secret scanning, search, offline Tier-2B blind-prompt recall, lexer-aware `--symbol` anchoring (`.rs` and `.go` by default; optional `--features extra-langs` adds `tree-sitter`-backed `.py`, `.js`, `.ts`, `.jsx`, `.tsx`, `.mjs`, and `.cjs`), private draft staging (`draft`), offline inbox triage (`inbox`), truth checking, hook wiring, layered team sharing, `pr-check`, offline syntax-aware guards, the stdio MCP server, and the static HTML hub are implemented in the strictly offline core (`src/`). An optional opt-in outer plane (`integrations/dreamer/` and `integrations/github-actions/passdown-dream-pr.yml`) uses your own `claude` or `codex` CLI outside `src/` to propose drafts without ever writing directly to `notes/`.

- Claude Code and Antigravity hook handlers are wired and covered by end-to-end tests.
- On `UserPromptSubmit` (and Antigravity's eligible `PreInvocation` event), when Tier-1 exact triggers match nothing, Passdown runs an offline Tier-2B BM25+ blind-prompt fallback (camelCase/snake_case splitting, lightweight suffix stemming, and character 4-gram matching; handoff notes are excluded so branch pins stay isolated; silent when Tier-1 already matched).
- Codex hook handlers emit fixed-sentence pointers to `passdown show <id>` without raw note bodies on `SessionStart` (handoff), `UserPromptSubmit`, `PreToolUse` (hold-once deny on a large file with a map note for an explicit `Read` tool or a conservative single-file `cat`/`nl`/`bat`/`batcat`/`more`/`less` shell read; `codex-cli 0.180.0` was not observed to expose a `Read` tool), and `PostToolUse` across `Bash`, `apply_patch`, `webrun`, and MCP tools (live probes on `codex-cli 0.180.0` in `scripts/hook-probes/results/latest.json` confirmed `PreToolUse` `additionalContext` with `permissionDecision: "allow"` is ignored and untrusted project hooks are skipped without `--dangerously-bypass-hook-trust`).

## Commands

- `passdown init [--repo <dir>] [--data-dir <dir>]` opts a git repository into Passdown without writing files inside the checkout.
- `passdown keep --label <why|dont|how|map|handoff> --source <kind>:<loc> (--body <text> | --body-file <path>) [--pin <kind>=<value>]... [--quote <text>... | --lines <line>|<start>-<end>] [--section <heading> | --symbol <name>] [--source-version <loc>=<ver>] [--exit-code <int> [--git-tree-hash <sha256>]] [--not-read <entry>]... [--replace-wrong] [--allow-personal] [options]` scans raw inputs and lines read via `--lines` for secrets and personal details before validating quotes against local sources, infers `--pin` from `--source` when omitted (`file` for `code:`/`script:`, `command` for `command:`, `document` for `external:`), accepts `glob` pins for bounded repo-relative path patterns, records optional source versions by longest prefix match (so values such as padded ETags with `=` parse cleanly), anchors `.rs` and `.go` symbols with `--symbol` by default (or `.py`, `.js`, `.ts`, `.jsx`, `.tsx`, `.mjs`, and `.cjs` when compiled with the opt-in `--features extra-langs` Cargo feature, which uses bundled `tree-sitter` C grammars; anonymous `module.exports = class { ... }` is unsupported for method anchoring — use a named class, `exports.Name = class`, or `const Name = class`; `--section` applies to `.md`/`.markdown` only; unsupported extensions fail closed with `UnsupportedLanguage` and stay on `--quote`/`--lines`; Rust outer doc-comments `///`/`/** */` attach to the following declaration while inner doc-comments `//!`/`/*! */` are preserved when inside a symbol body; leading Go `//go:` directives attach across blank lines/comments to the following declaration (and untargeted group directives attach to members of grouped `var`/`const`/`type` blocks), except file/tool directives (`//go:build`, `//go:debug`, `//go:generate`, and file-level cgo linker directives `//go:cgo_export_*`, `//go:cgo_import_*`, `//go:cgo_dynamic_linker`, `//go:cgo_ldflag`) which are ignored, and name-targeted `//go:linkname` / `//go:linknamestd` directives which attach file-wide to the named symbol; all `//go:` directives inside symbol bodies remain preserved; commas are never stripped; distant/file-level/tool context such as `impl` headers, `#[cfg]` on `impl`, and cgo `//export` sit outside individual symbol bodies), pins `command:` sources on `how`/`handoff` notes to an offline SHA-256 git tree hash when `--exit-code` is passed (auto-degrading on tracked edits, deletions, staged additions, conflicted file edits, or submodule commits; checked-out submodules using unsupported ref formats such as reftable or external worktree gitdirs fail closed to pointers-only; untracked files, uncommitted submodule edits, and unstaged `chmod` changes are not detected), lets `map` notes record sibling files or sections intentionally not read via `--not-read`, rejects duplicate pins/sources and `handoff` notes without a `branch` pin, protects notes marked wrong unless `--replace-wrong` is passed, and saves a note atomically. Release compatibility: `v0.2.0` reads legacy `v0.1.x` notes unchanged, while shared notes containing `[sources.symbol]` require `v0.2.0+` because `v0.1.3` uses `#[serde(deny_unknown_fields)]`.
- `passdown show <note-path-or-id> [options]` runs offline truth checks on a note file or project note ID and prints it in `framed`, `plain`, or `json` format.
- `passdown list [--status active|wrong|withdrawn|all] [--label why|dont|how|map|handoff] [--verdict valid|unchecked_how|file_changed_since|pointers_only|stale|all] [--sharing private|team|restricted|all] [--repo <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>] [--format plain|json]` lists layered notes sorted by ID with truth-check verdicts (excluding withdrawn tombstones by default, surfacing active team-shared copies under `--sharing team` unless superseded by `wrong`/`withdrawn`, classifying unexpired `unchecked_how` and offline-only external notes as `unchecked` rather than `stale`, redacting sensitive metadata/corrupt filenames, and printing hidden count/corrupt warnings).
- `passdown search <query> [--limit <N>] [--format framed|plain|json] [--blind-review]` searches non-withdrawn notes and truth-checks each result.
- `passdown scan [--json | --format json|plain] [--kind text|note|draft] [--allow-personal] [--field <name>] (--file <path> | --stdin | [--] <path|->)` runs offline secret and personal-detail scanning on raw text (`1 MiB`), note files (`1 MiB`, scanning decoded fields plus unparsed banner/TOML comments separately without lossy dedup), or strict draft JSON (`256 KiB`, strict JSON deserialization and sensitive-content scanning only — not full draft lifecycle/status validation — rejecting `--allow-personal`), refusing symlink files/ancestors and non-regular files (with `O_NOFOLLOW | O_NONBLOCK` on Linux and macOS plus Unix `dev`/`ino` checks), emitting value-free error categories for malformed notes/drafts, and returning redacted output (exit `0` when clean or allowed, `1` strictly when blocked, `2` on input/usage/parse/output error including `BrokenPipe`).
- `passdown audit-md [--repo <dir>] [--format plain|json] [--] <path>` audits a repo-relative Markdown file strictly offline and read-only (works without `passdown init`), reporting instruction-file classification, line/byte/token counts (excluding matched `passdown:how-index` blocks from `effective_lines` and bloat byte checks), bloat warnings (`> 200` effective lines or `> 12288` effective bytes), code-precedence rule presence, high-confidence missing/escaping `stale_paths` separately from lower-confidence `bare_or_runtime_refs`, and redacted imperative `constraint_candidates`, while refusing symlinks, symlink ancestors, non-regular files, files over `1 MiB`, and non-UTF-8 content.
- `passdown wrong <id> [--reason <text>] [--allow-personal]` marks a single note as wrong so its answer stays hidden while sibling notes stay valid; `--reason` is scanned for secrets and personal details.
- `passdown withdraw <id> [--reason <text>] [--allow-personal]` clears a note body and writes a permanent tombstone that `passdown keep` cannot revive; `--reason` is scanned for secrets and personal details.
- `passdown review [--repo <dir>] [--data-dir <dir>] [--dismiss <id>] [--today <YYYY-MM-DD>] [--format plain|json]` lists shareable private active notes and stale, failed-command, or wrong notes needing attention. It persists shareable-queue dismissals in `project.toml`, while notes needing attention always stay visible.
- `passdown reverify [--repo <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>] [--format plain|json] [--] <id>` inspects a note read-only, shows why it needs refreshing alongside sanitized current local source snippets, and emits a shell-quoted `passdown keep` command (hiding fields on secret hits).
- `passdown share <id> [--repo <dir>] [--data-dir <dir>] [--external-repo <dir>] [--confirm <digest>] [--today <YYYY-MM-DD>] [--dry-run] [--allow-personal] [--allow-expired]` refuses expired notes unless `--allow-expired` is passed, scans all fields for secrets and personal details, prints an approval preview and SHA-256 digest, and writes team code/command notes atomically to `.passdown/notes/` (or external notes to `--external-repo/notes/`) only when `--confirm <digest>` matches.
- `passdown handover --from <owner> (--to <new-owner> | --archive) [--repo <dir>] [--data-dir <dir>] [--external-repo <dir>] [--confirm <digest>] [--dry-run] [--allow-personal] [--format plain|json]` scans all configured layers fail-closed, previews a digest-bound transfer or archive plan, and applies staged updates only when `--confirm <digest>` matches.
- `passdown agents-index [--repo <dir>] [--data-dir <dir>] [--external-repo <dir>] [--write | --check] [--format plain|json]` previews, checks, or atomically updates a bounded 10-entry delimited index of team-shared `how` notes in `AGENTS.md` (private notes and secret/personal-detail-flagged notes are excluded).
- `passdown pr-check [--repo <dir>] [--data-dir <dir>] [--notes-dir <dir>] (--diff <path>|- | --changed-file <path>...) [--today <YYYY-MM-DD>] [--warn-only] [--format plain|json]` parses unified diffs offline, truth-checks affected notes across private and shared layers, and exits `1` on broken, stale, wrong, or corrupt notes unless `--warn-only` is set.
- `passdown draft <add|list|show|approve|dismiss> [options]` manages the private `schema_version: 1` `ProposalEnvelope` staging queue under `<state-dir>/drafts` (mode `0700`/`0600` on Unix, `256 KiB` cap, fail-closed secret/PII redaction, path-free `--repo`/`--data-dir` error diagnostics, `anchor.symbol` for supported extensions — `.rs`/`.go` by default, plus `.py`/`.js`/`.ts`/`.jsx`/`.tsx`/`.mjs`/`.cjs` with `--features extra-langs` — and local `anchor.line_range` drift validation requiring matching `anchor.source` and `note.source` and rejected on `retire_note`, `draft dismiss --reason <text>` with fail-closed scanning, exact verification on approve, single-lock approve with rollback).
- `passdown inbox [--list] [--status pending|approved|dismissed|all] [--format plain|json] [--repo <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>]` (`--format json` requires `--list`) lists or interactively triages staged drafts (`a` approve, `s` skip, `d [reason]` dismiss, `n` next, `p` prev, `q` quit, `?` help) with `<untrusted-note>` framing, plain text (no ANSI escapes), line-by-line non-TTY safety, effective target display on `retire_note` and split-ID `refresh_note`, stale-envelope conflict protection (`approve_draft_expected` / `dismiss_draft_expected`), distinct skip counts (ignoring already-triaged drafts), and path-free project error diagnostics.
- `passdown guard <add|test|check|promote|record|list> [options]` manages and runs offline syntax-aware code guards backed by notes: `add` drafts a guard passing its admission gate, `test` validates a guard by `<id-or-path>` against its fixtures, `check` scans a unified diff (with optional `--record-stats` telemetry for non-ambiguous matches, and reports `match_kind: "binary_diff"` in the guard's mode on binary diffs touching guarded paths: `block` fails closed, `warn` only warns), `promote` upgrades a guard to blocking mode once thresholds are met, `record` logs `--outcome <accepted|overridden>` or clears counters with `--reset`, and `list` prints guards and counters.
- `passdown status [--format plain|json]` reports initialization state, layered note counts, corrupt note files, event log counts, and read-only hook diagnostics for `.claude/settings.json`, `.agents/hooks.json`, and `.codex/hooks.json`.
- `passdown setup-hooks --agent <claude|agy|codex> --settings <path> [--bin <path>] [--data-dir <dir>] [--timeout <secs>] [--uninstall]` installs or removes Passdown hook entries in an agent settings file while keeping unrelated keys and other hooks intact; `--data-dir` pins a shell-quoted data directory on each installed hook command.
- `passdown hook <claude|agy|codex> <event>` handles hook payloads on stdin and always fails open on errors.
- `passdown inspect-hook [--max-bytes <N>]` validates a raw hook JSON payload against size, UTF-8, and duplicate-key rules.
- `passdown mcp [--repo <dir>] [--data-dir <dir>] [--today <YYYY-MM-DD>]` runs the stdio JSON-RPC 2.0 MCP server across layered stores. It exposes `passdown_show`, `passdown_search`, `passdown_status`, `passdown_keep`, `passdown_wrong`, and `passdown_withdraw` with a 1 MiB input limit and a 16 KiB tool reply cap.
- `passdown open [--repo <dir>] [--data-dir <dir>] [--output <path>] [--today <YYYY-MM-DD>] [--no-open]` writes a self-contained static HTML hub (default `<state-dir>/hub.html`, mode `0600` on Unix) with inline base64-encoded Geist Sans and Paper Mono WOFF2 fonts (`font-src data:` under `default-src 'none'`), layered notes, secret-redacted metadata, and aggregate event counts. It never launches a browser or makes network requests; `--no-open` is accepted for compatibility.

## Agent skill and optional outer dreamer

- [integrations/skill/SKILL.md](integrations/skill/SKILL.md) documents stdio MCP setup, tool and CLI equivalents, untrusted-note handling, and secret-scanning rules for MCP-capable agents.
- [integrations/dreamer/passdown_dream.py](integrations/dreamer/passdown_dream.py) (stdlib Python 3 only, outside `src/`) is an opt-in outer plane that invokes your BYO `claude` or `codex` CLI (prompt delivered via stdin, streaming output caps, never re-reading withheld `reverify` snippets) to stage `schema_version: 1` drafts via `passdown draft add --json -` (`--mode capture`, `--mode heal`, `--emit-pr-suggestions`, `--dry-run`; strips `trigger_phrase` from non-`how` drafts and disallowed/mismatched symbol anchors). It never writes directly to `notes/` or modifies git checkouts.
- [integrations/github-actions/passdown-dream-pr.yml](integrations/github-actions/passdown-dream-pr.yml) is a non-blocking, opt-in PR workflow template that executes the dreamer strictly from the trusted base branch checkout with a configured `DREAMER_PROVIDER` (`claude` or `codex`) and BYO secret (`ANTHROPIC_API_KEY` or `OPENAI_API_KEY`), uploading read-only proposal markdown as a workflow artifact.

## Privacy and opt-in

- Passdown does nothing on a repository until you run `passdown init`. Hooks stay silent on repositories that have not opted in.
- Passdown never writes inside a git checkout until you approve `passdown share --confirm <digest>`, approve `passdown handover --confirm <digest>` (whose `--archive` mode permanently clears matched shared note bodies in place), or run `passdown agents-index --write` (which updates only the delimited `how`-note index block in `AGENTS.md`). Private notes and state live under `PASSDOWN_DATA_DIR`, `XDG_DATA_HOME/passdown`, or the platform data directory, keyed by a project ID shared across linked git worktrees of the same repository.
- Passdown makes no network requests and never spawns `git` or other external commands.
- `passdown keep` scans every field before saving. Detected secrets always block saving without echoing the raw secret. Detected personal details (email addresses and user home directory paths) block saving unless you pass `--allow-personal` for private notes.

## Safety framing

- Offline truth checks verify quotes and SHA-256 hashes before showing a note body. Stale, expired, or wrong notes drop to pointers only.
- Output strips ANSI escapes, control characters, bidirectional overrides, and hidden Unicode characters, and wraps answers in `<untrusted-note>` tags marked as historical evidence rather than instructions.
- `passdown hook` fails open on bad arguments, malformed JSON, duplicate keys, oversized stdin, invalid UTF-8, unsupported host environments, or corrupt state files so an agent session is never blocked.

## Strategy, architecture, and roadmap

- [docs/VISION.md](docs/VISION.md) covers why Passdown exists, 2025 to 2026 empirical research grounding, competitive positioning, and the four anti-Swimm rules.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) covers the offline core (`src/`), `ProposalEnvelope` v1, `--symbol` anchoring and the parser spike decision, Tier-2B recall, opt-in `integrations/` (including `integrations/sync/passdown_sync.py`), and the optional external Path 3 control plane (`passdown-cloud`).
- [docs/ROADMAP.md](docs/ROADMAP.md) tracks the shipped `v0.3.0` baseline (Path 2 Milestone 2 + `passdown audit-md`), upcoming dogfooding and Benchmark v2.1 runs, and gated Path 3 milestones.
- [docs/COEXISTENCE.md](docs/COEXISTENCE.md) defines the single-owner split across instruction files, native agent memory, and Passdown.
- [docs/DATA-SECURITY.md](docs/DATA-SECURITY.md) covers storage paths, file permissions, size caps, offline verification, and the threat model.
- [docs/AGENT-SUPPORT.md](docs/AGENT-SUPPORT.md) records verified hook and MCP capability matrices across agent harnesses.

## Coexistence

See [docs/COEXISTENCE.md](docs/COEXISTENCE.md) for the single-owner split across `AGENTS.md`, `CLAUDE.md`, native agent memory, and Passdown, plus Passdown's explicit non-goals.

## Checks

Run all repository checks:

```bash
./scripts/check
```

Or through the project check runner:

```bash
./scripts/project-check --plan
./scripts/project-check --run
```

## Hook probes

See [scripts/hook-probes/README.md](scripts/hook-probes/README.md) to run live or dry-run hook capability probes in throwaway workspaces.

## Benchmark

See [docs/BENCHMARK.md](docs/BENCHMARK.md) for the reproducible 20-task drifted-`CLAUDE.md` benchmark (`raw` vs `drifted_claude_md` vs `passdown`) and its raw telemetry in [scripts/benchmark/results/latest.json](scripts/benchmark/results/latest.json).

See [docs/BENCHMARK_V2.md](docs/BENCHMARK_V2.md) for the 12-task, 4-arm, `n = 3` Benchmark v2 run across Claude Code and Codex CLI (`raw`, `drifted_claude_md`, `claude_md_one_sentence_fix`, and `passdown`) and its raw telemetry in [scripts/benchmark_v2/results/latest.json](scripts/benchmark_v2/results/latest.json).

## Licence

Apache-2.0. See [LICENSE](LICENSE). Bundled Geist Sans and Paper Mono fonts are licensed under SIL OFL 1.1; see [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).
