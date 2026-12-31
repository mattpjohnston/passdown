# Roadmap

Passdown advances in evidence-gated milestones. Each step verifies real retention, safety, or parser invariants before taking on new complexity or operating a hosted service.

## Shipped baseline (`v0.3.0` — Path 2 Milestone 2 + `passdown audit-md`)

- **Path 2 Milestone 1 (issues `#52` to `#55`, delivered via PRs `#57` to `#62`) and `v0.2.0` release (`#64`, `#65`):**
  - Unified `schema_version: 1` `ProposalEnvelope` and private `passdown draft` queue (`#57`, Windows Clippy fix `#60`).
  - Offline Tier-2B BM25+ blind-prompt fallback on `UserPromptSubmit` and Antigravity's eligible `PreInvocation` event (`#58`).
  - Pure-Rust lexer-aware `--symbol` anchoring for `.rs` and `.go` (`#59`).
  - Offline `passdown inbox` triage and `DraftAnchor.symbol` wiring (`#61`).
  - Opt-in outer `integrations/dreamer/passdown_dream.py` and non-blocking `integrations/github-actions/passdown-dream-pr.yml` (`#62`).
- **Post-`v0.2.0` hardening (PR `#66`, `0d194c0`):**
  - Rust `macro_rules!` body skipping (Unicode macro names, raw identifiers, `Pattern_White_Space`).
  - Go fail-safe file/tool directive denylist, `Rc`-shared untargeted group directives, Unicode-aware file-wide `//go:linkname` / `//go:linknamestd` handling, byte-exact `raw_symbol_body_len`, and unchanged-file `GoDirectiveMode::LegacyV020` compatibility requiring both hashes.
  - Explicit `passdown reverify` symbol truncation notices covering line cap, `1600`-byte cap, and partial first line.
- **Direct Windows dreamer verification and cross-OS CI (PR `#69`, `c1e55aa`, closing `#63`):**
  - Direct Windows 11 Pro 26H2 verification of `integrations/dreamer/test_passdown_dream.py` (`4/4 OK` with real symlink rejection active via `SeCreateSymbolicLinkPrivilege`, covering both default `TEMP` and `TEMP` with spaces).
  - macOS and Windows dreamer CI coverage added to `.github/workflows/cross-os.yml` (`Cross-OS` run `52863988880`).
- **Offline scan, inventory, and UX paper-cuts (PR `#70`, `3d40ede`):**
  - Offline `passdown scan --json` exposing `src/secrets.rs` for text, notes, and strict draft JSON without duplicating regexes in wrappers.
  - `passdown list` for concise inventory of active, stale, and wrong notes without running a search query (with `--status`, `--label`, `--verdict`, `--sharing`, and `--format plain|json`).
  - `passdown draft dismiss --reason <text>` (secret/PII scanned fail-closed with no `--allow-personal` bypass) for feeding dreamer prompt tuning.
  - `anchor.line_range` drift validation on `draft add` and `draft approve`.
  - Verified on `Cross-OS` run `52869079789`.
- **Zero-infra private Git sync (PR `#72`, `04dd28c`, Path 2 M2 item 1):**
  - Shipped `integrations/sync/passdown_sync.py` (stdlib Python 3.11+ strictly outside `src/`, keeping the Rust binary offline with zero subprocesses).
  - Remote-normalized `project_id` vault layout, `Withdrawn (2) > Wrong (1) > Active (0)` conflict precedence with `.conflicts/` quarantine, pre-push `passdown scan --json` gate over full outgoing commit history, atomic `0600`/`0700` install under `.passdown.lock`, incoming apply deferred until push succeeds, and last-5 local backup snapshots.
  - Verified on `Cross-OS` run `52874723687`.
- **Default-off `extra-langs` `--symbol` support (PR `#71`, `b371285`, Path 2 M2 item 2):**
  - Added default-off Cargo feature `extra-langs` (`src/symbol_extra.rs`, `tree-sitter 0.26.13`, `tree-sitter-python 0.25.0`, `tree-sitter-javascript 0.25.0`, `tree-sitter-typescript 0.23.2`, preserving MSRV `1.89`) for `.py`, `.js`, `.ts`, `.jsx`, `.tsx`, `.mjs`, and `.cjs`.
  - Enforces a cooperative `50 ms` deadline (`progress_callback`, `64 KiB` chunk reads, and post-parse elapsed check), iterative `TreeCursor` caps (`MAX_NESTING_DEPTH = 128`, `MAX_SCAN_STEPS = 4_000_000`, `MAX_SYMBOL_NAME_LEN = 128`), full-tree `ERROR`/`MISSING` validation, raw-slice `interpolation`/`format_specifier` normalization, and LF fast paths in `src/section.rs` and `src/symbol.rs`.
  - All 6 release targets verified with `--features extra-langs` via `workflow_dispatch` (`52876488678`); `v0.3.0` default release archives remain zero-C with `extra-langs` opt-in.
- **Docs sync, Benchmark v2.1 harness, and `passdown audit-md` (PRs `#73`, `#74`, `#75`):**
  - PR `#73` (`ebd5155`): aligned `ROADMAP.md`, `VISION.md`, `ARCHITECTURE.md`, and `COEXISTENCE.md` with Path 2 M2.
  - PR `#74` (`e257e23`): added 7 extended Benchmark v2.1 tasks (`blind_01..03`, `neg_01..02`, `sym_01..02` with offline `go test` graders), `--suite` (default `core`), and isolated Codex `HOME`/`XDG_*` (`$0` harness update).
  - PR `#75` (`db1c544`, closing `#36`): shipped offline, read-only `passdown audit-md` (instruction-file classification, managed-index exclusion, code-precedence polarity checks, nested relative link resolution, `stale_paths` vs `bare_or_runtime_refs`, imperative constraint extraction, secret/PII redaction, symlink/FIFO rejection, iterative `O(N)` scanning; `Cross-OS` run `52885386895`).
- **Live dogfooding status:** Installed and initialized across 6 repositories locally. Separate from the Spike 1 report (`16/18` verified on `passdown 0.1.3`, `15/16` graded high-value, human triage timing unmeasured), local maintainer triage on `v0.2.0` approved `13/16` Spike 1 drafts across `passdown`, `gantry`, and `baro`.

## Active and upcoming work

- **Live multi-machine dogfooding and Benchmark v2.1 refresh:** Run daily multi-machine dogfooding with `integrations/sync/passdown_sync.py` to capture real hook hit quality, false-positive friction, and triage speed, and complete the full 2-agent Benchmark v2.1 refresh (`--suite all` on a quiet host) in [BENCHMARK_V2.md](BENCHMARK_V2.md).
- **Hook fail-open self-deadline hardening ([#79](https://github.com/mattpjohnston/passdown/issues/79)):** Investigate host command blocking observed when `passdown hook` hit its external timeout under heavy swap/IO pressure, bound `ProjectLock` and hot-path read latency, and add an internal cooperative self-deadline so `passdown hook` exits `0` cleanly before a harness kills it.
- **Grok Build and Amp harness probing ([#80](https://github.com/mattpjohnston/passdown/issues/80)):** Probe Grok Build (`2.0.31`, native hooks vs stdio MCP once `[compat.claude] hooks = false` is set) and Amp (`amp.mcpServers` + skill discovery) in isolated throwaway workspaces and record verified behavior and any Go/No-Go hook adapter decisions in [AGENT-SUPPORT.md](AGENT-SUPPORT.md).
- **Optional `extra-langs` default promotion:** `v0.3.0` keeps default release archives zero-C (5 pure-Rust runtime deps; `extra-langs` opt-in from source). Promoting `--features extra-langs` into default release archives requires resolving Intel macOS (`x86_64-apple-darwin`) `self-test` coverage in `.github/workflows/release.yml`.
- **Human-gated Windows Authenticode signing ([#13](https://github.com/mattpjohnston/passdown/issues/13)):** Enable SignPath Foundation signing for Windows release binaries (current Windows artifacts remain unsigned).
- **Parked Path 3 (`passdown-cloud`, [#56](https://github.com/mattpjohnston/passdown/issues/56)):** Separate repository outside `mattpjohnston/passdown`, gated on `>= 2` switching triggers below.

### Completed near-term items (archived)

- Direct Windows test run (`#63`): **Shipped** in PR `#69` (`c1e55aa`).
- Three live dogfooding UX paper-cuts (`passdown list`, `passdown draft dismiss --reason`, `anchor.line_range` drift validation): **Shipped** in PR `#70` (`3d40ede`).
- Instruction-file-scoped `passdown audit-md` (`#36`): **Shipped** in PR `#75` (`db1c544`).

## Path 2 Milestone 2 ([#67](https://github.com/mattpjohnston/passdown/issues/67))

**Goal:** Deliver cross-machine private sync, safe multi-language `--symbol` support, and audited Markdown hygiene while keeping `src/` 100% offline and zero-subprocess.

1. **Zero-infra private Git sync (`integrations/sync/passdown_sync.py`) and `passdown scan --json` — Shipped (PRs `#70`, `#72`):**
   - Shipped offline `passdown scan --json` exposing `src/secrets.rs` (PR `#70`, `3d40ede`) so external wrappers share the single Rust scanner instead of duplicating regexes.
   - Shipped `integrations/sync/passdown_sync.py` (PR `#72`, `04dd28c`) with dedicated private Git vault layout outside `PASSDOWN_DATA_DIR`, `Withdrawn (2) > Wrong (1) > Active (0)` conflict precedence, `.conflicts/` quarantine outside `notes/`, remote-normalized `project_id` enforcement, pre-push secret/PII scan over full outgoing commit history, last-5 local backup snapshots, and clean offline exit. Optional `age`/`git-crypt` encryption at rest remains user-configured outside the script.
2. **`v0.3.0` `extra-langs` `tree-sitter` `--symbol` support (`.py`, `.js`, `.ts`, `.jsx`, `.tsx`, `.mjs`, `.cjs`) — Default-off PR shipped (PR `#71`); default-archive decision open:**
   - **PR 1 (default-off feature) — Shipped (PR `#71`, `b371285`):** Gated `tree-sitter 0.26.13` (`py 0.25.0`, `js 0.25.0`, `ts 0.23.2`, preserving MSRV `1.89`) behind `extra-langs` (default builds stay zero-C with 5 runtime deps). Enforces cooperative `50 ms` deadline, `MAX_NESTING_DEPTH = 128` iterative `TreeCursor` walk, Python `interpolation`/`format_specifier` raw-slice preservation, ASI newline and JSX spacing rules, LF fast paths in `src/section.rs` and `src/symbol.rs`, `cargo deny --all-features check`, `cargo test --locked --workspace --all-features`, and all 34 semantic + 27 DoS/nesting regression tests (including the 256 KB `=/[` cancellation check).
   - **6-target verification gate — Verified (`workflow_dispatch` run `52876488678`):** All 6 targets passed `--features extra-langs` builds via `.github/workflows/release.yml` (using `--target-dir target/extra-langs` so zero-C tag binaries stay untouched). Because `.github/workflows/release.yml` currently sets `run_self_test: false` for cross-compiled `x86_64-apple-darwin`, an explicit Intel macOS `self-test` execution plan is still required before promoting `extra-langs` as the default release archive.
   - **PR 2 (default decision and docs) — Open:** Ship `--features extra-langs` in default release archives only if explicitly promoted after Intel macOS `self-test` resolution; otherwise keep `extra-langs` opt-in so default release binaries remain zero-C.
   - **Re-plan triggers (still apply to default promotion):** ABI mismatch forcing MSRV bump, C cross-compile failure on any release target, or adversarial grammar input evading the cooperative `50 ms` deadline.
3. **Gated `passdown audit-md` ([#36](https://github.com/mattpjohnston/passdown/issues/36)) — Shipped (PR `#75`, `db1c544`):**
   - Offline, read-only hygiene audit for static Markdown instruction files (`AGENTS.md`, `CLAUDE.md`, `MEMORY.md`, etc.) excluding managed `passdown:how-index` blocks from bloat checks, checking code-precedence polarity, separating `stale_paths` from `bare_or_runtime_refs`, extracting imperative constraint candidates, and redacting secrets/PII without probing sensitive paths.

## Path 3: Optional hosted team control plane ([#56](https://github.com/mattpjohnston/passdown/issues/56), separate `passdown-cloud` repo)

Path 3 lives strictly in a separate repository (`passdown-cloud`) outside `mattpjohnston/passdown`. The OSS CLI remains offline, free (Apache-2.0), and fully usable if Path 3 is never built or later canceled.

### Switching triggers (hypotheses; start M1 only when at least 2 occur)

1. **Retention proven:** Active daily usage across `>= 4` consecutive weeks on `>= 2` machines (with private Git sync running) and `>= 1` non-author developer or team adopting `.passdown/notes/`.
2. **External-"why" ceiling hit:** `>= 10` real missed decisions in a month where the decisive rationale lived in PR review threads, Linear, or Slack rather than git history.
3. **Pull demand with budget:** 2 to 3 target teams (10+ developers each) explicitly ask for a hosted Team Web Inbox, RBAC/SSO, or Slack/Linear connector and confirm willingness to pay or pilot.
4. **Git-sync failure modes:** Conflict quarantining or cloud-agent credential setup causes `>= 1` manual cleanup incident per week.

> **Hypothesis notice.** The switching thresholds above, pilot exit gates, team sizes, pricing tiers (`$12` to `$19`/seat/mo Team, `$30` to `$45`/seat/mo Enterprise, BYOK-first), and unit economics (under `$0.50`/org/mo amortized Cloudflare infra vs an estimated `$8` to `$60`/org/mo variable LLM COGS at 400 PRs/mo) are unvalidated commercial hypotheses pending customer discovery and live rate checks.

### Path 3 Milestone 1: Thin Sync Relay and GitHub App Read/Draft-PR MVP

- **Deliverables:** Separate `passdown-cloud` repo (Workers + Hono + D1 control DB and physical DB-per-tenant + R2 + Queues + Solid 2.0 + Valibot); GitHub OAuth sign-in; `Owner`/`Admin`/`Maintainer`/`Member`/`Bot` RBAC skeleton; hash-chained append-only `audit_log`; Tier-1 E2EE blob relay; Tier-2 GitHub App (`X-Hub-Signature-256`, `X-GitHub-Delivery` dedup, 1-hour installation token) handling `pull_request` events via Queue into a zero-tool BYOK dreamer (processing raw diffs transiently in memory while persisting only redacted metadata, verified quotes, and `ControlPlaneProposal` wrapping `ProposalEnvelope` v1; LLM zero-retention conditional on verified provider/BYOK terms) that opens `passdown/draft-*` PRs on approval; contract tests against the real `passdown` binary.
- **Acceptance criteria:** Negative tests confirm zero cross-tenant D1/R2 access; forged/stale webhook signatures rejected and duplicates deduplicated; synthetic prompt injection in diffs/comments cannot call tools, leak secrets, or write directly to `main`; canceled tenants leave `.passdown/notes/*.md` passing `passdown pr-check` and `passdown show` offline.
- **Non-goals:** No Slack/Linear/Jira connectors, no Workflows, no Durable Objects, no SAML/SCIM, no managed LLM billing, no Vectorize/embeddings.
- **Exit gate (hypothesis):** 1 to 2 pilot teams merge `>= 10` auto-drafted note PRs with `>= 50%` acceptance and zero security/tenant incidents over 30 days.

### Path 3 Milestone 2: Multi-Repo FTS5, Workflows, Audit Archive, and Billing

- **Deliverables:** Org-wide tenant D1 SQLite FTS5 BM25 search index persisted across repo-committed notes (labeled with indexed commit SHA); Cloudflare Workflows for multi-step repo backfills and idempotent tenant DB schema migration fan-out; nightly audit log export to R2 NDJSON; optional Durable Objects only if measured necessary; measured ROI dashboard (verified hook hits, stale suppressions, `triage_elapsed_s`, merged PRs; notional savings labeled explicitly); usage metering and billing (BYOK discount vs capped managed-key pool).
- **Acceptance criteria:** Zero cross-tenant or unauthorized-repo results in search; median search latency `< 100 ms`; migration Workflow resumes safely across 100 synthetic tenant DBs with partial failures; idempotent billing webhook handling.
- **Non-goals:** No SAML/SCIM, no self-host chart, no chat/ticket connectors (unless pulled forward by pilot demand).
- **Exit gate (hypothesis):** `>= 3` paying Team customers renewing past month 2 with net infra plus LLM gross margin `>= 70%`.

### Path 3 Milestone 3: External Connectors, Enterprise SSO/SCIM, and Self-Host

- **Deliverables:** Read-only OAuth connectors for Linear, Jira, and Slack (selective channels/labels only) anchored to live code symbols; OIDC/SAML 2.0 SSO and SCIM 2.0 automated deprovisioning; self-hostable deployment package (containerized API + Postgres/SQLite adapter + customer S3/R2 + customer LLM endpoint); 7-year immutable audit export (R2 Object Lock or customer S3 WORM, verified live before contractual promises).
- **Acceptance criteria:** SCIM deactivation revokes sessions and tokens immediately; connector payloads clear the exact same secret/PII redaction, `<untrusted-context>`, and human-approval gates; full self-host E2E smoke test runs disconnected from vendor cloud.
- **Non-goals:** Never add network, LLM, or account dependencies to `mattpjohnston/passdown` `src/`.
- **Exit gate (hypothesis):** First annual Enterprise contract or completed SOC 2 readiness audit.

## Explicit exclusions

- No pure hosted cloud SaaS replacement (Path 4).
- No `fastembed`/ONNX dense embeddings in the default `passdown` binary (`256.98 MiB` footprint and cold-start overhead).
- No abort-prone pure-Rust recursive-descent parsers (`rc=134` on bracket-less nesting) inside agent hooks.
- No network calls, LLM keys, or subprocess spawns inside `src/`.

See also [VISION.md](VISION.md), [ARCHITECTURE.md](ARCHITECTURE.md), and [COEXISTENCE.md](COEXISTENCE.md).
