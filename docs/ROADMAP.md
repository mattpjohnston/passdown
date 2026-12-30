# Roadmap

Passdown advances in evidence-gated milestones. Each step verifies real retention, safety, or parser invariants before taking on new complexity or operating a hosted service.

## Shipped baseline (`v0.2.0` and PR `#66` at `0d194c0`)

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
- **Live dogfooding status:** Installed and initialized across 6 repositories locally. Separate from the Spike 1 report (`16/18` verified on `passdown 0.1.3`, `15/16` graded high-value, human triage timing unmeasured), local maintainer triage on `v0.2.0` approved `13/16` Spike 1 drafts across `passdown`, `gantry`, and `baro`.

## Near-term polish and dogfooding

- **1-week `v0.2.0` dogfooding and Benchmark v2 refresh:** Capture real hook hit quality, false-positive friction, and triage speed over a week of daily use, then rerun [BENCHMARK_V2.md](BENCHMARK_V2.md) on `v0.2.0+` with expanded blind-prompt tasks and negative controls.
- **Direct Windows test run ([#63](https://github.com/mattpjohnston/passdown/issues/63)):** Run `integrations/dreamer/test_passdown_dream.py` directly on a real Windows host (confirm symlink refusal, `shell=False`, path quoting, and output caps outside Linux/macOS).
- **Windows Authenticode signing ([#13](https://github.com/mattpjohnston/passdown/issues/13)):** Enable SignPath signing for Windows release binaries (`v0.2.0` Windows artifacts are currently unsigned).
- **Three live dogfooding UX paper-cuts (scheduled alongside the benchmark refresh):**
  1. `passdown list` for a concise inventory of active, stale, and wrong notes without running a search query.
  2. `passdown draft dismiss --reason <text>` (secret/PII scanned) so dismissal reasons feed dreamer prompt tuning.
  3. `anchor.line_range` drift validation so stale or out-of-bounds line ranges fail clearly before draft approval.

## Path 2 Milestone 2 ([#67](https://github.com/mattpjohnston/passdown/issues/67))

**Goal:** Deliver cross-machine private sync, safe multi-language `--symbol` support, and audited Markdown hygiene while keeping `src/` 100% offline and zero-subprocess.

1. **Zero-infra private Git sync (`passdown-sync` / `integrations/sync/`) and `passdown scan --json`:**
   - Dedicated private Git repository layout outside `PASSDOWN_DATA_DIR` (`manifest.toml`, `projects/<project_id>/{notes,guards,drafts,meta.toml}`) excluding machine-local state and `.passdown.lock`.
   - Offline `passdown scan --json` command exposing `src/secrets.rs` so external wrappers reuse the single Rust scanner instead of duplicating regexes.
   - `Withdrawn (2) > Wrong (1) > Active (0)` conflict precedence, `.conflicts/` quarantine outside `notes/`, remote-normalized `project_id` enforcement, pre-push secret/PII gate, last-5 local backup snapshots, offline clean exit, and optional `age`/`git-crypt` encryption at rest.
2. **`v0.3.0` `extra-langs` `tree-sitter` `--symbol` support (`.py`, `.js`, `.ts`, `.jsx`, `.tsx`, `.mjs`, `.cjs`):**
   - **PR 1 (default-off feature):** Gate `tree-sitter` behind `extra-langs` (default builds stay zero-C, 5 runtime deps, `4.12 MiB` baseline). Test `tree-sitter 0.26.13` first for ABI compatibility with `py 0.25.0`, `js 0.25.0`, and `ts 0.23.2` to preserve MSRV `1.89` (else bump to `1.90` with `0.27.3`). Enforce `50 ms` `progress_callback` deadline, `MAX_NESTING_DEPTH = 128` cursor walk, Python `interpolation`/`format_specifier` raw-slice preservation, ASI newline and JSX spacing rules, `cargo deny --all-features check`, `cargo test --locked --workspace --all-features`, and all 34 semantic + 27 DoS/nesting regression tests (including the 256 KB `=/[` cancellation check).
   - **6-target verification gate:** Run `.github/workflows/release.yml` across all 6 targets with `--features extra-langs` (paying special attention to `x86_64-apple-darwin` cross-build on `macos-latest` and `aarch64-pc-windows-msvc` compiling `tree-sitter-typescript`). Because `.github/workflows/release.yml` currently sets `run_self_test: false` for cross-compiled `x86_64-apple-darwin`, define an explicit Intel macOS execution plan to verify `self-test` on that target before enabling `extra-langs` by default.
   - **PR 2 (default decision and docs):** Ship `--features extra-langs` in default release archives (`~7.96 MiB` stripped) only after all 6 targets pass build and `self-test`; otherwise keep it opt-in or keep `.py`/`.js`/`.ts`/`.jsx`/`.tsx`/`.mjs`/`.cjs` on `SymbolError::UnsupportedLanguage` if zero-C release policy wins.
   - **Re-plan triggers:** ABI mismatch forcing MSRV bump, C cross-compile failure on any release target, or adversarial grammar input evading the `50 ms` `progress_callback`.
3. **Gated `passdown audit-md` ([#36](https://github.com/mattpjohnston/passdown/issues/36)):**
   - Read-only hygiene audit for static Markdown instruction files (`AGENTS.md`, `CLAUDE.md`, `MEMORY.md`) flagging oversized files, missing Xu and Wu conflict rule, and candidates better moved to Passdown notes. Tracked alongside remaining Spike 1 to 3 follow-ups in [#36](https://github.com/mattpjohnston/passdown/issues/36).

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
