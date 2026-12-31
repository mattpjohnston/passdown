# Architecture

Passdown separates **deterministic offline verification** from **optional probabilistic workflows** and an **optional external team control plane**. Low-level file permission modes, byte caps, and offline verification checks live in [DATA-SECURITY.md](DATA-SECURITY.md) rather than being duplicated here.

```mermaid
flowchart TD
    subgraph Core["Inner Deterministic Core (src/, offline, zero subprocess)"]
        H["Tier-1 Hooks and Tier-2B BM25+ (src/hooks.rs, src/recall.rs)"]
        V["Truth Verifier and Symbol Anchors (src/truth_check.rs, src/symbol.rs)"]
        S["Secret and PII Gate, scan --json, untrusted-note"]
        D["Private Draft Queue and Inbox (src/draft.rs, src/cli/inbox.rs)"]
        L["Layered Store and list (Withdrawn > Wrong > Active)"]
        H --> V
        V --> S
        D -->|"approve_draft (hash check on new/refresh)"| L
        L --> V
    end

    subgraph Outer["Opt-in Outer Workflow Plane (integrations/, outside src/)"]
        DR["passdown_dream.py (BYO claude or codex CLI)"]
        GA["passdown-dream-pr.yml (non-blocking PR Action)"]
        SY["passdown_sync.py (private Git vault)"]
        DR -->|"passdown draft add --json -"| D
        GA --> DR
        SY <-->|"pre-push passdown scan --json"| L
    end

    subgraph Cloud["Optional External Path 3 (passdown-cloud, separate repo)"]
        API["Workers + Hono + Queues + R2"]
        DB["Tenant D1 (per-tenant SQLite + FTS5)"]
        UI["Team Web Inbox (Solid 2.0 + Valibot)"]
        GH["GitHub App (1h tokens, PR branches)"]
        API --> DB
        UI --> API
        API --> GH
    end

    API -.->|"wraps ProposalEnvelope v1"| D
    GH -.->|"PR merges to canonical .passdown/notes/*.md"| L
```

## Inner deterministic offline core (`src/`)

### Build and runtime invariants

- Compiled with `#![forbid(unsafe_code)]` and strict Clippy denies (`unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`).
- Exactly 5 runtime dependencies in default builds (`Cargo.toml` lists 5 required plus 4 optional `tree-sitter` crates behind `extra-langs`): `serde`, `serde_json`, `sha2`, `thiserror`, and `toml`.
- Zero `std::net` and zero `std::process::Command` in `src/`, enforced by static scan, AST Clippy rules, and an isolated network-namespace `passdown self-test` run (see [DATA-SECURITY.md](DATA-SECURITY.md)).
- Compatible with legacy `v0.1.x` notes on read. Shared notes containing `[sources.symbol]` require `v0.2.0+` because `v0.1.3` uses `#[serde(deny_unknown_fields)]`.

### Layered storage and precedence

- Private per-project state lives outside the checkout, keyed by a 16-character lowercase hex `project_id` derived from the normalized remote URL so linked git worktrees share one identity (when a checkout was initialized before adding a remote, a local `legacy_path_project_id` can take precedence locally until migrated).
- Layered merges in `src/store.rs` enforce deterministic `status_override_rank` precedence across private, repo-shared (`.passdown/notes/`), and external note layers: **`Withdrawn (2) > Wrong (1) > Active (0)`**. A withdrawn tombstone clears body, quotes, triggers, `not_read`, and anchor metadata, and prevents older copies from reviving the note.

### `ProposalEnvelope` v1 contract (`src/draft.rs`)

`ProposalEnvelope` (`DRAFT_SCHEMA_VERSION = 1`, `MAX_DRAFT_BYTES = 262_144`) is the narrow wire contract shared by the local dreamer, `passdown draft` / `passdown inbox`, GitHub Actions, and any optional Path 3 control plane:

- **Strict schema:** `#[serde(deny_unknown_fields)]` on every nested struct. Callers cannot inject extra top-level fields (`tenant_id`, `repo_id`, connector cursors) into the envelope; outer services must wrap it verbatim.
- **Single trust tier:** `TrustTier` has one variant, `UntrustedDraft` (`"untrusted_draft"`). After approval, `Note.header.sharing` (`private`, `team`, or `restricted`) controls **visibility**, not a higher trust level; approved notes remain untrusted historical evidence wrapped in `<untrusted-note>`.
- **Exact UTC timestamps:** `created_at_utc` requires exact 20-byte `YYYY-MM-DDTHH:MM:SSZ` formatting with no fractional seconds or offsets.
- **Fail-closed scanning:** `scan_envelope_fail_closed` blocks both secrets and personal details (emails, home-directory paths) with no `--allow-personal` bypass. Consequently, `provenance.actor` must be a non-email handle (for example `@octocat`), never an email address.
- **Single-source draft promotion and `retire_note` semantics:** `DraftNoteSpec` carries one `source` string, and `build_note_from_spec` defaults `owner = "self"`, `author = "agent"`, `evidence = Evidence::Measured`, and `sharing = Sharing::Private`. On `new_note` and `refresh_note`, `approve_draft` normalizes line endings before hashing and checks the staged `grounding.source_sha256` (and `anchor.symbol_hash_normalized` when anchored): missing quotes can fail earlier with `DraftError::Note`, and otherwise a changed normalized source hash or symbol hash rejects approval with `DraftError::DriftDetected`. On `retire_note`, `approve_draft` resolves the existing target note, records its current check verdict, and writes a permanent tombstone without comparing a staged source hash; symbol anchors are rejected on `retire_note`.

### Lexer-aware `--symbol` anchoring (`src/symbol.rs`, `src/truth_check.rs`)

Shipped for `.rs` and `.go` in `v0.2.0` and hardened in PR `#66` (`0d194c0`). Default-off Cargo feature `--features extra-langs` (`src/symbol_extra.rs`, shipped in PR `#71`, `b371285`) adds `tree-sitter 0.26.13`-backed `.py`, `.js`, `.ts`, `.jsx`, `.tsx`, `.mjs`, and `.cjs` support (preserving MSRV `1.89`) with full-tree `ERROR`/`MISSING`/depth validation, LF fast paths in `src/section.rs`/`src/symbol.rs`, and a cooperative `50 ms` deadline (`progress_callback`, `64 KiB` chunk checks, and post-parse elapsed check). Markdown files (`.md`/`.markdown`) use `--section`; unsupported extensions fail closed with `SymbolError::UnsupportedLanguage` and stay on `--quote` or `--lines`.

- **Rust handling:** Skips `macro_rules!` bodies including Unicode macro names, raw identifiers, and `Pattern_White_Space` separators so malformed inputs like `macro_rules! fn after() {}` cannot swallow following `fn` items. Attaches outer doc comments (`///`, `/** */`) to the following declaration while preserving inner doc comments (`//!`, `/*! */`) inside symbol bodies.
- **Go handling (PR `#66`):**
  - Uses a fail-safe file/tool directive denylist (`//go:build`, `//go:debug`, `//go:generate`, `//go:cgo_export_static`, `//go:cgo_export_dynamic`, `//go:cgo_import_static`, `//go:cgo_import_dynamic`, `//go:cgo_dynamic_linker`, `//go:cgo_ldflag`); all other leading `//go:` directives attach across blank lines and comments.
  - Shares untargeted group directives across members of grouped `var`/`const`/`type` blocks via `Rc`-backed `SharedDirectives`.
  - Resolves `//go:linkname` and `//go:linknamestd` directives file-wide with Unicode-aware matching, dropping foreign leading linknames when normalizing a target symbol and accounting for trailing directives in `end_line` visibility.
  - Precomputes exact allocation size via `raw_symbol_body_len` so it matches `build_raw_body`.
  - Preserves backward compatibility for unchanged files anchored by `v0.2.0` via `GoDirectiveMode::LegacyV020`, which activates only when `file_sha256` still matches the live file and **both** `sha256` and `normalized_sha256` match the legacy Go extraction.
- **Comma policy:** `src/symbol.rs` never strips commas in any language. (Spike 2 noted synthetically that trailing-comma stripping can mask `rustfmt` argument wrapping; the shipped Rust core keeps commas significant for safety and exactness.)
- **Empirical grounding (Spike 2, measured on `passdown 0.1.3` with a pure-Python lexer prototype):** Across 45 real Rust revisions (`passdown`, `gantry`, `baro`), symbol hashing eliminated `162/162` (`100.0%`) unrelated consecutive false positives (and `18/18` cumulative) while catching `25/25` (`100.0%`) real logic changes and deletions, versus `3/25` (`12.0%`) caught by verbatim quote search alone. The companion drift-healing prototype verified `7/7` `refresh_note` and `2/2` `retire_note` proposals (`$0.2224` notional Sonnet cost, `$0.0247`/note).

### Symbol Parser Spike decision (`.py`, `.js`, `.ts`, `.jsx`, `.tsx`, `.mjs`, `.cjs`)

A dedicated parser spike evaluated pure-Rust recursive-descent parsers against `tree-sitter` on `v0.2.0` (`f7815ce`) using 34 semantic cases (15 Python, 19 JS/TS/JSX/TSX) and 27 deep-nesting/DoS cases:

| Option | Result | Why accepted or rejected |
| --- | --- | --- |
| `oxc_parser 0.165.1`, `swc_ecma_parser 48.1.2` (no `stacker`), `ruff_python_parser 0.0.25` (no `stacker`) | **Rejected** | Every unguarded parser overflowed the 8 MB OS stack and aborted with `rc=134` (`SIGABRT`). Even with `MAX_NESTING_DEPTH = 128` bracket/indent lexer guards on `swc` + `ruff`, all 8 bracket-less recursion attacks (`not` x 60k, `lambda` x 20k, `!` x 60k, `if (1)` x 20k, `a =>` x 20k, `<div>` x 20k, `A<` x 20k, `${` x 20k) still aborted with `rc=134`, violating Passdown's hook-safety guarantee. Enabling `stacker` pulls in C/asm (`cc`, `psm`, `stacker`) and fails `deny.toml` (`ar_archive_writer`). `ruff_python_parser` also fails `deny.toml` (`Unicode-DFS-2016`) and raises MSRV to `1.98` (`oxc` raises MSRV to `1.100` via `smallvec@2.0.0`). |
| `rustpython-parser 0.4.0` | **Rejected** | Unmaintained since Aug 2024; fails both PEP 701 test cases (`rf"\{d["#a"]}"` and `{x # comment\n + 1}`); fails `deny.toml` (`LGPL-3.0-only` defaults; `CC0-1.0` and `Unicode-DFS-2016` with `num-bigint`). |
| `tree-sitter` (`0.27.3` tested; `py 0.25.0`, `js 0.25.0`, `ts 0.23.2`) | **Recommended (opt-in feature `extra-langs`)** | Iterative C GLR parser with `0` crashes across all 27 DoS/nesting fixtures; `50 ms` `ParseOptions::progress_callback` deadline cancelled adversarial 256 KB `=/[` input in `65.34 ms` (vs 15 s timeout). Initial naive leaf walk scored `30/34` semantic cases (including 2 false-valid Python misses on `format_specifier` and debug `=` whitespace, fixed by the normalizer rules below). `cargo deny` clean (`0` warnings, `0` duplicates). Projected `~+3.84 MiB` stripped binary delta (`~7.96 MiB` vs `4.12 MiB` baseline on `f7815ce`). Zero `socket(`, `connect(`, `popen(`, `system(`, `execve(`, or `fork(` calls found in the ~24.8 MB of C source trees. |

Shipped implementation rules for `extra-langs` (PR `#71`, `b371285`):

- Kept default-off so minimal Cargo consumers and default release archives remain zero-C (5 runtime deps). Ships on `tree-sitter 0.26.13` (`tree-sitter-python 0.25.0`, `tree-sitter-javascript 0.25.0`, `tree-sitter-typescript 0.23.2`), preserving MSRV `1.89` without falling back to `0.27.3` (`1.90`).
- Enforces a cooperative `50 ms` deadline (`progress_callback`, `64 KiB` chunk reads, post-parse elapsed check), `MAX_NESTING_DEPTH = 128` via iterative `TreeCursor` depth check, `MAX_SCAN_STEPS = 4_000_000`, `MAX_SYMBOL_NAME_LEN = 128`, and LF fast paths in `src/section.rs` and `src/symbol.rs`.
- Preserves raw source slices inside Python `interpolation` and `format_specifier` nodes (skipping `comment` subtrees only) so `%d  %m`, `#010x`, and `{d  =}` edits alter hashes; preserves ASI newlines (including `U+2028`/`U+2029`) and JSX text verbatim without inserting spaces around `{`/`}` in JSX expressions.
- Verified with `cargo deny --all-features check`, `cargo test --locked --workspace --all-features`, and all 6 release targets via `workflow_dispatch` (`52876488678`) using `--target-dir target/extra-langs`. Default release archives stay zero-C unless explicitly promoted (which also requires resolving Intel macOS `x86_64-apple-darwin` `self-test`).

### Tier-2B blind-prompt recall (`src/recall.rs`)

- Runs offline on `UserPromptSubmit` (and Antigravity's eligible `PreInvocation` event) only when Tier-1 exact triggers match nothing. Excludes `handoff` notes so branch pins stay isolated.
- Pure-Rust BM25+ (`BM25_K1 = 1.5`, `BM25_B = 0.75`, `BM25_DELTA = 0.5`) with camelCase/snake_case splitting, lightweight suffix stemming, and a char 4-gram overlap boost (`MIN_SCORE = 4.0`, `MIN_DISTINCT_TERMS = 2`, `MAX_FALLBACK_MATCHES = 2`).
- Every candidate passes through the exact same offline truth verifier before rendering; stale or wrong hits emit pointers only.
- **Empirical grounding (Spike 3, Python prototype gated through `passdown 0.1.3`):** `17/18` R@1 (`12/12` direct, `5/6` synonym), `0/3` negative-control false positives, `0.04 ms` median warm Python query latency, and `0` stale body leaks. In an 18-run blind-prompt live check on `claude-sonnet-5-6` (`n = 6`/arm, directional rather than statistically powered), all three arms passed `6/6` (no demonstrated pass-rate improvement on this ceiling benchmark), while Tier-2B hit `6/6` on `UserPromptSubmit` (vs `0/6` for Tier-1) with directional cost and turn reductions (`$0.3735` vs `$0.4533` `raw` and `$0.4343` Tier-1).
- **Why Tier-2C (`fastembed`/ONNX) was rejected:** `fastembed 0.10.0` (`BAAI/bge-small-en-v1.5`) hit `18/18` R@1 by catching one sparse synonym prompt, yet added `256.98 MiB` (`192.87 MiB` venv + `64.11 MiB` model cache), broke on CPython 3.15 (missing `onnxruntime` wheel), paid `519.2 ms` cached cold start (plus `270.7 ms` to embed 12 notes), and left a narrow `0.63` to `0.665` usable cutoff band (`0.0419` gap between lowest positive `0.6658` and highest negative `0.6239`).

### `reverify` truncation notices (`src/share.rs`)

PR `#66` (`0d194c0`) adds `symbol_truncation_notice` with `SnippetTruncation` flags so `passdown reverify` explicitly warns when a displayed symbol window is incomplete (unless a secret or higher-priority notice already applies):

1. **Line-cap truncation:** notes how many leading lines are shown out of the full symbol range and directs inspection below the last shown line.
2. **Byte-cap truncation:** explicitly reports the `MAX_SNIPPET_BYTES` (`1600` bytes) cap alongside the shown line count and full symbol range.
3. **Partial-first-line truncation:** warns when the first line alone exceeds `1600` bytes and only a prefix is shown.

## Opt-in outer workflow plane (`integrations/`)

### Dreamer and PR workflow (shipped)

- [passdown_dream.py](../integrations/dreamer/passdown_dream.py) (stdlib Python 3 only, outside `src/`) invokes a caller-supplied `claude` or `codex` CLI from an isolated empty directory with prompt on stdin, streaming caps, secret/PII redaction, and `::` workflow-command neutralization. It strips `trigger_phrase` from non-`how` drafts and drops disallowed or mismatched symbol anchors before staging via `passdown draft add --json -`. It never writes directly to `notes/`.
- [passdown-dream-pr.yml](../integrations/github-actions/passdown-dream-pr.yml) runs non-blocking from the trusted base-branch checkout, uploads proposal markdown and envelopes as a workflow artifact, and never mutates branches automatically.
- **Empirical grounding (Spike 1 report, measured on `passdown 0.1.3`):** Across `passdown`, `gantry`, and `baro`, `16/18` (`88.9%`) proposals verified (`15/16` graded high-value, `0` hallucinated quotes, `0` secret/PII leaks; human triage seconds per card were not measured in Spike 1) at `$0.4723` total notional Sonnet cost (`$0.1441` to `$0.1838`/repo). The 2 rejections were both `trigger_phrase` emitted on `dont` labels (fixed in the shipped adapter). **Separate local maintainer dogfooding on `v0.2.0`:** `13/16` Spike 1 drafts were approved across those 3 repositories (with 6 repositories initialized locally).

### Private Git sync (`integrations/sync/passdown_sync.py`, shipped)

Shipped in PR `#72` (`04dd28c`) alongside offline `passdown scan --json` (PR `#70`, `3d40ede`). Zero-infra multi-machine sync lives strictly outside `src/` (stdlib Python 3.11+ only) and targets one dedicated **private Git repository** checked out outside `PASSDOWN_DATA_DIR`, any `.passdown/` directory, and any other repository's `.git` directory (see [integrations/sync/README.md](../integrations/sync/README.md)):

```text
<sync-repo>/
  manifest.toml                    # schema_version = 1, optional allowed_project_ids
  projects/<project_id>/           # remote-normalized 16-hex project_id only
    meta.toml                      # project_id, normalized remote_url, label, dismissed_review_ids
    notes/<note_id>.md
    guards/<guard_id>.toml
    drafts/<draft_id>.json         # opt-in only via --include-drafts
  .conflicts/<project_id>/           # untracked/excluded; never committed
    notes/<id>.remote.md
    guards/<id>.remote.toml
    drafts/<id>.remote.json
```

- **Excluded machine-local files:** verbatim `project.toml` (`external_notes_dir` is stripped into portable `meta.toml`), `state/.passdown.lock`, `events.jsonl*`, `deliveries.json`, `external_receipts.json`, `hooks_seen.json`, `guard_stats.json`, and `hub.html`.
- **Conflict resolution (never by mtime):** notes mirror `withdrawn (2) > wrong (1) > active (0)`, using local machine-only `<data_dir>/sync-state/<vault_scope>/<project_id>.json` last-agreed SHA-256 hashes (scoped to vault URL and branch) so single-writer `active` edits fast-forward cleanly while concurrent or baseless diverging edits leave local untouched and quarantine the remote copy under `.conflicts/` (exit `3`, never writing `*.conflict.md` into `notes/`). Drafts (`--include-drafts`) prefer terminal (`approved`/`dismissed`) over `pending` and quarantine conflicts (exit `3`). Guards prefer stricter `mode` (`block` > `warn`) only when `mode` is the sole difference between parsed TOML dicts; otherwise quarantined (exit `3`). `dismissed_review_ids` uses a sorted deduplicated union (capped at `1024` entries and `65,536` serialized bytes), and `label` keeps an existing non-empty vault label. Legacy path-based or remote-less projects are refused.
- **Pre-push gate and recovery:** calls offline `passdown scan --json --kind <note|draft|text> --file <path>` (exposing `src/secrets.rs` without duplicating regexes) on outbound and inbound payloads and over the full outgoing commit history. Secrets are hard-blocked with zero override; `--allow-personal` is never forwarded for `drafts/`. Checks all effective fetch and push URLs for `origin` (refusing `http://` and `git://`; local bare repos require `--allow-local-remote`). Snapshots overwritten local files under `<data_dir>/sync-backup/<utc-ts>-<seq>/` (retaining the last 5) and writes atomically (`0600` files / `0700` dirs on Unix) under `.passdown.lock`, applying incoming local writes only after `git push` succeeds (or when no push is needed). Exits `0` offline on unreachable fetch (`75` with `--require-online`), `75` with `push_status: "pending"` on unreachable post-commit push, and rolls back/retries once on genuine non-fast-forward `git push --porcelain` rejection. Optional `age` or `git-crypt` encryption at rest remains user-configured outside the script.
- **Hard ceilings of Git sync:** designed for solo multi-machine (`desktop <-> laptop`) and tiny trusted teams (2 to 5 devs) (hypothesis; multi-machine production limits are not yet measured at scale). Expected hard ceilings are Slack/Linear/Jira/PR-thread webhook ingestion, interactive Team Web Inbox, cross-repo org search, RBAC/SSO/SCIM, immutable compliance audit logs, and seat billing.

## Optional hosted Path 3 control plane (`passdown-cloud`, separate repository)

If real demand crosses the Path 3 switching triggers in [ROADMAP.md](ROADMAP.md), the optional commercial control plane lives in a **separate repository** (`passdown-cloud`) outside `mattpjohnston/passdown`. The core CLI (`src/`) remains strictly offline forever.

### Stack and justified components

- **M1 stack:** Cloudflare Workers + Hono (API, webhooks, OAuth, RBAC), **D1** (one `control` DB plus **physical DB-per-tenant**, avoiding cross-tenant `WHERE` leaks; Workers Paid includes 100,000 DBs up to 1,000,000 max per Dec 2026 web check), **R2** (encrypted sync blobs and audit archive rollups), **Queues** (`< 1 s` webhook ACK, DLQ, idempotent dreamer jobs), and **Solid 2.0** (static SPA, not SolidStart) + **Valibot** (`strictObject` matching `deny_unknown_fields`).
- **Explicitly deferred to M2+:** Durable Objects (add only if real-time presence or strict burst coordination is measured necessary), Workflows (add only for multi-step connector backfills and tenant migration fan-out), KV (eventual consistency is unsafe for auth/RBAC/revocation), and Vectorize/hosted embeddings (start with tenant D1 SQLite FTS5 BM25).

### Wire wrapper and canonical source of truth

`ControlPlaneProposal` wraps `ProposalEnvelope` v1 verbatim as `envelope`, storing outer metadata (`control_version`, `tenant_id`, `repo_id`, `project_id`, `source_tier`, `connector_ref`, `base_commit_sha`, `target_branch`, `review_state`, `version`) alongside it. Git-committed `.passdown/notes/*.md` remains the single canonical source of truth for `team` notes: approving a draft opens a branch PR (`passdown/draft-*`) rendered with the approving maintainer as `owner`, original actor as `author`, and `sharing = "team"`, rather than relying on `build_note_from_spec`'s `"self"`/`"agent"`/`Private` defaults.

### Honest three-tier privacy model

A server that parses PR diffs, calls LLMs, indexes FTS5, or opens PRs processes plaintext in memory and cannot honestly be called "zero-knowledge E2EE." Path 3 separates three explicit modes:

| Tier | Server visibility | Server-side processing | Target fit |
| --- | --- | --- | --- |
| **1. E2EE Sync-Only** | Ciphertext blobs only (client-side AEAD, random UUID keys) | R2 blob relay, membership, billing | Regulated IP, solo/small multi-device teams |
| **2. Hosted Connectors (BYOK + Zero Retention)** | Transient raw inputs (PR diffs, thread text) processed in memory only and not stored; **persisted** tenant D1 holds redacted metadata, verified quotes, `ProposalEnvelope` v1 drafts, and the optional FTS5 search index (LLM zero-retention depends on verified provider terms or BYOK contracts) | GitHub App webhooks, isolated zero-tool dreamer, Team Web Inbox, PR opening, FTS5 search | Commercial Team orgs (10 to 250 devs) |
| **3. Self-Hosted Control Plane** | Customer infrastructure only; zero vendor egress | Same API + Postgres/SQLite adapter + customer S3/R2 + customer LLM endpoint | Enterprise / strict data residency |

### Security controls (`OWASP ASI06`, GitHub App, RBAC, audit log)

- **`OWASP ASI06` trust tiers:** External signals (`source_tier: "external_untrusted"`) are redacted, sanitized, framed in `<untrusted-context>`, and parsed by a zero-tool LLM strictly to JSON Schema. Staged proposals remain `untrusted_draft` and cannot fire in hooks. Only human approval plus a merged PR promotes a `team` note; local CLIs still re-verify offline and wrap output in `<untrusted-note>`. Withdrawn tombstones (`rank 2`) block revival everywhere.
- **RBAC:** `Owner`, `Admin`, `Maintainer` (assigned repos), `Member` (read team/own private, propose drafts), and `Bot` (write-only to `untrusted_draft`, **never** approves or merges).
- **GitHub App boundaries:** Least-privilege permissions (no `actions: write`, `administration: write`, or `secrets: write`), 1-hour installation access tokens scoped to target repos/permissions, constant-time `X-Hub-Signature-256` HMAC verification over raw bytes, `X-GitHub-Delivery` UUID deduplication, SSRF origin allowlisting, zero untrusted repo code execution, and branch protection on `main`.
- **Append-only hash-chained audit log:** Tenant D1 `audit_log` stores `prev_hash` and `entry_hash` SHA-256 links (app exposes `INSERT` and `SELECT` only, storing opaque actor IDs and redacted metadata). Nightly Queue jobs archive rows to R2 NDJSON (`tenants/<tenant_id>/audit/...`).

## Verified facts vs hypotheses

| Area | Status | Basis |
| --- | --- | --- |
| Core invariants, `ProposalEnvelope` v1 rules, `Withdrawn > Wrong > Active`, PR `#66` symbol/reverify changes, PR `#69` Windows/cross-OS dreamer CI, PR `#70` `scan`/`list`/`dismiss --reason`/`line_range`, PR `#71` default-off `extra-langs` (`tree-sitter 0.26.13`, 6-target `workflow_dispatch` `52876488678`), PR `#72` `integrations/sync/passdown_sync.py`, `src/recall.rs` constants | **Verified locally / CI** | Direct source code, test suite at `b371285`, and `Cross-OS` / `release.yml` runs |
| Spike 1 report (`16/18`, `15/16` high-value, `$0.4723`, triage timing unmeasured), Spike 2 (`162/162` FP cut, `25/25` TP, `7/7`+`2/2` heal), Spike 3 (`17/18` R@1, `0/3` FP, `6/6` all live arms, `256.98 MiB` rejected), parser spike (`rc=134` vs `tree-sitter` `30/34` initial / `0` crashes) | **Measured locally** | Isolated local experiments (`v0.1.3` for Spikes 1 to 3; `v0.2.0` `f7815ce` for parser spike) |
| Local maintainer `v0.2.0` dogfooding (`13/16` Spike 1 drafts approved across 3 repos; 6 repos initialized) | **Reported dogfooding result** | Local maintainer triage separate from Spike 1 report |
| Cloudflare D1/R2/Queues/Workers pricing and limits, GitHub App 1-hour tokens and HMAC, `OWASP ASI06` definitions | **Web-verified summaries (Dec 2026)** | Re-verify official docs before launch billing or SLAs |
| R2 Object Lock / WORM guarantees, LLM zero-retention contracts, D1 per-tenant migration ergonomics at 100+ DBs | **Needs live check before build** | Validate against vendor docs and a 100-DB spike prior to Path 3 M1/M2 |
| Path 3 pricing, ICP size, LLM PR volume COGS, pilot exit gates | **Unvalidated hypotheses** | Tracked in [ROADMAP.md](ROADMAP.md) pending customer discovery |

See also [VISION.md](VISION.md), [ROADMAP.md](ROADMAP.md), [COEXISTENCE.md](COEXISTENCE.md), and [DATA-SECURITY.md](DATA-SECURITY.md).
