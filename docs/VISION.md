# Vision

Passdown exists so coding agents stop relearning the same lessons, hitting the same dead ends, and obeying stale prose that disagrees with the repository. Its core thesis is simple: **cross-agent memory must be checked against live code and evidence before injection, dropping broken, stale, expired, or wrong notes to pointers only (with explicit warnings on unchecked commands and changed-file intact sections).**

## Why Passdown exists

Teams and solo builders routinely watch agents repeat mistakes across sessions and across tools (Claude Code, Codex CLI, Antigravity, Pi, OpenCode, and MCP-capable editors). Static instruction files (`AGENTS.md`, `CLAUDE.md`) help with universal build commands, yet growing them into repo overviews inflates inference cost and rots silently. Conversely, unverified auto-memory dumps turn one outdated note or poisoned thread into a persistent cross-session trap.

Passdown splits the problem into two decoupled layers:

- A **deterministic offline verification core (`src/`)** that pins notes to verbatim quotes, SHA-256 hashes, `.rs`/`.go` symbols, Markdown sections, git tree hashes for commands, and expiry dates inside a tiny Rust binary with zero network calls and zero subprocess spawns.
- An **opt-in outer workflow plane (`integrations/`)** that removes manual capture friction by drafting proposals asynchronously from git history, session traces, and PR activity while routing every proposal through the exact same offline verifier and human triage gate.

## Empirical research grounding

Published 2025 to 2026 research points away from both extremes (bloated static prose and unverified passive auto-memory) and toward hybrid memory hygiene: low-friction capture paired with deterministic applicability checks, fail-closed suppression, and trust-tier isolation.

| Study / source | Scope | Core finding | Passdown implication |
| --- | --- | --- | --- |
| ETH Zurich and LogicStar, *Evaluating AGENTS.md* (`arXiv:2602.11988`, 2026) | SWE-bench Lite (300 tasks) and `AGENTbench` / `CTXbench` (138 tasks, 12 repos) | LLM-generated context files lowered success by about 0.5% to 3%; developer-written files gained `+2.4%` (`p = 21%`), while inference cost rose more than 20% (~19% dev-written, ~20% to 23% LLM-generated) and steps rose `2.45` to `3.92`. | Keep static files lean and deliver targeted warnings just in time rather than loading repo overviews on every turn. |
| Xu and Wu, *Stale instruction files override the code* (`arXiv:2610.30571`, Oct 2026) | 40 Python projects, 320 runs on Claude Code and Codex CLI | Agents obeyed stale rules in `90.1%` of choices (Claude noted the conflict in `79/80` runs yet complied; Codex rewrote working code in `20/80` runs, breaking tests in `17/20`). One code-precedence sentence lifted code adherence from `4.2%` to `91.4%` and test pass rate from `89.4%` to `100%`. | Include the code-precedence sentence in `AGENTS.md`, and verify notes deterministically because prompt rules still leave non-compliance and cannot check non-code facts (`why`, `dont`, commands). |
| *DreamBench-SWE* (`arXiv:2608.20664`, Aug 2026) | Multi-session SWE benchmark (v2.1 audit: 360 work units, 720 cells) | No-memory passed `11.67%` (`21/180`); deterministic verbatim event memory hit `45.56%` (`82/180`); typed-plus-raw hit `~46.11%`; best pinned literal-storage Mem0 reached `53.89%` (`97/180`). Dominant failures were stale fact poisoning, overgeneralization, and uncritical reuse. | External memory yields large gains when history is non-inferable, yet staleness and applicability hygiene dominate failure modes. |
| *MemoryArena* (`arXiv:2602.16313`, Feb 2026) | Interdependent multi-session agentic tasks across four domains | Agents strong on static Q&A benchmarks degraded sharply when early memory errors cascaded across dependent sessions; structured distillation beat unstructured RAG. | Structured, verified records beat raw transcript dumps whenever agent actions compound. |
| *ContextWeave* (`arXiv:2608.04830`, Aug 2026) | 1,005 executable tasks from 14 real multi-month workflows | Actionable, experience-rich memory outperformed generic summaries while making models *more* vulnerable to misleading or contradictory recall. | Rich memory raises both ceiling and blast radius; verification before injection is the real bottleneck. |
| *AFTER* (`arXiv:2606.23127`, June 2026) and *SEEM²* (Sept 2026) | Enterprise procedural tasks (AFTER: 382 tasks, 6 roles, 22 skills) | One refinement round lifted AFTER accuracy by `+3.7` to `+6.7` points; multi-model traces generalized better (`73.1%` cross-model accuracy). SEEM² refines reuse eligibility using test and compiler feedback loops. | Treat procedural notes as software artifacts refined from feedback across multiple agent harnesses. |
| *Sleep-Time Compute* (UC Berkeley / Letta, Apr 2025) | Background consolidation during idle time | Decoupling deduplication, abstraction, and pruning from the live hot path cuts live latency and lets stronger models consolidate traces asynchronously. | Separate fast offline hot-path verification from async sleep-time proposal drafting. |
| *OWASP ASI06*, *CVE-2026-59705*, and *MINJA* (`arXiv:2503.03704`) | Persistent memory poisoning, missing-auth flaw (CVSS 9.8) in Mem0 `openmemory/api`, query-only poisoning | Shared persistent memory turns one poisoned PR, comment, or turn into lateral compromise because agents trust persisted memory more than user prompts. | Treat every stored note as untrusted historical evidence, enforce provenance, scan before write, and isolate trust tiers. |

> **Evidence caveat.** Exact per-model rows for `arXiv:2602.11988`, the exact quoted sentence and headline rates for `arXiv:2610.30571`, the `SEEM²` summary, and the `OWASP ASI06` / `CVE-2026-59705` details rely on secondary or web summaries reviewed on December 30, 2026, rather than full primary-PDF/advisory audits. Secondary contrasts reported in `DreamBench-SWE` were non-confirmatory after Holm correction. Local Passdown measurements live in [BENCHMARK.md](BENCHMARK.md) and [BENCHMARK_V2.md](BENCHMARK_V2.md).

## Competitive positioning

Reviewing late-2026 products (from public announcements and search summaries as of December 30, 2026) shows a clear gap between cloud convenience and offline, cross-agent verification:

| Product / approach | Strength | Gap Passdown targets |
| --- | --- | --- |
| **GitHub Copilot Memory and Dreaming** | Code-cited repo memories validated against live branches, automatic pruning, and background Dreaming PRs for drifted instruction files. | Cloud-only and locked to GitHub and Copilot clients; no offline CLI verifier, no cross-agent delivery to Claude Code or Codex, no documented pre-write secret scanner. |
| **Claude Code Auto Memory, Auto-Dream, and Projects** | Low-friction local capture, REM-style deduplication keeping `MEMORY.md` compact, and cloud project sharing. | Locked to Claude; no deterministic cross-branch code-quote or command tree-hash checking. |
| **Cursor (retreat from automatic Memories)** | Removed automatic Memories in v2.1 (Nov 2025) in favor of explicit `.mdc` rules and Team Rules; Bugbot earns trust by optimizing for low noise over high recall. | Validates that unverified auto-captured prose collides with explicit rules and erodes developer trust. |
| **Unblocked MCP and Greptile** | Strong ingestion of external team "why" (PR reviews, Linear, Jira, Slack, Notion/Confluence) served to MCP agents; Greptile also offers self-hosted and air-gapped deployment options. | Black-box synthesis without Passdown's deterministic offline quote/hash drift gate, local CLI hook loop, or cross-agent plain-file notes; naive PR-review mining risks noise unless filtered tightly to substantive human decisions. |
| **Mem0 and Graphiti** | Broad memory APIs and bi-temporal graphs (`Graphiti` over Neo4j/FalkorDB/Neptune). | Mem0 removed local `openmemory/` after `CVE-2026-59705`; neither ties notes to offline working-tree hashes, CI diff guards, or zero-network verification. |

### The four anti-Swimm rules

Earlier code-coupled documentation tools (Swimm, CodeTour, Stepsize) taught a hard adoption lesson: engineers abandon tools that slow down active coding, shatter during routine refactors, or break builds over stale prose. Passdown adopts four guardrails:

1. **No hot-path manual authoring burden.** Developers should not have to juggle multi-flag CLI commands mid-task. Async drafting (`integrations/dreamer/`) proposes grounded notes from real commits and traces so humans spend seconds approving, skipping, or dismissing staged drafts in `passdown inbox` (in-place draft editing is not currently implemented) or reviewing a PR.
2. **Non-blocking PR nudges over broken builds.** `passdown pr-check` exits `1` on broken, stale, wrong, or corrupt notes by default; pass `--warn-only` to suppress non-zero exit codes in advisory CI (it does not post PR comments or suggested refresh diffs). The separate `integrations/github-actions/passdown-dream-pr.yml` workflow uploads read-only proposal markdown and envelopes as a workflow artifact. Under guard checks, only guards explicitly promoted by the team block merges.
3. **Symbol-level anchoring and auto-drafted refresh proposals over whole-file churn.** Pinning notes to language symbols (`.rs` and `.go` today) avoids noise from unrelated edits in multi-thousand-line files, while automated refresh/retire drafts replace copy-paste maintenance.
4. **Strict `<untrusted-note>` trust-tier isolation.** External extractions (commit summaries, transcripts, PR comments, future connectors) always enter as `untrusted_draft`, pass fail-closed secret/PII scanning (`new_note` and `refresh_note` enforce quote and source hash verification; `retire_note` permits an absent quote and records the target note's current verdict without requiring it to be valid), require explicit human promotion to active private or team-shared notes, and still render wrapped in `<untrusted-note>` tags as historical evidence rather than instructions.

## Two-plane product vision

Passdown rejects the pure hosted cloud SaaS model (Path 4), which sacrifices offline speed, branch-level truth checking, air-gap trust, and vendor neutrality to compete head-on with GitHub and Unblocked on their strongest terrain. Instead, Passdown follows a staged two-plane design with an optional third-party-facing control plane:

1. **Inner deterministic core (`src/`, shipped in `mattpjohnston/passdown`).** Offline, zero-network, zero-subprocess Rust binary. Runs truth verification, secret/PII scanning, Tier-1 hooks, Tier-2B blind-prompt BM25+ recall, `--symbol` anchoring, `draft`, `inbox`, `pr-check`, `guard`, and stdio MCP.
2. **Opt-in outer workflow plane (`integrations/`, shipped alongside the CLI).** Zero-server companion tools outside `src/` using your own `claude`/`codex` CLI (`integrations/dreamer/`), non-blocking GitHub Actions (`integrations/github-actions/`), and planned zero-infra private Git sync (`passdown-sync` in Path 2 Milestone 2).
3. **Optional Path 3 commercial team control plane (`passdown-cloud`, separate repository).** Only warranted once real multi-team demand exceeds private Git sync. Adds a hosted Team Web Inbox, RBAC/SSO/SCIM, org-wide search, immutable compliance audit logs, and external decision connectors (GitHub PR threads, Linear, Slack, Jira) while leaving `src/` and the core CLI binary 100% offline forever and keeping Git-committed `.passdown/notes/*.md` as the canonical source of truth. (Optional tools in `integrations/` and planned `passdown-sync` live outside `src/`.) Canceling the hosted tier leaves every repository working offline with zero vendor lock-in.

## Design principles and standalone boundaries

- **Verify before inject.** Broken, stale, expired, or wrong notes drop to pointers only so agents check live source code instead of following outdated prose. Two explicit exceptions retain the note body and remain deliverable to Claude Code and Antigravity (Codex hooks stay pointers-only): command notes without recorded claims yield `UncheckedHow`, and `script:` + `how` notes or `.md` notes with an intact `--section` whose file changed yield `FileChangedSince` with explicit warnings.
- **No single-harness lock-in.** Hooks target Claude Code, Antigravity, and Codex CLI; stdio MCP and [integrations/skill/SKILL.md](../integrations/skill/SKILL.md) cover other MCP-capable agents without tying Passdown to one vendor.
- **No mandatory server, account, or model key.** Every core workflow works locally in an isolated network namespace. Optional LLM drafting runs strictly outside `src/` with caller-supplied credentials.
- **Fail open on sessions, fail closed on safety.** Hook errors never stall an agent session; secret hits, symlink escapes, corrupt state, and broken, stale, expired, or wrong notes fail closed (while `UncheckedHow` and `FileChangedSince` remain explicitly warned rather than suppressed).
- **Single-owner coexistence.** Passdown stores only verifiable, drift-detectable facts (`why`, `dont`, `how` commands, `map` notes, branch `handoff` notes). Static commands stay in `AGENTS.md` and personal style stays in native agent memory. See [COEXISTENCE.md](COEXISTENCE.md).
- **Evidence separated from hypotheses.** Local benchmarks, empirical spikes, web-verified specs, and commercial hypotheses are labeled distinctly across docs.

Related docs: [ARCHITECTURE.md](ARCHITECTURE.md), [ROADMAP.md](ROADMAP.md), [COEXISTENCE.md](COEXISTENCE.md), [DATA-SECURITY.md](DATA-SECURITY.md), and [AGENT-SUPPORT.md](AGENT-SUPPORT.md).
