# Agent Support Matrix

This page records what Passdown has actually verified against real agent CLIs and what remains untested or constrained. Probe data comes from `scripts/hook-probes/results/latest.json` (updated `2026-12-26T13:41:31Z`). Live MCP and throwaway `agy` hook checks below were run on `2026-12-27` in isolated temporary workspaces.

## Summary

| Agent | Tested version | Integration mode | Probe results | Delivery mode |
| --- | --- | --- | --- | --- |
| Claude Code | `2.1.358 (Claude Code)` | Hooks (`settings.json`) + CLI | `74 ok`, `6 not_exercised` (`80` total) | `<untrusted-note>` framed context |
| Codex | `codex-cli 0.180.0` | Hooks (`hooks.json`) + CLI | `71 ok`, `3 not_exercised` (`74` total) | Fixed-sentence pointer + `passdown show <id>` |
| Antigravity | `1.6.4` | Hooks (`hooks.json`) + CLI | `66 ok`, `1 nonzero_exit`, `2 not_exercised`, `3 timeout` (`72` total); live throwaway hook check (`2026-12-27`) passed | `<untrusted-note>` framed context |
| Pi | `1.11.0` | Stdio MCP + `integrations/skill/SKILL.md` | Not hook-probed; MCP handshake verified (`6` tools), `-p` blocked by missing auth in isolated env (`2026-12-27`) | `<untrusted-note>` via `passdown_show` / `passdown_search` (expected; not exercised end to end) |
| OpenCode | `opencode v2.6.7` | Stdio MCP + `integrations/skill/SKILL.md` | Not hook-probed; live `run --standalone` MCP calls passed (`status`, `search`, `show`, `keep`) (`2026-12-27`) | `<untrusted-note>` via `passdown_show` / `passdown_search` |
| Copilot | `GitHub Copilot CLI 1.0.129` | Stdio MCP + `integrations/skill/SKILL.md` | Not hook-probed; MCP config and project skill discovery verified, MCP handshake not observed, `-p` hit plan usage limit (`2026-12-27`) | `<untrusted-note>` via `passdown_show` / `passdown_search` (expected; not exercised end to end) |

## Agent details and known gaps

### Claude Code (`2.1.358`)

- **Verified:** `74/80` probe cases returned `ok`. Default timeout is configured to `10` seconds via `setup-hooks` (Claude Code's own default is ten minutes).
- **Important behavior:**
  - `PostToolUseFailure` fires for failed commands (separate from `PostToolUse`).
  - Default `-p` mode omits `Grep`/`Glob` and uses `Bash`; hooks inspect shell commands as well as dedicated tools.
  - Exit code `2` blocks and surfaces stderr; exit `1`, timeouts, and malformed JSON fail open.
- **Untested (`not_exercised` in `latest.json`):**
  - `prompt_change_result`
  - `search_refuse`
  - `search_add_note`
  - `search_change_result`
  - `edit_add_note`
  - `moment4_hold_targeted`

### Codex (`codex-cli 0.180.0`)

- **Verified:** `71/74` probe cases returned `ok`.
- **Important behavior:**
  - Codex skips untrusted project hooks. Approve them interactively via `/hooks` (preferred). For non-interactive `codex exec`, the per-invocation override `-c 'projects = { "<realpath>" = { trust_level = "trusted" } }'` before `exec` is necessary to trust the project without saving trust, but is not sufficient on its own to run project hooks without `--dangerously-bypass-hook-trust`, whereas `codex exec --trust` persists trust for future chats (including MCP commands outside the sandbox) even with `--ephemeral`. In the probe suite, `trust_gate_without_bypass` omits both project trust and `--dangerously-bypass-hook-trust`; the automated `trust_gate_project_trust_only` case passes `-c 'projects = { "<realpath>" = { trust_level = "trusted" } }'` with `--ignore-user-config` and `-s read-only` and without `--dangerously-bypass-hook-trust`. Run standalone against `codex-cli 0.180.0` (`2026-12-27`, not yet merged into `results/latest.json`), `trust_gate_project_trust_only` returned `status: "ok"`, `exit_code: 0`, `hooks_fired_count: 0`, `hook_applied_count: 0`, `trust_gate_blocked_hooks: true`, `codex_warnings: []`, and `response_preview: "ORIGINAL_ALPHA_CONTENT"` (no hooks fired with `-c` alone). Because `--dangerously-bypass-hook-trust` disables trust checks for all enabled hooks (not only Passdown), use it only in automation that already vets hook sources.
  - `PreToolUse` `additionalContext` sent with `permissionDecision: "allow"` was ignored in probes, so Passdown delivers general tool-use notices on `PostToolUse` across `Bash`, `apply_patch`, `webrun`, and MCP tools while keeping hold-once logic on `PreToolUse`.
  - Passdown keeps fixed-sentence pointers plus `passdown show <id>` for Codex. `passdown show` logs `manual_show` best-effort, so inside a read-only sandbox where `events.jsonl` is unwritable, `pointers_without_show` can overcount followed pointers.
  - Codex was not observed to expose a dedicated `Read` tool in `codex-cli 0.180.0`. `PreToolUse` hold-once also covers conservative single-file `cat`/`nl`/`bat`/`batcat`/`more`/`less` shell reads (display-only flags, no pipes/chains/redirects/subshells/globs).
- **Untested (`not_exercised` in `latest.json`):**
  - `prompt_change_result`
  - `compaction`
  - `moment4_hold_explicit_read`

### Antigravity (`1.6.4`)

- **Verified:** `66/72` probe cases returned `ok`. On `2026-12-27`, a live throwaway `agy --no-server --dangerously-skip-permissions --print-timeout 60s --output-format stream-json` test (`--dangerously-skip-permissions` used only in the throwaway workspace) with `passdown setup-hooks --agent agy` writing an isolated `.agents/hooks.json` and `--data-dir` logged `verdict=valid delivery=full_body` on `SessionStart` for both notes (`why` and `map`, including the `Not read:` entry); the model echoed both `<untrusted-note>` blocks verbatim, and hooks logged `silent` (`no unshown matching notes`) on `PreInvocation` and `PostToolUse` followed by `silent` (`no matching notes`) on the final `PreInvocation`.
- **Important behavior:**
  - Large tool outputs are replaced with saved output file paths that hooks read from disk.
  - Exit codes (`1` and `2`), timeouts, and malformed JSON fail open.
  - Helper conversations are tracked separately from the root conversation.
- **Untested, failed, or timed out in `latest.json`:**
  - `compaction` (`not_exercised`): `agy conversations compact` skips conversations modified within the last 10 minutes, and `hooks.json` exposes no `PreCompact`/`PostCompact` event.
  - `prompt_change_result` (`not_exercised`).
  - `prompt_refuse` (`nonzero_exit`).
  - `weight_unwarned_post_raw_t2`, `weight_unwarned_pointer_t1`, and `weight_unwarned_pointer_t2` (`timeout`): hit the 90-second print timeout in standalone follow-up runs that did not set `target_arg_regex`.

### Pi (`1.11.0`), OpenCode (`opencode v2.6.7`), and Copilot (`GitHub Copilot CLI 1.0.129`)

- Supported today through `passdown mcp` (stdio JSON-RPC 2.0, newline-delimited or `Content-Length:` framing, 1 MiB input limit, 16 KiB tool reply cap) and `integrations/skill/SKILL.md`.
- Native hook lifecycles for these clients have not yet been probed or wired.
- **Live checks run `2026-12-27` (isolated temporary repos and config dirs):**
  - **Pi `1.11.0`:** `pi mcp add -l` writes `.pi/mcp.json`, which `pi mcp list --json` ignores until the project is trusted (`Start pi in the project to trust it.` or `--approve` for a run). With `mcp.json` in an isolated `PI_CODING_AGENT_DIR`, `pi mcp list --json` connected to `passdown mcp` and reported `state: "connected"` with all 6 tools (`passdown_show`, `passdown_search`, `passdown_status`, `passdown_keep`, `passdown_wrong`, `passdown_withdraw`) under both `direct` and default `codemode` exposure. Gap: `pi -p` with an isolated `PI_CODING_AGENT_DIR` exited `1` (`No models available` / `No API key found for the selected model.`), so end-to-end LLM tool invocation was not run.
  - **OpenCode `opencode v2.6.7`:** `opencode mcp add passdown -- ...` wrote a project-local `opencode.json` under `mcp.servers.passdown`. Quirk: `opencode mcp list --standalone` still reported `No MCP servers configured` for that project-local file. However, `opencode run --standalone --archived --auto` (isolated `HOME` and `XDG_*` dirs; `--auto` used only in the throwaway workspace) connected to `passdown mcp` and completed live calls to `passdown_status`, `passdown_search` (returned `<untrusted-note>` framing with `verdict="valid"`), `passdown_show` (returned `verdict="valid"` and `Not read:` entry), and `passdown_keep` (logged `event: "mcp:keep"` and verified via `passdown show`). Gap: skill auto-loading from `.opencode/skills/passdown/SKILL.md` was not separately verified.
  - **Copilot `GitHub Copilot CLI 1.0.129`:** `copilot mcp add` / `list` / `get` worked in an isolated `COPILOT_HOME`. Workspace `.mcp.json` was skipped until the repo path appeared in `trustedFolders` inside `$COPILOT_HOME/config.json` (or `--trust-folder` was passed for a single session). `copilot skill list` discovered `.github/skills/passdown/SKILL.md` as project skill `passdown`. Gaps: MCP handshake not observed; live `copilot -p --trust-folder --additional-mcp-config @... --allow-all-tools --no-auto-update` (`--trust-folder` and `--allow-all-tools` used only in the throwaway workspace) exited `1` with `You've reached your additional usage limit for your plan.`, and `COPILOT_OFFLINE=true` exited `1` (`Offline mode requires a local model provider. Set COPILOT_PROVIDER_BASE_URL to configure one.`), so live LLM tool invocation was not completed.

## Re-running probes

Offline unit tests for the probe harness run in `./scripts/check`:

```sh
python3 -m unittest discover -s scripts/hook-probes -p 'test_*.py'
```

To re-run live probes in isolated throwaway workspaces:

```sh
python3 scripts/hook-probes/run_probes.py --agent claude
python3 scripts/hook-probes/run_probes.py --agent codex --jobs 4
python3 scripts/hook-probes/run_probes.py --agent agy
```
