# Agent Support Matrix

This page records what Passdown has actually verified against real agent CLIs and what remains untested or constrained. Probe data comes from `scripts/hook-probes/results/latest.json`, updated `2026-12-29T19:12:07Z` for Codex. Claude Code and Antigravity entries in `latest.json` are unchanged from `2026-12-25`. Live MCP and throwaway `agy` hook checks below were run on `2026-12-27`, and Antigravity `1.6.5` compaction docs plus Pi `1.12.0` / OpenCode `v2.7.0` native extension and plugin probes were run on `2026-12-29` in isolated temporary workspaces.

## Summary

| Agent | Tested version | Integration mode | Probe results | Delivery mode |
| --- | --- | --- | --- | --- |
| Claude Code | `2.1.358 (Claude Code)` | Hooks (`settings.json`) + CLI | `74 ok`, `6 not_exercised` (`80` total) | `<untrusted-note>` framed context |
| Codex | `codex-cli 0.180.0` | Hooks (`hooks.json`) + CLI | `72 ok`, `3 not_exercised` (`75` total) | Fixed-sentence pointer + `passdown show <id>` |
| Antigravity | `1.6.5` (`latest.json` from `1.6.4`) | Hooks (`hooks.json`) + CLI | `66 ok`, `1 nonzero_exit`, `2 not_exercised`, `3 timeout` (`72` total on `1.6.4`); live throwaway hook check (`2026-12-27`, `1.6.4`) passed; `1.6.5` docs & CLI re-checked (`2026-12-29`) | `<untrusted-note>` framed context |
| Pi | `1.12.0` (MCP check on `1.11.0`) | Stdio MCP + `integrations/skill/SKILL.md` | MCP handshake verified on `1.11.0` (`6` tools, `2026-12-27`); extension loader & trust-gate probed on `1.12.0` (`2026-12-29`), `-p` blocked by missing auth in isolated env | `<untrusted-note>` via `passdown_show` / `passdown_search` (expected; not exercised end to end) |
| OpenCode | `opencode v2.7.0` (MCP check on `v2.6.7`) | Stdio MCP + `integrations/skill/SKILL.md` | Live `run --standalone` MCP calls passed on `v2.6.7` (`2026-12-27`); live v2 plugin probe passed on `v2.7.0` (`execute.before` hold-once & `execute.after` content append, `2026-12-29`) | `<untrusted-note>` via `passdown_show` / `passdown_search` |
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

- **Verified:** `72/75` probe cases returned `ok`.
- **Important behavior:**
  - Codex skips untrusted project hooks. Approve them interactively via `/hooks`, which is the preferred path. For non-interactive `codex exec`, `-c 'projects = { "<realpath>" = { trust_level = "trusted" } }'` before `exec` trusts the project without saving trust. That override alone does not run project hooks without `--dangerously-bypass-hook-trust`. By contrast, `codex exec --trust` persists trust for future chats, including MCP commands outside the sandbox, even with `--ephemeral`. In `results/latest.json`, `trust_gate_without_bypass` omits both project trust and `--dangerously-bypass-hook-trust`. The `trust_gate_project_trust_only` case passes that `-c` override with `--ignore-user-config` and `-s read-only`, and omits `--dangerously-bypass-hook-trust`. Against `codex-cli 0.180.0`, `trust_gate_project_trust_only` returned `status: "ok"`, `exit_code: 0`, `hooks_fired_count: 0`, `hook_applied_count: 0`, `trust_gate_blocked_hooks: true`, `codex_warnings: []`, and `response_preview: "ORIGINAL_ALPHA_CONTENT"`. No hooks fired with `-c` alone. Because `--dangerously-bypass-hook-trust` disables trust checks for all enabled hooks, use it only in automation that already vets hook sources.
  - `PreToolUse` `additionalContext` sent with `permissionDecision: "allow"` was ignored in probes, so Passdown delivers general tool-use notices on `PostToolUse` across `Bash`, `apply_patch`, `webrun`, and MCP tools while keeping hold-once logic on `PreToolUse`.
  - Passdown keeps fixed-sentence pointers plus `passdown show <id>` for Codex. `passdown show` logs `manual_show` best-effort, so inside a read-only sandbox where `events.jsonl` is unwritable, `pointers_without_show` can overcount followed pointers.
  - Codex was not observed to expose a dedicated `Read` tool in `codex-cli 0.180.0`. `PreToolUse` hold-once also covers conservative single-file `cat`/`nl`/`bat`/`batcat`/`more`/`less` shell reads (display-only flags, no pipes/chains/redirects/subshells/globs).
- **Untested (`not_exercised` in `latest.json`):**
  - `prompt_change_result`
  - `compaction`
  - `moment4_hold_explicit_read`

### Antigravity (`1.6.5`; probe suite recorded on `1.6.4`)

- **Verified:** `66/72` probe cases returned `ok` on `1.6.4`. On `2026-12-27`, a live throwaway `agy --no-server --dangerously-skip-permissions --print-timeout 60s --output-format stream-json` test (`--dangerously-skip-permissions` used only in the throwaway workspace) with `passdown setup-hooks --agent agy` writing an isolated `.agents/hooks.json` and `--data-dir` logged `verdict=valid delivery=full_body` on `SessionStart` for both notes (`why` and `map`, including the `Not read:` entry); the model echoed both `<untrusted-note>` blocks verbatim, and hooks logged `silent` (`no unshown matching notes`) on `PreInvocation` and `PostToolUse` followed by `silent` (`no matching notes`) on the final `PreInvocation`.
- **Re-checked on `1.6.5` (`2026-12-29`):**
  - Built-in `hooks.json` documentation still lists only `SessionStart`, `PreToolUse`, `PostToolUse`, `PreInvocation`, `PostInvocation`, and `Stop`. No `PreCompact` or `PostCompact` event exists.
  - `agy conversations compact --help` still exposes only offline idle-conversation maintenance flags (`--delete-backups`, `--dry-run`, `--undo`, `-y`/`--yes`).
- **Important behavior:**
  - Large tool outputs are replaced with saved output file paths that hooks read from disk.
  - Exit codes (`1` and `2`), timeouts, and malformed JSON fail open.
  - Helper conversations are tracked separately from the root conversation.
- **Untested, failed, or timed out in `latest.json` (`1.6.4`):**
  - `compaction` (`not_exercised`): `agy conversations compact` shrinks idle conversations only, and `hooks.json` exposes no `PreCompact`/`PostCompact` event in `1.6.5`.
  - `prompt_change_result` (`not_exercised`).
  - `prompt_refuse` (`nonzero_exit`).
  - `weight_unwarned_post_raw_t2`, `weight_unwarned_pointer_t1`, and `weight_unwarned_pointer_t2` (`timeout`): hit the 90-second print timeout in standalone follow-up runs that did not set `target_arg_regex`.

### Pi (`1.12.0`), OpenCode (`opencode v2.7.0`), and Copilot (`GitHub Copilot CLI 1.0.129`)

- Supported today through `passdown mcp` (stdio JSON-RPC 2.0, newline-delimited or `Content-Length:` framing, 1 MiB input limit, 16 KiB tool reply cap) and `integrations/skill/SKILL.md`.
- Neither Pi `1.12.0` nor OpenCode `v2.7.0` uses declarative JSON `hooks.json` command hooks; both execute in-process JS/TS extensions or plugins.

#### Pi (`1.12.0`) — native extension lifecycle (`pi.on(...)`)

- **No declarative JSON command hooks:** installed `@earendil-works/pi-coding-agent` `1.12.0` docs list no `hooks.json`, `PreToolUse`, or `PostToolUse` command-hook config.
- **Extension discovery & trust gate (verified `2026-12-29` in isolated `PI_CODING_AGENT_DIR`):**
  - Locations: `~/.pi/agent/extensions/*.ts|*.js`, `~/.pi/agent/extensions/*/index.ts|index.js`, `package.json` with `pi.extensions`, `.pi/extensions/...` (same layouts, one level deep), or `settings.json` `extensions` / `packages`.
  - Project-local `.pi/extensions/probe.ts` did **not** load under default untrusted `pi -p --no-session` or `--no-approve` (`0` events fired).
  - With `--approve` (one-run override) or explicit `-e <path>` (even alongside `--no-approve`), Pi loaded the extension and fired `module_top_level`, `factory_init` (`hasOn: true`, 36 `ExtensionAPI` methods), `session_start`, and `session_shutdown` before exiting `1` on missing auth (`No models available` / `No API key found for the selected model.`).
  - Documented non-interactive trust rule (`docs/security.md`): print, JSON, and RPC modes cannot show the interactive trust prompt, so saved decisions (`~/.pi/agent/trust.json`), `--approve`, or `defaultProjectTrust: "always"` are required for project-local extensions.
- **Documented lifecycle events (`docs/extensions.md` and `docs/compaction.md`):**
  - `session_start`: fires with `reason` (`"startup" | "reload" | "new" | "resume" | "fork"`).
  - `before_agent_start`: fires before a run starts (`messageType: "user" | "custom"`). Returning `{ message: { customType, content, display } }` appends a persistent custom message to the session. For prompt edits, `docs/extensions.md` advises mutating `event.systemPromptOptions.sections`, `selectedTools`, or `promptGuidelines` (diffed and patched in place on models supporting mid-conversation system messages). Returning `systemPrompt` or setting `forceSystemPrompt` replaces the whole leading system prompt, causing a cache miss when it changes; `docs/settings.md` also documents `notices.reasoningDrops` for providers that drop reasoning items after a prefix mismatch (such as OpenAI reasoning items) or Anthropic thinking blocks during recovery.
  - `tool_call`: runs before tool execution; `event.input` is mutable and returning `{ block: true, reason?, terminate? }` blocks the call (suitable for hold-once).
  - `tool_result`: chains like middleware and accepts partial patches (`content`, `details`, `structuredContent`, `isError`, `usage`). Note: replacing `content` without returning `structuredContent` drops `structuredContent`.
  - `session_before_compact` / `session_compact` / `session_compact_failed`: cover manual (`/compact`), threshold, and overflow compactions; `session_before_compact` can cancel or supply a custom summary.
- **MCP check (`1.11.0`, `2026-12-27`):** `pi mcp add -l` writes `.pi/mcp.json`, which `pi mcp list --json` ignores until the project is trusted (`Start pi in the project to trust it.` or `--approve` for a run). With `mcp.json` in an isolated `PI_CODING_AGENT_DIR`, `pi mcp list --json` connected to `passdown mcp` and reported `state: "connected"` with all 6 tools (`passdown_show`, `passdown_search`, `passdown_status`, `passdown_keep`, `passdown_wrong`, `passdown_withdraw`) under both `direct` and default `codemode` exposure.
- **Remaining gap:** end-to-end LLM tool invocation and runtime firing of `before_agent_start`, `tool_call`, `tool_result`, and `session_compact` remain blocked in isolated `PI_CODING_AGENT_DIR` by missing provider auth.

#### OpenCode (`opencode v2.7.0`) — native plugin lifecycle

- **No declarative JSON command hooks:** `opencode debug config --standalone`, `opencode plugin --help`, and OpenCode v2 docs expose only in-process JS/TS plugins (npm/git or `.opencode/plugins/`), with no `hooks.json` command-hook config.
- **v2 plugin shape & discovery (verified `2026-12-29` in isolated `HOME`, `XDG_*`, and `TMPDIR`):**
  - OpenCode v2 plugins use `export default { id, async setup(ctx) { ... } }` (or `Plugin.define(...)` from `@opencode/plugin`) and `opencode.json` uses `"plugins"` (array) pointing to packages or plugin directories, replacing v1's `"plugin"` key and object-return factory signature.
  - Project-local `.opencode/plugins/probe/index.js` was discovered and imported at top level during `opencode plugin list --standalone --print-logs --log-level debug` (logging `msg="loading plugin"`), **even though stdout printed `No plugins found`**. `setup(ctx)` ran during `opencode run --standalone`, not during `plugin list`.
  - Standalone `.opencode/plugins/*.js` and `*.ts` files were not imported during `plugin list --standalone`, but were imported at top level during `opencode run --standalone`.
  - **No project-trust gate:** `opencode run --standalone --archived` (without `--auto`) loaded `.opencode/plugins/probe/index.js` and invoked `setup(ctx)`.
  - `setup(ctx)` exposed `tool` (`hook`, `list`, `reload`, `transform`), `session` (`compact`, `context`, `hook`, `instructions`, `synthetic`, ...), and `event` (`subscribe`).
- **Live single-turn tool hook probe (`opencode run --standalone --archived --auto`, `2026-12-29`):**
  - OpenCode's default free model executed in the isolated environment without global credentials.
  - `ctx.tool.hook("execute.before", async (event) => ...)`: event carried `["agent","codemode","id","info","input","messageID","sessionID","tool"]` with `input: { path }` for `read`. Throwing `new Error(...)` blocked the `read` call and surfaced the error message to the model, which retried `read alpha.txt` and succeeded (hold-once verified live).
  - `ctx.tool.hook("execute.after", async (event) => ...)`: event carried `["agent","codemode","id","info","input","messageID","result","sessionID","status","tool"]` (`hasResult: true`, `hasOutput: false` — v2 uses `event.result`, not v1 `output`). `event.result` had keys `["content","metadata","output"]` with `content` as an array of `{ type, text }` objects. Appending `{ type: "text", text: ... }` to `event.result.content` reached the model verbatim.
  - `ctx.session.hook("compaction", async (event) => ...)`: registered without error, but compaction was not triggered in a single-turn run. Compaction hook payload fields and runtime firing were not observed directly in this probe.
  - `ctx.event.subscribe`: confirmed as a 1-argument function returning an object; the callback passed in the probe did not receive events during the short run (event subscription shape needs verification before relying on `session.compacted`).
- **MCP check (`opencode v2.6.7`, `2026-12-27`):** `opencode mcp add passdown -- ...` wrote a project-local `opencode.json` under `mcp.servers.passdown`. Quirk: `opencode mcp list --standalone` still reported `No MCP servers configured` for that project-local file. However, `opencode run --standalone --archived --auto` (isolated `HOME` and `XDG_*` dirs; `--auto` used only in the throwaway workspace) connected to `passdown mcp` and completed live calls to `passdown_status`, `passdown_search` (returned `<untrusted-note>` framing with `verdict="valid"`), `passdown_show` (returned `verdict="valid"` and `Not read:` entry), and `passdown_keep` (logged `event: "mcp:keep"` and verified via `passdown show`).
- **Remaining gaps:** uncaught `execute.before` errors fail closed (blocking the tool call, as exercised by the hold-once probe), so a Passdown OpenCode adapter must catch its own errors to fail open; `execute.after` throw behavior, timeout behavior for slow `execute.before` / `execute.after` hooks, runtime `session.compaction` firing, `event.subscribe` consumer shape, and skill auto-loading from `.opencode/skills/passdown/SKILL.md` were not exercised.

#### Copilot (`GitHub Copilot CLI 1.0.129`, checked `2026-12-27`)

- `copilot mcp add` / `list` / `get` worked in an isolated `COPILOT_HOME`. Workspace `.mcp.json` was skipped until the repo path appeared in `trustedFolders` inside `$COPILOT_HOME/config.json` (or `--trust-folder` was passed for a single session). `copilot skill list` discovered `.github/skills/passdown/SKILL.md` as project skill `passdown`.
- Gaps: MCP handshake not observed; live `copilot -p --trust-folder --additional-mcp-config @... --allow-all-tools --no-auto-update` (`--trust-folder` and `--allow-all-tools` used only in the throwaway workspace) exited `1` with `You've reached your additional usage limit for your plan.`, and `COPILOT_OFFLINE=true` exited `1` (`Offline mode requires a local model provider. Set COPILOT_PROVIDER_BASE_URL to configure one.`), so live LLM tool invocation was not completed.

## Adapter Go / No-Go Decision

**Decision: No-Go for adding `pi` or `opencode` to Rust `passdown setup-hooks` declarative JSON command-hook wiring.**

Neither Pi `1.12.0` nor OpenCode `v2.7.0` supports declarative JSON `hooks.json` command hooks. Both execute in-process JavaScript/TypeScript extensions or plugins inside the agent runtime, so wiring them through `setup-hooks` as JSON command entries would not work. Keep Pi, OpenCode, and Copilot on `passdown mcp` + `integrations/skill/SKILL.md` for now.

Revisit with dedicated JS/TS adapter packages only when real usage shows MCP + skill recall misses important notes or hold-once checks (or if an agent later ships declarative JSON command hooks):

- **Recommended Pi adapter shape:** `integrations/pi/` TypeScript extension calling `passdown hook`, using `before_agent_start` (`{ message }` or `systemPromptOptions.sections` patching, never full `systemPrompt` replacement), `tool_call` (`{ block: true, reason }`), `tool_result` (partial `content` append while preserving `structuredContent`), and `session_compact`. Requires an explicit user opt-in and project-trust handling, plus live end-to-end verification with an authenticated test account.
- **Recommended OpenCode adapter shape:** `integrations/opencode/` v2 plugin directory (`export default { id, async setup(ctx) { ... } }`) calling `passdown hook` via `ctx.tool.hook("execute.before" | "execute.after")` and `ctx.session.hook("compaction")`, only after wrapping hook handlers to catch errors/timeouts (since uncaught `execute.before` errors fail closed), confirming `event.subscribe` / `session.compacted` contract, and requiring explicit user opt-in (since OpenCode loads project-local `.opencode/plugins/*` without a trust prompt).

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
python3 scripts/hook-probes/probe_extensions.py --agent pi --dry-run
python3 scripts/hook-probes/probe_extensions.py --agent pi
python3 scripts/hook-probes/probe_extensions.py --agent opencode --dry-run
python3 scripts/hook-probes/probe_extensions.py --agent opencode
```
