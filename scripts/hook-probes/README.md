# Hook Capability Probes

Repeatable, stdlib-only Python 3 scripts that test what coding-agent hooks can
see, refuse, annotate, and rewrite inside isolated throwaway Git workspaces.
They resolve past `agent-launch` PATH wrappers (and support `--claude-bin`,
`--agy-bin`, and `--codex-bin` overrides, normalizing relative paths that
contain `/` before changing into the workspace) so live probes invoke the
underlying agent binaries directly without modifying global agent configuration
or running sessions. For Codex probes that run with `bypass_hook_trust=True`,
`_build_codex_cmd` passes an inline
`-c 'projects = { "<realpath>" = { trust_level = "trusted" } }'` override
before `exec` instead of editing `~/.codex`. The `trust_gate_without_bypass`
case omits that override. The `trust_gate_project_trust_only` case passes
that override with `--ignore-user-config` and `-s read-only`, and omits
`--dangerously-bypass-hook-trust`. In `results/latest.json` for
`codex-cli 0.180.0`, `trust_gate_project_trust_only` recorded `status: "ok"`,
`exit_code: 0`, `hooks_fired_count: 0`, `hook_applied_count: 0`, and
`trust_gate_blocked_hooks: true`.

## Usage

List all probes:

```bash
python3 scripts/hook-probes/run_probes.py --list
```

Dry-run Codex probes (writes `not_run` entries without calling the Codex API when `--output` is passed):

```bash
python3 scripts/hook-probes/run_probes.py --agent codex --dry-run --output /tmp/codex-dry-run.json
```

Run live probes for Claude Code, Antigravity, or Codex (supports `--jobs 1..8`):

```bash
python3 scripts/hook-probes/run_probes.py --agent claude
python3 scripts/hook-probes/run_probes.py --agent agy
python3 scripts/hook-probes/run_probes.py --agent codex --jobs 4
python3 scripts/hook-probes/run_probes.py --agent claude --case read_add_note_post
```

Run Pi (`1.12.0+`) or OpenCode (`v2.7.0+`) extension/plugin lifecycle probes inside isolated `${TMPDIR:-/var/tmp}/passdown-probe-*` workspaces without modifying `~/.pi` or `~/.config/opencode`:

```bash
python3 scripts/hook-probes/probe_extensions.py --agent pi --dry-run
python3 scripts/hook-probes/probe_extensions.py --agent pi
python3 scripts/hook-probes/probe_extensions.py --agent opencode --dry-run --output /var/tmp/opencode-dry-run.json
python3 scripts/hook-probes/probe_extensions.py --agent opencode --keep-tmp
```

Run offline unit tests (also executed by `./scripts/check`):

```bash
python3 -m unittest discover -s scripts/hook-probes -p 'test_*.py'
```

## Outputs

- `run_probes.py` writes sanitized summaries (with local home paths and path
  usernames redacted) to `scripts/hook-probes/results/latest.json` for live runs
  when `--output` is not overridden. `--dry-run` leaves `results/latest.json`
  untouched unless `--output <path>` is passed explicitly. Raw per-case hook
  event logs are created under `/tmp/passdown-probe-*` and deleted when the run
  finishes unless `--keep-tmp` is passed.
- `probe_extensions.py` prints sanitized JSON to stdout unless `--output <path>`
  is passed (never touching `results/latest.json`). Throwaway workspaces and
  event logs are created under `${TMPDIR:-/var/tmp}/passdown-probe-*` and deleted
  when the run finishes unless `--keep-tmp` is passed.

## Files

- `mock_mcp_server.py`: deterministic stdio MCP server (`probe_lookup`, `probe_fetch_public`).
- `hook_driver.py`: universal hook executable handling observe, refuse, annotate, rewrite, hold-once, weight, and failure modes.
- `check_stability.py`: compares two captures of a public page for exact, normalized, quote, and section stability.
- `run_probes.py`: orchestrates throwaway workspaces, live runs, dry-runs, and sanitized reporting.
- `probe_extensions.py`: isolated Pi (`1.12.0+`) and OpenCode (`v2.7.0+`) extension/plugin probe runner with `--dry-run`, `--output`, `--keep-tmp`, and `<HOME>` path sanitization.
- `test_hook_probes.py`: offline unit tests for the JSON command-hook probe helpers.
- `test_probe_extensions.py`: offline unit tests for `probe_extensions.py` (generation, isolation, event-log parsing, dry-run output, and path sanitization).
