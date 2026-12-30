# Passdown Private Git Sync (`integrations/sync`)

Opt-in, zero-infrastructure multi-machine sync for private Passdown state using
a dedicated private Git repository. Lives strictly outside `src/` so the core
`passdown` Rust binary remains offline with zero subprocesses.

Requires Python >= 3.11 (stdlib only), `git`, and a `passdown` binary that
provides `passdown scan --json`.

## Quick start

Keep the vault checkout **outside** `PASSDOWN_DATA_DIR`, any `.passdown/`
directory, and any other repository's `.git` directory.

```bash
# 1. Initialize from a dedicated private remote
python3 integrations/sync/passdown_sync.py init \
  --vault ~/.local/share/passdown-sync-vault \
  --remote git@github.com:<you>/passdown-vault.git

# 2. Run a bidirectional sync (drafts are excluded by default)
python3 integrations/sync/passdown_sync.py sync \
  --vault ~/.local/share/passdown-sync-vault

# 3. Inspect eligibility, conflicts, and backups
python3 integrations/sync/passdown_sync.py status \
  --vault ~/.local/share/passdown-sync-vault
```

## Vault layout

```text
manifest.toml                    # schema_version = 1, optional allowed_project_ids
projects/<project_id>/
  meta.toml                      # project_id, normalized remote_url, label, dismissed_review_ids
  notes/<note_id>.md
  guards/<guard_id>.toml
  drafts/<draft_id>.json         # opt-in only via --include-drafts
.conflicts/<project_id>/         # untracked/excluded; never committed
  notes/<id>.remote.md
  guards/<id>.remote.toml
  drafts/<id>.remote.json
```

Machine-local files are never synced: `project.toml` verbatim
(`external_notes_dir` is stripped into portable `meta.toml`),
`state/.passdown.lock`, `events.jsonl*`, `deliveries.json`,
`external_receipts.json`, `hooks_seen.json`, `guard_stats.json`, and
`hub.html`.

## Safety rules

- **Remote-normalized project IDs only:** refuses any local project lacking
  `remote_url` or whose stored `project_id` differs from
  `sha256("remote:<normalized>")[:16]`.
- **Deterministic conflict resolution (never by mtime):**
  - Notes: `withdrawn (2) > wrong (1) > active (0)`. Local machine-only
    `<data_dir>/sync-state/<vault_scope>/<project_id>.json` records
    last-agreed SHA-256 hashes scoped to `(normalized vault origin, branch)`
    (never synced to the vault, never using mtime) so single-writer edits to an
    `active` note fast-forward cleanly; concurrent or baseless equal-rank
    diverging files leave local untouched and quarantine the remote copy under
    `.conflicts/` (preserving any existing differing conflict file via a
    content-hash sibling, exit `3`). No `*.conflict.md` files are ever written
    into `notes/`.
  - Drafts (`--include-drafts`): terminal (`approved`/`dismissed`) beats
    `pending`; conflicting terminals or diverging `pending` drafts quarantine
    under `.conflicts/` (exit `3`).
  - Guards: stricter `mode` (`block` > `warn`) wins only when `mode` is the
    sole difference between parsed TOML dicts; otherwise quarantined (exit `3`).
  - `dismissed_review_ids`: sorted deduplicated union. `label`: keeps an
    existing non-empty vault label and only seeds it when empty (no cross-host
    ping-pong).
- **Fail-closed scanning:** calls
  `passdown scan --json --kind <note|draft|text> --file <path>` on every
  outbound and inbound payload before writing. Secrets are hard-blocked with
  zero override; `--allow-personal` is never forwarded for `drafts/`.
- **Transport policy:** refuses `http://` and `git://`; allows `ssh://`,
  `git@`, `https://`, and local bare repos only with `--allow-local-remote`.
- **Backups and atomic writes:** snapshots overwritten local files to
  `<data_dir>/sync-backup/<utc-ts>-<seq>/` (retaining the last 5) and writes
  atomically (`0600` files / `0700` dirs on Unix) under `.passdown.lock`.
- **Offline and retry behavior:** if fetch is unreachable before any mutation,
  exits `0` (or `75` with `--require-online`) leaving local state intact. If a
  push is unreachable after committing locally, reports `push_status: "pending"`
  and exits `75` (re-run `sync` when online). Rejected non-fast-forward pushes
  undo the single sync-created commit, re-fetch, and retry once.
