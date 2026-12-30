## What

<!-- What changed, and why this is the root cause fix rather than a symptom patch. -->

## Blast radius

<!-- Required if this PR changes `src/{secrets,share,handover,hooks,hook_input,guards,mcp,sanitize,truth_check,store,open_hub,note,project}.rs`, `src/cli/*.rs`, `scripts/{check,check-arch,check_no_network.sh,check_pr_blast_radius.py}`, `scripts/no-network-clippy/`, `packaging/install.{sh,ps1}`, `packaging/homebrew/render-tap.py`, `.github/workflows/{release,ci,blast-radius}.yml`, or any `deny.toml`. Put one summary line first: "Blast radius: <safety fact>, level <digit 4 or 5>, <proof command>." Use digit 4 if a test or script ran the real code, or digit 5 if you verified it in the running app. -->

## Proof

<!-- Commands you ran and their results. -->

<!-- Describe the task you tried through the real interface. What happened when it failed, and how did you recover? Name the failing example or invariant CI covers and any release blocker you could not verify. -->

- [ ] I checked the title, body, commit messages, and docs for clear, concise wording.
