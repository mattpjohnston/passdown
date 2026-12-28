#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

PATTERN='std::net|TcpStream|TcpListener|UdpSocket|process::Command|Command::new|process::\{[^}]*Command|(^|[^[:alnum:]_])net::|(^|[^[:alnum:]_])(reqwest|ureq|hyper)([^[:alnum:]_]|$)'

scan_dir="src"
static_only=0
if [ "${1:-}" = "--static-only" ]; then
  if [ "$#" -ne 2 ] || [ -z "${2:-}" ] || [ ! -d "$2" ]; then
    echo "usage: $0 [--static-only <dir>]" >&2
    exit 2
  fi
  scan_dir="$2"
  static_only=1
elif [ "$#" -ne 0 ]; then
  echo "usage: $0 [--static-only <dir>]" >&2
  exit 2
fi

if matches=$(grep -rnE "$PATTERN" "$scan_dir"); then
  echo "[no-network] static check FAILED: forbidden networking or subprocess pattern found in ${scan_dir}:" >&2
  printf '%s\n' "$matches" >&2
  exit 1
fi
echo "[no-network] static check: ok (0 forbidden patterns in ${scan_dir})"

if [ "$static_only" -eq 1 ]; then
  exit 0
fi

if [ ! -f "scripts/no-network-clippy/clippy.toml" ]; then
  echo "[no-network] AST clippy check FAILED: missing scripts/no-network-clippy/clippy.toml" >&2
  exit 1
fi
echo "[no-network] AST clippy check (--lib --bins)"
CLIPPY_CONF_DIR="$PWD/scripts/no-network-clippy" \
  cargo clippy --locked --lib --bins --all-features -- \
  -D clippy::disallowed_types -D clippy::disallowed_methods
echo "[no-network] AST clippy check: ok (0 disallowed types/methods in --lib --bins)"

BIN="${CARGO_TARGET_DIR:-target}/debug/passdown"
needs_build=0
if [ ! -x "$BIN" ]; then
  needs_build=1
elif [ "Cargo.toml" -nt "$BIN" ] || [ "Cargo.lock" -nt "$BIN" ]; then
  needs_build=1
elif [ -n "$(find src -type f -name '*.rs' -newer "$BIN" -print -quit)" ]; then
  needs_build=1
fi

if [ "$needs_build" -eq 1 ]; then
  echo "[no-network] building $BIN"
  cargo build --locked --quiet
fi

netns_mode="none"
runner=()
if command -v unshare >/dev/null 2>&1 && unshare -Urn true 2>/dev/null; then
  netns_mode="unshare-Urn"
  runner=(unshare -Urn)
elif command -v sudo >/dev/null 2>&1 && command -v unshare >/dev/null 2>&1 && sudo -n unshare -n true 2>/dev/null; then
  netns_mode="sudo-unshare-n"
  runner=(sudo -n unshare -n)
elif [ "${PASSDOWN_REQUIRE_NETNS:-0}" = "1" ]; then
  echo "[no-network] ERROR: PASSDOWN_REQUIRE_NETNS=1 but neither unshare -Urn nor passwordless sudo -n unshare -n is available" >&2
  exit 1
else
  echo "[no-network] warning: network namespace isolation unavailable (neither unshare -Urn nor passwordless sudo -n unshare -n works); running self-test without netns isolation" >&2
fi

set +e
if [ "${#runner[@]}" -gt 0 ]; then
  output=$("${runner[@]}" "$BIN" self-test --format json)
  rc=$?
else
  output=$("$BIN" self-test --format json)
  rc=$?
fi
set -e

if [ "$rc" -ne 0 ]; then
  echo "[no-network] runtime check FAILED (exit=$rc, netns=$netns_mode):" >&2
  printf '%s\n' "$output" >&2
  exit "$rc"
fi

if command -v python3 >/dev/null 2>&1; then
  set +e
  summary=$(printf '%s' "$output" | python3 -c '
import json, sys
data = json.load(sys.stdin)
passed = data.get("passed")
failed_count = data.get("failed_count")
isolated = data.get("isolated")
cleaned = data.get("temp_dir_cleaned")
checks = data.get("checks", [])
passed_count = data.get("passed_count", 0)
assert passed is True, f"passed={passed}"
assert failed_count == 0, f"failed_count={failed_count}"
assert isolated is True, f"isolated={isolated}"
assert cleaned is True, f"temp_dir_cleaned={cleaned}"
print(f"{passed_count}/{len(checks)}")
' 2>&1)
  py_rc=$?
  set -e
  if [ "$py_rc" -ne 0 ]; then
    echo "[no-network] runtime check FAILED: invalid self-test JSON ($summary)" >&2
    printf '%s\n' "$output" >&2
    exit 1
  fi
  echo "[no-network] runtime check: ok (netns=$netns_mode, self-test $summary passed)"
else
  echo "[no-network] runtime check: ok (netns=$netns_mode, self-test exited 0; python3 not installed for JSON assertion)"
fi
