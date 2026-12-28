#!/usr/bin/env sh
# Installer for Passdown release binaries (Linux and macOS).
# Downloads the release archive and .sha256 checksum over HTTPS and verifies SHA-256 before installing.
set -eu

VERSION="${PASSDOWN_VERSION:-0.1.0}"
BASE_URL="${PASSDOWN_RELEASE_BASE_URL:-https://github.com/mattpjohnston/passdown/releases/download}"
INSTALL_DIR="${PASSDOWN_INSTALL_DIR:-${HOME}/.local/bin}"
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: install.sh [--version <ver>] [--base-url <url>] [--install-dir <dir>] [--dry-run] [--help]

Install Passdown release binaries (Linux and macOS).
Downloads the release archive and its .sha256 checksum over HTTPS, verifies the
SHA-256 digest before extracting, and installs the `passdown` binary.

Environment overrides:
  PASSDOWN_VERSION          Release version without leading 'v' (default: 0.1.0)
  PASSDOWN_RELEASE_BASE_URL Base releases URL (default: GitHub Releases for mattpjohnston/passdown)
  PASSDOWN_INSTALL_DIR      Destination directory (default: $HOME/.local/bin)
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || { echo "error: missing value for --version" >&2; exit 2; }
      VERSION="$2"
      shift 2
      ;;
    --base-url)
      [ "$#" -ge 2 ] || { echo "error: missing value for --base-url" >&2; exit 2; }
      BASE_URL="$2"
      shift 2
      ;;
    --install-dir)
      [ "$#" -ge 2 ] || { echo "error: missing value for --install-dir" >&2; exit 2; }
      INSTALL_DIR="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

case "$VERSION" in
  ""|*[!A-Za-z0-9._-]*)
    echo "error: invalid version string: $VERSION" >&2
    exit 2
    ;;
esac

case "$BASE_URL" in
  https://*)
    BASE_URL="${BASE_URL%/}"
    ;;
  *)
    echo "error: release base URL must use https://" >&2
    exit 2
    ;;
esac

os_raw="$(uname -s)"
arch_raw="$(uname -m)"

case "$os_raw" in
  Linux)
    case "$arch_raw" in
      x86_64|amd64) target="x86_64-unknown-linux-gnu" ;;
      aarch64|arm64) target="aarch64-unknown-linux-gnu" ;;
      *) echo "error: unsupported Linux architecture: $arch_raw" >&2; exit 1 ;;
    esac
    ;;
  Darwin)
    case "$arch_raw" in
      x86_64) target="x86_64-apple-darwin" ;;
      aarch64|arm64) target="aarch64-apple-darwin" ;;
      *) echo "error: unsupported macOS architecture: $arch_raw" >&2; exit 1 ;;
    esac
    ;;
  *)
    echo "error: unsupported operating system: $os_raw" >&2
    exit 1
    ;;
esac

archive="passdown-v${VERSION}-${target}.tar.gz"
archive_url="${BASE_URL}/v${VERSION}/${archive}"
checksum_url="${archive_url}.sha256"

if [ "$DRY_RUN" -eq 1 ]; then
  echo "Dry-run install plan for Passdown ${VERSION}:"
  echo "  archive:  $archive_url"
  echo "  checksum: $checksum_url"
  echo "  dest:     ${INSTALL_DIR}/passdown"
  exit 0
fi

command -v curl >/dev/null 2>&1 || { echo "error: curl is required" >&2; exit 1; }
command -v tar >/dev/null 2>&1 || { echo "error: tar is required" >&2; exit 1; }

if command -v sha256sum >/dev/null 2>&1; then
  sha_tool="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  sha_tool="shasum"
else
  echo "error: sha256sum or shasum is required" >&2
  exit 1
fi

tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/passdown-install.XXXXXXXX")"
dest_tmp=""
cleanup() {
  if [ -n "$dest_tmp" ]; then
    rm -f -- "$dest_tmp"
  fi
  rm -rf -- "$tmpdir"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

echo "Downloading ${archive_url}..."
curl --proto '=https' --tlsv1.2 -fsSL -o "${tmpdir}/${archive}" "$archive_url"
curl --proto '=https' --tlsv1.2 -fsSL -o "${tmpdir}/${archive}.sha256" "$checksum_url"

expected="$(awk 'NR==1 { print $1 }' "${tmpdir}/${archive}.sha256")"
case "$expected" in
  [0-9a-fA-F][0-9a-fA-F]*)
    if [ "${#expected}" -ne 64 ]; then
      echo "error: invalid SHA-256 digest length in ${archive}.sha256" >&2
      exit 1
    fi
    ;;
  *)
    echo "error: invalid SHA-256 digest in ${archive}.sha256" >&2
    exit 1
    ;;
esac

if [ "$sha_tool" = "sha256sum" ]; then
  actual="$(sha256sum "${tmpdir}/${archive}" | awk '{ print $1 }')"
else
  actual="$(shasum -a 256 "${tmpdir}/${archive}" | awk '{ print $1 }')"
fi

expected_lc="$(printf '%s' "$expected" | tr '[:upper:]' '[:lower:]')"
actual_lc="$(printf '%s' "$actual" | tr '[:upper:]' '[:lower:]')"
if [ "$actual_lc" != "$expected_lc" ]; then
  echo "error: SHA-256 verification failed for ${archive}" >&2
  exit 1
fi

mkdir -p -- "${tmpdir}/extract"
tar -xzf "${tmpdir}/${archive}" -C "${tmpdir}/extract"

src_bin="${tmpdir}/extract/passdown"
if [ ! -f "$src_bin" ]; then
  src_bin="$(find "${tmpdir}/extract" -maxdepth 2 -type f -name passdown | head -n 1)"
fi
if [ -z "$src_bin" ] || [ ! -f "$src_bin" ]; then
  echo "error: archive did not contain a passdown binary" >&2
  exit 1
fi

mkdir -p -- "$INSTALL_DIR"
dest_tmp="${INSTALL_DIR}/.passdown.tmp.$$"
if ! cp -- "$src_bin" "$dest_tmp" || ! chmod 0755 "$dest_tmp" || ! mv -f -- "$dest_tmp" "${INSTALL_DIR}/passdown"; then
  rm -f -- "$dest_tmp"
  dest_tmp=""
  echo "error: failed to install passdown to ${INSTALL_DIR}/passdown" >&2
  exit 1
fi
dest_tmp=""

echo "Installed passdown to ${INSTALL_DIR}/passdown"
echo "Verify with: \"${INSTALL_DIR}/passdown\" self-test --format plain"
