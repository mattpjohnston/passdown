#!/usr/bin/env python3
"""Render Homebrew Formula/passdown.rb from release SHA-256 checksums."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

TARGETS = (
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "x86_64-unknown-linux-gnu",
)
TAG_RE = re.compile(
    r"\Av(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-(?P<pre>[0-9A-Za-z.-]+))?\Z"
)
SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
ZERO_SHA256 = "0" * 64
REPO_URL = "https://github.com/mattpjohnston/passdown"


def validate_tag_and_version(tag: str, version: str) -> tuple[str, str]:
    """Validate release tag and version matching homebrew-tap's contract."""
    match = TAG_RE.match(tag)
    if not match:
        raise ValueError(f"invalid release tag {tag!r} (expected vX.Y.Z or vX.Y.Z-pre)")

    pre = match.group("pre")
    if pre is not None:
        segments = pre.split(".")
        if any(not seg for seg in segments):
            raise ValueError(f"invalid prerelease identifier in tag {tag!r}")
        for seg in segments:
            if seg.isdigit() and len(seg) > 1 and seg.startswith("0"):
                raise ValueError(
                    f"leading zero in numeric prerelease identifier {seg!r} of tag {tag!r}"
                )

    expected_version = tag.lstrip("v")
    if version != expected_version:
        raise ValueError(f"version {version!r} does not match tag {tag!r} (expected {expected_version!r})")

    return tag, version


def parse_checksums(checksums_path: Path, version: str) -> dict[str, str]:
    """Parse and strictly validate '<sha256> <filename>' lines for all 4 targets."""
    if checksums_path.is_symlink() or not checksums_path.is_file():
        raise ValueError(f"checksums path {checksums_path} must be a regular non-symlink file")

    expected_by_filename = {
        f"passdown-v{version}-{target}.tar.gz": target for target in TARGETS
    }
    seen_filenames: set[str] = set()
    digests: dict[str, str] = {}

    for lineno, raw_line in enumerate(
        checksums_path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2:
            raise ValueError(
                f"{checksums_path}:{lineno}: expected '<sha256> <filename>', got {raw_line!r}"
            )
        digest, filename = parts
        if not SHA256_RE.match(digest) or digest == ZERO_SHA256:
            raise ValueError(
                f"{checksums_path}:{lineno}: invalid or all-zero sha256 digest {digest!r}"
            )
        if filename in seen_filenames:
            raise ValueError(f"{checksums_path}:{lineno}: duplicate checksum entry for {filename!r}")
        seen_filenames.add(filename)

        target = expected_by_filename.get(filename)
        if target is None:
            raise ValueError(
                f"{checksums_path}:{lineno}: unexpected archive filename {filename!r} "
                f"for version {version!r}"
            )
        digests[target] = digest

    missing = [target for target in TARGETS if target not in digests]
    if missing:
        raise ValueError(f"missing checksum entry for target(s): {', '.join(missing)}")

    return digests


def render_formula(tag: str, digests: dict[str, str]) -> str:
    """Render Formula/passdown.rb matching mattpjohnston/homebrew-tap conventions."""
    base_url = f"{REPO_URL}/releases/download/{tag}"
    return (
        "class Passdown < Formula\n"
        '  desc "Pass what one coding agent learns to the next"\n'
        f'  homepage "{REPO_URL}"\n'
        '  license "Apache-2.0"\n'
        "\n"
        "  on_macos do\n"
        "    on_arm do\n"
        f'      url "{base_url}/passdown-{tag}-aarch64-apple-darwin.tar.gz"\n'
        f'      sha256 "{digests["aarch64-apple-darwin"]}"\n'
        "    end\n"
        "\n"
        "    on_intel do\n"
        f'      url "{base_url}/passdown-{tag}-x86_64-apple-darwin.tar.gz"\n'
        f'      sha256 "{digests["x86_64-apple-darwin"]}"\n'
        "    end\n"
        "  end\n"
        "\n"
        "  on_linux do\n"
        "    on_arm do\n"
        f'      url "{base_url}/passdown-{tag}-aarch64-unknown-linux-gnu.tar.gz"\n'
        f'      sha256 "{digests["aarch64-unknown-linux-gnu"]}"\n'
        "    end\n"
        "\n"
        "    on_intel do\n"
        f'      url "{base_url}/passdown-{tag}-x86_64-unknown-linux-gnu.tar.gz"\n'
        f'      sha256 "{digests["x86_64-unknown-linux-gnu"]}"\n'
        "    end\n"
        "  end\n"
        "\n"
        "  def install\n"
        '    bin.install "passdown"\n'
        "  end\n"
        "\n"
        "  test do\n"
        '    assert_match "passdown #{version}", shell_output("#{bin}/passdown --version")\n'
        '    assert_match(/\\d+ passed/, shell_output("#{bin}/passdown self-test --format plain"))\n'
        "  end\n"
        "end\n"
    )


def write_formula(tap_out_dir: Path, content: str) -> Path:
    """Write <tap_out_dir>/Formula/passdown.rb while rejecting symlinks."""
    if tap_out_dir.is_symlink():
        raise ValueError(f"output directory {tap_out_dir} must not be a symlink")
    if tap_out_dir.exists() and not tap_out_dir.is_dir():
        raise ValueError(f"output path {tap_out_dir} is not a directory")

    formula_dir = tap_out_dir / "Formula"
    if formula_dir.is_symlink():
        raise ValueError(f"formula directory {formula_dir} must not be a symlink")
    if formula_dir.exists() and not formula_dir.is_dir():
        raise ValueError(f"formula directory {formula_dir} is not a directory")

    out_path = formula_dir / "passdown.rb"
    if out_path.is_symlink():
        raise ValueError(f"formula output file {out_path} must not be a symlink")
    if out_path.exists() and not out_path.is_file():
        raise ValueError(f"formula output path {out_path} is not a regular file")

    formula_dir.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    return out_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Render Formula/passdown.rb from verified release SHA-256 checksums."
    )
    parser.add_argument("--version", required=True, help="Release version without leading 'v'")
    parser.add_argument("--tag", required=True, help="Release git tag (e.g. v0.1.1)")
    parser.add_argument(
        "--checksums",
        required=True,
        type=Path,
        help="Path to file containing '<sha256> <filename>' lines",
    )
    parser.add_argument(
        "--tap-out-dir",
        required=True,
        type=Path,
        help="Staging directory where Formula/passdown.rb will be written",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        tag, version = validate_tag_and_version(args.tag, args.version)
        digests = parse_checksums(args.checksums, version)
        content = render_formula(tag, digests)
        out_path = write_formula(args.tap_out_dir, content)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"Rendered {out_path} for {tag}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
