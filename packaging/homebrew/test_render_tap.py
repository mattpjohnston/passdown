"""Unit tests for packaging/homebrew/render-tap.py."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
RENDER_SCRIPT = HERE / "render-tap.py"
COMMITTED_FORMULA = HERE / "passdown.rb"

V030_CHECKSUMS = {
    "aarch64-apple-darwin": "b459b8a26899d1acda9f9d858caa5bd40f7ccf3d01fe4d7578d74458406c1f1c",
    "x86_64-apple-darwin": "e224007de62b4cfe6e9a1f9cc48746bdcd9cd34bdafa635c7cdd1e925c7f8893",
    "aarch64-unknown-linux-gnu": "269792b679f7313310e7bac67d95192d4c52bccdc67d502cabe25d49ca341ae9",
    "x86_64-unknown-linux-gnu": "21548c8401acdafd38a88fe14636a0c9a430adc1307cb8f6d1e340ebe3403141",
}

SYNTHETIC_CHECKSUMS = {
    "aarch64-apple-darwin": "1" * 64,
    "x86_64-apple-darwin": "2" * 64,
    "aarch64-unknown-linux-gnu": "3" * 64,
    "x86_64-unknown-linux-gnu": "4" * 64,
}


def format_checksums(tag: str, digests: dict[str, str]) -> str:
    return "".join(
        f"{digest}  passdown-{tag}-{target}.tar.gz\n"
        for target, digest in digests.items()
    )


def run_render(
    *,
    version: str,
    tag: str,
    checksums_path: Path,
    out_dir: Path,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            str(RENDER_SCRIPT),
            "--version",
            version,
            "--tag",
            tag,
            "--checksums",
            str(checksums_path),
            "--tap-out-dir",
            str(out_dir),
        ],
        capture_output=True,
        text=True,
        check=False,
    )


class RenderTapTest(unittest.TestCase):
    def test_v030_matches_committed_formula_byte_for_byte(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            checksums = root / "SHA256SUMS.txt"
            out_dir = root / "out"
            checksums.write_text(format_checksums("v0.3.0", V030_CHECKSUMS), encoding="utf-8")

            proc = run_render(
                version="0.3.0",
                tag="v0.3.0",
                checksums_path=checksums,
                out_dir=out_dir,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            rendered = (out_dir / "Formula" / "passdown.rb").read_bytes()
            expected = COMMITTED_FORMULA.read_bytes()
            self.assertEqual(rendered, expected)

    def test_renders_valid_stable_and_prerelease_formulas(self) -> None:
        for tag, version in (("v0.2.0", "0.2.0"), ("v0.2.0-rc.1", "0.2.0-rc.1")):
            with self.subTest(tag=tag), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                checksums = root / "SHA256SUMS.txt"
                out_dir = root / "out"
                # Reverse order to verify deterministic output ordering.
                reversed_digests = dict(reversed(list(SYNTHETIC_CHECKSUMS.items())))
                checksums.write_text(
                    format_checksums(tag, reversed_digests) + "\n", encoding="utf-8"
                )

                proc = run_render(
                    version=version,
                    tag=tag,
                    checksums_path=checksums,
                    out_dir=out_dir,
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                text = (out_dir / "Formula" / "passdown.rb").read_text(encoding="utf-8")
                self.assertNotIn('\n  version "', text)
                self.assertIn('license "Apache-2.0"', text)
                self.assertIn('bin.install "passdown"', text)
                self.assertIn('assert_match "passdown #{version}"', text)
                self.assertIn(r"assert_match(/\d+ passed/", text)
                for target, digest in SYNTHETIC_CHECKSUMS.items():
                    self.assertIn(
                        f"releases/download/{tag}/passdown-{tag}-{target}.tar.gz",
                        text,
                    )
                    self.assertIn(f'sha256 "{digest}"', text)

    def test_rejects_invalid_tag_and_version_mismatch(self) -> None:
        cases = [
            ("0.2.0", "0.2.0"),
            ("v02.0.0", "02.0.0"),
            ("v0.2", "0.2"),
            ("v0.2.0-01", "0.2.0-01"),
            ("v0.2.0-alpha..1", "0.2.0-alpha..1"),
            ("v0.2.0+build.1", "0.2.0+build.1"),
            ("v0.2.0", "0.1.9"),
        ]
        for tag, version in cases:
            with self.subTest(tag=tag, version=version), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                checksums = root / "SHA256SUMS.txt"
                checksums.write_text(
                    format_checksums(tag, SYNTHETIC_CHECKSUMS), encoding="utf-8"
                )
                proc = run_render(
                    version=version,
                    tag=tag,
                    checksums_path=checksums,
                    out_dir=root / "out",
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertTrue(proc.stderr.strip())
                self.assertFalse((root / "out" / "Formula" / "passdown.rb").exists())

    def test_rejects_malformed_or_zero_sha256(self) -> None:
        bad_cases = {
            "empty": "",
            "one_column": f"{'a' * 64}\n",
            "three_columns": f"{'a' * 64}  passdown-v0.2.0-aarch64-apple-darwin.tar.gz  extra\n",
            "short_hex": format_checksums(
                "v0.2.0", {**SYNTHETIC_CHECKSUMS, "aarch64-apple-darwin": "a" * 63}
            ),
            "non_hex": format_checksums(
                "v0.2.0", {**SYNTHETIC_CHECKSUMS, "aarch64-apple-darwin": "g" * 64}
            ),
            "uppercase_hex": format_checksums(
                "v0.2.0", {**SYNTHETIC_CHECKSUMS, "aarch64-apple-darwin": "A" * 64}
            ),
            "all_zero": format_checksums(
                "v0.2.0", {**SYNTHETIC_CHECKSUMS, "aarch64-apple-darwin": "0" * 64}
            ),
        }
        for name, content in bad_cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                checksums = root / "SHA256SUMS.txt"
                checksums.write_text(content, encoding="utf-8")
                proc = run_render(
                    version="0.2.0",
                    tag="v0.2.0",
                    checksums_path=checksums,
                    out_dir=root / "out",
                )
                self.assertNotEqual(proc.returncode, 0, msg=f"case {name} unexpectedly succeeded")
                self.assertTrue(proc.stderr.strip())

    def test_rejects_missing_target_and_wrong_version_filename(self) -> None:
        partial = dict(SYNTHETIC_CHECKSUMS)
        partial.pop("x86_64-unknown-linux-gnu")
        wrong_ver = format_checksums("v0.1.0", SYNTHETIC_CHECKSUMS)
        for name, content in (("missing_one", format_checksums("v0.2.0", partial)), ("wrong_version", wrong_ver)):
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                checksums = root / "SHA256SUMS.txt"
                checksums.write_text(content, encoding="utf-8")
                proc = run_render(
                    version="0.2.0",
                    tag="v0.2.0",
                    checksums_path=checksums,
                    out_dir=root / "out",
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertTrue(proc.stderr.strip())

    def test_rejects_duplicate_and_unexpected_entries(self) -> None:
        base = format_checksums("v0.2.0", SYNTHETIC_CHECKSUMS)
        dup_same = base + f"{'1' * 64}  passdown-v0.2.0-aarch64-apple-darwin.tar.gz\n"
        dup_diff = base + f"{'9' * 64}  passdown-v0.2.0-aarch64-apple-darwin.tar.gz\n"
        extra = base + f"{'5' * 64}  passdown-v0.2.0-x86_64-pc-windows-msvc.zip\n"
        for name, content in (
            ("duplicate_identical", dup_same),
            ("duplicate_conflicting", dup_diff),
            ("unexpected_filename", extra),
        ):
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                checksums = root / "SHA256SUMS.txt"
                checksums.write_text(content, encoding="utf-8")
                proc = run_render(
                    version="0.2.0",
                    tag="v0.2.0",
                    checksums_path=checksums,
                    out_dir=root / "out",
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertTrue(proc.stderr.strip())

    def test_rejects_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            checksums = root / "SHA256SUMS.txt"
            checksums.write_text(format_checksums("v0.2.0", SYNTHETIC_CHECKSUMS), encoding="utf-8")

            checksums_link = root / "SHA256SUMS.link"
            checksums_link.symlink_to(checksums)
            proc = run_render(
                version="0.2.0",
                tag="v0.2.0",
                checksums_path=checksums_link,
                out_dir=root / "out1",
            )
            self.assertNotEqual(proc.returncode, 0)

            out_dir = root / "out2"
            (out_dir / "Formula").mkdir(parents=True)
            real_target = root / "real.rb"
            real_target.write_text("", encoding="utf-8")
            (out_dir / "Formula" / "passdown.rb").symlink_to(real_target)
            proc = run_render(
                version="0.2.0",
                tag="v0.2.0",
                checksums_path=checksums,
                out_dir=out_dir,
            )
            self.assertNotEqual(proc.returncode, 0)

    @unittest.skipUnless(shutil.which("ruby") is not None, "ruby not installed")
    def test_rendered_formula_passes_ruby_syntax_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            checksums = root / "SHA256SUMS.txt"
            out_dir = root / "out"
            checksums.write_text(format_checksums("v0.2.0", SYNTHETIC_CHECKSUMS), encoding="utf-8")
            proc = run_render(
                version="0.2.0",
                tag="v0.2.0",
                checksums_path=checksums,
                out_dir=out_dir,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            ruby_proc = subprocess.run(
                ["ruby", "-c", str(out_dir / "Formula" / "passdown.rb")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ruby_proc.returncode, 0, msg=ruby_proc.stderr or ruby_proc.stdout)


if __name__ == "__main__":
    unittest.main()
