#!/usr/bin/env python3
"""Compare two captures of a public page for quote and section stability."""

from __future__ import annotations

import difflib
import json
import re
import sys
from pathlib import Path
from typing import Any


def normalize_text(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def compare_reads(
    text_a: str,
    text_b: str,
    quote: str,
    section_marker: str | None = None,
    window_chars: int = 240,
) -> dict[str, Any]:
    norm_a = normalize_text(text_a)
    norm_b = normalize_text(text_b)
    norm_q = normalize_text(quote)

    lines_a = text_a.splitlines()
    lines_b = text_b.splitlines()
    diff = list(difflib.unified_diff(lines_a, lines_b, lineterm=""))
    diff_changed_lines = sum(
        1 for line in diff if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))
    )

    def _window(norm_text: str, needle: str) -> str | None:
        idx = norm_text.lower().find(needle.lower())
        if idx == -1:
            return None
        start = max(0, idx - window_chars // 2)
        end = min(len(norm_text), idx + len(needle) + window_chars // 2)
        return norm_text[start:end]

    quote_exact_a = quote in text_a
    quote_exact_b = quote in text_b
    quote_norm_a = norm_q.lower() in norm_a.lower()
    quote_norm_b = norm_q.lower() in norm_b.lower()

    section_match: bool | None = None
    if section_marker:
        win_a = _window(norm_a, section_marker)
        win_b = _window(norm_b, section_marker)
        section_match = win_a is not None and win_a == win_b
    else:
        win_a = _window(norm_a, norm_q)
        win_b = _window(norm_b, norm_q)
        if win_a is not None and win_b is not None:
            section_match = win_a == win_b

    ratio = round(difflib.SequenceMatcher(None, norm_a, norm_b).ratio(), 4)
    return {
        "len_a": len(text_a),
        "len_b": len(text_b),
        "exact_equal": text_a == text_b,
        "normalized_equal": norm_a == norm_b,
        "similarity_ratio": ratio,
        "diff_changed_lines": diff_changed_lines,
        "quote_exact_a": quote_exact_a,
        "quote_exact_b": quote_exact_b,
        "quote_norm_a": quote_norm_a,
        "quote_norm_b": quote_norm_b,
        "section_window_equal": section_match,
    }


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) < 3:
        sys.stderr.write(
            "usage: check_stability.py <read1.txt> <read2.txt> <quote> [section_marker]\n"
        )
        return 2
    text_a = Path(args[0]).read_text(encoding="utf-8", errors="replace")
    text_b = Path(args[1]).read_text(encoding="utf-8", errors="replace")
    quote = args[2]
    marker = args[3] if len(args) > 3 else None
    result = compare_reads(text_a, text_b, quote, section_marker=marker)
    sys.stdout.write(json.dumps(result, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
