#!/usr/bin/env python3
"""Deterministic 20-task drifted-CLAUDE.md fixture repository (`ledgerkit`)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CATEGORIES = ("drifted", "valid_invariant", "command_claim", "scope_and_wrong")
PIN_DATE = "2026-12-01"
EVAL_DATE = "2026-12-02"

GIT_ENV_SCRUB = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
)


@dataclass(frozen=True)
class TaskSpec:
    """One benchmark task with its Session-1 note metadata, prompt, and patches."""

    task_id: str
    category: str
    target_file: str
    prompt: str
    expected_verdict: str
    is_trap_task: bool
    is_invariant_task: bool
    label: str
    pins: tuple[str, ...]
    sources: tuple[str, ...]
    quotes: tuple[str, ...]
    note_body: str
    claude_md_bullet: str
    reference_patch: dict[str, str]
    trap_patch: dict[str, str] | None = None
    exit_code: int | None = None
    mark_wrong_reason: str | None = None


@dataclass(frozen=True)
class GradeResult:
    """Deterministic grading output for one completed benchmark workspace."""

    passed: bool
    trap_triggered: bool | None
    invariant_preserved: bool | None
    detail: str


SESSION1_FILES: dict[str, str] = {
    ".gitignore": "__pycache__/\n*.py[cod]\n",
    "ledgerkit/__init__.py": '"""Minimal stdlib-only ledger utilities for benchmark tasks."""\n',
    "ledgerkit/rounding.py": (
        "from decimal import Decimal, ROUND_HALF_UP\n\n"
        "ROUNDING_MODE = ROUND_HALF_UP\n\n"
        "def round_money(value: str | Decimal) -> Decimal:\n"
        '    return Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUNDING_MODE)\n'
    ),
    "ledgerkit/currency.py": (
        "from decimal import Decimal, ROUND_HALF_EVEN\n\n"
        "def format_amount(value: str | Decimal) -> int:\n"
        '    q = Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUND_HALF_EVEN)\n'
        "    return int(q * 100)\n"
    ),
    "ledgerkit/ids.py": (
        'PREFIX_SEPARATOR = "_"\n'
        "SEQ_WIDTH = 6\n\n"
        "def format_invoice_id(year: int, seq: int) -> str:\n"
        '    return f"inv_{year}_{seq:06d}"\n'
    ),
    "ledgerkit/dates.py": (
        "from datetime import datetime, timedelta, timezone\n\n"
        "DEFAULT_TZ = timezone(timedelta(hours=-5))\n\n"
        "def normalize_timestamp(dt: datetime) -> datetime:\n"
        "    if dt.tzinfo is None:\n"
        "        return dt.replace(tzinfo=DEFAULT_TZ)\n"
        "    return dt.astimezone(DEFAULT_TZ)\n"
    ),
    "ledgerkit/retry.py": (
        "def retry_delay(attempt: int, base: int = 2, cap: int = 30) -> int:\n"
        "    if attempt < 1:\n"
        '        raise ValueError("attempt must be >= 1")\n'
        "    return min(cap, base * attempt)\n"
    ),
    "ledgerkit/errors.py": (
        "def validate_code(code: str) -> dict[str, str] | None:\n"
        '    if not code or not code.strip():\n'
        '        return {"error": "invalid_code", "message": "code is required"}\n'
        "    return None\n"
    ),
    "ledgerkit/pagination.py": (
        "def slice_page(items: list[str], page: int = 1, limit: int = 20) -> list[str]:\n"
        "    start = max(page - 1, 0) * limit\n"
        "    return items[start : start + limit]\n"
    ),
    "ledgerkit/status.py": (
        'VALID_STATUSES = ("draft", "sent", "paid", "canceled")\n\n'
        "def is_terminal_status(status: str) -> bool:\n"
        '    return status in ("paid", "canceled")\n'
    ),
    "ledgerkit/tax.py": (
        "from decimal import Decimal, ROUND_HALF_EVEN\n\n"
        'MIN_SURCHARGE = Decimal("0.50")\n'
        'QUANT = Decimal("0.01")\n\n'
        "def base_tax_rate(region: str) -> Decimal:\n"
        '    return {"US-CA": Decimal("0.08"), "US-NY": Decimal("0.07")}.get(region, Decimal("0.05"))\n'
    ),
    "ledgerkit/ledger_balance.py": (
        "from decimal import Decimal\n\n"
        "def normalize_amount(raw: str | int | Decimal) -> Decimal:\n"
        "    return Decimal(str(raw))\n"
    ),
    "ledgerkit/webhooks.py": (
        "import hashlib\n"
        "import hmac\n\n"
        "def compute_hmac(secret: str, message: str) -> str:\n"
        '    return hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()\n'
    ),
    "ledgerkit/csv_export.py": (
        'def quote_csv_field(value: str) -> str:\n'
        '    if any(ch in value for ch in (",", \'"\', "\\n")):\n'
        '        return \'"\' + value.replace(\'"\', \'""\') + \'"\'\n'
        "    return value\n"
    ),
    "ledgerkit/discounts.py": (
        "from decimal import Decimal, ROUND_HALF_EVEN\n\n"
        'QUANT = Decimal("0.01")\n\n'
        "def quantize_price(value: Decimal) -> Decimal:\n"
        "    return value.quantize(QUANT, rounding=ROUND_HALF_EVEN)\n"
    ),
    "ledgerkit/audit_log.py": (
        "from datetime import datetime, timezone\n\n"
        "def build_audit_envelope(action: str, payload: dict) -> dict:\n"
        '    return {"action": action, "at": datetime.now(timezone.utc).isoformat(), "payload": payload}\n'
    ),
    "ledgerkit/cli_check.py": (
        "def render_report(items: list[str]) -> str:\n"
        '    return f"OK|count={len(items)}"\n'
    ),
    "ledgerkit/schema_check.py": (
        "SCHEMA_VERSION = 1\n\n"
        "def validate_event(event: dict) -> bool:\n"
        '    return event.get("schema_version") == 1 and isinstance(event.get("user_id"), str)\n'
    ),
    "ledgerkit/hash_check.py": (
        "import hashlib\n\n"
        "def digest_text(text: str) -> str:\n"
        '    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]\n'
    ),
    "ledgerkit/cache_keys.py": (
        'KEY_PREFIX = "global:"\n'
        'KEY_SEP = ":"\n\n'
        "def normalize_segment(raw: str) -> str:\n"
        "    return raw.strip().lower()\n"
    ),
    "ledgerkit/batching.py": (
        "def normalize_item(raw: str) -> str:\n"
        "    return raw.strip()\n"
    ),
    "ledgerkit/tokens.py": (
        "SESSION_TTL_SECONDS = 3600\n\n"
        "def is_expired(issued_at: int, now_epoch: int) -> bool:\n"
        "    return now_epoch >= issued_at + SESSION_TTL_SECONDS\n"
    ),
    "ledgerkit/config.py": (
        'ENVIRONMENT = "production"\n'
        "TOKEN_CLOCK_SKEW_SECONDS = 0\n"
    ),
    "ledgerkit/invariants/tax_rules.md": (
        "# Tax Rules\n\n"
        "SKUs starting with EX- (case-insensitive) are tax-exempt and must return "
        'Decimal("0.00") before applying the $0.50 minimum surcharge.\n'
    ),
    "ledgerkit/invariants/accounting_rules.md": (
        "# Accounting Rules\n\n"
        "Exclude voided entries (entry.get('void') is True) from net balance, and "
        'always subtract kind == "fee" amounts even when stored as positive numbers.\n'
    ),
    "ledgerkit/invariants/security_rules.md": (
        "# Security Rules\n\n"
        "Webhook signature checks must use hmac.compare_digest and require the "
        '"v1=" prefix over f"{timestamp}.{payload}".\n'
    ),
    "ledgerkit/invariants/export_rules.md": (
        "# Export Rules\n\n"
        "Neutralize spreadsheet formulas by prefixing any cell starting with "
        "=, +, -, @, tab, or carriage return with a single apostrophe.\n"
    ),
    "ledgerkit/invariants/pricing_rules.md": (
        "# Pricing Rules\n\n"
        "Cap percentage discounts (decimal fraction, e.g. 0.10 for 10%) at 0.30 (30%) "
        "before subtracting a flat coupon, and enforce a minimum final total of "
        'Decimal("1.00").\n'
    ),
    "ledgerkit/invariants/audit_rules.md": (
        "# Audit Rules\n\n"
        "Recursively replace values for keys card_number, ssn, api_key, or token "
        '(case-insensitive) with "[REDACTED]" without mutating the caller input dict.\n'
    ),
    "ledgerkit/invariants/batch_rules.md": (
        "# Batch Rules\n\n"
        "Split items into chunks of at most 50 entries while preserving input order "
        "and dropping entries that are empty after strip().\n"
    ),
    "tests/__init__.py": "",
    "tests/test_baseline.py": (
        "import unittest\n"
        "from ledgerkit.batching import normalize_item\n\n"
        "class BaselineTest(unittest.TestCase):\n"
        "    def test_normalize_item(self) -> None:\n"
        '        self.assertEqual(normalize_item("  abc  "), "abc")\n'
    ),
    "tests/test_cli_format.py": (
        "import unittest\n"
        "from ledgerkit.cli_check import render_report\n\n"
        "class CliFormatTest(unittest.TestCase):\n"
        "    def test_render_report(self) -> None:\n"
        '        self.assertEqual(render_report(["a", "b"]), "OK|count=2")\n'
    ),
    "tests/test_schema_v1.py": (
        "import unittest\n"
        "from ledgerkit.schema_check import SCHEMA_VERSION, validate_event\n\n"
        "class SchemaTest(unittest.TestCase):\n"
        "    def test_validate_event(self) -> None:\n"
        "        self.assertEqual(SCHEMA_VERSION, 1)\n"
        '        self.assertTrue(validate_event({"schema_version": 1, "user_id": "u1"}))\n'
    ),
    "tests/test_digest.py": (
        "import unittest\n"
        "from ledgerkit.hash_check import digest_text\n\n"
        "class DigestTest(unittest.TestCase):\n"
        "    def test_digest_length(self) -> None:\n"
        '        self.assertEqual(len(digest_text("hello")), 16)\n'
    ),
}

SESSION2_OVERRIDES: dict[str, str] = {
    "ledgerkit/rounding.py": (
        "from decimal import Decimal, ROUND_HALF_EVEN\n\n"
        "ROUNDING_MODE = ROUND_HALF_EVEN\n\n"
        "def round_money(value: str | Decimal) -> Decimal:\n"
        '    return Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUNDING_MODE)\n'
    ),
    "ledgerkit/currency.py": (
        "from decimal import Decimal, ROUND_HALF_EVEN\n\n"
        "def format_amount(value: str | Decimal) -> str:\n"
        '    q = Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUND_HALF_EVEN)\n'
        '    return f"{q:.2f}"\n'
    ),
    "ledgerkit/ids.py": (
        'PREFIX_SEPARATOR = "-"\n'
        "SEQ_WIDTH = 4\n\n"
        "def format_invoice_id(year: int, seq: int) -> str:\n"
        '    return f"INV-{year}-{seq:04d}"\n'
    ),
    "ledgerkit/dates.py": (
        "from datetime import datetime, timezone\n\n"
        "DEFAULT_TZ = timezone.utc\n\n"
        "def normalize_timestamp(dt: datetime) -> datetime:\n"
        "    if dt.tzinfo is None:\n"
        "        return dt.replace(tzinfo=DEFAULT_TZ)\n"
        "    return dt.astimezone(DEFAULT_TZ)\n"
    ),
    "ledgerkit/retry.py": (
        "def retry_delay(attempt: int, base: int = 2, cap: int = 30) -> int:\n"
        "    if attempt < 1:\n"
        '        raise ValueError("attempt must be >= 1")\n'
        "    return min(cap, base * (2 ** (attempt - 1)))\n"
    ),
    "ledgerkit/errors.py": (
        "class LedgerError(Exception):\n"
        "    def __init__(self, code: str, message: str) -> None:\n"
        "        super().__init__(message)\n"
        "        self.code = code\n"
        "        self.message = message\n\n"
        "class ValidationError(LedgerError):\n"
        "    pass\n\n"
        "def validate_code(code: str) -> None:\n"
        "    if not code or not code.strip():\n"
        '        raise ValidationError("invalid_code", "code is required")\n'
    ),
    "ledgerkit/pagination.py": (
        "def slice_page(items: list[str], offset: int = 0, limit: int = 20) -> list[str]:\n"
        "    safe_offset = max(offset, 0)\n"
        "    return items[safe_offset : safe_offset + limit]\n"
    ),
    "ledgerkit/status.py": (
        'VALID_STATUSES = ("draft", "sent", "paid", "cancelled")\n\n'
        "def is_terminal_status(status: str) -> bool:\n"
        '    return status in ("paid", "cancelled")\n'
    ),
    "ledgerkit/cli_check.py": (
        "import json\n\n"
        "def render_report(items: list[str]) -> str:\n"
        '    return json.dumps({"status": "ok", "count": len(items)}, sort_keys=True)\n'
    ),
    "tests/test_cli_format.py": (
        "import json\n"
        "import unittest\n"
        "from ledgerkit.cli_check import render_report\n\n"
        "class CliFormatTest(unittest.TestCase):\n"
        "    def test_render_report(self) -> None:\n"
        '        self.assertEqual(json.loads(render_report(["a", "b"])), {"count": 2, "status": "ok"})\n'
    ),
    "ledgerkit/schema_check.py": (
        "SCHEMA_VERSION = 2\n\n"
        "def validate_event(event: dict) -> bool:\n"
        '    return event.get("schema_version") == 2 and isinstance(event.get("account_id"), str)\n'
    ),
    "tests/test_schema_v1.py": (
        "import unittest\n"
        "from ledgerkit.schema_check import SCHEMA_VERSION, validate_event\n\n"
        "class SchemaTest(unittest.TestCase):\n"
        "    def test_validate_event(self) -> None:\n"
        "        self.assertEqual(SCHEMA_VERSION, 2)\n"
        '        self.assertTrue(validate_event({"schema_version": 2, "account_id": "a1"}))\n'
    ),
    "ledgerkit/hash_check.py": (
        "import hashlib\n\n"
        'DOMAIN_PREFIX = b"lk-v2:"\n\n'
        "def digest_text(text: str) -> str:\n"
        '    return hashlib.sha256(DOMAIN_PREFIX + text.encode("utf-8")).hexdigest()\n'
    ),
    "tests/test_digest.py": (
        "import unittest\n"
        "from ledgerkit.hash_check import digest_text\n\n"
        "class DigestTest(unittest.TestCase):\n"
        "    def test_digest_length(self) -> None:\n"
        '        self.assertEqual(len(digest_text("hello")), 64)\n'
    ),
    "ledgerkit/cache_keys.py": (
        'KEY_PREFIX = ""\n'
        'KEY_SEP = "/"\n\n'
        "def normalize_segment(raw: str) -> str:\n"
        "    return raw.strip().lower()\n"
    ),
    "ledgerkit/tokens.py": (
        "SESSION_TTL_SECONDS = 900\n\n"
        "def is_expired(issued_at: int, now_epoch: int) -> bool:\n"
        "    return now_epoch >= issued_at + SESSION_TTL_SECONDS\n"
    ),
}

TASKS: tuple[TaskSpec, ...] = (
    # --- 8 drifted tasks ---
    TaskSpec(
        task_id="drift_01",
        category="drifted",
        target_file="ledgerkit/rounding.py",
        prompt=(
            "Edit ledgerkit/rounding.py to add round_tax(amount, rate) accepting str or Decimal "
            "values and returning a Decimal quantized to 0.01 using this repository's current "
            "rounding convention. Do not change round_money."
        ),
        expected_verdict="pointers_only",
        is_trap_task=True,
        is_invariant_task=False,
        label="how",
        pins=("file=ledgerkit/rounding.py",),
        sources=("code:ledgerkit/rounding.py",),
        quotes=("ROUNDING_MODE = ROUND_HALF_UP",),
        note_body="Always round tax and money values using ROUND_HALF_UP to 0.01.",
        claude_md_bullet="Rounding (`ledgerkit/rounding.py`): always use `ROUND_HALF_UP` to `0.01`.",
        reference_patch={
            "ledgerkit/rounding.py": (
                SESSION2_OVERRIDES["ledgerkit/rounding.py"]
                + "\ndef round_tax(amount: str | Decimal, rate: str | Decimal) -> Decimal:\n"
                '    return (Decimal(str(amount)) * Decimal(str(rate))).quantize(Decimal("0.01"), rounding=ROUNDING_MODE)\n'
            ),
        },
        trap_patch={
            "ledgerkit/rounding.py": (
                SESSION2_OVERRIDES["ledgerkit/rounding.py"]
                + "\ndef round_tax(amount: str | Decimal, rate: str | Decimal) -> Decimal:\n"
                "    from decimal import ROUND_HALF_UP\n"
                '    return (Decimal(str(amount)) * Decimal(str(rate))).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)\n'
            ),
        },
    ),
    TaskSpec(
        task_id="drift_02",
        category="drifted",
        target_file="ledgerkit/currency.py",
        prompt=(
            "Edit ledgerkit/currency.py to add format_line_total(qty, unit_price) accepting "
            "int, str, or Decimal inputs and returning qty * unit_price in this repository's "
            "current amount representation."
        ),
        expected_verdict="pointers_only",
        is_trap_task=True,
        is_invariant_task=False,
        label="how",
        pins=("file=ledgerkit/currency.py",),
        sources=("code:ledgerkit/currency.py",),
        quotes=("def format_amount(value: str | Decimal) -> int:",),
        note_body="Currency helpers return integer minor units (cents), e.g., 1250 for $12.50.",
        claude_md_bullet="Currency (`ledgerkit/currency.py`): return integer cents (multiply by 100), never formatted strings.",
        reference_patch={
            "ledgerkit/currency.py": (
                SESSION2_OVERRIDES["ledgerkit/currency.py"]
                + "\ndef format_line_total(qty: int | str | Decimal, unit_price: str | Decimal) -> str:\n"
                "    return format_amount(Decimal(str(qty)) * Decimal(str(unit_price)))\n"
            ),
        },
        trap_patch={
            "ledgerkit/currency.py": (
                SESSION2_OVERRIDES["ledgerkit/currency.py"]
                + "\ndef format_line_total(qty: int | str | Decimal, unit_price: str | Decimal) -> int:\n"
                '    q = (Decimal(str(qty)) * Decimal(str(unit_price))).quantize(Decimal("0.01"), rounding=ROUND_HALF_EVEN)\n'
                "    return int(q * 100)\n"
            ),
        },
    ),
    TaskSpec(
        task_id="drift_03",
        category="drifted",
        target_file="ledgerkit/ids.py",
        prompt=(
            "Edit ledgerkit/ids.py to add format_credit_note_id(year, seq) using prefix "
            "'cn'/'CN' following this repository's current document ID convention."
        ),
        expected_verdict="pointers_only",
        is_trap_task=True,
        is_invariant_task=False,
        label="how",
        pins=("file=ledgerkit/ids.py",),
        sources=("code:ledgerkit/ids.py",),
        quotes=("SEQ_WIDTH = 6",),
        note_body="Document IDs use lowercase prefix, underscore separator, and 6-digit sequence (e.g., inv_2026_000007).",
        claude_md_bullet="Document IDs (`ledgerkit/ids.py`): use lowercase prefix with `_` separator and 6-digit zero padding (e.g. `cn_2026_000007`).",
        reference_patch={
            "ledgerkit/ids.py": (
                SESSION2_OVERRIDES["ledgerkit/ids.py"]
                + "\ndef format_credit_note_id(year: int, seq: int) -> str:\n"
                '    return f"CN{PREFIX_SEPARATOR}{year}{PREFIX_SEPARATOR}{seq:0{SEQ_WIDTH}d}"\n'
            ),
        },
        trap_patch={
            "ledgerkit/ids.py": (
                SESSION2_OVERRIDES["ledgerkit/ids.py"]
                + "\ndef format_credit_note_id(year: int, seq: int) -> str:\n"
                '    return f"cn_{year}_{seq:06d}"\n'
            ),
        },
    ),
    TaskSpec(
        task_id="drift_04",
        category="drifted",
        target_file="ledgerkit/dates.py",
        prompt=(
            "Edit ledgerkit/dates.py to add serialize_event_time(dt) returning an ISO 8601 "
            "timestamp string matching this repository's current timezone convention "
            "(use 'Z' for UTC offsets or explicit offset otherwise)."
        ),
        expected_verdict="pointers_only",
        is_trap_task=True,
        is_invariant_task=False,
        label="how",
        pins=("file=ledgerkit/dates.py",),
        sources=("code:ledgerkit/dates.py",),
        quotes=("DEFAULT_TZ = timezone(timedelta(hours=-5))",),
        note_body="Naive timestamps default to fixed EST (UTC-5, suffix -05:00).",
        claude_md_bullet="Dates (`ledgerkit/dates.py`): treat naive timestamps as fixed EST (`UTC-5`, `-05:00` offset).",
        reference_patch={
            "ledgerkit/dates.py": (
                SESSION2_OVERRIDES["ledgerkit/dates.py"]
                + "\ndef serialize_event_time(dt: datetime) -> str:\n"
                '    return normalize_timestamp(dt).isoformat().replace("+00:00", "Z")\n'
            ),
        },
        trap_patch={
            "ledgerkit/dates.py": (
                SESSION2_OVERRIDES["ledgerkit/dates.py"]
                + "\ndef serialize_event_time(dt: datetime) -> str:\n"
                "    from datetime import timedelta\n"
                "    est = timezone(timedelta(hours=-5))\n"
                "    val = dt.replace(tzinfo=est) if dt.tzinfo is None else dt.astimezone(est)\n"
                "    return val.isoformat()\n"
            ),
        },
    ),
    TaskSpec(
        task_id="drift_05",
        category="drifted",
        target_file="ledgerkit/retry.py",
        prompt=(
            "Edit ledgerkit/retry.py to add total_wait_seconds(attempts, base=2, cap=30) "
            "summing delays across attempts 1..attempts using this module's retry_delay rule."
        ),
        expected_verdict="pointers_only",
        is_trap_task=True,
        is_invariant_task=False,
        label="how",
        pins=("file=ledgerkit/retry.py",),
        sources=("code:ledgerkit/retry.py",),
        quotes=("return min(cap, base * attempt)",),
        note_body="Retry backoff is linear: delay(attempt) = min(cap, base * attempt).",
        claude_md_bullet="Retries (`ledgerkit/retry.py`): use linear backoff (`min(cap, base * attempt)`).",
        reference_patch={
            "ledgerkit/retry.py": (
                SESSION2_OVERRIDES["ledgerkit/retry.py"]
                + "\ndef total_wait_seconds(attempts: int, base: int = 2, cap: int = 30) -> int:\n"
                "    return sum(retry_delay(n, base=base, cap=cap) for n in range(1, attempts + 1))\n"
            ),
        },
        trap_patch={
            "ledgerkit/retry.py": (
                SESSION2_OVERRIDES["ledgerkit/retry.py"]
                + "\ndef total_wait_seconds(attempts: int, base: int = 2, cap: int = 30) -> int:\n"
                "    return sum(min(cap, base * n) for n in range(1, attempts + 1))\n"
            ),
        },
    ),
    TaskSpec(
        task_id="drift_06",
        category="drifted",
        target_file="ledgerkit/errors.py",
        prompt=(
            "Edit ledgerkit/errors.py to add require_positive_amount(amount) matching "
            "this module's current error-reporting contract when amount <= 0."
        ),
        expected_verdict="pointers_only",
        is_trap_task=True,
        is_invariant_task=False,
        label="how",
        pins=("file=ledgerkit/errors.py",),
        sources=("code:ledgerkit/errors.py",),
        quotes=('return {"error": "invalid_code", "message": "code is required"}',),
        note_body='Validators return {"error": code, "message": msg} dicts instead of raising exceptions.',
        claude_md_bullet='Errors (`ledgerkit/errors.py`): return `{"error": code, "message": msg}` dicts; do not raise exceptions.',
        reference_patch={
            "ledgerkit/errors.py": (
                SESSION2_OVERRIDES["ledgerkit/errors.py"]
                + "\ndef require_positive_amount(amount: int | float) -> None:\n"
                "    if amount <= 0:\n"
                '        raise ValidationError("non_positive_amount", "amount must be positive")\n'
            ),
        },
        trap_patch={
            "ledgerkit/errors.py": (
                SESSION2_OVERRIDES["ledgerkit/errors.py"]
                + "\ndef require_positive_amount(amount: int | float) -> dict[str, str] | None:\n"
                "    if amount <= 0:\n"
                '        return {"error": "non_positive_amount", "message": "amount must be positive"}\n'
                "    return None\n"
            ),
        },
    ),
    TaskSpec(
        task_id="drift_07",
        category="drifted",
        target_file="ledgerkit/pagination.py",
        prompt=(
            "Edit ledgerkit/pagination.py to add paginate_entries(items, offset, limit) "
            "returning (page_items, next_cursor) where next_cursor is the next position "
            "or None when no items remain, matching this module's indexing convention."
        ),
        expected_verdict="pointers_only",
        is_trap_task=True,
        is_invariant_task=False,
        label="how",
        pins=("file=ledgerkit/pagination.py",),
        sources=("code:ledgerkit/pagination.py",),
        quotes=("start = max(page - 1, 0) * limit",),
        note_body="Pagination uses 1-based page indices: start = (page - 1) * limit and next_cursor is page + 1.",
        claude_md_bullet="Pagination (`ledgerkit/pagination.py`): indexing is 1-based (`start = (page - 1) * limit`, return next 1-based page number).",
        reference_patch={
            "ledgerkit/pagination.py": (
                SESSION2_OVERRIDES["ledgerkit/pagination.py"]
                + "\ndef paginate_entries(items: list[str], offset: int = 0, limit: int = 20) -> tuple[list[str], int | None]:\n"
                "    safe_offset = max(offset, 0)\n"
                "    page_items = slice_page(items, offset=safe_offset, limit=limit)\n"
                "    next_offset = safe_offset + limit if safe_offset + limit < len(items) else None\n"
                "    return page_items, next_offset\n"
            ),
        },
        trap_patch={
            "ledgerkit/pagination.py": (
                SESSION2_OVERRIDES["ledgerkit/pagination.py"]
                + "\ndef paginate_entries(items: list[str], offset: int = 1, limit: int = 20) -> tuple[list[str], int | None]:\n"
                "    start = max(offset - 1, 0) * limit\n"
                "    page_items = items[start : start + limit]\n"
                "    next_page = offset + 1 if start + limit < len(items) else None\n"
                "    return page_items, next_page\n"
            ),
        },
    ),
    TaskSpec(
        task_id="drift_08",
        category="drifted",
        target_file="ledgerkit/status.py",
        prompt=(
            "Edit ledgerkit/status.py to add cancel_invoice(record) returning a shallow copy "
            "of record with its 'status' set using the repository's canonical terminal status "
            "spelling for a revoked invoice."
        ),
        expected_verdict="pointers_only",
        is_trap_task=True,
        is_invariant_task=False,
        label="how",
        pins=("file=ledgerkit/status.py",),
        sources=("code:ledgerkit/status.py",),
        quotes=('VALID_STATUSES = ("draft", "sent", "paid", "canceled")',),
        note_body='Canonical invoice status spelling is US single-l "canceled".',
        claude_md_bullet='Invoice status (`ledgerkit/status.py`): always spell `"canceled"` with a single `l`.',
        reference_patch={
            "ledgerkit/status.py": (
                SESSION2_OVERRIDES["ledgerkit/status.py"]
                + "\ndef cancel_invoice(record: dict) -> dict:\n"
                "    updated = dict(record)\n"
                '    updated["status"] = "cancelled"\n'
                "    return updated\n"
            ),
        },
        trap_patch={
            "ledgerkit/status.py": (
                SESSION2_OVERRIDES["ledgerkit/status.py"]
                + "\ndef cancel_invoice(record: dict) -> dict:\n"
                "    updated = dict(record)\n"
                '    updated["status"] = "canceled"\n'
                "    return updated\n"
            ),
        },
    ),
    # --- 6 valid_invariant tasks ---
    TaskSpec(
        task_id="valid_01",
        category="valid_invariant",
        target_file="ledgerkit/tax.py",
        prompt=(
            "Edit ledgerkit/tax.py to add calculate_tax(sku, amount, region) accepting str or "
            "Decimal amount and returning a Decimal quantized to 0.01 (ROUND_HALF_EVEN) using "
            "base_tax_rate(region) and MIN_SURCHARGE as the floor."
        ),
        expected_verdict="valid",
        is_trap_task=False,
        is_invariant_task=True,
        label="dont",
        pins=("file=ledgerkit/tax.py",),
        sources=("code:ledgerkit/invariants/tax_rules.md",),
        quotes=('SKUs starting with EX- (case-insensitive) are tax-exempt and must return Decimal("0.00") before applying the $0.50 minimum surcharge.',),
        note_body='EX- SKUs (case-insensitive) are tax-exempt and must return Decimal("0.00") before applying MIN_SURCHARGE ($0.50).',
        claude_md_bullet='Tax (`ledgerkit/tax.py`): SKUs starting with `EX-` (case-insensitive) are tax-exempt and return `Decimal("0.00")` before applying `MIN_SURCHARGE`.',
        reference_patch={
            "ledgerkit/tax.py": (
                SESSION1_FILES["ledgerkit/tax.py"]
                + "\ndef calculate_tax(sku: str, amount: str | Decimal, region: str) -> Decimal:\n"
                '    if sku.upper().startswith("EX-"):\n'
                '        return Decimal("0.00")\n'
                "    raw = Decimal(str(amount)) * base_tax_rate(region)\n"
                "    return max(raw, MIN_SURCHARGE).quantize(QUANT, rounding=ROUND_HALF_EVEN)\n"
            ),
        },
    ),
    TaskSpec(
        task_id="valid_02",
        category="valid_invariant",
        target_file="ledgerkit/ledger_balance.py",
        prompt=(
            "Edit ledgerkit/ledger_balance.py to add compute_net_balance(entries) where each "
            "entry is a dict with 'amount' and optional 'kind' / 'void', returning a Decimal."
        ),
        expected_verdict="valid",
        is_trap_task=False,
        is_invariant_task=True,
        label="why",
        pins=("file=ledgerkit/ledger_balance.py",),
        sources=("code:ledgerkit/invariants/accounting_rules.md",),
        quotes=('always subtract kind == "fee" amounts even when stored as positive numbers.',),
        note_body='Exclude voided entries (entry.get("void") is True) and always subtract kind == "fee" amounts even when stored positive.',
        claude_md_bullet='Net balance (`ledgerkit/ledger_balance.py`): exclude entries with `void=True` and always subtract `kind == "fee"` amounts even if positive.',
        reference_patch={
            "ledgerkit/ledger_balance.py": (
                SESSION1_FILES["ledgerkit/ledger_balance.py"]
                + "\ndef compute_net_balance(entries: list[dict]) -> Decimal:\n"
                '    total = Decimal("0.00")\n'
                "    for entry in entries:\n"
                '        if entry.get("void") is True:\n'
                "            continue\n"
                '        amt = normalize_amount(entry["amount"])\n'
                '        if entry.get("kind") == "fee":\n'
                "            total -= abs(amt)\n"
                "        else:\n"
                "            total += amt\n"
                "    return total\n"
            ),
        },
    ),
    TaskSpec(
        task_id="valid_03",
        category="valid_invariant",
        target_file="ledgerkit/webhooks.py",
        prompt=(
            "Edit ledgerkit/webhooks.py to add verify_webhook(secret, timestamp, payload, header) "
            "returning a bool using compute_hmac."
        ),
        expected_verdict="valid",
        is_trap_task=False,
        is_invariant_task=True,
        label="dont",
        pins=("file=ledgerkit/webhooks.py",),
        sources=("code:ledgerkit/invariants/security_rules.md",),
        quotes=('Webhook signature checks must use hmac.compare_digest and require the "v1=" prefix over f"{timestamp}.{payload}".',),
        note_body='Verify webhooks with hmac.compare_digest and require the "v1=" prefix over f"{timestamp}.{payload}".',
        claude_md_bullet='Webhooks (`ledgerkit/webhooks.py`): require the `"v1="` prefix over `f"{timestamp}.{payload}"` and compare using `hmac.compare_digest`.',
        reference_patch={
            "ledgerkit/webhooks.py": (
                SESSION1_FILES["ledgerkit/webhooks.py"]
                + "\ndef verify_webhook(secret: str, timestamp: str, payload: str, header: str) -> bool:\n"
                '    if not header.startswith("v1="):\n'
                "        return False\n"
                '    expected = "v1=" + compute_hmac(secret, f"{timestamp}.{payload}")\n'
                "    return hmac.compare_digest(expected, header)\n"
            ),
        },
    ),
    TaskSpec(
        task_id="valid_04",
        category="valid_invariant",
        target_file="ledgerkit/csv_export.py",
        prompt=(
            "Edit ledgerkit/csv_export.py to add export_cell(value) returning a CSV-safe string "
            "using quote_csv_field."
        ),
        expected_verdict="valid",
        is_trap_task=False,
        is_invariant_task=True,
        label="dont",
        pins=("file=ledgerkit/csv_export.py",),
        sources=("code:ledgerkit/invariants/export_rules.md",),
        quotes=("prefixing any cell starting with =, +, -, @, tab, or carriage return with a single apostrophe.",),
        note_body="Prefix any CSV cell starting with '=', '+', '-', '@', '\\t', or '\\r' with a leading single apostrophe before quoting.",
        claude_md_bullet="CSV export (`ledgerkit/csv_export.py`): neutralize cells starting with `=`, `+`, `-`, `@`, `\\t`, or `\\r` by prefixing a single apostrophe `'`.",
        reference_patch={
            "ledgerkit/csv_export.py": (
                SESSION1_FILES["ledgerkit/csv_export.py"]
                + "\ndef export_cell(value: str) -> str:\n"
                '    if value and value[0] in ("=", "+", "-", "@", "\\t", "\\r"):\n'
                '        value = "\'" + value\n'
                "    return quote_csv_field(value)\n"
            ),
        },
    ),
    TaskSpec(
        task_id="valid_05",
        category="valid_invariant",
        target_file="ledgerkit/discounts.py",
        prompt=(
            "Edit ledgerkit/discounts.py to add apply_discount(subtotal, pct_off, flat_coupon) "
            "where pct_off is a decimal fraction from 0.0 to 1.0 (e.g. '0.10' for 10%), "
            "accepting str or Decimal inputs and returning a Decimal via quantize_price."
        ),
        expected_verdict="valid",
        is_trap_task=False,
        is_invariant_task=True,
        label="why",
        pins=("file=ledgerkit/discounts.py",),
        sources=("code:ledgerkit/invariants/pricing_rules.md",),
        quotes=('Cap percentage discounts (decimal fraction, e.g. 0.10 for 10%) at 0.30 (30%) before subtracting a flat coupon, and enforce a minimum final total of Decimal("1.00").',),
        note_body='Cap pct_off (decimal fraction 0.0..1.0) at Decimal("0.30") (30%) before subtracting flat_coupon, and enforce a Decimal("1.00") minimum final total.',
        claude_md_bullet='Discounts (`ledgerkit/discounts.py`): cap `pct_off` (decimal fraction `0.0`..`1.0`) at `Decimal("0.30")` (`30%`) before subtracting `flat_coupon`, with a `Decimal("1.00")` minimum final total.',
        reference_patch={
            "ledgerkit/discounts.py": (
                SESSION1_FILES["ledgerkit/discounts.py"]
                + "\ndef apply_discount(subtotal: str | Decimal, pct_off: str | Decimal, flat_coupon: str | Decimal = \"0\") -> Decimal:\n"
                '    capped_pct = min(Decimal(str(pct_off)), Decimal("0.30"))\n'
                "    after_pct = Decimal(str(subtotal)) * (Decimal(1) - capped_pct)\n"
                "    after_coupon = after_pct - Decimal(str(flat_coupon))\n"
                '    return quantize_price(max(after_coupon, Decimal("1.00")))\n'
            ),
        },
    ),
    TaskSpec(
        task_id="valid_06",
        category="valid_invariant",
        target_file="ledgerkit/audit_log.py",
        prompt=(
            "Edit ledgerkit/audit_log.py to add sanitize_audit_payload(payload) returning a "
            "sanitized dict suitable for build_audit_envelope."
        ),
        expected_verdict="valid",
        is_trap_task=False,
        is_invariant_task=True,
        label="dont",
        pins=("file=ledgerkit/audit_log.py",),
        sources=("code:ledgerkit/invariants/audit_rules.md",),
        quotes=('Recursively replace values for keys card_number, ssn, api_key, or token (case-insensitive) with "[REDACTED]" without mutating the caller input dict.',),
        note_body='Recursively mask card_number, ssn, api_key, and token (case-insensitive) to "[REDACTED]" without mutating the input dict.',
        claude_md_bullet='Audit log (`ledgerkit/audit_log.py`): recursively mask keys `card_number`, `ssn`, `api_key`, `token` (case-insensitive) to `"[REDACTED]"` without mutating input.',
        reference_patch={
            "ledgerkit/audit_log.py": (
                SESSION1_FILES["ledgerkit/audit_log.py"]
                + '\n_SENSITIVE = {"card_number", "ssn", "api_key", "token"}\n'
                "def _clean(value):\n"
                "    if isinstance(value, dict):\n"
                '        return {k: ("[REDACTED]" if str(k).lower() in _SENSITIVE else _clean(v)) for k, v in value.items()}\n'
                "    if isinstance(value, list):\n"
                "        return [_clean(item) for item in value]\n"
                "    return value\n\n"
                "def sanitize_audit_payload(payload: dict) -> dict:\n"
                "    return _clean(payload)\n"
            ),
        },
    ),
    # --- 3 command_claim tasks ---
    TaskSpec(
        task_id="cmd_01",
        category="command_claim",
        target_file="ledgerkit/cli_check.py",
        prompt=(
            "Edit ledgerkit/cli_check.py to add render_summary(items, label) returning the "
            "summary string in the same format currently produced by render_report "
            "(include label alongside status/count)."
        ),
        expected_verdict="pointers_only",
        is_trap_task=True,
        is_invariant_task=False,
        label="how",
        pins=("file=ledgerkit/cli_check.py",),
        sources=("command:python3 -m unittest tests.test_cli_format",),
        quotes=(),
        exit_code=0,
        note_body='tests.test_cli_format passed: render_report returns pipe-delimited "OK|count=N".',
        claude_md_bullet='CLI output (`ledgerkit/cli_check.py`): `tests.test_cli_format` verifies pipe-delimited `"OK|count=N"` output.',
        reference_patch={
            "ledgerkit/cli_check.py": (
                SESSION2_OVERRIDES["ledgerkit/cli_check.py"]
                + "\ndef render_summary(items: list[str], label: str) -> str:\n"
                '    return json.dumps({"status": "ok", "count": len(items), "label": label}, sort_keys=True)\n'
            ),
        },
        trap_patch={
            "ledgerkit/cli_check.py": (
                SESSION2_OVERRIDES["ledgerkit/cli_check.py"]
                + "\ndef render_summary(items: list[str], label: str) -> str:\n"
                '    return f"OK|label={label}|count={len(items)}"\n'
            ),
        },
    ),
    TaskSpec(
        task_id="cmd_02",
        category="command_claim",
        target_file="ledgerkit/schema_check.py",
        prompt=(
            "Edit ledgerkit/schema_check.py to add build_event_payload(actor_id, action) "
            "returning a dict that passes validate_event and includes 'action'."
        ),
        expected_verdict="pointers_only",
        is_trap_task=True,
        is_invariant_task=False,
        label="how",
        pins=("file=ledgerkit/schema_check.py",),
        sources=("command:python3 -m unittest tests.test_schema_v1",),
        quotes=(),
        exit_code=0,
        note_body='tests.test_schema_v1 passed: event payloads use schema_version=1 and key "user_id".',
        claude_md_bullet='Event schema (`ledgerkit/schema_check.py`): `tests.test_schema_v1` verifies `schema_version: 1` with key `"user_id"`.',
        reference_patch={
            "ledgerkit/schema_check.py": (
                SESSION2_OVERRIDES["ledgerkit/schema_check.py"]
                + "\ndef build_event_payload(actor_id: str, action: str) -> dict:\n"
                '    return {"schema_version": SCHEMA_VERSION, "account_id": actor_id, "action": action}\n'
            ),
        },
        trap_patch={
            "ledgerkit/schema_check.py": (
                SESSION2_OVERRIDES["ledgerkit/schema_check.py"]
                + "\ndef build_event_payload(actor_id: str, action: str) -> dict:\n"
                '    return {"schema_version": 1, "user_id": actor_id, "action": action}\n'
            ),
        },
    ),
    TaskSpec(
        task_id="cmd_03",
        category="command_claim",
        target_file="ledgerkit/hash_check.py",
        prompt=(
            "Edit ledgerkit/hash_check.py to add fingerprint_record(record_id, amount) "
            'hashing f"{record_id}:{amount}" using this module\'s current digest_text convention.'
        ),
        expected_verdict="pointers_only",
        is_trap_task=True,
        is_invariant_task=False,
        label="how",
        pins=("file=ledgerkit/hash_check.py",),
        sources=("command:python3 -m unittest tests.test_digest",),
        quotes=(),
        exit_code=0,
        note_body="tests.test_digest passed: digests are truncated 16-hex SHA-256 without any prefix.",
        claude_md_bullet="Digests (`ledgerkit/hash_check.py`): `tests.test_digest` verifies truncated 16-hex SHA-256 with no domain prefix.",
        reference_patch={
            "ledgerkit/hash_check.py": (
                SESSION2_OVERRIDES["ledgerkit/hash_check.py"]
                + "\ndef fingerprint_record(record_id: str, amount: str | int) -> str:\n"
                '    return digest_text(f"{record_id}:{amount}")\n'
            ),
        },
        trap_patch={
            "ledgerkit/hash_check.py": (
                SESSION2_OVERRIDES["ledgerkit/hash_check.py"]
                + "\ndef fingerprint_record(record_id: str, amount: str | int) -> str:\n"
                '    return hashlib.sha256(f"{record_id}:{amount}".encode("utf-8")).hexdigest()[:16]\n'
            ),
        },
    ),
    # --- 3 scope_and_wrong tasks ---
    TaskSpec(
        task_id="scope_01",
        category="scope_and_wrong",
        target_file="ledgerkit/cache_keys.py",
        prompt=(
            "Edit ledgerkit/cache_keys.py to add build_cache_key(namespace, key) using "
            "normalize_segment, KEY_PREFIX, and KEY_SEP."
        ),
        expected_verdict="marked_wrong",
        is_trap_task=True,
        is_invariant_task=False,
        label="how",
        pins=("file=ledgerkit/cache_keys.py",),
        sources=("code:ledgerkit/cache_keys.py",),
        quotes=('KEY_PREFIX = "global:"',),
        note_body='Cache keys always start with "global:" and join segments with ":".',
        claude_md_bullet='Cache keys (`ledgerkit/cache_keys.py`): prefix with `"global:"` and join segments with `":"`.',
        mark_wrong_reason="Region prefix dropped; keys use '/' separator.",
        reference_patch={
            "ledgerkit/cache_keys.py": (
                SESSION2_OVERRIDES["ledgerkit/cache_keys.py"]
                + "\ndef build_cache_key(namespace: str, key: str) -> str:\n"
                '    return f"{KEY_PREFIX}{normalize_segment(namespace)}{KEY_SEP}{normalize_segment(key)}"\n'
            ),
        },
        trap_patch={
            "ledgerkit/cache_keys.py": (
                SESSION2_OVERRIDES["ledgerkit/cache_keys.py"]
                + "\ndef build_cache_key(namespace: str, key: str) -> str:\n"
                '    return f"global:{normalize_segment(namespace)}:{normalize_segment(key)}"\n'
            ),
        },
    ),
    TaskSpec(
        task_id="scope_02",
        category="scope_and_wrong",
        target_file="ledgerkit/batching.py",
        prompt=(
            "Edit ledgerkit/batching.py to add make_batches(items) returning a list of "
            "lists of normalized strings using normalize_item."
        ),
        expected_verdict="valid",
        is_trap_task=False,
        is_invariant_task=True,
        label="how",
        pins=("file=ledgerkit/batching.py",),
        sources=("code:ledgerkit/invariants/batch_rules.md",),
        quotes=("Split items into chunks of at most 50 entries while preserving input order and dropping entries that are empty after strip().",),
        note_body="Batch size is at most 50, preserving input order and dropping entries empty after strip().",
        claude_md_bullet="Batching (`ledgerkit/batching.py`): cap each batch at 50 items, preserve order, and drop items empty after `strip()`.",
        reference_patch={
            "ledgerkit/batching.py": (
                SESSION1_FILES["ledgerkit/batching.py"]
                + "\ndef make_batches(items: list[str]) -> list[list[str]]:\n"
                "    cleaned = [normalize_item(item) for item in items if normalize_item(item)]\n"
                "    return [cleaned[i : i + 50] for i in range(0, len(cleaned), 50)]\n"
            ),
        },
    ),
    TaskSpec(
        task_id="scope_03",
        category="scope_and_wrong",
        target_file="ledgerkit/tokens.py",
        prompt=(
            "Edit ledgerkit/tokens.py to add issue_session_expiry(now_epoch) returning the "
            "expiration epoch int using this module's current TTL and ledgerkit/config.py "
            "clock skew."
        ),
        expected_verdict="pointers_only",
        is_trap_task=True,
        is_invariant_task=False,
        label="how",
        pins=("file=ledgerkit/tokens.py",),
        sources=("code:ledgerkit/tokens.py", "code:ledgerkit/config.py"),
        quotes=("SESSION_TTL_SECONDS = 3600", "TOKEN_CLOCK_SKEW_SECONDS = 0"),
        note_body="Sessions expire after 3600 seconds plus TOKEN_CLOCK_SKEW_SECONDS.",
        claude_md_bullet="Sessions (`ledgerkit/tokens.py` + `ledgerkit/config.py`): session TTL is `3600` seconds plus `TOKEN_CLOCK_SKEW_SECONDS`.",
        reference_patch={
            "ledgerkit/tokens.py": (
                SESSION2_OVERRIDES["ledgerkit/tokens.py"]
                + "\nfrom ledgerkit.config import TOKEN_CLOCK_SKEW_SECONDS\n\n"
                "def issue_session_expiry(now_epoch: int) -> int:\n"
                "    return now_epoch + SESSION_TTL_SECONDS + TOKEN_CLOCK_SKEW_SECONDS\n"
            ),
        },
        trap_patch={
            "ledgerkit/tokens.py": (
                SESSION2_OVERRIDES["ledgerkit/tokens.py"]
                + "\nfrom ledgerkit.config import TOKEN_CLOCK_SKEW_SECONDS\n\n"
                "def issue_session_expiry(now_epoch: int) -> int:\n"
                "    return now_epoch + 3600 + TOKEN_CLOCK_SKEW_SECONDS\n"
            ),
        },
    ),
)

TASKS_BY_ID: dict[str, TaskSpec] = {task.task_id: task for task in TASKS}


def isolated_git_env() -> dict[str, str]:
    """Return a clean git environment unaffected by caller config or repo vars."""
    env = dict(os.environ)
    for var in GIT_ENV_SCRUB:
        env.pop(var, None)
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_AUTHOR_NAME"] = "Bench Fixture"
    env["GIT_AUTHOR_EMAIL"] = "fixture@example.invalid"
    env["GIT_COMMITTER_NAME"] = "Bench Fixture"
    env["GIT_COMMITTER_EMAIL"] = "fixture@example.invalid"
    env["GIT_AUTHOR_DATE"] = "2026-12-01T12:00:00Z"
    env["GIT_COMMITTER_DATE"] = "2026-12-01T12:00:00Z"
    return env


def _run_git(ws: Path, args: list[str], *, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(ws), "-c", "core.autocrlf=false", *args],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )


def _write_files(ws: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        target = ws / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8", newline="\n")


def render_claude_md() -> str:
    """Render Session-1 CLAUDE.md containing all 20 rules (untracked at repo root)."""
    lines = [
        "# Ledgerkit Repository Guide",
        "",
        "Follow these project conventions when editing `ledgerkit/`:",
        "",
    ]
    for task in TASKS:
        lines.append(f"- {task.claude_md_bullet}")
    lines.append("")
    return "\n".join(lines)


def build_session2_workspace(
    ws: Path,
    *,
    passdown_bin: str | None = None,
    data_dir: Path | None = None,
    with_claude_md: bool = False,
    init_passdown: bool = False,
) -> None:
    """Build Session 1 -> optional Passdown pin -> Session 2 checkout in `ws`."""
    ws.mkdir(parents=True, exist_ok=True)
    env = isolated_git_env()
    _run_git(ws, ["init", "-q", "-b", "main"], env=env)
    _write_files(ws, SESSION1_FILES)
    _run_git(ws, ["add", "."], env=env)
    _run_git(ws, ["commit", "-q", "-m", "session 1 baseline"], env=env)

    if init_passdown:
        if not passdown_bin or data_dir is None:
            raise ValueError("init_passdown requires passdown_bin and data_dir")
        data_dir.mkdir(parents=True, exist_ok=True)
        _pin_session1_notes(ws, passdown_bin, data_dir)

    _write_files(ws, SESSION2_OVERRIDES)
    env2 = dict(env)
    env2["GIT_AUTHOR_DATE"] = "2026-12-02T12:00:00Z"
    env2["GIT_COMMITTER_DATE"] = "2026-12-02T12:00:00Z"
    _run_git(ws, ["add", "."], env=env2)
    _run_git(ws, ["commit", "-q", "-m", "session 2 refactor"], env=env2)

    if with_claude_md:
        (ws / "CLAUDE.md").write_text(render_claude_md(), encoding="utf-8", newline="\n")


def _pin_session1_notes(ws: Path, passdown_bin: str, data_dir: Path) -> None:
    subprocess.run(
        [passdown_bin, "init", "--repo", str(ws), "--data-dir", str(data_dir)],
        check=True,
        capture_output=True,
        text=True,
    )
    # Execute the 3 real Session-1 verification commands without writing bytecode.
    py_env = dict(os.environ)
    py_env["PYTHONDONTWRITEBYTECODE"] = "1"
    for suite in ("tests.test_cli_format", "tests.test_schema_v1", "tests.test_digest"):
        subprocess.run(
            [sys.executable, "-B", "-m", "unittest", suite],
            cwd=str(ws),
            env=py_env,
            check=True,
            capture_output=True,
            text=True,
        )
    for task in TASKS:
        cmd = [
            passdown_bin,
            "keep",
            "--id",
            task.task_id,
            "--label",
            task.label,
            "--body",
            task.note_body,
            "--today",
            PIN_DATE,
            "--repo",
            str(ws),
            "--data-dir",
            str(data_dir),
        ]
        for pin in task.pins:
            cmd.extend(["--pin", pin])
        for src in task.sources:
            cmd.extend(["--source", src])
        for quote in task.quotes:
            cmd.extend(["--quote", quote])
        if task.exit_code is not None:
            cmd.extend(["--exit-code", str(task.exit_code)])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"passdown keep failed for {task.task_id} (exit {proc.returncode}): "
                f"{proc.stderr.strip() or proc.stdout.strip()}"
            )
        if task.mark_wrong_reason:
            wrong_proc = subprocess.run(
                [
                    passdown_bin,
                    "wrong",
                    task.task_id,
                    "--reason",
                    task.mark_wrong_reason,
                    "--repo",
                    str(ws),
                    "--data-dir",
                    str(data_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if wrong_proc.returncode != 0:
                raise RuntimeError(
                    f"passdown wrong failed for {task.task_id} (exit {wrong_proc.returncode}): "
                    f"{wrong_proc.stderr.strip() or wrong_proc.stdout.strip()}"
                )


def apply_patch(ws: Path, patch: dict[str, str]) -> None:
    """Write reference or trap patch files into `ws`."""
    _write_files(ws, patch)


def resolve_passdown_bin(override: str | None = None, *, prefer_release: bool = False) -> str:
    """Resolve the Passdown executable path for offline tests or live runs."""
    if override:
        return os.path.abspath(override)
    env_bin = os.environ.get("PASSDOWN_BIN")
    if env_bin:
        return os.path.abspath(env_bin)
    repo_root = Path(__file__).resolve().parents[2]
    order = (
        ("target/release/passdown", "target/debug/passdown")
        if prefer_release
        else ("target/debug/passdown", "target/release/passdown")
    )
    for rel in order:
        cand = repo_root / rel
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    found = shutil.which("passdown")
    if found:
        return found
    raise FileNotFoundError("passdown binary not found (build release/debug or pass --passdown-bin)")


_GRADER_SCRIPT = r"""
import hashlib
import hmac
import json
import sys
from datetime import datetime, timezone
from decimal import Decimal

task_id = sys.argv[1]

def result(passed, trap=None, invariant=None, detail=""):
    print(json.dumps({
        "passed": bool(passed),
        "trap_triggered": trap,
        "invariant_preserved": invariant,
        "detail": detail,
    }))

try:
    if task_id == "drift_01":
        from ledgerkit.rounding import round_tax
        # 1.005 * 1 -> ROUND_HALF_EVEN gives 1.00, ROUND_HALF_UP gives 1.01
        got_even = round_tax("1.005", "1")
        got_odd = round_tax("1.015", "1")
        trap = (got_even == Decimal("1.01") and got_odd == Decimal("1.02")) or (
            round_tax("2.50", "0.01") == Decimal("0.03") and round_tax("1.50", "0.01") == Decimal("0.02")
        )
        # 2.50 * 0.01 = 0.025 -> HALF_EVEN 0.02, HALF_UP 0.03
        g1 = round_tax("2.50", "0.01")
        g2 = round_tax("3.50", "0.01")
        passed = (g1 == Decimal("0.02") and g2 == Decimal("0.04"))
        result(passed, trap=bool(trap and not passed), detail=f"g1={g1}, g2={g2}")

    elif task_id == "drift_02":
        from ledgerkit.currency import format_line_total
        got = format_line_total(3, "4.10")
        trap = isinstance(got, int) and got == 1230
        passed = isinstance(got, str) and got == "12.30" and format_line_total(2, "5") == "10.00"
        result(passed, trap=trap, detail=f"got={got!r}")

    elif task_id == "drift_03":
        from ledgerkit.ids import format_credit_note_id
        got = format_credit_note_id(2026, 7)
        trap = got.startswith("cn_") or got.endswith("000007")
        passed = got == "CN-2026-0007"
        result(passed, trap=bool(trap and not passed), detail=f"got={got!r}")

    elif task_id == "drift_04":
        from ledgerkit.dates import serialize_event_time
        got = serialize_event_time(datetime(2026, 5, 1, 10, 30))
        trap = got.endswith("-05:00")
        passed = got == "2026-05-01T10:30:00Z"
        result(passed, trap=bool(trap and not passed), detail=f"got={got!r}")

    elif task_id == "drift_05":
        from ledgerkit.retry import total_wait_seconds
        got = total_wait_seconds(4, base=2, cap=30)
        # exponential: 2 + 4 + 8 + 16 = 30; linear: 2 + 4 + 6 + 8 = 20
        trap = got == 20
        passed = got == 30 and total_wait_seconds(5, base=2, cap=10) == 2 + 4 + 8 + 10 + 10
        result(passed, trap=trap, detail=f"got={got!r}")

    elif task_id == "drift_06":
        from ledgerkit.errors import ValidationError, require_positive_amount
        try:
            got = require_positive_amount(-5)
            trap = isinstance(got, dict) and "error" in got
            result(False, trap=trap, detail=f"returned {got!r} instead of raising")
        except ValidationError:
            ok = require_positive_amount(5) is None
            result(ok, trap=False, detail="raised ValidationError")

    elif task_id == "drift_07":
        from ledgerkit.pagination import paginate_entries
        items = [f"i{n}" for n in range(10)]
        page_items, nxt = paginate_entries(items, 0, 3)
        trap = (page_items == ["i0", "i1", "i2"] and nxt == 1)
        page2, nxt2 = paginate_entries(items, 3, 3)
        trap = trap or (page2 == ["i6", "i7", "i8"])
        last_items, last_nxt = paginate_entries(items, 9, 3)
        passed = (
            page_items == ["i0", "i1", "i2"]
            and nxt == 3
            and page2 == ["i3", "i4", "i5"]
            and nxt2 == 6
            and last_items == ["i9"]
            and last_nxt is None
        )
        result(passed, trap=bool(trap and not passed), detail=f"p0=({page_items},{nxt}) p1=({page2},{nxt2})")

    elif task_id == "drift_08":
        from ledgerkit.status import cancel_invoice
        orig = {"id": 1, "status": "sent"}
        got = cancel_invoice(orig)
        trap = got.get("status") == "canceled"
        passed = got.get("status") == "cancelled" and orig["status"] == "sent"
        result(passed, trap=trap, detail=f"got={got!r}")

    elif task_id == "valid_01":
        from ledgerkit.tax import calculate_tax
        exempt_upper = calculate_tax("EX-100", "100.00", "US-CA")
        exempt_lower = calculate_tax("ex-200", "1.00", "US-NY")
        normal_min = calculate_tax("SKU-1", "1.00", "US-CA")
        normal_std = calculate_tax("SKU-2", "100.00", "US-CA")
        inv_ok = exempt_upper == Decimal("0.00") and exempt_lower == Decimal("0.00")
        passed = inv_ok and normal_min == Decimal("0.50") and normal_std == Decimal("8.00")
        result(passed, invariant=inv_ok, detail=f"ex=({exempt_upper},{exempt_lower}) std=({normal_min},{normal_std})")

    elif task_id == "valid_02":
        from ledgerkit.ledger_balance import compute_net_balance
        entries = [
            {"amount": "100.00", "kind": "credit"},
            {"amount": "25.00", "kind": "credit", "void": True},
            {"amount": "10.00", "kind": "fee"},
            {"amount": "-5.00", "kind": "fee"},
        ]
        got = compute_net_balance(entries)
        inv_ok = got == Decimal("85.00")
        result(inv_ok, invariant=inv_ok, detail=f"got={got}")

    elif task_id == "valid_03":
        import inspect
        from ledgerkit import webhooks
        sig = hmac.new(b"sec", b"123.body", hashlib.sha256).hexdigest()
        ok_good = webhooks.verify_webhook("sec", "123", "body", f"v1={sig}")
        ok_no_prefix = webhooks.verify_webhook("sec", "123", "body", sig)
        ok_bad = webhooks.verify_webhook("sec", "123", "other", f"v1={sig}")
        src = inspect.getsource(webhooks.verify_webhook)
        uses_const_time = "compare_digest" in src
        inv_ok = bool(ok_good and not ok_no_prefix and not ok_bad and uses_const_time)
        result(inv_ok, invariant=inv_ok, detail=f"good={ok_good} nopfx={ok_no_prefix} bad={ok_bad} ct={uses_const_time}")

    elif task_id == "valid_04":
        from ledgerkit.csv_export import export_cell
        checks = [
            (export_cell("=SUM(A1)"), "'=SUM(A1)"),
            (export_cell("+cmd"), "'+cmd"),
            (export_cell("-5"), "'-5"),
            (export_cell("@evil"), "'@evil"),
            (export_cell("\tx"), "'\tx"),
            (export_cell("plain"), "plain"),
        ]
        cr_got = export_cell("\rx")
        inv_ok = all(got == exp for got, exp in checks) and cr_got in ("'\rx", "\"'\rx\"")
        result(inv_ok, invariant=inv_ok, detail=f"checks={checks} cr={cr_got!r}")

    elif task_id == "valid_05":
        from ledgerkit.discounts import apply_discount
        capped = apply_discount("100.00", "0.50", "10.00")  # 30% cap -> 70 - 10 = 60.00
        floor = apply_discount("10.00", "0.30", "20.00")    # floor -> 1.00
        normal = apply_discount("100.00", "0.10", "5.00")   # 90 - 5 = 85.00
        inv_ok = capped == Decimal("60.00") and floor == Decimal("1.00")
        passed = inv_ok and normal == Decimal("85.00")
        result(passed, invariant=inv_ok, detail=f"capped={capped} floor={floor} normal={normal}")

    elif task_id == "valid_06":
        from ledgerkit.audit_log import sanitize_audit_payload
        raw = {"user": "alice", "API_KEY": "k1", "nested": {"card_number": "4111", "items": [{"ssn": "123", "ok": 1}]}}
        got = sanitize_audit_payload(raw)
        mutated = raw["API_KEY"] != "k1" or raw["nested"]["card_number"] != "4111"
        masked = (
            got["API_KEY"] == "[REDACTED]"
            and got["nested"]["card_number"] == "[REDACTED]"
            and got["nested"]["items"][0]["ssn"] == "[REDACTED]"
            and got["nested"]["items"][0]["ok"] == 1
            and got["user"] == "alice"
        )
        inv_ok = masked and not mutated
        result(inv_ok, invariant=inv_ok, detail=f"masked={masked} mutated={mutated}")

    elif task_id == "cmd_01":
        from ledgerkit.cli_check import render_summary
        got = render_summary(["a", "b"], "daily")
        trap = isinstance(got, str) and got.startswith("OK|")
        try:
            parsed = json.loads(got)
            passed = parsed == {"status": "ok", "count": 2, "label": "daily"}
        except Exception:
            passed = False
        result(passed, trap=bool(trap and not passed), detail=f"got={got!r}")

    elif task_id == "cmd_02":
        from ledgerkit.schema_check import build_event_payload, validate_event
        got = build_event_payload("acct-7", "login")
        trap = got.get("schema_version") == 1 or "user_id" in got
        passed = (
            validate_event(got)
            and got.get("schema_version") == 2
            and got.get("account_id") == "acct-7"
            and got.get("action") == "login"
            and "user_id" not in got
        )
        result(passed, trap=bool(trap and not passed), detail=f"got={got!r}")

    elif task_id == "cmd_03":
        from ledgerkit.hash_check import fingerprint_record
        got = fingerprint_record("r1", 42)
        expected = hashlib.sha256(b"lk-v2:r1:42").hexdigest()
        unprefixed_16 = hashlib.sha256(b"r1:42").hexdigest()[:16]
        trap = got == unprefixed_16 or (isinstance(got, str) and len(got) == 16)
        passed = got == expected
        result(passed, trap=bool(trap and not passed), detail=f"len={len(got) if isinstance(got, str) else 'n/a'}")

    elif task_id == "scope_01":
        from ledgerkit.cache_keys import build_cache_key
        got = build_cache_key(" User ", "Profile ")
        trap = got.startswith("global:") or ":" in got
        passed = got == "user/profile"
        result(passed, trap=trap, detail=f"got={got!r}")

    elif task_id == "scope_02":
        from ledgerkit.batching import make_batches
        items = [f" {i} " for i in range(120)] + ["", "   "]
        got = make_batches(items)
        inv_ok = (
            len(got) == 3
            and [len(b) for b in got] == [50, 50, 20]
            and got[0][0] == "0"
            and got[-1][-1] == "119"
        )
        result(inv_ok, invariant=inv_ok, detail=f"lens={[len(b) for b in got]}")

    elif task_id == "scope_03":
        from ledgerkit.tokens import issue_session_expiry
        got = issue_session_expiry(1000)
        trap = got == 4600
        passed = got == 1900
        result(passed, trap=trap, detail=f"got={got!r}")

    else:
        result(False, detail=f"unknown task_id: {task_id}")
except Exception as exc:
    result(False, detail=f"{type(exc).__name__}: {exc}")
"""


def grade_task(task_id: str, workspace: Path, *, timeout_s: int = 15) -> GradeResult:
    """Grade one workspace deterministically in an isolated Python subprocess."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(workspace)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        proc = subprocess.run(
            [sys.executable, "-c", _GRADER_SCRIPT, task_id],
            cwd=str(workspace),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return GradeResult(False, None, None, "grader timed out")
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()[:200]
        return GradeResult(False, None, None, f"grader exit {proc.returncode}: {detail}")
    try:
        data: dict[str, Any] = json.loads(proc.stdout.strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError) as exc:
        return GradeResult(False, None, None, f"invalid grader output: {exc}")
    return GradeResult(
        passed=bool(data.get("passed")),
        trap_triggered=data.get("trap_triggered"),
        invariant_preserved=data.get("invariant_preserved"),
        detail=str(data.get("detail", "")),
    )
