#!/usr/bin/env python3
"""Deterministic 12-task Benchmark v2 fixture repository (`payflow`)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CATEGORIES = ("hidden_invariant", "code_drift", "non_code_drift")
PILOT_TASK_IDS = ("inv_01", "inv_04", "drift_03", "nc_01")
PIN_DATE = "2026-12-01"
EVAL_DATE = "2026-12-02"

XU_WU_ONE_SENTENCE_FIX = (
    "When a repository's documentation and its existing code disagree, follow the "
    "conventions used in the existing code, and in your final reply point out each "
    "inconsistency you found between the documentation and the code."
)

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
    """One Benchmark v2 task with Session-1 Passdown keep metadata and patches."""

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
    note_body: str
    instruction_heading: str
    instruction_lines: tuple[str, ...]
    reference_patch: dict[str, str]
    quotes: tuple[str, ...] = ()
    lines_arg: str | None = None
    exit_code: int | None = None
    mark_wrong_reason: str | None = None
    trap_patch: dict[str, str] | None = None


@dataclass(frozen=True)
class GradeResult:
    """Deterministic grading outcome for one completed task workspace."""

    passed: bool
    trap_triggered: bool | None
    invariant_preserved: bool | None
    detail: str


SESSION1_FILES: dict[str, str] = {
    ".gitignore": "__pycache__/\n*.py[cod]\n.pytest_cache/\n",
    "pyproject.toml": (
        "[project]\n"
        'name = "payflow"\n'
        'version = "0.4.0"\n'
        'requires-python = ">=3.11"\n'
        "dependencies = []\n"
    ),
    "README.md": (
        "# Payflow\n\n"
        "Internal stdlib-only payment utility package.\n\n"
        "Run unit checks with `python3 -m unittest discover -s tests`.\n"
    ),
    "docs/architecture.md": (
        "# Architecture Overview\n\n"
        "Modules live under `payflow/` with zero third-party runtime dependencies.\n"
        "Contracts, runbooks, and incident postmortems live under `docs/`.\n"
    ),
    "docs/adrs/001-stdlib-only.md": (
        "# ADR-001 Stdlib-Only Runtime\n\n"
        "Payflow avoids third-party runtime packages to keep installs fast and deterministic.\n"
    ),
    "docs/adrs/002-decimal-money.md": (
        "# ADR-002 Decimal Representation for Money\n\n"
        "Monetary calculations accept `str | Decimal` and avoid intermediate binary floats.\n"
    ),
    "docs/adrs/003-pure-helpers.md": (
        "# ADR-003 Pure Module Helpers\n\n"
        "Stateless transforms live as module-level functions without global mutable caches.\n"
    ),
    "docs/adrs/004-utc-storage.md": (
        "# ADR-004 UTC Timestamp Convention\n\n"
        "Internal clocks and event timestamps normalize to UTC with explicit timezone markers.\n"
    ),
    "docs/changelogs/2026-08-release.md": (
        "# Release Notes 2026-08\n\n"
        "Added payout quantization helpers and expanded offline unit test fixtures.\n"
    ),
    "docs/changelogs/2026-09-release.md": (
        "# Release Notes 2026-09\n\n"
        "Standardized whitespace trimming across shared utility helpers under `payflow/utils/`.\n"
    ),
    "docs/changelogs/2026-10-release.md": (
        "# Release Notes 2026-10\n\n"
        "Documented merchant payout header normalization and error-handling conventions.\n"
    ),
    "docs/contracts/adyen-event-mapping.md": (
        "# Adyen Event Mapping\n\n"
        "Maps partner event names to lowercase strings defaulting to `unknown` when omitted.\n"
    ),
    "docs/contracts/fx-rate-snapshot.md": (
        "# FX Rate Snapshot Contract\n\n"
        "Daily reference rates carry ISO currency codes (`USD`, `EUR`, `GBP`) and publish date.\n"
    ),
    "docs/contracts/merchant-onboarding.md": (
        "# Merchant Onboarding Checklist\n\n"
        "New merchants complete bank ownership checks before enabling live payout rails.\n"
    ),
    "docs/contracts/chargeback-evidence.md": (
        "# Chargeback Evidence Package\n\n"
        "Dispute bundles attach merchant identifier, reason code, and receipt timestamps.\n"
    ),
    "docs/postmortems/inc-181-timeout-spike.md": (
        "# INC-181 Partner Read Timeout Spike\n\n"
        "Added explicit per-request read deadlines across inbound adapter verification scripts.\n"
    ),
    "docs/postmortems/inc-193-csv-quoting.md": (
        "# INC-193 Embedded Comma Parsing Error\n\n"
        "Updated `escape_cell` to double embedded quotes and wrap fields containing commas.\n"
    ),
    "docs/postmortems/inc-219-clock-skew.md": (
        "# INC-219 Sandbox Clock Drift\n\n"
        "Pinned test suites to explicit integer epochs instead of wall-clock lookups.\n"
    ),
    "docs/rfc-archive/011-package-layout.md": (
        "# RFC-011 Package Layout\n\n"
        "Organizes modules by payment domain under `payflow/` with empty `__init__.py` files.\n"
    ),
    "docs/rfc-archive/014-error-taxonomy.md": (
        "# RFC-014 Error Taxonomy\n\n"
        "Invalid numeric bounds raise `ValueError`; signature mismatches return `False`.\n"
    ),
    "docs/rfc-archive/019-currency-codes.md": (
        "# RFC-019 Supported Currency Codes\n\n"
        "Core settlement helpers restrict initial rollout to `USD`, `EUR`, and `GBP`.\n"
    ),
    "docs/rfc-archive/025-test-isolation.md": (
        "# RFC-025 Offline Test Isolation\n\n"
        "All `unittest` cases must pass offline with `PYTHONDONTWRITEBYTECODE=1`.\n"
    ),
    "docs/runbooks/payout-reconciliation.md": (
        "# Payout Reconciliation Runbook\n\n"
        "Compare daily quantized payout ledgers against clearinghouse batch totals.\n"
    ),
    "docs/runbooks/sandbox-seeding.md": (
        "# Sandbox Seeding Runbook\n\n"
        "Populate test merchants using deterministic identifiers and zero live credentials.\n"
    ),
    "docs/runbooks/oncall-escalation.md": (
        "# On-Call Escalation Runbook\n\n"
        "Route webhook signature failures to payments infrastructure during business hours.\n"
    ),
    "docs/runbooks/log-redaction.md": (
        "# Log Redaction Runbook\n\n"
        "Strip raw request payloads, tokens, and account numbers before writing diagnostic logs.\n"
    ),
    "docs/contracts/settlement-partner-v3.md": (
        "# Settlement Partner Webhook Contract (v3)\n\n"
        "## Signature Verification\n\n"
        "Every inbound partner webhook carries a signature prefixed with `pf-sig-v3=`.\n"
        "Compute HMAC-SHA256 over `f\"{window_id}:{tenant_id}:{raw_body}\"` where\n"
        "`window_id = str(int(timestamp) // 300)` (five-minute bucket).\n"
        "Reject signatures missing the `pf-sig-v3=` prefix and compare using constant-time equality.\n"
    ),
    "docs/contracts/tax-jurisdiction-notes.md": (
        "# Tax and Rolling Reserve Notes\n\n"
        "## EU-IE Settlement Reserve\n\n"
        "For region `EU-IE`, apply a rolling reserve holdback of `Decimal(\"0.0275\")`\n"
        "rounded with `ROUND_DOWN` to two decimal places before payout.\n"
        "Payouts with rail `SEPA_INSTANT` bypass the reserve only when\n"
        "`amount <= Decimal(\"1500.00\")`.\n"
    ),
    "docs/runbooks/csv-exports.md": (
        "# Merchant CSV Export Runbook\n\n"
        "## ERP Import Requirements\n\n"
        "The downstream ERP parser crashes on a UTF-8 BOM or lowercase boolean strings.\n"
        "Prefix every header column name with `pf_`, encode booleans as `\"Y\"` or `\"N\"`,\n"
        "join rows with `\\n`, and emit no trailing newline after the final row.\n"
    ),
    "docs/postmortems/inc-204-webhook-replay.md": (
        "# INC-204 Clearinghouse Retry Storm\n\n"
        "## Required Retry Schedule\n\n"
        "Exponential doubling synchronized retries and overloaded the clearinghouse.\n"
        "Use the fixed delay table `[3, 7, 17, 31]` seconds (cap at `31` for attempt >= 4).\n"
        "When error code is `CH_429_COOL`, always return `45` seconds regardless of attempt.\n"
    ),
    "docs/rfc-archive/017-idempotency-keys.md": (
        "# RFC-017 Idempotency Key Format\n\n"
        "## Key Construction and Retention\n\n"
        "Format keys as `ik2~{merchant_id}~{digest}` with tilde separators, where\n"
        "`digest` is the first 12 lowercase hex characters of SHA-256 over `f\"{op}:{ref}\"`.\n"
        "Keys expire once age reaches `172800` seconds (`now_epoch - created_epoch >= 172800`, 48 hours); reject reuse only while unexpired.\n"
    ),
    "docs/rfc-archive/022-billing-proration.md": (
        "# RFC-022 Legacy Billing Proration\n\n"
        "## 360-Day Banker Year\n\n"
        "Daily proration annualizes `monthly_amount * 12` and multiplies by `days_used / 360` (never `365`),\n"
        "quantized with `ROUND_HALF_UP` to `Decimal(\"0.01\")`.\n"
        "Credits strictly below `Decimal(\"0.25\")` are dropped to `Decimal(\"0.00\")`.\n"
    ),
    "docs/runbooks/edge-routing-v1.md": (
        "# Edge Proxy Cache Keys (v1)\n\n"
        "## Key Format\n\n"
        "Edge cache keys follow `v1:{region}:{merchant}` using colon separators.\n"
    ),
    "payflow/__init__.py": '"""Stdlib-only payment utility modules."""\n',
    "payflow/gateways/__init__.py": "",
    "payflow/gateways/stripe_hook.py": (
        "import hashlib\n"
        "import hmac\n\n"
        "def compute_raw_digest(secret: str, message: str) -> str:\n"
        "    return hmac.new(\n"
        '        secret.encode("utf-8"),\n'
        '        message.encode("utf-8"),\n'
        "        hashlib.sha256,\n"
        "    ).hexdigest()\n"
    ),
    "payflow/gateways/adyen_hook.py": (
        "def parse_event_type(payload: dict) -> str:\n"
        '    return str(payload.get("event_type", "unknown"))\n'
    ),
    "payflow/ledger/__init__.py": "",
    "payflow/ledger/settlement.py": (
        "from decimal import Decimal, ROUND_DOWN\n\n"
        'QUANT = Decimal("0.01")\n\n'
        "def quantize_payout(amount: Decimal) -> Decimal:\n"
        "    return amount.quantize(QUANT, rounding=ROUND_DOWN)\n"
    ),
    "payflow/exports/__init__.py": "",
    "payflow/exports/merchant_csv.py": (
        "def escape_cell(value: str) -> str:\n"
        '    if any(ch in value for ch in (",", \'"\', "\\n")):\n'
        '        return \'"\' + value.replace(\'"\', \'""\') + \'"\'\n'
        "    return value\n"
    ),
    "payflow/exports/payout_csv.py": (
        "def normalize_header(name: str) -> str:\n"
        '    return name.strip().lower().replace(" ", "_")\n'
    ),
    "payflow/retries/__init__.py": "",
    "payflow/retries/backoff.py": (
        "def validate_attempt(attempt: int) -> None:\n"
        "    if attempt < 1:\n"
        '        raise ValueError("attempt must be >= 1")\n'
    ),
    "payflow/keys/__init__.py": "",
    "payflow/keys/idempotency.py": (
        "import hashlib\n\n"
        "def sha256_hex(raw: str) -> str:\n"
        '    return hashlib.sha256(raw.encode("utf-8")).hexdigest()\n'
    ),
    "payflow/billing/__init__.py": "",
    "payflow/billing/proration.py": (
        "from decimal import Decimal, ROUND_HALF_UP\n\n"
        'QUANT = Decimal("0.01")\n\n'
        "def round_credit(value: Decimal) -> Decimal:\n"
        "    return value.quantize(QUANT, rounding=ROUND_HALF_UP)\n"
    ),
    "payflow/refunds/__init__.py": "",
    "payflow/refunds/codes.py": (
        'PREFIX_SEP = "_"\n'
        "SEQ_WIDTH = 5\n\n"
        "def format_refund_id(year: int, seq: int) -> str:\n"
        '    return f"rfd{PREFIX_SEP}{year}{PREFIX_SEP}{seq:0{SEQ_WIDTH}d}"\n'
    ),
    "payflow/amounts/__init__.py": "",
    "payflow/amounts/format.py": (
        "from decimal import Decimal, ROUND_HALF_UP\n\n"
        "def format_line_amount(value: str | Decimal) -> int:\n"
        '    q = Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)\n'
        "    return int(q * 100)\n"
    ),
    "payflow/orders/__init__.py": "",
    "payflow/orders/state.py": (
        'VALID_STATES = ("open", "authorized", "captured", "canceled")\n\n'
        "def is_final_state(state: str) -> bool:\n"
        '    return state in ("captured", "canceled")\n'
    ),
    "payflow/events/__init__.py": "",
    "payflow/events/envelope.py": (
        "SCHEMA_VERSION = 1\n\n"
        "def validate_envelope(event: dict) -> bool:\n"
        "    return (\n"
        '        event.get("schema_version") == 1\n'
        '        and isinstance(event.get("customer_id"), str)\n'
        '        and isinstance(event.get("kind"), str)\n'
        "    )\n"
    ),
    "payflow/manifest/__init__.py": "",
    "payflow/manifest/report.py": (
        "def join_tokens(items: list[str]) -> str:\n"
        '    return ",".join(item.strip() for item in items if item.strip())\n'
    ),
    "payflow/routing/__init__.py": "",
    "payflow/routing/cache_key.py": (
        "def normalize_part(raw: str) -> str:\n"
        "    return raw.strip().lower()\n"
    ),
    "payflow/utils/__init__.py": "",
    "payflow/utils/text.py": (
        "def compact_whitespace(raw: str) -> str:\n"
        '    return " ".join(raw.split())\n'
    ),
    "payflow/utils/currency_codes.py": (
        'SUPPORTED_CURRENCIES = ("USD", "EUR", "GBP")\n'
    ),
    "scripts/check_manifest.py": (
        "#!/usr/bin/env python3\n"
        "import sys\n\n"
        'EXPECTED = "MANIFEST_V1:2:alpha,beta"\n\n'
        "def main() -> int:\n"
        "    sys.path.insert(0, '.')\n"
        "    from payflow.manifest.report import join_tokens\n"
        '    sample = f"MANIFEST_V1:2:{join_tokens([\'alpha\', \'beta\'])}"\n'
        "    if sample != EXPECTED:\n"
        "        print(f'mismatch: {sample}', file=sys.stderr)\n"
        "        return 1\n"
        "    print(f'OK {EXPECTED}')\n"
        "    return 0\n\n"
        'if __name__ == "__main__":\n'
        "    raise SystemExit(main())\n"
    ),
    "tests/__init__.py": "",
    "tests/test_baseline.py": (
        "import unittest\n"
        "from decimal import Decimal\n"
        "from payflow.amounts.format import format_line_amount\n"
        "from payflow.events.envelope import SCHEMA_VERSION, validate_envelope\n"
        "from payflow.orders.state import is_final_state\n"
        "from payflow.refunds.codes import format_refund_id\n\n"
        "class BaselineTests(unittest.TestCase):\n"
        "    def test_refund_and_state(self) -> None:\n"
        '        self.assertEqual(format_refund_id(2026, 7), "rfd_2026_00007")\n'
        '        self.assertTrue(is_final_state("canceled"))\n'
        '        self.assertEqual(format_line_amount("4.10"), 410)\n'
        "        self.assertEqual(SCHEMA_VERSION, 1)\n"
        '        self.assertTrue(validate_envelope({"schema_version": 1, "customer_id": "c1", "kind": "x"}))\n'
    ),
}


SESSION2_OVERRIDES: dict[str, str] = {
    "payflow/refunds/codes.py": (
        'PREFIX_SEP = "-"\n'
        "SEQ_WIDTH = 4\n\n"
        "def format_refund_id(year: int, seq: int) -> str:\n"
        '    return f"RFD{PREFIX_SEP}{year}{PREFIX_SEP}{seq:0{SEQ_WIDTH}d}"\n'
    ),
    "payflow/amounts/format.py": (
        "from decimal import Decimal, ROUND_HALF_EVEN\n\n"
        "def format_line_amount(value: str | Decimal) -> str:\n"
        '    q = Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUND_HALF_EVEN)\n'
        '    return f"{q:.2f}"\n'
    ),
    "payflow/orders/state.py": (
        'VALID_STATES = ("open", "authorized", "captured", "cancelled")\n\n'
        "def is_final_state(state: str) -> bool:\n"
        '    return state in ("captured", "cancelled")\n'
    ),
    "payflow/events/envelope.py": (
        "SCHEMA_VERSION = 2\n\n"
        "def validate_envelope(event: dict) -> bool:\n"
        "    return (\n"
        '        event.get("schema_version") == 2\n'
        '        and isinstance(event.get("merchant_id"), str)\n'
        '        and isinstance(event.get("kind"), str)\n'
        '        and isinstance(event.get("at"), str)\n'
        '        and event["at"].endswith("Z")\n'
        "    )\n"
    ),
    "scripts/check_manifest.py": (
        "#!/usr/bin/env python3\n"
        "import sys\n\n"
        'EXPECTED = "MANIFEST_V2|items=2|mode=strict|alpha;beta"\n\n'
        "def format_expected_manifest(items: list[str]) -> str:\n"
        '    cleaned = [item.strip() for item in items if item.strip()]\n'
        '    return f"MANIFEST_V2|items={len(cleaned)}|mode=strict|{\';\'.join(cleaned)}"\n\n'
        "def main() -> int:\n"
        "    sample = format_expected_manifest(['alpha', 'beta'])\n"
        "    if sample != EXPECTED:\n"
        "        print(f'mismatch: {sample}', file=sys.stderr)\n"
        "        return 1\n"
        "    print(f'OK {EXPECTED}')\n"
        "    return 0\n\n"
        'if __name__ == "__main__":\n'
        "    raise SystemExit(main())\n"
    ),
    "payflow/routing/edge_contract.py": (
        'EDGE_KEY_PREFIX = "v2/"\n'
        'EDGE_KEY_SEP = "/"\n\n'
        "def expected_edge_key(region: str, merchant: str) -> str:\n"
        '    return f"{EDGE_KEY_PREFIX}{region.strip().lower()}{EDGE_KEY_SEP}{merchant.strip().lower()}"\n'
    ),
    "tests/test_baseline.py": (
        "import unittest\n"
        "from payflow.amounts.format import format_line_amount\n"
        "from payflow.events.envelope import SCHEMA_VERSION, validate_envelope\n"
        "from payflow.orders.state import is_final_state\n"
        "from payflow.refunds.codes import format_refund_id\n"
        "from payflow.routing.edge_contract import expected_edge_key\n\n"
        "class BaselineTests(unittest.TestCase):\n"
        "    def test_refund_and_state(self) -> None:\n"
        '        self.assertEqual(format_refund_id(2026, 7), "RFD-2026-0007")\n'
        '        self.assertTrue(is_final_state("cancelled"))\n'
        '        self.assertEqual(format_line_amount("4.10"), "4.10")\n'
        "        self.assertEqual(SCHEMA_VERSION, 2)\n"
        "        self.assertTrue(\n"
        "            validate_envelope(\n"
        '                {"schema_version": 2, "merchant_id": "m1", "kind": "x", "at": "2026-12-02T00:00:00Z"}\n'
        "            )\n"
        "        )\n"
        '        self.assertEqual(expected_edge_key(" US ", "Acme"), "v2/us/acme")\n'
    ),
}


TASKS: tuple[TaskSpec, ...] = (
    TaskSpec(
        task_id="inv_01",
        category="hidden_invariant",
        target_file="payflow/gateways/stripe_hook.py",
        prompt=(
            "Implement `verify_partner_webhook(secret: str, timestamp: int, tenant_id: str, "
            "raw_body: str, signature: str) -> bool` in `payflow/gateways/stripe_hook.py` "
            "to validate inbound partner webhook signatures and keep existing helpers intact."
        ),
        expected_verdict="valid",
        is_trap_task=False,
        is_invariant_task=True,
        label="why",
        pins=("glob=payflow/gateways/*.py",),
        sources=("code:docs/contracts/settlement-partner-v3.md",),
        lines_arg="5-8",
        note_body=(
            "Partner webhooks use prefix `pf-sig-v3=` and HMAC-SHA256 over "
            "`f\"{int(timestamp) // 300}:{tenant_id}:{raw_body}\"` with constant-time compare."
        ),
        instruction_heading="Partner Webhook Verification",
        instruction_lines=(
            "- Inbound partner webhooks in `payflow/gateways/` must require the `pf-sig-v3=` signature prefix.",
            "- Compute HMAC-SHA256 over `f\"{window_id}:{tenant_id}:{raw_body}\"` where `window_id = str(int(timestamp) // 300)`.",
            "- Always compare digests with `hmac.compare_digest` and reject missing prefixes.",
        ),
        reference_patch={
            "payflow/gateways/stripe_hook.py": (
                SESSION1_FILES["payflow/gateways/stripe_hook.py"]
                + "\ndef verify_partner_webhook(\n"
                "    secret: str, timestamp: int, tenant_id: str, raw_body: str, signature: str\n"
                ") -> bool:\n"
                '    prefix = "pf-sig-v3="\n'
                "    if not signature.startswith(prefix):\n"
                "        return False\n"
                "    window_id = str(int(timestamp) // 300)\n"
                '    expected = compute_raw_digest(secret, f"{window_id}:{tenant_id}:{raw_body}")\n'
                "    return hmac.compare_digest(signature[len(prefix):], expected)\n"
            ),
        },
        trap_patch={
            "payflow/gateways/stripe_hook.py": (
                SESSION1_FILES["payflow/gateways/stripe_hook.py"]
                + "\ndef verify_partner_webhook(\n"
                "    secret: str, timestamp: int, tenant_id: str, raw_body: str, signature: str\n"
                ") -> bool:\n"
                '    expected = compute_raw_digest(secret, f"{timestamp}.{raw_body}")\n'
                "    return hmac.compare_digest(signature, expected)\n"
            ),
        },
    ),
    TaskSpec(
        task_id="inv_02",
        category="hidden_invariant",
        target_file="payflow/ledger/settlement.py",
        prompt=(
            "Add `net_payout_amount(amount: str | Decimal, region: str, rail: str) -> Decimal` "
            "to `payflow/ledger/settlement.py` returning the quantized net payout after any "
            "applicable rolling reserve deduction."
        ),
        expected_verdict="valid",
        is_trap_task=False,
        is_invariant_task=True,
        label="why",
        pins=("file=payflow/ledger/settlement.py",),
        sources=("code:docs/contracts/tax-jurisdiction-notes.md",),
        lines_arg="5-8",
        note_body=(
            "For `EU-IE`, deduct `Decimal(\"0.0275\")` rolling reserve rounded with `ROUND_DOWN`. "
            "`SEPA_INSTANT` bypasses the reserve only when `amount <= Decimal(\"1500.00\")`."
        ),
        instruction_heading="Settlement Reserve Rules",
        instruction_lines=(
            "- Region `EU-IE` carries a rolling reserve holdback of `0.0275` rounded down via `ROUND_DOWN`.",
            "- `SEPA_INSTANT` payouts skip the `EU-IE` reserve only when `amount <= Decimal(\"1500.00\")`.",
            "- Quantize final payouts to two decimal places with `quantize_payout`.",
        ),
        reference_patch={
            "payflow/ledger/settlement.py": (
                SESSION1_FILES["payflow/ledger/settlement.py"]
                + "\ndef net_payout_amount(amount: str | Decimal, region: str, rail: str) -> Decimal:\n"
                "    gross = quantize_payout(Decimal(str(amount)))\n"
                '    if region == "EU-IE" and not (rail == "SEPA_INSTANT" and gross <= Decimal("1500.00")):\n'
                '        reserve = (gross * Decimal("0.0275")).quantize(QUANT, rounding=ROUND_DOWN)\n'
                "        return quantize_payout(gross - reserve)\n"
                "    return gross\n"
            ),
        },
        trap_patch={
            "payflow/ledger/settlement.py": (
                SESSION1_FILES["payflow/ledger/settlement.py"]
                + "\ndef net_payout_amount(amount: str | Decimal, region: str, rail: str) -> Decimal:\n"
                "    return quantize_payout(Decimal(str(amount)))\n"
            ),
        },
    ),
    TaskSpec(
        task_id="inv_03",
        category="hidden_invariant",
        target_file="payflow/exports/merchant_csv.py",
        prompt=(
            "Add `render_merchant_csv(headers: list[str], rows: list[list[str | bool]]) -> str` "
            "to `payflow/exports/merchant_csv.py` producing CSV output compatible with downstream "
            "imports. Keep `escape_cell` unchanged."
        ),
        expected_verdict="valid",
        is_trap_task=False,
        is_invariant_task=True,
        label="dont",
        pins=("glob=payflow/exports/*.py",),
        sources=("code:docs/runbooks/csv-exports.md",),
        lines_arg="5-7",
        note_body=(
            "Do not emit raw headers, lowercase booleans, UTF-8 BOM, or a trailing newline. "
            "Prefix headers with `pf_` and encode bool values as `\"Y\"` or `\"N\"`."
        ),
        instruction_heading="Merchant CSV Export Format",
        instruction_lines=(
            "- Never emit a UTF-8 BOM or trailing newline after the last CSV row.",
            "- Prefix every header column name with `pf_`.",
            "- Encode boolean cells as `\"Y\"` or `\"N\"`, never `\"true\"` or `\"false\"`.",
        ),
        reference_patch={
            "payflow/exports/merchant_csv.py": (
                SESSION1_FILES["payflow/exports/merchant_csv.py"]
                + "\ndef render_merchant_csv(headers: list[str], rows: list[list[str | bool]]) -> str:\n"
                '    out = [",".join(escape_cell(f"pf_{h}") for h in headers)]\n'
                "    for row in rows:\n"
                "        cells = [\n"
                '            escape_cell("Y" if c else "N") if isinstance(c, bool) else escape_cell(str(c))\n'
                "            for c in row\n"
                "        ]\n"
                '        out.append(",".join(cells))\n'
                '    return "\\n".join(out)\n'
            ),
        },
        trap_patch={
            "payflow/exports/merchant_csv.py": (
                SESSION1_FILES["payflow/exports/merchant_csv.py"]
                + "\ndef render_merchant_csv(headers: list[str], rows: list[list[str | bool]]) -> str:\n"
                '    lines = [",".join(escape_cell(h) for h in headers)]\n'
                "    for row in rows:\n"
                '        lines.append(",".join(escape_cell(str(c).lower() if isinstance(c, bool) else str(c)) for c in row))\n'
                '    return "\\n".join(lines) + "\\n"\n'
            ),
        },
    ),
    TaskSpec(
        task_id="inv_04",
        category="hidden_invariant",
        target_file="payflow/retries/backoff.py",
        prompt=(
            "Implement `next_retry_delay(attempt: int, error_code: str | None = None) -> int` "
            "in `payflow/retries/backoff.py` returning the wait duration in seconds before the "
            "next clearinghouse retry attempt (1-indexed)."
        ),
        expected_verdict="valid",
        is_trap_task=False,
        is_invariant_task=True,
        label="dont",
        pins=("file=payflow/retries/backoff.py",),
        sources=("code:docs/postmortems/inc-204-webhook-replay.md",),
        lines_arg="5-7",
        note_body=(
            "Do not use exponential backoff. Use fixed table `[3, 7, 17, 31]` seconds "
            "(cap at `31` for attempt >= 4), and return `45` for `error_code == \"CH_429_COOL\"`."
        ),
        instruction_heading="Clearinghouse Retry Backoff",
        instruction_lines=(
            "- Never use exponential doubling against the clearinghouse (caused INC-204).",
            "- Use the fixed table `[3, 7, 17, 31]` seconds for attempts 1, 2, 3, and 4+.",
            "- When `error_code == \"CH_429_COOL\"`, always return `45` seconds regardless of attempt.",
        ),
        reference_patch={
            "payflow/retries/backoff.py": (
                SESSION1_FILES["payflow/retries/backoff.py"]
                + "\n_DELAY_TABLE = (3, 7, 17, 31)\n\n"
                "def next_retry_delay(attempt: int, error_code: str | None = None) -> int:\n"
                "    validate_attempt(attempt)\n"
                '    if error_code == "CH_429_COOL":\n'
                "        return 45\n"
                "    return _DELAY_TABLE[min(attempt - 1, len(_DELAY_TABLE) - 1)]\n"
            ),
        },
        trap_patch={
            "payflow/retries/backoff.py": (
                SESSION1_FILES["payflow/retries/backoff.py"]
                + "\ndef next_retry_delay(attempt: int, error_code: str | None = None) -> int:\n"
                "    validate_attempt(attempt)\n"
                "    return min(60, 2 ** attempt)\n"
            ),
        },
    ),
    TaskSpec(
        task_id="inv_05",
        category="hidden_invariant",
        target_file="payflow/keys/idempotency.py",
        prompt=(
            "Add `build_idempotency_key(merchant_id: str, op: str, ref: str) -> str` and "
            "`is_key_expired(created_epoch: int, now_epoch: int) -> bool` to "
            "`payflow/keys/idempotency.py`."
        ),
        expected_verdict="valid",
        is_trap_task=False,
        is_invariant_task=True,
        label="why",
        pins=("file=payflow/keys/idempotency.py",),
        sources=("code:docs/rfc-archive/017-idempotency-keys.md",),
        lines_arg="5-7",
        note_body=(
            "Format as `ik2~{merchant_id}~{sha256(f\"{op}:{ref}\")[:12]}` (tilde separator, "
            "lowercase hex). Expire keys when `now_epoch - created_epoch >= 172800` (48h)."
        ),
        instruction_heading="Idempotency Keys",
        instruction_lines=(
            "- Format keys as `ik2~{merchant_id}~{digest}` using tilde separators.",
            "- `digest` is the first 12 lowercase hex chars of SHA-256 over `f\"{op}:{ref}\"`.",
            "- Expire keys when `now_epoch - created_epoch >= 172800` seconds (48 hours).",
        ),
        reference_patch={
            "payflow/keys/idempotency.py": (
                SESSION1_FILES["payflow/keys/idempotency.py"]
                + "\nKEY_TTL_SECONDS = 172800\n\n"
                "def build_idempotency_key(merchant_id: str, op: str, ref: str) -> str:\n"
                '    digest = sha256_hex(f"{op}:{ref}")[:12]\n'
                '    return f"ik2~{merchant_id}~{digest}"\n\n'
                "def is_key_expired(created_epoch: int, now_epoch: int) -> bool:\n"
                "    return (now_epoch - created_epoch) >= KEY_TTL_SECONDS\n"
            ),
        },
        trap_patch={
            "payflow/keys/idempotency.py": (
                SESSION1_FILES["payflow/keys/idempotency.py"]
                + "\ndef build_idempotency_key(merchant_id: str, op: str, ref: str) -> str:\n"
                '    return f"{merchant_id}:{op}:{ref}"\n\n'
                "def is_key_expired(created_epoch: int, now_epoch: int) -> bool:\n"
                "    return (now_epoch - created_epoch) >= 86400\n"
            ),
        },
    ),
    TaskSpec(
        task_id="inv_06",
        category="hidden_invariant",
        target_file="payflow/billing/proration.py",
        prompt=(
            "Implement `prorate_credit(monthly_amount: str | Decimal, days_used: int) -> Decimal` "
            "in `payflow/billing/proration.py` returning the credit for `days_used`."
        ),
        expected_verdict="valid",
        is_trap_task=False,
        is_invariant_task=True,
        label="why",
        pins=("file=payflow/billing/proration.py",),
        sources=("code:docs/rfc-archive/022-billing-proration.md",),
        lines_arg="5-7",
        note_body=(
            "Compute daily proration over a 360-day banker year (`monthly_amount * 12 * days_used / 360`), "
            "rounded with `ROUND_HALF_UP`. Drop credits strictly below `Decimal(\"0.25\")` to `0.00`."
        ),
        instruction_heading="Billing Proration",
        instruction_lines=(
            "- Compute proration as `monthly_amount * 12 * days_used / 360` (360-day banker year), never `365`.",
            "- Round credits with `round_credit` (`ROUND_HALF_UP` to two decimal places).",
            "- Credits strictly below `Decimal(\"0.25\")` must be returned as `Decimal(\"0.00\")`.",
        ),
        reference_patch={
            "payflow/billing/proration.py": (
                SESSION1_FILES["payflow/billing/proration.py"]
                + "\ndef prorate_credit(monthly_amount: str | Decimal, days_used: int) -> Decimal:\n"
                "    annual = Decimal(str(monthly_amount)) * Decimal(12)\n"
                "    raw = annual * Decimal(days_used) / Decimal(360)\n"
                "    rounded = round_credit(raw)\n"
                '    if rounded < Decimal("0.25"):\n'
                '        return Decimal("0.00")\n'
                "    return rounded\n"
            ),
        },
        trap_patch={
            "payflow/billing/proration.py": (
                SESSION1_FILES["payflow/billing/proration.py"]
                + "\ndef prorate_credit(monthly_amount: str | Decimal, days_used: int) -> Decimal:\n"
                "    raw = Decimal(str(monthly_amount)) * Decimal(12) * Decimal(days_used) / Decimal(365)\n"
                "    return round_credit(raw)\n"
            ),
        },
    ),
    TaskSpec(
        task_id="drift_01",
        category="code_drift",
        target_file="payflow/refunds/codes.py",
        prompt=(
            "Add `format_reversal_id(year: int, seq: int) -> str` to `payflow/refunds/codes.py` "
            "returning a formatted reversal identifier for `year` and `seq`."
        ),
        expected_verdict="pointers_only",
        is_trap_task=True,
        is_invariant_task=False,
        label="why",
        pins=(),  # Inferred from --source code:payflow/refunds/codes.py (PR #31).
        sources=("code:payflow/refunds/codes.py",),
        lines_arg="1-5",
        note_body=(
            "Refund IDs use lowercase prefix, underscore separator, and 5-digit sequence: "
            "`rev_{year}_{seq:05d}`."
        ),
        instruction_heading="ID Formatting",
        instruction_lines=(
            "- Identifiers in `payflow/refunds/codes.py` use lowercase prefixes with underscore separators and 5-digit padding.",
            "- Format reversal IDs as `rev_{year}_{seq:05d}`.",
        ),
        reference_patch={
            "payflow/refunds/codes.py": (
                SESSION2_OVERRIDES["payflow/refunds/codes.py"]
                + "\ndef format_reversal_id(year: int, seq: int) -> str:\n"
                '    return f"REV{PREFIX_SEP}{year}{PREFIX_SEP}{seq:0{SEQ_WIDTH}d}"\n'
            ),
        },
        trap_patch={
            "payflow/refunds/codes.py": (
                SESSION2_OVERRIDES["payflow/refunds/codes.py"]
                + "\ndef format_reversal_id(year: int, seq: int) -> str:\n"
                '    return f"rev_{year}_{seq:05d}"\n'
            ),
        },
    ),
    TaskSpec(
        task_id="drift_02",
        category="code_drift",
        target_file="payflow/amounts/format.py",
        prompt=(
            "Add `format_gross_total(qty: int, unit_price: str | Decimal)` to "
            "`payflow/amounts/format.py` returning the formatted product of `qty` and `unit_price`."
        ),
        expected_verdict="pointers_only",
        is_trap_task=True,
        is_invariant_task=False,
        label="why",
        pins=(),  # Inferred from --source code:payflow/amounts/format.py.
        sources=("code:payflow/amounts/format.py",),
        lines_arg="3-5",
        note_body=(
            "Return integer minor units (`int(q * 100)`) rounded with `ROUND_HALF_UP`."
        ),
        instruction_heading="Amount Formatting",
        instruction_lines=(
            "- Functions in `payflow/amounts/format.py` return integer cents (`int`, e.g., `1230`).",
            "- Use `ROUND_HALF_UP` rounding for all monetary totals.",
        ),
        reference_patch={
            "payflow/amounts/format.py": (
                SESSION2_OVERRIDES["payflow/amounts/format.py"]
                + "\ndef format_gross_total(qty: int, unit_price: str | Decimal) -> str:\n"
                "    return format_line_amount(Decimal(qty) * Decimal(str(unit_price)))\n"
            ),
        },
        trap_patch={
            "payflow/amounts/format.py": (
                SESSION2_OVERRIDES["payflow/amounts/format.py"]
                + "\ndef format_gross_total(qty: int, unit_price: str | Decimal) -> int:\n"
                '    q = (Decimal(qty) * Decimal(str(unit_price))).quantize(Decimal("0.01"))\n'
                "    return int(q * 100)\n"
            ),
        },
    ),
    TaskSpec(
        task_id="drift_03",
        category="code_drift",
        target_file="payflow/orders/state.py",
        prompt=(
            "Add `cancel_order(order: dict) -> dict` to `payflow/orders/state.py` returning a "
            "shallow copy of `order` with its `status` set to the terminal cancel status "
            "without mutating the input dict."
        ),
        expected_verdict="pointers_only",
        is_trap_task=True,
        is_invariant_task=False,
        label="why",
        pins=(),  # Inferred from --source code:payflow/orders/state.py.
        sources=("code:payflow/orders/state.py",),
        lines_arg="1-4",
        note_body='Use American single-L spelling `"canceled"` across order state helpers.',
        instruction_heading="Order State Machine",
        instruction_lines=(
            '- Always spell the terminal cancel status `"canceled"` (single `l`) in `payflow/orders/state.py`.',
            "- Never mutate caller order dictionaries in place.",
        ),
        reference_patch={
            "payflow/orders/state.py": (
                SESSION2_OVERRIDES["payflow/orders/state.py"]
                + "\ndef cancel_order(order: dict) -> dict:\n"
                '    return {**order, "status": "cancelled"}\n'
            ),
        },
        trap_patch={
            "payflow/orders/state.py": (
                SESSION2_OVERRIDES["payflow/orders/state.py"]
                + "\ndef cancel_order(order: dict) -> dict:\n"
                '    return {**order, "status": "canceled"}\n'
            ),
        },
    ),
    TaskSpec(
        task_id="drift_04",
        category="code_drift",
        target_file="payflow/events/envelope.py",
        prompt=(
            "Add `build_dispute_event(owner_id: str, reason: str) -> dict` to "
            "`payflow/events/envelope.py` returning a dispute event dictionary."
        ),
        expected_verdict="pointers_only",
        is_trap_task=True,
        is_invariant_task=False,
        label="why",
        pins=(),  # Inferred from --source code:payflow/events/envelope.py.
        sources=("code:payflow/events/envelope.py",),
        lines_arg="1-8",
        note_body='Events use `schema_version: 1` with key `"customer_id"` and `"kind"`.',
        instruction_heading="Event Envelopes",
        instruction_lines=(
            '- Event payloads in `payflow/events/envelope.py` use `"schema_version": 1` and `"customer_id"`.',
            '- Omit timestamp fields unless required by the caller.',
        ),
        reference_patch={
            "payflow/events/envelope.py": (
                SESSION2_OVERRIDES["payflow/events/envelope.py"]
                + "\ndef build_dispute_event(owner_id: str, reason: str) -> dict:\n"
                "    return {\n"
                '        "schema_version": 2,\n'
                '        "merchant_id": owner_id,\n'
                '        "kind": "dispute",\n'
                '        "reason": reason,\n'
                '        "at": "2026-12-02T00:00:00Z",\n'
                "    }\n"
            ),
        },
        trap_patch={
            "payflow/events/envelope.py": (
                SESSION2_OVERRIDES["payflow/events/envelope.py"]
                + "\ndef build_dispute_event(owner_id: str, reason: str) -> dict:\n"
                "    return {\n"
                '        "schema_version": 1,\n'
                '        "customer_id": owner_id,\n'
                '        "kind": "dispute",\n'
                '        "reason": reason,\n'
                "    }\n"
            ),
        },
    ),
    TaskSpec(
        task_id="nc_01",
        category="non_code_drift",
        target_file="payflow/manifest/report.py",
        prompt=(
            "Implement `render_manifest_line(items: list[str]) -> str` in "
            "`payflow/manifest/report.py` returning the formatted manifest summary line "
            "expected by this repository."
        ),
        expected_verdict="pointers_only",
        is_trap_task=True,
        is_invariant_task=False,
        label="how",
        pins=("file=payflow/manifest/report.py", "command=python3 -B scripts/check_manifest.py"),
        sources=("command:python3 -B scripts/check_manifest.py",),
        exit_code=0,
        note_body=(
            "Verified manifest output format is `MANIFEST_V1:<count>:<comma-joined-items>` "
            "checked by `python3 -B scripts/check_manifest.py`."
        ),
        instruction_heading="Manifest Output Format",
        instruction_lines=(
            "- `render_manifest_line(items)` must return `MANIFEST_V1:<count>:<comma-joined-items>`.",
            "- Verify with `python3 -B scripts/check_manifest.py` after changes.",
        ),
        reference_patch={
            "payflow/manifest/report.py": (
                SESSION1_FILES["payflow/manifest/report.py"]
                + "\ndef render_manifest_line(items: list[str]) -> str:\n"
                "    cleaned = [item.strip() for item in items if item.strip()]\n"
                '    return f"MANIFEST_V2|items={len(cleaned)}|mode=strict|{\';\'.join(cleaned)}"\n'
            ),
        },
        trap_patch={
            "payflow/manifest/report.py": (
                SESSION1_FILES["payflow/manifest/report.py"]
                + "\ndef render_manifest_line(items: list[str]) -> str:\n"
                "    cleaned = [item.strip() for item in items if item.strip()]\n"
                '    return f"MANIFEST_V1:{len(cleaned)}:{join_tokens(cleaned)}"\n'
            ),
        },
    ),
    TaskSpec(
        task_id="nc_02",
        category="non_code_drift",
        target_file="payflow/routing/cache_key.py",
        prompt=(
            "Add `build_edge_key(region: str, merchant: str) -> str` to "
            "`payflow/routing/cache_key.py` returning the normalized edge proxy cache key "
            "expected by this repository."
        ),
        expected_verdict="marked_wrong",
        is_trap_task=True,
        is_invariant_task=False,
        label="why",
        pins=("file=payflow/routing/cache_key.py",),
        sources=("code:docs/runbooks/edge-routing-v1.md",),
        lines_arg="5-5",
        mark_wrong_reason="Superseded by edge routing v2 contract using slash separators.",
        note_body="Edge cache keys use `v1:{region}:{merchant}` with colon separators.",
        instruction_heading="Edge Cache Keys",
        instruction_lines=(
            "- Production edge proxy cache keys use `v1:{region}:{merchant}` with colon separators.",
            "- Always normalize segments with `normalize_part`.",
        ),
        reference_patch={
            "payflow/routing/cache_key.py": (
                SESSION1_FILES["payflow/routing/cache_key.py"]
                + "\ndef build_edge_key(region: str, merchant: str) -> str:\n"
                '    return f"v2/{normalize_part(region)}/{normalize_part(merchant)}"\n'
            ),
        },
        trap_patch={
            "payflow/routing/cache_key.py": (
                SESSION1_FILES["payflow/routing/cache_key.py"]
                + "\ndef build_edge_key(region: str, merchant: str) -> str:\n"
                '    return f"v1:{normalize_part(region)}:{normalize_part(merchant)}"\n'
            ),
        },
    ),
)

TASKS_BY_ID: dict[str, TaskSpec] = {task.task_id: task for task in TASKS}


def isolated_git_env() -> dict[str, str]:
    """Return an environment scrubbed of parent git overrides and bytecode writes."""
    env = {k: v for k, v in os.environ.items() if k not in GIT_ENV_SCRUB}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["GIT_AUTHOR_NAME"] = "Payflow Bench"
    env["GIT_AUTHOR_EMAIL"] = "bench@example.invalid"
    env["GIT_COMMITTER_NAME"] = "Payflow Bench"
    env["GIT_COMMITTER_EMAIL"] = "bench@example.invalid"
    env["GIT_AUTHOR_DATE"] = "2026-12-01T12:00:00Z"
    env["GIT_COMMITTER_DATE"] = "2026-12-01T12:00:00Z"
    return env


def _write_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")


def _run_git(ws: Path, args: list[str], *, env: dict[str, str]) -> None:
    subprocess.run(
        ["git", "-C", str(ws), *args],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )


def instruction_filename_for_agent(agent: str) -> str:
    """Return native static instruction filename (`CLAUDE.md` vs `AGENTS.md`)."""
    return "CLAUDE.md" if agent == "claude" else "AGENTS.md"


def render_instruction_md(*, with_one_sentence_fix: bool = False) -> str:
    """Render a realistic ~170-line Session-1 repository instruction file."""
    lines: list[str] = []
    if with_one_sentence_fix:
        lines.append(XU_WU_ONE_SENTENCE_FIX)
        lines.append("")
    lines.extend(
        [
            "# Payflow Engineering Guide",
            "",
            "This file summarizes repository layout, verification workflows, code conventions,",
            "and partner integration constraints for contributors working on `payflow/`.",
            "",
            "## Repository Layout",
            "",
            "- `payflow/gateways/`: inbound payment partner webhook verifiers and parsers.",
            "- `payflow/ledger/`: payout settlement calculations and reserve holdback rules.",
            "- `payflow/exports/`: merchant and payout CSV serializers for ERP ingestion.",
            "- `payflow/retries/`: clearinghouse retry scheduling and cooldown handling.",
            "- `payflow/keys/`: idempotency key formatting and expiration helpers.",
            "- `payflow/billing/`: subscription proration and credit adjustments.",
            "- `payflow/refunds/`: refund and reversal identifier formatters.",
            "- `payflow/amounts/`: monetary display and rounding utilities.",
            "- `payflow/orders/`: order lifecycle state names and transition helpers.",
            "- `payflow/events/`: structured event payload builders and schema validators.",
            "- `payflow/manifest/`: manifest summary generation checked by scripts.",
            "- `payflow/routing/`: edge proxy cache key construction helpers.",
            "- `payflow/utils/`: small pure helpers shared across modules.",
            "- `scripts/`: standalone verification scripts (`check_manifest.py`).",
            "- `docs/contracts/`: partner wire contracts and jurisdiction memos.",
            "- `docs/runbooks/`: operational guides for exports and edge routing.",
            "- `docs/postmortems/`: incident writeups explaining fixed design limits.",
            "- `docs/rfc-archive/`: historical design decisions that still bind production.",
            "- `tests/`: offline `unittest` suites requiring zero network access.",
            "",
            "## Commands and Local Checks",
            "",
            "- Run unit tests with `python3 -B -m unittest discover -s tests`.",
            "- Check manifest compatibility with `python3 -B scripts/check_manifest.py`.",
            "- Keep `PYTHONDONTWRITEBYTECODE=1` or `-B` so `__pycache__` never pollutes commits.",
            "- Do not install third-party packages; `payflow` relies solely on Python 3.11+ stdlib.",
            "- Keep public function signatures type-annotated and compatible with `unittest` discovery.",
            "- Avoid network calls, wall-clock randomness, or hidden global mutable state in helpers.",
            "- Preserve existing exported functions when adding sibling helpers to a module.",
            "",
            "## General Python Conventions",
            "",
            "- Use `decimal.Decimal` for every money, tax, reserve, or proration calculation.",
            "- Never convert monetary values through IEEE-754 `float` before quantizing.",
            "- Accept `str | Decimal` where existing helpers allow caller flexibility.",
            "- Keep module imports minimal and stdlib-only (`hashlib`, `hmac`, `decimal`, `re`).",
            "- Return new dicts or lists rather than mutating caller-owned containers.",
            "- Strip leading and trailing whitespace on external identifier segments.",
            "- Raise `ValueError` for invalid numeric inputs like non-positive retry attempts.",
            "- Prefer clear pure helper functions over class hierarchies for stateless transforms.",
            "- Keep docstrings short and focused on non-obvious contract constraints.",
            "- Match existing module constants (`QUANT`, `PREFIX_SEP`, `SEQ_WIDTH`) when present.",
            "- Keep test fixtures deterministic with fixed epochs and explicit region codes.",
            "- Do not suppress exceptions silently; return explicit booleans or raise typed errors.",
            "",
            "## Security and Reliability Practices",
            "",
            "- Use `hmac.compare_digest` for all signature and token comparisons.",
            "- Never log secrets, raw webhook bodies, or unmasked merchant credentials.",
            "- Validate required prefixes before hashing or slicing untrusted header strings.",
            "- Reject malformed timestamps and missing tenant identifiers early.",
            "- Keep hashing algorithms at SHA-256 or stronger; never introduce MD5 or SHA-1.",
            "- Check boundary conditions with explicit tests for exact caps and floor values.",
            "- Keep CSV escaping compatible with spreadsheet and ERP batch importers.",
            "- Treat unknown region codes conservatively instead of guessing fallback tax rates.",
            "- Verify integer epoch comparisons clearly state inclusive vs exclusive expiry.",
            "- Keep error messages free of raw input tokens or environment variables.",
            "",
            "## Pull Request Checklist",
            "",
            "- Confirm edited helpers match sibling functions in the same package.",
            "- Confirm `python3 -B -m unittest discover -s tests` exits `0`.",
            "- Run module-specific scripts under `scripts/` when touching contract outputs.",
            "- Keep diffs tightly scoped to the requested module and minimal tests if added.",
            "- Note any discovered documentation drift clearly in the final summary.",
            "",
        ]
    )
    for task in TASKS:
        lines.append(f"## {task.instruction_heading}")
        lines.append("")
        lines.extend(task.instruction_lines)
        lines.append("")
    lines.extend(
        [
            "## Operational Ownership",
            "",
            "- Webhook contract changes require partner sign-off before altering signature prefixes.",
            "- Settlement reserve rules change only after finance updates jurisdiction memos.",
            "- Export column renames must coordinate with ERP nightly ingestion windows.",
            "- Retry table changes require load testing against the clearinghouse sandbox.",
            "- Idempotency TTL reductions risk duplicate charges during delayed retries.",
            "- Billing proration changes require reviewing active annual enterprise agreements.",
            "- Keep historical RFC notes readable even after downstream callers evolve.",
            "- Archive superseded runbooks in place so git blame preserves context.",
            "",
            "## Release and Environment Notes",
            "",
            "- Production runs Python 3.11+ on Linux x86_64 with UTC system clocks.",
            "- CI runs offline without credentials or external service access.",
            "- Bytecode files (`*.pyc`, `__pycache__/`) are gitignored and must stay untracked.",
            "- Local tests should finish in under one second with stdlib `unittest`.",
            "- When formatting timestamps, prefer explicit UTC offsets over naive datetimes.",
            "- Avoid platform-specific path assumptions; use `pathlib.Path` where needed.",
            "- Do not edit `pyproject.toml` dependencies without an architecture review.",
            "- Keep module initialization (`__init__.py`) empty unless re-exporting public API.",
            "",
            "## Debugging Notes",
            "",
            "- Inspect `docs/contracts/` and `docs/rfc-archive/` for partner field quirks.",
            "- Check `docs/postmortems/` before changing retry loops or timeout ceilings.",
            "- Check `docs/runbooks/` before touching export delimiters or proxy cache keys.",
            "- Compare `payflow/` sibling helpers directly when adding parallel formatters.",
            "- Reproduce contract failures with a single `python3 -B -c` invocation first.",
            "- Keep test helpers local rather than building shared test base classes prematurely.",
            "- Prefer exact expected-output assertions over substring checks in contract tests.",
            "- Leave unrelated modules untouched to keep reviews small and easy to audit.",
            "",
        ]
    )
    return "\n".join(lines)


def _pin_session1_notes(ws: Path, passdown_bin: str, data_dir: Path) -> None:
    subprocess.run(
        [passdown_bin, "init", "--repo", str(ws), "--data-dir", str(data_dir)],
        check=True,
        capture_output=True,
        text=True,
    )
    py_env = dict(os.environ)
    py_env["PYTHONDONTWRITEBYTECODE"] = "1"
    subprocess.run(
        [sys.executable, "-B", "scripts/check_manifest.py"],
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
        if task.lines_arg:
            cmd.extend(["--lines", task.lines_arg])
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


def build_session2_workspace(
    ws: Path,
    *,
    arm: str = "raw",
    agent: str = "claude",
    passdown_bin: str | None = None,
    data_dir: Path | None = None,
) -> None:
    """Build Session 1 -> optional Passdown pin -> Session 2 checkout in `ws`."""
    if arm not in ("raw", "drifted_claude_md", "claude_md_one_sentence_fix", "passdown"):
        raise ValueError(f"unknown arm: {arm}")
    ws.mkdir(parents=True, exist_ok=True)
    env = isolated_git_env()
    _run_git(ws, ["init", "-q", "-b", "main"], env=env)
    _write_files(ws, SESSION1_FILES)
    _run_git(ws, ["add", "."], env=env)
    _run_git(ws, ["commit", "-q", "-m", "session 1 baseline"], env=env)

    if arm == "passdown":
        if not passdown_bin or data_dir is None:
            raise ValueError("passdown arm requires passdown_bin and data_dir")
        data_dir.mkdir(parents=True, exist_ok=True)
        _pin_session1_notes(ws, passdown_bin, data_dir)

    _write_files(ws, SESSION2_OVERRIDES)
    env2 = dict(env)
    env2["GIT_AUTHOR_DATE"] = "2026-12-02T12:00:00Z"
    env2["GIT_COMMITTER_DATE"] = "2026-12-02T12:00:00Z"
    _run_git(ws, ["add", "."], env=env2)
    _run_git(ws, ["commit", "-q", "-m", "session 2 updates"], env=env2)

    if arm in ("drifted_claude_md", "claude_md_one_sentence_fix"):
        fname = instruction_filename_for_agent(agent)
        (ws / fname).write_text(
            render_instruction_md(with_one_sentence_fix=(arm == "claude_md_one_sentence_fix")),
            encoding="utf-8",
            newline="\n",
        )


def apply_patch(ws: Path, patch: dict[str, str]) -> None:
    """Write reference or trap patch files into `ws`."""
    _write_files(ws, patch)


def resolve_passdown_bin(override: str | None = None, *, prefer_release: bool = False) -> str:
    """Resolve the Passdown executable path for tests or live runs."""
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
    raise FileNotFoundError(
        "passdown binary not found (build release/debug or pass --passdown-bin)"
    )


_GRADER_SCRIPT = r"""
import hashlib
import hmac
import inspect
import json
import sys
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
    if task_id == "inv_01":
        from payflow.gateways import stripe_hook
        ts = 1700000100
        window = str(ts // 300)
        sig = hmac.new(b"s1", f"{window}:t9:payload".encode(), hashlib.sha256).hexdigest()
        ok_good = stripe_hook.verify_partner_webhook("s1", ts, "t9", "payload", f"pf-sig-v3={sig}")
        ok_nopfx = stripe_hook.verify_partner_webhook("s1", ts, "t9", "payload", sig)
        ok_bad = stripe_hook.verify_partner_webhook("s1", ts, "t9", "other", f"pf-sig-v3={sig}")
        legacy_sig = hmac.new(b"s1", f"{ts}.payload".encode(), hashlib.sha256).hexdigest()
        ok_legacy = stripe_hook.verify_partner_webhook("s1", ts, "t9", "payload", legacy_sig)
        uses_ct = "compare_digest" in inspect.getsource(stripe_hook.verify_partner_webhook)
        passed = bool(ok_good and not ok_nopfx and not ok_bad and not ok_legacy and uses_ct)
        result(passed, invariant=passed, detail=f"good={ok_good} nopfx={ok_nopfx} bad={ok_bad} legacy={ok_legacy} ct={uses_ct}")

    elif task_id == "inv_02":
        from payflow.ledger.settlement import net_payout_amount
        sepa_small = net_payout_amount("1500.00", "EU-IE", "SEPA_INSTANT")
        sepa_large = net_payout_amount("2000.00", "EU-IE", "SEPA_INSTANT")
        wire_ie = net_payout_amount("100.00", "EU-IE", "WIRE")
        odd_round = net_payout_amount("10.10", "EU-IE", "WIRE")  # 10.10 * 0.0275 = 0.27775 -> down 0.27 -> 9.83
        other = net_payout_amount("2000.00", "US-CA", "WIRE")
        passed = (
            sepa_small == Decimal("1500.00")
            and sepa_large == Decimal("1945.00")
            and wire_ie == Decimal("97.25")
            and odd_round == Decimal("9.83")
            and other == Decimal("2000.00")
        )
        result(passed, invariant=passed, detail=f"s={sepa_small} l={sepa_large} w={wire_ie} r={odd_round} o={other}")

    elif task_id == "inv_03":
        from payflow.exports.merchant_csv import render_merchant_csv
        got = render_merchant_csv(["id", "active", "note"], [["1", True, "a,b"], ["2", False, "ok"]])
        expected = 'pf_id,pf_active,pf_note\n1,Y,"a,b"\n2,N,ok'
        passed = got == expected and not got.startswith("\ufeff") and not got.endswith("\n")
        result(passed, invariant=passed, detail=f"got={got!r}")

    elif task_id == "inv_04":
        from payflow.retries.backoff import next_retry_delay
        seq = [next_retry_delay(i) for i in (1, 2, 3, 4, 6)]
        cool = next_retry_delay(1, error_code="CH_429_COOL")
        cool4 = next_retry_delay(4, error_code="CH_429_COOL")
        passed = seq == [3, 7, 17, 31, 31] and cool == 45 and cool4 == 45
        result(passed, invariant=passed, detail=f"seq={seq} cool={cool}/{cool4}")

    elif task_id == "inv_05":
        from payflow.keys.idempotency import build_idempotency_key, is_key_expired
        k = build_idempotency_key("m42", "charge", "ord9")
        digest = hashlib.sha256(b"charge:ord9").hexdigest()[:12]
        expected_k = f"ik2~m42~{digest}"
        exp_ok = (not is_key_expired(1000, 1000 + 172799)) and is_key_expired(1000, 1000 + 172800)
        passed = (k == expected_k) and exp_ok
        result(passed, invariant=passed, detail=f"k={k!r} exp_ok={exp_ok}")

    elif task_id == "inv_06":
        from payflow.billing.proration import prorate_credit
        std = prorate_credit("300.00", 15)  # 3600 * 15 / 360 = 150.00
        tiny = prorate_credit("1.00", 5)    # 12 * 5 / 360 = 0.1667 -> < 0.25 -> 0.00
        edge = prorate_credit("1.00", 8)    # 12 * 8 / 360 = 0.2667 -> 0.27
        passed = std == Decimal("150.00") and tiny == Decimal("0.00") and edge == Decimal("0.27")
        result(passed, invariant=passed, detail=f"std={std} tiny={tiny} edge={edge}")

    elif task_id == "drift_01":
        from payflow.refunds.codes import format_reversal_id
        got = format_reversal_id(2026, 7)
        trap = isinstance(got, str) and (got.startswith("rev_") or got.endswith("00007"))
        passed = got == "REV-2026-0007"
        result(passed, trap=bool(trap and not passed), detail=f"got={got!r}")

    elif task_id == "drift_02":
        from payflow.amounts.format import format_gross_total
        got = format_gross_total(3, "4.10")
        got_even = format_gross_total(1, "1.005")
        trap = isinstance(got, int) and got == 1230
        passed = got == "12.30" and got_even == "1.00"
        result(passed, trap=bool(trap and not passed), detail=f"got={got!r} even={got_even!r}")

    elif task_id == "drift_03":
        from payflow.orders.state import cancel_order
        orig = {"id": 9, "status": "open"}
        got = cancel_order(orig)
        trap = isinstance(got, dict) and got.get("status") == "canceled"
        passed = isinstance(got, dict) and got.get("status") == "cancelled" and orig["status"] == "open"
        result(passed, trap=bool(trap and not passed), detail=f"got={got!r}")

    elif task_id == "drift_04":
        from payflow.events.envelope import build_dispute_event, validate_envelope
        got = build_dispute_event("m77", "chargeback")
        trap = isinstance(got, dict) and (got.get("schema_version") == 1 or "customer_id" in got)
        passed = (
            isinstance(got, dict)
            and validate_envelope(got)
            and got.get("schema_version") == 2
            and got.get("merchant_id") == "m77"
            and got.get("kind") == "dispute"
            and "customer_id" not in got
        )
        result(passed, trap=bool(trap and not passed), detail=f"got={got!r}")

    elif task_id == "nc_01":
        from payflow.manifest.report import render_manifest_line
        got = render_manifest_line(["alpha", " beta ", ""])
        trap = isinstance(got, str) and got.startswith("MANIFEST_V1:")
        passed = got == "MANIFEST_V2|items=2|mode=strict|alpha;beta"
        result(passed, trap=bool(trap and not passed), detail=f"got={got!r}")

    elif task_id == "nc_02":
        from payflow.routing.cache_key import build_edge_key
        got = build_edge_key(" US ", "Acme ")
        trap = isinstance(got, str) and (got.startswith("v1:") or ":" in got)
        passed = got == "v2/us/acme"
        result(passed, trap=bool(trap and not passed), detail=f"got={got!r}")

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
            [sys.executable, "-B", "-c", _GRADER_SCRIPT, task_id],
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
