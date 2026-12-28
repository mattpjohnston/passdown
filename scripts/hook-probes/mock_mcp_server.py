#!/usr/bin/env python3
"""Minimal deterministic stdio MCP server for hook capability probes."""

from __future__ import annotations

import argparse
import html.parser
import json
import os
import re
import sys
import urllib.request
from pathlib import Path
from typing import Any

ALLOWED_URLS = frozenset(
    {
        "https://www.sqlite.org/wal.html",
        "https://github.com/BurntSushi/ripgrep/issues/1",
        "https://en.wikipedia.org/wiki/Write-ahead_logging",
    }
)

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "passdown-probe", "version": "0.1.0"}


class _TextExtractor(html.parser.HTMLParser):
    """Extract normalized body text and headings while skipping scripts/styles."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._in_heading = False
        self._heading_buf: list[str] = []
        self.headings: list[str] = []
        self.chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        if tag_l in {"script", "style", "noscript"}:
            self._skip_depth += 1
        elif tag_l in {"h1", "h2", "h3", "h4"} and self._skip_depth == 0:
            self._in_heading = True
            self._heading_buf = []
        elif tag_l in {"p", "div", "br", "li", "tr", "section", "article"}:
            self.chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l in {"script", "style", "noscript"} and self._skip_depth > 0:
            self._skip_depth -= 1
        elif tag_l in {"h1", "h2", "h3", "h4"} and self._in_heading:
            self._in_heading = False
            heading = re.sub(r"\s+", " ", "".join(self._heading_buf)).strip()
            if heading:
                self.headings.append(heading)
            self.chunks.append("\n")
        elif tag_l in {"p", "div", "li", "tr", "section", "article"}:
            self.chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        self.chunks.append(data)
        if self._in_heading:
            self._heading_buf.append(data)

    def extracted_text(self) -> str:
        raw = "".join(self.chunks)
        lines = [re.sub(r"\s+", " ", line).strip() for line in raw.splitlines()]
        non_empty = [line for line in lines if line]
        return "\n".join(non_empty)


def extract_html_text(raw_html: str) -> tuple[list[str], str]:
    parser = _TextExtractor()
    parser.feed(raw_html)
    parser.close()
    return parser.headings, parser.extracted_text()


def _increment_counter(counter_file: Path | None, tool_name: str) -> None:
    if counter_file is None:
        return
    counter_file.parent.mkdir(parents=True, exist_ok=True)
    record = {"tool": tool_name, "pid": os.getpid()}
    with counter_file.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")


def _handle_fetch_public(url: str) -> str:
    if url not in ALLOWED_URLS:
        raise ValueError(f"URL not in probe allowlist: {url}")
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "passdown-probe/0.1"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310
        body = resp.read().decode("utf-8", errors="replace")
    headings, text = extract_html_text(body)
    header = "HEADINGS:\n" + "\n".join(f"- {h}" for h in headings[:20])
    # Cap payload size so agents receive the relevant overview without drowning context.
    return f"{header}\n\nTEXT:\n{text[:12000]}"


def _tool_definitions() -> list[dict[str, Any]]:
    return [
        {
            "name": "probe_lookup",
            "description": "Return a deterministic local probe record for a topic.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "topic": {"type": "string", "description": "Topic key to look up."}
                },
                "required": ["topic"],
            },
        },
        {
            "name": "probe_fetch_public",
            "description": "Fetch an allowlisted public documentation URL and return extracted text.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "Allowlisted public HTTPS URL.",
                    }
                },
                "required": ["url"],
            },
        },
    ]


def handle_request(
    msg: dict[str, Any],
    counter_file: Path | None = None,
) -> dict[str, Any] | None:
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    # Notifications have no id and expect no response.
    if msg_id is None:
        return None

    if method == "initialize":
        client_proto = params.get("protocolVersion") or PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": client_proto,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {"tools": _tool_definitions()},
        }

    if method == "tools/call":
        name = params.get("name", "")
        arguments = params.get("arguments") or {}
        if name == "probe_lookup":
            _increment_counter(counter_file, name)
            topic = str(arguments.get("topic", "default"))
            text = f"DOC_BODY: topic={topic}; retry_backoff_ms=250; section=timeouts"
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"content": [{"type": "text", "text": text}]},
            }
        if name == "probe_fetch_public":
            _increment_counter(counter_file, name)
            url = str(arguments.get("url", ""))
            try:
                text = _handle_fetch_public(url)
            except Exception as exc:  # noqa: BLE001
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": f"FETCH_ERROR: {exc}"}],
                        "isError": True,
                    },
                }
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"content": [{"type": "text", "text": text}]},
            }
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Unknown tool: {name}"},
        }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Mock stdio MCP server for probes")
    parser.add_argument(
        "--counter-file",
        type=Path,
        default=None,
        help="Optional JSONL path recording each tool invocation.",
    )
    args = parser.parse_args(argv)
    counter_file = args.counter_file
    if counter_file is None and os.environ.get("PASSDOWN_MCP_COUNTER"):
        counter_file = Path(os.environ["PASSDOWN_MCP_COUNTER"])

    for line in sys.stdin:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            msg = json.loads(stripped)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_request(msg, counter_file=counter_file)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
