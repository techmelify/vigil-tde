"""Auto-detecting log parser dispatcher."""

from __future__ import annotations

import json
from typing import Any

from engine.models import NormalizedEvent
from engine.parsers.generic_json import parse_generic_json
from engine.parsers.linux_auth import parse_linux_auth
from engine.parsers.wazuh import is_wazuh_payload, parse_wazuh_dict
from engine.parsers.web_access import parse_web_access
from engine.parsers.zeek import is_zeek_payload, parse_zeek_dict


def parse_record(record: str | dict[str, Any], source_hint: str | None = None) -> NormalizedEvent | None:
    """Parse a raw log line or JSON dict into a NormalizedEvent."""
    if isinstance(record, dict):
        return _parse_dict(record, json.dumps(record), source_hint)

    line = record.strip()
    if not line or line.startswith("#"):
        return None

    # JSON line (Zeek, Wazuh, Endpoint, Cloud, etc.)
    if line.startswith("{") and line.endswith("}"):
        try:
            payload = json.loads(line)
            if isinstance(payload, dict):
                return _parse_dict(payload, line, source_hint)
        except json.JSONDecodeError:
            pass

    if source_hint == "web_access":
        return parse_web_access(line)
    if source_hint == "linux_auth":
        return parse_linux_auth(line)

    # Auto-detect plain-text formats
    if evt := parse_web_access(line):
        return evt
    if evt := parse_linux_auth(line):
        return evt

    return NormalizedEvent(
        source_type=source_hint or "generic",
        event_type="raw_log",
        action="log_ingested",
        message=line,
        raw=line,
        tags=["unstructured"],
    )


def _parse_dict(data: dict[str, Any], raw: str, source_hint: str | None) -> NormalizedEvent:
    if source_hint == "zeek" or is_zeek_payload(data):
        return parse_zeek_dict(data, raw)
    if source_hint == "wazuh" or is_wazuh_payload(data):
        return parse_wazuh_dict(data, raw)
    return parse_generic_json(data, raw)
