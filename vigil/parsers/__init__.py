"""Parser dispatcher with auto-detection across supported log sources."""

from __future__ import annotations

import json

from vigil.models import NormalizedEvent
from vigil.parsers.access_log import parse_access_log
from vigil.parsers.auth_log import parse_auth_log
from vigil.parsers.endpoint_json import parse_endpoint_dict, parse_endpoint_json
from vigil.parsers.wazuh import is_wazuh_payload, parse_wazuh_alert, parse_wazuh_dict
from vigil.parsers.zeek_conn import parse_zeek_conn

SUPPORTED_SOURCES = ("auto", "auth_log", "access_log", "endpoint_json", "zeek_conn", "wazuh")


def parse_log_line(
    line: str,
    source_type: str = "auto",
    *,
    zeek_fields: list[str] | None = None,
    default_host: str | None = None,
) -> NormalizedEvent | None:
    """Parse a single raw log line into a NormalizedEvent."""
    raw = line.strip()
    if not raw or raw.startswith("#"):
        return None

    stype = (source_type or "auto").lower()
    if stype == "auth_log":
        return parse_auth_log(raw, default_host=default_host)
    if stype == "access_log":
        return parse_access_log(raw, default_host=default_host)
    if stype == "endpoint_json":
        return parse_endpoint_json(raw, default_host=default_host)
    if stype == "zeek_conn":
        return parse_zeek_conn(raw, fields=zeek_fields, default_host=default_host)
    if stype == "wazuh":
        return parse_wazuh_alert(raw, default_host=default_host)

    # Auto-detect order: JSON (Wazuh -> Zeek -> Endpoint) -> Zeek TSV -> CLF -> auth.log
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if isinstance(obj, dict):
            if is_wazuh_payload(obj):
                return parse_wazuh_dict(obj, raw=raw, default_host=default_host)
            if "id.orig_h" in obj or "id.resp_h" in obj:
                return parse_zeek_conn(raw, fields=zeek_fields, default_host=default_host)
            return parse_endpoint_dict(obj, raw=raw, default_host=default_host)
        return None

    if "\t" in raw:
        evt = parse_zeek_conn(raw, fields=zeek_fields, default_host=default_host)
        if evt is not None:
            return evt

    evt = parse_access_log(raw, default_host=default_host)
    if evt is not None:
        return evt

    return parse_auth_log(raw, default_host=default_host)


__all__ = [
    "SUPPORTED_SOURCES",
    "is_wazuh_payload",
    "parse_access_log",
    "parse_auth_log",
    "parse_endpoint_dict",
    "parse_endpoint_json",
    "parse_log_line",
    "parse_wazuh_alert",
    "parse_wazuh_dict",
    "parse_zeek_conn",
]
