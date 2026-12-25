"""Nginx / Apache Combined Log Format parser."""

from __future__ import annotations

import re
from urllib.parse import unquote_plus

from vigil.models import NormalizedEvent
from vigil.parsers.base import parse_timestamp

_CLF_PATTERN = re.compile(
    r'^(?P<ip>[0-9a-fA-F.:]+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/[\d.]+)?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)


def parse_access_log(line: str, default_host: str | None = None) -> NormalizedEvent | None:
    raw = line.strip()
    if not raw or raw.startswith("#"):
        return None

    m = _CLF_PATTERN.match(raw)
    if not m:
        return None

    status = int(m.group("status"))
    size = 0 if m.group("bytes") == "-" else int(m.group("bytes"))
    raw_path = m.group("path")
    # Decode up to twice so simple double-encoded SQLi/traversal probes are visible to rules
    decoded_path = unquote_plus(unquote_plus(raw_path))
    user = None if m.group("user") == "-" else m.group("user")
    ua = m.group("ua") or ""
    referer = m.group("referer") or ""

    outcome = "failure" if status >= 400 else "success"
    return NormalizedEvent(
        timestamp=parse_timestamp(m.group("ts")),
        source_type="access_log",
        host=default_host or "web-gateway-01",
        src_ip=m.group("ip"),
        dst_port=443,
        user=user,
        action="http_request",
        outcome=outcome,
        category="web",
        protocol="https",
        http_method=m.group("method"),
        http_path=decoded_path,
        http_status=status,
        user_agent=ua,
        bytes_sent=size,
        message=f"{m.group('method')} {decoded_path} -> {status}",
        raw_log=raw,
        metadata={
            "raw_path": raw_path,
            "referer": referer,
        },
    )
