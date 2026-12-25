"""Nginx / Apache Combined HTTP access log parser."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from urllib.parse import unquote

from engine.models import NormalizedEvent

_COMBINED_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<url>\S+)\s+(?P<proto>[^"]+)"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)


def _parse_clf_ts(ts_str: str) -> datetime:
    try:
        return datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def parse_web_access(line: str, host: str = "web-01") -> NormalizedEvent | None:
    """Parse an Nginx or Apache Combined access log line."""
    match = _COMBINED_RE.match(line.strip())
    if not match:
        return None

    status = int(match.group("status"))
    raw_url = match.group("url")
    decoded_url = unquote(raw_url)
    user = match.group("user")
    ua = match.group("ua") or ""

    return NormalizedEvent(
        timestamp=_parse_clf_ts(match.group("ts")),
        source_type="web_access",
        event_type="http_request",
        action=f"http_{match.group('method').lower()}",
        outcome="failure" if status >= 400 else "success",
        host=host,
        user=None if user == "-" else user,
        src_ip=match.group("ip"),
        dst_port=443 if status != 0 else 80,
        http_method=match.group("method"),
        http_status=status,
        url=decoded_url,
        user_agent=ua or None,
        protocol="http",
        message=f"{match.group('method')} {decoded_url} -> {status}",
        raw=line.strip(),
        tags=["web", "http"],
        metadata={
            "bytes": int(match.group("bytes")) if match.group("bytes").isdigit() else 0,
            "referer": match.group("referer") or "",
            "raw_url": raw_url,
        },
    )
