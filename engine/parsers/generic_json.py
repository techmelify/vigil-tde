"""Generic JSON / endpoint / Windows PowerShell event normalizer."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from engine.models import NormalizedEvent


def _parse_ts(val: Any) -> datetime:
    if isinstance(val, (int, float)):
        return datetime.fromtimestamp(val, tz=timezone.utc)
    if isinstance(val, str) and val:
        try:
            dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
            return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def parse_generic_json(data: dict[str, Any], raw: str = "") -> NormalizedEvent:
    """Normalize arbitrary endpoint, cloud, or application JSON events."""
    tags = data.get("tags") if isinstance(data.get("tags"), list) else []
    extra = {
        k: v
        for k, v in data.items()
        if k
        not in {
            "id",
            "timestamp",
            "ts",
            "@timestamp",
            "source_type",
            "event_type",
            "action",
            "outcome",
            "host",
            "hostname",
            "user",
            "username",
            "src_ip",
            "source_ip",
            "dst_ip",
            "dest_ip",
            "src_port",
            "dst_port",
            "dest_port",
            "domain",
            "url",
            "http_method",
            "http_status",
            "process_name",
            "process",
            "command_line",
            "cmdline",
            "command",
            "file_hash",
            "sha256",
            "md5",
            "user_agent",
            "protocol",
            "message",
            "msg",
            "raw",
            "tags",
            "metadata",
        }
    }
    metadata = dict(data.get("metadata") or {})
    metadata.update(extra)

    return NormalizedEvent(
        timestamp=_parse_ts(data.get("timestamp") or data.get("@timestamp") or data.get("ts")),
        source_type=str(data.get("source_type") or "endpoint"),
        event_type=str(data.get("event_type") or "process_event"),
        action=str(data.get("action") or "observed"),
        outcome=str(data.get("outcome") or "unknown"),
        host=str(data.get("host") or data.get("hostname") or "endpoint-01"),
        user=data.get("user") or data.get("username"),
        src_ip=data.get("src_ip") or data.get("source_ip"),
        dst_ip=data.get("dst_ip") or data.get("dest_ip"),
        src_port=int(data["src_port"]) if data.get("src_port") is not None else None,
        dst_port=int(data["dst_port"] or data.get("dest_port"))
        if (data.get("dst_port") is not None or data.get("dest_port") is not None)
        else None,
        domain=data.get("domain"),
        url=data.get("url"),
        http_method=data.get("http_method"),
        http_status=int(data["http_status"]) if data.get("http_status") is not None else None,
        process_name=data.get("process_name") or data.get("process"),
        command_line=data.get("command_line") or data.get("cmdline") or data.get("command"),
        file_hash=data.get("file_hash") or data.get("sha256") or data.get("md5"),
        user_agent=data.get("user_agent"),
        protocol=data.get("protocol"),
        message=str(data.get("message") or data.get("msg") or data.get("command_line") or "Endpoint event"),
        raw=raw or str(data),
        tags=[str(t) for t in tags],
        metadata=metadata,
    )
