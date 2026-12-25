"""Endpoint / Windows / EDR JSON event parser."""

from __future__ import annotations

import json
from typing import Any

from vigil.models import NormalizedEvent
from vigil.parsers.base import parse_timestamp


def _pick(data: dict[str, Any], *keys: str, default: Any = None) -> Any:
    for k in keys:
        if k in data and data[k] not in (None, ""):
            return data[k]
    return default


def parse_endpoint_dict(data: dict[str, Any], raw: str = "", default_host: str | None = None) -> NormalizedEvent:
    ts = parse_timestamp(_pick(data, "timestamp", "ts", "time", "EventTime", "@timestamp"))
    host = str(_pick(data, "host", "hostname", "computer", "ComputerName", default=default_host or "endpoint-01"))
    process = _pick(data, "process", "image", "Image", "process_name")
    cmd = _pick(data, "command_line", "CommandLine", "cmdline", "command")
    file_hash = _pick(data, "file_hash", "sha256", "hash", "Hashes")
    if isinstance(file_hash, str) and "SHA256=" in file_hash.upper():
        for part in file_hash.split(","):
            if part.strip().upper().startswith("SHA256="):
                file_hash = part.split("=", 1)[1].strip()
                break

    action = str(_pick(data, "action", "event_type", "EventType", "event_name", default="endpoint_event"))
    outcome = str(_pick(data, "outcome", "status", "result", default="info")).lower()
    category = str(_pick(data, "category", default="endpoint")).lower()
    message = str(
        _pick(
            data,
            "message",
            "msg",
            "description",
            default=f"{action}: {process or ''} {cmd or ''}".strip(),
        )
    )

    known_keys = {
        "timestamp", "ts", "time", "EventTime", "@timestamp",
        "host", "hostname", "computer", "ComputerName",
        "src_ip", "source_ip", "SourceIp", "dst_ip", "dest_ip", "DestinationIp",
        "src_port", "dst_port", "DestinationPort", "user", "username", "User",
        "action", "event_type", "EventType", "event_name", "outcome", "status", "result",
        "category", "severity", "severity_hint", "process", "image", "Image", "process_name",
        "command_line", "CommandLine", "cmdline", "command", "file_hash", "sha256", "hash",
        "Hashes", "domain", "query", "protocol", "message", "msg", "description",
        "bytes_sent", "bytes_received", "http_method", "http_path", "http_status", "user_agent",
    }
    metadata = {k: v for k, v in data.items() if k not in known_keys}

    src_port = _pick(data, "src_port")
    dst_port = _pick(data, "dst_port", "DestinationPort")

    return NormalizedEvent(
        timestamp=ts,
        source_type="endpoint_json",
        host=host,
        src_ip=_pick(data, "src_ip", "source_ip", "SourceIp"),
        dst_ip=_pick(data, "dst_ip", "dest_ip", "DestinationIp"),
        src_port=int(src_port) if src_port is not None else None,
        dst_port=int(dst_port) if dst_port is not None else None,
        user=_pick(data, "user", "username", "User"),
        action=action,
        outcome=outcome,
        category=category,
        severity_hint=_pick(data, "severity_hint", "severity"),
        process=str(process) if process is not None else None,
        command_line=str(cmd) if cmd is not None else None,
        file_hash=str(file_hash).lower() if file_hash is not None else None,
        domain=_pick(data, "domain", "query"),
        protocol=_pick(data, "protocol"),
        http_method=_pick(data, "http_method"),
        http_path=_pick(data, "http_path"),
        http_status=int(data["http_status"]) if data.get("http_status") is not None else None,
        user_agent=_pick(data, "user_agent"),
        bytes_sent=int(data["bytes_sent"]) if data.get("bytes_sent") is not None else None,
        bytes_received=int(data["bytes_received"]) if data.get("bytes_received") is not None else None,
        message=message,
        raw_log=raw or json.dumps(data),
        metadata=metadata,
    )


def parse_endpoint_json(line: str, default_host: str | None = None) -> NormalizedEvent | None:
    raw = line.strip()
    if not raw or not raw.startswith("{"):
        return None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    return parse_endpoint_dict(data, raw=raw, default_host=default_host)
