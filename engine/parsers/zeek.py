"""Zeek JSON log parser (conn.log, dns.log, http.log)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from engine.models import NormalizedEvent


def _zeek_ts(val: Any) -> datetime:
    if isinstance(val, (int, float)):
        return datetime.fromtimestamp(val, tz=timezone.utc)
    if isinstance(val, str):
        try:
            return datetime.fromisoformat(val.replace("Z", "+00:00")).astimezone(timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def is_zeek_payload(data: dict[str, Any]) -> bool:
    """Heuristically identify Zeek JSON log records."""
    return "id.orig_h" in data or ("uid" in data and ("proto" in data or "query" in data))


def parse_zeek_dict(data: dict[str, Any], raw: str = "") -> NormalizedEvent:
    """Normalize a Zeek conn, dns, or http JSON event."""
    ts = _zeek_ts(data.get("ts"))
    src_ip = data.get("id.orig_h")
    dst_ip = data.get("id.resp_h")
    src_port = int(data["id.orig_p"]) if data.get("id.orig_p") is not None else None
    dst_port = int(data["id.resp_p"]) if data.get("id.resp_p") is not None else None
    proto = str(data.get("proto", "tcp")).lower()
    host = data.get("sensor") or data.get("host") or "zeek-sensor-01"

    # DNS event
    if "query" in data:
        query = str(data["query"])
        return NormalizedEvent(
            timestamp=ts,
            source_type="zeek",
            event_type="dns_query",
            action="dns_lookup",
            outcome="success" if data.get("rcode_name", "NOERROR") == "NOERROR" else "failure",
            host=host,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port or 53,
            domain=query,
            protocol="dns",
            message=f"DNS query {query} ({data.get('qtype_name', 'A')}) -> {data.get('rcode_name', 'NOERROR')}",
            raw=raw,
            tags=["zeek", "network", "dns"],
            metadata={
                "uid": data.get("uid"),
                "qtype": data.get("qtype_name"),
                "rcode": data.get("rcode_name"),
                "answers": data.get("answers", []),
                "query_length": len(query),
            },
        )

    # HTTP event
    if "uri" in data and "method" in data:
        status = data.get("status_code")
        uri = str(data["uri"])
        return NormalizedEvent(
            timestamp=ts,
            source_type="zeek",
            event_type="http_request",
            action=f"http_{str(data['method']).lower()}",
            outcome="failure" if isinstance(status, int) and status >= 400 else "success",
            host=host,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            domain=data.get("host_header") or data.get("host"),
            url=uri,
            http_method=str(data["method"]),
            http_status=int(status) if status is not None else None,
            user_agent=data.get("user_agent"),
            protocol="http",
            message=f"Zeek HTTP {data['method']} {uri} -> {status}",
            raw=raw,
            tags=["zeek", "network", "http"],
            metadata={"uid": data.get("uid")},
        )

    # Connection event (conn.log)
    conn_state = data.get("conn_state", "SF")
    orig_bytes = data.get("orig_bytes", 0) or 0
    resp_bytes = data.get("resp_bytes", 0) or 0
    return NormalizedEvent(
        timestamp=ts,
        source_type="zeek",
        event_type="network_connection",
        action="conn_attempt" if conn_state in {"S0", "REJ", "RSTO", "RSTOS0"} else "conn_established",
        outcome="failure" if conn_state in {"S0", "REJ"} else "success",
        host=host,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=proto,
        message=f"Zeek {proto.upper()} {src_ip}:{src_port} -> {dst_ip}:{dst_port} [{conn_state}]",
        raw=raw,
        tags=["zeek", "network", "conn"],
        metadata={
            "uid": data.get("uid"),
            "service": data.get("service"),
            "conn_state": conn_state,
            "orig_bytes": orig_bytes,
            "resp_bytes": resp_bytes,
            "duration": data.get("duration", 0),
        },
    )
