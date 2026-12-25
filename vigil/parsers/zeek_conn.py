"""Zeek conn.log parser supporting both JSON and standard TSV formats."""

from __future__ import annotations

import json

from vigil.models import NormalizedEvent
from vigil.parsers.base import parse_timestamp

# Default column ordering matching Zeek conn.log
_DEFAULT_FIELDS = [
    "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
    "proto", "service", "duration", "orig_bytes", "resp_bytes", "conn_state",
    "local_orig", "local_resp", "missed_bytes", "history", "orig_pkts",
    "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "tunnel_parents",
]


def _int_or_none(value: object) -> int | None:
    if value in (None, "", "-", "(empty)"):
        return None
    try:
        return int(float(str(value)))
    except ValueError:
        return None


def _build_event(record: dict[str, object], raw: str, default_host: str | None) -> NormalizedEvent:
    ts = parse_timestamp(record.get("ts"))  # type: ignore[arg-type]
    src_ip = str(record.get("id.orig_h") or "") or None
    dst_ip = str(record.get("id.resp_h") or "") or None
    src_port = _int_or_none(record.get("id.orig_p"))
    dst_port = _int_or_none(record.get("id.resp_p"))
    proto = str(record.get("proto") or "tcp").lower()
    service = str(record.get("service") or "") or None
    conn_state = str(record.get("conn_state") or "SF")
    orig_bytes = _int_or_none(record.get("orig_bytes")) or 0
    resp_bytes = _int_or_none(record.get("resp_bytes")) or 0
    domain = str(record.get("domain") or record.get("query") or "") or None

    outcome = "failure" if conn_state in {"S0", "REJ", "RSTO", "RSTR", "RSTOS0"} else "success"
    msg = (
        f"Zeek {proto.upper()} {src_ip}:{src_port} -> {dst_ip}:{dst_port} "
        f"state={conn_state} sent={orig_bytes}B recv={resp_bytes}B"
    )
    if service and service != "-":
        msg += f" service={service}"

    return NormalizedEvent(
        timestamp=ts,
        source_type="zeek_conn",
        host=default_host or str(record.get("sensor") or "zeek-sensor-01"),
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        action="network_connection",
        outcome=outcome,
        category="network",
        protocol=proto,
        domain=domain,
        bytes_sent=orig_bytes,
        bytes_received=resp_bytes,
        message=msg,
        raw_log=raw,
        metadata={
            "uid": record.get("uid"),
            "service": service if service != "-" else None,
            "conn_state": conn_state,
            "duration": record.get("duration"),
        },
    )


def parse_zeek_conn(
    line: str,
    *,
    fields: list[str] | None = None,
    default_host: str | None = None,
) -> NormalizedEvent | None:
    raw = line.strip()
    if not raw or raw.startswith("#"):
        return None

    if raw.startswith("{"):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if isinstance(data, dict) and ("id.orig_h" in data or "id.resp_h" in data):
            return _build_event(data, raw, default_host)
        return None

    if "\t" not in raw:
        return None

    cols = raw.split("\t")
    col_names = fields or _DEFAULT_FIELDS
    if len(cols) < 6:
        return None

    record: dict[str, object] = {}
    for idx, name in enumerate(col_names):
        if idx < len(cols):
            val = cols[idx]
            record[name] = None if val == "-" else val
    return _build_event(record, raw, default_host)
