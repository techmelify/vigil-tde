"""Wazuh alerts.json parser adapter."""

from __future__ import annotations

import json
from typing import Any

from vigil.models import NormalizedEvent
from vigil.parsers.base import parse_timestamp


def is_wazuh_payload(data: dict[str, Any]) -> bool:
    """Heuristically identify Wazuh alerts.json payloads."""
    return isinstance(data.get("rule"), dict) and isinstance(data.get("agent"), dict)


def parse_wazuh_dict(
    data: dict[str, Any], raw: str = "", default_host: str | None = None
) -> NormalizedEvent:
    """Normalize a Wazuh alert JSON record into a canonical NormalizedEvent."""
    rule = data.get("rule") or {}
    agent = data.get("agent") or {}
    net = data.get("data") if isinstance(data.get("data"), dict) else {}
    mitre = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}
    groups = rule.get("groups") if isinstance(rule.get("groups"), list) else []
    decoder = data.get("decoder") if isinstance(data.get("decoder"), dict) else {}

    level = int(rule.get("level", 0) or 0)
    if level >= 12:
        sev_hint = "critical"
    elif level >= 9:
        sev_hint = "high"
    elif level >= 6:
        sev_hint = "medium"
    else:
        sev_hint = "low"

    desc = str(rule.get("description") or "Wazuh alert")
    src_ip = net.get("srcip") or net.get("src_ip") or agent.get("ip")
    dst_ip = net.get("dstip") or net.get("dst_ip")
    dst_port = net.get("dstport") or net.get("dst_port")
    user = net.get("dstuser") or net.get("srcuser") or net.get("user")
    cmd = net.get("command") or net.get("cmd")

    return NormalizedEvent(
        timestamp=parse_timestamp(data.get("timestamp")),
        source_type="wazuh",
        host=default_host or str(agent.get("name") or "wazuh-agent"),
        src_ip=str(src_ip) if src_ip else None,
        dst_ip=str(dst_ip) if dst_ip else None,
        dst_port=int(dst_port) if dst_port is not None else None,
        user=str(user) if user else None,
        action="wazuh_alert",
        outcome="alert" if level >= 7 else "info",
        category="edr",
        severity_hint=sev_hint,
        process=str(decoder.get("name")) if decoder.get("name") else None,
        command_line=str(cmd) if cmd else None,
        domain=str(net.get("domain") or net.get("query")) if (net.get("domain") or net.get("query")) else None,
        message=f"[Wazuh L{level}] {desc}",
        raw_log=raw or str(data.get("full_log") or json.dumps(data)),
        metadata={
            "wazuh_rule_id": rule.get("id"),
            "wazuh_level": level,
            "wazuh_groups": groups,
            "mitre_ids": mitre.get("id", []),
            "mitre_tactics": mitre.get("tactic", []),
            "agent_id": agent.get("id"),
        },
    )


def parse_wazuh_alert(line: str, default_host: str | None = None) -> NormalizedEvent | None:
    raw = line.strip()
    if not raw or not raw.startswith("{"):
        return None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict) or not is_wazuh_payload(data):
        return None
    return parse_wazuh_dict(data, raw=raw, default_host=default_host)
