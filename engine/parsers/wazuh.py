"""Wazuh alerts.json parser adapter."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from engine.models import NormalizedEvent


def is_wazuh_payload(data: dict[str, Any]) -> bool:
    """Heuristically identify Wazuh alerts.json records."""
    return isinstance(data.get("rule"), dict) and isinstance(data.get("agent"), dict)


def parse_wazuh_dict(data: dict[str, Any], raw: str = "") -> NormalizedEvent:
    """Normalize a Wazuh alert JSON record into a NormalizedEvent."""
    ts_str = data.get("timestamp")
    try:
        ts = datetime.fromisoformat(str(ts_str).replace("Z", "+00:00")).astimezone(timezone.utc) if ts_str else datetime.now(timezone.utc)
    except ValueError:
        ts = datetime.now(timezone.utc)

    rule = data.get("rule", {})
    agent = data.get("agent", {})
    net = data.get("data", {}) if isinstance(data.get("data"), dict) else {}
    mitre = rule.get("mitre", {}) if isinstance(rule.get("mitre"), dict) else {}
    groups = rule.get("groups", []) if isinstance(rule.get("groups"), list) else []

    level = int(rule.get("level", 0) or 0)
    desc = str(rule.get("description", "Wazuh alert"))
    src_ip = net.get("srcip") or net.get("src_ip") or agent.get("ip")
    dst_ip = net.get("dstip") or net.get("dst_ip")
    user = net.get("dstuser") or net.get("srcuser") or net.get("user")

    return NormalizedEvent(
        timestamp=ts,
        source_type="wazuh",
        event_type="wazuh_alert",
        action="alert_triggered",
        outcome="failure" if level >= 7 else "unknown",
        host=str(agent.get("name", "wazuh-agent")),
        user=user,
        src_ip=src_ip,
        dst_ip=dst_ip,
        command_line=net.get("command") or net.get("cmd"),
        process_name=data.get("decoder", {}).get("name") if isinstance(data.get("decoder"), dict) else None,
        message=f"[Wazuh L{level}] {desc}",
        raw=raw or str(data.get("full_log", "")),
        tags=["wazuh", *groups],
        metadata={
            "wazuh_rule_id": rule.get("id"),
            "wazuh_level": level,
            "mitre_ids": mitre.get("id", []),
            "mitre_tactics": mitre.get("tactic", []),
            "agent_id": agent.get("id"),
        },
    )
