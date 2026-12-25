"""Core data models for normalized security events, alerts, rules, and threat intel."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def new_id(prefix: str = "") -> str:
    uid = uuid4().hex[:12]
    return f"{prefix}{uid}" if prefix else uid


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

SEVERITY_BASE_SCORE: dict[Severity, int] = {
    Severity.LOW: 20,
    Severity.MEDIUM: 45,
    Severity.HIGH: 72,
    Severity.CRITICAL: 92,
}


class AlertStatus(str, Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class NormalizedEvent(BaseModel):
    """Canonical event schema produced by all log parsers."""

    id: str = Field(default_factory=lambda: new_id("evt_"))
    timestamp: datetime = Field(default_factory=utc_now)
    source_type: str = "generic"  # linux_auth, web_access, zeek, wazuh, endpoint, generic
    event_type: str = "unknown"
    action: str = "observed"
    outcome: str = "unknown"  # success, failure, blocked, unknown
    host: str = "unknown"
    user: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    domain: str | None = None
    url: str | None = None
    http_method: str | None = None
    http_status: int | None = None
    process_name: str | None = None
    command_line: str | None = None
    file_hash: str | None = None
    user_agent: str | None = None
    protocol: str | None = None
    message: str = ""
    raw: str = ""
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    anomaly_score: float = 0.0
    threat_intel_hits: list[dict[str, Any]] = Field(default_factory=list)

    def flat_dict(self) -> dict[str, Any]:
        """Return a flat dict representation suitable for rule matching."""
        data = self.model_dump(mode="json")
        for key, value in self.metadata.items():
            data.setdefault(f"meta.{key}", value)
        return data


class IOCEntry(BaseModel):
    """Threat intelligence indicator of compromise."""

    id: str = Field(default_factory=lambda: new_id("ioc_"))
    indicator: str
    ioc_type: str  # ip, domain, hash, url
    threat_type: str = "malicious"
    reputation_score: int = Field(default=80, ge=0, le=100)
    confidence: int = Field(default=85, ge=0, le=100)
    source: str = "local_feed"
    actor: str | None = None
    description: str = ""
    tags: list[str] = Field(default_factory=list)
    last_seen: datetime = Field(default_factory=utc_now)


class DetectionRule(BaseModel):
    """YAML / Sigma-inspired detection or correlation rule."""

    id: str
    title: str
    description: str = ""
    enabled: bool = True
    rule_type: str = "single"  # single | threshold | distinct_threshold | sequence
    category: str = "General"  # Brute Force, Malware, Web Attack, Reconnaissance, etc.
    severity: Severity = Severity.MEDIUM
    source_types: list[str] = Field(default_factory=list)
    match: dict[str, Any] = Field(default_factory=dict)
    group_by: list[str] = Field(default_factory=lambda: ["src_ip"])
    threshold: int = 1
    distinct_field: str | None = None
    window_seconds: int = 300
    stages: list[dict[str, Any]] = Field(default_factory=list)
    mitre_tactic: str | None = None
    mitre_technique: str | None = None
    recommended_actions: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    author: str = "Threat Detection Engine"
    file_path: str | None = None


class Alert(BaseModel):
    """Prioritized security alert with correlation context and investigation timeline."""

    id: str = Field(default_factory=lambda: new_id("alt_"))
    rule_id: str
    title: str
    description: str
    category: str
    severity: Severity
    risk_score: int = Field(ge=0, le=100)
    confidence: int = Field(default=80, ge=0, le=100)
    status: AlertStatus = AlertStatus.OPEN
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)
    src_ip: str | None = None
    dst_ip: str | None = None
    host: str | None = None
    user: str | None = None
    mitre_tactic: str | None = None
    mitre_technique: str | None = None
    event_count: int = 1
    correlated_event_ids: list[str] = Field(default_factory=list)
    threat_intel_matches: list[dict[str, Any]] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    dedup_key: str = ""
    tags: list[str] = Field(default_factory=list)
    notes: list[dict[str, str]] = Field(default_factory=list)


class AlertDetail(Alert):
    """Alert enriched with its ordered investigation timeline events."""

    timeline: list[NormalizedEvent] = Field(default_factory=list)
