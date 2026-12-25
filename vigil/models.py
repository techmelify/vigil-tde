"""Canonical Pydantic models for events, rules, threat intel, alerts, and API payloads."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    return datetime.now(UTC)


def new_id(prefix: str = "") -> str:
    short = uuid4().hex[:12]
    return f"{prefix}_{short}" if prefix else short


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class AlertStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class IOCType(StrEnum):
    IP = "ip"
    CIDR = "cidr"
    DOMAIN = "domain"
    HASH = "hash"


class RuleType(StrEnum):
    SINGLE = "single"
    THRESHOLD = "threshold"
    SEQUENCE = "sequence"
    ANOMALY = "anomaly"


class ThreatIntelMatch(BaseModel):
    ioc_id: str
    indicator: str
    ioc_type: IOCType
    label: str
    confidence: int = Field(ge=0, le=100)
    source: str
    severity: Severity = Severity.HIGH
    matched_field: str


class NormalizedEvent(BaseModel):
    """Unified event schema produced by all log parsers."""

    id: str = Field(default_factory=lambda: new_id("evt"))
    timestamp: datetime = Field(default_factory=utc_now)
    source_type: str  # auth_log | access_log | endpoint_json | zeek_conn | generic
    host: str = "unknown"
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    user: str | None = None
    action: str = "unknown"
    outcome: str = "unknown"  # success | failure | blocked | alert | info
    category: str = "system"
    severity_hint: str | None = None
    process: str | None = None
    command_line: str | None = None
    file_hash: str | None = None
    http_method: str | None = None
    http_path: str | None = None
    http_status: int | None = None
    user_agent: str | None = None
    domain: str | None = None
    protocol: str | None = None
    bytes_sent: int | None = None
    bytes_received: int | None = None
    message: str = ""
    raw_log: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)
    intel_matches: list[ThreatIntelMatch] = Field(default_factory=list)


class SequenceStep(BaseModel):
    name: str
    match: dict[str, Any]


class DetectionRule(BaseModel):
    id: str
    title: str
    description: str
    severity: Severity = Severity.MEDIUM
    category: str = "General"
    rule_type: RuleType = RuleType.SINGLE
    enabled: bool = True
    mitre_attack: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    source_types: list[str] = Field(default_factory=list)
    # Single-event & threshold conditions: field -> condition spec
    match: dict[str, Any] = Field(default_factory=dict)
    exclude: dict[str, Any] = Field(default_factory=dict)
    # Threshold settings
    threshold: int = Field(default=1, ge=1)
    window_seconds: int = Field(default=300, ge=1)
    group_by: list[str] = Field(default_factory=lambda: ["src_ip"])
    # Sequence correlation steps (ordered within window_seconds)
    steps: list[SequenceStep] = Field(default_factory=list)
    # Anomaly parameters
    anomaly_metric: str | None = None  # event_rate | off_hours_login | rare_port
    anomaly_multiplier: float = Field(default=3.0, ge=1.5)
    min_baseline: int = Field(default=6, ge=2)
    # Context & triage helpers
    false_positives: list[str] = Field(default_factory=list)
    response_guidance: list[str] = Field(default_factory=list)
    file_path: str | None = None
    raw_yaml: str | None = None


class ThreatIntelIndicator(BaseModel):
    id: str = Field(default_factory=lambda: new_id("ioc"))
    indicator: str
    ioc_type: IOCType
    label: str
    confidence: int = Field(default=80, ge=0, le=100)
    severity: Severity = Severity.HIGH
    source: str = "local"
    description: str = ""
    tags: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utc_now)


class AlertNote(BaseModel):
    id: str = Field(default_factory=lambda: new_id("note"))
    author: str = "analyst"
    content: str
    created_at: datetime = Field(default_factory=utc_now)


class Alert(BaseModel):
    id: str = Field(default_factory=lambda: new_id("alt"))
    fingerprint: str
    rule_id: str
    rule_title: str
    description: str
    severity: Severity
    category: str
    risk_score: int = Field(ge=0, le=100)
    status: AlertStatus = AlertStatus.OPEN
    mitre_attack: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    src_ip: str | None = None
    dst_ip: str | None = None
    user: str | None = None
    host: str | None = None
    hit_count: int = 1
    first_seen: datetime = Field(default_factory=utc_now)
    last_seen: datetime = Field(default_factory=utc_now)
    event_ids: list[str] = Field(default_factory=list)
    intel_matches: list[ThreatIntelMatch] = Field(default_factory=list)
    risk_factors: list[str] = Field(default_factory=list)
    response_guidance: list[str] = Field(default_factory=list)
    notes: list[AlertNote] = Field(default_factory=list)
    correlated: bool = False


class RawIngestRequest(BaseModel):
    source_type: str = "auto"
    lines: list[str] = Field(default_factory=list)
    raw: str | None = None
    host: str | None = None


class AlertUpdateRequest(BaseModel):
    status: AlertStatus | None = None
    note: str | None = None
    author: str = "analyst"


class RuleCreateRequest(BaseModel):
    yaml_content: str
    filename: str | None = None


class RuleToggleRequest(BaseModel):
    enabled: bool


class IOCCreateRequest(BaseModel):
    indicator: str
    ioc_type: IOCType
    label: str
    confidence: int = Field(default=80, ge=0, le=100)
    severity: Severity = Severity.HIGH
    source: str = "analyst"
    description: str = ""
    tags: list[str] = Field(default_factory=list)


class SimulateRequest(BaseModel):
    scenario: str = "all"
    count: int = Field(default=1, ge=1, le=5)
