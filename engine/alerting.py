"""Alert prioritization, risk scoring, deduplication, and webhook notifications."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

import httpx

from engine.models import (
    SEVERITY_BASE_SCORE,
    Alert,
    DetectionRule,
    NormalizedEvent,
    Severity,
)
from engine.storage import Storage

logger = logging.getLogger(__name__)


def compute_risk_score(
    rule: DetectionRule,
    events: list[NormalizedEvent],
    intel_matches: list[dict],
) -> tuple[int, Severity, int]:
    """Calculate a 0-100 risk score, effective severity, and confidence."""
    base = SEVERITY_BASE_SCORE.get(rule.severity, 45)
    max_anomaly = max((e.anomaly_score for e in events), default=0.0)
    intel_boost = 15 if intel_matches else 0
    corr_boost = min(12, max(0, len(events) - 1) * 2)
    anomaly_boost = int(round(max_anomaly * 14))

    risk = min(100, base + intel_boost + corr_boost + anomaly_boost)
    confidence = min(99, 68 + (15 if intel_matches else 0) + min(14, len(events) * 3))

    effective_severity = rule.severity
    if risk >= 88 and effective_severity != Severity.CRITICAL:
        effective_severity = Severity.CRITICAL
    elif risk >= 70 and effective_severity in {Severity.LOW, Severity.MEDIUM}:
        effective_severity = Severity.HIGH

    return risk, effective_severity, confidence


class AlertManager:
    """Creates, deduplicates, stores, and optionally dispatches security alerts."""

    def __init__(self, storage: Storage, dedup_window_seconds: int = 120, webhook_url: str | None = None) -> None:
        self.storage = storage
        self.dedup_window = timedelta(seconds=dedup_window_seconds)
        self.webhook_url = webhook_url

    def create_alert(
        self,
        rule: DetectionRule,
        events: list[NormalizedEvent],
        extra_context: str | None = None,
    ) -> tuple[Alert, bool]:
        """Persist or deduplicate an alert. Returns (alert, is_new)."""
        primary = events[-1]
        src_ip = next((e.src_ip for e in reversed(events) if e.src_ip), None)
        dst_ip = next((e.dst_ip for e in reversed(events) if e.dst_ip), None)
        host = next((e.host for e in reversed(events) if e.host and e.host != "unknown"), primary.host)
        user = next((e.user for e in reversed(events) if e.user), None)

        intel_matches: list[dict] = []
        seen_ioc: set[str] = set()
        for evt in events:
            for hit in evt.threat_intel_hits:
                ind = hit.get("indicator", "")
                if ind and ind not in seen_ioc:
                    intel_matches.append(hit)
                    seen_ioc.add(ind)

        risk_score, severity, confidence = compute_risk_score(rule, events, intel_matches)
        dedup_key = f"{rule.id}|{src_ip or ''}|{host or ''}|{user or ''}"
        since = primary.timestamp - self.dedup_window
        until = primary.timestamp + self.dedup_window

        existing = self.storage.find_recent_alert_by_dedup(dedup_key, since, until)
        if existing:
            new_ids = [e.id for e in events if e.id not in existing.correlated_event_ids]
            existing.correlated_event_ids.extend(new_ids)
            existing.event_count = len(existing.correlated_event_ids)
            existing.risk_score = max(existing.risk_score, risk_score)
            existing.updated_at = max(existing.updated_at, primary.timestamp)
            if intel_matches and not existing.threat_intel_matches:
                existing.threat_intel_matches = intel_matches
            self.storage.save_alert(existing)
            return existing, False

        description = rule.description or primary.message
        if extra_context:
            description = f"{description} ({extra_context})"

        alert = Alert(
            rule_id=rule.id,
            title=rule.title,
            description=description,
            category=rule.category,
            severity=severity,
            risk_score=risk_score,
            confidence=confidence,
            created_at=primary.timestamp,
            updated_at=primary.timestamp,
            src_ip=src_ip,
            dst_ip=dst_ip,
            host=host,
            user=user,
            mitre_tactic=rule.mitre_tactic,
            mitre_technique=rule.mitre_technique,
            event_count=len(events),
            correlated_event_ids=[e.id for e in events],
            threat_intel_matches=intel_matches,
            recommended_actions=rule.recommended_actions,
            dedup_key=dedup_key,
            tags=list(dict.fromkeys([*rule.tags, *(["threat_intel"] if intel_matches else [])])),
        )
        self.storage.save_alert(alert)
        if self.webhook_url:
            self._dispatch_webhook(alert)
        return alert, True

    def _dispatch_webhook(self, alert: Alert) -> None:
        payload = {
            "text": f"[{alert.severity.value.upper()}] {alert.title} (risk {alert.risk_score}/100) — src={alert.src_ip or 'n/a'} host={alert.host or 'n/a'}",
            "alert": alert.model_dump(mode="json"),
        }
        try:
            httpx.post(self.webhook_url or "", json=payload, timeout=3.0)
        except Exception as exc:  # pragma: no cover - external network
            logger.debug("Webhook dispatch failed: %s", exc)
