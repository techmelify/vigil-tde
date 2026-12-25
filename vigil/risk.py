"""Risk scoring (0-100) and alert deduplication fingerprinting."""

from __future__ import annotations

import hashlib

from vigil.config import Settings
from vigil.models import DetectionRule, NormalizedEvent, Severity, ThreatIntelMatch

_BASE_SCORE: dict[Severity, int] = {
    Severity.LOW: 24,
    Severity.MEDIUM: 48,
    Severity.HIGH: 72,
    Severity.CRITICAL: 88,
}


def compute_fingerprint(rule: DetectionRule, events: list[NormalizedEvent]) -> str:
    """Create a stable deduplication key from rule ID and primary entities."""
    primary = events[-1]
    src = primary.src_ip or "-"
    user = (primary.user or "-").lower()
    host = (primary.host or "-").lower()

    if rule.group_by:
        parts = [rule.id]
        for field in rule.group_by:
            val = getattr(primary, field, None)
            parts.append(str(val).lower() if val is not None else "-")
        raw = "|".join(parts)
    else:
        raw = f"{rule.id}|{src}|{user}|{host}"

    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def calculate_risk_score(
    rule: DetectionRule,
    events: list[NormalizedEvent],
    intel_matches: list[ThreatIntelMatch],
    *,
    correlated: bool,
    hit_count: int,
    settings: Settings,
) -> tuple[int, list[str]]:
    """Compute a transparent 0-100 risk score with human-readable factor explanations."""
    score = _BASE_SCORE[rule.severity]
    factors = [f"Base {rule.severity.value} severity (+{_BASE_SCORE[rule.severity]})"]

    if correlated:
        score += 10
        factors.append("Multi-event correlation (+10)")

    if intel_matches:
        max_conf = max(m.confidence for m in intel_matches)
        intel_bonus = max(8, round(max_conf * 0.18))
        score += intel_bonus
        factors.append(f"Threat intel hit ({intel_matches[0].label}, {max_conf}% conf) (+{intel_bonus})")

    users = {e.user.lower() for e in events if e.user}
    priv_hits = users & settings.privileged_users
    if priv_hits:
        score += 8
        factors.append(f"Privileged account targeted: {', '.join(sorted(priv_hits))} (+8)")

    hosts = {e.host.lower() for e in events if e.host}
    crit_hits = hosts & settings.critical_hosts
    if crit_hits:
        score += 6
        factors.append(f"Critical asset involved: {', '.join(sorted(crit_hits))} (+6)")

    if hit_count >= 5:
        freq_bonus = min(10, hit_count // 2)
        score += freq_bonus
        factors.append(f"Repeated alert hits ({hit_count}x) (+{freq_bonus})")

    final_score = max(1, min(100, score))
    return final_score, factors
