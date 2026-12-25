"""Tests for sliding-window thresholds, multi-stage sequence correlation, deduplication, and anomalies."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

from vigil.config import Settings
from vigil.correlation import CorrelationEngine
from vigil.engine import DetectionEngine
from vigil.models import NormalizedEvent
from vigil.rules import parse_rule_yaml

ROOT = Path(__file__).resolve().parent.parent


def _make_engine(tmp_path: Path) -> DetectionEngine:
    return DetectionEngine(
        Settings(
            db_path=tmp_path / "corr.db",
            rules_dir=ROOT / "rules",
            intel_dir=ROOT / "threat_intel",
            dedup_window_seconds=300,
            auto_seed=False,
        )
    )


def test_ssh_brute_force_and_compromise_sequence(tmp_path: Path) -> None:
    engine = _make_engine(tmp_path)
    try:
        lines = [
            f"2026-12-25T10:00:{i * 5:02d}Z bastion-01 sshd[{100+i}]: Failed password for root from 10.9.9.9 port {50000+i} ssh2"
            for i in range(5)
        ]
        res = engine.ingest_raw_lines(lines, source_type="auth_log")
        assert res["ingested"] == 5
        alerts, _ = engine.storage.list_alerts()
        rule_ids = {a.rule_id for a in alerts}
        assert "ssh_brute_force" in rule_ids
        assert "ssh_compromised_account" not in rule_ids

        # Successful login from same IP completes the sequence correlation chain
        res2 = engine.ingest_raw_lines(
            ["2026-12-25T10:00:50Z bastion-01 sshd[199]: Accepted password for admin from 10.9.9.9 port 50099 ssh2"],
            source_type="auth_log",
        )
        assert res2["alerts_triggered"] >= 1
        alerts_after, _ = engine.storage.list_alerts()
        seq_alert = next(a for a in alerts_after if a.rule_id == "ssh_compromised_account")
        assert seq_alert.correlated is True
        assert seq_alert.severity.value == "critical"
        assert len(seq_alert.event_ids) >= 2
    finally:
        engine.close()


def test_alert_deduplication_increments_hit_count(tmp_path: Path) -> None:
    engine = _make_engine(tmp_path)
    try:
        # Three repeated SQLi hits from same IP should deduplicate into one open alert
        sqli = [
            f'10.5.5.5 - - [25/Dec/2026:12:00:0{i} +0000] "GET /items?id={i}%20UNION%20SELECT%20password HTTP/1.1" 200 100 "-" "curl"'
            for i in range(3)
        ]
        engine.ingest_raw_lines(sqli, source_type="access_log")
        alerts, total = engine.storage.list_alerts()
        sqli_alerts = [a for a in alerts if a.rule_id == "web_sql_injection"]
        assert len(sqli_alerts) == 1
        assert sqli_alerts[0].hit_count == 3
        assert total >= 1
    finally:
        engine.close()


def test_event_rate_anomaly_detection() -> None:
    rule = parse_rule_yaml(
        """
id: rate_spike
title: Rate Spike
description: Detects sudden burst above baseline.
severity: medium
rule_type: anomaly
anomaly_metric: event_rate
anomaly_multiplier: 3.0
min_baseline: 3
threshold: 8
window_seconds: 120
"""
    )
    corr = CorrelationEngine()
    base = datetime(2026, 12, 25, 10, 0, tzinfo=UTC)
    fired = False

    # Baseline: 1 event/min across 4 minutes
    for minute in range(4):
        ev = NormalizedEvent(
            timestamp=base + timedelta(minutes=minute),
            source_type="access_log",
            src_ip="10.8.8.8",
            action="http_request",
        )
        assert not corr.evaluate(ev, [rule])

    # Spike: 10 events in minute 5
    for sec in range(10):
        ev = NormalizedEvent(
            timestamp=base + timedelta(minutes=5, seconds=sec),
            source_type="access_log",
            src_ip="10.8.8.8",
            action="http_request",
        )
        if corr.evaluate(ev, [rule]):
            fired = True

    assert fired is True
