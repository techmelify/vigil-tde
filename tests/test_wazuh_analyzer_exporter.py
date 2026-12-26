"""Unit tests for Wazuh parser, DNS Shannon entropy analyzer, and Elasticsearch exporter."""

from pathlib import Path

from vigil.analyzer import BehaviorAnalyzer, shannon_entropy
from vigil.config import Settings
from vigil.engine import DetectionEngine
from vigil.exporters.elasticsearch import format_alert_document
from vigil.models import Alert, NormalizedEvent, Severity
from vigil.parsers import parse_log_line

ROOT = Path(__file__).resolve().parent.parent


def test_wazuh_parser_autodetect() -> None:
    line = (
        '{"timestamp":"2026-12-25T10:30:00Z",'
        '"rule":{"id":"100201","level":12,"description":"Suspicious outbound C2 beacon","groups":["malware"],"mitre":{"id":["T1071"]}},'
        '"agent":{"id":"007","name":"srv-app-03","ip":"172.16.5.19"},'
        '"decoder":{"name":"zeek-ids"},'
        '"data":{"srcip":"172.16.5.19","dstip":"192.0.2.99","dstport":4444},'
        '"full_log":"Outbound beacon"}'
    )
    ev = parse_log_line(line, "auto")
    assert ev is not None
    assert ev.source_type == "wazuh"
    assert ev.host == "srv-app-03"
    assert ev.severity_hint == "critical"
    assert ev.metadata["wazuh_level"] == 12
    assert ev.dst_ip == "192.0.2.99"


def test_shannon_entropy_and_dns_tunneling_detection(tmp_path: Path) -> None:
    assert shannon_entropy("aaaaaaaaaa") == 0.0
    assert shannon_entropy("x9f3k8m2q7v4p1z6n5r8w0t3y2") > 3.8

    analyzer = BehaviorAnalyzer()
    ev = NormalizedEvent(
        source_type="endpoint_json",
        host="prod-web-01",
        user="alice",
        action="dns_query",
        domain="x9f3k8m2q7v4p1z6n5r8w0t3y2b4d7h.example.com",
    )
    analyzer.analyze(ev)
    assert ev.metadata["dns_entropy"] >= 3.5
    assert ev.metadata["anomaly_score"] >= 0.4
    assert any("high_dns_entropy" in r for r in ev.metadata["anomaly_reasons"])

    # Verify end-to-end rule fires cleanly on high-entropy DNS query
    engine = DetectionEngine(
        Settings(
            db_path=tmp_path / "dns.db",
            rules_dir=ROOT / "rules",
            intel_dir=ROOT / "threat_intel",
            auto_seed=False,
        )
    )
    try:
        _, alerts = engine.process_event(ev)
        assert any(a.rule_id == "dns_tunneling_anomaly" for a in alerts)
    finally:
        engine.close()


def test_elasticsearch_document_format() -> None:
    alert = Alert(
        fingerprint="abc123",
        rule_id="ssh_brute_force",
        rule_title="Multiple Failed SSH Login Attempts",
        description="Test description",
        severity=Severity.HIGH,
        category="Brute Force",
        risk_score=88,
        mitre_attack=["T1110.001"],
        src_ip="198.51.100.44",
        host="bastion-01",
        user="root",
        correlated=True,
    )
    doc = format_alert_document(alert)
    assert doc["event"]["risk_score"] == 88
    assert doc["rule"]["id"] == "ssh_brute_force"
    assert doc["source"]["ip"] == "198.51.100.44"
    assert doc["threat"]["technique"]["id"] == ["T1110.001"]
    assert doc["vigil"]["correlated"] is True
