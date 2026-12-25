"""Tests for YAML rule evaluation, threshold correlation, sequence correlation, and benign traffic."""

from pathlib import Path

from engine.config import Settings
from engine.pipeline import ThreatDetectionPipeline
from engine.simulator import (
    benign_background_events,
    scenario_brute_force,
    scenario_powershell_malware,
    scenario_recon_port_scan,
    scenario_web_attack,
)


def _make_pipeline(tmp_path: Path) -> ThreatDetectionPipeline:
    root = Path(__file__).resolve().parent.parent
    settings = Settings(
        db_path=tmp_path / "test.db",
        rules_dir=root / "rules",
        intel_feed_path=root / "feeds" / "sample_threat_intel.json",
        seed_on_empty=False,
    )
    return ThreatDetectionPipeline(settings)


def test_brute_force_and_sequence_correlation(tmp_path: Path):
    pipeline = _make_pipeline(tmp_path)
    try:
        res = pipeline.ingest_batch(scenario_brute_force(ip="192.168.1.45"))
        rule_ids = {a.rule_id for a in res["alerts"]}
        assert "brute_force_ssh" in rule_ids
        assert "brute_force_then_success" in rule_ids
        assert "privilege_escalation" in rule_ids
    finally:
        pipeline.close()


def test_powershell_and_malware_rules(tmp_path: Path):
    pipeline = _make_pipeline(tmp_path)
    try:
        res = pipeline.ingest_batch(scenario_powershell_malware())
        rule_ids = {a.rule_id for a in res["alerts"]}
        assert "suspicious_powershell" in rule_ids
        assert "malware_execution" in rule_ids
        assert "c2_beaconing_intel" in rule_ids
    finally:
        pipeline.close()


def test_web_attack_and_recon_rules(tmp_path: Path):
    pipeline = _make_pipeline(tmp_path)
    try:
        web_res = pipeline.ingest_batch(scenario_web_attack())
        web_rules = {a.rule_id for a in web_res["alerts"]}
        assert "web_sqli_attack" in web_rules
        assert "web_xss_traversal" in web_rules

        recon_res = pipeline.ingest_batch(scenario_recon_port_scan())
        recon_rules = {a.rule_id for a in recon_res["alerts"]}
        assert "port_scan_recon" in recon_rules
        assert "dns_tunneling_anomaly" in recon_rules
    finally:
        pipeline.close()


def test_benign_traffic_low_false_positives(tmp_path: Path):
    pipeline = _make_pipeline(tmp_path)
    try:
        res = pipeline.ingest_batch(benign_background_events(30))
        assert res["events_processed"] == 30
        assert res["alerts_triggered"] == 0
    finally:
        pipeline.close()
