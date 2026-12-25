"""Tests for threat intelligence matching and behavioral anomaly scoring."""

from pathlib import Path

from engine.analyzer import BehaviorAnalyzer, shannon_entropy
from engine.config import Settings
from engine.models import IOCEntry, NormalizedEvent
from engine.storage import Storage
from engine.threat_intel import ThreatIntelEngine


def test_shannon_entropy_distinguishes_tunneling():
    normal = shannon_entropy("www")
    tunnel = shannon_entropy("a9f8k2m7q4x1z6p3w8n5v2b7c9d4e6f1")
    assert tunnel > 3.6
    assert tunnel > normal


def test_threat_intel_exact_and_suffix_match(tmp_path: Path):
    root = Path(__file__).resolve().parent.parent
    storage = Storage(tmp_path / "intel.db")
    intel = ThreatIntelEngine(storage, feed_path=root / "feeds" / "sample_threat_intel.json")
    assert intel.load_seed_feed() >= 5

    evt = NormalizedEvent(
        source_type="zeek",
        event_type="dns_query",
        src_ip="10.0.0.5",
        domain="sub123.update-telemetry-sync.example",
    )
    intel.enrich(evt)
    assert evt.metadata["intel_hit"] is True
    assert len(evt.threat_intel_hits) == 1

    intel.add_ioc(IOCEntry(indicator="203.0.113.200", ioc_type="ip", threat_type="custom_block", reputation_score=95))
    assert intel.lookup("203.0.113.200") is not None
    assert intel.remove_ioc("203.0.113.200") is True
    storage.close()


def test_behavior_analyzer_scores_obfuscation():
    analyzer = BehaviorAnalyzer()
    evt = NormalizedEvent(
        source_type="endpoint",
        event_type="process_create",
        command_line="powershell.exe -EncodedCommand ZQBjAGgAbwAgAGgAaQA=",
        outcome="failure",
    )
    analyzer.analyze(evt)
    assert evt.anomaly_score >= 0.4
    assert "obfuscated_command" in evt.metadata["anomaly_reasons"]
