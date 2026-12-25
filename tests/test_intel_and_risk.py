"""Tests for Threat Intelligence IOC enrichment and transparent risk scoring."""

from pathlib import Path

from vigil.config import Settings
from vigil.intel import ThreatIntelEngine
from vigil.models import DetectionRule, IOCType, NormalizedEvent, Severity, ThreatIntelIndicator
from vigil.risk import calculate_risk_score
from vigil.storage import Storage


def test_intel_enrichment_ip_cidr_domain_hash(tmp_path: Path) -> None:
    storage = Storage(tmp_path / "intel.db")
    intel = ThreatIntelEngine(storage, Path(__file__).resolve().parent.parent / "threat_intel")
    try:
        # CIDR match
        ev_cidr = NormalizedEvent(source_type="zeek_conn", src_ip="198.51.100.205", action="network_connection")
        hits = intel.enrich(ev_cidr)
        assert any(h.ioc_type == IOCType.CIDR for h in hits)

        # Subdomain match
        ev_dom = NormalizedEvent(source_type="endpoint_json", domain="api.c2-beacon.bad.example", action="dns_query")
        hits_dom = intel.enrich(ev_dom)
        assert any(h.indicator == "c2-beacon.bad.example" for h in hits_dom)

        # Custom IOC add + delete
        added = intel.add_ioc(
            ThreatIntelIndicator(
                indicator="203.0.113.250",
                ioc_type=IOCType.IP,
                label="Custom Test IOC",
                confidence=95,
                severity=Severity.CRITICAL,
            )
        )
        ev_ip = NormalizedEvent(source_type="auth_log", src_ip="203.0.113.250", action="ssh_login")
        assert len(intel.enrich(ev_ip)) == 1
        assert intel.remove_ioc(added.id) is True
        assert len(intel.enrich(ev_ip)) == 0
    finally:
        storage.close()


def test_risk_score_incorporates_context_factors() -> None:
    settings = Settings(privileged_users=frozenset({"root"}), critical_hosts=frozenset({"bastion-01"}))
    rule = DetectionRule(id="r1", title="Test", description="Test", severity=Severity.HIGH)
    ev = NormalizedEvent(source_type="auth_log", host="bastion-01", user="root", action="ssh_login")
    score_plain, _ = calculate_risk_score(rule, [ev], [], correlated=False, hit_count=1, settings=settings)
    score_boosted, factors = calculate_risk_score(rule, [ev], [], correlated=True, hit_count=8, settings=settings)

    assert score_boosted > score_plain
    assert score_boosted <= 100
    assert any("Privileged account" in f for f in factors)
    assert any("Critical asset" in f for f in factors)
