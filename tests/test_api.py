"""End-to-end API tests for ingestion, triage, investigation timeline, rules, intel, simulation, and metrics."""

from pathlib import Path

from fastapi.testclient import TestClient

from vigil.api import create_app
from vigil.config import Settings

ROOT = Path(__file__).resolve().parent.parent


def _client(tmp_path: Path) -> TestClient:
    settings = Settings(
        db_path=tmp_path / "api.db",
        rules_dir=tmp_path / "rules",
        intel_dir=ROOT / "threat_intel",
        auto_seed=False,
    )
    settings.rules_dir.mkdir(parents=True, exist_ok=True)
    for yml in (ROOT / "rules").glob("*.yml"):
        (settings.rules_dir / yml.name).write_text(yml.read_text(encoding="utf-8"), encoding="utf-8")
    return TestClient(create_app(settings))


def test_full_api_workflow(tmp_path: Path) -> None:
    with _client(tmp_path) as client:
        # Health & static dashboard
        assert client.get("/api/health").json()["status"] == "ok"
        assert "Vigil" in client.get("/").text

        # Simulate SSH compromise scenario
        sim = client.post("/api/simulate", json={"scenario": "ssh_compromise", "count": 1})
        assert sim.status_code == 200
        assert sim.json()["events_ingested"] == 8
        assert sim.json()["alerts_touched"] >= 2

        # Dashboard aggregates
        dash = client.get("/api/dashboard?hours=24").json()
        assert dash["total_events"] == 8
        assert dash["total_alerts"] >= 2
        assert dash["intel_hits"] >= 1

        # Investigation timeline + triage + notes + report export
        alerts = client.get("/api/alerts").json()["items"]
        target_id = alerts[0]["id"]
        detail = client.get(f"/api/alerts/{target_id}").json()
        assert len(detail["timeline"]) >= 1

        patched = client.patch(
            f"/api/alerts/{target_id}",
            json={"status": "investigating", "note": "Verified IOC match from firewall.", "author": "sre"},
        )
        assert patched.status_code == 200
        assert patched.json()["status"] == "investigating"
        assert patched.json()["notes"][0]["content"] == "Verified IOC match from firewall."

        report = client.get(f"/api/alerts/{target_id}/report")
        assert report.status_code == 200
        assert "attachment;" in report.headers["content-disposition"]

        # Rules toggle & custom rule validation/create
        toggle = client.patch("/api/rules/ssh_brute_force", json={"enabled": False})
        assert toggle.status_code == 200
        assert toggle.json()["enabled"] is False

        custom_yaml = """
id: custom_demo_rule
title: Custom Demo Detection
description: Matches test_custom action.
severity: low
rule_type: single
match:
  action: test_custom
"""
        val = client.post("/api/rules/validate", json={"yaml_content": custom_yaml})
        assert val.status_code == 200
        created = client.post("/api/rules", json={"yaml_content": custom_yaml})
        assert created.status_code == 200
        assert created.json()["id"] == "custom_demo_rule"

        # Threat Intel CRUD
        ioc = client.post(
            "/api/intel",
            json={"indicator": "bad-test.example", "ioc_type": "domain", "label": "Test Domain", "confidence": 80},
        )
        assert ioc.status_code == 200
        ioc_id = ioc.json()["id"]
        assert client.delete(f"/api/intel/{ioc_id}").status_code == 200

        # Prometheus metrics
        metrics = client.get("/metrics")
        assert metrics.status_code == 200
        assert "vigil_events_ingested_total" in metrics.text
        assert "vigil_open_alerts" in metrics.text

        # Reset runtime data
        assert client.post("/api/reset").json()["reset"] is True
        assert client.get("/api/dashboard").json()["total_events"] == 0
