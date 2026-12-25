"""Integration tests for FastAPI REST endpoints, investigation timeline, and Prometheus metrics."""

from fastapi.testclient import TestClient

from engine.main import create_app


def test_api_end_to_end(tmp_path, monkeypatch):
    monkeypatch.setenv("TDE_DB_PATH", str(tmp_path / "api.db"))
    monkeypatch.setenv("TDE_SEED_ON_EMPTY", "false")
    app = create_app()

    with TestClient(app) as client:
        # Health
        h = client.get("/api/health")
        assert h.status_code == 200
        assert h.json()["rules_loaded"] >= 10

        # Simulate brute force
        sim = client.post("/api/simulate", json={"scenario": "brute_force"})
        assert sim.status_code == 200
        data = sim.json()
        assert data["events_processed"] >= 7
        assert data["alerts_triggered"] >= 2

        # Summary reflects detections
        summary = client.get("/api/dashboard/summary").json()
        assert summary["total_alerts"] >= 2
        assert summary["risk_score"] > 0

        # Investigation timeline detail
        alert_id = data["alert_ids"][0]
        detail = client.get(f"/api/alerts/{alert_id}")
        assert detail.status_code == 200
        assert len(detail.json()["timeline"]) >= 1

        # Update triage status & add note
        upd = client.patch(f"/api/alerts/{alert_id}", json={"status": "investigating", "note": "Reviewing source IP"})
        assert upd.status_code == 200
        assert upd.json()["status"] == "investigating"
        assert len(upd.json()["notes"]) == 1

        # Prometheus metrics endpoint
        metrics = client.get("/metrics")
        assert metrics.status_code == 200
        assert "tde_events_analyzed_total" in metrics.text
        assert "tde_alerts_triggered_total" in metrics.text

        # Dashboard HTML serves cleanly
        ui = client.get("/")
        assert ui.status_code == 200
        assert "Threat Detection Engine" in ui.text
