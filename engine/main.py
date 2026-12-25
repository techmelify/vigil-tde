"""FastAPI server providing REST API, WebSocket live feed, Prometheus /metrics, and dashboard UI."""

from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from engine import __version__
from engine.collector import start_syslog_listener
from engine.config import get_settings
from engine.models import AlertStatus, IOCEntry
from engine.pipeline import ThreatDetectionPipeline
from engine.simulator import SCENARIOS, build_initial_seed_dataset

STATIC_DIR = Path(__file__).resolve().parent / "static"


class IngestRequest(BaseModel):
    records: list[str | dict[str, Any]] = Field(default_factory=list)
    source_hint: str | None = None


class AlertStatusUpdate(BaseModel):
    status: AlertStatus
    note: str | None = None
    author: str = "analyst"


class RuleToggleRequest(BaseModel):
    enabled: bool


class SimulateRequest(BaseModel):
    scenario: str = "brute_force"  # brute_force | malware | web_attack | recon | c2_intel | all


class ConnectionManager:
    """Broadcasts live events and alerts over WebSockets."""

    def __init__(self) -> None:
        self.active: set[WebSocket] = set()
        self._loop: asyncio.AbstractEventLoop | None = None

    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.active.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self.active.discard(ws)

    def publish(self, message: dict[str, Any]) -> None:
        if not self.active or not self._loop:
            return
        data = json.dumps(message)
        for ws in list(self.active):
            asyncio.run_coroutine_threadsafe(self._safe_send(ws, data), self._loop)

    async def _safe_send(self, ws: WebSocket, data: str) -> None:
        try:
            await ws.send_text(data)
        except Exception:
            self.active.discard(ws)


def create_app() -> FastAPI:
    settings = get_settings()
    pipeline = ThreatDetectionPipeline(settings)
    ws_manager = ConnectionManager()
    pipeline.add_listener(ws_manager.publish)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        ws_manager.set_loop(asyncio.get_running_loop())
        if settings.seed_on_empty and pipeline.storage.count_events() == 0:
            pipeline.ingest_batch(build_initial_seed_dataset())

        syslog_transport = None
        if settings.syslog_enabled:
            syslog_transport = await start_syslog_listener(
                "0.0.0.0",
                settings.syslog_port,
                lambda line: pipeline.ingest(line, source_hint="linux_auth"),
            )
        yield
        if syslog_transport:
            syslog_transport.close()
        pipeline.close()

    app = FastAPI(
        title="Threat Detection Engine API",
        version=__version__,
        description="Real-time security event collection, normalization, correlation, alerting, and investigation.",
        lifespan=lifespan,
    )
    app.state.pipeline = pipeline

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> HTMLResponse:
        index_path = STATIC_DIR / "index.html"
        return HTMLResponse(index_path.read_text(encoding="utf-8"))

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "rules_loaded": len(pipeline.rules.rules),
            "iocs_loaded": len(pipeline.intel.list_iocs()),
            "elasticsearch_export": pipeline.elastic.enabled,
            "syslog_enabled": settings.syslog_enabled,
        }

    @app.get("/api/dashboard/summary")
    def dashboard_summary(hours: int = Query(default=24, ge=1, le=168)) -> dict[str, Any]:
        summary = pipeline.storage.get_dashboard_summary(hours=hours)
        summary["rules_count"] = len(pipeline.rules.rules)
        summary["rules_enabled"] = sum(1 for r in pipeline.rules.rules.values() if r.enabled)
        return summary

    # ---- Ingestion & Simulation ----

    @app.post("/api/ingest")
    def ingest(req: IngestRequest) -> dict[str, Any]:
        result = pipeline.ingest_batch(req.records, source_hint=req.source_hint)
        return {
            "events_processed": result["events_processed"],
            "alerts_triggered": result["alerts_triggered"],
            "alert_ids": [a.id for a in result["alerts"]],
        }

    @app.post("/api/simulate")
    def simulate(req: SimulateRequest) -> dict[str, Any]:
        records: list[str | dict[str, Any]] = []
        if req.scenario == "all":
            for builder in SCENARIOS.values():
                records.extend(builder())
        elif req.scenario in SCENARIOS:
            records.extend(SCENARIOS[req.scenario]())
        else:
            raise HTTPException(status_code=400, detail=f"Unknown scenario: {req.scenario}. Choose from {list(SCENARIOS) + ['all']}")
        result = pipeline.ingest_batch(records)
        return {
            "scenario": req.scenario,
            "events_processed": result["events_processed"],
            "alerts_triggered": result["alerts_triggered"],
            "alert_ids": [a.id for a in result["alerts"]],
        }

    @app.post("/api/reset")
    def reset_demo_data(reseed: bool = Query(default=True)) -> dict[str, Any]:
        pipeline.storage.clear_all()
        pipeline.analyzer.reset()
        pipeline.correlator.reset()
        if reseed:
            result = pipeline.ingest_batch(build_initial_seed_dataset())
            return {"status": "reseeded", "events_processed": result["events_processed"], "alerts_triggered": result["alerts_triggered"]}
        return {"status": "cleared"}

    # ---- Alerts & Investigation ----

    @app.get("/api/alerts")
    def list_alerts(
        limit: int = Query(default=100, ge=1, le=500),
        severity: str | None = None,
        status: str | None = None,
        category: str | None = None,
        search: str | None = None,
    ) -> list[dict[str, Any]]:
        alerts = pipeline.storage.list_alerts(limit=limit, severity=severity, status=status, category=category, search=search)
        return [a.model_dump(mode="json") for a in alerts]

    @app.get("/api/alerts/{alert_id}")
    def get_alert_detail(alert_id: str) -> dict[str, Any]:
        detail = pipeline.storage.get_alert_detail(alert_id)
        if not detail:
            raise HTTPException(status_code=404, detail="Alert not found")
        return detail.model_dump(mode="json")

    @app.patch("/api/alerts/{alert_id}")
    def update_alert(alert_id: str, payload: AlertStatusUpdate) -> dict[str, Any]:
        updated = pipeline.storage.update_alert_status(alert_id, payload.status, payload.note, payload.author)
        if not updated:
            raise HTTPException(status_code=404, detail="Alert not found")
        summary = pipeline.storage.get_dashboard_summary()
        pipeline.metrics.set_risk_score(summary["risk_score"])
        ws_manager.publish({"type": "alert_updated", "data": updated.model_dump(mode="json")})
        return updated.model_dump(mode="json")

    # ---- Events ----

    @app.get("/api/events")
    def list_events(
        limit: int = Query(default=100, ge=1, le=500),
        source_type: str | None = None,
        src_ip: str | None = None,
    ) -> list[dict[str, Any]]:
        events = pipeline.storage.list_events(limit=limit, source_type=source_type, src_ip=src_ip)
        return [e.model_dump(mode="json") for e in events]

    # ---- Custom Rules ----

    @app.get("/api/rules")
    def list_rules() -> list[dict[str, Any]]:
        return [r.model_dump(mode="json") for r in pipeline.rules.list_rules()]

    @app.post("/api/rules")
    def create_or_update_rule(rule_data: dict[str, Any]) -> dict[str, Any]:
        try:
            rule = pipeline.rules.save_rule(rule_data)
            return rule.model_dump(mode="json")
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid rule definition: {exc}") from exc

    @app.patch("/api/rules/{rule_id}")
    def toggle_rule(rule_id: str, payload: RuleToggleRequest) -> dict[str, Any]:
        rule = pipeline.rules.set_enabled(rule_id, payload.enabled)
        if not rule:
            raise HTTPException(status_code=404, detail="Rule not found")
        return rule.model_dump(mode="json")

    @app.delete("/api/rules/{rule_id}")
    def delete_rule(rule_id: str) -> dict[str, Any]:
        if not pipeline.rules.delete_rule(rule_id):
            raise HTTPException(status_code=404, detail="Rule not found")
        return {"deleted": rule_id}

    # ---- Threat Intelligence ----

    @app.get("/api/threat-intel")
    def list_iocs() -> list[dict[str, Any]]:
        return [ioc.model_dump(mode="json") for ioc in pipeline.intel.list_iocs()]

    @app.post("/api/threat-intel")
    def add_ioc(ioc: IOCEntry) -> dict[str, Any]:
        saved = pipeline.intel.add_ioc(ioc)
        return saved.model_dump(mode="json")

    @app.delete("/api/threat-intel/{indicator:path}")
    def delete_ioc(indicator: str) -> dict[str, Any]:
        if not pipeline.intel.remove_ioc(indicator):
            raise HTTPException(status_code=404, detail="IOC not found")
        return {"deleted": indicator}

    # ---- Prometheus Metrics ----

    @app.get("/metrics")
    def prometheus_metrics() -> Response:
        return Response(content=pipeline.metrics.render(), media_type="text/plain; version=0.0.4")

    # ---- Live WebSocket Stream ----

    @app.websocket("/ws/stream")
    async def ws_stream(websocket: WebSocket) -> None:
        await ws_manager.connect(websocket)
        try:
            while True:
                await websocket.receive_text()
        except WebSocketDisconnect:
            ws_manager.disconnect(websocket)

    return app


app = create_app()
