"""FastAPI application: REST ingestion/investigation API, SSE live stream, Prometheus metrics, and static UI."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from vigil import __version__
from vigil.config import Settings
from vigil.engine import DetectionEngine
from vigil.models import (
    AlertNote,
    AlertUpdateRequest,
    IOCCreateRequest,
    NormalizedEvent,
    RawIngestRequest,
    RuleCreateRequest,
    RuleToggleRequest,
    SimulateRequest,
    ThreatIntelIndicator,
)
from vigil.parsers import SUPPORTED_SOURCES
from vigil.rules import parse_rule_yaml
from vigil.simulator import SCENARIOS, generate_single_background_event, run_scenario

STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings.from_env()
    engine = DetectionEngine(cfg)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
        # Seed initial demo dataset if database is empty and auto_seed is enabled
        if cfg.auto_seed:
            existing_stats = engine.storage.get_dashboard_stats(hours=24)
            if existing_stats["total_events"] == 0:
                run_scenario(engine, "all", seed=42)

        sim_task: asyncio.Task[None] | None = None
        if cfg.simulator_enabled:
            async def _sim_loop() -> None:
                while True:
                    await asyncio.sleep(cfg.simulator_interval_seconds)
                    generate_single_background_event(engine)

            sim_task = asyncio.create_task(_sim_loop())

        yield

        if sim_task:
            sim_task.cancel()
        engine.close()

    app = FastAPI(
        title="Vigil Threat Detection Engine",
        description="Real-time mini-SIEM collecting, normalizing, enriching, and correlating security logs.",
        version=__version__,
        lifespan=lifespan,
    )
    app.state.engine = engine

    # ------------------------------------------------------------------
    # Health & Metrics
    # ------------------------------------------------------------------
    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "rules_loaded": len(engine.rules.list_rules()),
            "rules_enabled": len(engine.rules.enabled_rules()),
            "rule_errors": len(engine.rules.load_errors),
            "supported_sources": list(SUPPORTED_SOURCES),
        }

    @app.get("/metrics", response_class=PlainTextResponse)
    def prometheus_metrics() -> str:
        return engine.metrics.render_prometheus(engine.storage)

    # ------------------------------------------------------------------
    # Dashboard Analytics & Live SSE Stream
    # ------------------------------------------------------------------
    @app.get("/api/dashboard")
    def get_dashboard(hours: int = Query(default=24, ge=1, le=168)) -> dict[str, Any]:
        stats = engine.storage.get_dashboard_stats(hours=hours)
        stats["rules_total"] = len(engine.rules.list_rules())
        stats["rules_enabled"] = len(engine.rules.enabled_rules())
        stats["scenarios"] = SCENARIOS
        return stats

    @app.get("/api/stream")
    async def event_stream(request: Request) -> StreamingResponse:
        loop = asyncio.get_running_loop()
        queue = engine.broadcaster.subscribe(loop)

        async def _generator() -> AsyncGenerator[str, None]:
            try:
                yield "event: connected\ndata: {\"status\":\"live\"}\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        msg = await asyncio.wait_for(queue.get(), timeout=15.0)
                        payload = json.dumps(msg["data"])
                        yield f"event: {msg['event']}\ndata: {payload}\n\n"
                    except TimeoutError:
                        yield ": keepalive\n\n"
            finally:
                engine.broadcaster.unsubscribe(queue)

        return StreamingResponse(
            _generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache, no-transform",
                "X-Accel-Buffering": "no",
                "Connection": "keep-alive",
            },
        )

    # ------------------------------------------------------------------
    # Stage 1: Collect / Ingest Events
    # ------------------------------------------------------------------
    @app.post("/api/events")
    def ingest_event(event: NormalizedEvent) -> dict[str, Any]:
        saved, alerts = engine.process_event(event)
        return {
            "event": saved.model_dump(mode="json"),
            "alerts_triggered": len(alerts),
            "alerts": [a.model_dump(mode="json") for a in alerts],
        }

    @app.post("/api/events/raw")
    def ingest_raw(payload: RawIngestRequest) -> dict[str, Any]:
        lines: list[str] = list(payload.lines)
        if payload.raw:
            lines.extend(payload.raw.splitlines())
        if not lines:
            raise HTTPException(status_code=400, detail="Provide 'lines' or 'raw' log content.")
        return engine.ingest_raw_lines(
            lines,
            source_type=payload.source_type,
            default_host=payload.host,
        )

    @app.get("/api/events")
    def list_events(
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        source_type: str | None = None,
        src_ip: str | None = None,
        user: str | None = None,
        host: str | None = None,
        search: str | None = None,
        intel_only: bool = False,
    ) -> dict[str, Any]:
        events, total = engine.storage.list_events(
            limit=limit,
            offset=offset,
            source_type=source_type or None,
            src_ip=src_ip or None,
            user=user or None,
            host=host or None,
            search=search or None,
            intel_only=intel_only,
        )
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "items": [e.model_dump(mode="json") for e in events],
        }

    # ------------------------------------------------------------------
    # Stage 4 & 5: Alerts & Investigation Timeline
    # ------------------------------------------------------------------
    @app.get("/api/alerts")
    def list_alerts(
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        severity: str | None = None,
        status: str | None = None,
        category: str | None = None,
        search: str | None = None,
    ) -> dict[str, Any]:
        alerts, total = engine.storage.list_alerts(
            limit=limit,
            offset=offset,
            severity=severity or None,
            status=status or None,
            category=category or None,
            search=search or None,
        )
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "items": [a.model_dump(mode="json") for a in alerts],
        }

    @app.get("/api/alerts/{alert_id}")
    def get_alert_detail(alert_id: str) -> dict[str, Any]:
        alert = engine.storage.get_alert(alert_id)
        if not alert:
            raise HTTPException(status_code=404, detail="Alert not found.")
        rule = engine.rules.get_rule(alert.rule_id)
        related = engine.storage.get_related_events(alert, window_minutes=20, limit=60)
        matched_set = set(alert.event_ids)
        timeline = [
            {
                "matched": ev.id in matched_set,
                "event": ev.model_dump(mode="json"),
            }
            for ev in related
        ]
        return {
            "alert": alert.model_dump(mode="json"),
            "rule": rule.model_dump(mode="json") if rule else None,
            "timeline": timeline,
        }

    @app.patch("/api/alerts/{alert_id}")
    def update_alert(alert_id: str, payload: AlertUpdateRequest) -> dict[str, Any]:
        alert = engine.storage.get_alert(alert_id)
        if not alert:
            raise HTTPException(status_code=404, detail="Alert not found.")
        if payload.status is not None:
            alert.status = payload.status
            engine.storage.save_alert(alert)
        if payload.note and payload.note.strip():
            note = AlertNote(author=payload.author.strip() or "analyst", content=payload.note.strip())
            engine.storage.add_alert_note(alert_id, note)
            alert.notes.append(note)
        engine.broadcaster.publish("alert_updated", alert.model_dump(mode="json"))
        return alert.model_dump(mode="json")

    @app.get("/api/alerts/{alert_id}/report")
    def export_alert_report(alert_id: str) -> JSONResponse:
        detail = get_alert_detail(alert_id)
        return JSONResponse(
            content=detail,
            headers={"Content-Disposition": f'attachment; filename="vigil-incident-{alert_id}.json"'},
        )

    # ------------------------------------------------------------------
    # Detection Rules Management
    # ------------------------------------------------------------------
    @app.get("/api/rules")
    def list_rules() -> dict[str, Any]:
        return {
            "items": [r.model_dump(mode="json") for r in engine.rules.list_rules()],
            "errors": engine.rules.load_errors,
        }

    @app.post("/api/rules/reload")
    def reload_rules() -> dict[str, Any]:
        count, errors = engine.rules.reload()
        return {"loaded": count, "errors": errors}

    @app.post("/api/rules/validate")
    def validate_rule(payload: RuleCreateRequest) -> dict[str, Any]:
        try:
            rule = parse_rule_yaml(payload.yaml_content)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"valid": True, "rule": rule.model_dump(mode="json")}

    @app.post("/api/rules")
    def create_rule(payload: RuleCreateRequest) -> dict[str, Any]:
        try:
            rule = engine.rules.save_custom_rule(payload.yaml_content, payload.filename)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return rule.model_dump(mode="json")

    @app.patch("/api/rules/{rule_id}")
    def toggle_rule(rule_id: str, payload: RuleToggleRequest) -> dict[str, Any]:
        rule = engine.rules.set_enabled(rule_id, payload.enabled)
        if not rule:
            raise HTTPException(status_code=404, detail="Rule not found.")
        return rule.model_dump(mode="json")

    # ------------------------------------------------------------------
    # Threat Intelligence IOCs
    # ------------------------------------------------------------------
    @app.get("/api/intel")
    def list_intel(
        ioc_type: str | None = None,
        search: str | None = None,
    ) -> dict[str, Any]:
        iocs = engine.storage.list_iocs(ioc_type=ioc_type or None, search=search or None)
        return {"total": len(iocs), "items": [i.model_dump(mode="json") for i in iocs]}

    @app.post("/api/intel")
    def create_intel(payload: IOCCreateRequest) -> dict[str, Any]:
        ioc = ThreatIntelIndicator(
            indicator=payload.indicator.strip().lower(),
            ioc_type=payload.ioc_type,
            label=payload.label.strip(),
            confidence=payload.confidence,
            severity=payload.severity,
            source=payload.source.strip() or "analyst",
            description=payload.description.strip(),
            tags=payload.tags,
        )
        saved = engine.intel.add_ioc(ioc)
        return saved.model_dump(mode="json")

    @app.delete("/api/intel/{ioc_id}")
    def delete_intel(ioc_id: str) -> dict[str, Any]:
        if not engine.intel.remove_ioc(ioc_id):
            raise HTTPException(status_code=404, detail="IOC not found.")
        return {"deleted": True, "id": ioc_id}

    # ------------------------------------------------------------------
    # Attack Simulation / Reset Controls (for demos & testing)
    # ------------------------------------------------------------------
    @app.post("/api/simulate")
    def simulate(payload: SimulateRequest) -> dict[str, Any]:
        results = []
        for _ in range(payload.count):
            try:
                results.append(run_scenario(engine, payload.scenario))
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "runs": results,
            "events_ingested": sum(r["events_ingested"] for r in results),
            "alerts_touched": sum(r["alerts_touched"] for r in results),
        }

    @app.post("/api/reset")
    def reset_runtime() -> dict[str, Any]:
        engine.storage.clear_all_runtime_data()
        engine.correlator.reset()
        engine.analyzer.reset()
        engine.broadcaster.publish("data_reset", {"status": "cleared"})
        return {"reset": True}

    # ------------------------------------------------------------------
    # Static Web Dashboard
    # ------------------------------------------------------------------
    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

        @app.get("/", include_in_schema=False)
        def index() -> FileResponse:
            return FileResponse(STATIC_DIR / "index.html")

    return app


app = create_app()
