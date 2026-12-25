"""End-to-end Threat Detection Pipeline: Collect -> Analyze -> Detect -> Alert -> Investigate."""

from __future__ import annotations

from typing import Any, Callable

from engine.alerting import AlertManager
from engine.analyzer import BehaviorAnalyzer
from engine.config import Settings
from engine.correlation import CorrelationEngine
from engine.exporters.elasticsearch import ElasticsearchExporter
from engine.exporters.prometheus import MetricsRecorder
from engine.models import Alert, NormalizedEvent
from engine.parsers import parse_record
from engine.rules import RuleEngine
from engine.storage import Storage
from engine.threat_intel import ThreatIntelEngine


class ThreatDetectionPipeline:
    """Orchestrates parsing, enrichment, behavioral analysis, rule evaluation, correlation, and alerting."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.storage = Storage(settings.db_path)
        self.intel = ThreatIntelEngine(
            storage=self.storage,
            feed_path=settings.intel_feed_path,
            abuseipdb_api_key=settings.abuseipdb_api_key,
        )
        if not self.intel.list_iocs():
            self.intel.load_seed_feed()

        self.rules = RuleEngine(settings.rules_dir)
        self.analyzer = BehaviorAnalyzer()
        self.correlator = CorrelationEngine()
        self.alerts = AlertManager(
            storage=self.storage,
            dedup_window_seconds=settings.dedup_window_seconds,
            webhook_url=settings.webhook_url,
        )
        self.metrics = MetricsRecorder()
        self.elastic = ElasticsearchExporter(
            url=settings.elasticsearch_url,
            index=settings.elasticsearch_index,
        )
        self._listeners: list[Callable[[dict[str, Any]], None]] = []

    def add_listener(self, callback: Callable[[dict[str, Any]], None]) -> None:
        self._listeners.append(callback)

    def remove_listener(self, callback: Callable[[dict[str, Any]], None]) -> None:
        if callback in self._listeners:
            self._listeners.remove(callback)

    def _emit(self, payload: dict[str, Any]) -> None:
        for cb in list(self._listeners):
            try:
                cb(payload)
            except Exception:
                pass

    def ingest(self, record: str | dict[str, Any], source_hint: str | None = None) -> tuple[NormalizedEvent | None, list[Alert]]:
        """Process a single raw log line or structured dict through the full pipeline."""
        event = parse_record(record, source_hint=source_hint)
        if not event:
            return None, []

        # 2. Enrich with Threat Intel & Analyze behavior/anomalies
        self.intel.enrich(event)
        self.analyzer.analyze(event)
        self.storage.save_event(event)
        self.metrics.record_event(event.source_type)

        # 3. Detect (Single-event YAML rules + Stateful Correlation rules)
        triggered: list[Alert] = []
        for rule in self.rules.match_single_rules(event):
            alert, is_new = self.alerts.create_alert(rule, [event])
            if is_new:
                self.metrics.record_alert(alert.severity.value, alert.category)
                self.elastic.export_alert(alert)
                triggered.append(alert)
                self._emit({"type": "alert", "data": alert.model_dump(mode="json")})

        corr_rules = self.rules.get_correlation_rules()
        for match in self.correlator.process(event, corr_rules):
            alert, is_new = self.alerts.create_alert(match.rule, match.events, extra_context=match.summary)
            if is_new:
                self.metrics.record_alert(alert.severity.value, alert.category)
                self.elastic.export_alert(alert)
                triggered.append(alert)
                self._emit({"type": "alert", "data": alert.model_dump(mode="json")})

        self._emit({"type": "event", "data": event.model_dump(mode="json")})
        return event, triggered

    def ingest_batch(self, records: list[str | dict[str, Any]], source_hint: str | None = None) -> dict[str, Any]:
        events_count = 0
        alerts_created: list[Alert] = []
        for rec in records:
            evt, alerts = self.ingest(rec, source_hint=source_hint)
            if evt:
                events_count += 1
                alerts_created.extend(alerts)
        summary = self.storage.get_dashboard_summary()
        self.metrics.set_risk_score(summary["risk_score"])
        return {"events_processed": events_count, "alerts_triggered": len(alerts_created), "alerts": alerts_created}

    def close(self) -> None:
        self.storage.close()
