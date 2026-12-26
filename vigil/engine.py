"""Core 5-stage detection pipeline orchestrator: Collect -> Analyze -> Detect -> Alert -> Investigate."""

from __future__ import annotations

import asyncio
import threading
import time
from datetime import timedelta
from typing import Any

from vigil.analyzer import BehaviorAnalyzer
from vigil.config import Settings
from vigil.correlation import CorrelationEngine
from vigil.exporters.elasticsearch import ElasticsearchExporter
from vigil.intel import ThreatIntelEngine
from vigil.metrics import MetricsRegistry
from vigil.models import Alert, NormalizedEvent, ThreatIntelMatch
from vigil.notifier import WebhookNotifier
from vigil.parsers import parse_log_line
from vigil.risk import calculate_risk_score, compute_fingerprint
from vigil.rules import RuleEngine
from vigil.storage import Storage


class EventBroadcaster:
    """Thread-safe pub/sub broker feeding Server-Sent Events (SSE) clients."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]] = []

    def subscribe(self, loop: asyncio.AbstractEventLoop) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=200)
        with self._lock:
            self._subscribers.append((loop, queue))
        return queue

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        with self._lock:
            self._subscribers = [(lp, q) for lp, q in self._subscribers if q is not queue]

    def publish(self, event_name: str, data: dict[str, Any]) -> None:
        message = {"event": event_name, "data": data}
        with self._lock:
            subs = list(self._subscribers)
        for loop, queue in subs:
            def _put(q: asyncio.Queue[dict[str, Any]] = queue) -> None:
                try:
                    q.put_nowait(message)
                except asyncio.QueueFull:
                    pass

            try:
                loop.call_soon_threadsafe(_put)
            except RuntimeError:
                self.unsubscribe(queue)


class DetectionEngine:
    """Orchestrates parsing, intel enrichment, rule evaluation, correlation, scoring, and alerting."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or Settings.from_env()
        self.storage = Storage(self.settings.db_path)
        self.intel = ThreatIntelEngine(self.storage, self.settings.intel_dir)
        self.analyzer = BehaviorAnalyzer()
        self.rules = RuleEngine(self.settings.rules_dir, self.storage)
        self.correlator = CorrelationEngine()
        self.notifier = WebhookNotifier(self.settings)
        self.es_exporter = ElasticsearchExporter(
            self.settings.elasticsearch_url,
            self.settings.elasticsearch_index,
        )
        self.metrics = MetricsRegistry()
        self.broadcaster = EventBroadcaster()

    def close(self) -> None:
        self.storage.close()

    def process_event(self, event: NormalizedEvent) -> tuple[NormalizedEvent, list[Alert]]:
        """Run a normalized event through enrichment, detection, deduplication, and persistence."""
        t0 = time.perf_counter()

        # Stage 2: Analyze & enrich with Threat Intel IOCs + behavioral entropy/obfuscation signals
        intel_hits = self.intel.enrich(event)
        self.analyzer.analyze(event)
        self.storage.insert_event(event)

        # Stage 3: Detect (single signature, threshold window, multi-stage sequence, anomaly)
        matches = self.correlator.evaluate(event, self.rules.enabled_rules())
        alerts_out: list[Alert] = []

        # Stage 4: Alert (deduplicate, score risk, persist, notify, broadcast)
        for match in matches:
            rule = match.rule
            matched_events = match.events
            fingerprint = compute_fingerprint(rule, matched_events)
            dedup_cutoff = event.timestamp - timedelta(seconds=self.settings.dedup_window_seconds)

            combined_intel = _merge_intel_matches(matched_events, intel_hits)
            event_ids = _unique_ids(matched_events)
            primary = matched_events[-1]

            existing = self.storage.find_open_alert_by_fingerprint(fingerprint, dedup_cutoff)
            if existing:
                existing.hit_count += 1
                existing.last_seen = max(existing.last_seen, event.timestamp)
                existing.event_ids = list(dict.fromkeys([*existing.event_ids, *event_ids]))[-100:]
                existing.intel_matches = _merge_intel_lists(existing.intel_matches, combined_intel)
                existing.correlated = existing.correlated or match.correlated
                score, factors = calculate_risk_score(
                    rule,
                    matched_events,
                    existing.intel_matches,
                    correlated=existing.correlated,
                    hit_count=existing.hit_count,
                    settings=self.settings,
                )
                existing.risk_score = score
                existing.risk_factors = factors
                existing.description = match.reason or rule.description
                self.storage.save_alert(existing)
                self.metrics.record_alert_deduplicated(rule.id)
                alerts_out.append(existing)
                self.broadcaster.publish("alert_updated", existing.model_dump(mode="json"))
            else:
                score, factors = calculate_risk_score(
                    rule,
                    matched_events,
                    combined_intel,
                    correlated=match.correlated,
                    hit_count=1,
                    settings=self.settings,
                )
                alert = Alert(
                    fingerprint=fingerprint,
                    rule_id=rule.id,
                    rule_title=rule.title,
                    description=f"{rule.description} ({match.reason})",
                    severity=rule.severity,
                    category=rule.category,
                    risk_score=score,
                    mitre_attack=rule.mitre_attack,
                    tags=rule.tags,
                    src_ip=primary.src_ip or next((e.src_ip for e in matched_events if e.src_ip), None),
                    dst_ip=primary.dst_ip or next((e.dst_ip for e in matched_events if e.dst_ip), None),
                    user=primary.user or next((e.user for e in matched_events if e.user), None),
                    host=primary.host,
                    hit_count=1,
                    first_seen=matched_events[0].timestamp,
                    last_seen=matched_events[-1].timestamp,
                    event_ids=event_ids,
                    intel_matches=combined_intel,
                    risk_factors=factors,
                    response_guidance=rule.response_guidance,
                    correlated=match.correlated,
                )
                self.storage.save_alert(alert)
                self.metrics.record_alert_created(alert.severity.value, rule.id)
                self.notifier.send(alert)
                if self.es_exporter.enabled:
                    self.es_exporter.send(alert)
                alerts_out.append(alert)
                self.broadcaster.publish("alert_created", alert.model_dump(mode="json"))

        elapsed = time.perf_counter() - t0
        self.metrics.record_event(event.source_type, len(intel_hits), elapsed)
        self.broadcaster.publish(
            "event_ingested",
            {
                "id": event.id,
                "source_type": event.source_type,
                "src_ip": event.src_ip,
                "action": event.action,
                "host": event.host,
                "intel_hits": len(intel_hits),
                "alerts_triggered": len(alerts_out),
            },
        )
        return event, alerts_out

    def ingest_raw_lines(
        self,
        lines: list[str],
        source_type: str = "auto",
        *,
        default_host: str | None = None,
    ) -> dict[str, Any]:
        """Parse and process a batch of raw log lines, tracking Zeek TSV headers if present."""
        zeek_fields: list[str] | None = None
        parsed_count = 0
        error_count = 0
        alerts_triggered: list[Alert] = []
        seen_alert_ids: set[str] = set()

        for line in lines:
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("#fields"):
                zeek_fields = stripped.split("\t")[1:]
                continue
            if stripped.startswith("#"):
                continue

            event = parse_log_line(
                stripped,
                source_type=source_type,
                zeek_fields=zeek_fields,
                default_host=default_host,
            )
            if event is None:
                error_count += 1
                self.metrics.record_parse_error()
                continue

            _, alerts = self.process_event(event)
            parsed_count += 1
            for alert in alerts:
                if alert.id not in seen_alert_ids:
                    seen_alert_ids.add(alert.id)
                    alerts_triggered.append(alert)

        return {
            "ingested": parsed_count,
            "parse_errors": error_count,
            "alerts_triggered": len(alerts_triggered),
            "alert_ids": [a.id for a in alerts_triggered],
        }


def _unique_ids(events: list[NormalizedEvent]) -> list[str]:
    return list(dict.fromkeys(e.id for e in events))


def _merge_intel_lists(
    a: list[ThreatIntelMatch], b: list[ThreatIntelMatch]
) -> list[ThreatIntelMatch]:
    merged: dict[tuple[str, str], ThreatIntelMatch] = {}
    for item in [*a, *b]:
        merged[(item.ioc_id, item.matched_field)] = item
    return list(merged.values())


def _merge_intel_matches(
    events: list[NormalizedEvent], latest: list[ThreatIntelMatch]
) -> list[ThreatIntelMatch]:
    all_hits: list[ThreatIntelMatch] = list(latest)
    for ev in events:
        all_hits.extend(ev.intel_matches)
    return _merge_intel_lists([], all_hits)
