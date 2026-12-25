"""Prometheus metrics exporter for Grafana monitoring."""

from __future__ import annotations

from prometheus_client import CollectorRegistry, Counter, Gauge, generate_latest


class MetricsRecorder:
    """Maintains Prometheus counters and gauges exposed at GET /metrics."""

    def __init__(self) -> None:
        self.registry = CollectorRegistry()
        self.events_total = Counter(
            "tde_events_analyzed_total",
            "Total number of security events parsed and analyzed.",
            ["source_type"],
            registry=self.registry,
        )
        self.alerts_total = Counter(
            "tde_alerts_triggered_total",
            "Total number of security alerts generated.",
            ["severity", "category"],
            registry=self.registry,
        )
        self.risk_score = Gauge(
            "tde_current_risk_score",
            "Current aggregate environment risk score (0-100).",
            registry=self.registry,
        )

    def record_event(self, source_type: str) -> None:
        self.events_total.labels(source_type=source_type).inc()

    def record_alert(self, severity: str, category: str) -> None:
        self.alerts_total.labels(severity=severity, category=category).inc()

    def set_risk_score(self, score: float) -> None:
        self.risk_score.set(score)

    def render(self) -> bytes:
        return generate_latest(self.registry)
