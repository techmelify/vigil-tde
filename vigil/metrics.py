"""Prometheus text exposition metrics collector (zero external dependencies)."""

from __future__ import annotations

import threading
from collections import Counter

from vigil.storage import Storage


class MetricsRegistry:
    """Tracks live engine counters and renders Prometheus exposition format."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.events_ingested: Counter[str] = Counter()
        self.parse_errors: int = 0
        self.alerts_created: Counter[str] = Counter()
        self.alerts_deduplicated: int = 0
        self.rule_matches: Counter[str] = Counter()
        self.intel_hits: int = 0
        self.detection_latency_sum: float = 0.0
        self.detection_latency_count: int = 0

    def record_event(self, source_type: str, intel_match_count: int, latency_s: float) -> None:
        with self._lock:
            self.events_ingested[source_type] += 1
            if intel_match_count > 0:
                self.intel_hits += intel_match_count
            self.detection_latency_sum += latency_s
            self.detection_latency_count += 1

    def record_parse_error(self) -> None:
        with self._lock:
            self.parse_errors += 1

    def record_alert_created(self, severity: str, rule_id: str) -> None:
        with self._lock:
            self.alerts_created[severity] += 1
            self.rule_matches[rule_id] += 1

    def record_alert_deduplicated(self, rule_id: str) -> None:
        with self._lock:
            self.alerts_deduplicated += 1
            self.rule_matches[rule_id] += 1

    def render_prometheus(self, storage: Storage) -> str:
        stats = storage.get_dashboard_stats(hours=24)
        lines: list[str] = []

        with self._lock:
            lines.append("# HELP vigil_events_ingested_total Total normalized security events ingested.")
            lines.append("# TYPE vigil_events_ingested_total counter")
            for src, val in sorted(self.events_ingested.items()):
                lines.append(f'vigil_events_ingested_total{{source_type="{src}"}} {val}')

            lines.append("# HELP vigil_parse_errors_total Total raw log lines that failed parsing.")
            lines.append("# TYPE vigil_parse_errors_total counter")
            lines.append(f"vigil_parse_errors_total {self.parse_errors}")

            lines.append("# HELP vigil_alerts_created_total Total new alerts created.")
            lines.append("# TYPE vigil_alerts_created_total counter")
            for sev, val in sorted(self.alerts_created.items()):
                lines.append(f'vigil_alerts_created_total{{severity="{sev}"}} {val}')

            lines.append("# HELP vigil_alerts_deduplicated_total Repeated matches folded into existing alerts.")
            lines.append("# TYPE vigil_alerts_deduplicated_total counter")
            lines.append(f"vigil_alerts_deduplicated_total {self.alerts_deduplicated}")

            lines.append("# HELP vigil_rule_matches_total Total matches per detection rule.")
            lines.append("# TYPE vigil_rule_matches_total counter")
            for rid, val in sorted(self.rule_matches.items()):
                lines.append(f'vigil_rule_matches_total{{rule_id="{rid}"}} {val}')

            lines.append("# HELP vigil_intel_hits_total Total Threat Intelligence IOC matches.")
            lines.append("# TYPE vigil_intel_hits_total counter")
            lines.append(f"vigil_intel_hits_total {self.intel_hits}")

            lines.append("# HELP vigil_detection_latency_seconds_sum Total time spent evaluating events.")
            lines.append("# TYPE vigil_detection_latency_seconds_sum counter")
            lines.append(f"vigil_detection_latency_seconds_sum {self.detection_latency_sum:.6f}")

            lines.append("# HELP vigil_detection_latency_seconds_count Count of evaluated events.")
            lines.append("# TYPE vigil_detection_latency_seconds_count counter")
            lines.append(f"vigil_detection_latency_seconds_count {self.detection_latency_count}")

        lines.append("# HELP vigil_open_alerts Current number of open or investigating alerts.")
        lines.append("# TYPE vigil_open_alerts gauge")
        lines.append(f"vigil_open_alerts {stats['open_alerts']}")

        lines.append("# HELP vigil_risk_score_avg Average risk score across open alerts.")
        lines.append("# TYPE vigil_risk_score_avg gauge")
        lines.append(f"vigil_risk_score_avg {stats['avg_risk_score']}")

        lines.append("# HELP vigil_stored_events Total events persisted in SQLite.")
        lines.append("# TYPE vigil_stored_events gauge")
        lines.append(f"vigil_stored_events {stats['total_events']}")

        return "\n".join(lines) + "\n"
