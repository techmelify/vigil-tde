"""Optional Elasticsearch (ELK Stack) alert exporter."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from vigil.models import Alert

logger = logging.getLogger("vigil.exporters.elasticsearch")


def format_alert_document(alert: Alert) -> dict[str, Any]:
    """Convert an Alert into an ECS-friendly Elasticsearch index document."""
    return {
        "@timestamp": alert.last_seen.isoformat(),
        "event": {
            "kind": "alert",
            "category": [alert.category.lower().replace(" ", "_")],
            "risk_score": alert.risk_score,
            "severity": alert.severity.value,
        },
        "rule": {
            "id": alert.rule_id,
            "name": alert.rule_title,
            "description": alert.description,
        },
        "threat": {
            "technique": {"id": alert.mitre_attack},
        },
        "source": {"ip": alert.src_ip} if alert.src_ip else {},
        "destination": {"ip": alert.dst_ip} if alert.dst_ip else {},
        "host": {"name": alert.host} if alert.host else {},
        "user": {"name": alert.user} if alert.user else {},
        "vigil": {
            "alert_id": alert.id,
            "fingerprint": alert.fingerprint,
            "status": alert.status.value,
            "hit_count": alert.hit_count,
            "correlated": alert.correlated,
            "risk_factors": alert.risk_factors,
        },
    }


class ElasticsearchExporter:
    """Best-effort alert shipper to an Elasticsearch index when configured."""

    def __init__(self, base_url: str, index_name: str = "vigil-alerts") -> None:
        self.base_url = base_url.rstrip("/")
        self.index_name = index_name

    @property
    def enabled(self) -> bool:
        return bool(self.base_url)

    def send(self, alert: Alert) -> bool:
        if not self.enabled:
            return False
        url = f"{self.base_url}/{self.index_name}/_doc/{alert.id}"
        try:
            with httpx.Client(timeout=3.0) as client:
                resp = client.put(url, json=format_alert_document(alert))
                resp.raise_for_status()
            return True
        except Exception as exc:  # pragma: no cover - external cluster failure
            logger.warning("Elasticsearch export failed for alert %s: %s", alert.id, exc)
            return False
