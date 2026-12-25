"""Optional Elasticsearch (ELK Stack) alert exporter."""

from __future__ import annotations

import logging

import httpx

from engine.models import Alert

logger = logging.getLogger(__name__)


class ElasticsearchExporter:
    """Forwards triggered alerts to an optional Elasticsearch index when ELASTICSEARCH_URL is set."""

    def __init__(self, url: str | None = None, index: str = "tde-alerts") -> None:
        self.url = url.rstrip("/") if url else None
        self.index = index

    @property
    def enabled(self) -> bool:
        return bool(self.url)

    def export_alert(self, alert: Alert) -> bool:
        if not self.url:
            return False
        endpoint = f"{self.url}/{self.index}/_doc/{alert.id}"
        try:
            resp = httpx.put(endpoint, json=alert.model_dump(mode="json"), timeout=2.5)
            return resp.status_code in {200, 201}
        except Exception as exc:  # pragma: no cover - external service
            logger.debug("Elasticsearch export failed: %s", exc)
            return False
