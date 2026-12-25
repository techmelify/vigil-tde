"""Optional webhook alert dispatcher (generic JSON, Slack, or Discord)."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from vigil.config import Settings
from vigil.models import SEVERITY_RANK, Alert, Severity

logger = logging.getLogger("vigil.notifier")


def build_webhook_payload(alert: Alert, fmt: str = "json") -> dict[str, Any]:
    if fmt == "slack":
        return {
            "text": f"[{alert.severity.value.upper()}] {alert.rule_title} (Risk {alert.risk_score}/100)",
            "blocks": [
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": (
                            f"*[{alert.severity.value.upper()}] {alert.rule_title}*\n"
                            f"{alert.description}\n"
                            f"*Risk:* {alert.risk_score}/100 | *Source:* `{alert.src_ip or 'n/a'}` | "
                            f"*User:* `{alert.user or 'n/a'}` | *Host:* `{alert.host or 'n/a'}`"
                        ),
                    },
                }
            ],
        }
    if fmt == "discord":
        color_map = {"low": 0x3B82F6, "medium": 0xF59E0B, "high": 0xEF4444, "critical": 0x991B1B}
        return {
            "embeds": [
                {
                    "title": f"[{alert.severity.value.upper()}] {alert.rule_title}",
                    "description": alert.description,
                    "color": color_map.get(alert.severity.value, 0xEF4444),
                    "fields": [
                        {"name": "Risk Score", "value": f"{alert.risk_score}/100", "inline": True},
                        {"name": "Source IP", "value": alert.src_ip or "n/a", "inline": True},
                        {"name": "Host", "value": alert.host or "n/a", "inline": True},
                    ],
                }
            ]
        }
    return alert.model_dump(mode="json")


class WebhookNotifier:
    """Dispatches alerts exceeding minimum severity to a configured webhook URL."""

    def __init__(self, settings: Settings) -> None:
        self.url = settings.webhook_url
        self.fmt = settings.webhook_format
        try:
            self.min_severity = Severity(settings.webhook_min_severity)
        except ValueError:
            self.min_severity = Severity.HIGH

    def should_send(self, alert: Alert) -> bool:
        if not self.url:
            return False
        return SEVERITY_RANK[alert.severity] >= SEVERITY_RANK[self.min_severity]

    def send(self, alert: Alert) -> bool:
        if not self.should_send(alert):
            return False
        payload = build_webhook_payload(alert, self.fmt)
        try:
            with httpx.Client(timeout=4.0) as client:
                resp = client.post(self.url, json=payload)
                resp.raise_for_status()
            return True
        except Exception as exc:  # pragma: no cover - external network failure
            logger.warning("Webhook delivery failed for alert %s: %s", alert.id, exc)
            return False
