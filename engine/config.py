"""Configuration settings for the Threat Detection Engine."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


@dataclass
class Settings:
    """Runtime configuration loaded from environment variables with sensible defaults."""

    app_name: str = "Threat Detection Engine"
    db_path: Path = field(default_factory=lambda: Path(os.getenv("TDE_DB_PATH", str(BASE_DIR / "data" / "tde.db"))))
    rules_dir: Path = field(default_factory=lambda: Path(os.getenv("TDE_RULES_DIR", str(BASE_DIR / "rules"))))
    intel_feed_path: Path = field(
        default_factory=lambda: Path(os.getenv("TDE_INTEL_FEED", str(BASE_DIR / "feeds" / "sample_threat_intel.json")))
    )
    sample_logs_dir: Path = field(default_factory=lambda: Path(os.getenv("TDE_SAMPLE_LOGS_DIR", str(BASE_DIR / "sample_logs"))))
    host: str = field(default_factory=lambda: os.getenv("TDE_HOST", "0.0.0.0"))
    port: int = field(default_factory=lambda: int(os.getenv("TDE_PORT", "8000")))
    syslog_enabled: bool = field(default_factory=lambda: os.getenv("TDE_SYSLOG_ENABLED", "false").lower() == "true")
    syslog_port: int = field(default_factory=lambda: int(os.getenv("TDE_SYSLOG_PORT", "5514")))
    webhook_url: str | None = field(default_factory=lambda: os.getenv("TDE_WEBHOOK_URL") or None)
    abuseipdb_api_key: str | None = field(default_factory=lambda: os.getenv("ABUSEIPDB_API_KEY") or None)
    elasticsearch_url: str | None = field(default_factory=lambda: os.getenv("ELASTICSEARCH_URL") or None)
    elasticsearch_index: str = field(default_factory=lambda: os.getenv("ELASTICSEARCH_INDEX", "tde-alerts"))
    dedup_window_seconds: int = field(default_factory=lambda: int(os.getenv("TDE_DEDUP_WINDOW", "120")))
    seed_on_empty: bool = field(default_factory=lambda: os.getenv("TDE_SEED_ON_EMPTY", "true").lower() == "true")


def get_settings() -> Settings:
    return Settings()
