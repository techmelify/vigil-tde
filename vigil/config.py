"""Environment-driven runtime configuration for Vigil."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_csv_set(value: str | None, default: tuple[str, ...]) -> frozenset[str]:
    if not value:
        return frozenset(default)
    items = [part.strip().lower() for part in value.split(",") if part.strip()]
    return frozenset(items) if items else frozenset(default)


def _find_project_root() -> Path:
    return Path(__file__).resolve().parent.parent


@dataclass(slots=True)
class Settings:
    host: str = "127.0.0.1"
    port: int = 8000
    db_path: Path = field(default_factory=lambda: _find_project_root() / "data" / "vigil.db")
    rules_dir: Path = field(default_factory=lambda: _find_project_root() / "rules")
    intel_dir: Path = field(default_factory=lambda: _find_project_root() / "threat_intel")
    dedup_window_seconds: int = 300
    webhook_url: str = ""
    webhook_format: str = "json"  # json | slack | discord
    webhook_min_severity: str = "high"
    elasticsearch_url: str = ""
    elasticsearch_index: str = "vigil-alerts"
    auto_seed: bool = True
    simulator_enabled: bool = False
    simulator_interval_seconds: float = 2.0
    privileged_users: frozenset[str] = field(
        default_factory=lambda: frozenset(
            {"root", "admin", "administrator", "svc_deploy", "postgres"}
        )
    )
    critical_hosts: frozenset[str] = field(
        default_factory=lambda: frozenset(
            {"prod-web-01", "prod-db-01", "dc-01", "bastion-01", "k8s-ctrl-01"}
        )
    )

    @classmethod
    def from_env(cls) -> Settings:
        root = _find_project_root()
        db_raw = os.getenv("VIGIL_DB_PATH")
        rules_raw = os.getenv("VIGIL_RULES_DIR")
        intel_raw = os.getenv("VIGIL_INTEL_DIR")

        return cls(
            host=os.getenv("VIGIL_HOST", "127.0.0.1"),
            port=int(os.getenv("VIGIL_PORT", "8000")),
            db_path=Path(db_raw) if db_raw else root / "data" / "vigil.db",
            rules_dir=Path(rules_raw) if rules_raw else root / "rules",
            intel_dir=Path(intel_raw) if intel_raw else root / "threat_intel",
            dedup_window_seconds=int(os.getenv("VIGIL_DEDUP_WINDOW_SECONDS", "300")),
            webhook_url=os.getenv("VIGIL_WEBHOOK_URL", "").strip(),
            webhook_format=os.getenv("VIGIL_WEBHOOK_FORMAT", "json").strip().lower(),
            webhook_min_severity=os.getenv("VIGIL_WEBHOOK_MIN_SEVERITY", "high").strip().lower(),
            elasticsearch_url=os.getenv("VIGIL_ELASTICSEARCH_URL", "").strip(),
            elasticsearch_index=os.getenv("VIGIL_ELASTICSEARCH_INDEX", "vigil-alerts").strip(),
            auto_seed=_parse_bool(os.getenv("VIGIL_AUTO_SEED"), True),
            simulator_enabled=_parse_bool(os.getenv("VIGIL_SIMULATOR_ENABLED"), False),
            simulator_interval_seconds=max(
                0.5, float(os.getenv("VIGIL_SIMULATOR_INTERVAL_SECONDS", "2.0"))
            ),
            privileged_users=_parse_csv_set(
                os.getenv("VIGIL_PRIVILEGED_USERS"),
                ("root", "admin", "administrator", "svc_deploy", "postgres"),
            ),
            critical_hosts=_parse_csv_set(
                os.getenv("VIGIL_CRITICAL_HOSTS"),
                ("prod-web-01", "prod-db-01", "dc-01", "bastion-01", "k8s-ctrl-01"),
            ),
        )
