"""SQLite persistence layer (WAL mode) for normalized events, alerts, intel IOCs, and notes."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from vigil.models import (
    Alert,
    AlertNote,
    AlertStatus,
    IOCType,
    NormalizedEvent,
    Severity,
    ThreatIntelIndicator,
    ThreatIntelMatch,
)


def _to_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat()


def _from_iso(value: str) -> datetime:
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


class Storage:
    """Thread-safe SQLite repository with indexed queries for events, alerts, and IOCs."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            if str(self.db_path) != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    host TEXT NOT NULL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    src_port INTEGER,
                    dst_port INTEGER,
                    user TEXT,
                    action TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity_hint TEXT,
                    process TEXT,
                    command_line TEXT,
                    file_hash TEXT,
                    http_method TEXT,
                    http_path TEXT,
                    http_status INTEGER,
                    user_agent TEXT,
                    domain TEXT,
                    protocol TEXT,
                    bytes_sent INTEGER,
                    bytes_received INTEGER,
                    message TEXT NOT NULL,
                    raw_log TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    intel_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);
                CREATE INDEX IF NOT EXISTS idx_events_user ON events(user);
                CREATE INDEX IF NOT EXISTS idx_events_host ON events(host);
                CREATE INDEX IF NOT EXISTS idx_events_source_type ON events(source_type);

                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY,
                    fingerprint TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    rule_title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    mitre_json TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    user TEXT,
                    host TEXT,
                    hit_count INTEGER NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    event_ids_json TEXT NOT NULL,
                    intel_json TEXT NOT NULL,
                    risk_factors_json TEXT NOT NULL,
                    response_guidance_json TEXT NOT NULL,
                    correlated INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_alerts_fp_status ON alerts(fingerprint, status);
                CREATE INDEX IF NOT EXISTS idx_alerts_last_seen ON alerts(last_seen DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
                CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
                CREATE INDEX IF NOT EXISTS idx_alerts_category ON alerts(category);

                CREATE TABLE IF NOT EXISTS alert_notes (
                    id TEXT PRIMARY KEY,
                    alert_id TEXT NOT NULL,
                    author TEXT NOT NULL,
                    content TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(alert_id) REFERENCES alerts(id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_notes_alert ON alert_notes(alert_id, created_at ASC);

                CREATE TABLE IF NOT EXISTS threat_intel (
                    id TEXT PRIMARY KEY,
                    indicator TEXT NOT NULL,
                    ioc_type TEXT NOT NULL,
                    label TEXT NOT NULL,
                    confidence INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    source TEXT NOT NULL,
                    description TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE(indicator, ioc_type)
                );
                CREATE INDEX IF NOT EXISTS idx_intel_type ON threat_intel(ioc_type);

                CREATE TABLE IF NOT EXISTS rule_states (
                    rule_id TEXT PRIMARY KEY,
                    enabled INTEGER NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------
    def insert_event(self, event: NormalizedEvent) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO events (
                    id, timestamp, source_type, host, src_ip, dst_ip, src_port, dst_port,
                    user, action, outcome, category, severity_hint, process, command_line,
                    file_hash, http_method, http_path, http_status, user_agent, domain,
                    protocol, bytes_sent, bytes_received, message, raw_log, metadata_json,
                    intel_json
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    event.id,
                    _to_iso(event.timestamp),
                    event.source_type,
                    event.host,
                    event.src_ip,
                    event.dst_ip,
                    event.src_port,
                    event.dst_port,
                    event.user,
                    event.action,
                    event.outcome,
                    event.category,
                    event.severity_hint,
                    event.process,
                    event.command_line,
                    event.file_hash,
                    event.http_method,
                    event.http_path,
                    event.http_status,
                    event.user_agent,
                    event.domain,
                    event.protocol,
                    event.bytes_sent,
                    event.bytes_received,
                    event.message,
                    event.raw_log,
                    json.dumps(event.metadata),
                    json.dumps([m.model_dump(mode="json") for m in event.intel_matches]),
                ),
            )

    def _row_to_event(self, row: sqlite3.Row) -> NormalizedEvent:
        intel_raw = json.loads(row["intel_json"]) if row["intel_json"] else []
        return NormalizedEvent(
            id=row["id"],
            timestamp=_from_iso(row["timestamp"]),
            source_type=row["source_type"],
            host=row["host"],
            src_ip=row["src_ip"],
            dst_ip=row["dst_ip"],
            src_port=row["src_port"],
            dst_port=row["dst_port"],
            user=row["user"],
            action=row["action"],
            outcome=row["outcome"],
            category=row["category"],
            severity_hint=row["severity_hint"],
            process=row["process"],
            command_line=row["command_line"],
            file_hash=row["file_hash"],
            http_method=row["http_method"],
            http_path=row["http_path"],
            http_status=row["http_status"],
            user_agent=row["user_agent"],
            domain=row["domain"],
            protocol=row["protocol"],
            bytes_sent=row["bytes_sent"],
            bytes_received=row["bytes_received"],
            message=row["message"],
            raw_log=row["raw_log"],
            metadata=json.loads(row["metadata_json"]) if row["metadata_json"] else {},
            intel_matches=[ThreatIntelMatch(**m) for m in intel_raw],
        )

    def get_events_by_ids(self, event_ids: list[str]) -> list[NormalizedEvent]:
        if not event_ids:
            return []
        placeholders = ",".join("?" for _ in event_ids)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM events WHERE id IN ({placeholders}) ORDER BY timestamp ASC",
                event_ids,
            ).fetchall()
        return [self._row_to_event(r) for r in rows]

    def list_events(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        source_type: str | None = None,
        src_ip: str | None = None,
        user: str | None = None,
        host: str | None = None,
        search: str | None = None,
        since: datetime | None = None,
        intel_only: bool = False,
    ) -> tuple[list[NormalizedEvent], int]:
        clauses: list[str] = []
        params: list[Any] = []
        if source_type:
            clauses.append("source_type = ?")
            params.append(source_type)
        if src_ip:
            clauses.append("(src_ip = ? OR dst_ip = ?)")
            params.extend([src_ip, src_ip])
        if user:
            clauses.append("LOWER(user) = LOWER(?)")
            params.append(user)
        if host:
            clauses.append("LOWER(host) = LOWER(?)")
            params.append(host)
        if since:
            clauses.append("timestamp >= ?")
            params.append(_to_iso(since))
        if intel_only:
            clauses.append("intel_json != '[]'")
        if search:
            like = f"%{search}%"
            clauses.append(
                "(message LIKE ? OR raw_log LIKE ? OR command_line LIKE ? OR http_path LIKE ? OR domain LIKE ? OR src_ip LIKE ? OR user LIKE ?)"
            )
            params.extend([like] * 7)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            total = self._conn.execute(
                f"SELECT COUNT(*) AS cnt FROM events {where}", params
            ).fetchone()["cnt"]
            rows = self._conn.execute(
                f"SELECT * FROM events {where} ORDER BY timestamp DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        return [self._row_to_event(r) for r in rows], int(total)

    def get_related_events(self, alert: Alert, window_minutes: int = 20, limit: int = 60) -> list[NormalizedEvent]:
        """Fetch matched alert events plus surrounding context sharing src_ip/user/host."""
        direct = self.get_events_by_ids(alert.event_ids)
        seen_ids = {e.id for e in direct}

        start = _to_iso(alert.first_seen - timedelta(minutes=window_minutes))
        end = _to_iso(alert.last_seen + timedelta(minutes=window_minutes))
        pivot_clauses: list[str] = []
        params: list[Any] = [start, end]

        if alert.src_ip:
            pivot_clauses.append("src_ip = ?")
            params.append(alert.src_ip)
        if alert.user:
            pivot_clauses.append("LOWER(user) = LOWER(?)")
            params.append(alert.user)
        if not pivot_clauses and alert.host:
            pivot_clauses.append("LOWER(host) = LOWER(?)")
            params.append(alert.host)

        related: list[NormalizedEvent] = []
        if pivot_clauses:
            with self._lock:
                rows = self._conn.execute(
                    f"""
                    SELECT * FROM events
                    WHERE timestamp BETWEEN ? AND ?
                      AND ({' OR '.join(pivot_clauses)})
                    ORDER BY timestamp ASC
                    LIMIT ?
                    """,
                    [*params, limit],
                ).fetchall()
            related = [self._row_to_event(r) for r in rows if r["id"] not in seen_ids]

        combined = sorted([*direct, *related], key=lambda e: e.timestamp)
        return combined[-limit:]

    # ------------------------------------------------------------------
    # Alerts & Notes
    # ------------------------------------------------------------------
    def find_open_alert_by_fingerprint(
        self, fingerprint: str, since: datetime
    ) -> Alert | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM alerts
                WHERE fingerprint = ?
                  AND status IN ('open', 'investigating')
                  AND last_seen >= ?
                ORDER BY last_seen DESC
                LIMIT 1
                """,
                (fingerprint, _to_iso(since)),
            ).fetchone()
        return self._row_to_alert(row) if row else None

    def save_alert(self, alert: Alert) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO alerts (
                    id, fingerprint, rule_id, rule_title, description, severity, category,
                    risk_score, status, mitre_json, tags_json, src_ip, dst_ip, user, host,
                    hit_count, first_seen, last_seen, event_ids_json, intel_json,
                    risk_factors_json, response_guidance_json, correlated
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    alert.id,
                    alert.fingerprint,
                    alert.rule_id,
                    alert.rule_title,
                    alert.description,
                    alert.severity.value,
                    alert.category,
                    alert.risk_score,
                    alert.status.value,
                    json.dumps(alert.mitre_attack),
                    json.dumps(alert.tags),
                    alert.src_ip,
                    alert.dst_ip,
                    alert.user,
                    alert.host,
                    alert.hit_count,
                    _to_iso(alert.first_seen),
                    _to_iso(alert.last_seen),
                    json.dumps(alert.event_ids[-100:]),
                    json.dumps([m.model_dump(mode="json") for m in alert.intel_matches]),
                    json.dumps(alert.risk_factors),
                    json.dumps(alert.response_guidance),
                    1 if alert.correlated else 0,
                ),
            )

    def _row_to_alert(self, row: sqlite3.Row, include_notes: bool = True) -> Alert:
        notes: list[AlertNote] = []
        if include_notes:
            note_rows = self._conn.execute(
                "SELECT * FROM alert_notes WHERE alert_id = ? ORDER BY created_at ASC",
                (row["id"],),
            ).fetchall()
            notes = [
                AlertNote(
                    id=n["id"],
                    author=n["author"],
                    content=n["content"],
                    created_at=_from_iso(n["created_at"]),
                )
                for n in note_rows
            ]

        return Alert(
            id=row["id"],
            fingerprint=row["fingerprint"],
            rule_id=row["rule_id"],
            rule_title=row["rule_title"],
            description=row["description"],
            severity=Severity(row["severity"]),
            category=row["category"],
            risk_score=row["risk_score"],
            status=AlertStatus(row["status"]),
            mitre_attack=json.loads(row["mitre_json"]),
            tags=json.loads(row["tags_json"]),
            src_ip=row["src_ip"],
            dst_ip=row["dst_ip"],
            user=row["user"],
            host=row["host"],
            hit_count=row["hit_count"],
            first_seen=_from_iso(row["first_seen"]),
            last_seen=_from_iso(row["last_seen"]),
            event_ids=json.loads(row["event_ids_json"]),
            intel_matches=[ThreatIntelMatch(**m) for m in json.loads(row["intel_json"])],
            risk_factors=json.loads(row["risk_factors_json"]),
            response_guidance=json.loads(row["response_guidance_json"]),
            notes=notes,
            correlated=bool(row["correlated"]),
        )

    def get_alert(self, alert_id: str) -> Alert | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM alerts WHERE id = ?", (alert_id,)
            ).fetchone()
            return self._row_to_alert(row) if row else None

    def list_alerts(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        severity: str | None = None,
        status: str | None = None,
        category: str | None = None,
        search: str | None = None,
    ) -> tuple[list[Alert], int]:
        clauses: list[str] = []
        params: list[Any] = []
        if severity:
            clauses.append("severity = ?")
            params.append(severity.lower())
        if status:
            clauses.append("status = ?")
            params.append(status.lower())
        if category:
            clauses.append("LOWER(category) = LOWER(?)")
            params.append(category)
        if search:
            like = f"%{search}%"
            clauses.append(
                "(rule_title LIKE ? OR description LIKE ? OR src_ip LIKE ? OR user LIKE ? OR host LIKE ? OR rule_id LIKE ?)"
            )
            params.extend([like] * 6)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            total = self._conn.execute(
                f"SELECT COUNT(*) AS cnt FROM alerts {where}", params
            ).fetchone()["cnt"]
            rows = self._conn.execute(
                f"SELECT * FROM alerts {where} ORDER BY last_seen DESC, risk_score DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
            alerts = [self._row_to_alert(r, include_notes=True) for r in rows]
        return alerts, int(total)

    def add_alert_note(self, alert_id: str, note: AlertNote) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO alert_notes (id, alert_id, author, content, created_at) VALUES (?,?,?,?,?)",
                (note.id, alert_id, note.author, note.content, _to_iso(note.created_at)),
            )

    # ------------------------------------------------------------------
    # Threat Intel IOCs
    # ------------------------------------------------------------------
    def upsert_ioc(self, ioc: ThreatIntelIndicator) -> ThreatIntelIndicator:
        with self._lock, self._conn:
            existing = self._conn.execute(
                "SELECT id FROM threat_intel WHERE indicator = ? AND ioc_type = ?",
                (ioc.indicator.lower(), ioc.ioc_type.value),
            ).fetchone()
            record_id = existing["id"] if existing else ioc.id
            self._conn.execute(
                """
                INSERT OR REPLACE INTO threat_intel (
                    id, indicator, ioc_type, label, confidence, severity, source,
                    description, tags_json, created_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    record_id,
                    ioc.indicator.lower(),
                    ioc.ioc_type.value,
                    ioc.label,
                    ioc.confidence,
                    ioc.severity.value,
                    ioc.source,
                    ioc.description,
                    json.dumps(ioc.tags),
                    _to_iso(ioc.created_at),
                ),
            )
            return ioc.model_copy(update={"id": record_id, "indicator": ioc.indicator.lower()})

    def delete_ioc(self, ioc_id: str) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute("DELETE FROM threat_intel WHERE id = ?", (ioc_id,))
            return cur.rowcount > 0

    def list_iocs(
        self, ioc_type: str | None = None, search: str | None = None
    ) -> list[ThreatIntelIndicator]:
        clauses: list[str] = []
        params: list[Any] = []
        if ioc_type:
            clauses.append("ioc_type = ?")
            params.append(ioc_type.lower())
        if search:
            like = f"%{search}%"
            clauses.append("(indicator LIKE ? OR label LIKE ? OR source LIKE ?)")
            params.extend([like] * 3)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM threat_intel {where} ORDER BY confidence DESC, created_at DESC",
                params,
            ).fetchall()
        return [
            ThreatIntelIndicator(
                id=r["id"],
                indicator=r["indicator"],
                ioc_type=IOCType(r["ioc_type"]),
                label=r["label"],
                confidence=r["confidence"],
                severity=Severity(r["severity"]),
                source=r["source"],
                description=r["description"],
                tags=json.loads(r["tags_json"]),
                created_at=_from_iso(r["created_at"]),
            )
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Rule enable/disable persistence
    # ------------------------------------------------------------------
    def set_rule_enabled(self, rule_id: str, enabled: bool) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO rule_states (rule_id, enabled, updated_at) VALUES (?,?,?)",
                (rule_id, 1 if enabled else 0, _to_iso(datetime.now(UTC))),
            )

    def get_rule_states(self) -> dict[str, bool]:
        with self._lock:
            rows = self._conn.execute("SELECT rule_id, enabled FROM rule_states").fetchall()
        return {r["rule_id"]: bool(r["enabled"]) for r in rows}

    # ------------------------------------------------------------------
    # Dashboard Analytics
    # ------------------------------------------------------------------
    def get_dashboard_stats(self, hours: int = 24) -> dict[str, Any]:
        now = datetime.now(UTC)
        since = now - timedelta(hours=hours)
        since_iso = _to_iso(since)

        with self._lock:
            total_events = int(
                self._conn.execute("SELECT COUNT(*) AS c FROM events").fetchone()["c"]
            )
            events_window = int(
                self._conn.execute(
                    "SELECT COUNT(*) AS c FROM events WHERE timestamp >= ?", (since_iso,)
                ).fetchone()["c"]
            )
            total_alerts = int(
                self._conn.execute("SELECT COUNT(*) AS c FROM alerts").fetchone()["c"]
            )
            alerts_window = int(
                self._conn.execute(
                    "SELECT COUNT(*) AS c FROM alerts WHERE last_seen >= ?", (since_iso,)
                ).fetchone()["c"]
            )
            open_alerts = int(
                self._conn.execute(
                    "SELECT COUNT(*) AS c FROM alerts WHERE status IN ('open','investigating')"
                ).fetchone()["c"]
            )
            high_risk_alerts = int(
                self._conn.execute(
                    "SELECT COUNT(*) AS c FROM alerts WHERE severity IN ('high','critical') AND last_seen >= ?",
                    (since_iso,),
                ).fetchone()["c"]
            )
            avg_risk_row = self._conn.execute(
                "SELECT AVG(risk_score) AS a FROM alerts WHERE status IN ('open','investigating')"
            ).fetchone()
            avg_risk = round(float(avg_risk_row["a"] or 0.0), 1)
            correlated_alerts = int(
                self._conn.execute(
                    "SELECT COUNT(*) AS c FROM alerts WHERE correlated = 1"
                ).fetchone()["c"]
            )
            intel_hits = int(
                self._conn.execute(
                    "SELECT COUNT(*) AS c FROM events WHERE intel_json != '[]'"
                ).fetchone()["c"]
            )
            total_iocs = int(
                self._conn.execute("SELECT COUNT(*) AS c FROM threat_intel").fetchone()["c"]
            )

            sev_rows = self._conn.execute(
                "SELECT severity, COUNT(*) AS c FROM alerts GROUP BY severity"
            ).fetchall()
            severity_counts = {s.value: 0 for s in Severity}
            for r in sev_rows:
                severity_counts[r["severity"]] = int(r["c"])

            status_rows = self._conn.execute(
                "SELECT status, COUNT(*) AS c FROM alerts GROUP BY status"
            ).fetchall()
            status_counts = {s.value: 0 for s in AlertStatus}
            for r in status_rows:
                status_counts[r["status"]] = int(r["c"])

            cat_rows = self._conn.execute(
                """
                SELECT category, COUNT(*) AS c
                FROM alerts
                GROUP BY category
                ORDER BY c DESC
                LIMIT 6
                """
            ).fetchall()
            top_threat_types = [
                {
                    "category": r["category"],
                    "count": int(r["c"]),
                    "pct": round((int(r["c"]) / total_alerts * 100), 1) if total_alerts else 0.0,
                }
                for r in cat_rows
            ]

            src_rows = self._conn.execute(
                """
                SELECT source_type, COUNT(*) AS c
                FROM events
                GROUP BY source_type
                ORDER BY c DESC
                """
            ).fetchall()
            event_sources = [
                {"source_type": r["source_type"], "count": int(r["c"])} for r in src_rows
            ]

            ip_rows = self._conn.execute(
                """
                SELECT src_ip, COUNT(*) AS alert_count, MAX(risk_score) AS max_risk
                FROM alerts
                WHERE src_ip IS NOT NULL AND src_ip != ''
                GROUP BY src_ip
                ORDER BY alert_count DESC, max_risk DESC
                LIMIT 5
                """
            ).fetchall()
            top_sources = [
                {
                    "src_ip": r["src_ip"],
                    "alert_count": int(r["alert_count"]),
                    "max_risk": int(r["max_risk"]),
                }
                for r in ip_rows
            ]

            # Build time-series buckets (12 buckets across requested window)
            bucket_count = 12
            bucket_seconds = max(60, int((hours * 3600) / bucket_count))
            bucket_rows = self._conn.execute(
                "SELECT last_seen, severity FROM alerts WHERE last_seen >= ?", (since_iso,)
            ).fetchall()
            event_ts_rows = self._conn.execute(
                "SELECT timestamp FROM events WHERE timestamp >= ?", (since_iso,)
            ).fetchall()

        buckets: list[dict[str, Any]] = []
        for idx in range(bucket_count):
            start_dt = since + timedelta(seconds=idx * bucket_seconds)
            buckets.append(
                {
                    "label": start_dt.strftime("%H:%M"),
                    "start": _to_iso(start_dt),
                    "alerts": 0,
                    "high_critical": 0,
                    "events": 0,
                }
            )

        for r in bucket_rows:
            dt = _from_iso(r["last_seen"])
            pos = int((dt - since).total_seconds() // bucket_seconds)
            pos = max(0, min(bucket_count - 1, pos))
            buckets[pos]["alerts"] += 1
            if r["severity"] in ("high", "critical"):
                buckets[pos]["high_critical"] += 1

        for r in event_ts_rows:
            dt = _from_iso(r["timestamp"])
            pos = int((dt - since).total_seconds() // bucket_seconds)
            pos = max(0, min(bucket_count - 1, pos))
            buckets[pos]["events"] += 1

        # MITRE coverage counts across triggered alerts
        with self._lock:
            mitre_rows = self._conn.execute("SELECT mitre_json FROM alerts").fetchall()
        mitre_tally: dict[str, int] = {}
        for r in mitre_rows:
            for tech in json.loads(r["mitre_json"]):
                mitre_tally[tech] = mitre_tally.get(tech, 0) + 1
        top_mitre = [
            {"technique": k, "count": v}
            for k, v in sorted(mitre_tally.items(), key=lambda kv: kv[1], reverse=True)[:8]
        ]

        return {
            "window_hours": hours,
            "total_events": total_events,
            "events_window": events_window,
            "total_alerts": total_alerts,
            "alerts_window": alerts_window,
            "open_alerts": open_alerts,
            "high_risk_alerts": high_risk_alerts,
            "avg_risk_score": avg_risk,
            "correlated_alerts": correlated_alerts,
            "intel_hits": intel_hits,
            "total_iocs": total_iocs,
            "severity_counts": severity_counts,
            "status_counts": status_counts,
            "top_threat_types": top_threat_types,
            "event_sources": event_sources,
            "top_sources": top_sources,
            "top_mitre": top_mitre,
            "timeseries": buckets,
        }

    def clear_all_runtime_data(self) -> None:
        """Reset events and alerts while keeping loaded threat intel IOCs and rule states."""
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM alert_notes")
            self._conn.execute("DELETE FROM alerts")
            self._conn.execute("DELETE FROM events")
