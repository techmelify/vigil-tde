"""SQLite (WAL mode) persistence layer for events, alerts, threat intel, and analytics."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from engine.models import Alert, AlertDetail, AlertStatus, IOCEntry, NormalizedEvent, Severity


class Storage:
    """Thread-safe SQLite storage backend designed for fast local querying and zero-config setup."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    action TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    host TEXT NOT NULL,
                    user TEXT,
                    src_ip TEXT,
                    dst_ip TEXT,
                    anomaly_score REAL DEFAULT 0.0,
                    message TEXT,
                    payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);
                CREATE INDEX IF NOT EXISTS idx_events_source ON events(source_type);

                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY,
                    rule_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    confidence INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    host TEXT,
                    user TEXT,
                    dedup_key TEXT,
                    event_count INTEGER DEFAULT 1,
                    payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_dedup ON alerts(dedup_key, updated_at DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
                CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);

                CREATE TABLE IF NOT EXISTS threat_intel (
                    id TEXT PRIMARY KEY,
                    indicator TEXT UNIQUE NOT NULL,
                    ioc_type TEXT NOT NULL,
                    threat_type TEXT NOT NULL,
                    reputation_score INTEGER NOT NULL,
                    confidence INTEGER NOT NULL,
                    source TEXT NOT NULL,
                    actor TEXT,
                    description TEXT,
                    tags TEXT,
                    last_seen TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_intel_indicator ON threat_intel(indicator);
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ---- Events ----

    def save_event(self, event: NormalizedEvent) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO events
                (id, timestamp, source_type, event_type, action, outcome, host, user, src_ip, dst_ip, anomaly_score, message, payload)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.id,
                    event.timestamp.astimezone(timezone.utc).isoformat(),
                    event.source_type,
                    event.event_type,
                    event.action,
                    event.outcome,
                    event.host,
                    event.user,
                    event.src_ip,
                    event.dst_ip,
                    event.anomaly_score,
                    event.message,
                    event.model_dump_json(),
                ),
            )
            self._conn.commit()

    def list_events(
        self,
        limit: int = 100,
        source_type: str | None = None,
        src_ip: str | None = None,
    ) -> list[NormalizedEvent]:
        clauses: list[str] = []
        params: list[Any] = []
        if source_type:
            clauses.append("source_type = ?")
            params.append(source_type)
        if src_ip:
            clauses.append("src_ip = ?")
            params.append(src_ip)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT payload FROM events {where} ORDER BY timestamp DESC LIMIT ?",
                params,
            ).fetchall()
        return [NormalizedEvent.model_validate_json(row["payload"]) for row in rows]

    def get_events_by_ids(self, event_ids: list[str]) -> list[NormalizedEvent]:
        if not event_ids:
            return []
        placeholders = ",".join("?" for _ in event_ids)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT payload FROM events WHERE id IN ({placeholders}) ORDER BY timestamp ASC",
                event_ids,
            ).fetchall()
        return [NormalizedEvent.model_validate_json(row["payload"]) for row in rows]

    def get_related_events(self, src_ip: str | None, host: str | None, center: datetime, minutes: int = 30) -> list[NormalizedEvent]:
        start = (center - timedelta(minutes=minutes)).astimezone(timezone.utc).isoformat()
        end = (center + timedelta(minutes=minutes)).astimezone(timezone.utc).isoformat()
        if src_ip:
            sql = "SELECT payload FROM events WHERE src_ip = ? AND timestamp BETWEEN ? AND ? ORDER BY timestamp ASC LIMIT 50"
            params: tuple[Any, ...] = (src_ip, start, end)
        elif host:
            sql = "SELECT payload FROM events WHERE host = ? AND timestamp BETWEEN ? AND ? ORDER BY timestamp ASC LIMIT 50"
            params = (host, start, end)
        else:
            return []
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [NormalizedEvent.model_validate_json(row["payload"]) for row in rows]

    # ---- Alerts ----

    def save_alert(self, alert: Alert) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO alerts
                (id, rule_id, title, category, severity, risk_score, confidence, status,
                 created_at, updated_at, src_ip, dst_ip, host, user, dedup_key, event_count, payload)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.id,
                    alert.rule_id,
                    alert.title,
                    alert.category,
                    alert.severity.value,
                    alert.risk_score,
                    alert.confidence,
                    alert.status.value,
                    alert.created_at.astimezone(timezone.utc).isoformat(),
                    alert.updated_at.astimezone(timezone.utc).isoformat(),
                    alert.src_ip,
                    alert.dst_ip,
                    alert.host,
                    alert.user,
                    alert.dedup_key,
                    alert.event_count,
                    alert.model_dump_json(),
                ),
            )
            self._conn.commit()

    def find_recent_alert_by_dedup(
        self,
        dedup_key: str,
        since: datetime,
        until: datetime | None = None,
    ) -> Alert | None:
        with self._lock:
            if until is not None:
                row = self._conn.execute(
                    """
                    SELECT payload FROM alerts
                    WHERE dedup_key = ? AND updated_at BETWEEN ? AND ? AND status != 'false_positive'
                    ORDER BY updated_at DESC LIMIT 1
                    """,
                    (
                        dedup_key,
                        since.astimezone(timezone.utc).isoformat(),
                        until.astimezone(timezone.utc).isoformat(),
                    ),
                ).fetchone()
            else:
                row = self._conn.execute(
                    """
                    SELECT payload FROM alerts
                    WHERE dedup_key = ? AND updated_at >= ? AND status != 'false_positive'
                    ORDER BY updated_at DESC LIMIT 1
                    """,
                    (dedup_key, since.astimezone(timezone.utc).isoformat()),
                ).fetchone()
        return Alert.model_validate_json(row["payload"]) if row else None

    def list_alerts(
        self,
        limit: int = 100,
        severity: str | None = None,
        status: str | None = None,
        category: str | None = None,
        search: str | None = None,
    ) -> list[Alert]:
        clauses: list[str] = []
        params: list[Any] = []
        if severity:
            clauses.append("severity = ?")
            params.append(severity.lower())
        if status:
            clauses.append("status = ?")
            params.append(status.lower())
        if category:
            clauses.append("category = ?")
            params.append(category)
        if search:
            clauses.append("(title LIKE ? OR src_ip LIKE ? OR host LIKE ? OR user LIKE ?)")
            like = f"%{search}%"
            params.extend([like, like, like, like])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT payload FROM alerts {where} ORDER BY created_at DESC LIMIT ?",
                params,
            ).fetchall()
        return [Alert.model_validate_json(row["payload"]) for row in rows]

    def get_alert(self, alert_id: str) -> Alert | None:
        with self._lock:
            row = self._conn.execute("SELECT payload FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return Alert.model_validate_json(row["payload"]) if row else None

    def get_alert_detail(self, alert_id: str) -> AlertDetail | None:
        alert = self.get_alert(alert_id)
        if not alert:
            return None
        timeline = self.get_events_by_ids(alert.correlated_event_ids)
        if len(timeline) < 3:
            related = self.get_related_events(alert.src_ip, alert.host, alert.created_at, minutes=30)
            seen = {e.id for e in timeline}
            for evt in related:
                if evt.id not in seen:
                    timeline.append(evt)
                    seen.add(evt.id)
            timeline.sort(key=lambda e: e.timestamp)
        return AlertDetail(**alert.model_dump(), timeline=timeline)

    def update_alert_status(self, alert_id: str, status: AlertStatus, note: str | None = None, author: str = "analyst") -> Alert | None:
        alert = self.get_alert(alert_id)
        if not alert:
            return None
        alert.status = status
        alert.updated_at = datetime.now(timezone.utc)
        if note:
            alert.notes.append(
                {"author": author, "text": note, "timestamp": alert.updated_at.isoformat()}
            )
        self.save_alert(alert)
        return alert

    # ---- Threat Intel ----

    def upsert_ioc(self, ioc: IOCEntry) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO threat_intel
                (id, indicator, ioc_type, threat_type, reputation_score, confidence, source, actor, description, tags, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(indicator) DO UPDATE SET
                    ioc_type=excluded.ioc_type,
                    threat_type=excluded.threat_type,
                    reputation_score=excluded.reputation_score,
                    confidence=excluded.confidence,
                    source=excluded.source,
                    actor=excluded.actor,
                    description=excluded.description,
                    tags=excluded.tags,
                    last_seen=excluded.last_seen
                """,
                (
                    ioc.id,
                    ioc.indicator.lower().strip(),
                    ioc.ioc_type.lower(),
                    ioc.threat_type,
                    ioc.reputation_score,
                    ioc.confidence,
                    ioc.source,
                    ioc.actor,
                    ioc.description,
                    json.dumps(ioc.tags),
                    ioc.last_seen.astimezone(timezone.utc).isoformat(),
                ),
            )
            self._conn.commit()

    def delete_ioc(self, indicator: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM threat_intel WHERE indicator = ?", (indicator.lower().strip(),))
            self._conn.commit()
            return cur.rowcount > 0

    def list_iocs(self) -> list[IOCEntry]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM threat_intel ORDER BY reputation_score DESC").fetchall()
        return [
            IOCEntry(
                id=row["id"],
                indicator=row["indicator"],
                ioc_type=row["ioc_type"],
                threat_type=row["threat_type"],
                reputation_score=row["reputation_score"],
                confidence=row["confidence"],
                source=row["source"],
                actor=row["actor"],
                description=row["description"] or "",
                tags=json.loads(row["tags"] or "[]"),
                last_seen=datetime.fromisoformat(row["last_seen"]),
            )
            for row in rows
        ]

    # ---- Metrics / Dashboard Summary ----

    def count_events(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])

    def count_alerts(self) -> int:
        with self._lock:
            return int(self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])

    def get_dashboard_summary(self, hours: int = 24) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        cutoff = (now - timedelta(hours=hours)).isoformat()
        with self._lock:
            total_alerts = int(self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])
            alerts_24h = int(
                self._conn.execute("SELECT COUNT(*) FROM alerts WHERE created_at >= ?", (cutoff,)).fetchone()[0]
            )
            events_total = int(self._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            events_24h = int(
                self._conn.execute("SELECT COUNT(*) FROM events WHERE timestamp >= ?", (cutoff,)).fetchone()[0]
            )
            sev_rows = self._conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity"
            ).fetchall()
            status_rows = self._conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM alerts GROUP BY status"
            ).fetchall()
            cat_rows = self._conn.execute(
                "SELECT category, COUNT(*) AS cnt FROM alerts GROUP BY category ORDER BY cnt DESC LIMIT 6"
            ).fetchall()
            src_rows = self._conn.execute(
                "SELECT source_type, COUNT(*) AS cnt FROM events GROUP BY source_type ORDER BY cnt DESC"
            ).fetchall()
            risk_rows = self._conn.execute(
                "SELECT risk_score, severity FROM alerts WHERE status != 'false_positive' AND created_at >= ?",
                (cutoff,),
            ).fetchall()
            open_high = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM alerts WHERE status IN ('open','investigating') AND severity IN ('high','critical')"
                ).fetchone()[0]
            )
            timeline_rows = self._conn.execute(
                "SELECT created_at, severity FROM alerts WHERE created_at >= ? ORDER BY created_at ASC",
                (cutoff,),
            ).fetchall()
            top_ip_rows = self._conn.execute(
                """
                SELECT src_ip, COUNT(*) AS cnt, MAX(risk_score) AS max_risk
                FROM alerts WHERE src_ip IS NOT NULL
                GROUP BY src_ip ORDER BY cnt DESC, max_risk DESC LIMIT 5
                """
            ).fetchall()

        severity_breakdown = {s.value: 0 for s in Severity}
        for r in sev_rows:
            severity_breakdown[r["severity"]] = int(r["cnt"])

        status_breakdown = {s.value: 0 for s in AlertStatus}
        for r in status_rows:
            status_breakdown[r["status"]] = int(r["cnt"])

        # Overall environment risk score (0-100): blends open high-risk alerts + peak risk
        if risk_rows:
            scores = sorted((int(r["risk_score"]) for r in risk_rows), reverse=True)
            top_avg = sum(scores[:5]) / min(len(scores), 5)
            volume_boost = min(len(scores) * 1.2, 18)
            risk_score = min(100, int(round(top_avg * 0.78 + volume_boost)))
        else:
            risk_score = 0

        # Top threat types with percentage
        total_for_pct = sum(int(r["cnt"]) for r in cat_rows) or 1
        top_threat_types = [
            {
                "category": r["category"],
                "count": int(r["cnt"]),
                "percent": round(int(r["cnt"]) * 100 / total_for_pct),
            }
            for r in cat_rows
        ]

        # Alerts over time (hourly buckets for the last `hours`)
        bucket_count = 12
        bucket_span = timedelta(hours=hours / bucket_count)
        start = now - timedelta(hours=hours)
        buckets = [
            {
                "label": (start + bucket_span * (i + 1)).strftime("%H:%M"),
                "count": 0,
                "high_count": 0,
            }
            for i in range(bucket_count)
        ]
        for r in timeline_rows:
            try:
                ts = datetime.fromisoformat(r["created_at"])
                idx = int((ts - start).total_seconds() // bucket_span.total_seconds())
                idx = max(0, min(bucket_count - 1, idx))
                buckets[idx]["count"] += 1
                if r["severity"] in ("high", "critical"):
                    buckets[idx]["high_count"] += 1
            except ValueError:
                continue

        return {
            "total_alerts": total_alerts,
            "alerts_24h": alerts_24h,
            "open_high_alerts": open_high,
            "risk_score": risk_score,
            "events_analyzed": events_total,
            "events_24h": events_24h,
            "severity_breakdown": severity_breakdown,
            "status_breakdown": status_breakdown,
            "top_threat_types": top_threat_types,
            "alerts_over_time": buckets,
            "event_sources": [{"source": r["source_type"], "count": int(r["cnt"])} for r in src_rows],
            "top_source_ips": [
                {"ip": r["src_ip"], "alerts": int(r["cnt"]), "max_risk": int(r["max_risk"])}
                for r in top_ip_rows
            ],
            "iocs_loaded": len(self.list_iocs()),
        }

    def clear_all(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM events")
            self._conn.execute("DELETE FROM alerts")
            self._conn.commit()
