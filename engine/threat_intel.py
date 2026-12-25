"""Threat intelligence enrichment with local IOC feed and optional AbuseIPDB lookup."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from engine.models import IOCEntry, NormalizedEvent
from engine.storage import Storage

logger = logging.getLogger(__name__)


class ThreatIntelEngine:
    """Matches event indicators (IP, domain, hash, URL) against local and remote reputation feeds."""

    def __init__(self, storage: Storage, feed_path: Path | None = None, abuseipdb_api_key: str | None = None) -> None:
        self.storage = storage
        self.feed_path = feed_path
        self.abuseipdb_api_key = abuseipdb_api_key
        self._cache: dict[str, IOCEntry] = {}
        self._remote_cache: dict[str, dict[str, Any] | None] = {}
        self.reload_cache()

    def load_seed_feed(self, path: Path | None = None) -> int:
        target = path or self.feed_path
        if not target or not target.exists():
            return 0
        raw = json.loads(target.read_text(encoding="utf-8"))
        entries = raw.get("indicators", raw) if isinstance(raw, dict) else raw
        count = 0
        for item in entries:
            ioc = IOCEntry(
                indicator=item["indicator"].lower().strip(),
                ioc_type=item.get("ioc_type", "ip"),
                threat_type=item.get("threat_type", "malicious"),
                reputation_score=int(item.get("reputation_score", 85)),
                confidence=int(item.get("confidence", 90)),
                source=item.get("source", "local_feed"),
                actor=item.get("actor"),
                description=item.get("description", ""),
                tags=item.get("tags", []),
                last_seen=datetime.now(timezone.utc),
            )
            self.storage.upsert_ioc(ioc)
            count += 1
        self.reload_cache()
        return count

    def reload_cache(self) -> None:
        self._cache = {ioc.indicator.lower(): ioc for ioc in self.storage.list_iocs()}

    def add_ioc(self, ioc: IOCEntry) -> IOCEntry:
        ioc.indicator = ioc.indicator.lower().strip()
        self.storage.upsert_ioc(ioc)
        self._cache[ioc.indicator] = ioc
        return ioc

    def remove_ioc(self, indicator: str) -> bool:
        norm = indicator.lower().strip()
        removed = self.storage.delete_ioc(norm)
        self._cache.pop(norm, None)
        return removed

    def list_iocs(self) -> list[IOCEntry]:
        return self.storage.list_iocs()

    def lookup(self, indicator: str) -> dict[str, Any] | None:
        key = indicator.lower().strip()
        if ioc := self._cache.get(key):
            return ioc.model_dump(mode="json")
        # Domain suffix matching (e.g. sub.evil.example matches evil.example)
        if "." in key and not key.replace(".", "").isdigit():
            parts = key.split(".")
            for i in range(1, len(parts) - 1):
                parent = ".".join(parts[i:])
                if ioc := self._cache.get(parent):
                    return ioc.model_dump(mode="json")
        return None

    def enrich(self, event: NormalizedEvent) -> NormalizedEvent:
        candidates: list[tuple[str, str]] = []
        if event.src_ip:
            candidates.append(("src_ip", event.src_ip))
        if event.dst_ip:
            candidates.append(("dst_ip", event.dst_ip))
        if event.domain:
            candidates.append(("domain", event.domain))
        if event.file_hash:
            candidates.append(("file_hash", event.file_hash))

        hits: list[dict[str, Any]] = []
        seen: set[str] = set()
        for field_name, value in candidates:
            if not value:
                continue
            match = self.lookup(value)
            if not match and field_name in {"src_ip", "dst_ip"} and self.abuseipdb_api_key:
                match = self._check_abuseipdb(value)
            if match and match["indicator"] not in seen:
                hit = dict(match)
                hit["matched_field"] = field_name
                hits.append(hit)
                seen.add(match["indicator"])

        if hits:
            event.threat_intel_hits = hits
            if "threat_intel_hit" not in event.tags:
                event.tags.append("threat_intel_hit")
            event.metadata["intel_hit"] = True
            event.metadata["intel_max_score"] = max(h.get("reputation_score", 0) for h in hits)
        else:
            event.metadata.setdefault("intel_hit", False)
        return event

    def _check_abuseipdb(self, ip: str) -> dict[str, Any] | None:
        if ip in self._remote_cache:
            return self._remote_cache[ip]
        try:
            resp = httpx.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": 90},
                headers={"Key": self.abuseipdb_api_key or "", "Accept": "application/json"},
                timeout=3.0,
            )
            if resp.status_code == 200:
                data = resp.json().get("data", {})
                score = int(data.get("abuseConfidenceScore", 0))
                if score >= 50:
                    ioc = IOCEntry(
                        indicator=ip,
                        ioc_type="ip",
                        threat_type="abuseipdb_flagged",
                        reputation_score=score,
                        confidence=score,
                        source="abuseipdb",
                        description=f"AbuseIPDB score {score}% ({data.get('totalReports', 0)} reports)",
                    )
                    self.add_ioc(ioc)
                    result = ioc.model_dump(mode="json")
                    self._remote_cache[ip] = result
                    return result
        except Exception as exc:  # pragma: no cover - network dependent
            logger.debug("AbuseIPDB lookup failed for %s: %s", ip, exc)
        self._remote_cache[ip] = None
        return None
