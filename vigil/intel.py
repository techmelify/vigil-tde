"""Threat Intelligence enrichment engine supporting IP, CIDR, domain, and hash IOCs."""

from __future__ import annotations

import csv
import ipaddress
import json
import threading
from pathlib import Path

from vigil.models import IOCType, NormalizedEvent, Severity, ThreatIntelIndicator, ThreatIntelMatch
from vigil.storage import Storage


class ThreatIntelEngine:
    """In-memory indexed IOC matcher backed by SQLite storage and seed files."""

    def __init__(self, storage: Storage, intel_dir: Path | None = None) -> None:
        self.storage = storage
        self.intel_dir = intel_dir
        self._lock = threading.RLock()
        self._ips: dict[str, ThreatIntelIndicator] = {}
        self._cidrs: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ThreatIntelIndicator]] = []
        self._domains: dict[str, ThreatIntelIndicator] = {}
        self._hashes: dict[str, ThreatIntelIndicator] = {}

        if intel_dir and intel_dir.exists():
            self.load_from_directory(intel_dir)
        self.refresh_index()

    def load_from_directory(self, intel_dir: Path) -> int:
        loaded = 0
        for path in sorted(intel_dir.iterdir()):
            if path.suffix.lower() == ".json":
                loaded += self._load_json_file(path)
            elif path.suffix.lower() == ".csv":
                loaded += self._load_csv_file(path)
        self.refresh_index()
        return loaded

    def _load_json_file(self, path: Path) -> int:
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return 0
        items = payload.get("indicators", payload) if isinstance(payload, dict) else payload
        if not isinstance(items, list):
            return 0
        count = 0
        for item in items:
            if not isinstance(item, dict) or not item.get("indicator"):
                continue
            ioc = ThreatIntelIndicator(
                indicator=str(item["indicator"]).strip().lower(),
                ioc_type=IOCType(str(item.get("ioc_type", "ip")).lower()),
                label=str(item.get("label", "Threat Indicator")),
                confidence=int(item.get("confidence", 80)),
                severity=Severity(str(item.get("severity", "high")).lower()),
                source=str(item.get("source", path.stem)),
                description=str(item.get("description", "")),
                tags=list(item.get("tags", [])),
            )
            self.storage.upsert_ioc(ioc)
            count += 1
        return count

    def _load_csv_file(self, path: Path) -> int:
        count = 0
        try:
            with path.open("r", encoding="utf-8", newline="") as handle:
                reader = csv.DictReader(handle)
                for row in reader:
                    indicator = (row.get("indicator") or "").strip().lower()
                    if not indicator:
                        continue
                    ioc = ThreatIntelIndicator(
                        indicator=indicator,
                        ioc_type=IOCType((row.get("ioc_type") or "ip").strip().lower()),
                        label=(row.get("label") or "Threat Indicator").strip(),
                        confidence=int(row.get("confidence") or 80),
                        severity=Severity((row.get("severity") or "high").strip().lower()),
                        source=(row.get("source") or path.stem).strip(),
                        description=(row.get("description") or "").strip(),
                        tags=[t.strip() for t in (row.get("tags") or "").split(",") if t.strip()],
                    )
                    self.storage.upsert_ioc(ioc)
                    count += 1
        except (OSError, ValueError):
            return count
        return count

    def refresh_index(self) -> None:
        iocs = self.storage.list_iocs()
        ips: dict[str, ThreatIntelIndicator] = {}
        cidrs: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ThreatIntelIndicator]] = []
        domains: dict[str, ThreatIntelIndicator] = {}
        hashes: dict[str, ThreatIntelIndicator] = {}

        for ioc in iocs:
            key = ioc.indicator.strip().lower()
            if ioc.ioc_type == IOCType.IP:
                ips[key] = ioc
            elif ioc.ioc_type == IOCType.CIDR:
                try:
                    cidrs.append((ipaddress.ip_network(key, strict=False), ioc))
                except ValueError:
                    continue
            elif ioc.ioc_type == IOCType.DOMAIN:
                domains[key] = ioc
            elif ioc.ioc_type == IOCType.HASH:
                hashes[key] = ioc

        with self._lock:
            self._ips = ips
            self._cidrs = cidrs
            self._domains = domains
            self._hashes = hashes

    def add_ioc(self, ioc: ThreatIntelIndicator) -> ThreatIntelIndicator:
        saved = self.storage.upsert_ioc(ioc)
        self.refresh_index()
        return saved

    def remove_ioc(self, ioc_id: str) -> bool:
        deleted = self.storage.delete_ioc(ioc_id)
        if deleted:
            self.refresh_index()
        return deleted

    def _match_ip(self, value: str, field_name: str) -> list[ThreatIntelMatch]:
        hits: list[ThreatIntelMatch] = []
        ip_str = value.strip().lower()
        with self._lock:
            exact = self._ips.get(ip_str)
            if exact:
                hits.append(self._to_match(exact, field_name))
            try:
                addr = ipaddress.ip_address(ip_str)
            except ValueError:
                return hits
            for network, ioc in self._cidrs:
                if addr in network:
                    hits.append(self._to_match(ioc, field_name))
        return hits

    def _match_domain(self, domain: str, field_name: str) -> list[ThreatIntelMatch]:
        norm = domain.strip().lower().rstrip(".")
        hits: list[ThreatIntelMatch] = []
        with self._lock:
            # Exact match or parent domain match (e.g., sub.bad.example matches bad.example)
            for known, ioc in self._domains.items():
                if norm == known or norm.endswith(f".{known}"):
                    hits.append(self._to_match(ioc, field_name))
        return hits

    def _match_hash(self, file_hash: str, field_name: str) -> list[ThreatIntelMatch]:
        norm = file_hash.strip().lower()
        with self._lock:
            ioc = self._hashes.get(norm)
            return [self._to_match(ioc, field_name)] if ioc else []

    @staticmethod
    def _to_match(ioc: ThreatIntelIndicator, field_name: str) -> ThreatIntelMatch:
        return ThreatIntelMatch(
            ioc_id=ioc.id,
            indicator=ioc.indicator,
            ioc_type=ioc.ioc_type,
            label=ioc.label,
            confidence=ioc.confidence,
            source=ioc.source,
            severity=ioc.severity,
            matched_field=field_name,
        )

    def enrich(self, event: NormalizedEvent) -> list[ThreatIntelMatch]:
        """Inspect normalized fields and attach any matching IOC indicators to the event."""
        matches: list[ThreatIntelMatch] = []
        seen: set[tuple[str, str]] = set()

        def _extend(new_hits: list[ThreatIntelMatch]) -> None:
            for h in new_hits:
                key = (h.ioc_id, h.matched_field)
                if key not in seen:
                    seen.add(key)
                    matches.append(h)

        if event.src_ip:
            _extend(self._match_ip(event.src_ip, "src_ip"))
        if event.dst_ip:
            _extend(self._match_ip(event.dst_ip, "dst_ip"))
        if event.domain:
            _extend(self._match_domain(event.domain, "domain"))
        if event.file_hash:
            _extend(self._match_hash(event.file_hash, "file_hash"))

        # Check command line or raw HTTP path for known malicious domains
        if event.command_line:
            cmd_low = event.command_line.lower()
            with self._lock:
                for known, ioc in self._domains.items():
                    if known in cmd_low:
                        _extend([self._to_match(ioc, "command_line")])

        event.intel_matches = matches
        return matches
