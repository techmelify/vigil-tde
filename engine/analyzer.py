"""Behavioral analytics and lightweight anomaly scoring for normalized events."""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta

from engine.models import NormalizedEvent

_OBFUSCATION_RE = re.compile(r"(-enc|-encodedcommand|frombase64string|iex\s*\(|invoke-expression|\^.{1,2}\^)", re.I)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


class BehaviorAnalyzer:
    """Computes real-time anomaly scores from frequency bursts, DNS entropy, and command obfuscation."""

    def __init__(self, burst_window_seconds: int = 60, burst_threshold: int = 12) -> None:
        self.burst_window = timedelta(seconds=burst_window_seconds)
        self.burst_threshold = burst_threshold
        self._ip_events: dict[str, deque[datetime]] = defaultdict(deque)
        self._user_hosts: dict[str, set[str]] = defaultdict(set)

    def analyze(self, event: NormalizedEvent) -> NormalizedEvent:
        score = 0.0
        reasons: list[str] = []

        # 1. Burst rate detection per source IP
        if event.src_ip:
            q = self._ip_events[event.src_ip]
            q.append(event.timestamp)
            cutoff = event.timestamp - self.burst_window
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.burst_threshold:
                burst_score = min(0.45, (len(q) - self.burst_threshold + 1) * 0.04 + 0.18)
                score += burst_score
                reasons.append(f"high_event_burst:{len(q)}/{int(self.burst_window.total_seconds())}s")

        # 2. High-entropy DNS subdomain (possible DNS tunneling / DGA)
        if event.event_type == "dns_query" and event.domain:
            left_label = event.domain.split(".")[0]
            entropy = shannon_entropy(left_label)
            event.metadata["dns_entropy"] = round(entropy, 2)
            event.metadata["subdomain_length"] = len(left_label)
            if len(left_label) >= 24 and entropy >= 3.6:
                score += 0.45
                reasons.append(f"high_dns_entropy:{entropy:.2f}")

        # 3. Command-line obfuscation / living-off-the-land indicators
        if event.command_line and _OBFUSCATION_RE.search(event.command_line):
            score += 0.35
            reasons.append("obfuscated_command")

        # 4. Lateral movement hint: same user seen across >= 3 distinct hosts
        if event.user and event.host and event.host != "unknown":
            seen_hosts = self._user_hosts[event.user]
            seen_hosts.add(event.host)
            if len(seen_hosts) >= 3:
                score += 0.25
                reasons.append(f"multi_host_user:{len(seen_hosts)}")

        # 5. Failure / error weighting
        if event.outcome == "failure":
            score += 0.1

        # 6. Threat intel match bonus (if already enriched)
        if event.threat_intel_hits:
            max_rep = max(hit.get("reputation_score", 0) for hit in event.threat_intel_hits)
            score += max_rep / 200.0  # up to +0.5
            reasons.append("threat_intel_hit")

        event.anomaly_score = round(min(1.0, score), 3)
        if reasons:
            event.metadata["anomaly_reasons"] = reasons
        return event

    def reset(self) -> None:
        self._ip_events.clear()
        self._user_hosts.clear()
