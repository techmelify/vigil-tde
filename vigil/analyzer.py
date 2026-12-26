"""Behavioral analytics: DNS Shannon entropy, obfuscation scoring, and lateral-movement hints."""

from __future__ import annotations

import math
import re
import threading
from collections import Counter, defaultdict

from vigil.models import NormalizedEvent

_OBFUSCATION_RE = re.compile(
    r"(-enc|-encodedcommand|frombase64string|iex\s*\(|invoke-expression|\^.{1,2}\^|chr\s*\(|eval\s*\()",
    re.IGNORECASE,
)


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


class BehaviorAnalyzer:
    """Enriches normalized events with lightweight behavioral signals in metadata."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._user_hosts: dict[str, set[str]] = defaultdict(set)

    def reset(self) -> None:
        with self._lock:
            self._user_hosts.clear()

    def analyze(self, event: NormalizedEvent) -> NormalizedEvent:
        score = 0.0
        reasons: list[str] = []

        # 1. DNS subdomain Shannon entropy (detects DNS tunneling / DGA domains)
        if event.domain:
            left_label = event.domain.split(".")[0]
            entropy = round(shannon_entropy(left_label), 2)
            event.metadata["dns_entropy"] = entropy
            event.metadata["subdomain_length"] = len(left_label)
            if len(left_label) >= 20 and entropy >= 3.5:
                score += 0.45
                reasons.append(f"high_dns_entropy:{entropy:.2f}")

        # 2. Command-line obfuscation score
        if event.command_line and _OBFUSCATION_RE.search(event.command_line):
            score += 0.35
            reasons.append("obfuscated_command")

        # 3. Lateral movement signal: same user authenticating/running across >= 3 hosts
        if event.user and event.host and event.host != "unknown":
            with self._lock:
                hosts = self._user_hosts[event.user.lower()]
                hosts.add(event.host.lower())
                host_count = len(hosts)
            if host_count >= 3:
                event.metadata["user_distinct_hosts"] = host_count
                score += 0.25
                reasons.append(f"multi_host_user:{host_count}")

        # 4. Outcome weighting
        if event.outcome == "failure":
            score += 0.10

        # 5. Threat intel boost
        if event.intel_matches:
            max_conf = max(m.confidence for m in event.intel_matches)
            score += max_conf / 200.0
            reasons.append("threat_intel_hit")

        event.metadata["anomaly_score"] = round(min(1.0, score), 3)
        if reasons:
            event.metadata["anomaly_reasons"] = reasons
        return event
