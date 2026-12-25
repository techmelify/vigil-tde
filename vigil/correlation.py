"""Stateful correlation engine: sliding-window thresholds, multi-stage sequences, and anomalies."""

from __future__ import annotations

import threading
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta

from vigil.models import DetectionRule, NormalizedEvent, RuleType
from vigil.rules import event_matches_rule_filter, event_matches_spec


def _group_key(event: NormalizedEvent, fields: list[str]) -> str:
    parts: list[str] = []
    for f in fields:
        val = getattr(event, f, None)
        if val is None and f in event.metadata:
            val = event.metadata[f]
        parts.append(f"{f}={val if val is not None else '*'}")
    return "|".join(parts) if parts else "global"


@dataclass
class DetectionMatch:
    rule: DetectionRule
    events: list[NormalizedEvent]
    reason: str
    correlated: bool = False


class CorrelationEngine:
    """Maintains in-memory sliding windows for threshold, sequence, and anomaly rules."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        # (rule_id, group_key) -> deque of (timestamp, event)
        self._threshold_windows: dict[tuple[str, str], deque[tuple[datetime, NormalizedEvent]]] = defaultdict(deque)
        # (rule_id, group_key) -> list of (step_index, timestamp, event)
        self._sequence_state: dict[tuple[str, str], list[tuple[int, datetime, NormalizedEvent]]] = defaultdict(list)
        # Anomaly baseline tracking: src_ip -> deque of minute timestamps / request counts
        self._ip_minute_counts: dict[str, dict[int, int]] = defaultdict(dict)
        self._user_login_hours: dict[str, set[int]] = defaultdict(set)
        self._rare_ports_seen: dict[str, set[int]] = defaultdict(set)
        self._last_anomaly_fire: dict[tuple[str, str], datetime] = {}

    def reset(self) -> None:
        with self._lock:
            self._threshold_windows.clear()
            self._sequence_state.clear()
            self._ip_minute_counts.clear()
            self._user_login_hours.clear()
            self._rare_ports_seen.clear()
            self._last_anomaly_fire.clear()

    def evaluate(self, event: NormalizedEvent, rules: list[DetectionRule]) -> list[DetectionMatch]:
        matches: list[DetectionMatch] = []
        with self._lock:
            for rule in rules:
                if rule.rule_type == RuleType.SINGLE:
                    if event_matches_rule_filter(rule, event):
                        matches.append(
                            DetectionMatch(
                                rule=rule,
                                events=[event],
                                reason=f"Matched signature rule '{rule.title}'",
                                correlated=False,
                            )
                        )
                elif rule.rule_type == RuleType.THRESHOLD:
                    hit = self._eval_threshold(rule, event)
                    if hit:
                        matches.append(hit)
                elif rule.rule_type == RuleType.SEQUENCE:
                    hit = self._eval_sequence(rule, event)
                    if hit:
                        matches.append(hit)
                elif rule.rule_type == RuleType.ANOMALY:
                    hit = self._eval_anomaly(rule, event)
                    if hit:
                        matches.append(hit)
        return matches

    def _eval_threshold(self, rule: DetectionRule, event: NormalizedEvent) -> DetectionMatch | None:
        if not event_matches_rule_filter(rule, event):
            return None

        key = (rule.id, _group_key(event, rule.group_by))
        window = self._threshold_windows[key]
        cutoff = event.timestamp - timedelta(seconds=rule.window_seconds)

        while window and window[0][0] < cutoff:
            window.popleft()
        window.append((event.timestamp, event))

        if len(window) >= rule.threshold:
            matched_events = [item[1] for item in window]
            count = len(matched_events)
            # Keep a compact tail so ongoing floods trigger deduplicated updates cleanly
            if count > rule.threshold * 2:
                while len(window) > rule.threshold:
                    window.popleft()
            return DetectionMatch(
                rule=rule,
                events=matched_events,
                reason=f"{count} matching events within {rule.window_seconds}s ({key[1]})",
                correlated=True,
            )
        return None

    def _eval_sequence(self, rule: DetectionRule, event: NormalizedEvent) -> DetectionMatch | None:
        if rule.source_types and event.source_type.lower() not in rule.source_types:
            return None
        if rule.exclude and event_matches_spec(event, rule.exclude):
            return None

        key = (rule.id, _group_key(event, rule.group_by))
        history = self._sequence_state[key]
        cutoff = event.timestamp - timedelta(seconds=rule.window_seconds)
        history[:] = [entry for entry in history if entry[1] >= cutoff]

        num_steps = len(rule.steps)
        for idx, step in enumerate(rule.steps):
            if not event_matches_spec(event, step.match):
                continue

            if idx == 0:
                history.append((0, event.timestamp, event))
            else:
                # Only advance if a distinct prior event satisfied the previous step within the window
                has_prev = any(
                    e[0] == idx - 1 and e[1] <= event.timestamp and e[2].id != event.id
                    for e in history
                )
                if has_prev:
                    history.append((idx, event.timestamp, event))

            if idx == num_steps - 1 and any(
                e[0] == idx - 1 and e[2].id != event.id for e in history
            ):
                chain_events: list[NormalizedEvent] = []
                for step_i in range(num_steps):
                    step_hits = [e[2] for e in history if e[0] == step_i]
                    chain_events.extend(step_hits[-5:])
                # Deduplicate preserving chronological order
                unique: dict[str, NormalizedEvent] = {}
                for ev in sorted(chain_events, key=lambda x: x.timestamp):
                    unique[ev.id] = ev
                step_names = " -> ".join(s.name for s in rule.steps)
                history.clear()
                return DetectionMatch(
                    rule=rule,
                    events=list(unique.values()),
                    reason=f"Multi-stage sequence detected within {rule.window_seconds}s: {step_names}",
                    correlated=True,
                )
        return None

    def _eval_anomaly(self, rule: DetectionRule, event: NormalizedEvent) -> DetectionMatch | None:
        if rule.source_types and event.source_type.lower() not in rule.source_types:
            return None

        metric = (rule.anomaly_metric or "").lower()
        cooldown = timedelta(seconds=max(60, rule.window_seconds))

        if metric == "event_rate" and event.src_ip:
            ip = event.src_ip
            bucket = int(event.timestamp.timestamp() // 60)
            counts = self._ip_minute_counts[ip]
            counts[bucket] = counts.get(bucket, 0) + 1
            # Prune old buckets (> 2h)
            stale = [b for b in counts if b < bucket - 120]
            for b in stale:
                del counts[b]

            prior = [cnt for b, cnt in counts.items() if b != bucket]
            current = counts[bucket]
            if len(prior) >= rule.min_baseline:
                avg = sum(prior) / len(prior)
                if avg > 0 and current >= max(rule.threshold, avg * rule.anomaly_multiplier):
                    akey = (rule.id, ip)
                    last_fire = self._last_anomaly_fire.get(akey)
                    if not last_fire or (event.timestamp - last_fire) >= cooldown:
                        self._last_anomaly_fire[akey] = event.timestamp
                        return DetectionMatch(
                            rule=rule,
                            events=[event],
                            reason=f"Anomalous event spike from {ip}: {current}/min vs baseline {avg:.1f}/min",
                            correlated=True,
                        )

        elif metric == "off_hours_login" and event.action == "ssh_login" and event.outcome == "success" and event.user:
            hour = event.timestamp.hour
            seen_hours = self._user_login_hours[event.user.lower()]
            is_unusual = (hour < 6 or hour >= 22) and len(seen_hours) >= rule.min_baseline and hour not in seen_hours
            seen_hours.add(hour)
            if is_unusual:
                akey = (rule.id, event.user.lower())
                last_fire = self._last_anomaly_fire.get(akey)
                if not last_fire or (event.timestamp - last_fire) >= cooldown:
                    self._last_anomaly_fire[akey] = event.timestamp
                    return DetectionMatch(
                        rule=rule,
                        events=[event],
                        reason=f"Off-hours login at {hour:02d}:00 UTC for user '{event.user}' (outside historical baseline)",
                        correlated=True,
                    )

        return None
