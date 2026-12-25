"""Stateful sliding-window and multi-stage sequence correlation engine."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import timedelta

from engine.models import DetectionRule, NormalizedEvent
from engine.rules import event_matches_spec


@dataclass
class CorrelationMatch:
    rule: DetectionRule
    events: list[NormalizedEvent]
    group_key: str
    summary: str


class CorrelationEngine:
    """Correlates related security events over sliding windows to detect attacks & reduce noise."""

    def __init__(self) -> None:
        # (rule_id, group_key) -> deque[NormalizedEvent]
        self._threshold_buckets: dict[tuple[str, str], deque[NormalizedEvent]] = defaultdict(deque)
        # (rule_id, group_key) -> list of stage matches (stage_idx, event)
        self._sequence_buckets: dict[tuple[str, str], deque[tuple[int, NormalizedEvent]]] = defaultdict(deque)

    def _make_group_key(self, event: NormalizedEvent, fields: list[str]) -> str:
        flat = event.flat_dict()
        parts: list[str] = []
        for f in fields:
            val = flat.get(f)
            if val is None or val == "":
                return ""
            parts.append(str(val))
        return "|".join(parts)

    def process(self, event: NormalizedEvent, rules: list[DetectionRule]) -> list[CorrelationMatch]:
        matches: list[CorrelationMatch] = []
        for rule in rules:
            if not rule.enabled:
                continue
            if rule.source_types and event.source_type not in rule.source_types:
                continue

            if rule.rule_type == "threshold":
                if m := self._eval_threshold(event, rule):
                    matches.append(m)
            elif rule.rule_type == "distinct_threshold":
                if m := self._eval_distinct_threshold(event, rule):
                    matches.append(m)
            elif rule.rule_type == "sequence":
                if m := self._eval_sequence(event, rule):
                    matches.append(m)
        return matches

    def _eval_threshold(self, event: NormalizedEvent, rule: DetectionRule) -> CorrelationMatch | None:
        if not event_matches_spec(event, rule.match):
            return None
        group_key = self._make_group_key(event, rule.group_by)
        if not group_key:
            return None

        bucket_id = (rule.id, group_key)
        bucket = self._threshold_buckets[bucket_id]
        bucket.append(event)
        cutoff = event.timestamp - timedelta(seconds=rule.window_seconds)
        while bucket and bucket[0].timestamp < cutoff:
            bucket.popleft()

        if len(bucket) >= rule.threshold:
            matched_events = list(bucket)
            bucket.clear()
            return CorrelationMatch(
                rule=rule,
                events=matched_events,
                group_key=group_key,
                summary=f"{len(matched_events)} matching events for {group_key} within {rule.window_seconds}s",
            )
        return None

    def _eval_distinct_threshold(self, event: NormalizedEvent, rule: DetectionRule) -> CorrelationMatch | None:
        if not rule.distinct_field or not event_matches_spec(event, rule.match):
            return None
        group_key = self._make_group_key(event, rule.group_by)
        if not group_key:
            return None

        bucket_id = (rule.id, group_key)
        bucket = self._threshold_buckets[bucket_id]
        bucket.append(event)
        cutoff = event.timestamp - timedelta(seconds=rule.window_seconds)
        while bucket and bucket[0].timestamp < cutoff:
            bucket.popleft()

        distinct_vals = {
            str(e.flat_dict().get(rule.distinct_field))
            for e in bucket
            if e.flat_dict().get(rule.distinct_field) is not None
        }
        if len(distinct_vals) >= rule.threshold:
            matched_events = list(bucket)
            bucket.clear()
            return CorrelationMatch(
                rule=rule,
                events=matched_events,
                group_key=group_key,
                summary=f"{len(distinct_vals)} distinct {rule.distinct_field} values from {group_key} within {rule.window_seconds}s",
            )
        return None

    def _eval_sequence(self, event: NormalizedEvent, rule: DetectionRule) -> CorrelationMatch | None:
        if not rule.stages:
            return None
        group_key = self._make_group_key(event, rule.group_by)
        if not group_key:
            return None

        bucket_id = (rule.id, group_key)
        bucket = self._sequence_buckets[bucket_id]
        cutoff = event.timestamp - timedelta(seconds=rule.window_seconds)
        while bucket and bucket[0][1].timestamp < cutoff:
            bucket.popleft()

        recorded = False
        for idx, stage in enumerate(rule.stages):
            stage_match = stage.get("match", {})
            if event_matches_spec(event, stage_match):
                bucket.append((idx, event))
                recorded = True
                break

        if not recorded:
            return None

        # Verify each stage met its minimum count in order
        last_stage_idx = len(rule.stages) - 1
        stage_counts: dict[int, int] = defaultdict(int)
        for s_idx, _ in bucket:
            stage_counts[s_idx] += 1

        all_satisfied = all(
            stage_counts[idx] >= int(stage.get("min_count", 1))
            for idx, stage in enumerate(rule.stages)
        )
        # Ensure the final stage occurred on or after the first stage
        if all_satisfied and bucket[-1][0] == last_stage_idx:
            matched_events = [evt for _, evt in bucket]
            bucket.clear()
            return CorrelationMatch(
                rule=rule,
                events=matched_events,
                group_key=group_key,
                summary=f"Multi-stage sequence ({len(rule.stages)} stages, {len(matched_events)} events) correlated for {group_key}",
            )
        return None

    def reset(self) -> None:
        self._threshold_buckets.clear()
        self._sequence_buckets.clear()
