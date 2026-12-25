"""YAML / Sigma-inspired custom detection rule engine."""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

import yaml

from engine.models import DetectionRule, NormalizedEvent, Severity

logger = logging.getLogger(__name__)


def _match_condition(value: Any, operator: str, expected: Any) -> bool:
    if value is None:
        return operator == "exists" and expected is False

    if operator == "equals":
        return str(value).lower() == str(expected).lower()
    if operator == "contains":
        hay = str(value).lower()
        if isinstance(expected, list):
            return any(str(item).lower() in hay for item in expected)
        return str(expected).lower() in hay
    if operator == "startswith":
        hay = str(value).lower()
        if isinstance(expected, list):
            return any(hay.startswith(str(item).lower()) for item in expected)
        return hay.startswith(str(expected).lower())
    if operator == "endswith":
        hay = str(value).lower()
        if isinstance(expected, list):
            return any(hay.endswith(str(item).lower()) for item in expected)
        return hay.endswith(str(expected).lower())
    if operator == "regex":
        patterns = expected if isinstance(expected, list) else [expected]
        return any(re.search(str(pat), str(value), re.IGNORECASE) for pat in patterns)
    if operator == "in":
        items = expected if isinstance(expected, list) else [expected]
        return any(str(value).lower() == str(item).lower() for item in items)
    if operator == "gte":
        try:
            return float(value) >= float(expected)
        except (TypeError, ValueError):
            return False
    if operator == "gt":
        try:
            return float(value) > float(expected)
        except (TypeError, ValueError):
            return False
    if operator == "lte":
        try:
            return float(value) <= float(expected)
        except (TypeError, ValueError):
            return False
    if operator == "contains_all":
        hay = str(value).lower()
        items = expected if isinstance(expected, list) else [expected]
        return all(str(item).lower() in hay for item in items)
    if operator == "exists":
        return bool(value is not None) == bool(expected)
    return False


def event_matches_spec(event: NormalizedEvent, spec: dict[str, Any]) -> bool:
    """Evaluate a Sigma-like field__operator condition dictionary against an event."""
    if not spec:
        return True
    flat = event.flat_dict()
    for raw_key, expected in spec.items():
        if "__" in raw_key:
            field_name, operator = raw_key.rsplit("__", 1)
        else:
            field_name, operator = raw_key, "equals"

        value = flat.get(field_name)
        if value is None and field_name in event.metadata:
            value = event.metadata[field_name]

        # Support matching list fields such as tags
        if isinstance(value, list) and operator in {"equals", "contains", "in"}:
            if operator == "contains":
                targets = expected if isinstance(expected, list) else [expected]
                if not any(any(str(t).lower() in str(v).lower() for v in value) for t in targets):
                    return False
                continue
            if not any(_match_condition(v, operator, expected) for v in value):
                return False
            continue

        if not _match_condition(value, operator, expected):
            return False
    return True


class RuleEngine:
    """Loads, validates, saves, toggles, and evaluates YAML detection rules."""

    def __init__(self, rules_dir: Path) -> None:
        self.rules_dir = rules_dir
        self.rules_dir.mkdir(parents=True, exist_ok=True)
        self.rules: dict[str, DetectionRule] = {}
        self.reload()

    def reload(self) -> int:
        loaded: dict[str, DetectionRule] = {}
        for path in sorted(self.rules_dir.glob("*.y*ml")):
            try:
                data = yaml.safe_load(path.read_text(encoding="utf-8"))
                if not isinstance(data, dict) or "id" not in data:
                    continue
                data["file_path"] = str(path)
                rule = DetectionRule.model_validate(data)
                loaded[rule.id] = rule
            except Exception as exc:
                logger.warning("Failed to load rule %s: %s", path.name, exc)
        self.rules = loaded
        return len(self.rules)

    def list_rules(self) -> list[DetectionRule]:
        return list(self.rules.values())

    def get_rule(self, rule_id: str) -> DetectionRule | None:
        return self.rules.get(rule_id)

    def save_rule(self, rule_data: dict[str, Any]) -> DetectionRule:
        rule = DetectionRule.model_validate(rule_data)
        safe_id = re.sub(r"[^a-zA-Z0-9_-]+", "_", rule.id).lower()
        target = self.rules_dir / f"{safe_id}.yml"
        dump = rule.model_dump(mode="json", exclude={"file_path"})
        target.write_text(yaml.safe_dump(dump, sort_keys=False), encoding="utf-8")
        rule.file_path = str(target)
        self.rules[rule.id] = rule
        return rule

    def set_enabled(self, rule_id: str, enabled: bool) -> DetectionRule | None:
        rule = self.rules.get(rule_id)
        if not rule:
            return None
        rule.enabled = enabled
        if rule.file_path:
            path = Path(rule.file_path)
            dump = rule.model_dump(mode="json", exclude={"file_path"})
            path.write_text(yaml.safe_dump(dump, sort_keys=False), encoding="utf-8")
        return rule

    def delete_rule(self, rule_id: str) -> bool:
        rule = self.rules.pop(rule_id, None)
        if not rule:
            return False
        if rule.file_path:
            Path(rule.file_path).unlink(missing_ok=True)
        return True

    def match_single_rules(self, event: NormalizedEvent) -> list[DetectionRule]:
        matches: list[DetectionRule] = []
        for rule in self.rules.values():
            if not rule.enabled or rule.rule_type != "single":
                continue
            if rule.source_types and event.source_type not in rule.source_types:
                continue
            if event_matches_spec(event, rule.match):
                matches.append(rule)
        return matches

    def get_correlation_rules(self) -> list[DetectionRule]:
        return [r for r in self.rules.values() if r.enabled and r.rule_type in {"threshold", "distinct_threshold", "sequence"}]


def rule_severity_default() -> Severity:
    return Severity.MEDIUM
