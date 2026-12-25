"""Declarative YAML detection rule loader, validator, and matcher."""

from __future__ import annotations

import re
import threading
from pathlib import Path
from typing import Any

import yaml

from vigil.models import DetectionRule, NormalizedEvent, RuleType, SequenceStep, Severity
from vigil.storage import Storage


def _get_field_value(event: NormalizedEvent, field: str) -> Any:
    """Resolve dotted field lookups across NormalizedEvent and metadata."""
    if field == "has_intel_match":
        return bool(event.intel_matches)
    if field.startswith("metadata."):
        key = field.split(".", 1)[1]
        return event.metadata.get(key)
    return getattr(event, field, None)


def _match_condition(actual: Any, spec: Any) -> bool:
    """Evaluate a field condition against an event value.

    Supported condition forms:
    - literal (str/int/bool): case-insensitive equality for strings, exact for others
    - list: matches if actual equals any element
    - dict operators: equals, contains, contains_any, startswith, regex, in, gt, gte, lt, lte, exists
    """
    if isinstance(spec, dict):
        for op, expected in spec.items():
            if op == "exists":
                present = actual is not None and actual != "" and actual != []
                if bool(expected) != present:
                    return False
                continue

            if actual is None:
                return False

            if op == "equals":
                if isinstance(actual, str) and isinstance(expected, str):
                    if actual.lower() != expected.lower():
                        return False
                elif actual != expected:
                    return False
            elif op == "not_equals":
                if isinstance(actual, str) and isinstance(expected, str):
                    if actual.lower() == expected.lower():
                        return False
                elif actual == expected:
                    return False
            elif op == "contains":
                if str(expected).lower() not in str(actual).lower():
                    return False
            elif op == "contains_any":
                haystack = str(actual).lower()
                if not any(str(item).lower() in haystack for item in expected):
                    return False
            elif op == "contains_all":
                haystack = str(actual).lower()
                if not all(str(item).lower() in haystack for item in expected):
                    return False
            elif op == "startswith":
                if not str(actual).lower().startswith(str(expected).lower()):
                    return False
            elif op == "regex":
                if re.search(str(expected), str(actual), re.IGNORECASE) is None:
                    return False
            elif op == "in":
                low_expected = [str(v).lower() if isinstance(v, str) else v for v in expected]
                cmp_actual = actual.lower() if isinstance(actual, str) else actual
                if cmp_actual not in low_expected:
                    return False
            elif op == "not_in":
                low_expected = [str(v).lower() if isinstance(v, str) else v for v in expected]
                cmp_actual = actual.lower() if isinstance(actual, str) else actual
                if cmp_actual in low_expected:
                    return False
            elif op == "gt":
                if not float(actual) > float(expected):
                    return False
            elif op == "gte":
                if not float(actual) >= float(expected):
                    return False
            elif op == "lt":
                if not float(actual) < float(expected):
                    return False
            elif op == "lte":
                if not float(actual) <= float(expected):
                    return False
            else:
                raise ValueError(f"Unsupported rule operator: {op}")
        return True

    if isinstance(spec, list):
        if actual is None:
            return False
        cmp_actual = actual.lower() if isinstance(actual, str) else actual
        low_spec = [v.lower() if isinstance(v, str) else v for v in spec]
        return cmp_actual in low_spec

    if isinstance(spec, bool):
        return bool(actual) is spec

    if actual is None:
        return False

    if isinstance(spec, str) and isinstance(actual, str):
        return actual.lower() == spec.lower()
    return actual == spec


def event_matches_spec(event: NormalizedEvent, spec: dict[str, Any]) -> bool:
    """Return True if all field conditions in spec match the event."""
    if not spec:
        return False
    for field, condition in spec.items():
        if field == "any":
            # Logical OR block: list of sub-condition dicts
            if not any(event_matches_spec(event, sub) for sub in condition):
                return False
            continue
        actual = _get_field_value(event, field)
        if not _match_condition(actual, condition):
            return False
    return True


def parse_rule_yaml(raw_yaml: str, file_path: Path | None = None) -> DetectionRule:
    """Parse and validate a single YAML detection rule document."""
    data = yaml.safe_load(raw_yaml)
    if not isinstance(data, dict):
        raise ValueError("Rule YAML must define a mapping object.")

    required = ("id", "title", "description")
    for field in required:
        if not data.get(field):
            raise ValueError(f"Missing required rule field: '{field}'")

    rule_type = RuleType(str(data.get("rule_type", "single")).lower())
    steps = [SequenceStep(**step) for step in data.get("steps", [])]

    if rule_type == RuleType.SEQUENCE and len(steps) < 2:
        raise ValueError("Sequence rules require at least 2 steps.")
    if rule_type in (RuleType.SINGLE, RuleType.THRESHOLD) and not data.get("match"):
        raise ValueError(f"{rule_type.value} rules require a non-empty 'match' section.")

    # Pre-validate regex patterns so invalid rules fail loudly at load time
    def _validate_spec(spec: dict[str, Any]) -> None:
        for key, val in spec.items():
            if key == "any" and isinstance(val, list):
                for sub in val:
                    if isinstance(sub, dict):
                        _validate_spec(sub)
            elif isinstance(val, dict) and "regex" in val:
                re.compile(str(val["regex"]))

    _validate_spec(data.get("match", {}))
    _validate_spec(data.get("exclude", {}))
    for step in steps:
        _validate_spec(step.match)

    return DetectionRule(
        id=str(data["id"]).strip(),
        title=str(data["title"]).strip(),
        description=str(data["description"]).strip(),
        severity=Severity(str(data.get("severity", "medium")).lower()),
        category=str(data.get("category", "General")).strip(),
        rule_type=rule_type,
        enabled=bool(data.get("enabled", True)),
        mitre_attack=list(data.get("mitre_attack", [])),
        tags=list(data.get("tags", [])),
        source_types=[str(s).lower() for s in data.get("source_types", [])],
        match=dict(data.get("match", {})),
        exclude=dict(data.get("exclude", {})),
        threshold=int(data.get("threshold", 1)),
        window_seconds=int(data.get("window_seconds", 300)),
        group_by=list(data.get("group_by", ["src_ip"])),
        steps=steps,
        anomaly_metric=data.get("anomaly_metric"),
        anomaly_multiplier=float(data.get("anomaly_multiplier", 3.0)),
        min_baseline=int(data.get("min_baseline", 6)),
        false_positives=list(data.get("false_positives", [])),
        response_guidance=list(data.get("response_guidance", [])),
        file_path=str(file_path) if file_path else None,
        raw_yaml=raw_yaml,
    )


def event_matches_rule_filter(rule: DetectionRule, event: NormalizedEvent) -> bool:
    """Check source_types, match conditions, and exclude conditions for a rule."""
    if rule.source_types and event.source_type.lower() not in rule.source_types:
        return False
    if rule.exclude and event_matches_spec(event, rule.exclude):
        return False
    if not rule.match:
        return False
    return event_matches_spec(event, rule.match)


class RuleEngine:
    """Loads, validates, persists enable states, and hot-reloads YAML rules."""

    def __init__(self, rules_dir: Path, storage: Storage | None = None) -> None:
        self.rules_dir = Path(rules_dir)
        self.storage = storage
        self._lock = threading.RLock()
        self._rules: dict[str, DetectionRule] = {}
        self.load_errors: list[dict[str, str]] = []
        self.reload()

    def reload(self) -> tuple[int, list[dict[str, str]]]:
        rules: dict[str, DetectionRule] = {}
        errors: list[dict[str, str]] = []
        saved_states = self.storage.get_rule_states() if self.storage else {}

        if self.rules_dir.exists():
            for path in sorted(self.rules_dir.glob("*.y*ml")):
                try:
                    raw = path.read_text(encoding="utf-8")
                    rule = parse_rule_yaml(raw, file_path=path)
                    if rule.id in saved_states:
                        rule.enabled = saved_states[rule.id]
                    rules[rule.id] = rule
                except Exception as exc:  # pragma: no cover - surfaced in API/CLI validation
                    errors.append({"file": str(path.name), "error": str(exc)})

        with self._lock:
            self._rules = rules
            self.load_errors = errors
        return len(rules), errors

    def list_rules(self) -> list[DetectionRule]:
        with self._lock:
            return sorted(self._rules.values(), key=lambda r: (r.category, r.id))

    def get_rule(self, rule_id: str) -> DetectionRule | None:
        with self._lock:
            return self._rules.get(rule_id)

    def enabled_rules(self) -> list[DetectionRule]:
        with self._lock:
            return [r for r in self._rules.values() if r.enabled]

    def set_enabled(self, rule_id: str, enabled: bool) -> DetectionRule | None:
        with self._lock:
            rule = self._rules.get(rule_id)
            if not rule:
                return None
            rule.enabled = enabled
        if self.storage:
            self.storage.set_rule_enabled(rule_id, enabled)
        return rule

    def save_custom_rule(self, raw_yaml: str, filename: str | None = None) -> DetectionRule:
        rule = parse_rule_yaml(raw_yaml)
        self.rules_dir.mkdir(parents=True, exist_ok=True)
        safe_name = re.sub(r"[^a-zA-Z0-9_-]", "_", filename or rule.id).strip("_")
        if not safe_name:
            safe_name = re.sub(r"[^a-zA-Z0-9_-]", "_", rule.id)
        if not safe_name.endswith((".yml", ".yaml")):
            safe_name = f"{safe_name}.yml"
        target = self.rules_dir / safe_name
        target.write_text(raw_yaml, encoding="utf-8")
        rule.file_path = str(target)
        rule.raw_yaml = raw_yaml
        with self._lock:
            self._rules[rule.id] = rule
        if self.storage:
            self.storage.set_rule_enabled(rule.id, rule.enabled)
        return rule
