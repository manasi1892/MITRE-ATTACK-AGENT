"""Data-driven deterministic Sysmon heuristics and process-cluster findings."""

import ntpath
import re
import tomllib
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from attack_agent.schemas import Event, Finding, RuleMatch

_RULES_PATH = Path(__file__).with_name("rules.toml")
_SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


class DetectionError(ValueError):
    """Raised when detector rules cannot be loaded or evaluated."""


class DetectionRule(BaseModel):
    """Supported, declarative matching fields for one Sysmon rule."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    severity: str
    description: str = Field(min_length=1)
    event_ids: list[int] = Field(min_length=1)
    technique_ids: list[str] = Field(min_length=1)
    process_names: list[str] = Field(default_factory=list)
    parent_process_names: list[str] = Field(default_factory=list)
    command_line_any: list[str] = Field(default_factory=list)
    command_line_all: list[str] = Field(default_factory=list)
    command_line_regex: list[str] = Field(default_factory=list)
    raw_fields_contain: dict[str, list[str]] = Field(default_factory=dict)

    def model_post_init(self, _context: Any, /) -> None:
        if self.severity not in _SEVERITY_ORDER:
            raise ValueError(f"unsupported severity {self.severity!r}")
        if not any(
            (
                self.process_names,
                self.parent_process_names,
                self.command_line_any,
                self.command_line_all,
                self.command_line_regex,
                self.raw_fields_contain,
            )
        ):
            raise ValueError(f"rule {self.rule_id} has no match conditions")
        for pattern in self.command_line_regex:
            try:
                re.compile(pattern)
            except re.error as error:
                raise ValueError(
                    f"rule {self.rule_id} has invalid command-line regex: {error}"
                ) from error


def load_detection_rules(path: Path | None = None) -> list[DetectionRule]:
    """Load and validate the TOML rule set."""
    rules_path = _RULES_PATH if path is None else Path(path)
    try:
        with rules_path.open("rb") as rules_file:
            data = tomllib.load(rules_file)
    except OSError as error:
        raise DetectionError(
            f"cannot read detection rules {rules_path}: {error}"
        ) from error
    except tomllib.TOMLDecodeError as error:
        raise DetectionError(f"invalid detection rule TOML: {error}") from error

    raw_rules = data.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        raise DetectionError("detection rule file must define at least one [[rules]]")
    try:
        rules = [DetectionRule.model_validate(item) for item in raw_rules]
    except (ValidationError, TypeError, ValueError) as error:
        raise DetectionError(f"invalid detection rule definition: {error}") from error

    rule_ids = [rule.rule_id for rule in rules]
    if len(rule_ids) != len(set(rule_ids)):
        raise DetectionError("detection rule IDs must be unique")
    return rules


def analyze_events(
    events: list[Event],
    rules: list[DetectionRule] | None = None,
) -> list[Finding]:
    """Apply local heuristics and group matched process events with their context."""
    if not events:
        return []
    active_rules = load_detection_rules() if rules is None else rules
    clusters: dict[str, list[Event]] = {}
    for event in events:
        clusters.setdefault(_cluster_id(event), []).append(event)

    grouped_matches: dict[str, list[RuleMatch]] = {}
    for event in events:
        for rule in active_rules:
            if _matches(rule, event):
                cluster_id = _cluster_id(event)
                grouped_matches.setdefault(cluster_id, []).append(
                    RuleMatch(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        description=rule.description,
                        event_uid=event.event_uid,
                        candidate_technique_ids=rule.technique_ids,
                    )
                )

    findings = []
    for cluster_id, matches in grouped_matches.items():
        evidence = clusters[cluster_id]
        technique_ids = sorted(
            {
                technique_id
                for match in matches
                for technique_id in match.candidate_technique_ids
            }
        )
        highest_severity = max(
            (match.severity for match in matches),
            key=lambda severity: _SEVERITY_ORDER[severity],
        )
        findings.append(
            Finding(
                finding_id=f"finding:{cluster_id}",
                cluster_id=cluster_id,
                host=evidence[0].host,
                severity=highest_severity,
                matches=sorted(
                    matches, key=lambda match: (match.event_uid, match.rule_id)
                ),
                evidence=sorted(evidence, key=lambda event: event.record_index),
                candidate_technique_ids=technique_ids,
            )
        )
    return sorted(findings, key=lambda finding: finding.finding_id)


def _cluster_id(event: Event) -> str:
    process_identity = event.process_guid or event.event_uid
    return f"{event.host.casefold()}:{process_identity.casefold()}"


def _matches(rule: DetectionRule, event: Event) -> bool:
    if event.event_id not in rule.event_ids:
        return False
    if rule.process_names and _basename(event.process) not in _casefold_set(
        rule.process_names
    ):
        return False
    if rule.parent_process_names and _basename(
        event.parent_process
    ) not in _casefold_set(rule.parent_process_names):
        return False
    command_line = (event.command_line or "").casefold()
    if rule.command_line_any and not any(
        pattern.casefold() in command_line for pattern in rule.command_line_any
    ):
        return False
    if rule.command_line_all and not all(
        pattern.casefold() in command_line for pattern in rule.command_line_all
    ):
        return False
    if rule.command_line_regex and not any(
        re.search(pattern, event.command_line or "") is not None
        for pattern in rule.command_line_regex
    ):
        return False
    for field_name, patterns in rule.raw_fields_contain.items():
        value = _raw_field(event.raw_data, field_name)
        if value is None or not any(
            pattern.casefold() in value.casefold() for pattern in patterns
        ):
            return False
    return True


def _basename(path: str | None) -> str:
    if not path:
        return ""
    return ntpath.basename(path.replace("/", "\\")).casefold()


def _casefold_set(values: list[str]) -> set[str]:
    return {value.casefold() for value in values}


def _raw_field(values: dict[str, Any], field_name: str) -> str | None:
    target = field_name.casefold()
    for key, value in values.items():
        if str(key).casefold() == target and value is not None:
            return str(value)
    return None
