"""Tests for deterministic Sysmon heuristic rules."""

from pathlib import Path

import pytest

from attack_agent.detect import analyze_events, load_detection_rules
from attack_agent.ingest import load_sysmon_json
from attack_agent.knowledge.attack import extract_techniques

ROOT = Path(__file__).resolve().parents[2]
SAMPLE_PATH = ROOT / "data" / "sample" / "sysmon_sample.json"
ATTACK_PATH = ROOT / "data" / "attack" / "enterprise-attack.json"
requires_inputs = pytest.mark.skipif(
    not SAMPLE_PATH.is_file() or not ATTACK_PATH.is_file(),
    reason="provide local Sysmon JSON and Enterprise ATT&CK STIX files",
)


def test_rule_set_has_unique_ids_and_valid_attack_mappings() -> None:
    rules = load_detection_rules()
    attack_ids = {
        technique.technique_id for technique in extract_techniques(ATTACK_PATH)
    }

    assert 10 <= len(rules) <= 15
    assert len({rule.rule_id for rule in rules}) == len(rules)
    assert all(
        technique_id in attack_ids
        for rule in rules
        for technique_id in rule.technique_ids
    )


@requires_inputs
def test_sample_produces_expected_deterministic_matches() -> None:
    events = load_sysmon_json(SAMPLE_PATH)

    findings = analyze_events(events)

    matches = {
        (match.rule_id, match.event_uid)
        for finding in findings
        for match in finding.matches
    }
    assert {
        ("sysmon-powershell-encoded-command", "sysmon_sample.json:1007"),
        ("sysmon-office-spawns-interpreter", "sysmon_sample.json:1007"),
        ("sysmon-schtasks-create", "sysmon_sample.json:1011"),
        ("sysmon-registry-run-key", "sysmon_sample.json:1010"),
        ("sysmon-lsass-process-access", "sysmon_sample.json:1015"),
    } <= matches
    assert (
        "sysmon-powershell-download-cradle",
        "sysmon_sample.json:1007",
    ) not in matches


@requires_inputs
def test_findings_include_correlated_events_and_cited_match_event_ids() -> None:
    events = load_sysmon_json(SAMPLE_PATH)
    findings = analyze_events(events)

    powershell = next(
        finding
        for finding in findings
        if any(
            match.rule_id == "sysmon-powershell-encoded-command"
            for match in finding.matches
        )
    )

    assert {event.record_id for event in powershell.evidence} >= {
        "1007",
        "1008",
        "1009",
        "1010",
    }
    assert {match.event_uid for match in powershell.matches} == {
        "sysmon_sample.json:1007",
        "sysmon_sample.json:1010",
    }
    assert "T1059.001" in powershell.candidate_technique_ids
    assert powershell.severity == "high"


@requires_inputs
def test_known_benign_sample_events_do_not_match_rules() -> None:
    events = load_sysmon_json(SAMPLE_PATH)
    benign_events = [
        event
        for event in events
        if event.record_id in {"1001", "1002", "1004", "1005", "1017"}
    ]

    assert analyze_events(benign_events) == []


def test_empty_event_list_produces_no_findings() -> None:
    assert analyze_events([]) == []
