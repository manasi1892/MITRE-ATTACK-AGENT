"""Tests for deterministic Sysmon JSON ingestion."""

import json
from pathlib import Path

import pytest

from attack_agent.ingest import (
    IngestError,
    load_sysmon_evtx,
    load_sysmon_json,
    parse_sysmon_json,
)

ROOT = Path(__file__).resolve().parents[2]
SAMPLE_PATH = ROOT / "data" / "sample" / "sysmon_sample.json"
requires_sample = pytest.mark.skipif(
    not SAMPLE_PATH.is_file(),
    reason="provide the git-ignored Sysmon sample at data/sample/sysmon_sample.json",
)


@requires_sample
def test_loads_supplied_sysmon_export_and_normalizes_all_event_types() -> None:
    events = load_sysmon_json(SAMPLE_PATH)

    assert len(events) == 17
    assert {event.event_id for event in events} == {1, 3, 10, 11, 13}
    assert events[0].event_uid == "sysmon_sample.json:1001"
    assert events[0].record_index == 1
    assert events[0].source_file == "sysmon_sample.json"
    assert events[0].host == "WS-042.corp.example.local"
    assert events[0].process == r"C:\Windows\explorer.exe"
    assert events[0].timestamp.isoformat() == "2026-11-30T13:55:02.114000+00:00"
    assert events[0].hashes["SHA256"] == (
        "B0B1BAFD51C236721E1422625D4CF74FB06179A92DFF37985CBCDD8F3E278E60"
    )


@requires_sample
def test_preserves_event_specific_sysmon_fields_for_other_pipeline_stages() -> None:
    events = load_sysmon_json(SAMPLE_PATH)
    process_access = next(event for event in events if event.event_id == 10)
    network = next(
        event
        for event in events
        if event.event_id == 3 and event.destination_ip == "203.0.113.50"
    )
    registry = next(event for event in events if event.event_id == 13)

    assert process_access.process == r"C:\Users\jdoe\AppData\Roaming\updater.exe"
    assert process_access.raw_data["TargetImage"] == r"C:\Windows\System32\lsass.exe"
    assert process_access.raw_data["GrantedAccess"] == "0x1010"
    assert network.source_ip == "10.20.30.42"
    assert network.source_port == 49044
    assert network.destination_port == 80
    assert network.protocol == "tcp"
    assert "CurrentVersion\\Run" in registry.raw_data["TargetObject"]


@requires_sample
def test_parses_json_lines_derived_from_supplied_export() -> None:
    records = json.loads(SAMPLE_PATH.read_text(encoding="utf-8-sig"))
    content = "\n".join(json.dumps(record) for record in records)

    events = parse_sysmon_json(content, source_file="sample.jsonl")

    assert len(events) == len(records)
    assert events[6].event_id == 1
    assert events[6].command_line == records[6]["CommandLine"]
    assert events[6].source_file == "sample.jsonl"


@requires_sample
def test_parses_records_wrapper_from_supplied_export() -> None:
    records = json.loads(SAMPLE_PATH.read_text(encoding="utf-8-sig"))
    content = json.dumps({"Records": records})

    events = parse_sysmon_json(content, source_file="wrapped.json")

    assert len(events) == len(records)
    assert events[-1].record_id == "1017"


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("", "is empty"),
        ("{invalid json}", "invalid JSON"),
        ('{"Records": {}}', "must contain an array"),
        ('[{"EventID": 1}]', "missing its timestamp"),
        ("[null]", "must be a JSON object"),
    ],
)
def test_rejects_malformed_or_incomplete_input(content: str, message: str) -> None:
    with pytest.raises(IngestError, match=message):
        parse_sysmon_json(content, source_file="invalid.json")


def test_reports_missing_evtx_file() -> None:
    with pytest.raises(IngestError, match="cannot read Sysmon EVTX"):
        load_sysmon_evtx(ROOT / "data" / "sample" / "missing.evtx")
