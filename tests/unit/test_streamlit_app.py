"""Tests for the optional Streamlit upload workflow."""

from datetime import UTC, datetime
from importlib import import_module
from pathlib import Path

import pytest

from attack_agent.pipeline import PipelineError
from attack_agent.schemas import (
    AnalysisReport,
    Event,
    Finding,
    FindingAnalysis,
    RuleMatch,
    TechniqueMapping,
)


def _load_streamlit_app():
    pytest.importorskip("streamlit")
    return import_module("streamlit_app")


def test_upload_restores_original_filename_and_removes_temporary_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    streamlit_app = _load_streamlit_app()
    temporary_paths: list[Path] = []
    content = b"sample EVTX content"

    def fake_analyze_path(input_path: Path, **_kwargs: object) -> AnalysisReport:
        temporary_paths.append(input_path)
        assert input_path.read_bytes() == content
        uid = f"{input_path.name}:42"
        event = Event(
            event_uid=uid,
            record_id="42",
            record_index=1,
            source_file=input_path.name,
            timestamp=datetime(2026, 1, 1, tzinfo=UTC),
            host="test-host",
            event_id=10,
        )
        finding = Finding(
            finding_id="finding-1",
            cluster_id="cluster-1",
            host="test-host",
            severity="high",
            matches=[
                RuleMatch(
                    rule_id="test-rule",
                    title="Test rule",
                    severity="high",
                    description="Test description",
                    event_uid=uid,
                    candidate_technique_ids=["T1003.001"],
                )
            ],
            evidence=[event],
            candidate_technique_ids=["T1003.001"],
        )
        mapping = TechniqueMapping(
            technique_id="T1003.001",
            name="LSASS Memory",
            tactics=["credential-access"],
            url="https://attack.mitre.org/techniques/T1003/001/",
            confidence="low",
            rationale="Test rationale",
            evidence_event_uids=[uid],
            verification_status="heuristic_candidate_unreviewed",
        )
        return AnalysisReport(
            input_file=input_path.name,
            input_format="evtx",
            generated_at=datetime(2026, 1, 1, tzinfo=UTC),
            events_analyzed=1,
            analysis_mode="deterministic_only",
            findings=[
                FindingAnalysis(
                    finding=finding,
                    assessment="deterministic_candidates_only",
                    summary="Test summary",
                    mappings=[mapping],
                    next_steps=[],
                )
            ],
        )

    monkeypatch.setattr(streamlit_app, "analyze_path", fake_analyze_path)

    report = streamlit_app._analyze_upload(
        "analyst-log.EVTX",
        content,
        deterministic_only=True,
    )

    assert report.input_file == "analyst-log.EVTX"
    assert temporary_paths and not temporary_paths[0].exists()
    analysis = report.findings[0]
    expected_uid = "analyst-log.EVTX:42"
    assert analysis.finding.evidence[0].event_uid == expected_uid
    assert analysis.finding.evidence[0].source_file == "analyst-log.EVTX"
    assert analysis.finding.matches[0].event_uid == expected_uid
    assert analysis.mappings[0].evidence_event_uids == [expected_uid]


def test_upload_rejects_files_over_configured_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    streamlit_app = _load_streamlit_app()
    monkeypatch.setattr(streamlit_app, "MAX_UPLOAD_BYTES", 1)

    with pytest.raises(PipelineError, match="maximum upload size is 50 MB"):
        streamlit_app._analyze_upload(
            "large.json",
            b"too large",
            deterministic_only=True,
        )
