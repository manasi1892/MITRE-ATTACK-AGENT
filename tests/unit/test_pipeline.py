"""Tests for end-to-end report generation without an LLM request."""

import json
from pathlib import Path

import pytest

from attack_agent.config import Settings
from attack_agent.pipeline import PipelineError, analyze_path

ROOT = Path(__file__).resolve().parents[2]
SAMPLE_PATH = ROOT / "data" / "sample" / "sysmon_sample.json"
ATTACK_PATH = ROOT / "data" / "attack" / "enterprise-attack.json"
requires_inputs = pytest.mark.skipif(
    not SAMPLE_PATH.is_file() or not ATTACK_PATH.is_file(),
    reason="provide local Sysmon JSON and Enterprise ATT&CK STIX",
)


@requires_inputs
def test_deterministic_cli_pipeline_outputs_structured_cited_findings() -> None:
    report = analyze_path(
        SAMPLE_PATH,
        settings=Settings.from_env(
            {
                "ATTACK_STIX_PATH": str(ATTACK_PATH),
                "CHROMA_PATH": str(ROOT / "data" / "chroma"),
            }
        ),
        deterministic_only=True,
    )

    assert report.events_analyzed == 17
    assert report.input_format == "json"
    assert report.analysis_mode == "deterministic_only"
    assert len(report.findings) == 3
    assert report.token_usage.input_tokens == 0
    encoded = report.model_dump_json()
    assert '"evidence_event_uids"' in encoded
    assert '"T1059.001"' in encoded


@requires_inputs
def test_normal_mode_requires_groq_key_when_findings_exist() -> None:
    settings = Settings.from_env(
        {
            "GROQ_API_KEY": "",
            "ATTACK_STIX_PATH": str(ATTACK_PATH),
        }
    )

    with pytest.raises(PipelineError, match="GROQ_API_KEY is required"):
        analyze_path(SAMPLE_PATH, settings=settings)


@requires_inputs
def test_empty_detection_result_does_not_require_api_key(tmp_path: Path) -> None:
    settings = Settings.from_env(
        {
            "GROQ_API_KEY": "",
            "ATTACK_STIX_PATH": str(ATTACK_PATH),
        }
    )
    records = json.loads(SAMPLE_PATH.read_text(encoding="utf-8-sig"))
    benign_records = [
        record
        for record in records
        if str(record.get("RecordId")) in {"1001", "1002", "1004", "1005", "1017"}
    ]
    benign_path = tmp_path / "benign-subset.json"
    benign_path.write_text(json.dumps(benign_records), encoding="utf-8")
    report = analyze_path(
        benign_path,
        settings=settings,
    )

    assert not report.findings
    assert report.analysis_mode == "groq_rag"
