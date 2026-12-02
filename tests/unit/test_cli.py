"""Tests for the public command-line interface."""

import json
from pathlib import Path

import pytest

import attack_agent.cli as cli_module
from attack_agent.cli import build_parser, main

ROOT = Path(__file__).resolve().parents[2]
SAMPLE_PATH = ROOT / "data" / "sample" / "sysmon_sample.json"
ATTACK_PATH = ROOT / "data" / "attack" / "enterprise-attack.json"


def test_usage_log_cli_option_defaults_to_environment_configuration() -> None:
    parser = build_parser()

    analyze_args = parser.parse_args(["analyze", "input.json"])
    evaluate_args = parser.parse_args(["evaluate", "--manifest", "labels.jsonl"])
    comparison_args = parser.parse_args(
        ["evaluate", "--manifest", "labels.jsonl", "--compare-modes"]
    )

    assert analyze_args.usage_log is None
    assert evaluate_args.usage_log is None
    assert evaluate_args.compare_modes is False
    assert comparison_args.compare_modes is True
    assert analyze_args.format == "json"


def test_evaluate_cli_analysis_modes_are_mutually_exclusive() -> None:
    parser = build_parser()

    with pytest.raises(SystemExit):
        parser.parse_args(
            [
                "evaluate",
                "--manifest",
                "labels.jsonl",
                "--deterministic-only",
                "--compare-modes",
            ]
        )


def test_evaluate_cli_forwards_compare_modes_without_running_groq(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    captured: dict[str, object] = {}

    def fake_evaluate_manifest(*_args: object, **kwargs: object) -> object:
        captured.update(kwargs)
        return type(
            "FakeComparisonReport",
            (),
            {"samples_evaluated": 1, "meets_minimum_samples": False},
        )()

    monkeypatch.setattr(cli_module, "evaluate_manifest", fake_evaluate_manifest)
    monkeypatch.setattr(cli_module, "write_report", lambda *_args: None)
    output_path = tmp_path / "comparison.md"

    exit_code = main(
        [
            "evaluate",
            "--manifest",
            "labels.jsonl",
            "--compare-modes",
            "--output",
            str(output_path),
        ]
    )

    assert exit_code == 0
    assert captured["compare_modes"] is True
    assert captured["deterministic_only"] is False
    assert "Evaluated 1 labeled samples" in capsys.readouterr().out


@pytest.mark.skipif(
    not SAMPLE_PATH.is_file() or not ATTACK_PATH.is_file(),
    reason="provide local Sysmon JSON and Enterprise ATT&CK STIX",
)
def test_analyze_cli_writes_json_to_stdout(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("ATTACK_STIX_PATH", str(ATTACK_PATH))
    monkeypatch.setenv("CHROMA_PATH", str(ROOT / "data" / "chroma"))

    exit_code = main(
        [
            "analyze",
            str(SAMPLE_PATH),
            "--deterministic-only",
            "--output",
            "-",
        ]
    )

    report = json.loads(capsys.readouterr().out)
    assert exit_code == 0
    assert report["analysis_mode"] == "deterministic_only"
    assert report["events_analyzed"] == 17
    assert len(report["findings"]) == 3


@pytest.mark.skipif(
    not SAMPLE_PATH.is_file() or not ATTACK_PATH.is_file(),
    reason="provide local Sysmon JSON and Enterprise ATT&CK STIX",
)
def test_analyze_cli_writes_human_readable_text_to_stdout(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("ATTACK_STIX_PATH", str(ATTACK_PATH))

    exit_code = main(
        [
            "analyze",
            str(SAMPLE_PATH),
            "--deterministic-only",
            "--format",
            "text",
            "--output",
            "-",
        ]
    )

    output = capsys.readouterr().out
    assert exit_code == 0
    assert "Sysmon ATT&CK Analysis" in output
    assert "Finding 1: HIGH" in output
    assert "T1059.001 PowerShell" in output
    assert "sysmon_sample.json:1007" in output
    assert "Command line:" in output
    assert "heuristic candidate unreviewed" in output
