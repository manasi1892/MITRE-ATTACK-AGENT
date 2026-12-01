"""Tests for evaluation metrics and labeled-manifest validation."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from attack_agent.config import Settings
from attack_agent.eval.run import (
    EvaluationError,
    calculate_metrics,
    evaluate_manifest,
    load_manifest,
    write_report,
)

ROOT = Path(__file__).resolve().parents[2]
ATTACK_PATH = ROOT / "data" / "attack" / "enterprise-attack.json"


def test_calculates_micro_and_per_technique_metrics() -> None:
    report = calculate_metrics(
        expected_sets=[{"T1001"}, {"T1001"}, {"T1059.001"}],
        predicted_sets=[{"T1001"}, {"T1059.001"}, {"T1059.001"}],
    )

    assert report.samples_evaluated == 3
    assert not report.meets_minimum_samples
    assert report.micro_precision == pytest.approx(2 / 3)
    assert report.micro_recall == pytest.approx(2 / 3)
    assert report.micro_f1 == pytest.approx(2 / 3)
    assert report.exact_match_accuracy == pytest.approx(2 / 3)
    t1001 = next(item for item in report.per_technique if item.technique_id == "T1001")
    assert (t1001.true_positive, t1001.false_positive, t1001.false_negative) == (
        1,
        0,
        1,
    )
    assert "| Technique | TP | FP | FN | TN | Precision | Recall | Accuracy |" in (
        report.to_markdown()
    )


def test_manifest_resolves_local_paths_and_validates_attack_ids(tmp_path: Path) -> None:
    sample = tmp_path / "sample.json"
    sample.write_text("{}", encoding="utf-8")
    manifest = tmp_path / "labels.jsonl"
    manifest.write_text(
        json.dumps({"file": "sample.json", "expected_techniques": ["T1059.001"]})
        + "\n",
        encoding="utf-8",
    )

    rows = load_manifest(manifest, {"T1059.001"})

    assert rows == [(sample.resolve(), {"T1059.001"})]


def test_manifest_rejects_unknown_attack_ids(tmp_path: Path) -> None:
    sample = tmp_path / "sample.json"
    sample.write_text("{}", encoding="utf-8")
    manifest = tmp_path / "labels.jsonl"
    manifest.write_text(
        json.dumps({"file": "sample.json", "expected_techniques": ["T9999"]}),
        encoding="utf-8",
    )

    with pytest.raises(EvaluationError, match="unknown ATT&CK IDs"):
        load_manifest(manifest, {"T1059.001"})


def test_manifest_rejects_missing_sample_files(tmp_path: Path) -> None:
    manifest = tmp_path / "labels.jsonl"
    manifest.write_text(
        json.dumps({"file": "missing.json", "expected_techniques": ["T1059.001"]}),
        encoding="utf-8",
    )

    with pytest.raises(EvaluationError, match="missing sample"):
        load_manifest(manifest, {"T1059.001"})


@pytest.mark.skipif(
    not ATTACK_PATH.is_file(),
    reason="provide local Enterprise ATT&CK STIX",
)
def test_evaluate_manifest_runs_injected_pipeline_and_writes_report(
    tmp_path: Path,
) -> None:
    sample = tmp_path / "sample.json"
    sample.write_text("{}", encoding="utf-8")
    manifest = tmp_path / "labels.jsonl"
    manifest.write_text(
        json.dumps({"file": "sample.json", "expected_techniques": ["T1059.001"]})
        + "\n",
        encoding="utf-8",
    )

    def fake_runner(path: Path, **kwargs: object) -> SimpleNamespace:
        assert path == sample.resolve()
        assert kwargs["deterministic_only"] is True
        mapping = SimpleNamespace(technique_id="T1059.001")
        finding = SimpleNamespace(mappings=[mapping])
        return SimpleNamespace(findings=[finding])

    report = evaluate_manifest(
        manifest,
        settings=Settings.from_env({"ATTACK_STIX_PATH": str(ATTACK_PATH)}),
        deterministic_only=True,
        analysis_runner=fake_runner,
    )
    output = tmp_path / "results.md"
    write_report(report, output)

    assert report.samples_evaluated == 1
    assert report.micro_precision == pytest.approx(1.0)
    assert "Labeled samples evaluated: 1" in output.read_text(encoding="utf-8")
