"""Tests for evaluation metrics and labeled-manifest validation."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from attack_agent.config import Settings
from attack_agent.eval.run import (
    EvaluationComparisonReport,
    EvaluationError,
    calculate_metrics,
    evaluate_manifest,
    load_manifest,
    load_scenarios,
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


def test_manifest_accepts_explicitly_empty_labels_for_benign_scenario(
    tmp_path: Path,
) -> None:
    sample = tmp_path / "benign.json"
    sample.write_text("[]", encoding="utf-8")
    manifest = tmp_path / "labels.jsonl"
    manifest.write_text(
        json.dumps(
            {
                "scenario_id": "benign-browser",
                "file": "benign.json",
                "expected_detection_rule_ids": [],
                "expected_techniques": [],
            }
        ),
        encoding="utf-8",
    )

    scenarios = load_scenarios(
        manifest,
        {"T1059.001"},
        {"sysmon-powershell-encoded-command"},
    )

    assert len(scenarios) == 1
    assert scenarios[0].scenario_id == "benign-browser"
    assert scenarios[0].expected_detection_rule_ids == set()
    assert scenarios[0].expected_techniques == set()


def test_manifest_rejects_missing_technique_labels(tmp_path: Path) -> None:
    sample = tmp_path / "sample.json"
    sample.write_text("[]", encoding="utf-8")
    manifest = tmp_path / "labels.jsonl"
    manifest.write_text(json.dumps({"file": "sample.json"}), encoding="utf-8")

    with pytest.raises(EvaluationError, match="expected_techniques"):
        load_scenarios(
            manifest,
            {"T1059.001"},
            {"sysmon-powershell-encoded-command"},
        )


def test_manifest_rejects_unknown_detection_rule_ids(tmp_path: Path) -> None:
    sample = tmp_path / "sample.json"
    sample.write_text("[]", encoding="utf-8")
    manifest = tmp_path / "labels.jsonl"
    manifest.write_text(
        json.dumps(
            {
                "file": "sample.json",
                "expected_techniques": [],
                "expected_detection_rule_ids": ["unknown-rule"],
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(EvaluationError, match="unknown detection rule IDs"):
        load_scenarios(manifest, {"T1059.001"}, {"known-rule"})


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
        finding_analysis = SimpleNamespace(
            finding=SimpleNamespace(matches=[]),
            mappings=finding.mappings,
        )
        return SimpleNamespace(findings=[finding_analysis])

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
    assert report.detection_metrics is None
    assert "Labeled samples evaluated: 1" in output.read_text(encoding="utf-8")


@pytest.mark.skipif(
    not ATTACK_PATH.is_file(),
    reason="provide local Enterprise ATT&CK STIX",
)
def test_evaluator_reports_separate_detection_and_mapping_metrics(
    tmp_path: Path,
) -> None:
    scenarios = [
        {
            "scenario_id": "powershell-positive",
            "file": "powershell.json",
            "expected_detection_rule_ids": ["sysmon-powershell-encoded-command"],
            "expected_techniques": ["T1059.001"],
        },
        {
            "scenario_id": "benign-browser",
            "file": "benign.json",
            "expected_detection_rule_ids": [],
            "expected_techniques": [],
        },
        {
            "scenario_id": "run-key-positive",
            "file": "run-key.json",
            "expected_detection_rule_ids": ["sysmon-registry-run-key"],
            "expected_techniques": ["T1547.001"],
        },
        {
            "scenario_id": "benign-clean",
            "file": "benign-clean.json",
            "expected_detection_rule_ids": [],
            "expected_techniques": [],
        },
    ]
    for scenario in scenarios:
        (tmp_path / scenario["file"]).write_text("[]", encoding="utf-8")
    manifest = tmp_path / "labels.jsonl"
    manifest.write_text(
        "\n".join(json.dumps(scenario) for scenario in scenarios) + "\n",
        encoding="utf-8",
    )

    def fake_runner(path: Path, **_kwargs: object) -> SimpleNamespace:
        predictions = {
            "powershell.json": (
                ["sysmon-powershell-encoded-command"],
                ["T1059.001"],
            ),
            "benign.json": (["sysmon-registry-run-key"], ["T1547.001"]),
            "run-key.json": ([], []),
            "benign-clean.json": ([], []),
        }
        rule_ids, technique_ids = predictions[path.name]
        matches = [SimpleNamespace(rule_id=rule_id) for rule_id in rule_ids]
        mappings = [
            SimpleNamespace(technique_id=technique_id) for technique_id in technique_ids
        ]
        return SimpleNamespace(
            findings=[
                SimpleNamespace(
                    finding=SimpleNamespace(matches=matches),
                    mappings=mappings,
                )
            ]
        )

    report = evaluate_manifest(
        manifest,
        settings=Settings.from_env({"ATTACK_STIX_PATH": str(ATTACK_PATH)}),
        deterministic_only=True,
        analysis_runner=fake_runner,
    )

    assert report.detection_metrics is not None
    assert report.detection_metrics.true_positive == 1
    assert report.detection_metrics.false_positive == 1
    assert report.detection_metrics.false_negative == 1
    assert report.detection_metrics.precision == pytest.approx(0.5)
    assert report.detection_metrics.recall == pytest.approx(0.5)
    assert report.detection_metrics.f1 == pytest.approx(0.5)
    assert report.detection_metrics.exact_match_accuracy == pytest.approx(0.5)
    assert report.mapping_metrics.true_positive == 1
    assert report.mapping_metrics.false_positive == 1
    assert report.mapping_metrics.false_negative == 1
    assert report.mapping_metrics.exact_match_accuracy == pytest.approx(0.5)

    benign_result = report.scenario_results[1]
    assert benign_result.expected_techniques == []
    assert benign_result.expected_detection_rule_ids == []
    assert benign_result.detection_false_positives == ["sysmon-registry-run-key"]
    assert benign_result.mapping_false_positives == ["T1547.001"]
    assert report.scenario_results[2].detection_false_negatives == [
        "sysmon-registry-run-key"
    ]
    clean_benign_result = report.scenario_results[3]
    assert clean_benign_result.expected_techniques == []
    assert clean_benign_result.predicted_techniques == []
    assert clean_benign_result.mapping_false_positives == []
    assert clean_benign_result.mapping_false_negatives == []
    markdown = report.to_markdown()
    assert "## Detection rule performance" in markdown
    assert "## ATT&CK mapping performance" in markdown
    assert "benign-browser" in markdown
    assert "not a claim of real-world performance" in markdown


@pytest.mark.skipif(
    not ATTACK_PATH.is_file(),
    reason="provide local Enterprise ATT&CK STIX",
)
def test_evaluator_compares_both_modes_with_injected_runner_only(
    tmp_path: Path,
) -> None:
    sample = tmp_path / "scenario.json"
    sample.write_text("[]", encoding="utf-8")
    manifest = tmp_path / "labels.jsonl"
    manifest.write_text(
        json.dumps(
            {
                "scenario_id": "scenario-1",
                "file": "scenario.json",
                "expected_detection_rule_ids": [],
                "expected_techniques": ["T1059.001"],
            }
        ),
        encoding="utf-8",
    )
    calls: list[bool] = []

    def fake_runner(_path: Path, **kwargs: object) -> SimpleNamespace:
        deterministic_only = bool(kwargs["deterministic_only"])
        calls.append(deterministic_only)
        mappings = (
            [] if deterministic_only else [SimpleNamespace(technique_id="T1059.001")]
        )
        return SimpleNamespace(
            findings=[
                SimpleNamespace(
                    finding=SimpleNamespace(matches=[]),
                    mappings=mappings,
                )
            ]
        )

    report = evaluate_manifest(
        manifest,
        settings=Settings.from_env({"ATTACK_STIX_PATH": str(ATTACK_PATH)}),
        compare_modes=True,
        analysis_runner=fake_runner,
    )
    output = tmp_path / "comparison.md"
    write_report(report, output)

    assert isinstance(report, EvaluationComparisonReport)
    assert calls == [True, False]
    assert [item.analysis_mode for item in report.reports] == [
        "deterministic_only",
        "groq_rag",
    ]
    assert report.reports[0].mapping_metrics.false_negative == 1
    assert report.reports[1].mapping_metrics.true_positive == 1
    content = output.read_text(encoding="utf-8")
    assert "Deterministic-only" in content
    assert "Groq-assisted" in content


def test_compare_modes_cannot_be_combined_with_deterministic_only(
    tmp_path: Path,
) -> None:
    with pytest.raises(EvaluationError, match="cannot be combined"):
        evaluate_manifest(
            tmp_path / "unused.jsonl",
            settings=Settings.from_env(),
            deterministic_only=True,
            compare_modes=True,
        )
