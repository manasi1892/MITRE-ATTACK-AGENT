"""Evaluation of detection rules and ATT&CK mappings against local scenarios."""

from collections.abc import Callable
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from attack_agent.agent import AgentError
from attack_agent.config import Settings
from attack_agent.detect import DetectionError, load_detection_rules
from attack_agent.ingest import IngestError
from attack_agent.knowledge.attack import AttackDataError, extract_techniques
from attack_agent.knowledge.retrieval import KnowledgeBaseError
from attack_agent.pipeline import PipelineError, analyze_path
from attack_agent.usage import UsageLogError


class EvaluationError(ValueError):
    """Raised when a labeled manifest or an evaluation run is invalid."""


class LabeledSample(BaseModel):
    """One log scenario and its analyst-provided labels."""

    model_config = ConfigDict(extra="forbid")

    scenario_id: str | None = Field(default=None, min_length=1)
    file: str = Field(min_length=1)
    expected_techniques: set[str]
    expected_detection_rule_ids: set[str] | None = None


class LabeledScenario(BaseModel):
    """A validated sample path and labels resolved from a manifest row."""

    scenario_id: str
    file: str
    path: Path
    expected_techniques: set[str]
    expected_detection_rule_ids: set[str] | None


class TechniqueMetrics(BaseModel):
    technique_id: str
    true_positive: int
    false_positive: int
    false_negative: int
    true_negative: int
    precision: float
    recall: float
    accuracy: float


class LabelMetrics(BaseModel):
    """Micro metrics and exact-match accuracy for one label set."""

    scenarios_evaluated: int
    true_positive: int
    false_positive: int
    false_negative: int
    precision: float
    recall: float
    f1: float
    exact_match_accuracy: float


class ScenarioResult(BaseModel):
    """Predictions and per-scenario errors for both evaluation tracks."""

    scenario_id: str
    file: str
    expected_detection_rule_ids: list[str] | None
    predicted_detection_rule_ids: list[str]
    detection_false_positives: list[str] | None
    detection_false_negatives: list[str] | None
    expected_techniques: list[str]
    predicted_techniques: list[str]
    mapping_false_positives: list[str]
    mapping_false_negatives: list[str]


class EvaluationReport(BaseModel):
    """Aggregate and per-scenario results for one analysis mode."""

    samples_evaluated: int
    meets_minimum_samples: bool
    techniques_evaluated: int
    micro_precision: float
    micro_recall: float
    micro_f1: float
    exact_match_accuracy: float
    per_technique: list[TechniqueMetrics]
    analysis_mode: str
    detection_metrics: LabelMetrics | None = None
    mapping_metrics: LabelMetrics
    scenario_results: list[ScenarioResult]

    def to_markdown(
        self, *, title: str = "# ATT&CK Benchmark Evaluation Results"
    ) -> str:
        """Render separated detection and mapping metrics with scenario detail."""
        lines = [
            title,
            "",
            f"- Analysis mode: {_mode_label(self.analysis_mode)}",
            f"- Labeled samples evaluated: {self.samples_evaluated}",
            (
                f"- Minimum 10-scenario target met: "
                f"{'yes' if self.meets_minimum_samples else 'no'}"
            ),
            (
                "- Metrics describe only this labeled dataset; they are not a claim "
                "of real-world performance."
            ),
            "",
            "## Detection rule performance",
            "",
        ]
        if self.detection_metrics is None:
            lines.append(
                "Not measured: no scenarios include `expected_detection_rule_ids`."
            )
        else:
            lines.extend(_format_label_metrics(self.detection_metrics))

        lines.extend(
            [
                "",
                "## ATT&CK mapping performance",
                "",
                *_format_label_metrics(self.mapping_metrics),
                "",
                f"- Techniques evaluated: {self.techniques_evaluated}",
                "",
                "| Technique | TP | FP | FN | TN | Precision | Recall | Accuracy |",
                "|---|---:|---:|---:|---:|---:|---:|---:|",
            ]
        )
        lines.extend(
            "| {technique_id} | {true_positive} | {false_positive} | "
            "{false_negative} | {true_negative} | {precision:.3f} | "
            "{recall:.3f} | {accuracy:.3f} |".format(**metrics.model_dump())
            for metrics in self.per_technique
        )
        lines.extend(
            [
                "",
                "## Per-scenario results",
                "",
                (
                    "| Scenario | Detection expected | Detection predicted | "
                    "Detection FP | Detection FN | Techniques expected | "
                    "Techniques predicted | Mapping FP | Mapping FN |"
                ),
                "|---|---|---|---|---|---|---|---|---|",
            ]
        )
        lines.extend(
            "| {scenario_id} (`{file}`) | {expected_detection_rule_ids} | "
            "{predicted_detection_rule_ids} | {detection_false_positives} | "
            "{detection_false_negatives} | {expected_techniques} | "
            "{predicted_techniques} | {mapping_false_positives} | "
            "{mapping_false_negatives} |".format(
                scenario_id=result.scenario_id,
                file=result.file,
                expected_detection_rule_ids=_format_label_list(
                    result.expected_detection_rule_ids
                ),
                predicted_detection_rule_ids=_format_label_list(
                    result.predicted_detection_rule_ids
                ),
                detection_false_positives=_format_label_list(
                    result.detection_false_positives
                ),
                detection_false_negatives=_format_label_list(
                    result.detection_false_negatives
                ),
                expected_techniques=_format_label_list(result.expected_techniques),
                predicted_techniques=_format_label_list(result.predicted_techniques),
                mapping_false_positives=_format_label_list(
                    result.mapping_false_positives
                ),
                mapping_false_negatives=_format_label_list(
                    result.mapping_false_negatives
                ),
            )
            for result in self.scenario_results
        )
        return "\n".join(lines) + "\n"


class EvaluationComparisonReport(BaseModel):
    """Results for deterministic-only and Groq-assisted pipeline runs."""

    reports: list[EvaluationReport] = Field(min_length=2, max_length=2)

    @property
    def samples_evaluated(self) -> int:
        return self.reports[0].samples_evaluated

    @property
    def meets_minimum_samples(self) -> bool:
        return all(report.meets_minimum_samples for report in self.reports)

    def to_markdown(self) -> str:
        """Render both modes as separate, directly comparable report sections."""
        lines = [
            "# ATT&CK Benchmark Mode Comparison",
            "",
            (
                "- Both modes use the same labeled scenarios and deterministic "
                "pre-filtering rules."
            ),
            (
                "- Deterministic detection metrics should be identical across modes; "
                "ATT&CK mapping results may differ."
            ),
            (
                "- Metrics describe only this labeled dataset; they are not a claim "
                "of real-world performance."
            ),
        ]
        for report in self.reports:
            lines.extend(
                [
                    "",
                    "---",
                    "",
                    *report.to_markdown(
                        title=f"## {_mode_label(report.analysis_mode)}"
                    ).splitlines()[1:],
                ]
            )
        return "\n".join(lines) + "\n"


AnalysisRunner = Callable[..., Any]
Report = EvaluationReport | EvaluationComparisonReport


def _read_scenarios(
    path: Path,
    valid_technique_ids: set[str],
    valid_rule_ids: set[str],
) -> list[LabeledScenario]:
    manifest_path = Path(path)
    try:
        lines = manifest_path.read_text(encoding="utf-8-sig").splitlines()
    except OSError as error:
        raise EvaluationError(
            f"cannot read evaluation manifest {manifest_path}: {error}"
        ) from error

    scenarios = []
    seen_scenario_ids: set[str] = set()
    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            sample = LabeledSample.model_validate_json(line)
        except ValidationError as error:
            raise EvaluationError(
                f"invalid evaluation manifest line {line_number}: {error}"
            ) from error

        unknown_techniques = sample.expected_techniques - valid_technique_ids
        if unknown_techniques:
            raise EvaluationError(
                f"manifest line {line_number} has unknown ATT&CK IDs: "
                f"{', '.join(sorted(unknown_techniques))}"
            )
        if sample.expected_detection_rule_ids is not None:
            unknown_rules = sample.expected_detection_rule_ids - valid_rule_ids
            if unknown_rules:
                raise EvaluationError(
                    f"manifest line {line_number} has unknown detection rule IDs: "
                    f"{', '.join(sorted(unknown_rules))}"
                )

        scenario_id = sample.scenario_id or sample.file
        if scenario_id in seen_scenario_ids:
            raise EvaluationError(
                f"manifest line {line_number} duplicates scenario ID {scenario_id!r}"
            )
        seen_scenario_ids.add(scenario_id)

        sample_path = Path(sample.file)
        if not sample_path.is_absolute():
            sample_path = manifest_path.parent / sample_path
        sample_path = sample_path.resolve()
        if not sample_path.is_file():
            raise EvaluationError(
                f"manifest line {line_number} references missing sample {sample_path}"
            )
        scenarios.append(
            LabeledScenario(
                scenario_id=scenario_id,
                file=sample.file,
                path=sample_path,
                expected_techniques=sample.expected_techniques,
                expected_detection_rule_ids=sample.expected_detection_rule_ids,
            )
        )

    if not scenarios:
        raise EvaluationError(f"evaluation manifest {manifest_path} is empty")
    return scenarios


def load_manifest(
    path: Path, valid_technique_ids: set[str]
) -> list[tuple[Path, set[str]]]:
    """Load legacy-compatible JSON Lines labels and resolve paths."""
    scenarios = load_scenarios(path, valid_technique_ids)
    return [(scenario.path, scenario.expected_techniques) for scenario in scenarios]


def load_scenarios(
    path: Path,
    valid_technique_ids: set[str],
    valid_rule_ids: set[str] | None = None,
) -> list[LabeledScenario]:
    """Load scenario labels, including rule labels and explicit empty sets."""
    if valid_rule_ids is None:
        try:
            valid_rule_ids = {rule.rule_id for rule in load_detection_rules()}
        except DetectionError as error:
            raise EvaluationError(str(error)) from error
    return _read_scenarios(path, valid_technique_ids, valid_rule_ids)


def calculate_metrics(
    expected_sets: list[set[str]],
    predicted_sets: list[set[str]],
) -> EvaluationReport:
    """Calculate legacy mapping metrics for caller compatibility."""
    if len(expected_sets) != len(predicted_sets) or not expected_sets:
        raise ValueError(
            "expected and predicted labels must have equal non-zero length"
        )
    technique_ids = sorted(set.union(*expected_sets, *predicted_sets))
    per_technique = []
    total_tp = total_fp = total_fn = 0

    for technique_id in technique_ids:
        tp = sum(
            technique_id in expected and technique_id in predicted
            for expected, predicted in zip(expected_sets, predicted_sets)
        )
        fp = sum(
            technique_id not in expected and technique_id in predicted
            for expected, predicted in zip(expected_sets, predicted_sets)
        )
        fn = sum(
            technique_id in expected and technique_id not in predicted
            for expected, predicted in zip(expected_sets, predicted_sets)
        )
        tn = len(expected_sets) - tp - fp - fn
        total_tp += tp
        total_fp += fp
        total_fn += fn
        per_technique.append(
            TechniqueMetrics(
                technique_id=technique_id,
                true_positive=tp,
                false_positive=fp,
                false_negative=fn,
                true_negative=tn,
                precision=_ratio(tp, tp + fp),
                recall=_ratio(tp, tp + fn),
                accuracy=_ratio(tp + tn, len(expected_sets)),
            )
        )

    precision = _ratio(total_tp, total_tp + total_fp)
    recall = _ratio(total_tp, total_tp + total_fn)
    f1 = _ratio(2 * precision * recall, precision + recall)
    mapping_metrics = _calculate_label_metrics(expected_sets, predicted_sets)
    return EvaluationReport(
        samples_evaluated=len(expected_sets),
        meets_minimum_samples=len(expected_sets) >= 10,
        techniques_evaluated=len(technique_ids),
        micro_precision=precision,
        micro_recall=recall,
        micro_f1=f1,
        exact_match_accuracy=mapping_metrics.exact_match_accuracy,
        per_technique=per_technique,
        analysis_mode="unspecified",
        mapping_metrics=mapping_metrics,
        scenario_results=[],
    )


def evaluate_manifest(
    manifest_path: Path,
    *,
    settings: Settings,
    deterministic_only: bool = False,
    compare_modes: bool = False,
    analysis_runner: AnalysisRunner = analyze_path,
) -> Report:
    """Evaluate every scenario in one mode or compare both pipeline modes."""
    if compare_modes and deterministic_only:
        raise EvaluationError(
            "compare_modes cannot be combined with deterministic_only"
        )
    try:
        techniques = extract_techniques(settings.attack_stix_path)
        rules = load_detection_rules()
    except (AttackDataError, DetectionError) as error:
        raise EvaluationError(str(error)) from error

    scenarios = _read_scenarios(
        manifest_path,
        {technique.technique_id for technique in techniques},
        {rule.rule_id for rule in rules},
    )
    modes = (
        [("deterministic_only", True), ("groq_rag", False)]
        if compare_modes
        else [
            (
                "deterministic_only" if deterministic_only else "groq_rag",
                deterministic_only,
            )
        ]
    )
    reports = [
        _evaluate_scenarios(
            scenarios,
            mode=mode,
            deterministic_only=mode_is_deterministic,
            settings=settings,
            analysis_runner=analysis_runner,
        )
        for mode, mode_is_deterministic in modes
    ]
    return EvaluationComparisonReport(reports=reports) if compare_modes else reports[0]


def _evaluate_scenarios(
    scenarios: list[LabeledScenario],
    *,
    mode: str,
    deterministic_only: bool,
    settings: Settings,
    analysis_runner: AnalysisRunner,
) -> EvaluationReport:
    mapping_expected: list[set[str]] = []
    mapping_predicted: list[set[str]] = []
    detection_expected: list[set[str]] = []
    detection_predicted: list[set[str]] = []
    scenario_results = []

    for scenario in scenarios:
        try:
            analysis = analysis_runner(
                scenario.path,
                settings=settings,
                deterministic_only=deterministic_only,
            )
        except (
            AgentError,
            AttackDataError,
            DetectionError,
            IngestError,
            KnowledgeBaseError,
            OSError,
            PipelineError,
            UsageLogError,
        ) as error:
            raise EvaluationError(
                f"analysis failed for labeled scenario {scenario.scenario_id}: {error}"
            ) from error

        predicted_rules = {
            match.rule_id
            for finding in analysis.findings
            for match in finding.finding.matches
        }
        predicted_techniques = {
            mapping.technique_id
            for finding in analysis.findings
            for mapping in finding.mappings
        }
        mapping_expected.append(scenario.expected_techniques)
        mapping_predicted.append(predicted_techniques)

        detection_fp = detection_fn = None
        if scenario.expected_detection_rule_ids is not None:
            detection_expected.append(scenario.expected_detection_rule_ids)
            detection_predicted.append(predicted_rules)
            detection_fp = sorted(
                predicted_rules - scenario.expected_detection_rule_ids
            )
            detection_fn = sorted(
                scenario.expected_detection_rule_ids - predicted_rules
            )
        scenario_results.append(
            ScenarioResult(
                scenario_id=scenario.scenario_id,
                file=scenario.file,
                expected_detection_rule_ids=(
                    sorted(scenario.expected_detection_rule_ids)
                    if scenario.expected_detection_rule_ids is not None
                    else None
                ),
                predicted_detection_rule_ids=sorted(predicted_rules),
                detection_false_positives=detection_fp,
                detection_false_negatives=detection_fn,
                expected_techniques=sorted(scenario.expected_techniques),
                predicted_techniques=sorted(predicted_techniques),
                mapping_false_positives=sorted(
                    predicted_techniques - scenario.expected_techniques
                ),
                mapping_false_negatives=sorted(
                    scenario.expected_techniques - predicted_techniques
                ),
            )
        )

    mapping_legacy = calculate_metrics(mapping_expected, mapping_predicted)
    detection_metrics = (
        _calculate_label_metrics(detection_expected, detection_predicted)
        if detection_expected
        else None
    )
    return EvaluationReport(
        samples_evaluated=len(scenarios),
        meets_minimum_samples=len(scenarios) >= 10,
        techniques_evaluated=mapping_legacy.techniques_evaluated,
        micro_precision=mapping_legacy.micro_precision,
        micro_recall=mapping_legacy.micro_recall,
        micro_f1=mapping_legacy.micro_f1,
        exact_match_accuracy=mapping_legacy.exact_match_accuracy,
        per_technique=mapping_legacy.per_technique,
        analysis_mode=mode,
        detection_metrics=detection_metrics,
        mapping_metrics=_calculate_label_metrics(mapping_expected, mapping_predicted),
        scenario_results=scenario_results,
    )


def _calculate_label_metrics(
    expected_sets: list[set[str]],
    predicted_sets: list[set[str]],
) -> LabelMetrics:
    if len(expected_sets) != len(predicted_sets) or not expected_sets:
        raise ValueError(
            "expected and predicted labels must have equal non-zero length"
        )
    true_positive = sum(
        len(expected & predicted)
        for expected, predicted in zip(expected_sets, predicted_sets)
    )
    false_positive = sum(
        len(predicted - expected)
        for expected, predicted in zip(expected_sets, predicted_sets)
    )
    false_negative = sum(
        len(expected - predicted)
        for expected, predicted in zip(expected_sets, predicted_sets)
    )
    precision = _ratio(true_positive, true_positive + false_positive)
    recall = _ratio(true_positive, true_positive + false_negative)
    return LabelMetrics(
        scenarios_evaluated=len(expected_sets),
        true_positive=true_positive,
        false_positive=false_positive,
        false_negative=false_negative,
        precision=precision,
        recall=recall,
        f1=_ratio(2 * precision * recall, precision + recall),
        exact_match_accuracy=_ratio(
            sum(
                expected == predicted
                for expected, predicted in zip(expected_sets, predicted_sets)
            ),
            len(expected_sets),
        ),
    )


def _format_label_metrics(metrics: LabelMetrics) -> list[str]:
    return [
        f"- Scenarios with labels evaluated: {metrics.scenarios_evaluated}",
        (
            f"- TP / FP / FN: {metrics.true_positive} / "
            f"{metrics.false_positive} / {metrics.false_negative}"
        ),
        f"- Precision: {metrics.precision:.3f}",
        f"- Recall: {metrics.recall:.3f}",
        f"- F1: {metrics.f1:.3f}",
        f"- Exact-match accuracy: {metrics.exact_match_accuracy:.3f}",
    ]


def _format_label_list(values: list[str] | None) -> str:
    if values is None:
        return "not labeled"
    return ", ".join(f"`{value}`" for value in values) if values else "none"


def _mode_label(mode: str) -> str:
    return {
        "deterministic_only": "Deterministic-only",
        "groq_rag": "Groq-assisted",
        "unspecified": "Unspecified",
    }.get(mode, mode.replace("_", " ").title())


def write_report(report: Report, output_path: Path) -> None:
    """Persist a single-mode or comparison report to Markdown."""
    path = Path(output_path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(report.to_markdown(), encoding="utf-8")
    except OSError as error:
        raise EvaluationError(
            f"cannot write evaluation report {path}: {error}"
        ) from error


def _ratio(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0
