"""Evaluation of predicted ATT&CK mappings against a local labeled manifest."""

from collections.abc import Callable
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from attack_agent.agent import AgentError
from attack_agent.config import Settings
from attack_agent.detect import DetectionError
from attack_agent.ingest import IngestError
from attack_agent.knowledge.attack import AttackDataError, extract_techniques
from attack_agent.knowledge.retrieval import KnowledgeBaseError
from attack_agent.pipeline import PipelineError, analyze_path
from attack_agent.usage import UsageLogError


class EvaluationError(ValueError):
    """Raised when a labeled manifest or an evaluation run is invalid."""


class LabeledSample(BaseModel):
    """One local log file and its analyst-provided expected ATT&CK technique IDs."""

    model_config = ConfigDict(extra="forbid")

    file: str = Field(min_length=1)
    expected_techniques: set[str] = Field(min_length=1)


class TechniqueMetrics(BaseModel):
    technique_id: str
    true_positive: int
    false_positive: int
    false_negative: int
    true_negative: int
    precision: float
    recall: float
    accuracy: float


class EvaluationReport(BaseModel):
    samples_evaluated: int
    meets_minimum_samples: bool
    techniques_evaluated: int
    micro_precision: float
    micro_recall: float
    micro_f1: float
    exact_match_accuracy: float
    per_technique: list[TechniqueMetrics]

    def to_markdown(self) -> str:
        """Render the measured metrics as a concise Markdown report."""
        lines = [
            "# ATT&CK Evaluation Results",
            "",
            f"- Labeled samples evaluated: {self.samples_evaluated}",
            f"- Minimum 10-sample target met: {'yes' if self.meets_minimum_samples else 'no'}",
            f"- Techniques evaluated: {self.techniques_evaluated}",
            f"- Micro precision: {self.micro_precision:.3f}",
            f"- Micro recall: {self.micro_recall:.3f}",
            f"- Micro F1: {self.micro_f1:.3f}",
            f"- Exact-match accuracy: {self.exact_match_accuracy:.3f}",
            "",
            "| Technique | TP | FP | FN | TN | Precision | Recall | Accuracy |",
            "|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
        lines.extend(
            "| {technique_id} | {true_positive} | {false_positive} | "
            "{false_negative} | {true_negative} | {precision:.3f} | "
            "{recall:.3f} | {accuracy:.3f} |".format(**metrics.model_dump())
            for metrics in self.per_technique
        )
        return "\n".join(lines) + "\n"


AnalysisRunner = Callable[..., Any]


def load_manifest(
    path: Path, valid_technique_ids: set[str]
) -> list[tuple[Path, set[str]]]:
    """Load JSON Lines labels and resolve paths relative to the manifest."""
    manifest_path = Path(path)
    try:
        lines = manifest_path.read_text(encoding="utf-8-sig").splitlines()
    except OSError as error:
        raise EvaluationError(
            f"cannot read evaluation manifest {manifest_path}: {error}"
        ) from error

    samples = []
    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            sample = LabeledSample.model_validate_json(line)
        except ValidationError as error:
            raise EvaluationError(
                f"invalid evaluation manifest line {line_number}: {error}"
            ) from error
        unknown_ids = sample.expected_techniques - valid_technique_ids
        if unknown_ids:
            raise EvaluationError(
                f"manifest line {line_number} has unknown ATT&CK IDs: "
                f"{', '.join(sorted(unknown_ids))}"
            )
        sample_path = Path(sample.file)
        if not sample_path.is_absolute():
            sample_path = manifest_path.parent / sample_path
        sample_path = sample_path.resolve()
        if not sample_path.is_file():
            raise EvaluationError(
                f"manifest line {line_number} references missing sample {sample_path}"
            )
        samples.append((sample_path, sample.expected_techniques))
    if not samples:
        raise EvaluationError(f"evaluation manifest {manifest_path} is empty")
    return samples


def calculate_metrics(
    expected_sets: list[set[str]],
    predicted_sets: list[set[str]],
) -> EvaluationReport:
    """Calculate multilabel micro and per-technique binary metrics."""
    if len(expected_sets) != len(predicted_sets) or not expected_sets:
        raise ValueError(
            "expected and predicted labels must have equal non-zero length"
        )
    technique_ids = sorted(set.union(*expected_sets, *predicted_sets))
    per_technique = []
    total_tp = total_fp = total_fn = 0
    exact_matches = 0

    for expected, predicted in zip(expected_sets, predicted_sets):
        if expected == predicted:
            exact_matches += 1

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
    return EvaluationReport(
        samples_evaluated=len(expected_sets),
        meets_minimum_samples=len(expected_sets) >= 10,
        techniques_evaluated=len(technique_ids),
        micro_precision=precision,
        micro_recall=recall,
        micro_f1=f1,
        exact_match_accuracy=_ratio(exact_matches, len(expected_sets)),
        per_technique=per_technique,
    )


def evaluate_manifest(
    manifest_path: Path,
    *,
    settings: Settings,
    deterministic_only: bool = False,
    analysis_runner: AnalysisRunner = analyze_path,
) -> EvaluationReport:
    """Run the configured analysis pipeline for all manifest samples."""
    try:
        techniques = extract_techniques(settings.attack_stix_path)
    except AttackDataError as error:
        raise EvaluationError(str(error)) from error
    technique_index = {technique.technique_id for technique in techniques}
    samples = load_manifest(manifest_path, technique_index)
    expected_sets = []
    predicted_sets = []

    for sample_path, expected in samples:
        try:
            analysis = analysis_runner(
                sample_path,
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
                f"analysis failed for labeled sample {sample_path}: {error}"
            ) from error
        predictions = {
            mapping.technique_id
            for finding in analysis.findings
            for mapping in finding.mappings
        }
        expected_sets.append(expected)
        predicted_sets.append(predictions)
    return calculate_metrics(expected_sets, predicted_sets)


def write_report(report: EvaluationReport, output_path: Path) -> None:
    """Persist an evaluation table to Markdown."""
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
