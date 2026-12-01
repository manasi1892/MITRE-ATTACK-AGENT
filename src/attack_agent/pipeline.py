"""End-to-end deterministic ingestion, detection, retrieval, and analysis."""

import uuid
from datetime import UTC, datetime
from pathlib import Path

from groq import Groq

from attack_agent.agent import AgentError, analyze_finding
from attack_agent.config import Settings
from attack_agent.detect import analyze_events
from attack_agent.ingest import load_sysmon_evtx, load_sysmon_json
from attack_agent.knowledge.attack import (
    AttackDataError,
    AttackTechnique,
    extract_techniques,
)
from attack_agent.knowledge.retrieval import AttackKnowledgeBase, KnowledgeBaseError
from attack_agent.schemas import (
    AnalysisReport,
    Event,
    Finding,
    FindingAnalysis,
    TechniqueMapping,
    TokenUsage,
)
from attack_agent.usage import UsageLogger


class PipelineError(RuntimeError):
    """Raised when the analysis pipeline cannot complete the requested run."""


def analyze_path(
    input_path: Path,
    *,
    settings: Settings,
    deterministic_only: bool = False,
    client: Groq | None = None,
    usage_log_path: Path | None = None,
) -> AnalysisReport:
    """Analyze one Sysmon JSON, JSONL, or EVTX file and return a structured report."""
    input_path = Path(input_path)
    events, input_format = _load_events(input_path)
    findings = analyze_events(events)
    try:
        techniques = extract_techniques(settings.attack_stix_path)
    except AttackDataError as error:
        raise PipelineError(str(error)) from error
    technique_index = {technique.technique_id: technique for technique in techniques}

    if deterministic_only:
        analyses = [
            _deterministic_analysis(finding, technique_index) for finding in findings
        ]
        analysis_mode = "deterministic_only"
    else:
        if findings and not settings.groq_api_key and client is None:
            raise PipelineError(
                "GROQ_API_KEY is required for LLM analysis; use "
                "--deterministic-only to run without an API request"
            )
        if findings:
            try:
                knowledge_base = AttackKnowledgeBase(
                    settings.attack_stix_path,
                    settings.chroma_path,
                )
            except KnowledgeBaseError as error:
                raise PipelineError(str(error)) from error
            active_client = client or Groq(api_key=settings.groq_api_key)
            run_id = str(uuid.uuid4())
            usage_logger = UsageLogger(usage_log_path or settings.usage_log_path)
            analyses = []
            for finding in findings:

                def record_usage(
                    usage: TokenUsage,
                    attempt: int,
                    *,
                    finding_id: str = finding.finding_id,
                ) -> None:
                    usage_logger.record(
                        run_id=run_id,
                        finding_id=finding_id,
                        attempt=attempt,
                        model=settings.groq_model,
                        usage=usage,
                    )

                try:
                    analyses.append(
                        analyze_finding(
                            finding,
                            knowledge_base,
                            techniques,
                            client=active_client,
                            model=settings.groq_model,
                            usage_recorder=record_usage,
                        )
                    )
                except AgentError as error:
                    raise PipelineError(
                        f"analysis failed for {finding.finding_id}: {error}"
                    ) from error
        else:
            analyses = []
        analysis_mode = "groq_rag"

    total_usage = TokenUsage(
        input_tokens=sum(item.token_usage.input_tokens for item in analyses),
        output_tokens=sum(item.token_usage.output_tokens for item in analyses),
    )
    return AnalysisReport(
        input_file=str(input_path),
        input_format=input_format,
        generated_at=datetime.now(UTC),
        events_analyzed=len(events),
        analysis_mode=analysis_mode,
        findings=analyses,
        token_usage=total_usage,
    )


def _load_events(path: Path) -> tuple[list[Event], str]:
    suffix = path.suffix.casefold()
    if suffix == ".evtx":
        return load_sysmon_evtx(path), "evtx"
    if suffix not in {".json", ".jsonl", ".ndjson"}:
        raise PipelineError(
            f"unsupported input extension {suffix!r}; expected .json, .jsonl, .ndjson, or .evtx"
        )
    return load_sysmon_json(path), "jsonl" if suffix in {
        ".jsonl",
        ".ndjson",
    } else "json"


def _deterministic_analysis(
    finding: Finding,
    technique_index: dict[str, AttackTechnique],
) -> FindingAnalysis:
    mappings = []
    for technique_id in finding.candidate_technique_ids:
        technique = technique_index.get(technique_id)
        if technique is None:
            raise PipelineError(
                f"detection rule referenced missing ATT&CK ID {technique_id}"
            )
        supporting_matches = [
            match
            for match in finding.matches
            if technique_id in match.candidate_technique_ids
        ]
        evidence_event_uids = list(
            dict.fromkeys(match.event_uid for match in supporting_matches)
        )
        mappings.append(
            TechniqueMapping(
                technique_id=technique_id,
                name=technique.name,
                tactics=technique.tactics,
                url=technique.url,
                confidence="low",
                rationale="Unverified deterministic rule candidate from: {}".format(
                    "; ".join(match.title for match in supporting_matches)
                ),
                evidence_event_uids=evidence_event_uids,
                verification_status="heuristic_candidate_unreviewed",
                verification_warnings=[
                    "No LLM review was requested; this is a rule candidate, not a confirmed mapping."
                ],
            )
        )
    return FindingAnalysis(
        finding=finding,
        assessment="deterministic_candidates_only",
        summary=(
            "Deterministic rules identified suspicious behavior. ATT&CK mappings "
            "remain unverified candidates."
        ),
        mappings=mappings,
        next_steps=[],
    )
