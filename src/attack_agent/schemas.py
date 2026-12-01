"""Pydantic contracts shared by the MVP pipeline stages."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class Event(BaseModel):
    """Normalized Sysmon event with original fields retained for traceability."""

    model_config = ConfigDict(frozen=True)

    event_uid: str
    record_id: str | None = None
    record_index: int = Field(ge=1)
    source_file: str
    timestamp: datetime
    host: str = Field(min_length=1)
    event_id: int = Field(gt=0)
    event_name: str | None = None
    process: str | None = None
    process_id: int | None = None
    process_guid: str | None = None
    parent_process: str | None = None
    parent_process_id: int | None = None
    parent_process_guid: str | None = None
    command_line: str | None = None
    user: str | None = None
    hashes: dict[str, str] = Field(default_factory=dict)
    source_ip: str | None = None
    source_port: int | None = None
    destination_ip: str | None = None
    destination_port: int | None = None
    protocol: str | None = None
    raw_data: dict[str, Any] = Field(default_factory=dict)


class RuleMatch(BaseModel):
    """A single deterministic rule match linked to its triggering event."""

    rule_id: str
    title: str
    severity: str
    description: str
    event_uid: str
    candidate_technique_ids: list[str]


class Finding(BaseModel):
    """A suspicious process cluster with its matches and source events."""

    finding_id: str
    cluster_id: str
    host: str
    severity: str
    matches: list[RuleMatch]
    evidence: list[Event]
    candidate_technique_ids: list[str]


class TokenUsage(BaseModel):
    """Aggregate LLM token usage for one analysis run."""

    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)


class TechniqueCandidate(BaseModel):
    """ATT&CK metadata supplied to the reasoning model."""

    technique_id: str
    name: str
    tactics: list[str]
    description: str
    url: str | None = None
    retrieval_relevance: float | None = None
    retrieval_source: Literal["vector_search", "detection_rule"]


class TechniqueMapping(BaseModel):
    """Model-selected mapping enriched and checked against local evidence."""

    technique_id: str
    name: str
    tactics: list[str]
    url: str | None = None
    confidence: Literal["low", "medium", "high"]
    rationale: str
    evidence_event_uids: list[str]
    verification_status: Literal[
        "rule_candidate_event_cited",
        "weak_support_downgraded",
        "heuristic_candidate_unreviewed",
    ]
    verification_warnings: list[str] = Field(default_factory=list)


class FindingAnalysis(BaseModel):
    """Structured AI or deterministic-only result for one finding."""

    finding: Finding
    assessment: Literal[
        "mapped",
        "insufficient_evidence",
        "deterministic_candidates_only",
    ]
    summary: str
    mappings: list[TechniqueMapping]
    next_steps: list[str]
    retrieved_candidates: list[TechniqueCandidate] = Field(default_factory=list)
    token_usage: TokenUsage = Field(default_factory=TokenUsage)


class AnalysisReport(BaseModel):
    """Complete structured output for one input log file."""

    input_file: str
    input_format: Literal["json", "jsonl", "evtx"]
    generated_at: datetime
    events_analyzed: int = Field(ge=0)
    analysis_mode: Literal["groq_rag", "deterministic_only"]
    findings: list[FindingAnalysis]
    token_usage: TokenUsage = Field(default_factory=TokenUsage)
