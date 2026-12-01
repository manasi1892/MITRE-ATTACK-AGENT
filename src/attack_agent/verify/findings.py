"""Deterministic verification of LLM-generated ATT&CK mappings and citations."""

from attack_agent.schemas import (
    Finding,
    TechniqueCandidate,
    TechniqueMapping,
)


class VerificationError(ValueError):
    """Raised when a model result contains invalid IDs or fabricated citations."""


def verify_mappings(
    finding: Finding,
    candidates: list[TechniqueCandidate],
    mappings: list[dict[str, object]],
    technique_index: dict[str, dict[str, object]],
) -> list[TechniqueMapping]:
    """Validate IDs/citations and downgrade mappings lacking rule-linked support."""
    candidate_ids = {candidate.technique_id for candidate in candidates}
    event_by_uid = {event.event_uid: event for event in finding.evidence}
    matches_by_technique: dict[str, set[str]] = {}
    for match in finding.matches:
        for technique_id in match.candidate_technique_ids:
            matches_by_technique.setdefault(technique_id, set()).add(match.event_uid)

    verified = []
    for raw_mapping in mappings:
        technique_id = str(raw_mapping["technique_id"])
        if technique_id not in technique_index:
            raise VerificationError(
                f"model returned ATT&CK ID {technique_id} absent from the local catalog"
            )
        if technique_id not in candidate_ids:
            raise VerificationError(
                f"model selected ATT&CK ID {technique_id} outside retrieved candidates"
            )

        cited_event_uids = raw_mapping["evidence_event_uids"]
        if not isinstance(cited_event_uids, list) or not cited_event_uids:
            raise VerificationError(f"mapping {technique_id} must cite input events")
        unknown_event_uids = set(cited_event_uids) - event_by_uid.keys()
        if unknown_event_uids:
            raise VerificationError(
                f"mapping {technique_id} cites unknown event IDs: "
                f"{', '.join(sorted(unknown_event_uids))}"
            )

        rule_event_uids = matches_by_technique.get(technique_id, set())
        has_rule_linked_citation = bool(rule_event_uids & set(cited_event_uids))
        verification_warnings = []
        confidence = str(raw_mapping["confidence"])
        if has_rule_linked_citation:
            verification_status = "rule_candidate_event_cited"
        else:
            verification_status = "weak_support_downgraded"
            confidence = "low"
            verification_warnings.append(
                "No cited event both triggered a rule and carried this rule's "
                "ATT&CK candidate; analyst review is required."
            )

        technique = technique_index[technique_id]
        verified.append(
            TechniqueMapping(
                technique_id=technique_id,
                name=str(technique["name"]),
                tactics=list(technique.get("tactics", [])),
                url=technique.get("url"),
                confidence=confidence,
                rationale=str(raw_mapping["rationale"]),
                evidence_event_uids=cited_event_uids,
                verification_status=verification_status,
                verification_warnings=verification_warnings,
            )
        )
    return verified
