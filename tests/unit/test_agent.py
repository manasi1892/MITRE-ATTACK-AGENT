"""Tests for structured retrieval-augmented technique analysis."""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest
from groq import NotFoundError

from attack_agent.agent import AgentError, analyze_finding
from attack_agent.agent.analyze import _redact_sensitive_text
from attack_agent.detect import analyze_events
from attack_agent.ingest import load_sysmon_json
from attack_agent.knowledge.attack import extract_techniques
from attack_agent.schemas import TokenUsage

ROOT = Path(__file__).resolve().parents[2]
SAMPLE_PATH = ROOT / "data" / "sample" / "sysmon_sample.json"
ATTACK_PATH = ROOT / "data" / "attack" / "enterprise-attack.json"
requires_inputs = pytest.mark.skipif(
    not SAMPLE_PATH.is_file() or not ATTACK_PATH.is_file(),
    reason="provide local Sysmon JSON and Enterprise ATT&CK STIX",
)


class FakeKnowledgeBase:
    def __init__(self, technique_ids: list[str]) -> None:
        self.technique_ids = technique_ids

    def search(self, query: str, k: int = 5) -> list[dict[str, object]]:
        return [
            {"technique_id": technique_id, "relevance": 0.75}
            for technique_id in self.technique_ids[:k]
        ]


def _response(
    content: dict[str, object], input_tokens: int = 11, output_tokens: int = 7
):
    return SimpleNamespace(
        choices=[
            SimpleNamespace(
                message=SimpleNamespace(content=json.dumps(content)),
            )
        ],
        usage=SimpleNamespace(
            prompt_tokens=input_tokens,
            completion_tokens=output_tokens,
        ),
    )


def _valid_payload(event_uid: str = "event-001") -> dict[str, object]:
    return {
        "assessment": "mapped",
        "summary": "The process creation event supports PowerShell execution.",
        "mappings": [
            {
                "technique_id": "T1059.001",
                "confidence": "medium",
                "rationale": "The process command line contains an encoded PowerShell switch.",
                "evidence_event_uids": [event_uid],
            }
        ],
        "next_steps": ["Review the process lineage and related endpoint telemetry."],
    }


@requires_inputs
def test_agent_returns_validated_mapping_and_aggregates_token_usage() -> None:
    finding = next(
        finding
        for finding in analyze_events(load_sysmon_json(SAMPLE_PATH))
        if any(
            match.rule_id == "sysmon-powershell-encoded-command"
            for match in finding.matches
        )
    )
    techniques = extract_techniques(ATTACK_PATH)
    client = Mock()
    client.chat.completions.create.return_value = _response(_valid_payload())
    recorded: list[tuple[TokenUsage, int]] = []

    result = analyze_finding(
        finding,
        FakeKnowledgeBase(["T1059"]),
        techniques,
        client=client,
        model="test-model",
        usage_recorder=lambda usage, attempt: recorded.append((usage, attempt)),
    )

    assert result.assessment == "mapped"
    assert result.mappings[0].technique_id == "T1059.001"
    assert result.mappings[0].tactics == ["Execution"]
    assert result.mappings[0].verification_status == "rule_candidate_event_cited"
    assert result.mappings[0].confidence == "medium"
    assert result.token_usage == TokenUsage(input_tokens=11, output_tokens=7)
    assert recorded == [(TokenUsage(input_tokens=11, output_tokens=7), 1)]
    messages = client.chat.completions.create.call_args.kwargs["messages"]
    prompt = messages[1]["content"]
    assert "untrusted evidence" in messages[0]["content"]
    assert "TargetObject" in prompt
    assert "WS-042.corp.example.local" not in prompt
    assert "jdoe" not in prompt
    assert "203.0.113.50" not in prompt
    assert "sysmon_sample.json:1007" not in prompt
    assert "2026-11-30T14:02:11" not in prompt
    assert (
        "53DADC40BB276161FBB4864750877D9641EBE8A5DEE5CE338D2554171EEBC6D1" not in prompt
    )
    assert '"user":' not in prompt
    assert '"hashes":' not in prompt
    assert '"source_ip":' not in prompt
    assert "event-001" in prompt
    assert result.mappings[0].evidence_event_uids == ["sysmon_sample.json:1007"]
    assert client.chat.completions.create.call_args.kwargs["response_format"] == {
        "type": "json_object"
    }
    assert (
        client.chat.completions.create.call_args.kwargs["max_completion_tokens"] == 1600
    )


def test_redaction_removes_email_ip_sid_and_known_host_user() -> None:
    text = (
        r"Contact alice@example.com at 198.51.100.12 or 2001:db8::1 and ::1; "
        r"account CORP\jdoe, host ws-042.example.test, SID "
        r"S-1-5-21-111-222-333-1105, --password=pwvalue"
    )

    redacted = _redact_sensitive_text(
        text,
        {"CORP\\jdoe", "jdoe", "ws-042.example.test"},
    )

    assert redacted is not None
    for sensitive_value in (
        "alice@example.com",
        "198.51.100.12",
        "2001:db8::1",
        "::1",
        "pwvalue",
        "CORP\\jdoe",
        "jdoe",
        "ws-042.example.test",
        "S-1-5-21-111-222-333-1105",
    ):
        assert sensitive_value not in redacted


@requires_inputs
def test_agent_retries_invalid_json_once_and_counts_both_responses() -> None:
    finding = next(iter(analyze_events(load_sysmon_json(SAMPLE_PATH))))
    techniques = extract_techniques(ATTACK_PATH)
    client = Mock()
    client.chat.completions.create.side_effect = [
        SimpleNamespace(
            choices=[
                SimpleNamespace(message=SimpleNamespace(content="not JSON")),
            ],
            usage=SimpleNamespace(prompt_tokens=8, completion_tokens=2),
        ),
        _response(_valid_payload(), 12, 9),
    ]

    result = analyze_finding(
        finding,
        FakeKnowledgeBase(["T1059"]),
        techniques,
        client=client,
        model="test-model",
    )

    assert result.assessment == "mapped"
    assert client.chat.completions.create.call_count == 2
    assert result.token_usage == TokenUsage(input_tokens=20, output_tokens=11)
    assert (
        "Validation error"
        in client.chat.completions.create.call_args_list[1].kwargs["messages"][-1][
            "content"
        ]
    )


@requires_inputs
def test_retry_error_does_not_resend_ip_from_invalid_model_citation() -> None:
    finding = next(iter(analyze_events(load_sysmon_json(SAMPLE_PATH))))
    techniques = extract_techniques(ATTACK_PATH)
    invalid_payload = _valid_payload("203.0.113.77")
    client = Mock()
    client.chat.completions.create.side_effect = [
        _response(invalid_payload),
        _response(_valid_payload()),
    ]

    analyze_finding(
        finding,
        FakeKnowledgeBase(["T1059"]),
        techniques,
        client=client,
        model="test-model",
    )

    retry_messages = client.chat.completions.create.call_args_list[1].kwargs["messages"]
    assert "203.0.113.77" not in retry_messages[-1]["content"]
    assert "<IP>" in retry_messages[-1]["content"]


@requires_inputs
def test_agent_downgrades_mapping_without_rule_linked_citation() -> None:
    finding = next(iter(analyze_events(load_sysmon_json(SAMPLE_PATH))))
    techniques = extract_techniques(ATTACK_PATH)
    payload = _valid_payload("event-002")
    payload["mappings"][0]["technique_id"] = "T1059"
    client = Mock()
    client.chat.completions.create.return_value = _response(payload)

    result = analyze_finding(
        finding,
        FakeKnowledgeBase(["T1059"]),
        techniques,
        client=client,
        model="test-model",
    )

    assert result.mappings[0].confidence == "low"
    assert result.mappings[0].verification_status == "weak_support_downgraded"
    assert result.mappings[0].verification_warnings


@requires_inputs
def test_agent_retries_fabricated_event_and_fails_after_one_retry() -> None:
    finding = next(iter(analyze_events(load_sysmon_json(SAMPLE_PATH))))
    techniques = extract_techniques(ATTACK_PATH)
    client = Mock()
    client.chat.completions.create.return_value = _response(
        _valid_payload("unknown-event")
    )

    with pytest.raises(AgentError, match="after one retry"):
        analyze_finding(
            finding,
            FakeKnowledgeBase(["T1059"]),
            techniques,
            client=client,
            model="test-model",
        )

    assert client.chat.completions.create.call_count == 2


@requires_inputs
def test_agent_rejects_response_without_token_usage() -> None:
    finding = next(iter(analyze_events(load_sysmon_json(SAMPLE_PATH))))
    techniques = extract_techniques(ATTACK_PATH)
    client = Mock()
    client.chat.completions.create.return_value = SimpleNamespace(usage=None)

    with pytest.raises(AgentError, match="did not include token usage"):
        analyze_finding(
            finding,
            FakeKnowledgeBase(["T1059"]),
            techniques,
            client=client,
            model="test-model",
        )


@requires_inputs
def test_agent_explains_unavailable_groq_model() -> None:
    finding = next(iter(analyze_events(load_sysmon_json(SAMPLE_PATH))))
    techniques = extract_techniques(ATTACK_PATH)
    client = Mock()
    request = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
    response = httpx.Response(404, request=request)
    client.chat.completions.create.side_effect = NotFoundError(
        "The model `test-model` does not exist",
        response=response,
        body={"error": "model not found"},
    )

    with pytest.raises(
        AgentError,
        match=r"model 'test-model'.*set GROQ_MODEL.*does not exist",
    ):
        analyze_finding(
            finding,
            FakeKnowledgeBase(["T1059"]),
            techniques,
            client=client,
            model="test-model",
        )

    assert client.chat.completions.create.call_count == 1
