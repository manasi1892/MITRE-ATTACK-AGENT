"""Tests for local ATT&CK extraction and vector retrieval."""

from pathlib import Path

import pytest

from attack_agent.config import Settings
from attack_agent.knowledge.attack import extract_techniques
from attack_agent.knowledge.retrieval import AttackKnowledgeBase

ROOT = Path(__file__).resolve().parents[2]
STIX_PATH = ROOT / "data" / "attack" / "enterprise-attack.json"
requires_attack_data = pytest.mark.skipif(
    not STIX_PATH.is_file(),
    reason="provide Enterprise ATT&CK STIX at data/attack/enterprise-attack.json",
)


@requires_attack_data
def test_extracts_power_shell_technique_from_supplied_enterprise_stix() -> None:
    techniques = extract_techniques(STIX_PATH)
    powershell = next(
        technique for technique in techniques if technique.technique_id == "T1059.001"
    )

    assert powershell.name == "PowerShell"
    assert "Execution" in powershell.tactics
    assert powershell.description
    assert powershell.detection is None
    assert "PowerShell" in powershell.as_document()


@requires_attack_data
def test_encoded_powershell_query_retrieves_t1059_001_in_top_five(
    tmp_path: Path,
) -> None:
    settings = Settings.from_env(
        {
            "ATTACK_STIX_PATH": str(STIX_PATH),
            "CHROMA_PATH": str(tmp_path / "chroma"),
        }
    )
    knowledge_base = AttackKnowledgeBase(
        settings.attack_stix_path,
        settings.chroma_path,
    )

    results = knowledge_base.search("encoded PowerShell command", k=5)

    assert len(results) == 5
    assert "T1059.001" in [result["technique_id"] for result in results]


@requires_attack_data
def test_index_reopens_without_rebuilding_vectors(tmp_path: Path) -> None:
    persist_directory = tmp_path / "chroma"
    first = AttackKnowledgeBase(STIX_PATH, persist_directory)
    first_count = first.collection.count()

    reopened = AttackKnowledgeBase(STIX_PATH, persist_directory)

    assert reopened.collection.count() == first_count
    assert reopened.source_sha256 == first.source_sha256
