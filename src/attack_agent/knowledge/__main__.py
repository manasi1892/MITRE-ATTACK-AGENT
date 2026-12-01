"""Build or refresh the local ATT&CK vector index."""

from attack_agent.config import Settings
from attack_agent.knowledge.retrieval import AttackKnowledgeBase


def main() -> None:
    """Build the configured local index and report its source fingerprint."""
    settings = Settings.from_env()
    knowledge_base = AttackKnowledgeBase(
        settings.attack_stix_path,
        settings.chroma_path,
    )
    print(
        f"Indexed {len(knowledge_base.techniques)} Enterprise ATT&CK techniques "
        f"in {settings.chroma_path} "
        f"(source SHA-256: {knowledge_base.source_sha256})."
    )


if __name__ == "__main__":
    main()
