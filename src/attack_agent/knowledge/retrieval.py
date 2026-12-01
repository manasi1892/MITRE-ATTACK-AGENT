"""Persistent ChromaDB index and retrieval for ATT&CK techniques."""

import hashlib
from pathlib import Path
from typing import Any

import chromadb
from chromadb.api.models.Collection import Collection
from chromadb.utils.embedding_functions import DefaultEmbeddingFunction

from attack_agent.knowledge.attack import AttackTechnique, extract_techniques

_COLLECTION_NAME = "enterprise_attack_techniques"
_EMBEDDING_MODEL = "chroma-default-all-minilm-l6-v2"
_BATCH_SIZE = 200


class KnowledgeBaseError(RuntimeError):
    """Raised when the local ATT&CK retrieval index cannot be built or queried."""


class AttackKnowledgeBase:
    """Build and query a persistent vector index of Enterprise ATT&CK techniques."""

    def __init__(self, stix_path: Path, persist_directory: Path) -> None:
        self.stix_path = Path(stix_path)
        self.persist_directory = Path(persist_directory)
        try:
            self.techniques = extract_techniques(self.stix_path)
            self.source_sha256 = _file_sha256(self.stix_path)
            self.persist_directory.mkdir(parents=True, exist_ok=True)
            self.client = chromadb.PersistentClient(path=str(self.persist_directory))
            self.collection = self._prepare_collection()
        except (OSError, ValueError, chromadb.errors.ChromaError) as error:
            raise KnowledgeBaseError(
                f"could not initialize ATT&CK knowledge base: {error}"
            ) from error

    def _prepare_collection(self) -> Collection:
        metadata = {
            "hnsw:space": "cosine",
            "source_sha256": self.source_sha256,
            "embedding_model": _EMBEDDING_MODEL,
        }
        collection_names = {
            collection if isinstance(collection, str) else collection.name
            for collection in self.client.list_collections()
        }
        existing = (
            self.client.get_collection(
                name=_COLLECTION_NAME,
                embedding_function=DefaultEmbeddingFunction(),
            )
            if _COLLECTION_NAME in collection_names
            else None
        )
        if existing is not None:
            existing_metadata = existing.metadata or {}
            if (
                existing_metadata.get("source_sha256") == self.source_sha256
                and existing_metadata.get("embedding_model") == _EMBEDDING_MODEL
            ):
                return existing
            self.client.delete_collection(name=_COLLECTION_NAME)

        collection = self.client.create_collection(
            name=_COLLECTION_NAME,
            metadata=metadata,
            embedding_function=DefaultEmbeddingFunction(),
        )
        for offset in range(0, len(self.techniques), _BATCH_SIZE):
            batch = self.techniques[offset : offset + _BATCH_SIZE]
            collection.add(
                ids=[technique.technique_id for technique in batch],
                documents=[technique.as_document() for technique in batch],
                metadatas=[_technique_metadata(technique) for technique in batch],
            )
        return collection

    def search(self, query: str, k: int = 5) -> list[dict[str, Any]]:
        """Return the k nearest ATT&CK techniques for a non-empty query."""
        if not query.strip():
            raise ValueError("search query must not be empty")
        if k < 1:
            raise ValueError("k must be at least one")

        try:
            results = self.collection.query(
                query_texts=[query],
                n_results=min(k, len(self.techniques)),
                include=["documents", "metadatas", "distances"],
            )
        except chromadb.errors.ChromaError as error:
            raise KnowledgeBaseError(
                f"ATT&CK technique search failed: {error}"
            ) from error

        documents = results.get("documents", [[]])[0]
        metadatas = results.get("metadatas", [[]])[0]
        distances = results.get("distances", [[]])[0]
        return [
            {
                **metadata,
                "document": document,
                "distance": distance,
                "relevance": 1.0 - distance,
            }
            for metadata, document, distance in zip(metadatas, documents, distances)
        ]


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source_file:
        for chunk in iter(lambda: source_file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _technique_metadata(technique: AttackTechnique) -> dict[str, Any]:
    return {
        "technique_id": technique.technique_id,
        "name": technique.name,
        "tactics": ", ".join(technique.tactics),
        "description": technique.description,
        "detection": technique.detection or "",
        "platforms": ", ".join(technique.platforms),
        "url": technique.url or "",
    }
