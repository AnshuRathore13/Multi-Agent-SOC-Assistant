"""Vector store abstraction with Pinecone serverless and local in-memory backends."""

from abc import ABC, abstractmethod
import logging
from typing import Any

import numpy as np
from pinecone import Pinecone, ServerlessSpec

from soc_assistant.config import Settings
from soc_assistant.models.rag import PlaybookChunk, RetrievedDocument

logger = logging.getLogger(__name__)


class VectorStoreInterface(ABC):
    """Common vector database interface for playbook indexing and similarity retrieval."""

    @property
    @abstractmethod
    def backend_name(self) -> str:
        """Identifier of the active vector store backend."""

    @abstractmethod
    def upsert(self, chunks: list[PlaybookChunk], vectors: list[list[float]]) -> int:
        """Upsert playbook chunks and their embedding vectors."""

    @abstractmethod
    def query(
        self,
        vector: list[float],
        top_k: int = 4,
        filter_dict: dict[str, Any] | None = None,
    ) -> list[RetrievedDocument]:
        """Query top-k most similar playbook chunks."""

    @abstractmethod
    def count(self) -> int:
        """Return total number of indexed chunks."""


class LocalInMemoryVectorStore(VectorStoreInterface):
    """Exact cosine-similarity vector store for local development and automated testing."""

    def __init__(self) -> None:
        self._records: dict[str, tuple[PlaybookChunk, np.ndarray]] = {}

    @property
    def backend_name(self) -> str:
        return "local_in_memory"

    def upsert(self, chunks: list[PlaybookChunk], vectors: list[list[float]]) -> int:
        if len(chunks) != len(vectors):
            raise ValueError("chunks and vectors must have the same length")

        for chunk, vec in zip(chunks, vectors, strict=True):
            arr = np.asarray(vec, dtype=np.float32)
            norm = float(np.linalg.norm(arr))
            if norm > 0.0:
                arr = arr / norm
            self._records[chunk.chunk_id] = (chunk, arr)
        return len(chunks)

    def query(
        self,
        vector: list[float],
        top_k: int = 4,
        filter_dict: dict[str, Any] | None = None,
    ) -> list[RetrievedDocument]:
        if not self._records:
            return []

        q_arr = np.asarray(vector, dtype=np.float32)
        q_norm = float(np.linalg.norm(q_arr))
        if q_norm > 0.0:
            q_arr = q_arr / q_norm

        scored: list[tuple[float, PlaybookChunk]] = []
        for chunk, doc_arr in self._records.values():
            if filter_dict:
                cat_filter = filter_dict.get("threat_category")
                if cat_filter and chunk.threat_category != cat_filter:
                    continue
            raw_score = float(np.dot(q_arr, doc_arr))
            clipped_score = max(0.0, min(1.0, raw_score))
            scored.append((clipped_score, chunk))

        scored.sort(key=lambda item: item[0], reverse=True)
        results: list[RetrievedDocument] = []
        for score, chunk in scored[:top_k]:
            results.append(
                RetrievedDocument(
                    chunk_id=chunk.chunk_id,
                    playbook_id=chunk.playbook_id,
                    title=chunk.title,
                    section=chunk.section,
                    source_file=chunk.source_file,
                    threat_category=chunk.threat_category,
                    content=chunk.content,
                    score=round(score, 4),
                    metadata={
                        "chunk_index": chunk.chunk_index,
                        "mitre_techniques": chunk.mitre_techniques,
                    },
                )
            )
        return results

    def count(self) -> int:
        return len(self._records)


class PineconeVectorStore(VectorStoreInterface):
    """Pinecone Serverless vector store implementation using the official Pinecone SDK."""

    def __init__(self, settings: Settings) -> None:
        if not settings.pinecone_api_key.strip():
            raise ValueError("PINECONE_API_KEY is required for PineconeVectorStore")

        self._settings = settings
        self._client = Pinecone(api_key=settings.pinecone_api_key)
        self._index_name = settings.pinecone_index_name
        self._namespace = settings.pinecone_namespace
        self._ensure_index()
        self._index = self._client.Index(self._index_name)

    @property
    def backend_name(self) -> str:
        return f"pinecone:{self._index_name}/{self._namespace}"

    def _ensure_index(self) -> None:
        existing = self._client.list_indexes()
        existing_names = {
            idx.name if hasattr(idx, "name") else idx["name"] for idx in existing
        }
        if self._index_name not in existing_names:
            logger.info(
                "Creating Pinecone index '%s' (dim=%d, cloud=%s, region=%s)",
                self._index_name,
                self._settings.embedding_dimension,
                self._settings.pinecone_cloud,
                self._settings.pinecone_region,
            )
            self._client.create_index(
                name=self._index_name,
                dimension=self._settings.embedding_dimension,
                metric="cosine",
                spec=ServerlessSpec(
                    cloud=self._settings.pinecone_cloud,
                    region=self._settings.pinecone_region,
                ),
            )

    def upsert(self, chunks: list[PlaybookChunk], vectors: list[list[float]]) -> int:
        if len(chunks) != len(vectors):
            raise ValueError("chunks and vectors must have the same length")

        batch_size = 50
        upserted = 0
        for i in range(0, len(chunks), batch_size):
            batch_chunks = chunks[i : i + batch_size]
            batch_vecs = vectors[i : i + batch_size]
            records = []
            for chunk, vec in zip(batch_chunks, batch_vecs, strict=True):
                records.append(
                    {
                        "id": chunk.chunk_id,
                        "values": vec,
                        "metadata": {
                            "playbook_id": chunk.playbook_id,
                            "title": chunk.title,
                            "section": chunk.section,
                            "threat_category": chunk.threat_category,
                            "source_file": chunk.source_file,
                            "chunk_index": chunk.chunk_index,
                            "mitre_techniques": chunk.mitre_techniques,
                            "content": chunk.content,
                        },
                    }
                )
            self._index.upsert(vectors=records, namespace=self._namespace)
            upserted += len(records)

        logger.info(
            "Upserted %d playbook vectors into Pinecone index '%s' (namespace='%s')",
            upserted,
            self._index_name,
            self._namespace,
        )
        return upserted

    def query(
        self,
        vector: list[float],
        top_k: int = 4,
        filter_dict: dict[str, Any] | None = None,
    ) -> list[RetrievedDocument]:
        pinecone_filter: dict[str, Any] | None = None
        if filter_dict and "threat_category" in filter_dict:
            pinecone_filter = {
                "threat_category": {"$eq": filter_dict["threat_category"]}
            }

        response = self._index.query(
            vector=vector,
            top_k=top_k,
            namespace=self._namespace,
            include_metadata=True,
            filter=pinecone_filter,
        )

        matches = response.get("matches", []) if isinstance(response, dict) else getattr(response, "matches", [])
        documents: list[RetrievedDocument] = []
        for match in matches:
            meta = match.get("metadata", {}) if isinstance(match, dict) else getattr(match, "metadata", {}) or {}
            raw_score = match.get("score", 0.0) if isinstance(match, dict) else getattr(match, "score", 0.0)
            chunk_id = match.get("id", "") if isinstance(match, dict) else getattr(match, "id", "")
            clipped_score = max(0.0, min(1.0, float(raw_score)))
            documents.append(
                RetrievedDocument(
                    chunk_id=chunk_id,
                    playbook_id=str(meta.get("playbook_id", "UNKNOWN")),
                    title=str(meta.get("title", "SOC Playbook")),
                    section=str(meta.get("section", "General")),
                    source_file=str(meta.get("source_file", "")),
                    threat_category=str(meta.get("threat_category", "general_security")),
                    content=str(meta.get("content", "")),
                    score=round(clipped_score, 4),
                    metadata={
                        "chunk_index": meta.get("chunk_index", 0),
                        "mitre_techniques": meta.get("mitre_techniques", []),
                    },
                )
            )
        return documents

    def count(self) -> int:
        stats = self._index.describe_index_stats()
        namespaces = stats.get("namespaces", {}) if isinstance(stats, dict) else getattr(stats, "namespaces", {}) or {}
        ns_info = namespaces.get(self._namespace, {})
        if isinstance(ns_info, dict):
            return int(ns_info.get("vector_count", 0))
        return int(getattr(ns_info, "vector_count", 0))


def create_vector_store(settings: Settings) -> VectorStoreInterface:
    """Instantiate the configured vector store backend."""
    if settings.effective_vector_store_provider == "pinecone":
        logger.info("Using PineconeVectorStore (index=%s)", settings.pinecone_index_name)
        return PineconeVectorStore(settings)

    logger.info("Using LocalInMemoryVectorStore")
    return LocalInMemoryVectorStore()
