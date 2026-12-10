"""End-to-end RAG pipeline orchestrating playbook loading, chunking, embedding, and retrieval."""

import logging

from langchain_core.embeddings import Embeddings

from soc_assistant.config import Settings
from soc_assistant.models.rag import PlaybookChunk, RetrievedDocument
from soc_assistant.rag.loader import PlaybookLoader
from soc_assistant.rag.splitter import PlaybookSplitter
from soc_assistant.rag.vector_store import VectorStoreInterface

logger = logging.getLogger(__name__)


class PlaybookRAGPipeline:
    """Manages indexing and retrieval of SOC incident-response playbooks."""

    def __init__(
        self,
        settings: Settings,
        embeddings: Embeddings,
        vector_store: VectorStoreInterface,
    ) -> None:
        self.settings = settings
        self.embeddings = embeddings
        self.vector_store = vector_store
        self.loader = PlaybookLoader(settings.playbooks_path)
        self.splitter = PlaybookSplitter(
            chunk_size=settings.chunk_size,
            chunk_overlap=settings.chunk_overlap,
        )
        self._indexed_chunks: list[PlaybookChunk] = []

    @property
    def indexed_chunk_count(self) -> int:
        """Number of playbook chunks stored in the vector store."""
        return self.vector_store.count()

    @property
    def backend_name(self) -> str:
        """Active vector store backend identifier."""
        return self.vector_store.backend_name

    def index_playbooks(self) -> int:
        """Load, clean, split, embed, and upsert all playbooks into the vector store."""
        playbooks = self.loader.load_all()
        chunks = self.splitter.split_playbooks(playbooks)
        if not chunks:
            raise ValueError("Playbook splitting produced zero chunks")

        texts = [
            f"{chunk.title} | {chunk.section} | Category: {chunk.threat_category}\n{chunk.content}"
            for chunk in chunks
        ]
        vectors = self.embeddings.embed_documents(texts)
        upserted = self.vector_store.upsert(chunks, vectors)
        self._indexed_chunks = chunks
        logger.info(
            "Indexed %d chunks from %d playbooks into %s",
            upserted,
            len(playbooks),
            self.vector_store.backend_name,
        )
        return upserted

    def retrieve(
        self,
        query: str,
        threat_category: str | None = None,
        top_k: int | None = None,
    ) -> list[RetrievedDocument]:
        """Retrieve relevant playbook chunks with optional category filtering and fallback."""
        if self.vector_store.count() == 0:
            logger.info("Vector store empty during retrieval; indexing playbooks on demand.")
            self.index_playbooks()

        k = top_k or self.settings.rag_top_k
        query_vector = self.embeddings.embed_query(query)

        results: list[RetrievedDocument] = []
        if threat_category and threat_category != "general_security_anomaly":
            filtered = self.vector_store.query(
                vector=query_vector,
                top_k=k,
                filter_dict={"threat_category": threat_category},
            )
            results.extend(filtered)

        if len(results) < k:
            unfiltered = self.vector_store.query(
                vector=query_vector,
                top_k=k,
                filter_dict=None,
            )
            seen_ids = {doc.chunk_id for doc in results}
            for doc in unfiltered:
                if doc.chunk_id not in seen_ids:
                    results.append(doc)
                    seen_ids.add(doc.chunk_id)
                if len(results) >= k:
                    break

        # Filter out noise below threshold unless everything is below threshold (keep top 1)
        above_threshold = [
            doc for doc in results if doc.score >= self.settings.rag_min_score
        ]
        if above_threshold:
            return above_threshold[:k]
        return results[:1]

    @staticmethod
    def format_citations(documents: list[RetrievedDocument]) -> list[str]:
        """Build deduplicated human-readable source citations for retrieved chunks."""
        citations: list[str] = []
        for doc in documents:
            citation = f"{doc.playbook_id} | {doc.source_file} | {doc.section}"
            if citation not in citations:
                citations.append(citation)
        return citations
