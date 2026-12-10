"""Pydantic schemas for RAG document chunking, retrieval, and playbook citations."""

from typing import Any

from pydantic import BaseModel, Field


class PlaybookChunk(BaseModel):
    """A cleaned and chunked section of a SOC incident-response playbook."""

    chunk_id: str
    playbook_id: str
    title: str
    section: str
    threat_category: str
    source_file: str
    chunk_index: int = Field(..., ge=0)
    content: str
    mitre_techniques: list[str] = Field(default_factory=list)


class RetrievedDocument(BaseModel):
    """A retrieved playbook chunk paired with its similarity score and metadata."""

    chunk_id: str
    playbook_id: str
    title: str
    section: str
    source_file: str
    threat_category: str
    content: str
    score: float = Field(..., ge=0.0, le=1.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class PlaybookRetrievalResult(BaseModel):
    """Output produced by the Playbook Retrieval Agent using the RAG pipeline."""

    query: str
    retrieved_documents: list[RetrievedDocument] = Field(default_factory=list)
    grounded_procedures: list[str] = Field(default_factory=list)
    citations: list[str] = Field(default_factory=list)
    retrieval_backend: str
    rag_summary: str
