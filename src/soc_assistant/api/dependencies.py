"""FastAPI dependency providers accessing initialized application state."""

from fastapi import HTTPException, Request, status

from soc_assistant.agents.orchestrator import SOCOrchestrator
from soc_assistant.config import Settings
from soc_assistant.rag.pipeline import PlaybookRAGPipeline
from soc_assistant.storage.repository import AlertRepository


def get_app_settings(request: Request) -> Settings:
    """Return active application Settings from FastAPI state."""
    return request.app.state.settings


def get_orchestrator(request: Request) -> SOCOrchestrator:
    """Return initialized SOCOrchestrator from FastAPI state."""
    orchestrator = getattr(request.app.state, "orchestrator", None)
    if orchestrator is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="SOC orchestrator is not initialized",
        )
    return orchestrator


def get_rag_pipeline(request: Request) -> PlaybookRAGPipeline:
    """Return initialized PlaybookRAGPipeline from FastAPI state."""
    pipeline = getattr(request.app.state, "rag_pipeline", None)
    if pipeline is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="RAG pipeline is not initialized",
        )
    return pipeline


def get_repository(request: Request) -> AlertRepository:
    """Return initialized AlertRepository from FastAPI state."""
    repo = getattr(request.app.state, "repository", None)
    if repo is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Alert repository is not initialized",
        )
    return repo
