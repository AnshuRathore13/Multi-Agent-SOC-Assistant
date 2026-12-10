"""HTTP route handlers for alert analysis, alert retrieval, and health checks."""

import logging

from fastapi import APIRouter, Depends, HTTPException, status

from soc_assistant.agents.orchestrator import SOCOrchestrator
from soc_assistant.api.dependencies import (
    get_app_settings,
    get_orchestrator,
    get_rag_pipeline,
    get_repository,
)
from soc_assistant.config import Settings
from soc_assistant.models.alert import SecurityAlertInput
from soc_assistant.models.report import (
    AnalyzeAlertResponse,
    HealthResponse,
    StoredAlertRecord,
)
from soc_assistant.rag.pipeline import PlaybookRAGPipeline
from soc_assistant.storage.repository import AlertRepository

logger = logging.getLogger(__name__)

router = APIRouter()


@router.post(
    "/alerts/analyze",
    response_model=AnalyzeAlertResponse,
    status_code=status.HTTP_200_OK,
    summary="Analyze a security alert via the Multi-Agent SOC pipeline",
)
def analyze_alert(
    alert: SecurityAlertInput,
    orchestrator: SOCOrchestrator = Depends(get_orchestrator),
    repository: AlertRepository = Depends(get_repository),
) -> AnalyzeAlertResponse:
    """Validate an incoming security alert, run multi-agent analysis + RAG, and persist results."""
    logger.info("Received POST /alerts/analyze for alert_id=%s", alert.alert_id)
    try:
        response = orchestrator.analyze_alert(alert)
        repository.save_alert(response)
        return response
    except ValueError as exc:
        logger.warning("Validation/processing error for alert %s: %s", alert.alert_id, exc)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except Exception as exc:
        logger.exception("Unhandled error analyzing alert %s", alert.alert_id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal error while analyzing security alert",
        ) from exc


@router.get(
    "/alerts/{alert_id}",
    response_model=StoredAlertRecord,
    status_code=status.HTTP_200_OK,
    summary="Retrieve a previously analyzed alert and its incident report",
)
def get_alert_by_id(
    alert_id: str,
    repository: AlertRepository = Depends(get_repository),
) -> StoredAlertRecord:
    """Fetch a stored alert analysis record by alert_id."""
    record = repository.get_alert(alert_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert '{alert_id}' was not found",
        )
    return record


@router.get(
    "/health",
    response_model=HealthResponse,
    status_code=status.HTTP_200_OK,
    summary="Check service, RAG index, and database health",
)
def health_check(
    settings: Settings = Depends(get_app_settings),
    rag_pipeline: PlaybookRAGPipeline = Depends(get_rag_pipeline),
    repository: AlertRepository = Depends(get_repository),
) -> HealthResponse:
    """Return operational status of the API, RAG vector store, and SQLite repository."""
    db_ok, stored_alerts = repository.health_check()
    indexed_chunks = rag_pipeline.indexed_chunk_count
    overall_status = "healthy" if db_ok and indexed_chunks > 0 else "degraded"

    return HealthResponse(
        status=overall_status,
        app_name=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        llm_provider=settings.effective_llm_provider,
        vector_store_provider=rag_pipeline.backend_name,
        indexed_playbook_chunks=indexed_chunks,
        database_status="ok" if db_ok else "error",
        details={"stored_alerts": stored_alerts},
    )
