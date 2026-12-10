"""FastAPI application factory, lifespan initialization, middleware, and error handlers."""

from contextlib import asynccontextmanager
import logging
import time
from typing import AsyncIterator

from fastapi import FastAPI, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from soc_assistant.agents.orchestrator import SOCOrchestrator
from soc_assistant.api.routes import router
from soc_assistant.config import Settings, get_settings
from soc_assistant.llm.provider import create_chat_model, create_embeddings
from soc_assistant.logging_config import configure_logging
from soc_assistant.rag.pipeline import PlaybookRAGPipeline
from soc_assistant.rag.vector_store import create_vector_store
from soc_assistant.storage.repository import AlertRepository

logger = logging.getLogger(__name__)


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    """Construct and configure the FastAPI application instance."""
    settings = custom_settings or get_settings()
    configure_logging(settings.log_level)

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        logger.info("Starting %s v%s", settings.app_name, settings.app_version)
        app_instance.state.settings = settings

        embeddings = create_embeddings(settings)
        chat_model = create_chat_model(settings)
        vector_store = create_vector_store(settings)

        rag_pipeline = PlaybookRAGPipeline(
            settings=settings,
            embeddings=embeddings,
            vector_store=vector_store,
        )
        indexed = rag_pipeline.index_playbooks()
        logger.info("Startup indexed %d playbook chunks", indexed)

        orchestrator = SOCOrchestrator(
            settings=settings,
            chat_model=chat_model,
            rag_pipeline=rag_pipeline,
        )
        repository = AlertRepository(settings.db_path)

        app_instance.state.rag_pipeline = rag_pipeline
        app_instance.state.orchestrator = orchestrator
        app_instance.state.repository = repository

        yield
        logger.info("Shutting down %s", settings.app_name)

    app_instance = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "Multi-Agent Security Operations Center (SOC) Assistant combining "
            "deterministic security triage, Pinecone RAG playbook grounding, "
            "and specialized LangChain agents."
        ),
        lifespan=lifespan,
    )

    @app_instance.middleware("http")
    async def log_requests(request: Request, call_next):
        t0 = time.perf_counter()
        response = await call_next(request)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        logger.info(
            "%s %s -> %d (%.2f ms)",
            request.method,
            request.url.path,
            response.status_code,
            elapsed_ms,
        )
        return response

    @app_instance.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        logger.warning("Request validation failed on %s: %s", request.url.path, exc.errors())
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={
                "error": "ValidationError",
                "message": "Incoming request payload failed schema validation.",
                "details": jsonable_encoder(exc.errors()),
            },
        )

    app_instance.include_router(router)
    return app_instance


app = create_app()
