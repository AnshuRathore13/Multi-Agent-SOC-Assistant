"""Application configuration powered by pydantic-settings."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed environment configuration for the Multi-Agent SOC Assistant."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Application
    app_name: str = Field(default="Multi-Agent SOC Assistant")
    app_env: str = Field(default="development")
    app_version: str = Field(default="1.0.0")
    log_level: str = Field(default="INFO")
    api_host: str = Field(default="0.0.0.0")
    api_port: int = Field(default=8000, ge=1, le=65535)

    # Provider modes
    llm_provider: Literal["auto", "live", "openai", "azure_openai", "local"] = Field(
        default="auto"
    )
    vector_store_provider: Literal["auto", "live", "pinecone", "local"] = Field(
        default="auto"
    )

    # OpenAI
    openai_api_key: str = Field(default="")
    openai_chat_model: str = Field(default="gpt-4o-mini")
    openai_embedding_model: str = Field(default="text-embedding-3-small")
    openai_temperature: float = Field(default=0.1, ge=0.0, le=2.0)

    # Azure OpenAI
    azure_openai_api_key: str = Field(default="")
    azure_openai_endpoint: str = Field(default="")
    azure_openai_api_version: str = Field(default="2024-06-01")
    azure_openai_chat_deployment: str = Field(default="")
    azure_openai_embedding_deployment: str = Field(default="")

    # Pinecone
    pinecone_api_key: str = Field(default="")
    pinecone_index_name: str = Field(default="soc-playbooks")
    pinecone_namespace: str = Field(default="incident-response")
    pinecone_cloud: str = Field(default="aws")
    pinecone_region: str = Field(default="us-east-1")
    embedding_dimension: int = Field(default=1536, ge=64, le=3072)

    # RAG settings
    playbooks_dir: str = Field(default="playbooks")
    chunk_size: int = Field(default=700, ge=150, le=4000)
    chunk_overlap: int = Field(default=120, ge=0, le=1000)
    rag_top_k: int = Field(default=4, ge=1, le=20)
    rag_min_score: float = Field(default=0.15, ge=0.0, le=1.0)

    # Persistence
    database_path: str = Field(default="data/alerts.db")

    @model_validator(mode="after")
    def validate_provider_settings(self) -> "Settings":
        """Validate chunking bounds and explicit live-mode credentials."""
        if self.chunk_overlap >= self.chunk_size:
            raise ValueError("chunk_overlap must be strictly smaller than chunk_size")

        if self.llm_provider == "openai" and not self.openai_api_key.strip():
            raise ValueError("LLM_PROVIDER=openai requires OPENAI_API_KEY to be set")

        if self.llm_provider == "azure_openai" and not (
            self.azure_openai_api_key.strip()
            and self.azure_openai_endpoint.strip()
            and self.azure_openai_chat_deployment.strip()
        ):
            raise ValueError(
                "LLM_PROVIDER=azure_openai requires AZURE_OPENAI_API_KEY, "
                "AZURE_OPENAI_ENDPOINT, and AZURE_OPENAI_CHAT_DEPLOYMENT"
            )

        if self.llm_provider == "live" and not (
            self.openai_api_key.strip() or self.azure_openai_api_key.strip()
        ):
            raise ValueError(
                "LLM_PROVIDER=live requires OPENAI_API_KEY or AZURE_OPENAI_API_KEY"
            )

        if (
            self.vector_store_provider in {"live", "pinecone"}
            and not self.pinecone_api_key.strip()
        ):
            raise ValueError(
                f"VECTOR_STORE_PROVIDER={self.vector_store_provider} requires PINECONE_API_KEY"
            )

        return self

    @property
    def effective_llm_provider(self) -> Literal["openai", "azure_openai", "local"]:
        """Resolve the runtime LLM provider based on configuration and keys."""
        if self.llm_provider == "local":
            return "local"
        if self.llm_provider == "azure_openai":
            return "azure_openai"
        if self.llm_provider == "openai":
            return "openai"
        # "auto" or "live"
        if self.openai_api_key.strip():
            return "openai"
        if (
            self.azure_openai_api_key.strip()
            and self.azure_openai_endpoint.strip()
            and self.azure_openai_chat_deployment.strip()
        ):
            return "azure_openai"
        return "local"

    @property
    def effective_vector_store_provider(self) -> Literal["pinecone", "local"]:
        """Resolve the runtime vector store backend."""
        if self.vector_store_provider == "local":
            return "local"
        if self.vector_store_provider in {"pinecone", "live"}:
            return "pinecone"
        if self.pinecone_api_key.strip():
            return "pinecone"
        return "local"

    @property
    def playbooks_path(self) -> Path:
        """Return resolved Path to playbooks directory."""
        return Path(self.playbooks_dir)

    @property
    def db_path(self) -> Path:
        """Return resolved Path to SQLite database file."""
        return Path(self.database_path)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
