"""Pydantic schemas for incoming security alerts, indicators, and analysis."""

from datetime import datetime, timezone
from enum import Enum
import ipaddress
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator


class SeverityLevel(str, Enum):
    """Standardized SOC alert severity levels."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class SecurityAlertInput(BaseModel):
    """Validated schema for incoming security alerts submitted to the SOC assistant."""

    alert_id: str = Field(
        default_factory=lambda: f"ALT-{uuid4().hex[:8].upper()}",
        min_length=3,
        max_length=64,
        description="Unique alert identifier. Auto-generated if omitted.",
    )
    title: str = Field(..., min_length=3, max_length=250)
    description: str = Field(..., min_length=5, max_length=8000)
    source_system: str = Field(
        default="SIEM",
        min_length=2,
        max_length=80,
        description="Originating security telemetry source (e.g., SIEM, EDR, IdP, DLP).",
    )
    alert_type: str | None = Field(
        default=None,
        max_length=80,
        description="Optional hint such as brute_force, phishing, malware, suspicious_login, data_exfiltration.",
    )
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Event timestamp in ISO-8601 format.",
    )
    source_ip: str | None = Field(default=None)
    destination_ip: str | None = Field(default=None)
    username: str | None = Field(default=None, max_length=120)
    hostname: str | None = Field(default=None, max_length=150)
    event_count: int = Field(default=1, ge=1, le=1_000_000)
    auth_success: bool | None = Field(default=None)
    bytes_transferred: int | None = Field(default=None, ge=0)
    raw_log: str | None = Field(default=None, max_length=15000)
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("alert_id")
    @classmethod
    def validate_alert_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("alert_id cannot be blank")
        return cleaned

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def validate_ip_address(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        try:
            ipaddress.ip_address(cleaned)
        except ValueError as exc:
            raise ValueError(f"Invalid IP address: {value}") from exc
        return cleaned

    @field_validator("timestamp")
    @classmethod
    def ensure_utc_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


class ExtractedIndicators(BaseModel):
    """Structured Indicators of Compromise (IOCs) and entities extracted from an alert."""

    ips: list[str] = Field(default_factory=list)
    private_ips: list[str] = Field(default_factory=list)
    public_ips: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    urls: list[str] = Field(default_factory=list)
    emails: list[str] = Field(default_factory=list)
    file_hashes: dict[str, list[str]] = Field(
        default_factory=lambda: {"md5": [], "sha1": [], "sha256": []}
    )
    cves: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    usernames: list[str] = Field(default_factory=list)
    hostnames: list[str] = Field(default_factory=list)


class SeverityFactor(BaseModel):
    """Single transparent scoring criterion contributing to final alert severity."""

    factor: str
    points: int
    reason: str


class AlertAnalysis(BaseModel):
    """Output produced by SecurityAlertProcessor and the Alert Analysis Agent."""

    alert_id: str
    threat_category: str
    threat_confidence: float = Field(..., ge=0.0, le=1.0)
    severity: SeverityLevel
    severity_score: int = Field(..., ge=0, le=100)
    severity_criteria: list[SeverityFactor] = Field(default_factory=list)
    recommended_priority: str
    indicators: ExtractedIndicators
    key_findings: list[str] = Field(default_factory=list)
    llm_summary: str
