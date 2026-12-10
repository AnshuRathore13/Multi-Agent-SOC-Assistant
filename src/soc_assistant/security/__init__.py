"""Security alert processing: validation, IOC extraction, and threat/severity classification."""

from soc_assistant.security.classifier import (
    SeverityEvaluation,
    ThreatClassification,
    classify_threat,
    evaluate_severity,
)
from soc_assistant.security.indicators import extract_indicators
from soc_assistant.security.processor import PreAnalysisContext, SecurityAlertProcessor

__all__ = [
    "PreAnalysisContext",
    "SecurityAlertProcessor",
    "SeverityEvaluation",
    "ThreatClassification",
    "classify_threat",
    "evaluate_severity",
    "extract_indicators",
]
