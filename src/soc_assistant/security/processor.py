"""High-level security alert processing combining validation, IOC extraction, and scoring."""

from dataclasses import dataclass
import logging

from soc_assistant.models.alert import (
    AlertAnalysis,
    ExtractedIndicators,
    SecurityAlertInput,
)
from soc_assistant.security.classifier import (
    SeverityEvaluation,
    ThreatClassification,
    classify_threat,
    evaluate_severity,
)
from soc_assistant.security.indicators import extract_indicators

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class PreAnalysisContext:
    """Deterministic security context passed to the Alert Analysis Agent."""

    alert: SecurityAlertInput
    indicators: ExtractedIndicators
    classification: ThreatClassification
    severity_evaluation: SeverityEvaluation
    deterministic_findings: list[str]


class SecurityAlertProcessor:
    """Validates alerts, extracts indicators, classifies threats, and scores severity."""

    def process(self, alert: SecurityAlertInput) -> PreAnalysisContext:
        """Run deterministic security triage on a validated incoming alert."""
        logger.info(
            "Processing security alert %s from source=%s",
            alert.alert_id,
            alert.source_system,
        )

        indicators = extract_indicators(alert)
        classification = classify_threat(alert, indicators)
        severity_eval = evaluate_severity(alert, indicators, classification)

        # Merge any newly discovered MITRE techniques back into indicators view
        if classification.suggested_mitre_techniques:
            merged_mitre = list(
                dict.fromkeys(
                    indicators.mitre_techniques + classification.suggested_mitre_techniques
                )
            )
            indicators = indicators.model_copy(update={"mitre_techniques": merged_mitre})

        findings: list[str] = [
            f"Threat classified as '{classification.threat_category}' "
            f"(confidence={classification.confidence:.2f}).",
            f"Transparent severity score: {severity_eval.score}/100 "
            f"({severity_eval.severity.value.upper()}, {severity_eval.recommended_priority}).",
        ]
        if classification.matched_signals:
            findings.append(
                f"Detection signals: {', '.join(classification.matched_signals[:5])}."
            )
        if indicators.public_ips:
            findings.append(
                f"External IP indicator(s): {', '.join(indicators.public_ips)}."
            )
        if indicators.usernames:
            findings.append(
                f"Targeted/involved account(s): {', '.join(indicators.usernames)}."
            )
        if indicators.hostnames:
            findings.append(
                f"Affected host(s): {', '.join(indicators.hostnames)}."
            )
        if any(indicators.file_hashes.values()):
            total_hashes = sum(len(v) for v in indicators.file_hashes.values())
            findings.append(f"Extracted {total_hashes} file hash indicator(s).")
        if indicators.urls or indicators.domains:
            findings.append(
                f"Extracted {len(indicators.urls)} URL(s) and {len(indicators.domains)} domain(s)."
            )

        return PreAnalysisContext(
            alert=alert,
            indicators=indicators,
            classification=classification,
            severity_evaluation=severity_eval,
            deterministic_findings=findings,
        )

    @staticmethod
    def build_alert_analysis(
        context: PreAnalysisContext,
        llm_summary: str,
        extra_findings: list[str] | None = None,
    ) -> AlertAnalysis:
        """Assemble the final AlertAnalysis object combining deterministic + LLM insights."""
        merged_findings = list(context.deterministic_findings)
        if extra_findings:
            for item in extra_findings:
                if item and item not in merged_findings:
                    merged_findings.append(item)

        return AlertAnalysis(
            alert_id=context.alert.alert_id,
            threat_category=context.classification.threat_category,
            threat_confidence=context.classification.confidence,
            severity=context.severity_evaluation.severity,
            severity_score=context.severity_evaluation.score,
            severity_criteria=context.severity_evaluation.criteria,
            recommended_priority=context.severity_evaluation.recommended_priority,
            indicators=context.indicators,
            key_findings=merged_findings,
            llm_summary=llm_summary,
        )
