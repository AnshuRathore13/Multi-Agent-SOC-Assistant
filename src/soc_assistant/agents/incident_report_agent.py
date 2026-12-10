"""Incident Report Agent: synthesizes alert findings and RAG evidence into structured reports."""

from datetime import datetime, timezone
import json
import logging
import time
from uuid import uuid4

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.output_parsers import StrOutputParser

from soc_assistant.agents.prompts import INCIDENT_REPORT_PROMPT
from soc_assistant.agents.tools import parse_json_response
from soc_assistant.models.alert import AlertAnalysis, SecurityAlertInput, SeverityLevel
from soc_assistant.models.rag import PlaybookRetrievalResult
from soc_assistant.models.report import (
    AgentStepTrace,
    IncidentReport,
    RecommendedAction,
)

logger = logging.getLogger(__name__)


class IncidentReportAgent:
    """Specialized LangChain agent generating structured, citation-backed incident reports."""

    name = "IncidentReportAgent"
    role = "Structured Incident Report Generation"

    def __init__(self, chat_model: BaseChatModel) -> None:
        self.chat_model = chat_model
        self.chain = INCIDENT_REPORT_PROMPT | self.chat_model | StrOutputParser()

    @staticmethod
    def _collect_affected_assets(
        alert: SecurityAlertInput, analysis: AlertAnalysis
    ) -> list[str]:
        assets: list[str] = []
        for host in analysis.indicators.hostnames:
            assets.append(f"Host: {host}")
        for user in analysis.indicators.usernames:
            assets.append(f"Account: {user}")
        if alert.destination_ip:
            assets.append(f"Destination IP: {alert.destination_ip}")
        if not assets:
            assets.append(f"Source Telemetry System: {alert.source_system}")
        return assets

    @staticmethod
    def _summarize_iocs(analysis: AlertAnalysis) -> list[str]:
        ind = analysis.indicators
        summary: list[str] = []
        if ind.public_ips:
            summary.append(f"Public IPs: {', '.join(ind.public_ips)}")
        if ind.private_ips:
            summary.append(f"Private IPs: {', '.join(ind.private_ips)}")
        if ind.domains:
            summary.append(f"Domains: {', '.join(ind.domains)}")
        if ind.urls:
            summary.append(f"URLs: {', '.join(ind.urls)}")
        if ind.emails:
            summary.append(f"Emails: {', '.join(ind.emails)}")
        for hash_type, hashes in ind.file_hashes.items():
            if hashes:
                summary.append(f"{hash_type.upper()}: {', '.join(hashes)}")
        if ind.cves:
            summary.append(f"CVEs: {', '.join(ind.cves)}")
        if ind.mitre_techniques:
            summary.append(f"MITRE ATT&CK: {', '.join(ind.mitre_techniques)}")
        return summary or ["No explicit network or file IOCs extracted from telemetry."]

    def run(
        self,
        alert: SecurityAlertInput,
        analysis: AlertAnalysis,
        playbook_retrieval: PlaybookRetrievalResult,
    ) -> tuple[IncidentReport, AgentStepTrace]:
        """Generate a structured IncidentReport grounded in alert analysis and RAG citations."""
        started_at = datetime.now(timezone.utc)
        t0 = time.perf_counter()

        affected_assets = self._collect_affected_assets(alert, analysis)
        iocs_summary = self._summarize_iocs(analysis)
        timeline_context = (
            f"Event reported at {alert.timestamp.isoformat()} via {alert.source_system} "
            f"(event_count={alert.event_count}, auth_success={alert.auth_success}). "
            f"Analysis score: {analysis.severity_score}/100 ({analysis.recommended_priority})."
        )

        prompt_context = {
            "alert_id": alert.alert_id,
            "title": alert.title,
            "threat_category": analysis.threat_category,
            "severity": analysis.severity.value,
            "severity_score": analysis.severity_score,
            "auth_success": alert.auth_success,
            "llm_summary": analysis.llm_summary,
            "key_findings": analysis.key_findings,
            "affected_assets": affected_assets,
            "iocs_summary": iocs_summary,
            "timeline_context": timeline_context,
            "grounded_procedures": playbook_retrieval.grounded_procedures,
            "citations": playbook_retrieval.citations,
        }

        default_escalation = analysis.severity in {
            SeverityLevel.HIGH,
            SeverityLevel.CRITICAL,
        } or bool(alert.auth_success)

        parsed: dict = {}
        try:
            raw_output = self.chain.invoke(
                {"context_json": json.dumps(prompt_context, indent=2)}
            )
            parsed = parse_json_response(raw_output)
        except Exception as exc:  # pragma: no cover - defensive fallback
            logger.warning("IncidentReportAgent LLM step fell back to structured template: %s", exc)

        actions: list[RecommendedAction] = []
        raw_actions = parsed.get("recommended_actions")
        if isinstance(raw_actions, list):
            for item in raw_actions:
                if isinstance(item, dict) and item.get("action"):
                    actions.append(
                        RecommendedAction(
                            phase=str(item.get("phase", "Containment")),
                            action=str(item["action"]),
                            source_reference=str(
                                item.get("source_reference")
                                or (
                                    playbook_retrieval.citations[0]
                                    if playbook_retrieval.citations
                                    else "SOC Standard Triage"
                                )
                            ),
                        )
                    )

        if not actions:
            for idx, proc in enumerate(playbook_retrieval.grounded_procedures[:5]):
                ref = (
                    playbook_retrieval.citations[idx % len(playbook_retrieval.citations)]
                    if playbook_retrieval.citations
                    else "SOC Standard Triage"
                )
                actions.append(
                    RecommendedAction(
                        phase="Immediate Containment" if idx < 2 else "Investigation & Recovery",
                        action=proc,
                        source_reference=ref,
                    )
                )

        if not actions:
            actions.append(
                RecommendedAction(
                    phase="Investigation",
                    action="Review raw telemetry and validate host/user activity in SIEM.",
                    source_reference="SOC Standard Triage",
                )
            )

        evidence_list = parsed.get("evidence_to_preserve")
        if not isinstance(evidence_list, list) or not evidence_list:
            evidence_list = [
                "Raw SIEM/EDR alert event and correlation identifiers",
                "Authentication, proxy, and firewall logs around incident timestamp",
                "Extracted IOCs and executed containment action records",
            ]

        report = IncidentReport(
            report_id=f"INC-{uuid4().hex[:8].upper()}",
            alert_id=alert.alert_id,
            executive_summary=str(
                parsed.get("executive_summary") or analysis.llm_summary
            ),
            threat_classification=analysis.threat_category,
            severity=analysis.severity,
            affected_assets=(
                [str(a) for a in parsed["affected_assets"]]
                if isinstance(parsed.get("affected_assets"), list) and parsed["affected_assets"]
                else affected_assets
            ),
            extracted_iocs_summary=(
                [str(i) for i in parsed["extracted_iocs_summary"]]
                if isinstance(parsed.get("extracted_iocs_summary"), list)
                and parsed["extracted_iocs_summary"]
                else iocs_summary
            ),
            timeline_and_context=str(
                parsed.get("timeline_and_context") or timeline_context
            ),
            recommended_actions=actions,
            escalation_required=bool(
                parsed.get("escalation_required", default_escalation)
            ),
            escalation_reason=str(
                parsed.get("escalation_reason")
                or (
                    f"Severity is {analysis.severity.value.upper()} ({analysis.severity_score}/100)."
                    if default_escalation
                    else "Handled at Tier 1 pending verification."
                )
            ),
            evidence_to_preserve=[str(e) for e in evidence_list],
            citations=playbook_retrieval.citations,
        )

        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        trace = AgentStepTrace(
            agent_name=self.name,
            role=self.role,
            started_at=started_at,
            duration_ms=duration_ms,
            status="completed",
            tools_used=[],
            output_summary=(
                f"Generated report {report.report_id} | "
                f"Actions: {len(report.recommended_actions)} | "
                f"Escalation: {report.escalation_required}"
            ),
        )
        return report, trace
