"""Alert Analysis Agent: validates telemetry, runs IOC/severity tools, and summarizes findings."""

from datetime import datetime, timezone
import json
import logging
import time

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.output_parsers import StrOutputParser

from soc_assistant.agents.prompts import ALERT_ANALYSIS_PROMPT
from soc_assistant.agents.tools import (
    get_severity_rubric,
    inspect_alert_indicators,
    parse_json_response,
)
from soc_assistant.models.alert import AlertAnalysis, SecurityAlertInput
from soc_assistant.models.report import AgentStepTrace
from soc_assistant.security.processor import SecurityAlertProcessor

logger = logging.getLogger(__name__)


class AlertAnalysisAgent:
    """Specialized LangChain agent responsible for threat triage and indicator analysis."""

    name = "AlertAnalysisAgent"
    role = "Security Alert Triage & Indicator Extraction"

    def __init__(
        self,
        chat_model: BaseChatModel,
        processor: SecurityAlertProcessor | None = None,
    ) -> None:
        self.chat_model = chat_model
        self.processor = processor or SecurityAlertProcessor()
        self.chain = ALERT_ANALYSIS_PROMPT | self.chat_model | StrOutputParser()

    def run(self, alert: SecurityAlertInput) -> tuple[AlertAnalysis, AgentStepTrace]:
        """Analyze an incoming alert and return AlertAnalysis plus execution trace."""
        started_at = datetime.now(timezone.utc)
        t0 = time.perf_counter()
        tools_used: list[str] = []

        # 1. Deterministic validation, IOC extraction, threat classification, severity scoring
        pre_ctx = self.processor.process(alert)

        # 2. Invoke LangChain tools for auditable IOC verification & severity rubric lookup
        ioc_tool_output = inspect_alert_indicators.invoke(
            {
                "title": alert.title,
                "description": alert.description,
                "raw_log": alert.raw_log or "",
                "source_ip": alert.source_ip or "",
                "destination_ip": alert.destination_ip or "",
            }
        )
        tools_used.append("inspect_alert_indicators")

        rubric_output = get_severity_rubric.invoke({})
        tools_used.append("get_severity_rubric")

        # 3. Synthesize findings using LangChain prompt -> chat_model -> parser
        prompt_context = {
            "alert_id": alert.alert_id,
            "title": alert.title,
            "description": alert.description,
            "source_system": alert.source_system,
            "threat_category": pre_ctx.classification.threat_category,
            "threat_confidence": pre_ctx.classification.confidence,
            "severity": pre_ctx.severity_evaluation.severity.value,
            "severity_score": pre_ctx.severity_evaluation.score,
            "recommended_priority": pre_ctx.severity_evaluation.recommended_priority,
            "severity_criteria": [c.model_dump() for c in pre_ctx.severity_evaluation.criteria],
            "public_ips": pre_ctx.indicators.public_ips,
            "private_ips": pre_ctx.indicators.private_ips,
            "usernames": pre_ctx.indicators.usernames,
            "hostnames": pre_ctx.indicators.hostnames,
            "mitre_techniques": pre_ctx.indicators.mitre_techniques,
            "deterministic_findings": pre_ctx.deterministic_findings,
            "ioc_tool_summary": ioc_tool_output,
            "severity_rubric_thresholds": rubric_output.get("thresholds", {}),
        }

        llm_summary = (
            f"Alert {alert.alert_id} classified as {pre_ctx.classification.threat_category} "
            f"with {pre_ctx.severity_evaluation.severity.value.upper()} severity "
            f"({pre_ctx.severity_evaluation.score}/100)."
        )
        extra_findings: list[str] = []

        try:
            raw_output = self.chain.invoke(
                {"context_json": json.dumps(prompt_context, indent=2)}
            )
            parsed = parse_json_response(raw_output)
            if isinstance(parsed.get("llm_summary"), str) and parsed["llm_summary"].strip():
                llm_summary = parsed["llm_summary"].strip()
            if isinstance(parsed.get("additional_findings"), list):
                extra_findings = [str(item).strip() for item in parsed["additional_findings"] if str(item).strip()]
        except Exception as exc:  # pragma: no cover - defensive fallback
            logger.warning("AlertAnalysisAgent LLM step fell back to deterministic summary: %s", exc)

        analysis = self.processor.build_alert_analysis(
            context=pre_ctx,
            llm_summary=llm_summary,
            extra_findings=extra_findings,
        )

        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        trace = AgentStepTrace(
            agent_name=self.name,
            role=self.role,
            started_at=started_at,
            duration_ms=duration_ms,
            status="completed",
            tools_used=tools_used,
            output_summary=(
                f"Classified as {analysis.threat_category} | "
                f"Severity: {analysis.severity.value} ({analysis.severity_score}/100)"
            ),
        )
        return analysis, trace
