"""SOC Multi-Agent Orchestrator coordinating alert analysis, RAG retrieval, and reporting."""

from dataclasses import dataclass, field
import logging
import time

from langchain_core.language_models.chat_models import BaseChatModel

from soc_assistant.agents.alert_analysis_agent import AlertAnalysisAgent
from soc_assistant.agents.incident_report_agent import IncidentReportAgent
from soc_assistant.agents.playbook_retrieval_agent import PlaybookRetrievalAgent
from soc_assistant.config import Settings
from soc_assistant.models.alert import AlertAnalysis, SecurityAlertInput
from soc_assistant.models.rag import PlaybookRetrievalResult
from soc_assistant.models.report import (
    AgentStepTrace,
    AnalyzeAlertResponse,
    IncidentReport,
)
from soc_assistant.rag.pipeline import PlaybookRAGPipeline

logger = logging.getLogger(__name__)


@dataclass
class SOCInvestigationState:
    """Shared state passed sequentially across specialized SOC agents."""

    alert: SecurityAlertInput
    analysis: AlertAnalysis | None = None
    playbook_retrieval: PlaybookRetrievalResult | None = None
    incident_report: IncidentReport | None = None
    traces: list[AgentStepTrace] = field(default_factory=list)


class SOCOrchestrator:
    """Coordinates execution of the specialized SOC multi-agent workflow."""

    def __init__(
        self,
        settings: Settings,
        chat_model: BaseChatModel,
        rag_pipeline: PlaybookRAGPipeline,
    ) -> None:
        self.settings = settings
        self.chat_model = chat_model
        self.rag_pipeline = rag_pipeline
        self.alert_agent = AlertAnalysisAgent(chat_model=chat_model)
        self.playbook_agent = PlaybookRetrievalAgent(
            chat_model=chat_model,
            rag_pipeline=rag_pipeline,
        )
        self.report_agent = IncidentReportAgent(chat_model=chat_model)

    def analyze_alert(self, alert: SecurityAlertInput) -> AnalyzeAlertResponse:
        """Execute the full multi-agent pipeline for a security alert."""
        t0 = time.perf_counter()
        state = SOCInvestigationState(alert=alert)
        logger.info("Starting multi-agent SOC investigation for alert %s", alert.alert_id)

        # Stage 1: Alert Analysis Agent
        analysis, analysis_trace = self.alert_agent.run(state.alert)
        state.analysis = analysis
        state.traces.append(analysis_trace)
        logger.info(
            "Stage 1 complete (%s): category=%s severity=%s",
            analysis_trace.agent_name,
            analysis.threat_category,
            analysis.severity.value,
        )

        # Stage 2: Playbook Retrieval Agent (RAG)
        retrieval, retrieval_trace = self.playbook_agent.run(
            alert=state.alert,
            analysis=state.analysis,
        )
        state.playbook_retrieval = retrieval
        state.traces.append(retrieval_trace)
        logger.info(
            "Stage 2 complete (%s): docs=%d citations=%d",
            retrieval_trace.agent_name,
            len(retrieval.retrieved_documents),
            len(retrieval.citations),
        )

        # Stage 3: Incident Report Agent
        report, report_trace = self.report_agent.run(
            alert=state.alert,
            analysis=state.analysis,
            playbook_retrieval=state.playbook_retrieval,
        )
        state.incident_report = report
        state.traces.append(report_trace)
        logger.info(
            "Stage 3 complete (%s): report_id=%s escalation=%s",
            report_trace.agent_name,
            report.report_id,
            report.escalation_required,
        )

        total_duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return AnalyzeAlertResponse(
            alert=state.alert,
            analysis=state.analysis,
            playbook_retrieval=state.playbook_retrieval,
            incident_report=state.incident_report,
            agent_traces=state.traces,
            execution_mode={
                "llm_provider": self.settings.effective_llm_provider,
                "vector_store_provider": self.settings.effective_vector_store_provider,
            },
            total_duration_ms=total_duration_ms,
        )
