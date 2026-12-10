"""Tests for the LangChain multi-agent workflow and SOCOrchestrator."""

import json
from typing import Any

from langchain_core.callbacks import CallbackManagerForLLMRun
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from soc_assistant.agents.orchestrator import SOCOrchestrator
from soc_assistant.config import Settings
from soc_assistant.llm.provider import LocalDeterministicEmbeddings, LocalSOCChatModel
from soc_assistant.models.alert import SecurityAlertInput, SeverityLevel
from soc_assistant.rag.pipeline import PlaybookRAGPipeline
from soc_assistant.rag.vector_store import LocalInMemoryVectorStore


class MockScriptedChatModel(BaseChatModel):
    """Custom LangChain BaseChatModel stub verifying prompt-to-agent JSON contracts."""

    @property
    def _llm_type(self) -> str:
        return "mock-scripted-chat"

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: CallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        sys_msg = str(messages[0].content).lower()
        if "alert analysis agent" in sys_msg:
            content = json.dumps(
                {
                    "llm_summary": "Mocked LLM verified malware execution on prod-db-02.",
                    "additional_findings": ["LSASS memory access indicates credential dumping."],
                }
            )
        elif "playbook retrieval agent" in sys_msg:
            content = json.dumps(
                {
                    "grounded_procedures": [
                        "Isolate host via EDR immediately [PB-SOC-003 | playbooks/03_malware_detection.md | 4. Containment Procedures]"
                    ],
                    "rag_summary": "Mocked RAG grounded procedures from PB-SOC-003.",
                }
            )
        else:
            content = json.dumps(
                {
                    "executive_summary": "Critical malware incident confirmed on prod-db-02.",
                    "timeline_and_context": "EDR flagged PowerShell encoded command and LSASS access.",
                    "recommended_actions": [
                        {
                            "phase": "Immediate Containment",
                            "action": "Network-isolate prod-db-02 via EDR.",
                            "source_reference": "PB-SOC-003 | playbooks/03_malware_detection.md | 4. Containment Procedures",
                        }
                    ],
                    "escalation_required": True,
                    "escalation_reason": "Critical severity with credential dumping indicators.",
                    "evidence_to_preserve": ["Memory dump", "EDR process tree"],
                    "affected_assets": ["Host: prod-db-02", "Account: svc_backup"],
                    "extracted_iocs_summary": ["Public IP: 198.51.100.88"],
                }
            )
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=content))])


def test_orchestrator_runs_all_three_agents_with_local_llm(
    test_settings: Settings,
    brute_force_alert: SecurityAlertInput,
) -> None:
    embeddings = LocalDeterministicEmbeddings(dimension=test_settings.embedding_dimension)
    rag = PlaybookRAGPipeline(
        settings=test_settings,
        embeddings=embeddings,
        vector_store=LocalInMemoryVectorStore(),
    )
    rag.index_playbooks()

    orchestrator = SOCOrchestrator(
        settings=test_settings,
        chat_model=LocalSOCChatModel(),
        rag_pipeline=rag,
    )
    response = orchestrator.analyze_alert(brute_force_alert)

    assert response.analysis.threat_category == "brute_force"
    assert response.analysis.severity == SeverityLevel.CRITICAL
    assert len(response.playbook_retrieval.retrieved_documents) >= 1
    assert any("PB-SOC-001" in c for c in response.incident_report.citations)
    assert response.incident_report.escalation_required is True
    assert len(response.agent_traces) == 3
    assert [t.agent_name for t in response.agent_traces] == [
        "AlertAnalysisAgent",
        "PlaybookRetrievalAgent",
        "IncidentReportAgent",
    ]
    assert "inspect_alert_indicators" in response.agent_traces[0].tools_used
    assert "search_soc_playbooks" in response.agent_traces[1].tools_used


def test_orchestrator_works_with_custom_chat_model(
    test_settings: Settings,
    malware_alert: SecurityAlertInput,
) -> None:
    embeddings = LocalDeterministicEmbeddings(dimension=test_settings.embedding_dimension)
    rag = PlaybookRAGPipeline(
        settings=test_settings,
        embeddings=embeddings,
        vector_store=LocalInMemoryVectorStore(),
    )
    rag.index_playbooks()

    orchestrator = SOCOrchestrator(
        settings=test_settings,
        chat_model=MockScriptedChatModel(),
        rag_pipeline=rag,
    )
    response = orchestrator.analyze_alert(malware_alert)

    assert "Mocked LLM verified malware execution" in response.analysis.llm_summary
    assert "LSASS memory access indicates credential dumping." in response.analysis.key_findings
    assert response.incident_report.executive_summary == "Critical malware incident confirmed on prod-db-02."
    assert response.incident_report.recommended_actions[0].phase == "Immediate Containment"
