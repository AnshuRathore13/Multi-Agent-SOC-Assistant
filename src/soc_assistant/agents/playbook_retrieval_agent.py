"""Playbook Retrieval Agent: queries RAG pipeline and grounds response steps in citations."""

from datetime import datetime, timezone
import json
import logging
import time

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.output_parsers import StrOutputParser

from soc_assistant.agents.prompts import PLAYBOOK_RETRIEVAL_PROMPT
from soc_assistant.agents.tools import create_playbook_search_tool, parse_json_response
from soc_assistant.models.alert import AlertAnalysis, SecurityAlertInput
from soc_assistant.models.rag import PlaybookRetrievalResult, RetrievedDocument
from soc_assistant.models.report import AgentStepTrace
from soc_assistant.rag.pipeline import PlaybookRAGPipeline

logger = logging.getLogger(__name__)


class PlaybookRetrievalAgent:
    """Specialized LangChain agent responsible for RAG-grounded playbook retrieval."""

    name = "PlaybookRetrievalAgent"
    role = "Incident-Response Playbook Retrieval & Grounding"

    def __init__(
        self,
        chat_model: BaseChatModel,
        rag_pipeline: PlaybookRAGPipeline,
    ) -> None:
        self.chat_model = chat_model
        self.rag_pipeline = rag_pipeline
        self.search_tool = create_playbook_search_tool(rag_pipeline)
        self.chain = PLAYBOOK_RETRIEVAL_PROMPT | self.chat_model | StrOutputParser()

    @staticmethod
    def build_search_query(alert: SecurityAlertInput, analysis: AlertAnalysis) -> str:
        """Build a focused semantic query combining threat category, MITRE IDs, and alert details."""
        mitre = ", ".join(analysis.indicators.mitre_techniques[:5])
        parts = [
            f"Threat category: {analysis.threat_category.replace('_', ' ')}",
            f"Alert: {alert.title}",
            f"Severity: {analysis.severity.value}",
            f"Details: {alert.description[:300]}",
        ]
        if mitre:
            parts.append(f"MITRE ATT&CK: {mitre}")
        parts.append("containment triage eradication escalation procedures")
        return " | ".join(parts)

    def run(
        self,
        alert: SecurityAlertInput,
        analysis: AlertAnalysis,
    ) -> tuple[PlaybookRetrievalResult, AgentStepTrace]:
        """Retrieve relevant playbook sections and synthesize grounded procedures."""
        started_at = datetime.now(timezone.utc)
        t0 = time.perf_counter()

        query = self.build_search_query(alert, analysis)
        raw_docs = self.search_tool.invoke(
            {
                "query": query,
                "threat_category": analysis.threat_category,
                "top_k": self.rag_pipeline.settings.rag_top_k,
            }
        )

        retrieved_docs = [
            RetrievedDocument(
                chunk_id=d["chunk_id"],
                playbook_id=d["playbook_id"],
                title=d["title"],
                section=d["section"],
                source_file=d["source_file"],
                threat_category=d["threat_category"],
                content=d["content"],
                score=d["score"],
            )
            for d in raw_docs
        ]
        citations = self.rag_pipeline.format_citations(retrieved_docs)

        prompt_context = {
            "alert_id": alert.alert_id,
            "threat_category": analysis.threat_category,
            "severity": analysis.severity.value,
            "retrieved_documents": [
                {
                    "playbook_id": doc.playbook_id,
                    "source_file": doc.source_file,
                    "section": doc.section,
                    "score": doc.score,
                    "content": doc.content,
                }
                for doc in retrieved_docs
            ],
        }

        grounded_procedures: list[str] = []
        rag_summary = (
            f"Retrieved {len(retrieved_docs)} playbook section(s) from "
            f"{self.rag_pipeline.backend_name}."
        )

        try:
            raw_output = self.chain.invoke(
                {"context_json": json.dumps(prompt_context, indent=2)}
            )
            parsed = parse_json_response(raw_output)
            if isinstance(parsed.get("grounded_procedures"), list):
                grounded_procedures = [
                    str(item).strip()
                    for item in parsed["grounded_procedures"]
                    if str(item).strip()
                ]
            if isinstance(parsed.get("rag_summary"), str) and parsed["rag_summary"].strip():
                rag_summary = parsed["rag_summary"].strip()
        except Exception as exc:  # pragma: no cover - defensive fallback
            logger.warning("PlaybookRetrievalAgent LLM step fell back to direct excerpts: %s", exc)

        if not grounded_procedures and retrieved_docs:
            for doc in retrieved_docs[:3]:
                snippet = doc.content.splitlines()[0].strip("# ").strip()
                grounded_procedures.append(
                    f"{snippet} [{doc.playbook_id} | {doc.source_file} | {doc.section}]"
                )

        result = PlaybookRetrievalResult(
            query=query,
            retrieved_documents=retrieved_docs,
            grounded_procedures=grounded_procedures,
            citations=citations,
            retrieval_backend=self.rag_pipeline.backend_name,
            rag_summary=rag_summary,
        )

        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        trace = AgentStepTrace(
            agent_name=self.name,
            role=self.role,
            started_at=started_at,
            duration_ms=duration_ms,
            status="completed",
            tools_used=["search_soc_playbooks"],
            output_summary=(
                f"Retrieved {len(retrieved_docs)} chunks; "
                f"{len(citations)} unique playbook citations"
            ),
        )
        return result, trace
