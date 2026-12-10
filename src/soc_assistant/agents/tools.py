"""LangChain tools and JSON parsing helpers used by SOC agents."""

import json
import re
from typing import Any

from langchain_core.tools import BaseTool, tool

from soc_assistant.models.alert import SecurityAlertInput
from soc_assistant.rag.pipeline import PlaybookRAGPipeline
from soc_assistant.security.indicators import extract_indicators


def parse_json_response(raw_text: str) -> dict[str, Any]:
    """Parse JSON from an LLM output, stripping optional Markdown code fences."""
    cleaned = raw_text.strip()
    fence_match = re.search(r"```(?:json)?\s*(\{.*\})\s*```", cleaned, re.DOTALL)
    if fence_match:
        cleaned = fence_match.group(1).strip()
    try:
        parsed = json.loads(cleaned)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


@tool
def inspect_alert_indicators(
    title: str,
    description: str,
    raw_log: str = "",
    source_ip: str = "",
    destination_ip: str = "",
) -> dict[str, Any]:
    """Extract and summarize IP, domain, URL, hash, CVE, and MITRE IOCs from alert text."""
    alert = SecurityAlertInput(
        title=title or "Indicator Inspection",
        description=description or "Inspecting alert indicators",
        raw_log=raw_log or None,
        source_ip=source_ip or None,
        destination_ip=destination_ip or None,
    )
    indicators = extract_indicators(alert)
    return {
        "public_ips": indicators.public_ips,
        "private_ips": indicators.private_ips,
        "domains": indicators.domains,
        "urls": indicators.urls,
        "emails": indicators.emails,
        "file_hashes": indicators.file_hashes,
        "cves": indicators.cves,
        "mitre_techniques": indicators.mitre_techniques,
    }


@tool
def get_severity_rubric() -> dict[str, Any]:
    """Return the transparent SOC severity scoring rubric and priority thresholds."""
    return {
        "scale": "0-100",
        "thresholds": {
            "critical": {"min_score": 75, "priority": "P1 - Immediate"},
            "high": {"min_score": 50, "priority": "P2 - Urgent"},
            "medium": {"min_score": 25, "priority": "P3 - High"},
            "low": {"min_score": 0, "priority": "P4 - Standard"},
        },
        "criteria_weights": {
            "threat_category_baseline": "20-38 points",
            "authentication_succeeded": "25 points",
            "privileged_or_sensitive_account": "15 points",
            "high_event_volume": "8-15 points",
            "large_or_massive_data_transfer": "15-25 points",
            "high_risk_execution_indicators": "22 points",
            "critical_asset_targeted": "12 points",
            "external_public_ip_present": "8 points",
        },
    }


def create_playbook_search_tool(rag_pipeline: PlaybookRAGPipeline) -> BaseTool:
    """Create a LangChain @tool bound to the configured PlaybookRAGPipeline."""

    @tool
    def search_soc_playbooks(
        query: str,
        threat_category: str = "",
        top_k: int = 4,
    ) -> list[dict[str, Any]]:
        """Retrieve relevant SOC incident-response playbook sections from the vector store."""
        docs = rag_pipeline.retrieve(
            query=query,
            threat_category=threat_category or None,
            top_k=top_k,
        )
        return [
            {
                "chunk_id": doc.chunk_id,
                "playbook_id": doc.playbook_id,
                "title": doc.title,
                "section": doc.section,
                "source_file": doc.source_file,
                "threat_category": doc.threat_category,
                "score": doc.score,
                "content": doc.content,
            }
            for doc in docs
        ]

    return search_soc_playbooks
