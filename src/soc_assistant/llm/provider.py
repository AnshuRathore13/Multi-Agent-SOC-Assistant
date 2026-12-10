"""LLM and Embedding provider factory with OpenAI, Azure OpenAI, and local LangChain fallbacks."""

import hashlib
import json
import logging
import re
from typing import Any

from langchain_core.callbacks import CallbackManagerForLLMRun
from langchain_core.embeddings import Embeddings
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_openai import (
    AzureChatOpenAI,
    AzureOpenAIEmbeddings,
    ChatOpenAI,
    OpenAIEmbeddings,
)
import numpy as np
from pydantic import Field

from soc_assistant.config import Settings

logger = logging.getLogger(__name__)

_TOKEN_RE = re.compile(r"[a-z0-9_.-]+")

# Weighted SOC domain concepts help local deterministic embeddings capture semantic similarity
_SOC_SYNONYM_GROUPS: dict[str, tuple[str, ...]] = {
    "concept_brute_force": (
        "brute",
        "force",
        "4625",
        "failed",
        "password",
        "lockout",
        "stuffing",
        "spray",
        "ssh",
        "rdp",
    ),
    "concept_phishing": (
        "phishing",
        "spearphishing",
        "email",
        "spf",
        "dkim",
        "dmarc",
        "spoof",
        "attachment",
        "inbox",
        "mailbox",
    ),
    "concept_malware": (
        "malware",
        "ransomware",
        "trojan",
        "edr",
        "powershell",
        "encodedcommand",
        "lsass",
        "mimikatz",
        "vssadmin",
        "beacon",
        "c2",
        "isolate",
    ),
    "concept_suspicious_login": (
        "impossible",
        "travel",
        "anomalous",
        "login",
        "sign-in",
        "mfa",
        "fatigue",
        "tor",
        "token",
        "session",
        "idp",
    ),
    "concept_data_exfiltration": (
        "exfiltration",
        "dlp",
        "transfer",
        "upload",
        "rclone",
        "archive",
        "staging",
        "pii",
        "tunneling",
        "bucket",
    ),
}


class LocalDeterministicEmbeddings(Embeddings):
    """Offline LangChain Embeddings implementation using hashed unigrams, bigrams, and SOC concepts."""

    def __init__(self, dimension: int = 1536) -> None:
        self.dimension = dimension

    def _embed_text(self, text: str) -> list[float]:
        vec = np.zeros(self.dimension, dtype=np.float32)
        tokens = _TOKEN_RE.findall(text.lower())
        if not tokens:
            vec[0] = 1.0
            return vec.tolist()

        features: list[tuple[str, float]] = []
        for token in tokens:
            features.append((f"uni:{token}", 1.0))

        for i in range(len(tokens) - 1):
            features.append((f"bi:{tokens[i]}_{tokens[i + 1]}", 1.25))

        token_set = set(tokens)
        for concept, terms in _SOC_SYNONYM_GROUPS.items():
            overlap = sum(1 for t in terms if t in token_set)
            if overlap > 0:
                features.append((concept, 2.0 * min(overlap, 4)))

        for feat, weight in features:
            digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
            idx = int.from_bytes(digest[:4], "little") % self.dimension
            sign = 1.0 if (digest[4] & 1) == 0 else -1.0
            vec[idx] += sign * weight

        norm = float(np.linalg.norm(vec))
        if norm > 0.0:
            vec /= norm
        return vec.tolist()

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        """Embed a batch of documents into normalized dense vectors."""
        return [self._embed_text(text) for text in texts]

    def embed_query(self, text: str) -> list[float]:
        """Embed a single query string."""
        return self._embed_text(text)


class LocalSOCChatModel(BaseChatModel):
    """Deterministic LangChain BaseChatModel fallback for offline/local execution.

    Parses structured prompt context supplied by each SOC agent and returns grounded
    JSON responses without fabricating external facts.
    """

    model_name: str = Field(default="local-soc-deterministic-v1")

    @property
    def _llm_type(self) -> str:
        return "local-soc-chat"

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: CallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        system_text = ""
        human_text = ""
        for msg in messages:
            if msg.type == "system":
                system_text += str(msg.content) + "\n"
            elif msg.type == "human":
                human_text += str(msg.content) + "\n"

        payload = self._build_grounded_response(system_text, human_text)
        ai_message = AIMessage(content=json.dumps(payload, indent=2))
        return ChatResult(generations=[ChatGeneration(message=ai_message)])

    def _extract_json_block(self, text: str) -> dict[str, Any]:
        """Extract JSON object embedded in human prompt if present."""
        match = re.search(r"```json\s*(\{.*?\})\s*```", text, re.DOTALL)
        if not match:
            return {}
        try:
            parsed = json.loads(match.group(1))
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}

    def _build_grounded_response(self, system_text: str, human_text: str) -> dict[str, Any]:
        sys_lower = system_text.lower()
        ctx = self._extract_json_block(human_text)

        if "alert analysis agent" in sys_lower:
            alert_id = ctx.get("alert_id", "UNKNOWN")
            category = ctx.get("threat_category", "general_security_anomaly")
            severity = str(ctx.get("severity", "medium")).upper()
            score = ctx.get("severity_score", 0)
            source_system = ctx.get("source_system", "SIEM")
            public_ips = ctx.get("public_ips", [])
            usernames = ctx.get("usernames", [])
            hostnames = ctx.get("hostnames", [])
            findings = ctx.get("deterministic_findings", [])

            summary_parts = [
                f"Alert {alert_id} from {source_system} is classified as {category} "
                f"with {severity} severity (score {score}/100)."
            ]
            if usernames:
                summary_parts.append(f"Involved account(s): {', '.join(usernames)}.")
            if hostnames:
                summary_parts.append(f"Targeted host(s): {', '.join(hostnames)}.")
            if public_ips:
                summary_parts.append(f"External IP(s): {', '.join(public_ips)}.")

            return {
                "llm_summary": " ".join(summary_parts),
                "additional_findings": findings[:3]
                if findings
                else ["Deterministic pre-analysis verified alert telemetry."],
            }

        if "playbook retrieval agent" in sys_lower:
            docs = ctx.get("retrieved_documents", [])
            category = ctx.get("threat_category", "general_security_anomaly")
            procedures: list[str] = []
            citations: list[str] = []
            for doc in docs:
                source_ref = (
                    f"{doc.get('playbook_id', 'PB')} | {doc.get('source_file', '')} | "
                    f"{doc.get('section', 'General')}"
                )
                if source_ref not in citations:
                    citations.append(source_ref)
                content = str(doc.get("content", ""))
                for line in content.splitlines():
                    cleaned = line.strip(" -*0123456789.")
                    if len(cleaned) >= 25 and not cleaned.startswith("#"):
                        procedures.append(f"{cleaned} [{source_ref}]")
                        if len(procedures) >= 6:
                            break
                if len(procedures) >= 6:
                    break

            rag_summary = (
                f"Retrieved {len(docs)} playbook section(s) relevant to '{category}' "
                f"across {len(citations)} cited source reference(s)."
            )
            return {
                "grounded_procedures": procedures,
                "rag_summary": rag_summary,
            }

        if "incident report agent" in sys_lower:
            alert_id = ctx.get("alert_id", "UNKNOWN")
            category = ctx.get("threat_category", "general_security_anomaly")
            severity = str(ctx.get("severity", "medium")).lower()
            severity_score = int(ctx.get("severity_score", 0))
            auth_success = ctx.get("auth_success")
            affected_assets = ctx.get("affected_assets", [])
            iocs = ctx.get("iocs_summary", [])
            procedures = ctx.get("grounded_procedures", [])
            citations = ctx.get("citations", [])

            escalation_required = severity in {"high", "critical"} or bool(auth_success)
            escalation_reason = (
                f"Severity is {severity.upper()} (score {severity_score}/100)"
                + (" with confirmed successful suspicious authentication." if auth_success else ".")
                if escalation_required
                else "Alert remains within Tier 1 SOC handling thresholds; monitor and close after verification."
            )

            actions = []
            for idx, proc in enumerate(procedures[:6]):
                phase = (
                    "Immediate Containment"
                    if idx < 2
                    else ("Investigation" if idx < 4 else "Eradication & Recovery")
                )
                ref = citations[idx % len(citations)] if citations else "SOC Standard Triage"
                actions.append(
                    {
                        "phase": phase,
                        "action": proc,
                        "source_reference": ref,
                    }
                )
            if not actions:
                actions.append(
                    {
                        "phase": "Investigation",
                        "action": "Validate alert telemetry in SIEM/EDR and verify host and identity logs.",
                        "source_reference": citations[0] if citations else "SOC Standard Triage",
                    }
                )

            return {
                "executive_summary": (
                    f"Security alert {alert_id} indicates a {category.replace('_', ' ')} incident "
                    f"assessed at {severity.upper()} severity ({severity_score}/100). "
                    f"Response recommendations are grounded in {len(citations)} retrieved playbook reference(s)."
                ),
                "timeline_and_context": ctx.get(
                    "timeline_context",
                    "Alert ingested, IOCs extracted, severity scored transparently, and playbooks retrieved.",
                ),
                "recommended_actions": actions,
                "escalation_required": escalation_required,
                "escalation_reason": escalation_reason,
                "evidence_to_preserve": [
                    "Raw SIEM/EDR/IdP alert payload and correlation IDs",
                    "Authentication, proxy, and firewall logs (+/- 30 minutes around event)",
                    "Extracted IOCs (IPs, domains, URLs, file hashes) and containment change records",
                ],
                "affected_assets": affected_assets,
                "extracted_iocs_summary": iocs,
            }

        return {"message": "Processed request with local deterministic SOC chat model."}


def create_embeddings(settings: Settings) -> Embeddings:
    """Create the configured LangChain Embeddings implementation."""
    provider = settings.effective_llm_provider
    if provider == "openai":
        logger.info("Using OpenAIEmbeddings (%s)", settings.openai_embedding_model)
        return OpenAIEmbeddings(
            api_key=settings.openai_api_key,
            model=settings.openai_embedding_model,
            dimensions=settings.embedding_dimension,
        )
    if provider == "azure_openai":
        deployment = (
            settings.azure_openai_embedding_deployment
            or settings.openai_embedding_model
        )
        logger.info("Using AzureOpenAIEmbeddings (deployment=%s)", deployment)
        return AzureOpenAIEmbeddings(
            api_key=settings.azure_openai_api_key,
            azure_endpoint=settings.azure_openai_endpoint,
            api_version=settings.azure_openai_api_version,
            azure_deployment=deployment,
        )

    logger.info(
        "Using LocalDeterministicEmbeddings (dimension=%d)",
        settings.embedding_dimension,
    )
    return LocalDeterministicEmbeddings(dimension=settings.embedding_dimension)


def create_chat_model(settings: Settings) -> BaseChatModel:
    """Create the configured LangChain ChatModel implementation."""
    provider = settings.effective_llm_provider
    if provider == "openai":
        logger.info("Using ChatOpenAI (%s)", settings.openai_chat_model)
        return ChatOpenAI(
            api_key=settings.openai_api_key,
            model=settings.openai_chat_model,
            temperature=settings.openai_temperature,
        )
    if provider == "azure_openai":
        logger.info(
            "Using AzureChatOpenAI (deployment=%s)",
            settings.azure_openai_chat_deployment,
        )
        return AzureChatOpenAI(
            api_key=settings.azure_openai_api_key,
            azure_endpoint=settings.azure_openai_endpoint,
            api_version=settings.azure_openai_api_version,
            azure_deployment=settings.azure_openai_chat_deployment,
            temperature=settings.openai_temperature,
        )

    logger.info("Using LocalSOCChatModel (offline deterministic LangChain BaseChatModel)")
    return LocalSOCChatModel()
