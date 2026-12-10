"""Playbook document loader and text cleaner for the SOC RAG pipeline."""

from dataclasses import dataclass
import logging
from pathlib import Path
import re

logger = logging.getLogger(__name__)

_PLAYBOOK_ID_RE = re.compile(r"\*\*Playbook ID:\*\*\s*([A-Z0-9-]+)", re.IGNORECASE)
_CATEGORY_LINE_RE = re.compile(r"\*\*Threat Category:\*\*\s*(.+)", re.IGNORECASE)
_MITRE_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")

_FILENAME_CATEGORY_MAP = {
    "brute_force": "brute_force",
    "phishing": "phishing",
    "malware": "malware",
    "suspicious_login": "suspicious_login",
    "data_exfiltration": "data_exfiltration",
}


@dataclass(frozen=True)
class LoadedPlaybook:
    """Normalized playbook document with extracted metadata."""

    playbook_id: str
    title: str
    threat_category: str
    source_file: str
    mitre_techniques: list[str]
    content: str


class PlaybookLoader:
    """Loads and cleans Markdown incident-response playbooks from disk."""

    def __init__(self, playbooks_dir: Path) -> None:
        self.playbooks_dir = playbooks_dir

    @staticmethod
    def clean_text(raw_text: str) -> str:
        """Normalize line endings, trailing whitespace, and excessive blank lines."""
        normalized = raw_text.replace("\r\n", "\n").replace("\r", "\n")
        lines = [line.rstrip() for line in normalized.splitlines()]
        cleaned = "\n".join(lines)
        cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
        return cleaned

    @staticmethod
    def _infer_category(filename: str, content: str) -> str:
        lower_name = filename.lower()
        for key, category in _FILENAME_CATEGORY_MAP.items():
            if key in lower_name:
                return category

        match = _CATEGORY_LINE_RE.search(content)
        if match:
            raw_cat = match.group(1).lower()
            for key, category in _FILENAME_CATEGORY_MAP.items():
                if key.replace("_", " ") in raw_cat or key.replace("_", "-") in raw_cat:
                    return category
        return "general_security"

    @staticmethod
    def _extract_title(content: str, fallback_stem: str) -> str:
        for line in content.splitlines():
            stripped = line.strip()
            if stripped.startswith("# "):
                return stripped.lstrip("# ").strip()
        return fallback_stem.replace("_", " ").title()

    def load_all(self) -> list[LoadedPlaybook]:
        """Load all Markdown playbooks from the configured playbooks directory."""
        if not self.playbooks_dir.exists():
            raise FileNotFoundError(
                f"Playbooks directory does not exist: {self.playbooks_dir}"
            )

        files = sorted(self.playbooks_dir.glob("*.md"))
        if not files:
            raise ValueError(f"No Markdown playbooks found in {self.playbooks_dir}")

        playbooks: list[LoadedPlaybook] = []
        for idx, file_path in enumerate(files, start=1):
            raw = file_path.read_text(encoding="utf-8")
            cleaned = self.clean_text(raw)
            id_match = _PLAYBOOK_ID_RE.search(cleaned)
            playbook_id = id_match.group(1).strip() if id_match else f"PB-AUTO-{idx:03d}"
            title = self._extract_title(cleaned, file_path.stem)
            category = self._infer_category(file_path.name, cleaned)
            mitre = list(dict.fromkeys(_MITRE_RE.findall(cleaned)))

            relative_source = (
                f"{self.playbooks_dir.name}/{file_path.name}"
                if self.playbooks_dir.name
                else file_path.name
            )
            playbooks.append(
                LoadedPlaybook(
                    playbook_id=playbook_id,
                    title=title,
                    threat_category=category,
                    source_file=relative_source,
                    mitre_techniques=mitre,
                    content=cleaned,
                )
            )
            logger.debug(
                "Loaded playbook %s (%s) from %s",
                playbook_id,
                category,
                relative_source,
            )

        logger.info("Loaded %d SOC playbooks from %s", len(playbooks), self.playbooks_dir)
        return playbooks
