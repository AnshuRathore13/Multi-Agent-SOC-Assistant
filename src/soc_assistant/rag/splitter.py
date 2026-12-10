"""Section-aware Markdown and recursive text splitting for SOC playbooks."""

import re

from langchain_text_splitters import RecursiveCharacterTextSplitter

from soc_assistant.models.rag import PlaybookChunk
from soc_assistant.rag.loader import LoadedPlaybook

_SECTION_HEADER_RE = re.compile(r"^##\s+(.+)$", re.MULTILINE)
_MITRE_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")


class PlaybookSplitter:
    """Splits playbooks by Markdown section and recursive character boundaries."""

    def __init__(self, chunk_size: int = 700, chunk_overlap: int = 120) -> None:
        self.chunk_size = chunk_size
        self.chunk_overlap = chunk_overlap
        self._splitter = RecursiveCharacterTextSplitter(
            chunk_size=chunk_size,
            chunk_overlap=chunk_overlap,
            separators=["\n### ", "\n\n", "\n", ". ", " ", ""],
        )

    @staticmethod
    def _split_into_sections(content: str) -> list[tuple[str, str]]:
        """Split a playbook into (section_title, section_text) pairs."""
        matches = list(_SECTION_HEADER_RE.finditer(content))
        if not matches:
            return [("Overview", content)]

        sections: list[tuple[str, str]] = []
        intro = content[: matches[0].start()].strip()
        if intro:
            sections.append(("Overview & Metadata", intro))

        for i, match in enumerate(matches):
            section_title = match.group(1).strip()
            start = match.start()
            end = matches[i + 1].start() if i + 1 < len(matches) else len(content)
            body = content[start:end].strip()
            if body:
                sections.append((section_title, body))

        return sections

    def split_playbook(self, playbook: LoadedPlaybook) -> list[PlaybookChunk]:
        """Split a single LoadedPlaybook into metadata-enriched PlaybookChunks."""
        sections = self._split_into_sections(playbook.content)
        chunks: list[PlaybookChunk] = []
        chunk_counter = 0

        for section_title, section_body in sections:
            sub_texts = self._splitter.split_text(section_body)
            for sub_text in sub_texts:
                text = sub_text.strip()
                if not text:
                    continue
                chunk_mitre = list(
                    dict.fromkeys(
                        playbook.mitre_techniques + _MITRE_RE.findall(text)
                    )
                )
                chunks.append(
                    PlaybookChunk(
                        chunk_id=f"{playbook.playbook_id}::chunk-{chunk_counter:03d}",
                        playbook_id=playbook.playbook_id,
                        title=playbook.title,
                        section=section_title,
                        threat_category=playbook.threat_category,
                        source_file=playbook.source_file,
                        chunk_index=chunk_counter,
                        content=text,
                        mitre_techniques=chunk_mitre,
                    )
                )
                chunk_counter += 1

        return chunks

    def split_playbooks(self, playbooks: list[LoadedPlaybook]) -> list[PlaybookChunk]:
        """Split multiple playbooks into a flat list of PlaybookChunks."""
        all_chunks: list[PlaybookChunk] = []
        for playbook in playbooks:
            all_chunks.extend(self.split_playbook(playbook))
        return all_chunks
