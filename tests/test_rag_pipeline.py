"""Tests for playbook loading, chunking, embeddings, Pinecone adapter, and RAG retrieval."""

from pathlib import Path
from unittest.mock import MagicMock, patch

from soc_assistant.config import Settings
from soc_assistant.llm.provider import LocalDeterministicEmbeddings
from soc_assistant.rag.loader import PlaybookLoader
from soc_assistant.rag.pipeline import PlaybookRAGPipeline
from soc_assistant.rag.splitter import PlaybookSplitter
from soc_assistant.rag.vector_store import LocalInMemoryVectorStore, PineconeVectorStore


def test_playbook_loader_loads_all_five_playbooks(test_settings: Settings) -> None:
    loader = PlaybookLoader(test_settings.playbooks_path)
    playbooks = loader.load_all()

    assert len(playbooks) == 5
    categories = {pb.threat_category for pb in playbooks}
    assert categories == {
        "brute_force",
        "phishing",
        "malware",
        "suspicious_login",
        "data_exfiltration",
    }
    ids = {pb.playbook_id for pb in playbooks}
    assert ids == {"PB-SOC-001", "PB-SOC-002", "PB-SOC-003", "PB-SOC-004", "PB-SOC-005"}


def test_playbook_splitter_preserves_sections_and_bounds(test_settings: Settings) -> None:
    loader = PlaybookLoader(test_settings.playbooks_path)
    playbooks = loader.load_all()
    splitter = PlaybookSplitter(chunk_size=600, chunk_overlap=100)
    chunks = splitter.split_playbooks(playbooks)

    assert len(chunks) >= 20
    for chunk in chunks:
        assert len(chunk.content) <= 600
        assert chunk.section
        assert chunk.source_file.startswith("playbooks/")


def test_rag_pipeline_indexes_and_retrieves_relevant_playbook(
    test_settings: Settings,
) -> None:
    embeddings = LocalDeterministicEmbeddings(dimension=test_settings.embedding_dimension)
    vector_store = LocalInMemoryVectorStore()
    pipeline = PlaybookRAGPipeline(
        settings=test_settings,
        embeddings=embeddings,
        vector_store=vector_store,
    )

    indexed_count = pipeline.index_playbooks()
    assert indexed_count > 0
    assert pipeline.indexed_chunk_count == indexed_count

    docs = pipeline.retrieve(
        query="SSH brute force 4625 failed password block source IP",
        threat_category="brute_force",
        top_k=3,
    )
    assert len(docs) >= 1
    assert docs[0].playbook_id == "PB-SOC-001"
    assert docs[0].threat_category == "brute_force"

    citations = pipeline.format_citations(docs)
    assert any("PB-SOC-001" in c for c in citations)


def test_pinecone_vector_store_adapter_with_mocked_client(tmp_path: Path) -> None:
    settings = Settings(
        llm_provider="local",
        vector_store_provider="pinecone",
        pinecone_api_key="pcsk_test_dummy_key",
        pinecone_index_name="test-soc-index",
        pinecone_namespace="test-ns",
        embedding_dimension=64,
        playbooks_dir=str(Path(__file__).resolve().parent.parent / "playbooks"),
        database_path=str(tmp_path / "db.sqlite"),
    )

    mock_index = MagicMock()
    mock_index.query.return_value = {
        "matches": [
            {
                "id": "PB-SOC-003::chunk-001",
                "score": 0.92,
                "metadata": {
                    "playbook_id": "PB-SOC-003",
                    "title": "Malware Detection",
                    "section": "4. Containment Procedures",
                    "threat_category": "malware",
                    "source_file": "playbooks/03_malware_detection.md",
                    "chunk_index": 1,
                    "mitre_techniques": ["T1059"],
                    "content": "Network-isolate the affected host via EDR immediately.",
                },
            }
        ]
    }
    mock_index.describe_index_stats.return_value = {
        "namespaces": {"test-ns": {"vector_count": 1}}
    }

    mock_client = MagicMock()
    mock_client.list_indexes.return_value = []
    mock_client.Index.return_value = mock_index

    with patch("soc_assistant.rag.vector_store.Pinecone", return_value=mock_client):
        store = PineconeVectorStore(settings)
        mock_client.create_index.assert_called_once()

        loader = PlaybookLoader(settings.playbooks_path)
        splitter = PlaybookSplitter(chunk_size=700, chunk_overlap=120)
        sample_chunk = splitter.split_playbook(loader.load_all()[0])[:1]
        upserted = store.upsert(sample_chunk, [[0.1] * 64])
        assert upserted == 1
        mock_index.upsert.assert_called_once()

        results = store.query([0.1] * 64, top_k=2, filter_dict={"threat_category": "malware"})
        assert len(results) == 1
        assert results[0].playbook_id == "PB-SOC-003"
        assert results[0].score == 0.92
        assert store.count() == 1
