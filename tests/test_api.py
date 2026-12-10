"""FastAPI endpoint tests covering POST /alerts/analyze, GET /alerts/{alert_id}, and GET /health."""

from fastapi.testclient import TestClient

from soc_assistant.api.main import create_app
from soc_assistant.config import Settings
from soc_assistant.models.alert import SecurityAlertInput


def test_health_endpoint(test_settings: Settings) -> None:
    app = create_app(test_settings)
    with TestClient(app) as client:
        resp = client.get("/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "healthy"
        assert data["llm_provider"] == "local"
        assert data["vector_store_provider"] == "local_in_memory"
        assert data["indexed_playbook_chunks"] > 0
        assert data["database_status"] == "ok"


def test_analyze_and_retrieve_alert_endpoints(
    test_settings: Settings,
    phishing_alert: SecurityAlertInput,
) -> None:
    app = create_app(test_settings)
    with TestClient(app) as client:
        post_resp = client.post(
            "/alerts/analyze",
            json=phishing_alert.model_dump(mode="json"),
        )
        assert post_resp.status_code == 200
        analyzed = post_resp.json()
        assert analyzed["alert"]["alert_id"] == "ALT-PH-002"
        assert analyzed["analysis"]["threat_category"] == "phishing"
        assert any("PB-SOC-002" in c for c in analyzed["incident_report"]["citations"])

        get_resp = client.get("/alerts/ALT-PH-002")
        assert get_resp.status_code == 200
        stored = get_resp.json()
        assert stored["alert_id"] == "ALT-PH-002"
        assert stored["threat_category"] == "phishing"
        assert stored["payload"]["incident_report"]["report_id"] == analyzed["incident_report"]["report_id"]


def test_get_missing_alert_returns_404(test_settings: Settings) -> None:
    app = create_app(test_settings)
    with TestClient(app) as client:
        resp = client.get("/alerts/ALT-DOES-NOT-EXIST")
        assert resp.status_code == 404


def test_analyze_invalid_payload_returns_422(test_settings: Settings) -> None:
    app = create_app(test_settings)
    with TestClient(app) as client:
        resp = client.post(
            "/alerts/analyze",
            json={
                "title": "ab",  # below min_length=3
                "description": "short",
                "source_ip": "not-an-ip",
            },
        )
        assert resp.status_code == 422
        body = resp.json()
        assert body["error"] == "ValidationError"
