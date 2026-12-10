"""End-to-end integration validation across all five SOC incident categories."""

from fastapi.testclient import TestClient

from soc_assistant.api.main import create_app
from soc_assistant.config import Settings
from soc_assistant.models.alert import SecurityAlertInput


def test_end_to_end_all_five_soc_scenarios(
    test_settings: Settings,
    brute_force_alert: SecurityAlertInput,
    phishing_alert: SecurityAlertInput,
    malware_alert: SecurityAlertInput,
    suspicious_login_alert: SecurityAlertInput,
    data_exfiltration_alert: SecurityAlertInput,
) -> None:
    scenarios = [
        (brute_force_alert, "brute_force", "PB-SOC-001"),
        (phishing_alert, "phishing", "PB-SOC-002"),
        (malware_alert, "malware", "PB-SOC-003"),
        (suspicious_login_alert, "suspicious_login", "PB-SOC-004"),
        (data_exfiltration_alert, "data_exfiltration", "PB-SOC-005"),
    ]

    app = create_app(test_settings)
    with TestClient(app) as client:
        for alert, expected_category, expected_pb in scenarios:
            resp = client.post("/alerts/analyze", json=alert.model_dump(mode="json"))
            assert resp.status_code == 200, f"Failed for {alert.alert_id}: {resp.text}"
            data = resp.json()

            assert data["analysis"]["threat_category"] == expected_category
            assert len(data["analysis"]["severity_criteria"]) >= 1
            assert len(data["playbook_retrieval"]["retrieved_documents"]) >= 1
            assert any(
                expected_pb in citation
                for citation in data["incident_report"]["citations"]
            ), f"Expected {expected_pb} in citations for {alert.alert_id}"
            assert len(data["incident_report"]["recommended_actions"]) >= 1
            assert len(data["agent_traces"]) == 3

            # Verify persistence via GET /alerts/{alert_id}
            fetched = client.get(f"/alerts/{alert.alert_id}")
            assert fetched.status_code == 200
            assert fetched.json()["alert_id"] == alert.alert_id

        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["details"]["stored_alerts"] == 5
