"""Shared pytest fixtures for Multi-Agent SOC Assistant tests."""

from pathlib import Path

import pytest

from soc_assistant.config import Settings
from soc_assistant.models.alert import SecurityAlertInput

PROJECT_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def test_settings(tmp_path: Path) -> Settings:
    """Create isolated local-mode Settings using a temporary SQLite database."""
    return Settings(
        app_env="test",
        log_level="WARNING",
        llm_provider="local",
        vector_store_provider="local",
        playbooks_dir=str(PROJECT_ROOT / "playbooks"),
        database_path=str(tmp_path / "test_alerts.db"),
        embedding_dimension=256,
        chunk_size=700,
        chunk_overlap=120,
        rag_top_k=4,
        rag_min_score=0.10,
    )


@pytest.fixture
def brute_force_alert() -> SecurityAlertInput:
    return SecurityAlertInput(
        alert_id="ALT-BF-001",
        title="Multiple SSH failed login attempts followed by success on prod-auth-01",
        description=(
            "Detected 45 failed SSH password attempts targeting root and admin accounts "
            "from 203.0.113.45 followed by a successful login."
        ),
        source_system="SIEM",
        alert_type="brute_force",
        source_ip="203.0.113.45",
        destination_ip="10.0.10.25",
        username="admin",
        hostname="prod-auth-01",
        event_count=45,
        auth_success=True,
        raw_log="EventID=4625 user=admin src=203.0.113.45 host=prod-auth-01 T1110.001",
        tags=["ssh", "brute-force", "authentication"],
    )


@pytest.fixture
def phishing_alert() -> SecurityAlertInput:
    return SecurityAlertInput(
        alert_id="ALT-PH-002",
        title="Spoofed executive password reset email with credential harvesting URL",
        description=(
            "Email gateway flagged a phishing email from fake-it@paypa1-support[.]com "
            "containing hxxps://login-verify-corp[.]example[.]com/auth and attachment "
            "hash e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855. "
            "SPF fail and DMARC fail observed."
        ),
        source_system="EmailGateway",
        alert_type="phishing",
        username="alice.finance",
        hostname="FINANCE-LAPTOP-12",
        event_count=3,
        tags=["phishing", "email", "T1566.002"],
    )


@pytest.fixture
def malware_alert() -> SecurityAlertInput:
    return SecurityAlertInput(
        alert_id="ALT-MW-003",
        title="EDR detected suspicious PowerShell encoded command and LSASS access",
        description=(
            "winword.exe spawned powershell.exe -EncodedCommand and attempted LSASS memory "
            "access plus vssadmin shadow copy deletion on prod-db-02. Outbound beacon to "
            "198.51.100.88 detected. Payload SHA256: "
            "a1b2c3d4e5f60718293a4b5c6d7e8f9011223344556677889900aabbccddeeff."
        ),
        source_system="EDR",
        alert_type="malware",
        destination_ip="198.51.100.88",
        username="svc_backup",
        hostname="prod-db-02",
        event_count=12,
        tags=["malware", "ransomware", "edr"],
    )


@pytest.fixture
def suspicious_login_alert() -> SecurityAlertInput:
    return SecurityAlertInput(
        alert_id="ALT-SL-004",
        title="Impossible travel anomalous sign-in detected for user jdoe",
        description=(
            "IdP detected impossible travel: user jdoe logged in from Tokyo and then "
            "from Frankfurt within 15 minutes via a Tor exit node (185.220.101.4) with "
            "multiple MFA fatigue prompts."
        ),
        source_system="IdP",
        alert_type="suspicious_login",
        source_ip="185.220.101.4",
        username="jdoe",
        event_count=6,
        auth_success=True,
        tags=["impossible-travel", "idp", "T1078"],
    )


@pytest.fixture
def data_exfiltration_alert() -> SecurityAlertInput:
    return SecurityAlertInput(
        alert_id="ALT-EX-005",
        title="DLP detected large outbound PII upload via rclone to external server",
        description=(
            "Endpoint host corp-laptop-99 executed rclone.exe uploading 2.4 GB archive "
            "containing PII customer records to external IP 198.51.100.77."
        ),
        source_system="DLP",
        alert_type="data_exfiltration",
        destination_ip="198.51.100.77",
        username="contractor_01",
        hostname="corp-laptop-99",
        bytes_transferred=2_400_000_000,
        event_count=20,
        tags=["dlp", "exfiltration", "T1567"],
    )
