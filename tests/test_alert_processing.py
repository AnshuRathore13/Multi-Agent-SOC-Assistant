"""Unit tests for security alert validation, IOC extraction, and severity scoring."""

from datetime import datetime, timezone

from pydantic import ValidationError
import pytest

from soc_assistant.models.alert import SecurityAlertInput, SeverityLevel
from soc_assistant.security.classifier import classify_threat, evaluate_severity
from soc_assistant.security.indicators import extract_indicators
from soc_assistant.security.processor import SecurityAlertProcessor


def test_alert_input_validation_rejects_invalid_ip_and_blank_id() -> None:
    with pytest.raises(ValidationError):
        SecurityAlertInput(
            alert_id="ALT-BAD-IP",
            title="Invalid IP test alert",
            description="Contains a malformed IPv4 address",
            source_ip="999.999.1.1",
        )

    with pytest.raises(ValidationError):
        SecurityAlertInput(
            alert_id="   ",
            title="Blank alert ID",
            description="Should fail validation",
        )


def test_alert_timestamp_normalized_to_utc() -> None:
    naive_ts = datetime(2026, 6, 1, 12, 0, 0)
    alert = SecurityAlertInput(
        title="Naive timestamp test",
        description="Should normalize naive timestamp to UTC",
        timestamp=naive_ts,
    )
    assert alert.timestamp.tzinfo == timezone.utc


def test_extract_indicators_handles_defanged_urls_hashes_cves_and_ips() -> None:
    alert = SecurityAlertInput(
        title="Phishing with CVE-2024-12345 and T1566.002",
        description=(
            "User clicked hxxps://evil-portal[.]example[.]org/login from 192.168.1.50 "
            "to external 203.0.113.10. Email from attacker[@]evil-portal[.]org. "
            "SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa "
            "MD5=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        ),
        source_ip="192.168.1.50",
        destination_ip="203.0.113.10",
        raw_log="user=j.smith hostname=WS-FINANCE-09",
    )
    indicators = extract_indicators(alert)

    assert "192.168.1.50" in indicators.private_ips
    assert "203.0.113.10" in indicators.public_ips
    assert "https://evil-portal.example.org/login" in indicators.urls
    assert "evil-portal.example.org" in indicators.domains
    assert "attacker@evil-portal.org" in indicators.emails
    assert "a" * 64 in indicators.file_hashes["sha256"]
    assert "b" * 32 in indicators.file_hashes["md5"]
    # Ensure SHA-256 substring does not leak into MD5/SHA1
    assert len(indicators.file_hashes["sha1"]) == 0
    assert "CVE-2024-12345" in indicators.cves
    assert "T1566.002" in indicators.mitre_techniques
    assert "j.smith" in indicators.usernames
    assert "j.smith" not in indicators.domains
    assert "WS-FINANCE-09" in indicators.hostnames


def test_transparent_severity_scoring_matches_criteria_sum(
    brute_force_alert: SecurityAlertInput,
) -> None:
    processor = SecurityAlertProcessor()
    ctx = processor.process(brute_force_alert)

    assert ctx.classification.threat_category == "brute_force"
    criteria_sum = sum(c.points for c in ctx.severity_evaluation.criteria)
    assert ctx.severity_evaluation.score == min(100, criteria_sum)
    assert ctx.severity_evaluation.severity == SeverityLevel.CRITICAL
    factor_names = {c.factor for c in ctx.severity_evaluation.criteria}
    assert "authentication_succeeded" in factor_names
    assert "privileged_or_sensitive_account" in factor_names
    assert "critical_asset_targeted" in factor_names


def test_low_severity_general_anomaly() -> None:
    alert = SecurityAlertInput(
        title="Minor configuration drift notice",
        description="Routine audit noticed a non-critical setting changed on test workstation.",
        source_system="Audit",
        event_count=1,
    )
    indicators = extract_indicators(alert)
    classification = classify_threat(alert, indicators)
    severity_eval = evaluate_severity(alert, indicators, classification)

    assert classification.threat_category == "general_security_anomaly"
    assert severity_eval.score == 20
    assert severity_eval.severity == SeverityLevel.LOW
