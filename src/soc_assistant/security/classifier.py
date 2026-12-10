"""Transparent rule-based threat classification and severity scoring for SOC alerts."""

from dataclasses import dataclass

from soc_assistant.models.alert import (
    ExtractedIndicators,
    SecurityAlertInput,
    SeverityFactor,
    SeverityLevel,
)


@dataclass(frozen=True)
class ThreatClassification:
    """Threat category prediction with confidence and matched signals."""

    threat_category: str
    confidence: float
    matched_signals: list[str]
    suggested_mitre_techniques: list[str]


@dataclass(frozen=True)
class SeverityEvaluation:
    """Transparent severity computation result."""

    severity: SeverityLevel
    score: int
    recommended_priority: str
    criteria: list[SeverityFactor]


_THREAT_RULES: dict[str, dict[str, object]] = {
    "brute_force": {
        "keywords": [
            "brute force",
            "brute-force",
            "credential stuffing",
            "password spray",
            "failed login",
            "failed password",
            "failed authentication",
            "4625",
            "invalid password",
            "ssh login failures",
            "rdp login failures",
            "account lockout",
        ],
        "mitre": ["T1110", "T1110.001", "T1110.004"],
        "base_risk": 25,
    },
    "phishing": {
        "keywords": [
            "phishing",
            "spearphishing",
            "credential harvest",
            "spoofed sender",
            "lookalike domain",
            "spf fail",
            "dmarc fail",
            "malicious email",
            "malicious link",
            "suspicious email",
            "invoice attachment",
            "bec",
        ],
        "mitre": ["T1566", "T1566.001", "T1566.002"],
        "base_risk": 28,
    },
    "malware": {
        "keywords": [
            "malware",
            "ransomware",
            "trojan",
            "beacon",
            "c2",
            "command and control",
            "powershell",
            "encodedcommand",
            "mimikatz",
            "lsass",
            "vssadmin",
            "process injection",
            "suspicious binary",
            "edr",
            "payload executed",
        ],
        "mitre": ["T1059", "T1204", "T1547", "T1055"],
        "base_risk": 38,
    },
    "suspicious_login": {
        "keywords": [
            "impossible travel",
            "suspicious login",
            "anomalous sign-in",
            "anomalous login",
            "tor exit",
            "unusual country",
            "mfa fatigue",
            "prompt bombing",
            "token replay",
            "unrecognized device",
            "unusual location",
        ],
        "mitre": ["T1078", "T1078.004", "T1550"],
        "base_risk": 28,
    },
    "data_exfiltration": {
        "keywords": [
            "exfiltration",
            "data transfer",
            "large upload",
            "dlp",
            "rclone",
            "mega.nz",
            "dns tunneling",
            "bulk download",
            "sensitive data",
            "unauthorized upload",
            "staging archive",
            "pii",
        ],
        "mitre": ["T1041", "T1048", "T1567", "T1530"],
        "base_risk": 38,
    },
}

_PRIVILEGED_ACCOUNT_TERMS = (
    "admin",
    "root",
    "administrator",
    "svc_",
    "service",
    "domain",
    "secops",
    "ciso",
    "finance",
    "ceo",
    "cfo",
)

_CRITICAL_HOST_TERMS = ("dc", "prod", "db", "vault", "idp", "auth", "finance", "core")

_HIGH_RISK_EXECUTION_TERMS = (
    "ransomware",
    "vssadmin",
    "mimikatz",
    "lsass",
    "encodedcommand",
    "executed",
    "c2",
    "beacon",
    "shellcode",
)


def classify_threat(
    alert: SecurityAlertInput, indicators: ExtractedIndicators
) -> ThreatClassification:
    """Identify the most likely threat category using alert text, hints, and indicators."""
    searchable_text = " ".join(
        [
            alert.title,
            alert.description,
            alert.alert_type or "",
            alert.source_system,
            alert.raw_log or "",
            " ".join(alert.tags),
        ]
    ).lower()

    scores: dict[str, int] = {}
    matched_by_category: dict[str, list[str]] = {}

    for category, rule in _THREAT_RULES.items():
        keywords: list[str] = rule["keywords"]  # type: ignore[assignment]
        matches = [kw for kw in keywords if kw in searchable_text]
        score = len(matches) * 15

        if alert.alert_type and alert.alert_type.strip().lower().replace("-", "_") == category:
            score += 30
            matches.append(f"explicit alert_type={category}")

        # Indicator-driven boosts
        if category == "data_exfiltration" and (alert.bytes_transferred or 0) >= 100_000_000:
            score += 20
            matches.append(f"high bytes_transferred={alert.bytes_transferred}")
        if category == "brute_force" and alert.event_count >= 15 and "login" in searchable_text:
            score += 15
            matches.append(f"high login event_count={alert.event_count}")
        if category == "malware" and (
            indicators.file_hashes["sha256"]
            or indicators.file_hashes["sha1"]
            or indicators.file_hashes["md5"]
        ):
            score += 12
            matches.append("file hash indicator present")
        if category == "phishing" and (indicators.emails and indicators.urls):
            score += 10
            matches.append("email and URL indicators present")

        scores[category] = score
        matched_by_category[category] = matches

    best_category = max(scores, key=lambda cat: scores[cat])
    best_score = scores[best_category]

    if best_score == 0:
        return ThreatClassification(
            threat_category="general_security_anomaly",
            confidence=0.4,
            matched_signals=["No specific threat signature matched; treated as general anomaly"],
            suggested_mitre_techniques=indicators.mitre_techniques,
        )

    confidence = round(min(0.98, 0.45 + best_score / 100.0), 2)
    suggested_mitre = list(
        dict.fromkeys(
            indicators.mitre_techniques
            + list(_THREAT_RULES[best_category]["mitre"])  # type: ignore[arg-type]
        )
    )
    return ThreatClassification(
        threat_category=best_category,
        confidence=confidence,
        matched_signals=matched_by_category[best_category],
        suggested_mitre_techniques=suggested_mitre,
    )


def evaluate_severity(
    alert: SecurityAlertInput,
    indicators: ExtractedIndicators,
    classification: ThreatClassification,
) -> SeverityEvaluation:
    """Compute a transparent 0-100 severity score and criteria breakdown."""
    criteria: list[SeverityFactor] = []
    combined_lower = f"{alert.title} {alert.description} {alert.raw_log or ''}".lower()

    # 1. Base category risk
    base_risk = int(
        _THREAT_RULES.get(classification.threat_category, {}).get("base_risk", 20)
    )
    criteria.append(
        SeverityFactor(
            factor="threat_category_baseline",
            points=base_risk,
            reason=f"Baseline risk for threat category '{classification.threat_category}'",
        )
    )

    # 2. Successful authentication during attack
    if alert.auth_success is True:
        criteria.append(
            SeverityFactor(
                factor="authentication_succeeded",
                points=25,
                reason="Telemetry indicates suspicious authentication succeeded",
            )
        )

    # 3. Privileged account involvement
    usernames_lower = " ".join(indicators.usernames).lower()
    if any(term in usernames_lower for term in _PRIVILEGED_ACCOUNT_TERMS):
        criteria.append(
            SeverityFactor(
                factor="privileged_or_sensitive_account",
                points=15,
                reason=f"Privileged/sensitive username involved: {', '.join(indicators.usernames)}",
            )
        )

    # 4. Event volume / burst intensity
    if alert.event_count >= 100:
        criteria.append(
            SeverityFactor(
                factor="high_event_volume",
                points=15,
                reason=f"Sustained event burst ({alert.event_count} events >= 100)",
            )
        )
    elif alert.event_count >= 15:
        criteria.append(
            SeverityFactor(
                factor="moderate_event_volume",
                points=8,
                reason=f"Repeated activity ({alert.event_count} events >= 15)",
            )
        )

    # 5. Data transfer volume
    if alert.bytes_transferred is not None:
        if alert.bytes_transferred >= 1_000_000_000:
            criteria.append(
                SeverityFactor(
                    factor="massive_data_transfer",
                    points=25,
                    reason=f"Outbound transfer >= 1 GB ({alert.bytes_transferred:,} bytes)",
                )
            )
        elif alert.bytes_transferred >= 100_000_000:
            criteria.append(
                SeverityFactor(
                    factor="large_data_transfer",
                    points=15,
                    reason=f"Outbound transfer >= 100 MB ({alert.bytes_transferred:,} bytes)",
                )
            )

    # 6. High-risk execution / ransomware / credential dumping indicators
    exec_hits = [term for term in _HIGH_RISK_EXECUTION_TERMS if term in combined_lower]
    if exec_hits:
        criteria.append(
            SeverityFactor(
                factor="high_risk_execution_indicators",
                points=22,
                reason=f"High-risk execution artifacts detected: {', '.join(exec_hits[:4])}",
            )
        )

    # 7. Critical infrastructure hostname
    hosts_lower = " ".join(indicators.hostnames).lower()
    if any(term in hosts_lower for term in _CRITICAL_HOST_TERMS):
        criteria.append(
            SeverityFactor(
                factor="critical_asset_targeted",
                points=12,
                reason=f"Critical host naming pattern detected: {', '.join(indicators.hostnames)}",
            )
        )

    # 8. External/public IP involvement
    if indicators.public_ips:
        criteria.append(
            SeverityFactor(
                factor="external_public_ip_present",
                points=8,
                reason=f"External public IP indicator(s): {', '.join(indicators.public_ips[:3])}",
            )
        )

    total_score = min(100, sum(item.points for item in criteria))

    if total_score >= 75:
        severity = SeverityLevel.CRITICAL
        priority = "P1 - Immediate"
    elif total_score >= 50:
        severity = SeverityLevel.HIGH
        priority = "P2 - Urgent"
    elif total_score >= 25:
        severity = SeverityLevel.MEDIUM
        priority = "P3 - High"
    else:
        severity = SeverityLevel.LOW
        priority = "P4 - Standard"

    return SeverityEvaluation(
        severity=severity,
        score=total_score,
        recommended_priority=priority,
        criteria=criteria,
    )
