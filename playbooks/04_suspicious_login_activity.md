# Playbook: Suspicious Login Activity and Impossible Travel Response

- **Playbook ID:** PB-SOC-004
- **Threat Category:** Suspicious Login / Account Compromise
- **MITRE ATT&CK:** T1078 (Valid Accounts), T1078.004 (Cloud Accounts), T1133 (External Remote Services), T1550 (Use Alternate Authentication Material)
- **Baseline Severity:** Medium to High

## 1. Purpose and Scope
This playbook provides structured triage and response steps for anomalous authentication events including impossible travel, logins from unfamiliar countries/ASNs, residential proxy or Tor logins, anomalous user-agent strings, and unexpected MFA push approvals or token replays.

## 2. Detection Criteria and Indicators
- Successful or attempted sign-in from two geographically distant locations within a physically impossible timeframe (impossible travel).
- Login originating from an unapproved country, anonymous VPN, Tor exit node, or high-risk hosting provider.
- Unusual login timestamp (outside user's normal working hours), unrecognized device fingerprint, or legacy protocol sign-in bypassing Conditional Access.
- Multiple MFA push notifications followed by sudden approval (MFA fatigue / prompt bombing).

## 3. Initial Triage and Investigation
1. **Correlate Identity Context:** Check the user's normal baseline (typical country, city, ISP/ASN, corporate VPN IP ranges, and managed device ID).
2. **Rule Out Benign Explanations:** Verify if the user is traveling, using an authorized corporate VPN split-tunnel, or using mobile carrier roaming (check HR travel/IT VPN logs).
3. **Inspect Token & Session Activity:** Review subsequent cloud/SaaS audit logs (`SharePoint`, `Exchange`, `AWS CloudTrail`, `Azure Activity`) after the anomalous login for data access, mailbox rule creation, MFA method changes, or privilege escalation.
4. **Verify Device Compliance:** Check whether the sign-in came from an MDM-enrolled, compliant corporate device or an unmanaged device.

## 4. Containment Procedures
- **Session Revocation:** Immediately revoke all active refresh tokens, OAuth sessions, and VPN connections for the affected identity.
- **Credential & MFA Reset:** Require an immediate password reset and audit/re-register MFA factors (remove unknown phone numbers, authenticator apps, or FIDO keys).
- **Conditional Access Enforcement:** Temporarily block the anomalous source IP/ASN or enforce device-compliance / phishing-resistant MFA requirements.
- **Account Disablement:** If unauthorized activity (e.g., mailbox forwarding, API key creation, IAM role changes) is observed post-login, disable the account pending full investigation.

## 5. Eradication and Recovery
1. Revert any unauthorized configuration changes (inbox rules, newly created OAuth applications, IAM access keys, or security group modifications).
2. Contact the user via an verified out-of-band channel (phone/corporate chat—not email if mailbox is compromised) to confirm whether they initiated the login or MFA prompt.
3. Re-enable the account only after password reset, MFA verification, and confirmation of clean post-login audit logs.

## 6. Escalation Criteria
Escalate to Tier 2 / CSIRT if:
- The user confirms they did not perform the login or approved an unexpected MFA prompt.
- Post-login activity shows privilege escalation, API token generation, or bulk file downloads.
- The compromised identity holds administrative or developer repository/cloud privileges.

## 7. Evidence Preservation
Export IdP sign-in logs (Correlation ID, IP, ASN, device ID, MFA method, Conditional Access result) and 48-hour post-login cloud/SaaS audit trail.
