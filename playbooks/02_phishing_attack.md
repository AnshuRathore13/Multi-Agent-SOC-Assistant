# Playbook: Phishing and Malicious Email Attack Response

- **Playbook ID:** PB-SOC-002
- **Threat Category:** Phishing / Initial Access
- **MITRE ATT&CK:** T1566 (Phishing), T1566.001 (Spearphishing Attachment), T1566.002 (Spearphishing Link), T1204 (User Execution)
- **Baseline Severity:** Medium to High (Critical if credentials were submitted or payload executed)

## 1. Purpose and Scope
This playbook defines the response procedure for reported or detected phishing emails, credential harvesting links, malicious attachments (`.iso`, `.lnk`, macro-enabled Office documents, `.html` smuggling), and Business Email Compromise (BEC) lures.

## 2. Detection Criteria and Indicators
- Secure Email Gateway (SEG) alert or user-reported suspicious email with urgent financial, password-reset, or executive impersonation themes.
- Email authentication failures: SPF fail, DKIM fail, DMARC fail/none, or lookalike/typosquatted sender domain.
- Presence of suspicious URLs (newly registered domains, URL shorteners, credential-harvesting login clones) or high-risk attachments.
- Endpoint or proxy telemetry showing a user clicked the phishing link or opened the attachment.

## 3. Initial Triage and Investigation
1. **Header and Sender Analysis:** Inspect `Return-Path`, `Reply-To`, originating IP, and SPF/DKIM/DMARC verification headers to identify spoofing or lookalike domains.
2. **Artifact Inspection (Safely):** Extract URLs, sender domains, and attachment SHA-256 hashes. Detonate or check hashes/URLs in an isolated sandbox or threat intelligence platform—never visit live phishing URLs from a corporate workstation.
3. **Blast Radius Scoping:** Search mail gateway logs by `Message-ID`, sender address, subject line, and attachment hash to identify all internal recipients who received the campaign.
4. **Click and Execution Verification:** Correlate proxy/DNS/EDR logs to determine if any recipient visited the malicious URL, submitted credentials, or executed an attachment.

## 4. Containment Procedures
- **Email Purge:** Quarantine and soft-delete/hard-purge the phishing message from all recipient mailboxes across the organization.
- **Sender & Indicator Blocking:** Block the sender domain/address at the mail gateway and block malicious URLs/domains/IPs at the web proxy, DNS sinkhole, and firewall.
- **Account Containment (If Clicked/Submitted):** If any user interacted with the link or submitted credentials:
  - Revoke all active OAuth/IdP sessions and refresh tokens immediately.
  - Reset the user's password and verify MFA enrollment (check for unauthorized newly added MFA devices).
  - Audit mailbox inbox rules (look for auto-forwarding rules or rules moving security alerts to RSS/Trash).
- **Endpoint Containment (If Attachment Executed):** Isolate the affected workstation via EDR immediately and trigger the Malware Detection playbook (`PB-SOC-003`).

## 5. Eradication and Recovery
1. Remove any malicious inbox forwarding rules, unauthorized OAuth app consents, or persistence artifacts.
2. Update mail gateway rules and domain blocklists with newly discovered IOCs.
3. Notify affected users and provide targeted security awareness follow-up.

## 6. Escalation Criteria
Escalate to Tier 2 / CSIRT if:
- Multiple executives or finance/HR personnel were targeted (spearphishing / BEC).
- Any user entered credentials without MFA protection or an attachment executed on a corporate endpoint.
- Unauthorized financial wire instructions or data access occurred.

## 7. Evidence Preservation
Preserve the original `.eml`/`.msg` file with full SMTP headers, extracted URLs, attachment hashes, list of all recipients, and proxy/IdP logs for all users who interacted with the email.
