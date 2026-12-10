# Playbook: Brute-Force and Credential Stuffing Attack Response

- **Playbook ID:** PB-SOC-001
- **Threat Category:** Brute-Force / Credential Access
- **MITRE ATT&CK:** T1110 (Brute Force), T1110.001 (Password Guessing), T1110.004 (Credential Stuffing), T1078 (Valid Accounts)
- **Baseline Severity:** Medium to High (Critical if successful authentication occurs on privileged accounts)

## 1. Purpose and Scope
This playbook guides SOC analysts through triage, containment, eradication, and recovery for repeated failed authentication attempts, password spraying, or credential stuffing targeting SSH, RDP, VPN, identity providers (IdP), or web application login endpoints.

## 2. Detection Criteria and Indicators
- High volume of failed logins (`EventID 4625`, SSH `Failed password`, HTTP `401`/`403`) from one or more source IP addresses within a short window (e.g., >15 failures in 5 minutes).
- Distributed low-and-slow authentication attempts across many accounts from rotating IPs (password spraying).
- Authentication attempts followed by a sudden `EventID 4624` or IdP `SignInSuccess` from the same external IP or ASN.
- Source IP flagged on threat intelligence feeds (Tor exit nodes, known scanners, bulletproof hosting ASNs).

## 3. Initial Triage and Investigation
1. **Verify Alert Context:** Confirm the targeted hostname, service (`ssh`, `rdp`, `okta`, `entra_id`, `vpn`), and targeted usernames (check whether privileged accounts like `admin`, `root`, or service accounts are targeted).
2. **Determine Outcome:** Query SIEM authentication logs (`+/- 30 minutes` around the alert) to check whether any authentication attempt succeeded after the failures.
3. **Inspect Source Reputation:** Check source IP geolocation, ASN, PTR record, and threat intelligence reputation. Verify the IP is not an authorized corporate NAT gateway, vulnerability scanner, or penetration test source.
4. **Assess Account Exposure:** Verify whether targeted accounts have Multi-Factor Authentication (MFA) enforced and whether legacy protocols (IMAP, POP3, legacy auth) are enabled.

## 4. Containment Procedures
### Immediate Containment (Automated / Tier 1)
- Block offending external source IP(s) or CIDR ranges at the perimeter firewall, WAF, or Cloud Security Group for at least 24 hours.
- If any login succeeded from the attacking IP, immediately revoke active user sessions/refresh tokens and temporarily disable or lock the compromised account.
- Enable or tighten rate limiting and account lockout thresholds on the exposed authentication endpoint.

### Privileged Account Escalation Containment
- If a privileged or service account was successfully accessed, isolate the target host from the network and rotate all credentials/keys accessible from that host.

## 5. Eradication and Recovery
1. Force password reset for any targeted accounts where password compromise is suspected or confirmed.
2. Enforce phishing-resistant MFA (FIDO2 / WebAuthn / authenticator app) and disable legacy authentication protocols.
3. Audit newly created local accounts, SSH `authorized_keys`, scheduled tasks, or IdP MFA device registrations created after the first suspicious event.
4. Confirm no persistence mechanisms exist before restoring normal account access.

## 6. Escalation Criteria
Escalate immediately to Tier 2 / Incident Commander if:
- A brute-force attempt resulted in a successful login (`compromised_success`).
- Domain Administrator, cloud root/owner, or production database credentials were targeted and accessed.
- The attack originates from an internal host (indicating lateral movement from an already compromised endpoint).

## 7. Evidence Preservation and Reporting
- Export raw authentication logs (source IP, user agent, timestamp UTC, targeted UPN/username, response code).
- Document all firewall block rules applied, accounts locked/reset, and MITRE ATT&CK mappings in the incident ticket.
