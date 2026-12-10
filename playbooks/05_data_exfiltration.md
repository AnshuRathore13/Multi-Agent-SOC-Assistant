# Playbook: Data Exfiltration and Unauthorized Transfer Response

- **Playbook ID:** PB-SOC-005
- **Threat Category:** Data Exfiltration / Loss of Confidentiality
- **MITRE ATT&CK:** T1041 (Exfiltration Over C2 Channel), T1048 (Exfiltration Over Alternative Protocol), T1567 (Exfiltration Over Web Service), T1530 (Data from Cloud Storage)
- **Baseline Severity:** High to Critical

## 1. Purpose and Scope
This playbook guides SOC response when DLP, CASB, firewall, proxy, or cloud storage logs indicate abnormal outbound data transfers, bulk archiving/staging of sensitive files, or unauthorized uploads to external cloud storage, personal email, or unknown external servers.

## 2. Detection Criteria and Indicators
- Outbound data transfer volume significantly exceeding host/user baseline (e.g., multi-gigabyte upload to external IP, FTP, or unmanaged cloud storage like Mega, personal Drive, Pastebin, or S3 bucket).
- DLP policy violation involving PII, PCI, PHI, source code, or classified intellectual property leaving the corporate network.
- Staging behavior prior to transfer: mass file enumeration, archive creation (`7z`, `zip`, `tar`, `rar` in `C:\Users\Public` or `/tmp`), or bulk cloud storage `GetObject`/`Download` API calls.
- DNS tunneling or abnormal encrypted outbound transfer over non-standard ports (`4444`, `8443`, `22` outbound from non-bastion hosts).

## 3. Initial Triage and Investigation
1. **Quantify Transfer Scope:** Measure exact bytes transferred, protocol/destination (`HTTPS`, `SFTP`, `DNS`, cloud bucket), destination IP/domain, and duration.
2. **Identify Source Process and User:** Correlate firewall/proxy logs with EDR network telemetry to identify the exact local process (`rclone.exe`, `curl`, `python`, browser) and user account initiating the transfer.
3. **Determine Data Classification:** Inspect DLP matched rules, file paths, or cloud object names to establish whether regulated data (PII, customer records, credentials, source code) was involved.
4. **Check Business Legitimacy:** Quickly verify whether the transfer matches an approved backup job, partner data feed, or authorized engineering migration before assuming malice—but do not delay containment if indicators are strongly malicious.

## 4. Containment Procedures
### Immediate Network & Identity Containment
- **Block Destination:** Block the external destination IP, domain, or unauthorized cloud storage URL at the perimeter firewall, web proxy, and CASB immediately.
- **Terminate Transfer & Isolate Host:** If unauthorized exfiltration is ongoing, isolate the source endpoint via EDR or terminate the active network session/firewall state.
- **Revoke Credentials/Tokens:** Revoke the associated user's active sessions, cloud IAM keys, SAS tokens, and VPN access to halt API-based cloud exfiltration.
- **Restrict Data Repository Access:** Temporarily remove public/external sharing links or excessive bucket/SharePoint permissions used during the transfer.

## 5. Eradication and Recovery
1. Locate and secure/remove any staging directories or unauthorized transfer tools (`rclone`, `winscp`, custom scripts) on the source host.
2. Investigate the root cause (compromised credentials, malicious insider, malware infection, or misconfigured cloud storage bucket) and execute the corresponding playbook (`PB-SOC-003` or `PB-SOC-004`).
3. Rotate any secrets, API keys, or certificates potentially included in the exfiltrated dataset.

## 6. Escalation Criteria
Escalate immediately to Tier 2, Legal, Privacy/DPO, and Executive Leadership if:
- Confirmed unauthorized transfer of regulated data (PII, PHI, payment data) or proprietary source code occurred.
- Transfer volume exceeds threshold policy or involves an external adversary C2 server.
- Regulatory breach-notification timelines (e.g., GDPR 72-hour window) may apply.

## 7. Evidence Preservation
Preserve firewall/NetFlow session logs, proxy URL/byte logs, DLP incident payload metadata, cloud audit logs (`CloudTrail`, `Unified Audit Log`), and EDR process/file access history to support legal and forensic review.
