"""Deterministic Indicators of Compromise (IOC) extractor for security alerts."""

import ipaddress
import re
from urllib.parse import urlparse

from soc_assistant.models.alert import ExtractedIndicators, SecurityAlertInput

_IP_REGEX = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_URL_REGEX = re.compile(r"(?:https?|hxxps?)://[^\s\"'<>)\]]+", re.IGNORECASE)
_EMAIL_REGEX = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
_DOMAIN_REGEX = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,24})\b"
)
_SHA256_REGEX = re.compile(r"\b[a-fA-F0-9]{64}\b")
_SHA1_REGEX = re.compile(r"\b[a-fA-F0-9]{40}\b")
_MD5_REGEX = re.compile(r"\b[a-fA-F0-9]{32}\b")
_CVE_REGEX = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_MITRE_REGEX = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")
_USER_KV_REGEX = re.compile(
    r"(?:user(?:name)?|account|upn)\s*[=:]\s*[\"']?([a-zA-Z0-9_.@-]+)[\"']?",
    re.IGNORECASE,
)
_HOST_KV_REGEX = re.compile(
    r"(?:host(?:name)?|computer|workstation|endpoint)\s*[=:]\s*[\"']?([a-zA-Z0-9_.-]+)[\"']?",
    re.IGNORECASE,
)

_INTERNAL_IPV4_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
)


def _is_internal_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True for RFC 1918, loopback, link-local, CGNAT, or IPv6 private addresses."""
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return any(ip_obj in net for net in _INTERNAL_IPV4_NETWORKS)
    return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local

# Common executable/document extensions that look like domains in raw logs
_NON_DOMAIN_TLDS = {
    "exe",
    "dll",
    "ps1",
    "bat",
    "cmd",
    "vbs",
    "js",
    "py",
    "sh",
    "lnk",
    "iso",
    "zip",
    "rar",
    "tar",
    "gz",
    "7z",
    "pdf",
    "doc",
    "docx",
    "xls",
    "xlsx",
    "ppt",
    "pptx",
    "eml",
    "msg",
    "log",
    "txt",
    "csv",
    "json",
    "yaml",
    "yml",
    "xml",
    "db",
    "local",
    "internal",
    "corp",
    "lan",
}


def _refang_text(text: str) -> str:
    """Normalize common SOC defanged notation (hxxp, [.], [@]) for reliable extraction."""
    normalized = re.sub(r"hxxps?://", lambda m: "https://" if "s" in m.group(0).lower() else "http://", text, flags=re.IGNORECASE)
    normalized = normalized.replace("[.]", ".").replace("(.)", ".").replace("[@]", "@")
    return normalized


def _dedupe_preserve_order(items: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def extract_indicators(alert: SecurityAlertInput) -> ExtractedIndicators:
    """Extract and classify IOCs from structured fields, description, and raw logs."""
    combined_parts = [
        alert.title,
        alert.description,
        alert.raw_log or "",
        " ".join(alert.tags),
        " ".join(f"{k}={v}" for k, v in alert.metadata.items()),
    ]
    raw_text = _refang_text("\n".join(part for part in combined_parts if part))

    # 1. IP addresses (structured + text)
    ip_candidates: list[str] = []
    for field_ip in (alert.source_ip, alert.destination_ip):
        if field_ip:
            ip_candidates.append(field_ip)
    ip_candidates.extend(_IP_REGEX.findall(raw_text))

    valid_ips: list[str] = []
    private_ips: list[str] = []
    public_ips: list[str] = []
    for candidate in _dedupe_preserve_order(ip_candidates):
        try:
            ip_obj = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        ip_str = str(ip_obj)
        valid_ips.append(ip_str)
        if _is_internal_ip(ip_obj):
            private_ips.append(ip_str)
        else:
            public_ips.append(ip_str)

    # 2. Usernames and Hostnames (extracted early so dotted usernames are not treated as domains)
    usernames_list: list[str] = []
    if alert.username:
        usernames_list.append(alert.username.strip())
    usernames_list.extend(m.strip() for m in _USER_KV_REGEX.findall(raw_text))
    usernames = _dedupe_preserve_order([u for u in usernames_list if u])
    username_lower_set = {u.lower() for u in usernames}

    hostnames_list: list[str] = []
    if alert.hostname:
        hostnames_list.append(alert.hostname.strip())
    hostnames_list.extend(m.strip() for m in _HOST_KV_REGEX.findall(raw_text))
    hostnames = _dedupe_preserve_order([h for h in hostnames_list if h])

    # 3. URLs and Domains
    urls = _dedupe_preserve_order(
        [u.rstrip(".,;:") for u in _URL_REGEX.findall(raw_text)]
    )
    emails = _dedupe_preserve_order(
        [e.lower() for e in _EMAIL_REGEX.findall(raw_text)]
    )
    email_domains = {e.split("@", 1)[1] for e in emails}

    url_domains: list[str] = []
    for url in urls:
        parsed = urlparse(url)
        if parsed.hostname:
            url_domains.append(parsed.hostname.lower())

    domain_candidates = url_domains + [d.lower() for d in _DOMAIN_REGEX.findall(raw_text)]
    domains: list[str] = []
    for domain in _dedupe_preserve_order(domain_candidates):
        if domain in username_lower_set:
            continue
        tld = domain.rsplit(".", 1)[-1].lower()
        if tld in _NON_DOMAIN_TLDS:
            continue
        if domain in email_domains and domain not in url_domains:
            domains.append(domain)
            continue
        domains.append(domain)
    domains = _dedupe_preserve_order(domains)

    # 4. File hashes (extract longest first to prevent substring collisions)
    sha256_hashes = _dedupe_preserve_order([h.lower() for h in _SHA256_REGEX.findall(raw_text)])
    sha1_candidates = [h.lower() for h in _SHA1_REGEX.findall(raw_text)]
    sha1_hashes = _dedupe_preserve_order(
        [h for h in sha1_candidates if not any(h in s for s in sha256_hashes)]
    )
    md5_candidates = [h.lower() for h in _MD5_REGEX.findall(raw_text)]
    md5_hashes = _dedupe_preserve_order(
        [
            h
            for h in md5_candidates
            if not any(h in s for s in sha256_hashes) and not any(h in s for s in sha1_hashes)
        ]
    )

    # 5. CVEs and MITRE ATT&CK techniques
    cves = _dedupe_preserve_order([c.upper() for c in _CVE_REGEX.findall(raw_text)])
    mitre_techniques = _dedupe_preserve_order(
        [m.upper() for m in _MITRE_REGEX.findall(raw_text)]
    )

    return ExtractedIndicators(
        ips=valid_ips,
        private_ips=private_ips,
        public_ips=public_ips,
        domains=domains,
        urls=urls,
        emails=emails,
        file_hashes={"md5": md5_hashes, "sha1": sha1_hashes, "sha256": sha256_hashes},
        cves=cves,
        mitre_techniques=mitre_techniques,
        usernames=usernames,
        hostnames=hostnames,
    )
