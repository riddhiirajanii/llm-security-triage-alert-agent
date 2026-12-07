"""Threat intelligence lookup tools for IP addresses, domains, and URIs."""

from __future__ import annotations

import ipaddress
import math
from collections import Counter
from typing import Any
from urllib.parse import urlparse


# Curated threat-intelligence indicators (simulating MISP / AbuseIPDB / AlienVault OTX feeds)
MALICIOUS_IPS: dict[str, dict[str, Any]] = {
    "185.220.101.42": {
        "reputation": "malicious",
        "confidence": 96,
        "threat_types": ["tor_exit_node", "ssh_brute_force"],
        "asn": "AS205100",
        "country": "DE",
        "source": "abuseipdb+tor_exit_list",
    },
    "45.155.205.91": {
        "reputation": "malicious",
        "confidence": 94,
        "threat_types": ["c2_infrastructure", "credential_stuffing"],
        "asn": "AS210644",
        "country": "NL",
        "source": "otx_pulsedive",
    },
    "91.92.240.118": {
        "reputation": "malicious",
        "confidence": 92,
        "threat_types": ["cobalt_strike_c2", "exfiltration_drop"],
        "asn": "AS49870",
        "country": "BG",
        "source": "feodo_tracker",
    },
    "194.26.135.77": {
        "reputation": "malicious",
        "confidence": 90,
        "threat_types": ["scanner", "exploit_attempt"],
        "asn": "AS202422",
        "country": "RU",
        "source": "greynoise_malicious",
    },
    "103.145.13.62": {
        "reputation": "suspicious",
        "confidence": 78,
        "threat_types": ["anonymous_vpn", "recon_scanner"],
        "asn": "AS138997",
        "country": "SG",
        "source": "threatfox",
    },
    "172.104.241.19": {
        "reputation": "suspicious",
        "confidence": 72,
        "threat_types": ["vps_scanner"],
        "asn": "AS63949",
        "country": "JP",
        "source": "shodan_honeyscore",
    },
}

ALLOWLISTED_INFRA_IPS: dict[str, dict[str, Any]] = {
    "10.10.5.20": {
        "reputation": "benign_internal",
        "role": "authorized_nessus_scanner",
        "confidence": 98,
    },
    "10.10.8.15": {
        "reputation": "benign_internal",
        "role": "backup_orchestrator",
        "confidence": 99,
    },
    "10.20.1.50": {
        "reputation": "benign_internal",
        "role": "ci_cd_runner",
        "confidence": 97,
    },
    "52.94.236.248": {
        "reputation": "benign_cloud",
        "role": "aws_s3_endpoint",
        "confidence": 95,
    },
}

MALICIOUS_DOMAINS: dict[str, dict[str, Any]] = {
    "cdn-telemetry-sync.ru": {"reputation": "malicious", "category": "c2_beacon", "confidence": 95},
    "auth-update-portal.xyz": {"reputation": "malicious", "category": "phishing_c2", "confidence": 91},
    "exfil-drop.top": {"reputation": "malicious", "category": "data_exfiltration", "confidence": 97},
    "paste-bin-raw.cc": {"reputation": "suspicious", "category": "payload_staging", "confidence": 82},
    "x9k2m8q4v1z7.biz": {"reputation": "malicious", "category": "dga_c2", "confidence": 93},
}

SUSPICIOUS_TLDS = {".ru", ".top", ".xyz", ".tk", ".pw", ".cc", ".onion"}
TRUSTED_DOMAINS = {
    "github.com",
    "api.github.com",
    "pypi.org",
    "registry.npmjs.org",
    "s3.amazonaws.com",
    "packages.ubuntu.com",
    "deb.debian.org",
    "corp-backup.internal",
}


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def lookup_ip_reputation(ip: str) -> dict[str, Any]:
    """Check an IPv4/IPv6 address against threat intelligence feeds and internal allowlists."""
    ip_clean = (ip or "").strip()
    if ip_clean in MALICIOUS_IPS:
        return {"ip": ip_clean, **MALICIOUS_IPS[ip_clean], "is_private": False}

    if ip_clean in ALLOWLISTED_INFRA_IPS:
        return {"ip": ip_clean, **ALLOWLISTED_INFRA_IPS[ip_clean], "is_private": True}

    try:
        addr = ipaddress.ip_address(ip_clean)
    except ValueError:
        return {
            "ip": ip_clean,
            "reputation": "unknown",
            "confidence": 0,
            "error": "invalid_ip_address",
        }

    if addr.is_private or addr.is_loopback:
        return {
            "ip": ip_clean,
            "reputation": "internal_private",
            "confidence": 80,
            "threat_types": [],
            "is_private": True,
            "note": "RFC1918/loopback address; inspect lateral movement or host context.",
        }

    return {
        "ip": ip_clean,
        "reputation": "clean_or_unlisted",
        "confidence": 60,
        "threat_types": [],
        "is_private": False,
    }


def check_domain_ioc(domain_or_uri: str) -> dict[str, Any]:
    """Evaluate a domain or full URI for known IOCs, DGA entropy, and suspicious TLDs."""
    raw = (domain_or_uri or "").strip()
    if not raw:
        return {"input": raw, "reputation": "unknown", "confidence": 0}

    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    host = (parsed.hostname or raw).lower()

    if host in MALICIOUS_DOMAINS:
        return {"domain": host, "uri": raw, **MALICIOUS_DOMAINS[host]}

    if host in TRUSTED_DOMAINS or any(host.endswith(f".{d}") for d in TRUSTED_DOMAINS):
        return {
            "domain": host,
            "uri": raw,
            "reputation": "benign_trusted",
            "category": "trusted_vendor",
            "confidence": 92,
        }

    label = host.split(".")[0]
    entropy = round(_shannon_entropy(label), 3)
    suspicious_tld = any(host.endswith(tld) for tld in SUSPICIOUS_TLDS)

    if entropy >= 3.6 and len(label) >= 10:
        return {
            "domain": host,
            "uri": raw,
            "reputation": "suspicious",
            "category": "possible_dga",
            "label_entropy": entropy,
            "suspicious_tld": suspicious_tld,
            "confidence": 80 if suspicious_tld else 70,
        }

    if suspicious_tld:
        return {
            "domain": host,
            "uri": raw,
            "reputation": "suspicious",
            "category": "high_risk_tld",
            "label_entropy": entropy,
            "suspicious_tld": True,
            "confidence": 65,
        }

    return {
        "domain": host,
        "uri": raw,
        "reputation": "clean_or_unlisted",
        "category": "none",
        "label_entropy": entropy,
        "suspicious_tld": False,
        "confidence": 55,
    }
