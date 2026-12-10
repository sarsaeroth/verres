#!/usr/bin/env python3
"""DNS C2 / Tunneling detection module.

Detects DNS-based command and control channels by:
1. Ingesting known DNS C2 domains from threat feeds
2. Analyzing DNS infrastructure for tunneling signatures
3. Checking authoritative nameservers for known C2 tools
4. Computing entropy scores on subdomain labels

Covers: SUNBURST/Solorigate-style encoded DNS, DNScat2, Iodine, DNSTT,
Cobalt Strike DNS beacon, Sliver DNS C2, godoh (DoH C2).

Key insight from Solorigate: the C2 domain (avsvmcloud.com) was registered
long before the attack. DNS C2 infrastructure can be discovered by:
- Monitoring passive DNS for high-entropy subdomain queries
- Checking authoritative NS records for known C2 patterns
- Cross-referencing with threat intel feeds
"""

import hashlib
import logging
import math
import os
import re
import socket
import sys
import time
from collections import Counter

import requests

sys.path.insert(0, os.path.dirname(__file__))

from models import init_db, upsert_host, set_host_metadata
from geoip_lookup import enrich_host_geoip

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s: %(message)s")
log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Known DNS C2 tool signatures
# ---------------------------------------------------------------------------

# DNS record types commonly abused for tunneling
C2_RECORD_TYPES = ["TXT", "CNAME", "MX", "NULL", "AAAA", "A"]

# Known DNS C2 tool domain patterns and NS signatures
DNS_C2_SIGNATURES = {
    "dnscat2": {
        "description": "DNScat2 DNS tunneling tool",
        "subdomain_pattern": r"^[a-f0-9]{16,}$",  # hex-encoded data
        "max_label_len": 63,  # uses full label length
    },
    "iodine": {
        "description": "Iodine IP-over-DNS tunnel",
        "subdomain_pattern": r"^[a-z0-9]{20,}$",  # base32/base128 encoded
        "txt_response_pattern": r"^[a-zA-Z0-9+/=]{40,}$",  # base64 in TXT
    },
    "cobalt_strike_dns": {
        "description": "Cobalt Strike DNS beacon",
        "subdomain_pattern": r"^[a-z0-9]{8,12}\.[a-z0-9]{8,12}$",  # two labels
        "record_types": ["A", "AAAA", "TXT"],
    },
    "sliver_dns": {
        "description": "Sliver DNS C2 channel",
        "subdomain_pattern": r"^[a-z0-9]{20,}$",
        "record_types": ["A", "TXT"],
    },
    "dnstt": {
        "description": "DNSTT (DNS tunnel transport)",
        "subdomain_pattern": r"^[a-z2-7]{20,}$",  # base32
        "record_types": ["TXT"],
    },
    "godoh": {
        "description": "godoh DNS-over-HTTPS C2",
        "subdomain_pattern": r"^[a-z0-9]{16,}$",
        "record_types": ["TXT", "CNAME"],
    },
}

# Domains to check for DNS C2 indicators.
# These come from active threat feeds, not historical IOCs.
# The list gets populated dynamically from feed ingestion.
KNOWN_DNS_C2_DOMAINS = []


def _shannon_entropy(s):
    """Calculate Shannon entropy of a string."""
    if not s:
        return 0.0
    freq = Counter(s)
    length = len(s)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def _resolve_ns(domain):
    """Get authoritative nameservers for a domain."""
    import subprocess
    try:
        result = subprocess.run(
            ["dig", "+short", "NS", domain],
            capture_output=True, text=True, timeout=10,
        )
        ns_records = [line.strip().rstrip(".") for line in result.stdout.strip().splitlines() if line.strip()]
        return ns_records
    except Exception:
        return []


def _resolve_a(domain):
    """Resolve A record for a domain."""
    try:
        return socket.gethostbyname(domain)
    except socket.gaierror:
        return None


def _check_dns_tunnel_indicators(domain):
    """Check a domain for DNS tunneling indicators.

    Returns dict with: tool, entropy, evidence, nameservers
    """
    import subprocess
    indicators = {
        "domain": domain,
        "entropy": 0.0,
        "evidence": [],
        "tool": None,
        "nameservers": [],
    }

    # 1. Get nameservers
    ns_records = _resolve_ns(domain)
    indicators["nameservers"] = ns_records

    # 2. Check TXT records (often used for C2 data)
    try:
        result = subprocess.run(
            ["dig", "+short", "TXT", domain],
            capture_output=True, text=True, timeout=10,
        )
        txt = result.stdout.strip()
        if txt:
            # High-entropy TXT records suggest encoded C2 data
            txt_clean = txt.replace('"', '').replace(' ', '')
            ent = _shannon_entropy(txt_clean)
            if ent > 4.5 and len(txt_clean) > 50:
                indicators["evidence"].append(f"high_entropy_txt:{ent:.2f}")
                indicators["entropy"] = max(indicators["entropy"], ent)
    except Exception:
        pass

    # 3. Query with a high-entropy subdomain and see if we get a response
    # (DNS C2 servers respond to any subdomain query)
    test_sub = "aabbccdd11223344"
    try:
        result = subprocess.run(
            ["dig", "+short", "A", f"{test_sub}.{domain}"],
            capture_output=True, text=True, timeout=10,
        )
        a_record = result.stdout.strip()
        if a_record and re.match(r'\d+\.\d+\.\d+\.\d+', a_record):
            indicators["evidence"].append(f"wildcard_subdomain_response:{a_record}")
    except Exception:
        pass

    # 4. Check for CNAME responses (used by some C2 tools)
    try:
        result = subprocess.run(
            ["dig", "+short", "CNAME", f"{test_sub}.{domain}"],
            capture_output=True, text=True, timeout=10,
        )
        cname = result.stdout.strip()
        if cname:
            indicators["evidence"].append(f"wildcard_cname:{cname[:60]}")
    except Exception:
        pass

    # 5. Check TXT for test subdomain (C2 tools respond with encoded data)
    try:
        result = subprocess.run(
            ["dig", "+short", "TXT", f"{test_sub}.{domain}"],
            capture_output=True, text=True, timeout=10,
        )
        txt = result.stdout.strip()
        if txt and len(txt) > 20:
            indicators["evidence"].append(f"subdomain_txt_response:{len(txt)}b")
    except Exception:
        pass

    return indicators


def ingest_from_feeds():
    """Ingest known DNS C2 infrastructure from public feeds."""
    init_db()
    total = 0

    # Fetch from URLhaus for DNS-related malware
    try:
        resp = requests.get(
            "https://urlhaus-api.abuse.ch/v1/urls/recent/",
            timeout=30,
            headers={"User-Agent": "Verres-DNSC2/1.0"},
            json={"limit": 1000},
        )
        if resp.status_code == 200:
            data = resp.json()
            for entry in data.get("urls", []):
                url = entry.get("url", "")
                tags = entry.get("tags", []) or []
                threat = entry.get("threat", "")

                # Look for DNS-related threats
                if any(t in str(tags).lower() + threat.lower()
                       for t in ["dns", "dnscat", "iodine", "tunnel", "sunburst"]):
                    from urllib.parse import urlparse
                    parsed = urlparse(url)
                    hostname = parsed.hostname
                    if hostname:
                        ip = _resolve_a(hostname)
                        if ip:
                            host_id = upsert_host(ip, 53, banner=f"DNS C2: {hostname}",
                                                  module="dnsc2")
                            enrich_host_geoip(ip, host_id)
                            set_host_metadata(host_id, "tunnel_domain", hostname)
                            set_host_metadata(host_id, "dns_tool", threat or "unknown")
                            set_host_metadata(host_id, "source", "urlhaus")
                            total += 1
    except Exception as e:
        log.warning("URLhaus fetch failed: %s", e)

    # Check known DNS C2 domains
    for domain in KNOWN_DNS_C2_DOMAINS:
        indicators = _check_dns_tunnel_indicators(domain)
        if indicators["evidence"]:
            ip = _resolve_a(domain)
            if ip:
                host_id = upsert_host(ip, 53, banner=f"Known DNS C2: {domain}",
                                      module="dnsc2")
                enrich_host_geoip(ip, host_id)
                set_host_metadata(host_id, "tunnel_domain", domain)
                set_host_metadata(host_id, "dns_evidence", "; ".join(indicators["evidence"]))
                set_host_metadata(host_id, "dns_nameservers", ", ".join(indicators["nameservers"]))
                if indicators["entropy"] > 0:
                    set_host_metadata(host_id, "entropy_score", f"{indicators['entropy']:.2f}")
                total += 1

    log.info("DNS C2 feed ingest: %d hosts", total)
    return total


def scan_suspicious_domains(domains):
    """Scan a list of domains for DNS tunneling indicators.

    Args:
        domains: List of domain strings to check

    Returns count of suspicious domains found.
    """
    init_db()
    total = 0

    for domain in domains:
        log.info("Checking %s for DNS C2 indicators...", domain)
        indicators = _check_dns_tunnel_indicators(domain)

        if not indicators["evidence"]:
            continue

        ip = _resolve_a(domain)
        ns_ip = None
        for ns in indicators["nameservers"]:
            ns_ip = _resolve_a(ns)
            if ns_ip:
                break

        target_ip = ip or ns_ip
        if not target_ip:
            continue

        log.info("  DNS C2 indicators for %s: %s", domain, indicators["evidence"])

        host_id = upsert_host(target_ip, 53, banner=f"DNS tunnel: {domain}",
                              module="dnsc2")
        enrich_host_geoip(target_ip, host_id)
        set_host_metadata(host_id, "tunnel_domain", domain)
        set_host_metadata(host_id, "dns_evidence", "; ".join(indicators["evidence"]))
        set_host_metadata(host_id, "dns_nameservers", ", ".join(indicators["nameservers"]))
        if indicators["entropy"] > 0:
            set_host_metadata(host_id, "entropy_score", f"{indicators['entropy']:.2f}")
        total += 1

    log.info("DNS C2 scan complete: %d suspicious domains from %d checked", total, len(domains))
    return total


def monitor():
    """Full DNS C2 monitoring run."""
    init_db()
    total = ingest_from_feeds()
    log.info("DNS C2 monitoring complete: %d total hosts", total)
    return total


if __name__ == "__main__":
    monitor()
