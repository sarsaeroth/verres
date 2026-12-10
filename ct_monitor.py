#!/usr/bin/env python3
"""Certificate Transparency log monitoring for phishing domains.

Queries crt.sh for newly issued certificates matching brand typosquat
patterns. New domains are added to the evilginx module for Tor probing.

SUNBURST/Solorigate lesson: attackers register infrastructure in advance.
CT monitoring catches them at cert issuance time, often before the
phishing campaign launches.
"""

import json
import logging
import os
import re
import sys
import time
from datetime import datetime, timedelta

import requests

sys.path.insert(0, os.path.dirname(__file__))

from models import init_db, upsert_host, set_host_metadata
from geoip_lookup import enrich_host_geoip

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s: %(message)s")
log = logging.getLogger(__name__)

# Brand patterns to monitor in CT logs.
# Each entry: (search_term, brand_name, exclude_orgs)
# crt.sh supports % as wildcard
CT_WATCH_PATTERNS = [
    # Microsoft — broad patterns that catch real phishing
    ("%.microsoftonline.%", "Microsoft 365", ["Microsoft Corporation", "Microsoft IT"]),
    ("%microsoftonline--%", "Microsoft 365", ["Microsoft Corporation"]),
    ("%microsoftonline.com.%", "Microsoft 365", ["Microsoft Corporation"]),
    ("%login.microsoft%", "Microsoft 365", ["Microsoft Corporation"]),
    ("%msftauth%", "Microsoft 365", ["Microsoft Corporation"]),
    ("%azuread%", "Microsoft 365", ["Microsoft Corporation"]),
    ("%outlook.com.%", "Microsoft 365", ["Microsoft Corporation"]),
    # Google
    ("%accounts.google.%", "Google", ["Google LLC", "Google Trust Services"]),
    ("%google.com--%", "Google", ["Google LLC"]),
    ("%signin.google%", "Google", ["Google LLC", "Google Trust Services"]),
    # Okta — attackers commonly target Okta
    ("%okta.com.%", "Okta", ["Okta, Inc.", "DigiCert"]),
    ("%oktapreview%", "Okta", ["Okta, Inc."]),
    # ProtonMail
    ("%proton.me.%", "ProtonMail", ["Proton AG"]),
    # Generic auth impersonation
    ("%sso-%.com", "SSO Phishing", []),
    ("%auth-%.com", "Auth Phishing", []),
]


def _resolve_domain(domain):
    """Resolve domain to IP."""
    import socket
    try:
        return socket.gethostbyname(domain)
    except socket.gaierror:
        return None


def query_crtsh(pattern, hours_back=24):
    """Query crt.sh for certificates matching a pattern issued within a time window.

    Returns list of dicts with: domain, issuer, not_before, not_after, serial
    """
    results = []
    try:
        resp = requests.get(
            "https://crt.sh/",
            params={
                "q": pattern,
                "output": "json",
            },
            timeout=30,
            headers={"User-Agent": "Verres-CTMonitor/1.0"},
        )
        if resp.status_code != 200:
            log.warning("crt.sh returned %d for pattern %s", resp.status_code, pattern)
            return []

        data = resp.json()
        cutoff = datetime.utcnow() - timedelta(hours=hours_back)

        for entry in data:
            # Parse the not_before date
            not_before_str = entry.get("not_before", "")
            try:
                not_before = datetime.fromisoformat(not_before_str.replace("T", " ").split(".")[0])
            except (ValueError, AttributeError):
                continue

            if not_before < cutoff:
                continue

            common_name = entry.get("common_name", "")
            issuer_name = entry.get("issuer_name", "")
            name_value = entry.get("name_value", "")

            results.append({
                "domain": common_name,
                "name_value": name_value,
                "issuer": issuer_name,
                "not_before": not_before_str,
                "not_after": entry.get("not_after", ""),
                "serial": entry.get("serial_number", ""),
                "id": entry.get("id"),
            })

    except requests.RequestException as e:
        log.warning("crt.sh query failed for %s: %s", pattern, e)
    except (json.JSONDecodeError, ValueError) as e:
        log.warning("crt.sh JSON parse error for %s: %s", pattern, e)

    return results


def monitor_ct_logs(hours_back=24):
    """Monitor CT logs for suspicious cert issuances and ingest into evilginx module.

    Returns count of new hosts added.
    """
    init_db()
    total = 0
    seen_domains = set()

    for pattern, brand, exclude_orgs in CT_WATCH_PATTERNS:
        log.info("Querying crt.sh: %s (brand: %s)", pattern, brand)
        results = query_crtsh(pattern, hours_back=hours_back)

        for entry in results:
            domain = entry["domain"]
            issuer = entry["issuer"]

            # Skip if issued by the legitimate brand's CA
            if any(org in issuer for org in exclude_orgs):
                continue

            # Skip wildcards and duplicates
            if domain.startswith("*."):
                domain = domain[2:]
            if domain in seen_domains:
                continue
            seen_domains.add(domain)

            # Also process SAN entries
            for san in (entry.get("name_value", "") or "").split("\n"):
                san = san.strip()
                if san.startswith("*."):
                    san = san[2:]
                if san and san != domain:
                    seen_domains.add(san)

            # Resolve to IP
            ip = _resolve_domain(domain)
            if not ip:
                log.debug("  Cannot resolve: %s", domain)
                continue

            log.info("  CT hit: %s -> %s (brand: %s, issuer: %s)",
                     domain, ip, brand, issuer[:60])

            # Ingest into evilginx module
            host_id = upsert_host(ip, 443, banner=f"CT monitor: {domain}", module="evilginx")
            enrich_host_geoip(ip, host_id)
            set_host_metadata(host_id, "phish_domain", domain)
            set_host_metadata(host_id, "phishlet_target", brand)
            set_host_metadata(host_id, "ct_issuer", issuer[:200])
            set_host_metadata(host_id, "ct_not_before", entry["not_before"])
            set_host_metadata(host_id, "ct_source", "crt.sh")
            total += 1

        # Rate limit crt.sh queries
        time.sleep(2)

    log.info("CT monitoring complete: %d new phishing hosts from %d patterns",
             total, len(CT_WATCH_PATTERNS))
    return total


if __name__ == "__main__":
    # Default: check last 7 days on first run, then hourly for last hour
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--hours", type=int, default=168, help="Hours to look back (default 168 = 7 days)")
    args = parser.parse_args()
    monitor_ct_logs(hours_back=args.hours)
