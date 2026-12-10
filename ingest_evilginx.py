#!/usr/bin/env python3
"""Ingest evilginx/AitM phishing infrastructure from public feeds.

Sources:
- PhishTank (phishtank.org) — community-reported phishing URLs
- URLhaus (urlhaus.abuse.ch) — malware/phishing URL feed
- OpenPhish — phishing intelligence feed
- Certificate Transparency logs for typosquat domains
"""

import logging
import os
import re
import sys

import requests

sys.path.insert(0, os.path.dirname(__file__))

from models import init_db, upsert_host, set_host_metadata
from geoip_lookup import enrich_host_geoip

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s: %(message)s")
log = logging.getLogger(__name__)

# Brands that evilginx phishlets target — used to filter feeds
TARGET_BRANDS = [
    "microsoft", "outlook", "office365", "azure", "entra", "onedrive", "sharepoint",
    "google", "gmail", "youtube",
    "okta", "auth0",
    "proton", "protonmail",
    "aws", "amazon",
    "github", "gitlab",
    "linkedin", "facebook", "meta",
    "dropbox", "slack", "zoom",
    "apple", "icloud",
]


def _resolve_to_ip(domain):
    """Resolve a domain to an IP address."""
    import socket
    try:
        return socket.gethostbyname(domain)
    except socket.gaierror:
        return None


def fetch_openphish():
    """Fetch the OpenPhish community feed (free, updated hourly)."""
    try:
        resp = requests.get("https://openphish.com/feed.txt", timeout=30)
        resp.raise_for_status()
        urls = [line.strip() for line in resp.text.strip().splitlines() if line.strip()]
        return urls
    except Exception as e:
        log.warning("OpenPhish fetch failed: %s", e)
        return []


def fetch_phishtank():
    """Fetch PhishTank verified online phishing URLs (CSV)."""
    try:
        resp = requests.get(
            "http://data.phishtank.com/data/online-valid.csv",
            timeout=60,
            headers={"User-Agent": "phishtank/verres"},
        )
        resp.raise_for_status()
        urls = []
        for line in resp.text.strip().splitlines()[1:]:  # skip CSV header
            parts = line.split(",")
            if len(parts) >= 2:
                url = parts[1].strip('"')
                urls.append(url)
        return urls
    except Exception as e:
        log.warning("PhishTank fetch failed: %s", e)
        return []


def ingest(module="evilginx"):
    """Ingest brand-targeted AitM phishing URLs into the given module.

    The same generic AitM phishing feeds (OpenPhish, PhishTank) feed both
    'evilginx' and 'modlishka' modules — the feeds don't pre-classify which
    kit a host runs, so we ingest under whichever module the caller picks.
    The c2_probe fingerprint functions run both Evilginx and Modlishka
    detectors against each host and surface kit-specific confidence levels.
    """
    init_db()
    total = 0

    # Collect URLs from feeds
    log.info("Fetching phishing feeds for module=%s...", module)
    all_urls = []
    all_urls.extend(fetch_openphish())
    log.info("  OpenPhish: %d URLs", len(all_urls))

    # Filter for URLs targeting brands evilginx typically phishes
    brand_urls = []
    for url in all_urls:
        url_lower = url.lower()
        for brand in TARGET_BRANDS:
            if brand in url_lower:
                brand_urls.append(url)
                break

    log.info("  Brand-targeted URLs: %d / %d total", len(brand_urls), len(all_urls))

    # Extract unique domains/IPs and ingest
    seen_hosts = set()
    for url in brand_urls:
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            hostname = parsed.hostname
            port = parsed.port or (443 if parsed.scheme == "https" else 80)

            if not hostname:
                continue

            # Check if it's already an IP
            if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', hostname):
                ip = hostname
            else:
                ip = _resolve_to_ip(hostname)

            if not ip:
                continue

            key = (ip, port)
            if key in seen_hosts:
                continue
            seen_hosts.add(key)

            host_id = upsert_host(ip, port, banner=f"Phishing URL: {url[:200]}", module=module)
            enrich_host_geoip(ip, host_id)
            set_host_metadata(host_id, "phish_url", url[:500])
            set_host_metadata(host_id, "phish_domain", hostname)

            # Tag the target brand
            for brand in TARGET_BRANDS:
                if brand in url.lower():
                    set_host_metadata(host_id, "phishlet_target", brand)
                    break

            total += 1
        except Exception:
            continue

    log.info("Ingested %d unique phishing hosts for %s module", total, module)
    return total


if __name__ == "__main__":
    ingest()
