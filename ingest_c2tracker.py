#!/usr/bin/env python3
"""Ingest C2 server IPs from montysecurity/C2-Tracker into the database."""

import logging
import sys
import os
import requests

sys.path.insert(0, os.path.dirname(__file__))

from models import init_db, upsert_host
from geoip_lookup import enrich_host_geoip

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s: %(message)s")
log = logging.getLogger(__name__)

BASE_URL = "https://raw.githubusercontent.com/montysecurity/C2-Tracker/main/data"

# Map C2-Tracker filenames to our module slugs and default ports.
# Feeds that don't map to an existing module go to a generic slug so we
# can still track them; add proper modules in modules.py if you want a
# dedicated page.
FEEDS = {
    # --- Modules we already have ---
    "Cobalt Strike C2 IPs.txt":      {"module": "cobaltstrike",  "port": 443, "banner": "Cobalt Strike team server (C2-Tracker)"},
    "Sliver C2 IPs.txt":             {"module": "sliver",        "port": 443, "banner": "Sliver C2 listener (C2-Tracker)"},
    "Havoc C2 IPs.txt":              {"module": "havoc",         "port": 443, "banner": "Havoc C2 demon listener (C2-Tracker)"},
    "Mythic C2 IPs.txt":             {"module": "mythic",        "port": 443, "banner": "Mythic C2 server (C2-Tracker)"},
    "Brute Ratel C4 IPs.txt":        {"module": "bruteratel",    "port": 443, "banner": "Brute Ratel C4 server (C2-Tracker)"},
    "Metasploit Framework C2 IPs.txt": {"module": "empire",      "port": 443, "banner": "Metasploit Framework C2 (C2-Tracker)"},
    "Covenant C2 IPs.txt":           {"module": "covenant",      "port": 443, "banner": "Covenant C2 server (C2-Tracker)"},
    "NimPlant C2 IPs.txt":           {"module": "ninja",         "port": 443, "banner": "NimPlant C2 server (C2-Tracker)"},
    # --- Additional C2s / RATs from the tracker ---
    "Caldera C2 IPs.txt":            {"module": "caldera",       "port": 8888, "banner": "MITRE CALDERA C2 (C2-Tracker)"},
    "Villain C2 IPs.txt":            {"module": "villain",       "port": 443, "banner": "Villain C2 server (C2-Tracker)"},
    "Viper C2 IPs.txt":              {"module": "viper",         "port": 443, "banner": "Viper C2 server (C2-Tracker)"},
    "Supershell C2 IPs.txt":         {"module": "supershell",    "port": 443, "banner": "SuperShell C2 server (C2-Tracker)"},
    "PANDA C2 IPs.txt":              {"module": "panda",         "port": 443, "banner": "PANDA C2 server (C2-Tracker)"},
    "Quasar RAT IPs.txt":            {"module": "quasarrat",     "port": 4782, "banner": "Quasar RAT C2 (C2-Tracker)"},
    "AsyncRAT IPs.txt":              {"module": "asyncrat",      "port": 6606, "banner": "AsyncRAT C2 (C2-Tracker)"},
    "DcRAT IPs.txt":                 {"module": "dcrat",         "port": 443, "banner": "DcRAT C2 (C2-Tracker)"},
    "Remcos RAT IPs.txt":            {"module": "remcos",        "port": 443, "banner": "Remcos RAT C2 (C2-Tracker)"},
    "njRAT Trojan IPs.txt":          {"module": "njrat",         "port": 5552, "banner": "njRAT C2 (C2-Tracker)"},
    "ShadowPad IPs.txt":             {"module": "shadowpad",     "port": 443, "banner": "ShadowPad C2 (C2-Tracker)"},
    "Vshell C2 IPs.txt":             {"module": "vshell",        "port": 443, "banner": "Vshell C2 server (C2-Tracker)"},
    "RedGuard C2 IPs.txt":           {"module": "redguard",      "port": 443, "banner": "RedGuard C2 redirector (C2-Tracker)"},
    # OAST
    "BurpSuite IPs.txt":             {"module": "oast",          "port": 443, "banner": "Burp Collaborator / BurpSuite (C2-Tracker)"},
}


def fetch_ips(filename):
    """Download an IP list from C2-Tracker."""
    url = f"{BASE_URL}/{requests.utils.quote(filename)}"
    try:
        resp = requests.get(url, timeout=30)
        if resp.status_code == 404:
            log.warning("Feed not found: %s", filename)
            return []
        resp.raise_for_status()
        ips = [line.strip() for line in resp.text.strip().splitlines() if line.strip()]
        return ips
    except Exception as e:
        log.error("Failed to fetch %s: %s", filename, e)
        return []


def ingest():
    init_db()
    total = 0

    for filename, meta in FEEDS.items():
        log.info("Fetching %s ...", filename)
        ips = fetch_ips(filename)
        if not ips:
            continue

        log.info("Ingesting %d IPs for %s", len(ips), meta["module"])
        for ip in ips:
            host_id = upsert_host(ip, meta["port"], banner=meta["banner"], module=meta["module"])
            enrich_host_geoip(ip, host_id)
            total += 1

        log.info("  -> %s: %d hosts loaded", meta["module"], len(ips))

    log.info("Ingestion complete: %d total hosts across all feeds", total)
    return total


if __name__ == "__main__":
    ingest()
