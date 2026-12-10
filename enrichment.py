"""Threat intelligence enrichment — queries public APIs for IP/hash attribution."""

import json
import logging
import time
from datetime import datetime, timedelta

import requests

from config import (
    VIRUSTOTAL_API_KEY,
    ABUSEIPDB_API_KEY,
    OTX_API_KEY,
    THREATFOX_API_KEY,
    MALBAZAAR_API_KEY,
    ENRICHMENT_CACHE_HOURS,
)
from models import (
    upsert_threat_intel,
    log_enrichment,
    get_last_enrichment_time,
    get_threat_intel_for_indicator,
    get_unenriched_ips,
    get_unenriched_hashes,
)

log = logging.getLogger(__name__)

_SESSION = requests.Session()
_SESSION.headers["User-Agent"] = "OpenDir-Intel/1.0"

RATE_LIMITS = {
    "threatfox": 1.0,
    "malbazaar": 1.0,
    "abuseipdb": 3.6,
    "virustotal": 15.0,
    "otx": 0.5,
}

_last_call = {}
_source_disabled_until = {}


def _rate_limit(source):
    """Sleep if needed to respect per-source rate limits. Returns False if source is temporarily disabled."""
    now = time.monotonic()

    # Check if source is temporarily disabled due to rate limiting
    disabled_until = _source_disabled_until.get(source, 0)
    if now < disabled_until:
        log.debug("Skipping %s (rate-limited, backoff until %.0fs from now)", source, disabled_until - now)
        return False

    delay = RATE_LIMITS.get(source, 1.0)
    last = _last_call.get(source, 0)
    elapsed = now - last
    if elapsed < delay:
        time.sleep(delay - elapsed)
    _last_call[source] = time.monotonic()
    return True


def _handle_rate_limit(source, indicator_type, indicator_value, backoff_seconds=300):
    """Handle a 429 or quota-exceeded response by disabling the source temporarily."""
    _source_disabled_until[source] = time.monotonic() + backoff_seconds
    log_enrichment(indicator_type, indicator_value, source, "rate_limited",
                   f"Backing off for {backoff_seconds}s")
    log.warning("%s rate limited — disabling for %ds", source, backoff_seconds)


def _is_cached(indicator_value, source):
    """Return True if the indicator was checked within the cache window."""
    last = get_last_enrichment_time(indicator_value, source)
    if not last:
        return False
    try:
        checked = datetime.fromisoformat(last)
        return datetime.utcnow() - checked < timedelta(hours=ENRICHMENT_CACHE_HOURS)
    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------------------
# ThreatFox (abuse.ch) — no API key needed
# ---------------------------------------------------------------------------

def _query_threatfox(indicator_value, indicator_type):
    """Query ThreatFox for IOC data."""
    if not THREATFOX_API_KEY:
        return
    if not _rate_limit("threatfox"):
        return
    try:
        resp = _SESSION.post(
            "https://threatfox-api.abuse.ch/api/v1/",
            json={"query": "search_ioc", "search_term": indicator_value},
            headers={"Auth-Key": THREATFOX_API_KEY},
            timeout=15,
        )
        if resp.status_code == 429:
            _handle_rate_limit("threatfox", indicator_type, indicator_value)
            return
        resp.raise_for_status()
        data = resp.json()
    except Exception as e:
        log_enrichment(indicator_type, indicator_value, "threatfox", "error", str(e))
        return

    if data.get("query_status") != "ok" or not data.get("data"):
        log_enrichment(indicator_type, indicator_value, "threatfox", "not_found")
        return

    for entry in data["data"][:5]:
        upsert_threat_intel(
            indicator_type=indicator_type,
            indicator_value=indicator_value,
            source="threatfox",
            threat_actor=entry.get("threat_type_desc"),
            malware_family=entry.get("malware_printable"),
            confidence=entry.get("confidence_level"),
            severity="high" if entry.get("threat_type") == "botnet_cc" else "medium",
            description=entry.get("reference"),
            tags=",".join(entry.get("tags") or []),
            raw_response=json.dumps(entry),
        )
        break  # one record per source

    log_enrichment(indicator_type, indicator_value, "threatfox", "success")


# ---------------------------------------------------------------------------
# MalBazaar (abuse.ch) — no API key needed, hash lookups only
# ---------------------------------------------------------------------------

def _query_malbazaar(hash_value):
    """Query MalBazaar for file hash data."""
    if not MALBAZAAR_API_KEY:
        return
    if not _rate_limit("malbazaar"):
        return
    try:
        resp = _SESSION.post(
            "https://mb-api.abuse.ch/api/v1/",
            data={"query": "get_info", "hash": hash_value},
            headers={"Auth-Key": MALBAZAAR_API_KEY},
            timeout=15,
        )
        if resp.status_code == 429:
            _handle_rate_limit("malbazaar", "hash", hash_value)
            return
        resp.raise_for_status()
        data = resp.json()
    except Exception as e:
        log_enrichment("hash", hash_value, "malbazaar", "error", str(e))
        return

    if data.get("query_status") != "ok" or not data.get("data"):
        log_enrichment("hash", hash_value, "malbazaar", "not_found")
        return

    entry = data["data"][0]
    tags = entry.get("tags") or []
    upsert_threat_intel(
        indicator_type="hash",
        indicator_value=hash_value,
        source="malbazaar",
        malware_family=entry.get("signature"),
        severity="high",
        description=f"Detection: {entry.get('intelligence', {}).get('clamav', 'N/A')}",
        tags=",".join(tags) if tags else None,
        raw_response=json.dumps(entry),
    )
    log_enrichment("hash", hash_value, "malbazaar", "success")


# ---------------------------------------------------------------------------
# AbuseIPDB — requires API key
# ---------------------------------------------------------------------------

def _query_abuseipdb(ip):
    """Query AbuseIPDB for IP reputation."""
    if not ABUSEIPDB_API_KEY:
        return
    if not _rate_limit("abuseipdb"):
        return
    try:
        resp = _SESSION.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": ""},
            headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
            timeout=15,
        )
        if resp.status_code == 429:
            _handle_rate_limit("abuseipdb", "ip", ip, backoff_seconds=600)
            return
        resp.raise_for_status()
        data = resp.json().get("data", {})
    except Exception as e:
        log_enrichment("ip", ip, "abuseipdb", "error", str(e))
        return

    score = data.get("abuseConfidenceScore", 0)
    if score == 0 and data.get("totalReports", 0) == 0:
        log_enrichment("ip", ip, "abuseipdb", "not_found")
        return

    severity = "critical" if score >= 80 else "high" if score >= 50 else "medium" if score >= 20 else "low"
    upsert_threat_intel(
        indicator_type="ip",
        indicator_value=ip,
        source="abuseipdb",
        confidence=score,
        severity=severity,
        description=f"ISP: {data.get('isp')} | Country: {data.get('countryCode')} | Reports: {data.get('totalReports')} | Usage: {data.get('usageType')}",
        tags=",".join(data.get("hostnames") or []) or None,
        raw_response=json.dumps(data),
    )
    log_enrichment("ip", ip, "abuseipdb", "success")


# ---------------------------------------------------------------------------
# VirusTotal — requires API key
# ---------------------------------------------------------------------------

def _query_virustotal(indicator_value, indicator_type):
    """Query VirusTotal v3 API."""
    if not VIRUSTOTAL_API_KEY:
        return
    if not _rate_limit("virustotal"):
        return

    if indicator_type == "hash":
        url = f"https://www.virustotal.com/api/v3/files/{indicator_value}"
    else:
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{indicator_value}"

    try:
        resp = _SESSION.get(
            url,
            headers={"x-apikey": VIRUSTOTAL_API_KEY},
            timeout=15,
        )
        if resp.status_code == 404:
            log_enrichment(indicator_type, indicator_value, "virustotal", "not_found")
            return
        if resp.status_code == 429:
            _handle_rate_limit("virustotal", indicator_type, indicator_value, backoff_seconds=60)
            return
        resp.raise_for_status()
        data = resp.json().get("data", {}).get("attributes", {})
    except Exception as e:
        log_enrichment(indicator_type, indicator_value, "virustotal", "error", str(e))
        return

    if indicator_type == "hash":
        stats = data.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        total = sum(stats.values()) if stats else 0
        severity = "critical" if malicious >= 10 else "high" if malicious >= 5 else "medium" if malicious > 0 else "low"
        popular = data.get("popular_threat_classification", {})
        family = None
        if popular.get("suggested_threat_label"):
            family = popular["suggested_threat_label"]
        upsert_threat_intel(
            indicator_type="hash",
            indicator_value=indicator_value,
            source="virustotal",
            malware_family=family,
            confidence=int(malicious / total * 100) if total else 0,
            severity=severity,
            description=f"Detections: {malicious}/{total}",
            tags=",".join(data.get("tags") or []) or None,
            raw_response=json.dumps({"stats": stats, "popular": popular}),
        )
    else:
        stats = data.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        severity = "high" if malicious >= 3 else "medium" if malicious > 0 else "low"
        upsert_threat_intel(
            indicator_type="ip",
            indicator_value=indicator_value,
            source="virustotal",
            confidence=min(malicious * 20, 100),
            severity=severity,
            description=f"Malicious: {malicious} | AS: {data.get('as_owner')} | Country: {data.get('country')}",
            raw_response=json.dumps({"stats": stats}),
        )

    log_enrichment(indicator_type, indicator_value, "virustotal", "success")


# ---------------------------------------------------------------------------
# AlienVault OTX — requires API key
# ---------------------------------------------------------------------------

def _query_otx(indicator_value, indicator_type):
    """Query AlienVault OTX DirectConnect API."""
    if not OTX_API_KEY:
        return
    if not _rate_limit("otx"):
        return

    if indicator_type == "hash":
        url = f"https://otx.alienvault.com/api/v1/indicators/file/{indicator_value}/general"
    else:
        url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{indicator_value}/general"

    try:
        resp = _SESSION.get(
            url,
            headers={"X-OTX-API-KEY": OTX_API_KEY},
            timeout=15,
        )
        if resp.status_code == 404:
            log_enrichment(indicator_type, indicator_value, "otx", "not_found")
            return
        if resp.status_code == 429:
            _handle_rate_limit("otx", indicator_type, indicator_value)
            return
        resp.raise_for_status()
        data = resp.json()
    except Exception as e:
        log_enrichment(indicator_type, indicator_value, "otx", "error", str(e))
        return

    pulses = data.get("pulse_info", {}).get("pulses", [])
    if not pulses:
        log_enrichment(indicator_type, indicator_value, "otx", "not_found")
        return

    all_tags = set()
    actors = set()
    families = set()
    for p in pulses[:10]:
        all_tags.update(p.get("tags") or [])
        for indicator in p.get("indicators", []):
            pass  # tags are at pulse level
        # Check for adversary field
        if p.get("adversary"):
            actors.add(p["adversary"])
        # Check TLP and malware families from tags
        for t in (p.get("tags") or []):
            tl = t.lower()
            if any(kw in tl for kw in ("rat", "trojan", "botnet", "ransomware", "stealer", "loader")):
                families.add(t)

    pulse_count = data.get("pulse_info", {}).get("count", 0)
    severity = "high" if pulse_count >= 5 else "medium" if pulse_count >= 1 else "low"

    upsert_threat_intel(
        indicator_type=indicator_type,
        indicator_value=indicator_value,
        source="otx",
        threat_actor=", ".join(actors) if actors else None,
        malware_family=", ".join(families) if families else None,
        confidence=min(pulse_count * 15, 100),
        severity=severity,
        description=f"Referenced in {pulse_count} OTX pulses",
        tags=",".join(list(all_tags)[:20]) or None,
        raw_response=json.dumps({"pulse_count": pulse_count, "first_pulse": pulses[0].get("name") if pulses else None}),
    )
    log_enrichment(indicator_type, indicator_value, "otx", "success")


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

def enrich_indicator(indicator_value, indicator_type, force=False):
    """Run all configured enrichment sources against an indicator.

    Returns list of threat_intel dicts.
    """
    sources = []

    if indicator_type == "ip":
        sources = [
            ("threatfox", lambda: _query_threatfox(indicator_value, "ip")),
            ("abuseipdb", lambda: _query_abuseipdb(indicator_value)),
            ("virustotal", lambda: _query_virustotal(indicator_value, "ip")),
            ("otx", lambda: _query_otx(indicator_value, "ip")),
        ]
    elif indicator_type == "hash":
        sources = [
            ("threatfox", lambda: _query_threatfox(indicator_value, "hash")),
            ("malbazaar", lambda: _query_malbazaar(indicator_value)),
            ("virustotal", lambda: _query_virustotal(indicator_value, "hash")),
            ("otx", lambda: _query_otx(indicator_value, "hash")),
        ]

    for source_name, query_fn in sources:
        if not force and _is_cached(indicator_value, source_name):
            log.debug("Skipping %s for %s (cached)", source_name, indicator_value[:16])
            continue
        try:
            query_fn()
        except Exception:
            log.exception("Enrichment error: %s / %s", source_name, indicator_value[:16])

    return get_threat_intel_for_indicator(indicator_value)


def enrich_all_unenriched(max_items=100):
    """Backfill enrichment for indicators that haven't been checked yet."""
    count = 0

    for row in get_unenriched_ips(max_items):
        log.info("Enriching IP: %s", row["ip"])
        enrich_indicator(row["ip"], "ip")
        count += 1

    for row in get_unenriched_hashes(max_items):
        log.info("Enriching hash: %s", row["sha256"][:16])
        enrich_indicator(row["sha256"], "hash")
        count += 1

    log.info("Enrichment backfill complete: %d indicators processed", count)
    return count
