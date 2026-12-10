"""GeoIP lookups using MaxMind GeoLite2 database."""

import logging
import os
from config import GEOIP_DB_PATH

log = logging.getLogger(__name__)

_reader = None


def _get_reader():
    global _reader
    if _reader is not None:
        return _reader
    if not os.path.exists(GEOIP_DB_PATH):
        log.warning("GeoIP database not found at %s", GEOIP_DB_PATH)
        return None
    try:
        import geoip2.database
        _reader = geoip2.database.Reader(GEOIP_DB_PATH)
        return _reader
    except Exception as e:
        log.error("Failed to open GeoIP database: %s", e)
        return None


def lookup_ip(ip):
    """Look up GeoIP data for an IP address.

    Returns dict with country, city, lat, lon, asn info, or empty dict.
    """
    reader = _get_reader()
    if not reader:
        return {}
    try:
        resp = reader.city(ip)
        result = {}
        if resp.country.iso_code:
            result["country"] = resp.country.iso_code
            result["country_name"] = resp.country.name
        if resp.city.name:
            result["city"] = resp.city.name
        if resp.location.latitude is not None:
            result["lat"] = resp.location.latitude
            result["lon"] = resp.location.longitude
        if resp.subdivisions.most_specific.name:
            result["region"] = resp.subdivisions.most_specific.name
        return result
    except Exception:
        return {}


def enrich_host_geoip(ip, host_id):
    """Look up GeoIP for an IP and store as host metadata."""
    from models import set_host_metadata
    geo = lookup_ip(ip)
    for k, v in geo.items():
        set_host_metadata(host_id, f"geo_{k}", str(v))
    return geo


def refresh_geoip_db():
    """Download the latest GeoLite2-City database."""
    global _reader
    import requests
    url = "https://git.io/GeoLite2-City.mmdb"
    tmp_path = GEOIP_DB_PATH + ".tmp"
    try:
        log.info("Downloading GeoLite2-City database...")
        resp = requests.get(url, timeout=120, stream=True)
        resp.raise_for_status()
        os.makedirs(os.path.dirname(GEOIP_DB_PATH) or ".", exist_ok=True)
        with open(tmp_path, "wb") as f:
            for chunk in resp.iter_content(chunk_size=8192):
                f.write(chunk)
        os.replace(tmp_path, GEOIP_DB_PATH)
        _reader = None  # Force reload on next lookup
        log.info("GeoLite2-City database updated (%d bytes)", os.path.getsize(GEOIP_DB_PATH))
    except Exception as e:
        log.error("Failed to refresh GeoIP database: %s", e)
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
