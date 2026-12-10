"""Enumerate hosts via Shodan for any module."""

import logging
import shodan
from config import SHODAN_API_KEY, SHODAN_MAX_RESULTS

log = logging.getLogger(__name__)


def enumerate_hosts(query, max_results=None):
    """Query Shodan with an arbitrary search string.

    Yields dicts with keys: ip, port, protocol, banner, and raw shodan
    metadata (ssl certs, JARM, http info, etc).
    """
    if not SHODAN_API_KEY:
        raise RuntimeError("SHODAN_API_KEY not set")

    if max_results is None:
        max_results = SHODAN_MAX_RESULTS

    api = shodan.Shodan(SHODAN_API_KEY)
    log.info("Searching Shodan: %s (max %d)", query, max_results)

    count = 0
    try:
        for banner in api.search_cursor(query):
            if count >= max_results:
                break

            ip = banner.get("ip_str", "")
            port = banner.get("port", 80)
            has_ssl = "ssl" in banner
            protocol = "https" if has_ssl else "http"

            # Extract metadata for C2 fingerprinting
            metadata = {}
            if has_ssl:
                ssl_info = banner.get("ssl", {})
                cert = ssl_info.get("cert", {})
                metadata["jarm"] = ssl_info.get("jarm")
                metadata["cert_serial"] = str(cert.get("serial")) if cert.get("serial") else None
                issuer = cert.get("issuer", {})
                metadata["cert_issuer"] = issuer.get("CN") or issuer.get("O") or None
                subject = cert.get("subject", {})
                metadata["cert_subject"] = subject.get("CN") or subject.get("O") or None
                metadata["cert_fingerprint"] = ssl_info.get("cert", {}).get("fingerprint", {}).get("sha256")

            http_info = banner.get("http", {})
            if http_info:
                metadata["http_title"] = http_info.get("title")
                metadata["http_server"] = http_info.get("server")
                metadata["http_status"] = http_info.get("status")

            # Strip None values
            metadata = {k: v for k, v in metadata.items() if v is not None}

            yield {
                "ip": ip,
                "port": port,
                "protocol": protocol,
                "banner": banner.get("data", "")[:2000],
                "metadata": metadata,
            }
            count += 1

        log.info("Shodan enumeration complete: %d hosts found", count)
    except shodan.APIError as e:
        error_str = str(e).lower()
        if "rate limit" in error_str or "query credits" in error_str or "access denied" in error_str:
            log.warning("Shodan API limit reached after %d results: %s", count, e)
            log.warning("Continuing with %d hosts already enumerated", count)
        else:
            log.error("Shodan API error: %s", e)
            raise


def enumerate_module(module_def, max_results_per_query=None):
    """Run all Shodan + Censys queries for a module, deduplicating by ip:port.

    Args:
        module_def: A module dict from modules.py
        max_results_per_query: Max results per individual query

    Yields deduplicated host dicts.
    """
    seen = set()

    # Shodan queries
    for query in module_def.get("shodan_queries", []):
        try:
            for host in enumerate_hosts(query, max_results=max_results_per_query):
                key = (host["ip"], host["port"])
                if key not in seen:
                    seen.add(key)
                    yield host
        except Exception:
            log.exception("Shodan query failed: %s", query)

    # Censys queries
    try:
        from censys_enum import enumerate_module as censys_enumerate
        for host in censys_enumerate(module_def, max_results_per_query=max_results_per_query):
            key = (host["ip"], host["port"])
            if key not in seen:
                seen.add(key)
                yield host
    except ImportError:
        pass
    except Exception:
        log.exception("Censys enumeration failed for module %s", module_def.get("slug"))
