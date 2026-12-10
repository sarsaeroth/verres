"""Enumerate hosts via Censys Platform API."""

import logging
import os
from config import CENSYS_MAX_RESULTS

log = logging.getLogger(__name__)

# Support both env var names
CENSYS_PAT = os.environ.get("CENSYS_PAT", "")


def _get_client():
    """Get a Censys Platform SDK client, or None if not configured."""
    if not CENSYS_PAT:
        return None
    try:
        from censys_platform import SDK
        return SDK(personal_access_token=CENSYS_PAT)
    except Exception as e:
        log.error("Failed to init Censys client: %s", e)
        return None


def enumerate_hosts(query, max_results=None):
    """Query Censys with a search string.

    Yields dicts with keys: ip, port, protocol, banner, metadata.
    """
    client = _get_client()
    if not client:
        log.debug("Censys not configured, skipping")
        return

    if max_results is None:
        max_results = CENSYS_MAX_RESULTS

    log.info("Searching Censys: %s (max %d)", query, max_results)

    count = 0
    try:
        from censys_platform import SearchQueryInputBody
        body = SearchQueryInputBody(
            query=query,
            per_page=min(max_results, 100),
            resource="hosts",
        )
        result = client.global_data.search(search_query_input_body=body)

        for host in (result.result.hits or []):
            if count >= max_results:
                break

            ip = host.ip or ""
            for svc in (host.services or []):
                if count >= max_results:
                    break

                port = svc.port or 0
                has_tls = svc.tls is not None
                protocol = "https" if has_tls else "http"

                metadata = {}

                # TLS/cert info
                if svc.tls and svc.tls.certificates:
                    leaf = getattr(svc.tls.certificates, "leaf_data", None)
                    if leaf:
                        issuer = getattr(leaf, "issuer", None)
                        subject = getattr(leaf, "subject", None)
                        if issuer:
                            metadata["cert_issuer"] = getattr(issuer, "common_name", None) or getattr(issuer, "organization", None)
                        if subject:
                            metadata["cert_subject"] = getattr(subject, "common_name", None) or getattr(subject, "organization", None)
                        fp = getattr(leaf, "fingerprint", None)
                        if fp:
                            metadata["cert_fingerprint"] = fp

                # JARM
                if svc.jarm:
                    jarm_fp = getattr(svc.jarm, "fingerprint", None)
                    if jarm_fp:
                        metadata["jarm"] = jarm_fp

                # HTTP info
                if svc.http and svc.http.response:
                    resp = svc.http.response
                    metadata["http_title"] = getattr(resp, "html_title", None)
                    metadata["http_status"] = getattr(resp, "status_code", None)

                banner_text = getattr(svc, "banner", "") or ""
                metadata = {k: v for k, v in metadata.items() if v is not None}

                yield {
                    "ip": ip,
                    "port": port,
                    "protocol": protocol,
                    "banner": str(banner_text)[:2000],
                    "metadata": metadata,
                }
                count += 1

        log.info("Censys enumeration complete: %d results", count)

    except Exception as e:
        error_str = str(e).lower()
        if "rate" in error_str or "quota" in error_str or "429" in error_str:
            log.warning("Censys rate limit after %d results: %s", count, e)
        elif "credentials" in error_str or "401" in error_str or "unauthorized" in error_str:
            log.warning("Censys auth failed (token may be inactive): %s", e)
        else:
            log.error("Censys API error: %s", e)


def enumerate_module(module_def, max_results_per_query=None):
    """Run all Censys queries for a module, deduplicating by ip:port."""
    seen = set()
    for query in module_def.get("censys_queries", []):
        for host in enumerate_hosts(query, max_results=max_results_per_query):
            key = (host["ip"], host["port"])
            if key not in seen:
                seen.add(key)
                yield host
