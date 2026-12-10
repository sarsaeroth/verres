"""Scan orchestrator — runs Shodan enumeration and processing per module."""

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed

from shodan_enum import enumerate_module
from downloader import crawl_and_download, DiskFullError
from models import init_db, upsert_host, set_host_metadata
from modules import MODULES, get_all_modules
from config import ENRICHMENT_ENABLED, ENRICHMENT_ON_SCAN
from tls_fingerprint import fingerprint_host

log = logging.getLogger(__name__)

MAX_WORKERS = 3


def _process_c2_host(host, module_slug):
    """Record a C2 host and its metadata (no file crawling)."""
    host_id = upsert_host(host["ip"], host["port"], host["banner"], module=module_slug)
    for key, value in host.get("metadata", {}).items():
        set_host_metadata(host_id, key, str(value))

    if ENRICHMENT_ENABLED and ENRICHMENT_ON_SCAN:
        try:
            from enrichment import enrich_indicator
            enrich_indicator(host["ip"], "ip")
        except Exception:
            log.debug("IP enrichment failed for %s, continuing", host["ip"])

    return host_id


def scan_module(module_slug, max_results_per_query=None):
    """Run a scan for a single module.

    Returns count of hosts/files processed.
    """
    module_def = MODULES.get(module_slug)
    if not module_def:
        log.error("Unknown module: %s", module_slug)
        return 0

    init_db()
    log.info("=== Scanning module: %s ===", module_def["name"])

    hosts = list(enumerate_module(module_def, max_results_per_query=max_results_per_query))
    log.info("Enumerated %d hosts for %s", len(hosts), module_def["name"])

    if not hosts:
        return 0

    if module_def.get("crawl_files"):
        return _scan_opendir(hosts, module_slug)
    else:
        return _scan_c2(hosts, module_slug)


def _fingerprint_https_opendir(host, module_slug):
    """Capture TLS fingerprints + cert metadata for HTTPS open directories.

    Skips HTTP hosts. JARM/JA3S/JA4S/JA4X give us a TLS-stack fingerprint and
    cert pattern that's useful for clustering open-directory infrastructure
    across IP rotations, independent of the file content we're about to crawl.
    """
    if host.get("protocol") != "https":
        return
    try:
        meta = fingerprint_host(host["ip"], host["port"])
    except Exception as e:
        log.debug("Opendir TLS fingerprint failed for %s:%d: %s",
                  host["ip"], host["port"], e)
        return
    if not meta:
        return
    host_id = upsert_host(host["ip"], host["port"], host.get("banner", ""),
                          module=module_slug)
    for k, v in meta.items():
        set_host_metadata(host_id, k, str(v))


def _scan_opendir(hosts, module_slug):
    """Open directory scan: TLS-fingerprint HTTPS hosts, then crawl files."""
    total_files = 0
    errors = 0

    for host in hosts:
        _fingerprint_https_opendir(host, module_slug)

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {}
        for host in hosts:
            future = executor.submit(
                crawl_and_download,
                host["ip"],
                host["port"],
                host["protocol"],
                host["banner"],
                module_slug,
            )
            futures[future] = host

        disk_full = False
        for future in as_completed(futures):
            host = futures[future]
            try:
                count = future.result()
                total_files += count
                log.info("Host %s:%d — %d files", host["ip"], host["port"], count)
            except DiskFullError as e:
                log.warning("Stopping scan — %s", e)
                disk_full = True
                for f in futures:
                    f.cancel()
                break
            except Exception:
                errors += 1
                log.exception("Error crawling %s:%d", host["ip"], host["port"])

        if disk_full:
            log.warning("=== Scan stopped early due to low disk space ===")

    log.info("=== %s scan complete: %d files from %d hosts (%d errors) ===",
             module_slug, total_files, len(hosts), errors)
    return total_files


def _scan_c2(hosts, module_slug):
    """C2 scan: just record hosts and metadata, no file crawling."""
    count = 0
    for host in hosts:
        try:
            _process_c2_host(host, module_slug)
            count += 1
            log.info("Recorded %s server: %s:%d", module_slug, host["ip"], host["port"])
        except Exception:
            log.exception("Error recording %s:%d", host["ip"], host["port"])

    log.info("=== %s scan complete: %d hosts recorded ===", module_slug, count)
    return count


def run_full_scan(module_slugs=None, max_results_per_query=None):
    """Scan one or more modules. If module_slugs is None, scan all."""
    init_db()
    if module_slugs is None:
        module_slugs = [m["slug"] for m in get_all_modules()]

    log.info("=== Starting scan for modules: %s ===", ", ".join(module_slugs))

    total = 0
    for slug in module_slugs:
        try:
            total += scan_module(slug, max_results_per_query=max_results_per_query)
        except Exception:
            log.exception("Module scan failed: %s", slug)

    log.info("=== Full scan complete: %d total items across %d modules ===",
             total, len(module_slugs))
    return total


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    run_full_scan()
