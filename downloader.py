"""Recursively crawl open directories and download all files via Tor."""

import hashlib
import logging
import os
import re
import shutil
import time
from urllib.parse import urljoin, urlparse, unquote

import requests
from bs4 import BeautifulSoup

from config import (
    TOR_SOCKS_PROXY,
    DOWNLOAD_DIR,
    MAX_FILE_SIZE_MB,
    DOWNLOAD_TIMEOUT,
    MIN_FREE_DISK_GB,
    ENRICHMENT_ENABLED,
    ENRICHMENT_ON_SCAN,
)
from models import upsert_host, upsert_file, link_host_file

log = logging.getLogger(__name__)

# File extensions to always grab — expand as needed
# Empty set means grab everything
SKIP_EXTENSIONS = set()

# Directories/paths to skip (common false positives in directory listings)
SKIP_PATHS = {".", "..", "../", "./"}

# Rate limiting between requests to same host (seconds)
REQUEST_DELAY = 1.0


class DiskFullError(Exception):
    """Raised when free disk space drops below the configured threshold."""


def _check_disk_space():
    """Raise DiskFullError if free space is below MIN_FREE_DISK_GB."""
    free_bytes = shutil.disk_usage(DOWNLOAD_DIR if os.path.exists(DOWNLOAD_DIR) else "/").free
    free_gb = free_bytes / (1024 ** 3)
    if free_gb < MIN_FREE_DISK_GB:
        raise DiskFullError(
            f"Free disk space ({free_gb:.1f} GB) is below threshold ({MIN_FREE_DISK_GB} GB). Stopping downloads."
        )


def _get_tor_session():
    """Create a requests session routed through Tor SOCKS5 proxy."""
    session = requests.Session()
    session.proxies = {
        "http": TOR_SOCKS_PROXY,
        "https": TOR_SOCKS_PROXY,
    }
    session.headers["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"
    return session


def _is_directory_link(href, text):
    """Heuristic: does this link point to a subdirectory?"""
    if href.endswith("/"):
        return True
    # Some servers don't add trailing slash; check for lack of extension
    path = urlparse(href).path
    basename = os.path.basename(path.rstrip("/"))
    if "." not in basename and not path.endswith("/"):
        # Could be directory or extensionless file — treat as potential dir
        return None  # ambiguous
    return False


def _parse_directory_listing(html, base_url):
    """Parse an open directory HTML page and extract file/dir links.

    Returns list of dicts: {url, name, is_dir}
    """
    soup = BeautifulSoup(html, "lxml")
    entries = []
    seen_urls = set()

    for a_tag in soup.find_all("a", href=True):
        href = a_tag["href"]
        text = a_tag.get_text(strip=True)

        # Skip parent/self links and common noise
        if href in SKIP_PATHS or text in SKIP_PATHS:
            continue
        if href.startswith("?") or href.startswith("#"):
            continue
        if href.startswith("mailto:"):
            continue

        full_url = urljoin(base_url, href)

        # Stay within the same host
        if urlparse(full_url).netloc != urlparse(base_url).netloc:
            continue

        if full_url in seen_urls:
            continue
        seen_urls.add(full_url)

        is_dir = _is_directory_link(href, text)
        name = unquote(os.path.basename(href.rstrip("/"))) or text

        entries.append({
            "url": full_url,
            "name": name,
            "is_dir": is_dir,
        })

    return entries


def _hash_file(filepath):
    """Compute MD5, SHA1, SHA256 of a file."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        while True:
            chunk = f.read(8192)
            if not chunk:
                break
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest()


def _download_file(session, url, dest_dir):
    """Download a single file. Returns (local_path, filesize, content_type) or None."""
    try:
        resp = session.get(url, stream=True, timeout=DOWNLOAD_TIMEOUT, allow_redirects=True)
        resp.raise_for_status()
    except requests.RequestException as e:
        log.warning("Failed to fetch %s: %s", url, e)
        return None

    content_type = resp.headers.get("Content-Type", "")

    # Check content-length if available
    content_length = resp.headers.get("Content-Length")
    if content_length and int(content_length) > MAX_FILE_SIZE_MB * 1024 * 1024:
        log.info("Skipping %s — too large (%s bytes)", url, content_length)
        return None

    # If the response looks like a directory listing, return None so caller recurses
    if "text/html" in content_type:
        body = resp.text
        if re.search(r"<title>\s*Index of\s", body, re.IGNORECASE):
            return ("__directory__", body)

    filename = unquote(os.path.basename(urlparse(url).path)) or "index.html"
    # Sanitize filename
    filename = re.sub(r'[^\w.\-]', '_', filename)

    os.makedirs(dest_dir, exist_ok=True)
    local_path = os.path.join(dest_dir, filename)

    # Handle filename collisions
    counter = 1
    base, ext = os.path.splitext(local_path)
    while os.path.exists(local_path):
        local_path = f"{base}_{counter}{ext}"
        counter += 1

    _check_disk_space()

    downloaded = 0
    max_bytes = MAX_FILE_SIZE_MB * 1024 * 1024
    try:
        with open(local_path, "wb") as f:
            for chunk in resp.iter_content(chunk_size=8192):
                downloaded += len(chunk)
                if downloaded > max_bytes:
                    log.info("Skipping %s — exceeded max size during download", url)
                    f.close()
                    os.remove(local_path)
                    return None
                f.write(chunk)
    except requests.RequestException as e:
        log.warning("Download interrupted for %s: %s", url, e)
        if os.path.exists(local_path):
            os.remove(local_path)
        return None

    return (local_path, downloaded, content_type)


def crawl_and_download(ip, port, protocol, banner=None, module="opendir", max_depth=10):
    """Recursively crawl an open directory host and download everything.

    Returns count of files downloaded.
    """
    host_id = upsert_host(ip, port, banner, module=module)

    # Enrich the IP at scan time
    if ENRICHMENT_ENABLED and ENRICHMENT_ON_SCAN:
        try:
            from enrichment import enrich_indicator
            enrich_indicator(ip, "ip")
        except Exception:
            log.debug("IP enrichment failed for %s, continuing scan", ip)

    base_url = f"{protocol}://{ip}:{port}/"
    session = _get_tor_session()

    # BFS crawl
    queue = [(base_url, 0)]  # (url, depth)
    visited = set()
    file_count = 0

    # Local storage organized by IP
    host_dir = os.path.join(DOWNLOAD_DIR, f"{ip}_{port}")

    log.info("Crawling %s", base_url)

    while queue:
        url, depth = queue.pop(0)

        if url in visited:
            continue
        visited.add(url)

        try:
            _check_disk_space()
        except DiskFullError as e:
            log.warning("%s", e)
            break

        if depth > max_depth:
            log.debug("Max depth reached at %s", url)
            continue

        time.sleep(REQUEST_DELAY)

        try:
            resp = session.get(url, timeout=DOWNLOAD_TIMEOUT, allow_redirects=True)
            resp.raise_for_status()
        except requests.RequestException as e:
            log.warning("Failed to fetch %s: %s", url, e)
            continue

        content_type = resp.headers.get("Content-Type", "")

        # Check if this is a directory listing
        if "text/html" in content_type and re.search(
            r"<title>\s*Index of\s", resp.text, re.IGNORECASE
        ):
            entries = _parse_directory_listing(resp.text, url)
            for entry in entries:
                if entry["url"] not in visited:
                    if entry["is_dir"] is True or entry["is_dir"] is None:
                        # Could be a dir — queue for exploration
                        dir_url = entry["url"]
                        if not dir_url.endswith("/"):
                            dir_url += "/"
                        queue.append((dir_url, depth + 1))
                    if entry["is_dir"] is False or entry["is_dir"] is None:
                        # It's a file (or ambiguous — try downloading)
                        queue.append((entry["url"], depth + 1))
        else:
            # This is a file — download and index it
            result = _download_file_from_response(resp, url, host_dir)
            if result:
                local_path, filesize, ct = result
                remote_path = urlparse(url).path
                md5, sha1, sha256 = _hash_file(local_path)
                file_id = upsert_file(sha256, md5, sha1,
                                      os.path.basename(local_path),
                                      filesize, ct)
                link_host_file(host_id, file_id, remote_path)
                file_count += 1
                log.info("Indexed: %s -> %s (%s)", url, sha256[:16], os.path.basename(local_path))

                # Enrich the file hash at scan time
                if ENRICHMENT_ENABLED and ENRICHMENT_ON_SCAN:
                    try:
                        from enrichment import enrich_indicator
                        enrich_indicator(sha256, "hash")
                    except Exception:
                        log.debug("Hash enrichment failed for %s, continuing scan", sha256[:16])

    log.info("Finished %s — %d files indexed", base_url, file_count)
    return file_count


def _download_file_from_response(resp, url, dest_dir):
    """Save an already-fetched response to disk. Returns (path, size, content_type) or None."""
    content_type = resp.headers.get("Content-Type", "")
    filename = unquote(os.path.basename(urlparse(url).path)) or "index.html"
    filename = re.sub(r'[^\w.\-]', '_', filename)

    os.makedirs(dest_dir, exist_ok=True)
    local_path = os.path.join(dest_dir, filename)

    counter = 1
    base, ext = os.path.splitext(local_path)
    while os.path.exists(local_path):
        local_path = f"{base}_{counter}{ext}"
        counter += 1

    _check_disk_space()

    content = resp.content
    if len(content) > MAX_FILE_SIZE_MB * 1024 * 1024:
        log.info("Skipping %s — too large", url)
        return None

    with open(local_path, "wb") as f:
        f.write(content)

    return (local_path, len(content), content_type)
