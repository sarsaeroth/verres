"""Non-attributive C2 server probing via Tor.

Connects to known C2 servers through Tor to collect metadata,
TLS certificates, HTTP responses, and any served files/payloads.
"""

import hashlib
import json
import logging
import os
import re
import ssl
import socket
import time

import requests
from urllib.parse import urlparse

from config import (TOR_SOCKS_PROXY, DOWNLOAD_DIR, MAX_FILE_SIZE_MB, DOWNLOAD_TIMEOUT,
                    TOR_CONTROL_PORT, TOR_CONTROL_PASSWORD)
from models import (
    upsert_host, upsert_file, link_host_file, set_host_metadata,
    get_recent_hosts, get_host_metadata,
)

log = logging.getLogger(__name__)

REQUEST_DELAY = 2.0  # Be polite, even to C2s


def _rotate_tor_circuit():
    """Request a new Tor circuit via the control port.

    Each probe gets a fresh exit node, preventing operators from
    correlating our probes by source IP.
    """
    try:
        import socket as _socket
        s = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(('127.0.0.1', TOR_CONTROL_PORT))
        s.send(f'AUTHENTICATE "{TOR_CONTROL_PASSWORD}"\r\n'.encode())
        resp = s.recv(256)
        if b'250' in resp:
            s.send(b'SIGNAL NEWNYM\r\n')
            s.recv(256)
        s.close()
    except Exception:
        pass  # Non-fatal — continue with existing circuit

# Common paths to probe on C2 servers for metadata/payloads.
# Misconfigured team servers leak operator names, beacon configs,
# stager payloads, watermarks, and other attribution-useful data.
C2_PROBE_PATHS = {
    "cobaltstrike": [
        "/",
        # Default beacon staging URIs
        "/beacon", "/pixel.gif", "/visit.js", "/updates.rss",
        "/ca", "/submit.php", "/__utm.gif", "/IE9CompatViewList.xml",
        # Stager URIs — may return shellcode or beacon config
        "/stager", "/stager64",
        # Cobalt Strike serves a 32-bit and 64-bit stager at these by default
        "/aaa9", "/aab9", "/aac9",
        # Default Malleable C2 profile paths
        "/jquery-3.3.1.min.js", "/jquery-3.3.2.min.js",
        # Team server management interface (leaks operator info if exposed)
        "/api/users", "/api/listeners", "/api/beacons",
        # Favicon — the default CS favicon is a known fingerprint
        "/favicon.ico",
    ],
    "sliver": [
        "/", "/info",
        "/.well-known/acme-challenge",
        "/robots.txt", "/favicon.ico",
    ],
    "havoc": [
        "/", "/home", "/login",
        # Havoc teamserver WebSocket/HTTP handler
        "/api/login", "/api/agents", "/api/listeners",
        # Default Havoc demon registration path
        "/register",
    ],
    "mythic": [
        "/", "/new/login", "/login",
        # Mythic Hasura GraphQL — exposed if not firewalled
        "/v1/graphql", "/console",
        # Mythic API endpoints — may leak operator names if misconfigured
        "/api/v1.4/operators", "/api/v1.4/callbacks",
        "/api/v1.4/operationeventlog",
    ],
    "covenant": [
        "/", "/covenantuser/login", "/grunt/index",
        # Covenant .NET API controllers — may be accessible without auth
        "/api/users", "/api/grunts", "/api/listeners",
        "/api/launchers", "/api/profiles",
        # Blazor static assets that fingerprint the framework
        "/_content/Covenant/css",
    ],
    "empire": [
        "/", "/index", "/login",
        # Empire REST API — default cred was 'password' in older versions
        "/api/version", "/api/config",
        "/api/users", "/api/agents", "/api/listeners", "/api/stagers",
        # Starkiller frontend assets
        "/static/js/app.js",
    ],
    "bruteratel": ["/", "/login"],
    "nighthawk": ["/"],
    "poshc2": [
        "/", "/login",
        # PoshC2 default implant delivery paths
        "/s/", "/get",
    ],
    "merlin": [
        "/", "/login",
        # Merlin default paths
        "/merlin",
    ],
    "silenttrinity": ["/", "/login"],
    # Frameworks from C2-Tracker with known web UIs
    "viper": [
        "/", "/login", "/api/v1/core/currentuser",
        "/api/v1/core/hostinfo", "/api/v1/core/modules",
    ],
    "supershell": ["/", "/login", "/api/user"],
    "caldera": [
        "/", "/enter", "/api/v2/health",
        # CALDERA default cred: admin/admin — may leak agents/operations
        "/api/v2/agents", "/api/v2/operations",
    ],
    "evilginx": [
        "/", "/login", "/favicon.ico",
        # Microsoft phishlet paths
        "/common/oauth2/authorize", "/common/login",
        "/oauth2/v2.0/authorize", "/signin",
        # Google phishlet paths
        "/ServiceLogin", "/accounts/signin",
        # Okta phishlet paths
        "/login/login.htm", "/app/UserHome",
        # Generic auth paths
        "/auth", "/sso", "/saml",
    ],
    "_default": ["/", "/login", "/favicon.ico"],
}

# Modlishka targets the same phishlets as Evilginx — share the path set
C2_PROBE_PATHS["modlishka"] = C2_PROBE_PATHS["evilginx"]

# User agents to rotate through
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15",
]


def _get_tor_session():
    """Create a requests session routed through Tor."""
    import random
    session = requests.Session()
    session.proxies = {
        "http": TOR_SOCKS_PROXY,
        "https": TOR_SOCKS_PROXY,
    }
    session.headers["User-Agent"] = random.choice(USER_AGENTS)
    session.verify = False  # C2 certs are almost always self-signed
    return session


def _hash_content(data):
    """Return (md5, sha1, sha256) hex digests of bytes."""
    return (
        hashlib.md5(data).hexdigest(),
        hashlib.sha1(data).hexdigest(),
        hashlib.sha256(data).hexdigest(),
    )


def _extract_tls_metadata(ip, port):
    """Collect cert metadata and TLS fingerprints (JARM/JA3S/JA4S/JA4X) via Tor.

    Returns dict of cert + fingerprint metadata or empty dict on failure.
    """
    from tls_fingerprint import fingerprint_host
    try:
        return fingerprint_host(ip, port)
    except Exception as e:
        log.debug("TLS fingerprint failed for %s:%d: %s", ip, port, e)
        return {}


def _probe_http(session, ip, port, path, protocol="https"):
    """Make a single HTTP request through Tor and return response metadata.

    Returns (meta_dict, response_body_bytes) or (None, None) on failure.
    """
    url = f"{protocol}://{ip}:{port}{path}"
    try:
        resp = session.get(url, timeout=DOWNLOAD_TIMEOUT, allow_redirects=False)
    except requests.RequestException as e:
        log.debug("HTTP probe failed: %s -> %s", url, e)
        return None, None

    meta = {
        "http_status": resp.status_code,
        "http_server": resp.headers.get("Server"),
        "http_content_type": resp.headers.get("Content-Type"),
        "http_content_length": resp.headers.get("Content-Length"),
    }

    # Interesting headers for C2 fingerprinting
    for hdr in ["X-Powered-By", "X-C2", "X-Redirect", "Set-Cookie",
                "WWW-Authenticate", "Location"]:
        val = resp.headers.get(hdr)
        if val:
            meta[f"http_header_{hdr.lower().replace('-','_')}"] = val[:500]

    meta = {k: str(v) for k, v in meta.items() if v is not None}
    return meta, resp.content


def _save_response(ip, port, module, path, content, content_type):
    """Save an HTTP response body to disk and index it in the database."""
    if not content or len(content) > MAX_FILE_SIZE_MB * 1024 * 1024:
        return None

    # Build a filename from the path
    clean_path = re.sub(r'[^\w.\-/]', '_', path).strip("/")
    filename = os.path.basename(clean_path) or "index.html"

    host_dir = os.path.join(DOWNLOAD_DIR, f"{ip}_{port}")
    os.makedirs(host_dir, exist_ok=True)

    filepath = os.path.join(host_dir, filename)
    # Avoid collisions
    counter = 1
    base, ext = os.path.splitext(filepath)
    while os.path.exists(filepath):
        filepath = f"{base}_{counter}{ext}"
        counter += 1

    with open(filepath, "wb") as f:
        f.write(content)

    md5, sha1, sha256 = _hash_content(content)

    host_id = upsert_host(ip, port, module=module)
    file_id = upsert_file(sha256, md5, sha1, filename, len(content), content_type)
    link_host_file(host_id, file_id, path)

    log.info("  Saved %s:%d%s -> %s (%d bytes)", ip, port, path, sha256[:16], len(content))
    return file_id


def probe_c2_host(ip, port, module, protocol="https"):
    """Probe a single C2 server through Tor to collect metadata and files.

    Returns count of files/responses captured.
    """
    _rotate_tor_circuit()
    log.info("Probing %s server %s:%d via Tor", module, ip, port)
    session = _get_tor_session()
    file_count = 0

    # 1. TLS certificate extraction (if HTTPS)
    if protocol == "https":
        tls_meta = _extract_tls_metadata(ip, port)
        if tls_meta:
            host_id = upsert_host(ip, port, module=module)
            for k, v in tls_meta.items():
                set_host_metadata(host_id, k, str(v))
            log.info("  TLS metadata: %d fields captured", len(tls_meta))

    # 2. Probe known paths
    paths = C2_PROBE_PATHS.get(module, C2_PROBE_PATHS["_default"])
    host_id = upsert_host(ip, port, module=module)
    server_header_saved = False
    live_paths = []

    for path in paths:
        time.sleep(REQUEST_DELAY)

        meta, body = _probe_http(session, ip, port, path, protocol)
        if meta is None:
            # Try HTTP if HTTPS failed on first path
            if protocol == "https" and path == paths[0]:
                meta, body = _probe_http(session, ip, port, path, "http")
                if meta is not None:
                    protocol = "http"
            if meta is None:
                continue

        status = int(meta.get("http_status", 0))

        # Store server header once (not per-path)
        if not server_header_saved and meta.get("http_server"):
            set_host_metadata(host_id, "http_server", meta["http_server"])
            server_header_saved = True

        # Track which paths returned real content (not 404/403)
        if status in (200, 301, 302, 307, 308):
            size = len(body) if body else 0
            live_paths.append(f"{path} ({status}, {size}b)")

        # Only store per-path metadata for genuinely interesting responses:
        # API endpoints that returned data, or uncommon headers
        if status == 200 and body and len(body) > 50:
            # Store leaked API responses (operators, users, agents, etc)
            if any(api in path for api in ("/api/", "/v1/", "/console", "/graphql")):
                set_host_metadata(host_id, f"api_response:{path}", body.decode("utf-8", errors="replace")[:2000])

        # Save interesting headers that aid fingerprinting
        for hdr_key in ("http_header_x_powered_by", "http_header_www_authenticate",
                        "http_header_x_c2", "http_header_x_redirect"):
            if meta.get(hdr_key):
                set_host_metadata(host_id, hdr_key, meta[hdr_key])

        # Don't persist response bodies as "files" in C2 probing — that's an
        # opendir concept (where each path corresponds to a real downloadable
        # artifact). An HTTP response to / or /login from a C2 listener is a
        # fingerprint signal, not a file. Behavioral data is already in
        # host_metadata above. If we ever want to capture genuine payloads
        # (CS shellcode, Sliver implants), do it at path+content-type-specific
        # save points, not as a blanket "200 → file" rule.

    # Store summary of live paths
    if live_paths:
        set_host_metadata(host_id, "live_paths", "; ".join(live_paths))

    # Module-specific fingerprinting
    if module == "sliver":
        _fingerprint_sliver(session, ip, port, host_id, protocol)
    elif module == "bruteratel":
        _fingerprint_bruteratel(session, ip, port, host_id, protocol)
    elif module in ("evilginx", "modlishka"):
        # A host catalogued under one AitM module may actually be the other kit
        # (the feeds don't pre-classify), so run both fingerprinters and let
        # the recorded confidence levels speak for themselves.
        _fingerprint_evilginx(session, ip, port, host_id, protocol)
        _fingerprint_modlishka(session, ip, port, host_id, protocol)

    return file_count


def _fingerprint_sliver(session, ip, port, host_id, protocol):
    """Sliver-specific fingerprinting via HTTP differential analysis."""
    try:
        time.sleep(REQUEST_DELAY)
        # Sliver's HTTP handler returns 405 for HEAD on routes that only accept GET/POST
        resp_head = session.head(f"{protocol}://{ip}:{port}/", timeout=15)
        head_status = resp_head.status_code

        time.sleep(REQUEST_DELAY)
        # Random path should return 404 with 0 bytes and no Server header
        resp_404 = session.get(f"{protocol}://{ip}:{port}/kZ8mN3pQ7v", timeout=15)
        body_404 = resp_404.content
        server = resp_404.headers.get("Server", "")

        # Sliver signature: HEAD / = 405, GET /random = 404 with 0 bytes, no Server
        is_sliver = (head_status == 405 and resp_404.status_code == 404
                     and len(body_404) == 0 and not server)

        # Alternate: behind reverse proxy but 404 body is Go's default
        go_404 = (resp_404.status_code == 404 and body_404 == b"404 page not found\n")

        if is_sliver:
            set_host_metadata(host_id, "sliver_indicators", "HEAD_405+empty_404+no_server")
            log.info("  Sliver indicators matched: %s:%d (HEAD 405 + empty 404)", ip, port)
        elif go_404:
            set_host_metadata(host_id, "sliver_indicators", "go_default_404")
            log.info("  Sliver indicators matched: %s:%d (Go default 404)", ip, port)
    except Exception:
        pass


def _fingerprint_bruteratel(session, ip, port, host_id, protocol):
    """Brute Ratel C4 fingerprinting — feed-validator and probe-side classifier.

    BRc4 is a paid commercial C2 (Chetan Nayak / drk1wi-style) leaked in Sep
    2022. Public Shodan-side discovery is hard in 2026: operators have moved
    past the 2022 "Microsoft Security / CN=localhost" default cert template
    (Unit42 ref) — that fingerprint returns zero Shodan hits today. So this
    function runs as a *validator* on hosts flagged by external feeds
    (C2-Tracker.com, etc.), not as a discovery engine.

    Signals checked:
      1. Unit42 default cert template — Subject O=Microsoft, OU=Security,
         CN=localhost — high confidence if matched (rare today but definitive).
      2. Specific Unit42 cert SHA256 — pre-rotation legacy cert.
      3. Go-style listener defaults (HEAD 405, no Server header).
      4. Brand-impersonating self-signed cert with mismatched org.
      5. Feed-only entries with no corroborating BRc4 evidence get downgraded
         (feed_verdict set to suspected_false_positive).
    """
    meta = get_host_metadata(host_id)
    cert_subject = (meta.get("cert_subject", "") or "").lower()
    cert_subject_org = (meta.get("cert_subject_org", "") or "").lower()
    cert_issuer_org = (meta.get("cert_issuer_org", "") or "").lower()
    cert_sha256 = meta.get("cert_sha256", "") or ""

    indicators = []
    confidence = 0

    # 1. Unit42 2022 default cert template — definitive when seen
    if (cert_subject == "localhost"
            and "microsoft" in cert_subject_org
            and meta.get("cert_subject_ou", "").lower() == "security"):
        indicators.append("unit42_default_cert_template")
        confidence += 60

    # 2. Unit42 specific cert SHA256
    if cert_sha256 == "d597d6572c5616573170275d0b5d5e3ab0c06d4a9104bbdbe952c4bcb52118c9":
        indicators.append("unit42_known_cert_sha256")
        confidence += 60

    # 3. Brand-impersonating self-signed cert: brand name in O but
    #    no real-world relationship (issuer doesn't match brand or LE)
    brand_impersonation_terms = ("microsoft", "google", "amazon", "apple",
                                  "cloudflare", "okta")
    if (any(t in cert_subject_org for t in brand_impersonation_terms)
            and "let's encrypt" not in cert_issuer_org
            and "amazon" not in cert_issuer_org
            and "globalsign" not in cert_issuer_org
            and "digicert" not in cert_issuer_org):
        indicators.append("brand_impersonation_unverified_issuer")
        confidence += 25

    # 4. Go-style listener behavior — shared with many tools, weak signal
    try:
        time.sleep(REQUEST_DELAY)
        resp_head = session.head(f"{protocol}://{ip}:{port}/", timeout=15)
        if resp_head.status_code == 405:
            indicators.append("head_405_go_server")
            confidence += 10
        if not resp_head.headers.get("Server"):
            indicators.append("no_server_header")
            confidence += 5
    except Exception:
        pass

    # 5. Cert subject explicitly matches brand-consistent legitimate domain
    #    (e.g., NEXON's *.adm.tpocdm.com on Amazon-issued cert) — that's a
    #    strong NEGATIVE signal, downgrade to suspected FP
    if (cert_subject and "amazon" in cert_issuer_org
            and confidence < 40
            and not cert_subject.startswith("localhost")):
        # Looks like brand-consistent AWS-hosted infra. Probably feed FP.
        set_host_metadata(host_id, "feed_verdict",
                          meta.get("feed_verdict") or "suspected_false_positive")
        set_host_metadata(host_id, "feed_verdict_reason",
                          "Probe found Amazon-issued cert for brand-consistent domain; no BRc4 default indicators")
        log.info("  BRc4 suspected_false_positive: %s:%d cert=%s",
                 ip, port, meta.get("cert_subject", ""))

    if indicators:
        set_host_metadata(host_id, "bruteratel_indicators", "; ".join(indicators))
        log.info("  BRc4 indicators matched: %s:%d %s", ip, port, "; ".join(indicators))


# Phishlet target detection patterns
_PHISHLET_PATTERNS = {
    "Microsoft 365": ["microsoft", "outlook", "office365", "azure", "entra", "onedrive",
                      "sharepoint", "microsoftonline", "live.com", "hotmail", "msn"],
    "Google": ["google", "gmail", "googleapis", "gstatic", "youtube"],
    "Okta": ["okta"],
    "ProtonMail": ["proton", "protonmail"],
    "AWS": ["aws", "amazon", "signin.aws"],
    "GitHub": ["github"],
    "LinkedIn": ["linkedin"],
    "Facebook": ["facebook", "meta.com"],
    "Yahoo": ["yahoo"],
    "Dropbox": ["dropbox"],
    "Slack": ["slack"],
}


def _fingerprint_evilginx(session, ip, port, host_id, protocol):
    """Evilginx-specific fingerprinting — detect AitM proxy indicators.

    Combines Evilginx's hallmark response-side markers (X-Evilginx header,
    XXXX-XXXX=hex cookie pattern, /s/[64hex].js injection) with Go net/http
    defaults (HEAD 405, no Server header) and proxied-content checks.

    Wood (BYU MS thesis, 2026) catalogs a second class of artifacts —
    Evilginx-specific HTTP REQUEST headers (Accept-Encoding=gzip pinning,
    Cache-Control=no-cache pinning, header reordering Host/User-Agent/then
    alphabetized) — but those are observable only at the *destination* server
    where the proxied request lands, not via active probing from outside.
    See verres/memory/evilginx_research.md for the full request-side artifact
    list usable in a server-side detector deployment.
    """
    meta = get_host_metadata(host_id)
    cert_cn = (meta.get("cert_subject", "") + " " + meta.get("cert_subject_org", "")).lower()
    indicators = []
    target = None
    confidence = 0  # 0-100

    # 1. Identify target from cert CN
    for service, keywords in _PHISHLET_PATTERNS.items():
        if any(k in cert_cn for k in keywords):
            target = service
            break

    # 2. Probe HTTP responses
    try:
        time.sleep(REQUEST_DELAY)
        resp = session.get(f"{protocol}://{ip}:{port}/", timeout=15, allow_redirects=False)
        body = resp.content.decode("utf-8", errors="replace")
        body_lower = body.lower()
        headers = {k.lower(): v for k, v in resp.headers.items()}

        # X-Evilginx header (dead giveaway — default, often removed)
        if "x-evilginx" in headers:
            indicators.append("x-evilginx-header")
            confidence += 50

        # Evilginx cookie pattern: XXXX-XXXX name with 64-char hex value
        import re
        for cookie in resp.headers.getlist("Set-Cookie") if hasattr(resp.headers, "getlist") else [resp.headers.get("Set-Cookie", "")]:
            if re.search(r'[a-f0-9]{4}-[a-f0-9]{4}=[a-f0-9]{64}', cookie):
                indicators.append("evilginx_cookie_pattern")
                confidence += 40
                break

        # JS injection path: /s/[64hex].js
        if re.search(r'/s/[a-f0-9]{64}\.js', body):
            indicators.append("evilginx_js_injection")
            confidence += 40

        # HEAD / returns 405 (Go net/http — evilginx is written in Go)
        time.sleep(REQUEST_DELAY)
        resp_head = session.head(f"{protocol}://{ip}:{port}/", timeout=15)
        if resp_head.status_code == 405:
            indicators.append("head_405_go_server")
            confidence += 15

        # No Server header (Go default)
        if not headers.get("server"):
            indicators.append("no_server_header")
            confidence += 5

        # Login form detection
        if any(s in body_lower for s in ['type="password"', "type='password'",
                                          'name="passwd"', 'name="loginfmt"']):
            indicators.append("login_form")
            confidence += 10

        # Microsoft auth page proxying
        ms_markers = ["microsoftonline", "aadcdn.msftauth", "logincdn.msauth",
                      "login.live.com", "office365", "microsoftazure"]
        if any(s in body_lower for s in ms_markers):
            indicators.append("microsoft_auth_content")
            if not target:
                target = "Microsoft 365"
            confidence += 20

        # Google auth page proxying
        if any(s in body_lower for s in ["accounts.google", "gstatic.com/accounts",
                                          "googleapis.com/accounts"]):
            indicators.append("google_auth_content")
            if not target:
                target = "Google"
            confidence += 20

        # Redirect to auth URL
        if resp.status_code in (301, 302, 307):
            location = headers.get("location", "")
            if any(k in location.lower() for k in ["login", "auth", "oauth", "signin"]):
                indicators.append(f"redirect_to_auth")
                confidence += 10

        # Set-Cookie Domain rewriting — Evilginx rewrites Domain= so harvested
        # cookies bind to the lure host. If body proxies brand content but
        # Domain= references neither the brand nor a known CDN, that's
        # consistent with rewriting.
        if target:
            set_cookies = (
                resp.headers.getlist("Set-Cookie")
                if hasattr(resp.headers, "getlist")
                else [resp.headers.get("Set-Cookie", "")]
            )
            for cookie in set_cookies:
                if not cookie or "domain=" not in cookie.lower():
                    continue
                cookie_lower = cookie.lower()
                if not any(brand_tld in cookie_lower for brand_tld in [
                    "microsoftonline", "live.com", "microsoft.com",
                    "google.com", "googleapis.com", "okta.com",
                    "amazonaws.com", "github.com",
                ]):
                    indicators.append("cookie_domain_rewritten")
                    confidence += 10
                    break

        # Body target detection if cert didn't reveal it
        if not target:
            for service, keywords in _PHISHLET_PATTERNS.items():
                if any(k in body_lower for k in keywords):
                    target = service
                    break

    except Exception:
        pass

    # Store results
    if target:
        set_host_metadata(host_id, "phishlet_target", target)
    if indicators:
        set_host_metadata(host_id, "evilginx_indicators", "; ".join(indicators))
        log.info("  Evilginx indicators matched: %s:%d target=%s %s",
                 ip, port, target, "; ".join(indicators))


def _fingerprint_modlishka(session, ip, port, host_id, protocol):
    """Modlishka-specific fingerprinting — detect AitM proxy indicators.

    Modlishka (drk1wi) is a Go-based reverse-proxy phishing framework that
    shares Go net/http defaults with Evilginx but lacks Evilginx's hallmark
    artifacts (no X-Evilginx header, no /s/[64hex].js injection, no
    XXXX-XXXX=hex cookie). Detection relies on:

      1. Negative match against Evilginx-specific markers (skip if matched)
      2. Go HTTP server defaults (HEAD 405, no Server header)
      3. Brand-impersonating TLS cert + proxied auth content
      4. Response-side artifacts: URL/Set-Cookie domain rewriting against the
         legitimate brand domain
      5. Lure-tracking cookies emitted when ?id= is supplied (Modlishka's
         default visitor-tracking parameter)

    Wood (BYU MS thesis, 2026) catalogs request-header artifacts that survive
    in a destination-server log but aren't observable from outside, so we
    fall back to response-side and Go-default signals here.
    """
    meta = get_host_metadata(host_id)
    cert_cn = (meta.get("cert_subject", "") + " " + meta.get("cert_subject_org", "")).lower()
    indicators = []
    target = None
    confidence = 0  # 0-100

    # Identify target brand from cert CN
    for service, keywords in _PHISHLET_PATTERNS.items():
        if any(k in cert_cn for k in keywords):
            target = service
            break

    try:
        time.sleep(REQUEST_DELAY)
        # Probe with Modlishka's typical lure-tracking parameter
        resp = session.get(f"{protocol}://{ip}:{port}/?id=verres", timeout=15,
                           allow_redirects=False)
        body = resp.content.decode("utf-8", errors="replace")
        body_lower = body.lower()
        headers = {k.lower(): v for k, v in resp.headers.items()}
        set_cookies = (
            resp.headers.getlist("Set-Cookie")
            if hasattr(resp.headers, "getlist")
            else [resp.headers.get("Set-Cookie", "")]
        )

        # Negative match — bail out if this is clearly Evilginx
        if "x-evilginx" in headers:
            return
        for cookie in set_cookies:
            if cookie and re.search(r'[a-f0-9]{4}-[a-f0-9]{4}=[a-f0-9]{64}', cookie):
                return
        if re.search(r'/s/[a-f0-9]{64}\.js', body):
            return

        # Go HTTP defaults shared with Evilginx
        time.sleep(REQUEST_DELAY)
        resp_head = session.head(f"{protocol}://{ip}:{port}/", timeout=15)
        if resp_head.status_code == 405:
            indicators.append("head_405_go_server")
            confidence += 15
        if not headers.get("server"):
            indicators.append("no_server_header")
            confidence += 5

        # Proxied auth content — confirms AitM behavior, identifies target
        ms_markers = ["microsoftonline", "aadcdn.msftauth", "logincdn.msauth",
                      "login.live.com", "office365", "microsoftazure"]
        google_markers = ["accounts.google", "gstatic.com/accounts",
                          "googleapis.com/accounts"]
        okta_markers = ["okta.com/login", "oktacdn", "okta-signin"]
        if any(s in body_lower for s in ms_markers):
            indicators.append("microsoft_auth_content")
            target = target or "Microsoft 365"
            confidence += 20
        elif any(s in body_lower for s in google_markers):
            indicators.append("google_auth_content")
            target = target or "Google"
            confidence += 20
        elif any(s in body_lower for s in okta_markers):
            indicators.append("okta_auth_content")
            target = target or "Okta"
            confidence += 20

        # Set-Cookie Domain rewriting: Modlishka strips/rewrites Domain= so
        # cookies bind to the phishing host instead of the legitimate brand.
        # If we see Domain= attribute that DOESN'T match any known brand TLD
        # while body proxies brand content, that's consistent with rewriting.
        if target:
            for cookie in set_cookies:
                if not cookie or "domain=" not in cookie.lower():
                    continue
                cookie_lower = cookie.lower()
                if not any(brand_tld in cookie_lower for brand_tld in [
                    "microsoftonline", "live.com", "microsoft.com",
                    "google.com", "googleapis.com", "okta.com",
                    "amazonaws.com", "github.com",
                ]):
                    indicators.append("cookie_domain_rewritten")
                    confidence += 15
                    break

        # Lure-tracking cookie set in response to ?id= parameter
        for cookie in set_cookies:
            if cookie and re.search(r'\b(track|sess|id|lure|visit)\w*=',
                                    cookie.lower()):
                indicators.append("lure_tracking_cookie")
                confidence += 5
                break

        # Login form on proxied page
        if any(s in body_lower for s in ['type="password"', "type='password'",
                                         'name="passwd"', 'name="loginfmt"']):
            indicators.append("login_form")
            confidence += 10

        # Brand markers in body when cert didn't reveal target
        if not target:
            for service, keywords in _PHISHLET_PATTERNS.items():
                if any(k in body_lower for k in keywords):
                    target = service
                    break

    except Exception:
        pass

    if target:
        set_host_metadata(host_id, "phishlet_target", target)
    if indicators:
        set_host_metadata(host_id, "modlishka_indicators", "; ".join(indicators))
        log.info("  Modlishka indicators matched: %s:%d target=%s %s",
                 ip, port, target, "; ".join(indicators))


def _probe_one_host(args):
    """Worker function for threaded probing. Args: (ip, port, module_slug)."""
    ip, port, module_slug = args
    from datetime import datetime
    try:
        count = probe_c2_host(ip, port, module_slug)
        host_id = upsert_host(ip, port, module=module_slug)
        set_host_metadata(host_id, "last_probed", datetime.utcnow().isoformat())
        return count
    except Exception:
        log.exception("Probe failed for %s:%d", ip, port)
        return 0


def probe_module_hosts(module_slug, limit=500, skip_recent_hours=12, workers=10):
    """Probe all hosts in a module using concurrent Tor connections.

    Args:
        module_slug: Module to probe
        limit: Max hosts to probe in one run
        skip_recent_hours: Skip hosts probed within this window
        workers: Number of concurrent Tor connections
    """
    from datetime import datetime, timedelta
    from concurrent.futures import ThreadPoolExecutor, as_completed

    hosts = get_recent_hosts(limit=limit, module=module_slug)
    log.info("=== Probing up to %d %s hosts via Tor (%d workers) ===",
             len(hosts), module_slug, workers)

    # Filter out recently probed hosts
    to_probe = []
    for h in hosts:
        ip, port = h["ip"], h["port"]
        host_id = upsert_host(ip, port, module=module_slug)
        existing_meta = get_host_metadata(host_id)
        if existing_meta.get("last_probed"):
            try:
                last = datetime.fromisoformat(existing_meta["last_probed"])
                if datetime.utcnow() - last < timedelta(hours=skip_recent_hours):
                    continue
            except (ValueError, TypeError):
                pass
        to_probe.append((ip, port, module_slug))

    if not to_probe:
        log.info("  All %s hosts already probed within %dh window", module_slug, skip_recent_hours)
        return 0

    log.info("  %d hosts need probing (skipped %d recently probed)",
             len(to_probe), len(hosts) - len(to_probe))

    total_files = 0
    probed = 0

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(_probe_one_host, args): args for args in to_probe}
        for future in as_completed(futures):
            ip, port, _ = futures[future]
            try:
                count = future.result()
                total_files += count
                probed += 1
                if probed % 25 == 0:
                    log.info("  Progress: %d/%d probed, %d files captured",
                             probed, len(to_probe), total_files)
            except Exception:
                log.exception("Probe worker failed for %s:%d", ip, port)

    log.info("=== %s probing complete: %d hosts probed, %d files captured ===",
             module_slug, probed, total_files)
    return total_files


def probe_all_c2_modules(limit_per_module=500, workers=10):
    """Probe all C2 modules through Tor with concurrent workers."""
    from modules import MODULES
    from models import init_db

    init_db()
    total = 0

    for slug, mod in MODULES.items():
        if mod["category"] not in ("c2", "oast", "phishing"):
            continue
        hosts = get_recent_hosts(limit=1, module=slug)
        if not hosts:
            continue

        try:
            total += probe_module_hosts(slug, limit=limit_per_module, workers=workers)
        except Exception:
            log.exception("Module probe failed: %s", slug)

    log.info("=== All C2 probing complete: %d total files ===", total)
    return total


if __name__ == "__main__":
    import warnings
    warnings.filterwarnings("ignore", message="Unverified HTTPS request")
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    probe_all_c2_modules()
