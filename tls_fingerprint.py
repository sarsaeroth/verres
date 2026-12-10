"""TLS fingerprinting for verres — JARM, JA3S, JA4S, JA4X via Tor.

Computes server-side TLS fingerprints for probed hosts. Used to cluster AitM
proxies (Evilginx, Modlishka) and Go-based C2 stacks that share TLS-stack
neighborhoods.

What we compute and what each is good for:

  JARM   — 10-probe fuzzy hash. Best for clustering Go-vs-nginx-vs-Apache
           neighborhoods and pivoting via Shodan/Censys ssl.jarm queries.
  JA3S   — single ServerHello hash. Most documented across the ecosystem.
  JA4S   — single ServerHello hash, more granular than JA3S (FoxIO spec).
  JA4X   — cert fingerprint by issuer/subject/extension OID hashing. Catches
           reissued Let's Encrypt typosquats across IP rotation.

JA4H is omitted: it fingerprints HTTP REQUESTS as they arrive at a server,
which is only observable from a destination/honeypot vantage, not from
active probing.

All probes are routed through Tor SOCKS5 — pyjarm only speaks HTTP/CONNECT
proxies, so we run a small in-process bridge that converts CONNECT to SOCKS5.

JA4X algorithm vendored from FoxIO LLC ja4 (FoxIO License 1.1, research use).
"""

import asyncio
import hashlib
import logging
import ssl
import socket
import struct
from hashlib import sha256
from typing import List, Optional
from urllib.parse import urlparse

import dpkt.ssl
import socks
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from config import TOR_SOCKS_PROXY, DOWNLOAD_TIMEOUT

log = logging.getLogger(__name__)

# TLS-1.x version code → 2-char JA4 designator
_TLS_VER_MAPPER = {
    0x0301: "10",
    0x0302: "11",
    0x0303: "12",
    0x0304: "13",
}

# GREASE values — RFC 8701 — must be stripped from JA4 fingerprints
_GREASE = {
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
    0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
}


# ----------------------------------------------------------------------------
# CONNECT-to-SOCKS5 bridge so pyjarm can route through Tor
# ----------------------------------------------------------------------------

class ConnectSocksBridge:
    """Local HTTP CONNECT proxy that relays each connection through SOCKS5.

    pyjarm only supports `http[s]://` proxies (CONNECT method). This bridge
    accepts CONNECT requests on a localhost ephemeral port and dials each
    target through the configured SOCKS5 endpoint (Tor).
    """

    def __init__(self, socks_url: str):
        u = urlparse(socks_url)
        self.socks_host = u.hostname
        self.socks_port = u.port
        self.listen_port: Optional[int] = None
        self._server: Optional[asyncio.AbstractServer] = None

    async def __aenter__(self):
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.listen_port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc):
        self._server.close()
        await self._server.wait_closed()

    @property
    def proxy_url(self) -> str:
        return f"http://127.0.0.1:{self.listen_port}"

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            req = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError):
            writer.close()
            return

        first = req.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
        if not first.upper().startswith("CONNECT "):
            writer.write(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
            await writer.drain()
            writer.close()
            return

        target = first.split(" ", 2)[1]
        host, _, port = target.rpartition(":")
        try:
            port = int(port)
        except ValueError:
            writer.close()
            return

        # Open SOCKS5 connection to target via Tor
        upstream = socks.socksocket()
        upstream.set_proxy(socks.SOCKS5, self.socks_host, self.socks_port, rdns=True)
        upstream.settimeout(DOWNLOAD_TIMEOUT)
        try:
            await asyncio.get_event_loop().run_in_executor(
                None, upstream.connect, (host, port)
            )
        except Exception as e:
            log.debug("Bridge SOCKS connect to %s:%d failed: %s", host, port, e)
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            await writer.drain()
            writer.close()
            return

        upstream.setblocking(False)
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()

        loop = asyncio.get_event_loop()
        sock = writer.get_extra_info("socket")
        sock.setblocking(False)

        async def pipe_to_upstream():
            try:
                while True:
                    data = await reader.read(16384)
                    if not data:
                        break
                    await loop.sock_sendall(upstream, data)
            except Exception:
                pass

        async def pipe_from_upstream():
            try:
                while True:
                    data = await loop.sock_recv(upstream, 16384)
                    if not data:
                        break
                    writer.write(data)
                    await writer.drain()
            except Exception:
                pass

        await asyncio.gather(pipe_to_upstream(), pipe_from_upstream())
        upstream.close()
        writer.close()


# ----------------------------------------------------------------------------
# JARM (via pyjarm + bridge)
# ----------------------------------------------------------------------------

def compute_jarm(host: str, port: int, timeout: int = 30) -> Optional[str]:
    """Compute JARM via pyjarm routed through Tor.

    Returns the 62-char JARM hash, or None on failure.
    """
    from jarm.scanner.scanner import Scanner

    async def _run():
        async with ConnectSocksBridge(TOR_SOCKS_PROXY) as bridge:
            result = await Scanner.scan_async(
                dest_host=host,
                dest_port=port,
                timeout=timeout,
                proxy=bridge.proxy_url,
                suppress=True,
            )
            return result

    try:
        jarm_hash, _host, _port = asyncio.run(_run())
    except Exception as e:
        log.debug("JARM failed for %s:%d: %s", host, port, e)
        return None

    if not jarm_hash or jarm_hash == "0" * 62:
        return None
    return jarm_hash


# ----------------------------------------------------------------------------
# Single TLS handshake via Tor SOCKS5, capturing ServerHello + cert chain
# ----------------------------------------------------------------------------

def _socks_connect(host: str, port: int) -> socks.socksocket:
    proxy = urlparse(TOR_SOCKS_PROXY)
    s = socks.socksocket()
    s.set_proxy(socks.SOCKS5, proxy.hostname, proxy.port, rdns=True)
    s.settimeout(DOWNLOAD_TIMEOUT)
    s.connect((host, port))
    return s


def _capture_handshake(host: str, port: int, sni: Optional[str] = None):
    """Drive a TLS handshake through Tor, capturing all server-side wire bytes.

    Uses ssl.MemoryBIO to pump bytes between Python's TLS state machine and
    the raw SOCKS-routed socket. Returns (server_bytes, ssl_obj) once the
    handshake completes (or we run out of incoming data).
    """
    sock = _socks_connect(host, port)
    incoming = ssl.MemoryBIO()
    outgoing = ssl.MemoryBIO()

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["h2", "http/1.1"])

    ssl_obj = ctx.wrap_bio(incoming, outgoing, server_hostname=(sni or host))
    server_bytes = b""

    # MemoryBIO handshake idiom: do_handshake() generates outbound bytes as a
    # side effect (e.g. ClientHello) and then raises SSLWant*Error. We must
    # flush `outgoing` on every iteration regardless of which exception fired,
    # otherwise our hello sits in the BIO and the peer never sees it.
    try:
        while True:
            try:
                ssl_obj.do_handshake()
                if outgoing.pending:
                    sock.sendall(outgoing.read())
                break
            except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                if outgoing.pending:
                    sock.sendall(outgoing.read())
                try:
                    data = sock.recv(16384)
                except socket.timeout:
                    break
                if not data:
                    break
                server_bytes += data
                incoming.write(data)
    finally:
        try:
            sock.close()
        except Exception:
            pass

    return server_bytes, ssl_obj


def _parse_server_handshake(server_bytes: bytes):
    """Extract the ServerHello and Certificate handshake messages.

    Returns (server_hello_dpkt, [cert_der_bytes, ...]) — either may be None/[]
    if not present in the captured stream.
    """
    server_hello = None
    cert_chain: List[bytes] = []

    pos = 0
    while pos + 5 <= len(server_bytes):
        rec_type = server_bytes[pos]
        rec_len = struct.unpack("!H", server_bytes[pos + 3:pos + 5])[0]
        rec_data = server_bytes[pos + 5:pos + 5 + rec_len]
        pos += 5 + rec_len
        if rec_type != 0x16:  # not Handshake
            continue
        # Iterate handshake messages in this record
        hpos = 0
        while hpos + 4 <= len(rec_data):
            hs_type = rec_data[hpos]
            hs_len = int.from_bytes(rec_data[hpos + 1:hpos + 4], "big")
            body = rec_data[hpos + 4:hpos + 4 + hs_len]
            hpos += 4 + hs_len
            if hs_type == 2 and server_hello is None:
                try:
                    server_hello = dpkt.ssl.TLSServerHello(body)
                except Exception as e:
                    log.debug("ServerHello parse failed: %s", e)
            elif hs_type == 11 and not cert_chain:
                # Certificate message: 3-byte total length, then series of
                # (3-byte cert length, cert DER) entries
                if len(body) < 3:
                    continue
                total = int.from_bytes(body[:3], "big")
                cpos = 3
                end = 3 + total
                while cpos + 3 <= end:
                    cl = int.from_bytes(body[cpos:cpos + 3], "big")
                    cpos += 3
                    if cpos + cl > end:
                        break
                    cert_chain.append(bytes(body[cpos:cpos + cl]))
                    cpos += cl

    return server_hello, cert_chain


# ----------------------------------------------------------------------------
# JA3S
# ----------------------------------------------------------------------------

def compute_ja3s(server_hello) -> Optional[str]:
    """JA3S = MD5("TLSVersion,SelectedCipher,Extensions") where extensions are
    joined by '-' in the order they appear in the ServerHello.
    """
    if server_hello is None:
        return None
    try:
        version = int(server_hello.version)
        cipher = int(server_hello.ciphersuite.code)
        ext_types = []
        for ext in getattr(server_hello, "extensions", []) or []:
            # dpkt yields (type_code, data) pairs
            ext_types.append(str(int(ext[0])))
        raw = f"{version},{cipher},{'-'.join(ext_types)}"
        return hashlib.md5(raw.encode()).hexdigest()
    except Exception as e:
        log.debug("JA3S compute failed: %s", e)
        return None


# ----------------------------------------------------------------------------
# JA4S — FoxIO spec
# ----------------------------------------------------------------------------

def _ja4_alpn(alpn: Optional[str]) -> str:
    if not alpn:
        return "00"
    if len(alpn) >= 2 and ord(alpn[0]) <= 127 and ord(alpn[-1]) <= 127:
        return f"{alpn[0]}{alpn[-1]}"
    return "99"


def compute_ja4s(server_hello, alpn: Optional[str]) -> Optional[str]:
    """JA4S = t<ver><ext_cnt><alpn>_<cipher>_<sha256(ext_oids)[:12]>

      <ver>     2-char TLS version (12, 13, ...)
      <ext_cnt> 2-digit zero-padded count of extensions (incl. GREASE-removed)
      <alpn>    2-char ALPN designator (first+last char of selected proto)
      <cipher>  4-hex selected cipher code
      ext hash  sha256 of comma-joined extension hex codes (GREASE removed),
                first 12 chars

    Per FoxIO ja4.py:to_ja4s. We're TCP-only, so prefix is 't'.
    """
    if server_hello is None:
        return None
    try:
        cipher_code = int(server_hello.ciphersuite.code) & 0xFFFF
        ext_codes = []
        for ext in getattr(server_hello, "extensions", []) or []:
            code = int(ext[0])
            if code in _GREASE:
                continue
            ext_codes.append(f"{code:04x}")

        # TLS 1.3 supported_versions ext may override the record-layer version
        version_code = int(server_hello.version)
        for ext in getattr(server_hello, "extensions", []) or []:
            if int(ext[0]) == 0x002b and ext[1]:  # supported_versions
                # ServerHello echoes a single version (2 bytes)
                ver_bytes = ext[1]
                if len(ver_bytes) >= 2:
                    version_code = struct.unpack("!H", ver_bytes[:2])[0]
                break

        ver = _TLS_VER_MAPPER.get(version_code, "00")
        ext_cnt = f"{min(len(ext_codes), 99):02d}"
        alpn_tag = _ja4_alpn(alpn)
        cipher_hex = f"{cipher_code:04x}"
        ext_hash = sha256(",".join(ext_codes).encode()).hexdigest()[:12] if ext_codes else "000000000000"
        return f"t{ver}{ext_cnt}{alpn_tag}_{cipher_hex}_{ext_hash}"
    except Exception as e:
        log.debug("JA4S compute failed: %s", e)
        return None


# ----------------------------------------------------------------------------
# JA4X — FoxIO spec, computed from a cryptography x509 cert
# ----------------------------------------------------------------------------

def _encode_variable_length_quantity(v: int) -> list:
    m = 0x00
    out = []
    while v >= 0x80:
        out.insert(0, (v & 0x7F) | m)
        v >>= 7
        m = 0x80
    out.insert(0, v | m)
    return out


def _oid_to_hex(oid: str) -> str:
    """OID dotted-string → DER hex, stripped of TLV header.

    Vendored from FoxIO ja4x.py:oid_to_hex.
    """
    a = [int(x) for x in oid.split(".")]
    enc = [a[0] * 40 + a[1]]
    for n in a[2:]:
        enc.extend(_encode_variable_length_quantity(n))
    enc.insert(0, len(enc))
    enc.insert(0, 0x06)
    return "".join("{:02x}".format(n) for n in enc)[4:]


def _sha_encode(values: list) -> str:
    return sha256(",".join(values).encode()).hexdigest()[:12]


def compute_ja4x(cert_der: bytes) -> Optional[str]:
    """JA4X = <issuer_hash>_<subject_hash>_<ext_hash>

    Each component is sha256 of comma-joined OID hex strings, first 12 chars.
    Vendored from FoxIO ja4x.py.
    """
    if not cert_der:
        return None
    try:
        cert = x509.load_der_x509_certificate(cert_der)
        issuer_oids = [attr.oid.dotted_string for attr in cert.issuer]
        subject_oids = [attr.oid.dotted_string for attr in cert.subject]
        ext_oids = [ext.oid.dotted_string for ext in cert.extensions]

        issuer_hex = [_oid_to_hex(o) for o in issuer_oids]
        subject_hex = [_oid_to_hex(o) for o in subject_oids]
        ext_hex = [_oid_to_hex(o) for o in ext_oids]

        return f"{_sha_encode(issuer_hex)}_{_sha_encode(subject_hex)}_{_sha_encode(ext_hex)}"
    except Exception as e:
        log.debug("JA4X compute failed: %s", e)
        return None


# ----------------------------------------------------------------------------
# Public API
# ----------------------------------------------------------------------------

def _extract_cert_fields(cert_der: bytes) -> dict:
    """Pull subject/issuer/serial/dates from a DER cert into a flat metadata dict."""
    fields = {
        "cert_sha256": hashlib.sha256(cert_der).hexdigest(),
        "cert_size": len(cert_der),
    }
    try:
        cert = x509.load_der_x509_certificate(cert_der)
        for attr in cert.subject:
            if attr.oid == x509.oid.NameOID.COMMON_NAME:
                fields["cert_subject"] = attr.value
            elif attr.oid == x509.oid.NameOID.ORGANIZATION_NAME:
                fields["cert_subject_org"] = attr.value
        for attr in cert.issuer:
            if attr.oid == x509.oid.NameOID.COMMON_NAME:
                fields["cert_issuer"] = attr.value
            elif attr.oid == x509.oid.NameOID.ORGANIZATION_NAME:
                fields["cert_issuer_org"] = attr.value
        fields["cert_serial"] = str(cert.serial_number)
        fields["cert_not_before"] = cert.not_valid_before.isoformat()
        fields["cert_not_after"] = cert.not_valid_after.isoformat()
    except Exception as e:
        log.debug("Cert field extract failed: %s", e)
    return fields


def fingerprint_host(host: str, port: int, sni: Optional[str] = None,
                     include_jarm: bool = True) -> dict:
    """Compute JARM, JA3S, JA4S, JA4X for a host via Tor — plus cert metadata.

    Single canonical TLS handshake yields JA3S, JA4S, JA4X, and cert fields.
    JARM is an additional 10-probe sequence (~slow); set include_jarm=False
    to skip if you only need single-handshake data.

    Returns a dict of fingerprints + cert metadata. Keys absent if a probe
    failed — callers should treat missing values as "not collected this round."
    """
    result = {}

    if include_jarm:
        try:
            jarm = compute_jarm(host, port)
            if jarm:
                result["jarm"] = jarm
        except Exception as e:
            log.debug("JARM probe failed for %s:%d: %s", host, port, e)

    try:
        server_bytes, ssl_obj = _capture_handshake(host, port, sni)
    except Exception as e:
        log.debug("TLS handshake failed for %s:%d: %s", host, port, e)
        return result

    server_hello, cert_chain = _parse_server_handshake(server_bytes)
    alpn = None
    try:
        alpn = ssl_obj.selected_alpn_protocol()
    except Exception:
        pass

    cipher = None
    try:
        cipher = ssl_obj.cipher()
    except Exception:
        pass
    if cipher:
        result["tls_cipher"] = cipher[0]
        result["tls_version"] = cipher[1]
    try:
        tls_proto = ssl_obj.version()
        if tls_proto:
            result["tls_protocol"] = tls_proto
    except Exception:
        pass

    ja3s = compute_ja3s(server_hello)
    if ja3s:
        result["ja3s"] = ja3s
    ja4s = compute_ja4s(server_hello, alpn)
    if ja4s:
        result["ja4s"] = ja4s

    # Certificate is encrypted on the wire in TLS 1.3, so fall back to
    # Python's already-decrypted view via getpeercert().
    leaf_der = None
    if cert_chain:
        leaf_der = cert_chain[0]
    else:
        try:
            leaf_der = ssl_obj.getpeercert(binary_form=True)
        except (ValueError, ssl.SSLError):
            leaf_der = None
    if leaf_der:
        result.update(_extract_cert_fields(leaf_der))
        ja4x = compute_ja4x(leaf_der)
        if ja4x:
            result["ja4x"] = ja4x

    return result


if __name__ == "__main__":
    import sys
    logging.basicConfig(level=logging.DEBUG)
    if len(sys.argv) < 3:
        print("usage: tls_fingerprint.py <host> <port> [sni]")
        sys.exit(1)
    h, p = sys.argv[1], int(sys.argv[2])
    sni = sys.argv[3] if len(sys.argv) > 3 else None
    fps = fingerprint_host(h, p, sni)
    for k, v in fps.items():
        print(f"  {k:6s} = {v}")
