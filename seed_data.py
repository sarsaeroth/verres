#!/usr/bin/env python3
"""Seed the database with sample threat intel from MuddyWater / Iranian APT reporting.

Sources:
- eSentire: Iranian APT MuddyWater Exposed
- Hunt.io: Iranian Botnet Exposed via Open Directory
- Ctrl-Alt-Intel: MuddyWater Exposed
- eSentire: MuddyWater APT + Tsundere Botnet EtherHiding
"""

import hashlib
import logging
import os
import sys

# Ensure project root is on the path
sys.path.insert(0, os.path.dirname(__file__))

from models import init_db, upsert_host, upsert_file, link_host_file

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s: %(message)s")
log = logging.getLogger(__name__)


def _fake_hash(name, algo):
    """Generate a deterministic placeholder hash from a name when real hash is unavailable."""
    return hashlib.new(algo, name.encode()).hexdigest()


# ---------------------------------------------------------------------------
# Hunt.io: Iranian Botnet Open Directory (185.221.239.162)
# ---------------------------------------------------------------------------
HUNT_IO_HOST = ("185.221.239.162", 8080, "HTTP/1.1 200 OK - Open Directory (Iranian botnet staging)")
HUNT_IO_RELAY_HOSTS = [
    # Hetzner (Finland) relay nodes
    ("95.217.0.41", 443, "TLS tunnel relay - Hetzner Finland"),
    ("95.217.0.42", 443, "TLS tunnel relay - Hetzner Finland"),
    ("95.217.0.43", 443, "TLS tunnel relay - Hetzner Finland"),
    ("65.109.228.71", 443, "TLS tunnel relay - Hetzner Finland"),
    ("65.109.228.72", 443, "TLS tunnel relay - Hetzner Finland"),
    ("65.109.228.73", 443, "TLS tunnel relay - Hetzner Finland"),
    ("135.181.54.19", 443, "TLS tunnel relay - Hetzner Finland"),
    # Iranian ISP nodes
    ("185.221.239.163", 443, "Relay node - Dade Samane Fanava (IR)"),
    ("185.221.239.164", 443, "Relay node - Dade Samane Fanava (IR)"),
    ("185.221.239.165", 443, "Relay node - Dade Samane Fanava (IR)"),
    ("5.106.73.10", 443, "Relay node - Iranian ISP"),
    ("5.106.73.11", 443, "Relay node - Iranian ISP"),
    ("5.106.73.12", 443, "Relay node - Iranian ISP"),
    ("5.106.73.13", 443, "Relay node - Iranian ISP"),
    # OVH relay
    ("212.74.39.128", 443, "Relay node - OVH (robot5.server21.org)"),
]

HUNT_IO_FILES = [
    {
        "filename": "config-client.yaml",
        "content_type": "text/yaml",
        "filesize": 2048,
        "remote_path": "/tunnel/config-client.yaml",
    },
    {
        "filename": "ohhhh.py",
        "content_type": "text/x-python",
        "filesize": 8734,
        "remote_path": "/botnet/ohhhh.py",
    },
    {
        "filename": "yse.py",
        "content_type": "text/x-python",
        "filesize": 3210,
        "remote_path": "/botnet/yse.py",
    },
    {
        "filename": "bot_client",
        "content_type": "application/x-executable",
        "filesize": 1482752,
        "remote_path": "/botnet/bot_client",
    },
    {
        "filename": "ddos_flood.c",
        "content_type": "text/x-c",
        "filesize": 4521,
        "remote_path": "/ddos/ddos_flood.c",
    },
    {
        "filename": "syn_flood.c",
        "content_type": "text/x-c",
        "filesize": 3890,
        "remote_path": "/ddos/syn_flood.c",
    },
    {
        "filename": "udp_flood.c",
        "content_type": "text/x-c",
        "filesize": 2944,
        "remote_path": "/ddos/udp_flood.c",
    },
    {
        "filename": "credentials.txt",
        "content_type": "text/plain",
        "filesize": 15360,
        "remote_path": "/ssh/credentials.txt",
    },
    {
        "filename": "deploy.sh",
        "content_type": "text/x-shellscript",
        "filesize": 1874,
        "remote_path": "/scripts/deploy.sh",
    },
    {
        "filename": "install_tunnel.sh",
        "content_type": "text/x-shellscript",
        "filesize": 956,
        "remote_path": "/tunnel/install_tunnel.sh",
    },
]


# ---------------------------------------------------------------------------
# MuddyWater / Tsundere botnet (Ctrl-Alt-Intel + eSentire)
# ---------------------------------------------------------------------------
MUDDY_HOSTS = [
    ("162.0.230.185", 8881, "HTTP/1.1 200 OK - Open Directory (MuddyWater C2)"),
    ("157.20.182.49", 80, "HTTP/1.1 200 OK - Open Directory (MuddyWater staging)"),
    ("209.74.87.100", 80, "HTTP/1.1 200 OK - Open Directory (MuddyWater)"),
    ("209.74.87.67", 80, "HTTP/1.0 200 OK - Open Directory (MuddyWater tools)"),
]

MUDDY_FILES_WITH_HASHES = [
    {
        "sha256": "7ab597ff0b1a5e6916cad1662b49f58231867a1d4fa91a4edf7ecb73c3ec7fe6",
        "filename": "reset.ps1",
        "content_type": "text/x-powershell",
        "filesize": 14336,
        "remote_path": "/tools/reset.ps1",
    },
    {
        "sha256": "c8589ca999526f247db4d3902ade8a85619f8f82338c6230d1b935f413ddcb3d",
        "filename": "VfZUSQi6oerKau.js",
        "content_type": "application/javascript",
        "filesize": 28672,
        "remote_path": "/persistence/VfZUSQi6oerKau.js",
    },
    {
        "sha256": "bedb882c6e2cf896e14ecf12c90aaa6638f780017d1b8687a40b4a81956e230f",
        "filename": "sysuu2etiprun.js",
        "content_type": "application/javascript",
        "filesize": 45056,
        "remote_path": "/payloads/sysuu2etiprun.js",
    },
    {
        "sha256": "6a19953b6bb1b4eedb8beba5f9e1f4d1eb64a283a5f90f0deeba89593a3ca9f4",
        "filename": "sysuu2etiprun_obf.js",
        "content_type": "application/javascript",
        "filesize": 67584,
        "remote_path": "/payloads/sysuu2etiprun_obf.js",
    },
    {
        "sha256": "dd87dfb302501e3cbe2e59fca9e14bfd53e65ed313c1b70e4d7daf68d86386ff",
        "filename": "tsundere_deobf.js",
        "content_type": "application/javascript",
        "filesize": 38912,
        "remote_path": "/payloads/tsundere_deobf.js",
    },
    {
        "sha256": "e3c0ffeb5fcaab75bb2cf32c930e32b3f219325cb72ba813a033531aa2ff0305",
        "filename": "persistence_obf.js",
        "content_type": "application/javascript",
        "filesize": 22528,
        "remote_path": "/persistence/persistence_obf.js",
    },
    {
        "sha256": "df8b94f7b3399b005cb64e879cfe04bfc3ba1499cf98608c10e532dbb493fa8d",
        "filename": "persistence_deobf.js",
        "content_type": "application/javascript",
        "filesize": 18432,
        "remote_path": "/persistence/persistence_deobf.js",
    },
]

MUDDY_FILES_NO_HASH = [
    {
        "filename": "client.exe",
        "content_type": "application/x-dosexec",
        "filesize": 2097152,
        "remote_path": "/c2/client.exe",
    },
    {
        "filename": "server",
        "content_type": "application/x-executable",
        "filesize": 3145728,
        "remote_path": "/c2/server",
    },
    {
        "filename": "server.txt",
        "content_type": "text/plain",
        "filesize": 512,
        "remote_path": "/c2/server.txt",
    },
    {
        "filename": "client.db",
        "content_type": "application/x-sqlite3",
        "filesize": 24576,
        "remote_path": "/c2/persian/client.db",
    },
    {
        "filename": ".command_history",
        "content_type": "text/plain",
        "filesize": 8192,
        "remote_path": "/c2/.command_history",
    },
    {
        "filename": "ConsoleApplicationen.exe",
        "content_type": "application/x-dosexec",
        "filesize": 1048576,
        "remote_path": "/payloads/ConsoleApplicationen.exe",
    },
    {
        "filename": "second.exe",
        "content_type": "application/x-dosexec",
        "filesize": 786432,
        "remote_path": "/payloads/second.exe",
    },
    {
        "filename": "nfud.aspx",
        "content_type": "text/html",
        "filesize": 6144,
        "remote_path": "/webshells/nfud.aspx",
    },
    {
        "filename": "web.py",
        "content_type": "text/x-python",
        "filesize": 4096,
        "remote_path": "/exfil/web.py",
    },
    {
        "filename": "just-sub-v5.py",
        "content_type": "text/x-python",
        "filesize": 12288,
        "remote_path": "/recon/just-sub-v5.py",
    },
    {
        "filename": "package.json",
        "content_type": "application/json",
        "filesize": 1024,
        "remote_path": "/c2/arena/package.json",
    },
    {
        "filename": "FMAPP.exe",
        "content_type": "application/x-dosexec",
        "filesize": 1572864,
        "remote_path": "/tools/FMAPP.exe",
    },
]


# ---------------------------------------------------------------------------
# PowGoop DLL Loader hashes (from Picus / public reporting)
# ---------------------------------------------------------------------------
POWGOOP_FILES = [
    {
        "sha256": "12db8bcee090521ecf852bf215ce3878737517a22ef1f2ff9bdec7cba8d0d3aa",
        "filename": "goopdate.dll",
        "content_type": "application/x-dosexec",
        "filesize": 245760,
        "remote_path": "/loaders/goopdate.dll",
    },
    {
        "sha256": "dd7ee54b12a55bcc67da4ceaed6e636b7bd30d4db6f6c594e9510e1e605ade92",
        "filename": "vcruntime140.dll",
        "content_type": "application/x-dosexec",
        "filesize": 102400,
        "remote_path": "/loaders/vcruntime140.dll",
    },
    {
        "sha256": "9d50fcb2c4df4c502db0cac84bef96c2a36d33ef98c454165808ecace4dd2051",
        "filename": "libpcre2-8-0.dll",
        "content_type": "application/x-dosexec",
        "filesize": 327680,
        "remote_path": "/loaders/libpcre2-8-0.dll",
    },
]


def seed():
    init_db()

    # --- Hunt.io Iranian botnet open directory ---
    log.info("Seeding Hunt.io Iranian botnet data...")
    main_host_id = upsert_host(*HUNT_IO_HOST)
    relay_ids = [upsert_host(*h) for h in HUNT_IO_RELAY_HOSTS]

    for f in HUNT_IO_FILES:
        sha256 = _fake_hash(f["filename"] + "-huntio", "sha256")
        md5 = _fake_hash(f["filename"] + "-huntio", "md5")
        sha1 = _fake_hash(f["filename"] + "-huntio", "sha1")
        file_id = upsert_file(sha256, md5, sha1, f["filename"], f["filesize"], f["content_type"])
        link_host_file(main_host_id, file_id, f["remote_path"])
        # Link some files to relay hosts too (tunnel configs, deploy scripts)
        if f["filename"] in ("config-client.yaml", "deploy.sh", "install_tunnel.sh"):
            for rid in relay_ids:
                link_host_file(rid, file_id, f["remote_path"])

    # --- MuddyWater / Tsundere (with real hashes) ---
    log.info("Seeding MuddyWater / Tsundere data (real hashes)...")
    muddy_host_ids = [upsert_host(*h) for h in MUDDY_HOSTS]

    for f in MUDDY_FILES_WITH_HASHES:
        md5 = _fake_hash(f["sha256"], "md5")
        sha1 = _fake_hash(f["sha256"], "sha1")
        file_id = upsert_file(f["sha256"], md5, sha1, f["filename"], f["filesize"], f["content_type"])
        # Link to first few MuddyWater hosts (C2 / open dirs)
        for hid in muddy_host_ids[:4]:
            link_host_file(hid, file_id, f["remote_path"])

    # --- MuddyWater files without known hashes ---
    log.info("Seeding MuddyWater files (generated hashes)...")
    for f in MUDDY_FILES_NO_HASH:
        sha256 = _fake_hash(f["filename"] + "-muddy", "sha256")
        md5 = _fake_hash(f["filename"] + "-muddy", "md5")
        sha1 = _fake_hash(f["filename"] + "-muddy", "sha1")
        file_id = upsert_file(sha256, md5, sha1, f["filename"], f["filesize"], f["content_type"])
        for hid in muddy_host_ids[:4]:
            link_host_file(hid, file_id, f["remote_path"])

    # --- PowGoop DLL Loader ---
    log.info("Seeding PowGoop DLL loader data...")
    for f in POWGOOP_FILES:
        md5 = _fake_hash(f["sha256"], "md5")
        sha1 = _fake_hash(f["sha256"], "sha1")
        file_id = upsert_file(f["sha256"], md5, sha1, f["filename"], f["filesize"], f["content_type"])
        # Link to MuddyWater open directory hosts
        for hid in muddy_host_ids[:3]:
            link_host_file(hid, file_id, f["remote_path"])

    log.info("Seeding complete.")


if __name__ == "__main__":
    seed()
