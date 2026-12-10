"""Parse Cobalt Strike beacon configurations from captured stagers/payloads.

Extracts watermarks, C2 URLs, malleable C2 profiles, user agents,
spawn-to processes, and other attribution-useful configuration data.
"""

import hashlib
import logging
import os
import struct

log = logging.getLogger(__name__)

# Cobalt Strike beacon config field IDs
# Reference: https://github.com/Te-k/cobaltstrike (public research)
BEACON_FIELDS = {
    1: ("payload_type", "short"),
    2: ("port", "short"),
    3: ("sleep_time", "int"),
    4: ("max_get_size", "int"),
    5: ("jitter", "short"),
    6: ("max_dns", "short"),
    7: ("public_key", "bytes"),
    8: ("c2_server", "str"),
    9: ("user_agent", "str"),
    10: ("post_uri", "str"),
    11: ("http_get_header", "bytes"),
    12: ("http_post_header", "bytes"),
    13: ("spawn_to_x86", "str"),
    14: ("spawn_to_x64", "str"),
    15: ("pipe_name", "str"),
    26: ("http_get_verb", "str"),
    27: ("http_post_verb", "str"),
    28: ("http_get_chunk", "int"),
    29: ("spawn_to_x86_2", "str"),
    30: ("spawn_to_x64_2", "str"),
    37: ("watermark", "int"),
    38: ("dns_idle", "int"),
    39: ("dns_sleep", "int"),
    43: ("c2_host_header", "str"),
    50: ("proxy_hostname", "str"),
    54: ("proxy_type", "str"),
}

# XOR key used in beacon config encoding
BEACON_XOR_KEY_V3 = 0x69
BEACON_XOR_KEY_V4 = 0x2E

# Config markers
CONFIG_MARKERS = [
    b'\x00\x01\x00\x01\x00\x02',  # v3 config start
    b'\x00\x01\x00\x01\x00\x02',  # v4 similar
]


def _xor_decode(data, key):
    """XOR decode a byte string."""
    return bytes(b ^ key for b in data)


def _find_config_offset(data):
    """Find the beacon config within a payload. Returns (offset, xor_key) or (None, None)."""
    # Try both XOR keys
    for xor_key in (BEACON_XOR_KEY_V3, BEACON_XOR_KEY_V4):
        decoded = _xor_decode(data, xor_key)
        # Look for config start pattern
        for marker in CONFIG_MARKERS:
            idx = decoded.find(marker)
            if idx >= 0:
                return idx, xor_key

    # Try raw (no XOR) — some cracked versions don't encode
    for marker in CONFIG_MARKERS:
        idx = data.find(marker)
        if idx >= 0:
            return idx, 0

    return None, None


def _parse_config_fields(data):
    """Parse beacon config fields from decoded config data."""
    config = {}
    pos = 0

    while pos < len(data) - 6:
        try:
            field_id = struct.unpack(">H", data[pos:pos+2])[0]
            field_type = struct.unpack(">H", data[pos+2:pos+4])[0]
            field_len = struct.unpack(">H", data[pos+4:pos+6])[0]
            pos += 6

            if field_len > 4096 or field_len < 0:
                break

            raw = data[pos:pos+field_len]
            pos += field_len

            if field_id == 0 or field_id > 100:
                continue

            field_name, expected_type = BEACON_FIELDS.get(field_id, (f"field_{field_id}", "bytes"))

            if field_type == 1:  # short
                if len(raw) >= 2:
                    config[field_name] = struct.unpack(">H", raw[:2])[0]
            elif field_type == 2:  # int
                if len(raw) >= 4:
                    config[field_name] = struct.unpack(">I", raw[:4])[0]
            elif field_type == 3:  # str/bytes
                # Strip null bytes
                val = raw.rstrip(b'\x00')
                if expected_type == "str":
                    try:
                        config[field_name] = val.decode('utf-8', errors='replace')
                    except Exception:
                        config[field_name] = val.hex()
                else:
                    config[field_name] = val.hex() if len(val) <= 64 else f"{val[:32].hex()}... ({len(val)} bytes)"
        except (struct.error, IndexError):
            break

    return config


def parse_beacon_payload(filepath):
    """Parse a Cobalt Strike beacon stager/payload file.

    Returns dict of config fields, or empty dict if not a valid beacon.
    """
    try:
        with open(filepath, "rb") as f:
            data = f.read()
    except OSError as e:
        log.warning("Cannot read %s: %s", filepath, e)
        return {}

    if len(data) < 100:
        return {}

    offset, xor_key = _find_config_offset(data)
    if offset is None:
        return {}

    if xor_key:
        config_data = _xor_decode(data[offset:], xor_key)
    else:
        config_data = data[offset:]

    config = _parse_config_fields(config_data)
    if not config:
        return {}

    config["_xor_key"] = hex(xor_key) if xor_key else "none"
    config["_config_offset"] = offset
    config["_file_sha256"] = hashlib.sha256(data).hexdigest()
    config["_file_size"] = len(data)

    return config


def parse_all_cs_payloads():
    """Parse all Cobalt Strike stager files in the downloads directory.

    Returns list of (filepath, config_dict) tuples.
    """
    from config import DOWNLOAD_DIR
    from models import init_db, get_host_metadata, set_host_metadata, upsert_host
    import sqlite3

    init_db()
    results = []

    conn = sqlite3.connect(os.path.join(os.path.dirname(__file__), "opendir_intel.db"))
    conn.row_factory = sqlite3.Row

    # Get all files linked to CS hosts
    rows = conn.execute('''
        SELECT DISTINCT f.sha256, f.filename, h.ip, h.port, hf.remote_path
        FROM files f
        JOIN host_files hf ON f.id = hf.file_id
        JOIN hosts h ON hf.host_id = h.id
        WHERE h.module = "cobaltstrike"
        AND f.filename IN ("aaa9", "aab9", "aac9", "stager", "stager64",
                           "beacon", "pixel.gif", "visit.js", "updates.rss",
                           "jquery-3.3.1.min.js", "jquery-3.3.2.min.js",
                           "__utm.gif", "IE9CompatViewList.xml", "submit.php")
    ''').fetchall()

    seen_hashes = set()
    for row in rows:
        sha256 = row["sha256"]
        if sha256 in seen_hashes:
            continue
        seen_hashes.add(sha256)

        # Find the file on disk
        ip, port = row["ip"], row["port"]
        host_dir = os.path.join(DOWNLOAD_DIR, f"{ip}_{port}")
        if not os.path.isdir(host_dir):
            continue

        filepath = os.path.join(host_dir, row["filename"])
        if not os.path.isfile(filepath):
            # Try with suffix
            for f in os.listdir(host_dir):
                if f.startswith(row["filename"]):
                    filepath = os.path.join(host_dir, f)
                    break

        if not os.path.isfile(filepath):
            continue

        config = parse_beacon_payload(filepath)
        if config:
            results.append((filepath, config))

            # Store parsed config as host metadata
            host_id = upsert_host(ip, port, module="cobaltstrike")
            for k, v in config.items():
                if k.startswith("_"):
                    continue
                set_host_metadata(host_id, f"beacon_{k}", str(v))

            watermark = config.get("watermark", "unknown")
            c2 = config.get("c2_server", "unknown")
            log.info("Parsed beacon: %s:%d watermark=%s c2=%s",
                     ip, port, watermark, c2[:60] if isinstance(c2, str) else c2)

    conn.close()
    return results


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s: %(message)s")
    results = parse_all_cs_payloads()
    print(f"\n=== Parsed {len(results)} beacon configs ===")
    for filepath, config in results:
        wm = config.get("watermark", "?")
        c2 = config.get("c2_server", "?")
        ua = config.get("user_agent", "?")
        print(f"  {os.path.basename(filepath):20s} watermark={wm} c2={c2[:50]} ua={ua[:50]}")
