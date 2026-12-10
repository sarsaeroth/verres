#!/usr/bin/env python3
"""Extract Cobalt Strike beacon configs from captured stager payloads.

The stagers served at non-standard checksum URIs use a two-layer encoding:
1. Chained XOR decode (executed by shellcode stub at offset 0x00-0x44)
2. Multi-byte XOR with a 32-byte key embedded in a "stage record" structure

This module emulates the first layer with Unicorn, parses the stage record
to get the key, decodes the embedded PE/DLL, then extracts the beacon config
with dissect.cobaltstrike.
"""

import hashlib
import logging
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(__file__))

from dissect.cobaltstrike.beacon import BeaconConfig
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_ARCH_X86, UC_MODE_64
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_WRITE_UNMAPPED
from unicorn.x86_const import UC_X86_REG_ESP, UC_X86_REG_RSP, UC_X86_REG_EAX

from config import DOWNLOAD_DIR
from models import init_db, upsert_host, set_host_metadata, get_recent_hosts, get_host_metadata

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s: %(message)s")
log = logging.getLogger(__name__)


def _decode_chained_xor_x86(shellcode):
    """Emulate the x86 chained XOR decode loop using Unicorn.

    Returns the decoded memory region.
    """
    mu = Uc(UC_ARCH_X86, UC_MODE_32)
    SC_BASE = 0x10000
    mu.mem_map(SC_BASE, 0x100000)
    mu.mem_map(0x200000, 0x100000)  # stack
    mu.mem_map(0x0, 0x10000)        # low mem

    mu.mem_write(SC_BASE, shellcode[:0x100000])
    mu.reg_write(UC_X86_REG_ESP, 0x2FF000)

    def stop_hook(uc, addr, size, _):
        # Stop at JMP ESI (0xFF 0xE6) which marks end of decode loop
        if addr == SC_BASE + 0x3d:
            uc.emu_stop()

    def mem_hook(uc, access, addr, size, val, _):
        try:
            uc.mem_map(addr & ~0xFFF, 0x1000)
        except:
            pass
        return True

    mu.hook_add(UC_HOOK_CODE, stop_hook)
    mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED, mem_hook)

    try:
        mu.emu_start(SC_BASE, SC_BASE + len(shellcode), timeout=10 * 1000000)
    except Exception:
        pass

    return bytes(mu.mem_read(SC_BASE, min(len(shellcode) + 0x1000, 0x100000)))


def _decode_chained_xor_x64(shellcode):
    """Emulate the x64 chained XOR decode loop using Unicorn.

    x64 stager layout:
      0x00: cld; and rsp, -0x10
      0x05: jmp 0x3a
      0x07: pop rbp (decode function entry)
      ...  (decode loop 0x19-0x30)
      0x32: pop rax; cld; and rsp; call rax  <- decode done, jumps to decoded code
      0x3a: call 0x07 (pushes 0x3f as return addr = data start)
    """
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    SC_BASE = 0x10000
    mu.mem_map(SC_BASE, 0x100000)
    mu.mem_map(0x200000, 0x100000)
    mu.mem_map(0x0, 0x10000)

    mu.mem_write(SC_BASE, shellcode[:0x100000])
    mu.reg_write(UC_X86_REG_RSP, 0x2FF000)

    def stop_hook(uc, addr, size, _):
        # Stop at "call rax" (0xFF 0xD0) at offset 0x38 — decode loop done
        if addr == SC_BASE + 0x38:
            uc.emu_stop()

    def mem_hook(uc, access, addr, size, val, _):
        try:
            uc.mem_map(addr & ~0xFFF, 0x1000)
        except:
            pass
        return True

    mu.hook_add(UC_HOOK_CODE, stop_hook)
    mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED, mem_hook)

    try:
        mu.emu_start(SC_BASE, SC_BASE + len(shellcode), timeout=10 * 1000000)
    except Exception:
        pass

    return bytes(mu.mem_read(SC_BASE, min(len(shellcode) + 0x1000, 0x100000)))


def _find_stage_record(decoded):
    """Find the stage record structure in the decoded blob.

    The stage record has format:
      [4 bytes type=1] [4 bytes key_len] [4 bytes data_len] [4 bytes data_len]
      [key_len bytes of XOR key]

    We search for type=1 followed by reasonable key_len (16-64) and matching data_lens.
    """
    for i in range(0x1000, min(len(decoded) - 32, 0x20000)):
        rec_type = struct.unpack('<I', decoded[i:i+4])[0]
        if rec_type != 1:
            continue

        key_len = struct.unpack('<I', decoded[i+4:i+8])[0]
        data_len1 = struct.unpack('<I', decoded[i+8:i+12])[0]
        data_len2 = struct.unpack('<I', decoded[i+12:i+16])[0]

        # Validate: key_len should be 16-64, data_lens should match and be reasonable
        if not (8 <= key_len <= 128):
            continue
        if data_len1 != data_len2:
            continue
        if not (10000 < data_len1 < len(decoded)):
            continue

        # Check that XOR decoding the data with this key produces MZ
        key = decoded[i+16:i+16+key_len]
        pe_start = i + 16 + key_len
        if pe_start + data_len1 > len(decoded):
            continue

        # Decode first 64 bytes and look for MZ
        sample = decoded[pe_start:pe_start+64]
        decoded_sample = bytes(sample[j] ^ key[j % key_len] for j in range(len(sample)))

        mz_idx = decoded_sample.find(b'MZ')
        if mz_idx >= 0:
            return {
                "record_offset": i,
                "key_len": key_len,
                "data_len": data_len1,
                "key": key,
                "pe_offset": pe_start,
                "mz_offset_in_decoded": mz_idx,
            }

    return None


def _decode_pe(decoded, stage_info):
    """XOR-decode the PE/DLL using the stage record key."""
    key = stage_info["key"]
    key_len = stage_info["key_len"]
    pe_start = stage_info["pe_offset"]
    data_len = stage_info["data_len"]

    encoded = decoded[pe_start:pe_start + data_len]
    result = bytearray(len(encoded))
    for i in range(len(encoded)):
        result[i] = encoded[i] ^ key[i % key_len]

    # Find MZ and trim
    mz_idx = bytes(result).find(b'MZ')
    if mz_idx >= 0:
        return bytes(result[mz_idx:])
    return None


def extract_beacon_config(filepath):
    """Extract beacon config from a CS stager file.

    Returns a dict of config values, or None if extraction fails.
    """
    with open(filepath, 'rb') as f:
        data = f.read()

    if len(data) < 10000:
        return None

    # Determine architecture from shellcode prologue
    if data[:4] == b'\xfc\x48\x83\xe4':
        arch = 'x64'
        decoded = _decode_chained_xor_x64(data)
    elif data[0] == 0xfc:
        arch = 'x86'
        decoded = _decode_chained_xor_x86(data)
    else:
        return None

    # Find the stage record
    stage = _find_stage_record(decoded)
    if not stage:
        return None

    # Decode the PE
    pe_data = _decode_pe(decoded, stage)
    if not pe_data:
        return None

    # Parse the beacon config
    try:
        bc = BeaconConfig.from_bytes(pe_data, all_xor_keys=True)
    except (ValueError, Exception):
        return None

    # Extract settings
    try:
        raw = bc.settings_map(index_type="name", pretty=False)
    except Exception:
        raw = {}

    config = {
        "watermark": bc.watermark,
        "arch": arch,
        "file_sha256": hashlib.sha256(data).hexdigest(),
    }

    # Map known settings to clean names
    FIELD_MAP = {
        "SETTING_PORT": "port",
        "SETTING_PROTOCOL": "protocol",
        "SETTING_SLEEPTIME": "sleep",
        "SETTING_DOMAINS": "domains",
        "SETTING_USERAGENT": "user_agent",
        "SETTING_SUBMITURI": "submit_uri",
        "SETTING_C2_VERB_GET": "http_get_verb",
        "SETTING_C2_VERB_POST": "http_post_verb",
        "SETTING_SPAWNTO_X86": "spawnto_x86",
        "SETTING_SPAWNTO_X64": "spawnto_x64",
        "SETTING_KILLDATE": "killdate",
        "SETTING_WATERMARK": "watermark",
        "SETTING_WATERMARKHASH": "watermark_hash",
        "SETTING_PROXY_BEHAVIOR": "proxy_behavior",
        "SETTING_HTTP_NO_COOKIES": "no_cookies",
        "SETTING_MAXGET": "maxget",
    }

    for raw_name, clean_name in FIELD_MAP.items():
        val = raw.get(raw_name)
        if val is None or val == 0 or val == b'':
            continue
        if isinstance(val, bytes):
            val = val.rstrip(b'\x00')
            try:
                val = val.decode('utf-8')
            except:
                val = val.hex()
        config[clean_name] = val

    return config


def extract_all_cs_configs():
    """Extract beacon configs from all CS stager files and store in DB."""
    init_db()
    hosts = get_recent_hosts(limit=500, module="cobaltstrike")
    log.info("Scanning %d CS hosts for stager files to extract configs from", len(hosts))

    total = 0
    skipped = 0

    for h in hosts:
        ip, port = h["ip"], h["port"]
        host_id = upsert_host(ip, port, module="cobaltstrike")

        # Skip if already extracted
        meta = get_host_metadata(host_id)
        if meta.get("beacon_watermark"):
            skipped += 1
            continue

        host_dir = os.path.join(DOWNLOAD_DIR, f"{ip}_{port}")
        if not os.path.isdir(host_dir):
            continue

        # Try each stager file
        for fn in os.listdir(host_dir):
            fp = os.path.join(host_dir, fn)
            if not os.path.isfile(fp) or os.path.getsize(fp) < 50000:
                continue

            config = extract_beacon_config(fp)
            if config:
                total += 1
                wm = config.get("watermark", "?")
                domains = config.get("domains", "?")
                log.info("  %s:%d [%s] watermark=%s domains=%s",
                         ip, port, fn, wm, str(domains)[:60])

                # Store in DB
                for k, v in config.items():
                    set_host_metadata(host_id, f"beacon_{k}", str(v))
                break  # one config per host is enough

    log.info("Extraction complete: %d configs from %d hosts (%d skipped with existing)",
             total, len(hosts), skipped)
    return total


if __name__ == "__main__":
    extract_all_cs_configs()
