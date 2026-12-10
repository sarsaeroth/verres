# Ghidra headless script to analyze CS beacon shellcode and extract config data.
# Run via: analyzeHeadless /tmp/ghidra_project proj -import <file> -scriptPath <dir> -postScript extract_beacon_config.py
#
# This script searches the analyzed binary for the beacon config structure
# by looking for the characteristic field layout pattern.

import struct
import json

# @category CobaltStrike
# @runtime Jython

def find_config_in_memory():
    """Search all defined memory for the beacon config pattern."""
    memory = currentProgram.getMemory()
    results = {}

    # The beacon config starts with field_id=1, type=1 (short), len=2
    # In big-endian: 00 01 00 01 00 02
    # Try both raw and XOR'd with 0x69 and 0x2e
    targets = {
        0x00: bytes([0x00, 0x01, 0x00, 0x01, 0x00, 0x02]),
        0x69: bytes([0x69, 0x68, 0x69, 0x68, 0x69, 0x6b]),
        0x2e: bytes([0x2e, 0x2f, 0x2e, 0x2f, 0x2e, 0x2c]),
    }

    for xor_key, pattern in targets.items():
        addr = memory.findBytes(currentProgram.getMinAddress(), pattern, None, True, monitor)
        while addr is not None:
            # Validate: read enough bytes to check field structure
            try:
                raw = bytearray(20)
                memory.getBytes(addr, raw)
                if xor_key:
                    raw = bytearray(b ^ xor_key for b in raw)

                f1_id = (raw[0] << 8) | raw[1]
                f1_type = (raw[2] << 8) | raw[3]
                f1_len = (raw[4] << 8) | raw[5]
                f1_val = (raw[6] << 8) | raw[7]
                f2_id = (raw[8] << 8) | raw[9]
                f2_type = (raw[10] << 8) | raw[11]

                if f1_id == 1 and f1_type == 1 and f1_len == 2 and f1_val <= 10 and f2_id == 2 and f2_type == 1:
                    print("CONFIG FOUND at %s (XOR key: 0x%02x)" % (addr, xor_key))
                    results['address'] = str(addr)
                    results['xor_key'] = xor_key

                    # Parse config fields
                    config_raw = bytearray(4096)
                    memory.getBytes(addr, config_raw)
                    if xor_key:
                        config_raw = bytearray(b ^ xor_key for b in config_raw)

                    fields = parse_config(config_raw)
                    results['fields'] = fields
                    return results
            except:
                pass

            # Search for next occurrence
            next_addr = addr.add(1)
            if next_addr.compareTo(currentProgram.getMaxAddress()) >= 0:
                break
            addr = memory.findBytes(next_addr, pattern, None, True, monitor)

    return None


def parse_config(data):
    """Parse beacon config fields from raw bytes."""
    NAMES = {
        1: 'payload_type', 2: 'port', 3: 'sleeptime', 4: 'maxgetsize',
        5: 'jitter', 7: 'publickey', 8: 'c2_server', 9: 'useragent',
        10: 'post_uri', 13: 'spawnto_x86', 14: 'spawnto_x64',
        15: 'pipename', 26: 'get_verb', 27: 'post_verb',
        37: 'watermark', 38: 'dns_idle', 43: 'host_header',
        50: 'proxy_hostname', 54: 'proxy_type'
    }

    fields = {}
    pos = 0

    for _ in range(60):
        if pos + 6 > len(data):
            break
        fid = (data[pos] << 8) | data[pos+1]
        ftype = (data[pos+2] << 8) | data[pos+3]
        flen = (data[pos+4] << 8) | data[pos+5]
        pos += 6

        if flen > 4096 or pos + flen > len(data) or fid > 100:
            break

        raw = data[pos:pos+flen]
        pos += flen

        name = NAMES.get(fid, 'field_%d' % fid)

        if ftype == 1 and flen == 2:
            val = (raw[0] << 8) | raw[1]
            fields[name] = val
        elif ftype == 2 and flen == 4:
            val = (raw[0] << 24) | (raw[1] << 16) | (raw[2] << 8) | raw[3]
            fields[name] = val
        elif ftype == 3:
            val = bytes(raw).rstrip(b'\x00')
            try:
                fields[name] = val.decode('utf-8')
            except:
                fields[name] = val.encode('hex')

    return fields


# Main execution
print("Searching for Cobalt Strike beacon configuration...")
result = find_config_in_memory()

if result:
    print("\n=== BEACON CONFIG ===")
    for k, v in sorted(result.get('fields', {}).items()):
        print("  %s = %s" % (k, v))

    # Write JSON output
    import os
    output_path = os.environ.get('GHIDRA_OUTPUT', '/tmp/beacon_config.json')
    with open(output_path, 'w') as f:
        json.dump(result, f, indent=2, default=str)
    print("\nConfig written to: %s" % output_path)
else:
    print("No beacon configuration found in binary.")
