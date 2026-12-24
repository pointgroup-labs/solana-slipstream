#!/usr/bin/env python3
"""Build the inputs of the head-to-head benchmark.

  dataset.py convert <capture.pcap> <out.shreds>    first copy of every shred, in arrival order
  dataset.py blocks <in.shreds> <out.blocks>        signatures of the finalized blocks it covers

.shreds: u32 count, then per shred u64 arrival_ns, u32 length, bytes.
.blocks: per slot u64 slot, u32 count, count 64-byte signatures. All little-endian.
"""

import json
import os
import struct
import sys
import time
import urllib.request

ALPHABET = {c: i for i, c in enumerate("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")}
RPC = os.environ.get("RPC_URL", "https://api.mainnet-beta.solana.com")


def udp_payloads(path):
    raw = open(path, "rb").read()
    endian = "<" if raw[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    unit = 1 if raw[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1000
    # Link type -> (offset of the EtherType, offset of the IP header).
    ethertype, ip_at = {1: (12, 14), 113: (14, 16), 276: (0, 20)}[struct.unpack(endian + "I", raw[20:24])[0]]
    at = 24
    while at + 16 <= len(raw):
        sec, frac, length, _ = struct.unpack(endian + "IIII", raw[at : at + 16])
        frame = raw[at + 16 : at + 16 + length]
        at += 16 + length
        ip = frame[ip_at:]
        if frame[ethertype : ethertype + 2] != b"\x08\x00" or ip[9] != 17:
            continue
        if struct.unpack(">H", ip[6:8])[0] & 0x3FFF:
            continue
        udp = ip[(ip[0] & 15) * 4 :]
        yield sec * 1_000_000_000 + frac * unit, udp[8 : struct.unpack(">H", udp[4:6])[0]]


def convert(pcap, out):
    seen, shreds = set(), []
    for arrival, payload in udp_payloads(pcap):
        if len(payload) not in (1203, 1228):
            continue
        code = payload[64] & 0xF0 in (0x40, 0x60, 0x70)
        if not code and payload[64] & 0xF0 not in (0x80, 0x90, 0xB0):
            continue
        key = (payload[65:77], code)
        if key not in seen:
            seen.add(key)
            shreds.append(struct.pack("<QI", arrival, len(payload)) + payload)
    with open(out, "wb") as f:
        f.write(struct.pack("<I", len(shreds)) + b"".join(shreds))
    print(f"{out}: {len(shreds)} shreds")


def slots(path):
    raw = open(path, "rb").read()
    at, found = 4, set()
    while at < len(raw):
        length = struct.unpack("<I", raw[at + 8 : at + 12])[0]
        found.add(struct.unpack("<Q", raw[at + 77 : at + 85])[0])
        at += 12 + length
    return sorted(found)


def signature(text):
    n = 0
    for c in text:
        n = n * 58 + ALPHABET[c]
    return n.to_bytes(64, "big")


def block(slot):
    params = {
        "encoding": "json",
        "transactionDetails": "signatures",
        "rewards": False,
        "maxSupportedTransactionVersion": 1,
        "commitment": "finalized",
    }
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "getBlock", "params": [slot, params]})
    request = urllib.request.Request(
        RPC, body.encode(), {"Content-Type": "application/json", "User-Agent": "curl/8"}
    )
    for attempt in range(5):
        try:
            answer = json.load(urllib.request.urlopen(request, timeout=30))
        except OSError as e:
            answer = {"error": str(e)}
        if answer.get("result"):
            return answer["result"]["signatures"]
        error = answer.get("error")
        if isinstance(error, dict) and error.get("code") in (-32007, -32009):
            return None  # skipped slot
        time.sleep(2 * (attempt + 1))
    sys.exit(f"slot {slot}: {error}")


def blocks(shreds, out):
    with open(out, "wb") as f:
        for slot in slots(shreds):
            signatures = block(slot)
            print(slot, "skipped" if signatures is None else len(signatures))
            if signatures is not None:
                f.write(struct.pack("<QI", slot, len(signatures)))
                f.write(b"".join(map(signature, signatures)))
            time.sleep(0.3)


if __name__ == "__main__":
    commands = {"convert": convert, "blocks": blocks}
    if len(sys.argv) != 4 or sys.argv[1] not in commands:
        sys.exit(__doc__)
    commands[sys.argv[1]](*sys.argv[2:])
