#!/usr/bin/env python3
"""Turn the results of run.sh into Markdown tables: report.py <results dir> <data dir>"""

import collections
import json
import pathlib
import statistics
import struct
import sys

RESULTS, DATA = map(pathlib.Path, sys.argv[1:3])
SCENARIOS = [
    ("turbine", "june", "Turbine feed with loss (June 2026)"),
    ("complete", "june", "Complete slots, nothing to recover (June 2026)"),
    ("current", "october", "Current transaction format (October 2026)"),
]
BASE = "slipstream"


def emitted(path):
    raw, first = path.read_bytes(), {}
    for at in range(0, len(raw), 76):
        first.setdefault(raw[at : at + 64], struct.unpack("<Q", raw[at + 68 : at + 76])[0])
    return first


def whole_slots(path):
    raw = path.read_bytes()
    at, seen, last = 4, collections.defaultdict(set), {}
    while at < len(raw):
        length = struct.unpack("<I", raw[at + 8 : at + 12])[0]
        shred = raw[at + 12 : at + 12 + length]
        at += 12 + length
        if shred[64] & 0xF0 in (0x80, 0x90, 0xB0):
            slot, index = struct.unpack("<QI", shred[65:77])
            seen[slot].add(index)
            if shred[85] & 0xC0 == 0xC0:
                last[slot] = index
    return {slot for slot, end in last.items() if len(seen[slot]) == end + 1}


def on_chain(name):
    whole, raw = whole_slots(DATA / f"{name}.shreds"), (DATA / f"{name}.blocks").read_bytes()
    at, signatures, slots = 0, set(), 0
    while at < len(raw):
        slot, count = struct.unpack("<QI", raw[at : at + 12])
        at += 12
        if slot in whole:
            slots += 1
            signatures.update(raw[at + 64 * i : at + 64 * i + 64] for i in range(count))
        at += 64 * count
    return slots, signatures


def percent(part, whole):
    return f"{100 * part / whole:.1f} %"


for scenario, dataset, title in SCENARIOS:
    runs = collections.defaultdict(list)
    for path in sorted(RESULTS.glob(f"{scenario}.*.jsonl")):
        for line in path.read_text().splitlines():
            run = json.loads(line)
            runs[path.name.split(".")[1]] += [ns / run["shreds"] for ns in run["pass_ns"]]
    if not runs:
        continue
    slots, chain = on_chain(dataset)
    base = emitted(RESULTS / f"{scenario}.{BASE}.emitted")
    base_ns = statistics.median(runs[BASE])
    print(f"### {title}\n")
    print(f"{run['shreds']:,} shreds; {slots} whole slots holding {len(chain):,} finalized transactions.\n")
    print("| Decoder | ns/shred, median (min–max) | Time vs Slipstream | Finalized txs found | All txs | Unverified |"
          " Slipstream earlier / same shred / later | Mean lead |")
    print("|---|---|---|---|---|---|---|---|")
    for name, ns in sorted(runs.items(), key=lambda r: (r[0] != BASE, r[0])):
        found = emitted(RESULTS / f"{scenario}.{name}.emitted")
        lead = [found[s] - base[s] for s in found.keys() & base.keys()]
        timing = "—", "—"
        # `complete` is re-sorted and batched runs return a whole batch at once: neither keeps the
        # arrival that made a transaction available.
        if scenario != "complete" and name in ("jito", "shredstream-sdk", "sol-shred-sdk"):
            timing = (
                " / ".join(percent(sum(map(f, lead)), len(lead))
                           for f in (lambda x: x > 0, lambda x: x == 0, lambda x: x < 0)),
                f"{statistics.fmean(lead) / 1e6:.2f} ms",
            )
        print(f"| {name} | {statistics.median(ns):,.0f} ({min(ns):,.0f}–{max(ns):,.0f}) |"
              f" {statistics.median(ns) / base_ns:.2f}x | {percent(len(chain & found.keys()), len(chain))} |"
              f" {len(found):,} | {len(found.keys() - base.keys())} | {' | '.join(timing)} |")
    print()
