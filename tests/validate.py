#!/usr/bin/env python3
"""Check iocs.csv and the generated sharing formats.  pip install pymisp pymispwarninglists stix2 stix2-validator

Fails on: malformed rows, duplicates, missing sources, private/reserved addresses, block-grade indicators on a MISP
warninglist (CDNs, public DNS, cloud services...), a MISP feed PyMISP cannot load, or bad STIX.
"""
import csv
import hashlib
import ipaddress
import json
import re
import sys
from pathlib import Path

from pymisp import MISPEvent
from pymispwarninglists import WarningLists
from stix2validator import ValidationOptions, validate_string

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
err = []
rows = list(csv.DictReader(open(ROOT / "iocs.csv", newline="")))
TYPES = {"ipv4", "ipv4_range", "domain", "url", "sha256", "user_agent", "x509_sha256", "hassh", "docker_image", "entra_app_id"}
seen = set()
for n, r in enumerate(rows, 2):
    v, t = r["indicator"], r["type"]
    if None in r or None in r.values():
        err.append(f"line {n}: wrong column count"); continue
    if t not in TYPES or r["action"] not in ("block_and_hunt", "hunt_only") or r["confidence"] not in ("high", "medium", "low"):
        err.append(f"line {n}: bad type/action/confidence")
    if not r["source"] or not r["source_url"].startswith("https://"):
        err.append(f"line {n}: source and https source_url are mandatory")
    if (t, v.lower()) in seen:
        err.append(f"line {n}: duplicate {v}")
    seen.add((t, v.lower()))
    if v != v.strip() or "[.]" in v or "hxxp" in v:
        err.append(f"line {n}: defanged or padded {v!r}")
    if t == "ipv4" and not ipaddress.IPv4Address(v).is_global:
        err.append(f"line {n}: {v} is not globally routable")
    if t in ("sha256", "x509_sha256") and not re.fullmatch(r"[0-9a-f]{64}", v):
        err.append(f"line {n}: bad sha256")
    if t == "domain" and not re.fullmatch(r"([A-Za-z0-9_-]+\.)+[A-Za-z]{2,}", v):
        err.append(f"line {n}: bad domain {v}")
    for d in (r["first_seen"], r["last_seen"]):
        if d and not re.fullmatch(r"\d{4}(-\d\d){0,2}", d):
            err.append(f"line {n}: bad date {d}")

# false-positive gate
ADVISORY = "vpn-ipv4"  # datacenter ranges: where rented attack servers live, so a single-IP block there is normal
wl, hits = WarningLists(slow_search=True), []
for r in rows:
    if r["action"] == "block_and_hunt" and r["type"] in ("ipv4", "domain", "sha256"):
        for h in wl.search(r["indicator"]) or []:
            hits.append((r["indicator"], h.name if hasattr(h, "name") else str(h)))
for i, name in hits:
    if ADVISORY in name:
        print(f"  note: {i} is in a VPN/datacenter range, recheck ownership before a long-lived block")
    else:
        err.append(f"block-grade {i} is on MISP warninglist '{name}'")

# MISP feed
man = json.load(open(ROOT / "misp" / "manifest.json"))
hashes = set((ROOT / "misp" / "hashes.csv").read_text().split())
total = ids = 0
for u, meta in man.items():
    e = MISPEvent(); e.load_file(str(ROOT / "misp" / f"{u}.json"))
    if e.uuid != u or e.info != meta["info"]:
        err.append(f"MISP {u}: manifest mismatch")
    for a in e.attributes:
        total += 1; ids += a.to_ids
        if f"{hashlib.md5(str(a.value).encode()).hexdigest()},{u}" not in hashes:
            err.append(f"MISP {u}: PyMISP changed the value {a.value!r}")
        if a.to_ids and "[hunt_only]" in a.comment:
            err.append(f"MISP {u}: hunt-only {a.value} has to_ids")

# STIX
bundle = (ROOT / "feeds" / "stix21_bundle.json").read_text()
res = validate_string(bundle, ValidationOptions(version="2.1", strict=False))
if not res.is_valid:
    err.append("STIX invalid: " + "; ".join(str(x) for r_ in getattr(res, "object_results", [res]) for x in (r_.errors or [])[:3])[:800])

print(f"{len(rows)} rows, {len(hits)} warninglist hits on block-grade rows; MISP: {len(man)} events, {total} attributes, {ids} to_ids; STIX valid: {res.is_valid}")
for e_ in err:
    print("ERROR", e_)
sys.exit(bool(err))
