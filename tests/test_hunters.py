#!/usr/bin/env python3
"""Tests for zeek/agentic_hunt.py and zeek/beacon_hunt.py on synthetic Zeek logs (TSV, JSON, gzip)."""
import csv
import gzip
import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOST, EXT = "10.10.5.10", "198.51.100.7"
T0 = 1_760_000_000.0
bad = []


def rec(ts, src=HOST, dst=EXT, port=443, **k):
    return {"ts": ts, "uid": "C1", "id.orig_h": src, "id.orig_p": 40000, "id.resp_h": dst, "id.resp_p": port, **k}


def run(logs, tool="agentic_hunt.py", fmt="json"):
    with tempfile.TemporaryDirectory() as td:
        paths = []
        for kind, rs in logs.items():
            p = Path(td) / (f"{kind}.12:00:00-13:00:00.log.gz" if fmt == "gz" else f"{kind}.log")
            if fmt == "tsv":
                f = list(dict.fromkeys(k for r in rs for k in r))
                s = f"#separator \\x09\n#path\t{kind}\n#fields\t" + "\t".join(f) + "\n" + "".join("\t".join(str(r.get(k, "-")) for k in f) + "\n" for r in rs)
            else:
                s = "".join(json.dumps(r) + "\n" for r in rs)
            with (gzip.open(p, "wt") if fmt == "gz" else open(p, "w")) as f:
                f.write(s)
            paths.append(p)
        x = subprocess.run([sys.executable, ROOT / "zeek" / tool, *paths], capture_output=True, text=True)
        return x.returncode, x.stdout + x.stderr


def check(name, logs, code, needle=None, **k):
    for fmt in ("json", "tsv", "gz"):
        c, o = run(logs, fmt=fmt, **k)
        if c != code or (needle and needle not in o):
            bad.append(name); print(f"FAIL {name} [{fmt}]: exit {c} (want {code})\n{o}")


rows = list(csv.DictReader(open(ROOT / "iocs.csv", newline="")))
block = next(r["indicator"] for r in rows if r["type"] == "ipv4" and r["action"] == "block_and_hunt")
hunt = next(r["indicator"] for r in rows if r["type"] == "ipv4" and r["action"] == "hunt_only")
sha = next(r["indicator"] for r in rows if r["type"] == "sha256" and r["action"] == "block_and_hunt")
web = dict(src=EXT, dst=HOST, port=80)
random.seed(7)

check("framework UA", {"http": [rec(T0, **web, user_agent="artex-enrich/1.0", uri="/")]}, 2, "ARTEX-family")
check("brand app UA", {"http": [rec(T0, **web, user_agent="ArtexStore/4.2", uri="/")]}, 0)
check("wisp uri", {"http": [rec(T0, port=80, user_agent="x", uri="/api/b/a1/beacon")]}, 2, "Wisp beacon")
check("smb probe file", {"smb_files": [rec(T0, port=445, name="artex-probe-12345.txt")]}, 2, "access-probe")
check("ntlm account", {"ntlm": [rec(T0, port=445, username="ArtexProbe77")]}, 2, "ArtexProbe account")
check("ordinary account", {"ntlm": [rec(T0, port=445, username="jsmith")]}, 0)
check("file hash", {"files": [rec(T0, sha256=sha)]}, 2, "IOC file hash")
check("C2 domain", {"dns": [rec(T0, port=53, query="a.nginxmysql.com")]}, 2, "IOC domain")
check("lookalike domain", {"dns": [rec(T0, port=53, query="notnginxmysql.com")]}, 0)
check("block IP", {"conn": [rec(T0, dst=block, conn_state="SF")]}, 2, "IOC address")
check("block IP, no session", {"conn": [rec(T0, dst=block, conn_state="S0")]}, 0)
check("hunt-only IP does not page", {"conn": [rec(T0, dst=hunt, conn_state="SF")]}, 0, "1 low")
check("range IP", {"conn": [rec(T0, dst="38.11.173.60", conn_state="SF")]}, 2)
fam = ["curl/8.5", "python-requests/2.3", "Go-http-client/1.1", "Mozilla/5.0 Firefox/140"]
check("tool rotation", {"http": [rec(T0 + i, **web, user_agent=fam[i % 4], uri="/") for i in range(24)]}, 1, "Tool rotation")
check("rotation too slow", {"http": [rec(T0 + i * 30, **web, user_agent=fam[i % 4], uri="/") for i in range(24)]}, 0)
check("5 s metronome", {"conn": [rec(T0 + i * 5 + random.uniform(-.05, .05), port=8443, conn_state="SF") for i in range(60)]}, 1, "CyberStrikeAI default")
check("human browsing", {"conn": [rec(T0 + sum([random.expovariate(.1)]) + i * 7 * random.random(), conn_state="SF") for i in range(80)]}, 0)
check("metronome with wide fan-in (CDN)", {"conn": [rec(T0 + i * 5, src=f"10.10.1.{h}", conn_state="SF") for h in range(1, 9) for i in range(60)]}, 0)
c, o = run({"conn": [rec(T0 + i * 60 + 60 * random.uniform(-.1, .1), dst="52.1.2.3", conn_state="SF", orig_bytes=200, resp_bytes=90) for i in range(200)]}, "beacon_hunt.py")
if "52.1.2.3" not in o or c != 1:
    bad.append("beacon"); print("FAIL beacon_hunt jittered beacon", o)
print(f"Hunters: {len(set(bad))} failures")
sys.exit(bool(bad))
