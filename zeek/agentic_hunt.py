#!/usr/bin/env python3
"""Search existing Zeek logs for agentic-framework traffic. No install, no dependencies, Python 3.8+.

Use it for the look-back: the Zeek scripts catch tomorrow's traffic, this reads the logs you already
have (Security Onion, Corelight or vanilla Zeek; TSV or JSON; plain or .gz; any mix of log types).

  python3 agentic_hunt.py /nsm/zeek/logs/2026-12-2*/*.log.gz
  python3 agentic_hunt.py http.log conn.log --json hits.json --local 10.0.0.0/8

Checks: framework user agents, implant URIs, artex-probe files, ArtexProbe accounts, tool rotation from
one source, fixed-rhythm callbacks, connections to the campaign ports, and every row of iocs.csv.
Exit code: 0 nothing, 1 leads only, 2 at least one high-severity hit.
"""
import argparse
import csv
import gzip
import ipaddress
import json
import re
import statistics
import sys
from collections import defaultdict
from pathlib import Path

UA = [("high", "ARTEX-family user agent", r"^(artex|antifox)-(enrich|selfupdate|pentest|audit|readonly|spawn|verify|worker|recon|judge|agent|auth|i\d{4,7})"),
      ("high", "ARTEX api-recon user agent", r"^Mozilla/5\.0 \((spa-api-recon|artex-recon)"),
      ("high", "HexStrike-AI user agent", r"^(HexStrike-(HTTP-Framework|BrowserAgent)/|Mozilla/5\.0 \(Compatible Exploit\)$)"),
      ("high", "CyberStrikeAI web shell manager", r"CyberStrikeAI-WebShell/"),
      ("medium", "norma agent SDK (ARTEX default, shared)", r"^norma/\d"),
      ("medium", "RedAmon / BugTraceAI user agent", r"(RedAmon(-AISurfaceRecon|-JsRecon)?/\d|^BugtraceAI/\d)")]
URI = [("high", "Wisp beacon URI", r"^/api/b/[^/?]+/beacon(\?|$)"), ("high", "ARTEX gateway route", r"^/zzz-(exec|fetch)([/?]|$)"),
       ("high", "HexStrike-AI XSS marker", r"hexstrikeXSSTest")]
FILE = [("high", "ARTEX access-probe file", r"artex-probe-\d{4,6}"), ("high", "ARTEX release archive", r"artex-\d+\.\d+\.\d+-(linux|darwin|windows)-(amd64|arm64)\.zip$"),
        ("medium", "ARTEX probe web shell name", r"(^|[\\/])(cl1217|f1219a|z1219)\.jsp$"), ("high", "Wisp agent binary", r"(^|[\\/])wisp-agent$")]
ACCOUNT = re.compile(r"artexprobe", re.I)
UA, URI, FILE = ([(s, n, re.compile(p, re.I)) for s, n, p in t] for t in (UA, URI, FILE))
FAMILIES = [("curl", r"^curl/"), ("wget", r"^wget"), ("python", r"^python"), ("go", r"^go-http-client"),
            ("scanner", r"nuclei|nikto|sqlmap|gobuster|fuzz faster|wfuzz|nmap"), ("headless", r"headlesschrome"), ("browser", r"^mozilla/")]
FAMILIES = [(n, re.compile(p, re.I)) for n, p in FAMILIES]


def read(path):
    """Yield (log type, record) for TSV or JSON Zeek logs. Security Onion's dotted JSON keys are kept."""
    kind = re.split(r"[.\-_]\d|\.", Path(path).name)[0]
    fields = None
    with (gzip.open(path, "rt", errors="replace") if str(path).endswith(".gz") else open(path, errors="replace")) as fh:
        for line in fh:
            line = line.rstrip("\n")
            if line.startswith("{"):
                try:
                    r = json.loads(line)
                except ValueError:
                    continue  # truncated last line of a live log
                yield r.get("_path", kind), r
            elif line.startswith("#path"):
                kind = line.split("\t")[1]
            elif line.startswith("#fields"):
                fields = line.split("\t")[1:]
            elif line and line[0] != "#" and fields:
                yield kind, {k: v for k, v in zip(fields, line.split("\t")) if v not in ("-", "(empty)")}


def text(v):
    return ",".join(map(str, v)) if isinstance(v, list) else str(v or "")


def epoch(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        from datetime import datetime
        try:
            return datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()
        except ValueError:
            return 0.0


def load_iocs(path):
    exact, nets = {}, []
    for r in csv.DictReader(open(path, newline="")):
        v, info = r["indicator"], ("high" if r["action"] == "block_and_hunt" else "low", f'{r["category"]}, {r["campaign"]} ({r["source"]})')
        if r["type"] in ("ipv4", "sha256"):
            exact[v.lower()] = info
        elif r["type"] == "domain":
            exact["." + v.lower()] = info
        elif r["type"] == "ipv4_range":
            a = v.split("-")
            nets += [(n, info) for n in (ipaddress.summarize_address_range(*map(ipaddress.IPv4Address, a)) if len(a) == 2 else [ipaddress.ip_network(v)])]
    return exact, nets


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("logs", nargs="+")
    ap.add_argument("--iocs", default=str(Path(__file__).resolve().parent.parent / "iocs.csv"))
    ap.add_argument("--local", action="append", help="your networks (repeatable; default RFC 1918)")
    ap.add_argument("--json", help="write every hit here")
    ap.add_argument("--min-beacons", type=int, default=30, help="connections needed before a rhythm counts")
    a = ap.parse_args()
    local = [ipaddress.ip_network(n) for n in (a.local or ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])]
    exact, nets = load_iocs(a.iocs)
    cache, hits, reqs, conns, n = {}, {}, defaultdict(list), defaultdict(list), 0

    def is_local(ip):
        if ip not in cache:
            try:
                x = ipaddress.ip_address(ip); cache[ip] = any(x in l for l in local if l.version == x.version)
            except ValueError:
                cache[ip] = False
        return cache[ip]

    def ioc_ip(ip):
        if ip in exact:
            return exact[ip]
        if nets and ":" not in ip and ip:
            x = ipaddress.ip_address(ip)
            return next((i for net, i in nets if x in net), None)

    def ioc_name(name):
        parts = name.lower().rstrip(".").split(".")
        return next((exact["." + ".".join(parts[i:])] for i in range(len(parts)) if "." + ".".join(parts[i:]) in exact), None)

    def hit(sev, what, r, evidence):
        k = (what, r.get("id.orig_h", ""), r.get("id.resp_h", ""), str(r.get("id.resp_p", "")), evidence[:160])
        h = hits.setdefault(k, {"severity": sev, "what": what, "src": k[1], "dst": k[2], "port": k[3], "evidence": k[4], "count": 0, "first": None, "uid": r.get("uid", "")})
        h["count"] += 1
        t = epoch(r.get("ts"))
        h["first"] = min(h["first"] or t, t)

    for path in a.logs:
        for kind, r in read(path):
            n += 1
            src, dst = r.get("id.orig_h", ""), r.get("id.resp_h", "")
            if kind == "conn":
                for ip in (src, dst):
                    i = ioc_ip(ip)
                    if i:
                        # a rejected or unanswered connection is worth recording, not paging on
                        up = r.get("conn_state") in ("SF", "S1", "S2", "S3", "RSTO", "RSTR") or r.get("conn_state") is None
                        hit(i[0] if up else "low", "IOC address" + ("" if up else " (no session)"), r, i[1])
                if is_local(src) and not is_local(dst):
                    conns[(src, dst, str(r.get("id.resp_p", "")))].append(epoch(r.get("ts")))
            elif kind == "http":
                ua, uri = text(r.get("user_agent")), text(r.get("uri"))
                for s, w, rx in UA:
                    if rx.search(ua):
                        hit(s, w, r, ua)
                for s, w, rx in URI + FILE:
                    if rx.search(uri.split("?")[0] if (s, w, rx) in FILE else uri):
                        hit(s, w, r, uri)
                if uri.startswith("/task/") and str(r.get("id.resp_p")) == "408":
                    hit("high", "PentestCode campaign bot task fetch", r, uri)
                if not is_local(src):
                    reqs[src].append((epoch(r.get("ts")), next((f for f, rx in FAMILIES if rx.search(ua)), "other"), r))
            elif kind == "dns":
                q = text(r.get("query"))
                i = ioc_name(q)
                if i:
                    hit(i[0], "IOC domain lookup", r, f"{q}: {i[1]}")
                if q.lower().endswith(".wisp.lab"):
                    hit("high", "Wisp DNS fallback zone", r, q)
            elif kind in ("ssl", "quic"):
                i = ioc_name(text(r.get("server_name")))
                if i:
                    hit(i[0], "IOC domain in TLS", r, f'{r.get("server_name")}: {i[1]}')
            elif kind in ("files", "smb_files", "smb_mapping", "ftp"):
                name = text(r.get("filename") or r.get("name") or r.get("path") or r.get("arg"))
                for s, w, rx in FILE:
                    if rx.search(name):
                        hit(s, w, r, name)
                i = exact.get(text(r.get("sha256")).lower())
                if i:
                    hit(i[0], "IOC file hash", r, i[1])
            if kind in ("ntlm", "kerberos", "ldap", "rdp", "radius", "smtp", "ftp", "ssh", "mysql", "socks", "http"):
                for f in ("username", "client", "cookie", "user", "object", "argument", "arg"):
                    if ACCOUNT.search(text(r.get(f))):
                        hit("high", "ArtexProbe account name", r, f"{kind}.{f}={text(r.get(f))}")

    for src, rs in reqs.items():  # 20+ requests from 3+ tool families inside one minute
        rs.sort(key=lambda x: x[0])
        lo = 0
        for hi in range(len(rs)):
            while rs[hi][0] - rs[lo][0] > 60:
                lo += 1
            fam = {x[1] for x in rs[lo:hi + 1]}
            if hi - lo + 1 >= 20 and len(fam) >= 3:
                hit("medium", "Tool rotation at machine speed", rs[hi][2], ", ".join(sorted(fam)) + " within 60 s")
                break
    fan = defaultdict(set)
    for (s, d, _p) in conns:
        fan[d].add(s)
    for (s, d, p), ts in conns.items():
        if len(ts) < a.min_beacons or len(fan[d]) > 3:
            continue
        ts.sort()
        gaps = [y - x for x, y in zip(ts, ts[1:])]
        med = statistics.median(gaps)
        if med < 1:
            continue
        near = sum(abs(g - med) <= max(0.25, 0.05 * med) for g in gaps) / len(gaps)
        if near >= 0.9:
            what = "Metronome callback every 5 s (CyberStrikeAI default)" if 4.5 <= med <= 5.5 else "Metronome callback"
            hit("medium", what, {"id.orig_h": s, "id.resp_h": d, "id.resp_p": p, "ts": ts[0]}, f"{len(ts)} connections, every {med:.1f} s, {near:.0%} on time")

    order = {"high": 0, "medium": 1, "low": 2}
    out = sorted(hits.values(), key=lambda h: (order[h["severity"]], h["what"], -h["count"]))
    c = {s: sum(h["severity"] == s for h in out) for s in order}
    print(f"{n} records read. {c['high']} high, {c['medium']} medium, {c['low']} low (hunt-only or no session)")
    for h in out:
        if h["severity"] != "low":
            print(f"[{h['severity']:<6}] {h['what']}: {h['src']} -> {h['dst']}:{h['port']}  x{h['count']}  {h['evidence']}  uid={h['uid'] or '-'}")
    if c["low"]:
        print(f"{c['low']} low-severity matches not listed; use --json to see them")
    if a.json:
        Path(a.json).write_text(json.dumps(out, indent=1))
    return 2 if c["high"] else 1 if c["medium"] else 0


if __name__ == "__main__":
    sys.exit(main())
