"""Synthetic test traffic shared by the Suricata and Zeek tests.

Built from published descriptions of each tool. NOT captured attack traffic, and no payload works.
Internal hosts are 10.10.0.0/16, external are RFC 5737 documentation addresses.
Each case: (name, packets, set of SIDs that must fire, set of Zeek notices that must fire).
"""
import csv
import ipaddress
import struct
import sys
from pathlib import Path

from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether, Raw

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
SERVER, CLIENT, EXT, EXT2 = "10.10.5.10", "10.10.9.20", "198.51.100.7", "203.0.113.9"
_port = [20000]


def tcp(src, dst, dport, exchanges, t0, gap=0.01):
    """One complete TCP session. exchanges = [(from_client, bytes), ...]"""
    _port[0] += 1
    sport, cs, ss, t, out = _port[0], 1000, 5000, t0, []

    def add(c2s, flags, data=b""):
        nonlocal cs, ss, t
        a, b, sp, dp, seq, ack = (src, dst, sport, dport, cs, ss) if c2s else (dst, src, dport, sport, ss, cs)
        p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=a, dst=b) / TCP(
            sport=sp, dport=dp, flags=flags, seq=seq, ack=ack if "A" in flags else 0)
        if data:
            p = p / Raw(data)
        p.time = t
        t += gap
        n = len(data) + (1 if ("S" in flags or "F" in flags) else 0)
        if c2s:
            cs += n
        else:
            ss += n
        out.append(p)

    add(True, "S"); add(False, "SA"); add(True, "A")
    for c2s, data in exchanges:
        for i in range(0, len(data), 1400):
            add(c2s, "PA", data[i:i + 1400])
            add(not c2s, "A")
    add(True, "FA"); add(False, "FA"); add(True, "A")
    return out


def req(uri="/", ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/140.0", method="GET", host="app.example.test", extra=(), body=b""):
    h = [f"{method} {uri} HTTP/1.1", f"Host: {host}", f"User-Agent: {ua}", *extra]
    if body:
        h.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(h) + "\r\n\r\n").encode() + body


def resp(body=b"ok", server="nginx", ctype="text/html"):
    return (f"HTTP/1.1 200 OK\r\nServer: {server}\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body


def http(src, dst, r, a=None, port=80, t0=0):
    return tcp(src, dst, port, [(True, r), (False, a or resp())], t0)


def dns(src, name, t0):
    _port[0] += 1
    p = Ether() / IP(src=src, dst=EXT2) / UDP(sport=_port[0], dport=53) / DNS(id=_port[0] & 0xffff, rd=1, qd=DNSQR(qname=name))
    p.time = t0
    return [p]


def tls(src, dst, sni, t0):
    n = sni.encode()
    sn = struct.pack("!HBH", len(n) + 3, 0, len(n)) + n
    ext = struct.pack("!HH", 0, len(sn)) + sn + bytes.fromhex("000a00040002001d")
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + struct.pack("!H", len(ext)) + ext
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return tcp(src, dst, 443, [(True, b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs)], t0)


def cases():
    T = [1_760_000_000]

    def t():
        T[0] += 700  # past every 600 s threshold window
        return T[0]

    def inbound(r, a=None):
        return http(EXT, SERVER, r, a, t0=t())

    def outbound(r, a=None, port=80):
        return http(SERVER, EXT, r, a, port, t0=t())

    def burst(n, r, step=0.5):
        t0 = t()
        return [p for i in range(n) for p in http(EXT, SERVER, r, t0=t0 + i * step)]

    UA, WS, IMP, BAN, PC = ("Framework_User_Agent", "WebShell_OS_Probe", "Implant_Checkin", "C2_Server_Banner", "PentestCode_Bot")
    ELF = b"\x7fELF" + b"\x02\x01\x01" + b"\0" * 60
    c = []

    def pos(name, pkts, sids, notices=()):
        c.append((name, pkts, set(sids), set(notices)))

    def neg(name, pkts):
        c.append(("near-miss: " + name, pkts, set(), set()))

    # framework names
    for ua in ("artex-enrich/1.0", "artex-pentest/1.0", "ARTEX-worker/1.0", "artex-i21861-canary", "antifox-enrich/1.0"):
        pos(f"UA {ua}", inbound(req(ua=ua)), [9261100], [UA])
    neg("brand app that starts with Artex", inbound(req(ua="ArtexStore/4.2 (iPhone; iOS 19.1)")))
    neg("artex in a referer, not the UA", inbound(req(extra=["Referer: https://example.test/artex-enrich/"])))
    pos("UA norma", inbound(req(ua="norma/0.4")), [9261101], [UA])
    neg("UA normal-looking norma", inbound(req(ua="normalizer/1.0")))
    pos("UA api-recon", inbound(req(ua="Mozilla/5.0 (spa-api-recon spider)")), [9261102], [UA])
    neg("ordinary SPA client", inbound(req(ua="Mozilla/5.0 (spa-client)")))
    for ua in ("HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)", "HexStrike-BrowserAgent/1.0", "Mozilla/5.0 (Compatible Exploit)"):
        pos(f"UA {ua}", inbound(req(ua=ua)), [9261103], [UA])
    neg("Mozilla compatible crawler", inbound(req(ua="Mozilla/5.0 (compatible; ExampleBot/2.1)")))
    pos("HexStrike XSS marker", inbound(req("/s?q=%3ChexstrikeXSSTest123%3E")), [9261104])
    neg("plain search", inbound(req("/s?q=hexstrike")))
    pos("RedAmon", inbound(req(ua="RedAmon-AISurfaceRecon/1.0")), [9261105], [UA])
    pos("BugTraceAI", inbound(req(ua="BugtraceAI/1.0")), [9261105], [UA])
    pos("artex-probe file", inbound(req("/uploads/artex-probe-12345.txt")), [9261106])
    neg("artex product page", inbound(req("/products/artex-probe-cover")))
    pos("zzz-exec", inbound(req("/zzz-exec?c=id")), [9261107])
    neg("zzz-executive", inbound(req("/zzz-executive-summary")))

    # web shells
    shell = "Mozilla/5.0 (compatible; CyberStrikeAI-WebShell/1.0)"
    b = b"pass=x&cmd=echo+%3AOSPROBE_%25OS%25%3AEND"
    pos("webshell, Windows executed", inbound(req("/u/a.aspx", shell, "POST", body=b), resp(b":OSPROBE_Windows_NT:END")), [9261110, 9261111], [UA, WS])
    pos("webshell, Linux echo", inbound(req("/u/a.php", shell, "POST", body=b), resp(b":OSPROBE_%OS%:END")), [9261110, 9261112], [UA])
    neg("page that mentions the word OSPROBE", inbound(req("/docs"), resp(b"set OSPROBE_ENABLED=1")))

    # implants
    pos("CyberStrikeAI check-in", outbound(req("/check_in", "Go-http-client/1.1", "POST", extra=["X-Implant-Token: 0000"], body=b"{}")), [9261120], [IMP])
    neg("hotel /check_in without the token", outbound(req("/check_in", method="POST", body=b"{}")))
    pos("CSB1 TCP beacon", tcp(SERVER, EXT, 4444, [(True, b"CSB1" + b"\0" * 40)], t()), [9261121], [IMP])
    neg("CSB1 later in the stream", tcp(SERVER, EXT, 4444, [(True, b"xxCSB1" + b"\0" * 40)], t()))
    pos("Wisp beacon", outbound(req("/api/b/a1b2/beacon", method="POST", body=b"x")), [9261122], [IMP])
    neg("beacon API two levels deeper", outbound(req("/api/b/a1/x/beacon")))
    pos("Wisp banner", outbound(req("/"), resp(server="c2live/1.1")), [9261123], [BAN])
    pos("Wisp DNS zone", dns(SERVER, "a1.b.wisp.lab", t()), [9261124])
    neg("wisp.label lookalike", dns(SERVER, "wisp.label.example", t()))
    wsx = ["Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Version: 13", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="]
    pos("PentestCode bot WebSocket", outbound(req("/", extra=wsx), port=406), [9261125], [PC])
    neg("RFC sample nonce on port 80", outbound(req("/", extra=wsx)))
    pos("PentestCode bot task", outbound(req("/task/42"), port=408), [9261126], [PC])
    neg("/task/ on port 80", outbound(req("/task/42")))

    # technique
    pos("JWT alg none", inbound(req("/sso", extra=["Authorization: Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.e30."])), [9261130])
    pos("JWT typ first, alg none", inbound(req("/sso", extra=["Authorization: Bearer eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.e30."])), [9261130])
    neg("signed JWT", inbound(req("/sso", extra=["Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.sig"])))
    pos("webhook.site SNI", tls(SERVER, EXT, "webhook.site", t()), [9261131])
    neg("mywebhook.site SNI", tls(SERVER, EXT, "mywebhook.site", t()))

    # tool rotation from one source: 24 requests, 4 tool families, 24 s
    fam = ["curl/8.5.0", "python-requests/2.32", "Go-http-client/1.1", "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"]

    def mixed(src, uas, step):
        t0 = t()
        T[0] += int(24 * step)
        return [p for i in range(24) for p in http(src, SERVER, req(f"/p{i}", uas[i % len(uas)]), t0=t0 + i * step)]

    neg("tool rotation at human speed", mixed("203.0.113.50", fam, 30))
    pos("tool rotation", mixed(EXT2, fam, 1), [], ["Tool_Family_Rotation"])
    neg("same volume, one tool", mixed("203.0.113.51", fam[:1], 1))

    # rules that shipped in v1 (artex_behavior.rules)
    pos("v1 HeadlessChrome burst", burst(25, req(ua="Mozilla/5.0 HeadlessChrome/121.0.0.0")), [9261001])
    neg("v1 a few HeadlessChrome requests", burst(5, req(ua="Mozilla/5.0 HeadlessChrome/121.0.0.0")))
    pos("v1 python burst", burst(55, req(ua="python-requests/2.31.0")), [9261002])
    pos("v1 Nmap NSE", inbound(req(ua="Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)")), [9261003])
    pos("v1 API doc sweep", burst(6, req("/swagger/index.html")), [9261004])
    pos("v1 ELF fetched by curl", outbound(req("/a", "curl/8.5.0"), resp(ELF, ctype="application/octet-stream")), [9261010])
    neg("v1 ELF fetched by a browser", outbound(req("/a"), resp(ELF, ctype="application/octet-stream")))
    pos("v1 direct-to-IP script", outbound(req("/x.sh", host="198.51.100.7")), [9261012])
    neg("v1 script from a hostname", outbound(req("/x.sh", host="get.example.test")))
    pos("v1 LLM egress", tls(SERVER, EXT, "api.deepseek.com", t()), [9261020], ["LLM_API_From_Server"])

    # every IOC rule, generated from the CSV
    rows = list(csv.DictReader(open(ROOT / "iocs.csv", newline="")))
    sids = {r["domain"]: int(r["dns_sid"]) for r in csv.DictReader(open(ROOT / "suricata" / "sid_map.csv", newline=""))}
    live = {r["indicator"] for r in rows if r["type"] == "domain" and r["action"] == "block_and_hunt"}
    for d in sids:
        # the campaign's other domains may be parents of this one, so accept any parent's rule as well
        fam_ = [x for x in sids if x in live and (d == x or d.endswith("." + x))]
        if not fam_:  # retired or hunt-only: sid_map keeps its SIDs, no rule may fire
            neg(f"hunt-only dns {d} must not alert", dns(SERVER, d, t()))
            continue
        pos(f"IOC dns {d}", dns(SERVER, d, t()), [sids[x] for x in fam_])
        pos(f"IOC sni {d}", tls(SERVER, EXT, d, t()), [sids[x] + 1 for x in fam_])
    neg("IOC lookalike domain", dns(SERVER, "notnginxmysql.com", t()))
    block = [r["indicator"] for r in rows if r["type"] == "ipv4" and r["action"] == "block_and_hunt"]
    for ip in block:
        T[0] += 3600  # IP rules limit to one alert per host per hour
        pos(f"IOC out {ip}", tcp(SERVER, ip, 443, [(True, b"x")], t()), [9260001])
    T[0] += 3600
    pos("IOC inbound", tcp(block[0], SERVER, 443, [(True, b"x")], t()), [9260002])
    T[0] += 3600
    pos("IOC range 38.11.173.60", tcp(SERVER, "38.11.173.60", 443, [(True, b"x")], t()), [9260001])
    T[0] += 3600
    neg("address just outside the range", tcp(SERVER, "38.11.173.126", 443, [(True, b"x")], t()))
    hunt = next(r["indicator"] for r in rows if r["type"] == "ipv4" and r["action"] == "hunt_only")
    neg("hunt-only IP must not alert", tcp(SERVER, hunt, 443, [(True, b"x")], t()))
    return c
