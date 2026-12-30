#!/usr/bin/env python3
"""Regenerate firewall lists, Zeek intel, Suricata IP/DNS rules, KQL, the MISP feed and the STIX bundle from iocs.csv.

Usage: python3 build.py   (run from this folder; edit iocs.csv, then rebuild)

Indicator types: ipv4, ipv4_range, domain, url, sha256, user_agent, plus reference-only types
(x509_sha256, hassh, docker_image, entra_app_id) that go to MISP/STIX but not to blocking feeds.
ipv4_range takes either CIDR ("38.11.173.0/24") or a hyphen range written with full
addresses ("38.11.173.1-38.11.173.125"). Hyphen ranges are converted to the smallest set
of CIDR blocks that covers exactly those addresses, so nothing outside the range is blocked.
"""
import csv
import ipaddress
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "tools"))
rows = list(csv.DictReader(open(HERE / "iocs.csv", newline="")))

# A note that casts doubt on a row means nobody should block on it automatically.
DOUBT = re.compile(r"not tied|historical|recheck|legit|does not say who runs|role not stated|exact role not stated", re.I)
doubtful = [r["indicator"] for r in rows if r["action"] == "block_and_hunt" and DOUBT.search(r["context"])]
if doubtful:
    raise SystemExit("block_and_hunt rows whose note says they are not safe to block, make them hunt_only: " + ", ".join(doubtful))

out = HERE / "feeds"
out.mkdir(exist_ok=True)

block_ips = sorted({r["indicator"] for r in rows if r["type"] == "ipv4" and r["action"] == "block_and_hunt"},
                   key=lambda s: tuple(int(o) for o in s.split(".")))
hunt_ips = sorted({r["indicator"] for r in rows if r["type"] == "ipv4" and r["action"] == "hunt_only"})


def range_to_cidrs(value):
    """Return the exact CIDR cover for a CIDR or 'first-last' IPv4 range."""
    value = value.strip()
    if "-" in value:
        first, last = (ipaddress.IPv4Address(v.strip()) for v in value.split("-", 1))
        if last < first:
            raise ValueError(f"ipv4_range {value!r}: last address is before first")
        return list(ipaddress.summarize_address_range(first, last))
    return [ipaddress.IPv4Network(value, strict=True)]


def cidrs_for(action):
    nets = []
    for r in rows:
        if r["type"] == "ipv4_range" and r["action"] == action:
            nets.extend(range_to_cidrs(r["indicator"]))
    return [str(n) for n in ipaddress.collapse_addresses(nets)]


def ranges_for(action):
    """Ranges as hyphen first-last, for consumers that take ranges but not CIDR."""
    spans = []  # merge adjacent CIDR blocks back into contiguous first-last spans
    for c in cidrs_for(action):
        n = ipaddress.IPv4Network(c)
        if spans and int(n[0]) == int(spans[-1][1]) + 1:
            spans[-1][1] = n[-1]
        else:
            spans.append([n[0], n[-1]])
    return [f"{a}-{b}" if a != b else str(a) for a, b in spans]


block_cidrs = cidrs_for("block_and_hunt")
hunt_cidrs = cidrs_for("hunt_only")
block_domains = sorted({r["indicator"] for r in rows if r["type"] == "domain" and r["action"] == "block_and_hunt"})
hashes = sorted({r["indicator"] for r in rows if r["type"] == "sha256"})
block_hashes = sorted({r["indicator"] for r in rows if r["type"] == "sha256" and r["action"] == "block_and_hunt"})

# Firewall external lists (Palo Alto EDL, FortiGate external threat feed, Check Point
# custom intelligence feed and Cisco FMC all accept one-indicator-per-line text).
# IP lists hold single addresses followed by CIDR blocks from ipv4_range rows.
# edl_block_ipv4_ranges.txt repeats the CIDR blocks as first-last ranges for consumers
# whose docs list hyphen ranges but not CIDR (Check Point's IoC feed docs, for one).
(out / "edl_block_ipv4.txt").write_text("\n".join(block_ips + block_cidrs) + "\n")
(out / "edl_block_ipv4_ranges.txt").write_text("\n".join(block_ips + ranges_for("block_and_hunt")) + "\n")
(out / "edl_block_domains.txt").write_text("\n".join(block_domains) + "\n")
(out / "hunt_only_ipv4.txt").write_text("\n".join(hunt_ips + hunt_cidrs) + "\n")
(out / "sha256.txt").write_text("\n".join(block_hashes) + "\n")

# Zeek Intel framework file (tab separated, header required).
zeek_types = {"ipv4": "Intel::ADDR", "ipv4_range": "Intel::SUBNET", "domain": "Intel::DOMAIN", "sha256": "Intel::FILE_HASH",
              "user_agent": "Intel::SOFTWARE"}
lines = ["#fields\tindicator\tindicator_type\tmeta.source\tmeta.desc\tmeta.url\tmeta.do_notice"]
for r in rows:
    t = zeek_types.get(r["type"])
    if not t:
        continue
    if r["type"] == "user_agent":
        continue  # too noisy as Intel::SOFTWARE; hunt UAs in KQL/SIEM with app+IP context instead
    desc = f'{r["campaign"]}: {r["context"]}'.replace("\t", " ")
    # Intel::SUBNET takes CIDR only, so a hyphen range becomes one line per CIDR block.
    values = [str(n) for n in range_to_cidrs(r["indicator"])] if r["type"] == "ipv4_range" else [r["indicator"]]
    for v in values:
        # Only block_and_hunt rows raise a notice. Hunt-only rows (VPN exits, shared cloud) still log to intel.log.
        lines.append("\t".join([v, t, r["source"], desc, r["source_url"], "T" if r["action"] == "block_and_hunt" else "F"]))
(out / "artex_intel.dat").write_text("\n".join(lines) + "\n")

# Suricata rules: IP reputation both directions + DNS/TLS for domains.
# suricata/sid_map.csv is append-only: a domain keeps its SIDs forever, and a retired domain's SIDs are never reused.
sid_path = HERE / "suricata" / "sid_map.csv"
sid_map = {r["domain"]: int(r["dns_sid"]) for r in csv.DictReader(open(sid_path, newline=""))}
for r in rows:  # new domains get the next free pair, in iocs.csv order
    if r["type"] == "domain" and r["action"] == "block_and_hunt" and r["indicator"] not in sid_map:
        sid_map[r["indicator"]] = max(sid_map.values(), default=9260001) + 2
if max(sid_map.values()) + 1 > 9260999:
    raise SystemExit("SID range 9260001-9260999 exhausted")
sid_path.write_text("domain,dns_sid\n" + "".join(f"{d},{s}\n" for d, s in sorted(sid_map.items(), key=lambda x: x[1])))

IP_REV = 3  # rev 3: inbound rule now requires flow:to_server (it used to fire on replies to outbound traffic too)
rules = ["# ARTEX / CyberStrikeAI community rules - generated by build.py from iocs.csv",
         "# Local SID range 9260001-9260999. SIDs are permanent, see sid_map.csv.", ""]
ip_list = ",".join(block_ips + block_cidrs)  # Suricata address lists accept CIDR
for sid, src, dst, msg, track, cls in (
        (9260001, "$HOME_NET", f"[{ip_list}]", "outbound to", "by_src", "trojan-activity"),
        (9260002, f"[{ip_list}]", "$HOME_NET", "inbound from", "by_dst", "attempted-recon")):
    rules.append(f'alert ip {src} any -> {dst} any (msg:"ARTEX-HUNT {msg} published ARTEX/CyberStrikeAI infrastructure"; '
                 f'flow:to_server; threshold:type limit, track {track}, count 1, seconds 3600; classtype:{cls}; '
                 f'metadata:created_at 2026_11_08, tlp clear; sid:{sid}; rev:{IP_REV};)')
domain_campaign = {r["indicator"]: r["campaign"].replace('"', "").replace(";", ",")
                   for r in rows if r["type"] == "domain"}
for d, sid in sorted(sid_map.items(), key=lambda x: x[1]):
    if d not in block_domains:
        continue  # retired: SIDs stay reserved
    rev = 2 if sid <= 9260008 else 1
    rules.append(f'alert dns $HOME_NET any -> any any (msg:"ARTEX-HUNT DNS query for {domain_campaign[d]} domain {d}"; '
                 f'dns.query; dotprefix; content:".{d}"; endswith; nocase; classtype:trojan-activity; '
                 f'metadata:created_at 2026_11_08, tlp clear; sid:{sid}; rev:{rev};)')
    rules.append(f'alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"ARTEX-HUNT TLS SNI {domain_campaign[d]} domain {d}"; '
                 f'tls.sni; dotprefix; content:".{d}"; endswith; nocase; classtype:trojan-activity; '
                 f'metadata:created_at 2026_11_08, tlp clear; sid:{sid + 1}; rev:{rev};)')
(HERE / "suricata" / "artex_ioc.rules").write_text("\n".join(rules) + "\n")

# Defender XDR / Sentinel IOC hunt, generated so it always matches the feed.
def kql_list(items):
    return ",\n    ".join(f'"{i}"' for i in items)

all_domains = sorted({r["indicator"] for r in rows if r["type"] == "domain"})
kql = f'''// ARTEX / CyberStrikeAI IOC hunt - Microsoft Defender XDR Advanced Hunting
// GENERATED by build.py from iocs.csv. Edit the CSV, not this file.
// Covers BOTH directions and separates allowed from blocked. An allowed connection to any
// of these requires investigation in context; record blocked matches too.
let lookback = 30d;
let BlockIPs = dynamic([
    {kql_list(block_ips)}
]);
let BlockCIDRs = dynamic([   // ipv4_range rows from iocs.csv, as CIDR
    {kql_list(block_cidrs)}
]);
let HuntOnlyCIDRs = dynamic([
    {kql_list(hunt_cidrs)}
]);
let HuntOnlyIPs = dynamic([   // Do not block. VPN exits (only meaningful Oct 15-16 2026 with ConnectWise app context) and unattributed scan-observed ARTEX hosts; see iocs.csv context
    {kql_list(hunt_ips)}
]);
let IOCDomains = dynamic([
    {kql_list(all_domains)}
]);
let Hashes = dynamic([
    {kql_list(hashes)}
]);
union
(
    DeviceNetworkEvents
    | where Timestamp > ago(lookback)
    | where RemoteIP in (BlockIPs) or RemoteIP in (HuntOnlyIPs)
       or ipv4_is_in_any_range(RemoteIP, BlockCIDRs) or ipv4_is_in_any_range(RemoteIP, HuntOnlyCIDRs)
       or RemoteUrl has_any (IOCDomains)
    | extend Direction = iff(ActionType == "InboundConnectionAccepted", "inbound", "outbound"),
             Verdict = case(ActionType in ("ConnectionSuccess", "InboundConnectionAccepted"), "ALLOWED - investigate",
                            ActionType == "ConnectionFailed", "failed/blocked",
                            ActionType),
             Indicator = iff(isnotempty(RemoteUrl) and RemoteUrl has_any (IOCDomains), RemoteUrl, RemoteIP)
    | project Timestamp, Source = "endpoint-net", DeviceName, Direction, Verdict, Indicator,
              RemotePort, LocalIP, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
),
(
    DeviceEvents
    | where Timestamp > ago(lookback)
    | where ActionType == "DnsQueryResponse"
    | extend Q = tostring(parse_json(AdditionalFields).DnsQueryString)
    | where Q has_any (IOCDomains)
    | project Timestamp, Source = "dns", DeviceName, Direction = "outbound", Verdict = "resolved",
              Indicator = Q, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
),
(
    DeviceFileEvents
    | where Timestamp > ago(lookback)
    | where SHA256 in (Hashes)
    | project Timestamp, Source = "file", DeviceName, Verdict = ActionType, Indicator = SHA256, FileName, FolderPath,
              InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
)
| order by Timestamp desc
'''
(HERE / "kql").mkdir(exist_ok=True)
(HERE / "kql" / "01_ioc_hunt_defender.kql").write_text(kql)

asim = f'''// ARTEX / CyberStrikeAI IOC hunt - Microsoft Sentinel (ASIM, any network source:
// firewalls, Zeek, Suricata, NSG flow logs...). GENERATED by build.py from iocs.csv.
let lookback = 30d;
let IOCs = dynamic([
    {kql_list(block_ips + hunt_ips)}
]);
let IOCCIDRs = dynamic([
    {kql_list(block_cidrs + hunt_cidrs)}
]);
_Im_NetworkSession(starttime = ago(lookback), endtime = now())
| extend DstHit = DstIpAddr in (IOCs) or ipv4_is_in_any_range(DstIpAddr, IOCCIDRs),
         SrcHit = SrcIpAddr in (IOCs) or ipv4_is_in_any_range(SrcIpAddr, IOCCIDRs)
| where DstHit or SrcHit
| extend Direction = iff(DstHit, "outbound", "inbound"),
         Indicator = iff(DstHit, DstIpAddr, SrcIpAddr)
| summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Events = count(),
            Allowed = countif(DvcAction in~ ("Allow", "Allowed")), Blocked = countif(DvcAction in~ ("Deny", "Drop", "Block", "Reset"))
            by Indicator, Direction, SrcIpAddr, DstIpAddr, DstPortNumber, Dvc, EventProduct, EventVendor
| extend Verdict = iff(Allowed > 0, "ALLOWED - investigate", "blocked/unknown")
| order by Allowed desc, Events desc
'''
(HERE / "kql" / "02_ioc_hunt_sentinel_asim.kql").write_text(asim)

def addr_count(cidrs):
    return sum(ipaddress.IPv4Network(c).num_addresses for c in cidrs)


print(f"{len(block_ips)} block IPs + {len(block_cidrs)} block CIDRs ({addr_count(block_cidrs)} addresses), "
      f"{len(hunt_ips)} hunt-only IPs + {len(hunt_cidrs)} hunt-only CIDRs ({addr_count(hunt_cidrs)} addresses), "
      f"{len(block_domains)} domains, {len(block_hashes)} block hashes, {len(rules) - 3} Suricata rules")

import export_sharing  # noqa: E402  MISP feed + STIX 2.1 bundle
export_sharing.main(rows, range_to_cidrs)
