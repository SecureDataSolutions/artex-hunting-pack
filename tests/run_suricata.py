#!/usr/bin/env python3
"""Replay synthetic traffic through Suricata: each rule must fire on its flow and stay silent on the near miss."""
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from scapy.all import wrpcap

sys.path.insert(0, str(Path(__file__).parent))
from flows import ROOT, cases

RULES = sorted((ROOT / "suricata").glob("*.rules"))
CFG = """%%YAML 1.1
---
vars:
  address-groups: {HOME_NET: "[10.0.0.0/8]", EXTERNAL_NET: "!$HOME_NET", HTTP_SERVERS: "$HOME_NET"}
  port-groups: {HTTP_PORTS: "80"}
outputs:
  - eve-log: {enabled: yes, filetype: regular, filename: eve.json, types: [alert]}
classification-file: %s
app-layer:
  protocols:
    http: {enabled: yes, libhtp: {default-config: {personality: IDS, request-body-limit: 100kb, response-body-limit: 100kb}}}
    tls: {enabled: yes, detection-ports: {dp: 443}}
    dns: {udp: {enabled: yes, detection-ports: {dp: 53}}, tcp: {enabled: yes, detection-ports: {dp: 53}}}
"""


def main():
    cs = cases()
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        cls = next(p for p in ("/etc/suricata/classification.config", "/usr/share/suricata/classification.config") if Path(p).exists())
        (td / "s.yaml").write_text(CFG % cls)
        (td / "all.rules").write_text("\n".join(p.read_text() for p in RULES))
        wrpcap(str(td / "t.pcap"), [p for _, pk, _, _ in cs for p in pk])
        r = subprocess.run(["suricata", "-c", td / "s.yaml", "-S", td / "all.rules", "-r", td / "t.pcap", "-l", td, "-k", "none", "--runmode", "single"],
                           capture_output=True, text=True)
        if r.returncode or "rules failed" in r.stdout and " 0 rules failed" not in r.stdout:
            print(r.stdout, r.stderr); return 2
        alerts = [json.loads(l) for l in open(td / "eve.json") if '"alert"' in l]
    byport = {}
    for a in alerts:
        byport.setdefault(a["src_port"] if a["src_port"] >= 20000 else a["dest_port"], set()).add(a["alert"]["signature_id"])
    bad, fired = 0, set()
    for name, pk, want, _ in cs:
        ports = {x.sport if x.sport >= 20000 else x.dport for x in (p["TCP"] if p.haslayer("TCP") else p["UDP"] for p in pk)}
        got = set().union(*(byport.get(p, set()) for p in ports))
        fired |= got
        if got != want:
            bad += 1
            print(f"FAIL {name}: expected {sorted(want)}, got {sorted(got)}")
    text = "\n".join(l for p in RULES for l in p.read_text().splitlines() if l.startswith("alert") and "noalert" not in l)
    allsids = {int(s) for s in re.findall(r"sid:(\d+)", text)}
    missing = allsids - fired
    if missing:
        print("RULES THAT NEVER FIRED:", sorted(missing))
    neg = sum(n.startswith("near") for n, *_ in cs)
    print(f"Suricata: {len(cs)} flows ({neg} near misses), {len(allsids & fired)}/{len(allsids)} rules fired, {bad} failures")
    return 1 if bad or missing else 0


if __name__ == "__main__":
    sys.exit(main())
