#!/usr/bin/env python3
"""Write the Zeek test pcap and the notices it must raise. Usage: make_zeek_inputs.py <outdir>"""
import sys
from pathlib import Path

from scapy.all import TCP, wrpcap

from flows import cases

out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
cs = [c for c in cases() if not c[0].startswith(("IOC", "address just", "hunt-only"))]
wrpcap(str(out / "zeek.pcap"), [p for _, pk, _, _ in cs for p in pk])
want = set()
for _, pk, _, notices in cs:
    for n in notices:
        if n == "Tool_Family_Rotation":
            want.add(f"Agentic::{n}\t{pk[0]['IP'].src}")
        else:
            want.add(f"{'ArtexHunt' if n.startswith('LLM') else 'Agentic'}::{n}\t{pk[0][TCP].sport}")
(out / "expected.txt").write_text("\n".join(sorted(want)) + "\n")
print(len(want), "expected notices")
