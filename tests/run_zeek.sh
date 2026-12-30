#!/bin/sh
# Needs zeek on PATH. Usage: tests/run_zeek.sh <pcap> <expected.txt>   (both from tests/make_zeek_inputs.py)
set -eu
here=$(cd "$(dirname "$0")/.." && pwd); pcap=$(realpath "$1"); want=$(realpath "$2")
work=$(mktemp -d); cd "$work"
cat > local.zeek <<Z
# Zeek counts the RFC 5737 documentation ranges as local by default. Here they play the internet.
redef Site::private_address_space_is_local = F;
redef Site::local_nets += { 10.0.0.0/8 };
event zeek_init() { print fmt("test source counted as local: %s", Site::is_local_addr(203.0.113.9)); }
@load $here/zeek/agentic
@load $here/zeek/artex_intel.zeek
redef Intel::read_files = { "$here/feeds/artex_intel.dat" };
redef exit_only_after_terminate = F;
Z
zeek -C -r "$pcap" ./local.zeek 2>&1 | tee zeek.err
if grep -iE "error|fatal" zeek.err; then exit 2; fi
[ ! -s reporter.log ] || { cat reporter.log; ! grep -q "Reporter::ERROR" reporter.log; }
zeek-cut -d note id.orig_p src < notice.log | sort | uniq -c
zeek-cut ts note src msg < notice.log | grep Rotation || true
# framework notices, by client port: exact match, so near misses must be silent
zeek-cut note id.orig_p < notice.log | grep '^Agentic::' | grep -v Rotation | sort -u > got.txt || true
zeek-cut note src < notice.log | grep Rotation | sort -u >> got.txt || true
zeek-cut note id.orig_p < notice.log | grep LLM_API | sort -u >> got.txt || true
sort -u got.txt > g; sort -u "$want" > w
if diff w g; then echo "Zeek: all $(wc -l < w) expected notices raised, no extras"; else echo "Zeek FAILED (< expected, > got)"; exit 1; fi
