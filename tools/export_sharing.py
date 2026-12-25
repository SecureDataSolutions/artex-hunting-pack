"""MISP feed and STIX 2.1 bundle, generated from iocs.csv. Standard library only. Called by build.py.

MISP: one event per source report under misp/, in MISP's own feed layout (manifest.json, hashes.csv,
<uuid>.json), so an instance can pull it as a remote feed. to_ids is set ONLY on block_and_hunt rows:
hunt-only indicators (VPN exits, shared cloud) arrive as context and never reach an automated blocklist.

misp/registry.json remembers each event's date and timestamp. The timestamp moves only when the
event's content changes, which is how MISP knows to re-pull it. Rebuilding without edits changes nothing.
"""
import datetime
import hashlib
import json
import re
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NS = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/SecureDataSolutions/artex-hunting-pack")
ORG = {"name": "Secure Data Solutions", "uuid": str(uuid.uuid5(NS, "org"))}
ZERO = {"ipv4", "ipv4_range"}
SOURCE_SIDE = {"attack_source", "proxy", "vpn_exit", "tor_exit"}  # these connect to you; everything else you connect to
MISP_TYPE = {"domain": ("domain", "Network activity"), "url": ("url", "Network activity"),
             "sha256": ("sha256", "Payload delivery"), "user_agent": ("user-agent", "Network activity"),
             "x509_sha256": ("x509-fingerprint-sha256", "Network activity"), "hassh": ("hassh-md5", "Network activity"),
             "docker_image": ("other", "Payload delivery"), "entra_app_id": ("other", "Other")}
CONFIDENCE = {"high": ("usually-confident", 85), "medium": ("fairly-confident", 50), "low": ("rarely-confident", 15)}
# Only cluster values confirmed to exist in MISP's tool galaxy.
GALAXY = {"ARTEX": r"\bartex\b", "HexStrike AI": r"hexstrike", "PentAGI": r"pentagi"}
TLP_CLEAR = {"type": "marking-definition", "spec_version": "2.1", "id": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
             "created": "2017-01-20T00:00:00.000Z", "definition_type": "tlp", "name": "TLP:WHITE", "definition": {"tlp": "white"}}


def uid(*parts):
    return str(uuid.uuid5(NS, "|".join(parts)))


def dump(path, obj):
    path.write_text(json.dumps(obj, indent=1, sort_keys=True, ensure_ascii=False) + "\n")


def full_date(v):
    return v if re.fullmatch(r"\d{4}-\d\d-\d\d", v or "") else None


def attributes(r, range_to_cidrs, ts):
    if r["type"] in ZERO:
        typ, cat = ("ip-src" if r["category"] in SOURCE_SIDE else "ip-dst"), "Network activity"
        values = [str(n) for n in range_to_cidrs(r["indicator"])] if r["type"] == "ipv4_range" else [r["indicator"]]
    else:
        typ, cat = MISP_TYPE[r["type"]]
        values = [r["indicator"]]
        if typ == "domain" and values[0].count(".") > 1:
            typ = "hostname"
    for v in values:
        a = {"uuid": uid("attr", r["source_url"], r["type"], v), "type": typ, "category": cat, "value": v,
             "to_ids": r["action"] == "block_and_hunt", "disable_correlation": r["type"] == "user_agent",
             "comment": f'[{r["action"]}] {r["campaign"]}: {r["context"]}', "timestamp": str(ts), "deleted": False,
             "distribution": "5",
             "Tag": [{"name": f'misp:confidence-level="{CONFIDENCE[r["confidence"]][0]}"', "colour": "#3a87ad"}]}
        first, last = full_date(r["first_seen"]), full_date(r["last_seen"])
        if first:
            a["first_seen"] = f"{first}T00:00:00.000000+00:00"
        if last and (not first or last >= first):
            a["last_seen"] = f"{last}T00:00:00.000000+00:00"
        yield a


def main(rows, range_to_cidrs):
    out = ROOT / "misp"
    out.mkdir(exist_ok=True)
    reg_path = out / "registry.json"
    reg = json.loads(reg_path.read_text()) if reg_path.exists() else {}
    groups = {}
    for r in rows:
        groups.setdefault(r["source_url"], []).append(r)
    now, today = int(time.time()), datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    manifest, hashes, keep, newreg = {}, [], {"manifest.json", "hashes.csv", "registry.json"}, {}
    for url, rs in groups.items():
        eid = uid("event", url)
        sha = hashlib.sha256(json.dumps([list(attributes(r, range_to_cidrs, 0)) for r in rs], sort_keys=True).encode()).hexdigest()
        old = reg.get(url, {"date": today})
        ts = old["timestamp"] if old.get("sha256") == sha else now
        newreg[url] = {"date": old["date"], "timestamp": ts, "sha256": sha}
        attrs = [a for r in rs for a in attributes(r, range_to_cidrs, ts)]
        text = " ".join(r["campaign"] + " " + r["context"] for r in rs).lower()
        tags = [{"name": "tlp:clear", "colour": "#ffffff"}, {"name": 'osint:source-type="technical-report"', "colour": "#004646"}]
        tags += [{"name": f'misp-galaxy:tool="{g}"', "colour": "#0088cc"} for g, rx in GALAXY.items() if re.search(rx, text)]
        attrs.append({"uuid": uid("link", url), "type": "link", "category": "External analysis", "value": url, "to_ids": False,
                      "disable_correlation": True, "comment": f'Primary report ({rs[0]["source"]})', "timestamp": str(ts),
                      "deleted": False, "distribution": "5"})
        campaigns = list(dict.fromkeys(r["campaign"] for r in rs if r["campaign"]))
        title = campaigns[0] + (f" (+{len(campaigns) - 1} more)" if len(campaigns) > 1 else "") if campaigns else "Agentic offensive framework activity"
        meta = {"info": f'{rs[0]["source"]}: {title}', "date": old["date"], "analysis": "2", "threat_level_id": "2",
                "timestamp": str(ts), "Orgc": ORG, "Tag": tags}
        dump(out / f"{eid}.json", {"Event": {**meta, "uuid": eid, "published": True, "publish_timestamp": str(ts),
                                             "distribution": "3", "Attribute": attrs}})
        manifest[eid] = meta
        hashes += [f'{hashlib.md5(a["value"].encode()).hexdigest()},{eid}' for a in attrs]
        keep.add(f"{eid}.json")
    for f in out.glob("*.json"):
        if f.name not in keep:
            f.unlink()
    dump(out / "manifest.json", manifest)
    (out / "hashes.csv").write_text("\n".join(sorted(set(hashes))) + "\n")
    dump(reg_path, newreg)

    # --- STIX 2.1 ---
    def q(v):
        return v.replace("\\", "\\\\").replace("'", "\\'")

    pattern = {
        "ipv4": lambda v: f"[ipv4-addr:value = '{v}']", "domain": lambda v: f"[domain-name:value = '{q(v.lower())}']",
        "url": lambda v: f"[url:value = '{q(v)}']", "sha256": lambda v: f"[file:hashes.'SHA-256' = '{v}']",
        "x509_sha256": lambda v: f"[x509-certificate:hashes.'SHA-256' = '{v}']",
        "user_agent": lambda v: f"[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = '{q(v)}']"}
    iso = lambda d: f"{d}T00:00:00.000Z"  # noqa: E731
    org_id = "identity--" + ORG["uuid"]
    objs = [TLP_CLEAR, {"type": "identity", "spec_version": "2.1", "id": org_id, "created": iso("2026-11-08"),
                        "modified": iso("2026-11-08"), "name": ORG["name"], "identity_class": "organization",
                        "contact_information": "https://www.sdsitgroup.com"}]
    for r in rows:
        if r["type"] == "ipv4_range":
            pat = "[" + " OR ".join(f"ipv4-addr:value ISSUBSET '{n}'" for n in range_to_cidrs(r["indicator"])) + "]"
        elif r["type"] in pattern:
            pat = pattern[r["type"]](r["indicator"])
        else:
            continue  # hassh, docker images and app IDs have no standard STIX observable
        rg = newreg[r["source_url"]]
        mod = datetime.datetime.fromtimestamp(rg["timestamp"], datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        block = r["action"] == "block_and_hunt"
        objs.append({"type": "indicator", "spec_version": "2.1", "id": "indicator--" + uid("stix", r["source_url"], r["type"], r["indicator"]),
                     "created": iso(rg["date"]), "modified": max(mod, iso(rg["date"])), "created_by_ref": org_id,
                     "name": f'{r["category"]}: {r["indicator"]}', "description": f'{r["campaign"]}: {r["context"]}',
                     "indicator_types": ["malicious-activity" if block else "anomalous-activity"],
                     "pattern": pat, "pattern_type": "stix", "valid_from": iso(full_date(r["first_seen"]) or rg["date"]),
                     "confidence": CONFIDENCE[r["confidence"]][1], "labels": [r["action"].replace("_", "-"), r["category"].replace("_", "-")],
                     "external_references": [{"source_name": r["source"], "url": r["source_url"]}],
                     "object_marking_refs": [TLP_CLEAR["id"]]})
    dump(ROOT / "feeds" / "stix21_bundle.json", {"type": "bundle", "id": "bundle--" + uid("bundle"), "objects": objs})
    n_ids = sum(r["action"] == "block_and_hunt" for r in rows)
    print(f"MISP feed: {len(groups)} events. STIX: {len(objs) - 2} indicators. {n_ids} of {len(rows)} rows are block-grade")
