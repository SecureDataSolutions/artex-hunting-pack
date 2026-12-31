# ARTEX / CyberStrikeAI Hunting Pack

**TLP:CLEAR · v2.0, updated 2026-12-30 · Compiled by Eddie Espino, [Secure Data Solutions](https://www.sdsitgroup.com) · MIT licensed. Use it, share it, fork it.**

Offensive AI agent frameworks (ARTEX, CyberStrikeAI, PentAGI and others) are in real intrusions now. The agent is new. The traffic isn't. Planning happens on the attacker's server, execution happens on your network, and the implant still has to call home. This pack gives you published indicators in formats your tools already eat, plus behavior hunts that keep working after the IPs rotate.

> **New here? Start with the [Hunt & Response Playbook](docs/PLAYBOOK.md).** It covers what to check before you hunt, the order to run things in, what each hit means, and what to do in the first hours after one.

## New in v2.0

- **628 indicators from 50 public reports** (was 168). 165 are block-grade. The other 463 are hunt-only on purpose: mostly VPN exits, shared cloud and scanners that would hurt you if you blocked them.
- **A MISP feed you can subscribe to**, and a STIX 2.1 bundle. See [MISP and STIX](#misp-and-stix).
- **Framework rules, not just addresses.** 20 Suricata rules and a Zeek package for how ARTEX, CyberStrikeAI, HexStrike-AI, Wisp and the PentestCode campaign's bot behave on the wire. They keep working when the IPs change, until an operator changes the defaults.
- **`zeek/agentic_hunt.py`** searches the Zeek logs you already have. Nothing to install.
- **Tested.** Every Suricata rule has to fire on a test flow, and near misses have to stay silent, on every change. See [How this is tested](#how-this-is-tested).

**Upgrading from v1, two changes matter:** rule 9260002 ("inbound from attack infrastructure") also fired on replies to your own outbound connections, so earlier alerts from it may have the direction wrong. That is fixed in rev 3. Hunt-only addresses no longer raise a Zeek notice; they still log to `intel.log`.

## What's in here

| Path | What it is | Drop it into |
|---|---|---|
| `iocs.csv` | Every indicator with source, campaign, confidence, first/last seen and a block vs. hunt-only action | Anything. This is the source of truth |
| `feeds/edl_block_ipv4.txt` | 89 single IPs plus 22 CIDR blocks (250 addresses in two Check Point ARTEX C&C ranges), one per line | Palo Alto EDL, FortiGate External Threat Feed, Cisco FMC Security Intelligence |
| `feeds/edl_block_ipv4_ranges.txt` | Same block list, with the CIDR blocks written as first-last ranges (`38.11.173.1-38.11.173.125`) | Check Point Custom Intelligence Feed (its docs list hyphen ranges, not CIDR) or any feed that takes ranges |
| `feeds/edl_block_domains.txt` | 23 published C2 and operator domains | DNS firewall / RPZ, proxy, URL EDL |
| `feeds/hunt_only_ipv4.txt` | 389 IPs. **Do not block.** VPN exits, shared cloud addresses that rotate, and unattributed scan-observed hosts. Check the context column before acting | SIEM lookups |
| `feeds/sha256.txt` | 50 file hashes. A legitimate GameHook binary used for side-loading and an attacker-deployed Velociraptor installer are hunt-only and not in this list; see `iocs.csv` | EDR custom IOCs |
| `feeds/stix21_bundle.json` | STIX 2.1 indicators with confidence, source and a block-and-hunt / hunt-only label | TAXII server, Sentinel TI upload, OpenCTI |
| `misp/` | MISP feed: one event per source report | MISP, as a remote feed |
| `feeds/artex_intel.dat` | Zeek Intel framework file | Zeek / Security Onion / Corelight |
| `suricata/artex_ioc.rules` | IP reputation (both directions), DNS and TLS SNI for the IOCs | Suricata 7+ |
| `suricata/agentic_frameworks.rules` | Framework user agents, web shell probes, implant check-ins, unsigned JWTs, callback services | Suricata 7+ |
| `suricata/artex_behavior.rules` | Hunting-grade: inbound agent scanners, web servers pulling ELFs, LLM API egress from servers | Suricata 7+ |
| `zeek/artex_intel.zeek` | Loads the intel file, notices on LLM API egress from server subnets | Zeek `local.zeek` |
| `zeek/agentic/` | Zeek package: notices for framework user agents, implant check-ins, C2 banners, executed web shell probes, and one source rotating tools at machine speed | Zeek `local.zeek` |
| `zeek/agentic_hunt.py` | Same detections over logs you already have, plus artex-probe files on SMB, ArtexProbe accounts, and fixed-rhythm callbacks | Any box with Python 3.8+ |
| `zeek/beacon_hunt.py` | Scores beaconing in conn.log (TSV/JSON/.gz) and flags IOC traffic. No dependencies | Any box with Python 3.8+ |
| `kql/01_ioc_hunt_defender.kql` | IOC hunt across network, DNS and file events. Splits **allowed** from blocked | Defender XDR Advanced Hunting |
| `kql/02_ioc_hunt_sentinel_asim.kql` | Same IOCs across every ASIM network source (firewalls, NSG, Zeek…) | Sentinel |
| `kql/03_behavior_hunts_defender.kql` | 11 behavior hunts: beaconing, machine-speed recon, ARTEX host markers, BLOODALCHEMY side-load, EDR-coverage inventory, Kerberoast, DCSync, LSASS, web servers pulling tools, PentestCode loader, numbered web shells | Defender XDR |
| `kql/04_identity_and_dc_hunts_sentinel.kql` | Raw 4769/4662, spray-then-success, service principal abuse (including Storm-3429's Graph reconnaissance), AWS ARTEX markers | Sentinel |
| `sigma/` | 3 Sigma rules: framework user agents, implant URIs, ArtexProbe accounts | Any SIEM with a Sigma converter |
| `build.py` | Regenerates every feed, rule and IOC query from `iocs.csv`. Certificate fingerprints, Docker image names and user agents remain reference rows in the CSV. Types: `ipv4`, `ipv4_range` (CIDR, or a first-last range that is converted to the exact CIDR cover), `domain`, `sha256`, `user_agent` | Edit the CSV, run this |
| `docs/PLAYBOOK.md` | Pre-hunt checklist, run order, hit severity table, false positives, first-hours response | Your team |

## Quick start (pick your lane)

**Firewall team (15 minutes).** Point your EDL / external feed at `edl_block_ipv4.txt` and `edl_block_domains.txt`. Block **inbound and outbound**, and log every hit. Then search the last 30 days of firewall logs for the same list with action = allow. Investigate allowed matches in context. Record denied matches and verify the indicator is still relevant.

**NDR / Zeek / Security Onion.** Look back first, across every log type you have:

```bash
python3 zeek/agentic_hunt.py /nsm/zeek/logs/$(date -d yesterday +%F)/*.log.gz --json hits.json
```

Exit code 2 means at least one high-severity hit. Then load `artex_intel.dat`, `zeek/agentic` and the three Suricata rule files, and run the beacon scorer:

```bash
python3 zeek/beacon_hunt.py /nsm/zeek/logs/$(date -d yesterday +%F)/conn.*.log.gz
```

It prints IOC traffic first (any direction), then the most regular low-fan-in outbound pairs. Exit code 1 means something was flagged, so you can cron it. On test data it caught a ±10% jittered 60-second beacon and a ±40% jittered 5-minute C2 callback while suppressing 3,000 browsing flows and a 40-host CDN heartbeat.

**Defender XDR.** Run `01` for IOCs, then `03` B1 (beaconing) and B2 (machine-speed recon). Those two find agent activity regardless of which infrastructure it runs from.

**Sentinel without MDI.** Run `02` and `04`.

## MISP and STIX

In MISP: **Sync Actions > Feeds > Add Feed**, provider `Secure Data Solutions`, input source *Network*, source format *MISP Feed*, URL:

```
https://raw.githubusercontent.com/SecureDataSolutions/artex-hunting-pack/main/misp/
```

Then enable it and fetch. Each source report is one event, tagged `tlp:clear`, with the ARTEX, HexStrike AI and PentAGI galaxy clusters where they apply. **`to_ids` is set only on block-grade indicators**, so an automated export from MISP will not block a VPN exit. The feed carries a confidence tag on every indicator.

For STIX, load `feeds/stix21_bundle.json`. Filter on the `block-and-hunt` label before you automate anything.

## How this is tested

| Check | What it proves |
|---|---|
| Suricata replay | Every rule fires on its own test flow; near misses (a brand app called ArtexStore, the same path on a normal port, a signed JWT) stay silent |
| Zeek replay | The notices raised match the expected list exactly, in the official Zeek container |
| Log hunter | Positive and negative cases in TSV, JSON and gzip |
| False-positive gate | No block-grade indicator is on a MISP warninglist for CDNs, public DNS or cloud services. Rechecked weekly |
| Formats | PyMISP loads every event, the STIX validator passes, Microsoft's Kusto parser accepts every KQL query |

**What it does not prove:** the test traffic is synthetic, built from published descriptions. Nobody has run these rules against a captured intrusion, and the KQL is checked for syntax, not run against a live tenant.

## Why behavior beats the list

Microsoft says it plainly: these actors rotate through proxies and VPNs, and an agent will change its user agent the moment it gets blocked. The IOCs here have a shelf life of days to weeks. What doesn't change:

- **The implant has to beacon.** Regular rhythm, rare destination, few internal talkers. (`B1`, `beacon_hunt.py`)
- **Agents move at machine speed.** CrowdStrike saw ARTEX run 27 events in 23 seconds. Humans don't run a dozen distinct recon commands in one minute. (`B2`)
- **The end goal is still AD.** Kerberoasting, LSASS dumps, DCSync. Same detections as always, they just have to fire and get worked faster. (`B6`–`B8`, `S1`–`S2`)
- **The operator checks for your EDR.** VAPOR PANDA told its agents to find hosts without CrowdStrike Falcon. Fleet-wide `tasklist` and security-folder listings from one account are a tell. (`B5`) Also: get your sensor coverage gaps closed, because the attacker is already mapping them.
- **Speed is the real change.** Microsoft measured under 3 hours from first targeting to privileged cloud access. Reporting on CyberStrikeAI shows foothold to domain admin in days. Containment playbooks measured in days lose.

## Cheap wins Microsoft and CrowdStrike call out

- MFA and patching on exposed systems. Reporting ties the breaches that *didn't* happen to exactly these.
- Rotate keys and service credentials after any exposure, including ones sitting in old backups and directory exports. VAPOR PANDA used a 2022 mail-server export and a 2024 leaked VPN key.
- Enforce SAML signature validation and IMDSv2. Least-privilege multi-tenant OAuth apps.
- Honeypots, decoys and tarpits. Microsoft found these pull autonomous agents off real assets and burn their token budget, and the hits are high-confidence by definition.

## Check your own exposure

Censys counted 1,465 internet-exposed ARTEX consoles as of Nov 4, 2026, with roughly 650 in two identically configured hosting blocks, and noted some belong to authorized testers. If you run ARTEX or similar for red teaming, it does not need to be internet-facing. Scan your own ranges. The CrowdStrike-linked server exposed its open directory on port 18899, and identical HTTP fingerprints (ETag / Content-Length) across hosts point to a shared image or template.

## November 25 update

Combined PRs #2–5, adding 81 source-attributed rows. Indicator dates describe historical observations, not proof that an address is malicious today. Review relevance before enabling automatic blocks. Shared infrastructure remains hunt-only. User-agent, certificate and Docker-image rows are reference material in the CSV and are not automatically turned into detection rules.

## Sources

- CrowdStrike: [Unknown Threat Actor Uses AI-Driven ARTEX to Target South Korean Finance](https://www.crowdstrike.com/en-us/blog/unknown-threat-actor-uses-artex-to-target-south-korean-finance/) (Oct 7, 2026)
- CrowdStrike: [VAPOR PANDA Uses AI-Driven ARTEX to Scale a Global Espionage Campaign](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) (Oct 29, 2026)
- Microsoft: [AI-driven, large-scale nation-state campaign using ARTEX enables supply chain compromise](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) (Oct 21, 2026)
- Microsoft: [ARTEX abuse expands as cybercriminals target financial sector](https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/) (Nov 6, 2026)
- Censys: *ARTEX: Agentic Asbestos* (Nov 5, 2026), via [coverage](https://letsdatascience.com/news/censys-finds-1465-exposed-hosts-running-artex-ai-pentesting-58bf3ec9)
- Team Cymru CyberStrikeAI findings, via [BleepingComputer](https://www.bleepingcomputer.com/news/security/cyberstrikeai-tool-adopted-by-hackers-for-ai-powered-attacks/)

- https://aws.amazon.com/blogs/security/amazon-threat-intelligence-observes-threat-actors-running-cybercrime-campaigns-with-artex-ai-agents/
- https://aws.amazon.com/blogs/security/chinese-nexus-actors-cairn-ai-agents-found-a-zero-day-on-their-own/
- https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-10-30-activity-using-ARTEX-agentic-AI.txt
- https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/
- https://www.acronis.com/en/tru/posts/bossai-inside-the-ai-attack-mesh-that-targeted-taiwans-emergency-services/
- https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex
- https://www.microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets/
- https://www.sentinelone.com/blog/artex-unmasked-the-rise-of-ai-powered-artex-in-cybercrime-espionage/

Added in v2.0:

- Check Point Research: https://research.checkpoint.com/2026/hacking-on-autopilot-inside-artex-cybercrime-campaigns/
- Censys: https://censys.com/blog/artex-agentic-asbestos/
- S-RM: https://www.s-rminform.com/latest-thinking/artex-in-the-wild-lessons-from-responding-to-agentic-ai-attacks
- GreyNoise: https://www.greynoise.io/blog/check-point-security-management-servers-intrusion-campaign
- Wiz Research: https://www.wiz.io/blog/agentic-attacks-artex-offensive-ai-frameworks
- Microsoft: https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/
- Sophos: https://www.sophos.com/en-us/blog/backstage-at-an-artex-financial-campaign
- FBI IC3: https://www.ic3.gov/PSA/2026/PSA261205
- Palo Alto Unit 42: https://unit42.paloaltonetworks.com/autonomous-ai-agent-threat-campaigns/
- CrowdStrike: https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/
- Microsoft: https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/
- Stormshield CTI: https://www.stormshield.com/news/cti-exploit-agent-agentic-threat/
- Group-IB: https://www.group-ib.com/blog/cybersuperman-ai-agent/
- Flare: https://flare.io/learn/resources/blog/lola-ai-agent-storm-3358-artex-driven-bank-intrusions
- Palo Alto Unit 42: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-15-ARTEX-use-in-CL-CRI-1331-activity.txt
- Brandefense (Odin): https://brandefense.io/odin-research/reports/white-labeled-ai-offense/
- Microsoft: https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/
- Censys: https://censys.com/blog/agentic-offensive-framework-rom-game-mod-malware/
- Corelight: https://corelight.com/blog/detecting-and-hunting-artex-with-corelight
- CIRCL: https://www.circl.lu/blog/ai-agents-through-the-lens-of-a-network-telescope/
- Elastic Security Labs: https://www.elastic.co/guide/en/security/8.19/potential-agentic-offensive-frameworks-user-agent.html
- Lupovis: https://www.lupovis.io/blog/halo2shell-numa-anonymous-tickets-24-days-before
- Lupovis: https://www.lupovis.io/blog/ai-agent-lost-foothold-ransomware-cron
- Lupovis: https://www.lupovis.io/blog/artex-ai-agent-19-hours-137-products-how-to-detect
- Lupovis: https://www.lupovis.io/blog/activemq-ai-agent-alfresco-before-cve-2026-149118
- Lupovis: https://www.lupovis.io/blog/what-criminals-type-into-their-ai-agents
- Lupovis: https://www.lupovis.io/blog/forty-ai-agents-food-multinational-operator-files-teardown
- Detection details: [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex), [Google GTIG](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks), [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/), [Andrea Palmieri, What 14 AI pentest tools give away](https://andpalmier.com/posts/agentic-frameworks-beyond-artex/)
- Broader rule coverage across more frameworks: [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) (MIT)

## Known caveats

- Microsoft's Nov 6 post lists `178.16.54.129` in its IOC table but `178.15.54.129` in its own ASIM query. Both are in the feed; one is a typo.
- `212.11.64.250` (CyberStrikeAI) was last seen running the tool on Jan 30, 2026. Treat as historical.
- Behavior rules are hunting-grade. Expect noise until you scope `$HOME_NET`, `$HTTP_SERVERS` and the server subnets in `artex_intel.zeek`.
- KQL is syntax-checked but not executed against a live tenant. If a column name differs in yours, it's a one-word fix. PRs welcome.
- HTTP rules need cleartext or decrypted traffic. DNS and TLS name rules work on encrypted traffic.
- `norma/` and the RFC 6455 sample WebSocket key are shared with legitimate software. The rules say so in their message or restrict the port.

## Need a hand?

Running a hunt like this is straightforward when you have the logging, the sensor coverage and the time. Most teams are missing at least one.

The SDS engineering team does **Threat Exposure & Defense Engineering**. For agentic threats that means:

- **Hunt sweep:** we run this pack and our own behavior analytics across your firewall, NDR, EDR and identity logs, and tell you what we found and what it means
- **Visibility gaps:** where an agent could operate without you seeing it, starting with egress logging, EDR coverage and domain controller auditing
- **Detection engineering:** deploy and tune these rules and queries for your environment so they alert on real activity, not noise
- **Incident support:** if you already have a hit, help with scoping, containment and credential rotation

Based in South Florida, working nationally. **[sdsitgroup.com](https://www.sdsitgroup.com)** · (754) 357-8179

The pack stays free either way. If it helped you, a ⭐ helps other defenders find it.
