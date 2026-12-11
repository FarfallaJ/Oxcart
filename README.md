# Oxcart: all-source CTI fusion

**One target in, one intelligence product out.** Give Oxcart a URL, domain, IP
or file hash and it runs the whole first-pass investigation — page analysis,
multi-source enrichment, and (only when the target is bad) a passive
infrastructure hunt — then fuses the results into a single report with a
verdict, enriched indicators, an infrastructure graph, ATT&CK mapping, a threat
brief and draft detections. It is built for SOC and CTI analysts who want the
first twenty minutes of triage done in one call, and it is the **front door to
the CTI toolkit** — start here.

[![tests](https://github.com/FarfallaJ/Oxcart/actions/workflows/tests.yml/badge.svg)](https://github.com/FarfallaJ/Oxcart/actions/workflows/tests.yml)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

**Part of the CTI toolkit:**
[Station](https://github.com/FarfallaJ/cti-ioc-enrichment) ·
[Pathfinder](https://github.com/FarfallaJ/pathfinder) ·
[Gray Fox](https://github.com/FarfallaJ/Gray-Fox) ·
**Oxcart**

---

## The toolkit

Four independent, bring-your-own-keys tools. Each is useful on its own; Oxcart
composes the other three.

| Tool | Question it answers | Repo |
|---|---|---|
| **Pathfinder** | "Is this URL / email a phishing or malicious page, and what does it link to?" | [FarfallaJ/pathfinder](https://github.com/FarfallaJ/pathfinder) |
| **Station** | "Is this IOC bad, why, and what do I detect it with?" — 10-source enrichment, weighted verdict, brief, Sigma / YARA / Suricata, STIX / MISP | [FarfallaJ/cti-ioc-enrichment](https://github.com/FarfallaJ/cti-ioc-enrichment) |
| **Gray Fox** | "What else does this adversary run?" — passive-first infrastructure pivoting | [FarfallaJ/Gray-Fox](https://github.com/FarfallaJ/Gray-Fox) |
| **Oxcart** | "Give me the whole picture for this target in one product." | you are here |

## How it works

```
             ┌─────────────┐   discovered IOCs   ┌─────────┐
  target ──▶ │ Pathfinder  │ ──────────────────▶ │ Station │ enrich · brief · detections
             │ URL / page  │                     └────┬────┘
             └─────────────┘                          │ verdict / risk / pivots
                                                       ▼
                                             gate: malicious / suspicious?
                                                       │ yes
                                                       ▼
                                                ┌─────────────┐
                                                │  Gray Fox   │ passive infra cluster
                                                │   hunt      │ (shared-CDN pivots refused)
                                                └──────┬──────┘
                                                       ▼
                                             one fused report (JSON / Markdown)
```

Oxcart **depends on** the three tools; they never depend on it. That dependency
direction keeps each tool independently useful and makes Oxcart a thin,
replaceable fusion layer.

---

## Quick start

Oxcart composes the other three tools, so install them into the **same Python**:

```bash
pip install "git+https://github.com/FarfallaJ/cti-ioc-enrichment.git" \
            "git+https://github.com/FarfallaJ/pathfinder.git" \
            "git+https://github.com/FarfallaJ/Gray-Fox.git"

git clone https://github.com/FarfallaJ/Oxcart.git
cd Oxcart
pip install -e .

oxcart "hxxps://suspicious-login[.]example/signin"
```

Oxcart itself needs **no** API keys. Each tool reads your own keys in place from
its `.env` — point `IOC_ENRICH_ENV`, `PATHFINDER_ENV` and `GRAYFOX_ENV` at those
files. Every key is optional; keyless sources still run. See
[SECURITY.md](SECURITY.md).

---

## Example

Excerpt from [`examples/sample_report.md`](examples/sample_report.md):

> **Verdict:** 🔴 MALICIOUS
>
> MALICIOUS — https://login-portal.example/signin; Pathfinder: phishing (82/100);
> peak IOC risk 74/100; 3 related infrastructure node(s)

| Indicator | Type | Verdict | Risk | Tags |
|---|---|---|---|---|
| `https://login-portal.example/signin` | url | malicious | 74 | phishing, credential-harvest |
| `192.0.2.10` | ipv4 | malicious | 71 | T1566.002 |
| `login-portal.example` | domain | suspicious | 48 | newly-registered |

```mermaid
graph LR
  n0["login-portal.example (seed)"]
  class n0 seed;
  n1["portal-sync.example"]
  n2["192.0.2.10<br/>(malicious)"]
  class n2 malicious;
  n3["203.0.113.50<br/>(benign)"]
  n0 -->|cert| n1
  n0 -->|pdns| n2
  n0 -->|pdns| n3
  classDef seed fill:#cfe2f3,stroke:#3b78c3;
  classDef malicious fill:#f4c7c3,stroke:#c0392b;
```

*Illustrative sample, generated offline from test fixtures with
documentation-reserved values (`.example`, RFC 5737 IPs) — not real
infrastructure.* The full report adds the page analysis, ATT&CK table, threat
brief and draft Sigma / Suricata rules. Regenerate it with
`python examples/generate_sample.py`.

---

## What one call produces

| Section | Source | When |
|---|---|---|
| Overall verdict + one-line summary | fused | always |
| Page analysis: verdict, score, bot protection, screenshot | Pathfinder | URL / domain targets |
| Indicators: weighted verdict, 0–100 risk, tags, pivots | Station | always (every discovered IOC, enriched once) |
| Infrastructure cluster as a Mermaid graph, shared-CDN pivots refused | Gray Fox | only if malicious / suspicious (or `--hunt always`) |
| MITRE ATT&CK table + Navigator layer | Station | when techniques are found |
| Vulnerability priorities (KEV → SSVC → EPSS → CVSS) | Station | when exposed CVEs are found |
| Threat brief | Station | unless `--no-brief` |
| Draft Sigma / YARA / Suricata detections | Station | unless `--no-detections` |
| Quota line: per-source usage vs. budget, skipped sources | Station ledger | always |

## Features

- **One input, any target** — URL, domain, IPv4 or file hash; defanged input
  is accepted.
- **Gated escalation** — the infrastructure hunt only runs when the target
  comes back malicious or suspicious.
- **Hash to C2 to cluster** — a file hash is pivoted to the C2 its sample talks
  to (Station `hash_to_c2`: malware-config extraction, ThreatFox,
  MalwareBazaar; lookups only, the sample is never downloaded or run). Each
  hunt-eligible C2 (moderate+ confidence, active or aging, not a CDN edge)
  seeds its own Gray Fox hunt, all drawing on one Shodan budget, and every
  hunt records the sample and C2 it came from.
- **Graceful degradation** — a failing stage (a tool missing, a source down) is
  recorded in the report's `errors` and the investigation carries on.
- **Bounded output** — indicators ranked by risk and capped; raw per-source
  dumps stripped so the product stays readable.
- **Two formats** — Markdown for people, JSON for pipelines.
- **MCP server** — the whole chain as one `investigate` tool inside Claude or
  any MCP client.

## Credit discipline

A clean or inconclusive target stops after enrichment and spends **zero** Shodan
credits. When it does hunt, Oxcart shares one Shodan budget (counting searches,
capping favicon/JARM pagination) so an investigation can't quietly burn credits.

| Setting | Default | Meaning |
|---|---|---|
| `OXCART_SHODAN_BUDGET` | 25 | Shodan queries per investigation |
| `OXCART_ENRICH_BUDGET` | 6 | max node enrichments during the Gray Fox hunt |
| `OXCART_MAX_RESULTS` | 100 | max results per Gray Fox pivot |
| `OXCART_C2_SEEDS` | 3 | max C2 servers from a hash that are hunted |

Every other metered source draws on one per-run Station quota ledger
(`STATION_BUDGET_<SOURCE>`, see Station's README). The report's `quota` block and
footer show what the run cost, e.g. `shodan-query 2/25 · greynoise 4/25 ·
virustotal 6/60`; a source whose budget ran out is listed in
`quota.skipped_sources`. In the hunt, cluster nodes get the cheap sources
(abuse.ch, OTX, AbuseIPDB, InternetDB, RDAP); VirusTotal, GreyNoise, Shodan and
urlscan go only to the seed and the top-scoring nodes.

## Architecture

```
oxcart/
├── bridges.py      # lazy adapters to Pathfinder / Station / Gray Fox; ToolUnavailable if missing
├── investigate.py  # the pipeline: detect -> Pathfinder -> Station triage -> gate -> Gray Fox -> fuse
├── report.py       # fused report dict -> Markdown brief
├── config.py       # budgets (Shodan, enrichment, max results) from the environment
├── cli.py          # `oxcart` command
└── mcp_server.py   # `oxcart-mcp`: the `investigate` and `version` tools
```

Every external call in `investigate()` is an injectable seam (`detect_fn`,
`analyze_fn`, `triage_fn`, `hunt_fn`, `c2_fn`), so the pipeline is tested with fakes.

## Usage

```bash
oxcart "hxxps://suspicious-login[.]example/signin"    # Markdown report
oxcart 203.0.113.7 --format json                      # structured product
oxcart known-good.example                             # stops clean, no hunt
oxcart suspicious.example --hunt always --screenshot  # force the hunt + capture
oxcart suspicious.example --hunt never                # enrichment only
oxcart suspicious.example --no-brief --no-detections  # just verdict + indicators
oxcart suspicious.example --shodan-budget 10          # tighter credit cap
oxcart suspicious.example --passive-only              # never touch the target
```

**Target contact.** Only the Pathfinder stage contacts the target (Station and
Gray Fox query third parties). Every report states whether the target was
contacted and through which egress (ASN/org only, never the exit IP), e.g.
`Target contacted: yes, via AS64511 Example VPN`. With `passive_only` the page is
never fetched, so a URL/domain can't come out LIKELY-BENIGN: clean reputation
alone makes it INCONCLUSIVE. Pathfinder's `PATHFINDER_REQUIRE_VPN=1` applies to
Oxcart runs too.

## MCP server / plugin

```bash
pip install -e ".[mcp]"
oxcart-mcp             # runs over stdio
```

`investigate(target, screenshot=False, hunt="auto", include_brief=True,
include_detections=True, as_markdown=False, passive_only=False)` drives the whole chain from one
call inside Claude, composing with the Pathfinder, Station and Gray Fox
connectors. `hunt` is `auto` (escalate only if bad), `always` or `never`.

The packaging files in the repo root:

- **`.claude-plugin/plugin.json`** — plugin manifest for installing Oxcart as a
  Claude Desktop / Cowork plugin.
- **`.mcp.json`** — a portable server template; replace the `<absolute path to>`
  placeholders with the locations of each tool's `.env`.
- **[`PLUGIN.md`](PLUGIN.md)** — plugin install and configuration notes.

## Testing

```bash
pip install -e ".[dev]"
python -m pytest        # 42 tests; every tool call is faked — no keys or network needed
```

The pipeline tests need Station importable for type detection, so CI installs
the three sibling tools from their repos first. CI runs the suite on Python
3.10–3.12 on every push.

## Roadmap

- [x] Pathfinder → Station → Gray Fox pipeline with a malicious/suspicious gate
- [x] Shared Shodan budget across the investigation
- [x] Graceful degradation when a stage fails
- [x] ATT&CK table + Navigator layer in the fused report
- [x] SSVC-style vulnerability prioritisation in the fused report
- [x] MCP server (`investigate`)
- [x] Hash → C2 → Gray Fox hunt (Station `hash_to_c2`)
- [ ] STIX 2.1 bundle of the whole fused product
- [ ] Batch mode (a file of targets → one report per target + a roll-up)

## Disclaimer

For **authorised, defensive** threat-intelligence and research use only.
Oxcart's verdicts are a first pass that fuses automated sources — confirm every
indicator against primary sources and validate before blocking. Infrastructure
clusters come from Gray Fox's passive pivots and are leads, not attribution;
Oxcart never requests an active probe of a target. Detection rules are drafts.

## License

MIT — see [LICENSE](LICENSE).
