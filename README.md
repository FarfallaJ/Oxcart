# Oxcart

**All-source CTI fusion — one target in, one intelligence product out.**

Oxcart is the orchestration layer over three focused tools. Give it a URL,
domain, IP, or file hash and it runs the whole investigation and returns a
single fused report.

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

## What one call produces

- **Overall verdict** + one-line analyst summary
- **Page analysis** (Pathfinder): verdict, score, bot-protection, screenshot
- **Indicators**: every discovered IOC enriched once by Station — weighted
  verdict, 0–100 risk, ATT&CK / malware pivots, tags
- **Infrastructure** (Gray Fox, only when the target is malicious/suspicious):
  a passive-sourced cluster as a Mermaid graph, with shared-CDN pivots refused
- **Threat brief** and **draft detections** (Sigma / YARA / Suricata) from Station
- **Budget line**: Shodan queries used vs. the per-investigation budget

## Credit discipline

A clean or inconclusive target stops after enrichment and spends **zero** Shodan
credits. When it does hunt, Oxcart shares one Shodan budget (counting searches,
capping favicon/JARM pagination) so an investigation can't quietly burn credits.

## Install

Oxcart composes the other three tools, so install it in the **same Python** they
live in:

```bash
pip install -e ".[mcp]"      # alongside pathfinder, cti-ioc-enrichment, grayfox
```

## Use

```bash
oxcart "hxxps://paypal-secure-login[.]tk/signin"      # Markdown report
oxcart 103.224.212.141 --format json                  # structured product
oxcart good-domain.com                                 # stops clean, no hunt
oxcart evil.tld --hunt always --screenshot            # force the hunt + capture
```

As an MCP tool (`investigate`), it drives the whole chain from one call inside
Claude, composing with the Pathfinder, Station and Gray Fox connectors.
