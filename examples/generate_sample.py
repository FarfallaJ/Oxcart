"""Regenerate examples/sample_report.md — an ILLUSTRATIVE, fully offline Oxcart run.

``oxcart.investigate`` is called with every seam (type detection, Pathfinder,
Station triage, Gray Fox hunt) replaced by an in-process fake, exactly as the
test suite does. No request leaves the machine, no key is read, and none of the
three tools needs to be installed.

All indicators are documentation-reserved values (RFC 2606 ``.example`` names,
RFC 5737 192.0.2.0/24 and 203.0.113.0/24 addresses). They are not real
infrastructure and are not attributed to any actor.

    python examples/generate_sample.py      # writes examples/sample_report.md
"""
from __future__ import annotations

from pathlib import Path

from oxcart.investigate import investigate
from oxcart.report import render_markdown

TARGET = "https://login-portal.example/signin"
HOST = "login-portal.example"


def fake_detect(target: str) -> str:
    return "url"


def fake_pathfinder(url, screenshot=False):
    return {
        "verdict": "phishing", "score": 82,
        "summary": "PHISHING (82/100): credential form posts off-domain; brand "
                   "keywords on a newly registered domain",
        "bot_protection": None, "screenshot": None, "signals": [],
        "url": {"host": HOST, "final_url": url},
        "iocs": [{"indicator": HOST, "type": "domain"},
                 {"indicator": "192.0.2.10", "type": "ipv4"}],
    }


def fake_station_triage(iocs, **kw):
    return {
        "summary": {"peak_risk": 74, "verdicts": {"malicious": 2, "suspicious": 1}},
        "assessments": [
            {"ioc": TARGET, "ioc_type": "url", "verdict": "malicious",
             "risk_score": 74, "tags": ["phishing", "credential-harvest"]},
            {"ioc": "192.0.2.10", "ioc_type": "ipv4", "verdict": "malicious",
             "risk_score": 71, "tags": ["T1566.002"]},
            {"ioc": HOST, "ioc_type": "domain", "verdict": "suspicious",
             "risk_score": 48, "tags": ["newly-registered"]},
        ],
        "attack": {"techniques": [
            {"tactic": "Initial Access", "technique_id": "T1566.002",
             "name": "Phishing: Spearphishing Link"},
            {"tactic": "Resource Development", "technique_id": "T1583.001",
             "name": "Acquire Infrastructure: Domains"},
        ], "navigator_layer": {"domain": "enterprise-attack"}},
        "brief": {"title": f"Oxcart investigation: {TARGET}", "markdown": (
            "### BLUF\n"
            f"`{HOST}` hosts a credential-harvesting page and resolves to "
            "`192.0.2.10`. Treat the URL as malicious; validate the IP before "
            "blocking.\n\n"
            "### Recommended actions\n"
            "- Search proxy and mail logs for the URL and domain.\n"
            "- Validate, then block, the domain at the mail gateway and proxy.\n"
        )},
        "detections": {
            "sigma": (
                "# DRAFT - illustrative sample generated offline; not for deployment\n"
                "title: Access to sample phishing domain login-portal.example\n"
                "status: experimental\n"
                "logsource:\n  category: proxy\n"
                "detection:\n  selection:\n    cs-host: login-portal.example\n"
                "  condition: selection\n"
                "level: high"),
            "suricata": (
                "# DRAFT - illustrative sample generated offline; not for deployment\n"
                'alert dns any any -> any any (msg:"Sample phishing domain '
                'login-portal.example"; dns.query; content:"login-portal.example"; '
                "nocase; sid:9000001; rev:1;)"),
        },
    }


def fake_grayfox_hunt(seed, **kw):
    graph = "\n".join([
        "graph LR",
        f'  n0["{HOST} (seed)"]',
        "  class n0 seed;",
        '  n1["portal-sync.example"]',
        '  n2["192.0.2.10<br/>(malicious)"]',
        "  class n2 malicious;",
        '  n3["203.0.113.50<br/>(benign)"]',
        "  n0 -->|cert| n1",
        "  n0 -->|pdns| n2",
        "  n0 -->|pdns| n3",
        "  classDef seed fill:#cfe2f3,stroke:#3b78c3;",
        "  classDef malicious fill:#f4c7c3,stroke:#c0392b;",
    ])
    return {
        "cluster": {"seed": HOST, "nodes": [
            {"indicator": HOST, "role": "seed", "kind": "domain"},
            {"indicator": "portal-sync.example", "kind": "domain"},
            {"indicator": "192.0.2.10", "kind": "ip", "verdict": "malicious"},
            {"indicator": "203.0.113.50", "kind": "ip", "shared_infra": True},
        ], "edges": [
            {"src": HOST, "dst": "portal-sync.example", "pivot": "cert",
             "confidence": "high"},
            {"src": HOST, "dst": "192.0.2.10", "pivot": "pdns", "confidence": "low"},
            {"src": HOST, "dst": "203.0.113.50", "pivot": "pdns",
             "confidence": "none", "refused": True},
        ]},
        "graph": graph, "format": "mermaid",
        "shodan_used": 4, "budget_exhausted": False,
    }


def main() -> str:
    report = investigate(TARGET, detect_fn=fake_detect, analyze_fn=fake_pathfinder,
                         triage_fn=fake_station_triage, hunt_fn=fake_grayfox_hunt)
    report["generated"] = "2026-12-08 00:00 UTC (sample)"  # stable output
    header = (
        "> **Illustrative sample, generated offline from test fixtures.**\n"
        "> Produced by [`generate_sample.py`](generate_sample.py) with Pathfinder,\n"
        "> Station and Gray Fox replaced by fakes. All indicators are\n"
        "> documentation-reserved (`.example`, 192.0.2.0/24, 203.0.113.0/24): they\n"
        "> are not real infrastructure and are not attributed to any actor.\n\n"
    )
    out = Path(__file__).with_name("sample_report.md")
    out.write_text(header + render_markdown(report) + "\n", encoding="utf-8")
    return str(out)


if __name__ == "__main__":
    print(main())
