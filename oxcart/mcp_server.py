"""Oxcart MCP server — one `investigate` tool that fuses Pathfinder, Station and
Gray Fox into a single intelligence product.

Run:  pip install -e ".[mcp]"   then   oxcart-mcp
"""
from __future__ import annotations

from typing import Optional

from . import __version__
from .investigate import investigate as _investigate
from .report import render_markdown

SERVER_NAME = "Oxcart"


def _investigate_tool(target: str, screenshot: bool = False, hunt: str = "auto",
                      include_brief: bool = True, include_detections: bool = True,
                      shodan_budget: Optional[int] = None,
                      as_markdown: bool = False, passive_only: bool = False):
    hunt_arg = {"auto": "auto", "always": True, "never": False}.get(hunt, "auto")
    report = _investigate(target, screenshot=screenshot, hunt=hunt_arg,
                          passive_only=passive_only,
                          shodan_budget=shodan_budget, include_brief=include_brief,
                          include_detections=include_detections)
    if as_markdown:
        return {"target": target, "verdict": report["verdict"],
                "markdown": render_markdown(report)}
    return report


try:  # mcp >= 2.0
    from mcp.server.mcpserver import MCPServer as _Server
except Exception:  # noqa: BLE001
    try:  # mcp 1.x
        from mcp.server.fastmcp import FastMCP as _Server
    except Exception:  # noqa: BLE001
        _Server = None


def build_server():
    if _Server is None:
        raise RuntimeError("The 'mcp' package is required to run the Oxcart server. "
                           "Install it with:  pip install -e \".[mcp]\"")
    mcp = _Server(SERVER_NAME)

    @mcp.tool()
    def investigate(target: str, screenshot: bool = False, hunt: str = "auto",
                    include_brief: bool = True, include_detections: bool = True,
                    as_markdown: bool = False, passive_only: bool = False) -> dict:
        """Run a full all-source investigation of a URL, domain, IPv4 or file hash
        and return one fused intelligence product: overall verdict + summary,
        Pathfinder page analysis and screenshot, Station-enriched indicators
        (verdicts, risk, ATT&CK/malware pivots), and — when the target is
        malicious or suspicious — a Gray Fox infrastructure cluster (Mermaid
        graph, shared-CDN pivots refused). Optionally a threat brief and draft
        Sigma/YARA/Suricata detections. hunt: 'auto' (escalate only if
        malicious/suspicious), 'always', or 'never'. as_markdown=True returns a
        ready-to-read Markdown report instead of the raw structure.
        passive_only=True never contacts the target from this machine (Pathfinder
        skips its fetch, TLS read and browser; Station and Gray Fox are passive
        anyway); a URL/domain then can't be LIKELY-BENIGN, only INCONCLUSIVE or
        worse. Every report says whether the target was contacted and via what
        egress (target_contact).
        A file hash is pivoted to its C2 (Station hash_to_c2: malware-config
        extraction, ThreatFox, MalwareBazaar; lookups only, the sample is never
        downloaded or run) under `c2`, and each hunt-eligible C2 (moderate+
        confidence, active/aging, not a CDN edge; max OXCART_C2_SEEDS) seeds a
        Gray Fox hunt under `c2_hunts`, sharing one Shodan budget. A
        config-extracted C2 raises the verdict to MALICIOUS.
        Quota: one per-source ledger covers the whole run (STATION_BUDGET_* in
        the shared .env); `quota.line` reports usage, e.g. "shodan-query 2/25 ·
        greynoise 4/25 · virustotal 6/60", and `quota.skipped_sources` lists any
        source skipped because its budget ran out. Cluster nodes get cheap
        sources; VirusTotal / GreyNoise / Shodan / urlscan only the top ones."""
        return _investigate_tool(target, screenshot=screenshot, hunt=hunt,
                                 passive_only=passive_only,
                                 include_brief=include_brief,
                                 include_detections=include_detections,
                                 as_markdown=as_markdown)

    @mcp.tool()
    def version() -> dict:
        """Oxcart version."""
        return {"oxcart": __version__}

    return mcp


def main() -> None:
    build_server().run()


if __name__ == "__main__":
    main()
