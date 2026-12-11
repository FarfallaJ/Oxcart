"""Thin, lazily-imported adapters to the three tools. Each raises ToolUnavailable
if its package isn't installed, so Oxcart can degrade one step at a time. All are
injectable, so tests run with fakes and need none of the tools present."""
from __future__ import annotations

from typing import Any


class ToolUnavailable(RuntimeError):
    """A composed tool (pathfinder / ioc_enrich / grayfox) isn't importable."""


# -- type detection (Station's canonical detector) -------------------------- #
def detect_type(target: str) -> str:
    try:
        from ioc_enrich.ioctypes import detect_ioc_type
    except Exception as e:  # noqa: BLE001
        raise ToolUnavailable("ioc_enrich (Station) is required") from e
    return detect_ioc_type(target)


# -- Pathfinder ------------------------------------------------------------- #
def pathfinder_analyze(url: str, screenshot: bool = False,
                       passive_only: bool = False) -> dict:
    try:
        from pathfinder.analyze import analyze_url
    except Exception as e:  # noqa: BLE001
        raise ToolUnavailable("pathfinder is not installed") from e
    # Oxcart runs Station enrichment itself (via triage), so do_enrich=False here.
    if passive_only:  # older Pathfinder without the flag fails loudly, never fetches
        return analyze_url(url, do_browser=False, do_enrich=False, passive_only=True)
    return analyze_url(url, do_browser=screenshot, do_enrich=False)


# -- Station ---------------------------------------------------------------- #
def station_triage(iocs: list[str], **kw) -> dict:
    try:
        from ioc_enrich.triage import triage
    except Exception as e:  # noqa: BLE001
        raise ToolUnavailable("ioc_enrich (Station) is not installed") from e
    return triage(iocs, **kw)


def station_hash_to_c2(file_hash: str) -> dict:
    """Station hash -> C2 (lookups only). Older Station builds without the c2
    package raise ToolUnavailable, and Oxcart degrades to the old behaviour."""
    try:
        from ioc_enrich.c2 import hash_to_c2
    except Exception as e:  # noqa: BLE001
        raise ToolUnavailable("ioc_enrich (Station) has no hash_to_c2; update it") from e
    return hash_to_c2(file_hash)


# -- Gray Fox --------------------------------------------------------------- #
def new_ledger():
    """Station's per-run quota ledger (budgets from STATION_BUDGET_*), or None."""
    try:
        from ioc_enrich.quota import new_ledger as _nl
    except Exception:  # noqa: BLE001
        return None
    return _nl()


def grayfox_hunt(seed: str, *, shodan_budget: int, enrich_budget: int,
                 max_results: int, fmt: str = "mermaid", ledger=None) -> dict:
    """Run a hunt with a shared Shodan budget and the Station enrichment bridge.
    `ledger` (Station QuotaLedger) is shared with the rest of the investigation:
    tiered enrichment, capped GreyNoise node checks and VT/OTX passive DNS all
    draw on it. Returns {"cluster", "graph", "format", "shodan_used",
    "budget_exhausted", "greynoise_check"}."""
    try:
        from grayfox.hunt import hunt
        from grayfox import graph, greynoise, config as gfc
        from grayfox.enrich import station_bridge
        from grayfox.pivots import ns
        from grayfox.shodan_client import ShodanClient, CreditCapExceeded
    except Exception as e:  # noqa: BLE001
        raise ToolUnavailable("grayfox is not installed") from e

    key = gfc.shodan_key()
    sh = ShodanClient(key, query_cap=shodan_budget) if key else None
    gn = gfc.greynoise_key()

    hooks = [station_bridge(budget=enrich_budget, ledger=ledger,
                            scarce_top=gfc.scarce_top())]
    if gn:
        hooks.append(lambda c: greynoise.annotate_cluster(
            c, key=gn, limit=gfc.greynoise_node_limit(), ledger=ledger))

    def enrich_hook(c):
        for h in hooks:
            c = h(c)
        return c

    exhausted = False
    try:
        cluster = hunt(seed, shodan=sh, vt_key=gfc.vt_key(), otx_key=gfc.otx_key(),
                       validin_key=gfc.validin_key(), ht_key=gfc.hackertarget_key(),
                       ns_reverse=ns.mnemonic_reverse(), max_results=max_results,
                       enrich=enrich_hook, ledger=ledger)
    except CreditCapExceeded:
        exhausted = True
        cluster = {"seed": seed, "nodes": [{"indicator": seed, "kind": "seed",
                   "role": "seed"}], "edges": [], "capped": True,
                   "note": "Shodan budget exhausted before the hunt completed."}
    return {
        "cluster": cluster,
        "graph": graph.render(cluster, fmt),
        "format": fmt,
        "shodan_used": (sh.queries_used if sh else 0),
        "budget_exhausted": exhausted,
        "greynoise_check": cluster.get("greynoise_check"),
    }
