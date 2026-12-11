"""The Oxcart pipeline: one target -> one fused intelligence product.

    Pathfinder (URL/domain analysis + screenshot + discovered IOCs)
        -> Station triage (enrich all indicators once -> verdicts, brief, detections)
        -> [gate: only if malicious/suspicious]
        -> Gray Fox hunt (passive infra cluster, shared-CDN pivots refused)
        -> fuse -> report

Every external call is an injectable seam (analyze_fn / triage_fn / hunt_fn /
detect_fn), so the whole pipeline is unit-testable with fakes and needs none of
the three tools installed.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Optional

from . import __version__, bridges, config

_HASH_TYPES = {"md5", "sha1", "sha256"}


def _dedupe(seq):
    out, seen = [], set()
    for x in seq:
        k = (x or "").strip().lower()
        if k and k not in seen:
            seen.add(k)
            out.append(x)
    return out


def _trim_assessment(a: dict) -> dict:
    """Drop the heavy per-source raw blobs; keep the analyst-facing fields."""
    out = {k: v for k, v in a.items() if k != "sources"}
    out["sources"] = [{k: v for k, v in (src or {}).items() if k != "raw"}
                      for src in (a.get("sources") or [])]
    return out


MAX_INDICATORS = 60


def _overall_verdict(pf_verdict: Optional[str], assessments: list[dict],
                     peak_risk: int) -> str:
    any_mal = any(a.get("verdict") == "malicious" for a in assessments)
    any_susp = any(a.get("verdict") == "suspicious" for a in assessments)
    any_benign = any(a.get("verdict") == "benign" for a in assessments)
    if pf_verdict == "phishing" or any_mal:
        return "MALICIOUS"
    if pf_verdict == "suspicious" or any_susp or peak_risk >= 35:
        return "SUSPICIOUS"
    if pf_verdict == "likely-benign" or any_benign:
        return "LIKELY-BENIGN"
    return "INCONCLUSIVE"


def _summary_line(target: str, overall: str, pf: Optional[dict],
                  peak_risk: int, cluster: Optional[dict]) -> str:
    bits = [f"{overall} — {target}"]
    if pf and pf.get("verdict"):
        bits.append(f"Pathfinder: {pf['verdict']} ({pf.get('score', 0)}/100)")
    bits.append(f"peak IOC risk {peak_risk}/100")
    if cluster:
        n = len([x for x in cluster.get("nodes", []) if x.get("role") != "seed"])
        bits.append(f"{n} related infrastructure node(s)")
    return "; ".join(bits)


def _target_contact(ioc_type: str, pf: Optional[dict], pf_failed: bool,
                    passive_only: bool) -> dict:
    """Did this run touch the target from DG's machine, and through what egress?

    Only Pathfinder ever contacts the target (Station and Gray Fox are passive
    lookups against third parties). The egress is reported as ASN/org only: the
    exit IP stays out of a report that may be shared."""
    if ioc_type not in ("url", "domain"):
        return {"contacted": False, "mode": "not_applicable",
                "via": None, "note": f"{ioc_type} target: no page to fetch"}
    if passive_only and pf_failed:
        return {"contacted": False, "mode": "passive_only", "via": None,
                "note": "passive_only requested; Pathfinder failed before any fetch"}
    tc = (pf or {}).get("target_contact")
    if not isinstance(tc, dict):
        return {"contacted": None, "mode": "unknown", "via": None,
                "note": "Pathfinder did not report target contact"}
    eg = tc.get("egress") or {}
    if tc.get("allowed"):
        via = (" ".join(x for x in (eg.get("asn"), eg.get("org")) if x)
               if tc.get("mode") == "vpn" else "direct (egress not checked)")
        return {"contacted": True, "mode": tc.get("mode"), "via": via or None,
                "note": None}
    return {"contacted": False, "mode": tc.get("mode"), "via": None,
            "note": tc.get("reason")}


def investigate(
    target: str,
    *,
    screenshot: bool = False,
    passive_only: bool = False,
    hunt: str | bool = "auto",          # "auto" | True | False
    shodan_budget: int | None = None,
    enrich_budget: int | None = None,
    max_results: int | None = None,
    include_brief: bool = True,
    include_detections: bool = True,
    sources: Optional[list[str]] = None,
    # injectable seams (default to the real bridges)
    detect_fn: Callable[[str], str] | None = None,
    analyze_fn: Callable[..., dict] | None = None,
    triage_fn: Callable[..., dict] | None = None,
    hunt_fn: Callable[..., dict] | None = None,
) -> dict:
    """Run the full investigation and return the fused report dict."""
    detect_fn = detect_fn or bridges.detect_type
    analyze_fn = analyze_fn or bridges.pathfinder_analyze
    triage_fn = triage_fn or bridges.station_triage
    hunt_fn = hunt_fn or bridges.grayfox_hunt
    shodan_budget = shodan_budget if shodan_budget is not None else config.DEFAULT_SHODAN_BUDGET
    enrich_budget = enrich_budget if enrich_budget is not None else config.DEFAULT_ENRICH_BUDGET
    max_results = max_results if max_results is not None else config.DEFAULT_MAX_RESULTS

    target = (target or "").strip()
    ioc_type = detect_fn(target)
    steps: list[str] = []
    errors: list[str] = []

    # --- 1. Pathfinder (URL / domain only) --- #
    pf: Optional[dict] = None
    pf_failed = False
    discovered: list[str] = [target]
    hunt_seed = target
    if ioc_type in ("url", "domain"):
        url = target if "://" in target else f"https://{target}"
        try:
            # passive_only is only passed when set, so older injected fakes /
            # Pathfinder builds keep working for normal runs.
            kw = {"passive_only": True} if passive_only else {}
            pf = analyze_fn(url, screenshot=screenshot, **kw)
            steps.append("pathfinder")
            for i in pf.get("iocs", []) or []:
                ind = i.get("indicator") if isinstance(i, dict) else i
                if ind:
                    discovered.append(ind)
            host = (pf.get("url") or {}).get("host")
            if host:
                hunt_seed = host
        except Exception as e:  # noqa: BLE001 — a failed stage degrades, never crashes
            pf_failed = True
            errors.append(f"pathfinder: {type(e).__name__}: {e}")

    # --- 2. Station triage (enrich everything once -> verdicts, brief, detections) --- #
    indicators = _dedupe(discovered)
    triage: dict = {}
    try:
        triage = triage_fn(indicators, sources=sources,
                           title=f"Oxcart investigation: {target}",
                           prioritize_cves=True)
        steps.append("station")
    except Exception as e:  # noqa: BLE001
        errors.append(f"station: {type(e).__name__}: {e}")

    assessments = triage.get("assessments", []) or []
    peak_risk = (triage.get("summary", {}) or {}).get("peak_risk", 0)
    overall = _overall_verdict(pf.get("verdict") if pf else None, assessments, peak_risk)
    contact = _target_contact(ioc_type, pf, pf_failed, passive_only)
    verdict_note = None
    # A URL/domain whose page was never fetched can't be called benign: clean
    # reputation alone isn't evidence of safety (same rule as Pathfinder).
    if overall == "LIKELY-BENIGN" and ioc_type in ("url", "domain") \
            and contact["contacted"] is False:
        overall = "INCONCLUSIVE"
        verdict_note = ("Page not fetched (" + str(contact["mode"]) + "); clean "
                        "reputation alone is not evidence the page is benign.")
    # Rank by risk so the most important survive the cap; strip raw source dumps.
    ranked = sorted((_trim_assessment(a) for a in assessments),
                    key=lambda a: a.get("risk_score") or 0, reverse=True)
    indicators = ranked[:MAX_INDICATORS]
    indicators_truncated = max(0, len(ranked) - MAX_INDICATORS)

    # --- 3. Gate + Gray Fox hunt --- #
    gate_passed = overall in ("MALICIOUS", "SUSPICIOUS")
    huntable = ioc_type in ("url", "domain", "ipv4")
    if hunt is True:
        do_hunt = huntable
    elif hunt is False:
        do_hunt = False
    else:  # "auto"
        do_hunt = huntable and gate_passed

    hunt_out: Optional[dict] = None
    if do_hunt:
        try:
            hunt_out = hunt_fn(hunt_seed, shodan_budget=shodan_budget,
                               enrich_budget=enrich_budget, max_results=max_results)
            steps.append("grayfox")
        except Exception as e:  # noqa: BLE001
            errors.append(f"grayfox: {type(e).__name__}: {e}")

    # --- 4. Fuse the report --- #
    report = {
        "oxcart_version": __version__,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "target": target,
        "target_type": ioc_type,
        "verdict": overall,
        "verdict_note": verdict_note,
        "target_contact": contact,
        "summary": _summary_line(target, overall,
                                 pf, peak_risk,
                                 hunt_out["cluster"] if hunt_out else None),
        "screenshot": (pf or {}).get("screenshot"),
        "pathfinder": {
            "verdict": (pf or {}).get("verdict"),
            "score": (pf or {}).get("score"),
            "signals": (pf or {}).get("signals"),
            "summary": (pf or {}).get("summary"),
            "bot_protection": (pf or {}).get("bot_protection"),
            "final_url": ((pf or {}).get("url") or {}).get("final_url"),
        } if pf else None,
        "indicators": indicators,
        "indicators_truncated": indicators_truncated,
        "peak_risk": peak_risk,
        "infrastructure": hunt_out,
        "hunt_performed": bool(hunt_out),
        "hunt_skipped_reason": (None if do_hunt else
                                ("clean/inconclusive — not escalated" if huntable
                                 else f"{ioc_type} has no infrastructure to hunt")),
        "shodan_used": (hunt_out or {}).get("shodan_used", 0),
        "shodan_budget": shodan_budget,
        "steps_run": steps,
        "errors": errors,
    }
    if include_brief:
        b = triage.get("brief") or {}
        report["brief"] = {"title": b.get("title"), "markdown": b.get("markdown")}
    if include_detections:
        report["detections"] = triage.get("detections")
    report["attack"] = triage.get("attack")
    report["vuln_priorities"] = triage.get("vuln_priorities")
    return report
