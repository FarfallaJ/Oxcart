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


_UNREACHED = ("could-not-resolve", "unreachable")


def _unreached(pf: Optional[dict]) -> Optional[dict]:
    """Pathfinder's reachability block when the page was tried and not reached
    (could not resolve / unreachable), else None. Older Pathfinder builds
    don't report it and simply return None here."""
    ra = ((pf or {}).get("url") or {}).get("reachability")
    if isinstance(ra, dict) and ra.get("status") in _UNREACHED:
        return ra
    return None


def _summary_line(target: str, overall: str, pf: Optional[dict],
                  peak_risk: int, cluster: Optional[dict], *,
                  c2: Optional[dict] = None, c2_hunts: Optional[list] = None) -> str:
    bits = [f"{overall} — {target}"]
    if pf and pf.get("verdict"):
        if pf.get("score") is None and _unreached(pf):
            ra = _unreached(pf)
            bits.append(f"Pathfinder: {pf['verdict']} (no score: {ra['status']}"
                        + (f" — {ra['reason']}" if ra.get("reason") else "") + ")")
        else:
            bits.append(f"Pathfinder: {pf['verdict']} ({pf.get('score', 0)}/100)")
    bits.append(f"peak IOC risk {peak_risk}/100")
    if c2 is not None:
        rows = c2.get("c2") or []
        hi = sum(1 for r in rows if r.get("confidence") == "high")
        bits.append(f"{len(rows)} C2 server(s) ({hi} high confidence)")
    if c2_hunts:
        n = sum(len([x for x in (h.get("cluster") or {}).get("nodes", [])
                     if x.get("role") != "seed"]) for h in c2_hunts)
        bits.append(f"{n} related infrastructure node(s) from {len(c2_hunts)} C2 hunt(s)")
    elif cluster:
        n = len([x for x in cluster.get("nodes", []) if x.get("role") != "seed"])
        bits.append(f"{n} related infrastructure node(s)")
    return "; ".join(bits)


def _hash_c2_from_triage(triage: dict, target: str) -> Optional[dict]:
    """Station triage already pivots hashes; reuse that result if present."""
    hc = triage.get("hash_c2") if isinstance(triage, dict) else None
    if not isinstance(hc, dict):
        return None
    for k, v in hc.items():
        if (k or "").lower() == target.lower() and isinstance(v, dict):
            return v
    return None


def _c2_seeds(c2: dict, limit: int) -> list[dict]:
    """Hunt-eligible C2s (Station already refused CDN, low-confidence, historical
    and undated ones), best first, one per host, capped at `limit`."""
    out, hosts = [], set()
    for r in c2.get("c2") or []:
        seed = r.get("seed")
        if r.get("hunt_eligible") and seed and seed.lower() not in hosts:
            hosts.add(seed.lower())
            out.append(r)
        if len(out) >= max(0, limit):
            break
    return out


def _c2_section(c2: Optional[dict]) -> Optional[dict]:
    if not c2:
        return None
    return {k: c2.get(k) for k in ("hash", "as_of", "sample", "summary", "c2",
                                    "conflicts", "skipped_sources", "notes",
                                    "markdown", "error")}


def _skip_reason(ioc_type: str, huntable: bool, c2: Optional[dict]) -> str:
    if huntable:
        return "clean/inconclusive — not escalated"
    if ioc_type in _HASH_TYPES:
        if c2 and c2.get("c2"):
            return (f"{ioc_type}: no infrastructure to hunt (C2 found, but none "
                    "hunt-eligible: see each C2's hunt_reason)")
        return f"{ioc_type}: no infrastructure to hunt (no C2 found for this sample)"
    return f"{ioc_type} has no infrastructure to hunt"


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


def _quota(ledger, shodan_used: int, shodan_budget: int, hunts: list) -> dict:
    """Per-source usage for the run: ``shodan-query 2/25 · greynoise 4/25 · ...``.
    A source whose budget ran out is listed in ``skipped_sources``."""
    gn_skipped = sum(int(((h or {}).get("greynoise_check") or {}).get("not_checked") or 0)
                     for h in hunts)
    if ledger is None:
        return {"line": f"shodan-query {shodan_used}/{shodan_budget}",
                "meters": {"shodan-query": {"used": shodan_used, "budget": shodan_budget}},
                "skipped_sources": [],
                "note": "Station quota ledger unavailable; only the Shodan budget applies"}
    ledger.note("shodan-query", shodan_used, shodan_budget)
    q = ledger.to_dict()
    if gn_skipped and not any(x["source"] == "greynoise" for x in q["skipped_sources"]):
        q["skipped_sources"].append({"source": "greynoise", "skipped_lookups": gn_skipped,
                                     "reason": "per-hunt GreyNoise node limit"})
    return q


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
    c2_fn: Callable[[str], dict] | None = None,
    c2_seeds: int | None = None,
    ledger_fn: Callable[[], object] | None = None,
) -> dict:
    """Run the full investigation and return the fused report dict."""
    detect_fn = detect_fn or bridges.detect_type
    analyze_fn = analyze_fn or bridges.pathfinder_analyze
    triage_fn = triage_fn or bridges.station_triage
    hunt_fn = hunt_fn or bridges.grayfox_hunt
    c2_fn = c2_fn or bridges.station_hash_to_c2
    ledger_fn = ledger_fn or bridges.new_ledger
    # One per-source quota ledger for the whole run (triage + every hunt).
    try:
        ledger = ledger_fn()
    except Exception:  # noqa: BLE001
        ledger = None
    lkw = {"ledger": ledger} if ledger is not None else {}
    c2_seeds = c2_seeds if c2_seeds is not None else config.DEFAULT_C2_SEEDS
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
                           prioritize_cves=True, **lkw)
        steps.append("station")
    except Exception as e:  # noqa: BLE001
        errors.append(f"station: {type(e).__name__}: {e}")

    assessments = triage.get("assessments", []) or []
    peak_risk = (triage.get("summary", {}) or {}).get("peak_risk", 0)
    overall = _overall_verdict(pf.get("verdict") if pf else None, assessments, peak_risk)
    contact = _target_contact(ioc_type, pf, pf_failed, passive_only)
    verdict_note = None

    # --- 2b. Hash -> C2 (Station; lookups only, the sample is never touched) --- #
    c2: Optional[dict] = None
    if ioc_type in _HASH_TYPES:
        c2 = _hash_c2_from_triage(triage, target)
        if c2 is None:
            try:
                c2 = c2_fn(target)
                steps.append("station-c2")
            except Exception as e:  # noqa: BLE001
                errors.append(f"station-c2: {type(e).__name__}: {e}")
        else:
            steps.append("station-c2")
        rows = (c2 or {}).get("c2") or []
        if any(r.get("confidence") == "high" for r in rows) and overall != "MALICIOUS":
            overall = "MALICIOUS"
            verdict_note = ("Raised: C2 extracted from this sample's configuration "
                            "(high confidence) means the sample is malware.")
        elif any(r.get("confidence") == "moderate" for r in rows) \
                and overall in ("LIKELY-BENIGN", "INCONCLUSIVE"):
            overall = "SUSPICIOUS"
            verdict_note = "Raised: a C2 linked to this sample by a report (moderate)."
    # A URL/domain whose page was never fetched can't be called benign: clean
    # reputation alone isn't evidence of safety (same rule as Pathfinder).
    if overall == "LIKELY-BENIGN" and ioc_type in ("url", "domain") \
            and contact["contacted"] is False:
        overall = "INCONCLUSIVE"
        verdict_note = ("Page not fetched (" + str(contact["mode"]) + "); clean "
                        "reputation alone is not evidence the page is benign.")
    # A page that was tried but couldn't be resolved / reached was not tested:
    # say why, and never let clean third-party reputation call it benign.
    ra = _unreached(pf) if ioc_type in ("url", "domain") else None
    if ra and overall in ("LIKELY-BENIGN", "INCONCLUSIVE"):
        label = "Could not resolve" if ra["status"] == "could-not-resolve" else "Unreachable"
        overall = "INCONCLUSIVE"
        verdict_note = (f"{label}: {ra.get('reason') or 'no response'}. The page was "
                        "not analyzed; this is not evidence the target is benign.")
    # Rank by risk so the most important survive the cap; strip raw source dumps.
    ranked = sorted((_trim_assessment(a) for a in assessments),
                    key=lambda a: a.get("risk_score") or 0, reverse=True)
    indicators = ranked[:MAX_INDICATORS]
    indicators_truncated = max(0, len(ranked) - MAX_INDICATORS)

    # --- 3. Gate + Gray Fox hunt --- #
    gate_passed = overall in ("MALICIOUS", "SUSPICIOUS")
    c2_targets = _c2_seeds(c2, c2_seeds) if c2 else []
    huntable = ioc_type in ("url", "domain", "ipv4") or bool(c2_targets)
    if hunt is True:
        do_hunt = huntable
    elif hunt is False:
        do_hunt = False
    else:  # "auto"
        do_hunt = huntable and gate_passed

    hunt_out: Optional[dict] = None
    c2_hunts: list[dict] = []
    shodan_total = 0
    if do_hunt and ioc_type in _HASH_TYPES:
        # One hunt per C2 seed, all drawing on the same Shodan budget.
        per_enrich = max(1, enrich_budget // max(1, len(c2_targets)))
        for rec in c2_targets:
            left = shodan_budget - shodan_total
            if left <= 0:
                errors.append(f"grayfox: Shodan budget spent; {rec['seed']} not hunted")
                continue
            try:
                h = hunt_fn(rec["seed"], shodan_budget=left,
                            enrich_budget=per_enrich, max_results=max_results, **lkw)
            except Exception as e:  # noqa: BLE001
                errors.append(f"grayfox ({rec['seed']}): {type(e).__name__}: {e}")
                continue
            shodan_total += int(h.get("shodan_used") or 0)
            h["provenance"] = {"sample": target, "c2": rec["indicator"],
                               "c2_confidence": rec.get("confidence"),
                               "c2_status": rec.get("status"),
                               "hunt_reason": rec.get("hunt_reason")}
            c2_hunts.append({"seed": rec["seed"], **h})
        if c2_hunts:
            steps.append("grayfox")
            hunt_out = c2_hunts[0]
    elif do_hunt:
        try:
            hunt_out = hunt_fn(hunt_seed, shodan_budget=shodan_budget,
                               enrich_budget=enrich_budget, max_results=max_results,
                               **lkw)
            steps.append("grayfox")
            shodan_total = int(hunt_out.get("shodan_used") or 0)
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
                                 hunt_out["cluster"] if hunt_out else None,
                                 c2=c2, c2_hunts=c2_hunts),
        "screenshot": (pf or {}).get("screenshot"),
        "pathfinder": {
            "verdict": (pf or {}).get("verdict"),
            "score": (pf or {}).get("score"),
            "score_note": (pf or {}).get("score_note"),
            "reachability": ((pf or {}).get("url") or {}).get("reachability"),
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
        "hunt_skipped_reason": (None if do_hunt else _skip_reason(ioc_type, huntable, c2)),
        "c2": _c2_section(c2) if ioc_type in _HASH_TYPES else None,
        "c2_hunts": c2_hunts,
        "shodan_used": shodan_total,
        "shodan_budget": shodan_budget,
        "quota": _quota(ledger, shodan_total, shodan_budget,
                        c2_hunts or ([hunt_out] if hunt_out else [])),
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
