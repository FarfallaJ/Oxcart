"""An unresolvable / unreachable target is reported as such, never as clean.
Fakes only; example values are documentation-reserved."""
from oxcart.investigate import investigate
from oxcart.report import render_markdown

VPN_TC = {"allowed": True, "mode": "vpn", "egress": {"asn": "AS64511", "org": "Example VPN"}}


def clean_triage(iocs, **kw):
    return {"summary": {"peak_risk": 5}, "assessments": [
        {"ioc": iocs[0], "ioc_type": "domain", "verdict": "benign", "risk_score": 5}]}


def mal_triage(iocs, **kw):
    return {"summary": {"peak_risk": 90}, "assessments": [
        {"ioc": iocs[0], "ioc_type": "domain", "verdict": "malicious", "risk_score": 90}]}


def dead_pf(status="could-not-resolve",
            reason="DNS NXDOMAIN (name does not exist in DNS); registry status clientHold "
                   "(domain on hold, likely suspended)"):
    return {"verdict": "inconclusive", "score": None,
            "score_note": "No score: could not resolve. The page was not analyzed; "
                          "this is not a clean result.",
            "summary": "INCONCLUSIVE (no score: COULD NOT RESOLVE) [dead.example]",
            "url": {"host": "dead.example", "reachable": False,
                    "reachability": {"status": status, "reason": reason,
                                     "dns": {"rcode": "NXDOMAIN", "a": [], "aaaa": [],
                                             "resolves": False},
                                     "registration": {"rdap_found": True,
                                                      "status": ["clientHold"]},
                                     "findings": [{"code": "on-hold", "severity": "high",
                                                   "detail": "Registered but on hold"}]}},
            "iocs": [], "signals": [], "target_contact": VPN_TC}


def test_could_not_resolve_is_inconclusive_with_reason():
    r = investigate("dead.example", hunt=False, detect_fn=lambda t: "domain",
                    analyze_fn=lambda u, **k: dead_pf(), triage_fn=clean_triage)
    assert r["verdict"] == "INCONCLUSIVE"            # clean Station reputation can't make it benign
    assert r["verdict_note"].startswith("Could not resolve: DNS NXDOMAIN")
    assert "no score: could-not-resolve" in r["summary"] and "/100)" not in r["summary"].split(";")[1]
    assert r["pathfinder"]["reachability"]["status"] == "could-not-resolve"
    md = render_markdown(r)
    assert "None/100" not in md
    assert "Reachability: **could-not-resolve**" in md
    assert "RDAP status: clientHold" in md and "Finding (high)" in md


def test_unreachable_connection_reset():
    r = investigate("dead.example", hunt=False, detect_fn=lambda t: "domain",
                    analyze_fn=lambda u, **k: dead_pf("unreachable", "Connection reset by peer"),
                    triage_fn=clean_triage)
    assert r["verdict"] == "INCONCLUSIVE" and r["verdict_note"].startswith("Unreachable")


def test_unresolvable_but_known_bad_stays_malicious():
    r = investigate("dead.example", hunt=False, detect_fn=lambda t: "domain",
                    analyze_fn=lambda u, **k: dead_pf(), triage_fn=mal_triage)
    assert r["verdict"] == "MALICIOUS"


def test_older_pathfinder_without_reachability_still_works():
    pf = {"verdict": "likely-benign", "score": 10, "url": {"host": "x.example"},
          "iocs": [], "signals": [], "target_contact": VPN_TC}
    r = investigate("x.example", hunt=False, detect_fn=lambda t: "domain",
                    analyze_fn=lambda u, **k: pf, triage_fn=clean_triage)
    assert r["verdict"] == "LIKELY-BENIGN" and "(10/100)" in r["summary"]
