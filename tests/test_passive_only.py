"""passive_only and target-contact reporting. No network: fakes only, and the
real Pathfinder bridge is exercised with every target-touching call tripwired."""
import pytest

from oxcart import bridges
from oxcart.investigate import investigate
from oxcart.report import render_markdown


def clean_triage(iocs, **kw):
    return {"summary": {"peak_risk": 5}, "assessments": [
        {"ioc": iocs[0], "ioc_type": "domain", "verdict": "benign", "risk_score": 5}]}


def mal_triage(iocs, **kw):
    return {"summary": {"peak_risk": 90}, "assessments": [
        {"ioc": iocs[0], "ioc_type": "domain", "verdict": "malicious", "risk_score": 90}]}


def pf_result(tc, verdict="inconclusive"):
    return {"verdict": verdict, "score": 10, "url": {"host": "x.example"},
            "iocs": [], "signals": [], "target_contact": tc}


def test_passive_only_is_passed_to_pathfinder_and_reported():
    seen = {}

    def analyze(url, screenshot=False, **kw):
        seen.update(kw, screenshot=screenshot)
        return pf_result({"allowed": False, "mode": "passive_only",
                          "reason": "passive_only requested; target not contacted"})
    r = investigate("x.example", passive_only=True, screenshot=True, hunt=False,
                    detect_fn=lambda t: "domain", analyze_fn=analyze,
                    triage_fn=clean_triage)
    assert seen["passive_only"] is True
    assert r["target_contact"]["contacted"] is False
    assert r["target_contact"]["mode"] == "passive_only"
    md = render_markdown(r)
    assert "**Target contacted:** no (passive_only requested" in md


def test_unfetched_page_with_clean_reputation_is_inconclusive_not_benign():
    r = investigate("x.example", passive_only=True, hunt=False,
                    detect_fn=lambda t: "domain",
                    analyze_fn=lambda u, **k: pf_result(
                        {"allowed": False, "mode": "passive_only", "reason": "p"}),
                    triage_fn=clean_triage)
    assert r["verdict"] == "INCONCLUSIVE"
    assert "not evidence" in r["verdict_note"]
    assert "Verdict note" in render_markdown(r)


def test_passive_run_can_still_be_malicious_from_reputation():
    r = investigate("x.example", passive_only=True, hunt=False,
                    detect_fn=lambda t: "domain",
                    analyze_fn=lambda u, **k: pf_result(
                        {"allowed": False, "mode": "passive_only", "reason": "p"}),
                    triage_fn=mal_triage)
    assert r["verdict"] == "MALICIOUS" and r["verdict_note"] is None


def test_vpn_contact_reports_asn_not_ip():
    tc = {"allowed": True, "mode": "vpn", "egress_checked": True,
          "egress": {"ip": "203.0.113.10", "asn": "AS64511", "org": "Example VPN",
                     "tunnel": ["wg0"]}}
    r = investigate("x.example", hunt=False, detect_fn=lambda t: "domain",
                    analyze_fn=lambda u, **k: pf_result(tc, "likely-benign"),
                    triage_fn=clean_triage)
    assert r["target_contact"] == {"contacted": True, "mode": "vpn",
                                   "via": "AS64511 Example VPN", "note": None}
    assert r["verdict"] == "LIKELY-BENIGN"
    md = render_markdown(r)
    assert "**Target contacted:** yes, via AS64511 Example VPN" in md
    assert "203.0.113.10" not in md and "203.0.113.10" not in str(r["target_contact"])


def test_direct_contact_is_labelled():
    r = investigate("x.example", hunt=False, detect_fn=lambda t: "domain",
                    analyze_fn=lambda u, **k: pf_result(
                        {"allowed": True, "mode": "direct", "egress_checked": False}),
                    triage_fn=clean_triage)
    assert r["target_contact"]["via"] == "direct (egress not checked)"


def test_egress_refused_reported():
    r = investigate("x.example", hunt=False, detect_fn=lambda t: "domain",
                    analyze_fn=lambda u, **k: pf_result(
                        {"allowed": False, "mode": "egress_refused",
                         "reason": "no VPN tunnel interface is up"}),
                    triage_fn=clean_triage)
    assert r["target_contact"]["contacted"] is False
    assert "no VPN tunnel" in render_markdown(r)


def test_hash_and_ip_targets_never_contacted():
    for typ, tgt in (("md5", "d41d8cd98f00b204e9800998ecf8427e"), ("ipv4", "203.0.113.5")):
        r = investigate(tgt, hunt=False, detect_fn=lambda t, typ=typ: typ,
                        analyze_fn=lambda *a, **k: pytest.fail("pathfinder ran"),
                        triage_fn=mal_triage)
        assert r["target_contact"]["contacted"] is False
        assert r["target_contact"]["mode"] == "not_applicable"


def test_normal_run_does_not_pass_passive_flag():
    seen = {}

    def analyze(url, screenshot=False, **kw):
        seen.update(kw)
        return pf_result({"allowed": True, "mode": "direct"})
    investigate("x.example", hunt=False, detect_fn=lambda t: "domain",
                analyze_fn=analyze, triage_fn=clean_triage)
    assert "passive_only" not in seen


def test_pathfinder_failure_in_passive_mode():
    def boom(*a, **k):
        raise RuntimeError("x")
    r = investigate("x.example", passive_only=True, hunt=False,
                    detect_fn=lambda t: "domain", analyze_fn=boom,
                    triage_fn=clean_triage)
    assert r["target_contact"]["contacted"] is False
    assert r["verdict"] == "INCONCLUSIVE"


# -- the real bridge + real Pathfinder, with every target-touching call tripped --
def test_bridge_passive_only_makes_zero_target_requests(monkeypatch):
    pa = pytest.importorskip("pathfinder.analyze")

    def touch(*a, **k):
        raise AssertionError("target was contacted")
    monkeypatch.setattr(pa.redirect, "follow", touch)
    monkeypatch.setattr(pa.infra, "tls_cert", touch)
    monkeypatch.setattr(pa.browser, "render", touch)
    monkeypatch.setattr(pa.render, "scan", lambda *a, **k: None)
    monkeypatch.setattr(pa.infra, "resolve", lambda h: ["203.0.113.5"])
    monkeypatch.setattr(pa.infra, "domain_age", lambda d: 400)
    monkeypatch.setattr(pa.safebrowsing, "check", lambda u: {"configured": False})
    monkeypatch.setattr(pa.phishtank, "check", lambda u: {"in_database": False})
    monkeypatch.setattr(pa.wayback, "fetch", lambda u: None)
    out = bridges.pathfinder_analyze("https://x.example/login", screenshot=True,
                                     passive_only=True)
    assert out["target_contact"]["mode"] == "passive_only"
    assert out["url"]["reachable"] is False
