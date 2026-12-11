"""Per-run quota ledger shared across Oxcart stages — all stages faked."""
import pytest

from oxcart.investigate import investigate
from oxcart.report import render_markdown

Q = pytest.importorskip("ioc_enrich.quota")


def _triage(iocs, ledger=None, **kw):
    for _ in iocs:
        ledger.allow("virustotal")
    return {"summary": {"peak_risk": 80, "indicators": 1},
            "assessments": [{"ioc": "evil.tld", "ioc_type": "domain",
                             "verdict": "malicious", "risk_score": 80}]}


def _analyze(url, **kw):
    return {"verdict": "phishing", "score": 80, "indicators": {"domains": ["evil.tld"]},
            "url": {"final_url": url}}


def test_one_ledger_across_triage_and_hunt():
    led = Q.QuotaLedger({"virustotal": 5, "greynoise": 1})
    seen = {}

    def hunt_fn(seed, ledger=None, **kw):
        seen["same"] = ledger is led
        ledger.allow("greynoise")
        ledger.allow("greynoise")       # second one is over budget
        return {"cluster": {"seed": seed, "nodes": [], "edges": []}, "graph": "",
                "shodan_used": 2, "budget_exhausted": False,
                "greynoise_check": {"checked": 1, "not_checked": 0}}

    r = investigate("https://evil.tld/x", detect_fn=lambda t: "url",
                    analyze_fn=_analyze, triage_fn=_triage, hunt_fn=hunt_fn,
                    ledger_fn=lambda: led, shodan_budget=25)
    assert seen["same"] is True
    q = r["quota"]
    assert q["line"] == "shodan-query 2/25 · greynoise 1/1 · virustotal 1/5"
    assert q["skipped_sources"][0]["source"] == "greynoise"
    md = render_markdown(r)
    assert "_Quota: shodan-query 2/25 · greynoise 1/1" in md
    assert "Skipped (budget spent): greynoise (1 lookups)" in md


def test_without_station_ledger_falls_back_to_shodan_only():
    r = investigate("https://evil.tld/x", detect_fn=lambda t: "url",
                    analyze_fn=_analyze,
                    triage_fn=lambda iocs, **kw: {"assessments": [], "summary": {}},
                    hunt=False, ledger_fn=lambda: None)
    assert r["quota"]["line"] == "shodan-query 0/25"
    assert "note" in r["quota"]


def test_greynoise_node_cap_surfaces_as_skipped():
    led = Q.QuotaLedger({})

    def hunt_fn(seed, **kw):
        return {"cluster": {"seed": seed, "nodes": [], "edges": []}, "graph": "",
                "shodan_used": 0, "greynoise_check": {"checked": 10, "not_checked": 7}}
    r = investigate("https://evil.tld/x", detect_fn=lambda t: "url",
                    analyze_fn=_analyze, triage_fn=_triage, hunt_fn=hunt_fn,
                    ledger_fn=lambda: led)
    assert {"source": "greynoise", "skipped_lookups": 7,
            "reason": "per-hunt GreyNoise node limit"} in r["quota"]["skipped_sources"]


def test_grayfox_bridge_passes_ledger_and_caps_greynoise(monkeypatch):
    pytest.importorskip("grayfox")
    import grayfox.hunt as gh
    from grayfox import config as gfc, greynoise
    from oxcart import bridges
    monkeypatch.setattr(gfc, "shodan_key", lambda: None)
    monkeypatch.setattr(gfc, "greynoise_key", lambda: "K")
    monkeypatch.setattr(gfc, "greynoise_node_limit", lambda: 1)
    monkeypatch.setattr(greynoise, "classify", lambda ip, **k: {"classification": "benign"})
    monkeypatch.setattr("grayfox.pivots.ns.mnemonic_reverse", lambda: None)
    monkeypatch.setattr("grayfox.enrich._load_station", lambda: (None, None, None))
    led = Q.QuotaLedger({"greynoise": 5})
    got = {}

    def fake_hunt(seed, enrich=None, ledger=None, **kw):
        got["ledger"] = ledger
        return enrich({"seed": seed, "edges": [], "nodes": [
            {"indicator": seed, "kind": "ip", "role": "seed"},
            {"indicator": "2.2.2.2", "kind": "ip"}, {"indicator": "3.3.3.3", "kind": "ip"}]})
    monkeypatch.setattr(gh, "hunt", fake_hunt)
    out = bridges.grayfox_hunt("1.1.1.1", shodan_budget=25, enrich_budget=6,
                               max_results=10, ledger=led)
    assert got["ledger"] is led
    assert out["greynoise_check"] == {"checked": 1, "not_checked": 1,
                                      "reason": "per-hunt GreyNoise node limit (1)"}
    assert led.used("greynoise") == 1
