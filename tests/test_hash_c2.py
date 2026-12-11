"""Hash target -> Station hash_to_c2 -> Gray Fox hunts. All fakes, no network."""
from oxcart.investigate import investigate
from oxcart.report import render_markdown

H = "0123456789abcdef" * 4


def _c2row(ind, conf="high", status="active", eligible=True, reason="eligible"):
    return {"indicator": ind, "type": "ipv4", "host": ind, "ports": [443],
            "confidence": conf, "status": status, "hunt_eligible": eligible,
            "hunt_reason": reason, "seed": ind if eligible else None}


C2 = {"hash": H, "as_of": "2026-12-01T00:00:00Z", "summary": {"c2_total": 4},
      "c2": [_c2row("198.51.100.7"), _c2row("198.51.100.7"),   # dup host
             _c2row("203.0.113.9", conf="moderate"),
             _c2row("192.0.2.44", status="historical", eligible=False,
                    reason="historical (> 90 days): report only")],
      "conflicts": [], "skipped_sources": [], "notes": [],
      "markdown": "### Hash to C2 table"}


def clean_triage(iocs, **kw):
    return {"summary": {"peak_risk": 0}, "assessments": [
        {"ioc": iocs[0], "ioc_type": "sha256", "verdict": "unknown", "risk_score": 0}]}


def _hunt(used=4):
    calls = []

    def fn(seed, **kw):
        calls.append((seed, kw))
        return {"cluster": {"nodes": [{"indicator": seed, "role": "seed"},
                                      {"indicator": "x.example"}], "edges": []},
                "graph": "graph LR", "format": "mermaid", "shodan_used": used,
                "budget_exhausted": False}
    return fn, calls


def test_hash_hunts_each_eligible_c2_once_with_shared_budget():
    hunt, calls = _hunt(used=10)
    r = investigate(H, detect_fn=lambda t: "sha256", triage_fn=clean_triage,
                    hunt_fn=hunt, c2_fn=lambda h: C2, shodan_budget=25)
    assert [c[0] for c in calls] == ["198.51.100.7", "203.0.113.9"]
    assert calls[0][1]["shodan_budget"] == 25 and calls[1][1]["shodan_budget"] == 15
    assert r["shodan_used"] == 20 and r["hunt_performed"]
    assert r["c2_hunts"][0]["provenance"]["sample"] == H
    # config-extracted C2 makes an otherwise-unknown sample MALICIOUS
    assert r["verdict"] == "MALICIOUS" and "configuration" in r["verdict_note"]
    assert "2 C2 hunt(s)" in r["summary"]
    md = render_markdown(r)
    assert "## C2 infrastructure" in md and "Hunt from C2 `203.0.113.9`" in md


def test_budget_exhaustion_stops_further_hunts():
    hunt, calls = _hunt(used=25)
    r = investigate(H, detect_fn=lambda t: "sha256", triage_fn=clean_triage,
                    hunt_fn=hunt, c2_fn=lambda h: C2, shodan_budget=25)
    assert len(calls) == 1
    assert any("budget spent" in e for e in r["errors"])


def test_c2_seed_cap():
    hunt, calls = _hunt()
    investigate(H, detect_fn=lambda t: "sha256", triage_fn=clean_triage,
                hunt_fn=hunt, c2_fn=lambda h: C2, c2_seeds=1)
    assert len(calls) == 1


def test_reuses_triage_hash_c2_without_second_lookup():
    def triage(iocs, **kw):
        out = clean_triage(iocs)
        out["hash_c2"] = {H.upper(): C2}
        return out
    hunt, calls = _hunt()
    r = investigate(H, detect_fn=lambda t: "sha256", triage_fn=triage, hunt_fn=hunt,
                    c2_fn=lambda h: (_ for _ in ()).throw(AssertionError("called")))
    assert calls and r["c2"]["summary"]["c2_total"] == 4


def test_no_eligible_c2_means_no_hunt():
    only_hist = dict(C2, c2=[C2["c2"][3]])
    hunt, calls = _hunt()
    r = investigate(H, detect_fn=lambda t: "sha256", triage_fn=clean_triage,
                    hunt_fn=hunt, c2_fn=lambda h: only_hist, hunt=True)
    assert not calls and not r["hunt_performed"]
    assert "none hunt-eligible" in r["hunt_skipped_reason"]


def test_c2_failure_degrades():
    def boom(h):
        raise RuntimeError("abuse.ch down")
    hunt, calls = _hunt()
    r = investigate(H, detect_fn=lambda t: "sha256", triage_fn=clean_triage,
                    hunt_fn=hunt, c2_fn=boom)
    assert not calls and any(e.startswith("station-c2") for e in r["errors"])
    assert r["verdict"] in ("INCONCLUSIVE", "LIKELY-BENIGN")


def test_hunt_never_respected_for_hash():
    hunt, calls = _hunt()
    r = investigate(H, detect_fn=lambda t: "sha256", triage_fn=clean_triage,
                    hunt_fn=hunt, c2_fn=lambda h: C2, hunt=False)
    assert not calls and r["c2"]["c2"]
