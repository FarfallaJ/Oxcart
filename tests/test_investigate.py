"""Oxcart pipeline logic — fully fake-injected, no network, no tools needed."""
from oxcart.investigate import investigate
from oxcart import bridges


def mal_analyze(url, screenshot=False):
    return {"verdict": "phishing", "score": 80, "summary": "PHISHING (80/100)",
            "screenshot": "/s/evil.png", "bot_protection": None,
            "url": {"host": "evil.tld", "final_url": url},
            "iocs": [{"indicator": "evil.tld", "type": "domain"},
                     {"indicator": "1.2.3.4", "type": "ipv4"}],
            "signals": []}


def mal_triage(iocs, **kw):
    return {"summary": {"peak_risk": 90, "verdicts": {"malicious": 1}},
            "assessments": [{"ioc": "evil.tld", "ioc_type": "domain",
                             "verdict": "malicious", "risk_score": 90, "tags": []}],
            "brief": {"title": "t", "markdown": "## Brief\nbad actor",
                      "used_llm": False, "prompt_pack": "pp"},
            "detections": {"sigma": "title: x", "yara": "rule x {}",
                           "suricata": "alert http any"}}


def clean_triage(iocs, **kw):
    return {"summary": {"peak_risk": 5, "verdicts": {"benign": 1}},
            "assessments": [{"ioc": iocs[0], "ioc_type": "domain",
                             "verdict": "benign", "risk_score": 5, "tags": []}],
            "brief": {"markdown": ""}, "detections": {}}


def a_hunt(seed=None, **_):  # tracked below
    return {"cluster": {"seed": "evil.tld",
                        "nodes": [{"indicator": "evil.tld", "role": "seed", "kind": "domain"},
                                  {"indicator": "5.6.7.8", "kind": "ip"}],
                        "edges": [{"src": "evil.tld", "dst": "5.6.7.8",
                                   "pivot": "favicon", "confidence": "medium"}]},
            "graph": "graph LR", "format": "mermaid",
            "shodan_used": 3, "budget_exhausted": False}


def test_malicious_url_runs_full_chain():
    calls = {"hunt": 0}

    def hunt_fn(seed, **kw):
        calls["hunt"] += 1
        return a_hunt(seed, **kw)

    r = investigate("evil.tld", detect_fn=lambda t: "url",
                    analyze_fn=mal_analyze, triage_fn=mal_triage, hunt_fn=hunt_fn)
    assert r["verdict"] == "MALICIOUS"
    assert r["hunt_performed"] and calls["hunt"] == 1
    assert r["screenshot"] == "/s/evil.png"
    assert r["indicators"][0]["verdict"] == "malicious"
    assert r["infrastructure"]["graph"] == "graph LR"
    assert r["brief"]["markdown"].startswith("## Brief")
    assert r["detections"]["sigma"]
    assert r["shodan_used"] == 3
    assert "pathfinder" in r["steps_run"] and "grayfox" in r["steps_run"]


def test_clean_url_skips_hunt_in_auto():
    calls = {"hunt": 0}

    def hunt_fn(seed, **kw):
        calls["hunt"] += 1
        return a_hunt(seed, **kw)

    def clean_analyze(url, screenshot=False):
        return {"verdict": "likely-benign", "score": 5, "summary": "ok",
                "url": {"host": "good.tld", "final_url": url}, "iocs": [], "signals": []}

    r = investigate("good.tld", detect_fn=lambda t: "domain",
                    analyze_fn=clean_analyze, triage_fn=clean_triage, hunt_fn=hunt_fn)
    assert r["verdict"] == "LIKELY-BENIGN"
    assert r["hunt_performed"] is False and calls["hunt"] == 0
    assert "not escalated" in r["hunt_skipped_reason"]


def test_hunt_always_overrides_gate():
    calls = {"hunt": 0}

    def hunt_fn(seed, **kw):
        calls["hunt"] += 1
        return a_hunt(seed, **kw)

    def clean_analyze(url, screenshot=False):
        return {"verdict": "likely-benign", "score": 5, "url": {"host": "good.tld"},
                "iocs": [], "signals": []}

    r = investigate("good.tld", hunt=True, detect_fn=lambda t: "domain",
                    analyze_fn=clean_analyze, triage_fn=clean_triage, hunt_fn=hunt_fn)
    assert calls["hunt"] == 1 and r["hunt_performed"]


def test_hash_target_skips_pathfinder_and_hunt():
    calls = {"analyze": 0, "hunt": 0}

    def analyze_fn(url, screenshot=False):
        calls["analyze"] += 1
        return {}

    def hunt_fn(seed, **kw):
        calls["hunt"] += 1
        return a_hunt(seed, **kw)

    r = investigate("44d88612fea8a8f36de82e1278abb02f",
                    detect_fn=lambda t: "md5",
                    analyze_fn=analyze_fn, triage_fn=mal_triage, hunt_fn=hunt_fn)
    assert calls["analyze"] == 0          # no page analysis for a hash
    assert calls["hunt"] == 0             # hashes have no infra to hunt
    assert r["pathfinder"] is None
    assert "no infrastructure" in r["hunt_skipped_reason"]
    assert r["verdict"] == "MALICIOUS"    # still verdicts from triage


def test_ip_target_hunts_when_malicious():
    calls = {"hunt": 0}

    def hunt_fn(seed, **kw):
        calls["hunt"] += 1
        return a_hunt(seed, **kw)

    r = investigate("9.9.9.9", detect_fn=lambda t: "ipv4",
                    triage_fn=mal_triage, hunt_fn=hunt_fn)
    assert calls["hunt"] == 1 and r["hunt_performed"]
    assert r["pathfinder"] is None


def test_degrades_when_pathfinder_unavailable():
    def boom(url, screenshot=False):
        raise bridges.ToolUnavailable("pathfinder is not installed")

    r = investigate("evil.tld", hunt=False, detect_fn=lambda t: "url",
                    analyze_fn=boom, triage_fn=mal_triage)
    assert any("pathfinder" in e for e in r["errors"])
    assert r["indicators"]               # triage still ran
    assert r["verdict"] == "MALICIOUS"


def test_verdict_fusion_suspicious():
    def susp_triage(iocs, **kw):
        return {"summary": {"peak_risk": 40}, "assessments":
                [{"ioc": iocs[0], "ioc_type": "domain", "verdict": "suspicious",
                  "risk_score": 40, "tags": []}], "brief": {}, "detections": {}}

    r = investigate("x.tld", hunt=False, detect_fn=lambda t: "domain",
                    analyze_fn=lambda u, screenshot=False: {"verdict": "inconclusive",
                        "score": 0, "url": {"host": "x.tld"}, "iocs": [], "signals": []},
                    triage_fn=susp_triage)
    assert r["verdict"] == "SUSPICIOUS"


def test_vuln_priorities_surfaced_from_triage():
    from oxcart.investigate import investigate

    def triage_fn(iocs, **kw):
        assert kw.get("prioritize_cves") is True   # Oxcart requests it
        return {"assessments": [], "summary": {"peak_risk": 0},
                "brief": {"title": "t", "markdown": "m"},
                "vuln_priorities": {"results": [{"cve": "CVE-2021-44228",
                                    "priority": "P1"}], "summary": {"P1": 1},
                                    "markdown": "## Vulnerability Prioritisation (SSVC-style)\n"}}

    r = investigate("1.2.3.4", analyze_fn=lambda *a, **k: None,
                    triage_fn=triage_fn, hunt_fn=lambda seed, **k: {},
                    hunt="never")
    assert r["vuln_priorities"]["summary"]["P1"] == 1
    assert r["vuln_priorities"]["results"][0]["cve"] == "CVE-2021-44228"
