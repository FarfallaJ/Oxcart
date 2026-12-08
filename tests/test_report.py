from oxcart.report import render_markdown


def _report():
    return {
        "target": "evil.tld", "target_type": "domain", "verdict": "MALICIOUS",
        "generated": "2026-12-06 10:00 UTC", "summary": "MALICIOUS — evil.tld",
        "screenshot": "/s/evil.png",
        "pathfinder": {"verdict": "phishing", "score": 80, "final_url": "https://evil.tld",
                       "bot_protection": None, "summary": "PHISHING (80/100)"},
        "indicators": [{"ioc": "evil.tld", "ioc_type": "domain",
                        "verdict": "malicious", "risk_score": 90, "tags": ["actor:x"]}],
        "peak_risk": 90,
        "infrastructure": {"cluster": {"nodes": [{"indicator": "evil.tld", "role": "seed"},
                           {"indicator": "5.6.7.8"}], "edges": [
                           {"src": "evil.tld", "dst": "5.6.7.8", "pivot": "favicon"},
                           {"src": "evil.tld", "dst": "1.1.1.1", "refused": True}]},
                           "graph": "graph LR\n a-->b", "format": "mermaid",
                           "shodan_used": 3, "budget_exhausted": False},
        "hunt_performed": True, "hunt_skipped_reason": None,
        "brief": {"markdown": "## Brief\nThreat actor X"},
        "detections": {"sigma": "title: evil", "yara": "rule e {}", "suricata": "alert tcp"},
        "shodan_used": 3, "shodan_budget": 25, "steps_run": ["pathfinder", "station", "grayfox"],
        "errors": [],
    }


def test_render_has_all_sections():
    md = render_markdown(_report())
    assert "# Oxcart Investigation" in md
    assert "MALICIOUS" in md
    assert "## Indicators" in md and "| `evil.tld` |" in md
    assert "```mermaid" in md and "graph LR" in md
    assert "1 edge(s) refused" in md
    assert "## Threat brief" in md and "Threat actor X" in md
    assert "### Sigma" in md and "### Yara" in md and "### Suricata" in md
    assert "Shodan used 3/25" in md


def test_render_no_hunt():
    r = _report()
    r["infrastructure"] = None
    r["hunt_performed"] = False
    r["hunt_skipped_reason"] = "clean/inconclusive — not escalated"
    md = render_markdown(r)
    assert "Not hunted" in md


def test_render_includes_attack_table():
    from oxcart.report import render_markdown
    r = {"target": "x", "target_type": "ipv4", "verdict": "MALICIOUS",
         "generated": "now", "summary": "s", "indicators": [], "peak_risk": 0,
         "infrastructure": None, "hunt_performed": False, "hunt_skipped_reason": "x",
         "shodan_used": 0, "shodan_budget": 25, "steps_run": [], "errors": [],
         "pathfinder": None, "screenshot": None,
         "attack": {"techniques": [{"tactic": "Command and Control",
                    "technique_id": "T1071", "name": "Application Layer Protocol"}],
                    "navigator_layer": {"domain": "enterprise-attack"}}}
    md = render_markdown(r)
    assert "## MITRE ATT&CK" in md and "T1071" in md and "Navigator layer" in md


def test_render_includes_vuln_priorities():
    from oxcart.report import render_markdown
    r = {"target": "x", "target_type": "ipv4", "verdict": "MALICIOUS",
         "generated": "now", "summary": "s", "indicators": [], "peak_risk": 0,
         "infrastructure": None, "hunt_performed": False, "hunt_skipped_reason": "x",
         "shodan_used": 0, "shodan_budget": 25, "steps_run": [], "errors": [],
         "pathfinder": None, "screenshot": None, "attack": None,
         "vuln_priorities": {"summary": {"P1": 1},
            "markdown": "## Vulnerability Prioritisation (SSVC-style)\n\n| CVE | Tier |\n|---|---|\n| `CVE-2021-44228` | **P1** |\n"}}
    md = render_markdown(r)
    assert "Vulnerability Prioritisation" in md and "CVE-2021-44228" in md


def test_render_list_shaped_station_detections():
    # Station's triage returns each rule type as a list of rule strings.
    r = _report()
    r["detections"] = {
        "sigma": ["title: rule one\nlevel: low", "title: rule two\nlevel: high"],
        "sigma_correlation": [],
        "yara": [],
        "suricata": ['alert http any any -> any any (msg:"x"; sid:1;)', ""],
    }
    md = render_markdown(r)
    assert "## Draft detections" in md
    assert "title: rule one" in md and "title: rule two" in md
    assert "title: rule one\nlevel: low\n\ntitle: rule two" in md
    assert "### Suricata" in md and "### Yara" not in md


def test_render_skips_all_empty_detection_lists():
    r = _report()
    r["detections"] = {"sigma": [], "yara": [], "suricata": [""]}
    assert "## Draft detections" not in render_markdown(r)
