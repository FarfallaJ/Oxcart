import json
from oxcart import cli


def fake_runner(target, **kw):
    return {"target": target, "verdict": "MALICIOUS", "target_type": "domain",
            "generated": "now", "summary": "s", "indicators": [], "peak_risk": 0,
            "infrastructure": None, "hunt_performed": False,
            "hunt_skipped_reason": "x", "shodan_used": 0, "shodan_budget": 25,
            "steps_run": [], "errors": [], "pathfinder": None, "screenshot": None}


def test_cli_json(capsys):
    rc = cli.main(["evil.tld", "--format", "json"], runner=fake_runner)
    out = capsys.readouterr().out
    assert rc == 0 and json.loads(out)["verdict"] == "MALICIOUS"


def test_cli_markdown(capsys):
    rc = cli.main(["evil.tld"], runner=fake_runner)
    out = capsys.readouterr().out
    assert rc == 0 and "# Oxcart Investigation" in out


def test_cli_passes_hunt_flag():
    seen = {}

    def runner(target, **kw):
        seen.update(kw)
        return fake_runner(target, **kw)

    cli.main(["evil.tld", "--hunt", "never"], runner=runner)
    assert seen["hunt"] is False
