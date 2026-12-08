# Contributing

Thanks for your interest. Oxcart is the thin fusion layer over three
independent, bring-your-own-keys CTI tools.

## Setup

```bash
# Oxcart composes the sibling tools; install them into the same environment
pip install "git+https://github.com/FarfallaJ/cti-ioc-enrichment.git" \
            "git+https://github.com/FarfallaJ/pathfinder.git" \
            "git+https://github.com/FarfallaJ/Gray-Fox.git"
pip install -e ".[dev]"
python -m pytest        # every tool call is faked — no keys or network required
```

## How the code is laid out

- `oxcart/bridges.py` — thin, lazily imported adapters to Pathfinder, Station
  and Gray Fox. Each raises `ToolUnavailable` if its package is missing.
- `oxcart/investigate.py` — the pipeline. Every external call is an injectable
  seam (`detect_fn`, `analyze_fn`, `triage_fn`, `hunt_fn`), so tests pass fakes.
- `oxcart/report.py` — renders the fused report dict to Markdown.

## Rules

- **Dependency direction is one-way.** Oxcart depends on the three tools; they
  must never import Oxcart. Logic that belongs to one tool goes in that tool's
  repo, not here.
- **Never commit API keys.** Oxcart needs none; the tools read keys from their
  own gitignored `.env`. See [SECURITY.md](SECURITY.md).
- **Degrade, don't crash.** A failing stage is recorded in the report's
  `errors` and the investigation carries on.
- **Respect the credit gate.** Don't spend Shodan queries on a target that
  didn't come back malicious or suspicious unless the caller asked
  (`hunt="always"`).
- Run `python -m pytest` before opening a PR.
