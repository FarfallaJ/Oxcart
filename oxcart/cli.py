"""Command line for Oxcart: investigate a target end-to-end."""
from __future__ import annotations

import argparse
import json
import sys

from .investigate import investigate
from .report import render_markdown


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="oxcart",
        description="All-source CTI fusion: one target -> one intelligence product.")
    p.add_argument("target", help="URL, domain, IPv4, or file hash")
    p.add_argument("--format", default="markdown", choices=["markdown", "json"])
    p.add_argument("--screenshot", action="store_true",
                   help="Capture a headless screenshot (Pathfinder browser render).")
    p.add_argument("--passive-only", action="store_true", dest="passive_only",
                   help="Never contact the target from this machine.")
    p.add_argument("--hunt", default="auto", choices=["auto", "always", "never"],
                   help="Infrastructure hunt: auto (only if malicious/suspicious), "
                        "always, or never.")
    p.add_argument("--shodan-budget", type=int, default=None, dest="shodan_budget")
    p.add_argument("--no-brief", action="store_true")
    p.add_argument("--no-detections", action="store_true")
    return p


def main(argv=None, runner=investigate) -> int:
    args = _build_parser().parse_args(argv)
    hunt = {"auto": "auto", "always": True, "never": False}[args.hunt]
    report = runner(
        args.target, screenshot=args.screenshot, hunt=hunt,
        passive_only=args.passive_only,
        shodan_budget=args.shodan_budget,
        include_brief=not args.no_brief,
        include_detections=not args.no_detections,
    )
    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(render_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
