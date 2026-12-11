"""Render an Oxcart report dict to a human / portfolio-facing Markdown brief."""
from __future__ import annotations

_VERDICT_BADGE = {
    "MALICIOUS": "🔴 MALICIOUS",
    "SUSPICIOUS": "🟠 SUSPICIOUS",
    "LIKELY-BENIGN": "🟢 LIKELY-BENIGN",
    "INCONCLUSIVE": "⚪ INCONCLUSIVE",
}


def _indicator_rows(assessments: list[dict]) -> str:
    if not assessments:
        return "_No indicators enriched._\n"
    lines = ["| Indicator | Type | Verdict | Risk | Tags |",
             "|---|---|---|---|---|"]
    for a in assessments:
        tags = ", ".join((a.get("tags") or [])[:4])
        lines.append(f"| `{a.get('ioc','')}` | {a.get('ioc_type','')} | "
                     f"{a.get('verdict','')} | {a.get('risk_score','')} | {tags} |")
    return "\n".join(lines) + "\n"


def _rules_text(rules) -> str:
    """Station returns each rule type as a list of rule strings; accept a single
    string too. Join list items with a blank line, skipping empty ones."""
    if isinstance(rules, (list, tuple)):
        return "\n\n".join(r.strip() for r in rules if isinstance(r, str) and r.strip())
    return rules if isinstance(rules, str) else ""


def _contact_text(tc) -> str:
    if not isinstance(tc, dict):
        return "unknown"
    if tc.get("contacted") is True:
        return f"yes, via {tc.get('via') or 'unknown egress'}"
    if tc.get("contacted") is False:
        why = tc.get("note") or tc.get("mode")
        return f"no ({why})" if why else "no"
    return f"unknown ({tc.get('note') or 'not reported'})"


def render_markdown(report: dict) -> str:
    v = report.get("verdict", "INCONCLUSIVE")
    out: list[str] = []
    out.append(f"# Oxcart Investigation — `{report.get('target','')}`\n")
    out.append(f"**Verdict:** {_VERDICT_BADGE.get(v, v)}  ")
    if report.get("verdict_note"):
        out.append(f"**Verdict note:** {report['verdict_note']}  ")
    out.append(f"**Target contacted:** {_contact_text(report.get('target_contact'))}  ")
    out.append(f"**Target type:** {report.get('target_type','')}  ")
    out.append(f"**Generated:** {report.get('generated','')}\n")
    out.append(f"> {report.get('summary','')}\n")

    pf = report.get("pathfinder")
    if pf:
        out.append("## Page analysis (Pathfinder)\n")
        if pf.get("score") is None and pf.get("score_note"):
            out.append(f"- Verdict: **{pf.get('verdict')}** ({pf['score_note']})")
        else:
            out.append(f"- Verdict: **{pf.get('verdict')}** ({pf.get('score')}/100)")
        ra = pf.get("reachability") or {}
        if ra.get("status") and ra["status"] != "reachable":
            out.append(f"- Reachability: **{ra['status']}**"
                       + (f" — {ra['reason']}" if ra.get("reason") else ""))
            dns = ra.get("dns") or {}
            reg = ra.get("registration") or {}
            if dns.get("rcode") or reg.get("status"):
                out.append(f"- DNS: {dns.get('rcode') or 'n/a'}; A: "
                           f"{', '.join(dns.get('a') or []) or 'none'}; RDAP status: "
                           f"{', '.join(reg.get('status') or []) or 'n/a'}")
            for f in ra.get("findings") or []:
                out.append(f"- Finding ({f.get('severity')}): {f.get('detail')}")
        if pf.get("final_url"):
            out.append(f"- Landing URL: `{pf.get('final_url')}`")
        bp = pf.get("bot_protection")
        if bp and bp.get("detected"):
            out.append(f"- Bot protection: {bp.get('vendor_name')} "
                       f"(content analyzed: {bp.get('content_analyzed')})")
        if pf.get("summary"):
            out.append(f"- {pf['summary']}")
        out.append("")

    if report.get("screenshot"):
        out.append(f"**Screenshot:** {report['screenshot']}\n")

    out.append("## Indicators\n")
    out.append(f"Peak risk: **{report.get('peak_risk',0)}/100**\n")
    out.append(_indicator_rows(report.get("indicators", [])))

    c2 = report.get("c2")
    if c2:
        out.append("\n## C2 infrastructure (hash to C2)\n")
        out.append((c2.get("markdown") or "_No C2 table._").strip() + "\n")

    hunts = report.get("c2_hunts") or []
    infra = report.get("infrastructure")
    out.append("\n## Infrastructure\n")
    if hunts:
        for h in hunts:
            pv = h.get("provenance") or {}
            cl = h.get("cluster") or {}
            out.append(f"### Hunt from C2 `{h.get('seed')}` "
                       f"({pv.get('c2_confidence')}, {pv.get('c2_status')})\n")
            out.append(f"{len(cl.get('nodes', []))} node(s), {len(cl.get('edges', []))} "
                       f"edge(s). Seeded from sample `{pv.get('sample')}`.\n")
            if h.get("budget_exhausted"):
                out.append("> ⚠️ Shodan budget exhausted before the hunt completed.\n")
            fence = "mermaid" if h.get("format", "mermaid") == "mermaid" else ""
            out.append(f"```{fence}\n{h.get('graph','')}\n```\n")
    elif infra:
        cluster = infra.get("cluster", {})
        nodes = cluster.get("nodes", [])
        edges = cluster.get("edges", [])
        refused = sum(1 for e in edges if e.get("refused"))
        out.append(f"{len(nodes)} node(s), {len(edges)} edge(s); "
                   f"{refused} edge(s) refused as shared infrastructure.\n")
        if infra.get("budget_exhausted"):
            out.append("> ⚠️ Shodan budget exhausted before the hunt completed.\n")
        fmt = infra.get("format", "mermaid")
        fence = "mermaid" if fmt == "mermaid" else ""
        out.append(f"```{fence}\n{infra.get('graph','')}\n```\n")
    else:
        out.append(f"_Not hunted: {report.get('hunt_skipped_reason') or 'n/a'}._\n")

    attack = report.get("attack") or {}
    techs = attack.get("techniques") or []
    if techs:
        out.append("\n## MITRE ATT&CK\n")
        out.append("| Tactic | Technique | Name |")
        out.append("|---|---|---|")
        for t in techs:
            out.append(f"| {t.get('tactic','')} | `{t.get('technique_id','')}` | {t.get('name','')} |")
        out.append("\n_An ATT&CK Navigator layer (JSON) is available in the structured "
                   "`attack.navigator_layer` field._\n")

    vp = report.get("vuln_priorities") or {}
    vp_md = vp.get("markdown")
    if vp_md:
        summ = vp.get("summary") or {}
        out.append("")
        out.append(vp_md.rstrip())
        out.append("")

    brief = report.get("brief")
    if brief and brief.get("markdown"):
        out.append("\n## Threat brief\n")
        out.append(brief["markdown"].strip() + "\n")

    det = report.get("detections")
    if det and any(_rules_text(det.get(k)) for k in ("sigma", "yara", "suricata")):
        out.append("\n## Draft detections\n")
        for kind in ("sigma", "yara", "suricata"):
            body = _rules_text(det.get(kind))
            if body:
                lang = "yaml" if kind == "sigma" else kind
                out.append(f"### {kind.title()}\n```{lang}\n{body.strip()}\n```\n")

    steps = ', '.join(report.get('steps_run', [])) or 'none'
    q = report.get("quota") or {}
    if q.get("line"):
        out.append(f"\n---\n_Quota: {q['line']} · steps: {steps}_")
        sk = q.get("skipped_sources") or []
        if sk:
            out.append("\n_Skipped (budget spent): " + "; ".join(
                f"{x['source']} ({x.get('skipped_lookups', '?')} lookups)" for x in sk) + "_")
    else:
        out.append(f"\n---\n_Shodan used {report.get('shodan_used',0)}/"
                   f"{report.get('shodan_budget',0)} · steps: {steps}_")
    if report.get("errors"):
        out.append("\n_Degraded steps: " + "; ".join(report["errors"]) + "_")
    return "\n".join(out)
