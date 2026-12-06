# Oxcart — Cowork / Claude Desktop plugin

One MCP tool, `investigate`, that fuses Pathfinder + Station + Gray Fox into a
single intelligence product.

## Tool

`investigate(target, screenshot=False, hunt="auto", include_brief=True, include_detections=True, as_markdown=False)`
— target is a URL, domain, IPv4, or file hash. Returns overall verdict + summary,
Pathfinder page analysis + screenshot, Station-enriched indicators, and (when the
target is malicious/suspicious) a Gray Fox infrastructure cluster as a Mermaid
graph with shared-CDN pivots refused, plus optional threat brief and draft
Sigma/YARA/Suricata detections. `hunt`: `auto` (escalate only if bad), `always`,
`never`. `as_markdown=True` returns a ready-to-read report.

## Install

Oxcart composes the other three tools, so install it into the SAME Python that
runs the Pathfinder / Station / Gray Fox connectors:

```bash
<that python>.exe -m pip install -e ".[mcp]"
```

## Configuration

The committed `.mcp.json` is a portable template. The installed connector launches
with an absolute Python path and points each composed tool at its `.env`:

```json
{
  "mcpServers": {
    "oxcart": {
      "command": "C:\\\\Users\\\\<you>\\\\AppData\\\\Local\\\\Programs\\\\Python\\\\Python312\\\\python.exe",
      "args": ["-m", "oxcart.mcp_server"],
      "env": {
        "PATHFINDER_ENV": "F:\\\\Claude_Projects\\\\pathfinder\\\\.env",
        "IOC_ENRICH_ENV": "F:\\\\Claude_Projects\\\\cti-ioc-enrichment\\\\.env",
        "GRAYFOX_ENV": "F:\\\\Claude_Projects\\\\grayfox\\\\.env"
      }
    }
  }
}
```

Oxcart itself needs no keys — each composed tool reads the shared keys in place
from those `.env` files. Optional tuning: `OXCART_SHODAN_BUDGET`,
`OXCART_ENRICH_BUDGET`, `OXCART_MAX_RESULTS`.
