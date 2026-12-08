> **Illustrative sample, generated offline from test fixtures.**
> Produced by [`generate_sample.py`](generate_sample.py) with Pathfinder,
> Station and Gray Fox replaced by fakes. All indicators are
> documentation-reserved (`.example`, 192.0.2.0/24, 203.0.113.0/24): they
> are not real infrastructure and are not attributed to any actor.

# Oxcart Investigation — `https://login-portal.example/signin`

**Verdict:** 🔴 MALICIOUS  
**Target type:** url  
**Generated:** 2026-12-08 00:00 UTC (sample)

> MALICIOUS — https://login-portal.example/signin; Pathfinder: phishing (82/100); peak IOC risk 74/100; 3 related infrastructure node(s)

## Page analysis (Pathfinder)

- Verdict: **phishing** (82/100)
- Landing URL: `https://login-portal.example/signin`
- PHISHING (82/100): credential form posts off-domain; brand keywords on a newly registered domain

## Indicators

Peak risk: **74/100**

| Indicator | Type | Verdict | Risk | Tags |
|---|---|---|---|---|
| `https://login-portal.example/signin` | url | malicious | 74 | phishing, credential-harvest |
| `192.0.2.10` | ipv4 | malicious | 71 | T1566.002 |
| `login-portal.example` | domain | suspicious | 48 | newly-registered |


## Infrastructure

4 node(s), 3 edge(s); 1 edge(s) refused as shared infrastructure.

```mermaid
graph LR
  n0["login-portal.example (seed)"]
  class n0 seed;
  n1["portal-sync.example"]
  n2["192.0.2.10<br/>(malicious)"]
  class n2 malicious;
  n3["203.0.113.50<br/>(benign)"]
  n0 -->|cert| n1
  n0 -->|pdns| n2
  n0 -->|pdns| n3
  classDef seed fill:#cfe2f3,stroke:#3b78c3;
  classDef malicious fill:#f4c7c3,stroke:#c0392b;
```


## MITRE ATT&CK

| Tactic | Technique | Name |
|---|---|---|
| Initial Access | `T1566.002` | Phishing: Spearphishing Link |
| Resource Development | `T1583.001` | Acquire Infrastructure: Domains |

_An ATT&CK Navigator layer (JSON) is available in the structured `attack.navigator_layer` field._


## Threat brief

### BLUF
`login-portal.example` hosts a credential-harvesting page and resolves to `192.0.2.10`. Treat the URL as malicious; validate the IP before blocking.

### Recommended actions
- Search proxy and mail logs for the URL and domain.
- Validate, then block, the domain at the mail gateway and proxy.


## Draft detections

### Sigma
```yaml
# DRAFT - illustrative sample generated offline; not for deployment
title: Access to sample phishing domain login-portal.example
status: experimental
logsource:
  category: proxy
detection:
  selection:
    cs-host: login-portal.example
  condition: selection
level: high
```

### Suricata
```suricata
# DRAFT - illustrative sample generated offline; not for deployment
alert dns any any -> any any (msg:"Sample phishing domain login-portal.example"; dns.query; content:"login-portal.example"; nocase; sid:9000001; rev:1;)
```


---
_Shodan used 4/25 · steps: pathfinder, station, grayfox_
