# Security

## API keys

Oxcart itself needs **no** API keys and never stores any. It composes
[Pathfinder](https://github.com/FarfallaJ/pathfinder),
[Station](https://github.com/FarfallaJ/cti-ioc-enrichment) and
[Gray Fox](https://github.com/FarfallaJ/Gray-Fox), and each of those reads your
own keys (bring your own) in place from its local `.env`:

| Variable | Points at |
|---|---|
| `PATHFINDER_ENV` | Pathfinder's `.env` |
| `IOC_ENRICH_ENV` | Station's `.env` (the shared Shodan / VirusTotal / OTX / GreyNoise keys) |
| `GRAYFOX_ENV` | Gray Fox's `.env` (optional extras such as Validin / HackerTarget) |

Nothing is copied out of those files into this repo. `.env` is listed in
`.gitignore` and must never be committed; [`.env.example`](.env.example) is the
safe template and holds only optional budget settings.

## Credit and contact discipline

A clean or inconclusive target stops after enrichment and spends no Shodan
credits. The infrastructure hunt is delegated to Gray Fox, which is passive by
default; Oxcart never requests an active probe.

## GitHub Actions

The CI workflow runs the test suite, which fakes every Pathfinder / Station /
Gray Fox call and needs **no keys**. If you add a job that runs live
investigations, store each key as a GitHub Actions **secret** (repo Settings →
Secrets and variables → Actions) and expose it through the job's `env:` —
never paste a key into a workflow file.

## Rotating keys

If a key is ever exposed (committed, shared, or stored in a synced document),
treat it as compromised and regenerate it on the provider's site.

## Reporting a vulnerability

This is a personal portfolio project. For a non-sensitive bug, open a GitHub
issue — never include live keys or real indicators from an investigation. For
anything that should stay private, use the **Report a vulnerability** button
under the repository's **Security** tab (a private GitHub security advisory)
instead of a public issue.
