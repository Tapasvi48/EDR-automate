# EDR automation & External ASM

This repository holds two separate products. They share nothing at runtime — each has its own code folder, its own
database, its own Docker image and its own documentation.

| Product | What it does | Code | Port | Documentation |
|---|---|---|---|---|
| **EDR Asset Console** | CrowdStrike Falcon fleet health, asset inventory and LOB reconciliation, coverage gaps, vulnerabilities, AI SOC, Splunk / Falcon MCP | `app/` (API), `frontend/` (UI), `tests/` | 8765 | [docs/edr-console/README.md](docs/edr-console/README.md) · [deployment](docs/edr-console/deployment.md) |
| **Aether External ASM** | External attack-surface monitoring: discovery, port/service/vulnerability scanning, remote scanners, events and alerts | `easm/` | 8770 | [easm/README.md](easm/README.md) · [deployment](easm/docs/deployment.md) |

## Get only the code you need

A sparse checkout downloads and shows one product's folders. The small root files (`README.md`, `Dockerfile`,
`requirements.txt`, …) always come along.

**External ASM only**

```bash
git clone --filter=blob:none --sparse https://github.com/Tapasvi48/EDR-automate.git
cd EDR-automate
git sparse-checkout set easm .github
```

**EDR Asset Console only**

```bash
git clone --filter=blob:none --sparse https://github.com/Tapasvi48/EDR-automate.git
cd EDR-automate
git sparse-checkout set app frontend tests scripts docs/edr-console
```

Switch an existing checkout: `git sparse-checkout set <folders>`. Everything again: `git sparse-checkout disable`.
`git pull` then only updates the folders you have.

**No source at all** — External ASM ships as images:

```bash
docker pull tapasvi1/aether-console:latest      # the ASM console (no scan tools; scans run on scanners)
docker pull tapasvi1/aether-scanner:latest      # a scan worker
```

See [easm/docs/deployment.md](easm/docs/deployment.md) for running them.

## Quick start

**EDR Asset Console**

```bash
./run.sh                                      # http://127.0.0.1:8765  (./run.sh --demo for sample data)
docker compose up -d --build                  # or in Docker
```

**External ASM**

```bash
./easm/run.sh                                 # http://127.0.0.1:8770 (needs Python 3.11+, nmap for real scans)
docker compose -f easm/docker-compose.yml up -d --build   # full local image: console + every scan tool
```

## Layout

```
app/, frontend/, tests/, scripts/   EDR Asset Console (Dockerfile, docker-compose.yml, requirements.txt, run.sh at the root)
docs/edr-console/                   EDR documentation
easm/                               External ASM — code, static UI, tests, docs, Dockerfile, deploy/ compose files
.github/workflows/easm-tests.yml    EASM unit tests on every push touching easm/
```
