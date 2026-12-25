# Vigil — Threat Detection Engine

A lightweight, real-time **Threat Detection Engine (mini-SIEM)** built with Python, FastAPI, SQLite, declarative YAML rules, stateful correlation, Threat Intelligence enrichment, and a live investigation dashboard.

Vigil implements the full 5-stage detection engineering pipeline out of the box with zero heavy infrastructure required:

```text
1. COLLECT   ──▶  2. ANALYZE   ──▶  3. DETECT         ──▶  4. ALERT         ──▶  5. INVESTIGATE
auth.log           Parse &          YAML signatures,       Deduplication,        Live dashboard,
Nginx/Apache       normalize,       thresholds,            risk score (0-100),   visual timeline,
Endpoint JSON      IOC intel        sequence correlation   SSE & webhooks,       notes, playbooks &
Zeek conn.log      enrichment       & anomaly spikes       Prometheus /metrics   JSON report export
```

## Key Features

- **Multi-source Log Collection & Auto-Detection** — Parses Linux `auth.log` (SSH/sudo/account events), Nginx/Apache Combined access logs (with double URL decoding), Windows/EDR/Sysmon JSON events, and Zeek `conn.log` (both TSV and JSON).
- **Declarative YAML Rules (`rules/`)** — 14 built-in Sigma-inspired rules mapped to **MITRE ATT&CK** techniques, supporting hot-reload, enable/disable toggles, live validation, and custom rule authoring from the UI.
- **Stateful Correlation & Behavioral Analytics** — Sliding-window threshold aggregation (brute force, port scans, C2 beacons), multi-stage ordered sequence correlation (*Failed SSH → Successful Login*, *HTTP Recon → Web Exploitation*), and per-IP event-rate anomaly detection.
- **Threat Intelligence Enrichment** — Local indexed matcher supporting exact IPs, CIDR ranges, domains (including subdomains), and SHA-256 hashes, pre-loaded with safe RFC 5737 / RFC 2606 demo indicators.
- **Alert Deduplication & Explainable Risk Scoring** — Repeated matches fold into existing open alerts within a configurable window. Each alert computes a transparent `0–100` risk score citing severity, correlation, IOC confidence, privileged account targeting, critical assets, and hit frequency.
- **Real-Time Investigation Dashboard** — Dark SOC web UI with Server-Sent Events (SSE) live updates, SVG alerts-over-time chart, threat-type breakdown, MITRE coverage, Log Explorer, Threat Intel CRUD, raw log ingestor, and a slide-over **Investigation Timeline** drawer with analyst notes and JSON incident report export.
- **Built-in Attack Simulator** — Seeds a multi-stage demo dataset on first boot and lets you replay attack scenarios (`ssh_compromise`, `web_intrusion`, `malware_c2`, `port_scan`) from the UI or CLI.
- **Observability & Integrations** — Exposes Prometheus `/metrics`, optional Slack/Discord/JSON webhooks, and a Docker Compose `observability` profile pairing Vigil with Prometheus and Grafana.

## Quickstart

### Option 1: Local Python

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
pip install --no-deps .

vigil serve
```

Open `http://127.0.0.1:8000` in your browser. Vigil auto-seeds a realistic multi-stage dataset on an empty database (pass `--no-seed` to start blank, or `--simulate-live` to stream background events).

### Option 2: Docker Compose

```bash
# Core engine + dashboard
docker compose up --build

# Optional: include Prometheus (:9090) and Grafana (:3000)
docker compose --profile observability up --build
```

## CLI Usage

```bash
# Start API + dashboard
vigil serve --host 127.0.0.1 --port 8000

# Ingest bundled sample log files
vigil ingest samples/auth.log samples/access.log samples/endpoint_events.jsonl samples/zeek_conn.log

# Validate all YAML rules (used in CI)
vigil validate-rules --rules-dir rules

# Trigger a synthetic attack scenario
vigil simulate ssh_compromise
```

## Writing a Detection Rule

Create a `.yml` file in `rules/` (or add it via **Rules → + New Rule** in the dashboard):

```yaml
id: ssh_compromised_account
title: Potential SSH Account Compromise
description: Failed SSH auth attempts followed by a successful login from the same IP.
severity: critical
category: Brute Force
rule_type: sequence
source_types: [auth_log]
mitre_attack: [T1110.001, T1078]
window_seconds: 300
group_by: [src_ip, host]
steps:
  - name: Failed SSH Auth
    match:
      action:
        in: [ssh_login, ssh_invalid_user]
      outcome: failure
  - name: Successful SSH Login
    match:
      action: ssh_login
      outcome: success
```

Supported `rule_type` values: `single`, `threshold`, `sequence`, and `anomaly`.

## API Overview

Interactive OpenAPI documentation is available at `/docs`.

| Endpoint | Description |
| --- | --- |
| `GET /api/health` | Engine health and rule load status |
| `GET /api/dashboard?hours=24` | KPIs, time-series buckets, categories, top IPs, MITRE hits |
| `GET /api/stream` | Server-Sent Events (SSE) real-time feed |
| `POST /api/events` | Ingest a canonical `NormalizedEvent` |
| `POST /api/events/raw` | Parse and ingest raw log lines (`auto` or explicit source type) |
| `GET /api/events` | Search and filter normalized events |
| `GET /api/alerts` | List and filter alerts |
| `GET /api/alerts/{id}` | Full alert detail with chronological investigation timeline |
| `PATCH /api/alerts/{id}` | Update triage status or append analyst notes |
| `GET /api/alerts/{id}/report` | Download incident JSON report |
| `GET/POST /api/rules` | List or create custom YAML rules |
| `POST /api/rules/reload` | Hot-reload rules from disk |
| `GET/POST/DELETE /api/intel` | Manage Threat Intel IOCs |
| `POST /api/simulate` | Replay synthetic attack scenarios |
| `GET /metrics` | Prometheus metrics exposition |

## Configuration

Copy `.env.example` to `.env` or set environment variables directly:

| Variable | Default | Purpose |
| --- | --- | --- |
| `VIGIL_HOST` / `VIGIL_PORT` | `127.0.0.1` / `8000` | Server bind address |
| `VIGIL_DB_PATH` | `data/vigil.db` | SQLite database file (WAL mode) |
| `VIGIL_RULES_DIR` | `rules` | Directory containing YAML detection rules |
| `VIGIL_INTEL_DIR` | `threat_intel` | Seed JSON/CSV Threat Intel feeds |
| `VIGIL_DEDUP_WINDOW_SECONDS` | `300` | Alert deduplication window |
| `VIGIL_WEBHOOK_URL` | *(empty)* | Optional JSON / Slack / Discord webhook URL |
| `VIGIL_WEBHOOK_FORMAT` | `json` | `json`, `slack`, or `discord` |
| `VIGIL_WEBHOOK_MIN_SEVERITY` | `high` | Minimum severity dispatched to webhooks |
| `VIGIL_AUTO_SEED` | `true` | Seed demo dataset when starting with an empty DB |

## Testing & Linting

```bash
ruff check vigil tests
vigil validate-rules --rules-dir rules
pytest -v
```

> **Safety Note:** All bundled sample logs, attack scenarios, and Threat Intel indicators strictly use RFC 5737 TEST-NET IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 1918 private addresses, RFC 2606 example domains, and synthetic SHA-256 hashes.

## License

MIT — see [LICENSE](LICENSE).
