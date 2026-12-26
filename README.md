<p align="center">
  <img src="docs/assets/vigil-banner.jpg" alt="Vigil Threat Detection Engine Banner" width="100%" />
</p>

<h1 align="center">Vigil TDE</h1>

<p align="center">
  <strong>Turn raw security telemetry into correlated, actionable intelligence.</strong><br/>
  A lightweight, real-time <strong>Threat Detection Engine (mini-SIEM)</strong> with declarative YAML rules, stateful correlation, DNS entropy analytics, Threat Intelligence enrichment, and a live dark-mode SOC dashboard.
</p>

<p align="center">
  <a href="https://github.com/techmelify/vigil-tde/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/techmelify/vigil-tde/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-3776ab?style=flat-square&logo=python&logoColor=white" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/FastAPI-0.115%2B-009688?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/rules-16%20MITRE--mapped-e53935?style=flat-square" alt="16 MITRE-mapped YAML rules" />
  <img src="https://img.shields.io/badge/docker-ready-2496ed?style=flat-square&logo=docker&logoColor=white" alt="Docker Ready" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" alt="MIT License" /></a>
</p>

---

## Screenshots

### Overview Dashboard
![Vigil TDE Overview Dashboard](docs/screenshots/dashboard-overview.png)

### Investigation Timeline & Triage Drawer
![Investigation Timeline Drawer](docs/screenshots/investigation-timeline.png)

| Detection Rules Catalog (16 YAML Rules) | Threat Intelligence IOC Feed |
| :---: | :---: |
| ![Detection Rules Catalog](docs/screenshots/rules-catalog.png) | ![Threat Intelligence IOC Feed](docs/screenshots/threat-intel.png) |

---

## 5-Stage Pipeline

```mermaid
flowchart LR
    A["1. COLLECT<br/>auth.log · Nginx · Zeek<br/>Wazuh · Endpoint JSON"] -->
    B["2. ANALYZE<br/>Normalize · IOC Intel<br/>DNS Entropy · Obfuscation"] -->
    C["3. DETECT<br/>YAML Signatures · Thresholds<br/>Sequences · Anomalies"] -->
    D["4. ALERT<br/>Dedup · Risk Score (0-100)<br/>Webhooks · ELK · Metrics"] -->
    E["5. INVESTIGATE<br/>Live SSE Dashboard<br/>Timeline · Notes · Export"]
```

For the full sequence diagram and module breakdown, see **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

---

## Key Features

| Capability | What Vigil Does |
| --- | --- |
| **Multi-Source Parsing** | Auto-detects Linux `auth.log` (SSH/`sudo`/accounts), Nginx/Apache Combined access logs (double URL-decoded), Windows/EDR/Sysmon JSON, **Zeek `conn.log`** (TSV & JSON), and **Wazuh `alerts.json`**. |
| **Declarative YAML Rules** | **16** built-in Sigma-inspired rules mapped to **MITRE ATT&CK** techniques — hot-reloadable, toggleable from the UI, with live YAML validation and authoring. |
| **Stateful Correlation** | Sliding-window thresholds (brute force, port scans, C2 beacons) and multi-stage distinct-event sequences (*Failed SSH → Success*, *HTTP Recon → Exploitation*). |
| **Behavioral Analytics** | Per-IP event-rate anomaly spikes, **DNS Shannon entropy** tunneling detection, command-line obfuscation scoring, and multi-host user lateral-movement hints. |
| **Threat Intel Enrichment** | In-memory indexed matcher for **IP, CIDR, domain (with subdomains), and SHA-256 hashes**, pre-loaded with safe RFC 5737 / RFC 2606 demo indicators + full CRUD UI. |
| **Explainable Risk Scoring** | Transparent `0–100` score citing base severity, correlation, IOC confidence, privileged accounts, critical assets, and hit frequency — plus alert deduplication. |
| **Investigation Workflow** | Slide-over drawer with chronological timeline (raw + normalized logs), response playbooks, false-positive guidance, triage status (`open` / `investigating` / `resolved` / `false_positive`), analyst notes, and **JSON incident report export**. |
| **Real-Time Dark SOC UI** | Zero-build Vanilla ES modules + custom SVG charts (**Alerts Over Time**, **Severity Donut**, live **5-stage pipeline ribbon**), SSE streaming, and keyboard shortcuts (`1–6` switch views, `/` search, `Esc` close). |
| **Observability & ELK** | Prometheus `GET /metrics`, ready-to-import **Grafana** dashboard (`config/grafana-dashboard.json`), optional **Elasticsearch** alert shipper (`VIGIL_ELASTICSEARCH_URL`), and **Slack / Discord / JSON** webhooks. |

---

## Quickstart

### Option 1 — Local Python (3.11+)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
pip install --no-deps .

vigil serve
```

Open **http://127.0.0.1:8000** for the live dashboard, **http://127.0.0.1:8000/docs** for interactive OpenAPI docs, or **http://127.0.0.1:8000/metrics** for Prometheus metrics.

Vigil auto-seeds a realistic multi-stage dataset on an empty database (pass `--no-seed` for a clean start, or `--simulate-live` to stream background events).

### Option 2 — Docker Compose

```bash
# Core engine + dashboard
docker compose up --build

# Full observability stack (Vigil + Prometheus :9090 + Grafana :3000)
docker compose --profile observability up --build
```

---

## CLI Cheat Sheet

```bash
# Start API + live dashboard
vigil serve --host 127.0.0.1 --port 8000

# Ingest bundled sample logs (auth, web, endpoint, Zeek, Wazuh)
vigil ingest samples/auth.log samples/access.log samples/endpoint_events.jsonl samples/zeek_conn.log samples/wazuh_alerts.json

# Continuously tail a live Linux log file
vigil tail /var/log/auth.log --source-type auth_log

# Replay a synthetic multi-stage attack scenario
vigil simulate ssh_compromise   # or: web_intrusion | malware_c2 | port_scan | dns_tunnel | all

# Validate all YAML detection rules (also runs in CI)
vigil validate-rules --rules-dir rules
```

---

## Writing Custom Rules

Drop any `.yml` file into `rules/` or click **Rules → + New Rule** in the dashboard:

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
      action: { in: [ssh_login, ssh_invalid_user] }
      outcome: failure
  - name: Successful SSH Login
    match:
      action: ssh_login
      outcome: success
```

Supported `rule_type` values: `single`, `threshold`, `sequence`, `anomaly`.

---

## REST API Reference

| Endpoint | Description |
| --- | --- |
| `GET /api/health` | Engine health, version, and rule count |
| `GET /api/dashboard?hours=24` | KPIs, time-series buckets, severity mix, categories, top IPs, MITRE hits |
| `GET /api/stream` | Server-Sent Events (SSE) live telemetry & alert feed |
| `POST /api/events` | Ingest a canonical `NormalizedEvent` |
| `POST /api/events/raw` | Parse and ingest raw log lines (`auto` or explicit source type) |
| `GET /api/events` | Search and filter normalized telemetry |
| `GET /api/alerts` | List and filter prioritized alerts |
| `GET /api/alerts/{id}` | Full alert context with chronological investigation timeline |
| `PATCH /api/alerts/{id}` | Update triage status or append analyst notes |
| `GET /api/alerts/{id}/report` | Download JSON incident report |
| `GET/POST /api/rules` | List or create custom YAML rules |
| `POST /api/rules/validate` | Dry-run validate a YAML rule before saving |
| `POST /api/rules/reload` | Hot-reload rules from disk |
| `GET/POST/DELETE /api/intel` | Manage Threat Intel IOCs |
| `POST /api/simulate` | Replay synthetic attack scenarios |
| `GET /metrics` | Prometheus metrics exposition |

---

## Configuration

Copy `.env.example` to `.env` or pass environment variables directly:

| Variable | Default | Purpose |
| --- | --- | --- |
| `VIGIL_HOST` / `VIGIL_PORT` | `127.0.0.1` / `8000` | Server bind address |
| `VIGIL_DB_PATH` | `data/vigil.db` | SQLite database file (WAL mode) |
| `VIGIL_RULES_DIR` | `rules` | Directory containing YAML detection rules |
| `VIGIL_INTEL_DIR` | `threat_intel` | Seed JSON/CSV Threat Intel feeds |
| `VIGIL_DEDUP_WINDOW_SECONDS` | `300` | Alert deduplication window |
| `VIGIL_WEBHOOK_URL` | *(empty)* | Optional JSON / Slack / Discord webhook URL |
| `VIGIL_WEBHOOK_FORMAT` | `json` | `json`, `slack`, or `discord` |
| `VIGIL_WEBHOOK_MIN_SEVERITY` | `high` | Minimum severity sent to webhooks |
| `VIGIL_ELASTICSEARCH_URL` | *(empty)* | Optional Elasticsearch URL for ECS alert export |
| `VIGIL_ELASTICSEARCH_INDEX` | `vigil-alerts` | Target Elasticsearch index |
| `VIGIL_AUTO_SEED` | `true` | Seed realistic 24h demo dataset on empty DB |

---

## Project Layout

```text
vigil/
├── vigil/
│   ├── api.py            # FastAPI REST, SSE stream, /metrics, static UI
│   ├── __main__.py       # CLI: serve, ingest, tail, simulate, validate-rules
│   ├── engine.py         # 5-stage pipeline orchestrator & SSE broadcaster
│   ├── analyzer.py       # DNS Shannon entropy, obfuscation & lateral hints
│   ├── intel.py          # IP / CIDR / domain / hash Threat Intel engine
│   ├── rules.py          # Declarative YAML rule loader, validator & hot-reload
│   ├── correlation.py    # Threshold, distinct sequence & anomaly windows
│   ├── risk.py           # Deduplication fingerprint & explainable risk score
│   ├── storage.py        # Thread-safe SQLite (WAL) repository
│   ├── notifier.py       # JSON / Slack / Discord webhook dispatcher
│   ├── metrics.py        # Zero-dependency Prometheus exporter
│   ├── simulator.py      # Multi-stage attack & baseline noise generator
│   ├── parsers/          # auth.log, access.log, endpoint JSON, Zeek, Wazuh
│   ├── exporters/        # Optional Elasticsearch (ELK) ECS shipper
│   └── static/           # Dark SOC dashboard (HTML5, Vanilla CSS, ES modules, SVG charts)
├── rules/                # 16 MITRE-mapped YAML detection rules
├── threat_intel/         # Offline RFC 5737 / RFC 2606 IOC seed feed
├── samples/              # Sample auth, web, endpoint, Zeek & Wazuh logs
├── config/               # Prometheus scrape config & Grafana dashboard JSON
├── docs/                 # Banner artwork, Retina screenshots & ARCHITECTURE.md
└── tests/                # 19 pytest tests (parsers, rules, FP suppression, correlation, API, CLI)
```

---

## Verification

```bash
ruff check vigil tests
vigil validate-rules --rules-dir rules
pytest -v
```

> **Safety Note:** All bundled sample logs, attack simulations, and Threat Intelligence indicators strictly use RFC 5737 TEST-NET IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 1918 private addresses, RFC 2606 example domains, and synthetic SHA-256 hashes.

## License

MIT — see [LICENSE](LICENSE).
