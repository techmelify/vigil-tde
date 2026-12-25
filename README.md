# Vigil TDE

[![CI](https://github.com/techmelify/vigil-tde/actions/workflows/ci.yml/badge.svg)](https://github.com/techmelify/vigil-tde/actions/workflows/ci.yml)

**Turn security events into intelligence.** Vigil TDE is a lightweight, real-time **Threat Detection Engine (mini-SIEM)** built in Python that collects, parses, normalizes, correlates, enriches, alerts on, and lets you investigate security events through a dark-mode SOC dashboard.

---

## Screenshots

### Overview Dashboard
![Vigil TDE Overview Dashboard](docs/screenshots/dashboard-overview.png)

### Investigation Timeline & Triage Drawer
![Investigation Timeline Drawer](docs/screenshots/investigation-timeline.png)

| Custom Detection Rules | Threat Intelligence Feed |
| :---: | :---: |
| ![Custom Detection Rules](docs/screenshots/custom-rules.png) | ![Threat Intelligence Feed](docs/screenshots/threat-intel.png) |

---

## Architecture Pipeline

```
1. COLLECT   → Linux auth.log/syslog, Nginx/Apache, Zeek JSON, Wazuh alerts.json, Endpoint JSON, UDP Syslog
2. ANALYZE   → Canonical normalization, burst detection, DNS Shannon entropy, obfuscation scoring
3. DETECT    → YAML / Sigma-style custom rules + sliding-window & multi-stage sequence correlation
4. ALERT     → Severity & risk score (0–100), threat intel boost, deduplication, webhook & Prometheus export
5. INVESTIGATE → Real-time SOC dashboard, visual investigation timeline, MITRE ATT&CK tags, analyst triage
```

---

## Key Features

- **Multi-Source Log Parsing:** Auto-detects Linux `auth.log`/`sshd`/`sudo`, Nginx/Apache Combined access logs, **Zeek** (`conn.log`, `dns.log`, `http.log` JSON), **Wazuh** (`alerts.json`), and generic endpoint/PowerShell JSON events.
- **Custom YAML Rules Engine:** 10 built-in rules inspired by Sigma (`rules/*.yml`) with UI toggles and live rule creation via the dashboard or API.
- **Stateful Correlation Engine:** Supports single-event matching, `threshold` (e.g., 5 failed SSH logins in 3 min), `distinct_threshold` (port scanning across distinct ports), and `sequence` rules (brute force → successful login).
- **Threat Intelligence Enrichment:** Local offline IOC feed (`feeds/sample_threat_intel.json`) matching IPs, domains (including subdomains), and SHA-256 hashes, plus optional live **AbuseIPDB** lookup.
- **Alert Prioritization & Deduplication:** Dynamic 0–100 risk score factoring rule severity, anomaly score, correlation count, and threat intel reputation.
- **Investigation Timeline & Triage:** Slide-over panel showing the chronological event timeline, raw logs, MITRE ATT&CK mapping, recommended response actions, status workflow (`open` / `investigating` / `resolved` / `false_positive`), and analyst notes.
- **Real-Time Dark SOC Dashboard:** KPI cards (`Total Alerts`, `Risk Score`, `Events Analyzed`), `Alerts Over Time` chart, `Top Threat Types`, live WebSocket event stream, manual log analyzer, and one-click attack scenario simulator.
- **Observability & Stack Integrations:**
  - **Prometheus** endpoint at `GET /metrics` (`monitoring/prometheus.yml`)
  - **Grafana** dashboard ready to import (`monitoring/grafana-dashboard.json`)
  - **ELK / Elasticsearch** optional alert exporter (`ELASTICSEARCH_URL`)
  - **UDP Syslog listener** (`TDE_SYSLOG_ENABLED=true`, port `5514/udp`)

---

## Quick Start

### Local (Python 3.11+)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Start the server & real-time dashboard (seeds realistic 24h demo data on first run)
uvicorn engine.main:app --host 0.0.0.0 --port 8000
```

Open **http://localhost:8000** for the dashboard, **http://localhost:8000/docs** for the interactive OpenAPI docs, or **http://localhost:8000/metrics** for Prometheus metrics.

### CLI Usage

```bash
# Analyze sample logs directly
python -m engine.cli analyze sample_logs/auth.log
python -m engine.cli analyze sample_logs/access.log
python -m engine.cli analyze sample_logs/zeek_conn.json
python -m engine.cli analyze sample_logs/wazuh_alerts.json

# Run simulated attack scenarios
python -m engine.cli simulate all

# Live-tail a Linux log file
python -m engine.cli tail /var/log/auth.log --source linux_auth
```

### Docker

```bash
# Lightweight core engine only
docker compose up --build

# Full stack (Engine + Prometheus + Grafana + Elasticsearch)
docker compose -f docker-compose.yml -f docker-compose.stack.yml up -d
```

---

## Custom Rule Example (`rules/brute_force_then_success.yml`)

```yaml
id: brute_force_then_success
title: Brute Force Followed by Successful Login
rule_type: sequence
category: Brute Force
severity: critical
source_types: [linux_auth]
group_by: [src_ip]
window_seconds: 300
stages:
  - name: failed_logins
    min_count: 3
    match:
      action__in: [ssh_login_failed, ssh_invalid_user]
  - name: successful_login
    min_count: 1
    match:
      action: ssh_login_success
mitre_tactic: Initial Access
mitre_technique: T1078
```

---

## Running Tests

```bash
pytest -v
```

---

## Project Structure

```
engine/
  main.py          # FastAPI server, REST/WebSocket API, /metrics, dashboard UI
  cli.py           # CLI for serve, analyze, simulate, and tail
  pipeline.py      # End-to-end Collect → Analyze → Detect → Alert orchestrator
  collector.py     # File reader, live tailer, and UDP syslog listener
  analyzer.py      # Behavioral analytics & anomaly scoring
  threat_intel.py  # Local IOC feed + optional AbuseIPDB enrichment
  rules.py         # YAML / Sigma-inspired rule engine
  correlation.py   # Threshold, distinct-count, and sequence correlation
  alerting.py      # Risk scoring, deduplication, and webhook alerting
  storage.py       # Thread-safe SQLite (WAL) persistence
  simulator.py     # Multi-scenario attack & benign log generator
  parsers/         # Linux auth, Nginx/Apache, Zeek, Wazuh, and endpoint JSON
  exporters/       # Prometheus and Elasticsearch (ELK) exporters
  static/          # Zero-dependency dark-mode SOC dashboard
rules/             # 10 built-in YAML detection & correlation rules
feeds/             # Offline threat intelligence sample feed
sample_logs/       # Sample auth, web, Zeek, and Wazuh logs
monitoring/        # Prometheus scrape config & Grafana dashboard JSON
tests/             # Parser, rule, correlation, intel, anomaly, and API tests
```
