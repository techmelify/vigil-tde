# Vigil TDE — Architecture

Vigil implements a deterministic, zero-heavy-infrastructure 5-stage detection engineering pipeline designed to be both **readable by humans** and **fast in real time**.

## Pipeline Flow

```mermaid
flowchart LR
    subgraph Collect["1. Collect"]
        A1["Linux auth.log"]
        A2["Nginx / Apache CLF"]
        A3["Endpoint / Sysmon JSON"]
        A4["Zeek conn.log (TSV/JSON)"]
        A5["Wazuh alerts.json"]
    end

    subgraph Analyze["2. Analyze"]
        B1["Canonical Schema<br/>NormalizedEvent"]
        B2["Threat Intel Matcher<br/>IP / CIDR / Domain / Hash"]
        B3["Behavior Analyzer<br/>DNS Entropy / Obfuscation"]
    end

    subgraph Detect["3. Detect"]
        C1["Single Signatures"]
        C2["Sliding-Window<br/>Thresholds"]
        C3["Multi-Stage<br/>Sequences"]
        C4["Rate & Off-Hours<br/>Anomalies"]
    end

    subgraph Alert["4. Alert"]
        D1["Fingerprint Dedup"]
        D2["Risk Score (0-100)"]
        D3["Webhooks / ELK<br/>Prometheus /metrics"]
    end

    subgraph Investigate["5. Investigate"]
        E1["Live SSE Dashboard"]
        E2["Investigation Timeline"]
        E3["Notes, Playbooks<br/>& JSON Export"]
    end

    Collect --> B1 --> B2 --> B3 --> Detect --> D1 --> D2 --> D3 --> Investigate
```

## Alert Lifecycle Sequence

```mermaid
sequenceDiagram
    participant Src as Log Source / Simulator
    participant API as FastAPI / CLI
    participant Eng as DetectionEngine
    participant Int as ThreatIntel & Analyzer
    participant Corr as CorrelationEngine
    participant DB as SQLite (WAL)
    participant UI as Live SOC Dashboard

    Src->>API: Raw log lines
    API->>Eng: parse_log_line(auto)
    Eng->>Int: enrich(event) + analyze(event)
    Int-->>Eng: IOC matches + entropy score
    Eng->>DB: insert_event(event)
    Eng->>Corr: evaluate(event, enabled_rules)
    Corr-->>Eng: DetectionMatch[]
    Eng->>DB: upsert alert (dedup fingerprint)
    Eng->>UI: SSE event (alert_created / alert_updated)
    UI->>API: GET /api/alerts/{id}
    API-->>UI: Alert + chronological timeline + playbook
```

## Module Responsibilities

| Module | Responsibility |
| --- | --- |
| `vigil/parsers/` | Auto-detecting parsers for `auth_log`, `access_log`, `endpoint_json`, `zeek_conn`, and `wazuh` |
| `vigil/intel.py` | In-memory indexed IOC enrichment (exact IP, CIDR, domain/subdomain, SHA-256) backed by SQLite |
| `vigil/analyzer.py` | DNS Shannon entropy, command obfuscation scoring, and multi-host lateral-movement signals |
| `vigil/rules.py` | Declarative YAML rule parser, regex validator, hot-reloader, and persisted enable/disable state |
| `vigil/correlation.py` | Thread-safe sliding windows for thresholds, distinct-event sequences, and behavioral spikes |
| `vigil/risk.py` | Deduplication fingerprinting and explainable `0–100` risk scoring |
| `vigil/storage.py` | WAL-mode SQLite persistence for events, alerts, analyst notes, IOCs, and analytics queries |
| `vigil/notifier.py` | Optional Slack, Discord, or generic JSON webhook alert dispatcher |
| `vigil/exporters/` | Optional ECS-formatted Elasticsearch (ELK) alert shipper |
| `vigil/metrics.py` | Zero-dependency Prometheus exposition collector (`GET /metrics`) |
| `vigil/static/` | Vanilla HTML5 / CSS / ES-module dark SOC dashboard with custom SVG charts |
