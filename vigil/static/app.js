/**
 * Vigil Threat Detection Engine — Frontend Controller (Vanilla ES Modules).
 */

import { renderSeverityDonut, renderTimeseriesChart } from "/static/charts.js";

const VIEW_META = {
  overview: { title: "Threat Overview", subtitle: "Real-time collection, correlation, and triage" },
  alerts: { title: "Alerts Queue", subtitle: "Prioritized detections with deduplication and risk scoring" },
  events: { title: "Log Explorer", subtitle: "Search and hunt across normalized security telemetry" },
  rules: { title: "Detection Rules", subtitle: "Declarative YAML signatures, thresholds, sequences, and anomalies" },
  intel: { title: "Threat Intelligence", subtitle: "Manage IP, CIDR, domain, and SHA-256 IOC enrichment feeds" },
  ingest: { title: "Ingest Logs", subtitle: "Submit raw syslog, Nginx, Endpoint JSON, or Zeek conn.log lines" },
};

const SAMPLE_INGEST = [
  '2026-12-25T14:00:01Z bastion-01 sshd[8811]: Failed password for root from 198.51.100.44 port 52001 ssh2',
  '2026-12-25T14:00:05Z bastion-01 sshd[8812]: Failed password for root from 198.51.100.44 port 52002 ssh2',
  '2026-12-25T14:00:09Z bastion-01 sshd[8813]: Failed password for admin from 198.51.100.44 port 52003 ssh2',
  '2026-12-25T14:00:13Z bastion-01 sshd[8814]: Failed password for admin from 198.51.100.44 port 52004 ssh2',
  '2026-12-25T14:00:17Z bastion-01 sshd[8815]: Failed password for root from 198.51.100.44 port 52005 ssh2',
  '2026-12-25T14:00:26Z bastion-01 sshd[8816]: Accepted password for admin from 198.51.100.44 port 52006 ssh2',
  '203.0.113.77 - - [25/Dec/2026:14:01:02 +0000] "GET /search?q=1%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1" 200 1420 "-" "sqlmap/1.8"',
  '{"timestamp":"2026-12-25T14:01:15Z","host":"wkst-eng-07","user":"alex","action":"process_created","process":"powershell.exe","command_line":"powershell.exe -W Hidden -EncodedCommand SQBFAFgA","domain":"dropper.malware.test"}',
].join("\n");

const RULE_TEMPLATE = `id: custom_curl_tmp_exec
title: Remote Script Execution via Curl Pipe
description: Detects shell commands downloading and piping remote content directly into bash or sh.
severity: high
category: Execution
rule_type: single
enabled: true
source_types:
  - endpoint_json
  - auth_log
mitre_attack:
  - T1059.004
tags:
  - custom
  - linux
match:
  command_line:
    regex: "(curl|wget).+\\\\|\\\\s*(sudo\\\\s+)?(ba)?sh"
response_guidance:
  - Inspect the remote URL and check outbound network logs.
  - Review newly spawned child processes and persistence artifacts.
`;

const state = {
  view: "overview",
  hours: 24,
  activeAlertId: null,
  lastDashboard: null,
  sseRefreshTimer: null,
  rulesCache: [],
};

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function fmtRelative(iso) {
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return String(iso ?? "");
  const diffSec = Math.round((Date.now() - dt.getTime()) / 1000);
  if (diffSec < 10) return "just now";
  if (diffSec < 60) return `${diffSec}s ago`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return dt.toISOString().slice(0, 16).replace("T", " ");
}

function fmtClock(iso) {
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return String(iso ?? "");
  return dt.toISOString().slice(11, 19) + " UTC";
}

function fmtCompact(n) {
  const num = Number(n || 0);
  if (num >= 1_000_000) return `${(num / 1_000_000).toFixed(1)}M`;
  if (num >= 10_000) return `${(num / 1_000).toFixed(1)}K`;
  return num.toLocaleString();
}

function riskColor(score) {
  if (score >= 85) return "#e53935";
  if (score >= 65) return "#f97316";
  if (score >= 40) return "#f59e0b";
  return "#3b82f6";
}

async function api(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }
  const resp = await fetch(path, {
    ...options,
    headers,
  });
  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`;
    try {
      const data = await resp.json();
      detail = data.detail || JSON.stringify(data);
    } catch {
      // ignore json parse error
    }
    throw new Error(detail);
  }
  return resp.json();
}

function toast(message, kind = "info") {
  const container = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

// ------------------------------------------------------------------
// Navigation
// ------------------------------------------------------------------
function switchView(viewName) {
  if (!VIEW_META[viewName]) return;
  state.view = viewName;

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === viewName);
  });
  document.querySelectorAll(".view").forEach((sec) => {
    sec.classList.toggle("active", sec.id === `view-${viewName}`);
  });
  document.getElementById("page-title").textContent = VIEW_META[viewName].title;
  document.getElementById("page-subtitle").textContent = VIEW_META[viewName].subtitle;
  document.getElementById("sidebar").classList.remove("open");

  if (viewName === "overview") loadOverview();
  else if (viewName === "alerts") loadAlerts();
  else if (viewName === "events") loadEvents();
  else if (viewName === "rules") loadRules();
  else if (viewName === "intel") loadIntel();
}

// ------------------------------------------------------------------
// Overview Dashboard
// ------------------------------------------------------------------
async function loadOverview() {
  try {
    const [dash, alertsRes] = await Promise.all([
      api(`/api/dashboard?hours=${state.hours}`),
      api("/api/alerts?limit=10"),
    ]);
    state.lastDashboard = dash;

    document.getElementById("kpi-total-alerts").textContent = fmtCompact(dash.total_alerts);
    document.getElementById("kpi-open-alerts").textContent = fmtCompact(dash.open_alerts);
    document.getElementById("nav-open-badge").textContent = String(dash.open_alerts);
    document.getElementById("kpi-high-risk").textContent = fmtCompact(dash.high_risk_alerts);
    document.getElementById("kpi-correlated-alerts").textContent = fmtCompact(dash.correlated_alerts);
    document.getElementById("kpi-events-analyzed").textContent = fmtCompact(dash.total_events);
    document.getElementById("kpi-intel-hits").textContent = fmtCompact(dash.intel_hits);
    document.getElementById("kpi-avg-risk").textContent = String(dash.avg_risk_score);
    document.getElementById("kpi-rules-enabled").textContent = `${dash.rules_enabled}/${dash.rules_total}`;

    // Populate live 5-stage pipeline ribbon
    document.getElementById("pipe-collect").textContent = `${fmtCompact(dash.total_events)} events`;
    document.getElementById("pipe-analyze").textContent = `${fmtCompact(dash.intel_hits)} IOC hits`;
    document.getElementById("pipe-detect").textContent = `${dash.rules_enabled}/${dash.rules_total} rules`;
    document.getElementById("pipe-alert").textContent = `${fmtCompact(dash.correlated_alerts)} correlated`;
    document.getElementById("pipe-investigate").textContent = `${fmtCompact(dash.open_alerts)} open`;

    renderTimeseriesChart(document.getElementById("timeseries-chart"), dash.timeseries);
    const donutEl = document.getElementById("severity-donut");
    renderSeverityDonut(donutEl, dash.severity_counts);
    donutEl.querySelectorAll(".donut-legend-row").forEach((row) => {
      row.addEventListener("click", () => {
        document.getElementById("alerts-filter-severity").value = row.dataset.sev || "";
        switchView("alerts");
      });
    });

    renderThreatBars(dash.top_threat_types, dash.total_alerts);
    renderTopSources(dash.top_sources);
    renderMitreCloud(dash.top_mitre);
    renderSourcesBreakdown(dash.event_sources);
    renderAlertRows(document.getElementById("recent-alerts-body"), alertsRes.items, false);
  } catch (err) {
    toast(`Failed to load overview: ${err.message}`, "error");
  }
}

function renderThreatBars(categories, totalAlerts) {
  const el = document.getElementById("threat-bars");
  document.getElementById("categories-total").textContent = `${totalAlerts} alerts`;
  if (!categories || !categories.length) {
    el.innerHTML = '<div class="empty-state">No categorized alerts yet.</div>';
    return;
  }
  el.innerHTML = categories
    .map((c) => {
      const pct = Math.min(100, Math.max(2, Number(c.pct || 0)));
      return `
        <div class="threat-bar-row" data-category="${escapeHtml(c.category)}">
          <div class="threat-bar-head">
            <span class="threat-bar-name">${escapeHtml(c.category)}</span>
            <span class="threat-bar-pct">${c.pct}% (${c.count})</span>
          </div>
          <div class="threat-bar-track">
            <div class="threat-bar-fill" style="width:${pct}%"></div>
          </div>
        </div>
      `;
    })
    .join("");
  el.querySelectorAll(".threat-bar-row").forEach((row) => {
    row.addEventListener("click", () => {
      document.getElementById("alerts-filter-category").value = row.dataset.category || "";
      switchView("alerts");
    });
  });
}

function renderTopSources(sources) {
  const el = document.getElementById("top-sources-list");
  if (!sources || !sources.length) {
    el.innerHTML = '<div class="empty-state">No source IPs recorded.</div>';
    return;
  }
  el.innerHTML = sources
    .map(
      (s) => `
      <div class="compact-row source-ip-row clickable" data-ip="${escapeHtml(s.src_ip)}">
        <span class="mono" style="color:var(--text-primary);font-weight:500">${escapeHtml(s.src_ip)}</span>
        <span class="compact-row-meta">${s.alert_count} alerts · max risk ${s.max_risk}</span>
      </div>
    `
    )
    .join("");
  el.querySelectorAll(".compact-row").forEach((row) => {
    row.addEventListener("click", () => {
      document.getElementById("events-filter-ip").value = row.dataset.ip || "";
      switchView("events");
    });
  });
}

function renderMitreCloud(mitre) {
  const el = document.getElementById("mitre-cloud");
  if (!mitre || !mitre.length) {
    el.innerHTML = '<div class="empty-state">No MITRE techniques matched yet.</div>';
    return;
  }
  el.innerHTML = mitre
    .map(
      (m) => `<span class="mitre-chip">${escapeHtml(m.technique)} <span>${m.count}</span></span>`
    )
    .join("");
}

function renderSourcesBreakdown(sources) {
  const el = document.getElementById("sources-breakdown");
  if (!sources || !sources.length) {
    el.innerHTML = '<div class="empty-state">No telemetry ingested yet.</div>';
    return;
  }
  const labels = {
    auth_log: "Linux auth.log",
    access_log: "Nginx / Apache",
    endpoint_json: "Endpoint JSON",
    zeek_conn: "Zeek conn.log",
    wazuh: "Wazuh alerts.json",
  };
  el.innerHTML = sources
    .map(
      (s) => `
      <div class="compact-row clickable" data-source="${escapeHtml(s.source_type)}">
        <span>${escapeHtml(labels[s.source_type] || s.source_type)}</span>
        <span class="compact-row-meta tabular">${fmtCompact(s.count)}</span>
      </div>
    `
    )
    .join("");
  el.querySelectorAll(".compact-row").forEach((row) => {
    row.addEventListener("click", () => {
      document.getElementById("events-filter-source").value = row.dataset.source || "";
      switchView("events");
    });
  });
}

function renderAlertRows(tbody, items, includeCategory) {
  const colCount = includeCategory ? 9 : 8;
  if (!items || !items.length) {
    tbody.innerHTML = `<tr><td colspan="${colCount}" class="empty-state">No alerts match the current filters.</td></tr>`;
    return;
  }
  tbody.innerHTML = items
    .map((a) => {
      const target = [a.host, a.user].filter(Boolean).join(" / ") || "—";
      const color = riskColor(a.risk_score);
      const corrBadge = a.correlated ? '<span class="tag-corr">Correlated</span>' : "";
      const intelBadge = a.intel_matches && a.intel_matches.length ? '<span class="tag-intel">IOC</span>' : "";
      return `
        <tr class="clickable" data-alert-id="${escapeHtml(a.id)}">
          <td><span class="badge sev-${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span></td>
          <td>
            <div style="font-weight:500">${escapeHtml(a.rule_title)}${corrBadge}${intelBadge}</div>
            <div class="mono" style="font-size:11px;color:var(--text-muted)">${escapeHtml(a.mitre_attack.join(", ") || a.rule_id)}</div>
          </td>
          ${includeCategory ? `<td>${escapeHtml(a.category)}</td>` : ""}
          <td>
            <span class="risk-cell tabular">
              <span>${a.risk_score}</span>
              <span class="risk-mini-bar"><span style="width:${a.risk_score}%;background:${color}"></span></span>
            </span>
          </td>
          <td class="mono">${escapeHtml(a.src_ip || "—")}</td>
          <td class="mono" style="color:var(--text-secondary)">${escapeHtml(target)}</td>
          <td class="tabular mono">${a.hit_count}</td>
          <td><span class="badge status-${escapeHtml(a.status)}">${escapeHtml(a.status.replace("_", " "))}</span></td>
          <td class="mono" style="color:var(--text-muted);white-space:nowrap">${fmtRelative(a.last_seen)}</td>
        </tr>
      `;
    })
    .join("");

  tbody.querySelectorAll("tr.clickable").forEach((tr) => {
    tr.addEventListener("click", () => openInvestigation(tr.dataset.alertId));
  });
}

// ------------------------------------------------------------------
// Alerts Queue
// ------------------------------------------------------------------
async function loadAlerts() {
  const params = new URLSearchParams({ limit: "100" });
  const q = document.getElementById("alerts-search").value.trim();
  const sev = document.getElementById("alerts-filter-severity").value;
  const status = document.getElementById("alerts-filter-status").value;
  const cat = document.getElementById("alerts-filter-category").value.trim();
  if (q) params.set("search", q);
  if (sev) params.set("severity", sev);
  if (status) params.set("status", status);
  if (cat) params.set("category", cat);

  try {
    const res = await api(`/api/alerts?${params.toString()}`);
    renderAlertRows(document.getElementById("alerts-table-body"), res.items, true);
    document.getElementById("alerts-table-meta").textContent = `Showing ${res.items.length} of ${res.total} alerts`;
  } catch (err) {
    toast(`Failed to load alerts: ${err.message}`, "error");
  }
}

// ------------------------------------------------------------------
// Investigation Drawer
// ------------------------------------------------------------------
async function openInvestigation(alertId) {
  state.activeAlertId = alertId;
  const drawer = document.getElementById("investigation-drawer");
  const backdrop = document.getElementById("drawer-backdrop");
  document.getElementById("drawer-body").innerHTML = '<div class="empty-state">Loading investigation context...</div>';
  drawer.classList.add("open");
  backdrop.classList.add("open");
  drawer.setAttribute("aria-hidden", "false");

  try {
    const detail = await api(`/api/alerts/${encodeURIComponent(alertId)}`);
    const a = detail.alert;
    const rule = detail.rule;
    const timeline = detail.timeline || [];

    document.getElementById("drawer-badges").innerHTML = `
      <span class="badge sev-${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span>
      <span class="badge status-${escapeHtml(a.status)}">${escapeHtml(a.status.replace("_", " "))}</span>
      ${a.correlated ? '<span class="tag-corr">Correlated Chain</span>' : ""}
      ${a.mitre_attack.map((t) => `<span class="mitre-chip">${escapeHtml(t)}</span>`).join("")}
    `;
    document.getElementById("drawer-title").textContent = a.rule_title;
    document.getElementById("drawer-subtitle").textContent = `Alert ${a.id} · Rule ${a.rule_id} · Risk ${a.risk_score}/100`;

    const intelHtml =
      a.intel_matches && a.intel_matches.length
        ? `<div class="detail-section">
            <h3>Threat Intelligence Hits</h3>
            ${a.intel_matches
              .map(
                (m) => `
              <div class="compact-row" style="margin-bottom:6px">
                <div>
                  <div class="mono" style="color:#fca5a5">${escapeHtml(m.indicator)} (${escapeHtml(m.ioc_type)})</div>
                  <div style="font-size:12px;color:var(--text-secondary)">${escapeHtml(m.label)} · field: <span class="mono">${escapeHtml(m.matched_field)}</span></div>
                </div>
                <span class="mono" style="font-size:12px">${m.confidence}%</span>
              </div>`
              )
              .join("")}
          </div>`
        : "";

    const guidanceHtml =
      a.response_guidance && a.response_guidance.length
        ? `<div class="detail-section">
            <h3>Response Playbook</h3>
            <ul class="list-bullets">${a.response_guidance.map((g) => `<li>${escapeHtml(g)}</li>`).join("")}</ul>
          </div>`
        : "";

    const timelineHtml = timeline.length
      ? `<div class="timeline">
          ${timeline
            .map((item) => {
              const ev = item.event;
              return `
                <div class="timeline-item ${item.matched ? "matched" : ""}">
                  <div class="timeline-head">
                    <span class="timeline-action">${escapeHtml(ev.action)} ${item.matched ? '<span class="tag-intel">Trigger</span>' : ""}</span>
                    <span class="timeline-time">${fmtClock(ev.timestamp)}</span>
                  </div>
                  <div class="timeline-msg">${escapeHtml(ev.message)}</div>
                  <div class="mono" style="font-size:11px;color:var(--text-muted)">
                    ${escapeHtml(ev.source_type)} · ${escapeHtml(ev.host)}${ev.src_ip ? ` · ${escapeHtml(ev.src_ip)}` : ""}${ev.user ? ` · ${escapeHtml(ev.user)}` : ""}
                  </div>
                  <details class="timeline-raw">
                    <summary class="mono" style="font-size:11px;color:var(--text-muted);cursor:pointer">Raw log</summary>
                    <pre class="raw-pre" style="margin-top:6px">${escapeHtml(ev.raw_log)}</pre>
                  </details>
                </div>
              `;
            })
            .join("")}
        </div>`
      : '<div class="empty-state">No timeline events found.</div>';

    const notesHtml = a.notes.length
      ? a.notes
          .map(
            (n) => `
          <div class="note-item">
            <div class="note-meta">${escapeHtml(n.author)} · ${fmtRelative(n.created_at)}</div>
            <div>${escapeHtml(n.content)}</div>
          </div>`
          )
          .join("")
      : '<div style="font-size:12.5px;color:var(--text-muted);margin-bottom:8px">No analyst notes yet.</div>';

    document.getElementById("drawer-body").innerHTML = `
      <div class="detail-section">
        <h3>Summary &amp; Triage</h3>
        <p style="margin:0 0 12px;color:var(--text-secondary);font-size:13px">${escapeHtml(a.description)}</p>
        <div class="kv-grid" style="margin-bottom:14px">
          <div><div class="kv-label">Source IP</div><div class="kv-value">${escapeHtml(a.src_ip || "—")}</div></div>
          <div><div class="kv-label">Destination IP</div><div class="kv-value">${escapeHtml(a.dst_ip || "—")}</div></div>
          <div><div class="kv-label">Host</div><div class="kv-value">${escapeHtml(a.host || "—")}</div></div>
          <div><div class="kv-label">User</div><div class="kv-value">${escapeHtml(a.user || "—")}</div></div>
          <div><div class="kv-label">First Seen</div><div class="kv-value">${fmtClock(a.first_seen)}</div></div>
          <div><div class="kv-label">Hit Count</div><div class="kv-value">${a.hit_count}x</div></div>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
          <select id="drawer-status-select" class="control-select" aria-label="Alert status">
            <option value="open" ${a.status === "open" ? "selected" : ""}>Open</option>
            <option value="investigating" ${a.status === "investigating" ? "selected" : ""}>Investigating</option>
            <option value="resolved" ${a.status === "resolved" ? "selected" : ""}>Resolved</option>
            <option value="false_positive" ${a.status === "false_positive" ? "selected" : ""}>False Positive</option>
          </select>
          <button type="button" class="btn btn-primary btn-sm" id="btn-save-status">Update Status</button>
          <a class="btn btn-ghost btn-sm" href="/api/alerts/${encodeURIComponent(a.id)}/report" download>Export JSON Report</a>
          ${a.src_ip ? `<button type="button" class="btn btn-ghost btn-sm" id="btn-pivot-ip">Hunt ${escapeHtml(a.src_ip)}</button>` : ""}
        </div>
      </div>

      <div class="detail-section">
        <h3>Risk Score Breakdown (${a.risk_score}/100)</h3>
        <div class="threat-bar-track" style="height:8px;margin-bottom:10px">
          <div class="threat-bar-fill" style="width:${a.risk_score}%;background:${riskColor(a.risk_score)}"></div>
        </div>
        <ul class="list-bullets">${a.risk_factors.map((f) => `<li>${escapeHtml(f)}</li>`).join("")}</ul>
      </div>

      ${intelHtml}
      ${guidanceHtml}

      <div class="detail-section">
        <h3>Investigation Timeline (${timeline.length} events)</h3>
        ${timelineHtml}
      </div>

      <div class="detail-section">
        <h3>Analyst Notes</h3>
        ${notesHtml}
        <div style="display:flex;gap:8px;margin-top:8px">
          <input type="text" id="drawer-note-input" class="control-input" placeholder="Record triage findings or remediation action..." />
          <button type="button" class="btn btn-ghost btn-sm" id="btn-add-note">Add Note</button>
        </div>
      </div>

      ${rule && rule.false_positives && rule.false_positives.length ? `
        <div class="detail-section">
          <h3>Known False Positives</h3>
          <ul class="list-bullets">${rule.false_positives.map((fp) => `<li>${escapeHtml(fp)}</li>`).join("")}</ul>
        </div>` : ""}
    `;

    document.getElementById("btn-save-status").addEventListener("click", async () => {
      const nextStatus = document.getElementById("drawer-status-select").value;
      try {
        await api(`/api/alerts/${encodeURIComponent(a.id)}`, {
          method: "PATCH",
          body: JSON.stringify({ status: nextStatus }),
        });
        toast(`Alert marked ${nextStatus.replace("_", " ")}`, "success");
        openInvestigation(a.id);
        refreshActiveView();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    document.getElementById("btn-add-note").addEventListener("click", async () => {
      const input = document.getElementById("drawer-note-input");
      const content = input.value.trim();
      if (!content) return;
      try {
        await api(`/api/alerts/${encodeURIComponent(a.id)}`, {
          method: "PATCH",
          body: JSON.stringify({ note: content, author: "analyst" }),
        });
        toast("Note added", "success");
        openInvestigation(a.id);
      } catch (err) {
        toast(err.message, "error");
      }
    });

    const pivotBtn = document.getElementById("btn-pivot-ip");
    if (pivotBtn) {
      pivotBtn.addEventListener("click", () => {
        closeDrawer();
        document.getElementById("events-filter-ip").value = a.src_ip;
        switchView("events");
      });
    }
  } catch (err) {
    document.getElementById("drawer-body").innerHTML = `<div class="empty-state">Error: ${escapeHtml(err.message)}</div>`;
  }
}

function closeDrawer() {
  state.activeAlertId = null;
  document.getElementById("investigation-drawer").classList.remove("open");
  document.getElementById("drawer-backdrop").classList.remove("open");
  document.getElementById("investigation-drawer").setAttribute("aria-hidden", "true");
}

// ------------------------------------------------------------------
// Log Explorer
// ------------------------------------------------------------------
async function loadEvents() {
  const params = new URLSearchParams({ limit: "80" });
  const q = document.getElementById("events-search").value.trim();
  const src = document.getElementById("events-filter-source").value;
  const ip = document.getElementById("events-filter-ip").value.trim();
  const user = document.getElementById("events-filter-user").value.trim();
  const intelOnly = document.getElementById("events-intel-only").checked;
  if (q) params.set("search", q);
  if (src) params.set("source_type", src);
  if (ip) params.set("src_ip", ip);
  if (user) params.set("user", user);
  if (intelOnly) params.set("intel_only", "true");

  try {
    const res = await api(`/api/events?${params.toString()}`);
    const tbody = document.getElementById("events-table-body");
    if (!res.items.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="empty-state">No normalized events match these filters.</td></tr>';
    } else {
      tbody.innerHTML = res.items
        .map(
          (ev) => `
          <tr class="clickable event-row" data-ev-id="${escapeHtml(ev.id)}">
            <td class="mono" style="white-space:nowrap;color:var(--text-muted)">${fmtClock(ev.timestamp)}</td>
            <td class="mono">${escapeHtml(ev.source_type)}</td>
            <td class="mono">${escapeHtml(ev.host)}</td>
            <td class="mono">${escapeHtml(ev.src_ip || "—")}</td>
            <td class="mono">${escapeHtml(ev.user || "—")}</td>
            <td class="mono">${escapeHtml(ev.action)}${ev.intel_matches.length ? '<span class="tag-intel">IOC</span>' : ""}</td>
            <td>${escapeHtml(ev.outcome)}</td>
            <td style="max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeHtml(ev.message)}</td>
          </tr>
          <tr class="raw-row" id="raw-${escapeHtml(ev.id)}" hidden>
            <td colspan="8">
              <div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;margin-bottom:6px">Raw Log</div>
              <pre class="raw-pre" style="margin-bottom:10px">${escapeHtml(ev.raw_log)}</pre>
              <div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;margin-bottom:6px">Normalized Event</div>
              <pre class="raw-pre">${escapeHtml(JSON.stringify(ev, null, 2))}</pre>
            </td>
          </tr>
        `
        )
        .join("");
      tbody.querySelectorAll("tr.event-row").forEach((tr) => {
        tr.addEventListener("click", () => {
          const detailRow = document.getElementById(`raw-${tr.dataset.evId}`);
          if (detailRow) detailRow.hidden = !detailRow.hidden;
        });
      });
    }
    document.getElementById("events-table-meta").textContent = `Showing ${res.items.length} of ${res.total} events (click any row to inspect raw log & parsed schema)`;
  } catch (err) {
    toast(`Failed to load events: ${err.message}`, "error");
  }
}

// ------------------------------------------------------------------
// Detection Rules
// ------------------------------------------------------------------
async function loadRules() {
  try {
    const res = await api("/api/rules");
    state.rulesCache = res.items;
    const enabledCount = res.items.filter((r) => r.enabled).length;
    document.getElementById("rules-summary").textContent =
      `${enabledCount} of ${res.items.length} rules enabled` +
      (res.errors.length ? ` · ${res.errors.length} load error(s)` : "");

    const grid = document.getElementById("rules-grid");
    grid.innerHTML = res.items
      .map(
        (r) => `
        <article class="rule-card ${r.enabled ? "" : "disabled"}">
          <div class="rule-card-head">
            <div>
              <h3 class="rule-title">${escapeHtml(r.title)}</h3>
              <div class="rule-id">${escapeHtml(r.id)}</div>
            </div>
            <label class="switch" title="Toggle rule enabled state">
              <input type="checkbox" class="rule-toggle" data-rule-id="${escapeHtml(r.id)}" ${r.enabled ? "checked" : ""} />
              <span class="slider"></span>
            </label>
          </div>
          <p class="rule-desc">${escapeHtml(r.description)}</p>
          <div class="rule-meta-row">
            <span class="badge sev-${escapeHtml(r.severity)}">${escapeHtml(r.severity)}</span>
            <span class="badge rule-type-${escapeHtml(r.rule_type)}">${escapeHtml(r.rule_type)}</span>
            <span style="font-size:11.5px;color:var(--text-muted)">${escapeHtml(r.category)}</span>
          </div>
          <div class="rule-card-foot">
            <div style="display:flex;gap:5px;flex-wrap:wrap">
              ${r.mitre_attack.slice(0, 2).map((t) => `<span class="mitre-chip" style="padding:2px 6px;font-size:11px">${escapeHtml(t)}</span>`).join("")}
            </div>
            <button type="button" class="btn btn-ghost btn-sm btn-view-yaml" data-rule-id="${escapeHtml(r.id)}">View YAML</button>
          </div>
        </article>
      `
      )
      .join("");

    grid.querySelectorAll(".rule-toggle").forEach((chk) => {
      chk.addEventListener("change", async () => {
        try {
          await api(`/api/rules/${encodeURIComponent(chk.dataset.ruleId)}`, {
            method: "PATCH",
            body: JSON.stringify({ enabled: chk.checked }),
          });
          toast(`${chk.dataset.ruleId} ${chk.checked ? "enabled" : "disabled"}`, "success");
          loadRules();
        } catch (err) {
          chk.checked = !chk.checked;
          toast(err.message, "error");
        }
      });
    });

    grid.querySelectorAll(".btn-view-yaml").forEach((btn) => {
      btn.addEventListener("click", () => {
        const rule = state.rulesCache.find((x) => x.id === btn.dataset.ruleId);
        if (!rule) return;
        openModal(
          `Rule YAML — ${rule.id}`,
          `<pre class="raw-pre">${escapeHtml(rule.raw_yaml || "No YAML source stored.")}</pre>`
        );
      });
    });
  } catch (err) {
    toast(`Failed to load rules: ${err.message}`, "error");
  }
}

function openNewRuleModal() {
  openModal(
    "Create Custom Detection Rule",
    `
      <div class="form-grid">
        <div class="form-field">
          <label for="new-rule-yaml">YAML Rule Definition</label>
          <textarea id="new-rule-yaml" class="code-textarea" rows="16">${escapeHtml(RULE_TEMPLATE)}</textarea>
        </div>
        <div id="rule-validation-msg" style="font-size:12.5px;color:var(--text-muted)"></div>
        <div style="display:flex;justify-content:flex-end;gap:8px">
          <button type="button" class="btn btn-ghost" id="btn-validate-rule">Validate YAML</button>
          <button type="button" class="btn btn-primary" id="btn-save-new-rule">Save &amp; Activate</button>
        </div>
      </div>
    `
  );
  const msgEl = document.getElementById("rule-validation-msg");
  document.getElementById("btn-validate-rule").addEventListener("click", async () => {
    try {
      const res = await api("/api/rules/validate", {
        method: "POST",
        body: JSON.stringify({ yaml_content: document.getElementById("new-rule-yaml").value }),
      });
      msgEl.style.color = "#6ee7b7";
      msgEl.textContent = `Valid rule: ${res.rule.id} (${res.rule.rule_type}, ${res.rule.severity})`;
    } catch (err) {
      msgEl.style.color = "#fca5a5";
      msgEl.textContent = `Invalid: ${err.message}`;
    }
  });
  document.getElementById("btn-save-new-rule").addEventListener("click", async () => {
    try {
      const res = await api("/api/rules", {
        method: "POST",
        body: JSON.stringify({ yaml_content: document.getElementById("new-rule-yaml").value }),
      });
      closeModal();
      toast(`Rule '${res.id}' saved and activated`, "success");
      loadRules();
    } catch (err) {
      msgEl.style.color = "#fca5a5";
      msgEl.textContent = `Error: ${err.message}`;
    }
  });
}

// ------------------------------------------------------------------
// Threat Intel
// ------------------------------------------------------------------
async function loadIntel() {
  const params = new URLSearchParams();
  const q = document.getElementById("intel-search").value.trim();
  const t = document.getElementById("intel-filter-type").value;
  if (q) params.set("search", q);
  if (t) params.set("ioc_type", t);

  try {
    const res = await api(`/api/intel?${params.toString()}`);
    const tbody = document.getElementById("intel-table-body");
    if (!res.items.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state">No indicators match your filters.</td></tr>';
      return;
    }
    tbody.innerHTML = res.items
      .map(
        (ioc) => `
        <tr>
          <td><span class="badge status-false_positive">${escapeHtml(ioc.ioc_type)}</span></td>
          <td class="mono" style="max-width:260px;word-break:break-all">${escapeHtml(ioc.indicator)}</td>
          <td>${escapeHtml(ioc.label)}</td>
          <td><span class="badge sev-${escapeHtml(ioc.severity)}">${escapeHtml(ioc.severity)}</span></td>
          <td class="mono tabular">${ioc.confidence}%</td>
          <td class="mono" style="color:var(--text-muted)">${escapeHtml(ioc.source)}</td>
          <td><button type="button" class="btn btn-ghost btn-sm btn-danger-text btn-del-ioc" data-ioc-id="${escapeHtml(ioc.id)}">Remove</button></td>
        </tr>
      `
      )
      .join("");
    tbody.querySelectorAll(".btn-del-ioc").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          await api(`/api/intel/${encodeURIComponent(btn.dataset.iocId)}`, { method: "DELETE" });
          toast("IOC removed", "success");
          loadIntel();
        } catch (err) {
          toast(err.message, "error");
        }
      });
    });
  } catch (err) {
    toast(`Failed to load Threat Intel: ${err.message}`, "error");
  }
}

function openAddIocModal() {
  openModal(
    "Add Threat Intel Indicator (IOC)",
    `
      <form id="ioc-form" class="form-grid">
        <div class="form-row">
          <div class="form-field">
            <label for="ioc-type">IOC Type</label>
            <select id="ioc-type" class="control-select">
              <option value="ip">IP Address</option>
              <option value="cidr">CIDR Range</option>
              <option value="domain">Domain</option>
              <option value="hash">SHA-256 Hash</option>
            </select>
          </div>
          <div class="form-field">
            <label for="ioc-severity">Severity</label>
            <select id="ioc-severity" class="control-select">
              <option value="critical">Critical</option>
              <option value="high" selected>High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
        </div>
        <div class="form-field">
          <label for="ioc-indicator">Indicator Value</label>
          <input id="ioc-indicator" class="control-input" required placeholder="e.g. 203.0.113.90 or bad-domain.example" />
        </div>
        <div class="form-row">
          <div class="form-field">
            <label for="ioc-label">Threat Label</label>
            <input id="ioc-label" class="control-input" required placeholder="e.g. Known C2 Server" />
          </div>
          <div class="form-field">
            <label for="ioc-confidence">Confidence (0–100)</label>
            <input id="ioc-confidence" type="number" min="0" max="100" value="85" class="control-input" />
          </div>
        </div>
        <div class="form-field">
          <label for="ioc-desc">Description</label>
          <input id="ioc-desc" class="control-input" placeholder="Optional context or feed reference" />
        </div>
        <div style="display:flex;justify-content:flex-end;gap:8px">
          <button type="submit" class="btn btn-primary">Add Indicator</button>
        </div>
      </form>
    `
  );
  document.getElementById("ioc-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/intel", {
        method: "POST",
        body: JSON.stringify({
          ioc_type: document.getElementById("ioc-type").value,
          severity: document.getElementById("ioc-severity").value,
          indicator: document.getElementById("ioc-indicator").value,
          label: document.getElementById("ioc-label").value,
          confidence: Number(document.getElementById("ioc-confidence").value || 85),
          description: document.getElementById("ioc-desc").value,
        }),
      });
      closeModal();
      toast("IOC added to enrichment engine", "success");
      loadIntel();
    } catch (err) {
      toast(err.message, "error");
    }
  });
}

// ------------------------------------------------------------------
// Raw Log Ingestion
// ------------------------------------------------------------------
async function submitIngest() {
  const raw = document.getElementById("ingest-textarea").value.trim();
  const sourceType = document.getElementById("ingest-source-type").value;
  const host = document.getElementById("ingest-host").value.trim() || null;
  if (!raw) {
    toast("Paste one or more raw log lines first.", "error");
    return;
  }
  const resEl = document.getElementById("ingest-result");
  try {
    const res = await api("/api/events/raw", {
      method: "POST",
      body: JSON.stringify({ source_type: sourceType, raw, host }),
    });
    const alertBtns = res.alert_ids
      .map(
        (id) =>
          `<button type="button" class="btn btn-ghost btn-sm btn-open-ingested" data-alert-id="${escapeHtml(id)}">Investigate ${escapeHtml(id)}</button>`
      )
      .join(" ");
    resEl.className = "";
    resEl.innerHTML = `
      <div class="kv-grid" style="margin-bottom:14px">
        <div><div class="kv-label">Events Ingested</div><div class="kv-value" style="font-size:20px;color:#60a5fa">${res.ingested}</div></div>
        <div><div class="kv-label">Alerts Triggered</div><div class="kv-value" style="font-size:20px;color:#fca5a5">${res.alerts_triggered}</div></div>
        <div><div class="kv-label">Parse Errors</div><div class="kv-value">${res.parse_errors}</div></div>
      </div>
      ${alertBtns ? `<div style="display:flex;flex-wrap:wrap;gap:8px">${alertBtns}</div>` : '<div style="color:var(--text-muted);font-size:13px">No detection rules triggered for this batch.</div>'}
    `;
    resEl.querySelectorAll(".btn-open-ingested").forEach((btn) => {
      btn.addEventListener("click", () => openInvestigation(btn.dataset.alertId));
    });
    toast(`Ingested ${res.ingested} events (${res.alerts_triggered} alerts)`, "success");
    loadOverviewBadge();
  } catch (err) {
    toast(err.message, "error");
  }
}

async function loadOverviewBadge() {
  try {
    const dash = await api(`/api/dashboard?hours=${state.hours}`);
    document.getElementById("nav-open-badge").textContent = String(dash.open_alerts);
  } catch {
    // ignore transient poll error
  }
}

// ------------------------------------------------------------------
// Modal helpers
// ------------------------------------------------------------------
function openModal(title, htmlContent) {
  document.getElementById("modal-title").textContent = title;
  document.getElementById("modal-body").innerHTML = htmlContent;
  document.getElementById("modal-backdrop").classList.add("open");
}

function closeModal() {
  document.getElementById("modal-backdrop").classList.remove("open");
}

// ------------------------------------------------------------------
// SSE Live Stream
// ------------------------------------------------------------------
function refreshActiveView() {
  if (state.view === "overview") loadOverview();
  else if (state.view === "alerts") loadAlerts();
  else if (state.view === "events") loadEvents();
  else loadOverviewBadge();
}

function scheduleRefresh() {
  if (state.sseRefreshTimer) return;
  state.sseRefreshTimer = setTimeout(() => {
    state.sseRefreshTimer = null;
    refreshActiveView();
  }, 500);
}

function connectStream() {
  const pill = document.getElementById("stream-status");
  const label = document.getElementById("stream-label");
  const source = new EventSource("/api/stream");

  const markLive = () => {
    pill.classList.add("live");
    pill.classList.remove("error");
    label.textContent = "Live";
  };

  source.onopen = markLive;
  source.addEventListener("connected", markLive);

  ["alert_created", "alert_updated", "event_ingested", "data_reset"].forEach((evtName) => {
    source.addEventListener(evtName, () => scheduleRefresh());
  });

  source.onerror = () => {
    pill.classList.remove("live");
    pill.classList.add("error");
    label.textContent = "Reconnecting";
  };
}

// ------------------------------------------------------------------
// Wire Event Listeners & Boot
// ------------------------------------------------------------------
function bindEvents() {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  document.getElementById("mobile-menu-btn").addEventListener("click", () => {
    document.getElementById("sidebar").classList.toggle("open");
  });

  document.getElementById("window-select").addEventListener("change", (e) => {
    state.hours = Number(e.target.value || 24);
    loadOverview();
  });

  document.getElementById("btn-view-all-alerts").addEventListener("click", () => switchView("alerts"));

  document.getElementById("btn-simulate").addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    const scenario = document.getElementById("sim-scenario-select").value;
    btn.disabled = true;
    try {
      const res = await api("/api/simulate", {
        method: "POST",
        body: JSON.stringify({ scenario, count: 1 }),
      });
      toast(`Simulated '${scenario}': ${res.events_ingested} events, ${res.alerts_touched} alert(s)`, "success");
      refreshActiveView();
    } catch (err) {
      toast(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  });

  // Alerts filters
  ["alerts-search", "alerts-filter-category"].forEach((id) => {
    document.getElementById(id).addEventListener("input", () => loadAlerts());
  });
  ["alerts-filter-severity", "alerts-filter-status"].forEach((id) => {
    document.getElementById(id).addEventListener("change", () => loadAlerts());
  });
  document.getElementById("btn-alerts-refresh").addEventListener("click", loadAlerts);

  document.getElementById("btn-reset-data").addEventListener("click", async () => {
    try {
      await api("/api/reset", { method: "POST" });
      toast("Cleared runtime events and alerts", "info");
      refreshActiveView();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  // Events filters
  document.getElementById("btn-events-search").addEventListener("click", loadEvents);
  ["events-filter-source", "events-intel-only"].forEach((id) => {
    document.getElementById(id).addEventListener("change", loadEvents);
  });
  document.getElementById("events-search").addEventListener("keydown", (e) => {
    if (e.key === "Enter") loadEvents();
  });

  // Rules
  document.getElementById("btn-reload-rules").addEventListener("click", async () => {
    try {
      const res = await api("/api/rules/reload", { method: "POST" });
      toast(`Reloaded ${res.loaded} rules (${res.errors.length} errors)`, "success");
      loadRules();
    } catch (err) {
      toast(err.message, "error");
    }
  });
  document.getElementById("btn-new-rule").addEventListener("click", openNewRuleModal);

  // Intel
  document.getElementById("intel-search").addEventListener("input", loadIntel);
  document.getElementById("intel-filter-type").addEventListener("change", loadIntel);
  document.getElementById("btn-add-ioc").addEventListener("click", openAddIocModal);

  // Ingest
  document.getElementById("btn-load-sample-ingest").addEventListener("click", () => {
    document.getElementById("ingest-textarea").value = SAMPLE_INGEST;
    document.getElementById("ingest-source-type").value = "auto";
  });
  document.getElementById("btn-submit-ingest").addEventListener("click", submitIngest);

  // Drawer & Modal close
  document.getElementById("drawer-close").addEventListener("click", closeDrawer);
  document.getElementById("drawer-backdrop").addEventListener("click", closeDrawer);
  document.getElementById("modal-close").addEventListener("click", closeModal);
  document.getElementById("modal-backdrop").addEventListener("click", (e) => {
    if (e.target.id === "modal-backdrop") closeModal();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeDrawer();
      closeModal();
      return;
    }
    const tag = (e.target && e.target.tagName) || "";
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
    const viewOrder = ["overview", "alerts", "events", "rules", "intel", "ingest"];
    const idx = Number(e.key) - 1;
    if (idx >= 0 && idx < viewOrder.length) {
      switchView(viewOrder[idx]);
    } else if (e.key === "/") {
      const activeSearch = document.querySelector(".view.active input[type='search']");
      if (activeSearch) {
        e.preventDefault();
        activeSearch.focus();
      }
    }
  });

  // Redraw SVG chart smoothly on resize
  window.addEventListener("resize", () => {
    if (state.view === "overview" && state.lastDashboard) {
      renderTimeseriesChart(document.getElementById("timeseries-chart"), state.lastDashboard.timeseries);
    }
  });
}

bindEvents();
connectStream();
loadOverview();
