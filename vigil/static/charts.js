/**
 * Crisp dependency-free SVG charting for Vigil's dark SOC dashboard.
 */

const SVG_NS = "http://www.w3.org/2000/svg";

function svgEl(tag, attrs = {}) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs)) {
    el.setAttribute(key, String(value));
  }
  return el;
}

function buildPath(points) {
  if (!points.length) return "";
  return points
    .map((p, idx) => `${idx === 0 ? "M" : "L"} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`)
    .join(" ");
}

export function renderTimeseriesChart(container, series) {
  container.innerHTML = "";
  if (!series || !series.length) {
    container.innerHTML = '<div class="empty-state">No telemetry recorded for this time window yet.</div>';
    return;
  }

  const width = Math.max(360, container.clientWidth || 680);
  const height = 225;
  const pad = { top: 18, right: 16, bottom: 32, left: 36 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;

  const maxAlerts = Math.max(4, ...series.map((d) => d.alerts), ...series.map((d) => d.high_critical));
  const maxEvents = Math.max(10, ...series.map((d) => d.events));

  const xAt = (idx) =>
    series.length === 1 ? pad.left + plotW / 2 : pad.left + (idx / (series.length - 1)) * plotW;
  const yAlert = (val) => pad.top + plotH - (val / maxAlerts) * plotH;
  const yEvent = (val) => pad.top + plotH - (val / maxEvents) * (plotH * 0.85);

  const svg = svgEl("svg", {
    class: "chart-svg",
    viewBox: `0 0 ${width} ${height}`,
  });

  // Red gradient area fill
  const defs = svgEl("defs");
  const grad = svgEl("linearGradient", { id: "vigil-red-area", x1: "0", y1: "0", x2: "0", y2: "1" });
  grad.appendChild(svgEl("stop", { offset: "0%", "stop-color": "#e53935", "stop-opacity": "0.28" }));
  grad.appendChild(svgEl("stop", { offset: "100%", "stop-color": "#e53935", "stop-opacity": "0.0" }));
  defs.appendChild(grad);
  svg.appendChild(defs);

  // Horizontal subtle reference guides
  const ticks = 4;
  for (let i = 0; i <= ticks; i++) {
    const val = Math.round((maxAlerts / ticks) * i);
    const y = yAlert(val);
    svg.appendChild(
      svgEl("line", {
        x1: pad.left,
        x2: width - pad.right,
        y1: y,
        y2: y,
        stroke: "rgba(148, 163, 184, 0.12)",
        "stroke-dasharray": i === 0 ? "" : "3 4",
      })
    );
    const label = svgEl("text", {
      x: pad.left - 8,
      y: y + 4,
      fill: "#64748b",
      "font-size": "10.5",
      "font-family": "JetBrains Mono, monospace",
      "text-anchor": "end",
    });
    label.textContent = String(val);
    svg.appendChild(label);
  }

  // Event volume subtle bars in background
  const barW = Math.max(6, Math.min(24, (plotW / series.length) * 0.42));
  series.forEach((d, idx) => {
    const x = xAt(idx) - barW / 2;
    const y = yEvent(d.events);
    const h = Math.max(0, pad.top + plotH - y);
    svg.appendChild(
      svgEl("rect", {
        x,
        y,
        width: barW,
        height: h,
        rx: 2,
        fill: "rgba(59, 130, 246, 0.18)",
      })
    );
  });

  // Alert area + stroke
  const alertPts = series.map((d, idx) => ({ x: xAt(idx), y: yAlert(d.alerts) }));
  const highPts = series.map((d, idx) => ({ x: xAt(idx), y: yAlert(d.high_critical) }));

  const areaPath = `${buildPath(alertPts)} L ${alertPts[alertPts.length - 1].x.toFixed(1)} ${(pad.top + plotH).toFixed(1)} L ${alertPts[0].x.toFixed(1)} ${(pad.top + plotH).toFixed(1)} Z`;
  svg.appendChild(svgEl("path", { d: areaPath, fill: "url(#vigil-red-area)" }));

  svg.appendChild(
    svgEl("path", {
      d: buildPath(highPts),
      fill: "none",
      stroke: "#f59e0b",
      "stroke-width": "1.6",
      "stroke-dasharray": "4 3",
      "stroke-linejoin": "round",
    })
  );

  svg.appendChild(
    svgEl("path", {
      d: buildPath(alertPts),
      fill: "none",
      stroke: "#e53935",
      "stroke-width": "2.2",
      "stroke-linejoin": "round",
      "stroke-linecap": "round",
    })
  );

  // X-axis labels (avoid crowding penultimate label next to final label)
  const step = series.length > 8 ? 2 : 1;
  series.forEach((d, idx) => {
    const isLast = idx === series.length - 1;
    if (!isLast && (idx % step !== 0 || series.length - 1 - idx < step)) return;
    const lbl = svgEl("text", {
      x: xAt(idx),
      y: height - 8,
      fill: "#64748b",
      "font-size": "10.5",
      "font-family": "JetBrains Mono, monospace",
      "text-anchor": idx === 0 ? "start" : isLast ? "end" : "middle",
    });
    lbl.textContent = d.label;
    svg.appendChild(lbl);
  });

  // Hover guide line & dots
  const guide = svgEl("line", {
    x1: 0,
    x2: 0,
    y1: pad.top,
    y2: pad.top + plotH,
    stroke: "rgba(241, 245, 249, 0.25)",
    "stroke-width": "1",
    opacity: "0",
  });
  svg.appendChild(guide);

  const dot = svgEl("circle", { r: 4, fill: "#e53935", stroke: "#0b0e12", "stroke-width": 2, opacity: "0" });
  svg.appendChild(dot);

  const tooltip = document.createElement("div");
  tooltip.className = "chart-tooltip";
  container.appendChild(svg);
  container.appendChild(tooltip);

  // Interactive hit bands
  const bandW = plotW / series.length;
  series.forEach((d, idx) => {
    const band = svgEl("rect", {
      x: xAt(idx) - bandW / 2,
      y: pad.top,
      width: bandW,
      height: plotH,
      fill: "transparent",
      style: "cursor: crosshair",
    });
    band.addEventListener("mouseenter", () => {
      const cx = xAt(idx);
      guide.setAttribute("x1", String(cx));
      guide.setAttribute("x2", String(cx));
      guide.setAttribute("opacity", "1");
      dot.setAttribute("cx", String(cx));
      dot.setAttribute("cy", String(yAlert(d.alerts)));
      dot.setAttribute("opacity", "1");

      tooltip.innerHTML = `
        <div class="tooltip-title">${d.label} UTC</div>
        <div class="tooltip-row"><span>Alerts</span><strong style="color:#fca5a5">${d.alerts}</strong></div>
        <div class="tooltip-row"><span>High / Crit</span><strong style="color:#fcd34d">${d.high_critical}</strong></div>
        <div class="tooltip-row"><span>Events</span><strong style="color:#93c5fd">${d.events}</strong></div>
      `;
      const leftPx = Math.min(width - 155, Math.max(8, cx + 10));
      tooltip.style.left = `${leftPx}px`;
      tooltip.style.top = "12px";
      tooltip.classList.add("visible");
    });
    band.addEventListener("mouseleave", () => {
      guide.setAttribute("opacity", "0");
      dot.setAttribute("opacity", "0");
      tooltip.classList.remove("visible");
    });
    svg.appendChild(band);
  });
}

export function renderSeverityDonut(container, severityCounts) {
  container.innerHTML = "";
  const order = [
    { key: "critical", label: "Critical", color: "#ff4d4f" },
    { key: "high", label: "High", color: "#e53935" },
    { key: "medium", label: "Medium", color: "#f59e0b" },
    { key: "low", label: "Low", color: "#3b82f6" },
  ];
  const values = order.map((item) => ({
    ...item,
    count: Number((severityCounts && severityCounts[item.key]) || 0),
  }));
  const total = values.reduce((sum, v) => sum + v.count, 0);

  if (!total) {
    container.innerHTML = '<div class="empty-state">No alerts classified yet.</div>';
    return;
  }

  const size = 152;
  const cx = size / 2;
  const cy = size / 2;
  const radius = 58;
  const circumference = 2 * Math.PI * radius;

  const wrap = document.createElement("div");
  wrap.className = "donut-wrap";

  const svg = svgEl("svg", {
    viewBox: `0 0 ${size} ${size}`,
    width: String(size),
    height: String(size),
    class: "donut-svg",
  });

  // Track circle
  svg.appendChild(
    svgEl("circle", {
      cx,
      cy,
      r: radius,
      fill: "none",
      stroke: "rgba(148, 163, 184, 0.12)",
      "stroke-width": 16,
    })
  );

  let offset = 0;
  values.forEach((v) => {
    if (!v.count) return;
    const seg = (v.count / total) * circumference;
    const gap = values.filter((x) => x.count > 0).length > 1 ? 2.5 : 0;
    const dashLen = Math.max(2, seg - gap);
    svg.appendChild(
      svgEl("circle", {
        cx,
        cy,
        r: radius,
        fill: "none",
        stroke: v.color,
        "stroke-width": 16,
        "stroke-dasharray": `${dashLen.toFixed(2)} ${circumference.toFixed(2)}`,
        "stroke-dashoffset": (-offset).toFixed(2),
        transform: `rotate(-90 ${cx} ${cy})`,
        style: "transition: stroke-dasharray 320ms ease",
      })
    );
    offset += seg;
  });

  const numText = svgEl("text", {
    x: cx,
    y: cy - 2,
    fill: "#f1f5f9",
    "font-size": "24",
    "font-weight": "700",
    "font-family": "Inter, sans-serif",
    "text-anchor": "middle",
    "dominant-baseline": "central",
  });
  numText.textContent = String(total);
  svg.appendChild(numText);

  const subText = svgEl("text", {
    x: cx,
    y: cy + 20,
    fill: "#64748b",
    "font-size": "10",
    "font-weight": "600",
    "letter-spacing": "0.08em",
    "font-family": "Inter, sans-serif",
    "text-anchor": "middle",
  });
  subText.textContent = "ALERTS";
  svg.appendChild(subText);

  const legend = document.createElement("div");
  legend.className = "donut-legend";
  legend.innerHTML = values
    .map((v) => {
      const pct = Math.round((v.count / total) * 100);
      return `
        <div class="donut-legend-row" data-sev="${v.key}">
          <span class="donut-dot" style="background:${v.color}"></span>
          <span class="donut-name">${v.label}</span>
          <span class="donut-val tabular">${v.count} <em>${pct}%</em></span>
        </div>
      `;
    })
    .join("");

  wrap.appendChild(svg);
  wrap.appendChild(legend);
  container.appendChild(wrap);
}
