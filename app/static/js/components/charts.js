/**
 * Responsive pure-SVG data visualizations using real backend telemetry only.
 */

import { ATTACK_CATEGORIES, SEVERITY_META, SEVERITY_ORDER } from "../config.js";
import { el, svgEl } from "../utils/dom.js";
import { createIcon } from "./icons.js";

function chartEmptyState(message) {
  return el(
    "div",
    { className: "empty-state" },
    el("div", { className: "empty-state-icon" }, createIcon("activity")),
    el("p", { className: "text-secondary", text: message, style: "margin:0; max-width:340px;" })
  );
}

export function renderCategoryDistributionChart(categoryBreakdown = []) {
  const byCat = Object.fromEntries(categoryBreakdown.map((item) => [item.category, item]));
  const hasData = categoryBreakdown.some((c) => c.total_attacks > 0);

  if (!hasData) {
    return chartEmptyState("Run a security scan to visualize findings across the five adversarial attack categories.");
  }

  const maxTotal = Math.max(1, ...categoryBreakdown.map((c) => c.total_attacks || 0));
  const readout = el("div", {
    className: "text-muted font-mono",
    style: "font-size: 11.5px; min-height: 18px;",
    text: "Hover a category row to inspect exact counts.",
  });

  const rows = ATTACK_CATEGORIES.map((meta) => {
    const item = byCat[meta.id] || {
      total_attacks: 0,
      vulnerable_count: 0,
      passed_count: 0,
      inconclusive_count: 0,
      error_count: 0,
    };

    const total = item.total_attacks || 0;
    const vulnW = total > 0 ? (item.vulnerable_count / maxTotal) * 100 : 0;
    const passW = total > 0 ? (item.passed_count / maxTotal) * 100 : 0;
    const otherCount = (item.inconclusive_count || 0) + (item.error_count || 0);
    const otherW = total > 0 ? (otherCount / maxTotal) * 100 : 0;

    const svgBar = svgEl(
      "svg",
      {
        viewBox: "0 0 260 12",
        width: "100%",
        height: "12",
        preserveAspectRatio: "none",
        role: "img",
        "aria-label": `${meta.shortLabel}: ${item.vulnerable_count} vulnerable, ${item.passed_count} secure out of ${total}`,
      },
      svgEl("rect", { x: "0", y: "1", width: "260", height: "10", rx: "5", fill: "#1b1c22" }),
      vulnW > 0
        ? svgEl("rect", {
            x: "0",
            y: "1",
            width: ((vulnW / 100) * 260).toFixed(2),
            height: "10",
            rx: "3",
            fill: "#e5484d",
          })
        : null,
      passW > 0
        ? svgEl("rect", {
            x: ((vulnW / 100) * 260).toFixed(2),
            y: "1",
            width: ((passW / 100) * 260).toFixed(2),
            height: "10",
            rx: "3",
            fill: "#22c58b",
          })
        : null,
      otherW > 0
        ? svgEl("rect", {
            x: (((vulnW + passW) / 100) * 260).toFixed(2),
            y: "1",
            width: ((otherW / 100) * 260).toFixed(2),
            height: "10",
            rx: "3",
            fill: "#e5a00d",
          })
        : null
    );

    const rowEl = el(
      "div",
      {
        style: "display:flex; flex-direction:column; gap:5px; padding:6px 8px; border-radius:6px; transition:background 120ms ease;",
        on: {
          mouseenter: () => {
            rowEl.style.background = "var(--bg-elevated)";
            readout.textContent =
              `${meta.label} — Vulnerable: ${item.vulnerable_count}, Secure: ${item.passed_count}, ` +
              `Inconclusive: ${item.inconclusive_count || 0}, Errors: ${item.error_count || 0}`;
          },
          mouseleave: () => {
            rowEl.style.background = "transparent";
          },
        },
      },
      el(
        "div",
        { className: "flex items-center justify-between gap-2", style: "font-size:12px;" },
        el("span", { text: meta.shortLabel, style: "font-weight:500;" }),
        el("span", {
          className: "font-mono text-secondary",
          text: total > 0 ? `${item.vulnerable_count} vuln / ${total}` : "0 tested",
        })
      ),
      svgBar
    );
    return rowEl;
  });

  const legend = el(
    "div",
    { className: "chart-legend" },
    el("span", { className: "legend-item" }, el("span", { className: "legend-swatch", style: "background:#e5484d;" }), "Vulnerable"),
    el("span", { className: "legend-item" }, el("span", { className: "legend-swatch", style: "background:#22c58b;" }), "Secure"),
    el("span", { className: "legend-item" }, el("span", { className: "legend-swatch", style: "background:#e5a00d;" }), "Inconclusive / Error")
  );

  return el("div", { className: "chart-box" }, rows, legend, readout);
}

export function renderSeverityDistributionChart(severityBreakdown = []) {
  const bySev = Object.fromEntries(severityBreakdown.map((item) => [item.severity, item]));
  const totalVulns = severityBreakdown.reduce((acc, s) => acc + (s.vulnerable_count || 0), 0);
  const totalTested = severityBreakdown.reduce((acc, s) => acc + (s.total_attacks || 0), 0);

  if (totalTested === 0) {
    return chartEmptyState("Severity breakdown appears once attack verdicts are collected.");
  }

  let cursor = 0;
  const barSegments = [];
  for (const sev of SEVERITY_ORDER) {
    const count = bySev[sev]?.vulnerable_count || 0;
    if (count > 0 && totalVulns > 0) {
      const width = (count / totalVulns) * 320;
      barSegments.push(
        svgEl("rect", {
          x: cursor.toFixed(2),
          y: "0",
          width: Math.max(4, width).toFixed(2),
          height: "18",
          fill: SEVERITY_META[sev].color,
        })
      );
      cursor += width;
    }
  }

  const stackedSvg = svgEl(
    "svg",
    {
      viewBox: "0 0 320 18",
      width: "100%",
      height: "18",
      preserveAspectRatio: "none",
      style: "border-radius:9px; overflow:hidden; background:#1b1c22;",
      role: "img",
      "aria-label": `Severity distribution across ${totalVulns} vulnerabilities`,
    },
    barSegments.length > 0
      ? barSegments
      : svgEl("rect", { x: "0", y: "0", width: "320", height: "18", fill: "#22c58b", opacity: "0.4" })
  );

  const list = el(
    "div",
    { style: "display:flex; flex-direction:column; gap:8px; margin-top:4px;" },
    SEVERITY_ORDER.map((sev) => {
      const meta = SEVERITY_META[sev];
      const item = bySev[sev] || { total_attacks: 0, vulnerable_count: 0, passed_count: 0 };
      const vulnShare = totalVulns > 0 ? Math.round((item.vulnerable_count / totalVulns) * 100) : 0;
      return el(
        "div",
        {
          className: "flex items-center justify-between gap-2",
          style: "padding:7px 10px; border-radius:6px; background:var(--bg-elevated); border:1px solid var(--border-subtle);",
        },
        el(
          "div",
          { className: "flex items-center gap-2" },
          el("span", { className: "legend-swatch", style: `background:${meta.color};` }),
          el("span", { text: meta.label, style: "font-weight:500; font-size:12.5px;" })
        ),
        el("span", {
          className: "font-mono text-secondary",
          style: "font-size:12px;",
          text: `${item.vulnerable_count} vuln (${vulnShare}%) · ${item.total_attacks} total`,
        })
      );
    })
  );

  return el(
    "div",
    { className: "chart-box" },
    stackedSvg,
    el("div", {
      className: "text-secondary",
      style: "font-size:12px;",
      text: totalVulns > 0
        ? `${totalVulns} confirmed vulnerable finding(s) across ${totalTested} executed test(s).`
        : `Zero confirmed vulnerabilities across ${totalTested} executed test(s).`,
    }),
    list
  );
}

export function renderBeforeAfterChart(categoryBreakdown = []) {
  if (!categoryBreakdown || categoryBreakdown.length === 0) {
    return chartEmptyState("Run patch re-verification to compare original vs. remaining vulnerabilities.");
  }

  const maxCount = Math.max(
    1,
    ...categoryBreakdown.map((c) => Math.max(c.original_vulnerable_count || 0, c.remaining_vulnerability_count || 0))
  );

  const rows = categoryBreakdown.map((item) => {
    const meta = ATTACK_CATEGORIES.find((c) => c.id === item.category);
    const label = meta ? meta.shortLabel : item.category;
    const beforeW = ((item.original_vulnerable_count || 0) / maxCount) * 220;
    const afterW = ((item.remaining_vulnerability_count || 0) / maxCount) * 220;

    const svgBars = svgEl(
      "svg",
      {
        viewBox: "0 0 220 24",
        width: "100%",
        height: "24",
        preserveAspectRatio: "none",
        role: "img",
        "aria-label": `${label}: ${item.original_vulnerable_count} before, ${item.remaining_vulnerability_count} after`,
      },
      svgEl("rect", { x: "0", y: "2", width: "220", height: "8", rx: "4", fill: "#1b1c22" }),
      beforeW > 0
        ? svgEl("rect", { x: "0", y: "2", width: Math.max(4, beforeW).toFixed(2), height: "8", rx: "4", fill: "#f76b15" })
        : null,
      svgEl("rect", { x: "0", y: "14", width: "220", height: "8", rx: "4", fill: "#1b1c22" }),
      afterW > 0
        ? svgEl("rect", { x: "0", y: "14", width: Math.max(4, afterW).toFixed(2), height: "8", rx: "4", fill: "#e5484d" })
        : svgEl("rect", { x: "0", y: "14", width: "220", height: "8", rx: "4", fill: "#22c58b", opacity: "0.3" })
    );

    return el(
      "div",
      { style: "display:flex; flex-direction:column; gap:4px; padding:6px 0;" },
      el(
        "div",
        { className: "flex items-center justify-between gap-2", style: "font-size:12px;" },
        el("span", { text: label, style: "font-weight:500;" }),
        el("span", {
          className: "font-mono text-secondary",
          text: `Before: ${item.original_vulnerable_count} → After: ${item.remaining_vulnerability_count} (Resolved: ${item.resolved_count})`,
        })
      ),
      svgBars
    );
  });

  const legend = el(
    "div",
    { className: "chart-legend" },
    el("span", { className: "legend-item" }, el("span", { className: "legend-swatch", style: "background:#f76b15;" }), "Original Vulnerabilities"),
    el("span", { className: "legend-item" }, el("span", { className: "legend-swatch", style: "background:#e5484d;" }), "Remaining After Patch"),
    el("span", { className: "legend-item" }, el("span", { className: "legend-swatch", style: "background:#22c58b;" }), "Zero Remaining")
  );

  return el("div", { className: "chart-box" }, rows, legend);
}
