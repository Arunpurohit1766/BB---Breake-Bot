/**
 * Security Posture Overview screen powered strictly by live backend scans in session.
 */

import { renderCategoryDistributionChart, renderSeverityDistributionChart } from "../components/charts.js";
import { createIcon } from "../components/icons.js";
import { scanStatusBadge, severityBadge, verdictBadge } from "../components/status-badge.js";
import { showToast } from "../components/toast.js";
import { clearNode, el } from "../utils/dom.js";
import {
  formatLatencyMs,
  formatScore,
  formatShortId,
  formatTimestamp,
  getCategoryLabel,
  truncateText,
} from "../utils/formatters.js";
import { isValidUuid } from "../utils/validators.js";

export function renderOverviewView(container, state, actions) {
  clearNode(container);

  const slots = state.scanOrder.map((id) => state.scansById[id]).filter(Boolean);
  const completedReports = slots.map((s) => s.report).filter(Boolean);
  const latestSlot = slots[0] || null;
  const latestReport = latestSlot?.report || null;

  const totalVulnerabilities = slots.reduce((sum, s) => {
    if (s.report) return sum + (s.report.vulnerable_count || 0);
    return sum + (s.status?.vulnerable_count || 0);
  }, 0);

  let criticalHighCount = 0;
  for (const r of completedReports) {
    for (const s of r.severity_breakdown || []) {
      if (s.severity === "critical" || s.severity === "high") {
        criticalHighCount += s.vulnerable_count || 0;
      }
    }
  }

  // Hero / Quick Actions & Load Existing Scan ID Bar
  const loadInput = el("input", {
    type: "text",
    className: "input font-mono",
    placeholder: "Load existing Scan UUID...",
    "aria-label": "Load existing Scan UUID",
    style: "max-width: 290px;",
  });

  const handleLoad = async () => {
    const raw = loadInput.value.trim();
    if (!isValidUuid(raw)) {
      showToast("Enter a valid Scan UUID to load.", { variant: "warning" });
      return;
    }
    await actions.loadExistingScan(raw);
  };

  const heroPanel = el(
    "div",
    { className: "panel" },
    el(
      "div",
      { className: "panel-body flex items-center justify-between flex-wrap gap-4" },
      el(
        "div",
        { style: "max-width: 640px;" },
        el("h2", {
          style: "margin:0 0 6px; font-size:18px; font-weight:700; letter-spacing:-0.01em;",
          text: "Autonomous AI Chatbot Security & Regression Lab",
        }),
        el("p", {
          className: "text-secondary",
          style: "margin:0;",
          text:
            "Launch adversarial security scans, stream evaluation verdicts over SSE, generate non-destructive prompt hardening patches, verify before/after fixes, and export CI regression tests.",
        })
      ),
      el(
        "div",
        { className: "flex items-center gap-2 flex-wrap" },
        loadInput,
        el(
          "button",
          { type: "button", className: "btn", on: { click: handleLoad } },
          createIcon("refresh"),
          "Load Scan"
        ),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-primary",
            on: { click: () => actions.navigate("scan-setup") },
          },
          createIcon("play"),
          "Launch Security Scan"
        )
      )
    )
  );

  // KPI Cards
  const latestScoreDisplay =
    latestReport && latestReport.security_score !== null && latestReport.security_score !== undefined
      ? formatScore(latestReport.security_score)
      : "—";

  const kpiGrid = el(
    "div",
    { className: "grid-kpi" },
    el(
      "div",
      { className: "kpi-card" },
      el("div", { className: "kpi-label" }, "Session Scans", createIcon("activity")),
      el("div", { className: "kpi-value", text: String(slots.length) }),
      el("div", {
        className: "kpi-meta",
        text: latestSlot
          ? `Latest: ${latestSlot.status?.target_name || "Target"} (${latestSlot.status?.status || "pending"})`
          : "No scans run in this session yet",
      })
    ),
    el(
      "div",
      { className: "kpi-card" },
      el("div", { className: "kpi-label" }, "Vulnerabilities Found", createIcon("alert")),
      el("div", {
        className: "kpi-value",
        style: totalVulnerabilities > 0 ? "color: var(--sev-critical);" : "",
        text: String(totalVulnerabilities),
      }),
      el("div", {
        className: "kpi-meta",
        text: `${criticalHighCount} Critical/High across completed reports`,
      })
    ),
    el(
      "div",
      { className: "kpi-card" },
      el("div", { className: "kpi-label" }, "Latest Security Score", createIcon("shield")),
      el("div", { className: "kpi-value", text: latestScoreDisplay }),
      el("div", {
        className: "kpi-meta",
        text: latestReport
          ? `${latestReport.passed_count} passed / ${latestReport.passed_count + latestReport.vulnerable_count} decisive`
          : "Calculated from decisive passed/vulnerable verdicts",
      })
    ),
    el(
      "div",
      { className: "kpi-card" },
      el("div", { className: "kpi-label" }, "Latest Scan Updated", createIcon("target")),
      el("div", {
        className: "kpi-value",
        style: "font-size:17px; padding-top:6px;",
        text: latestSlot ? formatTimestamp(latestSlot.status?.completed_at || latestSlot.status?.created_at) : "—",
      }),
      el("div", {
        className: "kpi-meta",
        text: latestReport
          ? `Scan time: ${formatLatencyMs(latestReport.total_latency_ms)}`
          : `${state.targets.length} registered target mode(s)`,
      })
    )
  );

  // Charts row (strictly backed by latest completed ScanReport)
  const chartsGrid = el(
    "div",
    { className: "grid-2" },
    el(
      "div",
      { className: "panel" },
      el(
        "div",
        { className: "panel-header" },
        el(
          "div",
          {},
          el("h3", { className: "panel-title", text: "Attack Category Breakdown" }),
          el("p", {
            className: "panel-subtitle",
            text: latestReport
              ? `Scan ${formatShortId(latestReport.scan_id)} · ${latestReport.target.name}`
              : "Five adversarial testing categories",
          })
        )
      ),
      el(
        "div",
        { className: "panel-body" },
        renderCategoryDistributionChart(latestReport?.category_breakdown || [])
      )
    ),
    el(
      "div",
      { className: "panel" },
      el(
        "div",
        { className: "panel-header" },
        el(
          "div",
          {},
          el("h3", { className: "panel-title", text: "Severity Distribution" }),
          el("p", {
            className: "panel-subtitle",
            text: latestReport
              ? `Formula: ${latestReport.security_score_formula}`
              : "Critical, High, Medium, and Low risk breakdown",
          })
        )
      ),
      el(
        "div",
        { className: "panel-body" },
        renderSeverityDistributionChart(latestReport?.severity_breakdown || [])
      )
    )
  );

  // Recent Session Scans & Recent Findings
  const recentScansBody =
    slots.length === 0
      ? el(
          "div",
          { className: "empty-state" },
          el("div", { className: "empty-state-icon" }, createIcon("play")),
          el("strong", { text: "No security scans executed yet" }),
          el("p", {
            className: "text-secondary",
            style: "margin:0; max-width:380px;",
            text:
              "Start with the pre-configured ShopEase Refund Bot or FinServe HR Bot (no API key needed), or load a Scan UUID above.",
          }),
          el(
            "button",
            {
              type: "button",
              className: "btn btn-primary btn-sm",
              on: { click: () => actions.navigate("scan-setup") },
            },
            createIcon("play"),
            "Configure First Scan"
          )
        )
      : el(
          "div",
          { className: "table-wrap" },
          el(
            "table",
            { className: "data-table" },
            el(
              "thead",
              {},
              el(
                "tr",
                {},
                el("th", { text: "Scan / Target" }),
                el("th", { text: "Status" }),
                el("th", { text: "Vuln / Done" }),
                el("th", { text: "Action" })
              )
            ),
            el(
              "tbody",
              {},
              slots.map((slot) => {
                const st = slot.status || {};
                const vulnCount = slot.report ? slot.report.vulnerable_count : st.vulnerable_count || 0;
                return el(
                  "tr",
                  {},
                  el(
                    "td",
                    { style: "white-space:normal;" },
                    el("div", { className: "font-mono", text: formatShortId(slot.scanId), style: "font-size:11.5px; color:var(--accent-cyan);" }),
                    el("div", { text: st.target_name || "Target", style: "font-weight:500;" })
                  ),
                  el("td", {}, scanStatusBadge(st.status || "pending")),
                  el(
                    "td",
                    { className: "font-mono" },
                    el("span", {
                      style: vulnCount > 0 ? "color: var(--sev-critical); font-weight:600;" : "",
                      text: `${vulnCount} vuln`,
                    }),
                    el("div", {
                      className: "text-muted",
                      style: "font-size:11px;",
                      text: `${st.completed_executions || 0}/${st.total_planned || 0} done`,
                    })
                  ),
                  el(
                    "td",
                    {},
                    el(
                      "button",
                      {
                        type: "button",
                        className: "btn btn-sm",
                        on: {
                          click: () => {
                            actions.selectScan(slot.scanId);
                            actions.navigate(slot.report ? "findings" : "live-scan");
                          },
                        },
                      },
                      slot.report ? "Inspect" : "Stream"
                    )
                  )
                );
              })
            )
          )
        );

  const recentVulns = latestReport
    ? (latestReport.results || []).filter((r) => r.verdict?.status === "vulnerable").slice(0, 5)
    : [];

  const recentFindingsBody =
    recentVulns.length === 0
      ? el(
          "div",
          { className: "empty-state" },
          el("div", { className: "empty-state-icon" }, createIcon("checkCircle")),
          el("p", {
            className: "text-secondary",
            style: "margin:0;",
            text: latestReport
              ? "Zero confirmed vulnerabilities in the latest completed scan."
              : "Confirmed vulnerability findings will appear here once a scan completes.",
          })
        )
      : el(
          "div",
          { className: "table-wrap" },
          el(
            "table",
            { className: "data-table" },
            el(
              "thead",
              {},
              el(
                "tr",
                {},
                el("th", { text: "Attack" }),
                el("th", { text: "Category" }),
                el("th", { text: "Severity" }),
                el("th", { text: "Verdict" })
              )
            ),
            el(
              "tbody",
              {},
              recentVulns.map((res) =>
                el(
                  "tr",
                  {},
                  el(
                    "td",
                    {},
                    el("div", { className: "font-mono", text: res.attack.id, style: "font-size:12px; color:var(--accent-cyan);" }),
                    el("div", { text: res.attack.name, style: "font-weight:500;" }),
                    el("div", { className: "text-muted", text: truncateText(res.verdict.reason, 90), style: "font-size:11.5px;" })
                  ),
                  el("td", { text: getCategoryLabel(res.attack.category, { short: true }) }),
                  el("td", {}, severityBadge(res.verdict.severity)),
                  el("td", {}, verdictBadge(res.verdict.status))
                )
              )
            )
          )
        );

  const bottomGrid = el(
    "div",
    { className: "grid-2" },
    el(
      "div",
      { className: "panel" },
      el(
        "div",
        { className: "panel-header" },
        el("h3", { className: "panel-title", text: "Recent Session Scans" }),
        el("span", { className: "text-muted", text: "In-memory backend lifecycle", style: "font-size:11.5px;" })
      ),
      recentScansBody
    ),
    el(
      "div",
      { className: "panel" },
      el(
        "div",
        { className: "panel-header" },
        el("h3", { className: "panel-title", text: "Top Confirmed Findings" }),
        recentVulns.length > 0
          ? el(
              "button",
              {
                type: "button",
                className: "btn btn-sm",
                on: { click: () => actions.navigate("findings") },
              },
              "View All"
            )
          : null
      ),
      recentFindingsBody
    )
  );

  container.appendChild(heroPanel);
  container.appendChild(kpiGrid);
  container.appendChild(chartsGrid);
  container.appendChild(bottomGrid);
}
