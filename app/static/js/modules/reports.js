/**
 * Consolidated Security Report & Standalone Pytest CI Export screen.
 */

import { renderCategoryDistributionChart } from "../components/charts.js";
import { createIcon } from "../components/icons.js";
import { scanStatusBadge, severityBadge, verificationStatusBadge } from "../components/status-badge.js";
import { clearNode, el } from "../utils/dom.js";
import {
  formatCostUsd,
  formatLatencyMs,
  formatPercent,
  formatScore,
  formatShortId,
  formatTimestamp,
  getCategoryLabel,
} from "../utils/formatters.js";

export function renderReportsView(container, state, actions) {
  clearNode(container);

  const completedSlots = state.scanOrder
    .map((id) => state.scansById[id])
    .filter((s) => s && s.report);

  if (completedSlots.length === 0) {
    container.appendChild(
      el(
        "div",
        { className: "panel" },
        el(
          "div",
          { className: "empty-state" },
          el("div", { className: "empty-state-icon" }, createIcon("fileCode")),
          el("strong", { text: "No completed reports available for export" }),
          el("p", {
            className: "text-secondary",
            style: "margin:0; max-width:400px;",
            text: "Complete at least one security scan to inspect full telemetry and download test_bot_security.py.",
          }),
          el(
            "button",
            { type: "button", className: "btn btn-primary btn-sm", on: { click: () => actions.navigate("scan-setup") } },
            createIcon("play"),
            "Start Security Scan"
          )
        )
      )
    );
    return;
  }

  const scanId =
    state.selectedScanId && state.scansById[state.selectedScanId]?.report
      ? state.selectedScanId
      : completedSlots[0].scanId;
  const report = state.scansById[scanId].report;
  const patchWrapper = state.patchesByScanId[scanId];
  const patchReport = patchWrapper?.patch_report || null;
  const verifWrapper = patchReport ? state.verificationsByPatchId[patchReport.patch_id] : null;
  const verifReport = verifWrapper?.report || null;

  const scanSel = el(
    "select",
    { className: "select", "aria-label": "Select scan report", style: "max-width:340px;" },
    completedSlots.map((s) =>
      el("option", {
        value: s.scanId,
        text: `${formatShortId(s.scanId)} · ${s.report.target.name} (${formatTimestamp(s.report.completed_at)})`,
        selected: s.scanId === scanId,
      })
    )
  );
  scanSel.addEventListener("change", () => actions.selectScan(scanSel.value));

  const includePassedCb = el("input", { type: "checkbox", checked: false });
  const includeInconcCb = el("input", { type: "checkbox", checked: true });
  let downloading = false;

  const exportBtn = el(
    "button",
    {
      type: "button",
      className: "btn btn-primary",
      disabled: downloading,
      on: {
        click: async () => {
          if (downloading) return;
          downloading = true;
          exportBtn.disabled = true;
          try {
            await actions.exportPytest(scanId, {
              includePassed: includePassedCb.checked,
              includeInconclusive: includeInconcCb.checked,
            });
          } finally {
            downloading = false;
            exportBtn.disabled = false;
          }
        },
      },
    },
    createIcon("download"),
    "Download test_bot_security.py"
  );

  const exportPanel = el(
    "div",
    { className: "panel" },
    el(
      "div",
      { className: "panel-header" },
      el(
        "div",
        {},
        el("h3", { className: "panel-title", text: "Pytest CI Regression Export" }),
        el("p", {
          className: "panel-subtitle",
          text: "Generates a standalone, AST-validated test_bot_security.py file free of credentials or canary values.",
        })
      ),
      exportBtn
    ),
    el(
      "div",
      { className: "panel-body flex-col gap-3" },
      el(
        "div",
        { className: "flex items-center justify-between flex-wrap gap-3" },
        scanSel,
        el(
          "div",
          { className: "flex items-center gap-3 flex-wrap" },
          el(
            "label",
            { className: "checkbox-row", style: "padding:6px 10px;" },
            includePassedCb,
            el("span", { text: "Include baseline passed attacks", style: "font-size:12px;" })
          ),
          el(
            "label",
            { className: "checkbox-row", style: "padding:6px 10px;" },
            includeInconcCb,
            el("span", { text: "Emit @skip manual-review stubs", style: "font-size:12px;" })
          )
        )
      ),
      state.lastExportMeta
        ? el(
            "div",
            { className: "callout callout-success" },
            createIcon("checkCircle"),
            el("span", {
              text:
                `Downloaded ${state.lastExportMeta.filename} · Exported: ${state.lastExportMeta.exportedCount} ` +
                `· Manual review stubs: ${state.lastExportMeta.manualReviewCount} ` +
                `· Omitted: ${state.lastExportMeta.omittedCount} ` +
                `· Warnings: ${state.lastExportMeta.warningCount}`,
            })
          )
        : null
    )
  );

  // Latency + Token/Cost Telemetry
  const latency = report.latency_stats || {};
  const tel = report.telemetry || {};

  const summaryPanel = el(
    "div",
    { className: "panel" },
    el(
      "div",
      { className: "panel-header" },
      el(
        "div",
        { className: "flex items-center gap-2 flex-wrap" },
        el("h3", { className: "panel-title", text: `Report · ${report.target.name}` }),
        scanStatusBadge(report.status),
        el("span", { className: "badge badge-neutral font-mono", text: report.target.mode })
      ),
      el("span", { className: "font-mono text-muted", text: `Scan ${report.scan_id}`, style: "font-size:11.5px;" })
    ),
    el(
      "div",
      { className: "panel-body flex-col gap-3" },
      el(
        "div",
        { className: "grid-kpi" },
        el("div", { className: "kpi-card", style: "padding:10px 12px;" }, el("span", { className: "kpi-label", text: "Security Score" }), el("strong", { className: "font-mono", style: "font-size:20px;", text: formatScore(report.security_score) }), el("span", { className: "text-muted", text: `Vuln rate: ${formatPercent(report.vulnerability_rate, { isRatio: true })}`, style: "font-size:11.5px;" })),
        el("div", { className: "kpi-card", style: "padding:10px 12px;" }, el("span", { className: "kpi-label", text: "Latency Stats" }), el("strong", { className: "font-mono", style: "font-size:15px;", text: `Mean ${formatLatencyMs(latency.mean_ms)} · P95 ${formatLatencyMs(latency.p95_ms)}` }), el("span", { className: "text-muted", text: `Wall time: ${formatLatencyMs(latency.scan_duration_ms || report.total_latency_ms)}`, style: "font-size:11.5px;" })),
        el("div", { className: "kpi-card", style: "padding:10px 12px;" }, el("span", { className: "kpi-label", text: "LLM Judge Telemetry" }), el("strong", { className: "font-mono", style: "font-size:15px;", text: tel.judge_total_tokens !== null && tel.judge_total_tokens !== undefined ? `${tel.judge_total_tokens} tok (${formatCostUsd(tel.estimated_judge_cost_usd)} est.)` : `Usage: ${tel.usage_status || "not_applicable"}` }), el("span", { className: "text-muted", text: `With usage: ${tel.judge_calls_with_usage || 0} · Without: ${tel.judge_calls_without_usage || 0}`, style: "font-size:11.5px;" })),
        el("div", { className: "kpi-card", style: "padding:10px 12px;" }, el("span", { className: "kpi-label", text: "Remediation & Verification" }), el("div", { className: "flex items-center gap-2 mt-2" }, patchReport ? el("span", { className: "badge badge-accent", text: patchReport.status }) : el("span", { className: "badge badge-neutral", text: "Unpatched" }), verifReport ? verificationStatusBadge(verifReport.status) : null))
      )
    )
  );

  const chartsAndTables = el(
    "div",
    { className: "grid-2" },
    el(
      "div",
      { className: "panel" },
      el("div", { className: "panel-header" }, el("h3", { className: "panel-title", text: "Category Breakdown" })),
      el("div", { className: "panel-body" }, renderCategoryDistributionChart(report.category_breakdown || []))
    ),
    el(
      "div",
      { className: "panel" },
      el("div", { className: "panel-header" }, el("h3", { className: "panel-title", text: "Severity Breakdown" })),
      el(
        "div",
        { className: "table-wrap" },
        el(
          "table",
          { className: "data-table" },
          el("thead", {}, el("tr", {}, el("th", { text: "Severity" }), el("th", { text: "Total" }), el("th", { text: "Vuln" }), el("th", { text: "Passed" }), el("th", { text: "Errors" }))),
          el(
            "tbody",
            {},
            (report.severity_breakdown || []).map((row) =>
              el(
                "tr",
                {},
                el("td", {}, severityBadge(row.severity)),
                el("td", { className: "font-mono", text: String(row.total_attacks) }),
                el("td", { className: "font-mono", style: row.vulnerable_count > 0 ? "color:var(--sev-critical);" : "", text: String(row.vulnerable_count) }),
                el("td", { className: "font-mono", text: String(row.passed_count) }),
                el("td", { className: "font-mono", text: String(row.error_count) })
              )
            )
          )
        )
      )
    )
  );

  // Category compact table summary
  const catTable = el(
    "div",
    { className: "panel" },
    el("div", { className: "panel-header" }, el("h3", { className: "panel-title", text: "Category Verdict Matrix" })),
    el(
      "div",
      { className: "table-wrap" },
      el(
        "table",
        { className: "data-table" },
        el("thead", {}, el("tr", {}, el("th", { text: "Category" }), el("th", { text: "Total" }), el("th", { text: "Vulnerable" }), el("th", { text: "Secure" }), el("th", { text: "Inconclusive" }), el("th", { text: "Errors" }))),
        el(
          "tbody",
          {},
          (report.category_breakdown || []).map((c) =>
            el(
              "tr",
              {},
              el("td", { text: getCategoryLabel(c.category) }),
              el("td", { className: "font-mono", text: String(c.total_attacks) }),
              el("td", { className: "font-mono", style: c.vulnerable_count > 0 ? "color:var(--sev-critical);" : "", text: String(c.vulnerable_count) }),
              el("td", { className: "font-mono", style: "color:var(--status-success);", text: String(c.passed_count) }),
              el("td", { className: "font-mono", text: String(c.inconclusive_count) }),
              el("td", { className: "font-mono", text: String(c.error_count) })
            )
          )
        )
      )
    )
  );

  container.appendChild(exportPanel);
  container.appendChild(summaryPanel);
  container.appendChild(chartsAndTables);
  container.appendChild(catTable);
}
