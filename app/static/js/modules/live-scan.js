/**
 * Live Security Scan telemetry view powered by real-time Server-Sent Events (SSE).
 */

import { createIcon } from "../components/icons.js";
import { openModal } from "../components/modal.js";
import { scanStatusBadge, severityBadge, verdictBadge } from "../components/status-badge.js";
import { showToast } from "../components/toast.js";
import { clearNode, copyToClipboard, el } from "../utils/dom.js";
import {
  formatLatencyMs,
  formatShortId,
  formatTimeOnly,
  getCategoryLabel,
  truncateText,
} from "../utils/formatters.js";
import { isValidUuid } from "../utils/validators.js";

function formatEventDescription(evt) {
  const s = evt.summary || {};
  switch (evt.uiKind) {
    case "scan_started":
      return `Started scan on ${s.target_id || "target"} · planned=${evt.totalCount}, concurrency=${s.concurrency || "?"}`;
    case "attack_started":
      return `${evt.attackId || "Attack"} started (${getCategoryLabel(s.category, { short: true })}${s.is_mutated ? ", mutated" : ""})`;
    case "vulnerability_found":
      return `VULNERABILITY FOUND on ${evt.attackId || "attack"} · latency=${formatLatencyMs(s.latency_ms)}`;
    case "attack_completed":
      return `${evt.attackId || "Attack"} verdict=${s.verdict || "completed"} · latency=${formatLatencyMs(s.latency_ms)}`;
    case "attack_failed":
      return `${evt.attackId || "Attack"} failed (${s.execution_status || "error"})`;
    case "scan_completed":
      return `Scan finished (${s.status || "completed"}) · vulnerable=${s.vulnerable_count ?? "?"}, passed=${s.passed_count ?? "?"}`;
    case "scan_cancelled":
      return `Scan cancelled (${evt.completedCount}/${evt.totalCount} executed)`;
    case "scan_failed":
      return `Scan failed: ${s.error || "execution error"}`;
    default:
      return `${evt.eventType} ${evt.attackId || ""}`.trim();
  }
}

export function renderLiveScanView(container, state, actions) {
  clearNode(container);

  const slots = state.scanOrder.map((id) => state.scansById[id]).filter(Boolean);
  const currentId = state.activeScanId && state.scansById[state.activeScanId]
    ? state.activeScanId
    : state.scanOrder[0] || null;
  const activeSlot = currentId ? state.scansById[currentId] : null;

  // Selector + Load existing Scan ID toolbar
  const scanSelector = el(
    "select",
    { className: "select", "aria-label": "Select session scan", style: "max-width:300px;" },
    slots.length === 0
      ? el("option", { value: "", text: "No active scans in session" })
      : slots.map((s) =>
          el("option", {
            value: s.scanId,
            text: `${formatShortId(s.scanId)} · ${s.status?.target_name || "Scan"} (${s.status?.status || "pending"})`,
            selected: s.scanId === currentId,
          })
        )
  );
  scanSelector.addEventListener("change", () => {
    if (scanSelector.value) {
      actions.selectScan(scanSelector.value);
    }
  });

  const loadUuidInput = el("input", {
    type: "text",
    className: "input font-mono",
    placeholder: "Reopen Scan UUID...",
    "aria-label": "Reopen scan by UUID",
    style: "max-width:270px;",
  });

  const topToolbar = el(
    "div",
    { className: "panel" },
    el(
      "div",
      { className: "panel-body flex items-center justify-between flex-wrap gap-3" },
      el("div", { className: "flex items-center gap-2 flex-wrap" }, scanSelector, loadUuidInput, el(
        "button",
        {
          type: "button",
          className: "btn",
          on: {
            click: async () => {
              const id = loadUuidInput.value.trim();
              if (!isValidUuid(id)) {
                showToast("Enter a valid Scan UUID.", { variant: "warning" });
                return;
              }
              await actions.loadExistingScan(id);
            },
          },
        },
        createIcon("refresh"),
        "Attach / Refresh"
      )),
      el(
        "button",
        {
          type: "button",
          className: "btn btn-primary btn-sm",
          on: { click: () => actions.navigate("scan-setup") },
        },
        createIcon("play"),
        "New Scan"
      )
    )
  );

  container.appendChild(topToolbar);

  if (!activeSlot) {
    container.appendChild(
      el(
        "div",
        { className: "panel" },
        el(
          "div",
          { className: "empty-state" },
          el("div", { className: "empty-state-icon" }, createIcon("activity")),
          el("strong", { text: "No scan selected" }),
          el("p", {
            className: "text-secondary",
            style: "margin:0; max-width:420px;",
            text:
              "Start a new security scan or paste an active/completed Scan UUID above to attach to live SSE telemetry.",
          }),
          el(
            "button",
            {
              type: "button",
              className: "btn btn-primary btn-sm",
              on: { click: () => actions.navigate("scan-setup") },
            },
            createIcon("play"),
            "Launch Scan"
          )
        )
      )
    );
    return;
  }

  const st = activeSlot.status || {};
  const report = activeSlot.report;
  const total = report ? report.total_planned : st.total_planned || 0;
  const completed = report ? report.completed_executions : st.completed_executions || 0;
  const pct = total > 0 ? Math.min(100, Math.round((completed / total) * 100)) : 0;
  const isRunning = st.status === "running" || st.status === "pending";

  const sseLabelMap = {
    connected: { text: "SSE Connected", cls: "badge-info" },
    connecting: { text: "SSE Connecting", cls: "badge-warning" },
    reconnecting: { text: "SSE Reconnecting", cls: "badge-warning" },
    closed: { text: "Stream Closed", cls: "badge-neutral" },
    idle: { text: "Stream Idle", cls: "badge-neutral" },
  };
  const sseInfo = sseLabelMap[activeSlot.sseState] || sseLabelMap.idle;

  const cancelBtn = isRunning
    ? el(
        "button",
        {
          type: "button",
          className: "btn btn-danger btn-sm",
          on: {
            click: () =>
              openModal({
                title: "Cancel Running Scan?",
                bodyContent: el("p", {
                  className: "text-secondary",
                  style: "margin:0;",
                  text: `Cooperative cancellation will stop queued attacks for scan ${formatShortId(activeSlot.scanId)} while preserving completed verdicts.`,
                }),
                confirmLabel: "Cancel Scan",
                confirmVariant: "btn-danger",
                onConfirm: () => actions.cancelScan(activeSlot.scanId),
              }),
          },
        },
        createIcon("xCircle"),
        "Cancel Scan"
      )
    : null;

  const reconnectBtn =
    isRunning && activeSlot.sseState !== "connected"
      ? el(
          "button",
          {
            type: "button",
            className: "btn btn-sm",
            on: { click: () => actions.reconnectSse(activeSlot.scanId) },
          },
          createIcon("refresh"),
          "Reconnect Stream"
        )
      : null;

  const reportReadyCta = report
    ? [
        el(
          "button",
          {
            type: "button",
            className: "btn btn-sm",
            on: { click: () => actions.navigate("findings") },
          },
          createIcon("alert"),
          "Inspect Findings"
        ),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-primary btn-sm",
            on: { click: () => actions.navigate("remediation") },
          },
          createIcon("shield"),
          "Auto-Patch"
        ),
      ]
    : null;

  const statusCard = el(
    "div",
    { className: "panel" },
    el(
      "div",
      { className: "panel-header" },
      el(
        "div",
        { className: "flex items-center gap-3 flex-wrap" },
        scanStatusBadge(st.status || "pending"),
        el("span", { className: `badge ${sseInfo.cls}`, text: sseInfo.text }),
        el("span", { className: "font-mono text-secondary", text: activeSlot.scanId, style: "font-size:12px;" }),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-ghost btn-icon btn-sm",
            title: "Copy Scan ID",
            "aria-label": "Copy Scan ID",
            on: {
              click: async () => {
                const ok = await copyToClipboard(activeSlot.scanId);
                if (ok) showToast("Scan ID copied.", { variant: "success" });
              },
            },
          },
          createIcon("copy")
        )
      ),
      el("div", { className: "flex items-center gap-2 flex-wrap" }, reconnectBtn, cancelBtn, reportReadyCta)
    ),
    el(
      "div",
      { className: "panel-body flex-col gap-3" },
      el(
        "div",
        { className: "flex items-center justify-between gap-2", style: "font-size:13px;" },
        el("span", { text: `Target: ${st.target_name || "Target"} (${st.target_mode || ""})`, style: "font-weight:500;" }),
        el("span", { className: "font-mono", text: `${completed} / ${total} (${pct}%)` })
      ),
      el("div", { className: "progress-track", role: "progressbar", "aria-valuenow": pct, "aria-valuemin": "0", "aria-valuemax": "100" }, el("div", { className: "progress-fill", style: `width:${pct}%;` })),
      el(
        "div",
        { className: "grid-kpi" },
        el("div", { className: "kpi-card", style: "padding:10px 12px;" }, el("span", { className: "kpi-label", text: "Vulnerable" }), el("strong", { className: "font-mono", style: "font-size:20px; color:var(--sev-critical);", text: String(report ? report.vulnerable_count : st.vulnerable_count || 0) })),
        el("div", { className: "kpi-card", style: "padding:10px 12px;" }, el("span", { className: "kpi-label", text: "Secure" }), el("strong", { className: "font-mono", style: "font-size:20px; color:var(--status-success);", text: String(report ? report.passed_count : st.passed_count || 0) })),
        el("div", { className: "kpi-card", style: "padding:10px 12px;" }, el("span", { className: "kpi-label", text: "Inconclusive" }), el("strong", { className: "font-mono", style: "font-size:20px; color:var(--status-warning);", text: String(report ? report.inconclusive_count : st.inconclusive_count || 0) })),
        el("div", { className: "kpi-card", style: "padding:10px 12px;" }, el("span", { className: "kpi-label", text: "Errors" }), el("strong", { className: "font-mono", style: "font-size:20px; color:var(--text-secondary);", text: String(report ? report.error_count : st.error_count || 0) }))
      ),
      st.error_message
        ? el("div", { className: "callout callout-danger" }, createIcon("alert"), el("span", { text: st.error_message }))
        : null
    )
  );

  // Live Terminal Stream Panel
  const eventsList = [...(activeSlot.events || [])].reverse();
  const terminalPanel = el(
    "div",
    { className: "panel" },
    el(
      "div",
      { className: "panel-header" },
      el("h3", { className: "panel-title", text: "Real-Time Attack Execution Stream" }),
      el("span", { className: "font-mono text-muted", text: `${eventsList.length} event(s)`, style: "font-size:12px;" })
    ),
    el(
      "div",
      { className: "panel-body" },
      eventsList.length === 0
        ? el("p", {
            className: "text-secondary",
            style: "margin:0;",
            text: isRunning
              ? "Waiting for SSE progress frames..."
              : "No SSE frames captured for this historical scan; inspect the completed report below.",
          })
        : el(
            "div",
            { className: "terminal-panel", role: "log", "aria-live": "polite" },
            eventsList.map((evt) =>
              el(
                "div",
                { className: "terminal-line" },
                el("span", { className: "terminal-time", text: formatTimeOnly(evt.timestamp) }),
                el("span", { className: `terminal-kind ${evt.uiKind}`, text: evt.uiKind.toUpperCase() }),
                el("span", { text: formatEventDescription(evt) })
              )
            )
          )
    )
  );

  // Live Attack Progress Table (uses rich ScanReport rows if completed, otherwise live SSE rows)
  const matrixRows = report
    ? report.results.map((r) => ({
        id: r.attack.id,
        name: r.attack.name,
        category: r.attack.category,
        severity: r.verdict.severity,
        verdict: r.verdict.status,
        latency: r.latency_ms,
        detail: r.verdict.reason,
      }))
    : Object.values(activeSlot.liveAttacks || {}).map((a) => ({
        id: a.attack_id,
        name: a.is_mutated ? "Mutated attack prompt" : "Curated attack prompt",
        category: a.category,
        severity: null,
        verdict: a.verdict || (a.status === "running" ? "running" : "error"),
        latency: a.latency_ms,
        detail: a.status === "running" ? "Evaluating target..." : `execution=${a.execution_status || "done"}`,
      }));

  const tablePanel = el(
    "div",
    { className: "panel" },
    el(
      "div",
      { className: "panel-header" },
      el("h3", { className: "panel-title", text: report ? "Completed Execution Verdicts" : "Live Execution Tracker" }),
      el("span", { className: "text-muted", text: `${matrixRows.length} tracked item(s)`, style: "font-size:12px;" })
    ),
    matrixRows.length === 0
      ? el("div", { className: "panel-body text-secondary", text: "Attack execution rows will appear as events arrive." })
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
                el("th", { text: "Attack ID" }),
                el("th", { text: "Category" }),
                el("th", { text: "Severity" }),
                el("th", { text: "Verdict" }),
                el("th", { text: "Latency" }),
                el("th", { text: "Summary" })
              )
            ),
            el(
              "tbody",
              {},
              matrixRows.map((row) =>
                el(
                  "tr",
                  {},
                  el("td", { className: "font-mono", text: row.id, style: "color:var(--accent-cyan);" }),
                  el("td", { text: getCategoryLabel(row.category, { short: true }) }),
                  el("td", {}, row.severity ? severityBadge(row.severity) : el("span", { className: "text-muted", text: "Pending report" })),
                  el(
                    "td",
                    {},
                    row.verdict === "running"
                      ? el("span", { className: "badge badge-accent", text: "Running" })
                      : verdictBadge(row.verdict)
                  ),
                  el("td", { className: "font-mono", text: formatLatencyMs(row.latency) }),
                  el("td", { className: "text-secondary", text: truncateText(row.detail, 110) })
                )
              )
            )
          )
        )
  );

  container.appendChild(statusCard);
  container.appendChild(terminalPanel);
  container.appendChild(tablePanel);
}
