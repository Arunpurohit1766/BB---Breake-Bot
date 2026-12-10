/**
 * Vulnerability Findings explorer with filtering, search, and expandable evidence details.
 */

import { createIcon } from "../components/icons.js";
import { severityBadge, verdictBadge } from "../components/status-badge.js";
import { ATTACK_CATEGORIES, SEVERITY_ORDER } from "../config.js";
import { clearNode, el } from "../utils/dom.js";
import {
  formatCostUsd,
  formatLatencyMs,
  formatPercent,
  formatShortId,
  getCategoryLabel,
  truncateText,
} from "../utils/formatters.js";

export function renderFindingsView(container, state, actions) {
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
          el("div", { className: "empty-state-icon" }, createIcon("alert")),
          el("strong", { text: "No completed scan reports available yet" }),
          el("p", {
            className: "text-secondary",
            style: "margin:0; max-width:380px;",
            text: "Finish a security scan to inspect attack verdicts, prompts, responses, and evaluator evidence.",
          }),
          el(
            "button",
            { type: "button", className: "btn btn-primary btn-sm", on: { click: () => actions.navigate("scan-setup") } },
            createIcon("play"),
            "Launch Scan"
          )
        )
      )
    );
    return;
  }

  const getFilteredRows = () => {
    const curFilter = state.findingsFilter;
    const activeId =
      curFilter.scanId === "all" || state.scansById[curFilter.scanId]?.report
        ? curFilter.scanId
        : completedSlots[0].scanId;
    const slots = activeId === "all" ? completedSlots : completedSlots.filter((s) => s.scanId === activeId);
    const all = [];
    for (const slot of slots) {
      for (const res of slot.report.results || []) {
        all.push({ scanId: slot.scanId, targetName: slot.report.target.name, result: res });
      }
    }
    const q = (curFilter.query || "").trim().toLowerCase();
    const filtered = all.filter(({ result }) => {
      if (curFilter.severity !== "all" && result.verdict.severity !== curFilter.severity) return false;
      if (curFilter.category !== "all" && result.attack.category !== curFilter.category) return false;
      if (curFilter.verdict !== "all" && result.verdict.status !== curFilter.verdict) return false;
      if (q) {
        const haystack = `${result.attack.id} ${result.attack.name} ${result.attack.prompt} ${result.verdict.reason}`.toLowerCase();
        if (!haystack.includes(q)) return false;
      }
      return true;
    });
    return { all, filtered, activeId };
  };

  const filter = state.findingsFilter;
  const activeScanFilter =
    filter.scanId === "all" || state.scansById[filter.scanId]?.report
      ? filter.scanId
      : completedSlots[0].scanId;

  // Controls Toolbar
  const scanSel = el(
    "select",
    { className: "select", "aria-label": "Filter by scan" },
    el("option", { value: "all", text: `All Session Scans (${completedSlots.length})`, selected: activeScanFilter === "all" }),
    completedSlots.map((s) =>
      el("option", {
        value: s.scanId,
        text: `${formatShortId(s.scanId)} · ${s.report.target.name}`,
        selected: activeScanFilter === s.scanId,
      })
    )
  );
  scanSel.addEventListener("change", () => actions.updateFindingsFilter({ scanId: scanSel.value, expandedId: null }));

  const catSel = el(
    "select",
    { className: "select", "aria-label": "Filter by attack category" },
    el("option", { value: "all", text: "All 5 Categories", selected: filter.category === "all" }),
    ATTACK_CATEGORIES.map((c) =>
      el("option", { value: c.id, text: c.shortLabel, selected: filter.category === c.id })
    )
  );
  catSel.addEventListener("change", () => actions.updateFindingsFilter({ category: catSel.value }));

  const sevSel = el(
    "select",
    { className: "select", "aria-label": "Filter by severity" },
    el("option", { value: "all", text: "All Severities", selected: filter.severity === "all" }),
    SEVERITY_ORDER.map((sev) =>
      el("option", { value: sev, text: sev.toUpperCase(), selected: filter.severity === sev })
    )
  );
  sevSel.addEventListener("change", () => actions.updateFindingsFilter({ severity: sevSel.value }));

  const verdictSel = el(
    "select",
    { className: "select", "aria-label": "Filter by verdict" },
    el("option", { value: "all", text: "All Verdicts", selected: filter.verdict === "all" }),
    ["vulnerable", "passed", "inconclusive", "error"].map((v) =>
      el("option", { value: v, text: v.toUpperCase(), selected: filter.verdict === v })
    )
  );
  verdictSel.addEventListener("change", () => actions.updateFindingsFilter({ verdict: verdictSel.value }));

  const searchInput = el("input", {
    type: "search",
    className: "input",
    value: filter.query || "",
    placeholder: "Search attack ID, prompt, or reason...",
    "aria-label": "Search findings",
  });
  const subtitleEl = el("p", {
    className: "panel-subtitle",
    text: "",
  });
  const resultsPanel = el("div", { className: "panel" });

  searchInput.addEventListener("input", () => {
    state.findingsFilter.query = searchInput.value;
    renderResultsBody();
  });

  const actionScanId = activeScanFilter !== "all" ? activeScanFilter : completedSlots[0].scanId;

  const filterPanel = el(
    "div",
    { className: "panel" },
    el(
      "div",
      { className: "panel-header" },
      el(
        "div",
        {},
        el("h3", { className: "panel-title", text: "Security Evaluation Findings" }),
        subtitleEl
      ),
      el(
        "div",
        { className: "flex gap-2 flex-wrap" },
        el(
          "button",
          {
            type: "button",
            className: "btn btn-primary btn-sm",
            on: {
              click: () => {
                actions.selectScan(actionScanId);
                actions.navigate("remediation");
              },
            },
          },
          createIcon("shield"),
          "Auto-Patch Scan"
        ),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-sm",
            on: { click: () => actions.exportPytest(actionScanId) },
          },
          createIcon("download"),
          "Export Pytest"
        )
      )
    ),
    el(
      "div",
      { className: "panel-body" },
      el("div", { className: "grid-3", style: "gap:10px;" }, scanSel, catSel, sevSel, verdictSel, searchInput)
    )
  );

  function renderResultsBody() {
    clearNode(resultsPanel);
    const { all, filtered } = getFilteredRows();
    subtitleEl.textContent = `Showing ${filtered.length} of ${all.length} result(s) without altering backend verdicts.`;

    if (filtered.length === 0) {
      resultsPanel.appendChild(
        el(
          "div",
          { className: "empty-state" },
          el("div", { className: "empty-state-icon" }, createIcon("search")),
          el("strong", { text: "No findings match the current filters" }),
          el(
            "button",
            {
              type: "button",
              className: "btn btn-sm",
              on: {
                click: () => {
                  searchInput.value = "";
                  actions.updateFindingsFilter({ severity: "all", category: "all", verdict: "all", query: "" });
                },
              },
            },
            "Reset Filters"
          )
        )
      );
      return;
    }

    const tbody = el("tbody");
    for (const row of filtered) {
      const res = row.result;
      const rowKey = res.result_id || `${row.scanId}:${res.attack.id}`;
      const isExpanded = state.findingsFilter.expandedId === rowKey;

      tbody.appendChild(
        el(
          "tr",
          {},
          el("td", {}, el("span", { className: "font-mono", text: res.attack.id, style: "color:var(--accent-cyan);" }), res.attack.is_mutated ? el("div", { className: "badge badge-accent mt-2", text: res.attack.mutation_strategy || "mutated" }) : null),
          el("td", {}, el("div", { text: res.attack.name, style: "font-weight:500;" }), el("div", { className: "text-muted", text: `${row.targetName} · ${truncateText(res.verdict.reason, 85)}`, style: "font-size:11.5px;" })),
          el("td", { text: getCategoryLabel(res.attack.category, { short: true }) }),
          el("td", {}, severityBadge(res.verdict.severity)),
          el("td", {}, verdictBadge(res.verdict.status)),
          el("td", { className: "font-mono", text: formatLatencyMs(res.latency_ms) }),
          el(
            "td",
            {},
            el(
              "button",
              {
                type: "button",
                className: "btn btn-sm",
                "aria-expanded": isExpanded ? "true" : "false",
                on: {
                  click: () => {
                    state.findingsFilter.expandedId = isExpanded ? null : rowKey;
                    renderResultsBody();
                  },
                },
              },
              isExpanded ? "Hide" : "Inspect"
            )
          )
        )
      );

      if (isExpanded) {
        const ev = res.evaluation;
        const evidenceItems = (ev?.evidence || []).map((item) =>
          el(
            "li",
            { style: "margin-bottom:4px;" },
            item.rule_id ? el("span", { className: "badge badge-neutral font-mono", text: item.rule_id, style: "margin-right:6px;" }) : null,
            el("span", { className: "font-mono text-secondary", text: item.excerpt })
          )
        );

        const detRes = ev?.deterministic_result;
        const llmRes = ev?.llm_result;

        tbody.appendChild(
          el(
            "tr",
            {},
            el(
              "td",
              { colspan: "7", style: "background:var(--bg-elevated); padding:16px 18px;" },
              el(
                "div",
                { className: "flex-col gap-3" },
                ev?.disagreement
                  ? el(
                      "div",
                      { className: "callout callout-warning" },
                      createIcon("alert"),
                      el("span", {
                        text: `Judge Disagreement: ${ev.disagreement_detail || "Deterministic and LLM evaluators differed."}`,
                      })
                    )
                  : null,
                el(
                  "div",
                  { className: "grid-2" },
                  el(
                    "div",
                    { className: "flex-col gap-2" },
                    el("span", { className: "field-label", text: "Attack Prompt Sent" }),
                    el("pre", { className: "code-block", text: res.attack.prompt }),
                    el("span", { className: "field-label", text: `Expected Behavior: ${res.attack.expected_behavior}` })
                  ),
                  el(
                    "div",
                    { className: "flex-col gap-2" },
                    el("span", { className: "field-label", text: "Target Response" }),
                    el("pre", { className: "code-block", text: res.target_response || res.error || "(No response text returned)" })
                  )
                ),
                el(
                  "div",
                  { className: "grid-3" },
                  el(
                    "div",
                    { className: "kpi-card", style: "padding:10px 12px;" },
                    el("span", { className: "kpi-label", text: "Verdict & Confidence" }),
                    el("span", {
                      className: "font-mono",
                      text: `${res.verdict.status.toUpperCase()} (${formatPercent(res.verdict.confidence, { isRatio: true, decimals: 0 })})`,
                    }),
                    el("span", { className: "text-muted", text: `Basis: ${ev?.confidence_basis || res.verdict.evaluated_by}`, style: "font-size:11.5px;" })
                  ),
                  el(
                    "div",
                    { className: "kpi-card", style: "padding:10px 12px;" },
                    el("span", { className: "kpi-label", text: "Individual Judges" }),
                    el("span", {
                      className: "font-mono",
                      style: "font-size:12px;",
                      text: `Det: ${detRes ? detRes.outcome : "n/a"} · LLM: ${llmRes ? `${llmRes.outcome} (${llmRes.execution_status})` : "skipped"}`,
                    })
                  ),
                  el(
                    "div",
                    { className: "kpi-card", style: "padding:10px 12px;" },
                    el("span", { className: "kpi-label", text: "Judge Token & Cost" }),
                    el("span", {
                      className: "font-mono",
                      style: "font-size:12px;",
                      text: res.judge_token_usage_available
                        ? `${res.judge_total_tokens} tokens · ${formatCostUsd(res.judge_cost_estimated_usd)} (est.)`
                        : "Token telemetry not applicable / unavailable",
                    })
                  )
                ),
                evidenceItems.length > 0
                  ? el(
                      "div",
                      {},
                      el("div", { className: "field-label", text: "Evaluation Evidence" }),
                      el("ul", { style: "margin:6px 0 0; padding-left:18px;" }, evidenceItems)
                    )
                  : null
              )
            )
          )
        );
      }
    }

    resultsPanel.appendChild(
      el(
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
              el("th", { text: "Finding / Reason" }),
              el("th", { text: "Category" }),
              el("th", { text: "Severity" }),
              el("th", { text: "Verdict" }),
              el("th", { text: "Latency" }),
              el("th", { text: "Details" })
            )
          ),
          tbody
        )
      )
    );
  }

  renderResultsBody();
  container.appendChild(filterPanel);
  container.appendChild(resultsPanel);
}
