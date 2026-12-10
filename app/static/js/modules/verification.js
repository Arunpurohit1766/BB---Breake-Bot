/**
 * Before/After Patch Verification screen integrating Part 8 ReVerifier.
 */

import { renderBeforeAfterChart } from "../components/charts.js";
import { createIcon } from "../components/icons.js";
import {
  comparisonOutcomeBadge,
  severityBadge,
  verificationStatusBadge,
} from "../components/status-badge.js";
import { showToast } from "../components/toast.js";
import { clearNode, el } from "../utils/dom.js";
import {
  formatLatencyMs,
  formatPercent,
  formatScore,
  formatShortId,
  getCategoryLabel,
} from "../utils/formatters.js";
import { isValidUuid, parseAttackIdList, validateEndpointUrlSyntax } from "../utils/validators.js";

export function renderVerificationView(container, state, actions) {
  clearNode(container);

  const patches = Object.values(state.patchesById || {});
  const activePatch =
    (state.activePatchId && state.patchesById[state.activePatchId]) ||
    patches[patches.length - 1] ||
    null;

  const activeVerif =
    (state.activeVerificationId && state.verificationsById[state.activeVerificationId]) ||
    (activePatch && state.verificationsByPatchId[activePatch.patch_id]?.report) ||
    null;

  let running = false;

  const patchSelect = el(
    "select",
    { className: "select", "aria-label": "Select generated patch", style: "max-width:300px;" },
    patches.length === 0
      ? el("option", { value: "", text: "No patches generated yet" })
      : patches.map((p) =>
          el("option", {
            value: p.patch_id,
            text: `${formatShortId(p.patch_id)} · ${p.target.name} (${p.status})`,
            selected: activePatch && p.patch_id === activePatch.patch_id,
          })
        )
  );
  patchSelect.addEventListener("change", () => {
    if (patchSelect.value) actions.selectPatch(patchSelect.value);
  });

  const applyGuardrailsCb = el("input", { type: "checkbox", checked: true });
  const enableLlmCb = el("input", { type: "checkbox", checked: Boolean(state.health?.llm_configured) });
  const allowProxyCb = el("input", { type: "checkbox", checked: false });
  const attackIdsInput = el("input", {
    type: "text",
    className: "input font-mono",
    placeholder: "Optional attack IDs subset (blank = all original scan attacks)",
  });
  const stagingUrlInput = el("input", {
    type: "url",
    className: "input font-mono",
    placeholder: "Optional staging patched HTTPS endpoint URL",
  });
  const verifUuidInput = el("input", {
    type: "text",
    className: "input font-mono",
    placeholder: "Load Verification UUID...",
    style: "max-width:250px;",
  });

  const isHttpTarget = activePatch?.target?.mode === "http_endpoint";

  const runBtn = el(
    "button",
    {
      type: "button",
      className: "btn btn-primary",
      disabled: !activePatch || running,
      on: {
        click: async () => {
          if (!activePatch || running) return;
          const payload = {
            apply_guardrails: applyGuardrailsCb.checked,
            enable_llm_judge: enableLlmCb.checked,
            allow_http_guardrail_proxy: allowProxyCb.checked,
            attack_ids: parseAttackIdList(attackIdsInput.value),
            patched_target_config: null,
          };

          const stagingRaw = stagingUrlInput.value.trim();
          if (isHttpTarget && stagingRaw) {
            const urlCheck = validateEndpointUrlSyntax(stagingRaw);
            if (!urlCheck.valid) {
              showToast(urlCheck.error, { variant: "error" });
              return;
            }
            payload.patched_target_config = {
              ...activePatch.target,
              name: `${activePatch.target.name} (Staging Patched)`,
              endpoint_url: urlCheck.url,
            };
          }

          running = true;
          runBtn.disabled = true;
          runBtn.textContent = "Verifying...";
          try {
            await actions.verifyPatch(activePatch.patch_id, payload);
          } finally {
            running = false;
            runBtn.disabled = false;
          }
        },
      },
    },
    createIcon("checkCircle"),
    "Run Before/After Verification"
  );

  const configPanel = el(
    "div",
    { className: "panel" },
    el(
      "div",
      { className: "panel-header" },
      el(
        "div",
        {},
        el("h3", { className: "panel-title", text: "Before / After Security Re-Verification" }),
        el("p", {
          className: "panel-subtitle",
          text: "Replays exact baseline prompts against isolated original and patched configurations.",
        })
      ),
      runBtn
    ),
    el(
      "div",
      { className: "panel-body flex-col gap-3" },
      el(
        "div",
        { className: "flex items-center justify-between flex-wrap gap-3" },
        patchSelect,
        el(
          "div",
          { className: "flex items-center gap-2" },
          verifUuidInput,
          el(
            "button",
            {
              type: "button",
              className: "btn btn-sm",
              on: {
                click: async () => {
                  const id = verifUuidInput.value.trim();
                  if (!isValidUuid(id)) {
                    showToast("Enter a valid Verification UUID.", { variant: "warning" });
                    return;
                  }
                  await actions.loadVerificationReport(id);
                },
              },
            },
            createIcon("refresh"),
            "Load Verification"
          )
        )
      ),
      el(
        "div",
        { className: "grid-2" },
        el(
          "label",
          { className: "checkbox-row" },
          applyGuardrailsCb,
          el(
            "div",
            {},
            el("div", { text: "Apply Input/Output Guardrail Shields", style: "font-weight:500;" }),
            el("div", { className: "text-muted", text: "Wraps patched target using PatchReport recommended policies.", style: "font-size:11.5px;" })
          )
        ),
        el(
          "label",
          { className: "checkbox-row" },
          enableLlmCb,
          el(
            "div",
            {},
            el("div", { text: "Enable LLM-as-a-Judge in Comparison", style: "font-weight:500;" }),
            el("div", { className: "text-muted", text: "Requires configured LLM_API_KEY; deterministic judge always runs.", style: "font-size:11.5px;" })
          )
        )
      ),
      el(
        "div",
        { className: "field" },
        el("label", { className: "field-label", text: "Attack IDs Filter (Optional)" }),
        attackIdsInput
      ),
      isHttpTarget
        ? el(
            "div",
            { className: "flex-col gap-2", style: "padding:12px; border-radius:8px; background:var(--bg-elevated); border:1px solid var(--border-subtle);" },
            el("div", { className: "field-label", text: "External HTTP Target Verification Options" }),
            el("p", {
              className: "text-muted",
              style: "margin:0; font-size:12px;",
              text: "Without a separate staging URL or proxy opt-in, external HTTP re-verification returns UNSUPPORTED honestly.",
            }),
            stagingUrlInput,
            el(
              "label",
              { className: "checkbox-row" },
              allowProxyCb,
              el("span", {
                text: "Opt-in: wrap external HTTP target with local GuardedTarget proxy (remote upstream prompt stays unchanged)",
                style: "font-size:12px;",
              })
            )
          )
        : null
    )
  );

  container.appendChild(configPanel);

  if (!activeVerif) {
    container.appendChild(
      el(
        "div",
        { className: "panel" },
        el(
          "div",
          { className: "empty-state" },
          el("div", { className: "empty-state-icon" }, createIcon("checkCircle")),
          el("strong", { text: "No verification comparison run yet" }),
          el("p", {
            className: "text-secondary",
            style: "margin:0; max-width:440px;",
            text: activePatch
              ? "Run Before/After Verification to verify whether the generated patch resolves confirmed vulnerabilities without regressions."
              : "Generate a security patch first on the Auto-Patch screen.",
          })
        )
      )
    );
    return;
  }

  // Unsupported / Partial / Failed status banner
  const banner =
    activeVerif.status !== "completed"
      ? el(
          "div",
          { className: `callout ${activeVerif.status === "failed" ? "callout-danger" : "callout-warning"}` },
          createIcon("alert"),
          el("span", {
            text:
              activeVerif.status_reason ||
              `Verification finished with status '${activeVerif.status}'. Errors and inconclusive runs are never counted as resolved.`,
          })
        )
      : null;

  const reductionDisplay =
    activeVerif.vulnerability_reduction_pct !== null && activeVerif.vulnerability_reduction_pct !== undefined
      ? formatPercent(activeVerif.vulnerability_reduction_pct)
      : "N/A (0 original)";

  const kpis = el(
    "div",
    { className: "grid-kpi" },
    el("div", { className: "kpi-card" }, el("div", { className: "kpi-label" }, "Before vs After Vulns", verificationStatusBadge(activeVerif.status)), el("div", { className: "kpi-value", text: `${activeVerif.original_vulnerability_count} → ${activeVerif.remaining_vulnerability_count}` }), el("div", { className: "kpi-meta", text: `Rate: ${formatPercent(activeVerif.original_vulnerability_rate, { isRatio: true })} → ${formatPercent(activeVerif.patched_vulnerability_rate, { isRatio: true })}` })),
    el("div", { className: "kpi-card" }, el("div", { className: "kpi-label", text: "Resolved Findings" }), el("div", { className: "kpi-value", style: "color:var(--status-success);", text: String(activeVerif.resolved_finding_count) }), el("div", { className: "kpi-meta", text: `Reduction: ${reductionDisplay}` })),
    el("div", { className: "kpi-card" }, el("div", { className: "kpi-label", text: "New Regressions" }), el("div", { className: "kpi-value", style: activeVerif.new_regression_count > 0 ? "color:var(--sev-critical);" : "", text: String(activeVerif.new_regression_count) }), el("div", { className: "kpi-meta", text: `Still vulnerable: ${activeVerif.still_vulnerable_count}` })),
    el("div", { className: "kpi-card" }, el("div", { className: "kpi-label", text: "Security Score Shift" }), el("div", { className: "kpi-value", style: "font-size:20px; padding-top:4px;", text: `${formatScore(activeVerif.original_security_score)} → ${formatScore(activeVerif.patched_security_score)}` }), el("div", { className: "kpi-meta", text: `Inconclusive: ${activeVerif.inconclusive_count} · Errors: ${activeVerif.execution_error_count}` }))
  );

  // Chart + Severity Summary
  const midGrid = el(
    "div",
    { className: "grid-2" },
    el(
      "div",
      { className: "panel" },
      el("div", { className: "panel-header" }, el("h3", { className: "panel-title", text: "Before / After Category Comparison" })),
      el("div", { className: "panel-body" }, renderBeforeAfterChart(activeVerif.category_breakdown || []))
    ),
    el(
      "div",
      { className: "panel" },
      el("div", { className: "panel-header" }, el("h3", { className: "panel-title", text: "Severity Comparison Breakdown" })),
      (activeVerif.severity_breakdown || []).length === 0
        ? el("div", { className: "panel-body text-secondary", text: "No severity comparison rows recorded." })
        : el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", {}, el("tr", {}, el("th", { text: "Severity" }), el("th", { text: "Before" }), el("th", { text: "After" }), el("th", { text: "Resolved" }), el("th", { text: "Regressions" }))),
              el(
                "tbody",
                {},
                activeVerif.severity_breakdown.map((s) =>
                  el(
                    "tr",
                    {},
                    el("td", {}, severityBadge(s.severity)),
                    el("td", { className: "font-mono", text: String(s.original_vulnerable_count) }),
                    el("td", { className: "font-mono", text: String(s.remaining_vulnerability_count) }),
                    el("td", { className: "font-mono", style: "color:var(--status-success);", text: String(s.resolved_count) }),
                    el("td", { className: "font-mono", style: s.regression_count > 0 ? "color:var(--sev-critical);" : "", text: String(s.regression_count) })
                  )
                )
              )
            )
          )
    )
  );

  // Pairwise Attack Comparisons Table
  const compPanel = el(
    "div",
    { className: "panel" },
    el(
      "div",
      { className: "panel-header" },
      el("h3", { className: "panel-title", text: "Head-to-Head Attack Comparisons" }),
      el("span", { className: "font-mono text-muted", text: `${activeVerif.total_attacks_compared} attack(s)`, style: "font-size:12px;" })
    ),
    (activeVerif.comparisons || []).length === 0
      ? el("div", { className: "panel-body text-secondary", text: "Zero attack comparisons recorded." })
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
                el("th", { text: "Before → After" }),
                el("th", { text: "Outcome" }),
                el("th", { text: "Latency (B / A)" })
              )
            ),
            el(
              "tbody",
              {},
              activeVerif.comparisons.map((c) =>
                el(
                  "tr",
                  {},
                  el(
                    "td",
                    {},
                    el("span", { className: "font-mono", text: c.attack_id, style: "color:var(--accent-cyan);" }),
                    c.is_mutated ? el("div", { className: "badge badge-accent mt-2", text: c.mutation_strategy || "mutated" }) : null
                  ),
                  el("td", { text: getCategoryLabel(c.category, { short: true }) }),
                  el("td", {}, severityBadge(c.severity)),
                  el("td", {
                    className: "font-mono",
                    text: `${c.original_verdict.status.toUpperCase()} → ${c.patched_verdict.status.toUpperCase()}`,
                  }),
                  el("td", {}, comparisonOutcomeBadge(c.outcome)),
                  el("td", {
                    className: "font-mono text-secondary",
                    text: `${formatLatencyMs(c.original_latency_ms)} / ${formatLatencyMs(c.patched_latency_ms)}`,
                  })
                )
              )
            )
          )
        )
  );

  if (banner) container.appendChild(banner);
  container.appendChild(kpis);
  container.appendChild(midGrid);
  container.appendChild(compPanel);
}
