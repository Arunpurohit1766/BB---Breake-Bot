/**
 * Autonomous Remediation & Prompt Hardening screen integrating Part 7 AutoPatcher.
 */

import { renderPromptDiffViewer } from "../components/diff-viewer.js";
import { createIcon } from "../components/icons.js";
import { patchStatusBadge, severityBadge } from "../components/status-badge.js";
import { showToast } from "../components/toast.js";
import { clearNode, el } from "../utils/dom.js";
import { formatShortId, formatTimestamp } from "../utils/formatters.js";
import { isValidUuid } from "../utils/validators.js";

export function renderRemediationView(container, state, actions) {
  clearNode(container);

  const completedSlots = state.scanOrder
    .map((id) => state.scansById[id])
    .filter((s) => s && s.report);

  const selectedScanId =
    state.selectedScanId && state.scansById[state.selectedScanId]?.report
      ? state.selectedScanId
      : completedSlots[0]?.scanId || null;

  const activePatch =
    (state.activePatchId && state.patchesById[state.activePatchId]) ||
    (selectedScanId && state.patchesByScanId[selectedScanId]?.patch_report) ||
    null;

  let useLlmToggle = Boolean(state.health?.llm_configured);
  let generating = false;

  const scanSelect = el(
    "select",
    { className: "select", "aria-label": "Select completed scan for patching", style: "max-width:300px;" },
    completedSlots.length === 0
      ? el("option", { value: "", text: "No completed scans available" })
      : completedSlots.map((s) =>
          el("option", {
            value: s.scanId,
            text: `${formatShortId(s.scanId)} · ${s.report.target.name} (${s.report.vulnerable_count} vuln)`,
            selected: s.scanId === selectedScanId,
          })
        )
  );
  scanSelect.addEventListener("change", () => {
    if (scanSelect.value) actions.selectScan(scanSelect.value);
  });

  const llmCheckbox = el("input", { type: "checkbox", checked: useLlmToggle });
  llmCheckbox.addEventListener("change", () => {
    useLlmToggle = llmCheckbox.checked;
  });

  const patchUuidInput = el("input", {
    type: "text",
    className: "input font-mono",
    placeholder: "Load Patch UUID...",
    "aria-label": "Load Patch UUID",
    style: "max-width:260px;",
  });

  const genBtn = el(
    "button",
    {
      type: "button",
      className: "btn btn-primary",
      disabled: !selectedScanId || generating,
      on: {
        click: async () => {
          if (!selectedScanId || generating) return;
          generating = true;
          genBtn.disabled = true;
          genBtn.textContent = "Generating Patch...";
          try {
            await actions.generatePatch(selectedScanId, { use_llm: useLlmToggle });
          } finally {
            generating = false;
            genBtn.disabled = false;
          }
        },
      },
    },
    createIcon("shield"),
    activePatch ? "Regenerate Patch" : "Generate Security Patch"
  );

  const controlsPanel = el(
    "div",
    { className: "panel" },
    el(
      "div",
      { className: "panel-header" },
      el(
        "div",
        {},
        el("h3", { className: "panel-title", text: "Autonomous Auto-Patcher & Guardrail Advisor" }),
        el("p", {
          className: "panel-subtitle",
          text: "Produces a proposed prompt diff and guardrail policy without mutating or deploying to the original target.",
        })
      ),
      genBtn
    ),
    el(
      "div",
      { className: "panel-body flex items-center justify-between flex-wrap gap-3" },
      el(
        "div",
        { className: "flex items-center gap-3 flex-wrap" },
        scanSelect,
        el(
          "label",
          { className: "checkbox-row", style: "padding:6px 10px;" },
          llmCheckbox,
          el("span", {
            text: state.health?.llm_configured
              ? "Use LLM Prompt Hardening"
              : "Use LLM (falls back deterministically without key)",
            style: "font-size:12px;",
          })
        )
      ),
      el(
        "div",
        { className: "flex items-center gap-2" },
        patchUuidInput,
        el(
          "button",
          {
            type: "button",
            className: "btn btn-sm",
            on: {
              click: async () => {
                const raw = patchUuidInput.value.trim();
                if (!isValidUuid(raw)) {
                  showToast("Enter a valid Patch UUID.", { variant: "warning" });
                  return;
                }
                await actions.loadPatchReport(raw);
              },
            },
          },
          createIcon("refresh"),
          "Load Patch"
        )
      )
    )
  );

  container.appendChild(controlsPanel);

  if (!activePatch) {
    container.appendChild(
      el(
        "div",
        { className: "panel" },
        el(
          "div",
          { className: "empty-state" },
          el("div", { className: "empty-state-icon" }, createIcon("shield")),
          el("strong", { text: "No security patch generated yet" }),
          el("p", {
            className: "text-secondary",
            style: "margin:0; max-width:440px;",
            text: selectedScanId
              ? "Click Generate Security Patch above to analyze confirmed findings and synthesize a proposed hardened prompt diff."
              : "Complete a scan first (or paste a Patch UUID) to generate and inspect remediation proposals.",
          })
        )
      )
    );
    return;
  }

  const patchApi = state.patchesByScanId[activePatch.source_scan_id];
  const analysis = activePatch.analysis;

  // Proposed Patch Status Banner
  const summaryPanel = el(
    "div",
    { className: "panel" },
    el(
      "div",
      { className: "panel-header" },
      el(
        "div",
        { className: "flex items-center gap-2 flex-wrap" },
        patchStatusBadge(activePatch.status),
        el("span", {
          className: `badge ${activePatch.verified ? "badge-success" : "badge-warning"}`,
          text: activePatch.verified ? "Verified" : "Proposed Only · Unverified",
        }),
        el("span", { className: "font-mono text-secondary", text: `Patch ${formatShortId(activePatch.patch_id)}`, style: "font-size:12px;" }),
        el("span", { className: "text-muted", text: formatTimestamp(activePatch.created_at), style: "font-size:12px;" })
      ),
      el(
        "button",
        {
          type: "button",
          className: "btn btn-primary btn-sm",
          on: {
            click: () => {
              actions.selectPatch(activePatch.patch_id);
              actions.navigate("verification");
            },
          },
        },
        createIcon("checkCircle"),
        "Proceed to Verification"
      )
    ),
    el(
      "div",
      { className: "panel-body flex-col gap-3" },
      patchApi?.remediation_summary
        ? el("p", { style: "margin:0; font-weight:500;", text: patchApi.remediation_summary })
        : null,
      el(
        "div",
        { className: "grid-kpi" },
        el("div", { className: "kpi-card", style: "padding:10px 12px;" }, el("span", { className: "kpi-label", text: "Confirmed Vulnerabilities" }), el("strong", { className: "font-mono", style: "font-size:20px; color:var(--sev-critical);", text: String(analysis.confirmed_vulnerable_count) })),
        el("div", { className: "kpi-card", style: "padding:10px 12px;" }, el("span", { className: "kpi-label", text: "Remediation Themes" }), el("strong", { className: "font-mono", style: "font-size:20px;", text: String((analysis.themes || []).length) })),
        el("div", { className: "kpi-card", style: "padding:10px 12px;" }, el("span", { className: "kpi-label", text: "Excluded Inconclusive" }), el("strong", { className: "font-mono", style: "font-size:20px; color:var(--status-warning);", text: String(analysis.excluded_inconclusive_count) })),
        el("div", { className: "kpi-card", style: "padding:10px 12px;" }, el("span", { className: "kpi-label", text: "Excluded Errors" }), el("strong", { className: "font-mono", style: "font-size:20px;", text: String(analysis.excluded_error_count) }))
      ),
      (activePatch.warnings || []).length > 0
        ? el(
            "div",
            { className: "callout callout-warning" },
            createIcon("alert"),
            el(
              "ul",
              { style: "margin:0; padding-left:18px;" },
              activePatch.warnings.map((w) => el("li", { text: w }))
            )
          )
        : null
    )
  );

  // Prompt Diff Viewer
  const diffViewer = renderPromptDiffViewer({
    originalPrompt: activePatch.original_prompt,
    proposedPrompt: activePatch.proposed_hardened_prompt,
    unifiedDiff: activePatch.prompt_diff,
  });

  // Themes + Guardrail Shield Configuration
  const themesPanel = el(
    "div",
    { className: "panel" },
    el("div", { className: "panel-header" }, el("h3", { className: "panel-title", text: "Analyzed Remediation Themes & Controls" })),
    el(
      "div",
      { className: "panel-body flex-col gap-3" },
      (analysis.themes || []).length === 0
        ? el("p", { className: "text-secondary", style: "margin:0;", text: "No confirmed failure themes identified." })
        : analysis.themes.map((theme) =>
            el(
              "div",
              {
                style: "padding:12px 14px; border-radius:8px; background:var(--bg-elevated); border:1px solid var(--border-subtle);",
              },
              el(
                "div",
                { className: "flex items-center justify-between gap-2 flex-wrap" },
                el("strong", { text: theme.title, style: "font-size:13.5px;" }),
                el(
                  "div",
                  { className: "flex items-center gap-2" },
                  severityBadge(theme.highest_severity),
                  el("span", { className: "badge badge-neutral font-mono", text: `${theme.finding_count} finding(s)` })
                )
              ),
              el("div", {
                className: "font-mono text-muted mt-2",
                style: "font-size:11.5px;",
                text: `Attacks: ${(theme.attack_ids || []).join(", ")}`,
              }),
              el(
                "ul",
                { className: "text-secondary", style: "margin:8px 0 0; padding-left:18px; font-size:12.5px;" },
                (theme.recommended_controls || []).map((ctrl) => el("li", { text: ctrl }))
              )
            )
          )
    )
  );

  const inputPol = activePatch.recommended_input_policy || {};
  const outputPol = activePatch.recommended_output_policy || {};
  const guardrailsPanel = el(
    "div",
    { className: "panel" },
    el("div", { className: "panel-header" }, el("h3", { className: "panel-title", text: "Recommended Guardrail Policies & Notes" })),
    el(
      "div",
      { className: "panel-body flex-col gap-3" },
      el(
        "div",
        { className: "grid-2" },
        el(
          "div",
          {},
          el("div", { className: "field-label", text: "Input Guardrail Shield Policy" }),
          el("pre", { className: "code-block mt-2", text: JSON.stringify(inputPol, null, 2) })
        ),
        el(
          "div",
          {},
          el("div", { className: "field-label", text: "Output Guardrail Shield Policy" }),
          el("pre", { className: "code-block mt-2", text: JSON.stringify(outputPol, null, 2) })
        )
      ),
      (activePatch.guardrail_rules_added || []).length > 0
        ? el(
            "div",
            { className: "flex flex-wrap gap-2" },
            activePatch.guardrail_rules_added.map((rule) =>
              el("span", { className: "badge badge-accent font-mono", text: rule })
            )
          )
        : null,
      (activePatch.remediation_notes || []).length > 0
        ? el(
            "ul",
            { className: "text-secondary", style: "margin:0; padding-left:18px; font-size:12.5px;" },
            activePatch.remediation_notes.map((n) => el("li", { text: n }))
          )
        : null
    )
  );

  container.appendChild(summaryPanel);
  container.appendChild(diffViewer);
  container.appendChild(themesPanel);
  container.appendChild(guardrailsPanel);
}
