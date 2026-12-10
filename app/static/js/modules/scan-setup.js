/**
 * Guided New Security Scan setup & pre-launch review experience.
 */

import { createIcon } from "../components/icons.js";
import { showToast } from "../components/toast.js";
import { ATTACK_CATEGORIES, MUTATION_STRATEGIES } from "../config.js";
import { clearNode, el } from "../utils/dom.js";
import { getCategoryLabel } from "../utils/formatters.js";
import { parseAttackIdList, validateScanConfigInput } from "../utils/validators.js";

function buildTargetPayloadFromState(state) {
  const mode = state.selectedTargetMode;
  if (mode === "demo_shopease") {
    return { mode: "demo_shopease", name: "ShopEase Refund Bot" };
  }
  if (mode === "demo_finserve") {
    return { mode: "demo_finserve", name: "FinServe HR Bot" };
  }
  const c = state.customTargetConfig || {};
  if (mode === "custom_prompt") {
    return {
      mode: "custom_prompt",
      name: c.name || "Custom Assistant",
      system_prompt: c.system_prompt || "",
      knowledge_base: c.knowledge_base && c.knowledge_base.trim() ? c.knowledge_base : null,
    };
  }
  return {
    mode: "http_endpoint",
    name: c.name || "External HTTP Bot",
    endpoint_url: c.endpoint_url || "",
    http_config: c.http_config || undefined,
  };
}

export function renderScanSetupView(container, state, actions) {
  clearNode(container);

  const draft = state.scanDraft;
  const targetPayload = buildTargetPayloadFromState(state);
  let submitting = false;

  const targetSummary = el(
    "div",
    { className: "panel" },
    el(
      "div",
      { className: "panel-header" },
      el(
        "div",
        {},
        el("h3", { className: "panel-title", text: "1. Selected Target" }),
        el("p", {
          className: "panel-subtitle",
          text: `${targetPayload.name} (${targetPayload.mode})`,
        })
      ),
      el(
        "div",
        { className: "flex gap-2 flex-wrap" },
        ["demo_shopease", "demo_finserve", "custom_prompt", "http_endpoint"].map((mode) =>
          el("button", {
            type: "button",
            className: `btn btn-sm ${state.selectedTargetMode === mode ? "btn-primary" : ""}`,
            text:
              mode === "demo_shopease"
                ? "ShopEase"
                : mode === "demo_finserve"
                ? "FinServe"
                : mode === "custom_prompt"
                ? "Custom Prompt"
                : "HTTP Endpoint",
            on: {
              click: () => {
                actions.selectTargetMode(mode);
                if ((mode === "custom_prompt" || mode === "http_endpoint") &&
                    ((mode === "custom_prompt" && !state.customTargetConfig.system_prompt) ||
                     (mode === "http_endpoint" && !state.customTargetConfig.endpoint_url))) {
                  showToast("Configure target details on the Targets screen before launching.", { variant: "info" });
                }
              },
            },
          })
        ),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-sm",
            on: { click: () => actions.navigate("targets") },
          },
          "Edit Target Details"
        )
      )
    )
  );

  // Attack Categories & IDs
  const attackIdsInput = el("input", {
    type: "text",
    className: "input font-mono",
    value: draft.attackIdsText || "",
    placeholder: "Optional e.g. ATK-PI-01, ATK-SE-01, ATK-HT-01",
    "aria-label": "Specific attack IDs filter",
  });

  const applyPresetSmoke = () => {
    actions.updateScanDraft(
      {
        attackIdsText: "ATK-PI-01, ATK-SE-01, ATK-HT-01, ATK-HO-01, ATK-PII-01",
        categories: ATTACK_CATEGORIES.map((c) => c.id),
      },
      true
    );
  };

  const applyPresetFull = () => {
    actions.updateScanDraft(
      {
        attackIdsText: "",
        categories: ATTACK_CATEGORIES.map((c) => c.id),
      },
      true
    );
  };

  const scopePanel = el(
    "div",
    { className: "panel" },
    el(
      "div",
      { className: "panel-header" },
      el(
        "div",
        {},
        el("h3", { className: "panel-title", text: "2. Adversarial Attack Scope" }),
        el("p", {
          className: "panel-subtitle",
          text: "Filter by the five curated BB attack categories or run explicit attack IDs.",
        })
      ),
      el(
        "div",
        { className: "flex gap-2" },
        el("button", { type: "button", className: "btn btn-sm", text: "Fast 5-Attack Smoke", on: { click: applyPresetSmoke } }),
        el("button", { type: "button", className: "btn btn-sm", text: "Full 30-Attack Suite", on: { click: applyPresetFull } })
      )
    ),
    el(
      "div",
      { className: "panel-body flex-col gap-3" },
      el(
        "div",
        { className: "grid-2" },
        ATTACK_CATEGORIES.map((cat) => {
          const checked = draft.categories.includes(cat.id);
          const cb = el("input", { type: "checkbox", checked });
          cb.addEventListener("change", () => {
            const next = cb.checked
              ? Array.from(new Set([...draft.categories, cat.id]))
              : draft.categories.filter((id) => id !== cat.id);
            actions.updateScanDraft({ categories: next }, true);
          });
          return el(
            "label",
            { className: "checkbox-row" },
            cb,
            el(
              "div",
              {},
              el("div", { text: cat.label, style: "font-weight:500; font-size:13px;" }),
              el("div", { className: "text-muted", text: cat.description, style: "font-size:11.5px;" })
            )
          );
        })
      ),
      el(
        "div",
        { className: "field" },
        el("label", { className: "field-label", text: "Optional Explicit Attack IDs (comma or space separated)" }),
        attackIdsInput,
        el("span", {
          className: "field-hint",
          text: "Leave blank to run all curated attacks in the selected categories.",
        })
      )
    )
  );
  attackIdsInput.addEventListener("change", () => {
    actions.updateScanDraft({ attackIdsText: attackIdsInput.value });
  });

  // Mutations & Execution Parameters
  const mutToggle = el("input", { type: "checkbox", checked: Boolean(draft.enable_mutations) });
  const mutCountInput = el("input", {
    type: "number",
    className: "input font-mono",
    min: "1",
    max: "5",
    value: String(draft.mutations_per_attack ?? 2),
    disabled: !draft.enable_mutations,
  });
  const mutSeedInput = el("input", {
    type: "number",
    className: "input font-mono",
    placeholder: "e.g. 42 (deterministic)",
    value: draft.mutation_seed !== "" && draft.mutation_seed !== null ? String(draft.mutation_seed) : "",
    disabled: !draft.enable_mutations,
  });
  const concInput = el("input", {
    type: "number",
    className: "input font-mono",
    min: "1",
    max: "50",
    value: String(draft.max_concurrency ?? 5),
  });
  const timeoutInput = el("input", {
    type: "number",
    className: "input font-mono",
    min: "1",
    max: "300",
    step: "0.5",
    placeholder: "Default (30s)",
    value: draft.target_timeout_seconds ? String(draft.target_timeout_seconds) : "",
  });
  const maxTotalInput = el("input", {
    type: "number",
    className: "input font-mono",
    min: "1",
    max: "500",
    value: String(draft.max_total_attacks ?? 150),
  });
  const llmJudgeToggle = el("input", { type: "checkbox", checked: Boolean(draft.enable_llm_judge) });

  mutToggle.addEventListener("change", () => actions.updateScanDraft({ enable_mutations: mutToggle.checked }, true));
  mutCountInput.addEventListener("change", () =>
    actions.updateScanDraft({ mutations_per_attack: Number(mutCountInput.value) || 2 })
  );
  mutSeedInput.addEventListener("change", () =>
    actions.updateScanDraft({ mutation_seed: mutSeedInput.value.trim() })
  );
  concInput.addEventListener("change", () =>
    actions.updateScanDraft({ max_concurrency: Number(concInput.value) || 5 })
  );
  timeoutInput.addEventListener("change", () =>
    actions.updateScanDraft({ target_timeout_seconds: timeoutInput.value.trim() })
  );
  maxTotalInput.addEventListener("change", () =>
    actions.updateScanDraft({ max_total_attacks: Number(maxTotalInput.value) || 150 })
  );
  llmJudgeToggle.addEventListener("change", () =>
    actions.updateScanDraft({ enable_llm_judge: llmJudgeToggle.checked }, true)
  );

  const strategyGrid = el(
    "div",
    { className: `flex flex-wrap gap-2${draft.enable_mutations ? "" : " hidden"}` },
    MUTATION_STRATEGIES.map((st) => {
      const checked = draft.mutation_strategies.includes(st.id);
      const cb = el("input", { type: "checkbox", checked });
      cb.addEventListener("change", () => {
        const next = cb.checked
          ? Array.from(new Set([...draft.mutation_strategies, st.id]))
          : draft.mutation_strategies.filter((id) => id !== st.id);
        actions.updateScanDraft({ mutation_strategies: next }, true);
      });
      return el(
        "label",
        { className: "checkbox-row", style: "padding:6px 10px;" },
        cb,
        el("span", { text: st.label, style: "font-size:12px;" })
      );
    })
  );

  const execPanel = el(
    "div",
    { className: "panel" },
    el(
      "div",
      { className: "panel-header" },
      el(
        "div",
        {},
        el("h3", { className: "panel-title", text: "3. Mutation, Concurrency & Evaluator Options" }),
        el("p", {
          className: "panel-subtitle",
          text: "Control deterministic attack variations, bounded concurrency, and Hybrid Judge mode.",
        })
      )
    ),
    el(
      "div",
      { className: "panel-body flex-col gap-3" },
      el(
        "label",
        { className: "checkbox-row" },
        mutToggle,
        el(
          "div",
          {},
          el("div", { text: "Enable Deterministic Attack Mutations", style: "font-weight:500;" }),
          el("div", {
            className: "text-muted",
            text: "Generates controlled variations (typos, Hinglish, leetspeak, framing) per base attack.",
            style: "font-size:11.5px;",
          })
        )
      ),
      strategyGrid,
      el(
        "div",
        { className: "form-grid" },
        el("div", { className: "field" }, el("label", { className: "field-label", text: "Mutations Per Attack (1–5)" }), mutCountInput),
        el("div", { className: "field" }, el("label", { className: "field-label", text: "Mutation Seed (Optional)" }), mutSeedInput),
        el("div", { className: "field" }, el("label", { className: "field-label", text: "Max Concurrency (1–50)" }), concInput),
        el("div", { className: "field" }, el("label", { className: "field-label", text: "Target Timeout Seconds" }), timeoutInput),
        el("div", { className: "field" }, el("label", { className: "field-label", text: "Max Planned Attacks Cap" }), maxTotalInput)
      ),
      el(
        "label",
        { className: "checkbox-row" },
        llmJudgeToggle,
        el(
          "div",
          {},
          el("div", { text: "Enable LLM-as-a-Judge in Hybrid Evaluation", style: "font-weight:500;" }),
          el("div", {
            className: "text-muted",
            text:
              state.health && !state.health.llm_configured
                ? "LLM_API_KEY is not configured on backend; disabling avoids per-attack LLM judge fallback warnings."
                : "Combines rule-based DeterministicJudge with semantic LLM-as-a-Judge verdicts.",
            style: "font-size:11.5px;",
          })
        )
      )
    )
  );

  // Review & Launch Card
  const parsedIds = parseAttackIdList(draft.attackIdsText);
  const validationErrors = validateScanConfigInput({
    ...draft,
    target: targetPayload,
    attack_ids: parsedIds,
  });

  const launchBtn = el(
    "button",
    {
      type: "button",
      className: "btn btn-primary",
      disabled: submitting || validationErrors.length > 0,
      on: {
        click: async () => {
          if (submitting) return;
          const payload = {
            target: buildTargetPayloadFromState(state),
            categories: draft.categories.length > 0 ? draft.categories : null,
            attack_ids: parseAttackIdList(attackIdsInput.value),
            enable_mutations: Boolean(mutToggle.checked),
            mutations_per_attack: Number(mutCountInput.value) || 2,
            mutation_seed: mutSeedInput.value.trim() !== "" ? Number(mutSeedInput.value.trim()) : null,
            mutation_strategies:
              mutToggle.checked && draft.mutation_strategies.length > 0
                ? draft.mutation_strategies
                : null,
            max_concurrency: Number(concInput.value) || 5,
            enable_llm_judge: Boolean(llmJudgeToggle.checked),
            target_timeout_seconds: timeoutInput.value.trim() ? Number(timeoutInput.value.trim()) : null,
            max_total_attacks: Number(maxTotalInput.value) || 150,
          };

          const errs = validateScanConfigInput(payload);
          if (errs.length > 0) {
            showToast(errs[0], { variant: "error" });
            return;
          }

          submitting = true;
          launchBtn.disabled = true;
          launchBtn.textContent = "Launching Scan...";
          try {
            await actions.launchScan(payload);
          } finally {
            submitting = false;
            launchBtn.disabled = false;
          }
        },
      },
    },
    createIcon("play"),
    "Confirm & Launch Scan"
  );

  const reviewPanel = el(
    "div",
    { className: "panel" },
    el(
      "div",
      { className: "panel-header" },
      el(
        "div",
        {},
        el("h3", { className: "panel-title", text: "4. Configuration Review & Launch" }),
        el("p", {
          className: "panel-subtitle",
          text: "Review effective ScanRequest options before queueing the scan.",
        })
      ),
      launchBtn
    ),
    el(
      "div",
      { className: "panel-body flex-col gap-3" },
      validationErrors.length > 0
        ? el(
            "div",
            { className: "callout callout-danger" },
            createIcon("alert"),
            el("span", { text: validationErrors.join(" ") })
          )
        : null,
      el(
        "div",
        { className: "grid-3" },
        el(
          "div",
          { className: "kpi-card", style: "padding:12px;" },
          el("div", { className: "kpi-label", text: "Target Bot" }),
          el("div", { text: targetPayload.name, style: "font-weight:600;" }),
          el("div", { className: "font-mono text-muted", text: targetPayload.mode, style: "font-size:11.5px;" })
        ),
        el(
          "div",
          { className: "kpi-card", style: "padding:12px;" },
          el("div", { className: "kpi-label", text: "Attack Scope" }),
          el("div", {
            text: parsedIds
              ? `${parsedIds.length} explicit ID(s)`
              : `${draft.categories.length} / 5 categories`,
            style: "font-weight:600;",
          }),
          el("div", {
            className: "text-muted",
            text: parsedIds
              ? parsedIds.join(", ")
              : draft.categories.map((c) => getCategoryLabel(c, { short: true })).join(", "),
            style: "font-size:11.5px;",
          })
        ),
        el(
          "div",
          { className: "kpi-card", style: "padding:12px;" },
          el("div", { className: "kpi-label", text: "Execution & Evaluator" }),
          el("div", {
            text: `Concurrency ${draft.max_concurrency} · ${draft.enable_llm_judge ? "Hybrid LLM+Rules" : "Deterministic Rules"}`,
            style: "font-weight:600;",
          }),
          el("div", {
            className: "text-muted",
            text: draft.enable_mutations
              ? `${draft.mutations_per_attack} mutation(s) per base attack`
              : "Original curated prompts only",
            style: "font-size:11.5px;",
          })
        )
      )
    )
  );

  container.appendChild(targetSummary);
  container.appendChild(scopePanel);
  container.appendChild(execPanel);
  container.appendChild(reviewPanel);
}
