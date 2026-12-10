/**
 * Read-only Backend Runtime & Security Status Settings view.
 * Reflects only real backend metadata exposed via /api/health without inventing controls.
 */

import { createIcon } from "../components/icons.js";
import { openModal } from "../components/modal.js";
import { clearNode, el } from "../utils/dom.js";

export function renderSettingsView(container, state, actions) {
  clearNode(container);

  const health = state.health;
  const readiness = health?.readiness || {};

  const runtimePanel = el(
    "div",
    { className: "panel" },
    el(
      "div",
      { className: "panel-header" },
      el(
        "div",
        {},
        el("h3", { className: "panel-title", text: "Backend Runtime Configuration (Read-Only)" }),
        el("p", {
          className: "panel-subtitle",
          text: "Server credentials, LLM provider keys, and SSRF policy live strictly in backend environment variables.",
        })
      ),
      el(
        "button",
        { type: "button", className: "btn btn-sm", on: { click: actions.refreshHealth } },
        createIcon("refresh"),
        "Refresh Health"
      )
    ),
    el(
      "div",
      { className: "panel-body flex-col gap-3" },
      el(
        "div",
        { className: "grid-kpi" },
        el("div", { className: "kpi-card", style: "padding:10px 12px;" }, el("span", { className: "kpi-label", text: "Application" }), el("strong", { text: health?.app || "BB - Break Bot" }), el("span", { className: "font-mono text-muted", text: `version ${health?.version || "0.1.0"}`, style: "font-size:11.5px;" })),
        el("div", { className: "kpi-card", style: "padding:10px 12px;" }, el("span", { className: "kpi-label", text: "Environment" }), el("strong", { className: "font-mono", text: health?.environment || "unknown" })),
        el("div", { className: "kpi-card", style: "padding:10px 12px;" }, el("span", { className: "kpi-label", text: "LLM Key Readiness" }), el("strong", { text: health?.llm_configured ? "Configured" : "Not Configured" }), el("span", { className: "text-muted", text: health?.llm_configured ? "Custom prompt & LLM judge enabled" : "Demo bots & deterministic rules work offline", style: "font-size:11.5px;" })),
        el("div", { className: "kpi-card", style: "padding:10px 12px;" }, el("span", { className: "kpi-label", text: "Active / Stored Scans" }), el("strong", { className: "font-mono", text: `${readiness.active_scans ?? 0} active / ${readiness.stored_scans ?? 0} stored` }))
      ),
      el(
        "div",
        { className: "callout callout-info" },
        createIcon("lock"),
        el("span", {
          text:
            "Notice: In-process scan lifecycle storage resets when the FastAPI server restarts, and no multi-user authentication layer is enabled in this local/lab stage.",
        })
      )
    )
  );

  const sessionPanel = el(
    "div",
    { className: "panel" },
    el("div", { className: "panel-header" }, el("h3", { className: "panel-title", text: "Browser Session & Security Controls" })),
    el(
      "div",
      { className: "panel-body flex items-center justify-between flex-wrap gap-3" },
      el(
        "div",
        {},
        el("strong", { text: "Non-Secret Session Identifiers" }),
        el("p", {
          className: "text-secondary",
          style: "margin:4px 0 0; font-size:12.5px;",
          text: "Only scan, patch, and verification UUIDs are saved in sessionStorage to survive browser refresh. API secrets are never stored in localStorage.",
        })
      ),
      el(
        "button",
        {
          type: "button",
          className: "btn btn-danger btn-sm",
          on: {
            click: () =>
              openModal({
                title: "Clear Browser Session History?",
                bodyContent: el("p", {
                  className: "text-secondary",
                  style: "margin:0;",
                  text: "Clears tracked scan/patch/verification IDs from this browser tab and closes active SSE listeners without deleting backend reports.",
                }),
                confirmLabel: "Clear Session",
                confirmVariant: "btn-danger",
                onConfirm: actions.clearSessionHistory,
              }),
          },
        },
        "Clear Browser Session"
      )
    )
  );

  container.appendChild(runtimePanel);
  container.appendChild(sessionPanel);
}
