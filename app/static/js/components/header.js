/**
 * Workspace topbar displaying page context, breadcrumbs, backend health, and active scan pill.
 */

import { NAV_ITEMS } from "../config.js";
import { clearNode, el } from "../utils/dom.js";
import { formatShortId } from "../utils/formatters.js";
import { createIcon } from "./icons.js";

export function renderHeader(container, state, { onOpenMobileMenu, onNavigate, onRefreshHealth }) {
  clearNode(container);

  const navMeta = NAV_ITEMS.find((item) => item.id === state.route) || NAV_ITEMS[0];
  const activeScan = state.activeScanId ? state.scansById[state.activeScanId] : null;
  const activeStatus = activeScan?.status?.status;
  const isScanning = activeStatus === "running" || activeStatus === "pending";

  const left = el(
    "div",
    { className: "topbar-left" },
    el(
      "button",
      {
        type: "button",
        className: "btn btn-ghost btn-icon mobile-menu-btn",
        "aria-label": "Open navigation menu",
        on: { click: onOpenMobileMenu },
      },
      createIcon("menu")
    ),
    el(
      "div",
      { className: "topbar-context" },
      el(
        "div",
        { className: "breadcrumb", "aria-label": "Breadcrumb" },
        el("span", { text: "BB Security Lab" }),
        el("span", { text: "/" }),
        el("span", { text: navMeta.section }),
        state.activeScanId
          ? [el("span", { text: "/" }), el("span", { className: "font-mono", text: formatShortId(state.activeScanId) })]
          : null
      ),
      el("h1", { className: "page-title", text: navMeta.label })
    )
  );

  const backendBadge = el(
    "button",
    {
      type: "button",
      className: `badge ${
        state.healthStatus === "ready"
          ? "badge-success"
          : state.healthStatus === "offline"
          ? "badge-danger"
          : "badge-warning"
      }`,
      style: "cursor:pointer;",
      title: "Click to refresh backend readiness",
      on: { click: onRefreshHealth },
    },
    el("span", {
      className: `dot ${
        state.healthStatus === "ready"
          ? "dot-success"
          : state.healthStatus === "offline"
          ? "dot-danger"
          : "dot-warning"
      }`,
    }),
    state.healthStatus === "ready"
      ? state.health?.llm_configured
        ? "API Ready · LLM On"
        : "API Ready · Offline Demo/Rules"
      : state.healthStatus === "offline"
      ? "Backend Unreachable"
      : "Connecting..."
  );

  const activeScanPill = activeScan
    ? el(
        "button",
        {
          type: "button",
          className: `btn btn-sm ${isScanning ? "btn-primary" : ""}`,
          on: { click: () => onNavigate("live-scan") },
        },
        isScanning
          ? el("span", { className: "dot dot-info dot-pulse" })
          : createIcon("activity"),
        isScanning
          ? `Running (${activeScan.status?.completed_executions || 0}/${activeScan.status?.total_planned || 0})`
          : `Scan ${formatShortId(state.activeScanId)}`
      )
    : null;

  const newScanCta =
    state.route !== "scan-setup"
      ? el(
          "button",
          {
            type: "button",
            className: "btn btn-primary btn-sm",
            on: { click: () => onNavigate("scan-setup") },
          },
          createIcon("play"),
          "New Scan"
        )
      : null;

  const right = el(
    "div",
    { className: "topbar-right" },
    backendBadge,
    activeScanPill,
    newScanCta
  );

  container.appendChild(left);
  container.appendChild(right);
}
