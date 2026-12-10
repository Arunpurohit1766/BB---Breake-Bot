/**
 * Collapsible primary sidebar navigation component with mobile drawer support.
 */

import { NAV_ITEMS } from "../config.js";
import { clearNode, el } from "../utils/dom.js";
import { createIcon } from "./icons.js";

export function renderSidebar(container, state, { onNavigate, onToggleCollapse, onCloseMobile }) {
  clearNode(container);
  container.classList.toggle("mobile-open", Boolean(state.mobileMenuOpen));

  const activeScan = state.activeScanId ? state.scansById[state.activeScanId] : null;
  const activeStatus = activeScan?.status?.status;
  const isScanning = activeStatus === "running" || activeStatus === "pending";
  const latestReport = activeScan?.report;
  const vulnCount = latestReport ? latestReport.vulnerable_count : activeScan?.status?.vulnerable_count || 0;

  const brand = el(
    "div",
    { className: "sidebar-brand" },
    el(
      "div",
      { className: "brand-mark" },
      el("img", {
        src: "/static/assets/bb-logo.svg",
        alt: "BB Break Bot logo",
        className: "brand-icon",
      }),
      el(
        "div",
        { className: "brand-text" },
        el("span", { className: "brand-title", text: "BB — Break Bot" }),
        el("span", { className: "brand-subtitle", text: "AI Security Lab" })
      )
    ),
    el(
      "button",
      {
        type: "button",
        className: "btn btn-ghost btn-icon btn-sm desktop-collapse-btn",
        "aria-label": state.sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar",
        title: state.sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar",
        on: { click: onToggleCollapse },
      },
      createIcon(state.sidebarCollapsed ? "chevronRight" : "chevronLeft")
    ),
    el(
      "button",
      {
        type: "button",
        className: "btn btn-ghost btn-icon btn-sm mobile-menu-btn",
        "aria-label": "Close navigation menu",
        on: { click: onCloseMobile },
      },
      createIcon("close")
    )
  );

  const nav = el("nav", { className: "sidebar-nav", "aria-label": "Security console sections" });
  let lastSection = null;

  for (const item of NAV_ITEMS) {
    if (item.section !== lastSection) {
      lastSection = item.section;
      nav.appendChild(el("div", { className: "nav-section-label", text: item.section }));
    }

    let badgeEl = null;
    if (item.id === "live-scan" && isScanning) {
      badgeEl = el("span", { className: "nav-badge live", text: "LIVE" });
    } else if (item.id === "findings" && vulnCount > 0) {
      badgeEl = el("span", { className: "nav-badge", text: String(vulnCount) });
    }

    const btn = el(
      "button",
      {
        type: "button",
        className: `nav-item${state.route === item.id ? " active" : ""}`,
        "aria-current": state.route === item.id ? "page" : null,
        "data-route": item.id,
        "data-tooltip": state.sidebarCollapsed ? item.label : null,
        title: state.sidebarCollapsed ? item.label : null,
        on: { click: () => onNavigate(item.id) },
      },
      createIcon(item.icon),
      el("span", { className: "nav-label", text: item.label }),
      badgeEl
    );
    nav.appendChild(btn);
  }

  const versionText = state.health?.version ? `v${state.health.version}` : "v0.1.0";
  const envText = state.health?.environment || "local";
  const footer = el(
    "div",
    { className: "sidebar-footer" },
    el(
      "div",
      { className: "sidebar-footer-text flex-col", style: "gap:1px;" },
      el("span", { className: "font-mono text-secondary", text: `BB ${versionText}`, style: "font-size:11.5px;" }),
      el("span", { className: "text-muted", text: `env: ${envText}`, style: "font-size:11px;" })
    ),
    el("span", {
      className: `dot ${
        state.healthStatus === "ready"
          ? "dot-success"
          : state.healthStatus === "offline"
          ? "dot-danger"
          : "dot-warning"
      }`,
      title: `Backend: ${state.healthStatus}`,
    })
  );

  container.appendChild(brand);
  container.appendChild(nav);
  container.appendChild(footer);
}
