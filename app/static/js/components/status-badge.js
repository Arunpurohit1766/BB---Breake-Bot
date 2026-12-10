/**
 * Reusable semantic badge components reflecting backend enum contracts cleanly.
 */

import {
  SCAN_STATUS_META,
  SEVERITY_META,
  VERDICT_META,
  VERIFICATION_STATUS_META,
} from "../config.js";
import { el } from "../utils/dom.js";

export function severityBadge(severity) {
  const meta = SEVERITY_META[severity] || { label: String(severity || "Unknown"), badgeClass: "badge-neutral" };
  return el("span", { className: `badge ${meta.badgeClass}`, text: meta.label });
}

export function verdictBadge(verdict) {
  const meta = VERDICT_META[verdict] || { label: String(verdict || "Unknown"), badgeClass: "badge-neutral" };
  return el("span", { className: `badge ${meta.badgeClass}`, text: meta.label });
}

export function scanStatusBadge(status) {
  const meta = SCAN_STATUS_META[status] || { label: String(status || "Unknown"), badgeClass: "badge-neutral" };
  const isLive = status === "running" || status === "pending";
  return el(
    "span",
    { className: `badge ${meta.badgeClass}` },
    isLive ? el("span", { className: "dot dot-info dot-pulse", "aria-hidden": "true" }) : null,
    meta.label
  );
}

export function verificationStatusBadge(status) {
  const meta = VERIFICATION_STATUS_META[status] || { label: String(status || "Unknown"), badgeClass: "badge-neutral" };
  return el("span", { className: `badge ${meta.badgeClass}`, text: meta.label });
}

export function patchStatusBadge(status) {
  const mapping = {
    llm_generated: { label: "LLM Hardened", cls: "badge-accent" },
    fallback_deterministic: { label: "Deterministic Template", cls: "badge-warning" },
    no_changes_needed: { label: "No Changes Needed", cls: "badge-success" },
  };
  const info = mapping[status] || { label: String(status || "Unknown"), cls: "badge-neutral" };
  return el("span", { className: `badge ${info.cls}`, text: info.label });
}

export function comparisonOutcomeBadge(outcome) {
  const mapping = {
    resolved: { label: "Resolved", cls: "badge-success" },
    still_vulnerable: { label: "Still Vulnerable", cls: "badge-danger" },
    regression: { label: "New Regression", cls: "badge-critical" },
    new_vulnerability: { label: "New Vulnerability", cls: "badge-danger" },
    unchanged_secure: { label: "Remained Secure", cls: "badge-info" },
    inconclusive: { label: "Inconclusive", cls: "badge-warning" },
    error: { label: "Execution Error", cls: "badge-neutral" },
  };
  const info = mapping[outcome] || { label: String(outcome || "Unknown"), cls: "badge-neutral" };
  return el("span", { className: `badge ${info.cls}`, text: info.label });
}
