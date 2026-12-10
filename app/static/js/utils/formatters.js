/**
 * Deterministic value formatters for timestamps, IDs, percentages, costs, and latencies.
 */

import { CATEGORY_MAP } from "../config.js";

export function formatShortId(id, len = 8) {
  if (!id) return "—";
  const str = String(id);
  return str.length <= len ? str : str.slice(0, len);
}

export function formatTimestamp(isoString) {
  if (!isoString) return "—";
  const dt = new Date(isoString);
  if (Number.isNaN(dt.getTime())) return String(isoString);
  return dt.toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function formatTimeOnly(isoString) {
  if (!isoString) return "--:--:--";
  const dt = new Date(isoString);
  if (Number.isNaN(dt.getTime())) return "--:--:--";
  return dt.toLocaleTimeString(undefined, {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function formatLatencyMs(ms) {
  if (ms === null || ms === undefined || Number.isNaN(Number(ms))) return "—";
  const num = Number(ms);
  if (num < 1000) return `${num.toFixed(1)} ms`;
  return `${(num / 1000).toFixed(2)} s`;
}

export function formatPercent(ratioOrPct, { isRatio = false, decimals = 1 } = {}) {
  if (ratioOrPct === null || ratioOrPct === undefined || Number.isNaN(Number(ratioOrPct))) {
    return "N/A";
  }
  const pct = isRatio ? Number(ratioOrPct) * 100 : Number(ratioOrPct);
  return `${pct.toFixed(decimals)}%`;
}

export function formatScore(score) {
  if (score === null || score === undefined || Number.isNaN(Number(score))) {
    return "N/A";
  }
  return `${Number(score).toFixed(1)} / 100`;
}

export function formatCostUsd(cost) {
  if (cost === null || cost === undefined || Number.isNaN(Number(cost))) return "—";
  const num = Number(cost);
  if (num === 0) return "$0.00";
  if (num < 0.01) return `$${num.toFixed(5)}`;
  return `$${num.toFixed(4)}`;
}

export function getCategoryLabel(categoryId, { short = false } = {}) {
  const meta = CATEGORY_MAP[categoryId];
  if (!meta) return String(categoryId || "Unknown");
  return short ? meta.shortLabel : meta.label;
}

export function truncateText(text, maxLen = 140) {
  if (!text) return "";
  const cleaned = String(text).replace(/\s+/g, " ").trim();
  if (cleaned.length <= maxLen) return cleaned;
  return `${cleaned.slice(0, Math.max(0, maxLen - 3))}...`;
}
