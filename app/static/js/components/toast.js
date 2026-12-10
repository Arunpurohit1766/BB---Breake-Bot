/**
 * Accessible toast notification utility for transient user feedback.
 */

import { el } from "../utils/dom.js";
import { createIcon } from "./icons.js";

const TOAST_VARIANT_CLASS = {
  info: "toast-info",
  success: "toast-success",
  warning: "toast-warning",
  error: "toast-error",
};

export function showToast(message, { title = null, variant = "info", durationMs = 4500 } = {}) {
  const root = document.getElementById("toast-root");
  if (!root) return;

  const variantClass = TOAST_VARIANT_CLASS[variant] || "toast-info";
  const closeToast = () => {
    if (toastEl.parentNode) {
      toastEl.parentNode.removeChild(toastEl);
    }
  };

  const toastEl = el(
    "div",
    { className: `toast ${variantClass}`, role: variant === "error" ? "alert" : "status" },
    el(
      "div",
      { className: "flex-col", style: "gap: 2px;" },
      title ? el("strong", { text: title, style: "font-size: 12.5px;" }) : null,
      el("span", { className: "text-secondary", text: message, style: "font-size: 12.5px;" })
    ),
    el(
      "button",
      {
        type: "button",
        className: "btn btn-ghost btn-icon btn-sm",
        "aria-label": "Dismiss notification",
        on: { click: closeToast },
      },
      createIcon("close")
    )
  );

  root.appendChild(toastEl);
  if (durationMs > 0) {
    setTimeout(closeToast, durationMs);
  }
}
