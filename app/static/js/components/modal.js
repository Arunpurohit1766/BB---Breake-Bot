/**
 * Keyboard-accessible modal dialog supporting confirmation and rich inspection views.
 */

import { clearNode, el } from "../utils/dom.js";
import { createIcon } from "./icons.js";

export function openModal({
  title,
  bodyContent,
  confirmLabel = "Confirm",
  confirmVariant = "btn-primary",
  showConfirm = true,
  cancelLabel = "Cancel",
  onConfirm = null,
} = {}) {
  const root = document.getElementById("modal-root");
  if (!root) return () => {};
  clearNode(root);

  const previouslyFocused = document.activeElement;

  const close = () => {
    document.removeEventListener("keydown", onKeyDown);
    clearNode(root);
    if (previouslyFocused && typeof previouslyFocused.focus === "function") {
      previouslyFocused.focus();
    }
  };

  const onKeyDown = (evt) => {
    if (evt.key === "Escape") {
      evt.preventDefault();
      close();
    }
  };

  const cancelBtn = el("button", {
    type: "button",
    className: "btn",
    text: cancelLabel,
    on: { click: close },
  });

  const confirmBtn = showConfirm
    ? el("button", {
        type: "button",
        className: `btn ${confirmVariant}`,
        text: confirmLabel,
        on: {
          click: async () => {
            if (typeof onConfirm === "function") {
              await onConfirm();
            }
            close();
          },
        },
      })
    : null;

  const closeIconBtn = el(
    "button",
    {
      type: "button",
      className: "btn btn-ghost btn-icon btn-sm",
      "aria-label": "Close dialog",
      on: { click: close },
    },
    createIcon("close")
  );

  const dialog = el(
    "div",
    {
      className: "modal-card",
      role: "dialog",
      "aria-modal": "true",
      "aria-labelledby": "modal-dialog-title",
      on: { click: (e) => e.stopPropagation() },
    },
    el(
      "div",
      { className: "panel-header" },
      el("h3", { id: "modal-dialog-title", className: "panel-title", text: title || "Confirm Action" }),
      closeIconBtn
    ),
    el("div", { className: "panel-body" }, bodyContent),
    el(
      "div",
      {
        className: "panel-header",
        style: "border-bottom: none; border-top: 1px solid var(--border-subtle); justify-content: flex-end;",
      },
      cancelBtn,
      confirmBtn
    )
  );

  const backdrop = el(
    "div",
    { className: "modal-backdrop", on: { click: close } },
    dialog
  );

  document.addEventListener("keydown", onKeyDown);
  root.appendChild(backdrop);
  if (confirmBtn) {
    confirmBtn.focus();
  } else {
    cancelBtn.focus();
  }
  return close;
}
