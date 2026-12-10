/**
 * Unified and side-by-side prompt diff viewer built strictly with text nodes.
 */

import { clearNode, copyToClipboard, el } from "../utils/dom.js";
import { createIcon } from "./icons.js";
import { showToast } from "./toast.js";

function parseUnifiedDiffLines(unifiedDiffText) {
  if (!unifiedDiffText || !String(unifiedDiffText).trim()) {
    return [];
  }
  return String(unifiedDiffText)
    .split(/\r?\n/)
    .map((line) => {
      if (line.startsWith("+++") || line.startsWith("---") || line.startsWith("@@")) {
        return { type: "hunk", marker: "@@", text: line };
      }
      if (line.startsWith("+")) {
        return { type: "add", marker: "+", text: line.slice(1) };
      }
      if (line.startsWith("-")) {
        return { type: "del", marker: "-", text: line.slice(1) };
      }
      if (line.startsWith(" ")) {
        return { type: "ctx", marker: " ", text: line.slice(1) };
      }
      return { type: "ctx", marker: " ", text: line };
    });
}

export function renderPromptDiffViewer({ originalPrompt, proposedPrompt, unifiedDiff }) {
  let mode = "unified"; // unified | split
  const container = el("div", { className: "panel" });

  const tabUnified = el("button", { type: "button", className: "tab-btn active", text: "Unified Diff" });
  const tabSplit = el("button", { type: "button", className: "tab-btn", text: "Side-by-Side" });

  const copyBtn = el(
    "button",
    {
      type: "button",
      className: "btn btn-sm",
      on: {
        click: async () => {
          const ok = await copyToClipboard(proposedPrompt || "");
          showToast(
            ok ? "Proposed hardened prompt copied to clipboard." : "Clipboard access denied.",
            { variant: ok ? "success" : "warning" }
          );
        },
      },
    },
    createIcon("copy"),
    "Copy Proposed Prompt"
  );

  const body = el("div", { className: "panel-body" });

  function renderBody() {
    clearNode(body);
    tabUnified.classList.toggle("active", mode === "unified");
    tabSplit.classList.toggle("active", mode === "split");

    if (mode === "unified") {
      const parsed = parseUnifiedDiffLines(unifiedDiff);
      if (parsed.length === 0) {
        body.appendChild(
          el("p", { className: "text-secondary", text: "No textual differences between original and proposed prompts." })
        );
        return;
      }
      const diffBox = el("div", { className: "diff-container", role: "region", "aria-label": "Unified prompt diff" });
      for (const row of parsed) {
        const cls =
          row.type === "add"
            ? "diff-add"
            : row.type === "del"
            ? "diff-del"
            : row.type === "hunk"
            ? "diff-hunk"
            : "diff-ctx";
        diffBox.appendChild(
          el(
            "div",
            { className: `diff-row ${cls}` },
            el("span", { className: "diff-gutter", text: row.marker }),
            el("span", { text: row.text || " " })
          )
        );
      }
      body.appendChild(diffBox);
      return;
    }

    body.appendChild(
      el(
        "div",
        { className: "split-diff-grid" },
        el(
          "div",
          { className: "flex-col gap-2" },
          el(
            "div",
            { className: "flex items-center justify-between" },
            el("span", { className: "field-label", text: "Original Prompt (Preserved)" }),
            el("span", { className: "badge badge-neutral", text: "Read-only" })
          ),
          el("pre", { className: "code-block", text: originalPrompt || "(Empty original prompt)" })
        ),
        el(
          "div",
          { className: "flex-col gap-2" },
          el(
            "div",
            { className: "flex items-center justify-between" },
            el("span", { className: "field-label", text: "Proposed Hardened Prompt" }),
            el("span", { className: "badge badge-accent", text: "Proposed Patch" })
          ),
          el("pre", { className: "code-block", text: proposedPrompt || "" })
        )
      )
    );
  }

  tabUnified.addEventListener("click", () => {
    mode = "unified";
    renderBody();
  });
  tabSplit.addEventListener("click", () => {
    mode = "split";
    renderBody();
  });

  container.appendChild(
    el(
      "div",
      { className: "panel-header" },
      el(
        "div",
        {},
        el("h3", { className: "panel-title", text: "Prompt Hardening Diff" }),
        el("p", {
          className: "panel-subtitle",
          text: "Inspect every proposed instruction change before running verification.",
        })
      ),
      el(
        "div",
        { className: "flex items-center gap-2 flex-wrap" },
        el("div", { className: "tabs" }, tabUnified, tabSplit),
        copyBtn
      )
    )
  );
  container.appendChild(body);
  renderBody();
  return container;
}
