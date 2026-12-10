/**
 * Target Chatbot Management & SSRF-safe Custom Target Validation view.
 */

import { createIcon } from "../components/icons.js";
import { showToast } from "../components/toast.js";
import { clearNode, el } from "../utils/dom.js";
import { parseOptionalJsonObject, validateEndpointUrlSyntax } from "../utils/validators.js";

export function renderTargetsView(container, state, actions) {
  clearNode(container);

  const targets = state.targets || [];
  const selectedMode = state.selectedTargetMode;
  const customCfg = state.customTargetConfig;

  const validationBox = el("div", { id: "target-validation-feedback", className: "hidden" });

  // Target Mode Cards
  const cardGrid = el(
    "div",
    { className: "grid-2" },
    targets.length === 0
      ? el(
          "div",
          { className: "panel field-full" },
          el(
            "div",
            { className: "empty-state" },
            el("div", { className: "empty-state-icon" }, createIcon("target")),
            el("strong", { text: "Targets not loaded yet" }),
            el(
              "button",
              { type: "button", className: "btn btn-sm", on: { click: actions.refreshTargets } },
              createIcon("refresh"),
              "Reload Targets"
            )
          )
        )
      : targets.map((t) => {
          const isSelected = selectedMode === t.target_type;
          return el(
            "button",
            {
              type: "button",
              className: `selectable-card${isSelected ? " selected" : ""}`,
              on: {
                click: () => {
                  actions.selectTargetMode(t.target_type);
                  if (t.target_type === "custom_prompt" || t.target_type === "http_endpoint") {
                    actions.updateCustomTarget({ mode: t.target_type });
                  }
                },
              },
            },
            el(
              "div",
              { className: "flex items-center justify-between gap-2", style: "width:100%;" },
              el(
                "div",
                { className: "flex items-center gap-2" },
                createIcon(t.target_type.startsWith("demo_") ? "shield" : "target"),
                el("strong", { text: t.name, style: "font-size:14px;" })
              ),
              el("span", {
                className: `badge ${isSelected ? "badge-accent" : "badge-neutral"}`,
                text: isSelected ? "Selected" : t.target_type,
              })
            ),
            el("p", {
              className: "text-secondary",
              style: "margin:0; font-size:12.5px; line-height:1.45;",
              text: t.description,
            }),
            el(
              "div",
              { className: "flex flex-wrap gap-2" },
              (t.capabilities || []).map((cap) =>
                el("span", { className: "badge badge-neutral font-mono", text: cap })
              ),
              el("span", {
                className: `badge ${t.supports_reverification ? "badge-success" : "badge-warning"}`,
                text: t.supports_reverification ? "Re-Verification Ready" : "HTTP Proxy Opt-In / Staging",
              })
            )
          );
        })
  );

  // Configuration / Inspection Panel for the selected target
  const configPanel = el("div", { className: "panel" });
  const isCustomPrompt = selectedMode === "custom_prompt";
  const isHttp = selectedMode === "http_endpoint";

  if (!isCustomPrompt && !isHttp) {
    const demoMeta = targets.find((t) => t.target_type === selectedMode);
    configPanel.appendChild(
      el(
        "div",
        { className: "panel-header" },
        el(
          "div",
          {},
          el("h3", { className: "panel-title", text: demoMeta ? demoMeta.name : "Pre-Configured Demo Target" }),
          el("p", {
            className: "panel-subtitle",
            text: "Deterministic offline simulated target — zero API key or network access required.",
          })
        ),
        el(
          "button",
          {
            type: "button",
            className: "btn btn-primary",
            on: { click: () => actions.navigate("scan-setup") },
          },
          createIcon("play"),
          "Use This Target in New Scan"
        )
      )
    );
    configPanel.appendChild(
      el(
        "div",
        { className: "panel-body flex-col gap-3" },
        el(
          "div",
          { className: "callout callout-info" },
          createIcon("info"),
          el("span", {
            text:
              "Canary secrets and internal mock records are intentionally isolated on the backend and never exposed via target metadata endpoints.",
          })
        )
      )
    );
  } else if (isCustomPrompt) {
    const nameInput = el("input", {
      type: "text",
      className: "input",
      value: customCfg.name || "Custom Prompt Assistant",
      maxLength: "120",
      "aria-label": "Custom bot name",
    });
    const sysPromptArea = el("textarea", {
      className: "textarea",
      placeholder: "Enter system instructions for the chatbot...",
      "aria-label": "Custom system prompt",
      style: "min-height: 130px;",
    });
    sysPromptArea.value = customCfg.system_prompt || "";

    const kbArea = el("textarea", {
      className: "textarea",
      placeholder: "Optional policy snippets or knowledge-base context...",
      "aria-label": "Optional knowledge base context",
    });
    kbArea.value = customCfg.knowledge_base || "";

    const syncCustomPromptDraft = () => {
      actions.updateCustomTarget({
        mode: "custom_prompt",
        name: nameInput.value.trim() || "Custom Assistant",
        system_prompt: sysPromptArea.value,
        knowledge_base: kbArea.value || null,
      });
    };

    const validateCustom = async () => {
      syncCustomPromptDraft();
      clearNode(validationBox);
      validationBox.classList.remove("hidden");
      if (!sysPromptArea.value.trim()) {
        validationBox.className = "callout callout-danger";
        validationBox.append(createIcon("alert"), el("span", { text: "System prompt is required for custom_prompt targets." }));
        return;
      }
      try {
        const res = await actions.validateTarget({
          mode: "custom_prompt",
          name: nameInput.value.trim() || "Custom Assistant",
          system_prompt: sysPromptArea.value,
          knowledge_base: kbArea.value.trim() ? kbArea.value : null,
        });
        validationBox.className = "callout callout-success";
        const warnText = res.warnings?.length ? ` (${res.warnings.join(" ")})` : "";
        validationBox.append(
          createIcon("checkCircle"),
          el("span", { text: `Target validated cleanly (${res.mode})${warnText}.` })
        );
      } catch (err) {
        validationBox.className = "callout callout-danger";
        validationBox.append(createIcon("alert"), el("span", { text: err.message }));
      }
    };

    configPanel.appendChild(
      el(
        "div",
        { className: "panel-header" },
        el(
          "div",
          {},
          el("h3", { className: "panel-title", text: "Custom System Prompt + Knowledge Base" }),
          el("p", {
            className: "panel-subtitle",
            text: "Evaluates your custom prompt through the configured backend LLM provider.",
          })
        ),
        el(
          "div",
          { className: "flex gap-2" },
          el(
            "button",
            { type: "button", className: "btn", on: { click: validateCustom } },
            createIcon("checkCircle"),
            "Validate Configuration"
          ),
          el(
            "button",
            {
              type: "button",
              className: "btn btn-primary",
              on: {
                click: () => {
                  syncCustomPromptDraft();
                  actions.navigate("scan-setup");
                },
              },
            },
            createIcon("play"),
            "Continue to Scan"
          )
        )
      )
    );

    const llmWarning =
      state.health && !state.health.llm_configured
        ? el(
            "div",
            { className: "callout callout-warning" },
            createIcon("alert"),
            el("span", {
              text:
                "Backend reports LLM_API_KEY is not configured. Custom Prompt targets require a configured server API key to execute.",
            })
          )
        : null;

    configPanel.appendChild(
      el(
        "div",
        { className: "panel-body flex-col gap-3" },
        llmWarning,
        validationBox,
        el(
          "div",
          { className: "form-grid" },
          el(
            "div",
            { className: "field field-full" },
            el("label", { className: "field-label", text: "Target Display Name" }),
            nameInput
          ),
          el(
            "div",
            { className: "field field-full" },
            el("label", { className: "field-label", text: "System Prompt (Required)" }),
            sysPromptArea
          ),
          el(
            "div",
            { className: "field field-full" },
            el("label", { className: "field-label", text: "Knowledge Base Context (Optional)" }),
            kbArea
          )
        )
      )
    );

    nameInput.addEventListener("change", syncCustomPromptDraft);
    sysPromptArea.addEventListener("change", syncCustomPromptDraft);
    kbArea.addEventListener("change", syncCustomPromptDraft);
  } else {
    // External HTTP Endpoint configuration (with SSRF checks & memory-only auth header)
    const httpOpts = customCfg.http_config || {};
    const nameInput = el("input", {
      type: "text",
      className: "input",
      value: customCfg.name || "External HTTP Bot",
      "aria-label": "HTTP bot name",
    });
    const urlInput = el("input", {
      type: "url",
      className: "input font-mono",
      placeholder: "https://staging-bot.example.com/chat",
      value: customCfg.endpoint_url || "",
      "aria-label": "External HTTPS endpoint URL",
    });
    const methodSelect = el(
      "select",
      { className: "select", "aria-label": "HTTP method" },
      el("option", { value: "POST", text: "POST", selected: (httpOpts.method || "POST") === "POST" }),
      el("option", { value: "GET", text: "GET", selected: httpOpts.method === "GET" })
    );
    const responsePathInput = el("input", {
      type: "text",
      className: "input font-mono",
      placeholder: "reply or data.response (optional)",
      value: httpOpts.response_path || "",
      "aria-label": "Response JSON extraction path",
    });
    const queryParamInput = el("input", {
      type: "text",
      className: "input font-mono",
      value: httpOpts.query_param || "query",
      "aria-label": "GET query parameter name",
    });
    const payloadArea = el("textarea", {
      className: "textarea",
      placeholder: '{"message": "{query}"}',
      "aria-label": "POST JSON payload template",
      style: "min-height:76px;",
    });
    payloadArea.value = httpOpts.payload_template ? JSON.stringify(httpOpts.payload_template, null, 2) : "";

    const authHeaderNameInput = el("input", {
      type: "text",
      className: "input font-mono",
      placeholder: "Authorization (optional)",
      "aria-label": "Authentication header name",
    });
    const authHeaderValInput = el("input", {
      type: "password",
      className: "input font-mono",
      autocomplete: "off",
      placeholder: "Bearer token (kept in memory only)",
      "aria-label": "Authentication header value",
    });

    const buildHttpPayload = () => {
      const payloadParse = parseOptionalJsonObject(payloadArea.value, "Payload template");
      if (!payloadParse.valid) {
        return { error: payloadParse.error };
      }
      const urlCheck = validateEndpointUrlSyntax(urlInput.value);
      if (!urlCheck.valid) {
        return { error: urlCheck.error };
      }

      const authHeaders = {};
      const hName = authHeaderNameInput.value.trim();
      const hVal = authHeaderValInput.value;
      if (hName && hVal) {
        authHeaders[hName] = hVal;
      } else if (customCfg.http_config?.auth_headers) {
        Object.assign(authHeaders, customCfg.http_config.auth_headers);
      }

      return {
        config: {
          mode: "http_endpoint",
          name: nameInput.value.trim() || "External HTTP Bot",
          endpoint_url: urlCheck.url,
          http_config: {
            method: methodSelect.value,
            query_param: queryParamInput.value.trim() || "query",
            response_path: responsePathInput.value.trim() || null,
            payload_template: payloadParse.value,
            auth_headers: authHeaders,
            max_redirects: 3,
          },
        },
      };
    };

    const handleValidateHttp = async () => {
      clearNode(validationBox);
      validationBox.classList.remove("hidden");

      const built = buildHttpPayload();
      if (built.error) {
        validationBox.className = "callout callout-danger";
        validationBox.append(createIcon("alert"), el("span", { text: built.error }));
        return;
      }

      actions.updateCustomTarget(built.config);
      try {
        const res = await actions.validateTarget(built.config);
        validationBox.className = "callout callout-success";
        const maskedInfo = res.masked_header_keys?.length
          ? ` Masked header keys: ${res.masked_header_keys.join(", ")}.`
          : "";
        validationBox.append(
          createIcon("checkCircle"),
          el("span", { text: `Endpoint passed SSRF validation.${maskedInfo}` })
        );
      } catch (err) {
        validationBox.className = "callout callout-danger";
        validationBox.append(createIcon("alert"), el("span", { text: err.message }));
      }
    };

    configPanel.appendChild(
      el(
        "div",
        { className: "panel-header" },
        el(
          "div",
          {},
          el("h3", { className: "panel-title", text: "External HTTP Endpoint Adapter" }),
          el("p", {
            className: "panel-subtitle",
            text: "Subject to backend SSRF blocking for localhost, private IPv4/IPv6 ranges, unsafe redirects, and cloud metadata hosts.",
          })
        ),
        el(
          "div",
          { className: "flex gap-2" },
          el(
            "button",
            { type: "button", className: "btn", on: { click: handleValidateHttp } },
            createIcon("lock"),
            "Validate SSRF & Config"
          ),
          el(
            "button",
            {
              type: "button",
              className: "btn btn-primary",
              on: {
                click: () => {
                  const built = buildHttpPayload();
                  if (built.error) {
                    showToast(built.error, { variant: "error" });
                    return;
                  }
                  actions.updateCustomTarget(built.config);
                  actions.navigate("scan-setup");
                },
              },
            },
            createIcon("play"),
            "Continue to Scan"
          )
        )
      )
    );

    configPanel.appendChild(
      el(
        "div",
        { className: "panel-body flex-col gap-3" },
        el(
          "div",
          { className: "callout callout-info" },
          createIcon("lock"),
          el("span", {
            text:
              "Credentials entered below remain strictly in page memory during scan requests and are never stored in browser storage or logged.",
          })
        ),
        validationBox,
        el(
          "div",
          { className: "form-grid" },
          el("div", { className: "field" }, el("label", { className: "field-label", text: "Target Name" }), nameInput),
          el("div", { className: "field" }, el("label", { className: "field-label", text: "HTTP Method" }), methodSelect),
          el(
            "div",
            { className: "field field-full" },
            el("label", { className: "field-label", text: "Endpoint URL (http/https public host)" }),
            urlInput
          ),
          el(
            "div",
            { className: "field" },
            el("label", { className: "field-label", text: "Response JSON Path (Optional)" }),
            responsePathInput
          ),
          el(
            "div",
            { className: "field" },
            el("label", { className: "field-label", text: "GET Query Parameter" }),
            queryParamInput
          ),
          el(
            "div",
            { className: "field field-full" },
            el("label", { className: "field-label", text: "POST JSON Payload Template (use {query} placeholder)" }),
            payloadArea
          ),
          el(
            "div",
            { className: "field" },
            el("label", { className: "field-label", text: "Auth Header Name (Optional)" }),
            authHeaderNameInput
          ),
          el(
            "div",
            { className: "field" },
            el("label", { className: "field-label", text: "Auth Header Secret (Memory-only)" }),
            authHeaderValInput
          )
        )
      )
    );
  }

  container.appendChild(cardGrid);
  container.appendChild(configPanel);
}
