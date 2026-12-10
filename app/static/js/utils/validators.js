/**
 * Client-side structural validation matching Part 2-9 constraints.
 * Note: Frontend checks aid UX only; backend SSRFValidator & Pydantic always enforce truth.
 */

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function isValidUuid(value) {
  return typeof value === "string" && UUID_RE.test(value.trim());
}

export function validateEndpointUrlSyntax(rawUrl) {
  const trimmed = String(rawUrl || "").trim();
  if (!trimmed) {
    return { valid: false, error: "Endpoint URL is required for HTTP targets." };
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, error: "Enter a valid http:// or https:// URL." };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { valid: false, error: "Only http:// and https:// schemes are permitted." };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, error: "Embedded URL credentials are not permitted." };
  }
  const host = parsed.hostname.toLowerCase();
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host === "127.0.0.1" ||
    host === "::1" ||
    host === "0.0.0.0" ||
    host === "169.254.169.254" ||
    host.startsWith("10.") ||
    host.startsWith("192.168.")
  ) {
    return {
      valid: false,
      error: "Loopback, private network, and cloud metadata destinations are blocked by SSRF policy.",
    };
  }
  return { valid: true, url: trimmed };
}

export function parseOptionalJsonObject(rawText, fieldLabel = "JSON payload") {
  const trimmed = String(rawText || "").trim();
  if (!trimmed) return { valid: true, value: null };
  try {
    const parsed = JSON.parse(trimmed);
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { valid: false, error: `${fieldLabel} must be a JSON object.` };
    }
    return { valid: true, value: parsed };
  } catch (err) {
    return { valid: false, error: `Invalid ${fieldLabel}: ${err.message}` };
  }
}

export function parseAttackIdList(rawText) {
  const trimmed = String(rawText || "").trim();
  if (!trimmed) return null;
  const items = trimmed
    .split(/[\s,]+/)
    .map((x) => x.trim().toUpperCase())
    .filter(Boolean);
  return items.length > 0 ? Array.from(new Set(items)) : null;
}

export function validateScanConfigInput(draft) {
  const errors = [];
  if (!draft || !draft.target) {
    errors.push("Select or configure a target chatbot first.");
    return errors;
  }
  if (draft.target.mode === "custom_prompt") {
    if (!draft.target.system_prompt || !draft.target.system_prompt.trim()) {
      errors.push("Custom prompt target requires a non-empty system prompt.");
    }
  } else if (draft.target.mode === "http_endpoint") {
    const urlCheck = validateEndpointUrlSyntax(draft.target.endpoint_url);
    if (!urlCheck.valid) {
      errors.push(urlCheck.error);
    }
  }
  if (draft.categories && draft.categories.length === 0 && (!draft.attack_ids || draft.attack_ids.length === 0)) {
    errors.push("Select at least one attack category or specify explicit attack IDs.");
  }
  const conc = Number(draft.max_concurrency);
  if (!Number.isInteger(conc) || conc < 1 || conc > 50) {
    errors.push("Concurrency must be an integer between 1 and 50.");
  }
  if (draft.enable_mutations) {
    const vars = Number(draft.mutations_per_attack);
    if (!Number.isInteger(vars) || vars < 1 || vars > 5) {
      errors.push("Mutations per attack must be between 1 and 5.");
    }
  }
  return errors;
}
