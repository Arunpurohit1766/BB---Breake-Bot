/**
 * Centralized REST API client matching FastAPI endpoints from Part 9.
 * All fetch calls, HTTP error normalization, cancellation, and file downloads live here.
 */

export class ApiError extends Error {
  constructor(message, { status = 0, errorCode = null, detail = null } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.errorCode = errorCode;
    this.detail = detail;
  }
}

function formatErrorDetail(payload, status) {
  if (!payload) return `Request failed with status ${status}.`;
  if (typeof payload.detail === "string") return payload.detail;
  if (Array.isArray(payload.detail) && payload.detail.length > 0) {
    return payload.detail
      .map((item) => {
        const loc = Array.isArray(item.loc) ? item.loc.slice(1).join(".") : "";
        return loc ? `${loc}: ${item.msg}` : item.msg;
      })
      .join("; ");
  }
  return `Request failed with HTTP ${status}.`;
}

export class BreakBotApiClient {
  constructor(baseUrl = "") {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
  }

  async _request(path, { method = "GET", body = undefined, signal = undefined } = {}) {
    const headers = { Accept: "application/json" };
    let serializedBody;
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      serializedBody = JSON.stringify(body);
    }

    let response;
    try {
      response = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers,
        body: serializedBody,
        signal,
      });
    } catch (err) {
      if (err && err.name === "AbortError") {
        throw new ApiError("Request was cancelled.", { status: 0, errorCode: "aborted" });
      }
      throw new ApiError("Unable to reach BB backend API.", { status: 0, errorCode: "network_error" });
    }

    const contentType = response.headers.get("content-type") || "";
    const isJson = contentType.includes("application/json");
    let parsed = null;
    if (isJson) {
      try {
        parsed = await response.json();
      } catch {
        parsed = null;
      }
    }

    if (!response.ok) {
      throw new ApiError(formatErrorDetail(parsed, response.status), {
        status: response.status,
        errorCode: parsed && parsed.error_code ? parsed.error_code : null,
        detail: parsed ? parsed.detail : null,
      });
    }

    return parsed;
  }

  getHealth(signal) {
    return this._request("/api/health", { signal });
  }

  listTargets(signal) {
    return this._request("/api/targets", { signal });
  }

  getTargetDetails(targetId, signal) {
    return this._request(`/api/targets/${encodeURIComponent(targetId)}`, { signal });
  }

  validateTarget(targetConfig, signal) {
    return this._request("/api/targets/validate", { method: "POST", body: targetConfig, signal });
  }

  startScan(scanRequest, signal) {
    return this._request("/api/scans", { method: "POST", body: scanRequest, signal });
  }

  getScanStatus(scanId, signal) {
    return this._request(`/api/scans/${encodeURIComponent(scanId)}`, { signal });
  }

  getScanReport(scanId, signal) {
    return this._request(`/api/scans/${encodeURIComponent(scanId)}/report`, { signal });
  }

  cancelScan(scanId, signal) {
    return this._request(`/api/scans/${encodeURIComponent(scanId)}/cancel`, { method: "POST", signal });
  }

  generatePatch(scanId, options = { use_llm: true }, signal) {
    return this._request(`/api/scans/${encodeURIComponent(scanId)}/patch`, {
      method: "POST",
      body: options,
      signal,
    });
  }

  getPatchReport(patchId, signal) {
    return this._request(`/api/patches/${encodeURIComponent(patchId)}`, { signal });
  }

  verifyPatch(patchId, verifyRequest = {}, signal) {
    return this._request(`/api/patches/${encodeURIComponent(patchId)}/verify`, {
      method: "POST",
      body: verifyRequest,
      signal,
    });
  }

  getVerificationReport(verificationId, signal) {
    return this._request(`/api/verifications/${encodeURIComponent(verificationId)}`, { signal });
  }

  async downloadPytestExport(scanId, { includePassed = false, includeInconclusive = true } = {}) {
    const params = new URLSearchParams({
      include_passed: String(Boolean(includePassed)),
      include_inconclusive: String(Boolean(includeInconclusive)),
    });
    const path = `/api/scans/${encodeURIComponent(scanId)}/export/pytest?${params.toString()}`;

    let response;
    try {
      response = await fetch(`${this.baseUrl}${path}`, { method: "GET" });
    } catch {
      throw new ApiError("Network error while downloading test_bot_security.py.", {
        status: 0,
        errorCode: "network_error",
      });
    }

    if (!response.ok) {
      let parsed = null;
      try {
        parsed = await response.json();
      } catch {
        parsed = null;
      }
      throw new ApiError(formatErrorDetail(parsed, response.status), {
        status: response.status,
        errorCode: parsed && parsed.error_code ? parsed.error_code : null,
      });
    }

    const sourceCode = await response.text();
    const meta = {
      exportId: response.headers.get("x-bb-export-id"),
      exportedCount: Number(response.headers.get("x-bb-exported-count") || 0),
      manualReviewCount: Number(response.headers.get("x-bb-manual-review-count") || 0),
      omittedCount: Number(response.headers.get("x-bb-omitted-count") || 0),
      warningCount: Number(response.headers.get("x-bb-warning-count") || 0),
      filename: "test_bot_security.py",
    };

    const blob = new Blob([sourceCode], { type: "text/x-python;charset=utf-8" });
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = objectUrl;
    link.download = meta.filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);

    return { sourceCode, meta };
  }
}

export const apiClient = new BreakBotApiClient("");
