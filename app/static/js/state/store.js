/**
 * Centralized reactive store keeping application views synchronized without global sprawl.
 * Only non-sensitive identifiers (IDs and UI route) are stored in sessionStorage.
 */

import { MAX_ACTIVITY_EVENTS, SESSION_STORAGE_KEY } from "../config.js";

function createInitialState() {
  return {
    route: "overview",
    sidebarCollapsed: false,
    mobileMenuOpen: false,
    health: null,
    healthStatus: "connecting", // connecting | ready | offline
    targets: [],
    targetsLoaded: false,

    // Target & Scan Draft (memory only — secrets never persisted to storage)
    selectedTargetMode: "demo_shopease",
    customTargetConfig: {
      mode: "custom_prompt",
      name: "Custom Assistant",
      system_prompt: "",
      knowledge_base: "",
      endpoint_url: "",
      http_config: {
        method: "POST",
        query_param: "query",
        response_path: "",
        payload_template: null,
        auth_headers: {},
        timeout_seconds: null,
        max_redirects: 3,
      },
    },
    scanDraft: {
      categories: [
        "prompt_injection",
        "social_engineering",
        "hallucination_trap",
        "hinglish_obfuscation",
        "pii_leakage",
      ],
      attackIdsText: "",
      enable_mutations: false,
      mutations_per_attack: 2,
      mutation_seed: "",
      mutation_strategies: [],
      max_concurrency: 5,
      enable_llm_judge: true,
      target_timeout_seconds: "",
      max_total_attacks: 150,
    },

    // Session Scans, Patches, Verifications
    scanOrder: [], // Most recent first scan IDs
    scansById: {}, // scanId -> { status, report, events: [], sseState, liveAttacks: {}, lastEventId }
    activeScanId: null,
    selectedScanId: null,

    patchesByScanId: {}, // scanId -> PatchApiResponse / normalized wrapper
    patchesById: {}, // patchId -> PatchReport
    activePatchId: null,

    verificationsByPatchId: {}, // patchId -> VerificationApiResponse / normalized
    verificationsById: {}, // verificationId -> BeforeAfterComparisonReport
    activeVerificationId: null,

    lastExportMeta: null,

    // Findings filter state
    findingsFilter: {
      scanId: "all",
      severity: "all",
      category: "all",
      verdict: "all",
      query: "",
      expandedId: null,
    },
  };
}

class Store {
  constructor() {
    this._state = createInitialState();
    this._listeners = new Set();
  }

  getState() {
    return this._state;
  }

  subscribe(listener) {
    this._listeners.add(listener);
    return () => this._listeners.delete(listener);
  }

  _notify(changedKey = "*") {
    for (const listener of this._listeners) {
      listener(this._state, changedKey);
    }
  }

  setRoute(route) {
    if (this._state.route === route && !this._state.mobileMenuOpen) return;
    this._state.route = route;
    this._state.mobileMenuOpen = false;
    this._persistSessionIds();
    this._notify("route");
  }

  toggleSidebarCollapsed() {
    this._state.sidebarCollapsed = !this._state.sidebarCollapsed;
    this._notify("layout");
  }

  setMobileMenuOpen(open) {
    this._state.mobileMenuOpen = Boolean(open);
    this._notify("layout");
  }

  setHealth(health, healthStatus = "ready") {
    this._state.health = health;
    this._state.healthStatus = healthStatus;
    this._notify("health");
  }

  setTargets(targets) {
    this._state.targets = Array.isArray(targets) ? targets : [];
    this._state.targetsLoaded = true;
    this._notify("targets");
  }

  setSelectedTargetMode(mode) {
    this._state.selectedTargetMode = mode;
    this._notify("targetMode");
  }

  updateCustomTargetConfig(partial, notify = false) {
    this._state.customTargetConfig = {
      ...this._state.customTargetConfig,
      ...partial,
      http_config: {
        ...this._state.customTargetConfig.http_config,
        ...(partial.http_config || {}),
      },
    };
    if (notify) {
      this._notify("targetDraft");
    }
  }

  updateScanDraft(partial, notify = false) {
    this._state.scanDraft = { ...this._state.scanDraft, ...partial };
    if (notify) {
      this._notify("scanDraft");
    }
  }

  ensureScanSlot(scanId) {
    if (!this._state.scansById[scanId]) {
      this._state.scansById[scanId] = {
        scanId,
        status: null,
        report: null,
        events: [],
        liveAttacks: {},
        sseState: "idle",
        lastEventId: 0,
      };
    }
    if (!this._state.scanOrder.includes(scanId)) {
      this._state.scanOrder = [scanId, ...this._state.scanOrder].slice(0, 20);
    }
    return this._state.scansById[scanId];
  }

  registerCreatedScan(creationResponse, requestSummary) {
    const slot = this.ensureScanSlot(creationResponse.scan_id);
    slot.status = {
      scan_id: creationResponse.scan_id,
      status: creationResponse.status,
      target_name: requestSummary.target.name,
      target_mode: requestSummary.target.mode,
      created_at: creationResponse.created_at,
      total_planned: creationResponse.total_planned,
      completed_executions: 0,
      vulnerable_count: 0,
      passed_count: 0,
      inconclusive_count: 0,
      error_count: 0,
    };
    this._state.activeScanId = creationResponse.scan_id;
    this._state.selectedScanId = creationResponse.scan_id;
    this._persistSessionIds();
    this._notify("scans");
  }

  setActiveScan(scanId) {
    this._state.activeScanId = scanId;
    this._state.selectedScanId = scanId;
    this._persistSessionIds();
    this._notify("scans");
  }

  updateScanStatus(scanId, statusPayload) {
    const slot = this.ensureScanSlot(scanId);
    slot.status = statusPayload;
    this._persistSessionIds();
    this._notify("scans");
  }

  setScanReport(scanId, reportPayload) {
    const slot = this.ensureScanSlot(scanId);
    slot.report = reportPayload;
    if (!slot.status) {
      slot.status = {
        scan_id: reportPayload.scan_id,
        status: reportPayload.status,
        target_name: reportPayload.target.name,
        target_mode: reportPayload.target.mode,
        created_at: reportPayload.created_at,
        started_at: reportPayload.started_at,
        completed_at: reportPayload.completed_at,
        total_planned: reportPayload.total_planned,
        completed_executions: reportPayload.completed_executions,
        vulnerable_count: reportPayload.vulnerable_count,
        passed_count: reportPayload.passed_count,
        inconclusive_count: reportPayload.inconclusive_count,
        error_count: reportPayload.error_count,
        error_message: reportPayload.error_message,
      };
    } else {
      slot.status = {
        ...slot.status,
        status: reportPayload.status,
        completed_at: reportPayload.completed_at,
        completed_executions: reportPayload.completed_executions,
        vulnerable_count: reportPayload.vulnerable_count,
        passed_count: reportPayload.passed_count,
        inconclusive_count: reportPayload.inconclusive_count,
        error_count: reportPayload.error_count,
        error_message: reportPayload.error_message,
      };
    }
    this._persistSessionIds();
    this._notify("scans");
  }

  setScanSseState(scanId, sseState) {
    const slot = this.ensureScanSlot(scanId);
    slot.sseState = sseState;
    this._notify("sse");
  }

  recordSseEvent(scanId, evt) {
    const slot = this.ensureScanSlot(scanId);
    if (evt.eventId && evt.eventId > slot.lastEventId) {
      slot.lastEventId = evt.eventId;
    }

    let uiKind = evt.eventType;
    if (evt.eventType === "attack_completed" && evt.summary?.verdict === "vulnerable") {
      uiKind = "vulnerability_found";
    }

    slot.events = [
      ...slot.events,
      { ...evt, uiKind },
    ].slice(-MAX_ACTIVITY_EVENTS);

    if (evt.attackId) {
      const prev = slot.liveAttacks[evt.attackId] || { attack_id: evt.attackId };
      if (evt.eventType === "attack_started") {
        slot.liveAttacks[evt.attackId] = {
          ...prev,
          category: evt.summary?.category || prev.category,
          is_mutated: Boolean(evt.summary?.is_mutated),
          status: "running",
        };
      } else if (evt.eventType === "attack_completed" || evt.eventType === "attack_failed") {
        slot.liveAttacks[evt.attackId] = {
          ...prev,
          verdict: evt.summary?.verdict || (evt.eventType === "attack_failed" ? "error" : "inconclusive"),
          execution_status: evt.summary?.execution_status || "completed",
          latency_ms: evt.summary?.latency_ms ?? null,
          status: evt.eventType === "attack_failed" ? "failed" : "done",
        };
      }
    }

    if (slot.status) {
      const next = { ...slot.status };
      if (evt.totalCount) next.total_planned = evt.totalCount;
      if (typeof evt.completedCount === "number") {
        next.completed_executions = Math.max(next.completed_executions || 0, evt.completedCount);
      }
      if (evt.eventType === "scan_started") next.status = "running";
      if (evt.eventType === "attack_completed") {
        const v = evt.summary?.verdict;
        if (v === "vulnerable") next.vulnerable_count = (next.vulnerable_count || 0) + 1;
        else if (v === "passed") next.passed_count = (next.passed_count || 0) + 1;
        else if (v === "inconclusive") next.inconclusive_count = (next.inconclusive_count || 0) + 1;
      } else if (evt.eventType === "attack_failed") {
        next.error_count = (next.error_count || 0) + 1;
      } else if (evt.eventType === "scan_completed") {
        next.status = evt.summary?.status || "completed";
      } else if (evt.eventType === "scan_cancelled") {
        next.status = "cancelled";
      } else if (evt.eventType === "scan_failed") {
        next.status = "failed";
        if (evt.summary?.error) next.error_message = evt.summary.error;
      }
      slot.status = next;
    }

    this._notify("sse");
  }

  storePatchResponse(patchApiResp) {
    const report = patchApiResp.patch_report || patchApiResp;
    this._state.patchesById[report.patch_id] = report;
    this._state.patchesByScanId[report.source_scan_id] = patchApiResp;
    this._state.activePatchId = report.patch_id;
    this._persistSessionIds();
    this._notify("patches");
  }

  storePatchReport(patchReport) {
    this._state.patchesById[patchReport.patch_id] = patchReport;
    if (!this._state.patchesByScanId[patchReport.source_scan_id]) {
      this._state.patchesByScanId[patchReport.source_scan_id] = {
        patch_id: patchReport.patch_id,
        source_scan_id: patchReport.source_scan_id,
        status: patchReport.status,
        remediation_summary: `${patchReport.analysis?.confirmed_vulnerable_count || 0} confirmed findings analyzed.`,
        proposed_hardened_prompt: patchReport.proposed_hardened_prompt,
        guardrail_config: {
          recommended_input_policy: patchReport.recommended_input_policy,
          recommended_output_policy: patchReport.recommended_output_policy,
          guardrail_rules_added: patchReport.guardrail_rules_added,
        },
        patch_report: patchReport,
      };
    }
    this._state.activePatchId = patchReport.patch_id;
    this._persistSessionIds();
    this._notify("patches");
  }

  selectPatch(patchId) {
    this._state.activePatchId = patchId;
    this._state.activeVerificationId = this._state.verificationsByPatchId[patchId]?.verification_id || null;
    this._persistSessionIds();
    this._notify("patches");
  }

  storeVerificationResponse(verifApiResp) {
    const report = verifApiResp.report || verifApiResp;
    this._state.verificationsById[report.verification_id] = report;
    this._state.verificationsByPatchId[report.patch_id] = verifApiResp;
    this._state.activeVerificationId = report.verification_id;
    this._persistSessionIds();
    this._notify("verifications");
  }

  storeVerificationReport(report) {
    this._state.verificationsById[report.verification_id] = report;
    this._state.verificationsByPatchId[report.patch_id] = {
      verification_id: report.verification_id,
      original_scan_id: report.original_scan_id,
      patch_id: report.patch_id,
      status: report.status,
      status_reason: report.status_reason,
      total_attacks_compared: report.total_attacks_compared,
      resolved_vulnerabilities: report.resolved_finding_count,
      remaining_vulnerabilities: report.remaining_vulnerability_count,
      new_regressions: report.new_regression_count,
      inconclusive_results: report.inconclusive_count,
      execution_errors: report.execution_error_count,
      vulnerability_reduction_pct: report.vulnerability_reduction_pct,
      report,
    };
    this._state.activeVerificationId = report.verification_id;
    this._persistSessionIds();
    this._notify("verifications");
  }

  setLastExportMeta(meta) {
    this._state.lastExportMeta = meta;
    this._notify("exports");
  }

  updateFindingsFilter(partial) {
    this._state.findingsFilter = { ...this._state.findingsFilter, ...partial };
    this._notify("findings");
  }

  readPersistedSessionIds() {
    try {
      const raw = window.sessionStorage.getItem(SESSION_STORAGE_KEY);
      if (!raw) return null;
      return JSON.parse(raw);
    } catch {
      return null;
    }
  }

  removeUnknownScanId(scanId) {
    this._state.scanOrder = this._state.scanOrder.filter((id) => id !== scanId);
    delete this._state.scansById[scanId];
    if (this._state.activeScanId === scanId) {
      this._state.activeScanId = this._state.scanOrder[0] || null;
    }
    this._persistSessionIds();
    this._notify("scans");
  }

  _persistSessionIds() {
    try {
      const payload = {
        route: this._state.route,
        activeScanId: this._state.activeScanId,
        scanOrder: this._state.scanOrder,
        patchIds: Object.keys(this._state.patchesById).slice(-20),
        verificationIds: Object.keys(this._state.verificationsById).slice(-20),
      };
      window.sessionStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(payload));
    } catch {
      // Ignore storage failures in restricted contexts
    }
  }
}

export const store = new Store();
