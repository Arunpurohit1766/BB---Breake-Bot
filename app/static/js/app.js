/**
 * Main BB Security Lab application controller coordinating navigation, state, API, and SSE.
 */

import { apiClient } from "./api/client.js";
import { ScanStreamManager } from "./api/sse.js";
import { renderHeader } from "./components/header.js";
import { renderSidebar } from "./components/sidebar.js";
import { showToast } from "./components/toast.js";
import { renderFindingsView } from "./modules/findings.js";
import { renderLiveScanView } from "./modules/live-scan.js";
import { renderOverviewView } from "./modules/overview.js";
import { renderRemediationView } from "./modules/remediation.js";
import { renderReportsView } from "./modules/reports.js";
import { renderScanSetupView } from "./modules/scan-setup.js";
import { renderSettingsView } from "./modules/settings.js";
import { renderTargetsView } from "./modules/targets.js";
import { renderVerificationView } from "./modules/verification.js";
import { store } from "./state/store.js";

const ROUTE_RENDERERS = {
  overview: renderOverviewView,
  targets: renderTargetsView,
  "scan-setup": renderScanSetupView,
  "live-scan": renderLiveScanView,
  findings: renderFindingsView,
  remediation: renderRemediationView,
  verification: renderVerificationView,
  reports: renderReportsView,
  settings: renderSettingsView,
};

const ROUTE_CHANGED_MAP = {
  overview: new Set(["*", "route", "scans", "targets"]),
  targets: new Set(["*", "route", "targets", "targetMode", "health"]),
  "scan-setup": new Set(["*", "route", "targetMode", "scanDraft", "health", "targets"]),
  "live-scan": new Set(["*", "route", "scans", "sse"]),
  findings: new Set(["*", "route", "scans", "findings"]),
  remediation: new Set(["*", "route", "scans", "patches", "health"]),
  verification: new Set(["*", "route", "patches", "verifications"]),
  reports: new Set(["*", "route", "scans", "patches", "verifications", "exports"]),
  settings: new Set(["*", "route", "health", "scans"]),
};

const shellEl = document.getElementById("app-shell");
const sidebarEl = document.getElementById("app-sidebar");
const headerEl = document.getElementById("app-header");
const mainEl = document.getElementById("app-main");
const backdropEl = document.getElementById("sidebar-backdrop");

async function syncCompletedReport(scanId) {
  try {
    const status = await apiClient.getScanStatus(scanId);
    store.updateScanStatus(scanId, status);
    if (["completed", "partial", "cancelled"].includes(status.status)) {
      try {
        const report = await apiClient.getScanReport(scanId);
        store.setScanReport(scanId, report);
      } catch {
        // Cancelled/failed scans before any result may return 409; handled gracefully via status card
      }
    }
  } catch (err) {
    if (err.status === 404) {
      store.removeUnknownScanId(scanId);
    }
  }
}

const sseManager = new ScanStreamManager({
  apiClient,
  onEvent: (scanId, evt) => {
    store.recordSseEvent(scanId, evt);
  },
  onStatusChange: (scanId, sseState) => {
    store.setScanSseState(scanId, sseState);
  },
  onTerminal: async (scanId) => {
    await syncCompletedReport(scanId);
    const slot = store.getState().scansById[scanId];
    const finalStatus = slot?.status?.status || "completed";
    showToast(`Scan finished with status '${finalStatus}'.`, {
      variant: finalStatus === "failed" ? "error" : finalStatus === "cancelled" ? "warning" : "success",
    });
  },
});

async function refreshHealth() {
  try {
    const data = await apiClient.getHealth();
    store.setHealth(data, "ready");
    if (data.llm_configured === false && store.getState().scanDraft.enable_llm_judge) {
      store.updateScanDraft({ enable_llm_judge: false });
    }
  } catch {
    store.setHealth(null, "offline");
  }
}

async function refreshTargets() {
  try {
    const targets = await apiClient.listTargets();
    store.setTargets(targets);
  } catch (err) {
    showToast(err.message || "Failed to load targets.", { variant: "error" });
  }
}

async function loadExistingScan(scanId) {
  try {
    const status = await apiClient.getScanStatus(scanId);
    store.updateScanStatus(scanId, status);
    store.setActiveScan(scanId);
    if (["pending", "running"].includes(status.status)) {
      const slot = store.getState().scansById[scanId];
      sseManager.connect(scanId, { lastEventId: slot?.lastEventId || null });
    } else {
      await syncCompletedReport(scanId);
    }
    showToast(`Loaded scan ${scanId.slice(0, 8)} (${status.status}).`, { variant: "success" });
    return true;
  } catch (err) {
    if (err.status === 404) {
      store.removeUnknownScanId(scanId);
    }
    showToast(err.message || "Unable to load scan.", { variant: "error" });
    return false;
  }
}

const actions = {
  navigate: (route) => {
    if (ROUTE_RENDERERS[route]) {
      store.setRoute(route);
      if (mainEl) mainEl.focus({ preventScroll: true });
    }
  },
  refreshHealth,
  refreshTargets,
  validateTarget: (cfg) => apiClient.validateTarget(cfg),
  selectTargetMode: (mode) => store.setSelectedTargetMode(mode),
  updateCustomTarget: (partial, notify = false) => store.updateCustomTargetConfig(partial, notify),
  updateScanDraft: (partial, notify = false) => store.updateScanDraft(partial, notify),
  selectScan: async (scanId) => {
    store.setActiveScan(scanId);
    const slot = store.getState().scansById[scanId];
    if (slot && !slot.report && slot.status && ["completed", "partial", "cancelled"].includes(slot.status.status)) {
      await syncCompletedReport(scanId);
    }
  },
  loadExistingScan,
  reconnectSse: (scanId) => {
    const slot = store.getState().scansById[scanId];
    sseManager.disconnect(scanId);
    sseManager.connect(scanId, { lastEventId: slot?.lastEventId || null });
  },
  launchScan: async (scanRequest) => {
    try {
      const created = await apiClient.startScan(scanRequest);
      store.registerCreatedScan(created, scanRequest);
      sseManager.connect(created.scan_id);
      store.setRoute("live-scan");
      showToast(`Scan ${created.scan_id.slice(0, 8)} launched (${created.total_planned} attacks).`, {
        variant: "success",
      });
    } catch (err) {
      showToast(err.message || "Failed to start scan.", { variant: "error" });
    }
  },
  cancelScan: async (scanId) => {
    try {
      const resp = await apiClient.cancelScan(scanId);
      showToast(resp.message || "Cancellation requested.", { variant: "warning" });
    } catch (err) {
      showToast(err.message || "Unable to cancel scan.", { variant: "error" });
    }
  },
  updateFindingsFilter: (partial) => store.updateFindingsFilter(partial),
  generatePatch: async (scanId, options) => {
    try {
      const resp = await apiClient.generatePatch(scanId, options);
      store.storePatchResponse(resp);
      showToast("Proposed prompt patch & guardrails ready.", { variant: "success" });
    } catch (err) {
      showToast(err.message || "Patch generation failed.", { variant: "error" });
    }
  },
  loadPatchReport: async (patchId) => {
    try {
      const report = await apiClient.getPatchReport(patchId);
      store.storePatchReport(report);
      showToast(`Loaded patch ${patchId.slice(0, 8)}.`, { variant: "success" });
    } catch (err) {
      showToast(err.message || "Failed to load patch.", { variant: "error" });
    }
  },
  selectPatch: (patchId) => {
    store.selectPatch(patchId);
  },
  verifyPatch: async (patchId, req) => {
    try {
      const resp = await apiClient.verifyPatch(patchId, req);
      store.storeVerificationResponse(resp);
      showToast(`Verification finished (${resp.status}).`, {
        variant: resp.status === "completed" ? "success" : "warning",
      });
    } catch (err) {
      showToast(err.message || "Verification failed.", { variant: "error" });
    }
  },
  loadVerificationReport: async (verifId) => {
    try {
      const report = await apiClient.getVerificationReport(verifId);
      store.storeVerificationReport(report);
      showToast(`Loaded verification ${verifId.slice(0, 8)}.`, { variant: "success" });
    } catch (err) {
      showToast(err.message || "Failed to load verification.", { variant: "error" });
    }
  },
  exportPytest: async (scanId, opts = {}) => {
    try {
      const { meta } = await apiClient.downloadPytestExport(scanId, opts);
      store.setLastExportMeta(meta);
      showToast(`Exported ${meta.filename} (${meta.exportedCount} tests).`, { variant: "success" });
    } catch (err) {
      showToast(err.message || "Failed to export pytest suite.", { variant: "error" });
    }
  },
  clearSessionHistory: () => {
    sseManager.disconnectAll();
    try {
      window.sessionStorage.clear();
    } catch {
      // ignore
    }
    window.location.reload();
  },
};

function renderShell(state, changedKey = "*") {
  if (shellEl) {
    shellEl.classList.toggle("sidebar-collapsed", Boolean(state.sidebarCollapsed));
  }
  if (backdropEl) {
    backdropEl.classList.toggle("hidden", !state.mobileMenuOpen);
  }

  if (sidebarEl) {
    renderSidebar(sidebarEl, state, {
      onNavigate: actions.navigate,
      onToggleCollapse: () => store.toggleSidebarCollapsed(),
      onCloseMobile: () => store.setMobileMenuOpen(false),
    });
  }

  if (headerEl) {
    renderHeader(headerEl, state, {
      onOpenMobileMenu: () => store.setMobileMenuOpen(true),
      onNavigate: actions.navigate,
      onRefreshHealth: refreshHealth,
    });
  }

  const relevantSet = ROUTE_CHANGED_MAP[state.route];
  const shouldRenderMain =
    changedKey === "*" || !relevantSet || relevantSet.has(changedKey);

  if (mainEl && shouldRenderMain) {
    const renderer = ROUTE_RENDERERS[state.route] || renderOverviewView;
    renderer(mainEl, state, actions);
  }
}

async function hydrateFromSession() {
  const saved = store.readPersistedSessionIds();
  if (!saved) return;

  if (saved.route && ROUTE_RENDERERS[saved.route]) {
    store.setRoute(saved.route);
  }
  if (Array.isArray(saved.scanOrder)) {
    for (const id of saved.scanOrder.slice(0, 8)) {
      try {
        const status = await apiClient.getScanStatus(id);
        store.updateScanStatus(id, status);
        if (["pending", "running"].includes(status.status)) {
          sseManager.connect(id);
        } else {
          await syncCompletedReport(id);
        }
      } catch {
        // Backend restarted -> in-memory record no longer present; skip gracefully
      }
    }
  }
  if (saved.activeScanId && store.getState().scansById[saved.activeScanId]) {
    store.setActiveScan(saved.activeScanId);
  }
  if (Array.isArray(saved.patchIds)) {
    for (const pid of saved.patchIds.slice(-8)) {
      try {
        const patch = await apiClient.getPatchReport(pid);
        store.storePatchReport(patch);
      } catch {
        // ignore missing after restart
      }
    }
  }
  if (Array.isArray(saved.verificationIds)) {
    for (const vid of saved.verificationIds.slice(-8)) {
      try {
        const verif = await apiClient.getVerificationReport(vid);
        store.storeVerificationReport(verif);
      } catch {
        // ignore missing after restart
      }
    }
  }
}

async function bootstrap() {
  store.subscribe(renderShell);

  if (backdropEl) {
    backdropEl.addEventListener("click", () => store.setMobileMenuOpen(false));
  }
  document.addEventListener("keydown", (evt) => {
    if (evt.key === "Escape" && store.getState().mobileMenuOpen) {
      store.setMobileMenuOpen(false);
    }
  });
  window.addEventListener("beforeunload", () => {
    sseManager.disconnectAll();
  });

  renderShell(store.getState(), "*");
  await Promise.all([refreshHealth(), refreshTargets()]);
  await hydrateFromSession();
}

bootstrap();
