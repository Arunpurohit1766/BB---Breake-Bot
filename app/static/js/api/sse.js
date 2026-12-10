/**
 * Dedicated SSE connection manager for real-time scan streaming.
 * Guarantees at most one active EventSource per scan, deduplicates event IDs,
 * handles reconnection and falls back to status/report fetch on terminal completion.
 */

const STREAM_EVENT_TYPES = [
  "scan_started",
  "attack_started",
  "attack_completed",
  "attack_failed",
  "scan_completed",
  "scan_cancelled",
  "scan_failed",
];

export class ScanStreamManager {
  constructor({ apiClient, onEvent, onStatusChange, onTerminal } = {}) {
    this.apiClient = apiClient;
    this.onEvent = onEvent;
    this.onStatusChange = onStatusChange;
    this.onTerminal = onTerminal;
    this._streams = new Map();
  }

  isConnected(scanId) {
    const entry = this._streams.get(scanId);
    return Boolean(entry && entry.source && entry.source.readyState !== EventSource.CLOSED);
  }

  connect(scanId, { lastEventId = null } = {}) {
    if (!scanId) return;
    const existing = this._streams.get(scanId);
    if (existing && existing.source && existing.source.readyState !== EventSource.CLOSED) {
      return;
    }
    this.disconnect(scanId);

    const query = lastEventId !== null && lastEventId !== undefined
      ? `?last_event_id=${encodeURIComponent(String(lastEventId))}`
      : "";
    const url = `/api/scans/${encodeURIComponent(scanId)}/events${query}`;

    const entry = {
      scanId,
      source: new EventSource(url),
      lastEventId: lastEventId || 0,
      seenIds: new Set(),
      closedCleanly: false,
      fallbackTimer: null,
    };
    this._streams.set(scanId, entry);
    this._emitStatus(scanId, "connecting");

    entry.source.onopen = () => {
      this._emitStatus(scanId, "connected");
    };

    for (const evtType of STREAM_EVENT_TYPES) {
      entry.source.addEventListener(evtType, (rawEvent) => {
        if (entry.closedCleanly) return;

        const numericId = rawEvent.lastEventId ? Number(rawEvent.lastEventId) : null;
        if (numericId !== null && !Number.isNaN(numericId)) {
          if (entry.seenIds.has(numericId) || numericId <= entry.lastEventId) {
            return;
          }
          entry.seenIds.add(numericId);
          entry.lastEventId = numericId;
          if (entry.seenIds.size > 500) {
            const first = entry.seenIds.values().next().value;
            entry.seenIds.delete(first);
          }
        }

        let parsedData = {};
        try {
          parsedData = rawEvent.data ? JSON.parse(rawEvent.data) : {};
        } catch {
          parsedData = { event_type: evtType, summary: {} };
        }

        if (typeof this.onEvent === "function") {
          this.onEvent(scanId, {
            eventId: numericId,
            eventType: parsedData.event_type || evtType,
            timestamp: parsedData.timestamp || new Date().toISOString(),
            completedCount: parsedData.completed_count ?? 0,
            totalCount: parsedData.total_count ?? 0,
            attackId: parsedData.attack_id || null,
            summary: parsedData.summary || {},
          });
        }

        if (evtType === "scan_completed" || evtType === "scan_cancelled" || evtType === "scan_failed") {
          entry.closedCleanly = true;
          this.disconnect(scanId);
          this._emitStatus(scanId, "closed");
          if (typeof this.onTerminal === "function") {
            this.onTerminal(scanId, evtType, parsedData);
          }
        }
      });
    }

    entry.source.onerror = () => {
      if (entry.closedCleanly) return;
      this._emitStatus(scanId, "reconnecting");

      // Fallback check: if scan already reached terminal state on backend, close EventSource and sync report.
      if (entry.fallbackTimer) return;
      entry.fallbackTimer = setTimeout(async () => {
        entry.fallbackTimer = null;
        if (entry.closedCleanly || !this.apiClient) return;
        try {
          const status = await this.apiClient.getScanStatus(scanId);
          if (["completed", "partial", "cancelled", "failed"].includes(status.status)) {
            entry.closedCleanly = true;
            this.disconnect(scanId);
            this._emitStatus(scanId, "closed");
            if (typeof this.onTerminal === "function") {
              this.onTerminal(scanId, `scan_${status.status}`, status);
            }
          }
        } catch {
          // Keep reconnecting gracefully if backend is temporarily unreachable
        }
      }, 650);
    };
  }

  disconnect(scanId) {
    const entry = this._streams.get(scanId);
    if (!entry) return;
    entry.closedCleanly = true;
    if (entry.fallbackTimer) {
      clearTimeout(entry.fallbackTimer);
      entry.fallbackTimer = null;
    }
    if (entry.source) {
      entry.source.close();
    }
    this._streams.delete(scanId);
  }

  disconnectAll() {
    for (const scanId of Array.from(this._streams.keys())) {
      this.disconnect(scanId);
    }
  }

  _emitStatus(scanId, state) {
    if (typeof this.onStatusChange === "function") {
      this.onStatusChange(scanId, state);
    }
  }
}
