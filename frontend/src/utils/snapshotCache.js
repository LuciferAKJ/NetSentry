/**
 * Lightweight, bounded, session-aware in-memory snapshot cache for dashboard
 * tab continuity. Preserves last-known-good snapshots across route navigation
 * and failed refreshes while guarding against out-of-order responses and
 * cross-session data bleed.
 */

export function deriveSessionKey(status) {
  if (!status || typeof status !== "object") return null;
  const currentSessionId = status?.components?.persistence?.current_session_id;
  if (currentSessionId) return `session:${currentSessionId}`;
  if (status.started_at !== null && status.started_at !== undefined) {
    return `started:${status.started_at}`;
  }
  return "none";
}

export function createSnapshotStore({ maxEntries = 32 } = {}) {
  const entries = new Map();
  const latestSeq = new Map();
  let seqCounter = 0;

  function _touch(key, value) {
    if (entries.has(key)) {
      entries.delete(key);
    } else if (entries.size >= maxEntries) {
      const oldestKey = entries.keys().next().value;
      if (oldestKey !== undefined) {
        entries.delete(oldestKey);
        latestSeq.delete(oldestKey);
      }
    }
    entries.set(key, value);
  }

  function getSnapshot(key, { sessionKey = null, sessionScoped = false } = {}) {
    const entry = entries.get(key);
    if (!entry) return null;
    if (
      sessionScoped &&
      sessionKey !== null &&
      entry.sessionKey !== null &&
      entry.sessionKey !== sessionKey
    ) {
      entries.delete(key);
      return null;
    }
    return entry;
  }

  function beginRequest(key) {
    seqCounter += 1;
    latestSeq.set(key, seqCounter);
    return seqCounter;
  }

  function isLatest(key, seq) {
    return latestSeq.get(key) === seq;
  }

  function commitSuccess(
    key,
    seq,
    data,
    { sessionKey = null, updatedAt = Date.now() } = {}
  ) {
    if (!isLatest(key, seq)) {
      return { applied: false, entry: entries.get(key) || null };
    }
    const entry = {
      data,
      sessionKey,
      updatedAt,
      stale: false,
      error: "",
    };
    _touch(key, entry);
    return { applied: true, entry };
  }

  function commitError(
    key,
    seq,
    errorMessage,
    { sessionKey = null, sessionScoped = false } = {}
  ) {
    if (!isLatest(key, seq)) {
      return { applied: false, entry: entries.get(key) || null };
    }
    const existing = getSnapshot(key, { sessionKey, sessionScoped });
    if (existing) {
      const updated = {
        ...existing,
        stale: true,
        error: String(errorMessage || "Refresh failed."),
      };
      _touch(key, updated);
      return { applied: true, entry: updated };
    }
    return { applied: true, entry: null };
  }

  function clear() {
    entries.clear();
    latestSeq.clear();
  }

  return {
    getSnapshot,
    beginRequest,
    isLatest,
    commitSuccess,
    commitError,
    clear,
  };
}

export const dashboardCache = createSnapshotStore();
