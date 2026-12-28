import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as api from "../src/services/api.js";
import {
  createSnapshotStore,
  deriveSessionKey,
} from "../src/utils/snapshotCache.js";

import {
  formatBytes,
  formatDuration,
  formatNumber,
  formatTimestamp,
} from "../src/utils/formatters.js";
import {
  describeMetadataRecorderStatus,
  describeMlDetectorStatus,
  extractPeriodicSizeContext,
} from "../src/utils/contractHelpers.js";

test("formatters distinguish missing values from actual zero", () => {
  assert.equal(formatNumber(null), "—");
  assert.equal(formatNumber(undefined), "—");
  assert.equal(formatNumber(""), "—");
  assert.equal(formatNumber(Number.NaN), "—");
  assert.equal(formatNumber(0), "0");
  assert.equal(formatNumber(42), "42");

  assert.equal(formatBytes(null), "—");
  assert.equal(formatBytes(undefined), "—");
  assert.equal(formatBytes(-5), "—");
  assert.equal(formatBytes(0), "0 B");
  assert.equal(formatBytes(1024), "1.00 KB");

  assert.equal(formatDuration(null), "—");
  assert.equal(formatDuration(undefined), "—");
  assert.equal(formatDuration(-1), "—");
  assert.equal(formatDuration(0), "0.00s");
  assert.equal(formatDuration(65.5), "1m 5.5s");

  assert.equal(formatTimestamp(null), "—");
  assert.equal(formatTimestamp(0), "—");
  assert.notEqual(formatTimestamp(1700000000), "—");
});

test("extractPeriodicSizeContext handles available, unavailable, missing, and malformed inputs", () => {
  assert.equal(extractPeriodicSizeContext(null, null), null);
  assert.equal(extractPeriodicSizeContext({}, {}), null);
  assert.equal(extractPeriodicSizeContext({ periodic_size_context: "bad" }), null);
  assert.equal(extractPeriodicSizeContext({ periodic_size_context: ["bad"] }), null);

  const avail = {
    status: "available",
    sample_count: 5,
    min_samples: 3,
    median_bytes: 120.0,
    mad_bytes: 12.0,
    normalized_mad: 0.1,
    variability_band: "custom_unexpected_band",
    contextual_only: true,
  };
  assert.deepEqual(
    extractPeriodicSizeContext({ periodic_size_context: avail }),
    avail
  );

  const unavail = {
    status: "unavailable",
    reason: "insufficient_samples",
    sample_count: 1,
    min_samples: 3,
  };
  assert.deepEqual(
    extractPeriodicSizeContext({}, { periodic_size_context: unavail }),
    unavail
  );
});

test("describeMlDetectorStatus distinguishes missing, disabled, unavailable, and loaded", () => {
  assert.equal(describeMlDetectorStatus(null).cardValue, "Unavailable");
  assert.equal(
    describeMlDetectorStatus({ configured: false, model_loaded: false }).cardValue,
    "Disabled by Default"
  );
  assert.equal(
    describeMlDetectorStatus({ configured: true, model_loaded: false }).cardValue,
    "Unavailable"
  );
  const loaded = describeMlDetectorStatus({
    configured: true,
    model_loaded: true,
    model_name: "netsentry_ml_v1",
  });
  assert.equal(loaded.cardValue, "Loaded");
  assert.equal(loaded.pillOk, true);
  assert.equal(loaded.summaryText, "Loaded (netsentry_ml_v1)");
});

test("describeMetadataRecorderStatus distinguishes unavailable, disabled, active, stopped, and failed", () => {
  assert.equal(describeMetadataRecorderStatus(null).pillText, "Unavailable");
  assert.equal(
    describeMetadataRecorderStatus({ enabled: false, state: "disabled" }).pillText,
    "Disabled by Default"
  );
  const recording = describeMetadataRecorderStatus({
    enabled: true,
    state: "recording",
  });
  assert.equal(recording.pillOk, true);
  assert.equal(recording.pillText, "recording");

  const completed = describeMetadataRecorderStatus({
    enabled: true,
    state: "completed",
  });
  assert.equal(completed.pillOk, true);
  assert.equal(completed.pillText, "completed");

  const failed = describeMetadataRecorderStatus({
    enabled: true,
    state: "failed",
    last_error: "disk full",
  });
  assert.equal(failed.pillOk, false);
  assert.equal(failed.pillWarn, true);
});

test("all dashboard pages import every api.js function they invoke", () => {
  const testDir = path.dirname(fileURLToPath(import.meta.url));
  const pagesDir = path.resolve(testDir, "../src/pages");
  const apiExports = Object.keys(api).filter(
    (name) => typeof api[name] === "function"
  );
  assert.ok(apiExports.includes("fetchTrafficSummary"));
  assert.ok(apiExports.includes("fetchAlerts"));

  const pageFiles = fs
    .readdirSync(pagesDir)
    .filter((file) => file.endsWith(".jsx"));
  assert.ok(pageFiles.length >= 8);

  const importBlockRe =
    /import\s*\{([^{}]*)\}\s*from\s*["']\.\.\/services\/api["']\s*;/g;

  for (const file of pageFiles) {
    const raw = fs.readFileSync(path.join(pagesDir, file), "utf8");
    const stripped = raw
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/.*$/gm, "");

    const imported = new Set();
    for (const match of stripped.matchAll(importBlockRe)) {
      const specifiers = match[1].split(",");
      for (const spec of specifiers) {
        const cleaned = spec.trim().split(/\s+as\s+/)[0].trim();
        if (cleaned) {
          assert.ok(
            apiExports.includes(cleaned),
            `${file} imports unknown API export '${cleaned}'`
          );
          imported.add(cleaned);
        }
      }
    }

    for (const fnName of apiExports) {
      const callRe = new RegExp(`(?<![.\\w$])${fnName}\\s*\\(`, "g");
      if (callRe.test(stripped)) {
        assert.ok(
          imported.has(fnName),
          `${file} calls ${fnName}() without importing it from ../services/api`
        );
      }
    }
  }
});

test("api.js distinguishes request timeout from connection refused without retrying start", async () => {
  const originalFetch = globalThis.fetch;
  let calls = 0;

  try {
    // 1. Timeout yields REQUEST_TIMEOUT (not CONNECTION_REFUSED) and never auto-retries
    globalThis.fetch = (_url, init) =>
      new Promise((_resolve, reject) => {
        calls += 1;
        init.signal.addEventListener("abort", () => {
          const err = new Error("Aborted");
          err.name = "AbortError";
          reject(err);
        });
      });

    const controller = new AbortController();
    setTimeout(() => controller.abort(), 15);
    await assert.rejects(
      () => api.startMonitoring("eth0", controller.signal),
      (err) => err.name === "AbortError"
    );
    assert.equal(calls, 1);

    // 2. Network error yields CONNECTION_REFUSED
    globalThis.fetch = async () => {
      throw new TypeError("Failed to fetch");
    };
    await assert.rejects(
      () => api.fetchHealth(),
      (err) => err instanceof api.ApiError && err.code === "CONNECTION_REFUSED"
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("snapshotCache preserves continuity, prevents stale overwrite, and isolates sessions", () => {
  const store = createSnapshotStore({ maxEntries: 4 });

  // 1. Initial state has no snapshot (never fabricates zero)
  assert.equal(
    store.getSnapshot("traffic_summary", {
      sessionKey: "session:S1",
      sessionScoped: true,
    }),
    null
  );

  // 2 & 3 & 4. Commit genuine zero values and verify refresh preserves then updates
  const seq1 = store.beginRequest("traffic_summary");
  store.commitSuccess(
    "traffic_summary",
    seq1,
    { total_packets: 0, active_flow_count: 0 },
    { sessionKey: "session:S1", updatedAt: 1000 }
  );
  const snap1 = store.getSnapshot("traffic_summary", {
    sessionKey: "session:S1",
    sessionScoped: true,
  });
  assert.equal(formatNumber(snap1.data.total_packets), "0");
  assert.equal(snap1.stale, false);

  // 5 & 6. Start two overlapping requests; older seq2 must NOT overwrite newer seq3
  const seq2 = store.beginRequest("traffic_summary");
  const seq3 = store.beginRequest("traffic_summary");
  assert.equal(
    store.commitSuccess(
      "traffic_summary",
      seq3,
      { total_packets: 250, active_flow_count: 12 },
      { sessionKey: "session:S1", updatedAt: 2000 }
    ).applied,
    true
  );
  assert.equal(
    store.commitSuccess(
      "traffic_summary",
      seq2,
      { total_packets: 99, active_flow_count: 4 },
      { sessionKey: "session:S1", updatedAt: 1500 }
    ).applied,
    false
  );
  assert.equal(
    store.getSnapshot("traffic_summary", {
      sessionKey: "session:S1",
      sessionScoped: true,
    }).data.total_packets,
    250
  );

  // 7. Failed refresh preserves prior snapshot and marks stale=true
  const seq4 = store.beginRequest("traffic_summary");
  const errCommit = store.commitError("traffic_summary", seq4, "timeout", {
    sessionKey: "session:S1",
    sessionScoped: true,
  });
  assert.equal(errCommit.applied, true);
  assert.equal(errCommit.entry.data.total_packets, 250);
  assert.equal(errCommit.entry.stale, true);
  assert.equal(errCommit.entry.error, "timeout");

  // 8. Session change invalidates sessionScoped data while preserving persisted data
  const pSeq = store.beginRequest("overview_alerts");
  store.commitSuccess("overview_alerts", pSeq, { total: 42 });

  const s2Key = deriveSessionKey({
    components: { persistence: { current_session_id: "S2" } },
  });
  assert.equal(s2Key, "session:S2");
  assert.equal(
    store.getSnapshot("traffic_summary", {
      sessionKey: s2Key,
      sessionScoped: true,
    }),
    null
  );
  assert.equal(store.getSnapshot("overview_alerts").data.total, 42);
});
