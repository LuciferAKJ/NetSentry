import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as api from "../src/services/api.js";
import * as dataset from "../src/demo/data/demoDataset.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FRONTEND_SRC = path.resolve(__dirname, "../src");

test("demo mode serves deterministic contracts without invoking fetch()", async () => {
  const prevDemo = globalThis.__NETSENTRY_DEMO_MODE__;
  const prevFetch = globalThis.fetch;
  globalThis.__NETSENTRY_DEMO_MODE__ = true;
  globalThis.fetch = () => {
    throw new Error("Live fetch() must never be called in demo mode");
  };

  try {
    assert.equal(api.isDemoMode(), true);

    const health = await api.fetchHealth();
    assert.equal(health.status, "healthy");
    assert.equal(health.demo_mode, true);

    const status = await api.fetchStatus();
    assert.equal(status.monitoring_state, "stopped");
    assert.equal(status.components.ml_detector.enabled, false);

    const ifaces = await api.fetchInterfaces();
    assert.deepEqual(ifaces.interfaces, []);

    const sum1 = await api.fetchTrafficSummary();
    const sum2 = await api.fetchTrafficSummary();
    assert.deepEqual(sum1, sum2);
    assert.ok(sum1.total_packets > 0);
    assert.ok(sum1.volume_over_time.length >= 4);

    const protos = await api.fetchTrafficProtocols();
    assert.ok(protos.protocols.length >= 3);

    const allFlows = await api.fetchFlows({ scope: "all" });
    const activeFlows = await api.fetchFlows({ scope: "active" });
    const completedFlows = await api.fetchFlows({ scope: "completed" });
    assert.equal(allFlows.total, activeFlows.total + completedFlows.total);

    const alerts = await api.fetchAlerts({ severity: "HIGH" });
    assert.equal(alerts.total, 1);
    const alertDetail = await api.fetchAlertDetail("DEMO-ALERT-0003");
    assert.equal(alertDetail.evidence.periodic_size_context.status, "available");

    const incidents = await api.fetchIncidents({ confidence: "HIGH" });
    assert.equal(incidents.total, 1);
    const incDetail = await api.fetchIncidentDetail("DEMO-INC-0001");
    assert.equal(incDetail.linked_alerts.length, 3);
  } finally {
    globalThis.__NETSENTRY_DEMO_MODE__ = prevDemo;
    globalThis.fetch = prevFetch;
  }
});

test("demo mode rejects all monitoring and mutation operations without fetch()", async () => {
  const prevDemo = globalThis.__NETSENTRY_DEMO_MODE__;
  const prevFetch = globalThis.fetch;
  globalThis.__NETSENTRY_DEMO_MODE__ = true;
  globalThis.fetch = () => {
    throw new Error("Mutation fetch() must never be called in demo mode");
  };

  try {
    for (const fn of [
      () => api.startMonitoring("eth0"),
      () => api.stopMonitoring(),
      () => api.updateAlertStatus("DEMO-ALERT-0001", "RESOLVED"),
      () => api.updateAlertFeedback("DEMO-ALERT-0001", "UNCERTAIN", "note"),
      () => api.updateIncidentStatus("DEMO-INC-0001", "RESOLVED"),
    ]) {
      await assert.rejects(fn, (err) => err.code === "DEMO_READ_ONLY" && err.status === 403);
    }
  } finally {
    globalThis.__NETSENTRY_DEMO_MODE__ = prevDemo;
    globalThis.fetch = prevFetch;
  }
});

test("normal local mode remains disconnected from demo mode and calls fetch()", async () => {
  const prevDemo = globalThis.__NETSENTRY_DEMO_MODE__;
  const prevFetch = globalThis.fetch;
  globalThis.__NETSENTRY_DEMO_MODE__ = false;

  let requestedUrl = null;
  globalThis.fetch = async (url) => {
    requestedUrl = url;
    return {
      ok: true,
      status: 200,
      async json() {
        return { success: true, data: { status: "healthy" } };
      },
    };
  };

  try {
    assert.equal(api.isDemoMode(), false);
    const res = await api.fetchHealth();
    assert.equal(requestedUrl, "/api/health");
    assert.equal(res.status, "healthy");
  } finally {
    globalThis.__NETSENTRY_DEMO_MODE__ = prevDemo;
    globalThis.fetch = prevFetch;
  }
});

test("demo dataset contains only sanitized documentation IPs and non-attack terminology", () => {
  const serialized = JSON.stringify(dataset);
  assert.doesNotMatch(serialized, /192\.168\./);
  assert.doesNotMatch(serialized, /\b10\.\d+\.\d+\.\d+\b/);
  assert.doesNotMatch(serialized, /NPF_\{/);
  assert.doesNotMatch(serialized, /C:\\Users\\/i);
  assert.doesNotMatch(serialized, /Confirmed Attack/i);
});

test("UI components expose demo banner and read-only controls", () => {
  const layoutSrc = fs.readFileSync(
    path.join(FRONTEND_SRC, "components/layout/DashboardLayout.jsx"),
    "utf8"
  );
  assert.match(layoutSrc, /DEMO MODE — This application uses synthetic sample network data/);

  const controlsSrc = fs.readFileSync(
    path.join(FRONTEND_SRC, "components/ui/MonitoringControls.jsx"),
    "utf8"
  );
  assert.match(controlsSrc, /Monitoring Controls \(Read-Only Demo\)/);
});

test("nested /assets/404.html exists without top-level public/404.html", () => {
  const publicDir = path.resolve(__dirname, "../public");
  assert.equal(fs.existsSync(path.join(publicDir, "assets", "404.html")), true);
  assert.equal(fs.existsSync(path.join(publicDir, "404.html")), false);
});
