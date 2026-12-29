import {
  DEMO_ACTIVE_FLOWS,
  DEMO_ALERTS,
  DEMO_COMPLETED_FLOWS,
  DEMO_HEALTH,
  DEMO_INCIDENTS,
  DEMO_INTERFACES,
  DEMO_STATUS,
  DEMO_TRAFFIC_PROTOCOLS,
  DEMO_TRAFFIC_SUMMARY,
} from "../demo/data/demoDataset.js";

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function paginate(items, limit = 50, offset = 0) {
  const safeLimit = Math.max(1, Number(limit) || 50);
  const safeOffset = Math.max(0, Number(offset) || 0);
  return {
    items: clone(items.slice(safeOffset, safeOffset + safeLimit)),
    total: items.length,
    limit: safeLimit,
    offset: safeOffset,
  };
}

export function demoFetchHealth() {
  return Promise.resolve(clone(DEMO_HEALTH));
}

export function demoFetchStatus() {
  return Promise.resolve(clone(DEMO_STATUS));
}

export function demoFetchInterfaces() {
  return Promise.resolve(clone(DEMO_INTERFACES));
}

export function demoFetchTrafficSummary() {
  return Promise.resolve(clone(DEMO_TRAFFIC_SUMMARY));
}

export function demoFetchTrafficProtocols() {
  return Promise.resolve(clone(DEMO_TRAFFIC_PROTOCOLS));
}

export function demoFetchFlows({
  scope = "all",
  protocol = "",
  sourceIp = "",
  destinationIp = "",
  limit = 50,
  offset = 0,
  includeFeatures = true,
} = {}) {
  let pool =
    scope === "active"
      ? [...DEMO_ACTIVE_FLOWS]
      : scope === "completed"
      ? [...DEMO_COMPLETED_FLOWS]
      : [...DEMO_ACTIVE_FLOWS, ...DEMO_COMPLETED_FLOWS];

  if (protocol) {
    const p = protocol.toUpperCase();
    pool = pool.filter((f) => String(f.protocol).toUpperCase() === p);
  }
  if (sourceIp && sourceIp.trim()) {
    const s = sourceIp.trim().toLowerCase();
    pool = pool.filter((f) => String(f.initiator_ip).toLowerCase().includes(s));
  }
  if (destinationIp && destinationIp.trim()) {
    const d = destinationIp.trim().toLowerCase();
    pool = pool.filter((f) => String(f.responder_ip).toLowerCase().includes(d));
  }

  const page = paginate(pool, limit, offset);
  if (!includeFeatures) {
    page.items = page.items.map(({ features, ...rest }) => rest);
  }
  return Promise.resolve(page);
}

export function demoFetchAlerts({
  severity = "",
  status = "",
  sourceIp = "",
  feedback = "",
  limit = 50,
  offset = 0,
} = {}) {
  let pool = [...DEMO_ALERTS];
  if (severity) pool = pool.filter((a) => a.severity === severity);
  if (status) pool = pool.filter((a) => a.status === status);
  if (feedback) pool = pool.filter((a) => a.feedback === feedback);
  if (sourceIp && sourceIp.trim()) {
    const s = sourceIp.trim().toLowerCase();
    pool = pool.filter((a) => String(a.source_ip).toLowerCase().includes(s));
  }
  return Promise.resolve(paginate(pool, limit, offset));
}

export function demoFetchAlertDetail(alertId) {
  const found = DEMO_ALERTS.find((a) => a.alert_id === alertId);
  if (!found) {
    return Promise.reject(
      Object.assign(new Error(`Alert '${alertId}' not found in demo data.`), {
        status: 404,
        code: "NOT_FOUND",
      })
    );
  }
  return Promise.resolve(clone(found));
}

export function demoFetchIncidents({
  severity = "",
  status = "",
  confidence = "",
  search = "",
  limit = 50,
  offset = 0,
} = {}) {
  let pool = [...DEMO_INCIDENTS];
  if (severity) pool = pool.filter((i) => i.severity === severity);
  if (status) pool = pool.filter((i) => i.status === status);
  if (confidence) pool = pool.filter((i) => i.confidence === confidence);
  if (search && search.trim()) {
    const q = search.trim().toLowerCase();
    pool = pool.filter(
      (i) =>
        i.incident_id.toLowerCase().includes(q) ||
        i.title.toLowerCase().includes(q) ||
        i.primary_source_ip.toLowerCase().includes(q) ||
        String(i.primary_destination_ip || "").toLowerCase().includes(q)
    );
  }
  return Promise.resolve(paginate(pool, limit, offset));
}

export function demoFetchIncidentDetail(incidentId) {
  const found = DEMO_INCIDENTS.find((i) => i.incident_id === incidentId);
  if (!found) {
    return Promise.reject(
      Object.assign(new Error(`Incident '${incidentId}' not found in demo data.`), {
        status: 404,
        code: "NOT_FOUND",
      })
    );
  }
  const linked = DEMO_ALERTS.filter((a) =>
    found.linked_alert_ids.includes(a.alert_id)
  );
  return Promise.resolve({
    ...clone(found),
    linked_alerts: clone(linked),
  });
}
