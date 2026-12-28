const API_BASE_URL = import.meta.env?.VITE_API_BASE_URL || "/api";

export class ApiError extends Error {
  constructor(message, { status = 0, code = "NETWORK_ERROR" } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

async function request(path, { method = "GET", body, signal, timeoutMs = 10000 } = {}) {
  const url = `${API_BASE_URL}${path}`;
  const headers = { Accept: "application/json" };
  const controller = new AbortController();
  let timedOut = false;

  const onCallerAbort = () => controller.abort();
  if (signal) {
    if (signal.aborted) {
      controller.abort();
    } else {
      signal.addEventListener("abort", onCallerAbort, { once: true });
    }
  }

  const timer =
    timeoutMs > 0
      ? setTimeout(() => {
          timedOut = true;
          controller.abort();
        }, timeoutMs)
      : null;

  const init = { method, headers, signal: controller.signal };

  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }

  let response;
  try {
    response = await fetch(url, init);
  } catch (err) {
    if (timedOut) {
      throw new ApiError(
        `Request to ${path} timed out after ${Math.round(timeoutMs / 1000)}s.`,
        { status: 0, code: "REQUEST_TIMEOUT" }
      );
    }
    if (err.name === "AbortError") {
      throw err;
    }
    throw new ApiError(
      "Unable to reach the NetSentry Flask API. Verify the backend server is running.",
      { status: 0, code: "CONNECTION_REFUSED" }
    );
  } finally {
    if (timer) clearTimeout(timer);
    if (signal) signal.removeEventListener("abort", onCallerAbort);
  }

  let payload = null;
  try {
    payload = await response.json();
  } catch {
    throw new ApiError(`Invalid JSON response from server (HTTP ${response.status}).`, {
      status: response.status,
      code: "INVALID_RESPONSE",
    });
  }

  if (!response.ok || !payload?.success) {
    const code = payload?.error?.code || `HTTP_${response.status}`;
    const message =
      payload?.error?.message || `Request failed with status ${response.status}.`;
    throw new ApiError(message, { status: response.status, code });
  }

  return payload.data;
}

export function fetchHealth(signal) {
  return request("/health", { signal });
}

export function fetchStatus(signal) {
  return request("/status", { signal });
}

export function fetchInterfaces(signal) {
  return request("/interfaces", { signal });
}

export function startMonitoring(interfaceName, signal) {
  const body = interfaceName ? { interface: interfaceName } : {};
  return request("/monitoring/start", {
    method: "POST",
    body,
    signal,
    timeoutMs: 30000,
  });
}

export function stopMonitoring(signal) {
  return request("/monitoring/stop", {
    method: "POST",
    signal,
    timeoutMs: 30000,
  });
}

export function fetchTrafficSummary(windowSeconds, signal) {
  const query =
    windowSeconds !== undefined && windowSeconds !== null
      ? `?window_seconds=${encodeURIComponent(windowSeconds)}`
      : "";
  return request(`/traffic/summary${query}`, { signal });
}

export function fetchTrafficProtocols(signal) {
  return request("/traffic/protocols", { signal });
}

export function fetchFlows(
  {
    scope = "all",
    protocol = "",
    sourceIp = "",
    destinationIp = "",
    limit = 50,
    offset = 0,
    includeFeatures = true,
  } = {},
  signal
) {
  const suffix =
    scope === "active"
      ? "/flows/active"
      : scope === "completed"
      ? "/flows/completed"
      : "/flows";
  const params = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
    include_features: String(includeFeatures),
  });
  if (protocol) params.set("protocol", protocol);
  if (sourceIp && sourceIp.trim()) params.set("source_ip", sourceIp.trim());
  if (destinationIp && destinationIp.trim()) {
    params.set("destination_ip", destinationIp.trim());
  }
  return request(`${suffix}?${params.toString()}`, { signal });
}

export function fetchAlerts(
  { severity = "", status = "", sourceIp = "", feedback = "", limit = 50, offset = 0 } = {},
  signal
) {
  const params = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
  });
  if (severity) params.set("severity", severity);
  if (status) params.set("status", status);
  if (feedback) params.set("feedback", feedback);
  if (sourceIp && sourceIp.trim()) params.set("source_ip", sourceIp.trim());
  return request(`/alerts?${params.toString()}`, { signal });
}

export function fetchAlertDetail(alertId, signal) {
  return request(`/alerts/${encodeURIComponent(alertId)}`, { signal });
}

export function updateAlertStatus(alertId, status, signal) {
  return request(`/alerts/${encodeURIComponent(alertId)}/status`, {
    method: "PATCH",
    body: { status },
    signal,
  });
}

export function updateAlertFeedback(alertId, feedback, note, signal) {
  const body = note !== undefined ? { feedback, note } : { feedback };
  return request(`/alerts/${encodeURIComponent(alertId)}/feedback`, {
    method: "PATCH",
    body,
    signal,
  });
}

export function fetchIncidents(
  {
    severity = "",
    status = "",
    confidence = "",
    search = "",
    limit = 50,
    offset = 0,
  } = {},
  signal
) {
  const params = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
  });
  if (severity) params.set("severity", severity);
  if (status) params.set("status", status);
  if (confidence) params.set("confidence", confidence);
  if (search && search.trim()) params.set("search", search.trim());
  return request(`/incidents?${params.toString()}`, { signal });
}

export function fetchIncidentDetail(incidentId, signal) {
  return request(`/incidents/${encodeURIComponent(incidentId)}`, { signal });
}

export function updateIncidentStatus(incidentId, status, signal) {
  return request(`/incidents/${encodeURIComponent(incidentId)}/status`, {
    method: "PATCH",
    body: { status },
    signal,
  });
}
