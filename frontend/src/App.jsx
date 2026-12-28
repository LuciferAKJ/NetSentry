import { lazy, Suspense, useCallback, useEffect, useRef, useState } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import DashboardLayout from "./components/layout/DashboardLayout";
import ScrollToTop from "./components/layout/ScrollToTop";
import { LoadingSkeleton } from "./components/ui/StateFeedback";
import { fetchHealth, fetchStatus } from "./services/api";

const OverviewPage = lazy(() => import("./pages/OverviewPage"));
const LiveTrafficPage = lazy(() => import("./pages/LiveTrafficPage"));
const NetworkFlowsPage = lazy(() => import("./pages/NetworkFlowsPage"));
const ThreatAlertsPage = lazy(() => import("./pages/ThreatAlertsPage"));
const IncidentsPage = lazy(() => import("./pages/IncidentsPage"));
const SystemStatusPage = lazy(() => import("./pages/SystemStatusPage"));
const PrivacyPage = lazy(() => import("./pages/PrivacyPage"));
const DocumentationPage = lazy(() => import("./pages/DocumentationPage"));
const NotFoundPage = lazy(() => import("./pages/NotFoundPage"));

export default function App() {
  const [apiConnected, setApiConnected] = useState(false);
  const [healthError, setHealthError] = useState("");
  const [status, setStatus] = useState(null);
  const inFlightRef = useRef(false);

  const refreshSystemStatus = useCallback(async (signal) => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    try {
      const [healthRes, statusRes] = await Promise.allSettled([
        fetchHealth(signal),
        fetchStatus(signal),
      ]);

      if (healthRes.status === "fulfilled") {
        setApiConnected(true);
        setHealthError("");
      } else if (healthRes.reason?.name !== "AbortError") {
        setApiConnected(false);
        setHealthError(
          healthRes.reason?.message || "Unable to connect to NetSentry API."
        );
      }

      if (statusRes.status === "fulfilled") {
        setStatus(statusRes.value);
      }
    } finally {
      inFlightRef.current = false;
    }
  }, []);

  const isActiveMonitoring =
    status?.monitoring_state === "starting" ||
    status?.monitoring_state === "running" ||
    status?.monitoring_state === "stopping";

  useEffect(() => {
    const controller = new AbortController();
    refreshSystemStatus(controller.signal);
    const interval = setInterval(
      () => refreshSystemStatus(controller.signal),
      isActiveMonitoring ? 1500 : 5000
    );
    return () => {
      controller.abort();
      clearInterval(interval);
    };
  }, [refreshSystemStatus, isActiveMonitoring]);

  return (
    <BrowserRouter>
      <ScrollToTop />
      <Suspense
        fallback={
          <div className="min-h-screen bg-[#080E1D] p-6">
            <LoadingSkeleton rows={6} />
          </div>
        }
      >
        <Routes>
          <Route
            element={
              <DashboardLayout apiConnected={apiConnected} status={status} />
            }
          >
            <Route
              path="/"
              element={
                <OverviewPage
                  apiConnected={apiConnected}
                  status={status}
                  onStatusChange={setStatus}
                />
              }
            />
            <Route
              path="/live-traffic"
              element={<LiveTrafficPage status={status} />}
            />
            <Route path="/flows" element={<NetworkFlowsPage />} />
            <Route path="/alerts" element={<ThreatAlertsPage />} />
            <Route path="/incidents" element={<IncidentsPage />} />
            <Route
              path="/status"
              element={
                <SystemStatusPage
                  apiConnected={apiConnected}
                  healthError={healthError}
                  status={status}
                  onStatusChange={setStatus}
                  onRefreshStatus={() => refreshSystemStatus()}
                />
              }
            />
            <Route path="/privacy" element={<PrivacyPage />} />
            <Route
              path="/docs/api"
              element={<DocumentationPage docKey="api" />}
            />
            <Route
              path="/docs/architecture"
              element={<DocumentationPage docKey="architecture" />}
            />
            <Route
              path="/docs/ml-evaluation"
              element={<DocumentationPage docKey="ml-evaluation" />}
            />
            <Route
              path="/docs/testing"
              element={<DocumentationPage docKey="testing" />}
            />
            <Route
              path="/docs/API.md"
              element={<Navigate to="/docs/api" replace />}
            />
            <Route
              path="/docs/ARCHITECTURE.md"
              element={<Navigate to="/docs/architecture" replace />}
            />
            <Route
              path="/docs/ML_EVALUATION.md"
              element={<Navigate to="/docs/ml-evaluation" replace />}
            />
            <Route
              path="/docs/TESTING.md"
              element={<Navigate to="/docs/testing" replace />}
            />
            <Route path="*" element={<NotFoundPage />} />
          </Route>
        </Routes>
      </Suspense>
    </BrowserRouter>
  );
}
