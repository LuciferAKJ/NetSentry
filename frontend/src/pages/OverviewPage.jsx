import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Database,
  Network,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { fetchAlerts, fetchTrafficSummary } from "../services/api";
import { describeMlDetectorStatus } from "../utils/contractHelpers";
import { dashboardCache, deriveSessionKey } from "../utils/snapshotCache";
import {
  formatBytes,
  formatNumber,
  formatShortTime,
  formatTimestamp,
} from "../utils/formatters";
import MonitoringControls from "../components/ui/MonitoringControls";
import StatCard from "../components/ui/StatCard";
import {
  EmptyState,
  ErrorBanner,
  LoadingSkeleton,
} from "../components/ui/StateFeedback";
import {
  AlertStatusBadge,
  ClassificationBadge,
  SeverityBadge,
} from "../components/ui/StatusBadge";

const PROTOCOL_COLORS = ["#0EA5E9", "#22C55E", "#F59E0B", "#88929B"];
const SEVERITY_COLORS = {
  CRITICAL: "#EF4444",
  HIGH: "#F87171",
  MEDIUM: "#F59E0B",
  LOW: "#0EA5E9",
};

const TOOLTIP_STYLE = {
  backgroundColor: "#151B2B",
  borderColor: "#2A3346",
  borderRadius: "6px",
  color: "#DDE2F8",
  fontSize: "12px",
};

export default function OverviewPage({ apiConnected, status, onStatusChange }) {
  const sessionKey = deriveSessionKey(status);
  const initialSummary = dashboardCache.getSnapshot("traffic_summary", {
    sessionKey,
    sessionScoped: true,
  });
  const initialAlerts = dashboardCache.getSnapshot("overview_alerts", {
    sessionScoped: false,
  });

  const [summary, setSummary] = useState(() => initialSummary?.data ?? null);
  const [alertsData, setAlertsData] = useState(
    () => initialAlerts?.data ?? null
  );
  const [loading, setLoading] = useState(
    () => !(initialSummary?.data || initialAlerts?.data)
  );
  const [refreshing, setRefreshing] = useState(false);
  const [stale, setStale] = useState(
    () => Boolean(initialSummary?.stale || initialAlerts?.stale)
  );
  const [error, setError] = useState(
    () => initialSummary?.error || initialAlerts?.error || ""
  );
  const inFlightRef = useRef(false);

  useEffect(() => {
    const cached = dashboardCache.getSnapshot("traffic_summary", {
      sessionKey,
      sessionScoped: true,
    });
    if (!cached) {
      setSummary(null);
    }
  }, [sessionKey]);

  const loadData = useCallback(
    async (signal) => {
      if (inFlightRef.current) return;
      inFlightRef.current = true;
      setRefreshing(true);
      const sumSeq = dashboardCache.beginRequest("traffic_summary");
      const alertSeq = dashboardCache.beginRequest("overview_alerts");
      try {
        const [sumRes, alertRes] = await Promise.allSettled([
          fetchTrafficSummary(null, signal),
          fetchAlerts({ limit: 50, offset: 0 }, signal),
        ]);

        let nextErr = "";
        let anyStale = false;

        if (sumRes.status === "fulfilled") {
          const committed = dashboardCache.commitSuccess(
            "traffic_summary",
            sumSeq,
            sumRes.value,
            { sessionKey }
          );
          if (committed.applied && committed.entry) {
            setSummary(committed.entry.data);
          }
        } else if (sumRes.reason?.name !== "AbortError") {
          const msg = sumRes.reason?.message || "Failed to load traffic summary.";
          const committed = dashboardCache.commitError(
            "traffic_summary",
            sumSeq,
            msg,
            { sessionKey, sessionScoped: true }
          );
          if (committed.applied) {
            nextErr = msg;
            anyStale = Boolean(committed.entry?.data);
          }
        }

        if (alertRes.status === "fulfilled") {
          const committed = dashboardCache.commitSuccess(
            "overview_alerts",
            alertSeq,
            alertRes.value
          );
          if (committed.applied && committed.entry) {
            setAlertsData(committed.entry.data);
          }
        } else if (alertRes.reason?.name !== "AbortError") {
          const msg = alertRes.reason?.message || "Failed to load alerts.";
          const committed = dashboardCache.commitError(
            "overview_alerts",
            alertSeq,
            msg
          );
          if (committed.applied) {
            nextErr = nextErr || msg;
            anyStale = anyStale || Boolean(committed.entry?.data);
          }
        }

        setError(nextErr);
        setStale(anyStale);
      } finally {
        inFlightRef.current = false;
        setRefreshing(false);
        setLoading(false);
      }
    },
    [sessionKey]
  );

  const monitoringState = status?.monitoring_state;
  const isActiveMonitoring =
    monitoringState === "running" || monitoringState === "stopping";

  useEffect(() => {
    const controller = new AbortController();
    loadData(controller.signal);
    const interval = setInterval(
      () => loadData(controller.signal),
      isActiveMonitoring ? 2000 : 4000
    );
    return () => {
      controller.abort();
      clearInterval(interval);
    };
  }, [loadData, isActiveMonitoring, monitoringState]);

  const volumeData = (summary?.volume_over_time || []).map((b) => ({
    time: formatShortTime(b.bucket_start),
    packets: b.packets,
    bytes: b.bytes,
  }));

  const protocolEntries = Object.entries(summary?.protocol_counts || {});
  const protocolTotal = protocolEntries.reduce((acc, [, v]) => acc + v, 0);
  const protocolData = protocolEntries.map(([name, count]) => ({
    name,
    value: count,
    pct: protocolTotal > 0 ? ((count / protocolTotal) * 100).toFixed(1) : "0.0",
  }));

  const severityCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const alert of alertsData?.items || []) {
    if (severityCounts[alert.severity] !== undefined) {
      severityCounts[alert.severity] += 1;
    }
  }
  const severityData = Object.entries(severityCounts).map(([name, count]) => ({
    name,
    count,
  }));

  const recentAlerts = (alertsData?.items || []).slice(0, 5);
  const mlDetector = status?.components?.ml_detector;
  const mlDisplay = describeMlDetectorStatus(mlDetector);
  const persistence = status?.components?.persistence;

  return (
    <div className="space-y-6">
      {/* Intro Context */}
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <p className="text-xs text-[#BEC8D2] sm:text-sm">
          Metadata-only packet capture, sliding-window rule detection, and
          optional ML flow classification (disabled by default).
        </p>
        <div className="flex items-center gap-3">
          {refreshing && !loading ? (
            <span className="font-mono text-[11px] text-[#88929B]">
              Refreshing...
            </span>
          ) : null}
          <Link
            to="/live-traffic"
            className="inline-flex w-fit items-center gap-1.5 text-xs font-semibold text-[#89CEFF] transition hover:text-[#0EA5E9] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
          >
            Live Traffic View
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        </div>
      </div>

      <MonitoringControls status={status} onStatusChange={onStatusChange} />

      {error ? (
        <ErrorBanner
          message={
            stale
              ? `Showing last known data (may be stale): ${error}`
              : error
          }
          onRetry={() => loadData()}
        />
      ) : null}

      {/* KPI Cards */}
      <section aria-label="Key traffic and alert metrics">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <StatCard
            title="Total Packets"
            value={formatNumber(summary?.total_packets)}
            subtitle={
              summary?.average_packet_size !== undefined &&
              summary?.average_packet_size !== null
                ? `Avg size: ${Number(summary.average_packet_size).toFixed(1)} B`
                : "Avg size: —"
            }
            icon={Activity}
            accent="blue"
          />
          <StatCard
            title="Total Bytes"
            value={formatBytes(summary?.total_bytes)}
            subtitle={
              summary?.total_bytes !== undefined && summary?.total_bytes !== null
                ? `${formatNumber(summary.total_bytes)} bytes`
                : "Traffic summary unavailable"
            }
            icon={Database}
            accent="green"
          />
          <StatCard
            title="Active Flows"
            value={formatNumber(summary?.active_flow_count)}
            subtitle={`Completed: ${formatNumber(summary?.completed_flow_count)}`}
            icon={Network}
            accent="amber"
          />
          <StatCard
            title="Total Alerts"
            value={formatNumber(alertsData?.total)}
            subtitle="Persisted suspicious indicators in SQLite"
            icon={AlertTriangle}
            accent={(alertsData?.total ?? 0) > 0 ? "red" : "green"}
          />
        </div>
      </section>

      {/* Primary Charts */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <section className="ns-card p-4 lg:col-span-2">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <div>
              <h2 className="font-display text-sm font-semibold text-[#DDE2F8]">
                Traffic Over Time
              </h2>
              <p className="text-xs text-[#88929B]">
                Captured packets per time bucket
              </p>
            </div>
          </div>

          <div className="mt-4 h-72">
            {loading ? (
              <LoadingSkeleton rows={4} />
            ) : volumeData.length === 0 ? (
              <EmptyState
                title="No traffic buckets recorded"
                description="Start monitoring on an authorized interface to observe packet volume over time."
              />
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={volumeData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#2A3346" />
                  <XAxis dataKey="time" stroke="#88929B" fontSize={11} />
                  <YAxis stroke="#88929B" fontSize={11} allowDecimals={false} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Area
                    type="monotone"
                    dataKey="packets"
                    name="Packets"
                    stroke="#0EA5E9"
                    strokeWidth={2}
                    fill="#0EA5E9"
                    fillOpacity={0.12}
                  />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </section>

        <section className="ns-card p-4">
          <h2 className="font-display text-sm font-semibold text-[#DDE2F8]">
            Protocol Distribution
          </h2>
          <p className="text-xs text-[#88929B]">
            Packet share by transport/control protocol
          </p>
          <div className="mt-4">
            {loading ? (
              <div className="h-60">
                <LoadingSkeleton rows={4} />
              </div>
            ) : protocolData.length === 0 ? (
              <div className="h-60">
                <EmptyState
                  title="No protocol data"
                  description="Protocol counts appear once packets are captured."
                />
              </div>
            ) : (
              <>
                <div className="h-44">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={protocolData}
                        dataKey="value"
                        nameKey="name"
                        cx="50%"
                        cy="50%"
                        innerRadius={42}
                        outerRadius={68}
                        paddingAngle={2}
                      >
                        {protocolData.map((entry, idx) => (
                          <Cell
                            key={entry.name}
                            fill={PROTOCOL_COLORS[idx % PROTOCOL_COLORS.length]}
                          />
                        ))}
                      </Pie>
                      <Tooltip contentStyle={TOOLTIP_STYLE} />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
                <ul
                  aria-label="Protocol distribution legend"
                  className="mt-2 grid grid-cols-2 gap-x-3 gap-y-1.5 border-t border-[#2A3346] pt-3 text-xs"
                >
                  {protocolData.map((entry, idx) => (
                    <li
                      key={entry.name}
                      className="flex min-w-0 items-center justify-between gap-2"
                    >
                      <span className="flex min-w-0 items-center gap-1.5 text-[#DDE2F8]">
                        <span
                          className="h-2.5 w-2.5 shrink-0 rounded-sm"
                          style={{
                            backgroundColor:
                              PROTOCOL_COLORS[idx % PROTOCOL_COLORS.length],
                          }}
                          aria-hidden="true"
                        />
                        <span className="truncate font-mono text-[11px]">
                          {entry.name}
                        </span>
                      </span>
                      <span className="ns-tabular shrink-0 font-mono text-[11px] text-[#BEC8D2]">
                        {formatNumber(entry.value)} ({entry.pct}%)
                      </span>
                    </li>
                  ))}
                </ul>
              </>
            )}
          </div>
        </section>
      </div>

      {/* Severity Chart + System Health */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <section className="ns-card p-4 lg:col-span-2">
          <h2 className="font-display text-sm font-semibold text-[#DDE2F8]">
            Alert Severity Distribution
          </h2>
          <p className="text-xs text-[#88929B]">
            Derived from latest persisted alerts (up to 50)
          </p>
          <div className="mt-4 h-52">
            {loading ? (
              <LoadingSkeleton rows={3} />
            ) : error && !alertsData ? (
              <EmptyState
                title="Alert summary unavailable"
                description="Unable to load persisted alerts from the Flask API."
              />
            ) : (alertsData?.total ?? 0) === 0 ? (
              <EmptyState
                title="No alerts recorded"
                description="Zero suspicious indicators have been raised."
              />
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={severityData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#2A3346" />
                  <XAxis dataKey="name" stroke="#88929B" fontSize={11} />
                  <YAxis stroke="#88929B" fontSize={11} allowDecimals={false} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Bar dataKey="count" name="Alerts" radius={[4, 4, 0, 0]}>
                    {severityData.map((entry) => (
                      <Cell
                        key={entry.name}
                        fill={SEVERITY_COLORS[entry.name] || "#0EA5E9"}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </section>

        <section className="ns-card p-4">
          <div className="flex items-center justify-between gap-2">
            <h2 className="font-display text-sm font-semibold text-[#DDE2F8]">
              System Health Summary
            </h2>
            <Link
              to="/status"
              className="text-xs font-semibold text-[#89CEFF] transition hover:text-[#0EA5E9] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
            >
              Diagnostics →
            </Link>
          </div>
          <dl className="mt-4 space-y-2.5 text-xs">
            <div className="flex items-center justify-between gap-2 border-b border-[#2A3346] pb-2">
              <dt className="text-[#88929B]">Flask API</dt>
              <dd
                className={`font-semibold ${
                  apiConnected ? "text-[#4ADE80]" : "text-[#F87171]"
                }`}
              >
                {apiConnected ? "Operational" : "Unavailable"}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-2 border-b border-[#2A3346] pb-2">
              <dt className="text-[#88929B]">Packet Capture</dt>
              <dd className="font-semibold capitalize text-[#DDE2F8]">
                {status?.monitoring_state || "unknown"}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-2 border-b border-[#2A3346] pb-2">
              <dt className="text-[#88929B]">Traffic Analyzer</dt>
              <dd
                className={`font-semibold ${
                  status?.components?.traffic_analyzer
                    ? "text-[#4ADE80]"
                    : "text-[#88929B]"
                }`}
              >
                {status?.components?.traffic_analyzer
                  ? "Available"
                  : "Unavailable"}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-2 border-b border-[#2A3346] pb-2">
              <dt className="text-[#88929B]">Rule Engine</dt>
              <dd
                className={`font-semibold ${
                  status?.components?.rule_engine
                    ? "text-[#4ADE80]"
                    : "text-[#88929B]"
                }`}
              >
                {status?.components?.rule_engine ? "Available" : "Unavailable"}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-2 border-b border-[#2A3346] pb-2">
              <dt className="text-[#88929B]">ML Detector</dt>
              <dd
                className={`text-right font-semibold ${
                  !mlDetector
                    ? "text-[#88929B]"
                    : mlDetector.model_loaded
                    ? "text-[#4ADE80]"
                    : "text-[#FBBF24]"
                }`}
              >
                {mlDisplay.summaryText}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-2">
              <dt className="text-[#88929B]">SQLite Persistence</dt>
              <dd
                className={`font-semibold ${
                  persistence?.healthy
                    ? "text-[#4ADE80]"
                    : persistence?.enabled
                    ? "text-[#FBBF24]"
                    : "text-[#88929B]"
                }`}
              >
                {persistence?.healthy
                  ? "Healthy"
                  : persistence?.enabled
                  ? "Degraded"
                  : "Unavailable"}
              </dd>
            </div>
          </dl>
        </section>
      </div>

      {/* Recent Suspicious Indicators */}
      <section className="ns-card p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="font-display text-sm font-semibold text-[#DDE2F8]">
              Recent Security Alerts
            </h2>
            <p className="text-xs text-[#88929B]">
              Latest suspicious indicators persisted in SQLite (investigation
              required)
            </p>
          </div>
          <Link
            to="/alerts"
            className="inline-flex items-center gap-1.5 rounded border border-[#2A3346] bg-[#191F2F] px-3 py-1.5 text-xs font-semibold text-[#89CEFF] transition hover:bg-[#242A3A] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
          >
            View All Alerts
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        </div>

        <div className="mt-4">
          {loading ? (
            <LoadingSkeleton rows={3} />
          ) : recentAlerts.length === 0 ? (
            <EmptyState
              title="No recent alerts"
              description="No suspicious activity indicators have been raised yet."
            />
          ) : (
            <>
              {/* Desktop / Tablet Table */}
              <div className="hidden overflow-x-auto sm:block">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-[#2A3346] text-[#88929B]">
                    <tr>
                      <th className="py-2 pr-3 font-semibold">Alert ID</th>
                      <th className="py-2 pr-3 font-semibold">Classification</th>
                      <th className="py-2 pr-3 font-semibold">Rule ID</th>
                      <th className="py-2 pr-3 font-semibold">Severity</th>
                      <th className="py-2 pr-3 font-semibold">Source IP</th>
                      <th className="py-2 pr-3 font-semibold">Destination IP</th>
                      <th className="py-2 pr-3 font-semibold">Timestamp</th>
                      <th className="py-2 font-semibold">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#2A3346]/70">
                    {recentAlerts.map((alert) => (
                      <tr
                        key={alert.alert_id}
                        className="transition hover:bg-[#191F2F]"
                      >
                        <td className="ns-tabular whitespace-nowrap py-2.5 pr-3 font-mono text-[#DDE2F8]">
                          {alert.alert_id}
                        </td>
                        <td className="whitespace-nowrap py-2.5 pr-3">
                          <ClassificationBadge ruleId={alert.rule_id} />
                        </td>
                        <td className="whitespace-nowrap py-2.5 pr-3 font-mono text-[#BEC8D2]">
                          {alert.rule_id}
                        </td>
                        <td className="whitespace-nowrap py-2.5 pr-3">
                          <SeverityBadge severity={alert.severity} />
                        </td>
                        <td className="ns-tabular whitespace-nowrap py-2.5 pr-3 font-mono text-[#DDE2F8]">
                          {alert.source_ip}
                        </td>
                        <td className="ns-tabular whitespace-nowrap py-2.5 pr-3 font-mono text-[#BEC8D2]">
                          {alert.destination_ip || "—"}
                        </td>
                        <td className="ns-tabular whitespace-nowrap py-2.5 pr-3 font-mono text-[#88929B]">
                          {formatTimestamp(alert.timestamp)}
                        </td>
                        <td className="whitespace-nowrap py-2.5">
                          <AlertStatusBadge status={alert.status} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              {/* Mobile Card Stack (360px - 639px) */}
              <div className="space-y-2.5 sm:hidden">
                {recentAlerts.map((alert) => (
                  <div key={alert.alert_id} className="ns-panel space-y-2 p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="ns-tabular font-mono text-xs font-semibold text-[#DDE2F8]">
                        {alert.alert_id}
                      </span>
                      <div className="flex items-center gap-1.5">
                        <SeverityBadge severity={alert.severity} />
                        <AlertStatusBadge status={alert.status} />
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <ClassificationBadge ruleId={alert.rule_id} />
                      <span className="font-mono text-[11px] text-[#BEC8D2]">
                        {alert.rule_id}
                      </span>
                    </div>
                    <p className="ns-tabular break-all font-mono text-[11px] text-[#DDE2F8]">
                      {alert.source_ip} → {alert.destination_ip || "multiple"}
                    </p>
                    <p className="ns-tabular font-mono text-[11px] text-[#88929B]">
                      {formatTimestamp(alert.timestamp)}
                    </p>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>
      </section>
    </div>
  );
}
