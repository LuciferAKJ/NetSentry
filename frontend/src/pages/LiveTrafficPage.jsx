import { useCallback, useEffect, useRef, useState } from "react";
import { Activity, Database, Layers, Network, RefreshCw } from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  fetchTrafficProtocols,
  fetchTrafficSummary,
} from "../services/api";
import { dashboardCache, deriveSessionKey } from "../utils/snapshotCache";
import {
  formatBytes,
  formatNumber,
  formatShortTime,
} from "../utils/formatters";
import MonitoringControls from "../components/ui/MonitoringControls";
import StatCard from "../components/ui/StatCard";
import {
  EmptyState,
  ErrorBanner,
  LoadingSkeleton,
} from "../components/ui/StateFeedback";
import { MonitoringStateBadge } from "../components/ui/StatusBadge";

const PROTOCOL_COLORS = {
  TCP: "#0EA5E9",
  UDP: "#22C55E",
  ICMP: "#F59E0B",
  OTHER: "#88929B",
};

const TOOLTIP_STYLE = {
  backgroundColor: "#151B2B",
  borderColor: "#2A3346",
  borderRadius: "6px",
  color: "#DDE2F8",
  fontSize: "12px",
};

export default function LiveTrafficPage({ status }) {
  const [localStatus, setLocalStatus] = useState(status);
  const effectiveStatus = localStatus ?? status;
  const sessionKey = deriveSessionKey(effectiveStatus);
  const initialSum = dashboardCache.getSnapshot("traffic_summary", {
    sessionKey,
    sessionScoped: true,
  });
  const initialProto = dashboardCache.getSnapshot("traffic_protocols", {
    sessionKey,
    sessionScoped: true,
  });

  const [summary, setSummary] = useState(() => initialSum?.data ?? null);
  const [protocols, setProtocols] = useState(() => initialProto?.data ?? null);
  const [loading, setLoading] = useState(
    () => !(initialSum?.data || initialProto?.data)
  );
  const [refreshing, setRefreshing] = useState(false);
  const [lastUpdated, setLastUpdated] = useState(() =>
    initialSum?.updatedAt
      ? new Date(initialSum.updatedAt).toLocaleTimeString()
      : ""
  );
  const [stale, setStale] = useState(
    () => Boolean(initialSum?.stale || initialProto?.stale)
  );
  const [error, setError] = useState(
    () => initialSum?.error || initialProto?.error || ""
  );
  const inFlightRef = useRef(false);

  useEffect(() => {
    setLocalStatus(status);
  }, [status]);

  useEffect(() => {
    const cachedSum = dashboardCache.getSnapshot("traffic_summary", {
      sessionKey,
      sessionScoped: true,
    });
    const cachedProto = dashboardCache.getSnapshot("traffic_protocols", {
      sessionKey,
      sessionScoped: true,
    });
    if (!cachedSum) setSummary(null);
    if (!cachedProto) setProtocols(null);
  }, [sessionKey]);

  const monitoringState = effectiveStatus?.monitoring_state || "stopped";

  const pollTraffic = useCallback(
    async (signal) => {
      if (inFlightRef.current) return;
      inFlightRef.current = true;
      setRefreshing(true);
      const sumSeq = dashboardCache.beginRequest("traffic_summary");
      const protoSeq = dashboardCache.beginRequest("traffic_protocols");
      try {
        const [sumRes, protoRes] = await Promise.allSettled([
          fetchTrafficSummary(null, signal),
          fetchTrafficProtocols(signal),
        ]);

        let nextErr = "";
        let anyStale = false;
        const now = Date.now();

        if (sumRes.status === "fulfilled") {
          const committed = dashboardCache.commitSuccess(
            "traffic_summary",
            sumSeq,
            sumRes.value,
            { sessionKey, updatedAt: now }
          );
          if (committed.applied && committed.entry) {
            setSummary(committed.entry.data);
            setLastUpdated(new Date(now).toLocaleTimeString());
          }
        } else if (sumRes.reason?.name !== "AbortError") {
          const msg =
            sumRes.reason?.message || "Failed to fetch live traffic statistics.";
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

        if (protoRes.status === "fulfilled") {
          const committed = dashboardCache.commitSuccess(
            "traffic_protocols",
            protoSeq,
            protoRes.value,
            { sessionKey, updatedAt: now }
          );
          if (committed.applied && committed.entry) {
            setProtocols(committed.entry.data);
          }
        } else if (protoRes.reason?.name !== "AbortError") {
          const msg =
            protoRes.reason?.message || "Failed to fetch protocol breakdown.";
          const committed = dashboardCache.commitError(
            "traffic_protocols",
            protoSeq,
            msg,
            { sessionKey, sessionScoped: true }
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

  const isActiveMonitoring =
    monitoringState === "running" || monitoringState === "stopping";

  useEffect(() => {
    const controller = new AbortController();
    pollTraffic(controller.signal);
    const interval = setInterval(
      () => pollTraffic(controller.signal),
      isActiveMonitoring ? 2000 : 3000
    );
    return () => {
      controller.abort();
      clearInterval(interval);
    };
  }, [pollTraffic, isActiveMonitoring, monitoringState]);

  const trendData = (summary?.volume_over_time || []).map((b) => ({
    time: formatShortTime(b.bucket_start),
    packets: b.packets,
    bytes: b.bytes,
  }));

  const protoEntries = Object.entries(protocols?.protocol_counts || {}).map(
    ([protocol, count]) => ({
      protocol,
      count,
      percentage: Number(protocols?.protocol_percentages?.[protocol] ?? 0),
      color: PROTOCOL_COLORS[protocol] || PROTOCOL_COLORS.OTHER,
    })
  );

  return (
    <div className="space-y-6">
      {/* Page Header & Polling Bar */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0">
          <h2 className="font-display text-lg font-semibold text-[#DDE2F8]">
            Live Traffic
          </h2>
          <p className="text-xs text-[#BEC8D2] sm:text-sm">
            Real-time session packet counters, time-bucketed volume trends, and
            protocol distribution from header metadata.
          </p>
        </div>

        <div className="ns-card flex flex-wrap items-center gap-3 px-3.5 py-2 text-xs">
          <div className="flex items-center gap-2">
            <span className="text-[#88929B]">State:</span>
            <MonitoringStateBadge state={monitoringState} />
          </div>
          <span className="text-[#2A3346]" aria-hidden="true">
            |
          </span>
          <span className="ns-tabular inline-flex items-center gap-1.5 font-mono text-[11px] text-[#BEC8D2]">
            <RefreshCw
              className={`h-3.5 w-3.5 ${
                refreshing ? "animate-spin text-[#0EA5E9]" : "text-[#88929B]"
              }`}
              aria-hidden="true"
            />
            {refreshing ? "Polling..." : `Updated: ${lastUpdated || "—"}`}
          </span>
          <button
            type="button"
            onClick={() => pollTraffic()}
            className="rounded border border-[#2A3346] bg-[#191F2F] px-2.5 py-1 text-[11px] font-semibold text-[#89CEFF] transition hover:bg-[#242A3A] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
          >
            Refresh
          </button>
        </div>
      </div>

      {/* Monitoring & Interface Controls */}
      <MonitoringControls
        status={effectiveStatus}
        onStatusChange={setLocalStatus}
      />

      {error ? (
        <ErrorBanner
          message={
            stale
              ? `Showing last known data from ${lastUpdated || "earlier"} (may be stale): ${error}`
              : error
          }
          onRetry={() => pollTraffic()}
        />
      ) : null}

      {/* KPI Cards */}
      <section aria-label="Live traffic summary metrics">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <StatCard
            title="Packets Captured"
            value={formatNumber(summary?.total_packets)}
            subtitle="Current session metadata count"
            icon={Activity}
            accent="blue"
          />
          <StatCard
            title="Bytes Observed"
            value={formatBytes(summary?.total_bytes)}
            subtitle={
              summary?.total_bytes !== undefined && summary?.total_bytes !== null
                ? `${formatNumber(summary.total_bytes)} B`
                : "Unavailable"
            }
            icon={Database}
            accent="green"
          />
          <StatCard
            title="Average Packet Size"
            value={
              summary?.average_packet_size !== undefined &&
              summary?.average_packet_size !== null
                ? `${Number(summary.average_packet_size).toFixed(1)} B`
                : "—"
            }
            subtitle="Mean frame length (header-derived)"
            icon={Layers}
            accent="amber"
          />
          <StatCard
            title="Active Flows"
            value={formatNumber(summary?.active_flow_count)}
            subtitle={`Completed: ${formatNumber(
              summary?.completed_flow_count
            )}`}
            icon={Network}
            accent="blue"
          />
        </div>
      </section>

      {/* Charts */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <section className="ns-card p-4">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <div>
              <h3 className="font-display text-sm font-semibold text-[#DDE2F8]">
                Traffic Volume Trend
              </h3>
              <p className="text-xs text-[#88929B]">
                Captured packets per time bucket from TrafficAnalyzer
              </p>
            </div>
            <span className="rounded border border-[#2A3346] bg-[#191F2F] px-2 py-0.5 font-mono text-[10px] text-[#88929B]">
              {isActiveMonitoring ? "2s poll" : "3s poll"}
            </span>
          </div>

          <div className="mt-4 h-64">
            {loading ? (
              <LoadingSkeleton rows={4} />
            ) : error && trendData.length === 0 ? (
              <EmptyState
                title="Traffic feed unavailable"
                description="Unable to load traffic trend buckets from the Flask API."
              />
            ) : trendData.length === 0 ? (
              <EmptyState
                title={
                  monitoringState === "running"
                    ? "Waiting for packet buckets"
                    : "Monitoring is stopped"
                }
                description={
                  monitoringState === "running"
                    ? "Packet volume buckets will appear as traffic is observed."
                    : "Start monitoring on your selected authorized interface to observe live traffic trends."
                }
              />
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trendData}>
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
          <h3 className="font-display text-sm font-semibold text-[#DDE2F8]">
            Protocol Breakdown
          </h3>
          <p className="text-xs text-[#88929B]">
            Packet counts and percentage share across TCP, UDP, ICMP, and OTHER
          </p>

          <div className="mt-4 h-64">
            {loading ? (
              <LoadingSkeleton rows={4} />
            ) : error && protoEntries.length === 0 ? (
              <EmptyState
                title="Protocol feed unavailable"
                description="Unable to load protocol counts from the Flask API."
              />
            ) : protoEntries.length === 0 ? (
              <EmptyState
                title="No protocol traffic yet"
                description="Protocol statistics appear once IPv4/IPv6 packets are processed."
              />
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={protoEntries}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#2A3346" />
                  <XAxis dataKey="protocol" stroke="#88929B" fontSize={11} />
                  <YAxis stroke="#88929B" fontSize={11} allowDecimals={false} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Bar dataKey="count" name="Packets" radius={[4, 4, 0, 0]}>
                    {protoEntries.map((entry) => (
                      <Cell key={entry.protocol} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </section>
      </div>

      {/* Protocol-Specific Statistics */}
      <section
        className="ns-card p-4"
        aria-label="Protocol-specific statistics"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-display text-sm font-semibold text-[#DDE2F8]">
            Protocol Statistics
          </h3>
          <span className="ns-tabular font-mono text-xs text-[#88929B]">
            Total: {formatNumber(protocols?.total_packets ?? 0)} packets
          </span>
        </div>

        {loading ? (
          <div className="mt-4">
            <LoadingSkeleton rows={2} />
          </div>
        ) : protoEntries.length === 0 ? (
          <div className="mt-4">
            <EmptyState
              title="No protocol breakdown available"
              description="Counts for TCP, UDP, ICMP, and OTHER will populate during capture."
            />
          </div>
        ) : (
          <ul
            aria-label="Protocol breakdown legend and counts"
            className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4"
          >
            {protoEntries.map((entry) => (
              <li key={entry.protocol} className="ns-panel p-3.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-2 text-xs font-semibold text-[#DDE2F8]">
                    <span
                      className="h-2.5 w-2.5 shrink-0 rounded-sm"
                      style={{ backgroundColor: entry.color }}
                      aria-hidden="true"
                    />
                    <span className="font-mono">{entry.protocol}</span>
                  </span>
                  <span className="ns-tabular font-mono text-xs text-[#89CEFF]">
                    {entry.percentage.toFixed(1)}%
                  </span>
                </div>

                <p className="ns-tabular mt-2 font-mono text-sm font-semibold text-[#DDE2F8]">
                  {formatNumber(entry.count)} pkts
                </p>

                <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-[#080E1D]">
                  <div
                    className="h-full rounded-full transition-[width] duration-150"
                    style={{
                      width: `${Math.min(100, Math.max(0, entry.percentage))}%`,
                      backgroundColor: entry.color,
                    }}
                  />
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
