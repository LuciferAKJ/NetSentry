import { useCallback, useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  Activity,
  Database,
  Layers,
  Network,
  RefreshCw,
  Search,
  X,
} from "lucide-react";
import { fetchFlows } from "../services/api";
import { dashboardCache } from "../utils/snapshotCache";
import {
  formatBytes,
  formatDuration,
  formatNumber,
  formatTimestamp,
} from "../utils/formatters";
import StatCard from "../components/ui/StatCard";
import {
  EmptyState,
  ErrorBanner,
  LoadingSkeleton,
} from "../components/ui/StateFeedback";

const TABS = [
  { id: "all", label: "All Flows" },
  { id: "active", label: "Active" },
  { id: "completed", label: "Completed" },
];

const PROTOCOL_STYLE = {
  TCP: "border-[#0EA5E9]/35 bg-[#0EA5E9]/15 text-[#89CEFF]",
  UDP: "border-[#22C55E]/35 bg-[#0F291E] text-[#4ADE80]",
  ICMP: "border-[#F59E0B]/35 bg-[#2E200B] text-[#FBBF24]",
  OTHER: "border-[#2A3346] bg-[#191F2F] text-[#BEC8D2]",
};

const PAGE_SIZE = 25;

function formatEndpoint(ip, port) {
  if (port === null || port === undefined) return ip;
  return `${ip}:${port}`;
}

function formatFeatureLabel(key) {
  return String(key)
    .replace(/_/g, " ")
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

function formatFeatureVal(key, value) {
  if (value === null || value === undefined) return "—";
  const num = Number(value);
  if (!Number.isFinite(num)) return String(value);
  if (key === "flow_duration") return formatDuration(num);
  if (key.includes("bytes") && !key.includes("per_second")) {
    return `${formatNumber(num)} B`;
  }
  if (Number.isInteger(num)) return formatNumber(num);
  return num.toFixed(2);
}

function getFlowKey(flow, idx) {
  if (flow.id !== undefined && flow.id !== null) return `stored-${flow.id}`;
  if (flow.flow_key) return `key-${flow.flow_key}-${idx}`;
  return `${flow.initiator_ip}-${flow.initiator_port ?? "none"}-${flow.responder_ip}-${flow.responder_port ?? "none"}-${flow.protocol}-${flow.first_seen ?? idx}-${idx}`;
}

export default function NetworkFlowsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const sourceIpParam = searchParams.get("source_ip") || "";
  const destinationIpParam = searchParams.get("destination_ip") || "";
  const protocolParam = searchParams.get("protocol") || "";

  const [scope, setScope] = useState("all");
  const [offset, setOffset] = useState(0);
  const [protocolFilter, setProtocolFilter] = useState(protocolParam);
  const [search, setSearch] = useState("");
  const cacheKey = `flows:${scope}:${protocolFilter}:${sourceIpParam}:${destinationIpParam}:${offset}`;
  const initialEntry = dashboardCache.getSnapshot(cacheKey);
  const [data, setData] = useState(() => initialEntry?.data ?? null);
  const [loading, setLoading] = useState(() => !initialEntry?.data);
  const [error, setError] = useState(() => initialEntry?.error || "");

  useEffect(() => {
    setProtocolFilter(protocolParam);
    setOffset(0);
  }, [sourceIpParam, destinationIpParam, protocolParam]);

  const [selectedFlow, setSelectedFlow] = useState(null);
  const closeButtonRef = useRef(null);
  const triggerRef = useRef(null);

  const closeFlowDetail = useCallback(() => {
    setSelectedFlow(null);
    const opener = triggerRef.current;
    if (opener && typeof opener.focus === "function") {
      requestAnimationFrame(() => opener.focus());
    }
  }, []);

  useEffect(() => {
    if (!selectedFlow) return undefined;
    closeButtonRef.current?.focus();
    function handleKeyDown(event) {
      if (event.key === "Escape") {
        event.preventDefault();
        closeFlowDetail();
      }
    }
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [selectedFlow, closeFlowDetail]);

  const loadFlows = useCallback(
    async (signal) => {
      const cached = dashboardCache.getSnapshot(cacheKey);
      if (cached?.data) {
        setData(cached.data);
        setLoading(false);
      } else {
        setLoading(true);
      }
      const seq = dashboardCache.beginRequest(cacheKey);
      try {
        const res = await fetchFlows(
          {
            scope,
            protocol: protocolFilter,
            sourceIp: sourceIpParam,
            destinationIp: destinationIpParam,
            limit: PAGE_SIZE,
            offset,
            includeFeatures: true,
          },
          signal
        );
        const committed = dashboardCache.commitSuccess(cacheKey, seq, res);
        if (committed.applied && committed.entry) {
          setData(committed.entry.data);
          setError("");
        }
      } catch (err) {
        if (err.name !== "AbortError") {
          const msg = err.message || "Failed to load network flows.";
          const committed = dashboardCache.commitError(cacheKey, seq, msg);
          if (committed.applied) {
            setError(
              committed.entry?.data
                ? `Showing last known data (may be stale): ${msg}`
                : msg
            );
          }
        }
      } finally {
        setLoading(false);
      }
    },
    [cacheKey, scope, protocolFilter, sourceIpParam, destinationIpParam, offset]
  );

  useEffect(() => {
    const controller = new AbortController();
    loadFlows(controller.signal);
    return () => controller.abort();
  }, [loadFlows]);

  const items = data?.items || [];
  const total = data?.total;
  const totalNum = total ?? 0;
  const query = search.trim().toLowerCase();
  const isPageFiltered = Boolean(query || protocolFilter);

  const filtered = items.filter((f) => {
    if (protocolFilter && f.protocol !== protocolFilter) {
      return false;
    }
    if (!query) return true;
    return (
      f.initiator_ip.toLowerCase().includes(query) ||
      f.responder_ip.toLowerCase().includes(query) ||
      f.protocol.toLowerCase().includes(query) ||
      String(f.initiator_port ?? "").includes(query) ||
      String(f.responder_port ?? "").includes(query)
    );
  });

  let pagePackets = 0;
  let pageBytes = 0;
  const pageProtocols = new Set();
  for (const flow of items) {
    pagePackets += Number(flow.total_packets || 0);
    pageBytes += Number(flow.total_bytes || 0);
    if (flow.protocol) pageProtocols.add(flow.protocol);
  }
  const protocolSummary =
    pageProtocols.size > 0 ? Array.from(pageProtocols).join(", ") : "None";

  const featureEntries = selectedFlow?.features
    ? Object.entries(selectedFlow.features)
    : [];

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col gap-1">
        <h2 className="font-display text-lg font-semibold text-[#DDE2F8]">
          Network Flows
        </h2>
        <p className="text-xs text-[#BEC8D2] sm:text-sm">
          Bidirectional 5-tuple flow metadata aggregated from IPv4/IPv6 headers
          (active in-memory flows and completed flows persisted in SQLite).
        </p>
      </div>

      {/* Summary Cards */}
      <section aria-label="Flow page summary">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <StatCard
            title="Total Flows"
            value={formatNumber(total)}
            subtitle={`Scope: ${TABS.find((t) => t.id === scope)?.label || scope}`}
            icon={Network}
            accent="blue"
          />
          <StatCard
            title="Packets (Page)"
            value={formatNumber(data ? pagePackets : null)}
            subtitle={
              data
                ? `Across ${formatNumber(items.length)} loaded flow(s)`
                : "Flow data unavailable"
            }
            icon={Activity}
            accent="green"
          />
          <StatCard
            title="Bytes (Page)"
            value={formatBytes(data ? pageBytes : null)}
            subtitle={
              data
                ? `${formatNumber(pageBytes)} B on current page`
                : "Flow data unavailable"
            }
            icon={Database}
            accent="amber"
          />
          <StatCard
            title="Protocols (Page)"
            value={formatNumber(pageProtocols.size)}
            subtitle={protocolSummary}
            icon={Layers}
            accent="blue"
          />
        </div>
      </section>

      {/* Controls Bar */}
      <div className="ns-card flex flex-col gap-3 p-4 lg:flex-row lg:items-center lg:justify-between">
        <div
          className="flex flex-wrap gap-1.5"
          role="tablist"
          aria-label="Flow scope"
        >
          {TABS.map((tab) => (
            <button
              key={tab.id}
              id={`flows-tab-${tab.id}`}
              type="button"
              role="tab"
              aria-selected={scope === tab.id}
              aria-controls="flows-tabpanel"
              onClick={() => {
                setScope(tab.id);
                setOffset(0);
              }}
              className={`rounded-md border px-3 py-1.5 text-xs font-semibold transition focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9] ${
                scope === tab.id
                  ? "border-[#0EA5E9]/35 bg-[#0EA5E9]/15 text-[#89CEFF]"
                  : "border-[#2A3346] bg-[#080E1D] text-[#BEC8D2] hover:bg-[#191F2F] hover:text-[#DDE2F8]"
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <select
            aria-label="Filter flows by protocol"
            value={protocolFilter}
            onChange={(e) => {
              setProtocolFilter(e.target.value);
              setOffset(0);
            }}
            className="rounded-md border border-[#2A3346] bg-[#080E1D] px-2.5 py-1.5 text-xs text-[#DDE2F8] transition focus:border-[#0EA5E9] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
          >
            <option value="">All Protocols</option>
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
            <option value="ICMP">ICMP</option>
            <option value="OTHER">OTHER</option>
          </select>

          <div className="relative min-w-0 flex-1 sm:w-64 sm:flex-initial">
            <Search
              className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-[#88929B]"
              aria-hidden="true"
            />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter current page (IP, port, proto)..."
              aria-label="Filter flows on current page"
              className="w-full min-w-0 rounded-md border border-[#2A3346] bg-[#080E1D] py-1.5 pl-8 pr-7 text-xs text-[#DDE2F8] placeholder-[#88929B] transition focus:border-[#0EA5E9] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
            />
            {search ? (
              <button
                type="button"
                aria-label="Clear search"
                onClick={() => setSearch("")}
                className="absolute right-2 top-1.5 rounded p-0.5 text-[#88929B] hover:text-[#DDE2F8] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            ) : null}
          </div>

          <button
            type="button"
            onClick={() => loadFlows()}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-[#2A3346] bg-[#191F2F] px-3 py-1.5 text-xs font-semibold text-[#DDE2F8] transition hover:bg-[#242A3A] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Refresh
          </button>
        </div>
      </div>

      {sourceIpParam || destinationIpParam || protocolFilter ? (
        <div className="ns-panel flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-semibold text-[#88929B]">Active Server Filters:</span>
            {sourceIpParam ? (
              <span className="rounded border border-[#0EA5E9]/35 bg-[#0EA5E9]/15 px-2 py-0.5 font-mono text-[#89CEFF]">
                source_ip={sourceIpParam}
              </span>
            ) : null}
            {destinationIpParam ? (
              <span className="rounded border border-[#0EA5E9]/35 bg-[#0EA5E9]/15 px-2 py-0.5 font-mono text-[#89CEFF]">
                destination_ip={destinationIpParam}
              </span>
            ) : null}
            {protocolFilter ? (
              <span className="rounded border border-[#0EA5E9]/35 bg-[#0EA5E9]/15 px-2 py-0.5 font-mono text-[#89CEFF]">
                protocol={protocolFilter}
              </span>
            ) : null}
          </div>
          <button
            type="button"
            onClick={() => {
              setSearchParams({});
              setProtocolFilter("");
              setOffset(0);
            }}
            className="rounded border border-[#2A3346] bg-[#191F2F] px-2.5 py-1 text-[11px] font-semibold text-[#BEC8D2] transition hover:bg-[#242A3A] hover:text-[#DDE2F8] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
          >
            Clear Server Filters
          </button>
        </div>
      ) : null}

      {error ? <ErrorBanner message={error} onRetry={() => loadFlows()} /> : null}

      {/* Flows Table / Mobile Cards */}
      <div
        id="flows-tabpanel"
        role="tabpanel"
        aria-labelledby={`flows-tab-${scope}`}
        className="ns-card p-4"
      >
        {loading ? (
          <LoadingSkeleton rows={6} />
        ) : filtered.length === 0 ? (
          <EmptyState
            title="No matching network flows"
            description="No flows match the selected scope or current-page filters."
          />
        ) : (
          <>
            {/* Desktop / Tablet Table */}
            <div className="hidden overflow-x-auto md:block">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#2A3346] text-[#88929B]">
                  <tr>
                    <th className="py-2 pr-3 font-semibold">Initiator (Src)</th>
                    <th className="py-2 pr-3 font-semibold">Responder (Dst)</th>
                    <th className="py-2 pr-3 font-semibold">Protocol</th>
                    <th className="py-2 pr-3 text-right font-semibold">Packets</th>
                    <th className="py-2 pr-3 text-right font-semibold">Bytes</th>
                    <th className="py-2 pr-3 text-right font-semibold">Duration</th>
                    <th className="py-2 text-right font-semibold">Inspect</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#2A3346]/70">
                  {filtered.map((flow, idx) => {
                    const protoCls =
                      PROTOCOL_STYLE[flow.protocol] || PROTOCOL_STYLE.OTHER;
                    return (
                      <tr
                        key={getFlowKey(flow, idx)}
                        className="transition hover:bg-[#191F2F]"
                      >
                        <td className="ns-tabular whitespace-nowrap py-2.5 pr-3 font-mono text-[#DDE2F8]">
                          {formatEndpoint(flow.initiator_ip, flow.initiator_port)}
                        </td>
                        <td className="ns-tabular whitespace-nowrap py-2.5 pr-3 font-mono text-[#BEC8D2]">
                          {formatEndpoint(flow.responder_ip, flow.responder_port)}
                        </td>
                        <td className="whitespace-nowrap py-2.5 pr-3">
                          <span
                            className={`rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${protoCls}`}
                          >
                            {flow.protocol}
                          </span>
                        </td>
                        <td className="ns-tabular whitespace-nowrap py-2.5 pr-3 text-right font-mono text-[#DDE2F8]">
                          {formatNumber(flow.total_packets)}
                        </td>
                        <td className="ns-tabular whitespace-nowrap py-2.5 pr-3 text-right font-mono text-[#DDE2F8]">
                          {formatBytes(flow.total_bytes)}
                        </td>
                        <td className="ns-tabular whitespace-nowrap py-2.5 pr-3 text-right font-mono text-[#88929B]">
                          {formatDuration(flow.duration)}
                        </td>
                        <td className="whitespace-nowrap py-2.5 text-right">
                          <button
                            type="button"
                            onClick={(e) => {
                              triggerRef.current = e.currentTarget;
                              setSelectedFlow(flow);
                            }}
                            className="rounded border border-[#2A3346] bg-[#191F2F] px-2.5 py-1 text-[11px] font-semibold text-[#89CEFF] transition hover:bg-[#242A3A] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
                          >
                            Details
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Mobile Card Stack (360px - 767px) */}
            <div className="space-y-3 md:hidden">
              {filtered.map((flow, idx) => {
                const protoCls =
                  PROTOCOL_STYLE[flow.protocol] || PROTOCOL_STYLE.OTHER;
                return (
                  <article
                    key={getFlowKey(flow, idx)}
                    className="ns-panel space-y-2 p-3.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className={`rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${protoCls}`}
                      >
                        {flow.protocol}
                      </span>
                      <span className="ns-tabular font-mono text-[11px] text-[#88929B]">
                        {formatDuration(flow.duration)}
                      </span>
                    </div>

                    <p className="ns-tabular break-all font-mono text-[11px] text-[#DDE2F8]">
                      {formatEndpoint(flow.initiator_ip, flow.initiator_port)} →{" "}
                      {formatEndpoint(flow.responder_ip, flow.responder_port)}
                    </p>

                    <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#2A3346] pt-2 text-[11px]">
                      <span className="ns-tabular font-mono text-[#BEC8D2]">
                        {formatNumber(flow.total_packets)} pkts ·{" "}
                        {formatBytes(flow.total_bytes)}
                      </span>
                      <button
                        type="button"
                        onClick={(e) => {
                          triggerRef.current = e.currentTarget;
                          setSelectedFlow(flow);
                        }}
                        className="rounded border border-[#2A3346] bg-[#242A3A] px-3 py-1 font-semibold text-[#89CEFF] transition hover:bg-[#2F3445] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
                      >
                        Details
                      </button>
                    </div>
                  </article>
                );
              })}
            </div>
          </>
        )}

        {/* Pagination */}
        <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-[#2A3346] pt-3 text-xs text-[#88929B]">
          <span className="ns-tabular">
            {isPageFiltered
              ? `Showing ${formatNumber(filtered.length)} matching of ${formatNumber(
                  items.length
                )} on this page (${formatNumber(total)} total)`
              : `Showing ${formatNumber(items.length)} of ${formatNumber(total)} total flow(s)`}
          </span>
          <div className="flex gap-2">
            <button
              type="button"
              disabled={offset === 0 || loading}
              onClick={() => setOffset((prev) => Math.max(0, prev - PAGE_SIZE))}
              className="rounded border border-[#2A3346] bg-[#191F2F] px-3 py-1 font-semibold text-[#DDE2F8] transition hover:bg-[#242A3A] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9] disabled:opacity-40"
            >
              Previous
            </button>
            <button
              type="button"
              disabled={offset + PAGE_SIZE >= totalNum || loading}
              onClick={() => setOffset((prev) => prev + PAGE_SIZE)}
              className="rounded border border-[#2A3346] bg-[#191F2F] px-3 py-1 font-semibold text-[#DDE2F8] transition hover:bg-[#242A3A] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9] disabled:opacity-40"
            >
              Next
            </button>
          </div>
        </div>
      </div>

      {/* Flow Metadata Details Drawer */}
      {selectedFlow ? (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-[#080E1D]/80"
          role="dialog"
          aria-modal="true"
          aria-labelledby="flow-detail-title"
          onClick={(e) => {
            if (e.target === e.currentTarget) {
              closeFlowDetail();
            }
          }}
        >
          <div className="flex h-full w-full max-w-xl flex-col border-l border-[#2A3346] bg-[#151B2B]">
            <div className="flex items-start justify-between gap-3 border-b border-[#2A3346] bg-[#0D1322] p-4 sm:p-5">
              <div className="min-w-0">
                <p className="font-mono text-xs font-medium text-[#88929B]">
                  Flow Metadata Details
                </p>
                <h3
                  id="flow-detail-title"
                  className="font-display ns-tabular mt-0.5 break-all text-sm font-semibold text-[#DDE2F8] sm:text-base"
                >
                  {formatEndpoint(
                    selectedFlow.initiator_ip,
                    selectedFlow.initiator_port
                  )}{" "}
                  →{" "}
                  {formatEndpoint(
                    selectedFlow.responder_ip,
                    selectedFlow.responder_port
                  )}
                </h3>
                <p className="mt-1 font-mono text-xs text-[#89CEFF]">
                  Protocol: {selectedFlow.protocol}
                </p>
              </div>
              <button
                ref={closeButtonRef}
                type="button"
                aria-label="Close flow metadata details"
                onClick={closeFlowDetail}
                className="shrink-0 rounded p-1.5 text-[#88929B] transition hover:bg-[#242A3A] hover:text-[#DDE2F8] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            <div className="flex-1 space-y-4 overflow-y-auto p-4 text-xs sm:p-5">
              {/* Summary Counters */}
              <dl className="ns-panel grid grid-cols-1 gap-3 p-3.5 sm:grid-cols-2">
                <div>
                  <dt className="text-[#88929B]">Total Packets</dt>
                  <dd className="ns-tabular mt-0.5 font-mono text-sm font-semibold text-[#DDE2F8]">
                    {formatNumber(selectedFlow.total_packets)}
                  </dd>
                </div>
                <div>
                  <dt className="text-[#88929B]">Total Bytes</dt>
                  <dd className="ns-tabular mt-0.5 font-mono text-sm font-semibold text-[#DDE2F8]">
                    {formatBytes(selectedFlow.total_bytes)}
                  </dd>
                </div>
                <div>
                  <dt className="text-[#88929B]">Duration</dt>
                  <dd className="ns-tabular mt-0.5 font-mono text-[#DDE2F8]">
                    {formatDuration(selectedFlow.duration)}
                  </dd>
                </div>
                <div>
                  <dt className="text-[#88929B]">First Seen</dt>
                  <dd className="ns-tabular mt-0.5 font-mono text-[#DDE2F8]">
                    {formatTimestamp(selectedFlow.first_seen)}
                  </dd>
                </div>
                <div className="sm:col-span-2">
                  <dt className="text-[#88929B]">Last Seen</dt>
                  <dd className="ns-tabular mt-0.5 font-mono text-[#DDE2F8]">
                    {formatTimestamp(selectedFlow.last_seen)}
                  </dd>
                </div>
              </dl>

              {/* Directional Counters */}
              <div>
                <h4 className="font-display mb-2 text-xs font-medium text-[#88929B]">
                  Directional Traffic
                </h4>
                <dl className="ns-panel grid grid-cols-1 gap-3 p-3.5 sm:grid-cols-2">
                  <div>
                    <dt className="text-[#88929B]">Forward (Initiator → Responder)</dt>
                    <dd className="ns-tabular mt-0.5 font-mono text-[#DDE2F8]">
                      {formatNumber(selectedFlow.forward_packets)} pkts ·{" "}
                      {formatBytes(selectedFlow.forward_bytes)}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[#88929B]">Reverse (Responder → Initiator)</dt>
                    <dd className="ns-tabular mt-0.5 font-mono text-[#DDE2F8]">
                      {formatNumber(selectedFlow.reverse_packets)} pkts ·{" "}
                      {formatBytes(selectedFlow.reverse_bytes)}
                    </dd>
                  </div>
                </dl>
              </div>

              {/* TCP Flags */}
              {selectedFlow.tcp_flags ? (
                <div>
                  <h4 className="font-display mb-2 text-xs font-medium text-[#88929B]">
                    TCP Flag Counts
                  </h4>
                  <dl className="ns-panel grid grid-cols-5 gap-2 p-3 text-center">
                    {["syn", "ack", "fin", "rst", "psh"].map((flag) => (
                      <div key={flag}>
                        <dt className="text-[11px] font-medium text-[#88929B]">
                          {flag}
                        </dt>
                        <dd className="ns-tabular mt-0.5 font-mono text-xs font-semibold text-[#DDE2F8]">
                          {formatNumber(selectedFlow.tcp_flags[flag] ?? 0)}
                        </dd>
                      </div>
                    ))}
                  </dl>
                </div>
              ) : null}

              {/* Extracted 11 Flow Features */}
              {featureEntries.length > 0 ? (
                <div>
                  <h4 className="font-display mb-2 text-xs font-medium text-[#88929B]">
                    Extracted Flow Statistics (11-Feature Schema)
                  </h4>
                  <dl className="ns-panel grid grid-cols-1 gap-2.5 p-3.5 sm:grid-cols-2">
                    {featureEntries.map(([key, val]) => (
                      <div
                        key={key}
                        className="min-w-0 border-b border-[#2A3346]/60 pb-2 last:border-b-0 last:pb-0"
                      >
                        <dt className="text-[11px] text-[#88929B]">
                          {formatFeatureLabel(key)}
                        </dt>
                        <dd className="ns-tabular mt-0.5 font-mono text-xs text-[#DDE2F8]">
                          {formatFeatureVal(key, val)}
                        </dd>
                      </div>
                    ))}
                  </dl>
                </div>
              ) : null}
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
