import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  ExternalLink,
  Info,
  Layers,
  RefreshCw,
  RotateCcw,
  Search,
  Shield,
  ShieldAlert,
  X,
} from "lucide-react";
import {
  fetchIncidentDetail,
  fetchIncidents,
  isDemoMode,
  updateIncidentStatus,
} from "../services/api";
import { formatNumber, formatTimestamp } from "../utils/formatters";
import { dashboardCache } from "../utils/snapshotCache";
import StatCard from "../components/ui/StatCard";
import {
  EmptyState,
  ErrorBanner,
  LoadingSkeleton,
} from "../components/ui/StateFeedback";
import {
  AlertStatusBadge,
  ConfidenceBadge,
  SeverityBadge,
} from "../components/ui/StatusBadge";

const PAGE_SIZE = 25;

export default function IncidentsPage() {
  const [severity, setSeverity] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [confidenceFilter, setConfidenceFilter] = useState("");
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  const [offset, setOffset] = useState(0);
  const cacheKey = `incidents:${severity}:${statusFilter}:${confidenceFilter}:${search}:${offset}`;
  const initialEntry = dashboardCache.getSnapshot(cacheKey);
  const [data, setData] = useState(() => initialEntry?.data ?? null);
  const [loading, setLoading] = useState(() => !initialEntry?.data);
  const [error, setError] = useState(() => initialEntry?.error || "");

  const [selectedIncident, setSelectedIncident] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState("");
  const [statusSubmitting, setStatusSubmitting] = useState(false);
  const [statusSuccess, setStatusSuccess] = useState("");
  const [statusError, setStatusError] = useState("");
  const closeButtonRef = useRef(null);
  const triggerRef = useRef(null);

  const isDrawerOpen = Boolean(selectedIncident || detailLoading);

  const closeIncidentDetail = useCallback(() => {
    setSelectedIncident(null);
    setDetailLoading(false);
    setStatusSuccess("");
    setStatusError("");
    const opener = triggerRef.current;
    if (opener && typeof opener.focus === "function") {
      requestAnimationFrame(() => opener.focus());
    }
  }, []);

  useEffect(() => {
    if (!isDrawerOpen) return undefined;
    closeButtonRef.current?.focus();
    function handleKeyDown(event) {
      if (event.key === "Escape") {
        event.preventDefault();
        closeIncidentDetail();
      }
    }
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [isDrawerOpen, closeIncidentDetail]);

  const loadIncidents = useCallback(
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
        const res = await fetchIncidents(
          {
            severity,
            status: statusFilter,
            confidence: confidenceFilter,
            search,
            limit: PAGE_SIZE,
            offset,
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
          const msg = err.message || "Failed to load incidents.";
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
    [cacheKey, severity, statusFilter, confidenceFilter, search, offset]
  );

  useEffect(() => {
    const controller = new AbortController();
    loadIncidents(controller.signal);
    return () => controller.abort();
  }, [loadIncidents]);

  async function openIncidentDetail(incidentId, triggerElement) {
    triggerRef.current = triggerElement || null;
    setDetailLoading(true);
    setDetailError("");
    setStatusSuccess("");
    setStatusError("");
    try {
      const detail = await fetchIncidentDetail(incidentId);
      setSelectedIncident(detail);
    } catch (err) {
      setDetailError(err.message || "Failed to fetch incident details.");
    } finally {
      setDetailLoading(false);
    }
  }

  async function handleStatusTransition(nextStatus) {
    if (!selectedIncident || statusSubmitting) return;
    setStatusSubmitting(true);
    setStatusSuccess("");
    setStatusError("");
    try {
      const updated = await updateIncidentStatus(
        selectedIncident.incident_id,
        nextStatus
      );
      setSelectedIncident((prev) => ({
        ...updated,
        linked_alerts: prev?.linked_alerts || [],
      }));
      setStatusSuccess(`Incident marked as ${updated.status}.`);
      await loadIncidents();
    } catch (err) {
      setStatusError(err.message || "Failed to update incident status.");
    } finally {
      setStatusSubmitting(false);
    }
  }

  function handleSearchSubmit(event) {
    event.preventDefault();
    setSearch(searchInput.trim());
    setOffset(0);
  }

  const items = data?.items || [];
  const total = data?.total;
  const totalNum = total ?? 0;
  const summary = data?.summary || null;

  const highSeverityCount = summary
    ? (summary.critical ?? 0) + (summary.high ?? 0)
    : null;
  const highConfidenceCount = summary ? summary.high_confidence ?? 0 : null;
  const openCount = summary ? summary.open ?? 0 : null;
  const hasActiveFilters = Boolean(
    severity || statusFilter || confidenceFilter || search
  );

  const pageStart = totalNum === 0 ? 0 : offset + 1;
  const pageEnd = Math.min(offset + items.length, totalNum);

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col gap-1">
        <h2 className="font-display text-lg font-semibold text-[#DDE2F8]">
          Correlated Security Incidents
        </h2>
        <p className="text-xs text-[#BEC8D2] sm:text-sm">
          Deterministic, metadata-only alert correlation groups related suspicious
          indicators into incidents for analyst review. Correlation does not prove
          a confirmed intrusion.
        </p>
      </div>

      {/* Summary Cards */}
      <section aria-label="Incident summary">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <StatCard
            title="Total Incidents"
            value={formatNumber(total)}
            subtitle="Matching current server filters"
            icon={Layers}
            accent={totalNum > 0 ? "amber" : "green"}
          />
          <StatCard
            title="Critical / High"
            value={formatNumber(highSeverityCount)}
            subtitle="Across matching incidents"
            icon={ShieldAlert}
            accent={(highSeverityCount ?? 0) > 0 ? "red" : "green"}
          />
          <StatCard
            title="High Confidence"
            value={formatNumber(highConfidenceCount)}
            subtitle="Multi-rule same-host correlations"
            icon={Shield}
            accent="amber"
          />
          <StatCard
            title="Open Incidents"
            value={formatNumber(openCount)}
            subtitle="Awaiting analyst triage"
            icon={AlertTriangle}
            accent={(openCount ?? 0) > 0 ? "red" : "green"}
          />
        </div>
      </section>

      {/* Filter & Search Toolbar */}
      <div className="ns-card flex flex-col gap-3 p-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-2.5">
          <select
            aria-label="Filter incidents by severity"
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value);
              setOffset(0);
            }}
            className="rounded-md border border-[#2A3346] bg-[#080E1D] px-3 py-1.5 text-xs text-[#DDE2F8] transition focus:border-[#0EA5E9] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
          >
            <option value="">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>

          <select
            aria-label="Filter incidents by status"
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value);
              setOffset(0);
            }}
            className="rounded-md border border-[#2A3346] bg-[#080E1D] px-3 py-1.5 text-xs text-[#DDE2F8] transition focus:border-[#0EA5E9] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
          >
            <option value="">All Statuses</option>
            <option value="OPEN">OPEN</option>
            <option value="ACKNOWLEDGED">ACKNOWLEDGED</option>
            <option value="RESOLVED">RESOLVED</option>
          </select>

          <select
            aria-label="Filter incidents by confidence"
            value={confidenceFilter}
            onChange={(e) => {
              setConfidenceFilter(e.target.value);
              setOffset(0);
            }}
            className="rounded-md border border-[#2A3346] bg-[#080E1D] px-3 py-1.5 text-xs text-[#DDE2F8] transition focus:border-[#0EA5E9] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
          >
            <option value="">All Confidence</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>

          {hasActiveFilters ? (
            <button
              type="button"
              onClick={() => {
                setSeverity("");
                setStatusFilter("");
                setConfidenceFilter("");
                setSearchInput("");
                setSearch("");
                setOffset(0);
              }}
              className="rounded-md border border-[#2A3346] bg-[#191F2F] px-2.5 py-1.5 text-xs font-semibold text-[#BEC8D2] transition hover:bg-[#242A3A] hover:text-[#DDE2F8] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
            >
              Clear Filters
            </button>
          ) : null}
        </div>

        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <form
            onSubmit={handleSearchSubmit}
            className="flex min-w-0 flex-1 items-center gap-1.5 sm:flex-initial"
          >
            <div className="relative min-w-0 flex-1 sm:w-64">
              <Search
                className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-[#88929B]"
                aria-hidden="true"
              />
              <input
                type="text"
                value={searchInput}
                onChange={(e) => {
                  const next = e.target.value;
                  setSearchInput(next);
                  if (!next.trim() && search) {
                    setSearch("");
                    setOffset(0);
                  }
                }}
                placeholder="Search ID or IP..."
                aria-label="Search incidents by ID or IP"
                className="w-full min-w-0 rounded-md border border-[#2A3346] bg-[#080E1D] py-1.5 pl-8 pr-7 text-xs text-[#DDE2F8] placeholder-[#88929B] transition focus:border-[#0EA5E9] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
              />
              {searchInput ? (
                <button
                  type="button"
                  aria-label="Clear incident search"
                  onClick={() => {
                    setSearchInput("");
                    setSearch("");
                    setOffset(0);
                  }}
                  className="absolute right-2 top-1.5 rounded p-0.5 text-[#88929B] hover:text-[#DDE2F8]"
                >
                  <X className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              ) : null}
            </div>
            <button
              type="submit"
              className="shrink-0 rounded-md border border-[#0EA5E9]/40 bg-[#0EA5E9]/15 px-2.5 py-1.5 text-xs font-semibold text-[#89CEFF] transition hover:bg-[#0EA5E9]/25 focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
            >
              Search
            </button>
          </form>
          <button
            type="button"
            onClick={() => loadIncidents()}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-[#2A3346] bg-[#191F2F] px-3 py-1.5 text-xs font-semibold text-[#DDE2F8] transition hover:bg-[#242A3A] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Refresh
          </button>
        </div>
      </div>

      {error ? <ErrorBanner message={error} onRetry={() => loadIncidents()} /> : null}
      {detailError ? <ErrorBanner message={detailError} /> : null}

      {/* Incidents List / Table */}
      <section className="ns-card p-4" aria-label="Correlated incidents list">
        {loading ? (
          <LoadingSkeleton rows={6} />
        ) : items.length === 0 ? (
          <EmptyState
            title="No correlated incidents found"
            description="No incidents match the selected filters, or fewer than two related alerts have occurred within the correlation window."
          />
        ) : (
          <>
            {/* Desktop / Tablet Table */}
            <div className="hidden overflow-x-auto md:block">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#2A3346] text-[#88929B]">
                  <tr>
                    <th className="py-2 pr-3 font-semibold">Incident ID</th>
                    <th className="py-2 pr-3 font-semibold">Title</th>
                    <th className="py-2 pr-3 font-semibold">Severity</th>
                    <th className="py-2 pr-3 font-semibold">Confidence</th>
                    <th className="py-2 pr-3 font-semibold">Status</th>
                    <th className="py-2 pr-3 text-right font-semibold">Alerts</th>
                    <th className="py-2 pr-3 font-semibold">Source → Target</th>
                    <th className="py-2 pr-3 font-semibold">First / Last Seen</th>
                    <th className="py-2 text-right font-semibold">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#2A3346]/70">
                  {items.map((inc) => (
                    <tr key={inc.incident_id} className="transition hover:bg-[#191F2F]">
                      <td className="ns-tabular whitespace-nowrap py-2.5 pr-3 font-mono text-[#DDE2F8]">
                        {inc.incident_id}
                      </td>
                      <td className="max-w-xs truncate py-2.5 pr-3 text-[#DDE2F8]">
                        {inc.title}
                      </td>
                      <td className="whitespace-nowrap py-2.5 pr-3">
                        <SeverityBadge severity={inc.severity} />
                      </td>
                      <td className="whitespace-nowrap py-2.5 pr-3">
                        <ConfidenceBadge confidence={inc.confidence} />
                      </td>
                      <td className="whitespace-nowrap py-2.5 pr-3">
                        <AlertStatusBadge status={inc.status} />
                      </td>
                      <td className="ns-tabular whitespace-nowrap py-2.5 pr-3 text-right font-mono text-[#DDE2F8]">
                        {formatNumber(inc.alert_count)}
                      </td>
                      <td className="ns-tabular whitespace-nowrap py-2.5 pr-3 font-mono text-[#BEC8D2]">
                        {inc.primary_source_ip || "Multiple"} →{" "}
                        {inc.primary_destination_ip || "Source-wide"}
                      </td>
                      <td className="ns-tabular whitespace-nowrap py-2.5 pr-3 font-mono text-[11px] text-[#88929B]">
                        <div>{formatTimestamp(inc.first_seen)}</div>
                        <div>{formatTimestamp(inc.last_seen)}</div>
                      </td>
                      <td className="whitespace-nowrap py-2.5 text-right">
                        <button
                          type="button"
                          onClick={(e) =>
                            openIncidentDetail(inc.incident_id, e.currentTarget)
                          }
                          className="rounded border border-[#2A3346] bg-[#191F2F] px-2.5 py-1 text-[11px] font-semibold text-[#89CEFF] transition hover:bg-[#242A3A] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Mobile Card Stack */}
            <div className="space-y-3 md:hidden">
              {items.map((inc) => (
                <article key={inc.incident_id} className="ns-panel space-y-2.5 p-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="ns-tabular font-mono text-xs font-semibold text-[#DDE2F8]">
                      {inc.incident_id}
                    </span>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <SeverityBadge severity={inc.severity} />
                      <ConfidenceBadge confidence={inc.confidence} />
                      <AlertStatusBadge status={inc.status} />
                    </div>
                  </div>
                  <p className="text-xs font-semibold text-[#DDE2F8]">{inc.title}</p>
                  <p className="ns-tabular break-all font-mono text-[11px] text-[#BEC8D2]">
                    {inc.primary_source_ip || "Multiple"} →{" "}
                    {inc.primary_destination_ip || "Source-wide"} ·{" "}
                    {formatNumber(inc.alert_count ?? 0)} alerts
                  </p>
                  <div className="flex items-center justify-between gap-2 text-[11px] text-[#88929B]">
                    <span className="ns-tabular font-mono">
                      Last: {formatTimestamp(inc.last_seen)}
                    </span>
                    <button
                      type="button"
                      onClick={(e) =>
                        openIncidentDetail(inc.incident_id, e.currentTarget)
                      }
                      className="rounded border border-[#2A3346] bg-[#191F2F] px-2.5 py-1 text-[11px] font-semibold text-[#89CEFF] transition hover:bg-[#242A3A]"
                    >
                      Inspect
                    </button>
                  </div>
                </article>
              ))}
            </div>

            {/* Pagination */}
            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-[#2A3346] pt-3 text-xs text-[#88929B]">
              <span className="ns-tabular">
                Showing {formatNumber(pageStart)}–{formatNumber(pageEnd)} of{" "}
                {formatNumber(total)} incident(s)
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={offset === 0}
                  onClick={() => setOffset((prev) => Math.max(0, prev - PAGE_SIZE))}
                  className="inline-flex items-center gap-1 rounded border border-[#2A3346] bg-[#191F2F] px-2.5 py-1 text-xs font-semibold text-[#DDE2F8] transition hover:bg-[#242A3A] disabled:opacity-40"
                >
                  <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
                  Previous
                </button>
                <button
                  type="button"
                  disabled={offset + items.length >= total}
                  onClick={() => setOffset((prev) => prev + PAGE_SIZE)}
                  className="inline-flex items-center gap-1 rounded border border-[#2A3346] bg-[#191F2F] px-2.5 py-1 text-xs font-semibold text-[#DDE2F8] transition hover:bg-[#242A3A] disabled:opacity-40"
                >
                  Next
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            </div>
          </>
        )}
      </section>

      {/* Investigation Drawer */}
      {isDrawerOpen ? (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-[#080E1D]/75"
          role="dialog"
          aria-modal="true"
          aria-labelledby="incident-detail-title"
          onClick={(e) => {
            if (e.target === e.currentTarget) closeIncidentDetail();
          }}
        >
          <div className="flex h-full w-full max-w-xl flex-col border-l border-[#2A3346] bg-[#151B2B]">
            <div className="flex items-start justify-between gap-3 border-b border-[#2A3346] bg-[#0D1322] p-4 sm:p-5">
              <div className="min-w-0">
                <p className="font-mono text-[11px] uppercase tracking-wider text-[#88929B]">
                  Incident Investigation
                </p>
                <h3
                  id="incident-detail-title"
                  className="font-display mt-0.5 break-words text-base font-semibold text-[#DDE2F8]"
                >
                  {selectedIncident ? selectedIncident.title : "Loading Incident..."}
                </h3>
                {selectedIncident ? (
                  <p className="ns-tabular mt-1 break-all font-mono text-xs text-[#89CEFF]">
                    {selectedIncident.incident_id} ·{" "}
                    {formatNumber(selectedIncident.alert_count ?? 0)} linked alert(s)
                  </p>
                ) : null}
              </div>
              <button
                ref={closeButtonRef}
                type="button"
                aria-label="Close incident investigation"
                onClick={closeIncidentDetail}
                className="shrink-0 rounded p-1.5 text-[#88929B] transition hover:bg-[#242A3A] hover:text-[#DDE2F8] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-4 sm:p-5">
              {detailLoading ? (
                <LoadingSkeleton rows={5} />
              ) : selectedIncident ? (
                <div className="space-y-4 text-xs">
                  {/* Disclaimer */}
                  <div className="flex items-start gap-2.5 rounded-md border border-[#0EA5E9]/30 bg-[#0EA5E9]/10 p-3 text-[#BEC8D2]">
                    <Info
                      className="mt-0.5 h-4 w-4 shrink-0 text-[#89CEFF]"
                      aria-hidden="true"
                    />
                    <p className="leading-relaxed">
                      This incident groups{" "}
                      <strong className="text-[#DDE2F8]">
                        correlated suspicious observations
                      </strong>{" "}
                      using deterministic metadata rules. It does not confirm a
                      successful intrusion and updating incident status does not
                      modify linked alert statuses or feedback.
                    </p>
                  </div>

                  {/* Badges */}
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={selectedIncident.severity} />
                    <ConfidenceBadge confidence={selectedIncident.confidence} />
                    <AlertStatusBadge status={selectedIncident.status} />
                  </div>

                  {/* Incident Status Actions */}
                  <div className="ns-panel space-y-2.5 p-3.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-medium text-[#88929B]">
                        Incident Status Actions
                      </span>
                      <Link
                        to="/alerts"
                        className="inline-flex items-center gap-1.5 rounded border border-[#2A3346] bg-[#191F2F] px-2.5 py-1 text-[11px] font-semibold text-[#89CEFF] transition hover:bg-[#242A3A]"
                      >
                        <ExternalLink className="h-3 w-3" aria-hidden="true" />
                        Open Threat Alerts
                      </Link>
                    </div>

                    {isDemoMode() ? (
                      <p className="text-[11px] text-[#89CEFF]">
                        Incident status updates are disabled in read-only demo mode.
                      </p>
                    ) : null}

                    <div className="flex flex-wrap items-center gap-2">
                      {selectedIncident.status === "OPEN" ? (
                        <button
                          type="button"
                          disabled={statusSubmitting || isDemoMode()}
                          onClick={() => handleStatusTransition("ACKNOWLEDGED")}
                          className="inline-flex items-center gap-1.5 rounded border border-[#F59E0B]/40 bg-[#2E200B] px-3 py-1.5 text-xs font-semibold text-[#FBBF24] transition hover:bg-[#3B2A10] disabled:cursor-not-allowed disabled:opacity-50"
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                          {statusSubmitting ? "Updating..." : "Acknowledge"}
                        </button>
                      ) : null}

                      {selectedIncident.status !== "RESOLVED" ? (
                        <button
                          type="button"
                          disabled={statusSubmitting || isDemoMode()}
                          onClick={() => handleStatusTransition("RESOLVED")}
                          className="inline-flex items-center gap-1.5 rounded border border-[#22C55E]/40 bg-[#0F291E] px-3 py-1.5 text-xs font-semibold text-[#4ADE80] transition hover:bg-[#163829] disabled:cursor-not-allowed disabled:opacity-50"
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                          {statusSubmitting ? "Updating..." : "Resolve"}
                        </button>
                      ) : null}

                      {selectedIncident.status !== "OPEN" ? (
                        <button
                          type="button"
                          disabled={statusSubmitting || isDemoMode()}
                          onClick={() => handleStatusTransition("OPEN")}
                          className="inline-flex items-center gap-1.5 rounded border border-[#2A3346] bg-[#191F2F] px-3 py-1.5 text-xs font-semibold text-[#DDE2F8] transition hover:bg-[#242A3A] disabled:cursor-not-allowed disabled:opacity-50"
                        >
                          <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                          {statusSubmitting ? "Updating..." : "Reopen"}
                        </button>
                      ) : null}
                    </div>

                    {statusSuccess ? (
                      <p className="text-[11px] font-medium text-[#4ADE80]" role="status">
                        {statusSuccess}
                      </p>
                    ) : null}
                    {statusError ? (
                      <p className="text-[11px] font-medium text-[#F87171]" role="alert">
                        {statusError}
                      </p>
                    ) : null}
                  </div>

                  <p className="break-words text-sm leading-relaxed text-[#DDE2F8]">
                    {selectedIncident.description}
                  </p>

                  {/* Correlation Reasons */}
                  <div className="ns-panel space-y-2 p-3.5">
                    <h4 className="font-display text-xs font-medium text-[#88929B]">
                      Correlation Reasons
                    </h4>
                    {selectedIncident.correlation_reasons?.length ? (
                      <ul className="list-disc space-y-1 pl-4 text-[#BEC8D2]">
                        {selectedIncident.correlation_reasons.map((reason, idx) => (
                          <li key={idx} className="break-words">
                            {reason}
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <p className="text-[#88929B]">No correlation reasons recorded.</p>
                    )}
                  </div>

                  {/* Metadata */}
                  <dl className="ns-panel grid grid-cols-1 gap-3 p-3.5 sm:grid-cols-2">
                    <div className="min-w-0">
                      <dt className="text-[#88929B]">Primary Source IP</dt>
                      <dd className="ns-tabular mt-0.5 break-all font-mono text-[#DDE2F8]">
                        {selectedIncident.primary_source_ip || "Multiple / Unspecified"}
                      </dd>
                    </div>
                    <div className="min-w-0">
                      <dt className="text-[#88929B]">Primary Destination IP</dt>
                      <dd className="ns-tabular mt-0.5 break-all font-mono text-[#DDE2F8]">
                        {selectedIncident.primary_destination_ip || "Source-wide / Multiple"}
                      </dd>
                    </div>
                    <div className="min-w-0">
                      <dt className="text-[#88929B]">First Seen</dt>
                      <dd className="ns-tabular mt-0.5 font-mono text-[#DDE2F8]">
                        {formatTimestamp(selectedIncident.first_seen)}
                      </dd>
                    </div>
                    <div className="min-w-0">
                      <dt className="text-[#88929B]">Last Seen</dt>
                      <dd className="ns-tabular mt-0.5 font-mono text-[#DDE2F8]">
                        {formatTimestamp(selectedIncident.last_seen)}
                      </dd>
                    </div>
                  </dl>

                  {/* Evidence Summary */}
                  <div className="ns-panel space-y-2 p-3.5">
                    <h4 className="font-display text-xs font-medium text-[#88929B]">
                      Evidence Summary
                    </h4>
                    <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded border border-[#2A3346] bg-[#080E1D] p-2.5 font-mono text-[11px] text-[#BEC8D2]">
                      {JSON.stringify(selectedIncident.evidence_summary || {}, null, 2)}
                    </pre>
                  </div>

                  {/* Linked Alerts */}
                  <div>
                    <h4 className="font-display mb-2 text-xs font-medium text-[#88929B]">
                      Linked Alerts ({selectedIncident.linked_alerts?.length ?? 0})
                    </h4>
                    {!selectedIncident.linked_alerts?.length ? (
                      <p className="ns-panel p-3 text-[#88929B]">
                        No linked alerts currently stored.
                      </p>
                    ) : (
                      <div className="space-y-2">
                        {selectedIncident.linked_alerts.map((alert) => (
                          <div
                            key={alert.alert_id}
                            className="ns-panel flex flex-col gap-1.5 p-3"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="ns-tabular font-mono font-semibold text-[#DDE2F8]">
                                {alert.alert_id} · {alert.rule_id}
                              </span>
                              <div className="flex flex-wrap items-center gap-1.5">
                                <SeverityBadge severity={alert.severity} />
                                <AlertStatusBadge status={alert.status} />
                              </div>
                            </div>
                            <p className="ns-tabular break-all font-mono text-[11px] text-[#BEC8D2]">
                              {alert.source_ip} → {alert.destination_ip || "Source-wide"} ·{" "}
                              {alert.occurrence_count ?? 1}× ·{" "}
                              {formatTimestamp(alert.timestamp)}
                            </p>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              ) : null}
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
