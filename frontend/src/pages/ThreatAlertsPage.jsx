import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  BrainCircuit,
  CheckCircle2,
  ExternalLink,
  Info,
  RefreshCw,
  Search,
  ShieldAlert,
  X,
} from "lucide-react";
import {
  fetchAlertDetail,
  fetchAlerts,
  isDemoMode,
  updateAlertFeedback,
  updateAlertStatus,
} from "../services/api";
import { formatNumber, formatTimestamp } from "../utils/formatters";
import { extractPeriodicSizeContext } from "../utils/contractHelpers";
import { dashboardCache } from "../utils/snapshotCache";
import StatCard from "../components/ui/StatCard";
import {
  EmptyState,
  ErrorBanner,
  LoadingSkeleton,
} from "../components/ui/StateFeedback";
import {
  AlertStatusBadge,
  ClassificationBadge,
  FeedbackBadge,
  SeverityBadge,
} from "../components/ui/StatusBadge";

const PAGE_SIZE = 25;
const MAX_FEEDBACK_NOTE_LENGTH = 500;

const FEEDBACK_OPTIONS = [
  { value: "UNREVIEWED", label: "Unreviewed" },
  { value: "CONFIRMED_SUSPICIOUS", label: "Confirmed Suspicious" },
  { value: "BENIGN_FALSE_POSITIVE", label: "Benign / False Positive" },
  { value: "UNCERTAIN", label: "Uncertain" },
];

const SEVERITY_META = [
  { key: "CRITICAL", label: "Critical", barCls: "bg-[#EF4444]", textCls: "text-[#F87171]" },
  { key: "HIGH", label: "High", barCls: "bg-[#F87171]", textCls: "text-[#FCA5A5]" },
  { key: "MEDIUM", label: "Medium", barCls: "bg-[#F59E0B]", textCls: "text-[#FBBF24]" },
  { key: "LOW", label: "Low", barCls: "bg-[#0EA5E9]", textCls: "text-[#89CEFF]" },
];

function formatEvidenceKey(key) {
  return String(key)
    .replace(/_/g, " ")
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

function formatEvidenceValue(value) {
  if (value === null || value === undefined) return "—";
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (typeof value === "number") {
    return Number.isInteger(value) ? formatNumber(value) : value.toFixed(4).replace(/\.?0+$/, "");
  }
  if (Array.isArray(value)) {
    return value.length === 0 ? "[]" : value.map(String).join(", ");
  }
  if (typeof value === "object") {
    return JSON.stringify(value);
  }
  return String(value);
}

function getOccurrenceCount(alert) {
  const raw = Number(alert?.occurrence_count);
  return Number.isFinite(raw) && raw >= 1 ? Math.trunc(raw) : 1;
}

function OccurrenceBadge({ count }) {
  const isRepeated = count > 1;
  return (
    <span
      title={`${formatNumber(count)} occurrence${count === 1 ? "" : "s"}`}
      aria-label={`${formatNumber(count)} occurrence${count === 1 ? "" : "s"}`}
      className={`ns-tabular inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold ${
        isRepeated
          ? "border-[#F59E0B]/40 bg-[#2E200B] text-[#FBBF24]"
          : "border-[#2A3346] bg-[#191F2F] text-[#BEC8D2]"
      }`}
    >
      {formatNumber(count)}×
    </span>
  );
}

export default function ThreatAlertsPage() {
  const [severity, setSeverity] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [feedbackFilter, setFeedbackFilter] = useState("");
  const [sourceIpInput, setSourceIpInput] = useState("");
  const [sourceIp, setSourceIp] = useState("");
  const [offset, setOffset] = useState(0);
  const cacheKey = `alerts:${severity}:${statusFilter}:${feedbackFilter}:${sourceIp}:${offset}`;
  const initialEntry = dashboardCache.getSnapshot(cacheKey);
  const [data, setData] = useState(() => initialEntry?.data ?? null);
  const [loading, setLoading] = useState(() => !initialEntry?.data);
  const [error, setError] = useState(() => initialEntry?.error || "");

  const [selectedAlert, setSelectedAlert] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState("");
  const [triageSubmitting, setTriageSubmitting] = useState(false);
  const [triageSuccess, setTriageSuccess] = useState("");
  const [triageError, setTriageError] = useState("");
  const [feedbackNoteInput, setFeedbackNoteInput] = useState("");
  const [feedbackSubmitting, setFeedbackSubmitting] = useState(false);
  const [feedbackSuccess, setFeedbackSuccess] = useState("");
  const [feedbackError, setFeedbackError] = useState("");
  const closeButtonRef = useRef(null);
  const triggerRef = useRef(null);

  const isDrawerOpen = Boolean(selectedAlert || detailLoading);

  const closeAlertDetail = useCallback(() => {
    setSelectedAlert(null);
    setDetailLoading(false);
    setTriageSuccess("");
    setTriageError("");
    setFeedbackNoteInput("");
    setFeedbackSuccess("");
    setFeedbackError("");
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
        closeAlertDetail();
      }
    }
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [isDrawerOpen, closeAlertDetail]);

  const loadAlerts = useCallback(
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
        const res = await fetchAlerts(
          {
            severity,
            status: statusFilter,
            feedback: feedbackFilter,
            sourceIp,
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
          const msg = err.message || "Failed to load alerts.";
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
    [cacheKey, severity, statusFilter, feedbackFilter, sourceIp, offset]
  );

  useEffect(() => {
    const controller = new AbortController();
    loadAlerts(controller.signal);
    return () => controller.abort();
  }, [loadAlerts]);

  async function openAlertDetail(alertId, triggerElement) {
    triggerRef.current = triggerElement || null;
    setDetailLoading(true);
    setDetailError("");
    setTriageSuccess("");
    setTriageError("");
    setFeedbackSuccess("");
    setFeedbackError("");
    try {
      const detail = await fetchAlertDetail(alertId);
      setSelectedAlert(detail);
      setFeedbackNoteInput(detail.feedback_note || "");
    } catch (err) {
      setDetailError(err.message || "Failed to fetch alert details.");
    } finally {
      setDetailLoading(false);
    }
  }

  async function handleStatusTransition(nextStatus) {
    if (!selectedAlert || triageSubmitting) return;
    setTriageSubmitting(true);
    setTriageSuccess("");
    setTriageError("");
    try {
      const updated = await updateAlertStatus(selectedAlert.alert_id, nextStatus);
      setSelectedAlert(updated);
      setTriageSuccess(`Alert marked as ${updated.status}.`);
      await loadAlerts();
    } catch (err) {
      setTriageError(err.message || "Failed to update alert status.");
    } finally {
      setTriageSubmitting(false);
    }
  }

  async function handleFeedbackSubmit(nextFeedback) {
    if (!selectedAlert || feedbackSubmitting) return;
    setFeedbackSubmitting(true);
    setFeedbackSuccess("");
    setFeedbackError("");
    try {
      const updated = await updateAlertFeedback(
        selectedAlert.alert_id,
        nextFeedback,
        feedbackNoteInput
      );
      setSelectedAlert(updated);
      setFeedbackNoteInput(updated.feedback_note || "");
      const label =
        FEEDBACK_OPTIONS.find((opt) => opt.value === updated.feedback)?.label ||
        updated.feedback;
      setFeedbackSuccess(`Analyst feedback saved as ${label}.`);
      await loadAlerts();
    } catch (err) {
      setFeedbackError(err.message || "Failed to update analyst feedback.");
    } finally {
      setFeedbackSubmitting(false);
    }
  }

  function handleSourceIpSubmit(event) {
    event.preventDefault();
    setSourceIp(sourceIpInput.trim());
    setOffset(0);
  }

  const items = data?.items || [];
  const total = data?.total;
  const totalNum = total ?? 0;
  const summary = data?.summary || null;

  const severityCounts = summary
    ? {
        CRITICAL: summary.critical ?? 0,
        HIGH: summary.high ?? 0,
        MEDIUM: summary.medium ?? 0,
        LOW: summary.low ?? 0,
      }
    : { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  const mlCount = summary ? summary.ml_anomalies ?? 0 : null;
  const highSeverityCount = summary
    ? severityCounts.CRITICAL + severityCounts.HIGH
    : null;
  const lowMedCount = summary
    ? severityCounts.MEDIUM + severityCounts.LOW
    : null;
  const feedbackSummary = summary?.feedback || {
    total_alerts: totalNum,
    reviewed: 0,
    unreviewed: totalNum,
    confirmed_suspicious: 0,
    benign_false_positive: 0,
    uncertain: 0,
    feedback_coverage_pct: 0.0,
  };
  const hasActiveFilters = Boolean(
    severity || statusFilter || feedbackFilter || sourceIp
  );

  const initialEvidence =
    selectedAlert?.evidence?.initial_evidence &&
    typeof selectedAlert.evidence.initial_evidence === "object" &&
    !Array.isArray(selectedAlert.evidence.initial_evidence)
      ? selectedAlert.evidence.initial_evidence
      : null;
  const periodicSizeContext = extractPeriodicSizeContext(
    selectedAlert?.evidence,
    initialEvidence
  );
  const initialEvidenceEntries = initialEvidence
    ? Object.entries(initialEvidence).filter(
        ([key]) => key !== "periodic_size_context"
      )
    : [];
  const evidenceEntries = selectedAlert?.evidence
    ? Object.entries(selectedAlert.evidence).filter(
        ([key]) =>
          key !== "initial_evidence" && key !== "periodic_size_context"
      )
    : [];

  let relatedFlowsPath = "";
  if (selectedAlert) {
    const flowParams = new URLSearchParams();
    flowParams.set("source_ip", selectedAlert.source_ip);
    if (selectedAlert.destination_ip) {
      flowParams.set("destination_ip", selectedAlert.destination_ip);
    }
    const proto = selectedAlert.evidence?.protocol;
    if (proto === "TCP" || proto === "UDP" || proto === "ICMP") {
      flowParams.set("protocol", proto);
    }
    relatedFlowsPath = `/flows?${flowParams.toString()}`;
  }

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col gap-1">
        <h2 className="font-display text-lg font-semibold text-[#DDE2F8]">
          Threat Alerts &amp; Investigation
        </h2>
        <p className="text-xs text-[#BEC8D2] sm:text-sm">
          SQLite-backed security alert log. Detections represent suspicious indicators
          with supporting evidence and require analyst verification.
        </p>
      </div>

      {/* Summary Cards */}
      <section aria-label="Alert summary">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <StatCard
            title="Total Alerts"
            value={formatNumber(total)}
            subtitle="Matching current server filters"
            icon={AlertTriangle}
            accent={totalNum > 0 ? "red" : "green"}
          />
          <StatCard
            title="Critical / High"
            value={formatNumber(highSeverityCount)}
            subtitle="Across matching server results"
            icon={ShieldAlert}
            accent={(highSeverityCount ?? 0) > 0 ? "red" : "green"}
          />
          <StatCard
            title="Medium / Low"
            value={formatNumber(lowMedCount)}
            subtitle="Across matching server results"
            icon={Info}
            accent="amber"
          />
          <StatCard
            title="ML Indicators"
            value={formatNumber(mlCount)}
            subtitle="RULE_ML_ANOMALY across matching results"
            icon={BrainCircuit}
            accent="blue"
          />
        </div>
      </section>

      {/* Severity Distribution Strip */}
      <section className="ns-card p-4" aria-label="Severity distribution">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-display text-xs font-medium text-[#88929B]">
            Filtered Severity Distribution
          </h3>
          <span className="ns-tabular text-xs text-[#BEC8D2]">
            {formatNumber(total)} matching alert(s)
          </span>
        </div>

        <div className="mt-3 grid grid-cols-2 gap-3 sm:grid-cols-4">
          {SEVERITY_META.map(({ key, label, barCls, textCls }) => {
            const count = severityCounts[key];
            const pct = totalNum > 0 ? Math.round((count / totalNum) * 100) : 0;
            return (
              <div key={key} className="ns-panel p-2.5">
                <div className="flex items-center justify-between text-xs">
                  <span className={`font-semibold ${textCls}`}>{label}</span>
                  <span className="ns-tabular font-mono text-[#DDE2F8]">
                    {formatNumber(count)}
                  </span>
                </div>
                <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-[#080E1D]">
                  <div
                    className={`h-full rounded-full transition-[width] duration-150 ${barCls}`}
                    style={{ width: `${pct}%` }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* Analyst Feedback Quality Summary */}
      <section className="ns-card p-4" aria-label="Analyst feedback quality summary">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="font-display text-xs font-medium text-[#88929B]">
              Analyst Review &amp; Feedback Summary
            </h3>
            <p className="mt-0.5 text-[11px] text-[#88929B]">
              Feedback coverage measures analyst review progress across matching alert
              records, not detector accuracy, precision, or recall.
            </p>
          </div>
          <span className="ns-tabular rounded border border-[#0EA5E9]/35 bg-[#0EA5E9]/10 px-2.5 py-1 font-mono text-xs font-semibold text-[#89CEFF]">
            Coverage: {Number(feedbackSummary.feedback_coverage_pct ?? 0).toFixed(1)}%
          </span>
        </div>

        <div className="mt-3 grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-6">
          <div className="ns-panel p-2.5">
            <p className="text-[11px] text-[#88929B]">Alert Records</p>
            <p className="ns-tabular mt-0.5 font-mono text-sm font-semibold text-[#DDE2F8]">
              {formatNumber(feedbackSummary.total_alerts ?? 0)}
            </p>
          </div>
          <div className="ns-panel p-2.5">
            <p className="text-[11px] text-[#88929B]">Reviewed</p>
            <p className="ns-tabular mt-0.5 font-mono text-sm font-semibold text-[#4ADE80]">
              {formatNumber(feedbackSummary.reviewed ?? 0)}
            </p>
          </div>
          <div className="ns-panel p-2.5">
            <p className="text-[11px] text-[#88929B]">Unreviewed</p>
            <p className="ns-tabular mt-0.5 font-mono text-sm font-semibold text-[#BEC8D2]">
              {formatNumber(feedbackSummary.unreviewed ?? 0)}
            </p>
          </div>
          <div className="ns-panel p-2.5">
            <p className="text-[11px] text-[#88929B]">Confirmed Suspicious</p>
            <p className="ns-tabular mt-0.5 font-mono text-sm font-semibold text-[#FBBF24]">
              {formatNumber(feedbackSummary.confirmed_suspicious ?? 0)}
            </p>
          </div>
          <div className="ns-panel p-2.5">
            <p className="text-[11px] text-[#88929B]">Benign / False Pos.</p>
            <p className="ns-tabular mt-0.5 font-mono text-sm font-semibold text-[#89CEFF]">
              {formatNumber(feedbackSummary.benign_false_positive ?? 0)}
            </p>
          </div>
          <div className="ns-panel p-2.5">
            <p className="text-[11px] text-[#88929B]">Uncertain</p>
            <p className="ns-tabular mt-0.5 font-mono text-sm font-semibold text-[#D8B4FE]">
              {formatNumber(feedbackSummary.uncertain ?? 0)}
            </p>
          </div>
        </div>
      </section>

      {/* Filter & Search Toolbar */}
      <div className="ns-card flex flex-col gap-3 p-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-2.5">
          <select
            aria-label="Filter by severity"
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
            aria-label="Filter by status"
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
            aria-label="Filter by analyst feedback"
            value={feedbackFilter}
            onChange={(e) => {
              setFeedbackFilter(e.target.value);
              setOffset(0);
            }}
            className="rounded-md border border-[#2A3346] bg-[#080E1D] px-3 py-1.5 text-xs text-[#DDE2F8] transition focus:border-[#0EA5E9] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
          >
            <option value="">All Feedback</option>
            <option value="UNREVIEWED">Unreviewed</option>
            <option value="CONFIRMED_SUSPICIOUS">Confirmed Suspicious</option>
            <option value="BENIGN_FALSE_POSITIVE">Benign False Positive</option>
            <option value="UNCERTAIN">Uncertain</option>
          </select>

          {hasActiveFilters ? (
            <button
              type="button"
              onClick={() => {
                setSeverity("");
                setStatusFilter("");
                setFeedbackFilter("");
                setSourceIpInput("");
                setSourceIp("");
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
            onSubmit={handleSourceIpSubmit}
            className="flex min-w-0 flex-1 items-center gap-1.5 sm:flex-initial"
          >
            <div className="relative min-w-0 flex-1 sm:w-64">
              <Search
                className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-[#88929B]"
                aria-hidden="true"
              />
              <input
                type="text"
                value={sourceIpInput}
                onChange={(e) => {
                  const next = e.target.value;
                  setSourceIpInput(next);
                  if (!next.trim() && sourceIp) {
                    setSourceIp("");
                    setOffset(0);
                  }
                }}
                placeholder="Filter by Source IP (server)..."
                aria-label="Filter alerts by source IP"
                className="w-full min-w-0 rounded-md border border-[#2A3346] bg-[#080E1D] py-1.5 pl-8 pr-7 text-xs text-[#DDE2F8] placeholder-[#88929B] transition focus:border-[#0EA5E9] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
              />
              {sourceIpInput ? (
                <button
                  type="button"
                  aria-label="Clear source IP filter"
                  onClick={() => {
                    setSourceIpInput("");
                    setSourceIp("");
                    setOffset(0);
                  }}
                  className="absolute right-2 top-1.5 rounded p-0.5 text-[#88929B] hover:text-[#DDE2F8] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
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
            onClick={() => loadAlerts()}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-[#2A3346] bg-[#191F2F] px-3 py-1.5 text-xs font-semibold text-[#DDE2F8] transition hover:bg-[#242A3A] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Refresh
          </button>
        </div>
      </div>

      {error ? <ErrorBanner message={error} onRetry={() => loadAlerts()} /> : null}
      {detailError ? <ErrorBanner message={detailError} /> : null}

      {/* Alerts List / Table */}
      <section className="ns-card p-4" aria-label="Security alerts list">
        {loading ? (
          <LoadingSkeleton rows={6} />
        ) : items.length === 0 ? (
          <EmptyState
            title="No threat alerts found"
            description="No alerts match the selected filters or none have been raised yet."
          />
        ) : (
          <>
            {/* Desktop / Tablet Table */}
            <div className="hidden overflow-x-auto md:block">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#2A3346] text-[#88929B]">
                  <tr>
                    <th className="py-2 pr-3 font-semibold">Alert ID</th>
                    <th className="py-2 pr-3 font-semibold">Classification</th>
                    <th className="py-2 pr-3 font-semibold">Severity</th>
                    <th className="py-2 pr-3 font-semibold">Rule ID</th>
                    <th className="py-2 pr-3 font-semibold">Source → Destination</th>
                    <th className="py-2 pr-3 font-semibold">Occurrences</th>
                    <th className="py-2 pr-3 font-semibold">Last Seen</th>
                    <th className="py-2 pr-3 font-semibold">Status</th>
                    <th className="py-2 pr-3 font-semibold">Feedback</th>
                    <th className="py-2 text-right font-semibold">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#2A3346]/70">
                  {items.map((alert) => {
                    const occCount = getOccurrenceCount(alert);
                    const lastSeenTs = alert.last_seen ?? alert.timestamp;
                    return (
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
                      <td className="whitespace-nowrap py-2.5 pr-3">
                        <SeverityBadge severity={alert.severity} />
                      </td>
                      <td className="whitespace-nowrap py-2.5 pr-3 font-mono text-[#BEC8D2]">
                        {alert.rule_id}
                      </td>
                      <td className="ns-tabular whitespace-nowrap py-2.5 pr-3 font-mono text-[#DDE2F8]">
                        {alert.source_ip} → {alert.destination_ip || "Source-wide"}
                      </td>
                      <td className="whitespace-nowrap py-2.5 pr-3">
                        <OccurrenceBadge count={occCount} />
                      </td>
                      <td className="ns-tabular whitespace-nowrap py-2.5 pr-3 font-mono text-[#88929B]">
                        {formatTimestamp(lastSeenTs)}
                      </td>
                      <td className="whitespace-nowrap py-2.5 pr-3">
                        <AlertStatusBadge status={alert.status} />
                      </td>
                      <td className="whitespace-nowrap py-2.5 pr-3">
                        <FeedbackBadge feedback={alert.feedback} />
                      </td>
                      <td className="whitespace-nowrap py-2.5 text-right">
                        <button
                          type="button"
                          onClick={(e) =>
                            openAlertDetail(alert.alert_id, e.currentTarget)
                          }
                          className="rounded border border-[#2A3346] bg-[#191F2F] px-2.5 py-1 text-[11px] font-semibold text-[#89CEFF] transition hover:bg-[#242A3A] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
                        >
                          Inspect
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
              {items.map((alert) => {
                const occCount = getOccurrenceCount(alert);
                const lastSeenTs = alert.last_seen ?? alert.timestamp;
                return (
                <article key={alert.alert_id} className="ns-panel space-y-2.5 p-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="ns-tabular font-mono text-xs font-semibold text-[#DDE2F8]">
                      {alert.alert_id}
                    </span>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <OccurrenceBadge count={occCount} />
                      <SeverityBadge severity={alert.severity} />
                      <AlertStatusBadge status={alert.status} />
                      <FeedbackBadge feedback={alert.feedback} />
                    </div>
                  </div>

                  <p className="text-xs font-semibold text-[#DDE2F8]">
                    {alert.title}
                  </p>

                  <div className="flex flex-wrap items-center gap-2">
                    <ClassificationBadge ruleId={alert.rule_id} />
                    <span className="font-mono text-[11px] text-[#BEC8D2]">
                      {alert.rule_id}
                    </span>
                  </div>

                  <p className="ns-tabular break-all font-mono text-[11px] text-[#DDE2F8]">
                    {alert.source_ip} → {alert.destination_ip || "Source-wide"}
                  </p>

                  <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#2A3346] pt-2">
                    <span className="ns-tabular font-mono text-[11px] text-[#88929B]">
                      Last seen: {formatTimestamp(lastSeenTs)}
                    </span>
                    <button
                      type="button"
                      onClick={(e) =>
                        openAlertDetail(alert.alert_id, e.currentTarget)
                      }
                      className="rounded border border-[#2A3346] bg-[#242A3A] px-3 py-1 text-[11px] font-semibold text-[#89CEFF] transition hover:bg-[#2F3445] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
                    >
                      Inspect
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
            {`Showing ${formatNumber(items.length)} of ${formatNumber(total)} matching alert(s)`}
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
              disabled={offset + PAGE_SIZE >= total || loading}
              onClick={() => setOffset((prev) => prev + PAGE_SIZE)}
              className="rounded border border-[#2A3346] bg-[#191F2F] px-3 py-1 font-semibold text-[#DDE2F8] transition hover:bg-[#242A3A] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9] disabled:opacity-40"
            >
              Next
            </button>
          </div>
        </div>
      </section>

      {/* Investigation Slide-Over Drawer */}
      {isDrawerOpen ? (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-[#080E1D]/80"
          role="dialog"
          aria-modal="true"
          aria-labelledby="alert-detail-title"
          onClick={(e) => {
            if (e.target === e.currentTarget) {
              closeAlertDetail();
            }
          }}
        >
          <div className="flex h-full w-full max-w-xl flex-col border-l border-[#2A3346] bg-[#151B2B]">
            <div className="flex items-start justify-between gap-3 border-b border-[#2A3346] bg-[#0D1322] p-4 sm:p-5">
              <div className="min-w-0">
                <p className="font-mono text-[11px] uppercase tracking-wider text-[#88929B]">
                  Alert Investigation
                </p>
                <h3
                  id="alert-detail-title"
                  className="font-display mt-0.5 break-words text-base font-semibold text-[#DDE2F8]"
                >
                  {selectedAlert ? selectedAlert.title : "Loading Alert..."}
                </h3>
                {selectedAlert ? (
                  <p className="ns-tabular mt-1 break-all font-mono text-xs text-[#89CEFF]">
                    {selectedAlert.alert_id} · {selectedAlert.rule_id}
                  </p>
                ) : null}
              </div>
              <button
                ref={closeButtonRef}
                type="button"
                aria-label="Close alert investigation"
                onClick={closeAlertDetail}
                className="shrink-0 rounded p-1.5 text-[#88929B] transition hover:bg-[#242A3A] hover:text-[#DDE2F8] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-4 sm:p-5">
              {detailLoading ? (
                <LoadingSkeleton rows={5} />
              ) : selectedAlert ? (
                <div className="space-y-4 text-xs">
                  {/* Indicator Disclaimer */}
                  <div className="flex items-start gap-2.5 rounded-md border border-[#0EA5E9]/30 bg-[#0EA5E9]/10 p-3 text-[#BEC8D2]">
                    <Info
                      className="mt-0.5 h-4 w-4 shrink-0 text-[#89CEFF]"
                      aria-hidden="true"
                    />
                    <p className="leading-relaxed">
                      This record is a <strong className="text-[#DDE2F8]">suspicious indicator</strong>{" "}
                      raised by{" "}
                      {selectedAlert.rule_id === "RULE_ML_ANOMALY"
                        ? "the ML flow classifier"
                        : "a deterministic threshold rule"}
                      . It warrants investigation and is not proof of a confirmed
                      or successful attack.
                    </p>
                  </div>

                  {/* Badges & Description */}
                  <div className="flex flex-wrap items-center gap-2">
                    <ClassificationBadge ruleId={selectedAlert.rule_id} />
                    <SeverityBadge severity={selectedAlert.severity} />
                    <AlertStatusBadge status={selectedAlert.status} />
                    <FeedbackBadge feedback={selectedAlert.feedback} />
                  </div>

                  {/* Triage Actions & Related Flows Navigation */}
                  <div className="ns-panel space-y-2.5 p-3.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-medium text-[#88929B]">
                        Analyst Actions
                      </span>
                      <Link
                        to={relatedFlowsPath}
                        className="inline-flex items-center gap-1.5 rounded border border-[#2A3346] bg-[#191F2F] px-2.5 py-1 text-[11px] font-semibold text-[#89CEFF] transition hover:bg-[#242A3A] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
                      >
                        <ExternalLink className="h-3 w-3" aria-hidden="true" />
                        View Related Flows
                      </Link>
                    </div>

                    {isDemoMode() ? (
                      <p className="text-[11px] text-[#89CEFF]">
                        Alert status updates are disabled in read-only demo mode.
                      </p>
                    ) : null}

                    <div className="flex flex-wrap items-center gap-2">
                      {selectedAlert.status === "OPEN" ? (
                        <button
                          type="button"
                          disabled={triageSubmitting || isDemoMode()}
                          onClick={() => handleStatusTransition("ACKNOWLEDGED")}
                          className="inline-flex items-center gap-1.5 rounded border border-[#F59E0B]/40 bg-[#2E200B] px-3 py-1.5 text-xs font-semibold text-[#FBBF24] transition hover:bg-[#3B2A10] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9] disabled:cursor-not-allowed disabled:opacity-50"
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                          {triageSubmitting ? "Updating..." : "Acknowledge"}
                        </button>
                      ) : null}

                      {selectedAlert.status === "OPEN" ||
                      selectedAlert.status === "ACKNOWLEDGED" ? (
                        <button
                          type="button"
                          disabled={triageSubmitting || isDemoMode()}
                          onClick={() => handleStatusTransition("RESOLVED")}
                          className="inline-flex items-center gap-1.5 rounded border border-[#22C55E]/40 bg-[#0F291E] px-3 py-1.5 text-xs font-semibold text-[#4ADE80] transition hover:bg-[#163829] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9] disabled:cursor-not-allowed disabled:opacity-50"
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                          {triageSubmitting ? "Updating..." : "Resolve"}
                        </button>
                      ) : null}

                      {selectedAlert.status === "RESOLVED" ? (
                        <span className="text-[11px] text-[#4ADE80]">
                          This alert has been resolved.
                        </span>
                      ) : null}
                    </div>

                    {triageSuccess ? (
                      <p className="text-[11px] font-medium text-[#4ADE80]" role="status">
                        {triageSuccess}
                      </p>
                    ) : null}
                    {triageError ? (
                      <p className="text-[11px] font-medium text-[#F87171]" role="alert">
                        {triageError}
                      </p>
                    ) : null}
                  </div>

                  {/* Analyst Feedback Panel (Independent from Triage Status) */}
                  <div className="ns-panel space-y-2.5 p-3.5" aria-label="Analyst feedback panel">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs font-medium text-[#88929B]">
                        Analyst Feedback
                      </span>
                      <FeedbackBadge feedback={selectedAlert.feedback} />
                    </div>

                    {selectedAlert.feedback_updated_at ? (
                      <p className="ns-tabular font-mono text-[11px] text-[#88929B]">
                        Updated: {formatTimestamp(selectedAlert.feedback_updated_at)}
                      </p>
                    ) : null}

                    <div>
                      <div className="mb-1 flex items-center justify-between text-[11px] text-[#88929B]">
                        <label htmlFor="analyst-feedback-note">
                          Optional Note
                        </label>
                        <span className="ns-tabular font-mono">
                          {feedbackNoteInput.length}/{MAX_FEEDBACK_NOTE_LENGTH}
                        </span>
                      </div>
                      <textarea
                        id="analyst-feedback-note"
                        rows={2}
                        maxLength={MAX_FEEDBACK_NOTE_LENGTH}
                        disabled={feedbackSubmitting || isDemoMode()}
                        value={feedbackNoteInput}
                        onChange={(e) => setFeedbackNoteInput(e.target.value)}
                        placeholder="Add optional context (e.g., expected CDN traffic)..."
                        className="w-full rounded-md border border-[#2A3346] bg-[#080E1D] p-2 text-xs text-[#DDE2F8] placeholder-[#88929B] transition focus:border-[#0EA5E9] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9] disabled:cursor-not-allowed disabled:opacity-60"
                      />
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      {FEEDBACK_OPTIONS.map((option) => {
                        const currentFeedback =
                          selectedAlert.feedback || "UNREVIEWED";
                        const isActive = currentFeedback === option.value;
                        return (
                          <button
                            key={option.value}
                            type="button"
                            disabled={feedbackSubmitting || isDemoMode()}
                            aria-pressed={isActive}
                            aria-label={`Set analyst feedback to ${option.label}`}
                            onClick={() => handleFeedbackSubmit(option.value)}
                            className={`rounded border px-2.5 py-1.5 text-[11px] font-semibold transition focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9] disabled:cursor-not-allowed disabled:opacity-50 ${
                              isActive
                                ? "border-[#0EA5E9] bg-[#0EA5E9]/20 text-[#DDE2F8]"
                                : "border-[#2A3346] bg-[#191F2F] text-[#BEC8D2] hover:bg-[#242A3A] hover:text-[#DDE2F8]"
                            }`}
                          >
                            {feedbackSubmitting ? "Saving..." : option.label}
                          </button>
                        );
                      })}
                    </div>

                    {feedbackSuccess ? (
                      <p className="text-[11px] font-medium text-[#4ADE80]" role="status">
                        {feedbackSuccess}
                      </p>
                    ) : null}
                    {feedbackError ? (
                      <p className="text-[11px] font-medium text-[#F87171]" role="alert">
                        {feedbackError}
                      </p>
                    ) : null}
                  </div>

                  <div>
                    {getOccurrenceCount(selectedAlert) > 1 ? (
                      <p className="mb-1 text-xs font-medium text-[#88929B]">
                        Initial Trigger Summary (1st occurrence)
                      </p>
                    ) : null}
                    <p className="break-words text-sm leading-relaxed text-[#DDE2F8]">
                      {selectedAlert.description}
                    </p>
                  </div>

                  {/* Core Metadata */}
                  <dl className="ns-panel grid grid-cols-1 gap-3 p-3.5 sm:grid-cols-2">
                    <div className="min-w-0">
                      <dt className="text-[#88929B]">Rule ID</dt>
                      <dd className="mt-0.5 break-all font-mono text-[#DDE2F8]">
                        {selectedAlert.rule_id}
                      </dd>
                    </div>
                    <div className="min-w-0">
                      <dt className="text-[#88929B]">Detection Engine</dt>
                      <dd className="mt-0.5 text-[#DDE2F8]">
                        {selectedAlert.rule_id === "RULE_ML_ANOMALY"
                          ? "ML Classifier (Random Forest)"
                          : "Rule-Based Sliding Window"}
                      </dd>
                    </div>
                    <div className="min-w-0">
                      <dt className="text-[#88929B]">Source IP</dt>
                      <dd className="ns-tabular mt-0.5 break-all font-mono text-[#DDE2F8]">
                        {selectedAlert.source_ip}
                      </dd>
                    </div>
                    <div className="min-w-0">
                      <dt className="text-[#88929B]">Destination IP</dt>
                      <dd className="ns-tabular mt-0.5 break-all font-mono text-[#DDE2F8]">
                        {selectedAlert.destination_ip || "Source-wide"}
                      </dd>
                    </div>
                    <div className="min-w-0">
                      <dt className="text-[#88929B]">Occurrences</dt>
                      <dd className="ns-tabular mt-0.5 flex items-center gap-2 font-mono text-[#DDE2F8]">
                        <OccurrenceBadge count={getOccurrenceCount(selectedAlert)} />
                        <span className="font-sans text-[11px] text-[#BEC8D2]">
                          {getOccurrenceCount(selectedAlert) > 1
                            ? "Aggregated within cooldown window"
                            : "Single detection"}
                        </span>
                      </dd>
                    </div>
                    <div className="min-w-0">
                      <dt className="text-[#88929B]">Created At (Anchor)</dt>
                      <dd className="ns-tabular mt-0.5 font-mono text-[#DDE2F8]">
                        {formatTimestamp(selectedAlert.timestamp)}
                      </dd>
                    </div>
                    <div className="min-w-0">
                      <dt className="text-[#88929B]">First Seen</dt>
                      <dd className="ns-tabular mt-0.5 font-mono text-[#DDE2F8]">
                        {formatTimestamp(selectedAlert.first_seen ?? selectedAlert.timestamp)}
                      </dd>
                    </div>
                    <div className="min-w-0">
                      <dt className="text-[#88929B]">Last Seen</dt>
                      <dd className="ns-tabular mt-0.5 font-mono text-[#DDE2F8]">
                        {formatTimestamp(selectedAlert.last_seen ?? selectedAlert.timestamp)}
                      </dd>
                    </div>
                  </dl>

                  {/* Structured Evidence */}
                  <div>
                    <h4 className="font-display mb-2 text-xs font-medium text-[#88929B]">
                      {getOccurrenceCount(selectedAlert) > 1
                        ? "Latest Occurrence Evidence (at Last Seen)"
                        : "Supporting Evidence"}
                    </h4>
                    {getOccurrenceCount(selectedAlert) > 1 ? (
                      <p className="mb-2 text-[11px] text-[#88929B]">
                        Scalar counts reflect the most recent occurrence at Last Seen;
                        the summary above reflects the initial trigger at First Seen.
                      </p>
                    ) : null}
                    {evidenceEntries.length === 0 ? (
                      <p className="ns-panel p-3 text-[#88929B]">
                        No additional evidence fields recorded.
                      </p>
                    ) : (
                      <dl className="ns-panel grid grid-cols-1 gap-2.5 p-3.5 sm:grid-cols-2">
                        {evidenceEntries.map(([key, val]) => (
                          <div
                            key={key}
                            className="min-w-0 border-b border-[#2A3346]/60 pb-2 last:border-b-0 last:pb-0"
                          >
                            <dt className="text-[11px] text-[#88929B]">
                              {formatEvidenceKey(key)}
                            </dt>
                            <dd className="ns-tabular mt-0.5 break-all font-mono text-xs text-[#DDE2F8]">
                              {formatEvidenceValue(val)}
                            </dd>
                          </div>
                        ))}
                      </dl>
                    )}

                    {periodicSizeContext ? (
                      <div
                        className="ns-panel mt-3 space-y-2.5 p-3.5"
                        aria-label="Periodic size context"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-xs font-semibold text-[#89CEFF]">
                            Periodic Size Context (Informational Only)
                          </span>
                          <span className="rounded border border-[#2A3346] bg-[#191F2F] px-2 py-0.5 font-mono text-[11px] text-[#DDE2F8]">
                            {periodicSizeContext.status === "available"
                              ? "Available"
                              : `Unavailable (${periodicSizeContext.reason || "insufficient_data"})`}
                          </span>
                        </div>

                        {periodicSizeContext.status === "available" ? (
                          <dl className="grid grid-cols-2 gap-2.5 text-xs sm:grid-cols-3">
                            <div>
                              <dt className="text-[11px] text-[#88929B]">
                                Variability Band
                              </dt>
                              <dd className="mt-0.5 font-mono text-[#DDE2F8]">
                                {periodicSizeContext.variability_band || "—"}
                              </dd>
                            </div>
                            <div>
                              <dt className="text-[11px] text-[#88929B]">
                                Samples (Min)
                              </dt>
                              <dd className="ns-tabular mt-0.5 font-mono text-[#DDE2F8]">
                                {formatNumber(periodicSizeContext.sample_count)} (min{" "}
                                {formatNumber(periodicSizeContext.min_samples)})
                              </dd>
                            </div>
                            <div>
                              <dt className="text-[11px] text-[#88929B]">
                                Median Bytes
                              </dt>
                              <dd className="ns-tabular mt-0.5 font-mono text-[#DDE2F8]">
                                {formatNumber(periodicSizeContext.median_bytes)} B
                              </dd>
                            </div>
                            <div>
                              <dt className="text-[11px] text-[#88929B]">
                                MAD Bytes
                              </dt>
                              <dd className="ns-tabular mt-0.5 font-mono text-[#DDE2F8]">
                                {formatNumber(periodicSizeContext.mad_bytes)} B
                              </dd>
                            </div>
                            <div>
                              <dt className="text-[11px] text-[#88929B]">
                                Normalized MAD
                              </dt>
                              <dd className="ns-tabular mt-0.5 font-mono text-[#DDE2F8]">
                                {periodicSizeContext.normalized_mad !== null &&
                                periodicSizeContext.normalized_mad !== undefined
                                  ? Number(periodicSizeContext.normalized_mad).toFixed(4)
                                  : "—"}
                              </dd>
                            </div>
                          </dl>
                        ) : (
                          <p className="text-xs text-[#BEC8D2]">
                            Insufficient periodic flow-size samples (
                            {formatNumber(periodicSizeContext.sample_count)} /{" "}
                            {formatNumber(periodicSizeContext.min_samples)} required).
                          </p>
                        )}

                        <p className="text-[11px] leading-relaxed text-[#88929B]">
                          {periodicSizeContext.note ||
                            "Informational context only; does not alter alert severity or establish benignness or maliciousness."}
                        </p>
                      </div>
                    ) : null}

                    {initialEvidenceEntries.length > 0 ? (
                      <details className="mt-2.5">
                        <summary className="cursor-pointer text-[11px] font-semibold text-[#89CEFF] hover:underline">
                          Initial Trigger Evidence (1st occurrence)
                        </summary>
                        <dl className="ns-panel mt-2 grid grid-cols-1 gap-2.5 p-3.5 sm:grid-cols-2">
                          {initialEvidenceEntries.map(([key, val]) => (
                            <div
                              key={key}
                              className="min-w-0 border-b border-[#2A3346]/60 pb-2 last:border-b-0 last:pb-0"
                            >
                              <dt className="text-[11px] text-[#88929B]">
                                {formatEvidenceKey(key)}
                              </dt>
                              <dd className="ns-tabular mt-0.5 break-all font-mono text-xs text-[#DDE2F8]">
                                {formatEvidenceValue(val)}
                              </dd>
                            </div>
                          ))}
                        </dl>
                      </details>
                    ) : null}

                    <details className="mt-2.5">
                      <summary className="cursor-pointer text-[11px] font-semibold text-[#89CEFF] hover:underline">
                        View raw evidence JSON
                      </summary>
                      <pre className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap break-all rounded-md border border-[#2A3346] bg-[#080E1D] p-3 font-mono text-[11px] text-[#BEC8D2]">
                        {JSON.stringify(selectedAlert.evidence || {}, null, 2)}
                      </pre>
                    </details>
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
