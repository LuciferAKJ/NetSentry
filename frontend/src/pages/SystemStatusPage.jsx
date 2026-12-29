import { Activity, BrainCircuit, Database, RefreshCw, Server } from "lucide-react";
import { formatNumber, formatTimestamp } from "../utils/formatters";
import {
  describeMetadataRecorderStatus,
  describeMlDetectorStatus,
} from "../utils/contractHelpers";
import MonitoringControls from "../components/ui/MonitoringControls";
import StatCard from "../components/ui/StatCard";
import { ErrorBanner } from "../components/ui/StateFeedback";
import { MonitoringStateBadge } from "../components/ui/StatusBadge";
import { isDemoMode } from "../services/api";

function StatePill({ ok, okText, failText, warn = false, neutral = false }) {
  const cls = ok
    ? "border-[#22C55E]/35 bg-[#0F291E] text-[#4ADE80]"
    : neutral
    ? "border-[#2A3346] bg-[#191F2F] text-[#BEC8D2]"
    : warn
    ? "border-[#F59E0B]/35 bg-[#2E200B] text-[#FBBF24]"
    : "border-[#EF4444]/35 bg-[#2D1216] text-[#F87171]";
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-semibold ${cls}`}
    >
      {ok ? okText : failText}
    </span>
  );
}

export default function SystemStatusPage({
  apiConnected,
  healthError,
  status,
  onStatusChange,
  onRefreshStatus,
}) {
  const ml = status?.components?.ml_detector;
  const mlDisplay = describeMlDetectorStatus(ml);
  const persistence = status?.components?.persistence;
  const captureProc = status?.capture_processing;
  const metadataRec = status?.components?.metadata_recording;
  const metadataRecDisplay = describeMetadataRecorderStatus(metadataRec);
  const persistenceAvailable = Boolean(persistence);
  const monitoringState = status?.monitoring_state || "unavailable";
  const threadAlive = Boolean(status?.capture_thread_alive);
  const consumerRunning = Boolean(captureProc?.consumer_running);

  const isInactiveState =
    monitoringState === "stopped" || monitoringState === "idle";
  const captureAccent =
    monitoringState === "running"
      ? "green"
      : monitoringState === "error" || monitoringState === "failed"
      ? "red"
      : monitoringState === "stopping"
      ? "amber"
      : "blue";

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <h2 className="font-display text-lg font-semibold text-[#DDE2F8]">
            System Status &amp; Diagnostics
          </h2>
          <p className="text-xs text-[#BEC8D2] sm:text-sm">
            {isDemoMode()
              ? "Simulated demo environment telemetry using deterministic synthetic fixtures (no live host interfaces, capture, or local SQLite database)."
              : "Independent health and configuration telemetry for the Flask API, Scapy capture runtime, detection engines, and SQLite persistence."}
          </p>
        </div>
        <button
          type="button"
          onClick={onRefreshStatus}
          className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-[#2A3346] bg-[#191F2F] px-3 py-1.5 text-xs font-semibold text-[#DDE2F8] transition hover:bg-[#242A3A] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          Refresh Status
        </button>
      </div>

      <MonitoringControls status={status} onStatusChange={onStatusChange} />

      {healthError ? (
        <ErrorBanner message={healthError} onRetry={onRefreshStatus} />
      ) : null}

      {/* Subsystem Summary Cards */}
      <section aria-label="Subsystem summary">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <StatCard
            title={isDemoMode() ? "Demo Data Adapter" : "Flask REST API"}
            value={apiConnected ? "Healthy" : "Unavailable"}
            subtitle={
              isDemoMode()
                ? "Static synthetic fixture (no local backend)"
                : apiConnected
                ? "127.0.0.1:5000"
                : "Backend unreachable"
            }
            icon={Server}
            accent={apiConnected ? "green" : "red"}
          />
          <StatCard
            title="Packet Capture"
            value={
              monitoringState.charAt(0).toUpperCase() + monitoringState.slice(1)
            }
            subtitle={`Thread: ${threadAlive ? "Alive" : "Inactive"}`}
            icon={Activity}
            accent={captureAccent}
          />
          <StatCard
            title="ML Detector"
            value={mlDisplay.cardValue}
            subtitle={
              ml?.model_name
                ? `${ml.model_name}${ml.model_version ? ` v${ml.model_version}` : ""}`
                : "Rule-based detection active"
            }
            icon={BrainCircuit}
            accent={ml?.model_loaded ? "green" : "amber"}
          />
          <StatCard
            title="SQLite Persistence"
            value={
              persistence?.healthy
                ? "Healthy"
                : persistence?.enabled
                ? "Degraded"
                : "Unavailable"
            }
            subtitle={
              persistenceAvailable
                ? `${formatNumber(persistence.persisted_flow_count)} flows · ${formatNumber(
                    persistence.persisted_alert_count
                  )} alerts`
                : "Status unavailable"
            }
            icon={Database}
            accent={
              persistence?.healthy
                ? "green"
                : persistence?.enabled
                ? "amber"
                : "red"
            }
          />
        </div>
      </section>

      {/* Detailed Diagnostics */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Core Backend & Capture */}
        <section className="ns-card p-5">
          <h3 className="font-display text-sm font-semibold text-[#DDE2F8]">
            Capture &amp; Backend Runtime
          </h3>
          <dl className="mt-4 space-y-3 text-xs">
            <div className="flex items-center justify-between gap-4 border-b border-[#2A3346] pb-2">
              <dt className="text-[#88929B]">Flask API</dt>
              <dd>
                <StatePill
                  ok={apiConnected}
                  okText="Operational"
                  failText="Unavailable"
                />
              </dd>
            </div>
            <div className="flex items-center justify-between gap-4 border-b border-[#2A3346] pb-2">
              <dt className="text-[#88929B]">Monitoring State</dt>
              <dd>
                <MonitoringStateBadge state={monitoringState} />
              </dd>
            </div>
            <div className="flex items-center justify-between gap-4 border-b border-[#2A3346] pb-2">
              <dt className="text-[#88929B]">Capture Thread</dt>
              <dd>
                <StatePill
                  ok={threadAlive}
                  okText="Alive"
                  failText="Inactive"
                  neutral={isInactiveState}
                  warn={!isInactiveState}
                />
              </dd>
            </div>
            <div className="flex items-center justify-between gap-4 border-b border-[#2A3346] pb-2">
              <dt className="text-[#88929B]">Consumer Worker</dt>
              <dd>
                <StatePill
                  ok={consumerRunning}
                  okText="Running"
                  failText={captureProc ? "Inactive" : "Unavailable"}
                  neutral={Boolean(captureProc) && isInactiveState}
                  warn={!captureProc || !isInactiveState}
                />
              </dd>
            </div>
            <div className="flex items-start justify-between gap-4 border-b border-[#2A3346] pb-2">
              <dt className="shrink-0 text-[#88929B]">Capture Interface</dt>
              <dd className="min-w-0 break-all text-right font-mono text-[#DDE2F8]">
                {status?.capture_interface || "—"}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-4 border-b border-[#2A3346] pb-2">
              <dt className="text-[#88929B]">Packets Processed</dt>
              <dd className="ns-tabular font-mono text-[#DDE2F8]">
                {formatNumber(status?.packets_processed)}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-4 border-b border-[#2A3346] pb-2">
              <dt className="text-[#88929B]">Last Started</dt>
              <dd className="ns-tabular font-mono text-[#BEC8D2]">
                {formatTimestamp(status?.started_at)}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-4">
              <dt className="text-[#88929B]">Last Stopped</dt>
              <dd className="ns-tabular font-mono text-[#BEC8D2]">
                {formatTimestamp(status?.stopped_at)}
              </dd>
            </div>
          </dl>
          {status?.last_error ? (
            <div className="mt-4">
              <ErrorBanner message={`Capture Error: ${status.last_error}`} />
            </div>
          ) : null}
        </section>

        {/* Analysis & Detection Subsystems */}
        <section className="ns-card p-5">
          <h3 className="font-display text-sm font-semibold text-[#DDE2F8]">
            Analysis &amp; Detection Engines
          </h3>
          <dl className="mt-4 space-y-3 text-xs">
            <div className="flex items-center justify-between gap-4 border-b border-[#2A3346] pb-2">
              <dt className="text-[#88929B]">Traffic Analyzer</dt>
              <dd>
                <StatePill
                  ok={Boolean(status?.components?.traffic_analyzer)}
                  okText="Operational"
                  failText="Unavailable"
                />
              </dd>
            </div>
            <div className="flex items-center justify-between gap-4 border-b border-[#2A3346] pb-2">
              <dt className="text-[#88929B]">Rule-Based IDS Engine</dt>
              <dd>
                <StatePill
                  ok={Boolean(status?.components?.rule_engine)}
                  okText="Operational"
                  failText="Unavailable"
                />
              </dd>
            </div>
            <div className="flex items-center justify-between gap-4 border-b border-[#2A3346] pb-2">
              <dt className="text-[#88929B]">ML Detector</dt>
              <dd>
                <StatePill
                  ok={mlDisplay.pillOk}
                  okText={mlDisplay.pillText}
                  failText={mlDisplay.pillText}
                  neutral={mlDisplay.pillNeutral}
                  warn={mlDisplay.pillWarn}
                />
              </dd>
            </div>
            <div className="flex items-center justify-between gap-4 border-b border-[#2A3346] pb-2">
              <dt className="text-[#88929B]">Model Loaded</dt>
              <dd>
                <StatePill
                  ok={Boolean(ml?.model_loaded)}
                  okText={ml?.model_name ? `${ml.model_name}` : "Loaded"}
                  failText="Model Not Loaded"
                  warn
                />
              </dd>
            </div>
            <div className="flex items-center justify-between gap-4 border-b border-[#2A3346] pb-2">
              <dt className="text-[#88929B]">Model Version</dt>
              <dd className="font-mono text-[#BEC8D2]">
                {ml?.model_version || "—"}
              </dd>
            </div>
            <div className="flex items-start justify-between gap-4">
              <dt className="shrink-0 text-[#88929B]">ML Status Detail</dt>
              <dd className="min-w-0 break-words text-right text-[#BEC8D2]">
                {ml?.status || "Unavailable"}
              </dd>
            </div>
          </dl>
        </section>

        {/* SQLite Persistence */}
        <section className="ns-card p-5 lg:col-span-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="font-display text-sm font-semibold text-[#DDE2F8]">
              SQLite Persistence &amp; Session State
            </h3>
            <span className="font-mono text-[11px] text-[#88929B]">
              Session:{" "}
              <span className="text-[#DDE2F8]">
                {persistence?.current_session_id || "None active"}
              </span>
            </span>
          </div>

          <dl className="mt-4 grid grid-cols-1 gap-x-8 gap-y-3 text-xs sm:grid-cols-3">
            <div className="flex items-center justify-between gap-4 border-b border-[#2A3346] pb-2 sm:border-b-0 sm:pb-0">
              <dt className="text-[#88929B]">Persistence</dt>
              <dd>
                <StatePill
                  ok={Boolean(persistence?.enabled)}
                  okText="Enabled"
                  failText={persistenceAvailable ? "Disabled" : "Unavailable"}
                  warn={!persistenceAvailable}
                />
              </dd>
            </div>
            <div className="flex items-center justify-between gap-4 border-b border-[#2A3346] pb-2 sm:border-b-0 sm:pb-0">
              <dt className="text-[#88929B]">Database Schema</dt>
              <dd>
                <StatePill
                  ok={Boolean(persistence?.initialized)}
                  okText="Initialized"
                  failText={
                    persistenceAvailable ? "Not Initialized" : "Unavailable"
                  }
                  warn={!persistenceAvailable}
                />
              </dd>
            </div>
            <div className="flex items-center justify-between gap-4">
              <dt className="text-[#88929B]">Database Health</dt>
              <dd>
                <StatePill
                  ok={Boolean(persistence?.healthy)}
                  okText="Healthy"
                  failText={
                    persistence?.enabled ? "Degraded" : "Unavailable"
                  }
                  warn={!persistenceAvailable || !persistence?.enabled}
                />
              </dd>
            </div>
          </dl>

          <dl className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="ns-panel p-3">
              <dt className="text-[11px] text-[#88929B]">Persisted Alerts</dt>
              <dd className="ns-tabular mt-1 font-mono text-base font-semibold text-[#DDE2F8]">
                {persistence?.persisted_alert_count !== undefined
                  ? formatNumber(persistence.persisted_alert_count)
                  : "—"}
              </dd>
            </div>
            <div className="ns-panel p-3">
              <dt className="text-[11px] text-[#88929B]">Persisted Flows</dt>
              <dd className="ns-tabular mt-1 font-mono text-base font-semibold text-[#DDE2F8]">
                {persistence?.persisted_flow_count !== undefined
                  ? formatNumber(persistence.persisted_flow_count)
                  : "—"}
              </dd>
            </div>
            <div className="ns-panel p-3">
              <dt className="text-[11px] text-[#88929B]">Pending Flows</dt>
              <dd className="ns-tabular mt-1 font-mono text-base font-semibold text-[#DDE2F8]">
                {persistence?.pending_flow_count !== undefined
                  ? formatNumber(persistence.pending_flow_count)
                  : "—"}
              </dd>
            </div>
            <div className="ns-panel p-3">
              <dt className="text-[11px] text-[#88929B]">Persistence Errors</dt>
              <dd
                className={`ns-tabular mt-1 font-mono text-base font-semibold ${
                  (persistence?.error_count ?? 0) > 0
                    ? "text-[#F87171]"
                    : "text-[#DDE2F8]"
                }`}
              >
                {persistence?.error_count !== undefined
                  ? formatNumber(persistence.error_count)
                  : "—"}
              </dd>
            </div>
          </dl>

          {persistence?.last_error ? (
            <div className="mt-4">
              <ErrorBanner
                message={`Persistence Error: ${persistence.last_error}`}
              />
            </div>
          ) : null}
        </section>

        {/* Capture Queue & Backpressure Telemetry */}
        <section className="ns-card p-5 lg:col-span-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="font-display text-sm font-semibold text-[#DDE2F8]">
              Capture Queue &amp; Backpressure Telemetry
            </h3>
            <StatePill
              ok={consumerRunning}
              okText="Consumer Active"
              failText={captureProc ? "Consumer Stopped" : "Unavailable"}
              neutral={Boolean(captureProc) && monitoringState === "stopped"}
              warn={!captureProc || monitoringState !== "stopped"}
            />
          </div>

          <dl className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="ns-panel p-3">
              <dt className="text-[11px] text-[#88929B]">Packets Received</dt>
              <dd className="ns-tabular mt-1 font-mono text-base font-semibold text-[#DDE2F8]">
                {captureProc?.packets_received !== undefined
                  ? formatNumber(captureProc.packets_received)
                  : "—"}
              </dd>
            </div>
            <div className="ns-panel p-3">
              <dt className="text-[11px] text-[#88929B]">Packets Enqueued</dt>
              <dd className="ns-tabular mt-1 font-mono text-base font-semibold text-[#DDE2F8]">
                {captureProc?.packets_enqueued !== undefined
                  ? formatNumber(captureProc.packets_enqueued)
                  : "—"}
              </dd>
            </div>
            <div className="ns-panel p-3">
              <dt className="text-[11px] text-[#88929B]">Queue Depth / Cap</dt>
              <dd className="ns-tabular mt-1 font-mono text-base font-semibold text-[#DDE2F8]">
                {captureProc
                  ? `${formatNumber(captureProc.queue_depth)} / ${formatNumber(
                      captureProc.queue_capacity
                    )}`
                  : "—"}
              </dd>
            </div>
            <div className="ns-panel p-3">
              <dt className="text-[11px] text-[#88929B]">High Watermark</dt>
              <dd className="ns-tabular mt-1 font-mono text-base font-semibold text-[#DDE2F8]">
                {captureProc?.queue_high_watermark !== undefined
                  ? formatNumber(captureProc.queue_high_watermark)
                  : "—"}
              </dd>
            </div>
            <div className="ns-panel p-3">
              <dt className="text-[11px] text-[#88929B]">
                Dropped (Queue Full)
              </dt>
              <dd
                className={`ns-tabular mt-1 font-mono text-base font-semibold ${
                  (captureProc?.packets_dropped_queue_full ?? 0) > 0
                    ? "text-[#FBBF24]"
                    : "text-[#DDE2F8]"
                }`}
              >
                {captureProc?.packets_dropped_queue_full !== undefined
                  ? formatNumber(captureProc.packets_dropped_queue_full)
                  : "—"}
              </dd>
            </div>
            <div className="ns-panel p-3">
              <dt className="text-[11px] text-[#88929B]">Processing Errors</dt>
              <dd
                className={`ns-tabular mt-1 font-mono text-base font-semibold ${
                  (captureProc?.processing_errors ?? 0) > 0
                    ? "text-[#F87171]"
                    : "text-[#DDE2F8]"
                }`}
              >
                {captureProc?.processing_errors !== undefined
                  ? formatNumber(captureProc.processing_errors)
                  : "—"}
              </dd>
            </div>
            <div className="ns-panel p-3">
              <dt className="text-[11px] text-[#88929B]">
                Discarded (Shutdown)
              </dt>
              <dd
                className={`ns-tabular mt-1 font-mono text-base font-semibold ${
                  (captureProc?.packets_discarded_shutdown ?? 0) > 0
                    ? "text-[#FBBF24]"
                    : "text-[#DDE2F8]"
                }`}
              >
                {captureProc?.packets_discarded_shutdown !== undefined
                  ? formatNumber(captureProc.packets_discarded_shutdown)
                  : "—"}
              </dd>
            </div>
            <div className="ns-panel p-3">
              <dt className="text-[11px] text-[#88929B]">Processed (Session)</dt>
              <dd className="ns-tabular mt-1 font-mono text-base font-semibold text-[#DDE2F8]">
                {captureProc?.packets_processed !== undefined
                  ? formatNumber(captureProc.packets_processed)
                  : "—"}
              </dd>
            </div>
            <div className="ns-panel p-3">
              <dt className="text-[11px] text-[#88929B]">
                Drain Timeout (Sec)
              </dt>
              <dd className="ns-tabular mt-1 font-mono text-base font-semibold text-[#DDE2F8]">
                {captureProc?.drain_timeout_seconds !== undefined
                  ? Number(captureProc.drain_timeout_seconds).toFixed(1)
                  : "—"}
              </dd>
            </div>
            <div className="ns-panel p-3">
              <dt className="text-[11px] text-[#88929B]">
                Consumer Drain Status
              </dt>
              <dd className="mt-1">
                {captureProc?.consumer_drain_timed_out === undefined ? (
                  <span className="font-mono text-base font-semibold text-[#DDE2F8]">
                    —
                  </span>
                ) : (
                  <StatePill
                    ok={!captureProc.consumer_drain_timed_out}
                    okText="Clean Drain"
                    failText="Timed Out"
                    warn
                  />
                )}
              </dd>
            </div>
          </dl>

          {captureProc?.consumer_drain_timed_out ? (
            <div className="mt-4">
              <ErrorBanner message="Consumer drain timed out during shutdown; remaining queued metadata was discarded." />
            </div>
          ) : null}

          <p className="mt-3 text-[11px] leading-relaxed text-[#88929B]">
            Queue-full drops count metadata records rejected when the bounded
            application queue reaches capacity. They do not measure unsupported
            non-IP frames or OS/Npcap kernel ring-buffer drops.
          </p>
        </section>

        {/* Opt-In Metadata Recording Status */}
        <section className="ns-card p-5 lg:col-span-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="font-display text-sm font-semibold text-[#DDE2F8]">
              Metadata-Only JSONL Recording (Opt-In)
            </h3>
            <StatePill
              ok={metadataRecDisplay.pillOk}
              okText={metadataRecDisplay.pillText}
              failText={metadataRecDisplay.pillText}
              neutral={metadataRecDisplay.pillNeutral}
              warn={metadataRecDisplay.pillWarn}
            />
          </div>

          <dl className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="ns-panel p-3">
              <dt className="text-[11px] text-[#88929B]">Recorder State</dt>
              <dd className="mt-1 font-mono text-sm font-semibold text-[#DDE2F8]">
                {metadataRecDisplay.stateText}
              </dd>
            </div>
            <div className="ns-panel p-3">
              <dt className="text-[11px] text-[#88929B]">Session ID</dt>
              <dd className="mt-1 truncate font-mono text-xs font-semibold text-[#DDE2F8]">
                {metadataRec?.session_id || "—"}
              </dd>
            </div>
            <div className="ns-panel p-3">
              <dt className="text-[11px] text-[#88929B]">Records Written</dt>
              <dd className="ns-tabular mt-1 font-mono text-base font-semibold text-[#DDE2F8]">
                {formatNumber(metadataRec?.records_written)}
              </dd>
            </div>
            <div className="ns-panel p-3">
              <dt className="text-[11px] text-[#88929B]">Bytes Written</dt>
              <dd className="ns-tabular mt-1 font-mono text-base font-semibold text-[#DDE2F8]">
                {formatNumber(metadataRec?.bytes_written)}
              </dd>
            </div>
          </dl>

          {metadataRec?.last_error ? (
            <div className="mt-4">
              <ErrorBanner message={`Recorder Error: ${metadataRec.last_error}`} />
            </div>
          ) : null}
        </section>
      </div>
    </div>
  );
}
