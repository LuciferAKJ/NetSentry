import { useCallback, useEffect, useRef, useState } from "react";
import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Info,
  Play,
  RefreshCw,
  Square,
  X,
} from "lucide-react";
import {
  fetchInterfaces,
  isDemoMode,
  startMonitoring,
  stopMonitoring,
} from "../../services/api";
import ConfirmDialog from "./ConfirmDialog";
import { ErrorBanner } from "./StateFeedback";
import { MonitoringStateBadge } from "./StatusBadge";

function formatInterfaceLabel(iface) {
  const namePart = iface.adapter_name
    ? `${iface.name} — ${iface.adapter_name}`
    : iface.name;
  const statusPart =
    iface.connection_status === "connected"
      ? "Connected"
      : iface.connection_status === "disconnected"
      ? "Disconnected"
      : "Status unknown";
  const kindPart =
    iface.adapter_kind === "physical"
      ? iface.media_type === "wifi"
        ? "Wi-Fi"
        : iface.media_type === "ethernet"
        ? "Ethernet"
        : "Physical"
      : iface.adapter_kind === "virtual"
      ? "Virtual"
      : iface.adapter_kind === "loopback"
      ? "Loopback"
      : "Unknown type";
  const recTag = iface.is_recommended ? " · Recommended" : "";
  return `${namePart} (${kindPart}, ${statusPart}${recTag})`;
}

export default function MonitoringControls({ status, onStatusChange }) {
  const [discovery, setDiscovery] = useState(null);
  const [loadingInterfaces, setLoadingInterfaces] = useState(true);
  const [discoveryError, setDiscoveryError] = useState("");
  const [selectedId, setSelectedId] = useState(
    status?.capture_interface || ""
  );
  const userSelectedRef = useRef(false);
  const [showDetails, setShowDetails] = useState(false);

  const [confirmAction, setConfirmAction] = useState(null);
  const [pendingAction, setPendingAction] = useState(null);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState("");
  const [actionSuccess, setActionSuccess] = useState("");

  const demoMode = isDemoMode();
  const loadInterfaces = useCallback(async (signal) => {
    if (demoMode) {
      setLoadingInterfaces(false);
      setDiscovery({ interfaces: [], recommended_interface: null });
      return;
    }
    setLoadingInterfaces(true);
    setDiscoveryError("");
    try {
      const data = await fetchInterfaces(signal);
      setDiscovery(data);
      if (!userSelectedRef.current) {
        if (status?.monitoring_state === "running" && status?.capture_interface) {
          setSelectedId(status.capture_interface);
        } else if (data?.recommended_interface_id) {
          setSelectedId(data.recommended_interface_id);
        } else {
          setSelectedId("");
        }
      }
    } catch (err) {
      if (err.name !== "AbortError") {
        setDiscoveryError(
          err.message ||
            "Unable to discover network interfaces. Verify the backend is running and click Refresh Interfaces."
        );
      }
    } finally {
      setLoadingInterfaces(false);
    }
  }, [status?.monitoring_state, status?.capture_interface]);

  useEffect(() => {
    const controller = new AbortController();
    loadInterfaces(controller.signal);
    return () => controller.abort();
  }, [loadInterfaces]);

  useEffect(() => {
    if (
      status?.monitoring_state === "running" &&
      status?.capture_interface &&
      !userSelectedRef.current
    ) {
      setSelectedId(status.capture_interface);
    }
  }, [status?.monitoring_state, status?.capture_interface]);

  const interfaces = discovery?.interfaces || [];
  const selectedInterface = interfaces.find((item) => item.id === selectedId);
  const friendlySelectedName = selectedInterface
    ? selectedInterface.adapter_name
      ? `${selectedInterface.name} (${selectedInterface.adapter_name})`
      : selectedInterface.name
    : selectedId;

  const backendState = status?.monitoring_state || "stopped";
  const monitoringState =
    busy && pendingAction === "start" && backendState !== "running"
      ? "starting"
      : busy && pendingAction === "stop" && backendState !== "stopped"
      ? "stopping"
      : backendState;
  const isRunning = backendState === "running";
  const isTransitioning =
    backendState === "starting" ||
    backendState === "stopping" ||
    busy;
  const hasValidSelection = Boolean(selectedId && !discoveryError);

  async function handleConfirmedAction() {
    if (busy || !confirmAction) return;
    const action = confirmAction;
    setConfirmAction(null);
    setBusy(true);
    setPendingAction(action);
    setActionError("");
    setActionSuccess("");
    try {
      const updated =
        action === "start"
          ? await startMonitoring(selectedId)
          : await stopMonitoring();
      onStatusChange?.(updated);
      if (action === "start") {
        if (updated?.monitoring_state === "running") {
          setActionSuccess(
            `Monitoring started on ${friendlySelectedName || "the selected interface"}.`
          );
        } else if (updated?.monitoring_state === "starting") {
          setActionSuccess("Monitoring startup is in progress...");
        } else if (updated?.last_error) {
          setActionError(updated.last_error);
        }
      } else {
        setActionSuccess(
          "Monitoring stopped and completed flows flushed to storage."
        );
      }
    } catch (err) {
      if (err?.code === "REQUEST_TIMEOUT") {
        setActionError(
          action === "start"
            ? "Start request timed out while capture initializes. Check Monitoring Status before retrying."
            : "Stop request timed out while draining queued metadata. Check Monitoring Status."
        );
      } else {
        setActionError(err.message || "Monitoring operation failed.");
      }
    } finally {
      setBusy(false);
      setPendingAction(null);
    }
  }

  if (demoMode) {
    return (
      <div className="ns-card p-4" aria-label="Read-only demo monitoring controls">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-semibold text-[#DDE2F8]">
                Monitoring Controls (Read-Only Demo)
              </span>
              <MonitoringStateBadge state={status?.monitoring_state || "stopped"} />
            </div>
            <p className="text-xs text-[#BEC8D2]">
              Start/stop monitoring and live interface selection are disabled in
              read-only browser demo mode.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled
              className="inline-flex cursor-not-allowed items-center gap-2 rounded-md bg-[#22C55E] px-3 py-1.5 text-xs font-semibold text-[#052E16] opacity-40"
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              Start Monitoring
            </button>
            <button
              type="button"
              disabled
              className="inline-flex cursor-not-allowed items-center gap-2 rounded-md border border-[#2A3346] bg-[#191F2F] px-3 py-1.5 text-xs font-semibold text-[#DDE2F8] opacity-40"
            >
              <Square className="h-3.5 w-3.5" aria-hidden="true" />
              Stop Monitoring
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="ns-card p-4">
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div className="min-w-0 flex-1 space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2.5">
              <label
                htmlFor="capture-interface-select"
                className="text-xs font-medium text-[#88929B]"
              >
                Capture Interface
              </label>
              <MonitoringStateBadge state={monitoringState} />
            </div>

            <button
              type="button"
              disabled={loadingInterfaces || isRunning || isTransitioning}
              onClick={() => loadInterfaces()}
              className="inline-flex items-center gap-1.5 rounded border border-[#2A3346] bg-[#191F2F] px-2.5 py-1 text-[11px] font-semibold text-[#DDE2F8] transition hover:bg-[#242A3A] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9] disabled:cursor-not-allowed disabled:opacity-40"
            >
              <RefreshCw
                className={`h-3 w-3 ${loadingInterfaces ? "animate-spin text-[#89CEFF]" : ""}`}
                aria-hidden="true"
              />
              Refresh Interfaces
            </button>
          </div>

          <select
            id="capture-interface-select"
            aria-label="Network capture interface"
            value={selectedId}
            disabled={loadingInterfaces || isRunning || isTransitioning || interfaces.length === 0}
            onChange={(e) => {
              userSelectedRef.current = true;
              setSelectedId(e.target.value);
            }}
            className="w-full min-w-0 rounded-md border border-[#2A3346] bg-[#080E1D] px-3 py-2 text-xs text-[#DDE2F8] transition focus:border-[#0EA5E9] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9] disabled:cursor-not-allowed disabled:opacity-60"
          >
            {loadingInterfaces ? (
              <option value="">Discovering network interfaces...</option>
            ) : interfaces.length === 0 ? (
              <option value="">No network interfaces detected</option>
            ) : (
              <>
                <option value="">Select an authorized network interface...</option>
                {interfaces.map((iface) => (
                  <option key={iface.id} value={iface.id}>
                    {formatInterfaceLabel(iface)}
                  </option>
                ))}
              </>
            )}
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            disabled={!hasValidSelection || isRunning || isTransitioning}
            onClick={() => {
              setActionError("");
              setActionSuccess("");
              setConfirmAction("start");
            }}
            className="inline-flex items-center gap-2 rounded-md bg-[#22C55E] px-4 py-2 text-sm font-semibold text-[#052E16] transition hover:bg-[#4ADE80] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9] disabled:cursor-not-allowed disabled:opacity-40"
          >
            <Play className="h-4 w-4" aria-hidden="true" />
            {monitoringState === "starting" ? "Starting..." : "Start Monitoring"}
          </button>
          <button
            type="button"
            disabled={!isRunning || isTransitioning}
            onClick={() => {
              setActionError("");
              setActionSuccess("");
              setConfirmAction("stop");
            }}
            className="inline-flex items-center gap-2 rounded-md bg-[#EF4444] px-4 py-2 text-sm font-semibold text-white transition hover:bg-[#DC2626] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9] disabled:cursor-not-allowed disabled:opacity-40"
          >
            <Square className="h-4 w-4" aria-hidden="true" />
            {monitoringState === "stopping" ? "Stopping..." : "Stop Monitoring"}
          </button>
        </div>
      </div>

      {/* Discovery guidance / status */}
      {!loadingInterfaces && !discoveryError && discovery ? (
        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div
            className={`flex min-w-0 items-center gap-2 ${
              discovery.selection_mode === "manual_required"
                ? "text-[#FBBF24]"
                : "text-[#BEC8D2]"
            }`}
          >
            <Info className="h-3.5 w-3.5 shrink-0 text-[#0EA5E9]" aria-hidden="true" />
            <span className="min-w-0 break-words">
              {discovery.recommendation_message}
            </span>
          </div>

          {selectedInterface ? (
            <button
              type="button"
              aria-expanded={showDetails}
              onClick={() => setShowDetails((prev) => !prev)}
              className="inline-flex shrink-0 items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-semibold text-[#89CEFF] transition hover:bg-[#191F2F] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
            >
              {showDetails ? (
                <>
                  Hide technical details
                  <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                </>
              ) : (
                <>
                  Technical details
                  <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                </>
              )}
            </button>
          ) : null}
        </div>
      ) : null}

      {showDetails && selectedInterface ? (
        <div className="ns-panel mt-2.5 grid grid-cols-1 gap-2 p-3 text-[11px] text-[#DDE2F8] sm:grid-cols-2">
          <div className="min-w-0">
            <span className="text-[#88929B]">Adapter Type: </span>
            <span className="capitalize">
              {selectedInterface.adapter_kind} ({selectedInterface.media_type})
            </span>
          </div>
          <div className="min-w-0">
            <span className="text-[#88929B]">Connection: </span>
            <span className="capitalize">{selectedInterface.connection_status}</span>
          </div>
          <div className="min-w-0 sm:col-span-2">
            <span className="text-[#88929B]">IPv4: </span>
            <span className="ns-tabular break-all font-mono">
              {selectedInterface.ipv4_addresses?.length
                ? selectedInterface.ipv4_addresses.join(", ")
                : "—"}
            </span>
          </div>
          <div className="min-w-0 sm:col-span-2">
            <span className="text-[#88929B]">Driver Identifier: </span>
            <span className="break-all font-mono text-[#BEC8D2]">
              {selectedInterface.id}
            </span>
          </div>
        </div>
      ) : null}

      {discoveryError ? (
        <div className="mt-3">
          <ErrorBanner message={discoveryError} onRetry={() => loadInterfaces()} />
        </div>
      ) : null}

      {actionSuccess ? (
        <div
          role="status"
          className="mt-3 flex items-center justify-between gap-3 rounded-lg border border-[#22C55E]/35 bg-[#0F291E] px-4 py-2.5 text-sm text-[#4ADE80]"
        >
          <div className="flex items-center gap-2.5">
            <CheckCircle2
              className="h-4 w-4 shrink-0 text-[#22C55E]"
              aria-hidden="true"
            />
            <span>{actionSuccess}</span>
          </div>
          <button
            type="button"
            aria-label="Dismiss notification"
            onClick={() => setActionSuccess("")}
            className="rounded p-1 text-[#4ADE80]/80 hover:bg-[#22C55E]/15 hover:text-[#4ADE80] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      ) : null}

      {actionError ? (
        <div className="mt-3">
          <ErrorBanner message={actionError} />
        </div>
      ) : null}

      <ConfirmDialog
        open={confirmAction !== null}
        title={
          confirmAction === "start"
            ? "Start Live Packet Capture?"
            : "Stop Live Packet Capture?"
        }
        message={
          confirmAction === "start"
            ? `NetSentry will capture packet metadata only (no payloads) on ${friendlySelectedName}.`
            : "This will stop background packet capture and clean up the capture thread."
        }
        confirmLabel={confirmAction === "start" ? "Start Capture" : "Stop Capture"}
        confirmVariant={confirmAction === "stop" ? "danger" : "primary"}
        busy={busy}
        onConfirm={handleConfirmedAction}
        onCancel={() => setConfirmAction(null)}
      />
    </div>
  );
}
