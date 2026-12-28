const SEVERITY_STYLES = {
  CRITICAL: "border-[#EF4444]/40 bg-[#2D1216] text-[#F87171]",
  HIGH: "border-[#EF4444]/30 bg-[#2D1216]/80 text-[#FCA5A5]",
  MEDIUM: "border-[#F59E0B]/40 bg-[#2E200B] text-[#FBBF24]",
  LOW: "border-[#0EA5E9]/35 bg-[#0EA5E9]/15 text-[#89CEFF]",
};

const STATUS_STYLES = {
  OPEN: "border-[#EF4444]/35 bg-[#2D1216] text-[#F87171]",
  ACKNOWLEDGED: "border-[#F59E0B]/35 bg-[#2E200B] text-[#FBBF24]",
  RESOLVED: "border-[#22C55E]/35 bg-[#0F291E] text-[#4ADE80]",
};

const FEEDBACK_META = {
  UNREVIEWED: {
    label: "Unreviewed",
    cls: "border-[#2A3346] bg-[#191F2F] text-[#BEC8D2]",
  },
  CONFIRMED_SUSPICIOUS: {
    label: "Confirmed",
    cls: "border-[#F59E0B]/35 bg-[#2E200B] text-[#FBBF24]",
  },
  BENIGN_FALSE_POSITIVE: {
    label: "False Positive",
    cls: "border-[#0EA5E9]/35 bg-[#0EA5E9]/15 text-[#89CEFF]",
  },
  UNCERTAIN: {
    label: "Uncertain",
    cls: "border-[#A855F7]/35 bg-[#231538] text-[#D8B4FE]",
  },
};

const MONITORING_STYLES = {
  starting: "border-[#0EA5E9]/35 bg-[#0EA5E9]/15 text-[#89CEFF]",
  running: "border-[#22C55E]/35 bg-[#0F291E] text-[#4ADE80]",
  stopping: "border-[#F59E0B]/35 bg-[#2E200B] text-[#FBBF24]",
  stopped: "border-[#2A3346] bg-[#191F2F] text-[#BEC8D2]",
  idle: "border-[#2A3346] bg-[#191F2F] text-[#BEC8D2]",
  error: "border-[#EF4444]/35 bg-[#2D1216] text-[#F87171]",
  failed: "border-[#EF4444]/35 bg-[#2D1216] text-[#F87171]",
};

const CONFIDENCE_STYLES = {
  HIGH: "border-[#F59E0B]/40 bg-[#2E200B] text-[#FBBF24]",
  MEDIUM: "border-[#0EA5E9]/35 bg-[#0EA5E9]/15 text-[#89CEFF]",
  LOW: "border-[#2A3346] bg-[#191F2F] text-[#BEC8D2]",
};

export function SeverityBadge({ severity }) {
  const key = String(severity || "LOW").toUpperCase();
  const cls = SEVERITY_STYLES[key] || SEVERITY_STYLES.LOW;
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${cls}`}
    >
      {key}
    </span>
  );
}

export function AlertStatusBadge({ status }) {
  const key = String(status || "OPEN").toUpperCase();
  const cls = STATUS_STYLES[key] || STATUS_STYLES.OPEN;
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${cls}`}
    >
      {key}
    </span>
  );
}

export function FeedbackBadge({ feedback }) {
  const key = String(feedback || "UNREVIEWED").toUpperCase();
  const meta = FEEDBACK_META[key] || FEEDBACK_META.UNREVIEWED;
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-semibold tracking-wide ${meta.cls}`}
    >
      {meta.label}
    </span>
  );
}

export function ConfidenceBadge({ confidence }) {
  const key = String(confidence || "MEDIUM").toUpperCase();
  const cls = CONFIDENCE_STYLES[key] || CONFIDENCE_STYLES.MEDIUM;
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${cls}`}
    >
      {key}
    </span>
  );
}

export function ClassificationBadge({ ruleId }) {
  const isMl = ruleId === "RULE_ML_ANOMALY";
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[11px] font-semibold ${
        isMl
          ? "border-[#0EA5E9]/35 bg-[#0EA5E9]/15 text-[#89CEFF]"
          : "border-[#F59E0B]/35 bg-[#2E200B] text-[#FBBF24]"
      }`}
    >
      <span
        className={`h-1.5 w-1.5 rounded-full ${
          isMl ? "bg-[#0EA5E9]" : "bg-[#F59E0B]"
        }`}
        aria-hidden="true"
      />
      {isMl ? "Suspicious Indicator (ML)" : "Suspicious Indicator"}
    </span>
  );
}

export function MonitoringStateBadge({ state }) {
  const key = String(state || "stopped").toLowerCase();
  const cls = MONITORING_STYLES[key] || MONITORING_STYLES.stopped;
  const dotCls =
    key === "running"
      ? "bg-[#22C55E]"
      : key === "starting"
      ? "bg-[#0EA5E9]"
      : key === "error" || key === "failed"
      ? "bg-[#EF4444]"
      : key === "stopping"
      ? "bg-[#F59E0B]"
      : "bg-[#88929B]";
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold capitalize ${cls}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${dotCls}`} aria-hidden="true" />
      {key}
    </span>
  );
}
