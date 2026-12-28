export function formatNumber(value) {
  if (value === null || value === undefined || value === "") {
    return "—";
  }
  const num = Number(value);
  if (!Number.isFinite(num)) {
    return "—";
  }
  return num.toLocaleString();
}

export function formatBytes(bytes) {
  if (bytes === null || bytes === undefined || bytes === "") return "—";
  const num = Number(bytes);
  if (!Number.isFinite(num) || num < 0) return "—";
  if (num === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const idx = Math.min(Math.floor(Math.log(num) / Math.log(1024)), units.length - 1);
  const scaled = num / 1024 ** idx;
  return `${scaled.toFixed(idx === 0 ? 0 : 2)} ${units[idx]}`;
}

export function formatDuration(seconds) {
  if (seconds === null || seconds === undefined || seconds === "") return "—";
  const num = Number(seconds);
  if (!Number.isFinite(num) || num < 0) return "—";
  if (num < 60) return `${num.toFixed(2)}s`;
  const mins = Math.floor(num / 60);
  const rem = (num % 60).toFixed(1);
  return `${mins}m ${rem}s`;
}

export function formatTimestamp(epochSeconds) {
  const num = Number(epochSeconds);
  if (!Number.isFinite(num) || num <= 0) return "—";
  return new Date(num * 1000).toLocaleString();
}

export function formatShortTime(epochSeconds) {
  const num = Number(epochSeconds);
  if (!Number.isFinite(num) || num <= 0) return "";
  return new Date(num * 1000).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}
