import { AlertTriangle, Inbox } from "lucide-react";

export function LoadingSkeleton({ rows = 4 }) {
  return (
    <div className="space-y-3" aria-busy="true" aria-label="Loading data">
      {Array.from({ length: rows }).map((_, idx) => (
        <div
          key={idx}
          className="h-10 w-full rounded-md border border-[#2A3346]/60 bg-[#191F2F]/80"
        />
      ))}
    </div>
  );
}

export function ErrorBanner({ message, onRetry }) {
  if (!message) return null;
  return (
    <div
      role="alert"
      aria-live="assertive"
      className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#EF4444]/35 bg-[#2D1216] px-4 py-3 text-sm text-[#FCA5A5]"
    >
      <div className="flex min-w-0 items-center gap-2.5">
        <AlertTriangle
          className="h-4 w-4 shrink-0 text-[#EF4444]"
          aria-hidden="true"
        />
        <span className="min-w-0 break-words">{message}</span>
      </div>
      {onRetry ? (
        <button
          type="button"
          onClick={onRetry}
          className="shrink-0 rounded border border-[#EF4444]/40 bg-[#EF4444]/15 px-3 py-1 text-xs font-semibold text-[#FECACA] transition hover:bg-[#EF4444]/25 focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
        >
          Retry
        </button>
      ) : null}
    </div>
  );
}

export function EmptyState({ title, description }) {
  return (
    <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-[#2A3346] bg-[#191F2F]/60 px-6 py-10 text-center">
      <Inbox className="h-8 w-8 text-[#88929B]" aria-hidden="true" />
      <p className="mt-3 text-sm font-semibold text-[#DDE2F8]">{title}</p>
      {description ? (
        <p className="mt-1 max-w-md text-xs text-[#BEC8D2]">{description}</p>
      ) : null}
    </div>
  );
}
