import { useEffect, useRef } from "react";

export default function ConfirmDialog({
  open,
  title,
  message,
  confirmLabel = "Confirm",
  confirmVariant = "primary",
  busy = false,
  onConfirm,
  onCancel,
}) {
  const cancelButtonRef = useRef(null);
  const previousFocusRef = useRef(null);

  useEffect(() => {
    if (!open) return undefined;
    previousFocusRef.current = document.activeElement;
    cancelButtonRef.current?.focus();

    function handleKeyDown(event) {
      if (event.key === "Escape" && !busy) {
        event.preventDefault();
        onCancel?.();
      }
    }

    window.addEventListener("keydown", handleKeyDown);
    return () => {
      window.removeEventListener("keydown", handleKeyDown);
      const opener = previousFocusRef.current;
      if (opener && typeof opener.focus === "function") {
        requestAnimationFrame(() => opener.focus());
      }
    };
  }, [open, busy, onCancel]);

  if (!open) return null;

  const confirmCls =
    confirmVariant === "danger"
      ? "bg-[#EF4444] text-white hover:bg-[#DC2626]"
      : "bg-[#0EA5E9] text-[#001E2F] hover:bg-[#38BDF8]";

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#080E1D]/80 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-dialog-title"
      aria-describedby="confirm-dialog-message"
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) {
          onCancel?.();
        }
      }}
    >
      <div className="max-h-[90vh] w-full max-w-md overflow-y-auto rounded-lg border border-[#2A3346] bg-[#151B2B] p-5">
        <h3
          id="confirm-dialog-title"
          className="font-display text-base font-semibold text-[#DDE2F8]"
        >
          {title}
        </h3>
        <p
          id="confirm-dialog-message"
          className="mt-2 break-words text-sm text-[#BEC8D2]"
        >
          {message}
        </p>
        <div className="mt-5 flex flex-wrap justify-end gap-2.5">
          <button
            ref={cancelButtonRef}
            type="button"
            disabled={busy}
            onClick={onCancel}
            className="rounded-md border border-[#2A3346] bg-[#191F2F] px-3.5 py-1.5 text-sm font-semibold text-[#DDE2F8] transition hover:bg-[#242A3A] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9] disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={onConfirm}
            className={`rounded-md px-3.5 py-1.5 text-sm font-semibold transition focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9] disabled:opacity-50 ${confirmCls}`}
          >
            {busy ? "Processing..." : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
