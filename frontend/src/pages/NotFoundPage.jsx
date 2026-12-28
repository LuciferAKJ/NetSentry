import { Link } from "react-router-dom";
import { ArrowLeft, Server, ShieldAlert } from "lucide-react";

export default function NotFoundPage() {
  return (
    <section
      aria-labelledby="not-found-heading"
      className="ns-card mx-auto flex max-w-xl flex-col items-center px-6 py-12 text-center"
    >
      <div className="flex h-12 w-12 items-center justify-center rounded-full border border-[#F59E0B]/35 bg-[#2E200B] text-[#FBBF24]">
        <ShieldAlert className="h-6 w-6" strokeWidth={1.5} aria-hidden="true" />
      </div>

      <p className="mt-4 font-mono text-xs font-medium text-[#88929B]">
        Error 404
      </p>
      <h2
        id="not-found-heading"
        className="font-display mt-1 text-xl font-semibold text-[#DDE2F8]"
      >
        Page Not Found
      </h2>
      <p className="mt-2 max-w-md text-sm text-[#BEC8D2]">
        The requested NetSentry dashboard route does not exist or may have been
        moved.
      </p>

      <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
        <Link
          to="/"
          className="inline-flex items-center gap-2 rounded-md bg-[#0EA5E9] px-4 py-2 text-sm font-semibold text-[#001E2F] transition-colors hover:bg-[#38BDF8] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
        >
          <ArrowLeft className="h-4 w-4" strokeWidth={1.5} aria-hidden="true" />
          Return to Overview
        </Link>
        <Link
          to="/status"
          className="inline-flex items-center gap-2 rounded-md border border-[#2A3346] bg-[#191F2F] px-4 py-2 text-sm font-medium text-[#DDE2F8] transition-colors hover:bg-[#242A3A] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
        >
          <Server className="h-4 w-4" strokeWidth={1.5} aria-hidden="true" />
          System Status
        </Link>
      </div>
    </section>
  );
}
