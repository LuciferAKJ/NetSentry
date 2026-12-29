import { useEffect, useState } from "react";
import { Link, NavLink, Outlet, useLocation } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  ChevronLeft,
  ChevronRight,
  LayoutDashboard,
  Menu,
  Network,
  Server,
  Shield,
  ShieldCheck,
  X,
} from "lucide-react";
import { MonitoringStateBadge } from "../ui/StatusBadge";
import { isDemoMode } from "../../services/api";

const NAV_ITEMS = [
  { to: "/", label: "Overview", icon: LayoutDashboard, end: true },
  { to: "/live-traffic", label: "Live Traffic", icon: Activity },
  { to: "/flows", label: "Network Flows", icon: Network },
  { to: "/alerts", label: "Threat Alerts", icon: AlertTriangle },
  { to: "/incidents", label: "Incidents", icon: Shield },
  { to: "/status", label: "System Status", icon: Server },
  { to: "/privacy", label: "Privacy & FAQs", icon: ShieldCheck },
];

const PAGE_TITLES = {
  "/": "Security Overview",
  "/live-traffic": "Live Traffic",
  "/flows": "Network Flows",
  "/alerts": "Threat Alerts",
  "/incidents": "Correlated Incidents",
  "/status": "System Status",
  "/privacy": "Privacy & FAQs",
  "/docs/api": "API Documentation",
  "/docs/architecture": "Architecture Documentation",
  "/docs/ml-evaluation": "ML Evaluation Report",
  "/docs/testing": "Testing Guide",
};

const DOCUMENT_TITLES = {
  "/": "Overview — NetSentry",
  "/live-traffic": "Live Traffic — NetSentry",
  "/flows": "Network Flows — NetSentry",
  "/alerts": "Threat Alerts — NetSentry",
  "/incidents": "Incidents — NetSentry",
  "/status": "System Status — NetSentry",
  "/privacy": "Privacy & FAQs — NetSentry",
  "/docs/api": "API Documentation — NetSentry",
  "/docs/architecture": "Architecture Documentation — NetSentry",
  "/docs/ml-evaluation": "ML Evaluation Report — NetSentry",
  "/docs/testing": "Testing Guide — NetSentry",
};

export default function DashboardLayout({ apiConnected, status }) {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [clock, setClock] = useState(() => new Date().toLocaleTimeString());
  const location = useLocation();

  useEffect(() => {
    const timer = setInterval(() => {
      setClock(new Date().toLocaleTimeString());
    }, 1000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    setMobileOpen(false);
    document.title =
      DOCUMENT_TITLES[location.pathname] || "Page Not Found — NetSentry";
  }, [location.pathname]);

  const pageTitle = PAGE_TITLES[location.pathname] || "Page Not Found";
  const currentYear = new Date().getFullYear();
  const demoMode = isDemoMode();

  return (
    <div className="flex min-h-screen overflow-x-hidden bg-[#080E1D] text-[#DDE2F8]">
      {/* Mobile backdrop */}
      {mobileOpen ? (
        <div
          className="fixed inset-0 z-30 bg-[#080E1D]/80 lg:hidden"
          onClick={() => setMobileOpen(false)}
          aria-hidden="true"
        />
      ) : null}

      {/* Sidebar */}
      <aside
        aria-label="Primary sidebar"
        className={`fixed inset-y-0 left-0 z-40 flex flex-col border-r border-[#2A3346] bg-[#0D1322] transition-[width,transform] duration-150 ease-out lg:static ${
          collapsed ? "w-16" : "w-60"
        } ${mobileOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0"}`}
      >
        <div
          className={`flex h-14 items-center border-b border-[#2A3346] ${
            collapsed
              ? "justify-center gap-1 px-1.5"
              : "justify-between px-3.5"
          }`}
        >
          <Link
            to="/"
            aria-label="Go to NetSentry Overview"
            className={`flex items-center rounded-md py-1 focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9] ${
              collapsed
                ? "shrink-0 justify-center"
                : "min-w-0 gap-2.5 overflow-hidden"
            }`}
          >
            <div
              className={`flex shrink-0 items-center justify-center rounded-md border border-[#0EA5E9]/35 bg-[#0EA5E9]/15 text-[#89CEFF] ${
                collapsed ? "h-7 w-7" : "h-8 w-8"
              }`}
            >
              <Shield className="h-4 w-4 shrink-0" aria-hidden="true" />
            </div>
            {!collapsed ? (
              <div className="min-w-0">
                <p className="font-display truncate text-sm font-bold tracking-tight text-[#DDE2F8]">
                  NetSentry
                </p>
                <p className="truncate text-[11px] font-medium text-[#88929B]">
                  Security Monitor
                </p>
              </div>
            ) : null}
          </Link>

          <button
            type="button"
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            onClick={() => setCollapsed((prev) => !prev)}
            className="hidden shrink-0 rounded p-1 text-[#88929B] transition hover:bg-[#242A3A] hover:text-[#DDE2F8] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9] lg:inline-flex"
          >
            {collapsed ? (
              <ChevronRight className="h-4 w-4 shrink-0" aria-hidden="true" />
            ) : (
              <ChevronLeft className="h-4 w-4 shrink-0" aria-hidden="true" />
            )}
          </button>

          <button
            type="button"
            aria-label="Close navigation menu"
            onClick={() => setMobileOpen(false)}
            className="rounded p-1 text-[#88929B] transition hover:bg-[#242A3A] hover:text-[#DDE2F8] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9] lg:hidden"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 p-2.5" aria-label="Main navigation">
          {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              title={collapsed ? label : undefined}
              className={({ isActive }) =>
                `flex items-center gap-3 rounded-md border px-3 py-2 text-[13px] font-semibold transition duration-150 focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9] ${
                  isActive
                    ? "border-[#0EA5E9]/35 bg-[#0EA5E9]/15 text-[#89CEFF]"
                    : "border-transparent text-[#BEC8D2] hover:bg-[#191F2F] hover:text-[#DDE2F8]"
                }`
              }
            >
              <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
              {!collapsed ? <span className="truncate">{label}</span> : null}
            </NavLink>
          ))}
        </nav>

        {!collapsed ? (
          <div className="border-t border-[#2A3346] px-3.5 py-3">
            <div className="rounded border border-[#2A3346] bg-[#151B2B] px-2.5 py-2">
              <p className="text-[10px] font-semibold uppercase tracking-wider text-[#88929B]">
                Local Engine
              </p>
              <p className="mt-0.5 font-mono text-[11px] text-[#BEC8D2]">
                Metadata-Only · SQLite
              </p>
            </div>
          </div>
        ) : null}
      </aside>

      {/* Main Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-2 border-b border-[#2A3346] bg-[#0D1322] px-3 sm:px-6">
          <div className="flex min-w-0 items-center gap-2.5 sm:gap-3">
            <button
              type="button"
              aria-label="Open navigation menu"
              onClick={() => setMobileOpen(true)}
              className="shrink-0 rounded-md p-1.5 text-[#BEC8D2] transition hover:bg-[#242A3A] hover:text-[#DDE2F8] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9] lg:hidden"
            >
              <Menu className="h-5 w-5" aria-hidden="true" />
            </button>
            <h1 className="font-display truncate text-base font-semibold tracking-tight text-[#DDE2F8] sm:text-lg">
              {pageTitle}
            </h1>
          </div>

          <div className="flex shrink-0 items-center gap-2 text-xs sm:gap-3">
            <div className="hidden items-center gap-1.5 sm:flex">
              <span className="text-[#88929B]">Monitoring:</span>
              <MonitoringStateBadge
                state={status?.monitoring_state || "stopped"}
              />
            </div>

            <span
              className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                apiConnected
                  ? "border-[#22C55E]/35 bg-[#0F291E] text-[#4ADE80]"
                  : "border-[#EF4444]/35 bg-[#2D1216] text-[#F87171]"
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  apiConnected ? "bg-[#22C55E]" : "bg-[#EF4444]"
                }`}
                aria-hidden="true"
              />
              {demoMode
                ? "Demo Data"
                : apiConnected
                ? "API Connected"
                : "API Disconnected"}
            </span>

            <span className="ns-tabular hidden font-mono text-[11px] text-[#88929B] md:inline">
              {clock}
            </span>
          </div>
        </header>

        {demoMode ? (
          <div
            role="status"
            className="border-b border-[#0EA5E9]/35 bg-[#0C1D36] px-4 py-2 text-xs font-medium text-[#BAE6FD] sm:px-6"
          >
            DEMO MODE — This application uses synthetic sample network data. It
            does not monitor your device or network.
          </div>
        ) : null}

        <main className="flex-1 p-4 sm:p-6">
          <Outlet />
        </main>

        <footer className="border-t border-[#2A3346] bg-[#0D1322] px-4 py-3 text-xs text-[#88929B] sm:px-6">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <span className="font-semibold text-[#BEC8D2]">
                © {currentYear} NetSentry
              </span>
              <span className="text-[#2A3346]" aria-hidden="true">
                ·
              </span>
              <span>For authorized network monitoring only.</span>
            </div>

            <nav
              aria-label="Footer navigation"
              className="flex flex-wrap items-center gap-x-4 gap-y-1"
            >
              <Link
                to="/privacy"
                className="rounded transition hover:text-[#89CEFF] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
              >
                Privacy &amp; FAQs
              </Link>
              <Link
                to="/docs/api"
                className="rounded transition hover:text-[#89CEFF] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
              >
                API Documentation
              </Link>
              <Link
                to="/docs/architecture"
                className="rounded transition hover:text-[#89CEFF] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
              >
                Architecture Documentation
              </Link>
            </nav>
          </div>
        </footer>
      </div>
    </div>
  );
}
