import { Link } from "react-router-dom";
import {
  ArrowRight,
  BrainCircuit,
  Database,
  FileText,
  HelpCircle,
  Lock,
  ShieldCheck,
} from "lucide-react";

const CAPTURED_FIELDS = [
  "Source and destination IPv4/IPv6 addresses",
  "Transport/control protocol (TCP, UDP, ICMP, OTHER)",
  "Source and destination ports (when present in TCP/UDP headers)",
  "Packet byte length and packet timestamp",
  "TCP flags (SYN, ACK, FIN, RST, PSH)",
  "Derived bidirectional flow counters and 11 canonical flow features",
];

const FAQS = [
  {
    q: "What does NetSentry monitor?",
    a: "NetSentry monitors packet header metadata on the user-selected, authorized network interface using Scapy and Npcap (store=False). It aggregates packets into bidirectional 5-tuple flows, computes traffic statistics, and evaluates sliding-window intrusion detection rules (and optional ML flow classification when configured).",
  },
  {
    q: "Does NetSentry inspect packet contents?",
    a: "No. NetSentry is designed for metadata-only capture and does not intentionally inspect, log, or store packet payloads, application data, passwords, or credentials, nor does it write PCAP files. However, IP addresses, ports, timestamps, and traffic patterns can themselves be sensitive.",
  },
  {
    q: "Where are alerts and flow records stored?",
    a: "Security alerts, correlated incidents, completed network flows, and monitoring session records are persisted locally in a SQLite database (data/netsentry.db) so historical records remain available across backend restarts. Active flows and live traffic counters reside in memory until flushed or expired. There is no automatic data deletion or in-dashboard purge; local read-only JSON/CSV export and SQLite diagnostics/WAL checkpointing are available via the CLI (main.py --export-alerts, --export-incidents, --db-diagnostics, --db-wal-checkpoint). Opt-in metadata-only JSONL recording is disabled by default and never stores packet payloads or PCAPs.",
  },
  {
    q: "Why can normal network activity trigger alerts?",
    a: "Default rule thresholds (such as SynScanRule across multiple destination IPs or TrafficVolumeRule at 100 KB / 100 packets per 10 seconds) are configurable heuristic thresholds that do not distinguish benign multi-CDN browser traffic, cloud sync, or streaming from scanning bursts. Alerts are heuristic indicators for investigation—not proof of an attack.",
  },
  {
    q: "Does the ML model guarantee detection of attacks?",
    a: "No. ML anomaly detection is disabled by default due to domain shift between UNSW-NB15 benchmark traffic and live local networks. When explicitly configured, the RandomForestClassifier bundle provides probabilistic scoring on 11 flow-level features, not deterministic attack proof. Check System Status for live availability.",
  },
];

const DOC_LINKS = [
  {
    title: "API Documentation",
    description:
      "Flask REST endpoints (/api/health, /api/status, /api/interfaces, /api/flows, /api/alerts), parameters, and JSON envelopes.",
    to: "/docs/api",
  },
  {
    title: "Architecture Documentation",
    description:
      "Capture pipeline, flow tracking, rule engine, and SQLite WAL persistence design.",
    to: "/docs/architecture",
  },
  {
    title: "ML Evaluation Report",
    description:
      "UNSW-NB15 model comparison, confusion matrix, and domain-shift notes.",
    to: "/docs/ml-evaluation",
  },
  {
    title: "Testing & Smoke-Test Guide",
    description:
      "Automated Python/frontend checks and authorized live-capture verification steps.",
    to: "/docs/testing",
  },
];

export default function PrivacyPage() {
  return (
    <div className="space-y-6">
      {/* Header Intro */}
      <section className="ns-card p-5">
        <div className="flex items-start gap-3.5">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border border-[#0EA5E9]/35 bg-[#0EA5E9]/15 text-[#89CEFF]">
            <ShieldCheck className="h-5 w-5" aria-hidden="true" />
          </div>
          <div className="min-w-0">
            <h2 className="font-display text-base font-semibold text-[#DDE2F8] sm:text-lg">
              Privacy Policy, Transparency &amp; FAQs
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-[#BEC8D2] sm:text-sm">
              NetSentry is a locally operated, metadata-only network intrusion
              detection and traffic monitoring dashboard. This page documents
              what header metadata the application processes, how records are
              persisted in SQLite, how machine learning is used, and key
              operational limitations.
            </p>
          </div>
        </div>
      </section>

      {/* Disclosures Grid */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {/* Metadata-Only Capture */}
        <section className="ns-card p-5">
          <div className="flex items-center gap-2 text-[#89CEFF]">
            <Lock className="h-4 w-4 shrink-0" aria-hidden="true" />
            <h3 className="font-display text-sm font-semibold text-[#DDE2F8]">
              Metadata-Only Capture
            </h3>
          </div>
          <p className="mt-2.5 text-xs leading-relaxed text-[#BEC8D2]">
            Live capture uses Scapy (
            <code className="rounded bg-[#191F2F] px-1 py-0.5 font-mono text-[#DDE2F8]">
              store=False
            </code>
            ) on an explicitly selected, authorized interface. NetSentry
            extracts only header metadata:
          </p>
          <ul className="mt-3 list-disc space-y-1.5 pl-4 text-xs text-[#DDE2F8]">
            {CAPTURED_FIELDS.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
          <p className="mt-3 text-xs leading-relaxed text-[#88929B]">
            NetSentry does not intentionally inspect or store packet payload
            contents, passwords, or credentials. However, IP addresses and
            traffic patterns can still be sensitive.
          </p>
        </section>

        {/* Local SQLite Persistence */}
        <section className="ns-card p-5">
          <div className="flex items-center gap-2 text-[#4ADE80]">
            <Database className="h-4 w-4 shrink-0" aria-hidden="true" />
            <h3 className="font-display text-sm font-semibold text-[#DDE2F8]">
              Local Data Storage &amp; Retention
            </h3>
          </div>
          <p className="mt-2.5 text-xs leading-relaxed text-[#BEC8D2]">
            NetSentry is designed for local operation on{" "}
            <code className="rounded bg-[#191F2F] px-1 py-0.5 font-mono text-[#DDE2F8]">
              127.0.0.1
            </code>
            . Historical records are stored locally in{" "}
            <code className="rounded bg-[#191F2F] px-1 py-0.5 font-mono text-[#DDE2F8]">
              data/netsentry.db
            </code>{" "}
            (SQLite WAL mode):
          </p>
          <ul className="mt-3 list-disc space-y-1.5 pl-4 text-xs text-[#DDE2F8]">
            <li>Security alerts (rule and ML findings with evidence JSON)</li>
            <li>Completed bidirectional network flow summaries</li>
            <li>Monitoring session lifecycle records and packet counts</li>
          </ul>
          <p className="mt-3 text-xs leading-relaxed text-[#88929B]">
            Active flows and live monitoring state remain in memory while
            capture runs, while persisted tables survive backend restarts.
            Records are not automatically deleted or encrypted, and there is
            currently no in-dashboard database deletion control.
          </p>
        </section>

        {/* ML Transparency */}
        <section className="ns-card p-5">
          <div className="flex items-center gap-2 text-[#FBBF24]">
            <BrainCircuit className="h-4 w-4 shrink-0" aria-hidden="true" />
            <h3 className="font-display text-sm font-semibold text-[#DDE2F8]">
              Machine Learning Transparency
            </h3>
          </div>
          <p className="mt-2.5 text-xs leading-relaxed text-[#BEC8D2]">
            NetSentry uses classical supervised classification (not generative
            AI): a{" "}
            <code className="rounded bg-[#191F2F] px-1 py-0.5 font-mono text-[#DDE2F8]">
              RandomForestClassifier
            </code>{" "}
            (threshold{" "}
            <code className="rounded bg-[#191F2F] px-1 py-0.5 font-mono text-[#DDE2F8]">
              0.35
            </code>
            ) trained and evaluated on the UNSW-NB15 dataset using a canonical
            11-feature flow schema.
          </p>
          <div className="ns-panel mt-3 p-3 text-xs text-[#DDE2F8]">
            <p className="font-semibold text-[#DDE2F8]">
              UNSW-NB15 Official Test Split (82,332 rows)
            </p>
            <p className="ns-tabular mt-1 font-mono text-[11px] text-[#89CEFF]">
              Attack F1: 0.8820 · ROC-AUC: 0.9790 · PR-AUC: 0.9846 · Precision:
              0.8018 · Recall: 0.9802
            </p>
          </div>
          <p className="mt-3 text-xs leading-relaxed text-[#88929B]">
            Rule-based alerts come from deterministic sliding-window thresholds
            (with optional informational periodic-size context), whereas ML is{" "}
            <strong className="text-[#DDE2F8]">disabled by default</strong> due
            to local domain shift and false positives. Check{" "}
            <Link
              to="/status"
              className="font-semibold text-[#89CEFF] hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
            >
              System Status
            </Link>{" "}
            to see whether an ML detector is currently loaded.
          </p>
        </section>
      </div>

      {/* FAQs */}
      <section className="ns-card p-5">
        <div className="flex items-center gap-2">
          <HelpCircle className="h-4 w-4 text-[#0EA5E9]" aria-hidden="true" />
          <h3 className="font-display text-sm font-semibold text-[#DDE2F8]">
            Frequently Asked Questions
          </h3>
        </div>
        <dl className="mt-4 divide-y divide-[#2A3346]">
          {FAQS.map((item) => (
            <div key={item.q} className="py-3.5 first:pt-0 last:pb-0">
              <dt className="text-sm font-semibold text-[#DDE2F8]">{item.q}</dt>
              <dd className="mt-1.5 text-xs leading-relaxed text-[#BEC8D2]">
                {item.a}
              </dd>
            </div>
          ))}
        </dl>
      </section>

      {/* Documentation Links */}
      <section id="documentation" className="ns-card p-5">
        <div className="flex items-center gap-2">
          <FileText className="h-4 w-4 text-[#0EA5E9]" aria-hidden="true" />
          <h3 className="font-display text-sm font-semibold text-[#DDE2F8]">
            Project Documentation
          </h3>
        </div>
        <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
          {DOC_LINKS.map((doc) => (
            <Link
              key={doc.to}
              to={doc.to}
              className="ns-panel flex items-start justify-between gap-3 p-3.5 transition hover:border-[#0EA5E9]/45 hover:bg-[#242A3A] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
            >
              <div className="min-w-0">
                <p className="text-xs font-semibold text-[#DDE2F8]">
                  {doc.title}
                </p>
                <p className="mt-1 text-xs text-[#BEC8D2]">{doc.description}</p>
              </div>
              <ArrowRight
                className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#89CEFF]"
                aria-hidden="true"
              />
            </Link>
          ))}
        </div>
      </section>
    </div>
  );
}
