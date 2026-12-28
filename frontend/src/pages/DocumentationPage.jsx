import { Link } from "react-router-dom";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { ArrowLeft, ExternalLink, FileText } from "lucide-react";
import apiDoc from "../../../docs/API.md?raw";
import architectureDoc from "../../../docs/ARCHITECTURE.md?raw";
import mlEvaluationDoc from "../../../docs/ML_EVALUATION.md?raw";
import testingDoc from "../../../docs/TESTING.md?raw";

const DOC_REGISTRY = {
  api: {
    title: "REST API Reference",
    subtitle: "Flask REST endpoints, parameters, status codes, and JSON envelopes.",
    content: apiDoc,
  },
  architecture: {
    title: "System Architecture",
    subtitle:
      "Capture pipeline, flow tracking, rule engine, periodic-size context, SQLite WAL design, and M23 local export/CLI.",
    content: architectureDoc,
  },
  "ml-evaluation": {
    title: "ML Evaluation Report",
    subtitle:
      "ML disabled-by-default status, UNSW-NB15 evaluation, and M20 local domain-shift findings.",
    content: mlEvaluationDoc,
  },
  testing: {
    title: "Testing & Smoke-Test Guide",
    subtitle:
      "Automated Python/frontend verification and authorized live-capture checklist.",
    content: testingDoc,
  },
};

const DOC_TABS = [
  { key: "api", to: "/docs/api", label: "API Reference" },
  { key: "architecture", to: "/docs/architecture", label: "Architecture" },
  { key: "ml-evaluation", to: "/docs/ml-evaluation", label: "ML Evaluation" },
  { key: "testing", to: "/docs/testing", label: "Testing Guide" },
];

const MD_LINK_MAP = {
  "api.md": "/docs/api",
  "docs/api.md": "/docs/api",
  "architecture.md": "/docs/architecture",
  "docs/architecture.md": "/docs/architecture",
  "ml_evaluation.md": "/docs/ml-evaluation",
  "docs/ml_evaluation.md": "/docs/ml-evaluation",
  "testing.md": "/docs/testing",
  "docs/testing.md": "/docs/testing",
};

const MARKDOWN_COMPONENTS = {
  h1: ({ children }) => (
    <h2 className="font-display mb-4 border-b border-[#2A3346] pb-3 text-xl font-bold text-[#DDE2F8] sm:text-2xl">
      {children}
    </h2>
  ),
  h2: ({ children }) => (
    <h3 className="font-display mt-7 mb-3 border-b border-[#2A3346]/70 pb-2 text-base font-semibold text-[#DDE2F8] sm:text-lg">
      {children}
    </h3>
  ),
  h3: ({ children }) => (
    <h4 className="font-display mt-5 mb-2 text-sm font-semibold text-[#89CEFF] sm:text-base">
      {children}
    </h4>
  ),
  p: ({ children }) => (
    <p className="my-3 text-sm leading-relaxed text-[#BEC8D2]">{children}</p>
  ),
  ul: ({ children }) => (
    <ul className="my-3 list-disc space-y-1.5 pl-5 text-sm text-[#BEC8D2]">
      {children}
    </ul>
  ),
  ol: ({ children }) => (
    <ol className="my-3 list-decimal space-y-1.5 pl-5 text-sm text-[#BEC8D2]">
      {children}
    </ol>
  ),
  li: ({ children }) => <li className="leading-relaxed">{children}</li>,
  blockquote: ({ children }) => (
    <blockquote className="my-4 rounded-r-md border-l-4 border-[#0EA5E9] bg-[#191F2F] px-4 py-2.5 text-sm text-[#DDE2F8]">
      {children}
    </blockquote>
  ),
  table: ({ children }) => (
    <div className="my-4 overflow-x-auto rounded-md border border-[#2A3346]">
      <table className="w-full text-left text-xs sm:text-sm">{children}</table>
    </div>
  ),
  thead: ({ children }) => (
    <thead className="border-b border-[#2A3346] bg-[#191F2F] text-[#DDE2F8]">
      {children}
    </thead>
  ),
  tbody: ({ children }) => (
    <tbody className="divide-y divide-[#2A3346]/70">{children}</tbody>
  ),
  th: ({ children }) => (
    <th className="whitespace-nowrap px-3 py-2 font-semibold">{children}</th>
  ),
  td: ({ children }) => (
    <td className="px-3 py-2 text-[#BEC8D2]">{children}</td>
  ),
  pre: ({ children }) => (
    <pre className="my-4 overflow-x-auto rounded-md border border-[#2A3346] bg-[#080E1D] p-4 font-mono text-xs leading-relaxed text-[#DDE2F8]">
      {children}
    </pre>
  ),
  code: ({ className, children, ...props }) => {
    const isBlock = Boolean(className);
    if (isBlock) {
      return (
        <code className={`${className} font-mono text-xs`} {...props}>
          {children}
        </code>
      );
    }
    return (
      <code
        className="rounded bg-[#191F2F] px-1.5 py-0.5 font-mono text-[12px] text-[#89CEFF]"
        {...props}
      >
        {children}
      </code>
    );
  },
  a: ({ href = "", children }) => {
    const normalized = href.replace(/^\.?\//, "").toLowerCase();
    const internalRoute = MD_LINK_MAP[normalized];
    if (internalRoute) {
      return (
        <Link
          to={internalRoute}
          className="font-semibold text-[#89CEFF] underline-offset-2 hover:underline"
        >
          {children}
        </Link>
      );
    }
    if (href.startsWith("/")) {
      return (
        <Link
          to={href}
          className="font-semibold text-[#89CEFF] underline-offset-2 hover:underline"
        >
          {children}
        </Link>
      );
    }
    return (
      <a
        href={href}
        target="_blank"
        rel="noopener noreferrer"
        className="inline-flex items-center gap-1 font-semibold text-[#89CEFF] underline-offset-2 hover:underline"
      >
        <span>{children}</span>
        <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
      </a>
    );
  },
};

export default function DocumentationPage({ docKey }) {
  const meta = DOC_REGISTRY[docKey] || DOC_REGISTRY.api;

  return (
    <div className="mx-auto max-w-5xl space-y-5">
      {/* Header & Back Navigation */}
      <div className="ns-card p-4 sm:p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-start gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-[#0EA5E9]/35 bg-[#0EA5E9]/15 text-[#89CEFF]">
              <FileText className="h-4 w-4 shrink-0" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <h2 className="font-display text-base font-semibold text-[#DDE2F8] sm:text-lg">
                {meta.title}
              </h2>
              <p className="mt-0.5 text-xs text-[#BEC8D2] sm:text-sm">
                {meta.subtitle}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Link
              to="/"
              className="inline-flex items-center gap-1.5 rounded-md border border-[#2A3346] bg-[#191F2F] px-3 py-1.5 text-xs font-semibold text-[#DDE2F8] transition hover:bg-[#242A3A] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
            >
              <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
              Back to Overview
            </Link>
            <Link
              to="/privacy"
              className="rounded-md border border-[#2A3346] bg-[#080E1D] px-3 py-1.5 text-xs font-semibold text-[#BEC8D2] transition hover:bg-[#191F2F] hover:text-[#DDE2F8] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9]"
            >
              Privacy &amp; FAQs
            </Link>
          </div>
        </div>

        {/* Document Switcher */}
        <nav
          aria-label="Documentation sections"
          className="mt-4 flex flex-wrap gap-2 border-t border-[#2A3346] pt-3"
        >
          {DOC_TABS.map((tab) => {
            const active = tab.key === docKey;
            return (
              <Link
                key={tab.key}
                to={tab.to}
                aria-current={active ? "page" : undefined}
                className={`rounded-md border px-3 py-1.5 text-xs font-semibold transition focus:outline-none focus-visible:ring-2 focus-visible:ring-[#0EA5E9] ${
                  active
                    ? "border-[#0EA5E9]/35 bg-[#0EA5E9]/15 text-[#89CEFF]"
                    : "border-[#2A3346] bg-[#080E1D] text-[#BEC8D2] hover:bg-[#191F2F] hover:text-[#DDE2F8]"
                }`}
              >
                {tab.label}
              </Link>
            );
          })}
        </nav>
      </div>

      {/* Rendered Markdown Body */}
      <article className="ns-card p-5 sm:p-7">
        <div className="min-w-0 break-words">
          <ReactMarkdown
            remarkPlugins={[remarkGfm]}
            components={MARKDOWN_COMPONENTS}
          >
            {meta.content}
          </ReactMarkdown>
        </div>
      </article>
    </div>
  );
}
