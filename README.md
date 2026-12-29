# NetSentry — Intelligent Network Intrusion Detection and Traffic Monitoring System

NetSentry is a modular, metadata-only network intrusion detection system (IDS), traffic monitor, and incident investigation platform built with Python, Scapy, Flask, SQLite, Scikit-learn, and React. It is designed for authorized local network monitoring and controlled lab evaluation on Windows 11.

> **Important:** Alerts, ML anomaly flags, and correlated incidents represent **suspicious metadata indicators** for analyst review—never confirmed proof of a malicious or successful intrusion.

---

## Features

- **Metadata-Only Packet Capture:** Captures IPv4 and IPv6 header metadata (`timestamp`, `src_ip`, `dst_ip`, `protocol` for `TCP`/`UDP`/`ICMP`/`OTHER`, `src_port`, `dst_port`, frame `length`, and `tcp_flags`) via Scapy and Npcap (`store=False`) without inspecting, logging, or storing packet payloads or PCAP files.
- **Bidirectional Flow Tracking & Feature Extraction:** Normalizes 5-tuple flows (`FlowTracker`), tracks directional packet/byte/TCP-flag counters, and computes a canonical 11-feature vector (`FEATURE_NAMES`) with safe zero-duration handling.
- **Rule-Based Intrusion Detection:** Bounded sliding-window rules for TCP SYN scans (`RULE_SYN_SCAN`), port scans (`RULE_PORT_SCAN`), connection frequency (`RULE_CONN_FREQ`), traffic volume thresholds (`RULE_TRAFFIC_VOLUME`), and conservative periodic beaconing (`RULE_BEACONING`).
- **Contextual Suppression & Allowlists:** Explicit IPv4/IPv6 CIDR allowlists (`source`, `destination`, or `either` direction, global or rule-scoped, optional expiration) with auditable suppression telemetry (`allowlist_global`, `allowlist_rule`, `cooldown`). Empty by default.
- **Per-Host Behavioral Baselines:** Bounded in-memory per-source-host baselines (`HostBaselineTracker`) tracking packet/byte/connection rates, destination diversity, and protocol distribution on non-alerting traffic only.
- **Optional ML Classification (Disabled by Default):** Evaluated on the official UNSW-NB15 dataset (`RandomForestClassifier`, `ExtraTreesClassifier`, `LogisticRegression`). Production ML v1 (`models/netsentry_ml_v1.joblib`) is **frozen and disabled by default** due to local domain shift; `R2` (`netsentry/ml/v2_experiment.py`) is **closed**; UDP ML calibration **abstains** due to insufficient calibration support.
- **Periodic Size Context (Informational Only):** `RULE_BEACONING` alerts attach non-decision `periodic_size_context` metadata (`variability_band`, `median_bytes`, `mad_bytes`, `normalized_mad`) for analyst triage without altering severity or proving benignness/maliciousness.
- **Alert Lifecycle, Occurrence Aggregation & Analyst Feedback:** Cooldown deduplication with immutable anchors, occurrence aggregation (`occurrence_count`, `first_seen`, `last_seen`), triage statuses (`OPEN`, `ACKNOWLEDGED`, `RESOLVED`), and separate analyst feedback (`UNREVIEWED`, `CONFIRMED_SUSPICIOUS`, `BENIGN_FALSE_POSITIVE`, `UNCERTAIN`) with bounded 500-character notes.
- **Alert Correlation & Incident Management:** Deterministic, metadata-only `IncidentCorrelator` grouping related alerts into `OPEN`/`ACKNOWLEDGED`/`RESOLVED` incidents (`HIGH`/`MEDIUM`/`LOW` confidence) with explainable correlation reasons.
- **SQLite Persistence & Bounded Retention:** WAL-mode SQLite database (`data/netsentry.db`, `SCHEMA_VERSION = 6`) with transactional migrations, crash-recovery for interrupted sessions, and configurable batch retention cleanup.
- **React SOC Dashboard:** Responsive dark-mode React + Tailwind CSS interface for Overview, Live Traffic, Network Flows, Threat Alerts (triage + feedback), Correlated Incidents, System Status, Privacy & FAQs, and Documentation, with non-blocking `starting` feedback, independent `/api/health` polling, and bounded in-memory snapshot continuity (`snapshotCache.js`) across tab navigation.
- **Offline PCAP Replay & Evaluation:** Streaming `PcapReader`-based offline replay (`--replay`) reusing the production analysis, rule, suppression, ML, and correlation pipeline without starting live capture.

---

## Architecture & Data Flow

```text
Authorized Interface (Npcap)
  -> Packet Sniffer (header metadata only, store=False)
  -> Bounded Metadata Queue (queue.Queue, capacity 4096)
  -> Consumer Worker & MonitoringController
  -> TrafficAnalyzer + RuleEngine (+ optional MLDetector + SuppressionPolicy + HostBaselineTracker)
  -> AlertManager -> IncidentCorrelator
  -> SQLite WAL (data/netsentry.db, schema v6)
  -> Flask REST API (127.0.0.1:5000)
  -> React + Vite Dashboard (127.0.0.1:5173, /api proxy)
```

Offline PCAP replay (`main.py --replay`) feeds extracted header metadata through the same production `TrafficAnalyzer`, `RuleEngine`, and `IncidentCorrelator` components in memory without live capture, Flask, or SQLite side effects.

---

## Technology Stack

- **Backend (pinned in `requirements.txt`):** Python 3.13, Scapy `2.8.0`, Flask `3.1.3`, Waitress `3.0.2`, Pandas `3.1.2`, NumPy `2.5.5`, Scikit-learn `1.9.1`, Matplotlib `3.11.2`, Joblib `1.6.0`, SQLite (`sqlite3` WAL).
- **Frontend (`frontend/package.json` vs. `frontend/package-lock.json`):**

| Package | Kind | Declared (`package.json`) | Resolved (`package-lock.json`) |
| :--- | :--- | :--- | :--- |
| `react` | dependency | `^19.1.0` | `19.3.1` |
| `react-dom` | dependency | `^19.1.0` | `19.3.1` |
| `react-router-dom` | dependency | `^7.6.0` | `7.18.7` |
| `recharts` | dependency | `^2.15.3` | `2.15.4` |
| `lucide-react` | dependency | `^0.511.0` | `0.511.0` |
| `react-markdown` | dependency | `^10.1.0` | `10.1.0` |
| `remark-gfm` | dependency | `^4.0.1` | `4.0.1` |
| `vite` | devDependency | `^6.3.5` | `6.4.6` |
| `@vitejs/plugin-react` | devDependency | `^4.5.0` | `4.7.0` |
| `tailwindcss` | devDependency | `^4.1.7` | `4.3.5` |
| `@tailwindcss/vite` | devDependency | `^4.1.7` | `4.3.5` |

---

## Installation & Setup (Windows 11)

1. **Create and activate a Python virtual environment:**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
2. **Install Npcap (only required for live capture):**
   Install [Npcap](https://npcap.com/) with WinPcap API-compatible mode enabled. Offline replay and the automated test suite do not require Npcap or Administrator privileges.
3. **Install locked frontend dependencies (using `frontend/package-lock.json` for reproducible versions) and verify build/tests:**
   ```powershell
   npm --prefix frontend ci
   npm --prefix frontend test
   npm --prefix frontend run build
   ```
4. **Run environment diagnostics (`--doctor`):**
   ```powershell
   .\.venv\Scripts\python.exe main.py --doctor
   ```
5. **Start the backend (Terminal 1, binds `127.0.0.1:5000`, `debug=False`, capture stopped by default):**
   Run the terminal as **Administrator** if you intend to start live packet capture on Windows:
   ```powershell
   .\.venv\Scripts\python.exe main.py --serve
   ```
6. **Start the frontend (Terminal 2, proxies `/api` to `127.0.0.1:5000`):**
   ```powershell
   npm --prefix frontend run dev
   ```
7. **Open the dashboard:** Visit **http://127.0.0.1:5173** and press `Ctrl+C` in both terminals when stopping the application.
8. **Select an authorized network interface:**
   NetSentry never hardcodes a machine-specific adapter GUID. Inspect available interfaces via:
   ```powershell
   .\.venv\Scripts\python.exe -c "from scapy.all import show_interfaces; show_interfaces()"
   ```
   Choose the interface in the dashboard **Monitoring Controls** (or set `NETSENTRY_INTERFACE`). If multiple non-loopback interfaces exist and none is specified, NetSentry refuses to guess.
9. **Optional metadata-only JSONL recording (disabled by default):**
   Opt in explicitly via environment variables (`NETSENTRY_METADATA_RECORDING_ENABLED=true`, `NETSENTRY_METADATA_RECORDING_DIR=data\corpus\local\recordings`, `NETSENTRY_METADATA_RECORDING_QUEUE_CAPACITY=2048`, `NETSENTRY_METADATA_RECORDING_MAX_RECORDS=100000`, `NETSENTRY_METADATA_RECORDING_MAX_BYTES=52428800`, `NETSENTRY_METADATA_RECORDING_DRAIN_TIMEOUT=5.0`). Never stores packet payloads or PCAPs. Consumer drain timeout defaults to `15.0`s (`NETSENTRY_CONSUMER_DRAIN_TIMEOUT`).

---

## CLI Usage (`main.py`)

| Command / Flag | Description |
| :--- | :--- |
| `python main.py` | Initialize application and SQLite database, then exit (no server or capture started). |
| `python main.py --serve` | Start the local Flask REST API on `127.0.0.1:5000` (`debug=False`). |
| `python main.py --serve --port 5050` | Start the local Flask REST API on a validated port (`1..65535`). |
| `python main.py --replay <path.pcap>` | Run offline metadata-only PCAP replay evaluation (no live capture or SQLite writes). |
| `python main.py --replay <path.pcap> --replay-out reports/out.json` | Write the structured replay evaluation report to JSON. |
| `python main.py --replay <path.pcap> --max-packets 5000` | Cap the number of packets read during offline replay. |
| `.\.venv\Scripts\python.exe main.py --doctor` | Run read-only environment, dependency, Npcap, DB, ML, and frontend diagnostics (`--format text\|json`). |
| `.\.venv\Scripts\python.exe main.py --replay-jsonl <path.jsonl>` | Run offline metadata-only replay evaluation on a finalized JSONL recording. |
| `.\.venv\Scripts\python.exe main.py --benchmark` | Run offline synthetic metadata rule-regression benchmark (M14). |
| `.\.venv\Scripts\python.exe main.py --evaluate-manifest <m.manifest.json>` | Evaluate one or more local PCAP session manifests offline (M16). |
| `.\.venv\Scripts\python.exe main.py --annotate-jsonl <path.jsonl> --annotate-inspect-only` | Inspect eligible TCP/UDP flow candidates in a finalized JSONL recording. |
| `.\.venv\Scripts\python.exe main.py --db-diagnostics --format json` | Run read-only SQLite diagnostics without starting Flask. |
| `.\.venv\Scripts\python.exe main.py --db-integrity-check` | Run read-only SQLite `PRAGMA integrity_check`. |
| `.\.venv\Scripts\python.exe main.py --db-wal-checkpoint --checkpoint-mode PASSIVE` | Explicitly checkpoint WAL frames when monitoring is stopped. |
| `.\.venv\Scripts\python.exe main.py --export-alerts reports\alerts.csv --export-format csv` | Export stored alerts locally (non-overwriting unless `--overwrite`). |
| `.\.venv\Scripts\python.exe main.py --export-incidents reports\incidents.json` | Export stored correlated incidents locally to JSON. |

---

## REST API

The Flask API serves JSON envelopes under `/api` (bound to `127.0.0.1:5000`). Key endpoint groups include:
- **Health, Status & Capture:** `/api/health`, `/api/status`, `/api/interfaces`, `/api/monitoring/start`, `/api/monitoring/stop`
- **Traffic & Flows:** `/api/traffic/summary`, `/api/traffic/protocols`, `/api/flows`, `/api/flows/active`, `/api/flows/completed`
- **Alerts & Analyst Feedback:** `/api/alerts`, `/api/alerts/<alert_id>`, `/api/alerts/<alert_id>/status`, `/api/alerts/<alert_id>/feedback`
- **Correlated Incidents:** `/api/incidents`, `/api/incidents/<incident_id>`, `/api/incidents/<incident_id>/status`

See [docs/API.md](docs/API.md) for full query filters, payloads, and example responses.

---

## Machine Learning

- **Benchmark Evaluation (UNSW-NB15):** Trained and evaluated in [docs/ML_EVALUATION.md](docs/ML_EVALUATION.md) (`RandomForestClassifier` selected on validation F1: `0.9588`; official test split `82,332` rows: `0.8820` attack F1, `0.8018` attack precision, `0.9802` attack recall, `0.9790` ROC-AUC).
- **Feature & Domain-Shift Considerations:** Uses 11 metadata-only flow features (`FEATURE_NAMES`). UNSW-NB15 uses Argus/Bro flow directionality and IP-level bytes, whereas live NetSentry assigns `forward_*` to the first-observed packet sender and measures full frame lengths. Benchmark metrics do **not** represent live home/lab network accuracy.
- **Optional / Gated Integration & Source Distribution:** This repository is a **source-only public distribution**; the pre-trained `models/netsentry_ml_v1.joblib` artifact is intentionally omitted from this public release candidate. In the default `create_app()` server wiring, `RuleEngine` runs without an attached `MLDetector` (`ml_enabled=False`) unless explicitly injected/configured, and missing or corrupt bundles never block rule-based detection. Users who wish to run ML scoring must train or supply their own compatible model bundle using separate UNSW-NB15 dataset files.
- **Model Trust Boundary:** `models/netsentry_ml_v1.joblib` uses `joblib` serialization (which relies on Python `pickle` internally and can execute arbitrary code if tampered with). Only load trusted local model bundles.

---

## Privacy

- **Metadata-Only Operation:** Packet payloads, application contents, and credentials are never inspected, logged, or persisted.
- **No Active Response:** NetSentry is passive; it never blocks packets, modifies firewall rules, or performs active response.
- **Queue Drops vs. Kernel Drops:** `capture_processing.packets_dropped_queue_full` measures application-level bounded queue backpressure, not OS or Npcap kernel-level packet drops.
- **Metadata Sensitivity:** Even without payloads, source/destination IPs, ports, and timestamps remain sensitive operational data; keep SQLite databases and exported reports local.

---

## Persistence & Retention

- **Database:** SQLite in WAL mode at `data/netsentry.db` (`SCHEMA_VERSION = 6`, `PRAGMA foreign_keys = ON`, `PRAGMA busy_timeout = 5000`).
- **Retention Defaults:** `alerts` (`10,000` rows / `30` days), `flows` (`100,000` rows / `14` days), `incidents` (`5,000` rows / `30` days), and terminal `monitoring_sessions` (`1,000` rows / `90` days) in `500`-row batches (`300s` maintenance interval).
- **Environment Overrides:** `NETSENTRY_RETENTION_ENABLED`, `NETSENTRY_RETENTION_BATCH_SIZE`, `NETSENTRY_RETENTION_INTERVAL_SECONDS`, and `NETSENTRY_RETENTION_<TABLE>_MAX_ROWS` / `NETSENTRY_RETENTION_<TABLE>_MAX_AGE_SECONDS`.
- **Safe Local Reset:** Stop the backend server cleanly, then delete `data/netsentry.db`, `data/netsentry.db-wal`, and `data/netsentry.db-shm`; the next startup recreates a fresh v6 database.

---

## Project Structure

```text
NetSentry/
├── .github/workflows/ci.yml       # GitHub Actions CI (Windows backend + Ubuntu frontend)
├── LICENSE                        # GNU General Public License v2.0 only (GPL-2.0-only)
├── THIRD_PARTY_NOTICES.md         # Third-party dependency & Unslop CC BY 4.0 notices
├── main.py                        # CLI entry point (--serve, --port, --replay)
├── requirements.txt               # Pinned Python dependencies
├── docs/                          # Architecture, API, ML evaluation, testing guides
├── netsentry/
│   ├── capture/                   # Metadata-only Scapy/Npcap packet sniffer
│   ├── features/                  # FlowTracker, 11-feature extractor, stats, HostBaselineTracker
│   ├── detection/                 # Rules, BeaconingRule, Suppression, AlertManager, IncidentCorrelator
│   ├── ml/                        # UNSW-NB15 loader, trainer, evaluator, MLDetector
│   ├── evaluation/                # Streaming offline PCAP replay harness
│   ├── storage/                   # SQLite DatabaseManager (v6), repositories, RetentionManager
│   └── dashboard/                 # Flask app factory, routes, controller, serializers
├── frontend/                      # React + Vite + Tailwind CSS SOC dashboard
├── tests/                         # Python unit, integration, API, replay, and E2E tests
├── models/                        # Local model directory (pre-trained artifact omitted in public source release)
├── reports/                       # Evaluation summary JSON and PNG plots
└── data/                          # Raw/processed datasets & local SQLite DB (gitignored)
```

---

## Testing & Documentation

- [System Architecture](docs/ARCHITECTURE.md)
- [REST API Reference](docs/API.md)
- [Live Demo Guide](docs/DEMO_GUIDE.md)
- [Interview & Technical Explanation Guide](docs/INTERVIEW_GUIDE.md)
- [ML Evaluation Report](docs/ML_EVALUATION.md)
- [Testing & Live Smoke-Test Guide](docs/TESTING.md)
- In-app **Privacy & FAQs** page (`/privacy` in the React dashboard)

---

## Windows Distribution (Installer & Portable ZIP)

NetSentry can be packaged as a standalone Windows 11 x64 `--onedir` distribution (`NetSentry-1.0.0-win64-setup.exe` or `NetSentry-1.0.0-win64-portable.zip`) serving the compiled React SPA through Waitress (`127.0.0.1:5000`).

- **End-User vs. Developer Prerequisites:** End users running the installer or portable ZIP do **not** need Python or Node.js installed, but require the **Microsoft Visual C++ v14 x64 Redistributable** ([Microsoft download](https://aka.ms/vc14/vc_redist.x64.exe); installing it may require Administrator privileges). Developers building from source require Python 3.13, `requirements.txt`, `packaging/windows/requirements-build.txt` (`pyinstaller==6.22.3`), Node.js 24, and optionally Inno Setup 7.1.1.
- **Npcap (External Prerequisite):** Npcap is **not** bundled. Live packet capture requires [Npcap](https://npcap.com/) (WinPcap API-compatible mode) and typically Administrator privileges; offline replay, historical DB viewing, and `--doctor` work without Npcap.
- **Storage & Uninstall Retention:** Frozen Windows builds store `netsentry.db` and optional metadata recordings under `%LOCALAPPDATA%\NetSentry` (overridable via `NETSENTRY_DATA_DIR` / `NETSENTRY_DB_PATH`). Uninstalling removes only `{app}` and Start Menu/Desktop shortcuts; user data in `%LOCALAPPDATA%\NetSentry` is retained.
- **ML Bundle:** Disabled by default (`ml_enabled=False`) and omitted from binary and source distributions.
- **Reproducing Windows Builds:** See [packaging/windows/README.md](packaging/windows/README.md) (`build_windows.ps1` and `package_release.ps1 -CompileInstaller`). Third-party notices and license terms (including `GPL-2.0-only`, `ZPL-2.1` for Waitress, `CC BY 4.0` for Unslop, and Inno Setup non-commercial terms) are documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

## Hosted Demo (Option B)

NetSentry also includes a static, read-only **Hosted Demo** build (`vite build --mode demo`) designed for public static hosting (such as Cloudflare Pages) without requiring a Flask backend, local packet capture, Npcap, or SQLite.

- **Synthetic Data Only:** All traffic charts, flows, alerts, and incidents in demo mode are served from an in-memory deterministic synthetic dataset (`frontend/src/demo/data/demoDataset.js`) via `frontend/src/services/demoApi.js`. It does **not** capture or inspect any visitor's live network traffic.
- **Read-Only Limitations:** Live monitoring start/stop, interface selection, alert status mutations, and database writes are disabled in demo mode.
- **Local Build & Preview:**
  ```powershell
  npm --prefix frontend ci
  npm --prefix frontend run build:demo
  npm --prefix frontend run preview:demo
  ```
- **Cloudflare Pages Configuration:**
  - **Root directory:** `frontend`
  - **Build command:** `npm ci && npm run build:demo`
  - **Build output directory:** `dist-demo`
  - Includes `frontend/public/assets/404.html` (without a top-level `404.html`) so SPA client-side routes fall back to `index.html` while missing static assets return HTTP 404.
- **Local vs. Hosted Difference:** The local Windows application runs Flask + Scapy/Npcap + SQLite on `127.0.0.1` for live metadata capture; the hosted demo runs purely in the browser against static synthetic fixtures.
- **Third-Party Font Requests:** The frontend loads `Instrument Sans`, `Red Hat Text`, and `Spline Sans Mono` from Google Fonts (`fonts.googleapis.com` / `fonts.gstatic.com`), which sends standard browser font requests to Google when loaded online. No analytics or tracking scripts are included.

```powershell
.\.venv\Scripts\python.exe main.py --doctor
.\.venv\Scripts\python.exe -m unittest discover -s tests -q
.\.venv\Scripts\python.exe -m compileall -q netsentry tests main.py
npm --prefix frontend test
npm --prefix frontend run build
```

> **Note:** Because this public source repository intentionally omits `models/netsentry_ml_v1.joblib`, the optional trained-bundle loading test (`test_trained_official_bundle_loads_if_present`) is expected to skip when the bundle is absent; this skip does not indicate a failed test suite.

---

## Limitations

- Metadata-only visibility: NetSentry inspects only IPv4/IPv6/TCP/UDP/ICMP header metadata and cannot inspect encrypted or application payloads.
- Rule-based thresholds can generate false positives on normal multi-CDN browsing or high-throughput traffic; alerts and correlated incidents are suspicious indicators, not confirmed proof of intrusion.
- Production ML v1 (`models/netsentry_ml_v1.joblib`) is frozen, disabled by default (`ml_enabled=False`) due to dataset-to-live domain shift, and intentionally omitted from this public source distribution (users must train or supply a compatible bundle separately using UNSW-NB15 data); experimental `R2` (`netsentry/ml/v2_experiment.py`) is closed as a general single-flow TCP anomaly detector; UDP ML calibration abstains due to insufficient calibration support.
- `periodic_size_context` on `RULE_BEACONING` alerts is informational only and never alters severity; fixed-size benign periodic polling remains ambiguous with fixed-size periodic beaconing under metadata-only observation.
- Designed for local single-user (`127.0.0.1`) monitoring on Windows 11 with Npcap; no authentication, RBAC, or multi-user accounts.
- Reports application queue drops rather than OS/Npcap kernel packet drops.
- Frontend verification relies on `npm --prefix frontend test` (Node contract tests) and `npm --prefix frontend run build`; automated headless-browser DOM tests are not configured.

---

## License

NetSentry's original application source code is licensed under **`GPL-2.0-only`** (`Copyright (C) 2026 Aditya Kumar Jaiswal`), subject to the exceptions documented for separately licensed third-party materials:

- [LICENSE](LICENSE) — GNU General Public License v2.0 only (`GPL-2.0-only`)
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) — Python/frontend dependency licenses and third-party scope
- [.agents/skills/unslop/ATTRIBUTION.md](.agents/skills/unslop/ATTRIBUTION.md) — Separately licensed `CC BY 4.0` notice for the `unslop` skill (excluded from root `LICENSE`)
