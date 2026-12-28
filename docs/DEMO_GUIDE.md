# NetSentry Local Portfolio Demonstration Guide

This guide provides a repeatable, verified procedure for demonstrating NetSentry locally on Windows 11.

> **Important:** Alerts and correlated incidents are **Suspicious Indicators** for analyst review—never confirmed proof of an attack. Never scan public IPs or unauthorized networks.

---

## 1. Demo Prerequisites

- **OS:** Windows 11 (local single-user session, `127.0.0.1`).
- **Python:** `.venv` created from `requirements.txt` (Python 3.13 verified).
- **Frontend:** Node.js + npm (`frontend/node_modules` installed).
- **Live Capture Only:** [Npcap](https://npcap.com/) installed in WinPcap API-compatible mode, and an **Administrator PowerShell** terminal for starting capture. (Offline `--doctor`, `--benchmark`, `--replay`, and `--db-*` commands do not require Administrator privileges.)

---

## 2. Pre-Demo Diagnostic Command

Run the read-only environment check from the repository root (`NetSentry/`):

```powershell
.\.venv\Scripts\python.exe main.py --doctor
```

Expected: `NetSentry Doctor (PASS)` (exit `0`), confirming Python, 7 required packages, Npcap interface enumeration, read-only SQLite WAL health, `consumer_drain_timeout=15.0s`, `metadata_recording=disabled by default`, `production_ml` disabled by default, and frontend `dist/` status.

---

## 3. Backend Startup (Terminal 1)

Open PowerShell (run as **Administrator** if you plan to start live packet capture):

```powershell
.\.venv\Scripts\python.exe main.py --serve
```

Expected:
- Binds `http://127.0.0.1:5000` (`Debug mode: off`).
- Initializes SQLite WAL (`data/netsentry.db`) without starting live capture (`monitoring_state = "stopped"`).

---

## 4. Frontend Startup (Terminal 2)

Open a second PowerShell terminal (standard user privileges are sufficient):

```powershell
npm --prefix frontend run dev
```

Expected:
- Vite dev server listens on `http://127.0.0.1:5173/`.
- Proxies `/api/*` requests to `http://127.0.0.1:5000` (`frontend/vite.config.js`).

---

## 5. Browser URL

Open in a local browser:

`http://127.0.0.1:5173`

Verify the sidebar shows `stopped` and **System Status** (`/status`) shows **Flask REST API: Healthy**, **ML Detector: Disabled by Default**, and **Metadata-Only JSONL Recording: Disabled by Default**.

---

## 6. Interface Selection

1. In **Monitoring Controls** (on **Overview** or **System Status**), inspect the interface dropdown populated by `GET /api/interfaces`.
2. Select your authorized active adapter (e.g., Wi-Fi adapter) for normal browsing traffic, or **Loopback** (`\Device\NPF_Loopback`) for a local-only loopback demonstration.
3. NetSentry never guesses when multiple non-loopback adapters exist; you must explicitly select an interface before clicking **Start Monitoring**.

---

## 7. Starting and Stopping Monitoring

- **Start:** Select an interface in **Monitoring Controls** -> click **Start Monitoring** -> confirm in the dialog (`POST /api/monitoring/start`). The controls close the dialog and display `"Starting..."` (`monitoring_state = "starting"`) while the backend enumerates interfaces and initializes capture, transitioning to `running` once worker threads start (duplicate start clicks are blocked).
- **Stop:** Click **Stop Monitoring** -> confirm (`POST /api/monitoring/stop`). Wait for the state badge to return to `stopped` (drains queued metadata up to `NETSENTRY_CONSUMER_DRAIN_TIMEOUT`, default `15.0`s, and flushes completed flows to SQLite).

---

## 8. What to Show on Each Dashboard Page

| Page | Route | Backend API Source | What to Highlight |
| :--- | :--- | :--- | :--- |
| **Overview** | `/` | `/api/status`, `/api/traffic/summary`, `/api/alerts` | Live KPI cards (`—` when unavailable, `0` when zero), traffic trend, protocol share, severity chart, and recent Suspicious Indicators. |
| **Live Traffic** | `/live-traffic` | `/api/traffic/summary`, `/api/traffic/protocols` | Real-time polling (`2s` active / `3s` idle), header-derived packet/byte counters, and clear distinction between stopped, empty, and failed feeds. |
| **Network Flows** | `/flows` | `/api/flows`, `/api/flows/active`, `/api/flows/completed` | Bidirectional 5-tuple metadata (`TCP`/`UDP`/`ICMP`/`OTHER`), duration, packet/byte totals, and 11 canonical flow features in the detail drawer. |
| **Threat Alerts** | `/alerts` | `/api/alerts`, `/api/alerts/<id>`, `PATCH .../status`, `.../feedback` | Suspicious Indicator triage (`OPEN`/`ACKNOWLEDGED`/`RESOLVED`), separate analyst feedback (`CONFIRMED_SUSPICIOUS`, `BENIGN_FALSE_POSITIVE`, `UNCERTAIN`), occurrence aggregation, and informational `periodic_size_context` on `RULE_BEACONING` alerts. |
| **Incidents** | `/incidents` | `/api/incidents`, `/api/incidents/<id>`, `PATCH .../status` | Deterministic correlation grouping related alerts (`HIGH`/`MEDIUM`/`LOW` confidence) independently of individual alert statuses. |
| **System Status** | `/status` | `/api/health`, `/api/status` | Capture thread, consumer worker, queue depth/watermark/drops, `consumer_drain_timed_out`, SQLite persistence health, ML disabled-by-default status, and opt-in JSONL recorder status. |
| **Privacy & FAQs** | `/privacy` | Static UI aligned with backend | Metadata-only capture boundary (`store=False`), local SQLite retention, ML domain-shift transparency, and M23 CLI export/diagnostic tools. |
| **Documentation** | `/docs/api` | Bundled `docs/*.md` | In-app rendered API Reference, Architecture, ML Evaluation, and Testing guides. |

---

## 9. Safe Benign-Traffic Demonstration

1. Select your authorized Wi-Fi/Ethernet adapter and start monitoring.
2. On the same machine, open a few ordinary HTTPS web pages or run `nslookup example.com` / `ping -n 4 1.1.1.1`.
3. Show **Live Traffic** updating packet/byte counts and protocol breakdown (`TCP`, `UDP`, `ICMP`).
4. Open **Network Flows** -> inspect a completed or active flow's 5-tuple and 11 header-derived features.
5. Stop monitoring when finished. Explain that **normal observed traffic** does not automatically generate alerts unless a heuristic threshold is crossed.

---

## 10. Safe Controlled-Positive Demonstration (Optional Manual Step)

To demonstrate a **controlled positive indicator** (`RULE_CONN_FREQ`) strictly on localhost (`127.0.0.1`) without touching external hosts:

1. Select `\Device\NPF_Loopback` in **Monitoring Controls** and start monitoring.
2. In a third PowerShell terminal, run a brief localhost-only TCP connection burst against an ephemeral local server on `127.0.0.1` (for example, opening 25 short-lived TCP connections to a temporary `127.0.0.1` listener within 5 seconds, exceeding `RULE_CONN_FREQ` threshold of 20 connections/10s).
3. Refresh **Threat Alerts** (`/alerts`) to show the resulting `RULE_CONN_FREQ` **Suspicious Indicator** (`OPEN`).
4. Stop monitoring.

*Offline alternative (no Npcap/Admin required):* Run the synthetic metadata rule-regression benchmark:

```powershell
.\.venv\Scripts\python.exe main.py --benchmark
```

---

## 11. Explaining Alerts & Evidence

- Open an alert in **Threat Alerts** to show:
  - **Classification:** `Suspicious Indicator` (heuristic rule) rather than "Confirmed Attack".
  - **Supporting Evidence:** Exact metadata counters (e.g., `connection_count`, `window_seconds`, `threshold`, `protocol`, `dst_port`).
  - **Periodic Size Context (if `RULE_BEACONING`):** Clearly marked **Informational Only** (`variability_band`, `median_bytes`, `mad_bytes`, `normalized_mad`); it never alters alert severity or proves benignness/maliciousness.
  - **Triage & Feedback:** Demonstrate marking an alert `ACKNOWLEDGED` and saving analyst feedback (`UNCERTAIN` or `BENIGN_FALSE_POSITIVE`) with a note.

---

## 12. Troubleshooting

- **Permission / capture start failure (`500` or `Capture Error`):** Restart Terminal 1 (`main.py --serve`) as **Administrator** and verify Npcap is installed (`main.py --doctor`).
- **API Unavailable / Disconnected in UI:** Confirm `main.py --serve` is running on `127.0.0.1:5000` and Vite dev server is running on `127.0.0.1:5173`.
- **Empty Dashboard:** Monitoring starts `stopped` by default. Check **System Status** or **Threat Alerts** (`total` persisted in SQLite may be `0` on a fresh database).

---

## 13. Safe Shutdown

1. If monitoring is running, click **Stop Monitoring** in the UI and wait for `stopped`.
2. Press `Ctrl+C` in Terminal 2 (`vite`) and Terminal 1 (`main.py --serve`).
3. Optional post-demo SQLite diagnostics / export (while stopped):
   ```powershell
   .\.venv\Scripts\python.exe main.py --db-diagnostics
   .\.venv\Scripts\python.exe main.py --db-wal-checkpoint --checkpoint-mode PASSIVE
   ```

---

## 14. Privacy & Known Limitations

- **Metadata-only:** Never captures, inspects, or stores packet payloads or PCAP files during live monitoring (`store=False`).
- **ML disabled by default:** `models/netsentry_ml_v1.joblib` is frozen and disabled by default due to UNSW-NB15-to-live domain shift; `R2` is closed; UDP ML abstains.
- **Periodic context:** Informational only; fixed-size benign periodic polling remains ambiguous with fixed-size beaconing.
- **Testing scope:** 476 backend Python tests and 7 frontend Node contract tests pass; no automated headless-browser DOM test suite is configured.

---

## 15. Five-Minute Demonstration Sequence

1. **0:00–0:45 — Preflight & Architecture:** Run `main.py --doctor` (`PASS`), open `http://127.0.0.1:5173`, show **Overview** (`stopped`, ML disabled by default).
2. **0:45–2:00 — Benign Live Capture:** Select authorized adapter, click **Start Monitoring**, browse one HTTPS site, show **Live Traffic** and **Network Flows** 5-tuple + 11 features.
3. **2:00–3:30 — Controlled Indicator & Triage:** Show **Threat Alerts** (either from local loopback demo or persisted/offline `--benchmark` explanation), inspect evidence, demonstrate **Acknowledge** + **Analyst Feedback**, and show **Incidents** correlation.
4. **3:30–4:30 — Reliability & Privacy:** Click **Stop Monitoring**, open **System Status** (queue depth, `consumer_drain_timed_out`, SQLite health, disabled opt-in recorder) and **Privacy & FAQs**.
5. **4:30–5:00 — Shutdown & CLI:** `Ctrl+C` servers and mention `main.py --db-diagnostics` / `--export-alerts`.
