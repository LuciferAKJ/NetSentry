# NetSentry Architecture

## 1. System Overview

NetSentry is a local-only, metadata-only network intrusion detection system (IDS) and traffic monitor for Windows 11. Instead of inspecting or saving packet contents (payloads), it reads only packet headers (such as IP addresses, protocol, ports, byte length, TCP flags, and timestamps), groups packets into bidirectional network conversations ("flows"), evaluates sliding-window behavioral rules to flag **Suspicious Indicators**, correlates related alerts into incidents, stores history in a local SQLite database, and presents everything in a React dashboard served over a local Flask API.

---

## 2. Technology Stack & Responsibilities

| Layer | Technology | Responsibility |
| :--- | :--- | :--- |
| **Backend** | Python 3.13, Flask `3.1.3` | Application factory (`create_app()`), local REST API (`127.0.0.1:5000`), CLI entry point (`main.py`), thread-safe lifecycle (`MonitoringController`). |
| **Network Capture** | Scapy `2.8.0`, Npcap (Windows) | Passive packet-header capture (`store=False`) in `netsentry/capture/packet_sniffer.py`, plus optional opt-in metadata JSONL recording (`MetadataJsonlRecorder`). |
| **Detection & Flow Processing** | `FlowTracker`, `TrafficAnalyzer`, `RuleEngine`, `AlertManager`, `IncidentCorrelator`, Scikit-learn `1.9.1`, Joblib `1.6.0` | Bidirectional 5-tuple flow tracking, 11-feature extraction, 5 sliding-window rules, allowlist/cooldown suppression, incident correlation, and optional (disabled-by-default) ML scoring. |
| **Database** | SQLite (`sqlite3` WAL mode, `SCHEMA_VERSION = 6`) | Local persistence (`data/netsentry.db`) for alerts, completed flows, correlated incidents, and monitoring sessions, plus bounded retention and read-only diagnostics/export (`netsentry/storage/maintenance.py`). |
| **Frontend** | React `19.1.0`, Vite `6.3.5`, Tailwind CSS `4.1.7`, React Router `7.6.0`, Recharts `2.15.3`, Lucide React, React Markdown | 8-page SOC dashboard (`127.0.0.1:5173`) communicating with Flask via Vite's `/api` proxy. |
| **Testing & Evaluation** | Python `unittest`, Node `node:test`, `vite build`, offline replay (`PcapReader` / JSONL) | 476 Python unit/integration/replay/E2E tests, M14 synthetic benchmark, M16 session-manifest evaluation, 7 frontend Node contract tests, and Vite production build verification. |

---

## 3. Architecture Diagrams

### A. High-Level Architecture

```mermaid
flowchart LR
    NIC["Authorized Network Interface (Npcap)"] -->|"Header metadata only (store=False)"| Sniffer["Packet Sniffer (packet_sniffer.py)"]
    Sniffer -->|"Non-blocking enqueue"| Queue["Bounded Metadata Queue (queue.Queue, cap 4096)"]
    Queue --> Controller["Consumer Worker & MonitoringController"]
    Controller --> Analyzer["TrafficAnalyzer (FlowTracker + FeatureExtractor + Stats)"]
    Controller --> Engine["RuleEngine (5 Sliding-Window Rules)"]
    Engine -.->|"Optional ML (disabled by default)"| ML["MLDetector (RandomForest joblib bundle)"]
    Engine --> Alerts["AlertManager (Cooldown & Dedup)"]
    Alerts --> Correlator["IncidentCorrelator (Alert Grouping)"]
    Controller -->|"Batched expired flows & sessions"| DB["SQLite WAL (data/netsentry.db)"]
    Alerts --> DB
    Correlator --> DB
    API["Flask REST API (127.0.0.1:5000)"] <--> Controller
    API <--> DB
    UI["React + Vite Dashboard (127.0.0.1:5173)"] -->|"/api proxy"| API
```

### B. Detection and Alert Data Flow

```mermaid
flowchart TD
    Pkt["Captured IPv4/IPv6 Packet Header"] --> Meta["Extract Metadata (ts, src_ip, dst_ip, proto, ports, length, tcp_flags)"]
    Meta --> Flow["FlowTracker (Normalize FlowKey 5-tuple & Update FlowRecord)"]
    Meta --> Rules["RuleEngine (SynScan, PortScan, ConnFreq, TrafficVolume, Beaconing)"]
    Flow -->|"Periodic size & completed flow features"| Rules
    Rules -->|"RuleFinding"| Supp["SuppressionPolicy (Empty Allowlist by Default)"]
    Supp -->|"Allowed"| AM["AlertManager (Per-rule/src/dst Cooldown + Occurrence Aggregation)"]
    Supp -->|"Suppressed"| Track["SuppressionTracker Telemetry"]
    AM -->|"SecurityAlert (Suspicious Indicator)"| IC["IncidentCorrelator (300s Correlation Window)"]
    AM --> DB["SQLite alerts table"]
    IC --> DB2["SQLite incidents & incident_alerts tables"]
```

### C. Application Runtime

```mermaid
sequenceDiagram
    participant User as Analyst Browser (127.0.0.1:5173)
    participant Vite as Vite Dev Server (/api proxy)
    participant Flask as Flask API (127.0.0.1:5000)
    participant Ctrl as MonitoringController
    participant SQLite as SQLite WAL (data/netsentry.db)

    User->>Vite: Open Dashboard & Poll /api/status
    Vite->>Flask: GET /api/status
    Flask->>Ctrl: get_status()
    Ctrl->>SQLite: Read persisted counts & session state
    Flask-->>User: JSON envelope (monitoring_state=stopped, ml=disabled)
    User->>Flask: POST /api/monitoring/start (selected interface)
    Ctrl->>SQLite: create_session(status=running)
    Note over Ctrl: Sniffer thread -> bounded Queue -> Consumer thread
    User->>Flask: POST /api/monitoring/stop
    Ctrl->>Ctrl: Drain queue (up to 15.0s) & flush completed flows
    Ctrl->>SQLite: finish_session(status=stopped)
```

---

## 4. Privacy Boundaries

- **Collected (header metadata only):** `timestamp`, `src_ip`, `dst_ip`, `protocol` (`TCP`, `UDP`, `ICMP`, `OTHER`), `src_port`, `dst_port`, frame/IP byte length, TCP flags (`SYN`, `ACK`, `FIN`, `RST`, `PSH`), and derived flow counters/features.
- **Not collected:** Packet payloads, HTTP/TLS application contents, DNS query names, passwords, or credentials; live monitoring uses Scapy `store=False` and does not write PCAP files.
- **Caveat:** IP addresses, ports, timestamps, and traffic volumes are still sensitive local operational data; `data/netsentry.db`, local JSONL recordings (`NETSENTRY_METADATA_RECORDING_ENABLED=true`, opt-in), and exported JSON/CSV files should be kept local.

---

## 5. Detection Explanation

- **Rule-Based IDS (`netsentry/detection/rules.py`):** Deterministic sliding-window rules (`SynScanRule`, `PortScanRule`, `ConnectionFrequencyRule`, `TrafficVolumeRule`, `BeaconingRule`). Each rule returns a `RuleFinding` with supporting metadata counters.
- **Contextual Enrichment (`PeriodicSizeContextTracker`, `HostBaselineTracker`):** `RULE_BEACONING` alerts attach `periodic_size_context` (`variability_band`, `median_bytes`, `mad_bytes`, `normalized_mad`) as **informational evidence only** (rendered in `ThreatAlertsPage.jsx`); mature `HostBaselineTracker` snapshots attach `baseline_context`. Neither changes severity, thresholds, or suppression.
- **Optional ML (`MLDetector`):** Uses the canonical 11 flow features (`FEATURE_NAMES`) from `feature_extractor.py`, but is **disabled by default** in `create_app()` and never blocks rule-based detection.

---

## 6. Processing Pipeline & Persistence Details

1. **Metadata-Only Packet Capture (`netsentry/capture/packet_sniffer.py`):**
   - `stream_packets()` maintains a continuous capture lifecycle (`store=False`) until `stop_event` is set.
   - **Non-Blocking Startup & `starting` State (`MonitoringController.start()`):** Transitions `monitoring_state` to `"starting"` under `self._lock`, releases `self._lock` during interface enumeration (`_interface_list_fn`) and `session_repository.create_session()`, and re-acquires `self._lock` to launch the consumer and capture threads (`"running"`). Concurrent `start()` calls raise `MonitoringConflictError` (`409 Conflict`), while `/api/health` and `/api/status` remain responsive.
   - **Frontend Continuity & Decoupled Health (`App.jsx`, `MonitoringControls.jsx`, `snapshotCache.js`):** `App.jsx` polls `/api/health` and `/api/status` independently via `Promise.allSettled` so slow status calls never falsely mark `API Disconnected`. `MonitoringControls.jsx` shows `"Starting..."` without auto-retrying timed-out `startMonitoring()` requests (`REQUEST_TIMEOUT`). Five data-fetching pages share `dashboardCache` (`createSnapshotStore()` in `frontend/src/utils/snapshotCache.js`) with monotonic sequence guards, `deriveSessionKey(status)` session isolation for live traffic snapshots, genuine `"—"`/skeleton first-load states, and `stale` error banners on failed refreshes.
   - **Consumer Drain Timeout & Shutdown Accounting (`MonitoringController`):** Precedence is explicit Flask config `CONSUMER_DRAIN_TIMEOUT` > `NETSENTRY_CONSUMER_DRAIN_TIMEOUT` > default `15.0`s (`> 0` finite). Shutdown waits up to the configured timeout (extended up to `max(timeout * 3.0, 45.0)` while `packets_processed` advances). On timeout, `consumer_drain_timed_out = True` is set, `monitoring_state` becomes `"error"`, and remaining items are counted in `packets_discarded_shutdown`.
2. **Bidirectional Flow Tracking & Feature Extraction (`netsentry/features/`):**
   - `FlowTracker` normalizes endpoints into direction-independent `FlowKey` 5-tuples (`None` ports kept distinct from port `0`), aggregates packet/byte/TCP-flag counters, and expires idle flows after `idle_timeout` (default `60s`).
3. **Alert Management & Correlation (`netsentry/detection/`):**
   - `SuppressionPolicy` evaluates optional explicit IPv4/IPv6 CIDR allowlists (empty by default).
   - `AlertManager` enforces per-`(rule_id, source_ip, destination_ip)` cooldown aggregation (`occurrence_count`, `first_seen`, `last_seen`) and separate `AlertFeedback`.
   - `IncidentCorrelator` groups related alerts within a 300s window into `SecurityIncident` records (`HIGH`, `MEDIUM`, `LOW` confidence) independently of individual alert triage statuses.
4. **SQLite Persistence, Retention & Maintenance (`netsentry/storage/`):**
   - `DatabaseManager` opens independent connections with `PRAGMA foreign_keys = ON`, `PRAGMA busy_timeout = 5000`, `PRAGMA journal_mode = WAL`, `BEGIN IMMEDIATE` transactions, and `SCHEMA_VERSION = 6`.
   - `RetentionManager` prunes `alerts`, `flows`, `incidents`, and terminal `monitoring_sessions` in bounded 500-row batches on startup and `stop()` when `maintenance_interval_seconds` (300s) has elapsed.
   - `netsentry/storage/maintenance.py` provides bounded local JSON/CSV export (`export_alerts()`, `export_incidents()`), read-only URI diagnostics (`inspect_database_health()`, `run_database_integrity_check()`), and explicit `run_wal_checkpoint()` (refusing when an active monitoring session exists).
5. **Offline Replay & Diagnostics (`netsentry/evaluation/replay.py`, `netsentry/utils/doctor.py`):**
   - `replay_pcap()` and `replay_metadata_jsonl()` reuse the same `TrafficAnalyzer`, `RuleEngine`, and `IncidentCorrelator` without Flask or SQLite side effects. `run_doctor()` performs read-only environment/prerequisite checks.

---

## 7. Known Limitations

- **ML v1 frozen and disabled by default:** `models/netsentry_ml_v1.joblib` was trained on UNSW-NB15 and exhibits dataset-to-live domain shift on local traffic.
- **R2 closed:** Experimental `R2` (`netsentry/ml/v2_experiment.py`) is closed as a general single-flow TCP anomaly detector (`AUROC = 0.5486` pooled in Batch 5C26).
- **UDP ML abstention:** Calibration UDP support is insufficient (`INSUFFICIENT_CALIBRATION_SUPPORT — ABSTAIN`).
- **Fixed-size periodic ambiguity & informational context:** Under metadata-only observation, fixed-size benign periodic polling overlaps with fixed-size periodic beaconing; `periodic_size_context` is informational only.
- **Heuristic false positives:** Multi-CDN browsing or high-throughput local traffic can cross default rule thresholds; alerts are Suspicious Indicators, not confirmed attacks.
- **Frontend testing scope:** 7 Node contract tests (`npm --prefix frontend test`) and `vite build` are verified; no automated headless-browser DOM test suite is configured.
