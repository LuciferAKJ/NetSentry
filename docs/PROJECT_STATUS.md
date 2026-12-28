# NetSentry — Project Status

**Last Updated:** 2026-12-25
**Current Baseline:** **M25 CLOSED** (Final Planned Milestone Complete)

---

## 1. Milestone Status (M1–M20)

| Range | Scope | Status | Evidence |
|---|---|---|---|
| **M1–M15** | Core metadata capture, `FlowTracker`, 5 heuristic rules, SQLite WAL v6, `AlertManager`, `IncidentCorrelator`, Flask API, React UI, PCAP replay | **COMPLETE** | `README.md`, `docs/ARCHITECTURE.md`, `docs/API.md` |
| **M16–M18** | Alert quality audit, ground-truth manifests, benchmark & session evaluation | **COMPLETE** | `docs/M16_ALERT_QUALITY_AUDIT.md`, `docs/M17_3_CAPTURE_AND_TRIAGE_PROTOCOL.md` |
| **M19** | Host baseline staging/quarantine, suppression telemetry, retention & crash recovery | **COMPLETE** | `docs/ARCHITECTURE.md` |
| **M20** | ML v1 domain-shift audit, metadata-only JSONL recorder/replay/annotations, R2 evaluation & closure, benign periodic corpus, temporal audit, test stabilization | **CLOSED** | `reports/m20/M20-FINAL-CLOSEOUT.md` (excluded from public source preview) |
| **M21** | Capture & consumer drain resilience (`NETSENTRY_CONSUMER_DRAIN_TIMEOUT`, config precedence, UDP helper `is_alive()` guard, lifecycle failure parity) | **CLOSED** | [ROADMAP_M21_M25.md](ROADMAP_M21_M25.md) |
| **M22** | Alert triage context & variable-size periodic enrichment (`PeriodicSizeContextTracker`, non-decision `periodic_size_context` on `RULE_BEACONING` alerts) | **CLOSED** | [ROADMAP_M21_M25.md](ROADMAP_M21_M25.md) |
| **M23** | Local JSON/CSV alert & incident export, read-only SQLite diagnostics/integrity checks, explicit WAL checkpoint, and offline CLI commands | **CLOSED** | [ROADMAP_M21_M25.md](ROADMAP_M21_M25.md) |
| **M24** | Frontend consistency across all 8 pages, honest missing/unavailable formatting, `periodic_size_context` informational rendering, `metadata_recording` & drain-timeout telemetry, and Vite production build | **CLOSED WITH DOCUMENTED LIMITATION** | [ROADMAP_M21_M25.md](ROADMAP_M21_M25.md) |
| **M25** | Reproducibility, `--doctor` read-only CLI diagnostics, documentation alignment (`README.md`, `docs/TESTING.md`), and final release gate | **CLOSED** | [ROADMAP_M21_M25.md](ROADMAP_M21_M25.md) |

---

## 2. Current Architecture & Production ML Decision

- **Operational Detection Path:** Deterministic metadata-only heuristic `RuleEngine` (`RULE_SYN_SCAN`, `RULE_PORT_SCAN`, `RULE_CONN_FREQ`, `RULE_TRAFFIC_VOLUME`, `RULE_BEACONING`) + `SuppressionPolicy` + `AlertManager` + `IncidentCorrelator` + `HostBaselineTracker` -> SQLite WAL (`data/netsentry.db`, `SCHEMA_VERSION = 6`) -> Flask (`127.0.0.1:5000`) -> React (`127.0.0.1:5173`).
- **Production ML Decision:** **NOT READY.** `models/netsentry_ml_v1.joblib` remains **frozen and disabled by default** (`ml_enabled=False`). `R2` (`netsentry/ml/v2_experiment.py`) is **CLOSED** as a general single-flow TCP anomaly detector (`AUROC = 0.5486` pooled in Batch 5C26) and is not imported in any production path.

---

## 3. Known Limitations & Deferred Work

- **Fixed-size periodic ambiguity:** Under metadata-only observation, fixed-size benign periodic polling overlaps with fixed-size controlled-positive beaconing (Batch 5C29).
- **Consumer drain under loopback bursts:** `CONSUMER_DRAIN_TIMEOUT` / `NETSENTRY_CONSUMER_DRAIN_TIMEOUT` (default `15.0`s) is now configurable and strictly validated (`> 0` finite), with `consumer_drain_timed_out` observability on both `stop()` and unexpected capture exit (**M21**).
- **UDP ML calibration:** `INSUFFICIENT_CALIBRATION_SUPPORT — ABSTAIN` (`13 < 15` multi-packet flows across `2 < 3` sessions); deferred.
- **M20/M21 UDP helper termination:** `run_bounded_benign_loopback_udp_session()` in `netsentry/capture/activity_log.py` verifies `server_thread.is_alive()` after `join()` and fails closed without reporting incomplete stats.

---

## 4. Current Test Baseline & Release Status

- **Doctor Diagnostics:** `.\.venv\Scripts\python.exe main.py --doctor` (read-only environment, dependency, Npcap, SQLite, ML, and frontend check).
- **Python Suite:** 476 passing tests (`unittest discover -s tests -q`, M14/M16 regression gates, `compileall -q netsentry tests`, `git diff --check`).
- **Frontend Build & Tests:** `npm --prefix frontend test` (`node --test tests/contract.test.mjs`, 7 passing contract tests) and `npm --prefix frontend run build` (`vite build`) verified; no headless-browser test runner is configured.
- **Release Status:** **M25 CLOSED** (plus P1–P3-D portfolio hardening complete).
