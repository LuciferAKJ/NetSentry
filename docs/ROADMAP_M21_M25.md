# NetSentry — M21 to M25 Roadmap

**Date:** 2026-12-24
**Baseline:** M20 Closed (`453/453` unit tests passing, `netsentry/ml/v2_experiment.py` isolated, `models/netsentry_ml_v1.joblib` frozen and disabled by default).
**Scope Constraint:** Metadata-only, local-first Windows 11 / 8 GB RAM architecture. No deep learning, cloud deployment, multi-user auth, DPI/payload inspection, active scanning, or VM dependencies.

---

## 1. Current Baseline & Engineering Gap Assessment

| Area | Classification | Evidence-Based Finding |
|---|---|---|
| 1. Functional completeness | **Already complete (core)** | Capture, flow tracking, 5 rules, suppression, correlation, SQLite WAL v6, REST API, React UI, and JSONL/PCAP replay all operational. |
| 2. Detection reliability & alert quality | **Important improvement** | `BeaconingRule` fires on benign periodic polling (Batch 5C28/5C29); optional informational context (e.g. `norm_size_mad` for variable-size periodic flows) can aid triage without changing thresholds. |
| 3. Capture lifecycle & backpressure | **Important improvement** | Batch 5C28 showed default `15s`/`45s` consumer drain timed out under loopback bursts (`discarded=1412/3055`) without `drain_timeout=120.0`; `activity_log.py` lacks explicit post-join `server_thread.is_alive()` guard. |
| 4. Data integrity & SQLite retention | **Important improvement** | WAL v6 + `RetentionManager` work, but read-only alert/incident/session export and DB integrity/backup diagnostics are missing. |
| 5. API correctness & error handling | **Already complete** | Consistent JSON envelopes and status codes across `/api/*` (`docs/API.md`). |
| 6. Frontend usability & consistency | **Important improvement** | React UI (`frontend/src/pages/*`) predates M20 closeout semantics; documentation/privacy/status views should clearly reflect ML disabled-by-default and suppression vs packet-drop telemetry. |
| 7. Security & privacy | **Already complete** | Strict `127.0.0.1` binding, `debug=False`, metadata-only allowlist (`netsentry.metadata.v1`), zero payload storage. |
| 8. Performance (Windows 11 / 8 GB) | **Optional polish** | Consumer worker throughput (~10–15 pps under heavy SQLite alert persistence) can be profiled/batched if needed. |
| 9. Installation & reproducibility | **Important improvement** | `README.md` setup is manual; a lightweight preflight/health CLI check would improve reproducibility. |
| 10. Testing & regression protection | **Already complete (backend)** / **Optional polish (frontend)** | `453/453` Python `unittest` passing; frontend needs repeatable `npm run build` + smoke verification. |
| 11. Documentation & portfolio presentation | **Important improvement** | `README.md` and `docs/` need final alignment with M20 closeout and M21–M25 completion. |

---

## 2. Prioritization (Smallest Credible Portfolio Scope)

Ranked by **reliability impact -> user-visible value -> engineering risk -> effort**:
1. **Mandatory:** M21 (Capture/drain resilience) -> M22 (Alert triage context & UI clarity) -> M24 (Frontend consistency & build check) -> M25 (Docs & release gate).
2. **Optional / Scope-bounded:** M23 (Read-only JSON/CSV export & DB maintenance CLI) — valuable for analyst workflows, kept strictly local and lightweight.

---

## 3. Milestone Definitions (M21–M25)

### M21 — Capture & Consumer Drain Resilience (**CLOSED**)
- **Objective:** Eliminate shutdown consumer-drain discards under local loopback bursts and harden thread-termination guarantees.
- **Why it matters:** Prevents silent packet discards on busy Windows hosts (`Batch 5C28` finding) and preserves M20 test stability.
- **Deliverables (Completed):**
  - `M21-A`: `NETSENTRY_CONSUMER_DRAIN_TIMEOUT` (`DEFAULT_DRAIN_TIMEOUT_SECONDS = 15.0`, strict finite `> 0` validation), `consumer_drain_timed_out` observability, and `run_bounded_benign_loopback_udp_session()` post-join `server_thread.is_alive()` guard in `netsentry/capture/activity_log.py`.
  - `M21-B`: Verified `CONSUMER_DRAIN_TIMEOUT` > `NETSENTRY_CONSUMER_DRAIN_TIMEOUT` > `15.0`s precedence in `create_app()`, `_run_capture_loop()` `consumer_drain_timed_out` parity on unexpected capture exit, and deterministic lifecycle/failure tests in `tests/test_capture_queue.py`.
- **Modules:** `netsentry/dashboard/monitoring_controller.py`, `netsentry/dashboard/app.py`, `netsentry/capture/activity_log.py`.
- **Dependencies:** M20 closed.
- **Acceptance Criteria:** Zero silent discards; `server_thread.is_alive()` never silently ignored; `10/10` UDP burst stress pass; full `unittest` suite passing.
- **Definition of Done:** **MET** (M21-A and M21-B verified cleanly).

### M22 — Alert Triage Context & Variable-Size Periodic Enrichment (**CLOSED**)
- **Objective:** Surface clear informational context on alerts/incidents (baseline context, suppression telemetry, optional bounded variable-size periodic note) without modifying rule thresholds or enabling ML.
- **Why it matters:** Helps analysts distinguish variable-size periodic benign exchanges from fixed-size alerts (`Batch 5C29`) while keeping heuristic rules intact.
- **Deliverables (Completed):**
  - `PeriodicSizeContextTracker` (`netsentry/features/periodic_context.py`, bounded `OrderedDict` `<= 2,000` keys × `deque(maxlen=20)`, `ttl=3600s`, `min_samples=5`) computing `normalized_mad = MAD / median` from existing `FlowRecord` byte counts.
  - Informational `evidence["periodic_size_context"]` enrichment on `RULE_BEACONING` alerts in `RuleEngine._dispatch_finding()` (`netsentry/detection/rule_engine.py`), with `status="unavailable"` for `< 5` samples or zero median.
  - Deterministic unit & non-interference regression tests in `tests/test_periodic_context.py`.
- **Modules:** `netsentry/features/periodic_context.py`, `netsentry/detection/rule_engine.py`, `tests/test_periodic_context.py`.
- **Dependencies:** M21.
- **Acceptance Criteria:** Existing rule firing counts unchanged; memory bounded; M14/M16/M19 regression tests pass; zero SQLite schema or ML changes.
- **Definition of Done:** **MET** (M22 verified cleanly).

### M23 — Local Export, DB Maintenance & CLI Diagnostics (**CLOSED**)
- **Objective:** Provide read-only JSON/CSV export of alerts/incidents and safe SQLite WAL integrity/maintenance CLI commands.
- **Why it matters:** Makes NetSentry genuinely useful for offline analyst reporting and portfolio demos.
- **Deliverables (Completed):**
  - `netsentry/storage/maintenance.py`: `export_alerts()`, `export_incidents()` (`netsentry.export.v1` JSON and UTF-8 CSV, bounded `max_records`, atomic non-overwriting write by default), read-only `inspect_database_health()` & `run_database_integrity_check()`, and explicit `run_wal_checkpoint()` (refuses when active monitoring session exists).
  - `main.py` CLI flags: `--db-diagnostics`, `--db-integrity-check`, `--db-wal-checkpoint` (`--checkpoint-mode`, `--format json|text`), `--export-alerts`, `--export-incidents` (`--export-format`, `--export-limit`, `--overwrite`, `--db-path`).
  - Deterministic unit & CLI tests in `tests/test_storage_maintenance.py`.
- **Modules:** `netsentry/storage/maintenance.py`, `main.py`, `tests/test_storage_maintenance.py`.
- **Dependencies:** M22.
- **Acceptance Criteria:** Exports exclude payloads, respect pagination/limits and overwrite protection, and pass WAL/integrity/CLI tests without starting Flask.
- **Definition of Done:** **MET** (M23 verified cleanly).

### M24 — Frontend Consistency & Automated Build Verification (**COMPLETE**)
- **Objective:** Align React dashboard pages with current backend semantics (ML disabled by default, suppression vs packet-drop clarity, empty/error states, `periodic_size_context` informational rendering, `metadata_recording` & drain-timeout telemetry) and verify `npm run build`.
- **Why it matters:** Eliminates UI/backend drift across the 8 dashboard pages.
- **Deliverables (Completed):** Updated `formatters.js`, `OverviewPage.jsx`, `LiveTrafficPage.jsx`, `NetworkFlowsPage.jsx`, `ThreatAlertsPage.jsx`, `IncidentsPage.jsx`, `SystemStatusPage.jsx`, `PrivacyPage.jsx`, and `DocumentationPage.jsx`; verified `frontend` production build.
- **Modules:** `frontend/src/utils/formatters.js`, `frontend/src/pages/*`.
- **Dependencies:** M22, M23.
- **Acceptance Criteria:** `npm run build` exits `0` with zero errors; all pages handle empty/offline API states cleanly without defaulting missing values to `0` or overclaiming ML/periodic-context semantics.
- **Tests / Gates:** `npm --prefix frontend test` (`node --test tests/contract.test.mjs`) + `npm --prefix frontend run build` + `git diff --check`.
- **Known Limitation:** No headless-browser test runner is configured; runtime DOM rendering is not exercised in CI, and `vite build` transforms ~2,330 ESM modules (`recharts`, `react-markdown`, `lucide-react`) which takes ~13–15 minutes on this 8 GB Windows laptop.

### M25 — Reproducibility, Documentation Alignment & Final Release Gate (**CLOSED**)
- **Objective:** Synchronize all documentation (`README.md`, `docs/*.md`), add a lightweight read-only environment preflight (`--doctor`), and execute the final end-to-end release audit.
- **Why it matters:** Delivers a clean, reproducible, portfolio-ready repository.
- **Deliverables (Completed):** `netsentry/utils/doctor.py` (`run_doctor()`), `--doctor` CLI flag in `main.py`, deterministic tests in `tests/test_storage_maintenance.py`, and aligned `README.md`, `docs/TESTING.md`, and `docs/PROJECT_STATUS.md`.
- **Modules:** `netsentry/utils/doctor.py`, `main.py`, `tests/test_storage_maintenance.py`, `README.md`, `docs/*`.
- **Dependencies:** M21–M24.
- **Acceptance Criteria:** `main.py --doctor` + `unittest discover` (`0` failures) + M14/M16 gates + `npm --prefix frontend test` + `npm --prefix frontend run build` + `compileall` + `git diff --check` + `STAGED=0`.
- **Definition of Done:** **MET** — all M21–M25 acceptance criteria verified.
