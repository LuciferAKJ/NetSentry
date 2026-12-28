# NetSentry Testing & Live Smoke-Test Guide

## Automated Verification Commands

From the project root (`NetSentry/`):

```powershell
# 1. Run read-only environment & prerequisite diagnostics
.\.venv\Scripts\python.exe main.py --doctor

# 2. Run complete Python unit & integration test suite (no admin or Npcap required)
.\.venv\Scripts\python.exe -m unittest discover -s tests -q

# 3. Verify Python syntax compilation
.\.venv\Scripts\python.exe -m compileall -q netsentry tests

# 4. Run frontend Node contract tests and build production bundle
npm --prefix frontend test
npm --prefix frontend run build
```

## Safe Manual Live-System Smoke Test (Windows 11 + Npcap)

> Only run live packet capture on a network you own or are explicitly authorized to monitor.

1. **Prerequisites:** Ensure **Npcap** is installed (with WinPcap API-compatible mode) and open an **Administrator** PowerShell terminal.
2. **Start Backend:**
   ```powershell
   .\.venv\Scripts\python.exe main.py --serve
   ```
3. **Start Frontend (in a second terminal):**
   ```powershell
   cd frontend
   npm run dev
   ```
4. **Verify Dashboard:** Open `http://127.0.0.1:5173`. Confirm `API Connected`, `Capture: stopped`, and `System Status` shows accurate subsystem states.
5. **Start Capture:** Use **Monitoring Controls** on Overview or System Status, enter your verified Wi-Fi interface GUID (e.g., `\Device\NPF_{...}`), and confirm Start.
6. **Generate Benign Authorized Traffic:** Run `ping 8.8.8.8` or browse a web page on your own machine. Confirm packet counters, protocol distribution, and active flows update on **Live Traffic** and **Network Flows**.
7. **Stop & Restart Check:** Click **Stop Monitoring**, confirm the session transitions to `stopped`, restart the Flask backend, and confirm historical alerts/completed flows remain visible via SQLite.

## Synthetic Metadata Rule-Regression Benchmark (M14)

> **Warning:** This is a controlled synthetic metadata rule-regression benchmark only. Passing results verify deterministic rule behavior and regression guards—they do **not** establish real-world detection accuracy or live-network false-positive rates.

### Running the Benchmark

```powershell
# Print per-split summary and exit 0 on pass / 1 on regression failure
.\.venv\Scripts\python.exe main.py --benchmark

# Also write a machine-readable JSON report
.\.venv\Scripts\python.exe main.py --benchmark --benchmark-out reports/synthetic_benchmark.json
```

`--benchmark` runs completely offline using metadata-only synthetic packets and never starts live capture or requires Npcap.

### Scenario Categories & Split Separation
- **Isolated Splits:** `calibration` and `evaluation` use distinct scenario IDs, non-overlapping IP/timestamp ranges, and independent metric tables (never combined into a single headline score).
- **Categories Covered (in both splits):**
  1. `benign_browsing`: ordinary HTTPS handshakes/transfers below all thresholds (negative expectations).
  2. `dns_udp_reply`: local client ephemeral UDP DNS queries + gateway replies back to ephemeral ports (negative expectations for `RULE_PORT_SCAN` and `RULE_CONN_FREQ`).
  3. `lan_multicast`: SSDP multicast discovery (`239.255.255.250:1900`) below scan/volume thresholds.
  4. `scanning`: horizontal TCP SYN scan, vertical TCP/UDP port scans, and high connection-frequency bursts.
  5. `syn_heavy_negative`: repeated TCP SYNs to a single `(dst_ip, dst_port)` (must not trigger `RULE_SYN_SCAN`).
  6. `traffic_volume`: packet/byte threshold boundaries, edge-triggered single emission, and window-expiry re-arming.
  7. `beaconing`: low-jitter periodic TCP/UDP beaconing vs. irregular high-jitter traffic and short UDP bursts.
  8. `suppression_cooldown`: global/rule-scoped allowlist suppression (verified separately without counting as detection `FN`) and cooldown occurrence aggregation.

### Metric Definitions & Limitations
- **Matching Unit:** Strict 1-to-1 matching between labeled `ExpectedEvent` episodes and emitted alerts using `first_seen` (not `occurrence_count`).
- **Undefined Metrics:** Zero-denominator `precision`, `recall`, `f1`, and `false_positive_rate` (when no explicit negative expectations exist) are reported as `null` (`N/A` in CLI output) rather than fabricated as `0.0`.
- **Limitations:** Synthetic metadata captures idealized timing/patterns and cannot substitute for labeled real-world or controlled lab PCAP ground truth.

## Real-World Replay Telemetry & Unknown-Label Semantics (M15 Batch 1)

- **Capture Duration vs. Replay Processing Duration:**
  - `capture_start_timestamp`, `capture_end_timestamp`, and `capture_duration_seconds` in `ReplayReport` measure the earliest-to-latest valid packet timestamps inside the PCAP (unavailable/`None` for empty or unusable-timestamp captures).
  - `total_replay_duration_seconds` measures CPU wall-clock time spent streaming and analyzing the file and is never used as the denominator for `alerts_per_hour`.
- **Opt-In Memory Profiling (`--profile-memory`):**
  - `tracemalloc` heap profiling is **disabled by default** in `replay_pcap()` (`measure_memory=False`), `--replay`, and `--evaluate-manifest` to avoid CPython allocation-tracing overhead on multi-minute captures.
  - When disabled, `peak_memory_bytes` and `peak_memory_mb` are `null` (`None`), representing unavailable measurements rather than `0`.
  - Pass `--profile-memory` (or `measure_memory=True`) on `--replay` or `--evaluate-manifest` when heap measurement is explicitly needed. `--profile-memory` is not valid with `--serve`.
- **Distinct Alert Episodes vs. Occurrences:**
  - `alerts_per_hour = distinct_alerts_count / capture_duration_seconds * 3600` (and `observational_alerts_per_hour` for observational alerts) counts distinct alert records, never `occurrence_count`, and returns `None` when `capture_duration_seconds` is missing or `<= 0`.
- **Background Policies (`all_negative` vs. `unknown`) & Observational Alerts:**
  - Explicit `positive` and `negative` expectations always take precedence over `unknown` windows.
  - Under `all_negative`, unmatched alerts outside `unknown` windows count as `FP`.
  - Under `unknown` (or inside explicit `unknown` windows), unmatched alerts are recorded separately as **observational alerts** (`observational_alert_count`, `observational_alerts_by_rule`) rather than `FP` or `TN`.
  - **Important:** `unknown` activity never contributes to `TP`, `FP`, `FN`, or `TN`, and **observational alert rates (`alerts_per_hour`) do not establish a verified false-positive rate**.
- **Suppression Observations:**
  - `replay_pcap()` records actual per-event `SuppressionObservation` entries (`rule_id`, `source_ip`, `destination_ip`, `timestamp`, `reason`) whenever `SuppressionPolicy.evaluate()` suppresses a finding (bounded by `DEFAULT_MAX_SUPPRESSION_OBSERVATIONS = 10_000`). If no policy is configured or suppression occurs beyond the cap, missing observations are treated conservatively rather than inferred from aggregate counters.

## Local Session Manifest Evaluation Workflow (M15 Batch 2)

> **Privacy & Git Safety:** Local `.manifest.json` files, PCAP/PCAPNG captures, and generated `--evaluation-out` JSON reports contain real IP addresses and timestamps. `.gitignore` excludes `*.pcap`, `*.pcapng`, `*.manifest.json`, `manifests/`, and non-benchmark `reports/*.json` files—never commit local manifests or captures.

### 1. Manifest Schema (`schema_version = "1.0.0"`)
Save local manifests (e.g., `data/raw/lab_session_01.manifest.json`). Relative `pcap_path` values are resolved **relative to the manifest file's directory** (remote URLs/URIs are rejected):

```json
{
  "schema_version": "1.0.0",
  "session_id": "LAB-EVAL-01",
  "split": "evaluation",
  "session_type": "mixed",
  "pcap_path": "lab_session_01.pcapng",
  "captured_at_iso": "2026-12-06T12:00:00Z",
  "environment_notes": "Authorized isolated lab test alongside background host traffic",
  "clock_offset_seconds": 0.0,
  "background_policy": "unknown",
  "allowlist_entries": [
    { "network": "192.0.2.50/32", "direction": "source", "reason": "Authorized test host" }
  ],
  "expected_events": [
    {
      "event_id": "EV-LAB-PORTSCAN-01",
      "rule_id": "RULE_PORT_SCAN",
      "source_ip": "192.0.2.10",
      "destination_ip": "198.51.100.20",
      "window_start": 1700000010.0,
      "window_end": 1700000020.0,
      "tolerance_seconds": 2.0,
      "expected_label": "positive",
      "expect_suppressed": false
    }
  ]
}
```

- **Timestamp Alignment:** `clock_offset_seconds` (default `0.0`) is **added** to PCAP-derived alert and suppression timestamps before matching against `expected_events` windows, while preserving original `capture_start_timestamp` / `capture_duration_seconds`.
- **Background Policy:** Defaults to `"unknown"` (unmatched background alerts are reported as observational alerts, not `FP`). Use `"all_negative"` only on strictly isolated captures where every non-labeled packet is verified benign.

### 2. Running Single or Multi-Session Evaluations

```powershell
# Evaluate one or multiple local session manifests offline (no live capture or Npcap)
.\.venv\Scripts\python.exe main.py --evaluate-manifest data/raw/cal_01.manifest.json data/raw/eval_01.manifest.json

# Write structured per-session and per-split JSON output
.\.venv\Scripts\python.exe main.py --evaluate-manifest data/raw/cal_01.manifest.json data/raw/eval_01.manifest.json --evaluation-out reports/session_evaluation.json
```

### 3. Per-Split Aggregation & Metric Interpretation
- `calibration` and `evaluation` splits are always reported separately (never tune thresholds from `evaluation` sessions).
- Split metrics (`Precision`, `Recall`, `F1`, `FPR`) are recomputed from **summed raw counts** (`TP`, `FP`, `FN`, and explicitly defined `TN`) across sessions—never by averaging per-session percentages. `alerts_per_hour` and `observational_alerts_per_hour` use `sum(distinct_alerts) / sum(capture_duration_seconds) * 3600`.
- **Four Distinct Evaluation Categories (do not conflate):**
  1. **Synthetic regression metrics (`--benchmark`):** Deterministic rule-logic regression guard only.
  2. **Labeled controlled-lab metrics (`--evaluate-manifest` with `positive`/`negative` windows):** Measures detection/suppression on authorized lab scenarios.
  3. **Benign observational alert rates (`alerts_per_hour` under `unknown`):** Measures alert volume on real traffic without implying a verified false-positive rate.
  4. **General real-world detection accuracy:** Remains unknown without large, independently labeled ground-truth captures across diverse environments.

### 4. M17.1 Local Activity Session Corpus & Templates

Reusable, sanitized session corpus templates live in `data/corpus/templates/` (containing only placeholder RFC 5737 / RFC 1918 / IPv6 documentation addresses—never real IPs or PCAPs):
- `data/corpus/templates/m17_calibration_corpus.templates.json` (`M17-CAL-01-IDLE` through `M17-CAL-08-PERIODIC-LAB`)
- `data/corpus/templates/m17_evaluation_corpus.templates.json` (`M17-EVAL-01-IDLE-LONG` through `M17-EVAL-08-PERIODIC-TCP-LAB`)

**Local file naming & privacy convention:**
- Save actual local captures in `data/raw/<session_id_lower>.pcapng` and per-session manifests in `data/raw/<session_id_lower>.manifest.json` (both `*.pcapng` and `*.manifest.json` are excluded by `.gitignore`).
- Capture only on authorized hosts/isolated lab targets; never generate scan or flood traffic against external hosts or public services.

**Labeling rules:**
- `positive`: Only for explicitly controlled, verified activity windows expected to trigger a specific rule (e.g., authorized isolated lab scan or periodic sink heartbeat).
- `negative`: Only for sufficiently characterized windows where the target rule is verified not to trigger (e.g., controlled multicast discovery or verified single-transfer download window).
- `unknown` (`background_policy: "unknown"`): Default for all uncontrolled Windows/Wi-Fi background traffic (including idle and browsing captures). Never label an entire real capture `"all_negative"` merely because it was intended to be benign, and never treat `observational_alerts_per_hour` as a false-positive rate.
- This local corpus measures reproducibility and rule behaviour on small controlled captures—not statistically representative real-world accuracy.

### 5. M17.2 Opt-In Noise-Control Configuration

`NoiseControlConfig` (`netsentry/detection/suppression.py`) provides opt-in noise control while keeping default detection behaviour completely unchanged:
- `NETSENTRY_BEACONING_STEADY_STATE_COOLDOWN_SECONDS`: Float in `[0.0, 86400.0]` (default `0.0`, disabled). When `> 0`, `BeaconingRule` consolidates unchanged steady-state findings within the configured window while still re-alerting if `median_interval` shifts by `> 25%` or `jitter_ratio` shifts by `> 0.10`. Global `AlertManager` cooldown (`60.0s`) is unchanged.
- `NETSENTRY_DNS_RESOLVER_IPS`: Comma-separated list of **exact** IPv4/IPv6 host addresses (default empty; CIDR ranges are rejected). Each configured IP generates an exact `/32` or `/128` `destination` `AllowlistEntry` scoped strictly to `RULE_BEACONING`.

```powershell
# Example opt-in environment configuration (PowerShell)
$env:NETSENTRY_BEACONING_STEADY_STATE_COOLDOWN_SECONDS = "300"
$env:NETSENTRY_DNS_RESOLVER_IPS = "10.0.0.53,fd00::53"
```

- **Important:** Allowlisting suppresses **alerts only**, never network packets or OS traffic. Never infer improved real-world precision/FPR from synthetic comparative runs, and do not enable implicit private-IP or broad `UDP/53` suppression.

### 6. M17.3 Capture Protocol, Activity Logs & Analyst Triage

- See [`docs/M17_3_CAPTURE_AND_TRIAGE_PROTOCOL.md`](M17_3_CAPTURE_AND_TRIAGE_PROTOCOL.md) for the complete 8-category capture protocol, analyst triage guide (evidence keys, initial vs. latest evidence, occurrence vs. alert records, incidents), and controlled calibration-vs-evaluation comparison steps.
- Use `data/corpus/templates/m17_activity_log.template.json` to record actual activity timestamps and reviewed labels, then convert reviewed logs to validated manifests with:
  ```powershell
  .\.venv\Scripts\python.exe main.py --build-manifest data\corpus\local\calibration\session.activity_log.json --manifest-out data\corpus\local\calibration\session.manifest.json
  ```

---

## GitHub Actions CI (`.github/workflows/ci.yml`)

NetSentry includes a read-only (`permissions: contents: read`) GitHub Actions workflow triggered on pushes to `main`, pull requests targeting `main`, and manual `workflow_dispatch`:

- **Backend (`windows-latest`, Python `3.13`):** Installs pinned dependencies from `requirements.txt`, runs `python -m compileall -q netsentry tests main.py`, and executes `python -m unittest discover -s tests -q`. The suite is expected to run `476` tests with `1` documented skip (`tests.test_e2e_system.TestEndToEndSystem.test_trained_official_bundle_loads_if_present`, which skips cleanly when the excluded `models/netsentry_ml_v1.joblib` artifact is absent).
- **Frontend (`ubuntu-latest`, Node.js `24`):** Installs locked dependencies via `npm ci --prefix frontend`, runs `npm --prefix frontend test` (`7` contract tests), and verifies the Vite production build via `npm --prefix frontend run build`.
- **Live Capture Exclusion:** Live Npcap packet capture, Administrator privileges, private corpus recordings, and pre-trained ML bundles are intentionally excluded from hosted CI because GitHub-hosted runners do not provide authorized local network interfaces or Npcap capture environments.
