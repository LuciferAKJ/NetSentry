# NetSentry M17.3 Capture, Activity Log & Analyst Triage Protocol

This document defines the practical, privacy-preserving workflow for capturing local PCAP/PCAPNG sessions, converting reviewed operator activity logs into validated manifests, triaging alerts/incidents, and running controlled comparisons of M17.2 opt-in noise-control policies without leaking held-out evaluation data.

> **Privacy & Safety Rules**
> - Metadata-only processing (`replay_pcap()` and `extract_packet_metadata()` never store or inspect packet payloads).
> - Never store credentials, cookies, URLs, or sensitive application content in activity logs or manifests.
> - Keep all local `.pcap`, `.pcapng`, `.manifest.json`, `.activity_log.json`, SQLite `.db`, and local `--evaluation-out` JSON reports **outside Git** (enforced by `.gitignore` and `data/corpus/local/`).
> - Lab scanning and periodic-traffic tests must target **only** an isolated local lab or explicitly owned test hosts. Never generate scan/attack traffic against public systems.
> - Designed for Windows 11 with 8 GB RAM: keep individual captures short (1–10 minutes) and replay streaming-only via `--evaluate-manifest` (no `rdpcap`, no cloud/multi-user dependencies).

---

## 1. Local Capture Protocol (8 Activity Categories)

The M17 corpus templates live in:
- Calibration: `data/corpus/templates/m17_calibration_corpus.templates.json` (`M17-CAL-01` .. `M17-CAL-08`)
- Held-out evaluation: `data/corpus/templates/m17_evaluation_corpus.templates.json` (`M17-EVAL-01` .. `M17-EVAL-08`)

Copy local captures and reviewed logs into a gitignored folder such as `data/corpus/local/calibration/` and `data/corpus/local/evaluation/`. Never reuse PCAP files, session IDs, or event IDs across `calibration` and `evaluation`.

| Category | Calibration Session (`split=calibration`) | Held-Out Evaluation Session (`split=evaluation`) | Duration & Env Notes | Intended Activity & Expected Src/Dst/Proto | Event Window & Label Policy (`positive` / `negative` / `unknown`) | Background Policy |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Idle baseline** | `M17-CAL-01-IDLE` (`m17_cal_01_idle.pcapng`) | `M17-EVAL-01-IDLE-LONG` (`m17_eval_01_idle_long.pcapng`) | Cal: 5 min daytime; Eval: 10 min evening; Windows 11 host with user apps closed | Passive host idle; OS/background endpoints unknown | `expected_events: []`. Any alerts are **observational** (`observational_alert_count`), never verified `FP` or `TN`. | `unknown` (uncontrolled) |
| **2. Ordinary browser activity** | `M17-CAL-02-BROWSING` (`m17_cal_02_browsing.pcapng`) | `M17-EVAL-02-BROWSING-MIXED` (`m17_eval_02_browsing_mixed.pcapng`) | Cal: 3 min multi-tab HTTPS; Eval: 6 min streaming + web apps (IPv4/IPv6) | Normal browsing (`local_host -> public CDNs`, TCP/443, UDP/443 QUIC, DNS/53) | `expected_events: []` (or explicit `unknown` windows). Do **not** label entire capture `negative`; treat alerts as observational. | `unknown` (uncontrolled) |
| **3. Controlled download** | `M17-CAL-03-DOWNLOAD` (`m17_cal_03_download.pcapng`) | `M17-EVAL-03-DOWNLOAD-CHUNKED` (`m17_eval_03_download_chunked.pcapng`) | Cal: 2 min 10 MB single-stream HTTPS; Eval: 4 min 25 MB multi-stream HTTP/3 from local test server | `test_server -> local_host`, TCP/443 or UDP/443 | Explicit `RULE_TRAFFIC_VOLUME` window (`actual_start..actual_end` +/- `5s`, `source_ip=<test_server>`), `expected_label="negative"` **only** for that verified download flow. | `unknown` |
| **4. Local DNS activity** | `M17-CAL-04-DNS` (`m17_cal_04_dns.pcapng`) | `M17-EVAL-04-DNS-IPV6` (`m17_eval_04_dns_ipv6.pcapng`) | Cal: 2 min UDP/53 bursts; Eval: 4 min IPv6/IPv4 queries at 14–25s intervals | `local_host -> local_resolver_ip`, UDP/53 | Explicit `RULE_BEACONING` window (`actual_start..actual_end` +/- `5s`), `expected_label="unknown"` (or `expect_suppressed=true` during opt-in DNS allowlist testing). | `unknown` |
| **5. Local multicast discovery** | `M17-CAL-05-MULTICAST` (`m17_cal_05_multicast.pcapng`) | `M17-EVAL-05-MULTICAST-V6` (`m17_eval_05_multicast_v6.pcapng`) | Cal: 3 min IPv4 mDNS (`224.0.0.251:5353`) + SSDP (`239.255.255.250:1900`); Eval: 4 min IPv6 mDNS (`ff02::fb:5353`) at 18s intervals | `local_host -> multicast_group`, UDP/5353 or UDP/1900 | Explicit `RULE_BEACONING` window (`actual_start..actual_end` +/- `5s`), `expected_label="negative"` (verifies multicast exclusion). | `unknown` |
| **6. Outbound authorized lab fanout** | `M17-CAL-06-OUTBOUND-FANOUT` (`m17_cal_06_outbound_fanout.pcapng`) | `M17-EVAL-06-OUTBOUND-MIXED-FANOUT` (`m17_eval_06_outbound_mixed_fanout.pcapng`) | Cal: 1 min 20-port TCP SYN sweep to one owned lab host; Eval: 2 min 6-host x 6-port TCP SYN sweep in isolated lab | `local_host -> isolated_lab_target(s)`, TCP SYN | Explicit `RULE_SYN_SCAN` window (`actual_start..actual_end` +/- `2s`), `expected_label="positive"`. | `unknown` |
| **7. Inbound authorized lab probes** | `M17-CAL-07-INBOUND-LAB` (`m17_cal_07_inbound_lab.pcapng`) | `M17-EVAL-07-INBOUND-LAB-MULTI` (`m17_eval_07_inbound_lab_multi.pcapng`) | Cal: 1 min 18 TCP SYNs across ports 20..37 from owned lab peer; Eval: 2 min 24 TCP SYNs with RST replies across 24 ports | `lab_peer -> local_host`, TCP SYN | Explicit `RULE_SYN_SCAN` window (`actual_start..actual_end` +/- `2s`), `expected_label="positive"`. | `unknown` |
| **8. Controlled periodic lab traffic** | `M17-CAL-08-PERIODIC-LAB` (`m17_cal_08_periodic_lab.pcapng`) | `M17-EVAL-08-PERIODIC-TCP-LAB` (`m17_eval_08_periodic_tcp_lab.pcapng`) | Cal: 2 min UDP/8443 heartbeat every 15s; Eval: 3 min TCP/8443 every 22s (+/-2s jitter) to owned lab sink | `local_host -> lab_sink`, UDP/8443 or TCP/8443 | Explicit `RULE_BEACONING` window (`actual_start..actual_end` +/- `5s`, starting after initial >=5 intervals), `expected_label="positive"`. | `unknown` |

---

## 2. Activity Log & Manifest Generation Workflow

Use `data/corpus/templates/m17_activity_log.template.json` as the template for each recorded session.

### Required Activity Log Fields
- **Session metadata:** `schema_version` (`"1.0.0"`), `session_id`, `split` (`calibration` or `evaluation`), `session_type`, `pcap_path` (local path relative to the log file; URLs rejected), `captured_at_iso` (ISO-8601 with timezone/`Z`), `environment_notes`, `clock_offset_seconds`, `timestamp_uncertainty_seconds`, `background_policy` (keep `"unknown"` unless every background flow is genuinely characterized).
- **Per-activity entries (`activities[]`):** `activity_id`, `description`, `planned_start_iso`, `planned_end_iso`, `actual_start_iso`, `actual_end_iso`, `expected_behavior`, `reviewed_label` (`positive`, `negative`, `unknown`, or `observational`), `deviations`, `operator_notes`, plus optional `rule_id`, `source_ip`, `destination_ip`, `protocol`, `tolerance_seconds`, `expect_suppressed`.

### Timestamp & Clock-Offset Mapping
1. **Planned vs. Actual:** `planned_start_iso` / `planned_end_iso` document intent only. Manifest event windows (`window_start`, `window_end`) are **always** derived from `actual_start_iso` / `actual_end_iso` converted to UTC Unix epoch seconds.
2. **Timestamp Uncertainty:** `tolerance_seconds` in the generated manifest is `max(activity.tolerance_seconds, timestamp_uncertainty_seconds)`.
3. **Clock Offset (`clock_offset_seconds`):** `evaluate_session_manifest()` adds `clock_offset_seconds` to replayed alert/suppression timestamps (`adjusted = capture_ts + clock_offset_seconds`) without mutating raw PCAP metadata. Set `clock_offset_seconds = log_epoch - pcap_epoch` when the capture host clock differs from the operator log clock.
4. **Observational Activities:** Entries with `reviewed_label: "observational"` stay in the activity log for auditability without emitting `ExpectedEvent` rows, preventing uncontrolled background traffic from being mislabeled `negative`.

### Converting & Validating Manifests
```powershell
.\.venv\Scripts\python.exe main.py --build-manifest data\corpus\local\calibration\m17_cal_08.activity_log.json --manifest-out data\corpus\local\calibration\m17_cal_08.manifest.json
```
`--build-manifest` validates the activity log, checks that the referenced PCAP file exists on disk, writes the manifest, and validates the output with `load_session_manifest()`.

---

## 3. Analyst Triage Workflow

When reviewing alerts and incidents in the dashboard (`ThreatAlertsPage`, `IncidentsPage`) or JSON reports:

1. **Beaconing (`RULE_BEACONING`)**:
   - Inspect `destination_scope` (`private_rfc1918`, `unique_local_ipv6`, `link_local`, `multicast`, `global_unicast`, `reserved_or_special`), `median_interval_seconds`, `interval_count`, and `jitter_ratio`.
   - Multicast destinations are excluded by default; private/global unicast periodic flows still alert so internal C2/heartbeat behavior is visible.
   - If opt-in `steady_state_cooldown_seconds > 0` is active, steady-period repeats are suppressed while a material period/jitter shift still triggers a new occurrence/alert.

2. **Traffic Volume (`RULE_TRAFFIC_VOLUME`)**:
   - Inspect `direction_role` (`initiator_originated`, `responder_reply`, `unknown`), `source_scope`, `flow_initiator_ip`, `flow_responder_ip`, `flow_forward_packets`, and `flow_reverse_packets`.
   - **Important:** `TrafficVolumeRule` thresholds (`max_packets=100`, `max_bytes=100_000` in `10s`) remain unchanged; inbound file downloads often appear with `direction_role="responder_reply"` and high `flow_forward_packets` / `flow_reverse_packets` asymmetry. Verify whether `source_ip` is an expected CDN/download server before treating it as outbound exfiltration.

3. **SYN Scan (`RULE_SYN_SCAN`)**:
   - Inspect `scan_type`, `syn_count`, `distinct_ports_count`, `distinct_ips_count`, `flow_syn_count`, and `handshake_outcomes` (`completed`, `unanswered`, `rejected_rst`, `incomplete_ambiguous`).
   - **Important:** Ordinary browser multi-tab fanout can satisfy `syn_count >= 15` and `distinct_ips_count >= 5`, but typically shows mostly `completed` handshakes (`forward_syn`, `reverse_syn`, `reverse_ack`, `forward_ack` all `> 0`), whereas unacknowledged/filtered scans show `unanswered` or `rejected_rst`.

4. **Initial vs. Latest Evidence & Occurrence Counts**:
   - A single `SecurityAlert` record represents one `(rule_id, source_ip, destination_ip)` episode across cooldown suppression, incrementing `occurrence_count` and updating `last_seen`.
   - `evidence.initial_evidence` preserves the **1st occurrence** snapshot (matching `description`), while top-level `evidence` fields reflect the **latest occurrence** at `last_seen`. Always check both when triage spans multiple minutes.

5. **Correlated Incidents vs. Confirmed Malicious Activity**:
   - `SecurityIncident` groups related alerts within `300s` using explainable rules (`correlation_reasons`, `confidence`: `LOW` / `MEDIUM` / `HIGH`, `evidence_summary`).
   - **High incident confidence or multiple occurrences is correlation strength, not confirmation of maliciousness.** Benign bursts (downloads + browser SYN fanout) can correlate if they share an IP within 300s; confirm against activity logs or host context before marking `CONFIRMED_SUSPICIOUS`.

---

## 4. Controlled Evaluation Protocol (Preventing Held-Out Leakage)

Follow these five steps strictly in order:

- **Step A — Calibration Baseline (Default Config):**
  Ensure `NETSENTRY_BEACONING_STEADY_STATE_COOLDOWN_SECONDS` and `NETSENTRY_DNS_RESOLVER_IPS` are unset, then run:
  ```powershell
  .\.venv\Scripts\python.exe main.py --evaluate-manifest data\corpus\local\calibration\*.manifest.json --evaluation-out reports\local_cal_default.json
  ```
- **Step B — Calibration Opt-In Noise-Control Comparison:**
  Evaluate the **exact same calibration manifests** with opt-in M17.2 settings:
  ```powershell
  $env:NETSENTRY_BEACONING_STEADY_STATE_COOLDOWN_SECONDS = "300"
  $env:NETSENTRY_DNS_RESOLVER_IPS = "<exact_local_dns_resolver_ip>"
  .\.venv\Scripts\python.exe main.py --evaluate-manifest data\corpus\local\calibration\*.manifest.json --evaluation-out reports\local_cal_noise_control.json
  ```
- **Step C — Structured Comparison (Calibration Only):**
  Compare `reports\local_cal_default.json` vs. `reports\local_cal_noise_control.json` across:
  1. **Verified positive events (`TP`, `FN`)** — verify periodic lab traffic (`EV-M17-CAL-BEACON-01`) and scans still fire.
  2. **Verified negative windows (`TN`, `FP`)** — verify controlled download and multicast behavior.
  3. **Unknown background & observational alerts** (`observational_alert_count`, `observational_alerts_by_rule`).
  4. **Suppression telemetry** (`suppression.suppressed_by_allowlist` vs. `suppression.suppressed_by_cooldown` and `suppression_observations_count`).
  5. **Distinct alerts vs. occurrence counts** and per-rule counts.
- **Step D — Lock Configuration:**
  Select and freeze `NETSENTRY_BEACONING_STEADY_STATE_COOLDOWN_SECONDS` and `NETSENTRY_DNS_RESOLVER_IPS` based **exclusively** on calibration results.
- **Step E — Single Held-Out Evaluation Run:**
  Run `--evaluate-manifest` **once** on `data\corpus\local\evaluation\*.manifest.json` using the locked configuration. **Never** adjust configuration after seeing held-out evaluation results and then re-report them as independent validation.

> **Metric Reporting Rule:** Never report `precision`, `recall`, `F1`, or `FPR` when `background_policy="unknown"` lacks verified `positive`/`negative` windows (`TN` is `N/A` / `None`, and observational alerts are never `FP`).
