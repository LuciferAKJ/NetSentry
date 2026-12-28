# NetSentry ML Evaluation Report (UNSW-NB15)

## 1. Dataset & Leakage-Free Split
- **Dataset:** Official UNSW-NB15 CSV splits (`UNSW_NB15_training-set.csv`: `175,341` rows; `UNSW_NB15_testing-set.csv`: `82,332` rows: `37,000` Normal, `45,332` Attack).
- **Split Policy:** Training CSV split 80/20 stratified into training (`140,272`) and validation (`35,069`: `11,200` Normal, `23,869` Attack). Scalers, model fitting, threshold tuning, and winner selection used training/validation data only. The official testing CSV was evaluated once after selection.
- **Canonical 11-Feature Mapping:** Derived strictly from `dur`, `proto`, `spkts`, `dpkts`, `sbytes`, `dbytes` to match `FEATURE_NAMES` (`total_packets`, `total_bytes`, `flow_duration`, `forward_packets`, `reverse_packets`, `forward_bytes`, `reverse_bytes`, `avg_packet_size`, `packets_per_second`, `bytes_per_second`, `protocol_code`).

## 2. Model Comparison

### Validation Split (`35,069` rows)
| Model | Selected Threshold | Train Time (s) | Attack Precision | Attack Recall | Attack F1 | ROC-AUC | PR-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `LogisticRegression` (StandardScaler, balanced) | `0.30` | `0.9044` | `0.8333` | `0.9540` | `0.8895` | `0.8780` | `0.9326` |
| **`RandomForestClassifier`** (100 trees, depth 16) | **`0.35`** | `7.2958` | **`0.9410`** | `0.9772` | **`0.9588`** | **`0.9893`** | **`0.9949`** |
| `ExtraTreesClassifier` (100 trees, depth 16) | `0.35` | `3.6621` | `0.9134` | **`0.9982`** | `0.9540` | `0.9801` | `0.9900` |

### Official Test Split (`82,332` rows)
| Model | Threshold | Attack Precision | Attack Recall | Attack F1 | Normal F1 | ROC-AUC | PR-AUC | Accuracy (Supp.) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `LogisticRegression` | `0.30` | `0.6558` | `0.9499` | `0.7760` | `0.5367` | `0.8102` | `0.8210` | `0.6980` |
| **`RandomForestClassifier`** | **`0.35`** | **`0.8018`** | `0.9802` | **`0.8820`** | **`0.8141`** | **`0.9790`** | **`0.9846`** | **`0.8557`** |
| `ExtraTreesClassifier` | `0.35` | `0.7402` | **`0.9989`** | `0.8503` | `0.7258` | `0.9565` | `0.9663` | `0.8063` |

### Winning Model Confusion Matrix (`RandomForestClassifier`, Official Test)
- **True Negatives (`TN`):** `26,015` | **False Positives (`FP`):** `10,985`
- **False Negatives (`FN`):** `899` | **True Positives (`TP`):** `44,433`
- **Artifact:** `models/netsentry_ml_v1.joblib` (`3,804,625` bytes)
- **Plots:** `reports/randomforestclassifier_confusion_matrix.png`, `reports/randomforestclassifier_curves.png`

## 3. Domain-Shift Limitations
- UNSW-NB15 uses initiator/responder directionality and Argus/Bro IP-level byte counts, whereas live NetSentry `FlowTracker` assigns `forward_*` to the first-observed packet sender and measures full frame lengths (`len(packet)`).
- `RuleEngine` evaluates ML predictions on idle-expired or explicitly flushed flows (rather than every active flow packet-by-packet); however, flows flushed early during shutdown or idle timeouts can still differ in duration and packet counts from completed UNSW-NB15 flows.
- These metrics measure UNSW-NB15 benchmark performance only and do not prove real-world zero-day detection performance.

## 4. Dataset Duplicate & Overlap Audit (`audit_dataset_overlap`)
- **Why projection duplicates matter:** Reducing UNSW-NB15 from 45 raw columns to NetSentry's canonical 11-feature schema collapses distinct flows into identical 11-feature keys (on top of raw CSV duplicates), inflating apparent dataset size and allowing identical keys to appear across training, validation, and testing splits.
- **Why conflicting-label keys are ambiguous:** Identical 11-feature vectors that carry both `0` (Normal) and `1` (Attack) labels represent irreducible projection ambiguity under the 11-feature representation. The audit counts and isolates these keys/rows without silently dropping or majority-voting them.
- **Official vs. experimental metrics:** Official UNSW-NB15 benchmark metrics remain frozen on the official CSV splits for historical comparability, separate from any future leakage-resistant (feature-key-grouped) experimental evaluation.
- **What the audit reports:** `audit_dataset_overlap()` attaches a read-only, JSON-serializable `dataset_overlap_audit` block to `stage2_evaluation_summary.json` reporting per-split total rows, unique 11-feature keys, projected duplicates, intra-split conflicting-label keys/rows, and cross-split shared keys (`pure_matching_label_keys`, `pure_conflicting_label_keys`, `mixed_ambiguous_keys`).
- **What the audit does not establish:** Auditing or deduplicating UNSW-NB15 does **not** solve local-network domain shift, validate operational ML reliability, or validate the model for live use.

## 5. Separate ML and Heuristic Evaluation Metrics
- **Aggregate vs. family metrics:** `BenchmarkReport` and `SplitEvaluationSummary` preserve `aggregate_metrics` for overall system evaluation while adding `ml_metrics` (`RULE_ML_ANOMALY` only) and `heuristic_metrics` (all non-ML rules). Combined system performance does not measure ML model performance.
- **Rule-family-specific matching:** `evaluate_benchmark()` matches alerts to expected events strictly by exact `rule_id` (`_alert_matches_event()`), preventing cross-family credit between ML and heuristic rules.
- **Unknown background & unavailable metrics:** Under `background_policy="unknown"`, unmatched ML alerts remain `observational_alerts` (excluded from `FP`/`TN`). When no ML events or non-observational ML detections exist, `ml_metrics` and `ml_passed` remain `null`/`None` rather than fabricating zero-valued success metrics. Adding these metrics does not operationally validate the ML model.

## 6. Per-Rule Finding Lifecycle & Suppression Accounting
- **Lifecycle definitions:** `SuppressionTracker` records each finding evaluated by `RuleEngine._dispatch_finding()` independently by `rule_id` across four mutually exclusive outcomes: `raw_findings = policy_suppressed + cooldown_suppressed + alerts_emitted`. A policy-suppressed finding is never double-counted as cooldown-suppressed.
- **Why emitted alerts alone are insufficient:** Reviewing only emitted `RULE_ML_ANOMALY` alerts hides ML findings suppressed by `SuppressionPolicy` or `AlertManager` cooldown; `ml_finding_accounting` and `heuristic_finding_accounting` expose exact per-rule counts in `ReplayReport`, `SessionReplaySummary`, and `SplitEvaluationSummary`.
- **Finalization provenance:** `ml_accounting_by_finalization_reason` breaks down `RULE_ML_ANOMALY` lifecycle counts across `idle_expiry`, `eof_flush`, and `shutdown_flush` (summing exactly to `ml_finding_accounting`), without inventing finalization reasons for heuristic rules.
- **Accounting vs. accuracy:** These counters measure the finding lifecycle and suppression telemetry only — they do not measure model accuracy or validate live operation.

## 7. Domain-Shift Observability (`ml_exclusions`, `ml_score_summary`, Rates)
- **Exclusions vs. predictions vs. errors:** `ml_exclusions` counts finalized flows rejected before scoring (`insufficient_packets`, `non_positive_duration`, `tcp_midstream_no_forward_syn`, `tcp_incomplete_handshake`) separately from `ml_predictions` (attempted predictions on eligible flows), `ml_successful_predictions`, and `ml_errors`. Excluded flows are never counted as negatives or false negatives.
- **Bounded score histogram:** `ml_score_summary` collects valid finite probabilities in `[0.0, 1.0]` into a fixed 100-bin histogram (`width = 0.01`, bin `99` includes `1.0`), reporting exact `count`, `min`, `max`, `invalid_score_count`, and bounded per-protocol prediction/anomaly counts (`TCP`, `UDP`, `ICMP`, `OTHER`) without storing unbounded probability lists or IP addresses. `median_approx` and `p95_approx` are linear-interpolation estimates from the 100-bin histogram (combined across sessions for splits, never averaged).
- **Anomaly vs. alert & rates:** `ml_anomaly_predictions` counts successful predictions above threshold regardless of suppression. `ml_anomaly_rate = ml_anomaly_predictions / ml_successful_predictions` and `ml_suppression_rate = (policy_suppressed + cooldown_suppressed) / raw_findings` return `null`/`None` when their denominator is zero.
- **Observational boundary:** On `background_policy="unknown"` sessions, these measurements are strictly observational domain-shift telemetry and do **not** prove false-positive rates or model accuracy.

## 8. Canonical Metadata Event Schema & Shared Stream Replay (`netsentry.metadata.v1`)
- **Strict allowlist schema:** `netsentry/capture/metadata_schema.py` defines `METADATA_SCHEMA_VERSION = "netsentry.metadata.v1"` with `ALLOWED_METADATA_FIELDS` (`timestamp`, `src_ip`, `dst_ip`, `ip_version`, `protocol`, `src_port`, `dst_port`, `length`, `ip_length`, `tcp_flags`, `icmp_type`, `icmp_code`). `normalize_metadata_event()`, `validate_metadata_event()`, and `serialize_metadata_event()` reject unknown keys, payload-like keys, disallowed container/byte types, booleans for numeric fields, non-finite/negative/`Unknown` timestamps, mismatched `ip_version`, and invalid protocol/port/length/TCP-flag/ICMP values.
- **Timestamp normalization:** Numeric epoch timestamps and ISO-8601 strings (UTC `Z`, explicit offsets, or naive local strings) are normalized to UTC Unix-epoch `float` seconds. `ip_version` (`4` or `6`) is derived from `src_ip`/`dst_ip` when omitted and validated for consistency if supplied.
- **Shared replay helper:** `netsentry/evaluation/replay.py` exposes `_replay_metadata_stream()`, factored out of `replay_pcap()` so PCAP replay streams lazily through `_iter_pcap_metadata()` into the same normalization, `TrafficAnalyzer`, `RuleEngine`, EOF ML flush, suppression observation, and `ReplayReport` pipeline.
- **Scope note:** JSONL recording, `.meta.json` sidecars, and `replay_metadata_jsonl()` are not yet implemented in this batch.

## 9. Bounded Metadata-Only JSONL Recorder (`MetadataJsonlRecorder`)
- **Opt-in configuration:** Recording is disabled by default (`NETSENTRY_METADATA_RECORDING_ENABLED=false`). When enabled via `MetadataRecordingConfig.from_env()` or `MonitoringController(..., recording_config=...)`, events are written under `data/corpus/local/recordings` (gitignored via `data/corpus/local/`).
- **Non-blocking bounded queue:** `MonitoringController._process_metadata_record()` enqueues shallow copies to a dedicated bounded `queue.Queue` (default capacity `2048`) using a deterministic **`drop_newest`** overflow policy (`queue_full_drops`) and a daemon writer thread (`NetSentry-MetadataRecorder-*`), so live capture/monitoring never blocks on disk I/O and recorder errors never crash monitoring.
- **File lifecycle & sidecar:** Each session writes incrementally to `<session_id>.jsonl.part` (1 compact `netsentry.metadata.v1` JSON line per event, flushed every `100` records) alongside `<session_id>.meta.json`. Existing files are never overwritten (`FileExistsError`).
- **Limits, shutdown & integrity:** Configurable `max_records` (default `500,000`) and `max_bytes` (default `100 MiB`) are checked before each write. On clean `stop()` with zero drops/errors, `<session_id>.jsonl.part` is atomically renamed to `<session_id>.jsonl` with a streaming `sha256` checksum and `status="completed"`. Any queue drops, invalid/serialization/write errors, limit truncations, shutdown drain timeouts, or unclosed `.part` sessions remain `incomplete` or `failed` without a finalized `.jsonl` or `sha256`.
- **Trustworthy completed session:** Verify `status == "completed"`, `sha256` matches the `.jsonl` file digest, and all drop/error counters (`queue_full_drops`, `invalid_record_drops`, `serialization_errors`, `write_errors`, `limit_drops`) are `0`.
- **Scope note:** JSONL replay (`replay_metadata_jsonl()`) and manifest integration are not available yet.

## 10. Streaming Metadata JSONL Replay (`replay_metadata_jsonl`)
- **Format & shared pipeline:** `replay_metadata_jsonl()` (`netsentry/evaluation/replay.py`) streams finalized `netsentry.metadata.v1` JSONL recordings line-by-line through `_iter_jsonl_metadata()` into `_replay_metadata_stream()`, using the exact same `TrafficAnalyzer`, `RuleEngine`, EOF ML flush, suppression observation, and `ReplayReport` pipeline as `replay_pcap()` without reconstructing Scapy packets or retaining payloads.
- **Bounded two-pass integrity preflight:** Before detection begins, a sequential byte-level pass verifies: sidecar existence and valid JSON, `schema_version == "netsentry.metadata.v1"`, `status == "completed"`, non-empty 64-hex `sha256` match, exact `records_written` line count match, non-empty check (unless `allow_empty=True`), and zero malformed-JSON or schema-invalid lines. Sidecars cannot redirect replay to arbitrary file paths.
- **Malformed-record policy:** If preflight detects any malformed JSON line, UTF-8 decode error, schema violation, checksum mismatch, count mismatch, or non-`completed` status, the recording is rejected before replay (`success=False`) so analyzer/flow/rule state is never partially mutated.
- **Manifest & CLI integration:** `SessionManifest` (`netsentry/evaluation/session_eval.py`) supports either `pcap_path` or `metadata_jsonl_path` (with optional `metadata_sidecar_path`) while preserving split isolation and existing PCAP manifests. `main.py --replay-jsonl <path>` runs offline JSONL replay with ML disabled by default and returns exit code `0` on verified success or nonzero on invalid/incomplete recordings.
- **Integrity vs. ground truth:** A valid SHA-256 checksum and `completed` sidecar prove only file integrity and lossless recording — they do **not** establish that recorded traffic is benign or that session labels are accurate.
- **PCAP vs. JSONL replay:** PCAP replay parses raw packets via Scapy (`extract_packet_metadata()`) and skips non-IP packets; JSONL replay requires a verified `completed` `.meta.json` sidecar, validates `netsentry.metadata.v1` records directly, and avoids Scapy parsing overhead.

## 11. Flow Annotation Sidecar Schema & Validator (`netsentry.flow_annotations.v1`)
- **Schema & module:** `netsentry/evaluation/flow_annotations.py` defines `FLOW_ANNOTATIONS_SCHEMA_VERSION = "netsentry.flow_annotations.v1"` (`FlowAnnotationSidecar`, `FlowAnnotationRecord`, `FlowInstanceRef`, `FlowKeyRef`) with strict allowlist validation, rejecting unknown keys, payload/DNS/URL/SNI/credential fields, booleans for numeric values, `NaN`/infinity, invalid IPs/timestamps, malformed SHA-256 digests, and conflicting duplicate annotations.
- **Label & evidence semantics:** Supports exactly four labels — `benign_observed` (requires `controlled_activity` or `host_process_corroborated`), `positive_controlled` (requires `controlled_activity` or `rule_corroborated`), `unknown` (mandatory `default_unannotated_policy = "unknown"`), and `excluded` (requires `exclusion_reason`). Rule-scoped `ExpectedEvent` negatives cannot be promoted to `benign_observed`.
- **Source-recording integrity (`verify_annotation_source_integrity`):** Performs bounded-memory (`64 KiB` chunked) SHA-256 and line-count verification against the caller-supplied `.jsonl` and `.meta.json` (`status == "completed"`, `schema_version == "netsentry.metadata.v1"`), rejecting `.jsonl.part` files and ignoring any path redirection.
- **Explicit boundary (Batch 4C2 vs. 4C3):** Structural and source-integrity validation does **not** prove that every `flow_ref` points to an actual, uniquely identifiable flow in the recording, nor are annotations ready for ML training; flow-existence and 1:1 `flow_ref` mapping are deferred to Batch 4C3.

## 12. Deterministic Flow-Identity Mapping (`reconstruct_flows_from_jsonl`, `resolve_flow_annotations`)
- **Composite identity:** `reconstruct_flows_from_jsonl()` (`netsentry/evaluation/flow_annotations.py`) streams `netsentry.metadata.v1` JSONL lines through `FlowTracker` (preserving `idle_timeout_seconds` and `max_active_flows`) and assigns a deterministic `flow_index` in completion/EOF-flush order (`idle_or_eviction` then `eof_flush`), bound to `flow_key`, `initiator_ip`/`port`, `responder_ip`/`port`, `first_seen`, `last_seen`, `total_packets`, and `total_ip_bytes`.
- **1:1 resolution (`resolve_flow_annotations`):** Verifies `.meta.json` + `.jsonl` SHA-256 and `session_id` first, then resolves every annotation 1:1 against reconstructed flows without trusting `flow_index` blindly. Rejects `source_mismatch`, `not_found`, `ambiguous`, `duplicate_annotation`, and `unsupported_identity`.
- **ICMP and OTHER protocol eligibility:** Because `netsentry.metadata.v1` lacks `icmp_id`/`icmp_seq` and collapses non-TCP/UDP/ICMP IP protocol numbers into `OTHER`, `ICMP` and `OTHER` flows are marked `identity_ambiguous = True` and all `ICMP`/`OTHER` annotation references are rejected as `unsupported_identity`. Only `TCP` and `UDP` annotations are supported in `netsentry.metadata.v1`.
- **Unverified / out of scope:** This mapping verifies annotation-to-flow integrity only; it does not create benign/positive training labels or train an ML model.

## 13. Controlled Human Flow Annotation Workflow (`--annotate-jsonl`)
- **Workflow module:** `netsentry/evaluation/annotation_workflow.py` (`prepare_annotation_candidates()`, `run_interactive_annotation_workflow()`, `write_flow_annotation_sidecar_atomic()`) and `main.py --annotate-jsonl <path>` (`--annotate-out`, `--annotate-inspect-only`).
- **Eligibility & privacy:** Verifies source recording integrity (`.meta.json` + SHA-256) first, presents only `TCP` and `UDP` flows (excluding `ICMP` and `OTHER`), formats privacy-safe candidate summaries without raw IP addresses or payloads, and leaves skipped flows unannotated (`default_unannotated_policy = "unknown"`).
- **Human confirmation & atomic write:** Requires explicit annotator identity, label-specific evidence (`benign_observed`, `positive_controlled`, `unknown`, `excluded`), and final save confirmation; never overwrites an existing `.annotations.json` without confirmation; validates via both Batch 4C2 and Batch 4C3 before atomic `os.replace()` finalization.
- **Scope note:** This workflow does not automatically label flows, generate ML training datasets, or train/evaluate an ML model.

## 14. Multi-Session Collection & Labeling Discipline (Batch 4D1 Plan)
- **Single-laptop feasibility:** Planned collection (`reports/m20/M20-BATCH-4D1-MULTI-SESSION-COLLECTION-PLAN.md`) covers 7 distinct local activity types (idle, browsing, media streaming, controlled downloads/uploads, DNS-heavy, software updates, and safe local/loopback positive probes) on Windows 11 / 8 GB RAM without VMs, Docker, cloud, or public scanning.
- **Labeling discipline:** Only `TCP` and `UDP` flows are eligible; `benign_observed` and `positive_controlled` require explicit corroborating evidence (`controlled_activity`, `host_process_corroborated`, or `rule_corroborated`); uncorroborated background flows remain `unknown`; rule-scoped `ExpectedEvent` negatives are never promoted to benign flow labels.
- **Split & quality gates:** Complete recordings are assigned whole-session to `calibration` or `evaluation` (never splitting one recording across splits), bound by SHA-256 and `FlowTracker` provenance, and gated on source/annotation integrity plus provisional session/flow coverage targets before any future ML v2 training.

## 15. Controlled Bulk-Download Collection Workflow (Batch 4D4)
- **Workflow (`netsentry/capture/activity_log.py`):** `run_batch_4d4_capture()` wraps a `60` s pre-roll, a single `run_bounded_https_download()` call, and a `60` s post-roll while recording `netsentry.metadata.v1` events via `MetadataJsonlRecorder`.
- **Byte & timeout limits:** Executes exactly one HTTPS `GET` (`https://speed.cloudflare.com/__down?bytes=25000000`) with TLS verification enabled, no automatic redirects (`3xx` fails closed), no retries, `64` KiB (`65,536` B) max read chunks, `10.0` s connect timeout, `30.0` s read timeout, `120.0` s overall deadline, and strict streaming enforcement requiring `http_status == 200` and `bytes_received == 25,000,000`. Downloaded bytes are discarded immediately in-stream and never persisted.
- **Timestamp semantics & failure behavior:** All 6 boundaries (`recording_started_at_utc`, `pre_roll_completed_at_utc`, `download_started_at_utc`, `download_ended_at_utc`, `post_roll_completed_at_utc`, `recording_ended_at_utc`) are recorded programmatically in UTC alongside monotonic durations. Any HTTP error, redirect, timeout, truncated/oversized body, interruption, missing/nonzero drop counter, or activity-log write failure prevents `COMPLETE_PASS` while still shutting down the recorder cleanly and writing `SESS-<id>.activity.json` atomically (`os.link`) whenever a `session_id` exists.
- **Privacy & limitations:** The full URL, credentials, and response body are never persisted in `SESS-<id>.activity.json`, `.jsonl`, or `.meta.json`. Because capture is single-host without per-PID attribution, `background_policy` remains `"unknown"`.
