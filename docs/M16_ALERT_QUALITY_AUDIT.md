# NetSentry M16 — Stage 16.1: Existing Alert Quality Audit

> [!NOTE]
> **Read-only observational audit.** All analyzed captures are unlabeled calibration sessions (`expected_events: []`, `background_policy: "unknown"`). No ground truth exists to classify individual alerts as true positives or false positives, and no precision, recall, F1, or FPR metrics are computed from these sessions. All network identifiers are consistently anonymized across both sessions.

---

## 1. Data Sources and Methodology

### Artifacts Inspected
- **Session manifests:** `data/raw/benign.manifest.json` (`benign-baseline-001`, split `calibration`, capture timestamp `2026-12-06T13:03:23.073+05:30`) and `data/raw/benign_session_02.manifest.json` (`benign-baseline-002`, split `calibration`, capture timestamp `2026-12-06T20:54:10.961+05:30`).
- **Local PCAPs replayed read-only (`measure_memory=False`):** `data/raw/benign_baseline.pcapng` (Session 1) and `data/raw/benign_session_02.pcapng` (Session 2).
- **Existing evaluation reports:** `reports/benign_replay_optimized.json`, `reports/benign_sessions_01_02.json`, and `reports/benign_session_evaluation.json`.
- **Detection & correlation code:** `netsentry/detection/rules.py`, `netsentry/detection/alert_manager.py`, `netsentry/detection/correlation.py`, `netsentry/evaluation/replay.py`, and `docs/TESTING.md`.

### Methodology & Anonymization
1. Replayed both local PCAPs through the unmodified `TrafficAnalyzer`, `RuleEngine`, `AlertManager` (`cooldown_seconds=60.0`), and `IncidentCorrelator` (`window_seconds=300.0`) pipeline.
2. Applied a deterministic, cross-session IP anonymization mapping (`LOCAL-v4-*` for RFC 1918 IPv4, `LL-v6-*` for IPv6 link-local, `MCAST-v4-*` / `MCAST-v6-*` for multicast, `EXT-v4-*` for public IPv4) so the same underlying address retains the same label across Session 1 and Session 2 without exposing raw IPs.
3. Distinguished **findings evaluated** (rule triggers before `AlertManager` cooldown), **distinct alerts** (unique `SecurityAlert` objects created after cooldown), and **occurrences** (`occurrence_count` aggregated onto an active alert during its cooldown window).

### Aggregate Session Overview
| Metric | Session 1 (`benign-baseline-001`) | Session 2 (`benign-baseline-002`) | Combined |
| --- | ---: | ---: | ---: |
| Capture Duration | 74.667 s | 573.687 s | 648.354 s |
| Packets Read / Valid / Skipped | 29,479 / 29,471 / 8 | 70,370 / 70,288 / 82 | 99,849 / 99,759 / 90 |
| Flows Observed | 307 | 569 | 876 |
| Findings Evaluated | 42 | 152 | 194 |
| Distinct Alerts Created | 32 | 41 | 73 |
| Cooldown Suppressions | 10 | 111 | 121 |
| Incidents (`linked` / `unlinked` alerts) | 2 (`5` / `27`) | 2 (`25` / `16`) | 4 (`30` / `43`) |

---

## 2. Rule-by-Rule Findings

### A. Traffic Volume (`RULE_TRAFFIC_VOLUME`)
- **Configured semantics:** `max_packets = 100`, `max_bytes = 100,000`, `window_seconds = 10.0`, edge-triggered per `source_ip` (re-arms when both sliding-window totals drop below threshold), `AlertManager` cooldown `60.0 s`.
- **Volume & occurrences:**
  - **Session 1:** `29` distinct alerts (`34` total occurrences; min `1`, median `1`, max `3`).
  - **Session 2:** `21` distinct alerts (`35` total occurrences; min `1`, median `1`, max `5`).
  - **Combined:** `50` distinct alerts (`69` total occurrences).
- **Trigger & direction breakdown:**
  - **Session 1:** `23` `byte_threshold`, `6` `packet_threshold`; `28/29` (`96.6%`) classified as `flow_responder`, `1/29` (`LOCAL-v4-01`) as `flow_initiator`. Protocols: `15` `('TCP',)`, `8` `('TCP', 'UDP')`, `6` `('UDP',)`.
  - **Session 2:** `10` `packet_threshold`, `9` `byte_threshold`, `2` `packet_and_byte_threshold`; `15/21` (`71.4%`) classified as `flow_responder`, `6/21` as `flow_initiator` (`LOCAL-v4-01` = `5` distinct alerts, `LOCAL-v4-03` = `1`). Protocols across both TCP/UDP/ICMP/OTHER mixes.
- **Episode & source pattern:**
  - In Session 1, `26` of `27` external responder sources (`EXT-v4-01`..`EXT-v4-27`) emitted `1` distinct alert each (`EXT-v4-09` emitted `2`), consistent with bursty inbound downloads/media chunks crossing `100 KB` or `100 packets` in `10s`.
  - In Session 2, `LOCAL-v4-01` emitted `5` distinct `TrafficVolume` alerts across the `573.7s` capture (re-triggering after edge rearming and `60s` cooldown expiration), while `16` other sources emitted `1` alert each.

### B. Beaconing (`RULE_BEACONING`)
- **Configured semantics:** `min_observations = 6`, `min_interval_seconds = 10.0`, `max_interval_seconds = 1800.0`, `max_jitter_ratio = 0.15`, `max_history = 20`, keyed by `(src_ip, dst_ip, dst_port, protocol)` (with TCP requiring `SYN` without `ACK` on `flow.total_packets == 1`, and UDP coalescing bursts `< 10s` on forward-direction datagrams).
- **Volume & occurrences:**
  - **Session 1:** `2` distinct alerts (`4` total occurrences; `2` occurrences each).
  - **Session 2:** `18` distinct alerts (`97` total occurrences; min `1`, median `4.5`, max `9`).
  - **Combined:** `20` distinct alerts (`101` total occurrences).
- **Pair distribution & dominance:**
  - **Session 1:**
    1. `(LOCAL-v4-01 -> LOCAL-v4-02, UDP/53)` (`1` alert, `2` occ, `interval_count=6`, `median_interval=10.181s`, `jitter_ratio=0.0144`).
    2. `(LOCAL-v4-03 -> LOCAL-v4-01, UDP/59592)` (`1` alert, `2` occ, `interval_count=6`, `median_interval=10.019s`, `jitter_ratio=0.0014`).
  - **Session 2:** A small number of local/multicast pairs dominate:
    - `(LOCAL-v4-03 -> LOCAL-v4-01, port 57354, protocol MIXED)`: **9 of 18 distinct alerts (50.0%)** and **75 of 97 occurrences (77.3%)**, firing `7–9` occurrences per `50–56s` window and creating a new alert every time the `60s` cooldown expires (`median_interval=10.001–10.011s`, `jitter_ratio=0.0001–0.0010`, `interval_count=10–19`).
    - `(LOCAL-v4-01 -> LOCAL-v4-02, UDP/53)`: `2` alerts, `7` occ (`3`, `4`), `median_interval=11.454–11.719s`, `jitter_ratio=0.0619–0.1320`.
    - `(LOCAL-v4-01 -> EXT-v4-43, UDP/443)`: `2` alerts, `4` occ (`1`, `3`), `median_interval=27.008–27.009s`, `jitter_ratio=0.0001` — the **only external internet destination** across all `20` Beaconing alerts.
    - Multicast / LAN discovery & peer traffic (`5` alerts, `11` occ total): `(LL-v6-01 -> MCAST-v6-01, UDP/5353)` (`4` occ, `12.001s`), `(LOCAL-v4-03 -> MCAST-v4-01, UDP/5353)` (`4` occ, `12.001s`), `(LOCAL-v4-03 -> MCAST-v4-02, UDP/1900)` (`1` occ, `10.020s`), `(LOCAL-v4-01 -> MCAST-v4-03, OTHER/0)` (`1` occ, `95.488s`), `(LOCAL-v4-03 -> LOCAL-v4-04, UDP/57621)` (`1` occ, `30.002s`).

### C. SYN Scan (`RULE_SYN_SCAN`)
- **Configured semantics:** `syn_threshold = 15`, `min_distinct_ports = 5`, `min_distinct_ips = 5`, `window_seconds = 10.0`, `AlertSeverity.HIGH`.
- **Volume & classification:** `3` distinct alerts (`24` total occurrences), all from `LOCAL-v4-01`, all classified as **`horizontal`** (`distinct_ports_count < 5`, `distinct_ips_count >= 5`):
  - **Session 1 (1 alert, 4 occ, `3.17s` span):** `syn_count=15`, `distinct_ips_count=12` (initial `13`), `distinct_ports_count=1`, `sample_ports=[443]`, `flow_syn_count=1`.
  - **Session 2 Alert 1 (1 alert, 15 occ, `7.69s` span):** `syn_count=20` (initial `15`), `distinct_ips_count=11` (initial `9`), `distinct_ports_count=1` (initial `3`), `sample_ports=[80, 443, 5228]`, `flow_syn_count=1`.
  - **Session 2 Alert 2 (1 alert, 5 occ, `5.07s` span):** `syn_count=19` (initial `15`), `distinct_ips_count=15` (initial `12`), `distinct_ports_count=2` (initial `1`), `sample_ports=[80, 443]`, `flow_syn_count=1`.
- **Browser fanout plausibility:** All three alerts show `flow_syn_count=1` (single SYN per flow) targeting standard web/messaging ports (`80`, `443`, `5228`) across `9–15` external IPs within `10s`. This signature is structurally consistent with ordinary browser multi-origin page loads, CDN sharding, or tab-restore fanout, though process attribution is unavailable to confirm.

---

## 3. Cross-Session Comparison & Correlation

- **Rule dominance shift with capture length:**
  - In the short `74.7s` Session 1 capture, `Traffic Volume` (`29/32` alerts, `90.6%`) dominated distinct alerts; `Beaconing` (`2`) barely had time to accumulate `6` observations at `10s` intervals.
  - In the longer `573.7s` Session 2 capture, `Beaconing` grew from `2` to `18` distinct alerts (`43.9%` of alerts, `97/152` occurrences) and drove `111` cooldown suppressions, because periodic `10–30s` timers repeatedly re-crossed the `60s` `AlertManager` cooldown window.
- **Cooldown rearming:** `Beaconing` (`LOCAL-v4-03 -> LOCAL-v4-01:57354`) and `Traffic Volume` (`LOCAL-v4-01`) both exhibit classic cooldown rearming: once an alert's `60s` cooldown expires, ongoing traffic immediately creates a new `SecurityAlert` instead of staying consolidated.
- **Incident correlation context:**
  - Session 1 correlated `5/32` alerts into `2` incidents (`LOCAL-v4-01`: `HIGH`/`MEDIUM`, `3` alerts; `EXT-v4-09`: `MEDIUM`/`MEDIUM`, `2` alerts), leaving `27` single-alert responders unlinked.
  - Session 2 correlated `25/41` alerts into `2` incidents (`LOCAL-v4-03`: `MEDIUM`/`HIGH`, `13` alerts across `RULE_BEACONING` + `RULE_TRAFFIC_VOLUME`; `LOCAL-v4-01`: `HIGH`/`HIGH`, `12` alerts across `RULE_BEACONING` + `RULE_SYN_SCAN` + `RULE_TRAFFIC_VOLUME`). Because `Beaconing` and `Traffic Volume` fire repeatedly on LAN/web activity from `LOCAL-v4-01` and `LOCAL-v4-03`, correlation escalates those hosts to `HIGH` confidence incidents without external ground truth.

---

## 4. Anonymized Recurring Patterns

| Pattern (Anonymized) | Session 1 | Session 2 | Rule(s) | Notes |
| --- | --- | --- | --- | --- |
| `LOCAL-v4-01 -> LOCAL-v4-02` (`UDP/53`) | 1 alert (2 occ) | 2 alerts (7 occ) | `RULE_BEACONING` | Local DNS resolver (`~10.2–11.7s` median interval) |
| `LOCAL-v4-03 -> LOCAL-v4-01` (high UDP/MIXED port) | 1 alert (`59592`, 2 occ) | 9 alerts (`57354`, 75 occ) | `RULE_BEACONING` | Strict `~10.00–10.02s` LAN timer (`jitter <= 0.0014`), cooldown-rearmed |
| `LOCAL-v4-01` outbound TCP SYNs (`80/443/5228`) | 1 alert (4 occ) | 2 alerts (20 occ) | `RULE_SYN_SCAN` | Horizontal fanout (`9–15` external IPs, `flow_syn_count=1`) |
| `LOCAL-v4-01` & `LOCAL-v4-03` volume | 1 alert (`LOCAL-v4-01`) | 6 alerts (`5` + `1`) | `RULE_TRAFFIC_VOLUME` | Initiator & responder bursts (`packet_threshold` / `byte_threshold`) |
| Shared external responders (`EXT-v4-18, 20, 25, 27`) | 4 alerts | 4 alerts | `RULE_TRAFFIC_VOLUME` | Inbound `flow_responder` bursts recurring across sessions |
| Multicast discovery (`MCAST-v4-*`, `MCAST-v6-01`) | 0 alerts | 4 alerts (10 occ) | `RULE_BEACONING` | Ports `5353` (mDNS), `1900` (SSDP), `OTHER/0` |

---

## 5. Investigation Priorities

1. **Priority 1 — `RULE_BEACONING` on LAN/multicast/DNS & cooldown rearming:** `19/20` Beaconing alerts (`97/101` occurrences) target `LOCAL-*`, `MCAST-*`, or `UDP/53`, and `9` of `18` Session 2 alerts come from a single `10.0s` `MIXED` LAN pair rearming every `60s`.
2. **Priority 2 — `RULE_TRAFFIC_VOLUME` inbound `flow_responder` & threshold sensitivity:** `43/50` (`86%`) Traffic Volume alerts are `flow_responder` bursts crossing `100 packets` or `100 KB` in `10s` (`~10 KB/s`), which ordinary web/media transfers exceed routinely.
3. **Priority 3 — `RULE_SYN_SCAN` horizontal web-port fanout:** All `3` `HIGH` alerts are `LOCAL-v4-01` opening `15–20` single-SYN connections to `9–15` IPs on ports `80/443/5228` in `10s`.

---

## 6. Evidence Limitations

- **Unknown labels / no ground truth:** Both manifests have `expected_events: []` and `background_policy: "unknown"`. None of the `73` observational alerts can be labeled definitively as false positives or true positives, and precision/recall/F1/FPR cannot be calculated.
- **Short capture duration & coverage:** Combined duration is only `648.35s` (`~10.8 minutes`) from a single personal Wi-Fi environment; `PortScanRule` (`0` alerts) and `ConnectionFrequencyRule` (`0` alerts) were never triggered, and slow/long-interval beaconing (`> 5m`) cannot reach `6` observations in Session 1 (`74.7s`).
- **No process/service attribution:** Packet headers cannot identify which local application or OS service generated `UDP/53`, `UDP/5353`, `UDP/1900`, port `57354`, or port `443` bursts.
- **Shared network services:** Local DNS (`LOCAL-v4-02:53`), multicast discovery, and CDN/cloud IPs multiplex traffic from many unrelated background apps.

---

## 7. Recommended Controlled Experiments for Stage 16.2

1. **Controlled Beaconing Isolation Test:** Capture or construct labeled baseline sessions separating (a) multicast/broadcast (`5353`, `1900`) and local DNS (`53`) from (b) external `TCP/UDP` periodic traffic, and evaluate whether excluding or tagging multicast/LAN discovery or lengthening `AlertManager` cooldown/aggregation reduces alert fragmentation without masking external C2-like synthetic beacons.
2. **Controlled Traffic Volume Calibration:** Benchmark `max_packets` / `max_bytes` sensitivity (`100 KB/10s` vs higher thresholds or `flow_initiator`-weighted/asymmetric thresholds) against labeled web browsing, file download, and synthetic exfiltration/flood scenarios.
3. **Controlled Horizontal SYN Fanout Test:** Compare labeled browser multi-tab loading (`80/443`, `flow_syn_count=1`, `distinct_ports <= 3`) against synthetic horizontal SYN scans (`min_distinct_ips`, `syn_threshold`, and completed-handshake/RST ratios) to test whether browser fanout can be separated from reconnaissance without missing real scans.
