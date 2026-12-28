# NetSentry Interview & Technical Explanation Guide

This guide helps explain NetSentry clearly in GitHub reviews, recruiter screens, and software engineering interviews without overclaiming or inventing unimplemented features.

---

## 1. Quick Pitches

### 30-Second Introduction
> "NetSentry is a local, metadata-only network intrusion detection system and traffic monitor for Windows. It captures packet headers using Scapy and Npcap—never packet payloads—groups them into bidirectional network flows, runs sliding-window behavioral rules to surface suspicious indicators, persists alerts and correlated incidents in SQLite, and displays them in a React dashboard over a Flask REST API."

### 1-Minute Explanation
> "I built NetSentry to understand how network monitoring and intrusion detection work end-to-end without the privacy risks of storing raw packet payloads. On the backend, a Scapy capture thread reads only IPv4/IPv6 and transport header metadata (`store=False`) and pushes records into a bounded queue. A consumer worker updates a bidirectional `FlowTracker` and evaluates five sliding-window rules—such as SYN scans, port scans, connection frequency bursts, traffic volume spikes, and periodic beaconing. Alerts are deduplicated by `AlertManager`, grouped into incidents by `IncidentCorrelator`, and stored in SQLite WAL mode. A Flask API serves the data to an 8-page React and Tailwind dashboard. I also added an offline PCAP/JSONL replay harness, a synthetic rule-regression benchmark, and a read-only `--doctor` CLI diagnostic tool."

### 2-Minute Technical Explanation
> "NetSentry separates packet capture from analysis using a producer-consumer pipeline in `MonitoringController`. The Scapy callback only extracts header metadata—IPs, ports, protocol, byte length, TCP flags, and timestamp—and performs a non-blocking enqueue into a bounded `queue.Queue` (capacity 4,096) so slow disk or rule work never blocks packet capture. The consumer thread feeds `TrafficAnalyzer` (`FlowTracker` + 11-feature extraction) and `RuleEngine` (`SynScanRule`, `PortScanRule`, `ConnectionFrequencyRule`, `TrafficVolumeRule`, `BeaconingRule`).
>
> Findings pass through an optional `SuppressionPolicy` (empty allowlist by default) and `AlertManager`, which aggregates repeated occurrences within a cooldown window and persists `SecurityAlert` rows in SQLite (`SCHEMA_VERSION = 6`). `IncidentCorrelator` deterministically groups related alerts within a 300-second window into `SecurityIncident` records.
>
> For ML, I evaluated a `RandomForestClassifier` trained on UNSW-NB15, found significant domain shift on live local traffic, and kept production ML **disabled by default** (`ml_enabled=False`) so deterministic rules remain reliable. On the engineering side, I built an offline streaming replay harness (`--replay`, `--replay-jsonl`), read-only SQLite diagnostics and JSON/CSV export (`--db-diagnostics`, `--export-alerts`), a `--doctor` preflight check, 476 Python tests, and a verified React/Vite production build."

---

## 2. Core Technical Explanations (Plain Language)

- **Problem Statement & Why It Is Useful:** Home and lab users rarely have visibility into what connections their machine is making, while full packet-capture tools (like Wireshark PCAPs) record sensitive payloads and require manual inspection. NetSentry provides lightweight, metadata-only visibility and explainable heuristic alerts locally on `127.0.0.1`.
- **Architecture in Simple Terms:** Capture thread (reads headers) -> Bounded queue (absorbs bursts) -> Consumer worker (builds flows + checks rules) -> SQLite (saves history) -> Flask API (serves JSON) -> React UI (shows charts, flows, alerts, incidents).
- **Detection Logic:** Five deterministic sliding-window rules look for patterns like many half-open SYNs (`RULE_SYN_SCAN`), many destination ports (`RULE_PORT_SCAN`), high connection counts (`RULE_CONN_FREQ`), byte/packet spikes (`RULE_TRAFFIC_VOLUME`), and regular periodic intervals (`RULE_BEACONING`). `RULE_BEACONING` also attaches `periodic_size_context` (median/MAD packet-size variability) purely as informational context for the analyst.
- **Database & API:** SQLite in WAL mode (`data/netsentry.db`) with explicit `BEGIN IMMEDIATE` transactions, `foreign_keys = ON`, bounded retention cleanup, and 17 REST endpoints under `/api`.
- **Frontend:** 8-page React 19 + Tailwind v4 + Recharts dashboard (`Overview`, `Live Traffic`, `Network Flows`, `Threat Alerts`, `Incidents`, `System Status`, `Privacy`, `Documentation`) with explicit `"—"` rendering when backend values are unavailable, independent `/api/health` polling, a `"Starting..."` capture state, and a bounded session-aware `snapshotCache.js` (`dashboardCache`) that prevents tab-navigation flicker while marking failed refreshes as stale.
- **Testing & Evaluation:** 476 Python `unittest` tests (unit, SQLite/API integration, queue/shutdown lifecycle, non-blocking startup, offline replay, M14 synthetic benchmark, M16 session-manifest evaluation), 7 Node contract tests (`node --test`), and `vite build`.
- **Privacy & Safety Decisions:** `store=False`, no payload inspection, no active packet blocking/firewall changes, no cloud telemetry, and explicit operator selection of the capture interface.
- **Lessons Learned:** Benchmark ML accuracy (e.g., UNSW-NB15) does not automatically generalize to live local traffic due to domain shift; bounded queues and progress-aware shutdown draining are essential to avoid silent packet loss under bursty traffic; honest `"Suspicious Indicator"` terminology prevents overclaiming.

---

## 3. Likely Interview Questions & Honest Answers

1. **What is an IDS?**
   An Intrusion Detection System passively monitors traffic or system activity and raises alerts when it observes suspicious patterns. Unlike an IPS (Intrusion Prevention System), NetSentry only detects and reports—it never blocks or drops network packets.
2. **How is NetSentry different from a firewall?**
   A firewall enforces allow/deny rules on connections. NetSentry passively observes packet headers on an interface and raises alerts for analyst review without modifying firewall rules or blocking traffic.
3. **What is a network flow?**
   A bidirectional summary of packets sharing the same 5-tuple `(initiator_ip, initiator_port, responder_ip, responder_port, protocol)` within an idle timeout (`60s` by default), tracking packet counts, byte counts, duration, and TCP flags.
4. **Why use metadata instead of payload inspection?**
   Most modern traffic is TLS-encrypted anyway, and inspecting or storing payloads raises serious privacy and storage risks. Header metadata is lightweight, privacy-preserving, and still reveals scanning, volume spikes, and periodic connection timing.
5. **What is Scapy? What is Npcap?**
   Scapy is the Python packet-manipulation/capture library NetSentry uses to sniff headers (`store=False`) and read PCAPs offline. Npcap is the Windows packet-capture driver that lets Scapy access network adapters on Windows 11.
6. **Why Flask? Why React? Why SQLite?**
   Flask is lightweight and ideal for a local single-user REST API (`127.0.0.1:5000`) wrapping Python capture/detection modules. React + Tailwind gives a responsive, modular 8-page SOC UI. SQLite (in WAL mode) provides zero-configuration, ACID local persistence in a single file (`data/netsentry.db`) without running a separate database server.
7. **How does beaconing detection work?**
   `BeaconingRule` tracks connection timestamps per `(source_ip, destination_ip, destination_port, protocol)` and checks whether inter-arrival intervals are regular (low jitter/MAD) over a minimum number of intervals. It also attaches `periodic_size_context` (packet-size median/MAD) as informational context, because fixed-size benign polling can still look periodic.
8. **What is a false positive?**
   When normal, benign activity (like a browser opening many parallel connections to CDNs) crosses a heuristic threshold and triggers a `Suspicious Indicator` alert. That is why NetSentry treats alerts as indicators for review and includes analyst feedback (`BENIGN_FALSE_POSITIVE`, `UNCERTAIN`, `CONFIRMED_SUSPICIOUS`).
9. **How did you test detection logic?**
   With deterministic unit tests, an offline streaming PCAP/JSONL replay harness (`--replay`, `--replay-jsonl`), an M14 synthetic rule-regression benchmark (`--benchmark`) with separate calibration/evaluation splits, and M16 session-manifest evaluation (`--evaluate-manifest`).
10. **Why is ML disabled by default? What does the model evaluation actually prove?**
    The v1 `RandomForestClassifier` scored well on the UNSW-NB15 test split (`0.8820` F1), which proves it learned patterns in that benchmark dataset. However, local evaluation showed substantial domain shift between UNSW-NB15 and real laptop traffic, and a subsequent experimental `R2` representation did not generalize (`0.5486` pooled TCP AUROC). Keeping ML disabled by default ensures production detection stays deterministic and explainable.
11. **What happens if packet capture stops unexpectedly?**
    `MonitoringController` catches capture-thread exceptions, records `last_error`, transitions `monitoring_state` to `"error"`, finalizes the SQLite session with status `"error"`, drains remaining queued metadata within `drain_timeout`, and surfaces the error on `/api/status` and **System Status**.
12. **What are the known limitations and what would you improve next?**
    Key limitations: no payload visibility, heuristic false positives, disabled ML due to domain shift, fixed-size periodic polling ambiguity, and no automated headless-browser DOM test suite. Next improvements: adding Playwright browser tests in CI, expanding labeled local traffic diversity, and packaging a single-command launcher.
