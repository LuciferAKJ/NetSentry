"""Deterministic synthetic metadata scenarios and regression benchmark runner.

Exercises NetSentry's production ``TrafficAnalyzer``, ``RuleEngine``,
``AlertManager``, ``SuppressionPolicy``, and ``IncidentCorrelator`` on
metadata-only synthetic traffic scenarios across isolated ``calibration`` and
``evaluation`` splits.

Note: This is a controlled rule-regression benchmark, NOT evidence of
real-world network detection accuracy or false-positive rates.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
from typing import Any, Optional, Union

from netsentry.detection.alert_manager import AlertManager
from netsentry.detection.correlation import IncidentCorrelator
from netsentry.detection.rule_engine import RuleEngine
from netsentry.detection.suppression import (
    SUPPRESSION_REASON_ALLOWLIST_GLOBAL,
    SUPPRESSION_REASON_ALLOWLIST_RULE,
    AllowlistEntry,
    SuppressionPolicy,
)
from netsentry.evaluation.benchmark import (
    BENCHMARK_SCHEMA_VERSION,
    BenchmarkReport,
    ExpectedEvent,
    SuppressionObservation,
    evaluate_benchmark,
)
from netsentry.features.traffic_analyzer import TrafficAnalyzer

BENCHMARK_DISCLAIMER = (
    "Controlled synthetic metadata rule-regression benchmark only; "
    "does not establish real-world detection accuracy or false-positive rates."
)


@dataclass(frozen=True)
class SyntheticScenario:
    """Self-contained metadata-only scenario with explicit ground-truth expectations."""

    scenario_id: str
    split: str
    category: str
    description: str
    packets: tuple[dict[str, Any], ...]
    expected_events: tuple[ExpectedEvent, ...]
    allowlist_entries: tuple[AllowlistEntry, ...] = ()
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScenarioOutcome:
    """Per-scenario execution summary."""

    scenario_id: str
    split: str
    category: str
    packets_processed: int
    alerts_emitted: int
    findings_evaluated: int
    suppressed_by_allowlist: int
    suppressed_by_cooldown: int
    incidents_created: int
    passed: bool
    limitations: tuple[str, ...] = ()


@dataclass
class SyntheticBenchmarkResult:
    """Combined regression report across isolated calibration and evaluation splits."""

    schema_version: str = BENCHMARK_SCHEMA_VERSION
    disclaimer: str = BENCHMARK_DISCLAIMER
    regression_passed: bool = False
    splits: dict[str, BenchmarkReport] = field(default_factory=dict)
    scenarios: list[ScenarioOutcome] = field(default_factory=list)
    failure_reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


def _pkt(
    *,
    ts: float,
    src_ip: str,
    dst_ip: str,
    protocol: str,
    src_port: Optional[int],
    dst_port: Optional[int],
    length: int,
    tcp_flags: Optional[str] = None,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "timestamp": float(ts),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "src_port": src_port,
        "dst_port": dst_port,
        "length": int(length),
    }
    if tcp_flags is not None:
        record["tcp_flags"] = tcp_flags
    return record


def _build_calibration_scenarios() -> list[SyntheticScenario]:
    scenarios: list[SyntheticScenario] = []

    # 1. Benign browsing & ordinary short bursts
    browsing_pkts = []
    for idx in range(4):
        base = 1000.0 + idx * 1.5
        dst = f"198.51.100.{10 + idx}"
        sport = 51000 + idx
        browsing_pkts.extend(
            [
                _pkt(ts=base, src_ip="10.10.1.10", dst_ip=dst, protocol="TCP", src_port=sport, dst_port=443, length=74, tcp_flags="S"),
                _pkt(ts=base + 0.02, src_ip=dst, dst_ip="10.10.1.10", protocol="TCP", src_port=443, dst_port=sport, length=74, tcp_flags="SA"),
                _pkt(ts=base + 0.04, src_ip="10.10.1.10", dst_ip=dst, protocol="TCP", src_port=sport, dst_port=443, length=66, tcp_flags="A"),
                _pkt(ts=base + 0.10, src_ip=dst, dst_ip="10.10.1.10", protocol="TCP", src_port=443, dst_port=sport, length=1200, tcp_flags="PA"),
            ]
        )
    scenarios.append(
        SyntheticScenario(
            scenario_id="CAL-BENIGN-BROWSING-01",
            split="calibration",
            category="benign_browsing",
            description="Ordinary HTTPS browsing across 4 servers below all rule thresholds.",
            packets=tuple(browsing_pkts),
            expected_events=tuple(
                ExpectedEvent(
                    event_id=f"CAL-BENIGN-BROWSING-01-{rule}",
                    scenario_id="CAL-BENIGN-BROWSING-01",
                    split="calibration",
                    rule_id=rule,
                    source_ip="10.10.1.10",
                    window_start=1000.0,
                    window_end=1006.0,
                    expected_label="negative",
                )
                for rule in ("RULE_SYN_SCAN", "RULE_PORT_SCAN", "RULE_CONN_FREQ", "RULE_TRAFFIC_VOLUME")
            ),
        )
    )

    # 2. Normal UDP DNS request/reply behavior (ephemeral ports)
    dns_pkts = []
    for idx in range(35):
        ts = 1100.0 + idx * 0.05
        sport = 52000 + idx
        dns_pkts.append(
            _pkt(ts=ts, src_ip="10.10.1.11", dst_ip="10.10.1.1", protocol="UDP", src_port=sport, dst_port=53, length=72)
        )
        dns_pkts.append(
            _pkt(ts=ts + 0.01, src_ip="10.10.1.1", dst_ip="10.10.1.11", protocol="UDP", src_port=53, dst_port=sport, length=140)
        )
    scenarios.append(
        SyntheticScenario(
            scenario_id="CAL-DNS-UDP-REPLY-01",
            split="calibration",
            category="dns_udp_reply",
            description="Gateway UDP DNS replies to 35 client ephemeral ports must not trigger Port Scan or Conn Freq.",
            packets=tuple(dns_pkts),
            expected_events=(
                ExpectedEvent(
                    event_id="CAL-DNS-NEG-PORTSCAN",
                    scenario_id="CAL-DNS-UDP-REPLY-01",
                    split="calibration",
                    rule_id="RULE_PORT_SCAN",
                    source_ip="10.10.1.1",
                    destination_ip="10.10.1.11",
                    window_start=1100.0,
                    window_end=1103.0,
                    expected_label="negative",
                ),
                ExpectedEvent(
                    event_id="CAL-DNS-NEG-CONNFREQ",
                    scenario_id="CAL-DNS-UDP-REPLY-01",
                    split="calibration",
                    rule_id="RULE_CONN_FREQ",
                    source_ip="10.10.1.1",
                    window_start=1100.0,
                    window_end=1103.0,
                    expected_label="negative",
                ),
            ),
        )
    )

    # 3. LAN discovery / SSDP multicast
    ssdp_pkts = tuple(
        _pkt(ts=1200.0 + idx * 0.25, src_ip="10.10.1.12", dst_ip="239.255.255.250", protocol="UDP", src_port=53500 + idx, dst_port=1900, length=180)
        for idx in range(8)
    )
    scenarios.append(
        SyntheticScenario(
            scenario_id="CAL-LAN-DISCOVERY-01",
            split="calibration",
            category="lan_multicast",
            description="SSDP multicast discovery burst remains below scan and volume thresholds.",
            packets=ssdp_pkts,
            expected_events=(
                ExpectedEvent(
                    event_id="CAL-LAN-NEG-PORTSCAN",
                    scenario_id="CAL-LAN-DISCOVERY-01",
                    split="calibration",
                    rule_id="RULE_PORT_SCAN",
                    source_ip="10.10.1.12",
                    destination_ip="239.255.255.250",
                    window_start=1200.0,
                    window_end=1203.0,
                    expected_label="negative",
                ),
                ExpectedEvent(
                    event_id="CAL-LAN-NEG-CONNFREQ",
                    scenario_id="CAL-LAN-DISCOVERY-01",
                    split="calibration",
                    rule_id="RULE_CONN_FREQ",
                    source_ip="10.10.1.12",
                    window_start=1200.0,
                    window_end=1203.0,
                    expected_label="negative",
                ),
            ),
        )
    )

    # 4. Horizontal SYN scan & Vertical Port scan
    horiz_pkts = [
        _pkt(ts=1300.0 + idx * 0.1, src_ip="10.10.2.10", dst_ip=f"198.51.100.{20 + idx}", protocol="TCP", src_port=40000 + idx, dst_port=443, length=60, tcp_flags="S")
        for idx in range(15)
    ]
    vert_pkts = [
        _pkt(ts=1320.0 + idx * 0.1, src_ip="10.10.2.11", dst_ip="198.51.100.40", protocol="TCP", src_port=41000, dst_port=1000 + idx, length=60, tcp_flags="S")
        for idx in range(12)
    ]
    scenarios.append(
        SyntheticScenario(
            scenario_id="CAL-SCAN-HORIZ-VERT-01",
            split="calibration",
            category="scanning",
            description="Horizontal SYN scan (15 IPs, 1 port) and vertical TCP port scan (12 ports, 1 IP).",
            packets=tuple(horiz_pkts + vert_pkts),
            expected_events=(
                ExpectedEvent(
                    event_id="CAL-SCAN-POS-SYN",
                    scenario_id="CAL-SCAN-HORIZ-VERT-01",
                    split="calibration",
                    rule_id="RULE_SYN_SCAN",
                    source_ip="10.10.2.10",
                    window_start=1300.0,
                    window_end=1303.0,
                    tolerance_seconds=1.0,
                ),
                ExpectedEvent(
                    event_id="CAL-SCAN-POS-PORT",
                    scenario_id="CAL-SCAN-HORIZ-VERT-01",
                    split="calibration",
                    rule_id="RULE_PORT_SCAN",
                    source_ip="10.10.2.11",
                    destination_ip="198.51.100.40",
                    window_start=1320.0,
                    window_end=1323.0,
                    tolerance_seconds=1.0,
                ),
            ),
        )
    )

    # 5. SYN-heavy traffic to single (dst_ip, dst_port) should NOT trigger SYN scan
    syn_heavy_pkts = tuple(
        _pkt(ts=1400.0 + idx * 0.1, src_ip="10.10.2.12", dst_ip="198.51.100.50", protocol="TCP", src_port=42000 + idx, dst_port=443, length=60, tcp_flags="S")
        for idx in range(18)
    )
    scenarios.append(
        SyntheticScenario(
            scenario_id="CAL-SYN-HEAVY-NEG-01",
            split="calibration",
            category="syn_heavy_negative",
            description="18 TCP SYNs to a single destination IP and port do not satisfy distinct IP/port scan thresholds.",
            packets=syn_heavy_pkts,
            expected_events=(
                ExpectedEvent(
                    event_id="CAL-SYN-NEG-SINGLE-TARGET",
                    scenario_id="CAL-SYN-HEAVY-NEG-01",
                    split="calibration",
                    rule_id="RULE_SYN_SCAN",
                    source_ip="10.10.2.12",
                    window_start=1400.0,
                    window_end=1403.0,
                    expected_label="negative",
                ),
            ),
        )
    )

    # 6. Traffic-volume boundary + re-arming after window expiry
    vol_pkts = []
    # Burst 1: 110 packets at t=1500..1505.5 -> 1 alert at 100th packet
    for idx in range(110):
        vol_pkts.append(
            _pkt(ts=1500.0 + idx * 0.05, src_ip="10.10.3.10", dst_ip="198.51.100.55", protocol="UDP", src_port=55000, dst_port=443, length=100)
        )
    # Quiet gap > 10s window AND > 60s cooldown, then 1 packet to re-arm + 100 packets for Burst 2
    vol_pkts.append(
        _pkt(ts=1520.0, src_ip="10.10.3.10", dst_ip="198.51.100.55", protocol="UDP", src_port=55000, dst_port=443, length=100)
    )
    for idx in range(100):
        vol_pkts.append(
            _pkt(ts=1575.0 + idx * 0.05, src_ip="10.10.3.10", dst_ip="198.51.100.55", protocol="UDP", src_port=55000, dst_port=443, length=100)
        )
    scenarios.append(
        SyntheticScenario(
            scenario_id="CAL-VOLUME-REARM-01",
            split="calibration",
            category="traffic_volume",
            description="Sustained 110-packet burst emits once, re-arms after window expiry, and triggers again post-cooldown.",
            packets=tuple(vol_pkts),
            expected_events=(
                ExpectedEvent(
                    event_id="CAL-VOL-POS-1",
                    scenario_id="CAL-VOLUME-REARM-01",
                    split="calibration",
                    rule_id="RULE_TRAFFIC_VOLUME",
                    source_ip="10.10.3.10",
                    window_start=1500.0,
                    window_end=1506.0,
                    tolerance_seconds=1.0,
                ),
                ExpectedEvent(
                    event_id="CAL-VOL-POS-2",
                    scenario_id="CAL-VOLUME-REARM-01",
                    split="calibration",
                    rule_id="RULE_TRAFFIC_VOLUME",
                    source_ip="10.10.3.10",
                    window_start=1575.0,
                    window_end=1581.0,
                    tolerance_seconds=1.0,
                ),
            ),
        )
    )

    # 7. Periodic beaconing vs high-jitter traffic and UDP burst coalescing
    beacon_pkts = [
        _pkt(ts=1700.0 + idx * 12.0, src_ip="10.10.4.10", dst_ip="203.0.113.10", protocol="TCP", src_port=56000 + idx, dst_port=8443, length=60, tcp_flags="S")
        for idx in range(7)
    ]
    jitter_times = [1700.0, 1710.0, 1745.0, 1756.0, 1804.0, 1816.0, 1858.0]
    jitter_pkts = [
        _pkt(ts=ts, src_ip="10.10.4.11", dst_ip="203.0.113.11", protocol="TCP", src_port=57000 + idx, dst_port=8443, length=60, tcp_flags="S")
        for idx, ts in enumerate(jitter_times)
    ]
    udp_burst_pkts = [
        _pkt(ts=1700.0 + idx * 0.2, src_ip="10.10.4.12", dst_ip="203.0.113.12", protocol="UDP", src_port=58000, dst_port=53, length=64)
        for idx in range(7)
    ]
    scenarios.append(
        SyntheticScenario(
            scenario_id="CAL-BEACON-JITTER-01",
            split="calibration",
            category="beaconing",
            description="Periodic 12s TCP beaconing triggers; high-jitter TCP and 0.2s UDP burst do not.",
            packets=tuple(beacon_pkts + jitter_pkts + udp_burst_pkts),
            expected_events=(
                ExpectedEvent(
                    event_id="CAL-BEACON-POS-1",
                    scenario_id="CAL-BEACON-JITTER-01",
                    split="calibration",
                    rule_id="RULE_BEACONING",
                    source_ip="10.10.4.10",
                    destination_ip="203.0.113.10",
                    window_start=1700.0,
                    window_end=1775.0,
                    tolerance_seconds=1.0,
                ),
                ExpectedEvent(
                    event_id="CAL-BEACON-NEG-JITTER",
                    scenario_id="CAL-BEACON-JITTER-01",
                    split="calibration",
                    rule_id="RULE_BEACONING",
                    source_ip="10.10.4.11",
                    destination_ip="203.0.113.11",
                    window_start=1700.0,
                    window_end=1860.0,
                    expected_label="negative",
                ),
                ExpectedEvent(
                    event_id="CAL-BEACON-NEG-UDPBURST",
                    scenario_id="CAL-BEACON-JITTER-01",
                    split="calibration",
                    rule_id="RULE_BEACONING",
                    source_ip="10.10.4.12",
                    destination_ip="203.0.113.12",
                    window_start=1700.0,
                    window_end=1705.0,
                    expected_label="negative",
                ),
            ),
        )
    )

    # 8. Allowlist suppression & cooldown deduplication
    sup_pkts = [
        _pkt(ts=1900.0 + idx * 0.1, src_ip="10.10.5.10", dst_ip="198.51.100.60", protocol="TCP", src_port=59000, dst_port=2000 + idx, length=60, tcp_flags="S")
        for idx in range(12)
    ]
    cool_pkts = [
        _pkt(ts=1910.0 + idx * 0.1, src_ip="10.10.5.11", dst_ip="198.51.100.61", protocol="TCP", src_port=59100, dst_port=3000 + idx, length=60, tcp_flags="S")
        for idx in range(14)
    ]
    scenarios.append(
        SyntheticScenario(
            scenario_id="CAL-SUPPRESSION-COOLDOWN-01",
            split="calibration",
            category="suppression_cooldown",
            description="Global allowlist suppresses port scan; non-allowlisted scan aggregates repeated probes in cooldown.",
            packets=tuple(sup_pkts + cool_pkts),
            allowlist_entries=(
                AllowlistEntry(network="10.10.5.10/32", direction="source", reason="Approved calibration scanner"),
            ),
            expected_events=(
                ExpectedEvent(
                    event_id="CAL-SUP-POS-ALLOWLIST",
                    scenario_id="CAL-SUPPRESSION-COOLDOWN-01",
                    split="calibration",
                    rule_id="RULE_PORT_SCAN",
                    source_ip="10.10.5.10",
                    destination_ip="198.51.100.60",
                    window_start=1900.0,
                    window_end=1902.0,
                    tolerance_seconds=1.0,
                    expect_suppressed=True,
                ),
                ExpectedEvent(
                    event_id="CAL-COOL-POS-SCAN",
                    scenario_id="CAL-SUPPRESSION-COOLDOWN-01",
                    split="calibration",
                    rule_id="RULE_PORT_SCAN",
                    source_ip="10.10.5.11",
                    destination_ip="198.51.100.61",
                    window_start=1910.0,
                    window_end=1913.0,
                    tolerance_seconds=1.0,
                ),
            ),
        )
    )
    return scenarios


def _build_evaluation_scenarios() -> list[SyntheticScenario]:
    scenarios: list[SyntheticScenario] = []

    # 1. Benign browsing
    browsing_pkts = []
    for idx in range(5):
        base = 2000.0 + idx * 1.2
        dst = f"198.51.100.{100 + idx}"
        sport = 60000 + idx
        browsing_pkts.extend(
            [
                _pkt(ts=base, src_ip="10.20.1.10", dst_ip=dst, protocol="TCP", src_port=sport, dst_port=443, length=74, tcp_flags="S"),
                _pkt(ts=base + 0.02, src_ip=dst, dst_ip="10.20.1.10", protocol="TCP", src_port=443, dst_port=sport, length=74, tcp_flags="SA"),
                _pkt(ts=base + 0.05, src_ip="10.20.1.10", dst_ip=dst, protocol="TCP", src_port=sport, dst_port=443, length=66, tcp_flags="A"),
            ]
        )
    scenarios.append(
        SyntheticScenario(
            scenario_id="EVAL-BENIGN-BROWSING-01",
            split="evaluation",
            category="benign_browsing",
            description="Held-out normal HTTPS handshakes across 5 hosts.",
            packets=tuple(browsing_pkts),
            expected_events=tuple(
                ExpectedEvent(
                    event_id=f"EVAL-BENIGN-BROWSING-01-{rule}",
                    scenario_id="EVAL-BENIGN-BROWSING-01",
                    split="evaluation",
                    rule_id=rule,
                    source_ip="10.20.1.10",
                    window_start=2000.0,
                    window_end=2006.0,
                    expected_label="negative",
                )
                for rule in ("RULE_SYN_SCAN", "RULE_PORT_SCAN", "RULE_CONN_FREQ", "RULE_TRAFFIC_VOLUME")
            ),
        )
    )

    # 2. Normal UDP DNS request/reply
    dns_pkts = []
    for idx in range(32):
        ts = 2100.0 + idx * 0.05
        sport = 61000 + idx
        dns_pkts.append(
            _pkt(ts=ts, src_ip="10.20.1.11", dst_ip="10.20.1.1", protocol="UDP", src_port=sport, dst_port=53, length=70)
        )
        dns_pkts.append(
            _pkt(ts=ts + 0.01, src_ip="10.20.1.1", dst_ip="10.20.1.11", protocol="UDP", src_port=53, dst_port=sport, length=130)
        )
    scenarios.append(
        SyntheticScenario(
            scenario_id="EVAL-DNS-UDP-REPLY-01",
            split="evaluation",
            category="dns_udp_reply",
            description="Held-out gateway UDP DNS responses to 32 ephemeral client ports.",
            packets=tuple(dns_pkts),
            expected_events=(
                ExpectedEvent(
                    event_id="EVAL-DNS-NEG-PORTSCAN",
                    scenario_id="EVAL-DNS-UDP-REPLY-01",
                    split="evaluation",
                    rule_id="RULE_PORT_SCAN",
                    source_ip="10.20.1.1",
                    destination_ip="10.20.1.11",
                    window_start=2100.0,
                    window_end=2103.0,
                    expected_label="negative",
                ),
                ExpectedEvent(
                    event_id="EVAL-DNS-NEG-CONNFREQ",
                    scenario_id="EVAL-DNS-UDP-REPLY-01",
                    split="evaluation",
                    rule_id="RULE_CONN_FREQ",
                    source_ip="10.20.1.1",
                    window_start=2100.0,
                    window_end=2103.0,
                    expected_label="negative",
                ),
            ),
        )
    )

    # 3. LAN discovery / SSDP multicast
    ssdp_pkts = tuple(
        _pkt(ts=2200.0 + idx * 0.3, src_ip="10.20.1.12", dst_ip="239.255.255.250", protocol="UDP", src_port=61500 + idx, dst_port=1900, length=160)
        for idx in range(6)
    )
    scenarios.append(
        SyntheticScenario(
            scenario_id="EVAL-LAN-DISCOVERY-01",
            split="evaluation",
            category="lan_multicast",
            description="Held-out SSDP multicast discovery packets.",
            packets=ssdp_pkts,
            expected_events=(
                ExpectedEvent(
                    event_id="EVAL-LAN-NEG-PORTSCAN",
                    scenario_id="EVAL-LAN-DISCOVERY-01",
                    split="evaluation",
                    rule_id="RULE_PORT_SCAN",
                    source_ip="10.20.1.12",
                    destination_ip="239.255.255.250",
                    window_start=2200.0,
                    window_end=2203.0,
                    expected_label="negative",
                ),
            ),
        )
    )

    # 4. Outbound UDP Port Scan + High Connection Frequency
    udp_scan_pkts = [
        _pkt(ts=2300.0 + idx * 0.1, src_ip="10.20.2.10", dst_ip="198.51.100.120", protocol="UDP", src_port=45000, dst_port=7000 + idx, length=64)
        for idx in range(12)
    ]
    conn_freq_pkts = [
        _pkt(ts=2320.0 + idx * 0.05, src_ip="10.20.2.11", dst_ip=f"198.51.100.{130 + idx}", protocol="UDP", src_port=46000 + idx, dst_port=5353, length=64)
        for idx in range(32)
    ]
    scenarios.append(
        SyntheticScenario(
            scenario_id="EVAL-SCAN-UDP-CONNFREQ-01",
            split="evaluation",
            category="scanning",
            description="Held-out outbound UDP port scan and 32-endpoint connection-frequency burst.",
            packets=tuple(udp_scan_pkts + conn_freq_pkts),
            expected_events=(
                ExpectedEvent(
                    event_id="EVAL-SCAN-POS-UDP-PORT",
                    scenario_id="EVAL-SCAN-UDP-CONNFREQ-01",
                    split="evaluation",
                    rule_id="RULE_PORT_SCAN",
                    source_ip="10.20.2.10",
                    destination_ip="198.51.100.120",
                    window_start=2300.0,
                    window_end=2303.0,
                    tolerance_seconds=1.0,
                ),
                ExpectedEvent(
                    event_id="EVAL-SCAN-POS-CONNFREQ",
                    scenario_id="EVAL-SCAN-UDP-CONNFREQ-01",
                    split="evaluation",
                    rule_id="RULE_CONN_FREQ",
                    source_ip="10.20.2.11",
                    window_start=2320.0,
                    window_end=2323.0,
                    tolerance_seconds=1.0,
                ),
            ),
        )
    )

    # 5. SYN-heavy negative (single target)
    syn_heavy_pkts = tuple(
        _pkt(ts=2400.0 + idx * 0.1, src_ip="10.20.2.12", dst_ip="198.51.100.170", protocol="TCP", src_port=47000 + idx, dst_port=443, length=60, tcp_flags="S")
        for idx in range(20)
    )
    scenarios.append(
        SyntheticScenario(
            scenario_id="EVAL-SYN-HEAVY-NEG-01",
            split="evaluation",
            category="syn_heavy_negative",
            description="Held-out 20 TCP SYNs to one host/port do not trigger RULE_SYN_SCAN.",
            packets=syn_heavy_pkts,
            expected_events=(
                ExpectedEvent(
                    event_id="EVAL-SYN-NEG-SINGLE-TARGET",
                    scenario_id="EVAL-SYN-HEAVY-NEG-01",
                    split="evaluation",
                    rule_id="RULE_SYN_SCAN",
                    source_ip="10.20.2.12",
                    window_start=2400.0,
                    window_end=2403.0,
                    expected_label="negative",
                ),
            ),
        )
    )

    # 6. Byte-threshold volume burst + re-arm
    vol_pkts = []
    # 90 packets * 1200B = 108,000B -> triggers byte_threshold at packet 84 (100,800B)
    for idx in range(90):
        vol_pkts.append(
            _pkt(ts=2500.0 + idx * 0.05, src_ip="10.20.3.10", dst_ip="198.51.100.180", protocol="TCP", src_port=48000, dst_port=443, length=1200, tcp_flags="A")
        )
    # Re-arm after 15s, then cross again after 60s cooldown
    vol_pkts.append(
        _pkt(ts=2520.0, src_ip="10.20.3.10", dst_ip="198.51.100.180", protocol="TCP", src_port=48000, dst_port=443, length=100, tcp_flags="A")
    )
    for idx in range(85):
        vol_pkts.append(
            _pkt(ts=2575.0 + idx * 0.05, src_ip="10.20.3.10", dst_ip="198.51.100.180", protocol="TCP", src_port=48000, dst_port=443, length=1200, tcp_flags="A")
        )
    scenarios.append(
        SyntheticScenario(
            scenario_id="EVAL-VOLUME-BYTE-REARM-01",
            split="evaluation",
            category="traffic_volume",
            description="Held-out byte-threshold burst, window re-arm, and second burst post-cooldown.",
            packets=tuple(vol_pkts),
            expected_events=(
                ExpectedEvent(
                    event_id="EVAL-VOL-POS-1",
                    scenario_id="EVAL-VOLUME-BYTE-REARM-01",
                    split="evaluation",
                    rule_id="RULE_TRAFFIC_VOLUME",
                    source_ip="10.20.3.10",
                    window_start=2500.0,
                    window_end=2506.0,
                    tolerance_seconds=1.0,
                ),
                ExpectedEvent(
                    event_id="EVAL-VOL-POS-2",
                    scenario_id="EVAL-VOLUME-BYTE-REARM-01",
                    split="evaluation",
                    rule_id="RULE_TRAFFIC_VOLUME",
                    source_ip="10.20.3.10",
                    window_start=2575.0,
                    window_end=2581.0,
                    tolerance_seconds=1.0,
                ),
            ),
        )
    )

    # 7. Periodic UDP beaconing vs irregular TCP
    udp_beacon = [
        _pkt(ts=2700.0 + idx * 15.0, src_ip="10.20.4.10", dst_ip="203.0.113.110", protocol="UDP", src_port=59000 + idx, dst_port=53, length=76)
        for idx in range(7)
    ]
    irregular_times = [2700.0, 2711.0, 2740.0, 2751.0, 2795.0, 2808.0, 2855.0]
    irregular_tcp = [
        _pkt(ts=ts, src_ip="10.20.4.11", dst_ip="203.0.113.111", protocol="TCP", src_port=59200 + idx, dst_port=443, length=60, tcp_flags="S")
        for idx, ts in enumerate(irregular_times)
    ]
    scenarios.append(
        SyntheticScenario(
            scenario_id="EVAL-BEACON-JITTER-01",
            split="evaluation",
            category="beaconing",
            description="Held-out periodic 15s UDP beaconing vs irregular high-jitter TCP.",
            packets=tuple(udp_beacon + irregular_tcp),
            expected_events=(
                ExpectedEvent(
                    event_id="EVAL-BEACON-POS-UDP",
                    scenario_id="EVAL-BEACON-JITTER-01",
                    split="evaluation",
                    rule_id="RULE_BEACONING",
                    source_ip="10.20.4.10",
                    destination_ip="203.0.113.110",
                    window_start=2700.0,
                    window_end=2795.0,
                    tolerance_seconds=1.0,
                ),
                ExpectedEvent(
                    event_id="EVAL-BEACON-NEG-JITTER",
                    scenario_id="EVAL-BEACON-JITTER-01",
                    split="evaluation",
                    rule_id="RULE_BEACONING",
                    source_ip="10.20.4.11",
                    destination_ip="203.0.113.111",
                    window_start=2700.0,
                    window_end=2860.0,
                    expected_label="negative",
                ),
            ),
        )
    )

    # 8. Rule-scoped allowlist suppression
    sup_vol_pkts = tuple(
        _pkt(ts=2900.0 + idx * 0.05, src_ip="10.20.5.10", dst_ip="198.51.100.190", protocol="TCP", src_port=49000, dst_port=443, length=1200, tcp_flags="A")
        for idx in range(90)
    )
    scenarios.append(
        SyntheticScenario(
            scenario_id="EVAL-SUPPRESSION-RULE-01",
            split="evaluation",
            category="suppression_cooldown",
            description="Held-out rule-scoped allowlist suppresses Traffic Volume without affecting other rules.",
            packets=sup_vol_pkts,
            allowlist_entries=(
                AllowlistEntry(
                    network="10.20.5.10/32",
                    direction="source",
                    rule_ids=frozenset({"RULE_TRAFFIC_VOLUME"}),
                    reason="Approved backup host",
                ),
            ),
            expected_events=(
                ExpectedEvent(
                    event_id="EVAL-SUP-POS-VOL",
                    scenario_id="EVAL-SUPPRESSION-RULE-01",
                    split="evaluation",
                    rule_id="RULE_TRAFFIC_VOLUME",
                    source_ip="10.20.5.10",
                    window_start=2900.0,
                    window_end=2905.0,
                    tolerance_seconds=1.0,
                    expect_suppressed=True,
                ),
            ),
        )
    )
    return scenarios


def get_synthetic_scenarios(
    split: Optional[str] = None,
) -> list[SyntheticScenario]:
    """Return the deterministic synthetic scenarios, optionally filtered by split."""
    all_scenarios = _build_calibration_scenarios() + _build_evaluation_scenarios()
    if split is None:
        return all_scenarios
    norm_split = split.strip().lower()
    if norm_split not in {"calibration", "evaluation"}:
        raise ValueError(f"Invalid split {split!r}; expected 'calibration' or 'evaluation'.")
    return [s for s in all_scenarios if s.split == norm_split]


def run_synthetic_benchmark(
    scenarios: Optional[list[SyntheticScenario]] = None,
) -> SyntheticBenchmarkResult:
    """Execute synthetic scenarios through the production pipeline and evaluate per split."""
    corpus = scenarios if scenarios is not None else get_synthetic_scenarios()

    split_data: dict[str, dict[str, Any]] = {
        "calibration": {"expected": [], "alerts": [], "suppressions": []},
        "evaluation": {"expected": [], "alerts": [], "suppressions": []},
    }
    scenario_outcomes: list[ScenarioOutcome] = []

    for scn in corpus:
        policy = SuppressionPolicy(entries=scn.allowlist_entries)
        correlator = IncidentCorrelator()
        alert_manager = AlertManager(
            cooldown_seconds=60.0, incident_correlator=correlator
        )
        analyzer = TrafficAnalyzer()
        engine = RuleEngine(alert_manager=alert_manager, suppression_policy=policy)

        scn_suppressions: list[SuppressionObservation] = []
        for pkt in scn.packets:
            analyzer.process_packet(pkt)
            res = engine.process_packet(pkt)
            if res.suppressed_by_reason:
                for reason_code in (
                    SUPPRESSION_REASON_ALLOWLIST_GLOBAL,
                    SUPPRESSION_REASON_ALLOWLIST_RULE,
                ):
                    if res.suppressed_by_reason.get(reason_code, 0) > 0:
                        for ev in scn.expected_events:
                            if ev.expect_suppressed and ev.source_ip == pkt["src_ip"]:
                                scn_suppressions.append(
                                    SuppressionObservation(
                                        rule_id=ev.rule_id,
                                        source_ip=ev.source_ip,
                                        destination_ip=ev.destination_ip,
                                        timestamp=float(pkt["timestamp"]),
                                        reason=reason_code,
                                    )
                                )

        emitted_alerts = alert_manager.get_alerts()
        # Scope alert IDs by scenario so IDs remain globally unique within a split.
        scoped_alerts = [
            {
                "alert_id": f"{scn.scenario_id}:{a.alert_id}",
                "rule_id": a.rule_id,
                "source_ip": a.source_ip,
                "destination_ip": a.destination_ip,
                "timestamp": a.timestamp,
                "first_seen": a.first_seen,
                "last_seen": a.last_seen,
                "occurrence_count": a.occurrence_count,
            }
            for a in emitted_alerts
        ]

        scn_report = evaluate_benchmark(
            split=scn.split,
            expected_events=scn.expected_events,
            alerts=scoped_alerts,
            suppression_observations=scn_suppressions,
        )
        scn_passed = (
            scn_report.aggregate_metrics.fp == 0
            and scn_report.aggregate_metrics.fn == 0
            and all(sr.verified for sr in scn_report.suppression_results)
        )
        snap = engine.suppression_tracker.snapshot()
        scenario_outcomes.append(
            ScenarioOutcome(
                scenario_id=scn.scenario_id,
                split=scn.split,
                category=scn.category,
                packets_processed=len(scn.packets),
                alerts_emitted=len(emitted_alerts),
                findings_evaluated=snap["findings_evaluated"],
                suppressed_by_allowlist=snap["suppressed_by_allowlist"],
                suppressed_by_cooldown=snap["suppressed_by_cooldown"],
                incidents_created=len(correlator.get_incidents()),
                passed=scn_passed,
                limitations=scn.limitations,
            )
        )

        bucket = split_data[scn.split]
        bucket["expected"].extend(scn.expected_events)
        bucket["alerts"].extend(scoped_alerts)
        bucket["suppressions"].extend(scn_suppressions)

    split_reports: dict[str, BenchmarkReport] = {}
    failure_reasons: list[str] = []
    for split_name in ("calibration", "evaluation"):
        bucket = split_data[split_name]
        if not bucket["expected"] and not bucket["alerts"]:
            continue
        rep = evaluate_benchmark(
            split=split_name,
            expected_events=bucket["expected"],
            alerts=bucket["alerts"],
            suppression_observations=bucket["suppressions"],
        )
        split_reports[split_name] = rep
        m = rep.aggregate_metrics
        if m.fp > 0:
            failure_reasons.append(f"{split_name}: {m.fp} false positive(s)")
        if m.fn > 0:
            failure_reasons.append(f"{split_name}: {m.fn} false negative(s)")
        failed_sup = [sr for sr in rep.suppression_results if not sr.verified]
        if failed_sup:
            failure_reasons.append(
                f"{split_name}: {len(failed_sup)} suppression verification failure(s)"
            )

    return SyntheticBenchmarkResult(
        regression_passed=len(failure_reasons) == 0,
        splits=split_reports,
        scenarios=scenario_outcomes,
        failure_reasons=failure_reasons,
    )


def write_synthetic_benchmark_json(
    result: SyntheticBenchmarkResult, output_path: Union[str, Path]
) -> Path:
    """Write a ``SyntheticBenchmarkResult`` to a JSON file safely."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(result.to_dict(), indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    return target
