"""M16 Stage 16.2 / 16.4 controlled activity ground-truth scenario suite.

Builds deterministic, metadata-only synthetic scenarios prioritized from
``docs/M16_ALERT_QUALITY_AUDIT.md`` across four categories:
``beaconing``, ``traffic_volume``, ``syn_scan_fanout``, and
``cross_rule_correlation``.

The ``calibration`` and ``evaluation`` splits use structurally distinct traffic
patterns (varying packet counts, sizes, intervals, ports, handshake completion,
background mixes, and IPv4/IPv6 destinations) rather than address-shifted
clones.

Reuses ``netsentry.evaluation.benchmark`` and ``netsentry.evaluation.scenarios``
without modifying production detection thresholds, rule semantics, or the M14
regression benchmark corpus.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Optional

from netsentry.detection.alert_manager import AlertManager
from netsentry.detection.correlation import IncidentCorrelator
from netsentry.detection.rule_engine import RuleEngine
from netsentry.detection.suppression import (
    SUPPRESSION_REASON_ALLOWLIST_GLOBAL,
    SUPPRESSION_REASON_ALLOWLIST_RULE,
    SuppressionPolicy,
)
from netsentry.evaluation.benchmark import (
    BENCHMARK_SCHEMA_VERSION,
    BenchmarkReport,
    ExpectedEvent,
    SuppressionObservation,
    evaluate_benchmark,
)
from netsentry.evaluation.scenarios import (
    ScenarioOutcome,
    SyntheticScenario,
    _pkt,
)
from netsentry.features.traffic_analyzer import TrafficAnalyzer

M16_GROUND_TRUTH_DISCLAIMER = (
    "Controlled M16 synthetic metadata ground-truth evaluation only; "
    "does not establish real-world detection accuracy or false-positive rates."
)


@dataclass(frozen=True)
class CategoryMetricsSummary:
    """Aggregated ground-truth metrics for one scenario category."""

    category: str
    scenario_count: int
    tp: int
    fp: int
    fn: int
    tn: int
    unknown_count: int
    precision: Optional[float]
    recall: Optional[float]
    f1: Optional[float]
    false_positive_rate: Optional[float]
    findings_evaluated: int
    alerts_emitted: int
    suppressed_by_cooldown: int
    incidents_created: int


@dataclass(frozen=True)
class RuleMetricsSummary:
    """Aggregated ground-truth metrics for one detection rule."""

    rule_id: str
    tp: int
    fp: int
    fn: int
    tn: int
    unknown_count: int
    precision: Optional[float]
    recall: Optional[float]
    f1: Optional[float]
    false_positive_rate: Optional[float]


@dataclass
class M16GroundTruthResult:
    """Evaluation report for the M16 controlled ground-truth suite."""

    schema_version: str = BENCHMARK_SCHEMA_VERSION
    disclaimer: str = M16_GROUND_TRUTH_DISCLAIMER
    splits: dict[str, BenchmarkReport] = field(default_factory=dict)
    by_category: dict[str, CategoryMetricsSummary] = field(default_factory=dict)
    by_rule: dict[str, RuleMetricsSummary] = field(default_factory=dict)
    scenarios: list[ScenarioOutcome] = field(default_factory=list)
    total_findings_evaluated: int = 0
    total_alerts_emitted: int = 0
    total_suppressed_by_cooldown: int = 0
    total_incidents_created: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


def _compute_optional_rates(
    tp: int, fp: int, fn: int, tn: int
) -> tuple[Optional[float], Optional[float], Optional[float], Optional[float]]:
    precision = tp / (tp + fp) if (tp + fp) > 0 else None
    recall = tp / (tp + fn) if (tp + fn) > 0 else None
    f1 = (
        (2 * precision * recall) / (precision + recall)
        if precision is not None and recall is not None and (precision + recall) > 0
        else (0.0 if precision == 0.0 or recall == 0.0 else None)
    )
    fpr = fp / (fp + tn) if (fp + tn) > 0 else None
    return precision, recall, f1, fpr


# ---------------------------------------------------------------------------
# Category A: Beaconing (calibration vs structurally distinct evaluation)
# ---------------------------------------------------------------------------


def _build_calibration_beaconing() -> list[SyntheticScenario]:
    prefix = "m16-cal"
    t0 = 10_000.0
    local_a, local_b, dns_srv = "10.10.0.10", "10.10.0.20", "10.10.0.53"
    ext_1, ext_2, ext_3 = "198.51.100.11", "198.51.100.12", "198.51.100.13"
    ext_4, ext_5, ext_unk = "198.51.100.14", "198.51.100.15", "198.51.100.99"

    scenarios: list[SyntheticScenario] = []

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-beacon-benign-dns",
            split="calibration",
            category="beaconing",
            description="Benign periodic local DNS resolver queries at 10s intervals.",
            packets=tuple(
                _pkt(ts=t0 + i * 10.0, src_ip=local_a, dst_ip=dns_srv, protocol="UDP", src_port=52000 + i, dst_port=53, length=76)
                for i in range(7)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-beacon-dns", scenario_id=f"{prefix}-beacon-benign-dns", split="calibration", rule_id="RULE_BEACONING", source_ip=local_a, destination_ip=dns_srv, window_start=t0, window_end=t0 + 70.0, expected_label="negative"),
            ),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-beacon-benign-mdns",
            split="calibration",
            category="beaconing",
            description="Benign periodic mDNS multicast discovery at 12s intervals.",
            packets=tuple(
                _pkt(ts=t0 + i * 12.0, src_ip=local_a, dst_ip="224.0.0.251", protocol="UDP", src_port=5353, dst_port=5353, length=92)
                for i in range(7)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-beacon-mdns", scenario_id=f"{prefix}-beacon-benign-mdns", split="calibration", rule_id="RULE_BEACONING", source_ip=local_a, destination_ip="224.0.0.251", window_start=t0, window_end=t0 + 80.0, expected_label="negative"),
            ),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-beacon-benign-ssdp",
            split="calibration",
            category="beaconing",
            description="Benign periodic SSDP multicast discovery at 10s intervals.",
            packets=tuple(
                _pkt(ts=t0 + i * 10.0, src_ip=local_b, dst_ip="239.255.255.250", protocol="UDP", src_port=54000, dst_port=1900, length=164)
                for i in range(7)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-beacon-ssdp", scenario_id=f"{prefix}-beacon-benign-ssdp", split="calibration", rule_id="RULE_BEACONING", source_ip=local_b, destination_ip="239.255.255.250", window_start=t0, window_end=t0 + 70.0, expected_label="negative"),
            ),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-beacon-benign-lan-peer",
            split="calibration",
            category="beaconing",
            description="Benign periodic local LAN peer status exchange at 10s intervals.",
            packets=tuple(
                _pkt(ts=t0 + i * 10.0, src_ip=local_b, dst_ip=local_a, protocol="UDP", src_port=57354, dst_port=57354, length=88)
                for i in range(7)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-beacon-lan-peer", scenario_id=f"{prefix}-beacon-benign-lan-peer", split="calibration", rule_id="RULE_BEACONING", source_ip=local_b, destination_ip=local_a, window_start=t0, window_end=t0 + 70.0, expected_label="negative"),
            ),
        )
    )

    irreg_offsets = [0.0, 12.0, 47.0, 58.0, 118.0, 133.0, 178.0]
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-beacon-benign-irregular",
            split="calibration",
            category="beaconing",
            description="Benign irregular external HTTPS connections with high interval jitter.",
            packets=tuple(
                _pkt(ts=t0 + off, src_ip=local_a, dst_ip=ext_1, protocol="TCP", src_port=41000 + i, dst_port=443, length=60, tcp_flags="S")
                for i, off in enumerate(irreg_offsets)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-beacon-irregular", scenario_id=f"{prefix}-beacon-benign-irregular", split="calibration", rule_id="RULE_BEACONING", source_ip=local_a, destination_ip=ext_1, window_start=t0, window_end=t0 + 200.0, expected_label="negative"),
            ),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-beacon-susp-ext-udp",
            split="calibration",
            category="beaconing",
            description="Controlled external UDP beacon at fixed 15s intervals across two cooldown windows.",
            packets=tuple(
                _pkt(ts=t0 + i * 15.0, src_ip=local_a, dst_ip=ext_2, protocol="UDP", src_port=55000, dst_port=8443, length=110)
                for i in range(11)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-beacon-ext-udp-1", scenario_id=f"{prefix}-beacon-susp-ext-udp", split="calibration", rule_id="RULE_BEACONING", source_ip=local_a, destination_ip=ext_2, window_start=t0 + 70.0, window_end=t0 + 95.0, expected_label="positive"),
                ExpectedEvent(event_id=f"{prefix}-ev-beacon-ext-udp-2", scenario_id=f"{prefix}-beacon-susp-ext-udp", split="calibration", rule_id="RULE_BEACONING", source_ip=local_a, destination_ip=ext_2, window_start=t0 + 130.0, window_end=t0 + 160.0, expected_label="positive"),
            ),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-beacon-susp-ext-tcp",
            split="calibration",
            category="beaconing",
            description="Controlled external TCP SYN beacon on distinct flows at 12s intervals.",
            packets=tuple(
                _pkt(ts=t0 + i * 12.0, src_ip=local_a, dst_ip=ext_3, protocol="TCP", src_port=42000 + i, dst_port=443, length=64, tcp_flags="S")
                for i in range(7)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-beacon-ext-tcp", scenario_id=f"{prefix}-beacon-susp-ext-tcp", split="calibration", rule_id="RULE_BEACONING", source_ip=local_a, destination_ip=ext_3, window_start=t0 + 55.0, window_end=t0 + 80.0, expected_label="positive"),
            ),
        )
    )

    jitter_offsets = [0.0, 20.5, 39.2, 60.1, 79.4, 100.3, 119.8]
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-beacon-susp-jitter",
            split="calibration",
            category="beaconing",
            description="Controlled external TCP beacon with modest jitter within threshold.",
            packets=tuple(
                _pkt(ts=t0 + off, src_ip=local_a, dst_ip=ext_4, protocol="TCP", src_port=43000 + i, dst_port=8080, length=64, tcp_flags="S")
                for i, off in enumerate(jitter_offsets)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-beacon-jitter", scenario_id=f"{prefix}-beacon-susp-jitter", split="calibration", rule_id="RULE_BEACONING", source_ip=local_a, destination_ip=ext_4, window_start=t0 + 95.0, window_end=t0 + 125.0, expected_label="positive"),
            ),
        )
    )

    step_offsets = [0.0, 12.0, 24.0, 36.0, 81.0, 126.0, 171.0]
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-beacon-susp-changing-interval",
            split="calibration",
            category="beaconing",
            description="Controlled external beacon shifting period mid-session (12s to 45s).",
            packets=tuple(
                _pkt(ts=t0 + off, src_ip=local_a, dst_ip=ext_5, protocol="TCP", src_port=44000 + i, dst_port=443, length=64, tcp_flags="S")
                for i, off in enumerate(step_offsets)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-beacon-changing", scenario_id=f"{prefix}-beacon-susp-changing-interval", split="calibration", rule_id="RULE_BEACONING", source_ip=local_a, destination_ip=ext_5, window_start=t0, window_end=t0 + 180.0, expected_label="positive"),
            ),
            limitations=("Two-regime interval shift still triggers at obs 6 because median=12s yields MAD=0.",),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-beacon-unknown-https",
            split="calibration",
            category="beaconing",
            description="Unlabeled external UDP/443 periodic traffic (unknown benign vs C2 intent).",
            packets=tuple(
                _pkt(ts=t0 + i * 27.0, src_ip=local_a, dst_ip=ext_unk, protocol="UDP", src_port=56000, dst_port=443, length=96)
                for i in range(7)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-beacon-unknown", scenario_id=f"{prefix}-beacon-unknown-https", split="calibration", rule_id="RULE_BEACONING", source_ip=local_a, destination_ip=ext_unk, window_start=t0, window_end=t0 + 180.0, expected_label="unknown"),
            ),
            limitations=("Lacks process attribution; excluded from TP/FP/FN/TN.",),
        )
    )

    return scenarios


def _build_evaluation_beaconing() -> list[SyntheticScenario]:
    prefix = "m16-eval"
    t0 = 50_000.0
    local_a, local_b, dns_srv = "10.20.0.10", "10.20.0.20", "10.20.0.53"
    ext_1, ext_2, ext_3 = "203.0.113.11", "203.0.113.12", "203.0.113.13"
    ext_4, ext_5, ext_unk = "203.0.113.14", "203.0.113.15", "203.0.113.99"

    scenarios: list[SyntheticScenario] = []

    # 1. Benign DNS with UDP replies + background HTTPS noise at 14s cadence
    dns_pkts = []
    for i in range(8):
        ts = t0 + i * 14.0
        dns_pkts.append(_pkt(ts=ts, src_ip=local_a, dst_ip=dns_srv, protocol="UDP", src_port=53100 + i, dst_port=53, length=112))
        dns_pkts.append(_pkt(ts=ts + 0.03, src_ip=dns_srv, dst_ip=local_a, protocol="UDP", src_port=53, dst_port=53100 + i, length=184))
    dns_pkts.append(_pkt(ts=t0 + 5.0, src_ip=local_a, dst_ip=ext_1, protocol="TCP", src_port=40001, dst_port=443, length=64, tcp_flags="S"))
    dns_pkts.sort(key=lambda p: p["timestamp"])
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-beacon-benign-dns-with-replies",
            split="evaluation",
            category="beaconing",
            description="Benign periodic DNS queries with server replies and background HTTPS at 14s.",
            packets=tuple(dns_pkts),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-beacon-dns", scenario_id=f"{prefix}-beacon-benign-dns-with-replies", split="evaluation", rule_id="RULE_BEACONING", source_ip=local_a, destination_ip=dns_srv, window_start=t0, window_end=t0 + 115.0, expected_label="negative"),
            ),
        )
    )

    # 2. Benign IPv6 mDNS multicast discovery at 18s intervals
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-beacon-benign-mdns-v6",
            split="evaluation",
            category="beaconing",
            description="Benign periodic IPv6 mDNS multicast discovery at 18s intervals.",
            packets=tuple(
                _pkt(ts=t0 + i * 18.0, src_ip="fe80::10", dst_ip="ff02::fb", protocol="UDP", src_port=5353, dst_port=5353, length=140)
                for i in range(6)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-beacon-mdns-v6", scenario_id=f"{prefix}-beacon-benign-mdns-v6", split="evaluation", rule_id="RULE_BEACONING", source_ip="fe80::10", destination_ip="ff02::fb", window_start=t0, window_end=t0 + 100.0, expected_label="negative"),
            ),
        )
    )

    # 3. Benign SSDP discovery at 15s intervals with 8 observations
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-beacon-benign-ssdp-15s",
            split="evaluation",
            category="beaconing",
            description="Benign periodic SSDP multicast discovery at 15s intervals (8 packets).",
            packets=tuple(
                _pkt(ts=t0 + i * 15.0, src_ip=local_b, dst_ip="239.255.255.250", protocol="UDP", src_port=54500, dst_port=1900, length=210)
                for i in range(8)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-beacon-ssdp", scenario_id=f"{prefix}-beacon-benign-ssdp-15s", split="evaluation", rule_id="RULE_BEACONING", source_ip=local_b, destination_ip="239.255.255.250", window_start=t0, window_end=t0 + 115.0, expected_label="negative"),
            ),
        )
    )

    # 4. Benign LAN peer keepalive at 22s intervals on UDP/57621
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-beacon-benign-lan-peer-22s",
            split="evaluation",
            category="beaconing",
            description="Benign periodic LAN peer discovery on UDP/57621 at 22s intervals.",
            packets=tuple(
                _pkt(ts=t0 + i * 22.0, src_ip=local_b, dst_ip=local_a, protocol="UDP", src_port=57621, dst_port=57621, length=128)
                for i in range(8)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-beacon-lan-peer", scenario_id=f"{prefix}-beacon-benign-lan-peer-22s", split="evaluation", rule_id="RULE_BEACONING", source_ip=local_b, destination_ip=local_a, window_start=t0, window_end=t0 + 165.0, expected_label="negative"),
            ),
        )
    )

    # 5. Benign irregular external TCP/8443 traffic (9 connections, high jitter)
    irreg_offsets = [0.0, 11.0, 29.0, 41.0, 88.0, 102.0, 160.0, 174.0, 235.0]
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-beacon-benign-irregular-8443",
            split="evaluation",
            category="beaconing",
            description="Benign irregular external TCP/8443 connections across 9 intervals.",
            packets=tuple(
                _pkt(ts=t0 + off, src_ip=local_a, dst_ip=ext_1, protocol="TCP", src_port=41200 + i, dst_port=8443, length=72, tcp_flags="S")
                for i, off in enumerate(irreg_offsets)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-beacon-irregular", scenario_id=f"{prefix}-beacon-benign-irregular-8443", split="evaluation", rule_id="RULE_BEACONING", source_ip=local_a, destination_ip=ext_1, window_start=t0, window_end=t0 + 250.0, expected_label="negative"),
            ),
        )
    )

    # 6. Suspicious external UDP beacon at 25s intervals across 3 cooldown windows (10 pkts = 225s)
    udp_pkts = []
    for i in range(10):
        ts = t0 + i * 25.0
        udp_pkts.append(_pkt(ts=ts, src_ip=local_a, dst_ip=ext_2, protocol="UDP", src_port=55500, dst_port=4443, length=150))
        # Coalesced burst 2s later + reverse reply should not inflate interval count
        udp_pkts.append(_pkt(ts=ts + 2.0, src_ip=local_a, dst_ip=ext_2, protocol="UDP", src_port=55500, dst_port=4443, length=150))
        udp_pkts.append(_pkt(ts=ts + 2.1, src_ip=ext_2, dst_ip=local_a, protocol="UDP", src_port=4443, dst_port=55500, length=90))
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-beacon-susp-ext-udp-25s",
            split="evaluation",
            category="beaconing",
            description="Controlled external UDP/4443 beacon at 25s intervals with burst coalescing.",
            packets=tuple(udp_pkts),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-beacon-ext-udp-1", scenario_id=f"{prefix}-beacon-susp-ext-udp-25s", split="evaluation", rule_id="RULE_BEACONING", source_ip=local_a, destination_ip=ext_2, window_start=t0 + 120.0, window_end=t0 + 135.0, expected_label="positive"),
                ExpectedEvent(event_id=f"{prefix}-ev-beacon-ext-udp-2", scenario_id=f"{prefix}-beacon-susp-ext-udp-25s", split="evaluation", rule_id="RULE_BEACONING", source_ip=local_a, destination_ip=ext_2, window_start=t0 + 195.0, window_end=t0 + 230.0, expected_label="positive"),
            ),
        )
    )

    # 7. Suspicious external TCP/8443 beacon with completed handshakes on each flow at 18s intervals
    tcp_pkts = []
    for i in range(8):
        ts = t0 + i * 18.0
        sp = 42500 + i
        tcp_pkts.append(_pkt(ts=ts, src_ip=local_a, dst_ip=ext_3, protocol="TCP", src_port=sp, dst_port=8443, length=64, tcp_flags="S"))
        tcp_pkts.append(_pkt(ts=ts + 0.04, src_ip=ext_3, dst_ip=local_a, protocol="TCP", src_port=8443, dst_port=sp, length=64, tcp_flags="SA"))
        tcp_pkts.append(_pkt(ts=ts + 0.06, src_ip=local_a, dst_ip=ext_3, protocol="TCP", src_port=sp, dst_port=8443, length=52, tcp_flags="A"))
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-beacon-susp-ext-tcp-handshake",
            split="evaluation",
            category="beaconing",
            description="Controlled external TCP/8443 beacon with full handshake per interval (18s).",
            packets=tuple(tcp_pkts),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-beacon-ext-tcp", scenario_id=f"{prefix}-beacon-susp-ext-tcp-handshake", split="evaluation", rule_id="RULE_BEACONING", source_ip=local_a, destination_ip=ext_3, window_start=t0 + 85.0, window_end=t0 + 115.0, expected_label="positive"),
            ),
        )
    )

    # 8. Suspicious external UDP/9999 beacon with jitter around 30s
    jitter_offsets = [0.0, 31.8, 59.1, 91.5, 118.9, 151.2, 180.0]
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-beacon-susp-jitter-30s",
            split="evaluation",
            category="beaconing",
            description="Controlled external UDP/9999 beacon with ~30s +/- 2.5s jitter.",
            packets=tuple(
                _pkt(ts=t0 + off, src_ip=local_a, dst_ip=ext_4, protocol="UDP", src_port=55800, dst_port=9999, length=140)
                for off in jitter_offsets
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-beacon-jitter", scenario_id=f"{prefix}-beacon-susp-jitter-30s", split="evaluation", rule_id="RULE_BEACONING", source_ip=local_a, destination_ip=ext_4, window_start=t0 + 145.0, window_end=t0 + 185.0, expected_label="positive"),
            ),
        )
    )

    # 9. Suspicious external beacon shifting interval 14s -> 36s (8 observations)
    step_offsets = [0.0, 14.0, 28.0, 42.0, 56.0, 92.0, 128.0, 164.0]
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-beacon-susp-changing-interval-8obs",
            split="evaluation",
            category="beaconing",
            description="Controlled external beacon shifting period mid-session (14s to 36s, 8 obs).",
            packets=tuple(
                _pkt(ts=t0 + off, src_ip=local_a, dst_ip=ext_5, protocol="TCP", src_port=44500 + i, dst_port=443, length=64, tcp_flags="S")
                for i, off in enumerate(step_offsets)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-beacon-changing", scenario_id=f"{prefix}-beacon-susp-changing-interval-8obs", split="evaluation", rule_id="RULE_BEACONING", source_ip=local_a, destination_ip=ext_5, window_start=t0, window_end=t0 + 170.0, expected_label="positive"),
            ),
        )
    )

    # 10. Unknown: External TCP/443 periodic keepalive (unknown intent)
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-beacon-unknown-tcp-443",
            split="evaluation",
            category="beaconing",
            description="Unlabeled external TCP/443 periodic connections at 35s intervals.",
            packets=tuple(
                _pkt(ts=t0 + i * 35.0, src_ip=local_a, dst_ip=ext_unk, protocol="TCP", src_port=46000 + i, dst_port=443, length=64, tcp_flags="S")
                for i in range(7)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-beacon-unknown", scenario_id=f"{prefix}-beacon-unknown-tcp-443", split="evaluation", rule_id="RULE_BEACONING", source_ip=local_a, destination_ip=ext_unk, window_start=t0, window_end=t0 + 220.0, expected_label="unknown"),
            ),
            limitations=("Lacks process attribution; excluded from TP/FP/FN/TN.",),
        )
    )

    return scenarios


# ---------------------------------------------------------------------------
# Category B: Traffic Volume (including Inbound Flood)
# ---------------------------------------------------------------------------


def _build_calibration_traffic_volume() -> list[SyntheticScenario]:
    prefix = "m16-cal"
    t0 = 20_000.0
    local_a = "10.10.1.10"
    ext_1, ext_2, ext_3, ext_4 = "198.51.100.21", "198.51.100.22", "198.51.100.23", "198.51.100.24"

    scenarios: list[SyntheticScenario] = []

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-vol-benign-small-web",
            split="calibration",
            category="traffic_volume",
            description="Benign small web request/response exchange well below thresholds.",
            packets=tuple(
                _pkt(ts=t0 + i * 0.5, src_ip=local_a if i % 2 == 0 else ext_1, dst_ip=ext_1 if i % 2 == 0 else local_a, protocol="TCP", src_port=51000 if i % 2 == 0 else 443, dst_port=443 if i % 2 == 0 else 51000, length=180, tcp_flags="PA")
                for i in range(12)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-vol-small-web", scenario_id=f"{prefix}-vol-benign-small-web", split="calibration", rule_id="RULE_TRAFFIC_VOLUME", source_ip=local_a, window_start=t0, window_end=t0 + 10.0, expected_label="negative"),
            ),
        )
    )

    burst_dl = [_pkt(ts=t0, src_ip=local_a, dst_ip=ext_2, protocol="TCP", src_port=52000, dst_port=443, length=64, tcp_flags="S")] + [
        _pkt(ts=t0 + 0.1 + i * 0.02, src_ip=ext_2, dst_ip=local_a, protocol="TCP", src_port=443, dst_port=52000, length=1400, tcp_flags="A")
        for i in range(85)
    ]
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-vol-benign-burst-download",
            split="calibration",
            category="traffic_volume",
            description="Benign inbound download burst exceeding 100 KB from flow responder.",
            packets=tuple(burst_dl),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-vol-burst-dl", scenario_id=f"{prefix}-vol-benign-burst-download", split="calibration", rule_id="RULE_TRAFFIC_VOLUME", source_ip=ext_2, window_start=t0, window_end=t0 + 5.0, expected_label="negative"),
            ),
        )
    )

    sustained_dl = [_pkt(ts=t0, src_ip=local_a, dst_ip=ext_3, protocol="TCP", src_port=52001, dst_port=443, length=64, tcp_flags="S")] + [
        _pkt(ts=t0 + 0.2 + i * 0.08, src_ip=ext_3, dst_ip=local_a, protocol="TCP", src_port=443, dst_port=52001, length=1200, tcp_flags="A")
        for i in range(90)
    ]
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-vol-benign-sustained-download",
            split="calibration",
            category="traffic_volume",
            description="Benign sustained inbound download crossing 100 KB within 10s.",
            packets=tuple(sustained_dl),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-vol-sustained-dl", scenario_id=f"{prefix}-vol-benign-sustained-download", split="calibration", rule_id="RULE_TRAFFIC_VOLUME", source_ip=ext_3, window_start=t0, window_end=t0 + 10.0, expected_label="negative"),
            ),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-vol-benign-mixed-below",
            split="calibration",
            category="traffic_volume",
            description="Benign mixed TCP/UDP traffic (70 pkts, 42 KB) below thresholds.",
            packets=tuple(
                _pkt(ts=t0 + i * 0.1, src_ip=local_a, dst_ip=ext_1, protocol="TCP" if i % 2 == 0 else "UDP", src_port=53000 + (i % 2), dst_port=443, length=600, tcp_flags="A" if i % 2 == 0 else None)
                for i in range(70)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-vol-mixed-below", scenario_id=f"{prefix}-vol-benign-mixed-below", split="calibration", rule_id="RULE_TRAFFIC_VOLUME", source_ip=local_a, window_start=t0, window_end=t0 + 10.0, expected_label="negative"),
            ),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-vol-benign-mcast-burst",
            split="calibration",
            category="traffic_volume",
            description="Benign mDNS/SSDP multicast discovery burst below packet/byte limits.",
            packets=tuple(
                _pkt(ts=t0 + i * 0.2, src_ip=local_a, dst_ip="224.0.0.251" if i % 2 == 0 else "239.255.255.250", protocol="UDP", src_port=5353, dst_port=5353 if i % 2 == 0 else 1900, length=220)
                for i in range(25)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-vol-mcast", scenario_id=f"{prefix}-vol-benign-mcast-burst", split="calibration", rule_id="RULE_TRAFFIC_VOLUME", source_ip=local_a, window_start=t0, window_end=t0 + 10.0, expected_label="negative"),
            ),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-vol-susp-outbound-bytes",
            split="calibration",
            category="traffic_volume",
            description="Controlled high-volume outbound transfer exceeding 100 KB.",
            packets=tuple(
                _pkt(ts=t0 + i * 0.04, src_ip=local_a, dst_ip=ext_1, protocol="TCP", src_port=54000, dst_port=443, length=1400, tcp_flags="PA")
                for i in range(80)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-vol-out-bytes", scenario_id=f"{prefix}-vol-susp-outbound-bytes", split="calibration", rule_id="RULE_TRAFFIC_VOLUME", source_ip=local_a, window_start=t0 + 2.0, window_end=t0 + 4.0, expected_label="positive"),
            ),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-vol-susp-pkt-rate",
            split="calibration",
            category="traffic_volume",
            description="Controlled high packet-rate traffic exceeding 100 packets in 10s.",
            packets=tuple(
                _pkt(ts=t0 + i * 0.02, src_ip=local_a, dst_ip=ext_2, protocol="UDP", src_port=54100, dst_port=9000, length=64)
                for i in range(110)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-vol-pkt-rate", scenario_id=f"{prefix}-vol-susp-pkt-rate", split="calibration", rule_id="RULE_TRAFFIC_VOLUME", source_ip=local_a, window_start=t0 + 1.5, window_end=t0 + 3.0, expected_label="positive"),
            ),
        )
    )

    rearm_pkts = [
        _pkt(ts=t0 + i * 0.02, src_ip=local_a, dst_ip=ext_3, protocol="TCP", src_port=54200, dst_port=8443, length=1100, tcp_flags="A")
        for i in range(110)
    ] + [
        _pkt(ts=t0 + 75.0 + i * 0.02, src_ip=local_a, dst_ip=ext_3, protocol="TCP", src_port=54200, dst_port=8443, length=1100, tcp_flags="A")
        for i in range(110)
    ]
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-vol-susp-rearming",
            split="calibration",
            category="traffic_volume",
            description="Repeated high-volume bursts testing window expiration, rearming, and cooldown.",
            packets=tuple(rearm_pkts),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-vol-rearm-1", scenario_id=f"{prefix}-vol-susp-rearming", split="calibration", rule_id="RULE_TRAFFIC_VOLUME", source_ip=local_a, window_start=t0 + 1.5, window_end=t0 + 3.0, expected_label="positive"),
                ExpectedEvent(event_id=f"{prefix}-ev-vol-rearm-2", scenario_id=f"{prefix}-vol-susp-rearming", split="calibration", rule_id="RULE_TRAFFIC_VOLUME", source_ip=local_a, window_start=t0 + 76.5, window_end=t0 + 78.5, expected_label="positive"),
            ),
        )
    )

    # New 3.A: Unsolicited high-rate inbound UDP flood (220 pkts / 264 KB in 1.1s)
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-vol-susp-inbound-flood",
            split="calibration",
            category="traffic_volume",
            description="Controlled unsolicited high-rate inbound UDP flood (220 pkts, 264 KB in 1.1s).",
            packets=tuple(
                _pkt(ts=t0 + i * 0.005, src_ip=ext_4, dst_ip=local_a, protocol="UDP", src_port=53, dst_port=40000 + (i % 10), length=1200)
                for i in range(220)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-vol-inbound-flood", scenario_id=f"{prefix}-vol-susp-inbound-flood", split="calibration", rule_id="RULE_TRAFFIC_VOLUME", source_ip=ext_4, window_start=t0, window_end=t0 + 2.0, expected_label="positive"),
            ),
            limitations=("Current TrafficVolumeRule uses the same 100 pkt/100 KB threshold for ordinary inbound downloads and high-rate floods.",),
        )
    )

    return scenarios


def _build_evaluation_traffic_volume() -> list[SyntheticScenario]:
    prefix = "m16-eval"
    t0 = 60_000.0
    local_a = "10.20.1.10"
    ext_1, ext_2, ext_3, ext_4 = "203.0.113.21", "203.0.113.22", "203.0.113.23", "203.0.113.24"

    scenarios: list[SyntheticScenario] = []

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-vol-benign-small-web-udp",
            split="evaluation",
            category="traffic_volume",
            description="Benign small QUIC/HTTP exchange (16 packets, 320 B avg).",
            packets=tuple(
                _pkt(ts=t0 + i * 0.4, src_ip=local_a if i % 2 == 0 else ext_1, dst_ip=ext_1 if i % 2 == 0 else local_a, protocol="UDP", src_port=51100 if i % 2 == 0 else 443, dst_port=443 if i % 2 == 0 else 51100, length=320)
                for i in range(16)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-vol-small-web", scenario_id=f"{prefix}-vol-benign-small-web-udp", split="evaluation", rule_id="RULE_TRAFFIC_VOLUME", source_ip=local_a, window_start=t0, window_end=t0 + 10.0, expected_label="negative"),
            ),
        )
    )

    burst_dl = [_pkt(ts=t0, src_ip=local_a, dst_ip=ext_2, protocol="TCP", src_port=52100, dst_port=443, length=64, tcp_flags="S")] + [
        _pkt(ts=t0 + 0.05 + i * 0.015, src_ip=ext_2, dst_ip=local_a, protocol="TCP", src_port=443, dst_port=52100, length=1100, tcp_flags="A")
        for i in range(115)
    ]
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-vol-benign-burst-download-115",
            split="evaluation",
            category="traffic_volume",
            description="Benign inbound download burst crossing both packet (115) and byte (126.5 KB) thresholds.",
            packets=tuple(burst_dl),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-vol-burst-dl", scenario_id=f"{prefix}-vol-benign-burst-download-115", split="evaluation", rule_id="RULE_TRAFFIC_VOLUME", source_ip=ext_2, window_start=t0, window_end=t0 + 5.0, expected_label="negative"),
            ),
        )
    )

    sustained_dl = [_pkt(ts=t0, src_ip=local_a, dst_ip=ext_3, protocol="TCP", src_port=52101, dst_port=443, length=64, tcp_flags="S")] + [
        _pkt(ts=t0 + 0.1 + i * 0.075, src_ip=ext_3, dst_ip=local_a, protocol="TCP", src_port=443, dst_port=52101, length=1300, tcp_flags="A")
        for i in range(95)
    ]
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-vol-benign-sustained-download-95",
            split="evaluation",
            category="traffic_volume",
            description="Benign sustained inbound media chunk (95 pkts, 123.5 KB over 7.2s).",
            packets=tuple(sustained_dl),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-vol-sustained-dl", scenario_id=f"{prefix}-vol-benign-sustained-download-95", split="evaluation", rule_id="RULE_TRAFFIC_VOLUME", source_ip=ext_3, window_start=t0, window_end=t0 + 10.0, expected_label="negative"),
            ),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-vol-benign-mixed-tcp-udp-icmp",
            split="evaluation",
            category="traffic_volume",
            description="Benign mixed TCP/UDP/ICMP traffic (80 pkts, 48 KB) below limits.",
            packets=tuple(
                _pkt(ts=t0 + i * 0.11, src_ip=local_a, dst_ip=ext_1, protocol=("TCP", "UDP", "ICMP")[i % 3], src_port=None if i % 3 == 2 else 53100, dst_port=None if i % 3 == 2 else 443, length=600, tcp_flags="A" if i % 3 == 0 else None)
                for i in range(80)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-vol-mixed-below", scenario_id=f"{prefix}-vol-benign-mixed-tcp-udp-icmp", split="evaluation", rule_id="RULE_TRAFFIC_VOLUME", source_ip=local_a, window_start=t0, window_end=t0 + 12.0, expected_label="negative"),
            ),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-vol-benign-mcast-v6-v4",
            split="evaluation",
            category="traffic_volume",
            description="Benign IPv4/IPv6 multicast burst (35 pkts, 10.5 KB) below limits.",
            packets=tuple(
                _pkt(ts=t0 + i * 0.22, src_ip=local_a if i % 2 == 0 else "fe80::20", dst_ip="224.0.0.251" if i % 2 == 0 else "ff02::fb", protocol="UDP", src_port=5353, dst_port=5353, length=300)
                for i in range(35)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-vol-mcast", scenario_id=f"{prefix}-vol-benign-mcast-v6-v4", split="evaluation", rule_id="RULE_TRAFFIC_VOLUME", source_ip=local_a, window_start=t0, window_end=t0 + 10.0, expected_label="negative"),
            ),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-vol-susp-outbound-udp-bytes",
            split="evaluation",
            category="traffic_volume",
            description="Controlled high-volume outbound UDP transfer (75 pkts * 1450 B = 108.75 KB).",
            packets=tuple(
                _pkt(ts=t0 + i * 0.06, src_ip=local_a, dst_ip=ext_1, protocol="UDP", src_port=54300, dst_port=53535, length=1450)
                for i in range(75)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-vol-out-bytes", scenario_id=f"{prefix}-vol-susp-outbound-udp-bytes", split="evaluation", rule_id="RULE_TRAFFIC_VOLUME", source_ip=local_a, window_start=t0 + 3.5, window_end=t0 + 5.5, expected_label="positive"),
            ),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-vol-susp-tcp-pkt-rate",
            split="evaluation",
            category="traffic_volume",
            description="Controlled high-packet-rate outbound TCP traffic (125 pkts * 72 B in 3s).",
            packets=tuple(
                _pkt(ts=t0 + i * 0.024, src_ip=local_a, dst_ip=ext_2, protocol="TCP", src_port=54400, dst_port=9090, length=72, tcp_flags="A")
                for i in range(125)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-vol-pkt-rate", scenario_id=f"{prefix}-vol-susp-tcp-pkt-rate", split="evaluation", rule_id="RULE_TRAFFIC_VOLUME", source_ip=local_a, window_start=t0 + 2.0, window_end=t0 + 3.5, expected_label="positive"),
            ),
        )
    )

    rearm_pkts = [
        _pkt(ts=t0 + i * 0.02, src_ip=local_a, dst_ip=ext_3, protocol="UDP", src_port=54500, dst_port=8443, length=1050)
        for i in range(105)
    ] + [
        _pkt(ts=t0 + 82.0 + i * 0.02, src_ip=local_a, dst_ip=ext_3, protocol="UDP", src_port=54500, dst_port=8443, length=1050)
        for i in range(115)
    ]
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-vol-susp-rearming-udp",
            split="evaluation",
            category="traffic_volume",
            description="Repeated outbound UDP high-volume bursts separated by 82s.",
            packets=tuple(rearm_pkts),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-vol-rearm-1", scenario_id=f"{prefix}-vol-susp-rearming-udp", split="evaluation", rule_id="RULE_TRAFFIC_VOLUME", source_ip=local_a, window_start=t0 + 1.5, window_end=t0 + 3.0, expected_label="positive"),
                ExpectedEvent(event_id=f"{prefix}-ev-vol-rearm-2", scenario_id=f"{prefix}-vol-susp-rearming-udp", split="evaluation", rule_id="RULE_TRAFFIC_VOLUME", source_ip=local_a, window_start=t0 + 83.5, window_end=t0 + 85.0, expected_label="positive"),
            ),
        )
    )

    # New 3.A: Inbound high-rate TCP RST/ACK flood after single client SYN
    inbound_flood = [_pkt(ts=t0, src_ip=local_a, dst_ip=ext_4, protocol="TCP", src_port=54600, dst_port=443, length=64, tcp_flags="S")] + [
        _pkt(ts=t0 + 0.01 + i * 0.004, src_ip=ext_4, dst_ip=local_a, protocol="TCP", src_port=443, dst_port=54600, length=1300, tcp_flags="PA")
        for i in range(250)
    ]
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-vol-susp-inbound-flood-tcp",
            split="evaluation",
            category="traffic_volume",
            description="Controlled high-rate inbound TCP flood (250 pkts, 325 KB in 1.0s).",
            packets=tuple(inbound_flood),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-vol-inbound-flood", scenario_id=f"{prefix}-vol-susp-inbound-flood-tcp", split="evaluation", rule_id="RULE_TRAFFIC_VOLUME", source_ip=ext_4, window_start=t0, window_end=t0 + 2.0, expected_label="positive"),
            ),
            limitations=("Current TrafficVolumeRule uses the same 100 pkt/100 KB threshold for ordinary inbound downloads and high-rate floods.",),
        )
    )

    return scenarios


# ---------------------------------------------------------------------------
# Category C: SYN Scan & Browser Fanout (including Handshake & Unanswered/RST)
# ---------------------------------------------------------------------------


def _build_calibration_syn_scan_fanout() -> list[SyntheticScenario]:
    prefix = "m16-cal"
    t0 = 30_000.0
    local_a = "10.10.2.10"
    ext_base = "198.51.100."

    scenarios: list[SyntheticScenario] = []

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-syn-benign-browser-fanout",
            split="calibration",
            category="syn_scan_fanout",
            description="Benign browser-like single-SYN fanout across 16 IPs on ports 80/443.",
            packets=tuple(
                _pkt(ts=t0 + i * 0.2, src_ip=local_a, dst_ip=f"{ext_base}{100 + i}", protocol="TCP", src_port=45000 + i, dst_port=443 if i % 3 != 0 else 80, length=64, tcp_flags="S")
                for i in range(16)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-syn-browser", scenario_id=f"{prefix}-syn-benign-browser-fanout", split="calibration", rule_id="RULE_SYN_SCAN", source_ip=local_a, window_start=t0, window_end=t0 + 10.0, expected_label="negative"),
            ),
        )
    )

    # New 3.B: Handshake-completing browser fanout (SYN -> SYN-ACK -> ACK per flow)
    hs_pkts = []
    for i in range(18):
        ts = t0 + i * 0.2
        dst = f"{ext_base}{116 + i}"
        dp = 443 if i % 4 != 0 else 80
        sp = 45500 + i
        hs_pkts.append(_pkt(ts=ts, src_ip=local_a, dst_ip=dst, protocol="TCP", src_port=sp, dst_port=dp, length=64, tcp_flags="S"))
        hs_pkts.append(_pkt(ts=ts + 0.03, src_ip=dst, dst_ip=local_a, protocol="TCP", src_port=dp, dst_port=sp, length=64, tcp_flags="SA"))
        hs_pkts.append(_pkt(ts=ts + 0.05, src_ip=local_a, dst_ip=dst, protocol="TCP", src_port=sp, dst_port=dp, length=52, tcp_flags="A"))
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-syn-benign-browser-handshake",
            split="calibration",
            category="syn_scan_fanout",
            description="Benign browser fanout across 18 IPs on 80/443 with full SYN/SYN-ACK/ACK completion.",
            packets=tuple(hs_pkts),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-syn-browser-hs", scenario_id=f"{prefix}-syn-benign-browser-handshake", split="calibration", rule_id="RULE_SYN_SCAN", source_ip=local_a, window_start=t0, window_end=t0 + 10.0, expected_label="negative"),
            ),
            limitations=("SynScanRule evaluates at SYN arrival without flow handshake-completion feedback.",),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-syn-benign-web-normal",
            split="calibration",
            category="syn_scan_fanout",
            description="Benign 10-origin HTTPS page load below SYN threshold.",
            packets=tuple(
                _pkt(ts=t0 + i * 0.3, src_ip=local_a, dst_ip=f"{ext_base}{135 + i}", protocol="TCP", src_port=46000 + i, dst_port=443, length=64, tcp_flags="S")
                for i in range(10)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-syn-web-normal", scenario_id=f"{prefix}-syn-benign-web-normal", split="calibration", rule_id="RULE_SYN_SCAN", source_ip=local_a, window_start=t0, window_end=t0 + 10.0, expected_label="negative"),
            ),
        )
    )

    app_ports = [443, 80, 5228]
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-syn-benign-mixed-app",
            split="calibration",
            category="syn_scan_fanout",
            description="Benign multi-app connection fanout across 12 IPs on ports 80/443/5228.",
            packets=tuple(
                _pkt(ts=t0 + i * 0.25, src_ip=local_a, dst_ip=f"{ext_base}{150 + (i % 12)}", protocol="TCP", src_port=47000 + i, dst_port=app_ports[i % len(app_ports)], length=64, tcp_flags="S")
                for i in range(18)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-syn-mixed-app", scenario_id=f"{prefix}-syn-benign-mixed-app", split="calibration", rule_id="RULE_SYN_SCAN", source_ip=local_a, window_start=t0, window_end=t0 + 10.0, expected_label="negative"),
            ),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-syn-susp-horizontal",
            split="calibration",
            category="syn_scan_fanout",
            description="Controlled horizontal SSH SYN scan across 18 distinct destination IPs.",
            packets=tuple(
                _pkt(ts=t0 + i * 0.15, src_ip=local_a, dst_ip=f"{ext_base}{180 + i}", protocol="TCP", src_port=48000 + i, dst_port=22, length=60, tcp_flags="S")
                for i in range(18)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-syn-horiz", scenario_id=f"{prefix}-syn-susp-horizontal", split="calibration", rule_id="RULE_SYN_SCAN", source_ip=local_a, window_start=t0 + 2.0, window_end=t0 + 4.0, expected_label="positive"),
            ),
        )
    )

    # New 3.B: Controlled horizontal scan on common web ports 80/443 (unanswered)
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-syn-susp-web-port-scan",
            split="calibration",
            category="syn_scan_fanout",
            description="Controlled unanswered horizontal SYN scan on ports 80/443 across 20 IPs.",
            packets=tuple(
                _pkt(ts=t0 + i * 0.15, src_ip=local_a, dst_ip=f"{ext_base}{162 + i}", protocol="TCP", src_port=48500 + i, dst_port=80 if i % 2 == 0 else 443, length=60, tcp_flags="S")
                for i in range(20)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-syn-web-scan", scenario_id=f"{prefix}-syn-susp-web-port-scan", split="calibration", rule_id="RULE_SYN_SCAN", source_ip=local_a, window_start=t0 + 2.0, window_end=t0 + 4.0, expected_label="positive"),
            ),
        )
    )

    # New 3.C: Unanswered and RST-rejected SYN scan activity
    rst_pkts = []
    for i in range(18):
        ts = t0 + i * 0.15
        dst = f"{ext_base}{198 + i}"
        dp = (22, 23, 445)[i % 3]
        sp = 48800 + i
        rst_pkts.append(_pkt(ts=ts, src_ip=local_a, dst_ip=dst, protocol="TCP", src_port=sp, dst_port=dp, length=60, tcp_flags="S"))
        if i % 2 == 0:
            rst_pkts.append(_pkt(ts=ts + 0.02, src_ip=dst, dst_ip=local_a, protocol="TCP", src_port=dp, dst_port=sp, length=60, tcp_flags="RA"))
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-syn-susp-unanswered-rst",
            split="calibration",
            category="syn_scan_fanout",
            description="Controlled SYN scan with half RST-rejected and half unanswered probes.",
            packets=tuple(rst_pkts),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-syn-rst", scenario_id=f"{prefix}-syn-susp-unanswered-rst", split="calibration", rule_id="RULE_SYN_SCAN", source_ip=local_a, window_start=t0 + 2.0, window_end=t0 + 4.0, expected_label="positive"),
            ),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-syn-susp-vertical",
            split="calibration",
            category="syn_scan_fanout",
            description="Controlled vertical SYN scan across 18 distinct ports on one target IP.",
            packets=tuple(
                _pkt(ts=t0 + i * 0.15, src_ip=local_a, dst_ip=f"{ext_base}210", protocol="TCP", src_port=49000 + i, dst_port=20 + i, length=60, tcp_flags="S")
                for i in range(18)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-syn-vert", scenario_id=f"{prefix}-syn-susp-vertical", split="calibration", rule_id="RULE_SYN_SCAN", source_ip=local_a, destination_ip=f"{ext_base}210", window_start=t0 + 2.0, window_end=t0 + 4.0, expected_label="positive"),
                ExpectedEvent(event_id=f"{prefix}-ev-port-vert", scenario_id=f"{prefix}-syn-susp-vertical", split="calibration", rule_id="RULE_PORT_SCAN", source_ip=local_a, destination_ip=f"{ext_base}210", window_start=t0 + 1.0, window_end=t0 + 4.0, expected_label="positive"),
            ),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-syn-susp-mixed",
            split="calibration",
            category="syn_scan_fanout",
            description="Controlled mixed SYN scan across 6 IPs and 6 ports (20 SYNs).",
            packets=tuple(
                _pkt(ts=t0 + i * 0.15, src_ip=local_a, dst_ip=f"{ext_base}{220 + (i % 6)}", protocol="TCP", src_port=49500 + i, dst_port=1000 + (i % 6), length=60, tcp_flags="S")
                for i in range(20)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-syn-mixed", scenario_id=f"{prefix}-syn-susp-mixed", split="calibration", rule_id="RULE_SYN_SCAN", source_ip=local_a, window_start=t0 + 2.0, window_end=t0 + 4.5, expected_label="positive"),
            ),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-syn-benign-repeated-2ep",
            split="calibration",
            category="syn_scan_fanout",
            description="Repeated SYN retries to 2 endpoints (below distinct IP/port thresholds).",
            packets=tuple(
                _pkt(ts=t0 + i * 0.2, src_ip=local_a, dst_ip=f"{ext_base}{240 + (i % 2)}", protocol="TCP", src_port=49800 + i, dst_port=443 + (i % 2), length=60, tcp_flags="S")
                for i in range(18)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-syn-2ep", scenario_id=f"{prefix}-syn-benign-repeated-2ep", split="calibration", rule_id="RULE_SYN_SCAN", source_ip=local_a, window_start=t0, window_end=t0 + 10.0, expected_label="negative"),
            ),
        )
    )

    return scenarios


def _build_evaluation_syn_scan_fanout() -> list[SyntheticScenario]:
    prefix = "m16-eval"
    t0 = 70_000.0
    local_a = "10.20.2.10"
    ext_base = "203.0.113."

    scenarios: list[SyntheticScenario] = []

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-syn-benign-browser-fanout-22",
            split="evaluation",
            category="syn_scan_fanout",
            description="Benign browser single-SYN fanout across 22 IPs on ports 80/443.",
            packets=tuple(
                _pkt(ts=t0 + i * 0.25, src_ip=local_a, dst_ip=f"{ext_base}{100 + i}", protocol="TCP", src_port=45100 + i, dst_port=443 if i % 4 != 0 else 80, length=64, tcp_flags="S")
                for i in range(22)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-syn-browser", scenario_id=f"{prefix}-syn-benign-browser-fanout-22", split="evaluation", rule_id="RULE_SYN_SCAN", source_ip=local_a, window_start=t0, window_end=t0 + 10.0, expected_label="negative"),
            ),
        )
    )

    hs_pkts = []
    for i in range(20):
        ts = t0 + i * 0.22
        dst = f"{ext_base}{122 + i}"
        dp = 443 if i % 3 != 0 else 80
        sp = 45600 + i
        hs_pkts.append(_pkt(ts=ts, src_ip=local_a, dst_ip=dst, protocol="TCP", src_port=sp, dst_port=dp, length=64, tcp_flags="S"))
        hs_pkts.append(_pkt(ts=ts + 0.02, src_ip=dst, dst_ip=local_a, protocol="TCP", src_port=dp, dst_port=sp, length=64, tcp_flags="SA"))
        hs_pkts.append(_pkt(ts=ts + 0.04, src_ip=local_a, dst_ip=dst, protocol="TCP", src_port=sp, dst_port=dp, length=52, tcp_flags="A"))
        hs_pkts.append(_pkt(ts=ts + 0.08, src_ip=local_a, dst_ip=dst, protocol="TCP", src_port=sp, dst_port=dp, length=240, tcp_flags="PA"))
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-syn-benign-browser-handshake-20",
            split="evaluation",
            category="syn_scan_fanout",
            description="Benign browser fanout across 20 IPs with full handshake and HTTP/TLS payload headers.",
            packets=tuple(hs_pkts),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-syn-browser-hs", scenario_id=f"{prefix}-syn-benign-browser-handshake-20", split="evaluation", rule_id="RULE_SYN_SCAN", source_ip=local_a, window_start=t0, window_end=t0 + 10.0, expected_label="negative"),
            ),
            limitations=("SynScanRule evaluates at SYN arrival without flow handshake-completion feedback.",),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-syn-benign-web-normal-12",
            split="evaluation",
            category="syn_scan_fanout",
            description="Benign 12-origin web load across ports 443/8443 below SYN threshold.",
            packets=tuple(
                _pkt(ts=t0 + i * 0.45, src_ip=local_a, dst_ip=f"{ext_base}{142 + i}", protocol="TCP", src_port=46100 + i, dst_port=443 if i % 2 == 0 else 8443, length=64, tcp_flags="S")
                for i in range(12)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-syn-web-normal", scenario_id=f"{prefix}-syn-benign-web-normal-12", split="evaluation", rule_id="RULE_SYN_SCAN", source_ip=local_a, window_start=t0, window_end=t0 + 10.0, expected_label="negative"),
            ),
        )
    )

    app_ports = [443, 80, 5228, 8443]
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-syn-benign-mixed-app-20",
            split="evaluation",
            category="syn_scan_fanout",
            description="Benign multi-app connection fanout across 14 IPs on 80/443/5228/8443.",
            packets=tuple(
                _pkt(ts=t0 + i * 0.3, src_ip=local_a, dst_ip=f"{ext_base}{155 + (i % 14)}", protocol="TCP", src_port=47100 + i, dst_port=app_ports[i % len(app_ports)], length=64, tcp_flags="S")
                for i in range(20)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-syn-mixed-app", scenario_id=f"{prefix}-syn-benign-mixed-app-20", split="evaluation", rule_id="RULE_SYN_SCAN", source_ip=local_a, window_start=t0, window_end=t0 + 10.0, expected_label="negative"),
            ),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-syn-susp-horizontal-rdp",
            split="evaluation",
            category="syn_scan_fanout",
            description="Controlled horizontal RDP SYN scan across 24 distinct destination IPs.",
            packets=tuple(
                _pkt(ts=t0 + i * 0.1, src_ip=local_a, dst_ip=f"{ext_base}{170 + i}", protocol="TCP", src_port=48100 + i, dst_port=3389, length=60, tcp_flags="S")
                for i in range(24)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-syn-horiz", scenario_id=f"{prefix}-syn-susp-horizontal-rdp", split="evaluation", rule_id="RULE_SYN_SCAN", source_ip=local_a, window_start=t0 + 1.0, window_end=t0 + 3.0, expected_label="positive"),
            ),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-syn-susp-web-port-scan-24",
            split="evaluation",
            category="syn_scan_fanout",
            description="Controlled unanswered horizontal SYN scan on ports 80/443 across 24 IPs.",
            packets=tuple(
                _pkt(ts=t0 + i * 0.12, src_ip=local_a, dst_ip=f"{ext_base}{195 + i}", protocol="TCP", src_port=48600 + i, dst_port=443 if i % 2 == 0 else 80, length=60, tcp_flags="S")
                for i in range(24)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-syn-web-scan", scenario_id=f"{prefix}-syn-susp-web-port-scan-24", split="evaluation", rule_id="RULE_SYN_SCAN", source_ip=local_a, window_start=t0 + 1.5, window_end=t0 + 3.5, expected_label="positive"),
            ),
        )
    )

    rst_pkts = []
    for i in range(22):
        ts = t0 + i * 0.12
        dst = f"{ext_base}{220 + i}"
        dp = (22, 445, 3389, 5900)[i % 4]
        sp = 48900 + i
        rst_pkts.append(_pkt(ts=ts, src_ip=local_a, dst_ip=dst, protocol="TCP", src_port=sp, dst_port=dp, length=60, tcp_flags="S"))
        if i % 3 == 0:
            rst_pkts.append(_pkt(ts=ts + 0.015, src_ip=dst, dst_ip=local_a, protocol="TCP", src_port=dp, dst_port=sp, length=60, tcp_flags="RA"))
    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-syn-susp-unanswered-rst-22",
            split="evaluation",
            category="syn_scan_fanout",
            description="Controlled SYN scan across 22 IPs with RST-rejected and unanswered probes.",
            packets=tuple(rst_pkts),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-syn-rst", scenario_id=f"{prefix}-syn-susp-unanswered-rst-22", split="evaluation", rule_id="RULE_SYN_SCAN", source_ip=local_a, window_start=t0 + 1.5, window_end=t0 + 3.5, expected_label="positive"),
            ),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-syn-susp-vertical-22",
            split="evaluation",
            category="syn_scan_fanout",
            description="Controlled vertical SYN scan across 22 distinct ports on one target IP.",
            packets=tuple(
                _pkt(ts=t0 + i * 0.14, src_ip=local_a, dst_ip=f"{ext_base}245", protocol="TCP", src_port=49100 + i, dst_port=1000 + i, length=60, tcp_flags="S")
                for i in range(22)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-syn-vert", scenario_id=f"{prefix}-syn-susp-vertical-22", split="evaluation", rule_id="RULE_SYN_SCAN", source_ip=local_a, destination_ip=f"{ext_base}245", window_start=t0 + 1.8, window_end=t0 + 3.5, expected_label="positive"),
                ExpectedEvent(event_id=f"{prefix}-ev-port-vert", scenario_id=f"{prefix}-syn-susp-vertical-22", split="evaluation", rule_id="RULE_PORT_SCAN", source_ip=local_a, destination_ip=f"{ext_base}245", window_start=t0 + 1.0, window_end=t0 + 3.5, expected_label="positive"),
            ),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-syn-susp-mixed-8x8",
            split="evaluation",
            category="syn_scan_fanout",
            description="Controlled mixed SYN scan across 8 IPs and 8 ports (24 SYNs).",
            packets=tuple(
                _pkt(ts=t0 + i * 0.12, src_ip=local_a, dst_ip=f"{ext_base}{246 + (i % 8)}", protocol="TCP", src_port=49600 + i, dst_port=2000 + (i % 8), length=60, tcp_flags="S")
                for i in range(24)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-syn-mixed", scenario_id=f"{prefix}-syn-susp-mixed-8x8", split="evaluation", rule_id="RULE_SYN_SCAN", source_ip=local_a, window_start=t0 + 1.5, window_end=t0 + 3.5, expected_label="positive"),
            ),
        )
    )

    scenarios.append(
        SyntheticScenario(
            scenario_id=f"{prefix}-syn-benign-repeated-2ep-20",
            split="evaluation",
            category="syn_scan_fanout",
            description="Repeated SYN retries to 2 endpoints across 20 attempts (negative).",
            packets=tuple(
                _pkt(ts=t0 + i * 0.18, src_ip=local_a, dst_ip=f"{ext_base}{2 + (i % 2)}", protocol="TCP", src_port=49900 + i, dst_port=443 + (i % 2), length=60, tcp_flags="S")
                for i in range(20)
            ),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-syn-2ep", scenario_id=f"{prefix}-syn-benign-repeated-2ep-20", split="evaluation", rule_id="RULE_SYN_SCAN", source_ip=local_a, window_start=t0, window_end=t0 + 10.0, expected_label="negative"),
            ),
        )
    )

    return scenarios


# ---------------------------------------------------------------------------
# Category D: Cross-Rule Correlation
# ---------------------------------------------------------------------------


def _build_calibration_correlation() -> list[SyntheticScenario]:
    prefix = "m16-cal"
    t0 = 40_000.0
    local_a, local_b = "10.10.3.10", "10.10.3.20"
    ext_base, ext_c2 = "198.51.100.", "198.51.100.250"

    lan_normal = [
        _pkt(ts=t0 + i * 10.0, src_ip=local_b, dst_ip=local_a, protocol="UDP", src_port=57354, dst_port=57354, length=88)
        for i in range(7)
    ] + [
        _pkt(ts=t0 + 5.0 + i * 1.0, src_ip=local_a, dst_ip=f"{ext_base}10", protocol="TCP", src_port=55100, dst_port=443, length=300, tcp_flags="A")
        for i in range(15)
    ]
    multi_susp = (
        [_pkt(ts=t0 + i * 12.0, src_ip=local_a, dst_ip=ext_c2, protocol="UDP", src_port=56789, dst_port=8443, length=120) for i in range(7)]
        + [_pkt(ts=t0 + 80.0 + i * 0.15, src_ip=local_a, dst_ip=f"{ext_base}{20 + i}", protocol="TCP", src_port=49900 + i, dst_port=22, length=60, tcp_flags="S") for i in range(18)]
        + [_pkt(ts=t0 + 82.0 + i * 0.5, src_ip=local_b, dst_ip=f"{ext_base}251", protocol="TCP", src_port=55200, dst_port=443, length=200, tcp_flags="A") for i in range(6)]
    )

    return [
        SyntheticScenario(
            scenario_id=f"{prefix}-corr-benign-lan-vol",
            split="calibration",
            category="cross_rule_correlation",
            description="Benign periodic LAN traffic combined with normal web volume.",
            packets=tuple(lan_normal),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-corr-lan-bc", scenario_id=f"{prefix}-corr-benign-lan-vol", split="calibration", rule_id="RULE_BEACONING", source_ip=local_b, destination_ip=local_a, window_start=t0, window_end=t0 + 70.0, expected_label="negative"),
                ExpectedEvent(event_id=f"{prefix}-ev-corr-lan-vol", scenario_id=f"{prefix}-corr-benign-lan-vol", split="calibration", rule_id="RULE_TRAFFIC_VOLUME", source_ip=local_a, window_start=t0, window_end=t0 + 70.0, expected_label="negative"),
            ),
        ),
        SyntheticScenario(
            scenario_id=f"{prefix}-corr-susp-multi-rule",
            split="calibration",
            category="cross_rule_correlation",
            description="Suspicious external beacon + horizontal SSH SYN scan from one source plus unrelated benign host.",
            packets=tuple(multi_susp),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-corr-bc", scenario_id=f"{prefix}-corr-susp-multi-rule", split="calibration", rule_id="RULE_BEACONING", source_ip=local_a, destination_ip=ext_c2, window_start=t0 + 55.0, window_end=t0 + 80.0, expected_label="positive"),
                ExpectedEvent(event_id=f"{prefix}-ev-corr-syn", scenario_id=f"{prefix}-corr-susp-multi-rule", split="calibration", rule_id="RULE_SYN_SCAN", source_ip=local_a, window_start=t0 + 82.0, window_end=t0 + 84.0, expected_label="positive"),
                ExpectedEvent(event_id=f"{prefix}-ev-corr-unrelated-neg", scenario_id=f"{prefix}-corr-susp-multi-rule", split="calibration", rule_id="RULE_TRAFFIC_VOLUME", source_ip=local_b, window_start=t0, window_end=t0 + 90.0, expected_label="negative"),
            ),
        ),
    ]


def _build_evaluation_correlation() -> list[SyntheticScenario]:
    prefix = "m16-eval"
    t0 = 80_000.0
    local_a, local_b = "10.20.3.10", "10.20.3.20"
    ext_base, ext_c2 = "203.0.113.", "203.0.113.250"

    lan_normal = [
        _pkt(ts=t0 + i * 12.0, src_ip=local_b, dst_ip=local_a, protocol="UDP", src_port=57621, dst_port=57621, length=104)
        for i in range(8)
    ] + [
        _pkt(ts=t0 + 3.0 + i * 1.2, src_ip=local_a, dst_ip=f"{ext_base}15", protocol="TCP" if i % 2 == 0 else "UDP", src_port=55300, dst_port=443, length=420, tcp_flags="A" if i % 2 == 0 else None)
        for i in range(20)
    ]
    multi_susp = (
        [_pkt(ts=t0 + i * 16.0, src_ip=local_a, dst_ip=ext_c2, protocol="TCP", src_port=47000 + i, dst_port=8443, length=64, tcp_flags="S") for i in range(8)]
        + [_pkt(ts=t0 + 115.0 + i * 0.14, src_ip=local_a, dst_ip=f"{ext_base}{40 + (i % 6)}", protocol="TCP", src_port=49950 + i, dst_port=3000 + (i % 6), length=60, tcp_flags="S") for i in range(20)]
        + [_pkt(ts=t0 + 116.0 + i * 0.6, src_ip=local_b, dst_ip=f"{ext_base}252", protocol="UDP", src_port=55400, dst_port=443, length=240) for i in range(10)]
    )

    return [
        SyntheticScenario(
            scenario_id=f"{prefix}-corr-benign-lan-vol-mixed",
            split="evaluation",
            category="cross_rule_correlation",
            description="Benign periodic LAN UDP/57621 combined with normal mixed TCP/UDP traffic.",
            packets=tuple(lan_normal),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-corr-lan-bc", scenario_id=f"{prefix}-corr-benign-lan-vol-mixed", split="evaluation", rule_id="RULE_BEACONING", source_ip=local_b, destination_ip=local_a, window_start=t0, window_end=t0 + 95.0, expected_label="negative"),
                ExpectedEvent(event_id=f"{prefix}-ev-corr-lan-vol", scenario_id=f"{prefix}-corr-benign-lan-vol-mixed", split="evaluation", rule_id="RULE_TRAFFIC_VOLUME", source_ip=local_a, window_start=t0, window_end=t0 + 95.0, expected_label="negative"),
            ),
        ),
        SyntheticScenario(
            scenario_id=f"{prefix}-corr-susp-tcp-beacon-mixed-scan",
            split="evaluation",
            category="cross_rule_correlation",
            description="Suspicious external TCP beacon + mixed SYN scan from one source plus unrelated benign host.",
            packets=tuple(multi_susp),
            expected_events=(
                ExpectedEvent(event_id=f"{prefix}-ev-corr-bc", scenario_id=f"{prefix}-corr-susp-tcp-beacon-mixed-scan", split="evaluation", rule_id="RULE_BEACONING", source_ip=local_a, destination_ip=ext_c2, window_start=t0 + 75.0, window_end=t0 + 115.0, expected_label="positive"),
                ExpectedEvent(event_id=f"{prefix}-ev-corr-syn", scenario_id=f"{prefix}-corr-susp-tcp-beacon-mixed-scan", split="evaluation", rule_id="RULE_SYN_SCAN", source_ip=local_a, window_start=t0 + 116.5, window_end=t0 + 119.0, expected_label="positive"),
                ExpectedEvent(event_id=f"{prefix}-ev-corr-unrelated-neg", scenario_id=f"{prefix}-corr-susp-tcp-beacon-mixed-scan", split="evaluation", rule_id="RULE_TRAFFIC_VOLUME", source_ip=local_b, window_start=t0, window_end=t0 + 130.0, expected_label="negative"),
            ),
        ),
    ]


def get_m16_ground_truth_scenarios(
    split: Optional[str] = None,
) -> list[SyntheticScenario]:
    """Return the deterministic M16 labeled scenario suite with distinct splits."""
    cal = (
        _build_calibration_beaconing()
        + _build_calibration_traffic_volume()
        + _build_calibration_syn_scan_fanout()
        + _build_calibration_correlation()
    )
    ev = (
        _build_evaluation_beaconing()
        + _build_evaluation_traffic_volume()
        + _build_evaluation_syn_scan_fanout()
        + _build_evaluation_correlation()
    )
    if split is None:
        return cal + ev
    norm_split = split.strip().lower()
    if norm_split == "calibration":
        return cal
    if norm_split == "evaluation":
        return ev
    raise ValueError(
        f"Invalid split {split!r}; expected 'calibration' or 'evaluation'."
    )


def run_m16_ground_truth_suite(
    scenarios: Optional[list[SyntheticScenario]] = None,
) -> M16GroundTruthResult:
    """Evaluate M16 scenarios through the unmodified production pipeline."""
    corpus = (
        scenarios if scenarios is not None else get_m16_ground_truth_scenarios()
    )

    split_data: dict[str, dict[str, Any]] = {
        "calibration": {"expected": [], "alerts": [], "suppressions": []},
        "evaluation": {"expected": [], "alerts": [], "suppressions": []},
    }
    cat_accum: dict[str, dict[str, int]] = {}
    rule_accum: dict[str, dict[str, int]] = {}
    outcomes: list[ScenarioOutcome] = []

    total_findings = 0
    total_alerts = 0
    total_cooldown = 0
    total_incidents = 0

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
        m = scn_report.aggregate_metrics
        snap = engine.suppression_tracker.snapshot()
        inc_count = len(correlator.get_incidents())

        total_findings += snap["findings_evaluated"]
        total_alerts += len(emitted_alerts)
        total_cooldown += snap["suppressed_by_cooldown"]
        total_incidents += inc_count

        outcomes.append(
            ScenarioOutcome(
                scenario_id=scn.scenario_id,
                split=scn.split,
                category=scn.category,
                packets_processed=len(scn.packets),
                alerts_emitted=len(emitted_alerts),
                findings_evaluated=snap["findings_evaluated"],
                suppressed_by_allowlist=snap["suppressed_by_allowlist"],
                suppressed_by_cooldown=snap["suppressed_by_cooldown"],
                incidents_created=inc_count,
                passed=(
                    m.fp == 0
                    and m.fn == 0
                    and all(sr.verified for sr in scn_report.suppression_results)
                ),
                limitations=scn.limitations,
            )
        )

        cat_bucket = cat_accum.setdefault(
            scn.category,
            {
                "scenarios": 0,
                "tp": 0,
                "fp": 0,
                "fn": 0,
                "tn": 0,
                "unknown": 0,
                "findings": 0,
                "alerts": 0,
                "cooldown": 0,
                "incidents": 0,
            },
        )
        cat_bucket["scenarios"] += 1
        cat_bucket["tp"] += m.tp
        cat_bucket["fp"] += m.fp
        cat_bucket["fn"] += m.fn
        cat_bucket["tn"] += m.tn or 0
        cat_bucket["unknown"] += scn_report.observational_alert_count
        cat_bucket["findings"] += snap["findings_evaluated"]
        cat_bucket["alerts"] += len(emitted_alerts)
        cat_bucket["cooldown"] += snap["suppressed_by_cooldown"]
        cat_bucket["incidents"] += inc_count

        all_rule_ids = set(scn_report.per_rule_metrics.keys()) | set(
            scn_report.observational_alerts_by_rule.keys()
        )
        for rid in all_rule_ids:
            rm = scn_report.per_rule_metrics.get(rid)
            rb = rule_accum.setdefault(
                rid, {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "unknown": 0}
            )
            if rm is not None:
                rb["tp"] += rm.tp
                rb["fp"] += rm.fp
                rb["fn"] += rm.fn
                rb["tn"] += rm.tn or 0
            rb["unknown"] += scn_report.observational_alerts_by_rule.get(rid, 0)

        split_data[scn.split]["expected"].extend(scn.expected_events)
        split_data[scn.split]["alerts"].extend(scoped_alerts)
        split_data[scn.split]["suppressions"].extend(scn_suppressions)

    split_reports = {
        sp: evaluate_benchmark(
            split=sp,
            expected_events=split_data[sp]["expected"],
            alerts=split_data[sp]["alerts"],
            suppression_observations=split_data[sp]["suppressions"],
        )
        for sp in ("calibration", "evaluation")
        if split_data[sp]["expected"] or split_data[sp]["alerts"]
    }

    by_category: dict[str, CategoryMetricsSummary] = {}
    for cat, b in cat_accum.items():
        prec, rec, f1, fpr = _compute_optional_rates(
            b["tp"], b["fp"], b["fn"], b["tn"]
        )
        by_category[cat] = CategoryMetricsSummary(
            category=cat,
            scenario_count=b["scenarios"],
            tp=b["tp"],
            fp=b["fp"],
            fn=b["fn"],
            tn=b["tn"],
            unknown_count=b["unknown"],
            precision=prec,
            recall=rec,
            f1=f1,
            false_positive_rate=fpr,
            findings_evaluated=b["findings"],
            alerts_emitted=b["alerts"],
            suppressed_by_cooldown=b["cooldown"],
            incidents_created=b["incidents"],
        )

    by_rule: dict[str, RuleMetricsSummary] = {}
    for rid, b in sorted(rule_accum.items()):
        prec, rec, f1, fpr = _compute_optional_rates(
            b["tp"], b["fp"], b["fn"], b["tn"]
        )
        by_rule[rid] = RuleMetricsSummary(
            rule_id=rid,
            tp=b["tp"],
            fp=b["fp"],
            fn=b["fn"],
            tn=b["tn"],
            unknown_count=b["unknown"],
            precision=prec,
            recall=rec,
            f1=f1,
            false_positive_rate=fpr,
        )

    return M16GroundTruthResult(
        splits=split_reports,
        by_category=by_category,
        by_rule=by_rule,
        scenarios=outcomes,
        total_findings_evaluated=total_findings,
        total_alerts_emitted=total_alerts,
        total_suppressed_by_cooldown=total_cooldown,
        total_incidents_created=total_incidents,
    )
