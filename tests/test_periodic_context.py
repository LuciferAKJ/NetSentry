"""Deterministic tests for M22 bounded periodic packet-size context enrichment."""

import json
import unittest
from unittest.mock import patch

from netsentry.dashboard.serializers import serialize_alert
from netsentry.detection.alert_manager import AlertSeverity
from netsentry.detection.rule_engine import RuleEngine
from netsentry.detection.rules import BeaconingRule
from netsentry.features.flow_tracker import FlowKey, FlowRecord
from netsentry.features.periodic_context import PeriodicSizeContextTracker


def _make_flow(
    *,
    src_ip: str = "192.168.1.50",
    dst_ip: str = "10.0.0.20",
    src_port: int = 51000,
    dst_port: int = 443,
    protocol: str = "TCP",
    first_seen: float = 1000.0,
    last_seen: float = 1001.0,
    total_packets: int = 10,
    total_bytes: int = 800,
    total_ip_bytes: int = 800,
    ip_bytes_complete: bool = True,
) -> FlowRecord:
    fk = FlowKey(
        endpoint_a_ip=min(src_ip, dst_ip),
        endpoint_a_port=src_port if src_ip <= dst_ip else dst_port,
        endpoint_b_ip=max(src_ip, dst_ip),
        endpoint_b_port=dst_port if src_ip <= dst_ip else src_port,
        protocol=protocol,
    )
    return FlowRecord(
        flow_key=fk,
        initiator_ip=src_ip,
        initiator_port=src_port,
        responder_ip=dst_ip,
        responder_port=dst_port,
        protocol=protocol,
        first_seen=first_seen,
        last_seen=last_seen,
        total_packets=total_packets,
        total_bytes=total_bytes,
        total_ip_bytes=total_ip_bytes,
        ip_bytes_complete=ip_bytes_complete,
    )


def _send_tcp_connection(
    engine: RuleEngine,
    *,
    ts: float,
    src_port: int,
    dst_port: int = 8443,
    payload_len: int = 120,
    src_ip: str = "192.168.1.10",
    dst_ip: str = "10.0.0.99",
):
    r1 = engine.process_packet(
        {
            "timestamp": ts,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": "TCP",
            "src_port": src_port,
            "dst_port": dst_port,
            "length": 60,
            "ip_length": 44,
            "tcp_flags": "S",
        },
        current_time=ts,
    )
    engine.process_packet(
        {
            "timestamp": ts + 0.01,
            "src_ip": dst_ip,
            "dst_ip": src_ip,
            "protocol": "TCP",
            "src_port": dst_port,
            "dst_port": src_port,
            "length": 60,
            "ip_length": 44,
            "tcp_flags": "SA",
        },
        current_time=ts + 0.01,
    )
    engine.process_packet(
        {
            "timestamp": ts + 0.02,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": "TCP",
            "src_port": src_port,
            "dst_port": dst_port,
            "length": 54 + payload_len,
            "ip_length": 40 + payload_len,
            "tcp_flags": "PA",
        },
        current_time=ts + 0.02,
    )
    return r1


class TestPeriodicSizeContextTracker(unittest.TestCase):
    def test_insufficient_samples_and_missing_key(self) -> None:
        tracker = PeriodicSizeContextTracker(min_samples=5)
        ctx_missing = tracker.build_context(
            source_ip="192.168.1.50",
            destination_ip="10.0.0.20",
            destination_port=None,
            protocol="TCP",
        )
        self.assertEqual(ctx_missing["status"], "unavailable")
        self.assertEqual(ctx_missing["reason"], "missing_grouping_key")
        self.assertTrue(ctx_missing["contextual_only"])

        for i in range(4):
            tracker.record_completed_flow(
                _make_flow(first_seen=100.0 + i * 10.0, last_seen=101.0 + i * 10.0)
            )
        ctx_low = tracker.build_context(
            source_ip="192.168.1.50",
            destination_ip="10.0.0.20",
            destination_port=443,
            protocol="TCP",
            current_time=150.0,
        )
        self.assertEqual(ctx_low["status"], "unavailable")
        self.assertEqual(ctx_low["reason"], "insufficient_samples")
        self.assertEqual(ctx_low["sample_count"], 4)
        self.assertIsNone(ctx_low["normalized_mad"])

    def test_fixed_variable_and_moderate_variability(self) -> None:
        tracker = PeriodicSizeContextTracker(min_samples=5)
        for i in range(5):
            tracker.record_completed_flow(
                _make_flow(
                    dst_port=443,
                    first_seen=100.0 + i * 10.0,
                    last_seen=101.0 + i * 10.0,
                    total_ip_bytes=800,
                )
            )
        fixed = tracker.build_context(
            source_ip="192.168.1.50",
            destination_ip="10.0.0.20",
            destination_port=443,
            protocol="TCP",
            current_time=150.0,
        )
        self.assertEqual(fixed["status"], "available")
        self.assertEqual(fixed["normalized_mad"], 0.0)
        self.assertEqual(fixed["variability_band"], "fixed_or_near_zero")
        self.assertTrue(fixed["contextual_only"])

        # Independent port 8443 with variable sizes does not contaminate port 443
        for i, sz in enumerate([300, 1200, 5000, 450, 14000]):
            tracker.record_completed_flow(
                _make_flow(
                    dst_port=8443,
                    first_seen=200.0 + i * 10.0,
                    last_seen=201.0 + i * 10.0,
                    total_ip_bytes=sz,
                )
            )
        var = tracker.build_context(
            source_ip="192.168.1.50",
            destination_ip="10.0.0.20",
            destination_port=8443,
            protocol="TCP",
            current_time=250.0,
        )
        self.assertEqual(var["status"], "available")
        self.assertGreaterEqual(var["normalized_mad"], 0.25)
        self.assertEqual(var["variability_band"], "variable")

        # Port 443 remains unaffected
        fixed_again = tracker.build_context(
            source_ip="192.168.1.50",
            destination_ip="10.0.0.20",
            destination_port=443,
            protocol="TCP",
            current_time=250.0,
        )
        self.assertEqual(fixed_again["normalized_mad"], 0.0)

        # Moderate band
        for i, sz in enumerate([900, 1000, 1000, 1100, 1200]):
            tracker.record_completed_flow(
                _make_flow(
                    dst_port=9443,
                    first_seen=300.0 + i * 10.0,
                    last_seen=301.0 + i * 10.0,
                    total_ip_bytes=sz,
                )
            )
        mod = tracker.build_context(
            source_ip="192.168.1.50",
            destination_ip="10.0.0.20",
            destination_port=9443,
            protocol="TCP",
            current_time=350.0,
        )
        self.assertEqual(mod["variability_band"], "moderate")

    def test_zero_median_and_outlier_robustness_and_invalid_metadata(self) -> None:
        tracker = PeriodicSizeContextTracker(min_samples=5)
        for i in range(5):
            tracker.record_completed_flow(
                _make_flow(
                    dst_port=5001,
                    first_seen=10.0 + i,
                    last_seen=10.5 + i,
                    total_ip_bytes=0,
                    total_bytes=0,
                )
            )
        zctx = tracker.build_context(
            source_ip="192.168.1.50",
            destination_ip="10.0.0.20",
            destination_port=5001,
            protocol="TCP",
            current_time=20.0,
        )
        self.assertEqual(zctx["status"], "unavailable")
        self.assertEqual(zctx["reason"], "zero_median_size")

        # Single extreme outlier among fixed sizes -> MAD remains 0.0
        for i, sz in enumerate([800, 800, 800, 800, 250000]):
            tracker.record_completed_flow(
                _make_flow(
                    dst_port=5002,
                    first_seen=10.0 + i,
                    last_seen=10.5 + i,
                    total_ip_bytes=sz,
                )
            )
        octx = tracker.build_context(
            source_ip="192.168.1.50",
            destination_ip="10.0.0.20",
            destination_port=5002,
            protocol="TCP",
            current_time=20.0,
        )
        self.assertEqual(octx["normalized_mad"], 0.0)
        self.assertEqual(octx["variability_band"], "fixed_or_near_zero")

        # Invalid/NaN metadata is ignored safely
        bad = _make_flow(
            dst_port=5003,
            first_seen=float("nan"),
            last_seen=10.0,
            total_ip_bytes=800,
        )
        tracker.record_completed_flow(bad)
        bad_ctx = tracker.build_context(
            source_ip="192.168.1.50",
            destination_ip="10.0.0.20",
            destination_port=5003,
            protocol="TCP",
        )
        self.assertEqual(bad_ctx["sample_count"], 0)

    def test_bounded_memory_lru_eviction_and_ttl(self) -> None:
        tracker = PeriodicSizeContextTracker(
            max_keys=3, max_history=4, ttl_seconds=30.0, min_samples=2
        )
        for p in (101, 102, 103, 104):
            tracker.record_completed_flow(
                _make_flow(dst_port=p, first_seen=100.0, last_seen=101.0)
            )
        self.assertEqual(len(tracker._history), 3)
        self.assertNotIn(("192.168.1.50", "10.0.0.20", 101, "TCP"), tracker._history)

        for i in range(10):
            tracker.record_completed_flow(
                _make_flow(dst_port=104, first_seen=102.0 + i, last_seen=103.0 + i)
            )
        self.assertEqual(
            len(tracker._history[("192.168.1.50", "10.0.0.20", 104, "TCP")]), 4
        )

        # TTL expiration
        expired_ctx = tracker.build_context(
            source_ip="192.168.1.50",
            destination_ip="10.0.0.20",
            destination_port=104,
            protocol="TCP",
            current_time=500.0,
        )
        self.assertEqual(expired_ctx["sample_count"], 0)


class TestRuleEnginePeriodicEnrichment(unittest.TestCase):
    def test_beaconing_alert_enrichment_does_not_alter_detection_or_severity(self) -> None:
        def _run_sequence(payloads: list[int]):
            engine = RuleEngine(rules=[BeaconingRule(min_observations=6, min_interval_seconds=10.0)])
            alerts = []
            for idx, plen in enumerate(payloads):
                res = _send_tcp_connection(
                    engine,
                    ts=1000.0 + idx * 12.0,
                    src_port=52000 + idx,
                    payload_len=plen,
                )
                alerts.extend(res.alerts_created)
            return alerts

        fixed_alerts = _run_sequence([120, 120, 120, 120, 120, 120])
        var_alerts = _run_sequence([40, 1200, 300, 8000, 64, 120])

        self.assertEqual(len(fixed_alerts), 1)
        self.assertEqual(len(var_alerts), 1)
        self.assertEqual(fixed_alerts[0].severity, AlertSeverity.MEDIUM)
        self.assertEqual(var_alerts[0].severity, AlertSeverity.MEDIUM)

        pctx_fixed = fixed_alerts[0].evidence["periodic_size_context"]
        pctx_var = var_alerts[0].evidence["periodic_size_context"]
        self.assertEqual(pctx_fixed["status"], "available")
        self.assertEqual(pctx_fixed["variability_band"], "fixed_or_near_zero")
        self.assertEqual(pctx_var["status"], "available")
        self.assertEqual(pctx_var["variability_band"], "variable")
        self.assertTrue(pctx_fixed["contextual_only"])
        self.assertTrue(pctx_var["contextual_only"])

        # Serialization & no payload fields
        serialized = serialize_alert(var_alerts[0])
        encoded = json.dumps(serialized)
        self.assertIn("periodic_size_context", encoded)
        self.assertNotIn("payload", serialized["evidence"])

    def test_enrichment_failure_never_blocks_beaconing_alert(self) -> None:
        engine = RuleEngine(rules=[BeaconingRule(min_observations=6, min_interval_seconds=10.0)])
        with patch.object(
            engine.periodic_context_tracker,
            "build_context",
            side_effect=RuntimeError("boom"),
        ):
            alerts = []
            for idx in range(6):
                res = _send_tcp_connection(
                    engine, ts=2000.0 + idx * 12.0, src_port=53000 + idx
                )
                alerts.extend(res.alerts_created)
        self.assertEqual(len(alerts), 1)
        self.assertNotIn("periodic_size_context", alerts[0].evidence)

    def test_duplicate_flow_and_active_completed_deduplication(self) -> None:
        """Same logical flow cannot contribute twice; 5 distinct flows are required."""
        tracker = PeriodicSizeContextTracker(min_samples=5, ttl_seconds=60.0)
        f1 = _make_flow(src_port=55001, dst_port=443, first_seen=100.0, last_seen=101.0, total_ip_bytes=900)
        # Re-submitting the same logical flow 5 times counts as 1 sample
        for _ in range(5):
            tracker.record_completed_flow(f1)

        # Passing the same flow in active_flows as well still counts as 1 sample
        ctx1 = tracker.build_context(
            source_ip="192.168.1.50",
            destination_ip="10.0.0.20",
            destination_port=443,
            protocol="TCP",
            current_time=102.0,
            active_flows=[f1],
        )
        self.assertEqual(ctx1["status"], "unavailable")
        self.assertEqual(ctx1["sample_count"], 1)

        # Add 4 more genuinely distinct flows (total 5) -> now available
        for i in range(1, 5):
            tracker.record_completed_flow(
                _make_flow(
                    src_port=55001 + i,
                    dst_port=443,
                    first_seen=100.0 + i * 10.0,
                    last_seen=101.0 + i * 10.0,
                    total_ip_bytes=900 + i * 10,
                )
            )
        ctx5 = tracker.build_context(
            source_ip="192.168.1.50",
            destination_ip="10.0.0.20",
            destination_port=443,
            protocol="TCP",
            current_time=145.0,
        )
        self.assertEqual(ctx5["status"], "available")
        self.assertEqual(ctx5["sample_count"], 5)

    def test_per_entry_ttl_prevents_stale_samples_surviving_with_new_flow(self) -> None:
        """Old samples expire individually even when a newer flow arrives under the same key."""
        tracker = PeriodicSizeContextTracker(min_samples=5, ttl_seconds=60.0)
        for i in range(4):
            tracker.record_completed_flow(
                _make_flow(
                    src_port=56000 + i,
                    dst_port=443,
                    first_seen=10.0 + i,
                    last_seen=11.0 + i,
                    total_ip_bytes=800,
                )
            )
        # New flow arrives well past TTL of the first 4 flows
        tracker.record_completed_flow(
            _make_flow(
                src_port=56010,
                dst_port=443,
                first_seen=1000.0,
                last_seen=1001.0,
                total_ip_bytes=800,
            )
        )
        ctx = tracker.build_context(
            source_ip="192.168.1.50",
            destination_ip="10.0.0.20",
            destination_port=443,
            protocol="TCP",
            current_time=1002.0,
        )
        self.assertEqual(ctx["status"], "unavailable")
        self.assertEqual(ctx["sample_count"], 1)

    def test_monitoring_controller_start_resets_periodic_context_across_sessions(self) -> None:
        """Session 1 periodic samples do not leak into Session 2 after start()."""
        from netsentry.dashboard.monitoring_controller import MonitoringController

        ctrl = MonitoringController(
            capture_fn=lambda interface, on_metadata, stop_event: stop_event.wait(timeout=1.0),
            interface_list_fn=lambda: [r"\Device\NPF_{TEST}"],
            default_interface=r"\Device\NPF_{TEST}",
        )
        ctrl.start()
        for i in range(5):
            ctrl.rule_engine.periodic_context_tracker.record_completed_flow(
                _make_flow(
                    src_port=57000 + i,
                    dst_port=443,
                    first_seen=100.0 + i,
                    last_seen=101.0 + i,
                )
            )
        self.assertEqual(
            ctrl.rule_engine.periodic_context_tracker.build_context(
                source_ip="192.168.1.50",
                destination_ip="10.0.0.20",
                destination_port=443,
                protocol="TCP",
                current_time=110.0,
            )["sample_count"],
            5,
        )
        ctrl.stop()

        ctrl.start()
        ctx_new = ctrl.rule_engine.periodic_context_tracker.build_context(
            source_ip="192.168.1.50",
            destination_ip="10.0.0.20",
            destination_port=443,
            protocol="TCP",
            current_time=110.0,
        )
        self.assertEqual(ctx_new["sample_count"], 0)
        self.assertEqual(ctx_new["status"], "unavailable")
        ctrl.stop()


if __name__ == "__main__":
    unittest.main()
