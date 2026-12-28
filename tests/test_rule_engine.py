"""Unit tests for netsentry.detection.rules and netsentry.detection.rule_engine."""

import unittest
from unittest.mock import patch

from netsentry.detection.alert_manager import AlertManager, AlertSeverity
from netsentry.detection.rule_engine import RuleEngine
from netsentry.detection.rules import (
    BaseDetectionRule,
    BeaconingRule,
    ConnectionFrequencyRule,
    PortScanRule,
    SynScanRule,
    TrafficVolumeRule,
)


class _FailingRule(BaseDetectionRule):
    """Test helper rule that always raises an exception."""

    def __init__(self) -> None:
        super().__init__(
            rule_id="RULE_FAILING",
            name="Failing Rule",
            severity=AlertSeverity.LOW,
        )

    def evaluate(self, metadata, flow, timestamp):
        raise RuntimeError("Simulated rule failure")

    def reset(self) -> None:
        pass


class TestRuleEngine(unittest.TestCase):
    """Tests all four detection rules, configurability, isolation, and bounds."""

    def test_normal_tcp_traffic_does_not_trigger_alerts(self) -> None:
        """A normal 3-way TCP handshake and data exchange produces no alerts."""
        engine = RuleEngine()
        packets = [
            {
                "timestamp": 100.0,
                "src_ip": "192.168.1.70",
                "dst_ip": "93.184.216.34",
                "protocol": "TCP",
                "src_port": 54321,
                "dst_port": 443,
                "length": 60,
                "tcp_flags": "S",
            },
            {
                "timestamp": 100.1,
                "src_ip": "93.184.216.34",
                "dst_ip": "192.168.1.70",
                "protocol": "TCP",
                "src_port": 443,
                "dst_port": 54321,
                "length": 60,
                "tcp_flags": "SA",
            },
            {
                "timestamp": 100.2,
                "src_ip": "192.168.1.70",
                "dst_ip": "93.184.216.34",
                "protocol": "TCP",
                "src_port": 54321,
                "dst_port": 443,
                "length": 120,
                "tcp_flags": "PA",
            },
        ]
        results = engine.process_packets(packets)
        self.assertTrue(all(r.accepted for r in results))
        self.assertEqual(engine.alert_manager.alert_count, 0)

    def test_syn_scan_triggers_alert(self) -> None:
        """Configured SYN scan threshold triggers RULE_SYN_SCAN alert."""
        syn_rule = SynScanRule(
            syn_threshold=5, min_distinct_ports=5, window_seconds=10.0
        )
        engine = RuleEngine(rules=[syn_rule])

        for port in range(1000, 1005):
            engine.process_packet(
                {
                    "timestamp": 200.0 + (port - 1000) * 0.1,
                    "src_ip": "192.168.1.99",
                    "dst_ip": "192.168.1.70",
                    "protocol": "TCP",
                    "src_port": 40000,
                    "dst_port": port,
                    "length": 60,
                    "tcp_flags": "S",
                }
            )

        alerts = engine.alert_manager.get_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule_id, "RULE_SYN_SCAN")
        self.assertEqual(alerts[0].severity, AlertSeverity.HIGH)
        self.assertEqual(alerts[0].evidence["syn_count"], 5)
        self.assertEqual(alerts[0].evidence["distinct_ports_count"], 5)

    def test_port_scan_across_distinct_ports_triggers_alert(self) -> None:
        """Probing distinct destination ports triggers RULE_PORT_SCAN alert."""
        port_rule = PortScanRule(
            distinct_port_threshold=4, min_attempts=4, window_seconds=10.0
        )
        engine = RuleEngine(rules=[port_rule])

        for idx, port in enumerate((22, 80, 443, 8080)):
            engine.process_packet(
                {
                    "timestamp": 300.0 + idx,
                    "src_ip": "10.0.0.50",
                    "dst_ip": "192.168.1.70",
                    "protocol": "UDP",
                    "src_port": 50000,
                    "dst_port": port,
                    "length": 64,
                }
            )

        alerts = engine.alert_manager.get_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule_id, "RULE_PORT_SCAN")
        self.assertEqual(alerts[0].destination_ip, "192.168.1.70")
        self.assertEqual(alerts[0].evidence["distinct_ports_count"], 4)

    def test_repeated_connections_trigger_frequency_rule(self) -> None:
        """Repeated connection attempts trigger RULE_CONN_FREQ."""
        freq_rule = ConnectionFrequencyRule(
            max_connections=4, window_seconds=5.0
        )
        engine = RuleEngine(rules=[freq_rule])

        for idx in range(4):
            engine.process_packet(
                {
                    "timestamp": 400.0 + idx * 0.2,
                    "src_ip": "192.168.1.88",
                    "dst_ip": "93.184.216.34",
                    "protocol": "TCP",
                    "src_port": 51000 + idx,
                    "dst_port": 443,
                    "length": 60,
                    "tcp_flags": "S",
                }
            )

        alerts = engine.alert_manager.get_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule_id, "RULE_CONN_FREQ")
        self.assertEqual(alerts[0].severity, AlertSeverity.MEDIUM)
        self.assertEqual(alerts[0].evidence["connection_count"], 4)

    def test_excessive_volume_triggers_volume_rule(self) -> None:
        """Exceeding configured byte or packet thresholds triggers RULE_TRAFFIC_VOLUME."""
        vol_rule = TrafficVolumeRule(
            max_packets=100, max_bytes=1000, window_seconds=10.0
        )
        engine = RuleEngine(rules=[vol_rule])

        for idx in range(3):
            engine.process_packet(
                {
                    "timestamp": 500.0 + idx,
                    "src_ip": "192.168.1.55",
                    "dst_ip": "8.8.8.8",
                    "protocol": "UDP",
                    "src_port": 55000,
                    "dst_port": 53,
                    "length": 400,
                }
            )

        alerts = engine.alert_manager.get_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule_id, "RULE_TRAFFIC_VOLUME")
        self.assertEqual(alerts[0].evidence["byte_count"], 1200)

    def test_disabled_rule_does_not_trigger_alerts(self) -> None:
        """Disabling a rule prevents it from firing alerts."""
        engine = RuleEngine(
            rules=[ConnectionFrequencyRule(max_connections=2, window_seconds=10.0)]
        )
        self.assertTrue(engine.disable_rule("RULE_CONN_FREQ"))

        for idx in range(5):
            engine.process_packet(
                {
                    "timestamp": 600.0 + idx,
                    "src_ip": "192.168.1.70",
                    "dst_ip": "1.1.1.1",
                    "protocol": "UDP",
                    "src_port": 40000,
                    "dst_port": 53,
                    "length": 64,
                }
            )
        self.assertEqual(engine.alert_manager.alert_count, 0)

    def test_invalid_metadata_handled_safely(self) -> None:
        """Invalid metadata returns accepted=False and produces no alerts."""
        engine = RuleEngine()
        for bad in (None, "bad", {}, {"src_ip": "not-an-ip", "dst_ip": "1.1.1.1", "protocol": "TCP", "length": 60}):
            res = engine.process_packet(bad)
            self.assertFalse(res.accepted)
        self.assertEqual(engine.alert_manager.alert_count, 0)

    def test_expired_tracking_windows_prevent_false_alert(self) -> None:
        """Events spread outside window_seconds expire and do not trigger."""
        rule = ConnectionFrequencyRule(max_connections=3, window_seconds=5.0)
        engine = RuleEngine(rules=[rule])

        for ts in (100.0, 102.0, 110.0, 112.0):
            engine.process_packet(
                {
                    "timestamp": ts,
                    "src_ip": "192.168.1.70",
                    "dst_ip": "8.8.8.8",
                    "protocol": "UDP",
                    "src_port": 50000,
                    "dst_port": 53,
                    "length": 60,
                }
            )
        self.assertEqual(engine.alert_manager.alert_count, 0)

    def test_tracking_memory_limits_enforced(self) -> None:
        """Rules bound both tracked source keys and per-key event queues."""
        rule = TrafficVolumeRule(
            max_packets=100,
            max_bytes=1_000_000,
            window_seconds=60.0,
            max_tracked_keys=2,
            max_events_per_key=3,
        )
        engine = RuleEngine(rules=[rule])

        for idx in range(4):
            engine.process_packet(
                {
                    "timestamp": float(100 + idx),
                    "src_ip": f"10.0.0.{idx + 1}",
                    "dst_ip": "192.168.1.70",
                    "protocol": "UDP",
                    "src_port": 5000,
                    "dst_port": 53,
                    "length": 60,
                }
            )
        self.assertLessEqual(len(rule._events), 2)

        for idx in range(5):
            engine.process_packet(
                {
                    "timestamp": float(200 + idx),
                    "src_ip": "10.0.0.99",
                    "dst_ip": "192.168.1.70",
                    "protocol": "UDP",
                    "src_port": 5000,
                    "dst_port": 53,
                    "length": 60,
                }
            )
        self.assertLessEqual(len(rule._events["10.0.0.99"]), 3)

    def test_failing_rule_does_not_block_other_rules(self) -> None:
        """An exception in one rule is isolated and other rules still run."""
        failing = _FailingRule()
        volume = TrafficVolumeRule(max_packets=2, max_bytes=100_000)
        engine = RuleEngine(
            rules=[failing, volume],
            alert_manager=AlertManager(cooldown_seconds=0.0),
        )

        res1 = engine.process_packet(
            {
                "timestamp": 700.0,
                "src_ip": "192.168.1.70",
                "dst_ip": "8.8.8.8",
                "protocol": "UDP",
                "src_port": 50000,
                "dst_port": 53,
                "length": 64,
            }
        )
        res2 = engine.process_packet(
            {
                "timestamp": 700.5,
                "src_ip": "192.168.1.70",
                "dst_ip": "8.8.8.8",
                "protocol": "UDP",
                "src_port": 50000,
                "dst_port": 53,
                "length": 64,
            }
        )
        self.assertIn("RULE_FAILING", res1.rule_errors)
        self.assertIn("RULE_FAILING", res2.rule_errors)
        self.assertEqual(len(res2.alerts_created), 1)
        self.assertEqual(res2.alerts_created[0].rule_id, "RULE_TRAFFIC_VOLUME")

        engine.reset()
        self.assertEqual(engine.alert_manager.alert_count, 0)

    def test_syn_retransmissions_to_single_endpoint_do_not_trigger(self) -> None:
        """Many SYN packets to one IP and one port must not trigger SynScanRule."""
        engine = RuleEngine(rules=[SynScanRule()])
        for idx in range(20):
            engine.process_packet(
                {
                    "timestamp": 100.0 + idx * 0.1,
                    "src_ip": "192.168.1.70",
                    "dst_ip": "93.184.216.34",
                    "protocol": "TCP",
                    "src_port": 54321,
                    "dst_port": 443,
                    "length": 60,
                    "tcp_flags": "S",
                }
            )
        self.assertEqual(engine.alert_manager.alert_count, 0)

    def test_syn_sweep_across_multiple_destination_ips_triggers(self) -> None:
        """SYN packets to multiple destination IPs trigger SynScanRule."""
        syn_rule = SynScanRule(
            syn_threshold=5, min_distinct_ports=5, min_distinct_ips=5
        )
        engine = RuleEngine(rules=[syn_rule])
        for idx in range(5):
            engine.process_packet(
                {
                    "timestamp": 100.0 + idx * 0.1,
                    "src_ip": "192.168.1.99",
                    "dst_ip": f"10.0.0.{idx + 1}",
                    "protocol": "TCP",
                    "src_port": 50000,
                    "dst_port": 22,
                    "length": 60,
                    "tcp_flags": "S",
                }
            )
        alerts = engine.alert_manager.get_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule_id, "RULE_SYN_SCAN")
        self.assertIsNone(alerts[0].destination_ip)

    def test_out_of_order_timestamps_across_all_rules(self) -> None:
        """Expired out-of-order events do not accumulate or inflate counts."""
        syn_rule = SynScanRule(
            syn_threshold=3, min_distinct_ports=3, window_seconds=5.0
        )
        port_rule = PortScanRule(
            distinct_port_threshold=3, min_attempts=3, window_seconds=5.0
        )
        freq_rule = ConnectionFrequencyRule(
            max_connections=3, window_seconds=5.0
        )
        vol_rule = TrafficVolumeRule(
            max_packets=3, max_bytes=10_000, window_seconds=5.0
        )
        engine = RuleEngine(rules=[syn_rule, port_rule, freq_rule, vol_rule])

        # New packet at t=110, then stale packet at t=100 (outside 5s window),
        # then in-window out-of-order packet at t=108. Total in window = 2 (< 3).
        for ts, port in ((110.0, 80), (100.0, 81), (108.0, 82)):
            engine.process_packet(
                {
                    "timestamp": ts,
                    "src_ip": "192.168.1.99",
                    "dst_ip": "192.168.1.70",
                    "protocol": "TCP",
                    "src_port": 40000,
                    "dst_port": port,
                    "length": 60,
                    "tcp_flags": "S",
                }
            )
        self.assertEqual(engine.alert_manager.alert_count, 0)

    def test_source_wide_rules_use_none_destination_and_single_cooldown(self) -> None:
        """Source-wide rules use destination_ip=None and share one cooldown per source."""
        freq_rule = ConnectionFrequencyRule(max_connections=2, window_seconds=10.0)
        vol_rule = TrafficVolumeRule(
            max_packets=2, max_bytes=10_000, window_seconds=10.0
        )
        engine = RuleEngine(
            rules=[freq_rule, vol_rule],
            alert_manager=AlertManager(cooldown_seconds=60.0),
        )

        for idx in range(4):
            engine.process_packet(
                {
                    "timestamp": 100.0 + idx,
                    "src_ip": "192.168.1.99",
                    "dst_ip": f"10.0.0.{idx + 1}",
                    "protocol": "TCP",
                    "src_port": 40000 + idx,
                    "dst_port": 443,
                    "length": 60,
                    "tcp_flags": "S",
                }
            )

        alerts = engine.alert_manager.get_alerts()
        self.assertEqual(len(alerts), 2)
        for alert in alerts:
            self.assertIsNone(alert.destination_ip)

    def test_udp_repeated_single_endpoint_vs_multiple_endpoints(self) -> None:
        """Repeated UDP packets to one endpoint count once; distinct endpoints count."""
        freq_rule = ConnectionFrequencyRule(max_connections=3, window_seconds=10.0)
        engine = RuleEngine(rules=[freq_rule])

        for idx in range(10):
            engine.process_packet(
                {
                    "timestamp": 100.0 + idx * 0.1,
                    "src_ip": "192.168.1.70",
                    "dst_ip": "8.8.8.8",
                    "protocol": "UDP",
                    "src_port": 55000,
                    "dst_port": 53,
                    "length": 64,
                }
            )
        self.assertEqual(engine.alert_manager.alert_count, 0)

        for idx, port in enumerate((53, 123, 443)):
            engine.process_packet(
                {
                    "timestamp": 102.0 + idx * 0.1,
                    "src_ip": "192.168.1.70",
                    "dst_ip": "1.1.1.1",
                    "protocol": "UDP",
                    "src_port": 55000,
                    "dst_port": port,
                    "length": 64,
                }
            )
        alerts = engine.alert_manager.get_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule_id, "RULE_CONN_FREQ")

    def test_overlapping_rules_and_cooldown_expiration(self) -> None:
        """One SYN burst can trigger multiple rules; cooldown suppresses then expires."""
        engine = RuleEngine(
            rules=[
                SynScanRule(syn_threshold=3, min_distinct_ports=3, window_seconds=10.0),
                PortScanRule(distinct_port_threshold=3, min_attempts=3, window_seconds=10.0),
                ConnectionFrequencyRule(max_connections=3, window_seconds=10.0),
            ],
            alert_manager=AlertManager(cooldown_seconds=20.0),
        )

        # First burst at t=100..100.2 triggers all 3 rules
        for idx, port in enumerate((21, 22, 23)):
            engine.process_packet(
                {
                    "timestamp": 100.0 + idx * 0.1,
                    "src_ip": "192.168.1.99",
                    "dst_ip": "192.168.1.70",
                    "protocol": "TCP",
                    "src_port": 40000,
                    "dst_port": port,
                    "length": 60,
                    "tcp_flags": "S",
                }
            )
        self.assertEqual(
            {a.rule_id for a in engine.alert_manager.get_alerts()},
            {"RULE_SYN_SCAN", "RULE_PORT_SCAN", "RULE_CONN_FREQ"},
        )

        # Within cooldown (t=105) -> suppressed
        res_suppressed = engine.process_packet(
            {
                "timestamp": 105.0,
                "src_ip": "192.168.1.99",
                "dst_ip": "192.168.1.70",
                "protocol": "TCP",
                "src_port": 40000,
                "dst_port": 25,
                "length": 60,
                "tcp_flags": "S",
            }
        )
        self.assertGreater(res_suppressed.suppressed_count, 0)
        self.assertEqual(engine.alert_manager.alert_count, 3)

        # After cooldown (t=125) -> new burst creates new alerts
        for idx, port in enumerate((80, 443, 8080)):
            engine.process_packet(
                {
                    "timestamp": 125.0 + idx * 0.1,
                    "src_ip": "192.168.1.99",
                    "dst_ip": "192.168.1.70",
                    "protocol": "TCP",
                    "src_port": 40000,
                    "dst_port": port,
                    "length": 60,
                    "tcp_flags": "S",
                }
            )
        self.assertEqual(engine.alert_manager.alert_count, 6)

    def test_unknown_rule_ids_and_ipv6_and_reset_identity(self) -> None:
        """Unknown rule IDs return False, IPv6 works, and reset keeps FlowTracker."""
        engine = RuleEngine(
            rules=[PortScanRule(distinct_port_threshold=2, min_attempts=2)]
        )
        self.assertIsNone(engine.get_rule("NON_EXISTENT"))
        self.assertFalse(engine.enable_rule("NON_EXISTENT"))
        self.assertFalse(engine.disable_rule("NON_EXISTENT"))

        tracker_ref = engine.flow_tracker
        for idx, port in enumerate((22, 80)):
            engine.process_packet(
                {
                    "timestamp": 100.0 + idx,
                    "src_ip": "2001:0db8::1",
                    "dst_ip": "2001:db8::2",
                    "protocol": "TCP",
                    "src_port": 50000,
                    "dst_port": port,
                    "length": 60,
                    "tcp_flags": "S",
                }
            )
        alerts = engine.alert_manager.get_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].source_ip, "2001:db8::1")
        self.assertEqual(alerts[0].destination_ip, "2001:db8::2")
        self.assertGreater(tracker_ref.active_flow_count, 0)

        engine.reset()
        self.assertIs(engine.flow_tracker, tracker_ref)
        self.assertEqual(tracker_ref.active_flow_count, 0)
        self.assertEqual(engine.alert_manager.alert_count, 0)

    def test_enriched_bounded_evidence_and_sqlite_roundtrip(self) -> None:
        """All rules produce bounded evidence that round-trips cleanly through SQLite."""
        from pathlib import Path
        import tempfile
        from netsentry.storage import AlertRepository, DatabaseManager

        # 1. SynScanRule: >10 ports and >5 dst IPs capped at 10 and 5
        syn_rule = SynScanRule(
            syn_threshold=12, min_distinct_ports=12, min_distinct_ips=8, window_seconds=10.0
        )
        engine = RuleEngine(rules=[syn_rule])
        for idx in range(12):
            engine.process_packet(
                {
                    "timestamp": 100.0 + idx * 0.05,
                    "src_ip": "192.168.1.99",
                    "dst_ip": f"10.0.0.{idx + 1}",
                    "protocol": "TCP",
                    "src_port": 40000,
                    "dst_port": 1000 + idx,
                    "length": 60,
                    "tcp_flags": "S",
                }
            )
        syn_alert = engine.alert_manager.get_alerts()[0]
        self.assertEqual(syn_alert.evidence["protocol"], "TCP")
        self.assertEqual(len(syn_alert.evidence["sample_ports"]), 10)
        self.assertEqual(len(syn_alert.evidence["sample_destination_ips"]), 5)

        # 2. PortScanRule: TCP-only, UDP-only, and MIXED protocols
        for proto_seq, expected_proto, expected_list in (
            (["TCP"] * 3, "TCP", ["TCP"]),
            (["UDP"] * 3, "UDP", ["UDP"]),
            (["TCP", "UDP", "TCP"], "MIXED", ["TCP", "UDP"]),
        ):
            ps_engine = RuleEngine(
                rules=[PortScanRule(distinct_port_threshold=3, min_attempts=3)]
            )
            for idx, proto in enumerate(proto_seq):
                ps_engine.process_packet(
                    {
                        "timestamp": 200.0 + idx * 0.1,
                        "src_ip": "10.1.1.1",
                        "dst_ip": "10.1.1.2",
                        "protocol": proto,
                        "src_port": 50000,
                        "dst_port": 80 + idx,
                        "length": 60,
                        "tcp_flags": "S" if proto == "TCP" else None,
                    }
                )
            ps_alert = ps_engine.alert_manager.get_alerts()[0]
            self.assertEqual(ps_alert.evidence["protocol"], expected_proto)
            self.assertEqual(ps_alert.evidence["protocols"], expected_list)
            self.assertEqual(ps_alert.evidence["sample_ports"], [80, 81, 82])

        # 3. TrafficVolumeRule: packet_threshold, byte_threshold, packet_and_byte_threshold
        for max_p, max_b, expected_trig in (
            (2, 10_000, "packet_threshold"),
            (100, 150, "byte_threshold"),
            (2, 150, "packet_and_byte_threshold"),
        ):
            vol_engine = RuleEngine(
                rules=[TrafficVolumeRule(max_packets=max_p, max_bytes=max_b)]
            )
            for idx in range(2):
                vol_engine.process_packet(
                    {
                        "timestamp": 300.0 + idx * 0.1,
                        "src_ip": "10.2.2.1",
                        "dst_ip": f"10.2.2.{idx + 10}",
                        "protocol": "UDP",
                        "src_port": 55000,
                        "dst_port": 53,
                        "length": 100,
                    }
                )
            vol_alert = vol_engine.alert_manager.get_alerts()[0]
            self.assertEqual(vol_alert.evidence["triggered_by"], expected_trig)
            self.assertEqual(vol_alert.evidence["protocols"], ["UDP"])
            self.assertEqual(
                vol_alert.evidence["sample_destination_ips"], ["10.2.2.10", "10.2.2.11"]
            )

        # 4. SQLite round-trip
        with tempfile.TemporaryDirectory() as tmpdir:
            db = DatabaseManager(db_path=Path(tmpdir) / "ev.db")
            db.initialize()
            repo = AlertRepository(db)
            repo.save(syn_alert)
            loaded = repo.get_by_id(syn_alert.alert_id)
            assert loaded is not None
            self.assertEqual(loaded.evidence, syn_alert.evidence)

    def test_connection_frequency_tcp_initiation_semantics(self) -> None:
        """SYN without ACK counts; SYN+ACK, FIN-only, and RST-only do not count."""
        freq_rule = ConnectionFrequencyRule(max_connections=2, window_seconds=10.0)
        engine = RuleEngine(rules=[freq_rule])

        # Non-initiation TCP packets must not count
        for idx, flags in enumerate(("SA", "F", "R")):
            engine.process_packet(
                {
                    "timestamp": 100.0 + idx * 0.1,
                    "src_ip": "192.168.1.50",
                    "dst_ip": "10.0.0.1",
                    "protocol": "TCP",
                    "src_port": 50000 + idx,
                    "dst_port": 443,
                    "length": 60,
                    "tcp_flags": flags,
                }
            )
        self.assertEqual(engine.alert_manager.alert_count, 0)

        # Two SYN-without-ACK packets trigger RULE_CONN_FREQ with endpoint samples
        for idx in range(2):
            engine.process_packet(
                {
                    "timestamp": 101.0 + idx * 0.1,
                    "src_ip": "192.168.1.50",
                    "dst_ip": f"10.0.0.{idx + 2}",
                    "protocol": "TCP",
                    "src_port": 51000 + idx,
                    "dst_port": 80 + idx,
                    "length": 60,
                    "tcp_flags": "S",
                }
            )
        alerts = engine.alert_manager.get_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].evidence["tcp_attempts"], 2)
        self.assertEqual(alerts[0].evidence["protocols"], ["TCP"])
        self.assertEqual(
            alerts[0].evidence["sample_destination_ips"], ["10.0.0.2", "10.0.0.3"]
        )
        self.assertEqual(alerts[0].evidence["sample_ports"], [80, 81])

    def test_beaconing_rule_detects_regular_and_modest_jitter_connections(self) -> None:
        """BeaconingRule triggers on periodic connection initiations with low jitter."""
        rule = BeaconingRule()
        engine = RuleEngine(rules=[rule], alert_manager=AlertManager(cooldown_seconds=0.0))

        # 6 separate connections every ~60s with slight jitter (<= 0.15)
        timestamps = [1000.0, 1061.0, 1119.0, 1182.0, 1240.0, 1301.0]
        for idx, ts in enumerate(timestamps):
            res = engine.process_packet(
                {
                    "timestamp": ts,
                    "src_ip": "192.168.1.40",
                    "dst_ip": "203.0.113.55",
                    "protocol": "TCP",
                    "src_port": 41000 + idx,
                    "dst_port": 443,
                    "length": 64,
                    "tcp_flags": "S",
                }
            )
            if idx < 5:
                self.assertEqual(len(res.alerts_created), 0)
            else:
                self.assertEqual(len(res.alerts_created), 1)
                alert = res.alerts_created[0]
                self.assertEqual(alert.rule_id, "RULE_BEACONING")
                self.assertEqual(alert.title, "Potential Periodic Beaconing Pattern")
                self.assertEqual(alert.evidence["interval_count"], 5)
                self.assertEqual(alert.evidence["destination_ip"], "203.0.113.55")
                self.assertEqual(alert.evidence["destination_port"], 443)
                self.assertEqual(alert.evidence["protocol"], "TCP")
                self.assertLessEqual(alert.evidence["jitter_ratio"], 0.15)

    def test_beaconing_rule_ignores_irregular_and_single_long_flow(self) -> None:
        """BeaconingRule ignores irregular intervals and multi-packet single flows."""
        rule = BeaconingRule()
        engine = RuleEngine(rules=[rule], alert_manager=AlertManager(cooldown_seconds=0.0))

        # Single long-lived flow with 10 packets spaced 15s apart (< idle_timeout) -> must NOT trigger
        for idx in range(10):
            res = engine.process_packet(
                {
                    "timestamp": 2000.0 + idx * 15.0,
                    "src_ip": "192.168.1.41",
                    "dst_ip": "203.0.113.56",
                    "protocol": "TCP",
                    "src_port": 42000,
                    "dst_port": 443,
                    "length": 256,
                    "tcp_flags": "PA" if idx > 0 else "S",
                }
            )
            self.assertEqual(len(res.alerts_created), 0)

        # Irregular intervals across separate connections -> must NOT trigger
        irregular_ts = [3000.0, 3015.0, 3090.0, 3105.0, 3260.0, 3280.0]
        for idx, ts in enumerate(irregular_ts):
            res = engine.process_packet(
                {
                    "timestamp": ts,
                    "src_ip": "192.168.1.42",
                    "dst_ip": "203.0.113.57",
                    "protocol": "TCP",
                    "src_port": 43000 + idx,
                    "dst_port": 443,
                    "length": 64,
                    "tcp_flags": "S",
                }
            )
            self.assertEqual(len(res.alerts_created), 0)

    def test_beaconing_rule_out_of_order_expiration_and_capacity(self) -> None:
        """BeaconingRule handles out-of-order arrivals, stale expiry, and key cap."""
        rule = BeaconingRule(max_tracked_keys=2, max_interval_seconds=100.0)
        engine = RuleEngine(rules=[rule], alert_manager=AlertManager(cooldown_seconds=0.0))

        # Out-of-order regular 30s arrivals
        for idx, ts in enumerate([1030.0, 1000.0, 1090.0, 1060.0, 1120.0, 1150.0]):
            res = engine.process_packet(
                {
                    "timestamp": ts,
                    "src_ip": "192.168.1.43",
                    "dst_ip": "203.0.113.58",
                    "protocol": "TCP",
                    "src_port": 44000 + idx,
                    "dst_port": 8443,
                    "length": 64,
                    "tcp_flags": "S",
                }
            )
        self.assertGreaterEqual(engine.alert_manager.alert_count, 1)

        # Capacity and stale expiration (> 2 * max_interval_seconds = 200s later)
        for idx in range(4):
            engine.process_packet(
                {
                    "timestamp": 2000.0 + idx * 10.0,
                    "src_ip": f"192.168.1.{100 + idx}",
                    "dst_ip": "203.0.113.59",
                    "protocol": "TCP",
                    "src_port": 45000 + idx,
                    "dst_port": 443,
                    "length": 64,
                    "tcp_flags": "S",
                }
            )
        self.assertLessEqual(len(rule._events), 2)

    def test_beaconing_tcp_retransmission_synack_and_midstream_ignored(self) -> None:
        """TCP SYN retransmissions, SYN+ACK, and midstream ACK/PSH do not count."""
        rule = BeaconingRule(min_interval_seconds=10.0)
        engine = RuleEngine(rules=[rule], alert_manager=AlertManager(cooldown_seconds=0.0))
        key = ("192.168.1.90", "203.0.113.90", 443, "TCP")

        # 1. TCP SYN followed by 5 retransmitted SYNs on the same 5-tuple within idle_timeout
        for idx in range(6):
            engine.process_packet(
                {
                    "timestamp": 1000.0 + idx * 15.0,
                    "src_ip": "192.168.1.90",
                    "dst_ip": "203.0.113.90",
                    "protocol": "TCP",
                    "src_port": 50000,
                    "dst_port": 443,
                    "length": 60,
                    "tcp_flags": "S",
                }
            )
        self.assertEqual(len(rule._events[key]), 1)
        self.assertEqual(engine.alert_manager.alert_count, 0)

        # 2. TCP SYN+ACK arriving first (even with fresh flow) must NOT count
        engine.process_packet(
            {
                "timestamp": 2000.0,
                "src_ip": "203.0.113.91",
                "dst_ip": "192.168.1.90",
                "protocol": "TCP",
                "src_port": 443,
                "dst_port": 50001,
                "length": 60,
                "tcp_flags": "SA",
            }
        )
        self.assertNotIn(("203.0.113.91", "192.168.1.90", 50001, "TCP"), rule._events)

        # 3. Midstream ACK/PSH arriving first must NOT count
        engine.process_packet(
            {
                "timestamp": 2015.0,
                "src_ip": "192.168.1.90",
                "dst_ip": "203.0.113.92",
                "protocol": "TCP",
                "src_port": 50002,
                "dst_port": 443,
                "length": 120,
                "tcp_flags": "PA",
            }
        )
        self.assertNotIn(("192.168.1.90", "203.0.113.92", 443, "TCP"), rule._events)

    def test_beaconing_udp_burst_coalescing_periodic_same_tuple_and_reverse(self) -> None:
        """UDP coalesces bursts, detects periodic same-5-tuple datagrams, ignores reverse."""
        rule = BeaconingRule(min_interval_seconds=10.0)
        engine = RuleEngine(rules=[rule], alert_manager=AlertManager(cooldown_seconds=0.0))

        # 1. Short UDP burst (6 packets 0.5s apart) -> coalesced to 1 observation
        for idx in range(6):
            engine.process_packet(
                {
                    "timestamp": 1000.0 + idx * 0.5,
                    "src_ip": "192.168.1.95",
                    "dst_ip": "198.51.100.50",
                    "protocol": "UDP",
                    "src_port": 55000,
                    "dst_port": 5353,
                    "length": 64,
                }
            )
        self.assertEqual(
            len(rule._events[("192.168.1.95", "198.51.100.50", 5353, "UDP")]), 1
        )
        self.assertEqual(engine.alert_manager.alert_count, 0)

        # 2. Repeated periodic UDP datagrams on the SAME 5-tuple every 30s (< 60s idle_timeout)
        #    plus reverse-direction server replies interleaved (which must be ignored)
        for idx in range(6):
            ts = 2000.0 + idx * 30.0
            res = engine.process_packet(
                {
                    "timestamp": ts,
                    "src_ip": "192.168.1.96",
                    "dst_ip": "198.51.100.51",
                    "protocol": "UDP",
                    "src_port": 55001,
                    "dst_port": 9999,
                    "length": 64,
                }
            )
            # Reverse-direction response
            engine.process_packet(
                {
                    "timestamp": ts + 0.1,
                    "src_ip": "198.51.100.51",
                    "dst_ip": "192.168.1.96",
                    "protocol": "UDP",
                    "src_port": 9999,
                    "dst_port": 55001,
                    "length": 64,
                }
            )
        self.assertEqual(engine.alert_manager.alert_count, 1)
        self.assertNotIn(("198.51.100.51", "192.168.1.96", 55001, "UDP"), rule._events)

        # 3. Repeated UDP flows with different source ports
        engine.reset()
        for idx in range(6):
            engine.process_packet(
                {
                    "timestamp": 3000.0 + idx * 25.0,
                    "src_ip": "192.168.1.97",
                    "dst_ip": "198.51.100.52",
                    "protocol": "UDP",
                    "src_port": 56000 + idx,
                    "dst_port": 53,
                    "length": 64,
                }
            )
        self.assertEqual(engine.alert_manager.alert_count, 1)

    def test_udp_dns_request_reply_ephemeral_ports_not_flagged(self) -> None:
        """Identifiable UDP replies from a gateway to ephemeral client ports do not trigger scans."""
        port_scan = PortScanRule(distinct_port_threshold=10, min_attempts=10, window_seconds=10.0)
        conn_freq = ConnectionFrequencyRule(max_connections=30, window_seconds=10.0)
        engine = RuleEngine(rules=[port_scan, conn_freq])

        for idx in range(35):
            ephemeral_port = 50000 + idx
            ts = 1000.0 + idx * 0.05
            # Outbound DNS request from local client to gateway:53
            engine.process_packet(
                {
                    "timestamp": ts,
                    "src_ip": "192.168.0.100",
                    "dst_ip": "192.168.0.1",
                    "protocol": "UDP",
                    "src_port": ephemeral_port,
                    "dst_port": 53,
                    "length": 72,
                }
            )
            # Inbound DNS reply from gateway:53 to local client ephemeral port
            engine.process_packet(
                {
                    "timestamp": ts + 0.01,
                    "src_ip": "192.168.0.1",
                    "dst_ip": "192.168.0.100",
                    "protocol": "UDP",
                    "src_port": 53,
                    "dst_port": ephemeral_port,
                    "length": 140,
                }
            )

        gateway_alerts = [
            a for a in engine.alert_manager.get_alerts() if a.source_ip == "192.168.0.1"
        ]
        self.assertEqual(gateway_alerts, [])

    def test_udp_genuine_outbound_scan_and_missing_flow_context(self) -> None:
        """Genuine outbound UDP probing triggers PortScanRule, and flow=None is safe."""
        port_scan = PortScanRule(distinct_port_threshold=10, min_attempts=10, window_seconds=10.0)
        conn_freq = ConnectionFrequencyRule(max_connections=30, window_seconds=10.0)
        engine = RuleEngine(rules=[port_scan, conn_freq])

        for idx in range(12):
            engine.process_packet(
                {
                    "timestamp": 2000.0 + idx * 0.1,
                    "src_ip": "192.168.0.100",
                    "dst_ip": "192.168.0.50",
                    "protocol": "UDP",
                    "src_port": 40000,
                    "dst_port": 1000 + idx,
                    "length": 64,
                }
            )
        alerts = engine.alert_manager.get_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule_id, "RULE_PORT_SCAN")

        # Conservative handling when flow context is missing (flow=None)
        direct_scan = PortScanRule(distinct_port_threshold=3, min_attempts=3)
        direct_freq = ConnectionFrequencyRule(max_connections=3)
        for idx in range(3):
            meta = {
                "src_ip": "10.0.0.5",
                "dst_ip": "10.0.0.6",
                "protocol": "UDP",
                "src_port": 53,
                "dst_port": 51000 + idx,
                "length": 64,
            }
            f1 = direct_scan.evaluate(meta, None, 100.0 + idx)
            f2 = direct_freq.evaluate(meta, None, 100.0 + idx)
        self.assertIsNotNone(f1)
        self.assertIsNotNone(f2)

    def test_syn_scan_classification_horizontal_vertical_and_mixed(self) -> None:
        """SynScanRule reports explicit horizontal, vertical, and mixed scan_type."""
        # 1. Horizontal: 1 port across 5+ IPs
        horiz_rule = SynScanRule(syn_threshold=5, min_distinct_ports=5, min_distinct_ips=5)
        finding = None
        for idx in range(5):
            finding = horiz_rule.evaluate(
                {
                    "src_ip": "192.168.1.10",
                    "dst_ip": f"93.184.216.{10 + idx}",
                    "protocol": "TCP",
                    "dst_port": 443,
                    "tcp_flags": {"SYN"},
                },
                None,
                100.0 + idx,
            )
        self.assertIsNotNone(finding)
        assert finding is not None
        self.assertEqual(finding.evidence["scan_type"], "horizontal")
        self.assertIn("horizontal pattern", finding.description)

        # 2. Vertical: 5+ ports against 1 IP
        vert_rule = SynScanRule(syn_threshold=5, min_distinct_ports=5, min_distinct_ips=5)
        finding = None
        for idx in range(5):
            finding = vert_rule.evaluate(
                {
                    "src_ip": "192.168.1.10",
                    "dst_ip": "93.184.216.34",
                    "protocol": "TCP",
                    "dst_port": 80 + idx,
                    "tcp_flags": {"SYN"},
                },
                None,
                200.0 + idx,
            )
        self.assertIsNotNone(finding)
        assert finding is not None
        self.assertEqual(finding.evidence["scan_type"], "vertical")
        self.assertIn("vertical pattern", finding.description)

        # 3. Mixed: 5+ ports and 5+ IPs
        mixed_rule = SynScanRule(syn_threshold=5, min_distinct_ports=5, min_distinct_ips=5)
        finding = None
        for idx in range(5):
            finding = mixed_rule.evaluate(
                {
                    "src_ip": "192.168.1.10",
                    "dst_ip": f"93.184.216.{20 + idx}",
                    "protocol": "TCP",
                    "dst_port": 8000 + idx,
                    "tcp_flags": {"SYN"},
                },
                None,
                300.0 + idx,
            )
        self.assertIsNotNone(finding)
        assert finding is not None
        self.assertEqual(finding.evidence["scan_type"], "mixed")
        self.assertIn("mixed pattern", finding.description)

    def test_traffic_volume_exact_packet_and_byte_boundaries(self) -> None:
        """99 pkts / 99,999 bytes stay below; 100 pkts / 100,000 bytes trigger."""
        # Packet threshold: 99 below, 100 triggers
        pkt_rule = TrafficVolumeRule(max_packets=100, max_bytes=10_000_000, window_seconds=10.0)
        for idx in range(99):
            res = pkt_rule.evaluate(
                {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "protocol": "TCP", "length": 60},
                None,
                1000.0 + idx * 0.05,
            )
            self.assertIsNone(res)
        trigger_pkt = pkt_rule.evaluate(
            {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "protocol": "TCP", "length": 60},
            None,
            1005.0,
        )
        self.assertIsNotNone(trigger_pkt)
        assert trigger_pkt is not None
        self.assertEqual(trigger_pkt.evidence["triggered_by"], "packet_threshold")
        self.assertEqual(trigger_pkt.evidence["packet_count"], 100)
        self.assertEqual(trigger_pkt.evidence["direction"], "unknown")

        # Byte threshold: 99,999 below, 100,000 triggers
        byte_rule = TrafficVolumeRule(max_packets=10_000, max_bytes=100_000, window_seconds=10.0)
        for idx in range(99):
            res = byte_rule.evaluate(
                {"src_ip": "10.0.0.3", "dst_ip": "10.0.0.4", "protocol": "UDP", "length": 1000},
                None,
                2000.0 + idx * 0.05,
            )
            self.assertIsNone(res)
        below = byte_rule.evaluate(
            {"src_ip": "10.0.0.3", "dst_ip": "10.0.0.4", "protocol": "UDP", "length": 999},
            None,
            2005.0,
        )
        self.assertIsNone(below)
        trigger_byte = byte_rule.evaluate(
            {"src_ip": "10.0.0.3", "dst_ip": "10.0.0.4", "protocol": "UDP", "length": 1},
            None,
            2005.1,
        )
        self.assertIsNotNone(trigger_byte)
        assert trigger_byte is not None
        self.assertEqual(trigger_byte.evidence["triggered_by"], "byte_threshold")
        self.assertEqual(trigger_byte.evidence["byte_count"], 100_000)

    def test_traffic_volume_exact_cutoff_and_incremental_byte_totals(self) -> None:
        """Exact 10.0s cutoff retains == cutoff, expires < cutoff, and updates byte totals."""
        rule = TrafficVolumeRule(max_packets=3, max_bytes=100_000, window_seconds=10.0)
        # t=100.0 (1000B), t=100.5 (2000B)
        self.assertIsNone(
            rule.evaluate(
                {"src_ip": "10.1.1.1", "dst_ip": "10.1.1.2", "protocol": "UDP", "length": 1000},
                None,
                100.0,
            )
        )
        self.assertIsNone(
            rule.evaluate(
                {"src_ip": "10.1.1.1", "dst_ip": "10.1.1.2", "protocol": "UDP", "length": 2000},
                None,
                100.5,
            )
        )
        # t=110.0 -> cutoff=100.0: event at 100.0 is NOT < 100.0, so all 3 remain!
        f1 = rule.evaluate(
            {"src_ip": "10.1.1.1", "dst_ip": "10.1.1.2", "protocol": "UDP", "length": 300},
            None,
            110.0,
        )
        self.assertIsNotNone(f1)
        assert f1 is not None
        self.assertEqual(f1.evidence["packet_count"], 3)
        self.assertEqual(f1.evidence["byte_count"], 3300)

        # t=110.1 -> cutoff=100.1: event at 100.0 (1000B) expires!
        f2 = rule.evaluate(
            {"src_ip": "10.1.1.1", "dst_ip": "10.1.1.2", "protocol": "UDP", "length": 400},
            None,
            110.1,
        )
        # Still 3 packets (100.5, 110.0, 110.1), so still above threshold (no duplicate emission)
        self.assertIsNone(f2)
        self.assertEqual(rule._byte_totals["10.1.1.1"], 2700)
        self.assertEqual(len(rule._events["10.1.1.1"]), 3)

    def test_traffic_volume_incremental_bytes_with_2000_cap_eviction(self) -> None:
        """Incremental byte totals stay exact when max_events_per_key=2000 evicts old events."""
        rule = TrafficVolumeRule(
            max_packets=100,
            max_bytes=10_000_000,
            window_seconds=10.0,
            max_events_per_key=2000,
        )
        for idx in range(2500):
            rule.evaluate(
                {"src_ip": "10.2.2.2", "dst_ip": "10.2.2.3", "protocol": "TCP", "length": 100 + (idx % 7)},
                None,
                1000.0 + idx * 0.001,
            )
        events = rule._events["10.2.2.2"]
        self.assertEqual(len(events), 2000)
        expected_bytes = sum(pkt_len for _, pkt_len, _, _ in events)
        self.assertEqual(rule._byte_totals["10.2.2.2"], expected_bytes)

    def test_traffic_volume_edge_trigger_rearm_and_independent_sources(self) -> None:
        """Sustained burst emits once, re-arms below both thresholds, and isolates sources."""
        rule = TrafficVolumeRule(max_packets=3, max_bytes=1000, window_seconds=10.0)
        findings_src1: list[RuleFinding] = []
        findings_src2: list[RuleFinding] = []

        # Sustained 10-packet burst from src1 -> exactly 1 finding
        for idx in range(10):
            f = rule.evaluate(
                {"src_ip": "192.168.1.10", "dst_ip": f"10.0.0.{idx % 8}", "protocol": "TCP", "length": 100},
                None,
                100.0 + idx * 0.2,
            )
            if f is not None:
                findings_src1.append(f)
        self.assertEqual(len(findings_src1), 1)
        self.assertLessEqual(len(findings_src1[0].evidence["sample_destination_ips"]), 5)

        # src2 independent state triggers independently
        for idx in range(3):
            f = rule.evaluate(
                {"src_ip": "192.168.1.20", "dst_ip": "10.0.0.99", "protocol": "UDP", "length": 100},
                None,
                101.0 + idx * 0.1,
            )
            if f is not None:
                findings_src2.append(f)
        self.assertEqual(len(findings_src2), 1)

        # Advance past 10s window so src1 drops below both thresholds (re-arms)
        self.assertIsNone(
            rule.evaluate(
                {"src_ip": "192.168.1.10", "dst_ip": "10.0.0.1", "protocol": "TCP", "length": 100},
                None,
                125.0,
            )
        )
        self.assertNotIn("192.168.1.10", rule._active_above_threshold)

        # Second burst from src1 emits a new finding
        second_findings: list[RuleFinding] = []
        for idx in range(3):
            f = rule.evaluate(
                {"src_ip": "192.168.1.10", "dst_ip": "10.0.0.1", "protocol": "TCP", "length": 500},
                None,
                125.1 + idx * 0.1,
            )
            if f is not None:
                second_findings.append(f)
        self.assertEqual(len(second_findings), 1)

        # reset() clears all tracking state
        rule.reset()
        self.assertEqual(rule._events, {})
        self.assertEqual(rule._byte_totals, {})
        self.assertEqual(rule._active_above_threshold, {})

    def test_traffic_volume_bidirectional_flow_direction_and_independent_counters(self) -> None:
        """Bidirectional TCP/UDP flows keep independent src counters and direction context."""
        vol_rule = TrafficVolumeRule(max_packets=3, max_bytes=100_000, window_seconds=10.0)
        engine = RuleEngine(rules=[vol_rule], alert_manager=AlertManager(cooldown_seconds=60.0))

        # Bidirectional UDP & TCP between 192.168.0.100 (initiator) and 93.184.216.34 (responder)
        for idx in range(3):
            engine.process_packet(
                {
                    "timestamp": 500.0 + idx * 0.1,
                    "src_ip": "192.168.0.100",
                    "dst_ip": "93.184.216.34",
                    "protocol": "TCP",
                    "src_port": 55000,
                    "dst_port": 443,
                    "length": 64,
                    "tcp_flags": "A",
                }
            )
            engine.process_packet(
                {
                    "timestamp": 500.05 + idx * 0.1,
                    "src_ip": "93.184.216.34",
                    "dst_ip": "192.168.0.100",
                    "protocol": "TCP",
                    "src_port": 443,
                    "dst_port": 55000,
                    "length": 1400,
                    "tcp_flags": "A",
                }
            )

        alerts = {a.source_ip: a for a in engine.alert_manager.get_alerts()}
        self.assertEqual(set(alerts.keys()), {"192.168.0.100", "93.184.216.34"})
        self.assertEqual(alerts["192.168.0.100"].evidence["direction"], "flow_initiator")
        self.assertEqual(alerts["93.184.216.34"].evidence["direction"], "flow_responder")
        self.assertEqual(alerts["93.184.216.34"].evidence["flow_initiator_ip"], "192.168.0.100")

    def test_port_scan_hot_path_skips_evidence_formatting_below_thresholds(self) -> None:
        """PortScanRule avoids _bounded_sorted_strings/_bounded_sorted_ports when non-triggering."""
        from netsentry.detection import rules as rules_mod

        rule = PortScanRule(distinct_port_threshold=10, min_attempts=10, window_seconds=10.0)
        with (
            patch(
                "netsentry.detection.rules._bounded_sorted_strings",
                wraps=rules_mod._bounded_sorted_strings,
            ) as spy_strings,
            patch(
                "netsentry.detection.rules._bounded_sorted_ports",
                wraps=rules_mod._bounded_sorted_ports,
            ) as spy_ports,
        ):
            # 1. Below min_attempts (9 distinct ports, 9 attempts) -> 0 helper calls
            for idx in range(9):
                self.assertIsNone(
                    rule.evaluate(
                        {
                            "src_ip": "192.0.2.10",
                            "dst_ip": "198.51.100.10",
                            "protocol": "TCP",
                            "dst_port": 1000 + idx,
                        },
                        None,
                        100.0 + idx * 0.1,
                    )
                )
            self.assertEqual(spy_strings.call_count, 0)
            self.assertEqual(spy_ports.call_count, 0)

            # 2. Above min_attempts (20 attempts) but only 2 distinct ports -> 0 helper calls
            rule.reset()
            for idx in range(20):
                self.assertIsNone(
                    rule.evaluate(
                        {
                            "src_ip": "192.0.2.10",
                            "dst_ip": "198.51.100.10",
                            "protocol": "UDP",
                            "dst_port": 443 if idx % 2 == 0 else 80,
                        },
                        None,
                        200.0 + idx * 0.05,
                    )
                )
            self.assertEqual(spy_strings.call_count, 0)
            self.assertEqual(spy_ports.call_count, 0)

            # 3. 10th distinct port triggers once and formats exact evidence
            rule.reset()
            finding = None
            for idx in range(10):
                finding = rule.evaluate(
                    {
                        "src_ip": "192.0.2.10",
                        "dst_ip": "198.51.100.10",
                        "protocol": "TCP" if idx < 5 else "UDP",
                        "dst_port": 2000 + idx,
                    },
                    None,
                    300.0 + idx * 0.1,
                )
            self.assertIsNotNone(finding)
            assert finding is not None
            self.assertEqual(spy_strings.call_count, 1)
            self.assertEqual(spy_ports.call_count, 1)
            self.assertEqual(finding.evidence["protocol"], "MIXED")
            self.assertEqual(finding.evidence["protocols"], ["TCP", "UDP"])
            self.assertEqual(finding.evidence["distinct_ports_count"], 10)
            self.assertEqual(finding.evidence["attempt_count"], 10)
            self.assertEqual(finding.evidence["sample_ports"], list(range(2000, 2010)))
            self.assertIn("probed 10 distinct ports (10 attempts)", finding.description)

    def test_port_scan_out_of_order_window_and_cooldown_unchanged(self) -> None:
        """PortScanRule preserves window expiration, out-of-order timestamps, and cooldowns."""
        rule = PortScanRule(distinct_port_threshold=3, min_attempts=3, window_seconds=5.0)
        engine = RuleEngine(rules=[rule], alert_manager=AlertManager(cooldown_seconds=60.0))

        # Stale out-of-order packet at t=100.0 is outside 5s window of t=110.0
        for ts, port in ((110.0, 80), (100.0, 81), (108.0, 82)):
            engine.process_packet(
                {
                    "timestamp": ts,
                    "src_ip": "192.0.2.20",
                    "dst_ip": "198.51.100.20",
                    "protocol": "TCP",
                    "src_port": 40000,
                    "dst_port": port,
                    "length": 60,
                    "tcp_flags": "S",
                }
            )
        self.assertEqual(engine.alert_manager.alert_count, 0)

        # Third in-window distinct port triggers, fourth aggregates via cooldown
        for ts, port in ((110.5, 83), (110.6, 84)):
            engine.process_packet(
                {
                    "timestamp": ts,
                    "src_ip": "192.0.2.20",
                    "dst_ip": "198.51.100.20",
                    "protocol": "TCP",
                    "src_port": 40000,
                    "dst_port": port,
                    "length": 60,
                    "tcp_flags": "S",
                }
            )
        alerts = engine.alert_manager.get_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].occurrence_count, 2)
        self.assertEqual(alerts[0].evidence["distinct_ports_count"], 4)

    def test_rule_engine_skips_redundant_flow_tracker_validation_and_normalization(
        self,
    ) -> None:
        """RuleEngine validates once and reuses validated metadata for its FlowTracker."""
        import netsentry.detection.rule_engine as rule_engine_mod
        import netsentry.features.flow_tracker as flow_tracker_mod
        from netsentry.features.traffic_analyzer import TrafficAnalyzer

        engine = RuleEngine(rules=[], alert_manager=AlertManager(cooldown_seconds=60.0))
        analyzer = TrafficAnalyzer()
        pkt = {
            "timestamp": 1000.0,
            "src_ip": "2001:0db8::0001",
            "dst_ip": "2001:0db8::0002",
            "protocol": "TCP",
            "src_port": 54321,
            "dst_port": 443,
            "length": 120,
            "tcp_flags": "S",
        }

        with patch(
            "netsentry.detection.rule_engine._validate_metadata",
            wraps=rule_engine_mod._validate_metadata,
        ) as re_validate, patch(
            "netsentry.features.flow_tracker._validate_metadata",
            wraps=flow_tracker_mod._validate_metadata,
        ) as ft_validate, patch(
            "netsentry.features.flow_tracker._normalize_ip",
            wraps=flow_tracker_mod._normalize_ip,
        ) as ft_norm:
            res = engine.process_packet(pkt, current_time=1000.0)
            self.assertTrue(res.accepted)
            self.assertEqual(re_validate.call_count, 1)
            self.assertEqual(ft_validate.call_count, 0)
            self.assertEqual(ft_norm.call_count, 2)

            re_validate.reset_mock()
            ft_validate.reset_mock()
            ft_norm.reset_mock()

            flow = analyzer.process_packet(pkt, current_time=1000.0)
            res2 = engine.process_packet(pkt, current_time=1000.0)
            self.assertIsNotNone(flow)
            self.assertTrue(res2.accepted)
            # 1 in TrafficAnalyzer->FlowTracker + 1 in RuleEngine (down from 3 total)
            self.assertEqual(ft_validate.call_count + re_validate.call_count, 2)
            # 2 IPs * 2 validations = 4 (down from 6 total)
            self.assertEqual(ft_norm.call_count, 4)

    def test_rule_engine_public_boundary_validates_and_preserves_ipv6_flow_and_alerts(
        self,
    ) -> None:
        """Direct RuleEngine.process_packet preserves validation, IPv6 flow keys, and alerts."""
        vol_rule = TrafficVolumeRule(max_packets=2, max_bytes=100_000, window_seconds=10.0)
        engine = RuleEngine(rules=[vol_rule], alert_manager=AlertManager(cooldown_seconds=60.0))

        for bad in (
            None,
            {"src_ip": "invalid-ip", "dst_ip": "192.0.2.1", "protocol": "TCP", "length": 64},
            {"src_ip": "192.0.2.1", "dst_ip": "192.0.2.2", "protocol": "TCP", "length": -1},
            {"src_ip": "192.0.2.1", "dst_ip": "192.0.2.2", "protocol": "TCP", "src_port": 70000, "length": 64},
            {"src_ip": "192.0.2.1", "dst_ip": "192.0.2.2", "protocol": "", "length": 64},
            {"src_ip": "192.0.2.1", "dst_ip": "192.0.2.2", "protocol": "TCP", "timestamp": "bad", "length": 64},
        ):
            self.assertFalse(engine.process_packet(bad).accepted)

        # Valid IPv6 packets with non-canonical representation still normalize and trigger alert
        p1 = {
            "timestamp": 500.0,
            "src_ip": "2001:0db8:0000:0000:0000:0000:0000:0010",
            "dst_ip": "2001:0db8::20",
            "protocol": "TCP",
            "src_port": 55000,
            "dst_port": 443,
            "length": 100,
            "tcp_flags": "A",
        }
        p2 = {
            "timestamp": 499.0,  # out-of-order within window
            "src_ip": "2001:db8::10",
            "dst_ip": "2001:db8::0020",
            "protocol": "TCP",
            "src_port": 55000,
            "dst_port": 443,
            "length": 150,
            "tcp_flags": "A",
        }
        self.assertTrue(engine.process_packet(p1).accepted)
        self.assertTrue(engine.process_packet(p2).accepted)

        alerts = engine.alert_manager.get_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].source_ip, "2001:db8::10")
        self.assertIsNone(alerts[0].destination_ip)
        self.assertEqual(alerts[0].evidence["direction"], "flow_initiator")
        self.assertEqual(alerts[0].evidence["flow_responder_ip"], "2001:db8::20")

    def test_connection_frequency_threshold_boundaries_udp_refcounts_and_exact_expiry(
        self,
    ) -> None:
        """ConnectionFrequencyRule handles thresholds, UDP refcounts, and exact window expiry."""
        rule = ConnectionFrequencyRule(max_connections=3, window_seconds=10.0)

        # 1. Repeated UDP packets to same (dst_ip, dst_port) count as 1 unique endpoint
        for ts in (100.0, 102.0):
            finding = rule.evaluate(
                {
                    "src_ip": "192.0.2.10",
                    "dst_ip": "198.51.100.1",
                    "protocol": "UDP",
                    "dst_port": 443,
                    "tcp_flags": set(),
                },
                flow=None,
                timestamp=ts,
            )
            self.assertIsNone(finding)
        self.assertEqual(rule._udp_endpoint_counts["192.0.2.10"][("198.51.100.1", 443)], 2)

        # 2. First UDP expires at t=110.5 (cutoff=100.5), second at 102.0 remains!
        # Plus 1 TCP SYN -> conn_count = 1 (UDP) + 1 (TCP) = 2 (below threshold 3)
        self.assertIsNone(
            rule.evaluate(
                {
                    "src_ip": "192.0.2.10",
                    "dst_ip": "198.51.100.2",
                    "protocol": "TCP",
                    "dst_port": 80,
                    "tcp_flags": {"SYN"},
                },
                flow=None,
                timestamp=110.5,
            )
        )
        self.assertEqual(rule._udp_endpoint_counts["192.0.2.10"][("198.51.100.1", 443)], 1)
        self.assertEqual(rule._tcp_counts["192.0.2.10"], 1)

        # 3. Exact boundary: t=112.0 -> cutoff=102.0; event at 102.0 is NOT expired (< cutoff)
        # Adding 1 more TCP SYN reaches threshold 3 (2 TCP + 1 UDP)
        finding_at = rule.evaluate(
            {
                "src_ip": "192.0.2.10",
                "dst_ip": "198.51.100.3",
                "protocol": "TCP",
                "dst_port": 22,
                "tcp_flags": {"SYN"},
            },
            flow=None,
            timestamp=112.0,
        )
        self.assertIsNotNone(finding_at)
        assert finding_at is not None
        self.assertEqual(
            finding_at.description,
            "Source 192.0.2.10 initiated 3 connection attempts within 10.0s.",
        )
        self.assertEqual(
            finding_at.evidence,
            {
                "connection_count": 3,
                "tcp_attempts": 2,
                "unique_udp_endpoints": 1,
                "protocols": ["TCP", "UDP"],
                "sample_destination_ips": [
                    "198.51.100.1",
                    "198.51.100.2",
                    "198.51.100.3",
                ],
                "sample_ports": [22, 80, 443],
                "window_seconds": 10.0,
                "max_connections": 3,
            },
        )

        # 4. At t=112.1 (cutoff=102.1), the 102.0 UDP event expires and refcount key is removed
        finding_roll = rule.evaluate(
            {
                "src_ip": "192.0.2.10",
                "dst_ip": "198.51.100.4",
                "protocol": "TCP",
                "dst_port": 8080,
                "tcp_flags": {"SYN"},
            },
            flow=None,
            timestamp=112.1,
        )
        self.assertIsNotNone(finding_roll)
        assert finding_roll is not None
        self.assertEqual(finding_roll.evidence["unique_udp_endpoints"], 0)
        self.assertEqual(finding_roll.evidence["tcp_attempts"], 3)
        self.assertEqual(rule._udp_endpoint_counts["192.0.2.10"], {})

    def test_connection_frequency_out_of_order_ipv6_bounded_and_cooldown_aggregation(
        self,
    ) -> None:
        """ConnectionFrequencyRule preserves out-of-order, IPv6, bounded state, and cooldown."""
        rule = ConnectionFrequencyRule(
            max_connections=3,
            window_seconds=10.0,
            max_tracked_keys=2,
            max_events_per_key=3,
        )
        engine = RuleEngine(
            rules=[rule],
            alert_manager=AlertManager(cooldown_seconds=30.0),
        )

        # IPv6 out-of-order within window + stale event (< effective_cutoff) ignored
        for ts, port in ((205.0, 443), (202.0, 80), (190.0, 21), (206.0, 8443)):
            engine.process_packet(
                {
                    "timestamp": ts,
                    "src_ip": "2001:0db8::1",
                    "dst_ip": "2001:0db8::2",
                    "protocol": "UDP",
                    "src_port": 50000,
                    "dst_port": port,
                    "length": 64,
                }
            )
        # 4th in-window packet hits max_events_per_key=3 eviction + cooldown aggregation
        engine.process_packet(
            {
                "timestamp": 207.0,
                "src_ip": "2001:db8::1",
                "dst_ip": "2001:db8::2",
                "protocol": "UDP",
                "src_port": 50000,
                "dst_port": 9443,
                "length": 64,
            }
        )
        alerts = engine.alert_manager.get_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].source_ip, "2001:db8::1")
        self.assertEqual(alerts[0].occurrence_count, 2)
        self.assertEqual(alerts[0].evidence["connection_count"], 3)

        # Multi-source bounded key eviction cleans auxiliary dicts
        for idx, src in enumerate(("192.0.2.50", "192.0.2.51")):
            rule.evaluate(
                {
                    "src_ip": src,
                    "dst_ip": "198.51.100.9",
                    "protocol": "TCP",
                    "dst_port": 443,
                    "tcp_flags": {"SYN"},
                },
                flow=None,
                timestamp=300.0 + idx,
            )
        self.assertLessEqual(len(rule._events), 2)
        self.assertEqual(set(rule._tcp_counts.keys()), set(rule._events.keys()))
        self.assertEqual(
            set(rule._udp_endpoint_counts.keys()), set(rule._events.keys())
        )

        rule.reset()
        self.assertEqual(rule._events, {})
        self.assertEqual(rule._tcp_counts, {})
        self.assertEqual(rule._udp_endpoint_counts, {})

    def test_connection_frequency_skips_deque_scan_and_formatting_below_threshold(
        self,
    ) -> None:
        """ConnectionFrequencyRule does not iterate the attempt deque below threshold."""
        from collections import deque

        class _CountingDeque(deque):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.iter_count = 0

            def __iter__(self):
                self.iter_count += 1
                return super().__iter__()

        rule = ConnectionFrequencyRule(max_connections=10, window_seconds=60.0)
        counting_q = _CountingDeque()
        rule._events["192.0.2.99"] = counting_q
        rule._tcp_counts["192.0.2.99"] = 0
        rule._udp_endpoint_counts["192.0.2.99"] = {}

        with patch(
            "netsentry.detection.rules._bounded_sorted_strings",
            wraps=__import__(
                "netsentry.detection.rules", fromlist=["_bounded_sorted_strings"]
            )._bounded_sorted_strings,
        ) as spy_str, patch(
            "netsentry.detection.rules._bounded_sorted_ports",
            wraps=__import__(
                "netsentry.detection.rules", fromlist=["_bounded_sorted_ports"]
            )._bounded_sorted_ports,
        ) as spy_ports:
            for idx in range(9):
                res = rule.evaluate(
                    {
                        "src_ip": "192.0.2.99",
                        "dst_ip": f"198.51.100.{idx + 1}",
                        "protocol": "TCP" if idx % 2 == 0 else "UDP",
                        "dst_port": 1000 + idx,
                        "tcp_flags": {"SYN"},
                    },
                    flow=None,
                    timestamp=500.0 + idx,
                )
                self.assertIsNone(res)

            self.assertEqual(counting_q.iter_count, 0)
            self.assertEqual(spy_str.call_count, 0)
            self.assertEqual(spy_ports.call_count, 0)

            # 10th attempt crosses threshold -> evidence formatting runs once
            res = rule.evaluate(
                {
                    "src_ip": "192.0.2.99",
                    "dst_ip": "198.51.100.10",
                    "protocol": "TCP",
                    "dst_port": 1010,
                    "tcp_flags": {"SYN"},
                },
                flow=None,
                timestamp=510.0,
            )
            self.assertIsNotNone(res)
            self.assertEqual(spy_str.call_count, 2)
            self.assertEqual(spy_ports.call_count, 1)

    def test_beaconing_destination_scope_multicast_policy_and_malformed_handling(
        self,
    ) -> None:
        """BeaconingRule classifies IPv4/IPv6 scopes, ignores multicast by default, and preserves LAN."""
        from netsentry.detection.rules import _classify_destination_scope

        self.assertEqual(_classify_destination_scope("224.0.0.251"), "multicast")
        self.assertEqual(_classify_destination_scope("239.255.255.250"), "multicast")
        self.assertEqual(_classify_destination_scope("ff02::fb"), "multicast")
        self.assertEqual(_classify_destination_scope("169.254.1.10"), "link_local")
        self.assertEqual(_classify_destination_scope("fe80::10"), "link_local")
        self.assertEqual(_classify_destination_scope("10.0.0.53"), "private")
        self.assertEqual(_classify_destination_scope("172.16.0.1"), "private")
        self.assertEqual(_classify_destination_scope("192.168.1.1"), "private")
        self.assertEqual(_classify_destination_scope("fc00::1"), "private")
        self.assertEqual(_classify_destination_scope("fd12:3456::1"), "private")
        self.assertEqual(_classify_destination_scope("127.0.0.1"), "loopback")
        self.assertEqual(_classify_destination_scope("::1"), "loopback")
        self.assertEqual(_classify_destination_scope("0.0.0.0"), "unspecified")
        self.assertEqual(_classify_destination_scope("::"), "unspecified")
        self.assertEqual(_classify_destination_scope("192.0.2.1"), "documentation")
        self.assertEqual(_classify_destination_scope("198.51.100.1"), "documentation")
        self.assertEqual(_classify_destination_scope("203.0.113.55"), "documentation")
        self.assertEqual(_classify_destination_scope("2001:db8::1"), "documentation")
        self.assertEqual(_classify_destination_scope("240.0.0.1"), "reserved")
        self.assertEqual(_classify_destination_scope("100.64.0.1"), "reserved")
        self.assertEqual(_classify_destination_scope("93.184.216.34"), "external")
        self.assertEqual(_classify_destination_scope("2001:4860:4860::8888"), "external")
        for bad in ("not-an-ip", "", None, 123):
            self.assertEqual(_classify_destination_scope(bad), "unknown")

        # Default ignore_multicast=True excludes mDNS (v4/v6) and SSDP while counting telemetry
        rule = BeaconingRule(min_interval_seconds=10.0)
        for i in range(7):
            self.assertIsNone(
                rule.evaluate(
                    {"src_ip": "10.0.0.10", "dst_ip": "224.0.0.251", "protocol": "UDP", "dst_port": 5353},
                    flow=None,
                    timestamp=100.0 + i * 12.0,
                )
            )
            self.assertIsNone(
                rule.evaluate(
                    {"src_ip": "fe80::1", "dst_ip": "ff02::fb", "protocol": "UDP", "dst_port": 5353},
                    flow=None,
                    timestamp=100.0 + i * 12.0,
                )
            )
            self.assertIsNone(
                rule.evaluate(
                    {"src_ip": "10.0.0.11", "dst_ip": "239.255.255.250", "protocol": "UDP", "dst_port": 1900},
                    flow=None,
                    timestamp=100.0 + i * 10.0,
                )
            )
        self.assertEqual(rule.excluded_multicast_count, 21)

        # Private/link-local unicast remains observable with destination_scope in evidence
        for i in range(6):
            res = rule.evaluate(
                {"src_ip": "10.0.0.20", "dst_ip": "10.0.0.10", "protocol": "UDP", "dst_port": 57354},
                flow=None,
                timestamp=500.0 + i * 10.0,
            )
        self.assertIsNotNone(res)
        assert res is not None
        self.assertEqual(res.evidence["destination_scope"], "private")

        # Explicit ignore_multicast=False detects multicast with destination_scope="multicast"
        opt_rule = BeaconingRule(min_interval_seconds=10.0, ignore_multicast=False)
        for i in range(6):
            res_m = opt_rule.evaluate(
                {"src_ip": "10.0.0.10", "dst_ip": "224.0.0.251", "protocol": "UDP", "dst_port": 5353},
                flow=None,
                timestamp=100.0 + i * 12.0,
            )
        self.assertIsNotNone(res_m)
        assert res_m is not None
        self.assertEqual(res_m.evidence["destination_scope"], "multicast")

    def test_beaconing_rejects_contradictory_split_and_alternating_intervals(
        self,
    ) -> None:
        """BeaconingRule rejects 50/50 split and alternating regimes that fool MAD==0."""
        rule = BeaconingRule(min_interval_seconds=10.0)

        # Alternating 10s / 40s intervals -> MAD==0 at obs 6, but 40% diverge -> must NOT trigger
        alt_ts = [100.0, 110.0, 150.0, 160.0, 200.0, 210.0, 250.0]
        for idx, ts in enumerate(alt_ts):
            self.assertIsNone(
                rule.evaluate(
                    {"src_ip": "10.0.0.30", "dst_ip": "198.51.100.1", "protocol": "TCP", "dst_port": 443, "tcp_flags": {"SYN"}},
                    flow=None,
                    timestamp=ts,
                )
            )

        # Abrupt interval shift after a 10-interval 12s prefix: triggers on the 5th
        # 45s interval via the trailing min_observations-1 window (instead of waiting 15+ intervals).
        shift_ts = [1000.0 + 12.0 * i for i in range(11)] + [
            1120.0 + 45.0 * k for k in range(1, 6)
        ]
        shift_45_findings = []
        for ts in shift_ts:
            f = rule.evaluate(
                {"src_ip": "10.0.0.31", "dst_ip": "198.51.100.2", "protocol": "TCP", "dst_port": 443, "tcp_flags": {"SYN"}},
                flow=None,
                timestamp=ts,
            )
            if f is not None and f.evidence["median_interval_seconds"] > 20.0:
                shift_45_findings.append((ts, f.evidence["median_interval_seconds"]))
        self.assertGreaterEqual(len(shift_45_findings), 1)
        self.assertAlmostEqual(shift_45_findings[0][1], 45.0, places=2)

        # Gradual interval drift does not trigger while drifting, then triggers once stable
        drift_intervals = [15.0, 19.0, 25.0, 33.0, 42.0, 50.0]
        t_cur = 3000.0
        self.assertIsNone(
            rule.evaluate(
                {"src_ip": "10.0.0.32", "dst_ip": "198.51.100.3", "protocol": "TCP", "dst_port": 443, "tcp_flags": {"SYN"}},
                flow=None,
                timestamp=t_cur,
            )
        )
        for iv in drift_intervals:
            t_cur += iv
            self.assertIsNone(
                rule.evaluate(
                    {"src_ip": "10.0.0.32", "dst_ip": "198.51.100.3", "protocol": "TCP", "dst_port": 443, "tcp_flags": {"SYN"}},
                    flow=None,
                    timestamp=t_cur,
                )
            )
        # Stabilize at 50s for 4 more intervals (5 total at 50s) -> triggers on 50.0s
        drift_stable = []
        for _ in range(4):
            t_cur += 50.0
            f = rule.evaluate(
                {"src_ip": "10.0.0.32", "dst_ip": "198.51.100.3", "protocol": "TCP", "dst_port": 443, "tcp_flags": {"SYN"}},
                flow=None,
                timestamp=t_cur,
            )
            if f is not None:
                drift_stable.append(f.evidence["median_interval_seconds"])
        self.assertGreaterEqual(len(drift_stable), 1)
        self.assertAlmostEqual(drift_stable[-1], 50.0, places=2)

    def test_beaconing_steady_state_consolidation_and_pattern_change_realert(
        self,
    ) -> None:
        """steady_state_cooldown_seconds consolidates unchanged repeats but alerts on period shift."""
        rule = BeaconingRule(
            min_interval_seconds=10.0,
            max_history=8,
            max_tracked_keys=2,
            steady_state_cooldown_seconds=300.0,
        )
        # First stable 15s beacon triggers at obs 6 (t=1075), suppressed at obs 7..9 (t=1090..1120)
        emitted = []
        for i in range(9):
            f = rule.evaluate(
                {"src_ip": "10.0.0.40", "dst_ip": "198.51.100.10", "protocol": "UDP", "dst_port": 8443},
                flow=None,
                timestamp=1000.0 + i * 15.0,
            )
            if f is not None:
                emitted.append(f)
        self.assertEqual(len(emitted), 1)

        # Re-alerts after steady_state_cooldown_seconds=300.0 expires (or if period changes)
        # Simulate new 45s regime (8 intervals = 360s): triggers on material period shift
        for k in range(1, 9):
            f = rule.evaluate(
                {"src_ip": "10.0.0.40", "dst_ip": "198.51.100.10", "protocol": "UDP", "dst_port": 8443},
                flow=None,
                timestamp=1120.0 + k * 45.0,
            )
            if f is not None:
                emitted.append(f)
        self.assertGreaterEqual(len(emitted), 2)
        self.assertAlmostEqual(emitted[-1].evidence["median_interval_seconds"], 45.0, places=2)

        # Bounded state + reset
        for j in range(3):
            rule.evaluate(
                {"src_ip": f"10.0.0.{50 + j}", "dst_ip": "198.51.100.11", "protocol": "UDP", "dst_port": 8443},
                flow=None,
                timestamp=2000.0 + j,
            )
        self.assertLessEqual(len(rule._events), 2)
        self.assertLessEqual(len(rule._last_alert_state), 2)
        rule.reset()
        self.assertEqual(rule._events, {})
        self.assertEqual(rule._last_alert_state, {})
        self.assertEqual(rule.excluded_multicast_count, 0)

    def test_traffic_volume_direction_roles_scopes_and_rearming_evidence(
        self,
    ) -> None:
        """TrafficVolumeRule records source_scope, direction_role, flow asymmetry, and unknown fallback."""
        rule = TrafficVolumeRule(max_packets=5, max_bytes=2000, window_seconds=10.0)
        engine = RuleEngine(rules=[rule], alert_manager=AlertManager(cooldown_seconds=0.0))

        # 1. Local outbound initiator burst + rearm below thresholds
        for idx in range(5):
            engine.process_packet(
                {
                    "timestamp": 100.0 + idx * 0.1,
                    "src_ip": "10.0.0.10",
                    "dst_ip": "93.184.216.34",
                    "protocol": "TCP",
                    "src_port": 51000,
                    "dst_port": 443,
                    "length": 100,
                    "tcp_flags": "A",
                }
            )
        # Subsequent packet in same active episode stays suppressed (edge-triggered)
        res_dup = engine.process_packet(
            {
                "timestamp": 100.6,
                "src_ip": "10.0.0.10",
                "dst_ip": "93.184.216.34",
                "protocol": "TCP",
                "src_port": 51000,
                "dst_port": 443,
                "length": 100,
                "tcp_flags": "A",
            }
        )
        self.assertEqual(len(res_dup.alerts_created), 0)

        # 2. Inbound responder reply burst after 1 client SYN
        engine.process_packet(
            {
                "timestamp": 200.0,
                "src_ip": "10.0.0.11",
                "dst_ip": "93.184.216.35",
                "protocol": "TCP",
                "src_port": 52000,
                "dst_port": 443,
                "length": 64,
                "tcp_flags": "S",
            }
        )
        for idx in range(5):
            engine.process_packet(
                {
                    "timestamp": 200.1 + idx * 0.1,
                    "src_ip": "93.184.216.35",
                    "dst_ip": "10.0.0.11",
                    "protocol": "TCP",
                    "src_port": 443,
                    "dst_port": 52000,
                    "length": 600,
                    "tcp_flags": "A",
                }
            )

        # 3. Remote-initiated unsolicited inbound flood
        for idx in range(5):
            engine.process_packet(
                {
                    "timestamp": 300.0 + idx * 0.05,
                    "src_ip": "93.184.216.36",
                    "dst_ip": "10.0.0.12",
                    "protocol": "UDP",
                    "src_port": 53,
                    "dst_port": 40000 + idx,
                    "length": 500,
                }
            )

        alerts = {a.source_ip: a for a in engine.alert_manager.get_alerts()}
        self.assertEqual(alerts["10.0.0.10"].evidence["direction"], "flow_initiator")
        self.assertEqual(alerts["10.0.0.10"].evidence["direction_role"], "initiator_originated")
        self.assertEqual(alerts["10.0.0.10"].evidence["source_scope"], "private")
        self.assertEqual(alerts["10.0.0.10"].evidence["flow_forward_packets"], 5)
        self.assertEqual(alerts["10.0.0.10"].evidence["flow_reverse_packets"], 0)

        self.assertEqual(alerts["93.184.216.35"].evidence["direction"], "flow_responder")
        self.assertEqual(alerts["93.184.216.35"].evidence["direction_role"], "responder_reply")
        self.assertEqual(alerts["93.184.216.35"].evidence["source_scope"], "external")
        self.assertEqual(alerts["93.184.216.35"].evidence["flow_forward_packets"], 1)
        self.assertEqual(alerts["93.184.216.35"].evidence["flow_reverse_packets"], 4)

        self.assertEqual(alerts["93.184.216.36"].evidence["direction"], "flow_initiator")
        self.assertEqual(alerts["93.184.216.36"].evidence["direction_role"], "initiator_originated")
        self.assertEqual(alerts["93.184.216.36"].evidence["source_scope"], "external")

        # 4. Direct evaluate() with flow=None produces direction="unknown" and direction_role="unknown"
        direct_rule = TrafficVolumeRule(max_packets=3, max_bytes=10_000, window_seconds=10.0)
        for idx in range(3):
            finding = direct_rule.evaluate(
                {"src_ip": "192.0.2.77", "dst_ip": "10.0.0.1", "protocol": "UDP", "length": 100},
                flow=None,
                timestamp=400.0 + idx * 0.1,
            )
        self.assertIsNotNone(finding)
        assert finding is not None
        self.assertEqual(finding.evidence["direction"], "unknown")
        self.assertEqual(finding.evidence["direction_role"], "unknown")
        self.assertEqual(finding.evidence["source_scope"], "documentation")
        self.assertNotIn("flow_forward_packets", finding.evidence)

    def test_syn_scan_handshake_outcome_evidence_and_incomplete_capture_limits(
        self,
    ) -> None:
        """SynScanRule classifies completed, unanswered, RST, and incomplete/ambiguous flows."""
        syn_rule = SynScanRule(
            syn_threshold=6,
            min_distinct_ports=5,
            min_distinct_ips=5,
            window_seconds=10.0,
        )
        engine = RuleEngine(rules=[syn_rule], alert_manager=AlertManager(cooldown_seconds=0.0))

        # Flows 0..1: completed 3-way handshakes (S -> SA -> A)
        for idx in range(2):
            ts = 100.0 + idx * 0.2
            dst = f"93.184.216.{10 + idx}"
            engine.process_packet({"timestamp": ts, "src_ip": "10.0.0.10", "dst_ip": dst, "protocol": "TCP", "src_port": 40000 + idx, "dst_port": 443, "length": 60, "tcp_flags": "S"})
            engine.process_packet({"timestamp": ts + 0.02, "src_ip": dst, "dst_ip": "10.0.0.10", "protocol": "TCP", "src_port": 443, "dst_port": 40000 + idx, "length": 60, "tcp_flags": "SA"})
            engine.process_packet({"timestamp": ts + 0.04, "src_ip": "10.0.0.10", "dst_ip": dst, "protocol": "TCP", "src_port": 40000 + idx, "dst_port": 443, "length": 52, "tcp_flags": "A"})

        # Flow 2: RST-rejected (S -> RA)
        engine.process_packet({"timestamp": 100.4, "src_ip": "10.0.0.10", "dst_ip": "93.184.216.12", "protocol": "TCP", "src_port": 40002, "dst_port": 22, "length": 60, "tcp_flags": "S"})
        engine.process_packet({"timestamp": 100.42, "src_ip": "93.184.216.12", "dst_ip": "10.0.0.10", "protocol": "TCP", "src_port": 22, "dst_port": 40002, "length": 60, "tcp_flags": "RA"})

        # Flow 3: Reverse ACK without SYN+ACK (incomplete capture; must NOT count as completed)
        engine.process_packet({"timestamp": 100.6, "src_ip": "10.0.0.10", "dst_ip": "93.184.216.13", "protocol": "TCP", "src_port": 40003, "dst_port": 80, "length": 60, "tcp_flags": "S"})
        engine.process_packet({"timestamp": 100.62, "src_ip": "93.184.216.13", "dst_ip": "10.0.0.10", "protocol": "TCP", "src_port": 80, "dst_port": 40003, "length": 52, "tcp_flags": "A"})

        # Flows 4..5: unanswered SYNs (6th SYN triggers horizontal alert)
        res = None
        for idx in (4, 5):
            res = engine.process_packet({"timestamp": 100.8 + idx * 0.1, "src_ip": "10.0.0.10", "dst_ip": f"93.184.216.{10 + idx}", "protocol": "TCP", "src_port": 40000 + idx, "dst_port": 443, "length": 60, "tcp_flags": "S"})

        assert res is not None
        self.assertEqual(len(res.alerts_created), 1)
        ev = res.alerts_created[0].evidence
        self.assertEqual(ev["scan_type"], "horizontal")
        self.assertEqual(
            ev["handshake_outcomes"],
            {
                "completed": 2,
                "unanswered": 2,
                "rejected_rst": 1,
                "incomplete_ambiguous": 1,
            },
        )

        # Direct evaluate() with flow=None classifies all attempts as incomplete_ambiguous
        direct_syn = SynScanRule(syn_threshold=5, min_distinct_ports=5, min_distinct_ips=5)
        finding = None
        for idx in range(5):
            finding = direct_syn.evaluate(
                {"src_ip": "10.0.0.20", "dst_ip": "93.184.216.50", "protocol": "TCP", "dst_port": 100 + idx, "tcp_flags": {"SYN"}},
                flow=None,
                timestamp=200.0 + idx * 0.1,
            )
        self.assertIsNotNone(finding)
        assert finding is not None
        self.assertEqual(finding.evidence["scan_type"], "vertical")
        self.assertEqual(
            finding.evidence["handshake_outcomes"],
            {"completed": 0, "unanswered": 0, "rejected_rst": 0, "incomplete_ambiguous": 5},
        )

    def test_traffic_volume_established_tcp_responder_exclusion_and_boundaries(
        self,
    ) -> None:
        """Opt-in ignore_established_tcp_responder excludes verified TCP responder downloads without weakening flood detection."""
        # Invalid non-bool config rejected
        with self.assertRaises(ValueError):
            TrafficVolumeRule(ignore_established_tcp_responder="yes")  # type: ignore[arg-type]

        def _send_completed_download(engine: RuleEngine, *, ts: float, sport: int, server_ip: str = "198.51.100.10") -> list:
            alerts = []
            for pkt in (
                {"timestamp": ts, "src_ip": "10.0.0.10", "dst_ip": server_ip, "protocol": "TCP", "src_port": sport, "dst_port": 443, "length": 60, "tcp_flags": "S"},
                {"timestamp": ts + 0.01, "src_ip": server_ip, "dst_ip": "10.0.0.10", "protocol": "TCP", "src_port": 443, "dst_port": sport, "length": 60, "tcp_flags": "SA"},
                {"timestamp": ts + 0.02, "src_ip": "10.0.0.10", "dst_ip": server_ip, "protocol": "TCP", "src_port": sport, "dst_port": 443, "length": 52, "tcp_flags": "A"},
            ):
                alerts.extend(engine.process_packet(pkt).alerts_created)
            for idx in range(6):
                res = engine.process_packet(
                    {
                        "timestamp": ts + 0.05 + idx * 0.01,
                        "src_ip": server_ip,
                        "dst_ip": "10.0.0.10",
                        "protocol": "TCP",
                        "src_port": 443,
                        "dst_port": sport,
                        "length": 1500,
                        "tcp_flags": "PA",
                    }
                )
                alerts.extend(res.alerts_created)
            return alerts

        # 1 & 2: Legacy disabled (default=False) triggers; opt-in enabled excludes
        legacy_rule = TrafficVolumeRule(max_packets=5, max_bytes=3000, window_seconds=10.0)
        self.assertFalse(legacy_rule.ignore_established_tcp_responder)
        legacy_engine = RuleEngine(rules=[legacy_rule], alert_manager=AlertManager(cooldown_seconds=0.0))
        legacy_alerts = _send_completed_download(legacy_engine, ts=100.0, sport=50001)
        self.assertEqual(len(legacy_alerts), 1)
        self.assertEqual(legacy_alerts[0].evidence["direction_role"], "responder_reply")
        self.assertTrue(legacy_alerts[0].evidence["flow_handshake_established"])
        self.assertEqual(legacy_alerts[0].evidence["excluded_responder_packets"], 0)
        self.assertIsNone(legacy_alerts[0].evidence["responder_exclusion_reason"])

        opt_rule = TrafficVolumeRule(
            max_packets=5,
            max_bytes=3000,
            window_seconds=10.0,
            ignore_established_tcp_responder=True,
        )
        opt_engine = RuleEngine(rules=[opt_rule], alert_manager=AlertManager(cooldown_seconds=0.0))
        opt_alerts = _send_completed_download(opt_engine, ts=100.0, sport=50002)
        self.assertEqual(opt_alerts, [])
        self.assertEqual(opt_rule.excluded_responder_packets, 6)
        self.assertEqual(opt_rule.excluded_responder_bytes, 9000)
        # FlowTracker still accounts for all 9 packets of the flow
        tracked_flow = opt_engine.flow_tracker.get_active_flows()[0]
        self.assertEqual(tracked_flow.total_packets, 9)
        self.assertEqual(tracked_flow.reverse_packets, 7)

        # 3: Large initiator-direction outbound transfer still detected
        out_alerts = []
        for idx in range(5):
            out_alerts.extend(
                opt_engine.process_packet(
                    {
                        "timestamp": 120.0 + idx * 0.01,
                        "src_ip": "10.0.0.10",
                        "dst_ip": "198.51.100.20",
                        "protocol": "TCP",
                        "src_port": 50003,
                        "dst_port": 443,
                        "length": 1000,
                        "tcp_flags": "PA",
                    }
                ).alerts_created
            )
        self.assertEqual(len(out_alerts), 1)
        self.assertEqual(out_alerts[0].evidence["direction_role"], "initiator_originated")
        self.assertEqual(out_alerts[0].evidence["responder_exclusion_reason"], "established_tcp_responder")

        # 4: Remote-initiated unsolicited inbound TCP flood still detected
        in_alerts = []
        for idx in range(5):
            in_alerts.extend(
                opt_engine.process_packet(
                    {
                        "timestamp": 140.0 + idx * 0.01,
                        "src_ip": "203.0.113.50",
                        "dst_ip": "10.0.0.10",
                        "protocol": "TCP",
                        "src_port": 60000 + idx,
                        "dst_port": 80,
                        "length": 800,
                        "tcp_flags": "S",
                    }
                ).alerts_created
            )
        self.assertEqual(len(in_alerts), 1)
        self.assertEqual(in_alerts[0].evidence["direction_role"], "initiator_originated")
        self.assertFalse(in_alerts[0].evidence["flow_handshake_established"])

        # 5: TCP responder traffic without completed handshake (missing forward ACK) still detected
        opt_engine.process_packet({"timestamp": 160.0, "src_ip": "10.0.0.10", "dst_ip": "198.51.100.30", "protocol": "TCP", "src_port": 50004, "dst_port": 443, "length": 60, "tcp_flags": "S"})
        opt_engine.process_packet({"timestamp": 160.01, "src_ip": "198.51.100.30", "dst_ip": "10.0.0.10", "protocol": "TCP", "src_port": 443, "dst_port": 50004, "length": 60, "tcp_flags": "SA"})
        no_ack_alerts = []
        for idx in range(5):
            no_ack_alerts.extend(
                opt_engine.process_packet(
                    {
                        "timestamp": 160.05 + idx * 0.01,
                        "src_ip": "198.51.100.30",
                        "dst_ip": "10.0.0.10",
                        "protocol": "TCP",
                        "src_port": 443,
                        "dst_port": 50004,
                        "length": 1000,
                        "tcp_flags": "PA",
                    }
                ).alerts_created
            )
        self.assertEqual(len(no_ack_alerts), 1)
        self.assertEqual(no_ack_alerts[0].evidence["direction_role"], "responder_reply")
        self.assertFalse(no_ack_alerts[0].evidence["flow_handshake_established"])

        # 6: TCP flow with RST is NOT excluded (rst_count > 0 invalidates established policy)
        for pkt in (
            {"timestamp": 180.0, "src_ip": "10.0.0.10", "dst_ip": "198.51.100.40", "protocol": "TCP", "src_port": 50005, "dst_port": 443, "length": 60, "tcp_flags": "S"},
            {"timestamp": 180.01, "src_ip": "198.51.100.40", "dst_ip": "10.0.0.10", "protocol": "TCP", "src_port": 443, "dst_port": 50005, "length": 60, "tcp_flags": "SA"},
            {"timestamp": 180.02, "src_ip": "10.0.0.10", "dst_ip": "198.51.100.40", "protocol": "TCP", "src_port": 50005, "dst_port": 443, "length": 52, "tcp_flags": "A"},
            {"timestamp": 180.03, "src_ip": "198.51.100.40", "dst_ip": "10.0.0.10", "protocol": "TCP", "src_port": 443, "dst_port": 50005, "length": 52, "tcp_flags": "R"},
        ):
            opt_engine.process_packet(pkt)
        rst_alerts = []
        for idx in range(5):
            rst_alerts.extend(
                opt_engine.process_packet(
                    {
                        "timestamp": 180.05 + idx * 0.01,
                        "src_ip": "198.51.100.40",
                        "dst_ip": "10.0.0.10",
                        "protocol": "TCP",
                        "src_port": 443,
                        "dst_port": 50005,
                        "length": 1000,
                        "tcp_flags": "PA",
                    }
                ).alerts_created
            )
        self.assertEqual(len(rst_alerts), 1)
        self.assertFalse(rst_alerts[0].evidence["flow_handshake_established"])

        # 7: UDP and ICMP responder/initiator volume unchanged
        opt_engine.process_packet({"timestamp": 200.0, "src_ip": "10.0.0.10", "dst_ip": "198.51.100.50", "protocol": "UDP", "src_port": 50006, "dst_port": 53, "length": 80})
        udp_alerts = []
        for idx in range(5):
            udp_alerts.extend(
                opt_engine.process_packet(
                    {"timestamp": 200.05 + idx * 0.01, "src_ip": "198.51.100.50", "dst_ip": "10.0.0.10", "protocol": "UDP", "src_port": 53, "dst_port": 50006, "length": 1000}
                ).alerts_created
            )
        self.assertEqual(len(udp_alerts), 1)
        icmp_alerts = []
        for idx in range(5):
            icmp_alerts.extend(
                opt_engine.process_packet(
                    {"timestamp": 220.0 + idx * 0.01, "src_ip": "198.51.100.60", "dst_ip": "10.0.0.10", "protocol": "ICMP", "length": 1000}
                ).alerts_created
            )
        self.assertEqual(len(icmp_alerts), 1)

        # 8, 9, 10, 11: Independent flows from same server & sliding-window integrity
        # Established download from 198.51.100.10 (sport 50010) excluded, then unestablished burst from same IP triggers cleanly
        self.assertEqual(_send_completed_download(opt_engine, ts=240.0, sport=50010, server_ip="198.51.100.10"), [])
        spike_alerts = []
        for idx in range(5):
            spike_alerts.extend(
                opt_engine.process_packet(
                    {
                        "timestamp": 255.0 + idx * 0.01,
                        "src_ip": "198.51.100.10",
                        "dst_ip": "10.0.0.10",
                        "protocol": "TCP",
                        "src_port": 9000 + idx,
                        "dst_port": 80,
                        "length": 1000,
                        "tcp_flags": "S",
                    }
                ).alerts_created
            )
        self.assertEqual(len(spike_alerts), 1)
        self.assertEqual(spike_alerts[0].evidence["packet_count"], 3)
        self.assertEqual(spike_alerts[0].evidence["byte_count"], 3000)

        opt_rule.reset()
        self.assertEqual(opt_rule.excluded_responder_packets, 0)
        self.assertEqual(opt_rule.excluded_responder_bytes, 0)

    def test_beaconing_icmpv6_ndp_opt_in_exclusion_and_default_preservation(self) -> None:
        """Fix C: Opt-in ignore_benign_icmpv6_ndp excludes ICMPv6 133-136 only, preserving 128/IPv4/default."""
        # 1. Default (disabled) still detects periodic ICMPv6 NDP (type 135) and records icmp_type
        default_rule = BeaconingRule(min_observations=6, min_interval_seconds=10.0)
        default_engine = RuleEngine(rules=[default_rule])
        default_alerts = []
        for idx in range(6):
            default_alerts.extend(
                default_engine.process_packet(
                    {
                        "timestamp": 100.0 + idx * 15.0,
                        "src_ip": "fe80::1",
                        "dst_ip": "fe80::2",
                        "protocol": "ICMP",
                        "length": 72,
                        "icmp_type": 135,
                        "icmp_code": 0,
                    }
                ).alerts_created
            )
        self.assertEqual(len(default_alerts), 1)
        self.assertEqual(default_alerts[0].evidence["icmp_type"], 135)
        self.assertEqual(default_alerts[0].evidence["icmp_code"], 0)
        self.assertEqual(default_rule.excluded_icmpv6_ndp_count, 0)

        # 2. Opt-in enabled excludes types 133, 134, 135, 136 over IPv6
        opt_rule = BeaconingRule(
            min_observations=6,
            min_interval_seconds=10.0,
            ignore_benign_icmpv6_ndp=True,
        )
        opt_engine = RuleEngine(rules=[opt_rule])
        for ndp_type in (133, 134, 135, 136):
            for idx in range(6):
                res = opt_engine.process_packet(
                    {
                        "timestamp": 1000.0 + ndp_type * 200.0 + idx * 15.0,
                        "src_ip": "fe80::1",
                        "dst_ip": f"fe80::{ndp_type}",
                        "protocol": "ICMP",
                        "length": 72,
                        "icmp_type": ndp_type,
                        "icmp_code": 0,
                    }
                )
                self.assertEqual(res.alerts_created, [])
        self.assertEqual(opt_rule.excluded_icmpv6_ndp_count, 24)

        # 3. ICMPv6 Echo Request (128), IPv4 ICMP (8), and missing icmp_type (None) still trigger
        for case_idx, (src, dst, itype) in enumerate(
            [
                ("fe80::1", "fe80::99", 128),
                ("192.168.1.10", "192.168.1.1", 8),
                ("fe80::1", "fe80::98", None),
            ]
        ):
            alerts = []
            for idx in range(6):
                alerts.extend(
                    opt_engine.process_packet(
                        {
                            "timestamp": 5000.0 + case_idx * 500.0 + idx * 15.0,
                            "src_ip": src,
                            "dst_ip": dst,
                            "protocol": "ICMP",
                            "length": 72,
                            "icmp_type": itype,
                            "icmp_code": 0 if itype is not None else None,
                        }
                    ).alerts_created
                )
            self.assertEqual(len(alerts), 1, f"Expected alert for {(src, dst, itype)}")

        opt_rule.reset()
        self.assertEqual(opt_rule.excluded_icmpv6_ndp_count, 0)

    def test_ml_flow_eligibility_consistent_across_all_finalization_paths(self) -> None:
        """M20 Batch 2A: idle_expiry, eof_flush, and shutdown_flush share identical ML eligibility."""
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        from netsentry.features.flow_tracker import FlowTracker
        from netsentry.ml.ml_detector import MLDetector
        from tests.test_ml_detector import _StubProbabilityModel, _write_test_bundle

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            bundle = _write_test_bundle(Path(d) / "m.joblib", _StubProbabilityModel(0.9), threshold=0.5)

            def _build_cases(base_ts: float) -> list[tuple[str, list[dict[str, object]], bool, str | None]]:
                return [
                    ("1pkt_udp", [{"timestamp": base_ts, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 40000, "dst_port": 53, "protocol": "UDP", "length": 64}], False, "insufficient_packets"),
                    ("2pkt_0dur_udp", [
                        {"timestamp": base_ts, "src_ip": "10.0.0.3", "dst_ip": "10.0.0.4", "src_port": 40001, "dst_port": 53, "protocol": "UDP", "length": 64},
                        {"timestamp": base_ts, "src_ip": "10.0.0.4", "dst_ip": "10.0.0.3", "src_port": 53, "dst_port": 40001, "protocol": "UDP", "length": 64},
                    ], False, "non_positive_duration"),
                    ("valid_udp", [
                        {"timestamp": base_ts, "src_ip": "10.0.0.5", "dst_ip": "10.0.0.6", "src_port": 40002, "dst_port": 53, "protocol": "UDP", "length": 64, "ip_length": 50},
                        {"timestamp": base_ts + 0.5, "src_ip": "10.0.0.6", "dst_ip": "10.0.0.5", "src_port": 53, "dst_port": 40002, "protocol": "UDP", "length": 64, "ip_length": 50},
                    ], True, None),
                    ("1pkt_tcp", [{"timestamp": base_ts, "src_ip": "10.0.0.7", "dst_ip": "10.0.0.8", "src_port": 40003, "dst_port": 80, "protocol": "TCP", "length": 60, "ip_length": 46, "tcp_flags": "S"}], False, "insufficient_packets"),
                    ("midstream_tcp", [
                        {"timestamp": base_ts, "src_ip": "10.0.0.9", "dst_ip": "10.0.0.10", "src_port": 40004, "dst_port": 80, "protocol": "TCP", "length": 60, "ip_length": 46, "tcp_flags": "PA"},
                        {"timestamp": base_ts + 0.5, "src_ip": "10.0.0.10", "dst_ip": "10.0.0.9", "src_port": 80, "dst_port": 40004, "protocol": "TCP", "length": 60, "ip_length": 46, "tcp_flags": "A"},
                    ], False, "tcp_midstream_no_forward_syn"),
                    ("valid_tcp_syn_ack", [
                        {"timestamp": base_ts, "src_ip": "10.0.0.11", "dst_ip": "10.0.0.12", "src_port": 40005, "dst_port": 443, "protocol": "TCP", "length": 60, "ip_length": 46, "tcp_flags": "S"},
                        {"timestamp": base_ts + 0.2, "src_ip": "10.0.0.12", "dst_ip": "10.0.0.11", "src_port": 443, "dst_port": 40005, "protocol": "TCP", "length": 60, "ip_length": 46, "tcp_flags": "SA"},
                        {"timestamp": base_ts + 0.4, "src_ip": "10.0.0.11", "dst_ip": "10.0.0.12", "src_port": 40005, "dst_port": 443, "protocol": "TCP", "length": 60, "ip_length": 46, "tcp_flags": "A"},
                    ], True, None),
                ]

            for reason in ("idle_expiry", "eof_flush", "shutdown_flush"):
                for name, pkts, expected_eligible, expected_excl in _build_cases(1000.0):
                    det = MLDetector(bundle_path=bundle, min_flow_packets=1)
                    eng = RuleEngine(rules=[], ml_detector=det, ml_enabled=True, flow_tracker=FlowTracker(idle_timeout=10.0))
                    with patch.object(det, "predict_flow", wraps=det.predict_flow) as spy_pred:
                        for p in pkts:
                            eng.process_packet(p)
                        if reason == "idle_expiry":
                            res = eng.flush_ml_flows(current_time=1020.0, expire_active=False, finalization_reason="idle_expiry")
                        else:
                            res = eng.flush_ml_flows(expire_active=True, finalization_reason=reason)
                        if expected_eligible:
                            self.assertEqual(spy_pred.call_count, 1, f"{reason}/{name}")
                            self.assertEqual(len(res.alerts_created), 1, f"{reason}/{name}")
                            self.assertEqual(res.alerts_created[0].evidence["finalization_reason"], reason)
                            self.assertTrue(eng.host_baseline_tracker.is_quarantined(pkts[0]["src_ip"], current_time=pkts[-1]["timestamp"]))
                            # Repeated finalization does not duplicate scoring
                            repeat = eng.flush_ml_flows(expire_active=True, finalization_reason=reason)
                            self.assertEqual(spy_pred.call_count, 1)
                            self.assertEqual(repeat.ml_results, [])
                        else:
                            self.assertEqual(spy_pred.call_count, 0, f"{reason}/{name}")
                            self.assertEqual(res.alerts_created, [], f"{reason}/{name}")
                            self.assertEqual(eng.ml_exclusions.get(expected_excl, 0), 1, f"{reason}/{name}")
                            self.assertFalse(eng.host_baseline_tracker.is_quarantined(pkts[0]["src_ip"], current_time=pkts[-1]["timestamp"]))


if __name__ == "__main__":
    unittest.main()
