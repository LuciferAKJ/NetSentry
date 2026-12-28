"""Unit tests for netsentry.features.flow_tracker."""

import unittest

from netsentry.features.flow_tracker import FlowTracker


class TestFlowTracker(unittest.TestCase):
    """Tests bidirectional flow grouping, counters, expiration, and validation."""

    def test_forward_and_reverse_packets_merge_into_same_flow(self) -> None:
        """Traffic in both directions between two endpoints shares one flow."""
        tracker = FlowTracker(idle_timeout=60.0)

        fwd = {
            "timestamp": 1000.0,
            "src_ip": "192.168.1.70",
            "dst_ip": "93.184.216.34",
            "protocol": "TCP",
            "src_port": 54321,
            "dst_port": 443,
            "length": 60,
            "tcp_flags": "S",
        }
        rev = {
            "timestamp": 1001.5,
            "src_ip": "93.184.216.34",
            "dst_ip": "192.168.1.70",
            "protocol": "TCP",
            "src_port": 443,
            "dst_port": 54321,
            "length": 140,
            "tcp_flags": "SA",
        }

        flow_a = tracker.process_packet(fwd, current_time=1000.0)
        flow_b = tracker.process_packet(rev, current_time=1001.5)

        self.assertIsNotNone(flow_a)
        self.assertIs(flow_a, flow_b)
        self.assertEqual(tracker.active_flow_count, 1)
        assert flow_b is not None
        self.assertEqual(flow_b.total_packets, 2)
        self.assertEqual(flow_b.total_bytes, 200)
        self.assertEqual(flow_b.forward_packets, 1)
        self.assertEqual(flow_b.forward_bytes, 60)
        self.assertEqual(flow_b.reverse_packets, 1)
        self.assertEqual(flow_b.reverse_bytes, 140)
        self.assertAlmostEqual(flow_b.duration, 1.5)

    def test_different_ports_create_different_flows(self) -> None:
        """Packets with different ports belong to separate flows."""
        tracker = FlowTracker()
        pkt1 = {
            "timestamp": 100.0,
            "src_ip": "192.168.1.70",
            "dst_ip": "93.184.216.34",
            "protocol": "TCP",
            "src_port": 50001,
            "dst_port": 443,
            "length": 64,
        }
        pkt2 = {
            "timestamp": 101.0,
            "src_ip": "192.168.1.70",
            "dst_ip": "93.184.216.34",
            "protocol": "TCP",
            "src_port": 50002,
            "dst_port": 443,
            "length": 64,
        }
        tracker.process_packet(pkt1, current_time=100.0)
        tracker.process_packet(pkt2, current_time=101.0)
        self.assertEqual(tracker.active_flow_count, 2)

    def test_different_protocols_create_different_flows(self) -> None:
        """TCP and UDP packets on the same endpoints/ports create separate flows."""
        tracker = FlowTracker()
        tcp_pkt = {
            "timestamp": 100.0,
            "src_ip": "192.168.1.70",
            "dst_ip": "8.8.8.8",
            "protocol": "TCP",
            "src_port": 55555,
            "dst_port": 53,
            "length": 60,
        }
        udp_pkt = {
            "timestamp": 101.0,
            "src_ip": "192.168.1.70",
            "dst_ip": "8.8.8.8",
            "protocol": "UDP",
            "src_port": 55555,
            "dst_port": 53,
            "length": 60,
        }
        tracker.process_packet(tcp_pkt, current_time=100.0)
        tracker.process_packet(udp_pkt, current_time=101.0)
        self.assertEqual(tracker.active_flow_count, 2)

    def test_icmp_packets_without_ports_supported(self) -> None:
        """ICMP packets with None ports group into bidirectional flows."""
        tracker = FlowTracker()
        req = {
            "timestamp": "2026-12-03 20:00:00.000",
            "src_ip": "192.168.1.70",
            "dst_ip": "8.8.8.8",
            "protocol": "ICMP",
            "src_port": None,
            "dst_port": None,
            "length": 74,
        }
        rep = {
            "timestamp": "2026-12-03 20:00:00.500",
            "src_ip": "8.8.8.8",
            "dst_ip": "192.168.1.70",
            "protocol": "ICMP",
            "src_port": None,
            "dst_port": None,
            "length": 74,
        }
        flow = tracker.process_packet(req)
        tracker.process_packet(rep)
        self.assertEqual(tracker.active_flow_count, 1)
        assert flow is not None
        self.assertEqual(flow.forward_packets, 1)
        self.assertEqual(flow.reverse_packets, 1)
        self.assertEqual(flow.total_bytes, 148)

    def test_idle_flow_expiration(self) -> None:
        """Flows idle longer than idle_timeout move to completed flows."""
        tracker = FlowTracker(idle_timeout=10.0)
        pkt = {
            "timestamp": 100.0,
            "src_ip": "192.168.1.70",
            "dst_ip": "1.1.1.1",
            "protocol": "UDP",
            "src_port": 40000,
            "dst_port": 53,
            "length": 80,
        }
        tracker.process_packet(pkt, current_time=100.0)
        self.assertEqual(tracker.active_flow_count, 1)
        self.assertEqual(tracker.completed_flow_count, 0)

        expired_early = tracker.expire_idle_flows(current_time=105.0)
        self.assertEqual(expired_early, [])
        self.assertEqual(tracker.active_flow_count, 1)

        expired = tracker.expire_idle_flows(current_time=110.0)
        self.assertEqual(len(expired), 1)
        self.assertEqual(tracker.active_flow_count, 0)
        self.assertEqual(tracker.completed_flow_count, 1)

    def test_invalid_metadata_rejected_safely(self) -> None:
        """Invalid metadata inputs return None and do not alter active flows."""
        tracker = FlowTracker()
        invalid_records = [
            None,
            "bad",
            {},
            {"src_ip": "", "dst_ip": "1.1.1.1", "protocol": "TCP", "length": 50},
            {"src_ip": "1.1.1.1", "dst_ip": "2.2.2.2", "protocol": "TCP", "length": -1},
            {"src_ip": "1.1.1.1", "dst_ip": "2.2.2.2", "protocol": "TCP", "length": True},
            {"src_ip": "1.1.1.1", "dst_ip": "2.2.2.2", "protocol": "TCP", "length": 60, "src_port": 70000},
            {"src_ip": "1.1.1.1", "dst_ip": "2.2.2.2", "protocol": "TCP", "length": 60, "timestamp": "bad-ts"},
        ]
        for bad in invalid_records:
            with self.subTest(bad=bad):
                self.assertIsNone(tracker.process_packet(bad))
        self.assertEqual(tracker.active_flow_count, 0)

    def test_bounded_memory_eviction(self) -> None:
        """Exceeding max_active_flows evicts the oldest active flow safely."""
        tracker = FlowTracker(
            idle_timeout=60.0, max_active_flows=2, max_completed_flows=2
        )
        for idx in range(3):
            tracker.process_packet(
                {
                    "timestamp": float(100 + idx),
                    "src_ip": "192.168.1.70",
                    "dst_ip": f"10.0.0.{idx + 1}",
                    "protocol": "TCP",
                    "src_port": 5000 + idx,
                    "dst_port": 80,
                    "length": 64,
                },
                current_time=float(100 + idx),
            )
        self.assertEqual(tracker.active_flow_count, 2)
        self.assertEqual(tracker.completed_flow_count, 1)

    def test_ipv6_bidirectional_flow_and_canonicalization(self) -> None:
        """Equivalent IPv6 addresses in both directions merge into one flow."""
        tracker = FlowTracker()
        fwd = {
            "timestamp": 100.0,
            "src_ip": "2001:0db8:0000:0000::1",
            "dst_ip": "2001:db8::2",
            "protocol": "TCP",
            "src_port": 50000,
            "dst_port": 443,
            "length": 80,
        }
        rev = {
            "timestamp": 102.0,
            "src_ip": "2001:db8::2",
            "dst_ip": "2001:db8::1",
            "protocol": "TCP",
            "src_port": 443,
            "dst_port": 50000,
            "length": 120,
        }
        flow1 = tracker.process_packet(fwd, current_time=100.0)
        flow2 = tracker.process_packet(rev, current_time=102.0)
        self.assertIs(flow1, flow2)
        self.assertEqual(tracker.active_flow_count, 1)
        assert flow2 is not None
        self.assertEqual(flow2.forward_packets, 1)
        self.assertEqual(flow2.reverse_packets, 1)

    def test_invalid_ip_addresses_rejected_safely(self) -> None:
        """Malformed IP strings return None and do not create flows."""
        tracker = FlowTracker()
        for bad_ip in ("not-an-ip", "999.999.999.999", "   "):
            with self.subTest(bad_ip=bad_ip):
                self.assertIsNone(
                    tracker.process_packet(
                        {
                            "timestamp": 100.0,
                            "src_ip": bad_ip,
                            "dst_ip": "1.1.1.1",
                            "protocol": "TCP",
                            "src_port": 1000,
                            "dst_port": 80,
                            "length": 60,
                        }
                    )
                )
        self.assertEqual(tracker.active_flow_count, 0)

    def test_out_of_order_timestamps_preserve_bounds(self) -> None:
        """Out-of-order packets update first_seen, last_seen, and duration."""
        tracker = FlowTracker(idle_timeout=60.0)
        later = {
            "timestamp": 205.0,
            "src_ip": "192.168.1.70",
            "dst_ip": "8.8.8.8",
            "protocol": "UDP",
            "src_port": 51000,
            "dst_port": 53,
            "length": 70,
        }
        earlier = {
            "timestamp": 200.0,
            "src_ip": "8.8.8.8",
            "dst_ip": "192.168.1.70",
            "protocol": "UDP",
            "src_port": 53,
            "dst_port": 51000,
            "length": 90,
        }
        tracker.process_packet(later, current_time=205.0)
        flow = tracker.process_packet(earlier, current_time=205.0)
        assert flow is not None
        self.assertEqual(flow.first_seen, 200.0)
        self.assertEqual(flow.last_seen, 205.0)
        self.assertAlmostEqual(flow.duration, 5.0)

    def test_unknown_and_none_timestamp_fallback(self) -> None:
        """'Unknown' and None timestamps fall back cleanly."""
        tracker = FlowTracker()
        for ts in ("Unknown", None):
            flow = tracker.process_packet(
                {
                    "timestamp": ts,
                    "src_ip": "192.168.1.70",
                    "dst_ip": "1.1.1.1",
                    "protocol": "ICMP",
                    "src_port": None,
                    "dst_port": None,
                    "length": 64,
                },
                current_time=500.0,
            )
            assert flow is not None
            self.assertEqual(flow.last_seen, 500.0)

    def test_identical_endpoints_and_unrecognized_protocol(self) -> None:
        """Identical endpoints and unrecognized protocols are handled consistently."""
        tracker = FlowTracker()
        pkt = {
            "timestamp": 100.0,
            "src_ip": "127.0.0.1",
            "dst_ip": "127.0.0.1",
            "protocol": "SCTP",
            "src_port": 9000,
            "dst_port": 9000,
            "length": 64,
        }
        flow1 = tracker.process_packet(pkt, current_time=100.0)
        flow2 = tracker.process_packet(pkt, current_time=101.0)
        self.assertIs(flow1, flow2)
        assert flow2 is not None
        self.assertEqual(flow2.protocol, "OTHER")
        self.assertEqual(flow2.forward_packets, 2)
        self.assertEqual(flow2.reverse_packets, 0)

    def test_none_port_distinct_from_port_zero(self) -> None:
        """Flows with None ports do not collide with flows using port 0."""
        tracker = FlowTracker()
        none_port_pkt = {
            "timestamp": 100.0,
            "src_ip": "192.168.1.70",
            "dst_ip": "192.168.1.1",
            "protocol": "OTHER",
            "src_port": None,
            "dst_port": None,
            "length": 60,
        }
        zero_port_pkt = {
            "timestamp": 101.0,
            "src_ip": "192.168.1.70",
            "dst_ip": "192.168.1.1",
            "protocol": "OTHER",
            "src_port": 0,
            "dst_port": 0,
            "length": 60,
        }
        tracker.process_packet(none_port_pkt, current_time=100.0)
        tracker.process_packet(zero_port_pkt, current_time=101.0)
        self.assertEqual(tracker.active_flow_count, 2)

    def test_get_completed_flows_clear_and_max_limit(self) -> None:
        """Completed flows honor max_completed_flows and clear=True."""
        tracker = FlowTracker(
            idle_timeout=5.0, max_active_flows=10, max_completed_flows=2
        )
        for idx in range(3):
            tracker.process_packet(
                {
                    "timestamp": float(10 + idx),
                    "src_ip": "192.168.1.70",
                    "dst_ip": f"10.0.0.{idx + 1}",
                    "protocol": "TCP",
                    "src_port": 4000 + idx,
                    "dst_port": 80,
                    "length": 64,
                },
                current_time=float(10 + idx),
            )
        tracker.expire_idle_flows(current_time=100.0)
        self.assertEqual(tracker.completed_flow_count, 2)

        cleared = tracker.get_completed_flows(clear=True)
        self.assertEqual(len(cleared), 2)
        self.assertEqual(tracker.completed_flow_count, 0)

    def test_invalid_constructor_and_expire_arguments(self) -> None:
        """Invalid FlowTracker and expire_idle_flows arguments raise ValueError."""
        for bad_timeout in (True, 0, -5, float("nan"), float("inf")):
            with self.subTest(bad_timeout=bad_timeout):
                with self.assertRaises(ValueError):
                    FlowTracker(idle_timeout=bad_timeout)  # type: ignore[arg-type]

        for bad_max in (True, 0, -1):
            with self.subTest(bad_max=bad_max):
                with self.assertRaises(ValueError):
                    FlowTracker(max_active_flows=bad_max)

        tracker = FlowTracker()
        for bad_time in (True, -1.0, float("nan"), float("inf"), "100"):
            with self.subTest(bad_time=bad_time):
                with self.assertRaises(ValueError):
                    tracker.expire_idle_flows(current_time=bad_time)  # type: ignore[arg-type]

    def test_tcp_flag_aggregation_forward_and_reverse(self) -> None:
        """TCP flags are aggregated accurately for both flow directions."""
        tracker = FlowTracker()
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
            {
                "timestamp": 100.3,
                "src_ip": "93.184.216.34",
                "dst_ip": "192.168.1.70",
                "protocol": "TCP",
                "src_port": 443,
                "dst_port": 54321,
                "length": 54,
                "tcp_flags": "FA",
            },
            {
                "timestamp": 100.4,
                "src_ip": "192.168.1.70",
                "dst_ip": "93.184.216.34",
                "protocol": "TCP",
                "src_port": 54321,
                "dst_port": 443,
                "length": 54,
                "tcp_flags": "R",
            },
            {
                "timestamp": 100.5,
                "src_ip": "192.168.1.70",
                "dst_ip": "93.184.216.34",
                "protocol": "TCP",
                "src_port": 54321,
                "dst_port": 443,
                "length": 54,
                "tcp_flags": None,
            },
        ]
        flow = None
        for pkt in packets:
            flow = tracker.process_packet(pkt, current_time=pkt["timestamp"])

        assert flow is not None
        self.assertEqual(flow.syn_count, 2)
        self.assertEqual(flow.ack_count, 3)
        self.assertEqual(flow.fin_count, 1)
        self.assertEqual(flow.rst_count, 1)
        self.assertEqual(flow.psh_count, 1)

        self.assertEqual(flow.forward_syn_count, 1)
        self.assertEqual(flow.forward_ack_count, 1)
        self.assertEqual(flow.forward_psh_count, 1)
        self.assertEqual(flow.forward_rst_count, 1)
        self.assertEqual(flow.forward_fin_count, 0)

        self.assertEqual(flow.reverse_syn_count, 1)
        self.assertEqual(flow.reverse_ack_count, 2)
        self.assertEqual(flow.reverse_fin_count, 1)
        self.assertEqual(flow.reverse_rst_count, 0)
        self.assertEqual(flow.reverse_psh_count, 0)

    def test_flow_tracker_clear_preserves_config(self) -> None:
        """FlowTracker.clear() empties active/completed flows while keeping config."""
        tracker = FlowTracker(idle_timeout=15.0, max_active_flows=50)
        tracker.process_packet(
            {
                "timestamp": 100.0,
                "src_ip": "192.168.1.70",
                "dst_ip": "1.1.1.1",
                "protocol": "ICMP",
                "src_port": None,
                "dst_port": None,
                "length": 64,
            },
            current_time=100.0,
        )
        self.assertEqual(tracker.active_flow_count, 1)
        tracker.clear()
        self.assertEqual(tracker.active_flow_count, 0)
        self.assertEqual(tracker.completed_flow_count, 0)
        self.assertEqual(tracker.idle_timeout, 15.0)
        self.assertEqual(tracker.max_active_flows, 50)

    def test_public_flow_tracker_validates_ipv4_ipv6_and_rejects_malformed_inputs(
        self,
    ) -> None:
        """Direct public FlowTracker.process_packet validates IPv4/IPv6 and rejects bad fields."""
        tracker = FlowTracker(idle_timeout=30.0)

        ipv6_pkt = {
            "timestamp": 200.0,
            "src_ip": "2001:0db8:0000:0000:0000:0000:0000:0001",
            "dst_ip": "2001:0db8::2",
            "protocol": "gre",
            "src_port": None,
            "dst_port": None,
            "length": 128,
        }
        flow = tracker.process_packet(ipv6_pkt, current_time=200.0)
        self.assertIsNotNone(flow)
        assert flow is not None
        self.assertEqual(flow.initiator_ip, "2001:db8::1")
        self.assertEqual(flow.responder_ip, "2001:db8::2")
        self.assertEqual(flow.protocol, "OTHER")

        # Out-of-order packet in reverse direction updates first_seen/last_seen
        rev_ipv6 = {
            "timestamp": 195.0,
            "src_ip": "2001:db8::0002",
            "dst_ip": "2001:db8::1",
            "protocol": "GRE",
            "src_port": None,
            "dst_port": None,
            "length": 64,
        }
        flow_rev = tracker.process_packet(rev_ipv6, current_time=200.0)
        self.assertIs(flow_rev, flow)
        self.assertEqual(flow.first_seen, 195.0)
        self.assertEqual(flow.last_seen, 200.0)
        self.assertEqual(flow.reverse_packets, 1)

        # Idle expiration still expires after idle_timeout
        expired = tracker.expire_idle_flows(current_time=231.0)
        self.assertEqual(len(expired), 1)
        self.assertEqual(tracker.active_flow_count, 0)

        base = {
            "timestamp": 300.0,
            "src_ip": "192.0.2.10",
            "dst_ip": "198.51.100.20",
            "protocol": "TCP",
            "src_port": 12345,
            "dst_port": 443,
            "length": 64,
        }
        invalid_cases = [
            None,
            "not-a-dict",
            {**base, "src_ip": "999.999.999.999"},
            {**base, "dst_ip": ""},
            {**base, "src_ip": 12345},
            {k: v for k, v in base.items() if k != "dst_ip"},
            {k: v for k, v in base.items() if k != "length"},
            {**base, "protocol": ""},
            {**base, "protocol": 6},
            {**base, "src_port": -1},
            {**base, "dst_port": 65536},
            {**base, "src_port": True},
            {**base, "dst_port": "443"},
            {**base, "length": -1},
            {**base, "length": True},
            {**base, "length": "64"},
            {**base, "timestamp": -5.0},
            {**base, "timestamp": float("nan")},
            {**base, "timestamp": True},
            {**base, "timestamp": "not-a-timestamp"},
        ]
        for bad in invalid_cases:
            with self.subTest(bad=bad):
                self.assertIsNone(tracker.process_packet(bad, current_time=300.0))

    def test_validate_metadata_icmp_type_and_code_bounds(self) -> None:
        """Fix C: FlowTracker preserves valid ICMP type/code and rejects out-of-range values."""
        from netsentry.features.flow_tracker import _validate_metadata

        tracker = FlowTracker()
        valid_icmp = {
            "timestamp": 100.0,
            "src_ip": "fe80::1",
            "dst_ip": "fe80::2",
            "protocol": "ICMP",
            "length": 72,
            "icmp_type": 135,
            "icmp_code": 0,
        }
        validated = _validate_metadata(valid_icmp)
        assert validated is not None
        self.assertEqual(validated["icmp_type"], 135)
        self.assertEqual(validated["icmp_code"], 0)
        self.assertIsNotNone(tracker.process_packet(valid_icmp))

        omitted = {
            "timestamp": 101.0,
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "protocol": "ICMP",
            "length": 64,
        }
        val_omitted = _validate_metadata(omitted)
        assert val_omitted is not None
        self.assertIsNone(val_omitted["icmp_type"])
        self.assertIsNone(val_omitted["icmp_code"])
        self.assertIsNotNone(tracker.process_packet(omitted))

        for bad_icmp in (
            {**valid_icmp, "icmp_type": -1},
            {**valid_icmp, "icmp_type": 256},
            {**valid_icmp, "icmp_type": True},
            {**valid_icmp, "icmp_type": "135"},
            {**valid_icmp, "icmp_code": -1},
            {**valid_icmp, "icmp_code": 256},
            {**valid_icmp, "icmp_code": False},
        ):
            self.assertIsNone(tracker.process_packet(bad_icmp))

    def test_ip_byte_accounting_preserves_l2_and_tracks_completeness(self) -> None:
        """FlowTracker tracks IP bytes separately from L2 bytes and flags missing ip_length."""
        tracker = FlowTracker(idle_timeout=60.0)
        f1 = tracker.process_packet(
            {
                "timestamp": 100.0,
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "protocol": "UDP",
                "src_port": 50000,
                "dst_port": 53,
                "length": 78,
                "ip_length": 64,
            }
        )
        assert f1 is not None
        f2 = tracker.process_packet(
            {
                "timestamp": 100.5,
                "src_ip": "10.0.0.2",
                "dst_ip": "10.0.0.1",
                "protocol": "UDP",
                "src_port": 53,
                "dst_port": 50000,
                "length": 114,
                "ip_length": 100,
            }
        )
        assert f2 is not None
        self.assertTrue(f2.ip_bytes_complete)
        self.assertEqual(f2.total_packets, 2)
        self.assertEqual(f2.total_bytes, 192)
        self.assertEqual(f2.forward_bytes, 78)
        self.assertEqual(f2.reverse_bytes, 114)
        self.assertEqual(f2.total_ip_bytes, 164)
        self.assertEqual(f2.forward_ip_bytes, 64)
        self.assertEqual(f2.reverse_ip_bytes, 100)

        # Missing or invalid ip_length marks flow incomplete without dropping L2/packet accounting
        f3 = tracker.process_packet(
            {
                "timestamp": 101.0,
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "protocol": "UDP",
                "src_port": 50000,
                "dst_port": 53,
                "length": 70,
            }
        )
        assert f3 is not None
        self.assertFalse(f3.ip_bytes_complete)
        self.assertEqual(f3.total_packets, 3)
        self.assertEqual(f3.total_bytes, 262)
        self.assertEqual(f3.total_ip_bytes, 164)


if __name__ == "__main__":
    unittest.main()
