"""Tests for NetSentry's metadata-only offline PCAP replay evaluator."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from scapy.all import ARP, Ether, IP, PcapWriter, Raw, TCP, UDP

import main as netsentry_main
from netsentry.detection.rule_engine import RuleEngine
from netsentry.evaluation import replay as replay_mod
from netsentry.evaluation.replay import replay_pcap, write_replay_report_json

BASE_TS = 1700000000.0


class _AlwaysSuspiciousEOFStub:
    """Module-level picklable stub classifier for EOF ML tests."""

    def predict_proba(self, x):
        import numpy as np

        return np.tile(np.array([[0.1, 0.9]]), (len(x), 1))


def _write_pcap(path: Path, packets: list) -> Path:
    """Write synthetic Scapy packets to a PCAP file."""
    writer = PcapWriter(str(path), sync=True)
    try:
        for pkt in packets:
            writer.write(pkt)
    finally:
        writer.close()
    return path


class TestOfflinePcapReplay(unittest.TestCase):
    """Tests streaming PcapReader replay, metrics, privacy, and CLI."""

    def test_empty_pcap_handled_cleanly_with_none_latency(self) -> None:
        """An empty PCAP succeeds with zero counts and None latency fields."""
        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_path = _write_pcap(Path(tmpdir) / "empty.pcap", [])
            report = replay_pcap(pcap_path)

            self.assertTrue(report.success)
            self.assertEqual(report.packets_read, 0)
            self.assertEqual(report.valid_metadata_records, 0)
            self.assertEqual(report.skipped_packets, 0)
            self.assertEqual(report.total_flows_observed, 0)
            self.assertEqual(report.total_alerts, 0)
            self.assertEqual(report.processing_latency_ms.sample_count, 0)
            self.assertIsNone(report.processing_latency_ms.mean_ms)
            self.assertIsNone(report.processing_latency_ms.p95_ms)
            self.assertEqual(report.errors, [])

    def test_benign_mixed_tcp_udp_traffic_produces_zero_alerts(self) -> None:
        """Normal TCP 3-way handshake and DNS UDP exchange produce no alerts."""
        packets = [
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="192.168.1.70", dst="93.184.216.34")
            / TCP(sport=54321, dport=443, flags="S"),
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="93.184.216.34", dst="192.168.1.70")
            / TCP(sport=443, dport=54321, flags="SA"),
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="192.168.1.70", dst="93.184.216.34")
            / TCP(sport=54321, dport=443, flags="PA"),
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="192.168.1.70", dst="8.8.8.8")
            / UDP(sport=55000, dport=53),
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="8.8.8.8", dst="192.168.1.70")
            / UDP(sport=53, dport=55000),
        ]
        for idx, pkt in enumerate(packets):
            pkt.time = BASE_TS + idx * 0.05

        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_path = _write_pcap(Path(tmpdir) / "benign.pcap", packets)
            report = replay_pcap(pcap_path)

            self.assertTrue(report.success)
            self.assertEqual(report.packets_read, 5)
            self.assertEqual(report.valid_metadata_records, 5)
            self.assertEqual(report.skipped_packets, 0)
            self.assertEqual(report.active_flows, 0)
            self.assertEqual(report.completed_flows, 2)
            self.assertEqual(report.total_flows_observed, 2)
            self.assertEqual(report.total_alerts, 0)
            self.assertEqual(report.processing_latency_ms.sample_count, 5)
            self.assertIsNotNone(report.processing_latency_ms.mean_ms)
            self.assertIsNone(report.peak_memory_bytes)
            self.assertIsNone(report.peak_memory_mb)

    def test_synthetic_syn_scan_triggers_rule_syn_scan(self) -> None:
        """Synthetic SYN burst exceeding production thresholds triggers RULE_SYN_SCAN."""
        packets = []
        for idx in range(15):
            pkt = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src="192.168.1.99", dst="192.168.1.70")
                / TCP(sport=40000, dport=1000 + idx, flags="S")
            )
            pkt.time = BASE_TS + idx * 0.05
            packets.append(pkt)

        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_path = _write_pcap(Path(tmpdir) / "syn_scan.pcap", packets)
            report = replay_pcap(pcap_path)

            self.assertTrue(report.success)
            self.assertEqual(report.packets_read, 15)
            self.assertIn("RULE_SYN_SCAN", report.alerts_by_rule)
            self.assertIn("RULE_PORT_SCAN", report.alerts_by_rule)
            self.assertIn("HIGH", report.alerts_by_severity)

    def test_synthetic_udp_port_scan_triggers_rule_port_scan(self) -> None:
        """Synthetic UDP probes across 10 distinct ports trigger RULE_PORT_SCAN."""
        packets = []
        for idx in range(10):
            pkt = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src="10.0.0.50", dst="192.168.1.70")
                / UDP(sport=50000, dport=2000 + idx)
            )
            pkt.time = BASE_TS + idx * 0.1
            packets.append(pkt)

        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_path = _write_pcap(Path(tmpdir) / "port_scan.pcap", packets)
            report = replay_pcap(pcap_path)

            self.assertTrue(report.success)
            self.assertEqual(report.packets_read, 10)
            self.assertIn("RULE_PORT_SCAN", report.alerts_by_rule)
            self.assertNotIn("RULE_SYN_SCAN", report.alerts_by_rule)

    def test_unsupported_packets_skipped_and_max_packets_respected(self) -> None:
        """ARP packets are skipped cleanly and max_packets caps streaming read."""
        packets = [
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / ARP(psrc="192.168.1.1", pdst="192.168.1.70"),
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="192.168.1.70", dst="8.8.8.8")
            / UDP(sport=55000, dport=53),
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / ARP(psrc="192.168.1.2", pdst="192.168.1.70"),
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="192.168.1.70", dst="1.1.1.1")
            / UDP(sport=55001, dport=53),
        ]
        for idx, pkt in enumerate(packets):
            pkt.time = BASE_TS + idx * 0.1

        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_path = _write_pcap(Path(tmpdir) / "mixed_arp.pcap", packets)
            full_report = replay_pcap(pcap_path)
            self.assertTrue(full_report.success)
            self.assertEqual(full_report.packets_read, 4)
            self.assertEqual(full_report.valid_metadata_records, 2)
            self.assertEqual(full_report.skipped_packets, 2)

            capped = replay_pcap(pcap_path, max_packets=2)
            self.assertTrue(capped.success)
            self.assertEqual(capped.packets_read, 2)
            self.assertEqual(capped.valid_metadata_records, 1)
            self.assertEqual(capped.skipped_packets, 1)

    def test_missing_malformed_and_invalid_inputs_handled_safely(self) -> None:
        """Missing/corrupt PCAPs return success=False; bad args raise ValueError."""
        with self.assertRaises(ValueError):
            replay_pcap("does_not_matter.pcap", max_packets=0)
        with self.assertRaises(ValueError):
            replay_pcap("does_not_matter.pcap", max_packets=True)

        with tempfile.TemporaryDirectory() as tmpdir:
            missing = replay_pcap(Path(tmpdir) / "missing.pcap")
            self.assertFalse(missing.success)
            self.assertTrue(missing.errors)

            dir_report = replay_pcap(Path(tmpdir))
            self.assertFalse(dir_report.success)
            self.assertTrue(dir_report.errors)

            corrupt_path = Path(tmpdir) / "corrupt.pcap"
            corrupt_path.write_bytes(b"NOT_A_VALID_PCAP_HEADER_1234567890")
            corrupt_report = replay_pcap(corrupt_path)
            self.assertFalse(corrupt_report.success)
            self.assertTrue(corrupt_report.errors)

    def test_repeated_replay_is_deterministic(self) -> None:
        """Replaying the same fixture produces identical packet, flow, and alert counts."""
        packets = []
        for idx in range(15):
            pkt = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src="192.168.1.99", dst="192.168.1.70")
                / TCP(sport=40000, dport=3000 + idx, flags="S")
            )
            pkt.time = BASE_TS + idx * 0.05
            packets.append(pkt)

        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_path = _write_pcap(Path(tmpdir) / "det.pcap", packets)
            first = replay_pcap(pcap_path, measure_memory=False)
            second = replay_pcap(pcap_path, measure_memory=False)

            self.assertEqual(first.packets_read, second.packets_read)
            self.assertEqual(
                first.valid_metadata_records, second.valid_metadata_records
            )
            self.assertEqual(
                first.total_flows_observed, second.total_flows_observed
            )
            self.assertEqual(first.total_alerts, second.total_alerts)
            self.assertEqual(first.alerts_by_rule, second.alerts_by_rule)
            self.assertEqual(first.alerts_by_severity, second.alerts_by_severity)

    def test_reader_closed_cleanly_when_processing_raises(self) -> None:
        """PcapReader.close() is always called even if an exception occurs."""
        fake_reader = MagicMock()
        fake_reader.__iter__.return_value = iter([object()])

        with tempfile.TemporaryDirectory() as tmpdir:
            dummy_pcap = Path(tmpdir) / "dummy.pcap"
            dummy_pcap.write_bytes(b"placeholder")

            with (
                patch.object(replay_mod, "PcapReader", return_value=fake_reader),
                patch.object(
                    replay_mod,
                    "extract_packet_metadata",
                    side_effect=RuntimeError("Simulated extraction error"),
                ),
            ):
                report = replay_pcap(dummy_pcap, measure_memory=False)

            self.assertFalse(report.success)
            self.assertIn("Simulated extraction error", report.errors[0])
            fake_reader.close.assert_called_once()

    def test_payload_never_retained_or_exported_in_report(self) -> None:
        """Sensitive packet payload bytes never appear in ReplayReport or JSON."""
        secret = b"TOP_SECRET_CREDENTIAL_PAYLOAD_12345"
        packets = []
        for idx in range(15):
            pkt = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src="192.168.1.99", dst="192.168.1.70")
                / TCP(sport=41000, dport=4000 + idx, flags="S")
                / Raw(load=secret)
            )
            pkt.time = BASE_TS + idx * 0.05
            packets.append(pkt)

        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_path = _write_pcap(Path(tmpdir) / "payload.pcap", packets)
            report = replay_pcap(pcap_path)
            json_path = write_replay_report_json(
                report, Path(tmpdir) / "report.json"
            )
            json_text = json_path.read_text(encoding="utf-8")

            secret_str = secret.decode("ascii")
            self.assertNotIn(secret_str, json.dumps(report.to_dict()))
            self.assertNotIn(secret_str, json_text)

    def test_cli_replay_exports_json_and_never_starts_live_capture_or_flask(self) -> None:
        """main.py --replay runs offline, writes JSON, and returns proper exit codes."""
        pkt = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="192.168.1.70", dst="8.8.8.8")
            / UDP(sport=55000, dport=53)
        )
        pkt.time = BASE_TS

        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_path = _write_pcap(Path(tmpdir) / "cli.pcap", [pkt])
            out_path = Path(tmpdir) / "cli_report.json"

            with patch.object(
                netsentry_main, "create_netsentry_app"
            ) as mock_create_app:
                exit_ok = netsentry_main.main(
                    ["--replay", str(pcap_path), "--replay-out", str(out_path)]
                )
                mock_create_app.assert_not_called()

            self.assertEqual(exit_ok, 0)
            self.assertTrue(out_path.exists())
            parsed = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertTrue(parsed["success"])
            self.assertEqual(parsed["packets_read"], 1)

            exit_missing = netsentry_main.main(
                ["--replay", str(Path(tmpdir) / "nope.pcap")]
            )
            self.assertEqual(exit_missing, 1)

            exit_conflict = netsentry_main.main(
                ["--replay", str(pcap_path), "--serve"]
            )
            self.assertEqual(exit_conflict, 2)

    def test_replay_eof_flush_and_deterministic_ml_scoring(self) -> None:
        """EOF flush expires active flows for ML scoring and replay is deterministic."""
        from netsentry.detection.rule_engine import RuleEngine
        from netsentry.ml.ml_detector import MLDetector
        from tests.test_ml_detector import _StubProbabilityModel, _write_test_bundle

        packets = [
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="192.168.1.70", dst="93.184.216.34") / TCP(sport=54000, dport=443, flags="S"),
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="93.184.216.34", dst="192.168.1.70") / TCP(sport=443, dport=54000, flags="SA"),
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="192.168.1.70", dst="93.184.216.34") / TCP(sport=54000, dport=443, flags="A"),
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="192.168.1.70", dst="93.184.216.34") / TCP(sport=54000, dport=443, flags="PA"),
        ]
        for idx, p in enumerate(packets):
            p.time = BASE_TS + idx * 0.2

        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_path = _write_pcap(Path(tmpdir) / "eof.pcap", packets)
            model_a = _StubProbabilityModel(0.85)
            bundle_a = _write_test_bundle(
                Path(tmpdir) / "a.joblib", model_a, threshold=0.50
            )
            r_no_flush = replay_pcap(
                pcap_path,
                rule_engine=RuleEngine(ml_detector=MLDetector(bundle_path=bundle_a)),
                flush_active_at_eof=False,
            )
            self.assertEqual(r_no_flush.active_flows, 1)
            self.assertEqual(r_no_flush.ml_predictions, 0)

            model_b = _StubProbabilityModel(0.85)
            bundle_b = _write_test_bundle(
                Path(tmpdir) / "b.joblib", model_b, threshold=0.50
            )
            r1 = replay_pcap(
                pcap_path,
                rule_engine=RuleEngine(ml_detector=MLDetector(bundle_path=bundle_b)),
                flush_active_at_eof=True,
            )
            r2 = replay_pcap(
                pcap_path,
                rule_engine=RuleEngine(ml_detector=MLDetector(bundle_path=bundle_b)),
                flush_active_at_eof=True,
            )
            self.assertEqual(r1.active_flows, 0)
            self.assertEqual(r1.completed_flows, 1)
            self.assertEqual(r1.ml_predictions, 1)
            self.assertEqual(r1.ml_alerts, 1)
            self.assertEqual(r1.alerts_by_rule, r2.alerts_by_rule)
            self.assertEqual(r1.ml_predictions, r2.ml_predictions)

    def test_benign_browser_burst_and_out_of_order_timestamps(self) -> None:
        """Synthetic browser-like burst and repeated/out-of-order timestamps replay cleanly."""
        burst_pkts = []
        cdns = ["93.184.216.34", "151.101.1.69", "104.16.132.229"]
        for idx, dst in enumerate(cdns):
            p1 = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src="192.168.1.70", dst=dst)
                / TCP(sport=51000 + idx, dport=443, flags="S")
            )
            p1.time = BASE_TS + idx * 0.05
            p2 = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src=dst, dst="192.168.1.70")
                / TCP(sport=443, dport=51000 + idx, flags="SA")
            )
            p2.time = BASE_TS + idx * 0.05 + 0.01
            burst_pkts.extend([p1, p2])

        ooo_pkts = []
        for ts in (BASE_TS + 1.0, BASE_TS + 1.0, BASE_TS + 0.5, BASE_TS + 1.5):
            p = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src="192.168.1.70", dst="1.1.1.1")
                / TCP(sport=52000, dport=443, flags="PA")
            )
            p.time = ts
            ooo_pkts.append(p)

        with tempfile.TemporaryDirectory() as tmpdir:
            r_burst = replay_pcap(
                _write_pcap(Path(tmpdir) / "burst.pcap", burst_pkts)
            )
            self.assertTrue(r_burst.success)
            self.assertEqual(r_burst.total_flows_observed, 3)
            self.assertEqual(r_burst.total_alerts, 0)

            r_ooo = replay_pcap(
                _write_pcap(Path(tmpdir) / "ooo.pcap", ooo_pkts)
            )
            self.assertTrue(r_ooo.success)
            self.assertEqual(r_ooo.total_flows_observed, 1)
            self.assertEqual(r_ooo.total_alerts, 0)

    def test_replay_beaconing_and_benign_edge_scenarios(self) -> None:
        """Deterministic PCAP replay for Stage 11.3 beaconing vs benign traffic."""

        def _make_conn_pkts(src: str, dst: str, dport: int, timestamps: list[float]) -> list:
            pkts = []
            for idx, ts in enumerate(timestamps):
                p = (
                    Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                    / IP(src=src, dst=dst)
                    / TCP(sport=53000 + idx, dport=dport, flags="S")
                )
                p.time = ts
                pkts.append(p)
            return pkts

        # 1. Regular periodic beaconing (60s interval)
        regular_pkts = _make_conn_pkts(
            "192.168.1.81", "198.51.100.10", 443,
            [BASE_TS + i * 60.0 for i in range(6)],
        )
        # 2. Periodic with modest jitter (~3%)
        jitter_pkts = _make_conn_pkts(
            "192.168.1.82", "198.51.100.11", 8443,
            [BASE_TS, BASE_TS + 61.0, BASE_TS + 119.0, BASE_TS + 182.0, BASE_TS + 240.0, BASE_TS + 301.0],
        )
        # 3. Irregular intervals (should NOT trigger)
        irregular_pkts = _make_conn_pkts(
            "192.168.1.83", "198.51.100.12", 443,
            [BASE_TS, BASE_TS + 12.0, BASE_TS + 95.0, BASE_TS + 110.0, BASE_TS + 310.0, BASE_TS + 330.0],
        )
        # 4. Repeated browser-like short bursts (< 10s interval)
        browser_pkts = _make_conn_pkts(
            "192.168.1.84", "198.51.100.13", 443,
            [BASE_TS + i * 1.5 for i in range(6)],
        )
        # 5. Single long-lived flow with many packets
        long_flow_pkts = []
        for idx in range(8):
            p = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src="192.168.1.85", dst="198.51.100.14")
                / TCP(sport=54000, dport=443, flags="S" if idx == 0 else "PA")
            )
            p.time = BASE_TS + idx * 15.0
            long_flow_pkts.append(p)
        # 6. Out-of-order periodic packets
        ooo_beacon_pkts = _make_conn_pkts(
            "192.168.1.86", "198.51.100.15", 443,
            [BASE_TS + 60.0, BASE_TS, BASE_TS + 180.0, BASE_TS + 120.0, BASE_TS + 240.0, BASE_TS + 300.0],
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            r_reg = replay_pcap(_write_pcap(tmp / "reg.pcap", regular_pkts))
            self.assertTrue(r_reg.success)
            self.assertEqual(r_reg.alerts_by_rule.get("RULE_BEACONING"), 1)

            r_jit = replay_pcap(_write_pcap(tmp / "jit.pcap", jitter_pkts))
            self.assertTrue(r_jit.success)
            self.assertEqual(r_jit.alerts_by_rule.get("RULE_BEACONING"), 1)

            r_irr = replay_pcap(_write_pcap(tmp / "irr.pcap", irregular_pkts))
            self.assertTrue(r_irr.success)
            self.assertEqual(r_irr.total_alerts, 0)

            r_brw = replay_pcap(_write_pcap(tmp / "brw.pcap", browser_pkts))
            self.assertTrue(r_brw.success)
            self.assertEqual(r_brw.alerts_by_rule.get("RULE_BEACONING", 0), 0)

            r_lng = replay_pcap(_write_pcap(tmp / "lng.pcap", long_flow_pkts))
            self.assertTrue(r_lng.success)
            self.assertEqual(r_lng.total_alerts, 0)

            r_ooo = replay_pcap(_write_pcap(tmp / "ooo_b.pcap", ooo_beacon_pkts))
            self.assertTrue(r_ooo.success)
            self.assertEqual(r_ooo.alerts_by_rule.get("RULE_BEACONING"), 1)

            # EOF flush must not double-count BeaconingRule or HostBaselineTracker
            engine_eof = RuleEngine()
            r_eof = replay_pcap(
                _write_pcap(tmp / "eof_b.pcap", regular_pkts),
                rule_engine=engine_eof,
                flush_active_at_eof=True,
            )
            self.assertTrue(r_eof.success)
            self.assertEqual(r_eof.alerts_by_rule.get("RULE_BEACONING"), 1)
            snap = engine_eof.get_host_baseline("192.168.1.81", current_time=BASE_TS + 300.0)
            self.assertIsNotNone(snap)
            assert snap is not None
            # Beacons 0..3 promoted (4), beacon 4 was staged and discarded when beacon 5 triggered RULE_BEACONING
            self.assertEqual(snap.observation_count, 4)
            self.assertEqual(
                engine_eof.host_baseline_tracker.pending_observation_count("192.168.1.81"),
                0,
            )

    def test_replay_correlates_multi_stage_attacker_and_separates_unrelated(self) -> None:
        """Offline replay groups multi-rule activity into incidents deterministically."""
        pkts = []
        # Attacker 192.168.1.99 -> 10.0.0.50: SYN scan (15 SYNs across 6 ports) + Port scan (10 UDP ports)
        for idx in range(15):
            p = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src="192.168.1.99", dst="10.0.0.50")
                / TCP(sport=40000 + idx, dport=100 + (idx % 6), flags="S")
            )
            p.time = BASE_TS + idx * 0.1
            pkts.append(p)
        for idx in range(10):
            p = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src="192.168.1.99", dst="10.0.0.50")
                / UDP(sport=41000 + idx, dport=2000 + idx)
            )
            p.time = BASE_TS + 20.0 + idx * 0.1
            pkts.append(p)

        # Unrelated source 192.168.1.200 -> 10.0.0.60: single UDP port scan (10 ports)
        for idx in range(10):
            p = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src="192.168.1.200", dst="10.0.0.60")
                / UDP(sport=42000 + idx, dport=3000 + idx)
            )
            p.time = BASE_TS + 40.0 + idx * 0.1
            pkts.append(p)

        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_path = _write_pcap(Path(tmpdir) / "corr_replay.pcap", pkts)
            r1 = replay_pcap(pcap_path, flush_active_at_eof=True)
            r2 = replay_pcap(pcap_path, flush_active_at_eof=True)
            self.assertTrue(r1.success)
            self.assertEqual(r1.total_incidents, 1)
            self.assertEqual(r1.incidents_by_confidence.get("HIGH"), 1)
            self.assertGreaterEqual(r1.linked_alert_count, 2)
            self.assertEqual(r1.unlinked_alert_count, 1)
            # Deterministic across repeated replays
            self.assertEqual(r1.total_incidents, r2.total_incidents)
            self.assertEqual(r1.incidents, r2.incidents)

    def test_capture_time_telemetry_normal_out_of_order_single_empty_and_invalid(self) -> None:
        """Capture-time start/end/duration handle normal, out-of-order, single, empty, and invalid timestamps."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)

            # 1. Empty capture -> None
            empty_pcap = _write_pcap(tmp / "empty_ts.pcap", [])
            r_empty = replay_pcap(empty_pcap)
            self.assertIsNone(r_empty.capture_start_timestamp)
            self.assertIsNone(r_empty.capture_end_timestamp)
            self.assertIsNone(r_empty.capture_duration_seconds)

            # 2. Single-packet capture -> duration 0.0
            p_single = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=50000, dport=53)
            p_single.time = BASE_TS + 10.0
            single_pcap = _write_pcap(tmp / "single_ts.pcap", [p_single])
            r_single = replay_pcap(single_pcap)
            self.assertAlmostEqual(r_single.capture_start_timestamp or 0.0, BASE_TS + 10.0)
            self.assertAlmostEqual(r_single.capture_end_timestamp or 0.0, BASE_TS + 10.0)
            self.assertEqual(r_single.capture_duration_seconds, 0.0)

            # 3. Out-of-order packets -> min/max determine start/end/duration
            p1 = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=50000, dport=53)
            p2 = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=50001, dport=53)
            p3 = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=50002, dport=53)
            p1.time = BASE_TS + 20.0
            p2.time = BASE_TS + 5.0
            p3.time = BASE_TS + 35.0
            ooo_pcap = _write_pcap(tmp / "ooo_ts.pcap", [p1, p2, p3])
            r_ooo = replay_pcap(ooo_pcap)
            self.assertAlmostEqual(r_ooo.capture_start_timestamp or 0.0, BASE_TS + 5.0)
            self.assertAlmostEqual(r_ooo.capture_end_timestamp or 0.0, BASE_TS + 35.0)
            self.assertAlmostEqual(r_ooo.capture_duration_seconds or 0.0, 30.0)

            # 4. Invalid/malformed timestamps safely ignored -> None
            bad_metas = [
                {"timestamp": "Unknown", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "protocol": "UDP", "src_port": 5000, "dst_port": 53, "length": 60},
                {"timestamp": float("nan"), "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "protocol": "UDP", "src_port": 5001, "dst_port": 53, "length": 60},
                {"timestamp": -5.0, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "protocol": "UDP", "src_port": 5002, "dst_port": 53, "length": 60},
            ]
            with patch.object(replay_mod, "extract_packet_metadata", side_effect=bad_metas):
                r_bad = replay_pcap(ooo_pcap)
            self.assertIsNone(r_bad.capture_start_timestamp)
            self.assertIsNone(r_bad.capture_end_timestamp)
            self.assertIsNone(r_bad.capture_duration_seconds)

    def test_replay_records_suppression_observations_for_benchmark(self) -> None:
        """replay_pcap captures actual SuppressionObservation records usable by benchmark."""
        from netsentry.detection.suppression import AllowlistEntry, SuppressionPolicy
        from netsentry.evaluation.benchmark import ExpectedEvent, evaluate_benchmark

        pkts = []
        for idx in range(12):
            p = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src="10.50.0.10", dst="10.50.0.20")
                / TCP(sport=45000, dport=1000 + idx, flags="S")
            )
            p.time = BASE_TS + idx * 0.1
            pkts.append(p)

        policy = SuppressionPolicy(
            entries=[AllowlistEntry(network="10.50.0.10/32", direction="source", reason="Lab scanner")]
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_path = _write_pcap(Path(tmpdir) / "sup_obs.pcap", pkts)
            report = replay_pcap(pcap_path, suppression_policy=policy)

        self.assertEqual(report.total_alerts, 0)
        self.assertGreater(len(report.suppression_observations), 0)
        self.assertTrue(
            all(obs.source_ip == "10.50.0.10" for obs in report.suppression_observations)
        )

        ev = ExpectedEvent(
            event_id="EV-SUP-REPLAY",
            scenario_id="SCN-SUP-REPLAY",
            split="evaluation",
            rule_id="RULE_PORT_SCAN",
            source_ip="10.50.0.10",
            destination_ip="10.50.0.20",
            window_start=BASE_TS,
            window_end=BASE_TS + 2.0,
            tolerance_seconds=1.0,
            expect_suppressed=True,
        )
        bench = evaluate_benchmark(
            split="evaluation",
            expected_events=[ev],
            alerts=report.alerts,
            suppression_observations=report.suppression_observations,
            capture_duration_seconds=report.capture_duration_seconds,
        )
        self.assertTrue(bench.suppression_results[0].verified)
        self.assertEqual(bench.suppression_results[0].status, "SUPPRESSED_AS_EXPECTED")
        self.assertEqual(bench.aggregate_metrics.fn, 0)

    def test_memory_profiling_opt_in_cleanup_external_tracing_and_equivalence(self) -> None:
        """Verifies opt-in tracemalloc, exception cleanup, external tracing preservation, and output parity."""
        import tracemalloc

        pkts = []
        for idx in range(15):
            p = (
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                / IP(src="192.0.2.50", dst="198.51.100.50")
                / TCP(sport=45000 + idx, dport=443, flags="S")
            )
            p.time = BASE_TS + idx * 0.1
            pkts.append(p)

        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_path = _write_pcap(Path(tmpdir) / "mem_optin.pcap", pkts)

            # 1. Default replay does not start tracemalloc and reports None memory
            with patch("netsentry.evaluation.replay.tracemalloc.start") as mock_start:
                rep_default = replay_pcap(pcap_path)
            mock_start.assert_not_called()
            self.assertIsNone(rep_default.peak_memory_bytes)
            self.assertIsNone(rep_default.peak_memory_mb)
            self.assertEqual(
                rep_default.measurement_boundaries["memory"],
                "Memory measurement disabled.",
            )

            # 2. Explicit measure_memory=True records valid peak memory and stops tracing
            was_tracing_before = tracemalloc.is_tracing()
            if was_tracing_before:
                tracemalloc.stop()
            try:
                rep_prof = replay_pcap(pcap_path, measure_memory=True)
                self.assertIsNotNone(rep_prof.peak_memory_bytes)
                self.assertGreater(rep_prof.peak_memory_bytes or 0, 0)
                self.assertIsNotNone(rep_prof.peak_memory_mb)
                self.assertFalse(tracemalloc.is_tracing())

                # 3. Detection & replay outputs remain equivalent between modes
                self.assertEqual(rep_default.packets_read, rep_prof.packets_read)
                self.assertEqual(rep_default.total_alerts, rep_prof.total_alerts)
                self.assertEqual(rep_default.alerts_by_rule, rep_prof.alerts_by_rule)
                self.assertEqual(rep_default.suppression, rep_prof.suppression)
                self.assertEqual(
                    rep_default.capture_duration_seconds,
                    rep_prof.capture_duration_seconds,
                )

                # 4. Exception during flush still cleans up tracemalloc started by replay_pcap
                with patch(
                    "netsentry.features.flow_tracker.FlowTracker.flush_active_flows",
                    side_effect=RuntimeError("Simulated flush failure"),
                ):
                    with self.assertRaises(RuntimeError):
                        replay_pcap(pcap_path, measure_memory=True)
                self.assertFalse(tracemalloc.is_tracing())

                # 5. Externally owned tracemalloc is not stopped or reset
                tracemalloc.start()
                with patch(
                    "netsentry.evaluation.replay.tracemalloc.reset_peak"
                ) as mock_reset:
                    rep_ext = replay_pcap(pcap_path, measure_memory=True)
                mock_reset.assert_not_called()
                self.assertTrue(tracemalloc.is_tracing())
                self.assertIsNotNone(rep_ext.peak_memory_bytes)
            finally:
                if tracemalloc.is_tracing():
                    tracemalloc.stop()
                if was_tracing_before and not tracemalloc.is_tracing():
                    tracemalloc.start()

    def test_eof_ml_eligibility_provenance_suppression_and_exactly_once(self) -> None:
        """Covers EOF eligibility, provenance, suppression_observations, and callback restoration."""
        import joblib
        from scapy.all import ICMP, IPv6
        from scapy.layers.inet6 import ICMPv6EchoRequest
        from netsentry.dashboard.app import create_app
        from netsentry.dashboard.monitoring_controller import MonitoringController
        from netsentry.detection.alert_manager import AlertManager
        from netsentry.detection.correlation import IncidentCorrelator
        from netsentry.detection.rule_engine import RuleEngine
        from netsentry.detection.suppression import AllowlistEntry, SuppressionPolicy
        from netsentry.features.feature_extractor import FEATURE_NAMES, PROTOCOL_ENCODING
        from netsentry.ml.ml_detector import MLDetector
        from netsentry.storage.alert_repository import AlertRepository
        from netsentry.storage.database import DatabaseManager
        from netsentry.storage.incident_repository import IncidentRepository

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            tmp = Path(tmpdir)
            bundle = tmp / "stub_eof.joblib"
            joblib.dump(
                {
                    "model": _AlwaysSuspiciousEOFStub(),
                    "feature_names": list(FEATURE_NAMES),
                    "protocol_encoding": dict(PROTOCOL_ENCODING),
                    "model_name": "StubRF",
                    "model_version": "1.0.0",
                    "threshold": 0.5,
                    "dataset_name": "UNSW-NB15",
                    "training_metadata": {},
                },
                bundle,
            )

            e1 = Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
            e2 = Ether(src="66:77:88:99:aa:bb", dst="00:11:22:33:44:55")
            def _pkt(frame, ts: float):
                frame.time = ts
                return frame

            pkts = [
                # 1. Idle-expired 2-pkt UDP flow (t=100..101, expired before t=170) -> idle_expiry
                _pkt(e1 / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=40000, dport=53), 1700000100.0),
                _pkt(e2 / IP(src="10.0.0.2", dst="10.0.0.1") / UDP(sport=53, dport=40000), 1700000101.0),
                # 2. Eligible complete TCP handshake at EOF (t=170..171) -> eof_flush
                _pkt(e1 / IP(src="10.0.0.3", dst="10.0.0.4") / TCP(sport=41000, dport=443, flags="S"), 1700000170.0),
                _pkt(e2 / IP(src="10.0.0.4", dst="10.0.0.3") / TCP(sport=443, dport=41000, flags="SA"), 1700000170.5),
                _pkt(e1 / IP(src="10.0.0.3", dst="10.0.0.4") / TCP(sport=41000, dport=443, flags="A"), 1700000171.0),
                # 3. Incomplete TCP handshake at EOF (SYN only) -> excluded
                _pkt(e1 / IP(src="10.0.0.5", dst="10.0.0.6") / TCP(sport=42000, dport=80, flags="S"), 1700000171.1),
                _pkt(e1 / IP(src="10.0.0.5", dst="10.0.0.6") / TCP(sport=42000, dport=80, flags="S"), 1700000171.6),
                # 4. Midstream TCP (ACK only, no forward SYN) -> excluded
                _pkt(e1 / IP(src="10.0.0.7", dst="10.0.0.8") / TCP(sport=43000, dport=8080, flags="PA"), 1700000172.0),
                _pkt(e2 / IP(src="10.0.0.8", dst="10.0.0.7") / TCP(sport=8080, dport=43000, flags="A"), 1700000172.5),
                # 5. Multi-packet UDP at EOF (allowlisted via 10.0.0.9) -> eof_flush + suppressed + observed
                _pkt(e1 / IP(src="10.0.0.9", dst="10.0.0.10") / UDP(sport=44000, dport=5353), 1700000173.0),
                _pkt(e2 / IP(src="10.0.0.10", dst="10.0.0.9") / UDP(sport=5353, dport=44000), 1700000173.5),
                # 6. Single-packet UDP at EOF -> excluded
                _pkt(e1 / IP(src="10.0.0.11", dst="10.0.0.12") / UDP(sport=45000, dport=123), 1700000174.0),
                # 7. Multi-packet IPv4 ICMP at EOF -> eof_flush
                _pkt(e1 / IP(src="10.0.0.13", dst="10.0.0.14") / ICMP(type=8, code=0), 1700000175.0),
                _pkt(e2 / IP(src="10.0.0.14", dst="10.0.0.13") / ICMP(type=0, code=0), 1700000175.5),
                # 8. Single-packet IPv6 ICMPv6 at EOF -> excluded
                _pkt(e1 / IPv6(src="fe80::1", dst="fe80::2") / ICMPv6EchoRequest(), 1700000176.0),
            ]
            pcap = _write_pcap(tmp / "eof_matrix.pcap", pkts)

            db = DatabaseManager(db_path=tmp / "eof.db")
            db.initialize()
            alert_repo = AlertRepository(db)
            inc_repo = IncidentRepository(db)
            correlator = IncidentCorrelator(incident_repository=inc_repo, alert_repository=alert_repo)
            policy = SuppressionPolicy(entries=[AllowlistEntry(network="10.0.0.9", direction="source")])
            orig_eval = policy.evaluate
            eng = RuleEngine(
                rules=[],
                alert_manager=AlertManager(
                    cooldown_seconds=300.0,
                    alert_repository=alert_repo,
                    incident_correlator=correlator,
                ),
                ml_detector=MLDetector(bundle_path=bundle),
                ml_enabled=True,
                suppression_policy=policy,
            )

            rep = replay_pcap(pcap, rule_engine=eng, flush_active_at_eof=True)
            self.assertTrue(rep.success)
            self.assertEqual(rep.active_flows, 0)
            self.assertEqual(rep.completed_flows, 8)
            # 1 idle_expiry (10.0.0.1) + 3 eligible EOF (10.0.0.3 TCP, 10.0.0.9 UDP, 10.0.0.13 ICMP) = 4
            self.assertEqual(rep.ml_predictions, 4)
            # 10.0.0.9 is allowlist-suppressed -> 3 alerts created
            self.assertEqual(rep.ml_alerts, 3)
            self.assertEqual(rep.suppression["suppressed_by_allowlist"], 1)
            self.assertEqual(len(rep.suppression_observations), 1)
            self.assertEqual(rep.suppression_observations[0].source_ip, "10.0.0.9")
            self.assertEqual(
                eng.ml_eof_exclusions,
                {
                    "eof_tcp_incomplete_handshake": 1,
                    "eof_tcp_midstream_no_forward_syn": 1,
                    "eof_insufficient_packets": 2,
                },
            )
            # Policy callback restored after success
            self.assertEqual(policy.evaluate, orig_eval)

            # Finalization reasons & persistence/API
            reasons_by_src = {a["source_ip"]: a["evidence"]["finalization_reason"] for a in rep.alerts}
            self.assertEqual(
                reasons_by_src,
                {
                    "10.0.0.1": "idle_expiry",
                    "10.0.0.3": "eof_flush",
                    "10.0.0.13": "eof_flush",
                },
            )
            for a in rep.alerts:
                db_alert = alert_repo.get_by_id(a["alert_id"])
                assert db_alert is not None
                self.assertEqual(db_alert.evidence["finalization_reason"], reasons_by_src[a["source_ip"]])

            # Repeated flush produces zero duplicate predictions or alerts
            repeat_res = eng.flush_ml_flows(expire_active=True)
            self.assertEqual(repeat_res.ml_results, [])
            self.assertEqual(eng.ml_predictions_count, 4)

            # Exception during EOF flush still restores policy.evaluate
            pol2 = SuppressionPolicy(entries=[AllowlistEntry(network="10.0.0.9", direction="source")])
            orig_eval2 = pol2.evaluate
            eng2 = RuleEngine(rules=[], ml_detector=MLDetector(bundle_path=bundle), ml_enabled=True, suppression_policy=pol2)
            with patch.object(eng2, "flush_ml_flows", side_effect=RuntimeError("eof boom")):
                with self.assertRaises(RuntimeError):
                    replay_pcap(pcap, rule_engine=eng2, flush_active_at_eof=True)
            self.assertEqual(pol2.evaluate, orig_eval2)

            # Empty PCAP and no-ML-model safety
            empty_pcap = _write_pcap(tmp / "empty.pcap", [])
            rep_empty = replay_pcap(empty_pcap, rule_engine=RuleEngine(rules=[], ml_detector=MLDetector(bundle_path=bundle), ml_enabled=True))
            self.assertTrue(rep_empty.success)
            self.assertEqual(rep_empty.ml_predictions, 0)
            self.assertEqual(rep_empty.errors, [])

            rep_nomodel = replay_pcap(pcap, rule_engine=RuleEngine(rules=[], ml_detector=None, ml_enabled=False))
            self.assertTrue(rep_nomodel.success)
            self.assertEqual(rep_nomodel.ml_predictions, 0)
            self.assertEqual(rep_nomodel.ml_alerts, 0)

            # Live shutdown uses shutdown_flush
            ctrl = MonitoringController(rule_engine=RuleEngine(rules=[], ml_detector=MLDetector(bundle_path=bundle), ml_enabled=True))
            ctrl._process_metadata_record(
                {"timestamp": 1700000200.0, "src_ip": "192.168.1.50", "dst_ip": "192.168.1.1", "src_port": 50000, "dst_port": 443, "protocol": "UDP", "length": 100, "ip_length": 86}
            )
            ctrl._process_metadata_record(
                {"timestamp": 1700000200.5, "src_ip": "192.168.1.50", "dst_ip": "192.168.1.1", "src_port": 50000, "dst_port": 443, "protocol": "UDP", "length": 100, "ip_length": 86}
            )
            shutdown_res = ctrl.rule_engine.flush_ml_flows(expire_active=True, finalization_reason="shutdown_flush")
            self.assertEqual(len(shutdown_res.alerts_created), 1)
            self.assertEqual(shutdown_res.alerts_created[0].evidence["finalization_reason"], "shutdown_flush")

            # API serialization preserves finalization_reason
            app = create_app(controller=ctrl)
            api_items = app.test_client().get("/api/alerts").get_json()["data"]["items"]
            self.assertEqual(api_items[0]["evidence"]["finalization_reason"], "shutdown_flush")

    def test_suppression_observation_finalization_provenance_and_compat(self) -> None:
        """Batch 6: SuppressionObservation preserves finalization_reason for EOF, idle_expiry, and rule=None."""
        import joblib
        from netsentry.detection.rule_engine import RuleEngine
        from netsentry.detection.rules import SynScanRule
        from netsentry.detection.suppression import AllowlistEntry, SuppressionPolicy
        from netsentry.evaluation.benchmark import SuppressionObservation
        from netsentry.evaluation.session_eval import _align_suppressions
        from netsentry.features.feature_extractor import FEATURE_NAMES, PROTOCOL_ENCODING
        from netsentry.ml.ml_detector import MLDetector

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            tmp = Path(tmpdir)
            bundle = tmp / "stub_sup_obs.joblib"
            joblib.dump(
                {
                    "model": _AlwaysSuspiciousEOFStub(),
                    "feature_names": list(FEATURE_NAMES),
                    "protocol_encoding": dict(PROTOCOL_ENCODING),
                    "model_name": "StubRF",
                    "model_version": "1.0.0",
                    "threshold": 0.5,
                    "dataset_name": "UNSW-NB15",
                    "training_metadata": {},
                },
                bundle,
            )

            e1 = Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
            e2 = Ether(src="66:77:88:99:aa:bb", dst="00:11:22:33:44:55")

            def _pkt(frame, ts: float):
                frame.time = ts
                return frame

            pkts = [
                # A. Idle-expired UDP flow (allowlisted via 10.0.1.1) -> idle_expiry
                _pkt(e1 / IP(src="10.0.1.1", dst="10.0.1.2") / UDP(sport=40000, dport=53), BASE_TS + 0.0),
                _pkt(e2 / IP(src="10.0.1.2", dst="10.0.1.1") / UDP(sport=53, dport=40000), BASE_TS + 0.5),
                # B. Ordinary SynScanRule finding (allowlisted via 10.0.1.5) -> None
                _pkt(e1 / IP(src="10.0.1.5", dst="10.0.1.6") / TCP(sport=41000, dport=80, flags="S"), BASE_TS + 70.0),
                _pkt(e1 / IP(src="10.0.1.5", dst="10.0.1.6") / TCP(sport=41001, dport=81, flags="S"), BASE_TS + 70.1),
                # C. EOF-flushed TCP handshake (allowlisted via 10.0.1.3) -> eof_flush
                _pkt(e1 / IP(src="10.0.1.3", dst="10.0.1.4") / TCP(sport=42000, dport=443, flags="S"), BASE_TS + 71.0),
                _pkt(e2 / IP(src="10.0.1.4", dst="10.0.1.3") / TCP(sport=443, dport=42000, flags="SA"), BASE_TS + 71.5),
                _pkt(e1 / IP(src="10.0.1.3", dst="10.0.1.4") / TCP(sport=42000, dport=443, flags="A"), BASE_TS + 72.0),
            ]
            pcap = _write_pcap(tmp / "sup_prov.pcap", pkts)

            policy = SuppressionPolicy(
                entries=[
                    AllowlistEntry(network="10.0.1.1", direction="source"),
                    AllowlistEntry(network="10.0.1.3", direction="source"),
                    AllowlistEntry(network="10.0.1.5", direction="source", rule_ids=frozenset({"RULE_SYN_SCAN"})),
                ]
            )
            eng = RuleEngine(
                rules=[SynScanRule(syn_threshold=2, min_distinct_ports=2, window_seconds=10.0)],
                ml_detector=MLDetector(bundle_path=bundle),
                ml_enabled=True,
                suppression_policy=policy,
            )
            rep = replay_pcap(pcap, rule_engine=eng, flush_active_at_eof=True)
            self.assertTrue(rep.success)
            self.assertEqual(rep.suppression["suppressed_by_allowlist"], 3)
            self.assertEqual(len(rep.suppression_observations), 3)

            by_src = {o.source_ip: o for o in rep.suppression_observations}
            self.assertEqual(by_src["10.0.1.1"].finalization_reason, "idle_expiry")
            self.assertEqual(by_src["10.0.1.1"].reason, "allowlist_global")
            self.assertEqual(by_src["10.0.1.3"].finalization_reason, "eof_flush")
            self.assertEqual(by_src["10.0.1.3"].reason, "allowlist_global")
            self.assertIsNone(by_src["10.0.1.5"].finalization_reason)
            self.assertEqual(by_src["10.0.1.5"].reason, "allowlist_rule")

            # Backward compatibility & JSON serialization
            legacy_obs = SuppressionObservation(
                rule_id="RULE_SYN_SCAN",
                source_ip="10.0.1.5",
                destination_ip="10.0.1.6",
                timestamp=BASE_TS + 70.1,
                reason="allowlist_rule",
            )
            self.assertIsNone(legacy_obs.finalization_reason)
            aligned = _align_suppressions([legacy_obs, by_src["10.0.1.3"]], 5.0)
            self.assertIsNone(aligned[0].finalization_reason)
            self.assertEqual(aligned[1].finalization_reason, "eof_flush")
            payload = json.loads(json.dumps(rep.to_dict()))
            self.assertEqual(len(payload["suppression_observations"]), 3)

    def test_ml_score_accumulator_and_replay_exclusions_observability(self) -> None:
        """Batch 3D2A: bounded score histogram, protocol counts, exclusions, and rates."""
        from netsentry.detection.suppression import AllowlistEntry, SuppressionPolicy
        from netsentry.evaluation.replay import MLScoreAccumulator
        from netsentry.ml.ml_detector import MLDetector, MLPredictionResult
        from tests.test_ml_detector import _StubProbabilityModel, _write_test_bundle

        # 1. Accumulator unit checks: empty, valid boundaries, invalid/non-finite, unknown proto -> OTHER
        acc = MLScoreAccumulator()
        empty_sum = acc.to_summary()
        self.assertEqual(empty_sum["count"], 0)
        self.assertIsNone(empty_sum["min"])
        self.assertIsNone(empty_sum["max"])
        self.assertIsNone(empty_sum["median_approx"])
        self.assertIsNone(empty_sum["p95_approx"])
        self.assertEqual(len(empty_sum["histogram_counts"]), 100)

        acc.observe(MLPredictionResult(success=True, predicted_label=0, is_suspicious=False, probability=0.0, threshold=0.35, protocol="TCP"))
        acc.observe(MLPredictionResult(success=True, predicted_label=1, is_suspicious=True, probability=0.35, threshold=0.35, protocol="UDP"))
        acc.observe(MLPredictionResult(success=True, predicted_label=1, is_suspicious=True, probability=1.0, threshold=0.35, protocol="GRE"))
        acc.observe(MLPredictionResult(success=True, predicted_label=0, is_suspicious=False, probability=float("nan"), threshold=0.35, protocol="ICMP"))
        acc.observe(MLPredictionResult(success=True, predicted_label=0, is_suspicious=False, probability=1.5, threshold=0.35, protocol="TCP"))
        acc.observe(MLPredictionResult(success=False, error="failed", protocol="TCP"))

        s = acc.to_summary()
        self.assertEqual(s["count"], 3)
        self.assertEqual(s["invalid_score_count"], 2)
        self.assertEqual(s["min"], 0.0)
        self.assertEqual(s["max"], 1.0)
        self.assertEqual(s["histogram_counts"][0], 1)
        self.assertEqual(s["histogram_counts"][35], 1)
        self.assertEqual(s["histogram_counts"][99], 1)
        self.assertEqual(sum(s["histogram_counts"]), 3)
        self.assertTrue(s["is_approximate_percentiles"])
        self.assertIsNotNone(s["median_approx"])
        self.assertIsNotNone(s["p95_approx"])
        self.assertEqual(s["per_protocol_predictions"], {"TCP": 2, "UDP": 1, "ICMP": 1, "OTHER": 1})
        self.assertEqual(s["per_protocol_anomalies"], {"TCP": 0, "UDP": 1, "ICMP": 0, "OTHER": 1})

        # 2. Replay integration: exclusions + suppressed anomaly still counted in score stats + rates
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bundle = _write_test_bundle(tmp / "m.joblib", _StubProbabilityModel(0.80), threshold=0.50)
            pkts = [
                # 1-pkt UDP -> excluded (insufficient_packets)
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=50000, dport=53) / b"a",
                # 2-pkt midstream TCP -> excluded (tcp_midstream_no_forward_syn)
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.3", dst="10.0.0.4") / TCP(sport=50001, dport=80, flags="PA") / b"b",
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.4", dst="10.0.0.3") / TCP(sport=80, dport=50001, flags="A") / b"c",
                # 2-pkt eligible UDP -> scored & policy-suppressed
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.5", dst="10.0.0.99") / UDP(sport=50002, dport=443) / b"d",
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.5", dst="10.0.0.99") / UDP(sport=50002, dport=443) / b"e",
            ]
            timestamps = [BASE_TS, BASE_TS + 1.0, BASE_TS + 1.5, BASE_TS + 2.0, BASE_TS + 2.5]
            for pkt, ts in zip(pkts, timestamps):
                pkt.time = ts
            pcap = _write_pcap(tmp / "obs.pcap", pkts)

            policy = SuppressionPolicy(entries=[AllowlistEntry(network="10.0.0.99", direction="destination")])
            eng = RuleEngine(rules=[], ml_detector=MLDetector(bundle_path=bundle), ml_enabled=True, suppression_policy=policy)
            rep = replay_pcap(pcap, rule_engine=eng)
            self.assertEqual(rep.ml_exclusions, {"insufficient_packets": 1, "tcp_midstream_no_forward_syn": 1})
            self.assertEqual(rep.ml_successful_predictions, 1)
            self.assertEqual(rep.ml_anomaly_predictions, 1)
            self.assertEqual(rep.ml_alerts, 0)
            self.assertEqual(rep.ml_score_summary["count"], 1)
            self.assertAlmostEqual(rep.ml_score_summary["min"], 0.80)
            self.assertAlmostEqual(rep.ml_score_summary["max"], 0.80)
            self.assertEqual(rep.ml_score_summary["per_protocol_anomalies"]["UDP"], 1)
            self.assertAlmostEqual(rep.ml_anomaly_rate or 0.0, 1.0)
            self.assertAlmostEqual(rep.ml_suppression_rate or 0.0, 1.0)

            # ML disabled -> zero scores, None rates, valid JSON
            rep_off = replay_pcap(pcap)
            self.assertEqual(rep_off.ml_successful_predictions, 0)
            self.assertEqual(rep_off.ml_score_summary["count"], 0)
            self.assertIsNone(rep_off.ml_anomaly_rate)
            self.assertIsNone(rep_off.ml_suppression_rate)
            json.loads(json.dumps(rep.to_dict()))


class TestSharedMetadataStreamReplay(unittest.TestCase):
    """Tests for the shared _replay_metadata_stream() helper."""

    def _event(self, ts: float, *, src_ip="10.0.0.10", dst_ip="93.184.216.34", sport=50000, dport=443, proto="TCP", flags="PA", length=120, ip_length=106):
        return {
            "timestamp": ts,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "ip_version": 4,
            "protocol": proto,
            "src_port": sport,
            "dst_port": dport,
            "length": length,
            "ip_length": ip_length,
            "tcp_flags": flags,
            "icmp_type": None,
            "icmp_code": None,
        }

    def test_empty_stream_returns_clean_report(self):
        rep = replay_mod._replay_metadata_stream([], source_label="empty-stream")
        self.assertTrue(rep.success)
        self.assertEqual(rep.pcap_path, "empty-stream")
        self.assertEqual(rep.packets_read, 0)
        self.assertEqual(rep.valid_metadata_records, 0)
        self.assertEqual(rep.skipped_packets, 0)
        self.assertEqual(rep.total_alerts, 0)
        self.assertIsNone(rep.capture_start_timestamp)
        self.assertIsNone(rep.capture_end_timestamp)

    def test_invalid_events_are_skipped_without_mutating_state(self):
        events = [
            None,
            {"timestamp": BASE_TS, "src_ip": "bad-ip", "dst_ip": "10.0.0.2", "protocol": "TCP", "length": 60},
            {"timestamp": BASE_TS, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "protocol": "TCP", "length": 60, "payload": "secret"},
            self._event(BASE_TS + 1.0, proto="UDP", flags=None, dport=53),
            self._event(BASE_TS + 2.0, proto="UDP", flags=None, dport=53),
        ]
        rep = replay_mod._replay_metadata_stream(events, source_label="mixed-stream")
        self.assertTrue(rep.success)
        self.assertEqual(rep.packets_read, 5)
        self.assertEqual(rep.valid_metadata_records, 2)
        self.assertEqual(rep.skipped_packets, 3)
        self.assertEqual(rep.total_flows_observed, 1)
        self.assertAlmostEqual(rep.capture_start_timestamp or 0.0, BASE_TS + 1.0, places=6)
        self.assertAlmostEqual(rep.capture_end_timestamp or 0.0, BASE_TS + 2.0, places=6)

    def test_eof_flush_ml_provenance_and_suppression_provenance(self):
        from netsentry.ml.ml_detector import MLDetector
        from netsentry.detection.suppression import AllowlistEntry, SuppressionPolicy
        from tests.test_ml_detector import _StubProbabilityModel, _write_test_bundle

        with tempfile.TemporaryDirectory() as tmpdir:
            bundle = _write_test_bundle(
                Path(tmpdir) / "eof_stub.joblib",
                _StubProbabilityModel(0.90),
                threshold=0.50,
            )
            policy = SuppressionPolicy(
                entries=[AllowlistEntry(network="10.0.0.99", direction="destination")]
            )
            eng = RuleEngine(
                rules=[],
                ml_detector=MLDetector(bundle_path=bundle),
                ml_enabled=True,
                suppression_policy=policy,
            )
            events = [
                # Eligible TCP handshake + payload, active at EOF -> suppressed by destination allowlist
                self._event(BASE_TS, dst_ip="10.0.0.99", flags="S"),
                self._event(BASE_TS + 0.1, src_ip="10.0.0.99", dst_ip="10.0.0.10", sport=443, dport=50000, flags="SA"),
                self._event(BASE_TS + 0.2, dst_ip="10.0.0.99", flags="A"),
                # Eligible UDP flow active at EOF -> unsuppressed eof_flush ML alert
                self._event(BASE_TS + 1.0, dst_ip="10.0.0.50", proto="UDP", flags=None, sport=51000, dport=443),
                self._event(BASE_TS + 2.0, dst_ip="10.0.0.50", proto="UDP", flags=None, sport=51000, dport=443),
            ]
            rep = replay_mod._replay_metadata_stream(events, rule_engine=eng)
            self.assertTrue(rep.success)
            self.assertEqual(rep.ml_alerts, 1)
            self.assertEqual(rep.alerts[0]["evidence"]["finalization_reason"], "eof_flush")
            self.assertEqual(len(rep.suppression_observations), 1)
            self.assertEqual(rep.suppression_observations[0].finalization_reason, "eof_flush")
            self.assertEqual(
                rep.ml_accounting_by_finalization_reason.get("eof_flush", {}).get("alerts_emitted"),
                1,
            )
            self.assertEqual(
                rep.ml_accounting_by_finalization_reason.get("eof_flush", {}).get("policy_suppressed"),
                1,
            )

    def test_callback_restored_on_stream_exception(self):
        eng = RuleEngine(rules=[])
        orig_eval = eng.suppression_policy.evaluate

        def _failing_stream():
            yield self._event(BASE_TS)
            raise RuntimeError("boom-stream")

        rep = replay_mod._replay_metadata_stream(
            _failing_stream(),
            rule_engine=eng,
            flush_active_at_eof=False,
        )
        self.assertFalse(rep.success)
        self.assertTrue(any("boom-stream" in err for err in rep.errors))
        self.assertEqual(eng.suppression_policy.evaluate, orig_eval)

    def test_max_packets_and_repeated_flush_idempotency(self):
        events = [
            self._event(BASE_TS + i, proto="UDP", flags=None, dport=53)
            for i in range(5)
        ]
        eng = RuleEngine(rules=[])
        rep = replay_mod._replay_metadata_stream(events, max_packets=2, rule_engine=eng)
        self.assertTrue(rep.success)
        self.assertEqual(rep.packets_read, 2)
        self.assertEqual(rep.valid_metadata_records, 2)
        # Subsequent flush does not duplicate alerts or flows
        second_flush = eng.flush_ml_flows(
            expire_active=True,
            finalization_reason="eof_flush",
            enforce_eof_eligibility=True,
        )
        self.assertEqual(len(second_flush.ml_results), 0)

    def test_pcap_and_stream_equivalence(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pkts = [
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.10", dst="10.0.0.20") / TCP(sport=50000, dport=80, flags="S") / Raw(b"x"),
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.20", dst="10.0.0.10") / TCP(sport=80, dport=50000, flags="SA"),
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.10", dst="10.0.0.20") / TCP(sport=50000, dport=80, flags="A"),
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.10", dst="10.0.0.20") / TCP(sport=50000, dport=80, flags="PA") / Raw(b"hello"),
            ]
            for idx, pkt in enumerate(pkts):
                pkt.time = BASE_TS + idx * 0.5
            pcap = _write_pcap(Path(tmpdir) / "equiv.pcap", pkts)

            from netsentry.capture.packet_sniffer import extract_packet_metadata

            stream = [extract_packet_metadata(p) for p in pkts]
            rep_pcap = replay_pcap(pcap)
            rep_stream = replay_mod._replay_metadata_stream(stream)
            self.assertEqual(rep_pcap.packets_read, rep_stream.packets_read)
            self.assertEqual(rep_pcap.valid_metadata_records, rep_stream.valid_metadata_records)
            self.assertEqual(rep_pcap.skipped_packets, rep_stream.skipped_packets)
            self.assertEqual(rep_pcap.total_flows_observed, rep_stream.total_flows_observed)
            self.assertEqual(rep_pcap.total_alerts, rep_stream.total_alerts)
            self.assertEqual(rep_pcap.capture_start_timestamp, rep_stream.capture_start_timestamp)
            self.assertEqual(rep_pcap.capture_end_timestamp, rep_stream.capture_end_timestamp)


if __name__ == "__main__":
    unittest.main()
