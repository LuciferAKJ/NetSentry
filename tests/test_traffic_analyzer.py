"""Unit tests for netsentry.features.traffic_analyzer."""

import unittest
from unittest.mock import patch

from netsentry.features.traffic_analyzer import TrafficAnalyzer


class TestTrafficAnalyzer(unittest.TestCase):
    """Tests integrated flow tracking, feature extraction, and summaries."""

    def test_multiple_flows_analyzed_independently_without_payloads(self) -> None:
        """Multiple flows produce independent feature vectors and no raw payloads."""
        analyzer = TrafficAnalyzer(idle_timeout=30.0)
        records = [
            {
                "timestamp": 1000.0,
                "src_ip": "192.168.1.70",
                "dst_ip": "93.184.216.34",
                "protocol": "TCP",
                "src_port": 54321,
                "dst_port": 443,
                "length": 100,
                "payload": "SHOULD_NOT_BE_RETAINED",
            },
            {
                "timestamp": 1002.0,
                "src_ip": "93.184.216.34",
                "dst_ip": "192.168.1.70",
                "protocol": "TCP",
                "src_port": 443,
                "dst_port": 54321,
                "length": 200,
            },
            {
                "timestamp": 1003.0,
                "src_ip": "192.168.1.70",
                "dst_ip": "8.8.8.8",
                "protocol": "UDP",
                "src_port": 55000,
                "dst_port": 53,
                "length": 60,
            },
        ]

        updated = analyzer.process_packets(records, current_time=1003.0)
        self.assertEqual(len(updated), 3)

        active_features = analyzer.get_active_flow_features()
        self.assertEqual(len(active_features), 2)
        self.assertNotIn("SHOULD_NOT_BE_RETAINED", str(active_features))
        self.assertNotIn(
            "SHOULD_NOT_BE_RETAINED", str(analyzer.flow_tracker.get_active_flows())
        )

        summary = analyzer.get_summary(window_seconds=2.0, current_time=1003.0)
        self.assertEqual(summary["total_packets"], 3)
        self.assertEqual(summary["total_bytes"], 360)
        self.assertEqual(summary["active_flow_count"], 2)
        self.assertEqual(summary["window"]["total_packets"], 2)
        self.assertEqual(summary["window"]["total_bytes"], 260)

    def test_invalid_metadata_is_ignored_in_analyzer(self) -> None:
        """Invalid metadata does not pollute statistics or flow counts."""
        analyzer = TrafficAnalyzer()
        self.assertIsNone(analyzer.process_packet({"src_ip": "1.1.1.1"}))
        summary = analyzer.get_summary()
        self.assertEqual(summary["total_packets"], 0)
        self.assertEqual(summary["active_flow_count"], 0)

    def test_expire_idle_flows_and_completed_features_clear(self) -> None:
        """TrafficAnalyzer expires idle flows and clears completed features."""
        analyzer = TrafficAnalyzer(idle_timeout=5.0)
        analyzer.process_packet(
            {
                "timestamp": 100.0,
                "src_ip": "192.168.1.70",
                "dst_ip": "8.8.8.8",
                "protocol": "UDP",
                "src_port": 50000,
                "dst_port": 53,
                "length": 64,
            },
            current_time=100.0,
        )
        expired = analyzer.expire_idle_flows(current_time=110.0)
        self.assertEqual(len(expired), 1)

        completed_features = analyzer.get_completed_flow_features(clear=True)
        self.assertEqual(len(completed_features), 1)
        self.assertEqual(analyzer.get_completed_flow_features(), [])

    def test_identical_timestamp_reuse_for_unknown_timestamp(self) -> None:
        """Unknown timestamp resolves once and is reused across all components."""
        analyzer = TrafficAnalyzer()
        with patch(
            "netsentry.features.traffic_analyzer.parse_metadata_timestamp",
            return_value=1234.5,
        ) as mock_parse:
            flow = analyzer.process_packet(
                {
                    "timestamp": "Unknown",
                    "src_ip": "192.168.1.70",
                    "dst_ip": "1.1.1.1",
                    "protocol": "ICMP",
                    "src_port": None,
                    "dst_port": None,
                    "length": 64,
                }
            )
        mock_parse.assert_called_once()
        assert flow is not None
        self.assertEqual(flow.first_seen, 1234.5)
        self.assertEqual(flow.last_seen, 1234.5)
        summary = analyzer.get_summary(window_seconds=5.0, current_time=1235.0)
        self.assertEqual(summary["volume_over_time"][0]["bucket_start"], 1234.0)
        self.assertEqual(summary["window"]["total_packets"], 1)

    def test_invalid_analyzer_and_window_arguments(self) -> None:
        """Invalid TrafficAnalyzer and window_seconds values raise ValueError."""
        with self.assertRaises(ValueError):
            TrafficAnalyzer(max_window_events=0)

        analyzer = TrafficAnalyzer()
        for bad_window in (True, 0, -1, float("nan")):
            with self.subTest(bad_window=bad_window):
                with self.assertRaises(ValueError):
                    analyzer.get_window_statistics(
                        window_seconds=bad_window  # type: ignore[arg-type]
                    )


if __name__ == "__main__":
    unittest.main()
