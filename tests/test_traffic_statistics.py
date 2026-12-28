"""Unit tests for netsentry.features.traffic_statistics."""

import unittest

from netsentry.features.traffic_statistics import TrafficStatisticsCalculator


class TestTrafficStatistics(unittest.TestCase):
    """Tests empty-state safety, protocol percentages, and volume buckets."""

    def test_empty_traffic_statistics_return_safe_zero_values(self) -> None:
        """Empty calculator returns zero totals and does not divide by zero."""
        calc = TrafficStatisticsCalculator()
        summary = calc.compute_summary()

        self.assertEqual(summary.total_packets, 0)
        self.assertEqual(summary.total_bytes, 0)
        self.assertEqual(summary.protocol_counts, {})
        self.assertEqual(summary.protocol_percentages, {})
        self.assertEqual(summary.average_packet_size, 0.0)
        self.assertEqual(summary.active_flow_count, 0)
        self.assertEqual(summary.completed_flow_count, 0)
        self.assertEqual(summary.volume_over_time, [])

    def test_protocol_percentages_and_volume_over_time(self) -> None:
        """Protocol percentages sum to 100.0 and buckets aggregate volume."""
        calc = TrafficStatisticsCalculator(bucket_seconds=1.0)
        calc.record_packet("TCP", 100, timestamp=1000.2)
        calc.record_packet("TCP", 200, timestamp=1000.8)
        calc.record_packet("UDP", 60, timestamp=1001.1)
        calc.record_packet("ICMP", 40, timestamp=1001.9)

        summary = calc.compute_summary(
            active_flow_count=2, completed_flow_count=1
        )
        self.assertEqual(summary.total_packets, 4)
        self.assertEqual(summary.total_bytes, 400)
        self.assertAlmostEqual(summary.average_packet_size, 100.0)
        self.assertEqual(summary.protocol_counts, {"TCP": 2, "UDP": 1, "ICMP": 1})
        self.assertAlmostEqual(
            sum(summary.protocol_percentages.values()), 100.0
        )
        self.assertEqual(summary.protocol_percentages["TCP"], 50.0)
        self.assertEqual(summary.active_flow_count, 2)
        self.assertEqual(summary.completed_flow_count, 1)
        self.assertEqual(
            summary.volume_over_time,
            [
                {"bucket_start": 1000.0, "packets": 2, "bytes": 300},
                {"bucket_start": 1001.0, "packets": 2, "bytes": 100},
            ],
        )

    def test_out_of_order_time_bucket_eviction(self) -> None:
        """Evicts the chronologically oldest bucket even with out-of-order arrivals."""
        calc = TrafficStatisticsCalculator(bucket_seconds=1.0, max_buckets=2)
        calc.record_packet("TCP", 100, timestamp=1002.0)
        calc.record_packet("TCP", 100, timestamp=1000.0)
        calc.record_packet("TCP", 100, timestamp=1001.0)

        summary = calc.compute_summary()
        bucket_starts = [b["bucket_start"] for b in summary.volume_over_time]
        self.assertEqual(bucket_starts, [1001.0, 1002.0])

    def test_invalid_statistics_arguments_raise_value_error(self) -> None:
        """Invalid constructor and record_packet arguments raise ValueError."""
        with self.assertRaises(ValueError):
            TrafficStatisticsCalculator(bucket_seconds=0)
        with self.assertRaises(ValueError):
            TrafficStatisticsCalculator(max_buckets=True)

        calc = TrafficStatisticsCalculator()
        with self.assertRaises(ValueError):
            calc.record_packet("", 100)
        with self.assertRaises(ValueError):
            calc.record_packet("TCP", -5)


if __name__ == "__main__":
    unittest.main()
