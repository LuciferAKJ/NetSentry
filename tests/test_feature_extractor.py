"""Unit tests for netsentry.features.feature_extractor."""

import unittest

from netsentry.features.feature_extractor import (
    FEATURE_NAMES,
    PROTOCOL_ENCODING,
    extract_batch_features,
    extract_feature_vector,
    extract_flow_features,
    extract_ml_flow_features,
    get_feature_schema,
)
from netsentry.features.flow_tracker import FlowKey, FlowRecord


class TestFeatureExtractor(unittest.TestCase):
    """Tests deterministic flow feature extraction and zero-duration handling."""

    def test_zero_duration_flow_avoids_division_by_zero(self) -> None:
        """Single-packet or zero-duration flows return 0.0 for rates."""
        key = FlowKey("192.168.1.70", 54321, "93.184.216.34", 443, "TCP")
        flow = FlowRecord(
            flow_key=key,
            initiator_ip="192.168.1.70",
            initiator_port=54321,
            responder_ip="93.184.216.34",
            responder_port=443,
            protocol="TCP",
            first_seen=1000.0,
            last_seen=1000.0,
            total_packets=1,
            total_bytes=120,
            forward_packets=1,
            reverse_packets=0,
            forward_bytes=120,
            reverse_bytes=0,
        )

        features = extract_flow_features(flow)
        self.assertEqual(features["flow_duration"], 0.0)
        self.assertEqual(features["avg_packet_size"], 120.0)
        self.assertEqual(features["packets_per_second"], 0.0)
        self.assertEqual(features["bytes_per_second"], 0.0)
        self.assertEqual(features["protocol_code"], PROTOCOL_ENCODING["TCP"])

    def test_average_packet_size_and_rates_calculation(self) -> None:
        """Multi-packet flow computes exact averages and per-second rates."""
        key = FlowKey("192.168.1.70", 50000, "8.8.8.8", 53, "UDP")
        flow = FlowRecord(
            flow_key=key,
            initiator_ip="192.168.1.70",
            initiator_port=50000,
            responder_ip="8.8.8.8",
            responder_port=53,
            protocol="UDP",
            first_seen=200.0,
            last_seen=202.0,
            total_packets=4,
            total_bytes=400,
            forward_packets=2,
            reverse_packets=2,
            forward_bytes=150,
            reverse_bytes=250,
        )

        features = extract_flow_features(flow)
        self.assertEqual(tuple(features.keys()), FEATURE_NAMES)
        self.assertAlmostEqual(features["flow_duration"], 2.0)
        self.assertAlmostEqual(features["avg_packet_size"], 100.0)
        self.assertAlmostEqual(features["packets_per_second"], 2.0)
        self.assertAlmostEqual(features["bytes_per_second"], 200.0)
        self.assertEqual(features["protocol_code"], PROTOCOL_ENCODING["UDP"])

        vector = extract_feature_vector(flow)
        self.assertEqual(len(vector), len(FEATURE_NAMES))
        self.assertEqual(vector[0], 4)

    def test_schema_and_batch_extraction(self) -> None:
        """Schema metadata matches FEATURE_NAMES and batch extraction preserves order."""
        schema = get_feature_schema()
        self.assertEqual(tuple(entry["name"] for entry in schema), FEATURE_NAMES)

        key = FlowKey("192.168.1.70", 0, "8.8.8.8", 0, "ICMP")
        flow = FlowRecord(
            flow_key=key,
            initiator_ip="192.168.1.70",
            initiator_port=None,
            responder_ip="8.8.8.8",
            responder_port=None,
            protocol="ICMP",
            first_seen=10.0,
            last_seen=10.0,
            total_packets=1,
            total_bytes=74,
            forward_packets=1,
            forward_bytes=74,
        )
        batch = extract_batch_features([flow])
        self.assertEqual(len(batch), 1)
        self.assertEqual(batch[0]["protocol_code"], PROTOCOL_ENCODING["ICMP"])

    def test_unrecognized_protocol_encodes_as_other(self) -> None:
        """Unknown protocol names deterministically encode to OTHER (0)."""
        key = FlowKey("192.168.1.70", 1234, "192.168.1.1", 80, "GRE")
        flow = FlowRecord(
            flow_key=key,
            initiator_ip="192.168.1.70",
            initiator_port=1234,
            responder_ip="192.168.1.1",
            responder_port=80,
            protocol="GRE",
            first_seen=10.0,
            last_seen=12.0,
            total_packets=2,
            total_bytes=120,
        )
        features = extract_flow_features(flow)
        self.assertEqual(features["protocol_code"], PROTOCOL_ENCODING["OTHER"])

    def test_extract_ml_flow_features_uses_ip_bytes_and_rejects_incomplete(self) -> None:
        """ML extraction uses IP bytes while extract_flow_features preserves L2 bytes."""
        key = FlowKey("192.168.1.70", 50000, "8.8.8.8", 53, "UDP")
        flow = FlowRecord(
            flow_key=key,
            initiator_ip="192.168.1.70",
            initiator_port=50000,
            responder_ip="8.8.8.8",
            responder_port=53,
            protocol="UDP",
            first_seen=200.0,
            last_seen=202.0,
            total_packets=4,
            total_bytes=456,
            forward_packets=2,
            reverse_packets=2,
            forward_bytes=178,
            reverse_bytes=278,
            total_ip_bytes=400,
            forward_ip_bytes=150,
            reverse_ip_bytes=250,
            ip_bytes_complete=True,
        )

        ml_feats = extract_ml_flow_features(flow)
        self.assertEqual(tuple(ml_feats.keys()), FEATURE_NAMES)
        self.assertEqual(ml_feats["total_bytes"], 400)
        self.assertEqual(ml_feats["forward_bytes"], 150)
        self.assertEqual(ml_feats["reverse_bytes"], 250)
        self.assertAlmostEqual(ml_feats["avg_packet_size"], 100.0)
        self.assertAlmostEqual(ml_feats["bytes_per_second"], 200.0)

        l2_feats = extract_flow_features(flow)
        self.assertEqual(l2_feats["total_bytes"], 456)
        self.assertEqual(l2_feats["forward_bytes"], 178)
        self.assertEqual(l2_feats["reverse_bytes"], 278)

        incomplete = FlowRecord(
            flow_key=key,
            initiator_ip="192.168.1.70",
            initiator_port=50000,
            responder_ip="8.8.8.8",
            responder_port=53,
            protocol="UDP",
            first_seen=200.0,
            last_seen=202.0,
            total_packets=4,
            total_bytes=456,
            forward_packets=2,
            reverse_packets=2,
            forward_bytes=178,
            reverse_bytes=278,
            total_ip_bytes=0,
            ip_bytes_complete=False,
        )
        with self.assertRaises(ValueError):
            extract_ml_flow_features(incomplete)


if __name__ == "__main__":
    unittest.main()
