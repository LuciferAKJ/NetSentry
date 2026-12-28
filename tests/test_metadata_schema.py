"""Tests for NetSentry's canonical metadata event schema (netsentry.metadata.v1)."""

import json
import math
import unittest

from scapy.all import Ether, ICMP, IP, IPv6, Raw, TCP, UDP

from netsentry.capture.metadata_schema import (
    ALLOWED_METADATA_FIELDS,
    METADATA_SCHEMA_VERSION,
    MetadataValidationError,
    normalize_metadata_event,
    serialize_metadata_event,
    validate_metadata_event,
)
from netsentry.capture.packet_sniffer import extract_packet_metadata


def _base_tcp_event(**overrides):
    event = {
        "timestamp": 1700000000.125,
        "src_ip": "192.168.1.10",
        "dst_ip": "93.184.216.34",
        "ip_version": 4,
        "protocol": "TCP",
        "src_port": 54321,
        "dst_port": 443,
        "length": 74,
        "ip_length": 60,
        "tcp_flags": "S",
        "icmp_type": None,
        "icmp_code": None,
    }
    event.update(overrides)
    return event


class TestMetadataSchema(unittest.TestCase):
    """Strict allowlist validation and normalization for netsentry.metadata.v1."""

    def test_schema_version_and_allowlist_constants(self):
        self.assertEqual(METADATA_SCHEMA_VERSION, "netsentry.metadata.v1")
        self.assertEqual(
            ALLOWED_METADATA_FIELDS,
            (
                "timestamp",
                "src_ip",
                "dst_ip",
                "ip_version",
                "protocol",
                "src_port",
                "dst_port",
                "length",
                "ip_length",
                "tcp_flags",
                "icmp_type",
                "icmp_code",
            ),
        )

    def test_valid_ipv4_tcp_event_normalizes_and_validates(self):
        ev = _base_tcp_event()
        self.assertTrue(validate_metadata_event(ev))
        norm = normalize_metadata_event(ev)
        self.assertEqual(set(norm.keys()), set(ALLOWED_METADATA_FIELDS))
        self.assertEqual(norm["ip_version"], 4)
        self.assertEqual(norm["protocol"], "TCP")
        self.assertEqual(norm["tcp_flags"], "S")

    def test_valid_ipv4_udp_event(self):
        ev = _base_tcp_event(
            protocol="udp",
            src_port=5353,
            dst_port=53,
            tcp_flags=None,
        )
        norm = normalize_metadata_event(ev)
        self.assertEqual(norm["protocol"], "UDP")
        self.assertIsNone(norm["tcp_flags"])

    def test_valid_ipv4_icmp_event(self):
        ev = _base_tcp_event(
            protocol="ICMP",
            src_port=None,
            dst_port=None,
            tcp_flags=None,
            icmp_type=8,
            icmp_code=0,
        )
        norm = normalize_metadata_event(ev)
        self.assertEqual(norm["protocol"], "ICMP")
        self.assertEqual(norm["icmp_type"], 8)
        self.assertEqual(norm["icmp_code"], 0)
        self.assertIsNone(norm["src_port"])
        self.assertIsNone(norm["dst_port"])

    def test_valid_ipv6_event_derives_and_normalizes_addresses(self):
        ev = _base_tcp_event(
            src_ip="2001:0db8:0000:0000:0000:0000:0000:0001",
            dst_ip="2606:4700:7::da",
            ip_version=None,
        )
        norm = normalize_metadata_event(ev)
        self.assertEqual(norm["ip_version"], 6)
        self.assertEqual(norm["src_ip"], "2001:db8::1")
        self.assertEqual(norm["dst_ip"], "2606:4700:7::da")

    def test_extract_packet_metadata_compatibility(self):
        src_mac = "02:00:00:00:00:01"
        dst_mac = "02:00:00:00:00:02"
        pkts = [
            Ether(src=src_mac, dst=dst_mac) / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80, flags="PA") / Raw(b"secret"),
            Ether(src=src_mac, dst=dst_mac) / IPv6(src="fd00::1", dst="fd00::2") / UDP(sport=5000, dport=5353) / Raw(b"mdns"),
            Ether(src=src_mac, dst=dst_mac) / IP(src="10.0.0.1", dst="10.0.0.2") / ICMP(type=8, code=0),
        ]
        for idx, pkt in enumerate(pkts):
            pkt.time = 1700000100.0 + idx
            meta = extract_packet_metadata(pkt)
            self.assertIsNotNone(meta)
            assert meta is not None
            norm = normalize_metadata_event(meta)
            self.assertNotIn("secret", json.dumps(norm))
            self.assertNotIn("mdns", json.dumps(norm))
            self.assertEqual(norm["ip_version"], 6 if idx == 1 else 4)

    def test_rejects_unknown_and_payload_keys(self):
        for bad_key in ("payload", "raw", "raw_bytes", "extra_field", "packet_data"):
            ev = _base_tcp_event(**{bad_key: "abc"})
            with self.assertRaises(MetadataValidationError):
                normalize_metadata_event(ev)

    def test_rejects_disallowed_value_types(self):
        for bad_val in (b"bytes", bytearray(b"x"), memoryview(b"y"), {"a": 1}, ["x"], (1,), {"s"}):
            ev = _base_tcp_event(tcp_flags=bad_val)
            with self.assertRaises(MetadataValidationError):
                normalize_metadata_event(ev)

    def test_rejects_missing_required_fields(self):
        for req in ("timestamp", "src_ip", "dst_ip", "protocol", "length"):
            ev = _base_tcp_event()
            del ev[req]
            with self.assertRaises(MetadataValidationError):
                normalize_metadata_event(ev)

    def test_rejects_invalid_timestamps(self):
        for bad_ts in (None, True, False, -1.0, math.nan, math.inf, -math.inf, "", "Unknown", "not-a-date"):
            ev = _base_tcp_event(timestamp=bad_ts)
            with self.assertRaises(MetadataValidationError):
                normalize_metadata_event(ev)

    def test_normalizes_iso_utc_and_offset_timestamps(self):
        ev_z = _base_tcp_event(timestamp="2026-12-10T08:00:00.250Z")
        ev_off = _base_tcp_event(timestamp="2026-12-10T13:30:00.250+05:30")
        norm_z = normalize_metadata_event(ev_z)
        norm_off = normalize_metadata_event(ev_off)
        self.assertIsInstance(norm_z["timestamp"], float)
        self.assertAlmostEqual(norm_z["timestamp"], norm_off["timestamp"], places=6)

    def test_rejects_invalid_ip_and_mismatched_ip_version(self):
        with self.assertRaises(MetadataValidationError):
            normalize_metadata_event(_base_tcp_event(src_ip="not-an-ip"))
        with self.assertRaises(MetadataValidationError):
            normalize_metadata_event(_base_tcp_event(src_ip="10.0.0.1", dst_ip="fd00::1"))
        with self.assertRaises(MetadataValidationError):
            normalize_metadata_event(_base_tcp_event(src_ip="10.0.0.1", ip_version=6))
        with self.assertRaises(MetadataValidationError):
            normalize_metadata_event(_base_tcp_event(ip_version=5))
        with self.assertRaises(MetadataValidationError):
            normalize_metadata_event(_base_tcp_event(ip_version=True))

    def test_rejects_invalid_protocol(self):
        for bad_proto in ("", "HTTP", "GRE", 6, None):
            with self.assertRaises(MetadataValidationError):
                normalize_metadata_event(_base_tcp_event(protocol=bad_proto))

    def test_rejects_invalid_ports_and_booleans(self):
        for bad_port in (-1, 65536, True, False, "443", 443.0):
            with self.assertRaises(MetadataValidationError):
                normalize_metadata_event(_base_tcp_event(dst_port=bad_port))
            with self.assertRaises(MetadataValidationError):
                normalize_metadata_event(_base_tcp_event(src_port=bad_port))

    def test_rejects_invalid_lengths_and_ip_length(self):
        for bad_len in (-1, True, False, "64", 64.5, None):
            with self.assertRaises(MetadataValidationError):
                normalize_metadata_event(_base_tcp_event(length=bad_len))
        for bad_ip_len in (-1, True, False, "60", 60.5):
            with self.assertRaises(MetadataValidationError):
                normalize_metadata_event(_base_tcp_event(ip_length=bad_ip_len))
        norm = normalize_metadata_event(_base_tcp_event(ip_length=None))
        self.assertIsNone(norm["ip_length"])

    def test_validates_tcp_flags_and_rejects_invalid_flags(self):
        self.assertEqual(normalize_metadata_event(_base_tcp_event(tcp_flags=""))["tcp_flags"], "")
        self.assertEqual(normalize_metadata_event(_base_tcp_event(tcp_flags="sa"))["tcp_flags"], "SA")
        self.assertEqual(
            normalize_metadata_event(_base_tcp_event(tcp_flags="SYN,ACK"))["tcp_flags"],
            "SYN,ACK",
        )
        for bad_flags in ("XYZ", 16, True, "S|INVALID"):
            with self.assertRaises(MetadataValidationError):
                normalize_metadata_event(_base_tcp_event(tcp_flags=bad_flags))

    def test_rejects_invalid_icmp_fields(self):
        for bad_icmp in (-1, 256, True, False, "8"):
            with self.assertRaises(MetadataValidationError):
                normalize_metadata_event(
                    _base_tcp_event(protocol="ICMP", src_port=None, dst_port=None, tcp_flags=None, icmp_type=bad_icmp)
                )
            with self.assertRaises(MetadataValidationError):
                normalize_metadata_event(
                    _base_tcp_event(protocol="ICMP", src_port=None, dst_port=None, tcp_flags=None, icmp_code=bad_icmp)
                )

    def test_serialize_metadata_event_round_trips(self):
        ev = _base_tcp_event(ip_version=None, timestamp="2026-12-10T08:00:00Z")
        line = serialize_metadata_event(ev)
        parsed = json.loads(line)
        self.assertEqual(set(parsed.keys()), set(ALLOWED_METADATA_FIELDS))
        self.assertEqual(parsed["ip_version"], 4)
        self.assertTrue(validate_metadata_event(parsed))


if __name__ == "__main__":
    unittest.main()
