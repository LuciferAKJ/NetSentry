"""Unit tests for netsentry.storage.flow_repository."""

from pathlib import Path
import tempfile
import unittest

from netsentry.features.flow_tracker import FlowKey, FlowRecord, make_flow_key
from netsentry.storage import (
    DatabaseManager,
    FlowRepository,
    serialize_flow_key,
)


def _make_flow(
    src_ip: str = "192.168.1.70",
    dst_ip: str = "93.184.216.34",
    src_port: int | None = 54321,
    dst_port: int | None = 443,
    protocol: str = "TCP",
    first_seen: float = 100.0,
    last_seen: float = 102.0,
) -> FlowRecord:
    key = make_flow_key(src_ip, dst_ip, src_port, dst_port, protocol)
    return FlowRecord(
        flow_key=key,
        initiator_ip=src_ip,
        initiator_port=src_port,
        responder_ip=dst_ip,
        responder_port=dst_port,
        protocol=protocol,
        first_seen=first_seen,
        last_seen=last_seen,
        total_packets=4,
        total_bytes=400,
        forward_packets=2,
        reverse_packets=2,
        forward_bytes=150,
        reverse_bytes=250,
        syn_count=2,
        ack_count=3,
        fin_count=1,
        rst_count=0,
        psh_count=1,
    )


class TestFlowRepository(unittest.TestCase):
    """Tests FlowRepository persistence, batch rollback, keys, and queries."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db = DatabaseManager(db_path=Path(self.tmpdir.name) / "flows.db")
        self.db.initialize()
        self.repo = FlowRepository(self.db)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_save_and_get_by_id_preserves_stats_and_flags(self) -> None:
        """Persisted flow preserves directional counters, rates, and 5 TCP flags."""
        flow = _make_flow()
        row_id = self.repo.save(flow)
        self.assertGreaterEqual(row_id, 1)

        stored = self.repo.get_by_id(row_id)
        self.assertIsNotNone(stored)
        assert stored is not None
        self.assertEqual(stored.source_ip, "192.168.1.70")
        self.assertEqual(stored.destination_ip, "93.184.216.34")
        self.assertEqual(stored.forward_packets, 2)
        self.assertEqual(stored.reverse_packets, 2)
        self.assertEqual(stored.forward_bytes, 150)
        self.assertEqual(stored.reverse_bytes, 250)
        self.assertAlmostEqual(stored.flow_duration, 2.0)
        self.assertAlmostEqual(stored.avg_packet_size, 100.0)
        self.assertAlmostEqual(stored.packets_per_second, 2.0)
        self.assertAlmostEqual(stored.bytes_per_second, 200.0)
        self.assertEqual(stored.syn_count, 2)
        self.assertEqual(stored.ack_count, 3)
        self.assertEqual(stored.fin_count, 1)
        self.assertEqual(stored.rst_count, 0)
        self.assertEqual(stored.psh_count, 1)

    def test_ipv4_ipv6_and_none_vs_zero_port_flow_keys_unique(self) -> None:
        """Canonical JSON flow keys never collide across IPv6 colons or None/0 ports."""
        k_v4 = make_flow_key("192.168.1.1", "10.0.0.1", 0, 80, "TCP")
        k_v6 = make_flow_key("2001:db8::1", "2001:db8::2", 50000, 443, "TCP")
        k_none = FlowKey("192.168.1.1", None, "10.0.0.1", None, "OTHER")
        k_zero = FlowKey("192.168.1.1", 0, "10.0.0.1", 0, "OTHER")

        keys = {
            serialize_flow_key(k_v4),
            serialize_flow_key(k_v6),
            serialize_flow_key(k_none),
            serialize_flow_key(k_zero),
        }
        self.assertEqual(len(keys), 4)

    def test_multiple_completed_flows_same_five_tuple_stored_independently(self) -> None:
        """Repeated completed flows with the same 5-tuple get distinct DB IDs."""
        f1 = _make_flow(first_seen=100.0, last_seen=101.0)
        f2 = _make_flow(first_seen=200.0, last_seen=205.0)
        id1 = self.repo.save(f1)
        id2 = self.repo.save(f2)
        self.assertNotEqual(id1, id2)
        self.assertEqual(self.repo.count_flows(), 2)

    def test_save_many_and_batch_rollback_on_failure(self) -> None:
        """save_many persists atomically and rolls back entirely on failure."""
        ids = self.repo.save_many(
            [
                _make_flow(last_seen=101.0),
                _make_flow(protocol="UDP", dst_port=53, last_seen=102.0),
            ]
        )
        self.assertEqual(len(ids), 2)
        self.assertEqual(self.repo.count_flows(), 2)

        with self.assertRaises(TypeError):
            self.repo.save_many([_make_flow(), "bad-flow"])  # type: ignore[list-item]

        # Count must remain 2 (no partial insert)
        self.assertEqual(self.repo.count_flows(), 2)

    def test_filtering_pagination_ordering_and_invalid_inputs(self) -> None:
        """list_flows filters, paginates, and orders newest first."""
        self.repo.save(_make_flow(protocol="TCP", last_seen=100.0))
        self.repo.save(_make_flow(protocol="UDP", dst_port=53, last_seen=200.0))
        self.repo.save(_make_flow(src_ip="10.0.0.5", protocol="ICMP", src_port=None, dst_port=None, last_seen=200.0))

        listed = self.repo.list_flows(limit=2, offset=0)
        self.assertEqual(len(listed), 2)
        self.assertEqual(listed[0].protocol, "ICMP")
        self.assertIsNone(listed[0].source_port)

        self.assertEqual(self.repo.count_flows(protocol="udp"), 1)
        self.assertEqual(self.repo.count_flows(source_ip="10.0.0.5"), 1)

        with self.assertRaises(ValueError):
            self.repo.get_by_id(0)
        with self.assertRaises(ValueError):
            self.repo.list_flows(limit=501)

    def test_zero_duration_flow_round_trip_and_pagination_boundaries(self) -> None:
        """Zero-duration flows preserve 0.0 rates and pagination bounds work."""
        flow = _make_flow(first_seen=500.0, last_seen=500.0)
        flow_id = self.repo.save(flow)
        stored = self.repo.get_by_id(flow_id)
        assert stored is not None
        self.assertEqual(stored.flow_duration, 0.0)
        self.assertEqual(stored.packets_per_second, 0.0)
        self.assertEqual(stored.bytes_per_second, 0.0)
        self.assertEqual(stored.syn_count, 2)
        self.assertEqual(stored.ack_count, 3)
        self.assertEqual(stored.fin_count, 1)
        self.assertEqual(stored.rst_count, 0)
        self.assertEqual(stored.psh_count, 1)

        self.assertEqual(len(self.repo.list_flows(limit=500, offset=0)), 1)
        self.assertEqual(self.repo.list_flows(limit=10, offset=1), [])
        with self.assertRaises(ValueError):
            self.repo.list_flows(offset=-1)

        # Negative/non-finite flow timestamps and negative counts are rejected
        for bad_flow in (
            _make_flow(first_seen=-1.0, last_seen=1.0),
            _make_flow(first_seen=1.0, last_seen=float("nan")),
        ):
            with self.assertRaises(ValueError):
                self.repo.save(bad_flow)

        # SQL-level failure mid-batch rolls back earlier inserts in save_many()
        with self.db.transaction() as conn:
            conn.execute(
                """
                CREATE TRIGGER fail_second_flow BEFORE INSERT ON flows
                WHEN NEW.source_ip = '10.99.99.99'
                BEGIN
                    SELECT RAISE(ABORT, 'Simulated mid-batch SQL failure');
                END;
                """
            )
        from netsentry.storage.database import DatabaseError
        with self.assertRaises(DatabaseError):
            self.repo.save_many(
                [
                    _make_flow(src_ip="10.1.1.1", last_seen=600.0),
                    _make_flow(src_ip="10.99.99.99", last_seen=601.0),
                ]
            )
        # First row in failed batch must not be persisted
        self.assertEqual(self.repo.count_flows(source_ip="10.1.1.1"), 0)


if __name__ == "__main__":
    unittest.main()
