"""Unit tests for netsentry.storage.session_repository."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import unittest

from netsentry.detection.alert_manager import (
    AlertSeverity,
    AlertStatus,
    SecurityAlert,
)
from netsentry.features.flow_tracker import FlowRecord, make_flow_key
from netsentry.storage import (
    AlertRepository,
    DatabaseError,
    DatabaseManager,
    DuplicateSessionError,
    FlowRepository,
    SessionRepository,
)


class TestSessionRepository(unittest.TestCase):
    """Tests SessionRepository lifecycle, errors, pagination, and shared DB usage."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db = DatabaseManager(db_path=Path(self.tmpdir.name) / "sessions.db")
        self.db.initialize()
        self.repo = SessionRepository(self.db)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_create_update_finish_and_list_sessions(self) -> None:
        """Session lifecycle transitions, packet counts, and errors persist cleanly."""
        s1 = self.repo.create_session(
            session_id="SESS-1", interface=r"\Device\NPF_{WIFI}", started_at=100.0
        )
        self.assertEqual(s1.status, "running")
        self.assertIsNone(s1.ended_at)

        current = self.repo.get_current_session()
        self.assertIsNotNone(current)
        assert current is not None
        self.assertEqual(current.session_id, "SESS-1")

        updated = self.repo.update_session(
            "SESS-1", status="stopping", packets_processed=42
        )
        self.assertEqual(updated.status, "stopping")
        self.assertEqual(updated.packets_processed, 42)

        finished = self.repo.finish_session(
            "SESS-1",
            status="error",
            ended_at=120.0,
            error_message="Npcap permission error",
            packets_processed=45,
        )
        self.assertEqual(finished.status, "error")
        self.assertEqual(finished.ended_at, 120.0)
        self.assertEqual(finished.error_message, "Npcap permission error")
        self.assertEqual(finished.packets_processed, 45)
        self.assertIsNone(self.repo.get_current_session())

        self.repo.create_session("SESS-2", "Wi-Fi", started_at=200.0)
        history = self.repo.list_sessions(limit=1, offset=0)
        self.assertEqual([s.session_id for s in history], ["SESS-2"])

    def test_invalid_transitions_and_inputs_rejected(self) -> None:
        """Terminal sessions cannot transition; invalid arguments raise errors."""
        self.repo.create_session("SESS-1", "Wi-Fi", started_at=100.0)
        self.repo.finish_session("SESS-1", status="stopped", ended_at=110.0)

        with self.assertRaises(ValueError):
            self.repo.update_session("SESS-1", status="running")
        with self.assertRaises(ValueError):
            self.repo.finish_session("SESS-1", status="stopped")
        with self.assertRaises(DatabaseError):
            self.repo.finish_session("MISSING")
        with self.assertRaises(ValueError):
            self.repo.create_session("", "Wi-Fi")
        with self.assertRaises(ValueError):
            self.repo.update_session("SESS-1", packets_processed=-1)

    def test_all_three_repositories_share_database_manager_safely(self) -> None:
        """Alert, Flow, and Session repositories operate independently on one DB."""
        alert_repo = AlertRepository(self.db)
        flow_repo = FlowRepository(self.db)
        session_repo = SessionRepository(self.db)

        session_repo.create_session("SESS-SHARED", "Wi-Fi", started_at=10.0)
        alert_repo.save(
            SecurityAlert(
                alert_id="ALERT-000001",
                rule_id="RULE_PORT_SCAN",
                title="Port Scan",
                description="Scan",
                severity=AlertSeverity.HIGH,
                source_ip="10.0.0.9",
                destination_ip="192.168.1.70",
                timestamp=12.0,
                evidence={"ports": 10},
                status=AlertStatus.OPEN,
            )
        )
        flow_repo.save(
            FlowRecord(
                flow_key=make_flow_key("10.0.0.9", "192.168.1.70", 50000, 80, "TCP"),
                initiator_ip="10.0.0.9",
                initiator_port=50000,
                responder_ip="192.168.1.70",
                responder_port=80,
                protocol="TCP",
                first_seen=11.0,
                last_seen=12.0,
                total_packets=2,
                total_bytes=120,
                forward_packets=2,
                forward_bytes=120,
            )
        )

        self.assertEqual(alert_repo.count_alerts(), 1)
        self.assertEqual(flow_repo.count_flows(), 1)
        self.assertEqual(len(session_repo.list_sessions()), 1)

    def test_duplicate_session_monotonic_packets_and_timestamps(self) -> None:
        """Duplicate IDs, decreasing packets, invalid timestamps, and tie-breaking."""
        self.repo.create_session("S-1", "Wi-Fi", started_at=100.0)
        with self.assertRaises(DuplicateSessionError):
            self.repo.create_session("S-1", "Wi-Fi", started_at=100.0)

        self.repo.update_session("S-1", packets_processed=10)
        # Equal packet count is accepted
        same = self.repo.update_session("S-1", packets_processed=10)
        self.assertEqual(same.packets_processed, 10)

        # Decreasing, boolean, and negative packet counts are rejected
        for bad_pkts in (9, True, False, -1):
            with self.subTest(bad_pkts=bad_pkts):
                with self.assertRaises(ValueError):
                    self.repo.update_session("S-1", packets_processed=bad_pkts)  # type: ignore[arg-type]

        # ended_at < started_at and non-finite/bool timestamps rejected
        for bad_end in (99.0, float("nan"), float("inf"), True):
            with self.subTest(bad_end=bad_end):
                with self.assertRaises(ValueError):
                    self.repo.finish_session("S-1", ended_at=bad_end)  # type: ignore[arg-type]

        # Equal start and end timestamp is accepted
        finished = self.repo.finish_session("S-1", ended_at=100.0, packets_processed=10)
        self.assertEqual(finished.ended_at, 100.0)

        # Equal started_at tie-breaking by session_id DESC and pagination bounds
        self.repo.create_session("S-2", "Wi-Fi", started_at=200.0)
        self.repo.create_session("S-3", "Wi-Fi", started_at=200.0)
        listed = self.repo.list_sessions(limit=500, offset=0)
        self.assertEqual([s.session_id for s in listed], ["S-3", "S-2", "S-1"])
        self.assertEqual(self.repo.list_sessions(limit=10, offset=3), [])
        with self.assertRaises(ValueError):
            self.repo.list_sessions(offset=-1)
        with self.assertRaises(ValueError):
            self.repo.list_sessions(limit=501)

    def test_concurrent_multi_threaded_repository_writes(self) -> None:
        """Concurrent writes across repositories succeed without corruption."""
        def worker(idx: int) -> None:
            alert_repo = AlertRepository(self.db)
            flow_repo = FlowRepository(self.db)
            session_repo = SessionRepository(self.db)

            session_repo.create_session(f"S-CONC-{idx}", "Wi-Fi", started_at=float(100 + idx))
            alert_repo.save(
                SecurityAlert(
                    alert_id=f"ALERT-CONC-{idx}",
                    rule_id="RULE_SYN_SCAN",
                    title="SYN Scan",
                    description="Concurrent test",
                    severity=AlertSeverity.HIGH,
                    source_ip="10.0.0.5",
                    destination_ip="192.168.1.70",
                    timestamp=float(100 + idx),
                    evidence={"idx": idx},
                    status=AlertStatus.OPEN,
                )
            )
            flow_repo.save(
                FlowRecord(
                    flow_key=make_flow_key("10.0.0.5", "192.168.1.70", 5000 + idx, 80, "TCP"),
                    initiator_ip="10.0.0.5",
                    initiator_port=5000 + idx,
                    responder_ip="192.168.1.70",
                    responder_port=80,
                    protocol="TCP",
                    first_seen=float(100 + idx),
                    last_seen=float(101 + idx),
                    total_packets=2,
                    total_bytes=120,
                    forward_packets=2,
                    forward_bytes=120,
                )
            )

        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(worker, range(12)))

        self.assertEqual(AlertRepository(self.db).count_alerts(), 12)
        self.assertEqual(FlowRepository(self.db).count_flows(), 12)
        self.assertEqual(len(self.repo.list_sessions()), 12)

    def test_concurrent_session_packet_updates_never_decrease(self) -> None:
        """Concurrent update_session calls preserve highest monotonic packet count."""
        self.repo.create_session("S-RACE", "Wi-Fi", started_at=100.0)
        self.repo.update_session("S-RACE", packets_processed=50)

        def stale_updater(val: int) -> str:
            try:
                SessionRepository(self.db).update_session(
                    "S-RACE", packets_processed=val
                )
                return "ok"
            except ValueError:
                return "rejected"

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(stale_updater, [10, 60, 20, 75]))

        self.assertIn("rejected", results)
        final = self.repo.get_by_id("S-RACE")
        assert final is not None
        self.assertGreaterEqual(final.packets_processed, 50)


if __name__ == "__main__":
    unittest.main()
