"""Unit tests for netsentry.storage.alert_repository."""

from pathlib import Path
import tempfile
import unittest

from netsentry.detection.alert_manager import (
    AlertSeverity,
    AlertStatus,
    SecurityAlert,
)
from netsentry.storage import (
    AlertRepository,
    DatabaseManager,
    DuplicateAlertError,
)


def _make_alert(
    alert_id: str = "ALERT-000001",
    severity: AlertSeverity = AlertSeverity.HIGH,
    status: AlertStatus = AlertStatus.OPEN,
    source_ip: str = "192.168.1.99",
    timestamp: float = 1000.0,
) -> SecurityAlert:
    return SecurityAlert(
        alert_id=alert_id,
        rule_id="RULE_SYN_SCAN",
        title="Potential SYN Scan",
        description="High SYN packet rate detected.",
        severity=severity,
        source_ip=source_ip,
        destination_ip="192.168.1.70",
        timestamp=timestamp,
        evidence={"syn_count": 20, "nested": {"ports": [22, 80]}},
        status=status,
    )


class TestAlertRepository(unittest.TestCase):
    """Tests AlertRepository CRUD, filtering, pagination, and error handling."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db = DatabaseManager(db_path=Path(self.tmpdir.name) / "alerts.db")
        self.db.initialize()
        self.repo = AlertRepository(self.db)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_save_and_get_by_id_preserves_fields_and_evidence(self) -> None:
        """Inserted alert round-trips with exact ID, evidence, severity, and status."""
        alert = _make_alert()
        self.repo.save(alert)

        loaded = self.repo.get_by_id("ALERT-000001")
        self.assertIsNotNone(loaded)
        assert loaded is not None
        self.assertEqual(loaded.alert_id, alert.alert_id)
        self.assertEqual(loaded.rule_id, alert.rule_id)
        self.assertEqual(loaded.severity, AlertSeverity.HIGH)
        self.assertEqual(loaded.status, AlertStatus.OPEN)
        self.assertEqual(loaded.timestamp, 1000.0)
        self.assertEqual(loaded.evidence, {"syn_count": 20, "nested": {"ports": [22, 80]}})

        self.assertIsNone(self.repo.get_by_id("ALERT-999999"))

    def test_duplicate_alert_id_raises_and_does_not_overwrite(self) -> None:
        """Duplicate alert_id raises DuplicateAlertError and keeps original."""
        self.repo.save(_make_alert(alert_id="ALERT-000001", timestamp=100.0))
        with self.assertRaises(DuplicateAlertError):
            self.repo.save(_make_alert(alert_id="ALERT-000001", timestamp=200.0))

        loaded = self.repo.get_by_id("ALERT-000001")
        assert loaded is not None
        self.assertEqual(loaded.timestamp, 100.0)

    def test_filtering_pagination_and_deterministic_ordering(self) -> None:
        """List/count support severity, status, source_ip, and newest-first order."""
        self.repo.save(_make_alert("ALERT-000001", AlertSeverity.HIGH, AlertStatus.OPEN, "10.0.0.1", 100.0))
        self.repo.save(_make_alert("ALERT-000002", AlertSeverity.HIGH, AlertStatus.OPEN, "10.0.0.2", 100.0))
        self.repo.save(_make_alert("ALERT-000003", AlertSeverity.MEDIUM, AlertStatus.RESOLVED, "10.0.0.1", 200.0))

        all_alerts = self.repo.list_alerts(limit=10, offset=0)
        self.assertEqual(
            [a.alert_id for a in all_alerts],
            ["ALERT-000003", "ALERT-000002", "ALERT-000001"],
        )

        page = self.repo.list_alerts(severity=AlertSeverity.HIGH, limit=1, offset=1)
        self.assertEqual([a.alert_id for a in page], ["ALERT-000001"])

        self.assertEqual(self.repo.count_alerts(source_ip="10.0.0.1"), 2)
        self.assertEqual(
            self.repo.count_alerts(status=AlertStatus.RESOLVED), 1
        )

    def test_update_status_and_invalid_inputs(self) -> None:
        """update_status updates lifecycle state; invalid inputs raise clearly."""
        self.repo.save(_make_alert("ALERT-000001"))
        self.assertTrue(
            self.repo.update_status("ALERT-000001", AlertStatus.ACKNOWLEDGED)
        )
        self.assertFalse(
            self.repo.update_status("ALERT-999999", AlertStatus.RESOLVED)
        )

        updated = self.repo.get_by_id("ALERT-000001")
        assert updated is not None
        self.assertEqual(updated.status, AlertStatus.ACKNOWLEDGED)

        with self.assertRaises(TypeError):
            self.repo.save("not-an-alert")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            self.repo.save(_make_alert(alert_id=""))
        with self.assertRaises(ValueError):
            self.repo.list_alerts(limit=0)
        with self.assertRaises(ValueError):
            self.repo.update_status("ALERT-000001", "BOGUS")

    def test_timestamp_validation_and_pagination_boundaries(self) -> None:
        """Negative, NaN, inf, bool timestamps and invalid evidence/pagination fail."""
        for bad_ts in (-1.0, float("nan"), float("inf"), float("-inf"), True, False, "100"):
            with self.subTest(bad_ts=bad_ts):
                with self.assertRaises(ValueError):
                    self.repo.save(_make_alert("ALERT-BAD", timestamp=bad_ts))  # type: ignore[arg-type]

        bad_evidence_alert = _make_alert("ALERT-NAN-EV")
        bad_evidence_alert.evidence = {"bad": float("nan")}
        with self.assertRaises(ValueError):
            self.repo.save(bad_evidence_alert)

        self.repo.save(_make_alert("ALERT-VALID", timestamp=1234.5))
        loaded = self.repo.get_by_id("ALERT-VALID")
        assert loaded is not None
        self.assertEqual(loaded.timestamp, 1234.5)

        self.assertEqual(self.repo.list_alerts(limit=500, offset=0)[0].alert_id, "ALERT-VALID")
        self.assertEqual(self.repo.list_alerts(limit=10, offset=1), [])
        with self.assertRaises(ValueError):
            self.repo.list_alerts(offset=-1)
        with self.assertRaises(ValueError):
            self.repo.list_alerts(limit=501)

    def test_record_occurrence_atomic_concurrency_restart_and_resolved_exclusion(self) -> None:
        """Atomic occurrence increments, restart lookup, and RESOLVED exclusion work in SQLite."""
        from concurrent.futures import ThreadPoolExecutor
        from netsentry.detection.alert_manager import AlertManager

        mgr1 = AlertManager(cooldown_seconds=60.0, alert_repository=self.repo)
        a1 = mgr1.create_alert(
            rule_id="RULE_SYN_SCAN",
            title="SYN Scan",
            description="Scan",
            severity=AlertSeverity.LOW,
            source_ip="10.0.0.1",
            destination_ip=None,
            timestamp=100.0,
            evidence={"sample_ports": [22, 80]},
        )
        assert a1 is not None
        self.assertEqual(a1.occurrence_count, 1)

        # Simulate restart with a new AlertManager (empty in-memory cache)
        mgr2 = AlertManager(cooldown_seconds=60.0, alert_repository=self.repo)
        agg = mgr2.create_alert(
            rule_id="RULE_SYN_SCAN",
            title="SYN Scan",
            description="Scan",
            severity=AlertSeverity.HIGH,
            source_ip="10.0.0.1",
            destination_ip=None,
            timestamp=125.0,
            evidence={"sample_ports": [443]},
        )
        self.assertIsNone(agg)
        self.assertEqual(self.repo.count_alerts(), 1)

        loaded = self.repo.get_by_id(a1.alert_id)
        assert loaded is not None
        self.assertEqual(loaded.occurrence_count, 2)
        self.assertEqual(loaded.first_seen, 100.0)
        self.assertEqual(loaded.last_seen, 125.0)
        self.assertEqual(loaded.severity, AlertSeverity.HIGH)
        self.assertEqual(loaded.evidence["sample_ports"], [22, 80, 443])

        # Concurrent record_occurrence calls must not lose increments
        def worker(idx: int) -> None:
            self.repo.record_occurrence(
                alert_id=a1.alert_id,
                timestamp=130.0 + idx,
                severity=AlertSeverity.MEDIUM,
                evidence={"sample_ports": [1000 + idx]},
            )

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(worker, range(6)))

        after_concurrent = self.repo.get_by_id(a1.alert_id)
        assert after_concurrent is not None
        self.assertEqual(after_concurrent.occurrence_count, 8)
        self.assertEqual(after_concurrent.severity, AlertSeverity.HIGH)

        # Resolving excludes the alert from cooldown lookup -> next creates ALERT-000002
        self.assertTrue(mgr2.resolve_alert(a1.alert_id))
        a2 = mgr2.create_alert(
            rule_id="RULE_SYN_SCAN",
            title="SYN Scan",
            description="After resolve",
            severity=AlertSeverity.HIGH,
            source_ip="10.0.0.1",
            destination_ip=None,
            timestamp=140.0,
        )
        self.assertIsNotNone(a2)
        assert a2 is not None
        self.assertEqual(a2.alert_id, "ALERT-000002")
        self.assertEqual(self.repo.count_alerts(), 2)

    def test_cooldown_anchor_immutable_after_out_of_order_and_restart(self) -> None:
        """Out-of-order first_seen shift does not move the immutable 60s anchor across restart."""
        from netsentry.detection.alert_manager import AlertManager

        # 1. Original alert at timestamp=100.0
        mgr1 = AlertManager(cooldown_seconds=60.0, alert_repository=self.repo)
        a1 = mgr1.create_alert(
            rule_id="RULE_PORT_SCAN",
            title="Port Scan",
            description="Scan",
            severity=AlertSeverity.HIGH,
            source_ip="10.0.0.5",
            destination_ip="10.0.0.1",
            timestamp=100.0,
        )
        assert a1 is not None
        self.assertEqual(a1.alert_id, "ALERT-000001")

        # 2. Out-of-order occurrence at 95.0 shifts first_seen to 95.0, anchor stays 100.0
        updated = self.repo.record_occurrence(
            alert_id=a1.alert_id,
            timestamp=95.0,
            severity=AlertSeverity.HIGH,
        )
        assert updated is not None
        self.assertEqual(updated.first_seen, 95.0)
        self.assertEqual(updated.timestamp, 100.0)

        # 3. Restart and receive occurrence at 155.0 (< 100.0 + 60.0) -> must aggregate
        mgr2 = AlertManager(cooldown_seconds=60.0, alert_repository=self.repo)
        agg_155 = mgr2.create_alert(
            rule_id="RULE_PORT_SCAN",
            title="Port Scan",
            description="Scan",
            severity=AlertSeverity.HIGH,
            source_ip="10.0.0.5",
            destination_ip="10.0.0.1",
            timestamp=155.0,
        )
        self.assertIsNone(agg_155)
        loaded_155 = self.repo.get_by_id(a1.alert_id)
        assert loaded_155 is not None
        self.assertEqual(loaded_155.occurrence_count, 3)
        self.assertEqual(loaded_155.first_seen, 95.0)
        self.assertEqual(loaded_155.last_seen, 155.0)
        self.assertEqual(loaded_155.timestamp, 100.0)

        # 4. Exact cooldown boundary 160.0 (100.0 + 60.0) -> must create new alert
        boundary = mgr2.create_alert(
            rule_id="RULE_PORT_SCAN",
            title="Port Scan",
            description="Scan",
            severity=AlertSeverity.HIGH,
            source_ip="10.0.0.5",
            destination_ip="10.0.0.1",
            timestamp=160.0,
        )
        self.assertIsNotNone(boundary)
        assert boundary is not None
        self.assertEqual(boundary.alert_id, "ALERT-000002")
        self.assertEqual(boundary.occurrence_count, 1)

    def test_in_memory_and_sqlite_cooldown_sequence_parity(self) -> None:
        """In-memory and SQLite-backed AlertManager make identical decisions across sequences."""
        from netsentry.detection.alert_manager import AlertManager

        seq = [100.0, 120.0, 110.0, 155.0, 160.0, 200.0]
        mem_mgr = AlertManager(cooldown_seconds=60.0)
        mem_decisions = [
            mem_mgr.create_alert(
                rule_id="R1", title="T", description="D",
                severity=AlertSeverity.MEDIUM, source_ip="10.0.0.9", timestamp=ts,
            )
            is not None
            for ts in seq
        ]

        # Fresh AlertManager per event to exercise SQLite restart lookup on every step
        db_decisions = []
        for ts in seq:
            step_mgr = AlertManager(cooldown_seconds=60.0, alert_repository=self.repo)
            created = step_mgr.create_alert(
                rule_id="R1", title="T", description="D",
                severity=AlertSeverity.MEDIUM, source_ip="10.0.0.9", timestamp=ts,
            )
            db_decisions.append(created is not None)

        self.assertEqual(mem_decisions, [True, False, False, False, True, False])
        self.assertEqual(db_decisions, mem_decisions)
        self.assertEqual(
            [(a.alert_id, a.occurrence_count) for a in mem_mgr.get_alerts()],
            [(a.alert_id, a.occurrence_count) for a in self.repo.list_alerts()],
        )


if __name__ == "__main__":
    unittest.main()
