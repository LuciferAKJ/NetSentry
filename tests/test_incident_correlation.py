"""Comprehensive tests for Milestone 12 Batch A: Alert Correlation & Incident Persistence."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import unittest

from netsentry.dashboard.monitoring_controller import MonitoringController
from netsentry.detection.alert_manager import (
    AlertFeedback,
    AlertManager,
    AlertSeverity,
    AlertStatus,
    SecurityAlert,
)
from netsentry.detection.correlation import (
    IncidentConfidence,
    IncidentCorrelator,
    IncidentStatus,
)
from netsentry.detection.rule_engine import RuleEngine
from netsentry.storage.alert_repository import AlertRepository
from netsentry.storage.database import DatabaseManager
from netsentry.storage.incident_repository import DuplicateIncidentError, IncidentRepository
from netsentry.storage.retention import RetentionConfig, RetentionManager, TableRetentionPolicy


def _make_alert(
    alert_id: str,
    rule_id: str,
    src: str,
    dst: str | None,
    ts: float,
    sev: AlertSeverity = AlertSeverity.MEDIUM,
) -> SecurityAlert:
    return SecurityAlert(
        alert_id=alert_id,
        rule_id=rule_id,
        title=f"Alert {alert_id}",
        description="Test alert",
        severity=sev,
        source_ip=src,
        destination_ip=dst,
        timestamp=ts,
    )


class TestIncidentCorrelationAndPersistence(unittest.TestCase):
    """Tests correlation rules, boundaries, SQLite persistence, restart, and retention."""

    def test_high_medium_targeted_and_false_merge_prevention(self) -> None:
        corr = IncidentCorrelator(correlation_window_seconds=300.0)

        # Single alert does not create an incident
        a1 = _make_alert("ALERT-000001", "RULE_SYN_SCAN", "192.168.1.10", "10.0.0.5", 1000.0, AlertSeverity.HIGH)
        r1 = corr.process_alert(a1, now=1000.0)
        self.assertIsNone(r1.incident)

        # Same src + same dst + different rule within 300s -> HIGH confidence
        a2 = _make_alert("ALERT-000002", "RULE_PORT_SCAN", "192.168.1.10", "10.0.0.5", 1100.0, AlertSeverity.MEDIUM)
        r2 = corr.process_alert(a2, now=1100.0)
        self.assertTrue(r2.created)
        assert r2.incident is not None
        self.assertEqual(r2.incident.confidence, IncidentConfidence.HIGH)
        self.assertEqual(r2.incident.severity, AlertSeverity.HIGH)
        self.assertEqual(r2.incident.alert_count, 2)

        # Same source, different destination (or null destination) joins -> MEDIUM/HIGH preserved
        a3 = _make_alert("ALERT-000003", "RULE_CONN_FREQ", "192.168.1.10", None, 1200.0, AlertSeverity.CRITICAL)
        r3 = corr.process_alert(a3, now=1200.0)
        self.assertTrue(r3.updated)
        assert r3.incident is not None
        self.assertEqual(r3.incident.incident_id, r2.incident.incident_id)
        self.assertEqual(r3.incident.alert_count, 3)
        self.assertEqual(r3.incident.severity, AlertSeverity.CRITICAL)

        # Popular shared destination (8.8.8.8) with low/medium non-scan rules from different sources must NOT merge
        b1 = _make_alert("ALERT-000004", "RULE_TRAFFIC_VOLUME", "192.168.1.21", "8.8.8.8", 1000.0, AlertSeverity.MEDIUM)
        b2 = _make_alert("ALERT-000005", "RULE_TRAFFIC_VOLUME", "192.168.1.22", "8.8.8.8", 1050.0, AlertSeverity.MEDIUM)
        self.assertIsNone(corr.process_alert(b1, now=1000.0).incident)
        self.assertIsNone(corr.process_alert(b2, now=1050.0).incident)

        # Targeted destination with attack rules across different sources -> MEDIUM confidence
        c1 = _make_alert("ALERT-000006", "RULE_SYN_SCAN", "192.168.1.31", "10.0.0.99", 1000.0, AlertSeverity.HIGH)
        c2 = _make_alert("ALERT-000007", "RULE_PORT_SCAN", "192.168.1.32", "10.0.0.99", 1050.0, AlertSeverity.HIGH)
        self.assertIsNone(corr.process_alert(c1, now=1000.0).incident)
        rc2 = corr.process_alert(c2, now=1050.0)
        self.assertTrue(rc2.created)
        assert rc2.incident is not None
        self.assertEqual(rc2.incident.confidence, IncidentConfidence.MEDIUM)

    def test_window_boundaries_out_of_order_tie_breaking_and_resolved_isolation(self) -> None:
        corr = IncidentCorrelator(correlation_window_seconds=300.0)

        # Exact 300.0s boundary correlates; 300.001s does not
        a1 = _make_alert("ALERT-000001", "RULE_SYN_SCAN", "10.0.0.1", "10.0.1.1", 1000.0)
        a2 = _make_alert("ALERT-000002", "RULE_PORT_SCAN", "10.0.0.1", "10.0.1.1", 1300.0)
        corr.process_alert(a1, now=1000.0)
        r2 = corr.process_alert(a2, now=1300.0)
        self.assertTrue(r2.created)
        assert r2.incident is not None
        inc_id = r2.incident.incident_id

        # Out-of-order earlier alert within window updates first_seen
        a_ooo = _make_alert("ALERT-000003", "RULE_CONN_FREQ", "10.0.0.1", None, 950.0)
        r_ooo = corr.process_alert(a_ooo, now=1310.0)
        self.assertTrue(r_ooo.updated)
        assert r_ooo.incident is not None
        self.assertEqual(r_ooo.incident.first_seen, 950.0)
        self.assertEqual(r_ooo.incident.last_seen, 1300.0)

        # Just outside 300s window -> does NOT join inc_id
        a_far = _make_alert("ALERT-000004", "RULE_SYN_SCAN", "10.0.0.1", "10.0.1.1", 1600.001)
        r_far = corr.process_alert(a_far, now=1600.001)
        self.assertIsNone(r_far.incident)

        # Resolve incident -> subsequent matching alert must NOT attach to resolved incident
        self.assertTrue(corr.update_incident_status(inc_id, IncidentStatus.RESOLVED))
        a_after = _make_alert("ALERT-000005", "RULE_PORT_SCAN", "10.0.0.1", "10.0.1.1", 1320.0)
        r_after = corr.process_alert(a_after, now=1320.0)
        # Paired with unlinked a_far (1600.001) into a new incident, never joined resolved inc_id
        self.assertTrue(r_after.created)
        assert r_after.incident is not None
        self.assertNotEqual(r_after.incident.incident_id, inc_id)

    def test_restart_recovery_occurrence_aggregation_and_lifecycle_independence(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "corr.db"
            db1 = DatabaseManager(db_path=db_path)
            db1.initialize()
            alert_repo1 = AlertRepository(db1)
            inc_repo1 = IncidentRepository(db1)
            corr1 = IncidentCorrelator(
                incident_repository=inc_repo1,
                alert_repository=alert_repo1,
            )
            mgr1 = AlertManager(
                cooldown_seconds=60.0,
                alert_repository=alert_repo1,
                incident_correlator=corr1,
            )

            # 1. Create first unlinked candidate before simulated restart
            a1 = mgr1.create_alert(
                rule_id="RULE_SYN_SCAN",
                title="SYN Scan",
                description="Scan",
                severity=AlertSeverity.HIGH,
                source_ip="192.168.1.44",
                destination_ip="10.0.0.20",
                timestamp=2000.0,
            )
            assert a1 is not None
            self.assertEqual(inc_repo1.get_incident_summary()["total"], 0)

            # 2. Simulate restart: fresh DatabaseManager, Repositories, Correlator, AlertManager
            db2 = DatabaseManager(db_path=db_path)
            db2.initialize()
            alert_repo2 = AlertRepository(db2)
            inc_repo2 = IncidentRepository(db2)
            corr2 = IncidentCorrelator(
                incident_repository=inc_repo2,
                alert_repository=alert_repo2,
            )
            mgr2 = AlertManager(
                cooldown_seconds=60.0,
                alert_repository=alert_repo2,
                incident_correlator=corr2,
            )

            # Matching second alert after restart recovers a1 from SQLite and creates INC-000001
            a2 = mgr2.create_alert(
                rule_id="RULE_PORT_SCAN",
                title="Port Scan",
                description="Scan",
                severity=AlertSeverity.MEDIUM,
                source_ip="192.168.1.44",
                destination_ip="10.0.0.20",
                timestamp=2050.0,
            )
            assert a2 is not None
            incidents = inc_repo2.list_incidents()
            self.assertEqual(len(incidents), 1)
            inc = incidents[0]
            self.assertEqual(inc.incident_id, "INC-000001")
            self.assertEqual(inc.alert_count, 2)
            self.assertEqual(inc.confidence, IncidentConfidence.HIGH)

            # Duplicate relationship rejected at DB layer
            with self.assertRaises(DuplicateIncidentError):
                inc_repo2.link_alert_to_incident(
                    incident_id=inc.incident_id,
                    alert_id=a2.alert_id,
                    link_reason="dup",
                    linked_at=2060.0,
                    title=inc.title,
                    description=inc.description,
                    severity=inc.severity,
                    confidence=inc.confidence,
                    primary_destination_ip=inc.primary_destination_ip,
                    correlation_reasons=inc.correlation_reasons,
                    evidence_summary=inc.evidence_summary,
                    first_seen=inc.first_seen,
                    last_seen=inc.last_seen,
                    updated_at=2060.0,
                )

            # Occurrence aggregation on a2 updates incident without duplicating link
            self.assertIsNone(
                mgr2.create_alert(
                    rule_id="RULE_PORT_SCAN",
                    title="Port Scan",
                    description="Scan",
                    severity=AlertSeverity.CRITICAL,
                    source_ip="192.168.1.44",
                    destination_ip="10.0.0.20",
                    timestamp=2070.0,
                )
            )
            reloaded = inc_repo2.get_by_id(inc.incident_id)
            assert reloaded is not None
            self.assertEqual(reloaded.alert_count, 2)
            self.assertEqual(reloaded.severity, AlertSeverity.CRITICAL)
            self.assertEqual(reloaded.last_seen, 2070.0)

            # Resolving incident leaves linked alert statuses and feedback unchanged
            self.assertTrue(corr2.update_incident_status(inc.incident_id, IncidentStatus.RESOLVED))
            a1_reloaded = alert_repo2.get_by_id(a1.alert_id)
            assert a1_reloaded is not None
            self.assertEqual(a1_reloaded.status, AlertStatus.OPEN)
            self.assertEqual(a1_reloaded.feedback, AlertFeedback.UNREVIEWED)

    def test_controller_concurrency_and_retention_cascade_accuracy(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db = DatabaseManager(db_path=Path(tmpdir) / "ctrl_inc.db")
            db.initialize()
            alert_repo = AlertRepository(db)
            inc_repo = IncidentRepository(db)
            ctrl = MonitoringController(
                rule_engine=RuleEngine(
                    rules=[],
                    alert_manager=AlertManager(alert_repository=alert_repo),
                ),
                db_manager=db,
                alert_repository=alert_repo,
                incident_repository=inc_repo,
            )

            mgr = ctrl.rule_engine.alert_manager
            a1 = mgr.create_alert(
                rule_id="RULE_SYN_SCAN",
                title="SYN Scan",
                description="Scan",
                severity=AlertSeverity.HIGH,
                source_ip="10.0.0.80",
                destination_ip="10.0.0.10",
                timestamp=100.0,
            )
            a2 = mgr.create_alert(
                rule_id="RULE_PORT_SCAN",
                title="Port Scan",
                description="Scan",
                severity=AlertSeverity.HIGH,
                source_ip="10.0.0.80",
                destination_ip="10.0.0.10",
                timestamp=120.0,
            )
            assert a1 is not None and a2 is not None

            page = ctrl.get_incidents()
            self.assertEqual(page["total"], 1)
            inc_id = page["items"][0]["incident_id"]

            # Concurrent status update and 3rd alert correlation under controller lock
            def update_status() -> None:
                ctrl.update_incident_status(inc_id, "ACKNOWLEDGED")

            def add_alert() -> None:
                with ctrl._lock:
                    mgr.create_alert(
                        rule_id="RULE_CONN_FREQ",
                        title="Freq",
                        description="Freq",
                        severity=AlertSeverity.MEDIUM,
                        source_ip="10.0.0.80",
                        destination_ip=None,
                        timestamp=140.0,
                    )

            with ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(update_status)
                f2 = pool.submit(add_alert)
                f1.result()
                f2.result()

            detail = ctrl.get_incident_by_id(inc_id)
            assert detail is not None
            self.assertEqual(detail["status"], "ACKNOWLEDGED")
            self.assertEqual(detail["alert_count"], 3)

            # Retention deletes oldest 1 alert -> alert_count refreshes from 3 to 2
            retention = RetentionManager(
                db_manager=db,
                config=RetentionConfig(
                    alerts=TableRetentionPolicy(max_rows=2, max_age_seconds=None),
                    incidents=TableRetentionPolicy(max_rows=5000, max_age_seconds=None),
                ),
            )
            report = retention.run_cleanup(now=500.0)
            self.assertEqual(report.tables["alerts"].rows_deleted, 1)
            after_detail = ctrl.get_incident_by_id(inc_id)
            assert after_detail is not None
            self.assertEqual(after_detail["alert_count"], 2)
            self.assertEqual(len(after_detail["linked_alerts"]), 2)


if __name__ == "__main__":
    unittest.main()
