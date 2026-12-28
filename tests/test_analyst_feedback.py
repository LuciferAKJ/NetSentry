"""Tests for Stage 11.4A analyst feedback persistence, parity, concurrency, and isolation."""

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
)
from netsentry.detection.rule_engine import RuleEngine
from netsentry.detection.rules import SynScanRule
from netsentry.storage.alert_repository import AlertRepository
from netsentry.storage.database import DatabaseManager
from netsentry.storage.retention import RetentionConfig, RetentionManager, TableRetentionPolicy


class TestAnalystFeedbackStage114A(unittest.TestCase):
    """Deterministic tests for Stage 11.4A analyst feedback backend."""

    def test_feedback_persists_across_restart_and_preserves_occurrence_and_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "feedback.db"
            db1 = DatabaseManager(db_path=db_path)
            db1.initialize()
            repo1 = AlertRepository(db1)
            mgr1 = AlertManager(cooldown_seconds=60.0, alert_repository=repo1)

            alert = mgr1.create_alert(
                rule_id="RULE_SYN_SCAN",
                title="SYN Scan",
                description="Scan",
                severity=AlertSeverity.HIGH,
                source_ip="192.168.1.50",
                destination_ip="10.0.0.1",
                timestamp=1000.0,
            )
            assert alert is not None
            self.assertEqual(alert.feedback, AlertFeedback.UNREVIEWED)
            self.assertIsNone(alert.feedback_note)
            self.assertIsNone(alert.feedback_updated_at)

            self.assertTrue(
                mgr1.update_alert_feedback(
                    alert.alert_id,
                    AlertFeedback.CONFIRMED_SUSPICIOUS,
                    note="  Verified scan from test host.  ",
                    updated_at=1234.5,
                )
            )

            # Occurrence aggregation must preserve feedback
            self.assertIsNone(
                mgr1.create_alert(
                    rule_id="RULE_SYN_SCAN",
                    title="SYN Scan",
                    description="Scan",
                    severity=AlertSeverity.HIGH,
                    source_ip="192.168.1.50",
                    destination_ip="10.0.0.1",
                    timestamp=1020.0,
                )
            )
            # Status update must preserve feedback
            self.assertTrue(mgr1.acknowledge_alert(alert.alert_id))

            # Reopen DB to verify restart persistence
            db2 = DatabaseManager(db_path=db_path)
            db2.initialize()
            repo2 = AlertRepository(db2)
            reloaded = repo2.get_by_id(alert.alert_id)
            assert reloaded is not None
            self.assertEqual(reloaded.status, AlertStatus.ACKNOWLEDGED)
            self.assertEqual(reloaded.occurrence_count, 2)
            self.assertEqual(reloaded.feedback, AlertFeedback.CONFIRMED_SUSPICIOUS)
            self.assertEqual(reloaded.feedback_note, "Verified scan from test host.")
            self.assertEqual(reloaded.feedback_updated_at, 1234.5)

            # Resetting to UNREVIEWED with empty/None note clears feedback_updated_at
            self.assertTrue(
                repo2.update_feedback(
                    alert.alert_id,
                    AlertFeedback.UNREVIEWED,
                    note="   ",
                    feedback_updated_at=None,
                )
            )
            cleared = repo2.get_by_id(alert.alert_id)
            assert cleared is not None
            self.assertEqual(cleared.feedback, AlertFeedback.UNREVIEWED)
            self.assertIsNone(cleared.feedback_note)
            self.assertIsNone(cleared.feedback_updated_at)
            self.assertEqual(cleared.status, AlertStatus.ACKNOWLEDGED)
            self.assertEqual(cleared.occurrence_count, 2)

    def test_sqlite_and_in_memory_parity_and_distinct_record_summary_counting(self) -> None:
        mgr_mem = AlertManager(cooldown_seconds=60.0)
        ctrl_mem = MonitoringController(rule_engine=RuleEngine(rules=[], alert_manager=mgr_mem))

        with tempfile.TemporaryDirectory() as tmpdir:
            db = DatabaseManager(db_path=Path(tmpdir) / "parity_fb.db")
            db.initialize()
            repo = AlertRepository(db)
            mgr_db = AlertManager(cooldown_seconds=60.0, alert_repository=repo)
            ctrl_db = MonitoringController(
                rule_engine=RuleEngine(rules=[], alert_manager=mgr_db),
                db_manager=db,
                alert_repository=repo,
            )

            for ctrl, mgr in ((ctrl_mem, mgr_mem), (ctrl_db, mgr_db)):
                a1 = mgr.create_alert(
                    rule_id="R1",
                    title="T1",
                    description="D1",
                    severity=AlertSeverity.HIGH,
                    source_ip="10.0.0.1",
                    destination_ip="10.0.0.2",
                    timestamp=100.0,
                )
                assert a1 is not None
                # Aggregate 3 occurrences on a1; summary must still count 1 alert record
                mgr.create_alert(
                    rule_id="R1",
                    title="T1",
                    description="D1",
                    severity=AlertSeverity.HIGH,
                    source_ip="10.0.0.1",
                    destination_ip="10.0.0.2",
                    timestamp=110.0,
                )
                mgr.create_alert(
                    rule_id="R1",
                    title="T1",
                    description="D1",
                    severity=AlertSeverity.HIGH,
                    source_ip="10.0.0.1",
                    destination_ip="10.0.0.2",
                    timestamp=120.0,
                )
                a2 = mgr.create_alert(
                    rule_id="R2",
                    title="T2",
                    description="D2",
                    severity=AlertSeverity.LOW,
                    source_ip="10.0.0.3",
                    destination_ip="10.0.0.4",
                    timestamp=200.0,
                )
                assert a2 is not None
                ctrl.update_alert_feedback(
                    a1.alert_id,
                    "BENIGN_FALSE_POSITIVE",
                    note="Noisy scanner",
                    updated_at=500.0,
                )

            mem_page = ctrl_mem.get_alerts()
            db_page = ctrl_db.get_alerts()
            self.assertEqual(mem_page, db_page)
            self.assertEqual(
                db_page["summary"]["feedback"],
                {
                    "total_alerts": 2,
                    "reviewed": 1,
                    "unreviewed": 1,
                    "confirmed_suspicious": 0,
                    "benign_false_positive": 1,
                    "uncertain": 0,
                    "feedback_coverage_pct": 50.0,
                },
            )
            self.assertEqual(
                ctrl_mem.get_alerts(feedback="BENIGN_FALSE_POSITIVE"),
                ctrl_db.get_alerts(feedback="BENIGN_FALSE_POSITIVE"),
            )

    def test_concurrent_status_and_feedback_updates_and_retention(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db = DatabaseManager(db_path=Path(tmpdir) / "concurrent_fb.db")
            db.initialize()
            repo = AlertRepository(db)
            mgr = AlertManager(cooldown_seconds=0.0, alert_repository=repo)
            ctrl = MonitoringController(
                rule_engine=RuleEngine(rules=[], alert_manager=mgr),
                db_manager=db,
                alert_repository=repo,
            )

            alerts = [
                mgr.create_alert(
                    rule_id="R1",
                    title="T",
                    description="D",
                    severity=AlertSeverity.MEDIUM,
                    source_ip=f"10.0.0.{i}",
                    destination_ip="10.0.1.1",
                    timestamp=100.0 + i,
                )
                for i in range(1, 5)
            ]
            target_id = alerts[0].alert_id  # type: ignore[union-attr]

            with ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(ctrl.update_alert_status, target_id, "ACKNOWLEDGED")
                f2 = pool.submit(
                    ctrl.update_alert_feedback,
                    target_id,
                    "UNCERTAIN",
                    "Needs review",
                    900.0,
                )
                r1 = f1.result()
                r2 = f2.result()
                self.assertIsNotNone(r1)
                self.assertIsNotNone(r2)

            final = ctrl.get_alert_by_id(target_id)
            assert final is not None
            self.assertEqual(final["status"], "ACKNOWLEDGED")
            self.assertEqual(final["feedback"], "UNCERTAIN")
            self.assertEqual(final["feedback_note"], "Needs review")

            # Retention cleans up reviewed alerts normally
            retention = RetentionManager(
                db_manager=db,
                config=RetentionConfig(
                    alerts=TableRetentionPolicy(max_rows=2, max_age_seconds=None),
                ),
            )
            report = retention.run_cleanup(now=1000.0)
            self.assertEqual(report.tables["alerts"].rows_deleted, 2)
            self.assertEqual(repo.count_alerts(), 2)

    def test_benign_false_positive_feedback_does_not_alter_detection_or_baselines(self) -> None:
        rule = SynScanRule(syn_threshold=2, min_distinct_ports=2, window_seconds=10.0)
        engine = RuleEngine(rules=[rule], alert_manager=AlertManager(cooldown_seconds=0.0))

        for idx in range(2):
            engine.process_packet(
                {
                    "timestamp": 1000.0 + idx,
                    "src_ip": "192.168.1.88",
                    "dst_ip": "10.0.0.5",
                    "src_port": 50000 + idx,
                    "dst_port": 80 + idx,
                    "protocol": "TCP",
                    "length": 60,
                    "tcp_flags": "S",
                }
            )
        alerts = engine.alert_manager.get_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertTrue(
            engine.alert_manager.update_alert_feedback(
                alerts[0].alert_id,
                AlertFeedback.BENIGN_FALSE_POSITIVE,
                note="Authorized scanner",
            )
        )

        # Subsequent matching scan must still trigger normally without auto-suppression
        res = engine.process_packet(
            {
                "timestamp": 1002.0,
                "src_ip": "192.168.1.88",
                "dst_ip": "10.0.0.5",
                "src_port": 50002,
                "dst_port": 82,
                "protocol": "TCP",
                "length": 60,
                "tcp_flags": "S",
            }
        )
        self.assertEqual(len(res.alerts_created), 1)
        self.assertEqual(res.suppressed_count, 0)
        # Pre-threshold scan packet was staged and discarded on alert quarantine
        snap = engine.get_host_baseline("192.168.1.88", current_time=1002.0)
        self.assertIsNone(snap)
        self.assertTrue(
            engine.host_baseline_tracker.is_quarantined("192.168.1.88", current_time=1002.0)
        )


if __name__ == "__main__":
    unittest.main()
