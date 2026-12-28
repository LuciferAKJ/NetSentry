"""Unit and integration tests for NetSentry Stage 9.3: migration v3 and SQLite retention."""

from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from netsentry.dashboard.app import create_app
from netsentry.dashboard.monitoring_controller import MonitoringController
from netsentry.detection.alert_manager import (
    AlertManager,
    AlertSeverity,
    AlertStatus,
    SecurityAlert,
)
from netsentry.detection.rule_engine import RuleEngine
from netsentry.features.flow_tracker import FlowRecord, make_flow_key
from netsentry.storage import (
    AlertRepository,
    DatabaseError,
    DatabaseManager,
    FlowRepository,
    RetentionConfig,
    RetentionManager,
    SCHEMA_VERSION,
    SessionRepository,
    TableRetentionPolicy,
)
from netsentry.storage.database import MIGRATIONS


def _make_alert(
    alert_id: str,
    timestamp: float,
    source_ip: str = "192.168.1.99",
) -> SecurityAlert:
    return SecurityAlert(
        alert_id=alert_id,
        rule_id="RULE_SYN_SCAN",
        title="SYN Scan",
        description="SYN scan detected",
        severity=AlertSeverity.HIGH,
        source_ip=source_ip,
        destination_ip="192.168.1.70",
        timestamp=timestamp,
        evidence={"syn_count": 20},
        status=AlertStatus.OPEN,
    )


def _make_flow(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    first_seen: float,
    last_seen: float,
) -> FlowRecord:
    return FlowRecord(
        flow_key=make_flow_key(src_ip, dst_ip, src_port, dst_port, "TCP"),
        initiator_ip=src_ip,
        initiator_port=src_port,
        responder_ip=dst_ip,
        responder_port=dst_port,
        protocol="TCP",
        first_seen=first_seen,
        last_seen=last_seen,
        total_packets=4,
        total_bytes=400,
        forward_packets=2,
        reverse_packets=2,
        forward_bytes=200,
        reverse_bytes=200,
    )


class TestMigrationV3(unittest.TestCase):
    """Tests destination_ip index and alert_sequence migration (v2 -> v3)."""

    def test_fresh_database_has_destination_ip_index_and_sequence_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            mgr = DatabaseManager(db_path=Path(tmpdir) / "fresh.db")
            mgr.initialize()
            self.assertEqual(mgr.get_schema_version(), SCHEMA_VERSION)
            self.assertEqual(SCHEMA_VERSION, 6)

            conn = mgr.connect()
            try:
                indexes = {
                    row["name"]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='index';"
                    ).fetchall()
                }
                self.assertIn("idx_flows_destination_ip", indexes)

                plan_rows = conn.execute(
                    "EXPLAIN QUERY PLAN SELECT * FROM flows WHERE destination_ip = ?;",
                    ("93.184.216.34",),
                ).fetchall()
                plan_text = " ".join(str(row["detail"]) for row in plan_rows)
                self.assertIn("idx_flows_destination_ip", plan_text)

                seq_row = conn.execute(
                    "SELECT last_value FROM alert_sequence WHERE name = 'alerts';"
                ).fetchone()
                self.assertIsNotNone(seq_row)
                self.assertEqual(int(seq_row["last_value"]), 0)
            finally:
                conn.close()

    def test_v2_to_v3_upgrade_preserves_data_and_is_repeatable(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "v2_upgrade.db"
            raw_conn = sqlite3.connect(str(db_path))
            try:
                for stmt in MIGRATIONS[1]:
                    raw_conn.execute(stmt)
                raw_conn.execute(
                    "INSERT INTO schema_version (version, applied_at) VALUES (1, 100.0);"
                )
                for stmt in MIGRATIONS[2]:
                    raw_conn.execute(stmt)
                raw_conn.execute(
                    "INSERT INTO schema_version (version, applied_at) VALUES (2, 101.0);"
                )
                raw_conn.execute(
                    """
                    INSERT INTO alerts (
                        alert_id, rule_id, title, description, severity,
                        source_ip, destination_ip, timestamp, evidence, status, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    ("ALERT-000042", "R1", "Title", "Desc", "HIGH", "10.0.0.1", "192.168.1.10", 500.0, "{}", "OPEN", 500.0),
                )
                raw_conn.execute(
                    """
                    INSERT INTO flows (
                        flow_key, source_ip, destination_ip, source_port, destination_port,
                        protocol, first_seen, last_seen, flow_duration, total_packets,
                        total_bytes, forward_packets, reverse_packets, forward_bytes,
                        reverse_bytes, avg_packet_size, packets_per_second, bytes_per_second,
                        created_at, syn_count, ack_count, fin_count, rst_count, psh_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        "k1", "10.0.0.1", "93.184.216.34", 50000, 443,
                        "TCP", 100.0, 105.0, 5.0, 10, 1000, 5, 5, 500, 500,
                        100.0, 2.0, 200.0, 105.0, 1, 8, 1, 0, 2,
                    ),
                )
                raw_conn.commit()
            finally:
                raw_conn.close()

            mgr = DatabaseManager(db_path=db_path)
            self.assertEqual(mgr.get_schema_version(), 2)
            mgr.initialize()
            self.assertEqual(mgr.get_schema_version(), SCHEMA_VERSION)

            # Repeated initialization must remain idempotent
            mgr.initialize()
            self.assertEqual(mgr.get_schema_version(), SCHEMA_VERSION)

            conn = mgr.connect()
            try:
                indexes = {
                    row["name"]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='index';"
                    ).fetchall()
                }
                self.assertIn("idx_flows_destination_ip", indexes)
                self.assertIn("idx_flows_endpoints", indexes)

                flow_row = conn.execute("SELECT * FROM flows WHERE flow_key = 'k1';").fetchone()
                self.assertIsNotNone(flow_row)
                self.assertEqual(flow_row["destination_ip"], "93.184.216.34")
                self.assertEqual(flow_row["syn_count"], 1)

                seq_row = conn.execute(
                    "SELECT last_value FROM alert_sequence WHERE name = 'alerts';"
                ).fetchone()
                self.assertEqual(int(seq_row["last_value"]), 42)
            finally:
                conn.close()

    def test_v3_to_v4_migration_backfills_occurrence_columns_and_preserves_data(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "v3_upgrade.db"
            raw_conn = sqlite3.connect(str(db_path))
            try:
                for ver in (1, 2, 3):
                    for stmt in MIGRATIONS[ver]:
                        raw_conn.execute(stmt)
                    raw_conn.execute(
                        "INSERT INTO schema_version (version, applied_at) VALUES (?, ?);",
                        (ver, 100.0 + ver),
                    )
                raw_conn.execute(
                    """
                    INSERT INTO alerts (
                        alert_id, rule_id, title, description, severity,
                        source_ip, destination_ip, timestamp, evidence, status, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    ("ALERT-000010", "R1", "Title", "Desc", "HIGH", "10.0.0.1", None, 100.0, "{}", "ACKNOWLEDGED", 100.0),
                )
                raw_conn.execute(
                    "UPDATE alert_sequence SET last_value = 10 WHERE name = 'alerts';"
                )
                raw_conn.commit()
            finally:
                raw_conn.close()

            mgr = DatabaseManager(db_path=db_path)
            self.assertEqual(mgr.get_schema_version(), 3)
            mgr.initialize()
            self.assertEqual(mgr.get_schema_version(), SCHEMA_VERSION)

            repo = AlertRepository(mgr)
            loaded = repo.get_by_id("ALERT-000010")
            assert loaded is not None
            self.assertEqual(loaded.occurrence_count, 1)
            self.assertEqual(loaded.first_seen, 100.0)
            self.assertEqual(loaded.last_seen, 100.0)
            self.assertEqual(loaded.status, AlertStatus.ACKNOWLEDGED)
            self.assertEqual(repo.get_max_alert_sequence(), 10)

            # Restart lookup against migrated v3->v4 record uses immutable timestamp anchor
            restarted_mgr = AlertManager(cooldown_seconds=60.0, alert_repository=repo)
            self.assertIsNone(
                restarted_mgr.create_alert(
                    rule_id="R1",
                    title="Title",
                    description="Desc",
                    severity=AlertSeverity.HIGH,
                    source_ip="10.0.0.1",
                    destination_ip=None,
                    timestamp=155.0,
                )
            )
            after_agg = repo.get_by_id("ALERT-000010")
            assert after_agg is not None
            self.assertEqual(after_agg.occurrence_count, 2)
            self.assertEqual(after_agg.last_seen, 155.0)
            self.assertEqual(after_agg.status, AlertStatus.ACKNOWLEDGED)

            boundary_alert = restarted_mgr.create_alert(
                rule_id="R1",
                title="Title",
                description="Desc",
                severity=AlertSeverity.HIGH,
                source_ip="10.0.0.1",
                destination_ip=None,
                timestamp=160.0,
            )
            self.assertIsNotNone(boundary_alert)
            assert boundary_alert is not None
            self.assertEqual(boundary_alert.alert_id, "ALERT-000011")


class TestRetentionManager(unittest.TestCase):
    """Tests bounded retention, determinism, session safety, and alert ID safety."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "retention.db"
        self.db = DatabaseManager(db_path=self.db_path)
        self.db.initialize()
        self.alert_repo = AlertRepository(self.db)
        self.flow_repo = FlowRepository(self.db)
        self.session_repo = SessionRepository(self.db)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_empty_tables_and_disabled_retention(self) -> None:
        mgr = RetentionManager(self.db, config=RetentionConfig())
        report = mgr.run_cleanup(now=1000.0)
        self.assertTrue(report.enabled)
        self.assertEqual(report.total_rows_deleted, 0)
        self.assertEqual(report.tables["alerts"].rows_examined, 0)
        self.assertEqual(report.tables["flows"].rows_examined, 0)
        self.assertEqual(report.tables["monitoring_sessions"].rows_examined, 0)

        self.alert_repo.save(_make_alert("ALERT-000001", timestamp=10.0))
        disabled_mgr = RetentionManager(
            self.db, config=RetentionConfig.disabled()
        )
        disabled_report = disabled_mgr.run_cleanup(now=999_999_999.0)
        self.assertFalse(disabled_report.enabled)
        self.assertEqual(disabled_report.total_rows_deleted, 0)
        self.assertEqual(self.alert_repo.count_alerts(), 1)

    def test_max_rows_and_deterministic_tie_breaking_across_batches(self) -> None:
        # 5 alerts with equal timestamp 100.0 -> tie-breaker keeps highest alert_id
        for idx in range(1, 6):
            self.alert_repo.save(_make_alert(f"ALERT-{idx:06d}", timestamp=100.0))

        # 5 flows with equal last_seen 200.0 -> tie-breaker keeps highest id
        for idx in range(1, 6):
            self.flow_repo.save(
                _make_flow("10.0.0.1", f"192.168.1.{idx}", 5000 + idx, 80, 190.0, 200.0)
            )

        config = RetentionConfig(
            alerts=TableRetentionPolicy(max_rows=2, max_age_seconds=None),
            flows=TableRetentionPolicy(max_rows=2, max_age_seconds=None),
            sessions=TableRetentionPolicy(max_rows=2, max_age_seconds=None),
            batch_size=2,
        )
        mgr = RetentionManager(self.db, config=config)
        report = mgr.run_cleanup(now=500.0)

        self.assertEqual(report.tables["alerts"].rows_examined, 5)
        self.assertEqual(report.tables["alerts"].rows_deleted, 3)
        self.assertEqual(report.tables["alerts"].batches_executed, 2)
        self.assertEqual(report.tables["flows"].rows_examined, 5)
        self.assertEqual(report.tables["flows"].rows_deleted, 3)
        self.assertEqual(report.tables["flows"].batches_executed, 2)

        kept_alerts = self.alert_repo.list_alerts(limit=10)
        self.assertEqual(
            [a.alert_id for a in kept_alerts],
            ["ALERT-000005", "ALERT-000004"],
        )
        kept_flows = self.flow_repo.list_flows(limit=10)
        self.assertEqual([f.id for f in kept_flows], [5, 4])

        # Repeated cleanup must be idempotent
        second_report = mgr.run_cleanup(now=500.0)
        self.assertEqual(second_report.total_rows_deleted, 0)

    def test_max_age_prunes_old_and_preserves_newest(self) -> None:
        self.alert_repo.save(_make_alert("ALERT-000001", timestamp=100.0))
        self.alert_repo.save(_make_alert("ALERT-000002", timestamp=950.0))
        self.flow_repo.save(
            _make_flow("10.0.0.1", "1.1.1.1", 1001, 80, 90.0, 100.0)
        )
        self.flow_repo.save(
            _make_flow("10.0.0.2", "1.1.1.2", 1002, 80, 940.0, 950.0)
        )

        config = RetentionConfig(
            alerts=TableRetentionPolicy(max_rows=None, max_age_seconds=100.0),
            flows=TableRetentionPolicy(max_rows=None, max_age_seconds=100.0),
            sessions=TableRetentionPolicy(),
            batch_size=10,
        )
        mgr = RetentionManager(self.db, config=config)
        report = mgr.run_cleanup(now=1000.0)

        self.assertEqual(report.tables["alerts"].rows_deleted, 1)
        self.assertEqual(report.tables["flows"].rows_deleted, 1)
        self.assertEqual(
            [a.alert_id for a in self.alert_repo.list_alerts()],
            ["ALERT-000002"],
        )
        self.assertEqual(
            [f.destination_ip for f in self.flow_repo.list_flows()],
            ["1.1.1.2"],
        )

    def test_active_and_interrupted_sessions_are_never_pruned(self) -> None:
        # Active running & stopping sessions with very old timestamps
        self.session_repo.create_session("SESS-RUN", "Wi-Fi", started_at=1.0, status="running")
        self.session_repo.create_session("SESS-STOPPING", "Wi-Fi", started_at=2.0, status="stopping")

        # 3 completed/error sessions
        self.session_repo.create_session("SESS-OLD-1", "Wi-Fi", started_at=10.0)
        self.session_repo.finish_session("SESS-OLD-1", status="stopped", ended_at=20.0)
        self.session_repo.create_session("SESS-OLD-2", "Wi-Fi", started_at=30.0)
        self.session_repo.finish_session("SESS-OLD-2", status="error", ended_at=40.0)
        self.session_repo.create_session("SESS-NEW", "Wi-Fi", started_at=900.0)
        self.session_repo.finish_session("SESS-NEW", status="stopped", ended_at=950.0)

        config = RetentionConfig(
            alerts=TableRetentionPolicy(),
            flows=TableRetentionPolicy(),
            sessions=TableRetentionPolicy(max_rows=1, max_age_seconds=500.0),
            batch_size=1,
        )
        mgr = RetentionManager(self.db, config=config)
        report = mgr.run_cleanup(now=1000.0)

        self.assertEqual(report.tables["monitoring_sessions"].rows_deleted, 2)
        remaining = self.session_repo.list_sessions(limit=20)
        remaining_ids = {s.session_id for s in remaining}
        self.assertEqual(remaining_ids, {"SESS-RUN", "SESS-STOPPING", "SESS-NEW"})
        self.assertIsNotNone(self.session_repo.get_current_session())

    def test_alert_id_uniqueness_survives_full_pruning_and_restart(self) -> None:
        mgr1 = AlertManager(cooldown_seconds=0.0, alert_repository=self.alert_repo)
        generated_ids: list[str] = []
        for idx in range(5):
            alert = mgr1.create_alert(
                rule_id="RULE_SYN_SCAN",
                title="SYN Scan",
                description="Test",
                severity=AlertSeverity.HIGH,
                source_ip=f"10.0.0.{idx + 1}",
                timestamp=100.0 + idx,
            )
            assert alert is not None
            generated_ids.append(alert.alert_id)
        self.assertEqual(
            generated_ids,
            [
                "ALERT-000001",
                "ALERT-000002",
                "ALERT-000003",
                "ALERT-000004",
                "ALERT-000005",
            ],
        )

        # Prune ALL alerts by age
        retention = RetentionManager(
            self.db,
            config=RetentionConfig(
                alerts=TableRetentionPolicy(max_rows=None, max_age_seconds=10.0),
                flows=TableRetentionPolicy(),
                sessions=TableRetentionPolicy(),
            ),
        )
        report = retention.run_cleanup(now=1000.0)
        self.assertEqual(report.tables["alerts"].rows_deleted, 5)
        self.assertEqual(self.alert_repo.count_alerts(), 0)

        # Simulate restart with new AlertRepository & AlertManager
        restarted_repo = AlertRepository(self.db)
        mgr2 = AlertManager(cooldown_seconds=0.0, alert_repository=restarted_repo)
        next_alert = mgr2.create_alert(
            rule_id="RULE_SYN_SCAN",
            title="SYN Scan",
            description="After restart",
            severity=AlertSeverity.HIGH,
            source_ip="10.0.0.99",
            timestamp=1005.0,
        )
        assert next_alert is not None
        self.assertEqual(next_alert.alert_id, "ALERT-000006")
        self.assertNotIn(next_alert.alert_id, generated_ids)

    def test_cleanup_error_rolls_back_safely(self) -> None:
        self.alert_repo.save(_make_alert("ALERT-000001", timestamp=10.0))
        mgr = RetentionManager(
            self.db,
            config=RetentionConfig(
                alerts=TableRetentionPolicy(max_age_seconds=5.0),
                flows=TableRetentionPolicy(),
                sessions=TableRetentionPolicy(),
            ),
        )
        with patch.object(
            self.db, "transaction", side_effect=DatabaseError("Simulated SQLite busy failure")
        ):
            with self.assertRaises(DatabaseError):
                mgr.run_cleanup(now=1000.0)

        # Data remains intact
        self.assertEqual(self.alert_repo.count_alerts(), 1)

    def test_from_env_configuration(self) -> None:
        cfg = RetentionConfig.from_env(
            {
                "NETSENTRY_RETENTION_ENABLED": "false",
                "NETSENTRY_RETENTION_BATCH_SIZE": "250",
                "NETSENTRY_RETENTION_ALERTS_MAX_ROWS": "500",
                "NETSENTRY_RETENTION_FLOWS_MAX_AGE_SECONDS": "none",
                "NETSENTRY_RETENTION_INTERVAL_SECONDS": "60",
            }
        )
        self.assertFalse(cfg.enabled)
        self.assertEqual(cfg.batch_size, 250)
        self.assertEqual(cfg.alerts.max_rows, 500)
        self.assertIsNone(cfg.flows.max_age_seconds)
        self.assertEqual(cfg.maintenance_interval_seconds, 60.0)

    def test_app_startup_and_controller_stop_maintenance_integration(self) -> None:
        # Pre-seed an old alert and old completed session
        self.alert_repo.save(_make_alert("ALERT-000001", timestamp=1.0))
        self.alert_repo.save(_make_alert("ALERT-000002", timestamp=2.0))
        self.session_repo.create_session("SESS-OLD", "Wi-Fi", started_at=1.0)
        self.session_repo.finish_session("SESS-OLD", status="stopped", ended_at=2.0)

        cfg = RetentionConfig(
            alerts=TableRetentionPolicy(max_rows=1, max_age_seconds=None),
            flows=TableRetentionPolicy(max_rows=10, max_age_seconds=None),
            sessions=TableRetentionPolicy(max_rows=1, max_age_seconds=None),
            maintenance_interval_seconds=0.001,
        )
        app = create_app(db_path=self.db_path, retention_config=cfg)
        self.assertEqual(self.alert_repo.count_alerts(), 1)
        kept = self.alert_repo.list_alerts()
        self.assertEqual(kept[0].alert_id, "ALERT-000002")

        # Next alert generated by app's AlertManager continues at ALERT-000003
        controller: MonitoringController = app.extensions["monitoring_controller"]
        created = controller.rule_engine.alert_manager.create_alert(
            rule_id="RULE_SYN_SCAN",
            title="New",
            description="After startup retention",
            severity=AlertSeverity.HIGH,
            source_ip="10.0.0.50",
            timestamp=500.0,
        )
        assert created is not None
        self.assertEqual(created.alert_id, "ALERT-000003")

    def test_alert_retention_uses_last_seen_and_deletes_oldest_first(self) -> None:
        # ALERT-000001 was created early (t=100) but recurred recently (last_seen=990)
        a1 = _make_alert("ALERT-000001", timestamp=100.0)
        a1.first_seen = 100.0
        a1.last_seen = 990.0
        a1.occurrence_count = 5
        self.alert_repo.save(a1)

        # ALERT-000002 was created later (t=200) and never recurred (last_seen=200)
        self.alert_repo.save(_make_alert("ALERT-000002", timestamp=200.0))

        retention = RetentionManager(
            self.db,
            config=RetentionConfig(
                alerts=TableRetentionPolicy(max_rows=None, max_age_seconds=100.0),
                flows=TableRetentionPolicy(),
                sessions=TableRetentionPolicy(),
            ),
        )
        report = retention.run_cleanup(now=1000.0)
        self.assertEqual(report.tables["alerts"].rows_deleted, 1)
        remaining = self.alert_repo.list_alerts()
        self.assertEqual([a.alert_id for a in remaining], ["ALERT-000001"])
        self.assertEqual(remaining[0].occurrence_count, 5)
        self.assertEqual(self.alert_repo.get_max_alert_sequence(), 2)


if __name__ == "__main__":
    unittest.main()
