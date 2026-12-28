"""Unit tests for netsentry.storage.database."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from netsentry.dashboard.app import create_app
from netsentry.storage.database import (
    DEFAULT_DB_PATH,
    MIGRATIONS,
    SCHEMA_VERSION,
    DatabaseError,
    DatabaseManager,
)
from netsentry.storage.session_repository import SessionRepository


class TestDatabaseFoundation(unittest.TestCase):
    """Tests SQLite initialization, schema, pragmas, transactions, and concurrency."""

    def test_default_db_path_independent_of_cwd(self) -> None:
        """DEFAULT_DB_PATH always resolves under project root data/netsentry.db."""
        expected = Path(__file__).resolve().parents[1] / "data" / "netsentry.db"
        orig_cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmpdir:
            try:
                os.chdir(tmpdir)
                mgr = DatabaseManager()
                self.assertEqual(mgr.db_path, expected)
                self.assertEqual(DEFAULT_DB_PATH, expected)
            finally:
                os.chdir(orig_cwd)

    def test_initialize_creates_missing_parent_dir_and_is_idempotent(self) -> None:
        """Missing parent directories are created and repeated initialize() is safe."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "nested" / "sub" / "test_netsentry.db"
            mgr = DatabaseManager(db_path=db_path)

            mgr.initialize()
            self.assertTrue(db_path.is_file())
            self.assertEqual(mgr.get_schema_version(), SCHEMA_VERSION)

            # Second initialization must not fail or duplicate schema_version rows
            mgr.initialize()
            conn = mgr.connect()
            try:
                versions = [
                    r["version"]
                    for r in conn.execute(
                        "SELECT version FROM schema_version ORDER BY version;"
                    ).fetchall()
                ]
                self.assertEqual(versions, [1, 2, 3, 4, 5, 6])
            finally:
                conn.close()

    def test_expected_tables_columns_and_indexes_exist(self) -> None:
        """All required tables, columns, and indexes are present after initialize()."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "schema_check.db"
            mgr = DatabaseManager(db_path=db_path)
            mgr.initialize()

            conn = mgr.connect()
            try:
                tables = {
                    row["name"]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table';"
                    ).fetchall()
                }
                self.assertTrue(
                    {
                        "schema_version",
                        "alerts",
                        "flows",
                        "monitoring_sessions",
                        "alert_sequence",
                        "incidents",
                        "incident_alerts",
                    }
                    <= tables
                )

                alert_cols = {
                    row["name"]
                    for row in conn.execute("PRAGMA table_info(alerts);").fetchall()
                }
                self.assertEqual(
                    alert_cols,
                    {
                        "alert_id",
                        "rule_id",
                        "title",
                        "description",
                        "severity",
                        "source_ip",
                        "destination_ip",
                        "timestamp",
                        "evidence",
                        "status",
                        "created_at",
                        "occurrence_count",
                        "first_seen",
                        "last_seen",
                        "feedback",
                        "feedback_note",
                        "feedback_updated_at",
                    },
                )

                flow_cols = {
                    row["name"]
                    for row in conn.execute("PRAGMA table_info(flows);").fetchall()
                }
                self.assertEqual(
                    flow_cols,
                    {
                        "id",
                        "flow_key",
                        "source_ip",
                        "destination_ip",
                        "source_port",
                        "destination_port",
                        "protocol",
                        "first_seen",
                        "last_seen",
                        "flow_duration",
                        "total_packets",
                        "total_bytes",
                        "forward_packets",
                        "reverse_packets",
                        "forward_bytes",
                        "reverse_bytes",
                        "avg_packet_size",
                        "packets_per_second",
                        "bytes_per_second",
                        "created_at",
                        "syn_count",
                        "ack_count",
                        "fin_count",
                        "rst_count",
                        "psh_count",
                    },
                )

                session_cols = {
                    row["name"]
                    for row in conn.execute(
                        "PRAGMA table_info(monitoring_sessions);"
                    ).fetchall()
                }
                self.assertEqual(
                    session_cols,
                    {
                        "session_id",
                        "started_at",
                        "ended_at",
                        "interface",
                        "status",
                        "error_message",
                        "packets_processed",
                    },
                )

                indexes = {
                    row["name"]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='index';"
                    ).fetchall()
                }
                expected_indexes = {
                    "idx_alerts_timestamp",
                    "idx_alerts_severity",
                    "idx_alerts_status",
                    "idx_alerts_source_ip",
                    "idx_alerts_cooldown_lookup",
                    "idx_flows_last_seen",
                    "idx_flows_endpoints",
                    "idx_flows_destination_ip",
                    "idx_flows_protocol",
                    "idx_monitoring_sessions_started_at",
                }
                self.assertTrue(expected_indexes <= indexes)
            finally:
                conn.close()

    def test_foreign_keys_enabled_and_enforced(self) -> None:
        """PRAGMA foreign_keys is ON and blocks invalid foreign-key inserts."""
        with tempfile.TemporaryDirectory() as tmpdir:
            mgr = DatabaseManager(db_path=Path(tmpdir) / "fk.db")
            mgr.initialize()

            with mgr.transaction() as conn:
                fk_state = conn.execute("PRAGMA foreign_keys;").fetchone()[0]
                self.assertEqual(fk_state, 1)

                conn.execute(
                    "CREATE TABLE parent (id INTEGER PRIMARY KEY);"
                )
                conn.execute(
                    "CREATE TABLE child (id INTEGER PRIMARY KEY, parent_id INTEGER NOT NULL REFERENCES parent(id));"
                )

            with self.assertRaises(DatabaseError):
                with mgr.transaction() as conn:
                    conn.execute(
                        "INSERT INTO child (id, parent_id) VALUES (?, ?);",
                        (1, 999),
                    )

    def test_transaction_closes_connection_and_rolls_back_on_failure(self) -> None:
        """Connections close after transaction exit and roll back on error."""
        with tempfile.TemporaryDirectory() as tmpdir:
            mgr = DatabaseManager(db_path=Path(tmpdir) / "tx.db")
            mgr.initialize()

            captured_conn = None
            with mgr.transaction() as conn:
                captured_conn = conn
                conn.execute(
                    """
                    INSERT INTO monitoring_sessions
                    (session_id, started_at, ended_at, interface, status, error_message, packets_processed)
                    VALUES (?, ?, ?, ?, ?, ?, ?);
                    """,
                    ("S-1", 100.0, None, "Wi-Fi", "running", None, 0),
                )

            assert captured_conn is not None
            with self.assertRaises(sqlite3.ProgrammingError):
                captured_conn.execute("SELECT 1;")

            # Failing transaction must roll back all writes in that block
            with self.assertRaises(RuntimeError):
                with mgr.transaction() as conn:
                    conn.execute(
                        """
                        INSERT INTO monitoring_sessions
                        (session_id, started_at, ended_at, interface, status, error_message, packets_processed)
                        VALUES (?, ?, ?, ?, ?, ?, ?);
                        """,
                        ("S-2", 200.0, None, "Wi-Fi", "running", None, 0),
                    )
                    raise RuntimeError("Force rollback")

            # Reopen with a new manager to verify persistence and rollback
            reopened = DatabaseManager(db_path=Path(tmpdir) / "tx.db")
            conn2 = reopened.connect()
            try:
                rows = conn2.execute(
                    "SELECT session_id FROM monitoring_sessions;"
                ).fetchall()
                self.assertEqual([r["session_id"] for r in rows], ["S-1"])
            finally:
                conn2.close()

    def test_concurrent_independent_connections(self) -> None:
        """Multiple threads can initialize and write safely via independent connections."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "concurrent.db"
            DatabaseManager(db_path=db_path).initialize()

            def worker(idx: int) -> None:
                mgr = DatabaseManager(db_path=db_path)
                mgr.initialize()
                with mgr.transaction() as conn:
                    conn.execute(
                        """
                        INSERT INTO monitoring_sessions
                        (session_id, started_at, ended_at, interface, status, error_message, packets_processed)
                        VALUES (?, ?, ?, ?, ?, ?, ?);
                        """,
                        (f"S-{idx}", float(100 + idx), None, "Wi-Fi", "stopped", None, idx),
                    )

            with ThreadPoolExecutor(max_workers=6) as pool:
                list(pool.map(worker, range(12)))

            check_conn = DatabaseManager(db_path=db_path).connect()
            try:
                total = check_conn.execute(
                    "SELECT COUNT(*) AS cnt FROM monitoring_sessions;"
                ).fetchone()["cnt"]
                self.assertEqual(total, 12)
            finally:
                check_conn.close()

    def test_v1_to_v2_migration_preserves_existing_rows_and_adds_flags(self) -> None:
        """Migrating a v1 DB to v2 preserves existing rows and defaults flags to 0."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "v1_legacy.db"
            # Build a genuine v1 database manually
            raw_conn = sqlite3.connect(str(db_path))
            try:
                for stmt in MIGRATIONS[1]:
                    raw_conn.execute(stmt)
                raw_conn.execute(
                    "INSERT INTO schema_version (version, applied_at) VALUES (1, 100.0);"
                )
                raw_conn.execute(
                    """
                    INSERT INTO flows (
                        flow_key, source_ip, destination_ip, source_port, destination_port,
                        protocol, first_seen, last_seen, flow_duration, total_packets,
                        total_bytes, forward_packets, reverse_packets, forward_bytes,
                        reverse_bytes, avg_packet_size, packets_per_second, bytes_per_second,
                        created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        "k1", "192.168.1.70", "93.184.216.34", 54321, 443,
                        "TCP", 100.0, 102.0, 2.0, 4, 400, 2, 2, 150, 250,
                        100.0, 2.0, 200.0, 102.0,
                    ),
                )
                raw_conn.commit()
            finally:
                raw_conn.close()

            mgr = DatabaseManager(db_path=db_path)
            self.assertEqual(mgr.get_schema_version(), 1)

            mgr.initialize()
            self.assertEqual(mgr.get_schema_version(), SCHEMA_VERSION)

            # Repeated initialization must remain at SCHEMA_VERSION
            mgr.initialize()
            self.assertEqual(mgr.get_schema_version(), SCHEMA_VERSION)

            conn = mgr.connect()
            try:
                row = conn.execute("SELECT * FROM flows;").fetchone()
                self.assertEqual(row["flow_key"], "k1")
                self.assertEqual(row["total_packets"], 4)
                for flag_col in (
                    "syn_count",
                    "ack_count",
                    "fin_count",
                    "rst_count",
                    "psh_count",
                ):
                    self.assertEqual(row[flag_col], 0)
            finally:
                conn.close()

    def test_get_schema_version_returns_none_before_initialize(self) -> None:
        """Calling get_schema_version() on an uninitialized DB returns None."""
        with tempfile.TemporaryDirectory() as tmpdir:
            mgr = DatabaseManager(db_path=Path(tmpdir) / "uninit.db")
            self.assertIsNone(mgr.get_schema_version())

    def test_memory_db_and_constructor_validation(self) -> None:
        """':memory:' and invalid busy_timeout_ms values are rejected cleanly."""
        with self.assertRaises(ValueError):
            DatabaseManager(db_path=":memory:")
        with self.assertRaises(ValueError):
            DatabaseManager(db_path="   ")

        for bad_type in (True, False, 1.5, "5000", None):
            with self.subTest(bad_type=bad_type):
                with self.assertRaises(TypeError):
                    DatabaseManager(busy_timeout_ms=bad_type)  # type: ignore[arg-type]

        with self.assertRaises(ValueError):
            DatabaseManager(busy_timeout_ms=-1)

        with tempfile.TemporaryDirectory() as tmpdir:
            for valid_timeout in (0, 2500):
                mgr = DatabaseManager(
                    db_path=Path(tmpdir) / f"t_{valid_timeout}.db",
                    busy_timeout_ms=valid_timeout,
                )
                self.assertEqual(mgr.busy_timeout_ms, valid_timeout)

    def test_check_constraints_enforced(self) -> None:
        """Invalid alert severity/status and session status raise DatabaseError."""
        with tempfile.TemporaryDirectory() as tmpdir:
            mgr = DatabaseManager(db_path=Path(tmpdir) / "checks.db")
            mgr.initialize()

            # Invalid alert severity
            with self.assertRaises(DatabaseError):
                with mgr.transaction() as conn:
                    conn.execute(
                        """
                        INSERT INTO alerts
                        (alert_id, rule_id, title, description, severity, source_ip, destination_ip, timestamp, evidence, status, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                        """,
                        ("A1", "R1", "T", "D", "BOGUS", "1.1.1.1", None, 1.0, "{}", "OPEN", 1.0),
                    )

            # Invalid alert status
            with self.assertRaises(DatabaseError):
                with mgr.transaction() as conn:
                    conn.execute(
                        """
                        INSERT INTO alerts
                        (alert_id, rule_id, title, description, severity, source_ip, destination_ip, timestamp, evidence, status, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                        """,
                        ("A2", "R1", "T", "D", "HIGH", "1.1.1.1", None, 1.0, "{}", "BOGUS", 1.0),
                    )

            # Invalid monitoring_sessions status
            with self.assertRaises(DatabaseError):
                with mgr.transaction() as conn:
                    conn.execute(
                        """
                        INSERT INTO monitoring_sessions
                        (session_id, started_at, ended_at, interface, status, error_message, packets_processed)
                        VALUES (?, ?, ?, ?, ?, ?, ?);
                        """,
                        ("S1", 1.0, None, "Wi-Fi", "invalid_status", None, 0),
                    )

    def test_failed_migration_rolls_back_cleanly(self) -> None:
        """A failing migration rolls back DDL changes and keeps prior version."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "rollback_mig.db"
            mgr = DatabaseManager(db_path=db_path)
            mgr.initialize()
            self.assertEqual(mgr.get_schema_version(), SCHEMA_VERSION)

            bad_migrations = {
                **MIGRATIONS,
                SCHEMA_VERSION + 1: (
                    "CREATE TABLE temp_mig_test (id INTEGER PRIMARY KEY);",
                    "INVALID SQL SYNTAX THAT FAILS;",
                ),
            }
            with patch("netsentry.storage.database.MIGRATIONS", bad_migrations):
                with self.assertRaises(DatabaseError):
                    mgr.initialize()

            self.assertEqual(mgr.get_schema_version(), SCHEMA_VERSION)
            conn = mgr.connect()
            try:
                table_row = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='temp_mig_test';"
                ).fetchone()
                self.assertIsNone(table_row)
            finally:
                conn.close()

    def test_v4_to_v5_migration_preserves_alerts_and_adds_feedback_columns(self) -> None:
        """Migrating a v4 DB to v5 preserves existing alerts, sequences, and adds feedback."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "v4_legacy.db"
            raw_conn = sqlite3.connect(str(db_path))
            try:
                for version in (1, 2, 3, 4):
                    for stmt in MIGRATIONS[version]:
                        raw_conn.execute(stmt)
                    raw_conn.execute(
                        "INSERT INTO schema_version (version, applied_at) VALUES (?, 100.0);",
                        (version,),
                    )
                raw_conn.execute(
                    """
                    INSERT INTO alerts (
                        alert_id, rule_id, title, description, severity,
                        source_ip, destination_ip, timestamp, evidence,
                        status, created_at, occurrence_count, first_seen, last_seen
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        "ALERT-000007",
                        "RULE_SYN_SCAN",
                        "SYN Scan",
                        "Detected scan",
                        "HIGH",
                        "192.168.1.40",
                        "10.0.0.5",
                        1700.0,
                        '{"syn_count": 20}',
                        "ACKNOWLEDGED",
                        1700.0,
                        4,
                        1700.0,
                        1730.0,
                    ),
                )
                raw_conn.execute(
                    "UPDATE alert_sequence SET last_value = 7 WHERE name = 'alerts';"
                )
                raw_conn.commit()
            finally:
                raw_conn.close()

            mgr = DatabaseManager(db_path=db_path)
            self.assertEqual(mgr.get_schema_version(), 4)
            mgr.initialize()
            self.assertEqual(mgr.get_schema_version(), SCHEMA_VERSION)

            conn = mgr.connect()
            try:
                row = conn.execute(
                    "SELECT * FROM alerts WHERE alert_id = 'ALERT-000007';"
                ).fetchone()
                self.assertEqual(row["status"], "ACKNOWLEDGED")
                self.assertEqual(row["occurrence_count"], 4)
                self.assertEqual(row["first_seen"], 1700.0)
                self.assertEqual(row["last_seen"], 1730.0)
                self.assertEqual(row["feedback"], "UNREVIEWED")
                self.assertIsNone(row["feedback_note"])
                self.assertIsNone(row["feedback_updated_at"])

                seq = conn.execute(
                    "SELECT last_value FROM alert_sequence WHERE name = 'alerts';"
                ).fetchone()
                self.assertEqual(seq["last_value"], 7)

                idx = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='index' AND name='idx_alerts_feedback';"
                ).fetchone()
                self.assertIsNotNone(idx)
            finally:
                conn.close()

    def test_v5_to_v6_migration_preserves_alerts_feedback_and_adds_incidents(self) -> None:
        """Migrating a v5 DB to v6 preserves alerts/feedback and creates incident tables."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "v5_legacy.db"
            raw_conn = sqlite3.connect(str(db_path))
            try:
                for version in (1, 2, 3, 4, 5):
                    for stmt in MIGRATIONS[version]:
                        raw_conn.execute(stmt)
                    raw_conn.execute(
                        "INSERT INTO schema_version (version, applied_at) VALUES (?, 100.0);",
                        (version,),
                    )
                raw_conn.execute(
                    """
                    INSERT INTO alerts (
                        alert_id, rule_id, title, description, severity,
                        source_ip, destination_ip, timestamp, evidence,
                        status, created_at, occurrence_count, first_seen, last_seen,
                        feedback, feedback_note, feedback_updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        "ALERT-000012",
                        "RULE_PORT_SCAN",
                        "Port Scan",
                        "Scan",
                        "HIGH",
                        "192.168.1.90",
                        "10.0.0.8",
                        1800.0,
                        "{}",
                        "OPEN",
                        1800.0,
                        2,
                        1800.0,
                        1810.0,
                        "CONFIRMED_SUSPICIOUS",
                        "Verified scan",
                        1820.0,
                    ),
                )
                raw_conn.execute(
                    "UPDATE alert_sequence SET last_value = 12 WHERE name = 'alerts';"
                )
                raw_conn.commit()
            finally:
                raw_conn.close()

            mgr = DatabaseManager(db_path=db_path)
            self.assertEqual(mgr.get_schema_version(), 5)
            mgr.initialize()
            self.assertEqual(mgr.get_schema_version(), 6)

            conn = mgr.connect()
            try:
                row = conn.execute(
                    "SELECT * FROM alerts WHERE alert_id = 'ALERT-000012';"
                ).fetchone()
                self.assertEqual(row["feedback"], "CONFIRMED_SUSPICIOUS")
                self.assertEqual(row["feedback_note"], "Verified scan")
                self.assertEqual(row["occurrence_count"], 2)

                seq = conn.execute(
                    "SELECT last_value FROM alert_sequence WHERE name = 'incidents';"
                ).fetchone()
                self.assertIsNotNone(seq)
                self.assertEqual(seq["last_value"], 0)
            finally:
                conn.close()

    def test_stale_session_recovery_on_startup_is_idempotent_and_preserves_history(self) -> None:
        """create_app() recovers orphaned running/stopping sessions without touching others."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "session_recovery.db"
            mgr = DatabaseManager(db_path=db_path)
            mgr.initialize()
            repo = SessionRepository(mgr)

            base_ts = time.time() - 120.0
            repo.create_session("SESS-RUN", "Wi-Fi", started_at=base_ts + 20.0, status="running")
            repo.update_session("SESS-RUN", packets_processed=42)

            repo.create_session("SESS-STOPPING", "Wi-Fi", started_at=base_ts + 40.0, status="stopping")
            repo.update_session("SESS-STOPPING", packets_processed=17)

            repo.create_session("SESS-STOPPED", "Wi-Fi", started_at=base_ts, status="running")
            repo.finish_session("SESS-STOPPED", status="stopped", ended_at=base_ts + 10.0, packets_processed=99)

            repo.create_session("SESS-ERR", "Wi-Fi", started_at=base_ts + 5.0, status="running")
            repo.finish_session(
                "SESS-ERR",
                status="error",
                ended_at=base_ts + 15.0,
                error_message="Original driver error",
                packets_processed=11,
            )

            create_app(db_path=db_path)

            s_run = repo.get_by_id("SESS-RUN")
            s_stop_ing = repo.get_by_id("SESS-STOPPING")
            s_stopped = repo.get_by_id("SESS-STOPPED")
            s_err = repo.get_by_id("SESS-ERR")
            assert s_run and s_stop_ing and s_stopped and s_err

            self.assertEqual(s_run.status, "error")
            self.assertEqual(s_run.packets_processed, 42)
            self.assertIsNotNone(s_run.ended_at)
            self.assertIsNotNone(s_run.error_message)

            self.assertEqual(s_stop_ing.status, "error")
            self.assertEqual(s_stop_ing.packets_processed, 17)
            self.assertIsNotNone(s_stop_ing.ended_at)

            self.assertEqual(s_stopped.status, "stopped")
            self.assertEqual(s_stopped.ended_at, base_ts + 10.0)
            self.assertEqual(s_stopped.packets_processed, 99)

            self.assertEqual(s_err.status, "error")
            self.assertEqual(s_err.ended_at, base_ts + 15.0)
            self.assertEqual(s_err.error_message, "Original driver error")

            self.assertEqual(repo.recover_stale_sessions(), 0)

            s_new = repo.create_session("SESS-NEW", "Wi-Fi", started_at=time.time(), status="running")
            self.assertEqual(s_new.status, "running")
            self.assertEqual(repo.get_by_id("SESS-NEW").status, "running")  # type: ignore[union-attr]


if __name__ == "__main__":
    unittest.main()
