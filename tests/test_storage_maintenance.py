"""Deterministic tests for M23 local export, SQLite diagnostics/maintenance, and CLI."""

import csv
import errno
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch

import main as cli_main
from netsentry.detection.alert_manager import AlertFeedback, AlertSeverity, SecurityAlert
from netsentry.detection.correlation import IncidentConfidence, SecurityIncident
from netsentry.storage.alert_repository import AlertRepository
from netsentry.storage.database import DatabaseError, DatabaseManager
from netsentry.storage.incident_repository import IncidentRepository
from netsentry.storage.maintenance import (
    ALERT_EXPORT_FIELDS,
    INCIDENT_EXPORT_FIELDS,
    export_alerts,
    export_incidents,
    inspect_database_health,
    run_database_integrity_check,
    run_wal_checkpoint,
)
from netsentry.storage.session_repository import SessionRepository


def _seed_db(db_path: Path) -> tuple[DatabaseManager, AlertRepository, IncidentRepository]:
    db = DatabaseManager(db_path=db_path)
    db.initialize()
    alerts = AlertRepository(db)
    incidents = IncidentRepository(db)

    a1 = alerts.save(
        SecurityAlert(
            alert_id="ALERT-000001",
            rule_id="RULE_PORT_SCAN",
            title='Scan "alpha", beta',
            description="Line1\nLine2, Unicode: café — alert",
            severity=AlertSeverity.HIGH,
            source_ip="192.168.1.50",
            destination_ip="10.0.0.10",
            timestamp=1000.0,
            evidence={"ports": [22, 80]},
        )
    )
    alerts.update_feedback(
        a1.alert_id,
        AlertFeedback.CONFIRMED_SUSPICIOUS,
        note="Reviewed, \"quoted\"\nnote",
        feedback_updated_at=1005.0,
    )
    a2 = alerts.save(
        SecurityAlert(
            alert_id="ALERT-000002",
            rule_id="RULE_BEACONING",
            title="Periodic pattern",
            description="Second alert",
            severity=AlertSeverity.MEDIUM,
            source_ip="192.168.1.50",
            destination_ip="10.0.0.10",
            timestamp=1010.0,
            evidence={"median_interval_seconds": 12.0},
        )
    )
    incidents.create_incident_with_alerts(
        SecurityIncident(
            incident_id="INC-0001",
            title="Correlated activity, café",
            description="Multi-rule\nincident",
            severity=AlertSeverity.HIGH,
            confidence=IncidentConfidence.HIGH,
            primary_source_ip="192.168.1.50",
            primary_destination_ip="10.0.0.10",
            correlation_reasons=["same_src_dst_multi_rule"],
            evidence_summary={"rule_ids": ["RULE_PORT_SCAN", "RULE_BEACONING"]},
            alert_count=2,
            first_seen=1000.0,
            last_seen=1010.0,
            created_at=1010.0,
            updated_at=1010.0,
            linked_alert_ids=[a1.alert_id, a2.alert_id],
        ),
        alert_links=[
            (a1.alert_id, "same_src_dst_multi_rule", 1010.0),
            (a2.alert_id, "same_src_dst_multi_rule", 1010.0),
        ],
    )
    return db, alerts, incidents


class TestLocalExport(unittest.TestCase):
    def test_alerts_and_incidents_json_csv_unicode_ordering_and_immutability(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            db_path = tmp_dir / "test.db"
            db, alerts_repo, inc_repo = _seed_db(db_path)

            # JSON alert export
            a_json = tmp_dir / "alerts.json"
            res_aj = export_alerts(a_json, db_path=db_path, export_format="json")
            self.assertEqual(res_aj["count"], 2)
            self.assertFalse(res_aj["truncated"])
            payload = json.loads(a_json.read_text(encoding="utf-8"))
            self.assertEqual(payload["schema_version"], "netsentry.export.v1")
            self.assertEqual([r["alert_id"] for r in payload["records"]], ["ALERT-000002", "ALERT-000001"])
            self.assertEqual(payload["records"][1]["description"], "Line1\nLine2, Unicode: café — alert")

            # CSV alert export preserves special CSV characters and Unicode
            a_csv = tmp_dir / "alerts.csv"
            export_alerts(a_csv, db_path=db_path, export_format="csv")
            with a_csv.open("r", encoding="utf-8", newline="") as h:
                rows = list(csv.DictReader(h))
            self.assertEqual(len(rows), 2)
            self.assertEqual(tuple(rows[0].keys()), ALERT_EXPORT_FIELDS)
            self.assertEqual(rows[1]["title"], 'Scan "alpha", beta')
            self.assertEqual(rows[1]["description"], "Line1\nLine2, Unicode: café — alert")

            # JSON and CSV incident export
            i_json = tmp_dir / "incidents.json"
            res_ij = export_incidents(i_json, db_path=db_path, export_format="json")
            self.assertEqual(res_ij["count"], 1)
            i_csv = tmp_dir / "incidents.csv"
            export_incidents(i_csv, db_path=db_path, export_format="csv")
            with i_csv.open("r", encoding="utf-8", newline="") as h:
                irows = list(csv.DictReader(h))
            self.assertEqual(len(irows), 1)
            self.assertEqual(tuple(irows[0].keys()), INCIDENT_EXPORT_FIELDS)
            self.assertEqual(irows[0]["title"], "Correlated activity, café")

            # DB records untouched
            self.assertEqual(len(alerts_repo.list_alerts(limit=10)), 2)
            self.assertEqual(len(inc_repo.list_incidents(limit=10)), 1)

    def test_empty_bounded_overwrite_protection_and_atomic_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            db_path = tmp_dir / "empty.db"
            db = DatabaseManager(db_path=db_path)
            db.initialize()

            empty_json = tmp_dir / "empty_alerts.json"
            res = export_alerts(empty_json, db_path=db_path, export_format="json")
            self.assertEqual(res["count"], 0)
            self.assertEqual(json.loads(empty_json.read_text(encoding="utf-8"))["records"], [])

            empty_csv = tmp_dir / "empty_inc.csv"
            export_incidents(empty_csv, db_path=db_path, export_format="csv")
            with empty_csv.open("r", encoding="utf-8", newline="") as h:
                self.assertEqual(list(csv.DictReader(h)), [])

            # Existing file protection unless overwrite=True
            with self.assertRaises(FileExistsError):
                export_alerts(empty_json, db_path=db_path, export_format="json")
            export_alerts(empty_json, db_path=db_path, export_format="json", overwrite=True)

            # Bounded export truncation
            _seed_db(tmp_dir / "bounded.db")
            b_out = tmp_dir / "bounded.json"
            b_res = export_alerts(
                b_out, db_path=tmp_dir / "bounded.db", export_format="json", max_records=1
            )
            self.assertEqual(b_res["count"], 1)
            self.assertTrue(b_res["truncated"])

            # Atomic failure leaves no temp or destination file
            fail_out = tmp_dir / "fail_export.json"
            with patch("netsentry.storage.maintenance.json.dump", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    export_alerts(fail_out, db_path=tmp_dir / "bounded.db")
            self.assertFalse(fail_out.exists())
            self.assertEqual(list(tmp_dir.glob("*.tmp-*")), [])

            # Invalid paths / missing DB
            with self.assertRaises(ValueError):
                export_alerts(tmp_dir, db_path=db_path)
            with self.assertRaises(DatabaseError):
                export_alerts(tmp_dir / "missing.json", db_path=tmp_dir / "does_not_exist.db")

    def test_hard_link_errors_overwrite_race_and_concurrent_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            db_path = tmp_dir / "concurrent.db"
            _seed_db(db_path)

            # 1. Hard-link unsupported / permission denied leaves no temp or partial file
            unlinked_out = tmp_dir / "nolink.json"
            for err in (
                PermissionError(errno.EACCES, "Permission denied"),
                OSError(errno.ENOTSUP, "Operation not supported"),
            ):
                with patch("netsentry.storage.maintenance.os.link", side_effect=err):
                    with self.assertRaises(OSError):
                        export_alerts(unlinked_out, db_path=db_path, export_format="json")
                self.assertFalse(unlinked_out.exists())
                self.assertEqual(list(tmp_dir.glob("*.tmp-*")), [])

            # 2. Simulated race: destination created after exists() check -> os.link raises FileExistsError
            race_out = tmp_dir / "race.json"
            original_link = __import__("os").link

            def _create_dest_then_link(src: Path, dst: Path) -> None:
                Path(dst).write_text("ORIGINAL_SENTINEL", encoding="utf-8")
                original_link(src, dst)

            with patch("netsentry.storage.maintenance.os.link", side_effect=_create_dest_then_link):
                with self.assertRaises(FileExistsError):
                    export_alerts(race_out, db_path=db_path, export_format="json", overwrite=False)
            self.assertEqual(race_out.read_text(encoding="utf-8"), "ORIGINAL_SENTINEL")
            self.assertEqual(list(tmp_dir.glob("*.tmp-*")), [])

            # 3. Failed overwrite (os.replace raises PermissionError) preserves original destination
            with patch(
                "netsentry.storage.maintenance.os.replace",
                side_effect=PermissionError(errno.EACCES, "Locked by reader"),
            ):
                with self.assertRaises(PermissionError):
                    export_alerts(race_out, db_path=db_path, export_format="json", overwrite=True)
            self.assertEqual(race_out.read_text(encoding="utf-8"), "ORIGINAL_SENTINEL")
            self.assertEqual(list(tmp_dir.glob("*.tmp-*")), [])

            # 4. Concurrent exports with overwrite=False: exactly one succeeds, one raises FileExistsError
            conc_no_ow = tmp_dir / "concurrent_no_ow.json"
            barrier = threading.Barrier(2)
            results: list[tuple[str, object]] = []
            lock = threading.Lock()

            def _worker(overwrite_flag: bool) -> None:
                barrier.wait(timeout=5.0)
                try:
                    res = export_alerts(
                        conc_no_ow,
                        db_path=db_path,
                        export_format="json",
                        overwrite=overwrite_flag,
                    )
                    with lock:
                        results.append(("ok", res))
                except Exception as exc:
                    with lock:
                        results.append(("err", exc))

            t1 = threading.Thread(target=_worker, args=(False,))
            t2 = threading.Thread(target=_worker, args=(False,))
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
            self.assertEqual(len(results), 2)
            ok_count = sum(1 for kind, _ in results if kind == "ok")
            err_items = [val for kind, val in results if kind == "err"]
            self.assertEqual(ok_count, 1)
            self.assertEqual(len(err_items), 1)
            self.assertIsInstance(err_items[0], FileExistsError)
            self.assertEqual(len(json.loads(conc_no_ow.read_text(encoding="utf-8"))["records"]), 2)
            self.assertEqual(list(tmp_dir.glob("*.tmp-*")), [])

            # 5. Explicit overwrite=True replaces atomically with valid complete JSON
            ow_res = export_alerts(conc_no_ow, db_path=db_path, export_format="json", overwrite=True)
            self.assertEqual(ow_res["count"], 2)
            self.assertEqual(len(json.loads(conc_no_ow.read_text(encoding="utf-8"))["records"]), 2)
            self.assertEqual(list(tmp_dir.glob("*.tmp-*")), [])


class TestSqliteDiagnosticsAndMaintenance(unittest.TestCase):
    def test_healthy_missing_integrity_and_wal_checkpoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            missing_db = tmp_dir / "missing.db"
            diag_missing = inspect_database_health(db_path=missing_db)
            self.assertEqual(diag_missing["status"], "failed")
            self.assertFalse(diag_missing["exists"])
            self.assertFalse(missing_db.exists())

            db_path = tmp_dir / "healthy.db"
            _seed_db(db_path)
            diag = run_database_integrity_check(db_path=db_path)
            self.assertEqual(diag["status"], "healthy")
            self.assertTrue(diag["read_only"])
            self.assertEqual(diag["journal_mode"], "wal")
            self.assertTrue(diag["integrity_check"]["passed"])

            ckpt = run_wal_checkpoint(db_path=db_path, mode="PASSIVE")
            self.assertEqual(ckpt["status"], "completed")
            self.assertEqual(ckpt["busy"], 0)

    def test_corrupt_db_busy_db_and_active_session_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            corrupt_db = tmp_dir / "corrupt.db"
            corrupt_db.write_bytes(b"not a valid sqlite database file at all")
            corrupt_res = run_database_integrity_check(db_path=corrupt_db)
            self.assertEqual(corrupt_res["status"], "failed")
            self.assertIsNotNone(corrupt_res["error"])

            db_path = tmp_dir / "active.db"
            db, _, _ = _seed_db(db_path)
            sess_repo = SessionRepository(db)
            sess_repo.create_session("SESS-ACTIVE-1", interface=r"\Device\NPF_Loopback", started_at=1000.0)
            refused = run_wal_checkpoint(db_path=db_path, mode="PASSIVE")
            self.assertEqual(refused["status"], "refused")
            self.assertIn("Active monitoring session", refused["error"])

            # Locked/busy DB handled gracefully
            sess_repo.finish_session("SESS-ACTIVE-1", status="stopped", ended_at=1001.0)
            lock_conn = sqlite3.connect(str(db_path), isolation_level=None)
            try:
                lock_conn.execute("BEGIN EXCLUSIVE;")
                locked_res = run_wal_checkpoint(
                    db_path=db_path, mode="TRUNCATE", busy_timeout_ms=50
                )
                self.assertIn(locked_res["status"], {"failed", "warning"})
            finally:
                lock_conn.execute("ROLLBACK;")
                lock_conn.close()

            # All checkpoint modes (PASSIVE, FULL, RESTART, TRUNCATE) succeed when idle
            for mode in ("PASSIVE", "FULL", "RESTART", "TRUNCATE"):
                res = run_wal_checkpoint(db_path=db_path, mode=mode)
                self.assertEqual(res["status"], "completed")
                self.assertEqual(res["busy"], 0)
                self.assertEqual(res["mode"], mode)

            # Busy=1 reported accurately as warning when a reader holds an active WAL snapshot
            reader_conn = sqlite3.connect(str(db_path), isolation_level=None)
            try:
                reader_conn.execute("BEGIN;")
                reader_conn.execute("SELECT COUNT(*) FROM alerts;").fetchone()
                # Insert a new row on another connection so WAL has frames past reader snapshot
                AlertRepository(db).save(
                    SecurityAlert(
                        alert_id="ALERT-000003",
                        rule_id="RULE_BEACONING",
                        title="Snapshot blocker",
                        description="WAL frame",
                        severity=AlertSeverity.LOW,
                        source_ip="192.168.1.50",
                        destination_ip="10.0.0.10",
                        timestamp=1020.0,
                    )
                )
                busy_res = run_wal_checkpoint(
                    db_path=db_path, mode="RESTART", busy_timeout_ms=25
                )
                self.assertEqual(busy_res["status"], "warning")
                self.assertEqual(busy_res["busy"], 1)
                self.assertIn("busy=1", busy_res["error"])
            finally:
                reader_conn.execute("ROLLBACK;")
                reader_conn.close()

            # Simulated monitoring-start / checkpoint race leaves DB & connections intact
            from netsentry.storage import maintenance as maint_mod

            orig_check = maint_mod._has_active_monitoring_session
            race_triggered = False

            def _start_session_after_check(conn: sqlite3.Connection) -> bool:
                nonlocal race_triggered
                res = orig_check(conn)
                if not race_triggered:
                    race_triggered = True
                    sess_repo.create_session(
                        "SESS-RACE-1", interface=r"\Device\NPF_Loopback", started_at=1030.0
                    )
                return res

            with patch.object(
                maint_mod, "_has_active_monitoring_session", side_effect=_start_session_after_check
            ):
                race_ckpt = run_wal_checkpoint(db_path=db_path, mode="PASSIVE")
            self.assertIn(race_ckpt["status"], {"completed", "warning"})
            # Subsequent checkpoint now refuses and DB data remains intact
            self.assertEqual(run_wal_checkpoint(db_path=db_path, mode="PASSIVE")["status"], "refused")
            self.assertEqual(len(AlertRepository(db).list_alerts(limit=10)), 3)


class TestM23Cli(unittest.TestCase):
    def test_cli_diagnostics_integrity_checkpoint_and_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            db_path = tmp_dir / "cli.db"
            _seed_db(db_path)

            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc = cli_main.main(["--db-diagnostics", "--db-path", str(db_path), "--format", "json"])
            self.assertEqual(rc, 0)
            diag_json = json.loads(out_buf.getvalue())
            self.assertEqual(diag_json["status"], "healthy")

            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    cli_main.main(["--db-integrity-check", "--db-path", str(db_path)]), 0
                )
                self.assertEqual(
                    cli_main.main(["--db-wal-checkpoint", "--db-path", str(db_path)]), 0
                )

            a_out = tmp_dir / "cli_alerts.csv"
            i_out = tmp_dir / "cli_incidents.json"
            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    cli_main.main(
                        ["--export-alerts", str(a_out), "--export-format", "csv", "--db-path", str(db_path)]
                    ),
                    0,
                )
                self.assertEqual(
                    cli_main.main(
                        ["--export-incidents", str(i_out), "--db-path", str(db_path)]
                    ),
                    0,
                )
            self.assertTrue(a_out.exists())
            self.assertTrue(i_out.exists())

            # Missing DB returns exit code 1
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(
                    cli_main.main(["--db-diagnostics", "--db-path", str(tmp_dir / "nope.db")]),
                    1,
                )
                # --serve cannot combine with --db-* or --export-*
                self.assertEqual(
                    cli_main.main(["--serve", "--db-diagnostics", "--db-path", str(db_path)]),
                    2,
                )
                # --doctor cannot combine with --serve
                self.assertEqual(
                    cli_main.main(["--serve", "--doctor", "--db-path", str(db_path)]),
                    2,
                )

    def test_doctor_readonly_and_config_validation(self) -> None:
        from netsentry.utils.doctor import run_doctor

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            missing_db = tmp_dir / "never_created.db"

            # Missing DB produces WARN (not FAIL) and does NOT create the DB file
            res = run_doctor(db_path=missing_db, repo_root=tmp_dir)
            self.assertTrue(res["read_only"])
            self.assertFalse(missing_db.exists())
            self.assertIn(res["status"], {"pass", "warn"})
            db_chk = next(c for c in res["checks"] if c["name"] == "database")
            self.assertEqual(db_chk["status"], "WARN")
            ml_chk = next(c for c in res["checks"] if c["name"] == "production_ml")
            self.assertIn("disabled by default", ml_chk["detail"].lower())

            # Invalid NETSENTRY_CONSUMER_DRAIN_TIMEOUT produces FAIL and CLI exit code 1
            with patch.dict("os.environ", {"NETSENTRY_CONSUMER_DRAIN_TIMEOUT": "-5"}):
                bad_buf = io.StringIO()
                with redirect_stdout(bad_buf):
                    rc = cli_main.main(
                        ["--doctor", "--db-path", str(missing_db), "--format", "json"]
                    )
                self.assertEqual(rc, 1)
                bad_json = json.loads(bad_buf.getvalue())
                self.assertEqual(bad_json["status"], "fail")
                self.assertFalse(missing_db.exists())

            # Valid seeded DB + CLI --doctor text & json
            seeded_db = tmp_dir / "seeded.db"
            _seed_db(seeded_db)
            ok_buf = io.StringIO()
            with redirect_stdout(ok_buf):
                rc_ok = cli_main.main(
                    ["--doctor", "--db-path", str(seeded_db), "--format", "json"]
                )
            self.assertEqual(rc_ok, 0)
            ok_json = json.loads(ok_buf.getvalue())
            self.assertTrue(ok_json["read_only"])
            self.assertEqual(ok_json["operation"], "doctor")


if __name__ == "__main__":
    unittest.main()
