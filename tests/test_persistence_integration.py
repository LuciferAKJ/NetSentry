"""End-to-end persistence integration tests for NetSentry Stage 7.3."""

from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import MagicMock

from netsentry.dashboard.app import create_app
from netsentry.dashboard.monitoring_controller import MonitoringController
from netsentry.dashboard.serializers import serialize_stored_flow
from netsentry.detection.alert_manager import AlertManager, AlertStatus
from netsentry.detection.rule_engine import RuleEngine
from netsentry.detection.rules import TrafficVolumeRule
from netsentry.features.feature_extractor import FEATURE_NAMES
from netsentry.features.flow_tracker import FlowTracker
from netsentry.features.traffic_analyzer import TrafficAnalyzer
from netsentry.storage import (
    AlertRepository,
    DatabaseError,
    DatabaseManager,
    FlowRepository,
    SessionRepository,
)


class TestPersistenceIntegration(unittest.TestCase):
    """Tests SQLite integration across AlertManager, Controller, and Flask API."""

    IFACE = r"\Device\NPF_{TEST-WIFI}"

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "integration.db"

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def _build_controller(
        self,
        capture_fn=None,
        idle_timeout: float = 60.0,
        max_packets: int = 2,
    ) -> tuple[DatabaseManager, MonitoringController]:
        db = DatabaseManager(db_path=self.db_path)
        db.initialize()
        alert_repo = AlertRepository(db)
        flow_repo = FlowRepository(db)
        session_repo = SessionRepository(db)

        alert_mgr = AlertManager(
            cooldown_seconds=60.0, alert_repository=alert_repo
        )
        engine = RuleEngine(
            rules=[TrafficVolumeRule(max_packets=max_packets, max_bytes=100_000)],
            alert_manager=alert_mgr,
        )
        analyzer = TrafficAnalyzer(idle_timeout=idle_timeout)

        def default_capture(interface, on_metadata, stop_event):
            stop_event.wait(timeout=1.0)

        ctrl = MonitoringController(
            traffic_analyzer=analyzer,
            rule_engine=engine,
            capture_fn=capture_fn or default_capture,
            interface_list_fn=lambda: [self.IFACE],
            authorized_interfaces=[self.IFACE],
            default_interface=self.IFACE,
            db_manager=db,
            alert_repository=alert_repo,
            flow_repository=flow_repo,
            session_repository=session_repo,
        )
        return db, ctrl

    def test_alert_persistence_dedup_and_restart_survival(self) -> None:
        """Alerts persist once (deduplicated) and survive app recreation."""
        _, ctrl1 = self._build_controller(max_packets=2)
        app1 = create_app(controller=ctrl1)
        client1 = app1.test_client()

        # 3 packets: threshold=2 triggers 1 alert, 3rd is cooldown-suppressed
        for idx in range(3):
            ctrl1._on_packet_metadata(
                {
                    "timestamp": 100.0 + idx,
                    "src_ip": "192.168.1.99",
                    "dst_ip": "192.168.1.70",
                    "protocol": "TCP",
                    "src_port": 50000,
                    "dst_port": 80,
                    "length": 60,
                    "tcp_flags": "S",
                }
            )

        resp1 = client1.get("/api/alerts")
        self.assertEqual(resp1.status_code, 200)
        self.assertEqual(resp1.get_json()["data"]["total"], 1)
        first_id = resp1.get_json()["data"]["items"][0]["alert_id"]
        self.assertEqual(first_id, "ALERT-000001")

        # Recreate app/controller on the same DB -> historical alert survives
        # and next alert ID continues at ALERT-000002 without colliding
        _, ctrl2 = self._build_controller(max_packets=2)
        app2 = create_app(controller=ctrl2)
        client2 = app2.test_client()

        hist_resp = client2.get(f"/api/alerts/{first_id}")
        self.assertEqual(hist_resp.status_code, 200)
        self.assertEqual(hist_resp.get_json()["data"]["alert_id"], first_id)

        # Generate a second alert after restart
        for idx in range(2):
            ctrl2._on_packet_metadata(
                {
                    "timestamp": 200.0 + idx,
                    "src_ip": "10.0.0.5",
                    "dst_ip": "192.168.1.70",
                    "protocol": "UDP",
                    "src_port": 40000,
                    "dst_port": 53,
                    "length": 60,
                }
            )
        all_resp = client2.get("/api/alerts?limit=1&offset=0")
        self.assertEqual(all_resp.status_code, 200)
        self.assertEqual(all_resp.get_json()["data"]["total"], 2)
        self.assertEqual(
            all_resp.get_json()["data"]["items"][0]["alert_id"], "ALERT-000002"
        )

    def test_completed_flows_persist_while_active_stay_in_memory(self) -> None:
        """Expired flows persist to SQLite and match frontend API contract."""
        _, ctrl1 = self._build_controller(idle_timeout=5.0, max_packets=100)
        app1 = create_app(controller=ctrl1)
        client1 = app1.test_client()

        # Flow 1 at base_ts, then Flow 2 at base_ts+10 (expires Flow 1!)
        base_ts = time.time() - 10.0
        ctrl1._on_packet_metadata(
            {
                "timestamp": base_ts,
                "src_ip": "192.168.1.70",
                "dst_ip": "8.8.8.8",
                "protocol": "UDP",
                "src_port": 55000,
                "dst_port": 53,
                "length": 80,
            }
        )
        ctrl1._on_packet_metadata(
            {
                "timestamp": base_ts + 10.0,
                "src_ip": "192.168.1.70",
                "dst_ip": "1.1.1.1",
                "protocol": "TCP",
                "src_port": 55001,
                "dst_port": 443,
                "length": 100,
                "tcp_flags": "S",
            }
        )

        # Active should have 1 (TCP), Completed should have 1 (UDP) in SQLite
        active_resp = client1.get("/api/flows/active")
        self.assertEqual(active_resp.get_json()["data"]["total"], 1)
        self.assertEqual(
            active_resp.get_json()["data"]["items"][0]["protocol"], "TCP"
        )

        comp_resp = client1.get("/api/flows/completed?protocol=UDP")
        comp_data = comp_resp.get_json()["data"]
        self.assertEqual(comp_data["total"], 1)
        item = comp_data["items"][0]
        self.assertEqual(item["initiator_ip"], "192.168.1.70")
        self.assertEqual(item["responder_ip"], "8.8.8.8")
        self.assertIn("tcp_flags", item)
        self.assertEqual(tuple(item["features"].keys()), FEATURE_NAMES)

        # Recreate app on same DB: active flows are empty, completed UDP remains
        app2 = create_app(db_path=self.db_path)
        client2 = app2.test_client()
        self.assertEqual(
            client2.get("/api/flows/active").get_json()["data"]["total"], 0
        )
        self.assertEqual(
            client2.get("/api/flows/completed").get_json()["data"]["total"], 1
        )

    def test_session_lifecycle_persistence_and_error_handling(self) -> None:
        """Start/stop, capture error, and failed start persist accurately."""
        def stream_two_packets(interface, on_metadata, stop_event):
            for idx in range(2):
                on_metadata(
                    {
                        "timestamp": 100.0 + idx,
                        "src_ip": "192.168.1.70",
                        "dst_ip": "8.8.8.8",
                        "protocol": "UDP",
                        "src_port": 50000,
                        "dst_port": 53,
                        "length": 64,
                    }
                )
            stop_event.wait(timeout=1.0)

        db, ctrl = self._build_controller(capture_fn=stream_two_packets)
        session_repo = SessionRepository(db)

        # Failed start (bad interface) must not create a session
        with self.assertRaises(ValueError):
            ctrl.start(interface=r"\Device\NPF_{BAD}")
        self.assertEqual(session_repo.list_sessions(), [])

        # Valid start & stop
        start_status = ctrl.start()
        sess_id = start_status["components"]["persistence"]["current_session_id"]
        self.assertIsNotNone(sess_id)

        deadline = time.time() + 1.0
        while ctrl.get_status()["packets_processed"] < 2 and time.time() < deadline:
            time.sleep(0.01)

        ctrl.stop()
        finished = session_repo.get_by_id(sess_id)
        assert finished is not None
        self.assertEqual(finished.status, "stopped")
        self.assertEqual(finished.packets_processed, 2)
        self.assertIsNotNone(finished.ended_at)

        # Capture error marks session as 'error'
        def failing_capture(interface, on_metadata, stop_event):
            raise PermissionError("Admin required")

        _, err_ctrl = self._build_controller(capture_fn=failing_capture)
        err_status = err_ctrl.start()
        err_sess_id = err_status["components"]["persistence"]["current_session_id"]

        deadline = time.time() + 1.0
        while (
            err_ctrl.get_status()["monitoring_state"] == "running"
            and time.time() < deadline
        ):
            time.sleep(0.01)

        err_sess = SessionRepository(db).get_by_id(err_sess_id)
        assert err_sess is not None
        self.assertEqual(err_sess.status, "error")
        self.assertIn("Admin required", err_sess.error_message or "")

    def test_persistence_failures_do_not_crash_capture_and_surface_diagnostics(
        self,
    ) -> None:
        """Alert/flow DB write errors do not crash capture and mark healthy=False."""
        db, ctrl = self._build_controller(idle_timeout=5.0, max_packets=2)
        ctrl.alert_repository.save = MagicMock(
            side_effect=DatabaseError("Simulated alert write failure")
        )
        ctrl.flow_repository.save_many = MagicMock(
            side_effect=DatabaseError("Simulated flow write failure")
        )

        # Should not raise despite DB write failures
        ctrl._on_packet_metadata(
            {
                "timestamp": 100.0,
                "src_ip": "192.168.1.70",
                "dst_ip": "8.8.8.8",
                "protocol": "UDP",
                "src_port": 50000,
                "dst_port": 53,
                "length": 64,
            }
        )
        ctrl._on_packet_metadata(
            {
                "timestamp": 110.0,
                "src_ip": "192.168.1.70",
                "dst_ip": "8.8.8.8",
                "protocol": "UDP",
                "src_port": 50000,
                "dst_port": 53,
                "length": 64,
            }
        )

        diag = ctrl.get_status()["components"]["persistence"]
        self.assertTrue(diag["enabled"])
        self.assertFalse(diag["healthy"])
        self.assertGreaterEqual(diag["error_count"], 2)
        self.assertIsNotNone(diag["last_error"])

    def test_create_app_initializes_db_without_starting_capture(self) -> None:
        """create_app(db_path=...) initializes SQLite and leaves capture stopped."""
        app = create_app(db_path=self.db_path)
        self.assertTrue(self.db_path.is_file())
        client = app.test_client()
        status = client.get("/api/status").get_json()["data"]
        self.assertEqual(status["monitoring_state"], "stopped")
        self.assertTrue(status["components"]["persistence"]["healthy"])

    def test_failed_flow_batch_retained_and_retried_without_duplication(
        self,
    ) -> None:
        """Failed flow batch is preserved in pending buffer and retried safely."""
        db, ctrl = self._build_controller(idle_timeout=5.0, max_packets=100)
        real_save_many = ctrl.flow_repository.save_many
        ctrl.flow_repository.save_many = MagicMock(
            side_effect=DatabaseError("database is locked")
        )

        # Packet 1 at t=100, Packet 2 at t=110 -> Flow 1 expires, save_many fails
        ctrl._on_packet_metadata(
            {
                "timestamp": 100.0,
                "src_ip": "192.168.1.70",
                "dst_ip": "8.8.8.8",
                "protocol": "UDP",
                "src_port": 55000,
                "dst_port": 53,
                "length": 80,
            }
        )
        ctrl._on_packet_metadata(
            {
                "timestamp": 110.0,
                "src_ip": "192.168.1.70",
                "dst_ip": "1.1.1.1",
                "protocol": "TCP",
                "src_port": 55001,
                "dst_port": 443,
                "length": 100,
                "tcp_flags": "S",
            }
        )

        diag_fail = ctrl.get_status()["components"]["persistence"]
        self.assertEqual(diag_fail["pending_flow_count"], 1)
        self.assertEqual(diag_fail["persisted_flow_count"], 0)
        self.assertFalse(diag_fail["healthy"])

        # Restore DB write capability and retry flush -> persists exactly once
        ctrl.flow_repository.save_many = real_save_many
        self.assertTrue(ctrl._flush_completed_flows())
        self.assertTrue(ctrl._flush_completed_flows())

        diag_ok = ctrl.get_status()["components"]["persistence"]
        self.assertEqual(diag_ok["pending_flow_count"], 0)
        self.assertEqual(diag_ok["persisted_flow_count"], 1)

    def test_failed_flow_persistence_during_shutdown_does_not_discard_or_deadlock(
        self,
    ) -> None:
        """DB failure during stop() retains unsaved flows and finishes cleanly."""
        _, ctrl = self._build_controller(idle_timeout=5.0, max_packets=100)
        ctrl.start()
        ctrl._on_packet_metadata(
            {
                "timestamp": 100.0,
                "src_ip": "192.168.1.70",
                "dst_ip": "8.8.8.8",
                "protocol": "UDP",
                "src_port": 55000,
                "dst_port": 53,
                "length": 80,
            }
        )
        ctrl._on_packet_metadata(
            {
                "timestamp": 110.0,
                "src_ip": "192.168.1.70",
                "dst_ip": "1.1.1.1",
                "protocol": "TCP",
                "src_port": 55001,
                "dst_port": 443,
                "length": 100,
                "tcp_flags": "S",
            }
        )
        # Clear pending and simulate failure right on stop()
        ctrl.flow_repository.save_many = MagicMock(
            side_effect=DatabaseError("Disk I/O error on shutdown")
        )
        ctrl._on_packet_metadata(
            {
                "timestamp": 120.0,
                "src_ip": "192.168.1.70",
                "dst_ip": "9.9.9.9",
                "protocol": "UDP",
                "src_port": 55002,
                "dst_port": 53,
                "length": 80,
            }
        )

        status = ctrl.stop()
        self.assertEqual(status["monitoring_state"], "stopped")
        self.assertFalse(status["capture_thread_alive"])
        self.assertEqual(status["components"]["persistence"]["pending_flow_count"], 1)
        self.assertFalse(status["components"]["persistence"]["healthy"])

    def test_alert_status_update_failure_keeps_memory_and_db_consistent(
        self,
    ) -> None:
        """Failed DB update_status leaves in-memory alert status unchanged."""
        _, ctrl = self._build_controller(max_packets=1)
        ctrl._on_packet_metadata(
            {
                "timestamp": 100.0,
                "src_ip": "192.168.1.99",
                "dst_ip": "192.168.1.70",
                "protocol": "UDP",
                "src_port": 50000,
                "dst_port": 53,
                "length": 64,
            }
        )
        alert_mgr = ctrl.rule_engine.alert_manager
        alert_id = alert_mgr.get_alerts()[0].alert_id
        ctrl.alert_repository.update_status = MagicMock(
            side_effect=DatabaseError("Simulated status write failure")
        )

        self.assertFalse(alert_mgr.acknowledge_alert(alert_id))
        self.assertEqual(alert_mgr.get_alert(alert_id).status, AlertStatus.OPEN)
        self.assertFalse(ctrl.get_status()["components"]["persistence"]["healthy"])

    def test_session_create_and_stop_failures_and_app_isolation(self) -> None:
        """Session DB failures are handled safely and separate apps stay isolated."""
        _, ctrl = self._build_controller()
        app = create_app(controller=ctrl)
        client = app.test_client()

        ctrl.session_repository.create_session = MagicMock(
            side_effect=DatabaseError("Sensitive internal SQLite detail")
        )
        resp = client.post("/api/monitoring/start", json={"interface": self.IFACE})
        self.assertEqual(resp.status_code, 500)
        body = resp.get_json()
        self.assertFalse(body["success"])
        self.assertNotIn("Sensitive internal", body["error"]["message"])
        self.assertEqual(ctrl.get_status()["monitoring_state"], "stopped")
        self.assertFalse(ctrl.get_status()["capture_thread_alive"])

        # Separate app instances on different DB files do not share state
        db_b = Path(self.tmpdir.name) / "other.db"
        app_b = create_app(db_path=db_b)
        self.assertEqual(
            app_b.test_client().get("/api/alerts").get_json()["data"]["total"], 0
        )


if __name__ == "__main__":
    unittest.main()
