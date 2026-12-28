"""Unit tests for netsentry.dashboard.monitoring_controller."""

import threading
import time
import unittest

from netsentry.dashboard.monitoring_controller import (
    MonitoringConflictError,
    MonitoringController,
)
from netsentry.detection.rule_engine import RuleEngine
from netsentry.detection.rules import TrafficVolumeRule
from netsentry.ml.ml_detector import MLDetector


class TestMonitoringController(unittest.TestCase):
    """Tests background capture thread lifecycle, conflicts, and error isolation."""

    IFACE = r"\Device\NPF_{TEST-WIFI}"

    def test_start_stop_and_thread_cleanup(self) -> None:
        """Start spawns a worker thread, processes metadata, and stop joins it."""
        def fake_capture(interface, on_metadata, stop_event):
            on_metadata(
                {
                    "timestamp": 100.0,
                    "src_ip": "192.168.1.70",
                    "dst_ip": "8.8.8.8",
                    "protocol": "UDP",
                    "src_port": 55000,
                    "dst_port": 53,
                    "length": 64,
                }
            )
            stop_event.wait(timeout=2.0)

        ctrl = MonitoringController(
            capture_fn=fake_capture,
            interface_list_fn=lambda: [self.IFACE],
            default_interface=self.IFACE,
        )

        status_started = ctrl.start()
        self.assertEqual(status_started["monitoring_state"], "running")
        self.assertEqual(status_started["capture_interface"], self.IFACE)

        # Wait briefly for fake_capture to push the synthetic packet
        deadline = time.time() + 1.0
        while ctrl.get_status()["packets_processed"] < 1 and time.time() < deadline:
            time.sleep(0.01)

        status_stopped = ctrl.stop()
        self.assertEqual(status_stopped["monitoring_state"], "stopped")
        self.assertFalse(status_stopped["capture_thread_alive"])
        self.assertEqual(status_stopped["packets_processed"], 1)

    def test_duplicate_start_and_inactive_stop_raise_conflict(self) -> None:
        """Duplicate start and stop-when-inactive raise MonitoringConflictError."""
        gate = threading.Event()

        def blocking_capture(interface, on_metadata, stop_event):
            stop_event.wait(timeout=2.0)
            gate.set()

        ctrl = MonitoringController(
            capture_fn=blocking_capture,
            interface_list_fn=lambda: [self.IFACE],
            default_interface=self.IFACE,
        )

        with self.assertRaises(MonitoringConflictError):
            ctrl.stop()

        ctrl.start()
        try:
            with self.assertRaises(MonitoringConflictError):
                ctrl.start()
        finally:
            ctrl.stop()
            gate.wait(timeout=1.0)

    def test_capture_exception_sets_error_state_without_crashing(self) -> None:
        """Capture exceptions transition state to 'error' safely."""
        def failing_capture(interface, on_metadata, stop_event):
            raise PermissionError("Administrator privileges required.")

        ctrl = MonitoringController(
            capture_fn=failing_capture,
            interface_list_fn=lambda: [self.IFACE],
            default_interface=self.IFACE,
        )
        ctrl.start()
        deadline = time.time() + 1.0
        while (
            ctrl.get_status()["monitoring_state"] == "running"
            and time.time() < deadline
        ):
            time.sleep(0.01)

        status = ctrl.get_status()
        self.assertEqual(status["monitoring_state"], "error")
        self.assertIn("Administrator", status["last_error"] or "")

    def test_unavailable_ml_does_not_disable_rule_monitoring(self) -> None:
        """Rule-based alerts still trigger when MLDetector has no model loaded."""
        missing_ml = MLDetector(bundle_path="missing_model.joblib")
        engine = RuleEngine(
            rules=[TrafficVolumeRule(max_packets=2, max_bytes=100_000)],
            ml_detector=missing_ml,
        )

        def burst_capture(interface, on_metadata, stop_event):
            for idx in range(2):
                on_metadata(
                    {
                        "timestamp": 200.0 + idx,
                        "src_ip": "192.168.1.70",
                        "dst_ip": "1.1.1.1",
                        "protocol": "UDP",
                        "src_port": 50000,
                        "dst_port": 53,
                        "length": 64,
                    }
                )
            stop_event.wait(timeout=0.5)

        ctrl = MonitoringController(
            rule_engine=engine,
            capture_fn=burst_capture,
            interface_list_fn=lambda: [self.IFACE],
            default_interface=self.IFACE,
        )
        ctrl.start()
        deadline = time.time() + 1.0
        while ctrl.get_status()["packets_processed"] < 2 and time.time() < deadline:
            time.sleep(0.01)
        ctrl.stop()

        status = ctrl.get_status()
        self.assertFalse(status["components"]["ml_detector"]["available"])
        self.assertTrue(status["components"]["rule_engine"])
        alerts = ctrl.get_alerts()
        self.assertEqual(alerts["total"], 1)
        self.assertEqual(alerts["items"][0]["rule_id"], "RULE_TRAFFIC_VOLUME")

    def test_start_releases_lock_during_interface_discovery_and_prevents_duplicate_start(self) -> None:
        """Health/status remain responsive with state='starting' while start() is blocked."""
        from netsentry.dashboard.app import create_app

        entered_iface_fn = threading.Event()
        release_iface_fn = threading.Event()

        def slow_interfaces() -> list[str]:
            entered_iface_fn.set()
            release_iface_fn.wait(timeout=5.0)
            return [self.IFACE]

        def idle_capture(interface, on_metadata, stop_event):
            stop_event.wait(timeout=2.0)

        ctrl = MonitoringController(
            capture_fn=idle_capture,
            interface_list_fn=slow_interfaces,
            default_interface=self.IFACE,
        )
        app = create_app(controller=ctrl)
        client = app.test_client()

        start_results: list[dict] = []

        def _do_start() -> None:
            t0 = time.monotonic()
            resp = client.post("/api/monitoring/start", json={"interface": self.IFACE})
            start_results.append(
                {
                    "status_code": resp.status_code,
                    "json": resp.get_json(),
                    "duration_ms": (time.monotonic() - t0) * 1000.0,
                }
            )

        t_start = threading.Thread(target=_do_start)
        t_start.start()
        self.assertTrue(entered_iface_fn.wait(timeout=2.0))

        # /api/health and /api/status must return quickly while start() is blocked
        t_h0 = time.monotonic()
        health_resp = client.get("/api/health")
        health_ms = (time.monotonic() - t_h0) * 1000.0
        self.assertEqual(health_resp.status_code, 200)
        self.assertLess(health_ms, 500.0)

        t_s0 = time.monotonic()
        status_resp = client.get("/api/status")
        status_ms = (time.monotonic() - t_s0) * 1000.0
        self.assertEqual(status_resp.status_code, 200)
        self.assertLess(status_ms, 500.0)
        self.assertEqual(status_resp.get_json()["data"]["monitoring_state"], "starting")

        # Duplicate start while starting must return 409 conflict without creating duplicate threads
        dup_resp = client.post("/api/monitoring/start", json={"interface": self.IFACE})
        self.assertEqual(dup_resp.status_code, 409)

        release_iface_fn.set()
        t_start.join(timeout=3.0)
        self.assertEqual(len(start_results), 1)
        self.assertEqual(start_results[0]["status_code"], 200)
        self.assertEqual(start_results[0]["json"]["data"]["monitoring_state"], "running")

        stop_resp = client.post("/api/monitoring/stop")
        self.assertEqual(stop_resp.status_code, 200)
        stop_data = stop_resp.get_json()["data"]
        self.assertEqual(stop_data["monitoring_state"], "stopped")
        self.assertFalse(stop_data["capture_thread_alive"])
        self.assertFalse(stop_data["capture_processing"]["consumer_running"])

    def test_start_failure_and_delayed_queue_pressure_leave_no_leaked_threads(self) -> None:
        """Startup failure restores clean state; delayed start preserves queue telemetry & stop()."""
        ctrl_fail = MonitoringController(
            capture_fn=lambda **kwargs: None,
            interface_list_fn=lambda: [self.IFACE],
            default_interface=self.IFACE,
        )
        with self.assertRaises(ValueError):
            ctrl_fail.start(interface="\\Device\\NPF_MISSING")
        st_fail = ctrl_fail.get_status()
        self.assertEqual(st_fail["monitoring_state"], "stopped")
        self.assertFalse(st_fail["capture_thread_alive"])
        self.assertFalse(st_fail["capture_processing"]["consumer_running"])

        gate = threading.Event()

        def burst_with_pressure(interface, on_metadata, stop_event):
            gate.wait(timeout=0.5)
            for idx in range(10):
                on_metadata(
                    {
                        "timestamp": 300.0 + idx,
                        "src_ip": "192.168.1.80",
                        "dst_ip": "1.1.1.1",
                        "protocol": "TCP",
                        "src_port": 51000 + idx,
                        "dst_port": 443,
                        "length": 128,
                        "tcp_flags": ["SYN"],
                    }
                )
            stop_event.wait(timeout=2.0)

        ctrl_q = MonitoringController(
            capture_fn=burst_with_pressure,
            interface_list_fn=lambda: [self.IFACE],
            default_interface=self.IFACE,
            queue_capacity=4,
        )
        ctrl_q.start()
        gate.set()
        deadline = time.time() + 2.0
        while ctrl_q.get_status()["capture_processing"]["packets_received"] < 10 and time.time() < deadline:
            time.sleep(0.01)
        st_mid = ctrl_q.get_status()
        self.assertGreaterEqual(st_mid["capture_processing"]["queue_high_watermark"], 1)
        self.assertEqual(st_mid["capture_processing"]["packets_received"], 10)

        st_end = ctrl_q.stop()
        self.assertEqual(st_end["monitoring_state"], "stopped")
        self.assertFalse(st_end["capture_thread_alive"])
        self.assertFalse(st_end["capture_processing"]["consumer_running"])


if __name__ == "__main__":
    unittest.main()
