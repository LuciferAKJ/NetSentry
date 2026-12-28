"""Tests for Stage 9.2 bounded capture queue and backpressure telemetry."""

from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from netsentry.dashboard.app import create_app
from netsentry.dashboard.monitoring_controller import MonitoringController
from netsentry.detection.alert_manager import AlertManager
from netsentry.detection.rule_engine import RuleEngine
from netsentry.detection.rules import TrafficVolumeRule
from netsentry.storage import (
    AlertRepository,
    DatabaseManager,
    FlowRepository,
    SessionRepository,
)


def _sample_meta(idx: int = 0) -> dict:
    return {
        "timestamp": 1700000000.0 + idx * 0.1,
        "src_ip": "192.168.1.70",
        "dst_ip": "93.184.216.34",
        "protocol": "TCP",
        "src_port": 50000 + idx,
        "dst_port": 443,
        "length": 120,
        "tcp_flags": "S",
    }


class TestBoundedCaptureQueue(unittest.TestCase):
    """Tests bounded producer-consumer queue, backpressure, shutdown, and API."""

    IFACE = r"\Device\NPF_{TEST-WIFI}"

    def test_invalid_queue_capacity_or_drain_timeout_rejected(self) -> None:
        """Invalid queue_capacity or drain_timeout raises ValueError."""
        for bad_cap in (0, -1, True, "10"):
            with self.assertRaises(ValueError):
                MonitoringController(queue_capacity=bad_cap)  # type: ignore[arg-type]
        for bad_timeout in (0, 0.0, -0.1, True, False, "10", float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                MonitoringController(drain_timeout=bad_timeout)  # type: ignore[arg-type]

    def test_valid_metadata_enqueued_processed_and_callback_does_not_analyze_or_write_db(
        self,
    ) -> None:
        """Capture callback only enqueues metadata dicts without running analysis or DB I/O."""
        ctrl = MonitoringController(
            interface_list_fn=lambda: [self.IFACE],
            default_interface=self.IFACE,
            queue_capacity=8,
        )
        with (
            patch.object(ctrl.traffic_analyzer, "process_packet") as mock_ta,
            patch.object(ctrl.rule_engine, "process_packet") as mock_re,
        ):
            ctrl._enqueue_packet_metadata(_sample_meta(0))
            ctrl._enqueue_packet_metadata("not-a-dict")  # type: ignore[arg-type]
            mock_ta.assert_not_called()
            mock_re.assert_not_called()

        status = ctrl.get_status()["capture_processing"]
        self.assertEqual(status["packets_received"], 1)
        self.assertEqual(status["packets_enqueued"], 1)
        self.assertEqual(status["queue_depth"], 1)
        self.assertEqual(status["queue_capacity"], 8)
        self.assertEqual(status["queue_high_watermark"], 1)
        self.assertEqual(status["packets_dropped_queue_full"], 0)
        self.assertIsInstance(ctrl._metadata_queue.get_nowait(), dict)

    def test_queue_capacity_enforced_and_overflow_increments_drop_counter(self) -> None:
        """Overflow drops increment packets_dropped_queue_full and preserve watermark."""
        ctrl = MonitoringController(
            interface_list_fn=lambda: [self.IFACE],
            default_interface=self.IFACE,
            queue_capacity=3,
        )
        for idx in range(5):
            ctrl._enqueue_packet_metadata(_sample_meta(idx))

        cp = ctrl.get_status()["capture_processing"]
        self.assertEqual(cp["packets_received"], 5)
        self.assertEqual(cp["packets_enqueued"], 3)
        self.assertEqual(cp["packets_dropped_queue_full"], 2)
        self.assertEqual(cp["queue_depth"], 3)
        self.assertEqual(cp["queue_high_watermark"], 3)
        self.assertAlmostEqual(cp["enqueue_ratio"], 0.6, places=4)
        self.assertAlmostEqual(cp["drop_ratio"], 0.4, places=4)

    def test_consumer_drains_queue_cleanly_on_stop_and_persists_alerts_and_flows(
        self,
    ) -> None:
        """stop() drains queued metadata, persists alerts/flows, and allows restart."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db = DatabaseManager(Path(tmpdir) / "queue_test.db")
            db.initialize()
            alert_repo = AlertRepository(db)
            flow_repo = FlowRepository(db)
            session_repo = SessionRepository(db)

            engine = RuleEngine(
                rules=[TrafficVolumeRule(max_packets=3, max_bytes=100_000)],
                alert_manager=AlertManager(alert_repository=alert_repo),
            )
            enqueued_all = threading.Event()

            def burst_capture(interface, on_metadata, stop_event):
                for idx in range(4):
                    on_metadata(_sample_meta(idx))
                enqueued_all.set()
                stop_event.wait(timeout=2.0)

            ctrl = MonitoringController(
                rule_engine=engine,
                capture_fn=burst_capture,
                interface_list_fn=lambda: [self.IFACE],
                default_interface=self.IFACE,
                db_manager=db,
                alert_repository=alert_repo,
                flow_repository=flow_repo,
                session_repository=session_repo,
                queue_capacity=16,
            )

            ctrl.start()
            self.assertTrue(enqueued_all.wait(timeout=2.0))
            stopped_status = ctrl.stop()

            self.assertEqual(stopped_status["monitoring_state"], "stopped")
            cp = stopped_status["capture_processing"]
            self.assertFalse(cp["consumer_running"])
            self.assertEqual(cp["packets_received"], 4)
            self.assertEqual(cp["packets_enqueued"], 4)
            self.assertEqual(cp["packets_processed"], 4)
            self.assertEqual(cp["packets_dropped_queue_full"], 0)
            self.assertEqual(cp["packets_discarded_shutdown"], 0)
            self.assertEqual(cp["queue_depth"], 0)
            self.assertGreaterEqual(alert_repo.count_alerts(), 1)

            # Repeated stop raises conflict; restart works cleanly
            with self.assertRaises(Exception):
                ctrl.stop()

            enqueued_all.clear()
            ctrl.start()
            self.assertTrue(enqueued_all.wait(timeout=2.0))
            restarted_status = ctrl.stop()
            self.assertEqual(restarted_status["monitoring_state"], "stopped")
            self.assertEqual(
                restarted_status["capture_processing"]["packets_processed"], 4
            )

    def test_consumer_exception_does_not_kill_worker(self) -> None:
        """An exception processing one item increments processing_errors and continues."""
        processed_gate = threading.Event()
        call_count = 0

        def fake_capture(interface, on_metadata, stop_event):
            on_metadata(_sample_meta(0))
            on_metadata(_sample_meta(1))
            stop_event.wait(timeout=2.0)

        ctrl = MonitoringController(
            capture_fn=fake_capture,
            interface_list_fn=lambda: [self.IFACE],
            default_interface=self.IFACE,
            queue_capacity=8,
        )
        orig_process = ctrl.traffic_analyzer.process_packet

        def flaky_process(meta, current_time=None):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                raise RuntimeError("Simulated consumer error")
            res = orig_process(meta, current_time=current_time)
            processed_gate.set()
            return res

        with patch.object(
            ctrl.traffic_analyzer, "process_packet", side_effect=flaky_process
        ):
            ctrl.start()
            self.assertTrue(processed_gate.wait(timeout=2.0))
            status = ctrl.stop()

        cp = status["capture_processing"]
        self.assertEqual(status["monitoring_state"], "stopped")
        self.assertEqual(cp["processing_errors"], 1)
        self.assertEqual(cp["packets_processed"], 1)

    def test_forced_shutdown_accounts_for_discarded_records(self) -> None:
        """If consumer cannot drain within drain_timeout, discarded items are counted."""
        worker_entered = threading.Event()
        release_worker = threading.Event()

        def fake_capture(interface, on_metadata, stop_event):
            for idx in range(4):
                on_metadata(_sample_meta(idx))
            stop_event.wait(timeout=2.0)

        ctrl = MonitoringController(
            capture_fn=fake_capture,
            interface_list_fn=lambda: [self.IFACE],
            default_interface=self.IFACE,
            queue_capacity=10,
            drain_timeout=0.05,
        )

        def blocking_process(meta, current_time=None):
            worker_entered.set()
            release_worker.wait(timeout=2.0)
            return None

        with patch.object(
            ctrl.traffic_analyzer, "process_packet", side_effect=blocking_process
        ):
            ctrl.start()
            self.assertTrue(worker_entered.wait(timeout=2.0))
            status = ctrl.stop(drain_timeout=0.05)
            release_worker.set()

        cp = status["capture_processing"]
        self.assertEqual(status["monitoring_state"], "error")
        self.assertGreater(cp["packets_discarded_shutdown"], 0)
        self.assertEqual(
            cp["packets_processed"] + cp["packets_discarded_shutdown"],
            cp["packets_enqueued"] - 1 if cp["packets_processed"] == 0 else cp["packets_enqueued"],
        )

    def test_partial_worker_startup_failure_cleans_up_consumer_and_session(self) -> None:
        """If capture thread fails to start, consumer is stopped and DB session finalized."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db = DatabaseManager(Path(tmpdir) / "startup_fail.db")
            db.initialize()
            session_repo = SessionRepository(db)

            ctrl = MonitoringController(
                interface_list_fn=lambda: [self.IFACE],
                default_interface=self.IFACE,
                session_repository=session_repo,
            )

            with patch(
                "netsentry.dashboard.monitoring_controller.threading.Thread.start",
                side_effect=[None, RuntimeError("Thread creation failed")],
            ):
                with self.assertRaises(RuntimeError):
                    ctrl.start()

            status = ctrl.get_status()
            self.assertEqual(status["monitoring_state"], "error")
            self.assertFalse(status["capture_processing"]["consumer_running"])
            sessions = session_repo.list_sessions()
            self.assertEqual(len(sessions), 1)
            self.assertEqual(sessions[0].status, "error")

    def test_api_status_exposes_capture_processing_diagnostics(self) -> None:
        """GET /api/status returns capture_processing object with all expected keys."""
        ctrl = MonitoringController(
            interface_list_fn=lambda: [self.IFACE],
            default_interface=self.IFACE,
            queue_capacity=256,
        )
        app = create_app(controller=ctrl)
        resp = app.test_client().get("/api/status")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()["data"]
        self.assertIn("capture_processing", data)
        cp = data["capture_processing"]
        for key in (
            "packets_received",
            "packets_enqueued",
            "packets_processed",
            "packets_dropped_queue_full",
            "packets_discarded_shutdown",
            "queue_depth",
            "queue_capacity",
            "queue_high_watermark",
            "processing_errors",
            "consumer_running",
            "enqueue_ratio",
            "drop_ratio",
        ):
            self.assertIn(key, cp)
        self.assertEqual(cp["queue_capacity"], 256)
        self.assertFalse(cp["consumer_running"])

    def test_progress_aware_drain_completes_active_backlog_without_discard(self) -> None:
        """Consumer actively draining beyond base drain_timeout finishes cleanly."""
        import time

        enqueued_all = threading.Event()
        packet_count = 35

        def burst_capture(interface, on_metadata, stop_event):
            for idx in range(packet_count):
                on_metadata(_sample_meta(idx))
            enqueued_all.set()
            stop_event.wait(timeout=2.0)

        ctrl = MonitoringController(
            capture_fn=burst_capture,
            interface_list_fn=lambda: [self.IFACE],
            default_interface=self.IFACE,
            queue_capacity=64,
            drain_timeout=1.0,
        )
        orig_process = ctrl.traffic_analyzer.process_packet

        def paced_process(meta, current_time=None):
            time.sleep(0.04)
            return orig_process(meta, current_time=current_time)

        with patch.object(
            ctrl.traffic_analyzer, "process_packet", side_effect=paced_process
        ):
            ctrl.start()
            self.assertTrue(enqueued_all.wait(timeout=2.0))
            status = ctrl.stop(drain_timeout=1.0)

        self.assertEqual(status["monitoring_state"], "stopped")
        self.assertIsNone(status["last_error"])
        cp = status["capture_processing"]
        self.assertEqual(cp["packets_received"], packet_count)
        self.assertEqual(cp["packets_enqueued"], packet_count)
        self.assertEqual(cp["packets_processed"], packet_count)
        self.assertEqual(cp["packets_discarded_shutdown"], 0)
        self.assertEqual(cp["queue_depth"], 0)
        self.assertFalse(cp["consumer_running"])

    def test_large_burst_drains_and_persists_final_session_metrics(self) -> None:
        """A 500-packet burst drains cleanly with SQLite persistence and zero discards."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db = DatabaseManager(Path(tmpdir) / "burst_test.db")
            db.initialize()
            alert_repo = AlertRepository(db)
            flow_repo = FlowRepository(db)
            session_repo = SessionRepository(db)
            enqueued_all = threading.Event()
            packet_count = 500

            def burst_capture(interface, on_metadata, stop_event):
                for idx in range(packet_count):
                    on_metadata(_sample_meta(idx))
                enqueued_all.set()
                stop_event.wait(timeout=2.0)

            engine = RuleEngine(
                rules=[TrafficVolumeRule(max_packets=10_000, max_bytes=10_000_000)],
                alert_manager=AlertManager(alert_repository=alert_repo),
            )
            ctrl = MonitoringController(
                rule_engine=engine,
                capture_fn=burst_capture,
                interface_list_fn=lambda: [self.IFACE],
                default_interface=self.IFACE,
                db_manager=db,
                alert_repository=alert_repo,
                flow_repository=flow_repo,
                session_repository=session_repo,
                queue_capacity=1024,
            )

            ctrl.start()
            self.assertTrue(enqueued_all.wait(timeout=2.0))
            status = ctrl.stop()

            self.assertEqual(status["monitoring_state"], "stopped")
            self.assertIsNone(status["last_error"])
            cp = status["capture_processing"]
            self.assertEqual(cp["packets_processed"], packet_count)
            self.assertEqual(cp["packets_discarded_shutdown"], 0)
            self.assertEqual(cp["queue_depth"], 0)
            sessions = session_repo.list_sessions()
            self.assertEqual(len(sessions), 1)
            self.assertEqual(sessions[0].status, "stopped")
            self.assertEqual(sessions[0].packets_processed, packet_count)

    def test_empty_queue_normal_shutdown_and_repeated_stop_conflict(self) -> None:
        """Normal shutdown with empty queue leaves 0 discards and repeated stop raises conflict."""
        from netsentry.dashboard.monitoring_controller import MonitoringConflictError

        started = threading.Event()

        def idle_capture(interface, on_metadata, stop_event):
            started.set()
            stop_event.wait(timeout=2.0)

        ctrl = MonitoringController(
            capture_fn=idle_capture,
            interface_list_fn=lambda: [self.IFACE],
            default_interface=self.IFACE,
            queue_capacity=16,
        )
        ctrl.start()
        self.assertTrue(started.wait(timeout=2.0))
        status = ctrl.stop()
        cp = status["capture_processing"]
        self.assertEqual(status["monitoring_state"], "stopped")
        self.assertEqual(cp["packets_received"], 0)
        self.assertEqual(cp["packets_enqueued"], 0)
        self.assertEqual(cp["packets_processed"], 0)
        self.assertEqual(cp["packets_discarded_shutdown"], 0)
        self.assertEqual(cp["queue_depth"], 0)

        with self.assertRaises(MonitoringConflictError):
            ctrl.stop()

    def test_orphaned_queue_items_accounted_when_consumer_already_exited(self) -> None:
        """If consumer is not alive with items still queued, drain accounts discards and fails."""
        ctrl = MonitoringController(
            interface_list_fn=lambda: [self.IFACE],
            default_interface=self.IFACE,
            queue_capacity=8,
        )
        for idx in range(3):
            ctrl._enqueue_packet_metadata(_sample_meta(idx))

        drained = ctrl._drain_or_discard_consumer(consumer=None, timeout=0.1)
        self.assertFalse(drained)
        cp = ctrl.get_status()["capture_processing"]
        self.assertEqual(cp["packets_discarded_shutdown"], 3)
        self.assertEqual(cp["queue_depth"], 0)

    def test_recorder_finalizes_only_after_queued_packets_drain(self) -> None:
        """Metadata recorder stop() is called only after all queued records are processed."""
        events: list[str] = []
        enqueued = threading.Event()

        class TrackingRecorder:
            def start(self, session_id: str) -> None:
                events.append(f"start:{session_id}")

            def record_event(self, event: dict) -> None:
                events.append(f"rec:{event['src_port']}")

            def stop(self, drain_timeout=None) -> None:
                events.append("stop_recorder")

            def get_status(self) -> dict:
                return {"enabled": True, "state": "completed"}

        def two_pkt_capture(interface, on_metadata, stop_event):
            on_metadata(_sample_meta(10))
            on_metadata(_sample_meta(11))
            enqueued.set()
            stop_event.wait(timeout=2.0)

        ctrl = MonitoringController(
            capture_fn=two_pkt_capture,
            interface_list_fn=lambda: [self.IFACE],
            default_interface=self.IFACE,
            metadata_recorder=TrackingRecorder(),  # type: ignore[arg-type]
        )
        ctrl.start()
        self.assertTrue(enqueued.wait(timeout=2.0))
        status = ctrl.stop()
        self.assertEqual(status["monitoring_state"], "stopped")
        self.assertEqual(status["capture_processing"]["packets_discarded_shutdown"], 0)
        self.assertFalse(status["capture_processing"]["consumer_drain_timed_out"])
        self.assertEqual(events[1:], ["rec:50010", "rec:50011", "stop_recorder"])

    def test_drain_timeout_env_config_and_stop_validation(self) -> None:
        """NETSENTRY_CONSUMER_DRAIN_TIMEOUT configures default and rejects invalid values."""
        from netsentry.dashboard.monitoring_controller import (
            CONSUMER_DRAIN_TIMEOUT_ENV,
            DEFAULT_DRAIN_TIMEOUT_SECONDS,
            MonitoringConflictError,
            resolve_drain_timeout_from_env,
        )

        self.assertEqual(resolve_drain_timeout_from_env({}), DEFAULT_DRAIN_TIMEOUT_SECONDS)
        self.assertEqual(
            resolve_drain_timeout_from_env({CONSUMER_DRAIN_TIMEOUT_ENV: "42.5"}),
            42.5,
        )
        for bad_env in ("0", "-1", "abc", "nan", "inf", "true"):
            with self.assertRaises(ValueError):
                resolve_drain_timeout_from_env({CONSUMER_DRAIN_TIMEOUT_ENV: bad_env})

        with patch.dict("os.environ", {CONSUMER_DRAIN_TIMEOUT_ENV: "30.0"}):
            ctrl = MonitoringController(
                interface_list_fn=lambda: [self.IFACE],
                default_interface=self.IFACE,
            )
            self.assertEqual(ctrl.drain_timeout, 30.0)
            self.assertEqual(
                ctrl.get_status()["capture_processing"]["drain_timeout_seconds"], 30.0
            )

        # Invalid stop(drain_timeout=...) rejected cleanly
        ctrl2 = MonitoringController(
            capture_fn=lambda interface, on_metadata, stop_event: stop_event.wait(timeout=2.0),
            interface_list_fn=lambda: [self.IFACE],
            default_interface=self.IFACE,
        )
        ctrl2.start()
        for bad_stop_timeout in (0, -0.5, True, "5", float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                ctrl2.stop(drain_timeout=bad_stop_timeout)  # type: ignore[arg-type]
        stopped = ctrl2.stop(drain_timeout=1.0)
        self.assertEqual(stopped["monitoring_state"], "stopped")
        with self.assertRaises(MonitoringConflictError):
            ctrl2.stop()

    def test_consumer_drain_timeout_sets_flag_and_discards_remaining(self) -> None:
        """Slow consumer exceeding drain_timeout reports consumer_drain_timed_out=True."""
        release_consumer = threading.Event()
        entered_consumer = threading.Event()

        ctrl = MonitoringController(
            capture_fn=lambda interface, on_metadata, stop_event: (
                on_metadata(_sample_meta(1)),
                on_metadata(_sample_meta(2)),
                on_metadata(_sample_meta(3)),
                stop_event.wait(timeout=2.0),
            ),
            interface_list_fn=lambda: [self.IFACE],
            default_interface=self.IFACE,
            drain_timeout=0.05,
        )

        def slow_process(_meta):
            entered_consumer.set()
            release_consumer.wait(timeout=2.0)

        with patch.object(ctrl.traffic_analyzer, "process_packet", side_effect=slow_process):
            ctrl.start()
            self.assertTrue(entered_consumer.wait(timeout=2.0))
            status = ctrl.stop()
            release_consumer.set()

        if ctrl._consumer_thread is not None:
            ctrl._consumer_thread.join(timeout=2.0)

        cp = status["capture_processing"]
        self.assertEqual(status["monitoring_state"], "error")
        self.assertTrue(cp["consumer_drain_timed_out"])
        self.assertEqual(cp["packets_discarded_shutdown"], 2)
        self.assertEqual(cp["queue_depth"], 0)
        cp_after = ctrl.get_status()["capture_processing"]
        self.assertEqual(
            cp_after["packets_processed"] + cp_after["packets_discarded_shutdown"],
            cp_after["packets_enqueued"],
        )

    def test_create_app_drain_timeout_precedence_and_validation(self) -> None:
        """create_app() enforces explicit config > env var > 15s default and rejects invalid."""
        import tempfile
        from netsentry.dashboard.app import create_app
        from netsentry.dashboard.monitoring_controller import (
            CONSUMER_DRAIN_TIMEOUT_ENV,
            DEFAULT_DRAIN_TIMEOUT_SECONDS,
        )

        with tempfile.TemporaryDirectory() as tmp:
            db_path = f"{tmp}/precedence.db"
            # 1. Default (no config, no env)
            with patch.dict("os.environ", {CONSUMER_DRAIN_TIMEOUT_ENV: ""}):
                app1 = create_app(config={"TESTING": True, "DB_PATH": db_path})
                ctrl1 = app1.extensions["monitoring_controller"]
                self.assertEqual(ctrl1.drain_timeout, DEFAULT_DRAIN_TIMEOUT_SECONDS)

            # 2. Env var overrides default
            with patch.dict("os.environ", {CONSUMER_DRAIN_TIMEOUT_ENV: "33.0"}):
                app2 = create_app(config={"TESTING": True, "DB_PATH": db_path})
                ctrl2 = app2.extensions["monitoring_controller"]
                self.assertEqual(ctrl2.drain_timeout, 33.0)

                # 3. Explicit Flask config overrides env var
                app3 = create_app(
                    config={
                        "TESTING": True,
                        "DB_PATH": db_path,
                        "CONSUMER_DRAIN_TIMEOUT": 22.5,
                    }
                )
                ctrl3 = app3.extensions["monitoring_controller"]
                self.assertEqual(ctrl3.drain_timeout, 22.5)
                self.assertEqual(
                    ctrl3.get_status()["capture_processing"]["drain_timeout_seconds"],
                    22.5,
                )

                # 4. Invalid explicit config fails clearly even when env is valid
                for bad_cfg in (0, -2.0, True, "bad", float("nan"), float("inf")):
                    with self.assertRaises(ValueError):
                        create_app(
                            config={
                                "TESTING": True,
                                "DB_PATH": db_path,
                                "CONSUMER_DRAIN_TIMEOUT": bad_cfg,
                            }
                        )

            # 5. Invalid env var fails clearly when explicit config is omitted
            for bad_env in ("0", "-1", "abc", "nan", "inf"):
                with patch.dict("os.environ", {CONSUMER_DRAIN_TIMEOUT_ENV: bad_env}):
                    with self.assertRaises(ValueError):
                        create_app(config={"TESTING": True, "DB_PATH": db_path})

    def test_repeated_start_stop_and_runtime_capture_failure_lifecycle(self) -> None:
        """Verify stop-before-start, repeated start/stop, runtime failure, and no thread leaks."""
        from netsentry.dashboard.monitoring_controller import MonitoringConflictError

        # Stop before start raises MonitoringConflictError
        ctrl = MonitoringController(
            capture_fn=lambda interface, on_metadata, stop_event: (
                on_metadata(_sample_meta(1)),
                stop_event.wait(timeout=2.0),
            ),
            interface_list_fn=lambda: [self.IFACE],
            default_interface=self.IFACE,
        )
        with self.assertRaises(MonitoringConflictError):
            ctrl.stop()

        # Cycle 1: start -> stop -> repeated stop
        ctrl.start()
        with self.assertRaises(MonitoringConflictError):
            ctrl.start()
        st1 = ctrl.stop()
        self.assertEqual(st1["monitoring_state"], "stopped")
        self.assertFalse(st1["capture_thread_alive"])
        self.assertFalse(st1["capture_processing"]["consumer_running"])
        with self.assertRaises(MonitoringConflictError):
            ctrl.stop()

        # Cycle 2: runtime capture failure drains cleanly and transitions to error
        done_err = threading.Event()

        def failing_capture(interface, on_metadata, stop_event):
            on_metadata(_sample_meta(2))
            done_err.set()
            raise RuntimeError("simulated runtime capture failure")

        ctrl_err = MonitoringController(
            capture_fn=failing_capture,
            interface_list_fn=lambda: [self.IFACE],
            default_interface=self.IFACE,
        )
        ctrl_err.start()
        self.assertTrue(done_err.wait(timeout=2.0))
        if ctrl_err._thread is not None:
            ctrl_err._thread.join(timeout=2.0)
        if ctrl_err._consumer_thread is not None:
            ctrl_err._consumer_thread.join(timeout=2.0)
        st_err = ctrl_err.get_status()
        self.assertEqual(st_err["monitoring_state"], "error")
        self.assertIn("simulated runtime capture failure", st_err["last_error"])
        self.assertFalse(st_err["capture_thread_alive"])
        self.assertFalse(st_err["capture_processing"]["consumer_running"])
        self.assertEqual(st_err["capture_processing"]["packets_processed"], 1)
        self.assertEqual(st_err["capture_processing"]["packets_discarded_shutdown"], 0)


if __name__ == "__main__":
    unittest.main()
