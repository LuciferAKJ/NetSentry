"""Tests for NetSentry's bounded metadata-only JSONL recorder and controller integration."""

import errno
import hashlib
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from netsentry.capture.metadata_recorder import (
    MetadataJsonlRecorder,
    MetadataRecordingConfig,
)
from netsentry.capture.metadata_schema import METADATA_SCHEMA_VERSION
from netsentry.dashboard.monitoring_controller import MonitoringController


def _event(ts: float = 1700000000.0, *, sport: int = 50000, dport: int = 443, proto: str = "TCP"):
    return {
        "timestamp": ts,
        "src_ip": "192.168.1.10",
        "dst_ip": "93.184.216.34",
        "ip_version": 4,
        "protocol": proto,
        "src_port": sport,
        "dst_port": dport,
        "length": 74,
        "ip_length": 60,
        "tcp_flags": "S" if proto == "TCP" else None,
        "icmp_type": None,
        "icmp_code": None,
    }


class TestMetadataRecordingConfig(unittest.TestCase):
    """Configuration validation and opt-in environment defaults."""

    def test_defaults_disabled(self):
        with patch.dict(os.environ, {}, clear=True):
            cfg = MetadataRecordingConfig.from_env()
        self.assertFalse(cfg.enabled)
        self.assertEqual(cfg.output_dir, Path("data/corpus/local/recordings"))

    def test_invalid_env_values_raise(self):
        with patch.dict(os.environ, {"NETSENTRY_METADATA_RECORDING_ENABLED": "maybe"}):
            with self.assertRaises(ValueError):
                MetadataRecordingConfig.from_env()
        with patch.dict(os.environ, {"NETSENTRY_METADATA_RECORDING_MAX_RECORDS": "0"}):
            with self.assertRaises(ValueError):
                MetadataRecordingConfig.from_env()
        with patch.dict(os.environ, {"NETSENTRY_METADATA_RECORDING_DRAIN_TIMEOUT": "nan"}):
            with self.assertRaises(ValueError):
                MetadataRecordingConfig.from_env()


class TestMetadataJsonlRecorder(unittest.TestCase):
    """Schema, privacy, limits, backpressure, and lifecycle tests."""

    def test_normal_recording_incremental_sidecar_sha256_and_ordering(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = MetadataRecordingConfig(
                enabled=True,
                output_dir=Path(tmpdir),
                flush_every_records=2,
            )
            rec = MetadataJsonlRecorder(cfg)
            start_status = rec.start(session_id="SESS-TEST-01")
            self.assertEqual(start_status["state"], "recording")

            part_path = Path(start_status["part_path"])
            sidecar_path = Path(start_status["sidecar_path"])
            self.assertTrue(part_path.exists())
            self.assertTrue(sidecar_path.exists())
            initial_sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
            self.assertEqual(initial_sidecar["status"], "recording")
            self.assertEqual(initial_sidecar["schema_version"], METADATA_SCHEMA_VERSION)
            self.assertIsNone(initial_sidecar["sha256"])

            for i in range(5):
                self.assertTrue(rec.record_event(_event(1700000000.0 + i, sport=50000 + i)))

            final = rec.stop()
            self.assertEqual(final["state"], "completed")
            self.assertEqual(final["records_written"], 5)
            self.assertEqual(final["queue_full_drops"], 0)
            self.assertEqual(final["invalid_record_drops"], 0)
            self.assertEqual(final["serialization_errors"], 0)
            self.assertEqual(final["write_errors"], 0)
            self.assertFalse(part_path.exists())

            jsonl_path = Path(final["jsonl_path"])
            self.assertTrue(jsonl_path.exists())
            lines = jsonl_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 5)
            parsed = [json.loads(line) for line in lines]
            self.assertEqual([p["src_port"] for p in parsed], [50000, 50001, 50002, 50003, 50004])

            expected_sha = hashlib.sha256(jsonl_path.read_bytes()).hexdigest()
            self.assertEqual(final["sha256"], expected_sha)
            final_sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
            self.assertEqual(final_sidecar["status"], "completed")
            self.assertEqual(final_sidecar["sha256"], expected_sha)

            # Repeated stop is safe and idempotent
            repeated = rec.stop()
            self.assertEqual(repeated["state"], "completed")
            self.assertEqual(repeated["sha256"], expected_sha)

    def test_empty_session_finalizes_cleanly(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            rec = MetadataJsonlRecorder(MetadataRecordingConfig(enabled=True, output_dir=Path(tmpdir)))
            rec.start(session_id="SESS-EMPTY")
            final = rec.stop()
            self.assertEqual(final["state"], "completed")
            self.assertEqual(final["records_written"], 0)
            self.assertEqual(final["bytes_written"], 0)
            self.assertEqual(final["sha256"], hashlib.sha256(b"").hexdigest())

    def test_schema_privacy_drops_mark_session_incomplete(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            rec = MetadataJsonlRecorder(MetadataRecordingConfig(enabled=True, output_dir=Path(tmpdir)))
            rec.start(session_id="SESS-PRIV")
            rec.record_event(_event(1700000000.0))
            rec.record_event(_event(1700000001.0) | {"payload": "secret"})
            rec.record_event(_event(1700000002.0) | {"tcp_flags": b"S"})
            rec.record_event(_event("Unknown"))
            rec.record_event(_event(1700000003.0) | {"src_ip": "bad-ip", "dst_port": 70000})

            final = rec.stop()
            self.assertEqual(final["state"], "incomplete")
            self.assertEqual(final["records_written"], 1)
            self.assertEqual(final["invalid_record_drops"], 4)
            self.assertIsNone(final["sha256"])
            self.assertIsNone(final["jsonl_path"])
            self.assertTrue(Path(final["part_path"]).exists())

    def test_serialization_error_counted_distinctly(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            rec = MetadataJsonlRecorder(MetadataRecordingConfig(enabled=True, output_dir=Path(tmpdir)))
            rec.start(session_id="SESS-SER-ERR")
            with patch(
                "netsentry.capture.metadata_recorder.serialize_metadata_event",
                side_effect=RuntimeError("unexpected serializer failure"),
            ):
                rec.record_event(_event())
                final = rec.stop()
            self.assertEqual(final["state"], "incomplete")
            self.assertEqual(final["serialization_errors"], 1)
            self.assertEqual(final["invalid_record_drops"], 0)
            self.assertIsNone(final["sha256"])

    def test_max_records_and_max_bytes_limits(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            rec = MetadataJsonlRecorder(
                MetadataRecordingConfig(enabled=True, output_dir=Path(tmpdir), max_records=2)
            )
            rec.start(session_id="SESS-MAX-REC")
            for i in range(4):
                rec.record_event(_event(1700000000.0 + i))
            final = rec.stop()
            self.assertEqual(final["state"], "incomplete")
            self.assertEqual(final["records_written"], 2)
            self.assertEqual(final["limit_drops"], 2)
            self.assertIsNone(final["sha256"])

            # Max bytes check
            rec2 = MetadataJsonlRecorder(
                MetadataRecordingConfig(enabled=True, output_dir=Path(tmpdir), max_bytes=250)
            )
            rec2.start(session_id="SESS-MAX-BYTES")
            for i in range(3):
                rec2.record_event(_event(1700000000.0 + i))
            final2 = rec2.stop()
            self.assertEqual(final2["state"], "incomplete")
            self.assertLessEqual(final2["bytes_written"], 250)
            self.assertGreaterEqual(final2["limit_drops"], 1)

    def test_existing_file_protection(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir)
            (out_dir / "SESS-DUP.jsonl").write_text("existing\n", encoding="utf-8")
            rec = MetadataJsonlRecorder(MetadataRecordingConfig(enabled=True, output_dir=out_dir))
            with self.assertRaises(FileExistsError):
                rec.start(session_id="SESS-DUP")
            self.assertEqual((out_dir / "SESS-DUP.jsonl").read_text(encoding="utf-8"), "existing\n")

    def test_queue_full_drop_newest_non_blocking(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            rec = MetadataJsonlRecorder(
                MetadataRecordingConfig(enabled=True, output_dir=Path(tmpdir), queue_capacity=2)
            )
            gate = threading.Event()
            orig_handle = rec._handle_queued_item

            def _slow_handle(item):
                gate.wait(timeout=2.0)
                return orig_handle(item)

            rec._handle_queued_item = _slow_handle  # type: ignore[method-assign]
            rec.start(session_id="SESS-QFULL")
            t0 = time.monotonic()
            accepted = [rec.record_event(_event(1700000000.0 + i)) for i in range(10)]
            elapsed = time.monotonic() - t0
            gate.set()
            final = rec.stop()
            self.assertLess(elapsed, 0.5)
            self.assertGreater(final["queue_full_drops"], 0)
            self.assertEqual(final["state"], "incomplete")
            self.assertEqual(sum(1 for x in accepted if x) + final["queue_full_drops"], 10)

    def test_disk_full_and_write_errors(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            rec = MetadataJsonlRecorder(MetadataRecordingConfig(enabled=True, output_dir=Path(tmpdir)))
            rec.start(session_id="SESS-ENOSPC")

            class _FullHandle:
                def write(self, _data):
                    raise OSError(errno.ENOSPC, "No space left on device")

                def flush(self):
                    pass

                def close(self):
                    pass

            with rec._lock:
                real_handle = rec._file_handle
                rec._file_handle = _FullHandle()
            if real_handle is not None:
                real_handle.close()

            rec.record_event(_event())
            final = rec.stop()
            self.assertEqual(final["state"], "failed")
            self.assertGreaterEqual(final["write_errors"], 1)
            self.assertIn("No space left on device", final["reason"] or "")

    def test_shutdown_timeout_marks_incomplete(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            rec = MetadataJsonlRecorder(
                MetadataRecordingConfig(enabled=True, output_dir=Path(tmpdir), drain_timeout_seconds=0.05)
            )
            release = threading.Event()

            class _BlockedHandle:
                def write(self, _data):
                    release.wait(timeout=1.5)

                def flush(self):
                    pass

                def close(self):
                    pass

            rec.start(session_id="SESS-TIMEOUT")
            with rec._lock:
                real_handle = rec._file_handle
                rec._file_handle = _BlockedHandle()
            if real_handle is not None:
                real_handle.close()

            rec.record_event(_event())
            time.sleep(0.05)
            t0 = time.monotonic()
            final = rec.stop(drain_timeout=0.05)
            elapsed = time.monotonic() - t0
            release.set()
            self.assertLess(elapsed, 0.5)
            self.assertEqual(final["state"], "incomplete")
            self.assertIsNone(final["sha256"])
            self.assertIn("timeout", (final["reason"] or "").lower())

    def test_unexpected_writer_thread_failure_detected_and_rejects_events(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            rec = MetadataJsonlRecorder(MetadataRecordingConfig(enabled=True, output_dir=Path(tmpdir)))
            rec.start(session_id="SESS-THREAD-CRASH")
            worker = rec._writer_thread
            assert worker is not None

            with patch.object(rec._queue, "get", side_effect=RuntimeError("queue-boom")):
                worker.join(timeout=2.0)

            self.assertFalse(worker.is_alive())
            status = rec.get_status()
            self.assertEqual(status["state"], "failed")
            self.assertIsNone(status["sha256"])
            self.assertIsNone(status["jsonl_path"])
            self.assertIn("RuntimeError", status["reason"] or "")

            # Events after writer termination are rejected and explicitly counted
            self.assertFalse(rec.record_event(_event()))
            after_reject = rec.get_status()
            self.assertEqual(after_reject["writer_failure_drops"], 1)

            final = rec.stop()
            self.assertEqual(final["state"], "failed")
            self.assertIsNone(final["sha256"])
            self.assertFalse((Path(tmpdir) / "SESS-THREAD-CRASH.jsonl").exists())

    def test_sidecar_update_failure_during_stop(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir)
            rec = MetadataJsonlRecorder(MetadataRecordingConfig(enabled=True, output_dir=out_dir))
            rec.start(session_id="SESS-SIDECAR-FAIL")
            rec.record_event(_event())

            with patch(
                "netsentry.capture.metadata_recorder._atomic_write_json",
                side_effect=OSError(errno.ENOSPC, "sidecar write failed"),
            ):
                final = rec.stop()

            self.assertEqual(final["state"], "failed")
            self.assertIsNone(final["sha256"])
            self.assertGreaterEqual(final["write_errors"], 1)
            on_disk = json.loads((out_dir / "SESS-SIDECAR-FAIL.meta.json").read_text(encoding="utf-8"))
            self.assertEqual(on_disk["status"], "recording")
            self.assertIsNone(on_disk["sha256"])

            repeated = rec.stop()
            self.assertEqual(repeated["state"], "failed")
            self.assertIsNone(repeated["sha256"])

    def test_midstream_partial_write_failure_after_complete_records(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir)
            rec = MetadataJsonlRecorder(MetadataRecordingConfig(enabled=True, output_dir=out_dir))
            rec.start(session_id="SESS-PARTIAL")
            part_path = Path(rec.get_status()["part_path"])

            class _PartialOnSecondWrite:
                def __init__(self, real_file):
                    self._real = real_file
                    self._calls = 0

                def write(self, data):
                    self._calls += 1
                    if self._calls == 1:
                        return self._real.write(data)
                    # Write half of the second record, then fail mid-write
                    self._real.write(data[: len(data) // 2])
                    self._real.flush()
                    raise OSError(errno.EIO, "Simulated mid-stream I/O error")

                def flush(self):
                    self._real.flush()

                def close(self):
                    self._real.close()

            with rec._lock:
                rec._file_handle = _PartialOnSecondWrite(rec._file_handle)

            self.assertTrue(rec.record_event(_event(1700000000.0, sport=50001)))
            self.assertTrue(rec.record_event(_event(1700000001.0, sport=50002)))

            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                st = rec.get_status()
                if st["state"] == "incomplete":
                    break
                time.sleep(0.01)

            mid_status = rec.get_status()
            self.assertEqual(mid_status["state"], "incomplete")
            self.assertEqual(mid_status["records_written"], 1)
            self.assertEqual(mid_status["write_errors"], 1)
            self.assertIsNone(mid_status["sha256"])

            # Further events are rejected and counted
            self.assertFalse(rec.record_event(_event(1700000002.0, sport=50003)))
            final = rec.stop()
            self.assertEqual(final["state"], "incomplete")
            self.assertEqual(final["records_written"], 1)
            self.assertEqual(final["writer_failure_drops"], 1)
            self.assertIsNone(final["sha256"])
            self.assertIsNone(final["jsonl_path"])
            self.assertTrue(part_path.exists())
            self.assertFalse((out_dir / "SESS-PARTIAL.jsonl").exists())

    def test_exact_at_limit_max_records_and_max_bytes_boundaries(self):
        from netsentry.capture.metadata_schema import serialize_metadata_event

        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir)
            ev1 = _event(1700000000.0, sport=50001)
            ev2 = _event(1700000001.0, sport=50002)
            exact_two_bytes = len((serialize_metadata_event(ev1) + "\n").encode("utf-8")) + len(
                (serialize_metadata_event(ev2) + "\n").encode("utf-8")
            )

            # Exact max_records boundary -> completed
            rec_r = MetadataJsonlRecorder(
                MetadataRecordingConfig(enabled=True, output_dir=out_dir, max_records=2)
            )
            rec_r.start(session_id="SESS-EXACT-REC")
            self.assertTrue(rec_r.record_event(ev1))
            self.assertTrue(rec_r.record_event(ev2))
            fin_r = rec_r.stop()
            self.assertEqual(fin_r["state"], "completed")
            self.assertEqual(fin_r["records_written"], 2)
            self.assertEqual(fin_r["limit_drops"], 0)
            self.assertIsNotNone(fin_r["sha256"])

            # Exact max_bytes boundary -> completed
            rec_b = MetadataJsonlRecorder(
                MetadataRecordingConfig(enabled=True, output_dir=out_dir, max_bytes=exact_two_bytes)
            )
            rec_b.start(session_id="SESS-EXACT-BYTES")
            self.assertTrue(rec_b.record_event(ev1))
            self.assertTrue(rec_b.record_event(ev2))
            fin_b = rec_b.stop()
            self.assertEqual(fin_b["state"], "completed")
            self.assertEqual(fin_b["bytes_written"], exact_two_bytes)
            self.assertEqual(fin_b["limit_drops"], 0)
            self.assertIsNotNone(fin_b["sha256"])

            # One extra event exceeding max_bytes -> incomplete with limit_drops=1
            rec_over = MetadataJsonlRecorder(
                MetadataRecordingConfig(enabled=True, output_dir=out_dir, max_bytes=exact_two_bytes)
            )
            rec_over.start(session_id="SESS-OVER-BYTES")
            self.assertTrue(rec_over.record_event(ev1))
            self.assertTrue(rec_over.record_event(ev2))
            self.assertTrue(rec_over.record_event(_event(1700000002.0, sport=50003)))
            fin_over = rec_over.stop()
            self.assertEqual(fin_over["state"], "incomplete")
            self.assertEqual(fin_over["bytes_written"], exact_two_bytes)
            self.assertEqual(fin_over["limit_drops"], 1)
            self.assertIsNone(fin_over["sha256"])


class TestMonitoringControllerRecordingIntegration(unittest.TestCase):
    """Non-blocking MonitoringController integration tests (no live network)."""

    def _mock_capture(self, events):
        def _capture_fn(interface, on_metadata, stop_event, **_kwargs):
            for ev in events:
                if stop_event.is_set():
                    break
                on_metadata(ev)
            while not stop_event.is_set():
                time.sleep(0.01)

        return _capture_fn

    def test_recording_disabled_by_default(self):
        ctrl = MonitoringController(
            interface_list_fn=lambda: ["eth0"],
            default_interface="eth0",
            capture_fn=self._mock_capture([]),
        )
        status = ctrl.get_status()
        self.assertEqual(status["components"]["metadata_recording"], {"enabled": False, "state": "disabled"})

    def test_recording_enabled_observes_events_and_stops_cleanly(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            events = [_event(1700000000.0 + i, sport=51000 + i) for i in range(3)]
            ctrl = MonitoringController(
                interface_list_fn=lambda: ["eth0"],
                default_interface="eth0",
                capture_fn=self._mock_capture(events),
                recording_config=MetadataRecordingConfig(enabled=True, output_dir=Path(tmpdir)),
            )
            ctrl.start("eth0")
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                if ctrl.get_status()["packets_processed"] >= 3:
                    break
                time.sleep(0.01)
            stopped = ctrl.stop()
            rec_status = stopped["components"]["metadata_recording"]
            self.assertEqual(rec_status["state"], "completed")
            self.assertEqual(rec_status["records_written"], 3)
            self.assertTrue(Path(rec_status["jsonl_path"]).exists())

    def test_recorder_failure_does_not_interrupt_pipeline(self):
        class _BrokenRecorder(MetadataJsonlRecorder):
            def start(self, session_id=None):
                raise RuntimeError("boom-start")

            def record_event(self, event):
                raise RuntimeError("boom-record")

            def stop(self, drain_timeout=None):
                raise RuntimeError("boom-stop")

        events = [_event(1700000000.0 + i) for i in range(2)]
        ctrl = MonitoringController(
            interface_list_fn=lambda: ["eth0"],
            default_interface="eth0",
            capture_fn=self._mock_capture(events),
            metadata_recorder=_BrokenRecorder(MetadataRecordingConfig(enabled=True)),
        )
        ctrl.start("eth0")
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if ctrl.get_status()["packets_processed"] >= 2:
                break
            time.sleep(0.01)
        stopped = ctrl.stop()
        self.assertEqual(stopped["monitoring_state"], "stopped")
        self.assertEqual(stopped["packets_processed"], 2)


if __name__ == "__main__":
    unittest.main()
