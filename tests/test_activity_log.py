"""Focused tests for non-overwriting activity-log persistence and counter validation."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from netsentry.capture.activity_log import (
    DEFAULT_BATCH_4D4_TARGET_BYTES,
    DEFAULT_BATCH_5C16_B1_UDP_PLAN,
    DEFAULT_BATCH_5C16_B2_UDP_PLAN,
    DEFAULT_BATCH_5C18_B3_UDP_PLAN,
    DEFAULT_DOWNLOAD_CHUNK_BYTES,
    REQUIRED_DROP_ERROR_COUNTERS,
    atomic_write_new_json,
    evaluate_session_completion,
    run_batch_4d3_capture,
    run_batch_4d4_capture,
    run_batch_4d5_capture,
    run_batch_5b_loopback_positive_capture,
    run_batch_5c_loopback_beaconing_capture,
    run_batch_5c10_benign_loopback_capture,
    run_batch_5c12_benign_udp_capture,
    run_batch_5c17_udp_positive_capture,
    run_bounded_benign_loopback_tcp_session,
    run_bounded_benign_loopback_udp_session,
    run_bounded_dns_activity,
    run_bounded_https_download,
    run_bounded_loopback_tcp_burst,
    run_bounded_p1_udp_fanout,
    run_bounded_p2_udp_beaconing,
    run_bounded_p3_udp_volume,
    validate_drop_error_counters,
)


def _valid_counters() -> dict[str, int]:
    return {key: 0 for key in REQUIRED_DROP_ERROR_COUNTERS}


class TestActivityLogPersistence(unittest.TestCase):
    def test_atomic_write_new_json_creates_complete_file_without_leftover_tmp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dest = tmp_path / "SESS-new000000001.activity.json"
            payload = {"session_id": "SESS-new000000001", "completion_status": "completed"}

            atomic_write_new_json(dest, payload)

            self.assertTrue(dest.exists())
            self.assertEqual(json.loads(dest.read_text(encoding="utf-8")), payload)
            self.assertEqual(list(tmp_path.glob("*.tmp")), [])

    def test_atomic_write_new_json_refuses_existing_destination_and_preserves_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dest = tmp_path / "SESS-existing001.activity.json"
            original_bytes = b'{"session_id": "SESS-existing001", "keep": true}\n'
            dest.write_bytes(original_bytes)

            with self.assertRaises(FileExistsError):
                atomic_write_new_json(dest, {"session_id": "SESS-existing001", "keep": False})

            self.assertEqual(dest.read_bytes(), original_bytes)
            self.assertEqual(list(tmp_path.glob("*.tmp")), [])

    def test_atomic_write_new_json_cleans_up_tmp_when_link_races(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dest = tmp_path / "SESS-race0000001.activity.json"
            original_bytes = b'{"winner": "other"}\n'
            real_link = os.link

            def racing_link(src: os.PathLike[str] | str, dst: os.PathLike[str] | str) -> None:
                Path(dst).write_bytes(original_bytes)
                real_link(src, dst)

            with patch("netsentry.capture.activity_log.os.link", side_effect=racing_link):
                with self.assertRaises(FileExistsError):
                    atomic_write_new_json(dest, {"winner": "loser"})

            self.assertEqual(dest.read_bytes(), original_bytes)
            self.assertEqual(list(tmp_path.glob("*.tmp")), [])

    def test_atomic_write_new_json_concurrent_writers_exactly_one_wins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dest = tmp_path / "SESS-concurrent1.activity.json"
            num_writers = 6
            barrier = threading.Barrier(num_writers)
            results: list[tuple[str, int]] = []
            lock = threading.Lock()

            def writer(idx: int) -> None:
                barrier.wait()
                try:
                    atomic_write_new_json(dest, {"writer": idx, "ok": True})
                    outcome = ("ok", idx)
                except FileExistsError:
                    outcome = ("exists", idx)
                with lock:
                    results.append(outcome)

            threads = [threading.Thread(target=writer, args=(i,)) for i in range(num_writers)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            winners = [idx for status, idx in results if status == "ok"]
            losers = [idx for status, idx in results if status == "exists"]
            self.assertEqual(len(winners), 1)
            self.assertEqual(len(losers), num_writers - 1)

            final_data = json.loads(dest.read_text(encoding="utf-8"))
            self.assertEqual(final_data, {"writer": winners[0], "ok": True})
            self.assertEqual(list(tmp_path.glob("*.tmp")), [])


class TestDropErrorCounterValidation(unittest.TestCase):
    def test_accepts_all_exact_int_zeros(self) -> None:
        ok, counters, issues = validate_drop_error_counters(_valid_counters())
        self.assertTrue(ok)
        self.assertEqual(issues, [])
        self.assertEqual(counters, _valid_counters())

    def test_rejects_every_missing_counter_key(self) -> None:
        for missing_key in REQUIRED_DROP_ERROR_COUNTERS:
            with self.subTest(missing_key=missing_key):
                status = _valid_counters()
                del status[missing_key]

                ok, _, issues = validate_drop_error_counters(status)
                self.assertFalse(ok)
                self.assertIn(f"{missing_key}: missing", issues)

                eval_res = evaluate_session_completion(
                    recorder_status={"state": "completed", "sha256": "abc", **status},
                    full_duration_completed=True,
                    interrupted=False,
                    run_error=None,
                )
                self.assertEqual(eval_res["completion_status"], "failed")
                self.assertFalse(eval_res["healthy_before_activity_log"])

    def test_rejects_null_bool_non_int_and_nonzero_values(self) -> None:
        invalid_cases: list[tuple[object, str]] = [
            (None, "null"),
            (False, "invalid_type(bool)"),
            (True, "invalid_type(bool)"),
            (0.0, "invalid_type(float)"),
            ("0", "invalid_type(str)"),
            (1, "nonzero(1)"),
            (-1, "nonzero(-1)"),
        ]
        for bad_value, expected_fragment in invalid_cases:
            with self.subTest(bad_value=bad_value):
                status: dict[str, object] = _valid_counters()
                status["queue_full_drops"] = bad_value

                ok, _, issues = validate_drop_error_counters(status)
                self.assertFalse(ok)
                self.assertTrue(any(expected_fragment in item for item in issues))

                eval_res = evaluate_session_completion(
                    recorder_status={"state": "completed", "sha256": "abc", **status},
                    full_duration_completed=True,
                    interrupted=False,
                    run_error=None,
                )
                self.assertEqual(eval_res["completion_status"], "failed")
                self.assertFalse(eval_res["healthy_before_activity_log"])

    def test_distinguishes_recorder_completion_from_activity_log_failure(self) -> None:
        status = {"state": "completed", "sha256": "deadbeef", **_valid_counters()}
        eval_res = evaluate_session_completion(
            recorder_status=status,
            full_duration_completed=True,
            interrupted=False,
            run_error=None,
        )
        self.assertTrue(eval_res["recorder_completed"])
        self.assertEqual(eval_res["completion_status"], "completed")
        self.assertTrue(eval_res["healthy_before_activity_log"])

        activity_log_written = False
        overall_healthy = eval_res["healthy_before_activity_log"] and activity_log_written
        self.assertTrue(eval_res["recorder_completed"])
        self.assertFalse(overall_healthy)

    def test_interrupted_status_fails_closed(self) -> None:
        status = {"state": "incomplete", "sha256": None, **_valid_counters()}
        eval_res = evaluate_session_completion(
            recorder_status=status,
            full_duration_completed=False,
            interrupted=True,
            run_error="Interrupted by user (Ctrl+C)",
        )
        self.assertEqual(eval_res["completion_status"], "interrupted")
        self.assertFalse(eval_res["healthy_before_activity_log"])


class _FakeController:
    def __init__(
        self,
        *,
        out_dir: Path,
        session_id: str = "SESS-sim000000001",
        fail_stop: bool = False,
        fail_get_status: bool = False,
        final_state: str = "completed",
        sha256: str | None = "deadbeef1234",
    ) -> None:
        self.out_dir = out_dir
        self.session_id = session_id
        self.fail_stop = fail_stop
        self.fail_get_status = fail_get_status
        self.final_state = final_state
        self.sha256 = sha256
        self.running = False
        self.stop_calls = 0

    def start(self, iface: str) -> dict:
        self.running = True
        return {
            "monitoring_state": "running",
            "components": {
                "metadata_recording": {
                    "state": "recording",
                    "session_id": self.session_id,
                    "started_at_utc": "2026-12-15T18:00:00.000Z",
                    "output_dir": str(self.out_dir),
                }
            },
        }

    def get_status(self) -> dict:
        if self.fail_get_status:
            raise RuntimeError("status retrieval failed")
        return {
            "monitoring_state": "running" if self.running else "stopped",
            "components": {
                "metadata_recording": {
                    "state": "recording" if self.running else self.final_state,
                    "session_id": self.session_id,
                    "started_at_utc": "2026-12-15T18:00:00.000Z",
                    "ended_at_utc": None if self.running else "2026-12-15T18:10:05.000Z",
                    "output_dir": str(self.out_dir),
                    "records_written": 1234,
                    "bytes_written": 56789,
                    "queue_high_watermark": 12,
                    "queue_capacity": 2048,
                    "sha256": None if self.running else self.sha256,
                    **_valid_counters(),
                }
            },
        }

    def stop(self) -> dict:
        self.stop_calls += 1
        if self.fail_stop:
            raise RuntimeError("controller stop failed")
        self.running = False
        return self.get_status()


class TestBatch4D3CaptureLifecycle(unittest.TestCase):
    def test_full_run_separates_confirmation_delays_from_capture_timers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            ctrl = _FakeController(out_dir=out_dir)
            clock = [1000.0]
            utc_seq = iter(
                [
                    "2026-12-15T18:01:00.000Z",  # pre_roll_completed
                    "2026-12-15T18:01:04.500Z",  # activity_started
                    "2026-12-15T18:09:04.500Z",  # playback_timer_completed
                    "2026-12-15T18:09:12.250Z",  # activity_ended
                    "2026-12-15T18:10:12.250Z",  # recording_ended
                ]
            )

            def fake_sleep(seconds: float) -> None:
                clock[0] += seconds

            def fake_input(prompt: str) -> str:
                if "Start your media playback" in prompt:
                    clock[0] += 4.5
                else:
                    clock[0] += 7.75
                return ""

            res = run_batch_4d3_capture(
                ctrl=ctrl,
                iface="Wi-Fi",
                service_description="video streaming web app",
                playback_quality="1080p",
                default_output_dir=out_dir,
                sleep_fn=fake_sleep,
                input_fn=fake_input,
                utc_now_fn=lambda: next(utc_seq),
                monotonic_fn=lambda: clock[0],
            )

            self.assertEqual(res["exit_code"], 0)
            self.assertTrue(res["healthy"])
            self.assertEqual(res["completion_status"], "completed")
            self.assertEqual(res["activity_log_status"], "WRITTEN")

            data = json.loads(Path(res["activity_log_path"]).read_text(encoding="utf-8"))
            self.assertEqual(data["pre_roll_seconds"], 60.0)
            self.assertEqual(data["pre_activity_confirmation_delay_seconds"], 4.5)
            self.assertEqual(data["playback_timer_seconds"], 480.0)
            self.assertEqual(data["post_playback_confirmation_delay_seconds"], 7.75)
            self.assertEqual(data["post_roll_seconds"], 60.0)
            self.assertEqual(data["recording_started_at_utc"], "2026-12-15T18:00:00.000Z")
            self.assertEqual(data["pre_roll_completed_at_utc"], "2026-12-15T18:01:00.000Z")
            self.assertEqual(data["activity_started_at_utc"], "2026-12-15T18:01:04.500Z")
            self.assertEqual(data["playback_timer_completed_at_utc"], "2026-12-15T18:09:04.500Z")
            self.assertEqual(data["activity_ended_at_utc"], "2026-12-15T18:09:12.250Z")

    def test_stop_and_status_failure_still_writes_failed_activity_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            ctrl = _FakeController(
                out_dir=out_dir,
                session_id="SESS-stopfail001",
                fail_stop=True,
                fail_get_status=True,
            )
            clock = [0.0]

            res = run_batch_4d3_capture(
                ctrl=ctrl,
                iface="Wi-Fi",
                service_description="video streaming web app",
                playback_quality="720p",
                default_output_dir=out_dir,
                sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s),
                input_fn=lambda _: "",
                utc_now_fn=lambda: "2026-12-15T18:10:00.000Z",
                monotonic_fn=lambda: clock[0],
            )

            self.assertEqual(res["exit_code"], 1)
            self.assertFalse(res["healthy"])
            self.assertEqual(ctrl.stop_calls, 1)
            self.assertEqual(res["completion_status"], "failed")
            self.assertEqual(res["activity_log_status"], "WRITTEN")
            self.assertIn("Stop error", res["failure_reason"])

            data = json.loads(Path(res["activity_log_path"]).read_text(encoding="utf-8"))
            self.assertEqual(data["session_id"], "SESS-stopfail001")
            self.assertEqual(data["completion_status"], "failed")
            self.assertIsNone(data["records_written"])
            self.assertIsNone(data["bytes_written"])
            self.assertIsNone(data["sha256"])

    def test_ctrl_c_during_pre_roll_playback_and_post_roll_produces_interrupted(self) -> None:
        for stage in ("pre_roll", "playback", "post_roll"):
            with self.subTest(stage=stage):
                with tempfile.TemporaryDirectory() as tmp:
                    out_dir = Path(tmp)
                    ctrl = _FakeController(
                        out_dir=out_dir,
                        session_id=f"SESS-ctrlc-{stage}",
                        final_state="incomplete",
                        sha256=None,
                    )
                    clock = [0.0]
                    sleep_call = [0]

                    def fake_sleep(seconds: float) -> None:
                        sleep_call[0] += 1
                        if (
                            (stage == "pre_roll" and sleep_call[0] == 1)
                            or (stage == "playback" and sleep_call[0] == 2)
                            or (stage == "post_roll" and sleep_call[0] == 3)
                        ):
                            clock[0] += 12.5
                            raise KeyboardInterrupt()
                        clock[0] += seconds

                    res = run_batch_4d3_capture(
                        ctrl=ctrl,
                        iface="Wi-Fi",
                        service_description="video streaming web app",
                        playback_quality="auto",
                        default_output_dir=out_dir,
                        sleep_fn=fake_sleep,
                        input_fn=lambda _: "",
                        utc_now_fn=lambda: "2026-12-15T18:05:00.000Z",
                        monotonic_fn=lambda: clock[0],
                    )

                    self.assertEqual(res["exit_code"], 1)
                    self.assertEqual(res["completion_status"], "interrupted")
                    self.assertEqual(res["activity_log_status"], "WRITTEN")
                    data = json.loads(Path(res["activity_log_path"]).read_text(encoding="utf-8"))
                    self.assertEqual(data["completion_status"], "interrupted")
                    if stage == "pre_roll":
                        self.assertEqual(data["pre_roll_seconds"], 12.5)
                        self.assertIsNone(data["playback_timer_seconds"])
                        self.assertIsNone(data["post_roll_seconds"])
                    elif stage == "playback":
                        self.assertEqual(data["pre_roll_seconds"], 60.0)
                        self.assertEqual(data["playback_timer_seconds"], 12.5)
                        self.assertIsNone(data["post_roll_seconds"])
                    else:
                        self.assertEqual(data["pre_roll_seconds"], 60.0)
                        self.assertEqual(data["playback_timer_seconds"], 480.0)
                        self.assertEqual(data["post_roll_seconds"], 12.5)

    def test_eof_at_confirmation_produces_interrupted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            ctrl = _FakeController(
                out_dir=out_dir,
                session_id="SESS-eof00001",
                final_state="incomplete",
                sha256=None,
            )
            clock = [0.0]

            def raise_eof(_: str) -> str:
                raise EOFError()

            res = run_batch_4d3_capture(
                ctrl=ctrl,
                iface="Wi-Fi",
                service_description="video streaming web app",
                playback_quality="1080p",
                default_output_dir=out_dir,
                sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s),
                input_fn=raise_eof,
                utc_now_fn=lambda: "2026-12-15T18:01:00.000Z",
                monotonic_fn=lambda: clock[0],
            )

            self.assertEqual(res["exit_code"], 1)
            self.assertEqual(res["completion_status"], "interrupted")
            self.assertEqual(res["activity_log_status"], "WRITTEN")


class _FakeSock:
    def __init__(self) -> None:
        self.read_timeout: float | None = None

    def settimeout(self, value: float) -> None:
        self.read_timeout = value


class _FakeHttpResponse:
    def __init__(
        self,
        *,
        status: object = 200,
        headers: dict[str, str] | None = None,
        total_stream_bytes: int = 0,
        read_error: BaseException | None = None,
        return_none_chunk: bool = False,
        unbounded_chunk: bool = False,
    ) -> None:
        self.status = status
        self._headers = headers or {}
        self._remaining = total_stream_bytes
        self._read_error = read_error
        self._return_none_chunk = return_none_chunk
        self._unbounded_chunk = unbounded_chunk
        self.read_sizes: list[int] = []
        self.closed = False

    def getheader(self, name: str) -> str | None:
        return self._headers.get(name)

    def read(self, amt: int = -1) -> bytes:
        self.read_sizes.append(amt)
        if self._return_none_chunk:
            return None  # type: ignore[return-value]
        if self._unbounded_chunk:
            return b"x" * (amt + 10)
        if self._read_error is not None and self._remaining <= 100_000:
            raise self._read_error
        if self._remaining <= 0:
            return b""
        n = min(amt, self._remaining)
        self._remaining -= n
        return b"A" * n

    def close(self) -> None:
        self.closed = True


class _FakeHttpsConnection:
    def __init__(
        self,
        *,
        response: _FakeHttpResponse | None = None,
        connect_error: BaseException | None = None,
    ) -> None:
        self._response = response
        self._connect_error = connect_error
        self.sock = _FakeSock()
        self.requests: list[tuple[str, str]] = []
        self.closed = False

    def request(self, method: str, target: str, headers: dict[str, str] | None = None) -> None:
        if self._connect_error is not None:
            raise self._connect_error
        self.requests.append((method, target))

    def getresponse(self) -> _FakeHttpResponse:
        assert self._response is not None
        return self._response

    def close(self) -> None:
        self.closed = True


class TestBatch4D4BoundedDownload(unittest.TestCase):
    def test_exact_25mb_success_bounded_chunks_and_no_retained_buffer(self) -> None:
        resp = _FakeHttpResponse(
            status=200,
            headers={"Content-Length": str(DEFAULT_BATCH_4D4_TARGET_BYTES)},
            total_stream_bytes=DEFAULT_BATCH_4D4_TARGET_BYTES,
        )
        conn = _FakeHttpsConnection(response=resp)
        res = run_bounded_https_download(
            connection_factory=lambda *a, **kw: conn,
        )
        self.assertEqual(res["download_status"], "completed")
        self.assertEqual(res["bytes_received"], DEFAULT_BATCH_4D4_TARGET_BYTES)
        self.assertEqual(res["http_status"], 200)
        self.assertIsNone(res["error"])
        self.assertEqual(len(conn.requests), 1)
        self.assertEqual(conn.requests[0][0], "GET")
        self.assertTrue(all(1 <= s <= DEFAULT_DOWNLOAD_CHUNK_BYTES for s in resp.read_sizes))
        self.assertTrue(resp.closed)
        self.assertTrue(conn.closed)

    def test_missing_content_length_exact_25mb_succeeds(self) -> None:
        resp = _FakeHttpResponse(
            status=200,
            headers={},
            total_stream_bytes=DEFAULT_BATCH_4D4_TARGET_BYTES,
        )
        conn = _FakeHttpsConnection(response=resp)
        res = run_bounded_https_download(connection_factory=lambda *a, **kw: conn)
        self.assertEqual(res["download_status"], "completed")
        self.assertEqual(res["bytes_received"], DEFAULT_BATCH_4D4_TARGET_BYTES)

    def test_shorter_than_expected_fails(self) -> None:
        resp = _FakeHttpResponse(
            status=200,
            headers={},
            total_stream_bytes=DEFAULT_BATCH_4D4_TARGET_BYTES - 1,
        )
        conn = _FakeHttpsConnection(response=resp)
        res = run_bounded_https_download(connection_factory=lambda *a, **kw: conn)
        self.assertEqual(res["download_status"], "failed")
        self.assertIn("truncated", res["error"])

    def test_larger_than_configured_max_fails(self) -> None:
        resp = _FakeHttpResponse(
            status=200,
            headers={},
            total_stream_bytes=DEFAULT_BATCH_4D4_TARGET_BYTES + 1024,
        )
        conn = _FakeHttpsConnection(response=resp)
        res = run_bounded_https_download(connection_factory=lambda *a, **kw: conn)
        self.assertEqual(res["download_status"], "failed")
        self.assertIn("exceeded", res["error"])

    def test_incorrect_content_length_fails_before_reading(self) -> None:
        resp = _FakeHttpResponse(
            status=200,
            headers={"Content-Length": "12345"},
            total_stream_bytes=12345,
        )
        conn = _FakeHttpsConnection(response=resp)
        res = run_bounded_https_download(connection_factory=lambda *a, **kw: conn)
        self.assertEqual(res["download_status"], "failed")
        self.assertEqual(resp.read_sizes, [])
        self.assertIn("Content-Length", res["error"])

    def test_non_200_and_redirect_responses_fail_without_following(self) -> None:
        for code in (302, 503):
            with self.subTest(code=code):
                resp = _FakeHttpResponse(
                    status=code,
                    headers={"Location": "https://evil.example.net/payload"},
                )
                conn = _FakeHttpsConnection(response=resp)
                res = run_bounded_https_download(connection_factory=lambda *a, **kw: conn)
                self.assertEqual(res["download_status"], "failed")
                self.assertEqual(res["http_status"], code)
                self.assertEqual(len(conn.requests), 1)

    def test_connect_timeout_read_timeout_and_overall_deadline_fail(self) -> None:
        conn_timeout = _FakeHttpsConnection(connect_error=TimeoutError("connect timed out"))
        res1 = run_bounded_https_download(connection_factory=lambda *a, **kw: conn_timeout)
        self.assertEqual(res1["download_status"], "failed")
        self.assertIn("TimeoutError", res1["error"])

        resp_read_timeout = _FakeHttpResponse(
            status=200,
            total_stream_bytes=200_000,
            read_error=TimeoutError("read timed out"),
        )
        conn_read_timeout = _FakeHttpsConnection(response=resp_read_timeout)
        res2 = run_bounded_https_download(connection_factory=lambda *a, **kw: conn_read_timeout)
        self.assertEqual(res2["download_status"], "failed")
        self.assertIn("TimeoutError", res2["error"])

        ticks = iter([0.0, 0.0, 121.0, 121.0])
        resp_dl = _FakeHttpResponse(status=200, total_stream_bytes=DEFAULT_BATCH_4D4_TARGET_BYTES)
        conn_dl = _FakeHttpsConnection(response=resp_dl)
        res3 = run_bounded_https_download(
            connection_factory=lambda *a, **kw: conn_dl,
            monotonic_fn=lambda: next(ticks, 121.0),
        )
        self.assertEqual(res3["download_status"], "failed")
        self.assertIn("deadline", res3["error"])

    def test_malformed_headers_invalid_status_unbounded_read_and_stream_error_fail(self) -> None:
        bad_status = _FakeHttpsConnection(response=_FakeHttpResponse(status="200"))
        self.assertEqual(
            run_bounded_https_download(connection_factory=lambda *a, **kw: bad_status)["download_status"],
            "failed",
        )

        bad_cl = _FakeHttpsConnection(
            response=_FakeHttpResponse(status=200, headers={"Content-Length": "abc"})
        )
        self.assertEqual(
            run_bounded_https_download(connection_factory=lambda *a, **kw: bad_cl)["download_status"],
            "failed",
        )

        none_chunk = _FakeHttpsConnection(
            response=_FakeHttpResponse(status=200, return_none_chunk=True)
        )
        self.assertEqual(
            run_bounded_https_download(connection_factory=lambda *a, **kw: none_chunk)["download_status"],
            "failed",
        )

        unbounded = _FakeHttpsConnection(
            response=_FakeHttpResponse(status=200, unbounded_chunk=True, total_stream_bytes=100)
        )
        self.assertEqual(
            run_bounded_https_download(connection_factory=lambda *a, **kw: unbounded)["download_status"],
            "failed",
        )

        stream_err = _FakeHttpsConnection(
            response=_FakeHttpResponse(
                status=200,
                total_stream_bytes=200_000,
                read_error=OSError("https://speed.cloudflare.com/__down?bytes=25000000 reset"),
            )
        )
        res_err = run_bounded_https_download(connection_factory=lambda *a, **kw: stream_err)
        self.assertEqual(res_err["download_status"], "failed")
        self.assertNotIn("speed.cloudflare.com", res_err["error"])

    def test_capture_4d4_success_boundaries_privacy_and_no_retained_payload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            ctrl = _FakeController(out_dir=out_dir, session_id="SESS-4d4ok001")
            clock = [100.0]
            utc_seq = iter(
                [
                    "2026-12-16T19:01:00.000Z",  # pre_roll_completed
                    "2026-12-16T19:01:00.001Z",  # download_started
                    "2026-12-16T19:01:04.250Z",  # download_ended
                    "2026-12-16T19:02:04.250Z",  # post_roll_completed
                    "2026-12-16T19:02:04.300Z",  # recording_ended
                ]
            )

            def fake_dl(**kwargs: object) -> dict[str, object]:
                clock[0] += 4.249
                return {
                    "download_status": "completed",
                    "target_bytes": DEFAULT_BATCH_4D4_TARGET_BYTES,
                    "bytes_received": DEFAULT_BATCH_4D4_TARGET_BYTES,
                    "http_status": 200,
                    "duration_seconds": 4.249,
                    "error": None,
                }

            res = run_batch_4d4_capture(
                ctrl=ctrl,
                iface="Wi-Fi",
                default_output_dir=out_dir,
                sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s),
                download_fn=fake_dl,
                utc_now_fn=lambda: next(utc_seq),
                monotonic_fn=lambda: clock[0],
            )
            self.assertEqual(res["exit_code"], 0)
            self.assertTrue(res["healthy"])
            self.assertEqual(res["completion_status"], "completed")
            self.assertEqual(list(out_dir.iterdir()), [Path(res["activity_log_path"])])

            raw_text = Path(res["activity_log_path"]).read_text(encoding="utf-8")
            self.assertNotIn("speed.cloudflare.com", raw_text)
            self.assertNotIn("https://", raw_text)
            data = json.loads(raw_text)
            self.assertEqual(data["activity_type"], "bulk_download")
            self.assertEqual(data["download_started_at_utc"], "2026-12-16T19:01:00.001Z")
            self.assertEqual(data["download_ended_at_utc"], "2026-12-16T19:01:04.250Z")
            self.assertEqual(data["bytes_received"], DEFAULT_BATCH_4D4_TARGET_BYTES)

    def test_capture_4d4_download_failure_shuts_down_recorder_and_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            ctrl = _FakeController(out_dir=out_dir, session_id="SESS-4d4fail01")
            clock = [0.0]

            res = run_batch_4d4_capture(
                ctrl=ctrl,
                iface="Wi-Fi",
                default_output_dir=out_dir,
                sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s),
                download_fn=lambda **kw: {
                    "download_status": "failed",
                    "target_bytes": DEFAULT_BATCH_4D4_TARGET_BYTES,
                    "bytes_received": 100,
                    "http_status": 502,
                    "duration_seconds": 0.5,
                    "error": "RuntimeError: Unexpected HTTP status (502).",
                },
                utc_now_fn=lambda: "2026-12-16T19:01:00.000Z",
                monotonic_fn=lambda: clock[0],
            )
            self.assertEqual(ctrl.stop_calls, 1)
            self.assertTrue(res["recorder_completed"])
            self.assertEqual(res["completion_status"], "failed")
            self.assertFalse(res["healthy"])
            self.assertEqual(res["exit_code"], 1)

    def test_capture_4d4_interruption_during_download_writes_interrupted_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            ctrl = _FakeController(
                out_dir=out_dir,
                session_id="SESS-4d4int01",
                final_state="incomplete",
                sha256=None,
            )
            clock = [0.0]

            def raise_interrupt(**kw: object) -> dict[str, object]:
                clock[0] += 3.0
                raise KeyboardInterrupt()

            res = run_batch_4d4_capture(
                ctrl=ctrl,
                iface="Wi-Fi",
                default_output_dir=out_dir,
                sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s),
                download_fn=raise_interrupt,
                utc_now_fn=lambda: "2026-12-16T19:01:00.000Z",
                monotonic_fn=lambda: clock[0],
            )
            self.assertEqual(ctrl.stop_calls, 1)
            self.assertEqual(res["completion_status"], "interrupted")
            self.assertEqual(res["download_status"], "interrupted")
            self.assertEqual(res["activity_log_status"], "WRITTEN")
            self.assertEqual(res["exit_code"], 1)


class TestBatch4D5DnsActivity(unittest.TestCase):
    def test_bounded_dns_activity_success_and_no_retries(self) -> None:
        clock = [0.0]
        called: list[str] = []

        def fake_lookup(host: str) -> None:
            called.append(host)
            clock[0] += 0.05

        res = run_bounded_dns_activity(
            hosts=("example.com", "iana.org", "ietf.org"),
            interval_seconds=2.0,
            lookup_fn=fake_lookup,
            sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s),
            monotonic_fn=lambda: clock[0],
        )
        self.assertEqual(res["dns_activity_status"], "completed")
        self.assertEqual(called, ["example.com", "iana.org", "ietf.org"])
        self.assertEqual(res["queries_attempted"], 3)
        self.assertEqual(res["queries_succeeded"], 3)
        self.assertEqual(res["queries_failed"], 0)
        self.assertEqual(res["duration_seconds"], 4.15)
        self.assertIsNone(res["error"])

    def test_bounded_dns_activity_all_failed_or_deadline_fails(self) -> None:
        res_fail = run_bounded_dns_activity(
            hosts=("example.com", "iana.org"),
            interval_seconds=0.0,
            lookup_fn=lambda _: (_ for _ in ()).throw(OSError("dns failed")),
            sleep_fn=lambda _: None,
        )
        self.assertEqual(res_fail["dns_activity_status"], "failed")
        self.assertEqual(res_fail["queries_succeeded"], 0)
        self.assertEqual(res_fail["queries_failed"], 2)

        ticks = iter([0.0, 121.0, 121.0])
        res_dl = run_bounded_dns_activity(
            hosts=("example.com",),
            overall_deadline_seconds=120.0,
            lookup_fn=lambda _: None,
            monotonic_fn=lambda: next(ticks, 121.0),
        )
        self.assertEqual(res_dl["dns_activity_status"], "failed")
        self.assertIn("deadline", res_dl["error"])

    def test_capture_4d5_success_boundaries_and_privacy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            ctrl = _FakeController(out_dir=out_dir, session_id="SESS-4d5ok001")
            clock = [100.0]
            utc_seq = iter(
                [
                    "2026-12-18T18:30:00.000Z",  # pre_roll_completed
                    "2026-12-18T18:30:00.001Z",  # activity_started
                    "2026-12-18T18:30:04.200Z",  # activity_ended
                    "2026-12-18T18:31:04.200Z",  # post_roll_completed
                    "2026-12-18T18:31:04.300Z",  # recording_ended
                ]
            )

            def fake_dns(**kwargs: object) -> dict[str, object]:
                clock[0] += 4.199
                return {
                    "dns_activity_status": "completed",
                    "queries_attempted": 3,
                    "queries_succeeded": 3,
                    "queries_failed": 0,
                    "duration_seconds": 4.199,
                    "error": None,
                }

            res = run_batch_4d5_capture(
                ctrl=ctrl,
                iface="Wi-Fi",
                hosts=("secret-test-host.example", "another-host.iana.org"),
                default_output_dir=out_dir,
                sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s),
                dns_fn=fake_dns,
                utc_now_fn=lambda: next(utc_seq),
                monotonic_fn=lambda: clock[0],
            )
            self.assertEqual(res["exit_code"], 0)
            self.assertTrue(res["healthy"])
            self.assertEqual(res["completion_status"], "completed")

            raw = Path(res["activity_log_path"]).read_text(encoding="utf-8")
            self.assertNotIn("secret-test-host.example", raw)
            self.assertNotIn("another-host.iana.org", raw)
            data = json.loads(raw)
            self.assertEqual(data["activity_type"], "dns_heavy")
            self.assertEqual(data["activity_started_at_utc"], "2026-12-18T18:30:00.001Z")
            self.assertEqual(data["activity_ended_at_utc"], "2026-12-18T18:30:04.200Z")
            self.assertEqual(data["activity_duration_seconds"], 4.199)

    def test_capture_4d5_failure_and_interruption_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            ctrl_fail = _FakeController(out_dir=out_dir, session_id="SESS-4d5fail01")
            clock = [0.0]

            res_fail = run_batch_4d5_capture(
                ctrl=ctrl_fail,
                iface="Wi-Fi",
                default_output_dir=out_dir,
                sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s),
                dns_fn=lambda **kw: {
                    "dns_activity_status": "failed",
                    "queries_attempted": 3,
                    "queries_succeeded": 0,
                    "queries_failed": 3,
                    "duration_seconds": 0.5,
                    "error": "RuntimeError: All bounded DNS lookups failed.",
                },
                utc_now_fn=lambda: "2026-12-18T18:30:00.000Z",
                monotonic_fn=lambda: clock[0],
            )
            self.assertEqual(ctrl_fail.stop_calls, 1)
            self.assertTrue(res_fail["recorder_completed"])
            self.assertEqual(res_fail["completion_status"], "failed")
            self.assertFalse(res_fail["healthy"])
            self.assertEqual(res_fail["exit_code"], 1)

            ctrl_int = _FakeController(
                out_dir=out_dir,
                session_id="SESS-4d5int01",
                final_state="incomplete",
                sha256=None,
            )

            def raise_int(**kw: object) -> dict[str, object]:
                clock[0] += 2.0
                raise KeyboardInterrupt()

            res_int = run_batch_4d5_capture(
                ctrl=ctrl_int,
                iface="Wi-Fi",
                default_output_dir=out_dir,
                sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s),
                dns_fn=raise_int,
                utc_now_fn=lambda: "2026-12-18T18:30:00.000Z",
                monotonic_fn=lambda: clock[0],
            )
            self.assertEqual(ctrl_int.stop_calls, 1)
            self.assertEqual(res_int["completion_status"], "interrupted")
            self.assertEqual(res_int["dns_activity_status"], "interrupted")
            self.assertEqual(res_int["activity_log_status"], "WRITTEN")
            self.assertEqual(res_int["exit_code"], 1)


class TestBatch5B2LoopbackPositive(unittest.TestCase):
    def test_loopback_burst_binds_127_0_0_1_and_cleans_up_server(self) -> None:
        observed_targets: list[tuple[str, int]] = []

        class _FakeConn:
            def __init__(self) -> None:
                self.closed = False

            def close(self) -> None:
                self.closed = True

        def fake_connect(host: str, port: int, timeout: float) -> _FakeConn:
            observed_targets.append((host, port))
            return _FakeConn()

        res = run_bounded_loopback_tcp_burst(
            target_connections=5,
            connect_fn=fake_connect,
        )
        self.assertEqual(res["burst_status"], "completed")
        self.assertEqual(res["connections_attempted"], 5)
        self.assertEqual(res["connections_established"], 5)
        self.assertEqual(res["connections_failed"], 0)
        self.assertTrue(all(h == "127.0.0.1" for h, _ in observed_targets))
        # Verify the temporary server port is no longer listening after return.
        import socket as _sock
        with self.assertRaises(OSError):
            _sock.create_connection(("127.0.0.1", res["server_port"]), timeout=0.3)

    def test_loopback_burst_no_retries_on_failure_and_cleans_up(self) -> None:
        calls = [0]

        def flaky_connect(host: str, port: int, timeout: float) -> object:
            calls[0] += 1
            if calls[0] == 3:
                raise ConnectionRefusedError("refused")

            class _C:
                def close(self) -> None:
                    pass

            return _C()

        res = run_bounded_loopback_tcp_burst(
            target_connections=5,
            connect_fn=flaky_connect,
        )
        self.assertEqual(calls[0], 5)
        self.assertEqual(res["burst_status"], "failed")
        self.assertEqual(res["connections_attempted"], 5)
        self.assertEqual(res["connections_established"], 4)
        self.assertEqual(res["connections_failed"], 1)

    def test_capture_5b2_success_boundaries_and_counters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            ctrl = _FakeController(out_dir=out_dir, session_id="SESS-5b2ok001")
            clock = [100.0]
            utc_seq = iter(
                [
                    "2026-12-19T17:30:00.000Z",  # pre_roll_completed
                    "2026-12-19T17:30:00.001Z",  # activity_started
                    "2026-12-19T17:30:00.450Z",  # activity_ended
                    "2026-12-19T17:31:00.450Z",  # post_roll_completed
                    "2026-12-19T17:31:00.550Z",  # recording_ended
                ]
            )

            def fake_burst(**kwargs: object) -> dict[str, object]:
                clock[0] += 0.449
                return {
                    "burst_status": "completed",
                    "target_connections": 35,
                    "connections_attempted": 35,
                    "connections_established": 35,
                    "connections_failed": 0,
                    "server_port": 55555,
                    "duration_seconds": 0.449,
                    "error": None,
                }

            res = run_batch_5b_loopback_positive_capture(
                ctrl=ctrl,
                default_output_dir=out_dir,
                sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s),
                burst_fn=fake_burst,
                utc_now_fn=lambda: next(utc_seq),
                monotonic_fn=lambda: clock[0],
            )
            self.assertEqual(res["exit_code"], 0)
            self.assertTrue(res["healthy"])
            self.assertEqual(res["completion_status"], "completed")
            data = json.loads(Path(res["activity_log_path"]).read_text(encoding="utf-8"))
            self.assertEqual(data["activity_type"], "controlled_positive_loopback")
            self.assertEqual(data["target_host"], "127.0.0.1")
            self.assertEqual(data["target_rule"], "RULE_CONN_FREQ")
            self.assertEqual(data["connections_established"], 35)
            self.assertEqual(data["server_port"], 55555)

    def test_capture_5b2_failure_and_interruption_prevent_complete_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            ctrl_fail = _FakeController(out_dir=out_dir, session_id="SESS-5b2fail01")
            clock = [0.0]

            res_fail = run_batch_5b_loopback_positive_capture(
                ctrl=ctrl_fail,
                default_output_dir=out_dir,
                sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s),
                burst_fn=lambda **kw: {
                    "burst_status": "failed",
                    "target_connections": 35,
                    "connections_attempted": 35,
                    "connections_established": 20,
                    "connections_failed": 15,
                    "server_port": 55555,
                    "duration_seconds": 0.3,
                    "error": "RuntimeError: Loopback burst incomplete",
                },
                utc_now_fn=lambda: "2026-12-19T17:30:00.000Z",
                monotonic_fn=lambda: clock[0],
            )
            self.assertEqual(ctrl_fail.stop_calls, 1)
            self.assertTrue(res_fail["recorder_completed"])
            self.assertEqual(res_fail["completion_status"], "failed")
            self.assertEqual(res_fail["exit_code"], 1)

            ctrl_int = _FakeController(
                out_dir=out_dir,
                session_id="SESS-5b2int01",
                final_state="incomplete",
                sha256=None,
            )

            def raise_int(**kw: object) -> dict[str, object]:
                clock[0] += 0.1
                raise KeyboardInterrupt()

            res_int = run_batch_5b_loopback_positive_capture(
                ctrl=ctrl_int,
                default_output_dir=out_dir,
                sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s),
                burst_fn=raise_int,
                utc_now_fn=lambda: "2026-12-19T17:30:00.000Z",
                monotonic_fn=lambda: clock[0],
            )
            self.assertEqual(ctrl_int.stop_calls, 1)
            self.assertEqual(res_int["completion_status"], "interrupted")
            self.assertEqual(res_int["burst_status"], "interrupted")
            self.assertEqual(res_int["exit_code"], 1)

    def test_loopback_burst_pacing_interval_and_deadline(self) -> None:
        clock = [0.0]
        sleep_calls: list[float] = []

        class _C:
            def close(self) -> None:
                pass

        res = run_bounded_loopback_tcp_burst(
            target_connections=35,
            interval_seconds=0.1,
            overall_deadline_seconds=5.0,
            connect_fn=lambda h, p, t: _C(),
            sleep_fn=lambda s: (sleep_calls.append(s), clock.__setitem__(0, clock[0] + s)),
            monotonic_fn=lambda: clock[0],
        )
        self.assertEqual(res["burst_status"], "completed")
        self.assertEqual(res["connections_attempted"], 35)
        self.assertEqual(res["connections_established"], 35)
        self.assertEqual(len(sleep_calls), 34)
        self.assertTrue(all(s == 0.1 for s in sleep_calls))
        self.assertAlmostEqual(res["duration_seconds"], 3.4, places=2)

        ticks = iter([0.0, 0.0, 6.0, 6.0])
        res_dl = run_bounded_loopback_tcp_burst(
            target_connections=35,
            interval_seconds=0.1,
            overall_deadline_seconds=5.0,
            connect_fn=lambda h, p, t: _C(),
            monotonic_fn=lambda: next(ticks, 6.0),
        )
        self.assertEqual(res_dl["burst_status"], "failed")
        self.assertIn("deadline", res_dl["error"])

    def test_capture_5c2_beaconing_metadata_and_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            ctrl = _FakeController(out_dir=out_dir, session_id="SESS-5c2ok001")
            clock = [100.0]

            def fake_burst(**kwargs: object) -> dict[str, object]:
                self.assertEqual(kwargs["target_connections"], 7)
                self.assertEqual(kwargs["interval_seconds"], 11.0)
                self.assertEqual(kwargs["overall_deadline_seconds"], 90.0)
                clock[0] += 66.0
                return {
                    "burst_status": "completed",
                    "target_connections": 7,
                    "connections_attempted": 7,
                    "connections_established": 7,
                    "connections_failed": 0,
                    "server_port": 56789,
                    "duration_seconds": 66.0,
                    "error": None,
                }

            res = run_batch_5c_loopback_beaconing_capture(
                ctrl=ctrl,
                default_output_dir=out_dir,
                sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s),
                burst_fn=fake_burst,
                utc_now_fn=lambda: "2026-12-19T18:45:00.000Z",
                monotonic_fn=lambda: clock[0],
            )
            self.assertEqual(res["exit_code"], 0)
            self.assertTrue(res["healthy"])
            data = json.loads(Path(res["activity_log_path"]).read_text(encoding="utf-8"))
            self.assertEqual(data["activity_type"], "controlled_positive_loopback_beaconing")
            self.assertEqual(data["target_rule"], "RULE_BEACONING")
            self.assertEqual(data["target_connections"], 7)
            self.assertEqual(data["pacing_interval_seconds"], 11.0)

    def test_evaluate_session_completion_fails_on_upstream_discard_or_drop(self) -> None:
        """Recorder completion never masks upstream controller queue discards or drops."""
        from netsentry.capture.activity_log import evaluate_session_completion

        rec_ok = {
            "state": "completed",
            "sha256": "abc123",
            "queue_full_drops": 0,
            "invalid_record_drops": 0,
            "serialization_errors": 0,
            "write_errors": 0,
            "limit_drops": 0,
            "writer_failure_drops": 0,
        }
        ctrl_discarded = {
            "monitoring_state": "error",
            "last_error": "Consumer worker did not drain queued metadata before timeout.",
            "capture_processing": {
                "packets_received": 3523,
                "packets_enqueued": 3523,
                "packets_processed": 2291,
                "packets_dropped_queue_full": 0,
                "packets_discarded_shutdown": 1232,
                "processing_errors": 0,
            },
        }
        res = evaluate_session_completion(
            recorder_status=rec_ok,
            full_duration_completed=True,
            interrupted=False,
            run_error=None,
            activity_succeeded=True,
            controller_status=ctrl_discarded,
        )
        self.assertEqual(res["completion_status"], "failed")
        self.assertFalse(res["healthy_before_activity_log"])
        self.assertFalse(res["controller_ok"])
        self.assertIn("packets_discarded_shutdown=1232", res["failure_reason"])
        self.assertEqual(res["queue_counters"]["packets_discarded_shutdown"], 1232)

    def test_explicit_dns_wire_query_and_bounded_runner(self) -> None:
        """Explicit DNS wire builder and bounded runner validate resolver, spacing, and failure."""
        import struct
        from netsentry.capture.activity_log import (
            build_dns_udp_query,
            run_batch_5c4_dns_capture,
            run_bounded_explicit_dns_activity,
        )

        pkt = build_dns_udp_query("example.com", tx_id=0x1234)
        tx_id, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", pkt[:12])
        self.assertEqual(tx_id, 0x1234)
        self.assertEqual(flags, 0x0100)
        self.assertEqual((qdcount, ancount, nscount, arcount), (1, 0, 0, 0))
        self.assertIn(b"\x07example\x03com\x00", pkt[12:])

        with self.assertRaises(ValueError):
            run_bounded_explicit_dns_activity(resolver_ip="not-an-ip")

        clock = [0.0]
        seen = []

        def fake_send(host: str, resolver_ip: str, *, tx_id: int, timeout_seconds: float) -> bool:
            seen.append((host, resolver_ip, tx_id, timeout_seconds))
            return True

        res = run_bounded_explicit_dns_activity(
            resolver_ip="192.168.1.254",
            hosts=("example.com", "iana.org", "python.org"),
            interval_seconds=2.5,
            send_fn=fake_send,
            sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s),
            monotonic_fn=lambda: clock[0],
        )
        self.assertEqual(res["dns_activity_status"], "completed")
        self.assertEqual(res["resolver_ip"], "192.168.1.254")
        self.assertEqual(res["queries_attempted"], 3)
        self.assertEqual(res["queries_succeeded"], 3)
        self.assertEqual(res["queries_failed"], 0)
        self.assertEqual(res["duration_seconds"], 5.0)
        self.assertEqual([s[1] for s in seen], ["192.168.1.254"] * 3)

        fail_res = run_bounded_explicit_dns_activity(
            resolver_ip="192.168.1.254",
            hosts=("example.com",),
            send_fn=lambda *args, **kw: False,
        )
        self.assertEqual(fail_res["dns_activity_status"], "failed")
        self.assertIn("0 valid responses", fail_res["error"])

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            ctrl = _FakeController(out_dir=out_dir, session_id="SESS-5c4ok001")
            cap_res = run_batch_5c4_dns_capture(
                ctrl=ctrl,
                iface=r"\Device\NPF_{WIFI}",
                resolver_ip="192.168.1.254",
                hosts=("example.com", "iana.org"),
                interval_seconds=2.5,
                default_output_dir=out_dir,
                sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s),
                dns_fn=lambda **kw: {
                    "dns_activity_status": "completed",
                    "resolver_ip": kw["resolver_ip"],
                    "queries_attempted": 2,
                    "queries_succeeded": 2,
                    "queries_failed": 0,
                    "duration_seconds": 2.5,
                    "error": None,
                },
                utc_now_fn=lambda: "2026-12-20T06:00:00.000Z",
                monotonic_fn=lambda: clock[0],
            )
            self.assertEqual(cap_res["exit_code"], 0)
            self.assertTrue(cap_res["healthy"])
            act_data = json.loads(Path(cap_res["activity_log_path"]).read_text(encoding="utf-8"))
            self.assertEqual(act_data["activity_type"], "benign_explicit_dns_udp53")
            self.assertEqual(act_data["resolver_ip"], "192.168.1.254")
            self.assertEqual(act_data["pacing_interval_seconds"], 2.5)

    def test_short_https_sequence_and_batch_5c6_capture(self) -> None:
        """Short-lived HTTPS runner rejects redirects/oversized bodies and records telemetry."""
        from netsentry.capture.activity_log import (
            run_batch_5c6_short_https_capture,
            run_bounded_short_https_sequence,
        )

        class FakeSock:
            def __init__(self, ip: str) -> None:
                self._ip = ip

            def getpeername(self):
                return (self._ip, 443)

            def settimeout(self, _t: float) -> None:
                pass

        class FakeResp:
            def __init__(self, status: int, body: bytes) -> None:
                self.status = status
                self._body = body
                self._pos = 0

            def read(self, n: int) -> bytes:
                if self._pos >= len(self._body):
                    return b""
                chunk = self._body[self._pos : self._pos + n]
                self._pos += len(chunk)
                return chunk

            def close(self) -> None:
                pass

        class FakeConn:
            def __init__(self, host: str, status: int = 200, body: bytes = b"hello") -> None:
                self.host = host
                self.status = status
                self.body = body
                self.sock = FakeSock("93.184.215.14")
                self.headers_sent = None

            def request(self, method: str, target: str, headers=None) -> None:
                self.headers_sent = (method, target, headers)

            def getresponse(self) -> FakeResp:
                return FakeResp(self.status, self.body)

            def close(self) -> None:
                pass

        clock = [0.0]
        seq_res = run_bounded_short_https_sequence(
            allowed_hosts=("example.com", "example.org"),
            request_count=3,
            interval_seconds=2.0,
            connection_factory=lambda host, **kw: FakeConn(host, 200, b"x" * 128),
            sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s),
            utc_now_fn=lambda: "2026-12-20T06:30:00.000Z",
            monotonic_fn=lambda: clock[0],
        )
        self.assertEqual(seq_res["https_sequence_status"], "completed")
        self.assertEqual(seq_res["requests_succeeded"], 3)
        self.assertEqual(seq_res["requests_failed"], 0)
        self.assertEqual(seq_res["total_bytes_received"], 384)
        self.assertEqual(seq_res["requests"][0]["resolved_ip"], "93.184.215.14")

        redir_res = run_bounded_short_https_sequence(
            allowed_hosts=("example.com",),
            request_count=1,
            connection_factory=lambda host, **kw: FakeConn(host, 302, b""),
        )
        self.assertEqual(redir_res["https_sequence_status"], "failed")
        self.assertEqual(redir_res["requests_failed"], 1)

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            ctrl = _FakeController(out_dir=out_dir, session_id="SESS-5c6ok001")
            cap_res = run_batch_5c6_short_https_capture(
                ctrl=ctrl,
                iface=r"\Device\NPF_{WIFI}",
                allowed_hosts=("example.com", "example.org"),
                request_count=2,
                interval_seconds=2.0,
                default_output_dir=out_dir,
                sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s),
                https_seq_fn=lambda **kw: {
                    "https_sequence_status": "completed",
                    "requests_attempted": 2,
                    "requests_succeeded": 2,
                    "requests_failed": 0,
                    "total_bytes_received": 256,
                    "duration_seconds": 2.0,
                    "requests": [],
                    "error": None,
                },
                utc_now_fn=lambda: "2026-12-20T06:30:00.000Z",
                monotonic_fn=lambda: clock[0],
            )
            self.assertEqual(cap_res["exit_code"], 0)
            self.assertTrue(cap_res["healthy"])
            act_data = json.loads(Path(cap_res["activity_log_path"]).read_text(encoding="utf-8"))
            self.assertEqual(act_data["activity_type"], "benign_short_https_sequence")
            self.assertEqual(act_data["requests_succeeded"], 2)

    def test_batch_5c10_benign_loopback_tcp_session_and_capture(self) -> None:
        plan = (
            {"pattern": "short_single", "exchanges": 1, "response_bytes": 128, "turn_pause_seconds": 0.0, "idle_after_seconds": 0.01},
            {"pattern": "multi_exchange", "exchanges": 3, "response_bytes": 512, "turn_pause_seconds": 0.01, "idle_after_seconds": 0.0},
        )
        res = run_bounded_benign_loopback_tcp_session(
            connection_plan=plan,
            overall_deadline_seconds=10.0,
        )
        self.assertEqual(res["session_status"], "completed")
        self.assertEqual(res["connections_attempted"], 2)
        self.assertEqual(res["connections_succeeded"], 2)
        self.assertEqual(res["connections_failed"], 0)
        self.assertGreater(res["server_port"], 0)
        self.assertEqual(res["total_response_bytes_received"], 128 + 3 * 512)
        self.assertEqual(len(res["connections"]), 2)
        self.assertTrue(all(c["client_port"] > 0 for c in res["connections"]))

        clock = [0.0]
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            ctrl = _FakeController(out_dir=out_dir, session_id="SESS-5c10ok01")
            cap_res = run_batch_5c10_benign_loopback_capture(
                ctrl=ctrl,
                iface=r"\Device\NPF_Loopback",
                connection_plan=plan,
                default_output_dir=out_dir,
                sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s),
                session_fn=lambda **kw: {
                    "session_status": "completed",
                    "server_port": 55555,
                    "connections_attempted": 2,
                    "connections_succeeded": 2,
                    "connections_failed": 0,
                    "total_request_bytes_sent": 40,
                    "total_response_bytes_received": 1664,
                    "duration_seconds": 0.5,
                    "connections": [],
                    "error": None,
                },
                utc_now_fn=lambda: "2026-12-20T07:45:00.000Z",
                monotonic_fn=lambda: clock[0],
            )
            self.assertEqual(cap_res["exit_code"], 0)
            self.assertTrue(cap_res["healthy"])
            act_data = json.loads(Path(cap_res["activity_log_path"]).read_text(encoding="utf-8"))
            self.assertEqual(act_data["activity_type"], "benign_controlled_loopback_tcp")
            self.assertEqual(act_data["server_ip"], "127.0.0.1")
            self.assertEqual(act_data["connections_succeeded"], 2)

    def test_batch_5c12_benign_loopback_udp_session_and_capture(self) -> None:
        plan = (
            {"pattern": "short_single", "exchanges": 1, "request_bytes": 40, "response_bytes": 64, "turn_pause_seconds": 0.0, "idle_after_seconds": 0.01},
            {"pattern": "multi_exchange", "exchanges": 3, "request_bytes": 64, "response_bytes": 192, "turn_pause_seconds": 0.01, "idle_after_seconds": 0.0},
        )
        res = run_bounded_benign_loopback_udp_session(
            connection_plan=plan,
            overall_deadline_seconds=10.0,
        )
        self.assertEqual(res["session_status"], "completed")
        self.assertEqual(res["connections_attempted"], 2)
        self.assertEqual(res["connections_succeeded"], 2)
        self.assertEqual(res["connections_failed"], 0)
        self.assertGreater(res["server_port"], 0)
        self.assertEqual(res["total_response_bytes_received"], 64 + 3 * 192)
        self.assertEqual(len(res["connections"]), 2)
        self.assertTrue(all(c["client_port"] > 0 for c in res["connections"]))

        clock = [0.0]
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            ctrl = _FakeController(out_dir=out_dir, session_id="SESS-5c12ok01")
            cap_res = run_batch_5c12_benign_udp_capture(
                ctrl=ctrl,
                iface=r"\Device\NPF_Loopback",
                connection_plan=plan,
                default_output_dir=out_dir,
                sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s),
                session_fn=lambda **kw: {
                    "session_status": "completed",
                    "server_port": 56666,
                    "connections_attempted": 2,
                    "connections_succeeded": 2,
                    "connections_failed": 0,
                    "total_request_bytes_sent": 232,
                    "total_response_bytes_received": 640,
                    "duration_seconds": 0.5,
                    "connections": [],
                    "error": None,
                },
                utc_now_fn=lambda: "2026-12-20T08:20:00.000Z",
                monotonic_fn=lambda: clock[0],
            )
            self.assertEqual(cap_res["exit_code"], 0)
            self.assertTrue(cap_res["healthy"])
            act_data = json.loads(Path(cap_res["activity_log_path"]).read_text(encoding="utf-8"))
            self.assertEqual(act_data["activity_type"], "benign_controlled_loopback_udp")
            self.assertEqual(act_data["server_ip"], "127.0.0.1")
            self.assertEqual(act_data["connections_succeeded"], 2)

    def test_batch_5c16_b1_b2_plans_and_asymmetric_burst(self) -> None:
        self.assertEqual(len(DEFAULT_BATCH_5C16_B1_UDP_PLAN), 10)
        self.assertEqual(len(DEFAULT_BATCH_5C16_B2_UDP_PLAN), 7)
        for spec in DEFAULT_BATCH_5C16_B1_UDP_PLAN + DEFAULT_BATCH_5C16_B2_UDP_PLAN:
            self.assertLessEqual(spec["request_bytes"], 1400)
            self.assertLessEqual(spec["response_bytes"], 1400)

        with self.assertRaises(ValueError):
            run_bounded_benign_loopback_udp_session(
                connection_plan=[{"pattern": "bad", "exchanges": 1, "request_bytes": 40, "response_bytes": 1401}]
            )

        b2_mini = (
            {"pattern": "b2_asymmetric_burst", "exchanges": 1, "response_count": 4, "burst_pause_seconds": 0.01, "request_bytes": 48, "response_bytes": 160, "turn_pause_seconds": 0.0, "idle_after_seconds": 0.0},
        )
        res = run_bounded_benign_loopback_udp_session(
            connection_plan=b2_mini, overall_deadline_seconds=10.0
        )
        self.assertEqual(res["session_status"], "completed")
        self.assertEqual(res["connections"][0]["response_datagrams_expected"], 4)
        self.assertEqual(res["connections"][0]["response_datagrams_received"], 4)
        self.assertEqual(res["connections"][0]["server_datagrams_sent"], 4)
        self.assertEqual(res["total_response_bytes_received"], 4 * 160)

    def test_batch_5c17_p1_and_p2_udp_generators_and_capture(self) -> None:
        p1 = run_bounded_p1_udp_fanout(
            target_ports_count=30,
            probe_bytes=64,
            pacing_seconds=0.0,
            overall_deadline_seconds=10.0,
        )
        self.assertEqual(p1["session_status"], "completed")
        self.assertEqual(p1["probes_succeeded"], 30)
        self.assertEqual(len(set(p1["server_ports"])), 30)

        clock = [0.0]
        p2 = run_bounded_p2_udp_beaconing(
            exchanges=6,
            interval_seconds=10.0,
            request_bytes=64,
            response_bytes=80,
            overall_deadline_seconds=80.0,
            sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s),
            monotonic_fn=lambda: clock[0],
        )
        self.assertEqual(p2["session_status"], "completed")
        self.assertEqual(p2["exchanges_succeeded"], 6)
        self.assertGreater(p2["client_port"], 0)
        self.assertGreater(p2["server_port"], 0)

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            ctrl = _FakeController(out_dir=out_dir, session_id="SESS-5c17p1")
            cap = run_batch_5c17_udp_positive_capture(
                ctrl=ctrl,
                scenario="P1",
                default_output_dir=out_dir,
                sleep_fn=lambda s: clock.__setitem__(0, clock[0] + s),
                p1_fn=lambda **kw: {
                    "session_status": "completed",
                    "probes_attempted": 35,
                    "probes_succeeded": 35,
                    "probes_failed": 0,
                    "duration_seconds": 2.8,
                    "probes": [],
                    "error": None,
                },
                utc_now_fn=lambda: "2026-12-20T09:20:00.000Z",
                monotonic_fn=lambda: clock[0],
            )
            self.assertEqual(cap["exit_code"], 0)
            self.assertTrue(cap["healthy"])

    def test_batch_5c18_b3_plan_and_p3_udp_volume(self) -> None:
        self.assertEqual(len(DEFAULT_BATCH_5C18_B3_UDP_PLAN), 9)
        for spec in DEFAULT_BATCH_5C18_B3_UDP_PLAN:
            self.assertLessEqual(spec["request_bytes"], 1400)
            self.assertLessEqual(spec["response_bytes"], 1400)

        p3 = run_bounded_p3_udp_volume(
            datagram_count=105,
            datagram_bytes=1100,
            pacing_seconds=0.0,
            overall_deadline_seconds=10.0,
        )
        self.assertEqual(p3["session_status"], "completed")
        self.assertEqual(p3["datagrams_sent"], 105)
        self.assertEqual(p3["total_app_bytes_sent"], 105 * 1100)
        self.assertGreater(p3["client_port"], 0)
        self.assertGreater(p3["server_port"], 0)

    def test_batch_5c16_udp_helper_incomplete_server_termination_fails_closed(self) -> None:
        """If UDP helper server thread stays alive after join, session fails and hides stats."""
        import threading
        from unittest.mock import patch

        real_thread_cls = threading.Thread

        class _NeverTerminatingThread:
            def __init__(self, *args, **kwargs):
                self._inner = real_thread_cls(*args, **kwargs)

            def start(self) -> None:
                self._inner.start()

            def join(self, timeout=None) -> None:
                self._inner.join(timeout=timeout)

            def is_alive(self) -> bool:
                return True

        mini_plan = (
            {
                "pattern": "b2_asymmetric_burst",
                "exchanges": 1,
                "response_count": 4,
                "burst_pause_seconds": 0.0,
                "request_bytes": 48,
                "response_bytes": 160,
                "turn_pause_seconds": 0.0,
                "idle_after_seconds": 0.0,
            },
        )
        with patch("netsentry.capture.activity_log.threading.Thread", _NeverTerminatingThread):
            res = run_bounded_benign_loopback_udp_session(
                connection_plan=mini_plan,
                overall_deadline_seconds=10.0,
            )
        self.assertEqual(res["session_status"], "failed")
        self.assertFalse(res["server_thread_terminated"])
        self.assertIn("did not terminate", res["error"])
        self.assertIsNone(res["connections"][0]["server_datagrams_sent"])


if __name__ == "__main__":
    unittest.main()
