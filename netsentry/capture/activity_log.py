"""Helpers for non-overwriting activity-log persistence and counter validation."""

from __future__ import annotations

from datetime import datetime, timezone
import http.client
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import threading
import time
from typing import Any, Callable, Mapping, Optional
from urllib.parse import urlsplit
import uuid

REQUIRED_DROP_ERROR_COUNTERS: tuple[str, ...] = (
    "queue_full_drops",
    "invalid_record_drops",
    "serialization_errors",
    "write_errors",
    "limit_drops",
    "writer_failure_drops",
)


def atomic_write_new_json(path: Path | str, payload: Mapping[str, Any]) -> None:
    """Atomically write JSON to a new file without overwriting an existing destination.

    Writes complete JSON to a temporary sibling file in ``path.parent``, flushes
    and fsyncs it, and publishes it via ``os.link`` so an existing destination
    atomically raises ``FileExistsError`` without a check-then-replace race.
    """
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        raise FileExistsError(f"Refusing to overwrite existing activity log: {dest}")

    tmp_path = dest.with_name(f"{dest.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        with tmp_path.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.link(tmp_path, dest)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def validate_drop_error_counters(
    recorder_status: Mapping[str, Any],
) -> tuple[bool, dict[str, Any], list[str]]:
    """Require all six recorder drop/error counters to be exact ``int`` zeros."""
    counters: dict[str, Any] = {}
    issues: list[str] = []

    for key in REQUIRED_DROP_ERROR_COUNTERS:
        if key not in recorder_status:
            counters[key] = None
            issues.append(f"{key}: missing")
            continue

        val = recorder_status[key]
        counters[key] = val
        if val is None:
            issues.append(f"{key}: null")
        elif type(val) is not int:
            issues.append(f"{key}: invalid_type({type(val).__name__})")
        elif val != 0:
            issues.append(f"{key}: nonzero({val})")

    return (len(issues) == 0), counters, issues


def evaluate_session_completion(
    *,
    recorder_status: Mapping[str, Any],
    full_duration_completed: bool,
    interrupted: bool,
    run_error: Optional[str],
    activity_succeeded: bool = True,
    activity_failure_reason: Optional[str] = None,
    controller_status: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    """Evaluate recorder and controller completion without masking upstream drops."""
    counters_ok, counters, counter_issues = validate_drop_error_counters(recorder_status)
    recorder_completed = (
        recorder_status.get("state") == "completed"
        and bool(recorder_status.get("sha256"))
    )

    queue_issues: list[str] = []
    queue_counters: dict[str, Any] = {}
    controller_ok = True
    if isinstance(controller_status, Mapping):
        mon_state = controller_status.get("monitoring_state")
        last_err = controller_status.get("last_error")
        cp = controller_status.get("capture_processing")
        if isinstance(cp, Mapping):
            for key in (
                "packets_received",
                "packets_enqueued",
                "packets_processed",
                "packets_dropped_queue_full",
                "packets_discarded_shutdown",
                "processing_errors",
                "queue_high_watermark",
                "queue_capacity",
            ):
                if key in cp:
                    queue_counters[key] = cp.get(key)
            dropped_q = int(cp.get("packets_dropped_queue_full") or 0)
            discarded_q = int(cp.get("packets_discarded_shutdown") or 0)
            proc_errs = int(cp.get("processing_errors") or 0)
            if dropped_q > 0:
                queue_issues.append(f"packets_dropped_queue_full={dropped_q}")
            if discarded_q > 0:
                queue_issues.append(f"packets_discarded_shutdown={discarded_q}")
            if proc_errs > 0:
                queue_issues.append(f"processing_errors={proc_errs}")
        if mon_state == "error":
            queue_issues.append(
                f"monitoring_state=error ({last_err or 'unspecified'})"
            )
        controller_ok = len(queue_issues) == 0

    healthy_before_activity_log = (
        run_error is None
        and not interrupted
        and full_duration_completed
        and activity_succeeded
        and recorder_completed
        and counters_ok
        and controller_ok
    )

    if healthy_before_activity_log:
        completion_status = "completed"
        failure_reason = None
    elif interrupted:
        completion_status = "interrupted"
        failure_reason = run_error or "Session interrupted before full duration completed"
    else:
        completion_status = "failed"
        reasons: list[str] = []
        if run_error:
            reasons.append(run_error)
        if not activity_succeeded:
            reasons.append(activity_failure_reason or "controlled_activity_failed")
        if recorder_status.get("state") != "completed":
            reasons.append(f"recorder_state={recorder_status.get('state')}")
        elif not recorder_status.get("sha256"):
            reasons.append("missing_sha256")
        if recorder_status.get("reason"):
            reasons.append(f"recorder_reason={recorder_status.get('reason')}")
        if counter_issues:
            reasons.append(f"counter_issues=[{', '.join(counter_issues)}]")
        if queue_issues:
            reasons.append(f"queue_issues=[{', '.join(queue_issues)}]")
        if not full_duration_completed:
            reasons.append("timing_incomplete")
        failure_reason = "; ".join(reasons) if reasons else "Unknown failure"

    return {
        "completion_status": completion_status,
        "failure_reason": failure_reason,
        "recorder_completed": recorder_completed,
        "counters_ok": counters_ok,
        "counters": counters,
        "counter_issues": counter_issues,
        "controller_ok": controller_ok,
        "queue_counters": queue_counters,
        "queue_issues": queue_issues,
        "healthy_before_activity_log": healthy_before_activity_log,
    }


def _default_utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _default_sleep_interruptible(seconds: float) -> None:
    deadline = time.monotonic() + seconds
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(1.0, remaining))


def run_batch_4d3_capture(
    *,
    ctrl: Any,
    iface: str,
    service_description: str,
    playback_quality: str,
    default_output_dir: Path | str = "data/corpus/local/recordings",
    pre_roll_target_seconds: float = 60.0,
    playback_target_seconds: float = 480.0,
    post_roll_target_seconds: float = 60.0,
    sleep_fn: Callable[[float], None] = _default_sleep_interruptible,
    input_fn: Callable[[str], str] = input,
    utc_now_fn: Callable[[], str] = _default_utc_now,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Execute the Batch 4D3 pre-roll / playback / post-roll capture lifecycle."""
    start_attempted = False
    full_duration_completed = False
    interrupted = False
    run_errors: list[str] = []
    final_status: Optional[Mapping[str, Any]] = None

    session_id: Optional[str] = None
    recording_started_utc: Optional[str] = None
    pre_roll_completed_utc: Optional[str] = None
    activity_started_utc: Optional[str] = None
    playback_timer_completed_utc: Optional[str] = None
    activity_ended_utc: Optional[str] = None
    recording_ended_utc: Optional[str] = None

    pre_roll_seconds: Optional[float] = None
    pre_activity_confirmation_delay_seconds: Optional[float] = None
    playback_timer_seconds: Optional[float] = None
    post_playback_confirmation_delay_seconds: Optional[float] = None
    post_roll_seconds: Optional[float] = None

    try:
        start_attempted = True
        st0 = ctrl.start(iface)
        rec0 = st0.get("components", {}).get("metadata_recording", {})
        session_id = rec0.get("session_id")
        if rec0.get("state") != "recording" or not session_id:
            raise RuntimeError(f"Metadata recorder failed to start: {rec0}")

        recording_started_utc = rec0.get("started_at_utc") or utc_now_fn()
        print(f"SESSION_ID: {session_id}", flush=True)
        print(f"RECORDING_STARTED_UTC: {recording_started_utc}", flush=True)
        print(
            f"Pre-roll background capture: waiting {int(pre_roll_target_seconds)} seconds "
            "(do NOT start playback yet)...",
            flush=True,
        )

        t_pre_start = monotonic_fn()
        try:
            sleep_fn(pre_roll_target_seconds)
            pre_roll_completed_utc = utc_now_fn()
        finally:
            pre_roll_seconds = round(monotonic_fn() - t_pre_start, 3)

        t_pre_confirm_start = monotonic_fn()
        try:
            input_fn(
                "Pre-roll complete. Start your media playback now, "
                "then press ENTER immediately: "
            )
            activity_started_utc = utc_now_fn()
        finally:
            pre_activity_confirmation_delay_seconds = round(
                monotonic_fn() - t_pre_confirm_start, 3
            )

        print(f"ACTIVITY_STARTED_UTC: {activity_started_utc}", flush=True)
        print(
            f"Streaming activity window: waiting {int(playback_target_seconds)} seconds "
            "(8-minute timer)...",
            flush=True,
        )

        t_play_start = monotonic_fn()
        try:
            sleep_fn(playback_target_seconds)
            playback_timer_completed_utc = utc_now_fn()
        finally:
            playback_timer_seconds = round(monotonic_fn() - t_play_start, 3)

        t_post_confirm_start = monotonic_fn()
        try:
            input_fn(
                "8-minute playback timer complete. Stop/pause playback now, "
                "then press ENTER immediately: "
            )
            activity_ended_utc = utc_now_fn()
        finally:
            post_playback_confirmation_delay_seconds = round(
                monotonic_fn() - t_post_confirm_start, 3
            )

        print(f"ACTIVITY_ENDED_UTC: {activity_ended_utc}", flush=True)
        print(
            f"Post-roll background capture: waiting {int(post_roll_target_seconds)} seconds...",
            flush=True,
        )

        t_post_start = monotonic_fn()
        try:
            sleep_fn(post_roll_target_seconds)
        finally:
            post_roll_seconds = round(monotonic_fn() - t_post_start, 3)

        full_duration_completed = (
            pre_roll_seconds is not None
            and pre_roll_seconds >= pre_roll_target_seconds
            and playback_timer_seconds is not None
            and playback_timer_seconds >= playback_target_seconds
            and post_roll_seconds is not None
            and post_roll_seconds >= post_roll_target_seconds
            and activity_started_utc is not None
            and activity_ended_utc is not None
        )
    except KeyboardInterrupt:
        interrupted = True
        run_errors.append("Interrupted by user (Ctrl+C)")
    except EOFError:
        interrupted = True
        run_errors.append("Input stream closed before confirmation (EOF)")
    except Exception as exc:
        run_errors.append(f"{type(exc).__name__}: {exc}")
    finally:
        if start_attempted:
            should_stop = True
            try:
                st_cur = ctrl.get_status()
                final_status = st_cur
                if st_cur.get("monitoring_state") not in {
                    "running",
                    "starting",
                    "stopping",
                }:
                    should_stop = False
            except Exception as status_exc:
                run_errors.append(
                    f"Pre-stop status error: {type(status_exc).__name__}: {status_exc}"
                )

            if should_stop:
                try:
                    final_status = ctrl.stop()
                except Exception as stop_exc:
                    run_errors.append(
                        f"Stop error: {type(stop_exc).__name__}: {stop_exc}"
                    )
                    try:
                        final_status = ctrl.get_status()
                    except Exception as post_status_exc:
                        run_errors.append(
                            "Post-stop status error: "
                            f"{type(post_status_exc).__name__}: {post_status_exc}"
                        )
        recording_ended_utc = utc_now_fn()

    rec = (final_status or {}).get("components", {}).get("metadata_recording", {})
    if not isinstance(rec, Mapping):
        rec = {}

    resolved_session_id = rec.get("session_id") or session_id
    resolved_rec_start = rec.get("started_at_utc") or recording_started_utc
    resolved_rec_end = rec.get("ended_at_utc") or recording_ended_utc
    combined_run_error = "; ".join(run_errors) if run_errors else None

    eval_res = evaluate_session_completion(
        recorder_status=rec,
        full_duration_completed=full_duration_completed,
        interrupted=interrupted,
        run_error=combined_run_error,
    )
    completion_status = eval_res["completion_status"]
    failure_reason = eval_res["failure_reason"]
    recorder_completed = eval_res["recorder_completed"]
    drops = eval_res["counters"]

    activity_path: Optional[Path] = None
    activity_log_status = "SKIPPED_NO_SESSION_ID"
    activity_write_error: Optional[str] = None
    if resolved_session_id:
        out_dir = Path(rec.get("output_dir") or default_output_dir)
        sid_str = str(resolved_session_id)
        fname = (
            f"{sid_str}.activity.json"
            if sid_str.startswith("SESS-")
            else f"SESS-{sid_str}.activity.json"
        )
        activity_path = out_dir / fname
        activity_payload = {
            "session_id": resolved_session_id,
            "activity_type": "media_streaming",
            "service_description": service_description,
            "playback_quality": playback_quality,
            "recording_started_at_utc": resolved_rec_start,
            "pre_roll_completed_at_utc": pre_roll_completed_utc,
            "activity_started_at_utc": activity_started_utc,
            "playback_timer_completed_at_utc": playback_timer_completed_utc,
            "activity_ended_at_utc": activity_ended_utc,
            "recording_ended_at_utc": resolved_rec_end,
            "pre_roll_seconds": pre_roll_seconds,
            "pre_activity_confirmation_delay_seconds": pre_activity_confirmation_delay_seconds,
            "playback_timer_seconds": playback_timer_seconds,
            "post_playback_confirmation_delay_seconds": post_playback_confirmation_delay_seconds,
            "post_roll_seconds": post_roll_seconds,
            "timing_note": (
                "playback_timer_seconds reflects the intended playback timer; "
                "user confirmation timestamps provide approximate activity boundaries "
                "and confirmation delays are tracked separately."
            ),
            "completion_status": completion_status,
            "interruption_or_failure_reason": failure_reason,
            "records_written": rec.get("records_written"),
            "bytes_written": rec.get("bytes_written"),
            "sha256": rec.get("sha256"),
            "queue_counters": eval_res.get("queue_counters", {}),
        }
        try:
            atomic_write_new_json(activity_path, activity_payload)
            activity_log_status = "WRITTEN"
        except Exception as write_exc:
            activity_log_status = "FAILED"
            activity_write_error = f"{type(write_exc).__name__}: {write_exc}"

    healthy = bool(eval_res["healthy_before_activity_log"]) and activity_log_status == "WRITTEN"

    print("\n=== BATCH 4D3 RECORDING SUMMARY ===", flush=True)
    print(f"SESSION_ID: {resolved_session_id}", flush=True)
    print(f"COMPLETION_STATUS: {completion_status}", flush=True)
    print(f"RECORDER_COMPLETED: {recorder_completed}", flush=True)
    print(f"ACTIVITY_LOG_STATUS: {activity_log_status}", flush=True)
    print(f"RECORDING_STARTED_UTC: {resolved_rec_start}", flush=True)
    print(f"PRE_ROLL_COMPLETED_UTC: {pre_roll_completed_utc}", flush=True)
    print(f"ACTIVITY_STARTED_UTC: {activity_started_utc}", flush=True)
    print(f"PLAYBACK_TIMER_COMPLETED_UTC: {playback_timer_completed_utc}", flush=True)
    print(f"ACTIVITY_ENDED_UTC: {activity_ended_utc}", flush=True)
    print(f"RECORDING_ENDED_UTC: {resolved_rec_end}", flush=True)
    print(f"PRE_ROLL_SECONDS: {pre_roll_seconds}", flush=True)
    print(
        f"PRE_ACTIVITY_CONFIRMATION_DELAY_SECONDS: "
        f"{pre_activity_confirmation_delay_seconds}",
        flush=True,
    )
    print(f"PLAYBACK_TIMER_SECONDS: {playback_timer_seconds}", flush=True)
    print(
        f"POST_PLAYBACK_CONFIRMATION_DELAY_SECONDS: "
        f"{post_playback_confirmation_delay_seconds}",
        flush=True,
    )
    print(f"POST_ROLL_SECONDS: {post_roll_seconds}", flush=True)
    print(f"FINAL_STATE: {rec.get('state')}", flush=True)
    print(f"RECORDS_WRITTEN: {rec.get('records_written')}", flush=True)
    print(f"BYTES_WRITTEN: {rec.get('bytes_written')}", flush=True)
    print(
        f"QUEUE_HIGH_WATERMARK: {rec.get('queue_high_watermark')} / "
        f"{rec.get('queue_capacity')}",
        flush=True,
    )
    print(f"SHA256: {rec.get('sha256')}", flush=True)
    print(f"REASON: {failure_reason}", flush=True)
    print(f"DROP_ERROR_COUNTERS: {json.dumps(drops)}", flush=True)
    print(f"COUNTER_ISSUES: {json.dumps(eval_res['counter_issues'])}", flush=True)
    print(f"QUEUE_COUNTERS: {json.dumps(eval_res.get('queue_counters', {}))}", flush=True)
    print(f"QUEUE_ISSUES: {json.dumps(eval_res.get('queue_issues', []))}", flush=True)
    print(f"JSONL_PATH: {rec.get('jsonl_path')}", flush=True)
    print(f"SIDECAR_PATH: {rec.get('sidecar_path')}", flush=True)
    print(f"ACTIVITY_LOG_PATH: {activity_path}", flush=True)
    print(f"ACTIVITY_LOG_ERROR: {activity_write_error}", flush=True)
    print(
        f"SESSION_STATUS: {'COMPLETE_PASS' if healthy else 'INCOMPLETE_OR_DEGRADED'}",
        flush=True,
    )

    return {
        "healthy": healthy,
        "exit_code": 0 if healthy else 1,
        "session_id": resolved_session_id,
        "completion_status": completion_status,
        "recorder_completed": recorder_completed,
        "activity_log_status": activity_log_status,
        "activity_log_path": str(activity_path) if activity_path else None,
        "activity_write_error": activity_write_error,
        "failure_reason": failure_reason,
    }


DEFAULT_BATCH_4D4_URL = "https://speed.cloudflare.com/__down?bytes=25000000"
DEFAULT_BATCH_4D4_TARGET_BYTES = 25_000_000
DEFAULT_DOWNLOAD_CHUNK_BYTES = 65_536
DEFAULT_CONNECT_TIMEOUT_SECONDS = 10.0
DEFAULT_READ_TIMEOUT_SECONDS = 30.0
DEFAULT_OVERALL_DEADLINE_SECONDS = 120.0


def _sanitize_error_message(exc: BaseException, url: str) -> str:
    msg = str(exc)
    if url and url in msg:
        msg = msg.replace(url, "<redacted-url>")
    parts = urlsplit(url) if url else None
    if parts and parts.netloc and parts.netloc in msg:
        msg = msg.replace(parts.netloc, "<redacted-host>")
    return f"{type(exc).__name__}: {msg}" if msg else type(exc).__name__


def run_bounded_https_download(
    *,
    url: str = DEFAULT_BATCH_4D4_URL,
    target_bytes: int = DEFAULT_BATCH_4D4_TARGET_BYTES,
    chunk_bytes: int = DEFAULT_DOWNLOAD_CHUNK_BYTES,
    connect_timeout_seconds: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
    read_timeout_seconds: float = DEFAULT_READ_TIMEOUT_SECONDS,
    overall_deadline_seconds: float = DEFAULT_OVERALL_DEADLINE_SECONDS,
    connection_factory: Optional[Callable[..., Any]] = None,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Perform one bounded HTTPS GET, streaming and discarding chunks without retries.

    Enforces TLS verification, no automatic redirects, bounded chunk reads,
    strict Content-Length validation (when present), strict byte-limit
    enforcement while streaming, connect/read timeouts, and an overall deadline.
    """
    if type(target_bytes) is not int or target_bytes <= 0:
        raise ValueError("target_bytes must be a positive integer.")
    if type(chunk_bytes) is not int or not (1 <= chunk_bytes <= DEFAULT_DOWNLOAD_CHUNK_BYTES):
        raise ValueError(
            f"chunk_bytes must be an integer in [1, {DEFAULT_DOWNLOAD_CHUNK_BYTES}]."
        )

    parsed = urlsplit(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError("url must be a valid https:// URL with a hostname.")

    request_target = parsed.path or "/"
    if parsed.query:
        request_target = f"{request_target}?{parsed.query}"

    host = parsed.hostname
    port = parsed.port or 443

    t_start = monotonic_fn()
    bytes_received = 0
    http_status: Optional[int] = None
    conn: Any = None
    resp: Any = None

    def _check_deadline() -> None:
        if (monotonic_fn() - t_start) > overall_deadline_seconds:
            raise TimeoutError(
                f"Overall download deadline ({overall_deadline_seconds}s) exceeded."
            )

    try:
        _check_deadline()
        if connection_factory is not None:
            conn = connection_factory(
                host,
                port=port,
                timeout=connect_timeout_seconds,
            )
        else:
            ssl_ctx = ssl.create_default_context()
            conn = http.client.HTTPSConnection(
                host,
                port=port,
                timeout=connect_timeout_seconds,
                context=ssl_ctx,
            )

        conn.request("GET", request_target, headers={"Accept-Encoding": "identity"})
        _check_deadline()
        if getattr(conn, "sock", None) is not None:
            conn.sock.settimeout(read_timeout_seconds)

        resp = conn.getresponse()
        http_status = getattr(resp, "status", None)
        if type(http_status) is not int:
            raise ValueError("Invalid HTTP response status.")

        if http_status in {301, 302, 303, 307, 308}:
            raise RuntimeError(f"Unexpected HTTP redirect status ({http_status}).")
        if http_status != 200:
            raise RuntimeError(f"Unexpected HTTP status ({http_status}).")

        raw_cl = resp.getheader("Content-Length") if hasattr(resp, "getheader") else None
        if raw_cl is not None:
            cl_str = str(raw_cl).strip()
            if not cl_str.isdigit():
                raise ValueError("Malformed Content-Length header.")
            declared_length = int(cl_str)
            if declared_length != target_bytes:
                raise ValueError(
                    f"Declared Content-Length ({declared_length}) != target_bytes ({target_bytes})."
                )

        while True:
            _check_deadline()
            remaining = target_bytes - bytes_received
            to_read = min(chunk_bytes, remaining + 1)
            chunk = resp.read(to_read)
            if chunk is None:
                raise ValueError("Response stream returned None instead of bytes.")
            if not isinstance(chunk, (bytes, bytearray)):
                raise TypeError("Response stream returned non-bytes chunk.")
            if len(chunk) == 0:
                break
            if len(chunk) > to_read:
                raise ValueError(
                    f"Unbounded response read detected ({len(chunk)} > {to_read})."
                )
            bytes_received += len(chunk)
            # Immediately drop reference; never retain downloaded bytes in memory or disk.
            del chunk
            if bytes_received > target_bytes:
                raise ValueError(
                    f"Response exceeded target_bytes ({bytes_received} > {target_bytes})."
                )
            _check_deadline()

        if bytes_received != target_bytes:
            raise ValueError(
                f"Response truncated: received {bytes_received} of {target_bytes} bytes."
            )

        return {
            "download_status": "completed",
            "target_bytes": target_bytes,
            "bytes_received": bytes_received,
            "http_status": http_status,
            "duration_seconds": round(max(0.0, monotonic_fn() - t_start), 3),
            "error": None,
        }
    except (KeyboardInterrupt, EOFError):
        raise
    except Exception as exc:
        return {
            "download_status": "failed",
            "target_bytes": target_bytes,
            "bytes_received": bytes_received,
            "http_status": http_status,
            "duration_seconds": round(max(0.0, monotonic_fn() - t_start), 3),
            "error": _sanitize_error_message(exc, url),
        }
    finally:
        if resp is not None:
            try:
                resp.close()
            except Exception:
                pass
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def run_batch_4d4_capture(
    *,
    ctrl: Any,
    iface: str,
    url: str = DEFAULT_BATCH_4D4_URL,
    target_bytes: int = DEFAULT_BATCH_4D4_TARGET_BYTES,
    default_output_dir: Path | str = "data/corpus/local/recordings",
    pre_roll_target_seconds: float = 60.0,
    post_roll_target_seconds: float = 60.0,
    sleep_fn: Callable[[float], None] = _default_sleep_interruptible,
    download_fn: Callable[..., Mapping[str, Any]] = run_bounded_https_download,
    utc_now_fn: Callable[[], str] = _default_utc_now,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Execute the Batch 4D4 pre-roll / bounded HTTPS download / post-roll lifecycle."""
    start_attempted = False
    full_duration_completed = False
    interrupted = False
    run_errors: list[str] = []
    final_status: Optional[Mapping[str, Any]] = None

    session_id: Optional[str] = None
    recording_started_utc: Optional[str] = None
    pre_roll_completed_utc: Optional[str] = None
    download_started_utc: Optional[str] = None
    download_ended_utc: Optional[str] = None
    post_roll_completed_utc: Optional[str] = None
    recording_ended_utc: Optional[str] = None

    pre_roll_seconds: Optional[float] = None
    download_duration_seconds: Optional[float] = None
    post_roll_seconds: Optional[float] = None

    download_status = "not_started"
    bytes_received: Optional[int] = None
    http_status: Optional[int] = None
    download_error: Optional[str] = None

    try:
        start_attempted = True
        st0 = ctrl.start(iface)
        rec0 = st0.get("components", {}).get("metadata_recording", {})
        session_id = rec0.get("session_id")
        if rec0.get("state") != "recording" or not session_id:
            raise RuntimeError(f"Metadata recorder failed to start: {rec0}")

        recording_started_utc = rec0.get("started_at_utc") or utc_now_fn()
        print(f"SESSION_ID: {session_id}", flush=True)
        print(f"RECORDING_STARTED_UTC: {recording_started_utc}", flush=True)
        print(
            f"Pre-roll background capture: waiting {int(pre_roll_target_seconds)} seconds...",
            flush=True,
        )

        t_pre_start = monotonic_fn()
        try:
            sleep_fn(pre_roll_target_seconds)
            pre_roll_completed_utc = utc_now_fn()
        finally:
            pre_roll_seconds = round(monotonic_fn() - t_pre_start, 3)

        download_started_utc = utc_now_fn()
        print(f"DOWNLOAD_STARTED_UTC: {download_started_utc}", flush=True)
        t_dl_start = monotonic_fn()
        try:
            dl_res = download_fn(url=url, target_bytes=target_bytes)
            download_ended_utc = utc_now_fn()
            download_status = str(dl_res.get("download_status") or "failed")
            bytes_received = dl_res.get("bytes_received")
            http_status = dl_res.get("http_status")
            download_error = dl_res.get("error")
            if dl_res.get("duration_seconds") is not None:
                download_duration_seconds = float(dl_res["duration_seconds"])
            else:
                download_duration_seconds = round(monotonic_fn() - t_dl_start, 3)
        except (KeyboardInterrupt, EOFError):
            download_ended_utc = utc_now_fn()
            download_duration_seconds = round(monotonic_fn() - t_dl_start, 3)
            download_status = "interrupted"
            raise
        except Exception as dl_exc:
            download_ended_utc = utc_now_fn()
            download_duration_seconds = round(monotonic_fn() - t_dl_start, 3)
            download_status = "failed"
            download_error = _sanitize_error_message(dl_exc, url)

        print(
            f"DOWNLOAD_ENDED_UTC: {download_ended_utc} "
            f"(status={download_status}, bytes={bytes_received}/{target_bytes})",
            flush=True,
        )
        print(
            f"Post-roll background capture: waiting {int(post_roll_target_seconds)} seconds...",
            flush=True,
        )

        t_post_start = monotonic_fn()
        try:
            sleep_fn(post_roll_target_seconds)
            post_roll_completed_utc = utc_now_fn()
        finally:
            post_roll_seconds = round(monotonic_fn() - t_post_start, 3)

        full_duration_completed = (
            pre_roll_seconds is not None
            and pre_roll_seconds >= pre_roll_target_seconds
            and post_roll_seconds is not None
            and post_roll_seconds >= post_roll_target_seconds
            and download_started_utc is not None
            and download_ended_utc is not None
        )
    except KeyboardInterrupt:
        interrupted = True
        run_errors.append("Interrupted by user (Ctrl+C)")
    except EOFError:
        interrupted = True
        run_errors.append("Input stream closed before completion (EOF)")
    except Exception as exc:
        run_errors.append(_sanitize_error_message(exc, url))
    finally:
        if start_attempted:
            should_stop = True
            try:
                st_cur = ctrl.get_status()
                final_status = st_cur
                if st_cur.get("monitoring_state") not in {
                    "running",
                    "starting",
                    "stopping",
                }:
                    should_stop = False
            except Exception as status_exc:
                run_errors.append(
                    f"Pre-stop status error: {type(status_exc).__name__}: {status_exc}"
                )

            if should_stop:
                try:
                    final_status = ctrl.stop()
                except Exception as stop_exc:
                    run_errors.append(
                        f"Stop error: {type(stop_exc).__name__}: {stop_exc}"
                    )
                    try:
                        final_status = ctrl.get_status()
                    except Exception as post_status_exc:
                        run_errors.append(
                            "Post-stop status error: "
                            f"{type(post_status_exc).__name__}: {post_status_exc}"
                        )
        recording_ended_utc = utc_now_fn()

    rec = (final_status or {}).get("components", {}).get("metadata_recording", {})
    if not isinstance(rec, Mapping):
        rec = {}

    resolved_session_id = rec.get("session_id") or session_id
    resolved_rec_start = rec.get("started_at_utc") or recording_started_utc
    resolved_rec_end = rec.get("ended_at_utc") or recording_ended_utc
    combined_run_error = "; ".join(run_errors) if run_errors else None

    download_succeeded = (
        download_status == "completed"
        and bytes_received == target_bytes
        and http_status == 200
        and download_error is None
    )
    activity_failure_reason = (
        download_error
        or (f"download_status={download_status}" if not download_succeeded else None)
    )

    eval_res = evaluate_session_completion(
        recorder_status=rec,
        full_duration_completed=full_duration_completed,
        interrupted=interrupted,
        run_error=combined_run_error,
        activity_succeeded=download_succeeded,
        activity_failure_reason=activity_failure_reason,
        controller_status=final_status,
    )
    completion_status = eval_res["completion_status"]
    failure_reason = eval_res["failure_reason"]
    recorder_completed = eval_res["recorder_completed"]
    drops = eval_res["counters"]

    activity_path: Optional[Path] = None
    activity_log_status = "SKIPPED_NO_SESSION_ID"
    activity_write_error: Optional[str] = None
    if resolved_session_id:
        out_dir = Path(rec.get("output_dir") or default_output_dir)
        sid_str = str(resolved_session_id)
        fname = (
            f"{sid_str}.activity.json"
            if sid_str.startswith("SESS-")
            else f"SESS-{sid_str}.activity.json"
        )
        activity_path = out_dir / fname
        activity_payload = {
            "session_id": resolved_session_id,
            "activity_type": "bulk_download",
            "activity_description": "Single bounded HTTPS test-file download",
            "recording_started_at_utc": resolved_rec_start,
            "pre_roll_completed_at_utc": pre_roll_completed_utc,
            "download_started_at_utc": download_started_utc,
            "download_ended_at_utc": download_ended_utc,
            "post_roll_completed_at_utc": post_roll_completed_utc,
            "recording_ended_at_utc": resolved_rec_end,
            "pre_roll_seconds": pre_roll_seconds,
            "download_duration_seconds": download_duration_seconds,
            "post_roll_seconds": post_roll_seconds,
            "target_bytes": target_bytes,
            "bytes_received": bytes_received,
            "http_status": http_status,
            "download_status": download_status,
            "download_error": download_error,
            "completion_status": completion_status,
            "interruption_or_failure_reason": failure_reason,
            "records_written": rec.get("records_written"),
            "bytes_written": rec.get("bytes_written"),
            "sha256": rec.get("sha256"),
            "queue_counters": eval_res.get("queue_counters", {}),
        }
        try:
            atomic_write_new_json(activity_path, activity_payload)
            activity_log_status = "WRITTEN"
        except Exception as write_exc:
            activity_log_status = "FAILED"
            activity_write_error = f"{type(write_exc).__name__}: {write_exc}"

    healthy = (
        bool(eval_res["healthy_before_activity_log"])
        and activity_log_status == "WRITTEN"
    )

    print("\n=== BATCH 4D4 RECORDING SUMMARY ===", flush=True)
    print(f"SESSION_ID: {resolved_session_id}", flush=True)
    print(f"COMPLETION_STATUS: {completion_status}", flush=True)
    print(f"RECORDER_COMPLETED: {recorder_completed}", flush=True)
    print(f"ACTIVITY_LOG_STATUS: {activity_log_status}", flush=True)
    print(f"DOWNLOAD_STATUS: {download_status}", flush=True)
    print(f"HTTP_STATUS: {http_status}", flush=True)
    print(f"BYTES_RECEIVED: {bytes_received} / {target_bytes}", flush=True)
    print(f"DOWNLOAD_DURATION_SECONDS: {download_duration_seconds}", flush=True)
    print(f"DOWNLOAD_ERROR: {download_error}", flush=True)
    print(f"RECORDING_STARTED_UTC: {resolved_rec_start}", flush=True)
    print(f"PRE_ROLL_COMPLETED_UTC: {pre_roll_completed_utc}", flush=True)
    print(f"DOWNLOAD_STARTED_UTC: {download_started_utc}", flush=True)
    print(f"DOWNLOAD_ENDED_UTC: {download_ended_utc}", flush=True)
    print(f"POST_ROLL_COMPLETED_UTC: {post_roll_completed_utc}", flush=True)
    print(f"RECORDING_ENDED_UTC: {resolved_rec_end}", flush=True)
    print(f"PRE_ROLL_SECONDS: {pre_roll_seconds}", flush=True)
    print(f"POST_ROLL_SECONDS: {post_roll_seconds}", flush=True)
    print(f"FINAL_STATE: {rec.get('state')}", flush=True)
    print(f"RECORDS_WRITTEN: {rec.get('records_written')}", flush=True)
    print(f"BYTES_WRITTEN: {rec.get('bytes_written')}", flush=True)
    print(
        f"QUEUE_HIGH_WATERMARK: {rec.get('queue_high_watermark')} / "
        f"{rec.get('queue_capacity')}",
        flush=True,
    )
    print(f"SHA256: {rec.get('sha256')}", flush=True)
    print(f"REASON: {failure_reason}", flush=True)
    print(f"DROP_ERROR_COUNTERS: {json.dumps(drops)}", flush=True)
    print(f"COUNTER_ISSUES: {json.dumps(eval_res['counter_issues'])}", flush=True)
    print(f"QUEUE_COUNTERS: {json.dumps(eval_res.get('queue_counters', {}))}", flush=True)
    print(f"QUEUE_ISSUES: {json.dumps(eval_res.get('queue_issues', []))}", flush=True)
    print(f"JSONL_PATH: {rec.get('jsonl_path')}", flush=True)
    print(f"SIDECAR_PATH: {rec.get('sidecar_path')}", flush=True)
    print(f"ACTIVITY_LOG_PATH: {activity_path}", flush=True)
    print(f"ACTIVITY_LOG_ERROR: {activity_write_error}", flush=True)
    print(
        f"SESSION_STATUS: {'COMPLETE_PASS' if healthy else 'INCOMPLETE_OR_DEGRADED'}",
        flush=True,
    )

    return {
        "healthy": healthy,
        "exit_code": 0 if healthy else 1,
        "session_id": resolved_session_id,
        "completion_status": completion_status,
        "recorder_completed": recorder_completed,
        "activity_log_status": activity_log_status,
        "activity_log_path": str(activity_path) if activity_path else None,
        "activity_write_error": activity_write_error,
        "download_status": download_status,
        "bytes_received": bytes_received,
        "http_status": http_status,
        "download_error": download_error,
        "failure_reason": failure_reason,
    }


DEFAULT_DNS_TEST_HOSTS: tuple[str, ...] = (
    "example.com",
    "example.org",
    "example.net",
    "iana.org",
    "ietf.org",
    "rfc-editor.org",
    "icann.org",
    "w3.org",
    "python.org",
    "pypi.org",
    "docs.python.org",
    "wikipedia.org",
    "en.wikipedia.org",
    "cloudflare.com",
    "one.one.one.one",
    "dns.google",
    "github.com",
    "mozilla.org",
    "apache.org",
    "kernel.org",
    "debian.org",
    "ubuntu.com",
    "nist.gov",
    "time.nist.gov",
)
DEFAULT_DNS_INTERVAL_SECONDS = 2.0
DEFAULT_DNS_DEADLINE_SECONDS = 120.0
DEFAULT_EXPLICIT_DNS_INTERVAL_SECONDS = 2.5
DEFAULT_EXPLICIT_DNS_QUERY_TIMEOUT_SECONDS = 2.0


def build_dns_udp_query(hostname: str, tx_id: int, qtype: int = 1) -> bytes:
    """Build one minimal RFC 1035 wire-format DNS query packet (RD=1)."""
    if not isinstance(hostname, str) or not hostname.strip():
        raise ValueError("hostname must be a non-empty string.")
    labels = [part for part in hostname.strip().rstrip(".").split(".") if part]
    if not labels:
        raise ValueError(f"Invalid DNS hostname: {hostname!r}")
    encoded_qname = bytearray()
    for label in labels:
        raw_label = label.encode("ascii")
        if len(raw_label) == 0 or len(raw_label) > 63:
            raise ValueError(f"Invalid DNS label length in {hostname!r}")
        encoded_qname.append(len(raw_label))
        encoded_qname.extend(raw_label)
    encoded_qname.append(0)
    header = struct.pack("!HHHHHH", tx_id & 0xFFFF, 0x0100, 1, 0, 0, 0)
    question_tail = struct.pack("!HH", int(qtype), 1)
    return header + bytes(encoded_qname) + question_tail


def _send_explicit_dns_udp_query(
    hostname: str,
    resolver_ip: str,
    *,
    tx_id: int,
    timeout_seconds: float = DEFAULT_EXPLICIT_DNS_QUERY_TIMEOUT_SECONDS,
) -> bool:
    """Send one explicit UDP/53 DNS query to ``resolver_ip`` and verify response header."""
    addr_obj = ipaddress.ip_address(resolver_ip)
    family = socket.AF_INET6 if addr_obj.version == 6 else socket.AF_INET
    payload = build_dns_udp_query(hostname, tx_id=tx_id, qtype=1)
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout_seconds)
        sock.sendto(payload, (str(addr_obj), 53))
        resp, _ = sock.recvfrom(512)
        if len(resp) < 12:
            return False
        resp_tx_id, flags = struct.unpack("!HH", resp[:4])
        return resp_tx_id == (tx_id & 0xFFFF) and (flags & 0x8000) == 0x8000
    finally:
        sock.close()


def run_bounded_explicit_dns_activity(
    *,
    resolver_ip: str,
    hosts: tuple[str, ...] | list[str] = DEFAULT_DNS_TEST_HOSTS,
    interval_seconds: float = DEFAULT_EXPLICIT_DNS_INTERVAL_SECONDS,
    query_timeout_seconds: float = DEFAULT_EXPLICIT_DNS_QUERY_TIMEOUT_SECONDS,
    overall_deadline_seconds: float = DEFAULT_DNS_DEADLINE_SECONDS,
    send_fn: Optional[Callable[..., bool]] = None,
    sleep_fn: Callable[[float], None] = _default_sleep_interruptible,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Send bounded explicit UDP/53 DNS queries to ``resolver_ip`` without caching or retries.

    Never switches resolvers and never persists queried hostnames or response payloads.
    """
    if not isinstance(resolver_ip, str) or not resolver_ip.strip():
        raise ValueError("resolver_ip must be a non-empty IP address string.")
    validated_resolver = str(ipaddress.ip_address(resolver_ip.strip()))
    host_list = tuple(hosts)
    if not host_list:
        raise ValueError("hosts must be non-empty.")
    if interval_seconds < 0.0:
        raise ValueError("interval_seconds must be >= 0.0.")
    if query_timeout_seconds <= 0.0:
        raise ValueError("query_timeout_seconds must be > 0.0.")
    if overall_deadline_seconds <= 0.0:
        raise ValueError("overall_deadline_seconds must be > 0.0.")

    sender = send_fn if send_fn is not None else _send_explicit_dns_udp_query
    t_start = monotonic_fn()
    attempted = 0
    succeeded = 0
    failed = 0

    try:
        for idx, host in enumerate(host_list):
            if (monotonic_fn() - t_start) > overall_deadline_seconds:
                raise TimeoutError(
                    f"Overall explicit DNS deadline ({overall_deadline_seconds}s) exceeded."
                )
            attempted += 1
            try:
                ok = bool(
                    sender(
                        host,
                        validated_resolver,
                        tx_id=0x5C40 + idx,
                        timeout_seconds=query_timeout_seconds,
                    )
                )
                if ok:
                    succeeded += 1
                else:
                    failed += 1
            except (KeyboardInterrupt, EOFError):
                raise
            except Exception:
                failed += 1

            if idx < len(host_list) - 1 and interval_seconds > 0.0:
                sleep_fn(interval_seconds)

        if succeeded == 0:
            raise RuntimeError(
                f"Configured DNS resolver {validated_resolver} returned 0 valid responses."
            )

        return {
            "dns_activity_status": "completed",
            "resolver_ip": validated_resolver,
            "queries_attempted": attempted,
            "queries_succeeded": succeeded,
            "queries_failed": failed,
            "duration_seconds": round(max(0.0, monotonic_fn() - t_start), 3),
            "error": None,
        }
    except (KeyboardInterrupt, EOFError):
        raise
    except Exception as exc:
        return {
            "dns_activity_status": "failed",
            "resolver_ip": validated_resolver,
            "queries_attempted": attempted,
            "queries_succeeded": succeeded,
            "queries_failed": failed,
            "duration_seconds": round(max(0.0, monotonic_fn() - t_start), 3),
            "error": f"{type(exc).__name__}: {exc}",
        }


def _default_dns_lookup(hostname: str) -> None:
    socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)


def run_bounded_dns_activity(
    *,
    hosts: tuple[str, ...] | list[str] = DEFAULT_DNS_TEST_HOSTS,
    interval_seconds: float = DEFAULT_DNS_INTERVAL_SECONDS,
    overall_deadline_seconds: float = DEFAULT_DNS_DEADLINE_SECONDS,
    lookup_fn: Callable[[str], Any] = _default_dns_lookup,
    sleep_fn: Callable[[float], None] = _default_sleep_interruptible,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Run one bounded sequence of system-resolver DNS lookups without retries.

    Never persists queried hostnames or resolved IP addresses.
    """
    host_list = tuple(hosts)
    if not host_list:
        raise ValueError("hosts must be non-empty.")
    if interval_seconds < 0.0:
        raise ValueError("interval_seconds must be >= 0.0.")
    if overall_deadline_seconds <= 0.0:
        raise ValueError("overall_deadline_seconds must be > 0.0.")

    t_start = monotonic_fn()
    attempted = 0
    succeeded = 0
    failed = 0
    error_msg: Optional[str] = None

    try:
        for idx, host in enumerate(host_list):
            if (monotonic_fn() - t_start) > overall_deadline_seconds:
                raise TimeoutError(
                    f"Overall DNS activity deadline ({overall_deadline_seconds}s) exceeded."
                )
            attempted += 1
            try:
                lookup_fn(host)
                succeeded += 1
            except (KeyboardInterrupt, EOFError):
                raise
            except Exception:
                failed += 1

            if idx < len(host_list) - 1 and interval_seconds > 0.0:
                sleep_fn(interval_seconds)

        if succeeded == 0:
            raise RuntimeError("All bounded DNS lookups failed.")

        return {
            "dns_activity_status": "completed",
            "queries_attempted": attempted,
            "queries_succeeded": succeeded,
            "queries_failed": failed,
            "duration_seconds": round(max(0.0, monotonic_fn() - t_start), 3),
            "error": None,
        }
    except (KeyboardInterrupt, EOFError):
        raise
    except Exception as exc:
        error_msg = f"{type(exc).__name__}: {exc}"
        return {
            "dns_activity_status": "failed",
            "queries_attempted": attempted,
            "queries_succeeded": succeeded,
            "queries_failed": failed,
            "duration_seconds": round(max(0.0, monotonic_fn() - t_start), 3),
            "error": error_msg,
        }


def run_batch_4d5_capture(
    *,
    ctrl: Any,
    iface: str,
    hosts: tuple[str, ...] | list[str] = DEFAULT_DNS_TEST_HOSTS,
    interval_seconds: float = DEFAULT_DNS_INTERVAL_SECONDS,
    resolver_ip: Optional[str] = None,
    activity_type: str = "dns_heavy",
    activity_description: str = "Bounded system-resolver DNS lookup sequence",
    default_output_dir: Path | str = "data/corpus/local/recordings",
    pre_roll_target_seconds: float = 60.0,
    post_roll_target_seconds: float = 60.0,
    sleep_fn: Callable[[float], None] = _default_sleep_interruptible,
    dns_fn: Callable[..., Mapping[str, Any]] = run_bounded_dns_activity,
    utc_now_fn: Callable[[], str] = _default_utc_now,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Execute the Batch 4D5 pre-roll / bounded DNS activity / post-roll lifecycle."""
    start_attempted = False
    full_duration_completed = False
    interrupted = False
    run_errors: list[str] = []
    final_status: Optional[Mapping[str, Any]] = None

    session_id: Optional[str] = None
    recording_started_utc: Optional[str] = None
    pre_roll_completed_utc: Optional[str] = None
    activity_started_utc: Optional[str] = None
    activity_ended_utc: Optional[str] = None
    post_roll_completed_utc: Optional[str] = None
    recording_ended_utc: Optional[str] = None

    pre_roll_seconds: Optional[float] = None
    activity_duration_seconds: Optional[float] = None
    post_roll_seconds: Optional[float] = None

    dns_activity_status = "not_started"
    queries_attempted: Optional[int] = None
    queries_succeeded: Optional[int] = None
    queries_failed: Optional[int] = None
    dns_error: Optional[str] = None

    try:
        start_attempted = True
        st0 = ctrl.start(iface)
        rec0 = st0.get("components", {}).get("metadata_recording", {})
        session_id = rec0.get("session_id")
        if rec0.get("state") != "recording" or not session_id:
            raise RuntimeError(f"Metadata recorder failed to start: {rec0}")

        recording_started_utc = rec0.get("started_at_utc") or utc_now_fn()
        print(f"SESSION_ID: {session_id}", flush=True)
        print(f"RECORDING_STARTED_UTC: {recording_started_utc}", flush=True)
        print(
            f"Pre-roll background capture: waiting {int(pre_roll_target_seconds)} seconds...",
            flush=True,
        )

        t_pre_start = monotonic_fn()
        try:
            sleep_fn(pre_roll_target_seconds)
            pre_roll_completed_utc = utc_now_fn()
        finally:
            pre_roll_seconds = round(monotonic_fn() - t_pre_start, 3)

        activity_started_utc = utc_now_fn()
        print(f"ACTIVITY_STARTED_UTC: {activity_started_utc}", flush=True)
        t_dns_start = monotonic_fn()
        try:
            dns_kwargs: dict[str, Any] = {
                "hosts": hosts,
                "interval_seconds": interval_seconds,
                "sleep_fn": sleep_fn,
                "monotonic_fn": monotonic_fn,
            }
            if resolver_ip is not None:
                dns_kwargs["resolver_ip"] = resolver_ip
            dns_res = dns_fn(**dns_kwargs)
            activity_ended_utc = utc_now_fn()
            dns_activity_status = str(dns_res.get("dns_activity_status") or "failed")
            queries_attempted = dns_res.get("queries_attempted")
            queries_succeeded = dns_res.get("queries_succeeded")
            queries_failed = dns_res.get("queries_failed")
            dns_error = dns_res.get("error")
            if dns_res.get("duration_seconds") is not None:
                activity_duration_seconds = float(dns_res["duration_seconds"])
            else:
                activity_duration_seconds = round(monotonic_fn() - t_dns_start, 3)
        except (KeyboardInterrupt, EOFError):
            activity_ended_utc = utc_now_fn()
            activity_duration_seconds = round(monotonic_fn() - t_dns_start, 3)
            dns_activity_status = "interrupted"
            raise
        except Exception as dns_exc:
            activity_ended_utc = utc_now_fn()
            activity_duration_seconds = round(monotonic_fn() - t_dns_start, 3)
            dns_activity_status = "failed"
            dns_error = f"{type(dns_exc).__name__}: {dns_exc}"

        print(
            f"ACTIVITY_ENDED_UTC: {activity_ended_utc} "
            f"(status={dns_activity_status}, succeeded={queries_succeeded}/{queries_attempted})",
            flush=True,
        )
        print(
            f"Post-roll background capture: waiting {int(post_roll_target_seconds)} seconds...",
            flush=True,
        )

        t_post_start = monotonic_fn()
        try:
            sleep_fn(post_roll_target_seconds)
            post_roll_completed_utc = utc_now_fn()
        finally:
            post_roll_seconds = round(monotonic_fn() - t_post_start, 3)

        full_duration_completed = (
            pre_roll_seconds is not None
            and pre_roll_seconds >= pre_roll_target_seconds
            and post_roll_seconds is not None
            and post_roll_seconds >= post_roll_target_seconds
            and activity_started_utc is not None
            and activity_ended_utc is not None
        )
    except KeyboardInterrupt:
        interrupted = True
        run_errors.append("Interrupted by user (Ctrl+C)")
    except EOFError:
        interrupted = True
        run_errors.append("Input stream closed before completion (EOF)")
    except Exception as exc:
        run_errors.append(f"{type(exc).__name__}: {exc}")
    finally:
        if start_attempted:
            should_stop = True
            try:
                st_cur = ctrl.get_status()
                final_status = st_cur
                if st_cur.get("monitoring_state") not in {
                    "running",
                    "starting",
                    "stopping",
                }:
                    should_stop = False
            except Exception as status_exc:
                run_errors.append(
                    f"Pre-stop status error: {type(status_exc).__name__}: {status_exc}"
                )

            if should_stop:
                try:
                    final_status = ctrl.stop()
                except Exception as stop_exc:
                    run_errors.append(
                        f"Stop error: {type(stop_exc).__name__}: {stop_exc}"
                    )
                    try:
                        final_status = ctrl.get_status()
                    except Exception as post_status_exc:
                        run_errors.append(
                            "Post-stop status error: "
                            f"{type(post_status_exc).__name__}: {post_status_exc}"
                        )
        recording_ended_utc = utc_now_fn()

    rec = (final_status or {}).get("components", {}).get("metadata_recording", {})
    if not isinstance(rec, Mapping):
        rec = {}

    resolved_session_id = rec.get("session_id") or session_id
    resolved_rec_start = rec.get("started_at_utc") or recording_started_utc
    resolved_rec_end = rec.get("ended_at_utc") or recording_ended_utc
    combined_run_error = "; ".join(run_errors) if run_errors else None

    dns_succeeded = (
        dns_activity_status == "completed"
        and type(queries_succeeded) is int
        and queries_succeeded > 0
        and dns_error is None
    )
    activity_failure_reason = (
        dns_error
        or (f"dns_activity_status={dns_activity_status}" if not dns_succeeded else None)
    )

    eval_res = evaluate_session_completion(
        recorder_status=rec,
        full_duration_completed=full_duration_completed,
        interrupted=interrupted,
        run_error=combined_run_error,
        activity_succeeded=dns_succeeded,
        activity_failure_reason=activity_failure_reason,
        controller_status=final_status,
    )
    completion_status = eval_res["completion_status"]
    failure_reason = eval_res["failure_reason"]
    recorder_completed = eval_res["recorder_completed"]
    drops = eval_res["counters"]

    activity_path: Optional[Path] = None
    activity_log_status = "SKIPPED_NO_SESSION_ID"
    activity_write_error: Optional[str] = None
    if resolved_session_id:
        out_dir = Path(rec.get("output_dir") or default_output_dir)
        sid_str = str(resolved_session_id)
        fname = (
            f"{sid_str}.activity.json"
            if sid_str.startswith("SESS-")
            else f"SESS-{sid_str}.activity.json"
        )
        activity_path = out_dir / fname
        activity_payload = {
            "session_id": resolved_session_id,
            "activity_type": activity_type,
            "activity_description": activity_description,
            "resolver_ip": resolver_ip,
            "pacing_interval_seconds": interval_seconds,
            "recording_started_at_utc": resolved_rec_start,
            "pre_roll_completed_at_utc": pre_roll_completed_utc,
            "activity_started_at_utc": activity_started_utc,
            "activity_ended_at_utc": activity_ended_utc,
            "post_roll_completed_at_utc": post_roll_completed_utc,
            "recording_ended_at_utc": resolved_rec_end,
            "pre_roll_seconds": pre_roll_seconds,
            "activity_duration_seconds": activity_duration_seconds,
            "post_roll_seconds": post_roll_seconds,
            "queries_attempted": queries_attempted,
            "queries_succeeded": queries_succeeded,
            "queries_failed": queries_failed,
            "dns_activity_status": dns_activity_status,
            "dns_error": dns_error,
            "completion_status": completion_status,
            "interruption_or_failure_reason": failure_reason,
            "records_written": rec.get("records_written"),
            "bytes_written": rec.get("bytes_written"),
            "sha256": rec.get("sha256"),
            "queue_counters": eval_res.get("queue_counters", {}),
        }
        try:
            atomic_write_new_json(activity_path, activity_payload)
            activity_log_status = "WRITTEN"
        except Exception as write_exc:
            activity_log_status = "FAILED"
            activity_write_error = f"{type(write_exc).__name__}: {write_exc}"

    healthy = (
        bool(eval_res["healthy_before_activity_log"])
        and activity_log_status == "WRITTEN"
    )

    print("\n=== BATCH 4D5 RECORDING SUMMARY ===", flush=True)
    print(f"SESSION_ID: {resolved_session_id}", flush=True)
    print(f"COMPLETION_STATUS: {completion_status}", flush=True)
    print(f"RECORDER_COMPLETED: {recorder_completed}", flush=True)
    print(f"ACTIVITY_LOG_STATUS: {activity_log_status}", flush=True)
    print(f"DNS_ACTIVITY_STATUS: {dns_activity_status}", flush=True)
    print(
        f"QUERIES_SUCCEEDED: {queries_succeeded} / {queries_attempted} "
        f"(failed={queries_failed})",
        flush=True,
    )
    print(f"ACTIVITY_DURATION_SECONDS: {activity_duration_seconds}", flush=True)
    print(f"DNS_ERROR: {dns_error}", flush=True)
    print(f"RECORDING_STARTED_UTC: {resolved_rec_start}", flush=True)
    print(f"PRE_ROLL_COMPLETED_UTC: {pre_roll_completed_utc}", flush=True)
    print(f"ACTIVITY_STARTED_UTC: {activity_started_utc}", flush=True)
    print(f"ACTIVITY_ENDED_UTC: {activity_ended_utc}", flush=True)
    print(f"POST_ROLL_COMPLETED_UTC: {post_roll_completed_utc}", flush=True)
    print(f"RECORDING_ENDED_UTC: {resolved_rec_end}", flush=True)
    print(f"PRE_ROLL_SECONDS: {pre_roll_seconds}", flush=True)
    print(f"POST_ROLL_SECONDS: {post_roll_seconds}", flush=True)
    print(f"FINAL_STATE: {rec.get('state')}", flush=True)
    print(f"RECORDS_WRITTEN: {rec.get('records_written')}", flush=True)
    print(f"BYTES_WRITTEN: {rec.get('bytes_written')}", flush=True)
    print(
        f"QUEUE_HIGH_WATERMARK: {rec.get('queue_high_watermark')} / "
        f"{rec.get('queue_capacity')}",
        flush=True,
    )
    print(f"SHA256: {rec.get('sha256')}", flush=True)
    print(f"REASON: {failure_reason}", flush=True)
    print(f"DROP_ERROR_COUNTERS: {json.dumps(drops)}", flush=True)
    print(f"COUNTER_ISSUES: {json.dumps(eval_res['counter_issues'])}", flush=True)
    print(f"QUEUE_COUNTERS: {json.dumps(eval_res.get('queue_counters', {}))}", flush=True)
    print(f"QUEUE_ISSUES: {json.dumps(eval_res.get('queue_issues', []))}", flush=True)
    print(f"JSONL_PATH: {rec.get('jsonl_path')}", flush=True)
    print(f"SIDECAR_PATH: {rec.get('sidecar_path')}", flush=True)
    print(f"ACTIVITY_LOG_PATH: {activity_path}", flush=True)
    print(f"ACTIVITY_LOG_ERROR: {activity_write_error}", flush=True)
    print(
        f"SESSION_STATUS: {'COMPLETE_PASS' if healthy else 'INCOMPLETE_OR_DEGRADED'}",
        flush=True,
    )

    return {
        "healthy": healthy,
        "exit_code": 0 if healthy else 1,
        "session_id": resolved_session_id,
        "completion_status": completion_status,
        "recorder_completed": recorder_completed,
        "activity_log_status": activity_log_status,
        "activity_log_path": str(activity_path) if activity_path else None,
        "activity_write_error": activity_write_error,
        "dns_activity_status": dns_activity_status,
        "queries_attempted": queries_attempted,
        "queries_succeeded": queries_succeeded,
        "queries_failed": queries_failed,
        "dns_error": dns_error,
        "failure_reason": failure_reason,
    }


DEFAULT_BATCH_5B_TARGET_CONNECTIONS = 35
DEFAULT_BATCH_5B_INTERFACE = r"\Device\NPF_Loopback"
DEFAULT_LOOPBACK_CONNECT_TIMEOUT_SECONDS = 2.0
DEFAULT_BATCH_5B_PACING_SECONDS = 0.1
DEFAULT_BATCH_5B_DEADLINE_SECONDS = 5.0


def run_bounded_loopback_tcp_burst(
    *,
    target_connections: int = DEFAULT_BATCH_5B_TARGET_CONNECTIONS,
    interval_seconds: float = 0.0,
    connect_timeout_seconds: float = DEFAULT_LOOPBACK_CONNECT_TIMEOUT_SECONDS,
    overall_deadline_seconds: float = 30.0,
    connect_fn: Optional[Callable[[str, int, float], Any]] = None,
    sleep_fn: Callable[[float], None] = _default_sleep_interruptible,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Run one bounded TCP connection burst exclusively on 127.0.0.1 without retries."""
    if type(target_connections) is not int or target_connections <= 0:
        raise ValueError("target_connections must be a positive integer.")
    if interval_seconds < 0.0:
        raise ValueError("interval_seconds must be >= 0.0.")
    if connect_timeout_seconds <= 0.0:
        raise ValueError("connect_timeout_seconds must be > 0.0.")
    if overall_deadline_seconds <= 0.0:
        raise ValueError("overall_deadline_seconds must be > 0.0.")

    t_start = monotonic_fn()
    attempted = 0
    established = 0
    failed = 0
    server_port: Optional[int] = None
    srv: Optional[socket.socket] = None
    stop_srv = threading.Event()
    srv_thread: Optional[threading.Thread] = None

    def _default_connect(host: str, port: int, timeout: float) -> Any:
        return socket.create_connection((host, port), timeout=timeout)

    connector = connect_fn if connect_fn is not None else _default_connect

    try:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        bound_host, bound_port = srv.getsockname()
        if bound_host != "127.0.0.1":
            raise RuntimeError(f"Server bound to unexpected host {bound_host!r}.")
        server_port = int(bound_port)
        srv.listen(max(64, target_connections))
        srv.settimeout(0.2)

        def _accept_loop() -> None:
            while not stop_srv.is_set():
                try:
                    conn, _ = srv.accept()
                    try:
                        conn.close()
                    except OSError:
                        pass
                except socket.timeout:
                    continue
                except OSError:
                    break

        srv_thread = threading.Thread(
            target=_accept_loop,
            name="NetSentry-Batch5B-LoopbackServer",
            daemon=True,
        )
        srv_thread.start()

        for idx in range(target_connections):
            if (monotonic_fn() - t_start) > overall_deadline_seconds:
                raise TimeoutError(
                    f"Overall loopback burst deadline ({overall_deadline_seconds}s) exceeded."
                )
            attempted += 1
            cli: Any = None
            try:
                cli = connector("127.0.0.1", server_port, connect_timeout_seconds)
                established += 1
            except (KeyboardInterrupt, EOFError):
                raise
            except Exception:
                failed += 1
            finally:
                if cli is not None:
                    try:
                        cli.close()
                    except Exception:
                        pass

            if idx < target_connections - 1 and interval_seconds > 0.0:
                sleep_fn(interval_seconds)

        if established != target_connections or failed != 0:
            raise RuntimeError(
                f"Loopback burst incomplete: established={established}/{target_connections}, failed={failed}."
            )

        return {
            "burst_status": "completed",
            "target_connections": target_connections,
            "connections_attempted": attempted,
            "connections_established": established,
            "connections_failed": failed,
            "server_port": server_port,
            "duration_seconds": round(max(0.0, monotonic_fn() - t_start), 3),
            "error": None,
        }
    except (KeyboardInterrupt, EOFError):
        raise
    except Exception as exc:
        return {
            "burst_status": "failed",
            "target_connections": target_connections,
            "connections_attempted": attempted,
            "connections_established": established,
            "connections_failed": failed,
            "server_port": server_port,
            "duration_seconds": round(max(0.0, monotonic_fn() - t_start), 3),
            "error": f"{type(exc).__name__}: {exc}",
        }
    finally:
        stop_srv.set()
        if srv is not None:
            try:
                srv.close()
            except OSError:
                pass
        if srv_thread is not None:
            srv_thread.join(timeout=2.0)


def run_batch_5b_loopback_positive_capture(
    *,
    ctrl: Any,
    iface: str = DEFAULT_BATCH_5B_INTERFACE,
    target_connections: int = DEFAULT_BATCH_5B_TARGET_CONNECTIONS,
    interval_seconds: float = 0.0,
    overall_deadline_seconds: float = 30.0,
    activity_type: str = "controlled_positive_loopback",
    activity_description: str = "Bounded 127.0.0.1 TCP connection-frequency burst (RULE_CONN_FREQ)",
    target_rule: str = "RULE_CONN_FREQ",
    default_output_dir: Path | str = "data/corpus/local/recordings",
    pre_roll_target_seconds: float = 60.0,
    post_roll_target_seconds: float = 60.0,
    sleep_fn: Callable[[float], None] = _default_sleep_interruptible,
    burst_fn: Callable[..., Mapping[str, Any]] = run_bounded_loopback_tcp_burst,
    utc_now_fn: Callable[[], str] = _default_utc_now,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Execute the Batch 5B2 pre-roll / 127.0.0.1 TCP burst / post-roll lifecycle."""
    start_attempted = False
    full_duration_completed = False
    interrupted = False
    run_errors: list[str] = []
    final_status: Optional[Mapping[str, Any]] = None

    session_id: Optional[str] = None
    recording_started_utc: Optional[str] = None
    pre_roll_completed_utc: Optional[str] = None
    activity_started_utc: Optional[str] = None
    activity_ended_utc: Optional[str] = None
    post_roll_completed_utc: Optional[str] = None
    recording_ended_utc: Optional[str] = None

    pre_roll_seconds: Optional[float] = None
    activity_duration_seconds: Optional[float] = None
    post_roll_seconds: Optional[float] = None

    burst_status = "not_started"
    connections_attempted: Optional[int] = None
    connections_established: Optional[int] = None
    connections_failed: Optional[int] = None
    server_port: Optional[int] = None
    burst_error: Optional[str] = None

    try:
        start_attempted = True
        st0 = ctrl.start(iface)
        rec0 = st0.get("components", {}).get("metadata_recording", {})
        session_id = rec0.get("session_id")
        if rec0.get("state") != "recording" or not session_id:
            raise RuntimeError(f"Metadata recorder failed to start: {rec0}")

        recording_started_utc = rec0.get("started_at_utc") or utc_now_fn()
        print(f"SESSION_ID: {session_id}", flush=True)
        print(f"RECORDING_STARTED_UTC: {recording_started_utc}", flush=True)
        print(
            f"Pre-roll background capture: waiting {int(pre_roll_target_seconds)} seconds...",
            flush=True,
        )

        t_pre_start = monotonic_fn()
        try:
            sleep_fn(pre_roll_target_seconds)
            pre_roll_completed_utc = utc_now_fn()
        finally:
            pre_roll_seconds = round(monotonic_fn() - t_pre_start, 3)

        activity_started_utc = utc_now_fn()
        print(f"ACTIVITY_STARTED_UTC: {activity_started_utc}", flush=True)
        t_burst_start = monotonic_fn()
        try:
            burst_res = burst_fn(
                target_connections=target_connections,
                interval_seconds=interval_seconds,
                overall_deadline_seconds=overall_deadline_seconds,
            )
            activity_ended_utc = utc_now_fn()
            burst_status = str(burst_res.get("burst_status") or "failed")
            connections_attempted = burst_res.get("connections_attempted")
            connections_established = burst_res.get("connections_established")
            connections_failed = burst_res.get("connections_failed")
            server_port = burst_res.get("server_port")
            burst_error = burst_res.get("error")
            if burst_res.get("duration_seconds") is not None:
                activity_duration_seconds = float(burst_res["duration_seconds"])
            else:
                activity_duration_seconds = round(monotonic_fn() - t_burst_start, 3)
        except (KeyboardInterrupt, EOFError):
            activity_ended_utc = utc_now_fn()
            activity_duration_seconds = round(monotonic_fn() - t_burst_start, 3)
            burst_status = "interrupted"
            raise
        except Exception as burst_exc:
            activity_ended_utc = utc_now_fn()
            activity_duration_seconds = round(monotonic_fn() - t_burst_start, 3)
            burst_status = "failed"
            burst_error = f"{type(burst_exc).__name__}: {burst_exc}"

        print(
            f"ACTIVITY_ENDED_UTC: {activity_ended_utc} "
            f"(status={burst_status}, established={connections_established}/{connections_attempted}, port={server_port})",
            flush=True,
        )
        print(
            f"Post-roll background capture: waiting {int(post_roll_target_seconds)} seconds...",
            flush=True,
        )

        t_post_start = monotonic_fn()
        try:
            sleep_fn(post_roll_target_seconds)
            post_roll_completed_utc = utc_now_fn()
        finally:
            post_roll_seconds = round(monotonic_fn() - t_post_start, 3)

        full_duration_completed = (
            pre_roll_seconds is not None
            and pre_roll_seconds >= pre_roll_target_seconds
            and post_roll_seconds is not None
            and post_roll_seconds >= post_roll_target_seconds
            and activity_started_utc is not None
            and activity_ended_utc is not None
        )
    except KeyboardInterrupt:
        interrupted = True
        run_errors.append("Interrupted by user (Ctrl+C)")
    except EOFError:
        interrupted = True
        run_errors.append("Input stream closed before completion (EOF)")
    except Exception as exc:
        run_errors.append(f"{type(exc).__name__}: {exc}")
    finally:
        if start_attempted:
            should_stop = True
            try:
                st_cur = ctrl.get_status()
                final_status = st_cur
                if st_cur.get("monitoring_state") not in {
                    "running",
                    "starting",
                    "stopping",
                }:
                    should_stop = False
            except Exception as status_exc:
                run_errors.append(
                    f"Pre-stop status error: {type(status_exc).__name__}: {status_exc}"
                )

            if should_stop:
                try:
                    final_status = ctrl.stop()
                except Exception as stop_exc:
                    run_errors.append(
                        f"Stop error: {type(stop_exc).__name__}: {stop_exc}"
                    )
                    try:
                        final_status = ctrl.get_status()
                    except Exception as post_status_exc:
                        run_errors.append(
                            "Post-stop status error: "
                            f"{type(post_status_exc).__name__}: {post_status_exc}"
                        )
        recording_ended_utc = utc_now_fn()

    rec = (final_status or {}).get("components", {}).get("metadata_recording", {})
    if not isinstance(rec, Mapping):
        rec = {}

    resolved_session_id = rec.get("session_id") or session_id
    resolved_rec_start = rec.get("started_at_utc") or recording_started_utc
    resolved_rec_end = rec.get("ended_at_utc") or recording_ended_utc
    combined_run_error = "; ".join(run_errors) if run_errors else None

    burst_succeeded = (
        burst_status == "completed"
        and connections_established == target_connections
        and connections_failed == 0
        and burst_error is None
    )
    activity_failure_reason = (
        burst_error
        or (f"burst_status={burst_status}" if not burst_succeeded else None)
    )

    eval_res = evaluate_session_completion(
        recorder_status=rec,
        full_duration_completed=full_duration_completed,
        interrupted=interrupted,
        run_error=combined_run_error,
        activity_succeeded=burst_succeeded,
        activity_failure_reason=activity_failure_reason,
        controller_status=final_status,
    )
    completion_status = eval_res["completion_status"]
    failure_reason = eval_res["failure_reason"]
    recorder_completed = eval_res["recorder_completed"]
    drops = eval_res["counters"]

    activity_path: Optional[Path] = None
    activity_log_status = "SKIPPED_NO_SESSION_ID"
    activity_write_error: Optional[str] = None
    if resolved_session_id:
        out_dir = Path(rec.get("output_dir") or default_output_dir)
        sid_str = str(resolved_session_id)
        fname = (
            f"{sid_str}.activity.json"
            if sid_str.startswith("SESS-")
            else f"SESS-{sid_str}.activity.json"
        )
        activity_path = out_dir / fname
        activity_payload = {
            "session_id": resolved_session_id,
            "activity_type": activity_type,
            "activity_description": activity_description,
            "target_rule": target_rule,
            "capture_interface": iface,
            "target_host": "127.0.0.1",
            "server_port": server_port,
            "recording_started_at_utc": resolved_rec_start,
            "pre_roll_completed_at_utc": pre_roll_completed_utc,
            "activity_started_at_utc": activity_started_utc,
            "activity_ended_at_utc": activity_ended_utc,
            "post_roll_completed_at_utc": post_roll_completed_utc,
            "recording_ended_at_utc": resolved_rec_end,
            "pre_roll_seconds": pre_roll_seconds,
            "activity_duration_seconds": activity_duration_seconds,
            "post_roll_seconds": post_roll_seconds,
            "target_connections": target_connections,
            "pacing_interval_seconds": interval_seconds,
            "connections_attempted": connections_attempted,
            "connections_established": connections_established,
            "connections_failed": connections_failed,
            "burst_status": burst_status,
            "burst_error": burst_error,
            "completion_status": completion_status,
            "interruption_or_failure_reason": failure_reason,
            "records_written": rec.get("records_written"),
            "bytes_written": rec.get("bytes_written"),
            "sha256": rec.get("sha256"),
            "queue_counters": eval_res.get("queue_counters", {}),
        }
        try:
            atomic_write_new_json(activity_path, activity_payload)
            activity_log_status = "WRITTEN"
        except Exception as write_exc:
            activity_log_status = "FAILED"
            activity_write_error = f"{type(write_exc).__name__}: {write_exc}"

    healthy = (
        bool(eval_res["healthy_before_activity_log"])
        and activity_log_status == "WRITTEN"
    )

    print("\n=== BATCH 5B2 RECORDING SUMMARY ===", flush=True)
    print(f"SESSION_ID: {resolved_session_id}", flush=True)
    print(f"COMPLETION_STATUS: {completion_status}", flush=True)
    print(f"RECORDER_COMPLETED: {recorder_completed}", flush=True)
    print(f"ACTIVITY_LOG_STATUS: {activity_log_status}", flush=True)
    print(f"BURST_STATUS: {burst_status}", flush=True)
    print(
        f"CONNECTIONS_ESTABLISHED: {connections_established} / {connections_attempted} "
        f"(failed={connections_failed}, target={target_connections})",
        flush=True,
    )
    print(f"SERVER_PORT: {server_port}", flush=True)
    print(f"ACTIVITY_DURATION_SECONDS: {activity_duration_seconds}", flush=True)
    print(f"BURST_ERROR: {burst_error}", flush=True)
    print(f"RECORDING_STARTED_UTC: {resolved_rec_start}", flush=True)
    print(f"PRE_ROLL_COMPLETED_UTC: {pre_roll_completed_utc}", flush=True)
    print(f"ACTIVITY_STARTED_UTC: {activity_started_utc}", flush=True)
    print(f"ACTIVITY_ENDED_UTC: {activity_ended_utc}", flush=True)
    print(f"POST_ROLL_COMPLETED_UTC: {post_roll_completed_utc}", flush=True)
    print(f"RECORDING_ENDED_UTC: {resolved_rec_end}", flush=True)
    print(f"PRE_ROLL_SECONDS: {pre_roll_seconds}", flush=True)
    print(f"POST_ROLL_SECONDS: {post_roll_seconds}", flush=True)
    print(f"FINAL_STATE: {rec.get('state')}", flush=True)
    print(f"RECORDS_WRITTEN: {rec.get('records_written')}", flush=True)
    print(f"BYTES_WRITTEN: {rec.get('bytes_written')}", flush=True)
    print(
        f"QUEUE_HIGH_WATERMARK: {rec.get('queue_high_watermark')} / "
        f"{rec.get('queue_capacity')}",
        flush=True,
    )
    print(f"SHA256: {rec.get('sha256')}", flush=True)
    print(f"REASON: {failure_reason}", flush=True)
    print(f"DROP_ERROR_COUNTERS: {json.dumps(drops)}", flush=True)
    print(f"COUNTER_ISSUES: {json.dumps(eval_res['counter_issues'])}", flush=True)
    print(f"QUEUE_COUNTERS: {json.dumps(eval_res.get('queue_counters', {}))}", flush=True)
    print(f"QUEUE_ISSUES: {json.dumps(eval_res.get('queue_issues', []))}", flush=True)
    print(f"JSONL_PATH: {rec.get('jsonl_path')}", flush=True)
    print(f"SIDECAR_PATH: {rec.get('sidecar_path')}", flush=True)
    print(f"ACTIVITY_LOG_PATH: {activity_path}", flush=True)
    print(f"ACTIVITY_LOG_ERROR: {activity_write_error}", flush=True)
    print(
        f"SESSION_STATUS: {'COMPLETE_PASS' if healthy else 'INCOMPLETE_OR_DEGRADED'}",
        flush=True,
    )

    return {
        "healthy": healthy,
        "exit_code": 0 if healthy else 1,
        "session_id": resolved_session_id,
        "completion_status": completion_status,
        "recorder_completed": recorder_completed,
        "activity_log_status": activity_log_status,
        "activity_log_path": str(activity_path) if activity_path else None,
        "activity_write_error": activity_write_error,
        "burst_status": burst_status,
        "connections_attempted": connections_attempted,
        "connections_established": connections_established,
        "connections_failed": connections_failed,
        "server_port": server_port,
        "burst_error": burst_error,
        "failure_reason": failure_reason,
    }


DEFAULT_BATCH_5C_TARGET_CONNECTIONS = 7
DEFAULT_BATCH_5C_INTERVAL_SECONDS = 11.0
DEFAULT_BATCH_5C_DEADLINE_SECONDS = 90.0


def run_batch_5c_loopback_beaconing_capture(
    *,
    ctrl: Any,
    iface: str = DEFAULT_BATCH_5B_INTERFACE,
    target_connections: int = DEFAULT_BATCH_5C_TARGET_CONNECTIONS,
    interval_seconds: float = DEFAULT_BATCH_5C_INTERVAL_SECONDS,
    overall_deadline_seconds: float = DEFAULT_BATCH_5C_DEADLINE_SECONDS,
    default_output_dir: Path | str = "data/corpus/local/recordings",
    pre_roll_target_seconds: float = 60.0,
    post_roll_target_seconds: float = 60.0,
    sleep_fn: Callable[[float], None] = _default_sleep_interruptible,
    burst_fn: Callable[..., Mapping[str, Any]] = run_bounded_loopback_tcp_burst,
    utc_now_fn: Callable[[], str] = _default_utc_now,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Execute the Batch 5C2 pre-roll / 11s periodic 127.0.0.1 TCP beaconing / post-roll lifecycle."""
    return run_batch_5b_loopback_positive_capture(
        ctrl=ctrl,
        iface=iface,
        target_connections=target_connections,
        interval_seconds=interval_seconds,
        overall_deadline_seconds=overall_deadline_seconds,
        activity_type="controlled_positive_loopback_beaconing",
        activity_description="Bounded 127.0.0.1 periodic TCP beaconing sequence (RULE_BEACONING)",
        target_rule="RULE_BEACONING",
        default_output_dir=default_output_dir,
        pre_roll_target_seconds=pre_roll_target_seconds,
        post_roll_target_seconds=post_roll_target_seconds,
        sleep_fn=sleep_fn,
        burst_fn=burst_fn,
        utc_now_fn=utc_now_fn,
        monotonic_fn=monotonic_fn,
    )


def run_batch_5c4_dns_capture(
    *,
    ctrl: Any,
    iface: str,
    resolver_ip: str,
    hosts: tuple[str, ...] | list[str] = DEFAULT_DNS_TEST_HOSTS,
    interval_seconds: float = DEFAULT_EXPLICIT_DNS_INTERVAL_SECONDS,
    default_output_dir: Path | str = "data/corpus/local/recordings",
    pre_roll_target_seconds: float = 60.0,
    post_roll_target_seconds: float = 60.0,
    sleep_fn: Callable[[float], None] = _default_sleep_interruptible,
    dns_fn: Callable[..., Mapping[str, Any]] = run_bounded_explicit_dns_activity,
    utc_now_fn: Callable[[], str] = _default_utc_now,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Execute the Batch 5C4 pre-roll / explicit UDP/53 DNS / post-roll lifecycle."""
    validated_resolver = str(ipaddress.ip_address(resolver_ip.strip()))
    return run_batch_4d5_capture(
        ctrl=ctrl,
        iface=iface,
        hosts=hosts,
        interval_seconds=interval_seconds,
        resolver_ip=validated_resolver,
        activity_type="benign_explicit_dns_udp53",
        activity_description="Bounded explicit UDP/53 DNS wire-format query sequence to configured resolver",
        default_output_dir=default_output_dir,
        pre_roll_target_seconds=pre_roll_target_seconds,
        post_roll_target_seconds=post_roll_target_seconds,
        sleep_fn=sleep_fn,
        dns_fn=dns_fn,
        utc_now_fn=utc_now_fn,
        monotonic_fn=monotonic_fn,
    )


DEFAULT_BATCH_5C6_HOSTS: tuple[str, ...] = (
    "one.one.one.one",
    "dns.google",
    "github.com",
)
DEFAULT_BATCH_5C6_REQUEST_COUNT = 12
DEFAULT_BATCH_5C6_INTERVAL_SECONDS = 3.0
DEFAULT_BATCH_5C6_MAX_RESPONSE_BYTES = 1_048_576


def run_bounded_short_https_sequence(
    *,
    allowed_hosts: tuple[str, ...] | list[str] = DEFAULT_BATCH_5C6_HOSTS,
    request_count: int = DEFAULT_BATCH_5C6_REQUEST_COUNT,
    interval_seconds: float = DEFAULT_BATCH_5C6_INTERVAL_SECONDS,
    max_response_bytes: int = DEFAULT_BATCH_5C6_MAX_RESPONSE_BYTES,
    connect_timeout_seconds: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
    read_timeout_seconds: float = DEFAULT_READ_TIMEOUT_SECONDS,
    overall_deadline_seconds: float = DEFAULT_OVERALL_DEADLINE_SECONDS,
    connection_factory: Optional[Callable[..., Any]] = None,
    sleep_fn: Callable[[float], None] = _default_sleep_interruptible,
    utc_now_fn: Callable[[], str] = _default_utc_now,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Run bounded short-lived HTTPS GET requests across allowlisted hosts without retries or redirects."""
    hosts = tuple(h.strip().lower() for h in allowed_hosts if isinstance(h, str) and h.strip())
    if not hosts:
        raise ValueError("allowed_hosts must be non-empty.")
    if type(request_count) is not int or request_count <= 0:
        raise ValueError("request_count must be a positive integer.")
    if interval_seconds < 0.0:
        raise ValueError("interval_seconds must be >= 0.0.")
    if type(max_response_bytes) is not int or max_response_bytes <= 0:
        raise ValueError("max_response_bytes must be a positive integer.")
    if overall_deadline_seconds <= 0.0:
        raise ValueError("overall_deadline_seconds must be > 0.0.")

    t_overall = monotonic_fn()
    requests_attempted = 0
    requests_succeeded = 0
    requests_failed = 0
    total_bytes_received = 0
    request_records: list[dict[str, Any]] = []

    try:
        for idx in range(request_count):
            if (monotonic_fn() - t_overall) > overall_deadline_seconds:
                raise TimeoutError(
                    f"Overall short HTTPS sequence deadline ({overall_deadline_seconds}s) exceeded."
                )
            host = hosts[idx % len(hosts)]
            requests_attempted += 1
            t_req = monotonic_fn()
            req_start_utc = utc_now_fn()
            conn: Any = None
            resp: Any = None
            connected = False
            resolved_ip: Optional[str] = None
            http_status: Optional[int] = None
            req_bytes = 0
            req_error: Optional[str] = None

            try:
                if connection_factory is not None:
                    conn = connection_factory(host, port=443, timeout=connect_timeout_seconds)
                else:
                    ssl_ctx = ssl.create_default_context()
                    conn = http.client.HTTPSConnection(
                        host,
                        port=443,
                        timeout=connect_timeout_seconds,
                        context=ssl_ctx,
                    )
                conn.request(
                    "GET",
                    "/",
                    headers={"Connection": "close", "Accept-Encoding": "identity"},
                )
                connected = True
                sock = getattr(conn, "sock", None)
                if sock is not None:
                    try:
                        peer = sock.getpeername()
                        if isinstance(peer, tuple) and peer:
                            resolved_ip = str(peer[0])
                    except OSError:
                        resolved_ip = None
                    try:
                        sock.settimeout(read_timeout_seconds)
                    except OSError:
                        pass

                resp = conn.getresponse()
                http_status = int(resp.status)
                if http_status != 200:
                    raise RuntimeError(f"Unexpected HTTP status {http_status} (redirects/errors rejected).")

                while True:
                    if (monotonic_fn() - t_overall) > overall_deadline_seconds:
                        raise TimeoutError("Overall short HTTPS sequence deadline exceeded during read.")
                    chunk = resp.read(DEFAULT_DOWNLOAD_CHUNK_BYTES)
                    if not chunk:
                        break
                    req_bytes += len(chunk)
                    if req_bytes > max_response_bytes:
                        raise ValueError(
                            f"Response exceeded max_response_bytes ({max_response_bytes})."
                        )
                    del chunk

                total_bytes_received += req_bytes
                requests_succeeded += 1
            except (KeyboardInterrupt, EOFError):
                raise
            except Exception as exc:
                requests_failed += 1
                req_error = _sanitize_error_message(exc, f"https://{host}/")
            finally:
                req_end_utc = utc_now_fn()
                elapsed = round(max(0.0, monotonic_fn() - t_req), 3)
                if resp is not None:
                    try:
                        resp.close()
                    except Exception:
                        pass
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
                request_records.append(
                    {
                        "request_index": idx + 1,
                        "hostname": host,
                        "resolved_ip": resolved_ip,
                        "connected": connected,
                        "http_status": http_status,
                        "bytes_received": req_bytes,
                        "elapsed_seconds": elapsed,
                        "started_at_utc": req_start_utc,
                        "ended_at_utc": req_end_utc,
                        "error": req_error,
                    }
                )

            if idx < request_count - 1 and interval_seconds > 0.0:
                sleep_fn(interval_seconds)

        if requests_succeeded == 0:
            raise RuntimeError("All short HTTPS requests failed.")

        return {
            "https_sequence_status": "completed",
            "requests_attempted": requests_attempted,
            "requests_succeeded": requests_succeeded,
            "requests_failed": requests_failed,
            "total_bytes_received": total_bytes_received,
            "duration_seconds": round(max(0.0, monotonic_fn() - t_overall), 3),
            "requests": request_records,
            "error": None,
        }
    except (KeyboardInterrupt, EOFError):
        raise
    except Exception as exc:
        return {
            "https_sequence_status": "failed",
            "requests_attempted": requests_attempted,
            "requests_succeeded": requests_succeeded,
            "requests_failed": requests_failed,
            "total_bytes_received": total_bytes_received,
            "duration_seconds": round(max(0.0, monotonic_fn() - t_overall), 3),
            "requests": request_records,
            "error": f"{type(exc).__name__}: {exc}",
        }


def run_batch_5c6_short_https_capture(
    *,
    ctrl: Any,
    iface: str,
    allowed_hosts: tuple[str, ...] | list[str] = DEFAULT_BATCH_5C6_HOSTS,
    request_count: int = DEFAULT_BATCH_5C6_REQUEST_COUNT,
    interval_seconds: float = DEFAULT_BATCH_5C6_INTERVAL_SECONDS,
    default_output_dir: Path | str = "data/corpus/local/recordings",
    pre_roll_target_seconds: float = 60.0,
    post_roll_target_seconds: float = 60.0,
    sleep_fn: Callable[[float], None] = _default_sleep_interruptible,
    https_seq_fn: Callable[..., Mapping[str, Any]] = run_bounded_short_https_sequence,
    utc_now_fn: Callable[[], str] = _default_utc_now,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Execute the Batch 5C6 pre-roll / short-lived HTTPS sequence / post-roll lifecycle."""
    start_attempted = False
    full_duration_completed = False
    interrupted = False
    run_errors: list[str] = []
    final_status: Optional[Mapping[str, Any]] = None

    session_id: Optional[str] = None
    recording_started_utc: Optional[str] = None
    pre_roll_completed_utc: Optional[str] = None
    activity_started_utc: Optional[str] = None
    activity_ended_utc: Optional[str] = None
    post_roll_completed_utc: Optional[str] = None
    recording_ended_utc: Optional[str] = None

    pre_roll_seconds: Optional[float] = None
    activity_duration_seconds: Optional[float] = None
    post_roll_seconds: Optional[float] = None

    seq_status = "not_started"
    requests_attempted: Optional[int] = None
    requests_succeeded: Optional[int] = None
    requests_failed: Optional[int] = None
    total_bytes_received: Optional[int] = None
    request_records: list[dict[str, Any]] = []
    seq_error: Optional[str] = None

    try:
        start_attempted = True
        st0 = ctrl.start(iface)
        rec0 = st0.get("components", {}).get("metadata_recording", {})
        session_id = rec0.get("session_id")
        if rec0.get("state") != "recording" or not session_id:
            raise RuntimeError(f"Metadata recorder failed to start: {rec0}")

        recording_started_utc = rec0.get("started_at_utc") or utc_now_fn()
        print(f"SESSION_ID: {session_id}", flush=True)
        print(f"RECORDING_STARTED_UTC: {recording_started_utc}", flush=True)
        print(
            f"Pre-roll background capture: waiting {int(pre_roll_target_seconds)} seconds...",
            flush=True,
        )

        t_pre_start = monotonic_fn()
        try:
            sleep_fn(pre_roll_target_seconds)
            pre_roll_completed_utc = utc_now_fn()
        finally:
            pre_roll_seconds = round(monotonic_fn() - t_pre_start, 3)

        activity_started_utc = utc_now_fn()
        print(f"ACTIVITY_STARTED_UTC: {activity_started_utc}", flush=True)
        t_seq_start = monotonic_fn()
        try:
            seq_res = https_seq_fn(
                allowed_hosts=allowed_hosts,
                request_count=request_count,
                interval_seconds=interval_seconds,
                sleep_fn=sleep_fn,
                utc_now_fn=utc_now_fn,
                monotonic_fn=monotonic_fn,
            )
            activity_ended_utc = utc_now_fn()
            seq_status = str(seq_res.get("https_sequence_status") or "failed")
            requests_attempted = seq_res.get("requests_attempted")
            requests_succeeded = seq_res.get("requests_succeeded")
            requests_failed = seq_res.get("requests_failed")
            total_bytes_received = seq_res.get("total_bytes_received")
            request_records = list(seq_res.get("requests") or [])
            seq_error = seq_res.get("error")
            if seq_res.get("duration_seconds") is not None:
                activity_duration_seconds = float(seq_res["duration_seconds"])
            else:
                activity_duration_seconds = round(monotonic_fn() - t_seq_start, 3)
        except (KeyboardInterrupt, EOFError):
            activity_ended_utc = utc_now_fn()
            activity_duration_seconds = round(monotonic_fn() - t_seq_start, 3)
            seq_status = "interrupted"
            raise
        except Exception as exc:
            activity_ended_utc = utc_now_fn()
            activity_duration_seconds = round(monotonic_fn() - t_seq_start, 3)
            seq_status = "failed"
            seq_error = f"{type(exc).__name__}: {exc}"

        print(
            f"ACTIVITY_ENDED_UTC: {activity_ended_utc} "
            f"(status={seq_status}, succeeded={requests_succeeded}/{requests_attempted}, bytes={total_bytes_received})",
            flush=True,
        )
        print(
            f"Post-roll background capture: waiting {int(post_roll_target_seconds)} seconds...",
            flush=True,
        )

        t_post_start = monotonic_fn()
        try:
            sleep_fn(post_roll_target_seconds)
            post_roll_completed_utc = utc_now_fn()
        finally:
            post_roll_seconds = round(monotonic_fn() - t_post_start, 3)

        full_duration_completed = (
            pre_roll_seconds is not None
            and pre_roll_seconds >= pre_roll_target_seconds
            and post_roll_seconds is not None
            and post_roll_seconds >= post_roll_target_seconds
            and activity_started_utc is not None
            and activity_ended_utc is not None
        )
    except KeyboardInterrupt:
        interrupted = True
        run_errors.append("Interrupted by user (Ctrl+C)")
    except EOFError:
        interrupted = True
        run_errors.append("Input stream closed before completion (EOF)")
    except Exception as exc:
        run_errors.append(f"{type(exc).__name__}: {exc}")
    finally:
        if start_attempted:
            should_stop = True
            try:
                st_cur = ctrl.get_status()
                final_status = st_cur
                if st_cur.get("monitoring_state") not in {
                    "running",
                    "starting",
                    "stopping",
                }:
                    should_stop = False
            except Exception as status_exc:
                run_errors.append(
                    f"Pre-stop status error: {type(status_exc).__name__}: {status_exc}"
                )

            if should_stop:
                try:
                    final_status = ctrl.stop()
                except Exception as stop_exc:
                    run_errors.append(
                        f"Stop error: {type(stop_exc).__name__}: {stop_exc}"
                    )
                    try:
                        final_status = ctrl.get_status()
                    except Exception as post_status_exc:
                        run_errors.append(
                            "Post-stop status error: "
                            f"{type(post_status_exc).__name__}: {post_status_exc}"
                        )
        recording_ended_utc = utc_now_fn()

    rec = (final_status or {}).get("components", {}).get("metadata_recording", {})
    if not isinstance(rec, Mapping):
        rec = {}

    resolved_session_id = rec.get("session_id") or session_id
    resolved_rec_start = rec.get("started_at_utc") or recording_started_utc
    resolved_rec_end = rec.get("ended_at_utc") or recording_ended_utc
    combined_run_error = "; ".join(run_errors) if run_errors else None

    seq_succeeded = (
        seq_status == "completed"
        and requests_succeeded == request_count
        and requests_failed == 0
        and seq_error is None
    )
    activity_failure_reason = (
        seq_error
        or (f"https_sequence_status={seq_status}" if not seq_succeeded else None)
    )

    eval_res = evaluate_session_completion(
        recorder_status=rec,
        full_duration_completed=full_duration_completed,
        interrupted=interrupted,
        run_error=combined_run_error,
        activity_succeeded=seq_succeeded,
        activity_failure_reason=activity_failure_reason,
        controller_status=final_status,
    )
    completion_status = eval_res["completion_status"]
    failure_reason = eval_res["failure_reason"]
    recorder_completed = eval_res["recorder_completed"]
    drops = eval_res["counters"]

    activity_path: Optional[Path] = None
    activity_log_status = "SKIPPED_NO_SESSION_ID"
    activity_write_error: Optional[str] = None
    if resolved_session_id:
        out_dir = Path(rec.get("output_dir") or default_output_dir)
        sid_str = str(resolved_session_id)
        fname = (
            f"{sid_str}.activity.json"
            if sid_str.startswith("SESS-")
            else f"SESS-{sid_str}.activity.json"
        )
        activity_path = out_dir / fname
        activity_payload = {
            "session_id": resolved_session_id,
            "activity_type": "benign_short_https_sequence",
            "activity_description": "Bounded short-lived HTTPS GET requests across allowlisted static hosts",
            "allowed_hosts": list(allowed_hosts),
            "pacing_interval_seconds": interval_seconds,
            "recording_started_at_utc": resolved_rec_start,
            "pre_roll_completed_at_utc": pre_roll_completed_utc,
            "activity_started_at_utc": activity_started_utc,
            "activity_ended_at_utc": activity_ended_utc,
            "post_roll_completed_at_utc": post_roll_completed_utc,
            "recording_ended_at_utc": resolved_rec_end,
            "pre_roll_seconds": pre_roll_seconds,
            "activity_duration_seconds": activity_duration_seconds,
            "post_roll_seconds": post_roll_seconds,
            "requests_attempted": requests_attempted,
            "requests_succeeded": requests_succeeded,
            "requests_failed": requests_failed,
            "total_bytes_received": total_bytes_received,
            "https_sequence_status": seq_status,
            "https_sequence_error": seq_error,
            "requests": request_records,
            "completion_status": completion_status,
            "interruption_or_failure_reason": failure_reason,
            "records_written": rec.get("records_written"),
            "bytes_written": rec.get("bytes_written"),
            "sha256": rec.get("sha256"),
            "queue_counters": eval_res.get("queue_counters", {}),
        }
        try:
            atomic_write_new_json(activity_path, activity_payload)
            activity_log_status = "WRITTEN"
        except Exception as write_exc:
            activity_log_status = "FAILED"
            activity_write_error = f"{type(write_exc).__name__}: {write_exc}"

    healthy = (
        bool(eval_res["healthy_before_activity_log"])
        and activity_log_status == "WRITTEN"
    )

    print("\n=== BATCH 5C6 RECORDING SUMMARY ===", flush=True)
    print(f"SESSION_ID: {resolved_session_id}", flush=True)
    print(f"COMPLETION_STATUS: {completion_status}", flush=True)
    print(f"RECORDER_COMPLETED: {recorder_completed}", flush=True)
    print(f"ACTIVITY_LOG_STATUS: {activity_log_status}", flush=True)
    print(f"HTTPS_SEQUENCE_STATUS: {seq_status}", flush=True)
    print(f"REQUESTS_SUCCEEDED: {requests_succeeded} / {requests_attempted} (failed={requests_failed}, bytes={total_bytes_received})", flush=True)
    print(f"RECORDS_WRITTEN: {rec.get('records_written')}", flush=True)
    print(f"BYTES_WRITTEN: {rec.get('bytes_written')}", flush=True)
    print(f"QUEUE_HIGH_WATERMARK: {rec.get('queue_high_watermark')} / {rec.get('queue_capacity')}", flush=True)
    print(f"SHA256: {rec.get('sha256')}", flush=True)
    print(f"DROP_ERROR_COUNTERS: {json.dumps(drops)}", flush=True)
    print(f"QUEUE_COUNTERS: {json.dumps(eval_res.get('queue_counters', {}))}", flush=True)
    print(f"SESSION_STATUS: {'COMPLETE_PASS' if healthy else 'INCOMPLETE_OR_DEGRADED'}", flush=True)

    return {
        "healthy": healthy,
        "exit_code": 0 if healthy else 1,
        "session_id": resolved_session_id,
        "completion_status": completion_status,
        "recorder_completed": recorder_completed,
        "activity_log_status": activity_log_status,
        "activity_log_path": str(activity_path) if activity_path else None,
        "https_sequence_status": seq_status,
        "requests_attempted": requests_attempted,
        "requests_succeeded": requests_succeeded,
        "requests_failed": requests_failed,
        "total_bytes_received": total_bytes_received,
        "failure_reason": failure_reason,
    }


DEFAULT_BATCH_5C10_CONNECTION_PLAN: tuple[dict[str, Any], ...] = (
    {"pattern": "short_single", "exchanges": 1, "response_bytes": 128, "turn_pause_seconds": 0.0, "idle_after_seconds": 1.5},
    {"pattern": "short_single", "exchanges": 1, "response_bytes": 1024, "turn_pause_seconds": 0.0, "idle_after_seconds": 4.2},
    {"pattern": "multi_exchange", "exchanges": 3, "response_bytes": 512, "turn_pause_seconds": 0.4, "idle_after_seconds": 0.8},
    {"pattern": "short_single", "exchanges": 1, "response_bytes": 4096, "turn_pause_seconds": 0.0, "idle_after_seconds": 6.5},
    {"pattern": "multi_exchange", "exchanges": 5, "response_bytes": 2048, "turn_pause_seconds": 0.6, "idle_after_seconds": 2.3},
    {"pattern": "short_single", "exchanges": 1, "response_bytes": 16384, "turn_pause_seconds": 0.0, "idle_after_seconds": 5.1},
    {"pattern": "multi_exchange", "exchanges": 4, "response_bytes": 4096, "turn_pause_seconds": 0.8, "idle_after_seconds": 1.2},
    {"pattern": "multi_exchange", "exchanges": 6, "response_bytes": 8192, "turn_pause_seconds": 0.5, "idle_after_seconds": 0.0},
)


def _recv_exact(sock: socket.socket, nbytes: int) -> bytes:
    """Read exactly ``nbytes`` from ``sock`` or raise ``EOFError``."""
    chunks: list[bytes] = []
    remaining = nbytes
    while remaining > 0:
        chunk = sock.recv(min(65536, remaining))
        if not chunk:
            raise EOFError(f"Socket closed with {remaining} byte(s) remaining.")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def run_bounded_benign_loopback_tcp_session(
    *,
    connection_plan: Sequence[Mapping[str, Any]] = DEFAULT_BATCH_5C10_CONNECTION_PLAN,
    overall_deadline_seconds: float = 60.0,
    socket_timeout_seconds: float = 5.0,
    sleep_fn: Callable[[float], None] = _default_sleep_interruptible,
    utc_now_fn: Callable[[], str] = _default_utc_now,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Run varied, non-periodic benign request/response TCP exchanges on 127.0.0.1."""
    if not connection_plan:
        raise ValueError("connection_plan must contain at least one connection spec.")
    if overall_deadline_seconds <= 0:
        raise ValueError("overall_deadline_seconds must be > 0.")

    stop_event = threading.Event()
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.bind(("127.0.0.1", 0))
    server_sock.listen(16)
    server_sock.settimeout(0.25)
    server_port = int(server_sock.getsockname()[1])

    def _handle_client(conn: socket.socket) -> None:
        try:
            conn.settimeout(socket_timeout_seconds)
            buf = b""
            while not stop_event.is_set():
                while b"\n" not in buf:
                    data = conn.recv(1024)
                    if not data:
                        return
                    buf += data
                    if len(buf) > 4096:
                        return
                line, buf = buf.split(b"\n", 1)
                parts = line.decode("ascii", errors="replace").strip().split()
                if len(parts) != 2 or parts[0] != "REQ":
                    return
                resp_len = int(parts[1])
                if resp_len < 1 or resp_len > 65536:
                    return
                conn.sendall(b"A" * resp_len)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _serve() -> None:
        workers: list[threading.Thread] = []
        while not stop_event.is_set():
            try:
                conn, _addr = server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=_handle_client, args=(conn,), daemon=True)
            t.start()
            workers.append(t)
        for t in workers:
            t.join(timeout=1.0)

    server_thread = threading.Thread(target=_serve, daemon=True)
    server_thread.start()

    t_start = monotonic_fn()
    deadline = t_start + overall_deadline_seconds
    records: list[dict[str, Any]] = []
    attempted = 0
    succeeded = 0
    failed = 0
    total_req_bytes = 0
    total_resp_bytes = 0
    session_error: Optional[str] = None

    try:
        for idx, spec in enumerate(connection_plan):
            if monotonic_fn() >= deadline:
                session_error = "Overall benign loopback session deadline exceeded."
                break
            pattern = str(spec["pattern"])
            exchanges = int(spec["exchanges"])
            resp_size = int(spec["response_bytes"])
            turn_pause = float(spec.get("turn_pause_seconds", 0.0))
            idle_after = float(spec.get("idle_after_seconds", 0.0))

            attempted += 1
            c_start_utc = utc_now_fn()
            c_t0 = monotonic_fn()
            client_port: Optional[int] = None
            ex_done = 0
            req_bytes = 0
            resp_bytes = 0
            c_err: Optional[str] = None
            c_status = "failed"

            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.settimeout(socket_timeout_seconds)
                sock.connect(("127.0.0.1", server_port))
                client_port = int(sock.getsockname()[1])
                for ex_i in range(exchanges):
                    req_msg = f"REQ {resp_size}\n".encode("ascii")
                    sock.sendall(req_msg)
                    req_bytes += len(req_msg)
                    payload = _recv_exact(sock, resp_size)
                    resp_bytes += len(payload)
                    ex_done += 1
                    if ex_i < exchanges - 1 and turn_pause > 0:
                        sleep_fn(turn_pause)
                c_status = "completed"
                succeeded += 1
            except Exception as exc:
                failed += 1
                c_err = f"{type(exc).__name__}: {exc}"
                if session_error is None:
                    session_error = c_err
            finally:
                try:
                    sock.close()
                except OSError:
                    pass
            c_end_utc = utc_now_fn()
            c_dur = round(monotonic_fn() - c_t0, 4)
            total_req_bytes += req_bytes
            total_resp_bytes += resp_bytes
            records.append(
                {
                    "connection_index": idx,
                    "pattern": pattern,
                    "client_port": client_port,
                    "server_port": server_port,
                    "exchanges_planned": exchanges,
                    "exchanges_completed": ex_done,
                    "request_bytes_sent": req_bytes,
                    "response_bytes_received": resp_bytes,
                    "idle_after_seconds": idle_after,
                    "started_at_utc": c_start_utc,
                    "ended_at_utc": c_end_utc,
                    "duration_seconds": c_dur,
                    "status": c_status,
                    "error": c_err,
                }
            )
            if idx < len(connection_plan) - 1 and idle_after > 0:
                sleep_fn(idle_after)
    finally:
        stop_event.set()
        try:
            server_sock.close()
        except OSError:
            pass
        server_thread.join(timeout=2.0)

    duration = round(monotonic_fn() - t_start, 3)
    all_ok = (attempted == len(connection_plan)) and (succeeded == len(connection_plan)) and (failed == 0)
    return {
        "session_status": "completed" if all_ok else "failed",
        "server_port": server_port,
        "connections_attempted": attempted,
        "connections_succeeded": succeeded,
        "connections_failed": failed,
        "total_request_bytes_sent": total_req_bytes,
        "total_response_bytes_received": total_resp_bytes,
        "duration_seconds": duration,
        "connections": records,
        "error": session_error,
    }


def run_batch_5c10_benign_loopback_capture(
    *,
    ctrl: Any,
    iface: str = DEFAULT_BATCH_5B_INTERFACE,
    connection_plan: Sequence[Mapping[str, Any]] = DEFAULT_BATCH_5C10_CONNECTION_PLAN,
    overall_deadline_seconds: float = 60.0,
    default_output_dir: Path | str = "data/corpus/local/recordings",
    pre_roll_target_seconds: float = 20.0,
    post_roll_target_seconds: float = 20.0,
    sleep_fn: Callable[[float], None] = _default_sleep_interruptible,
    session_fn: Callable[..., Mapping[str, Any]] = run_bounded_benign_loopback_tcp_session,
    utc_now_fn: Callable[[], str] = _default_utc_now,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Execute the Batch 5C10 pre-roll / benign 127.0.0.1 TCP / post-roll lifecycle."""
    start_attempted = False
    full_duration_completed = False
    interrupted = False
    run_errors: list[str] = []
    final_status: Optional[Mapping[str, Any]] = None

    session_id: Optional[str] = None
    recording_started_utc: Optional[str] = None
    pre_roll_completed_utc: Optional[str] = None
    activity_started_utc: Optional[str] = None
    activity_ended_utc: Optional[str] = None
    post_roll_completed_utc: Optional[str] = None
    recording_ended_utc: Optional[str] = None

    pre_roll_seconds: Optional[float] = None
    activity_duration_seconds: Optional[float] = None
    post_roll_seconds: Optional[float] = None

    act_status = "not_started"
    server_port: Optional[int] = None
    connections_attempted: Optional[int] = None
    connections_succeeded: Optional[int] = None
    connections_failed: Optional[int] = None
    total_req_bytes: Optional[int] = None
    total_resp_bytes: Optional[int] = None
    connection_records: list[dict[str, Any]] = []
    act_error: Optional[str] = None

    try:
        start_attempted = True
        st0 = ctrl.start(iface)
        rec0 = st0.get("components", {}).get("metadata_recording", {})
        session_id = rec0.get("session_id")
        if rec0.get("state") != "recording" or not session_id:
            raise RuntimeError(f"Metadata recorder failed to start: {rec0}")

        recording_started_utc = rec0.get("started_at_utc") or utc_now_fn()
        print(f"SESSION_ID: {session_id}", flush=True)
        print(f"RECORDING_STARTED_UTC: {recording_started_utc}", flush=True)
        print(
            f"Pre-roll background capture: waiting {int(pre_roll_target_seconds)} seconds...",
            flush=True,
        )

        t_pre_start = monotonic_fn()
        try:
            sleep_fn(pre_roll_target_seconds)
            pre_roll_completed_utc = utc_now_fn()
        finally:
            pre_roll_seconds = round(monotonic_fn() - t_pre_start, 3)

        activity_started_utc = utc_now_fn()
        print(f"ACTIVITY_STARTED_UTC: {activity_started_utc}", flush=True)
        t_act_start = monotonic_fn()
        try:
            res = session_fn(
                connection_plan=connection_plan,
                overall_deadline_seconds=overall_deadline_seconds,
                sleep_fn=sleep_fn,
                utc_now_fn=utc_now_fn,
                monotonic_fn=monotonic_fn,
            )
            activity_ended_utc = utc_now_fn()
            act_status = str(res.get("session_status") or "failed")
            server_port = res.get("server_port")
            connections_attempted = res.get("connections_attempted")
            connections_succeeded = res.get("connections_succeeded")
            connections_failed = res.get("connections_failed")
            total_req_bytes = res.get("total_request_bytes_sent")
            total_resp_bytes = res.get("total_response_bytes_received")
            connection_records = list(res.get("connections") or [])
            act_error = res.get("error")
            if res.get("duration_seconds") is not None:
                activity_duration_seconds = float(res["duration_seconds"])
            else:
                activity_duration_seconds = round(monotonic_fn() - t_act_start, 3)
        except (KeyboardInterrupt, EOFError):
            activity_ended_utc = utc_now_fn()
            activity_duration_seconds = round(monotonic_fn() - t_act_start, 3)
            raise

        print(
            f"ACTIVITY_ENDED_UTC: {activity_ended_utc} "
            f"(status={act_status}, port={server_port}, ok={connections_succeeded}/{connections_attempted})",
            flush=True,
        )
        print(
            f"Post-roll background capture: waiting {int(post_roll_target_seconds)} seconds...",
            flush=True,
        )

        t_post_start = monotonic_fn()
        try:
            sleep_fn(post_roll_target_seconds)
            post_roll_completed_utc = utc_now_fn()
            full_duration_completed = True
        finally:
            post_roll_seconds = round(monotonic_fn() - t_post_start, 3)
    except (KeyboardInterrupt, EOFError):
        interrupted = True
    except Exception as exc:
        run_errors.append(f"{type(exc).__name__}: {exc}")
    finally:
        if start_attempted:
            should_stop = True
            try:
                st_cur = ctrl.get_status()
                final_status = st_cur
                if st_cur.get("monitoring_state") not in {
                    "running",
                    "starting",
                    "stopping",
                }:
                    should_stop = False
            except Exception as status_exc:
                run_errors.append(
                    f"Pre-stop status error: {type(status_exc).__name__}: {status_exc}"
                )

            if should_stop:
                try:
                    final_status = ctrl.stop()
                except Exception as stop_exc:
                    run_errors.append(
                        f"Stop error: {type(stop_exc).__name__}: {stop_exc}"
                    )
                    try:
                        final_status = ctrl.get_status()
                    except Exception as post_status_exc:
                        run_errors.append(
                            "Post-stop status error: "
                            f"{type(post_status_exc).__name__}: {post_status_exc}"
                        )
        recording_ended_utc = utc_now_fn()

    rec = (final_status or {}).get("components", {}).get("metadata_recording", {})
    if not isinstance(rec, Mapping):
        rec = {}

    resolved_session_id = rec.get("session_id") or session_id
    resolved_rec_start = rec.get("started_at_utc") or recording_started_utc
    resolved_rec_end = rec.get("ended_at_utc") or recording_ended_utc
    combined_run_error = "; ".join(run_errors) if run_errors else None

    act_succeeded = (
        act_status == "completed"
        and connections_succeeded == len(connection_plan)
        and connections_failed == 0
        and act_error is None
    )
    activity_failure_reason = (
        act_error
        or (f"benign_loopback_status={act_status}" if not act_succeeded else None)
    )

    eval_res = evaluate_session_completion(
        recorder_status=rec,
        full_duration_completed=full_duration_completed,
        interrupted=interrupted,
        run_error=combined_run_error,
        activity_succeeded=act_succeeded,
        activity_failure_reason=activity_failure_reason,
        controller_status=final_status,
    )
    completion_status = eval_res["completion_status"]
    failure_reason = eval_res["failure_reason"]
    recorder_completed = eval_res["recorder_completed"]
    drops = eval_res["counters"]

    activity_path: Optional[Path] = None
    activity_log_status = "SKIPPED_NO_SESSION_ID"
    if resolved_session_id:
        out_dir = Path(rec.get("output_dir") or default_output_dir)
        sid_str = str(resolved_session_id)
        fname = (
            f"{sid_str}.activity.json"
            if sid_str.startswith("SESS-")
            else f"SESS-{sid_str}.activity.json"
        )
        activity_path = out_dir / fname
        activity_payload = {
            "session_id": resolved_session_id,
            "activity_type": "benign_controlled_loopback_tcp",
            "activity_description": "Varied non-periodic 127.0.0.1 TCP request/response exchanges (short and multi-exchange)",
            "server_ip": "127.0.0.1",
            "server_port": server_port,
            "recording_started_at_utc": resolved_rec_start,
            "pre_roll_completed_at_utc": pre_roll_completed_utc,
            "activity_started_at_utc": activity_started_utc,
            "activity_ended_at_utc": activity_ended_utc,
            "post_roll_completed_at_utc": post_roll_completed_utc,
            "recording_ended_at_utc": resolved_rec_end,
            "pre_roll_seconds": pre_roll_seconds,
            "activity_duration_seconds": activity_duration_seconds,
            "post_roll_seconds": post_roll_seconds,
            "connections_attempted": connections_attempted,
            "connections_succeeded": connections_succeeded,
            "connections_failed": connections_failed,
            "total_request_bytes_sent": total_req_bytes,
            "total_response_bytes_received": total_resp_bytes,
            "benign_loopback_status": act_status,
            "benign_loopback_error": act_error,
            "connections": connection_records,
            "completion_status": completion_status,
            "interruption_or_failure_reason": failure_reason,
            "records_written": rec.get("records_written"),
            "bytes_written": rec.get("bytes_written"),
            "sha256": rec.get("sha256"),
            "queue_counters": eval_res.get("queue_counters", {}),
        }
        try:
            atomic_write_new_json(activity_path, activity_payload)
            activity_log_status = "WRITTEN"
        except Exception:
            activity_log_status = "FAILED"

    healthy = (
        bool(eval_res["healthy_before_activity_log"])
        and activity_log_status == "WRITTEN"
    )

    print("\n=== BATCH 5C10 RECORDING SUMMARY ===", flush=True)
    print(f"SESSION_ID: {resolved_session_id}", flush=True)
    print(f"COMPLETION_STATUS: {completion_status}", flush=True)
    print(f"RECORDER_COMPLETED: {recorder_completed}", flush=True)
    print(f"ACTIVITY_LOG_STATUS: {activity_log_status}", flush=True)
    print(f"SERVER_PORT: {server_port}", flush=True)
    print(
        f"CONNECTIONS_SUCCEEDED: {connections_succeeded} / {connections_attempted} "
        f"(failed={connections_failed}, resp_bytes={total_resp_bytes})",
        flush=True,
    )
    print(f"RECORDS_WRITTEN: {rec.get('records_written')}", flush=True)
    print(f"BYTES_WRITTEN: {rec.get('bytes_written')}", flush=True)
    print(f"QUEUE_HIGH_WATERMARK: {rec.get('queue_high_watermark')} / {rec.get('queue_capacity')}", flush=True)
    print(f"SHA256: {rec.get('sha256')}", flush=True)
    print(f"DROP_ERROR_COUNTERS: {json.dumps(drops)}", flush=True)
    print(f"QUEUE_COUNTERS: {json.dumps(eval_res.get('queue_counters', {}))}", flush=True)
    print(f"SESSION_STATUS: {'COMPLETE_PASS' if healthy else 'INCOMPLETE_OR_DEGRADED'}", flush=True)

    return {
        "healthy": healthy,
        "exit_code": 0 if healthy else 1,
        "session_id": resolved_session_id,
        "completion_status": completion_status,
        "recorder_completed": recorder_completed,
        "activity_log_status": activity_log_status,
        "activity_log_path": str(activity_path) if activity_path else None,
        "server_port": server_port,
        "connections_attempted": connections_attempted,
        "connections_succeeded": connections_succeeded,
        "connections_failed": connections_failed,
        "total_response_bytes_received": total_resp_bytes,
        "failure_reason": failure_reason,
    }


DEFAULT_BATCH_5C12_UDP_PLAN: tuple[dict[str, Any], ...] = (
    {"pattern": "short_single", "exchanges": 1, "request_bytes": 40, "response_bytes": 64, "turn_pause_seconds": 0.0, "idle_after_seconds": 2.4},
    {"pattern": "multi_exchange", "exchanges": 3, "request_bytes": 64, "response_bytes": 192, "turn_pause_seconds": 0.35, "idle_after_seconds": 0.7},
    {"pattern": "short_single", "exchanges": 1, "request_bytes": 96, "response_bytes": 384, "turn_pause_seconds": 0.0, "idle_after_seconds": 5.1},
    {"pattern": "multi_exchange", "exchanges": 5, "request_bytes": 48, "response_bytes": 512, "turn_pause_seconds": 0.6, "idle_after_seconds": 1.3},
    {"pattern": "short_single", "exchanges": 1, "request_bytes": 128, "response_bytes": 768, "turn_pause_seconds": 0.0, "idle_after_seconds": 6.2},
    {"pattern": "multi_exchange", "exchanges": 2, "request_bytes": 160, "response_bytes": 960, "turn_pause_seconds": 0.25, "idle_after_seconds": 1.8},
    {"pattern": "multi_exchange", "exchanges": 4, "request_bytes": 80, "response_bytes": 640, "turn_pause_seconds": 0.75, "idle_after_seconds": 3.9},
    {"pattern": "short_single", "exchanges": 1, "request_bytes": 256, "response_bytes": 1200, "turn_pause_seconds": 0.0, "idle_after_seconds": 0.9},
    {"pattern": "multi_exchange", "exchanges": 6, "request_bytes": 112, "response_bytes": 896, "turn_pause_seconds": 0.45, "idle_after_seconds": 4.5},
    {"pattern": "multi_exchange", "exchanges": 7, "request_bytes": 192, "response_bytes": 1024, "turn_pause_seconds": 0.3, "idle_after_seconds": 0.0},
)

DEFAULT_BATCH_5C16_B1_UDP_PLAN: tuple[dict[str, Any], ...] = (
    {"pattern": "b1_short_single", "exchanges": 1, "request_bytes": 48, "response_bytes": 96, "turn_pause_seconds": 0.0, "idle_after_seconds": 1.2},
    {"pattern": "b1_multi_exchange", "exchanges": 3, "request_bytes": 80, "response_bytes": 256, "turn_pause_seconds": 0.85, "idle_after_seconds": 3.8},
    {"pattern": "b1_short_single", "exchanges": 1, "request_bytes": 144, "response_bytes": 480, "turn_pause_seconds": 0.0, "idle_after_seconds": 0.9},
    {"pattern": "b1_multi_exchange", "exchanges": 5, "request_bytes": 64, "response_bytes": 576, "turn_pause_seconds": 0.95, "idle_after_seconds": 5.4},
    {"pattern": "b1_short_single", "exchanges": 1, "request_bytes": 224, "response_bytes": 896, "turn_pause_seconds": 0.0, "idle_after_seconds": 2.1},
    {"pattern": "b1_multi_exchange", "exchanges": 2, "request_bytes": 320, "response_bytes": 1088, "turn_pause_seconds": 1.1, "idle_after_seconds": 4.7},
    {"pattern": "b1_multi_exchange", "exchanges": 4, "request_bytes": 112, "response_bytes": 704, "turn_pause_seconds": 0.8, "idle_after_seconds": 1.5},
    {"pattern": "b1_short_single", "exchanges": 1, "request_bytes": 400, "response_bytes": 1200, "turn_pause_seconds": 0.0, "idle_after_seconds": 5.8},
    {"pattern": "b1_multi_exchange", "exchanges": 6, "request_bytes": 176, "response_bytes": 832, "turn_pause_seconds": 0.9, "idle_after_seconds": 2.6},
    {"pattern": "b1_multi_exchange", "exchanges": 7, "request_bytes": 256, "response_bytes": 960, "turn_pause_seconds": 0.82, "idle_after_seconds": 0.0},
)

DEFAULT_BATCH_5C16_B2_UDP_PLAN: tuple[dict[str, Any], ...] = (
    {"pattern": "b2_asymmetric_burst", "exchanges": 1, "response_count": 3, "burst_pause_seconds": 0.08, "request_bytes": 48, "response_bytes": 160, "turn_pause_seconds": 0.0, "idle_after_seconds": 1.4},
    {"pattern": "b2_asymmetric_burst", "exchanges": 1, "response_count": 5, "burst_pause_seconds": 0.14, "request_bytes": 64, "response_bytes": 288, "turn_pause_seconds": 0.0, "idle_after_seconds": 3.9},
    {"pattern": "b2_asymmetric_burst", "exchanges": 1, "response_count": 4, "burst_pause_seconds": 0.06, "request_bytes": 56, "response_bytes": 448, "turn_pause_seconds": 0.0, "idle_after_seconds": 2.1},
    {"pattern": "b2_asymmetric_burst", "exchanges": 1, "response_count": 7, "burst_pause_seconds": 0.18, "request_bytes": 80, "response_bytes": 608, "turn_pause_seconds": 0.0, "idle_after_seconds": 4.8},
    {"pattern": "b2_asymmetric_burst", "exchanges": 1, "response_count": 6, "burst_pause_seconds": 0.11, "request_bytes": 72, "response_bytes": 768, "turn_pause_seconds": 0.0, "idle_after_seconds": 1.7},
    {"pattern": "b2_asymmetric_burst", "exchanges": 1, "response_count": 8, "burst_pause_seconds": 0.15, "request_bytes": 96, "response_bytes": 896, "turn_pause_seconds": 0.0, "idle_after_seconds": 3.2},
    {"pattern": "b2_asymmetric_burst", "exchanges": 1, "response_count": 5, "burst_pause_seconds": 0.2, "request_bytes": 64, "response_bytes": 960, "turn_pause_seconds": 0.0, "idle_after_seconds": 0.0},
)


def run_bounded_benign_loopback_udp_session(
    *,
    connection_plan: Sequence[Mapping[str, Any]] = DEFAULT_BATCH_5C12_UDP_PLAN,
    overall_deadline_seconds: float = 90.0,
    socket_timeout_seconds: float = 3.0,
    sleep_fn: Callable[[float], None] = _default_sleep_interruptible,
    utc_now_fn: Callable[[], str] = _default_utc_now,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Run varied, non-periodic benign UDP request/response exchanges on 127.0.0.1."""
    if not connection_plan:
        raise ValueError("connection_plan must contain at least one UDP flow spec.")
    if overall_deadline_seconds <= 0:
        raise ValueError("overall_deadline_seconds must be > 0.")
    for spec in connection_plan:
        req_b = int(spec.get("request_bytes", 40))
        resp_b = int(spec["response_bytes"])
        resp_c = int(spec.get("response_count", 1))
        if req_b < 16 or req_b > 1400 or resp_b < 1 or resp_b > 1400 or resp_c < 1:
            raise ValueError("UDP datagram sizes must be <= 1400 bytes and response_count >= 1.")

    stop_event = threading.Event()
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server_sock.bind(("127.0.0.1", 0))
    server_sock.settimeout(0.25)
    server_port = int(server_sock.getsockname()[1])
    server_stats: dict[int, dict[str, int]] = {}
    server_errors: list[str] = []

    def _serve() -> None:
        try:
            while not stop_event.is_set():
                try:
                    data, client_addr = server_sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                header = data.split(b"\n", 1)[0].decode("ascii", errors="replace").strip().split()
                if len(header) >= 2 and header[0] == "REQ":
                    try:
                        resp_len = int(header[1])
                        resp_count = int(header[2]) if len(header) >= 3 else 1
                        burst_ms = int(header[3]) if len(header) >= 4 else 0
                    except ValueError:
                        continue
                    if 1 <= resp_len <= 1400 and 1 <= resp_count <= 20:
                        cport = int(client_addr[1])
                        entry = server_stats.setdefault(
                            cport, {"requests_received": 0, "datagrams_sent": 0, "bytes_sent": 0}
                        )
                        entry["requests_received"] += 1
                        for b_i in range(resp_count):
                            try:
                                server_sock.sendto(b"U" * resp_len, client_addr)
                                entry["datagrams_sent"] += 1
                                entry["bytes_sent"] += resp_len
                            except OSError:
                                return
                            if b_i < resp_count - 1 and burst_ms > 0:
                                sleep_fn(burst_ms / 1000.0)
        except Exception as exc:
            server_errors.append(f"{type(exc).__name__}: {exc}")

    server_thread = threading.Thread(target=_serve, daemon=True)
    server_thread.start()

    t_start = monotonic_fn()
    deadline = t_start + overall_deadline_seconds
    records: list[dict[str, Any]] = []
    attempted = 0
    succeeded = 0
    failed = 0
    total_req_bytes = 0
    total_resp_bytes = 0
    session_error: Optional[str] = None

    try:
        for idx, spec in enumerate(connection_plan):
            if monotonic_fn() >= deadline:
                session_error = "Overall benign loopback UDP deadline exceeded."
                break
            pattern = str(spec["pattern"])
            exchanges = int(spec["exchanges"])
            resp_count = int(spec.get("response_count", 1))
            burst_pause = float(spec.get("burst_pause_seconds", 0.0))
            req_size = max(16, int(spec.get("request_bytes", 40)))
            resp_size = int(spec["response_bytes"])
            turn_pause = float(spec.get("turn_pause_seconds", 0.0))
            idle_after = float(spec.get("idle_after_seconds", 0.0))

            attempted += 1
            c_start_utc = utc_now_fn()
            c_t0 = monotonic_fn()
            client_port: Optional[int] = None
            ex_done = 0
            resp_dgrams = 0
            req_bytes = 0
            resp_bytes = 0
            c_err: Optional[str] = None
            c_status = "failed"

            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.bind(("127.0.0.1", 0))
                sock.settimeout(socket_timeout_seconds)
                client_port = int(sock.getsockname()[1])
                burst_ms = max(0, int(round(burst_pause * 1000.0)))
                for ex_i in range(exchanges):
                    prefix = (
                        f"REQ {resp_size} {resp_count} {burst_ms}\n".encode("ascii")
                        if resp_count > 1 or burst_ms > 0
                        else f"REQ {resp_size}\n".encode("ascii")
                    )
                    pad_len = max(0, req_size - len(prefix))
                    dgram = prefix + (b"Q" * pad_len)
                    sock.sendto(dgram, ("127.0.0.1", server_port))
                    req_bytes += len(dgram)
                    for _ in range(resp_count):
                        resp_data, _ = sock.recvfrom(4096)
                        if len(resp_data) != resp_size:
                            raise RuntimeError(
                                f"Expected {resp_size} UDP response bytes, got {len(resp_data)}."
                            )
                        resp_bytes += len(resp_data)
                        resp_dgrams += 1
                    ex_done += 1
                    if ex_i < exchanges - 1 and turn_pause > 0:
                        sleep_fn(turn_pause)
                c_status = "completed"
                succeeded += 1
            except Exception as exc:
                failed += 1
                c_err = f"{type(exc).__name__}: {exc}"
                if session_error is None:
                    session_error = c_err
            finally:
                try:
                    sock.close()
                except OSError:
                    pass
            c_end_utc = utc_now_fn()
            c_dur = round(monotonic_fn() - c_t0, 4)
            total_req_bytes += req_bytes
            total_resp_bytes += resp_bytes
            records.append(
                {
                    "connection_index": idx,
                    "pattern": pattern,
                    "client_port": client_port,
                    "server_port": server_port,
                    "exchanges_planned": exchanges,
                    "exchanges_completed": ex_done,
                    "response_datagrams_expected": exchanges * resp_count,
                    "response_datagrams_received": resp_dgrams,
                    "server_datagrams_sent": None,
                    "request_bytes_sent": req_bytes,
                    "response_bytes_received": resp_bytes,
                    "idle_after_seconds": idle_after,
                    "started_at_utc": c_start_utc,
                    "ended_at_utc": c_end_utc,
                    "duration_seconds": c_dur,
                    "status": c_status,
                    "error": c_err,
                }
            )
            if idx < len(connection_plan) - 1 and idle_after > 0:
                sleep_fn(idle_after)
    finally:
        stop_event.set()
        try:
            server_sock.close()
        except OSError:
            pass
        server_thread.join(timeout=2.0)

    server_still_alive = server_thread.is_alive()
    if server_still_alive:
        if session_error is None:
            session_error = "UDP helper server thread did not terminate before timeout."
    elif server_errors and session_error is None:
        session_error = f"UDP helper server thread error: {server_errors[0]}"

    # Read server_stats only after confirmed server_thread termination so the final
    # datagrams_sent increment cannot race with client recvfrom() wakeup or alive worker.
    if not server_still_alive:
        for rec in records:
            cport_val = rec.get("client_port")
            srv_info = server_stats.get(cport_val if cport_val is not None else -1, {})
            rec["server_datagrams_sent"] = srv_info.get("datagrams_sent")

    duration = round(monotonic_fn() - t_start, 3)
    all_ok = (
        (attempted == len(connection_plan))
        and (succeeded == len(connection_plan))
        and (failed == 0)
        and (not server_still_alive)
        and (not server_errors)
    )
    return {
        "session_status": "completed" if all_ok else "failed",
        "server_port": server_port,
        "server_thread_terminated": not server_still_alive,
        "connections_attempted": attempted,
        "connections_succeeded": succeeded,
        "connections_failed": failed,
        "total_request_bytes_sent": total_req_bytes,
        "total_response_bytes_received": total_resp_bytes,
        "duration_seconds": duration,
        "connections": records,
        "error": session_error,
    }


def run_batch_5c12_benign_udp_capture(
    *,
    ctrl: Any,
    iface: str = DEFAULT_BATCH_5B_INTERFACE,
    connection_plan: Sequence[Mapping[str, Any]] = DEFAULT_BATCH_5C12_UDP_PLAN,
    overall_deadline_seconds: float = 90.0,
    default_output_dir: Path | str = "data/corpus/local/recordings",
    pre_roll_target_seconds: float = 20.0,
    post_roll_target_seconds: float = 20.0,
    sleep_fn: Callable[[float], None] = _default_sleep_interruptible,
    session_fn: Callable[..., Mapping[str, Any]] = run_bounded_benign_loopback_udp_session,
    utc_now_fn: Callable[[], str] = _default_utc_now,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Execute the Batch 5C12 pre-roll / benign 127.0.0.1 UDP / post-roll lifecycle."""
    start_attempted = False
    full_duration_completed = False
    interrupted = False
    run_errors: list[str] = []
    final_status: Optional[Mapping[str, Any]] = None

    session_id: Optional[str] = None
    recording_started_utc: Optional[str] = None
    pre_roll_completed_utc: Optional[str] = None
    activity_started_utc: Optional[str] = None
    activity_ended_utc: Optional[str] = None
    post_roll_completed_utc: Optional[str] = None
    recording_ended_utc: Optional[str] = None

    pre_roll_seconds: Optional[float] = None
    activity_duration_seconds: Optional[float] = None
    post_roll_seconds: Optional[float] = None

    act_status = "not_started"
    server_port: Optional[int] = None
    connections_attempted: Optional[int] = None
    connections_succeeded: Optional[int] = None
    connections_failed: Optional[int] = None
    total_req_bytes: Optional[int] = None
    total_resp_bytes: Optional[int] = None
    connection_records: list[dict[str, Any]] = []
    act_error: Optional[str] = None

    try:
        start_attempted = True
        st0 = ctrl.start(iface)
        rec0 = st0.get("components", {}).get("metadata_recording", {})
        session_id = rec0.get("session_id")
        if rec0.get("state") != "recording" or not session_id:
            raise RuntimeError(f"Metadata recorder failed to start: {rec0}")

        recording_started_utc = rec0.get("started_at_utc") or utc_now_fn()
        print(f"SESSION_ID: {session_id}", flush=True)
        print(f"RECORDING_STARTED_UTC: {recording_started_utc}", flush=True)
        print(
            f"Pre-roll background capture: waiting {int(pre_roll_target_seconds)} seconds...",
            flush=True,
        )

        t_pre_start = monotonic_fn()
        try:
            sleep_fn(pre_roll_target_seconds)
            pre_roll_completed_utc = utc_now_fn()
        finally:
            pre_roll_seconds = round(monotonic_fn() - t_pre_start, 3)

        activity_started_utc = utc_now_fn()
        print(f"ACTIVITY_STARTED_UTC: {activity_started_utc}", flush=True)
        t_act_start = monotonic_fn()
        try:
            res = session_fn(
                connection_plan=connection_plan,
                overall_deadline_seconds=overall_deadline_seconds,
                sleep_fn=sleep_fn,
                utc_now_fn=utc_now_fn,
                monotonic_fn=monotonic_fn,
            )
            activity_ended_utc = utc_now_fn()
            act_status = str(res.get("session_status") or "failed")
            server_port = res.get("server_port")
            connections_attempted = res.get("connections_attempted")
            connections_succeeded = res.get("connections_succeeded")
            connections_failed = res.get("connections_failed")
            total_req_bytes = res.get("total_request_bytes_sent")
            total_resp_bytes = res.get("total_response_bytes_received")
            connection_records = list(res.get("connections") or [])
            act_error = res.get("error")
            if res.get("duration_seconds") is not None:
                activity_duration_seconds = float(res["duration_seconds"])
            else:
                activity_duration_seconds = round(monotonic_fn() - t_act_start, 3)
        except (KeyboardInterrupt, EOFError):
            activity_ended_utc = utc_now_fn()
            activity_duration_seconds = round(monotonic_fn() - t_act_start, 3)
            raise

        print(
            f"ACTIVITY_ENDED_UTC: {activity_ended_utc} "
            f"(status={act_status}, port={server_port}, ok={connections_succeeded}/{connections_attempted})",
            flush=True,
        )
        print(
            f"Post-roll background capture: waiting {int(post_roll_target_seconds)} seconds...",
            flush=True,
        )

        t_post_start = monotonic_fn()
        try:
            sleep_fn(post_roll_target_seconds)
            post_roll_completed_utc = utc_now_fn()
            full_duration_completed = True
        finally:
            post_roll_seconds = round(monotonic_fn() - t_post_start, 3)
    except (KeyboardInterrupt, EOFError):
        interrupted = True
    except Exception as exc:
        run_errors.append(f"{type(exc).__name__}: {exc}")
    finally:
        if start_attempted:
            should_stop = True
            try:
                st_cur = ctrl.get_status()
                final_status = st_cur
                if st_cur.get("monitoring_state") not in {
                    "running",
                    "starting",
                    "stopping",
                }:
                    should_stop = False
            except Exception as status_exc:
                run_errors.append(
                    f"Pre-stop status error: {type(status_exc).__name__}: {status_exc}"
                )

            if should_stop:
                try:
                    final_status = ctrl.stop()
                except Exception as stop_exc:
                    run_errors.append(
                        f"Stop error: {type(stop_exc).__name__}: {stop_exc}"
                    )
                    try:
                        final_status = ctrl.get_status()
                    except Exception as post_status_exc:
                        run_errors.append(
                            "Post-stop status error: "
                            f"{type(post_status_exc).__name__}: {post_status_exc}"
                        )
        recording_ended_utc = utc_now_fn()

    rec = (final_status or {}).get("components", {}).get("metadata_recording", {})
    if not isinstance(rec, Mapping):
        rec = {}

    resolved_session_id = rec.get("session_id") or session_id
    resolved_rec_start = rec.get("started_at_utc") or recording_started_utc
    resolved_rec_end = rec.get("ended_at_utc") or recording_ended_utc
    combined_run_error = "; ".join(run_errors) if run_errors else None

    act_succeeded = (
        act_status == "completed"
        and connections_succeeded == len(connection_plan)
        and connections_failed == 0
        and act_error is None
    )
    activity_failure_reason = (
        act_error
        or (f"benign_loopback_udp_status={act_status}" if not act_succeeded else None)
    )

    eval_res = evaluate_session_completion(
        recorder_status=rec,
        full_duration_completed=full_duration_completed,
        interrupted=interrupted,
        run_error=combined_run_error,
        activity_succeeded=act_succeeded,
        activity_failure_reason=activity_failure_reason,
        controller_status=final_status,
    )
    completion_status = eval_res["completion_status"]
    failure_reason = eval_res["failure_reason"]
    recorder_completed = eval_res["recorder_completed"]
    drops = eval_res["counters"]

    activity_path: Optional[Path] = None
    activity_log_status = "SKIPPED_NO_SESSION_ID"
    if resolved_session_id:
        out_dir = Path(rec.get("output_dir") or default_output_dir)
        sid_str = str(resolved_session_id)
        fname = (
            f"{sid_str}.activity.json"
            if sid_str.startswith("SESS-")
            else f"SESS-{sid_str}.activity.json"
        )
        activity_path = out_dir / fname
        activity_payload = {
            "session_id": resolved_session_id,
            "activity_type": "benign_controlled_loopback_udp",
            "activity_description": "Varied non-periodic 127.0.0.1 UDP request/response exchanges (short and multi-exchange)",
            "server_ip": "127.0.0.1",
            "server_port": server_port,
            "recording_started_at_utc": resolved_rec_start,
            "pre_roll_completed_at_utc": pre_roll_completed_utc,
            "activity_started_at_utc": activity_started_utc,
            "activity_ended_at_utc": activity_ended_utc,
            "post_roll_completed_at_utc": post_roll_completed_utc,
            "recording_ended_at_utc": resolved_rec_end,
            "pre_roll_seconds": pre_roll_seconds,
            "activity_duration_seconds": activity_duration_seconds,
            "post_roll_seconds": post_roll_seconds,
            "connections_attempted": connections_attempted,
            "connections_succeeded": connections_succeeded,
            "connections_failed": connections_failed,
            "total_request_bytes_sent": total_req_bytes,
            "total_response_bytes_received": total_resp_bytes,
            "benign_loopback_udp_status": act_status,
            "benign_loopback_udp_error": act_error,
            "connections": connection_records,
            "completion_status": completion_status,
            "interruption_or_failure_reason": failure_reason,
            "records_written": rec.get("records_written"),
            "bytes_written": rec.get("bytes_written"),
            "sha256": rec.get("sha256"),
            "queue_counters": eval_res.get("queue_counters", {}),
        }
        try:
            atomic_write_new_json(activity_path, activity_payload)
            activity_log_status = "WRITTEN"
        except Exception:
            activity_log_status = "FAILED"

    healthy = (
        bool(eval_res["healthy_before_activity_log"])
        and activity_log_status == "WRITTEN"
    )

    print("\n=== BATCH 5C12 RECORDING SUMMARY ===", flush=True)
    print(f"SESSION_ID: {resolved_session_id}", flush=True)
    print(f"COMPLETION_STATUS: {completion_status}", flush=True)
    print(f"RECORDER_COMPLETED: {recorder_completed}", flush=True)
    print(f"ACTIVITY_LOG_STATUS: {activity_log_status}", flush=True)
    print(f"SERVER_PORT: {server_port}", flush=True)
    print(
        f"EXCHANGES_SUCCEEDED: {connections_succeeded} / {connections_attempted} "
        f"(failed={connections_failed}, resp_bytes={total_resp_bytes})",
        flush=True,
    )
    print(f"RECORDS_WRITTEN: {rec.get('records_written')}", flush=True)
    print(f"BYTES_WRITTEN: {rec.get('bytes_written')}", flush=True)
    print(f"QUEUE_HIGH_WATERMARK: {rec.get('queue_high_watermark')} / {rec.get('queue_capacity')}", flush=True)
    print(f"SHA256: {rec.get('sha256')}", flush=True)
    print(f"DROP_ERROR_COUNTERS: {json.dumps(drops)}", flush=True)
    print(f"QUEUE_COUNTERS: {json.dumps(eval_res.get('queue_counters', {}))}", flush=True)
    print(f"SESSION_STATUS: {'COMPLETE_PASS' if healthy else 'INCOMPLETE_OR_DEGRADED'}", flush=True)

    return {
        "healthy": healthy,
        "exit_code": 0 if healthy else 1,
        "session_id": resolved_session_id,
        "completion_status": completion_status,
        "recorder_completed": recorder_completed,
        "activity_log_status": activity_log_status,
        "activity_log_path": str(activity_path) if activity_path else None,
        "server_port": server_port,
        "connections_attempted": connections_attempted,
        "connections_succeeded": connections_succeeded,
        "connections_failed": connections_failed,
        "total_response_bytes_received": total_resp_bytes,
        "failure_reason": failure_reason,
    }


def run_bounded_p1_udp_fanout(
    *,
    target_ports_count: int = 35,
    probe_bytes: int = 64,
    pacing_seconds: float = 0.08,
    overall_deadline_seconds: float = 20.0,
    socket_timeout_seconds: float = 2.0,
    sleep_fn: Callable[[float], None] = _default_sleep_interruptible,
    utc_now_fn: Callable[[], str] = _default_utc_now,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Send 35 bounded 127.0.0.1 UDP probes to 35 distinct bound local ports within <10s."""
    if target_ports_count < 30 or target_ports_count > 100:
        raise ValueError("target_ports_count must be between 30 and 100.")
    if probe_bytes < 16 or probe_bytes > 1400:
        raise ValueError("probe_bytes must be between 16 and 1400.")

    stop_event = threading.Event()
    receivers: list[socket.socket] = []
    server_ports: list[int] = []
    for _ in range(target_ports_count):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        s.settimeout(0.2)
        receivers.append(s)
        server_ports.append(int(s.getsockname()[1]))

    def _serve_one(sock: socket.socket) -> None:
        while not stop_event.is_set():
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if data.startswith(b"P1"):
                try:
                    sock.sendto(b"A" * len(data), addr)
                except OSError:
                    break

    threads = [threading.Thread(target=_serve_one, args=(s,), daemon=True) for s in receivers]
    for t in threads:
        t.start()

    t_start = monotonic_fn()
    deadline = t_start + overall_deadline_seconds
    records: list[dict[str, Any]] = []
    attempted = 0
    succeeded = 0
    failed = 0
    err_msg: Optional[str] = None

    try:
        for idx, dst_port in enumerate(server_ports):
            if monotonic_fn() >= deadline:
                err_msg = "P1 UDP fanout deadline exceeded."
                break
            attempted += 1
            t0_utc = utc_now_fn()
            c_port: Optional[int] = None
            c_status = "failed"
            c_err: Optional[str] = None
            csock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                csock.bind(("127.0.0.1", 0))
                csock.settimeout(socket_timeout_seconds)
                c_port = int(csock.getsockname()[1])
                prefix = f"P1 {idx}\n".encode("ascii")
                pkt = prefix + (b"X" * max(0, probe_bytes - len(prefix)))
                csock.sendto(pkt, ("127.0.0.1", dst_port))
                resp, _ = csock.recvfrom(2048)
                if len(resp) != len(pkt):
                    raise RuntimeError(f"Expected {len(pkt)} echo bytes, got {len(resp)}.")
                c_status = "completed"
                succeeded += 1
            except Exception as exc:
                failed += 1
                c_err = f"{type(exc).__name__}: {exc}"
                if err_msg is None:
                    err_msg = c_err
            finally:
                try:
                    csock.close()
                except OSError:
                    pass
            t1_utc = utc_now_fn()
            records.append(
                {
                    "probe_index": idx,
                    "client_port": c_port,
                    "server_port": dst_port,
                    "bytes_sent": probe_bytes,
                    "started_at_utc": t0_utc,
                    "ended_at_utc": t1_utc,
                    "status": c_status,
                    "error": c_err,
                }
            )
            if idx < len(server_ports) - 1 and pacing_seconds > 0:
                sleep_fn(pacing_seconds)
    finally:
        stop_event.set()
        for s in receivers:
            try:
                s.close()
            except OSError:
                pass
        for t in threads:
            t.join(timeout=1.0)

    duration = round(monotonic_fn() - t_start, 3)
    ok = (attempted == target_ports_count) and (succeeded == target_ports_count) and (failed == 0)
    return {
        "session_status": "completed" if ok else "failed",
        "server_ports": server_ports,
        "probes_attempted": attempted,
        "probes_succeeded": succeeded,
        "probes_failed": failed,
        "duration_seconds": duration,
        "probes": records,
        "error": err_msg,
    }


def run_bounded_p2_udp_beaconing(
    *,
    exchanges: int = 7,
    interval_seconds: float = 11.0,
    request_bytes: int = 80,
    response_bytes: int = 96,
    overall_deadline_seconds: float = 95.0,
    socket_timeout_seconds: float = 3.0,
    sleep_fn: Callable[[float], None] = _default_sleep_interruptible,
    utc_now_fn: Callable[[], str] = _default_utc_now,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Send 7 fixed-interval UDP exchanges from one bound client port to one 127.0.0.1 port."""
    if exchanges < 6:
        raise ValueError("RULE_BEACONING requires at least 6 observations.")
    if interval_seconds < 10.0:
        raise ValueError("RULE_BEACONING requires interval_seconds >= 10.0.")
    if request_bytes < 16 or request_bytes > 1400 or response_bytes < 1 or response_bytes > 1400:
        raise ValueError("Datagram sizes must be <= 1400 bytes.")

    stop_event = threading.Event()
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server_sock.bind(("127.0.0.1", 0))
    server_sock.settimeout(0.25)
    server_port = int(server_sock.getsockname()[1])

    def _serve() -> None:
        while not stop_event.is_set():
            try:
                data, addr = server_sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if data.startswith(b"P2"):
                try:
                    server_sock.sendto(b"B" * response_bytes, addr)
                except OSError:
                    break

    server_thread = threading.Thread(target=_serve, daemon=True)
    server_thread.start()

    t_start = monotonic_fn()
    deadline = t_start + overall_deadline_seconds
    client_port: Optional[int] = None
    exchange_logs: list[dict[str, Any]] = []
    succeeded = 0
    failed = 0
    err_msg: Optional[str] = None

    csock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        csock.bind(("127.0.0.1", 0))
        csock.settimeout(socket_timeout_seconds)
        client_port = int(csock.getsockname()[1])
        for idx in range(exchanges):
            if monotonic_fn() >= deadline:
                err_msg = "P2 UDP beaconing deadline exceeded."
                break
            t0_utc = utc_now_fn()
            try:
                prefix = f"P2 {idx}\n".encode("ascii")
                pkt = prefix + (b"Y" * max(0, request_bytes - len(prefix)))
                csock.sendto(pkt, ("127.0.0.1", server_port))
                resp, _ = csock.recvfrom(2048)
                if len(resp) != response_bytes:
                    raise RuntimeError(f"Expected {response_bytes} bytes, got {len(resp)}.")
                succeeded += 1
                status = "completed"
                c_err = None
            except Exception as exc:
                failed += 1
                status = "failed"
                c_err = f"{type(exc).__name__}: {exc}"
                if err_msg is None:
                    err_msg = c_err
            t1_utc = utc_now_fn()
            exchange_logs.append(
                {
                    "exchange_index": idx,
                    "client_port": client_port,
                    "server_port": server_port,
                    "request_bytes": request_bytes,
                    "response_bytes": response_bytes,
                    "started_at_utc": t0_utc,
                    "ended_at_utc": t1_utc,
                    "status": status,
                    "error": c_err,
                }
            )
            if idx < exchanges - 1 and interval_seconds > 0:
                sleep_fn(interval_seconds)
    finally:
        stop_event.set()
        try:
            csock.close()
        except OSError:
            pass
        try:
            server_sock.close()
        except OSError:
            pass
        server_thread.join(timeout=1.0)

    duration = round(monotonic_fn() - t_start, 3)
    ok = (succeeded == exchanges) and (failed == 0)
    return {
        "session_status": "completed" if ok else "failed",
        "client_port": client_port,
        "server_port": server_port,
        "exchanges_attempted": exchanges,
        "exchanges_succeeded": succeeded,
        "exchanges_failed": failed,
        "interval_seconds": interval_seconds,
        "duration_seconds": duration,
        "exchanges": exchange_logs,
        "error": err_msg,
    }


def run_batch_5c17_udp_positive_capture(
    *,
    ctrl: Any,
    scenario: str,
    iface: str = DEFAULT_BATCH_5B_INTERFACE,
    default_output_dir: Path | str = "data/corpus/local/recordings",
    pre_roll_target_seconds: float = 15.0,
    post_roll_target_seconds: float = 15.0,
    sleep_fn: Callable[[float], None] = _default_sleep_interruptible,
    p1_fn: Callable[..., Mapping[str, Any]] = run_bounded_p1_udp_fanout,
    p2_fn: Callable[..., Mapping[str, Any]] = run_bounded_p2_udp_beaconing,
    p3_fn: Optional[Callable[..., Mapping[str, Any]]] = None,
    p2_kwargs: Optional[Mapping[str, Any]] = None,
    utc_now_fn: Callable[[], str] = _default_utc_now,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Execute Batch 5C17/5C18 P1, P2, or P3 controlled 127.0.0.1 UDP positive capture."""
    if scenario not in {"P1", "P2", "P3"}:
        raise ValueError("scenario must be 'P1', 'P2', or 'P3'.")

    start_attempted = False
    full_duration_completed = False
    interrupted = False
    run_errors: list[str] = []
    final_status: Optional[Mapping[str, Any]] = None
    session_id: Optional[str] = None
    recording_started_utc: Optional[str] = None
    pre_roll_completed_utc: Optional[str] = None
    activity_started_utc: Optional[str] = None
    activity_ended_utc: Optional[str] = None
    post_roll_completed_utc: Optional[str] = None
    recording_ended_utc: Optional[str] = None
    pre_roll_seconds: Optional[float] = None
    activity_duration_seconds: Optional[float] = None
    post_roll_seconds: Optional[float] = None
    act_res: Mapping[str, Any] = {}

    try:
        start_attempted = True
        st0 = ctrl.start(iface)
        rec0 = st0.get("components", {}).get("metadata_recording", {})
        session_id = rec0.get("session_id")
        if rec0.get("state") != "recording" or not session_id:
            raise RuntimeError(f"Metadata recorder failed to start: {rec0}")
        recording_started_utc = rec0.get("started_at_utc") or utc_now_fn()

        t_pre = monotonic_fn()
        try:
            sleep_fn(pre_roll_target_seconds)
            pre_roll_completed_utc = utc_now_fn()
        finally:
            pre_roll_seconds = round(monotonic_fn() - t_pre, 3)

        activity_started_utc = utc_now_fn()
        t_act = monotonic_fn()
        try:
            if scenario == "P1":
                act_res = p1_fn(sleep_fn=sleep_fn, utc_now_fn=utc_now_fn, monotonic_fn=monotonic_fn)
            elif scenario == "P2":
                act_res = p2_fn(
                    sleep_fn=sleep_fn,
                    utc_now_fn=utc_now_fn,
                    monotonic_fn=monotonic_fn,
                    **dict(p2_kwargs or {}),
                )
            else:
                fn3 = p3_fn or run_bounded_p3_udp_volume
                act_res = fn3(sleep_fn=sleep_fn, utc_now_fn=utc_now_fn, monotonic_fn=monotonic_fn)
            activity_ended_utc = utc_now_fn()
            activity_duration_seconds = float(
                act_res.get("duration_seconds") or round(monotonic_fn() - t_act, 3)
            )
        except (KeyboardInterrupt, EOFError):
            activity_ended_utc = utc_now_fn()
            activity_duration_seconds = round(monotonic_fn() - t_act, 3)
            raise

        t_post = monotonic_fn()
        try:
            sleep_fn(post_roll_target_seconds)
            post_roll_completed_utc = utc_now_fn()
            full_duration_completed = True
        finally:
            post_roll_seconds = round(monotonic_fn() - t_post, 3)
    except (KeyboardInterrupt, EOFError):
        interrupted = True
    except Exception as exc:
        run_errors.append(f"{type(exc).__name__}: {exc}")
    finally:
        if start_attempted:
            try:
                st_cur = ctrl.get_status()
                final_status = st_cur
                if st_cur.get("monitoring_state") in {"running", "starting", "stopping"}:
                    final_status = ctrl.stop()
            except Exception as stop_exc:
                run_errors.append(f"Stop error: {type(stop_exc).__name__}: {stop_exc}")
        recording_ended_utc = utc_now_fn()

    rec = (final_status or {}).get("components", {}).get("metadata_recording", {})
    if not isinstance(rec, Mapping):
        rec = {}
    resolved_session_id = rec.get("session_id") or session_id
    act_ok = str(act_res.get("session_status")) == "completed" and act_res.get("error") is None
    eval_res = evaluate_session_completion(
        recorder_status=rec,
        full_duration_completed=full_duration_completed,
        interrupted=interrupted,
        run_error="; ".join(run_errors) if run_errors else None,
        activity_succeeded=act_ok,
        activity_failure_reason=act_res.get("error"),
        controller_status=final_status,
    )

    activity_path: Optional[Path] = None
    activity_log_status = "SKIPPED_NO_SESSION_ID"
    if resolved_session_id:
        out_dir = Path(rec.get("output_dir") or default_output_dir)
        sid_str = str(resolved_session_id)
        fname = f"{sid_str}.activity.json" if sid_str.startswith("SESS-") else f"SESS-{sid_str}.activity.json"
        activity_path = out_dir / fname
        payload = {
            "session_id": resolved_session_id,
            "scenario": scenario,
            "activity_type": f"controlled_positive_loopback_udp_{scenario.lower()}",
            "server_ip": "127.0.0.1",
            "recording_started_at_utc": rec.get("started_at_utc") or recording_started_utc,
            "pre_roll_completed_at_utc": pre_roll_completed_utc,
            "activity_started_at_utc": activity_started_utc,
            "activity_ended_at_utc": activity_ended_utc,
            "post_roll_completed_at_utc": post_roll_completed_utc,
            "recording_ended_at_utc": rec.get("ended_at_utc") or recording_ended_utc,
            "pre_roll_seconds": pre_roll_seconds,
            "activity_duration_seconds": activity_duration_seconds,
            "post_roll_seconds": post_roll_seconds,
            "activity_result": dict(act_res),
            "completion_status": eval_res["completion_status"],
            "interruption_or_failure_reason": eval_res["failure_reason"],
            "records_written": rec.get("records_written"),
            "bytes_written": rec.get("bytes_written"),
            "sha256": rec.get("sha256"),
            "queue_counters": eval_res.get("queue_counters", {}),
        }
        try:
            atomic_write_new_json(activity_path, payload)
            activity_log_status = "WRITTEN"
        except Exception:
            activity_log_status = "FAILED"

    healthy = bool(eval_res["healthy_before_activity_log"]) and activity_log_status == "WRITTEN"
    print(
        f"BATCH_5C17_{scenario}: SESSION={resolved_session_id} STATUS={eval_res['completion_status']} "
        f"HEALTHY={healthy} RECORDS={rec.get('records_written')} SHA={rec.get('sha256')}",
        flush=True,
    )
    return {
        "healthy": healthy,
        "exit_code": 0 if healthy else 1,
        "session_id": resolved_session_id,
        "completion_status": eval_res["completion_status"],
        "activity_log_path": str(activity_path) if activity_path else None,
        "activity_result": dict(act_res),
    }


DEFAULT_BATCH_5C18_B3_UDP_PLAN: tuple[dict[str, Any], ...] = (
    {"pattern": "b3_service_query", "exchanges": 1, "request_bytes": 64, "response_bytes": 192, "turn_pause_seconds": 0.0, "idle_after_seconds": 1.6},
    {"pattern": "b3_keepalive", "exchanges": 3, "request_bytes": 96, "response_bytes": 320, "turn_pause_seconds": 0.65, "idle_after_seconds": 4.3},
    {"pattern": "b3_service_query", "exchanges": 1, "request_bytes": 128, "response_bytes": 512, "turn_pause_seconds": 0.0, "idle_after_seconds": 0.9},
    {"pattern": "b3_keepalive", "exchanges": 4, "request_bytes": 160, "response_bytes": 640, "turn_pause_seconds": 1.05, "idle_after_seconds": 5.2},
    {"pattern": "b3_keepalive", "exchanges": 2, "request_bytes": 224, "response_bytes": 896, "turn_pause_seconds": 0.45, "idle_after_seconds": 2.5},
    {"pattern": "b3_service_query", "exchanges": 1, "request_bytes": 300, "response_bytes": 1120, "turn_pause_seconds": 0.0, "idle_after_seconds": 1.1},
    {"pattern": "b3_keepalive", "exchanges": 5, "request_bytes": 80, "response_bytes": 448, "turn_pause_seconds": 0.85, "idle_after_seconds": 3.8},
    {"pattern": "b3_keepalive", "exchanges": 6, "request_bytes": 112, "response_bytes": 768, "turn_pause_seconds": 0.55, "idle_after_seconds": 2.0},
    {"pattern": "b3_keepalive", "exchanges": 3, "request_bytes": 192, "response_bytes": 1024, "turn_pause_seconds": 1.25, "idle_after_seconds": 0.0},
)


def run_bounded_p3_udp_volume(
    *,
    datagram_count: int = 120,
    datagram_bytes: int = 1200,
    pacing_seconds: float = 0.02,
    overall_deadline_seconds: float = 20.0,
    socket_timeout_seconds: float = 3.0,
    sleep_fn: Callable[[float], None] = _default_sleep_interruptible,
    utc_now_fn: Callable[[], str] = _default_utc_now,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Send 120 bounded 1,200B UDP datagrams on one 127.0.0.1 flow to exceed RULE_TRAFFIC_VOLUME."""
    if datagram_count < 100 or datagram_count > 499:
        raise ValueError("datagram_count must be between 100 and 499.")
    if datagram_bytes < 64 or datagram_bytes > 1400:
        raise ValueError("datagram_bytes must be between 64 and 1400.")

    stop_event = threading.Event()
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server_sock.bind(("127.0.0.1", 0))
    server_sock.settimeout(0.25)
    server_port = int(server_sock.getsockname()[1])
    received_count = 0

    def _serve() -> None:
        nonlocal received_count
        while not stop_event.is_set():
            try:
                data, addr = server_sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if data.startswith(b"P3END"):
                try:
                    server_sock.sendto(f"OK {received_count}".encode("ascii"), addr)
                except OSError:
                    break
            elif data.startswith(b"P3 "):
                received_count += 1

    server_thread = threading.Thread(target=_serve, daemon=True)
    server_thread.start()

    t_start = monotonic_fn()
    t0_utc = utc_now_fn()
    deadline = t_start + overall_deadline_seconds
    client_port: Optional[int] = None
    sent_count = 0
    bytes_sent = 0
    err_msg: Optional[str] = None
    ack_text: Optional[str] = None

    csock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        csock.bind(("127.0.0.1", 0))
        csock.settimeout(socket_timeout_seconds)
        client_port = int(csock.getsockname()[1])
        for idx in range(datagram_count):
            if monotonic_fn() >= deadline:
                err_msg = "P3 UDP volume deadline exceeded."
                break
            prefix = f"P3 {idx}\n".encode("ascii")
            pkt = prefix + (b"V" * max(0, datagram_bytes - len(prefix)))
            csock.sendto(pkt, ("127.0.0.1", server_port))
            sent_count += 1
            bytes_sent += len(pkt)
            if pacing_seconds > 0:
                sleep_fn(pacing_seconds)
        csock.sendto(b"P3END\n", ("127.0.0.1", server_port))
        resp, _ = csock.recvfrom(256)
        ack_text = resp.decode("ascii", errors="replace")
    except Exception as exc:
        err_msg = f"{type(exc).__name__}: {exc}"
    finally:
        stop_event.set()
        try:
            csock.close()
        except OSError:
            pass
        try:
            server_sock.close()
        except OSError:
            pass
        server_thread.join(timeout=1.0)

    t1_utc = utc_now_fn()
    duration = round(monotonic_fn() - t_start, 3)
    ok = (sent_count == datagram_count) and (err_msg is None) and (ack_text is not None)
    return {
        "session_status": "completed" if ok else "failed",
        "client_port": client_port,
        "server_port": server_port,
        "datagrams_sent": sent_count,
        "server_datagrams_received": received_count,
        "datagram_bytes": datagram_bytes,
        "total_app_bytes_sent": bytes_sent,
        "ack_summary": ack_text,
        "started_at_utc": t0_utc,
        "ended_at_utc": t1_utc,
        "duration_seconds": duration,
        "error": err_msg,
    }
