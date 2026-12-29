"""Bounded, privacy-preserving metadata-only JSONL recorder (``netsentry.metadata.v1``).

Writes validated packet metadata events incrementally to a ``.jsonl.part`` file
via a dedicated bounded queue and daemon writer thread, and maintains a
``.meta.json`` sidecar. Finalizes to ``.jsonl`` with a streaming SHA-256
checksum only upon clean, lossless completion.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import queue
import re
import threading
import time
from typing import Any, Mapping, Optional
import uuid

from netsentry.capture.metadata_schema import (
    METADATA_SCHEMA_VERSION,
    MetadataValidationError,
    serialize_metadata_event,
)
from netsentry.utils.app_paths import is_frozen, resolve_recording_dir

logger = logging.getLogger(__name__)

DEFAULT_RECORDING_DIR = Path("data/corpus/local/recordings")
DEFAULT_RECORDER_QUEUE_CAPACITY = 2048
DEFAULT_RECORDER_MAX_RECORDS = 500_000
DEFAULT_RECORDER_MAX_BYTES = 100 * 1024 * 1024  # 100 MiB
DEFAULT_RECORDER_FLUSH_EVERY = 100
DEFAULT_RECORDER_DRAIN_TIMEOUT_SECONDS = 5.0
_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")


def _utc_iso_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _parse_env_bool(raw: Optional[str], *, default: bool, name: str) -> bool:
    if raw is None or not raw.strip():
        return default
    val = raw.strip().lower()
    if val in {"1", "true", "yes", "on"}:
        return True
    if val in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"{name} must be a boolean string, got {raw!r}.")


def _parse_env_int(
    raw: Optional[str], *, default: int, minimum: int, name: str
) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        val = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer >= {minimum}, got {raw!r}.") from exc
    if val < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {val}.")
    return val


def _parse_env_float(
    raw: Optional[str], *, default: float, minimum: float, name: str
) -> float:
    if raw is None or not raw.strip():
        return default
    try:
        val = float(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be a finite number >= {minimum}, got {raw!r}.") from exc
    if not math.isfinite(val) or val < minimum:
        raise ValueError(f"{name} must be finite and >= {minimum}, got {val}.")
    return val


@dataclass(frozen=True)
class MetadataRecordingConfig:
    """Opt-in configuration for bounded metadata-only JSONL recording."""

    enabled: bool = False
    output_dir: Path = DEFAULT_RECORDING_DIR
    queue_capacity: int = DEFAULT_RECORDER_QUEUE_CAPACITY
    max_records: int = DEFAULT_RECORDER_MAX_RECORDS
    max_bytes: int = DEFAULT_RECORDER_MAX_BYTES
    flush_every_records: int = DEFAULT_RECORDER_FLUSH_EVERY
    drain_timeout_seconds: float = DEFAULT_RECORDER_DRAIN_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise ValueError("enabled must be a boolean.")
        out = Path(self.output_dir)
        object.__setattr__(self, "output_dir", out)
        for field_name, minimum in (
            ("queue_capacity", 1),
            ("max_records", 1),
            ("max_bytes", 1),
            ("flush_every_records", 1),
        ):
            val = getattr(self, field_name)
            if isinstance(val, bool) or not isinstance(val, int) or val < minimum:
                raise ValueError(f"{field_name} must be an integer >= {minimum}.")
        if (
            isinstance(self.drain_timeout_seconds, bool)
            or not isinstance(self.drain_timeout_seconds, (int, float))
            or not math.isfinite(self.drain_timeout_seconds)
            or self.drain_timeout_seconds < 0.0
        ):
            raise ValueError("drain_timeout_seconds must be a finite number >= 0.")

    @classmethod
    def from_env(cls) -> "MetadataRecordingConfig":
        """Load opt-in recording configuration from ``NETSENTRY_METADATA_RECORDING_*``."""
        enabled = _parse_env_bool(
            os.environ.get("NETSENTRY_METADATA_RECORDING_ENABLED"),
            default=False,
            name="NETSENTRY_METADATA_RECORDING_ENABLED",
        )
        raw_dir = os.environ.get("NETSENTRY_METADATA_RECORDING_DIR")
        raw_data_dir = os.environ.get("NETSENTRY_DATA_DIR")
        has_rec_override = raw_dir is not None and bool(raw_dir.strip())
        has_data_override = raw_data_dir is not None and bool(raw_data_dir.strip())
        if has_rec_override or has_data_override or is_frozen():
            output_dir = resolve_recording_dir(
                raw_dir.strip() if has_rec_override else None
            )
        else:
            output_dir = DEFAULT_RECORDING_DIR
        queue_capacity = _parse_env_int(
            os.environ.get("NETSENTRY_METADATA_RECORDING_QUEUE_CAPACITY"),
            default=DEFAULT_RECORDER_QUEUE_CAPACITY,
            minimum=1,
            name="NETSENTRY_METADATA_RECORDING_QUEUE_CAPACITY",
        )
        max_records = _parse_env_int(
            os.environ.get("NETSENTRY_METADATA_RECORDING_MAX_RECORDS"),
            default=DEFAULT_RECORDER_MAX_RECORDS,
            minimum=1,
            name="NETSENTRY_METADATA_RECORDING_MAX_RECORDS",
        )
        max_bytes = _parse_env_int(
            os.environ.get("NETSENTRY_METADATA_RECORDING_MAX_BYTES"),
            default=DEFAULT_RECORDER_MAX_BYTES,
            minimum=1,
            name="NETSENTRY_METADATA_RECORDING_MAX_BYTES",
        )
        flush_every = _parse_env_int(
            os.environ.get("NETSENTRY_METADATA_RECORDING_FLUSH_EVERY"),
            default=DEFAULT_RECORDER_FLUSH_EVERY,
            minimum=1,
            name="NETSENTRY_METADATA_RECORDING_FLUSH_EVERY",
        )
        drain_timeout = _parse_env_float(
            os.environ.get("NETSENTRY_METADATA_RECORDING_DRAIN_TIMEOUT"),
            default=DEFAULT_RECORDER_DRAIN_TIMEOUT_SECONDS,
            minimum=0.0,
            name="NETSENTRY_METADATA_RECORDING_DRAIN_TIMEOUT",
        )
        return cls(
            enabled=enabled,
            output_dir=output_dir,
            queue_capacity=queue_capacity,
            max_records=max_records,
            max_bytes=max_bytes,
            flush_every_records=flush_every,
            drain_timeout_seconds=drain_timeout,
        )


def _atomic_write_json(path: Path, payload: Mapping[str, Any]) -> None:
    """Write JSON atomically via a temporary sibling file and ``os.replace``."""
    tmp_path = path.with_name(f"{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        with tmp_path.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
            handle.write("\n")
            handle.flush()
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


class MetadataJsonlRecorder:
    """Thread-safe, bounded, non-blocking JSONL metadata recorder.

    Overflow policy: ``drop_newest`` — when the bounded writer queue is full,
    ``record_event()`` immediately discards the incoming event, increments
    ``queue_full_drops``, and returns ``False`` without blocking the caller.

    Shutdown policy: the writer runs on a daemon thread so a stalled OS write
    can never hang process exit indefinitely. ``stop()`` stops accepting new
    events, drains the queue up to ``drain_timeout_seconds``, and marks any
    timed-out, dropped, limit-truncated, or errored session as ``incomplete``
    or ``failed`` (leaving the ``.jsonl.part`` file unfinalized).
    """

    OVERFLOW_POLICY = "drop_newest"

    def __init__(self, config: Optional[MetadataRecordingConfig] = None) -> None:
        self.config = config if config is not None else MetadataRecordingConfig()
        self._lock = threading.RLock()
        self._queue: queue.Queue[Mapping[str, Any]] = queue.Queue(
            maxsize=self.config.queue_capacity
        )
        self._writer_thread: Optional[threading.Thread] = None
        self._drain_event = threading.Event()
        self._abort_event = threading.Event()
        self._accepting = False

        self._state: str = "idle"
        self._session_id: Optional[str] = None
        self._started_at_utc: Optional[str] = None
        self._ended_at_utc: Optional[str] = None
        self._part_path: Optional[Path] = None
        self._jsonl_path: Optional[Path] = None
        self._sidecar_path: Optional[Path] = None
        self._file_handle: Optional[Any] = None
        self._hasher = hashlib.sha256()

        self._records_written: int = 0
        self._bytes_written: int = 0
        self._queue_full_drops: int = 0
        self._invalid_record_drops: int = 0
        self._serialization_errors: int = 0
        self._write_errors: int = 0
        self._limit_drops: int = 0
        self._writer_failure_drops: int = 0
        self._finalized: bool = False
        self._queue_high_watermark: int = 0
        self._sha256: Optional[str] = None
        self._reason: Optional[str] = None

    def start(self, session_id: Optional[str] = None) -> dict[str, Any]:
        """Start a new metadata recording session without overwriting existing files."""
        with self._lock:
            if self._state == "recording" or (
                self._writer_thread is not None and self._writer_thread.is_alive()
            ):
                raise RuntimeError("MetadataJsonlRecorder is already recording.")

            if session_id is None:
                stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                resolved_id = f"REC-{stamp}-{uuid.uuid4().hex[:8]}"
            else:
                if not isinstance(session_id, str) or not _SESSION_ID_RE.match(
                    session_id
                ):
                    raise ValueError(
                        "session_id must match ^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$."
                    )
                resolved_id = session_id

            out_dir = self.config.output_dir
            out_dir.mkdir(parents=True, exist_ok=True)

            part_path = out_dir / f"{resolved_id}.jsonl.part"
            jsonl_path = out_dir / f"{resolved_id}.jsonl"
            sidecar_path = out_dir / f"{resolved_id}.meta.json"

            for existing in (part_path, jsonl_path, sidecar_path):
                if existing.exists():
                    raise FileExistsError(
                        f"Refusing to overwrite existing recording artifact: {existing}"
                    )

            # Drain any leftover queue items from a previous aborted run
            while True:
                try:
                    self._queue.get_nowait()
                    self._queue.task_done()
                except queue.Empty:
                    break

            self._drain_event.clear()
            self._abort_event.clear()
            self._hasher = hashlib.sha256()
            self._records_written = 0
            self._bytes_written = 0
            self._queue_full_drops = 0
            self._invalid_record_drops = 0
            self._serialization_errors = 0
            self._write_errors = 0
            self._limit_drops = 0
            self._writer_failure_drops = 0
            self._finalized = False
            self._queue_high_watermark = 0
            self._sha256 = None
            self._reason = None
            self._ended_at_utc = None

            self._session_id = resolved_id
            self._started_at_utc = _utc_iso_now()
            self._part_path = part_path
            self._jsonl_path = jsonl_path
            self._sidecar_path = sidecar_path

            try:
                self._file_handle = part_path.open("xb")
                self._state = "recording"
                _atomic_write_json(sidecar_path, self._build_sidecar_locked())
            except Exception as exc:
                self._close_file_locked()
                self._state = "failed"
                self._ended_at_utc = _utc_iso_now()
                self._reason = f"Failed to initialize recording files: {exc}"
                raise

            self._accepting = True
            worker = threading.Thread(
                target=self._writer_loop,
                name=f"NetSentry-MetadataRecorder-{resolved_id}",
                daemon=True,
            )
            self._writer_thread = worker
            worker.start()
            return self.get_status()

    def _drain_pending_after_failure_locked(self) -> None:
        """Account for queued events that can no longer be written after a fatal error."""
        while True:
            try:
                self._queue.get_nowait()
                self._queue.task_done()
                self._writer_failure_drops += 1
            except Exception:
                break

    def _sync_writer_health_locked(self) -> None:
        """Detect unexpected writer-thread termination and transition state safely."""
        if (
            self._state == "recording"
            and self._writer_thread is not None
            and not self._writer_thread.is_alive()
            and not self._drain_event.is_set()
        ):
            self._accepting = False
            self._abort_event.set()
            if self._write_errors == 0:
                self._write_errors += 1
            if self._reason is None:
                self._reason = "Writer thread terminated unexpectedly."
            self._state = "failed" if self._records_written == 0 else "incomplete"
            self._sha256 = None
            self._close_file_locked()
            self._drain_pending_after_failure_locked()

    def record_event(self, event: Mapping[str, Any]) -> bool:
        """Enqueue a metadata event without blocking or performing disk I/O."""
        with self._lock:
            self._sync_writer_health_locked()
            if self._write_errors > 0 and self._session_id is not None:
                self._writer_failure_drops += 1
                return False
            if not self._accepting or self._state != "recording":
                return False
            try:
                snapshot = dict(event) if isinstance(event, Mapping) else event  # type: ignore[assignment]
            except Exception:
                self._invalid_record_drops += 1
                return False
            try:
                self._queue.put_nowait(snapshot)  # type: ignore[arg-type]
            except queue.Full:
                self._queue_full_drops += 1
                return False
            depth = self._queue.qsize()
            if depth > self._queue_high_watermark:
                self._queue_high_watermark = depth
            return True

    def _close_file_locked(self) -> None:
        handle = self._file_handle
        self._file_handle = None
        if handle is not None:
            try:
                handle.flush()
            except Exception:
                pass
            try:
                handle.close()
            except Exception:
                pass

    def _writer_loop(self) -> None:
        """Dedicated daemon worker serializing and writing queued metadata."""
        try:
            while not self._abort_event.is_set():
                try:
                    item = self._queue.get(timeout=0.05)
                except queue.Empty:
                    if self._drain_event.is_set():
                        break
                    continue

                try:
                    self._handle_queued_item(item)
                finally:
                    self._queue.task_done()
        except Exception as exc:
            with self._lock:
                self._accepting = False
                self._abort_event.set()
                if self._write_errors == 0:
                    self._write_errors += 1
                if self._reason is None:
                    self._reason = (
                        f"Writer thread terminated unexpectedly: {type(exc).__name__}"
                    )
                self._state = "failed" if self._records_written == 0 else "incomplete"
                self._sha256 = None
                self._close_file_locked()
                self._drain_pending_after_failure_locked()
            logger.exception("Metadata recorder writer thread failed unexpectedly.")
            raise
        finally:
            with self._lock:
                self._close_file_locked()

    def _handle_queued_item(self, item: Any) -> None:
        with self._lock:
            if self._write_errors > 0:
                self._writer_failure_drops += 1
                return
            if self._abort_event.is_set() or self._file_handle is None:
                return

        try:
            line_str = serialize_metadata_event(item)
        except MetadataValidationError:
            with self._lock:
                self._invalid_record_drops += 1
            return
        except Exception as exc:
            with self._lock:
                self._serialization_errors += 1
                if self._reason is None:
                    self._reason = f"Serialization error: {exc}"
            return

        line_bytes = (line_str + "\n").encode("utf-8")

        with self._lock:
            if self._abort_event.is_set() or self._file_handle is None:
                return
            if self._records_written + 1 > self.config.max_records:
                self._limit_drops += 1
                if self._reason is None:
                    self._reason = (
                        f"Maximum record count reached ({self.config.max_records})."
                    )
                return
            if self._bytes_written + len(line_bytes) > self.config.max_bytes:
                self._limit_drops += 1
                if self._reason is None:
                    self._reason = (
                        f"Maximum file size reached ({self.config.max_bytes} bytes)."
                    )
                return
            handle = self._file_handle
            should_flush = (
                (self._records_written + 1) % self.config.flush_every_records == 0
            )

        try:
            handle.write(line_bytes)
            if should_flush:
                handle.flush()
        except OSError as exc:
            with self._lock:
                self._write_errors += 1
                self._accepting = False
                self._abort_event.set()
                self._reason = f"Disk write error: {exc}"
                self._state = "failed" if self._records_written == 0 else "incomplete"
                self._sha256 = None
                self._close_file_locked()
                self._drain_pending_after_failure_locked()
            return
        except Exception as exc:
            with self._lock:
                self._write_errors += 1
                self._accepting = False
                self._abort_event.set()
                self._reason = f"Unexpected writer error: {exc}"
                self._state = "failed" if self._records_written == 0 else "incomplete"
                self._sha256 = None
                self._close_file_locked()
                self._drain_pending_after_failure_locked()
            return

        with self._lock:
            self._hasher.update(line_bytes)
            self._records_written += 1
            self._bytes_written += len(line_bytes)

    def stop(self, drain_timeout: Optional[float] = None) -> dict[str, Any]:
        """Stop accepting events, drain within timeout, and finalize or mark incomplete."""
        timeout = (
            self.config.drain_timeout_seconds
            if drain_timeout is None
            else float(drain_timeout)
        )
        if not math.isfinite(timeout) or timeout < 0.0:
            raise ValueError("drain_timeout must be a finite number >= 0.")

        with self._lock:
            if self._finalized or self._state == "idle":
                return self.get_status()
            self._accepting = False
            if self._state == "recording":
                self._state = "stopping"
            self._drain_event.set()
            worker = self._writer_thread

        if worker is not None and worker.is_alive():
            worker.join(timeout=timeout)

        timed_out = worker is not None and worker.is_alive()
        if timed_out:
            self._abort_event.set()

        with self._lock:
            self._ended_at_utc = _utc_iso_now()
            if timed_out:
                self._close_file_locked()
                self._state = "incomplete"
                self._sha256 = None
                self._reason = (
                    f"Shutdown drain timeout exceeded ({timeout:.3f}s) with "
                    f"{self._queue.qsize()} queued record(s) remaining."
                )
            else:
                self._writer_thread = None
                self._close_file_locked()
                self._finalize_locked()

            if self._sidecar_path is not None:
                try:
                    _atomic_write_json(self._sidecar_path, self._build_sidecar_locked())
                except Exception as exc:
                    self._write_errors += 1
                    self._state = "failed"
                    self._sha256 = None
                    self._reason = f"Failed to write sidecar metadata: {exc}"
                    logger.error("Failed to write metadata sidecar: %s", exc)

            self._finalized = True
            return self.get_status()

    def _finalize_locked(self) -> None:
        total_drops = (
            self._queue_full_drops
            + self._invalid_record_drops
            + self._serialization_errors
            + self._limit_drops
        )
        if self._write_errors > 0 and self._records_written == 0:
            self._state = "failed"
            self._sha256 = None
            return

        if self._write_errors > 0 or total_drops > 0:
            self._state = "incomplete"
            self._sha256 = None
            if self._reason is None:
                self._reason = (
                    "Recording incomplete due to dropped or errored records "
                    f"(queue_full={self._queue_full_drops}, "
                    f"invalid={self._invalid_record_drops}, "
                    f"serialization={self._serialization_errors}, "
                    f"limit={self._limit_drops}, "
                    f"write={self._write_errors})."
                )
            return

        if self._part_path is None or self._jsonl_path is None:
            self._state = "failed"
            self._sha256 = None
            self._reason = "Missing recording file path during finalization."
            return

        if self._jsonl_path.exists():
            self._write_errors += 1
            self._state = "failed"
            self._sha256 = None
            self._reason = (
                f"Target finalized file already exists: {self._jsonl_path}"
            )
            return

        try:
            os.replace(self._part_path, self._jsonl_path)
            self._sha256 = self._hasher.hexdigest()
            self._state = "completed"
            self._reason = None
        except OSError as exc:
            self._write_errors += 1
            self._state = "failed"
            self._sha256 = None
            self._reason = f"Atomic finalization failed: {exc}"

    def _build_sidecar_locked(self) -> dict[str, Any]:
        return {
            "schema_version": METADATA_SCHEMA_VERSION,
            "session_id": self._session_id,
            "started_at_utc": self._started_at_utc,
            "ended_at_utc": self._ended_at_utc,
            "status": self._state,
            "overflow_policy": self.OVERFLOW_POLICY,
            "records_written": self._records_written,
            "bytes_written": self._bytes_written,
            "queue_full_drops": self._queue_full_drops,
            "invalid_record_drops": self._invalid_record_drops,
            "serialization_errors": self._serialization_errors,
            "write_errors": self._write_errors,
            "limit_drops": self._limit_drops,
            "writer_failure_drops": self._writer_failure_drops,
            "queue_capacity": self.config.queue_capacity,
            "queue_high_watermark": self._queue_high_watermark,
            "max_records": self.config.max_records,
            "max_bytes": self.config.max_bytes,
            "sha256": self._sha256 if self._state == "completed" else None,
            "reason": self._reason,
        }

    def get_status(self) -> dict[str, Any]:
        """Return thread-safe snapshot of recorder state, paths, and counters."""
        with self._lock:
            self._sync_writer_health_locked()
            return {
                "enabled": self.config.enabled,
                "schema_version": METADATA_SCHEMA_VERSION,
                "state": self._state,
                "session_id": self._session_id,
                "overflow_policy": self.OVERFLOW_POLICY,
                "output_dir": str(self.config.output_dir),
                "part_path": str(self._part_path) if self._part_path else None,
                "jsonl_path": (
                    str(self._jsonl_path)
                    if self._state == "completed" and self._jsonl_path is not None
                    else None
                ),
                "sidecar_path": str(self._sidecar_path) if self._sidecar_path else None,
                "started_at_utc": self._started_at_utc,
                "ended_at_utc": self._ended_at_utc,
                "records_written": self._records_written,
                "bytes_written": self._bytes_written,
                "queue_depth": self._queue.qsize(),
                "queue_capacity": self.config.queue_capacity,
                "queue_high_watermark": self._queue_high_watermark,
                "queue_full_drops": self._queue_full_drops,
                "invalid_record_drops": self._invalid_record_drops,
                "serialization_errors": self._serialization_errors,
                "write_errors": self._write_errors,
                "limit_drops": self._limit_drops,
                "writer_failure_drops": self._writer_failure_drops,
                "max_records": self.config.max_records,
                "max_bytes": self.config.max_bytes,
                "sha256": self._sha256,
                "reason": self._reason,
            }


__all__ = [
    "DEFAULT_RECORDER_DRAIN_TIMEOUT_SECONDS",
    "DEFAULT_RECORDER_FLUSH_EVERY",
    "DEFAULT_RECORDER_MAX_BYTES",
    "DEFAULT_RECORDER_MAX_RECORDS",
    "DEFAULT_RECORDER_QUEUE_CAPACITY",
    "DEFAULT_RECORDING_DIR",
    "MetadataJsonlRecorder",
    "MetadataRecordingConfig",
]
