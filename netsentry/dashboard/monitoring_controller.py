"""Thread-safe monitoring lifecycle controller for NetSentry."""

from collections import deque
import logging
import math
import os
import queue
import threading
import time
from typing import Any, Callable, Iterable, Mapping, Optional
import uuid

from netsentry.capture.metadata_recorder import (
    MetadataJsonlRecorder,
    MetadataRecordingConfig,
)
from netsentry.capture.packet_sniffer import (
    DEFAULT_INTERFACE,
    discover_interfaces,
    get_if_list,
    resolve_capture_interface,
    stream_packets,
)
from netsentry.dashboard.serializers import (
    DEFAULT_PAGE_LIMIT,
    paginate_items,
    serialize_alert,
    serialize_flow,
    serialize_incident,
    serialize_stored_flow,
)
from netsentry.detection.alert_manager import (
    AlertFeedback,
    AlertManager,
    AlertSeverity,
    AlertStatus,
    SecurityAlert,
    _normalize_feedback,
    _normalize_feedback_note,
    _normalize_status,
)
from netsentry.detection.correlation import (
    IncidentCorrelator,
    IncidentStatus,
    SecurityIncident,
    normalize_incident_status,
)
from netsentry.detection.rule_engine import RuleEngine
from netsentry.detection.suppression import SuppressionPolicy
from netsentry.features.flow_tracker import FlowRecord
from netsentry.features.traffic_analyzer import TrafficAnalyzer
from netsentry.storage.alert_repository import AlertRepository
from netsentry.storage.database import DatabaseError, DatabaseManager
from netsentry.storage.flow_repository import FlowRepository
from netsentry.storage.incident_repository import IncidentRepository
from netsentry.storage.retention import RetentionManager
from netsentry.storage.session_repository import SessionRepository

logger = logging.getLogger(__name__)

_SESSION_PACKET_FLUSH_INTERVAL = 100
_FLOW_FLUSH_BATCH_SIZE = 32
DEFAULT_CAPTURE_QUEUE_CAPACITY = 4096
DEFAULT_DRAIN_TIMEOUT_SECONDS = 15.0
DEFAULT_MAX_ACTIVE_DRAIN_SECONDS = 45.0
CONSUMER_DRAIN_TIMEOUT_ENV = "NETSENTRY_CONSUMER_DRAIN_TIMEOUT"


def _validate_drain_timeout(value: Any, name: str = "drain_timeout") -> float:
    """Validate that a consumer drain timeout is a finite positive number."""
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
        or float(value) <= 0.0
    ):
        raise ValueError(f"{name} must be a finite number > 0.")
    return float(value)


def resolve_drain_timeout_from_env(
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve consumer drain timeout from ``NETSENTRY_CONSUMER_DRAIN_TIMEOUT``."""
    source = os.environ if env is None else env
    raw = source.get(CONSUMER_DRAIN_TIMEOUT_ENV)
    if raw is None or not str(raw).strip():
        return DEFAULT_DRAIN_TIMEOUT_SECONDS
    text = str(raw).strip()
    if text.lower() in {"true", "false"}:
        raise ValueError(
            f"{CONSUMER_DRAIN_TIMEOUT_ENV} must be a finite number > 0, got {raw!r}."
        )
    try:
        parsed = float(text)
    except ValueError as exc:
        raise ValueError(
            f"{CONSUMER_DRAIN_TIMEOUT_ENV} must be a finite number > 0, got {raw!r}."
        ) from exc
    return _validate_drain_timeout(parsed, name=CONSUMER_DRAIN_TIMEOUT_ENV)


class MonitoringConflictError(RuntimeError):
    """Raised when a start/stop request conflicts with current monitoring state."""


class MonitoringController:
    """Coordinates background packet capture, traffic analysis, IDS, and SQLite."""

    def __init__(
        self,
        traffic_analyzer: Optional[TrafficAnalyzer] = None,
        rule_engine: Optional[RuleEngine] = None,
        capture_fn: Optional[Callable[..., None]] = None,
        interface_list_fn: Optional[Callable[[], list[str]]] = None,
        interface_discovery_fn: Optional[Callable[[], dict[str, Any]]] = None,
        authorized_interfaces: Optional[Iterable[str]] = None,
        default_interface: Optional[str] = DEFAULT_INTERFACE,
        db_manager: Optional[DatabaseManager] = None,
        alert_repository: Optional[AlertRepository] = None,
        flow_repository: Optional[FlowRepository] = None,
        session_repository: Optional[SessionRepository] = None,
        retention_manager: Optional[RetentionManager] = None,
        suppression_policy: Optional[SuppressionPolicy] = None,
        incident_repository: Optional[IncidentRepository] = None,
        incident_correlator: Optional[IncidentCorrelator] = None,
        queue_capacity: int = DEFAULT_CAPTURE_QUEUE_CAPACITY,
        drain_timeout: Optional[float] = None,
        metadata_recorder: Optional[MetadataJsonlRecorder] = None,
        recording_config: Optional[MetadataRecordingConfig] = None,
    ) -> None:
        if (
            isinstance(queue_capacity, bool)
            or not isinstance(queue_capacity, int)
            or queue_capacity < 1
        ):
            raise ValueError("queue_capacity must be an integer >= 1.")
        resolved_drain_timeout = (
            resolve_drain_timeout_from_env()
            if drain_timeout is None
            else _validate_drain_timeout(drain_timeout, name="drain_timeout")
        )

        self.traffic_analyzer = (
            traffic_analyzer
            if traffic_analyzer is not None
            else TrafficAnalyzer()
        )
        self.db_manager = db_manager
        self.alert_repository = alert_repository
        self.flow_repository = flow_repository
        self.session_repository = session_repository
        self.retention_manager = retention_manager
        if incident_repository is not None:
            self.incident_repository: Optional[IncidentRepository] = incident_repository
        elif db_manager is not None and alert_repository is not None:
            self.incident_repository = IncidentRepository(db_manager)
        else:
            self.incident_repository = None

        self.incident_correlator = (
            incident_correlator
            if incident_correlator is not None
            else IncidentCorrelator(
                incident_repository=self.incident_repository,
                alert_repository=self.alert_repository,
            )
        )

        if rule_engine is not None:
            self.rule_engine = rule_engine
            if self.rule_engine.alert_manager._incident_correlator is None:
                self.rule_engine.alert_manager._incident_correlator = (
                    self.incident_correlator
                )
        else:
            alert_mgr = AlertManager(
                alert_repository=alert_repository,
                incident_correlator=self.incident_correlator,
            )
            self.rule_engine = RuleEngine(
                alert_manager=alert_mgr,
                suppression_policy=suppression_policy,
            )

        self._capture_fn = (
            capture_fn if capture_fn is not None else stream_packets
        )
        self._interface_list_fn = (
            interface_list_fn if interface_list_fn is not None else get_if_list
        )
        self._interface_discovery_fn = (
            interface_discovery_fn
            if interface_discovery_fn is not None
            else discover_interfaces
        )
        self.authorized_interfaces: Optional[set[str]] = (
            set(authorized_interfaces)
            if authorized_interfaces is not None
            else None
        )
        self.default_interface = default_interface

        self.queue_capacity = queue_capacity
        self.drain_timeout = resolved_drain_timeout

        self._lock = threading.RLock()
        self._processing_lock = threading.RLock()
        self._flush_lock = threading.Lock()
        self._metrics_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._producer_done_event = threading.Event()
        self._consumer_stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._consumer_thread: Optional[threading.Thread] = None
        self._metadata_queue: queue.Queue[dict[str, Any]] = queue.Queue(
            maxsize=self.queue_capacity
        )

        self._state: str = "stopped"
        self._active_interface: Optional[str] = None
        self._current_session_id: Optional[str] = None
        self._last_error: Optional[str] = None
        self._packets_received: int = 0
        self._packets_enqueued: int = 0
        self._packets_processed: int = 0
        self._packets_dropped_queue_full: int = 0
        self._packets_discarded_shutdown: int = 0
        self._consumer_drain_timed_out: bool = False
        self._processing_errors: int = 0
        self._queue_high_watermark: int = 0
        self._started_at: Optional[float] = None
        self._stopped_at: Optional[float] = None
        self._start_monotonic: Optional[float] = None
        self._first_captured_logged: bool = False
        self._first_processed_logged: bool = False
        self._persistence_error_count: int = 0
        self._last_persistence_error: Optional[str] = None
        self._pending_completed_flows: deque[FlowRecord] = deque(
            maxlen=self.traffic_analyzer.flow_tracker.max_completed_flows
        )
        if metadata_recorder is not None:
            self._metadata_recorder: Optional[MetadataJsonlRecorder] = metadata_recorder
        elif recording_config is not None and recording_config.enabled:
            self._metadata_recorder = MetadataJsonlRecorder(recording_config)
        else:
            self._metadata_recorder = None

    def _record_persistence_error(self, message: str) -> None:
        with self._metrics_lock:
            self._persistence_error_count += 1
            self._last_persistence_error = message

    def _run_retention_maintenance_if_due(self) -> None:
        """Run bounded retention cleanup if configured and its interval has elapsed."""
        if self.retention_manager is None:
            return
        try:
            self.retention_manager.run_maintenance_if_due()
        except Exception as exc:
            self._record_persistence_error(str(exc))
            logger.error("Retention maintenance failed: %s", exc)

    def _flush_completed_flows(self) -> bool:
        """Persist completed flows atomically, retaining failed batches for retry."""
        if self.flow_repository is None:
            return True

        with self._flush_lock:
            with self._lock:
                newly_completed = (
                    self.traffic_analyzer.flow_tracker.get_completed_flows(
                        clear=True
                    )
                )
            if newly_completed:
                self._pending_completed_flows.extend(newly_completed)

            if not self._pending_completed_flows:
                return True

            batch = list(self._pending_completed_flows)
            try:
                self.flow_repository.save_many(batch)
                self._pending_completed_flows.clear()
                return True
            except Exception as exc:
                self._record_persistence_error(str(exc))
                logger.error(
                    "Failed to persist %d completed flow(s); retained for retry: %s",
                    len(batch),
                    exc,
                )
                return False

    def _enqueue_packet_metadata(self, metadata: dict[str, Any]) -> None:
        """Capture-thread callback: enqueue metadata dict without analysis or DB I/O."""
        if not isinstance(metadata, dict):
            return
        with self._metrics_lock:
            self._packets_received += 1
            first_capture_elapsed_ms: Optional[float] = None
            if not self._first_captured_logged and self._start_monotonic is not None:
                self._first_captured_logged = True
                first_capture_elapsed_ms = (time.monotonic() - self._start_monotonic) * 1000.0
            try:
                self._metadata_queue.put_nowait(metadata)
            except queue.Full:
                self._packets_dropped_queue_full += 1
                return
            self._packets_enqueued += 1
            depth = self._metadata_queue.qsize()
            if depth > self._queue_high_watermark:
                self._queue_high_watermark = depth
            if first_capture_elapsed_ms is not None:
                logger.info(
                    "First packet captured in %.1f ms (queue_depth=%d, high_watermark=%d, received=%d, dropped=%d).",
                    first_capture_elapsed_ms,
                    depth,
                    self._queue_high_watermark,
                    self._packets_received,
                    self._packets_dropped_queue_full,
                )

    def _process_metadata_record(
        self,
        metadata: dict[str, Any],
        *,
        flush_immediately: bool = True,
    ) -> None:
        """Process one metadata dictionary through analyzer, rules, and persistence."""
        with self._processing_lock:
            self.traffic_analyzer.process_packet(metadata)
            self.rule_engine.process_packet(metadata)
            if self._metadata_recorder is not None:
                try:
                    self._metadata_recorder.record_event(metadata)
                except Exception as exc:
                    logger.error("Metadata recorder enqueue error: %s", exc)
            completed_count = (
                self.traffic_analyzer.flow_tracker.completed_flow_count
            )
            should_flush = (
                completed_count > 0
                if flush_immediately
                else completed_count >= _FLOW_FLUSH_BATCH_SIZE
            )

        with self._lock:
            self._packets_processed += 1
            session_id = self._current_session_id
            packets_snapshot = self._packets_processed
            first_proc_ms: Optional[float] = None
            if (
                packets_snapshot == 1
                and not self._first_processed_logged
                and self._start_monotonic is not None
            ):
                self._first_processed_logged = True
                first_proc_ms = (time.monotonic() - self._start_monotonic) * 1000.0

        if first_proc_ms is not None:
            logger.info(
                "First packet processed in %.1f ms (queue_depth=%d).",
                first_proc_ms,
                self._metadata_queue.qsize(),
            )

        if should_flush:
            self._flush_completed_flows()

        if (
            self.session_repository is not None
            and session_id is not None
            and packets_snapshot % _SESSION_PACKET_FLUSH_INTERVAL == 0
        ):
            try:
                self.session_repository.update_session(
                    session_id,
                    packets_processed=packets_snapshot,
                )
            except Exception as exc:
                self._record_persistence_error(str(exc))
                logger.error(
                    "Failed to update session packet count: %s", exc
                )

    def _on_packet_metadata(self, metadata: dict[str, Any]) -> None:
        """Process one captured metadata record synchronously (used in direct tests)."""
        try:
            self._process_metadata_record(metadata)
        except Exception as exc:
            with self._metrics_lock:
                self._processing_errors += 1
            logger.error("Error processing packet metadata: %s", exc)

    def _run_consumer_loop(self) -> None:
        """Non-daemon consumer worker draining queued metadata safely."""
        while not self._consumer_stop_event.is_set():
            try:
                metadata = self._metadata_queue.get(timeout=0.05)
            except queue.Empty:
                if self._producer_done_event.is_set():
                    break
                continue

            try:
                self._process_metadata_record(metadata, flush_immediately=False)
            except Exception as exc:
                with self._metrics_lock:
                    self._processing_errors += 1
                logger.error("Error in capture consumer worker: %s", exc)
            finally:
                self._metadata_queue.task_done()

        self._flush_completed_flows()

    def _drain_or_discard_consumer(
        self, consumer: Optional[threading.Thread], timeout: float
    ) -> bool:
        """Signal producer completion, wait up to ``timeout``, and account discards.

        When ``timeout >= 1.0`` and the consumer worker is actively making
        progress draining queued metadata, allow extra bounded progress time up
        to ``max(timeout * 3.0, DEFAULT_MAX_ACTIVE_DRAIN_SECONDS)`` so normal
        shutdowns do not discard in-flight packets mid-drain.
        """
        self._producer_done_event.set()
        if consumer is None or not consumer.is_alive():
            orphaned = 0
            while True:
                try:
                    self._metadata_queue.get_nowait()
                    self._metadata_queue.task_done()
                    orphaned += 1
                except queue.Empty:
                    break
            if orphaned > 0:
                with self._metrics_lock:
                    self._packets_discarded_shutdown += orphaned
                logger.warning(
                    "Consumer worker exited with queued metadata remaining "
                    "(discarded=%d, remaining_queue_depth=%d).",
                    orphaned,
                    self._metadata_queue.qsize(),
                )
                return False
            return True

        start_ts = time.monotonic()
        last_progress_ts = start_ts
        with self._lock:
            last_processed = self._packets_processed

        allow_progress_extension = timeout >= 1.0
        max_total_wait = (
            max(timeout * 3.0, DEFAULT_MAX_ACTIVE_DRAIN_SECONDS)
            if allow_progress_extension
            else timeout
        )
        stall_limit = min(timeout, 5.0) if allow_progress_extension else timeout

        while consumer.is_alive():
            now = time.monotonic()
            elapsed = now - start_ts
            if elapsed >= max_total_wait:
                break
            if elapsed >= timeout and (now - last_progress_ts) >= stall_limit:
                break

            remaining_window = max_total_wait - elapsed
            step = min(0.1, remaining_window) if timeout > 0 else 0.0
            consumer.join(timeout=step)
            if not consumer.is_alive():
                return True

            with self._lock:
                current_processed = self._packets_processed
            if current_processed > last_processed:
                last_processed = current_processed
                last_progress_ts = time.monotonic()

            if timeout <= 0:
                break

        timed_out = consumer.is_alive()
        if timed_out:
            self._consumer_stop_event.set()
            discarded = 0
            while True:
                try:
                    self._metadata_queue.get_nowait()
                    self._metadata_queue.task_done()
                    discarded += 1
                except queue.Empty:
                    break
            if discarded > 0:
                with self._metrics_lock:
                    self._packets_discarded_shutdown += discarded
            logger.warning(
                "Consumer worker did not drain queued metadata before timeout "
                "(discarded=%d, remaining_queue_depth=%d).",
                discarded,
                self._metadata_queue.qsize(),
            )
            consumer.join(timeout=1.0)
        return not timed_out

    def _run_capture_loop(self, interface: str) -> None:
        """Background thread target running cancellable packet capture."""
        capture_error: Optional[Exception] = None
        try:
            self._capture_fn(
                interface=interface,
                on_metadata=self._enqueue_packet_metadata,
                stop_event=self._stop_event,
            )
        except Exception as exc:
            capture_error = exc
            logger.error("Capture thread terminated with error: %s", exc)
        finally:
            self._producer_done_event.set()

        with self._lock:
            is_stopping = self._state == "stopping"
            consumer = self._consumer_thread

        if is_stopping:
            return

        drained_cleanly = self._drain_or_discard_consumer(
            consumer, timeout=self.drain_timeout
        )
        self._flush_completed_flows()
        if self._metadata_recorder is not None:
            try:
                self._metadata_recorder.stop()
            except Exception as rec_exc:
                logger.error("Metadata recorder failed to stop on capture exit: %s", rec_exc)

        with self._lock:
            self.rule_engine.flush_ml_flows(
                expire_active=True, finalization_reason="shutdown_flush"
            )
            if self._state == "stopping":
                return
            self._stopped_at = time.time()
            if not drained_cleanly or (
                consumer is not None and consumer.is_alive()
            ):
                with self._metrics_lock:
                    self._consumer_drain_timed_out = True
            if capture_error is not None:
                self._last_error = str(capture_error)
                self._state = "error"
            elif not drained_cleanly or (
                consumer is not None and consumer.is_alive()
            ):
                self._last_error = "Consumer worker did not drain before timeout."
                self._state = "error"
            else:
                self._state = "stopped"

            if (
                self.session_repository is not None
                and self._current_session_id is not None
            ):
                try:
                    self.session_repository.finish_session(
                        self._current_session_id,
                        status="error" if self._state == "error" else "stopped",
                        ended_at=self._stopped_at,
                        error_message=self._last_error,
                        packets_processed=self._packets_processed,
                    )
                except Exception as db_exc:
                    self._record_persistence_error(str(db_exc))
                    logger.error(
                        "Failed to finalize session in DB: %s", db_exc
                    )
                finally:
                    self._current_session_id = None

    def start(self, interface: Optional[str] = None) -> dict[str, Any]:
        """Validate interface, create persistent session, and start capture."""
        t_start = time.monotonic()
        with self._lock:
            if self._state in {"starting", "running", "stopping"} or (
                self._thread is not None and self._thread.is_alive()
            ) or (
                self._consumer_thread is not None
                and self._consumer_thread.is_alive()
            ):
                raise MonitoringConflictError(
                    "Monitoring is already running."
                )

            prev_state = self._state
            prev_interface = self._active_interface
            self._state = "starting"
            self._last_error = None
            if isinstance(interface, str) and interface.strip():
                self._active_interface = interface.strip()

        t_iface_start = time.monotonic()
        try:
            available = self._interface_list_fn()

            if interface is not None:
                if not isinstance(interface, str) or not interface.strip():
                    raise ValueError("A valid network interface is required.")
                target_interface = interface.strip()
            elif self.default_interface is not None:
                target_interface = self.default_interface
            else:
                target_interface = resolve_capture_interface(
                    None, available_interfaces=available
                )

            if (
                self.authorized_interfaces is not None
                and target_interface not in self.authorized_interfaces
            ):
                raise ValueError(
                    f"Interface is not in authorized interfaces: {target_interface}"
                )

            if target_interface not in available:
                raise ValueError(
                    f"Network interface is not available: {target_interface}"
                )
        except Exception:
            with self._lock:
                self._state = prev_state
                self._active_interface = prev_interface
            raise
        iface_ms = (time.monotonic() - t_iface_start) * 1000.0

        start_ts = time.time()
        session_id: Optional[str] = None
        t_sess_start = time.monotonic()
        if self.session_repository is not None:
            session_id = f"SESS-{uuid.uuid4().hex[:12]}"
            try:
                self.session_repository.create_session(
                    session_id=session_id,
                    interface=target_interface,
                    started_at=start_ts,
                    status="running",
                )
            except DatabaseError as exc:
                self._record_persistence_error(str(exc))
                with self._lock:
                    self._state = prev_state
                    self._last_error = str(exc)
                    self._active_interface = prev_interface
                raise
        session_ms = (time.monotonic() - t_sess_start) * 1000.0

        with self._lock:
            self._stop_event.clear()
            self._producer_done_event.clear()
            self._consumer_stop_event.clear()
            while True:
                try:
                    self._metadata_queue.get_nowait()
                    self._metadata_queue.task_done()
                except queue.Empty:
                    break

            with self._metrics_lock:
                self._packets_received = 0
                self._packets_enqueued = 0
                self._packets_dropped_queue_full = 0
                self._packets_discarded_shutdown = 0
                self._consumer_drain_timed_out = False
                self._processing_errors = 0
                self._queue_high_watermark = 0
                self._first_captured_logged = False

            self._packets_processed = 0
            self._first_processed_logged = False
            self._last_error = None
            self.rule_engine.periodic_context_tracker.reset()
            self._active_interface = target_interface
            self._current_session_id = session_id
            self._started_at = start_ts
            self._stopped_at = None
            self._start_monotonic = t_start

            if self._metadata_recorder is not None:
                try:
                    self._metadata_recorder.start(session_id=session_id)
                except Exception as rec_exc:
                    logger.error("Metadata recorder failed to start: %s", rec_exc)

            consumer_thread = threading.Thread(
                target=self._run_consumer_loop,
                name="NetSentry-ConsumerThread",
                daemon=False,
            )
            capture_thread = threading.Thread(
                target=self._run_capture_loop,
                args=(target_interface,),
                name="NetSentry-CaptureThread",
                daemon=True,
            )

            try:
                consumer_thread.start()
                self._consumer_thread = consumer_thread
                capture_thread.start()
                self._thread = capture_thread
                self._state = "running"
            except Exception as exc:
                self._stop_event.set()
                self._producer_done_event.set()
                self._consumer_stop_event.set()
                if consumer_thread.is_alive():
                    consumer_thread.join(timeout=1.0)
                self._consumer_thread = None
                self._thread = None
                self._state = "error"
                self._last_error = str(exc)
                self._stopped_at = time.time()
                if self._metadata_recorder is not None:
                    try:
                        self._metadata_recorder.stop()
                    except Exception as rec_exc:
                        logger.error("Metadata recorder stop on start failure: %s", rec_exc)
                if (
                    self.session_repository is not None
                    and self._current_session_id is not None
                ):
                    try:
                        self.session_repository.finish_session(
                            self._current_session_id,
                            status="error",
                            ended_at=self._stopped_at,
                            error_message=self._last_error,
                            packets_processed=0,
                        )
                    except Exception as db_exc:
                        self._record_persistence_error(str(db_exc))
                    finally:
                        self._current_session_id = None
                raise

        total_ms = (time.monotonic() - t_start) * 1000.0
        logger.info(
            "Monitoring startup reached running in %.1f ms (iface=%.1f ms, session=%.1f ms).",
            total_ms,
            iface_ms,
            session_ms,
        )
        return self.get_status()

    def get_interfaces(self) -> dict[str, Any]:
        """Return discovered interfaces and safe recommendation metadata."""
        discovery = dict(self._interface_discovery_fn())
        interfaces = list(discovery.get("interfaces", []))

        if self.authorized_interfaces is not None:
            interfaces = [
                item
                for item in interfaces
                if item.get("id") in self.authorized_interfaces
            ]
            rec_id = discovery.get("recommended_interface_id")
            if rec_id not in self.authorized_interfaces:
                suitable = [
                    item
                    for item in interfaces
                    if not item.get("is_loopback")
                    and item.get("is_connected") is True
                    and item.get("is_physical") is True
                ]
                if len(suitable) == 1:
                    rec_id = suitable[0]["id"]
                    selection_mode = "auto_preselect"
                    rec_msg = f"Recommended connected physical adapter: {suitable[0]['name']}."
                elif len(suitable) > 1:
                    rec_id = suitable[0]["id"]
                    selection_mode = "confirm_recommended"
                    rec_msg = (
                        f"Multiple connected physical adapters detected. Recommended: "
                        f"{suitable[0]['name']}. Please confirm your selection."
                    )
                else:
                    rec_id = None
                    selection_mode = "manual_required"
                    rec_msg = (
                        "No connected physical network adapter was reliably detected. "
                        "Please select an authorized interface manually."
                    )
                for item in interfaces:
                    item = dict(item)
                discovery["recommended_interface_id"] = rec_id
                discovery["selection_mode"] = selection_mode
                discovery["recommendation_message"] = rec_msg

        discovery["interfaces"] = interfaces
        return discovery

    def stop(
        self,
        join_timeout: float = 3.0,
        drain_timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        """Signal capture thread to stop, drain queued metadata, and finish session."""
        effective_drain = (
            self.drain_timeout
            if drain_timeout is None
            else _validate_drain_timeout(drain_timeout, name="drain_timeout")
        )
        with self._lock:
            thread = self._thread
            consumer = self._consumer_thread
            if self._state != "running" and (
                thread is None or not thread.is_alive()
            ) and (
                consumer is None or not consumer.is_alive()
            ):
                raise MonitoringConflictError(
                    "Monitoring is not currently running."
                )
            self._state = "stopping"
            if (
                self.session_repository is not None
                and self._current_session_id is not None
            ):
                try:
                    self.session_repository.update_session(
                        self._current_session_id,
                        status="stopping",
                        packets_processed=self._packets_processed,
                    )
                except Exception as exc:
                    self._record_persistence_error(str(exc))
                    logger.error("Failed to mark session stopping: %s", exc)
            self._stop_event.set()

        if thread is not None and thread.is_alive():
            thread.join(timeout=join_timeout)

        capture_timed_out = thread is not None and thread.is_alive()
        drained_cleanly = self._drain_or_discard_consumer(
            consumer, timeout=effective_drain
        )
        self._flush_completed_flows()
        if self._metadata_recorder is not None:
            try:
                self._metadata_recorder.stop()
            except Exception as rec_exc:
                logger.error("Metadata recorder failed to stop cleanly: %s", rec_exc)

        with self._lock:
            self.rule_engine.flush_ml_flows(
                expire_active=True, finalization_reason="shutdown_flush"
            )
            if capture_timed_out:
                self._last_error = "Capture thread did not stop before timeout."
                self._state = "error"
            elif not drained_cleanly or (
                consumer is not None and consumer.is_alive()
            ):
                with self._metrics_lock:
                    self._consumer_drain_timed_out = True
                self._last_error = (
                    "Consumer worker did not drain queued metadata before timeout."
                )
                self._state = "error"
            elif self._state == "stopping":
                self._state = "stopped"
            if self._stopped_at is None:
                self._stopped_at = time.time()

            if (
                self.session_repository is not None
                and self._current_session_id is not None
            ):
                try:
                    self.session_repository.finish_session(
                        self._current_session_id,
                        status="error" if self._state == "error" else "stopped",
                        ended_at=self._stopped_at,
                        error_message=self._last_error,
                        packets_processed=self._packets_processed,
                    )
                except Exception as exc:
                    self._record_persistence_error(str(exc))
                    logger.error("Failed to finalize session in DB: %s", exc)
                finally:
                    self._current_session_id = None

        self._run_retention_maintenance_if_due()
        return self.get_status()

    def get_interfaces(self) -> dict[str, Any]:
        """Return discovered interfaces and safe recommendation metadata."""
        discovery = dict(self._interface_discovery_fn())
        interfaces = list(discovery.get("interfaces", []))

        if self.authorized_interfaces is not None:
            interfaces = [
                item
                for item in interfaces
                if item.get("id") in self.authorized_interfaces
            ]
            rec_id = discovery.get("recommended_interface_id")
            if rec_id not in self.authorized_interfaces:
                suitable = [
                    item
                    for item in interfaces
                    if not item.get("is_loopback")
                    and item.get("is_connected") is True
                    and item.get("is_physical") is True
                ]
                if len(suitable) == 1:
                    rec_id = suitable[0]["id"]
                    selection_mode = "auto_preselect"
                    rec_msg = f"Recommended connected physical adapter: {suitable[0]['name']}."
                elif len(suitable) > 1:
                    rec_id = suitable[0]["id"]
                    selection_mode = "confirm_recommended"
                    rec_msg = (
                        f"Multiple connected physical adapters detected. Recommended: "
                        f"{suitable[0]['name']}. Please confirm your selection."
                    )
                else:
                    rec_id = None
                    selection_mode = "manual_required"
                    rec_msg = (
                        "No connected physical network adapter was reliably detected. "
                        "Please select an authorized interface manually."
                    )
                for item in interfaces:
                    item = dict(item)
                discovery["recommended_interface_id"] = rec_id
                discovery["selection_mode"] = selection_mode
                discovery["recommendation_message"] = rec_msg

        discovery["interfaces"] = interfaces
        return discovery

    def _get_persistence_diagnostics(self) -> dict[str, Any]:
        """Return safe SQLite persistence status and error counters."""
        alert_mgr = self.rule_engine.alert_manager
        enabled = any(
            x is not None
            for x in (
                self.db_manager,
                self.alert_repository,
                self.flow_repository,
                self.session_repository,
            )
        )
        if not enabled:
            return {
                "enabled": False,
                "initialized": False,
                "healthy": False,
                "persisted_alert_count": 0,
                "persisted_flow_count": 0,
                "error_count": 0,
                "last_error": None,
                "current_session_id": None,
            }

        initialized = False
        persisted_alerts = 0
        persisted_flows = 0
        total_errors = (
            self._persistence_error_count + alert_mgr.persistence_error_count
        )
        last_error = (
            self._last_persistence_error or alert_mgr.last_persistence_error
        )

        try:
            if self.db_manager is not None:
                initialized = self.db_manager.get_schema_version() is not None
            if self.alert_repository is not None:
                persisted_alerts = self.alert_repository.count_alerts()
            if self.flow_repository is not None:
                persisted_flows = self.flow_repository.count_flows()
        except Exception as exc:
            total_errors += 1
            last_error = str(exc)

        return {
            "enabled": True,
            "initialized": initialized,
            "healthy": initialized and total_errors == 0 and len(self._pending_completed_flows) == 0,
            "persisted_alert_count": persisted_alerts,
            "persisted_flow_count": persisted_flows,
            "pending_flow_count": len(self._pending_completed_flows),
            "error_count": total_errors,
            "last_error": last_error,
            "current_session_id": self._current_session_id,
        }

    def get_host_baseline(
        self,
        source_ip: str,
        current_time: Optional[float] = None,
    ) -> Any:
        """Return the behavioral baseline snapshot owned by ``rule_engine``."""
        with self._lock:
            return self.rule_engine.get_host_baseline(
                source_ip, current_time=current_time
            )

    def get_status(self) -> dict[str, Any]:
        """Return current monitoring, subsystem, ML, and persistence status."""
        with self._lock:
            thread_alive = bool(self._thread and self._thread.is_alive())
            ml_detector = self.rule_engine.ml_detector
            if ml_detector is None:
                ml_status = {
                    "configured": False,
                    "available": False,
                    "model_loaded": False,
                    "model_name": None,
                    "model_version": None,
                    "status": "not configured",
                }
            else:
                ml_status = {
                    "configured": True,
                    "available": ml_detector.is_available,
                    "model_loaded": ml_detector.is_available,
                    "model_name": ml_detector.model_name,
                    "model_version": ml_detector.model_version,
                    "status": (
                        "ready"
                        if ml_detector.is_available
                        else f"unavailable ({ml_detector.load_error})"
                    ),
                }

            consumer_alive = bool(
                self._consumer_thread and self._consumer_thread.is_alive()
            )
            with self._metrics_lock:
                packets_received = self._packets_received
                packets_enqueued = self._packets_enqueued
                packets_dropped = self._packets_dropped_queue_full
                packets_discarded = self._packets_discarded_shutdown
                consumer_drain_timed_out = self._consumer_drain_timed_out
                processing_errors = self._processing_errors
                high_watermark = self._queue_high_watermark

            queue_depth = self._metadata_queue.qsize()
            drop_ratio = (
                round(packets_dropped / packets_received, 6)
                if packets_received > 0
                else 0.0
            )
            enqueue_ratio = (
                round(packets_enqueued / packets_received, 6)
                if packets_received > 0
                else 0.0
            )

            return {
                "monitoring_state": self._state,
                "capture_interface": self._active_interface
                or self.default_interface,
                "capture_thread_alive": thread_alive,
                "packets_processed": self._packets_processed,
                "started_at": self._started_at,
                "stopped_at": self._stopped_at,
                "last_error": self._last_error,
                "capture_processing": {
                    "packets_received": packets_received,
                    "packets_enqueued": packets_enqueued,
                    "packets_processed": self._packets_processed,
                    "packets_dropped_queue_full": packets_dropped,
                    "packets_discarded_shutdown": packets_discarded,
                    "queue_depth": queue_depth,
                    "queue_capacity": self.queue_capacity,
                    "queue_high_watermark": high_watermark,
                    "processing_errors": processing_errors,
                    "consumer_running": consumer_alive,
                    "drain_timeout_seconds": self.drain_timeout,
                    "consumer_drain_timed_out": consumer_drain_timed_out,
                    "enqueue_ratio": enqueue_ratio,
                    "drop_ratio": drop_ratio,
                },
                "suppression": {
                    **self.rule_engine.suppression_tracker.snapshot(),
                    "allowlist_entry_count": len(
                        self.rule_engine.suppression_policy.entries
                    ),
                },
                "components": {
                    "traffic_analyzer": True,
                    "rule_engine": True,
                    "ml_detector": ml_status,
                    "persistence": self._get_persistence_diagnostics(),
                    "metadata_recording": (
                        self._metadata_recorder.get_status()
                        if self._metadata_recorder is not None
                        else {"enabled": False, "state": "disabled"}
                    ),
                },
            }

    def get_traffic_summary(
        self, window_seconds: Optional[float] = None
    ) -> dict[str, Any]:
        """Return thread-safe traffic summary from ``TrafficAnalyzer``."""
        with self._lock:
            return self.traffic_analyzer.get_summary(
                window_seconds=window_seconds
            )

    def get_protocol_breakdown(self) -> dict[str, Any]:
        """Return protocol counts and percentages from ``TrafficAnalyzer``."""
        with self._lock:
            summary = self.traffic_analyzer.get_summary()
            return {
                "total_packets": summary["total_packets"],
                "total_bytes": summary["total_bytes"],
                "protocol_counts": summary["protocol_counts"],
                "protocol_percentages": summary["protocol_percentages"],
            }

    def get_flows(
        self,
        scope: str = "all",
        limit: int = DEFAULT_PAGE_LIMIT,
        offset: int = 0,
        include_features: bool = True,
        protocol: Optional[str] = None,
        source_ip: Optional[str] = None,
        destination_ip: Optional[str] = None,
    ) -> dict[str, Any]:
        """Return paginated active and/or completed flows."""
        with self._lock:
            if scope == "active":
                flows = self.traffic_analyzer.flow_tracker.get_active_flows()
                serialized = [
                    serialize_flow(f, include_features=include_features)
                    for f in flows
                ]
                return paginate_items(serialized, limit=limit, offset=offset)

            if scope == "completed":
                if self.flow_repository is not None:
                    self._flush_completed_flows()
                    total = self.flow_repository.count_flows(
                        protocol=protocol,
                        source_ip=source_ip,
                        destination_ip=destination_ip,
                    )
                    stored = self.flow_repository.list_flows(
                        protocol=protocol,
                        source_ip=source_ip,
                        destination_ip=destination_ip,
                        limit=limit,
                        offset=offset,
                    )
                    items = [
                        serialize_stored_flow(
                            f, include_features=include_features
                        )
                        for f in stored
                    ]
                    return {
                        "items": items,
                        "total": total,
                        "limit": limit,
                        "offset": offset,
                        "count": len(items),
                    }
                flows = self.traffic_analyzer.flow_tracker.get_completed_flows()
                serialized = [
                    serialize_flow(f, include_features=include_features)
                    for f in flows
                ]
                return paginate_items(serialized, limit=limit, offset=offset)

            if scope == "all":
                active_serialized = [
                    serialize_flow(f, include_features=include_features)
                    for f in self.traffic_analyzer.flow_tracker.get_active_flows()
                ]
                if self.flow_repository is not None:
                    self._flush_completed_flows()
                    completed_total = self.flow_repository.count_flows(
                        protocol=protocol,
                        source_ip=source_ip,
                        destination_ip=destination_ip,
                    )
                    total = len(active_serialized) + completed_total
                    if offset < len(active_serialized):
                        active_slice = active_serialized[
                            offset : offset + limit
                        ]
                        remaining = limit - len(active_slice)
                        completed_slice = (
                            [
                                serialize_stored_flow(
                                    f, include_features=include_features
                                )
                                for f in self.flow_repository.list_flows(
                                    protocol=protocol,
                                    source_ip=source_ip,
                                    destination_ip=destination_ip,
                                    limit=remaining,
                                    offset=0,
                                )
                            ]
                            if remaining > 0
                            else []
                        )
                        items = active_slice + completed_slice
                    else:
                        db_offset = offset - len(active_serialized)
                        items = [
                            serialize_stored_flow(
                                f, include_features=include_features
                            )
                            for f in self.flow_repository.list_flows(
                                protocol=protocol,
                                source_ip=source_ip,
                                destination_ip=destination_ip,
                                limit=limit,
                                offset=db_offset,
                            )
                        ]
                    return {
                        "items": items,
                        "total": total,
                        "limit": limit,
                        "offset": offset,
                        "count": len(items),
                    }

                completed_serialized = [
                    serialize_flow(f, include_features=include_features)
                    for f in self.traffic_analyzer.flow_tracker.get_completed_flows()
                ]
                return paginate_items(
                    active_serialized + completed_serialized,
                    limit=limit,
                    offset=offset,
                )

            raise ValueError(f"Invalid flow scope: {scope}")

    @staticmethod
    def _summarize_alerts(alerts: list[SecurityAlert]) -> dict[str, Any]:
        total = len(alerts)
        unreviewed = 0
        confirmed_suspicious = 0
        benign_false_positive = 0
        uncertain = 0
        summary: dict[str, Any] = {
            "total": total,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "ml_anomalies": 0,
            "open": 0,
            "acknowledged": 0,
            "resolved": 0,
        }
        for alert in alerts:
            sev_key = alert.severity.value.lower()
            if sev_key in summary:
                summary[sev_key] += 1
            if alert.rule_id == "RULE_ML_ANOMALY":
                summary["ml_anomalies"] += 1
            status_key = alert.status.value.lower()
            if status_key in summary:
                summary[status_key] += 1
            if alert.feedback == AlertFeedback.CONFIRMED_SUSPICIOUS:
                confirmed_suspicious += 1
            elif alert.feedback == AlertFeedback.BENIGN_FALSE_POSITIVE:
                benign_false_positive += 1
            elif alert.feedback == AlertFeedback.UNCERTAIN:
                uncertain += 1
            else:
                unreviewed += 1

        reviewed = confirmed_suspicious + benign_false_positive + uncertain
        coverage_pct = (
            round((reviewed / total) * 100.0, 1) if total > 0 else 0.0
        )
        summary["feedback"] = {
            "total_alerts": total,
            "reviewed": reviewed,
            "unreviewed": unreviewed,
            "confirmed_suspicious": confirmed_suspicious,
            "benign_false_positive": benign_false_positive,
            "uncertain": uncertain,
            "feedback_coverage_pct": coverage_pct,
        }
        return summary

    def get_alerts(
        self,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        source_ip: Optional[str] = None,
        limit: int = DEFAULT_PAGE_LIMIT,
        offset: int = 0,
        feedback: Optional[str] = None,
    ) -> dict[str, Any]:
        """Return paginated, optionally filtered alerts from SQLite or memory."""
        with self._lock:
            if self.alert_repository is not None:
                summary = self.alert_repository.get_alert_summary(
                    severity=severity,
                    status=status,
                    source_ip=source_ip,
                    feedback=feedback,
                )
                total = summary["total"]
                alerts = self.alert_repository.list_alerts(
                    severity=severity,
                    status=status,
                    source_ip=source_ip,
                    limit=limit,
                    offset=offset,
                    feedback=feedback,
                )
                items = [serialize_alert(a) for a in alerts]
                return {
                    "items": items,
                    "total": total,
                    "limit": limit,
                    "offset": offset,
                    "count": len(items),
                    "summary": summary,
                }

            alerts = self.rule_engine.alert_manager.get_alerts(
                severity=severity,
                status=status,
                source_ip=source_ip,
                feedback=feedback,
            )
            summary = self._summarize_alerts(alerts)
            serialized = [serialize_alert(a) for a in alerts]
            page = paginate_items(serialized, limit=limit, offset=offset)
            page["summary"] = summary
            return page

    def get_alert_by_id(self, alert_id: str) -> Optional[dict[str, Any]]:
        """Return a single serialized alert by ID from SQLite or memory."""
        with self._lock:
            if self.alert_repository is not None:
                alert = self.alert_repository.get_by_id(alert_id)
                return serialize_alert(alert) if alert is not None else None

            alert = self.rule_engine.alert_manager.get_alert(alert_id)
            return serialize_alert(alert) if alert is not None else None

    def update_alert_status(
        self, alert_id: str, status: AlertStatus | str
    ) -> Optional[dict[str, Any]]:
        """Update an alert's lifecycle status and return the updated serialized alert."""
        if not isinstance(alert_id, str) or not alert_id.strip():
            raise ValueError("alert_id must be a non-empty string.")
        norm_status = _normalize_status(status)

        with self._lock:
            if self.alert_repository is not None:
                updated = self.alert_repository.update_status(
                    alert_id, norm_status
                )
                if not updated:
                    return None
                in_memory = self.rule_engine.alert_manager.get_alert(alert_id)
                if in_memory is not None:
                    in_memory.status = norm_status
                if norm_status == AlertStatus.RESOLVED:
                    self.rule_engine.alert_manager._evict_cooldown_for_alert(
                        alert_id
                    )
                alert = self.alert_repository.get_by_id(alert_id)
                return serialize_alert(alert) if alert is not None else None

            updated = self.rule_engine.alert_manager.update_alert_status(
                alert_id, norm_status
            )
            if not updated:
                return None
            alert = self.rule_engine.alert_manager.get_alert(alert_id)
            return serialize_alert(alert) if alert is not None else None

    def update_alert_feedback(
        self,
        alert_id: str,
        feedback: AlertFeedback | str,
        note: Optional[str] = None,
        updated_at: Optional[float] = None,
    ) -> Optional[dict[str, Any]]:
        """Update an alert's analyst feedback and return the updated serialized alert."""
        if not isinstance(alert_id, str) or not alert_id.strip():
            raise ValueError("alert_id must be a non-empty string.")
        norm_feedback = _normalize_feedback(feedback)
        norm_note = _normalize_feedback_note(note)

        if updated_at is not None:
            if (
                isinstance(updated_at, bool)
                or not isinstance(updated_at, (int, float))
                or not math.isfinite(updated_at)
                or updated_at < 0
            ):
                raise ValueError(
                    "updated_at must be a finite non-negative numeric value."
                )
            effective_ts: Optional[float] = float(updated_at)
        elif norm_feedback == AlertFeedback.UNREVIEWED and norm_note is None:
            effective_ts = None
        else:
            effective_ts = time.time()

        with self._lock:
            if self.alert_repository is not None:
                updated = self.alert_repository.update_feedback(
                    alert_id,
                    norm_feedback,
                    norm_note,
                    effective_ts,
                )
                if not updated:
                    return None
                in_memory = self.rule_engine.alert_manager.get_alert(alert_id)
                if in_memory is not None:
                    in_memory.feedback = norm_feedback
                    in_memory.feedback_note = norm_note
                    in_memory.feedback_updated_at = effective_ts
                alert = self.alert_repository.get_by_id(alert_id)
                return serialize_alert(alert) if alert is not None else None

            updated = self.rule_engine.alert_manager.update_alert_feedback(
                alert_id,
                norm_feedback,
                note=norm_note,
                updated_at=effective_ts,
            )
            if not updated:
                return None
            alert = self.rule_engine.alert_manager.get_alert(alert_id)
            return serialize_alert(alert) if alert is not None else None

    @staticmethod
    def _serialize_incident(
        incident: SecurityIncident,
        linked_alerts: Optional[list[SecurityAlert]] = None,
    ) -> dict[str, Any]:
        return serialize_incident(incident, linked_alerts=linked_alerts)

    @staticmethod
    def _summarize_incidents(incidents: list[SecurityIncident]) -> dict[str, int]:
        summary = {
            "total": len(incidents),
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "open": 0,
            "acknowledged": 0,
            "resolved": 0,
            "high_confidence": 0,
            "medium_confidence": 0,
            "low_confidence": 0,
        }
        for inc in incidents:
            sev_key = inc.severity.value.lower()
            if sev_key in summary:
                summary[sev_key] += 1
            st_key = inc.status.value.lower()
            if st_key in summary:
                summary[st_key] += 1
            conf_key = f"{inc.confidence.value.lower()}_confidence"
            if conf_key in summary:
                summary[conf_key] += 1
        return summary

    def get_incidents(
        self,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        source_ip: Optional[str] = None,
        limit: int = DEFAULT_PAGE_LIMIT,
        offset: int = 0,
        confidence: Optional[str] = None,
        search: Optional[str] = None,
    ) -> dict[str, Any]:
        """Return paginated, optionally filtered incidents from SQLite or memory."""
        with self._lock:
            if self.incident_repository is not None:
                summary = self.incident_repository.get_incident_summary(
                    severity=severity,
                    status=status,
                    source_ip=source_ip,
                    confidence=confidence,
                    search=search,
                )
                incidents = self.incident_repository.list_incidents(
                    severity=severity,
                    status=status,
                    source_ip=source_ip,
                    limit=limit,
                    offset=offset,
                    confidence=confidence,
                    search=search,
                )
                items = [serialize_incident(inc) for inc in incidents]
                return {
                    "items": items,
                    "total": summary["total"],
                    "limit": limit,
                    "offset": offset,
                    "count": len(items),
                    "summary": summary,
                }

            incidents = self.incident_correlator.get_incidents(
                severity=severity,
                status=status,
                source_ip=source_ip,
                confidence=confidence,
                search=search,
            )
            summary = self._summarize_incidents(incidents)
            serialized = [serialize_incident(inc) for inc in incidents]
            page = paginate_items(serialized, limit=limit, offset=offset)
            page["summary"] = summary
            return page

    def get_incident_by_id(self, incident_id: str) -> Optional[dict[str, Any]]:
        """Return a single incident with its linked alerts from SQLite or memory."""
        with self._lock:
            if self.incident_repository is not None:
                inc = self.incident_repository.get_by_id(incident_id)
                if inc is None:
                    return None
                linked = self.incident_repository.get_linked_alerts(incident_id)
                return serialize_incident(inc, linked_alerts=linked)

            inc = self.incident_correlator.get_incident(incident_id)
            if inc is None:
                return None
            linked = []
            for aid in inc.linked_alert_ids:
                alert = self.rule_engine.alert_manager.get_alert(aid)
                if alert is not None:
                    linked.append(alert)
            linked.sort(key=lambda a: (a.timestamp, a.alert_id), reverse=True)
            return serialize_incident(inc, linked_alerts=linked)

    def update_incident_status(
        self, incident_id: str, status: IncidentStatus | str
    ) -> Optional[dict[str, Any]]:
        """Update an incident's lifecycle status without altering linked alerts."""
        if not isinstance(incident_id, str) or not incident_id.strip():
            raise ValueError("incident_id must be a non-empty string.")
        norm_status = normalize_incident_status(status)

        with self._lock:
            updated = self.incident_correlator.update_incident_status(
                incident_id, norm_status
            )
            if not updated:
                return None
            if self.incident_repository is not None:
                inc = self.incident_repository.get_by_id(incident_id)
                return serialize_incident(inc) if inc is not None else None
            inc = self.incident_correlator.get_incident(incident_id)
            return serialize_incident(inc) if inc is not None else None
