"""Structured security alert management for NetSentry IDS.

Manages creation, filtering, lifecycle updates (OPEN, ACKNOWLEDGED, RESOLVED),
configurable duplicate suppression/cooldown, and bounded in-memory storage.
"""

from collections import deque
from dataclasses import dataclass, field
from enum import Enum
import logging
import math
import time
from typing import TYPE_CHECKING, Any, Optional

if TYPE_CHECKING:
    from netsentry.detection.correlation import IncidentCorrelator
    from netsentry.storage.alert_repository import AlertRepository

logger = logging.getLogger(__name__)

DEFAULT_COOLDOWN_SECONDS = 60.0
DEFAULT_MAX_ALERTS = 1_000
MAX_EVIDENCE_SAMPLE_PORTS = 10
MAX_EVIDENCE_SAMPLE_IPS = 5
MAX_EVIDENCE_SAMPLE_PROTOCOLS = 5
MAX_FEEDBACK_NOTE_LENGTH = 500


class AlertSeverity(str, Enum):
    """Severity levels for NetSentry security alerts."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AlertStatus(str, Enum):
    """Lifecycle states for NetSentry security alerts."""

    OPEN = "OPEN"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    RESOLVED = "RESOLVED"


class AlertFeedback(str, Enum):
    """Analyst feedback classifications for NetSentry security alerts."""

    UNREVIEWED = "UNREVIEWED"
    CONFIRMED_SUSPICIOUS = "CONFIRMED_SUSPICIOUS"
    BENIGN_FALSE_POSITIVE = "BENIGN_FALSE_POSITIVE"
    UNCERTAIN = "UNCERTAIN"


@dataclass
class SecurityAlert:
    """Structured security alert generated from suspicious traffic metadata."""

    alert_id: str
    rule_id: str
    title: str
    description: str
    severity: AlertSeverity
    source_ip: str
    destination_ip: Optional[str]
    timestamp: float
    evidence: dict[str, Any] = field(default_factory=dict)
    status: AlertStatus = AlertStatus.OPEN
    occurrence_count: int = 1
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    feedback: AlertFeedback = AlertFeedback.UNREVIEWED
    feedback_note: Optional[str] = None
    feedback_updated_at: Optional[float] = None

    def __post_init__(self) -> None:
        ts = float(self.timestamp)
        self.first_seen = ts if self.first_seen is None else float(self.first_seen)
        self.last_seen = ts if self.last_seen is None else float(self.last_seen)
        if isinstance(self.occurrence_count, bool) or self.occurrence_count < 1:
            raise ValueError("occurrence_count must be an integer >= 1.")
        self.feedback = _normalize_feedback(self.feedback)
        self.feedback_note = _normalize_feedback_note(self.feedback_note)
        if self.feedback_updated_at is not None:
            self.feedback_updated_at = float(self.feedback_updated_at)


_SEVERITY_RANK: dict[AlertSeverity, int] = {
    AlertSeverity.LOW: 1,
    AlertSeverity.MEDIUM: 2,
    AlertSeverity.HIGH: 3,
    AlertSeverity.CRITICAL: 4,
}


def max_severity(
    existing: AlertSeverity | str, incoming: AlertSeverity | str
) -> AlertSeverity:
    """Return the higher severity according to LOW < MEDIUM < HIGH < CRITICAL."""
    left = _normalize_severity(existing)
    right = _normalize_severity(incoming)
    return right if _SEVERITY_RANK[right] > _SEVERITY_RANK[left] else left


def merge_alert_evidence(
    existing: dict[str, Any], incoming: dict[str, Any]
) -> dict[str, Any]:
    """Deterministically merge incoming alert evidence into a bounded snapshot.

    Policy:
    - On the first aggregation into an existing alert, snapshot the initial
      trigger's evidence into ``initial_evidence`` (without nesting) so the
      original trigger context matching ``description`` is never lost.
    - Preserve existing fields when ``incoming`` omits them.
    - Merge bounded sample lists (``sample_ports`` <= 10, ``sample_destination_ips``
      <= 5, ``protocols`` <= 5) deterministically in sorted order.
    - Escalate ``protocol`` to ``"MIXED"`` if distinct protocols appear, and
      combine ``triggered_by`` thresholds when both packet and byte limits fire.
    - Update latest scalar measurements without retaining payloads or raw history.
    """
    merged: dict[str, Any] = dict(existing) if existing else {}
    if not incoming:
        return merged

    if existing and "initial_evidence" not in merged:
        merged["initial_evidence"] = {
            k: (list(v) if isinstance(v, list) else dict(v) if isinstance(v, dict) else v)
            for k, v in existing.items()
            if k != "initial_evidence"
        }

    prev_proto = merged.get("protocol")
    next_proto = incoming.get("protocol")
    prev_trig = merged.get("triggered_by")
    next_trig = incoming.get("triggered_by")

    for key, value in incoming.items():
        if key == "initial_evidence":
            continue
        if key == "sample_ports":
            combined_ports = {
                int(p)
                for p in (*(merged.get("sample_ports") or ()), *(value or ()))
                if p is not None and not isinstance(p, bool)
            }
            merged["sample_ports"] = sorted(combined_ports)[:MAX_EVIDENCE_SAMPLE_PORTS]
        elif key == "sample_destination_ips":
            combined_ips = {
                str(ip)
                for ip in (*(merged.get("sample_destination_ips") or ()), *(value or ()))
                if ip
            }
            merged["sample_destination_ips"] = sorted(combined_ips)[
                :MAX_EVIDENCE_SAMPLE_IPS
            ]
        elif key == "protocols":
            combined_protos = {
                str(p)
                for p in (*(merged.get("protocols") or ()), *(value or ()))
                if p
            }
            merged["protocols"] = sorted(combined_protos)[
                :MAX_EVIDENCE_SAMPLE_PROTOCOLS
            ]
        else:
            merged[key] = value

    if prev_proto and next_proto and prev_proto != next_proto:
        merged["protocol"] = "MIXED"
    if (
        prev_trig
        and next_trig
        and prev_trig != next_trig
        and {"packet_threshold", "byte_threshold", "packet_and_byte_threshold"}
        >= {prev_trig, next_trig}
    ):
        merged["triggered_by"] = "packet_and_byte_threshold"

    return merged


def _normalize_severity(severity: AlertSeverity | str) -> AlertSeverity:
    """Convert a severity enum or string into ``AlertSeverity``."""
    if isinstance(severity, AlertSeverity):
        return severity
    if isinstance(severity, str):
        return AlertSeverity(severity.strip().upper())
    raise ValueError(f"Invalid severity: {severity!r}")


def _normalize_status(status: AlertStatus | str) -> AlertStatus:
    """Convert a status enum or string into ``AlertStatus``."""
    if isinstance(status, AlertStatus):
        return status
    if isinstance(status, str):
        return AlertStatus(status.strip().upper())
    raise ValueError(f"Invalid status: {status!r}")


def _normalize_feedback(feedback: AlertFeedback | str) -> AlertFeedback:
    """Convert a feedback enum or string into ``AlertFeedback``."""
    if isinstance(feedback, AlertFeedback):
        return feedback
    if isinstance(feedback, str):
        return AlertFeedback(feedback.strip().upper())
    raise ValueError(f"Invalid feedback: {feedback!r}")


def _normalize_feedback_note(note: Optional[str]) -> Optional[str]:
    """Validate and trim an optional analyst feedback note (max 500 chars)."""
    if note is None:
        return None
    if not isinstance(note, str):
        raise ValueError("feedback_note must be a string or None.")
    trimmed = note.strip()
    if not trimmed:
        return None
    if len(trimmed) > MAX_FEEDBACK_NOTE_LENGTH:
        raise ValueError(
            f"feedback_note must be at most {MAX_FEEDBACK_NOTE_LENGTH} characters."
        )
    return trimmed


_ServiceCooldownKey = tuple[str, str, Optional[str], Optional[str], Optional[int]]


def _extract_service_identity(
    evidence: Optional[dict[str, Any]],
) -> tuple[Optional[str], Optional[int]]:
    """Extract normalized (protocol, destination_port) service identity from evidence.

    Returns ``(None, None)`` when ``destination_port`` is absent so host/source-level
    rules such as ``RULE_PORT_SCAN`` continue to aggregate across protocols.
    """
    if not evidence:
        return None, None
    raw_dport = evidence.get("destination_port")
    if not (isinstance(raw_dport, int) and not isinstance(raw_dport, bool)):
        return None, None
    destination_port = int(raw_dport)
    raw_protocol = evidence.get("protocol")
    protocol = (
        str(raw_protocol).strip().upper()
        if isinstance(raw_protocol, str) and raw_protocol.strip()
        else None
    )
    return protocol, destination_port


class AlertManager:
    """Manages bounded in-memory security alerts and duplicate suppression."""

    def __init__(
        self,
        cooldown_seconds: float = DEFAULT_COOLDOWN_SECONDS,
        max_alerts: int = DEFAULT_MAX_ALERTS,
        alert_repository: Optional["AlertRepository"] = None,
        incident_correlator: Optional["IncidentCorrelator"] = None,
    ) -> None:
        if (
            isinstance(cooldown_seconds, bool)
            or not isinstance(cooldown_seconds, (int, float))
            or not math.isfinite(cooldown_seconds)
            or cooldown_seconds < 0
        ):
            raise ValueError(
                "cooldown_seconds must be a finite non-negative number."
            )
        if (
            isinstance(max_alerts, bool)
            or not isinstance(max_alerts, int)
            or max_alerts < 1
        ):
            raise ValueError("max_alerts must be an integer >= 1.")

        self.cooldown_seconds = float(cooldown_seconds)
        self.max_alerts = max_alerts
        self.max_cooldown_entries = max_alerts * 2
        self._alerts: deque[SecurityAlert] = deque(maxlen=max_alerts)
        self._last_alert_times: dict[_ServiceCooldownKey, float] = {}
        self._cooldown_alert_ids: dict[_ServiceCooldownKey, str] = {}
        self._alert_repository = alert_repository
        self._incident_correlator = incident_correlator
        self.persistence_error_count: int = 0
        self.last_persistence_error: Optional[str] = None
        self._sequence = 0

        if self._alert_repository is not None:
            try:
                self._sequence = self._alert_repository.get_max_alert_sequence()
            except Exception as exc:
                self.persistence_error_count += 1
                self.last_persistence_error = str(exc)
                logger.error("Failed to initialize alert sequence from DB: %s", exc)

    @property
    def alert_count(self) -> int:
        """Return the number of alerts currently stored in memory."""
        return len(self._alerts)

    def _prune_cooldowns(self, current_time: float) -> None:
        """Remove expired cooldown entries to keep tracking bounded."""
        if self.cooldown_seconds <= 0:
            self._last_alert_times.clear()
            self._cooldown_alert_ids.clear()
            return
        expired_keys = [
            key
            for key, last_ts in self._last_alert_times.items()
            if (current_time - last_ts) >= self.cooldown_seconds
        ]
        for key in expired_keys:
            self._last_alert_times.pop(key, None)
            self._cooldown_alert_ids.pop(key, None)

    def _enforce_cooldown_capacity(self, current_time: float) -> None:
        """Prune expired cooldowns and enforce a hard upper bound on entries."""
        if len(self._last_alert_times) < self.max_cooldown_entries:
            return
        self._prune_cooldowns(current_time)
        while len(self._last_alert_times) >= self.max_cooldown_entries:
            oldest_key = min(
                self._last_alert_times,
                key=lambda key: self._last_alert_times[key],
            )
            self._last_alert_times.pop(oldest_key, None)
            self._cooldown_alert_ids.pop(oldest_key, None)

    def _evict_cooldown_for_alert(self, alert_id: str) -> None:
        """Remove any cached cooldown entries pointing to ``alert_id``."""
        matching_keys = [
            key
            for key, cached_id in self._cooldown_alert_ids.items()
            if cached_id == alert_id
        ]
        for key in matching_keys:
            self._last_alert_times.pop(key, None)
            self._cooldown_alert_ids.pop(key, None)

    def _resolve_cached_alert(self, alert_id: str) -> Optional[SecurityAlert]:
        """Find a cached alert in memory or SQLite if evicted from memory."""
        alert = self.get_alert(alert_id)
        if alert is not None:
            return alert
        if self._alert_repository is not None:
            try:
                return self._alert_repository.get_by_id(alert_id)
            except Exception as exc:
                self.persistence_error_count += 1
                self.last_persistence_error = str(exc)
                logger.error("Failed to fetch alert %s from DB: %s", alert_id, exc)
        return None

    def _aggregate_occurrence(
        self,
        cooldown_key: _ServiceCooldownKey,
        target: SecurityAlert,
        ts: float,
        incoming_severity: AlertSeverity,
        incoming_evidence: dict[str, Any],
    ) -> None:
        """Aggregate a repeated detection into an existing OPEN/ACKNOWLEDGED alert."""
        target.occurrence_count += 1
        target.first_seen = (
            min(target.first_seen, ts) if target.first_seen is not None else ts
        )
        target.last_seen = (
            max(target.last_seen, ts) if target.last_seen is not None else ts
        )
        target.severity = max_severity(target.severity, incoming_severity)
        target.evidence = merge_alert_evidence(target.evidence, incoming_evidence)

        prev_anchor = self._last_alert_times.get(cooldown_key)
        if prev_anchor is None:
            self._last_alert_times[cooldown_key] = float(target.timestamp)
        self._cooldown_alert_ids[cooldown_key] = target.alert_id

        if self._alert_repository is not None:
            try:
                updated_db = self._alert_repository.record_occurrence(
                    alert_id=target.alert_id,
                    timestamp=ts,
                    severity=incoming_severity,
                    evidence=incoming_evidence,
                )
                if updated_db is not None:
                    target.occurrence_count = updated_db.occurrence_count
                    target.first_seen = updated_db.first_seen
                    target.last_seen = updated_db.last_seen
                    target.severity = updated_db.severity
                    target.evidence = updated_db.evidence
            except Exception as exc:
                self.persistence_error_count += 1
                self.last_persistence_error = str(exc)
                logger.error(
                    "Failed to persist occurrence for alert %s: %s",
                    target.alert_id,
                    exc,
                )

        if self._incident_correlator is not None:
            self._incident_correlator.process_alert(
                target, is_occurrence_update=True, now=ts
            )

    def create_alert(
        self,
        rule_id: str,
        title: str,
        description: str,
        severity: AlertSeverity | str,
        source_ip: str,
        timestamp: float,
        destination_ip: Optional[str] = None,
        evidence: Optional[dict[str, Any]] = None,
    ) -> Optional[SecurityAlert]:
        """Create and store a ``SecurityAlert`` or aggregate into an active cooldown alert.

        RESOLVED alerts never suppress new detections. Out-of-order timestamps
        older than the latest recorded alert outside the active window are not
        suppressed and do not move the stored cooldown anchor backwards.

        Returns:
            The newly created ``SecurityAlert``, or ``None`` if aggregated into
            an existing alert within cooldown.
        """
        norm_severity = _normalize_severity(severity)
        ts = float(timestamp)
        incoming_evidence = dict(evidence) if evidence is not None else {}
        finding_protocol, finding_dport = _extract_service_identity(incoming_evidence)
        cooldown_key: _ServiceCooldownKey = (
            rule_id,
            source_ip,
            destination_ip,
            finding_protocol,
            finding_dport,
        )
        last_ts = self._last_alert_times.get(cooldown_key)
        cached_alert_id = self._cooldown_alert_ids.get(cooldown_key)

        if last_ts is not None and cached_alert_id is not None and self.cooldown_seconds > 0:
            target = self._resolve_cached_alert(cached_alert_id)
            if target is None or target.status == AlertStatus.RESOLVED:
                self._last_alert_times.pop(cooldown_key, None)
                self._cooldown_alert_ids.pop(cooldown_key, None)
                last_ts = None
            else:
                target_first = (
                    target.first_seen if target.first_seen is not None else target.timestamp
                )
                in_forward_window = 0 <= (ts - last_ts) < self.cooldown_seconds
                in_out_of_order_window = (
                    ts < last_ts
                    and ts >= target_first
                    and (last_ts - ts) < self.cooldown_seconds
                )
                if in_forward_window or in_out_of_order_window:
                    self._aggregate_occurrence(
                        cooldown_key,
                        target,
                        ts,
                        norm_severity,
                        incoming_evidence,
                    )
                    return None
        elif last_ts is None and self._alert_repository is not None and self.cooldown_seconds > 0:
            try:
                recent = self._alert_repository.find_recent_eligible_alert(
                    rule_id=rule_id,
                    source_ip=source_ip,
                    destination_ip=destination_ip,
                    min_timestamp=ts - self.cooldown_seconds,
                    max_timestamp=ts,
                    protocol=finding_protocol,
                    destination_port=finding_dport,
                )
            except Exception as exc:
                recent = None
                self.persistence_error_count += 1
                self.last_persistence_error = str(exc)
                logger.error("Failed to lookup cooldown alert in DB: %s", exc)
            if recent is not None:
                in_mem = self.get_alert(recent.alert_id)
                target = in_mem if in_mem is not None else recent
                self._enforce_cooldown_capacity(ts)
                self._aggregate_occurrence(
                    cooldown_key,
                    target,
                    ts,
                    norm_severity,
                    incoming_evidence,
                )
                return None

        if cooldown_key not in self._last_alert_times:
            self._enforce_cooldown_capacity(ts)

        self._sequence += 1
        alert = SecurityAlert(
            alert_id=f"ALERT-{self._sequence:06d}",
            rule_id=rule_id,
            title=title,
            description=description,
            severity=norm_severity,
            source_ip=source_ip,
            destination_ip=destination_ip,
            timestamp=ts,
            evidence=incoming_evidence,
            status=AlertStatus.OPEN,
            occurrence_count=1,
            first_seen=ts,
            last_seen=ts,
        )
        self._alerts.append(alert)
        self._last_alert_times[cooldown_key] = (
            max(last_ts, ts) if last_ts is not None else ts
        )
        self._cooldown_alert_ids[cooldown_key] = alert.alert_id
        if self._alert_repository is not None:
            try:
                self._alert_repository.save(alert)
            except Exception as exc:
                self.persistence_error_count += 1
                self.last_persistence_error = str(exc)
                logger.error("Failed to persist alert %s: %s", alert.alert_id, exc)
        if self._incident_correlator is not None:
            self._incident_correlator.process_alert(
                alert, is_occurrence_update=False, now=ts
            )
        return alert

    def get_alerts(
        self,
        severity: Optional[AlertSeverity | str] = None,
        status: Optional[AlertStatus | str] = None,
        source_ip: Optional[str] = None,
        feedback: Optional[AlertFeedback | str] = None,
    ) -> list[SecurityAlert]:
        """Retrieve alerts newest-first, optionally filtered by severity, status, source_ip, and feedback."""
        target_severity = (
            _normalize_severity(severity) if severity is not None else None
        )
        target_status = (
            _normalize_status(status) if status is not None else None
        )
        target_feedback = (
            _normalize_feedback(feedback) if feedback is not None else None
        )
        target_source_ip: Optional[str] = None
        if source_ip is not None:
            if not isinstance(source_ip, str) or not source_ip.strip():
                raise ValueError("source_ip must be a non-empty string.")
            target_source_ip = source_ip.strip()

        results: list[SecurityAlert] = []
        for alert in self._alerts:
            if target_severity is not None and alert.severity != target_severity:
                continue
            if target_status is not None and alert.status != target_status:
                continue
            if target_source_ip is not None and alert.source_ip != target_source_ip:
                continue
            if target_feedback is not None and alert.feedback != target_feedback:
                continue
            results.append(alert)
        results.sort(key=lambda alert: (alert.timestamp, alert.alert_id), reverse=True)
        return results

    def get_alert(self, alert_id: str) -> Optional[SecurityAlert]:
        """Return a single alert by ``alert_id``, or ``None`` if not found."""
        for alert in self._alerts:
            if alert.alert_id == alert_id:
                return alert
        return None

    def update_alert_status(
        self, alert_id: str, status: AlertStatus | str
    ) -> bool:
        """Update an alert's lifecycle status. Returns True if found and persisted."""
        if not isinstance(alert_id, str) or not alert_id.strip():
            raise ValueError("alert_id must be a non-empty string.")
        norm_status = _normalize_status(status)
        alert = self.get_alert(alert_id)

        if self._alert_repository is not None:
            try:
                updated_db = self._alert_repository.update_status(
                    alert_id, norm_status
                )
            except Exception as exc:
                self.persistence_error_count += 1
                self.last_persistence_error = str(exc)
                logger.error(
                    "Failed to update alert %s status to %s in DB: %s",
                    alert_id,
                    norm_status.value,
                    exc,
                )
                return False
            if alert is not None and updated_db:
                alert.status = norm_status
            if updated_db and norm_status == AlertStatus.RESOLVED:
                self._evict_cooldown_for_alert(alert_id)
            return updated_db

        if alert is None:
            return False
        alert.status = norm_status
        if norm_status == AlertStatus.RESOLVED:
            self._evict_cooldown_for_alert(alert_id)
        return True

    def acknowledge_alert(self, alert_id: str) -> bool:
        """Mark an alert as ``ACKNOWLEDGED``. Returns True if found and persisted."""
        return self.update_alert_status(alert_id, AlertStatus.ACKNOWLEDGED)

    def resolve_alert(self, alert_id: str) -> bool:
        """Mark an alert as ``RESOLVED``. Returns True if found and persisted."""
        return self.update_alert_status(alert_id, AlertStatus.RESOLVED)

    def update_alert_feedback(
        self,
        alert_id: str,
        feedback: AlertFeedback | str,
        note: Optional[str] = None,
        updated_at: Optional[float] = None,
    ) -> bool:
        """Update an alert's analyst feedback and optional note.

        Returns True if the alert exists and (when a repository is configured)
        was persisted successfully.
        """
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

        alert = self.get_alert(alert_id)

        if self._alert_repository is not None:
            try:
                updated_db = self._alert_repository.update_feedback(
                    alert_id,
                    norm_feedback,
                    norm_note,
                    effective_ts,
                )
            except Exception as exc:
                self.persistence_error_count += 1
                self.last_persistence_error = str(exc)
                logger.error(
                    "Failed to update alert %s feedback to %s in DB: %s",
                    alert_id,
                    norm_feedback.value,
                    exc,
                )
                return False
            if alert is not None and updated_db:
                alert.feedback = norm_feedback
                alert.feedback_note = norm_note
                alert.feedback_updated_at = effective_ts
            return updated_db

        if alert is None:
            return False
        alert.feedback = norm_feedback
        alert.feedback_note = norm_note
        alert.feedback_updated_at = effective_ts
        return True

    def clear(self) -> None:
        """Reset all stored alerts, cooldowns, and ID sequence (for testing)."""
        self._alerts.clear()
        self._last_alert_times.clear()
        self._cooldown_alert_ids.clear()
        self._sequence = 0
        if self._incident_correlator is not None:
            self._incident_correlator.clear()
