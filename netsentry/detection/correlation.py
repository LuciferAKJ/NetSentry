"""Deterministic, metadata-only alert correlation and incident management.

Groups related ``SecurityAlert`` records into bounded ``SecurityIncident``
objects using explainable rules over source/destination IPs, rule types,
severity, and temporal proximity—never raw payloads or opaque ML models.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from enum import Enum
import logging
import math
import time
from typing import TYPE_CHECKING, Any, Optional

from netsentry.detection.alert_manager import (
    AlertSeverity,
    SecurityAlert,
    _normalize_severity,
    max_severity,
)

if TYPE_CHECKING:
    from netsentry.storage.alert_repository import AlertRepository
    from netsentry.storage.incident_repository import IncidentRepository

logger = logging.getLogger(__name__)

DEFAULT_CORRELATION_WINDOW_SECONDS = 300.0
DEFAULT_MAX_CANDIDATE_ALERTS = 500
DEFAULT_MAX_ACTIVE_INCIDENTS = 500
DEFAULT_MAX_LINKED_ALERTS_PER_INCIDENT = 100
MAX_CORRELATION_REASONS = 10
MAX_SUMMARY_ITEMS = 10

_TARGETED_ATTACK_RULES = frozenset(
    {
        "RULE_SYN_SCAN",
        "RULE_PORT_SCAN",
        "RULE_BEACONING",
        "RULE_ML_ANOMALY",
    }
)


class IncidentStatus(str, Enum):
    """Lifecycle states for NetSentry security incidents."""

    OPEN = "OPEN"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    RESOLVED = "RESOLVED"


class IncidentConfidence(str, Enum):
    """Explainable correlation strength levels for security incidents."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


_CONFIDENCE_RANK: dict[IncidentConfidence, int] = {
    IncidentConfidence.LOW: 1,
    IncidentConfidence.MEDIUM: 2,
    IncidentConfidence.HIGH: 3,
}


def normalize_incident_status(status: IncidentStatus | str) -> IncidentStatus:
    """Convert a status enum or string into ``IncidentStatus``."""
    if isinstance(status, IncidentStatus):
        return status
    if isinstance(status, str):
        return IncidentStatus(status.strip().upper())
    raise ValueError(f"Invalid incident status: {status!r}")


def normalize_incident_confidence(
    confidence: IncidentConfidence | str,
) -> IncidentConfidence:
    """Convert a confidence enum or string into ``IncidentConfidence``."""
    if isinstance(confidence, IncidentConfidence):
        return confidence
    if isinstance(confidence, str):
        return IncidentConfidence(confidence.strip().upper())
    raise ValueError(f"Invalid incident confidence: {confidence!r}")


def max_confidence(
    left: IncidentConfidence | str, right: IncidentConfidence | str
) -> IncidentConfidence:
    """Return the higher confidence level (LOW < MEDIUM < HIGH)."""
    l_norm = normalize_incident_confidence(left)
    r_norm = normalize_incident_confidence(right)
    return r_norm if _CONFIDENCE_RANK[r_norm] > _CONFIDENCE_RANK[l_norm] else l_norm


def _bounded_sorted(values: set[str], limit: int = MAX_SUMMARY_ITEMS) -> list[str]:
    return sorted(v for v in values if v)[:limit]


@dataclass
class SecurityIncident:
    """Correlated group of related security alerts requiring analyst review."""

    incident_id: str
    title: str
    description: str
    severity: AlertSeverity
    status: IncidentStatus = IncidentStatus.OPEN
    confidence: IncidentConfidence = IncidentConfidence.MEDIUM
    primary_source_ip: Optional[str] = None
    primary_destination_ip: Optional[str] = None
    correlation_reasons: list[str] = field(default_factory=list)
    evidence_summary: dict[str, Any] = field(default_factory=dict)
    alert_count: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    created_at: float = 0.0
    updated_at: float = 0.0
    linked_alert_ids: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class CorrelationResult:
    """Outcome of correlating a single ``SecurityAlert``."""

    incident: Optional[SecurityIncident] = None
    created: bool = False
    updated: bool = False
    linked_alert_ids: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class _MatchEvaluation:
    """Internal match score for deterministic tie-breaking."""

    confidence: IncidentConfidence
    reason: str
    link_reason: str
    proximity_seconds: float


class IncidentCorrelator:
    """Deterministic, bounded, metadata-only alert-to-incident correlator."""

    def __init__(
        self,
        correlation_window_seconds: float = DEFAULT_CORRELATION_WINDOW_SECONDS,
        max_candidate_alerts: int = DEFAULT_MAX_CANDIDATE_ALERTS,
        max_active_incidents: int = DEFAULT_MAX_ACTIVE_INCIDENTS,
        max_linked_alerts_per_incident: int = DEFAULT_MAX_LINKED_ALERTS_PER_INCIDENT,
        incident_repository: Optional["IncidentRepository"] = None,
        alert_repository: Optional["AlertRepository"] = None,
    ) -> None:
        if (
            isinstance(correlation_window_seconds, bool)
            or not isinstance(correlation_window_seconds, (int, float))
            or not math.isfinite(correlation_window_seconds)
            or correlation_window_seconds <= 0
        ):
            raise ValueError(
                "correlation_window_seconds must be a finite positive number."
            )
        for name, val in (
            ("max_candidate_alerts", max_candidate_alerts),
            ("max_active_incidents", max_active_incidents),
            ("max_linked_alerts_per_incident", max_linked_alerts_per_incident),
        ):
            if isinstance(val, bool) or not isinstance(val, int) or val < 2:
                raise ValueError(f"{name} must be an integer >= 2.")

        self.correlation_window_seconds = float(correlation_window_seconds)
        self.max_candidate_alerts = max_candidate_alerts
        self.max_active_incidents = max_active_incidents
        self.max_linked_alerts_per_incident = max_linked_alerts_per_incident
        self._incident_repository = incident_repository
        self._alert_repository = alert_repository

        self._sequence: int = (
            incident_repository.get_max_incident_sequence()
            if incident_repository is not None
            else 0
        )
        self._candidates: OrderedDict[str, SecurityAlert] = OrderedDict()
        self._incidents: OrderedDict[str, SecurityIncident] = OrderedDict()
        self._alert_to_incident: dict[str, str] = {}
        self.persistence_error_count: int = 0
        self.last_persistence_error: Optional[str] = None

    @staticmethod
    def _alert_span(alert: SecurityAlert) -> tuple[float, float]:
        first = (
            float(alert.first_seen)
            if alert.first_seen is not None
            else float(alert.timestamp)
        )
        last = (
            float(alert.last_seen)
            if alert.last_seen is not None
            else float(alert.timestamp)
        )
        return (min(first, last), max(first, last))

    def _within_window(
        self,
        span_a: tuple[float, float],
        span_b: tuple[float, float],
    ) -> Optional[float]:
        a_first, a_last = span_a
        b_first, b_last = span_b
        if a_last < b_first:
            gap = b_first - a_last
        elif b_last < a_first:
            gap = a_first - b_last
        else:
            gap = 0.0
        if gap <= self.correlation_window_seconds:
            return gap
        return None

    def _evaluate_match(
        self,
        *,
        alert: SecurityAlert,
        other_rule_ids: set[str],
        other_source_ips: set[str],
        other_destination_ips: set[str],
        other_severities: set[AlertSeverity],
        other_span: tuple[float, float],
    ) -> Optional[_MatchEvaluation]:
        alert_span = self._alert_span(alert)
        gap = self._within_window(alert_span, other_span)
        if gap is None:
            return None

        src = alert.source_ip.strip() if alert.source_ip else ""
        dst = alert.destination_ip.strip() if alert.destination_ip else ""
        combined_rules = other_rule_ids | {alert.rule_id}

        # 1. HIGH confidence: same non-null src & dst, >= 2 distinct rules within window
        if (
            src
            and dst
            and src in other_source_ips
            and dst in other_destination_ips
            and len(combined_rules) >= 2
        ):
            rules_str = ", ".join(sorted(combined_rules)[:4])
            return _MatchEvaluation(
                confidence=IncidentConfidence.HIGH,
                reason=(
                    f"Multiple detection rules ({rules_str}) involving "
                    f"{src} -> {dst} within {int(self.correlation_window_seconds)}s."
                ),
                link_reason=f"HIGH: multi-rule activity ({src} -> {dst})",
                proximity_seconds=gap,
            )

        # 2. MEDIUM confidence (same source): same non-null source IP within window
        if src and src in other_source_ips:
            return _MatchEvaluation(
                confidence=IncidentConfidence.MEDIUM,
                reason=(
                    f"Repeated suspicious indicators from source {src} "
                    f"within {int(self.correlation_window_seconds)}s."
                ),
                link_reason=f"MEDIUM: shared source {src}",
                proximity_seconds=gap,
            )

        # 3. MEDIUM confidence (targeted destination): same non-null dst, different src,
        #    gated by HIGH/CRITICAL severity or scanning/attack rule combinations.
        if dst and dst in other_destination_ips and (not src or src not in other_source_ips):
            has_high_sev = alert.severity in (
                AlertSeverity.HIGH,
                AlertSeverity.CRITICAL,
            ) or any(
                sev in (AlertSeverity.HIGH, AlertSeverity.CRITICAL)
                for sev in other_severities
            )
            has_attack_rules = (
                alert.rule_id in _TARGETED_ATTACK_RULES
                and any(rule in _TARGETED_ATTACK_RULES for rule in other_rule_ids)
            )
            if has_high_sev or has_attack_rules:
                return _MatchEvaluation(
                    confidence=IncidentConfidence.MEDIUM,
                    reason=(
                        f"Targeted suspicious activity toward {dst} across multiple "
                        f"sources within {int(self.correlation_window_seconds)}s."
                    ),
                    link_reason=f"MEDIUM: targeted destination {dst}",
                    proximity_seconds=gap,
                )

        return None

    @staticmethod
    def _build_evidence_summary(
        alerts: list[SecurityAlert],
        existing: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        rule_ids: set[str] = set(existing.get("rule_ids", [])) if existing else set()
        source_ips: set[str] = (
            set(existing.get("source_ips", [])) if existing else set()
        )
        destination_ips: set[str] = (
            set(existing.get("destination_ips", [])) if existing else set()
        )
        total_occurrences = 0
        for item in alerts:
            rule_ids.add(item.rule_id)
            if item.source_ip:
                source_ips.add(item.source_ip)
            if item.destination_ip:
                destination_ips.add(item.destination_ip)
            total_occurrences += int(item.occurrence_count)
        if existing and not alerts:
            total_occurrences = int(existing.get("total_occurrences", 0))
        elif existing and alerts:
            # Recompute or add delta safely when incremental
            prev_occ = int(existing.get("total_occurrences", 0))
            if prev_occ > total_occurrences:
                total_occurrences = prev_occ

        return {
            "rule_ids": _bounded_sorted(rule_ids),
            "source_ips": _bounded_sorted(source_ips),
            "destination_ips": _bounded_sorted(destination_ips),
            "total_occurrences": total_occurrences,
        }

    def _merge_reason(self, reasons: list[str], new_reason: str) -> list[str]:
        updated = list(reasons)
        if new_reason and new_reason not in updated:
            updated.append(new_reason)
        return updated[:MAX_CORRELATION_REASONS]

    def _next_incident_id(self) -> str:
        if self._incident_repository is not None:
            self._sequence = max(
                self._sequence,
                self._incident_repository.get_max_incident_sequence(),
            )
        self._sequence += 1
        return f"INC-{self._sequence:06d}"

    def _prune_candidates(self, ref_ts: float) -> None:
        cutoff = ref_ts - self.correlation_window_seconds
        stale = [
            aid
            for aid, item in self._candidates.items()
            if self._alert_span(item)[1] < cutoff
        ]
        for aid in stale:
            self._candidates.pop(aid, None)
        while len(self._candidates) > self.max_candidate_alerts:
            self._candidates.popitem(last=False)

    def _cache_incident(self, incident: SecurityIncident) -> None:
        if incident.incident_id in self._incidents:
            self._incidents.move_to_end(incident.incident_id)
        self._incidents[incident.incident_id] = incident
        for aid in incident.linked_alert_ids:
            self._alert_to_incident[aid] = incident.incident_id
        while len(self._incidents) > self.max_active_incidents:
            evicted_id, evicted = self._incidents.popitem(last=False)
            for aid in evicted.linked_alert_ids:
                if self._alert_to_incident.get(aid) == evicted_id:
                    self._alert_to_incident.pop(aid, None)

    def _find_linked_incident(self, alert_id: str) -> Optional[SecurityIncident]:
        inc_id = self._alert_to_incident.get(alert_id)
        if inc_id is not None and inc_id in self._incidents:
            return self._incidents[inc_id]
        if self._incident_repository is not None:
            try:
                inc = self._incident_repository.get_incident_for_alert(alert_id)
                if inc is not None:
                    self._cache_incident(inc)
                    return inc
            except Exception as exc:
                self.persistence_error_count += 1
                self.last_persistence_error = str(exc)
                logger.error("Failed to lookup incident for alert %s: %s", alert_id, exc)
        return None

    def _active_incidents_pool(self) -> list[SecurityIncident]:
        if self._incident_repository is not None:
            try:
                db_active = self._incident_repository.list_active_incidents(
                    limit=self.max_active_incidents
                )
                for inc in db_active:
                    self._cache_incident(inc)
                return [
                    inc
                    for inc in db_active
                    if inc.status in (IncidentStatus.OPEN, IncidentStatus.ACKNOWLEDGED)
                ]
            except Exception as exc:
                self.persistence_error_count += 1
                self.last_persistence_error = str(exc)
                logger.error("Failed to load active incidents from DB: %s", exc)
        return [
            inc
            for inc in self._incidents.values()
            if inc.status in (IncidentStatus.OPEN, IncidentStatus.ACKNOWLEDGED)
        ]

    def _unlinked_candidates_pool(self, ref_ts: float) -> list[SecurityAlert]:
        if self._incident_repository is not None:
            try:
                min_ts = max(0.0, ref_ts - self.correlation_window_seconds)
                max_ts = ref_ts + self.correlation_window_seconds
                return self._incident_repository.list_unlinked_recent_alerts(
                    min_timestamp=min_ts,
                    max_timestamp=max_ts,
                    limit=self.max_candidate_alerts,
                )
            except Exception as exc:
                self.persistence_error_count += 1
                self.last_persistence_error = str(exc)
                logger.error("Failed to load unlinked candidate alerts: %s", exc)
        return list(self._candidates.values())

    def process_alert(
        self,
        alert: SecurityAlert,
        *,
        is_occurrence_update: bool = False,
        now: Optional[float] = None,
    ) -> CorrelationResult:
        """Correlate a newly created or occurrence-updated ``SecurityAlert``."""
        now_ts = time.time() if now is None else float(now)
        alert_first, alert_last = self._alert_span(alert)

        # 1. If already linked to an incident, only update active incident metadata.
        existing_inc = self._find_linked_incident(alert.alert_id)
        if existing_inc is not None:
            if existing_inc.status == IncidentStatus.RESOLVED:
                return CorrelationResult(incident=existing_inc)

            new_first = min(existing_inc.first_seen, alert_first)
            new_last = max(existing_inc.last_seen, alert_last)
            new_sev = max_severity(existing_inc.severity, alert.severity)
            summary = dict(existing_inc.evidence_summary)
            rule_ids = set(summary.get("rule_ids", [])) | {alert.rule_id}
            src_ips = set(summary.get("source_ips", []))
            if alert.source_ip:
                src_ips.add(alert.source_ip)
            dst_ips = set(summary.get("destination_ips", []))
            if alert.destination_ip:
                dst_ips.add(alert.destination_ip)
            summary["rule_ids"] = _bounded_sorted(rule_ids)
            summary["source_ips"] = _bounded_sorted(src_ips)
            summary["destination_ips"] = _bounded_sorted(dst_ips)
            if is_occurrence_update:
                summary["total_occurrences"] = int(summary.get("total_occurrences", 0)) + 1

            existing_inc.first_seen = new_first
            existing_inc.last_seen = new_last
            existing_inc.severity = new_sev
            existing_inc.evidence_summary = summary
            existing_inc.updated_at = now_ts

            if self._incident_repository is not None:
                try:
                    updated_db = (
                        self._incident_repository.update_incident_on_linked_occurrence(
                            incident_id=existing_inc.incident_id,
                            severity=new_sev,
                            first_seen=new_first,
                            last_seen=new_last,
                            evidence_summary=summary,
                            updated_at=now_ts,
                        )
                    )
                    if updated_db is not None:
                        self._cache_incident(updated_db)
                        return CorrelationResult(incident=updated_db, updated=True)
                except Exception as exc:
                    self.persistence_error_count += 1
                    self.last_persistence_error = str(exc)
                    logger.error(
                        "Failed to update incident %s on occurrence: %s",
                        existing_inc.incident_id,
                        exc,
                    )
                    return CorrelationResult()

            self._cache_incident(existing_inc)
            return CorrelationResult(incident=existing_inc, updated=True)

        # Keep candidate cache fresh for unlinked alerts
        self._prune_candidates(alert_last)
        if alert.alert_id in self._candidates:
            self._candidates[alert.alert_id] = alert

        # 2. Try matching an active OPEN/ACKNOWLEDGED incident
        best_incident: Optional[SecurityIncident] = None
        best_eval: Optional[_MatchEvaluation] = None
        for inc in self._active_incidents_pool():
            if inc.alert_count >= self.max_linked_alerts_per_incident:
                continue
            summary = inc.evidence_summary or {}
            inc_rules = set(summary.get("rule_ids", []))
            inc_srcs = set(summary.get("source_ips", []))
            if inc.primary_source_ip:
                inc_srcs.add(inc.primary_source_ip)
            inc_dsts = set(summary.get("destination_ips", []))
            if inc.primary_destination_ip:
                inc_dsts.add(inc.primary_destination_ip)
            inc_sevs = {inc.severity}

            ev = self._evaluate_match(
                alert=alert,
                other_rule_ids=inc_rules,
                other_source_ips=inc_srcs,
                other_destination_ips=inc_dsts,
                other_severities=inc_sevs,
                other_span=(inc.first_seen, inc.last_seen),
            )
            if ev is None:
                continue
            if best_eval is None or self._is_better_incident_match(
                ev, inc, best_eval, best_incident  # type: ignore[arg-type]
            ):
                best_eval = ev
                best_incident = inc

        if best_incident is not None and best_eval is not None:
            return self._join_incident(best_incident, alert, best_eval, now_ts)

        # 3. Try matching an unlinked candidate alert
        best_cand: Optional[SecurityAlert] = None
        best_cand_eval: Optional[_MatchEvaluation] = None
        for cand in self._unlinked_candidates_pool(alert_last):
            if cand.alert_id == alert.alert_id:
                continue
            cand_srcs = {cand.source_ip} if cand.source_ip else set()
            cand_dsts = {cand.destination_ip} if cand.destination_ip else set()
            ev = self._evaluate_match(
                alert=alert,
                other_rule_ids={cand.rule_id},
                other_source_ips=cand_srcs,
                other_destination_ips=cand_dsts,
                other_severities={cand.severity},
                other_span=self._alert_span(cand),
            )
            if ev is None:
                continue
            if best_cand_eval is None or self._is_better_candidate_match(
                ev, cand, best_cand_eval, best_cand  # type: ignore[arg-type]
            ):
                best_cand_eval = ev
                best_cand = cand

        if best_cand is not None and best_cand_eval is not None:
            return self._create_incident(best_cand, alert, best_cand_eval, now_ts)

        # 4. Store as unlinked candidate
        self._candidates[alert.alert_id] = alert
        self._candidates.move_to_end(alert.alert_id)
        self._prune_candidates(alert_last)
        return CorrelationResult()

    @staticmethod
    def _is_better_incident_match(
        ev: _MatchEvaluation,
        inc: SecurityIncident,
        best_ev: _MatchEvaluation,
        best_inc: SecurityIncident,
    ) -> bool:
        key_new = (
            _CONFIDENCE_RANK[ev.confidence],
            -ev.proximity_seconds,
            inc.last_seen,
            inc.incident_id,
        )
        key_best = (
            _CONFIDENCE_RANK[best_ev.confidence],
            -best_ev.proximity_seconds,
            best_inc.last_seen,
            best_inc.incident_id,
        )
        return key_new > key_best

    @staticmethod
    def _is_better_candidate_match(
        ev: _MatchEvaluation,
        cand: SecurityAlert,
        best_ev: _MatchEvaluation,
        best_cand: SecurityAlert,
    ) -> bool:
        key_new = (
            _CONFIDENCE_RANK[ev.confidence],
            -ev.proximity_seconds,
            cand.timestamp,
            cand.alert_id,
        )
        key_best = (
            _CONFIDENCE_RANK[best_ev.confidence],
            -best_ev.proximity_seconds,
            best_cand.timestamp,
            best_cand.alert_id,
        )
        return key_new > key_best

    def _join_incident(
        self,
        incident: SecurityIncident,
        alert: SecurityAlert,
        ev: _MatchEvaluation,
        now_ts: float,
    ) -> CorrelationResult:
        alert_first, alert_last = self._alert_span(alert)
        new_first = min(incident.first_seen, alert_first)
        new_last = max(incident.last_seen, alert_last)
        new_sev = max_severity(incident.severity, alert.severity)
        new_conf = max_confidence(incident.confidence, ev.confidence)
        new_reasons = self._merge_reason(incident.correlation_reasons, ev.reason)

        summary = dict(incident.evidence_summary)
        rule_ids = set(summary.get("rule_ids", [])) | {alert.rule_id}
        src_ips = set(summary.get("source_ips", []))
        if alert.source_ip:
            src_ips.add(alert.source_ip)
        dst_ips = set(summary.get("destination_ips", []))
        if alert.destination_ip:
            dst_ips.add(alert.destination_ip)
        summary["rule_ids"] = _bounded_sorted(rule_ids)
        summary["source_ips"] = _bounded_sorted(src_ips)
        summary["destination_ips"] = _bounded_sorted(dst_ips)
        summary["total_occurrences"] = int(summary.get("total_occurrences", 0)) + int(
            alert.occurrence_count
        )

        new_title, new_desc = self._format_title_and_description(
            primary_source_ip=incident.primary_source_ip,
            primary_destination_ip=incident.primary_destination_ip or alert.destination_ip,
            confidence=new_conf,
            rule_ids=summary["rule_ids"],
            alert_count=incident.alert_count + 1,
        )

        if self._incident_repository is not None:
            try:
                updated_db = self._incident_repository.link_alert_to_incident(
                    incident_id=incident.incident_id,
                    alert_id=alert.alert_id,
                    link_reason=ev.link_reason,
                    linked_at=now_ts,
                    title=new_title,
                    description=new_desc,
                    severity=new_sev,
                    confidence=new_conf,
                    primary_destination_ip=incident.primary_destination_ip or alert.destination_ip,
                    correlation_reasons=new_reasons,
                    evidence_summary=summary,
                    first_seen=new_first,
                    last_seen=new_last,
                    updated_at=now_ts,
                )
                if updated_db is None:
                    return CorrelationResult()
                self._candidates.pop(alert.alert_id, None)
                self._cache_incident(updated_db)
                self._alert_to_incident[alert.alert_id] = updated_db.incident_id
                return CorrelationResult(
                    incident=updated_db,
                    updated=True,
                    linked_alert_ids=[alert.alert_id],
                )
            except Exception as exc:
                self.persistence_error_count += 1
                self.last_persistence_error = str(exc)
                logger.error(
                    "Failed to link alert %s to incident %s: %s",
                    alert.alert_id,
                    incident.incident_id,
                    exc,
                )
                return CorrelationResult()

        incident.title = new_title
        incident.description = new_desc
        incident.severity = new_sev
        incident.confidence = new_conf
        if not incident.primary_destination_ip and alert.destination_ip:
            incident.primary_destination_ip = alert.destination_ip
        incident.correlation_reasons = new_reasons
        incident.evidence_summary = summary
        incident.alert_count += 1
        incident.first_seen = new_first
        incident.last_seen = new_last
        incident.updated_at = now_ts
        if alert.alert_id not in incident.linked_alert_ids:
            incident.linked_alert_ids.append(alert.alert_id)
        self._candidates.pop(alert.alert_id, None)
        self._cache_incident(incident)
        return CorrelationResult(
            incident=incident,
            updated=True,
            linked_alert_ids=[alert.alert_id],
        )

    def _create_incident(
        self,
        first_alert: SecurityAlert,
        second_alert: SecurityAlert,
        ev: _MatchEvaluation,
        now_ts: float,
    ) -> CorrelationResult:
        inc_id = self._next_incident_id()
        f1, l1 = self._alert_span(first_alert)
        f2, l2 = self._alert_span(second_alert)
        first_seen = min(f1, f2)
        last_seen = max(l1, l2)
        sev = max_severity(first_alert.severity, second_alert.severity)
        primary_src = (
            first_alert.source_ip
            if first_alert.source_ip == second_alert.source_ip
            else first_alert.source_ip or second_alert.source_ip
        )
        primary_dst = (
            first_alert.destination_ip
            if first_alert.destination_ip == second_alert.destination_ip
            else second_alert.destination_ip or first_alert.destination_ip
        )
        summary = self._build_evidence_summary([first_alert, second_alert])
        title, description = self._format_title_and_description(
            primary_source_ip=primary_src,
            primary_destination_ip=primary_dst,
            confidence=ev.confidence,
            rule_ids=summary["rule_ids"],
            alert_count=2,
        )
        incident = SecurityIncident(
            incident_id=inc_id,
            title=title,
            description=description,
            severity=sev,
            status=IncidentStatus.OPEN,
            confidence=ev.confidence,
            primary_source_ip=primary_src,
            primary_destination_ip=primary_dst,
            correlation_reasons=[ev.reason],
            evidence_summary=summary,
            alert_count=2,
            first_seen=first_seen,
            last_seen=last_seen,
            created_at=now_ts,
            updated_at=now_ts,
            linked_alert_ids=[first_alert.alert_id, second_alert.alert_id],
        )

        if self._incident_repository is not None:
            try:
                saved = self._incident_repository.create_incident_with_alerts(
                    incident=incident,
                    alert_links=[
                        (first_alert.alert_id, ev.link_reason, now_ts),
                        (second_alert.alert_id, ev.link_reason, now_ts),
                    ],
                )
                self._candidates.pop(first_alert.alert_id, None)
                self._candidates.pop(second_alert.alert_id, None)
                self._cache_incident(saved)
                return CorrelationResult(
                    incident=saved,
                    created=True,
                    linked_alert_ids=[first_alert.alert_id, second_alert.alert_id],
                )
            except Exception as exc:
                self.persistence_error_count += 1
                self.last_persistence_error = str(exc)
                logger.error("Failed to persist new incident %s: %s", inc_id, exc)
                return CorrelationResult()

        self._candidates.pop(first_alert.alert_id, None)
        self._candidates.pop(second_alert.alert_id, None)
        self._cache_incident(incident)
        return CorrelationResult(
            incident=incident,
            created=True,
            linked_alert_ids=[first_alert.alert_id, second_alert.alert_id],
        )

    @staticmethod
    def _format_title_and_description(
        *,
        primary_source_ip: Optional[str],
        primary_destination_ip: Optional[str],
        confidence: IncidentConfidence,
        rule_ids: list[str],
        alert_count: int,
    ) -> tuple[str, str]:
        if primary_source_ip and primary_destination_ip:
            scope = f"{primary_source_ip} -> {primary_destination_ip}"
        elif primary_source_ip:
            scope = f"source {primary_source_ip}"
        elif primary_destination_ip:
            scope = f"target {primary_destination_ip}"
        else:
            scope = "related hosts"

        title = f"Correlated Suspicious Activity ({scope})"
        rules_text = ", ".join(rule_ids[:4]) if rule_ids else "multiple rules"
        description = (
            f"{alert_count} correlated suspicious indicator(s) ({confidence.value} "
            f"confidence) involving {scope} across {rules_text}. "
            "Requires analyst review; correlation does not confirm a successful attack."
        )
        return title, description

    def get_incidents(
        self,
        severity: Optional[AlertSeverity | str] = None,
        status: Optional[IncidentStatus | str] = None,
        source_ip: Optional[str] = None,
        confidence: Optional[IncidentConfidence | str] = None,
        search: Optional[str] = None,
    ) -> list[SecurityIncident]:
        """Return in-memory incidents newest-first, optionally filtered."""
        target_sev = _normalize_severity(severity) if severity is not None else None
        target_status = normalize_incident_status(status) if status is not None else None
        target_conf = (
            normalize_incident_confidence(confidence)
            if confidence is not None
            else None
        )
        target_src: Optional[str] = None
        if source_ip is not None:
            if not isinstance(source_ip, str) or not source_ip.strip():
                raise ValueError("source_ip must be a non-empty string.")
            target_src = source_ip.strip()
        target_search: Optional[str] = None
        if search is not None:
            if not isinstance(search, str) or not search.strip():
                raise ValueError("search must be a non-empty string.")
            target_search = search.strip().lower()

        results: list[SecurityIncident] = []
        for inc in self._incidents.values():
            if target_sev is not None and inc.severity != target_sev:
                continue
            if target_status is not None and inc.status != target_status:
                continue
            if target_conf is not None and inc.confidence != target_conf:
                continue
            if target_src is not None:
                srcs = set(inc.evidence_summary.get("source_ips", []))
                if inc.primary_source_ip:
                    srcs.add(inc.primary_source_ip)
                if target_src not in srcs:
                    continue
            if target_search is not None:
                haystack = [
                    inc.incident_id.lower(),
                    (inc.primary_source_ip or "").lower(),
                    (inc.primary_destination_ip or "").lower(),
                    *(str(s).lower() for s in inc.evidence_summary.get("source_ips", [])),
                    *(
                        str(d).lower()
                        for d in inc.evidence_summary.get("destination_ips", [])
                    ),
                ]
                if not any(target_search in token for token in haystack if token):
                    continue
            results.append(inc)
        results.sort(key=lambda i: (i.last_seen, i.incident_id), reverse=True)
        return results

    def get_incident(self, incident_id: str) -> Optional[SecurityIncident]:
        """Return an in-memory incident by ID, or ``None``."""
        return self._incidents.get(incident_id)

    def update_incident_status(
        self,
        incident_id: str,
        status: IncidentStatus | str,
        updated_at: Optional[float] = None,
    ) -> bool:
        """Update an incident's lifecycle status without mutating linked alerts."""
        if not isinstance(incident_id, str) or not incident_id.strip():
            raise ValueError("incident_id must be a non-empty string.")
        norm_status = normalize_incident_status(status)
        ts = time.time() if updated_at is None else float(updated_at)

        inc = self._incidents.get(incident_id)
        if self._incident_repository is not None:
            try:
                updated_db = self._incident_repository.update_status(
                    incident_id, norm_status, updated_at=ts
                )
            except Exception as exc:
                self.persistence_error_count += 1
                self.last_persistence_error = str(exc)
                logger.error(
                    "Failed to update incident %s status to %s: %s",
                    incident_id,
                    norm_status.value,
                    exc,
                )
                return False
            if inc is not None and updated_db:
                inc.status = norm_status
                inc.updated_at = ts
            return updated_db

        if inc is None:
            return False
        inc.status = norm_status
        inc.updated_at = ts
        return True

    def clear(self) -> None:
        """Reset all in-memory correlation state (for testing)."""
        self._candidates.clear()
        self._incidents.clear()
        self._alert_to_incident.clear()
        self._sequence = 0


__all__ = [
    "CorrelationResult",
    "DEFAULT_CORRELATION_WINDOW_SECONDS",
    "DEFAULT_MAX_ACTIVE_INCIDENTS",
    "DEFAULT_MAX_CANDIDATE_ALERTS",
    "DEFAULT_MAX_LINKED_ALERTS_PER_INCIDENT",
    "IncidentConfidence",
    "IncidentCorrelator",
    "IncidentStatus",
    "SecurityIncident",
    "max_confidence",
    "normalize_incident_confidence",
    "normalize_incident_status",
]
