"""Deterministic ground-truth evaluation engine for NetSentry detection rules.

Compares labeled ``ExpectedEvent`` definitions against emitted ``SecurityAlert``
records using strict one-to-one matching over first-occurrence timestamps,
keeping ``calibration`` and ``evaluation`` splits isolated and keeping
policy suppression verification separate from detection accuracy metrics.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import math
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence, Union

from netsentry.detection.alert_manager import SecurityAlert

BENCHMARK_SCHEMA_VERSION = "1.1.0"
ML_RULE_ID = "RULE_ML_ANOMALY"
VALID_SPLITS = frozenset({"calibration", "evaluation"})
VALID_LABELS = frozenset({"positive", "negative", "unknown"})
VALID_BACKGROUND_POLICIES = frozenset({"all_negative", "unknown"})


def _validate_non_empty_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string.")
    return value.strip()


def _validate_non_negative_float(value: Any, name: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < 0
    ):
        raise ValueError(f"{name} must be a finite non-negative number.")
    return float(value)


@dataclass(frozen=True)
class ExpectedEvent:
    """Labeled ground-truth expectation for one detection scenario episode."""

    event_id: str
    scenario_id: str
    split: str
    rule_id: str
    source_ip: str
    window_start: float
    window_end: float
    destination_ip: Optional[str] = None
    tolerance_seconds: float = 0.0
    expected_label: str = "positive"
    expect_suppressed: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "event_id", _validate_non_empty_str(self.event_id, "event_id")
        )
        object.__setattr__(
            self,
            "scenario_id",
            _validate_non_empty_str(self.scenario_id, "scenario_id"),
        )
        norm_split = _validate_non_empty_str(self.split, "split").lower()
        if norm_split not in VALID_SPLITS:
            raise ValueError(
                f"split must be one of {sorted(VALID_SPLITS)}, got {self.split!r}."
            )
        object.__setattr__(self, "split", norm_split)
        object.__setattr__(
            self, "rule_id", _validate_non_empty_str(self.rule_id, "rule_id")
        )
        object.__setattr__(
            self, "source_ip", _validate_non_empty_str(self.source_ip, "source_ip")
        )
        if self.destination_ip is not None:
            object.__setattr__(
                self,
                "destination_ip",
                _validate_non_empty_str(self.destination_ip, "destination_ip"),
            )

        start = _validate_non_negative_float(self.window_start, "window_start")
        end = _validate_non_negative_float(self.window_end, "window_end")
        if end < start:
            raise ValueError("window_end must be >= window_start.")
        object.__setattr__(self, "window_start", start)
        object.__setattr__(self, "window_end", end)

        tol = _validate_non_negative_float(
            self.tolerance_seconds, "tolerance_seconds"
        )
        object.__setattr__(self, "tolerance_seconds", tol)

        norm_label = _validate_non_empty_str(
            self.expected_label, "expected_label"
        ).lower()
        if norm_label not in VALID_LABELS:
            raise ValueError(
                f"expected_label must be one of {sorted(VALID_LABELS)}, got {self.expected_label!r}."
            )
        object.__setattr__(self, "expected_label", norm_label)

        if not isinstance(self.expect_suppressed, bool):
            raise ValueError("expect_suppressed must be a boolean.")
        if self.expect_suppressed and norm_label != "positive":
            raise ValueError(
                "expect_suppressed=True is only valid for positive expected events."
            )


@dataclass(frozen=True)
class SuppressionObservation:
    """Recorded policy suppression event used to verify expected suppression."""

    rule_id: str
    source_ip: str
    destination_ip: Optional[str] = None
    timestamp: Optional[float] = None
    reason: Optional[str] = None
    finalization_reason: Optional[str] = None


@dataclass(frozen=True)
class AlertMatch:
    """One-to-one evaluation outcome for a single ``ExpectedEvent``."""

    event_id: str
    scenario_id: str
    rule_id: str
    expected_label: str
    matched_alert_id: Optional[str]
    match_status: str
    detection_latency_seconds: Optional[float] = None
    note: Optional[str] = None


@dataclass(frozen=True)
class SuppressionResult:
    """Verification outcome for an expected-suppressed event."""

    event_id: str
    scenario_id: str
    rule_id: str
    source_ip: str
    destination_ip: Optional[str]
    verified: bool
    status: str
    matched_reasons: tuple[str, ...] = ()
    unexpected_alert_id: Optional[str] = None


@dataclass(frozen=True)
class BenchmarkMetrics:
    """Per-rule or aggregate detection metrics with safe zero-denominator handling."""

    tp: int
    fp: int
    fn: int
    tn: Optional[int]
    precision: Optional[float]
    recall: Optional[float]
    f1: Optional[float]
    false_positive_rate: Optional[float]
    mean_detection_latency_seconds: Optional[float] = None
    max_detection_latency_seconds: Optional[float] = None


@dataclass
class BenchmarkReport:
    """JSON-serializable benchmark report for one isolated split."""

    split: str
    total_expected_events: int
    total_alerts_evaluated: int
    aggregate_metrics: BenchmarkMetrics
    per_rule_metrics: dict[str, BenchmarkMetrics] = field(default_factory=dict)
    ml_metrics: Optional[BenchmarkMetrics] = None
    heuristic_metrics: Optional[BenchmarkMetrics] = None
    event_matches: list[AlertMatch] = field(default_factory=list)
    unmatched_alerts: list[dict[str, Any]] = field(default_factory=list)
    observational_alert_count: int = 0
    observational_alerts_by_rule: dict[str, int] = field(default_factory=dict)
    observational_alerts: list[dict[str, Any]] = field(default_factory=list)
    distinct_alerts_count: int = 0
    capture_duration_seconds: Optional[float] = None
    alerts_per_hour: Optional[float] = None
    observational_alerts_per_hour: Optional[float] = None
    background_policy: str = "all_negative"
    suppression_results: list[SuppressionResult] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    metric_definitions: dict[str, str] = field(default_factory=dict)
    schema_version: str = BENCHMARK_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


@dataclass(frozen=True)
class _NormalizedAlert:
    alert_id: str
    rule_id: str
    source_ip: str
    destination_ip: Optional[str]
    first_seen: float
    occurrence_count: int


def _normalize_alert(item: Union[SecurityAlert, Mapping[str, Any]]) -> _NormalizedAlert:
    if isinstance(item, SecurityAlert):
        first_seen = (
            float(item.first_seen)
            if item.first_seen is not None
            else float(item.timestamp)
        )
        return _NormalizedAlert(
            alert_id=str(item.alert_id),
            rule_id=str(item.rule_id),
            source_ip=str(item.source_ip),
            destination_ip=(
                str(item.destination_ip) if item.destination_ip is not None else None
            ),
            first_seen=first_seen,
            occurrence_count=int(item.occurrence_count),
        )
    if isinstance(item, Mapping):
        raw_first = item.get("first_seen")
        raw_ts = item.get("timestamp") if raw_first is None else raw_first
        if raw_ts is None:
            raise ValueError("Alert dictionary must include 'first_seen' or 'timestamp'.")
        dest = item.get("destination_ip")
        return _NormalizedAlert(
            alert_id=str(item["alert_id"]),
            rule_id=str(item["rule_id"]),
            source_ip=str(item["source_ip"]),
            destination_ip=str(dest) if dest is not None else None,
            first_seen=float(raw_ts),
            occurrence_count=int(item.get("occurrence_count", 1)),
        )
    raise TypeError(f"Unsupported alert object: {type(item).__name__}")


def _alert_matches_event(alert: _NormalizedAlert, event: ExpectedEvent) -> bool:
    if alert.rule_id != event.rule_id or alert.source_ip != event.source_ip:
        return False
    if event.destination_ip is not None and alert.destination_ip != event.destination_ip:
        return False
    lower = max(0.0, event.window_start - event.tolerance_seconds)
    upper = event.window_end + event.tolerance_seconds
    return lower <= alert.first_seen <= upper


def _compute_metrics(
    *,
    tp: int,
    fp: int,
    fn: int,
    tn: Optional[int],
    latencies: list[float],
) -> BenchmarkMetrics:
    precision = round(tp / (tp + fp), 6) if (tp + fp) > 0 else None
    recall = round(tp / (tp + fn), 6) if (tp + fn) > 0 else None
    if precision is not None and recall is not None:
        f1 = (
            round((2.0 * precision * recall) / (precision + recall), 6)
            if (precision + recall) > 0
            else 0.0
        )
    else:
        f1 = None

    if tn is not None and (fp + tn) > 0:
        fpr: Optional[float] = round(fp / (fp + tn), 6)
    else:
        fpr = None

    mean_lat = (
        round(sum(latencies) / len(latencies), 6) if latencies else None
    )
    max_lat = round(max(latencies), 6) if latencies else None

    return BenchmarkMetrics(
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        precision=precision,
        recall=recall,
        f1=f1,
        false_positive_rate=fpr,
        mean_detection_latency_seconds=mean_lat,
        max_detection_latency_seconds=max_lat,
    )


def evaluate_benchmark(
    *,
    split: str,
    expected_events: Sequence[ExpectedEvent],
    alerts: Sequence[Union[SecurityAlert, Mapping[str, Any]]],
    suppression_observations: Optional[Sequence[SuppressionObservation]] = None,
    cooldown_seconds: float = 60.0,
    background_policy: str = "all_negative",
    capture_duration_seconds: Optional[float] = None,
) -> BenchmarkReport:
    """Evaluate emitted alerts against labeled expected events for a single split.

    Args:
        split: ``"calibration"`` or ``"evaluation"``. All ``expected_events``
            must match this split so calibration and evaluation metrics are
            never mixed.
        expected_events: Ground-truth event expectations.
        alerts: Emitted ``SecurityAlert`` objects or serialized alert dicts.
        suppression_observations: Optional suppression records to verify
            ``expect_suppressed=True`` events against policy telemetry.
        cooldown_seconds: Cooldown window used to detect overlapping positive
            episodes that cannot be independently observed.

    Returns:
        A ``BenchmarkReport`` containing per-rule and aggregate metrics,
        one-to-one event matches, unmatched alerts, and suppression outcomes.
    """
    norm_split = _validate_non_empty_str(split, "split").lower()
    if norm_split not in VALID_SPLITS:
        raise ValueError(
            f"split must be one of {sorted(VALID_SPLITS)}, got {split!r}."
        )
    norm_bg_policy = _validate_non_empty_str(
        background_policy, "background_policy"
    ).lower()
    if norm_bg_policy not in VALID_BACKGROUND_POLICIES:
        raise ValueError(
            f"background_policy must be one of {sorted(VALID_BACKGROUND_POLICIES)}, "
            f"got {background_policy!r}."
        )
    valid_capture_duration: Optional[float] = None
    if capture_duration_seconds is not None:
        valid_capture_duration = _validate_non_negative_float(
            capture_duration_seconds, "capture_duration_seconds"
        )
    _validate_non_negative_float(cooldown_seconds, "cooldown_seconds")

    seen_event_ids: set[str] = set()
    for ev in expected_events:
        if ev.split != norm_split:
            raise ValueError(
                f"Split isolation violation: event {ev.event_id!r} belongs to "
                f"split {ev.split!r}, expected {norm_split!r}."
            )
        if ev.event_id in seen_event_ids:
            raise ValueError(f"Duplicate event_id in expected_events: {ev.event_id!r}.")
        seen_event_ids.add(ev.event_id)

    norm_alerts = sorted(
        (_normalize_alert(a) for a in alerts),
        key=lambda a: (a.first_seen, a.alert_id),
    )
    used_alert_ids: set[str] = set()

    limitations: list[str] = [
        "Evaluation matches first-occurrence alert timestamps (not occurrence_count) one-to-one against labeled scenario episodes.",
        "Zero-denominator precision, recall, F1, and FPR (when no explicit negative opportunities exist) are reported as null rather than fabricated.",
    ]

    # Detect overlapping positive non-suppressed events within cooldown_seconds
    non_suppressed_pos = sorted(
        (
            ev
            for ev in expected_events
            if ev.expected_label == "positive" and not ev.expect_suppressed
        ),
        key=lambda ev: (ev.window_start, ev.window_end, ev.event_id),
    )
    if cooldown_seconds > 0:
        for idx in range(len(non_suppressed_pos)):
            first_ev = non_suppressed_pos[idx]
            for jdx in range(idx + 1, len(non_suppressed_pos)):
                second_ev = non_suppressed_pos[jdx]
                if (
                    first_ev.rule_id == second_ev.rule_id
                    and first_ev.source_ip == second_ev.source_ip
                    and first_ev.destination_ip == second_ev.destination_ip
                    and (second_ev.window_start - first_ev.window_end) < cooldown_seconds
                ):
                    limitations.append(
                        f"Cooldown overlap between {first_ev.event_id} and {second_ev.event_id} "
                        f"for ({first_ev.rule_id}, {first_ev.source_ip}, {first_ev.destination_ip}) "
                        f"within {cooldown_seconds}s prevents independent observation of both episodes."
                    )

    event_matches: list[AlertMatch] = []
    suppression_results: list[SuppressionResult] = []
    rule_stats: dict[str, dict[str, Any]] = {}

    def _ensure_rule(rule_id: str) -> dict[str, Any]:
        if rule_id not in rule_stats:
            rule_stats[rule_id] = {
                "tp": 0,
                "fp": 0,
                "fn": 0,
                "tn": 0,
                "has_neg": False,
                "latencies": [],
            }
        return rule_stats[rule_id]

    # 1. Evaluate expected-suppressed events separately from detection FN/TP
    suppressed_events = sorted(
        (ev for ev in expected_events if ev.expect_suppressed),
        key=lambda ev: (ev.window_start, ev.window_end, ev.event_id),
    )
    for ev in suppressed_events:
        unexpected = next(
            (
                a
                for a in norm_alerts
                if a.alert_id not in used_alert_ids and _alert_matches_event(a, ev)
            ),
            None,
        )
        if unexpected is not None:
            used_alert_ids.add(unexpected.alert_id)
            stats = _ensure_rule(ev.rule_id)
            stats["fp"] += 1
            suppression_results.append(
                SuppressionResult(
                    event_id=ev.event_id,
                    scenario_id=ev.scenario_id,
                    rule_id=ev.rule_id,
                    source_ip=ev.source_ip,
                    destination_ip=ev.destination_ip,
                    verified=False,
                    status="UNEXPECTED_ALERT_EMITTED",
                    unexpected_alert_id=unexpected.alert_id,
                )
            )
            event_matches.append(
                AlertMatch(
                    event_id=ev.event_id,
                    scenario_id=ev.scenario_id,
                    rule_id=ev.rule_id,
                    expected_label=ev.expected_label,
                    matched_alert_id=unexpected.alert_id,
                    match_status="SUPPRESSION_FAILED",
                    note="Expected policy suppression, but an alert was emitted.",
                )
            )
            continue

        matched_reasons: tuple[str, ...] = ()
        if suppression_observations is not None:
            lower = max(0.0, ev.window_start - ev.tolerance_seconds)
            upper = ev.window_end + ev.tolerance_seconds
            reasons = sorted(
                {
                    obs.reason or "suppressed"
                    for obs in suppression_observations
                    if obs.rule_id == ev.rule_id
                    and obs.source_ip == ev.source_ip
                    and (
                        ev.destination_ip is None
                        or obs.destination_ip == ev.destination_ip
                    )
                    and (obs.timestamp is None or lower <= obs.timestamp <= upper)
                }
            )
            matched_reasons = tuple(reasons)
            verified = len(matched_reasons) > 0
            sup_status = (
                "SUPPRESSED_AS_EXPECTED"
                if verified
                else "NO_MATCHING_SUPPRESSION_EVIDENCE"
            )
        else:
            verified = True
            sup_status = "SUPPRESSED_AS_EXPECTED"

        suppression_results.append(
            SuppressionResult(
                event_id=ev.event_id,
                scenario_id=ev.scenario_id,
                rule_id=ev.rule_id,
                source_ip=ev.source_ip,
                destination_ip=ev.destination_ip,
                verified=verified,
                status=sup_status,
                matched_reasons=matched_reasons,
            )
        )
        event_matches.append(
            AlertMatch(
                event_id=ev.event_id,
                scenario_id=ev.scenario_id,
                rule_id=ev.rule_id,
                expected_label=ev.expected_label,
                matched_alert_id=None,
                match_status="SUPPRESSED_OK" if verified else "SUPPRESSION_UNVERIFIED",
                note=(
                    None
                    if verified
                    else "No alert emitted, but no matching suppression observation recorded."
                ),
            )
        )

    # 2. One-to-one deterministic matching for positive expected events
    for ev in non_suppressed_pos:
        stats = _ensure_rule(ev.rule_id)
        candidates = [
            a
            for a in norm_alerts
            if a.alert_id not in used_alert_ids and _alert_matches_event(a, ev)
        ]
        if candidates:
            # Deterministic tie-breaking: closest to window_start, earliest first_seen, alert_id
            chosen = min(
                candidates,
                key=lambda a: (
                    abs(a.first_seen - ev.window_start),
                    a.first_seen,
                    a.alert_id,
                ),
            )
            used_alert_ids.add(chosen.alert_id)
            latency = round(max(0.0, chosen.first_seen - ev.window_start), 6)
            stats["tp"] += 1
            stats["latencies"].append(latency)
            event_matches.append(
                AlertMatch(
                    event_id=ev.event_id,
                    scenario_id=ev.scenario_id,
                    rule_id=ev.rule_id,
                    expected_label=ev.expected_label,
                    matched_alert_id=chosen.alert_id,
                    match_status="TP",
                    detection_latency_seconds=latency,
                )
            )
        else:
            stats["fn"] += 1
            event_matches.append(
                AlertMatch(
                    event_id=ev.event_id,
                    scenario_id=ev.scenario_id,
                    rule_id=ev.rule_id,
                    expected_label=ev.expected_label,
                    matched_alert_id=None,
                    match_status="FN",
                )
            )

    # 3. Evaluate explicit negative expectations
    negative_events = sorted(
        (ev for ev in expected_events if ev.expected_label == "negative"),
        key=lambda ev: (ev.window_start, ev.window_end, ev.event_id),
    )
    for ev in negative_events:
        stats = _ensure_rule(ev.rule_id)
        stats["has_neg"] = True
        unexpected = next(
            (
                a
                for a in norm_alerts
                if a.alert_id not in used_alert_ids and _alert_matches_event(a, ev)
            ),
            None,
        )
        if unexpected is not None:
            used_alert_ids.add(unexpected.alert_id)
            stats["fp"] += 1
            event_matches.append(
                AlertMatch(
                    event_id=ev.event_id,
                    scenario_id=ev.scenario_id,
                    rule_id=ev.rule_id,
                    expected_label=ev.expected_label,
                    matched_alert_id=unexpected.alert_id,
                    match_status="FP",
                )
            )
        else:
            stats["tn"] += 1
            event_matches.append(
                AlertMatch(
                    event_id=ev.event_id,
                    scenario_id=ev.scenario_id,
                    rule_id=ev.rule_id,
                    expected_label=ev.expected_label,
                    matched_alert_id=None,
                    match_status="TN",
                )
            )

    # 4. Record unknown windows and classify remaining unconsumed alerts
    unknown_events = sorted(
        (ev for ev in expected_events if ev.expected_label == "unknown"),
        key=lambda ev: (ev.window_start, ev.window_end, ev.event_id),
    )
    for ev in unknown_events:
        event_matches.append(
            AlertMatch(
                event_id=ev.event_id,
                scenario_id=ev.scenario_id,
                rule_id=ev.rule_id,
                expected_label=ev.expected_label,
                matched_alert_id=None,
                match_status="OBSERVATIONAL_UNKNOWN",
                note="Unknown-label activity does not contribute TP, FP, FN, or TN.",
            )
        )

    unmatched_alerts: list[dict[str, Any]] = []
    observational_alerts: list[dict[str, Any]] = []
    observational_alerts_by_rule: dict[str, int] = {}

    for a in norm_alerts:
        if a.alert_id in used_alert_ids:
            continue
        matched_unknown = next(
            (ev for ev in unknown_events if _alert_matches_event(a, ev)),
            None,
        )
        if matched_unknown is not None or norm_bg_policy == "unknown":
            used_alert_ids.add(a.alert_id)
            observational_alerts_by_rule[a.rule_id] = (
                observational_alerts_by_rule.get(a.rule_id, 0) + 1
            )
            observational_alerts.append(
                {
                    "alert_id": a.alert_id,
                    "rule_id": a.rule_id,
                    "source_ip": a.source_ip,
                    "destination_ip": a.destination_ip,
                    "first_seen": a.first_seen,
                    "occurrence_count": a.occurrence_count,
                    "reason": (
                        f"unknown_window:{matched_unknown.event_id}"
                        if matched_unknown is not None
                        else "unknown_background_policy"
                    ),
                }
            )
            continue

        stats = _ensure_rule(a.rule_id)
        stats["fp"] += 1
        unmatched_alerts.append(
            {
                "alert_id": a.alert_id,
                "rule_id": a.rule_id,
                "source_ip": a.source_ip,
                "destination_ip": a.destination_ip,
                "first_seen": a.first_seen,
                "occurrence_count": a.occurrence_count,
                "reason": "unmatched_false_positive",
            }
        )

    per_rule_metrics: dict[str, BenchmarkMetrics] = {}
    agg_tp = 0
    agg_fp = 0
    agg_fn = 0
    agg_tn = 0
    agg_has_neg = False
    agg_latencies: list[float] = []

    for rule_id in sorted(rule_stats.keys()):
        st = rule_stats[rule_id]
        rule_tn = st["tn"] if st["has_neg"] else None
        per_rule_metrics[rule_id] = _compute_metrics(
            tp=st["tp"],
            fp=st["fp"],
            fn=st["fn"],
            tn=rule_tn,
            latencies=st["latencies"],
        )
        agg_tp += st["tp"]
        agg_fp += st["fp"]
        agg_fn += st["fn"]
        if st["has_neg"]:
            agg_has_neg = True
            agg_tn += st["tn"]
        agg_latencies.extend(st["latencies"])

    aggregate_metrics = _compute_metrics(
        tp=agg_tp,
        fp=agg_fp,
        fn=agg_fn,
        tn=agg_tn if agg_has_neg else None,
        latencies=agg_latencies,
    )

    def _family_metrics(*, include_ml: bool) -> Optional[BenchmarkMetrics]:
        fam_keys = [
            rid
            for rid in rule_stats
            if (rid == ML_RULE_ID) == include_ml
        ]
        if not fam_keys:
            return None
        f_tp = sum(rule_stats[rid]["tp"] for rid in fam_keys)
        f_fp = sum(rule_stats[rid]["fp"] for rid in fam_keys)
        f_fn = sum(rule_stats[rid]["fn"] for rid in fam_keys)
        f_has_neg = any(rule_stats[rid]["has_neg"] for rid in fam_keys)
        f_tn = sum(rule_stats[rid]["tn"] for rid in fam_keys if rule_stats[rid]["has_neg"])
        f_lat: list[float] = []
        for rid in fam_keys:
            f_lat.extend(rule_stats[rid]["latencies"])
        return _compute_metrics(
            tp=f_tp,
            fp=f_fp,
            fn=f_fn,
            tn=f_tn if f_has_neg else None,
            latencies=f_lat,
        )

    ml_metrics = _family_metrics(include_ml=True)
    heuristic_metrics = _family_metrics(include_ml=False)

    distinct_alerts_count = len(norm_alerts)
    observational_count = len(observational_alerts)
    if valid_capture_duration is not None and valid_capture_duration > 0:
        alerts_per_hour: Optional[float] = round(
            (distinct_alerts_count / valid_capture_duration) * 3600.0, 4
        )
        observational_alerts_per_hour: Optional[float] = round(
            (observational_count / valid_capture_duration) * 3600.0, 4
        )
    else:
        alerts_per_hour = None
        observational_alerts_per_hour = None

    if norm_bg_policy == "unknown" or unknown_events:
        limitations.append(
            "Observational alerts and alerts_per_hour reflect unlabeled/unknown activity "
            "and do not establish a verified false-positive rate."
        )

    metric_definitions = {
        "precision": "TP / (TP + FP); null when (TP + FP) == 0.",
        "recall": "TP / (TP + FN); null when (TP + FN) == 0.",
        "f1": "2 * precision * recall / (precision + recall); null when precision or recall is null.",
        "false_positive_rate": "FP / (FP + TN) using explicit negative expectations; null when no negative opportunities exist.",
        "detection_latency_seconds": "max(0.0, alert.first_seen - expected_event.window_start) for matched TP alerts.",
        "alerts_per_hour": "distinct_alerts_count / capture_duration_seconds * 3600; null when capture_duration_seconds is missing or <= 0.",
        "observational_alerts_per_hour": "observational_alert_count / capture_duration_seconds * 3600; null when capture_duration_seconds is missing or <= 0.",
        "ml_metrics": "Metrics computed strictly from RULE_ML_ANOMALY events and detections; null when no ML events or non-observational ML detections were evaluated.",
        "heuristic_metrics": "Metrics computed strictly from non-ML detection rules; null when no heuristic events or non-observational heuristic detections were evaluated.",
    }

    return BenchmarkReport(
        split=norm_split,
        total_expected_events=len(expected_events),
        total_alerts_evaluated=distinct_alerts_count,
        aggregate_metrics=aggregate_metrics,
        per_rule_metrics=per_rule_metrics,
        ml_metrics=ml_metrics,
        heuristic_metrics=heuristic_metrics,
        event_matches=event_matches,
        unmatched_alerts=unmatched_alerts,
        observational_alert_count=observational_count,
        observational_alerts_by_rule=observational_alerts_by_rule,
        observational_alerts=observational_alerts,
        distinct_alerts_count=distinct_alerts_count,
        capture_duration_seconds=valid_capture_duration,
        alerts_per_hour=alerts_per_hour,
        observational_alerts_per_hour=observational_alerts_per_hour,
        background_policy=norm_bg_policy,
        suppression_results=suppression_results,
        limitations=limitations,
        metric_definitions=metric_definitions,
    )


def write_benchmark_report_json(
    report: BenchmarkReport, output_path: Union[str, Path]
) -> Path:
    """Write a ``BenchmarkReport`` to a JSON file safely."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(report.to_dict(), indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    return target
