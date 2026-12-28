"""Streaming, metadata-only offline PCAP replay and evaluation harness.

Reads packets incrementally using Scapy's ``PcapReader`` (never ``rdpcap``),
extracts header-only metadata via ``extract_packet_metadata()``, and feeds the
existing production ``TrafficAnalyzer`` and ``RuleEngine`` pipelines without
touching live network interfaces, Npcap, Flask, or packet payloads.
"""

from collections import deque
from dataclasses import asdict, dataclass, field
import hashlib
import json
import math
from pathlib import Path
import time
import tracemalloc
from typing import Any, Iterable, Mapping, Optional, Union

from scapy.all import PcapReader

from netsentry.capture.metadata_schema import (
    METADATA_SCHEMA_VERSION,
    MetadataValidationError,
    normalize_metadata_event,
    validate_metadata_event,
)
from netsentry.capture.packet_sniffer import extract_packet_metadata
from netsentry.dashboard.serializers import serialize_alert
from netsentry.detection.alert_manager import AlertManager
from netsentry.detection.correlation import IncidentCorrelator
from netsentry.detection.rule_engine import RuleEngine
from netsentry.detection.suppression import NoiseControlConfig, SuppressionPolicy
from netsentry.evaluation.benchmark import SuppressionObservation
from netsentry.features.flow_tracker import parse_metadata_timestamp
from netsentry.features.traffic_analyzer import TrafficAnalyzer

DEFAULT_MAX_LATENCY_SAMPLES = 100_000
DEFAULT_MAX_SUPPRESSION_OBSERVATIONS = 10_000
ML_SCORE_HISTOGRAM_BINS = 100
SUPPORTED_ML_PROTOCOLS: tuple[str, ...] = ("TCP", "UDP", "ICMP", "OTHER")


def _normalize_ml_protocol(protocol: Optional[str]) -> str:
    """Normalize protocol string into the bounded ML protocol set."""
    if isinstance(protocol, str):
        norm = protocol.strip().upper()
        if norm in {"TCP", "UDP", "ICMP"}:
            return norm
    return "OTHER"


def _estimate_histogram_percentile(
    histogram_counts: list[int], total_count: int, quantile: float
) -> Optional[float]:
    """Estimate a percentile in [0, 1] via linear interpolation over 100-bin histogram."""
    if total_count <= 0 or not histogram_counts:
        return None
    target_rank = quantile * total_count
    bin_width = 1.0 / len(histogram_counts)
    cumulative = 0
    for idx, bin_count in enumerate(histogram_counts):
        if bin_count <= 0:
            continue
        next_cum = cumulative + bin_count
        if next_cum >= target_rank:
            frac = max(0.0, min(1.0, (target_rank - cumulative) / bin_count))
            return round((idx + frac) * bin_width, 6)
        cumulative = next_cum
    return round(1.0, 6)


def _empty_ml_score_summary() -> dict[str, Any]:
    """Return an empty, bounded ML score summary dictionary."""
    return {
        "count": 0,
        "invalid_score_count": 0,
        "min": None,
        "median_approx": None,
        "p95_approx": None,
        "max": None,
        "is_approximate_percentiles": True,
        "percentile_method": "approximate_histogram_linear_interpolation_100_bins",
        "histogram_bins": ML_SCORE_HISTOGRAM_BINS,
        "histogram_bin_width": round(1.0 / ML_SCORE_HISTOGRAM_BINS, 6),
        "histogram_counts": [0] * ML_SCORE_HISTOGRAM_BINS,
        "per_protocol_predictions": {p: 0 for p in SUPPORTED_ML_PROTOCOLS},
        "per_protocol_anomalies": {p: 0 for p in SUPPORTED_ML_PROTOCOLS},
    }


def summarize_ml_score_summaries(summaries: list[dict[str, Any]]) -> dict[str, Any]:
    """Combine multiple bounded ML score summaries without averaging percentiles."""
    combined_hist = [0] * ML_SCORE_HISTOGRAM_BINS
    per_proto_pred = {p: 0 for p in SUPPORTED_ML_PROTOCOLS}
    per_proto_anom = {p: 0 for p in SUPPORTED_ML_PROTOCOLS}
    total_count = 0
    invalid_count = 0
    min_val: Optional[float] = None
    max_val: Optional[float] = None

    for item in summaries:
        c = int(item.get("count", 0))
        total_count += c
        invalid_count += int(item.get("invalid_score_count", 0))
        if c > 0:
            s_min = item.get("min")
            s_max = item.get("max")
            if isinstance(s_min, (int, float)) and not isinstance(s_min, bool):
                min_val = float(s_min) if min_val is None else min(min_val, float(s_min))
            if isinstance(s_max, (int, float)) and not isinstance(s_max, bool):
                max_val = float(s_max) if max_val is None else max(max_val, float(s_max))
        hist = item.get("histogram_counts")
        if isinstance(hist, list) and len(hist) == ML_SCORE_HISTOGRAM_BINS:
            for idx in range(ML_SCORE_HISTOGRAM_BINS):
                combined_hist[idx] += int(hist[idx])
        src_pred = item.get("per_protocol_predictions", {})
        src_anom = item.get("per_protocol_anomalies", {})
        for proto in SUPPORTED_ML_PROTOCOLS:
            per_proto_pred[proto] += int(src_pred.get(proto, 0))
            per_proto_anom[proto] += int(src_anom.get(proto, 0))

    return {
        "count": total_count,
        "invalid_score_count": invalid_count,
        "min": min_val,
        "median_approx": _estimate_histogram_percentile(combined_hist, total_count, 0.50),
        "p95_approx": _estimate_histogram_percentile(combined_hist, total_count, 0.95),
        "max": max_val,
        "is_approximate_percentiles": True,
        "percentile_method": "approximate_histogram_linear_interpolation_100_bins",
        "histogram_bins": ML_SCORE_HISTOGRAM_BINS,
        "histogram_bin_width": round(1.0 / ML_SCORE_HISTOGRAM_BINS, 6),
        "histogram_counts": combined_hist,
        "per_protocol_predictions": per_proto_pred,
        "per_protocol_anomalies": per_proto_anom,
    }


class MLScoreAccumulator:
    """Fixed-memory streaming accumulator for successful ML probabilities."""

    def __init__(self) -> None:
        self.successful_predictions: int = 0
        self.successful_anomaly_predictions: int = 0
        self.valid_count: int = 0
        self.invalid_score_count: int = 0
        self.min_score: Optional[float] = None
        self.max_score: Optional[float] = None
        self.histogram_counts: list[int] = [0] * ML_SCORE_HISTOGRAM_BINS
        self.per_protocol_predictions: dict[str, int] = {
            p: 0 for p in SUPPORTED_ML_PROTOCOLS
        }
        self.per_protocol_anomalies: dict[str, int] = {
            p: 0 for p in SUPPORTED_ML_PROTOCOLS
        }

    def observe(self, ml_result: Any) -> None:
        """Record one MLPredictionResult into bounded counters and histogram."""
        if not getattr(ml_result, "success", False):
            return
        self.successful_predictions += 1
        proto = _normalize_ml_protocol(getattr(ml_result, "protocol", None))
        self.per_protocol_predictions[proto] += 1
        if bool(getattr(ml_result, "is_suspicious", False)):
            self.successful_anomaly_predictions += 1
            self.per_protocol_anomalies[proto] += 1

        raw_prob = getattr(ml_result, "probability", None)
        if (
            isinstance(raw_prob, bool)
            or not isinstance(raw_prob, (int, float))
            or not math.isfinite(float(raw_prob))
        ):
            self.invalid_score_count += 1
            return
        prob = float(raw_prob)
        if prob < 0.0 or prob > 1.0:
            self.invalid_score_count += 1
            return

        self.valid_count += 1
        self.min_score = prob if self.min_score is None else min(self.min_score, prob)
        self.max_score = prob if self.max_score is None else max(self.max_score, prob)
        bin_idx = min(
            ML_SCORE_HISTOGRAM_BINS - 1,
            max(0, int(prob * ML_SCORE_HISTOGRAM_BINS)),
        )
        self.histogram_counts[bin_idx] += 1

    def to_summary(self) -> dict[str, Any]:
        """Return a JSON-serializable bounded score summary."""
        return {
            "count": self.valid_count,
            "invalid_score_count": self.invalid_score_count,
            "min": round(self.min_score, 6) if self.min_score is not None else None,
            "median_approx": _estimate_histogram_percentile(
                self.histogram_counts, self.valid_count, 0.50
            ),
            "p95_approx": _estimate_histogram_percentile(
                self.histogram_counts, self.valid_count, 0.95
            ),
            "max": round(self.max_score, 6) if self.max_score is not None else None,
            "is_approximate_percentiles": True,
            "percentile_method": "approximate_histogram_linear_interpolation_100_bins",
            "histogram_bins": ML_SCORE_HISTOGRAM_BINS,
            "histogram_bin_width": round(1.0 / ML_SCORE_HISTOGRAM_BINS, 6),
            "histogram_counts": list(self.histogram_counts),
            "per_protocol_predictions": dict(self.per_protocol_predictions),
            "per_protocol_anomalies": dict(self.per_protocol_anomalies),
        }


@dataclass(frozen=True)
class LatencyMetrics:
    """Per-packet processing latency summary in milliseconds.

    Measured around ``TrafficAnalyzer.process_packet()`` plus
    ``RuleEngine.process_packet()`` (excludes PCAP disk I/O and Scapy parsing).
    """

    sample_count: int
    mean_ms: Optional[float] = None
    median_ms: Optional[float] = None
    p95_ms: Optional[float] = None
    p99_ms: Optional[float] = None


@dataclass
class ReplayReport:
    """Structured summary produced by ``replay_pcap()``."""

    success: bool
    pcap_path: str
    packets_read: int = 0
    valid_metadata_records: int = 0
    skipped_packets: int = 0
    active_flows: int = 0
    completed_flows: int = 0
    total_flows_observed: int = 0
    total_alerts: int = 0
    alerts_by_rule: dict[str, int] = field(default_factory=dict)
    alerts_by_severity: dict[str, int] = field(default_factory=dict)
    alerts: list[dict[str, Any]] = field(default_factory=list)
    ml_enabled: bool = False
    ml_model_name: Optional[str] = None
    ml_model_version: Optional[str] = None
    ml_threshold: Optional[float] = None
    ml_eligible_flows_scored: int = 0
    ml_predictions: int = 0
    ml_successful_predictions: int = 0
    ml_anomaly_predictions: int = 0
    ml_alerts: int = 0
    ml_errors: int = 0
    ml_exclusions: dict[str, int] = field(default_factory=dict)
    ml_score_summary: dict[str, Any] = field(default_factory=_empty_ml_score_summary)
    ml_anomaly_rate: Optional[float] = None
    ml_suppression_rate: Optional[float] = None
    suppression: dict[str, Any] = field(default_factory=dict)
    ml_finding_accounting: dict[str, int] = field(
        default_factory=lambda: {
            "raw_findings": 0,
            "policy_suppressed": 0,
            "cooldown_suppressed": 0,
            "alerts_emitted": 0,
        }
    )
    ml_accounting_by_finalization_reason: dict[str, dict[str, int]] = field(
        default_factory=dict
    )
    heuristic_finding_accounting: dict[str, dict[str, int]] = field(
        default_factory=dict
    )
    total_incidents: int = 0
    incidents_by_severity: dict[str, int] = field(default_factory=dict)
    incidents_by_confidence: dict[str, int] = field(default_factory=dict)
    linked_alert_count: int = 0
    unlinked_alert_count: int = 0
    incidents: list[dict[str, Any]] = field(default_factory=list)
    total_replay_duration_seconds: Optional[float] = None
    capture_start_timestamp: Optional[float] = None
    capture_end_timestamp: Optional[float] = None
    capture_duration_seconds: Optional[float] = None
    throughput_packets_per_second: Optional[float] = None
    valid_records_per_second: Optional[float] = None
    processing_latency_ms: LatencyMetrics = field(
        default_factory=lambda: LatencyMetrics(sample_count=0)
    )
    peak_memory_bytes: Optional[int] = None
    peak_memory_mb: Optional[float] = None
    suppression_observations: list[SuppressionObservation] = field(
        default_factory=list
    )
    measurement_boundaries: dict[str, str] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    input_type: str = "pcap"
    schema_version: Optional[str] = None
    session_id: Optional[str] = None
    sidecar_status: Optional[str] = None
    checksum_verified: Optional[bool] = None
    expected_record_count: Optional[int] = None
    actual_record_count: Optional[int] = None
    malformed_json_records: int = 0
    invalid_metadata_records: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


def _compute_percentile(sorted_values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile from a non-empty sorted list."""
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    low = int(math.floor(rank))
    high = int(math.ceil(rank))
    if low == high:
        return sorted_values[low]
    weight = rank - low
    return sorted_values[low] * (1.0 - weight) + sorted_values[high] * weight


def _summarize_latencies(samples: deque[float]) -> LatencyMetrics:
    """Compute mean, median, p95, and p99 from bounded latency samples."""
    count = len(samples)
    if count == 0:
        return LatencyMetrics(sample_count=0)
    ordered = sorted(samples)
    mean_val = sum(ordered) / count
    return LatencyMetrics(
        sample_count=count,
        mean_ms=round(mean_val, 4),
        median_ms=round(_compute_percentile(ordered, 50.0), 4),
        p95_ms=round(_compute_percentile(ordered, 95.0), 4),
        p99_ms=round(_compute_percentile(ordered, 99.0), 4),
    )


def _iter_pcap_metadata(
    target_path: Path,
    *,
    max_packets: Optional[int],
    stream_errors: list[str],
) -> Iterable[Optional[dict[str, Any]]]:
    """Lazily yield extracted packet metadata dicts from a PCAP/PCAPNG file."""
    reader: Optional[PcapReader] = None
    yielded = 0
    try:
        with target_path.open("rb") as pcap_file:
            reader = PcapReader(pcap_file)
            for packet in reader:
                if max_packets is not None and yielded >= max_packets:
                    break
                yielded += 1
                yield extract_packet_metadata(packet)
    except Exception as exc:
        stream_errors.append(f"{type(exc).__name__}: {exc}")
    finally:
        if reader is not None:
            try:
                reader.close()
            except Exception as close_exc:
                stream_errors.append(
                    f"Failed to close PcapReader cleanly: {close_exc}"
                )


def _replay_metadata_stream(
    metadata_stream: Iterable[Optional[Mapping[str, Any]]],
    *,
    source_label: str = "<metadata-stream>",
    max_packets: Optional[int] = None,
    traffic_analyzer: Optional[TrafficAnalyzer] = None,
    rule_engine: Optional[RuleEngine] = None,
    measure_memory: bool = False,
    max_latency_samples: int = DEFAULT_MAX_LATENCY_SAMPLES,
    flush_active_at_eof: bool = True,
    suppression_policy: Optional[SuppressionPolicy] = None,
    noise_config: Optional[NoiseControlConfig] = None,
    ml_detector: Optional[Any] = None,
    measurement_boundaries: Optional[dict[str, str]] = None,
    stream_errors: Optional[list[str]] = None,
    input_type: str = "pcap",
    schema_version: Optional[str] = None,
    session_id: Optional[str] = None,
    sidecar_status: Optional[str] = None,
    checksum_verified: Optional[bool] = None,
    expected_record_count: Optional[int] = None,
    actual_record_count: Optional[int] = None,
    malformed_json_records: int = 0,
    invalid_metadata_records: int = 0,
) -> ReplayReport:
    """Replay an iterable of packet metadata events through NetSentry's pipeline."""
    if max_packets is not None:
        if (
            isinstance(max_packets, bool)
            or not isinstance(max_packets, int)
            or max_packets < 1
        ):
            raise ValueError("max_packets must be an integer >= 1.")
    if (
        isinstance(max_latency_samples, bool)
        or not isinstance(max_latency_samples, int)
        or max_latency_samples < 1
    ):
        raise ValueError("max_latency_samples must be an integer >= 1.")

    if rule_engine is not None and suppression_policy is not None:
        raise ValueError(
            "Cannot pass both rule_engine and suppression_policy to replay."
        )
    if rule_engine is not None and noise_config is not None:
        raise ValueError(
            "Cannot pass both rule_engine and noise_config to replay."
        )
    if rule_engine is not None and ml_detector is not None:
        raise ValueError(
            "Cannot pass both rule_engine and ml_detector to replay."
        )

    boundaries = (
        dict(measurement_boundaries)
        if measurement_boundaries is not None
        else {
            "throughput": (
                "Includes metadata stream iteration, normalization/validation, "
                "TrafficAnalyzer, and RuleEngine execution."
            ),
            "processing_latency_ms": (
                "Measures per-packet TrafficAnalyzer.process_packet() + "
                "RuleEngine.process_packet() only; excludes stream I/O."
            ),
            "memory": (
                "Measured via Python tracemalloc peak heap during replay."
                if measure_memory
                else "Memory measurement disabled."
            ),
        }
    )

    analyzer = traffic_analyzer if traffic_analyzer is not None else TrafficAnalyzer()
    if rule_engine is not None:
        engine = rule_engine
        correlator = engine.alert_manager._incident_correlator
    else:
        effective_noise = (
            noise_config if noise_config is not None else NoiseControlConfig.from_env()
        )
        correlator = IncidentCorrelator()
        engine = RuleEngine(
            alert_manager=AlertManager(incident_correlator=correlator),
            ml_detector=ml_detector,
            suppression_policy=suppression_policy,
            noise_config=effective_noise,
        )

    packets_read = 0
    valid_records = 0
    skipped_packets = 0
    min_pkt_ts: Optional[float] = None
    max_pkt_ts: Optional[float] = None
    latencies_ms: deque[float] = deque(maxlen=max_latency_samples)
    suppression_observations: list[SuppressionObservation] = []
    score_accumulator = MLScoreAccumulator()
    errors = stream_errors if stream_errors is not None else []

    policy = engine.suppression_policy
    orig_policy_eval = policy.evaluate

    def _recording_policy_eval(
        *,
        rule_id: str,
        source_ip: str,
        destination_ip: Optional[str],
        current_time: float,
        protocol: Optional[str] = None,
        destination_port: Optional[int] = None,
        finalization_reason: Optional[str] = None,
    ):
        decision = orig_policy_eval(
            rule_id=rule_id,
            source_ip=source_ip,
            destination_ip=destination_ip,
            current_time=current_time,
            protocol=protocol,
            destination_port=destination_port,
            finalization_reason=finalization_reason,
        )
        if (
            decision.suppressed
            and len(suppression_observations) < DEFAULT_MAX_SUPPRESSION_OBSERVATIONS
        ):
            suppression_observations.append(
                SuppressionObservation(
                    rule_id=rule_id,
                    source_ip=source_ip,
                    destination_ip=destination_ip,
                    timestamp=float(current_time),
                    reason=decision.reason_code,
                    finalization_reason=finalization_reason,
                )
            )
        return decision

    policy.evaluate = _recording_policy_eval  # type: ignore[method-assign]

    started_tracemalloc = False
    peak_bytes: Optional[int] = None
    if measure_memory and not tracemalloc.is_tracing():
        tracemalloc.start()
        started_tracemalloc = True

    replay_start = time.perf_counter()

    try:
        try:
            try:
                for item in metadata_stream:
                    if max_packets is not None and packets_read >= max_packets:
                        break
                    packets_read += 1

                    if item is None:
                        skipped_packets += 1
                        continue

                    try:
                        metadata = normalize_metadata_event(item)
                    except MetadataValidationError:
                        skipped_packets += 1
                        continue

                    valid_records += 1
                    ts_val = metadata["timestamp"]
                    if min_pkt_ts is None or ts_val < min_pkt_ts:
                        min_pkt_ts = ts_val
                    if max_pkt_ts is None or ts_val > max_pkt_ts:
                        max_pkt_ts = ts_val

                    proc_start = time.perf_counter_ns()
                    analyzer.process_packet(metadata)
                    det_res = engine.process_packet(metadata)
                    for ml_res in det_res.ml_results:
                        score_accumulator.observe(ml_res)
                    proc_elapsed_ms = (
                        time.perf_counter_ns() - proc_start
                    ) / 1_000_000.0
                    latencies_ms.append(proc_elapsed_ms)
            except Exception as exc:
                errors.append(f"{type(exc).__name__}: {exc}")

            if flush_active_at_eof:
                analyzer.flow_tracker.flush_active_flows()
                eof_ml = engine.flush_ml_flows(
                    expire_active=True,
                    finalization_reason="eof_flush",
                    enforce_eof_eligibility=True,
                )
                for ml_res in eof_ml.ml_results:
                    score_accumulator.observe(ml_res)
                for rule_id, err_msg in eof_ml.rule_errors.items():
                    errors.append(f"{rule_id}: {err_msg}")
        finally:
            policy.evaluate = orig_policy_eval  # type: ignore[method-assign]

        total_duration = max(0.0, time.perf_counter() - replay_start)
    finally:
        if measure_memory:
            try:
                if tracemalloc.is_tracing():
                    _, peak_bytes = tracemalloc.get_traced_memory()
            finally:
                if started_tracemalloc and tracemalloc.is_tracing():
                    tracemalloc.stop()

    alerts_list = engine.alert_manager.get_alerts()
    alerts_by_rule: dict[str, int] = {}
    alerts_by_severity: dict[str, int] = {}
    serialized_alerts: list[dict[str, Any]] = []
    for alert in alerts_list:
        alerts_by_rule[alert.rule_id] = alerts_by_rule.get(alert.rule_id, 0) + 1
        sev_val = alert.severity.value
        alerts_by_severity[sev_val] = alerts_by_severity.get(sev_val, 0) + 1
        serialized_alerts.append(serialize_alert(alert))

    active_flows = analyzer.flow_tracker.active_flow_count
    completed_flows = analyzer.flow_tracker.completed_flow_count

    incidents_list = correlator.get_incidents() if correlator is not None else []
    incidents_by_severity: dict[str, int] = {}
    incidents_by_confidence: dict[str, int] = {}
    linked_ids: set[str] = set()
    serialized_incidents: list[dict[str, Any]] = []
    for inc in incidents_list:
        sev_key = inc.severity.value
        conf_key = inc.confidence.value
        incidents_by_severity[sev_key] = incidents_by_severity.get(sev_key, 0) + 1
        incidents_by_confidence[conf_key] = incidents_by_confidence.get(conf_key, 0) + 1
        linked_ids.update(inc.linked_alert_ids)
        serialized_incidents.append(
            {
                "incident_id": inc.incident_id,
                "title": inc.title,
                "severity": sev_key,
                "status": inc.status.value,
                "confidence": conf_key,
                "alert_count": inc.alert_count,
                "linked_alert_ids": list(inc.linked_alert_ids),
                "correlation_reasons": list(inc.correlation_reasons),
                "first_seen": inc.first_seen,
                "last_seen": inc.last_seen,
            }
        )
    linked_alert_count = len(linked_ids)
    unlinked_alert_count = max(0, len(alerts_list) - linked_alert_count)

    throughput_pps = (
        round(packets_read / total_duration, 2) if total_duration > 0 else None
    )
    valid_rps = (
        round(valid_records / total_duration, 2) if total_duration > 0 else None
    )

    capture_start_ts = round(min_pkt_ts, 6) if min_pkt_ts is not None else None
    capture_end_ts = round(max_pkt_ts, 6) if max_pkt_ts is not None else None
    capture_duration = (
        round(max(0.0, max_pkt_ts - min_pkt_ts), 6)
        if min_pkt_ts is not None and max_pkt_ts is not None
        else None
    )

    ml_det = engine.ml_detector
    ml_enabled_flag = bool(
        engine.ml_enabled and ml_det is not None and ml_det.is_available
    )

    suppression_snapshot = engine.suppression_tracker.snapshot()
    by_rule_acc = suppression_snapshot.get("by_rule", {})
    ml_finding_accounting = dict(
        by_rule_acc.get(
            "RULE_ML_ANOMALY",
            {
                "raw_findings": 0,
                "policy_suppressed": 0,
                "cooldown_suppressed": 0,
                "alerts_emitted": 0,
            },
        )
    )
    ml_accounting_by_finalization_reason = {
        k: dict(v)
        for k, v in suppression_snapshot.get("ml_by_finalization_reason", {}).items()
    }
    heuristic_finding_accounting = {
        rid: dict(counts)
        for rid, counts in by_rule_acc.items()
        if rid != "RULE_ML_ANOMALY"
    }
    ml_score_summary = score_accumulator.to_summary()
    ml_successful_predictions = score_accumulator.successful_predictions
    ml_anomaly_predictions = score_accumulator.successful_anomaly_predictions
    ml_anomaly_rate: Optional[float] = (
        round(ml_anomaly_predictions / ml_successful_predictions, 6)
        if ml_successful_predictions > 0
        else None
    )
    ml_raw_findings = int(ml_finding_accounting.get("raw_findings", 0))
    ml_suppressed_total = int(ml_finding_accounting.get("policy_suppressed", 0)) + int(
        ml_finding_accounting.get("cooldown_suppressed", 0)
    )
    ml_suppression_rate: Optional[float] = (
        round(ml_suppressed_total / ml_raw_findings, 6)
        if ml_raw_findings > 0
        else None
    )

    return ReplayReport(
        success=len(errors) == 0,
        pcap_path=source_label,
        packets_read=packets_read,
        valid_metadata_records=valid_records,
        skipped_packets=skipped_packets,
        active_flows=active_flows,
        completed_flows=completed_flows,
        total_flows_observed=active_flows + completed_flows,
        total_alerts=len(alerts_list),
        alerts_by_rule=alerts_by_rule,
        alerts_by_severity=alerts_by_severity,
        alerts=serialized_alerts,
        ml_enabled=ml_enabled_flag,
        ml_model_name=ml_det.model_name if ml_det is not None else None,
        ml_model_version=ml_det.model_version if ml_det is not None else None,
        ml_threshold=ml_det.threshold if ml_det is not None else None,
        ml_eligible_flows_scored=engine.ml_predictions_count,
        ml_predictions=engine.ml_predictions_count,
        ml_successful_predictions=ml_successful_predictions,
        ml_anomaly_predictions=ml_anomaly_predictions,
        ml_alerts=engine.ml_alerts_count,
        ml_errors=engine.ml_errors_count,
        ml_exclusions=dict(sorted(engine.ml_exclusions.items())),
        ml_score_summary=ml_score_summary,
        ml_anomaly_rate=ml_anomaly_rate,
        ml_suppression_rate=ml_suppression_rate,
        suppression=suppression_snapshot,
        ml_finding_accounting=ml_finding_accounting,
        ml_accounting_by_finalization_reason=ml_accounting_by_finalization_reason,
        heuristic_finding_accounting=heuristic_finding_accounting,
        total_incidents=len(incidents_list),
        incidents_by_severity=incidents_by_severity,
        incidents_by_confidence=incidents_by_confidence,
        linked_alert_count=linked_alert_count,
        unlinked_alert_count=unlinked_alert_count,
        incidents=serialized_incidents,
        total_replay_duration_seconds=round(total_duration, 6),
        capture_start_timestamp=capture_start_ts,
        capture_end_timestamp=capture_end_ts,
        capture_duration_seconds=capture_duration,
        throughput_packets_per_second=throughput_pps,
        valid_records_per_second=valid_rps,
        processing_latency_ms=_summarize_latencies(latencies_ms),
        peak_memory_bytes=peak_bytes,
        peak_memory_mb=(
            round(peak_bytes / (1024 * 1024), 4)
            if peak_bytes is not None
            else None
        ),
        suppression_observations=suppression_observations,
        measurement_boundaries=boundaries,
        errors=errors,
        input_type=input_type,
        schema_version=schema_version,
        session_id=session_id,
        sidecar_status=sidecar_status,
        checksum_verified=checksum_verified,
        expected_record_count=expected_record_count,
        actual_record_count=actual_record_count,
        malformed_json_records=malformed_json_records,
        invalid_metadata_records=invalid_metadata_records,
    )


def replay_pcap(
    pcap_path: Union[str, Path],
    *,
    max_packets: Optional[int] = None,
    traffic_analyzer: Optional[TrafficAnalyzer] = None,
    rule_engine: Optional[RuleEngine] = None,
    measure_memory: bool = False,
    max_latency_samples: int = DEFAULT_MAX_LATENCY_SAMPLES,
    flush_active_at_eof: bool = True,
    suppression_policy: Optional[SuppressionPolicy] = None,
    noise_config: Optional[NoiseControlConfig] = None,
    ml_detector: Optional[Any] = None,
) -> ReplayReport:
    """Stream a PCAP file through NetSentry's metadata-only pipeline.

    Args:
        pcap_path: Path to an existing PCAP or PCAPNG file.
        max_packets: Optional upper bound on packets read from the file.
        traffic_analyzer: Optional ``TrafficAnalyzer`` instance.
        rule_engine: Optional ``RuleEngine`` instance.
        measure_memory: Whether to measure peak Python heap via ``tracemalloc``.
        max_latency_samples: Bounded sample window for latency percentiles.

    Returns:
        A ``ReplayReport`` containing counts, alert breakdowns, throughput,
        latency metrics, peak memory usage, and any errors encountered.
    """
    if max_packets is not None:
        if (
            isinstance(max_packets, bool)
            or not isinstance(max_packets, int)
            or max_packets < 1
        ):
            raise ValueError("max_packets must be an integer >= 1.")
    if (
        isinstance(max_latency_samples, bool)
        or not isinstance(max_latency_samples, int)
        or max_latency_samples < 1
    ):
        raise ValueError("max_latency_samples must be an integer >= 1.")

    target_path = Path(pcap_path)
    boundaries = {
        "throughput": (
            "Includes streaming PCAP file read, metadata extraction, "
            "TrafficAnalyzer, and RuleEngine execution."
        ),
        "processing_latency_ms": (
            "Measures per-packet TrafficAnalyzer.process_packet() + "
            "RuleEngine.process_packet() only; excludes file I/O and Scapy parsing."
        ),
        "memory": (
            "Measured via Python tracemalloc peak heap during replay."
            if measure_memory
            else "Memory measurement disabled."
        ),
    }

    if not target_path.exists():
        return ReplayReport(
            success=False,
            pcap_path=str(target_path),
            measurement_boundaries=boundaries,
            errors=[f"PCAP file not found: {target_path}"],
        )
    if not target_path.is_file():
        return ReplayReport(
            success=False,
            pcap_path=str(target_path),
            measurement_boundaries=boundaries,
            errors=[f"PCAP path is not a regular file: {target_path}"],
        )

    if rule_engine is not None and suppression_policy is not None:
        raise ValueError(
            "Cannot pass both rule_engine and suppression_policy to replay_pcap()."
        )
    if rule_engine is not None and noise_config is not None:
        raise ValueError(
            "Cannot pass both rule_engine and noise_config to replay_pcap()."
        )
    if rule_engine is not None and ml_detector is not None:
        raise ValueError(
            "Cannot pass both rule_engine and ml_detector to replay_pcap()."
        )

    stream_errors: list[str] = []
    return _replay_metadata_stream(
        _iter_pcap_metadata(
            target_path,
            max_packets=max_packets,
            stream_errors=stream_errors,
        ),
        source_label=str(target_path),
        max_packets=max_packets,
        traffic_analyzer=traffic_analyzer,
        rule_engine=rule_engine,
        measure_memory=measure_memory,
        max_latency_samples=max_latency_samples,
        flush_active_at_eof=flush_active_at_eof,
        suppression_policy=suppression_policy,
        noise_config=noise_config,
        ml_detector=ml_detector,
        measurement_boundaries=boundaries,
        stream_errors=stream_errors,
    )


def _derive_sidecar_path(jsonl_path: Path) -> Path:
    if jsonl_path.name.endswith(".jsonl"):
        return jsonl_path.with_suffix(".meta.json")
    return Path(f"{jsonl_path}.meta.json")


def _iter_jsonl_metadata(
    target_path: Path,
    *,
    max_packets: Optional[int],
    stream_errors: list[str],
) -> Iterable[dict[str, Any]]:
    """Lazily yield decoded JSONL metadata mappings line by line."""
    yielded = 0
    try:
        with target_path.open("r", encoding="utf-8") as handle:
            for raw_line in handle:
                if max_packets is not None and yielded >= max_packets:
                    break
                yielded += 1
                yield json.loads(raw_line)
    except Exception as exc:
        stream_errors.append(f"{type(exc).__name__}: {exc}")


def replay_metadata_jsonl(
    jsonl_path: Union[str, Path],
    *,
    sidecar_path: Optional[Union[str, Path]] = None,
    allow_empty: bool = False,
    max_packets: Optional[int] = None,
    traffic_analyzer: Optional[TrafficAnalyzer] = None,
    rule_engine: Optional[RuleEngine] = None,
    measure_memory: bool = False,
    max_latency_samples: int = DEFAULT_MAX_LATENCY_SAMPLES,
    flush_active_at_eof: bool = True,
    suppression_policy: Optional[SuppressionPolicy] = None,
    noise_config: Optional[NoiseControlConfig] = None,
    ml_detector: Optional[Any] = None,
) -> ReplayReport:
    """Verify sidecar/checksum integrity and stream a metadata JSONL recording."""
    if max_packets is not None:
        if (
            isinstance(max_packets, bool)
            or not isinstance(max_packets, int)
            or max_packets < 1
        ):
            raise ValueError("max_packets must be an integer >= 1.")
    if (
        isinstance(max_latency_samples, bool)
        or not isinstance(max_latency_samples, int)
        or max_latency_samples < 1
    ):
        raise ValueError("max_latency_samples must be an integer >= 1.")
    if rule_engine is not None and suppression_policy is not None:
        raise ValueError(
            "Cannot pass both rule_engine and suppression_policy to replay_metadata_jsonl()."
        )
    if rule_engine is not None and noise_config is not None:
        raise ValueError(
            "Cannot pass both rule_engine and noise_config to replay_metadata_jsonl()."
        )
    if rule_engine is not None and ml_detector is not None:
        raise ValueError(
            "Cannot pass both rule_engine and ml_detector to replay_metadata_jsonl()."
        )

    target_path = Path(jsonl_path)
    resolved_sidecar = (
        Path(sidecar_path)
        if sidecar_path is not None
        else _derive_sidecar_path(target_path)
    )
    boundaries = {
        "throughput": (
            "Includes streaming JSONL line read, schema validation/normalization, "
            "TrafficAnalyzer, and RuleEngine execution (excludes integrity preflight)."
        ),
        "processing_latency_ms": (
            "Measures per-packet TrafficAnalyzer.process_packet() + "
            "RuleEngine.process_packet() only; excludes file I/O and JSON decoding."
        ),
        "memory": (
            "Measured via Python tracemalloc peak heap during replay."
            if measure_memory
            else "Memory measurement disabled."
        ),
    }

    preflight_errors: list[str] = []
    schema_version: Optional[str] = None
    session_id: Optional[str] = None
    sidecar_status: Optional[str] = None
    expected_sha256: Optional[str] = None
    expected_record_count: Optional[int] = None
    actual_record_count = 0
    malformed_json_records = 0
    invalid_metadata_records = 0
    checksum_verified: Optional[bool] = False

    def _fail_preflight() -> ReplayReport:
        return ReplayReport(
            success=False,
            pcap_path=str(target_path),
            measurement_boundaries=boundaries,
            errors=preflight_errors,
            input_type="metadata_jsonl",
            schema_version=schema_version,
            session_id=session_id,
            sidecar_status=sidecar_status,
            checksum_verified=checksum_verified,
            expected_record_count=expected_record_count,
            actual_record_count=actual_record_count,
            malformed_json_records=malformed_json_records,
            invalid_metadata_records=invalid_metadata_records,
        )

    if target_path.name.endswith(".jsonl.part"):
        preflight_errors.append(
            f"Refusing to replay unfinalized .jsonl.part recording: {target_path}"
        )
        return _fail_preflight()

    if not resolved_sidecar.exists() or not resolved_sidecar.is_file():
        preflight_errors.append(
            f"Recording sidecar file not found: {resolved_sidecar}"
        )
        return _fail_preflight()

    try:
        sidecar_raw = json.loads(resolved_sidecar.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        preflight_errors.append(f"Invalid sidecar JSON ({resolved_sidecar}): {exc}")
        return _fail_preflight()

    if not isinstance(sidecar_raw, dict):
        preflight_errors.append("Sidecar root must be a JSON object.")
        return _fail_preflight()

    raw_schema = sidecar_raw.get("schema_version")
    schema_version = raw_schema if isinstance(raw_schema, str) else None
    raw_sid = sidecar_raw.get("session_id")
    session_id = raw_sid if isinstance(raw_sid, str) and raw_sid.strip() else None
    raw_status = sidecar_raw.get("status")
    sidecar_status = raw_status if isinstance(raw_status, str) else None
    raw_expected_count = sidecar_raw.get("records_written")
    if (
        isinstance(raw_expected_count, int)
        and not isinstance(raw_expected_count, bool)
        and raw_expected_count >= 0
    ):
        expected_record_count = raw_expected_count

    if schema_version != METADATA_SCHEMA_VERSION:
        preflight_errors.append(
            f"Unsupported recording schema_version {schema_version!r}; "
            f"expected {METADATA_SCHEMA_VERSION!r}."
        )
        return _fail_preflight()

    if sidecar_status != "completed":
        preflight_errors.append(
            f"Recording sidecar status is {sidecar_status!r}; expected 'completed'."
        )
        return _fail_preflight()

    raw_sha = sidecar_raw.get("sha256")
    if not isinstance(raw_sha, str) or len(raw_sha.strip()) != 64:
        preflight_errors.append("Sidecar is missing a valid SHA-256 checksum.")
        return _fail_preflight()
    expected_sha256 = raw_sha.strip().lower()

    if expected_record_count is None:
        preflight_errors.append("Sidecar is missing a valid non-negative 'records_written'.")
        return _fail_preflight()

    if not target_path.exists():
        preflight_errors.append(f"Metadata JSONL file not found: {target_path}")
        return _fail_preflight()
    if not target_path.is_file():
        preflight_errors.append(
            f"Metadata JSONL path is not a regular file: {target_path}"
        )
        return _fail_preflight()

    # Bounded-memory sequential preflight: SHA-256 + line count + schema validation
    hasher = hashlib.sha256()
    try:
        with target_path.open("rb") as handle:
            for raw_line in handle:
                hasher.update(raw_line)
                actual_record_count += 1
                try:
                    decoded = raw_line.decode("utf-8")
                    parsed = json.loads(decoded)
                except (UnicodeDecodeError, json.JSONDecodeError):
                    malformed_json_records += 1
                    continue
                if not isinstance(parsed, Mapping):
                    malformed_json_records += 1
                    continue
                try:
                    validate_metadata_event(parsed)
                except MetadataValidationError:
                    invalid_metadata_records += 1
    except OSError as exc:
        preflight_errors.append(f"Failed reading metadata JSONL during preflight: {exc}")
        return _fail_preflight()

    actual_sha256 = hasher.hexdigest().lower()
    checksum_verified = actual_sha256 == expected_sha256
    if not checksum_verified:
        preflight_errors.append(
            f"SHA-256 mismatch: expected {expected_sha256}, computed {actual_sha256}."
        )
    if actual_record_count != expected_record_count:
        preflight_errors.append(
            f"Record count mismatch: sidecar expects {expected_record_count}, "
            f"found {actual_record_count} line(s)."
        )
    if actual_record_count == 0 and not allow_empty:
        preflight_errors.append(
            "Recording contains 0 records and empty-session replay is disabled."
        )
    if malformed_json_records > 0 or invalid_metadata_records > 0:
        preflight_errors.append(
            "Recording rejected during preflight due to malformed/invalid records "
            f"(malformed_json={malformed_json_records}, "
            f"invalid_metadata={invalid_metadata_records})."
        )

    if preflight_errors:
        return _fail_preflight()

    stream_errors: list[str] = []
    return _replay_metadata_stream(
        _iter_jsonl_metadata(
            target_path,
            max_packets=max_packets,
            stream_errors=stream_errors,
        ),
        source_label=str(target_path),
        max_packets=max_packets,
        traffic_analyzer=traffic_analyzer,
        rule_engine=rule_engine,
        measure_memory=measure_memory,
        max_latency_samples=max_latency_samples,
        flush_active_at_eof=flush_active_at_eof,
        suppression_policy=suppression_policy,
        noise_config=noise_config,
        ml_detector=ml_detector,
        measurement_boundaries=boundaries,
        stream_errors=stream_errors,
        input_type="metadata_jsonl",
        schema_version=schema_version,
        session_id=session_id,
        sidecar_status=sidecar_status,
        checksum_verified=True,
        expected_record_count=expected_record_count,
        actual_record_count=actual_record_count,
        malformed_json_records=0,
        invalid_metadata_records=0,
    )


def write_replay_report_json(
    report: ReplayReport, output_path: Union[str, Path]
) -> Path:
    """Serialize a ``ReplayReport`` to a JSON file."""
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", encoding="utf-8") as handle:
        json.dump(report.to_dict(), handle, indent=2)
    return destination
