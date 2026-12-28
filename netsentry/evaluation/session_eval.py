"""Local session manifest loader, evaluator, and per-split aggregator.

Replays local PCAP/PCAPNG captures through NetSentry's metadata-only
``replay_pcap()`` pipeline, aligns timestamps using ``clock_offset_seconds``,
and evaluates each session independently via ``evaluate_benchmark()``.

Privacy note: Session manifests and generated JSON reports may contain local or
external IP addresses and timestamps; keep them local and out of Git.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
import json
import math
from pathlib import Path
import re
from typing import Any, Optional, Sequence, Union

from netsentry.detection.suppression import (
    AllowlistEntry,
    NoiseControlConfig,
    SuppressionPolicy,
)
from netsentry.evaluation.benchmark import (
    ML_RULE_ID,
    VALID_BACKGROUND_POLICIES,
    VALID_SPLITS,
    BenchmarkMetrics,
    BenchmarkReport,
    ExpectedEvent,
    SuppressionObservation,
    _compute_metrics,
    evaluate_benchmark,
)
from netsentry.ml.ml_detector import MLDetector
from netsentry.evaluation.replay import (
    ReplayReport,
    _empty_ml_score_summary,
    replay_metadata_jsonl,
    replay_pcap,
    summarize_ml_score_summaries,
)

MANIFEST_SCHEMA_VERSION = "1.0.0"
ACTIVITY_LOG_SCHEMA_VERSION = "1.0.0"
SESSION_REPORT_SCHEMA_VERSION = "1.0.0"
VALID_SESSION_TYPES = frozenset(
    {"benign_baseline", "controlled_activity", "mixed"}
)
VALID_ACTIVITY_LABELS = frozenset(
    {"positive", "negative", "unknown", "observational"}
)
_URI_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


class ManifestValidationError(ValueError):
    """Raised when a local session manifest fails schema or path validation."""


def _require_non_empty_str(data: dict[str, Any], key: str) -> str:
    val = data.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ManifestValidationError(
            f"Manifest field '{key}' must be a non-empty string."
        )
    return val.strip()


def _validate_finite_float(value: Any, name: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
    ):
        raise ManifestValidationError(f"Field '{name}' must be a finite number.")
    return float(value)


def _resolve_local_file_path(
    raw_path: str, manifest_dir: Path, *, field_name: str, label: str
) -> Path:
    stripped = raw_path.strip()
    if _URI_SCHEME_RE.match(stripped):
        raise ManifestValidationError(
            f"Manifest '{field_name}' must be a local filesystem path, not a URL or URI."
        )
    candidate = Path(stripped)
    if not candidate.is_absolute():
        candidate = manifest_dir / candidate
    resolved = candidate.resolve()
    if not resolved.exists() or not resolved.is_file():
        raise ManifestValidationError(
            f"Referenced local {label} file does not exist or is not a file: {resolved.name}"
        )
    return resolved


def _resolve_local_pcap_path(raw_path: str, manifest_dir: Path) -> Path:
    return _resolve_local_file_path(
        raw_path, manifest_dir, field_name="pcap_path", label="PCAP"
    )


@dataclass(frozen=True)
class SessionManifest:
    """Validated local PCAP or metadata-JSONL evaluation session manifest."""

    schema_version: str
    session_id: str
    split: str
    session_type: str
    pcap_path: Optional[Path]
    captured_at_iso: str
    environment_notes: str
    clock_offset_seconds: float = 0.0
    background_policy: str = "unknown"
    expected_events: tuple[ExpectedEvent, ...] = ()
    allowlist_entries: tuple[AllowlistEntry, ...] = ()
    manifest_path: Optional[Path] = None
    metadata_jsonl_path: Optional[Path] = None
    metadata_sidecar_path: Optional[Path] = None


@dataclass(frozen=True)
class SessionReplaySummary:
    """Operational metadata-only replay telemetry for one session."""

    success: bool
    packets_read: int
    valid_metadata_records: int
    skipped_packets: int
    total_flows_observed: int
    capture_start_timestamp: Optional[float]
    capture_end_timestamp: Optional[float]
    capture_duration_seconds: Optional[float]
    total_replay_duration_seconds: Optional[float]
    total_alerts: int
    alerts_by_rule: dict[str, int]
    suppression: dict[str, Any]
    suppression_observations_count: int
    total_incidents: int
    errors: list[str]
    peak_memory_bytes: Optional[int] = None
    peak_memory_mb: Optional[float] = None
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


@dataclass
class SessionEvaluationResult:
    """Combined replay telemetry and ground-truth benchmark result for one session."""

    session_id: str
    split: str
    session_type: str
    background_policy: str
    captured_at_iso: str
    environment_notes: str
    clock_offset_seconds: float
    replay_summary: SessionReplaySummary
    benchmark_report: BenchmarkReport
    passed: bool
    ml_passed: Optional[bool] = None
    warnings: list[str] = field(default_factory=list)


@dataclass
class SplitEvaluationSummary:
    """Aggregated metrics across independent sessions within one split."""

    split: str
    session_count: int
    session_ids: list[str]
    background_policies: list[str]
    aggregate_metrics: BenchmarkMetrics
    per_rule_metrics: dict[str, BenchmarkMetrics]
    distinct_alerts_count: int
    alerts_by_rule: dict[str, int]
    observational_alert_count: int
    observational_alerts_by_rule: dict[str, int]
    total_capture_duration_seconds: Optional[float]
    alerts_per_hour: Optional[float]
    observational_alerts_per_hour: Optional[float]
    expected_suppressed_count: int
    verified_suppressed_count: int
    failed_suppressed_count: int
    total_suppression_observations: int
    ml_metrics: Optional[BenchmarkMetrics] = None
    heuristic_metrics: Optional[BenchmarkMetrics] = None
    ml_passed: Optional[bool] = None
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
    warnings: list[str] = field(default_factory=list)


@dataclass
class MultiSessionEvaluationReport:
    """Structured report across one or more local evaluation manifests."""

    schema_version: str = SESSION_REPORT_SCHEMA_VERSION
    passed: bool = False
    sessions: list[SessionEvaluationResult] = field(default_factory=list)
    splits: dict[str, SplitEvaluationSummary] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)
    privacy_note: str = (
        "Local manifests and JSON evaluation reports may contain sensitive IP "
        "addresses and timestamps; keep them out of version control."
    )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


def load_session_manifest(manifest_path: Union[str, Path]) -> SessionManifest:
    """Load and strictly validate a local JSON session manifest."""
    path = Path(manifest_path).resolve()
    if not path.exists() or not path.is_file():
        raise ManifestValidationError(f"Manifest file not found: {path.name}")

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ManifestValidationError(
            f"Failed to read manifest JSON ({path.name}): {exc}"
        ) from exc

    if not isinstance(raw, dict):
        raise ManifestValidationError("Manifest root must be a JSON object.")

    schema_version = _require_non_empty_str(raw, "schema_version")
    if schema_version != MANIFEST_SCHEMA_VERSION:
        raise ManifestValidationError(
            f"Unsupported manifest schema_version {schema_version!r}; "
            f"expected {MANIFEST_SCHEMA_VERSION!r}."
        )

    session_id = _require_non_empty_str(raw, "session_id")
    split = _require_non_empty_str(raw, "split").lower()
    if split not in VALID_SPLITS:
        raise ManifestValidationError(
            f"Invalid split {split!r}; expected one of {sorted(VALID_SPLITS)}."
        )

    session_type = _require_non_empty_str(raw, "session_type").lower()
    if session_type not in VALID_SESSION_TYPES:
        raise ManifestValidationError(
            f"Invalid session_type {session_type!r}; "
            f"expected one of {sorted(VALID_SESSION_TYPES)}."
        )

    has_pcap = "pcap_path" in raw and raw.get("pcap_path") is not None
    has_jsonl = (
        "metadata_jsonl_path" in raw and raw.get("metadata_jsonl_path") is not None
    )
    if has_pcap and has_jsonl:
        raise ManifestValidationError(
            "Manifest cannot specify both 'pcap_path' and 'metadata_jsonl_path'."
        )
    if not has_pcap and not has_jsonl:
        raise ManifestValidationError(
            "Manifest must specify either 'pcap_path' or 'metadata_jsonl_path'."
        )

    pcap_path: Optional[Path] = None
    metadata_jsonl_path: Optional[Path] = None
    metadata_sidecar_path: Optional[Path] = None
    if has_pcap:
        raw_pcap = _require_non_empty_str(raw, "pcap_path")
        pcap_path = _resolve_local_pcap_path(raw_pcap, path.parent)
    else:
        raw_jsonl = _require_non_empty_str(raw, "metadata_jsonl_path")
        metadata_jsonl_path = _resolve_local_file_path(
            raw_jsonl,
            path.parent,
            field_name="metadata_jsonl_path",
            label="metadata JSONL",
        )
        if "metadata_sidecar_path" in raw and raw.get("metadata_sidecar_path") is not None:
            raw_sidecar = _require_non_empty_str(raw, "metadata_sidecar_path")
            metadata_sidecar_path = _resolve_local_file_path(
                raw_sidecar,
                path.parent,
                field_name="metadata_sidecar_path",
                label="metadata sidecar",
            )

    captured_at_iso = _require_non_empty_str(raw, "captured_at_iso")
    try:
        datetime.fromisoformat(captured_at_iso.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ManifestValidationError(
            "Manifest 'captured_at_iso' must be a valid ISO-8601 timestamp."
        ) from exc

    environment_notes = _require_non_empty_str(raw, "environment_notes")

    raw_offset = raw.get("clock_offset_seconds", 0.0)
    clock_offset = _validate_finite_float(raw_offset, "clock_offset_seconds")

    raw_bg = raw.get("background_policy", "unknown")
    if not isinstance(raw_bg, str) or not raw_bg.strip():
        raise ManifestValidationError(
            "Manifest 'background_policy' must be a non-empty string."
        )
    background_policy = raw_bg.strip().lower()
    if background_policy not in VALID_BACKGROUND_POLICIES:
        raise ManifestValidationError(
            f"Invalid background_policy {background_policy!r}; "
            f"expected one of {sorted(VALID_BACKGROUND_POLICIES)}."
        )

    raw_events = raw.get("expected_events")
    if not isinstance(raw_events, list):
        raise ManifestValidationError("Manifest 'expected_events' must be a list.")

    parsed_events: list[ExpectedEvent] = []
    seen_event_ids: set[str] = set()
    for idx, item in enumerate(raw_events):
        if not isinstance(item, dict):
            raise ManifestValidationError(
                f"expected_events[{idx}] must be a JSON object."
            )
        ev_split = str(item.get("split", split)).strip().lower()
        if ev_split != split:
            raise ManifestValidationError(
                f"expected_events[{idx}] split {ev_split!r} does not match manifest split {split!r}."
            )
        try:
            ev = ExpectedEvent(
                event_id=item.get("event_id"),  # type: ignore[arg-type]
                scenario_id=item.get("scenario_id", session_id),
                split=split,
                rule_id=item.get("rule_id"),  # type: ignore[arg-type]
                source_ip=item.get("source_ip"),  # type: ignore[arg-type]
                destination_ip=item.get("destination_ip"),
                window_start=item.get("window_start"),  # type: ignore[arg-type]
                window_end=item.get("window_end"),  # type: ignore[arg-type]
                tolerance_seconds=item.get("tolerance_seconds", 0.0),
                expected_label=item.get("expected_label", "positive"),
                expect_suppressed=item.get("expect_suppressed", False),
            )
        except (TypeError, ValueError) as exc:
            raise ManifestValidationError(
                f"Invalid expected_events[{idx}] definition: {exc}"
            ) from exc
        if ev.event_id in seen_event_ids:
            raise ManifestValidationError(
                f"Duplicate event_id {ev.event_id!r} in manifest."
            )
        seen_event_ids.add(ev.event_id)
        parsed_events.append(ev)

    raw_allowlist = raw.get("allowlist_entries", [])
    if not isinstance(raw_allowlist, list):
        raise ManifestValidationError("Manifest 'allowlist_entries' must be a list.")
    parsed_allowlist: list[AllowlistEntry] = []
    for idx, entry in enumerate(raw_allowlist):
        if not isinstance(entry, dict):
            raise ManifestValidationError(
                f"allowlist_entries[{idx}] must be a JSON object."
            )
        try:
            parsed_allowlist.append(
                AllowlistEntry(
                    network=entry.get("network"),  # type: ignore[arg-type]
                    direction=entry.get("direction", "source"),
                    rule_ids=entry.get("rule_ids"),
                    reason=entry.get("reason"),
                    expires_at=entry.get("expires_at"),
                )
            )
        except (TypeError, ValueError) as exc:
            raise ManifestValidationError(
                f"Invalid allowlist_entries[{idx}] configuration."
            ) from exc

    return SessionManifest(
        schema_version=schema_version,
        session_id=session_id,
        split=split,
        session_type=session_type,
        pcap_path=pcap_path,
        captured_at_iso=captured_at_iso,
        environment_notes=environment_notes,
        clock_offset_seconds=clock_offset,
        background_policy=background_policy,
        expected_events=tuple(parsed_events),
        allowlist_entries=tuple(parsed_allowlist),
        manifest_path=path,
        metadata_jsonl_path=metadata_jsonl_path,
        metadata_sidecar_path=metadata_sidecar_path,
    )


def _align_timestamp(ts: Any, offset: float, field_name: str) -> float:
    base = _validate_finite_float(ts, field_name)
    adjusted = base + offset
    if not math.isfinite(adjusted) or adjusted < 0:
        raise ValueError(
            f"Adjusted {field_name} ({adjusted}) must be finite and non-negative."
        )
    return adjusted


def _align_alerts(
    alerts: Sequence[dict[str, Any]], offset: float
) -> list[dict[str, Any]]:
    aligned: list[dict[str, Any]] = []
    for item in alerts:
        copy = dict(item)
        if offset != 0.0:
            if copy.get("timestamp") is not None:
                copy["timestamp"] = _align_timestamp(
                    copy["timestamp"], offset, "alert.timestamp"
                )
            if copy.get("first_seen") is not None:
                copy["first_seen"] = _align_timestamp(
                    copy["first_seen"], offset, "alert.first_seen"
                )
            if copy.get("last_seen") is not None:
                copy["last_seen"] = _align_timestamp(
                    copy["last_seen"], offset, "alert.last_seen"
                )
        aligned.append(copy)
    return aligned


def _align_suppressions(
    observations: Sequence[SuppressionObservation], offset: float
) -> list[SuppressionObservation]:
    if offset == 0.0:
        return list(observations)
    aligned: list[SuppressionObservation] = []
    for obs in observations:
        adj_ts = (
            _align_timestamp(obs.timestamp, offset, "suppression.timestamp")
            if obs.timestamp is not None
            else None
        )
        aligned.append(
            SuppressionObservation(
                rule_id=obs.rule_id,
                source_ip=obs.source_ip,
                destination_ip=obs.destination_ip,
                timestamp=adj_ts,
                reason=obs.reason,
                finalization_reason=obs.finalization_reason,
            )
        )
    return aligned


def _load_validated_ml_detector(ml_bundle_path: Union[str, Path]) -> MLDetector:
    """Load and validate an explicit ML bundle via MLDetector, failing loudly on error."""
    if not isinstance(ml_bundle_path, (str, Path)) or not str(ml_bundle_path).strip():
        raise ValueError("ml_bundle_path must be a non-empty file path.")
    detector = MLDetector(bundle_path=Path(ml_bundle_path))
    if not detector.is_available:
        raise ValueError(
            f"Failed to load ML bundle {ml_bundle_path}: "
            f"{detector.load_error or 'bundle unavailable'}"
        )
    return detector


def evaluate_session_manifest(
    manifest: SessionManifest,
    *,
    measure_memory: bool = False,
    noise_config: Optional[NoiseControlConfig] = None,
    ml_bundle_path: Optional[Union[str, Path]] = None,
    ml_detector: Optional[MLDetector] = None,
) -> SessionEvaluationResult:
    """Replay and evaluate a single validated ``SessionManifest`` independently."""
    if ml_bundle_path is not None and ml_detector is not None:
        raise ValueError(
            "Cannot pass both ml_bundle_path and ml_detector to evaluate_session_manifest()."
        )
    effective_detector: Optional[MLDetector] = None
    if ml_bundle_path is not None:
        effective_detector = _load_validated_ml_detector(ml_bundle_path)
    elif ml_detector is not None:
        if not isinstance(ml_detector, MLDetector):
            raise TypeError("ml_detector must be an MLDetector instance or None.")
        if not ml_detector.is_available:
            raise ValueError(
                f"Provided ml_detector is not available: "
                f"{ml_detector.load_error or 'bundle unavailable'}"
            )
        effective_detector = ml_detector

    policy = (
        SuppressionPolicy(entries=manifest.allowlist_entries)
        if manifest.allowlist_entries
        else None
    )
    if manifest.metadata_jsonl_path is not None:
        replay_report = replay_metadata_jsonl(
            manifest.metadata_jsonl_path,
            sidecar_path=manifest.metadata_sidecar_path,
            suppression_policy=policy,
            noise_config=noise_config,
            measure_memory=measure_memory,
            ml_detector=effective_detector,
        )
    elif manifest.pcap_path is not None:
        replay_report = replay_pcap(
            manifest.pcap_path,
            suppression_policy=policy,
            noise_config=noise_config,
            measure_memory=measure_memory,
            ml_detector=effective_detector,
        )
    else:
        raise ManifestValidationError(
            "SessionManifest has neither pcap_path nor metadata_jsonl_path."
        )

    aligned_alerts = _align_alerts(
        replay_report.alerts, manifest.clock_offset_seconds
    )
    aligned_suppressions = _align_suppressions(
        replay_report.suppression_observations, manifest.clock_offset_seconds
    )

    bench = evaluate_benchmark(
        split=manifest.split,
        expected_events=manifest.expected_events,
        alerts=aligned_alerts,
        suppression_observations=aligned_suppressions,
        background_policy=manifest.background_policy,
        capture_duration_seconds=replay_report.capture_duration_seconds,
    )

    warnings: list[str] = []
    if replay_report.capture_duration_seconds is None:
        warnings.append(
            "Capture duration is unavailable; alerts_per_hour cannot be computed."
        )
    if (
        manifest.background_policy == "unknown"
        and bench.observational_alert_count > 0
    ):
        warnings.append(
            f"{bench.observational_alert_count} observational alert(s) recorded under "
            "unknown background policy (not counted as verified false positives)."
        )

    replay_summary = SessionReplaySummary(
        success=replay_report.success,
        packets_read=replay_report.packets_read,
        valid_metadata_records=replay_report.valid_metadata_records,
        skipped_packets=replay_report.skipped_packets,
        total_flows_observed=replay_report.total_flows_observed,
        capture_start_timestamp=replay_report.capture_start_timestamp,
        capture_end_timestamp=replay_report.capture_end_timestamp,
        capture_duration_seconds=replay_report.capture_duration_seconds,
        total_replay_duration_seconds=replay_report.total_replay_duration_seconds,
        total_alerts=replay_report.total_alerts,
        alerts_by_rule=dict(replay_report.alerts_by_rule),
        suppression=dict(replay_report.suppression),
        suppression_observations_count=len(replay_report.suppression_observations),
        total_incidents=replay_report.total_incidents,
        errors=list(replay_report.errors),
        peak_memory_bytes=replay_report.peak_memory_bytes,
        peak_memory_mb=replay_report.peak_memory_mb,
        ml_enabled=replay_report.ml_enabled,
        ml_model_name=replay_report.ml_model_name,
        ml_model_version=replay_report.ml_model_version,
        ml_threshold=replay_report.ml_threshold,
        ml_eligible_flows_scored=replay_report.ml_eligible_flows_scored,
        ml_predictions=replay_report.ml_predictions,
        ml_successful_predictions=replay_report.ml_successful_predictions,
        ml_anomaly_predictions=replay_report.ml_anomaly_predictions,
        ml_alerts=replay_report.ml_alerts,
        ml_errors=replay_report.ml_errors,
        ml_exclusions=dict(replay_report.ml_exclusions),
        ml_score_summary=dict(replay_report.ml_score_summary),
        ml_anomaly_rate=replay_report.ml_anomaly_rate,
        ml_suppression_rate=replay_report.ml_suppression_rate,
        ml_finding_accounting=dict(replay_report.ml_finding_accounting),
        ml_accounting_by_finalization_reason={
            k: dict(v)
            for k, v in replay_report.ml_accounting_by_finalization_reason.items()
        },
        heuristic_finding_accounting={
            k: dict(v)
            for k, v in replay_report.heuristic_finding_accounting.items()
        },
    )

    m = bench.aggregate_metrics
    passed = (
        replay_report.success
        and m.fp == 0
        and m.fn == 0
        and all(sr.verified for sr in bench.suppression_results)
    )
    ml_sup_ok = all(
        sr.verified for sr in bench.suppression_results if sr.rule_id == ML_RULE_ID
    )
    ml_passed: Optional[bool] = (
        bool(
            replay_report.success
            and bench.ml_metrics.fp == 0
            and bench.ml_metrics.fn == 0
            and ml_sup_ok
        )
        if bench.ml_metrics is not None
        else None
    )

    return SessionEvaluationResult(
        session_id=manifest.session_id,
        split=manifest.split,
        session_type=manifest.session_type,
        background_policy=manifest.background_policy,
        captured_at_iso=manifest.captured_at_iso,
        environment_notes=manifest.environment_notes,
        clock_offset_seconds=manifest.clock_offset_seconds,
        replay_summary=replay_summary,
        benchmark_report=bench,
        passed=passed,
        ml_passed=ml_passed,
        warnings=warnings,
    )


def _aggregate_split(
    split_name: str, session_results: Sequence[SessionEvaluationResult]
) -> SplitEvaluationSummary:
    session_ids = [s.session_id for s in session_results]
    bg_policies = sorted({s.background_policy for s in session_results})
    warnings: list[str] = []
    if len(bg_policies) > 1:
        warnings.append(
            f"Mixed background policies in {split_name} split ({', '.join(bg_policies)}); "
            "sessions with 'unknown' report observational alerts separately from 'all_negative' FPs."
        )

    agg_tp = 0
    agg_fp = 0
    agg_fn = 0
    agg_tn = 0
    agg_has_neg = False
    agg_latencies: list[float] = []

    rule_accum: dict[str, dict[str, Any]] = {}
    alerts_by_rule: dict[str, int] = {}
    obs_by_rule: dict[str, int] = {}
    distinct_alerts_total = 0
    obs_alerts_total = 0

    duration_sum = 0.0
    has_duration = False

    exp_sup = 0
    ver_sup = 0
    fail_sup = 0
    total_sup_obs = 0

    ml_acc_sum: dict[str, int] = {
        "raw_findings": 0,
        "policy_suppressed": 0,
        "cooldown_suppressed": 0,
        "alerts_emitted": 0,
    }
    ml_fin_sum: dict[str, dict[str, int]] = {}
    heur_acc_sum: dict[str, dict[str, int]] = {}
    ml_excl_sum: dict[str, int] = {}
    ml_elig_sum = 0
    ml_pred_sum = 0
    ml_succ_sum = 0
    ml_anom_sum = 0
    ml_alert_sum = 0
    ml_err_sum = 0
    score_summaries: list[dict[str, Any]] = []

    for sr in session_results:
        rep = sr.benchmark_report
        m = rep.aggregate_metrics
        agg_tp += m.tp
        agg_fp += m.fp
        agg_fn += m.fn
        if m.tn is not None:
            agg_has_neg = True
            agg_tn += m.tn

        for match in rep.event_matches:
            if match.match_status == "TP" and match.detection_latency_seconds is not None:
                agg_latencies.append(match.detection_latency_seconds)

        for rule_id, rm in rep.per_rule_metrics.items():
            ra = rule_accum.setdefault(
                rule_id,
                {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "has_neg": False, "latencies": []},
            )
            ra["tp"] += rm.tp
            ra["fp"] += rm.fp
            ra["fn"] += rm.fn
            if rm.tn is not None:
                ra["has_neg"] = True
                ra["tn"] += rm.tn
        for match in rep.event_matches:
            if match.match_status == "TP" and match.detection_latency_seconds is not None:
                ra = rule_accum.setdefault(
                    match.rule_id,
                    {"tp": 0, "fp": 0, "fn": 0, "tn": 0, "has_neg": False, "latencies": []},
                )
                ra["latencies"].append(match.detection_latency_seconds)

        distinct_alerts_total += rep.distinct_alerts_count
        obs_alerts_total += rep.observational_alert_count
        for r_id, cnt in sr.replay_summary.alerts_by_rule.items():
            alerts_by_rule[r_id] = alerts_by_rule.get(r_id, 0) + cnt
        for r_id, cnt in rep.observational_alerts_by_rule.items():
            obs_by_rule[r_id] = obs_by_rule.get(r_id, 0) + cnt

        if sr.replay_summary.capture_duration_seconds is not None:
            has_duration = True
            duration_sum += sr.replay_summary.capture_duration_seconds

        for sup_res in rep.suppression_results:
            exp_sup += 1
            if sup_res.verified:
                ver_sup += 1
            else:
                fail_sup += 1
        total_sup_obs += sr.replay_summary.suppression_observations_count
        for k in ml_acc_sum:
            ml_acc_sum[k] += int(sr.replay_summary.ml_finding_accounting.get(k, 0))
        for fin_key, counts in sr.replay_summary.ml_accounting_by_finalization_reason.items():
            dest = ml_fin_sum.setdefault(
                fin_key,
                {
                    "raw_findings": 0,
                    "policy_suppressed": 0,
                    "cooldown_suppressed": 0,
                    "alerts_emitted": 0,
                },
            )
            for k in dest:
                dest[k] += int(counts.get(k, 0))
        for rid, counts in sr.replay_summary.heuristic_finding_accounting.items():
            dest = heur_acc_sum.setdefault(
                rid,
                {
                    "raw_findings": 0,
                    "policy_suppressed": 0,
                    "cooldown_suppressed": 0,
                    "alerts_emitted": 0,
                },
            )
            for k in dest:
                dest[k] += int(counts.get(k, 0))
        ml_elig_sum += sr.replay_summary.ml_eligible_flows_scored
        ml_pred_sum += sr.replay_summary.ml_predictions
        ml_succ_sum += sr.replay_summary.ml_successful_predictions
        ml_anom_sum += sr.replay_summary.ml_anomaly_predictions
        ml_alert_sum += sr.replay_summary.ml_alerts
        ml_err_sum += sr.replay_summary.ml_errors
        for ex_reason, ex_cnt in sr.replay_summary.ml_exclusions.items():
            ml_excl_sum[ex_reason] = ml_excl_sum.get(ex_reason, 0) + int(ex_cnt)
        score_summaries.append(sr.replay_summary.ml_score_summary)

    aggregate_metrics = _compute_metrics(
        tp=agg_tp,
        fp=agg_fp,
        fn=agg_fn,
        tn=agg_tn if agg_has_neg else None,
        latencies=agg_latencies,
    )
    per_rule_metrics = {
        r_id: _compute_metrics(
            tp=ra["tp"],
            fp=ra["fp"],
            fn=ra["fn"],
            tn=ra["tn"] if ra["has_neg"] else None,
            latencies=ra["latencies"],
        )
        for r_id, ra in sorted(rule_accum.items())
    }

    def _split_family_metrics(*, include_ml: bool) -> Optional[BenchmarkMetrics]:
        fam_keys = [
            rid
            for rid in rule_accum
            if (rid == ML_RULE_ID) == include_ml
        ]
        if not fam_keys:
            return None
        f_tp = sum(rule_accum[rid]["tp"] for rid in fam_keys)
        f_fp = sum(rule_accum[rid]["fp"] for rid in fam_keys)
        f_fn = sum(rule_accum[rid]["fn"] for rid in fam_keys)
        f_has_neg = any(rule_accum[rid]["has_neg"] for rid in fam_keys)
        f_tn = sum(rule_accum[rid]["tn"] for rid in fam_keys if rule_accum[rid]["has_neg"])
        f_lat: list[float] = []
        for rid in fam_keys:
            f_lat.extend(rule_accum[rid]["latencies"])
        return _compute_metrics(
            tp=f_tp,
            fp=f_fp,
            fn=f_fn,
            tn=f_tn if f_has_neg else None,
            latencies=f_lat,
        )

    ml_metrics = _split_family_metrics(include_ml=True)
    heuristic_metrics = _split_family_metrics(include_ml=False)
    ml_sup_ok = all(
        sr.verified
        for s_res in session_results
        for sr in s_res.benchmark_report.suppression_results
        if sr.rule_id == ML_RULE_ID
    )
    ml_passed: Optional[bool] = (
        bool(
            all(s_res.replay_summary.success for s_res in session_results)
            and ml_metrics.fp == 0
            and ml_metrics.fn == 0
            and ml_sup_ok
        )
        if ml_metrics is not None
        else None
    )

    total_dur: Optional[float] = round(duration_sum, 6) if has_duration else None
    if total_dur is not None and total_dur > 0:
        alerts_per_hour: Optional[float] = round(
            (distinct_alerts_total / total_dur) * 3600.0, 4
        )
        obs_per_hour: Optional[float] = round(
            (obs_alerts_total / total_dur) * 3600.0, 4
        )
    else:
        alerts_per_hour = None
        obs_per_hour = None

    return SplitEvaluationSummary(
        split=split_name,
        session_count=len(session_results),
        session_ids=session_ids,
        background_policies=bg_policies,
        aggregate_metrics=aggregate_metrics,
        per_rule_metrics=per_rule_metrics,
        distinct_alerts_count=distinct_alerts_total,
        alerts_by_rule=alerts_by_rule,
        observational_alert_count=obs_alerts_total,
        observational_alerts_by_rule=obs_by_rule,
        total_capture_duration_seconds=total_dur,
        alerts_per_hour=alerts_per_hour,
        observational_alerts_per_hour=obs_per_hour,
        expected_suppressed_count=exp_sup,
        verified_suppressed_count=ver_sup,
        failed_suppressed_count=fail_sup,
        total_suppression_observations=total_sup_obs,
        ml_metrics=ml_metrics,
        heuristic_metrics=heuristic_metrics,
        ml_passed=ml_passed,
        ml_enabled=any(s.replay_summary.ml_enabled for s in session_results),
        ml_model_name=next((s.replay_summary.ml_model_name for s in session_results if s.replay_summary.ml_model_name is not None), None),
        ml_model_version=next((s.replay_summary.ml_model_version for s in session_results if s.replay_summary.ml_model_version is not None), None),
        ml_threshold=next((s.replay_summary.ml_threshold for s in session_results if s.replay_summary.ml_threshold is not None), None),
        ml_eligible_flows_scored=ml_elig_sum,
        ml_predictions=ml_pred_sum,
        ml_successful_predictions=ml_succ_sum,
        ml_anomaly_predictions=ml_anom_sum,
        ml_alerts=ml_alert_sum,
        ml_errors=ml_err_sum,
        ml_exclusions=dict(sorted(ml_excl_sum.items())),
        ml_score_summary=summarize_ml_score_summaries(score_summaries),
        ml_anomaly_rate=(
            round(ml_anom_sum / ml_succ_sum, 6) if ml_succ_sum > 0 else None
        ),
        ml_suppression_rate=(
            round(
                (ml_acc_sum["policy_suppressed"] + ml_acc_sum["cooldown_suppressed"])
                / ml_acc_sum["raw_findings"],
                6,
            )
            if ml_acc_sum["raw_findings"] > 0
            else None
        ),
        ml_finding_accounting=ml_acc_sum,
        ml_accounting_by_finalization_reason={
            k: dict(v) for k, v in sorted(ml_fin_sum.items())
        },
        heuristic_finding_accounting={
            k: dict(v) for k, v in sorted(heur_acc_sum.items())
        },
        warnings=warnings,
    )


def evaluate_session_manifests(
    manifest_paths: Sequence[Union[str, Path]],
    *,
    measure_memory: bool = False,
    noise_config: Optional[NoiseControlConfig] = None,
    ml_bundle_path: Optional[Union[str, Path]] = None,
) -> MultiSessionEvaluationReport:
    """Load, replay, and evaluate one or more local session manifests."""
    if not manifest_paths:
        raise ManifestValidationError("At least one session manifest path is required.")

    shared_detector = (
        _load_validated_ml_detector(ml_bundle_path)
        if ml_bundle_path is not None
        else None
    )

    manifests: list[SessionManifest] = []
    seen_session_ids: set[str] = set()
    pcaps_by_split: dict[str, set[Path]] = {"calibration": set(), "evaluation": set()}
    events_by_split: dict[str, set[str]] = {"calibration": set(), "evaluation": set()}
    for raw_path in manifest_paths:
        manifest = load_session_manifest(raw_path)
        if manifest.session_id in seen_session_ids:
            raise ManifestValidationError(
                f"Duplicate session_id {manifest.session_id!r} across manifests."
            )
        seen_session_ids.add(manifest.session_id)
        other_split = "evaluation" if manifest.split == "calibration" else "calibration"
        artifact_path = manifest.metadata_jsonl_path or manifest.pcap_path
        if artifact_path is not None:
            if artifact_path in pcaps_by_split[other_split]:
                raise ManifestValidationError(
                    f"Split isolation violation: recording {artifact_path.name} is referenced in both splits."
                )
            pcaps_by_split[manifest.split].add(artifact_path)
        for ev in manifest.expected_events:
            if ev.event_id in events_by_split[other_split]:
                raise ManifestValidationError(
                    f"Split isolation violation: event_id {ev.event_id!r} appears in both splits."
                )
            events_by_split[manifest.split].add(ev.event_id)
        manifests.append(manifest)

    results = [
        evaluate_session_manifest(
            m,
            measure_memory=measure_memory,
            noise_config=noise_config,
            ml_detector=shared_detector,
        )
        for m in manifests
    ]

    by_split: dict[str, list[SessionEvaluationResult]] = {
        "calibration": [],
        "evaluation": [],
    }
    for res in results:
        by_split[res.split].append(res)

    split_summaries: dict[str, SplitEvaluationSummary] = {}
    for split_name in ("calibration", "evaluation"):
        if by_split[split_name]:
            split_summaries[split_name] = _aggregate_split(
                split_name, by_split[split_name]
            )

    limitations = [
        "Calibration and evaluation splits are aggregated separately and never combined into one headline score.",
        "Observational alerts and alerts_per_hour reflect unlabeled/unknown background activity and do not establish a verified false-positive rate.",
        "Controlled or small-sample captures do not establish general real-world detection accuracy.",
    ]

    return MultiSessionEvaluationReport(
        passed=all(r.passed for r in results),
        sessions=results,
        splits=split_summaries,
        limitations=limitations,
    )


def write_session_evaluation_json(
    report: MultiSessionEvaluationReport, output_path: Union[str, Path]
) -> Path:
    """Write a ``MultiSessionEvaluationReport`` to JSON safely."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(report.to_dict(), indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    return target


def _parse_iso_epoch(raw_ts: Any, field_name: str) -> float:
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        raise ManifestValidationError(
            f"Field '{field_name}' must be a non-empty ISO-8601 timestamp string."
        )
    try:
        dt = datetime.fromisoformat(raw_ts.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise ManifestValidationError(
            f"Field '{field_name}' must be a valid ISO-8601 timestamp."
        ) from exc
    if dt.tzinfo is None:
        raise ManifestValidationError(
            f"Field '{field_name}' must include a timezone offset or trailing 'Z'."
        )
    epoch = dt.timestamp()
    if not math.isfinite(epoch) or epoch < 0:
        raise ManifestValidationError(
            f"Field '{field_name}' resolved to an invalid epoch timestamp."
        )
    return round(epoch, 6)


@dataclass(frozen=True)
class ActivityLogEntry:
    """Single reviewed operator activity entry within a capture session."""

    activity_id: str
    description: str
    planned_start_iso: str
    planned_end_iso: str
    actual_start_iso: str
    actual_end_iso: str
    actual_start_epoch: float
    actual_end_epoch: float
    expected_behavior: str
    reviewed_label: str
    deviations: str
    operator_notes: str
    rule_id: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    protocol: Optional[str] = None
    tolerance_seconds: float = 0.0
    expect_suppressed: bool = False


@dataclass(frozen=True)
class ActivityLog:
    """Validated local capture activity log convertible to a session manifest."""

    schema_version: str
    session_id: str
    split: str
    session_type: str
    pcap_path_raw: str
    resolved_pcap_path: Path
    captured_at_iso: str
    environment_notes: str
    clock_offset_seconds: float = 0.0
    timestamp_uncertainty_seconds: float = 0.0
    background_policy: str = "unknown"
    allowlist_entries: tuple[dict[str, Any], ...] = ()
    activities: tuple[ActivityLogEntry, ...] = ()
    log_path: Optional[Path] = None


def load_activity_log(activity_log_path: Union[str, Path]) -> ActivityLog:
    """Load and validate a reviewed local capture activity log JSON file."""
    path = Path(activity_log_path).resolve()
    if not path.exists() or not path.is_file():
        raise ManifestValidationError(f"Activity log file not found: {path.name}")

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ManifestValidationError(
            f"Failed to read activity log JSON ({path.name}): {exc}"
        ) from exc

    if not isinstance(raw, dict):
        raise ManifestValidationError("Activity log root must be a JSON object.")

    schema_version = _require_non_empty_str(raw, "schema_version")
    if schema_version != ACTIVITY_LOG_SCHEMA_VERSION:
        raise ManifestValidationError(
            f"Unsupported activity log schema_version {schema_version!r}; "
            f"expected {ACTIVITY_LOG_SCHEMA_VERSION!r}."
        )

    session_id = _require_non_empty_str(raw, "session_id")
    split = _require_non_empty_str(raw, "split").lower()
    if split not in VALID_SPLITS:
        raise ManifestValidationError(
            f"Invalid split {split!r}; expected one of {sorted(VALID_SPLITS)}."
        )

    session_type = _require_non_empty_str(raw, "session_type").lower()
    if session_type not in VALID_SESSION_TYPES:
        raise ManifestValidationError(
            f"Invalid session_type {session_type!r}; "
            f"expected one of {sorted(VALID_SESSION_TYPES)}."
        )

    raw_pcap = _require_non_empty_str(raw, "pcap_path")
    resolved_pcap = _resolve_local_pcap_path(raw_pcap, path.parent)

    captured_at_iso = _require_non_empty_str(raw, "captured_at_iso")
    _parse_iso_epoch(captured_at_iso, "captured_at_iso")
    environment_notes = _require_non_empty_str(raw, "environment_notes")

    clock_offset = _validate_finite_float(
        raw.get("clock_offset_seconds", 0.0), "clock_offset_seconds"
    )
    uncertainty = _validate_finite_float(
        raw.get("timestamp_uncertainty_seconds", 0.0),
        "timestamp_uncertainty_seconds",
    )
    if uncertainty < 0.0:
        raise ManifestValidationError(
            "Field 'timestamp_uncertainty_seconds' must be >= 0."
        )

    raw_bg = raw.get("background_policy", "unknown")
    if not isinstance(raw_bg, str) or not raw_bg.strip():
        raise ManifestValidationError(
            "Activity log 'background_policy' must be a non-empty string."
        )
    background_policy = raw_bg.strip().lower()
    if background_policy not in VALID_BACKGROUND_POLICIES:
        raise ManifestValidationError(
            f"Invalid background_policy {background_policy!r}; "
            f"expected one of {sorted(VALID_BACKGROUND_POLICIES)}."
        )

    raw_allowlist = raw.get("allowlist_entries", [])
    if not isinstance(raw_allowlist, list) or any(
        not isinstance(item, dict) for item in raw_allowlist
    ):
        raise ManifestValidationError(
            "Activity log 'allowlist_entries' must be a list of JSON objects."
        )

    raw_activities = raw.get("activities")
    if not isinstance(raw_activities, list):
        raise ManifestValidationError("Activity log 'activities' must be a list.")

    entries: list[ActivityLogEntry] = []
    seen_activity_ids: set[str] = set()
    for idx, item in enumerate(raw_activities):
        if not isinstance(item, dict):
            raise ManifestValidationError(
                f"activities[{idx}] must be a JSON object."
            )
        activity_id = _require_non_empty_str(item, "activity_id")
        if activity_id in seen_activity_ids:
            raise ManifestValidationError(
                f"Duplicate activity_id {activity_id!r} in activity log."
            )
        seen_activity_ids.add(activity_id)

        description = _require_non_empty_str(item, "description")
        planned_start_iso = _require_non_empty_str(item, "planned_start_iso")
        planned_end_iso = _require_non_empty_str(item, "planned_end_iso")
        planned_start_ep = _parse_iso_epoch(
            planned_start_iso, f"activities[{idx}].planned_start_iso"
        )
        planned_end_ep = _parse_iso_epoch(
            planned_end_iso, f"activities[{idx}].planned_end_iso"
        )
        if planned_end_ep < planned_start_ep:
            raise ManifestValidationError(
                f"activities[{idx}].planned_end_iso must be >= planned_start_iso."
            )

        actual_start_iso = _require_non_empty_str(item, "actual_start_iso")
        actual_end_iso = _require_non_empty_str(item, "actual_end_iso")
        actual_start_ep = _parse_iso_epoch(
            actual_start_iso, f"activities[{idx}].actual_start_iso"
        )
        actual_end_ep = _parse_iso_epoch(
            actual_end_iso, f"activities[{idx}].actual_end_iso"
        )
        if actual_end_ep < actual_start_ep:
            raise ManifestValidationError(
                f"activities[{idx}].actual_end_iso must be >= actual_start_iso."
            )

        expected_behavior = _require_non_empty_str(item, "expected_behavior")
        reviewed_label = _require_non_empty_str(item, "reviewed_label").lower()
        if reviewed_label not in VALID_ACTIVITY_LABELS:
            raise ManifestValidationError(
                f"Invalid reviewed_label {reviewed_label!r} in activities[{idx}]; "
                f"expected one of {sorted(VALID_ACTIVITY_LABELS)}."
            )

        deviations = item.get("deviations")
        operator_notes = item.get("operator_notes")
        if not isinstance(deviations, str):
            raise ManifestValidationError(
                f"activities[{idx}].deviations must be a string (use 'none' if none)."
            )
        if not isinstance(operator_notes, str):
            raise ManifestValidationError(
                f"activities[{idx}].operator_notes must be a string."
            )

        tolerance = _validate_finite_float(
            item.get("tolerance_seconds", 0.0),
            f"activities[{idx}].tolerance_seconds",
        )
        if tolerance < 0.0:
            raise ManifestValidationError(
                f"activities[{idx}].tolerance_seconds must be >= 0."
            )

        expect_suppressed = item.get("expect_suppressed", False)
        if not isinstance(expect_suppressed, bool):
            raise ManifestValidationError(
                f"activities[{idx}].expect_suppressed must be a boolean."
            )

        rule_id = item.get("rule_id")
        source_ip = item.get("source_ip")
        destination_ip = item.get("destination_ip")
        protocol = item.get("protocol")
        if reviewed_label != "observational":
            if not isinstance(rule_id, str) or not rule_id.strip():
                raise ManifestValidationError(
                    f"activities[{idx}] with reviewed_label={reviewed_label!r} requires 'rule_id'."
                )
            if not isinstance(source_ip, str) or not source_ip.strip():
                raise ManifestValidationError(
                    f"activities[{idx}] with reviewed_label={reviewed_label!r} requires 'source_ip'."
                )

        entries.append(
            ActivityLogEntry(
                activity_id=activity_id,
                description=description,
                planned_start_iso=planned_start_iso,
                planned_end_iso=planned_end_iso,
                actual_start_iso=actual_start_iso,
                actual_end_iso=actual_end_iso,
                actual_start_epoch=actual_start_ep,
                actual_end_epoch=actual_end_ep,
                expected_behavior=expected_behavior,
                reviewed_label=reviewed_label,
                deviations=deviations,
                operator_notes=operator_notes,
                rule_id=rule_id.strip() if isinstance(rule_id, str) and rule_id.strip() else None,
                source_ip=source_ip.strip() if isinstance(source_ip, str) and source_ip.strip() else None,
                destination_ip=destination_ip.strip() if isinstance(destination_ip, str) and destination_ip.strip() else None,
                protocol=protocol.strip().upper() if isinstance(protocol, str) and protocol.strip() else None,
                tolerance_seconds=tolerance,
                expect_suppressed=expect_suppressed,
            )
        )

    return ActivityLog(
        schema_version=schema_version,
        session_id=session_id,
        split=split,
        session_type=session_type,
        pcap_path_raw=raw_pcap,
        resolved_pcap_path=resolved_pcap,
        captured_at_iso=captured_at_iso,
        environment_notes=environment_notes,
        clock_offset_seconds=clock_offset,
        timestamp_uncertainty_seconds=uncertainty,
        background_policy=background_policy,
        allowlist_entries=tuple(dict(e) for e in raw_allowlist),
        activities=tuple(entries),
        log_path=path,
    )


def activity_log_to_manifest_dict(
    activity_log: ActivityLog,
    *,
    manifest_dir: Optional[Path] = None,
) -> dict[str, Any]:
    """Convert a validated ``ActivityLog`` into a session manifest dictionary."""
    if manifest_dir is not None:
        try:
            pcap_rel = str(
                activity_log.resolved_pcap_path.relative_to(manifest_dir.resolve())
            )
        except ValueError:
            pcap_rel = str(activity_log.resolved_pcap_path)
    else:
        pcap_rel = str(activity_log.resolved_pcap_path)

    expected_events: list[dict[str, Any]] = []
    for entry in activity_log.activities:
        if entry.reviewed_label == "observational":
            continue
        effective_tolerance = round(
            max(entry.tolerance_seconds, activity_log.timestamp_uncertainty_seconds),
            6,
        )
        ev_dict: dict[str, Any] = {
            "event_id": f"EV-{activity_log.session_id}-{entry.activity_id}",
            "scenario_id": activity_log.session_id,
            "rule_id": entry.rule_id,
            "source_ip": entry.source_ip,
            "window_start": entry.actual_start_epoch,
            "window_end": entry.actual_end_epoch,
            "tolerance_seconds": effective_tolerance,
            "expected_label": entry.reviewed_label,
            "expect_suppressed": entry.expect_suppressed,
        }
        if entry.destination_ip is not None:
            ev_dict["destination_ip"] = entry.destination_ip
        expected_events.append(ev_dict)

    manifest_dict: dict[str, Any] = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "session_id": activity_log.session_id,
        "split": activity_log.split,
        "session_type": activity_log.session_type,
        "pcap_path": pcap_rel.replace("\\", "/"),
        "captured_at_iso": activity_log.captured_at_iso,
        "environment_notes": activity_log.environment_notes,
        "clock_offset_seconds": activity_log.clock_offset_seconds,
        "background_policy": activity_log.background_policy,
        "expected_events": expected_events,
    }
    if activity_log.allowlist_entries:
        manifest_dict["allowlist_entries"] = list(activity_log.allowlist_entries)
    return manifest_dict


def write_manifest_from_activity_log(
    activity_log_path: Union[str, Path],
    manifest_out_path: Union[str, Path],
) -> SessionManifest:
    """Convert a reviewed activity log into a validated session manifest file."""
    log = load_activity_log(activity_log_path)
    out_path = Path(manifest_out_path).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = activity_log_to_manifest_dict(log, manifest_dir=out_path.parent)
    out_path.write_text(
        json.dumps(payload, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    return load_session_manifest(out_path)
