"""Isolated offline ML v2 candidate feasibility experiment (Batch 5C13).

Compares two benign-only anomaly-scoring candidates on the verified local
metadata corpus without touching ML v1, production RuleEngine, or dashboard:

- Candidate A: Robust median/MAD statistical anomaly scorer.
- Candidate B: Conservative per-protocol scikit-learn IsolationForest.

All fitting is strictly restricted to ``calibration`` ``benign_observed``
flows. ``unknown`` flows are excluded from fitting and labelled metrics.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import statistics
from typing import Any, Mapping, Sequence

import numpy as np
from sklearn.ensemble import IsolationForest

from netsentry.capture.metadata_schema import normalize_metadata_event
from netsentry.evaluation.flow_annotations import (
    load_flow_annotation_sidecar,
    resolve_flow_annotations,
)
from netsentry.features.feature_extractor import (
    FEATURE_NAMES,
    extract_ml_flow_features,
)
from netsentry.features.flow_tracker import FlowTracker

EXPERIMENT_SEED = 42
DEFAULT_RECORDINGS_DIR = Path("data/corpus/local/recordings")
DEFAULT_ROBUST_THRESHOLD = 3.5
DEFAULT_ROBUST_Z_CAP = 50.0


@dataclass(frozen=True)
class ExperimentSample:
    """Single verified flow sample for the offline v2 experiment."""

    session_id: str
    flow_index: int
    split: str
    protocol: str
    label: str
    evidence_type: str
    confidence: str
    initiator_ip: str
    responder_ip: str
    responder_port: int
    is_loopback: bool
    features: dict[str, float]


@dataclass(frozen=True)
class DatasetLoadResult:
    """Verified corpus samples, provenance, and exclusion counts."""

    samples: tuple[ExperimentSample, ...]
    session_provenance: tuple[dict[str, Any], ...]
    excluded_counts: dict[str, int]


def _validate_finite_feature_dict(raw: Mapping[str, Any]) -> dict[str, float]:
    """Validate that all 11 canonical features are present and finite."""
    out: dict[str, float] = {}
    for name in FEATURE_NAMES:
        val = raw.get(name)
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise ValueError(f"Feature '{name}' must be numeric, got {val!r}.")
        fval = float(val)
        if not math.isfinite(fval):
            raise ValueError(f"Feature '{name}' must be finite, got {val!r}.")
        out[name] = fval
    return out


def load_verified_corpus_samples(
    recordings_dir: Path | str = DEFAULT_RECORDINGS_DIR,
) -> DatasetLoadResult:
    """Load and verify all annotated corpus flows using canonical 11 IP-byte features."""
    rec_dir = Path(recordings_dir)
    ann_files = sorted(rec_dir.glob("*.annotations.json"))
    if not ann_files:
        raise FileNotFoundError(f"No annotation sidecars found in {rec_dir}.")

    samples: list[ExperimentSample] = []
    provenance: list[dict[str, Any]] = []
    excluded_counts: dict[str, int] = {
        "unannotated_unknown": 0,
        "incomplete_ip_bytes": 0,
        "non_finite_features": 0,
        "unsupported_protocol": 0,
    }

    for ann_path in ann_files:
        sidecar = load_flow_annotation_sidecar(ann_path)
        sid = sidecar.session_id
        jsonl_path = rec_dir / f"{sid}.jsonl"
        meta_path = rec_dir / f"{sid}.meta.json"

        report = resolve_flow_annotations(
            sidecar, jsonl_path, meta_sidecar_path=meta_path
        )
        if not report.verified:
            raise ValueError(
                f"Annotation integrity check failed for {sid}: {report.errors}"
            )

        jsonl_sha = hashlib.sha256(jsonl_path.read_bytes()).hexdigest()
        ann_sha = hashlib.sha256(ann_path.read_bytes()).hexdigest()

        tracker = FlowTracker(
            idle_timeout=sidecar.flow_tracker_config.idle_timeout_seconds,
            max_active_flows=sidecar.flow_tracker_config.max_active_flows,
            max_completed_flows=sidecar.flow_tracker_config.max_active_flows,
        )
        flow_records = []
        with jsonl_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                tracker.process_packet(normalize_metadata_event(json.loads(line)))
                flow_records.extend(tracker.get_completed_flows(clear=True))
        tracker.flush_active_flows()
        flow_records.extend(tracker.get_completed_flows(clear=True))

        ann_by_idx = {a.flow_ref.flow_index: a for a in sidecar.annotations}
        excluded_counts["unannotated_unknown"] += max(
            0, len(flow_records) - len(ann_by_idx)
        )

        session_loaded = 0
        for idx in sorted(ann_by_idx):
            ann = ann_by_idx[idx]
            rec = flow_records[idx]
            proto = rec.protocol
            if proto not in {"TCP", "UDP"}:
                excluded_counts["unsupported_protocol"] += 1
                continue
            try:
                raw_feats = extract_ml_flow_features(rec)
            except ValueError:
                excluded_counts["incomplete_ip_bytes"] += 1
                continue
            try:
                feats = _validate_finite_feature_dict(raw_feats)
            except ValueError:
                excluded_counts["non_finite_features"] += 1
                continue

            is_lb = (
                rec.initiator_ip == "127.0.0.1"
                and rec.responder_ip == "127.0.0.1"
            )
            samples.append(
                ExperimentSample(
                    session_id=sid,
                    flow_index=idx,
                    split=str(sidecar.split),
                    protocol=proto,
                    label=ann.label,
                    evidence_type=ann.evidence_type,
                    confidence=ann.confidence,
                    initiator_ip=rec.initiator_ip,
                    responder_ip=rec.responder_ip,
                    responder_port=int(rec.responder_port or 0),
                    is_loopback=is_lb,
                    features=feats,
                )
            )
            session_loaded += 1

        provenance.append(
            {
                "session_id": sid,
                "split": sidecar.split,
                "jsonl_sha256": jsonl_sha,
                "annotations_sha256": ann_sha,
                "total_reconstructed_flows": len(flow_records),
                "annotated_samples_loaded": session_loaded,
                "unannotated_unknown_excluded": max(
                    0, len(flow_records) - len(ann_by_idx)
                ),
            }
        )

    return DatasetLoadResult(
        samples=tuple(samples),
        session_provenance=tuple(provenance),
        excluded_counts=excluded_counts,
    )


class RobustMedianMadScorer:
    """Candidate A: Per-protocol median/MAD statistical anomaly scorer."""

    def __init__(
        self,
        *,
        threshold: float = DEFAULT_ROBUST_THRESHOLD,
        z_cap: float = DEFAULT_ROBUST_Z_CAP,
    ) -> None:
        if not math.isfinite(threshold) or threshold <= 0.0:
            raise ValueError("threshold must be a finite positive float.")
        if not math.isfinite(z_cap) or z_cap <= 0.0:
            raise ValueError("z_cap must be a finite positive float.")
        self.threshold = float(threshold)
        self.z_cap = float(z_cap)
        self.medians: dict[str, float] = {}
        self.mads: dict[str, float] = {}
        self.zero_mad_features: tuple[str, ...] = ()
        self.n_fit: int = 0

    def fit(self, samples: Sequence[ExperimentSample]) -> "RobustMedianMadScorer":
        if not samples:
            raise ValueError("Cannot fit RobustMedianMadScorer on empty samples.")
        for s in samples:
            if s.split != "calibration" or s.label != "benign_observed":
                raise ValueError(
                    "RobustMedianMadScorer may only fit on calibration benign_observed samples."
                )
            _validate_finite_feature_dict(s.features)

        self.n_fit = len(samples)
        medians: dict[str, float] = {}
        mads: dict[str, float] = {}
        zero_mad: list[str] = []

        for name in FEATURE_NAMES:
            vals = [float(s.features[name]) for s in samples]
            med = float(statistics.median(vals))
            mad = float(statistics.median(abs(v - med) for v in vals))
            medians[name] = med
            mads[name] = mad
            if mad == 0.0:
                zero_mad.append(name)

        self.medians = medians
        self.mads = mads
        self.zero_mad_features = tuple(zero_mad)
        return self

    def score_features(self, features: Mapping[str, Any]) -> float:
        if not self.medians:
            raise RuntimeError("Scorer must be fitted before scoring.")
        clean = _validate_finite_feature_dict(features)
        z_scores: list[float] = []
        for name in FEATURE_NAMES:
            val = clean[name]
            med = self.medians[name]
            mad = self.mads[name]
            if mad > 0.0:
                z = abs(val - med) / (1.4826 * mad)
            elif val == med:
                z = 0.0
            else:
                # Zero-MAD fallback without division-by-zero:
                # scale relative to max(|median|, 1.0) and cap at z_cap.
                z = abs(val - med) / max(abs(med), 1.0)
            z_scores.append(min(z, self.z_cap))
        return float(sum(z_scores) / len(z_scores))


class IsolationForestCandidate:
    """Candidate B: Conservative per-protocol IsolationForest scorer."""

    def __init__(
        self,
        *,
        n_estimators: int = 100,
        contamination: str | float = "auto",
        random_state: int = EXPERIMENT_SEED,
        threshold: float = 0.0,
    ) -> None:
        self.n_estimators = int(n_estimators)
        self.contamination = contamination
        self.random_state = int(random_state)
        self.threshold = float(threshold)
        self.model: IsolationForest | None = None
        self.n_fit: int = 0

    def fit(self, samples: Sequence[ExperimentSample]) -> "IsolationForestCandidate":
        if not samples:
            raise ValueError("Cannot fit IsolationForestCandidate on empty samples.")
        rows: list[list[float]] = []
        for s in samples:
            if s.split != "calibration" or s.label != "benign_observed":
                raise ValueError(
                    "IsolationForestCandidate may only fit on calibration benign_observed samples."
                )
            clean = _validate_finite_feature_dict(s.features)
            rows.append([clean[name] for name in FEATURE_NAMES])

        self.n_fit = len(rows)
        X = np.asarray(rows, dtype="float64")
        model = IsolationForest(
            n_estimators=self.n_estimators,
            max_samples="auto",
            contamination=self.contamination,
            random_state=self.random_state,
            n_jobs=1,
        )
        model.fit(X)
        self.model = model
        return self

    def score_features(self, features: Mapping[str, Any]) -> float:
        if self.model is None:
            raise RuntimeError("IsolationForestCandidate must be fitted before scoring.")
        clean = _validate_finite_feature_dict(features)
        row = np.asarray([[clean[name] for name in FEATURE_NAMES]], dtype="float64")
        # Negate decision_function so higher = more anomalous and > 0.0 = anomaly.
        return float(-self.model.decision_function(row)[0])


def summarize_scores(values: Sequence[float]) -> dict[str, Any]:
    """Compute descriptive distribution summary for a sequence of scores."""
    if not values:
        return {"count": 0}
    s = sorted(float(v) for v in values)
    n = len(s)
    return {
        "count": n,
        "min": round(s[0], 6),
        "p25": round(s[max(0, int(0.25 * (n - 1)))], 6),
        "median": round(float(statistics.median(s)), 6),
        "p75": round(s[min(n - 1, int(0.75 * (n - 1)))], 6),
        "max": round(s[-1], 6),
    }


def compute_auroc(
    benign_scores: Sequence[float], positive_scores: Sequence[float]
) -> float | None:
    """Compute exact threshold-free AUROC via pairwise rank comparisons."""
    if not benign_scores or not positive_scores:
        return None
    wins = 0.0
    total = len(benign_scores) * len(positive_scores)
    for pos in positive_scores:
        for ben in benign_scores:
            if pos > ben:
                wins += 1.0
            elif pos == ben:
                wins += 0.5
    return round(wins / total, 6)


def compute_confusion_matrix(
    benign_scores: Sequence[float],
    positive_scores: Sequence[float],
    threshold: float,
) -> dict[str, int]:
    """Compute TP/FP/TN/FN at a predeclared frozen threshold."""
    tp = sum(1 for v in positive_scores if v >= threshold)
    fn = sum(1 for v in positive_scores if v < threshold)
    fp = sum(1 for v in benign_scores if v >= threshold)
    tn = sum(1 for v in benign_scores if v < threshold)
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn}


def _pearson(xs: Sequence[float], ys: Sequence[float]) -> float | None:
    """Compute Pearson correlation safely, returning None when variance is zero."""
    if len(xs) != len(ys) or len(xs) < 2:
        return None
    mx = sum(xs) / len(xs)
    my = sum(ys) / len(ys)
    dx = [x - mx for x in xs]
    dy = [y - my for y in ys]
    vx = sum(a * a for a in dx)
    vy = sum(b * b for b in dy)
    if vx <= 0.0 or vy <= 0.0:
        return None
    return round(sum(a * b for a, b in zip(dx, dy)) / math.sqrt(vx * vy), 4)


def run_batch_5c13_experiment(
    recordings_dir: Path | str = DEFAULT_RECORDINGS_DIR,
) -> dict[str, Any]:
    """Run the complete offline Batch 5C13 feasibility experiment."""
    loaded = load_verified_corpus_samples(recordings_dir)
    samples = loaded.samples

    cal_tcp = [
        s
        for s in samples
        if s.split == "calibration" and s.protocol == "TCP" and s.label == "benign_observed"
    ]
    cal_udp = [
        s
        for s in samples
        if s.split == "calibration" and s.protocol == "UDP" and s.label == "benign_observed"
    ]
    cal_pos_excluded = [
        s
        for s in samples
        if s.split == "calibration" and s.label == "positive_controlled"
    ]

    eval_tcp_ben = [
        s
        for s in samples
        if s.split == "evaluation" and s.protocol == "TCP" and s.label == "benign_observed"
    ]
    eval_tcp_pos = [
        s
        for s in samples
        if s.split == "evaluation" and s.protocol == "TCP" and s.label == "positive_controlled"
    ]
    eval_udp_ben = [
        s
        for s in samples
        if s.split == "evaluation" and s.protocol == "UDP" and s.label == "benign_observed"
    ]
    eval_udp_pos = [
        s
        for s in samples
        if s.split == "evaluation" and s.protocol == "UDP" and s.label == "positive_controlled"
    ]

    # Fit strictly on calibration benign_observed
    robust_tcp = RobustMedianMadScorer().fit(cal_tcp)
    robust_udp = RobustMedianMadScorer().fit(cal_udp)
    if_tcp = IsolationForestCandidate().fit(cal_tcp)
    if_udp = IsolationForestCandidate().fit(cal_udp)

    def _eval_protocol(
        proto: str,
        ben_samples: Sequence[ExperimentSample],
        pos_samples: Sequence[ExperimentSample],
        robust: RobustMedianMadScorer,
        iforest: IsolationForestCandidate,
    ) -> dict[str, Any]:
        r_ben = [robust.score_features(s.features) for s in ben_samples]
        r_pos = [robust.score_features(s.features) for s in pos_samples]
        i_ben = [iforest.score_features(s.features) for s in ben_samples]
        i_pos = [iforest.score_features(s.features) for s in pos_samples]

        all_eval = list(ben_samples) + list(pos_samples)
        r_all = r_ben + r_pos
        i_all = i_ben + i_pos

        confounds: dict[str, Any] = {}
        for feat in (
            "total_packets",
            "total_bytes",
            "flow_duration",
            "avg_packet_size",
            "packets_per_second",
            "bytes_per_second",
        ):
            fvals = [s.features[feat] for s in all_eval]
            confounds[feat] = {
                "pearson_with_robust": _pearson(fvals, r_all),
                "pearson_with_iforest": _pearson(fvals, i_all),
            }
        lb_vals = [1.0 if s.is_loopback else 0.0 for s in all_eval]
        confounds["is_loopback"] = {
            "pearson_with_robust": _pearson(lb_vals, r_all),
            "pearson_with_iforest": _pearson(lb_vals, i_all),
        }
        confounds["benign_loopback_vs_non_loopback"] = {
            "loopback_robust": summarize_scores(
                [robust.score_features(s.features) for s in ben_samples if s.is_loopback]
            ),
            "non_loopback_robust": summarize_scores(
                [robust.score_features(s.features) for s in ben_samples if not s.is_loopback]
            ),
            "loopback_iforest": summarize_scores(
                [iforest.score_features(s.features) for s in ben_samples if s.is_loopback]
            ),
            "non_loopback_iforest": summarize_scores(
                [iforest.score_features(s.features) for s in ben_samples if not s.is_loopback]
            ),
        }

        return {
            "protocol": proto,
            "calibration_fit_count": robust.n_fit,
            "evaluation_benign_count": len(ben_samples),
            "evaluation_positive_count": len(pos_samples),
            "robust_model": {
                "threshold": robust.threshold,
                "z_cap": robust.z_cap,
                "medians": {k: round(v, 6) for k, v in robust.medians.items()},
                "mads": {k: round(v, 6) for k, v in robust.mads.items()},
                "zero_mad_features": list(robust.zero_mad_features),
                "zero_mad_count": len(robust.zero_mad_features),
                "cal_fit_scores": summarize_scores(
                    [robust.score_features(s.features) for s in (cal_tcp if proto == "TCP" else cal_udp)]
                ),
                "eval_benign_scores": summarize_scores(r_ben),
                "eval_positive_scores": summarize_scores(r_pos),
                "auroc": compute_auroc(r_ben, r_pos),
                "confusion_matrix": (
                    compute_confusion_matrix(r_ben, r_pos, robust.threshold)
                    if pos_samples
                    else {"fp_on_benign": sum(1 for v in r_ben if v >= robust.threshold), "tn_on_benign": sum(1 for v in r_ben if v < robust.threshold)}
                ),
            },
            "isolation_forest_model": {
                "params": {
                    "n_estimators": iforest.n_estimators,
                    "max_samples": "auto",
                    "contamination": iforest.contamination,
                    "random_state": iforest.random_state,
                    "threshold": iforest.threshold,
                },
                "cal_fit_scores": summarize_scores(
                    [iforest.score_features(s.features) for s in (cal_tcp if proto == "TCP" else cal_udp)]
                ),
                "eval_benign_scores": summarize_scores(i_ben),
                "eval_positive_scores": summarize_scores(i_pos),
                "auroc": compute_auroc(i_ben, i_pos),
                "confusion_matrix": (
                    compute_confusion_matrix(i_ben, i_pos, iforest.threshold)
                    if pos_samples
                    else {"fp_on_benign": sum(1 for v in i_ben if v >= iforest.threshold), "tn_on_benign": sum(1 for v in i_ben if v < iforest.threshold)}
                ),
            },
            "confound_analysis": confounds,
        }

    return {
        "feature_schema_version": "canonical_11_ip_bytes_v1",
        "feature_names": list(FEATURE_NAMES),
        "random_seed": EXPERIMENT_SEED,
        "counts": {
            "calibration_tcp_benign": len(cal_tcp),
            "calibration_udp_benign": len(cal_udp),
            "calibration_positive_excluded_from_fit": len(cal_pos_excluded),
            "evaluation_tcp_benign": len(eval_tcp_ben),
            "evaluation_tcp_positive": len(eval_tcp_pos),
            "evaluation_udp_benign": len(eval_udp_ben),
            "evaluation_udp_positive": len(eval_udp_pos),
            "excluded_counts": loaded.excluded_counts,
        },
        "tcp": _eval_protocol("TCP", eval_tcp_ben, eval_tcp_pos, robust_tcp, if_tcp),
        "udp": _eval_protocol("UDP", eval_udp_ben, eval_udp_pos, robust_udp, if_udp),
        "session_provenance": list(loaded.session_provenance),
    }


R2_FEATURE_NAMES: tuple[str, ...] = (
    "log_total_packets",
    "log_total_bytes",
    "log_flow_duration",
    "log_avg_pkt_size",
    "fwd_pkt_ratio",
    "fwd_byte_ratio",
    "log_floored_pps",
)
DEFAULT_DURATION_FLOOR_SECONDS = 0.05
UDP_LOW_PACKET_MAX_PACKETS = 2
DEFAULT_MIN_UDP_MULTI_SAMPLES = 15
DEFAULT_MIN_UDP_MULTI_SESSIONS = 3


@dataclass(frozen=True)
class RegimeScoreOutcome:
    """Result of scoring one flow under R2 + UDP regime gating."""

    regime: str
    abstained: bool
    score: float | None = None
    reason: str | None = None


def extract_r2_features(
    raw_features: Mapping[str, Any],
    *,
    duration_floor_seconds: float = DEFAULT_DURATION_FLOOR_SECONDS,
) -> dict[str, float]:
    """Compute the 7-feature Batch 5C20 R2 representation without mutating inputs.

    Strictly uses numerical flow counters only; excludes IPs, ports, session IDs,
    labels, and diagnostic-only fields.
    """
    if (
        isinstance(duration_floor_seconds, bool)
        or not isinstance(duration_floor_seconds, (int, float))
        or not math.isfinite(float(duration_floor_seconds))
        or float(duration_floor_seconds) <= 0.0
    ):
        raise ValueError("duration_floor_seconds must be a finite positive number.")

    clean = _validate_finite_feature_dict(raw_features)
    for req_non_neg in (
        "total_packets",
        "total_bytes",
        "flow_duration",
        "forward_packets",
        "forward_bytes",
        "avg_packet_size",
    ):
        if clean[req_non_neg] < 0.0:
            raise ValueError(
                f"Feature '{req_non_neg}' must be non-negative, got {clean[req_non_neg]!r}."
            )

    tp = clean["total_packets"]
    tb = clean["total_bytes"]
    dur = clean["flow_duration"]
    fp = clean["forward_packets"]
    fb = clean["forward_bytes"]
    aps = clean["avg_packet_size"]

    if tp == 0.0:
        fwd_pkt_ratio = 0.0
    else:
        fwd_pkt_ratio = max(0.0, min(1.0, fp / tp))

    if tb == 0.0:
        fwd_byte_ratio = 0.0
    else:
        fwd_byte_ratio = max(0.0, min(1.0, fb / tb))

    floored_dur = max(dur, float(duration_floor_seconds))
    floored_pps = tp / floored_dur if tp > 0.0 else 0.0

    return {
        "log_total_packets": math.log1p(tp),
        "log_total_bytes": math.log1p(tb),
        "log_flow_duration": math.log1p(dur),
        "log_avg_pkt_size": math.log1p(aps),
        "fwd_pkt_ratio": fwd_pkt_ratio,
        "fwd_byte_ratio": fwd_byte_ratio,
        "log_floored_pps": math.log1p(floored_pps),
    }


def classify_flow_regime(protocol: str, features: Mapping[str, Any]) -> str:
    """Classify a flow into ``tcp``, ``udp_low_packet``, or ``udp_multi_packet``."""
    proto = str(protocol or "").strip().upper()
    if proto == "TCP":
        return "tcp"
    if proto == "UDP":
        tp = float(features.get("total_packets", 0.0))
        if tp <= UDP_LOW_PACKET_MAX_PACKETS:
            return "udp_low_packet"
        return "udp_multi_packet"
    raise ValueError(f"Unsupported protocol for R2 regime classification: {protocol!r}")


def compute_session_balanced_weights(
    samples: Sequence[ExperimentSample],
    *,
    max_session_share: float = 0.5,
) -> tuple[list[float], dict[str, dict[str, Any]]]:
    """Compute normalized per-sample weights bounded per session.

    Each distinct session receives equal base mass ``1 / n_sessions``, capped by
    ``max_session_share`` when ``n_sessions >= 2``. Returns ``(weights, summary)``
    where ``sum(weights) == 1.0``.
    """
    if not samples:
        raise ValueError("samples cannot be empty.")
    if not (0.0 < max_session_share <= 1.0):
        raise ValueError("max_session_share must be in (0, 1].")

    by_session: dict[str, int] = {}
    for s in samples:
        by_session[s.session_id] = by_session.get(s.session_id, 0) + 1

    n_sess = len(by_session)
    raw_share = 1.0 / n_sess
    capped_share = min(raw_share, float(max_session_share)) if n_sess >= 2 else 1.0
    total_mass = capped_share * n_sess
    session_share = {sid: capped_share / total_mass for sid in by_session}

    weights = [session_share[s.session_id] / by_session[s.session_id] for s in samples]
    n_total = len(samples)
    summary = {
        sid: {
            "flow_count": cnt,
            "unweighted_share": round(cnt / n_total, 6),
            "weighted_share": round(session_share[sid], 6),
        }
        for sid, cnt in sorted(by_session.items())
    }
    return weights, summary


class R2RegimeRobustScorer:
    """Experimental R2 median/MAD scorer with explicit UDP regime gating."""

    def __init__(
        self,
        *,
        protocol: str,
        duration_floor_seconds: float = DEFAULT_DURATION_FLOOR_SECONDS,
        threshold: float = DEFAULT_ROBUST_THRESHOLD,
        z_cap: float = DEFAULT_ROBUST_Z_CAP,
        min_udp_multi_samples: int = DEFAULT_MIN_UDP_MULTI_SAMPLES,
        min_udp_multi_sessions: int = DEFAULT_MIN_UDP_MULTI_SESSIONS,
    ) -> None:
        self.protocol = str(protocol).strip().upper()
        if self.protocol not in {"TCP", "UDP"}:
            raise ValueError("protocol must be 'TCP' or 'UDP'.")
        self.duration_floor_seconds = float(duration_floor_seconds)
        self.threshold = float(threshold)
        self.z_cap = float(z_cap)
        self.min_udp_multi_samples = int(min_udp_multi_samples)
        self.min_udp_multi_sessions = int(min_udp_multi_sessions)

        self.medians: dict[str, float] = {}
        self.mads: dict[str, float] = {}
        self.zero_mad_features: tuple[str, ...] = ()
        self.multi_udp_abstain_reason: str | None = None
        self.n_fit: int = 0
        self.n_fit_sessions: int = 0

    def fit(self, samples: Sequence[ExperimentSample]) -> "R2RegimeRobustScorer":
        for s in samples:
            if s.split != "calibration" or s.label != "benign_observed":
                raise ValueError(
                    "R2RegimeRobustScorer may only fit on calibration benign_observed samples."
                )
            if s.protocol != self.protocol:
                raise ValueError(f"Expected protocol {self.protocol}, got {s.protocol}.")

        if self.protocol == "UDP":
            eligible = [
                s
                for s in samples
                if classify_flow_regime("UDP", s.features) == "udp_multi_packet"
            ]
            distinct_sessions = len({s.session_id for s in eligible})
            self.n_fit = len(eligible)
            self.n_fit_sessions = distinct_sessions
            if (
                len(eligible) < self.min_udp_multi_samples
                or distinct_sessions < self.min_udp_multi_sessions
            ):
                self.multi_udp_abstain_reason = (
                    "insufficient_evidence: udp_multi_packet_calibration_support "
                    f"(samples={len(eligible)}<{self.min_udp_multi_samples}, "
                    f"sessions={distinct_sessions}<{self.min_udp_multi_sessions})"
                )
                return self
        else:
            eligible = list(samples)
            if not eligible:
                raise ValueError("Cannot fit TCP R2RegimeRobustScorer on empty samples.")
            self.n_fit = len(eligible)
            self.n_fit_sessions = len({s.session_id for s in eligible})

        transformed = [
            extract_r2_features(
                s.features, duration_floor_seconds=self.duration_floor_seconds
            )
            for s in eligible
        ]
        medians: dict[str, float] = {}
        mads: dict[str, float] = {}
        zero_mad: list[str] = []
        for name in R2_FEATURE_NAMES:
            vals = [row[name] for row in transformed]
            med = float(statistics.median(vals))
            mad = float(statistics.median(abs(v - med) for v in vals))
            medians[name] = med
            mads[name] = mad
            if mad == 0.0:
                zero_mad.append(name)

        self.medians = medians
        self.mads = mads
        self.zero_mad_features = tuple(zero_mad)
        self.multi_udp_abstain_reason = None
        return self

    def score_features(
        self, protocol: str, raw_features: Mapping[str, Any]
    ) -> RegimeScoreOutcome:
        regime = classify_flow_regime(protocol, raw_features)
        r2 = extract_r2_features(
            raw_features, duration_floor_seconds=self.duration_floor_seconds
        )
        if regime == "udp_low_packet":
            return RegimeScoreOutcome(
                regime=regime,
                abstained=True,
                score=None,
                reason="insufficient_evidence: udp_low_packet_zero_mad_regime",
            )
        if regime == "udp_multi_packet" and self.multi_udp_abstain_reason is not None:
            return RegimeScoreOutcome(
                regime=regime,
                abstained=True,
                score=None,
                reason=self.multi_udp_abstain_reason,
            )
        if not self.medians:
            raise RuntimeError("R2RegimeRobustScorer must be fitted before scoring.")

        z_scores: list[float] = []
        for name in R2_FEATURE_NAMES:
            val = r2[name]
            med = self.medians[name]
            mad = self.mads[name]
            if mad > 0.0:
                z = abs(val - med) / (1.4826 * mad)
            elif val == med:
                z = 0.0
            else:
                z = abs(val - med) / max(abs(med), 1.0)
            z_scores.append(min(z, self.z_cap))
        return RegimeScoreOutcome(
            regime=regime,
            abstained=False,
            score=float(sum(z_scores) / len(z_scores)),
            reason=None,
        )


def run_batch_5c21_calibration_diagnostics(
    recordings_dir: Path | str = DEFAULT_RECORDINGS_DIR,
) -> dict[str, Any]:
    """Run strictly calibration-only diagnostics for R2 and UDP regime gating."""
    loaded = load_verified_corpus_samples(recordings_dir)
    cal_samples = [s for s in loaded.samples if s.split == "calibration"]

    out: dict[str, Any] = {
        "calibration_only": True,
        "r2_feature_names": list(R2_FEATURE_NAMES),
        "duration_floor_seconds": DEFAULT_DURATION_FLOOR_SECONDS,
        "udp_low_packet_max_packets": UDP_LOW_PACKET_MAX_PACKETS,
        "min_udp_multi_samples": DEFAULT_MIN_UDP_MULTI_SAMPLES,
        "min_udp_multi_sessions": DEFAULT_MIN_UDP_MULTI_SESSIONS,
        "excluded_counts": loaded.excluded_counts,
    }

    for proto in ("TCP", "UDP"):
        ben = [s for s in cal_samples if s.protocol == proto and s.label == "benign_observed"]
        pos = [s for s in cal_samples if s.protocol == proto and s.label == "positive_controlled"]

        scorer = R2RegimeRobustScorer(protocol=proto).fit(ben)
        ben_outcomes = [scorer.score_features(proto, s.features) for s in ben]
        pos_outcomes = [scorer.score_features(proto, s.features) for s in pos]

        r2_ben = [extract_r2_features(s.features) for s in ben]
        r2_ranges = {}
        for fn in R2_FEATURE_NAMES:
            vals = sorted(r[fn] for r in r2_ben)
            med = statistics.median(vals)
            mad = statistics.median(abs(v - med) for v in vals)
            r2_ranges[fn] = {
                "min": round(vals[0], 6),
                "median": round(med, 6),
                "max": round(vals[-1], 6),
                "mad": round(mad, 6),
            }

        # Correlations among R2 features on calibration benign
        corr_matrix: dict[str, dict[str, float | None]] = {}
        for f1 in R2_FEATURE_NAMES:
            corr_matrix[f1] = {}
            v1 = [r[f1] for r in r2_ben]
            for f2 in R2_FEATURE_NAMES:
                v2 = [r[f2] for r in r2_ben]
                corr_matrix[f1][f2] = _pearson(v1, v2)

        # Duration-floor sensitivity on calibration benign only
        floor_sensitivity = {}
        for fl in (0.01, 0.05, 0.10):
            pps_vals = sorted(
                extract_r2_features(s.features, duration_floor_seconds=fl)["log_floored_pps"]
                for s in ben
            )
            med = statistics.median(pps_vals)
            mad = statistics.median(abs(v - med) for v in pps_vals)
            floor_sensitivity[str(fl)] = {
                "min": round(pps_vals[0], 6),
                "median": round(med, 6),
                "max": round(pps_vals[-1], 6),
                "mad": round(mad, 6),
            }

        _, weight_summary = compute_session_balanced_weights(ben)
        out[proto.lower()] = {
            "benign_count": len(ben),
            "benign_sessions": len({s.session_id for s in ben}),
            "positive_diag_count": len(pos),
            "positive_diag_sessions": len({s.session_id for s in pos}),
            "fit_count": scorer.n_fit,
            "fit_sessions": scorer.n_fit_sessions,
            "zero_mad_features": list(scorer.zero_mad_features),
            "multi_udp_abstain_reason": scorer.multi_udp_abstain_reason,
            "benign_abstained_count": sum(1 for o in ben_outcomes if o.abstained),
            "positive_diag_abstained_count": sum(1 for o in pos_outcomes if o.abstained),
            "benign_scores": summarize_scores([o.score for o in ben_outcomes if o.score is not None]),
            "positive_diag_scores": summarize_scores([o.score for o in pos_outcomes if o.score is not None]),
            "r2_benign_ranges": r2_ranges,
            "r2_benign_correlations": corr_matrix,
            "duration_floor_sensitivity_log_floored_pps": floor_sensitivity,
            "session_weight_summary": weight_summary,
        }

    return out
