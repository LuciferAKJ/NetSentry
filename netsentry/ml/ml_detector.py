"""Machine-learning flow detector wrapper for NetSentry.

Loads a validated joblib model bundle trained on the canonical 11-feature
schema and evaluates ``FlowRecord`` metadata without accessing packet payloads.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
import importlib.util
import logging
import math
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional, Sequence, Union

from netsentry.detection.alert_manager import AlertSeverity
from netsentry.features.feature_extractor import (
    FEATURE_NAMES,
    extract_ml_flow_features,
)
from netsentry.features.flow_tracker import FlowRecord

if TYPE_CHECKING:
    import pandas as pd

logger = logging.getLogger(__name__)

ML_RULE_ID = "RULE_ML_ANOMALY"
_ML_RUNTIME_MODULES: tuple[str, ...] = ("sklearn", "joblib", "pandas", "numpy")


def is_ml_runtime_available() -> tuple[bool, list[str]]:
    """Return (available, missing_modules) without eagerly importing ML packages."""
    missing = [mod for mod in _ML_RUNTIME_MODULES if importlib.util.find_spec(mod) is None]
    return (len(missing) == 0, missing)


@dataclass(frozen=True)
class MLPredictionResult:
    """Structured result from evaluating one flow with the ML classifier."""

    success: bool
    predicted_label: Optional[int] = None
    is_suspicious: bool = False
    probability: Optional[float] = None
    threshold: Optional[float] = None
    model_name: Optional[str] = None
    model_version: Optional[str] = None
    error: Optional[str] = None
    protocol: Optional[str] = None


class MLDetector:
    """Safe, metadata-only wrapper around a serialized NetSentry ML bundle."""

    def __init__(
        self,
        bundle_path: Optional[Union[str, Path]] = None,
        threshold_override: Optional[float] = None,
        min_flow_packets: int = 1,
        severity: AlertSeverity = AlertSeverity.HIGH,
    ) -> None:
        if (
            threshold_override is not None
            and (
                isinstance(threshold_override, bool)
                or not isinstance(threshold_override, (int, float))
                or not math.isfinite(threshold_override)
                or not (0.0 < float(threshold_override) < 1.0)
            )
        ):
            raise ValueError(
                "threshold_override must be a finite number in (0, 1)."
            )
        if (
            isinstance(min_flow_packets, bool)
            or not isinstance(min_flow_packets, int)
            or min_flow_packets < 1
        ):
            raise ValueError("min_flow_packets must be an integer >= 1.")

        self.bundle_path = Path(bundle_path) if bundle_path is not None else None
        self.threshold_override = (
            float(threshold_override) if threshold_override is not None else None
        )
        self.min_flow_packets = min_flow_packets
        self.severity = severity

        self._bundle: Optional[dict[str, Any]] = None
        self.load_error: Optional[str] = None

        if self.bundle_path is not None:
            self._load_bundle(self.bundle_path)
        else:
            self.load_error = "No ML model bundle path configured."

    @property
    def is_available(self) -> bool:
        """Return True if a validated model bundle is loaded and ready."""
        return self._bundle is not None

    @property
    def threshold(self) -> Optional[float]:
        """Return the active classification threshold."""
        if self.threshold_override is not None:
            return self.threshold_override
        if self._bundle is not None:
            return float(self._bundle["threshold"])
        return None

    @property
    def model_name(self) -> Optional[str]:
        """Return the loaded model's name, or None if unavailable."""
        return str(self._bundle["model_name"]) if self._bundle else None

    @property
    def model_version(self) -> Optional[str]:
        """Return the loaded model's version, or None if unavailable."""
        return str(self._bundle["model_version"]) if self._bundle else None

    def _load_bundle(self, path: Path) -> None:
        """Safely load and validate the joblib bundle without crashing."""
        try:
            from netsentry.ml.train import load_and_validate_bundle

            self._bundle = load_and_validate_bundle(path)
            self.load_error = None
        except ImportError as exc:
            self._bundle = None
            self.load_error = (
                "Optional ML runtime dependencies (scikit-learn/joblib/pandas/numpy) "
                f"are not installed in this distribution ({exc})."
            )
            logger.warning("ML bundle %s unavailable without ML dependencies: %s", path, exc)
        except (FileNotFoundError, ValueError, OSError) as exc:
            self._bundle = None
            self.load_error = str(exc)
            logger.error("Failed to load ML bundle %s: %s", path, exc)

    def _coerce_features_dataframe(
        self, features: Union[pd.DataFrame, dict[str, Any], Sequence[float]]
    ) -> pd.DataFrame:
        """Validate and normalize input into a 1-row canonical 11-feature DataFrame."""
        import pandas as pd

        if isinstance(features, pd.DataFrame):
            if len(features) != 1:
                raise ValueError("Feature DataFrame must contain exactly 1 row.")
            if list(features.columns) != list(FEATURE_NAMES):
                raise ValueError(
                    f"Feature columns must match {list(FEATURE_NAMES)}."
                )
            df = features.copy()
        elif isinstance(features, dict):
            if set(features.keys()) != set(FEATURE_NAMES):
                raise ValueError(
                    f"Feature dictionary keys must match {list(FEATURE_NAMES)}."
                )
            row = [features[name] for name in FEATURE_NAMES]
            df = pd.DataFrame([row], columns=list(FEATURE_NAMES))
        elif isinstance(features, Sequence) and not isinstance(
            features, (str, bytes)
        ):
            if len(features) != len(FEATURE_NAMES):
                raise ValueError(
                    f"Feature sequence must have length {len(FEATURE_NAMES)}."
                )
            df = pd.DataFrame([list(features)], columns=list(FEATURE_NAMES))
        else:
            raise TypeError(
                "features must be a 1-row DataFrame, dict, or 11-element sequence."
            )

        for col in FEATURE_NAMES:
            val = df.iloc[0][col]
            if isinstance(val, bool):
                raise ValueError(f"Feature '{col}' cannot be a boolean.")
            try:
                num = float(val)
            except (TypeError, ValueError) as exc:
                raise ValueError(
                    f"Feature '{col}' must be numeric, got {val!r}."
                ) from exc
            if not math.isfinite(num):
                raise ValueError(f"Feature '{col}' must be finite, got {val!r}.")

        return df

    def predict_features(
        self, features: Union[pd.DataFrame, dict[str, Any], Sequence[float]]
    ) -> MLPredictionResult:
        """Evaluate canonical 11-feature input and return a structured result.

        Never silently treats failed predictions as benign traffic.
        """
        if not self.is_available or self._bundle is None:
            msg = self.load_error or "ML model bundle is not loaded."
            logger.warning("ML prediction skipped: %s", msg)
            return MLPredictionResult(success=False, error=msg)

        try:
            feature_df = self._coerce_features_dataframe(features)
        except (TypeError, ValueError) as exc:
            logger.warning("Invalid ML feature input: %s", exc)
            return MLPredictionResult(
                success=False,
                threshold=self.threshold,
                model_name=self.model_name,
                model_version=self.model_version,
                error=str(exc),
            )

        active_threshold = self.threshold
        assert active_threshold is not None

        try:
            import numpy as np

            probs_raw = self._bundle["model"].predict_proba(feature_df)
            probs_arr = np.asarray(probs_raw, dtype="float64")
            if (
                probs_arr.ndim != 2
                or probs_arr.shape[0] != 1
                or probs_arr.shape[1] < 2
            ):
                raise ValueError("Unexpected predict_proba output shape.")
            prob = float(probs_arr[0, 1])
            if not math.isfinite(prob) or not (0.0 <= prob <= 1.0):
                raise ValueError(f"Invalid predicted probability: {prob!r}")
        except Exception as exc:
            logger.error("ML inference error: %s", exc)
            return MLPredictionResult(
                success=False,
                threshold=active_threshold,
                model_name=self.model_name,
                model_version=self.model_version,
                error=f"{type(exc).__name__}: {exc}",
            )

        predicted_label = 1 if prob >= active_threshold else 0
        return MLPredictionResult(
            success=True,
            predicted_label=predicted_label,
            is_suspicious=(predicted_label == 1),
            probability=prob,
            threshold=active_threshold,
            model_name=self.model_name,
            model_version=self.model_version,
        )

    def predict_flow(self, flow: FlowRecord) -> MLPredictionResult:
        """Extract canonical 11 ML features from ``FlowRecord`` and classify."""
        if not isinstance(flow, FlowRecord):
            msg = "flow must be a FlowRecord instance."
            logger.warning("Invalid ML flow input: %s", msg)
            return MLPredictionResult(
                success=False,
                threshold=self.threshold,
                model_name=self.model_name,
                model_version=self.model_version,
                error=msg,
            )

        raw_proto = str(getattr(flow, "protocol", "") or "").strip().upper()
        norm_proto = raw_proto if raw_proto in {"TCP", "UDP", "ICMP"} else "OTHER"

        try:
            features = extract_ml_flow_features(flow)
        except (TypeError, ValueError) as exc:
            logger.warning("ML feature extraction rejected flow: %s", exc)
            return MLPredictionResult(
                success=False,
                threshold=self.threshold,
                model_name=self.model_name,
                model_version=self.model_version,
                error=str(exc),
                protocol=norm_proto,
            )
        return replace(self.predict_features(features), protocol=norm_proto)
