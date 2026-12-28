"""Model training, comparison, and joblib serialization for NetSentry ML.

Trains and compares three bounded scikit-learn classifiers on UNSW-NB15
converted to NetSentry's canonical 11-feature schema, using strict
train/validation/test separation without data leakage or SMOTE.
"""

from dataclasses import asdict
from pathlib import Path
import time
from typing import Any, Optional, Union

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from netsentry.features.feature_extractor import FEATURE_NAMES, PROTOCOL_ENCODING
from netsentry.ml.dataset_loader import (
    DatasetSplit,
    audit_dataset_overlap,
    load_unsw_nb15_train_test,
)
from netsentry.ml.evaluator import (
    ClassificationMetrics,
    evaluate_predictions,
    save_evaluation_plots,
    save_evaluation_summary,
    select_optimal_threshold,
)

MODEL_VERSION = "1.0.0"
DATASET_NAME = "UNSW-NB15"

REQUIRED_BUNDLE_KEYS: tuple[str, ...] = (
    "model",
    "feature_names",
    "protocol_encoding",
    "model_name",
    "model_version",
    "threshold",
    "dataset_name",
    "training_metadata",
)

COMPATIBILITY_LIMITATIONS: tuple[str, ...] = (
    "Directional feature orientation: UNSW-NB15 uses initiator/responder while "
    "NetSentry FlowTracker uses first-observed packet sender.",
    "Byte-count scope: NetSentry measures full frame length (len(packet)) "
    "whereas UNSW-NB15 measures IP/transport-level transaction bytes.",
    "Flow duration scope: Active live flows evaluated mid-connection have "
    "shorter durations than completed UNSW-NB15 flow records.",
    "Reported metrics reflect UNSW-NB15 benchmark performance only and do not "
    "prove real-world NetSentry detection performance.",
)


def build_candidate_models(random_state: int = 42) -> dict[str, Any]:
    """Build bounded candidate models suitable for an 8 GB RAM laptop."""
    return {
        "LogisticRegression": Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "classifier",
                    LogisticRegression(
                        class_weight="balanced",
                        max_iter=1000,
                        random_state=random_state,
                    ),
                ),
            ]
        ),
        "RandomForestClassifier": RandomForestClassifier(
            n_estimators=100,
            max_depth=16,
            min_samples_leaf=5,
            class_weight="balanced",
            n_jobs=-1,
            random_state=random_state,
        ),
        "ExtraTreesClassifier": ExtraTreesClassifier(
            n_estimators=100,
            max_depth=16,
            min_samples_leaf=5,
            class_weight="balanced",
            n_jobs=-1,
            random_state=random_state,
        ),
    }


def _validate_feature_dataframe(features: pd.DataFrame) -> pd.DataFrame:
    """Ensure features is a non-empty DataFrame with exact FEATURE_NAMES order."""
    if not isinstance(features, pd.DataFrame):
        raise TypeError("features must be a pandas DataFrame.")
    if features.empty:
        raise ValueError("features DataFrame cannot be empty.")
    if list(features.columns) != list(FEATURE_NAMES):
        raise ValueError(
            f"Feature columns must match {list(FEATURE_NAMES)}, "
            f"got {list(features.columns)}."
        )
    if not np.isfinite(features.to_numpy(dtype="float64")).all():
        raise ValueError("features contain NaN or infinite values.")
    return features


def train_and_evaluate_splits(
    train_split: DatasetSplit,
    test_split: DatasetSplit,
    models_dir: Union[str, Path] = Path("models"),
    reports_dir: Union[str, Path] = Path("reports"),
    val_size: float = 0.2,
    random_state: int = 42,
) -> dict[str, Any]:
    """Train candidate models on train, tune thresholds on val, evaluate on test."""
    if not (0.05 <= val_size <= 0.5):
        raise ValueError("val_size must be between 0.05 and 0.5.")

    X_train_full = _validate_feature_dataframe(train_split.features)
    y_train_full = train_split.labels
    if len(X_train_full) != len(y_train_full):
        raise ValueError(
            f"Training features ({len(X_train_full)}) and labels "
            f"({len(y_train_full)}) must have the same length."
        )

    X_test = _validate_feature_dataframe(test_split.features)
    y_test = test_split.labels
    if len(X_test) != len(y_test):
        raise ValueError(
            f"Testing features ({len(X_test)}) and labels "
            f"({len(y_test)}) must have the same length."
        )

    X_train, X_val, y_train, y_val = train_test_split(
        X_train_full,
        y_train_full,
        test_size=val_size,
        stratify=y_train_full,
        random_state=random_state,
    )

    candidates = build_candidate_models(random_state=random_state)
    models_path = Path(models_dir)
    reports_path = Path(reports_dir)
    models_path.mkdir(parents=True, exist_ok=True)
    reports_path.mkdir(parents=True, exist_ok=True)

    trained_models: dict[str, Any] = {}
    training_times: dict[str, float] = {}
    selected_thresholds: dict[str, float] = {}
    val_metrics: dict[str, ClassificationMetrics] = {}
    test_metrics: dict[str, ClassificationMetrics] = {}
    model_sizes_bytes: dict[str, int] = {}

    for name, estimator in candidates.items():
        start = time.perf_counter()
        estimator.fit(X_train, y_train)
        elapsed = time.perf_counter() - start

        val_probs = estimator.predict_proba(X_val)[:, 1]
        threshold = select_optimal_threshold(y_val, val_probs)
        val_result = evaluate_predictions(
            model_name=name,
            split_name="validation",
            y_true=y_val,
            y_prob=val_probs,
            threshold=threshold,
        )

        # Measure serialized size cleanly
        tmp_model_path = models_path / f".tmp_{name.lower()}.joblib"
        joblib.dump(estimator, tmp_model_path, compress=3)
        model_sizes_bytes[name] = tmp_model_path.stat().st_size
        tmp_model_path.unlink(missing_ok=True)

        trained_models[name] = estimator
        training_times[name] = round(elapsed, 4)
        selected_thresholds[name] = threshold
        val_metrics[name] = val_result

    # Select winning model strictly using validation metrics
    winner_name = max(
        val_metrics,
        key=lambda m: (
            val_metrics[m].f1_attack,
            val_metrics[m].pr_auc if val_metrics[m].pr_auc is not None else -1.0,
            val_metrics[m].roc_auc if val_metrics[m].roc_auc is not None else -1.0,
        ),
    )

    # Final evaluation on untouched official test split
    for name, estimator in trained_models.items():
        test_probs = estimator.predict_proba(X_test)[:, 1]
        test_metrics[name] = evaluate_predictions(
            model_name=name,
            split_name="official_test",
            y_true=y_test,
            y_prob=test_probs,
            threshold=selected_thresholds[name],
        )

    winner_bundle_path = models_path / "netsentry_ml_v1.joblib"
    winner_bundle = {
        "model": trained_models[winner_name],
        "feature_names": list(FEATURE_NAMES),
        "protocol_encoding": dict(PROTOCOL_ENCODING),
        "model_name": winner_name,
        "model_version": MODEL_VERSION,
        "threshold": selected_thresholds[winner_name],
        "dataset_name": DATASET_NAME,
        "training_metadata": {
            "train_samples": int(len(X_train)),
            "validation_samples": int(len(X_val)),
            "test_samples": int(len(X_test)),
            "training_time_seconds": training_times[winner_name],
            "model_size_bytes": model_sizes_bytes[winner_name],
            "validation_metrics": asdict(val_metrics[winner_name]),
            "library_versions": {
                "scikit_learn": sklearn.__version__,
                "joblib": joblib.__version__,
                "pandas": pd.__version__,
                "numpy": np.__version__,
            },
            "limitations": list(COMPATIBILITY_LIMITATIONS),
        },
    }
    joblib.dump(winner_bundle, winner_bundle_path, compress=3)
    winner_bundle_size = winner_bundle_path.stat().st_size

    winner_test_probs = trained_models[winner_name].predict_proba(X_test)[:, 1]
    plot_paths = save_evaluation_plots(
        model_name=winner_name,
        y_true=y_test,
        y_prob=winner_test_probs,
        threshold=selected_thresholds[winner_name],
        output_dir=reports_path,
    )

    try:
        dataset_overlap_audit: dict[str, Any] = audit_dataset_overlap(
            train_split, test_split
        )
    except Exception as exc:
        dataset_overlap_audit = {
            "available": False,
            "error": str(exc),
        }

    summary = {
        "dataset_name": DATASET_NAME,
        "model_version": MODEL_VERSION,
        "winner_model": winner_name,
        "bundle_path": str(winner_bundle_path),
        "bundle_size_bytes": winner_bundle_size,
        "training_times_seconds": training_times,
        "model_sizes_bytes": model_sizes_bytes,
        "selected_thresholds": selected_thresholds,
        "validation_metrics": val_metrics,
        "test_metrics": test_metrics,
        "plot_paths": {k: str(v) for k, v in plot_paths.items()},
        "limitations": list(COMPATIBILITY_LIMITATIONS),
        "dataset_overlap_audit": dataset_overlap_audit,
    }
    summary_path = save_evaluation_summary(
        summary, reports_path / "stage2_evaluation_summary.json"
    )
    summary["summary_path"] = str(summary_path)
    return summary


def load_and_validate_bundle(
    bundle_path: Union[str, Path],
    sample_features: Optional[pd.DataFrame] = None,
) -> dict[str, Any]:
    """Load a serialized joblib model bundle and validate its schema and inference."""
    path = Path(bundle_path)
    if not path.is_file():
        raise FileNotFoundError(f"Model bundle not found: {path}")

    try:
        bundle = joblib.load(path)
    except Exception as exc:
        raise ValueError(f"Failed to load model bundle {path}: {exc}") from exc

    if not isinstance(bundle, dict):
        raise ValueError("Model bundle must be a dictionary.")

    missing = [k for k in REQUIRED_BUNDLE_KEYS if k not in bundle]
    if missing:
        raise ValueError(f"Model bundle missing required key(s): {missing}")

    if list(bundle["feature_names"]) != list(FEATURE_NAMES):
        raise ValueError(
            "Model bundle feature_names do not match canonical FEATURE_NAMES."
        )
    if dict(bundle["protocol_encoding"]) != dict(PROTOCOL_ENCODING):
        raise ValueError(
            "Model bundle protocol_encoding does not match PROTOCOL_ENCODING."
        )

    threshold = bundle["threshold"]
    if (
        isinstance(threshold, bool)
        or not isinstance(threshold, (int, float))
        or not (0.0 < float(threshold) < 1.0)
    ):
        raise ValueError("Model bundle threshold must be between 0 and 1.")

    if sample_features is not None:
        validated = _validate_feature_dataframe(sample_features)
        try:
            probs_raw = bundle["model"].predict_proba(validated)
        except Exception as exc:
            raise ValueError(f"Sample prediction failed: {exc}") from exc

        probs_arr = np.asarray(probs_raw, dtype="float64")
        if (
            probs_arr.ndim != 2
            or probs_arr.shape[0] != len(validated)
            or probs_arr.shape[1] < 2
        ):
            raise ValueError("Unexpected prediction output shape.")

        probs = probs_arr[:, 1]
        if (
            not np.isfinite(probs).all()
            or (probs < 0.0).any()
            or (probs > 1.0).any()
        ):
            raise ValueError(
                "Predicted probabilities must be finite and within [0, 1]."
            )

    return bundle


def main() -> None:
    """Run Stage 2 training and evaluation using official UNSW-NB15 CSV files."""
    train_csv = Path("data/raw/UNSW_NB15_training-set.csv")
    test_csv = Path("data/raw/UNSW_NB15_testing-set.csv")

    print("NetSentry ML Training & Evaluation (Stage 2)")
    try:
        train_split, test_split = load_unsw_nb15_train_test(train_csv, test_csv)
    except (FileNotFoundError, ValueError) as exc:
        print(f"Cannot start training: {exc}")
        print(
            "Place UNSW_NB15_training-set.csv and UNSW_NB15_testing-set.csv "
            "in data/raw/ before running this script."
        )
        return

    summary = train_and_evaluate_splits(train_split, test_split)
    bundle = load_and_validate_bundle(
        summary["bundle_path"], sample_features=test_split.features.iloc[:5]
    )
    print(f"Winning model: {bundle['model_name']} (v{bundle['model_version']})")
    print(f"Saved bundle : {summary['bundle_path']}")
    print(f"Summary JSON : {summary['summary_path']}")


if __name__ == "__main__":
    main()
