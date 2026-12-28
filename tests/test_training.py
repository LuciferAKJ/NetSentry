"""Unit tests for netsentry.ml.train using synthetic 11-feature datasets."""

from pathlib import Path
import tempfile
import unittest

import joblib
import numpy as np
import pandas as pd
import sklearn

from netsentry.features.feature_extractor import FEATURE_NAMES
from netsentry.ml.dataset_loader import DatasetSplit
from netsentry.ml.train import (
    build_candidate_models,
    load_and_validate_bundle,
    train_and_evaluate_splits,
)


def _synthetic_split(n_per_class: int = 25, seed: int = 42) -> DatasetSplit:
    """Create a synthetic 11-feature DatasetSplit with separable classes."""
    rng = np.random.default_rng(seed)

    # Normal flows: fewer packets, larger packet sizes, longer duration
    n_norm = n_per_class
    norm_dur = rng.uniform(1.0, 5.0, size=n_norm)
    norm_fwd_pkts = rng.integers(2, 6, size=n_norm)
    norm_rev_pkts = rng.integers(2, 6, size=n_norm)
    norm_fwd_bytes = norm_fwd_pkts * rng.integers(100, 300, size=n_norm)
    norm_rev_bytes = norm_rev_pkts * rng.integers(100, 300, size=n_norm)

    # Attack-like synthetic flows: high packet counts, short durations, small packets
    n_atk = n_per_class
    atk_dur = rng.uniform(0.01, 0.2, size=n_atk)
    atk_fwd_pkts = rng.integers(20, 60, size=n_atk)
    atk_rev_pkts = rng.integers(0, 2, size=n_atk)
    atk_fwd_bytes = atk_fwd_pkts * 60
    atk_rev_bytes = atk_rev_pkts * 60

    dur = np.concatenate([norm_dur, atk_dur])
    fwd_pkts = np.concatenate([norm_fwd_pkts, atk_fwd_pkts])
    rev_pkts = np.concatenate([norm_rev_pkts, atk_rev_pkts])
    fwd_bytes = np.concatenate([norm_fwd_bytes, atk_fwd_bytes])
    rev_bytes = np.concatenate([norm_rev_bytes, atk_rev_bytes])
    total_pkts = fwd_pkts + rev_pkts
    total_bytes = fwd_bytes + rev_bytes

    features = pd.DataFrame(
        {
            "total_packets": total_pkts.astype("int64"),
            "total_bytes": total_bytes.astype("int64"),
            "flow_duration": dur.astype("float64"),
            "forward_packets": fwd_pkts.astype("int64"),
            "reverse_packets": rev_pkts.astype("int64"),
            "forward_bytes": fwd_bytes.astype("int64"),
            "reverse_bytes": rev_bytes.astype("int64"),
            "avg_packet_size": (total_bytes / total_pkts).astype("float64"),
            "packets_per_second": (total_pkts / dur).astype("float64"),
            "bytes_per_second": (total_bytes / dur).astype("float64"),
            "protocol_code": np.ones(n_norm + n_atk, dtype="int64"),
        }
    ).loc[:, list(FEATURE_NAMES)]

    labels = pd.Series(
        np.concatenate([np.zeros(n_norm, dtype="int64"), np.ones(n_atk, dtype="int64")])
    )
    return DatasetSplit(features=features, labels=labels)


class _FailingPredictor:
    """Dummy estimator whose predict_proba raises an exception."""

    def predict_proba(self, _x):
        raise RuntimeError("Prediction failed")


class _FixedProbPredictor:
    """Dummy estimator returning caller-supplied probability arrays."""

    def __init__(self, output) -> None:
        self._output = output

    def predict_proba(self, _x):
        return self._output


class TestTrainingPipeline(unittest.TestCase):
    """Tests bounded model training, serialization, and failure handling."""

    def test_candidate_models_are_bounded(self) -> None:
        """All three required models exist with bounded complexity settings."""
        models = build_candidate_models()
        self.assertEqual(
            set(models.keys()),
            {
                "LogisticRegression",
                "RandomForestClassifier",
                "ExtraTreesClassifier",
            },
        )
        self.assertEqual(models["RandomForestClassifier"].n_estimators, 100)
        self.assertEqual(models["RandomForestClassifier"].max_depth, 16)
        self.assertEqual(models["ExtraTreesClassifier"].n_estimators, 100)
        self.assertEqual(models["ExtraTreesClassifier"].max_depth, 16)

    def test_train_evaluate_and_serialize_bundle(self) -> None:
        """End-to-end synthetic training saves and validates the winning bundle."""
        train_split = _synthetic_split(n_per_class=25, seed=1)
        test_split = _synthetic_split(n_per_class=15, seed=2)

        with tempfile.TemporaryDirectory() as tmpdir:
            models_dir = Path(tmpdir) / "models"
            reports_dir = Path(tmpdir) / "reports"
            summary = train_and_evaluate_splits(
                train_split,
                test_split,
                models_dir=models_dir,
                reports_dir=reports_dir,
                val_size=0.2,
                random_state=42,
            )

            bundle_path = Path(summary["bundle_path"])
            self.assertTrue(bundle_path.is_file())
            self.assertTrue(Path(summary["summary_path"]).is_file())
            self.assertIn(
                summary["winner_model"],
                {
                    "LogisticRegression",
                    "RandomForestClassifier",
                    "ExtraTreesClassifier",
                },
            )

            bundle = load_and_validate_bundle(
                bundle_path, sample_features=test_split.features.iloc[:5]
            )
            self.assertEqual(bundle["feature_names"], list(FEATURE_NAMES))
            self.assertEqual(bundle["dataset_name"], "UNSW-NB15")
            self.assertIn("training_metadata", bundle)
            lib_versions = bundle["training_metadata"]["library_versions"]
            self.assertEqual(lib_versions["scikit_learn"], sklearn.__version__)
            self.assertEqual(lib_versions["joblib"], joblib.__version__)
            self.assertEqual(lib_versions["pandas"], pd.__version__)
            self.assertEqual(lib_versions["numpy"], np.__version__)

    def test_invalid_feature_order_and_nan_rejected(self) -> None:
        """Wrong column order or NaN values raise ValueError."""
        train_split = _synthetic_split(n_per_class=10, seed=3)
        test_split = _synthetic_split(n_per_class=5, seed=4)

        reversed_cols = list(reversed(FEATURE_NAMES))
        bad_train = DatasetSplit(
            features=train_split.features.loc[:, reversed_cols],
            labels=train_split.labels,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            with self.assertRaises(ValueError):
                train_and_evaluate_splits(
                    bad_train, test_split, models_dir=tmpdir, reports_dir=tmpdir
                )

            nan_features = train_split.features.copy()
            nan_features.iloc[0, 0] = np.nan
            nan_train = DatasetSplit(features=nan_features, labels=train_split.labels)
            with self.assertRaises(ValueError):
                train_and_evaluate_splits(
                    nan_train, test_split, models_dir=tmpdir, reports_dir=tmpdir
                )

    def test_missing_or_corrupted_bundle_validation(self) -> None:
        """Missing, corrupted, schema-mismatched, or failing bundles raise cleanly."""
        with self.assertRaises(FileNotFoundError):
            load_and_validate_bundle(Path("nonexistent_bundle.joblib"))

        valid_features = _synthetic_split(n_per_class=3, seed=5).features

        with tempfile.TemporaryDirectory() as tmpdir:
            bad_file = Path(tmpdir) / "corrupt.joblib"
            bad_file.write_text("not a joblib file", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_and_validate_bundle(bad_file)

            wrong_schema = Path(tmpdir) / "wrong_schema.joblib"
            joblib.dump(
                {
                    "model": _FailingPredictor(),
                    "feature_names": ["wrong_col"],
                    "protocol_encoding": {"TCP": 1},
                    "model_name": "Bad",
                    "model_version": "1.0.0",
                    "threshold": 0.5,
                    "dataset_name": "UNSW-NB15",
                    "training_metadata": {},
                },
                wrong_schema,
            )
            with self.assertRaises(ValueError):
                load_and_validate_bundle(wrong_schema)

            failing_bundle = Path(tmpdir) / "failing_pred.joblib"
            joblib.dump(
                {
                    "model": _FailingPredictor(),
                    "feature_names": list(FEATURE_NAMES),
                    "protocol_encoding": {"OTHER": 0, "TCP": 1, "UDP": 2, "ICMP": 3},
                    "model_name": "Fail",
                    "model_version": "1.0.0",
                    "threshold": 0.5,
                    "dataset_name": "UNSW-NB15",
                    "training_metadata": {},
                },
                failing_bundle,
            )
            with self.assertRaises(ValueError):
                load_and_validate_bundle(
                    failing_bundle, sample_features=valid_features
                )

    def test_mismatched_feature_label_lengths_raise_value_error(self) -> None:
        """Mismatched feature/label lengths in train or test splits raise ValueError."""
        train_split = _synthetic_split(n_per_class=10, seed=6)
        test_split = _synthetic_split(n_per_class=5, seed=7)

        bad_train = DatasetSplit(
            features=train_split.features,
            labels=train_split.labels.iloc[:-1],
        )
        bad_test = DatasetSplit(
            features=test_split.features,
            labels=test_split.labels.iloc[:-1],
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            with self.assertRaises(ValueError):
                train_and_evaluate_splits(
                    bad_train, test_split, models_dir=tmpdir, reports_dir=tmpdir
                )
            with self.assertRaises(ValueError):
                train_and_evaluate_splits(
                    train_split, bad_test, models_dir=tmpdir, reports_dir=tmpdir
                )

    def test_bundle_rejects_invalid_probability_outputs(self) -> None:
        """load_and_validate_bundle rejects bad shapes, NaN/inf, and out-of-[0,1] probs."""
        valid_features = _synthetic_split(n_per_class=1, seed=8).features  # 2 rows
        bad_outputs = [
            np.array([0.1, 0.9]),  # 1D instead of 2D
            np.array([[0.5, 0.5]]),  # wrong row count (1 != 2)
            np.array([[0.5, np.nan], [0.5, 0.5]]),
            np.array([[0.5, np.inf], [0.5, 0.5]]),
            np.array([[0.5, -0.1], [0.5, 0.5]]),
            np.array([[0.5, 1.2], [0.5, 0.5]]),
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            for idx, bad_out in enumerate(bad_outputs):
                bundle_path = Path(tmpdir) / f"bad_prob_{idx}.joblib"
                joblib.dump(
                    {
                        "model": _FixedProbPredictor(bad_out),
                        "feature_names": list(FEATURE_NAMES),
                        "protocol_encoding": {
                            "OTHER": 0,
                            "TCP": 1,
                            "UDP": 2,
                            "ICMP": 3,
                        },
                        "model_name": "BadProb",
                        "model_version": "1.0.0",
                        "threshold": 0.5,
                        "dataset_name": "UNSW-NB15",
                        "training_metadata": {},
                    },
                    bundle_path,
                )
                with self.subTest(idx=idx):
                    with self.assertRaises(ValueError):
                        load_and_validate_bundle(
                            bundle_path, sample_features=valid_features
                        )

    def test_evaluation_summary_includes_dataset_overlap_audit_and_preserves_fields(self) -> None:
        """stage2_evaluation_summary.json includes dataset_overlap_audit while preserving existing fields."""
        import json

        train_split = _synthetic_split(n_per_class=15, seed=10)
        test_split = _synthetic_split(n_per_class=10, seed=11)
        with tempfile.TemporaryDirectory() as tmpdir:
            summary = train_and_evaluate_splits(
                train_split,
                test_split,
                models_dir=Path(tmpdir) / "models",
                reports_dir=Path(tmpdir) / "reports",
                val_size=0.2,
                random_state=42,
            )
            loaded = json.loads(Path(summary["summary_path"]).read_text(encoding="utf-8"))
            for expected_key in (
                "dataset_name",
                "model_version",
                "winner_model",
                "bundle_path",
                "bundle_size_bytes",
                "training_times_seconds",
                "model_sizes_bytes",
                "selected_thresholds",
                "validation_metrics",
                "test_metrics",
                "plot_paths",
                "limitations",
                "dataset_overlap_audit",
            ):
                self.assertIn(expected_key, loaded)
            self.assertTrue(loaded["dataset_overlap_audit"]["available"])
            self.assertEqual(loaded["dataset_overlap_audit"]["train"]["total_rows"], 30)
            self.assertEqual(loaded["dataset_overlap_audit"]["test"]["total_rows"], 20)


if __name__ == "__main__":
    unittest.main()
