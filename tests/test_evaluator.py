"""Unit tests for netsentry.ml.evaluator."""

import json
from pathlib import Path
import tempfile
import unittest

import numpy as np

from netsentry.ml.evaluator import (
    evaluate_predictions,
    save_evaluation_plots,
    save_evaluation_summary,
    select_optimal_threshold,
)


class TestEvaluator(unittest.TestCase):
    """Tests threshold selection, classification metrics, and report exports."""

    def test_select_optimal_threshold_prefers_higher_f1(self) -> None:
        """Selects validation threshold maximizing attack F1 rather than fixed 0.50."""
        y_true = np.array([0, 0, 0, 1, 1, 1])
        y_prob = np.array([0.10, 0.20, 0.25, 0.35, 0.40, 0.45])

        threshold = select_optimal_threshold(y_true, y_prob)
        self.assertNotEqual(threshold, 0.50)
        self.assertAlmostEqual(threshold, 0.35)

    def test_evaluate_predictions_metrics_and_confusion_matrix(self) -> None:
        """Computes per-class metrics, confusion counts, ROC-AUC, and PR-AUC."""
        y_true = np.array([0, 0, 1, 1])
        y_prob = np.array([0.1, 0.6, 0.4, 0.9])

        metrics = evaluate_predictions(
            "TestModel", "validation", y_true, y_prob, threshold=0.50
        )
        self.assertEqual(metrics.tn, 1)
        self.assertEqual(metrics.fp, 1)
        self.assertEqual(metrics.fn, 1)
        self.assertEqual(metrics.tp, 1)
        self.assertAlmostEqual(metrics.precision_attack, 0.5)
        self.assertAlmostEqual(metrics.recall_attack, 0.5)
        self.assertAlmostEqual(metrics.f1_attack, 0.5)
        self.assertAlmostEqual(metrics.precision_normal, 0.5)
        self.assertAlmostEqual(metrics.recall_normal, 0.5)
        self.assertAlmostEqual(metrics.accuracy_supplementary, 0.5)
        self.assertIsNotNone(metrics.roc_auc)
        self.assertIsNotNone(metrics.pr_auc)

    def test_single_class_metrics_and_invalid_inputs(self) -> None:
        """Single-class ground truth sets AUC to None; invalid inputs raise."""
        metrics = evaluate_predictions(
            "TestModel", "val", [0, 0, 0], [0.1, 0.2, 0.3], threshold=0.5
        )
        self.assertIsNone(metrics.roc_auc)
        self.assertIsNone(metrics.pr_auc)

        with self.assertRaises(ValueError):
            select_optimal_threshold([], [])
        with self.assertRaises(ValueError):
            evaluate_predictions("M", "val", [0, 1], [0.1], threshold=0.5)
        with self.assertRaises(ValueError):
            evaluate_predictions("M", "val", [0, 1], [0.1, 0.9], threshold=1.0)

    def test_save_plots_and_summary_json(self) -> None:
        """Plots and JSON summary write cleanly to temporary directories."""
        y_true = np.array([0, 0, 1, 1])
        y_prob = np.array([0.1, 0.2, 0.8, 0.9])
        metrics = evaluate_predictions("DemoModel", "test", y_true, y_prob, 0.5)

        with tempfile.TemporaryDirectory() as tmpdir:
            plots = save_evaluation_plots(
                "DemoModel", y_true, y_prob, 0.5, tmpdir
            )
            self.assertTrue(plots["confusion_matrix"].is_file())
            self.assertTrue(plots["curves"].is_file())

            summary_path = save_evaluation_summary(
                {"test_metrics": {"DemoModel": metrics}},
                Path(tmpdir) / "summary.json",
            )
            loaded = json.loads(summary_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["test_metrics"]["DemoModel"]["tp"], 2)

    def test_select_optimal_threshold_rejects_invalid_candidates(self) -> None:
        """Empty, out-of-range, non-finite, and boolean candidate thresholds fail."""
        y_true = np.array([0, 1])
        y_prob = np.array([0.2, 0.8])

        with self.assertRaises(ValueError):
            select_optimal_threshold(y_true, y_prob, candidate_thresholds=[])

        for bad_thresh in (0.0, 1.0, -0.1, 1.2, float("nan"), float("inf"), True):
            with self.subTest(bad_thresh=bad_thresh):
                with self.assertRaises(ValueError):
                    select_optimal_threshold(
                        y_true,
                        y_prob,
                        candidate_thresholds=[bad_thresh],  # type: ignore[list-item]
                    )


if __name__ == "__main__":
    unittest.main()
