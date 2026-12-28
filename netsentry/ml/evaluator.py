"""Evaluation metrics, threshold selection, and reporting for NetSentry ML."""

from dataclasses import asdict, dataclass
import json
import math
from pathlib import Path
from typing import Any, Optional, Sequence, Union

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.metrics import (
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)


@dataclass(frozen=True)
class ClassificationMetrics:
    """Comprehensive binary classification metrics for a single split."""

    model_name: str
    split_name: str
    threshold: float
    precision_attack: float
    recall_attack: float
    f1_attack: float
    precision_normal: float
    recall_normal: float
    f1_normal: float
    roc_auc: Optional[float]
    pr_auc: Optional[float]
    accuracy_supplementary: float
    tn: int
    fp: int
    fn: int
    tp: int
    support_normal: int
    support_attack: int


def select_optimal_threshold(
    y_true: np.ndarray | Sequence[int],
    y_prob: np.ndarray | Sequence[float],
    candidate_thresholds: Optional[Sequence[float]] = None,
) -> float:
    """Select the classification threshold maximizing attack F1 on validation data.

    Must only be called on validation data—never on the held-out test set.
    """
    y_true_arr = np.asarray(y_true, dtype=int)
    y_prob_arr = np.asarray(y_prob, dtype=float)
    if y_true_arr.shape[0] == 0:
        raise ValueError("Validation labels cannot be empty.")
    if y_true_arr.shape[0] != y_prob_arr.shape[0]:
        raise ValueError("y_true and y_prob must have the same length.")

    thresholds_raw = (
        list(candidate_thresholds)
        if candidate_thresholds is not None
        else [round(0.10 + 0.05 * i, 2) for i in range(17)]
    )
    if not thresholds_raw:
        raise ValueError("candidate_thresholds cannot be empty.")

    thresholds: list[float] = []
    for thresh in thresholds_raw:
        if (
            isinstance(thresh, bool)
            or not isinstance(thresh, (int, float))
            or not math.isfinite(thresh)
            or not (0.0 < float(thresh) < 1.0)
        ):
            raise ValueError(
                f"Candidate threshold must be a finite number in (0, 1), got {thresh!r}."
            )
        thresholds.append(float(thresh))

    best_threshold = 0.50
    best_f1 = -1.0
    for thresh in thresholds:
        preds = (y_prob_arr >= thresh).astype(int)
        score = float(f1_score(y_true_arr, preds, pos_label=1, zero_division=0))
        if score > best_f1 or (
            score == best_f1 and abs(thresh - 0.50) < abs(best_threshold - 0.50)
        ):
            best_f1 = score
            best_threshold = float(thresh)

    return best_threshold


def evaluate_predictions(
    model_name: str,
    split_name: str,
    y_true: np.ndarray | Sequence[int],
    y_prob: np.ndarray | Sequence[float],
    threshold: float = 0.50,
) -> ClassificationMetrics:
    """Compute per-class, confusion-matrix, ROC-AUC, and PR-AUC metrics."""
    y_true_arr = np.asarray(y_true, dtype=int)
    y_prob_arr = np.asarray(y_prob, dtype=float)
    if y_true_arr.shape[0] == 0:
        raise ValueError("y_true cannot be empty.")
    if y_true_arr.shape[0] != y_prob_arr.shape[0]:
        raise ValueError("y_true and y_prob must have the same length.")
    if not (0.0 < threshold < 1.0):
        raise ValueError("threshold must be strictly between 0 and 1.")

    y_pred = (y_prob_arr >= threshold).astype(int)
    cm = confusion_matrix(y_true_arr, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))

    report = classification_report(
        y_true_arr,
        y_pred,
        labels=[0, 1],
        target_names=["normal", "attack"],
        output_dict=True,
        zero_division=0,
    )

    unique_classes = np.unique(y_true_arr)
    roc_auc: Optional[float] = None
    pr_auc: Optional[float] = None
    if len(unique_classes) == 2:
        roc_auc = float(roc_auc_score(y_true_arr, y_prob_arr))
        pr_auc = float(average_precision_score(y_true_arr, y_prob_arr))

    accuracy = float((y_pred == y_true_arr).mean())

    return ClassificationMetrics(
        model_name=model_name,
        split_name=split_name,
        threshold=float(threshold),
        precision_attack=float(
            precision_score(y_true_arr, y_pred, pos_label=1, zero_division=0)
        ),
        recall_attack=float(
            recall_score(y_true_arr, y_pred, pos_label=1, zero_division=0)
        ),
        f1_attack=float(
            f1_score(y_true_arr, y_pred, pos_label=1, zero_division=0)
        ),
        precision_normal=float(report["normal"]["precision"]),
        recall_normal=float(report["normal"]["recall"]),
        f1_normal=float(report["normal"]["f1-score"]),
        roc_auc=roc_auc,
        pr_auc=pr_auc,
        accuracy_supplementary=accuracy,
        tn=tn,
        fp=fp,
        fn=fn,
        tp=tp,
        support_normal=int(report["normal"]["support"]),
        support_attack=int(report["attack"]["support"]),
    )


def save_evaluation_plots(
    model_name: str,
    y_true: np.ndarray | Sequence[int],
    y_prob: np.ndarray | Sequence[float],
    threshold: float,
    output_dir: Union[str, Path],
) -> dict[str, Path]:
    """Save confusion matrix and ROC/PR curve plots as PNG files."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    y_true_arr = np.asarray(y_true, dtype=int)
    y_prob_arr = np.asarray(y_prob, dtype=float)
    y_pred = (y_prob_arr >= threshold).astype(int)
    cm = confusion_matrix(y_true_arr, y_pred, labels=[0, 1])

    safe_name = model_name.lower().replace(" ", "_")
    saved_paths: dict[str, Path] = {}

    # Confusion Matrix plot
    fig, ax = plt.subplots(figsize=(5, 4))
    ax.imshow(cm, interpolation="nearest", cmap="Blues")
    ax.set_title(f"{model_name} Confusion Matrix (th={threshold:.2f})")
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    ax.set_xticklabels(["Normal (0)", "Attack (1)"])
    ax.set_yticklabels(["Normal (0)", "Attack (1)"])
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    for i in range(2):
        for j in range(2):
            ax.text(j, i, str(cm[i, j]), ha="center", va="center", color="black")
    fig.tight_layout()
    cm_path = out_dir / f"{safe_name}_confusion_matrix.png"
    fig.savefig(cm_path, dpi=120)
    plt.close(fig)
    saved_paths["confusion_matrix"] = cm_path

    # ROC & PR Curves (only if both classes are present)
    if len(np.unique(y_true_arr)) == 2:
        fpr, tpr, _ = roc_curve(y_true_arr, y_prob_arr)
        prec, rec, _ = precision_recall_curve(y_true_arr, y_prob_arr)

        fig, axes = plt.subplots(1, 2, figsize=(9, 4))
        axes[0].plot(fpr, tpr, label=f"ROC-AUC={roc_auc_score(y_true_arr, y_prob_arr):.3f}")
        axes[0].plot([0, 1], [0, 1], linestyle="--", color="gray")
        axes[0].set_title(f"{model_name} ROC Curve")
        axes[0].set_xlabel("False Positive Rate")
        axes[0].set_ylabel("True Positive Rate")
        axes[0].legend(loc="lower right")

        axes[1].plot(
            rec,
            prec,
            label=f"PR-AUC={average_precision_score(y_true_arr, y_prob_arr):.3f}",
        )
        axes[1].set_title(f"{model_name} Precision-Recall Curve")
        axes[1].set_xlabel("Recall")
        axes[1].set_ylabel("Precision")
        axes[1].legend(loc="lower left")

        fig.tight_layout()
        curves_path = out_dir / f"{safe_name}_curves.png"
        fig.savefig(curves_path, dpi=120)
        plt.close(fig)
        saved_paths["curves"] = curves_path

    return saved_paths


def save_evaluation_summary(
    results: dict[str, Any],
    output_path: Union[str, Path],
) -> Path:
    """Serialize evaluation metrics and compatibility notes to JSON."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    def _convert(obj: Any) -> Any:
        if isinstance(obj, ClassificationMetrics):
            return asdict(obj)
        if isinstance(obj, Path):
            return str(obj)
        raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")

    path.write_text(json.dumps(results, indent=2, default=_convert), encoding="utf-8")
    return path
