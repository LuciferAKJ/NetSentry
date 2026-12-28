"""UNSW-NB15 dataset loader and 11-feature transformer for NetSentry.

Converts official UNSW-NB15 training and testing CSV files into NetSentry's
canonical 11-feature schema (``FEATURE_NAMES``) without modifying source files,
merging train/test splits, or fitting any learned preprocessing.

Flow Compatibility Notes (UNSW-NB15 vs. NetSentry Live Capture):
1. Directional counters: UNSW-NB15 ``spkts``/``dpkts`` and ``sbytes``/``dbytes``
   reflect source-to-destination (initiator) vs. destination-to-source
   (responder). NetSentry ``FlowTracker`` assigns ``forward_*`` to whichever
   endpoint sends the first observed packet; mid-stream captures may swap
   direction relative to UNSW-NB15.
2. Byte-count scope: NetSentry measures full captured packet length
   (``len(packet)``, including link-layer headers), whereas UNSW-NB15 Argus/Bro
   byte counts reflect IP/transport-level transaction bytes.
3. Flow duration & rates: Both UNSW-NB15 ``dur`` and NetSentry ``flow_duration``
   are in seconds. Derived features (``avg_packet_size``,
   ``packets_per_second``, ``bytes_per_second``) are recomputed using
   NetSentry's exact zero-packet and zero-duration (``0.0``) rules instead of
   using UNSW-NB15 ``rate``, ``sload``, or ``dload``.
4. Protocol encoding: UNSW-NB15 ``proto`` strings are normalized via
   ``encode_protocol()`` (``TCP=1``, ``UDP=2``, ``ICMP=3``, all other valid
   protocol names ``OTHER=0``). Missing or blank protocol values raise
   ``ValueError``.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Union

import numpy as np
import pandas as pd

from netsentry.features.feature_extractor import (
    FEATURE_NAMES,
    PROTOCOL_ENCODING,
    encode_protocol,
)

REQUIRED_FEATURE_COLUMNS: tuple[str, ...] = (
    "dur",
    "proto",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
)
LABEL_COLUMN = "label"
ATTACK_CATEGORY_COLUMN = "attack_cat"
OVERLAP_AUDIT_SCHEMA_VERSION = "1.0.0"


@dataclass(frozen=True)
class DatasetSplit:
    """Container for a loaded and validated dataset split."""

    features: pd.DataFrame
    labels: pd.Series
    attack_categories: Optional[pd.Series] = None
    source_name: Optional[str] = None


def normalize_protocol_series(proto_series: pd.Series) -> pd.Series:
    """Normalize a UNSW-NB15 ``proto`` Series into NetSentry protocol codes.

    Mapping:
        - ``tcp`` -> 1
        - ``udp`` -> 2
        - ``icmp`` -> 3
        - Any other non-empty protocol string -> 0 (``OTHER``)

    Raises:
        ValueError: If any entry is missing (NaN/None), non-string, or blank.
    """
    if proto_series.isna().any():
        raise ValueError("Protocol column contains missing (NaN/None) values.")

    codes: list[int] = []
    for raw_value in proto_series.tolist():
        if not isinstance(raw_value, str) or not raw_value.strip():
            raise ValueError(
                f"Invalid or empty protocol value encountered: {raw_value!r}"
            )
        codes.append(encode_protocol(raw_value))

    return pd.Series(codes, index=proto_series.index, dtype="int64")


def _parse_non_negative_numeric(
    series: pd.Series, column_name: str, require_integer: bool = False
) -> pd.Series:
    """Validate and convert a Series to finite non-negative numeric values."""
    if series.apply(lambda v: isinstance(v, bool)).any():
        raise ValueError(f"Column '{column_name}' contains boolean values.")

    numeric = pd.to_numeric(series, errors="coerce")
    if numeric.isna().any():
        raise ValueError(
            f"Column '{column_name}' contains missing or non-numeric values."
        )
    if not np.isfinite(numeric.to_numpy(dtype="float64")).all():
        raise ValueError(
            f"Column '{column_name}' contains infinite (inf/-inf) values."
        )
    if (numeric < 0).any():
        raise ValueError(
            f"Column '{column_name}' contains negative values."
        )

    if require_integer:
        if ((numeric % 1) != 0).any():
            raise ValueError(
                f"Column '{column_name}' contains non-integer values."
            )
        return numeric.astype("int64")

    return numeric.astype("float64")


def transform_unsw_nb15_features(raw_df: pd.DataFrame) -> pd.DataFrame:
    """Transform a raw UNSW-NB15 DataFrame into NetSentry's 11-feature schema.

    Does not mutate ``raw_df``. Returns a DataFrame with columns ordered
    strictly according to ``FEATURE_NAMES``.
    """
    if not isinstance(raw_df, pd.DataFrame):
        raise TypeError("raw_df must be a pandas DataFrame.")
    if raw_df.empty:
        raise ValueError("Input dataset is empty.")

    working = raw_df.copy()
    working.columns = [str(col).strip() for col in working.columns]

    missing = [
        col for col in REQUIRED_FEATURE_COLUMNS if col not in working.columns
    ]
    if missing:
        raise ValueError(
            f"Missing required UNSW-NB15 feature column(s): {missing}"
        )

    flow_duration = _parse_non_negative_numeric(
        working["dur"], "dur", require_integer=False
    )
    forward_packets = _parse_non_negative_numeric(
        working["spkts"], "spkts", require_integer=True
    )
    reverse_packets = _parse_non_negative_numeric(
        working["dpkts"], "dpkts", require_integer=True
    )
    forward_bytes = _parse_non_negative_numeric(
        working["sbytes"], "sbytes", require_integer=True
    )
    reverse_bytes = _parse_non_negative_numeric(
        working["dbytes"], "dbytes", require_integer=True
    )
    protocol_code = normalize_protocol_series(working["proto"])

    total_packets = (forward_packets + reverse_packets).astype("int64")
    total_bytes = (forward_bytes + reverse_bytes).astype("int64")

    avg_packet_size = pd.Series(
        np.where(total_packets > 0, total_bytes / total_packets, 0.0),
        index=working.index,
        dtype="float64",
    )
    packets_per_second = pd.Series(
        np.where(flow_duration > 0.0, total_packets / flow_duration, 0.0),
        index=working.index,
        dtype="float64",
    )
    bytes_per_second = pd.Series(
        np.where(flow_duration > 0.0, total_bytes / flow_duration, 0.0),
        index=working.index,
        dtype="float64",
    )

    transformed = pd.DataFrame(
        {
            "total_packets": total_packets,
            "total_bytes": total_bytes,
            "flow_duration": flow_duration,
            "forward_packets": forward_packets,
            "reverse_packets": reverse_packets,
            "forward_bytes": forward_bytes,
            "reverse_bytes": reverse_bytes,
            "avg_packet_size": avg_packet_size,
            "packets_per_second": packets_per_second,
            "bytes_per_second": bytes_per_second,
            "protocol_code": protocol_code,
        },
        index=working.index,
    )
    return transformed.loc[:, list(FEATURE_NAMES)]


def extract_binary_labels(raw_df: pd.DataFrame) -> pd.Series:
    """Extract and validate binary labels (0 = normal, 1 = attack)."""
    if not isinstance(raw_df, pd.DataFrame):
        raise TypeError("raw_df must be a pandas DataFrame.")
    if raw_df.empty:
        raise ValueError("Input dataset is empty.")

    col_map = {str(col).strip(): col for col in raw_df.columns}
    if LABEL_COLUMN not in col_map:
        raise ValueError(f"Missing required target column: '{LABEL_COLUMN}'")

    raw_label = raw_df[col_map[LABEL_COLUMN]]
    if raw_label.apply(lambda v: isinstance(v, bool)).any():
        raise ValueError("Target 'label' column contains boolean values.")

    numeric_label = pd.to_numeric(raw_label, errors="coerce")
    if numeric_label.isna().any():
        raise ValueError("Target 'label' column contains missing or non-numeric values.")
    if not np.isfinite(numeric_label.to_numpy(dtype="float64")).all():
        raise ValueError("Target 'label' column contains infinite values.")
    if not numeric_label.isin([0, 1]).all():
        raise ValueError("Target 'label' column must contain only 0 and 1.")

    return numeric_label.astype("int64")


def load_unsw_nb15_dataset(csv_path: Union[str, Path]) -> DatasetSplit:
    """Load and transform a single UNSW-NB15 CSV file into a ``DatasetSplit``.

    Raises:
        FileNotFoundError: If ``csv_path`` does not exist.
        ValueError: If the CSV is empty, malformed, or fails validation.
    """
    path = Path(csv_path)
    if not path.is_file():
        raise FileNotFoundError(f"Dataset file not found: {path}")

    try:
        raw_df = pd.read_csv(path)
    except pd.errors.EmptyDataError as exc:
        raise ValueError(f"Dataset file is empty: {path}") from exc
    except Exception as exc:
        raise ValueError(f"Failed to parse CSV file {path}: {exc}") from exc

    if raw_df.empty:
        raise ValueError(f"Dataset contains no rows: {path}")

    features = transform_unsw_nb15_features(raw_df)
    labels = extract_binary_labels(raw_df)

    col_map = {str(col).strip(): col for col in raw_df.columns}
    attack_categories: Optional[pd.Series] = None
    if ATTACK_CATEGORY_COLUMN in col_map:
        attack_categories = (
            raw_df[col_map[ATTACK_CATEGORY_COLUMN]]
            .fillna("Unknown")
            .astype(str)
            .str.strip()
        )

    return DatasetSplit(
        features=features,
        labels=labels,
        attack_categories=attack_categories,
        source_name=path.name,
    )


def load_unsw_nb15_train_test(
    train_path: Union[str, Path],
    test_path: Union[str, Path],
) -> tuple[DatasetSplit, DatasetSplit]:
    """Load official UNSW-NB15 training and testing CSV files separately.

    Never merges the splits or fits preprocessing across them.
    """
    train_split = load_unsw_nb15_dataset(train_path)
    test_split = load_unsw_nb15_dataset(test_path)
    return train_split, test_split


def _prepare_audit_frame(split: DatasetSplit, split_role: str) -> pd.DataFrame:
    """Validate a DatasetSplit and return a canonicalized, read-only working DataFrame."""
    if not isinstance(split, DatasetSplit):
        raise TypeError(f"{split_role}_split must be a DatasetSplit instance.")
    features = split.features
    labels = split.labels
    if not isinstance(features, pd.DataFrame) or features.empty:
        raise ValueError(f"{split_role}_split.features must be a non-empty DataFrame.")
    if not isinstance(labels, pd.Series) or len(labels) != len(features):
        raise ValueError(
            f"{split_role}_split.labels must be a Series matching features length."
        )

    missing = [col for col in FEATURE_NAMES if col not in features.columns]
    if missing:
        raise ValueError(
            f"{split_role}_split.features missing canonical column(s): {missing}"
        )

    working = features.loc[:, list(FEATURE_NAMES)].copy()
    for col in FEATURE_NAMES:
        if pd.api.types.is_float_dtype(working[col]):
            arr = working[col].to_numpy(dtype="float64", copy=False)
            if not np.isfinite(arr).all():
                raise ValueError(
                    f"{split_role}_split.features['{col}'] contains NaN or infinite values."
                )
            # Canonicalize IEEE-754 signed zero (-0.0 -> +0.0) without rounding.
            working[col] = np.where(arr == 0.0, 0.0, arr)

    num_labels = pd.to_numeric(labels, errors="coerce")
    if num_labels.isna().any() or not num_labels.isin([0, 1]).all():
        raise ValueError(f"{split_role}_split.labels must contain only 0 and 1.")

    working["_y"] = num_labels.to_numpy(dtype="int64", copy=False)
    return working


def _summarize_split_groups(working: pd.DataFrame) -> tuple[dict[str, int], pd.DataFrame]:
    """Compute per-split duplicate/conflict counts and grouped label stats."""
    grouped = working.groupby(list(FEATURE_NAMES), sort=False)["_y"].agg(
        ["nunique", "size", "sum"]
    )
    total_rows = int(len(working))
    unique_keys = int(len(grouped))
    conflict_mask = grouped["nunique"] > 1
    summary = {
        "total_rows": total_rows,
        "unique_feature_keys": unique_keys,
        "projected_duplicate_rows": int(total_rows - unique_keys),
        "conflicting_label_keys": int(conflict_mask.sum()),
        "conflicting_label_rows": int(grouped.loc[conflict_mask, "size"].sum()),
    }
    return summary, grouped


def audit_dataset_overlap(
    train_split: DatasetSplit,
    test_split: DatasetSplit,
    *,
    train_name: str = "train",
    test_name: str = "test",
) -> dict[str, Any]:
    """Audit 11-feature duplicates, label conflicts, and cross-split overlap.

    Read-only: never mutates input splits, drops rows, or resolves label conflicts.
    """
    train_work = _prepare_audit_frame(train_split, "train")
    test_work = _prepare_audit_frame(test_split, "test")

    train_summary, train_groups = _summarize_split_groups(train_work)
    test_summary, test_groups = _summarize_split_groups(test_work)

    joined = pd.merge(
        train_groups,
        test_groups,
        left_index=True,
        right_index=True,
        how="inner",
        suffixes=("_tr", "_te"),
    )
    shared_keys = int(len(joined))
    if shared_keys > 0:
        tr_only_0 = joined["sum_tr"] == 0
        tr_only_1 = joined["sum_tr"] == joined["size_tr"]
        te_only_0 = joined["sum_te"] == 0
        te_only_1 = joined["sum_te"] == joined["size_te"]

        pure_matching = int(((tr_only_0 & te_only_0) | (tr_only_1 & te_only_1)).sum())
        pure_conflicting = int(
            ((tr_only_0 & te_only_1) | (tr_only_1 & te_only_0)).sum()
        )
        mixed_ambiguous = int(shared_keys - (pure_matching + pure_conflicting))
        train_shared_rows = int(joined["size_tr"].sum())
        test_shared_rows = int(joined["size_te"].sum())
    else:
        pure_matching = 0
        pure_conflicting = 0
        mixed_ambiguous = 0
        train_shared_rows = 0
        test_shared_rows = 0

    return {
        "available": True,
        "train": train_summary,
        "test": test_summary,
        "cross_split": {
            "shared_unique_keys": shared_keys,
            "train_rows_in_shared_keys": train_shared_rows,
            "test_rows_in_shared_keys": test_shared_rows,
            "pure_matching_label_keys": pure_matching,
            "pure_conflicting_label_keys": pure_conflicting,
            "mixed_ambiguous_keys": mixed_ambiguous,
        },
        "audit_metadata": {
            "schema_version": OVERLAP_AUDIT_SCHEMA_VERSION,
            "feature_names": list(FEATURE_NAMES),
            "numeric_normalization_policy": "exact_ieee754_with_signed_zero_canonicalization",
            "rounding_applied": False,
            "grouping_policy": "exact_11_feature_tuple_equality_no_majority_vote",
            "train_split_id": train_split.source_name or train_name,
            "test_split_id": test_split.source_name or test_name,
        },
    }


__all__ = [
    "ATTACK_CATEGORY_COLUMN",
    "DatasetSplit",
    "LABEL_COLUMN",
    "OVERLAP_AUDIT_SCHEMA_VERSION",
    "PROTOCOL_ENCODING",
    "REQUIRED_FEATURE_COLUMNS",
    "audit_dataset_overlap",
    "extract_binary_labels",
    "load_unsw_nb15_dataset",
    "load_unsw_nb15_train_test",
    "normalize_protocol_series",
    "transform_unsw_nb15_features",
]
