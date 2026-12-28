"""Unit tests for netsentry.ml.dataset_loader."""

import json
from pathlib import Path
import tempfile
import unittest

import numpy as np
import pandas as pd

from netsentry.features.feature_extractor import FEATURE_NAMES, PROTOCOL_ENCODING
from netsentry.ml.dataset_loader import (
    OVERLAP_AUDIT_SCHEMA_VERSION,
    DatasetSplit,
    audit_dataset_overlap,
    extract_binary_labels,
    load_unsw_nb15_dataset,
    load_unsw_nb15_train_test,
    normalize_protocol_series,
    transform_unsw_nb15_features,
)


def _sample_unsw_df() -> pd.DataFrame:
    """Return a small synthetic DataFrame matching UNSW-NB15 columns."""
    return pd.DataFrame(
        {
            "dur": [2.0, 0.0, 4.0, 1.0],
            "proto": ["TCP", "udp", "ICMP", "unas"],
            "spkts": [6, 1, 0, 2],
            "dpkts": [4, 0, 0, 2],
            "sbytes": [600, 120, 0, 200],
            "dbytes": [400, 0, 0, 200],
            "attack_cat": ["Normal", "DoS", "Normal", "Generic"],
            "label": [0, 1, 0, 1],
        }
    )


class TestDatasetLoader(unittest.TestCase):
    """Tests UNSW-NB15 loading, transformation, validation, and split separation."""

    def test_feature_names_order_and_calculations(self) -> None:
        """Transformed features match FEATURE_NAMES order and exact formulas."""
        raw_df = _sample_unsw_df()
        features = transform_unsw_nb15_features(raw_df)

        self.assertEqual(tuple(features.columns), FEATURE_NAMES)
        self.assertEqual(len(features), 4)

        # Row 0: dur=2.0, spkts=6, dpkts=4, sbytes=600, dbytes=400, TCP
        row0 = features.iloc[0]
        self.assertEqual(int(row0["total_packets"]), 10)
        self.assertEqual(int(row0["total_bytes"]), 1000)
        self.assertAlmostEqual(float(row0["flow_duration"]), 2.0)
        self.assertEqual(int(row0["forward_packets"]), 6)
        self.assertEqual(int(row0["reverse_packets"]), 4)
        self.assertEqual(int(row0["forward_bytes"]), 600)
        self.assertEqual(int(row0["reverse_bytes"]), 400)
        self.assertAlmostEqual(float(row0["avg_packet_size"]), 100.0)
        self.assertAlmostEqual(float(row0["packets_per_second"]), 5.0)
        self.assertAlmostEqual(float(row0["bytes_per_second"]), 500.0)
        self.assertEqual(int(row0["protocol_code"]), PROTOCOL_ENCODING["TCP"])

    def test_zero_duration_and_zero_packet_flows(self) -> None:
        """Zero-duration and zero-packet rows produce safe 0.0 rates and averages."""
        features = transform_unsw_nb15_features(_sample_unsw_df())

        # Row 1: dur=0.0, total_packets=1, total_bytes=120
        row1 = features.iloc[1]
        self.assertAlmostEqual(float(row1["avg_packet_size"]), 120.0)
        self.assertEqual(float(row1["packets_per_second"]), 0.0)
        self.assertEqual(float(row1["bytes_per_second"]), 0.0)

        # Row 2: total_packets=0, total_bytes=0
        row2 = features.iloc[2]
        self.assertEqual(float(row2["avg_packet_size"]), 0.0)
        self.assertEqual(float(row2["packets_per_second"]), 0.0)
        self.assertEqual(float(row2["bytes_per_second"]), 0.0)

    def test_protocol_normalization(self) -> None:
        """TCP, UDP, ICMP, and unknown protocols normalize cleanly; blanks fail."""
        series = pd.Series(["TCP", "udp", " Icmp ", "arp", "sctp"])
        codes = normalize_protocol_series(series)
        self.assertEqual(codes.tolist(), [1, 2, 3, 0, 0])

        for bad in (pd.Series([None]), pd.Series(["  "]), pd.Series([123])):
            with self.subTest(bad=bad.tolist()):
                with self.assertRaises(ValueError):
                    normalize_protocol_series(bad)

    def test_original_dataframe_is_not_mutated(self) -> None:
        """Transforming features must not alter the caller's DataFrame."""
        raw_df = _sample_unsw_df()
        raw_df.columns = [f" {col} " for col in raw_df.columns]
        snapshot = raw_df.copy(deep=True)

        _ = transform_unsw_nb15_features(raw_df)
        pd.testing.assert_frame_equal(raw_df, snapshot)

    def test_missing_required_columns_raises_value_error(self) -> None:
        """Missing any required UNSW-NB15 feature column raises ValueError."""
        raw_df = _sample_unsw_df().drop(columns=["sbytes"])
        with self.assertRaises(ValueError):
            transform_unsw_nb15_features(raw_df)

    def test_invalid_numeric_nan_and_infinity_rejected(self) -> None:
        """Invalid numeric values, NaN, infinity, and negatives raise ValueError."""
        for col, bad_val in (
            ("dur", -1.0),
            ("dur", np.nan),
            ("dur", np.inf),
            ("spkts", -2),
            ("spkts", 1.5),
            ("sbytes", "invalid"),
            ("dbytes", True),
        ):
            df = _sample_unsw_df().copy()
            df[col] = df[col].astype(object)
            df.loc[0, col] = bad_val
            with self.subTest(col=col, bad_val=bad_val):
                with self.assertRaises(ValueError):
                    transform_unsw_nb15_features(df)

    def test_invalid_labels_rejected(self) -> None:
        """Non-binary, NaN, string, or boolean labels raise ValueError."""
        for bad_label in (2, -1, 0.5, "attack", np.nan, True):
            df = _sample_unsw_df().copy()
            df["label"] = df["label"].astype(object)
            df.loc[0, "label"] = bad_label
            with self.subTest(bad_label=bad_label):
                with self.assertRaises(ValueError):
                    extract_binary_labels(df)

    def test_missing_file_and_empty_dataset_errors(self) -> None:
        """Missing files raise FileNotFoundError; empty CSVs raise ValueError."""
        with self.assertRaises(FileNotFoundError):
            load_unsw_nb15_dataset(Path("does_not_exist_unsw.csv"))

        with tempfile.TemporaryDirectory() as tmpdir:
            empty_csv = Path(tmpdir) / "empty.csv"
            empty_csv.write_text("", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_unsw_nb15_dataset(empty_csv)

            header_only_csv = Path(tmpdir) / "header_only.csv"
            header_only_csv.write_text(
                "dur,proto,spkts,dpkts,sbytes,dbytes,label\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                load_unsw_nb15_dataset(header_only_csv)

    def test_separate_train_test_loading(self) -> None:
        """Official train and test CSVs load into separate DatasetSplit objects."""
        train_df = _sample_unsw_df()
        test_df = _sample_unsw_df().iloc[:2].copy()

        with tempfile.TemporaryDirectory() as tmpdir:
            train_path = Path(tmpdir) / "train.csv"
            test_path = Path(tmpdir) / "test.csv"
            train_df.to_csv(train_path, index=False)
            test_df.to_csv(test_path, index=False)

            train_split, test_split = load_unsw_nb15_train_test(
                train_path, test_path
            )

        self.assertEqual(len(train_split.features), 4)
        self.assertEqual(len(test_split.features), 2)
        self.assertEqual(tuple(train_split.features.columns), FEATURE_NAMES)
        self.assertEqual(tuple(test_split.features.columns), FEATURE_NAMES)
        self.assertNotIn("label", train_split.features.columns)
        self.assertNotIn("attack_cat", train_split.features.columns)
        self.assertEqual(train_split.labels.tolist(), [0, 1, 0, 1])
        self.assertIsNotNone(train_split.attack_categories)

    def _make_split(self, rows: list[dict[str, object]], labels: list[int], source_name: str | None = None) -> DatasetSplit:
        df = pd.DataFrame(rows).loc[:, list(FEATURE_NAMES)]
        return DatasetSplit(features=df, labels=pd.Series(labels, dtype="int64"), source_name=source_name)

    @staticmethod
    def _row(dur: float = 1.0, spkts: int = 2, sbytes: int = 100, proto: int = 1) -> dict[str, object]:
        return {
            "total_packets": spkts,
            "total_bytes": sbytes,
            "flow_duration": dur,
            "forward_packets": spkts,
            "reverse_packets": 0,
            "forward_bytes": sbytes,
            "reverse_bytes": 0,
            "avg_packet_size": float(sbytes / spkts) if spkts else 0.0,
            "packets_per_second": float(spkts / dur) if dur > 0.0 else 0.0,
            "bytes_per_second": float(sbytes / dur) if dur > 0.0 else 0.0,
            "protocol_code": proto,
        }

    def test_audit_dataset_overlap_duplicates_conflicts_and_shared_categories(self) -> None:
        """Audit counts duplicates, intra-split conflicts, and pure/mixed cross-split overlap."""
        k_match = self._row(dur=1.0, spkts=2, sbytes=100)       # pure match (0 in both; dup in train)
        k_pure_conf = self._row(dur=2.0, spkts=3, sbytes=150)   # pure conflict (0 in train, 1 in test)
        k_mixed = self._row(dur=3.0, spkts=4, sbytes=200)       # mixed/ambiguous (0&1 in train, 1 in test)
        k_tr_conf = self._row(dur=4.0, spkts=5, sbytes=250)     # intra-train conflict only
        k_te_conf = self._row(dur=5.0, spkts=6, sbytes=300)     # intra-test conflict only

        train_split = self._make_split(
            [k_match, k_match, k_pure_conf, k_mixed, k_mixed, k_tr_conf, k_tr_conf],
            [0, 0, 0, 0, 1, 0, 1],
            source_name="train.csv",
        )
        test_split = self._make_split(
            [k_match, k_pure_conf, k_mixed, k_te_conf, k_te_conf],
            [0, 1, 1, 0, 1],
            source_name="test.csv",
        )
        tr_snap = train_split.features.copy(deep=True)
        te_snap = test_split.features.copy(deep=True)

        audit = audit_dataset_overlap(train_split, test_split)
        # Input DataFrames are never mutated
        pd.testing.assert_frame_equal(train_split.features, tr_snap)
        pd.testing.assert_frame_equal(test_split.features, te_snap)

        self.assertTrue(audit["available"])
        self.assertEqual(audit["train"], {
            "total_rows": 7,
            "unique_feature_keys": 4,
            "projected_duplicate_rows": 3,
            "conflicting_label_keys": 2,
            "conflicting_label_rows": 4,
        })
        self.assertEqual(audit["test"], {
            "total_rows": 5,
            "unique_feature_keys": 4,
            "projected_duplicate_rows": 1,
            "conflicting_label_keys": 1,
            "conflicting_label_rows": 2,
        })
        self.assertEqual(audit["cross_split"], {
            "shared_unique_keys": 3,
            "train_rows_in_shared_keys": 5,
            "test_rows_in_shared_keys": 3,
            "pure_matching_label_keys": 1,
            "pure_conflicting_label_keys": 1,
            "mixed_ambiguous_keys": 1,
        })
        self.assertEqual(audit["audit_metadata"]["schema_version"], OVERLAP_AUDIT_SCHEMA_VERSION)
        self.assertEqual(audit["audit_metadata"]["feature_names"], list(FEATURE_NAMES))
        self.assertFalse(audit["audit_metadata"]["rounding_applied"])
        self.assertEqual(audit["audit_metadata"]["train_split_id"], "train.csv")
        self.assertEqual(audit["audit_metadata"]["test_split_id"], "test.csv")

        # JSON serializable round-trip
        encoded = json.dumps(audit)
        self.assertEqual(json.loads(encoded), audit)

    def test_audit_signed_zero_exact_floats_and_column_reordering(self) -> None:
        """Signed zero is canonicalized, near-equal floats stay distinct, and column order is normalized."""
        r_neg_zero = self._row(dur=0.0, spkts=1, sbytes=60)
        r_neg_zero["flow_duration"] = -0.0
        r_pos_zero = self._row(dur=0.0, spkts=1, sbytes=60)
        r_pos_zero["flow_duration"] = 0.0

        r_float_a = self._row(dur=1.0000000001, spkts=2, sbytes=120)
        r_float_b = self._row(dur=1.0000000002, spkts=2, sbytes=120)

        train_split = self._make_split([r_neg_zero, r_float_a], [0, 1])
        # Reverse column order in test_split
        reversed_cols = list(reversed(FEATURE_NAMES))
        test_df_rev = pd.DataFrame([r_pos_zero, r_float_b]).loc[:, reversed_cols]
        test_split = DatasetSplit(features=test_df_rev, labels=pd.Series([0, 1], dtype="int64"))

        audit = audit_dataset_overlap(train_split, test_split)
        self.assertEqual(audit["cross_split"]["shared_unique_keys"], 1)
        self.assertEqual(audit["cross_split"]["pure_matching_label_keys"], 1)
        self.assertEqual(audit["train"]["unique_feature_keys"], 2)
        self.assertEqual(audit["test"]["unique_feature_keys"], 2)


if __name__ == "__main__":
    unittest.main()
