"""Tests for NetSentry's flow annotation sidecar schema and validator (Batch 4C2)."""

import copy
import hashlib
import json
import math
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from netsentry.capture.metadata_recorder import (
    MetadataJsonlRecorder,
    MetadataRecordingConfig,
)
from netsentry.capture.metadata_schema import METADATA_SCHEMA_VERSION
from netsentry.evaluation.flow_annotations import (
    DEFAULT_UNANNOTATED_POLICY,
    FLOW_ANNOTATIONS_SCHEMA_VERSION,
    FlowAnnotationValidationError,
    load_flow_annotation_sidecar,
    validate_flow_annotation_sidecar,
    verify_annotation_source_integrity,
    write_flow_annotation_sidecar,
)


def _sample_sidecar_dict(sha256: str = "a" * 64) -> dict:
    return {
        "schema_version": FLOW_ANNOTATIONS_SCHEMA_VERSION,
        "session_id": "SESS-TEST-ANN",
        "source_jsonl_sha256": sha256,
        "source_schema_version": METADATA_SCHEMA_VERSION,
        "flow_tracker_config": {
            "idle_timeout_seconds": 60.0,
            "max_active_flows": 10000,
        },
        "created_at_utc": "2026-12-14T15:00:00Z",
        "annotator": "human:analyst-local",
        "default_unannotated_policy": DEFAULT_UNANNOTATED_POLICY,
        "split": "calibration",
        "annotations": [
            {
                "annotation_id": "ANN-0001",
                "flow_ref": {
                    "flow_index": 0,
                    "flow_key": {
                        "endpoint_a_ip": "192.0.2.10",
                        "endpoint_a_port": 54321,
                        "endpoint_b_ip": "198.51.100.20",
                        "endpoint_b_port": 443,
                        "protocol": "TCP",
                        "ip_version": 4,
                    },
                    "initiator_ip": "192.0.2.10",
                    "initiator_port": 54321,
                    "responder_ip": "198.51.100.20",
                    "responder_port": 443,
                    "first_seen": 1700000001.125,
                    "last_seen": 1700000002.450,
                    "total_packets": 18,
                    "total_ip_bytes": 14200,
                },
                "label": "benign_observed",
                "evidence_type": "controlled_activity",
                "evidence_summary": "Controlled local HTTPS transfer during isolated test window.",
                "evidence_window_utc": {
                    "start_iso": "2026-12-14T14:59:59Z",
                    "end_iso": "2026-12-14T15:00:05Z",
                },
                "annotator": "human:analyst-local",
                "confidence": "high",
                "limitations": ["Verified for controlled window only."],
                "exclusion_reason": None,
            }
        ],
    }


def _make_annotation(
    idx: int,
    *,
    label: str,
    evidence_type: str,
    exclusion_reason: str | None = None,
) -> dict:
    ann = copy.deepcopy(_sample_sidecar_dict()["annotations"][0])
    ann["annotation_id"] = f"ANN-{idx:04d}"
    ann["flow_ref"]["flow_index"] = idx
    ann["flow_ref"]["first_seen"] += idx
    ann["flow_ref"]["last_seen"] += idx
    ann["label"] = label
    ann["evidence_type"] = evidence_type
    ann["exclusion_reason"] = exclusion_reason
    return ann


class TestFlowAnnotationSchemaAndValidation(unittest.TestCase):
    """Schema, round-trip, label semantics, and strict rejection tests."""

    def test_valid_sidecar_round_trip_and_all_four_labels(self):
        data = _sample_sidecar_dict()
        data["annotations"] = [
            _make_annotation(0, label="benign_observed", evidence_type="controlled_activity"),
            _make_annotation(1, label="positive_controlled", evidence_type="rule_corroborated"),
            _make_annotation(2, label="unknown", evidence_type="insufficient_evidence"),
            _make_annotation(
                3,
                label="excluded",
                evidence_type="technical_exclusion",
                exclusion_reason="tcp_midstream_no_forward_syn",
            ),
        ]
        sidecar = validate_flow_annotation_sidecar(data)
        self.assertEqual(sidecar.default_unannotated_policy, "unknown")
        self.assertEqual(len(sidecar.annotations), 4)

        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "test.annotations.json"
            write_flow_annotation_sidecar(sidecar, out_path)
            loaded = load_flow_annotation_sidecar(out_path)
            self.assertEqual(loaded, sidecar)

    def test_rejects_missing_required_and_unknown_fields(self):
        for missing in (
            "schema_version",
            "session_id",
            "source_jsonl_sha256",
            "source_schema_version",
            "flow_tracker_config",
            "created_at_utc",
            "annotator",
            "default_unannotated_policy",
            "annotations",
        ):
            bad = _sample_sidecar_dict()
            del bad[missing]
            with self.assertRaises(FlowAnnotationValidationError):
                validate_flow_annotation_sidecar(bad)

        bad_extra = _sample_sidecar_dict()
        bad_extra["payload"] = "secret"
        with self.assertRaises(FlowAnnotationValidationError):
            validate_flow_annotation_sidecar(bad_extra)

        bad_ann_extra = _sample_sidecar_dict()
        bad_ann_extra["annotations"][0]["dns_name"] = "example.com"
        with self.assertRaises(FlowAnnotationValidationError):
            validate_flow_annotation_sidecar(bad_ann_extra)

    def test_rejects_unsupported_versions_and_bad_hashes(self):
        bad_ver = _sample_sidecar_dict()
        bad_ver["schema_version"] = "netsentry.flow_annotations.v99"
        with self.assertRaises(FlowAnnotationValidationError):
            validate_flow_annotation_sidecar(bad_ver)

        bad_src = _sample_sidecar_dict()
        bad_src["source_schema_version"] = "netsentry.metadata.v99"
        with self.assertRaises(FlowAnnotationValidationError):
            validate_flow_annotation_sidecar(bad_src)

        for bad_sha in ("abc", "z" * 64, 123, ""):
            bad = _sample_sidecar_dict()
            bad["source_jsonl_sha256"] = bad_sha
            with self.assertRaises(FlowAnnotationValidationError):
                validate_flow_annotation_sidecar(bad)

    def test_rejects_invalid_timestamps_ips_counts_booleans_and_nan(self):
        # Naive timestamp without TZ
        bad_ts = _sample_sidecar_dict()
        bad_ts["created_at_utc"] = "2026-12-14T15:00:00"
        with self.assertRaises(FlowAnnotationValidationError):
            validate_flow_annotation_sidecar(bad_ts)

        # Window end < start
        bad_win = _sample_sidecar_dict()
        bad_win["annotations"][0]["evidence_window_utc"]["end_iso"] = "2026-12-14T14:00:00Z"
        with self.assertRaises(FlowAnnotationValidationError):
            validate_flow_annotation_sidecar(bad_win)

        # Invalid IP
        bad_ip = _sample_sidecar_dict()
        bad_ip["annotations"][0]["flow_ref"]["flow_key"]["endpoint_a_ip"] = "not-an-ip"
        with self.assertRaises(FlowAnnotationValidationError):
            validate_flow_annotation_sidecar(bad_ip)

        # Negative count
        bad_cnt = _sample_sidecar_dict()
        bad_cnt["annotations"][0]["flow_ref"]["total_packets"] = 0
        with self.assertRaises(FlowAnnotationValidationError):
            validate_flow_annotation_sidecar(bad_cnt)

        # Boolean numeric value
        bad_bool = _sample_sidecar_dict()
        bad_bool["annotations"][0]["flow_ref"]["total_ip_bytes"] = True
        with self.assertRaises(FlowAnnotationValidationError):
            validate_flow_annotation_sidecar(bad_bool)

        # NaN / infinity
        for non_finite in (math.nan, math.inf, -math.inf):
            bad_f = _sample_sidecar_dict()
            bad_f["annotations"][0]["flow_ref"]["first_seen"] = non_finite
            with self.assertRaises(FlowAnnotationValidationError):
                validate_flow_annotation_sidecar(bad_f)

    def test_enforces_label_evidence_and_rule_scoped_negative_protection(self):
        # benign_observed cannot use rule_corroborated (ExpectedEvent negative) or insufficient_evidence
        for bad_ev_type in ("rule_corroborated", "insufficient_evidence", "technical_exclusion"):
            bad = _sample_sidecar_dict()
            bad["annotations"][0]["evidence_type"] = bad_ev_type
            with self.assertRaises(FlowAnnotationValidationError):
                validate_flow_annotation_sidecar(bad)

        # positive_controlled cannot use insufficient_evidence
        bad_pos = _sample_sidecar_dict()
        bad_pos["annotations"][0]["label"] = "positive_controlled"
        bad_pos["annotations"][0]["evidence_type"] = "insufficient_evidence"
        with self.assertRaises(FlowAnnotationValidationError):
            validate_flow_annotation_sidecar(bad_pos)

        # excluded requires exclusion_reason
        bad_excl = _sample_sidecar_dict()
        bad_excl["annotations"][0]["label"] = "excluded"
        bad_excl["annotations"][0]["evidence_type"] = "technical_exclusion"
        bad_excl["annotations"][0]["exclusion_reason"] = None
        with self.assertRaises(FlowAnnotationValidationError):
            validate_flow_annotation_sidecar(bad_excl)

        # default_unannotated_policy must remain unknown
        bad_def = _sample_sidecar_dict()
        bad_def["default_unannotated_policy"] = "benign"
        with self.assertRaises(FlowAnnotationValidationError):
            validate_flow_annotation_sidecar(bad_def)

    def test_rejects_conflicting_duplicate_annotations(self):
        dup = _sample_sidecar_dict()
        second = copy.deepcopy(dup["annotations"][0])
        second["annotation_id"] = "ANN-0002"
        second["label"] = "unknown"
        second["evidence_type"] = "insufficient_evidence"
        dup["annotations"].append(second)
        with self.assertRaises(FlowAnnotationValidationError):
            validate_flow_annotation_sidecar(dup)


class TestFlowAnnotationSourceIntegrity(unittest.TestCase):
    """Bounded-memory source-recording integrity verification tests."""

    def _create_recording(self, out_dir: Path) -> tuple[Path, Path, str]:
        rec = MetadataJsonlRecorder(
            MetadataRecordingConfig(enabled=True, output_dir=out_dir)
        )
        rec.start(session_id="SESS-INT-01")
        rec.record_event(
            {
                "timestamp": 1700000001.0,
                "src_ip": "192.0.2.10",
                "dst_ip": "198.51.100.20",
                "ip_version": 4,
                "protocol": "TCP",
                "src_port": 54321,
                "dst_port": 443,
                "length": 74,
                "ip_length": 60,
                "tcp_flags": "S",
                "icmp_type": None,
                "icmp_code": None,
            }
        )
        st = rec.stop()
        return Path(st["jsonl_path"]), Path(st["sidecar_path"]), st["sha256"]

    def test_source_integrity_passes_and_explicitly_defers_flow_existence(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            jsonl_path, _, sha = self._create_recording(Path(tmpdir))
            sidecar = validate_flow_annotation_sidecar(_sample_sidecar_dict(sha256=sha))
            res = verify_annotation_source_integrity(sidecar, jsonl_path)
            self.assertTrue(res.verified)
            self.assertEqual(res.computed_sha256, sha)
            self.assertEqual(res.actual_line_count, 1)
            self.assertFalse(res.flow_existence_verified)
            self.assertIn("Batch 4C3", res.note)

    def test_source_checksum_schema_missing_and_part_rejections(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            jsonl_path, meta_path, sha = self._create_recording(tmp)

            # Checksum mismatch
            wrong_sc = validate_flow_annotation_sidecar(_sample_sidecar_dict(sha256="b" * 64))
            res_chk = verify_annotation_source_integrity(wrong_sc, jsonl_path)
            self.assertFalse(res_chk.verified)
            self.assertTrue(any("SHA-256 mismatch" in e for e in res_chk.errors))

            # Source schema mismatch in .meta.json
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            meta["schema_version"] = "netsentry.metadata.v99"
            meta_path.write_text(json.dumps(meta), encoding="utf-8")
            good_sc = validate_flow_annotation_sidecar(_sample_sidecar_dict(sha256=sha))
            res_schema = verify_annotation_source_integrity(good_sc, jsonl_path)
            self.assertFalse(res_schema.verified)
            self.assertTrue(any("Source schema mismatch" in e for e in res_schema.errors))

            # .part rejection
            part_path = tmp / "SESS-INT-01.jsonl.part"
            part_path.write_text("{}\n", encoding="utf-8")
            res_part = verify_annotation_source_integrity(good_sc, part_path)
            self.assertFalse(res_part.verified)
            self.assertTrue(any(".jsonl.part" in e for e in res_part.errors))

            # Missing source recording
            jsonl_path.unlink()
            res_miss = verify_annotation_source_integrity(good_sc, jsonl_path)
            self.assertFalse(res_miss.verified)
            self.assertTrue(any("not found" in e for e in res_miss.errors))

    def test_bounded_chunked_reading_used_for_source_hashing(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            jsonl_path, _, sha = self._create_recording(Path(tmpdir))
            sidecar = validate_flow_annotation_sidecar(_sample_sidecar_dict(sha256=sha))
            with patch(
                "netsentry.evaluation.flow_annotations._READ_CHUNK_BYTES", 16
            ):
                res = verify_annotation_source_integrity(sidecar, jsonl_path)
            self.assertTrue(res.verified)
            self.assertEqual(res.computed_sha256, sha)


if __name__ == "__main__":
    unittest.main()
