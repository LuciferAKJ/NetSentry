"""Tests for deterministic flow-identity mapping and annotation integrity (Batch 4C3)."""

import copy
import json
from pathlib import Path
import tempfile
import tracemalloc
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
    FlowAnnotationSidecar,
    inspect_recording_flows,
    reconstruct_flows_from_jsonl,
    resolve_flow_annotations,
    validate_flow_annotation_sidecar,
)

BASE_TS = 1700000000.0


def _ev(
    ts: float,
    *,
    src_ip: str = "192.0.2.10",
    dst_ip: str = "198.51.100.20",
    ip_version: int = 4,
    protocol: str = "TCP",
    src_port: int | None = 54321,
    dst_port: int | None = 443,
    length: int = 74,
    ip_length: int = 60,
    tcp_flags: str | None = "S",
    icmp_type: int | None = None,
    icmp_code: int | None = None,
) -> dict:
    return {
        "timestamp": ts,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "ip_version": ip_version,
        "protocol": protocol,
        "src_port": src_port,
        "dst_port": dst_port,
        "length": length,
        "ip_length": ip_length,
        "tcp_flags": tcp_flags,
        "icmp_type": icmp_type,
        "icmp_code": icmp_code,
    }


def _record(out_dir: Path, session_id: str, events: list[dict]) -> tuple[Path, Path, str]:
    rec = MetadataJsonlRecorder(
        MetadataRecordingConfig(enabled=True, output_dir=out_dir)
    )
    rec.start(session_id=session_id)
    for ev in events:
        rec.record_event(ev)
    st = rec.stop()
    assert st["state"] == "completed", st
    return Path(st["jsonl_path"]), Path(st["sidecar_path"]), st["sha256"]


def _build_sidecar(
    session_id: str,
    sha256: str,
    flows,
    *,
    idle_timeout: float = 60.0,
    max_active: int = 10_000,
) -> FlowAnnotationSidecar:
    anns = []
    for idx, rf in enumerate(flows):
        anns.append(
            {
                "annotation_id": f"ANN-{idx:04d}",
                "flow_ref": rf.flow_ref.to_dict(),
                "label": "benign_observed",
                "evidence_type": "controlled_activity",
                "evidence_summary": "Controlled synthetic flow.",
                "evidence_window_utc": {
                    "start_iso": "2023-11-14T22:13:00Z",
                    "end_iso": "2023-11-14T22:20:00Z",
                },
                "annotator": "human:test",
                "confidence": "high",
                "limitations": [],
                "exclusion_reason": None,
            }
        )
    return validate_flow_annotation_sidecar(
        {
            "schema_version": FLOW_ANNOTATIONS_SCHEMA_VERSION,
            "session_id": session_id,
            "source_jsonl_sha256": sha256,
            "source_schema_version": METADATA_SCHEMA_VERSION,
            "flow_tracker_config": {
                "idle_timeout_seconds": idle_timeout,
                "max_active_flows": max_active,
            },
            "created_at_utc": "2026-12-14T15:00:00Z",
            "annotator": "human:test",
            "default_unannotated_policy": DEFAULT_UNANNOTATED_POLICY,
            "split": "calibration",
            "annotations": anns,
        }
    )


class TestFlowIdentityMapping(unittest.TestCase):
    """Deterministic flow identity reconstruction and annotation resolution tests."""

    def test_valid_tcp_udp_ipv4_ipv6_references(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            events = [
                # 0: IPv4 TCP
                _ev(BASE_TS, protocol="TCP", tcp_flags="S"),
                _ev(BASE_TS + 0.1, src_ip="198.51.100.20", dst_ip="192.0.2.10", src_port=443, dst_port=54321, tcp_flags="SA"),
                # 1: IPv4 UDP
                _ev(BASE_TS + 1.0, protocol="UDP", src_port=50001, dst_port=53, tcp_flags=None),
                # 2: IPv6 TCP
                _ev(BASE_TS + 2.0, src_ip="2001:db8::1", dst_ip="2001:db8::2", ip_version=6, protocol="TCP", src_port=51000, dst_port=443, tcp_flags="S"),
                # 3: IPv6 UDP
                _ev(BASE_TS + 3.0, src_ip="2001:db8::1", dst_ip="2001:db8::2", ip_version=6, protocol="UDP", src_port=51001, dst_port=5353, tcp_flags=None),
            ]
            jsonl_path, _, sha = _record(Path(tmpdir), "SESS-MULTI", events)
            flows = reconstruct_flows_from_jsonl(jsonl_path)
            self.assertEqual(len(flows), 4)
            self.assertTrue(all(not f.identity_ambiguous for f in flows))
            self.assertTrue(all(f.finalization_reason == "eof_flush" for f in flows))

            sidecar = _build_sidecar("SESS-MULTI", sha, flows)
            report = resolve_flow_annotations(sidecar, jsonl_path)
            self.assertTrue(report.verified)
            self.assertEqual(report.status, "valid")
            self.assertEqual([r.status for r in report.results], ["valid"] * 4)

    def test_icmp_and_other_always_rejected_as_unsupported_identity(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            events = [
                # 0: IPv4 ICMP Echo pair (8,0) + (0,0)
                _ev(BASE_TS, src_ip="192.0.2.10", dst_ip="198.51.100.30", protocol="ICMP", src_port=None, dst_port=None, tcp_flags=None, icmp_type=8, icmp_code=0),
                _ev(BASE_TS + 0.1, src_ip="198.51.100.30", dst_ip="192.0.2.10", protocol="ICMP", src_port=None, dst_port=None, tcp_flags=None, icmp_type=0, icmp_code=0),
                # 1: IPv4 ICMP same-type (3,3)
                _ev(BASE_TS + 1.0, src_ip="192.0.2.10", dst_ip="198.51.100.31", protocol="ICMP", src_port=None, dst_port=None, tcp_flags=None, icmp_type=3, icmp_code=3),
                # 2: IPv6 ICMPv6 Echo pair (128,0) + (129,0)
                _ev(BASE_TS + 2.0, src_ip="2001:db8::1", dst_ip="2001:db8::2", ip_version=6, protocol="ICMP", src_port=None, dst_port=None, tcp_flags=None, icmp_type=128, icmp_code=0),
                _ev(BASE_TS + 2.1, src_ip="2001:db8::2", dst_ip="2001:db8::1", ip_version=6, protocol="ICMP", src_port=None, dst_port=None, tcp_flags=None, icmp_type=129, icmp_code=0),
                # 3: IPv4 OTHER
                _ev(BASE_TS + 3.0, src_ip="192.0.2.10", dst_ip="198.51.100.32", protocol="OTHER", src_port=None, dst_port=None, tcp_flags=None),
            ]
            jsonl_path, _, sha = _record(Path(tmpdir), "SESS-UNSUP", events)
            flows = reconstruct_flows_from_jsonl(jsonl_path)
            self.assertEqual(len(flows), 4)
            self.assertTrue(all(f.identity_ambiguous for f in flows))

            # Even with exact matching flow_index, every ICMP and OTHER reference must be unsupported_identity
            sidecar = _build_sidecar("SESS-UNSUP", sha, flows)
            report = resolve_flow_annotations(sidecar, jsonl_path)
            self.assertFalse(report.verified)
            self.assertEqual([r.status for r in report.results], ["unsupported_identity"] * 4)
            self.assertTrue(all(r.reason and "only TCP and UDP" in r.reason for r in report.results))

    def test_reused_five_tuple_idle_expiry_and_determinism(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            events = [
                # First UDP/53 flow -> idle expires after 60s
                _ev(BASE_TS, protocol="UDP", src_port=55555, dst_port=53, tcp_flags=None),
                # Second UDP/53 flow with identical 5-tuple at +70s -> EOF flushed
                _ev(BASE_TS + 70.0, protocol="UDP", src_port=55555, dst_port=53, tcp_flags=None),
                _ev(BASE_TS + 70.5, protocol="UDP", src_port=55555, dst_port=53, tcp_flags=None),
            ]
            jsonl_a, _, sha_a = _record(tmp, "SESS-REUSE-A", events)
            jsonl_b, _, _ = _record(tmp, "SESS-REUSE-B", events)

            flows_a = reconstruct_flows_from_jsonl(jsonl_a)
            flows_b = reconstruct_flows_from_jsonl(jsonl_b)
            self.assertEqual(flows_a, flows_b)
            self.assertEqual(len(flows_a), 2)
            self.assertEqual(flows_a[0].finalization_reason, "idle_or_eviction")
            self.assertEqual(flows_a[1].finalization_reason, "eof_flush")
            self.assertEqual(flows_a[0].flow_ref.flow_key, flows_a[1].flow_ref.flow_key)
            self.assertNotEqual(flows_a[0].flow_ref.first_seen, flows_a[1].flow_ref.first_seen)

            sidecar = _build_sidecar("SESS-REUSE-A", sha_a, flows_a)
            report = resolve_flow_annotations(sidecar, jsonl_a)
            self.assertTrue(report.verified)

    def test_rejects_mismatches_direction_counts_timestamps_and_config(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            events = [
                _ev(BASE_TS, protocol="TCP", tcp_flags="S"),
                _ev(BASE_TS + 70.0, protocol="UDP", src_port=55555, dst_port=53, tcp_flags=None),
            ]
            jsonl_path, _, sha = _record(tmp, "SESS-MISMATCH", events)
            flows = reconstruct_flows_from_jsonl(jsonl_path)

            # 1. Wrong session_id -> source_mismatch
            wrong_sid = _build_sidecar("SESS-WRONG", sha, flows)
            self.assertEqual(resolve_flow_annotations(wrong_sid, jsonl_path).status, "source_mismatch")

            # 2. Wrong sha256 -> source_mismatch
            wrong_sha = _build_sidecar("SESS-MISMATCH", "f" * 64, flows)
            self.assertEqual(resolve_flow_annotations(wrong_sha, jsonl_path).status, "source_mismatch")

            # 3. Changed FlowTracker idle_timeout (120s instead of 60s) -> flow_index/boundaries mismatch
            wrong_cfg = _build_sidecar("SESS-MISMATCH", sha, flows, idle_timeout=120.0)
            # With idle_timeout=120s, both flows are EOF flushed in the same order here;
            # use a reused 5-tuple to prove idle_timeout change merges them into 1 flow!
            reused_events = [
                _ev(BASE_TS, protocol="UDP", src_port=55555, dst_port=53, tcp_flags=None),
                _ev(BASE_TS + 70.0, protocol="UDP", src_port=55555, dst_port=53, tcp_flags=None),
            ]
            jsonl_r, _, sha_r = _record(tmp, "SESS-CFG", reused_events)
            flows_60 = reconstruct_flows_from_jsonl(jsonl_r, idle_timeout_seconds=60.0)
            self.assertEqual(len(flows_60), 2)
            sc_120 = _build_sidecar("SESS-CFG", sha_r, flows_60, idle_timeout=120.0)
            rep_cfg = resolve_flow_annotations(sc_120, jsonl_r)
            self.assertFalse(rep_cfg.verified)
            self.assertEqual(rep_cfg.results[0].status, "not_found")

            # 4. Reversed initiator/responder direction -> not_found
            d = _build_sidecar("SESS-MISMATCH", sha, flows).to_dict()
            ann0 = d["annotations"][0]
            ann0["flow_ref"]["initiator_ip"], ann0["flow_ref"]["responder_ip"] = (
                ann0["flow_ref"]["responder_ip"],
                ann0["flow_ref"]["initiator_ip"],
            )
            ann0["flow_ref"]["initiator_port"], ann0["flow_ref"]["responder_port"] = (
                ann0["flow_ref"]["responder_port"],
                ann0["flow_ref"]["initiator_port"],
            )
            rep_dir = resolve_flow_annotations(validate_flow_annotation_sidecar(d), jsonl_path)
            self.assertFalse(rep_dir.verified)
            self.assertEqual(rep_dir.results[0].status, "not_found")

            # 5. Timestamp, packet-count, and byte-count mismatches -> not_found
            for mut_field, mut_val in (("first_seen", BASE_TS - 0.5), ("last_seen", BASE_TS + 0.5), ("total_packets", 99), ("total_ip_bytes", 9999)):
                dm = _build_sidecar("SESS-MISMATCH", sha, flows).to_dict()
                dm["annotations"][0]["flow_ref"][mut_field] = mut_val
                rep_m = resolve_flow_annotations(validate_flow_annotation_sidecar(dm), jsonl_path)
                self.assertFalse(rep_m.verified)
                self.assertEqual(rep_m.results[0].status, "not_found")

    def test_merged_icmp_conversations_rejected_as_unsupported_identity(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            events = [
                # Echo Request (8,0) + Dest Unreachable (3,3) within 60s -> merged by FlowTracker
                _ev(BASE_TS, protocol="ICMP", src_port=None, dst_port=None, tcp_flags=None, icmp_type=8, icmp_code=0),
                _ev(BASE_TS + 1.0, src_ip="198.51.100.20", dst_ip="192.0.2.10", protocol="ICMP", src_port=None, dst_port=None, tcp_flags=None, icmp_type=3, icmp_code=3),
            ]
            jsonl_path, _, sha = _record(Path(tmpdir), "SESS-ICMP-MERGE", events)
            flows = reconstruct_flows_from_jsonl(jsonl_path)
            self.assertEqual(len(flows), 1)
            self.assertTrue(flows[0].identity_ambiguous)
            self.assertIn("ICMP annotation identity is unsupported", flows[0].limitation_reason or "")

            sidecar = _build_sidecar("SESS-ICMP-MERGE", sha, flows)
            report = resolve_flow_annotations(sidecar, jsonl_path)
            self.assertFalse(report.verified)
            self.assertEqual(report.results[0].status, "unsupported_identity")

    def test_multiple_matching_flows_and_duplicate_annotations(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            jsonl_path, _, sha = _record(
                Path(tmpdir),
                "SESS-DUP",
                [_ev(BASE_TS, protocol="UDP", src_port=50000, dst_port=53, tcp_flags=None)],
            )
            flows = reconstruct_flows_from_jsonl(jsonl_path)
            dup_flow = copy.deepcopy(flows[0])
            object.__setattr__(dup_flow, "flow_ref", flows[0].flow_ref)
            sidecar = _build_sidecar("SESS-DUP", sha, flows)

            # Multiple reconstructed flows with identical signature -> ambiguous
            with patch(
                "netsentry.evaluation.flow_annotations.reconstruct_flows_from_jsonl",
                return_value=[flows[0], dup_flow],
            ):
                rep_amb = resolve_flow_annotations(sidecar, jsonl_path)
            self.assertFalse(rep_amb.verified)
            self.assertEqual(rep_amb.results[0].status, "ambiguous")

            # Two annotations claiming the same reconstructed flow_index (bypassing schema check via object)
            ann2 = copy.deepcopy(sidecar.annotations[0])
            object.__setattr__(ann2, "annotation_id", "ANN-DUP-2")
            sc_dup = FlowAnnotationSidecar(
                schema_version=sidecar.schema_version,
                session_id=sidecar.session_id,
                source_jsonl_sha256=sidecar.source_jsonl_sha256,
                source_schema_version=sidecar.source_schema_version,
                flow_tracker_config=sidecar.flow_tracker_config,
                created_at_utc=sidecar.created_at_utc,
                annotator=sidecar.annotator,
                default_unannotated_policy=sidecar.default_unannotated_policy,
                split=sidecar.split,
                annotations=(sidecar.annotations[0], ann2),
            )
            rep_dup = resolve_flow_annotations(sc_dup, jsonl_path)
            self.assertFalse(rep_dup.verified)
            self.assertEqual(rep_dup.results[1].status, "duplicate_annotation")

    def test_unfinished_part_file_rejected_and_bounded_memory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            part = tmp / "SESS-PART.jsonl.part"
            part.write_text("{}\n", encoding="utf-8")
            sc = _build_sidecar("SESS-PART", "a" * 64, [])
            rep_part = resolve_flow_annotations(sc, part)
            self.assertFalse(rep_part.verified)
            self.assertEqual(rep_part.status, "source_mismatch")

            # Bounded-memory check on 500 synthetic events
            events = [
                _ev(BASE_TS + i * 0.01, src_port=40000 + (i % 50), protocol="UDP", tcp_flags=None)
                for i in range(500)
            ]
            jsonl_path, _, sha = _record(tmp, "SESS-MEM", events)
            tracemalloc.start()
            try:
                flows = reconstruct_flows_from_jsonl(jsonl_path)
                _, peak_bytes = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            self.assertEqual(len(flows), 50)
            self.assertLess(peak_bytes, 5 * 1024 * 1024)


if __name__ == "__main__":
    unittest.main()
