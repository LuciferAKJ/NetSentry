"""Tests for the controlled human-in-the-loop flow annotation workflow (Batch 4C4)."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import main as netsentry_main
from netsentry.capture.metadata_recorder import (
    MetadataJsonlRecorder,
    MetadataRecordingConfig,
)
from netsentry.evaluation.annotation_workflow import (
    prepare_annotation_candidates,
    run_interactive_annotation_workflow,
    write_flow_annotation_sidecar_atomic,
)
from netsentry.evaluation.flow_annotations import (
    FlowAnnotationValidationError,
    load_flow_annotation_sidecar,
    resolve_flow_annotations,
    validate_flow_annotation_sidecar,
)

BASE_TS = 1700000000.0


def _ev(
    ts: float,
    *,
    src_ip: str = "192.0.2.10",
    dst_ip: str = "198.51.100.20",
    protocol: str = "TCP",
    src_port: int | None = 54321,
    dst_port: int | None = 443,
    tcp_flags: str | None = "S",
    icmp_type: int | None = None,
    icmp_code: int | None = None,
) -> dict:
    return {
        "timestamp": ts,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "ip_version": 4,
        "protocol": protocol,
        "src_port": src_port,
        "dst_port": dst_port,
        "length": 74,
        "ip_length": 60,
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


def _scripted_io(answers: list[str]):
    it = iter(answers)
    outputs: list[str] = []

    def _input(_prompt: str) -> str:
        return next(it)

    def _output(msg: str) -> None:
        outputs.append(str(msg))

    return _input, _output, outputs


class TestControlledAnnotationWorkflow(unittest.TestCase):
    """End-to-end tests for candidate preparation, interactive flow, and atomic safety."""

    def test_valid_source_presents_tcp_udp_and_excludes_icmp_other(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            events = [
                _ev(BASE_TS, protocol="TCP", src_port=50001, dst_port=443, tcp_flags="S"),
                _ev(BASE_TS + 1.0, protocol="UDP", src_port=50002, dst_port=53, tcp_flags=None),
                _ev(BASE_TS + 2.0, protocol="ICMP", src_port=None, dst_port=None, tcp_flags=None, icmp_type=8, icmp_code=0),
                _ev(BASE_TS + 3.0, protocol="OTHER", src_port=None, dst_port=None, tcp_flags=None),
            ]
            jsonl_path, _, _ = _record(Path(tmpdir), "SESS-CAND", events)
            summary = prepare_annotation_candidates(jsonl_path)
            self.assertEqual(len(summary.eligible_candidates), 2)
            self.assertEqual(
                [f.flow_ref.flow_key.protocol for f in summary.eligible_candidates],
                ["TCP", "UDP"],
            )
            self.assertEqual(len(summary.unsupported_flows), 2)
            self.assertEqual(
                [f.flow_ref.flow_key.protocol for f in summary.unsupported_flows],
                ["ICMP", "OTHER"],
            )

            # Inspect-only mode prints candidates without raw IPs and creates no sidecar
            inp, out, lines = _scripted_io([])
            res = run_interactive_annotation_workflow(
                jsonl_path, inspect_only=True, input_fn=inp, output_fn=out
            )
            self.assertFalse(res.saved)
            self.assertEqual(res.eligible_count, 2)
            self.assertEqual(res.unsupported_count, 2)
            joined = "\n".join(lines)
            self.assertIn("TCP", joined)
            self.assertIn("UDP", joined)
            self.assertNotIn("192.0.2.10", joined)
            self.assertNotIn("198.51.100.20", joined)
            self.assertFalse((Path(tmpdir) / "SESS-CAND.annotations.json").exists())

    def test_invalid_checksum_and_unfinished_part_rejected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            jsonl_path, _, _ = _record(tmp, "SESS-CHK", [_ev(BASE_TS)])
            jsonl_path.write_text(
                jsonl_path.read_text(encoding="utf-8").replace("54321", "54322"),
                encoding="utf-8",
            )
            with self.assertRaises(FlowAnnotationValidationError):
                prepare_annotation_candidates(jsonl_path)

            part = tmp / "SESS-PART.jsonl.part"
            part.write_text("{}\n", encoding="utf-8")
            with self.assertRaises(FlowAnnotationValidationError):
                prepare_annotation_candidates(part)

    def test_all_labels_skip_and_evidence_enforcement(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            events = [
                _ev(BASE_TS, protocol="TCP", src_port=50001, dst_port=443, tcp_flags="S"),
                _ev(BASE_TS + 1.0, protocol="UDP", src_port=50002, dst_port=8443, tcp_flags=None),
                _ev(BASE_TS + 2.0, protocol="UDP", src_port=50003, dst_port=5353, tcp_flags=None),
                _ev(BASE_TS + 3.0, protocol="TCP", src_port=50004, dst_port=80, tcp_flags="PA"),
                _ev(BASE_TS + 4.0, protocol="UDP", src_port=50005, dst_port=123, tcp_flags=None),
            ]
            jsonl_path, _, _ = _record(tmp, "SESS-LABELS", events)
            out_path = tmp / "SESS-LABELS.annotations.json"

            # Blank answers first on benign/positive/excluded test interactive re-prompting!
            answers = [
                "human:analyst",
                "calibration",
                # 0: benign_observed (empty summary rejected first, then valid)
                "b",
                "1",
                "",
                "Controlled local HTTPS session.",
                "",
                "",
                "h",
                # 1: positive_controlled (empty summary rejected first, then valid)
                "p",
                "1",
                "",
                "Controlled periodic UDP/8443 test.",
                "",
                "",
                "h",
                # 2: unknown
                "u",
                "",
                # 3: excluded (empty reason rejected first, then valid)
                "e",
                "",
                "tcp_midstream_no_forward_syn",
                # 4: skip (remains unannotated)
                "s",
                # Confirm save
                "y",
            ]
            inp, out, lines = _scripted_io(answers)
            res = run_interactive_annotation_workflow(
                jsonl_path, output_path=out_path, input_fn=inp, output_fn=out
            )
            self.assertTrue(res.saved)
            self.assertEqual(res.annotated_count, 4)
            self.assertEqual(res.skipped_count, 1)
            self.assertTrue(out_path.is_file())
            self.assertIn("Explicit supporting evidence is required", "\n".join(lines))
            self.assertIn("Controlled-event evidence is required", "\n".join(lines))
            self.assertIn("Explicit exclusion_reason is required", "\n".join(lines))

            # Verify saved sidecar passes 4C2 validator and 4C3 resolver deterministically
            loaded = load_flow_annotation_sidecar(out_path)
            self.assertEqual(loaded.default_unannotated_policy, "unknown")
            self.assertEqual(
                [a.label for a in loaded.annotations],
                ["benign_observed", "positive_controlled", "unknown", "excluded"],
            )
            mapping1 = resolve_flow_annotations(loaded, jsonl_path)
            mapping2 = resolve_flow_annotations(loaded, jsonl_path)
            self.assertTrue(mapping1.verified)
            self.assertEqual(mapping1, mapping2)

    def test_confirmation_required_cancellation_and_overwrite_protection(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            jsonl_path, _, _ = _record(tmp, "SESS-CANCEL", [_ev(BASE_TS)])
            out_path = tmp / "SESS-CANCEL.annotations.json"

            # Decline save confirmation -> no file created
            inp_no, out_no, _ = _scripted_io(["human:a", "", "s", "n"])
            res_no = run_interactive_annotation_workflow(
                jsonl_path, output_path=out_path, input_fn=inp_no, output_fn=out_no
            )
            self.assertTrue(res_no.cancelled)
            self.assertFalse(res_no.saved)
            self.assertFalse(out_path.exists())

            # Ctrl+C during prompting -> no file created
            def _ctrl_c(_prompt: str) -> str:
                raise KeyboardInterrupt()

            res_kb = run_interactive_annotation_workflow(
                jsonl_path,
                output_path=out_path,
                input_fn=_scripted_io(["human:a", ""])[0],
                output_fn=lambda _m: None,
            ) if False else None
            # Trigger KeyboardInterrupt on label prompt
            calls = iter(["human:a", ""])

            def _kb_on_third(prompt: str) -> str:
                try:
                    return next(calls)
                except StopIteration:
                    raise KeyboardInterrupt()

            res_kb = run_interactive_annotation_workflow(
                jsonl_path, output_path=out_path, input_fn=_kb_on_third, output_fn=lambda _m: None
            )
            self.assertTrue(res_kb.cancelled)
            self.assertFalse(out_path.exists())

            # Existing file is not overwritten when user declines overwrite
            out_path.write_text("existing-keep", encoding="utf-8")
            inp_ow, out_ow, _ = _scripted_io(["n"])
            res_ow = run_interactive_annotation_workflow(
                jsonl_path, output_path=out_path, input_fn=inp_ow, output_fn=out_ow
            )
            self.assertTrue(res_ow.cancelled)
            self.assertEqual(out_path.read_text(encoding="utf-8"), "existing-keep")

    def test_invalid_duplicate_and_interrupted_write_cleanup(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            jsonl_path, _, sha = _record(tmp, "SESS-WRITE", [_ev(BASE_TS)])
            summary = prepare_annotation_candidates(jsonl_path)
            flow_ref = summary.eligible_candidates[0].flow_ref.to_dict()

            # Duplicate annotation rejected before saving
            bad_dup = {
                "schema_version": "netsentry.flow_annotations.v1",
                "session_id": "SESS-WRITE",
                "source_jsonl_sha256": sha,
                "source_schema_version": "netsentry.metadata.v1",
                "flow_tracker_config": {"idle_timeout_seconds": 60.0, "max_active_flows": 10000},
                "created_at_utc": "2026-12-15T00:00:00Z",
                "annotator": "human:test",
                "default_unannotated_policy": "unknown",
                "split": None,
                "annotations": [
                    {
                        "annotation_id": "ANN-0001",
                        "flow_ref": flow_ref,
                        "label": "unknown",
                        "evidence_type": "insufficient_evidence",
                        "evidence_summary": "a",
                        "evidence_window_utc": {"start_iso": "2023-11-14T22:13:00Z", "end_iso": "2023-11-14T22:14:00Z"},
                        "annotator": "human:test",
                        "confidence": "low",
                        "limitations": [],
                        "exclusion_reason": None,
                    },
                    {
                        "annotation_id": "ANN-0002",
                        "flow_ref": flow_ref,
                        "label": "unknown",
                        "evidence_type": "insufficient_evidence",
                        "evidence_summary": "b",
                        "evidence_window_utc": {"start_iso": "2023-11-14T22:13:00Z", "end_iso": "2023-11-14T22:14:00Z"},
                        "annotator": "human:test",
                        "confidence": "low",
                        "limitations": [],
                        "exclusion_reason": None,
                    },
                ],
            }
            with self.assertRaises(FlowAnnotationValidationError):
                validate_flow_annotation_sidecar(bad_dup)

            # Interrupted write cleans up temp file and leaves no final sidecar
            valid_sc = validate_flow_annotation_sidecar(
                dict(bad_dup, annotations=[bad_dup["annotations"][0]])
            )
            dest = tmp / "SESS-WRITE.annotations.json"
            with patch("netsentry.evaluation.annotation_workflow.os.replace", side_effect=OSError("disk error")):
                with self.assertRaises(OSError):
                    write_flow_annotation_sidecar_atomic(valid_sc, jsonl_path, dest)
            self.assertFalse(dest.exists())
            self.assertEqual([p.name for p in tmp.glob("*.tmp")], [])

    def test_cli_annotate_inspect_only_and_conflicts(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            jsonl_path, _, _ = _record(Path(tmpdir), "SESS-CLI-ANN", [_ev(BASE_TS)])
            rc_ok = netsentry_main.main(
                ["--annotate-jsonl", str(jsonl_path), "--annotate-inspect-only"]
            )
            self.assertEqual(rc_ok, 0)
            rc_conflict = netsentry_main.main(
                ["--annotate-jsonl", str(jsonl_path), "--serve"]
            )
            self.assertEqual(rc_conflict, 2)


if __name__ == "__main__":
    unittest.main()
