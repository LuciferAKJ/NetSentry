"""Tests for streaming metadata-only JSONL replay, integrity, manifest, and CLI."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import main as netsentry_main
from netsentry.capture.metadata_recorder import (
    MetadataJsonlRecorder,
    MetadataRecordingConfig,
)
from netsentry.capture.metadata_schema import METADATA_SCHEMA_VERSION
from netsentry.detection.rule_engine import RuleEngine
from netsentry.detection.suppression import AllowlistEntry, SuppressionPolicy
from netsentry.evaluation.replay import replay_metadata_jsonl
from netsentry.evaluation.session_eval import (
    MANIFEST_SCHEMA_VERSION,
    ManifestValidationError,
    evaluate_session_manifest,
    evaluate_session_manifests,
    load_session_manifest,
)
from netsentry.features.traffic_analyzer import TrafficAnalyzer
from netsentry.ml.ml_detector import MLDetector
from tests.test_ml_detector import _StubProbabilityModel, _write_test_bundle

BASE_TS = 1700000000.0


def _event(
    ts: float = BASE_TS,
    *,
    src_ip: str = "10.0.0.10",
    dst_ip: str = "93.184.216.34",
    sport: int = 50000,
    dport: int = 443,
    proto: str = "TCP",
    flags: str | None = "PA",
):
    return {
        "timestamp": ts,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "ip_version": 4,
        "protocol": proto,
        "src_port": sport,
        "dst_port": dport,
        "length": 120,
        "ip_length": 106,
        "tcp_flags": flags,
        "icmp_type": None,
        "icmp_code": None,
    }


def _record_completed_session(
    out_dir: Path, session_id: str, events: list[dict]
) -> tuple[Path, Path]:
    rec = MetadataJsonlRecorder(
        MetadataRecordingConfig(enabled=True, output_dir=out_dir)
    )
    rec.start(session_id=session_id)
    for ev in events:
        rec.record_event(ev)
    status = rec.stop()
    assert status["state"] == "completed", status
    return Path(status["jsonl_path"]), Path(status["sidecar_path"])


class TestMetadataJsonlReplayReaderAndIntegrity(unittest.TestCase):
    """Reader, preflight integrity, and malformed-record policy tests."""

    def test_valid_completed_recording_replays_incrementally_and_preserves_order(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            events = [
                _event(BASE_TS + i, sport=50000 + i, proto="UDP", flags=None, dport=53)
                for i in range(5)
            ]
            jsonl_path, _ = _record_completed_session(Path(tmpdir), "SESS-VALID", events)

            rep = replay_metadata_jsonl(jsonl_path)
            self.assertTrue(rep.success)
            self.assertEqual(rep.input_type, "metadata_jsonl")
            self.assertEqual(rep.schema_version, METADATA_SCHEMA_VERSION)
            self.assertEqual(rep.session_id, "SESS-VALID")
            self.assertEqual(rep.sidecar_status, "completed")
            self.assertTrue(rep.checksum_verified)
            self.assertEqual(rep.expected_record_count, 5)
            self.assertEqual(rep.actual_record_count, 5)
            self.assertEqual(rep.packets_read, 5)
            self.assertEqual(rep.valid_metadata_records, 5)
            self.assertEqual(rep.skipped_packets, 0)
            self.assertEqual(rep.malformed_json_records, 0)
            self.assertEqual(rep.invalid_metadata_records, 0)
            self.assertFalse(rep.ml_enabled)
            self.assertAlmostEqual(rep.capture_start_timestamp or 0.0, BASE_TS, places=6)
            self.assertAlmostEqual(rep.capture_end_timestamp or 0.0, BASE_TS + 4.0, places=6)
            json.loads(json.dumps(rep.to_dict()))

    def test_empty_recording_rejected_by_default_and_allowed_when_opted_in(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            jsonl_path, _ = _record_completed_session(Path(tmpdir), "SESS-EMPTY", [])
            rep_default = replay_metadata_jsonl(jsonl_path)
            self.assertFalse(rep_default.success)
            self.assertTrue(rep_default.checksum_verified)
            self.assertEqual(rep_default.actual_record_count, 0)
            self.assertTrue(any("0 records" in e for e in rep_default.errors))

            rep_allowed = replay_metadata_jsonl(jsonl_path, allow_empty=True)
            self.assertTrue(rep_allowed.success)
            self.assertEqual(rep_allowed.packets_read, 0)

    def test_checksum_mismatch_missing_sidecar_and_bad_sidecar_json(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            jsonl_path, sidecar_path = _record_completed_session(
                tmp, "SESS-CHK", [_event(BASE_TS)]
            )

            # Corrupt JSONL without updating sidecar -> checksum mismatch
            jsonl_path.write_text(
                jsonl_path.read_text(encoding="utf-8").replace("50000", "50001"),
                encoding="utf-8",
            )
            rep_bad_chk = replay_metadata_jsonl(jsonl_path)
            self.assertFalse(rep_bad_chk.success)
            self.assertFalse(rep_bad_chk.checksum_verified)
            self.assertTrue(any("SHA-256 mismatch" in e for e in rep_bad_chk.errors))

            # Invalid sidecar JSON
            sidecar_path.write_text("{bad json", encoding="utf-8")
            rep_bad_sc = replay_metadata_jsonl(jsonl_path)
            self.assertFalse(rep_bad_sc.success)
            self.assertTrue(any("Invalid sidecar JSON" in e for e in rep_bad_sc.errors))

            # Missing sidecar
            sidecar_path.unlink()
            rep_no_sc = replay_metadata_jsonl(jsonl_path)
            self.assertFalse(rep_no_sc.success)
            self.assertTrue(any("sidecar file not found" in e for e in rep_no_sc.errors))

    def test_incomplete_failed_unsupported_schema_and_count_mismatch(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            jsonl_path, sidecar_path = _record_completed_session(
                tmp, "SESS-STATUS", [_event(BASE_TS)]
            )
            sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))

            for bad_status in ("incomplete", "failed", "recording"):
                bad = dict(sidecar, status=bad_status)
                sidecar_path.write_text(json.dumps(bad), encoding="utf-8")
                rep = replay_metadata_jsonl(jsonl_path)
                self.assertFalse(rep.success)
                self.assertEqual(rep.sidecar_status, bad_status)
                self.assertTrue(any("expected 'completed'" in e for e in rep.errors))

            # Unsupported schema version
            sidecar_path.write_text(
                json.dumps(dict(sidecar, schema_version="netsentry.metadata.v99")),
                encoding="utf-8",
            )
            rep_ver = replay_metadata_jsonl(jsonl_path)
            self.assertFalse(rep_ver.success)
            self.assertTrue(any("Unsupported recording schema_version" in e for e in rep_ver.errors))

            # Record count mismatch (even with matching sha256)
            sidecar_path.write_text(
                json.dumps(dict(sidecar, records_written=99)),
                encoding="utf-8",
            )
            rep_cnt = replay_metadata_jsonl(jsonl_path)
            self.assertFalse(rep_cnt.success)
            self.assertTrue(any("Record count mismatch" in e for e in rep_cnt.errors))

            # Missing JSONL & .jsonl.part rejection
            jsonl_path.unlink()
            sidecar_path.write_text(json.dumps(sidecar), encoding="utf-8")
            rep_missing = replay_metadata_jsonl(jsonl_path)
            self.assertFalse(rep_missing.success)
            self.assertTrue(any("not found" in e for e in rep_missing.errors))

            part = tmp / "SESS-PART.jsonl.part"
            part.write_text("{}\n", encoding="utf-8")
            rep_part = replay_metadata_jsonl(part)
            self.assertFalse(rep_part.success)
            self.assertTrue(any(".jsonl.part" in e for e in rep_part.errors))

    def test_malformed_json_unicode_invalid_metadata_and_no_state_mutation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            jsonl_path = tmp / "SESS-BADLINES.jsonl"
            sidecar_path = tmp / "SESS-BADLINES.meta.json"

            # Write 1 malformed JSON line + 1 unexpected-field line + 1 invalid-metadata line + 1 invalid UTF-8 byte
            raw_bytes = (
                b"{not-json\n"
                + (json.dumps(_event(BASE_TS) | {"payload": "secret"}) + "\n").encode("utf-8")
                + (json.dumps(_event(BASE_TS) | {"dst_port": 99999}) + "\n").encode("utf-8")
                + b"\xff\xfe\n"
            )
            jsonl_path.write_bytes(raw_bytes)
            sidecar = {
                "schema_version": METADATA_SCHEMA_VERSION,
                "session_id": "SESS-BADLINES",
                "status": "completed",
                "records_written": 4,
                "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            }
            sidecar_path.write_text(json.dumps(sidecar), encoding="utf-8")

            analyzer = TrafficAnalyzer()
            engine = RuleEngine(rules=[])
            rep = replay_metadata_jsonl(
                jsonl_path, traffic_analyzer=analyzer, rule_engine=engine
            )
            self.assertFalse(rep.success)
            self.assertTrue(rep.checksum_verified)
            self.assertEqual(rep.malformed_json_records, 2)
            self.assertEqual(rep.invalid_metadata_records, 2)
            # Preflight rejected recording BEFORE mutating analyzer or rule engine
            self.assertEqual(analyzer.flow_tracker.active_flow_count, 0)
            self.assertEqual(analyzer.flow_tracker.completed_flow_count, 0)
            self.assertEqual(len(engine.alert_manager.get_alerts()), 0)

    def test_sidecar_cannot_redirect_replay_to_another_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            events_a = [_event(BASE_TS, sport=50001)]
            events_b = [_event(BASE_TS, sport=50002), _event(BASE_TS + 1, sport=50003)]
            jsonl_a, sidecar_a = _record_completed_session(tmp, "SESS-A", events_a)
            jsonl_b, _ = _record_completed_session(tmp, "SESS-B", events_b)

            sc = json.loads(sidecar_a.read_text(encoding="utf-8"))
            sc["jsonl_path"] = str(jsonl_b)
            sidecar_a.write_text(json.dumps(sc), encoding="utf-8")

            rep = replay_metadata_jsonl(jsonl_a)
            self.assertTrue(rep.success)
            # Replayed jsonl_a (1 record), not jsonl_b (2 records)
            self.assertEqual(rep.packets_read, 1)
            self.assertEqual(rep.pcap_path, str(jsonl_a))


class TestMetadataJsonlReplayPipelineManifestAndCLI(unittest.TestCase):
    """Shared pipeline provenance, explicit ML, SessionManifest, and CLI tests."""

    def test_ml_eof_flush_and_suppression_provenance_preserved(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bundle = _write_test_bundle(
                tmp / "stub.joblib", _StubProbabilityModel(0.90), threshold=0.50
            )
            events = [
                _event(BASE_TS, dst_ip="10.0.0.99", flags="S"),
                _event(BASE_TS + 0.1, src_ip="10.0.0.99", dst_ip="10.0.0.10", sport=443, dport=50000, flags="SA"),
                _event(BASE_TS + 0.2, dst_ip="10.0.0.99", flags="A"),
                _event(BASE_TS + 1.0, dst_ip="10.0.0.50", proto="UDP", flags=None, sport=51000, dport=443),
                _event(BASE_TS + 2.0, dst_ip="10.0.0.50", proto="UDP", flags=None, sport=51000, dport=443),
            ]
            jsonl_path, _ = _record_completed_session(tmp, "SESS-ML", events)
            policy = SuppressionPolicy(
                entries=[AllowlistEntry(network="10.0.0.99", direction="destination")]
            )
            rep = replay_metadata_jsonl(
                jsonl_path,
                ml_detector=MLDetector(bundle_path=bundle),
                suppression_policy=policy,
            )
            self.assertTrue(rep.success)
            self.assertTrue(rep.ml_enabled)
            self.assertEqual(rep.ml_alerts, 1)
            self.assertEqual(rep.alerts[0]["evidence"]["finalization_reason"], "eof_flush")
            self.assertEqual(len(rep.suppression_observations), 1)
            self.assertEqual(rep.suppression_observations[0].finalization_reason, "eof_flush")

    def test_session_manifest_supports_metadata_jsonl_and_split_isolation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            jsonl_cal, _ = _record_completed_session(
                tmp,
                "SESS-CAL-JSONL",
                [_event(BASE_TS + i, proto="UDP", flags=None, dport=53) for i in range(3)],
            )
            jsonl_eval, _ = _record_completed_session(
                tmp,
                "SESS-EVAL-JSONL",
                [_event(BASE_TS + 10 + i, proto="UDP", flags=None, dport=53) for i in range(2)],
            )

            cal_manifest_path = tmp / "cal.manifest.json"
            cal_manifest_path.write_text(
                json.dumps(
                    {
                        "schema_version": MANIFEST_SCHEMA_VERSION,
                        "session_id": "M20-CAL-JSONL",
                        "split": "calibration",
                        "session_type": "benign_baseline",
                        "metadata_jsonl_path": jsonl_cal.name,
                        "captured_at_iso": "2026-12-14T00:00:00Z",
                        "environment_notes": "Synthetic metadata JSONL calibration test.",
                        "background_policy": "unknown",
                        "expected_events": [],
                    }
                ),
                encoding="utf-8",
            )
            eval_manifest_path = tmp / "eval.manifest.json"
            eval_manifest_path.write_text(
                json.dumps(
                    {
                        "schema_version": MANIFEST_SCHEMA_VERSION,
                        "session_id": "M20-EVAL-JSONL",
                        "split": "evaluation",
                        "session_type": "benign_baseline",
                        "metadata_jsonl_path": jsonl_eval.name,
                        "captured_at_iso": "2026-12-14T00:01:00Z",
                        "environment_notes": "Synthetic metadata JSONL evaluation test.",
                        "background_policy": "unknown",
                        "expected_events": [],
                    }
                ),
                encoding="utf-8",
            )

            m_cal = load_session_manifest(cal_manifest_path)
            self.assertIsNone(m_cal.pcap_path)
            self.assertEqual(m_cal.metadata_jsonl_path, jsonl_cal.resolve())
            res = evaluate_session_manifest(m_cal)
            self.assertTrue(res.replay_summary.success)
            self.assertEqual(res.replay_summary.packets_read, 3)

            multi = evaluate_session_manifests([cal_manifest_path, eval_manifest_path])
            self.assertTrue(multi.passed)

            # Split isolation rejects same JSONL across splits
            eval_leak = tmp / "eval_leak.manifest.json"
            eval_leak.write_text(
                json.dumps(
                    {
                        "schema_version": MANIFEST_SCHEMA_VERSION,
                        "session_id": "M20-EVAL-LEAK",
                        "split": "evaluation",
                        "session_type": "benign_baseline",
                        "metadata_jsonl_path": jsonl_cal.name,
                        "captured_at_iso": "2026-12-14T00:01:00Z",
                        "environment_notes": "Leak test.",
                        "background_policy": "unknown",
                        "expected_events": [],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ManifestValidationError):
                evaluate_session_manifests([cal_manifest_path, eval_leak])

    def test_cli_replay_jsonl_exit_codes_and_output(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            jsonl_path, sidecar_path = _record_completed_session(
                tmp, "SESS-CLI", [_event(BASE_TS)]
            )
            out_json = tmp / "cli_jsonl_report.json"

            rc_ok = netsentry_main.main(
                ["--replay-jsonl", str(jsonl_path), "--replay-out", str(out_json)]
            )
            self.assertEqual(rc_ok, 0)
            payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(payload["input_type"], "metadata_jsonl")
            self.assertTrue(payload["checksum_verified"])

            # Incomplete sidecar -> nonzero exit code
            sc = json.loads(sidecar_path.read_text(encoding="utf-8"))
            sc["status"] = "incomplete"
            sidecar_path.write_text(json.dumps(sc), encoding="utf-8")
            rc_fail = netsentry_main.main(["--replay-jsonl", str(jsonl_path)])
            self.assertEqual(rc_fail, 1)

            # Mutual exclusion -> exit code 2
            rc_conflict = netsentry_main.main(
                ["--replay-jsonl", str(jsonl_path), "--serve"]
            )
            self.assertEqual(rc_conflict, 2)


if __name__ == "__main__":
    unittest.main()
