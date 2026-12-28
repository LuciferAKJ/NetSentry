"""Tests for NetSentry M15 Batch 2 session manifest loader, evaluation, and CLI."""

from __future__ import annotations

import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scapy.all import Ether, IP, PcapWriter, TCP, UDP

import main as netsentry_main
from netsentry.evaluation.session_eval import (
    MANIFEST_SCHEMA_VERSION,
    SESSION_REPORT_SCHEMA_VERSION,
    ManifestValidationError,
    evaluate_session_manifest,
    evaluate_session_manifests,
    load_session_manifest,
)

BASE_TS = 1700000000.0


def _write_pcap(path: Path, packets: list) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    writer = PcapWriter(str(path), sync=True)
    try:
        for pkt in packets:
            writer.write(pkt)
    finally:
        writer.close()
    return path


def _write_manifest(path: Path, payload: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _scan_packets(src_ip: str, dst_ip: str, start_ts: float, count: int = 12) -> list:
    pkts = []
    for idx in range(count):
        pkt = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src_ip, dst=dst_ip) / TCP(sport=45000, dport=1000 + idx, flags="S")
        pkt.time = start_ts + idx * 0.1
        pkts.append(pkt)
    return pkts


def _benign_packets(src_ip: str, dst_ip: str, start_ts: float) -> list:
    pkts = []
    for idx in range(3):
        pkt = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src_ip, dst=dst_ip) / UDP(sport=55000 + idx, dport=53)
        pkt.time = start_ts + idx * 10.0
        pkts.append(pkt)
    return pkts


class TestSessionEvaluation(unittest.TestCase):
    """Covers manifest validation, timestamp alignment, aggregation, and CLI."""

    def _base_manifest_dict(self, pcap_rel: str = "capture.pcap") -> dict:
        return {
            "schema_version": MANIFEST_SCHEMA_VERSION,
            "session_id": "SESS-01",
            "split": "evaluation",
            "session_type": "controlled_activity",
            "pcap_path": pcap_rel,
            "captured_at_iso": "2026-12-06T12:00:00Z",
            "environment_notes": "Isolated lab test",
            "clock_offset_seconds": 0.0,
            "background_policy": "unknown",
            "expected_events": [],
        }

    def test_manifest_validation_valid_relative_path_and_failures(self) -> None:
        """Validates relative paths, required fields, URLs, offsets, labels, and allowlists."""
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            sub = root / "nested"
            pcap_file = _write_pcap(
                sub / "pcaps" / "test.pcap",
                _benign_packets("192.0.2.10", "198.51.100.1", BASE_TS),
            )
            valid_manifest = self._base_manifest_dict("pcaps/test.pcap")
            valid_manifest["expected_events"] = [
                {
                    "event_id": "EV-1",
                    "rule_id": "RULE_PORT_SCAN",
                    "source_ip": "192.0.2.10",
                    "window_start": BASE_TS,
                    "window_end": BASE_TS + 25.0,
                    "expected_label": "unknown",
                }
            ]
            m_path = _write_manifest(sub / "ok.manifest.json", valid_manifest)
            loaded = load_session_manifest(m_path)
            self.assertEqual(loaded.pcap_path, pcap_file.resolve())
            self.assertEqual(loaded.expected_events[0].expected_label, "unknown")

            # Missing required field
            bad_missing = dict(valid_manifest)
            del bad_missing["environment_notes"]
            with self.assertRaises(ManifestValidationError):
                load_session_manifest(_write_manifest(sub / "missing.json", bad_missing))

            # Unsupported schema version
            bad_ver = dict(valid_manifest, schema_version="9.9.9")
            with self.assertRaises(ManifestValidationError):
                load_session_manifest(_write_manifest(sub / "bad_ver.json", bad_ver))

            # Remote URL rejected
            bad_url = dict(valid_manifest, pcap_path="https://example.com/a.pcap")
            with self.assertRaises(ManifestValidationError):
                load_session_manifest(_write_manifest(sub / "bad_url.json", bad_url))

            # Missing PCAP file
            bad_pcap = dict(valid_manifest, pcap_path="pcaps/does_not_exist.pcap")
            with self.assertRaises(ManifestValidationError):
                load_session_manifest(_write_manifest(sub / "bad_pcap.json", bad_pcap))

            # Invalid clock offset
            for bad_off in (True, "abc", float("nan"), float("inf")):
                bad_off_m = dict(valid_manifest, clock_offset_seconds=bad_off)
                with self.assertRaises(ManifestValidationError):
                    load_session_manifest(_write_manifest(sub / "bad_off.json", bad_off_m))

            # Invalid event label / window
            bad_ev = dict(
                valid_manifest,
                expected_events=[
                    {
                        "event_id": "EV-BAD",
                        "rule_id": "RULE_PORT_SCAN",
                        "source_ip": "192.0.2.10",
                        "window_start": 200.0,
                        "window_end": 100.0,
                        "expected_label": "bogus",
                    }
                ],
            )
            with self.assertRaises(ManifestValidationError):
                load_session_manifest(_write_manifest(sub / "bad_ev.json", bad_ev))

            # Invalid allowlist entry
            bad_al = dict(valid_manifest, allowlist_entries=[{"network": "not-an-ip"}])
            with self.assertRaises(ManifestValidationError):
                load_session_manifest(_write_manifest(sub / "bad_al.json", bad_al))

            # Duplicate session_id across manifests
            m_dup = _write_manifest(sub / "dup.manifest.json", valid_manifest)
            with self.assertRaises(ManifestValidationError):
                evaluate_session_manifests([m_path, m_dup])

    def test_timestamp_offsets_positive_negative_and_zero(self) -> None:
        """clock_offset_seconds aligns alerts/suppressions without mutating capture telemetry."""
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _write_pcap(
                root / "scan.pcap",
                _scan_packets("192.0.2.50", "198.51.100.50", BASE_TS),
            )
            for label, offset in (("zero", 0.0), ("pos", 20.0), ("neg", -20.0)):
                m_dict = self._base_manifest_dict("scan.pcap")
                m_dict["session_id"] = f"SESS-{label}"
                m_dict["clock_offset_seconds"] = offset
                m_dict["background_policy"] = "all_negative"
                m_dict["expected_events"] = [
                    {
                        "event_id": f"EV-{label}",
                        "rule_id": "RULE_PORT_SCAN",
                        "source_ip": "192.0.2.50",
                        "destination_ip": "198.51.100.50",
                        "window_start": BASE_TS + offset,
                        "window_end": BASE_TS + offset + 3.0,
                        "tolerance_seconds": 1.0,
                        "expected_label": "positive",
                    }
                ]
                manifest = load_session_manifest(
                    _write_manifest(root / f"{label}.json", m_dict)
                )
                res = evaluate_session_manifest(manifest)
                self.assertTrue(res.passed)
                self.assertEqual(res.benchmark_report.aggregate_metrics.tp, 1)
                # Original capture timestamps preserved untouched
                self.assertAlmostEqual(
                    res.replay_summary.capture_start_timestamp or 0.0, BASE_TS
                )

    def test_session_isolation_suppression_and_per_split_aggregation(self) -> None:
        """Sessions stay isolated, aggregate raw counts per split, and preserve TN=None when absent."""
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            # Calibration session 1: positive scan (no negative expectations -> TN=None)
            _write_pcap(
                root / "cal1.pcap",
                _scan_packets("192.0.2.60", "198.51.100.60", BASE_TS),
            )
            cal1_m = _write_manifest(
                root / "cal1.json",
                {
                    **self._base_manifest_dict("cal1.pcap"),
                    "session_id": "CAL-1",
                    "split": "calibration",
                    "background_policy": "all_negative",
                    "expected_events": [
                        {
                            "event_id": "CAL-EV-1",
                            "rule_id": "RULE_PORT_SCAN",
                            "source_ip": "192.0.2.60",
                            "destination_ip": "198.51.100.60",
                            "window_start": BASE_TS,
                            "window_end": BASE_TS + 3.0,
                            "tolerance_seconds": 1.0,
                            "expected_label": "positive",
                        }
                    ],
                },
            )

            # Evaluation session 1: positive scan (all_negative) + 1 negative check
            _write_pcap(
                root / "eval1.pcap",
                _scan_packets("192.0.2.70", "198.51.100.70", BASE_TS),
            )
            eval1_m = _write_manifest(
                root / "eval1.json",
                {
                    **self._base_manifest_dict("eval1.pcap"),
                    "session_id": "EVAL-1",
                    "split": "evaluation",
                    "background_policy": "all_negative",
                    "expected_events": [
                        {
                            "event_id": "EVAL-EV-1",
                            "rule_id": "RULE_PORT_SCAN",
                            "source_ip": "192.0.2.70",
                            "destination_ip": "198.51.100.70",
                            "window_start": BASE_TS,
                            "window_end": BASE_TS + 3.0,
                            "tolerance_seconds": 1.0,
                            "expected_label": "positive",
                        },
                        {
                            "event_id": "EVAL-EV-NEG",
                            "rule_id": "RULE_SYN_SCAN",
                            "source_ip": "192.0.2.70",
                            "window_start": BASE_TS,
                            "window_end": BASE_TS + 3.0,
                            "expected_label": "negative",
                        },
                    ],
                },
            )

            # Evaluation session 2: unknown background with an unmatched scan -> observational alert (not FP)
            # + allowlisted scan in same capture verified via SuppressionObservation
            pkts_eval2 = _scan_packets("192.0.2.80", "198.51.100.80", BASE_TS) + _scan_packets(
                "192.0.2.81", "198.51.100.81", BASE_TS + 20.0
            )
            _write_pcap(root / "eval2.pcap", pkts_eval2)
            eval2_m = _write_manifest(
                root / "eval2.json",
                {
                    **self._base_manifest_dict("eval2.pcap"),
                    "session_id": "EVAL-2",
                    "split": "evaluation",
                    "session_type": "mixed",
                    "background_policy": "unknown",
                    "allowlist_entries": [
                        {
                            "network": "192.0.2.81/32",
                            "direction": "source",
                            "reason": "Lab scanner",
                        }
                    ],
                    "expected_events": [
                        {
                            "event_id": "EVAL-SUP-1",
                            "rule_id": "RULE_PORT_SCAN",
                            "source_ip": "192.0.2.81",
                            "destination_ip": "198.51.100.81",
                            "window_start": BASE_TS + 20.0,
                            "window_end": BASE_TS + 23.0,
                            "tolerance_seconds": 1.0,
                            "expected_label": "positive",
                            "expect_suppressed": True,
                        }
                    ],
                },
            )

            report = evaluate_session_manifests([cal1_m, eval1_m, eval2_m])
            self.assertEqual(report.schema_version, SESSION_REPORT_SCHEMA_VERSION)
            self.assertTrue(report.passed)

            cal_sp = report.splits["calibration"]
            self.assertEqual(cal_sp.session_count, 1)
            self.assertEqual(cal_sp.aggregate_metrics.tp, 1)
            self.assertIsNone(cal_sp.aggregate_metrics.tn)
            self.assertIsNone(cal_sp.aggregate_metrics.false_positive_rate)

            eval_sp = report.splits["evaluation"]
            self.assertEqual(eval_sp.session_count, 2)
            self.assertEqual(eval_sp.background_policies, ["all_negative", "unknown"])
            self.assertTrue(any("Mixed background policies" in w for w in eval_sp.warnings))
            self.assertEqual(eval_sp.aggregate_metrics.tp, 1)
            self.assertEqual(eval_sp.aggregate_metrics.fp, 0)
            self.assertEqual(eval_sp.aggregate_metrics.tn, 1)
            self.assertEqual(eval_sp.observational_alert_count, 1)
            self.assertEqual(eval_sp.verified_suppressed_count, 1)
            self.assertEqual(eval_sp.failed_suppressed_count, 0)
            self.assertIsNotNone(eval_sp.total_capture_duration_seconds)
            self.assertIsNotNone(eval_sp.alerts_per_hour)
            self.assertIsNotNone(eval_sp.observational_alerts_per_hour)

    def test_cli_evaluate_manifest_json_and_errors(self) -> None:
        """CLI --evaluate-manifest runs offline, avoids printing IPs, writes JSON, and validates flags."""
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _write_pcap(
                root / "cli_scan.pcap",
                _scan_packets("192.0.2.90", "198.51.100.90", BASE_TS),
            )
            m_path = _write_manifest(
                root / "cli.manifest.json",
                {
                    **self._base_manifest_dict("cli_scan.pcap"),
                    "session_id": "CLI-SESS-1",
                    "split": "evaluation",
                    "expected_events": [
                        {
                            "event_id": "CLI-EV-1",
                            "rule_id": "RULE_PORT_SCAN",
                            "source_ip": "192.0.2.90",
                            "destination_ip": "198.51.100.90",
                            "window_start": BASE_TS,
                            "window_end": BASE_TS + 3.0,
                            "tolerance_seconds": 1.0,
                            "expected_label": "positive",
                        }
                    ],
                },
            )
            out_json = root / "out" / "session_eval.json"
            stdout_buf = io.StringIO()
            with (
                patch.object(netsentry_main, "create_netsentry_app") as mock_app,
                patch("sys.stdout", stdout_buf),
            ):
                rc = netsentry_main.main(
                    [
                        "--evaluate-manifest",
                        str(m_path),
                        "--evaluation-out",
                        str(out_json),
                    ]
                )
            self.assertEqual(rc, 0)
            mock_app.assert_not_called()
            console = stdout_buf.getvalue()
            self.assertIn("NetSentry Local Session Manifest Evaluation", console)
            self.assertIn("Status          : PASS", console)
            self.assertIn("CLI-SESS-1", console)
            # Do not print raw IP addresses in console summary
            self.assertNotIn("192.0.2.90", console)
            self.assertNotIn("198.51.100.90", console)

            payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(payload["passed"])
            self.assertEqual(payload["splits"]["evaluation"]["aggregate_metrics"]["tp"], 1)
            # Default manifest evaluation has memory profiling disabled
            self.assertIsNone(payload["sessions"][0]["replay_summary"]["peak_memory_bytes"])
            self.assertIsNone(payload["sessions"][0]["replay_summary"]["peak_memory_mb"])

            # --profile-memory enables tracemalloc for manifest evaluation with identical alerts
            out_prof = root / "out" / "session_eval_prof.json"
            with (
                patch.object(netsentry_main, "create_netsentry_app"),
                patch("sys.stdout", io.StringIO()),
            ):
                rc_prof = netsentry_main.main(
                    [
                        "--evaluate-manifest",
                        str(m_path),
                        "--profile-memory",
                        "--evaluation-out",
                        str(out_prof),
                    ]
                )
            self.assertEqual(rc_prof, 0)
            prof_payload = json.loads(out_prof.read_text(encoding="utf-8"))
            self.assertIsNotNone(
                prof_payload["sessions"][0]["replay_summary"]["peak_memory_bytes"]
            )
            self.assertEqual(
                prof_payload["splits"]["evaluation"]["aggregate_metrics"],
                payload["splits"]["evaluation"]["aggregate_metrics"],
            )

            # --profile-memory with --serve is rejected
            with patch("sys.stderr", io.StringIO()):
                rc_serve_prof = netsentry_main.main(["--serve", "--profile-memory"])
            self.assertEqual(rc_serve_prof, 2)

            # Invalid manifest returns 1
            stderr_bad = io.StringIO()
            with patch("sys.stderr", stderr_bad):
                rc_bad = netsentry_main.main(
                    ["--evaluate-manifest", str(root / "missing.manifest.json")]
                )
            self.assertEqual(rc_bad, 1)

            # Conflicting CLI flags return 2
            stderr_conflict = io.StringIO()
            with patch("sys.stderr", stderr_conflict):
                rc_conflict = netsentry_main.main(
                    ["--evaluate-manifest", str(m_path), "--benchmark"]
                )
            self.assertEqual(rc_conflict, 2)

    def test_m17_corpus_templates_valid_isolated_and_evaluable(self) -> None:
        """M17.1 calibration/evaluation templates validate cleanly, stay isolated, and run end-to-end."""
        import ipaddress

        tpl_dir = Path(__file__).resolve().parents[1] / "data" / "corpus" / "templates"
        cal_tpls = json.loads(
            (tpl_dir / "m17_calibration_corpus.templates.json").read_text(encoding="utf-8")
        )
        eval_tpls = json.loads(
            (tpl_dir / "m17_evaluation_corpus.templates.json").read_text(encoding="utf-8")
        )
        self.assertEqual(len(cal_tpls), 8)
        self.assertEqual(len(eval_tpls), 8)

        cal_ids = {t["session_id"] for t in cal_tpls}
        eval_ids = {t["session_id"] for t in eval_tpls}
        self.assertEqual(len(cal_ids), 8)
        self.assertEqual(len(eval_ids), 8)
        self.assertEqual(cal_ids & eval_ids, set())

        cal_ev_ids = {e["event_id"] for t in cal_tpls for e in t["expected_events"]}
        eval_ev_ids = {e["event_id"] for t in eval_tpls for e in t["expected_events"]}
        self.assertEqual(cal_ev_ids & eval_ev_ids, set())

        # Structurally distinct: evaluation templates do not reuse calibration pcap_path or windows
        self.assertEqual(
            {t["pcap_path"] for t in cal_tpls} & {t["pcap_path"] for t in eval_tpls},
            set(),
        )
        # All templates keep unknown background_policy (no uncontrolled negative assumption)
        for tpl in cal_tpls + eval_tpls:
            self.assertEqual(tpl["background_policy"], "unknown")
            for ev in tpl["expected_events"]:
                for ip_key in ("source_ip", "destination_ip"):
                    raw_ip = ev.get(ip_key)
                    if raw_ip:
                        addr = ipaddress.ip_address(raw_ip)
                        self.assertFalse(
                            addr.is_global and not addr.is_multicast,
                            msg=f"Template must not contain real public IP: {raw_ip}",
                        )

        # Validate every template via load_session_manifest() and evaluate multi-session corpus
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            manifest_paths: list[Path] = []
            for tpl in cal_tpls + eval_tpls:
                _write_pcap(
                    root / tpl["pcap_path"],
                    [
                        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                        / IP(src="10.0.0.10", dst="10.0.0.53")
                        / UDP(sport=50000, dport=53)
                    ],
                )
                manifest_paths.append(
                    _write_manifest(root / f"{tpl['session_id']}.manifest.json", tpl)
                )

            loaded = [load_session_manifest(p) for p in manifest_paths]
            self.assertEqual(len(loaded), 16)

            # Evaluate idle (no-label) + browsing (no-label) + observational alert isolation
            obs_pcap = root / "obs.pcap"
            _write_pcap(
                obs_pcap,
                [
                    Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                    / IP(src="10.0.0.77", dst="198.51.100.77")
                    / TCP(sport=40000 + i, dport=22 + i, flags="S")
                    for i in range(16)
                ],
            )
            obs_m = _write_manifest(
                root / "obs.manifest.json",
                {
                    **cal_tpls[0],
                    "session_id": "M17-OBS-NO-LABEL",
                    "pcap_path": "obs.pcap",
                    "expected_events": [],
                },
            )
            obs_rep = evaluate_session_manifests([obs_m])
            self.assertTrue(obs_rep.passed)
            self.assertEqual(obs_rep.sessions[0].benchmark_report.aggregate_metrics.fp, 0)
            self.assertGreaterEqual(
                obs_rep.sessions[0].benchmark_report.observational_alert_count, 1
            )

    def test_activity_log_template_validation_timestamp_mapping_and_cli_build_manifest(
        self,
    ) -> None:
        """Activity log validates, maps actual timestamps + uncertainty, and builds valid manifests."""
        from datetime import datetime, timezone
        from netsentry.evaluation.session_eval import (
            load_activity_log,
            write_manifest_from_activity_log,
        )

        tpl_path = (
            Path(__file__).resolve().parents[1]
            / "data"
            / "corpus"
            / "templates"
            / "m17_activity_log.template.json"
        )
        tpl = json.loads(tpl_path.read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            pcap_file = root / tpl["pcap_path"]

            # Build periodic UDP/8443 traffic aligned with actual_start_iso + clock_offset=0
            act_start = datetime.fromisoformat(
                tpl["activities"][0]["actual_start_iso"].replace("Z", "+00:00")
            ).timestamp()
            pkts = []
            for idx in range(8):
                pkt = (
                    Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                    / IP(src="10.0.0.10", dst="198.51.100.40")
                    / UDP(sport=44000, dport=8443)
                )
                pkt.time = act_start + idx * 15.0
                pkts.append(pkt)
            _write_pcap(pcap_file, pkts)

            log_path = root / "session.activity_log.json"
            log_path.write_text(json.dumps(tpl, indent=2), encoding="utf-8")

            loaded_log = load_activity_log(log_path)
            self.assertEqual(loaded_log.background_policy, "unknown")
            self.assertEqual(len(loaded_log.activities), 2)

            manifest_out = root / "out" / "session.manifest.json"
            with patch("sys.stdout", io.StringIO()):
                rc = netsentry_main.main(
                    [
                        "--build-manifest",
                        str(log_path),
                        "--manifest-out",
                        str(manifest_out),
                    ]
                )
            self.assertEqual(rc, 0)
            manifest = load_session_manifest(manifest_out)
            # Only the positive activity emits an ExpectedEvent; observational stays out
            self.assertEqual(len(manifest.expected_events), 1)
            ev = manifest.expected_events[0]
            self.assertEqual(ev.expected_label, "positive")
            self.assertEqual(ev.window_start, act_start)
            self.assertEqual(ev.tolerance_seconds, 5.0)
            self.assertEqual(manifest.background_policy, "unknown")

            # Timestamp uncertainty raises tolerance when activity tolerance is smaller,
            # and actual timestamps (not planned) control window_start.
            custom = json.loads(json.dumps(tpl))
            custom["clock_offset_seconds"] = 10.0
            custom["timestamp_uncertainty_seconds"] = 7.5
            custom["activities"][0]["planned_start_iso"] = "2026-12-08T11:05:00Z"
            custom["activities"][0]["tolerance_seconds"] = 1.0
            custom["activities"].append(
                {
                    "activity_id": "ACT-03-NEG-MDNS",
                    "description": "Controlled mDNS window.",
                    "planned_start_iso": "2026-12-08T11:10:00Z",
                    "planned_end_iso": "2026-12-08T11:12:00Z",
                    "actual_start_iso": "2026-12-08T11:10:03Z",
                    "actual_end_iso": "2026-12-08T11:12:05Z",
                    "expected_behavior": "Multicast excluded",
                    "rule_id": "RULE_BEACONING",
                    "source_ip": "10.0.0.10",
                    "destination_ip": "224.0.0.251",
                    "protocol": "UDP",
                    "tolerance_seconds": 2.0,
                    "reviewed_label": "negative",
                    "expect_suppressed": False,
                    "deviations": "none",
                    "operator_notes": "Verified multicast",
                }
            )
            custom_log_path = root / "custom.activity_log.json"
            custom_log_path.write_text(json.dumps(custom, indent=2), encoding="utf-8")
            custom_manifest = write_manifest_from_activity_log(
                custom_log_path, root / "custom.manifest.json"
            )
            self.assertEqual(custom_manifest.clock_offset_seconds, 10.0)
            self.assertEqual(len(custom_manifest.expected_events), 2)
            self.assertEqual(custom_manifest.expected_events[0].window_start, act_start)
            self.assertEqual(custom_manifest.expected_events[0].tolerance_seconds, 7.5)
            self.assertEqual(custom_manifest.expected_events[1].expected_label, "negative")

            # Missing PCAP fails cleanly
            missing_pcap_log = json.loads(json.dumps(tpl))
            missing_pcap_log["pcap_path"] = "does_not_exist.pcapng"
            bad_log = root / "missing_pcap.activity_log.json"
            bad_log.write_text(json.dumps(missing_pcap_log), encoding="utf-8")
            with self.assertRaises(ManifestValidationError):
                load_activity_log(bad_log)

            # Missing timezone / inverted window fails cleanly
            bad_ts_log = json.loads(json.dumps(tpl))
            bad_ts_log["activities"][0]["actual_start_iso"] = "2026-12-08T11:15:00Z"
            bad_ts_path = root / "bad_ts.activity_log.json"
            bad_ts_path.write_text(json.dumps(bad_ts_log), encoding="utf-8")
            with self.assertRaises(ManifestValidationError):
                load_activity_log(bad_ts_path)

            # Missing --manifest-out returns CLI code 2
            with patch("sys.stderr", io.StringIO()):
                rc_missing_out = netsentry_main.main(
                    ["--build-manifest", str(log_path)]
                )
            self.assertEqual(rc_missing_out, 2)

    def test_split_isolation_rejects_shared_pcap_or_event_id_and_noise_config_eval(
        self,
    ) -> None:
        """Cross-split PCAP/event sharing is rejected, and NoiseControlConfig applies in evaluation."""
        import os
        from netsentry.detection.suppression import (
            BEACONING_COOLDOWN_ENV_VAR,
            DNS_RESOLVER_IPS_ENV_VAR,
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            shared_pcap = _write_pcap(
                root / "shared.pcap",
                _benign_packets("10.0.0.10", "10.0.0.53", BASE_TS),
            )
            cal_m = _write_manifest(
                root / "cal.manifest.json",
                {
                    **self._base_manifest_dict("shared.pcap"),
                    "session_id": "CAL-SHARED",
                    "split": "calibration",
                },
            )
            eval_m = _write_manifest(
                root / "eval.manifest.json",
                {
                    **self._base_manifest_dict("shared.pcap"),
                    "session_id": "EVAL-SHARED",
                    "split": "evaluation",
                },
            )
            with self.assertRaises(ManifestValidationError):
                evaluate_session_manifests([cal_m, eval_m])

            # Separate PCAPs but duplicate event_id across splits is also rejected
            _write_pcap(
                root / "eval_only.pcap",
                _benign_packets("10.0.0.20", "10.0.0.53", BASE_TS),
            )
            cal_ev = _write_manifest(
                root / "cal_ev.manifest.json",
                {
                    **self._base_manifest_dict("shared.pcap"),
                    "session_id": "CAL-EV",
                    "split": "calibration",
                    "expected_events": [
                        {
                            "event_id": "DUP-EV-01",
                            "rule_id": "RULE_BEACONING",
                            "source_ip": "10.0.0.10",
                            "window_start": BASE_TS,
                            "window_end": BASE_TS + 30.0,
                            "expected_label": "unknown",
                        }
                    ],
                },
            )
            eval_ev = _write_manifest(
                root / "eval_ev.manifest.json",
                {
                    **self._base_manifest_dict("eval_only.pcap"),
                    "session_id": "EVAL-EV",
                    "split": "evaluation",
                    "expected_events": [
                        {
                            "event_id": "DUP-EV-01",
                            "rule_id": "RULE_BEACONING",
                            "source_ip": "10.0.0.20",
                            "window_start": BASE_TS,
                            "window_end": BASE_TS + 30.0,
                            "expected_label": "unknown",
                        }
                    ],
                },
            )
            with self.assertRaises(ManifestValidationError):
                evaluate_session_manifests([cal_ev, eval_ev])

            # Controlled comparison via --evaluate-manifest with opt-in M17.2 env vars
            dns_pkts = []
            for idx in range(10):
                pkt = (
                    Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                    / IP(src="10.0.0.10", dst="10.0.0.53")
                    / UDP(sport=51000, dport=53)
                )
                pkt.time = BASE_TS + idx * 12.0
                dns_pkts.append(pkt)
            _write_pcap(root / "dns_cal.pcap", dns_pkts)
            dns_m = _write_manifest(
                root / "dns_cal.manifest.json",
                {
                    **self._base_manifest_dict("dns_cal.pcap"),
                    "session_id": "CAL-DNS-OPTIN",
                    "split": "calibration",
                    "expected_events": [
                        {
                            "event_id": "EV-DNS-01",
                            "rule_id": "RULE_BEACONING",
                            "source_ip": "10.0.0.10",
                            "destination_ip": "10.0.0.53",
                            "window_start": BASE_TS,
                            "window_end": BASE_TS + 120.0,
                            "expected_label": "unknown",
                            "expect_suppressed": False,
                        }
                    ],
                },
            )
            rep_default = evaluate_session_manifests([dns_m])
            self.assertGreaterEqual(rep_default.sessions[0].replay_summary.total_alerts, 1)

            with patch.dict(
                os.environ,
                {
                    BEACONING_COOLDOWN_ENV_VAR: "300",
                    DNS_RESOLVER_IPS_ENV_VAR: "10.0.0.53",
                },
                clear=False,
            ):
                rep_optin = evaluate_session_manifests([dns_m])
            self.assertEqual(rep_optin.sessions[0].replay_summary.total_alerts, 0)
            self.assertGreater(
                rep_optin.sessions[0].replay_summary.suppression["suppressed_by_allowlist"],
                0,
            )

    def test_opt_in_ml_bundle_manifest_evaluation_provenance_and_isolation(self) -> None:
        """Batch 3B1: explicit --ml-bundle enables manifest ML scoring without label/threshold leakage."""
        from scapy.all import Ether, IP, UDP
        from main import main as cli_main
        from netsentry.ml.ml_detector import MLDetector
        from tests.test_ml_detector import _StubProbabilityModel, _write_test_bundle

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            # 2-packet UDP flow (positive duration) so it is eligible for ML scoring
            pkts = []
            for idx, dt in enumerate((0.0, 0.5)):
                pkt = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.10", dst="10.0.0.53") / UDP(sport=50000, dport=5353) / (b"a" * 20)
                pkt.time = BASE_TS + dt
                pkts.append(pkt)
            cal_pcap = _write_pcap(root / "cal_ml.pcap", pkts)

            pkts_eval = []
            for dt in (0.0, 0.6):
                pkt = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.20", dst="10.0.0.54") / UDP(sport=50001, dport=5353) / (b"b" * 20)
                pkt.time = BASE_TS + 10.0 + dt
                pkts_eval.append(pkt)
            eval_pcap = _write_pcap(root / "eval_ml.pcap", pkts_eval)

            cal_m = _write_manifest(
                root / "cal_ml.manifest.json",
                {
                    **self._base_manifest_dict(cal_pcap.name),
                    "session_id": "CAL-ML-01",
                    "split": "calibration",
                    "background_policy": "unknown",
                    "expected_events": [
                        {
                            "event_id": "CAL-ML-EV-01",
                            "rule_id": "RULE_ML_ANOMALY",
                            "source_ip": "10.0.0.10",
                            "destination_ip": "10.0.0.53",
                            "window_start": BASE_TS,
                            "window_end": BASE_TS + 5.0,
                            "tolerance_seconds": 5.0,
                            "expected_label": "positive",
                        }
                    ],
                },
            )
            eval_m = _write_manifest(
                root / "eval_ml.manifest.json",
                {
                    **self._base_manifest_dict(eval_pcap.name),
                    "session_id": "EVAL-ML-01",
                    "split": "evaluation",
                    "background_policy": "unknown",
                    "expected_events": [],
                },
            )

            # 1 & 9. Without ml_bundle_path, ML remains disabled by default
            default_rep = evaluate_session_manifests([cal_m])
            default_rs = default_rep.sessions[0].replay_summary
            self.assertFalse(default_rs.ml_enabled)
            self.assertIsNone(default_rs.ml_model_name)
            self.assertIsNone(default_rs.ml_threshold)
            self.assertEqual(default_rs.ml_predictions, 0)
            self.assertEqual(default_rs.ml_alerts, 0)

            # 2, 3, 4, 5, 8. Valid bundle enables ML scoring with exact provenance across cal & eval
            suspicious_bundle = _write_test_bundle(
                root / "susp.joblib", _StubProbabilityModel(0.85), threshold=0.60
            )
            bundle_bytes_before = suspicious_bundle.read_bytes()

            out_json = root / "ml_eval_out.json"
            rc = cli_main([
                "--evaluate-manifest", str(cal_m), str(eval_m),
                "--ml-bundle", str(suspicious_bundle),
                "--evaluation-out", str(out_json),
            ])
            self.assertEqual(rc, 0)
            self.assertEqual(suspicious_bundle.read_bytes(), bundle_bytes_before)

            payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(len(payload["sessions"]), 2)
            for sess in payload["sessions"]:
                rs = sess["replay_summary"]
                self.assertTrue(rs["ml_enabled"])
                self.assertEqual(rs["ml_model_name"], "StubRF")
                self.assertEqual(rs["ml_model_version"], "1.0.0")
                self.assertAlmostEqual(rs["ml_threshold"], 0.60)
                self.assertEqual(rs["ml_eligible_flows_scored"], 1)
                self.assertEqual(rs["ml_predictions"], 1)
                self.assertEqual(rs["ml_alerts"], 1)
                self.assertEqual(rs["ml_errors"], 0)

            # 5. Predictions vs emitted ML alerts are distinguishable when probability < threshold
            benign_bundle = _write_test_bundle(
                root / "benign.joblib", _StubProbabilityModel(0.20), threshold=0.60
            )
            benign_rep = evaluate_session_manifests([eval_m], ml_bundle_path=benign_bundle)
            benign_rs = benign_rep.sessions[0].replay_summary
            self.assertTrue(benign_rs.ml_enabled)
            self.assertEqual(benign_rs.ml_eligible_flows_scored, 1)
            self.assertEqual(benign_rs.ml_predictions, 1)
            self.assertEqual(benign_rs.ml_alerts, 0)

            # 6. Invalid bundle fails clearly rather than silently disabling ML
            bad_bundle = root / "corrupt.joblib"
            bad_bundle.write_text("not a joblib", encoding="utf-8")
            with self.assertRaises(ValueError):
                evaluate_session_manifests([eval_m], ml_bundle_path=bad_bundle)
            self.assertNotEqual(
                cli_main(["--evaluate-manifest", str(eval_m), "--ml-bundle", str(bad_bundle)]),
                0,
            )
            self.assertEqual(cli_main(["--ml-bundle", str(suspicious_bundle)]), 2)

            # 7. Ground-truth labels never enter replay/prediction path
            from netsentry.evaluation.replay import replay_pcap

            with patch("netsentry.evaluation.session_eval.replay_pcap", wraps=replay_pcap) as spy_replay:
                evaluate_session_manifests([cal_m], ml_bundle_path=suspicious_bundle)
            self.assertEqual(spy_replay.call_count, 1)
            self.assertNotIn("expected_events", spy_replay.call_args.kwargs)
            self.assertNotIn("background_policy", spy_replay.call_args.kwargs)

            # 10. Repeated evaluation is deterministic and does not double-count ML scoring
            rep_a = evaluate_session_manifests([eval_m], ml_bundle_path=suspicious_bundle)
            rep_b = evaluate_session_manifests([eval_m], ml_bundle_path=suspicious_bundle)
            self.assertEqual(rep_a.sessions[0].replay_summary.ml_predictions, 1)
            self.assertEqual(rep_b.sessions[0].replay_summary.ml_predictions, 1)

    def test_split_level_ml_and_heuristic_metrics_separation(self) -> None:
        """Batch 3B2: SplitEvaluationSummary separates ml_metrics, heuristic_metrics, and ml_passed."""
        from scapy.all import Ether, IP, UDP
        from tests.test_ml_detector import _StubProbabilityModel, _write_test_bundle

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            pkts = []
            for dt in (0.0, 0.5):
                pkt = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.10", dst="10.0.0.53") / UDP(sport=50000, dport=5353) / (b"a" * 20)
                pkt.time = BASE_TS + dt
                pkts.append(pkt)
            pcap = _write_pcap(root / "sep.pcap", pkts)

            m_ml_pos = _write_manifest(
                root / "ml_pos.manifest.json",
                {
                    **self._base_manifest_dict(pcap.name),
                    "session_id": "EVAL-SEP-01",
                    "split": "evaluation",
                    "background_policy": "unknown",
                    "expected_events": [
                        {
                            "event_id": "EVAL-SEP-EV-ML",
                            "rule_id": "RULE_ML_ANOMALY",
                            "source_ip": "10.0.0.10",
                            "destination_ip": "10.0.0.53",
                            "window_start": BASE_TS,
                            "window_end": BASE_TS + 5.0,
                            "tolerance_seconds": 5.0,
                            "expected_label": "positive",
                        }
                    ],
                },
            )

            # Heuristic-only (no ML bundle): ML-labeled event becomes ML FN, heuristic_metrics is None
            rep_no_ml = evaluate_session_manifests([m_ml_pos])
            sp_no_ml = rep_no_ml.splits["evaluation"]
            assert sp_no_ml.ml_metrics is not None
            self.assertEqual(sp_no_ml.ml_metrics.tp, 0)
            self.assertEqual(sp_no_ml.ml_metrics.fn, 1)
            self.assertIsNone(sp_no_ml.heuristic_metrics)
            self.assertFalse(sp_no_ml.ml_passed)

            # With ML bundle enabled: ML TP=1, ml_passed=True
            bundle = _write_test_bundle(root / "m.joblib", _StubProbabilityModel(0.9), threshold=0.5)
            rep_ml = evaluate_session_manifests([m_ml_pos], ml_bundle_path=bundle)
            sp_ml = rep_ml.splits["evaluation"]
            assert sp_ml.ml_metrics is not None
            self.assertEqual(sp_ml.ml_metrics.tp, 1)
            self.assertEqual(sp_ml.ml_metrics.fn, 0)
            self.assertTrue(sp_ml.ml_passed)

    def test_mixed_ml_and_heuristic_replay_and_split_accounting(self) -> None:
        """Batch 3C: mixed replay + multi-session split sums preserve per-rule and provenance accounting."""
        from scapy.all import Ether, IP, UDP
        from netsentry.detection.alert_manager import AlertManager
        from netsentry.detection.rule_engine import RuleEngine
        from netsentry.detection.rules import TrafficVolumeRule
        from netsentry.detection.suppression import AllowlistEntry, SuppressionPolicy
        from netsentry.evaluation.replay import replay_pcap
        from netsentry.features.flow_tracker import FlowTracker
        from netsentry.ml.ml_detector import MLDetector
        from tests.test_ml_detector import _StubProbabilityModel, _write_test_bundle

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            bundle = _write_test_bundle(root / "m.joblib", _StubProbabilityModel(0.95), threshold=0.50)

            # Mixed PCAP: 10.0.0.1->10.0.0.2 (emits), 10.0.0.1->10.0.0.99 (policy suppressed), 10.0.0.1->10.0.0.2 later (cooldown suppressed)
            pkts = []
            for dt in (0.0, 0.5):
                p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=50000, dport=443) / (b"a" * 30)
                p.time = BASE_TS + dt
                pkts.append(p)
            for dt in (0.0, 0.5):
                p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.3", dst="10.0.0.99") / UDP(sport=50001, dport=443) / (b"b" * 30)
                p.time = BASE_TS + 1.0 + dt
                pkts.append(p)
            for dt in (0.0, 0.5):
                p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=50002, dport=443) / (b"c" * 30)
                p.time = BASE_TS + 20.0 + dt
                pkts.append(p)
            pcap = _write_pcap(root / "mixed.pcap", pkts)

            # Direct mixed replay with TrafficVolumeRule(max_packets=2) + MLDetector + allowlist on 10.0.0.99
            policy = SuppressionPolicy(entries=[AllowlistEntry(network="10.0.0.99", direction="destination")])
            eng = RuleEngine(
                rules=[TrafficVolumeRule(max_packets=2, max_bytes=100_000)],
                alert_manager=AlertManager(cooldown_seconds=60.0),
                flow_tracker=FlowTracker(idle_timeout=10.0),
                ml_detector=MLDetector(bundle_path=bundle),
                ml_enabled=True,
                suppression_policy=policy,
            )
            rep = replay_pcap(pcap, rule_engine=eng)
            self.assertEqual(rep.ml_finding_accounting, {
                "raw_findings": 3,
                "policy_suppressed": 1,
                "cooldown_suppressed": 1,
                "alerts_emitted": 1,
            })
            self.assertEqual(rep.ml_accounting_by_finalization_reason["idle_expiry"]["alerts_emitted"], 1)
            self.assertEqual(rep.ml_accounting_by_finalization_reason["idle_expiry"]["policy_suppressed"], 1)
            self.assertEqual(rep.ml_accounting_by_finalization_reason["eof_flush"]["cooldown_suppressed"], 1)
            self.assertIn("RULE_TRAFFIC_VOLUME", rep.heuristic_finding_accounting)
            self.assertNotIn("RULE_ML_ANOMALY", rep.heuristic_finding_accounting)

            # Multi-session split sum equals sum of session counters; ML-disabled reports zeros
            p2 = _write_pcap(root / "s2.pcap", pkts[:2])
            m1 = _write_manifest(root / "m1.manifest.json", {
                **self._base_manifest_dict(pcap.name),
                "session_id": "EVAL-ACC-01",
                "split": "evaluation",
                "background_policy": "unknown",
                "expected_events": [],
            })
            m2 = _write_manifest(root / "m2.manifest.json", {
                **self._base_manifest_dict(p2.name),
                "session_id": "EVAL-ACC-02",
                "split": "evaluation",
                "background_policy": "unknown",
                "expected_events": [],
            })
            no_ml_res = evaluate_session_manifests([m1, m2])
            self.assertEqual(no_ml_res.splits["evaluation"].ml_finding_accounting, {
                "raw_findings": 0, "policy_suppressed": 0, "cooldown_suppressed": 0, "alerts_emitted": 0,
            })
            self.assertEqual(no_ml_res.splits["evaluation"].ml_accounting_by_finalization_reason, {})

            ml_res = evaluate_session_manifests([m1, m2], ml_bundle_path=bundle)
            sp = ml_res.splits["evaluation"]
            for k in ("raw_findings", "policy_suppressed", "cooldown_suppressed", "alerts_emitted"):
                self.assertEqual(
                    sp.ml_finding_accounting[k],
                    sum(s.replay_summary.ml_finding_accounting[k] for s in ml_res.sessions),
                )

    def test_split_ml_exclusions_combined_histogram_and_recomputed_rates(self) -> None:
        """Batch 3D2A: split summaries sum exclusions/histograms and recompute rates without averaging."""
        from scapy.all import Ether, IP, UDP
        from tests.test_ml_detector import _StubProbabilityModel, _write_test_bundle

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            bundle = _write_test_bundle(root / "m.joblib", _StubProbabilityModel(0.85), threshold=0.50)

            # Session 1: 1 excluded 1-pkt flow + 1 eligible 2-pkt flow (1 anomaly)
            p1 = [
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=50000, dport=53) / b"a",
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.1", dst="10.0.0.3") / UDP(sport=50001, dport=443) / b"b",
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.1", dst="10.0.0.3") / UDP(sport=50001, dport=443) / b"c",
            ]
            for pkt, ts in zip(p1, (BASE_TS, BASE_TS + 1.0, BASE_TS + 1.5)):
                pkt.time = ts
            pcap1 = _write_pcap(root / "s1.pcap", p1)

            # Session 2: 2 eligible 2-pkt flows (2 anomalies; 1 policy-suppressed via allowlist)
            p2 = [
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.4", dst="10.0.0.5") / UDP(sport=50002, dport=443) / b"d",
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.4", dst="10.0.0.5") / UDP(sport=50002, dport=443) / b"e",
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.4", dst="10.0.0.99") / UDP(sport=50003, dport=443) / b"f",
                Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="10.0.0.4", dst="10.0.0.99") / UDP(sport=50003, dport=443) / b"g",
            ]
            for pkt, ts in zip(p2, (BASE_TS + 10.0, BASE_TS + 10.5, BASE_TS + 11.0, BASE_TS + 11.5)):
                pkt.time = ts
            pcap2 = _write_pcap(root / "s2.pcap", p2)

            m1 = _write_manifest(root / "m1.manifest.json", {
                **self._base_manifest_dict(pcap1.name),
                "session_id": "EVAL-3D2A-01",
                "split": "evaluation",
                "background_policy": "unknown",
                "expected_events": [],
            })
            m2 = _write_manifest(root / "m2.manifest.json", {
                **self._base_manifest_dict(pcap2.name),
                "session_id": "EVAL-3D2A-02",
                "split": "evaluation",
                "background_policy": "unknown",
                "allowlist_entries": [{"network": "10.0.0.99", "direction": "destination"}],
                "expected_events": [],
            })

            res = evaluate_session_manifests([m1, m2], ml_bundle_path=bundle)
            sp = res.splits["evaluation"]
            self.assertEqual(sp.ml_exclusions, {"insufficient_packets": 1})
            self.assertEqual(sp.ml_successful_predictions, 3)
            self.assertEqual(sp.ml_anomaly_predictions, 3)
            self.assertEqual(sp.ml_score_summary["count"], 3)
            self.assertEqual(sp.ml_score_summary["histogram_counts"][85], 3)
            self.assertAlmostEqual(sp.ml_anomaly_rate or 0.0, 1.0)
            # Recomputed from summed counters: (0 + 1) / (1 + 2) = 1/3
            self.assertAlmostEqual(sp.ml_suppression_rate or 0.0, round(1 / 3, 6))
            self.assertIsNone(sp.ml_metrics)

            # ML-disabled returns None rates and empty exclusions
            res_off = evaluate_session_manifests([m1, m2])
            sp_off = res_off.splits["evaluation"]
            self.assertIsNone(sp_off.ml_anomaly_rate)
            self.assertIsNone(sp_off.ml_suppression_rate)
            self.assertEqual(sp_off.ml_score_summary["count"], 0)
            json.loads(json.dumps(res.to_dict()))


if __name__ == "__main__":
    unittest.main()
