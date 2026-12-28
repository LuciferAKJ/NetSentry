"""Tests for NetSentry M14 ground-truth detection benchmark engine."""

import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import main as netsentry_main
from netsentry.detection.alert_manager import AlertSeverity, SecurityAlert
from netsentry.evaluation.benchmark import (
    BENCHMARK_SCHEMA_VERSION,
    ExpectedEvent,
    SuppressionObservation,
    evaluate_benchmark,
    write_benchmark_report_json,
)
from netsentry.evaluation.scenarios import (
    BENCHMARK_DISCLAIMER,
    SyntheticBenchmarkResult,
    get_synthetic_scenarios,
    run_synthetic_benchmark,
)


def _make_alert(
    alert_id: str,
    rule_id: str,
    source_ip: str,
    timestamp: float,
    *,
    destination_ip: str | None = None,
    first_seen: float | None = None,
    last_seen: float | None = None,
    occurrence_count: int = 1,
) -> SecurityAlert:
    return SecurityAlert(
        alert_id=alert_id,
        rule_id=rule_id,
        title=rule_id,
        description=f"{rule_id} from {source_ip}",
        severity=AlertSeverity.MEDIUM,
        source_ip=source_ip,
        destination_ip=destination_ip,
        timestamp=timestamp,
        first_seen=first_seen if first_seen is not None else timestamp,
        last_seen=last_seen if last_seen is not None else timestamp,
        occurrence_count=occurrence_count,
    )


class TestDetectionBenchmark(unittest.TestCase):
    """Covers matching, metrics, zero-denominator safety, suppression, and splits."""

    def test_exact_positive_event_match_and_latency(self) -> None:
        """1. Exact positive match computes TP, precision/recall/F1=1.0, and latency."""
        ev = ExpectedEvent(
            event_id="EV-1",
            scenario_id="SCN-1",
            split="evaluation",
            rule_id="RULE_SYN_SCAN",
            source_ip="192.168.1.50",
            window_start=100.0,
            window_end=110.0,
            tolerance_seconds=1.0,
        )
        alert = _make_alert(
            "ALERT-000001", "RULE_SYN_SCAN", "192.168.1.50", 103.5
        )
        report = evaluate_benchmark(
            split="evaluation", expected_events=[ev], alerts=[alert]
        )

        m = report.aggregate_metrics
        self.assertEqual((m.tp, m.fp, m.fn), (1, 0, 0))
        self.assertIsNone(m.tn)
        self.assertIsNone(m.false_positive_rate)
        self.assertEqual(m.precision, 1.0)
        self.assertEqual(m.recall, 1.0)
        self.assertEqual(m.f1, 1.0)
        self.assertAlmostEqual(m.mean_detection_latency_seconds or 0.0, 3.5)
        self.assertAlmostEqual(m.max_detection_latency_seconds or 0.0, 3.5)
        self.assertEqual(report.event_matches[0].match_status, "TP")
        self.assertEqual(report.unmatched_alerts, [])

    def test_positive_event_missed(self) -> None:
        """2. Missing alert records FN and recall=0.0 with precision=None."""
        ev = ExpectedEvent(
            event_id="EV-MISS",
            scenario_id="SCN-MISS",
            split="evaluation",
            rule_id="RULE_PORT_SCAN",
            source_ip="10.0.0.5",
            destination_ip="10.0.0.10",
            window_start=200.0,
            window_end=210.0,
        )
        report = evaluate_benchmark(
            split="evaluation", expected_events=[ev], alerts=[]
        )
        m = report.aggregate_metrics
        self.assertEqual((m.tp, m.fp, m.fn), (0, 0, 1))
        self.assertIsNone(m.precision)
        self.assertEqual(m.recall, 0.0)
        self.assertIsNone(m.f1)
        self.assertEqual(report.event_matches[0].match_status, "FN")

    def test_explicit_negative_expectation_no_alert_and_with_alert(self) -> None:
        """3 & 4. Explicit negative expectations yield TN or FP and valid FPR."""
        neg1 = ExpectedEvent(
            event_id="EV-NEG-1",
            scenario_id="SCN-BENIGN-1",
            split="evaluation",
            rule_id="RULE_PORT_SCAN",
            source_ip="192.168.0.1",
            destination_ip="192.168.0.100",
            window_start=100.0,
            window_end=120.0,
            expected_label="negative",
        )
        neg2 = ExpectedEvent(
            event_id="EV-NEG-2",
            scenario_id="SCN-BENIGN-2",
            split="evaluation",
            rule_id="RULE_PORT_SCAN",
            source_ip="192.168.0.2",
            destination_ip="192.168.0.100",
            window_start=100.0,
            window_end=120.0,
            expected_label="negative",
        )
        unexpected = _make_alert(
            "ALERT-000010",
            "RULE_PORT_SCAN",
            "192.168.0.2",
            105.0,
            destination_ip="192.168.0.100",
        )
        report = evaluate_benchmark(
            split="evaluation", expected_events=[neg1, neg2], alerts=[unexpected]
        )
        m = report.aggregate_metrics
        self.assertEqual((m.tp, m.fp, m.fn, m.tn), (0, 1, 0, 1))
        self.assertEqual(m.false_positive_rate, 0.5)
        self.assertEqual(report.unmatched_alerts, [])
        statuses = {r.event_id: r.match_status for r in report.event_matches}
        self.assertEqual(statuses, {"EV-NEG-1": "TN", "EV-NEG-2": "FP"})

    def test_out_of_window_alert_is_fp_and_event_is_fn(self) -> None:
        """5. Out-of-window alert cannot match; counts as unmatched FP and missed FN."""
        ev = ExpectedEvent(
            event_id="EV-WIN",
            scenario_id="SCN-WIN",
            split="evaluation",
            rule_id="RULE_BEACONING",
            source_ip="10.1.1.10",
            destination_ip="93.184.216.34",
            window_start=100.0,
            window_end=110.0,
            tolerance_seconds=2.0,
        )
        late_alert = _make_alert(
            "ALERT-LATE",
            "RULE_BEACONING",
            "10.1.1.10",
            115.0,
            destination_ip="93.184.216.34",
        )
        report = evaluate_benchmark(
            split="evaluation", expected_events=[ev], alerts=[late_alert]
        )
        m = report.aggregate_metrics
        self.assertEqual((m.tp, m.fp, m.fn), (0, 1, 1))
        self.assertEqual(report.event_matches[0].match_status, "FN")
        self.assertEqual(len(report.unmatched_alerts), 1)
        self.assertEqual(report.unmatched_alerts[0]["alert_id"], "ALERT-LATE")

    def test_one_to_one_matching_with_duplicate_alerts(self) -> None:
        """6. Duplicate alert for one positive event gives 1 TP and 1 unmatched FP."""
        ev = ExpectedEvent(
            event_id="EV-DUP",
            scenario_id="SCN-DUP",
            split="evaluation",
            rule_id="RULE_TRAFFIC_VOLUME",
            source_ip="10.0.0.7",
            window_start=500.0,
            window_end=510.0,
        )
        a1 = _make_alert("ALERT-000001", "RULE_TRAFFIC_VOLUME", "10.0.0.7", 502.0)
        a2 = _make_alert("ALERT-000002", "RULE_TRAFFIC_VOLUME", "10.0.0.7", 504.0)
        report = evaluate_benchmark(
            split="evaluation", expected_events=[ev], alerts=[a2, a1]
        )
        m = report.aggregate_metrics
        self.assertEqual((m.tp, m.fp, m.fn), (1, 1, 0))
        self.assertEqual(report.event_matches[0].matched_alert_id, "ALERT-000001")
        self.assertEqual(report.unmatched_alerts[0]["alert_id"], "ALERT-000002")

    def test_two_expected_events_competing_for_one_alert_and_tie_breaking(self) -> None:
        """7 & 8. One alert satisfies at most one event with deterministic tie-breaking."""
        ev1 = ExpectedEvent(
            event_id="EV-A",
            scenario_id="SCN-COMP",
            split="calibration",
            rule_id="RULE_SYN_SCAN",
            source_ip="10.0.0.8",
            window_start=100.0,
            window_end=120.0,
        )
        ev2 = ExpectedEvent(
            event_id="EV-B",
            scenario_id="SCN-COMP",
            split="calibration",
            rule_id="RULE_SYN_SCAN",
            source_ip="10.0.0.8",
            window_start=105.0,
            window_end=125.0,
        )
        # Equal distance to ev1.window_start (100.0) if two alerts at 106.0 exist -> alert_id tie-break
        a_tie2 = _make_alert("ALERT-000002", "RULE_SYN_SCAN", "10.0.0.8", 106.0)
        a_tie1 = _make_alert("ALERT-000001", "RULE_SYN_SCAN", "10.0.0.8", 106.0)

        # Single alert case: only EV-A matches, EV-B is FN
        single_report = evaluate_benchmark(
            split="calibration", expected_events=[ev2, ev1], alerts=[a_tie2]
        )
        self.assertEqual((single_report.aggregate_metrics.tp, single_report.aggregate_metrics.fn), (1, 1))
        by_id = {m.event_id: m for m in single_report.event_matches}
        self.assertEqual(by_id["EV-A"].match_status, "TP")
        self.assertEqual(by_id["EV-B"].match_status, "FN")
        self.assertTrue(any("Cooldown overlap" in lim for lim in single_report.limitations))

        # Tie-breaking on two equal-timestamp alerts: EV-A picks ALERT-000001 deterministically
        tie_report = evaluate_benchmark(
            split="calibration", expected_events=[ev1, ev2], alerts=[a_tie2, a_tie1]
        )
        by_id_tie = {m.event_id: m for m in tie_report.event_matches}
        self.assertEqual(by_id_tie["EV-A"].matched_alert_id, "ALERT-000001")
        self.assertEqual(by_id_tie["EV-B"].matched_alert_id, "ALERT-000002")

    def test_optional_destination_matching(self) -> None:
        """9. destination_ip=None matches any destination; specified destination enforces exact match."""
        ev_any = ExpectedEvent(
            event_id="EV-ANY",
            scenario_id="SCN-DST",
            split="evaluation",
            rule_id="RULE_SYN_SCAN",
            source_ip="10.0.0.1",
            destination_ip=None,
            window_start=10.0,
            window_end=20.0,
        )
        ev_exact = ExpectedEvent(
            event_id="EV-EXACT",
            scenario_id="SCN-DST",
            split="evaluation",
            rule_id="RULE_PORT_SCAN",
            source_ip="10.0.0.1",
            destination_ip="10.0.0.99",
            window_start=10.0,
            window_end=20.0,
        )
        a_any = _make_alert(
            "ALERT-1", "RULE_SYN_SCAN", "10.0.0.1", 12.0, destination_ip="10.0.0.50"
        )
        a_wrong_dst = _make_alert(
            "ALERT-2", "RULE_PORT_SCAN", "10.0.0.1", 12.0, destination_ip="10.0.0.51"
        )
        report = evaluate_benchmark(
            split="evaluation",
            expected_events=[ev_any, ev_exact],
            alerts=[a_any, a_wrong_dst],
        )
        by_id = {m.event_id: m for m in report.event_matches}
        self.assertEqual(by_id["EV-ANY"].match_status, "TP")
        self.assertEqual(by_id["EV-EXACT"].match_status, "FN")
        self.assertEqual(len(report.unmatched_alerts), 1)

    def test_zero_denominator_precision_recall_f1_and_fpr(self) -> None:
        """10 & 11. Zero-denominator metrics and absent negative opportunities yield None."""
        report = evaluate_benchmark(
            split="evaluation", expected_events=[], alerts=[]
        )
        m = report.aggregate_metrics
        self.assertEqual((m.tp, m.fp, m.fn), (0, 0, 0))
        self.assertIsNone(m.tn)
        self.assertIsNone(m.precision)
        self.assertIsNone(m.recall)
        self.assertIsNone(m.f1)
        self.assertIsNone(m.false_positive_rate)
        self.assertIsNone(m.mean_detection_latency_seconds)
        self.assertIsNone(m.max_detection_latency_seconds)

    def test_suppression_verified_separately_and_unexpected_suppression_is_fn(self) -> None:
        """13 & 14. Expected suppression does not count as FN; unexpected suppression is FN."""
        ev_sup = ExpectedEvent(
            event_id="EV-SUP",
            scenario_id="SCN-SUP",
            split="evaluation",
            rule_id="RULE_TRAFFIC_VOLUME",
            source_ip="192.168.1.250",
            window_start=100.0,
            window_end=110.0,
            expect_suppressed=True,
        )
        ev_unexp_sup = ExpectedEvent(
            event_id="EV-UNEXP",
            scenario_id="SCN-UNEXP",
            split="evaluation",
            rule_id="RULE_PORT_SCAN",
            source_ip="192.168.1.99",
            destination_ip="192.168.1.10",
            window_start=100.0,
            window_end=110.0,
            expect_suppressed=False,
        )
        obs = [
            SuppressionObservation(
                rule_id="RULE_TRAFFIC_VOLUME",
                source_ip="192.168.1.250",
                timestamp=104.0,
                reason="allowlist_global",
            )
        ]
        report = evaluate_benchmark(
            split="evaluation",
            expected_events=[ev_sup, ev_unexp_sup],
            alerts=[],
            suppression_observations=obs,
        )
        self.assertEqual(len(report.suppression_results), 1)
        self.assertTrue(report.suppression_results[0].verified)
        self.assertEqual(report.suppression_results[0].status, "SUPPRESSED_AS_EXPECTED")
        self.assertEqual(report.suppression_results[0].matched_reasons, ("allowlist_global",))

        # EV-SUP is not counted as FN; only EV-UNEXP is FN
        self.assertEqual(report.aggregate_metrics.fn, 1)
        by_id = {m.event_id: m for m in report.event_matches}
        self.assertEqual(by_id["EV-SUP"].match_status, "SUPPRESSED_OK")
        self.assertEqual(by_id["EV-UNEXP"].match_status, "FN")

    def test_split_isolation_enforced(self) -> None:
        """15. Mixing calibration and evaluation events in one evaluation raises ValueError."""
        cal_ev = ExpectedEvent(
            event_id="EV-CAL",
            scenario_id="SCN-CAL",
            split="calibration",
            rule_id="RULE_SYN_SCAN",
            source_ip="10.0.0.1",
            window_start=10.0,
            window_end=20.0,
        )
        with self.assertRaises(ValueError):
            evaluate_benchmark(
                split="evaluation", expected_events=[cal_ev], alerts=[]
            )

    def test_cooldown_occurrence_count_not_inflated_and_uses_first_seen(self) -> None:
        """16. Aggregated alert with occurrence_count=5000 counts as 1 TP using first_seen."""
        ev = ExpectedEvent(
            event_id="EV-COOL",
            scenario_id="SCN-COOL",
            split="evaluation",
            rule_id="RULE_TRAFFIC_VOLUME",
            source_ip="192.168.0.100",
            window_start=100.0,
            window_end=110.0,
        )
        aggregated_alert = _make_alert(
            "ALERT-000001",
            "RULE_TRAFFIC_VOLUME",
            "192.168.0.100",
            timestamp=101.0,
            first_seen=101.0,
            last_seen=160.0,  # outside window_end=110, but first_seen=101 is inside!
            occurrence_count=5000,
        )
        report = evaluate_benchmark(
            split="evaluation", expected_events=[ev], alerts=[aggregated_alert]
        )
        self.assertEqual(report.aggregate_metrics.tp, 1)
        self.assertEqual(report.aggregate_metrics.fp, 0)
        self.assertAlmostEqual(
            report.aggregate_metrics.mean_detection_latency_seconds or 0.0, 1.0
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = write_benchmark_report_json(
                report, Path(tmpdir) / "benchmark_report.json"
            )
            payload = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["schema_version"], BENCHMARK_SCHEMA_VERSION)
            self.assertEqual(payload["split"], "evaluation")
            self.assertEqual(payload["aggregate_metrics"]["tp"], 1)

    def test_synthetic_corpus_covers_all_categories_and_both_splits_deterministically(self) -> None:
        """Corpus covers all 8 categories, isolates splits, and runs deterministically."""
        cal_scenarios = get_synthetic_scenarios(split="calibration")
        eval_scenarios = get_synthetic_scenarios(split="evaluation")
        self.assertGreaterEqual(len(cal_scenarios), 8)
        self.assertGreaterEqual(len(eval_scenarios), 8)

        cal_ids = {s.scenario_id for s in cal_scenarios}
        eval_ids = {s.scenario_id for s in eval_scenarios}
        self.assertEqual(cal_ids & eval_ids, set())

        expected_categories = {
            "benign_browsing",
            "dns_udp_reply",
            "lan_multicast",
            "scanning",
            "syn_heavy_negative",
            "traffic_volume",
            "beaconing",
            "suppression_cooldown",
        }
        self.assertEqual({s.category for s in cal_scenarios}, expected_categories)
        self.assertEqual({s.category for s in eval_scenarios}, expected_categories)

        # No packet payloads stored anywhere in synthetic scenarios
        for scn in cal_scenarios + eval_scenarios:
            for pkt in scn.packets:
                self.assertNotIn("payload", pkt)
                self.assertNotIn("raw", pkt)

        res1 = run_synthetic_benchmark()
        res2 = run_synthetic_benchmark()
        self.assertEqual(res1.to_dict(), res2.to_dict())
        self.assertTrue(res1.regression_passed, msg=f"Failures: {res1.failure_reasons}")

        for split_name in ("calibration", "evaluation"):
            rep = res1.splits[split_name]
            m = rep.aggregate_metrics
            self.assertEqual(m.fp, 0)
            self.assertEqual(m.fn, 0)
            self.assertGreater(m.tp, 0)
            self.assertIsNotNone(m.tn)
            self.assertGreater(m.tn or 0, 0)
            self.assertEqual(m.precision, 1.0)
            self.assertEqual(m.recall, 1.0)
            self.assertEqual(m.f1, 1.0)
            self.assertEqual(m.false_positive_rate, 0.0)
            self.assertTrue(all(sr.verified for sr in rep.suppression_results))

    def test_cli_benchmark_success_json_and_no_live_capture(self) -> None:
        """main --benchmark runs offline, writes JSON, and never initializes live capture."""
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "bench.json"
            stdout_buf = io.StringIO()
            with (
                patch.object(netsentry_main, "create_netsentry_app") as mock_app,
                patch("sys.stdout", stdout_buf),
            ):
                rc = netsentry_main.main(
                    ["--benchmark", "--benchmark-out", str(out_path)]
                )
            self.assertEqual(rc, 0)
            mock_app.assert_not_called()
            output = stdout_buf.getvalue()
            self.assertIn("Synthetic Metadata Rule-Regression Benchmark", output)
            self.assertIn("Regression Gate : PASS", output)
            self.assertIn("[calibration]", output)
            self.assertIn("[evaluation]", output)
            payload = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["disclaimer"], BENCHMARK_DISCLAIMER)
            self.assertTrue(payload["regression_passed"])

    def test_cli_benchmark_conflict_and_failure_exit_codes(self) -> None:
        """main --benchmark rejects conflicting flags (2) and returns 1 on gate failure."""
        stderr_buf = io.StringIO()
        with patch("sys.stderr", stderr_buf):
            rc_conflict = netsentry_main.main(["--benchmark", "--serve"])
        self.assertEqual(rc_conflict, 2)

        failed_result = SyntheticBenchmarkResult(
            regression_passed=False,
            failure_reasons=["evaluation: 1 false negative(s)"],
        )
        stdout_buf = io.StringIO()
        stderr_fail = io.StringIO()
        with (
            patch.object(
                netsentry_main, "run_synthetic_benchmark", return_value=failed_result
            ),
            patch("sys.stdout", stdout_buf),
            patch("sys.stderr", stderr_fail),
        ):
            rc_fail = netsentry_main.main(["--benchmark"])
        self.assertEqual(rc_fail, 1)
        self.assertIn("Regression Gate : FAIL", stdout_buf.getvalue())
        self.assertIn("false negative", stderr_fail.getvalue())

    def test_unknown_label_and_background_policy_precedence_no_double_counting(self) -> None:
        """Unknown windows & unknown background policy yield observational alerts, never FP/TN."""
        pos_ev = ExpectedEvent(
            event_id="EV-POS",
            scenario_id="SCN-MIX",
            split="evaluation",
            rule_id="RULE_SYN_SCAN",
            source_ip="10.0.0.10",
            window_start=100.0,
            window_end=110.0,
        )
        neg_ev = ExpectedEvent(
            event_id="EV-NEG",
            scenario_id="SCN-MIX",
            split="evaluation",
            rule_id="RULE_PORT_SCAN",
            source_ip="10.0.0.20",
            window_start=100.0,
            window_end=110.0,
            expected_label="negative",
        )
        unk_ev = ExpectedEvent(
            event_id="EV-UNK",
            scenario_id="SCN-MIX",
            split="evaluation",
            rule_id="RULE_TRAFFIC_VOLUME",
            source_ip="10.0.0.30",
            window_start=100.0,
            window_end=120.0,
            expected_label="unknown",
        )

        a_pos = _make_alert("ALERT-1", "RULE_SYN_SCAN", "10.0.0.10", 102.0)
        a_unk_win = _make_alert("ALERT-2", "RULE_TRAFFIC_VOLUME", "10.0.0.30", 105.0)
        a_bg = _make_alert("ALERT-3", "RULE_BEACONING", "10.0.0.99", 150.0)

        # 1. Under background_policy="unknown": ALERT-1 is TP, ALERT-2 & ALERT-3 are observational (0 FP!)
        rep_unk = evaluate_benchmark(
            split="evaluation",
            expected_events=[pos_ev, neg_ev, unk_ev],
            alerts=[a_pos, a_unk_win, a_bg],
            background_policy="unknown",
            capture_duration_seconds=1800.0,
        )
        self.assertEqual(rep_unk.aggregate_metrics.tp, 1)
        self.assertEqual(rep_unk.aggregate_metrics.fp, 0)
        self.assertEqual(rep_unk.aggregate_metrics.fn, 0)
        self.assertEqual(rep_unk.aggregate_metrics.tn, 1)
        self.assertEqual(rep_unk.observational_alert_count, 2)
        self.assertEqual(
            rep_unk.observational_alerts_by_rule,
            {"RULE_TRAFFIC_VOLUME": 1, "RULE_BEACONING": 1},
        )
        self.assertEqual(rep_unk.unmatched_alerts, [])
        # Matched TP alert (ALERT-1) is not reclassified as observational
        obs_ids = {item["alert_id"] for item in rep_unk.observational_alerts}
        self.assertEqual(obs_ids, {"ALERT-2", "ALERT-3"})

        # 2. Under background_policy="all_negative": ALERT-2 (in unknown window) is observational,
        #    while ALERT-3 (outside unknown window) is FP.
        rep_all_neg = evaluate_benchmark(
            split="evaluation",
            expected_events=[pos_ev, neg_ev, unk_ev],
            alerts=[a_pos, a_unk_win, a_bg],
            background_policy="all_negative",
            capture_duration_seconds=1800.0,
        )
        self.assertEqual(rep_all_neg.aggregate_metrics.fp, 1)
        self.assertEqual(rep_all_neg.observational_alert_count, 1)
        self.assertEqual(rep_all_neg.unmatched_alerts[0]["alert_id"], "ALERT-3")

    def test_alerts_per_hour_uses_capture_duration_and_distinct_episodes(self) -> None:
        """alerts_per_hour uses capture_duration_seconds and distinct alert count, or None."""
        a1 = _make_alert(
            "ALERT-1", "RULE_TRAFFIC_VOLUME", "10.0.0.1", 100.0, occurrence_count=500
        )
        a2 = _make_alert(
            "ALERT-2", "RULE_BEACONING", "10.0.0.2", 200.0, occurrence_count=20
        )
        pos_ev = ExpectedEvent(
            event_id="EV-1",
            scenario_id="SCN-APH",
            split="evaluation",
            rule_id="RULE_TRAFFIC_VOLUME",
            source_ip="10.0.0.1",
            window_start=90.0,
            window_end=110.0,
        )

        # 2 distinct alerts (not 520 occurrences) over 1800s (0.5h) -> 4.0 alerts/hr; 1 obs -> 2.0/hr
        rep = evaluate_benchmark(
            split="evaluation",
            expected_events=[pos_ev],
            alerts=[a1, a2],
            background_policy="unknown",
            capture_duration_seconds=1800.0,
        )
        self.assertEqual(rep.distinct_alerts_count, 2)
        self.assertEqual(rep.observational_alert_count, 1)
        self.assertAlmostEqual(rep.alerts_per_hour or 0.0, 4.0)
        self.assertAlmostEqual(rep.observational_alerts_per_hour or 0.0, 2.0)

        # Missing or zero capture_duration_seconds -> None
        rep_none = evaluate_benchmark(
            split="evaluation",
            expected_events=[pos_ev],
            alerts=[a1, a2],
            background_policy="unknown",
            capture_duration_seconds=None,
        )
        self.assertIsNone(rep_none.alerts_per_hour)
        self.assertIsNone(rep_none.observational_alerts_per_hour)

        rep_zero = evaluate_benchmark(
            split="evaluation",
            expected_events=[pos_ev],
            alerts=[a1, a2],
            background_policy="unknown",
            capture_duration_seconds=0.0,
        )
        self.assertIsNone(rep_zero.alerts_per_hour)
        self.assertIsNone(rep_zero.observational_alerts_per_hour)

    def test_ml_and_heuristic_metric_separation_and_edge_cases(self) -> None:
        """Batch 3B2: ML and heuristic metrics remain isolated with zero cross-family credit."""
        def _ev(event_id: str, rule_id: str, source_ip: str, start: float, end: float) -> ExpectedEvent:
            return ExpectedEvent(
                event_id=event_id,
                scenario_id=f"SCEN-{event_id}",
                split="evaluation",
                rule_id=rule_id,
                source_ip=source_ip,
                window_start=start,
                window_end=end,
                tolerance_seconds=5.0,
                expected_label="positive",
            )

        ev_ml = _ev("EV-ML", "RULE_ML_ANOMALY", "10.0.0.10", 100.0, 110.0)
        ev_heur = _ev("EV-HEUR", "RULE_SYN_SCAN", "10.0.0.20", 200.0, 210.0)
        al_ml = _make_alert("A-ML", "RULE_ML_ANOMALY", "10.0.0.10", 102.0)
        al_heur = _make_alert("A-HEUR", "RULE_SYN_SCAN", "10.0.0.20", 202.0)

        # 1. ML-only TP -> heuristic_metrics is None
        rep_ml_only = evaluate_benchmark(
            split="evaluation", expected_events=[ev_ml], alerts=[al_ml]
        )
        assert rep_ml_only.ml_metrics is not None
        self.assertEqual(rep_ml_only.ml_metrics.tp, 1)
        self.assertEqual(rep_ml_only.ml_metrics.fp, 0)
        self.assertEqual(rep_ml_only.ml_metrics.fn, 0)
        self.assertIsNone(rep_ml_only.heuristic_metrics)

        # 2 & 12. Heuristic-only TP -> ml_metrics is None (unavailable, not fabricated zero)
        rep_heur_only = evaluate_benchmark(
            split="evaluation", expected_events=[ev_heur], alerts=[al_heur]
        )
        self.assertIsNone(rep_heur_only.ml_metrics)
        assert rep_heur_only.heuristic_metrics is not None
        self.assertEqual(rep_heur_only.heuristic_metrics.tp, 1)

        # 3 & 8. Heuristic alert on ML-labeled event: no cross-family credit; ML=FN, Heur=FP
        al_heur_on_ml = _make_alert("A-H-ON-ML", "RULE_SYN_SCAN", "10.0.0.10", 102.0)
        rep_h_on_ml = evaluate_benchmark(
            split="evaluation", expected_events=[ev_ml], alerts=[al_heur_on_ml]
        )
        assert rep_h_on_ml.ml_metrics is not None
        assert rep_h_on_ml.heuristic_metrics is not None
        self.assertEqual(rep_h_on_ml.ml_metrics.tp, 0)
        self.assertEqual(rep_h_on_ml.ml_metrics.fn, 1)
        self.assertEqual(rep_h_on_ml.heuristic_metrics.tp, 0)
        self.assertEqual(rep_h_on_ml.heuristic_metrics.fp, 1)

        # 4. ML alert on heuristic-labeled event: no cross-family credit; Heur=FN, ML=FP
        al_ml_on_h = _make_alert("A-ML-ON-H", "RULE_ML_ANOMALY", "10.0.0.20", 202.0)
        rep_ml_on_h = evaluate_benchmark(
            split="evaluation", expected_events=[ev_heur], alerts=[al_ml_on_h]
        )
        assert rep_ml_on_h.ml_metrics is not None
        assert rep_ml_on_h.heuristic_metrics is not None
        self.assertEqual(rep_ml_on_h.heuristic_metrics.tp, 0)
        self.assertEqual(rep_ml_on_h.heuristic_metrics.fn, 1)
        self.assertEqual(rep_ml_on_h.ml_metrics.tp, 0)
        self.assertEqual(rep_ml_on_h.ml_metrics.fp, 1)

        # 5, 9, 10, 11. Both families detect own events + duplicate unmatched ML FP
        al_ml_extra = _make_alert("A-ML-2", "RULE_ML_ANOMALY", "10.0.0.10", 103.0)
        rep_both = evaluate_benchmark(
            split="evaluation",
            expected_events=[ev_ml, ev_heur],
            alerts=[al_ml, al_ml_extra, al_heur],
        )
        assert rep_both.ml_metrics is not None
        assert rep_both.heuristic_metrics is not None
        self.assertEqual(rep_both.ml_metrics.tp, 1)
        self.assertEqual(rep_both.ml_metrics.fp, 1)
        self.assertEqual(rep_both.heuristic_metrics.tp, 1)
        self.assertEqual(rep_both.heuristic_metrics.fp, 0)
        self.assertEqual(rep_both.aggregate_metrics.tp, 2)
        self.assertEqual(rep_both.aggregate_metrics.fp, 1)
        self.assertEqual(rep_both.per_rule_metrics["RULE_ML_ANOMALY"].tp, 1)
        self.assertEqual(rep_both.per_rule_metrics["RULE_ML_ANOMALY"].fp, 1)

        # 6. Unmatched ML alert under unknown background -> observational, ml_metrics is None
        rep_unknown = evaluate_benchmark(
            split="evaluation",
            expected_events=[],
            alerts=[al_ml],
            background_policy="unknown",
        )
        self.assertIsNone(rep_unknown.ml_metrics)
        self.assertEqual(rep_unknown.observational_alert_count, 1)
        self.assertEqual(rep_unknown.observational_alerts_by_rule, {"RULE_ML_ANOMALY": 1})

        # 7. Unmatched ML alert under all_negative -> ML FP=1
        rep_all_neg = evaluate_benchmark(
            split="evaluation",
            expected_events=[],
            alerts=[al_ml],
            background_policy="all_negative",
        )
        assert rep_all_neg.ml_metrics is not None
        self.assertEqual(rep_all_neg.ml_metrics.fp, 1)
        self.assertIsNone(rep_all_neg.ml_metrics.tn)


if __name__ == "__main__":
    unittest.main()
