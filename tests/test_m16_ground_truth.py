"""Tests for M16 Stage 16.2 / 16.4 controlled activity ground-truth suite."""

import unittest

from netsentry.detection.suppression import AllowlistEntry
from netsentry.evaluation.benchmark import ExpectedEvent, evaluate_benchmark
from netsentry.evaluation.m16_ground_truth import (
    get_m16_ground_truth_scenarios,
    run_m16_ground_truth_suite,
)
from netsentry.evaluation.scenarios import SyntheticScenario, _pkt


class TestM16GroundTruthSuite(unittest.TestCase):
    """Verifies split isolation, structural diversity, benchmark integrity, and determinism."""

    def test_splits_isolated_structurally_distinct_and_payload_free(self) -> None:
        cal = get_m16_ground_truth_scenarios(split="calibration")
        ev = get_m16_ground_truth_scenarios(split="evaluation")
        expected_categories = {
            "beaconing",
            "traffic_volume",
            "syn_scan_fanout",
            "cross_rule_correlation",
        }

        self.assertEqual({s.category for s in cal}, expected_categories)
        self.assertEqual({s.category for s in ev}, expected_categories)
        self.assertEqual(len(cal), 31)
        self.assertEqual(len(ev), 31)

        cal_ids = {s.scenario_id for s in cal}
        ev_ids = {s.scenario_id for s in ev}
        self.assertEqual(cal_ids & ev_ids, set())

        cal_event_ids = {e.event_id for s in cal for e in s.expected_events}
        ev_event_ids = {e.event_id for s in ev for e in s.expected_events}
        self.assertEqual(cal_event_ids & ev_event_ids, set())

        # Structural diversity: evaluation is not an address-shifted clone of calibration
        cal_shapes = {
            (
                len(s.packets),
                tuple(sorted({p["length"] for p in s.packets})),
                tuple(sorted({p.get("dst_port") for p in s.packets if p.get("dst_port") is not None})),
            )
            for s in cal
        }
        ev_shapes = {
            (
                len(s.packets),
                tuple(sorted({p["length"] for p in s.packets})),
                tuple(sorted({p.get("dst_port") for p in s.packets if p.get("dst_port") is not None})),
            )
            for s in ev
        }
        self.assertNotEqual(cal_shapes, ev_shapes)
        self.assertGreater(len(ev_shapes - cal_shapes), len(ev) // 2)

        for scn in cal + ev:
            for pkt in scn.packets:
                self.assertNotIn("payload", pkt)
                self.assertNotIn("raw", pkt)

        with self.assertRaises(ValueError):
            get_m16_ground_truth_scenarios(split="invalid")

    def test_suite_determinism_attribution_conservation_and_unknown_isolation(
        self,
    ) -> None:
        res1 = run_m16_ground_truth_suite()
        res2 = run_m16_ground_truth_suite()
        self.assertEqual(res1.to_dict(), res2.to_dict())

        self.assertIn("calibration", res1.splits)
        self.assertIn("evaluation", res1.splits)
        self.assertGreater(res1.total_findings_evaluated, res1.total_alerts_emitted)
        self.assertGreater(res1.total_suppressed_by_cooldown, 0)
        self.assertGreater(res1.total_incidents_created, 0)

        # Conservation: split totals == category totals == rule totals (no double counting)
        split_tp = sum(r.aggregate_metrics.tp for r in res1.splits.values())
        split_fp = sum(r.aggregate_metrics.fp for r in res1.splits.values())
        split_fn = sum(r.aggregate_metrics.fn for r in res1.splits.values())
        split_tn = sum(r.aggregate_metrics.tn or 0 for r in res1.splits.values())
        split_unk = sum(r.observational_alert_count for r in res1.splits.values())

        self.assertEqual(sum(c.tp for c in res1.by_category.values()), split_tp)
        self.assertEqual(sum(c.fp for c in res1.by_category.values()), split_fp)
        self.assertEqual(sum(c.fn for c in res1.by_category.values()), split_fn)
        self.assertEqual(sum(c.tn for c in res1.by_category.values()), split_tn)
        self.assertEqual(sum(c.unknown_count for c in res1.by_category.values()), split_unk)

        self.assertEqual(sum(r.tp for r in res1.by_rule.values()), split_tp)
        self.assertEqual(sum(r.fp for r in res1.by_rule.values()), split_fp)
        self.assertEqual(sum(r.fn for r in res1.by_rule.values()), split_fn)
        self.assertEqual(sum(r.tn for r in res1.by_rule.values()), split_tn)
        self.assertEqual(sum(r.unknown_count for r in res1.by_rule.values()), split_unk)

        # Unknown windows never inflate TP/FP/FN/TN and are tracked in by_rule
        self.assertEqual(split_unk, 2)
        self.assertEqual(res1.by_rule["RULE_BEACONING"].unknown_count, 2)

    def test_benchmark_matching_boundaries_multi_rule_and_suppression_separation(
        self,
    ) -> None:
        # 1. Strict 1:1 matching, window boundaries, and cooldown-rearmed duplicate FP
        ev = ExpectedEvent(
            event_id="ev-1",
            scenario_id="scn-1",
            split="evaluation",
            rule_id="RULE_SYN_SCAN",
            source_ip="10.20.9.1",
            window_start=100.0,
            window_end=110.0,
            tolerance_seconds=1.0,
            expected_label="positive",
        )
        rep = evaluate_benchmark(
            split="evaluation",
            expected_events=[ev],
            alerts=[
                {"alert_id": "a1", "rule_id": "RULE_SYN_SCAN", "source_ip": "10.20.9.1", "first_seen": 111.0},
                {"alert_id": "a2", "rule_id": "RULE_SYN_SCAN", "source_ip": "10.20.9.1", "first_seen": 175.0},
                {"alert_id": "a3", "rule_id": "RULE_SYN_SCAN", "source_ip": "10.20.9.1", "first_seen": 99.9},
            ],
        )
        self.assertEqual(rep.aggregate_metrics.tp, 1)
        self.assertEqual(rep.aggregate_metrics.fp, 2)
        self.assertEqual(rep.aggregate_metrics.fn, 0)

        # 2. Two rules from one scenario with separate expected events + suppression separation
        sup_scn = SyntheticScenario(
            scenario_id="m16-eval-sup-test",
            split="evaluation",
            category="traffic_volume",
            description="Allowlisted outbound volume remains separate from TP/FP/FN/TN.",
            packets=tuple(
                _pkt(
                    ts=100.0 + i * 0.02,
                    src_ip="10.20.9.50",
                    dst_ip="203.0.113.50",
                    protocol="UDP",
                    src_port=55000,
                    dst_port=9000,
                    length=1200,
                )
                for i in range(105)
            ),
            expected_events=(
                ExpectedEvent(
                    event_id="m16-eval-sup-ev",
                    scenario_id="m16-eval-sup-test",
                    split="evaluation",
                    rule_id="RULE_TRAFFIC_VOLUME",
                    source_ip="10.20.9.50",
                    window_start=100.0,
                    window_end=105.0,
                    expected_label="positive",
                    expect_suppressed=True,
                ),
            ),
            allowlist_entries=(
                AllowlistEntry(
                    network="10.20.9.50/32",
                    direction="source",
                    rule_ids=frozenset({"RULE_TRAFFIC_VOLUME"}),
                    reason="Verified synthetic test allowlist",
                ),
            ),
        )
        sup_res = run_m16_ground_truth_suite([sup_scn])
        self.assertTrue(sup_res.scenarios[0].passed)
        self.assertEqual(sup_res.scenarios[0].alerts_emitted, 0)
        self.assertEqual(sup_res.scenarios[0].suppressed_by_allowlist, 1)
        m = sup_res.splits["evaluation"].aggregate_metrics
        self.assertEqual((m.tp, m.fp, m.fn, m.tn), (0, 0, 0, None))
        self.assertTrue(all(sr.verified for sr in sup_res.splits["evaluation"].suppression_results))


if __name__ == "__main__":
    unittest.main()
