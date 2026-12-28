"""Focused unit tests for the offline Batch 5C13 ML v2 feasibility experiment."""

from __future__ import annotations

import math
import unittest

from netsentry.features.feature_extractor import FEATURE_NAMES
from netsentry.ml.v2_experiment import (
    ExperimentSample,
    IsolationForestCandidate,
    R2_FEATURE_NAMES,
    R2RegimeRobustScorer,
    RobustMedianMadScorer,
    compute_session_balanced_weights,
    extract_r2_features,
)


def _sample(
    *,
    split: str = "calibration",
    label: str = "benign_observed",
    protocol: str = "TCP",
    pkts: float = 10.0,
    total_bytes: float = 1000.0,
    dur: float = 0.5,
) -> ExperimentSample:
    feats = {
        "total_packets": pkts,
        "total_bytes": total_bytes,
        "flow_duration": dur,
        "forward_packets": pkts / 2.0,
        "reverse_packets": pkts / 2.0,
        "forward_bytes": total_bytes * 0.2,
        "reverse_bytes": total_bytes * 0.8,
        "avg_packet_size": total_bytes / pkts,
        "packets_per_second": pkts / dur if dur > 0 else 0.0,
        "bytes_per_second": total_bytes / dur if dur > 0 else 0.0,
        "protocol_code": 1.0 if protocol == "TCP" else 2.0,
    }
    return ExperimentSample(
        session_id="SESS-test",
        flow_index=0,
        split=split,
        protocol=protocol,
        label=label,
        evidence_type="controlled_activity",
        confidence="medium",
        initiator_ip="127.0.0.1",
        responder_ip="127.0.0.1",
        responder_port=443,
        is_loopback=True,
        features=feats,
    )


class TestMlV2Experiment(unittest.TestCase):
    def test_fit_rejects_evaluation_and_non_benign_samples(self) -> None:
        eval_sample = _sample(split="evaluation", label="benign_observed")
        pos_sample = _sample(split="calibration", label="positive_controlled")
        for scorer in (RobustMedianMadScorer(), IsolationForestCandidate()):
            with self.assertRaises(ValueError):
                scorer.fit([eval_sample])
            with self.assertRaises(ValueError):
                scorer.fit([pos_sample])

    def test_zero_mad_handling_avoids_division_by_zero_and_stays_finite(self) -> None:
        # All 11 features identical -> every feature has MAD == 0.0
        cal = [_sample(pkts=2.0, total_bytes=150.0, dur=0.02) for _ in range(5)]
        scorer = RobustMedianMadScorer().fit(cal)
        self.assertEqual(len(scorer.zero_mad_features), len(FEATURE_NAMES))

        same_score = scorer.score_features(cal[0].features)
        self.assertEqual(same_score, 0.0)

        shifted = dict(cal[0].features)
        shifted["total_bytes"] = 5000.0
        shifted_score = scorer.score_features(shifted)
        self.assertTrue(math.isfinite(shifted_score))
        self.assertGreater(shifted_score, 0.0)

    def test_non_finite_features_rejected(self) -> None:
        cal = [_sample(pkts=10.0 + i, total_bytes=1000.0 + i * 50) for i in range(6)]
        robust = RobustMedianMadScorer().fit(cal)
        iforest = IsolationForestCandidate().fit(cal)

        bad_nan = dict(cal[0].features)
        bad_nan["flow_duration"] = float("nan")
        bad_inf = dict(cal[0].features)
        bad_inf["bytes_per_second"] = float("inf")

        for scorer in (robust, iforest):
            with self.assertRaises(ValueError):
                scorer.score_features(bad_nan)
            with self.assertRaises(ValueError):
                scorer.score_features(bad_inf)

    def test_isolation_forest_reproducible_with_fixed_seed(self) -> None:
        cal = [_sample(pkts=10.0 + i, total_bytes=1000.0 + i * 100) for i in range(10)]
        m1 = IsolationForestCandidate(random_state=42).fit(cal)
        m2 = IsolationForestCandidate(random_state=42).fit(cal)
        probe = _sample(pkts=50.0, total_bytes=50000.0).features
        self.assertEqual(m1.score_features(probe), m2.score_features(probe))

    def test_r2_features_zero_duration_zero_packet_zero_byte_and_no_mutation(self) -> None:
        raw = _sample(pkts=10.0, total_bytes=1000.0, dur=0.0).features
        raw_snapshot = dict(raw)
        r2_zero_dur = extract_r2_features(raw)
        self.assertEqual(raw, raw_snapshot)
        self.assertEqual(set(r2_zero_dur.keys()), set(R2_FEATURE_NAMES))
        self.assertTrue(all(math.isfinite(v) for v in r2_zero_dur.values()))
        self.assertEqual(r2_zero_dur["log_flow_duration"], 0.0)
        self.assertAlmostEqual(r2_zero_dur["log_floored_pps"], math.log1p(10.0 / 0.05))
        self.assertGreaterEqual(r2_zero_dur["fwd_pkt_ratio"], 0.0)
        self.assertLessEqual(r2_zero_dur["fwd_pkt_ratio"], 1.0)

        zero_all = {k: 0.0 for k in raw}
        zero_all["protocol_code"] = 1.0
        r2_zero = extract_r2_features(zero_all)
        self.assertEqual(r2_zero["fwd_pkt_ratio"], 0.0)
        self.assertEqual(r2_zero["fwd_byte_ratio"], 0.0)
        self.assertEqual(r2_zero["log_floored_pps"], 0.0)

    def test_r2_excludes_diagnostic_and_network_identity_fields(self) -> None:
        s1 = _sample(pkts=12.0, total_bytes=2000.0, dur=0.2)
        s2 = ExperimentSample(
            session_id="SESS-other",
            flow_index=99,
            split="calibration",
            protocol="TCP",
            label="benign_observed",
            evidence_type="controlled_activity",
            confidence="medium",
            initiator_ip="192.168.1.50",
            responder_ip="93.184.215.14",
            responder_port=8443,
            is_loopback=False,
            features=dict(s1.features),
        )
        cal = [_sample(pkts=10.0 + i, total_bytes=1000.0 + i * 200, dur=0.1 + i * 0.05) for i in range(6)]
        sc = R2RegimeRobustScorer(protocol="TCP").fit(cal)
        self.assertEqual(extract_r2_features(s1.features), extract_r2_features(s2.features))
        o1 = sc.score_features("TCP", s1.features)
        o2 = sc.score_features("TCP", s2.features)
        self.assertEqual(o1, o2)
        self.assertFalse(o1.abstained)

    def test_udp_low_packet_and_multi_packet_insufficient_support_abstain(self) -> None:
        cal_udp_small = [
            _sample(protocol="UDP", pkts=4.0, total_bytes=400.0, dur=0.2)
            for _ in range(5)
        ]
        sc_udp = R2RegimeRobustScorer(protocol="UDP").fit(cal_udp_small)
        self.assertIsNotNone(sc_udp.multi_udp_abstain_reason)

        low_out = sc_udp.score_features("UDP", _sample(protocol="UDP", pkts=2.0, total_bytes=150.0, dur=0.02).features)
        self.assertTrue(low_out.abstained)
        self.assertEqual(low_out.regime, "udp_low_packet")
        self.assertIn("insufficient_evidence", low_out.reason or "")

        multi_out = sc_udp.score_features("UDP", _sample(protocol="UDP", pkts=6.0, total_bytes=900.0, dur=0.5).features)
        self.assertTrue(multi_out.abstained)
        self.assertEqual(multi_out.regime, "udp_multi_packet")
        self.assertIn("insufficient_evidence", multi_out.reason or "")

    def test_session_balanced_weights_normalize_to_one(self) -> None:
        s_a = [_sample(pkts=10.0) for _ in range(8)]
        s_b = [
            ExperimentSample(
                session_id="SESS-b",
                flow_index=i,
                split="calibration",
                protocol="TCP",
                label="benign_observed",
                evidence_type="controlled_activity",
                confidence="medium",
                initiator_ip="127.0.0.1",
                responder_ip="127.0.0.1",
                responder_port=443,
                is_loopback=True,
                features=_sample(pkts=12.0).features,
            )
            for i in range(2)
        ]
        weights, summary = compute_session_balanced_weights(s_a + s_b)
        self.assertAlmostEqual(sum(weights), 1.0, places=6)
        self.assertAlmostEqual(summary["SESS-test"]["weighted_share"], 0.5, places=6)
        self.assertAlmostEqual(summary["SESS-b"]["weighted_share"], 0.5, places=6)


if __name__ == "__main__":
    unittest.main()
