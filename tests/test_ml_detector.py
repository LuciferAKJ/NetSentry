"""Unit tests for netsentry.ml.ml_detector and RuleEngine ML integration."""

from pathlib import Path
import tempfile
import unittest

import joblib
import numpy as np
import pandas as pd

from netsentry.detection.alert_manager import AlertManager, AlertSeverity
from netsentry.detection.rule_engine import RuleEngine
from netsentry.detection.rules import TrafficVolumeRule
from netsentry.features.feature_extractor import (
    FEATURE_NAMES,
    PROTOCOL_ENCODING,
    extract_flow_features,
)
from netsentry.features.flow_tracker import FlowKey, FlowRecord, FlowTracker
from netsentry.ml.dataset_loader import transform_unsw_nb15_features
from netsentry.ml.ml_detector import ML_RULE_ID, MLDetector


class _StubProbabilityModel:
    """Deterministic stub model returning a fixed attack probability."""

    def __init__(self, attack_prob: float) -> None:
        self._attack_prob = float(attack_prob)
        self.call_count = 0

    def predict_proba(self, x: pd.DataFrame) -> np.ndarray:
        self.call_count += 1
        n = len(x)
        return np.tile(
            np.array([[1.0 - self._attack_prob, self._attack_prob]]), (n, 1)
        )


class _ExplodingModel:
    """Stub model that raises an exception during inference."""

    def predict_proba(self, _x: pd.DataFrame) -> np.ndarray:
        raise RuntimeError("Simulated inference crash")


def _write_test_bundle(
    path: Path,
    model,
    threshold: float = 0.50,
    feature_names=None,
) -> Path:
    bundle = {
        "model": model,
        "feature_names": list(feature_names or FEATURE_NAMES),
        "protocol_encoding": dict(PROTOCOL_ENCODING),
        "model_name": "StubRF",
        "model_version": "1.0.0",
        "threshold": threshold,
        "dataset_name": "UNSW-NB15",
        "training_metadata": {},
    }
    joblib.dump(bundle, path)
    return path


def _sample_flow(total_packets: int = 3, total_bytes: int = 300) -> FlowRecord:
    key = FlowKey("192.168.1.70", 54321, "93.184.216.34", 443, "TCP")
    return FlowRecord(
        flow_key=key,
        initiator_ip="192.168.1.70",
        initiator_port=54321,
        responder_ip="93.184.216.34",
        responder_port=443,
        protocol="TCP",
        first_seen=100.0,
        last_seen=101.0,
        total_packets=total_packets,
        total_bytes=total_bytes,
        forward_packets=total_packets,
        forward_bytes=total_bytes,
        total_ip_bytes=total_bytes,
        forward_ip_bytes=total_bytes,
        ip_bytes_complete=True,
    )


class TestMLDetector(unittest.TestCase):
    """Tests MLDetector loading, predictions, thresholds, and error isolation."""

    def test_missing_and_corrupt_bundles_handled_safely(self) -> None:
        """Missing or corrupt bundles mark detector unavailable without crashing."""
        missing = MLDetector(bundle_path=Path("does_not_exist_model.joblib"))
        self.assertFalse(missing.is_available)
        self.assertIsNotNone(missing.load_error)

        res = missing.predict_flow(_sample_flow())
        self.assertFalse(res.success)
        self.assertIsNone(res.predicted_label)

        with tempfile.TemporaryDirectory() as tmpdir:
            corrupt = Path(tmpdir) / "corrupt.joblib"
            corrupt.write_text("bad-data", encoding="utf-8")
            det = MLDetector(bundle_path=corrupt)
            self.assertFalse(det.is_available)

            wrong_schema = _write_test_bundle(
                Path(tmpdir) / "wrong.joblib",
                _StubProbabilityModel(0.8),
                feature_names=["bad_col"],
            )
            det_wrong = MLDetector(bundle_path=wrong_schema)
            self.assertFalse(det_wrong.is_available)

    def test_normal_suspicious_and_threshold_override_behavior(self) -> None:
        """Predictions respect bundle threshold and threshold_override."""
        flow = _sample_flow()
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_path = _write_test_bundle(
                Path(tmpdir) / "model.joblib",
                _StubProbabilityModel(0.65),
                threshold=0.50,
            )
            det_low = MLDetector(bundle_path=bundle_path)
            self.assertTrue(det_low.is_available)
            res_suspicious = det_low.predict_flow(flow)
            self.assertTrue(res_suspicious.success)
            self.assertEqual(res_suspicious.predicted_label, 1)
            self.assertTrue(res_suspicious.is_suspicious)
            self.assertAlmostEqual(res_suspicious.probability or 0.0, 0.65)

            det_high = MLDetector(
                bundle_path=bundle_path, threshold_override=0.80
            )
            res_normal = det_high.predict_flow(flow)
            self.assertTrue(res_normal.success)
            self.assertEqual(res_normal.predicted_label, 0)
            self.assertFalse(res_normal.is_suspicious)

    def test_malformed_features_and_prediction_failures_not_treated_as_benign(
        self,
    ) -> None:
        """Malformed inputs and inference crashes return success=False and label=None."""
        with tempfile.TemporaryDirectory() as tmpdir:
            valid_path = _write_test_bundle(
                Path(tmpdir) / "valid.joblib", _StubProbabilityModel(0.2)
            )
            det = MLDetector(bundle_path=valid_path)

            self.assertFalse(det.predict_features({"wrong": 1}).success)
            self.assertFalse(det.predict_features([1, 2, 3]).success)
            bad_dict = {name: 1.0 for name in FEATURE_NAMES}
            bad_dict["flow_duration"] = float("nan")
            bad_res = det.predict_features(bad_dict)
            self.assertFalse(bad_res.success)
            self.assertIsNone(bad_res.predicted_label)

            exploding_path = _write_test_bundle(
                Path(tmpdir) / "exploding.joblib", _ExplodingModel()
            )
            det_err = MLDetector(bundle_path=exploding_path)
            with self.assertLogs("netsentry.ml.ml_detector", level="ERROR"):
                err_res = det_err.predict_flow(_sample_flow())
            self.assertFalse(err_res.success)
            self.assertIsNone(err_res.predicted_label)
            self.assertIn("Simulated inference crash", err_res.error or "")

    def test_rule_engine_continues_when_ml_unavailable(self) -> None:
        """Rule-based detection works normally even if ML bundle is missing."""
        missing_ml = MLDetector(bundle_path=Path("missing_ml_bundle.joblib"))
        vol_rule = TrafficVolumeRule(max_packets=2, max_bytes=100_000)
        engine = RuleEngine(rules=[vol_rule], ml_detector=missing_ml)

        pkt = {
            "timestamp": 100.0,
            "src_ip": "192.168.1.70",
            "dst_ip": "8.8.8.8",
            "protocol": "UDP",
            "src_port": 50000,
            "dst_port": 53,
            "length": 64,
        }
        res1 = engine.process_packet(pkt)
        res2 = engine.process_packet({**pkt, "timestamp": 100.5})

        # Active packets do not invoke ML; rule alert still fires
        self.assertEqual(res1.rule_errors, {})
        self.assertEqual(len(res2.alerts_created), 1)
        self.assertEqual(res2.alerts_created[0].rule_id, "RULE_TRAFFIC_VOLUME")

        # On flow completion, unavailable ML reports error explicitly
        flush_res = engine.flush_ml_flows(expire_active=True)
        self.assertIn(ML_RULE_ID, flush_res.rule_errors)
        self.assertEqual(engine.ml_errors_count, 1)

    def test_ml_and_rule_alerts_share_alert_manager(self) -> None:
        """ML and rule alerts use the same AlertManager, ID sequence, and cooldown."""
        with tempfile.TemporaryDirectory() as tmpdir:
            model = _StubProbabilityModel(0.92)
            bundle_path = _write_test_bundle(
                Path(tmpdir) / "suspicious.joblib",
                model,
                threshold=0.50,
            )
            ml_detector = MLDetector(
                bundle_path=bundle_path,
                min_flow_packets=2,
                severity=AlertSeverity.HIGH,
            )
            alert_manager = AlertManager(cooldown_seconds=60.0)
            vol_rule = TrafficVolumeRule(max_packets=2, max_bytes=100_000)
            engine = RuleEngine(
                rules=[vol_rule],
                alert_manager=alert_manager,
                ml_detector=ml_detector,
                flow_tracker=FlowTracker(idle_timeout=10.0),
            )

            pkt = {
                "timestamp": 200.0,
                "src_ip": "192.168.1.70",
                "dst_ip": "93.184.216.34",
                "protocol": "UDP",
                "src_port": 54321,
                "dst_port": 443,
                "length": 100,
                "ip_length": 86,
            }
            engine.process_packet(pkt)
            res2 = engine.process_packet({**pkt, "timestamp": 200.5})

            # Active flow triggers only rule alert; ML is not invoked per packet
            loaded_model = ml_detector._bundle["model"]
            assert loaded_model is not None
            self.assertEqual(loaded_model.call_count, 0)
            self.assertEqual([a.rule_id for a in res2.alerts_created], ["RULE_TRAFFIC_VOLUME"])

            # Idle-expire the flow via a later packet -> ML scores completed flow once
            res_expire = engine.process_packet(
                {
                    "timestamp": 215.0,
                    "src_ip": "192.168.1.70",
                    "dst_ip": "1.1.1.1",
                    "protocol": "UDP",
                    "src_port": 55555,
                    "dst_port": 53,
                    "length": 64,
                    "ip_length": 50,
                }
            )
            self.assertEqual(loaded_model.call_count, 1)
            self.assertEqual(alert_manager.alert_count, 2)
            self.assertEqual(
                [a.alert_id for a in alert_manager.get_alerts()],
                ["ALERT-000002", "ALERT-000001"],
            )
            ml_alert = [
                a for a in res_expire.alerts_created if a.rule_id == ML_RULE_ID
            ][0]
            self.assertEqual(ml_alert.evidence["model_name"], "StubRF")
            self.assertEqual(ml_alert.evidence["model_version"], "1.0.0")
            self.assertEqual(ml_alert.evidence["predicted_class"], 1)
            self.assertAlmostEqual(ml_alert.evidence["probability"], 0.92)
            self.assertAlmostEqual(ml_alert.evidence["threshold"], 0.50)
            self.assertEqual(ml_alert.evidence["initiator_port"], 54321)
            self.assertEqual(ml_alert.evidence["responder_port"], 443)
            self.assertEqual(ml_alert.evidence["forward_packets"], 2)
            self.assertEqual(ml_alert.evidence["reverse_packets"], 0)
            self.assertEqual(ml_alert.evidence["forward_bytes"], 172)
            self.assertEqual(ml_alert.evidence["reverse_bytes"], 0)
            self.assertEqual(ml_alert.evidence["avg_packet_size"], 86.0)
            self.assertEqual(ml_alert.evidence["packets_per_second"], 4.0)
            self.assertEqual(ml_alert.evidence["bytes_per_second"], 344.0)

            # A second completed flow for the same pair within 60s is cooldown-suppressed
            engine.process_packet({**pkt, "timestamp": 216.0})
            engine.process_packet({**pkt, "timestamp": 216.5})
            flush_res = engine.flush_ml_flows(expire_active=True)
            self.assertEqual(flush_res.alerts_created, [])
            self.assertEqual(flush_res.suppressed_count, 1)

    def test_ml_not_invoked_per_packet_and_completed_flow_scored_once(self) -> None:
        """ML scores each completed flow at most once and stays bounded."""
        with tempfile.TemporaryDirectory() as tmpdir:
            model = _StubProbabilityModel(0.10)
            bundle_path = _write_test_bundle(
                Path(tmpdir) / "benign.joblib", model, threshold=0.50
            )
            det = MLDetector(bundle_path=bundle_path, min_flow_packets=1)
            engine = RuleEngine(
                rules=[],
                ml_detector=det,
                flow_tracker=FlowTracker(idle_timeout=5.0),
                max_scored_flows=2,
            )

            loaded_model = det._bundle["model"]
            assert loaded_model is not None

            # 5 packets in one active flow -> 0 ML calls
            for idx in range(5):
                engine.process_packet(
                    {
                        "timestamp": 100.0 + idx * 0.2,
                        "src_ip": "10.0.0.1",
                        "dst_ip": "10.0.0.2",
                        "protocol": "UDP",
                        "src_port": 50000,
                        "dst_port": 80,
                        "length": 100,
                        "ip_length": 86,
                    }
                )
            self.assertEqual(loaded_model.call_count, 0)

            # Expire flow -> 1 ML call; repeated flush does not re-score
            engine.flush_ml_flows(current_time=110.0)
            self.assertEqual(loaded_model.call_count, 1)
            engine.flush_ml_flows(current_time=120.0)
            self.assertEqual(loaded_model.call_count, 1)

            # Disabled ML skips scoring even on flush
            engine.ml_enabled = False
            engine.process_packet(
                {
                    "timestamp": 200.0,
                    "src_ip": "10.0.0.3",
                    "dst_ip": "10.0.0.4",
                    "protocol": "UDP",
                    "src_port": 50001,
                    "dst_port": 53,
                    "length": 64,
                }
            )
            engine.flush_ml_flows(expire_active=True)
            self.assertEqual(loaded_model.call_count, 1)

            # Bounded _scored_flows respects max_scored_flows=2
            engine.ml_enabled = True
            for idx in range(4):
                for dt in (0.0, 0.5):
                    engine.process_packet(
                        {
                            "timestamp": 300.0 + idx * 10.0 + dt,
                            "src_ip": "10.0.1.1",
                            "dst_ip": f"10.0.1.{idx + 10}",
                            "protocol": "UDP",
                            "src_port": 51000 + idx,
                            "dst_port": 53,
                            "length": 64,
                            "ip_length": 50,
                        }
                    )
            engine.flush_ml_flows(expire_active=True)
            self.assertLessEqual(len(engine._scored_flows), 2)

    def test_ml_inference_failure_recorded_on_completed_flow(self) -> None:
        """Inference exceptions on completed flows record errors and never count as benign."""
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_path = _write_test_bundle(
                Path(tmpdir) / "exploding.joblib", _ExplodingModel()
            )
            det = MLDetector(bundle_path=bundle_path)
            engine = RuleEngine(rules=[], ml_detector=det)
            engine.process_packet(
                {
                    "timestamp": 100.0,
                    "src_ip": "192.168.1.70",
                    "dst_ip": "8.8.8.8",
                    "protocol": "UDP",
                    "src_port": 50000,
                    "dst_port": 53,
                    "length": 64,
                    "ip_length": 50,
                }
            )
            engine.process_packet(
                {
                    "timestamp": 100.5,
                    "src_ip": "192.168.1.70",
                    "dst_ip": "8.8.8.8",
                    "protocol": "UDP",
                    "src_port": 50000,
                    "dst_port": 53,
                    "length": 64,
                    "ip_length": 50,
                }
            )
            with self.assertLogs("netsentry.ml.ml_detector", level="ERROR"):
                res = engine.flush_ml_flows(expire_active=True)
            self.assertIn(ML_RULE_ID, res.rule_errors)
            self.assertEqual(engine.ml_errors_count, 1)
            self.assertEqual(engine.ml_alerts_count, 0)

    def test_feature_semantic_alignment_with_unsw_transformer(self) -> None:
        """Live feature extraction and UNSW-NB15 transform agree on zero-duration and protocol codes."""
        flow = FlowRecord(
            flow_key=FlowKey("192.168.1.70", 54321, "93.184.216.34", 443, "TCP"),
            initiator_ip="192.168.1.70",
            initiator_port=54321,
            responder_ip="93.184.216.34",
            responder_port=443,
            protocol="TCP",
            first_seen=100.0,
            last_seen=100.0,
            total_packets=2,
            total_bytes=200,
            forward_packets=1,
            reverse_packets=1,
            forward_bytes=80,
            reverse_bytes=120,
        )
        live_feats = extract_flow_features(flow)
        unsw_df = pd.DataFrame(
            [
                {
                    "dur": 0.0,
                    "proto": "tcp",
                    "spkts": 1,
                    "dpkts": 1,
                    "sbytes": 80,
                    "dbytes": 120,
                }
            ]
        )
        unsw_feats = transform_unsw_nb15_features(unsw_df).iloc[0].to_dict()
        for name in FEATURE_NAMES:
            self.assertEqual(live_feats[name], unsw_feats[name])

    def test_incomplete_ip_bytes_rejected_safely_without_l2_fallback_or_alert(self) -> None:
        """Flows missing ip_length fail ML extraction safely without falling back to L2 or altering rules."""
        from netsentry.dashboard.serializers import serialize_flow

        with tempfile.TemporaryDirectory() as tmpdir:
            model = _StubProbabilityModel(0.95)
            bundle_path = _write_test_bundle(Path(tmpdir) / "m.joblib", model, threshold=0.50)
            det = MLDetector(bundle_path=bundle_path)
            vol_rule = TrafficVolumeRule(max_packets=2, max_bytes=100_000)
            engine = RuleEngine(rules=[vol_rule], ml_detector=det, ml_enabled=True)

            # Packet metadata without ip_length -> TrafficVolumeRule still fires on L2 length
            p1 = {
                "timestamp": 100.0,
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "protocol": "UDP",
                "src_port": 50000,
                "dst_port": 53,
                "length": 100,
            }
            engine.process_packet(p1)
            r2 = engine.process_packet({**p1, "timestamp": 100.5})
            self.assertEqual([a.rule_id for a in r2.alerts_created], ["RULE_TRAFFIC_VOLUME"])

            # Serialized flow still reports L2 total_bytes=200
            active = engine.flow_tracker.get_active_flows()[0]
            self.assertFalse(active.ip_bytes_complete)
            self.assertEqual(serialize_flow(active)["total_bytes"], 200)

            # ML scoring rejects incomplete flow safely: no model call, no ML alert, error recorded
            ml_res = det.predict_flow(active)
            self.assertFalse(ml_res.success)
            self.assertIsNone(ml_res.predicted_label)
            self.assertEqual(model.call_count, 0)

            flush_res = engine.flush_ml_flows(expire_active=True)
            self.assertEqual(flush_res.alerts_created, [])
            self.assertIn(ML_RULE_ID, flush_res.rule_errors)
            self.assertEqual(engine.ml_alerts_count, 0)
            self.assertEqual(model.call_count, 0)


if __name__ == "__main__":
    unittest.main()
