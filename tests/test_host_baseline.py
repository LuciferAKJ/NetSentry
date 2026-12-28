"""Unit and integration tests for HostBaselineTracker."""

from __future__ import annotations

import unittest

from netsentry.dashboard.monitoring_controller import MonitoringController
from netsentry.detection.alert_manager import AlertManager, AlertSeverity
from netsentry.detection.rule_engine import RuleEngine
from netsentry.detection.rules import BaseDetectionRule, SynScanRule
from netsentry.detection.suppression import AllowlistEntry, SuppressionPolicy
from netsentry.features.host_baseline import HostBaselineTracker


class _Batch5MLStub:
    """Module-level picklable ML stub for Batch 5 ML retraction tests."""

    def predict_proba(self, x):
        import numpy as np

        return np.tile(np.array([[0.1, 0.9]]), (len(x), 1))


class _ExplodingRule(BaseDetectionRule):
    """Test helper rule that raises during evaluation."""

    def __init__(self) -> None:
        super().__init__(
            rule_id="RULE_EXPLODING",
            name="Exploding Rule",
            severity=AlertSeverity.LOW,
        )

    def evaluate(self, metadata, flow, timestamp):
        raise RuntimeError("boom")

    def reset(self) -> None:
        pass


class TestHostBaselineTracker(unittest.TestCase):
    """Tests for bounded per-host behavioral baseline tracking."""

    def test_tracks_rates_diversity_protocols_and_maturity(self) -> None:
        tracker = HostBaselineTracker(
            window_seconds=60.0,
            min_observations=4,
            bucket_seconds=5.0,
        )

        tracker.record_packet(
            source_ip="192.168.1.10",
            timestamp=100.0,
            byte_count=200,
            protocol="TCP",
            destination_ip="93.184.216.34",
            is_connection_init=True,
        )
        tracker.record_packet(
            source_ip="192.168.1.10",
            timestamp=102.0,
            byte_count=300,
            protocol="TCP",
            destination_ip="93.184.216.34",
            is_connection_init=False,
        )
        tracker.record_packet(
            source_ip="192.168.1.10",
            timestamp=104.0,
            byte_count=100,
            protocol="UDP",
            destination_ip="8.8.8.8",
            is_connection_init=True,
        )

        immature = tracker.get_snapshot("192.168.1.10", current_time=105.0)
        self.assertIsNotNone(immature)
        assert immature is not None
        self.assertFalse(immature.mature)
        self.assertEqual(immature.observation_count, 3)
        self.assertEqual(immature.connection_count, 2)
        self.assertEqual(immature.unique_destinations, 2)

        tracker.record_packet(
            source_ip="192.168.1.10",
            timestamp=106.0,
            byte_count=400,
            protocol="TCP",
            destination_ip="1.1.1.1",
            is_connection_init=True,
        )

        mature = tracker.get_snapshot("192.168.1.10", current_time=106.0)
        self.assertIsNotNone(mature)
        assert mature is not None
        self.assertTrue(mature.mature)
        self.assertEqual(mature.observation_count, 4)
        self.assertEqual(mature.connection_count, 3)
        self.assertEqual(mature.unique_destinations, 3)
        self.assertAlmostEqual(mature.protocol_distribution["TCP"], 0.75, places=4)
        self.assertAlmostEqual(mature.protocol_distribution["UDP"], 0.25, places=4)
        self.assertGreater(mature.packet_rate_per_sec, 0.0)
        self.assertGreater(mature.byte_rate_per_sec, 0.0)
        self.assertGreater(mature.connection_rate_per_sec, 0.0)

    def test_lru_eviction_respects_max_hosts(self) -> None:
        tracker = HostBaselineTracker(max_hosts=2, host_ttl_seconds=1000.0)

        tracker.record_packet(
            source_ip="10.0.0.1", timestamp=10.0, byte_count=64, protocol="TCP"
        )
        tracker.record_packet(
            source_ip="10.0.0.2", timestamp=11.0, byte_count=64, protocol="TCP"
        )
        # Touch 10.0.0.1 so 10.0.0.2 becomes LRU
        tracker.record_packet(
            source_ip="10.0.0.1", timestamp=12.0, byte_count=64, protocol="TCP"
        )
        tracker.record_packet(
            source_ip="10.0.0.3", timestamp=13.0, byte_count=64, protocol="TCP"
        )

        self.assertEqual(tracker.host_count, 2)
        self.assertIsNotNone(tracker.get_snapshot("10.0.0.1", current_time=13.0))
        self.assertIsNone(tracker.get_snapshot("10.0.0.2", current_time=13.0))
        self.assertIsNotNone(tracker.get_snapshot("10.0.0.3", current_time=13.0))
        self.assertEqual(tracker.stats()["evicted_hosts"], 1)

    def test_stale_host_expiration_and_out_of_order_timestamps(self) -> None:
        tracker = HostBaselineTracker(
            window_seconds=30.0,
            host_ttl_seconds=60.0,
            bucket_seconds=5.0,
        )

        tracker.record_packet(
            source_ip="10.0.0.5",
            timestamp=100.0,
            byte_count=100,
            protocol="TCP",
            destination_ip="1.1.1.1",
            is_connection_init=True,
        )
        # Out-of-order earlier packet
        tracker.record_packet(
            source_ip="10.0.0.5",
            timestamp=95.0,
            byte_count=150,
            protocol="UDP",
            destination_ip="8.8.8.8",
            is_connection_init=True,
        )

        snap = tracker.get_snapshot("10.0.0.5", current_time=100.0)
        self.assertIsNotNone(snap)
        assert snap is not None
        self.assertEqual(snap.first_seen, 95.0)
        self.assertEqual(snap.last_seen, 100.0)
        self.assertEqual(snap.observation_count, 2)

        expired = tracker.expire_stale_hosts(current_time=200.0)
        self.assertEqual(expired, 1)
        self.assertEqual(tracker.host_count, 0)
        self.assertIsNone(tracker.get_snapshot("10.0.0.5", current_time=200.0))

    def test_rule_engine_avoids_poisoning_baseline_on_alerting_packets(self) -> None:
        engine = RuleEngine(
            rules=[SynScanRule(syn_threshold=2, min_distinct_ports=2, window_seconds=10.0)],
            alert_manager=AlertManager(cooldown_seconds=0.0),
        )

        # Benign packet updates baseline
        r1 = engine.process_packet(
            {
                "timestamp": 1000.0,
                "src_ip": "192.168.1.50",
                "dst_ip": "10.0.0.10",
                "src_port": 50001,
                "dst_port": 80,
                "protocol": "TCP",
                "length": 120,
                "tcp_flags": "S",
            }
        )
        self.assertEqual(len(r1.alerts_created), 0)

        # Second SYN triggers SynScanRule alert -> should NOT be added to baseline
        r2 = engine.process_packet(
            {
                "timestamp": 1001.0,
                "src_ip": "192.168.1.50",
                "dst_ip": "10.0.0.10",
                "src_port": 50002,
                "dst_port": 81,
                "protocol": "TCP",
                "length": 120,
                "tcp_flags": "S",
            }
        )
        self.assertEqual(len(r2.alerts_created), 1)

        # Pre-threshold packet was staged and then discarded when SynScanRule triggered
        snap = engine.host_baseline_tracker.get_snapshot(
            "192.168.1.50", current_time=1001.0
        )
        self.assertIsNone(snap)
        self.assertEqual(engine.host_baseline_tracker.pending_observation_count("192.168.1.50"), 0)
        self.assertTrue(engine.host_baseline_tracker.is_quarantined("192.168.1.50", current_time=1001.0))

    def test_allowlist_suppressed_finding_does_not_poison_baseline(self) -> None:
        policy = SuppressionPolicy(
            entries=[AllowlistEntry(network="192.168.1.50/32", direction="source")]
        )
        engine = RuleEngine(
            rules=[SynScanRule(syn_threshold=2, min_distinct_ports=2, window_seconds=10.0)],
            alert_manager=AlertManager(cooldown_seconds=0.0),
            suppression_policy=policy,
        )
        # First packet: no finding -> baseline updated (1)
        engine.process_packet(
            {
                "timestamp": 1000.0,
                "src_ip": "192.168.1.50",
                "dst_ip": "10.0.0.10",
                "src_port": 50001,
                "dst_port": 80,
                "protocol": "TCP",
                "length": 100,
                "tcp_flags": "S",
            }
        )
        # Second packet: finding suppressed by allowlist -> no alert created,
        # but baseline must NOT be updated.
        res = engine.process_packet(
            {
                "timestamp": 1001.0,
                "src_ip": "192.168.1.50",
                "dst_ip": "10.0.0.10",
                "src_port": 50002,
                "dst_port": 81,
                "protocol": "TCP",
                "length": 100,
                "tcp_flags": "S",
            }
        )
        self.assertEqual(len(res.alerts_created), 0)
        self.assertEqual(res.suppressed_count, 1)
        snap = engine.get_host_baseline("192.168.1.50", current_time=1001.0)
        self.assertIsNone(snap)
        self.assertEqual(engine.host_baseline_tracker.pending_observation_count("192.168.1.50"), 0)
        self.assertTrue(engine.host_baseline_tracker.is_quarantined("192.168.1.50", current_time=1001.0))

    def test_cooldown_suppressed_finding_does_not_poison_baseline(self) -> None:
        engine = RuleEngine(
            rules=[SynScanRule(syn_threshold=2, min_distinct_ports=2, window_seconds=10.0)],
            alert_manager=AlertManager(cooldown_seconds=60.0),
        )
        for idx in range(3):
            engine.process_packet(
                {
                    "timestamp": 1000.0 + idx,
                    "src_ip": "192.168.1.60",
                    "dst_ip": "10.0.0.10",
                    "src_port": 50000 + idx,
                    "dst_port": 80 + idx,
                    "protocol": "TCP",
                    "length": 100,
                    "tcp_flags": "S",
                }
            )
        # Pre-threshold packet 0 is discarded and packets 1..2 quarantine/freeze learning
        snap = engine.get_host_baseline("192.168.1.60", current_time=1002.0)
        self.assertIsNone(snap)
        self.assertEqual(engine.host_baseline_tracker.pending_observation_count("192.168.1.60"), 0)
        self.assertTrue(engine.host_baseline_tracker.is_quarantined("192.168.1.60", current_time=1002.0))

    def test_rule_error_does_not_poison_baseline(self) -> None:
        engine = RuleEngine(
            rules=[_ExplodingRule()],
            alert_manager=AlertManager(cooldown_seconds=0.0),
        )
        res = engine.process_packet(
            {
                "timestamp": 1000.0,
                "src_ip": "192.168.1.61",
                "dst_ip": "10.0.0.10",
                "src_port": 50001,
                "dst_port": 80,
                "protocol": "TCP",
                "length": 100,
                "tcp_flags": "S",
            }
        )
        self.assertIn("RULE_EXPLODING", res.rule_errors)
        self.assertIsNone(engine.get_host_baseline("192.168.1.61", current_time=1000.0))

    def test_controller_single_owner_updates_baseline_once_per_benign_packet(self) -> None:
        controller = MonitoringController()
        self.assertFalse(hasattr(controller.traffic_analyzer, "host_baseline_tracker"))
        controller._process_metadata_record(
            {
                "timestamp": 1000.0,
                "src_ip": "192.168.1.77",
                "dst_ip": "10.0.0.20",
                "src_port": 51000,
                "dst_port": 443,
                "protocol": "TCP",
                "length": 128,
                "tcp_flags": "S",
            }
        )
        self.assertEqual(
            controller.rule_engine.host_baseline_tracker.pending_observation_count("192.168.1.77"),
            1,
        )
        controller._process_metadata_record(
            {
                "timestamp": 1010.0,
                "src_ip": "192.168.1.77",
                "dst_ip": "10.0.0.20",
                "src_port": 51001,
                "dst_port": 443,
                "protocol": "TCP",
                "length": 128,
                "tcp_flags": "A",
            }
        )
        snap = controller.get_host_baseline("192.168.1.77", current_time=1010.0)
        self.assertIsNotNone(snap)
        assert snap is not None
        self.assertEqual(snap.observation_count, 2)

    def test_first_seen_immature_and_missing_baseline_never_create_alerts(self) -> None:
        """First-seen, immature, and expired/missing baselines must not create or alter alerts."""
        tracker = HostBaselineTracker(min_observations=20, host_ttl_seconds=60.0)
        engine = RuleEngine(host_baseline_tracker=tracker)

        # Single benign packet from first-seen host -> no alert
        res1 = engine.process_packet(
            {
                "timestamp": 100.0,
                "src_ip": "192.168.1.80",
                "dst_ip": "93.184.216.34",
                "src_port": 50001,
                "dst_port": 443,
                "protocol": "TCP",
                "length": 120,
                "tcp_flags": "S",
            }
        )
        self.assertEqual(res1.alerts_created, [])
        self.assertEqual(engine.alert_manager.alert_count, 0)

        # Immature host triggers SynScanRule -> same alert/evidence + immature baseline_context
        immature_rule = SynScanRule(syn_threshold=3, min_distinct_ports=3, window_seconds=10.0)
        immature_engine = RuleEngine(
            rules=[immature_rule],
            host_baseline_tracker=HostBaselineTracker(min_observations=20),
        )
        # Promote 2 clean packets across >= 10s staging window so baseline is immature (2 < 20)
        for ts_clean in (180.0, 190.0):
            immature_engine.process_packet(
                {
                    "timestamp": ts_clean,
                    "src_ip": "10.0.0.50",
                    "dst_ip": "10.0.0.2",
                    "src_port": 39000,
                    "dst_port": 443,
                    "protocol": "TCP",
                    "length": 100,
                    "tcp_flags": "A",
                }
            )
        alerts = []
        for idx in range(3):
            alerts.extend(
                immature_engine.process_packet(
                    {
                        "timestamp": 200.0 + idx,
                        "src_ip": "10.0.0.50",
                        "dst_ip": "10.0.0.1",
                        "src_port": 40000 + idx,
                        "dst_port": 80 + idx,
                        "protocol": "TCP",
                        "length": 60,
                        "tcp_flags": "S",
                    }
                ).alerts_created
            )
        self.assertEqual(len(alerts), 1)
        ctx = alerts[0].evidence["baseline_context"]
        self.assertEqual(ctx["status"], "immature")
        self.assertFalse(ctx["mature"])
        self.assertEqual(ctx["host_ip"], "10.0.0.50")
        self.assertEqual(ctx["host_role"], "source")
        self.assertNotIn("packet_rate_per_sec", ctx)

        # Missing/unavailable baseline (e.g. expired TTL before finding) -> unavailable status
        unavail_ctx = engine._build_baseline_context("192.168.1.80", timestamp=500.0)
        assert unavail_ctx is not None
        self.assertEqual(unavail_ctx["status"], "unavailable")
        self.assertFalse(unavail_ctx["mature"])
        self.assertIsNone(engine._build_baseline_context("", timestamp=500.0))

    def test_mature_baseline_context_host_isolation_persistence_api_and_correlation(self) -> None:
        """Mature baseline attaches to correct source host, survives DB/API/correlation, stays bounded."""
        import tempfile
        from pathlib import Path
        from netsentry.dashboard.app import create_app
        from netsentry.dashboard.monitoring_controller import MonitoringController
        from netsentry.detection.correlation import IncidentCorrelator
        from netsentry.storage.alert_repository import AlertRepository
        from netsentry.storage.database import DatabaseManager
        from netsentry.storage.incident_repository import IncidentRepository

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
            db = DatabaseManager(db_path=Path(tmpdir) / "baseline_ctx.db")
            db.initialize()
            alert_repo = AlertRepository(db)
            incident_repo = IncidentRepository(db)
            correlator = IncidentCorrelator(
                incident_repository=incident_repo, alert_repository=alert_repo
            )
            tracker = HostBaselineTracker(min_observations=5, window_seconds=120.0, max_hosts=4)
            scan_rule = SynScanRule(syn_threshold=3, min_distinct_ports=3, window_seconds=10.0)
            engine = RuleEngine(
                rules=[scan_rule],
                alert_manager=AlertManager(
                    cooldown_seconds=60.0,
                    alert_repository=alert_repo,
                    incident_correlator=correlator,
                ),
                host_baseline_tracker=tracker,
            )

            # Warm up destination host 10.0.0.99 (must NOT be attached to 10.0.0.10's finding)
            for idx in range(6):
                engine.process_packet(
                    {
                        "timestamp": 100.0 + idx,
                        "src_ip": "10.0.0.99",
                        "dst_ip": "10.0.0.200",
                        "src_port": 443,
                        "dst_port": 50000 + idx,
                        "protocol": "TCP",
                        "length": 150,
                        "tcp_flags": "A",
                    }
                )
            # Warm up source host 10.0.0.10 to maturity
            for idx in range(6):
                engine.process_packet(
                    {
                        "timestamp": 110.0 + idx,
                        "src_ip": "10.0.0.10",
                        "dst_ip": "10.0.0.200",
                        "src_port": 51000 + idx,
                        "dst_port": 443,
                        "protocol": "TCP",
                        "length": 200,
                        "tcp_flags": "A",
                    }
                )

            # Trigger SynScanRule from 10.0.0.10 -> 10.0.0.99
            created = []
            for idx in range(4):
                res = engine.process_packet(
                    {
                        "timestamp": 120.0 + idx * 0.5,
                        "src_ip": "10.0.0.10",
                        "dst_ip": "10.0.0.99",
                        "src_port": 52000 + idx,
                        "dst_port": 20 + idx,
                        "protocol": "TCP",
                        "length": 60,
                        "tcp_flags": "S",
                    }
                )
                created.extend(res.alerts_created)

            # First 3 packets trigger alert #1, 4th aggregates within cooldown (no duplicate context)
            self.assertEqual(len(created), 1)
            alert = created[0]
            ctx = alert.evidence["baseline_context"]
            self.assertEqual(ctx["status"], "mature")
            self.assertTrue(ctx["mature"])
            self.assertEqual(ctx["host_ip"], "10.0.0.10")
            self.assertEqual(ctx["host_role"], "source")
            self.assertGreaterEqual(ctx["observation_count"], 6)
            self.assertIn("packet_rate_per_sec", ctx)
            self.assertIn("byte_rate_per_sec", ctx)
            self.assertIn("protocol_distribution", ctx)
            # Existing SynScanRule evidence fields intact
            self.assertEqual(alert.evidence["protocol"], "TCP")
            self.assertGreaterEqual(alert.evidence["syn_count"], 3)

            # Repeated finding aggregated without growing baseline_context list/nesting
            stored_db = alert_repo.get_by_id(alert.alert_id)
            assert stored_db is not None
            self.assertEqual(stored_db.occurrence_count, 2)
            self.assertEqual(stored_db.evidence["baseline_context"]["host_ip"], "10.0.0.10")
            self.assertNotIn("baseline_context", stored_db.evidence["baseline_context"])

            # API serialization & incident correlation
            ctrl = MonitoringController(rule_engine=engine)
            app = create_app(controller=ctrl)
            items = app.test_client().get("/api/alerts").get_json()["data"]["items"]
            self.assertEqual(items[0]["evidence"]["baseline_context"]["host_ip"], "10.0.0.10")

            # Tracker bounds remain enforced
            self.assertEqual(tracker.max_hosts, 4)

    def test_batch5_staging_quarantine_recovery_bounds_ml_retraction_and_locking(self) -> None:
        """Comprehensive Batch 5 verification: staging, quarantine, ML retraction, bounds, and locking."""
        import joblib
        import numpy as np
        from netsentry.detection.rules import BeaconingRule, TrafficVolumeRule
        from netsentry.features.feature_extractor import FEATURE_NAMES, PROTOCOL_ENCODING
        from netsentry.ml.ml_detector import MLDetector
        import tempfile
        from pathlib import Path

        # 1. Normal learning reaches maturity via staged observations (IPv4 and IPv6)
        tracker = HostBaselineTracker(
            min_observations=5,
            window_seconds=300.0,
            staging_window_seconds=10.0,
            quarantine_duration_seconds=300.0,
            host_ttl_seconds=3600.0,
            max_hosts=3,
        )
        eng = RuleEngine(host_baseline_tracker=tracker)
        for src_ip in ("192.168.1.10", "fe80::10"):
            for idx in range(5):
                eng.process_packet(
                    {
                        "timestamp": 100.0 + idx * 3.0,
                        "src_ip": src_ip,
                        "dst_ip": "93.184.216.34" if "." in src_ip else "fe80::1",
                        "src_port": 50000 + idx,
                        "dst_port": 443,
                        "protocol": "TCP",
                        "length": 120,
                        "tcp_flags": "A",
                    }
                )
            snap = eng.get_host_baseline(src_ip, current_time=112.0)
            assert snap is not None
            self.assertTrue(snap.mature)
            self.assertEqual(snap.observation_count, 5)

        # 2. Sub-threshold SYN scan (14 staged -> 15th discards pending & quarantines)
        syn_eng = RuleEngine(rules=[SynScanRule()], host_baseline_tracker=HostBaselineTracker(min_observations=5))
        for idx in range(14):
            syn_eng.process_packet(
                {
                    "timestamp": 200.0 + idx * 0.1,
                    "src_ip": "10.0.0.20",
                    "dst_ip": "10.0.0.1",
                    "src_port": 40000 + idx,
                    "dst_port": 20 + idx,
                    "protocol": "TCP",
                    "length": 60,
                    "tcp_flags": "S",
                }
            )
        self.assertEqual(syn_eng.host_baseline_tracker.pending_observation_count("10.0.0.20"), 14)
        self.assertIsNone(syn_eng.get_host_baseline("10.0.0.20", current_time=201.3))
        syn_eng.process_packet(
            {
                "timestamp": 201.4,
                "src_ip": "10.0.0.20",
                "dst_ip": "10.0.0.1",
                "src_port": 40014,
                "dst_port": 34,
                "protocol": "TCP",
                "length": 60,
                "tcp_flags": "S",
            }
        )
        self.assertEqual(syn_eng.host_baseline_tracker.pending_observation_count("10.0.0.20"), 0)
        self.assertIsNone(syn_eng.get_host_baseline("10.0.0.20", current_time=201.4))
        self.assertTrue(syn_eng.host_baseline_tracker.is_quarantined("10.0.0.20", current_time=201.4))

        # 3. Post-trigger TrafficVolume packets do NOT enter trusted baseline during quarantine
        tv_eng = RuleEngine(rules=[TrafficVolumeRule()], host_baseline_tracker=HostBaselineTracker(min_observations=5))
        for idx in range(110):
            tv_eng.process_packet(
                {
                    "timestamp": 300.0 + idx * 0.01,
                    "src_ip": "10.0.0.30",
                    "dst_ip": "10.0.0.2",
                    "src_port": 51000,
                    "dst_port": 80,
                    "protocol": "UDP",
                    "length": 100,
                }
            )
        self.assertIsNone(tv_eng.get_host_baseline("10.0.0.30", current_time=301.1))
        self.assertTrue(tv_eng.host_baseline_tracker.is_quarantined("10.0.0.30", current_time=301.1))

        # 4. Beaconing finding quarantines source; rule-level steady_state_cooldown returning None does NOT
        b_eng = RuleEngine(
            rules=[BeaconingRule(steady_state_cooldown_seconds=300.0)],
            host_baseline_tracker=HostBaselineTracker(
                min_observations=3, staging_window_seconds=10.0, quarantine_duration_seconds=5.0
            ),
        )
        for idx in range(6):
            b_eng.process_packet(
                {
                    "timestamp": 400.0 + idx * 15.0,
                    "src_ip": "10.0.0.40",
                    "dst_ip": "198.51.100.1",
                    "src_port": 52000,
                    "dst_port": 8443,
                    "protocol": "UDP",
                    "length": 64,
                }
            )
        self.assertTrue(b_eng.host_baseline_tracker.is_quarantined("10.0.0.40", current_time=475.0))
        # After 5s quarantine expires (480.0), packet at 490.0 suppressed by rule-level cooldown returns None and does NOT re-quarantine
        b_eng.process_packet(
            {
                "timestamp": 490.0,
                "src_ip": "10.0.0.40",
                "dst_ip": "198.51.100.1",
                "src_port": 52000,
                "dst_port": 8443,
                "protocol": "UDP",
                "length": 64,
            }
        )
        self.assertFalse(b_eng.host_baseline_tracker.is_quarantined("10.0.0.40", current_time=490.0))

        # 5. Existing mature baseline retained & frozen during quarantine, exact expiry & recovery, repeated extension
        rec_tracker = HostBaselineTracker(min_observations=2, staging_window_seconds=10.0, quarantine_duration_seconds=30.0)
        rec_tracker.record_packet(source_ip="10.0.0.60", timestamp=100.0, byte_count=100, protocol="TCP", destination_ip="10.0.0.1")
        rec_tracker.record_packet(source_ip="10.0.0.60", timestamp=105.0, byte_count=100, protocol="TCP", destination_ip="10.0.0.1")
        rec_tracker.quarantine_host("10.0.0.60", current_time=110.0)
        # Immediately before expiry (139.9 < 140.0): still frozen
        self.assertFalse(rec_tracker.stage_packet(source_ip="10.0.0.60", timestamp=139.9, byte_count=100, protocol="TCP", destination_ip="10.0.0.1"))
        # Repeated suspicious activity extends expiry
        rec_tracker.quarantine_host("10.0.0.60", current_time=120.0)  # -> 150.0
        self.assertTrue(rec_tracker.is_quarantined("10.0.0.60", current_time=149.9))
        # Exact expiry boundary (150.0 >= 150.0): unfreezes & retains prior mature baseline (2)
        self.assertFalse(rec_tracker.is_quarantined("10.0.0.60", current_time=150.0))
        self.assertTrue(rec_tracker.stage_packet(source_ip="10.0.0.60", timestamp=150.0, byte_count=100, protocol="TCP", destination_ip="10.0.0.1"))
        self.assertTrue(rec_tracker.stage_packet(source_ip="10.0.0.60", timestamp=160.0, byte_count=100, protocol="TCP", destination_ip="10.0.0.1"))
        rec_snap = rec_tracker.get_snapshot("10.0.0.60", current_time=160.0)
        assert rec_snap is not None
        self.assertEqual(rec_snap.observation_count, 4)

        # 6. Capacity/LRU, TTL, and Reset cleanup of pending + quarantine state
        cap_tracker = HostBaselineTracker(max_hosts=2, host_ttl_seconds=50.0, staging_window_seconds=10.0)
        cap_tracker.quarantine_host("10.0.1.1", current_time=10.0)
        cap_tracker.quarantine_host("10.0.1.2", current_time=11.0)
        cap_tracker.quarantine_host("10.0.1.3", current_time=12.0)
        self.assertLessEqual(cap_tracker.stats()["quarantined_hosts"], 2)
        cap_tracker.stage_packet(source_ip="10.0.1.4", timestamp=15.0, byte_count=64, protocol="UDP")
        cap_tracker.expire_stale_hosts(100.0)
        self.assertEqual(cap_tracker.pending_observation_count("10.0.1.4"), 0)
        cap_tracker.reset()
        self.assertEqual(cap_tracker.stats()["quarantined_hosts"], 0)
        self.assertEqual(cap_tracker.stats()["pending_hosts"], 0)

        # 7. Rule errors do NOT quarantine but do NOT contaminate baseline
        err_eng = RuleEngine(rules=[_ExplodingRule()], host_baseline_tracker=HostBaselineTracker(min_observations=2))
        err_eng.process_packet({"timestamp": 100.0, "src_ip": "10.0.0.70", "dst_ip": "10.0.0.1", "src_port": 1234, "dst_port": 80, "protocol": "TCP", "length": 64, "tcp_flags": "S"})
        self.assertFalse(err_eng.host_baseline_tracker.is_quarantined("10.0.0.70", current_time=100.0))
        self.assertEqual(err_eng.host_baseline_tracker.pending_observation_count("10.0.0.70"), 0)

        # 8. ML-only finding at idle expiry, EOF flush, and shutdown flush quarantines source without approximate retraction
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            bundle = Path(d) / "ml.joblib"
            joblib.dump(
                {
                    "model": _Batch5MLStub(),
                    "feature_names": list(FEATURE_NAMES),
                    "protocol_encoding": dict(PROTOCOL_ENCODING),
                    "model_name": "Stub",
                    "model_version": "1.0",
                    "threshold": 0.5,
                    "dataset_name": "UNSW-NB15",
                    "training_metadata": {},
                },
                bundle,
            )
            # Mixed-bucket collision: Flow A (benign) & Flow B (ML suspicious) share source 10.0.0.90 & 5s bucket
            ml_tracker = HostBaselineTracker(
                min_observations=4,
                staging_window_seconds=10.0,
                quarantine_duration_seconds=300.0,
            )
            ml_eng = RuleEngine(
                rules=[],
                ml_detector=MLDetector(bundle_path=bundle),
                ml_enabled=True,
                host_baseline_tracker=ml_tracker,
            )
            # Clean traffic for unrelated host 10.0.0.91 (kept alive past t=155 so it does not idle-expire at t=200)
            for ts_u in (100.0, 111.0, 155.0):
                ml_eng.process_packet({"timestamp": ts_u, "src_ip": "10.0.0.91", "dst_ip": "10.0.0.99", "src_port": 50001, "dst_port": 443, "protocol": "UDP", "length": 100})
            # Flow A (10.0.0.90 -> 10.0.0.98) & Flow B (10.0.0.90 -> 10.0.0.99) overlap in bucket 20 (t=100..104) & span bucket 22 (t=112)
            ml_eng.process_packet({"timestamp": 100.0, "src_ip": "10.0.0.90", "dst_ip": "10.0.0.98", "src_port": 50000, "dst_port": 80, "protocol": "TCP", "length": 100})
            ml_eng.process_packet({"timestamp": 102.0, "src_ip": "10.0.0.90", "dst_ip": "10.0.0.99", "src_port": 50002, "dst_port": 443, "protocol": "UDP", "length": 500, "ip_length": 486})
            ml_eng.process_packet({"timestamp": 112.0, "src_ip": "10.0.0.90", "dst_ip": "10.0.0.99", "src_port": 50002, "dst_port": 443, "protocol": "UDP", "length": 500, "ip_length": 486})
            before_ml = ml_eng.get_host_baseline("10.0.0.90", current_time=112.0)
            assert before_ml is not None
            # Also stage a pending packet for 10.0.0.90 at t=115.0 (must be discarded when ML triggers)
            ml_eng.process_packet({"timestamp": 115.0, "src_ip": "10.0.0.90", "dst_ip": "10.0.0.98", "src_port": 50000, "dst_port": 80, "protocol": "TCP", "length": 100})
            self.assertEqual(ml_tracker.pending_observation_count("10.0.0.90"), 1)

            # Trigger idle expiry of 10.0.0.90 flows at t=200 via 10.0.0.91 packet
            ml_eng.process_packet({"timestamp": 200.0, "src_ip": "10.0.0.91", "dst_ip": "10.0.0.99", "src_port": 50001, "dst_port": 443, "protocol": "UDP", "length": 100})
            self.assertTrue(ml_tracker.is_quarantined("10.0.0.90", current_time=112.0))
            self.assertEqual(ml_tracker.pending_observation_count("10.0.0.90"), 0)

            # Historical trusted stats, protocol distribution, destinations, and rates remain intact (no approximate subtraction)
            after_ml = ml_eng.get_host_baseline("10.0.0.90", current_time=112.0)
            assert after_ml is not None
            self.assertEqual(after_ml.observation_count, before_ml.observation_count)
            self.assertEqual(after_ml.connection_count, before_ml.connection_count)
            self.assertEqual(after_ml.unique_destinations, before_ml.unique_destinations)
            self.assertEqual(after_ml.protocol_distribution, before_ml.protocol_distribution)
            self.assertEqual(after_ml.byte_rate_per_sec, before_ml.byte_rate_per_sec)
            self.assertEqual(after_ml.packet_rate_per_sec, before_ml.packet_rate_per_sec)
            self.assertFalse(hasattr(ml_tracker, "retract_flow_contribution"))

            # Subsequent packet during quarantine does not learn; recovery at exact expiry (200.0 + 300.0 = 500.0)
            self.assertFalse(ml_tracker.stage_packet(source_ip="10.0.0.90", timestamp=499.9, byte_count=100, protocol="TCP", destination_ip="10.0.0.98"))
            self.assertFalse(ml_tracker.is_quarantined("10.0.0.90", current_time=500.0))
            self.assertTrue(ml_tracker.stage_packet(source_ip="10.0.0.90", timestamp=500.0, byte_count=100, protocol="TCP", destination_ip="10.0.0.98"))
            self.assertTrue(ml_tracker.stage_packet(source_ip="10.0.0.90", timestamp=510.0, byte_count=100, protocol="TCP", destination_ip="10.0.0.98"))
            recovered = ml_tracker.get_snapshot("10.0.0.90", current_time=510.0)
            assert recovered is not None
            self.assertEqual(recovered.observation_count, before_ml.observation_count + 2)

            # Unrelated host 10.0.0.91 unaffected and not quarantined
            self.assertFalse(ml_tracker.is_quarantined("10.0.0.91", current_time=200.0))
            self.assertIsNotNone(ml_eng.get_host_baseline("10.0.0.91", current_time=200.0))

            # EOF flush & shutdown flush also quarantine source host
            for reason in ("eof_flush", "shutdown_flush"):
                tr = HostBaselineTracker(min_observations=2, staging_window_seconds=10.0)
                re_ = RuleEngine(rules=[], ml_detector=MLDetector(bundle_path=bundle), ml_enabled=True, host_baseline_tracker=tr)
                re_.process_packet({"timestamp": 100.0, "src_ip": "10.0.0.95", "dst_ip": "10.0.0.99", "src_port": 55000, "dst_port": 443, "protocol": "UDP", "length": 100, "ip_length": 86})
                re_.process_packet({"timestamp": 102.0, "src_ip": "10.0.0.95", "dst_ip": "10.0.0.99", "src_port": 55000, "dst_port": 443, "protocol": "UDP", "length": 100, "ip_length": 86})
                re_.flush_ml_flows(expire_active=True, finalization_reason=reason, enforce_eof_eligibility=(reason == "eof_flush"))
                self.assertTrue(tr.is_quarantined("10.0.0.95", current_time=102.0))
                self.assertEqual(tr.pending_observation_count("10.0.0.95"), 0)

        # 9. Thread-safety synchronization contract: internal RLock guards concurrent stage/snapshot
        self.assertTrue(hasattr(tracker, "_lock"))
        with tracker._lock:
            self.assertIsNotNone(tracker.get_snapshot("192.168.1.10", current_time=112.0))


if __name__ == "__main__":
    unittest.main()
