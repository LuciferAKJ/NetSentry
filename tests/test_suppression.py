"""Unit and integration tests for NetSentry contextual suppression and allowlists."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import unittest

import joblib
import numpy as np
import pandas as pd
from scapy.all import Ether, IP, PcapWriter, TCP

from netsentry.dashboard.app import create_app
from netsentry.dashboard.monitoring_controller import MonitoringController
from netsentry.detection.alert_manager import AlertManager
from netsentry.detection.rule_engine import RuleEngine
from netsentry.detection.rules import PortScanRule, TrafficVolumeRule
from netsentry.detection.suppression import (
    AllowlistEntry,
    SUPPRESSION_REASON_ALLOWLIST_GLOBAL,
    SUPPRESSION_REASON_ALLOWLIST_RULE,
    SUPPRESSION_REASON_COOLDOWN,
    SuppressionPolicy,
    SuppressionTracker,
)
from netsentry.evaluation.replay import replay_pcap
from netsentry.features.feature_extractor import FEATURE_NAMES, PROTOCOL_ENCODING
from netsentry.features.flow_tracker import FlowTracker
from netsentry.ml.ml_detector import ML_RULE_ID, MLDetector


class _FixedSuspiciousModel:
    def predict_proba(self, x: pd.DataFrame) -> np.ndarray:
        return np.tile(np.array([[0.05, 0.95]]), (len(x), 1))


def _write_bundle(path: Path) -> Path:
    joblib.dump(
        {
            "model": _FixedSuspiciousModel(),
            "feature_names": list(FEATURE_NAMES),
            "protocol_encoding": dict(PROTOCOL_ENCODING),
            "model_name": "StubRF",
            "model_version": "1.0.0",
            "threshold": 0.50,
            "dataset_name": "UNSW-NB15",
            "training_metadata": {},
        },
        path,
    )
    return path


class TestAllowlistAndPolicyValidation(unittest.TestCase):
    """Tests IP/CIDR matching, directionality, expiration, and config validation."""

    def test_ipv4_ipv6_cidr_and_direction_matching(self) -> None:
        v4_src = AllowlistEntry(network="192.168.1.70", direction="source")
        self.assertTrue(
            v4_src.matches(
                rule_id="R1",
                source_ip="192.168.1.70",
                destination_ip="8.8.8.8",
                current_time=100.0,
            )
        )
        self.assertFalse(
            v4_src.matches(
                rule_id="R1",
                source_ip="10.0.0.1",
                destination_ip="192.168.1.70",
                current_time=100.0,
            )
        )

        v4_cidr_dst = AllowlistEntry(network="10.20.0.0/16", direction="destination")
        self.assertTrue(
            v4_cidr_dst.matches(
                rule_id="R1",
                source_ip="192.168.1.5",
                destination_ip="10.20.30.40",
                current_time=100.0,
            )
        )
        self.assertFalse(
            v4_cidr_dst.matches(
                rule_id="R1",
                source_ip="10.20.30.40",
                destination_ip=None,
                current_time=100.0,
            )
        )

        v6_exact = AllowlistEntry(network="2001:db8::1", direction="either")
        self.assertTrue(
            v6_exact.matches(
                rule_id="R1",
                source_ip="2001:0db8:0000:0000:0000:0000:0000:0001",
                destination_ip="2001:db8::9",
                current_time=100.0,
            )
        )
        self.assertTrue(
            v6_exact.matches(
                rule_id="R1",
                source_ip="2001:db8::9",
                destination_ip="2001:db8::1",
                current_time=100.0,
            )
        )

        v6_cidr = AllowlistEntry(
            network="fe80::/10", direction="source", rule_ids=["RULE_PORT_SCAN"]
        )
        self.assertTrue(
            v6_cidr.matches(
                rule_id="RULE_PORT_SCAN",
                source_ip="fe80::1234",
                destination_ip="2001:db8::1",
                current_time=100.0,
            )
        )
        self.assertFalse(
            v6_cidr.matches(
                rule_id="RULE_SYN_SCAN",
                source_ip="fe80::1234",
                destination_ip="2001:db8::1",
                current_time=100.0,
            )
        )

    def test_invalid_configurations_rejected_and_expired_entries_ignored(self) -> None:
        for bad_net in ("", "   ", "999.999.1.1", "10.0.0.0/99"):
            with self.subTest(bad_net=bad_net):
                with self.assertRaises(ValueError):
                    AllowlistEntry(network=bad_net)

        for bad_dir in ("", "both", "any", None):
            with self.subTest(bad_dir=bad_dir):
                with self.assertRaises(ValueError):
                    AllowlistEntry(network="10.0.0.1", direction=bad_dir)  # type: ignore[arg-type]

        for bad_rules in ([], [""], "RULE_SYN_SCAN"):
            with self.subTest(bad_rules=bad_rules):
                with self.assertRaises(ValueError):
                    AllowlistEntry(network="10.0.0.1", rule_ids=bad_rules)  # type: ignore[arg-type]

        for bad_exp in (-1.0, float("nan"), float("inf"), True, "100"):
            with self.subTest(bad_exp=bad_exp):
                with self.assertRaises(ValueError):
                    AllowlistEntry(network="10.0.0.1", expires_at=bad_exp)  # type: ignore[arg-type]

        expiring = AllowlistEntry(
            network="10.0.0.1",
            direction="source",
            reason="Scheduled scanner maintenance",
            expires_at=200.0,
        )
        self.assertTrue(
            expiring.matches(
                rule_id="R1", source_ip="10.0.0.1", destination_ip=None, current_time=199.9
            )
        )
        self.assertFalse(
            expiring.matches(
                rule_id="R1", source_ip="10.0.0.1", destination_ip=None, current_time=200.0
            )
        )

        # Empty default policy suppresses nothing
        empty_policy = SuppressionPolicy()
        self.assertEqual(empty_policy.entries, ())
        self.assertFalse(
            empty_policy.evaluate(
                rule_id="RULE_SYN_SCAN",
                source_ip="192.168.1.1",
                destination_ip="10.0.0.1",
                current_time=100.0,
            ).suppressed
        )

        with self.assertRaises(ValueError):
            SuppressionPolicy(
                entries=[AllowlistEntry("10.0.0.1"), AllowlistEntry("10.0.0.2")],
                max_entries=1,
            )


class TestSuppressionIntegrationAndTelemetry(unittest.TestCase):
    """Tests RuleEngine, ML, cooldown independence, Controller status, and Replay."""

    def test_rule_engine_suppression_no_double_counting_and_cooldown_independence(self) -> None:
        # Two overlapping entries for 192.168.1.50 must not double-count one finding
        policy = SuppressionPolicy(
            entries=[
                AllowlistEntry(
                    network="192.168.1.50",
                    direction="source",
                    rule_ids=["RULE_TRAFFIC_VOLUME"],
                    reason="Known backup host",
                ),
                AllowlistEntry(
                    network="192.168.1.0/24",
                    direction="source",
                    reason="Lab subnet",
                ),
            ]
        )
        vol_rule = TrafficVolumeRule(max_packets=2, max_bytes=100_000)
        port_rule = PortScanRule(distinct_port_threshold=2, min_attempts=2)
        engine = RuleEngine(
            rules=[vol_rule, port_rule],
            alert_manager=AlertManager(cooldown_seconds=60.0),
            suppression_policy=policy,
        )

        # Packet 1 & 2 from 192.168.1.50 -> triggers both rules:
        # - RULE_TRAFFIC_VOLUME suppressed once by allowlist_rule
        # - RULE_PORT_SCAN suppressed once by allowlist_global (subnet)
        for idx in range(2):
            res = engine.process_packet(
                {
                    "timestamp": 100.0 + idx * 0.1,
                    "src_ip": "192.168.1.50",
                    "dst_ip": "10.0.0.10",
                    "protocol": "TCP",
                    "src_port": 50000,
                    "dst_port": 80 + idx,
                    "length": 100,
                    "tcp_flags": "S",
                }
            )
        self.assertEqual(engine.alert_manager.alert_count, 0)
        self.assertEqual(res.suppressed_count, 2)
        self.assertEqual(
            res.suppressed_by_reason,
            {
                SUPPRESSION_REASON_ALLOWLIST_RULE: 1,
                SUPPRESSION_REASON_ALLOWLIST_GLOBAL: 1,
            },
        )
        self.assertIn("Known backup host", res.suppression_reasons)

        # Non-allowlisted host (172.16.0.9) creates alert, then re-arms after window
        # expiry and triggers again within the 60s cooldown window.
        for ts in (200.0, 200.1, 215.0, 215.1):
            res_ext = engine.process_packet(
                {
                    "timestamp": ts,
                    "src_ip": "172.16.0.9",
                    "dst_ip": "10.0.0.10",
                    "protocol": "TCP",
                    "src_port": 50000,
                    "dst_port": 443,
                    "length": 100,
                    "tcp_flags": "S",
                }
            )
        self.assertEqual(engine.alert_manager.alert_count, 1)
        self.assertEqual(
            res_ext.suppressed_by_reason, {SUPPRESSION_REASON_COOLDOWN: 1}
        )

        snap = engine.suppression_tracker.snapshot()
        self.assertEqual(snap["findings_evaluated"], 4)
        self.assertEqual(snap["alerts_created"], 1)
        self.assertEqual(snap["suppressed_by_allowlist"], 2)
        self.assertEqual(snap["suppressed_by_cooldown"], 1)
        self.assertEqual(snap["total_suppressed"], 3)

        engine.reset()
        self.assertEqual(engine.suppression_tracker.snapshot()["findings_evaluated"], 0)

    def test_ml_suppression_policy_respected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            bundle_path = _write_bundle(Path(tmpdir) / "ml.joblib")
            det = MLDetector(bundle_path=bundle_path, min_flow_packets=1)
            policy_apply = SuppressionPolicy(
                entries=[
                    AllowlistEntry(
                        network="10.0.0.1",
                        direction="source",
                        rule_ids=[ML_RULE_ID],
                        reason="Trusted scanner ML allowlist",
                    )
                ],
                apply_to_ml=True,
            )
            eng1 = RuleEngine(
                rules=[],
                ml_detector=det,
                flow_tracker=FlowTracker(idle_timeout=10.0),
                suppression_policy=policy_apply,
            )
            for ts in (100.0, 100.5):
                eng1.process_packet(
                    {
                        "timestamp": ts,
                        "src_ip": "10.0.0.1",
                        "dst_ip": "10.0.0.2",
                        "protocol": "UDP",
                        "src_port": 50000,
                        "dst_port": 5353,
                        "length": 100,
                        "ip_length": 86,
                    }
                )
            flush1 = eng1.flush_ml_flows(expire_active=True)
            self.assertEqual(eng1.alert_manager.alert_count, 0)
            self.assertEqual(flush1.suppressed_by_reason, {SUPPRESSION_REASON_ALLOWLIST_RULE: 1})

            # apply_to_ml=False excludes RULE_ML_ANOMALY from allowlist suppression
            policy_skip = SuppressionPolicy(
                entries=policy_apply.entries, apply_to_ml=False
            )
            eng2 = RuleEngine(
                rules=[],
                ml_detector=det,
                flow_tracker=FlowTracker(idle_timeout=10.0),
                suppression_policy=policy_skip,
            )
            for ts in (100.0, 100.5):
                eng2.process_packet(
                    {
                        "timestamp": ts,
                        "src_ip": "10.0.0.1",
                        "dst_ip": "10.0.0.2",
                        "protocol": "UDP",
                        "src_port": 50000,
                        "dst_port": 5353,
                        "length": 100,
                        "ip_length": 86,
                    }
                )
            flush2 = eng2.flush_ml_flows(expire_active=True)
            self.assertEqual(eng2.alert_manager.alert_count, 1)
            self.assertEqual(flush2.suppressed_count, 0)

    def test_status_api_and_replay_expose_suppression_telemetry(self) -> None:
        policy = SuppressionPolicy(
            entries=[AllowlistEntry(network="192.168.1.70", direction="source")]
        )
        ctrl = MonitoringController(
            rule_engine=RuleEngine(
                rules=[TrafficVolumeRule(max_packets=2, max_bytes=100_000)],
                suppression_policy=policy,
            )
        )
        for idx in range(2):
            ctrl._on_packet_metadata(
                {
                    "timestamp": 100.0 + idx,
                    "src_ip": "192.168.1.70",
                    "dst_ip": "8.8.8.8",
                    "protocol": "UDP",
                    "src_port": 55000,
                    "dst_port": 53,
                    "length": 64,
                }
            )

        app = create_app(controller=ctrl)
        status_json = app.test_client().get("/api/status").get_json()["data"]
        sup = status_json["suppression"]
        self.assertEqual(sup["allowlist_entry_count"], 1)
        self.assertEqual(sup["suppressed_by_allowlist"], 1)
        self.assertEqual(sup["by_reason"][SUPPRESSION_REASON_ALLOWLIST_GLOBAL], 1)
        self.assertIn("not OS or Npcap packet drops", sup["scope_note"])

        # Replay integration with optional suppression_policy
        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_path = Path(tmpdir) / "sup.pcap"
            writer = PcapWriter(str(pcap_path), sync=True)
            try:
                for idx in range(10):
                    p = (
                        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                        / IP(src="192.168.1.70", dst="10.0.0.5")
                        / TCP(sport=40000, dport=1000 + idx, flags="S")
                    )
                    p.time = 1700000000.0 + idx * 0.1
                    writer.write(p)
            finally:
                writer.close()

            rep_no_policy = replay_pcap(pcap_path)
            self.assertGreater(rep_no_policy.total_alerts, 0)

            rep_suppressed = replay_pcap(pcap_path, suppression_policy=policy)
            self.assertEqual(rep_suppressed.total_alerts, 0)
            self.assertGreater(rep_suppressed.suppression["suppressed_by_allowlist"], 0)

    def test_suppression_tracker_thread_safety(self) -> None:
        tracker = SuppressionTracker()

        def worker(_idx: int) -> None:
            for _ in range(50):
                tracker.record_finding_evaluated()
                tracker.record_suppressed(SUPPRESSION_REASON_ALLOWLIST_GLOBAL)

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(worker, range(4)))

        snap = tracker.snapshot()
        self.assertEqual(snap["findings_evaluated"], 200)
        self.assertEqual(snap["suppressed_by_allowlist"], 200)

    def test_noise_control_config_defaults_validation_and_exact_dns_scoping(
        self,
    ) -> None:
        """NoiseControlConfig defaults to disabled, validates inputs, and scopes DNS entries strictly."""
        from netsentry.detection.rule_engine import RuleEngine, build_default_rules
        from netsentry.detection.suppression import (
            BEACONING_COOLDOWN_ENV_VAR,
            DNS_RESOLVER_IPS_ENV_VAR,
            NoiseControlConfig,
        )

        default_cfg = NoiseControlConfig.from_env({})
        self.assertEqual(default_cfg.beaconing_steady_state_cooldown_seconds, 0.0)
        self.assertEqual(default_cfg.dns_resolver_ips, ())
        self.assertEqual(default_cfg.build_suppression_entries(), [])

        # Default RuleEngine and build_default_rules preserve steady_state_cooldown_seconds == 0.0
        default_engine = RuleEngine()
        default_beacon = default_engine.get_rule("RULE_BEACONING")
        self.assertIsNotNone(default_beacon)
        assert default_beacon is not None
        self.assertEqual(default_beacon.steady_state_cooldown_seconds, 0.0)  # type: ignore[attr-defined]
        self.assertEqual(default_engine.suppression_policy.entries, ())
        self.assertEqual(len(build_default_rules()), 5)

        # Validation rejects invalid cooldowns, CIDRs, malformed IPs, and empty entries
        for bad_cd in (-1.0, float("nan"), True, 86_401.0):
            with self.assertRaises(ValueError):
                NoiseControlConfig(beaconing_steady_state_cooldown_seconds=bad_cd)  # type: ignore[arg-type]
        for bad_ips in (["10.0.0.0/24"], ["not-an-ip"], [""], "10.0.0.53"):
            with self.assertRaises(ValueError):
                NoiseControlConfig(dns_resolver_ips=bad_ips)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            NoiseControlConfig.from_env({BEACONING_COOLDOWN_ENV_VAR: "abc"})
        with self.assertRaises(ValueError):
            NoiseControlConfig.from_env({DNS_RESOLVER_IPS_ENV_VAR: "10.0.0.53, "})

        # Valid IPv4 + IPv6 resolvers from env produce exact /32 and /128 RULE_BEACONING destination entries
        cfg = NoiseControlConfig.from_env(
            {
                BEACONING_COOLDOWN_ENV_VAR: "300",
                DNS_RESOLVER_IPS_ENV_VAR: "10.0.0.53, fd00::0053, 10.0.0.53",
            }
        )
        self.assertEqual(cfg.beaconing_steady_state_cooldown_seconds, 300.0)
        self.assertEqual(cfg.dns_resolver_ips, ("10.0.0.53", "fd00::53"))
        entries = cfg.build_suppression_entries()
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].network, "10.0.0.53/32")
        self.assertEqual(entries[1].network, "fd00::53/128")
        for entry in entries:
            self.assertEqual(entry.direction, "destination")
            self.assertEqual(entry.rule_ids, frozenset({"RULE_BEACONING"}))

        # Exact-address, protocol/port, & rule-scoped: 10.0.0.53 UDP/53 & TCP/53 RULE_BEACONING suppressed;
        # 10.0.0.53 UDP/8443, 10.0.0.54, and other rules NOT suppressed
        eng = RuleEngine(noise_config=cfg)
        self.assertTrue(
            eng.suppression_policy.evaluate(
                rule_id="RULE_BEACONING",
                source_ip="10.0.0.10",
                destination_ip="10.0.0.53",
                current_time=100.0,
                protocol="UDP",
                destination_port=53,
            ).suppressed
        )
        self.assertTrue(
            eng.suppression_policy.evaluate(
                rule_id="RULE_BEACONING",
                source_ip="10.0.0.10",
                destination_ip="fd00::53",
                current_time=100.0,
                protocol="TCP",
                destination_port=53,
            ).suppressed
        )
        self.assertFalse(
            eng.suppression_policy.evaluate(
                rule_id="RULE_BEACONING",
                source_ip="10.0.0.10",
                destination_ip="10.0.0.53",
                current_time=100.0,
                protocol="UDP",
                destination_port=8443,
            ).suppressed
        )
        self.assertFalse(
            eng.suppression_policy.evaluate(
                rule_id="RULE_BEACONING",
                source_ip="10.0.0.10",
                destination_ip="10.0.0.54",
                current_time=100.0,
                protocol="UDP",
                destination_port=53,
            ).suppressed
        )
        self.assertFalse(
            eng.suppression_policy.evaluate(
                rule_id="RULE_TRAFFIC_VOLUME",
                source_ip="10.0.0.10",
                destination_ip="10.0.0.53",
                current_time=100.0,
                protocol="UDP",
                destination_port=53,
            ).suppressed
        )

    def test_noise_control_comparative_evaluation_on_identical_traffic(self) -> None:
        """Compares default vs opt-in cooldown, DNS allowlist, and combined on identical traffic."""
        from netsentry.detection.rule_engine import RuleEngine
        from netsentry.detection.suppression import NoiseControlConfig

        # Identical controlled traffic stream:
        # 1) Periodic local DNS queries to 10.0.0.53 (every 12s, 10 packets)
        # 2) Steady LAN timer to 10.0.0.20 (every 10s, 16 packets = 150s -> spans >60s cooldown)
        #    followed by material period shift to 45s (6 packets = 270s)
        # 3) Unrelated high-volume burst (> 100 packets)
        packets: list[dict[str, object]] = []
        for i in range(10):
            packets.append(
                {
                    "timestamp": 1000.0 + i * 12.0,
                    "src_ip": "10.0.0.10",
                    "dst_ip": "10.0.0.53",
                    "protocol": "UDP",
                    "src_port": 52000 + i,
                    "dst_port": 53,
                    "length": 72,
                }
            )
        for i in range(16):
            packets.append(
                {
                    "timestamp": 2000.0 + i * 10.0,
                    "src_ip": "10.0.0.30",
                    "dst_ip": "10.0.0.20",
                    "protocol": "UDP",
                    "src_port": 57354,
                    "dst_port": 57354,
                    "length": 88,
                }
            )
        for k in range(1, 7):
            packets.append(
                {
                    "timestamp": 2150.0 + k * 45.0,
                    "src_ip": "10.0.0.30",
                    "dst_ip": "10.0.0.20",
                    "protocol": "UDP",
                    "src_port": 57354,
                    "dst_port": 57354,
                    "length": 88,
                }
            )
        for i in range(105):
            packets.append(
                {
                    "timestamp": 3000.0 + i * 0.02,
                    "src_ip": "10.0.0.40",
                    "dst_ip": "198.51.100.40",
                    "protocol": "UDP",
                    "src_port": 54000,
                    "dst_port": 9000,
                    "length": 64,
                }
            )
        packets.sort(key=lambda p: float(p["timestamp"]))  # type: ignore[arg-type]

        def _run_mode(cfg: NoiseControlConfig) -> dict[str, object]:
            eng = RuleEngine(
                alert_manager=AlertManager(cooldown_seconds=60.0),
                noise_config=cfg,
            )
            for pkt in packets:
                eng.process_packet(pkt)
            alerts = eng.alert_manager.get_alerts()
            snap = eng.suppression_tracker.snapshot()
            by_rule: dict[str, int] = {}
            for a in alerts:
                by_rule[a.rule_id] = by_rule.get(a.rule_id, 0) + 1
            return {
                "alerts": len(alerts),
                "by_rule": by_rule,
                "findings": snap["findings_evaluated"],
                "suppressed_allowlist": snap["suppressed_by_allowlist"],
                "suppressed_cooldown": snap["suppressed_by_cooldown"],
                "beacon_medians": [
                    a.evidence.get("median_interval_seconds")
                    for a in alerts
                    if a.rule_id == "RULE_BEACONING" and a.source_ip == "10.0.0.30"
                ],
            }

        res_default = _run_mode(NoiseControlConfig())
        res_cooldown = _run_mode(
            NoiseControlConfig(beaconing_steady_state_cooldown_seconds=300.0)
        )
        res_dns = _run_mode(NoiseControlConfig(dns_resolver_ips=("10.0.0.53",)))
        res_combined = _run_mode(
            NoiseControlConfig(
                beaconing_steady_state_cooldown_seconds=300.0,
                dns_resolver_ips=("10.0.0.53",),
            )
        )

        # 1. Opt-in cooldown reduces steady LAN beacon alerts while still detecting 45s shift
        self.assertLess(res_cooldown["alerts"], res_default["alerts"])  # type: ignore[operator]
        self.assertTrue(
            any(m >= 40.0 for m in res_cooldown["beacon_medians"])  # type: ignore[attr-defined]
        )
        # 2. Opt-in DNS suppresses ONLY 10.0.0.53 RULE_BEACONING findings
        self.assertGreater(res_dns["suppressed_allowlist"], 0)  # type: ignore[operator]
        self.assertLess(res_dns["alerts"], res_default["alerts"])  # type: ignore[operator]
        # 3. Combined gives lowest alert count while preserving RULE_TRAFFIC_VOLUME identically
        self.assertLess(res_combined["alerts"], res_cooldown["alerts"])  # type: ignore[operator]
        self.assertLess(res_combined["alerts"], res_dns["alerts"])  # type: ignore[operator]
        for res in (res_default, res_cooldown, res_dns, res_combined):
            self.assertEqual(res["by_rule"].get("RULE_TRAFFIC_VOLUME"), 1)  # type: ignore[union-attr]

    def test_noise_control_startup_wiring_and_invalid_env_fail_safe(self) -> None:
        """Startup loads NoiseControlConfig, NOISE_CONTROL_CONFIG overrides env, invalid env fails safely, and user policies survive."""
        import io
        import os
        import tempfile
        from unittest.mock import patch

        import main as netsentry_main
        from netsentry.dashboard.app import create_app
        from netsentry.detection.rule_engine import RuleEngine
        from netsentry.detection.rules import BeaconingRule
        from netsentry.detection.suppression import (
            BEACONING_COOLDOWN_ENV_VAR,
            DNS_RESOLVER_IPS_ENV_VAR,
            AllowlistEntry,
            NoiseControlConfig,
            SuppressionPolicy,
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "startup.db"
            with patch.dict(
                os.environ,
                {
                    BEACONING_COOLDOWN_ENV_VAR: "300",
                    DNS_RESOLVER_IPS_ENV_VAR: "10.0.0.53",
                },
                clear=False,
            ):
                app_env = create_app(db_path=db_path)
                ctrl_env = app_env.extensions["monitoring_controller"]
                beacon_env = next(
                    r for r in ctrl_env.rule_engine.rules if isinstance(r, BeaconingRule)
                )
                self.assertEqual(beacon_env.steady_state_cooldown_seconds, 300.0)
                self.assertTrue(
                    ctrl_env.rule_engine.suppression_policy.evaluate(
                        rule_id="RULE_BEACONING",
                        source_ip="10.0.0.10",
                        destination_ip="10.0.0.53",
                        current_time=10.0,
                        protocol="UDP",
                        destination_port=53,
                    ).suppressed
                )
                self.assertFalse(
                    ctrl_env.rule_engine.suppression_policy.evaluate(
                        rule_id="RULE_BEACONING",
                        source_ip="10.0.0.10",
                        destination_ip="10.0.0.53",
                        current_time=10.0,
                        protocol="UDP",
                        destination_port=8443,
                    ).suppressed
                )

                # Explicit NOISE_CONTROL_CONFIG (even default) overrides env predictably
                app_override = create_app(
                    db_path=db_path,
                    config={"NOISE_CONTROL_CONFIG": NoiseControlConfig()},
                )
                ctrl_ovr = app_override.extensions["monitoring_controller"]
                beacon_ovr = next(
                    r for r in ctrl_ovr.rule_engine.rules if isinstance(r, BeaconingRule)
                )
                self.assertEqual(beacon_ovr.steady_state_cooldown_seconds, 0.0)
                self.assertEqual(ctrl_ovr.rule_engine.suppression_policy.entries, ())

            # Invalid env fails safely in main() startup (exit 1, no silent suppression)
            with patch.dict(
                os.environ,
                {DNS_RESOLVER_IPS_ENV_VAR: "10.0.0.0/24"},
                clear=False,
            ):
                with self.assertRaises(ValueError):
                    NoiseControlConfig.from_env()
                with patch("sys.stderr", io.StringIO()), patch("sys.stdout", io.StringIO()):
                    rc = netsentry_main.main([])
                self.assertEqual(rc, 1)

        # Existing user suppression policy (including apply_to_ml) is preserved
        user_policy = SuppressionPolicy(
            entries=(
                AllowlistEntry(
                    network="192.0.2.99/32",
                    direction="source",
                    reason="User host",
                ),
            ),
            apply_to_ml=True,
        )
        merged_engine = RuleEngine(
            suppression_policy=user_policy,
            noise_config=NoiseControlConfig(dns_resolver_ips=("10.0.0.53",)),
        )
        self.assertTrue(merged_engine.suppression_policy.apply_to_ml)
        self.assertEqual(len(merged_engine.suppression_policy.entries), 2)
        self.assertTrue(
            merged_engine.suppression_policy.evaluate(
                rule_id="RULE_ML_ANOMALY",
                source_ip="192.0.2.99",
                destination_ip="198.51.100.1",
                current_time=10.0,
            ).suppressed
        )
        self.assertTrue(
            merged_engine.suppression_policy.evaluate(
                rule_id="RULE_BEACONING",
                source_ip="10.0.0.10",
                destination_ip="10.0.0.53",
                current_time=10.0,
                protocol="UDP",
                destination_port=53,
            ).suppressed
        )

    def test_noise_control_ignore_established_tcp_responder_config(self) -> None:
        """NoiseControlConfig validates and wires ignore_established_tcp_responder (default False)."""
        import os
        from unittest.mock import patch
        from netsentry.detection.rules import TrafficVolumeRule
        from netsentry.detection.suppression import (
            IGNORE_ESTABLISHED_TCP_RESPONDER_ENV_VAR,
            NoiseControlConfig,
        )

        self.assertFalse(NoiseControlConfig().ignore_established_tcp_responder)
        with self.assertRaises(ValueError):
            NoiseControlConfig(ignore_established_tcp_responder="true")  # type: ignore[arg-type]

        with patch.dict(
            os.environ,
            {IGNORE_ESTABLISHED_TCP_RESPONDER_ENV_VAR: "true"},
            clear=False,
        ):
            cfg = NoiseControlConfig.from_env()
            self.assertTrue(cfg.ignore_established_tcp_responder)
            eng = RuleEngine(noise_config=cfg)
            vol = next(r for r in eng.rules if isinstance(r, TrafficVolumeRule))
            self.assertTrue(vol.ignore_established_tcp_responder)

        with patch.dict(
            os.environ,
            {IGNORE_ESTABLISHED_TCP_RESPONDER_ENV_VAR: "maybe"},
            clear=False,
        ):
            with self.assertRaises(ValueError):
                NoiseControlConfig.from_env()

    def test_dns_resolver_scoping_and_allowlist_protocol_port_validation(self) -> None:
        """Fix A: DNS resolver allowlisting matches UDP/TCP 53 only; legacy entries unchanged."""
        import os
        from unittest.mock import patch
        from netsentry.detection.rule_engine import RuleEngine
        from netsentry.detection.rules import BeaconingRule
        from netsentry.detection.suppression import (
            IGNORE_BENIGN_ICMPV6_NDP_ENV_VAR,
            AllowlistEntry,
            NoiseControlConfig,
            SuppressionPolicy,
        )

        # Validation of optional protocol/port constraints on AllowlistEntry
        with self.assertRaises(ValueError):
            AllowlistEntry(network="10.0.0.53", protocols=frozenset({""}))
        with self.assertRaises(ValueError):
            AllowlistEntry(network="10.0.0.53", destination_ports=frozenset({70000}))

        # Legacy entry without protocol/port still matches any protocol/port
        legacy_policy = SuppressionPolicy(
            entries=[AllowlistEntry(network="192.0.2.10", direction="destination")]
        )
        self.assertTrue(
            legacy_policy.evaluate(
                rule_id="RULE_BEACONING",
                source_ip="10.0.0.5",
                destination_ip="192.0.2.10",
                current_time=10.0,
                protocol="UDP",
                destination_port=8443,
            ).suppressed
        )

        # Scoped DNS resolver entries for IPv4 & IPv6
        cfg = NoiseControlConfig(dns_resolver_ips=("192.168.1.254", "fd00::53"))
        policy = SuppressionPolicy(entries=cfg.build_suppression_entries())
        for dst in ("192.168.1.254", "fd00::53"):
            for proto in ("UDP", "TCP"):
                d53 = policy.evaluate(
                    rule_id="RULE_BEACONING",
                    source_ip="192.168.1.230",
                    destination_ip=dst,
                    current_time=100.0,
                    protocol=proto,
                    destination_port=53,
                )
                self.assertTrue(d53.suppressed)
                self.assertIn("53", d53.detail)
                self.assertIn(proto, d53.detail)

                d8443 = policy.evaluate(
                    rule_id="RULE_BEACONING",
                    source_ip="192.168.1.230",
                    destination_ip=dst,
                    current_time=100.0,
                    protocol=proto,
                    destination_port=8443,
                )
                self.assertFalse(d8443.suppressed)

        # Fix C config flag: default False, env parsing & validation, wiring to BeaconingRule
        self.assertFalse(NoiseControlConfig().ignore_benign_icmpv6_ndp)
        with self.assertRaises(ValueError):
            NoiseControlConfig(ignore_benign_icmpv6_ndp="true")  # type: ignore[arg-type]
        with patch.dict(os.environ, {IGNORE_BENIGN_ICMPV6_NDP_ENV_VAR: "true"}, clear=False):
            ndp_cfg = NoiseControlConfig.from_env()
            self.assertTrue(ndp_cfg.ignore_benign_icmpv6_ndp)
            eng = RuleEngine(noise_config=ndp_cfg)
            beacon = next(r for r in eng.rules if isinstance(r, BeaconingRule))
            self.assertTrue(beacon.ignore_benign_icmpv6_ndp)
        with patch.dict(os.environ, {IGNORE_BENIGN_ICMPV6_NDP_ENV_VAR: "invalid"}, clear=False):
            with self.assertRaises(ValueError):
                NoiseControlConfig.from_env()

    def test_per_rule_lifecycle_accounting_and_finalization_provenance(self) -> None:
        """Batch 3C: per-rule raw/policy/cooldown/emitted counts & ML finalization provenance."""
        from netsentry.ml.ml_detector import MLDetector
        from tests.test_ml_detector import _StubProbabilityModel, _write_test_bundle

        with tempfile.TemporaryDirectory() as tmpdir:
            bundle = _write_test_bundle(
                Path(tmpdir) / "m.joblib", _StubProbabilityModel(0.95), threshold=0.50
            )
            policy = SuppressionPolicy(
                entries=[
                    AllowlistEntry(network="10.0.0.99", direction="destination"),
                    AllowlistEntry(network="10.0.0.3", direction="source"),
                ]
            )
            eng = RuleEngine(
                rules=[TrafficVolumeRule(max_packets=2, max_bytes=100_000)],
                alert_manager=AlertManager(cooldown_seconds=60.0),
                flow_tracker=FlowTracker(idle_timeout=10.0),
                ml_detector=MLDetector(bundle_path=bundle),
                ml_enabled=True,
                suppression_policy=policy,
            )

            # 1. Heuristic: 1 emitted (10.0.0.1), 1 policy-suppressed (10.0.0.3 via source allowlist)
            for dt in (0.0, 0.5):
                eng.process_packet({"timestamp": 100.0 + dt, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "protocol": "UDP", "src_port": 50000, "dst_port": 443, "length": 100, "ip_length": 86})
            # Policy-suppressed (10.0.0.3 -> 10.0.0.99)
            for dt in (0.0, 0.5):
                eng.process_packet({"timestamp": 101.0 + dt, "src_ip": "10.0.0.3", "dst_ip": "10.0.0.99", "protocol": "UDP", "src_port": 50001, "dst_port": 443, "length": 100, "ip_length": 86})

            # 2. Idle-expire both flows at t=120 -> ML emits 10.0.0.1->10.0.0.2, ML policy-suppresses 10.0.0.3->10.0.0.99
            eng.flush_ml_flows(current_time=120.0, expire_active=False, finalization_reason="idle_expiry")

            # 3. Second flow for 10.0.0.1->10.0.0.2 flushed via eof_flush -> Heuristic cooldown-suppressed (at t=125.5) & ML cooldown-suppressed
            for dt in (0.0, 0.5):
                eng.process_packet({"timestamp": 125.0 + dt, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "protocol": "UDP", "src_port": 50002, "dst_port": 443, "length": 100, "ip_length": 86})
            eng.flush_ml_flows(expire_active=True, finalization_reason="eof_flush")
            # Repeated flush must not double-count
            eng.flush_ml_flows(expire_active=True, finalization_reason="eof_flush")

            # 4. Third flow for 10.0.0.1->10.0.0.2 flushed via shutdown_flush -> ML cooldown-suppressed
            for dt in (0.0, 0.5):
                eng.process_packet({"timestamp": 130.0 + dt, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "protocol": "UDP", "src_port": 50003, "dst_port": 443, "length": 100, "ip_length": 86})
            eng.flush_ml_flows(expire_active=True, finalization_reason="shutdown_flush")

            snap = eng.suppression_tracker.snapshot()
            ml_acc = snap["by_rule"]["RULE_ML_ANOMALY"]
            self.assertEqual(ml_acc, {
                "raw_findings": 4,
                "policy_suppressed": 1,
                "cooldown_suppressed": 2,
                "alerts_emitted": 1,
            })
            heur_acc = snap["by_rule"]["RULE_TRAFFIC_VOLUME"]
            self.assertEqual(heur_acc, {
                "raw_findings": 3,
                "policy_suppressed": 1,
                "cooldown_suppressed": 1,
                "alerts_emitted": 1,
            })

            # Finalization breakdown sums exactly to ml_acc and only exists for ML
            ml_fin = snap["ml_by_finalization_reason"]
            self.assertEqual(ml_fin["idle_expiry"], {"raw_findings": 2, "policy_suppressed": 1, "cooldown_suppressed": 0, "alerts_emitted": 1})
            self.assertEqual(ml_fin["eof_flush"], {"raw_findings": 1, "policy_suppressed": 0, "cooldown_suppressed": 1, "alerts_emitted": 0})
            self.assertEqual(ml_fin["shutdown_flush"], {"raw_findings": 1, "policy_suppressed": 0, "cooldown_suppressed": 1, "alerts_emitted": 0})
            for k in ("raw_findings", "policy_suppressed", "cooldown_suppressed", "alerts_emitted"):
                self.assertEqual(sum(v[k] for v in ml_fin.values()), ml_acc[k])

            # Global counters remain exact sum of per-rule counters
            self.assertEqual(snap["findings_evaluated"], ml_acc["raw_findings"] + heur_acc["raw_findings"])
            self.assertEqual(snap["alerts_created"], ml_acc["alerts_emitted"] + heur_acc["alerts_emitted"])
            self.assertEqual(snap["suppressed_by_allowlist"], ml_acc["policy_suppressed"] + heur_acc["policy_suppressed"])
            self.assertEqual(snap["suppressed_by_cooldown"], ml_acc["cooldown_suppressed"] + heur_acc["cooldown_suppressed"])


if __name__ == "__main__":
    unittest.main()
