"""End-to-end system tests covering capture metadata through Flask API & SQLite."""

from pathlib import Path
import tempfile
import time
import unittest

from scapy.all import IP, Raw, TCP, UDP

from netsentry.capture.packet_sniffer import extract_packet_metadata
from netsentry.dashboard.app import create_app
from netsentry.dashboard.monitoring_controller import MonitoringController
from netsentry.detection.alert_manager import AlertManager
from netsentry.detection.rule_engine import RuleEngine
from netsentry.detection.rules import PortScanRule, TrafficVolumeRule
from netsentry.features.feature_extractor import FEATURE_NAMES
from netsentry.features.traffic_analyzer import TrafficAnalyzer
from netsentry.ml.ml_detector import MLDetector
from netsentry.storage import (
    AlertRepository,
    DatabaseManager,
    FlowRepository,
    SessionRepository,
)


class TestEndToEndSystem(unittest.TestCase):
    """Tests complete metadata -> flow -> IDS/ML -> SQLite -> Flask API flow."""

    IFACE = r"\Device\NPF_{E2E-WIFI}"

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "e2e.db"

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_full_pipeline_synthetic_scapy_to_api_and_restart(self) -> None:
        """Synthetic Scapy packets flow through sniffer, IDS, SQLite, and REST API."""
        # Build synthetic Scapy packets (with dummy payload that must never leak)
        base_ts = time.time() - 15.0
        scapy_packets = []
        for idx, port in enumerate((22, 80, 443)):
            pkt = (
                IP(src="192.168.1.99", dst="192.168.1.70")
                / TCP(sport=40000 + idx, dport=port, flags="S")
                / Raw(load=b"CONFIDENTIAL_E2E_PAYLOAD")
            )
            pkt.time = base_ts + idx
            scapy_packets.append(pkt)

        # Later packet on a different flow to expire earlier UDP flow
        udp_pkt = IP(src="192.168.1.70", dst="8.8.8.8") / UDP(sport=55000, dport=53)
        udp_pkt.time = base_ts
        later_pkt = IP(src="192.168.1.70", dst="1.1.1.1") / UDP(sport=55001, dport=53)
        later_pkt.time = base_ts + 15.0

        stream = [udp_pkt, *scapy_packets, later_pkt]

        def synthetic_capture(interface, on_metadata, stop_event):
            for pkt in stream:
                meta = extract_packet_metadata(pkt)
                if meta is not None:
                    on_metadata(meta)
            stop_event.wait(timeout=5.0)

        db = DatabaseManager(db_path=self.db_path)
        db.initialize()
        alert_repo = AlertRepository(db)
        flow_repo = FlowRepository(db)
        session_repo = SessionRepository(db)

        alert_mgr = AlertManager(cooldown_seconds=60.0, alert_repository=alert_repo)
        engine = RuleEngine(
            rules=[
                PortScanRule(distinct_port_threshold=3, min_attempts=3),
                TrafficVolumeRule(max_packets=100, max_bytes=100_000),
            ],
            alert_manager=alert_mgr,
        )
        ctrl = MonitoringController(
            traffic_analyzer=TrafficAnalyzer(idle_timeout=5.0),
            rule_engine=engine,
            capture_fn=synthetic_capture,
            interface_list_fn=lambda: [self.IFACE],
            authorized_interfaces=[self.IFACE],
            default_interface=self.IFACE,
            db_manager=db,
            alert_repository=alert_repo,
            flow_repository=flow_repo,
            session_repository=session_repo,
        )

        app = create_app(controller=ctrl)
        client = app.test_client()

        # Health & start
        self.assertEqual(client.get("/api/health").status_code, 200)
        start_resp = client.post("/api/monitoring/start", json={"interface": self.IFACE})
        self.assertEqual(start_resp.status_code, 200)

        deadline = time.time() + 2.0
        while ctrl.get_status()["packets_processed"] < 5 and time.time() < deadline:
            time.sleep(0.02)

        stop_resp = client.post("/api/monitoring/stop")
        self.assertEqual(stop_resp.status_code, 200)

        # Verify traffic summary, flows, alerts, and zero payload leakage
        summary_body = client.get("/api/traffic/summary").get_json()["data"]
        self.assertEqual(summary_body["total_packets"], 5)

        alerts_resp = client.get("/api/alerts")
        self.assertNotIn("CONFIDENTIAL_E2E_PAYLOAD", alerts_resp.get_data(as_text=True))
        alerts_data = alerts_resp.get_json()["data"]
        self.assertEqual(alerts_data["total"], 1)
        self.assertEqual(alerts_data["items"][0]["rule_id"], "RULE_PORT_SCAN")

        completed_flows = client.get("/api/flows/completed").get_json()["data"]
        self.assertGreaterEqual(completed_flows["total"], 1)
        self.assertEqual(
            tuple(completed_flows["items"][0]["features"].keys()),
            FEATURE_NAMES,
        )

        # Recreate app on same DB and confirm historical alerts & flows survive
        app2 = create_app(db_path=self.db_path)
        client2 = app2.test_client()
        self.assertEqual(
            client2.get("/api/alerts").get_json()["data"]["total"], 1
        )
        self.assertGreaterEqual(
            client2.get("/api/flows/completed").get_json()["data"]["total"], 1
        )

    def test_trained_official_bundle_loads_if_present(self) -> None:
        """If models/netsentry_ml_v1.joblib exists, MLDetector loads and predicts."""
        bundle_path = Path("models/netsentry_ml_v1.joblib")
        if not bundle_path.is_file():
            self.skipTest("Trained model bundle not present in models/.")

        detector = MLDetector(bundle_path=bundle_path)
        self.assertTrue(detector.is_available)
        self.assertEqual(detector.model_name, "RandomForestClassifier")
        sample = {name: 1.0 for name in FEATURE_NAMES}
        sample["protocol_code"] = 1
        res = detector.predict_features(sample)
        self.assertTrue(res.success)
        self.assertIn(res.predicted_label, (0, 1))
        self.assertIsNotNone(res.probability)


if __name__ == "__main__":
    unittest.main()
