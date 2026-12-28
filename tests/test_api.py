"""Unit tests for the NetSentry Flask REST API."""

from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from netsentry.dashboard.app import create_app
from netsentry.dashboard.monitoring_controller import MonitoringController
from netsentry.detection.alert_manager import AlertManager, AlertSeverity
from netsentry.detection.correlation import IncidentCorrelator
from netsentry.detection.rule_engine import RuleEngine
from netsentry.detection.rules import TrafficVolumeRule
from netsentry.storage.alert_repository import AlertRepository
from netsentry.storage.database import DatabaseError, DatabaseManager
from netsentry.storage.incident_repository import IncidentRepository


class TestNetSentryAPI(unittest.TestCase):
    """Tests Flask app factory, endpoints, error envelopes, and pagination."""

    IFACE = r"\Device\NPF_{TEST-WIFI}"

    def _make_app_and_controller(self, capture_fn=None):
        def default_capture(interface, on_metadata, stop_event):
            stop_event.wait(timeout=1.0)

        engine = RuleEngine(
            rules=[TrafficVolumeRule(max_packets=2, max_bytes=100_000)]
        )
        controller = MonitoringController(
            rule_engine=engine,
            capture_fn=capture_fn or default_capture,
            interface_list_fn=lambda: [self.IFACE],
            authorized_interfaces=[self.IFACE],
            default_interface=self.IFACE,
        )
        app = create_app(controller=controller)
        return app, controller

    def test_health_and_status_endpoints(self) -> None:
        """Health and status return 200 with honest subsystem & ML status."""
        app, _ = self._make_app_and_controller()
        client = app.test_client()

        health_resp = client.get("/api/health")
        self.assertEqual(health_resp.status_code, 200)
        health_json = health_resp.get_json()
        self.assertTrue(health_json["success"])
        self.assertEqual(health_json["data"]["status"], "healthy")

        status_resp = client.get("/api/status")
        self.assertEqual(status_resp.status_code, 200)
        status_json = status_resp.get_json()
        self.assertTrue(status_json["success"])
        self.assertEqual(status_json["data"]["monitoring_state"], "stopped")
        self.assertFalse(
            status_json["data"]["components"]["ml_detector"]["model_loaded"]
        )

    def test_monitoring_start_stop_and_conflicts(self) -> None:
        """Start/stop lifecycle returns 200; invalid interface 400; conflicts 409."""
        app, _ = self._make_app_and_controller()
        client = app.test_client()

        # Stop while inactive -> 409
        stop_early = client.post("/api/monitoring/stop")
        self.assertEqual(stop_early.status_code, 409)
        self.assertFalse(stop_early.get_json()["success"])

        # Invalid/unauthorized interface -> 400
        bad_start = client.post(
            "/api/monitoring/start",
            json={"interface": r"\Device\NPF_{UNAUTHORIZED}"},
        )
        self.assertEqual(bad_start.status_code, 400)
        self.assertEqual(bad_start.get_json()["error"]["code"], "INVALID_REQUEST")

        # Valid start -> 200
        good_start = client.post(
            "/api/monitoring/start", json={"interface": self.IFACE}
        )
        self.assertEqual(good_start.status_code, 200)
        self.assertEqual(
            good_start.get_json()["data"]["monitoring_state"], "running"
        )

        # Duplicate start -> 409
        dup_start = client.post(
            "/api/monitoring/start", json={"interface": self.IFACE}
        )
        self.assertEqual(dup_start.status_code, 409)

        # Valid stop -> 200
        good_stop = client.post("/api/monitoring/stop")
        self.assertEqual(good_stop.status_code, 200)
        self.assertEqual(
            good_stop.get_json()["data"]["monitoring_state"], "stopped"
        )

    def test_traffic_flows_and_alerts_endpoints(self) -> None:
        """Traffic, flow pagination, and alert filtering/detail endpoints work."""
        app, controller = self._make_app_and_controller()
        client = app.test_client()

        # Seed synthetic packets directly through controller callback
        for idx, port in enumerate((53, 80, 443)):
            controller._on_packet_metadata(
                {
                    "timestamp": 100.0 + idx,
                    "src_ip": "192.168.1.70",
                    "dst_ip": "93.184.216.34",
                    "protocol": "TCP",
                    "src_port": 50000 + idx,
                    "dst_port": port,
                    "length": 100,
                    "tcp_flags": "S",
                }
            )

        summary_resp = client.get("/api/traffic/summary")
        self.assertEqual(summary_resp.status_code, 200)
        self.assertEqual(summary_resp.get_json()["data"]["total_packets"], 3)

        proto_resp = client.get("/api/traffic/protocols")
        self.assertEqual(proto_resp.status_code, 200)
        self.assertEqual(
            proto_resp.get_json()["data"]["protocol_counts"]["TCP"], 3
        )

        flows_resp = client.get("/api/flows?limit=2&offset=0")
        self.assertEqual(flows_resp.status_code, 200)
        flows_data = flows_resp.get_json()["data"]
        self.assertEqual(flows_data["total"], 3)
        self.assertEqual(flows_data["count"], 2)
        self.assertIn("features", flows_data["items"][0])

        active_resp = client.get("/api/flows/active?include_features=false")
        self.assertEqual(active_resp.status_code, 200)
        self.assertNotIn("features", active_resp.get_json()["data"]["items"][0])

        completed_resp = client.get("/api/flows/completed")
        self.assertEqual(completed_resp.status_code, 200)
        self.assertEqual(completed_resp.get_json()["data"]["total"], 0)

        alerts_resp = client.get("/api/alerts?severity=MEDIUM")
        self.assertEqual(alerts_resp.status_code, 200)
        alerts_data = alerts_resp.get_json()["data"]
        self.assertEqual(alerts_data["total"], 1)
        alert_id = alerts_data["items"][0]["alert_id"]

        detail_resp = client.get(f"/api/alerts/{alert_id}")
        self.assertEqual(detail_resp.status_code, 200)
        self.assertEqual(detail_resp.get_json()["data"]["alert_id"], alert_id)

        missing_resp = client.get("/api/alerts/ALERT-999999")
        self.assertEqual(missing_resp.status_code, 404)
        self.assertEqual(missing_resp.get_json()["error"]["code"], "NOT_FOUND")

    def test_invalid_query_params_and_404_error_envelope(self) -> None:
        """Invalid query parameters and unknown routes return consistent errors."""
        app, _ = self._make_app_and_controller()
        client = app.test_client()

        for bad_url in (
            "/api/flows?limit=0",
            "/api/flows?limit=abc",
            "/api/alerts?severity=BOGUS",
            "/api/traffic/summary?window_seconds=-5",
        ):
            resp = client.get(bad_url)
            self.assertEqual(resp.status_code, 400)
            body = resp.get_json()
            self.assertFalse(body["success"])
            self.assertEqual(body["error"]["code"], "INVALID_REQUEST")

        not_found = client.get("/api/does-not-exist")
        self.assertEqual(not_found.status_code, 404)
        self.assertFalse(not_found.get_json()["success"])

    def test_interfaces_discovery_endpoint_success_and_error(self) -> None:
        """GET /api/interfaces returns structured metadata and handles errors."""
        discovery_payload = {
            "interfaces": [
                {
                    "id": self.IFACE,
                    "name": "Wi-Fi",
                    "adapter_name": "Test Wi-Fi Adapter",
                    "ipv4_addresses": ["192.168.1.50"],
                    "ipv6_addresses": [],
                    "is_loopback": False,
                    "is_physical": True,
                    "adapter_kind": "physical",
                    "media_type": "wifi",
                    "is_connected": True,
                    "connection_status": "connected",
                    "is_recommended": True,
                    "recommendation_reason": "Connected physical wifi adapter",
                },
                {
                    "id": r"\Device\NPF_{UNAUTHORIZED}",
                    "name": "Ethernet",
                    "adapter_name": "Unauthorized Adapter",
                    "ipv4_addresses": [],
                    "ipv6_addresses": [],
                    "is_loopback": False,
                    "is_physical": True,
                    "adapter_kind": "physical",
                    "media_type": "ethernet",
                    "is_connected": True,
                    "connection_status": "connected",
                    "is_recommended": False,
                    "recommendation_reason": None,
                },
            ],
            "recommended_interface_id": self.IFACE,
            "selection_mode": "auto_preselect",
            "recommendation_message": "Recommended connected physical adapter: Wi-Fi.",
        }
        controller = MonitoringController(
            interface_list_fn=lambda: [self.IFACE],
            interface_discovery_fn=lambda: discovery_payload,
            authorized_interfaces=[self.IFACE],
            default_interface=self.IFACE,
        )
        app = create_app(controller=controller)
        client = app.test_client()

        resp = client.get("/api/interfaces")
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertTrue(body["success"])
        data = body["data"]
        self.assertEqual(data["recommended_interface_id"], self.IFACE)
        self.assertEqual(data["selection_mode"], "auto_preselect")
        self.assertEqual(len(data["interfaces"]), 1)
        self.assertEqual(data["interfaces"][0]["name"], "Wi-Fi")

        # Error case: discovery failure -> 500 INTERFACE_DISCOVERY_ERROR
        def failing_discovery():
            raise RuntimeError("Npcap unavailable")

        err_controller = MonitoringController(
            interface_discovery_fn=failing_discovery,
        )
        err_app = create_app(controller=err_controller)
        err_resp = err_app.test_client().get("/api/interfaces")
        self.assertEqual(err_resp.status_code, 500)
        err_body = err_resp.get_json()
        self.assertFalse(err_body["success"])
        self.assertEqual(err_body["error"]["code"], "INTERFACE_DISCOVERY_ERROR")

    def test_alert_status_patch_in_memory_and_validation(self) -> None:
        """PATCH /api/alerts/<id>/status validates input, updates status, and updates summary."""
        app, controller = self._make_app_and_controller()
        client = app.test_client()

        for idx in range(2):
            controller._on_packet_metadata(
                {
                    "timestamp": 100.0 + idx,
                    "src_ip": "192.168.1.70",
                    "dst_ip": "93.184.216.34",
                    "protocol": "TCP",
                    "src_port": 50000 + idx,
                    "dst_port": 443,
                    "length": 100,
                    "tcp_flags": "S",
                }
            )

        list_resp = client.get("/api/alerts")
        self.assertEqual(list_resp.status_code, 200)
        list_data = list_resp.get_json()["data"]
        self.assertEqual(list_data["total"], 1)
        self.assertEqual(list_data["summary"]["open"], 1)
        self.assertEqual(list_data["summary"]["medium"], 1)
        alert_id = list_data["items"][0]["alert_id"]

        # Invalid payloads -> 400 INVALID_REQUEST
        for bad_kwargs in (
            {"data": "not-json", "content_type": "text/plain"},
            {"json": ["not", "a", "dict"]},
            {"json": {}},
            {"json": {"status": ""}},
            {"json": {"status": 123}},
            {"json": {"status": "BOGUS"}},
        ):
            bad_resp = client.patch(f"/api/alerts/{alert_id}/status", **bad_kwargs)
            self.assertEqual(bad_resp.status_code, 400)
            self.assertEqual(bad_resp.get_json()["error"]["code"], "INVALID_REQUEST")

        # Unknown alert ID -> 404 NOT_FOUND
        missing_resp = client.patch(
            "/api/alerts/ALERT-999999/status",
            json={"status": "ACKNOWLEDGED"},
        )
        self.assertEqual(missing_resp.status_code, 404)
        self.assertEqual(missing_resp.get_json()["error"]["code"], "NOT_FOUND")

        # Valid transitions: OPEN -> ACKNOWLEDGED -> RESOLVED -> OPEN
        for next_status in ("acknowledged", "RESOLVED", "OPEN"):
            ok_resp = client.patch(
                f"/api/alerts/{alert_id}/status",
                json={"status": next_status},
            )
            self.assertEqual(ok_resp.status_code, 200)
            ok_body = ok_resp.get_json()
            self.assertTrue(ok_body["success"])
            self.assertEqual(ok_body["data"]["status"], next_status.upper())

            get_resp = client.get(f"/api/alerts/{alert_id}")
            self.assertEqual(get_resp.status_code, 200)
            self.assertEqual(get_resp.get_json()["data"]["status"], next_status.upper())

    def test_alert_status_persistence_filtering_and_summary_parity(self) -> None:
        """Status updates and filtered summary counts persist in SQLite across restart."""
        from pathlib import Path
        import tempfile
        from netsentry.detection.alert_manager import AlertSeverity
        from netsentry.storage import AlertRepository, DatabaseManager

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "api_alerts.db"
            app1 = create_app(db_path=db_path)
            ctrl1 = app1.extensions["monitoring_controller"]
            now = time.time()

            # Create 3 alerts across 2 source IPs
            mgr = ctrl1.rule_engine.alert_manager
            mgr.cooldown_seconds = 0.0
            a1 = mgr.create_alert(
                rule_id="RULE_SYN_SCAN",
                title="SYN Scan",
                description="D1",
                severity=AlertSeverity.HIGH,
                source_ip="10.0.0.1",
                timestamp=now - 3.0,
            )
            a2 = mgr.create_alert(
                rule_id="RULE_CONN_FREQ",
                title="Conn Freq",
                description="D2",
                severity=AlertSeverity.MEDIUM,
                source_ip="10.0.0.1",
                timestamp=now - 2.0,
            )
            a3 = mgr.create_alert(
                rule_id="RULE_ML_ANOMALY",
                title="ML",
                description="D3",
                severity=AlertSeverity.HIGH,
                source_ip="10.0.0.2",
                timestamp=now - 1.0,
            )
            assert a1 is not None and a2 is not None and a3 is not None

            client1 = app1.test_client()
            patch_resp = client1.patch(
                f"/api/alerts/{a1.alert_id}/status",
                json={"status": "ACKNOWLEDGED"},
            )
            self.assertEqual(patch_resp.status_code, 200)

            # Restart app against same SQLite DB
            app2 = create_app(db_path=db_path)
            client2 = app2.test_client()

            detail = client2.get(f"/api/alerts/{a1.alert_id}").get_json()["data"]
            self.assertEqual(detail["status"], "ACKNOWLEDGED")

            # Filtered query + pagination + summary
            filtered = client2.get(
                "/api/alerts?source_ip=10.0.0.1&limit=1&offset=0"
            ).get_json()["data"]
            self.assertEqual(filtered["total"], 2)
            self.assertEqual(filtered["count"], 1)
            self.assertEqual(filtered["items"][0]["alert_id"], a2.alert_id)
            self.assertEqual(
                filtered["summary"],
                {
                    "total": 2,
                    "critical": 0,
                    "high": 1,
                    "medium": 1,
                    "low": 0,
                    "ml_anomalies": 0,
                    "open": 1,
                    "acknowledged": 1,
                    "resolved": 0,
                    "feedback": {
                        "total_alerts": 2,
                        "reviewed": 0,
                        "unreviewed": 2,
                        "confirmed_suspicious": 0,
                        "benign_false_positive": 0,
                        "uncertain": 0,
                        "feedback_coverage_pct": 0.0,
                    },
                },
            )

            # Full summary includes ML anomaly count
            all_data = client2.get("/api/alerts?limit=1&offset=0").get_json()["data"]
            self.assertEqual(all_data["summary"]["total"], 3)
            self.assertEqual(all_data["summary"]["high"], 2)
            self.assertEqual(all_data["summary"]["ml_anomalies"], 1)

    def test_alert_feedback_endpoint_validation_filtering_and_error_safety(self) -> None:
        """PATCH /api/alerts/<id>/feedback validates inputs, persists, and hides DB internals."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db = DatabaseManager(db_path=Path(tmpdir) / "feedback_api.db")
            db.initialize()
            repo = AlertRepository(db)
            alert_mgr = AlertManager(alert_repository=repo)
            a1 = alert_mgr.create_alert(
                rule_id="RULE_SYN_SCAN",
                title="SYN Scan",
                description="Scan",
                severity=AlertSeverity.HIGH,
                source_ip="10.0.0.10",
                destination_ip="10.0.0.1",
                timestamp=100.0,
            )
            a2 = alert_mgr.create_alert(
                rule_id="RULE_BEACONING",
                title="Beaconing",
                description="Periodic",
                severity=AlertSeverity.MEDIUM,
                source_ip="10.0.0.11",
                destination_ip="10.0.0.2",
                timestamp=200.0,
            )
            assert a1 is not None and a2 is not None

            ctrl = MonitoringController(
                rule_engine=RuleEngine(rules=[], alert_manager=alert_mgr),
                db_manager=db,
                alert_repository=repo,
            )
            client = create_app(controller=ctrl).test_client()

            # Valid feedback + trimmed note
            resp = client.patch(
                f"/api/alerts/{a1.alert_id}/feedback",
                json={
                    "feedback": "BENIGN_FALSE_POSITIVE",
                    "note": "  Expected CDN healthcheck.  ",
                },
            )
            self.assertEqual(resp.status_code, 200)
            updated = resp.get_json()["data"]
            self.assertEqual(updated["feedback"], "BENIGN_FALSE_POSITIVE")
            self.assertEqual(updated["feedback_note"], "Expected CDN healthcheck.")
            self.assertIsNotNone(updated["feedback_updated_at"])

            # Filter by feedback
            filtered = client.get("/api/alerts?feedback=BENIGN_FALSE_POSITIVE").get_json()["data"]
            self.assertEqual(filtered["total"], 1)
            self.assertEqual(filtered["items"][0]["alert_id"], a1.alert_id)

            all_alerts = client.get("/api/alerts").get_json()["data"]
            self.assertEqual(
                all_alerts["summary"]["feedback"],
                {
                    "total_alerts": 2,
                    "reviewed": 1,
                    "unreviewed": 1,
                    "confirmed_suspicious": 0,
                    "benign_false_positive": 1,
                    "uncertain": 0,
                    "feedback_coverage_pct": 50.0,
                },
            )

            # Validation errors -> 400
            self.assertEqual(
                client.patch(
                    f"/api/alerts/{a1.alert_id}/feedback",
                    data="not-json",
                    content_type="application/json",
                ).status_code,
                400,
            )
            self.assertEqual(
                client.patch(
                    f"/api/alerts/{a1.alert_id}/feedback",
                    json={"feedback": "INVALID_ENUM"},
                ).status_code,
                400,
            )
            self.assertEqual(
                client.patch(
                    f"/api/alerts/{a1.alert_id}/feedback",
                    json={"feedback": "UNCERTAIN", "note": 123},
                ).status_code,
                400,
            )
            self.assertEqual(
                client.patch(
                    f"/api/alerts/{a1.alert_id}/feedback",
                    json={"feedback": "UNCERTAIN", "note": "x" * 501},
                ).status_code,
                400,
            )

            # Missing alert -> 404
            self.assertEqual(
                client.patch(
                    "/api/alerts/ALERT-999999/feedback",
                    json={"feedback": "CONFIRMED_SUSPICIOUS"},
                ).status_code,
                404,
            )

            # Internal DB error -> 500 without leaking internals
            with patch.object(
                repo,
                "update_feedback",
                side_effect=DatabaseError("sqlite3 secret table dump"),
            ):
                err_resp = client.patch(
                    f"/api/alerts/{a1.alert_id}/feedback",
                    json={"feedback": "CONFIRMED_SUSPICIOUS"},
                )
            self.assertEqual(err_resp.status_code, 500)
            err_body = err_resp.get_json()
            self.assertEqual(err_body["error"]["code"], "INTERNAL_ERROR")
            self.assertNotIn("sqlite3", err_body["error"]["message"])
            self.assertNotIn("secret", err_body["error"]["message"])

    def test_incident_api_endpoints_filtering_detail_and_status_independence(self) -> None:
        """GET /api/incidents, GET /api/incidents/<id>, and PATCH status work end-to-end."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db = DatabaseManager(db_path=Path(tmpdir) / "inc_api.db")
            db.initialize()
            alert_repo = AlertRepository(db)
            inc_repo = IncidentRepository(db)
            correlator = IncidentCorrelator(
                incident_repository=inc_repo, alert_repository=alert_repo
            )
            alert_mgr = AlertManager(
                cooldown_seconds=0.0,
                alert_repository=alert_repo,
                incident_correlator=correlator,
            )

            # Incident 1: HIGH confidence (multi-rule same src -> dst)
            a1 = alert_mgr.create_alert(
                rule_id="RULE_SYN_SCAN",
                title="SYN Scan",
                description="Scan",
                severity=AlertSeverity.HIGH,
                source_ip="192.168.1.50",
                destination_ip="10.0.0.10",
                timestamp=1000.0,
            )
            a2 = alert_mgr.create_alert(
                rule_id="RULE_PORT_SCAN",
                title="Port Scan",
                description="Scan",
                severity=AlertSeverity.MEDIUM,
                source_ip="192.168.1.50",
                destination_ip="10.0.0.10",
                timestamp=1050.0,
            )
            # Incident 2: MEDIUM confidence (same src, null dst)
            b1 = alert_mgr.create_alert(
                rule_id="RULE_CONN_FREQ",
                title="Freq",
                description="Freq",
                severity=AlertSeverity.LOW,
                source_ip="192.168.1.75",
                destination_ip=None,
                timestamp=1100.0,
            )
            b2 = alert_mgr.create_alert(
                rule_id="RULE_TRAFFIC_VOLUME",
                title="Vol",
                description="Vol",
                severity=AlertSeverity.LOW,
                source_ip="192.168.1.75",
                destination_ip=None,
                timestamp=1120.0,
            )
            assert a1 and a2 and b1 and b2

            ctrl = MonitoringController(
                rule_engine=RuleEngine(rules=[], alert_manager=alert_mgr),
                db_manager=db,
                alert_repository=alert_repo,
                incident_repository=inc_repo,
                incident_correlator=correlator,
            )
            client = create_app(controller=ctrl).test_client()

            # List & pagination
            all_resp = client.get("/api/incidents?limit=1&offset=0")
            self.assertEqual(all_resp.status_code, 200)
            all_data = all_resp.get_json()["data"]
            self.assertEqual(all_data["total"], 2)
            self.assertEqual(all_data["count"], 1)
            self.assertEqual(all_data["summary"]["high_confidence"], 1)
            self.assertEqual(all_data["summary"]["medium_confidence"], 1)

            # Confidence, severity, and search filters
            high_conf = client.get("/api/incidents?confidence=HIGH").get_json()["data"]
            self.assertEqual(high_conf["total"], 1)
            inc1_id = high_conf["items"][0]["incident_id"]

            null_dst_search = client.get("/api/incidents?search=192.168.1.75").get_json()["data"]
            self.assertEqual(null_dst_search["total"], 1)
            self.assertIsNone(null_dst_search["items"][0]["primary_destination_ip"])

            # Detail + linked alerts
            detail_resp = client.get(f"/api/incidents/{inc1_id}")
            self.assertEqual(detail_resp.status_code, 200)
            detail = detail_resp.get_json()["data"]
            self.assertEqual(len(detail["linked_alerts"]), 2)
            self.assertGreaterEqual(len(detail["correlation_reasons"]), 1)

            # Unknown incident -> 404
            self.assertEqual(
                client.get("/api/incidents/INC-999999").status_code,
                404,
            )

            # Valid status transitions (OPEN -> ACKNOWLEDGED -> RESOLVED -> OPEN)
            for next_status in ("ACKNOWLEDGED", "RESOLVED", "OPEN"):
                patch_resp = client.patch(
                    f"/api/incidents/{inc1_id}/status",
                    json={"status": next_status},
                )
                self.assertEqual(patch_resp.status_code, 200)
                self.assertEqual(patch_resp.get_json()["data"]["status"], next_status)

            # Linked alerts' status and feedback remain untouched
            a1_detail = client.get(f"/api/alerts/{a1.alert_id}").get_json()["data"]
            self.assertEqual(a1_detail["status"], "OPEN")
            self.assertEqual(a1_detail["feedback"], "UNREVIEWED")

            # Validation errors -> 400, unknown -> 404
            self.assertEqual(
                client.patch(
                    f"/api/incidents/{inc1_id}/status",
                    data="bad-json",
                    content_type="application/json",
                ).status_code,
                400,
            )
            self.assertEqual(
                client.patch(
                    f"/api/incidents/{inc1_id}/status",
                    json={"status": "INVALID"},
                ).status_code,
                400,
            )
            self.assertEqual(
                client.patch(
                    "/api/incidents/INC-999999/status",
                    json={"status": "RESOLVED"},
                ).status_code,
                404,
            )

    def test_interfaces_error_sanitized_without_internal_details(self) -> None:
        """GET /api/interfaces 500 response hides internal OS/driver exception details."""
        app, controller = self._make_app_and_controller()
        client = app.test_client()
        with patch.object(
            controller,
            "get_interfaces",
            side_effect=RuntimeError(r"C:\Npcap\secret_driver_path failed with errno 42"),
        ):
            resp = client.get("/api/interfaces")
        self.assertEqual(resp.status_code, 500)
        body = resp.get_json()
        self.assertFalse(body["success"])
        self.assertEqual(body["error"]["code"], "INTERFACE_DISCOVERY_ERROR")
        self.assertEqual(
            body["error"]["message"], "Failed to discover network interfaces."
        )
        self.assertNotIn("Npcap", body["error"]["message"])
        self.assertNotIn("errno", body["error"]["message"])


if __name__ == "__main__":
    unittest.main()
