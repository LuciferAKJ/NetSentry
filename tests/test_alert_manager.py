"""Unit tests for netsentry.detection.alert_manager."""

import unittest

from netsentry.detection.alert_manager import (
    AlertManager,
    AlertSeverity,
    AlertStatus,
)


class TestAlertManager(unittest.TestCase):
    """Tests alert creation, filtering, lifecycle, cooldown, and bounds."""

    def test_create_alert_sets_fields_and_open_status(self) -> None:
        """Created alerts include deterministic ID, severity, evidence, and OPEN status."""
        manager = AlertManager(cooldown_seconds=30.0, max_alerts=10)
        alert = manager.create_alert(
            rule_id="RULE_SYN_SCAN",
            title="Potential SYN Scan",
            description="High SYN rate observed.",
            severity=AlertSeverity.HIGH,
            source_ip="192.168.1.99",
            destination_ip="192.168.1.70",
            timestamp=1000.0,
            evidence={"syn_count": 20},
        )
        self.assertIsNotNone(alert)
        assert alert is not None
        self.assertEqual(alert.alert_id, "ALERT-000001")
        self.assertEqual(alert.severity, AlertSeverity.HIGH)
        self.assertEqual(alert.status, AlertStatus.OPEN)
        self.assertEqual(alert.evidence["syn_count"], 20)

    def test_duplicate_alerts_suppressed_during_cooldown(self) -> None:
        """Duplicate alerts for same rule/source/dest are suppressed within cooldown."""
        manager = AlertManager(cooldown_seconds=60.0)
        first = manager.create_alert(
            rule_id="RULE_PORT_SCAN",
            title="Port Scan",
            description="Scan",
            severity="HIGH",
            source_ip="10.0.0.5",
            destination_ip="10.0.0.1",
            timestamp=100.0,
        )
        suppressed = manager.create_alert(
            rule_id="RULE_PORT_SCAN",
            title="Port Scan",
            description="Scan",
            severity="HIGH",
            source_ip="10.0.0.5",
            destination_ip="10.0.0.1",
            timestamp=130.0,
        )
        after_cooldown = manager.create_alert(
            rule_id="RULE_PORT_SCAN",
            title="Port Scan",
            description="Scan",
            severity="HIGH",
            source_ip="10.0.0.5",
            destination_ip="10.0.0.1",
            timestamp=160.0,
        )
        self.assertIsNotNone(first)
        self.assertIsNone(suppressed)
        self.assertIsNotNone(after_cooldown)
        self.assertEqual(manager.alert_count, 2)

    def test_filtering_and_lifecycle_acknowledge_resolve(self) -> None:
        """Alerts can be filtered by severity/status and acknowledged/resolved."""
        manager = AlertManager(cooldown_seconds=0.0)
        a1 = manager.create_alert(
            rule_id="R1",
            title="T1",
            description="D1",
            severity=AlertSeverity.HIGH,
            source_ip="10.0.0.1",
            timestamp=100.0,
        )
        a2 = manager.create_alert(
            rule_id="R2",
            title="T2",
            description="D2",
            severity=AlertSeverity.MEDIUM,
            source_ip="10.0.0.2",
            timestamp=101.0,
        )
        assert a1 is not None and a2 is not None

        self.assertTrue(manager.acknowledge_alert(a1.alert_id))
        self.assertTrue(manager.resolve_alert(a2.alert_id))
        self.assertFalse(manager.acknowledge_alert("ALERT-999999"))

        high_ack = manager.get_alerts(
            severity=AlertSeverity.HIGH, status=AlertStatus.ACKNOWLEDGED
        )
        self.assertEqual([a.alert_id for a in high_ack], [a1.alert_id])

        resolved = manager.get_alerts(status=AlertStatus.RESOLVED)
        self.assertEqual([a.alert_id for a in resolved], [a2.alert_id])

    def test_max_alert_storage_enforced(self) -> None:
        """Storing more than max_alerts evicts oldest alerts."""
        manager = AlertManager(cooldown_seconds=0.0, max_alerts=2)
        for idx in range(4):
            manager.create_alert(
                rule_id="R1",
                title="T",
                description="D",
                severity=AlertSeverity.LOW,
                source_ip=f"10.0.0.{idx}",
                timestamp=float(100 + idx),
            )
        self.assertEqual(manager.alert_count, 2)
        remaining_ids = [a.alert_id for a in manager.get_alerts()]
        self.assertEqual(remaining_ids, ["ALERT-000004", "ALERT-000003"])

    def test_out_of_order_cooldown_timestamps(self) -> None:
        """Older timestamps are not suppressed and do not move latest cooldown back."""
        manager = AlertManager(cooldown_seconds=60.0)
        latest = manager.create_alert(
            rule_id="R1",
            title="T",
            description="D",
            severity=AlertSeverity.HIGH,
            source_ip="10.0.0.1",
            timestamp=200.0,
        )
        older = manager.create_alert(
            rule_id="R1",
            title="T",
            description="D",
            severity=AlertSeverity.HIGH,
            source_ip="10.0.0.1",
            timestamp=100.0,
        )
        equal = manager.create_alert(
            rule_id="R1",
            title="T",
            description="D",
            severity=AlertSeverity.HIGH,
            source_ip="10.0.0.1",
            timestamp=200.0,
        )
        within = manager.create_alert(
            rule_id="R1",
            title="T",
            description="D",
            severity=AlertSeverity.HIGH,
            source_ip="10.0.0.1",
            timestamp=230.0,
        )
        after = manager.create_alert(
            rule_id="R1",
            title="T",
            description="D",
            severity=AlertSeverity.HIGH,
            source_ip="10.0.0.1",
            timestamp=260.0,
        )

        self.assertIsNotNone(latest)
        self.assertIsNotNone(older)
        self.assertIsNone(equal)
        self.assertIsNone(within)
        self.assertIsNotNone(after)

    def test_cooldown_storage_bounded_when_exceeding_max_alerts(self) -> None:
        """Cooldown tracking stays bounded <= max_cooldown_entries under many sources."""
        manager = AlertManager(cooldown_seconds=60.0, max_alerts=3)
        for idx in range(20):
            manager.create_alert(
                rule_id="R1",
                title="T",
                description="D",
                severity=AlertSeverity.MEDIUM,
                source_ip=f"10.0.0.{idx}",
                timestamp=100.0 + idx,
            )
        self.assertEqual(manager.alert_count, 3)
        self.assertLessEqual(
            len(manager._last_alert_times), manager.max_cooldown_entries
        )

    def test_invalid_severity_and_status_raise_value_error(self) -> None:
        """Invalid severity or status values raise ValueError consistently."""
        manager = AlertManager()
        with self.assertRaises(ValueError):
            manager.create_alert(
                rule_id="R1",
                title="T",
                description="D",
                severity="UNKNOWN",
                source_ip="10.0.0.1",
                timestamp=100.0,
            )
        with self.assertRaises(ValueError):
            manager.get_alerts(severity="INVALID")
        with self.assertRaises(ValueError):
            manager.get_alerts(status="INVALID")
        with self.assertRaises(ValueError):
            manager.get_alerts(source_ip="   ")

    def test_in_memory_source_ip_filtering_newest_first_and_tie_breaking(self) -> None:
        """In-memory retrieval filters by source_ip and sorts newest-first deterministically."""
        from pathlib import Path
        import tempfile
        from netsentry.dashboard.monitoring_controller import MonitoringController
        from netsentry.detection.rule_engine import RuleEngine
        from netsentry.storage import AlertRepository, DatabaseManager

        manager = AlertManager(cooldown_seconds=0.0)
        manager.create_alert(
            rule_id="R1", title="T1", description="D1",
            severity=AlertSeverity.HIGH, source_ip="10.0.0.1", timestamp=100.0,
        )
        manager.create_alert(
            rule_id="R1", title="T2", description="D2",
            severity=AlertSeverity.HIGH, source_ip="10.0.0.2", timestamp=200.0,
        )
        manager.create_alert(
            rule_id="R1", title="T3", description="D3",
            severity=AlertSeverity.HIGH, source_ip="10.0.0.1", timestamp=200.0,
        )

        # Equal timestamp (200.0) tie-breaks by alert_id DESC
        all_alerts = manager.get_alerts()
        self.assertEqual(
            [a.alert_id for a in all_alerts],
            ["ALERT-000003", "ALERT-000002", "ALERT-000001"],
        )

        filtered = manager.get_alerts(source_ip="10.0.0.1")
        self.assertEqual(
            [a.alert_id for a in filtered],
            ["ALERT-000003", "ALERT-000001"],
        )

        # Verify parity between in-memory MonitoringController and SQLite repository
        ctrl_mem = MonitoringController(
            rule_engine=RuleEngine(rules=[], alert_manager=manager),
            alert_repository=None,
        )
        mem_page = ctrl_mem.get_alerts(source_ip="10.0.0.1", limit=1, offset=1)
        self.assertEqual(mem_page["total"], 2)
        self.assertEqual(mem_page["count"], 1)
        self.assertEqual(mem_page["items"][0]["alert_id"], "ALERT-000001")

        with tempfile.TemporaryDirectory() as tmpdir:
            db = DatabaseManager(db_path=Path(tmpdir) / "parity.db")
            db.initialize()
            repo = AlertRepository(db)
            for a in reversed(all_alerts):
                repo.save(a)
            ctrl_db = MonitoringController(
                rule_engine=RuleEngine(rules=[]),
                db_manager=db,
                alert_repository=repo,
            )
            db_page = ctrl_db.get_alerts(source_ip="10.0.0.1", limit=1, offset=1)
            self.assertEqual(mem_page, db_page)

    def test_occurrence_aggregation_timestamps_severity_and_bounded_evidence(self) -> None:
        """Repeated detections aggregate count, timestamps, monotonic severity, and bounded evidence."""
        manager = AlertManager(cooldown_seconds=60.0)
        first = manager.create_alert(
            rule_id="RULE_PORT_SCAN",
            title="Port Scan",
            description="Scan",
            severity=AlertSeverity.LOW,
            source_ip="10.0.0.5",
            destination_ip="10.0.0.1",
            timestamp=200.0,
            evidence={
                "protocol": "TCP",
                "protocols": ["TCP"],
                "sample_ports": [22, 80, 443, 8000, 8080, 8443],
                "sample_destination_ips": ["10.0.0.1", "10.0.0.2", "10.0.0.3"],
                "attempt_count": 6,
            },
        )
        assert first is not None
        self.assertEqual(first.occurrence_count, 1)
        self.assertEqual(first.first_seen, 200.0)
        self.assertEqual(first.last_seen, 200.0)

        # Repeated detection inside cooldown escalates severity and merges bounded evidence
        agg1 = manager.create_alert(
            rule_id="RULE_PORT_SCAN",
            title="Port Scan",
            description="Scan",
            severity=AlertSeverity.HIGH,
            source_ip="10.0.0.5",
            destination_ip="10.0.0.1",
            timestamp=230.0,
            evidence={
                "protocol": "UDP",
                "protocols": ["UDP", "ICMP", "OTHER", "TCP", "DNS"],
                "sample_ports": [53, 123, 161, 500, 1900, 5353, 9000],
                "sample_destination_ips": ["10.0.0.4", "10.0.0.5", "10.0.0.6"],
                "attempt_count": 12,
            },
        )
        self.assertIsNone(agg1)

        # Out-of-order event within [first_seen, last_seen] and lower severity
        agg2 = manager.create_alert(
            rule_id="RULE_PORT_SCAN",
            title="Port Scan",
            description="Scan",
            severity=AlertSeverity.MEDIUM,
            source_ip="10.0.0.5",
            destination_ip="10.0.0.1",
            timestamp=210.0,
            evidence={"attempt_count": 15},
        )
        self.assertIsNone(agg2)
        self.assertEqual(manager.alert_count, 1)

        stored = manager.get_alert(first.alert_id)
        assert stored is not None
        self.assertEqual(stored.occurrence_count, 3)
        self.assertEqual(stored.first_seen, 200.0)
        self.assertEqual(stored.last_seen, 230.0)
        self.assertEqual(stored.severity, AlertSeverity.HIGH)  # never downgraded
        self.assertEqual(stored.evidence["protocol"], "MIXED")
        self.assertEqual(len(stored.evidence["sample_ports"]), 10)
        self.assertEqual(len(stored.evidence["sample_destination_ips"]), 5)
        self.assertEqual(len(stored.evidence["protocols"]), 5)
        self.assertEqual(stored.evidence["attempt_count"], 15)

        # Exact boundary (230.0 + 60.0 = 290.0) creates a new alert
        after = manager.create_alert(
            rule_id="RULE_PORT_SCAN",
            title="Port Scan",
            description="Scan",
            severity=AlertSeverity.HIGH,
            source_ip="10.0.0.5",
            destination_ip="10.0.0.1",
            timestamp=290.0,
        )
        self.assertIsNotNone(after)
        self.assertEqual(manager.alert_count, 2)

    def test_acknowledged_preserved_and_resolved_excluded_from_cooldown(self) -> None:
        """ACKNOWLEDGED alerts aggregate without reset; RESOLVED alerts do not suppress."""
        manager = AlertManager(cooldown_seconds=60.0)
        a1 = manager.create_alert(
            rule_id="R1", title="T", description="D",
            severity=AlertSeverity.MEDIUM, source_ip="10.0.0.1", timestamp=100.0,
        )
        assert a1 is not None
        self.assertTrue(manager.acknowledge_alert(a1.alert_id))

        # Repeated occurrence keeps ACKNOWLEDGED status
        self.assertIsNone(
            manager.create_alert(
                rule_id="R1", title="T", description="D",
                severity=AlertSeverity.MEDIUM, source_ip="10.0.0.1", timestamp=120.0,
            )
        )
        self.assertEqual(a1.status, AlertStatus.ACKNOWLEDGED)
        self.assertEqual(a1.occurrence_count, 2)

        # Resolving clears cooldown suppression -> next detection creates ALERT-000002 OPEN
        self.assertTrue(manager.resolve_alert(a1.alert_id))
        a2 = manager.create_alert(
            rule_id="R1", title="T", description="D",
            severity=AlertSeverity.MEDIUM, source_ip="10.0.0.1", timestamp=130.0,
        )
        self.assertIsNotNone(a2)
        assert a2 is not None
        self.assertEqual(a2.alert_id, "ALERT-000002")
        self.assertEqual(a2.status, AlertStatus.OPEN)

    def test_evicted_in_memory_alert_does_not_leave_stale_suppression(self) -> None:
        """Evicting an alert from in-memory deque prevents stale suppression."""
        manager = AlertManager(cooldown_seconds=60.0, max_alerts=1)
        a1 = manager.create_alert(
            rule_id="R1", title="T1", description="D",
            severity=AlertSeverity.LOW, source_ip="10.0.0.1", timestamp=100.0,
        )
        a2 = manager.create_alert(
            rule_id="R2", title="T2", description="D",
            severity=AlertSeverity.LOW, source_ip="10.0.0.2", timestamp=105.0,
        )
        assert a1 is not None and a2 is not None
        self.assertIsNone(manager.get_alert(a1.alert_id))

        # R1 was evicted from memory; new R1 at t=110.0 must not be silently dropped
        a3 = manager.create_alert(
            rule_id="R1", title="T1", description="D",
            severity=AlertSeverity.LOW, source_ip="10.0.0.1", timestamp=110.0,
        )
        self.assertIsNotNone(a3)

    def test_repeated_aggregation_preserves_initial_evidence_across_rules(self) -> None:
        """Aggregated SYN Scan, Traffic Volume, and Port Scan alerts retain initial_evidence."""
        manager = AlertManager(cooldown_seconds=60.0)
        cases = [
            (
                "RULE_SYN_SCAN",
                "192.168.0.100",
                None,
                "15 SYNs across 1 port and 13 hosts",
                {"syn_count": 15, "distinct_ports_count": 1, "distinct_ips_count": 13},
                {"syn_count": 15, "distinct_ports_count": 1, "distinct_ips_count": 12},
            ),
            (
                "RULE_TRAFFIC_VOLUME",
                "35.186.224.35",
                None,
                "35 packets and 103441 bytes",
                {"packet_count": 35, "byte_count": 103441, "triggered_by": "byte_threshold"},
                {"packet_count": 51, "byte_count": 146522, "triggered_by": "byte_threshold"},
            ),
            (
                "RULE_PORT_SCAN",
                "192.168.0.1",
                "192.168.0.100",
                "10 distinct ports (11 attempts)",
                {"distinct_ports_count": 10, "attempt_count": 11, "sample_ports": [80, 443]},
                {"distinct_ports_count": 29, "attempt_count": 33, "sample_ports": [8080]},
            ),
        ]

        for idx, (rule_id, src, dst, desc, initial_ev, latest_ev) in enumerate(cases):
            base_ts = 1000.0 + idx * 100.0
            created = manager.create_alert(
                rule_id=rule_id,
                title=rule_id,
                description=desc,
                severity=AlertSeverity.MEDIUM,
                source_ip=src,
                destination_ip=dst,
                timestamp=base_ts,
                evidence=initial_ev,
            )
            self.assertIsNotNone(created)
            assert created is not None
            self.assertNotIn("initial_evidence", created.evidence)

            # Second and third occurrences inside cooldown
            self.assertIsNone(
                manager.create_alert(
                    rule_id=rule_id,
                    title=rule_id,
                    description="later desc",
                    severity=AlertSeverity.MEDIUM,
                    source_ip=src,
                    destination_ip=dst,
                    timestamp=base_ts + 2.0,
                    evidence=latest_ev,
                )
            )
            self.assertIsNone(
                manager.create_alert(
                    rule_id=rule_id,
                    title=rule_id,
                    description="even later desc",
                    severity=AlertSeverity.MEDIUM,
                    source_ip=src,
                    destination_ip=dst,
                    timestamp=base_ts + 4.0,
                    evidence=latest_ev,
                )
            )

            self.assertEqual(created.description, desc)
            self.assertEqual(created.occurrence_count, 3)
            self.assertEqual(created.first_seen, base_ts)
            self.assertEqual(created.last_seen, base_ts + 4.0)
            self.assertEqual(created.evidence["initial_evidence"], initial_ev)
            self.assertNotIn("initial_evidence", created.evidence["initial_evidence"])
            for k, v in latest_ev.items():
                if k != "sample_ports":
                    self.assertEqual(created.evidence[k], v)

    def test_beaconing_cooldown_separates_services_on_same_destination_and_db_fallback(self) -> None:
        """Fix B: (protocol, destination_port) separates distinct services in memory and SQLite."""
        import tempfile
        from pathlib import Path
        from netsentry.storage.alert_repository import AlertRepository
        from netsentry.storage.database import DatabaseManager

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "service_cooldown.db"
            db = DatabaseManager(db_path=db_path)
            db.initialize()
            repo = AlertRepository(db)
            manager = AlertManager(cooldown_seconds=300.0, alert_repository=repo)

            udp53 = manager.create_alert(
                rule_id="RULE_BEACONING",
                title="Potential Periodic Beaconing Pattern",
                description="UDP/53",
                severity=AlertSeverity.MEDIUM,
                source_ip="192.168.1.230",
                destination_ip="192.168.1.254",
                timestamp=100.0,
                evidence={"protocol": "UDP", "destination_port": 53, "median_interval_seconds": 15.0},
            )
            self.assertIsNotNone(udp53)

            # Distinct service (TCP/8443) to the same gateway must NOT merge into UDP/53
            tcp8443 = manager.create_alert(
                rule_id="RULE_BEACONING",
                title="Potential Periodic Beaconing Pattern",
                description="TCP/8443",
                severity=AlertSeverity.MEDIUM,
                source_ip="192.168.1.230",
                destination_ip="192.168.1.254",
                timestamp=120.0,
                evidence={"protocol": "TCP", "destination_port": 8443, "median_interval_seconds": 20.0},
            )
            self.assertIsNotNone(tcp8443)
            self.assertEqual(manager.alert_count, 2)
            self.assertEqual(udp53.evidence["protocol"], "UDP")
            self.assertEqual(tcp8443.evidence["protocol"], "TCP")

            # Same service (UDP/53) within cooldown aggregates into udp53
            udp53_repeat = manager.create_alert(
                rule_id="RULE_BEACONING",
                title="Potential Periodic Beaconing Pattern",
                description="UDP/53 repeat",
                severity=AlertSeverity.MEDIUM,
                source_ip="192.168.1.230",
                destination_ip="192.168.1.254",
                timestamp=150.0,
                evidence={"protocol": "UDP", "destination_port": 53, "median_interval_seconds": 15.0},
            )
            self.assertIsNone(udp53_repeat)
            self.assertEqual(manager.get_alert(udp53.alert_id).occurrence_count, 2)

            # Cold-start DB fallback: UDP/8443 must create new alert; TCP/8443 must aggregate
            restarted = AlertManager(cooldown_seconds=300.0, alert_repository=repo)
            udp8443 = restarted.create_alert(
                rule_id="RULE_BEACONING",
                title="Potential Periodic Beaconing Pattern",
                description="UDP/8443",
                severity=AlertSeverity.MEDIUM,
                source_ip="192.168.1.230",
                destination_ip="192.168.1.254",
                timestamp=160.0,
                evidence={"protocol": "UDP", "destination_port": 8443, "median_interval_seconds": 15.0},
            )
            self.assertIsNotNone(udp8443)

            tcp8443_repeat = restarted.create_alert(
                rule_id="RULE_BEACONING",
                title="Potential Periodic Beaconing Pattern",
                description="TCP/8443 repeat",
                severity=AlertSeverity.MEDIUM,
                source_ip="192.168.1.230",
                destination_ip="192.168.1.254",
                timestamp=170.0,
                evidence={"protocol": "TCP", "destination_port": 8443, "median_interval_seconds": 20.0},
            )
            self.assertIsNone(tcp8443_repeat)
            self.assertEqual(repo.get_by_id(tcp8443.alert_id).occurrence_count, 2)


if __name__ == "__main__":
    unittest.main()
