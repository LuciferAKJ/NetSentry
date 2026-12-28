"""Unit tests for netsentry.capture.packet_sniffer using synthetic packets."""

from datetime import datetime
import os
import unittest
from unittest.mock import patch

from scapy.all import (
    ARP,
    Ether,
    ICMP,
    ICMPv6EchoRequest,
    IP,
    IPv6,
    IPv6ExtHdrHopByHop,
    Raw,
    TCP,
    UDP,
)

from netsentry.capture import packet_sniffer


class TestPacketSnifferMetadata(unittest.TestCase):
    """Tests for metadata extraction and formatting on synthetic packets."""

    DUMMY_PAYLOAD = b"SECRET_PAYLOAD_DO_NOT_LEAK"

    def test_ipv4_tcp_packet(self) -> None:
        """IPv4 TCP packet extracts addresses, ports, flags, length, and timestamp."""
        pkt = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="192.168.1.10", dst="93.184.216.34")
            / TCP(sport=54321, dport=443, flags="S")
            / Raw(load=self.DUMMY_PAYLOAD)
        )
        pkt.time = 1700000000.125

        meta = packet_sniffer.extract_packet_metadata(pkt)
        self.assertIsNotNone(meta)
        assert meta is not None
        expected_ts = datetime.fromtimestamp(1700000000.125).strftime(
            "%Y-%m-%d %H:%M:%S.%f"
        )[:-3]
        self.assertEqual(meta["timestamp"], expected_ts)
        self.assertEqual(meta["src_ip"], "192.168.1.10")
        self.assertEqual(meta["dst_ip"], "93.184.216.34")
        self.assertEqual(meta["protocol"], "TCP")
        self.assertEqual(meta["src_port"], 54321)
        self.assertEqual(meta["dst_port"], 443)
        self.assertEqual(meta["length"], len(pkt))
        self.assertEqual(meta["tcp_flags"], "S")

    def test_ipv4_udp_packet(self) -> None:
        """IPv4 UDP packet extracts ports and leaves tcp_flags as None."""
        pkt = IP(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=55000, dport=53)
        pkt.time = 1700000001.0

        meta = packet_sniffer.extract_packet_metadata(pkt)
        self.assertIsNotNone(meta)
        assert meta is not None
        self.assertEqual(meta["protocol"], "UDP")
        self.assertEqual(meta["src_port"], 55000)
        self.assertEqual(meta["dst_port"], 53)
        self.assertIsNone(meta["tcp_flags"])

    def test_ipv4_icmp_packet(self) -> None:
        """IPv4 ICMP packet sets protocol to ICMP with None ports and flags."""
        pkt = IP(src="192.168.1.10", dst="8.8.8.8") / ICMP()
        pkt.time = 1700000002.0

        meta = packet_sniffer.extract_packet_metadata(pkt)
        self.assertIsNotNone(meta)
        assert meta is not None
        self.assertEqual(meta["protocol"], "ICMP")
        self.assertIsNone(meta["src_port"])
        self.assertIsNone(meta["dst_port"])
        self.assertIsNone(meta["tcp_flags"])

    def test_ipv6_tcp_packet(self) -> None:
        """IPv6 TCP packet extracts IPv6 addresses, ports, and TCP flags."""
        pkt = (
            IPv6(src="2001:db8::1", dst="2001:db8::2")
            / TCP(sport=40000, dport=80, flags="PA")
        )
        pkt.time = 1700000003.0

        meta = packet_sniffer.extract_packet_metadata(pkt)
        self.assertIsNotNone(meta)
        assert meta is not None
        self.assertEqual(meta["src_ip"], "2001:db8::1")
        self.assertEqual(meta["dst_ip"], "2001:db8::2")
        self.assertEqual(meta["protocol"], "TCP")
        self.assertEqual(meta["src_port"], 40000)
        self.assertEqual(meta["dst_port"], 80)
        self.assertEqual(meta["tcp_flags"], "PA")

    def test_ipv6_udp_packet(self) -> None:
        """IPv6 UDP packet extracts IPv6 addresses and UDP ports."""
        pkt = IPv6(src="2001:db8::1", dst="2001:db8::53") / UDP(sport=60000, dport=53)
        pkt.time = 1700000004.0

        meta = packet_sniffer.extract_packet_metadata(pkt)
        self.assertIsNotNone(meta)
        assert meta is not None
        self.assertEqual(meta["src_ip"], "2001:db8::1")
        self.assertEqual(meta["dst_ip"], "2001:db8::53")
        self.assertEqual(meta["protocol"], "UDP")
        self.assertEqual(meta["src_port"], 60000)
        self.assertEqual(meta["dst_port"], 53)
        self.assertIsNone(meta["tcp_flags"])

    def test_ipv6_icmpv6_packet(self) -> None:
        """IPv6 ICMPv6 packet is classified as ICMP."""
        pkt = IPv6(src="2001:db8::1", dst="2001:db8::2") / ICMPv6EchoRequest()
        pkt.time = 1700000005.0

        meta = packet_sniffer.extract_packet_metadata(pkt)
        self.assertIsNotNone(meta)
        assert meta is not None
        self.assertEqual(meta["protocol"], "ICMP")
        self.assertIsNone(meta["src_port"])
        self.assertIsNone(meta["dst_port"])
        self.assertIsNone(meta["tcp_flags"])

    def test_ipv6_icmpv6_with_extension_header(self) -> None:
        """IPv6 ICMPv6 packet with an extension header is classified as ICMP."""
        pkt = (
            IPv6(src="2001:db8::1", dst="2001:db8::2")
            / IPv6ExtHdrHopByHop()
            / ICMPv6EchoRequest()
        )
        pkt.time = 1700000006.0

        meta = packet_sniffer.extract_packet_metadata(pkt)
        self.assertIsNotNone(meta)
        assert meta is not None
        self.assertEqual(meta["protocol"], "ICMP")

    def test_arp_unsupported_packet_returns_none(self) -> None:
        """ARP packets contain neither IP nor IPv6 and must return None."""
        pkt = Ether() / ARP(psrc="192.168.1.1", pdst="192.168.1.70")
        self.assertIsNone(packet_sniffer.extract_packet_metadata(pkt))

    def test_invalid_non_packet_inputs_handled_safely(self) -> None:
        """None and non-packet inputs must return None without raising."""
        for bad_input in (None, "not-a-packet", 12345, {}):
            with self.subTest(bad_input=bad_input):
                self.assertIsNone(packet_sniffer.extract_packet_metadata(bad_input))

    def test_missing_or_invalid_timestamp(self) -> None:
        """Missing or invalid timestamps fall back to 'Unknown'."""
        for bad_time in (None, "invalid", float("nan"), float("inf"), 1e20):
            with self.subTest(bad_time=bad_time):
                self.assertEqual(packet_sniffer.format_timestamp(bad_time), "Unknown")

        pkt = IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1234, dport=5678)
        pkt.time = None
        meta = packet_sniffer.extract_packet_metadata(pkt)
        self.assertIsNotNone(meta)
        assert meta is not None
        self.assertEqual(meta["timestamp"], "Unknown")

    def test_payload_never_in_metadata_or_formatted_output(self) -> None:
        """Dummy payload bytes must never appear in metadata dict or formatted row."""
        pkt = (
            IP(src="192.168.1.10", dst="93.184.216.34")
            / TCP(sport=12345, dport=443, flags="PA")
            / Raw(load=self.DUMMY_PAYLOAD)
        )
        pkt.time = 1700000007.0

        meta = packet_sniffer.extract_packet_metadata(pkt)
        self.assertIsNotNone(meta)
        assert meta is not None
        formatted = packet_sniffer.format_metadata_row(meta)
        secret_text = self.DUMMY_PAYLOAD.decode("ascii")

        self.assertNotIn("payload", meta)
        self.assertNotIn(secret_text, str(meta))
        self.assertNotIn(secret_text, formatted)


class TestCapturePacketsValidationAndMockedSniff(unittest.TestCase):
    """Tests for capture_packets validation and mocked Scapy sniffing."""

    VALID_IFACE = r"\Device\NPF_{TEST-WIFI}"

    def test_invalid_packet_count_raises_value_error(self) -> None:
        """Invalid count values including True must raise ValueError."""
        for bad_count in (0, -1, 11, "10", None, True):
            with self.subTest(bad_count=bad_count):
                with self.assertRaises(ValueError):
                    packet_sniffer.capture_packets(
                        interface=self.VALID_IFACE,
                        count=bad_count,  # type: ignore[arg-type]
                        timeout=15,
                    )

    def test_invalid_timeout_raises_value_error(self) -> None:
        """Invalid timeout values including True and NaN must raise ValueError."""
        for bad_timeout in (0, -5, "15", None, True, float("nan")):
            with self.subTest(bad_timeout=bad_timeout):
                with self.assertRaises(ValueError):
                    packet_sniffer.capture_packets(
                        interface=self.VALID_IFACE,
                        count=5,
                        timeout=bad_timeout,  # type: ignore[arg-type]
                    )

    @patch("netsentry.capture.packet_sniffer.sniff")
    @patch("netsentry.capture.packet_sniffer.get_if_list")
    def test_invalid_network_interface_raises_value_error(
        self, mock_get_if_list, mock_sniff
    ) -> None:
        """Missing network interface raises ValueError without calling sniff."""
        mock_get_if_list.return_value = [r"\Device\NPF_Loopback"]

        with self.assertRaises(ValueError):
            packet_sniffer.capture_packets(
                interface=self.VALID_IFACE, count=5, timeout=15
            )

        mock_sniff.assert_not_called()

    @patch("netsentry.capture.packet_sniffer.sniff")
    @patch("netsentry.capture.packet_sniffer.get_if_list")
    def test_unsupported_packets_do_not_consume_valid_limit(
        self, mock_get_if_list, mock_sniff
    ) -> None:
        """ARP packets are skipped and do not count toward the valid-record limit."""
        mock_get_if_list.return_value = [self.VALID_IFACE]

        synthetic_stream = [
            Ether() / ARP(psrc="192.168.1.1", pdst="192.168.1.70"),
            Ether() / ARP(psrc="192.168.1.2", pdst="192.168.1.70"),
            IP(src="192.168.1.70", dst="8.8.8.8") / UDP(sport=50001, dport=53),
            IP(src="192.168.1.70", dst="1.1.1.1") / ICMP(),
            IP(src="192.168.1.70", dst="9.9.9.9") / TCP(sport=50002, dport=443, flags="S"),
        ]

        def fake_sniff(**kwargs):
            prn = kwargs["prn"]
            stop_filter = kwargs["stop_filter"]
            for pkt in synthetic_stream:
                prn(pkt)
                if stop_filter(pkt):
                    break

        mock_sniff.side_effect = fake_sniff

        records = packet_sniffer.capture_packets(
            interface=self.VALID_IFACE, count=2, timeout=10
        )

        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["protocol"], "UDP")
        self.assertEqual(records[1]["protocol"], "ICMP")

    @patch("netsentry.capture.packet_sniffer.sniff")
    @patch("netsentry.capture.packet_sniffer.get_if_list")
    def test_sniff_called_with_store_false_and_timeout(
        self, mock_get_if_list, mock_sniff
    ) -> None:
        """Verify sniff() receives store=False and the configured timeout."""
        mock_get_if_list.return_value = [self.VALID_IFACE]

        packet_sniffer.capture_packets(
            interface=self.VALID_IFACE, count=3, timeout=12
        )

        mock_sniff.assert_called_once()
        _, kwargs = mock_sniff.call_args
        self.assertIs(kwargs["store"], False)
        self.assertEqual(kwargs["timeout"], 12)
        self.assertEqual(kwargs["iface"], self.VALID_IFACE)


class TestPortableInterfaceResolution(unittest.TestCase):
    """Tests portable interface discovery, validation, and error handling."""

    def test_default_interface_is_not_hardcoded_guid(self) -> None:
        """DEFAULT_INTERFACE must remain portable (None) without machine GUIDs."""
        self.assertIsNone(packet_sniffer.DEFAULT_INTERFACE)

    def test_explicit_interface_preserved_and_validated(self) -> None:
        """Explicitly supplied available interface is returned; missing raises."""
        available = [r"\Device\NPF_Loopback", r"\Device\NPF_{WIFI}"]
        self.assertEqual(
            packet_sniffer.resolve_capture_interface(
                r" \Device\NPF_{WIFI} ", available_interfaces=available
            ),
            r"\Device\NPF_{WIFI}",
        )
        with self.assertRaises(ValueError):
            packet_sniffer.resolve_capture_interface(
                r"\Device\NPF_{MISSING}", available_interfaces=available
            )
        with self.assertRaises(ValueError):
            packet_sniffer.resolve_capture_interface(
                "   ", available_interfaces=available
            )

    def test_single_non_loopback_interface_selected_when_unambiguous(self) -> None:
        """When only one non-loopback interface exists, it is selected safely."""
        available = [r"\Device\NPF_Loopback", r"\Device\NPF_{ONLY-WIFI}"]
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop(packet_sniffer.INTERFACE_ENV_VAR, None)
            self.assertEqual(
                packet_sniffer.resolve_capture_interface(
                    None, available_interfaces=available
                ),
                r"\Device\NPF_{ONLY-WIFI}",
            )

    def test_multiple_non_loopback_interfaces_raise_without_arbitrary_pick(self) -> None:
        """Multiple non-loopback interfaces must raise rather than guess."""
        available = [
            r"\Device\NPF_Loopback",
            r"\Device\NPF_{ETH}",
            r"\Device\NPF_{WIFI}",
        ]
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop(packet_sniffer.INTERFACE_ENV_VAR, None)
            with self.assertRaises(ValueError) as ctx:
                packet_sniffer.resolve_capture_interface(
                    None, available_interfaces=available
                )
            self.assertIn("Multiple network interfaces detected", str(ctx.exception))

    def test_no_interfaces_or_loopback_only_raise_clear_error(self) -> None:
        """Empty or loopback-only interface lists raise ValueError."""
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop(packet_sniffer.INTERFACE_ENV_VAR, None)
            with self.assertRaises(ValueError):
                packet_sniffer.resolve_capture_interface(None, available_interfaces=[])
            with self.assertRaises(ValueError):
                packet_sniffer.resolve_capture_interface(
                    None, available_interfaces=[r"\Device\NPF_Loopback", "lo"]
                )

    def test_env_var_interface_override_validated(self) -> None:
        """NETSENTRY_INTERFACE selects a specific interface when available."""
        available = [r"\Device\NPF_{ETH}", r"\Device\NPF_{WIFI}"]
        with patch.dict(
            os.environ,
            {packet_sniffer.INTERFACE_ENV_VAR: r"\Device\NPF_{WIFI}"},
            clear=False,
        ):
            self.assertEqual(
                packet_sniffer.resolve_capture_interface(
                    None, available_interfaces=available
                ),
                r"\Device\NPF_{WIFI}",
            )
        with patch.dict(
            os.environ,
            {packet_sniffer.INTERFACE_ENV_VAR: r"\Device\NPF_{GONE}"},
            clear=False,
        ):
            with self.assertRaises(ValueError):
                packet_sniffer.resolve_capture_interface(
                    None, available_interfaces=available
                )

    def test_explicit_interface_overrides_env_var(self) -> None:
        """Explicit user selection always takes precedence over NETSENTRY_INTERFACE."""
        available = [r"\Device\NPF_{ETH}", r"\Device\NPF_{WIFI}"]
        with patch.dict(
            os.environ,
            {packet_sniffer.INTERFACE_ENV_VAR: r"\Device\NPF_{ETH}"},
            clear=False,
        ):
            self.assertEqual(
                packet_sniffer.resolve_capture_interface(
                    r"\Device\NPF_{WIFI}", available_interfaces=available
                ),
                r"\Device\NPF_{WIFI}",
            )


class _FakeIface:
    """Minimal Scapy-like interface object for discovery tests."""

    def __init__(
        self,
        *,
        network_name: str,
        name: str,
        description: str = "",
        flags: object = None,
        if_type: object = None,
        ips: object = None,
    ) -> None:
        self.network_name = network_name
        self.name = name
        self.description = description
        self.flags = flags
        self.type = if_type
        self.ips = ips if ips is not None else {4: [], 6: []}


class TestInterfaceDiscoveryAndRecommendation(unittest.TestCase):
    """Tests structured interface discovery and safe recommendation rules."""

    def test_no_interfaces_found(self) -> None:
        """Empty interface list yields manual_required and no recommendation."""
        result = packet_sniffer.discover_interfaces(raw_ifaces=[])
        self.assertEqual(result["interfaces"], [])
        self.assertIsNone(result["recommended_interface_id"])
        self.assertEqual(result["selection_mode"], "manual_required")

    def test_one_suitable_connected_physical_interface_preselected(self) -> None:
        """Single connected physical adapter is recommended with auto_preselect."""
        wifi = _FakeIface(
            network_name=r"\Device\NPF_{WIFI}",
            name="Wi-Fi",
            description="Intel(R) Wi-Fi 6 AX201",
            flags="UP+RUNNING+WIRELESS+OK",
            if_type=71,
            ips={4: ["192.168.1.50"], 6: ["fe80::1"]},
        )
        loopback = _FakeIface(
            network_name=r"\Device\NPF_Loopback",
            name="Loopback Pseudo-Interface 1",
            description="Software Loopback Interface 1",
            flags="LOOPBACK+UP+RUNNING+OK",
            if_type=24,
            ips={4: ["127.0.0.1"], 6: ["::1"]},
        )
        result = packet_sniffer.discover_interfaces(raw_ifaces=[loopback, wifi])
        self.assertEqual(result["selection_mode"], "auto_preselect")
        self.assertEqual(result["recommended_interface_id"], r"\Device\NPF_{WIFI}")
        by_id = {i["id"]: i for i in result["interfaces"]}
        self.assertTrue(by_id[r"\Device\NPF_{WIFI}"]["is_recommended"])
        self.assertTrue(by_id[r"\Device\NPF_Loopback"]["is_loopback"])
        self.assertFalse(by_id[r"\Device\NPF_Loopback"]["is_recommended"])

    def test_multiple_suitable_physical_interfaces_require_confirmation(self) -> None:
        """Multiple connected physical adapters return confirm_recommended."""
        eth = _FakeIface(
            network_name=r"\Device\NPF_{ETH}",
            name="Ethernet",
            description="Realtek PCIe GbE Family Controller",
            flags="UP+RUNNING+OK",
            if_type=6,
            ips={4: ["192.168.1.20"], 6: []},
        )
        wifi = _FakeIface(
            network_name=r"\Device\NPF_{WIFI}",
            name="Wi-Fi",
            description="Intel(R) Wi-Fi 6 AX201",
            flags="UP+RUNNING+WIRELESS+OK",
            if_type=71,
            ips={4: ["192.168.1.50"], 6: []},
        )
        result = packet_sniffer.discover_interfaces(raw_ifaces=[wifi, eth])
        self.assertEqual(result["selection_mode"], "confirm_recommended")
        self.assertEqual(result["recommended_interface_id"], r"\Device\NPF_{ETH}")

    def test_disconnected_and_virtual_adapters_excluded_from_recommendation(self) -> None:
        """Disconnected, virtual, and loopback adapters are never recommended."""
        disconnected_wifi = _FakeIface(
            network_name=r"\Device\NPF_{DISC}",
            name="Wi-Fi 2",
            description="Realtek Wi-Fi Adapter",
            flags="UP+RUNNING+WIRELESS+DISCONNECTED",
            if_type=71,
        )
        vbox = _FakeIface(
            network_name=r"\Device\NPF_{VBOX}",
            name="Ethernet 3",
            description="VirtualBox Host-Only Ethernet Adapter",
            flags="UP+RUNNING+OK",
            if_type=6,
            ips={4: ["192.168.56.1"], 6: []},
        )
        wan = _FakeIface(
            network_name=r"\Device\NPF_{WAN}",
            name="Local Area Connection* 8",
            description="WAN Miniport (IP)",
            flags="UP+RUNNING+OK",
            if_type=6,
        )
        result = packet_sniffer.discover_interfaces(
            raw_ifaces=[disconnected_wifi, vbox, wan]
        )
        self.assertEqual(result["selection_mode"], "manual_required")
        self.assertIsNone(result["recommended_interface_id"])
        by_id = {i["id"]: i for i in result["interfaces"]}
        self.assertEqual(by_id[r"\Device\NPF_{DISC}"]["connection_status"], "disconnected")
        self.assertEqual(by_id[r"\Device\NPF_{VBOX}"]["adapter_kind"], "virtual")
        self.assertEqual(by_id[r"\Device\NPF_{WAN}"]["adapter_kind"], "virtual")

    def test_unknown_adapter_classification_marked_honestly(self) -> None:
        """Interfaces without flags or known type are marked unknown and not recommended."""
        mystery = _FakeIface(
            network_name="eth0",
            name="eth0",
            description="",
            flags=None,
            if_type=None,
        )
        result = packet_sniffer.discover_interfaces(raw_ifaces=[mystery])
        self.assertEqual(result["selection_mode"], "manual_required")
        self.assertIsNone(result["recommended_interface_id"])
        item = result["interfaces"][0]
        self.assertIsNone(item["is_connected"])
        self.assertEqual(item["connection_status"], "unknown")
        self.assertIsNone(item["is_physical"])
        self.assertEqual(item["adapter_kind"], "unknown")

    @patch("netsentry.capture.packet_sniffer.get_working_ifaces")
    def test_discovery_error_raises_runtime_error(self, mock_get_working) -> None:
        """Driver/Scapy discovery failures raise RuntimeError clearly."""
        mock_get_working.side_effect = OSError("Npcap driver unavailable")
        with self.assertRaises(RuntimeError):
            packet_sniffer.discover_interfaces()

    def test_extract_packet_metadata_includes_nullable_icmp_type_and_code(self) -> None:
        """Fix C: ICMPv4/ICMPv6 extract icmp_type/icmp_code; TCP/UDP set them to None."""
        from scapy.all import ICMP, IP, IPv6, TCP
        from scapy.layers.inet6 import ICMPv6EchoRequest, ICMPv6ND_NS, ICMPv6ND_RS

        tcp_pkt = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=12345, dport=443, flags="S")
        tcp_pkt.time = 1700000000.0
        tcp_meta = packet_sniffer.extract_packet_metadata(tcp_pkt)
        assert tcp_meta is not None
        self.assertEqual(tcp_meta["protocol"], "TCP")
        self.assertIsNone(tcp_meta["icmp_type"])
        self.assertIsNone(tcp_meta["icmp_code"])

        icmp4_pkt = IP(src="10.0.0.1", dst="10.0.0.2") / ICMP(type=8, code=0)
        icmp4_pkt.time = 1700000001.0
        icmp4_meta = packet_sniffer.extract_packet_metadata(icmp4_pkt)
        assert icmp4_meta is not None
        self.assertEqual(icmp4_meta["protocol"], "ICMP")
        self.assertEqual(icmp4_meta["icmp_type"], 8)
        self.assertEqual(icmp4_meta["icmp_code"], 0)

        nd_ns = IPv6(src="fe80::1", dst="ff02::1:ff00:2") / ICMPv6ND_NS(tgt="fe80::2")
        nd_ns.time = 1700000002.0
        nd_ns_meta = packet_sniffer.extract_packet_metadata(nd_ns)
        assert nd_ns_meta is not None
        self.assertEqual(nd_ns_meta["protocol"], "ICMP")
        self.assertEqual(nd_ns_meta["icmp_type"], 135)
        self.assertEqual(nd_ns_meta["icmp_code"], 0)

        nd_rs = IPv6(src="fe80::1", dst="ff02::2") / ICMPv6ND_RS()
        nd_rs.time = 1700000003.0
        nd_rs_meta = packet_sniffer.extract_packet_metadata(nd_rs)
        assert nd_rs_meta is not None
        self.assertEqual(nd_rs_meta["protocol"], "ICMP")
        self.assertEqual(nd_rs_meta["icmp_type"], 133)
        self.assertEqual(nd_rs_meta["icmp_code"], 0)

        echo6 = IPv6(src="fe80::1", dst="fe80::2") / ICMPv6EchoRequest()
        echo6.time = 1700000004.0
        echo6_meta = packet_sniffer.extract_packet_metadata(echo6)
        assert echo6_meta is not None
        self.assertEqual(echo6_meta["protocol"], "ICMP")
        self.assertEqual(echo6_meta["icmp_type"], 128)
        self.assertEqual(echo6_meta["icmp_code"], 0)

    def test_ip_length_separates_network_layer_from_l2_vlan_and_padding(self) -> None:
        """ip_length measures IPv4/IPv6 network bytes without Ethernet, VLAN, or padding."""
        from scapy.all import Dot1Q, Ether, IP, IPv6, TCP, UDP

        src_mac = "02:00:00:00:00:01"
        dst_mac = "02:00:00:00:00:02"

        # Parsed IPv4 frame with Ethernet (14B), Dot1Q VLAN (4B), and 10B Ethernet padding
        raw_v4 = Ether(src=src_mac, dst=dst_mac) / Dot1Q(vlan=10) / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=12345, dport=80) / b"hello"
        padded_v4 = Ether(bytes(raw_v4) + (b"\x00" * 10))
        padded_v4.time = 1700000010.0
        meta_v4 = packet_sniffer.extract_packet_metadata(padded_v4)
        assert meta_v4 is not None
        self.assertEqual(meta_v4["length"], len(padded_v4))
        self.assertEqual(meta_v4["ip_length"], 45)
        self.assertGreater(meta_v4["length"], meta_v4["ip_length"])

        # Parsed IPv6 frame with Ethernet (14B) + Dot1Q VLAN (4B) + UDP payload (10B -> 40+8+2=50B)
        raw_v6 = Ether(src=src_mac, dst=dst_mac) / Dot1Q(vlan=20) / IPv6(src="fd00::1", dst="fd00::2") / UDP(sport=5000, dport=5353) / b"hi"
        parsed_v6 = Ether(bytes(raw_v6))
        parsed_v6.time = 1700000011.0
        meta_v6 = packet_sniffer.extract_packet_metadata(parsed_v6)
        assert meta_v6 is not None
        self.assertEqual(meta_v6["length"], len(parsed_v6))
        self.assertEqual(meta_v6["ip_length"], 50)
        self.assertEqual(meta_v6["length"] - meta_v6["ip_length"], 18)

        # Unbuilt synthetic packet still computes ip_length without Ethernet header
        unbuilt_v4 = Ether(src=src_mac, dst=dst_mac) / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1000, dport=53) / b"abcd"
        unbuilt_v4.time = 1700000012.0
        meta_unbuilt = packet_sniffer.extract_packet_metadata(unbuilt_v4)
        assert meta_unbuilt is not None
        self.assertEqual(meta_unbuilt["length"], len(unbuilt_v4))
        self.assertEqual(meta_unbuilt["ip_length"], len(unbuilt_v4[IP]))

        # Unavailable/invalid network-layer lengths return None safely
        self.assertIsNone(packet_sniffer._extract_network_layer_length(object(), is_ipv6=False))


class StreamPacketsLifecycleTests(unittest.TestCase):
    """Tests for continuous AsyncSniffer capture lifecycle in stream_packets()."""

    @patch("netsentry.capture.packet_sniffer.AsyncSniffer")
    @patch("netsentry.capture.packet_sniffer.get_if_list")
    def test_single_continuous_session_and_callback_processing(
        self, mock_get_if_list, mock_async_sniffer
    ):
        """stream_packets starts one AsyncSniffer(store=False) and processes packets."""
        import threading
        import time

        mock_get_if_list.return_value = [r"\Device\NPF_{LOOP}"]
        created_instances = []
        stop_event = threading.Event()
        received = []

        class FakeAsyncSniffer:
            def __init__(self, **kwargs):
                self.kwargs = kwargs
                self.running = False
                self.exception = None
                self.thread = None
                self.start_calls = 0
                self.stop_calls = 0
                self._stop = threading.Event()
                created_instances.append(self)

            def start(self):
                self.start_calls += 1
                self.running = True
                cb = self.kwargs.get("started_callback")

                def _worker():
                    if cb:
                        cb()
                    pkt = IP(src="127.0.0.1", dst="127.0.0.1") / TCP(sport=50001, dport=57632, flags="S")
                    pkt.time = 1700000001.0
                    self.kwargs["prn"](pkt)
                    pkt2 = IP(src="127.0.0.1", dst="127.0.0.1") / TCP(sport=57632, dport=50001, flags="SA")
                    pkt2.time = 1700000001.001
                    self.kwargs["prn"](pkt2)
                    self._stop.wait(timeout=2.0)
                    self.running = False

                self.thread = threading.Thread(target=_worker, daemon=True)
                self.thread.start()

            def stop(self, join=True):
                self.stop_calls += 1
                self._stop.set()
                if join and self.thread is not None:
                    self.thread.join(timeout=2.0)
                self.running = False

            def join(self, timeout=None):
                if self.thread is not None:
                    self.thread.join(timeout=timeout)

        mock_async_sniffer.side_effect = lambda **kw: FakeAsyncSniffer(**kw)

        def _on_meta(meta):
            received.append(meta)
            if len(received) == 2:
                stop_event.set()

        packet_sniffer.stream_packets(
            interface=r"\Device\NPF_{LOOP}",
            on_metadata=_on_meta,
            stop_event=stop_event,
            poll_timeout=0.05,
        )

        self.assertEqual(len(created_instances), 1)
        inst = created_instances[0]
        self.assertEqual(inst.start_calls, 1)
        self.assertEqual(inst.stop_calls, 1)
        self.assertIs(inst.kwargs["store"], False)
        self.assertEqual(inst.kwargs["iface"], r"\Device\NPF_{LOOP}")
        self.assertNotIn("timeout", inst.kwargs)
        self.assertFalse(inst.thread.is_alive())
        self.assertEqual(len(received), 2)
        self.assertEqual(received[0]["tcp_flags"], "S")
        self.assertEqual(received[1]["tcp_flags"], "SA")

    @patch("netsentry.capture.packet_sniffer.AsyncSniffer")
    @patch("netsentry.capture.packet_sniffer.get_if_list")
    def test_repeated_start_stop_does_not_leak_threads_or_state(
        self, mock_get_if_list, mock_async_sniffer
    ):
        """Repeated stream_packets() sessions create fresh sniffers and join all threads."""
        import threading

        mock_get_if_list.return_value = [r"\Device\NPF_{LOOP}"]
        threads_seen = []

        class FakeAsyncSniffer:
            def __init__(self, **kwargs):
                self.kwargs = kwargs
                self.running = False
                self.exception = None
                self.thread = None
                self._stop = threading.Event()

            def start(self):
                self.running = True
                cb = self.kwargs.get("started_callback")

                def _worker():
                    if cb:
                        cb()
                    self._stop.wait(timeout=2.0)
                    self.running = False

                self.thread = threading.Thread(target=_worker, daemon=True)
                threads_seen.append(self.thread)
                self.thread.start()

            def stop(self, join=True):
                self._stop.set()
                if join and self.thread is not None:
                    self.thread.join(timeout=2.0)
                self.running = False

            def join(self, timeout=None):
                if self.thread is not None:
                    self.thread.join(timeout=timeout)

        mock_async_sniffer.side_effect = lambda **kw: FakeAsyncSniffer(**kw)

        for _ in range(3):
            ev = threading.Event()
            t = threading.Thread(
                target=packet_sniffer.stream_packets,
                kwargs={
                    "interface": r"\Device\NPF_{LOOP}",
                    "on_metadata": lambda _m: None,
                    "stop_event": ev,
                    "poll_timeout": 0.05,
                },
            )
            t.start()
            ev.set()
            t.join(timeout=2.0)
            self.assertFalse(t.is_alive())

        self.assertEqual(len(threads_seen), 3)
        for th in threads_seen:
            self.assertFalse(th.is_alive())

    @patch("netsentry.capture.packet_sniffer.AsyncSniffer")
    @patch("netsentry.capture.packet_sniffer.get_if_list")
    def test_async_capture_exception_propagates_cleanly(
        self, mock_get_if_list, mock_async_sniffer
    ):
        """Asynchronous Scapy/Npcap exceptions surface as RuntimeError / PermissionError."""
        import threading
        from scapy.error import Scapy_Exception

        mock_get_if_list.return_value = [r"\Device\NPF_{LOOP}"]

        class FailingAsyncSniffer:
            def __init__(self, **kwargs):
                self.kwargs = kwargs
                self.running = False
                self.exception = None
                self.thread = None

            def start(self):
                def _worker():
                    self.exception = Scapy_Exception("Socket failed unexpectedly")

                self.thread = threading.Thread(target=_worker, daemon=True)
                self.thread.start()

            def stop(self, join=True):
                raise AssertionError("stop() should not be called when sniffer already exited")

            def join(self, timeout=None):
                if self.thread is not None:
                    self.thread.join(timeout=timeout)

        mock_async_sniffer.side_effect = lambda **kw: FailingAsyncSniffer(**kw)

        with self.assertRaises(RuntimeError) as ctx:
            packet_sniffer.stream_packets(
                interface=r"\Device\NPF_{LOOP}",
                on_metadata=lambda _m: None,
                stop_event=threading.Event(),
                poll_timeout=0.05,
            )
        self.assertIn("Scapy capture error", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
