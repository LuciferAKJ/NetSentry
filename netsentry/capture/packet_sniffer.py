"""Live packet-capture module for NetSentry (metadata only).

This module uses Scapy and Npcap on Windows to capture packet headers
from an authorized network interface and extract safe metadata records.
It never inspects, prints, or stores packet payloads or writes PCAP files.
"""

from datetime import datetime
import math
import os
import threading
from typing import Any, Callable, Optional, Sequence

from scapy.all import (
    AsyncSniffer,
    ICMP,
    IP,
    IPv6,
    Packet,
    Padding,
    TCP,
    UDP,
    get_if_list,
    get_working_ifaces,
    sniff,
)
from scapy.error import Scapy_Exception

# Portable default: resolved dynamically via resolve_capture_interface()
# or NETSENTRY_INTERFACE instead of hardcoding a machine-specific Npcap GUID.
INTERFACE_ENV_VAR = "NETSENTRY_INTERFACE"
DEFAULT_INTERFACE: Optional[str] = None

# Safety bounds for testing: at most 10 valid records and 15 seconds per run
MAX_PACKET_COUNT = 10
DEFAULT_PACKET_COUNT = 10
DEFAULT_TIMEOUT_SECONDS = 15


def _is_loopback_interface(interface_name: str) -> bool:
    """Return True if an interface name appears to be a loopback adapter."""
    lowered = interface_name.strip().lower()
    return "loopback" in lowered or lowered in {"lo", "lo0"}


_VIRTUAL_ADAPTER_KEYWORDS = (
    "wan miniport",
    "virtual",
    "virtualbox",
    "vmware",
    "hyper-v",
    "vethernet",
    "wi-fi direct",
    "bluetooth",
    "tap-",
    "tun",
    "wireguard",
    "pseudo",
    "isatap",
    "teredo",
    "kernel debug",
)


def _extract_ip_lists(iface: Any) -> tuple[list[str], list[str]]:
    """Extract IPv4 and IPv6 address lists from a Scapy interface object."""
    ips_attr = getattr(iface, "ips", None)
    ipv4: list[str] = []
    ipv6: list[str] = []
    if isinstance(ips_attr, dict):
        ipv4 = [str(ip).strip() for ip in ips_attr.get(4, []) if str(ip).strip()]
        ipv6 = [str(ip).strip() for ip in ips_attr.get(6, []) if str(ip).strip()]
    if not ipv4:
        single_ip = str(getattr(iface, "ip", "") or "").strip()
        if single_ip and "." in single_ip:
            ipv4 = [single_ip]
    return ipv4, ipv6


def _inspect_interface(iface: Any) -> dict[str, Any]:
    """Build a normalized, honest metadata record for one Scapy interface."""
    raw_network_name = str(getattr(iface, "network_name", "") or "").strip()
    raw_name = str(getattr(iface, "name", "") or "").strip()
    iface_id = raw_network_name or raw_name
    friendly_name = raw_name or iface_id
    adapter_name = str(getattr(iface, "description", "") or "").strip() or None

    raw_flags = getattr(iface, "flags", None)
    flags_str = str(raw_flags).strip() if raw_flags is not None else ""
    flags_tokens = {
        tok.strip().upper()
        for tok in flags_str.replace("|", "+").split("+")
        if tok.strip()
    }
    if_type = getattr(iface, "type", None)

    is_loopback = (
        "LOOPBACK" in flags_tokens
        or if_type == 24
        or _is_loopback_interface(iface_id)
        or _is_loopback_interface(friendly_name)
    )

    if flags_tokens:
        if "DISCONNECTED" in flags_tokens or (
            "DOWN" in flags_tokens and "UP" not in flags_tokens
        ):
            is_connected: Optional[bool] = False
            connection_status = "disconnected"
        elif flags_tokens & {"UP", "RUNNING", "OK"}:
            is_connected = True
            connection_status = "connected"
        else:
            is_connected = None
            connection_status = "unknown"
    else:
        is_connected = None
        connection_status = "unknown"

    combined_text = f"{friendly_name} {adapter_name or ''}".lower()
    if is_loopback:
        adapter_kind = "loopback"
        is_physical: Optional[bool] = False
        media_type = "loopback"
    elif any(kw in combined_text for kw in _VIRTUAL_ADAPTER_KEYWORDS):
        adapter_kind = "virtual"
        is_physical = False
        media_type = "virtual"
    elif if_type == 71 or "WIRELESS" in flags_tokens:
        adapter_kind = "physical" if adapter_name is not None else "unknown"
        is_physical = True if adapter_name is not None else None
        media_type = "wifi"
    elif if_type == 6 and adapter_name is not None:
        adapter_kind = "physical"
        is_physical = True
        media_type = "ethernet"
    else:
        adapter_kind = "unknown"
        is_physical = None
        media_type = "unknown"

    ipv4_addresses, ipv6_addresses = _extract_ip_lists(iface)

    return {
        "id": iface_id,
        "name": friendly_name,
        "adapter_name": adapter_name,
        "ipv4_addresses": ipv4_addresses,
        "ipv6_addresses": ipv6_addresses,
        "is_loopback": is_loopback,
        "is_physical": is_physical,
        "adapter_kind": adapter_kind,
        "media_type": media_type,
        "is_connected": is_connected,
        "connection_status": connection_status,
        "is_recommended": False,
        "recommendation_reason": None,
    }


def _candidate_rank(entry: dict[str, Any]) -> tuple[int, int, int, str]:
    """Deterministic sort key for connected physical adapters (lower is better)."""
    has_non_apipa_v4 = any(
        not ip.startswith("169.254.") for ip in entry.get("ipv4_addresses", [])
    )
    media_priority = {"ethernet": 0, "wifi": 1}.get(entry.get("media_type", ""), 2)
    return (
        0 if has_non_apipa_v4 else 1,
        media_priority,
        0 if entry.get("ipv4_addresses") else 1,
        entry.get("name", "").lower(),
    )


def discover_interfaces(
    raw_ifaces: Optional[Sequence[Any]] = None,
) -> dict[str, Any]:
    """Discover network interfaces and compute a safe recommendation.

    Never selects loopback, disconnected, or virtual adapters automatically.
    Marks unknown connection or physical/virtual attributes honestly.
    """
    if raw_ifaces is None:
        try:
            raw_list = list(get_working_ifaces())
        except Exception as exc:
            raise RuntimeError(
                f"Failed to discover network interfaces: {exc}"
            ) from exc
    else:
        raw_list = list(raw_ifaces)

    interfaces: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for raw in raw_list:
        record = _inspect_interface(raw)
        if not record["id"] or record["id"] in seen_ids:
            continue
        seen_ids.add(record["id"])
        interfaces.append(record)

    suitable = [
        item
        for item in interfaces
        if not item["is_loopback"]
        and item["is_connected"] is True
        and item["is_physical"] is True
    ]
    suitable.sort(key=_candidate_rank)

    recommended_id: Optional[str] = None
    if len(suitable) == 1:
        recommended_id = suitable[0]["id"]
        selection_mode = "auto_preselect"
        recommendation_message = (
            f"Recommended connected physical adapter: {suitable[0]['name']}."
        )
    elif len(suitable) > 1:
        recommended_id = suitable[0]["id"]
        selection_mode = "confirm_recommended"
        recommendation_message = (
            f"Multiple connected physical adapters detected. Recommended: "
            f"{suitable[0]['name']}. Please confirm your selection."
        )
    else:
        selection_mode = "manual_required"
        recommendation_message = (
            "No connected physical network adapter was reliably detected. "
            "Please select an authorized interface manually."
        )

    for item in interfaces:
        if item["id"] == recommended_id:
            item["is_recommended"] = True
            item["recommendation_reason"] = (
                f"Connected physical {item['media_type']} adapter"
            )

    return {
        "interfaces": interfaces,
        "recommended_interface_id": recommended_id,
        "selection_mode": selection_mode,
        "recommendation_message": recommendation_message,
    }


def list_available_interfaces() -> list[str]:
    """Return the list of network interfaces reported by Scapy/Npcap."""
    return list(get_if_list())


def resolve_capture_interface(
    interface: Optional[str] = None,
    available_interfaces: Optional[Sequence[str]] = None,
) -> str:
    """Resolve and validate the capture interface without hardcoding a GUID.

    Resolution order:
    1. Explicit ``interface`` argument (must be non-empty and available).
    2. ``NETSENTRY_INTERFACE`` environment variable, if set.
    3. Safe automatic selection only when exactly one suitable connected
       physical interface is discovered (or one non-loopback interface when
       explicitly checking a string list).
    """
    interfaces = (
        list(available_interfaces)
        if available_interfaces is not None
        else list_available_interfaces()
    )

    if interface is not None:
        if not isinstance(interface, str) or not interface.strip():
            raise ValueError("A valid network interface name is required.")
        candidate = interface.strip()
        if candidate not in interfaces:
            raise ValueError(
                f"Network interface not found: {candidate}. "
                "Check that the adapter is connected and Npcap is running."
            )
        return candidate

    env_interface = os.environ.get(INTERFACE_ENV_VAR, "").strip()
    if env_interface:
        if env_interface not in interfaces:
            raise ValueError(
                f"Configured {INTERFACE_ENV_VAR} interface not found: "
                f"{env_interface}."
            )
        return env_interface

    if available_interfaces is None:
        try:
            discovery = discover_interfaces()
            if (
                discovery["selection_mode"] == "auto_preselect"
                and discovery["recommended_interface_id"] in interfaces
            ):
                return discovery["recommended_interface_id"]
        except RuntimeError:
            pass

    if not interfaces:
        raise ValueError(
            "No network interfaces detected. "
            "Check that your adapter is connected and Npcap is running."
        )

    non_loopback = [
        iface for iface in interfaces if not _is_loopback_interface(iface)
    ]
    if len(non_loopback) == 1 and available_interfaces is not None:
        return non_loopback[0]

    if not non_loopback:
        raise ValueError(
            "Only loopback interfaces were detected. Specify a capture "
            f"interface explicitly or set {INTERFACE_ENV_VAR}."
        )

    if len(non_loopback) > 1:
        raise ValueError(
            f"Multiple network interfaces detected ({len(non_loopback)}). "
            f"Specify an interface explicitly or set {INTERFACE_ENV_VAR}. "
            f"Available: {', '.join(non_loopback)}"
        )

    raise ValueError(
        "No single unambiguous connected physical interface could be "
        "auto-selected. Please select an interface explicitly or set "
        f"{INTERFACE_ENV_VAR}."
    )


def format_timestamp(raw_time: Any) -> str:
    """Convert a Scapy packet timestamp into a readable local date/time string.

    Args:
        raw_time: Epoch timestamp from ``packet.time`` (float, int, or None).

    Returns:
        A local timestamp string formatted as ``YYYY-MM-DD HH:MM:SS.mmm``,
        or ``"Unknown"`` if the timestamp is missing or invalid.
    """
    if raw_time is None:
        return "Unknown"

    try:
        epoch_seconds = float(raw_time)
        local_dt = datetime.fromtimestamp(epoch_seconds)
        return local_dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    except (TypeError, ValueError, OverflowError, OSError):
        return "Unknown"


def _has_icmpv6_layer(packet: Packet) -> bool:
    """Return True if the packet contains any ICMPv6 layer."""
    return any(layer.__name__.startswith("ICMPv6") for layer in packet.layers())


def _extract_icmp_fields(packet: Packet) -> tuple[Optional[int], Optional[int]]:
    """Extract nullable (icmp_type, icmp_code) from ICMPv4 or ICMPv6 layers."""
    layer: Any = None
    if ICMP in packet:
        layer = packet[ICMP]
    else:
        for layer_cls in packet.layers():
            if layer_cls.__name__.startswith("ICMPv6"):
                layer = packet.getlayer(layer_cls)
                break
    if layer is None:
        return None, None
    raw_type = getattr(layer, "type", None)
    raw_code = getattr(layer, "code", None)
    icmp_type = (
        int(raw_type)
        if isinstance(raw_type, int)
        and not isinstance(raw_type, bool)
        and 0 <= raw_type <= 255
        else None
    )
    icmp_code = (
        int(raw_code)
        if isinstance(raw_code, int)
        and not isinstance(raw_code, bool)
        and 0 <= raw_code <= 255
        else None
    )
    return icmp_type, icmp_code


def _extract_network_layer_length(
    ip_layer: Any, *, is_ipv6: bool
) -> Optional[int]:
    """Return IPv4 or IPv6 network-layer byte length (header + IP payload).

    Excludes Ethernet/VLAN framing and trailing Ethernet padding without
    inspecting packet payloads. Returns ``None`` if unavailable or invalid.
    """
    try:
        if is_ipv6:
            raw_plen = getattr(ip_layer, "plen", None)
            if (
                isinstance(raw_plen, int)
                and not isinstance(raw_plen, bool)
                and raw_plen >= 0
            ):
                return 40 + int(raw_plen)
        else:
            raw_len = getattr(ip_layer, "len", None)
            if (
                isinstance(raw_len, int)
                and not isinstance(raw_len, bool)
                and raw_len >= 20
            ):
                return int(raw_len)

        total = len(ip_layer)
        if Padding in ip_layer:
            total -= len(ip_layer[Padding])
    except (TypeError, ValueError, AttributeError):
        return None

    if isinstance(total, bool) or not isinstance(total, int) or total < 0:
        return None
    return total


def extract_packet_metadata(packet: Any) -> Optional[dict[str, Any]]:
    """Extract safe header metadata from a single Scapy packet.

    Supports both IPv4 (``IP``) and IPv6 (``IPv6``) packets using separate
    layer handling. Packets that contain neither layer (such as ARP) or
    non-packet inputs are skipped by returning ``None``.

    Args:
        packet: A Scapy packet object captured from the network interface.

    Returns:
        A dictionary containing only header metadata, or ``None`` if the
        input is not a valid IPv4 or IPv6 Scapy packet.
    """
    if not isinstance(packet, Packet):
        return None

    # Handle IPv4 and IPv6 separately; skip any packet with neither layer
    if IP in packet:
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        ip_length = _extract_network_layer_length(ip_layer, is_ipv6=False)
    elif IPv6 in packet:
        ip_layer = packet[IPv6]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        ip_length = _extract_network_layer_length(ip_layer, is_ipv6=True)
    else:
        return None

    # Identify transport/control protocol and ports without touching payloads
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: Optional[str] = None
    icmp_type: Optional[int] = None
    icmp_code: Optional[int] = None

    if TCP in packet:
        protocol = "TCP"
        src_port = int(packet[TCP].sport)
        dst_port = int(packet[TCP].dport)
        tcp_flags = str(packet[TCP].flags)
    elif UDP in packet:
        protocol = "UDP"
        src_port = int(packet[UDP].sport)
        dst_port = int(packet[UDP].dport)
    elif ICMP in packet or (
        IPv6 in packet and (packet[IPv6].nh == 58 or _has_icmpv6_layer(packet))
    ):
        protocol = "ICMP"
        icmp_type, icmp_code = _extract_icmp_fields(packet)
    else:
        protocol = "OTHER"

    return {
        "timestamp": format_timestamp(getattr(packet, "time", None)),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "src_port": src_port,
        "dst_port": dst_port,
        "length": len(packet),
        "ip_length": ip_length,
        "tcp_flags": tcp_flags,
        "icmp_type": icmp_type,
        "icmp_code": icmp_code,
    }


def capture_packets(
    interface: Optional[str] = DEFAULT_INTERFACE,
    count: int = DEFAULT_PACKET_COUNT,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
) -> list[dict[str, Any]]:
    """Capture live packet metadata from a validated network interface.

    Only successfully extracted IPv4/IPv6 metadata records count toward the
    ``count`` limit. Unsupported packets are skipped without consuming the
    limit. Raw packets are never stored in memory (``store=False``).

    Args:
        interface: Scapy/Npcap interface identifier to listen on.
        count: Maximum number of valid metadata records to capture (1..10).
        timeout: Maximum capture duration in seconds.

    Returns:
        A list of metadata dictionaries (at most ``count`` items).

    Raises:
        ValueError: If parameters are out of range or the interface is missing.
        PermissionError: If the process lacks packet-capture privileges.
        RuntimeError: If Npcap or Scapy encounters a capture failure.
    """
    if (
        isinstance(count, bool)
        or not isinstance(count, int)
        or count < 1
        or count > MAX_PACKET_COUNT
    ):
        raise ValueError(
            f"Packet count must be an integer between 1 and {MAX_PACKET_COUNT}."
        )

    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("Timeout must be a finite positive number of seconds.")

    # Verify and resolve the target interface before starting capture
    resolved_interface = resolve_capture_interface(interface)

    captured_records: list[dict[str, Any]] = []

    def _process_packet(packet: Any) -> None:
        """Extract metadata and record only valid IPv4/IPv6 packets."""
        if len(captured_records) >= count:
            return
        metadata = extract_packet_metadata(packet)
        if metadata is not None:
            captured_records.append(metadata)

    try:
        sniff(
            iface=resolved_interface,
            prn=_process_packet,
            stop_filter=lambda _pkt: len(captured_records) >= count,
            timeout=timeout,
            store=False,
        )
    except PermissionError as exc:
        raise PermissionError(
            "Permission denied while capturing packets. "
            "Try running your terminal or IDE as Administrator."
        ) from exc
    except Scapy_Exception as exc:
        message = str(exc).lower()
        if "permission" in message or "access" in message or "privilege" in message:
            raise PermissionError(
                "Permission denied by the packet-capture driver. "
                "Try running your terminal as Administrator."
            ) from exc
        raise RuntimeError(f"Scapy capture error: {exc}") from exc
    except OSError as exc:
        raise RuntimeError(
            f"Network interface or driver error during capture: {exc}"
        ) from exc

    return captured_records


def stream_packets(
    interface: Optional[str] = DEFAULT_INTERFACE,
    on_metadata: Optional[Callable[[dict[str, Any]], None]] = None,
    stop_event: Optional[threading.Event] = None,
    poll_timeout: float = 1.0,
) -> None:
    """Continuously capture packet metadata until ``stop_event`` is set.

    Maintains a single persistent ``AsyncSniffer(..., store=False)`` capture
    session for the duration of monitoring instead of repeatedly closing and
    reopening the underlying Npcap/Scapy capture handle.
    """
    if on_metadata is None or not callable(on_metadata):
        raise ValueError("on_metadata must be a callable.")
    if (
        isinstance(poll_timeout, bool)
        or not isinstance(poll_timeout, (int, float))
        or not math.isfinite(poll_timeout)
        or poll_timeout <= 0
    ):
        raise ValueError("poll_timeout must be a finite positive number.")

    resolved_interface = resolve_capture_interface(interface)

    signal = stop_event if stop_event is not None else threading.Event()
    if signal.is_set():
        return

    started_event = threading.Event()

    def _process_packet(packet: Any) -> None:
        if signal.is_set():
            return
        metadata = extract_packet_metadata(packet)
        if metadata is not None:
            on_metadata(metadata)

    sniffer = AsyncSniffer(
        iface=resolved_interface,
        prn=_process_packet,
        stop_filter=lambda _pkt: signal.is_set(),
        store=False,
        started_callback=started_event.set,
    )
    wait_slice = min(float(poll_timeout), 0.25)

    try:
        sniffer.start()
        try:
            while not signal.is_set():
                thread = getattr(sniffer, "thread", None)
                if thread is not None and not thread.is_alive():
                    break
                signal.wait(timeout=wait_slice)
        finally:
            thread = getattr(sniffer, "thread", None)
            if (
                not started_event.is_set()
                and thread is not None
                and thread.is_alive()
            ):
                started_event.wait(timeout=min(float(poll_timeout), 1.0))

            if getattr(sniffer, "running", False):
                sniffer.stop(join=True)
            else:
                sniffer.join(timeout=2.0)

            thread = getattr(sniffer, "thread", None)
            if thread is not None and thread.is_alive():
                sniffer.join(timeout=2.0)

            exc = getattr(sniffer, "exception", None)
            if exc is not None:
                raise exc
    except PermissionError as exc:
        raise PermissionError(
            "Permission denied while capturing packets. "
            "Try running your terminal or IDE as Administrator."
        ) from exc
    except Scapy_Exception as exc:
        message = str(exc).lower()
        if "permission" in message or "access" in message or "privilege" in message:
            raise PermissionError(
                "Permission denied by the packet-capture driver. "
                "Try running your terminal as Administrator."
            ) from exc
        raise RuntimeError(f"Scapy capture error: {exc}") from exc
    except OSError as exc:
        raise RuntimeError(
            f"Network interface or driver error during capture: {exc}"
        ) from exc


def format_metadata_row(metadata: dict[str, Any]) -> str:
    """Format a single packet metadata dictionary as a readable log line."""
    src = metadata["src_ip"]
    if metadata["src_port"] is not None:
        src = f"{src}:{metadata['src_port']}"

    dst = metadata["dst_ip"]
    if metadata["dst_port"] is not None:
        dst = f"{dst}:{metadata['dst_port']}"

    flags_part = f" flags={metadata['tcp_flags']}" if metadata["tcp_flags"] else ""
    return (
        f"[{metadata['timestamp']}] {metadata['protocol']:<5} "
        f"{src} -> {dst} | len={metadata['length']}B{flags_part}"
    )


def main() -> None:
    """Run a bounded live metadata capture test from the command line."""
    print("NetSentry Packet Sniffer (Metadata-Only Mode)")
    try:
        target_interface = resolve_capture_interface()
    except ValueError as exc:
        print(f"Capture could not start: {exc}")
        return

    print(f"Interface : {target_interface}")
    print(f"Max Count : {DEFAULT_PACKET_COUNT} valid IPv4/IPv6 packets")
    print(f"Timeout   : {DEFAULT_TIMEOUT_SECONDS} seconds\n")

    try:
        records = capture_packets(interface=target_interface)
    except (ValueError, PermissionError, RuntimeError) as exc:
        print(f"Capture could not complete: {exc}")
        return

    print(f"Captured {len(records)} valid packet metadata record(s):")
    for index, record in enumerate(records, start=1):
        print(f"{index:>2}. {format_metadata_row(record)}")


if __name__ == "__main__":
    main()
