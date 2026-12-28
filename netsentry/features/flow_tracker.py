"""Bidirectional network flow tracking for NetSentry.

Groups packet metadata records from ``packet_sniffer.extract_packet_metadata()``
into normalized bidirectional flows with configurable idle-flow expiration and
bounded memory usage. Never stores raw packets or payloads.
"""

from collections import deque
from dataclasses import dataclass
from datetime import datetime
import ipaddress
import math
import time
from typing import Any, Optional

DEFAULT_IDLE_TIMEOUT_SECONDS = 60.0
DEFAULT_MAX_ACTIVE_FLOWS = 10_000
DEFAULT_MAX_COMPLETED_FLOWS = 10_000

_VALID_PROTOCOLS = frozenset({"TCP", "UDP", "ICMP", "OTHER"})


@dataclass(frozen=True)
class FlowKey:
    """Normalized 5-tuple identifier for a bidirectional network flow."""

    endpoint_a_ip: str
    endpoint_a_port: Optional[int]
    endpoint_b_ip: str
    endpoint_b_port: Optional[int]
    protocol: str


@dataclass
class FlowRecord:
    """Aggregated metadata counters for a single bidirectional network flow."""

    flow_key: FlowKey
    initiator_ip: str
    initiator_port: Optional[int]
    responder_ip: str
    responder_port: Optional[int]
    protocol: str
    first_seen: float
    last_seen: float
    total_packets: int = 0
    total_bytes: int = 0
    forward_packets: int = 0
    reverse_packets: int = 0
    forward_bytes: int = 0
    reverse_bytes: int = 0
    total_ip_bytes: int = 0
    forward_ip_bytes: int = 0
    reverse_ip_bytes: int = 0
    ip_bytes_complete: bool = False
    syn_count: int = 0
    ack_count: int = 0
    fin_count: int = 0
    rst_count: int = 0
    psh_count: int = 0
    forward_syn_count: int = 0
    forward_ack_count: int = 0
    forward_fin_count: int = 0
    forward_rst_count: int = 0
    forward_psh_count: int = 0
    reverse_syn_count: int = 0
    reverse_ack_count: int = 0
    reverse_fin_count: int = 0
    reverse_rst_count: int = 0
    reverse_psh_count: int = 0

    @property
    def duration(self) -> float:
        """Return flow duration in seconds (always non-negative)."""
        return max(0.0, self.last_seen - self.first_seen)


def parse_metadata_timestamp(
    raw_timestamp: Any, fallback_time: Optional[float] = None
) -> Optional[float]:
    """Parse a packet metadata timestamp into epoch seconds.

    Accepts numeric epoch timestamps or date/time strings such as
    ``"2026-12-03 20:11:09.123"``. Returns ``fallback_time`` (or current
    wall-clock time) when the timestamp is ``"Unknown"`` or ``None``.
    Returns ``None`` if the timestamp is an invalid type or unparseable.
    """
    if raw_timestamp is None or raw_timestamp == "Unknown":
        return fallback_time if fallback_time is not None else time.time()

    if isinstance(raw_timestamp, bool):
        return None

    if isinstance(raw_timestamp, (int, float)):
        value = float(raw_timestamp)
        return value if math.isfinite(value) and value >= 0 else None

    if isinstance(raw_timestamp, str):
        text = raw_timestamp.strip()
        if not text:
            return None
        try:
            return datetime.fromisoformat(text).timestamp()
        except ValueError:
            return None

    return None


_FLAG_CHAR_MAP: dict[str, str] = {
    "S": "SYN",
    "A": "ACK",
    "F": "FIN",
    "R": "RST",
    "P": "PSH",
}
_SCAPY_FLAG_CHARS = frozenset("FSRPAUECN")


def parse_tcp_flags(raw_flags: Any) -> set[str]:
    """Parse TCP flags from metadata into normalized flag names.

    Supports Scapy compact strings (e.g., ``"S"``, ``"SA"``, ``"PA"``) as well
    as word names (e.g., ``"SYN"``, ``"SYN-ACK"``). Returns an empty set for
    missing, empty, or non-string values.
    """
    if not isinstance(raw_flags, str):
        return set()
    text = raw_flags.strip().upper()
    if not text:
        return set()

    if set(text) <= _SCAPY_FLAG_CHARS:
        return {_FLAG_CHAR_MAP[ch] for ch in text if ch in _FLAG_CHAR_MAP}

    parsed: set[str] = set()
    for token in text.replace(",", " ").replace("-", " ").replace("+", " ").split():
        if token in {"SYN", "ACK", "FIN", "RST", "PSH"}:
            parsed.add(token)
    return parsed


def _normalize_ip(ip_value: Any) -> Optional[str]:
    """Validate and canonicalize an IPv4 or IPv6 address string."""
    if not isinstance(ip_value, str):
        return None
    text = ip_value.strip()
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _validate_port(port: Any) -> Optional[int]:
    """Validate an optional port number (None or integer 0..65535)."""
    if port is None:
        return None
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError(f"Invalid port type: {type(port).__name__}")
    if port < 0 or port > 65535:
        raise ValueError(f"Port out of range: {port}")
    return port


def _validate_metadata(
    metadata: Any, fallback_time: Optional[float] = None
) -> Optional[dict[str, Any]]:
    """Validate and normalize a packet metadata dictionary.

    Returns ``None`` if the metadata is missing required fields or invalid.
    """
    if not isinstance(metadata, dict):
        return None

    src_ip = _normalize_ip(metadata.get("src_ip"))
    dst_ip = _normalize_ip(metadata.get("dst_ip"))
    protocol = metadata.get("protocol")
    length = metadata.get("length")

    if src_ip is None or dst_ip is None:
        return None
    if not isinstance(protocol, str) or not protocol.strip():
        return None

    normalized_protocol = protocol.strip().upper()
    if normalized_protocol not in _VALID_PROTOCOLS:
        normalized_protocol = "OTHER"

    if isinstance(length, bool) or not isinstance(length, int) or length < 0:
        return None

    raw_ip_length = metadata.get("ip_length")
    if (
        raw_ip_length is not None
        and not isinstance(raw_ip_length, bool)
        and isinstance(raw_ip_length, int)
        and raw_ip_length >= 0
    ):
        ip_length: Optional[int] = raw_ip_length
    else:
        ip_length = None

    try:
        src_port = _validate_port(metadata.get("src_port"))
        dst_port = _validate_port(metadata.get("dst_port"))
    except ValueError:
        return None

    timestamp = parse_metadata_timestamp(
        metadata.get("timestamp"), fallback_time=fallback_time
    )
    if timestamp is None:
        return None

    tcp_flags = (
        parse_tcp_flags(metadata.get("tcp_flags"))
        if normalized_protocol == "TCP"
        else set()
    )

    icmp_type: Optional[int] = None
    icmp_code: Optional[int] = None
    if normalized_protocol == "ICMP":
        raw_icmp_type = metadata.get("icmp_type")
        if raw_icmp_type is not None:
            if (
                isinstance(raw_icmp_type, bool)
                or not isinstance(raw_icmp_type, int)
                or not (0 <= raw_icmp_type <= 255)
            ):
                return None
            icmp_type = raw_icmp_type
        raw_icmp_code = metadata.get("icmp_code")
        if raw_icmp_code is not None:
            if (
                isinstance(raw_icmp_code, bool)
                or not isinstance(raw_icmp_code, int)
                or not (0 <= raw_icmp_code <= 255)
            ):
                return None
            icmp_code = raw_icmp_code

    return {
        "timestamp": timestamp,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": normalized_protocol,
        "src_port": src_port,
        "dst_port": dst_port,
        "length": length,
        "ip_length": ip_length,
        "tcp_flags": tcp_flags,
        "icmp_type": icmp_type,
        "icmp_code": icmp_code,
    }


def make_flow_key(
    src_ip: str,
    dst_ip: str,
    src_port: Optional[int],
    dst_port: Optional[int],
    protocol: str,
) -> FlowKey:
    """Create a direction-independent normalized ``FlowKey``.

    Keeps ``None`` ports distinct from port ``0`` by using ``-1`` as the
    internal comparison sentinel while preserving ``None`` on the key.
    """
    cmp_a = src_port if src_port is not None else -1
    cmp_b = dst_port if dst_port is not None else -1
    ep_src = (src_ip, cmp_a)
    ep_dst = (dst_ip, cmp_b)

    if ep_src <= ep_dst:
        return FlowKey(src_ip, src_port, dst_ip, dst_port, protocol)
    return FlowKey(dst_ip, dst_port, src_ip, src_port, protocol)


class FlowTracker:
    """Tracks active and completed bidirectional network flows."""

    def __init__(
        self,
        idle_timeout: float = DEFAULT_IDLE_TIMEOUT_SECONDS,
        max_active_flows: int = DEFAULT_MAX_ACTIVE_FLOWS,
        max_completed_flows: int = DEFAULT_MAX_COMPLETED_FLOWS,
    ) -> None:
        if (
            isinstance(idle_timeout, bool)
            or not isinstance(idle_timeout, (int, float))
            or not math.isfinite(idle_timeout)
            or idle_timeout <= 0
        ):
            raise ValueError("idle_timeout must be a finite positive number.")
        if (
            isinstance(max_active_flows, bool)
            or not isinstance(max_active_flows, int)
            or max_active_flows < 1
        ):
            raise ValueError("max_active_flows must be an integer >= 1.")
        if (
            isinstance(max_completed_flows, bool)
            or not isinstance(max_completed_flows, int)
            or max_completed_flows < 0
        ):
            raise ValueError("max_completed_flows must be an integer >= 0.")

        self.idle_timeout = float(idle_timeout)
        self.max_active_flows = max_active_flows
        self.max_completed_flows = max_completed_flows

        self._active_flows: dict[FlowKey, FlowRecord] = {}
        self._completed_flows: deque[FlowRecord] = deque(maxlen=max_completed_flows)

    @property
    def active_flow_count(self) -> int:
        """Return the number of currently active flows."""
        return len(self._active_flows)

    @property
    def completed_flow_count(self) -> int:
        """Return the number of stored completed flows."""
        return len(self._completed_flows)

    def _evict_oldest_active_flow(self) -> None:
        """Evict the least-recently-seen active flow to bound memory."""
        if not self._active_flows:
            return
        oldest_key = min(
            self._active_flows, key=lambda key: self._active_flows[key].last_seen
        )
        oldest_flow = self._active_flows.pop(oldest_key)
        if self.max_completed_flows > 0:
            self._completed_flows.append(oldest_flow)

    def expire_idle_flows(
        self, current_time: Optional[float] = None
    ) -> list[FlowRecord]:
        """Expire active flows that have been idle longer than ``idle_timeout``.

        Args:
            current_time: Reference epoch timestamp. Defaults to ``time.time()``.

        Returns:
            List of ``FlowRecord`` objects expired during this call.

        Raises:
            ValueError: If ``current_time`` is not a finite non-negative number.
        """
        if current_time is not None:
            if (
                isinstance(current_time, bool)
                or not isinstance(current_time, (int, float))
                or not math.isfinite(current_time)
                or current_time < 0
            ):
                raise ValueError(
                    "current_time must be a finite non-negative number."
                )
            ref_time = float(current_time)
        else:
            ref_time = time.time()
        expired_keys = [
            key
            for key, flow in self._active_flows.items()
            if (ref_time - flow.last_seen) >= self.idle_timeout
        ]
        expired_flows: list[FlowRecord] = []
        for key in expired_keys:
            flow = self._active_flows.pop(key)
            expired_flows.append(flow)
            if self.max_completed_flows > 0:
                self._completed_flows.append(flow)
        return expired_flows

    def process_packet(
        self,
        metadata: Any,
        current_time: Optional[float] = None,
        *,
        expire_idle: bool = True,
    ) -> Optional[FlowRecord]:
        """Update flow state with a single packet metadata dictionary.

        Args:
            metadata: Packet metadata dictionary from ``extract_packet_metadata()``.
            current_time: Optional reference epoch timestamp for expiration.
            expire_idle: Whether to expire idle flows before updating flow state.

        Returns:
            The updated ``FlowRecord``, or ``None`` if ``metadata`` is invalid.
        """
        validated = _validate_metadata(metadata, fallback_time=current_time)
        if validated is None:
            return None
        return self._process_validated_packet(
            validated, current_time=current_time, expire_idle=expire_idle
        )

    def _process_validated_packet(
        self,
        validated: dict[str, Any],
        current_time: Optional[float] = None,
        *,
        expire_idle: bool = True,
    ) -> FlowRecord:
        """Update flow state using already-validated metadata from a trusted caller."""
        pkt_time: float = validated["timestamp"]
        ref_time = current_time if current_time is not None else pkt_time
        if expire_idle:
            self.expire_idle_flows(current_time=ref_time)

        src_ip: str = validated["src_ip"]
        dst_ip: str = validated["dst_ip"]
        src_port: Optional[int] = validated["src_port"]
        dst_port: Optional[int] = validated["dst_port"]
        protocol: str = validated["protocol"]
        length: int = validated["length"]
        ip_length: Optional[int] = validated.get("ip_length")

        key = make_flow_key(src_ip, dst_ip, src_port, dst_port, protocol)
        flow = self._active_flows.get(key)

        if flow is None:
            if len(self._active_flows) >= self.max_active_flows:
                self._evict_oldest_active_flow()

            flow = FlowRecord(
                flow_key=key,
                initiator_ip=src_ip,
                initiator_port=src_port,
                responder_ip=dst_ip,
                responder_port=dst_port,
                protocol=protocol,
                first_seen=pkt_time,
                last_seen=pkt_time,
                ip_bytes_complete=True,
            )
            self._active_flows[key] = flow
        else:
            flow.first_seen = min(flow.first_seen, pkt_time)
            flow.last_seen = max(flow.last_seen, pkt_time)

        is_forward = (
            src_ip == flow.initiator_ip and src_port == flow.initiator_port
        )
        flow.total_packets += 1
        flow.total_bytes += length
        if is_forward:
            flow.forward_packets += 1
            flow.forward_bytes += length
        else:
            flow.reverse_packets += 1
            flow.reverse_bytes += length

        if ip_length is None:
            flow.ip_bytes_complete = False
        else:
            flow.total_ip_bytes += ip_length
            if is_forward:
                flow.forward_ip_bytes += ip_length
            else:
                flow.reverse_ip_bytes += ip_length

        tcp_flags: set[str] = validated["tcp_flags"]
        if tcp_flags:
            if "SYN" in tcp_flags:
                flow.syn_count += 1
                if is_forward:
                    flow.forward_syn_count += 1
                else:
                    flow.reverse_syn_count += 1
            if "ACK" in tcp_flags:
                flow.ack_count += 1
                if is_forward:
                    flow.forward_ack_count += 1
                else:
                    flow.reverse_ack_count += 1
            if "FIN" in tcp_flags:
                flow.fin_count += 1
                if is_forward:
                    flow.forward_fin_count += 1
                else:
                    flow.reverse_fin_count += 1
            if "RST" in tcp_flags:
                flow.rst_count += 1
                if is_forward:
                    flow.forward_rst_count += 1
                else:
                    flow.reverse_rst_count += 1
            if "PSH" in tcp_flags:
                flow.psh_count += 1
                if is_forward:
                    flow.forward_psh_count += 1
                else:
                    flow.reverse_psh_count += 1

        return flow

    def get_active_flows(self) -> list[FlowRecord]:
        """Return a snapshot list of currently active flows."""
        return list(self._active_flows.values())

    def get_completed_flows(self, clear: bool = False) -> list[FlowRecord]:
        """Return completed flows, optionally clearing the completed buffer."""
        flows = list(self._completed_flows)
        if clear:
            self._completed_flows.clear()
        return flows

    def flush_active_flows(self) -> list[FlowRecord]:
        """Move all remaining active flows into completed flows and return them."""
        if not self._active_flows:
            return []
        flushed = list(self._active_flows.values())
        self._active_flows.clear()
        if self.max_completed_flows > 0:
            self._completed_flows.extend(flushed)
        return flushed

    def clear(self) -> None:
        """Clear all active and completed flows while preserving configuration."""
        self._active_flows.clear()
        self._completed_flows.clear()
