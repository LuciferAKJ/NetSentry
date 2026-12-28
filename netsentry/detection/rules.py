"""Configurable rule-based intrusion detection rules for NetSentry.

All rules analyze packet metadata and flow context only—never packet payloads.
Each rule maintains bounded sliding-window state and supports independent
enabling, disabling, and threshold configuration.
"""

from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass, field
import ipaddress
import math
import statistics
from typing import Any, Iterable, Optional

from netsentry.detection.alert_manager import AlertSeverity
from netsentry.features.flow_tracker import FlowRecord, parse_tcp_flags

DEFAULT_WINDOW_SECONDS = 10.0
DEFAULT_MAX_TRACKED_KEYS = 10_000
DEFAULT_MAX_EVENTS_PER_KEY = 2_000
MAX_EVIDENCE_SAMPLE_PORTS = 10
MAX_EVIDENCE_SAMPLE_IPS = 5
MAX_EVIDENCE_SAMPLE_PROTOCOLS = 5


def _bounded_sorted_ports(
    ports: Iterable[Optional[int]], limit: int = MAX_EVIDENCE_SAMPLE_PORTS
) -> list[int]:
    """Return deterministic, bounded unique port numbers."""
    return sorted({int(p) for p in ports if p is not None})[:limit]


def _bounded_sorted_strings(
    values: Iterable[Optional[str]], limit: int
) -> list[str]:
    """Return deterministic, bounded unique non-empty strings."""
    return sorted({str(v) for v in values if v})[:limit]


def _is_udp_reverse_reply(
    metadata: dict[str, Any], flow: Optional[FlowRecord]
) -> bool:
    """Return True when flow context identifies this UDP packet as a reverse reply."""
    if flow is None or flow.total_packets <= 1:
        return False
    return not (
        metadata.get("src_ip") == flow.initiator_ip
        and metadata.get("src_port") == flow.initiator_port
    )


@dataclass(frozen=True)
class RuleFinding:
    """Detection finding produced when a rule's threshold is exceeded."""

    rule_id: str
    title: str
    description: str
    severity: AlertSeverity
    source_ip: str
    destination_ip: Optional[str]
    timestamp: float
    evidence: dict[str, Any] = field(default_factory=dict)


def _validate_positive_float(value: Any, name: str) -> float:
    """Validate that a configuration parameter is a finite positive number."""
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ValueError(f"{name} must be a finite positive number.")
    return float(value)


def _validate_positive_int(value: Any, name: str) -> int:
    """Validate that a configuration parameter is an integer >= 1."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be an integer >= 1.")
    return value


class BaseDetectionRule(ABC):
    """Abstract base class for NetSentry detection rules."""

    def __init__(
        self,
        rule_id: str,
        name: str,
        severity: AlertSeverity,
        enabled: bool = True,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        max_tracked_keys: int = DEFAULT_MAX_TRACKED_KEYS,
        max_events_per_key: int = DEFAULT_MAX_EVENTS_PER_KEY,
    ) -> None:
        self.rule_id = rule_id
        self.name = name
        self.severity = severity
        self.enabled = bool(enabled)
        self.window_seconds = _validate_positive_float(
            window_seconds, "window_seconds"
        )
        self.max_tracked_keys = _validate_positive_int(
            max_tracked_keys, "max_tracked_keys"
        )
        self.max_events_per_key = _validate_positive_int(
            max_events_per_key, "max_events_per_key"
        )

    @abstractmethod
    def evaluate(
        self,
        metadata: dict[str, Any],
        flow: Optional[FlowRecord],
        timestamp: float,
    ) -> Optional[RuleFinding]:
        """Evaluate a validated metadata record and return a finding or None."""

    @abstractmethod
    def reset(self) -> None:
        """Clear all internal tracking state."""

    @staticmethod
    def _prune_window(
        events: deque[Any], cutoff: float
    ) -> None:
        """Remove expired events from the left of a sorted sliding window."""
        while events and events[0][0] < cutoff:
            events.popleft()

    def _record_event(
        self, events: deque[Any], event: tuple[Any, ...], timestamp: float
    ) -> float:
        """Insert an event in chronological order and prune expired entries.

        Uses a high-water-mark sliding window anchored at
        ``window_end = max(timestamp, latest_recorded_timestamp)`` so that
        out-of-order packets arriving within the window are ordered properly
        and stale events older than ``window_end - window_seconds`` are
        discarded immediately.
        """
        if not events or timestamp >= events[-1][0]:
            events.append(event)
        else:
            # Out-of-order insertion: maintain chronological order
            temp: list[Any] = []
            while events and events[-1][0] > timestamp:
                temp.append(events.pop())
            events.append(event)
            while temp:
                events.append(temp.pop())

        window_end = events[-1][0]
        cutoff = window_end - self.window_seconds
        self._prune_window(events, cutoff)
        return cutoff

    def _ensure_key_capacity(
        self, store: dict[Any, deque[Any]], cutoff: float
    ) -> None:
        """Prune expired keys and bound total tracked keys in ``store``."""
        if len(store) < self.max_tracked_keys:
            return
        empty_or_expired = []
        for key, events in store.items():
            self._prune_window(events, cutoff)
            if not events:
                empty_or_expired.append(key)
        for key in empty_or_expired:
            del store[key]
        while len(store) >= self.max_tracked_keys:
            oldest_key = min(
                store,
                key=lambda k: store[k][-1][0] if store[k] else -1.0,
            )
            del store[oldest_key]


class SynScanRule(BaseDetectionRule):
    """Rule 1: Detects high rates of TCP SYN packets across ports or hosts."""

    def __init__(
        self,
        syn_threshold: int = 15,
        min_distinct_ports: int = 5,
        min_distinct_ips: int = 5,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        enabled: bool = True,
        severity: AlertSeverity = AlertSeverity.HIGH,
        max_tracked_keys: int = DEFAULT_MAX_TRACKED_KEYS,
        max_events_per_key: int = DEFAULT_MAX_EVENTS_PER_KEY,
    ) -> None:
        super().__init__(
            rule_id="RULE_SYN_SCAN",
            name="TCP SYN Scan Detection",
            severity=severity,
            enabled=enabled,
            window_seconds=window_seconds,
            max_tracked_keys=max_tracked_keys,
            max_events_per_key=max_events_per_key,
        )
        self.syn_threshold = _validate_positive_int(
            syn_threshold, "syn_threshold"
        )
        self.min_distinct_ports = _validate_positive_int(
            min_distinct_ports, "min_distinct_ports"
        )
        self.min_distinct_ips = _validate_positive_int(
            min_distinct_ips, "min_distinct_ips"
        )
        # src_ip -> deque of (timestamp, dst_ip, dst_port, flow)
        self._events: dict[
            str, deque[tuple[float, str, Optional[int], Optional[FlowRecord]]]
        ] = {}

    @staticmethod
    def _classify_handshake_outcomes(
        events: deque[tuple[float, str, Optional[int], Optional[FlowRecord]]],
    ) -> dict[str, int]:
        """Classify observed per-flow handshake outcomes without assuming ACK alone is complete."""
        completed = 0
        unanswered = 0
        rejected_rst = 0
        incomplete_ambiguous = 0
        for _, _, _, attempt_flow in events:
            if attempt_flow is None:
                incomplete_ambiguous += 1
            elif attempt_flow.rst_count > 0:
                rejected_rst += 1
            elif (
                attempt_flow.forward_syn_count > 0
                and attempt_flow.reverse_syn_count > 0
                and attempt_flow.reverse_ack_count > 0
                and attempt_flow.forward_ack_count > 0
            ):
                completed += 1
            elif attempt_flow.reverse_packets == 0:
                unanswered += 1
            else:
                incomplete_ambiguous += 1
        return {
            "completed": completed,
            "unanswered": unanswered,
            "rejected_rst": rejected_rst,
            "incomplete_ambiguous": incomplete_ambiguous,
        }

    def evaluate(
        self,
        metadata: dict[str, Any],
        flow: Optional[FlowRecord],
        timestamp: float,
    ) -> Optional[RuleFinding]:
        if metadata.get("protocol") != "TCP":
            return None
        tcp_flags: set[str] = metadata.get("tcp_flags", set())
        if "SYN" not in tcp_flags or "ACK" in tcp_flags:
            return None

        src_ip: str = metadata["src_ip"]
        dst_ip: str = metadata["dst_ip"]
        dst_port: Optional[int] = metadata.get("dst_port")
        cutoff = timestamp - self.window_seconds

        if src_ip not in self._events:
            self._ensure_key_capacity(self._events, cutoff)
            self._events[src_ip] = deque(maxlen=self.max_events_per_key)

        events = self._events[src_ip]
        self._record_event(events, (timestamp, dst_ip, dst_port, flow), timestamp)

        syn_count = len(events)
        if syn_count < self.syn_threshold:
            return None

        distinct_ports = {p for _, _, p, _ in events if p is not None}
        distinct_ips = {ip for _, ip, _, _ in events}

        if (
            len(distinct_ports) >= self.min_distinct_ports
            or len(distinct_ips) >= self.min_distinct_ips
        ):
            horizontal_match = len(distinct_ips) >= self.min_distinct_ips
            vertical_match = len(distinct_ports) >= self.min_distinct_ports
            if horizontal_match and vertical_match:
                scan_type = "mixed"
            elif horizontal_match:
                scan_type = "horizontal"
            else:
                scan_type = "vertical"
            return RuleFinding(
                rule_id=self.rule_id,
                title="Potential TCP SYN Scan Detected",
                description=(
                    f"Source {src_ip} sent {syn_count} TCP SYN packets "
                    f"({scan_type} pattern) across {len(distinct_ports)} distinct "
                    f"port(s) and {len(distinct_ips)} host(s) within "
                    f"{self.window_seconds}s."
                ),
                severity=self.severity,
                source_ip=src_ip,
                destination_ip=dst_ip if len(distinct_ips) == 1 else None,
                timestamp=timestamp,
                evidence={
                    "protocol": "TCP",
                    "scan_type": scan_type,
                    "syn_count": syn_count,
                    "distinct_ports_count": len(distinct_ports),
                    "distinct_ips_count": len(distinct_ips),
                    "sample_ports": _bounded_sorted_ports(
                        p for _, _, p, _ in events
                    ),
                    "sample_destination_ips": _bounded_sorted_strings(
                        (ip for _, ip, _, _ in events), MAX_EVIDENCE_SAMPLE_IPS
                    ),
                    "window_seconds": self.window_seconds,
                    "syn_threshold": self.syn_threshold,
                    "min_distinct_ports": self.min_distinct_ports,
                    "min_distinct_ips": self.min_distinct_ips,
                    "flow_syn_count": flow.syn_count if flow else None,
                    "handshake_outcomes": self._classify_handshake_outcomes(events),
                },
            )
        return None

    def reset(self) -> None:
        self._events.clear()
        self._last_expire_ts = None


class PortScanRule(BaseDetectionRule):
    """Rule 2: Detects attempts across many distinct ports on a target host."""

    def __init__(
        self,
        distinct_port_threshold: int = 10,
        min_attempts: int = 10,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        enabled: bool = True,
        severity: AlertSeverity = AlertSeverity.HIGH,
        max_tracked_keys: int = DEFAULT_MAX_TRACKED_KEYS,
        max_events_per_key: int = DEFAULT_MAX_EVENTS_PER_KEY,
    ) -> None:
        super().__init__(
            rule_id="RULE_PORT_SCAN",
            name="Port Scan Detection",
            severity=severity,
            enabled=enabled,
            window_seconds=window_seconds,
            max_tracked_keys=max_tracked_keys,
            max_events_per_key=max_events_per_key,
        )
        self.distinct_port_threshold = _validate_positive_int(
            distinct_port_threshold, "distinct_port_threshold"
        )
        self.min_attempts = _validate_positive_int(min_attempts, "min_attempts")
        # (src_ip, dst_ip) -> deque of (timestamp, dst_port, protocol)
        self._events: dict[tuple[str, str], deque[tuple[float, int, str]]] = {}

    def evaluate(
        self,
        metadata: dict[str, Any],
        flow: Optional[FlowRecord],
        timestamp: float,
    ) -> Optional[RuleFinding]:
        protocol = metadata.get("protocol")
        dst_port: Optional[int] = metadata.get("dst_port")
        if protocol not in {"TCP", "UDP"} or dst_port is None:
            return None
        if protocol == "UDP" and _is_udp_reverse_reply(metadata, flow):
            return None

        src_ip: str = metadata["src_ip"]
        dst_ip: str = metadata["dst_ip"]
        key = (src_ip, dst_ip)
        cutoff = timestamp - self.window_seconds

        if key not in self._events:
            self._ensure_key_capacity(self._events, cutoff)
            self._events[key] = deque(maxlen=self.max_events_per_key)

        events = self._events[key]
        self._record_event(events, (timestamp, dst_port, str(protocol)), timestamp)

        attempt_count = len(events)
        if (
            attempt_count < self.min_attempts
            or attempt_count < self.distinct_port_threshold
        ):
            return None

        distinct_ports = {port for _, port, _ in events}
        if len(distinct_ports) < self.distinct_port_threshold:
            return None

        protocols = _bounded_sorted_strings(
            (proto for _, _, proto in events), MAX_EVIDENCE_SAMPLE_PROTOCOLS
        )
        protocol_summary = protocols[0] if len(protocols) == 1 else "MIXED"

        return RuleFinding(
            rule_id=self.rule_id,
            title="Potential Port Scan Detected",
            description=(
                f"Source {src_ip} probed {len(distinct_ports)} distinct "
                f"ports ({attempt_count} attempts) on {dst_ip} within "
                f"{self.window_seconds}s."
            ),
            severity=self.severity,
            source_ip=src_ip,
            destination_ip=dst_ip,
            timestamp=timestamp,
            evidence={
                "target_ip": dst_ip,
                "protocol": protocol_summary,
                "protocols": protocols,
                "distinct_ports_count": len(distinct_ports),
                "attempt_count": attempt_count,
                "sample_ports": _bounded_sorted_ports(distinct_ports),
                "window_seconds": self.window_seconds,
                "distinct_port_threshold": self.distinct_port_threshold,
                "min_attempts": self.min_attempts,
            },
        )

    def reset(self) -> None:
        self._events.clear()
        self._last_expire_ts = None


class ConnectionFrequencyRule(BaseDetectionRule):
    """Rule 3: Detects unusually frequent connection attempts from one source.

    Counting semantics:
    - TCP: counts connection-initiation packets (packets without ``ACK`` set).
    - UDP: counts unique destination ``(dst_ip, dst_port)`` endpoints within
      the sliding time window so repeated packets in a single UDP session
      (such as QUIC/HTTP3 or streaming) do not inflate the count.
    """

    def __init__(
        self,
        max_connections: int = 30,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        enabled: bool = True,
        severity: AlertSeverity = AlertSeverity.MEDIUM,
        max_tracked_keys: int = DEFAULT_MAX_TRACKED_KEYS,
        max_events_per_key: int = DEFAULT_MAX_EVENTS_PER_KEY,
    ) -> None:
        super().__init__(
            rule_id="RULE_CONN_FREQ",
            name="High Connection Frequency Detection",
            severity=severity,
            enabled=enabled,
            window_seconds=window_seconds,
            max_tracked_keys=max_tracked_keys,
            max_events_per_key=max_events_per_key,
        )
        self.max_connections = _validate_positive_int(
            max_connections, "max_connections"
        )
        # src_ip -> deque of (timestamp, protocol, dst_ip, dst_port)
        self._events: dict[
            str, deque[tuple[float, str, str, Optional[int]]]
        ] = {}
        self._tcp_counts: dict[str, int] = {}
        self._udp_endpoint_counts: dict[str, dict[tuple[str, int], int]] = {}

    def _sync_evicted_keys(self) -> None:
        """Remove auxiliary state for source keys evicted from ``self._events``."""
        if len(self._tcp_counts) > len(self._events):
            for stale_src in list(self._tcp_counts.keys()):
                if stale_src not in self._events:
                    self._tcp_counts.pop(stale_src, None)
                    self._udp_endpoint_counts.pop(stale_src, None)

    @staticmethod
    def _decrement_event_counters(
        protocol: str,
        dst_ip: str,
        dst_port: Optional[int],
        tcp_count: int,
        udp_counts: dict[tuple[str, int], int],
    ) -> int:
        """Decrement incremental counters for one expired or evicted event."""
        if protocol == "TCP":
            return max(0, tcp_count - 1)
        if dst_port is not None:
            endpoint = (dst_ip, dst_port)
            remaining = udp_counts.get(endpoint, 0) - 1
            if remaining <= 0:
                udp_counts.pop(endpoint, None)
            else:
                udp_counts[endpoint] = remaining
        return tcp_count

    def evaluate(
        self,
        metadata: dict[str, Any],
        flow: Optional[FlowRecord],
        timestamp: float,
    ) -> Optional[RuleFinding]:
        protocol = metadata.get("protocol")
        dst_port: Optional[int] = metadata.get("dst_port")
        if protocol == "TCP":
            tcp_flags: set[str] = metadata.get("tcp_flags", set())
            if "SYN" not in tcp_flags or "ACK" in tcp_flags:
                return None
        elif protocol != "UDP" or dst_port is None:
            return None
        elif _is_udp_reverse_reply(metadata, flow):
            return None

        src_ip: str = metadata["src_ip"]
        dst_ip: str = metadata["dst_ip"]
        cutoff = timestamp - self.window_seconds

        if src_ip not in self._events:
            self._ensure_key_capacity(self._events, cutoff)
            self._sync_evicted_keys()
            self._events[src_ip] = deque()
            self._tcp_counts[src_ip] = 0
            self._udp_endpoint_counts[src_ip] = {}

        events = self._events[src_ip]
        tcp_attempts = self._tcp_counts.get(src_ip, 0)
        udp_counts = self._udp_endpoint_counts.setdefault(src_ip, {})

        window_end = (
            timestamp if not events or timestamp >= events[-1][0] else events[-1][0]
        )
        effective_cutoff = window_end - self.window_seconds

        while events and events[0][0] < effective_cutoff:
            _, exp_proto, exp_dst_ip, exp_dst_port = events.popleft()
            tcp_attempts = self._decrement_event_counters(
                exp_proto, exp_dst_ip, exp_dst_port, tcp_attempts, udp_counts
            )

        if timestamp >= effective_cutoff:
            if len(events) >= self.max_events_per_key:
                _, ev_proto, ev_dst_ip, ev_dst_port = events.popleft()
                tcp_attempts = self._decrement_event_counters(
                    ev_proto, ev_dst_ip, ev_dst_port, tcp_attempts, udp_counts
                )

            new_event = (timestamp, protocol, dst_ip, dst_port)
            if not events or timestamp >= events[-1][0]:
                events.append(new_event)
            else:
                temp: list[tuple[float, str, str, Optional[int]]] = []
                while events and events[-1][0] > timestamp:
                    temp.append(events.pop())
                events.append(new_event)
                while temp:
                    events.append(temp.pop())

            if protocol == "TCP":
                tcp_attempts += 1
            else:
                endpoint = (dst_ip, dst_port)
                udp_counts[endpoint] = udp_counts.get(endpoint, 0) + 1

        self._tcp_counts[src_ip] = tcp_attempts

        if not events:
            self._events.pop(src_ip, None)
            self._tcp_counts.pop(src_ip, None)
            self._udp_endpoint_counts.pop(src_ip, None)
            return None

        unique_udp_endpoints = len(udp_counts)
        conn_count = tcp_attempts + unique_udp_endpoints

        if conn_count >= self.max_connections:
            return RuleFinding(
                rule_id=self.rule_id,
                title="High Connection Frequency Detected",
                description=(
                    f"Source {src_ip} initiated {conn_count} connection "
                    f"attempts within {self.window_seconds}s."
                ),
                severity=self.severity,
                source_ip=src_ip,
                destination_ip=None,
                timestamp=timestamp,
                evidence={
                    "connection_count": conn_count,
                    "tcp_attempts": tcp_attempts,
                    "unique_udp_endpoints": unique_udp_endpoints,
                    "protocols": _bounded_sorted_strings(
                        (proto for _, proto, _, _ in events),
                        MAX_EVIDENCE_SAMPLE_PROTOCOLS,
                    ),
                    "sample_destination_ips": _bounded_sorted_strings(
                        (d_ip for _, _, d_ip, _ in events),
                        MAX_EVIDENCE_SAMPLE_IPS,
                    ),
                    "sample_ports": _bounded_sorted_ports(
                        d_port for _, _, _, d_port in events
                    ),
                    "window_seconds": self.window_seconds,
                    "max_connections": self.max_connections,
                },
            )
        return None

    def reset(self) -> None:
        self._events.clear()
        self._tcp_counts.clear()
        self._udp_endpoint_counts.clear()
        self._last_expire_ts = None


class TrafficVolumeRule(BaseDetectionRule):
    """Rule 4: Threshold-based high packet or byte volume detection.

    Maintains per-source sliding-window byte totals incrementally, emits a
    finding on threshold crossing (edge-triggered), and re-arms once the
    source's sliding window drops below both ``max_packets`` and ``max_bytes``.

    Note: This is deterministic threshold-based detection, not a trained ML
    anomaly detector.
    """

    def __init__(
        self,
        max_packets: int = 100,
        max_bytes: int = 100_000,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        enabled: bool = True,
        severity: AlertSeverity = AlertSeverity.MEDIUM,
        max_tracked_keys: int = DEFAULT_MAX_TRACKED_KEYS,
        max_events_per_key: int = DEFAULT_MAX_EVENTS_PER_KEY,
        ignore_established_tcp_responder: bool = False,
    ) -> None:
        if not isinstance(ignore_established_tcp_responder, bool):
            raise ValueError("ignore_established_tcp_responder must be a boolean.")
        super().__init__(
            rule_id="RULE_TRAFFIC_VOLUME",
            name="Threshold Traffic Volume Detection",
            severity=severity,
            enabled=enabled,
            window_seconds=window_seconds,
            max_tracked_keys=max_tracked_keys,
            max_events_per_key=max_events_per_key,
        )
        self.max_packets = _validate_positive_int(max_packets, "max_packets")
        self.max_bytes = _validate_positive_int(max_bytes, "max_bytes")
        self.ignore_established_tcp_responder = ignore_established_tcp_responder
        self.excluded_responder_packets: int = 0
        self.excluded_responder_bytes: int = 0
        # src_ip -> deque of (timestamp, length, dst_ip, protocol)
        self._events: dict[str, deque[tuple[float, int, str, str]]] = {}
        self._byte_totals: dict[str, int] = {}
        self._active_above_threshold: dict[str, bool] = {}

    def _sync_evicted_keys(self) -> None:
        """Remove auxiliary state for source keys evicted from ``self._events``."""
        if len(self._byte_totals) > len(self._events):
            for stale_src in list(self._byte_totals.keys()):
                if stale_src not in self._events:
                    self._byte_totals.pop(stale_src, None)
                    self._active_above_threshold.pop(stale_src, None)

    @staticmethod
    def _resolve_direction(
        metadata: dict[str, Any], flow: Optional[FlowRecord]
    ) -> str:
        """Determine reliable flow-role direction without guessing local subnets."""
        if flow is None:
            return "unknown"
        if metadata.get("src_ip") == flow.initiator_ip and (
            flow.initiator_port is None
            or metadata.get("src_port") == flow.initiator_port
        ):
            return "flow_initiator"
        return "flow_responder"

    @staticmethod
    def _is_established_tcp_flow(flow: Optional[FlowRecord]) -> bool:
        """Return True only when FlowTracker observed a complete, non-reset TCP 3-way handshake."""
        if flow is None or flow.protocol != "TCP":
            return False
        return (
            flow.forward_syn_count > 0
            and flow.reverse_syn_count > 0
            and flow.reverse_ack_count > 0
            and flow.forward_ack_count > 0
            and flow.rst_count == 0
            and flow.forward_packets > 0
        )

    def evaluate(
        self,
        metadata: dict[str, Any],
        flow: Optional[FlowRecord],
        timestamp: float,
    ) -> Optional[RuleFinding]:
        src_ip: str = metadata["src_ip"]
        dst_ip: str = metadata["dst_ip"]
        protocol: str = str(metadata.get("protocol") or "OTHER").upper()
        length: int = int(metadata["length"])
        direction = self._resolve_direction(metadata, flow)
        handshake_established = self._is_established_tcp_flow(flow)

        if (
            self.ignore_established_tcp_responder
            and protocol == "TCP"
            and direction == "flow_responder"
            and handshake_established
        ):
            self.excluded_responder_packets += 1
            self.excluded_responder_bytes += length
            return None

        cutoff = timestamp - self.window_seconds

        if src_ip not in self._events:
            self._ensure_key_capacity(self._events, cutoff)
            self._sync_evicted_keys()
            self._events[src_ip] = deque()
            self._byte_totals[src_ip] = 0

        events = self._events[src_ip]
        byte_total = self._byte_totals.get(src_ip, 0)

        window_end = timestamp if not events or timestamp >= events[-1][0] else events[-1][0]
        effective_cutoff = window_end - self.window_seconds

        # Prune expired events first while updating the incremental byte total.
        while events and events[0][0] < effective_cutoff:
            _, expired_len, _, _ = events.popleft()
            byte_total -= expired_len

        if timestamp >= effective_cutoff:
            # Enforce bounded per-source queue capacity before chronological insert.
            if len(events) >= self.max_events_per_key:
                _, evicted_len, _, _ = events.popleft()
                byte_total -= evicted_len

            new_event = (timestamp, length, dst_ip, protocol)
            if not events or timestamp >= events[-1][0]:
                events.append(new_event)
            else:
                temp: list[tuple[float, int, str, str]] = []
                while events and events[-1][0] > timestamp:
                    temp.append(events.pop())
                events.append(new_event)
                while temp:
                    events.append(temp.pop())
            byte_total += length

        if not events:
            self._events.pop(src_ip, None)
            self._byte_totals.pop(src_ip, None)
            self._active_above_threshold.pop(src_ip, None)
            return None

        self._byte_totals[src_ip] = byte_total
        packet_count = len(events)
        packet_triggered = packet_count >= self.max_packets
        byte_triggered = byte_total >= self.max_bytes

        if not (packet_triggered or byte_triggered):
            # Re-arm once the sliding window drops below both thresholds.
            self._active_above_threshold.pop(src_ip, None)
            return None

        if self._active_above_threshold.get(src_ip, False):
            # Already emitted for this continuous above-threshold episode.
            return None

        self._active_above_threshold[src_ip] = True

        if packet_triggered and byte_triggered:
            triggered_by = "packet_and_byte_threshold"
        elif packet_triggered:
            triggered_by = "packet_threshold"
        else:
            triggered_by = "byte_threshold"

        direction_role = (
            "initiator_originated"
            if direction == "flow_initiator"
            else ("responder_reply" if direction == "flow_responder" else "unknown")
        )
        evidence: dict[str, Any] = {
            "triggered_by": triggered_by,
            "direction": direction,
            "direction_role": direction_role,
            "source_scope": _classify_destination_scope(src_ip),
            "flow_handshake_established": handshake_established,
            "excluded_responder_packets": self.excluded_responder_packets,
            "excluded_responder_bytes": self.excluded_responder_bytes,
            "responder_exclusion_reason": (
                "established_tcp_responder"
                if self.ignore_established_tcp_responder
                else None
            ),
            "packet_count": packet_count,
            "byte_count": byte_total,
            "protocols": _bounded_sorted_strings(
                (proto for _, _, _, proto in events),
                MAX_EVIDENCE_SAMPLE_PROTOCOLS,
            ),
            "sample_destination_ips": _bounded_sorted_strings(
                (d_ip for _, _, d_ip, _ in events),
                MAX_EVIDENCE_SAMPLE_IPS,
            ),
            "window_seconds": self.window_seconds,
            "max_packets": self.max_packets,
            "max_bytes": self.max_bytes,
        }
        if flow is not None:
            evidence["flow_initiator_ip"] = flow.initiator_ip
            evidence["flow_responder_ip"] = flow.responder_ip
            evidence["flow_forward_packets"] = flow.forward_packets
            evidence["flow_reverse_packets"] = flow.reverse_packets

        return RuleFinding(
            rule_id=self.rule_id,
            title="High Traffic Volume Threshold Exceeded",
            description=(
                f"Source {src_ip} generated {packet_count} packet(s) and "
                f"{byte_total} byte(s) within {self.window_seconds}s."
            ),
            severity=self.severity,
            source_ip=src_ip,
            destination_ip=None,
            timestamp=timestamp,
            evidence=evidence,
        )

    def reset(self) -> None:
        self._events.clear()
        self._byte_totals.clear()
        self._active_above_threshold.clear()
        self.excluded_responder_packets = 0
        self.excluded_responder_bytes = 0


_RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_IPV6_ULA_NETWORK = ipaddress.IPv6Network("fc00::/7")
_DOCUMENTATION_NETWORKS = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv6Network("2001:db8::/32"),
)


def _classify_destination_scope(dst_ip: Any) -> str:
    """Classify a destination IP into an explicit RFC-based scope label.

    Distinguishes ``multicast``, ``link_local``, ``loopback``, ``unspecified``,
    ``documentation``, ``private`` (IPv4 RFC 1918 / IPv6 ULA), ``reserved``,
    ``external`` (globally routable unicast), and ``unknown``.
    """
    if not isinstance(dst_ip, str) or not dst_ip.strip():
        return "unknown"
    try:
        addr = ipaddress.ip_address(dst_ip.strip())
    except ValueError:
        return "unknown"

    if addr.is_multicast:
        return "multicast"
    if addr.is_link_local:
        return "link_local"
    if addr.is_loopback:
        return "loopback"
    if addr.is_unspecified:
        return "unspecified"
    if any(addr in net for net in _DOCUMENTATION_NETWORKS):
        return "documentation"
    if isinstance(addr, ipaddress.IPv4Address):
        if any(addr in net for net in _RFC1918_NETWORKS):
            return "private"
    elif addr in _IPV6_ULA_NETWORK:
        return "private"
    if addr.is_reserved or not addr.is_global:
        return "reserved"
    return "external"


class BeaconingRule(BaseDetectionRule):
    """Rule 5: Conservative periodic connection beaconing detection.

    Evaluates event timestamps per (source_ip, destination_ip, destination_port,
    protocol) tuple using median interval and MAD-based jitter ratio.

    Event semantics:
    - TCP: requires a SYN-without-ACK packet on a newly seen flow
      (``flow.total_packets == 1`` when flow context is available), so
      retransmitted SYNs on an active flow, SYN+ACK, ACK, FIN, RST, and
      payload packets are ignored.
    - UDP / connectionless protocols: UDP has no transport-level handshake, so
      periodic activity is approximated by tracking forward/initiator datagrams
      separated by at least ``min_interval_seconds`` (coalescing bursts closer
      than ``min_interval_seconds`` into one observation and ignoring
      reverse-direction responses on active bidirectional flows). A UDP
      observation indicates repeated periodic datagrams, not a transport
      connection handshake.
    """

    BENIGN_ICMPV6_NDP_TYPES: frozenset[int] = frozenset({133, 134, 135, 136})

    def __init__(
        self,
        min_observations: int = 6,
        min_interval_seconds: float = 10.0,
        max_interval_seconds: float = 1800.0,
        max_jitter_ratio: float = 0.15,
        max_tracked_keys: int = 5000,
        max_history: int = 20,
        enabled: bool = True,
        severity: AlertSeverity = AlertSeverity.MEDIUM,
        ignore_multicast: bool = True,
        steady_state_cooldown_seconds: float = 0.0,
        ignore_benign_icmpv6_ndp: bool = False,
    ) -> None:
        validated_min_obs = _validate_positive_int(min_observations, "min_observations")
        if validated_min_obs < 3:
            raise ValueError("min_observations must be at least 3.")
        validated_min_iv = _validate_positive_float(
            min_interval_seconds, "min_interval_seconds"
        )
        validated_max_iv = _validate_positive_float(
            max_interval_seconds, "max_interval_seconds"
        )
        if validated_max_iv < validated_min_iv:
            raise ValueError("max_interval_seconds must be >= min_interval_seconds.")
        if (
            isinstance(max_jitter_ratio, bool)
            or not isinstance(max_jitter_ratio, (int, float))
            or not math.isfinite(max_jitter_ratio)
            or max_jitter_ratio < 0
        ):
            raise ValueError("max_jitter_ratio must be a finite non-negative number.")
        if (
            isinstance(steady_state_cooldown_seconds, bool)
            or not isinstance(steady_state_cooldown_seconds, (int, float))
            or not math.isfinite(steady_state_cooldown_seconds)
            or steady_state_cooldown_seconds < 0
            or steady_state_cooldown_seconds > 86_400.0
        ):
            raise ValueError(
                "steady_state_cooldown_seconds must be a finite number between 0.0 and 86400.0."
            )
        validated_max_history = _validate_positive_int(max_history, "max_history")
        if validated_max_history < validated_min_obs:
            raise ValueError("max_history must be >= min_observations.")

        super().__init__(
            rule_id="RULE_BEACONING",
            name="Conservative Periodic Beaconing Detection",
            severity=severity,
            enabled=enabled,
            window_seconds=validated_max_iv * validated_max_history,
            max_tracked_keys=max_tracked_keys,
            max_events_per_key=validated_max_history,
        )
        self.min_observations = validated_min_obs
        self.min_interval_seconds = validated_min_iv
        self.max_interval_seconds = validated_max_iv
        self.max_jitter_ratio = float(max_jitter_ratio)
        self.max_history = validated_max_history
        self.ignore_multicast = bool(ignore_multicast)
        self.steady_state_cooldown_seconds = float(steady_state_cooldown_seconds)
        self.ignore_benign_icmpv6_ndp = bool(ignore_benign_icmpv6_ndp)
        self.excluded_multicast_count: int = 0
        self.excluded_icmpv6_ndp_count: int = 0
        # (src_ip, dst_ip, dst_port, protocol) -> deque of (timestamp,)
        self._events: dict[
            tuple[str, str, int, str], deque[tuple[float,]]
        ] = {}
        # (src_ip, dst_ip, dst_port, protocol) -> (last_alert_ts, median_iv, jitter_ratio)
        self._last_alert_state: dict[
            tuple[str, str, int, str], tuple[float, float, float]
        ] = {}
        self._last_expire_ts: Optional[float] = None

    @staticmethod
    def _extract_tcp_flags(metadata: dict[str, Any]) -> set[str]:
        raw_flags = metadata.get("tcp_flags")
        if isinstance(raw_flags, (set, frozenset, list, tuple)):
            return {str(flag).upper() for flag in raw_flags}
        if isinstance(raw_flags, str) and raw_flags.strip():
            return parse_tcp_flags(raw_flags)
        return set()

    def _is_candidate_event(
        self, metadata: dict[str, Any], flow: Optional[FlowRecord]
    ) -> bool:
        if metadata.get("is_connection_init") is False:
            return False

        protocol = str(metadata.get("protocol") or "OTHER").upper()
        if protocol == "TCP":
            flags = self._extract_tcp_flags(metadata)
            if "SYN" not in flags or "ACK" in flags:
                return False
            if flow is not None:
                return flow.total_packets == 1
            return True

        # UDP / other connectionless protocols: ignore reverse-direction traffic
        # on an active bidirectional flow.
        if flow is not None and flow.total_packets > 1:
            is_forward = (
                metadata.get("src_ip") == flow.initiator_ip
                and metadata.get("src_port") == flow.initiator_port
            )
            if not is_forward:
                return False
        return True

    def _expire_stale_keys(self, timestamp: float) -> None:
        if (
            self._last_expire_ts is not None
            and abs(timestamp - self._last_expire_ts) < 1.0
        ):
            return
        self._last_expire_ts = timestamp
        stale_cutoff = timestamp - (self.max_interval_seconds * 2.0)
        stale_keys = [
            key
            for key, events in self._events.items()
            if not events or events[-1][0] < stale_cutoff
        ]
        for key in stale_keys:
            self._events.pop(key, None)
            self._last_alert_state.pop(key, None)

    def _sync_evicted_keys(self) -> None:
        """Remove auxiliary state for keys evicted from ``self._events``."""
        if len(self._last_alert_state) > len(self._events):
            for stale_key in list(self._last_alert_state.keys()):
                if stale_key not in self._events:
                    self._last_alert_state.pop(stale_key, None)

    def _evaluate_interval_window(
        self, window_intervals: list[float]
    ) -> Optional[tuple[float, float, int]]:
        """Evaluate regularity and trailing consistency for a contiguous interval slice."""
        if any(
            iv < self.min_interval_seconds or iv > self.max_interval_seconds
            for iv in window_intervals
        ):
            return None

        median_interval = float(statistics.median(window_intervals))
        if (
            median_interval < self.min_interval_seconds
            or median_interval > self.max_interval_seconds
        ):
            return None

        mad = float(
            statistics.median(abs(iv - median_interval) for iv in window_intervals)
        )
        jitter_ratio = mad / median_interval
        if jitter_ratio > self.max_jitter_ratio:
            return None

        consistency_tol = max(self.max_jitter_ratio * 2.0, 0.30)
        consistent_count = sum(
            1
            for iv in window_intervals
            if abs(iv - median_interval) / median_interval <= consistency_tol
        )
        if (
            consistent_count / len(window_intervals) < 0.75
            or abs(window_intervals[-1] - median_interval) / median_interval
            > consistency_tol
        ):
            return None

        return median_interval, jitter_ratio, len(window_intervals)

    def evaluate(
        self,
        metadata: dict[str, Any],
        flow: Optional[FlowRecord],
        timestamp: float,
    ) -> Optional[RuleFinding]:
        if not self._is_candidate_event(metadata, flow):
            return None

        src_ip: str = metadata["src_ip"]
        dst_ip: str = metadata["dst_ip"]
        destination_scope = _classify_destination_scope(dst_ip)
        if self.ignore_multicast and destination_scope == "multicast":
            self.excluded_multicast_count += 1
            return None

        protocol: str = str(metadata.get("protocol") or "OTHER").upper()
        raw_icmp_type = metadata.get("icmp_type")
        icmp_type = (
            int(raw_icmp_type)
            if isinstance(raw_icmp_type, int)
            and not isinstance(raw_icmp_type, bool)
            else None
        )
        raw_icmp_code = metadata.get("icmp_code")
        icmp_code = (
            int(raw_icmp_code)
            if isinstance(raw_icmp_code, int)
            and not isinstance(raw_icmp_code, bool)
            else None
        )
        if self.ignore_benign_icmpv6_ndp and protocol == "ICMP" and icmp_type in self.BENIGN_ICMPV6_NDP_TYPES:
            try:
                is_ipv6_dst = isinstance(ipaddress.ip_address(dst_ip), ipaddress.IPv6Address)
            except ValueError:
                is_ipv6_dst = False
            if is_ipv6_dst:
                self.excluded_icmpv6_ndp_count += 1
                return None

        dst_port: int = (
            int(metadata["dst_port"]) if metadata.get("dst_port") is not None else 0
        )
        key = (src_ip, dst_ip, dst_port, protocol)

        self._expire_stale_keys(timestamp)
        cutoff = timestamp - self.window_seconds

        existing_events = self._events.get(key)
        if existing_events is not None and protocol != "TCP":
            # Coalesce closely spaced UDP datagram bursts into one observation.
            if any(
                abs(timestamp - prev_ts) < self.min_interval_seconds
                for (prev_ts,) in existing_events
            ):
                return None

        if key not in self._events:
            self._ensure_key_capacity(self._events, cutoff)
            self._sync_evicted_keys()
            self._events[key] = deque(maxlen=self.max_events_per_key)

        events = self._events[key]
        self._record_event(events, (timestamp,), timestamp)

        if len(events) < self.min_observations:
            return None

        intervals = [
            events[idx][0] - events[idx - 1][0]
            for idx in range(1, len(events))
        ]
        stats = self._evaluate_interval_window(intervals)
        min_intervals = self.min_observations - 1
        if stats is None and len(intervals) > min_intervals:
            # Allow a sustained new regime (>= min_observations - 1 intervals) to
            # trigger even when older history holds a different prior period.
            stats = self._evaluate_interval_window(intervals[-min_intervals:])
        if stats is None:
            return None

        median_interval, jitter_ratio, evaluated_interval_count = stats

        if self.steady_state_cooldown_seconds > 0:
            prev_state = self._last_alert_state.get(key)
            if prev_state is not None:
                prev_ts, prev_median, prev_jitter = prev_state
                elapsed = timestamp - prev_ts
                if 0 <= elapsed < self.steady_state_cooldown_seconds:
                    median_changed = (
                        abs(median_interval - prev_median) / max(prev_median, 1e-9)
                        > 0.25
                    )
                    jitter_changed = abs(jitter_ratio - prev_jitter) > 0.10
                    if not (median_changed or jitter_changed):
                        return None

        self._last_alert_state[key] = (timestamp, median_interval, jitter_ratio)

        evidence: dict[str, Any] = {
            "median_interval_seconds": round(median_interval, 4),
            "interval_count": evaluated_interval_count,
            "jitter_ratio": round(jitter_ratio, 4),
            "destination_ip": dst_ip,
            "destination_port": dst_port,
            "destination_scope": destination_scope,
            "protocol": protocol,
        }
        if protocol == "ICMP" and icmp_type is not None:
            evidence["icmp_type"] = icmp_type
        if protocol == "ICMP" and icmp_code is not None:
            evidence["icmp_code"] = icmp_code

        return RuleFinding(
            rule_id=self.rule_id,
            title="Potential Periodic Beaconing Pattern",
            description=(
                f"Source {src_ip} generated {len(events)} periodic "
                f"{protocol} events to {dst_ip}:{dst_port} with median interval "
                f"{median_interval:.2f}s (jitter ratio {jitter_ratio:.3f})."
            ),
            severity=self.severity,
            source_ip=src_ip,
            destination_ip=dst_ip,
            timestamp=timestamp,
            evidence=evidence,
        )

    def reset(self) -> None:
        self._events.clear()
        self._last_alert_state.clear()
        self.excluded_multicast_count = 0
        self.excluded_icmpv6_ndp_count = 0
        self._last_expire_ts = None
