"""Centralized numerical feature extraction for NetSentry flows.

Defines the canonical feature schema (names, ordering, types, units, and
protocol encoding) shared by traffic analysis, future ML training, and live
prediction. Never accesses raw packet payloads.
"""

from dataclasses import dataclass
from typing import Iterable, Union

from netsentry.features.flow_tracker import FlowRecord

FeatureValue = Union[int, float]

PROTOCOL_ENCODING: dict[str, int] = {
    "OTHER": 0,
    "TCP": 1,
    "UDP": 2,
    "ICMP": 3,
}


@dataclass(frozen=True)
class FeatureDefinition:
    """Documentation metadata for a single numerical flow feature."""

    name: str
    dtype: str
    unit: str
    description: str


FEATURE_SCHEMA: tuple[FeatureDefinition, ...] = (
    FeatureDefinition(
        name="total_packets",
        dtype="int",
        unit="packets",
        description="Total packets observed in both directions of the flow.",
    ),
    FeatureDefinition(
        name="total_bytes",
        dtype="int",
        unit="bytes",
        description="Total packet length in bytes across both directions.",
    ),
    FeatureDefinition(
        name="flow_duration",
        dtype="float",
        unit="seconds",
        description="Elapsed time between first_seen and last_seen (>= 0.0).",
    ),
    FeatureDefinition(
        name="forward_packets",
        dtype="int",
        unit="packets",
        description="Packets sent from flow initiator to responder.",
    ),
    FeatureDefinition(
        name="reverse_packets",
        dtype="int",
        unit="packets",
        description="Packets sent from flow responder to initiator.",
    ),
    FeatureDefinition(
        name="forward_bytes",
        dtype="int",
        unit="bytes",
        description="Bytes sent from flow initiator to responder.",
    ),
    FeatureDefinition(
        name="reverse_bytes",
        dtype="int",
        unit="bytes",
        description="Bytes sent from flow responder to initiator.",
    ),
    FeatureDefinition(
        name="avg_packet_size",
        dtype="float",
        unit="bytes/packet",
        description="Mean packet size (total_bytes / total_packets; 0.0 if empty).",
    ),
    FeatureDefinition(
        name="packets_per_second",
        dtype="float",
        unit="packets/second",
        description="Packet rate (total_packets / flow_duration; 0.0 if duration == 0).",
    ),
    FeatureDefinition(
        name="bytes_per_second",
        dtype="float",
        unit="bytes/second",
        description="Byte throughput (total_bytes / flow_duration; 0.0 if duration == 0).",
    ),
    FeatureDefinition(
        name="protocol_code",
        dtype="int",
        unit="categorical_code",
        description="Encoded protocol (OTHER=0, TCP=1, UDP=2, ICMP=3).",
    ),
)

FEATURE_NAMES: tuple[str, ...] = tuple(item.name for item in FEATURE_SCHEMA)


def encode_protocol(protocol: str) -> int:
    """Convert a protocol name into its deterministic integer code."""
    if not isinstance(protocol, str):
        return PROTOCOL_ENCODING["OTHER"]
    return PROTOCOL_ENCODING.get(protocol.strip().upper(), PROTOCOL_ENCODING["OTHER"])


def get_feature_schema() -> tuple[dict[str, str], ...]:
    """Return the centralized feature schema as a tuple of dictionaries."""
    return tuple(
        {
            "name": item.name,
            "dtype": item.dtype,
            "unit": item.unit,
            "description": item.description,
        }
        for item in FEATURE_SCHEMA
    )


def _build_flow_feature_dict(
    flow: FlowRecord,
    *,
    total_bytes: int,
    forward_bytes: int,
    reverse_bytes: int,
) -> dict[str, FeatureValue]:
    """Build a canonical 11-feature dictionary from validated byte counters."""
    total_packets = int(flow.total_packets)
    duration = float(flow.duration)

    avg_packet_size = float(total_bytes / total_packets) if total_packets > 0 else 0.0
    if duration > 0.0:
        packets_per_second = float(total_packets / duration)
        bytes_per_second = float(total_bytes / duration)
    else:
        packets_per_second = 0.0
        bytes_per_second = 0.0

    return {
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "flow_duration": duration,
        "forward_packets": int(flow.forward_packets),
        "reverse_packets": int(flow.reverse_packets),
        "forward_bytes": forward_bytes,
        "reverse_bytes": reverse_bytes,
        "avg_packet_size": avg_packet_size,
        "packets_per_second": packets_per_second,
        "bytes_per_second": bytes_per_second,
        "protocol_code": encode_protocol(flow.protocol),
    }


def extract_flow_features(flow: FlowRecord) -> dict[str, FeatureValue]:
    """Extract deterministic numerical features from a ``FlowRecord``.

    Uses link-layer (``total_bytes``) counters for flow storage and dashboard
    statistics. Safely handles zero-duration flows and zero-packet counts
    without raising division-by-zero errors.
    """
    if not isinstance(flow, FlowRecord):
        raise TypeError("flow must be a FlowRecord instance.")

    return _build_flow_feature_dict(
        flow,
        total_bytes=int(flow.total_bytes),
        forward_bytes=int(flow.forward_bytes),
        reverse_bytes=int(flow.reverse_bytes),
    )


def extract_ml_flow_features(flow: FlowRecord) -> dict[str, FeatureValue]:
    """Extract canonical 11 ML features using network-layer IP byte counters.

    Never falls back to link-layer frame bytes when ``ip_bytes_complete`` is
    False or IP byte counters are invalid.
    """
    if not isinstance(flow, FlowRecord):
        raise TypeError("flow must be a FlowRecord instance.")
    if not bool(getattr(flow, "ip_bytes_complete", False)):
        raise ValueError(
            "Network-layer byte accounting is incomplete or unavailable for this flow."
        )

    for attr_name in ("total_ip_bytes", "forward_ip_bytes", "reverse_ip_bytes"):
        val = getattr(flow, attr_name, None)
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise ValueError(
                f"Invalid network-layer counter '{attr_name}': {val!r}."
            )

    return _build_flow_feature_dict(
        flow,
        total_bytes=int(flow.total_ip_bytes),
        forward_bytes=int(flow.forward_ip_bytes),
        reverse_bytes=int(flow.reverse_ip_bytes),
    )


def extract_feature_vector(flow: FlowRecord) -> list[FeatureValue]:
    """Return flow features as an ordered list matching ``FEATURE_NAMES``."""
    features = extract_flow_features(flow)
    return [features[name] for name in FEATURE_NAMES]


def extract_batch_features(
    flows: Iterable[FlowRecord],
) -> list[dict[str, FeatureValue]]:
    """Extract feature dictionaries for an iterable of ``FlowRecord`` objects."""
    return [extract_flow_features(flow) for flow in flows]
