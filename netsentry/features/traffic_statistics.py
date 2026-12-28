"""Traffic statistics aggregation for NetSentry.

Computes overall packet/byte totals, protocol counts and percentages,
average packet size, flow counts, and bounded time-bucketed traffic volume.
"""

from dataclasses import dataclass
import math
from typing import Any, Optional

DEFAULT_BUCKET_SECONDS = 1.0
DEFAULT_MAX_TIME_BUCKETS = 3600


@dataclass(frozen=True)
class TrafficSummary:
    """Snapshot of aggregate network traffic statistics."""

    total_packets: int
    total_bytes: int
    protocol_counts: dict[str, int]
    protocol_percentages: dict[str, float]
    average_packet_size: float
    active_flow_count: int
    completed_flow_count: int
    volume_over_time: list[dict[str, Any]]


def calculate_protocol_percentages(
    protocol_counts: dict[str, int], total_packets: int
) -> dict[str, float]:
    """Calculate percentage share per protocol, returning 0.0 when total is zero."""
    if total_packets <= 0:
        return {proto: 0.0 for proto in protocol_counts}
    return {
        proto: round((count / total_packets) * 100.0, 2)
        for proto, count in protocol_counts.items()
    }


class TrafficStatisticsCalculator:
    """Incrementally aggregates packet, protocol, and time-bucket statistics."""

    def __init__(
        self,
        bucket_seconds: float = DEFAULT_BUCKET_SECONDS,
        max_buckets: int = DEFAULT_MAX_TIME_BUCKETS,
    ) -> None:
        if (
            isinstance(bucket_seconds, bool)
            or not isinstance(bucket_seconds, (int, float))
            or not math.isfinite(bucket_seconds)
            or bucket_seconds <= 0
        ):
            raise ValueError("bucket_seconds must be a finite positive number.")
        if (
            isinstance(max_buckets, bool)
            or not isinstance(max_buckets, int)
            or max_buckets < 1
        ):
            raise ValueError("max_buckets must be an integer >= 1.")

        self.bucket_seconds = float(bucket_seconds)
        self.max_buckets = max_buckets
        self._total_packets = 0
        self._total_bytes = 0
        self._protocol_counts: dict[str, int] = {}
        self._time_buckets: dict[float, dict[str, int]] = {}

    def record_packet(
        self,
        protocol: str,
        length: int,
        timestamp: Optional[float] = None,
    ) -> None:
        """Record a single validated packet's metadata into running totals."""
        if not isinstance(protocol, str) or not protocol.strip():
            raise ValueError("protocol must be a non-empty string.")
        if isinstance(length, bool) or not isinstance(length, int) or length < 0:
            raise ValueError("length must be a non-negative integer.")

        proto = protocol.strip().upper()
        self._total_packets += 1
        self._total_bytes += length
        self._protocol_counts[proto] = self._protocol_counts.get(proto, 0) + 1

        if (
            timestamp is not None
            and not isinstance(timestamp, bool)
            and isinstance(timestamp, (int, float))
            and math.isfinite(timestamp)
            and timestamp >= 0
        ):
            bucket_start = (
                math.floor(float(timestamp) / self.bucket_seconds)
                * self.bucket_seconds
            )
            bucket = self._time_buckets.get(bucket_start)
            if bucket is None:
                bucket = {"packets": 0, "bytes": 0}
                self._time_buckets[bucket_start] = bucket
                if len(self._time_buckets) > self.max_buckets:
                    oldest_bucket = min(self._time_buckets)
                    del self._time_buckets[oldest_bucket]
            bucket["packets"] += 1
            bucket["bytes"] += length

    def compute_summary(
        self,
        active_flow_count: int = 0,
        completed_flow_count: int = 0,
    ) -> TrafficSummary:
        """Return a ``TrafficSummary`` snapshot of current statistics."""
        avg_size = (
            float(self._total_bytes / self._total_packets)
            if self._total_packets > 0
            else 0.0
        )
        protocol_counts = dict(self._protocol_counts)
        protocol_percentages = calculate_protocol_percentages(
            protocol_counts, self._total_packets
        )
        volume_over_time = [
            {
                "bucket_start": bucket_start,
                "packets": counts["packets"],
                "bytes": counts["bytes"],
            }
            for bucket_start, counts in sorted(self._time_buckets.items())
        ]

        return TrafficSummary(
            total_packets=self._total_packets,
            total_bytes=self._total_bytes,
            protocol_counts=protocol_counts,
            protocol_percentages=protocol_percentages,
            average_packet_size=avg_size,
            active_flow_count=active_flow_count,
            completed_flow_count=completed_flow_count,
            volume_over_time=volume_over_time,
        )
