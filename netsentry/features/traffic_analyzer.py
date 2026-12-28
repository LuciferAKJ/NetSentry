"""High-level network traffic analyzer for NetSentry.

Integrates flow tracking, numerical feature extraction, and traffic
statistics into a single modular interface decoupled from capture and UI.
Retains only lightweight metadata summaries—never raw packet objects.
"""

from collections import deque
from dataclasses import asdict
import math
import time
from typing import Any, Iterable, Optional

from netsentry.features.feature_extractor import (
    FeatureValue,
    extract_batch_features,
)
from netsentry.features.flow_tracker import (
    DEFAULT_IDLE_TIMEOUT_SECONDS,
    FlowRecord,
    FlowTracker,
    parse_metadata_timestamp,
)
from netsentry.features.traffic_statistics import (
    TrafficStatisticsCalculator,
    TrafficSummary,
    calculate_protocol_percentages,
)

DEFAULT_MAX_WINDOW_EVENTS = 50_000


class TrafficAnalyzer:
    """Coordinates flow tracking, feature extraction, and traffic statistics."""

    def __init__(
        self,
        idle_timeout: float = DEFAULT_IDLE_TIMEOUT_SECONDS,
        max_active_flows: int = 10_000,
        max_completed_flows: int = 10_000,
        bucket_seconds: float = 1.0,
        max_window_events: int = DEFAULT_MAX_WINDOW_EVENTS,
    ) -> None:
        if (
            isinstance(max_window_events, bool)
            or not isinstance(max_window_events, int)
            or max_window_events < 1
        ):
            raise ValueError("max_window_events must be an integer >= 1.")

        self.flow_tracker = FlowTracker(
            idle_timeout=idle_timeout,
            max_active_flows=max_active_flows,
            max_completed_flows=max_completed_flows,
        )
        self.statistics = TrafficStatisticsCalculator(
            bucket_seconds=bucket_seconds
        )
        # Stores only (timestamp, protocol, length) tuples for windowed queries
        self._window_events: deque[tuple[float, str, int]] = deque(
            maxlen=max_window_events
        )

    def process_packet(
        self, metadata: Any, current_time: Optional[float] = None
    ) -> Optional[FlowRecord]:
        """Process a single packet metadata dictionary.

        Resolves the packet timestamp once and reuses it across flow tracking,
        traffic statistics, and window event recording. Invalid metadata is
        rejected safely and returns ``None``.
        """
        if not isinstance(metadata, dict):
            return None

        resolved_ts = parse_metadata_timestamp(
            metadata.get("timestamp"), fallback_time=current_time
        )
        if resolved_ts is None:
            return None

        normalized_metadata = {**metadata, "timestamp": resolved_ts}
        flow = self.flow_tracker.process_packet(
            normalized_metadata, current_time=current_time
        )
        if flow is None:
            return None

        length = int(metadata["length"])
        protocol = flow.protocol

        self.statistics.record_packet(
            protocol=protocol, length=length, timestamp=resolved_ts
        )
        self._window_events.append((resolved_ts, protocol, length))

        return flow

    def process_packets(
        self,
        metadata_records: Iterable[Any],
        current_time: Optional[float] = None,
    ) -> list[FlowRecord]:
        """Process multiple packet metadata records and return updated flows."""
        updated_flows: list[FlowRecord] = []
        for record in metadata_records:
            flow = self.process_packet(record, current_time=current_time)
            if flow is not None:
                updated_flows.append(flow)
        return updated_flows

    def expire_idle_flows(
        self, current_time: Optional[float] = None
    ) -> list[FlowRecord]:
        """Expire idle flows using the underlying ``FlowTracker``."""
        return self.flow_tracker.expire_idle_flows(current_time=current_time)

    def get_active_flow_features(self) -> list[dict[str, FeatureValue]]:
        """Extract numerical features for all currently active flows."""
        return extract_batch_features(self.flow_tracker.get_active_flows())

    def get_completed_flow_features(
        self, clear: bool = False
    ) -> list[dict[str, FeatureValue]]:
        """Extract numerical features for completed flows."""
        return extract_batch_features(
            self.flow_tracker.get_completed_flows(clear=clear)
        )

    def get_window_statistics(
        self,
        window_seconds: float,
        current_time: Optional[float] = None,
    ) -> dict[str, Any]:
        """Compute packet, byte, and protocol statistics within a time window."""
        if (
            isinstance(window_seconds, bool)
            or not isinstance(window_seconds, (int, float))
            or not math.isfinite(window_seconds)
            or window_seconds <= 0
        ):
            raise ValueError("window_seconds must be a finite positive number.")

        ref_time = current_time if current_time is not None else time.time()
        cutoff = ref_time - float(window_seconds)

        total_packets = 0
        total_bytes = 0
        protocol_counts: dict[str, int] = {}

        for event_time, protocol, length in self._window_events:
            if cutoff <= event_time <= ref_time:
                total_packets += 1
                total_bytes += length
                protocol_counts[protocol] = (
                    protocol_counts.get(protocol, 0) + 1
                )

        avg_size = (
            float(total_bytes / total_packets) if total_packets > 0 else 0.0
        )
        return {
            "window_seconds": float(window_seconds),
            "total_packets": total_packets,
            "total_bytes": total_bytes,
            "protocol_counts": protocol_counts,
            "protocol_percentages": calculate_protocol_percentages(
                protocol_counts, total_packets
            ),
            "average_packet_size": avg_size,
        }

    def get_summary(
        self,
        window_seconds: Optional[float] = None,
        current_time: Optional[float] = None,
    ) -> dict[str, Any]:
        """Return overall traffic summary and optional time-window summary."""
        summary: TrafficSummary = self.statistics.compute_summary(
            active_flow_count=self.flow_tracker.active_flow_count,
            completed_flow_count=self.flow_tracker.completed_flow_count,
        )
        result = asdict(summary)
        if window_seconds is not None:
            result["window"] = self.get_window_statistics(
                window_seconds=window_seconds, current_time=current_time
            )
        return result
