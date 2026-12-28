"""Bounded informational packet-size variability context for periodic traffic.

Provides non-decision contextual metadata (``periodic_size_context``) for
``RULE_BEACONING`` alerts using only existing ``FlowRecord`` metadata.
Never alters detection thresholds, rule decisions, severity, or suppression.
"""

from __future__ import annotations

from collections import OrderedDict, deque
import math
import statistics
import threading
from typing import Any, Iterable, Optional

from netsentry.features.flow_tracker import FlowRecord

DEFAULT_MAX_PERIODIC_KEYS = 2_000
DEFAULT_MAX_PERIODIC_HISTORY = 20
DEFAULT_PERIODIC_TTL_SECONDS = 3_600.0
DEFAULT_MIN_PERIODIC_SAMPLES = 5

_UNAVAILABLE_NOTE = (
    "Contextual metadata only; does not determine benign or malicious intent "
    "and does not alter detection."
)
_AVAILABLE_NOTE = (
    "Contextual metadata only; packet-size variability alone cannot establish "
    "whether periodic traffic is benign or malicious."
)


def _flow_size_bytes(flow: FlowRecord) -> Optional[int]:
    raw = flow.total_ip_bytes if flow.ip_bytes_complete else flow.total_bytes
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    val = float(raw)
    if not math.isfinite(val) or val < 0.0:
        return None
    return int(val)


def _classify_variability_band(normalized_mad: float) -> str:
    if normalized_mad <= 0.05:
        return "fixed_or_near_zero"
    if normalized_mad < 0.25:
        return "moderate"
    return "variable"


class PeriodicSizeContextTracker:
    """Bounded LRU/TTL tracker of recent flow byte sizes per periodic 4-tuple."""

    def __init__(
        self,
        *,
        max_keys: int = DEFAULT_MAX_PERIODIC_KEYS,
        max_history: int = DEFAULT_MAX_PERIODIC_HISTORY,
        ttl_seconds: float = DEFAULT_PERIODIC_TTL_SECONDS,
        min_samples: int = DEFAULT_MIN_PERIODIC_SAMPLES,
    ) -> None:
        if isinstance(max_keys, bool) or not isinstance(max_keys, int) or max_keys < 1:
            raise ValueError("max_keys must be an integer >= 1.")
        if (
            isinstance(max_history, bool)
            or not isinstance(max_history, int)
            or max_history < 1
        ):
            raise ValueError("max_history must be an integer >= 1.")
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, (int, float))
            or not math.isfinite(float(ttl_seconds))
            or float(ttl_seconds) <= 0.0
        ):
            raise ValueError("ttl_seconds must be a finite number > 0.")
        if (
            isinstance(min_samples, bool)
            or not isinstance(min_samples, int)
            or min_samples < 2
            or min_samples > max_history
        ):
            raise ValueError("min_samples must be an integer in [2, max_history].")

        self.max_keys = max_keys
        self.max_history = max_history
        self.ttl_seconds = float(ttl_seconds)
        self.min_samples = min_samples

        self._lock = threading.RLock()
        # (src_ip, dst_ip, dst_port, protocol) -> deque[(first_seen, initiator_port, size_bytes, total_packets)]
        self._history: OrderedDict[
            tuple[str, str, int, str],
            deque[tuple[float, Optional[int], int, int]],
        ] = OrderedDict()
        self._last_prune_ts: Optional[float] = None

    def _prune_stale_unlocked(self, current_time: float) -> None:
        if (
            self._last_prune_ts is not None
            and abs(current_time - self._last_prune_ts) < 1.0
        ):
            return
        self._last_prune_ts = current_time
        cutoff = current_time - self.ttl_seconds
        stale_keys: list[tuple[str, str, int, str]] = []
        for key, entries in self._history.items():
            fresh = [entry for entry in entries if entry[0] >= cutoff]
            if not fresh:
                stale_keys.append(key)
            elif len(fresh) != len(entries):
                self._history[key] = deque(fresh, maxlen=self.max_history)
        for key in stale_keys:
            self._history.pop(key, None)

    def record_completed_flow(self, flow: FlowRecord) -> None:
        """Record a completed flow's size metadata into the bounded history."""
        if (
            not flow.initiator_ip
            or not flow.responder_ip
            or flow.responder_port is None
            or not flow.protocol
        ):
            return
        if not math.isfinite(flow.first_seen) or not math.isfinite(flow.last_seen):
            return
        size_bytes = _flow_size_bytes(flow)
        if size_bytes is None:
            return
        key = (
            str(flow.initiator_ip),
            str(flow.responder_ip),
            int(flow.responder_port),
            str(flow.protocol).upper(),
        )
        init_port = (
            int(flow.initiator_port)
            if flow.initiator_port is not None
            and not isinstance(flow.initiator_port, bool)
            else None
        )
        new_entry = (
            float(flow.first_seen),
            init_port,
            size_bytes,
            int(flow.total_packets),
        )
        flow_sig = (init_port, round(float(flow.first_seen), 6))
        with self._lock:
            self._prune_stale_unlocked(float(flow.last_seen))
            if key in self._history:
                self._history.move_to_end(key)
                hist = self._history[key]
                for idx, existing in enumerate(hist):
                    if (existing[1], round(existing[0], 6)) == flow_sig:
                        hist[idx] = new_entry
                        return
            else:
                while len(self._history) >= self.max_keys:
                    self._history.popitem(last=False)
                self._history[key] = deque(maxlen=self.max_history)
            self._history[key].append(new_entry)

    def build_context(
        self,
        *,
        source_ip: Optional[str],
        destination_ip: Optional[str],
        destination_port: Optional[int],
        protocol: Optional[str],
        current_time: Optional[float] = None,
        active_flows: Iterable[FlowRecord] = (),
    ) -> dict[str, Any]:
        """Compute bounded ``periodic_size_context`` without altering detection."""
        if (
            not source_ip
            or not destination_ip
            or destination_port is None
            or isinstance(destination_port, bool)
            or not protocol
        ):
            return {
                "status": "unavailable",
                "reason": "missing_grouping_key",
                "sample_count": 0,
                "min_samples": self.min_samples,
                "median_bytes": None,
                "mad_bytes": None,
                "normalized_mad": None,
                "contextual_only": True,
                "note": _UNAVAILABLE_NOTE,
            }

        norm_proto = str(protocol).strip().upper()
        key = (str(source_ip), str(destination_ip), int(destination_port), norm_proto)

        samples: list[int] = []
        seen_sigs: set[tuple[Optional[int], float]] = set()
        cutoff = (
            float(current_time) - self.ttl_seconds
            if current_time is not None and math.isfinite(float(current_time))
            else None
        )
        with self._lock:
            if current_time is not None and math.isfinite(float(current_time)):
                self._prune_stale_unlocked(float(current_time))
            hist = self._history.get(key)
            if hist:
                for entry in hist:
                    if cutoff is not None and entry[0] < cutoff:
                        continue
                    samples.append(entry[2])
                    seen_sigs.add((entry[1], round(entry[0], 6)))

        for flow in active_flows:
            if (
                str(flow.initiator_ip) == key[0]
                and str(flow.responder_ip) == key[1]
                and flow.responder_port is not None
                and int(flow.responder_port) == key[2]
                and str(flow.protocol).upper() == key[3]
            ):
                if norm_proto == "TCP" and int(flow.total_packets) <= 1:
                    continue
                if not math.isfinite(flow.first_seen):
                    continue
                if cutoff is not None and float(flow.first_seen) < cutoff:
                    continue
                init_port = (
                    int(flow.initiator_port)
                    if flow.initiator_port is not None
                    and not isinstance(flow.initiator_port, bool)
                    else None
                )
                sig = (init_port, round(float(flow.first_seen), 6))
                if sig in seen_sigs:
                    continue
                sz = _flow_size_bytes(flow)
                if sz is not None:
                    seen_sigs.add(sig)
                    samples.append(sz)

        if len(samples) > self.max_history:
            samples = samples[-self.max_history :]

        n = len(samples)
        if n < self.min_samples:
            return {
                "status": "unavailable",
                "reason": "insufficient_samples",
                "sample_count": n,
                "min_samples": self.min_samples,
                "median_bytes": None,
                "mad_bytes": None,
                "normalized_mad": None,
                "contextual_only": True,
                "note": _UNAVAILABLE_NOTE,
            }

        median_b = float(statistics.median(samples))
        if median_b <= 0.0:
            return {
                "status": "unavailable",
                "reason": "zero_median_size",
                "sample_count": n,
                "min_samples": self.min_samples,
                "median_bytes": 0.0,
                "mad_bytes": None,
                "normalized_mad": None,
                "contextual_only": True,
                "note": _UNAVAILABLE_NOTE,
            }

        mad_b = float(statistics.median(abs(s - median_b) for s in samples))
        norm_mad = mad_b / median_b
        return {
            "status": "available",
            "sample_count": n,
            "min_samples": self.min_samples,
            "median_bytes": round(median_b, 2),
            "mad_bytes": round(mad_b, 2),
            "normalized_mad": round(norm_mad, 4),
            "variability_band": _classify_variability_band(norm_mad),
            "contextual_only": True,
            "note": _AVAILABLE_NOTE,
        }

    def reset(self) -> None:
        """Clear all tracked periodic flow-size history."""
        with self._lock:
            self._history.clear()
            self._last_prune_ts = None
