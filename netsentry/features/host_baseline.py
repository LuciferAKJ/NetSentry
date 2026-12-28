"""Lightweight bounded per-source-host behavioral baseline tracking.

Tracks rolling metadata-only traffic statistics per source IP address
without persisting state or auto-suppressing alerts.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass
import math
import threading
from typing import Any, Optional

DEFAULT_MAX_HOSTS = 4096
DEFAULT_WINDOW_SECONDS = 300.0
DEFAULT_HOST_TTL_SECONDS = 3600.0
DEFAULT_MIN_OBSERVATIONS = 20
DEFAULT_MAX_DESTINATIONS_PER_HOST = 512
DEFAULT_BUCKET_SECONDS = 5.0
DEFAULT_STAGING_WINDOW_SECONDS = 10.0


@dataclass(frozen=True)
class HostBaselineSnapshot:
    """Point-in-time behavioral baseline summary for a single source host."""

    source_ip: str
    observation_count: int
    connection_count: int
    mature: bool
    packet_rate_per_sec: float
    byte_rate_per_sec: float
    connection_rate_per_sec: float
    unique_destinations: int
    protocol_distribution: dict[str, float]
    window_seconds: float
    first_seen: float
    last_seen: float

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the host baseline."""
        return {
            "source_ip": self.source_ip,
            "observation_count": self.observation_count,
            "connection_count": self.connection_count,
            "mature": self.mature,
            "packet_rate_per_sec": round(self.packet_rate_per_sec, 4),
            "byte_rate_per_sec": round(self.byte_rate_per_sec, 4),
            "connection_rate_per_sec": round(self.connection_rate_per_sec, 4),
            "unique_destinations": self.unique_destinations,
            "protocol_distribution": dict(self.protocol_distribution),
            "window_seconds": self.window_seconds,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }


@dataclass
class _BucketEntry:
    """Aggregated traffic counts for a single fixed-width time bucket."""

    bucket_index: int
    packets: int = 0
    bytes_total: int = 0
    connections: int = 0


class _HostState:
    """Mutable bounded per-host rolling state."""

    def __init__(self, first_seen: float) -> None:
        self.first_seen: float = first_seen
        self.last_seen: float = first_seen
        self.total_observations: int = 0
        self.total_connections: int = 0
        self.buckets: deque[_BucketEntry] = deque()
        self.protocol_counts: dict[str, int] = {}
        # Maps destination_ip -> last_seen timestamp (bounded LRU)
        self.destinations: OrderedDict[str, float] = OrderedDict()

    def record(
        self,
        *,
        timestamp: float,
        byte_count: int,
        protocol: str,
        destination_ip: Optional[str],
        is_connection_init: bool,
        bucket_seconds: float,
        window_seconds: float,
        max_destinations: int,
    ) -> None:
        if timestamp < self.first_seen:
            self.first_seen = timestamp
        if timestamp > self.last_seen:
            self.last_seen = timestamp

        self.total_observations += 1
        if is_connection_init:
            self.total_connections += 1

        proto_key = str(protocol or "UNKNOWN").upper()
        self.protocol_counts[proto_key] = self.protocol_counts.get(proto_key, 0) + 1

        if destination_ip:
            dest_key = str(destination_ip)
            prev_ts = self.destinations.get(dest_key)
            if prev_ts is None or timestamp >= prev_ts:
                self.destinations[dest_key] = timestamp
            self.destinations.move_to_end(dest_key)
            while len(self.destinations) > max_destinations:
                self.destinations.popitem(last=False)

        bucket_idx = int(timestamp // bucket_seconds)
        self._insert_bucket(
            bucket_idx=bucket_idx,
            byte_count=max(0, int(byte_count)),
            is_connection_init=is_connection_init,
        )
        self.prune(current_time=self.last_seen, bucket_seconds=bucket_seconds, window_seconds=window_seconds)

    def _insert_bucket(
        self,
        *,
        bucket_idx: int,
        byte_count: int,
        is_connection_init: bool,
    ) -> None:
        conn_inc = 1 if is_connection_init else 0
        if not self.buckets or bucket_idx > self.buckets[-1].bucket_index:
            self.buckets.append(
                _BucketEntry(
                    bucket_index=bucket_idx,
                    packets=1,
                    bytes_total=byte_count,
                    connections=conn_inc,
                )
            )
            return

        if bucket_idx == self.buckets[-1].bucket_index:
            entry = self.buckets[-1]
            entry.packets += 1
            entry.bytes_total += byte_count
            entry.connections += conn_inc
            return

        # Out-of-order timestamp: insert in sorted bucket_index order
        for idx, existing in enumerate(self.buckets):
            if existing.bucket_index == bucket_idx:
                existing.packets += 1
                existing.bytes_total += byte_count
                existing.connections += conn_inc
                return
            if existing.bucket_index > bucket_idx:
                self.buckets.insert(
                    idx,
                    _BucketEntry(
                        bucket_index=bucket_idx,
                        packets=1,
                        bytes_total=byte_count,
                        connections=conn_inc,
                    ),
                )
                return

    def prune(
        self,
        *,
        current_time: float,
        bucket_seconds: float,
        window_seconds: float,
    ) -> None:
        min_bucket_idx = int((current_time - window_seconds) // bucket_seconds)
        while self.buckets and self.buckets[0].bucket_index < min_bucket_idx:
            self.buckets.popleft()

        cutoff = current_time - window_seconds
        while self.destinations:
            oldest_dest, oldest_ts = next(iter(self.destinations.items()))
            if oldest_ts < cutoff:
                self.destinations.pop(oldest_dest)
            else:
                break


class HostBaselineTracker:
    """Bounded in-memory per-source-host behavioral baseline tracker."""

    def __init__(
        self,
        *,
        max_hosts: int = DEFAULT_MAX_HOSTS,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        host_ttl_seconds: float = DEFAULT_HOST_TTL_SECONDS,
        min_observations: int = DEFAULT_MIN_OBSERVATIONS,
        max_destinations_per_host: int = DEFAULT_MAX_DESTINATIONS_PER_HOST,
        bucket_seconds: float = DEFAULT_BUCKET_SECONDS,
        staging_window_seconds: float = DEFAULT_STAGING_WINDOW_SECONDS,
        quarantine_duration_seconds: Optional[float] = None,
    ) -> None:
        if max_hosts <= 0:
            raise ValueError("max_hosts must be positive")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        if host_ttl_seconds <= 0:
            raise ValueError("host_ttl_seconds must be positive")
        if min_observations <= 0:
            raise ValueError("min_observations must be positive")
        if max_destinations_per_host <= 0:
            raise ValueError("max_destinations_per_host must be positive")
        if bucket_seconds <= 0:
            raise ValueError("bucket_seconds must be positive")
        if (
            isinstance(staging_window_seconds, bool)
            or not isinstance(staging_window_seconds, (int, float))
            or not math.isfinite(staging_window_seconds)
            or staging_window_seconds < 0
        ):
            raise ValueError("staging_window_seconds must be non-negative")
        effective_quarantine = (
            float(window_seconds)
            if quarantine_duration_seconds is None
            else float(quarantine_duration_seconds)
        )
        if not math.isfinite(effective_quarantine) or effective_quarantine <= 0:
            raise ValueError("quarantine_duration_seconds must be positive")

        self.max_hosts = int(max_hosts)
        self.window_seconds = float(window_seconds)
        self.host_ttl_seconds = float(host_ttl_seconds)
        self.min_observations = int(min_observations)
        self.max_destinations_per_host = int(max_destinations_per_host)
        self.bucket_seconds = float(bucket_seconds)
        self.staging_window_seconds = float(staging_window_seconds)
        self.quarantine_duration_seconds = effective_quarantine

        self._lock = threading.RLock()
        self._hosts: OrderedDict[str, _HostState] = OrderedDict()
        self._pending_hosts: OrderedDict[str, _HostState] = OrderedDict()
        self._quarantined_until: OrderedDict[str, float] = OrderedDict()
        self._evicted_hosts: int = 0
        self._expired_hosts: int = 0
        self._quarantine_events: int = 0
        self._discarded_pending_observations: int = 0
        self._last_expire_ts: Optional[float] = None

    def _is_quarantined_unlocked(self, src: str, ref_time: float) -> bool:
        until = self._quarantined_until.get(src)
        if until is None:
            return False
        if ref_time >= until:
            self._quarantined_until.pop(src, None)
            return False
        return True

    def is_quarantined(
        self, source_ip: str, *, current_time: float
    ) -> bool:
        """Return True if ``source_ip`` is currently quarantined at ``current_time``."""
        if not source_ip:
            return False
        with self._lock:
            return self._is_quarantined_unlocked(str(source_ip), float(current_time))

    def quarantine_host(
        self,
        source_ip: str,
        *,
        current_time: float,
        duration_seconds: Optional[float] = None,
    ) -> None:
        """Quarantine ``source_ip`` learning and discard its unpromoted pending state."""
        if not source_ip:
            return
        src = str(source_ip)
        ref_time = float(current_time)
        duration = (
            self.quarantine_duration_seconds
            if duration_seconds is None
            else max(0.0, float(duration_seconds))
        )
        new_until = ref_time + duration
        with self._lock:
            pending = self._pending_hosts.pop(src, None)
            if pending is not None:
                self._discarded_pending_observations += pending.total_observations
            existing = self._quarantined_until.get(src)
            if existing is None:
                while len(self._quarantined_until) >= self.max_hosts:
                    self._quarantined_until.popitem(last=False)
                self._quarantined_until[src] = new_until
            else:
                self._quarantined_until[src] = max(existing, new_until)
                self._quarantined_until.move_to_end(src)
            self._quarantine_events += 1

    def _merge_pending_into_trusted(self, src: str, pending: _HostState) -> None:
        state = self._hosts.get(src)
        if state is None:
            while len(self._hosts) >= self.max_hosts:
                evicted_ip, _ = self._hosts.popitem(last=False)
                self._pending_hosts.pop(evicted_ip, None)
                self._quarantined_until.pop(evicted_ip, None)
                self._evicted_hosts += 1
            self._hosts[src] = pending
            return

        self._hosts.move_to_end(src)
        state.first_seen = min(state.first_seen, pending.first_seen)
        state.last_seen = max(state.last_seen, pending.last_seen)
        state.total_observations += pending.total_observations
        state.total_connections += pending.total_connections
        for proto, cnt in pending.protocol_counts.items():
            state.protocol_counts[proto] = state.protocol_counts.get(proto, 0) + cnt
        for dest, dest_ts in pending.destinations.items():
            prev_ts = state.destinations.get(dest)
            if prev_ts is None or dest_ts >= prev_ts:
                state.destinations[dest] = dest_ts
            state.destinations.move_to_end(dest)
        while len(state.destinations) > self.max_destinations_per_host:
            state.destinations.popitem(last=False)
        for p_bucket in pending.buckets:
            matched = False
            for idx, existing in enumerate(state.buckets):
                if existing.bucket_index == p_bucket.bucket_index:
                    existing.packets += p_bucket.packets
                    existing.bytes_total += p_bucket.bytes_total
                    existing.connections += p_bucket.connections
                    matched = True
                    break
                if existing.bucket_index > p_bucket.bucket_index:
                    state.buckets.insert(
                        idx,
                        _BucketEntry(
                            bucket_index=p_bucket.bucket_index,
                            packets=p_bucket.packets,
                            bytes_total=p_bucket.bytes_total,
                            connections=p_bucket.connections,
                        ),
                    )
                    matched = True
                    break
            if not matched:
                state.buckets.append(
                    _BucketEntry(
                        bucket_index=p_bucket.bucket_index,
                        packets=p_bucket.packets,
                        bytes_total=p_bucket.bytes_total,
                        connections=p_bucket.connections,
                    )
                )
        state.prune(
            current_time=state.last_seen,
            bucket_seconds=self.bucket_seconds,
            window_seconds=self.window_seconds,
        )

    def stage_packet(
        self,
        *,
        source_ip: str,
        timestamp: float,
        byte_count: int = 0,
        protocol: str = "UNKNOWN",
        destination_ip: Optional[str] = None,
        is_connection_init: bool = False,
        current_time: Optional[float] = None,
    ) -> bool:
        """Stage a clean observation and promote only after ``staging_window_seconds``."""
        if not source_ip:
            return False
        src = str(source_ip)
        ts = float(timestamp)
        ref_time = float(current_time) if current_time is not None else ts

        with self._lock:
            if (
                self._last_expire_ts is None
                or abs(ref_time - self._last_expire_ts) >= 1.0
            ):
                self._last_expire_ts = ref_time
                self._expire_stale_hosts(ref_time)

            if self._is_quarantined_unlocked(src, ref_time):
                dropped = self._pending_hosts.pop(src, None)
                if dropped is not None:
                    self._discarded_pending_observations += dropped.total_observations
                return False

            pending = self._pending_hosts.get(src)
            if pending is not None and (ref_time - pending.last_seen) > self.window_seconds:
                self._discarded_pending_observations += pending.total_observations
                self._pending_hosts.pop(src, None)
                pending = None

            if pending is None:
                while len(self._pending_hosts) >= self.max_hosts:
                    self._pending_hosts.popitem(last=False)
                pending = _HostState(first_seen=ts)
                self._pending_hosts[src] = pending
            else:
                self._pending_hosts.move_to_end(src)

            pending.record(
                timestamp=ts,
                byte_count=byte_count,
                protocol=protocol,
                destination_ip=destination_ip,
                is_connection_init=is_connection_init,
                bucket_seconds=self.bucket_seconds,
                window_seconds=self.window_seconds,
                max_destinations=self.max_destinations_per_host,
            )

            if (pending.last_seen - pending.first_seen) >= self.staging_window_seconds:
                self._pending_hosts.pop(src, None)
                self._merge_pending_into_trusted(src, pending)
            return True

    def pending_observation_count(self, source_ip: str) -> int:
        """Return currently staged (unpromoted) observation count for ``source_ip``."""
        with self._lock:
            pending = self._pending_hosts.get(str(source_ip))
            return pending.total_observations if pending is not None else 0

    def record_packet(
        self,
        *,
        source_ip: str,
        timestamp: float,
        byte_count: int = 0,
        protocol: str = "UNKNOWN",
        destination_ip: Optional[str] = None,
        is_connection_init: bool = False,
        current_time: Optional[float] = None,
    ) -> None:
        """Record a non-alerting packet metadata observation for a source host."""
        if not source_ip:
            return

        src = str(source_ip)
        ts = float(timestamp)
        ref_time = float(current_time) if current_time is not None else ts

        with self._lock:
            if (
                self._last_expire_ts is None
                or abs(ref_time - self._last_expire_ts) >= 1.0
            ):
                self._last_expire_ts = ref_time
                self._expire_stale_hosts(ref_time)

            if self._is_quarantined_unlocked(src, ref_time):
                return

            state = self._hosts.get(src)
            if state is None:
                while len(self._hosts) >= self.max_hosts:
                    evicted_ip, _ = self._hosts.popitem(last=False)
                    self._pending_hosts.pop(evicted_ip, None)
                    self._quarantined_until.pop(evicted_ip, None)
                    self._evicted_hosts += 1
                state = _HostState(first_seen=ts)
                self._hosts[src] = state
            else:
                self._hosts.move_to_end(src)

            state.record(
                timestamp=ts,
                byte_count=byte_count,
                protocol=protocol,
                destination_ip=destination_ip,
                is_connection_init=is_connection_init,
                bucket_seconds=self.bucket_seconds,
                window_seconds=self.window_seconds,
                max_destinations=self.max_destinations_per_host,
            )

    def get_snapshot(
        self,
        source_ip: str,
        *,
        current_time: Optional[float] = None,
    ) -> Optional[HostBaselineSnapshot]:
        """Return the current behavioral baseline snapshot for `source_ip`, if tracked."""
        src = str(source_ip)
        with self._lock:
            state = self._hosts.get(src)
            if state is None:
                return None

            ref_time = float(current_time) if current_time is not None else state.last_seen
            if ref_time - state.last_seen > self.host_ttl_seconds:
                return None

            state.prune(
                current_time=ref_time,
                bucket_seconds=self.bucket_seconds,
                window_seconds=self.window_seconds,
            )

            total_packets = sum(b.packets for b in state.buckets)
            total_bytes = sum(b.bytes_total for b in state.buckets)
            total_conns = sum(b.connections for b in state.buckets)

            span = min(
                self.window_seconds,
                max(self.bucket_seconds, ref_time - state.first_seen),
            )

            total_proto_obs = sum(state.protocol_counts.values())
            if total_proto_obs > 0:
                proto_dist = {
                    proto: round(count / total_proto_obs, 4)
                    for proto, count in sorted(state.protocol_counts.items())
                }
            else:
                proto_dist = {}

            return HostBaselineSnapshot(
                source_ip=src,
                observation_count=state.total_observations,
                connection_count=state.total_connections,
                mature=state.total_observations >= self.min_observations,
                packet_rate_per_sec=total_packets / span,
                byte_rate_per_sec=total_bytes / span,
                connection_rate_per_sec=total_conns / span,
                unique_destinations=len(state.destinations),
                protocol_distribution=proto_dist,
                window_seconds=self.window_seconds,
                first_seen=state.first_seen,
                last_seen=state.last_seen,
            )

    def expire_stale_hosts(self, current_time: float) -> int:
        """Expire hosts whose last observation is older than `host_ttl_seconds`."""
        with self._lock:
            return self._expire_stale_hosts(float(current_time))

    def _expire_stale_hosts(self, current_time: float) -> int:
        cutoff = current_time - self.host_ttl_seconds
        stale_keys = [
            src for src, state in self._hosts.items() if state.last_seen < cutoff
        ]
        for src in stale_keys:
            self._hosts.pop(src, None)
            self._expired_hosts += 1

        stale_pending = [
            src for src, state in self._pending_hosts.items() if state.last_seen < cutoff
        ]
        for src in stale_pending:
            dropped = self._pending_hosts.pop(src, None)
            if dropped is not None:
                self._discarded_pending_observations += dropped.total_observations

        expired_quarantine = [
            src for src, until in self._quarantined_until.items() if current_time >= until
        ]
        for src in expired_quarantine:
            self._quarantined_until.pop(src, None)

        return len(stale_keys)

    @property
    def host_count(self) -> int:
        """Return the number of currently tracked source hosts."""
        with self._lock:
            return len(self._hosts)

    def stats(self) -> dict[str, int]:
        """Return bounded capacity and lifecycle telemetry for this tracker."""
        with self._lock:
            mature_count = sum(
                1
                for state in self._hosts.values()
                if state.total_observations >= self.min_observations
            )
            return {
                "tracked_hosts": len(self._hosts),
                "mature_hosts": mature_count,
                "pending_hosts": len(self._pending_hosts),
                "quarantined_hosts": len(self._quarantined_until),
                "max_hosts": self.max_hosts,
                "evicted_hosts": self._evicted_hosts,
                "expired_hosts": self._expired_hosts,
                "quarantine_events": self._quarantine_events,
                "discarded_pending_observations": self._discarded_pending_observations,
            }

    def reset(self) -> None:
        """Clear all tracked host baseline state."""
        with self._lock:
            self._hosts.clear()
            self._pending_hosts.clear()
            self._quarantined_until.clear()
            self._evicted_hosts = 0
            self._expired_hosts = 0
            self._quarantine_events = 0
            self._discarded_pending_observations = 0
            self._last_expire_ts = None


__all__ = [
    "DEFAULT_BUCKET_SECONDS",
    "DEFAULT_HOST_TTL_SECONDS",
    "DEFAULT_MAX_DESTINATIONS_PER_HOST",
    "DEFAULT_MAX_HOSTS",
    "DEFAULT_MIN_OBSERVATIONS",
    "DEFAULT_WINDOW_SECONDS",
    "HostBaselineSnapshot",
    "HostBaselineTracker",
]
