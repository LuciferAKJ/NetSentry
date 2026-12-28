"""SQLite repository for completed NetSentry FlowRecord summaries."""

from dataclasses import dataclass
import json
import math
import sqlite3
import time
from typing import Iterable, Optional

from netsentry.features.feature_extractor import extract_flow_features
from netsentry.features.flow_tracker import FlowKey, FlowRecord
from netsentry.storage.database import DatabaseError, DatabaseManager

DEFAULT_FLOW_LIMIT = 50
MAX_FLOW_LIMIT = 500


@dataclass(frozen=True)
class StoredFlowRecord:
    """Persisted completed flow summary read from SQLite."""

    id: int
    flow_key: str
    source_ip: str
    destination_ip: str
    source_port: Optional[int]
    destination_port: Optional[int]
    protocol: str
    first_seen: float
    last_seen: float
    flow_duration: float
    total_packets: int
    total_bytes: int
    forward_packets: int
    reverse_packets: int
    forward_bytes: int
    reverse_bytes: int
    avg_packet_size: float
    packets_per_second: float
    bytes_per_second: float
    syn_count: int
    ack_count: int
    fin_count: int
    rst_count: int
    psh_count: int
    created_at: float


def serialize_flow_key(flow_key: FlowKey) -> str:
    """Serialize a ``FlowKey`` into a canonical, collision-free JSON string.

    Uses JSON array encoding of the normalized 5-tuple so IPv6 colons and
    ``None`` vs ``0`` ports never collide.
    """
    if not isinstance(flow_key, FlowKey):
        raise TypeError("flow_key must be a FlowKey instance.")
    return json.dumps(
        [
            flow_key.endpoint_a_ip,
            flow_key.endpoint_a_port,
            flow_key.endpoint_b_ip,
            flow_key.endpoint_b_port,
            flow_key.protocol,
        ],
        separators=(",", ":"),
    )


def _validate_pagination(limit: int, offset: int) -> None:
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError("limit must be an integer.")
    if limit < 1 or limit > MAX_FLOW_LIMIT:
        raise ValueError(f"limit must be between 1 and {MAX_FLOW_LIMIT}.")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer.")


def _flow_to_params(flow: FlowRecord, created_at: float) -> tuple[object, ...]:
    if not isinstance(flow, FlowRecord):
        raise TypeError("Each flow must be a FlowRecord instance.")
    for ts_name, ts_val in (
        ("first_seen", flow.first_seen),
        ("last_seen", flow.last_seen),
    ):
        if (
            isinstance(ts_val, bool)
            or not isinstance(ts_val, (int, float))
            or not math.isfinite(ts_val)
            or ts_val < 0
        ):
            raise ValueError(
                f"flow.{ts_name} must be a finite non-negative number."
            )
    if flow.total_packets < 0 or flow.total_bytes < 0:
        raise ValueError("Flow packet and byte counts must be non-negative.")

    features = extract_flow_features(flow)
    return (
        serialize_flow_key(flow.flow_key),
        flow.initiator_ip,
        flow.responder_ip,
        flow.initiator_port,
        flow.responder_port,
        flow.protocol,
        float(flow.first_seen),
        float(flow.last_seen),
        float(features["flow_duration"]),
        int(features["total_packets"]),
        int(features["total_bytes"]),
        int(features["forward_packets"]),
        int(features["reverse_packets"]),
        int(features["forward_bytes"]),
        int(features["reverse_bytes"]),
        float(features["avg_packet_size"]),
        float(features["packets_per_second"]),
        float(features["bytes_per_second"]),
        int(flow.syn_count),
        int(flow.ack_count),
        int(flow.fin_count),
        int(flow.rst_count),
        int(flow.psh_count),
        created_at,
    )


def _row_to_stored_flow(row: sqlite3.Row) -> StoredFlowRecord:
    return StoredFlowRecord(
        id=int(row["id"]),
        flow_key=str(row["flow_key"]),
        source_ip=str(row["source_ip"]),
        destination_ip=str(row["destination_ip"]),
        source_port=row["source_port"],
        destination_port=row["destination_port"],
        protocol=str(row["protocol"]),
        first_seen=float(row["first_seen"]),
        last_seen=float(row["last_seen"]),
        flow_duration=float(row["flow_duration"]),
        total_packets=int(row["total_packets"]),
        total_bytes=int(row["total_bytes"]),
        forward_packets=int(row["forward_packets"]),
        reverse_packets=int(row["reverse_packets"]),
        forward_bytes=int(row["forward_bytes"]),
        reverse_bytes=int(row["reverse_bytes"]),
        avg_packet_size=float(row["avg_packet_size"]),
        packets_per_second=float(row["packets_per_second"]),
        bytes_per_second=float(row["bytes_per_second"]),
        syn_count=int(row["syn_count"]),
        ack_count=int(row["ack_count"]),
        fin_count=int(row["fin_count"]),
        rst_count=int(row["rst_count"]),
        psh_count=int(row["psh_count"]),
        created_at=float(row["created_at"]),
    )


_INSERT_FLOW_SQL = """
INSERT INTO flows (
    flow_key, source_ip, destination_ip, source_port, destination_port,
    protocol, first_seen, last_seen, flow_duration, total_packets,
    total_bytes, forward_packets, reverse_packets, forward_bytes,
    reverse_bytes, avg_packet_size, packets_per_second, bytes_per_second,
    syn_count, ack_count, fin_count, rst_count, psh_count, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
"""


class FlowRepository:
    """Provides persistence and query operations for completed ``FlowRecord`` items."""

    def __init__(self, db_manager: DatabaseManager) -> None:
        if not isinstance(db_manager, DatabaseManager):
            raise TypeError("db_manager must be a DatabaseManager instance.")
        self._db = db_manager

    def save(self, flow: FlowRecord) -> int:
        """Persist a single completed flow and return its generated row ID."""
        params = _flow_to_params(flow, created_at=time.time())
        with self._db.transaction() as conn:
            cursor = conn.execute(_INSERT_FLOW_SQL, params)
            assert cursor.lastrowid is not None
            return int(cursor.lastrowid)

    def save_many(self, flows: Iterable[FlowRecord]) -> list[int]:
        """Persist multiple completed flows atomically in a single transaction."""
        now = time.time()
        param_rows = [_flow_to_params(flow, created_at=now) for flow in flows]
        if not param_rows:
            return []

        inserted_ids: list[int] = []
        with self._db.transaction() as conn:
            for params in param_rows:
                cursor = conn.execute(_INSERT_FLOW_SQL, params)
                assert cursor.lastrowid is not None
                inserted_ids.append(int(cursor.lastrowid))
        return inserted_ids

    def get_by_id(self, flow_id: int) -> Optional[StoredFlowRecord]:
        """Retrieve a persisted flow by its database ``id``."""
        if isinstance(flow_id, bool) or not isinstance(flow_id, int) or flow_id < 1:
            raise ValueError("flow_id must be a positive integer.")

        conn = self._db.connect()
        try:
            row = conn.execute(
                "SELECT * FROM flows WHERE id = ?;", (flow_id,)
            ).fetchone()
            return _row_to_stored_flow(row) if row is not None else None
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to fetch flow {flow_id}: {exc}") from exc
        finally:
            conn.close()

    def _build_filters(
        self,
        protocol: Optional[str],
        source_ip: Optional[str],
        destination_ip: Optional[str],
    ) -> tuple[str, list[object]]:
        clauses: list[str] = []
        params: list[object] = []

        if protocol is not None:
            if not isinstance(protocol, str) or not protocol.strip():
                raise ValueError("protocol must be a non-empty string.")
            clauses.append("protocol = ?")
            params.append(protocol.strip().upper())
        if source_ip is not None:
            if not isinstance(source_ip, str) or not source_ip.strip():
                raise ValueError("source_ip must be a non-empty string.")
            clauses.append("source_ip = ?")
            params.append(source_ip.strip())
        if destination_ip is not None:
            if not isinstance(destination_ip, str) or not destination_ip.strip():
                raise ValueError("destination_ip must be a non-empty string.")
            clauses.append("destination_ip = ?")
            params.append(destination_ip.strip())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        return where_sql, params

    def list_flows(
        self,
        protocol: Optional[str] = None,
        source_ip: Optional[str] = None,
        destination_ip: Optional[str] = None,
        limit: int = DEFAULT_FLOW_LIMIT,
        offset: int = 0,
    ) -> list[StoredFlowRecord]:
        """List persisted flows ordered by ``last_seen DESC, id DESC``."""
        _validate_pagination(limit, offset)
        where_sql, params = self._build_filters(
            protocol, source_ip, destination_ip
        )
        params.extend([limit, offset])

        conn = self._db.connect()
        try:
            rows = conn.execute(
                f"""
                SELECT * FROM flows
                {where_sql}
                ORDER BY last_seen DESC, id DESC
                LIMIT ? OFFSET ?;
                """,
                params,
            ).fetchall()
            return [_row_to_stored_flow(row) for row in rows]
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to list flows: {exc}") from exc
        finally:
            conn.close()

    def count_flows(
        self,
        protocol: Optional[str] = None,
        source_ip: Optional[str] = None,
        destination_ip: Optional[str] = None,
    ) -> int:
        """Count persisted flows matching optional protocol and endpoint filters."""
        where_sql, params = self._build_filters(
            protocol, source_ip, destination_ip
        )

        conn = self._db.connect()
        try:
            row = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM flows {where_sql};",
                params,
            ).fetchone()
            return int(row["cnt"]) if row is not None else 0
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to count flows: {exc}") from exc
        finally:
            conn.close()
