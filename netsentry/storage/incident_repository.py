"""SQLite repository for NetSentry SecurityIncident persistence."""

from __future__ import annotations

import json
import math
import sqlite3
import time
from typing import Any, Optional

from netsentry.detection.alert_manager import (
    AlertSeverity,
    SecurityAlert,
    _normalize_severity,
)
from netsentry.detection.correlation import (
    IncidentConfidence,
    IncidentStatus,
    SecurityIncident,
    normalize_incident_confidence,
    normalize_incident_status,
)
from netsentry.storage.alert_repository import _row_to_alert
from netsentry.storage.database import DatabaseError, DatabaseManager

DEFAULT_INCIDENT_LIMIT = 50
MAX_INCIDENT_LIMIT = 500


class DuplicateIncidentError(DatabaseError):
    """Raised when attempting to insert a duplicate incident or alert link."""


def _extract_incident_sequence(incident_id: str) -> Optional[int]:
    if not incident_id.startswith("INC-"):
        return None
    suffix = incident_id[4:]
    if not suffix or not suffix.isdigit():
        return None
    return int(suffix)


def _validate_pagination(limit: int, offset: int) -> None:
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError("limit must be an integer.")
    if limit < 1 or limit > MAX_INCIDENT_LIMIT:
        raise ValueError(f"limit must be between 1 and {MAX_INCIDENT_LIMIT}.")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer.")


def _row_to_incident(
    row: sqlite3.Row,
    linked_alert_ids: Optional[list[str]] = None,
) -> SecurityIncident:
    try:
        reasons = json.loads(row["correlation_reasons"]) if row["correlation_reasons"] else []
    except json.JSONDecodeError as exc:
        raise DatabaseError(
            f"Corrupt correlation_reasons JSON for incident {row['incident_id']}: {exc}"
        ) from exc
    if not isinstance(reasons, list):
        raise DatabaseError(
            f"correlation_reasons for incident {row['incident_id']} must be a JSON array."
        )

    try:
        evidence = json.loads(row["evidence_summary"]) if row["evidence_summary"] else {}
    except json.JSONDecodeError as exc:
        raise DatabaseError(
            f"Corrupt evidence_summary JSON for incident {row['incident_id']}: {exc}"
        ) from exc
    if not isinstance(evidence, dict):
        raise DatabaseError(
            f"evidence_summary for incident {row['incident_id']} must be a JSON object."
        )

    row_keys = set(row.keys())
    live_count = (
        int(row["live_alert_count"])
        if "live_alert_count" in row_keys and row["live_alert_count"] is not None
        else int(row["alert_count"])
    )

    return SecurityIncident(
        incident_id=str(row["incident_id"]),
        title=str(row["title"]),
        description=str(row["description"]),
        severity=AlertSeverity(row["severity"]),
        status=IncidentStatus(row["status"]),
        confidence=IncidentConfidence(row["confidence"]),
        primary_source_ip=row["primary_source_ip"],
        primary_destination_ip=row["primary_destination_ip"],
        correlation_reasons=[str(r) for r in reasons],
        evidence_summary=evidence,
        alert_count=live_count,
        first_seen=float(row["first_seen"]),
        last_seen=float(row["last_seen"]),
        created_at=float(row["created_at"]),
        updated_at=float(row["updated_at"]),
        linked_alert_ids=list(linked_alert_ids) if linked_alert_ids is not None else [],
    )


class IncidentRepository:
    """Provides transactional CRUD, linking, and query operations for incidents."""

    def __init__(self, db_manager: DatabaseManager) -> None:
        if not isinstance(db_manager, DatabaseManager):
            raise TypeError("db_manager must be a DatabaseManager instance.")
        self._db = db_manager

    def _fetch_linked_alert_ids(
        self, conn: sqlite3.Connection, incident_id: str
    ) -> list[str]:
        rows = conn.execute(
            """
            SELECT alert_id
            FROM incident_alerts
            WHERE incident_id = ?
            ORDER BY linked_at ASC, alert_id ASC;
            """,
            (incident_id,),
        ).fetchall()
        return [str(r["alert_id"]) for r in rows]

    def create_incident_with_alerts(
        self,
        incident: SecurityIncident,
        alert_links: list[tuple[str, str, float]],
    ) -> SecurityIncident:
        """Atomically insert an incident and its initial alert relationships."""
        if not isinstance(incident, SecurityIncident):
            raise TypeError("incident must be a SecurityIncident instance.")
        if not alert_links:
            raise ValueError("alert_links must contain at least one relationship.")

        sev = _normalize_severity(incident.severity)
        status = normalize_incident_status(incident.status)
        conf = normalize_incident_confidence(incident.confidence)
        reasons_json = json.dumps(incident.correlation_reasons, allow_nan=False)
        evidence_json = json.dumps(
            incident.evidence_summary, sort_keys=True, allow_nan=False
        )

        try:
            with self._db.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO incidents (
                        incident_id, title, description, severity, status, confidence,
                        primary_source_ip, primary_destination_ip,
                        correlation_reasons, evidence_summary, alert_count,
                        first_seen, last_seen, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        incident.incident_id,
                        incident.title,
                        incident.description,
                        sev.value,
                        status.value,
                        conf.value,
                        incident.primary_source_ip,
                        incident.primary_destination_ip,
                        reasons_json,
                        evidence_json,
                        len(alert_links),
                        float(incident.first_seen),
                        float(incident.last_seen),
                        float(incident.created_at),
                        float(incident.updated_at),
                    ),
                )
                for alert_id, link_reason, linked_at in alert_links:
                    conn.execute(
                        """
                        INSERT INTO incident_alerts (
                            incident_id, alert_id, linked_at, link_reason
                        ) VALUES (?, ?, ?, ?);
                        """,
                        (incident.incident_id, alert_id, float(linked_at), link_reason),
                    )
                conn.execute(
                    """
                    UPDATE incidents
                    SET alert_count = (
                        SELECT COUNT(*) FROM incident_alerts WHERE incident_id = ?
                    )
                    WHERE incident_id = ?;
                    """,
                    (incident.incident_id, incident.incident_id),
                )
                seq_num = _extract_incident_sequence(incident.incident_id)
                if seq_num is not None:
                    conn.execute(
                        """
                        INSERT INTO alert_sequence (name, last_value)
                        VALUES ('incidents', ?)
                        ON CONFLICT(name) DO UPDATE SET
                            last_value = MAX(alert_sequence.last_value, excluded.last_value);
                        """,
                        (seq_num,),
                    )
                row = conn.execute(
                    "SELECT * FROM incidents WHERE incident_id = ?;",
                    (incident.incident_id,),
                ).fetchone()
                assert row is not None
                linked_ids = self._fetch_linked_alert_ids(conn, incident.incident_id)
                return _row_to_incident(row, linked_alert_ids=linked_ids)
        except DatabaseError as exc:
            cause = exc.__cause__
            if isinstance(cause, sqlite3.IntegrityError) and "UNIQUE" in str(cause).upper():
                raise DuplicateIncidentError(
                    f"Duplicate incident or alert link for '{incident.incident_id}'."
                ) from exc
            raise

    def link_alert_to_incident(
        self,
        *,
        incident_id: str,
        alert_id: str,
        link_reason: str,
        linked_at: float,
        title: str,
        description: str,
        severity: AlertSeverity | str,
        confidence: IncidentConfidence | str,
        primary_destination_ip: Optional[str],
        correlation_reasons: list[str],
        evidence_summary: dict[str, Any],
        first_seen: float,
        last_seen: float,
        updated_at: float,
    ) -> Optional[SecurityIncident]:
        """Atomically link an alert to an OPEN/ACKNOWLEDGED incident."""
        sev = _normalize_severity(severity)
        conf = normalize_incident_confidence(confidence)
        reasons_json = json.dumps(correlation_reasons, allow_nan=False)
        evidence_json = json.dumps(evidence_summary, sort_keys=True, allow_nan=False)

        try:
            with self._db.transaction() as conn:
                existing = conn.execute(
                    "SELECT status FROM incidents WHERE incident_id = ?;",
                    (incident_id,),
                ).fetchone()
                if existing is None or str(existing["status"]) == IncidentStatus.RESOLVED.value:
                    return None

                conn.execute(
                    """
                    INSERT INTO incident_alerts (
                        incident_id, alert_id, linked_at, link_reason
                    ) VALUES (?, ?, ?, ?);
                    """,
                    (incident_id, alert_id, float(linked_at), link_reason),
                )
                conn.execute(
                    """
                    UPDATE incidents
                    SET title = ?,
                        description = ?,
                        severity = ?,
                        confidence = ?,
                        primary_destination_ip = ?,
                        correlation_reasons = ?,
                        evidence_summary = ?,
                        alert_count = (
                            SELECT COUNT(*) FROM incident_alerts WHERE incident_id = ?
                        ),
                        first_seen = ?,
                        last_seen = ?,
                        updated_at = ?
                    WHERE incident_id = ?
                      AND status IN ('OPEN', 'ACKNOWLEDGED');
                    """,
                    (
                        title,
                        description,
                        sev.value,
                        conf.value,
                        primary_destination_ip,
                        reasons_json,
                        evidence_json,
                        incident_id,
                        float(first_seen),
                        float(last_seen),
                        float(updated_at),
                        incident_id,
                    ),
                )
                row = conn.execute(
                    "SELECT * FROM incidents WHERE incident_id = ?;",
                    (incident_id,),
                ).fetchone()
                if row is None:
                    return None
                linked_ids = self._fetch_linked_alert_ids(conn, incident_id)
                return _row_to_incident(row, linked_alert_ids=linked_ids)
        except DatabaseError as exc:
            cause = exc.__cause__
            if isinstance(cause, sqlite3.IntegrityError) and "UNIQUE" in str(cause).upper():
                raise DuplicateIncidentError(
                    f"Alert '{alert_id}' is already linked to an incident."
                ) from exc
            raise

    def update_incident_on_linked_occurrence(
        self,
        *,
        incident_id: str,
        severity: AlertSeverity | str,
        first_seen: float,
        last_seen: float,
        evidence_summary: dict[str, Any],
        updated_at: float,
    ) -> Optional[SecurityIncident]:
        """Update an active incident when an already-linked alert aggregates an occurrence."""
        sev = _normalize_severity(severity)
        evidence_json = json.dumps(evidence_summary, sort_keys=True, allow_nan=False)

        with self._db.transaction() as conn:
            cursor = conn.execute(
                """
                UPDATE incidents
                SET severity = ?,
                    first_seen = MIN(first_seen, ?),
                    last_seen = MAX(last_seen, ?),
                    evidence_summary = ?,
                    updated_at = ?
                WHERE incident_id = ?
                  AND status IN ('OPEN', 'ACKNOWLEDGED');
                """,
                (
                    sev.value,
                    float(first_seen),
                    float(last_seen),
                    evidence_json,
                    float(updated_at),
                    incident_id,
                ),
            )
            if cursor.rowcount == 0:
                return None
            row = conn.execute(
                "SELECT * FROM incidents WHERE incident_id = ?;",
                (incident_id,),
            ).fetchone()
            if row is None:
                return None
            linked_ids = self._fetch_linked_alert_ids(conn, incident_id)
            return _row_to_incident(row, linked_alert_ids=linked_ids)

    def get_by_id(self, incident_id: str) -> Optional[SecurityIncident]:
        """Retrieve a single incident by ID, deriving live alert_count."""
        if not isinstance(incident_id, str) or not incident_id.strip():
            raise ValueError("incident_id must be a non-empty string.")
        conn = self._db.connect()
        try:
            row = conn.execute(
                """
                SELECT i.*,
                       (SELECT COUNT(*) FROM incident_alerts ia WHERE ia.incident_id = i.incident_id) AS live_alert_count
                FROM incidents i
                WHERE i.incident_id = ?;
                """,
                (incident_id,),
            ).fetchone()
            if row is None:
                return None
            linked_ids = self._fetch_linked_alert_ids(conn, incident_id)
            return _row_to_incident(row, linked_alert_ids=linked_ids)
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to fetch incident '{incident_id}': {exc}") from exc
        finally:
            conn.close()

    def get_linked_alerts(self, incident_id: str) -> list[SecurityAlert]:
        """Return existing alerts linked to ``incident_id``, newest first."""
        if not isinstance(incident_id, str) or not incident_id.strip():
            raise ValueError("incident_id must be a non-empty string.")
        conn = self._db.connect()
        try:
            rows = conn.execute(
                """
                SELECT a.*
                FROM alerts a
                INNER JOIN incident_alerts ia ON a.alert_id = ia.alert_id
                WHERE ia.incident_id = ?
                ORDER BY a.timestamp DESC, a.alert_id DESC;
                """,
                (incident_id,),
            ).fetchall()
            return [_row_to_alert(r) for r in rows]
        except sqlite3.Error as exc:
            raise DatabaseError(
                f"Failed to fetch linked alerts for '{incident_id}': {exc}"
            ) from exc
        finally:
            conn.close()

    def get_incident_for_alert(self, alert_id: str) -> Optional[SecurityIncident]:
        """Return the incident linked to ``alert_id``, if any."""
        conn = self._db.connect()
        try:
            row = conn.execute(
                """
                SELECT i.*,
                       (SELECT COUNT(*) FROM incident_alerts ia2 WHERE ia2.incident_id = i.incident_id) AS live_alert_count
                FROM incidents i
                INNER JOIN incident_alerts ia ON i.incident_id = ia.incident_id
                WHERE ia.alert_id = ?;
                """,
                (alert_id,),
            ).fetchone()
            if row is None:
                return None
            linked_ids = self._fetch_linked_alert_ids(conn, str(row["incident_id"]))
            return _row_to_incident(row, linked_alert_ids=linked_ids)
        except sqlite3.Error as exc:
            raise DatabaseError(
                f"Failed to lookup incident for alert '{alert_id}': {exc}"
            ) from exc
        finally:
            conn.close()

    def list_active_incidents(self, limit: int = 500) -> list[SecurityIncident]:
        """Return OPEN and ACKNOWLEDGED incidents ordered by recency."""
        conn = self._db.connect()
        try:
            rows = conn.execute(
                """
                SELECT i.*,
                       (SELECT COUNT(*) FROM incident_alerts ia WHERE ia.incident_id = i.incident_id) AS live_alert_count
                FROM incidents i
                WHERE i.status IN ('OPEN', 'ACKNOWLEDGED')
                ORDER BY i.last_seen DESC, i.incident_id DESC
                LIMIT ?;
                """,
                (int(limit),),
            ).fetchall()
            return [
                _row_to_incident(
                    r,
                    linked_alert_ids=self._fetch_linked_alert_ids(
                        conn, str(r["incident_id"])
                    ),
                )
                for r in rows
            ]
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to list active incidents: {exc}") from exc
        finally:
            conn.close()

    def list_unlinked_recent_alerts(
        self,
        *,
        min_timestamp: float,
        max_timestamp: float,
        limit: int = 500,
    ) -> list[SecurityAlert]:
        """Return alerts within the correlation window not yet linked to any incident."""
        conn = self._db.connect()
        try:
            rows = conn.execute(
                """
                SELECT a.*
                FROM alerts a
                LEFT JOIN incident_alerts ia ON a.alert_id = ia.alert_id
                WHERE ia.alert_id IS NULL
                  AND COALESCE(a.last_seen, a.timestamp) >= ?
                  AND COALESCE(a.first_seen, a.timestamp) <= ?
                ORDER BY a.timestamp DESC, a.alert_id DESC
                LIMIT ?;
                """,
                (float(min_timestamp), float(max_timestamp), int(limit)),
            ).fetchall()
            return [_row_to_alert(r) for r in rows]
        except sqlite3.Error as exc:
            raise DatabaseError(
                f"Failed to query unlinked candidate alerts: {exc}"
            ) from exc
        finally:
            conn.close()

    def _build_filters(
        self,
        severity: Optional[AlertSeverity | str],
        status: Optional[IncidentStatus | str],
        source_ip: Optional[str],
        confidence: Optional[IncidentConfidence | str] = None,
        search: Optional[str] = None,
    ) -> tuple[str, list[object]]:
        clauses: list[str] = []
        params: list[object] = []

        if severity is not None:
            clauses.append("i.severity = ?")
            params.append(_normalize_severity(severity).value)
        if status is not None:
            clauses.append("i.status = ?")
            params.append(normalize_incident_status(status).value)
        if confidence is not None:
            clauses.append("i.confidence = ?")
            params.append(normalize_incident_confidence(confidence).value)
        if source_ip is not None:
            if not isinstance(source_ip, str) or not source_ip.strip():
                raise ValueError("source_ip must be a non-empty string.")
            src = source_ip.strip()
            clauses.append(
                "(i.primary_source_ip = ? OR EXISTS ("
                "SELECT 1 FROM incident_alerts ia "
                "INNER JOIN alerts a ON a.alert_id = ia.alert_id "
                "WHERE ia.incident_id = i.incident_id AND a.source_ip = ?"
                "))"
            )
            params.extend([src, src])
        if search is not None:
            if not isinstance(search, str) or not search.strip():
                raise ValueError("search must be a non-empty string.")
            pattern = f"%{search.strip()}%"
            clauses.append(
                "(i.incident_id LIKE ? OR COALESCE(i.primary_source_ip, '') LIKE ? "
                "OR COALESCE(i.primary_destination_ip, '') LIKE ? OR EXISTS ("
                "SELECT 1 FROM incident_alerts ia "
                "INNER JOIN alerts a ON a.alert_id = ia.alert_id "
                "WHERE ia.incident_id = i.incident_id "
                "AND (a.source_ip LIKE ? OR COALESCE(a.destination_ip, '') LIKE ?)"
                "))"
            )
            params.extend([pattern, pattern, pattern, pattern, pattern])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        return where_sql, params

    def list_incidents(
        self,
        severity: Optional[AlertSeverity | str] = None,
        status: Optional[IncidentStatus | str] = None,
        source_ip: Optional[str] = None,
        limit: int = DEFAULT_INCIDENT_LIMIT,
        offset: int = 0,
        confidence: Optional[IncidentConfidence | str] = None,
        search: Optional[str] = None,
    ) -> list[SecurityIncident]:
        """List incidents ordered by last_seen DESC, incident_id DESC."""
        _validate_pagination(limit, offset)
        where_sql, params = self._build_filters(
            severity, status, source_ip, confidence=confidence, search=search
        )
        params.extend([limit, offset])

        conn = self._db.connect()
        try:
            rows = conn.execute(
                f"""
                SELECT i.*,
                       (SELECT COUNT(*) FROM incident_alerts ia WHERE ia.incident_id = i.incident_id) AS live_alert_count
                FROM incidents i
                {where_sql}
                ORDER BY i.last_seen DESC, i.incident_id DESC
                LIMIT ? OFFSET ?;
                """,
                params,
            ).fetchall()
            return [_row_to_incident(r) for r in rows]
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to list incidents: {exc}") from exc
        finally:
            conn.close()

    def update_status(
        self,
        incident_id: str,
        status: IncidentStatus | str,
        updated_at: Optional[float] = None,
    ) -> bool:
        """Update an incident's lifecycle status atomically."""
        if not isinstance(incident_id, str) or not incident_id.strip():
            raise ValueError("incident_id must be a non-empty string.")
        norm_status = normalize_incident_status(status)
        ts = time.time() if updated_at is None else float(updated_at)

        with self._db.transaction() as conn:
            cursor = conn.execute(
                """
                UPDATE incidents
                SET status = ?,
                    updated_at = ?
                WHERE incident_id = ?;
                """,
                (norm_status.value, ts, incident_id),
            )
            return cursor.rowcount > 0

    def get_incident_summary(
        self,
        severity: Optional[AlertSeverity | str] = None,
        status: Optional[IncidentStatus | str] = None,
        source_ip: Optional[str] = None,
        confidence: Optional[IncidentConfidence | str] = None,
        search: Optional[str] = None,
    ) -> dict[str, int]:
        """Return aggregate severity, status, and confidence counts for filtered incidents."""
        where_sql, params = self._build_filters(
            severity, status, source_ip, confidence=confidence, search=search
        )
        conn = self._db.connect()
        try:
            row = conn.execute(
                f"""
                SELECT
                    COUNT(*) AS total,
                    COALESCE(SUM(CASE WHEN i.severity = 'CRITICAL' THEN 1 ELSE 0 END), 0) AS critical,
                    COALESCE(SUM(CASE WHEN i.severity = 'HIGH' THEN 1 ELSE 0 END), 0) AS high,
                    COALESCE(SUM(CASE WHEN i.severity = 'MEDIUM' THEN 1 ELSE 0 END), 0) AS medium,
                    COALESCE(SUM(CASE WHEN i.severity = 'LOW' THEN 1 ELSE 0 END), 0) AS low,
                    COALESCE(SUM(CASE WHEN i.status = 'OPEN' THEN 1 ELSE 0 END), 0) AS open_count,
                    COALESCE(SUM(CASE WHEN i.status = 'ACKNOWLEDGED' THEN 1 ELSE 0 END), 0) AS acknowledged_count,
                    COALESCE(SUM(CASE WHEN i.status = 'RESOLVED' THEN 1 ELSE 0 END), 0) AS resolved_count,
                    COALESCE(SUM(CASE WHEN i.confidence = 'HIGH' THEN 1 ELSE 0 END), 0) AS high_confidence,
                    COALESCE(SUM(CASE WHEN i.confidence = 'MEDIUM' THEN 1 ELSE 0 END), 0) AS medium_confidence,
                    COALESCE(SUM(CASE WHEN i.confidence = 'LOW' THEN 1 ELSE 0 END), 0) AS low_confidence
                FROM incidents i
                {where_sql};
                """,
                params,
            ).fetchone()
            if row is None:
                return {
                    "total": 0,
                    "critical": 0,
                    "high": 0,
                    "medium": 0,
                    "low": 0,
                    "open": 0,
                    "acknowledged": 0,
                    "resolved": 0,
                    "high_confidence": 0,
                    "medium_confidence": 0,
                    "low_confidence": 0,
                }
            return {
                "total": int(row["total"]),
                "critical": int(row["critical"]),
                "high": int(row["high"]),
                "medium": int(row["medium"]),
                "low": int(row["low"]),
                "open": int(row["open_count"]),
                "acknowledged": int(row["acknowledged_count"]),
                "resolved": int(row["resolved_count"]),
                "high_confidence": int(row["high_confidence"]),
                "medium_confidence": int(row["medium_confidence"]),
                "low_confidence": int(row["low_confidence"]),
            }
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to summarize incidents: {exc}") from exc
        finally:
            conn.close()

    def get_max_incident_sequence(self) -> int:
        """Return highest incident sequence from alert_sequence and stored incidents."""
        conn = self._db.connect()
        try:
            inc_row = conn.execute(
                """
                SELECT MAX(CAST(SUBSTR(incident_id, 5) AS INTEGER)) AS max_seq
                FROM incidents
                WHERE incident_id LIKE 'INC-%'
                  AND GLOB('[0-9]*', SUBSTR(incident_id, 5));
                """
            ).fetchone()
            inc_max = (
                int(inc_row["max_seq"])
                if inc_row is not None and inc_row["max_seq"] is not None
                else 0
            )
            seq_row = conn.execute(
                "SELECT last_value FROM alert_sequence WHERE name = 'incidents';"
            ).fetchone()
            seq_max = (
                int(seq_row["last_value"])
                if seq_row is not None and seq_row["last_value"] is not None
                else 0
            )
            return max(inc_max, seq_max)
        except sqlite3.Error as exc:
            raise DatabaseError(
                f"Failed to read max incident sequence: {exc}"
            ) from exc
        finally:
            conn.close()


__all__ = [
    "DEFAULT_INCIDENT_LIMIT",
    "DuplicateIncidentError",
    "IncidentRepository",
    "MAX_INCIDENT_LIMIT",
]
