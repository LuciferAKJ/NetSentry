"""SQLite repository for NetSentry SecurityAlert persistence."""

import json
import math
import sqlite3
import time
from typing import Any, Optional

from netsentry.detection.alert_manager import (
    AlertFeedback,
    AlertSeverity,
    AlertStatus,
    SecurityAlert,
    _normalize_feedback,
    _normalize_feedback_note,
    _normalize_severity,
    _normalize_status,
    max_severity,
    merge_alert_evidence,
)
from netsentry.storage.database import DatabaseError, DatabaseManager

DEFAULT_ALERT_LIMIT = 50
MAX_ALERT_LIMIT = 500


class DuplicateAlertError(DatabaseError):
    """Raised when attempting to insert an alert with an existing alert_id."""


def _extract_alert_sequence(alert_id: str) -> Optional[int]:
    """Extract the numeric suffix from an ``ALERT-<digits>`` identifier."""
    if not alert_id.startswith("ALERT-"):
        return None
    suffix = alert_id[6:]
    if not suffix or not suffix.isdigit():
        return None
    return int(suffix)


def _validate_pagination(limit: int, offset: int) -> None:
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError("limit must be an integer.")
    if limit < 1 or limit > MAX_ALERT_LIMIT:
        raise ValueError(f"limit must be between 1 and {MAX_ALERT_LIMIT}.")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer.")


def _row_to_alert(row: sqlite3.Row) -> SecurityAlert:
    try:
        evidence = json.loads(row["evidence"]) if row["evidence"] else {}
    except json.JSONDecodeError as exc:
        raise DatabaseError(
            f"Corrupt evidence JSON for alert {row['alert_id']}: {exc}"
        ) from exc
    if not isinstance(evidence, dict):
        raise DatabaseError(
            f"Evidence for alert {row['alert_id']} must decode to a JSON object."
        )

    row_keys = set(row.keys())
    ts = float(row["timestamp"])
    occurrence_count = (
        int(row["occurrence_count"])
        if "occurrence_count" in row_keys and row["occurrence_count"] is not None
        else 1
    )
    first_seen = (
        float(row["first_seen"])
        if "first_seen" in row_keys and row["first_seen"] is not None
        else ts
    )
    last_seen = (
        float(row["last_seen"])
        if "last_seen" in row_keys and row["last_seen"] is not None
        else ts
    )
    feedback = (
        _normalize_feedback(row["feedback"])
        if "feedback" in row_keys and row["feedback"] is not None
        else AlertFeedback.UNREVIEWED
    )
    feedback_note = (
        str(row["feedback_note"])
        if "feedback_note" in row_keys and row["feedback_note"] is not None
        else None
    )
    feedback_updated_at = (
        float(row["feedback_updated_at"])
        if "feedback_updated_at" in row_keys
        and row["feedback_updated_at"] is not None
        else None
    )

    return SecurityAlert(
        alert_id=str(row["alert_id"]),
        rule_id=str(row["rule_id"]),
        title=str(row["title"]),
        description=str(row["description"]),
        severity=AlertSeverity(row["severity"]),
        source_ip=str(row["source_ip"]),
        destination_ip=row["destination_ip"],
        timestamp=ts,
        evidence=evidence,
        status=AlertStatus(row["status"]),
        occurrence_count=occurrence_count,
        first_seen=first_seen,
        last_seen=last_seen,
        feedback=feedback,
        feedback_note=feedback_note,
        feedback_updated_at=feedback_updated_at,
    )


class AlertRepository:
    """Provides CRUD and filtered query operations for ``SecurityAlert`` records."""

    def __init__(self, db_manager: DatabaseManager) -> None:
        if not isinstance(db_manager, DatabaseManager):
            raise TypeError("db_manager must be a DatabaseManager instance.")
        self._db = db_manager

    def save(self, alert: SecurityAlert) -> SecurityAlert:
        """Persist a new ``SecurityAlert``.

        Raises:
            TypeError: If ``alert`` is not a ``SecurityAlert``.
            ValueError: If required fields are empty or evidence is not JSON-serializable.
            DuplicateAlertError: If ``alert.alert_id`` already exists.
        """
        if not isinstance(alert, SecurityAlert):
            raise TypeError("alert must be a SecurityAlert instance.")
        if not isinstance(alert.alert_id, str) or not alert.alert_id.strip():
            raise ValueError("alert_id must be a non-empty string.")
        if not isinstance(alert.rule_id, str) or not alert.rule_id.strip():
            raise ValueError("rule_id must be a non-empty string.")
        if not isinstance(alert.source_ip, str) or not alert.source_ip.strip():
            raise ValueError("source_ip must be a non-empty string.")
        if not isinstance(alert.title, str) or not isinstance(alert.description, str):
            raise ValueError("title and description must be strings.")
        if (
            isinstance(alert.timestamp, bool)
            or not isinstance(alert.timestamp, (int, float))
            or not math.isfinite(alert.timestamp)
            or alert.timestamp < 0
        ):
            raise ValueError(
                "alert.timestamp must be a finite non-negative numeric value."
            )

        severity = _normalize_severity(alert.severity)
        status = _normalize_status(alert.status)
        feedback = _normalize_feedback(alert.feedback)
        feedback_note = _normalize_feedback_note(alert.feedback_note)
        feedback_updated_at = (
            float(alert.feedback_updated_at)
            if alert.feedback_updated_at is not None
            else None
        )

        try:
            evidence_json = json.dumps(
                alert.evidence, sort_keys=True, allow_nan=False
            )
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Alert evidence must be JSON-serializable: {exc}") from exc

        try:
            with self._db.transaction() as conn:
                first_seen = (
                    float(alert.first_seen)
                    if alert.first_seen is not None
                    else float(alert.timestamp)
                )
                last_seen = (
                    float(alert.last_seen)
                    if alert.last_seen is not None
                    else float(alert.timestamp)
                )
                conn.execute(
                    """
                    INSERT INTO alerts (
                        alert_id, rule_id, title, description, severity,
                        source_ip, destination_ip, timestamp, evidence,
                        status, created_at, occurrence_count, first_seen, last_seen,
                        feedback, feedback_note, feedback_updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        alert.alert_id,
                        alert.rule_id,
                        alert.title,
                        alert.description,
                        severity.value,
                        alert.source_ip,
                        alert.destination_ip,
                        float(alert.timestamp),
                        evidence_json,
                        status.value,
                        time.time(),
                        int(alert.occurrence_count),
                        first_seen,
                        last_seen,
                        feedback.value,
                        feedback_note,
                        feedback_updated_at,
                    ),
                )
                seq_num = _extract_alert_sequence(alert.alert_id)
                if seq_num is not None:
                    conn.execute(
                        """
                        INSERT INTO alert_sequence (name, last_value)
                        VALUES ('alerts', ?)
                        ON CONFLICT(name) DO UPDATE SET
                            last_value = MAX(alert_sequence.last_value, excluded.last_value);
                        """,
                        (seq_num,),
                    )
        except DatabaseError as exc:
            cause = exc.__cause__
            if isinstance(cause, sqlite3.IntegrityError) and "UNIQUE" in str(cause).upper():
                raise DuplicateAlertError(
                    f"Alert '{alert.alert_id}' already exists."
                ) from exc
            raise

        return alert

    def get_by_id(self, alert_id: str) -> Optional[SecurityAlert]:
        """Retrieve a single alert by ``alert_id``, or ``None`` if not found."""
        if not isinstance(alert_id, str) or not alert_id.strip():
            raise ValueError("alert_id must be a non-empty string.")

        conn = self._db.connect()
        try:
            row = conn.execute(
                "SELECT * FROM alerts WHERE alert_id = ?;",
                (alert_id,),
            ).fetchone()
            return _row_to_alert(row) if row is not None else None
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to fetch alert '{alert_id}': {exc}") from exc
        finally:
            conn.close()

    def _build_filters(
        self,
        severity: Optional[AlertSeverity | str],
        status: Optional[AlertStatus | str],
        source_ip: Optional[str],
        feedback: Optional[AlertFeedback | str] = None,
    ) -> tuple[str, list[object]]:
        clauses: list[str] = []
        params: list[object] = []

        if severity is not None:
            clauses.append("severity = ?")
            params.append(_normalize_severity(severity).value)
        if status is not None:
            clauses.append("status = ?")
            params.append(_normalize_status(status).value)
        if source_ip is not None:
            if not isinstance(source_ip, str) or not source_ip.strip():
                raise ValueError("source_ip must be a non-empty string.")
            clauses.append("source_ip = ?")
            params.append(source_ip.strip())
        if feedback is not None:
            clauses.append("feedback = ?")
            params.append(_normalize_feedback(feedback).value)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        return where_sql, params

    def list_alerts(
        self,
        severity: Optional[AlertSeverity | str] = None,
        status: Optional[AlertStatus | str] = None,
        source_ip: Optional[str] = None,
        limit: int = DEFAULT_ALERT_LIMIT,
        offset: int = 0,
        feedback: Optional[AlertFeedback | str] = None,
    ) -> list[SecurityAlert]:
        """List alerts ordered newest first with deterministic tie-breaking."""
        _validate_pagination(limit, offset)
        where_sql, params = self._build_filters(
            severity, status, source_ip, feedback=feedback
        )
        params.extend([limit, offset])

        conn = self._db.connect()
        try:
            rows = conn.execute(
                f"""
                SELECT * FROM alerts
                {where_sql}
                ORDER BY timestamp DESC, alert_id DESC
                LIMIT ? OFFSET ?;
                """,
                params,
            ).fetchall()
            return [_row_to_alert(row) for row in rows]
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to list alerts: {exc}") from exc
        finally:
            conn.close()

    def update_status(
        self, alert_id: str, status: AlertStatus | str
    ) -> bool:
        """Update an alert's lifecycle status. Returns True if the alert existed."""
        if not isinstance(alert_id, str) or not alert_id.strip():
            raise ValueError("alert_id must be a non-empty string.")
        norm_status = _normalize_status(status)

        with self._db.transaction() as conn:
            cursor = conn.execute(
                "UPDATE alerts SET status = ? WHERE alert_id = ?;",
                (norm_status.value, alert_id),
            )
            return cursor.rowcount > 0

    def update_feedback(
        self,
        alert_id: str,
        feedback: AlertFeedback | str,
        note: Optional[str] = None,
        feedback_updated_at: Optional[float] = None,
    ) -> bool:
        """Update an alert's analyst feedback columns atomically."""
        if not isinstance(alert_id, str) or not alert_id.strip():
            raise ValueError("alert_id must be a non-empty string.")
        norm_feedback = _normalize_feedback(feedback)
        norm_note = _normalize_feedback_note(note)
        if feedback_updated_at is not None:
            if (
                isinstance(feedback_updated_at, bool)
                or not isinstance(feedback_updated_at, (int, float))
                or not math.isfinite(feedback_updated_at)
                or feedback_updated_at < 0
            ):
                raise ValueError(
                    "feedback_updated_at must be a finite non-negative numeric value."
                )
            ts_val: Optional[float] = float(feedback_updated_at)
        else:
            ts_val = None

        with self._db.transaction() as conn:
            cursor = conn.execute(
                """
                UPDATE alerts
                SET feedback = ?,
                    feedback_note = ?,
                    feedback_updated_at = ?
                WHERE alert_id = ?;
                """,
                (norm_feedback.value, norm_note, ts_val, alert_id),
            )
            return cursor.rowcount > 0

    def find_recent_eligible_alert(
        self,
        rule_id: str,
        source_ip: str,
        destination_ip: Optional[str],
        min_timestamp: float,
        max_timestamp: float,
        protocol: Optional[str] = None,
        destination_port: Optional[int] = None,
    ) -> Optional[SecurityAlert]:
        """Find the latest non-RESOLVED alert matching deduplication key and anchor window."""
        conn = self._db.connect()
        try:
            norm_protocol = (
                protocol.strip().upper()
                if isinstance(protocol, str) and protocol.strip()
                else None
            )
            norm_dport = (
                int(destination_port)
                if isinstance(destination_port, int)
                and not isinstance(destination_port, bool)
                else None
            )
            query = """
                SELECT * FROM alerts
                WHERE rule_id = ?
                  AND source_ip = ?
                  AND ((destination_ip = ?) OR (? IS NULL AND destination_ip IS NULL))
                  AND status IN ('OPEN', 'ACKNOWLEDGED')
                  AND timestamp > ?
                  AND timestamp <= ?
                ORDER BY timestamp DESC, alert_id DESC
            """
            params = (
                rule_id,
                source_ip,
                destination_ip,
                destination_ip,
                float(min_timestamp),
                float(max_timestamp),
            )
            if norm_protocol is None and norm_dport is None:
                row = conn.execute(f"{query} LIMIT 1;", params).fetchone()
                return _row_to_alert(row) if row is not None else None

            rows = conn.execute(f"{query};", params).fetchall()
            for row in rows:
                alert = _row_to_alert(row)
                ev_proto = alert.evidence.get("protocol")
                ev_proto_norm = (
                    str(ev_proto).strip().upper()
                    if isinstance(ev_proto, str) and ev_proto.strip()
                    else None
                )
                ev_dport = alert.evidence.get("destination_port")
                ev_dport_norm = (
                    int(ev_dport)
                    if isinstance(ev_dport, int) and not isinstance(ev_dport, bool)
                    else None
                )
                if norm_protocol is not None and ev_proto_norm != norm_protocol:
                    continue
                if norm_dport is not None and ev_dport_norm != norm_dport:
                    continue
                return alert
            return None
        except sqlite3.Error as exc:
            raise DatabaseError(
                f"Failed to query recent eligible alert: {exc}"
            ) from exc
        finally:
            conn.close()

    def record_occurrence(
        self,
        alert_id: str,
        timestamp: float,
        severity: AlertSeverity | str,
        evidence: Optional[dict[str, Any]] = None,
    ) -> Optional[SecurityAlert]:
        """Atomically increment occurrence count and merge bounded evidence/timestamps."""
        if not isinstance(alert_id, str) or not alert_id.strip():
            raise ValueError("alert_id must be a non-empty string.")
        if (
            isinstance(timestamp, bool)
            or not isinstance(timestamp, (int, float))
            or not math.isfinite(timestamp)
            or timestamp < 0
        ):
            raise ValueError("timestamp must be a finite non-negative number.")

        incoming_sev = _normalize_severity(severity)
        incoming_ev = dict(evidence) if evidence is not None else {}
        ts = float(timestamp)

        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM alerts WHERE alert_id = ?;",
                (alert_id,),
            ).fetchone()
            if row is None or str(row["status"]) == AlertStatus.RESOLVED.value:
                return None

            existing = _row_to_alert(row)
            next_sev = max_severity(existing.severity, incoming_sev)
            merged_ev = merge_alert_evidence(existing.evidence, incoming_ev)
            try:
                evidence_json = json.dumps(
                    merged_ev, sort_keys=True, allow_nan=False
                )
            except (TypeError, ValueError) as exc:
                raise ValueError(
                    f"Alert evidence must be JSON-serializable: {exc}"
                ) from exc

            cursor = conn.execute(
                """
                UPDATE alerts
                SET occurrence_count = occurrence_count + 1,
                    first_seen = MIN(COALESCE(first_seen, timestamp), ?),
                    last_seen = MAX(COALESCE(last_seen, timestamp), ?),
                    severity = ?,
                    evidence = ?
                WHERE alert_id = ?
                  AND status IN ('OPEN', 'ACKNOWLEDGED');
                """,
                (ts, ts, next_sev.value, evidence_json, alert_id),
            )
            if cursor.rowcount == 0:
                return None

            updated_row = conn.execute(
                "SELECT * FROM alerts WHERE alert_id = ?;",
                (alert_id,),
            ).fetchone()
            return _row_to_alert(updated_row) if updated_row is not None else None

    def count_alerts(
        self,
        severity: Optional[AlertSeverity | str] = None,
        status: Optional[AlertStatus | str] = None,
        source_ip: Optional[str] = None,
        feedback: Optional[AlertFeedback | str] = None,
    ) -> int:
        """Count alerts matching optional severity, status, source_ip, and feedback filters."""
        where_sql, params = self._build_filters(
            severity, status, source_ip, feedback=feedback
        )

        conn = self._db.connect()
        try:
            row = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM alerts {where_sql};",
                params,
            ).fetchone()
            return int(row["cnt"]) if row is not None else 0
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to count alerts: {exc}") from exc
        finally:
            conn.close()

    def get_alert_summary(
        self,
        severity: Optional[AlertSeverity | str] = None,
        status: Optional[AlertStatus | str] = None,
        source_ip: Optional[str] = None,
        feedback: Optional[AlertFeedback | str] = None,
    ) -> dict[str, Any]:
        """Return aggregate severity, status, ML, and analyst feedback counts."""
        where_sql, params = self._build_filters(
            severity, status, source_ip, feedback=feedback
        )
        conn = self._db.connect()
        try:
            row = conn.execute(
                f"""
                SELECT
                    COUNT(*) AS total,
                    COALESCE(SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END), 0) AS critical,
                    COALESCE(SUM(CASE WHEN severity = 'HIGH' THEN 1 ELSE 0 END), 0) AS high,
                    COALESCE(SUM(CASE WHEN severity = 'MEDIUM' THEN 1 ELSE 0 END), 0) AS medium,
                    COALESCE(SUM(CASE WHEN severity = 'LOW' THEN 1 ELSE 0 END), 0) AS low,
                    COALESCE(SUM(CASE WHEN rule_id = 'RULE_ML_ANOMALY' THEN 1 ELSE 0 END), 0) AS ml_anomalies,
                    COALESCE(SUM(CASE WHEN status = 'OPEN' THEN 1 ELSE 0 END), 0) AS open_count,
                    COALESCE(SUM(CASE WHEN status = 'ACKNOWLEDGED' THEN 1 ELSE 0 END), 0) AS acknowledged_count,
                    COALESCE(SUM(CASE WHEN status = 'RESOLVED' THEN 1 ELSE 0 END), 0) AS resolved_count,
                    COALESCE(SUM(CASE WHEN feedback = 'UNREVIEWED' THEN 1 ELSE 0 END), 0) AS unreviewed_count,
                    COALESCE(SUM(CASE WHEN feedback = 'CONFIRMED_SUSPICIOUS' THEN 1 ELSE 0 END), 0) AS confirmed_suspicious_count,
                    COALESCE(SUM(CASE WHEN feedback = 'BENIGN_FALSE_POSITIVE' THEN 1 ELSE 0 END), 0) AS benign_false_positive_count,
                    COALESCE(SUM(CASE WHEN feedback = 'UNCERTAIN' THEN 1 ELSE 0 END), 0) AS uncertain_count
                FROM alerts {where_sql};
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
                    "ml_anomalies": 0,
                    "open": 0,
                    "acknowledged": 0,
                    "resolved": 0,
                    "feedback": {
                        "total_alerts": 0,
                        "reviewed": 0,
                        "unreviewed": 0,
                        "confirmed_suspicious": 0,
                        "benign_false_positive": 0,
                        "uncertain": 0,
                        "feedback_coverage_pct": 0.0,
                    },
                }

            total = int(row["total"])
            unreviewed = int(row["unreviewed_count"])
            confirmed = int(row["confirmed_suspicious_count"])
            benign_fp = int(row["benign_false_positive_count"])
            uncertain = int(row["uncertain_count"])
            reviewed = confirmed + benign_fp + uncertain
            coverage_pct = (
                round((reviewed / total) * 100.0, 1) if total > 0 else 0.0
            )
            return {
                "total": total,
                "critical": int(row["critical"]),
                "high": int(row["high"]),
                "medium": int(row["medium"]),
                "low": int(row["low"]),
                "ml_anomalies": int(row["ml_anomalies"]),
                "open": int(row["open_count"]),
                "acknowledged": int(row["acknowledged_count"]),
                "resolved": int(row["resolved_count"]),
                "feedback": {
                    "total_alerts": total,
                    "reviewed": reviewed,
                    "unreviewed": unreviewed,
                    "confirmed_suspicious": confirmed,
                    "benign_false_positive": benign_fp,
                    "uncertain": uncertain,
                    "feedback_coverage_pct": coverage_pct,
                },
            }
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to summarize alerts: {exc}") from exc
        finally:
            conn.close()

    def get_max_alert_sequence(self) -> int:
        """Return the highest numeric sequence from persistent state and stored alerts."""
        conn = self._db.connect()
        try:
            alerts_row = conn.execute(
                """
                SELECT MAX(CAST(SUBSTR(alert_id, 7) AS INTEGER)) AS max_seq
                FROM alerts
                WHERE alert_id LIKE 'ALERT-%'
                  AND GLOB('[0-9]*', SUBSTR(alert_id, 7));
                """
            ).fetchone()
            alerts_max = (
                int(alerts_row["max_seq"])
                if alerts_row is not None and alerts_row["max_seq"] is not None
                else 0
            )

            seq_table_exists = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='alert_sequence';"
            ).fetchone()
            seq_max = 0
            if seq_table_exists is not None:
                seq_row = conn.execute(
                    "SELECT last_value FROM alert_sequence WHERE name = 'alerts';"
                ).fetchone()
                if seq_row is not None and seq_row["last_value"] is not None:
                    seq_max = int(seq_row["last_value"])

            return max(alerts_max, seq_max)
        except sqlite3.Error as exc:
            raise DatabaseError(
                f"Failed to read max alert sequence: {exc}"
            ) from exc
        finally:
            conn.close()
