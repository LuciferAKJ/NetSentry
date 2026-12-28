"""SQLite repository for NetSentry monitoring session lifecycle records."""

from dataclasses import dataclass
import math
import sqlite3
import time
from typing import Optional

from netsentry.storage.database import DatabaseError, DatabaseManager

DEFAULT_SESSION_LIMIT = 50
MAX_SESSION_LIMIT = 500

VALID_SESSION_STATUSES = frozenset({"running", "stopping", "stopped", "error"})
TERMINAL_SESSION_STATUSES = frozenset({"stopped", "error"})
_ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "running": frozenset({"running", "stopping", "stopped", "error"}),
    "stopping": frozenset({"stopping", "stopped", "error"}),
    "stopped": frozenset(),
    "error": frozenset(),
}


@dataclass(frozen=True)
class MonitoringSession:
    """Persisted monitoring session metadata."""

    session_id: str
    started_at: float
    ended_at: Optional[float]
    interface: str
    status: str
    error_message: Optional[str]
    packets_processed: int


class DuplicateSessionError(DatabaseError):
    """Raised when attempting to create a session with an existing session_id."""


def _validate_status(status: str) -> str:
    if not isinstance(status, str) or status.strip().lower() not in VALID_SESSION_STATUSES:
        raise ValueError(
            f"status must be one of {sorted(VALID_SESSION_STATUSES)}."
        )
    return status.strip().lower()


def _validate_timestamp(value: object, name: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < 0
    ):
        raise ValueError(f"{name} must be a finite non-negative number.")
    return float(value)


def _validate_pagination(limit: int, offset: int) -> None:
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError("limit must be an integer.")
    if limit < 1 or limit > MAX_SESSION_LIMIT:
        raise ValueError(f"limit must be between 1 and {MAX_SESSION_LIMIT}.")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer.")


def _row_to_session(row: sqlite3.Row) -> MonitoringSession:
    return MonitoringSession(
        session_id=str(row["session_id"]),
        started_at=float(row["started_at"]),
        ended_at=float(row["ended_at"]) if row["ended_at"] is not None else None,
        interface=str(row["interface"]),
        status=str(row["status"]),
        error_message=row["error_message"],
        packets_processed=int(row["packets_processed"]),
    )


class SessionRepository:
    """Provides CRUD and lifecycle persistence for ``MonitoringSession`` records."""

    def __init__(self, db_manager: DatabaseManager) -> None:
        if not isinstance(db_manager, DatabaseManager):
            raise TypeError("db_manager must be a DatabaseManager instance.")
        self._db = db_manager

    def create_session(
        self,
        session_id: str,
        interface: str,
        started_at: Optional[float] = None,
        status: str = "running",
    ) -> MonitoringSession:
        """Create and persist a new monitoring session."""
        if not isinstance(session_id, str) or not session_id.strip():
            raise ValueError("session_id must be a non-empty string.")
        if not isinstance(interface, str) or not interface.strip():
            raise ValueError("interface must be a non-empty string.")
        norm_status = _validate_status(status)

        start_ts = (
            _validate_timestamp(started_at, "started_at")
            if started_at is not None
            else time.time()
        )

        try:
            with self._db.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO monitoring_sessions (
                        session_id, started_at, ended_at, interface,
                        status, error_message, packets_processed
                    ) VALUES (?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        session_id.strip(),
                        start_ts,
                        None,
                        interface.strip(),
                        norm_status,
                        None,
                        0,
                    ),
                )
        except DatabaseError as exc:
            cause = exc.__cause__
            if isinstance(cause, sqlite3.IntegrityError) and "UNIQUE" in str(cause).upper():
                raise DuplicateSessionError(
                    f"Session '{session_id.strip()}' already exists."
                ) from exc
            raise

        return MonitoringSession(
            session_id=session_id.strip(),
            started_at=start_ts,
            ended_at=None,
            interface=interface.strip(),
            status=norm_status,
            error_message=None,
            packets_processed=0,
        )

    def get_by_id(self, session_id: str) -> Optional[MonitoringSession]:
        """Retrieve a monitoring session by ``session_id``."""
        if not isinstance(session_id, str) or not session_id.strip():
            raise ValueError("session_id must be a non-empty string.")

        conn = self._db.connect()
        try:
            row = conn.execute(
                "SELECT * FROM monitoring_sessions WHERE session_id = ?;",
                (session_id.strip(),),
            ).fetchone()
            return _row_to_session(row) if row is not None else None
        except sqlite3.Error as exc:
            raise DatabaseError(
                f"Failed to fetch session '{session_id}': {exc}"
            ) from exc
        finally:
            conn.close()

    def get_current_session(self) -> Optional[MonitoringSession]:
        """Return the most recent active (``running`` or ``stopping``) session."""
        conn = self._db.connect()
        try:
            row = conn.execute(
                """
                SELECT * FROM monitoring_sessions
                WHERE status IN ('running', 'stopping')
                ORDER BY started_at DESC, session_id DESC
                LIMIT 1;
                """
            ).fetchone()
            return _row_to_session(row) if row is not None else None
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to fetch current session: {exc}") from exc
        finally:
            conn.close()

    def update_session(
        self,
        session_id: str,
        status: Optional[str] = None,
        packets_processed: Optional[int] = None,
        error_message: Optional[str] = None,
    ) -> MonitoringSession:
        """Update an active session's status, packet count, or error message."""
        if not isinstance(session_id, str) or not session_id.strip():
            raise ValueError("session_id must be a non-empty string.")
        if error_message is not None and not isinstance(error_message, str):
            raise ValueError("error_message must be a string or None.")
        if packets_processed is not None:
            if (
                isinstance(packets_processed, bool)
                or not isinstance(packets_processed, int)
                or packets_processed < 0
            ):
                raise ValueError(
                    "packets_processed must be a non-negative integer."
                )

        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM monitoring_sessions WHERE session_id = ?;",
                (session_id.strip(),),
            ).fetchone()
            if row is None:
                raise DatabaseError(f"Session '{session_id}' not found.")

            current = _row_to_session(row)
            next_status = (
                _validate_status(status) if status is not None else current.status
            )
            if (
                status is not None
                and next_status not in _ALLOWED_TRANSITIONS[current.status]
            ):
                raise ValueError(
                    f"Invalid session transition: {current.status} -> {next_status}"
                )

            next_packets = (
                packets_processed
                if packets_processed is not None
                else current.packets_processed
            )
            if next_packets < current.packets_processed:
                raise ValueError(
                    "packets_processed cannot decrease below the currently stored count."
                )
            next_error = (
                error_message
                if error_message is not None
                else current.error_message
            )

            conn.execute(
                """
                UPDATE monitoring_sessions
                SET status = ?, packets_processed = ?, error_message = ?
                WHERE session_id = ?;
                """,
                (next_status, next_packets, next_error, current.session_id),
            )
            return MonitoringSession(
                session_id=current.session_id,
                started_at=current.started_at,
                ended_at=current.ended_at,
                interface=current.interface,
                status=next_status,
                error_message=next_error,
                packets_processed=next_packets,
            )

    def finish_session(
        self,
        session_id: str,
        status: str = "stopped",
        ended_at: Optional[float] = None,
        error_message: Optional[str] = None,
        packets_processed: Optional[int] = None,
    ) -> MonitoringSession:
        """Transition an active session to a terminal state (``stopped`` or ``error``)."""
        if not isinstance(session_id, str) or not session_id.strip():
            raise ValueError("session_id must be a non-empty string.")
        norm_status = _validate_status(status)
        if norm_status not in TERMINAL_SESSION_STATUSES:
            raise ValueError(
                f"finish_session status must be one of {sorted(TERMINAL_SESSION_STATUSES)}."
            )
        if error_message is not None and not isinstance(error_message, str):
            raise ValueError("error_message must be a string or None.")
        if packets_processed is not None:
            if (
                isinstance(packets_processed, bool)
                or not isinstance(packets_processed, int)
                or packets_processed < 0
            ):
                raise ValueError(
                    "packets_processed must be a non-negative integer."
                )

        end_ts = (
            _validate_timestamp(ended_at, "ended_at")
            if ended_at is not None
            else time.time()
        )

        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM monitoring_sessions WHERE session_id = ?;",
                (session_id.strip(),),
            ).fetchone()
            if row is None:
                raise DatabaseError(f"Session '{session_id}' not found.")

            current = _row_to_session(row)
            if norm_status not in _ALLOWED_TRANSITIONS[current.status]:
                raise ValueError(
                    f"Invalid session transition: {current.status} -> {norm_status}"
                )
            if end_ts < current.started_at:
                raise ValueError(
                    "ended_at cannot be earlier than started_at."
                )

            next_packets = (
                packets_processed
                if packets_processed is not None
                else current.packets_processed
            )
            if next_packets < current.packets_processed:
                raise ValueError(
                    "packets_processed cannot decrease below the currently stored count."
                )
            next_error = (
                error_message
                if error_message is not None
                else current.error_message
            )

            conn.execute(
                """
                UPDATE monitoring_sessions
                SET status = ?, ended_at = ?, error_message = ?, packets_processed = ?
                WHERE session_id = ?;
                """,
                (
                    norm_status,
                    end_ts,
                    next_error,
                    next_packets,
                    current.session_id,
                ),
            )
            return MonitoringSession(
                session_id=current.session_id,
                started_at=current.started_at,
                ended_at=end_ts,
                interface=current.interface,
                status=norm_status,
                error_message=next_error,
                packets_processed=next_packets,
            )

    def list_sessions(
        self,
        status: Optional[str] = None,
        limit: int = DEFAULT_SESSION_LIMIT,
        offset: int = 0,
    ) -> list[MonitoringSession]:
        """List historical monitoring sessions ordered newest first."""
        _validate_pagination(limit, offset)
        where_sql = ""
        params: list[object] = []
        if status is not None:
            where_sql = "WHERE status = ?"
            params.append(_validate_status(status))
        params.extend([limit, offset])

        conn = self._db.connect()
        try:
            rows = conn.execute(
                f"""
                SELECT * FROM monitoring_sessions
                {where_sql}
                ORDER BY started_at DESC, session_id DESC
                LIMIT ? OFFSET ?;
                """,
                params,
            ).fetchall()
            return [_row_to_session(row) for row in rows]
        except sqlite3.Error as exc:
            raise DatabaseError(f"Failed to list sessions: {exc}") from exc
        finally:
            conn.close()

    def recover_stale_sessions(
        self,
        ended_at: Optional[float] = None,
        error_message: str = "Session interrupted by unexpected shutdown.",
    ) -> int:
        """Mark any orphaned ``running`` or ``stopping`` sessions as ``error``.

        Idempotent startup recovery operation: preserves all existing
        ``stopped``/``error`` sessions, historical counters, and metadata.
        """
        if not isinstance(error_message, str) or not error_message.strip():
            raise ValueError("error_message must be a non-empty string.")
        end_ts = (
            _validate_timestamp(ended_at, "ended_at")
            if ended_at is not None
            else time.time()
        )
        clean_msg = error_message.strip()

        with self._db.transaction() as conn:
            cursor = conn.execute(
                """
                UPDATE monitoring_sessions
                SET status = 'error',
                    ended_at = COALESCE(ended_at, MAX(started_at, ?)),
                    error_message = COALESCE(error_message, ?)
                WHERE status IN ('running', 'stopping');
                """,
                (end_ts, clean_msg),
            )
            return max(0, int(cursor.rowcount or 0))
