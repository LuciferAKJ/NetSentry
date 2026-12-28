"""Local-only alert/incident export and SQLite diagnostics/maintenance (M23).

All operations are strictly local, metadata-only, and non-destructive by default.
Diagnostics and exports never mutate stored alerts or incidents, never run
``VACUUM`` automatically, and never delete database, WAL, or SHM files.
"""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
from typing import Any, Optional, Union
import uuid

from netsentry.storage.alert_repository import (
    MAX_ALERT_LIMIT,
    AlertRepository,
)
from netsentry.storage.database import (
    DEFAULT_BUSY_TIMEOUT_MS,
    DEFAULT_DB_PATH,
    DatabaseError,
    DatabaseManager,
)
from netsentry.storage.incident_repository import (
    MAX_INCIDENT_LIMIT,
    IncidentRepository,
)

EXPORT_SCHEMA_VERSION = "netsentry.export.v1"
DEFAULT_EXPORT_LIMIT = 10_000
MAX_EXPORT_LIMIT = 50_000

VALID_EXPORT_FORMATS = frozenset({"json", "csv"})
VALID_CHECKPOINT_MODES = frozenset({"PASSIVE", "FULL", "RESTART", "TRUNCATE"})

ALERT_EXPORT_FIELDS: tuple[str, ...] = (
    "alert_id",
    "rule_id",
    "title",
    "description",
    "severity",
    "status",
    "source_ip",
    "destination_ip",
    "timestamp",
    "first_seen",
    "last_seen",
    "occurrence_count",
    "feedback",
    "feedback_note",
    "feedback_updated_at",
    "evidence_json",
)

INCIDENT_EXPORT_FIELDS: tuple[str, ...] = (
    "incident_id",
    "title",
    "description",
    "severity",
    "status",
    "confidence",
    "primary_source_ip",
    "primary_destination_ip",
    "alert_count",
    "first_seen",
    "last_seen",
    "created_at",
    "updated_at",
    "correlation_reasons_json",
    "evidence_summary_json",
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _resolve_db_path(db_path: Optional[Union[str, Path]] = None) -> Path:
    if db_path is None:
        return DEFAULT_DB_PATH
    if not isinstance(db_path, (str, Path)):
        raise TypeError("db_path must be a string, Path, or None.")
    raw = str(db_path).strip()
    if not raw:
        raise ValueError("db_path cannot be empty.")
    if raw.lower() == ":memory:":
        raise ValueError("In-memory ':memory:' databases are not supported.")
    return Path(raw).resolve()


def _validate_output_path(output_path: Union[str, Path]) -> Path:
    if not isinstance(output_path, (str, Path)):
        raise TypeError("output_path must be a string or Path.")
    raw = str(output_path).strip()
    if not raw:
        raise ValueError("output_path cannot be empty.")
    target = Path(raw)
    if target.exists() and target.is_dir():
        raise ValueError(f"output_path points to a directory: {target}")
    return target


def _validate_export_options(
    export_format: str, max_records: int
) -> tuple[str, int]:
    if not isinstance(export_format, str) or not export_format.strip():
        raise ValueError("export_format must be 'json' or 'csv'.")
    fmt = export_format.strip().lower()
    if fmt not in VALID_EXPORT_FORMATS:
        raise ValueError(
            f"Unsupported export_format {export_format!r}; expected 'json' or 'csv'."
        )
    if isinstance(max_records, bool) or not isinstance(max_records, int):
        raise ValueError("max_records must be an integer.")
    if max_records < 1 or max_records > MAX_EXPORT_LIMIT:
        raise ValueError(
            f"max_records must be between 1 and {MAX_EXPORT_LIMIT}."
        )
    return fmt, max_records


def _atomic_write_text(
    destination: Path,
    write_fn: Any,
    *,
    overwrite: bool = False,
) -> Path:
    if not overwrite and destination.exists():
        raise FileExistsError(
            f"Destination already exists (pass overwrite=True / --overwrite to replace): {destination}"
        )
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = destination.parent / f".{destination.name}.tmp-{uuid.uuid4().hex}"
    try:
        with tmp_path.open("w", encoding="utf-8", newline="") as handle:
            write_fn(handle)
            handle.flush()
            os.fsync(handle.fileno())
        if overwrite:
            os.replace(tmp_path, destination)
        else:
            os.link(tmp_path, destination)
        return destination
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _open_readonly_sqlite(
    db_path: Path, *, busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS
) -> sqlite3.Connection:
    uri = db_path.as_uri() + "?mode=ro"
    conn = sqlite3.connect(
        uri,
        uri=True,
        timeout=busy_timeout_ms / 1000.0,
        isolation_level=None,
    )
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA busy_timeout = {busy_timeout_ms};")
    return conn


def _has_active_monitoring_session(conn: sqlite3.Connection) -> bool:
    tbl = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='monitoring_sessions';"
    ).fetchone()
    if tbl is None:
        return False
    row = conn.execute(
        "SELECT 1 FROM monitoring_sessions WHERE status IN ('running', 'stopping') LIMIT 1;"
    ).fetchone()
    return row is not None


def export_alerts(
    output_path: Union[str, Path],
    *,
    db_path: Optional[Union[str, Path]] = None,
    export_format: str = "json",
    max_records: int = DEFAULT_EXPORT_LIMIT,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Export stored alerts from SQLite to JSON or CSV without mutating DB."""
    fmt, limit = _validate_export_options(export_format, max_records)
    dest = _validate_output_path(output_path)
    resolved_db = _resolve_db_path(db_path)
    if not resolved_db.exists():
        raise DatabaseError(f"Database file does not exist: {resolved_db}")

    db = DatabaseManager(db_path=resolved_db)
    repo = AlertRepository(db)

    records: list[dict[str, Any]] = []
    offset = 0
    truncated = False
    while len(records) < limit:
        remaining = limit - len(records)
        page_size = min(MAX_ALERT_LIMIT, remaining + 1)
        batch = repo.list_alerts(limit=min(MAX_ALERT_LIMIT, page_size), offset=offset)
        if not batch:
            break
        for alert in batch:
            if len(records) >= limit:
                truncated = True
                break
            records.append(
                {
                    "alert_id": alert.alert_id,
                    "rule_id": alert.rule_id,
                    "title": alert.title,
                    "description": alert.description,
                    "severity": alert.severity.value,
                    "status": alert.status.value,
                    "source_ip": alert.source_ip,
                    "destination_ip": alert.destination_ip,
                    "timestamp": alert.timestamp,
                    "first_seen": alert.first_seen,
                    "last_seen": alert.last_seen,
                    "occurrence_count": alert.occurrence_count,
                    "feedback": alert.feedback.value,
                    "feedback_note": alert.feedback_note,
                    "feedback_updated_at": alert.feedback_updated_at,
                    "evidence_json": json.dumps(alert.evidence, sort_keys=True),
                }
            )
        if truncated or len(batch) < min(MAX_ALERT_LIMIT, page_size):
            break
        offset += len(batch)

    if not truncated and len(records) == limit:
        extra = repo.list_alerts(limit=1, offset=offset)
        if extra:
            truncated = True

    exported_at = _utc_now_iso()
    if fmt == "json":
        payload = {
            "schema_version": EXPORT_SCHEMA_VERSION,
            "resource": "alerts",
            "exported_at_utc": exported_at,
            "database_path": str(resolved_db),
            "count": len(records),
            "max_records": limit,
            "truncated": truncated,
            "records": records,
        }
        _atomic_write_text(
            dest,
            lambda h: json.dump(payload, h, indent=2, ensure_ascii=False)
            or h.write("\n"),
            overwrite=overwrite,
        )
    else:
        def _write_csv(handle: Any) -> None:
            writer = csv.DictWriter(
                handle, fieldnames=ALERT_EXPORT_FIELDS, extrasaction="ignore"
            )
            writer.writeheader()
            for row in records:
                writer.writerow(row)

        _atomic_write_text(dest, _write_csv, overwrite=overwrite)

    return {
        "resource": "alerts",
        "format": fmt,
        "output_path": str(dest),
        "count": len(records),
        "truncated": truncated,
        "exported_at_utc": exported_at,
    }


def export_incidents(
    output_path: Union[str, Path],
    *,
    db_path: Optional[Union[str, Path]] = None,
    export_format: str = "json",
    max_records: int = DEFAULT_EXPORT_LIMIT,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Export stored incidents from SQLite to JSON or CSV without mutating DB."""
    fmt, limit = _validate_export_options(export_format, max_records)
    dest = _validate_output_path(output_path)
    resolved_db = _resolve_db_path(db_path)
    if not resolved_db.exists():
        raise DatabaseError(f"Database file does not exist: {resolved_db}")

    db = DatabaseManager(db_path=resolved_db)
    repo = IncidentRepository(db)

    records: list[dict[str, Any]] = []
    offset = 0
    truncated = False
    while len(records) < limit:
        remaining = limit - len(records)
        page_size = min(MAX_INCIDENT_LIMIT, remaining + 1)
        batch = repo.list_incidents(
            limit=min(MAX_INCIDENT_LIMIT, page_size), offset=offset
        )
        if not batch:
            break
        for inc in batch:
            if len(records) >= limit:
                truncated = True
                break
            records.append(
                {
                    "incident_id": inc.incident_id,
                    "title": inc.title,
                    "description": inc.description,
                    "severity": inc.severity.value,
                    "status": inc.status.value,
                    "confidence": inc.confidence.value,
                    "primary_source_ip": inc.primary_source_ip,
                    "primary_destination_ip": inc.primary_destination_ip,
                    "alert_count": int(inc.alert_count),
                    "first_seen": inc.first_seen,
                    "last_seen": inc.last_seen,
                    "created_at": inc.created_at,
                    "updated_at": inc.updated_at,
                    "correlation_reasons_json": json.dumps(inc.correlation_reasons),
                    "evidence_summary_json": json.dumps(
                        inc.evidence_summary, sort_keys=True
                    ),
                }
            )
        if truncated or len(batch) < min(MAX_INCIDENT_LIMIT, page_size):
            break
        offset += len(batch)

    if not truncated and len(records) == limit:
        extra = repo.list_incidents(limit=1, offset=offset)
        if extra:
            truncated = True

    exported_at = _utc_now_iso()
    if fmt == "json":
        payload = {
            "schema_version": EXPORT_SCHEMA_VERSION,
            "resource": "incidents",
            "exported_at_utc": exported_at,
            "database_path": str(resolved_db),
            "count": len(records),
            "max_records": limit,
            "truncated": truncated,
            "records": records,
        }
        _atomic_write_text(
            dest,
            lambda h: json.dump(payload, h, indent=2, ensure_ascii=False)
            or h.write("\n"),
            overwrite=overwrite,
        )
    else:
        def _write_csv(handle: Any) -> None:
            writer = csv.DictWriter(
                handle, fieldnames=INCIDENT_EXPORT_FIELDS, extrasaction="ignore"
            )
            writer.writeheader()
            for row in records:
                writer.writerow(row)

        _atomic_write_text(dest, _write_csv, overwrite=overwrite)

    return {
        "resource": "incidents",
        "format": fmt,
        "output_path": str(dest),
        "count": len(records),
        "truncated": truncated,
        "exported_at_utc": exported_at,
    }


def inspect_database_health(
    *,
    db_path: Optional[Union[str, Path]] = None,
    include_integrity_check: bool = False,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
) -> dict[str, Any]:
    """Read-only SQLite diagnostics without creating or mutating the database."""
    resolved_db = _resolve_db_path(db_path)
    wal_path = Path(f"{resolved_db}-wal")
    shm_path = Path(f"{resolved_db}-shm")
    wal_exists = wal_path.exists()
    wal_size = wal_path.stat().st_size if wal_exists else 0

    if not resolved_db.exists():
        return {
            "operation": "db_diagnostics",
            "read_only": True,
            "status": "failed",
            "database_path": str(resolved_db),
            "exists": False,
            "size_bytes": 0,
            "wal_exists": wal_exists,
            "wal_size_bytes": wal_size,
            "shm_exists": shm_path.exists(),
            "sqlite_version": sqlite3.sqlite_version,
            "journal_mode": None,
            "active_monitoring_session": False,
            "integrity_check": None,
            "warnings": [],
            "error": f"Database file does not exist: {resolved_db}",
        }

    db_size = resolved_db.stat().st_size
    warnings: list[str] = []
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = _open_readonly_sqlite(resolved_db, busy_timeout_ms=busy_timeout_ms)
        jm_row = conn.execute("PRAGMA journal_mode;").fetchone()
        journal_mode = str(jm_row[0]).lower() if jm_row else None
        page_size_row = conn.execute("PRAGMA page_size;").fetchone()
        page_count_row = conn.execute("PRAGMA page_count;").fetchone()
        active_session = _has_active_monitoring_session(conn)

        integrity_res: Optional[dict[str, Any]] = None
        if include_integrity_check:
            rows = conn.execute("PRAGMA integrity_check;").fetchall()
            messages = [str(r[0]) for r in rows]
            passed = messages == ["ok"]
            integrity_res = {"passed": passed, "messages": messages}
            if not passed:
                return {
                    "operation": "db_diagnostics",
                    "read_only": True,
                    "status": "failed",
                    "database_path": str(resolved_db),
                    "exists": True,
                    "size_bytes": db_size,
                    "wal_exists": wal_exists,
                    "wal_size_bytes": wal_size,
                    "shm_exists": shm_path.exists(),
                    "sqlite_version": sqlite3.sqlite_version,
                    "journal_mode": journal_mode,
                    "page_size": int(page_size_row[0]) if page_size_row else None,
                    "page_count": int(page_count_row[0]) if page_count_row else None,
                    "active_monitoring_session": active_session,
                    "integrity_check": integrity_res,
                    "warnings": warnings,
                    "error": f"SQLite integrity_check failed: {messages[0] if messages else 'unknown'}",
                }

        if journal_mode != "wal":
            warnings.append(f"Journal mode is {journal_mode!r}; expected 'wal'.")
        if active_session:
            warnings.append("An active monitoring session ('running'/'stopping') is recorded.")

        status = "warning" if warnings else "healthy"
        return {
            "operation": "db_diagnostics",
            "read_only": True,
            "status": status,
            "database_path": str(resolved_db),
            "exists": True,
            "size_bytes": db_size,
            "wal_exists": wal_exists,
            "wal_size_bytes": wal_size,
            "shm_exists": shm_path.exists(),
            "sqlite_version": sqlite3.sqlite_version,
            "journal_mode": journal_mode,
            "page_size": int(page_size_row[0]) if page_size_row else None,
            "page_count": int(page_count_row[0]) if page_count_row else None,
            "active_monitoring_session": active_session,
            "integrity_check": integrity_res,
            "warnings": warnings,
            "error": None,
        }
    except sqlite3.Error as exc:
        return {
            "operation": "db_diagnostics",
            "read_only": True,
            "status": "failed",
            "database_path": str(resolved_db),
            "exists": True,
            "size_bytes": db_size,
            "wal_exists": wal_exists,
            "wal_size_bytes": wal_size,
            "shm_exists": shm_path.exists(),
            "sqlite_version": sqlite3.sqlite_version,
            "journal_mode": None,
            "active_monitoring_session": False,
            "integrity_check": None,
            "warnings": warnings,
            "error": f"SQLite diagnostics failed: {exc}",
        }
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass


def run_database_integrity_check(
    *,
    db_path: Optional[Union[str, Path]] = None,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
) -> dict[str, Any]:
    """Run read-only ``PRAGMA integrity_check`` via ``inspect_database_health``."""
    return inspect_database_health(
        db_path=db_path,
        include_integrity_check=True,
        busy_timeout_ms=busy_timeout_ms,
    )


def run_wal_checkpoint(
    *,
    db_path: Optional[Union[str, Path]] = None,
    mode: str = "PASSIVE",
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
) -> dict[str, Any]:
    """Explicitly run ``PRAGMA wal_checkpoint(<MODE>)`` when safe to do so."""
    if not isinstance(mode, str) or not mode.strip():
        raise ValueError("checkpoint mode must be one of PASSIVE, FULL, RESTART, TRUNCATE.")
    norm_mode = mode.strip().upper()
    if norm_mode not in VALID_CHECKPOINT_MODES:
        raise ValueError(
            f"Unsupported checkpoint mode {mode!r}; expected one of {sorted(VALID_CHECKPOINT_MODES)}."
        )

    resolved_db = _resolve_db_path(db_path)
    if not resolved_db.exists():
        return {
            "operation": "wal_checkpoint",
            "read_only": False,
            "status": "failed",
            "mode": norm_mode,
            "database_path": str(resolved_db),
            "busy": None,
            "log_frames": None,
            "checkpointed_frames": None,
            "error": f"Database file does not exist: {resolved_db}",
        }

    conn: Optional[sqlite3.Connection] = None
    try:
        conn = sqlite3.connect(
            str(resolved_db),
            timeout=busy_timeout_ms / 1000.0,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout = {busy_timeout_ms};")
        if _has_active_monitoring_session(conn):
            return {
                "operation": "wal_checkpoint",
                "read_only": False,
                "status": "refused",
                "mode": norm_mode,
                "database_path": str(resolved_db),
                "busy": None,
                "log_frames": None,
                "checkpointed_frames": None,
                "error": "Active monitoring session detected; stop monitoring before running WAL checkpoint.",
            }
        jm_row = conn.execute("PRAGMA journal_mode;").fetchone()
        jm = str(jm_row[0]).lower() if jm_row else None
        if jm != "wal":
            return {
                "operation": "wal_checkpoint",
                "read_only": False,
                "status": "refused",
                "mode": norm_mode,
                "database_path": str(resolved_db),
                "busy": None,
                "log_frames": None,
                "checkpointed_frames": None,
                "error": f"Database journal_mode is {jm!r}; WAL checkpoint requires 'wal' mode.",
            }

        row = conn.execute(f"PRAGMA wal_checkpoint({norm_mode});").fetchone()
        busy = int(row[0]) if row else None
        log_frames = int(row[1]) if row else None
        checkpointed = int(row[2]) if row else None
        status = "warning" if busy else "completed"
        return {
            "operation": "wal_checkpoint",
            "read_only": False,
            "status": status,
            "mode": norm_mode,
            "database_path": str(resolved_db),
            "busy": busy,
            "log_frames": log_frames,
            "checkpointed_frames": checkpointed,
            "error": (
                "WAL checkpoint reported busy=1; some frames could not be checkpointed."
                if busy
                else None
            ),
        }
    except sqlite3.Error as exc:
        return {
            "operation": "wal_checkpoint",
            "read_only": False,
            "status": "failed",
            "mode": norm_mode,
            "database_path": str(resolved_db),
            "busy": None,
            "log_frames": None,
            "checkpointed_frames": None,
            "error": f"WAL checkpoint failed: {exc}",
        }
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass
