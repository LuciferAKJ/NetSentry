"""Configurable, bounded SQLite retention management for NetSentry."""

from dataclasses import dataclass, field
import logging
import math
import os
import sqlite3
import threading
import time
from typing import Mapping, Optional

from netsentry.storage.database import DatabaseError, DatabaseManager

logger = logging.getLogger(__name__)

DEFAULT_ALERTS_MAX_ROWS = 10_000
DEFAULT_ALERTS_MAX_AGE_SECONDS = 30.0 * 24.0 * 3600.0  # 30 days

DEFAULT_FLOWS_MAX_ROWS = 100_000
DEFAULT_FLOWS_MAX_AGE_SECONDS = 14.0 * 24.0 * 3600.0  # 14 days

DEFAULT_SESSIONS_MAX_ROWS = 1_000
DEFAULT_SESSIONS_MAX_AGE_SECONDS = 90.0 * 24.0 * 3600.0  # 90 days

DEFAULT_INCIDENTS_MAX_ROWS = 5_000
DEFAULT_INCIDENTS_MAX_AGE_SECONDS = 30.0 * 24.0 * 3600.0  # 30 days

DEFAULT_RETENTION_BATCH_SIZE = 500
DEFAULT_MAINTENANCE_INTERVAL_SECONDS = 300.0


def _validate_optional_positive_int(value: Optional[int], name: str) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be an integer >= 1 or None.")
    return value


def _validate_optional_positive_float(
    value: Optional[float], name: str
) -> Optional[float]:
    if value is None:
        return None
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ValueError(f"{name} must be a finite number > 0 or None.")
    return float(value)


@dataclass(frozen=True)
class TableRetentionPolicy:
    """Retention bounds for a single SQLite table."""

    max_rows: Optional[int] = None
    max_age_seconds: Optional[float] = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "max_rows",
            _validate_optional_positive_int(self.max_rows, "max_rows"),
        )
        object.__setattr__(
            self,
            "max_age_seconds",
            _validate_optional_positive_float(
                self.max_age_seconds, "max_age_seconds"
            ),
        )

    @property
    def is_enabled(self) -> bool:
        """Return True if either row-count or age retention is configured."""
        return self.max_rows is not None or self.max_age_seconds is not None


@dataclass(frozen=True)
class RetentionConfig:
    """Retention configuration across NetSentry SQLite tables."""

    enabled: bool = True
    alerts: TableRetentionPolicy = field(
        default_factory=lambda: TableRetentionPolicy(
            max_rows=DEFAULT_ALERTS_MAX_ROWS,
            max_age_seconds=DEFAULT_ALERTS_MAX_AGE_SECONDS,
        )
    )
    flows: TableRetentionPolicy = field(
        default_factory=lambda: TableRetentionPolicy(
            max_rows=DEFAULT_FLOWS_MAX_ROWS,
            max_age_seconds=DEFAULT_FLOWS_MAX_AGE_SECONDS,
        )
    )
    sessions: TableRetentionPolicy = field(
        default_factory=lambda: TableRetentionPolicy(
            max_rows=DEFAULT_SESSIONS_MAX_ROWS,
            max_age_seconds=DEFAULT_SESSIONS_MAX_AGE_SECONDS,
        )
    )
    incidents: TableRetentionPolicy = field(
        default_factory=lambda: TableRetentionPolicy(
            max_rows=DEFAULT_INCIDENTS_MAX_ROWS,
            max_age_seconds=DEFAULT_INCIDENTS_MAX_AGE_SECONDS,
        )
    )
    batch_size: int = DEFAULT_RETENTION_BATCH_SIZE
    maintenance_interval_seconds: Optional[float] = (
        DEFAULT_MAINTENANCE_INTERVAL_SECONDS
    )

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise TypeError("enabled must be a boolean.")
        for name, policy in (
            ("alerts", self.alerts),
            ("flows", self.flows),
            ("sessions", self.sessions),
            ("incidents", self.incidents),
        ):
            if not isinstance(policy, TableRetentionPolicy):
                raise TypeError(
                    f"{name} must be a TableRetentionPolicy instance."
                )
        validated_batch = _validate_optional_positive_int(
            self.batch_size, "batch_size"
        )
        assert validated_batch is not None
        object.__setattr__(self, "batch_size", validated_batch)
        object.__setattr__(
            self,
            "maintenance_interval_seconds",
            _validate_optional_positive_float(
                self.maintenance_interval_seconds,
                "maintenance_interval_seconds",
            ),
        )

    @classmethod
    def disabled(cls) -> "RetentionConfig":
        """Return a configuration with retention explicitly disabled."""
        return cls(
            enabled=False,
            alerts=TableRetentionPolicy(),
            flows=TableRetentionPolicy(),
            sessions=TableRetentionPolicy(),
            maintenance_interval_seconds=None,
        )

    @classmethod
    def from_env(
        cls, environ: Optional[Mapping[str, str]] = None
    ) -> "RetentionConfig":
        """Build a ``RetentionConfig`` with optional environment overrides."""
        env = os.environ if environ is None else environ

        def _parse_bool(key: str, default: bool) -> bool:
            raw = env.get(key)
            if raw is None or not raw.strip():
                return default
            norm = raw.strip().lower()
            if norm in {"1", "true", "yes", "on"}:
                return True
            if norm in {"0", "false", "no", "off"}:
                return False
            raise ValueError(f"Invalid boolean for {key}: {raw!r}")

        def _parse_opt_int(key: str, default: Optional[int]) -> Optional[int]:
            raw = env.get(key)
            if raw is None or not raw.strip():
                return default
            if raw.strip().lower() in {"none", "off", "unlimited", "0"}:
                return None
            return int(raw.strip())

        def _parse_opt_float(
            key: str, default: Optional[float]
        ) -> Optional[float]:
            raw = env.get(key)
            if raw is None or not raw.strip():
                return default
            if raw.strip().lower() in {"none", "off", "unlimited", "0"}:
                return None
            return float(raw.strip())

        enabled = _parse_bool("NETSENTRY_RETENTION_ENABLED", True)
        batch_size = _parse_opt_int(
            "NETSENTRY_RETENTION_BATCH_SIZE", DEFAULT_RETENTION_BATCH_SIZE
        )
        if batch_size is None:
            batch_size = DEFAULT_RETENTION_BATCH_SIZE

        return cls(
            enabled=enabled,
            alerts=TableRetentionPolicy(
                max_rows=_parse_opt_int(
                    "NETSENTRY_RETENTION_ALERTS_MAX_ROWS",
                    DEFAULT_ALERTS_MAX_ROWS,
                ),
                max_age_seconds=_parse_opt_float(
                    "NETSENTRY_RETENTION_ALERTS_MAX_AGE_SECONDS",
                    DEFAULT_ALERTS_MAX_AGE_SECONDS,
                ),
            ),
            flows=TableRetentionPolicy(
                max_rows=_parse_opt_int(
                    "NETSENTRY_RETENTION_FLOWS_MAX_ROWS",
                    DEFAULT_FLOWS_MAX_ROWS,
                ),
                max_age_seconds=_parse_opt_float(
                    "NETSENTRY_RETENTION_FLOWS_MAX_AGE_SECONDS",
                    DEFAULT_FLOWS_MAX_AGE_SECONDS,
                ),
            ),
            sessions=TableRetentionPolicy(
                max_rows=_parse_opt_int(
                    "NETSENTRY_RETENTION_SESSIONS_MAX_ROWS",
                    DEFAULT_SESSIONS_MAX_ROWS,
                ),
                max_age_seconds=_parse_opt_float(
                    "NETSENTRY_RETENTION_SESSIONS_MAX_AGE_SECONDS",
                    DEFAULT_SESSIONS_MAX_AGE_SECONDS,
                ),
            ),
            batch_size=batch_size,
            maintenance_interval_seconds=_parse_opt_float(
                "NETSENTRY_RETENTION_INTERVAL_SECONDS",
                DEFAULT_MAINTENANCE_INTERVAL_SECONDS,
            ),
        )


@dataclass(frozen=True)
class TableCleanupStats:
    """Cleanup telemetry for a single table."""

    table: str
    rows_examined: int
    rows_deleted: int
    batches_executed: int
    duration_seconds: float


@dataclass(frozen=True)
class RetentionReport:
    """Structured summary returned by ``RetentionManager.run_cleanup``."""

    enabled: bool
    executed_at: float
    duration_seconds: float
    tables: dict[str, TableCleanupStats]

    @property
    def total_rows_deleted(self) -> int:
        """Return the total number of rows deleted across all tables."""
        return sum(stat.rows_deleted for stat in self.tables.values())


@dataclass(frozen=True)
class _TableCleanupSpec:
    table: str
    count_sql: str
    age_delete_sql: str
    row_limit_delete_sql: str


_TABLE_SPECS: dict[str, _TableCleanupSpec] = {
    "alerts": _TableCleanupSpec(
        table="alerts",
        count_sql="SELECT COUNT(*) AS cnt FROM alerts;",
        age_delete_sql="""
            DELETE FROM alerts
            WHERE alert_id IN (
                SELECT alert_id FROM alerts
                WHERE COALESCE(last_seen, timestamp) < ?
                ORDER BY COALESCE(last_seen, timestamp) ASC, alert_id ASC
                LIMIT ?
            );
        """,
        row_limit_delete_sql="""
            DELETE FROM alerts
            WHERE alert_id IN (
                SELECT alert_id FROM alerts
                ORDER BY COALESCE(last_seen, timestamp) DESC, alert_id DESC
                LIMIT ? OFFSET ?
            );
        """,
    ),
    "flows": _TableCleanupSpec(
        table="flows",
        count_sql="SELECT COUNT(*) AS cnt FROM flows;",
        age_delete_sql="""
            DELETE FROM flows
            WHERE id IN (
                SELECT id FROM flows
                WHERE last_seen < ?
                ORDER BY last_seen ASC, id ASC
                LIMIT ?
            );
        """,
        row_limit_delete_sql="""
            DELETE FROM flows
            WHERE id IN (
                SELECT id FROM flows
                ORDER BY last_seen DESC, id DESC
                LIMIT ? OFFSET ?
            );
        """,
    ),
    # Active sessions ('running', 'stopping') are strictly excluded from pruning.
    "monitoring_sessions": _TableCleanupSpec(
        table="monitoring_sessions",
        count_sql=(
            "SELECT COUNT(*) AS cnt FROM monitoring_sessions "
            "WHERE status IN ('stopped', 'error');"
        ),
        age_delete_sql="""
            DELETE FROM monitoring_sessions
            WHERE session_id IN (
                SELECT session_id FROM monitoring_sessions
                WHERE status IN ('stopped', 'error')
                  AND COALESCE(ended_at, started_at) < ?
                ORDER BY COALESCE(ended_at, started_at) ASC, started_at ASC, session_id ASC
                LIMIT ?
            );
        """,
        row_limit_delete_sql="""
            DELETE FROM monitoring_sessions
            WHERE session_id IN (
                SELECT session_id FROM monitoring_sessions
                WHERE status IN ('stopped', 'error')
                ORDER BY COALESCE(ended_at, started_at) DESC, started_at DESC, session_id DESC
                LIMIT ? OFFSET ?
            );
        """,
    ),
    "incidents": _TableCleanupSpec(
        table="incidents",
        count_sql="SELECT COUNT(*) AS cnt FROM incidents;",
        age_delete_sql="""
            DELETE FROM incidents
            WHERE incident_id IN (
                SELECT incident_id FROM incidents
                WHERE last_seen < ?
                ORDER BY last_seen ASC, incident_id ASC
                LIMIT ?
            );
        """,
        row_limit_delete_sql="""
            DELETE FROM incidents
            WHERE incident_id IN (
                SELECT incident_id FROM incidents
                ORDER BY last_seen DESC, incident_id DESC
                LIMIT ? OFFSET ?
            );
        """,
    ),
}


class RetentionManager:
    """Executes bounded, deterministic SQLite retention cleanup."""

    def __init__(
        self,
        db_manager: DatabaseManager,
        config: Optional[RetentionConfig] = None,
    ) -> None:
        if not isinstance(db_manager, DatabaseManager):
            raise TypeError("db_manager must be a DatabaseManager instance.")
        if config is not None and not isinstance(config, RetentionConfig):
            raise TypeError("config must be a RetentionConfig instance or None.")

        self._db = db_manager
        self.config = config if config is not None else RetentionConfig()
        self._lock = threading.Lock()
        self._last_cleanup_at: Optional[float] = None
        self._last_report: Optional[RetentionReport] = None

    @property
    def last_cleanup_at(self) -> Optional[float]:
        """Return the wall-clock timestamp of the most recent cleanup run."""
        return self._last_cleanup_at

    @property
    def last_report(self) -> Optional[RetentionReport]:
        """Return the ``RetentionReport`` from the most recent cleanup run."""
        return self._last_report

    def should_run_maintenance(self, now: Optional[float] = None) -> bool:
        """Return True if retention is enabled and the maintenance interval elapsed."""
        if not self.config.enabled:
            return False
        interval = self.config.maintenance_interval_seconds
        if interval is None:
            return False
        current_ts = time.time() if now is None else float(now)
        if self._last_cleanup_at is None:
            return True
        return (current_ts - self._last_cleanup_at) >= interval

    def _count_rows(self, sql: str) -> int:
        conn = self._db.connect()
        try:
            row = conn.execute(sql).fetchone()
            return int(row["cnt"]) if row is not None else 0
        except sqlite3.Error as exc:
            raise DatabaseError(
                f"Failed to count rows during retention cleanup: {exc}"
            ) from exc
        finally:
            conn.close()

    def _run_batch_delete(self, sql: str, params: tuple[object, ...]) -> int:
        with self._db.transaction() as conn:
            cursor = conn.execute(sql, params)
            return max(0, int(cursor.rowcount or 0))

    def _cleanup_table(
        self,
        spec: _TableCleanupSpec,
        policy: TableRetentionPolicy,
        now_ts: float,
    ) -> TableCleanupStats:
        start = time.perf_counter()
        examined = self._count_rows(spec.count_sql)
        if examined == 0 or not policy.is_enabled:
            return TableCleanupStats(
                table=spec.table,
                rows_examined=examined,
                rows_deleted=0,
                batches_executed=0,
                duration_seconds=round(time.perf_counter() - start, 6),
            )

        deleted = 0
        batches = 0
        batch_size = self.config.batch_size

        if policy.max_age_seconds is not None:
            cutoff = now_ts - policy.max_age_seconds
            while True:
                removed = self._run_batch_delete(
                    spec.age_delete_sql, (cutoff, batch_size)
                )
                if removed <= 0:
                    break
                deleted += removed
                batches += 1

        if policy.max_rows is not None:
            while True:
                removed = self._run_batch_delete(
                    spec.row_limit_delete_sql, (batch_size, policy.max_rows)
                )
                if removed <= 0:
                    break
                deleted += removed
                batches += 1

        return TableCleanupStats(
            table=spec.table,
            rows_examined=examined,
            rows_deleted=deleted,
            batches_executed=batches,
            duration_seconds=round(time.perf_counter() - start, 6),
        )

    def run_cleanup(self, now: Optional[float] = None) -> RetentionReport:
        """Execute bounded retention across alerts, flows, and completed sessions."""
        if now is not None and (
            isinstance(now, bool)
            or not isinstance(now, (int, float))
            or not math.isfinite(now)
            or now < 0
        ):
            raise ValueError("now must be a finite non-negative number or None.")

        now_ts = time.time() if now is None else float(now)

        with self._lock:
            start = time.perf_counter()
            if not self.config.enabled:
                report = RetentionReport(
                    enabled=False,
                    executed_at=now_ts,
                    duration_seconds=round(time.perf_counter() - start, 6),
                    tables={
                        table_name: TableCleanupStats(
                            table=table_name,
                            rows_examined=0,
                            rows_deleted=0,
                            batches_executed=0,
                            duration_seconds=0.0,
                        )
                        for table_name in (
                            "alerts",
                            "flows",
                            "monitoring_sessions",
                            "incidents",
                        )
                    },
                )
                self._last_cleanup_at = now_ts
                self._last_report = report
                return report

            policies = (
                ("alerts", self.config.alerts),
                ("flows", self.config.flows),
                ("monitoring_sessions", self.config.sessions),
                ("incidents", self.config.incidents),
            )
            table_stats: dict[str, TableCleanupStats] = {}
            for table_name, policy in policies:
                table_stats[table_name] = self._cleanup_table(
                    _TABLE_SPECS[table_name], policy, now_ts
                )

            if table_stats["alerts"].rows_deleted > 0:
                with self._db.transaction() as conn:
                    conn.execute(
                        """
                        UPDATE incidents
                        SET alert_count = (
                            SELECT COUNT(*)
                            FROM incident_alerts ia
                            WHERE ia.incident_id = incidents.incident_id
                        );
                        """
                    )

            report = RetentionReport(
                enabled=True,
                executed_at=now_ts,
                duration_seconds=round(time.perf_counter() - start, 6),
                tables=table_stats,
            )
            self._last_cleanup_at = now_ts
            self._last_report = report

            if report.total_rows_deleted > 0:
                logger.info(
                    "SQLite retention cleanup removed %d row(s) in %.4fs "
                    "(alerts=%d, flows=%d, monitoring_sessions=%d, incidents=%d).",
                    report.total_rows_deleted,
                    report.duration_seconds,
                    table_stats["alerts"].rows_deleted,
                    table_stats["flows"].rows_deleted,
                    table_stats["monitoring_sessions"].rows_deleted,
                    table_stats["incidents"].rows_deleted,
                )
            return report

    def run_maintenance_if_due(
        self, now: Optional[float] = None
    ) -> Optional[RetentionReport]:
        """Run retention cleanup only if enabled and the maintenance interval elapsed."""
        if not self.should_run_maintenance(now=now):
            return None
        return self.run_cleanup(now=now)
