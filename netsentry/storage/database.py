"""SQLite database foundation, migrations, and connection management for NetSentry.

Provides thread-safe independent connections, WAL journal mode, foreign-key
enforcement, parameterized transaction management, and ordered transactional
schema migrations.
"""

from contextlib import contextmanager
import logging
from pathlib import Path
import sqlite3
import time
from typing import Iterator, Optional, Union

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "netsentry.db"

SCHEMA_VERSION = 6
DEFAULT_BUSY_TIMEOUT_MS = 5000

_V1_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS schema_version (
        version INTEGER PRIMARY KEY,
        applied_at REAL NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS alerts (
        alert_id TEXT PRIMARY KEY,
        rule_id TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
        source_ip TEXT NOT NULL,
        destination_ip TEXT,
        timestamp REAL NOT NULL,
        evidence TEXT NOT NULL DEFAULT '{}',
        status TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'ACKNOWLEDGED', 'RESOLVED')),
        created_at REAL NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS flows (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        flow_key TEXT NOT NULL,
        source_ip TEXT NOT NULL,
        destination_ip TEXT NOT NULL,
        source_port INTEGER,
        destination_port INTEGER,
        protocol TEXT NOT NULL,
        first_seen REAL NOT NULL,
        last_seen REAL NOT NULL,
        flow_duration REAL NOT NULL,
        total_packets INTEGER NOT NULL,
        total_bytes INTEGER NOT NULL,
        forward_packets INTEGER NOT NULL,
        reverse_packets INTEGER NOT NULL,
        forward_bytes INTEGER NOT NULL,
        reverse_bytes INTEGER NOT NULL,
        avg_packet_size REAL NOT NULL,
        packets_per_second REAL NOT NULL,
        bytes_per_second REAL NOT NULL,
        created_at REAL NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS monitoring_sessions (
        session_id TEXT PRIMARY KEY,
        started_at REAL NOT NULL,
        ended_at REAL,
        interface TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('running', 'stopping', 'stopped', 'error')),
        error_message TEXT,
        packets_processed INTEGER NOT NULL DEFAULT 0
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts (timestamp);",
    "CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts (severity);",
    "CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts (status);",
    "CREATE INDEX IF NOT EXISTS idx_alerts_source_ip ON alerts (source_ip);",
    "CREATE INDEX IF NOT EXISTS idx_flows_last_seen ON flows (last_seen);",
    "CREATE INDEX IF NOT EXISTS idx_flows_endpoints ON flows (source_ip, destination_ip);",
    "CREATE INDEX IF NOT EXISTS idx_flows_protocol ON flows (protocol);",
    "CREATE INDEX IF NOT EXISTS idx_monitoring_sessions_started_at ON monitoring_sessions (started_at);",
)

_V2_MIGRATION_STATEMENTS: tuple[str, ...] = (
    "ALTER TABLE flows ADD COLUMN syn_count INTEGER NOT NULL DEFAULT 0;",
    "ALTER TABLE flows ADD COLUMN ack_count INTEGER NOT NULL DEFAULT 0;",
    "ALTER TABLE flows ADD COLUMN fin_count INTEGER NOT NULL DEFAULT 0;",
    "ALTER TABLE flows ADD COLUMN rst_count INTEGER NOT NULL DEFAULT 0;",
    "ALTER TABLE flows ADD COLUMN psh_count INTEGER NOT NULL DEFAULT 0;",
)

_V3_MIGRATION_STATEMENTS: tuple[str, ...] = (
    "CREATE INDEX IF NOT EXISTS idx_flows_destination_ip ON flows (destination_ip);",
    """
    CREATE TABLE IF NOT EXISTS alert_sequence (
        name TEXT PRIMARY KEY,
        last_value INTEGER NOT NULL DEFAULT 0
    );
    """,
    """
    INSERT OR IGNORE INTO alert_sequence (name, last_value)
    VALUES (
        'alerts',
        COALESCE(
            (
                SELECT MAX(CAST(SUBSTR(alert_id, 7) AS INTEGER))
                FROM alerts
                WHERE alert_id LIKE 'ALERT-%'
                  AND GLOB('[0-9]*', SUBSTR(alert_id, 7))
            ),
            0
        )
    );
    """,
)

_V4_MIGRATION_STATEMENTS: tuple[str, ...] = (
    "ALTER TABLE alerts ADD COLUMN occurrence_count INTEGER NOT NULL DEFAULT 1;",
    "ALTER TABLE alerts ADD COLUMN first_seen REAL;",
    "ALTER TABLE alerts ADD COLUMN last_seen REAL;",
    "UPDATE alerts SET first_seen = timestamp, last_seen = timestamp WHERE first_seen IS NULL OR last_seen IS NULL;",
    "CREATE INDEX IF NOT EXISTS idx_alerts_cooldown_lookup ON alerts (rule_id, source_ip, last_seen);",
)

_V5_MIGRATION_STATEMENTS: tuple[str, ...] = (
    "ALTER TABLE alerts ADD COLUMN feedback TEXT NOT NULL DEFAULT 'UNREVIEWED' CHECK (feedback IN ('UNREVIEWED', 'CONFIRMED_SUSPICIOUS', 'BENIGN_FALSE_POSITIVE', 'UNCERTAIN'));",
    "ALTER TABLE alerts ADD COLUMN feedback_note TEXT;",
    "ALTER TABLE alerts ADD COLUMN feedback_updated_at REAL;",
    "CREATE INDEX IF NOT EXISTS idx_alerts_feedback ON alerts (feedback);",
)

_V6_MIGRATION_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS incidents (
        incident_id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
        status TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'ACKNOWLEDGED', 'RESOLVED')),
        confidence TEXT NOT NULL CHECK (confidence IN ('LOW', 'MEDIUM', 'HIGH')),
        primary_source_ip TEXT,
        primary_destination_ip TEXT,
        correlation_reasons TEXT NOT NULL DEFAULT '[]',
        evidence_summary TEXT NOT NULL DEFAULT '{}',
        alert_count INTEGER NOT NULL DEFAULT 0,
        first_seen REAL NOT NULL,
        last_seen REAL NOT NULL,
        created_at REAL NOT NULL,
        updated_at REAL NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS incident_alerts (
        incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
        alert_id TEXT NOT NULL UNIQUE REFERENCES alerts(alert_id) ON DELETE CASCADE,
        linked_at REAL NOT NULL,
        link_reason TEXT NOT NULL,
        PRIMARY KEY (incident_id, alert_id)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents (status);",
    "CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents (severity);",
    "CREATE INDEX IF NOT EXISTS idx_incidents_last_seen ON incidents (last_seen);",
    "CREATE INDEX IF NOT EXISTS idx_incident_alerts_incident_id ON incident_alerts (incident_id);",
    "INSERT OR IGNORE INTO alert_sequence (name, last_value) VALUES ('incidents', 0);",
)

MIGRATIONS: dict[int, tuple[str, ...]] = {
    1: _V1_SCHEMA_STATEMENTS,
    2: _V2_MIGRATION_STATEMENTS,
    3: _V3_MIGRATION_STATEMENTS,
    4: _V4_MIGRATION_STATEMENTS,
    5: _V5_MIGRATION_STATEMENTS,
    6: _V6_MIGRATION_STATEMENTS,
}


class DatabaseError(RuntimeError):
    """Raised when a NetSentry SQLite database operation fails."""


class DatabaseManager:
    """Manages SQLite connections, pragmas, transactions, and migrations."""

    def __init__(
        self,
        db_path: Optional[Union[str, Path]] = None,
        busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    ) -> None:
        if isinstance(busy_timeout_ms, bool) or not isinstance(
            busy_timeout_ms, int
        ):
            raise TypeError("busy_timeout_ms must be a non-negative integer.")
        if busy_timeout_ms < 0:
            raise ValueError("busy_timeout_ms must be a non-negative integer.")

        if db_path is not None:
            if not isinstance(db_path, (str, Path)):
                raise TypeError("db_path must be a string, Path, or None.")
            raw_str = str(db_path).strip()
            if not raw_str:
                raise ValueError("db_path cannot be empty.")
            if raw_str.lower() == ":memory:":
                raise ValueError(
                    "In-memory ':memory:' databases are not supported because "
                    "each operation opens an independent connection. Use a "
                    "temporary file-backed database for tests."
                )
            self.db_path = Path(raw_str).resolve()
        else:
            self.db_path = DEFAULT_DB_PATH

        self.busy_timeout_ms = busy_timeout_ms

    def _ensure_parent_dir(self) -> None:
        """Create parent directories for the SQLite database file."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    def connect(self) -> sqlite3.Connection:
        """Open a new configured SQLite connection.

        Each caller receives an independent connection with foreign keys,
        busy timeout, and WAL journal mode enabled (set outside transactions
        only when not already active).
        """
        conn: Optional[sqlite3.Connection] = None
        try:
            self._ensure_parent_dir()
            conn = sqlite3.connect(
                str(self.db_path),
                timeout=self.busy_timeout_ms / 1000.0,
                isolation_level=None,
            )
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute(f"PRAGMA busy_timeout = {self.busy_timeout_ms};")
            mode_row = conn.execute("PRAGMA journal_mode;").fetchone()
            if mode_row and str(mode_row[0]).lower() != "wal":
                conn.execute("PRAGMA journal_mode = WAL;")
            return conn
        except sqlite3.Error as exc:
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
            logger.error(
                "Failed to open SQLite connection (%s): %s", self.db_path, exc
            )
            raise DatabaseError(f"Failed to connect to database: {exc}") from exc

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Yield a SQLite connection inside an explicit ``BEGIN IMMEDIATE`` transaction.

        Commits on normal exit, rolls back on any exception, and always
        closes the connection.
        """
        conn = self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            yield conn
            conn.commit()
        except sqlite3.Error as exc:
            try:
                conn.rollback()
            except sqlite3.Error:
                pass
            logger.error("SQLite transaction failed: %s", exc)
            raise DatabaseError(f"Database transaction failed: {exc}") from exc
        except Exception:
            try:
                conn.rollback()
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def get_schema_version(self) -> Optional[int]:
        """Return the highest applied schema version, or ``None`` if uninitialized."""
        conn = self.connect()
        try:
            table_exists = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='schema_version';"
            ).fetchone()
            if table_exists is None:
                return None

            row = conn.execute(
                "SELECT MAX(version) AS max_version FROM schema_version;"
            ).fetchone()
            return (
                int(row["max_version"])
                if row and row["max_version"] is not None
                else None
            )
        except sqlite3.Error as exc:
            logger.error("Failed to read schema version: %s", exc)
            raise DatabaseError(f"Failed to query schema version: {exc}") from exc
        finally:
            conn.close()

    def initialize(self) -> None:
        """Idempotently initialize and migrate the database to ``SCHEMA_VERSION``."""
        with self.transaction() as conn:
            table_exists = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='schema_version';"
            ).fetchone()
            current_version = 0
            if table_exists is not None:
                row = conn.execute(
                    "SELECT MAX(version) AS max_version FROM schema_version;"
                ).fetchone()
                if row and row["max_version"] is not None:
                    current_version = int(row["max_version"])

            for version in sorted(MIGRATIONS):
                if version <= current_version:
                    continue
                for statement in MIGRATIONS[version]:
                    conn.execute(statement)
                conn.execute(
                    "INSERT INTO schema_version (version, applied_at) VALUES (?, ?);",
                    (version, time.time()),
                )
