"""SQLite persistence package for NetSentry."""

from netsentry.storage.alert_repository import (
    AlertRepository,
    DuplicateAlertError,
)
from netsentry.storage.database import (
    DEFAULT_DB_PATH,
    SCHEMA_VERSION,
    DatabaseError,
    DatabaseManager,
)
from netsentry.storage.flow_repository import (
    FlowRepository,
    StoredFlowRecord,
    serialize_flow_key,
)
from netsentry.storage.retention import (
    RetentionConfig,
    RetentionManager,
    RetentionReport,
    TableCleanupStats,
    TableRetentionPolicy,
)
from netsentry.storage.session_repository import (
    DuplicateSessionError,
    MonitoringSession,
    SessionRepository,
)

__all__ = [
    "AlertRepository",
    "DEFAULT_DB_PATH",
    "DatabaseError",
    "DatabaseManager",
    "DuplicateAlertError",
    "DuplicateSessionError",
    "FlowRepository",
    "MonitoringSession",
    "RetentionConfig",
    "RetentionManager",
    "RetentionReport",
    "SCHEMA_VERSION",
    "SessionRepository",
    "StoredFlowRecord",
    "TableCleanupStats",
    "TableRetentionPolicy",
    "serialize_flow_key",
]
