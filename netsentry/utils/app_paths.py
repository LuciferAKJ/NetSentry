"""Centralized application data, database, and recording path resolution.

Never creates directories on import or during resolution; callers create
parent directories only when performing actual storage operations.
"""

from __future__ import annotations

import os
from pathlib import Path
import sys
from typing import Mapping, Optional, Union

PROJECT_ROOT = Path(__file__).resolve().parents[2]
APP_DIR_NAME = "NetSentry"
DB_FILENAME = "netsentry.db"

DATA_DIR_ENV_VAR = "NETSENTRY_DATA_DIR"
DB_PATH_ENV_VAR = "NETSENTRY_DB_PATH"
RECORDING_DIR_ENV_VAR = "NETSENTRY_METADATA_RECORDING_DIR"
LOCALAPPDATA_ENV_VAR = "LOCALAPPDATA"
USERPROFILE_ENV_VAR = "USERPROFILE"


def is_frozen() -> bool:
    """Return True when running from a frozen executable (e.g., PyInstaller)."""
    return bool(getattr(sys, "frozen", False))


def _clean_env_value(
    env: Optional[Mapping[str, str]], name: str
) -> Optional[str]:
    source = os.environ if env is None else env
    raw = source.get(name)
    if raw is None:
        return None
    stripped = str(raw).strip()
    return stripped if stripped else None


def _normalize_path(raw: Union[str, Path], *, reject_memory: bool = False) -> Path:
    if not isinstance(raw, (str, Path)):
        raise TypeError("Path value must be a string or Path.")
    text = str(raw).strip()
    if not text:
        raise ValueError("Path value cannot be empty.")
    if reject_memory and text.lower() == ":memory:":
        raise ValueError(
            "In-memory ':memory:' databases are not supported because "
            "each operation opens an independent connection. Use a "
            "temporary file-backed database for tests."
        )
    return Path(text).expanduser().resolve()


def resolve_data_dir(
    explicit_dir: Optional[Union[str, Path]] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
    frozen: Optional[bool] = None,
) -> Path:
    """Resolve the NetSentry writable application data directory.

    Precedence:
    1. Explicit ``explicit_dir`` argument.
    2. ``NETSENTRY_DATA_DIR`` when non-empty.
    3. Frozen Windows executable: ``%LOCALAPPDATA%\\NetSentry`` (or
       ``%USERPROFILE%\\AppData\\Local\\NetSentry``; raises ``RuntimeError``
       if neither is available rather than falling back to bundle/repo paths).
    4. Source/development default: ``<repo>/data``.
    """
    if explicit_dir is not None:
        return _normalize_path(explicit_dir)

    env_data_dir = _clean_env_value(env, DATA_DIR_ENV_VAR)
    if env_data_dir is not None:
        return _normalize_path(env_data_dir)

    running_frozen = is_frozen() if frozen is None else bool(frozen)
    if running_frozen:
        local_app_data = _clean_env_value(env, LOCALAPPDATA_ENV_VAR)
        if local_app_data is not None:
            return (_normalize_path(local_app_data) / APP_DIR_NAME).resolve()
        user_profile = _clean_env_value(env, USERPROFILE_ENV_VAR)
        if user_profile is not None:
            return (
                _normalize_path(user_profile) / "AppData" / "Local" / APP_DIR_NAME
            ).resolve()
        raise RuntimeError(
            "Cannot determine writable NetSentry application data directory in "
            "frozen mode: set LOCALAPPDATA or NETSENTRY_DATA_DIR."
        )

    return (PROJECT_ROOT / "data").resolve()


def resolve_db_path(
    explicit_path: Optional[Union[str, Path]] = None,
    *,
    data_dir: Optional[Union[str, Path]] = None,
    env: Optional[Mapping[str, str]] = None,
    frozen: Optional[bool] = None,
) -> Path:
    """Resolve the SQLite database file path.

    Precedence:
    1. Explicit ``explicit_path`` (CLI ``--db-path`` or Flask ``DB_PATH``).
    2. ``NETSENTRY_DB_PATH`` when non-empty.
    3. ``data_dir`` / ``NETSENTRY_DATA_DIR`` / frozen ``%LOCALAPPDATA%\\NetSentry``
       / source-mode ``<repo>/data`` + ``netsentry.db``.
    """
    if explicit_path is not None:
        return _normalize_path(explicit_path, reject_memory=True)

    env_db_path = _clean_env_value(env, DB_PATH_ENV_VAR)
    if env_db_path is not None:
        return _normalize_path(env_db_path, reject_memory=True)

    resolved_data_dir = resolve_data_dir(
        explicit_dir=data_dir, env=env, frozen=frozen
    )
    return (resolved_data_dir / DB_FILENAME).resolve()


def resolve_recording_dir(
    explicit_dir: Optional[Union[str, Path]] = None,
    *,
    data_dir: Optional[Union[str, Path]] = None,
    env: Optional[Mapping[str, str]] = None,
    frozen: Optional[bool] = None,
) -> Path:
    """Resolve the metadata-only JSONL recording directory.

    Precedence:
    1. Explicit ``explicit_dir`` argument.
    2. ``NETSENTRY_METADATA_RECORDING_DIR`` when non-empty.
    3. ``data_dir`` / ``NETSENTRY_DATA_DIR`` + ``recordings``.
    4. Frozen application data directory + ``recordings``.
    5. Source-mode default: ``<repo>/data/corpus/local/recordings``.
    """
    if explicit_dir is not None:
        return _normalize_path(explicit_dir)

    env_rec_dir = _clean_env_value(env, RECORDING_DIR_ENV_VAR)
    if env_rec_dir is not None:
        return _normalize_path(env_rec_dir)

    if data_dir is not None:
        return (resolve_data_dir(explicit_dir=data_dir, env=env, frozen=frozen) / "recordings").resolve()

    env_data_dir = _clean_env_value(env, DATA_DIR_ENV_VAR)
    if env_data_dir is not None:
        return (_normalize_path(env_data_dir) / "recordings").resolve()

    running_frozen = is_frozen() if frozen is None else bool(frozen)
    if running_frozen:
        return (resolve_data_dir(env=env, frozen=True) / "recordings").resolve()

    return (PROJECT_ROOT / "data" / "corpus" / "local" / "recordings").resolve()


def resolve_frontend_dist_dir(
    explicit_dir: Optional[Union[str, Path]] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
    frozen: Optional[bool] = None,
    meipass: Optional[Union[str, Path]] = None,
) -> Path:
    """Resolve the built React frontend ``dist`` directory.

    Precedence:
    1. Explicit ``explicit_dir`` argument or Flask ``FRONTEND_DIST_DIR``.
    2. ``NETSENTRY_FRONTEND_DIST`` when non-empty.
    3. Frozen bundle: ``<sys._MEIPASS>/frontend/dist`` or
       ``<executable_dir>/frontend/dist``.
    4. Source/development default: ``<repo>/frontend/dist``.
    """
    if explicit_dir is not None:
        return _normalize_path(explicit_dir)

    env_dist = _clean_env_value(env, "NETSENTRY_FRONTEND_DIST")
    if env_dist is not None:
        return _normalize_path(env_dist)

    running_frozen = is_frozen() if frozen is None else bool(frozen)
    if running_frozen:
        raw_meipass = (
            meipass if meipass is not None else getattr(sys, "_MEIPASS", None)
        )
        if raw_meipass is not None and str(raw_meipass).strip():
            return (_normalize_path(raw_meipass) / "frontend" / "dist").resolve()
        return (Path(sys.executable).resolve().parent / "frontend" / "dist").resolve()

    return (PROJECT_ROOT / "frontend" / "dist").resolve()
