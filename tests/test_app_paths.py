"""Tests for centralized application data, database, and recording path resolution."""

from __future__ import annotations

import io
from contextlib import closing, redirect_stdout
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import main as cli_main
from netsentry.capture.metadata_recorder import MetadataRecordingConfig
from netsentry.dashboard.app import create_app
from netsentry.storage.database import DatabaseManager
from netsentry.utils.app_paths import (
    PROJECT_ROOT,
    resolve_data_dir,
    resolve_db_path,
    resolve_recording_dir,
)


class TestAppPathsResolution(unittest.TestCase):
    """Verify deterministic path resolution across source and frozen modes."""

    def test_source_mode_defaults_preserve_repo_layout(self) -> None:
        env: dict[str, str] = {}
        self.assertEqual(
            resolve_data_dir(env=env, frozen=False),
            (PROJECT_ROOT / "data").resolve(),
        )
        self.assertEqual(
            resolve_db_path(env=env, frozen=False),
            (PROJECT_ROOT / "data" / "netsentry.db").resolve(),
        )
        self.assertEqual(
            resolve_recording_dir(env=env, frozen=False),
            (PROJECT_ROOT / "data" / "corpus" / "local" / "recordings").resolve(),
        )

    def test_frozen_windows_uses_localappdata_without_creating_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            local_app = Path(tmp) / "Local App Data"
            env = {"LOCALAPPDATA": str(local_app)}

            data_dir = resolve_data_dir(env=env, frozen=True)
            db_path = resolve_db_path(env=env, frozen=True)
            rec_dir = resolve_recording_dir(env=env, frozen=True)

            self.assertEqual(data_dir, (local_app / "NetSentry").resolve())
            self.assertEqual(db_path, (local_app / "NetSentry" / "netsentry.db").resolve())
            self.assertEqual(rec_dir, (local_app / "NetSentry" / "recordings").resolve())
            self.assertFalse(local_app.exists())
            self.assertFalse(data_dir.exists())

    def test_frozen_falls_back_to_userprofile_or_raises_without_repo_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "User Home"
            env = {"USERPROFILE": str(home)}
            self.assertEqual(
                resolve_data_dir(env=env, frozen=True),
                (home / "AppData" / "Local" / "NetSentry").resolve(),
            )

        with self.assertRaises(RuntimeError):
            resolve_data_dir(env={}, frozen=True)

    def test_env_precedence_and_empty_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            data_dir = base / "Custom Data"
            custom_db = base / "Other Folder" / "custom.db"
            custom_rec = base / "Recordings Dir"

            # Empty/whitespace env vars are treated as unset
            empty_env = {
                "NETSENTRY_DATA_DIR": "   ",
                "NETSENTRY_DB_PATH": "",
                "NETSENTRY_METADATA_RECORDING_DIR": " \t ",
            }
            self.assertEqual(
                resolve_db_path(env=empty_env, frozen=False),
                (PROJECT_ROOT / "data" / "netsentry.db").resolve(),
            )

            # NETSENTRY_DATA_DIR overrides default data dir, db, and recordings
            env_data = {"NETSENTRY_DATA_DIR": str(data_dir)}
            self.assertEqual(resolve_data_dir(env=env_data, frozen=False), data_dir.resolve())
            self.assertEqual(resolve_db_path(env=env_data, frozen=False), (data_dir / "netsentry.db").resolve())
            self.assertEqual(resolve_recording_dir(env=env_data, frozen=False), (data_dir / "recordings").resolve())

            # NETSENTRY_DB_PATH overrides DB without changing recordings location
            env_db = {
                "NETSENTRY_DATA_DIR": str(data_dir),
                "NETSENTRY_DB_PATH": str(custom_db),
            }
            self.assertEqual(resolve_db_path(env=env_db, frozen=False), custom_db.resolve())
            self.assertEqual(resolve_recording_dir(env=env_db, frozen=False), (data_dir / "recordings").resolve())

            # NETSENTRY_METADATA_RECORDING_DIR overrides NETSENTRY_DATA_DIR
            env_rec = {
                "NETSENTRY_DATA_DIR": str(data_dir),
                "NETSENTRY_METADATA_RECORDING_DIR": str(custom_rec),
            }
            self.assertEqual(resolve_recording_dir(env=env_rec, frozen=False), custom_rec.resolve())

            # Explicit db_path overrides NETSENTRY_DB_PATH
            explicit_db = base / "Explicit Dir" / "explicit.db"
            self.assertEqual(
                resolve_db_path(explicit_path=explicit_db, env=env_db, frozen=False),
                explicit_db.resolve(),
            )

    def test_database_reopen_persistence_and_metadata_config_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "Space Data Dir"
            db_file = base / "nested" / "netsentry.db"
            rec_dir = base / "recs"

            with patch.dict(
                "os.environ",
                {
                    "NETSENTRY_DATA_DIR": str(base),
                    "NETSENTRY_DB_PATH": str(db_file),
                    "NETSENTRY_METADATA_RECORDING_DIR": str(rec_dir),
                },
                clear=False,
            ):
                self.assertFalse(base.exists())
                mgr = DatabaseManager()
                self.assertEqual(mgr.db_path, db_file.resolve())
                self.assertFalse(db_file.exists())

                mgr.initialize()
                self.assertTrue(db_file.exists())

                # Reopen verifies schema persists
                mgr2 = DatabaseManager()
                with closing(mgr2.connect()) as conn:
                    ver = conn.execute("SELECT MAX(version) FROM schema_version").fetchone()[0]
                self.assertEqual(ver, 6)

                cfg = MetadataRecordingConfig.from_env()
                self.assertFalse(cfg.enabled)
                self.assertEqual(cfg.output_dir, rec_dir.resolve())

    def test_flask_db_path_and_cli_wiring(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            flask_db = base / "Flask Space" / "app.db"
            cli_db = base / "CLI Space" / "cli.db"

            app = create_app(config={"DB_PATH": str(flask_db)})
            self.assertEqual(app.extensions["db_manager"].db_path, flask_db.resolve())
            self.assertTrue(flask_db.exists())

            with redirect_stdout(io.StringIO()):
                rc = cli_main.main(["--db-path", str(cli_db)])
            self.assertEqual(rc, 0)
            self.assertTrue(cli_db.exists())


if __name__ == "__main__":
    unittest.main()
