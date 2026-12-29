"""Tests for Milestone 13 Batch 1 CLI validation and startup error handling."""

from __future__ import annotations

import io
import os
import unittest
from unittest.mock import MagicMock, patch

import main as netsentry_main
from netsentry.storage.database import DatabaseError


class TestCliAndStartupHardening(unittest.TestCase):
    """Tests strict --port validation and clean CLI startup failures."""

    def test_valid_boundary_ports_accepted(self) -> None:
        for valid_port in ("1", "65535"):
            fake_app = MagicMock()
            with patch.object(
                netsentry_main, "create_netsentry_app", return_value=fake_app
            ):
                with patch.object(
                    netsentry_main, "serve_application"
                ) as mock_serve:
                    rc = netsentry_main.main(["--serve", "--port", valid_port])
            self.assertEqual(rc, 0)
            mock_serve.assert_called_once_with(
                fake_app, host="127.0.0.1", port=int(valid_port), open_browser=False
            )

    def test_invalid_ports_rejected_with_nonzero_exit(self) -> None:
        for bad_port in ("0", "-1", "65536", "abc", "true"):
            with patch("sys.stderr", new_callable=io.StringIO):
                with self.assertRaises(SystemExit) as ctx:
                    netsentry_main.main(["--serve", "--port", bad_port])
            self.assertEqual(ctx.exception.code, 2)

    def test_invalid_retention_env_fails_cleanly_without_traceback(self) -> None:
        stderr_buf = io.StringIO()
        with patch.dict(
            os.environ, {"NETSENTRY_RETENTION_BATCH_SIZE": "not_an_int"}, clear=False
        ):
            with patch("sys.stderr", stderr_buf):
                rc = netsentry_main.main([])
        self.assertEqual(rc, 1)
        self.assertIn("Startup error:", stderr_buf.getvalue())

    def test_database_error_on_startup_fails_cleanly(self) -> None:
        stderr_buf = io.StringIO()
        with patch.object(
            netsentry_main,
            "create_netsentry_app",
            side_effect=DatabaseError("SQLite file is locked or unreadable"),
        ):
            with patch("sys.stderr", stderr_buf):
                rc = netsentry_main.main([])
        self.assertEqual(rc, 1)
        self.assertIn("Startup error:", stderr_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
