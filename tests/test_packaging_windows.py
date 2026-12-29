"""Tests for R15-C packaging helpers, --open-browser CLI flag, and Npcap diagnostics."""

from __future__ import annotations

import io
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import main as cli_main
from netsentry.dashboard.app import create_app
from netsentry.dashboard.server import _open_local_browser, serve_application
from netsentry.utils.doctor import run_doctor


class TestOpenBrowserAndDiagnostics(unittest.TestCase):
    """Verify --open-browser safety, Npcap/admin diagnostics, and spec layout."""

    def test_open_browser_requires_serve_and_passes_flag(self) -> None:
        with patch("sys.stderr", new_callable=io.StringIO):
            rc_no_serve = cli_main.main(["--open-browser"])
        self.assertEqual(rc_no_serve, 2)

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "browser.db"
            with patch("main.serve_application") as mock_serve:
                with redirect_stdout(io.StringIO()):
                    rc = cli_main.main(
                        ["--serve", "--port", "5056", "--open-browser", "--db-path", str(db_path)]
                    )
            self.assertEqual(rc, 0)
            _, kwargs = mock_serve.call_args
            self.assertTrue(kwargs["open_browser"])
            self.assertEqual(kwargs["port"], 5056)

    def test_open_local_browser_rejects_non_loopback_and_survives_errors(self) -> None:
        called: list[str] = []
        self.assertFalse(_open_local_browser("https://example.com", open_fn=called.append))
        self.assertEqual(called, [])

        self.assertTrue(_open_local_browser("http://127.0.0.1:5000", open_fn=called.append))
        self.assertEqual(called, ["http://127.0.0.1:5000"])

        def fail_open(_url: str) -> None:
            raise OSError("No browser available")

        self.assertFalse(_open_local_browser("http://127.0.0.1:5000", open_fn=fail_open))

    def test_doctor_reports_npcap_missing_and_non_admin_safely(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            missing_db = tmp_dir / "doc.db"

            # Missing Npcap on Windows -> WARN, offline still available
            with patch("netsentry.utils.doctor.platform.system", return_value="Windows"), patch(
                "netsentry.utils.doctor._has_admin_privileges", return_value=False
            ), patch("netsentry.utils.doctor.Path.exists", return_value=False):
                res = run_doctor(db_path=missing_db, repo_root=tmp_dir)
                cap = next(c for c in res["checks"] if c["name"] == "capture_prerequisites")
                self.assertEqual(cap["status"], "WARN")
                self.assertFalse(cap["npcap_available"])
                self.assertTrue(cap["offline_available"])
                self.assertIn("Offline replay", cap["detail"])

    def test_windows_packaging_files_exist(self) -> None:
        pkg_dir = Path(__file__).resolve().parents[1] / "packaging" / "windows"
        self.assertTrue((pkg_dir / "NetSentry.spec").is_file())
        self.assertTrue((pkg_dir / "build_windows.ps1").is_file())
        self.assertTrue((pkg_dir / "requirements-build.txt").is_file())
        self.assertTrue((pkg_dir / "README.md").is_file())
        self.assertTrue((pkg_dir / "NetSentry.iss").is_file())
        self.assertTrue((pkg_dir / "PORTABLE_README.txt").is_file())
        self.assertTrue((pkg_dir / "package_release.ps1").is_file())
        iss_text = (pkg_dir / "NetSentry.iss").read_text(encoding="utf-8")
        self.assertIn("PrivilegesRequired=lowest", iss_text)
        self.assertNotIn("[UninstallDelete]", iss_text)


if __name__ == "__main__":
    unittest.main()
