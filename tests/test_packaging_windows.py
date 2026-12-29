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
        self.assertIn("ArchitecturesInstallIn64BitMode=x64compatible", iss_text)
        self.assertIn("HKLM64", iss_text)
        self.assertIn(r"SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64", iss_text)
        self.assertIn("https://aka.ms/vc14/vc_redist.x64.exe", iss_text)
        self.assertNotIn("[UninstallDelete]", iss_text)

        spec_text = (pkg_dir / "NetSentry.spec").read_text(encoding="utf-8")
        for dll in ("vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll", "vcomp140.dll", "ucrtbase.dll"):
            self.assertIn(dll, spec_text)

    def test_doctor_windows_vc_runtime_states(self) -> None:
        import sys
        import types
        from netsentry.utils.doctor import _check_windows_vc_runtime

        with patch("netsentry.utils.doctor.platform.system", return_value="Windows"):
            # 1. Missing registry key -> WARN, runtime_detected=False
            fake_winreg_missing = types.SimpleNamespace(
                HKEY_LOCAL_MACHINE=1,
                KEY_READ=1,
                KEY_WOW64_64KEY=2,
                OpenKey=lambda *_args, **_kwargs: (_ for _ in ()).throw(FileNotFoundError("missing")),
            )
            with patch.dict(sys.modules, {"winreg": fake_winreg_missing}):
                res_missing = _check_windows_vc_runtime()
            self.assertEqual(res_missing["status"], "WARN")
            self.assertFalse(res_missing["runtime_detected"])
            self.assertIn("vc_redist.x64.exe", res_missing["detail"])

            # 2. Registry error -> WARN, runtime_detected=None (indeterminate)
            fake_winreg_err = types.SimpleNamespace(
                HKEY_LOCAL_MACHINE=1,
                KEY_READ=1,
                KEY_WOW64_64KEY=2,
                OpenKey=lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("access denied")),
            )
            with patch.dict(sys.modules, {"winreg": fake_winreg_err}):
                res_err = _check_windows_vc_runtime()
            self.assertEqual(res_err["status"], "WARN")
            self.assertIsNone(res_err["runtime_detected"])

            # 3. Valid registry + DLLs present -> PASS, runtime_detected=True
            class _FakeKey:
                def __enter__(self):
                    return self
                def __exit__(self, *_args):
                    return False

            vals = {"Installed": (1, 4), "Major": (14, 4), "Minor": (52, 4), "Bld": (37029, 4)}
            fake_winreg_ok = types.SimpleNamespace(
                HKEY_LOCAL_MACHINE=1,
                KEY_READ=1,
                KEY_WOW64_64KEY=2,
                OpenKey=lambda *_args, **_kwargs: _FakeKey(),
                QueryValueEx=lambda _k, name: vals[name],
            )
            with tempfile.TemporaryDirectory() as tmp:
                sys32 = Path(tmp) / "System32"
                sys32.mkdir()
                for dll in ("vcruntime140.dll", "vcruntime140_1.dll"):
                    (sys32 / dll).write_bytes(b"")
                with patch.dict(sys.modules, {"winreg": fake_winreg_ok}), patch.dict(
                    "os.environ", {"SystemRoot": tmp}
                ):
                    res_ok = _check_windows_vc_runtime()
            self.assertEqual(res_ok["status"], "PASS")
            self.assertTrue(res_ok["runtime_detected"])
            self.assertEqual(res_ok["version"], "14.52.37029")


if __name__ == "__main__":
    unittest.main()
