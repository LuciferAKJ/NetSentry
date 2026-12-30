"""Tests for R15-C packaging helpers, --open-browser CLI flag, and Npcap diagnostics."""

from __future__ import annotations

import io
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import subprocess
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
        self.assertIn("#ifndef MyAppVersion", iss_text)
        self.assertIn("PrivilegesRequired=lowest", iss_text)
        self.assertIn("ArchitecturesInstallIn64BitMode=x64compatible", iss_text)
        self.assertIn("HKLM64", iss_text)
        self.assertIn(r"SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64", iss_text)
        self.assertIn("https://aka.ms/vc14/vc_redist.x64.exe", iss_text)
        self.assertIn(r'Source: "..\..\LICENSE"; DestDir: "{app}"', iss_text)
        self.assertIn(r'Source: "..\..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"', iss_text)
        self.assertIn(r'Source: "..\..\.agents\skills\unslop\LICENSE"', iss_text)
        self.assertIn(r'Source: "..\..\.agents\skills\unslop\ATTRIBUTION.md"', iss_text)
        self.assertNotIn("[UninstallDelete]", iss_text)

        repo_root = pkg_dir.parent.parent
        for rel in (
            "LICENSE",
            "THIRD_PARTY_NOTICES.md",
            ".agents/skills/unslop/LICENSE",
            ".agents/skills/unslop/ATTRIBUTION.md",
            "packaging/windows/PORTABLE_README.txt",
        ):
            self.assertTrue((repo_root / rel).is_file(), f"Missing {rel}")

    def _run_package_release(
        self, pwsh: str, args: list[str], cwd: Path
    ) -> subprocess.CompletedProcess[str]:
        """Run package_release.ps1 and surface stdout/stderr on non-zero exit."""
        proc = subprocess.run(
            [pwsh, "-ExecutionPolicy", "Bypass", "-File", *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"PowerShell command failed.\n"
            f"Command: {proc.args}\n"
            f"Exit code: {proc.returncode}\n"
            f"STDOUT:\n{proc.stdout}\n"
            f"STDERR:\n{proc.stderr}",
        )
        return proc

    def test_package_release_stages_and_zips_root_licenses_from_any_cwd(self) -> None:
        import hashlib
        import json
        import shutil
        import subprocess
        import zipfile

        repo_root = Path(__file__).resolve().parents[1]
        script = repo_root / "packaging" / "windows" / "package_release.ps1"
        pwsh = shutil.which("powershell") or shutil.which("pwsh")
        if not pwsh:
            self.skipTest("PowerShell not available")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bundle_dir = tmp_path / "bundle"
            bundle_dir.mkdir()
            (bundle_dir / "NetSentry.exe").write_bytes(b"stub")
            release_dir = tmp_path / "release"

            proc = self._run_package_release(
                pwsh,
                [
                    str(script),
                    "-BundleDir",
                    str(bundle_dir),
                    "-ReleaseDir",
                    str(release_dir),
                ],
                tmp_path,
            )
            self.assertIn("PORTABLE_ZIP=", proc.stdout)

            stage = release_dir / "portable-stage" / "NetSentry-1.0.0-win64-portable"
            for rel in (
                "LICENSE",
                "THIRD_PARTY_NOTICES.md",
                "README.txt",
                "third_party/unslop/LICENSE",
                "third_party/unslop/ATTRIBUTION.md",
            ):
                self.assertTrue((stage / rel).is_file(), f"Missing in stage: {rel}")

            zip_path = release_dir / "NetSentry-1.0.0-win64-portable.zip"
            self.assertTrue(zip_path.is_file())
            with zipfile.ZipFile(zip_path, "r") as zf:
                names = set(zf.namelist())
                prefix = "NetSentry-1.0.0-win64-portable/"
                for rel in (
                    "LICENSE",
                    "THIRD_PARTY_NOTICES.md",
                    "README.txt",
                    "third_party/unslop/LICENSE",
                    "third_party/unslop/ATTRIBUTION.md",
                ):
                    self.assertIn(prefix + rel, names)

            manifest_path = release_dir / "build-manifest.json"
            self.assertTrue(manifest_path.is_file())
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertFalse(manifest["installer_compiled"])
            self.assertIsNone(manifest["installer"])
            self.assertIsNotNone(manifest["source_commit"])
            self.assertTrue(str(manifest["build_date_utc"]).endswith("Z"))
            self.assertEqual(manifest["portable_zip"]["bytes"], zip_path.stat().st_size)
            zip_hash = hashlib.sha256(zip_path.read_bytes()).hexdigest()
            self.assertEqual(manifest["portable_zip"]["sha256"], zip_hash)
            self.assertEqual(
                (release_dir / f"{zip_path.name}.sha256").read_text(encoding="ascii").strip(),
                f"{zip_hash}  {zip_path.name}",
            )

    def test_package_release_ignores_stale_installer_and_propagates_version(self) -> None:
        import hashlib
        import json
        import shutil
        import subprocess

        repo_root = Path(__file__).resolve().parents[1]
        script = repo_root / "packaging" / "windows" / "package_release.ps1"
        pwsh = shutil.which("powershell") or shutil.which("pwsh")
        if not pwsh:
            self.skipTest("PowerShell not available")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bundle_dir = tmp_path / "bundle"
            bundle_dir.mkdir()
            (bundle_dir / "NetSentry.exe").write_bytes(b"stub")
            release_dir = tmp_path / "release"
            release_dir.mkdir()

            # 1. Pre-existing stale installer + sha256 must NOT be reported or deleted when -CompileInstaller is omitted
            stale_exe = release_dir / "NetSentry-1.0.0-win64-setup.exe"
            stale_sha = release_dir / "NetSentry-1.0.0-win64-setup.exe.sha256"
            stale_exe.write_bytes(b"stale-installer-bytes")
            stale_sha.write_text("stale-sha", encoding="utf-8")
            self._run_package_release(
                pwsh,
                [
                    str(script),
                    "-BundleDir", str(bundle_dir), "-ReleaseDir", str(release_dir),
                ],
                tmp_path,
            )
            manifest_stale = json.loads((release_dir / "build-manifest.json").read_text(encoding="utf-8"))
            self.assertFalse(manifest_stale["installer_compiled"])
            self.assertIsNone(manifest_stale["installer"])
            self.assertEqual(stale_exe.read_bytes(), b"stale-installer-bytes")
            self.assertEqual(stale_sha.read_text(encoding="utf-8"), "stale-sha")
            # Repo has no .venv, so global python on PATH must NOT be substituted
            if not (repo_root / ".venv" / "Scripts" / "python.exe").is_file():
                self.assertIsNone(manifest_stale["python_version"])
                self.assertIsNone(manifest_stale["pyinstaller_version"])

            # 2. Custom version 1.0.1 + failing fake ISCC writing partial installer:
            #    must fail non-zero, remove partial installer + stale manifest, and preserve unrelated versions
            unrelated_exe = release_dir / "NetSentry-0.9.0-win64-setup.exe"
            unrelated_sha = release_dir / "NetSentry-0.9.0-win64-setup.exe.sha256"
            unrelated_exe.write_bytes(b"unrelated-0.9.0")
            unrelated_sha.write_text("unrelated-sha", encoding="utf-8")

            partial_exe = release_dir / "NetSentry-1.0.1-win64-setup.exe"
            fail_iscc = tmp_path / "fail_iscc.cmd"
            fail_iscc.write_text(
                f"@echo off\r\n"
                f"echo partial-output > \"{partial_exe}\"\r\n"
                f"echo Compiler failed 1>&2\r\n"
                f"exit /b 2\r\n",
                encoding="utf-8",
            )
            proc_fail = subprocess.run(
                [
                    pwsh, "-ExecutionPolicy", "Bypass", "-File", str(script),
                    "-BundleDir", str(bundle_dir), "-ReleaseDir", str(release_dir),
                    "-Version", "1.0.1", "-CompileInstaller", "-IsccPath", str(fail_iscc),
                ],
                cwd=str(tmp_path), capture_output=True, text=True,
            )
            self.assertNotEqual(proc_fail.returncode, 0)
            self.assertFalse(partial_exe.exists())
            self.assertFalse((release_dir / "NetSentry-1.0.1-win64-setup.exe.sha256").exists())
            self.assertFalse((release_dir / "build-manifest.json").exists())
            self.assertTrue(unrelated_exe.is_file())
            self.assertTrue(unrelated_sha.is_file())

            # 3. Custom version 1.0.1 + succeeding fake ISCC + explicit -PythonExe records versions, filename, and SHA-256
            import sys
            args_log = tmp_path / "iscc_args.txt"
            ok_iscc = tmp_path / "ok_iscc.cmd"
            expected_exe = release_dir / "NetSentry-1.0.1-win64-setup.exe"
            ok_iscc.write_text(
                f"@echo off\r\n"
                f"echo %* > \"{args_log}\"\r\n"
                f"echo Compiler engine version: Inno Setup 7.1.1-fake\r\n"
                f"echo fake-setup-1.0.1 > \"{expected_exe}\"\r\n"
                f"exit /b 0\r\n",
                encoding="utf-8",
            )
            self._run_package_release(
                pwsh,
                [
                    str(script),
                    "-BundleDir", str(bundle_dir), "-ReleaseDir", str(release_dir),
                    "-Version", "1.0.1", "-CompileInstaller", "-IsccPath", str(ok_iscc),
                    "-PythonExe", sys.executable,
                ],
                tmp_path,
            )
            self.assertIn("/DMyAppVersion=1.0.1", args_log.read_text(encoding="utf-8"))
            manifest_ok = json.loads((release_dir / "build-manifest.json").read_text(encoding="utf-8"))
            self.assertTrue(manifest_ok["installer_compiled"])
            self.assertEqual(manifest_ok["version"], "1.0.1")
            self.assertEqual(manifest_ok["installer"]["filename"], "NetSentry-1.0.1-win64-setup.exe")
            self.assertEqual(manifest_ok["installer"]["bytes"], expected_exe.stat().st_size)
            self.assertEqual(
                manifest_ok["installer"]["sha256"],
                hashlib.sha256(expected_exe.read_bytes()).hexdigest(),
            )
            self.assertEqual(manifest_ok["inno_setup_version"], "Inno Setup 7.1.1-fake")
            self.assertIn("Python ", manifest_ok["python_version"])

            # 4. Nonexistent -PythonExe must fail with actionable error
            proc_bad_py = subprocess.run(
                [
                    pwsh, "-ExecutionPolicy", "Bypass", "-File", str(script),
                    "-BundleDir", str(bundle_dir), "-ReleaseDir", str(release_dir),
                    "-PythonExe", str(tmp_path / "no_such_python.exe"),
                ],
                cwd=str(tmp_path), capture_output=True, text=True,
            )
            self.assertNotEqual(proc_bad_py.returncode, 0)
            self.assertIn("not found", proc_bad_py.stderr + proc_bad_py.stdout)

    def test_package_release_prefers_repo_venv_python(self) -> None:
        import json
        import shutil
        import subprocess
        import sys

        repo_root = Path(__file__).resolve().parents[1]
        pwsh = shutil.which("powershell") or shutil.which("pwsh")
        if not pwsh:
            self.skipTest("PowerShell not available")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_repo = tmp_path / "repo"
            pkg_win = fake_repo / "packaging" / "windows"
            unslop_dir = fake_repo / ".agents" / "skills" / "unslop"
            pkg_win.mkdir(parents=True)
            unslop_dir.mkdir(parents=True)
            for src_rel in (
                "LICENSE",
                "THIRD_PARTY_NOTICES.md",
                "packaging/windows/package_release.ps1",
                "packaging/windows/PORTABLE_README.txt",
                ".agents/skills/unslop/LICENSE",
                ".agents/skills/unslop/ATTRIBUTION.md",
            ):
                shutil.copy2(repo_root / src_rel, fake_repo / src_rel)

            subprocess.run(
                [sys.executable, "-m", "venv", "--without-pip", str(fake_repo / ".venv")],
                check=True,
            )
            bundle_dir = tmp_path / "bundle"
            bundle_dir.mkdir()
            (bundle_dir / "NetSentry.exe").write_bytes(b"stub")
            release_dir = tmp_path / "release"

            self._run_package_release(
                pwsh,
                [
                    str(pkg_win / "package_release.ps1"),
                    "-BundleDir", str(bundle_dir), "-ReleaseDir", str(release_dir),
                ],
                tmp_path,
            )
            manifest = json.loads((release_dir / "build-manifest.json").read_text(encoding="utf-8"))
            self.assertIn("Python ", manifest["python_version"])
            self.assertIsNone(manifest["pyinstaller_version"])

    def test_package_release_removes_stale_manifest_on_missing_bundle(self) -> None:
        import shutil
        import subprocess

        repo_root = Path(__file__).resolve().parents[1]
        script = repo_root / "packaging" / "windows" / "package_release.ps1"
        pwsh = shutil.which("powershell") or shutil.which("pwsh")
        if not pwsh:
            self.skipTest("PowerShell not available")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            release_dir = tmp_path / "release"
            release_dir.mkdir()
            stale_manifest = release_dir / "build-manifest.json"
            stale_manifest.write_text('{"stale": true}', encoding="utf-8")

            proc = subprocess.run(
                [
                    pwsh, "-ExecutionPolicy", "Bypass", "-File", str(script),
                    "-BundleDir", str(tmp_path / "missing-bundle"),
                    "-ReleaseDir", str(release_dir),
                ],
                cwd=str(tmp_path), capture_output=True, text=True,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(stale_manifest.exists())

    def test_vc_runtime_minimum_version_consistency(self) -> None:
        import re
        import sys
        import types
        from netsentry.utils.doctor import _check_windows_vc_runtime

        repo_root = Path(__file__).resolve().parents[1]
        doctor_text = (repo_root / "netsentry" / "utils" / "doctor.py").read_text(encoding="utf-8")
        iss_text = (repo_root / "packaging" / "windows" / "NetSentry.iss").read_text(encoding="utf-8")

        self.assertIn("(int(minor), int(bld)) < (36, 32532)", doctor_text)
        self.assertRegex(
            iss_text,
            re.compile(r"\(Major\s*<>\s*14\)\s*or\s*\(\(Minor\s*<\s*36\)\s*or\s*\(\(Minor\s*=\s*36\)\s*and\s*\(Bld\s*<\s*32532\)\)\)"),
        )
        self.assertIn("14.36.32532", doctor_text)
        self.assertIn("14.36.32532", iss_text)
        self.assertIn("IsWin64", iss_text)
        self.assertIn(r"{win}\Sysnative", iss_text)
        self.assertIn("{sys}", iss_text)
        self.assertIn("vcruntime140.dll", iss_text)
        self.assertIn("vcruntime140_1.dll", iss_text)

        class _FakeKey:
            def __enter__(self):
                return self
            def __exit__(self, *_args):
                return False

        with patch("netsentry.utils.doctor.platform.system", return_value="Windows"), tempfile.TemporaryDirectory() as tmp:
            sys32 = Path(tmp) / "System32"
            sys32.mkdir()
            for dll in ("vcruntime140.dll", "vcruntime140_1.dll"):
                (sys32 / dll).write_bytes(b"")

            old_vals = {"Installed": (1, 4), "Major": (14, 4), "Minor": (36, 4), "Bld": (32531, 4)}
            fake_old = types.SimpleNamespace(
                HKEY_LOCAL_MACHINE=1, KEY_READ=1, KEY_WOW64_64KEY=2,
                OpenKey=lambda *_a, **_k: _FakeKey(),
                QueryValueEx=lambda _k, name: old_vals[name],
            )
            with patch.dict(sys.modules, {"winreg": fake_old}), patch.dict("os.environ", {"SystemRoot": tmp}):
                res_old = _check_windows_vc_runtime()
            self.assertEqual(res_old["status"], "WARN")
            self.assertFalse(res_old["runtime_detected"])

            min_vals = {"Installed": (1, 4), "Major": (14, 4), "Minor": (36, 4), "Bld": (32532, 4)}
            fake_min = types.SimpleNamespace(
                HKEY_LOCAL_MACHINE=1, KEY_READ=1, KEY_WOW64_64KEY=2,
                OpenKey=lambda *_a, **_k: _FakeKey(),
                QueryValueEx=lambda _k, name: min_vals[name],
            )
            with patch.dict(sys.modules, {"winreg": fake_min}), patch.dict("os.environ", {"SystemRoot": tmp}):
                res_min = _check_windows_vc_runtime()
            self.assertEqual(res_min["status"], "PASS")
            self.assertTrue(res_min["runtime_detected"])

        pkg_dir = repo_root / "packaging" / "windows"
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
