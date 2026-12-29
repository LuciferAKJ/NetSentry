# NetSentry Windows Packaging (`--onedir`)

## Overview

`NetSentry.spec` builds a portable Windows `--onedir` distribution containing Python, runtime dependencies (`requirements.txt`), and the compiled React SPA (`frontend/dist/`).

## Build Prerequisites (Developer Machine)

1. Python 3.13 virtual environment (`.venv`) with dependencies installed:
   - Core Windows runtime only (without optional ML stack):
     ```powershell
     py -3.13 -m venv .venv
     .\.venv\Scripts\python.exe -m pip install -r packaging\windows\requirements-runtime.txt
     ```
   - Or full development/ML/test environment (`requirements.txt`, which includes `scikit-learn`, `pandas`, `numpy`, `matplotlib`, `joblib`):
     ```powershell
     .\.venv\Scripts\python.exe -m pip install -r requirements.txt
     ```
   Note: `NetSentry.spec` excludes `sklearn`, `scipy`, `pandas`, `matplotlib`, `joblib`, and `numpy` from the packaged Windows bundle. Core monitoring, rule-based detection, `--doctor`, `--serve`, `--replay`, and `--replay-jsonl` work without them; ML training/evaluation (`--ml-bundle`) requires the full development environment.
2. Build-only PyInstaller dependency (kept separate from runtime `requirements.txt`):
   ```powershell
   .\.venv\Scripts\python.exe -m pip install -r packaging\windows\requirements-build.txt
   ```
3. Node.js 24 / npm for `npm --prefix frontend ci` and `npm --prefix frontend run build`.
4. Optional: **Inno Setup 7.1.1** (`ISCC.exe`) for compiling `packaging\windows\NetSentry.iss` (note: Inno Setup non-commercial license restrictions apply unless a commercial license is held).

## Build Commands

```powershell
powershell -ExecutionPolicy Bypass -File packaging\windows\build_windows.ps1
powershell -ExecutionPolicy Bypass -File packaging\windows\package_release.ps1 -CompileInstaller
```

By default, build and release artifacts are written outside the repository under `%TEMP%\NetSentry-Build\dist\NetSentry\` and `%TEMP%\NetSentry-Release\`. `NetSentry.iss` also accepts `/DBundleDir=...` and `/DOutputDir=...` overrides.

## End-User Runtime Prerequisites & Permissions

- **Microsoft Visual C++ v14 x64 Redistributable (External Prerequisite):** App-local Microsoft runtime DLLs are excluded from the bundle. End users require the official Microsoft Visual C++ v14 x64 Redistributable (`https://aka.ms/vc14/vc_redist.x64.exe`, may require Administrator privileges to install); NetSentry itself installs per-user.
- **Offline / Historical Mode:** No Python or Node installation required. Running `NetSentry.exe --serve --open-browser` starts Waitress on `127.0.0.1:5000` and stores writable data (`netsentry.db`, `recordings\`) under `%LOCALAPPDATA%\NetSentry` (override with `NETSENTRY_DATA_DIR` or `NETSENTRY_DB_PATH`). Uninstalling removes only `{app}` and shortcuts; `%LOCALAPPDATA%\NetSentry` is retained.
- **Live Packet Capture:** Requires **Npcap** (installed separately with *WinPcap API-compatible mode* enabled) and typically **Windows Administrator** privileges for raw interface capture. Missing Npcap never blocks historical DB viewing, offline replay, or `--doctor`.
- **Corresponding Source:** Windows binary releases are built from the tagged GitHub source commit (`GPL-2.0-only`).
