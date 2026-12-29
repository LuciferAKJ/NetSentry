NetSentry — Windows Portable & Installer Guide
==============================================

1. Starting NetSentry (No Python or Node Required)
--------------------------------------------------
Run from PowerShell or Command Prompt:

  NetSentry.exe --serve --open-browser

Waitress binds strictly to 127.0.0.1:5000 and serves both the Flask API
and the built React dashboard. Press Ctrl+C in the console to stop cleanly.

2. Persistent Application Data & Overrides
------------------------------------------
By default, NetSentry stores its SQLite WAL database (netsentry.db) and
opt-in metadata recordings (recordings\) under:

  %LOCALAPPDATA%\NetSentry

To override the data directory (for example, to keep data beside a portable
folder), set NETSENTRY_DATA_DIR before launching:

  $env:NETSENTRY_DATA_DIR = "$PWD\netsentry-data"
  .\NetSentry.exe --serve --open-browser

Uninstalling NetSentry removes only the installed program files and shortcuts;
user data under %LOCALAPPDATA%\NetSentry is retained and must be removed
manually if no longer needed.

3. External Prerequisite: Microsoft Visual C++ v14 x64 Redistributable (Required)
---------------------------------------------------------------------------------
NetSentry does NOT bundle Microsoft Visual C++ runtime DLLs or the Microsoft
installer. Before running NetSentry.exe, ensure the latest supported
Microsoft Visual C++ v14 x64 Redistributable is installed:

  Official info: https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist/
  Official x64 : https://aka.ms/vc14/vc_redist.x64.exe

- Installing Microsoft's redistributable may require Administrator privileges.
- NetSentry itself remains a per-user application and runs locally once the
  runtime prerequisite is present.

4. External Prerequisite: Npcap (Live Capture Only)
---------------------------------------------------
Npcap is NOT bundled with NetSentry and is NOT installed automatically.
- Offline replay, historical SQLite viewing, dashboard exploration, and
  `NetSentry.exe --doctor` work without Npcap or Administrator privileges.
- Live packet capture requires installing Npcap separately (https://npcap.com/)
  with "WinPcap API-compatible mode" enabled, and typically requires running
  NetSentry from an elevated Administrator terminal.

5. Licensing & Third-Party Notices
----------------------------------
- NetSentry original application code: GNU General Public License v2.0 only
  (GPL-2.0-only), Copyright (C) 2026 Aditya Kumar Jaiswal.
- Scapy (GPL-2.0-only), Flask/Pandas/NumPy/Scikit-learn/Joblib (BSD-3-Clause),
  Waitress (ZPL-2.1), React/Vite/Tailwind (MIT), Lucide (ISC) are packaged
  under their respective licenses.
- The included `unslop` UI design skill attribution (`third_party/unslop/`)
  is separately licensed under CC BY 4.0 (Damir Sokolovsky).
- Npcap is an external third-party prerequisite and is NOT redistributed here.
- No pre-trained ML model bundle is included; ML remains disabled by default.
