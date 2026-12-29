# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller --onedir specification for NetSentry Windows desktop bundle."""

from pathlib import Path

SPEC_DIR = Path(SPECPATH).resolve()
REPO_ROOT = SPEC_DIR.parents[1]
FRONTEND_DIST = REPO_ROOT / "frontend" / "dist"

if not (FRONTEND_DIST / "index.html").is_file():
    raise SystemExit(
        f"Built React frontend not found at {FRONTEND_DIST}. "
        "Run 'npm --prefix frontend run build' before packaging."
    )

block_cipher = None

# Justified hidden imports for dynamic Waitress/Scapy module resolution
HIDDEN_IMPORTS = [
    "waitress",
    "waitress.server",
    "scapy.layers.inet",
    "scapy.layers.inet6",
    "scapy.layers.l2",
    "scapy.layers.dns",
    "scapy.layers.http",
    "scapy.arch.windows",
]

EXCLUDES = [
    "pytest",
    "tkinter",
    "_tkinter",
    "IPython",
    "jupyter",
    "notebook",
    # Optional ML / scientific stack excluded from core Windows runtime
    # (ML v1 is disabled by default and omitted; rule-based detection uses stdlib).
    "sklearn",
    "scipy",
    "pandas",
    "matplotlib",
    "joblib",
    "numpy",
    "PIL",
    "contourpy",
    "kiwisolver",
    "tzdata",
]

a = Analysis(
    [str(REPO_ROOT / "main.py")],
    pathex=[str(REPO_ROOT)],
    binaries=[],
    datas=[
        (str(FRONTEND_DIST), "frontend/dist"),
    ],
    hiddenimports=HIDDEN_IMPORTS,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=EXCLUDES,
    noarchive=False,
    optimize=0,
)

# Exclude app-local Microsoft Visual C++ and UCRT runtime DLLs; NetSentry requires
# the official external Microsoft Visual C++ v14 x64 Redistributable and Windows OS UCRT.
EXCLUDED_MICROSOFT_RUNTIME_DLLS = {
    "vcruntime140.dll",
    "vcruntime140_1.dll",
    "msvcp140.dll",
    "msvcp140_1.dll",
    "msvcp140_2.dll",
    "vcomp140.dll",
    "ucrtbase.dll",
}
a.binaries = [
    entry
    for entry in a.binaries
    if Path(entry[0]).name.lower() not in EXCLUDED_MICROSOFT_RUNTIME_DLLS
    and not Path(entry[0]).name.lower().startswith("api-ms-win-")
]

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="NetSentry",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="NetSentry",
)
