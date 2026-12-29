"""Read-only local environment and prerequisite diagnostics (`--doctor`).

Never starts packet capture, performs network probes, creates or mutates the
SQLite database, or prints secrets/credentials/payloads.
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
from pathlib import Path
import platform
import shutil
import sys
from typing import Any, Optional, Union

from netsentry.capture.metadata_recorder import MetadataRecordingConfig
from netsentry.dashboard.monitoring_controller import resolve_drain_timeout_from_env
from netsentry.storage.maintenance import _resolve_db_path, inspect_database_health
from netsentry.utils.app_paths import is_frozen, resolve_frontend_dist_dir

REQUIRED_PACKAGES: tuple[tuple[str, str], ...] = (
    ("scapy", "scapy"),
    ("Flask", "flask"),
    ("pandas", "pandas"),
    ("numpy", "numpy"),
    ("scikit-learn", "sklearn"),
    ("matplotlib", "matplotlib"),
    ("joblib", "joblib"),
)


def _check_python_version() -> dict[str, Any]:
    ver = sys.version_info
    version_str = f"{ver.major}.{ver.minor}.{ver.micro}"
    if (ver.major, ver.minor) >= (3, 10):
        return {
            "name": "python_version",
            "status": "PASS",
            "detail": f"Python {version_str} ({platform.system()})",
        }
    return {
        "name": "python_version",
        "status": "FAIL",
        "detail": f"Python {version_str} is below minimum 3.10",
    }


def _check_dependencies() -> dict[str, Any]:
    missing: list[str] = []
    present: dict[str, str] = {}
    for dist_name, import_name in REQUIRED_PACKAGES:
        if importlib.util.find_spec(import_name) is None:
            missing.append(dist_name)
            continue
        try:
            present[dist_name] = importlib.metadata.version(dist_name)
        except importlib.metadata.PackageNotFoundError:
            present[dist_name] = "installed"
    if missing:
        return {
            "name": "python_dependencies",
            "status": "FAIL",
            "detail": f"Missing required packages: {', '.join(missing)}",
            "missing": missing,
            "installed": present,
        }
    return {
        "name": "python_dependencies",
        "status": "PASS",
        "detail": f"All {len(REQUIRED_PACKAGES)} required packages installed",
        "missing": [],
        "installed": present,
    }


def _has_admin_privileges() -> Optional[bool]:
    """Return True/False on Windows for elevation status, or None if unknown."""
    if platform.system() != "Windows":
        return None
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return None


def _check_capture_prerequisites() -> dict[str, Any]:
    if importlib.util.find_spec("scapy") is None:
        return {
            "name": "capture_prerequisites",
            "status": "WARN",
            "detail": "Scapy is unavailable; live capture disabled (offline replay and dashboard viewing unaffected).",
            "npcap_available": False,
            "admin_privileges": _has_admin_privileges(),
            "offline_available": True,
        }
    if platform.system() == "Windows":
        npcap_dir = Path(r"C:\Windows\System32\Npcap")
        is_admin = _has_admin_privileges()
        if not npcap_dir.exists():
            return {
                "name": "capture_prerequisites",
                "status": "WARN",
                "detail": "Npcap runtime not detected; live capture requires external Npcap installation (WinPcap API-compatible mode). Offline replay and historical DB viewing remain available.",
                "npcap_available": False,
                "admin_privileges": is_admin,
                "offline_available": True,
            }
        try:
            from scapy.arch.windows import get_windows_if_list  # type: ignore

            ifaces = get_windows_if_list()
            if is_admin is False:
                return {
                    "name": "capture_prerequisites",
                    "status": "WARN",
                    "detail": f"Npcap detected ({len(ifaces)} interface(s)), but process is not elevated; live capture may require Administrator privileges while offline replay and historical viewing remain available.",
                    "npcap_available": True,
                    "admin_privileges": False,
                    "offline_available": True,
                }
            return {
                "name": "capture_prerequisites",
                "status": "PASS",
                "detail": f"Npcap detected; {len(ifaces)} Windows interface(s) enumerated (capture not started).",
                "npcap_available": True,
                "admin_privileges": is_admin,
                "offline_available": True,
            }
        except Exception as exc:
            return {
                "name": "capture_prerequisites",
                "status": "WARN",
                "detail": f"Npcap directory present, interface enumeration warning: {exc} (offline tools remain available).",
                "npcap_available": True,
                "admin_privileges": is_admin,
                "offline_available": True,
            }
    return {
        "name": "capture_prerequisites",
        "status": "PASS",
        "detail": f"Scapy available on {platform.system()} (capture requires appropriate OS privileges).",
        "npcap_available": None,
        "admin_privileges": None,
        "offline_available": True,
    }


def _check_database(db_path: Optional[Union[str, Path]] = None) -> dict[str, Any]:
    try:
        resolved = _resolve_db_path(db_path)
    except (TypeError, ValueError) as exc:
        return {
            "name": "database",
            "status": "FAIL",
            "detail": f"Invalid database path: {exc}",
        }
    if not resolved.exists():
        return {
            "name": "database",
            "status": "WARN",
            "detail": f"Database not yet created at {resolved} (initialized on first --serve or DB init).",
            "database_path": str(resolved),
            "exists": False,
        }
    diag = inspect_database_health(db_path=resolved, include_integrity_check=False)
    if diag["status"] == "failed":
        return {
            "name": "database",
            "status": "FAIL",
            "detail": diag.get("error") or f"Database diagnostics failed for {resolved}",
            "database_path": str(resolved),
            "exists": True,
        }
    if diag["status"] == "warning":
        return {
            "name": "database",
            "status": "WARN",
            "detail": "; ".join(diag.get("warnings") or ["Database warnings present"]),
            "database_path": str(resolved),
            "exists": True,
            "journal_mode": diag.get("journal_mode"),
        }
    return {
        "name": "database",
        "status": "PASS",
        "detail": f"Read-only SQLite check healthy ({resolved}, journal_mode={diag.get('journal_mode')})",
        "database_path": str(resolved),
        "exists": True,
        "journal_mode": diag.get("journal_mode"),
    }


def _check_configuration() -> dict[str, Any]:
    try:
        drain_timeout = resolve_drain_timeout_from_env()
        rec_cfg = MetadataRecordingConfig.from_env()
    except ValueError as exc:
        return {
            "name": "configuration",
            "status": "FAIL",
            "detail": f"Invalid environment configuration: {exc}",
        }
    rec_state = "enabled (opt-in)" if rec_cfg.enabled else "disabled by default"
    return {
        "name": "configuration",
        "status": "PASS",
        "detail": f"consumer_drain_timeout={drain_timeout}s; metadata_recording={rec_state}",
    }


def _check_ml_status(repo_root: Path) -> dict[str, Any]:
    bundle_path = repo_root / "models" / "netsentry_ml_v1.joblib"
    bundle_note = "present (frozen)" if bundle_path.exists() else "absent"
    return {
        "name": "production_ml",
        "status": "PASS",
        "detail": f"Production ML disabled by default (rule-based detection active; v1 bundle {bundle_note}; R2 closed).",
    }


def _check_frontend(repo_root: Path) -> dict[str, Any]:
    if is_frozen():
        dist_dir = resolve_frontend_dist_dir()
        dist_index = dist_dir / "index.html"
        if dist_index.is_file():
            return {
                "name": "frontend",
                "status": "PASS",
                "detail": f"Packaged frontend build present ({dist_dir}).",
                "dist_built": True,
            }
        return {
            "name": "frontend",
            "status": "WARN",
            "detail": f"Packaged frontend build not found at {dist_dir}; API/CLI remain available.",
            "dist_built": False,
        }

    pkg_json = repo_root / "frontend" / "package.json"
    if not pkg_json.exists():
        return {
            "name": "frontend",
            "status": "WARN",
            "detail": "frontend/package.json not found.",
        }
    node_bin = shutil.which("node")
    npm_bin = shutil.which("npm")
    dist_index = repo_root / "frontend" / "dist" / "index.html"
    if not node_bin or not npm_bin:
        return {
            "name": "frontend",
            "status": "WARN",
            "detail": "Node.js or npm not found on PATH; backend API/CLI unaffected.",
            "dist_built": dist_index.exists(),
        }
    if not dist_index.exists():
        return {
            "name": "frontend",
            "status": "WARN",
            "detail": "Node/npm available, but frontend/dist/index.html is not built yet (run: npm --prefix frontend run build).",
            "dist_built": False,
        }
    return {
        "name": "frontend",
        "status": "PASS",
        "detail": "Node/npm available and frontend/dist/index.html is present.",
        "dist_built": True,
    }


def run_doctor(
    *,
    db_path: Optional[Union[str, Path]] = None,
    repo_root: Optional[Path] = None,
) -> dict[str, Any]:
    """Run non-destructive, read-only local diagnostics."""
    root = repo_root or Path(__file__).resolve().parent.parent.parent
    checks = [
        _check_python_version(),
        _check_dependencies(),
        _check_capture_prerequisites(),
        _check_database(db_path=db_path),
        _check_configuration(),
        _check_ml_status(root),
        _check_frontend(root),
    ]
    has_fail = any(c["status"] == "FAIL" for c in checks)
    has_warn = any(c["status"] == "WARN" for c in checks)
    overall = "fail" if has_fail else ("warn" if has_warn else "pass")
    return {
        "operation": "doctor",
        "read_only": True,
        "status": overall,
        "checks": checks,
    }
