"""Flask application factory for the NetSentry backend."""

from pathlib import Path
from typing import Any, Optional, Union

from flask import Flask, abort, jsonify, send_from_directory

from netsentry.capture.metadata_recorder import MetadataRecordingConfig
from netsentry.dashboard.monitoring_controller import MonitoringController
from netsentry.dashboard.routes import api_bp
from netsentry.detection.alert_manager import AlertManager
from netsentry.detection.rule_engine import RuleEngine
from netsentry.detection.suppression import NoiseControlConfig
from netsentry.storage import (
    AlertRepository,
    DatabaseManager,
    FlowRepository,
    RetentionConfig,
    RetentionManager,
    SessionRepository,
)
from netsentry.utils.app_paths import resolve_frontend_dist_dir

_ASSET_FILE_EXTENSIONS = frozenset(
    {
        ".js",
        ".mjs",
        ".css",
        ".map",
        ".svg",
        ".png",
        ".jpg",
        ".jpeg",
        ".webp",
        ".ico",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".txt",
        ".json",
    }
)


def _resolve_safe_dist_asset(dist_root: Path, subpath: str) -> Optional[Path]:
    """Return a resolved file inside ``dist_root`` or ``None`` if unsafe/missing."""
    if not subpath or "\\" in subpath or "\x00" in subpath:
        return None
    parts = subpath.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        return None
    try:
        candidate = (dist_root / subpath).resolve()
    except OSError:
        return None
    if not candidate.is_relative_to(dist_root):
        return None
    if not candidate.is_file():
        return None
    return candidate


def create_app(
    controller: Optional[MonitoringController] = None,
    config: Optional[dict[str, Any]] = None,
    db_path: Optional[Union[str, Path]] = None,
    retention_config: Optional[RetentionConfig] = None,
) -> Flask:
    """Create and configure the NetSentry Flask application.

    Initializes a single shared ``DatabaseManager`` and repository instances
    (unless a pre-built ``controller`` is injected) without starting live
    packet capture.
    """
    app = Flask(__name__, static_folder=None)
    app.json.sort_keys = False
    app.config["DEBUG"] = False

    if config:
        app.config.update(config)

    frontend_dist = resolve_frontend_dist_dir(app.config.get("FRONTEND_DIST_DIR"))
    app.extensions["frontend_dist_dir"] = frontend_dist

    if controller is None:
        target_db = db_path or app.config.get("DB_PATH")
        db_manager = DatabaseManager(db_path=target_db)
        db_manager.initialize()

        effective_retention = (
            retention_config
            or app.config.get("RETENTION_CONFIG")
            or RetentionConfig.from_env()
        )
        retention_manager = RetentionManager(
            db_manager, config=effective_retention
        )
        alert_repo = AlertRepository(db_manager)
        flow_repo = FlowRepository(db_manager)
        session_repo = SessionRepository(db_manager)
        session_repo.recover_stale_sessions()
        retention_manager.run_cleanup()

        effective_noise = (
            app.config.get("NOISE_CONTROL_CONFIG") or NoiseControlConfig.from_env()
        )
        effective_recording = (
            app.config.get("METADATA_RECORDING_CONFIG")
            or MetadataRecordingConfig.from_env()
        )
        alert_manager = AlertManager(alert_repository=alert_repo)
        rule_engine = RuleEngine(
            alert_manager=alert_manager, noise_config=effective_noise
        )

        controller = MonitoringController(
            rule_engine=rule_engine,
            db_manager=db_manager,
            alert_repository=alert_repo,
            flow_repository=flow_repo,
            session_repository=session_repo,
            retention_manager=retention_manager,
            drain_timeout=app.config.get("CONSUMER_DRAIN_TIMEOUT"),
            recording_config=effective_recording,
        )
        app.extensions["db_manager"] = db_manager
        app.extensions["retention_manager"] = retention_manager
    elif controller.db_manager is not None:
        app.extensions["db_manager"] = controller.db_manager
        if controller.retention_manager is not None:
            app.extensions["retention_manager"] = controller.retention_manager

    app.extensions["monitoring_controller"] = controller
    app.register_blueprint(api_bp)

    @app.get("/")
    def serve_frontend_index():
        dist_root = Path(app.extensions["frontend_dist_dir"]).resolve()
        if not (dist_root / "index.html").is_file():
            abort(404)
        return send_from_directory(dist_root, "index.html")

    @app.get("/<path:subpath>")
    def serve_frontend_or_spa(subpath: str):
        if subpath == "api" or subpath.startswith("api/"):
            abort(404)
        dist_root = Path(app.extensions["frontend_dist_dir"]).resolve()
        if not (dist_root / "index.html").is_file():
            abort(404)

        asset = _resolve_safe_dist_asset(dist_root, subpath)
        if asset is not None:
            rel_posix = asset.relative_to(dist_root).as_posix()
            return send_from_directory(dist_root, rel_posix)

        last_segment = subpath.rsplit("/", 1)[-1]
        suffix = Path(last_segment).suffix.lower()
        if (
            subpath.startswith("assets/")
            or ".." in subpath.split("/")
            or suffix in _ASSET_FILE_EXTENSIONS
        ):
            abort(404)

        return send_from_directory(dist_root, "index.html")

    @app.errorhandler(404)
    def handle_not_found(_exc: Exception):
        return (
            jsonify(
                {
                    "success": False,
                    "error": {
                        "code": "NOT_FOUND",
                        "message": "The requested endpoint was not found.",
                    },
                }
            ),
            404,
        )

    @app.errorhandler(405)
    def handle_method_not_allowed(_exc: Exception):
        return (
            jsonify(
                {
                    "success": False,
                    "error": {
                        "code": "METHOD_NOT_ALLOWED",
                        "message": "HTTP method is not allowed for this endpoint.",
                    },
                }
            ),
            405,
        )

    @app.errorhandler(500)
    def handle_internal_error(_exc: Exception):
        return (
            jsonify(
                {
                    "success": False,
                    "error": {
                        "code": "INTERNAL_ERROR",
                        "message": "An unexpected internal error occurred.",
                    },
                }
            ),
            500,
        )

    return app
