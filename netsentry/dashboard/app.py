"""Flask application factory for the NetSentry backend."""

from pathlib import Path
from typing import Any, Optional, Union

from flask import Flask, jsonify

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
    app = Flask(__name__)
    app.json.sort_keys = False
    app.config["DEBUG"] = False

    if config:
        app.config.update(config)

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
