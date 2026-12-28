"""Flask REST API routes for NetSentry."""

import logging
from typing import Any, Optional, Tuple

from flask import Blueprint, Response, current_app, jsonify, request

from netsentry.dashboard.monitoring_controller import (
    MonitoringConflictError,
    MonitoringController,
)
from netsentry.dashboard.serializers import (
    DEFAULT_PAGE_LIMIT,
    MAX_PAGE_LIMIT,
)
from netsentry.storage.database import DatabaseError

api_bp = Blueprint("api", __name__, url_prefix="/api")
logger = logging.getLogger(__name__)


def _success(
    data: Any = None, message: str = "Request completed successfully", status: int = 200
) -> Tuple[Response, int]:
    return (
        jsonify(
            {
                "success": True,
                "data": data if data is not None else {},
                "message": message,
            }
        ),
        status,
    )


def _error(
    code: str, message: str, status: int = 400
) -> Tuple[Response, int]:
    return (
        jsonify(
            {
                "success": False,
                "error": {
                    "code": code,
                    "message": message,
                },
            }
        ),
        status,
    )


def _get_controller() -> MonitoringController:
    return current_app.extensions["monitoring_controller"]


def _parse_pagination() -> Tuple[int, int]:
    raw_limit = request.args.get("limit", str(DEFAULT_PAGE_LIMIT))
    raw_offset = request.args.get("offset", "0")
    try:
        limit = int(raw_limit)
        offset = int(raw_offset)
    except ValueError as exc:
        raise ValueError("limit and offset must be integers.") from exc

    if limit < 1 or limit > MAX_PAGE_LIMIT:
        raise ValueError(
            f"limit must be between 1 and {MAX_PAGE_LIMIT}."
        )
    if offset < 0:
        raise ValueError("offset must be >= 0.")
    return limit, offset


def _parse_bool_arg(name: str, default: bool) -> bool:
    raw = request.args.get(name)
    if raw is None:
        return default
    lowered = raw.strip().lower()
    if lowered in {"true", "1", "yes"}:
        return True
    if lowered in {"false", "0", "no"}:
        return False
    raise ValueError(f"{name} must be a boolean ('true' or 'false').")


@api_bp.get("/health")
def get_health() -> Tuple[Response, int]:
    """Report basic application availability."""
    return _success(
        data={"status": "healthy", "service": "NetSentry"},
        message="NetSentry API is healthy",
    )


@api_bp.get("/status")
def get_status() -> Tuple[Response, int]:
    """Report monitoring, subsystem, and ML detector status."""
    status_data = _get_controller().get_status()
    return _success(data=status_data, message="Status retrieved successfully")


@api_bp.get("/interfaces")
def get_interfaces() -> Tuple[Response, int]:
    """Discover available network interfaces and recommendation metadata."""
    try:
        data = _get_controller().get_interfaces()
    except (RuntimeError, OSError, ValueError) as exc:
        logger.error("Failed to discover network interfaces: %s", exc)
        return _error(
            "INTERFACE_DISCOVERY_ERROR",
            "Failed to discover network interfaces.",
            status=500,
        )
    return _success(
        data=data,
        message="Network interfaces retrieved successfully",
    )


@api_bp.post("/monitoring/start")
def start_monitoring() -> Tuple[Response, int]:
    """Start live metadata capture on a validated network interface."""
    if request.data and not request.is_json:
        return _error(
            "INVALID_REQUEST",
            "Request body must be valid JSON when provided.",
            status=400,
        )

    payload: dict[str, Any] = {}
    if request.data:
        parsed = request.get_json(silent=True)
        if not isinstance(parsed, dict):
            return _error(
                "INVALID_REQUEST",
                "JSON body must be an object.",
                status=400,
            )
        payload = parsed

    interface = payload.get("interface")
    if interface is not None and not isinstance(interface, str):
        return _error(
            "INVALID_REQUEST",
            "interface must be a string.",
            status=400,
        )

    try:
        status_data = _get_controller().start(interface=interface)
    except MonitoringConflictError as exc:
        return _error("MONITORING_CONFLICT", str(exc), status=409)
    except ValueError as exc:
        return _error("INVALID_REQUEST", str(exc), status=400)
    except DatabaseError:
        return _error(
            "INTERNAL_ERROR",
            "Failed to persist monitoring session.",
            status=500,
        )

    return _success(
        data=status_data,
        message="Monitoring started successfully",
    )


@api_bp.post("/monitoring/stop")
def stop_monitoring() -> Tuple[Response, int]:
    """Stop active background packet capture."""
    try:
        status_data = _get_controller().stop()
    except MonitoringConflictError as exc:
        return _error("MONITORING_CONFLICT", str(exc), status=409)

    return _success(
        data=status_data,
        message="Monitoring stopped successfully",
    )


@api_bp.get("/traffic/summary")
def get_traffic_summary() -> Tuple[Response, int]:
    """Return aggregate traffic statistics and optional windowed summary."""
    raw_window = request.args.get("window_seconds")
    window_seconds: Optional[float] = None
    if raw_window is not None:
        try:
            window_seconds = float(raw_window)
        except ValueError:
            return _error(
                "INVALID_REQUEST",
                "window_seconds must be a positive number.",
                status=400,
            )

    try:
        summary = _get_controller().get_traffic_summary(
            window_seconds=window_seconds
        )
    except ValueError as exc:
        return _error("INVALID_REQUEST", str(exc), status=400)

    return _success(
        data=summary,
        message="Traffic summary retrieved successfully",
    )


@api_bp.get("/traffic/protocols")
def get_traffic_protocols() -> Tuple[Response, int]:
    """Return protocol counts and percentages."""
    data = _get_controller().get_protocol_breakdown()
    return _success(
        data=data,
        message="Protocol statistics retrieved successfully",
    )


@api_bp.get("/flows")
def get_all_flows() -> Tuple[Response, int]:
    """Return paginated active and completed flows."""
    return _handle_flows_request("all")


@api_bp.get("/flows/active")
def get_active_flows() -> Tuple[Response, int]:
    """Return paginated active flows."""
    return _handle_flows_request("active")


@api_bp.get("/flows/completed")
def get_completed_flows() -> Tuple[Response, int]:
    """Return paginated completed flows."""
    return _handle_flows_request("completed")


def _handle_flows_request(scope: str) -> Tuple[Response, int]:
    protocol = request.args.get("protocol")
    source_ip = request.args.get("source_ip")
    destination_ip = request.args.get("destination_ip")
    try:
        limit, offset = _parse_pagination()
        include_features = _parse_bool_arg("include_features", True)
        data = _get_controller().get_flows(
            scope=scope,
            limit=limit,
            offset=offset,
            include_features=include_features,
            protocol=protocol,
            source_ip=source_ip,
            destination_ip=destination_ip,
        )
    except ValueError as exc:
        return _error("INVALID_REQUEST", str(exc), status=400)
    except DatabaseError:
        return _error(
            "INTERNAL_ERROR",
            "Failed to retrieve flows from storage.",
            status=500,
        )

    return _success(
        data=data,
        message="Flows retrieved successfully",
    )


@api_bp.get("/alerts")
def get_alerts() -> Tuple[Response, int]:
    """Return paginated alerts with optional severity, status, source_ip, and feedback filters."""
    severity = request.args.get("severity")
    status_filter = request.args.get("status")
    source_ip = request.args.get("source_ip")
    feedback_filter = request.args.get("feedback")
    try:
        limit, offset = _parse_pagination()
        data = _get_controller().get_alerts(
            severity=severity,
            status=status_filter,
            source_ip=source_ip,
            limit=limit,
            offset=offset,
            feedback=feedback_filter,
        )
    except ValueError as exc:
        return _error("INVALID_REQUEST", str(exc), status=400)
    except DatabaseError:
        return _error(
            "INTERNAL_ERROR",
            "Failed to retrieve alerts from storage.",
            status=500,
        )

    return _success(
        data=data,
        message="Alerts retrieved successfully",
    )


@api_bp.get("/alerts/<string:alert_id>")
def get_alert_detail(alert_id: str) -> Tuple[Response, int]:
    """Return a single alert by ``alert_id`` or 404 if not found."""
    try:
        alert = _get_controller().get_alert_by_id(alert_id)
    except ValueError as exc:
        return _error("INVALID_REQUEST", str(exc), status=400)
    except DatabaseError:
        return _error(
            "INTERNAL_ERROR",
            "Failed to retrieve alert from storage.",
            status=500,
        )
    if alert is None:
        return _error(
            "NOT_FOUND",
            f"Alert '{alert_id}' was not found.",
            status=404,
        )
    return _success(
        data=alert,
        message="Alert retrieved successfully",
    )


@api_bp.patch("/alerts/<string:alert_id>/status")
def update_alert_status(alert_id: str) -> Tuple[Response, int]:
    """Update an alert's lifecycle status (OPEN, ACKNOWLEDGED, RESOLVED)."""
    if not request.is_json:
        return _error(
            "INVALID_REQUEST",
            "Request body must be a JSON object.",
            status=400,
        )

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return _error(
            "INVALID_REQUEST",
            "JSON body must be an object.",
            status=400,
        )

    raw_status = payload.get("status")
    if not isinstance(raw_status, str) or not raw_status.strip():
        return _error(
            "INVALID_REQUEST",
            "status must be a non-empty string (OPEN, ACKNOWLEDGED, or RESOLVED).",
            status=400,
        )

    try:
        updated_alert = _get_controller().update_alert_status(
            alert_id, raw_status
        )
    except ValueError as exc:
        return _error("INVALID_REQUEST", str(exc), status=400)
    except DatabaseError:
        return _error(
            "INTERNAL_ERROR",
            "Failed to update alert status in storage.",
            status=500,
        )

    if updated_alert is None:
        return _error(
            "NOT_FOUND",
            f"Alert '{alert_id}' was not found.",
            status=404,
        )

    return _success(
        data=updated_alert,
        message=f"Alert '{alert_id}' status updated to {updated_alert['status']}",
    )


@api_bp.patch("/alerts/<string:alert_id>/feedback")
def update_alert_feedback(alert_id: str) -> Tuple[Response, int]:
    """Update an alert's analyst feedback and optional note."""
    if not request.is_json:
        return _error(
            "INVALID_REQUEST",
            "Request body must be a JSON object.",
            status=400,
        )

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return _error(
            "INVALID_REQUEST",
            "JSON body must be an object.",
            status=400,
        )

    raw_feedback = payload.get("feedback")
    if not isinstance(raw_feedback, str) or not raw_feedback.strip():
        return _error(
            "INVALID_REQUEST",
            (
                "feedback must be a non-empty string (UNREVIEWED, "
                "CONFIRMED_SUSPICIOUS, BENIGN_FALSE_POSITIVE, or UNCERTAIN)."
            ),
            status=400,
        )

    raw_note = payload.get("note")
    if raw_note is not None and not isinstance(raw_note, str):
        return _error(
            "INVALID_REQUEST",
            "note must be a string or null.",
            status=400,
        )

    try:
        updated_alert = _get_controller().update_alert_feedback(
            alert_id,
            raw_feedback,
            note=raw_note,
        )
    except ValueError as exc:
        return _error("INVALID_REQUEST", str(exc), status=400)
    except DatabaseError:
        return _error(
            "INTERNAL_ERROR",
            "Failed to update alert feedback in storage.",
            status=500,
        )

    if updated_alert is None:
        return _error(
            "NOT_FOUND",
            f"Alert '{alert_id}' was not found.",
            status=404,
        )

    return _success(
        data=updated_alert,
        message=f"Alert '{alert_id}' feedback updated to {updated_alert['feedback']}",
    )


@api_bp.get("/incidents")
def get_incidents() -> Tuple[Response, int]:
    """Return paginated incidents with optional severity, status, confidence, and search filters."""
    severity = request.args.get("severity")
    status_filter = request.args.get("status")
    confidence = request.args.get("confidence")
    source_ip = request.args.get("source_ip")
    search = request.args.get("search")
    try:
        limit, offset = _parse_pagination()
        data = _get_controller().get_incidents(
            severity=severity,
            status=status_filter,
            source_ip=source_ip,
            limit=limit,
            offset=offset,
            confidence=confidence,
            search=search,
        )
    except ValueError as exc:
        return _error("INVALID_REQUEST", str(exc), status=400)
    except DatabaseError:
        return _error(
            "INTERNAL_ERROR",
            "Failed to retrieve incidents from storage.",
            status=500,
        )

    return _success(
        data=data,
        message="Incidents retrieved successfully",
    )


@api_bp.get("/incidents/<string:incident_id>")
def get_incident_detail(incident_id: str) -> Tuple[Response, int]:
    """Return a single incident with linked alerts or 404 if not found."""
    try:
        incident = _get_controller().get_incident_by_id(incident_id)
    except ValueError as exc:
        return _error("INVALID_REQUEST", str(exc), status=400)
    except DatabaseError:
        return _error(
            "INTERNAL_ERROR",
            "Failed to retrieve incident from storage.",
            status=500,
        )

    if incident is None:
        return _error(
            "NOT_FOUND",
            f"Incident '{incident_id}' was not found.",
            status=404,
        )
    return _success(
        data=incident,
        message="Incident retrieved successfully",
    )


@api_bp.patch("/incidents/<string:incident_id>/status")
def update_incident_status(incident_id: str) -> Tuple[Response, int]:
    """Update an incident's lifecycle status (OPEN, ACKNOWLEDGED, RESOLVED)."""
    if not request.is_json:
        return _error(
            "INVALID_REQUEST",
            "Request body must be a JSON object.",
            status=400,
        )

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return _error(
            "INVALID_REQUEST",
            "JSON body must be an object.",
            status=400,
        )

    raw_status = payload.get("status")
    if not isinstance(raw_status, str) or not raw_status.strip():
        return _error(
            "INVALID_REQUEST",
            "status must be a non-empty string (OPEN, ACKNOWLEDGED, or RESOLVED).",
            status=400,
        )

    try:
        updated_incident = _get_controller().update_incident_status(
            incident_id, raw_status
        )
    except ValueError as exc:
        return _error("INVALID_REQUEST", str(exc), status=400)
    except DatabaseError:
        return _error(
            "INTERNAL_ERROR",
            "Failed to update incident status in storage.",
            status=500,
        )

    if updated_incident is None:
        return _error(
            "NOT_FOUND",
            f"Incident '{incident_id}' was not found.",
            status=404,
        )

    return _success(
        data=updated_incident,
        message=f"Incident '{incident_id}' status updated to {updated_incident['status']}",
    )
