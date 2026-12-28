"""JSON-safe serialization and pagination helpers for the NetSentry API."""

from typing import Any, Optional, Sequence

from netsentry.detection.alert_manager import SecurityAlert
from netsentry.detection.correlation import SecurityIncident
from netsentry.features.feature_extractor import (
    encode_protocol,
    extract_flow_features,
)
from netsentry.features.flow_tracker import FlowRecord
from netsentry.storage.flow_repository import StoredFlowRecord

DEFAULT_PAGE_LIMIT = 50
MAX_PAGE_LIMIT = 500


def serialize_flow(
    flow: FlowRecord, include_features: bool = True
) -> dict[str, Any]:
    """Serialize a ``FlowRecord`` to a JSON-safe dictionary without payloads."""
    data: dict[str, Any] = {
        "initiator_ip": flow.initiator_ip,
        "initiator_port": flow.initiator_port,
        "responder_ip": flow.responder_ip,
        "responder_port": flow.responder_port,
        "protocol": flow.protocol,
        "first_seen": flow.first_seen,
        "last_seen": flow.last_seen,
        "duration": flow.duration,
        "total_packets": flow.total_packets,
        "total_bytes": flow.total_bytes,
        "forward_packets": flow.forward_packets,
        "reverse_packets": flow.reverse_packets,
        "forward_bytes": flow.forward_bytes,
        "reverse_bytes": flow.reverse_bytes,
        "tcp_flags": {
            "syn": flow.syn_count,
            "ack": flow.ack_count,
            "fin": flow.fin_count,
            "rst": flow.rst_count,
            "psh": flow.psh_count,
        },
    }
    if include_features:
        data["features"] = extract_flow_features(flow)
    return data


def serialize_stored_flow(
    flow: StoredFlowRecord, include_features: bool = True
) -> dict[str, Any]:
    """Serialize a ``StoredFlowRecord`` into the frontend-compatible flow shape.

    Maps ``source_ip``/``destination_ip`` to ``initiator_ip``/``responder_ip``
    to preserve the existing API contract.
    """
    data: dict[str, Any] = {
        "id": flow.id,
        "flow_key": flow.flow_key,
        "initiator_ip": flow.source_ip,
        "initiator_port": flow.source_port,
        "responder_ip": flow.destination_ip,
        "responder_port": flow.destination_port,
        "protocol": flow.protocol,
        "first_seen": flow.first_seen,
        "last_seen": flow.last_seen,
        "duration": flow.flow_duration,
        "total_packets": flow.total_packets,
        "total_bytes": flow.total_bytes,
        "forward_packets": flow.forward_packets,
        "reverse_packets": flow.reverse_packets,
        "forward_bytes": flow.forward_bytes,
        "reverse_bytes": flow.reverse_bytes,
        "tcp_flags": {
            "syn": flow.syn_count,
            "ack": flow.ack_count,
            "fin": flow.fin_count,
            "rst": flow.rst_count,
            "psh": flow.psh_count,
        },
    }
    if include_features:
        data["features"] = {
            "total_packets": flow.total_packets,
            "total_bytes": flow.total_bytes,
            "flow_duration": flow.flow_duration,
            "forward_packets": flow.forward_packets,
            "reverse_packets": flow.reverse_packets,
            "forward_bytes": flow.forward_bytes,
            "reverse_bytes": flow.reverse_bytes,
            "avg_packet_size": flow.avg_packet_size,
            "packets_per_second": flow.packets_per_second,
            "bytes_per_second": flow.bytes_per_second,
            "protocol_code": encode_protocol(flow.protocol),
        }
    return data


def serialize_alert(alert: SecurityAlert) -> dict[str, Any]:
    """Serialize a ``SecurityAlert`` to a JSON-safe dictionary."""
    return {
        "alert_id": alert.alert_id,
        "rule_id": alert.rule_id,
        "title": alert.title,
        "description": alert.description,
        "severity": alert.severity.value,
        "source_ip": alert.source_ip,
        "destination_ip": alert.destination_ip,
        "timestamp": alert.timestamp,
        "evidence": dict(alert.evidence),
        "status": alert.status.value,
        "occurrence_count": alert.occurrence_count,
        "first_seen": alert.first_seen,
        "last_seen": alert.last_seen,
        "feedback": alert.feedback.value,
        "feedback_note": alert.feedback_note,
        "feedback_updated_at": alert.feedback_updated_at,
    }


def serialize_incident(
    incident: SecurityIncident,
    linked_alerts: Optional[Sequence[SecurityAlert]] = None,
) -> dict[str, Any]:
    """Serialize a ``SecurityIncident`` to a JSON-safe dictionary."""
    data: dict[str, Any] = {
        "incident_id": incident.incident_id,
        "title": incident.title,
        "description": incident.description,
        "severity": incident.severity.value,
        "status": incident.status.value,
        "confidence": incident.confidence.value,
        "primary_source_ip": incident.primary_source_ip,
        "primary_destination_ip": incident.primary_destination_ip,
        "correlation_reasons": list(incident.correlation_reasons),
        "evidence_summary": dict(incident.evidence_summary),
        "alert_count": int(incident.alert_count),
        "first_seen": incident.first_seen,
        "last_seen": incident.last_seen,
        "created_at": incident.created_at,
        "updated_at": incident.updated_at,
    }
    if linked_alerts is not None:
        data["linked_alerts"] = [serialize_alert(a) for a in linked_alerts]
    return data


def paginate_items(
    items: Sequence[Any], limit: int = DEFAULT_PAGE_LIMIT, offset: int = 0
) -> dict[str, Any]:
    """Return a bounded slice of ``items`` with pagination metadata."""
    total = len(items)
    sliced = list(items[offset : offset + limit])
    return {
        "items": sliced,
        "total": total,
        "limit": limit,
        "offset": offset,
        "count": len(sliced),
    }
