"""Canonical metadata-only packet event schema (``netsentry.metadata.v1``).

Provides strict allowlist validation, UTC Unix-epoch timestamp normalization,
and safe JSON serialization without ever inspecting or retaining packet payloads.
"""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
import math
from typing import Any, Mapping, Optional

from netsentry.features.flow_tracker import parse_tcp_flags

METADATA_SCHEMA_VERSION = "netsentry.metadata.v1"

ALLOWED_METADATA_FIELDS: tuple[str, ...] = (
    "timestamp",
    "src_ip",
    "dst_ip",
    "ip_version",
    "protocol",
    "src_port",
    "dst_port",
    "length",
    "ip_length",
    "tcp_flags",
    "icmp_type",
    "icmp_code",
)
_ALLOWED_FIELD_SET = frozenset(ALLOWED_METADATA_FIELDS)
_VALID_PROTOCOLS = frozenset({"TCP", "UDP", "ICMP", "OTHER"})
_DISALLOWED_VALUE_TYPES = (bytes, bytearray, memoryview, dict, list, tuple, set, frozenset)


class MetadataValidationError(ValueError):
    """Raised when a packet metadata record fails strict allowlist validation."""


def _validate_non_bool_int(
    value: Any, field_name: str, *, minimum: int = 0, maximum: Optional[int] = None
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise MetadataValidationError(
            f"Field '{field_name}' must be an integer, got {type(value).__name__}."
        )
    if value < minimum:
        raise MetadataValidationError(
            f"Field '{field_name}' must be >= {minimum}, got {value}."
        )
    if maximum is not None and value > maximum:
        raise MetadataValidationError(
            f"Field '{field_name}' must be <= {maximum}, got {value}."
        )
    return int(value)


def _normalize_utc_timestamp(raw_timestamp: Any) -> float:
    """Normalize a numeric epoch or ISO-8601 timestamp to UTC epoch seconds."""
    if raw_timestamp is None or isinstance(raw_timestamp, bool):
        raise MetadataValidationError(
            "Field 'timestamp' must be a finite epoch number or ISO-8601 string."
        )
    if isinstance(raw_timestamp, (int, float)):
        val = float(raw_timestamp)
        if not math.isfinite(val) or val < 0.0:
            raise MetadataValidationError(
                f"Field 'timestamp' must be finite and >= 0, got {raw_timestamp!r}."
            )
        return val
    if isinstance(raw_timestamp, str):
        text = raw_timestamp.strip()
        if not text or text.lower() == "unknown":
            raise MetadataValidationError(
                "Field 'timestamp' cannot be empty or 'Unknown'."
            )
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError as exc:
            raise MetadataValidationError(
                f"Field 'timestamp' is not a valid ISO-8601 timestamp: {raw_timestamp!r}."
            ) from exc
        if dt.tzinfo is None:
            # Live format_timestamp() emits naive local time; convert consistently to UTC epoch.
            epoch = dt.timestamp()
        else:
            epoch = dt.astimezone(timezone.utc).timestamp()
        if not math.isfinite(epoch) or epoch < 0.0:
            raise MetadataValidationError(
                f"Field 'timestamp' resolved to invalid epoch: {epoch!r}."
            )
        return float(epoch)
    raise MetadataValidationError(
        f"Field 'timestamp' has unsupported type {type(raw_timestamp).__name__}."
    )


def _normalize_ip_address(raw_ip: Any, field_name: str) -> tuple[str, int]:
    if not isinstance(raw_ip, str) or not raw_ip.strip():
        raise MetadataValidationError(
            f"Field '{field_name}' must be a non-empty IP address string."
        )
    try:
        addr = ipaddress.ip_address(raw_ip.strip())
    except ValueError as exc:
        raise MetadataValidationError(
            f"Field '{field_name}' is not a valid IPv4 or IPv6 address: {raw_ip!r}."
        ) from exc
    return str(addr), int(addr.version)


def normalize_metadata_event(event: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and normalize a packet metadata mapping into ``netsentry.metadata.v1``.

    Rejects unknown fields, payloads, raw bytes, nested structures, booleans for
    numeric fields, non-finite timestamps, and mismatched IP versions.
    """
    if not isinstance(event, Mapping):
        raise MetadataValidationError("Metadata event must be a mapping.")

    unknown_keys = sorted(str(k) for k in event.keys() if k not in _ALLOWED_FIELD_SET)
    if unknown_keys:
        raise MetadataValidationError(
            f"Unexpected metadata field(s) rejected by allowlist: {unknown_keys}"
        )

    for key, val in event.items():
        if isinstance(val, _DISALLOWED_VALUE_TYPES):
            raise MetadataValidationError(
                f"Field '{key}' contains disallowed type {type(val).__name__}."
            )

    timestamp = _normalize_utc_timestamp(event.get("timestamp"))
    src_ip, src_ver = _normalize_ip_address(event.get("src_ip"), "src_ip")
    dst_ip, dst_ver = _normalize_ip_address(event.get("dst_ip"), "dst_ip")
    if src_ver != dst_ver:
        raise MetadataValidationError(
            f"IP version mismatch between src_ip (v{src_ver}) and dst_ip (v{dst_ver})."
        )

    raw_ip_version = event.get("ip_version")
    if raw_ip_version is not None:
        ip_version = _validate_non_bool_int(
            raw_ip_version, "ip_version", minimum=4, maximum=6
        )
        if ip_version not in (4, 6) or ip_version != src_ver:
            raise MetadataValidationError(
                f"Field 'ip_version' ({ip_version}) does not match address version ({src_ver})."
            )
    else:
        ip_version = src_ver

    raw_protocol = event.get("protocol")
    if not isinstance(raw_protocol, str) or not raw_protocol.strip():
        raise MetadataValidationError("Field 'protocol' must be a non-empty string.")
    protocol = raw_protocol.strip().upper()
    if protocol not in _VALID_PROTOCOLS:
        raise MetadataValidationError(
            f"Field 'protocol' must be one of {sorted(_VALID_PROTOCOLS)}, got {raw_protocol!r}."
        )

    raw_src_port = event.get("src_port")
    src_port = (
        _validate_non_bool_int(raw_src_port, "src_port", minimum=0, maximum=65535)
        if raw_src_port is not None
        else None
    )
    raw_dst_port = event.get("dst_port")
    dst_port = (
        _validate_non_bool_int(raw_dst_port, "dst_port", minimum=0, maximum=65535)
        if raw_dst_port is not None
        else None
    )

    if "length" not in event or event.get("length") is None:
        raise MetadataValidationError("Field 'length' is required.")
    length = _validate_non_bool_int(event.get("length"), "length", minimum=0)

    raw_ip_length = event.get("ip_length")
    ip_length = (
        _validate_non_bool_int(raw_ip_length, "ip_length", minimum=0)
        if raw_ip_length is not None
        else None
    )

    raw_tcp_flags = event.get("tcp_flags")
    if raw_tcp_flags is None:
        tcp_flags: Optional[str] = None
    elif isinstance(raw_tcp_flags, str):
        stripped_flags = raw_tcp_flags.strip().upper()
        if stripped_flags == "":
            tcp_flags = ""
        elif set(stripped_flags) <= frozenset("FSRPAUECN") or parse_tcp_flags(stripped_flags):
            tcp_flags = stripped_flags
        else:
            raise MetadataValidationError(
                f"Field 'tcp_flags' has invalid TCP flags: {raw_tcp_flags!r}."
            )
    else:
        raise MetadataValidationError(
            f"Field 'tcp_flags' must be a string or None, got {type(raw_tcp_flags).__name__}."
        )

    raw_icmp_type = event.get("icmp_type")
    icmp_type = (
        _validate_non_bool_int(raw_icmp_type, "icmp_type", minimum=0, maximum=255)
        if raw_icmp_type is not None
        else None
    )
    raw_icmp_code = event.get("icmp_code")
    icmp_code = (
        _validate_non_bool_int(raw_icmp_code, "icmp_code", minimum=0, maximum=255)
        if raw_icmp_code is not None
        else None
    )

    return {
        "timestamp": timestamp,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "ip_version": ip_version,
        "protocol": protocol,
        "src_port": src_port,
        "dst_port": dst_port,
        "length": length,
        "ip_length": ip_length,
        "tcp_flags": tcp_flags,
        "icmp_type": icmp_type,
        "icmp_code": icmp_code,
    }


def validate_metadata_event(event: Mapping[str, Any]) -> bool:
    """Validate ``event`` against ``netsentry.metadata.v1`` (raises on invalid)."""
    normalize_metadata_event(event)
    return True


def serialize_metadata_event(event: Mapping[str, Any]) -> str:
    """Validate, normalize, and serialize a metadata event to compact JSON."""
    normalized = normalize_metadata_event(event)
    return json.dumps(normalized, separators=(",", ":"), sort_keys=False)


__all__ = [
    "ALLOWED_METADATA_FIELDS",
    "METADATA_SCHEMA_VERSION",
    "MetadataValidationError",
    "normalize_metadata_event",
    "serialize_metadata_event",
    "validate_metadata_event",
]
