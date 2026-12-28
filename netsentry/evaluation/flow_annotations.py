"""Versioned flow-level annotation sidecar schema and validator (``netsentry.flow_annotations.v1``).

Implements schema serialization/deserialization, strict allowlist and semantic
validation, and bounded-memory source-recording integrity verification.
Flow existence checking and 1:1 ``flow_ref`` mapping are deferred to Batch 4C3.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import math
from pathlib import Path
import re
from typing import Any, Mapping, Optional, Union

from netsentry.capture.metadata_schema import (
    METADATA_SCHEMA_VERSION,
    MetadataValidationError,
    normalize_metadata_event,
)
from netsentry.evaluation.benchmark import VALID_SPLITS
from netsentry.evaluation.replay import _derive_sidecar_path
from netsentry.features.flow_tracker import FlowKey, FlowRecord, FlowTracker

FLOW_ANNOTATIONS_SCHEMA_VERSION = "netsentry.flow_annotations.v1"
DEFAULT_UNANNOTATED_POLICY = "unknown"

VALID_FLOW_LABELS = frozenset(
    {"benign_observed", "positive_controlled", "unknown", "excluded"}
)
VALID_EVIDENCE_TYPES = frozenset(
    {
        "controlled_activity",
        "host_process_corroborated",
        "rule_corroborated",
        "insufficient_evidence",
        "technical_exclusion",
    }
)
_BENIGN_ALLOWED_EVIDENCE_TYPES = frozenset(
    {"controlled_activity", "host_process_corroborated"}
)
_POSITIVE_ALLOWED_EVIDENCE_TYPES = frozenset(
    {"controlled_activity", "rule_corroborated"}
)
VALID_CONFIDENCE_LEVELS = frozenset({"high", "medium", "low"})
VALID_FLOW_PROTOCOLS = frozenset({"TCP", "UDP", "ICMP", "OTHER"})
SUPPORTED_ANNOTATION_PROTOCOLS = frozenset({"TCP", "UDP"})

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_READ_CHUNK_BYTES = 65536

_TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "session_id",
        "source_jsonl_sha256",
        "source_schema_version",
        "flow_tracker_config",
        "created_at_utc",
        "annotator",
        "default_unannotated_policy",
        "split",
        "annotations",
    }
)
_FLOW_TRACKER_KEYS = frozenset({"idle_timeout_seconds", "max_active_flows"})
_ANNOTATION_KEYS = frozenset(
    {
        "annotation_id",
        "flow_ref",
        "label",
        "evidence_type",
        "evidence_summary",
        "evidence_window_utc",
        "annotator",
        "confidence",
        "limitations",
        "exclusion_reason",
    }
)
_FLOW_REF_KEYS = frozenset(
    {
        "flow_index",
        "flow_key",
        "initiator_ip",
        "initiator_port",
        "responder_ip",
        "responder_port",
        "first_seen",
        "last_seen",
        "total_packets",
        "total_ip_bytes",
    }
)
_FLOW_KEY_KEYS = frozenset(
    {
        "endpoint_a_ip",
        "endpoint_a_port",
        "endpoint_b_ip",
        "endpoint_b_port",
        "protocol",
        "ip_version",
    }
)
_WINDOW_KEYS = frozenset({"start_iso", "end_iso"})


class FlowAnnotationValidationError(ValueError):
    """Raised when a flow annotation sidecar or its source integrity is invalid."""


def _reject_unknown_keys(
    mapping: Mapping[str, Any], allowed: frozenset[str], context: str
) -> None:
    extra = sorted(str(k) for k in mapping.keys() if k not in allowed)
    if extra:
        raise FlowAnnotationValidationError(
            f"Unexpected field(s) in {context}: {extra}"
        )


def _require_non_empty_str(
    mapping: Mapping[str, Any], key: str, context: str
) -> str:
    val = mapping.get(key)
    if not isinstance(val, str) or not val.strip():
        raise FlowAnnotationValidationError(
            f"{context}.{key} must be a non-empty string."
        )
    return val.strip()


def _require_int(
    value: Any, name: str, *, minimum: int = 0, maximum: Optional[int] = None
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise FlowAnnotationValidationError(
            f"{name} must be an integer, got {type(value).__name__}."
        )
    if value < minimum:
        raise FlowAnnotationValidationError(
            f"{name} must be >= {minimum}, got {value}."
        )
    if maximum is not None and value > maximum:
        raise FlowAnnotationValidationError(
            f"{name} must be <= {maximum}, got {value}."
        )
    return int(value)


def _require_finite_float(
    value: Any, name: str, *, minimum: float = 0.0, allow_zero: bool = True
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FlowAnnotationValidationError(
            f"{name} must be a finite number, got {type(value).__name__}."
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise FlowAnnotationValidationError(f"{name} must be finite, got {value!r}.")
    if fval < minimum or (not allow_zero and fval == minimum):
        op = ">=" if allow_zero else ">"
        raise FlowAnnotationValidationError(f"{name} must be {op} {minimum}, got {fval}.")
    return fval


def _parse_iso_utc(raw: Any, name: str) -> tuple[str, float]:
    if not isinstance(raw, str) or not raw.strip():
        raise FlowAnnotationValidationError(
            f"{name} must be a non-empty ISO-8601 UTC timestamp string."
        )
    text = raw.strip()
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise FlowAnnotationValidationError(
            f"{name} is not a valid ISO-8601 timestamp: {raw!r}."
        ) from exc
    if dt.tzinfo is None:
        raise FlowAnnotationValidationError(
            f"{name} must include an explicit UTC/timezone offset: {raw!r}."
        )
    epoch = dt.astimezone(timezone.utc).timestamp()
    if not math.isfinite(epoch) or epoch < 0.0:
        raise FlowAnnotationValidationError(f"{name} resolved to invalid epoch.")
    return text, float(epoch)


def _validate_ip(raw: Any, name: str) -> tuple[str, int]:
    if not isinstance(raw, str) or not raw.strip():
        raise FlowAnnotationValidationError(
            f"{name} must be a non-empty IP address string."
        )
    try:
        addr = ipaddress.ip_address(raw.strip())
    except ValueError as exc:
        raise FlowAnnotationValidationError(
            f"{name} is not a valid IPv4/IPv6 address: {raw!r}."
        ) from exc
    return str(addr), int(addr.version)


def _validate_optional_port(raw: Any, name: str) -> Optional[int]:
    if raw is None:
        return None
    return _require_int(raw, name, minimum=0, maximum=65535)


@dataclass(frozen=True)
class FlowKeyRef:
    """Canonical bidirectional 5-tuple reference."""

    endpoint_a_ip: str
    endpoint_a_port: Optional[int]
    endpoint_b_ip: str
    endpoint_b_port: Optional[int]
    protocol: str
    ip_version: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint_a_ip": self.endpoint_a_ip,
            "endpoint_a_port": self.endpoint_a_port,
            "endpoint_b_ip": self.endpoint_b_ip,
            "endpoint_b_port": self.endpoint_b_port,
            "protocol": self.protocol,
            "ip_version": self.ip_version,
        }


@dataclass(frozen=True)
class FlowInstanceRef:
    """Composite per-session flow instance signature."""

    flow_index: int
    flow_key: FlowKeyRef
    initiator_ip: str
    initiator_port: Optional[int]
    responder_ip: str
    responder_port: Optional[int]
    first_seen: float
    last_seen: float
    total_packets: int
    total_ip_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "flow_index": self.flow_index,
            "flow_key": self.flow_key.to_dict(),
            "initiator_ip": self.initiator_ip,
            "initiator_port": self.initiator_port,
            "responder_ip": self.responder_ip,
            "responder_port": self.responder_port,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "total_packets": self.total_packets,
            "total_ip_bytes": self.total_ip_bytes,
        }


@dataclass(frozen=True)
class EvidenceWindow:
    """UTC ISO-8601 time window supporting an annotation."""

    start_iso: str
    end_iso: str

    def to_dict(self) -> dict[str, str]:
        return {"start_iso": self.start_iso, "end_iso": self.end_iso}


@dataclass(frozen=True)
class FlowTrackerProvenance:
    """FlowTracker parameters under which flow indices and bounds were derived."""

    idle_timeout_seconds: float = 60.0
    max_active_flows: int = 10_000

    def to_dict(self) -> dict[str, Any]:
        return {
            "idle_timeout_seconds": self.idle_timeout_seconds,
            "max_active_flows": self.max_active_flows,
        }


@dataclass(frozen=True)
class FlowAnnotationRecord:
    """Single validated flow-level annotation record."""

    annotation_id: str
    flow_ref: FlowInstanceRef
    label: str
    evidence_type: str
    evidence_summary: str
    evidence_window_utc: EvidenceWindow
    annotator: str
    confidence: str = "medium"
    limitations: tuple[str, ...] = ()
    exclusion_reason: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "annotation_id": self.annotation_id,
            "flow_ref": self.flow_ref.to_dict(),
            "label": self.label,
            "evidence_type": self.evidence_type,
            "evidence_summary": self.evidence_summary,
            "evidence_window_utc": self.evidence_window_utc.to_dict(),
            "annotator": self.annotator,
            "confidence": self.confidence,
            "limitations": list(self.limitations),
            "exclusion_reason": self.exclusion_reason,
        }


@dataclass(frozen=True)
class FlowAnnotationSidecar:
    """Validated ``netsentry.flow_annotations.v1`` sidecar document."""

    schema_version: str
    session_id: str
    source_jsonl_sha256: str
    source_schema_version: str
    flow_tracker_config: FlowTrackerProvenance
    created_at_utc: str
    annotator: str
    default_unannotated_policy: str = DEFAULT_UNANNOTATED_POLICY
    split: Optional[str] = None
    annotations: tuple[FlowAnnotationRecord, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "session_id": self.session_id,
            "source_jsonl_sha256": self.source_jsonl_sha256,
            "source_schema_version": self.source_schema_version,
            "flow_tracker_config": self.flow_tracker_config.to_dict(),
            "created_at_utc": self.created_at_utc,
            "annotator": self.annotator,
            "default_unannotated_policy": self.default_unannotated_policy,
            "split": self.split,
            "annotations": [ann.to_dict() for ann in self.annotations],
        }


@dataclass(frozen=True)
class SourceIntegrityResult:
    """Result of bounded-memory source-recording integrity verification."""

    verified: bool
    jsonl_path: str
    sidecar_path: str
    computed_sha256: Optional[str]
    expected_sha256: str
    sidecar_status: Optional[str]
    source_schema_version: Optional[str]
    actual_line_count: int
    records_written: Optional[int]
    flow_existence_verified: bool = False
    note: str = (
        "Structural and source-recording integrity verified only; "
        "flow existence and unique flow_ref mapping are deferred to Batch 4C3."
    )
    errors: tuple[str, ...] = ()


def _validate_flow_key_ref(raw: Any, context: str) -> FlowKeyRef:
    if not isinstance(raw, Mapping):
        raise FlowAnnotationValidationError(f"{context} must be a JSON object.")
    _reject_unknown_keys(raw, _FLOW_KEY_KEYS, context)

    ep_a_ip, ver_a = _validate_ip(raw.get("endpoint_a_ip"), f"{context}.endpoint_a_ip")
    ep_b_ip, ver_b = _validate_ip(raw.get("endpoint_b_ip"), f"{context}.endpoint_b_ip")
    if ver_a != ver_b:
        raise FlowAnnotationValidationError(
            f"{context}: endpoint_a_ip (v{ver_a}) and endpoint_b_ip (v{ver_b}) mismatch."
        )
    ip_version = _require_int(raw.get("ip_version"), f"{context}.ip_version", minimum=4, maximum=6)
    if ip_version not in (4, 6) or ip_version != ver_a:
        raise FlowAnnotationValidationError(
            f"{context}.ip_version ({ip_version}) does not match endpoint address version ({ver_a})."
        )

    ep_a_port = _validate_optional_port(raw.get("endpoint_a_port"), f"{context}.endpoint_a_port")
    ep_b_port = _validate_optional_port(raw.get("endpoint_b_port"), f"{context}.endpoint_b_port")
    proto_raw = _require_non_empty_str(raw, "protocol", context).upper()
    if proto_raw not in VALID_FLOW_PROTOCOLS:
        raise FlowAnnotationValidationError(
            f"{context}.protocol must be one of {sorted(VALID_FLOW_PROTOCOLS)}, got {proto_raw!r}."
        )

    return FlowKeyRef(
        endpoint_a_ip=ep_a_ip,
        endpoint_a_port=ep_a_port,
        endpoint_b_ip=ep_b_ip,
        endpoint_b_port=ep_b_port,
        protocol=proto_raw,
        ip_version=ip_version,
    )


def _validate_flow_ref(raw: Any, context: str) -> FlowInstanceRef:
    if not isinstance(raw, Mapping):
        raise FlowAnnotationValidationError(f"{context} must be a JSON object.")
    _reject_unknown_keys(raw, _FLOW_REF_KEYS, context)

    flow_index = _require_int(raw.get("flow_index"), f"{context}.flow_index", minimum=0)
    flow_key = _validate_flow_key_ref(raw.get("flow_key"), f"{context}.flow_key")
    init_ip, init_ver = _validate_ip(raw.get("initiator_ip"), f"{context}.initiator_ip")
    resp_ip, resp_ver = _validate_ip(raw.get("responder_ip"), f"{context}.responder_ip")
    if init_ver != flow_key.ip_version or resp_ver != flow_key.ip_version:
        raise FlowAnnotationValidationError(
            f"{context}: initiator/responder IP version does not match flow_key.ip_version."
        )
    init_port = _validate_optional_port(raw.get("initiator_port"), f"{context}.initiator_port")
    resp_port = _validate_optional_port(raw.get("responder_port"), f"{context}.responder_port")

    key_pair = {
        (flow_key.endpoint_a_ip, flow_key.endpoint_a_port),
        (flow_key.endpoint_b_ip, flow_key.endpoint_b_port),
    }
    if (init_ip, init_port) not in key_pair or (resp_ip, resp_port) not in key_pair:
        raise FlowAnnotationValidationError(
            f"{context}: initiator/responder endpoints do not match flow_key endpoints."
        )

    first_seen = _require_finite_float(raw.get("first_seen"), f"{context}.first_seen", minimum=0.0)
    last_seen = _require_finite_float(raw.get("last_seen"), f"{context}.last_seen", minimum=0.0)
    if last_seen < first_seen:
        raise FlowAnnotationValidationError(
            f"{context}.last_seen ({last_seen}) cannot be earlier than first_seen ({first_seen})."
        )
    total_packets = _require_int(raw.get("total_packets"), f"{context}.total_packets", minimum=1)
    total_ip_bytes = _require_int(raw.get("total_ip_bytes"), f"{context}.total_ip_bytes", minimum=0)

    return FlowInstanceRef(
        flow_index=flow_index,
        flow_key=flow_key,
        initiator_ip=init_ip,
        initiator_port=init_port,
        responder_ip=resp_ip,
        responder_port=resp_port,
        first_seen=first_seen,
        last_seen=last_seen,
        total_packets=total_packets,
        total_ip_bytes=total_ip_bytes,
    )


def _validate_window(raw: Any, context: str) -> EvidenceWindow:
    if not isinstance(raw, Mapping):
        raise FlowAnnotationValidationError(f"{context} must be a JSON object.")
    _reject_unknown_keys(raw, _WINDOW_KEYS, context)
    start_iso, start_ep = _parse_iso_utc(raw.get("start_iso"), f"{context}.start_iso")
    end_iso, end_ep = _parse_iso_utc(raw.get("end_iso"), f"{context}.end_iso")
    if end_ep < start_ep:
        raise FlowAnnotationValidationError(
            f"{context}.end_iso ({end_iso}) cannot be earlier than start_iso ({start_iso})."
        )
    return EvidenceWindow(start_iso=start_iso, end_iso=end_iso)


def validate_flow_annotation_sidecar(raw: Mapping[str, Any]) -> FlowAnnotationSidecar:
    """Strictly validate a parsed JSON mapping into ``FlowAnnotationSidecar``."""
    if not isinstance(raw, Mapping):
        raise FlowAnnotationValidationError("Annotation sidecar root must be a JSON object.")
    _reject_unknown_keys(raw, _TOP_LEVEL_KEYS, "sidecar")

    schema_version = _require_non_empty_str(raw, "schema_version", "sidecar")
    if schema_version != FLOW_ANNOTATIONS_SCHEMA_VERSION:
        raise FlowAnnotationValidationError(
            f"Unsupported annotation schema_version {schema_version!r}; "
            f"expected {FLOW_ANNOTATIONS_SCHEMA_VERSION!r}."
        )

    session_id = _require_non_empty_str(raw, "session_id", "sidecar")
    raw_sha = _require_non_empty_str(raw, "source_jsonl_sha256", "sidecar").lower()
    if not _SHA256_RE.match(raw_sha):
        raise FlowAnnotationValidationError(
            "sidecar.source_jsonl_sha256 must be a 64-character lowercase hex SHA-256 digest."
        )

    source_schema_version = _require_non_empty_str(raw, "source_schema_version", "sidecar")
    if source_schema_version != METADATA_SCHEMA_VERSION:
        raise FlowAnnotationValidationError(
            f"Unsupported source_schema_version {source_schema_version!r}; "
            f"expected {METADATA_SCHEMA_VERSION!r}."
        )

    raw_ft = raw.get("flow_tracker_config")
    if not isinstance(raw_ft, Mapping):
        raise FlowAnnotationValidationError("sidecar.flow_tracker_config must be a JSON object.")
    _reject_unknown_keys(raw_ft, _FLOW_TRACKER_KEYS, "sidecar.flow_tracker_config")
    idle_timeout = _require_finite_float(
        raw_ft.get("idle_timeout_seconds"),
        "sidecar.flow_tracker_config.idle_timeout_seconds",
        minimum=0.0,
        allow_zero=False,
    )
    max_active = _require_int(
        raw_ft.get("max_active_flows"),
        "sidecar.flow_tracker_config.max_active_flows",
        minimum=1,
    )
    ft_prov = FlowTrackerProvenance(
        idle_timeout_seconds=idle_timeout, max_active_flows=max_active
    )

    created_at_utc, _ = _parse_iso_utc(raw.get("created_at_utc"), "sidecar.created_at_utc")
    annotator = _require_non_empty_str(raw, "annotator", "sidecar")

    default_policy = _require_non_empty_str(raw, "default_unannotated_policy", "sidecar").lower()
    if default_policy != DEFAULT_UNANNOTATED_POLICY:
        raise FlowAnnotationValidationError(
            f"sidecar.default_unannotated_policy must be {DEFAULT_UNANNOTATED_POLICY!r}, "
            f"got {default_policy!r}."
        )

    raw_split = raw.get("split")
    split: Optional[str] = None
    if raw_split is not None:
        if not isinstance(raw_split, str) or not raw_split.strip():
            raise FlowAnnotationValidationError("sidecar.split must be a non-empty string or null.")
        norm_split = raw_split.strip().lower()
        if norm_split not in VALID_SPLITS:
            raise FlowAnnotationValidationError(
                f"sidecar.split must be one of {sorted(VALID_SPLITS)}, got {raw_split!r}."
            )
        split = norm_split

    raw_annotations = raw.get("annotations")
    if not isinstance(raw_annotations, list):
        raise FlowAnnotationValidationError("sidecar.annotations must be a JSON array.")

    seen_ids: set[str] = set()
    seen_flow_indices: set[int] = set()
    seen_flow_signatures: set[tuple[Any, ...]] = set()
    parsed: list[FlowAnnotationRecord] = []

    for idx, item in enumerate(raw_annotations):
        ctx = f"sidecar.annotations[{idx}]"
        if not isinstance(item, Mapping):
            raise FlowAnnotationValidationError(f"{ctx} must be a JSON object.")
        _reject_unknown_keys(item, _ANNOTATION_KEYS, ctx)

        ann_id = _require_non_empty_str(item, "annotation_id", ctx)
        if ann_id in seen_ids:
            raise FlowAnnotationValidationError(
                f"Duplicate annotation_id {ann_id!r} in {ctx}."
            )
        seen_ids.add(ann_id)

        flow_ref = _validate_flow_ref(item.get("flow_ref"), f"{ctx}.flow_ref")
        sig = (
            flow_ref.flow_key,
            flow_ref.first_seen,
            flow_ref.last_seen,
            flow_ref.total_packets,
        )
        if flow_ref.flow_index in seen_flow_indices or sig in seen_flow_signatures:
            raise FlowAnnotationValidationError(
                f"Conflicting or duplicate flow_ref at {ctx} (flow_index={flow_ref.flow_index})."
            )
        seen_flow_indices.add(flow_ref.flow_index)
        seen_flow_signatures.add(sig)

        label = _require_non_empty_str(item, "label", ctx).lower()
        if label not in VALID_FLOW_LABELS:
            raise FlowAnnotationValidationError(
                f"{ctx}.label must be one of {sorted(VALID_FLOW_LABELS)}, got {label!r}."
            )

        evidence_type = _require_non_empty_str(item, "evidence_type", ctx).lower()
        if evidence_type not in VALID_EVIDENCE_TYPES:
            raise FlowAnnotationValidationError(
                f"{ctx}.evidence_type must be one of {sorted(VALID_EVIDENCE_TYPES)}, "
                f"got {evidence_type!r}."
            )
        if label == "benign_observed" and evidence_type not in _BENIGN_ALLOWED_EVIDENCE_TYPES:
            raise FlowAnnotationValidationError(
                f"{ctx}: benign_observed requires evidence_type in "
                f"{sorted(_BENIGN_ALLOWED_EVIDENCE_TYPES)}, got {evidence_type!r}."
            )
        if label == "positive_controlled" and evidence_type not in _POSITIVE_ALLOWED_EVIDENCE_TYPES:
            raise FlowAnnotationValidationError(
                f"{ctx}: positive_controlled requires evidence_type in "
                f"{sorted(_POSITIVE_ALLOWED_EVIDENCE_TYPES)}, got {evidence_type!r}."
            )

        evidence_summary = _require_non_empty_str(item, "evidence_summary", ctx)
        window = _validate_window(item.get("evidence_window_utc"), f"{ctx}.evidence_window_utc")
        ann_annotator = _require_non_empty_str(item, "annotator", ctx)

        confidence = _require_non_empty_str(item, "confidence", ctx).lower()
        if confidence not in VALID_CONFIDENCE_LEVELS:
            raise FlowAnnotationValidationError(
                f"{ctx}.confidence must be one of {sorted(VALID_CONFIDENCE_LEVELS)}, "
                f"got {confidence!r}."
            )

        raw_lims = item.get("limitations", [])
        if not isinstance(raw_lims, list) or any(
            not isinstance(x, str) or not x.strip() for x in raw_lims
        ):
            raise FlowAnnotationValidationError(
                f"{ctx}.limitations must be a list of non-empty strings."
            )
        limitations = tuple(x.strip() for x in raw_lims)

        raw_excl = item.get("exclusion_reason")
        if label == "excluded":
            if not isinstance(raw_excl, str) or not raw_excl.strip():
                raise FlowAnnotationValidationError(
                    f"{ctx}.exclusion_reason is required when label is 'excluded'."
                )
            exclusion_reason: Optional[str] = raw_excl.strip()
        else:
            if raw_excl is not None:
                raise FlowAnnotationValidationError(
                    f"{ctx}.exclusion_reason must be null unless label is 'excluded'."
                )
            exclusion_reason = None

        parsed.append(
            FlowAnnotationRecord(
                annotation_id=ann_id,
                flow_ref=flow_ref,
                label=label,
                evidence_type=evidence_type,
                evidence_summary=evidence_summary,
                evidence_window_utc=window,
                annotator=ann_annotator,
                confidence=confidence,
                limitations=limitations,
                exclusion_reason=exclusion_reason,
            )
        )

    return FlowAnnotationSidecar(
        schema_version=schema_version,
        session_id=session_id,
        source_jsonl_sha256=raw_sha,
        source_schema_version=source_schema_version,
        flow_tracker_config=ft_prov,
        created_at_utc=created_at_utc,
        annotator=annotator,
        default_unannotated_policy=default_policy,
        split=split,
        annotations=tuple(parsed),
    )


def load_flow_annotation_sidecar(path: Union[str, Path]) -> FlowAnnotationSidecar:
    """Load and strictly validate a ``netsentry.flow_annotations.v1`` JSON file."""
    target = Path(path)
    if not target.exists() or not target.is_file():
        raise FlowAnnotationValidationError(
            f"Annotation sidecar file not found: {target}"
        )
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FlowAnnotationValidationError(
            f"Failed to read annotation sidecar JSON ({target}): {exc}"
        ) from exc
    return validate_flow_annotation_sidecar(raw)


def write_flow_annotation_sidecar(
    sidecar: FlowAnnotationSidecar, path: Union[str, Path]
) -> Path:
    """Validate and write a ``FlowAnnotationSidecar`` to disk."""
    payload = sidecar.to_dict()
    validate_flow_annotation_sidecar(payload)
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")
    return destination


def verify_annotation_source_integrity(
    sidecar: FlowAnnotationSidecar,
    jsonl_path: Union[str, Path],
    *,
    meta_sidecar_path: Optional[Union[str, Path]] = None,
) -> SourceIntegrityResult:
    """Verify source JSONL and ``.meta.json`` integrity in bounded memory.

    Never trusts any path inside an annotation file to redirect validation.
    Does NOT verify flow existence or 1:1 ``flow_ref`` mapping (deferred to Batch 4C3).
    """
    target_jsonl = Path(jsonl_path)
    resolved_meta = (
        Path(meta_sidecar_path)
        if meta_sidecar_path is not None
        else _derive_sidecar_path(target_jsonl)
    )
    errors: list[str] = []
    computed_sha: Optional[str] = None
    sidecar_status: Optional[str] = None
    source_schema: Optional[str] = None
    records_written: Optional[int] = None
    actual_lines = 0

    def _result() -> SourceIntegrityResult:
        return SourceIntegrityResult(
            verified=len(errors) == 0,
            jsonl_path=str(target_jsonl),
            sidecar_path=str(resolved_meta),
            computed_sha256=computed_sha,
            expected_sha256=sidecar.source_jsonl_sha256,
            sidecar_status=sidecar_status,
            source_schema_version=source_schema,
            actual_line_count=actual_lines,
            records_written=records_written,
            flow_existence_verified=False,
            errors=tuple(errors),
        )

    if target_jsonl.name.endswith(".jsonl.part"):
        errors.append(
            f"Refusing unfinalized .jsonl.part recording: {target_jsonl}"
        )
        return _result()

    if not target_jsonl.exists() or not target_jsonl.is_file():
        errors.append(f"Source JSONL recording not found: {target_jsonl}")
        return _result()

    if not resolved_meta.exists() or not resolved_meta.is_file():
        errors.append(f"Recording .meta.json sidecar not found: {resolved_meta}")
        return _result()

    try:
        meta_raw = json.loads(resolved_meta.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        errors.append(f"Invalid .meta.json sidecar ({resolved_meta}): {exc}")
        return _result()

    if not isinstance(meta_raw, dict):
        errors.append("Recording .meta.json sidecar root must be a JSON object.")
        return _result()

    raw_status = meta_raw.get("status")
    sidecar_status = raw_status if isinstance(raw_status, str) else None
    raw_schema = meta_raw.get("schema_version")
    source_schema = raw_schema if isinstance(raw_schema, str) else None
    raw_recs = meta_raw.get("records_written")
    if isinstance(raw_recs, int) and not isinstance(raw_recs, bool) and raw_recs >= 0:
        records_written = raw_recs

    if sidecar_status != "completed":
        errors.append(
            f"Recording .meta.json status is {sidecar_status!r}; expected 'completed'."
        )
    if source_schema != sidecar.source_schema_version:
        errors.append(
            f"Source schema mismatch: .meta.json has {source_schema!r}, "
            f"annotation sidecar expects {sidecar.source_schema_version!r}."
        )

    hasher = hashlib.sha256()
    total_bytes = 0
    last_byte: Optional[int] = None
    try:
        with target_jsonl.open("rb") as handle:
            while True:
                chunk = handle.read(_READ_CHUNK_BYTES)
                if not chunk:
                    break
                hasher.update(chunk)
                total_bytes += len(chunk)
                actual_lines += chunk.count(b"\n")
                last_byte = chunk[-1]
        if total_bytes > 0 and last_byte != 10:
            actual_lines += 1
    except OSError as exc:
        errors.append(f"Failed reading source JSONL: {exc}")
        return _result()

    computed_sha = hasher.hexdigest().lower()
    if computed_sha != sidecar.source_jsonl_sha256:
        errors.append(
            f"SHA-256 mismatch: annotation expects {sidecar.source_jsonl_sha256}, "
            f"source JSONL is {computed_sha}."
        )
    meta_sha = meta_raw.get("sha256")
    if not isinstance(meta_sha, str) or meta_sha.strip().lower() != computed_sha:
        errors.append("Recording .meta.json sha256 does not match source JSONL.")
    if records_written is None or actual_lines != records_written:
        errors.append(
            f"Record count mismatch: .meta.json expects {records_written}, "
            f"found {actual_lines} line(s)."
        )

    return _result()


_ECHO_PAIR_V4 = frozenset({(8, 0), (0, 0)})
_ECHO_PAIR_V6 = frozenset({(128, 0), (129, 0)})

VALID_ANNOTATION_RESOLUTION_STATUSES = frozenset(
    {
        "valid",
        "not_found",
        "ambiguous",
        "duplicate_annotation",
        "source_mismatch",
        "unsupported_identity",
    }
)


@dataclass(frozen=True)
class ReconstructedFlow:
    """Deterministic reconstructed flow identity from a JSONL recording."""

    flow_ref: FlowInstanceRef
    finalization_reason: str
    identity_ambiguous: bool = False
    limitation_reason: Optional[str] = None
    icmp_type_codes: tuple[tuple[Optional[int], Optional[int]], ...] = ()


@dataclass(frozen=True)
class AnnotationResolutionResult:
    """Resolution outcome for one annotation record."""

    annotation_id: str
    status: str
    matched_flow_index: Optional[int] = None
    candidate_flow_indices: tuple[int, ...] = ()
    reason: Optional[str] = None


@dataclass(frozen=True)
class AnnotationMappingReport:
    """Full result of verifying annotations against reconstructed recording flows."""

    verified: bool
    status: str
    source_integrity: SourceIntegrityResult
    reconstructed_flow_count: int
    results: tuple[AnnotationResolutionResult, ...] = ()
    errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class FlowInventory:
    """Unannotated deterministic flow-identity inventory for a JSONL recording."""

    source_integrity: SourceIntegrityResult
    session_id: Optional[str]
    total_flows: int
    counts_by_protocol: dict[str, int]
    counts_by_ip_version: dict[int, int]
    counts_by_finalization_reason: dict[str, int]
    ambiguous_flow_count: int
    duplicate_tuple_count: int
    flows: tuple[ReconstructedFlow, ...] = ()


def _flow_record_to_reconstructed(
    record: FlowRecord,
    *,
    flow_index: int,
    finalization_reason: str,
    icmp_codes: frozenset[tuple[Optional[int], Optional[int]]],
) -> ReconstructedFlow:
    ip_ver = int(ipaddress.ip_address(record.initiator_ip).version)
    fk = FlowKeyRef(
        endpoint_a_ip=record.flow_key.endpoint_a_ip,
        endpoint_a_port=record.flow_key.endpoint_a_port,
        endpoint_b_ip=record.flow_key.endpoint_b_ip,
        endpoint_b_port=record.flow_key.endpoint_b_port,
        protocol=record.flow_key.protocol,
        ip_version=ip_ver,
    )
    ref = FlowInstanceRef(
        flow_index=flow_index,
        flow_key=fk,
        initiator_ip=record.initiator_ip,
        initiator_port=record.initiator_port,
        responder_ip=record.responder_ip,
        responder_port=record.responder_port,
        first_seen=float(record.first_seen),
        last_seen=float(record.last_seen),
        total_packets=int(record.total_packets),
        total_ip_bytes=int(record.total_ip_bytes),
    )

    ambiguous = False
    limitation: Optional[str] = None
    if record.protocol == "ICMP":
        ambiguous = True
        limitation = (
            "ICMP annotation identity is unsupported in netsentry.metadata.v1 "
            "(lacks icmp_id/icmp_seq discriminators; FlowTracker merges concurrent "
            "or same-type ICMP conversations under one FlowKey)."
        )
    elif record.protocol == "OTHER":
        ambiguous = True
        limitation = (
            "OTHER annotation identity is unsupported in netsentry.metadata.v1 "
            "(raw IP protocol number is collapsed and ports are absent)."
        )

    sorted_codes = tuple(
        sorted(
            icmp_codes,
            key=lambda pair: (
                pair[0] if pair[0] is not None else -1,
                pair[1] if pair[1] is not None else -1,
            ),
        )
    )
    return ReconstructedFlow(
        flow_ref=ref,
        finalization_reason=finalization_reason,
        identity_ambiguous=ambiguous,
        limitation_reason=limitation,
        icmp_type_codes=sorted_codes,
    )


def reconstruct_flows_from_jsonl(
    jsonl_path: Union[str, Path],
    *,
    idle_timeout_seconds: float = 60.0,
    max_active_flows: int = 10_000,
) -> list[ReconstructedFlow]:
    """Stream a JSONL recording through ``FlowTracker`` and return deterministic flow identities."""
    tracker = FlowTracker(
        idle_timeout=idle_timeout_seconds,
        max_active_flows=max_active_flows,
        max_completed_flows=max_active_flows,
    )
    reconstructed: list[ReconstructedFlow] = []
    active_icmp_codes: dict[FlowKey, set[tuple[Optional[int], Optional[int]]]] = defaultdict(set)
    flow_index = 0

    def _drain_completed(reason: str) -> None:
        nonlocal flow_index
        for rec in tracker.get_completed_flows(clear=True):
            codes = frozenset(active_icmp_codes.pop(rec.flow_key, set()))
            reconstructed.append(
                _flow_record_to_reconstructed(
                    rec,
                    flow_index=flow_index,
                    finalization_reason=reason,
                    icmp_codes=codes,
                )
            )
            flow_index += 1

    target = Path(jsonl_path)
    with target.open("r", encoding="utf-8") as handle:
        for raw_line in handle:
            parsed = json.loads(raw_line)
            normalized = normalize_metadata_event(parsed)
            record = tracker.process_packet(normalized)
            _drain_completed("idle_or_eviction")
            if record is not None and record.protocol == "ICMP":
                active_icmp_codes[record.flow_key].add(
                    (normalized.get("icmp_type"), normalized.get("icmp_code"))
                )

    tracker.flush_active_flows()
    _drain_completed("eof_flush")
    return reconstructed


def _flow_signature_matches(
    candidate: FlowInstanceRef, target: FlowInstanceRef
) -> bool:
    return (
        candidate.flow_key == target.flow_key
        and candidate.initiator_ip == target.initiator_ip
        and candidate.initiator_port == target.initiator_port
        and candidate.responder_ip == target.responder_ip
        and candidate.responder_port == target.responder_port
        and math.isclose(candidate.first_seen, target.first_seen, rel_tol=0.0, abs_tol=1e-9)
        and math.isclose(candidate.last_seen, target.last_seen, rel_tol=0.0, abs_tol=1e-9)
        and candidate.total_packets == target.total_packets
        and candidate.total_ip_bytes == target.total_ip_bytes
    )


def resolve_flow_annotations(
    sidecar: FlowAnnotationSidecar,
    jsonl_path: Union[str, Path],
    *,
    meta_sidecar_path: Optional[Union[str, Path]] = None,
) -> AnnotationMappingReport:
    """Verify source integrity and resolve every annotation 1:1 against reconstructed flows."""
    integrity = verify_annotation_source_integrity(
        sidecar, jsonl_path, meta_sidecar_path=meta_sidecar_path
    )
    errors = list(integrity.errors)

    # Check session_id against .meta.json when available
    meta_path = Path(integrity.sidecar_path)
    if meta_path.is_file():
        try:
            meta_raw = json.loads(meta_path.read_text(encoding="utf-8"))
            meta_sid = meta_raw.get("session_id") if isinstance(meta_raw, dict) else None
            if meta_sid != sidecar.session_id:
                errors.append(
                    f"Session ID mismatch: .meta.json has {meta_sid!r}, "
                    f"annotation sidecar has {sidecar.session_id!r}."
                )
        except Exception:
            pass

    if not integrity.verified or errors:
        return AnnotationMappingReport(
            verified=False,
            status="source_mismatch",
            source_integrity=integrity,
            reconstructed_flow_count=0,
            results=(),
            errors=tuple(errors),
        )

    try:
        reconstructed = reconstruct_flows_from_jsonl(
            jsonl_path,
            idle_timeout_seconds=sidecar.flow_tracker_config.idle_timeout_seconds,
            max_active_flows=sidecar.flow_tracker_config.max_active_flows,
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, MetadataValidationError) as exc:
        return AnnotationMappingReport(
            verified=False,
            status="source_mismatch",
            source_integrity=integrity,
            reconstructed_flow_count=0,
            results=(),
            errors=(f"Failed reconstructing flows from source JSONL: {exc}",),
        )

    by_key: dict[FlowKeyRef, list[ReconstructedFlow]] = defaultdict(list)
    for flow in reconstructed:
        by_key[flow.flow_ref.flow_key].append(flow)

    # Detect exact duplicate reconstructed signatures (e.g., identical timestamps/counts)
    results: list[AnnotationResolutionResult] = []
    claimed_indices: dict[int, str] = {}
    overall_ok = True

    for ann in sidecar.annotations:
        target_ref = ann.flow_ref
        proto = target_ref.flow_key.protocol
        if proto not in SUPPORTED_ANNOTATION_PROTOCOLS:
            overall_ok = False
            reason = (
                f"Unsupported annotation protocol {proto!r}: only TCP and UDP "
                "have unique per-flow identity in netsentry.metadata.v1."
            )
            results.append(
                AnnotationResolutionResult(
                    annotation_id=ann.annotation_id,
                    status="unsupported_identity",
                    reason=reason,
                )
            )
            continue

        candidates = [
            flow
            for flow in by_key.get(target_ref.flow_key, ())
            if _flow_signature_matches(flow.flow_ref, target_ref)
        ]

        if not candidates:
            overall_ok = False
            results.append(
                AnnotationResolutionResult(
                    annotation_id=ann.annotation_id,
                    status="not_found",
                    reason="No reconstructed flow matches flow_ref signature.",
                )
            )
            continue

        # Also check flow_index agreement independently; do not trust flow_index blindly
        exact_with_index = [
            flow for flow in candidates if flow.flow_ref.flow_index == target_ref.flow_index
        ]
        if len(candidates) > 1 and not exact_with_index:
            overall_ok = False
            results.append(
                AnnotationResolutionResult(
                    annotation_id=ann.annotation_id,
                    status="ambiguous",
                    candidate_flow_indices=tuple(f.flow_ref.flow_index for f in candidates),
                    reason="Multiple reconstructed flows match flow_ref signature.",
                )
            )
            continue

        if len(exact_with_index) > 1:
            overall_ok = False
            results.append(
                AnnotationResolutionResult(
                    annotation_id=ann.annotation_id,
                    status="ambiguous",
                    candidate_flow_indices=tuple(f.flow_ref.flow_index for f in exact_with_index),
                    reason="Multiple reconstructed flows match flow_ref including flow_index.",
                )
            )
            continue

        if not exact_with_index:
            overall_ok = False
            results.append(
                AnnotationResolutionResult(
                    annotation_id=ann.annotation_id,
                    status="not_found",
                    candidate_flow_indices=tuple(f.flow_ref.flow_index for f in candidates),
                    reason=(
                        f"flow_index mismatch: annotation specifies {target_ref.flow_index}, "
                        f"matched flow has {[f.flow_ref.flow_index for f in candidates]}."
                    ),
                )
            )
            continue

        matched = exact_with_index[0]
        if matched.identity_ambiguous:
            overall_ok = False
            results.append(
                AnnotationResolutionResult(
                    annotation_id=ann.annotation_id,
                    status="unsupported_identity",
                    matched_flow_index=matched.flow_ref.flow_index,
                    reason=matched.limitation_reason,
                )
            )
            continue

        if matched.flow_ref.flow_index in claimed_indices:
            overall_ok = False
            results.append(
                AnnotationResolutionResult(
                    annotation_id=ann.annotation_id,
                    status="duplicate_annotation",
                    matched_flow_index=matched.flow_ref.flow_index,
                    reason=(
                        f"Flow {matched.flow_ref.flow_index} already claimed by "
                        f"{claimed_indices[matched.flow_ref.flow_index]}."
                    ),
                )
            )
            continue

        claimed_indices[matched.flow_ref.flow_index] = ann.annotation_id
        results.append(
            AnnotationResolutionResult(
                annotation_id=ann.annotation_id,
                status="valid",
                matched_flow_index=matched.flow_ref.flow_index,
            )
        )

    final_status = "valid" if overall_ok else "invalid"
    return AnnotationMappingReport(
        verified=overall_ok,
        status=final_status,
        source_integrity=integrity,
        reconstructed_flow_count=len(reconstructed),
        results=tuple(results),
        errors=tuple(r.reason for r in results if r.status != "valid" and r.reason),
    )


def inspect_recording_flows(
    jsonl_path: Union[str, Path],
    *,
    meta_sidecar_path: Optional[Union[str, Path]] = None,
    idle_timeout_seconds: float = 60.0,
    max_active_flows: int = 10_000,
) -> FlowInventory:
    """Verify a finalized recording and produce an unannotated deterministic flow inventory."""
    target = Path(jsonl_path)
    resolved_meta = (
        Path(meta_sidecar_path)
        if meta_sidecar_path is not None
        else _derive_sidecar_path(target)
    )
    if not resolved_meta.is_file():
        raise FlowAnnotationValidationError(
            f"Recording .meta.json sidecar not found: {resolved_meta}"
        )
    meta_raw = json.loads(resolved_meta.read_text(encoding="utf-8"))
    if not isinstance(meta_raw, dict):
        raise FlowAnnotationValidationError("Recording .meta.json must be a JSON object.")

    dummy_sidecar = FlowAnnotationSidecar(
        schema_version=FLOW_ANNOTATIONS_SCHEMA_VERSION,
        session_id=str(meta_raw.get("session_id") or "UNKNOWN"),
        source_jsonl_sha256=str(meta_raw.get("sha256") or ("0" * 64)).lower(),
        source_schema_version=METADATA_SCHEMA_VERSION,
        flow_tracker_config=FlowTrackerProvenance(
            idle_timeout_seconds=idle_timeout_seconds,
            max_active_flows=max_active_flows,
        ),
        created_at_utc="1970-01-01T00:00:00Z",
        annotator="system:inventory",
        default_unannotated_policy=DEFAULT_UNANNOTATED_POLICY,
        annotations=(),
    )
    integrity = verify_annotation_source_integrity(
        dummy_sidecar, target, meta_sidecar_path=resolved_meta
    )
    if not integrity.verified:
        raise FlowAnnotationValidationError(
            f"Source integrity failed for {target}: {list(integrity.errors)}"
        )

    flows = reconstruct_flows_from_jsonl(
        target,
        idle_timeout_seconds=idle_timeout_seconds,
        max_active_flows=max_active_flows,
    )
    proto_counts = Counter(f.flow_ref.flow_key.protocol for f in flows)
    ver_counts = Counter(f.flow_ref.flow_key.ip_version for f in flows)
    fin_counts = Counter(f.finalization_reason for f in flows)
    key_counts = Counter(f.flow_ref.flow_key for f in flows)
    dup_tuples = sum(1 for c in key_counts.values() if c > 1)
    ambiguous_count = sum(1 for f in flows if f.identity_ambiguous)

    return FlowInventory(
        source_integrity=integrity,
        session_id=meta_raw.get("session_id"),
        total_flows=len(flows),
        counts_by_protocol=dict(proto_counts),
        counts_by_ip_version=dict(ver_counts),
        counts_by_finalization_reason=dict(fin_counts),
        ambiguous_flow_count=ambiguous_count,
        duplicate_tuple_count=dup_tuples,
        flows=tuple(flows),
    )


__all__ = [
    "AnnotationMappingReport",
    "AnnotationResolutionResult",
    "DEFAULT_UNANNOTATED_POLICY",
    "EvidenceWindow",
    "FLOW_ANNOTATIONS_SCHEMA_VERSION",
    "FlowAnnotationRecord",
    "FlowAnnotationSidecar",
    "FlowAnnotationValidationError",
    "FlowInstanceRef",
    "FlowInventory",
    "FlowKeyRef",
    "FlowTrackerProvenance",
    "ReconstructedFlow",
    "SUPPORTED_ANNOTATION_PROTOCOLS",
    "SourceIntegrityResult",
    "VALID_ANNOTATION_RESOLUTION_STATUSES",
    "VALID_CONFIDENCE_LEVELS",
    "VALID_EVIDENCE_TYPES",
    "VALID_FLOW_LABELS",
    "VALID_FLOW_PROTOCOLS",
    "inspect_recording_flows",
    "load_flow_annotation_sidecar",
    "reconstruct_flows_from_jsonl",
    "resolve_flow_annotations",
    "validate_flow_annotation_sidecar",
    "verify_annotation_source_integrity",
    "write_flow_annotation_sidecar",
]
