"""Controlled local human-in-the-loop flow annotation workflow (M20 Batch 4C4).

Verifies finalized ``netsentry.metadata.v1`` JSONL recordings, presents only
eligible ``TCP``/``UDP`` reconstructed flows, enforces explicit human label and
evidence entry, validates via Batch 4C2/4C3, and writes ``.annotations.json``
atomically after explicit confirmation.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Any, Callable, Optional, Union
import uuid

from netsentry.capture.metadata_schema import METADATA_SCHEMA_VERSION
from netsentry.evaluation.benchmark import VALID_SPLITS
from netsentry.evaluation.flow_annotations import (
    DEFAULT_UNANNOTATED_POLICY,
    FLOW_ANNOTATIONS_SCHEMA_VERSION,
    SUPPORTED_ANNOTATION_PROTOCOLS,
    FlowAnnotationSidecar,
    FlowAnnotationValidationError,
    FlowInventory,
    FlowTrackerProvenance,
    ReconstructedFlow,
    inspect_recording_flows,
    resolve_flow_annotations,
    validate_flow_annotation_sidecar,
)


def _utc_iso_from_epoch(epoch: float) -> str:
    return (
        datetime.fromtimestamp(epoch, tz=timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _utc_iso_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def derive_annotation_sidecar_path(jsonl_path: Union[str, Path]) -> Path:
    """Derive ``<stem>.annotations.json`` sibling path from a JSONL recording."""
    target = Path(jsonl_path)
    if target.name.endswith(".jsonl"):
        return target.with_suffix(".annotations.json")
    return Path(f"{target}.annotations.json")


def write_flow_annotation_sidecar_atomic(
    sidecar: FlowAnnotationSidecar,
    jsonl_path: Union[str, Path],
    output_path: Union[str, Path],
    *,
    allow_overwrite: bool = False,
) -> Path:
    """Validate schema + 1:1 flow mapping, then atomically write the sidecar."""
    payload = sidecar.to_dict()
    validated = validate_flow_annotation_sidecar(payload)
    mapping = resolve_flow_annotations(validated, jsonl_path)
    if not mapping.verified:
        raise FlowAnnotationValidationError(
            f"Annotation mapping verification failed: {list(mapping.errors)}"
        )

    destination = Path(output_path)
    if destination.exists() and not allow_overwrite:
        raise FileExistsError(
            f"Annotation sidecar already exists (overwrite not confirmed): {destination}"
        )

    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = destination.with_name(f"{destination.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        with tmp_path.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
            handle.write("\n")
            handle.flush()
        os.replace(tmp_path, destination)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
    return destination


@dataclass(frozen=True)
class AnnotationCandidateSummary:
    """Prepared candidate inventory separating eligible TCP/UDP from ICMP/OTHER."""

    inventory: FlowInventory
    eligible_candidates: tuple[ReconstructedFlow, ...]
    unsupported_flows: tuple[ReconstructedFlow, ...]


def prepare_annotation_candidates(
    jsonl_path: Union[str, Path],
    *,
    meta_sidecar_path: Optional[Union[str, Path]] = None,
) -> AnnotationCandidateSummary:
    """Verify source integrity, reconstruct flows, and filter to TCP/UDP."""
    inventory = inspect_recording_flows(
        jsonl_path, meta_sidecar_path=meta_sidecar_path
    )
    eligible = tuple(
        flow
        for flow in inventory.flows
        if flow.flow_ref.flow_key.protocol in SUPPORTED_ANNOTATION_PROTOCOLS
    )
    unsupported = tuple(
        flow
        for flow in inventory.flows
        if flow.flow_ref.flow_key.protocol not in SUPPORTED_ANNOTATION_PROTOCOLS
    )
    return AnnotationCandidateSummary(
        inventory=inventory,
        eligible_candidates=eligible,
        unsupported_flows=unsupported,
    )


def format_candidate_line(flow: ReconstructedFlow) -> str:
    """Format a privacy-safe candidate summary without raw IP addresses or payloads."""
    ref = flow.flow_ref
    fk = ref.flow_key
    start_iso = _utc_iso_from_epoch(ref.first_seen)
    end_iso = _utc_iso_from_epoch(ref.last_seen)
    dur = max(0.0, ref.last_seen - ref.first_seen)
    return (
        f"[flow_index={ref.flow_index}] {fk.protocol} IPv{fk.ip_version} "
        f"ports {ref.initiator_port}->{ref.responder_port} | "
        f"{start_iso}..{end_iso} ({dur:.3f}s) | "
        f"pkts={ref.total_packets} ip_bytes={ref.total_ip_bytes} | "
        f"{flow.finalization_reason}"
    )


def _prompt_non_empty(
    prompt: str,
    input_fn: Callable[[str], str],
    output_fn: Callable[[str], Any],
    error_msg: str,
) -> str:
    while True:
        val = input_fn(prompt).strip()
        if val:
            return val
        output_fn(error_msg)


def _prompt_choice(
    prompt: str,
    valid: dict[str, str],
    input_fn: Callable[[str], str],
    output_fn: Callable[[str], Any],
) -> str:
    while True:
        raw = input_fn(prompt).strip().lower()
        if raw in valid:
            return valid[raw]
        output_fn(f"Invalid choice {raw!r}; expected one of {sorted(valid.keys())}.")


def _prompt_window(
    flow: ReconstructedFlow,
    input_fn: Callable[[str], str],
    output_fn: Callable[[str], Any],
) -> dict[str, str]:
    default_start = _utc_iso_from_epoch(flow.flow_ref.first_seen)
    default_end = _utc_iso_from_epoch(flow.flow_ref.last_seen)
    while True:
        raw_start = input_fn(
            f"  Evidence window start UTC ISO [{default_start}]: "
        ).strip()
        raw_end = input_fn(
            f"  Evidence window end UTC ISO [{default_end}]: "
        ).strip()
        start_iso = raw_start or default_start
        end_iso = raw_end or default_end
        try:
            dt_s = datetime.fromisoformat(start_iso.replace("Z", "+00:00"))
            dt_e = datetime.fromisoformat(end_iso.replace("Z", "+00:00"))
            if dt_s.tzinfo is None or dt_e.tzinfo is None:
                output_fn("  Timestamps must include UTC 'Z' or timezone offset.")
                continue
            if dt_e < dt_s:
                output_fn("  End timestamp cannot be earlier than start timestamp.")
                continue
            return {"start_iso": start_iso, "end_iso": end_iso}
        except ValueError:
            output_fn("  Invalid ISO-8601 timestamp format.")


@dataclass(frozen=True)
class AnnotationWorkflowResult:
    """Outcome of running the controlled annotation workflow."""

    saved: bool
    cancelled: bool
    output_path: Optional[Path]
    eligible_count: int
    unsupported_count: int
    annotated_count: int
    skipped_count: int


def run_interactive_annotation_workflow(
    jsonl_path: Union[str, Path],
    *,
    output_path: Optional[Union[str, Path]] = None,
    meta_sidecar_path: Optional[Union[str, Path]] = None,
    inspect_only: bool = False,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], Any] = print,
) -> AnnotationWorkflowResult:
    """Run the local human-in-the-loop annotation workflow for a JSONL recording."""
    summary = prepare_annotation_candidates(
        jsonl_path, meta_sidecar_path=meta_sidecar_path
    )
    inv = summary.inventory
    eligible = summary.eligible_candidates
    unsupported = summary.unsupported_flows

    output_fn(
        f"Recording {inv.session_id}: {inv.total_flows} reconstructed flow(s) "
        f"({len(eligible)} eligible TCP/UDP, {len(unsupported)} excluded ICMP/OTHER)."
    )

    if inspect_only:
        for flow in eligible:
            output_fn("  " + format_candidate_line(flow))
        return AnnotationWorkflowResult(
            saved=False,
            cancelled=False,
            output_path=None,
            eligible_count=len(eligible),
            unsupported_count=len(unsupported),
            annotated_count=0,
            skipped_count=len(eligible),
        )

    dest = (
        Path(output_path)
        if output_path is not None
        else derive_annotation_sidecar_path(jsonl_path)
    )
    allow_overwrite = False
    if dest.exists():
        ans = input_fn(
            f"Annotation sidecar already exists at {dest}. Overwrite? [y/N]: "
        ).strip().lower()
        if ans not in {"y", "yes"}:
            output_fn("Cancelled without overwriting existing sidecar.")
            return AnnotationWorkflowResult(
                saved=False,
                cancelled=True,
                output_path=None,
                eligible_count=len(eligible),
                unsupported_count=len(unsupported),
                annotated_count=0,
                skipped_count=len(eligible),
            )
        allow_overwrite = True

    annotator = _prompt_non_empty(
        "Annotator identity (e.g., human:analyst): ",
        input_fn,
        output_fn,
        "Annotator identity is required.",
    )

    split: Optional[str] = None
    while True:
        raw_split = input_fn(
            "Session split [calibration/evaluation/blank for none]: "
        ).strip().lower()
        if not raw_split:
            split = None
            break
        if raw_split in VALID_SPLITS:
            split = raw_split
            break
        output_fn(f"Invalid split {raw_split!r}; expected calibration, evaluation, or blank.")

    annotations: list[dict[str, Any]] = []
    seen_flow_indices: set[int] = set()
    skipped = 0

    try:
        for flow in eligible:
            output_fn("")
            output_fn(format_candidate_line(flow))
            action = _prompt_choice(
                "  Label ([b]enign_observed / [p]ositive_controlled / [u]nknown / [e]xcluded / [s]kip / [q]uit): ",
                {
                    "b": "benign_observed",
                    "benign_observed": "benign_observed",
                    "p": "positive_controlled",
                    "positive_controlled": "positive_controlled",
                    "u": "unknown",
                    "unknown": "unknown",
                    "e": "excluded",
                    "excluded": "excluded",
                    "s": "skip",
                    "skip": "skip",
                    "q": "quit",
                    "quit": "quit",
                },
                input_fn,
                output_fn,
            )
            if action == "quit":
                skipped += len(eligible) - (len(annotations) + skipped)
                break
            if action == "skip":
                skipped += 1
                continue

            if flow.flow_ref.flow_index in seen_flow_indices:
                raise FlowAnnotationValidationError(
                    f"Duplicate annotation attempted for flow_index={flow.flow_ref.flow_index}."
                )

            if action == "benign_observed":
                ev_type = _prompt_choice(
                    "  Benign evidence type ([1] controlled_activity / [2] host_process_corroborated): ",
                    {
                        "1": "controlled_activity",
                        "controlled_activity": "controlled_activity",
                        "2": "host_process_corroborated",
                        "host_process_corroborated": "host_process_corroborated",
                    },
                    input_fn,
                    output_fn,
                )
                ev_summary = _prompt_non_empty(
                    "  Supporting benign evidence description: ",
                    input_fn,
                    output_fn,
                    "Explicit supporting evidence is required for benign_observed.",
                )
                window = _prompt_window(flow, input_fn, output_fn)
                confidence = _prompt_choice(
                    "  Confidence ([h]igh / [m]edium / [l]ow): ",
                    {"h": "high", "high": "high", "m": "medium", "medium": "medium", "l": "low", "low": "low"},
                    input_fn,
                    output_fn,
                )
                excl_reason = None
            elif action == "positive_controlled":
                ev_type = _prompt_choice(
                    "  Positive controlled evidence type ([1] controlled_activity / [2] rule_corroborated): ",
                    {
                        "1": "controlled_activity",
                        "controlled_activity": "controlled_activity",
                        "2": "rule_corroborated",
                        "rule_corroborated": "rule_corroborated",
                    },
                    input_fn,
                    output_fn,
                )
                ev_summary = _prompt_non_empty(
                    "  Controlled event evidence description: ",
                    input_fn,
                    output_fn,
                    "Controlled-event evidence is required for positive_controlled.",
                )
                window = _prompt_window(flow, input_fn, output_fn)
                confidence = _prompt_choice(
                    "  Confidence ([h]igh / [m]edium / [l]ow): ",
                    {"h": "high", "high": "high", "m": "medium", "medium": "medium", "l": "low", "low": "low"},
                    input_fn,
                    output_fn,
                )
                excl_reason = None
            elif action == "excluded":
                ev_type = "technical_exclusion"
                excl_reason = _prompt_non_empty(
                    "  Exclusion reason: ",
                    input_fn,
                    output_fn,
                    "Explicit exclusion_reason is required for excluded.",
                )
                ev_summary = f"Excluded: {excl_reason}"
                window = {
                    "start_iso": _utc_iso_from_epoch(flow.flow_ref.first_seen),
                    "end_iso": _utc_iso_from_epoch(flow.flow_ref.last_seen),
                }
                confidence = "high"
            else:
                # unknown
                ev_type = "insufficient_evidence"
                raw_sum = input_fn(
                    "  Notes for unknown [Insufficient evidence during review.]: "
                ).strip()
                ev_summary = raw_sum or "Insufficient evidence during review."
                window = {
                    "start_iso": _utc_iso_from_epoch(flow.flow_ref.first_seen),
                    "end_iso": _utc_iso_from_epoch(flow.flow_ref.last_seen),
                }
                confidence = "low"
                excl_reason = None

            seen_flow_indices.add(flow.flow_ref.flow_index)
            annotations.append(
                {
                    "annotation_id": f"ANN-{len(annotations) + 1:04d}",
                    "flow_ref": flow.flow_ref.to_dict(),
                    "label": action,
                    "evidence_type": ev_type,
                    "evidence_summary": ev_summary,
                    "evidence_window_utc": window,
                    "annotator": annotator,
                    "confidence": confidence,
                    "limitations": [],
                    "exclusion_reason": excl_reason,
                }
            )
    except KeyboardInterrupt:
        output_fn("\nAnnotation cancelled; no sidecar written.")
        return AnnotationWorkflowResult(
            saved=False,
            cancelled=True,
            output_path=None,
            eligible_count=len(eligible),
            unsupported_count=len(unsupported),
            annotated_count=0,
            skipped_count=len(eligible),
        )

    sidecar_dict = {
        "schema_version": FLOW_ANNOTATIONS_SCHEMA_VERSION,
        "session_id": inv.session_id,
        "source_jsonl_sha256": inv.source_integrity.computed_sha256,
        "source_schema_version": METADATA_SCHEMA_VERSION,
        "flow_tracker_config": FlowTrackerProvenance().to_dict(),
        "created_at_utc": _utc_iso_now(),
        "annotator": annotator,
        "default_unannotated_policy": DEFAULT_UNANNOTATED_POLICY,
        "split": split,
        "annotations": annotations,
    }
    sidecar = validate_flow_annotation_sidecar(sidecar_dict)
    mapping = resolve_flow_annotations(
        sidecar, jsonl_path, meta_sidecar_path=meta_sidecar_path
    )
    if not mapping.verified:
        raise FlowAnnotationValidationError(
            f"Pre-save mapping verification failed: {list(mapping.errors)}"
        )

    confirm = input_fn(
        f"Save validated sidecar ({len(annotations)} annotation(s), "
        f"{skipped} unannotated/unknown) to {dest}? [y/N]: "
    ).strip().lower()
    if confirm not in {"y", "yes"}:
        output_fn("Save cancelled; no sidecar written.")
        return AnnotationWorkflowResult(
            saved=False,
            cancelled=True,
            output_path=None,
            eligible_count=len(eligible),
            unsupported_count=len(unsupported),
            annotated_count=len(annotations),
            skipped_count=skipped,
        )

    saved_path = write_flow_annotation_sidecar_atomic(
        sidecar, jsonl_path, dest, allow_overwrite=allow_overwrite
    )
    output_fn(f"Saved validated flow annotation sidecar -> {saved_path}")
    return AnnotationWorkflowResult(
        saved=True,
        cancelled=False,
        output_path=saved_path,
        eligible_count=len(eligible),
        unsupported_count=len(unsupported),
        annotated_count=len(annotations),
        skipped_count=skipped,
    )


__all__ = [
    "AnnotationCandidateSummary",
    "AnnotationWorkflowResult",
    "derive_annotation_sidecar_path",
    "format_candidate_line",
    "prepare_annotation_candidates",
    "run_interactive_annotation_workflow",
    "write_flow_annotation_sidecar_atomic",
]
