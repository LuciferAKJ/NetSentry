"""Rule-based Intrusion Detection Engine for NetSentry.

Coordinates configurable detection rules, updates bidirectional flow state
(including TCP flag counts), isolates individual rule failures, and routes
findings through ``AlertManager`` for duplicate-suppressed alerting.
"""

from collections import OrderedDict
from dataclasses import dataclass, field
import math
from typing import Any, Iterable, Optional, Sequence

from netsentry.detection.alert_manager import AlertManager, AlertSeverity, SecurityAlert
from netsentry.detection.rules import (
    BaseDetectionRule,
    BeaconingRule,
    ConnectionFrequencyRule,
    PortScanRule,
    SynScanRule,
    TrafficVolumeRule,
)
from netsentry.detection.suppression import (
    NoiseControlConfig,
    SUPPRESSION_REASON_ALLOWLIST_GLOBAL,
    SUPPRESSION_REASON_COOLDOWN,
    SuppressionPolicy,
    SuppressionTracker,
)
from netsentry.features.feature_extractor import extract_ml_flow_features
from netsentry.features.flow_tracker import (
    FlowRecord,
    FlowTracker,
    _validate_metadata,
)
from netsentry.features.host_baseline import (
    HostBaselineSnapshot,
    HostBaselineTracker,
)
from netsentry.features.periodic_context import PeriodicSizeContextTracker
from netsentry.ml.ml_detector import (
    ML_RULE_ID,
    MLDetector,
    MLPredictionResult,
)


DEFAULT_MAX_SCORED_FLOWS = 10_000


@dataclass(frozen=True)
class DetectionResult:
    """Structured result from evaluating one packet against the rule engine."""

    accepted: bool
    flow: Optional[FlowRecord] = None
    alerts_created: list[SecurityAlert] = field(default_factory=list)
    suppressed_count: int = 0
    suppressed_by_reason: dict[str, int] = field(default_factory=dict)
    suppression_reasons: list[str] = field(default_factory=list)
    rule_errors: dict[str, str] = field(default_factory=dict)
    ml_result: Optional[MLPredictionResult] = None
    ml_results: list[MLPredictionResult] = field(default_factory=list)


def build_default_rules(
    noise_config: Optional[NoiseControlConfig] = None,
) -> list[BaseDetectionRule]:
    """Construct the default set of NetSentry detection rules."""
    beaconing_cooldown = (
        noise_config.beaconing_steady_state_cooldown_seconds
        if noise_config is not None
        else 0.0
    )
    ignore_established_tcp_responder = (
        noise_config.ignore_established_tcp_responder
        if noise_config is not None
        else False
    )
    ignore_benign_icmpv6_ndp = (
        noise_config.ignore_benign_icmpv6_ndp
        if noise_config is not None
        else False
    )
    return [
        SynScanRule(),
        PortScanRule(),
        ConnectionFrequencyRule(),
        TrafficVolumeRule(
            ignore_established_tcp_responder=ignore_established_tcp_responder
        ),
        BeaconingRule(
            steady_state_cooldown_seconds=beaconing_cooldown,
            ignore_benign_icmpv6_ndp=ignore_benign_icmpv6_ndp,
        ),
    ]


class RuleEngine:
    """Coordinates detection rules, flow tracking, and alert management."""

    def __init__(
        self,
        rules: Optional[Sequence[BaseDetectionRule]] = None,
        alert_manager: Optional[AlertManager] = None,
        flow_tracker: Optional[FlowTracker] = None,
        ml_detector: Optional[MLDetector] = None,
        ml_enabled: bool = True,
        max_scored_flows: int = DEFAULT_MAX_SCORED_FLOWS,
        suppression_policy: Optional[SuppressionPolicy] = None,
        host_baseline_tracker: Optional[HostBaselineTracker] = None,
        noise_config: Optional[NoiseControlConfig] = None,
        periodic_context_tracker: Optional[PeriodicSizeContextTracker] = None,
    ) -> None:
        if (
            isinstance(max_scored_flows, bool)
            or not isinstance(max_scored_flows, int)
            or max_scored_flows < 1
        ):
            raise ValueError("max_scored_flows must be an integer >= 1.")
        if suppression_policy is not None and not isinstance(
            suppression_policy, SuppressionPolicy
        ):
            raise TypeError(
                "suppression_policy must be a SuppressionPolicy instance or None."
            )
        if host_baseline_tracker is not None and not isinstance(
            host_baseline_tracker, HostBaselineTracker
        ):
            raise TypeError(
                "host_baseline_tracker must be a HostBaselineTracker instance or None."
            )

        if noise_config is not None and not isinstance(
            noise_config, NoiseControlConfig
        ):
            raise TypeError(
                "noise_config must be a NoiseControlConfig instance or None."
            )

        self.rules: list[BaseDetectionRule] = (
            list(rules) if rules is not None else build_default_rules(noise_config)
        )
        self.alert_manager = (
            alert_manager if alert_manager is not None else AlertManager()
        )
        self.flow_tracker = (
            flow_tracker if flow_tracker is not None else FlowTracker()
        )
        self.ml_detector = ml_detector
        self.ml_enabled = bool(ml_enabled)
        self.max_scored_flows = max_scored_flows
        self.noise_config = noise_config
        resolver_entries = (
            noise_config.build_suppression_entries() if noise_config is not None else []
        )
        if suppression_policy is not None and resolver_entries:
            combined_entries = (*suppression_policy.entries, *resolver_entries)
            self.suppression_policy = SuppressionPolicy(
                entries=combined_entries,
                max_entries=max(suppression_policy.max_entries, len(combined_entries)),
                apply_to_ml=suppression_policy.apply_to_ml,
            )
        elif suppression_policy is not None:
            self.suppression_policy = suppression_policy
        elif resolver_entries:
            self.suppression_policy = SuppressionPolicy(entries=resolver_entries)
        else:
            self.suppression_policy = SuppressionPolicy()
        self.suppression_tracker = SuppressionTracker()
        self.host_baseline_tracker = (
            host_baseline_tracker
            if host_baseline_tracker is not None
            else HostBaselineTracker()
        )
        self.periodic_context_tracker = (
            periodic_context_tracker
            if periodic_context_tracker is not None
            else PeriodicSizeContextTracker()
        )
        self._scored_flows: OrderedDict[tuple[Any, ...], None] = OrderedDict()
        self.ml_predictions_count: int = 0
        self.ml_alerts_count: int = 0
        self.ml_errors_count: int = 0
        self.ml_exclusions: dict[str, int] = {}
        self.ml_eof_exclusions: dict[str, int] = {}

    def get_rule(self, rule_id: str) -> Optional[BaseDetectionRule]:
        """Return a registered rule by ``rule_id``, or ``None`` if absent."""
        for rule in self.rules:
            if rule.rule_id == rule_id:
                return rule
        return None

    def enable_rule(self, rule_id: str) -> bool:
        """Enable a rule by ``rule_id``. Returns True if found."""
        rule = self.get_rule(rule_id)
        if rule is None:
            return False
        rule.enabled = True
        return True

    def disable_rule(self, rule_id: str) -> bool:
        """Disable a rule by ``rule_id``. Returns True if found."""
        rule = self.get_rule(rule_id)
        if rule is None:
            return False
        rule.enabled = False
        return True

    def process_packet(
        self, metadata: Any, current_time: Optional[float] = None
    ) -> DetectionResult:
        """Validate a packet metadata record and evaluate all enabled rules.

        Invalid metadata is rejected safely without raising exceptions.
        Exceptions raised by an individual rule are captured in ``rule_errors``
        so all remaining rules continue to execute.
        """
        validated = _validate_metadata(metadata, fallback_time=current_time)
        if validated is None:
            return DetectionResult(accepted=False)

        resolved_ts: float = validated["timestamp"]
        ref_time = current_time if current_time is not None else resolved_ts
        expired_flows = self.flow_tracker.expire_idle_flows(current_time=ref_time)

        flow = self.flow_tracker._process_validated_packet(
            validated, current_time=current_time, expire_idle=False
        )

        alerts_created: list[SecurityAlert] = []
        suppressed_count = 0
        suppressed_by_reason: dict[str, int] = {}
        suppression_reasons: list[str] = []
        rule_errors: dict[str, str] = {}
        had_finding = False
        suspicious_sources: set[str] = set()

        for rule in self.rules:
            if not rule.enabled:
                continue
            try:
                finding = rule.evaluate(validated, flow, resolved_ts)
            except Exception as exc:
                rule_errors[rule.rule_id] = f"{type(exc).__name__}: {exc}"
                continue

            if finding is not None:
                had_finding = True
                if finding.source_ip:
                    suspicious_sources.add(finding.source_ip)
                created = self._dispatch_finding(
                    rule_id=finding.rule_id,
                    title=finding.title,
                    description=finding.description,
                    severity=finding.severity,
                    source_ip=finding.source_ip,
                    destination_ip=finding.destination_ip,
                    timestamp=finding.timestamp,
                    evidence=finding.evidence,
                    alerts_created=alerts_created,
                    suppressed_by_reason=suppressed_by_reason,
                    suppression_reasons=suppression_reasons,
                )
                if not created:
                    suppressed_count += 1

        ml_results: list[MLPredictionResult] = []
        for completed_flow in expired_flows:
            self.periodic_context_tracker.record_completed_flow(completed_flow)
            suppressed_count += self._evaluate_completed_flow_ml(
                completed_flow,
                alert_timestamp=resolved_ts,
                alerts_created=alerts_created,
                suppressed_by_reason=suppressed_by_reason,
                suppression_reasons=suppression_reasons,
                rule_errors=rule_errors,
                ml_results=ml_results,
            )

        for src in suspicious_sources:
            self.host_baseline_tracker.quarantine_host(
                src, current_time=resolved_ts
            )

        if (
            not had_finding
            and not alerts_created
            and suppressed_count == 0
            and not rule_errors
            and validated["src_ip"] not in suspicious_sources
        ):
            self.host_baseline_tracker.stage_packet(
                source_ip=validated["src_ip"],
                timestamp=resolved_ts,
                byte_count=validated["length"],
                protocol=validated["protocol"],
                destination_ip=validated["dst_ip"],
                is_connection_init=(flow is not None and flow.total_packets == 1),
                current_time=ref_time,
            )

        return DetectionResult(
            accepted=True,
            flow=flow,
            alerts_created=alerts_created,
            suppressed_count=suppressed_count,
            suppressed_by_reason=suppressed_by_reason,
            suppression_reasons=suppression_reasons,
            rule_errors=rule_errors,
            ml_result=ml_results[-1] if ml_results else None,
            ml_results=ml_results,
        )

    def _build_baseline_context(
        self, source_ip: str, timestamp: float
    ) -> Optional[dict[str, Any]]:
        """Build bounded source-host baseline context without altering decisions."""
        if not isinstance(source_ip, str) or not source_ip.strip():
            return None
        snapshot = self.host_baseline_tracker.get_snapshot(
            source_ip, current_time=timestamp
        )
        if snapshot is None:
            return {
                "status": "unavailable",
                "mature": False,
                "host_ip": source_ip,
                "host_role": "source",
                "min_observations": self.host_baseline_tracker.min_observations,
            }
        if not snapshot.mature:
            return {
                "status": "immature",
                "mature": False,
                "host_ip": snapshot.source_ip,
                "host_role": "source",
                "observation_count": snapshot.observation_count,
                "min_observations": self.host_baseline_tracker.min_observations,
            }
        return {
            "status": "mature",
            "mature": True,
            "host_ip": snapshot.source_ip,
            "host_role": "source",
            "observation_count": snapshot.observation_count,
            "connection_count": snapshot.connection_count,
            "packet_rate_per_sec": round(snapshot.packet_rate_per_sec, 4),
            "byte_rate_per_sec": round(snapshot.byte_rate_per_sec, 4),
            "connection_rate_per_sec": round(snapshot.connection_rate_per_sec, 4),
            "unique_destinations": snapshot.unique_destinations,
            "protocol_distribution": dict(
                sorted(snapshot.protocol_distribution.items())[:8]
            ),
            "window_seconds": snapshot.window_seconds,
            "first_seen": snapshot.first_seen,
            "last_seen": snapshot.last_seen,
        }

    def _dispatch_finding(
        self,
        *,
        rule_id: str,
        title: str,
        description: str,
        severity: AlertSeverity | str,
        source_ip: str,
        destination_ip: Optional[str],
        timestamp: float,
        evidence: dict[str, Any],
        alerts_created: list[SecurityAlert],
        suppressed_by_reason: dict[str, int],
        suppression_reasons: list[str],
    ) -> bool:
        """Evaluate suppression policy and route unsuppressed findings to AlertManager."""
        raw_fin = evidence.get("finalization_reason")
        finding_finalization_reason = (
            raw_fin.strip()
            if isinstance(raw_fin, str) and raw_fin.strip()
            else None
        )
        self.suppression_tracker.record_finding_evaluated(
            rule_id=rule_id,
            finalization_reason=finding_finalization_reason,
        )
        raw_protocol = evidence.get("protocol")
        finding_protocol = (
            str(raw_protocol).strip().upper()
            if isinstance(raw_protocol, str) and raw_protocol.strip()
            else None
        )
        raw_dport = evidence.get("destination_port")
        finding_dport = (
            int(raw_dport)
            if isinstance(raw_dport, int) and not isinstance(raw_dport, bool)
            else None
        )
        decision = self.suppression_policy.evaluate(
            rule_id=rule_id,
            source_ip=source_ip,
            destination_ip=destination_ip,
            current_time=timestamp,
            protocol=finding_protocol,
            destination_port=finding_dport,
            finalization_reason=finding_finalization_reason,
        )
        if decision.suppressed:
            reason_code = decision.reason_code or SUPPRESSION_REASON_ALLOWLIST_GLOBAL
            suppressed_by_reason[reason_code] = (
                suppressed_by_reason.get(reason_code, 0) + 1
            )
            if decision.detail:
                suppression_reasons.append(decision.detail)
            self.suppression_tracker.record_suppressed(
                reason_code,
                rule_id=rule_id,
                finalization_reason=finding_finalization_reason,
            )
            return False

        enriched_evidence = dict(evidence) if evidence is not None else {}
        if "baseline_context" not in enriched_evidence:
            baseline_ctx = self._build_baseline_context(source_ip, timestamp)
            if baseline_ctx is not None:
                enriched_evidence["baseline_context"] = baseline_ctx
        if (
            rule_id == "RULE_BEACONING"
            and "periodic_size_context" not in enriched_evidence
        ):
            try:
                enriched_evidence["periodic_size_context"] = (
                    self.periodic_context_tracker.build_context(
                        source_ip=source_ip,
                        destination_ip=destination_ip,
                        destination_port=finding_dport,
                        protocol=finding_protocol,
                        current_time=timestamp,
                        active_flows=self.flow_tracker.get_active_flows(),
                    )
                )
            except Exception:
                pass

        alert = self.alert_manager.create_alert(
            rule_id=rule_id,
            title=title,
            description=description,
            severity=severity,
            source_ip=source_ip,
            destination_ip=destination_ip,
            timestamp=timestamp,
            evidence=enriched_evidence,
        )
        if alert is not None:
            alerts_created.append(alert)
            self.suppression_tracker.record_alert_created(
                rule_id=rule_id,
                finalization_reason=finding_finalization_reason,
            )
            return True

        suppressed_by_reason[SUPPRESSION_REASON_COOLDOWN] = (
            suppressed_by_reason.get(SUPPRESSION_REASON_COOLDOWN, 0) + 1
        )
        self.suppression_tracker.record_suppressed(
            SUPPRESSION_REASON_COOLDOWN,
            rule_id=rule_id,
            finalization_reason=finding_finalization_reason,
        )
        return False

    def _flow_signature(self, flow: FlowRecord) -> tuple[Any, ...]:
        """Build a deterministic signature for bounded duplicate-scoring prevention."""
        return (
            flow.flow_key,
            flow.first_seen,
            flow.last_seen,
            flow.total_packets,
            flow.total_bytes,
        )

    _VALID_ML_FINALIZATION_REASONS = frozenset(
        {"idle_expiry", "eof_flush", "shutdown_flush"}
    )

    @staticmethod
    def _is_ml_flow_eligible(flow: FlowRecord) -> tuple[bool, Optional[str]]:
        """Check whether a finalized flow satisfies shared ML scoring eligibility."""
        if flow.total_packets < 2:
            return False, "insufficient_packets"
        if not math.isfinite(flow.duration) or flow.duration <= 0.0:
            return False, "non_positive_duration"
        if str(flow.protocol or "").upper() == "TCP":
            if flow.forward_syn_count == 0:
                return False, "tcp_midstream_no_forward_syn"
            if (
                flow.reverse_syn_count == 0
                or flow.reverse_ack_count == 0
                or flow.forward_ack_count == 0
            ):
                return False, "tcp_incomplete_handshake"
        return True, None

    @classmethod
    def _is_eof_ml_eligible(cls, flow: FlowRecord) -> tuple[bool, Optional[str]]:
        """Backward-compatible alias for ``_is_ml_flow_eligible``."""
        eligible, reason = cls._is_ml_flow_eligible(flow)
        if not eligible and reason is not None:
            return False, f"eof_{reason}"
        return True, None

    def _evaluate_completed_flow_ml(
        self,
        flow: FlowRecord,
        *,
        alert_timestamp: Optional[float],
        alerts_created: list[SecurityAlert],
        suppressed_by_reason: dict[str, int],
        suppression_reasons: list[str],
        rule_errors: dict[str, str],
        ml_results: list[MLPredictionResult],
        finalization_reason: str = "idle_expiry",
        enforce_eof_eligibility: bool = True,
    ) -> int:
        """Evaluate one completed flow via MLDetector at most once.

        Returns the number of suppressed ML alerts (0 or 1).
        """
        del enforce_eof_eligibility
        if finalization_reason not in self._VALID_ML_FINALIZATION_REASONS:
            raise ValueError(
                f"Invalid finalization_reason {finalization_reason!r}; "
                f"expected one of {sorted(self._VALID_ML_FINALIZATION_REASONS)}."
            )
        if (
            self.ml_detector is None
            or not self.ml_enabled
            or flow.total_packets < self.ml_detector.min_flow_packets
        ):
            return 0

        eligible, exclusion_reason = self._is_ml_flow_eligible(flow)
        if not eligible:
            assert exclusion_reason is not None
            self.ml_exclusions[exclusion_reason] = (
                self.ml_exclusions.get(exclusion_reason, 0) + 1
            )
            if finalization_reason == "eof_flush":
                eof_key = f"eof_{exclusion_reason}"
                self.ml_eof_exclusions[eof_key] = (
                    self.ml_eof_exclusions.get(eof_key, 0) + 1
                )
            return 0

        sig = self._flow_signature(flow)
        if sig in self._scored_flows:
            self._scored_flows.move_to_end(sig)
            return 0

        if len(self._scored_flows) >= self.max_scored_flows:
            self._scored_flows.popitem(last=False)
        self._scored_flows[sig] = None

        ml_result = self.ml_detector.predict_flow(flow)
        self.ml_predictions_count += 1
        ml_results.append(ml_result)

        if not ml_result.success:
            self.ml_errors_count += 1
            rule_errors[ML_RULE_ID] = (
                ml_result.error or "ML prediction failed."
            )
            return 0

        if not ml_result.is_suspicious:
            return 0

        ts = float(alert_timestamp) if alert_timestamp is not None else float(flow.last_seen)
        self.host_baseline_tracker.quarantine_host(
            flow.initiator_ip, current_time=ts
        )
        flow_features = extract_ml_flow_features(flow)
        created = self._dispatch_finding(
            rule_id=ML_RULE_ID,
            title="Suspicious Flow Pattern Detected (ML)",
            description=(
                f"ML classifier ({ml_result.model_name} "
                f"v{ml_result.model_version}) flagged flow from "
                f"{flow.initiator_ip} to {flow.responder_ip} "
                f"(probability={ml_result.probability:.3f}, "
                f"threshold={ml_result.threshold:.3f})."
            ),
            severity=self.ml_detector.severity,
            source_ip=flow.initiator_ip,
            destination_ip=flow.responder_ip,
            timestamp=ts,
            evidence={
                "model_name": ml_result.model_name,
                "model_version": ml_result.model_version,
                "predicted_class": ml_result.predicted_label,
                "probability": ml_result.probability,
                "threshold": ml_result.threshold,
                "protocol": flow.protocol,
                "initiator_port": flow.initiator_port,
                "responder_port": flow.responder_port,
                "total_packets": flow_features["total_packets"],
                "total_bytes": flow_features["total_bytes"],
                "flow_duration": flow_features["flow_duration"],
                "forward_packets": flow_features["forward_packets"],
                "reverse_packets": flow_features["reverse_packets"],
                "forward_bytes": flow_features["forward_bytes"],
                "reverse_bytes": flow_features["reverse_bytes"],
                "avg_packet_size": round(float(flow_features["avg_packet_size"]), 4),
                "packets_per_second": round(float(flow_features["packets_per_second"]), 4),
                "bytes_per_second": round(float(flow_features["bytes_per_second"]), 4),
                "finalization_reason": finalization_reason,
            },
            alerts_created=alerts_created,
            suppressed_by_reason=suppressed_by_reason,
            suppression_reasons=suppression_reasons,
        )
        if created:
            self.ml_alerts_count += 1
            return 0
        return 1

    def flush_ml_flows(
        self,
        current_time: Optional[float] = None,
        expire_active: bool = False,
        finalization_reason: Optional[str] = None,
        enforce_eof_eligibility: bool = False,
    ) -> DetectionResult:
        """Evaluate idle-expired (and optionally remaining active) flows via ML."""
        effective_reason = (
            finalization_reason
            if finalization_reason is not None
            else ("eof_flush" if expire_active else "idle_expiry")
        )
        if effective_reason not in self._VALID_ML_FINALIZATION_REASONS:
            raise ValueError(
                f"Invalid finalization_reason {effective_reason!r}; "
                f"expected one of {sorted(self._VALID_ML_FINALIZATION_REASONS)}."
            )

        if expire_active:
            flows = self.flow_tracker.flush_active_flows()
        else:
            flows = self.flow_tracker.expire_idle_flows(current_time=current_time)

        alerts_created: list[SecurityAlert] = []
        suppressed_count = 0
        suppressed_by_reason: dict[str, int] = {}
        suppression_reasons: list[str] = []
        rule_errors: dict[str, str] = {}
        ml_results: list[MLPredictionResult] = []

        for completed_flow in flows:
            self.periodic_context_tracker.record_completed_flow(completed_flow)
            suppressed_count += self._evaluate_completed_flow_ml(
                completed_flow,
                alert_timestamp=completed_flow.last_seen,
                alerts_created=alerts_created,
                suppressed_by_reason=suppressed_by_reason,
                suppression_reasons=suppression_reasons,
                rule_errors=rule_errors,
                ml_results=ml_results,
                finalization_reason=effective_reason,
                enforce_eof_eligibility=enforce_eof_eligibility,
            )

        return DetectionResult(
            accepted=True,
            flow=None,
            alerts_created=alerts_created,
            suppressed_count=suppressed_count,
            suppressed_by_reason=suppressed_by_reason,
            suppression_reasons=suppression_reasons,
            rule_errors=rule_errors,
            ml_result=ml_results[-1] if ml_results else None,
            ml_results=ml_results,
        )

    def process_packets(
        self,
        metadata_records: Iterable[Any],
        current_time: Optional[float] = None,
    ) -> list[DetectionResult]:
        """Process a sequence of packet metadata records."""
        return [
            self.process_packet(record, current_time=current_time)
            for record in metadata_records
        ]

    def get_host_baseline(
        self,
        source_ip: str,
        current_time: Optional[float] = None,
    ) -> Optional[HostBaselineSnapshot]:
        """Return the current behavioral baseline snapshot for ``source_ip``."""
        return self.host_baseline_tracker.get_snapshot(
            source_ip, current_time=current_time
        )

    def reset(self) -> None:
        """Reset all rule tracking state, flow tracker, and alert manager."""
        for rule in self.rules:
            rule.reset()
        self.flow_tracker.clear()
        self.alert_manager.clear()
        self.suppression_tracker.reset()
        self.host_baseline_tracker.reset()
        self.periodic_context_tracker.reset()
        self._scored_flows.clear()
        self.ml_predictions_count = 0
        self.ml_alerts_count = 0
        self.ml_errors_count = 0
        self.ml_exclusions.clear()
        self.ml_eof_exclusions.clear()
