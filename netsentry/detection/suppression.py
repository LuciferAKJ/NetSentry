"""Contextual suppression, IP/CIDR allowlists, and suppression telemetry for NetSentry.

Provides a bounded, auditable suppression layer using Python standard-library
primitives. Empty by default (no implicit private/LAN allowlisting).
"""

from dataclasses import dataclass, field
import ipaddress
import math
import os
import threading
from typing import Any, Iterable, Mapping, Optional, Union

DEFAULT_MAX_ALLOWLIST_ENTRIES = 1024
MAX_BEACONING_STEADY_STATE_COOLDOWN_SECONDS = 86_400.0
BEACONING_COOLDOWN_ENV_VAR = "NETSENTRY_BEACONING_STEADY_STATE_COOLDOWN_SECONDS"
DNS_RESOLVER_IPS_ENV_VAR = "NETSENTRY_DNS_RESOLVER_IPS"
IGNORE_ESTABLISHED_TCP_RESPONDER_ENV_VAR = (
    "NETSENTRY_IGNORE_ESTABLISHED_TCP_RESPONDER"
)
IGNORE_BENIGN_ICMPV6_NDP_ENV_VAR = "NETSENTRY_IGNORE_BENIGN_ICMPV6_NDP"

VALID_DIRECTIONS = frozenset({"source", "destination", "either"})

SUPPRESSION_REASON_ALLOWLIST_GLOBAL = "allowlist_global"
SUPPRESSION_REASON_ALLOWLIST_RULE = "allowlist_rule"
SUPPRESSION_REASON_COOLDOWN = "cooldown"
SUPPRESSION_REASONS: tuple[str, ...] = (
    SUPPRESSION_REASON_ALLOWLIST_GLOBAL,
    SUPPRESSION_REASON_ALLOWLIST_RULE,
    SUPPRESSION_REASON_COOLDOWN,
)

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


def _parse_ip(raw_ip: Optional[str]) -> Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]:
    if not isinstance(raw_ip, str) or not raw_ip.strip():
        return None
    try:
        return ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        return None


@dataclass(frozen=True)
class AllowlistEntry:
    """Validated IP/CIDR allowlist rule with explicit direction and optional expiry."""

    network: str
    direction: str = "source"
    rule_ids: Optional[frozenset[str]] = None
    protocols: Optional[frozenset[str]] = None
    destination_ports: Optional[frozenset[int]] = None
    reason: Optional[str] = None
    expires_at: Optional[float] = None
    _parsed_network: IPNetwork = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.network, str) or not self.network.strip():
            raise ValueError("AllowlistEntry.network must be a non-empty IP or CIDR string.")
        try:
            parsed_net = ipaddress.ip_network(self.network.strip(), strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid IP or CIDR network '{self.network}': {exc}") from exc
        object.__setattr__(self, "network", str(parsed_net))
        object.__setattr__(self, "_parsed_network", parsed_net)

        if not isinstance(self.direction, str) or not self.direction.strip():
            raise ValueError(
                f"AllowlistEntry.direction must be one of {sorted(VALID_DIRECTIONS)}."
            )
        norm_dir = self.direction.strip().lower()
        if norm_dir not in VALID_DIRECTIONS:
            raise ValueError(
                f"Invalid direction {self.direction!r}; expected one of {sorted(VALID_DIRECTIONS)}."
            )
        object.__setattr__(self, "direction", norm_dir)

        if self.rule_ids is not None:
            if isinstance(self.rule_ids, (str, bytes)) or not isinstance(
                self.rule_ids, Iterable
            ):
                raise ValueError(
                    "AllowlistEntry.rule_ids must be an iterable of non-empty strings or None."
                )
            normalized_rules: set[str] = set()
            for item in self.rule_ids:
                if not isinstance(item, str) or not item.strip():
                    raise ValueError("Each rule_id in rule_ids must be a non-empty string.")
                normalized_rules.add(item.strip())
            if not normalized_rules:
                raise ValueError("AllowlistEntry.rule_ids cannot be empty; use None for global matching.")
            object.__setattr__(self, "rule_ids", frozenset(normalized_rules))

        if self.protocols is not None:
            if isinstance(self.protocols, (str, bytes)) or not isinstance(
                self.protocols, Iterable
            ):
                raise ValueError(
                    "AllowlistEntry.protocols must be an iterable of non-empty strings or None."
                )
            normalized_protos: set[str] = set()
            for item in self.protocols:
                if not isinstance(item, str) or not item.strip():
                    raise ValueError(
                        "Each protocol in AllowlistEntry.protocols must be a non-empty string."
                    )
                normalized_protos.add(item.strip().upper())
            if not normalized_protos:
                raise ValueError(
                    "AllowlistEntry.protocols cannot be empty; use None for all protocols."
                )
            object.__setattr__(self, "protocols", frozenset(normalized_protos))

        if self.destination_ports is not None:
            if isinstance(self.destination_ports, (str, bytes)) or not isinstance(
                self.destination_ports, Iterable
            ):
                raise ValueError(
                    "AllowlistEntry.destination_ports must be an iterable of port integers or None."
                )
            normalized_ports: set[int] = set()
            for item in self.destination_ports:
                if (
                    isinstance(item, bool)
                    or not isinstance(item, int)
                    or item < 0
                    or item > 65535
                ):
                    raise ValueError(
                        f"Invalid port in AllowlistEntry.destination_ports: {item!r}"
                    )
                normalized_ports.add(int(item))
            if not normalized_ports:
                raise ValueError(
                    "AllowlistEntry.destination_ports cannot be empty; use None for all ports."
                )
            object.__setattr__(
                self, "destination_ports", frozenset(normalized_ports)
            )

        if self.reason is not None:
            if not isinstance(self.reason, str) or not self.reason.strip():
                raise ValueError("AllowlistEntry.reason must be a non-empty string or None.")
            object.__setattr__(self, "reason", self.reason.strip())

        if self.expires_at is not None:
            if (
                isinstance(self.expires_at, bool)
                or not isinstance(self.expires_at, (int, float))
                or not math.isfinite(self.expires_at)
                or self.expires_at < 0
            ):
                raise ValueError("AllowlistEntry.expires_at must be a finite non-negative number or None.")
            object.__setattr__(self, "expires_at", float(self.expires_at))

    def is_expired(self, current_time: float) -> bool:
        """Return True if this entry has reached or passed ``expires_at``."""
        return self.expires_at is not None and float(current_time) >= self.expires_at

    def matches(
        self,
        *,
        rule_id: str,
        source_ip: str,
        destination_ip: Optional[str],
        current_time: float,
        protocol: Optional[str] = None,
        destination_port: Optional[int] = None,
    ) -> bool:
        """Return True if the finding matches this non-expired allowlist entry."""
        if self.is_expired(current_time):
            return False
        if self.rule_ids is not None and rule_id not in self.rule_ids:
            return False
        if self.protocols is not None:
            if not isinstance(protocol, str) or not protocol.strip():
                return False
            if protocol.strip().upper() not in self.protocols:
                return False
        if self.destination_ports is not None:
            if (
                isinstance(destination_port, bool)
                or not isinstance(destination_port, int)
                or destination_port not in self.destination_ports
            ):
                return False

        src_addr = _parse_ip(source_ip)
        dst_addr = _parse_ip(destination_ip)
        net = self._parsed_network

        src_match = src_addr is not None and src_addr.version == net.version and src_addr in net
        dst_match = dst_addr is not None and dst_addr.version == net.version and dst_addr in net

        if self.direction == "source":
            return src_match
        if self.direction == "destination":
            return dst_match
        return src_match or dst_match


@dataclass(frozen=True)
class SuppressionDecision:
    """Result of evaluating a detection finding against ``SuppressionPolicy``."""

    suppressed: bool
    reason_code: Optional[str] = None
    detail: Optional[str] = None
    matched_network: Optional[str] = None


class SuppressionPolicy:
    """Bounded, ordered allowlist policy. Empty by default (no implicit allowlists)."""

    def __init__(
        self,
        entries: Iterable[AllowlistEntry] = (),
        *,
        max_entries: int = DEFAULT_MAX_ALLOWLIST_ENTRIES,
        apply_to_ml: bool = True,
    ) -> None:
        if (
            isinstance(max_entries, bool)
            or not isinstance(max_entries, int)
            or max_entries < 1
        ):
            raise ValueError("max_entries must be an integer >= 1.")
        if not isinstance(apply_to_ml, bool):
            raise TypeError("apply_to_ml must be a boolean.")

        entry_list = tuple(entries)
        if len(entry_list) > max_entries:
            raise ValueError(
                f"SuppressionPolicy cannot exceed max_entries ({max_entries})."
            )
        for item in entry_list:
            if not isinstance(item, AllowlistEntry):
                raise TypeError("All policy entries must be AllowlistEntry instances.")

        self.entries: tuple[AllowlistEntry, ...] = entry_list
        self.max_entries = max_entries
        self.apply_to_ml = apply_to_ml

    def evaluate(
        self,
        *,
        rule_id: str,
        source_ip: str,
        destination_ip: Optional[str],
        current_time: float,
        protocol: Optional[str] = None,
        destination_port: Optional[int] = None,
        finalization_reason: Optional[str] = None,
    ) -> SuppressionDecision:
        """Evaluate a finding against configured entries (first match wins)."""
        if not self.entries:
            return SuppressionDecision(suppressed=False)
        if rule_id == "RULE_ML_ANOMALY" and not self.apply_to_ml:
            return SuppressionDecision(suppressed=False)

        for entry in self.entries:
            if entry.matches(
                rule_id=rule_id,
                source_ip=source_ip,
                destination_ip=destination_ip,
                current_time=current_time,
                protocol=protocol,
                destination_port=destination_port,
            ):
                reason_code = (
                    SUPPRESSION_REASON_ALLOWLIST_RULE
                    if entry.rule_ids is not None
                    else SUPPRESSION_REASON_ALLOWLIST_GLOBAL
                )
                scope_parts = [entry.network, entry.direction]
                if entry.protocols is not None:
                    scope_parts.append(f"protocols={','.join(sorted(entry.protocols))}")
                if entry.destination_ports is not None:
                    scope_parts.append(
                        f"ports={','.join(str(p) for p in sorted(entry.destination_ports))}"
                    )
                detail = entry.reason or (
                    f"Suppressed by {reason_code} ({', '.join(scope_parts)})"
                )
                return SuppressionDecision(
                    suppressed=True,
                    reason_code=reason_code,
                    detail=detail,
                    matched_network=entry.network,
                )

        return SuppressionDecision(suppressed=False)


class SuppressionTracker:
    """Thread-safe, bounded telemetry counters for alert suppression reasons."""

    _MAX_TRACKED_RULES = 64
    _ML_RULE_ID = "RULE_ML_ANOMALY"
    _VALID_FINALIZATION_REASONS = frozenset(
        {"idle_expiry", "eof_flush", "shutdown_flush"}
    )

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._findings_evaluated: int = 0
        self._alerts_created: int = 0
        self._by_reason: dict[str, int] = {
            reason: 0 for reason in SUPPRESSION_REASONS
        }
        self._by_rule: dict[str, dict[str, int]] = {}
        self._ml_by_finalization: dict[str, dict[str, int]] = {}

    @staticmethod
    def _empty_lifecycle_counts() -> dict[str, int]:
        return {
            "raw_findings": 0,
            "policy_suppressed": 0,
            "cooldown_suppressed": 0,
            "alerts_emitted": 0,
        }

    def _get_rule_bucket(self, rule_id: Optional[str]) -> Optional[dict[str, int]]:
        if not isinstance(rule_id, str) or not rule_id.strip():
            return None
        key = rule_id.strip()
        bucket = self._by_rule.get(key)
        if bucket is None:
            if len(self._by_rule) >= self._MAX_TRACKED_RULES:
                return None
            bucket = self._empty_lifecycle_counts()
            self._by_rule[key] = bucket
        return bucket

    def _get_ml_finalization_bucket(
        self, rule_id: Optional[str], finalization_reason: Optional[str]
    ) -> Optional[dict[str, int]]:
        if not isinstance(rule_id, str) or rule_id.strip() != self._ML_RULE_ID:
            return None
        if (
            isinstance(finalization_reason, str)
            and finalization_reason.strip() in self._VALID_FINALIZATION_REASONS
        ):
            reason_key = finalization_reason.strip()
        else:
            reason_key = "none"
        bucket = self._ml_by_finalization.get(reason_key)
        if bucket is None:
            bucket = self._empty_lifecycle_counts()
            self._ml_by_finalization[reason_key] = bucket
        return bucket

    def record_finding_evaluated(
        self,
        count: int = 1,
        *,
        rule_id: Optional[str] = None,
        finalization_reason: Optional[str] = None,
    ) -> None:
        with self._lock:
            self._findings_evaluated += count
            bucket = self._get_rule_bucket(rule_id)
            if bucket is not None:
                bucket["raw_findings"] += count
            ml_bucket = self._get_ml_finalization_bucket(rule_id, finalization_reason)
            if ml_bucket is not None:
                ml_bucket["raw_findings"] += count

    def record_alert_created(
        self,
        count: int = 1,
        *,
        rule_id: Optional[str] = None,
        finalization_reason: Optional[str] = None,
    ) -> None:
        with self._lock:
            self._alerts_created += count
            bucket = self._get_rule_bucket(rule_id)
            if bucket is not None:
                bucket["alerts_emitted"] += count
            ml_bucket = self._get_ml_finalization_bucket(rule_id, finalization_reason)
            if ml_bucket is not None:
                ml_bucket["alerts_emitted"] += count

    def record_suppressed(
        self,
        reason_code: str,
        count: int = 1,
        *,
        rule_id: Optional[str] = None,
        finalization_reason: Optional[str] = None,
    ) -> None:
        if reason_code not in self._by_reason:
            raise ValueError(f"Unsupported suppression reason: {reason_code!r}")
        field_name = (
            "cooldown_suppressed"
            if reason_code == SUPPRESSION_REASON_COOLDOWN
            else "policy_suppressed"
        )
        with self._lock:
            self._by_reason[reason_code] += count
            bucket = self._get_rule_bucket(rule_id)
            if bucket is not None:
                bucket[field_name] += count
            ml_bucket = self._get_ml_finalization_bucket(rule_id, finalization_reason)
            if ml_bucket is not None:
                ml_bucket[field_name] += count

    def reset(self) -> None:
        with self._lock:
            self._findings_evaluated = 0
            self._alerts_created = 0
            for reason in self._by_reason:
                self._by_reason[reason] = 0
            self._by_rule.clear()
            self._ml_by_finalization.clear()

    def snapshot(self) -> dict[str, Any]:
        """Return a consistent, JSON-safe snapshot of suppression telemetry."""
        with self._lock:
            by_reason = dict(self._by_reason)
            allowlist_total = (
                by_reason[SUPPRESSION_REASON_ALLOWLIST_GLOBAL]
                + by_reason[SUPPRESSION_REASON_ALLOWLIST_RULE]
            )
            cooldown_total = by_reason[SUPPRESSION_REASON_COOLDOWN]
            by_rule = {
                rid: dict(counts) for rid, counts in sorted(self._by_rule.items())
            }
            ml_by_finalization = {
                reason_key: dict(counts)
                for reason_key, counts in sorted(self._ml_by_finalization.items())
            }
            return {
                "findings_evaluated": self._findings_evaluated,
                "alerts_created": self._alerts_created,
                "total_suppressed": allowlist_total + cooldown_total,
                "suppressed_by_allowlist": allowlist_total,
                "suppressed_by_cooldown": cooldown_total,
                "by_reason": by_reason,
                "by_rule": by_rule,
                "ml_by_finalization_reason": ml_by_finalization,
                "scope_note": (
                    "Application-level alert suppression counters "
                    "(not OS or Npcap packet drops)."
                ),
            }


@dataclass(frozen=True)
class NoiseControlConfig:
    """Opt-in noise-control configuration for BeaconingRule and DNS resolvers.

    All options default to disabled (``beaconing_steady_state_cooldown_seconds=0.0``
    and empty ``dns_resolver_ips``) so default detection behaviour is unchanged.
    Allowlisting suppresses alerts only—never network packets.
    """

    beaconing_steady_state_cooldown_seconds: float = 0.0
    dns_resolver_ips: tuple[str, ...] = ()
    ignore_established_tcp_responder: bool = False
    ignore_benign_icmpv6_ndp: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.ignore_established_tcp_responder, bool):
            raise ValueError(
                "ignore_established_tcp_responder must be a boolean."
            )
        if not isinstance(self.ignore_benign_icmpv6_ndp, bool):
            raise ValueError(
                "ignore_benign_icmpv6_ndp must be a boolean."
            )
        raw_cd = self.beaconing_steady_state_cooldown_seconds
        if (
            isinstance(raw_cd, bool)
            or not isinstance(raw_cd, (int, float))
            or not math.isfinite(raw_cd)
            or raw_cd < 0.0
            or raw_cd > MAX_BEACONING_STEADY_STATE_COOLDOWN_SECONDS
        ):
            raise ValueError(
                "beaconing_steady_state_cooldown_seconds must be a finite number "
                f"between 0.0 and {MAX_BEACONING_STEADY_STATE_COOLDOWN_SECONDS}."
            )
        object.__setattr__(
            self, "beaconing_steady_state_cooldown_seconds", float(raw_cd)
        )

        raw_ips = self.dns_resolver_ips
        if isinstance(raw_ips, (str, bytes)) or not isinstance(raw_ips, Iterable):
            raise ValueError(
                "dns_resolver_ips must be an iterable of exact IPv4/IPv6 host addresses."
            )
        normalized: list[str] = []
        seen: set[str] = set()
        for item in raw_ips:
            if not isinstance(item, str) or not item.strip():
                raise ValueError(
                    "Each entry in dns_resolver_ips must be a non-empty IP address string."
                )
            text = item.strip()
            if "/" in text:
                raise ValueError(
                    f"dns_resolver_ips requires exact host IPs, not CIDR ranges: {text!r}"
                )
            try:
                addr = ipaddress.ip_address(text)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid IP address in dns_resolver_ips: {text!r}"
                ) from exc
            canon = str(addr)
            if canon not in seen:
                seen.add(canon)
                normalized.append(canon)
        if len(normalized) > DEFAULT_MAX_ALLOWLIST_ENTRIES:
            raise ValueError(
                f"dns_resolver_ips cannot exceed {DEFAULT_MAX_ALLOWLIST_ENTRIES} entries."
            )
        object.__setattr__(self, "dns_resolver_ips", tuple(normalized))

    def build_suppression_entries(self) -> list[AllowlistEntry]:
        """Build exact-host, DNS-port-53, RULE_BEACONING-scoped allowlist entries."""
        entries: list[AllowlistEntry] = []
        for ip_str in self.dns_resolver_ips:
            addr = ipaddress.ip_address(ip_str)
            entries.append(
                AllowlistEntry(
                    network=f"{addr}/{addr.max_prefixlen}",
                    direction="destination",
                    rule_ids=frozenset({"RULE_BEACONING"}),
                    protocols=frozenset({"UDP", "TCP"}),
                    destination_ports=frozenset({53}),
                    reason=(
                        "Opt-in local DNS resolver beaconing alert suppression "
                        "(UDP/TCP destination port 53 only)"
                    ),
                )
            )
        return entries

    @classmethod
    def from_env(
        cls, environ: Optional[Mapping[str, str]] = None
    ) -> "NoiseControlConfig":
        """Build ``NoiseControlConfig`` from optional environment variables."""
        env = os.environ if environ is None else environ
        raw_cd = env.get(BEACONING_COOLDOWN_ENV_VAR)
        if raw_cd is None or not raw_cd.strip():
            cooldown = 0.0
        else:
            try:
                cooldown = float(raw_cd.strip())
            except ValueError as exc:
                raise ValueError(
                    f"Invalid float for {BEACONING_COOLDOWN_ENV_VAR}: {raw_cd!r}"
                ) from exc

        raw_ips = env.get(DNS_RESOLVER_IPS_ENV_VAR)
        if raw_ips is None or not raw_ips.strip():
            resolvers: tuple[str, ...] = ()
        else:
            parts = [p.strip() for p in raw_ips.split(",")]
            if any(not p for p in parts):
                raise ValueError(
                    f"{DNS_RESOLVER_IPS_ENV_VAR} contains an empty IP entry."
                )
            resolvers = tuple(parts)

        raw_ignore_tcp = env.get(IGNORE_ESTABLISHED_TCP_RESPONDER_ENV_VAR)
        if raw_ignore_tcp is None or not raw_ignore_tcp.strip():
            ignore_established_tcp_responder = False
        else:
            norm_flag = raw_ignore_tcp.strip().lower()
            if norm_flag in {"1", "true", "yes", "on"}:
                ignore_established_tcp_responder = True
            elif norm_flag in {"0", "false", "no", "off"}:
                ignore_established_tcp_responder = False
            else:
                raise ValueError(
                    f"Invalid boolean for {IGNORE_ESTABLISHED_TCP_RESPONDER_ENV_VAR}: "
                    f"{raw_ignore_tcp!r}"
                )

        raw_ignore_ndp = env.get(IGNORE_BENIGN_ICMPV6_NDP_ENV_VAR)
        if raw_ignore_ndp is None or not raw_ignore_ndp.strip():
            ignore_benign_icmpv6_ndp = False
        else:
            norm_ndp = raw_ignore_ndp.strip().lower()
            if norm_ndp in {"1", "true", "yes", "on"}:
                ignore_benign_icmpv6_ndp = True
            elif norm_ndp in {"0", "false", "no", "off"}:
                ignore_benign_icmpv6_ndp = False
            else:
                raise ValueError(
                    f"Invalid boolean for {IGNORE_BENIGN_ICMPV6_NDP_ENV_VAR}: "
                    f"{raw_ignore_ndp!r}"
                )

        return cls(
            beaconing_steady_state_cooldown_seconds=cooldown,
            dns_resolver_ips=resolvers,
            ignore_established_tcp_responder=ignore_established_tcp_responder,
            ignore_benign_icmpv6_ndp=ignore_benign_icmpv6_ndp,
        )
