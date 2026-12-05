"""Deterministic ordered mDNS filter rule evaluation engine and simulator."""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from dataclasses import asdict, dataclass, field
from typing import Any

from app.mdns_filter.packet import normalize_service_type

RULE_PRESETS: list[dict[str, Any]] = [
    {
        "id": "allow-airprint-iot-to-lan",
        "name": "Allow AirPrint from IoT to LAN",
        "description": "Allow IPP/IPPS/PDL printer discovery from IoT VLAN (eth1) to LAN (eth0).",
        "action": "allow",
        "source_interfaces": ["eth1"],
        "target_interfaces": ["eth0"],
        "source_cidrs": [],
        "service_types": ["_ipp._tcp", "_ipps._tcp", "_pdl-datastream._tcp"],
        "instance_pattern": None,
        "hostname_pattern": None,
        "record_types": ["ALL"],
        "ip_version": "any",
        "log_matches": True,
        "last_match": False,
    },
    {
        "id": "allow-airplay-iot-to-lan",
        "name": "Allow AirPlay / RAOP from IoT to LAN",
        "description": "Permit Apple AirPlay and RAOP audio streaming discovery from IoT to LAN.",
        "action": "allow",
        "source_interfaces": ["eth1"],
        "target_interfaces": ["eth0"],
        "source_cidrs": [],
        "service_types": ["_airplay._tcp", "_raop._tcp", "_companion-link._tcp"],
        "instance_pattern": None,
        "hostname_pattern": None,
        "record_types": ["ALL"],
        "ip_version": "any",
        "log_matches": True,
        "last_match": False,
    },
    {
        "id": "block-chromecast-guest",
        "name": "Block Chromecast across Guest VLAN",
        "description": "Prevent Google Cast discovery to or from the Guest interface (eth2).",
        "action": "block",
        "source_interfaces": ["*"],
        "target_interfaces": ["eth2"],
        "source_cidrs": [],
        "service_types": ["_googlecast._tcp", "_googlezone._tcp"],
        "instance_pattern": None,
        "hostname_pattern": None,
        "record_types": ["ALL"],
        "ip_version": "any",
        "log_matches": True,
        "last_match": False,
    },
    {
        "id": "block-guest-all-mdns",
        "name": "Block all mDNS from Guest VLAN",
        "description": "Drop all mDNS traffic originating on Guest VLAN (eth2).",
        "action": "block",
        "source_interfaces": ["eth2"],
        "target_interfaces": ["*"],
        "source_cidrs": [],
        "service_types": [],
        "instance_pattern": None,
        "hostname_pattern": None,
        "record_types": ["ALL"],
        "ip_version": "any",
        "log_matches": True,
        "last_match": False,
    },
]


@dataclass
class RuleSpec:
    id: int | None
    name: str
    enabled: bool
    priority: int
    action: str  # "allow" | "block" | "log_only"
    source_interfaces: list[str] = field(default_factory=list)
    target_interfaces: list[str] = field(default_factory=list)
    source_cidrs: list[str] = field(default_factory=list)
    service_types: list[str] = field(default_factory=list)
    instance_pattern: str | None = None
    hostname_pattern: str | None = None
    record_types: list[str] = field(default_factory=list)
    ip_version: str = "any"  # "any" | "ipv4" | "ipv6"
    log_matches: bool = True
    last_match: bool = False

    @classmethod
    def from_orm(cls, rule: Any) -> RuleSpec:
        return cls(
            id=rule.id,
            name=rule.name,
            enabled=rule.enabled,
            priority=rule.priority,
            action=rule.action,
            source_interfaces=list(rule.source_interfaces_json or []),
            target_interfaces=list(rule.target_interfaces_json or []),
            source_cidrs=list(rule.source_cidrs_json or []),
            service_types=list(rule.service_types_json or []),
            instance_pattern=rule.instance_pattern,
            hostname_pattern=rule.hostname_pattern,
            record_types=list(rule.record_types_json or []),
            ip_version=rule.ip_version or "any",
            log_matches=bool(rule.log_matches),
            last_match=bool(getattr(rule, "last_match", False)),
        )


@dataclass
class EvaluationContext:
    src_interface: str
    dst_interface: str
    src_ip: str
    service_type: str | None = None
    instance_name: str | None = None
    hostname: str | None = None
    record_type: str = "PTR"


@dataclass
class RuleTraceStep:
    rule_id: int | None
    rule_name: str
    priority: int
    action: str
    matched: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EvaluationResult:
    final_action: str  # "allowed" | "blocked"
    matched_rule: RuleSpec | None
    matched_default_policy: bool
    logged_rules: list[RuleSpec]
    trace: list[RuleTraceStep]


def _match_pattern(
    pattern: str | None, candidate: str | None, *, strip_local: bool = False
) -> bool:
    if not pattern:
        return True
    if not candidate:
        return False
    pat = pattern.strip()
    cand = candidate.strip().rstrip(".")
    if pat.startswith("re:"):
        raw_re = pat[3:]
        if len(raw_re) > 200:
            return False
        try:
            compiled = re.compile(raw_re, re.IGNORECASE)
        except re.error:
            return False
        if compiled.search(cand):
            return True
        if strip_local and cand.lower().endswith(".local"):
            return bool(compiled.search(cand[:-6]))
        return False

    pat_l = pat.lower()
    cand_l = cand.lower()
    if fnmatch.fnmatchcase(cand_l, pat_l):
        return True
    if strip_local and cand_l.endswith(".local"):
        return fnmatch.fnmatchcase(cand_l[:-6], pat_l)
    return False


def _match_interface_list(allowed: list[str], iface: str) -> bool:
    if not allowed or "*" in allowed:
        return True
    return iface in allowed


def _match_cidrs(cidrs: list[str], src_ip: str) -> bool:
    if not cidrs:
        return True
    try:
        addr = ipaddress.ip_address(src_ip.split("%", 1)[0])
    except ValueError:
        return False
    for raw_cidr in cidrs:
        try:
            net = ipaddress.ip_network(raw_cidr, strict=False)
            if addr in net:
                return True
        except ValueError:
            continue
    return False


def _match_ip_version(ip_version: str, src_ip: str) -> bool:
    if ip_version == "any" or not ip_version:
        return True
    try:
        addr = ipaddress.ip_address(src_ip.split("%", 1)[0])
    except ValueError:
        return False
    if ip_version == "ipv4":
        return addr.version == 4
    if ip_version == "ipv6":
        return addr.version == 6
    return False


def _match_service_types(patterns: list[str], service_type: str | None) -> bool:
    if not patterns:
        return True
    if not service_type:
        return False
    norm_svc = normalize_service_type(service_type)
    if not norm_svc:
        return False
    for pat in patterns:
        norm_pat = normalize_service_type(pat) or pat.strip().lower()
        if fnmatch.fnmatchcase(norm_svc, norm_pat):
            return True
    return False


def _match_record_types(allowed_types: list[str], record_type: str) -> bool:
    if not allowed_types:
        return True
    normalized = {rt.strip().upper() for rt in allowed_types if rt.strip()}
    if not normalized or "ALL" in normalized or "*" in normalized:
        return True
    return record_type.strip().upper() in normalized


def _check_rule_match(rule: RuleSpec, ctx: EvaluationContext) -> tuple[bool, str]:
    if not _match_interface_list(rule.source_interfaces, ctx.src_interface):
        return False, f"source interface '{ctx.src_interface}' not in {rule.source_interfaces}"
    if not _match_interface_list(rule.target_interfaces, ctx.dst_interface):
        return False, f"target interface '{ctx.dst_interface}' not in {rule.target_interfaces}"
    if not _match_ip_version(rule.ip_version, ctx.src_ip):
        return False, f"source IP '{ctx.src_ip}' does not match ip_version={rule.ip_version}"
    if not _match_cidrs(rule.source_cidrs, ctx.src_ip):
        return False, f"source IP '{ctx.src_ip}' not in CIDRs {rule.source_cidrs}"
    if not _match_service_types(rule.service_types, ctx.service_type):
        return False, f"service type '{ctx.service_type}' did not match {rule.service_types}"
    if not _match_pattern(rule.instance_pattern, ctx.instance_name):
        return False, f"instance '{ctx.instance_name}' did not match '{rule.instance_pattern}'"
    if not _match_pattern(rule.hostname_pattern, ctx.hostname, strip_local=True):
        return False, f"hostname '{ctx.hostname}' did not match '{rule.hostname_pattern}'"
    if not _match_record_types(rule.record_types, ctx.record_type):
        return False, f"record type '{ctx.record_type}' not in {rule.record_types}"
    return True, "all criteria matched"


class RuleEngine:
    """Evaluates mDNS events top-to-bottom with normal (first match) and last_match rules."""

    @staticmethod
    def evaluate(
        rules: list[RuleSpec],
        *,
        default_policy: str,
        ctx: EvaluationContext,
    ) -> EvaluationResult:
        ordered = sorted(rules, key=lambda r: (r.priority, r.id or 0))
        logged_rules: list[RuleSpec] = []
        trace: list[RuleTraceStep] = []
        deferred_match: RuleSpec | None = None

        for rule in ordered:
            if not rule.enabled:
                trace.append(
                    RuleTraceStep(
                        rule_id=rule.id,
                        rule_name=rule.name,
                        priority=rule.priority,
                        action=rule.action,
                        matched=False,
                        reason="rule disabled",
                    )
                )
                continue

            matched, reason = _check_rule_match(rule, ctx)
            if not matched:
                trace.append(
                    RuleTraceStep(
                        rule_id=rule.id,
                        rule_name=rule.name,
                        priority=rule.priority,
                        action=rule.action,
                        matched=False,
                        reason=reason,
                    )
                )
                continue

            if rule.action == "log_only":
                trace.append(
                    RuleTraceStep(
                        rule_id=rule.id,
                        rule_name=rule.name,
                        priority=rule.priority,
                        action=rule.action,
                        matched=True,
                        reason="all criteria matched (log only, continue)",
                    )
                )
                logged_rules.append(rule)
                continue

            if rule.last_match:
                trace.append(
                    RuleTraceStep(
                        rule_id=rule.id,
                        rule_name=rule.name,
                        priority=rule.priority,
                        action=rule.action,
                        matched=True,
                        reason="all criteria matched (last match, continue evaluating)",
                    )
                )
                deferred_match = rule
                continue

            trace.append(
                RuleTraceStep(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    priority=rule.priority,
                    action=rule.action,
                    matched=True,
                    reason="all criteria matched (first match, applied immediately)",
                )
            )
            final_action = "allowed" if rule.action == "allow" else "blocked"
            return EvaluationResult(
                final_action=final_action,
                matched_rule=rule,
                matched_default_policy=False,
                logged_rules=logged_rules,
                trace=trace,
            )

        if deferred_match is not None:
            final_action = "allowed" if deferred_match.action == "allow" else "blocked"
            return EvaluationResult(
                final_action=final_action,
                matched_rule=deferred_match,
                matched_default_policy=False,
                logged_rules=logged_rules,
                trace=trace,
            )

        fallback_action = "allowed" if default_policy == "allow" else "blocked"
        return EvaluationResult(
            final_action=fallback_action,
            matched_rule=None,
            matched_default_policy=True,
            logged_rules=logged_rules,
            trace=trace,
        )


def compile_native_avahi_reflect_filters(rules: list[RuleSpec]) -> dict[str, Any]:
    """Compile simple global ALLOW service-type rules into Avahi's reflect-filters list."""
    filters: list[str] = []
    warnings: list[str] = []

    ordered = sorted(rules, key=lambda r: (r.priority, r.id or 0))
    for rule in ordered:
        if not rule.enabled:
            continue
        if rule.last_match:
            warnings.append(
                f"Rule '{rule.name}' uses Last match evaluation "
                "(requires Policy Reflector mode)."
            )
        if rule.action == "block":
            warnings.append(
                f"Rule '{rule.name}' is a BLOCK rule (unsupported in native Avahi reflector mode)."
            )
            continue
        if rule.action == "log_only":
            warnings.append(
                f"Rule '{rule.name}' is LOG_ONLY (native Avahi reflector does not emit rule logs)."
            )
            continue
        if (
            (rule.source_interfaces and rule.source_interfaces != ["*"])
            or (rule.target_interfaces and rule.target_interfaces != ["*"])
            or rule.source_cidrs
            or rule.hostname_pattern
            or rule.instance_pattern
        ):
            warnings.append(
                f"Rule '{rule.name}' uses directional interface, CIDR, or name filters "
                "(only global service types apply in native Avahi mode)."
            )

        for svc in rule.service_types:
            norm = normalize_service_type(svc)
            if not norm or "*" in norm or "?" in norm:
                warnings.append(
                    f"Wildcard service '{svc}' in rule '{rule.name}' "
                    "skipped for native reflect-filters."
                )
                continue
            entry = f"{norm}.local"
            if entry not in filters:
                filters.append(entry)

    return {"reflect_filters": filters, "warnings": warnings}
