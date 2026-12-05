"""Asyncio mDNS Policy Reflector, history coalescing, metrics rollups, and mode sync."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import ipaddress
import logging
import socket
import struct
import time
from collections import OrderedDict
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.avahi.dbus_browser import ingest_service_event
from app.avahi.network import NetworkInterfaceService
from app.db.database import ensure_utc, utcnow
from app.db.models import (
    AppSetting,
    FilterRule,
    InterfaceRepeater,
    MdnsEvent,
    MdnsMetricsRollup,
    RuleHistory,
)
from app.db.retention import get_retention_settings
from app.mdns_filter.engine import EvaluationContext, RuleEngine, RuleSpec
from app.mdns_filter.event_bus import EventBus
from app.mdns_filter.packet import build_filtered_packet, parse_mdns_packet

logger = logging.getLogger(__name__)

MDNS_IPV4_GROUP = "224.0.0.251"
MDNS_IPV6_GROUP = "ff02::fb"
MDNS_PORT = 5353


def _floor_bucket(ts: datetime, granularity: str) -> datetime:
    utc = ts.astimezone(UTC)
    if granularity == "1m":
        return utc.replace(second=0, microsecond=0)
    return utc.replace(minute=0, second=0, microsecond=0)


async def upsert_metrics_rollup(
    db: AsyncSession,
    *,
    timestamp: datetime,
    interface: str,
    service_type: str | None,
    packet_type: str,
    action: str,
) -> None:
    """Atomically increment 1m and 1h metrics rollup buckets using SQLite UPSERT."""
    svc_key = (service_type or "*").lower()[:255]
    q_inc = 1 if packet_type == "query" else 0
    r_inc = 0 if packet_type == "query" else 1
    a_inc = 1 if action == "allowed" else 0
    b_inc = 1 if action == "blocked" else 0
    l_inc = 1 if action == "logged" else 0

    for granularity in ("1m", "1h"):
        bucket = _floor_bucket(timestamp, granularity)
        stmt = sqlite_insert(MdnsMetricsRollup).values(
            bucket_start=bucket,
            granularity=granularity,
            interface=interface,
            service_type=svc_key,
            queries_count=q_inc,
            responses_count=r_inc,
            allowed_count=a_inc,
            blocked_count=b_inc,
            logged_count=l_inc,
        )
        stmt = stmt.on_conflict_do_update(
            index_elements=["bucket_start", "granularity", "interface", "service_type"],
            set_={
                "queries_count": MdnsMetricsRollup.queries_count + q_inc,
                "responses_count": MdnsMetricsRollup.responses_count + r_inc,
                "allowed_count": MdnsMetricsRollup.allowed_count + a_inc,
                "blocked_count": MdnsMetricsRollup.blocked_count + b_inc,
                "logged_count": MdnsMetricsRollup.logged_count + l_inc,
            },
        )
        await db.execute(stmt)


async def record_rule_history_coalesced(
    db: AsyncSession,
    *,
    timestamp: datetime,
    rule_id: int | None,
    rule_name: str,
    action: str,
    matched_default_policy: bool,
    src_interface: str,
    dst_interfaces: list[str],
    src_ip: str,
    packet_type: str,
    service_type: str | None,
    record_name: str,
    record_type: str,
    dedup_window_seconds: int,
    details: dict[str, Any],
) -> RuleHistory:
    """Insert or coalesce recent identical rule decisions within the burst window."""
    window_start = timestamp - timedelta(seconds=max(1, dedup_window_seconds))
    stmt = (
        select(RuleHistory)
        .where(
            RuleHistory.rule_id == rule_id,
            RuleHistory.action == action,
            RuleHistory.matched_default_policy == matched_default_policy,
            RuleHistory.src_interface == src_interface,
            RuleHistory.src_ip == src_ip,
            RuleHistory.service_type == service_type,
            RuleHistory.record_name == record_name,
            RuleHistory.record_type == record_type,
            RuleHistory.timestamp >= window_start,
        )
        .order_by(RuleHistory.id.desc())
        .limit(1)
    )
    existing = (await db.execute(stmt)).scalar_one_or_none()
    sorted_dst = sorted(dst_interfaces)
    if existing is not None and sorted(existing.dst_interfaces_json or []) == sorted_dst:
        existing_ts = ensure_utc(existing.timestamp)
        if existing_ts is not None and existing_ts >= window_start:
            existing.repeat_count += 1
            existing.timestamp = timestamp
            return existing

    entry = RuleHistory(
        timestamp=timestamp,
        rule_id=rule_id,
        rule_name_snapshot=rule_name,
        action=action,
        matched_default_policy=matched_default_policy,
        src_interface=src_interface,
        dst_interfaces_json=sorted_dst,
        src_ip=src_ip,
        packet_type=packet_type,
        service_type=service_type,
        record_name=record_name[:255],
        record_type=record_type[:16],
        repeat_count=1,
        details_json=details,
    )
    db.add(entry)
    await db.flush()
    return entry


def expand_repeater_pairs(
    source_interfaces: list[str],
    target_interfaces: list[str],
    bidirectional: bool,
) -> set[tuple[str, str]]:
    """Expand source/target interface lists into distinct directed forwarding pairs."""
    pairs: set[tuple[str, str]] = set()
    for src in source_interfaces:
        for dst in target_interfaces:
            if src and dst and src != dst:
                pairs.add((src, dst))
                if bidirectional:
                    pairs.add((dst, src))
    return pairs


def resolve_repeater_targets(
    repeaters: list[InterfaceRepeater],
    src_iface: str,
    active_interfaces: list[str],
) -> list[str]:
    """Return active target interfaces allowed to receive mDNS from src_iface."""
    allowed: set[str] = set()
    for rep in repeaters:
        if not rep.enabled:
            continue
        srcs = list(rep.source_interfaces_json or [])
        dsts = list(rep.target_interfaces_json or [])
        if src_iface in srcs:
            allowed.update(dsts)
        if rep.bidirectional and src_iface in dsts:
            allowed.update(srcs)
    allowed.discard(src_iface)
    return [iface for iface in active_interfaces if iface in allowed]


def find_matching_repeater(
    repeaters: list[InterfaceRepeater],
    src_iface: str,
    dst_iface: str,
) -> InterfaceRepeater | None:
    """Return the first enabled repeater allowing forwarding from src_iface to dst_iface."""
    if src_iface == dst_iface:
        return None
    for rep in repeaters:
        if not rep.enabled:
            continue
        srcs = list(rep.source_interfaces_json or [])
        dsts = list(rep.target_interfaces_json or [])
        if src_iface in srcs and dst_iface in dsts:
            return rep
        if rep.bidirectional and src_iface in dsts and dst_iface in srcs:
            return rep
    return None


def collect_repeater_interfaces(repeaters: list[InterfaceRepeater]) -> list[str]:
    """Return sorted unique interfaces participating in enabled repeater links."""
    ifaces: set[str] = set()
    for rep in repeaters:
        if not rep.enabled:
            continue
        pairs = expand_repeater_pairs(
            list(rep.source_interfaces_json or []),
            list(rep.target_interfaces_json or []),
            rep.bidirectional,
        )
        for src, dst in pairs:
            ifaces.add(src)
            ifaces.add(dst)
    return sorted(ifaces)


class _MulticastInterfaceProtocol(asyncio.DatagramProtocol):
    def __init__(self, reflector: MdnsPolicyReflector, iface_name: str) -> None:
        self.reflector = reflector
        self.iface_name = iface_name
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[Any, ...]) -> None:
        src_ip = str(addr[0])
        asyncio.create_task(self.reflector.handle_wire_datagram(data, self.iface_name, src_ip))


class MdnsPolicyReflector:
    """Evaluates and selectively reflects mDNS packets across LXC interfaces."""

    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession],
        network_service: NetworkInterfaceService,
        event_bus: EventBus,
        enable_sockets: bool = True,
    ) -> None:
        self.session_factory = session_factory
        self.network_service = network_service
        self.event_bus = event_bus
        self.enable_sockets = enable_sockets
        self.running = False
        self.socket_status = "Stopped"
        self.active_repeater_count: int = 0
        self.repeater_interfaces: list[str] = []
        self._transports_v4: dict[str, asyncio.DatagramTransport] = {}
        self._transports_v6: dict[str, asyncio.DatagramTransport] = {}
        self._local_ips: set[str] = set()
        self._recent_forwarded: OrderedDict[tuple[str, str], float] = OrderedDict()
        self._sent_hook: list[tuple[str, bytes]] = []  # populated when sockets disabled (tests)

    async def get_enabled_repeaters(self, db: AsyncSession) -> list[InterfaceRepeater]:
        stmt = (
            select(InterfaceRepeater)
            .where(InterfaceRepeater.enabled.is_(True))
            .order_by(InterfaceRepeater.id.asc())
        )
        return list((await db.execute(stmt)).scalars().all())

    async def get_policy_settings(self, db: AsyncSession) -> tuple[str, str]:
        mode_row = (
            await db.execute(select(AppSetting).where(AppSetting.key == "filter_mode"))
        ).scalar_one_or_none()
        policy_row = (
            await db.execute(select(AppSetting).where(AppSetting.key == "default_policy"))
        ).scalar_one_or_none()
        filter_mode = (
            str(mode_row.value_json)
            if mode_row and mode_row.value_json in {"policy_reflector", "native_avahi"}
            else "policy_reflector"
        )
        default_policy = (
            str(policy_row.value_json)
            if policy_row and policy_row.value_json in {"allow", "block"}
            else "allow"
        )
        return filter_mode, default_policy

    async def start(self) -> None:
        await self.stop()
        async with self.session_factory() as db:
            filter_mode, _ = await self.get_policy_settings(db)
            enabled_repeaters = await self.get_enabled_repeaters(db)

        self.active_repeater_count = len(enabled_repeaters)
        self.repeater_interfaces = collect_repeater_interfaces(enabled_repeaters)

        if filter_mode != "policy_reflector":
            self.running = False
            if self.active_repeater_count == 0:
                self.socket_status = (
                    "Native Avahi mode — repeating disabled (no interface repeaters configured)"
                )
            else:
                self.socket_status = (
                    f"Native Avahi Reflector mode active ({self.active_repeater_count} repeater(s))"
                )
            return

        if not self.enable_sockets:
            self.running = self.active_repeater_count > 0
            self.socket_status = (
                "Repeating disabled — no interface repeaters configured"
                if self.active_repeater_count == 0
                else (
                    f"Policy Reflector active ({self.active_repeater_count} repeater(s), "
                    "socket binding disabled)"
                )
            )
            return

        loop = asyncio.get_running_loop()
        interfaces = await self.network_service.list_interfaces()
        usable = [i for i in interfaces if i.is_usable_for_mdns]
        self._local_ips = set()
        for iface in usable:
            for cidr in [*iface.ipv4_addresses, *iface.ipv6_addresses]:
                self._local_ips.add(cidr.split("/", 1)[0])

        bound_count = 0
        for iface in usable:
            v4_ip = next((c.split("/", 1)[0] for c in iface.ipv4_addresses), None)
            if v4_ip:
                try:
                    sock = self._create_ipv4_socket(iface.name, v4_ip)
                    transport, _ = await loop.create_datagram_endpoint(
                        lambda name=iface.name: _MulticastInterfaceProtocol(self, name),
                        sock=sock,
                    )
                    self._transports_v4[iface.name] = transport
                    bound_count += 1
                except OSError as exc:
                    logger.warning("Failed to bind IPv4 mDNS socket on %s: %s", iface.name, exc)

            if iface.ipv6_addresses:
                try:
                    sock6 = self._create_ipv6_socket(iface.index)
                    transport6, _ = await loop.create_datagram_endpoint(
                        lambda name=iface.name: _MulticastInterfaceProtocol(self, name),
                        sock=sock6,
                    )
                    self._transports_v6[iface.name] = transport6
                    bound_count += 1
                except OSError as exc:
                    logger.debug("Failed to bind IPv6 mDNS socket on %s: %s", iface.name, exc)

        self.running = bound_count > 0 and self.active_repeater_count > 0
        if bound_count == 0:
            self.socket_status = "No mDNS multicast sockets bound"
        elif self.active_repeater_count == 0:
            self.socket_status = (
                f"Listening passively on {bound_count} socket(s) — "
                "repeating disabled (no interface repeaters configured)"
            )
        else:
            self.socket_status = (
                f"Policy Reflector active: {self.active_repeater_count} repeater(s) "
                f"on {bound_count} socket(s)"
            )

    async def stop(self) -> None:
        for transport in list(self._transports_v4.values()):
            transport.close()
        for transport in list(self._transports_v6.values()):
            transport.close()
        self._transports_v4.clear()
        self._transports_v6.clear()
        self.running = False
        self.socket_status = "Stopped"

    def _create_ipv4_socket(self, iface_name: str, local_ip: str) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            with contextlib.suppress(OSError):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface_name.encode("ascii"))
        sock.bind(("", MDNS_PORT))
        mreq = struct.pack("=4s4s", socket.inet_aton(MDNS_IPV4_GROUP), socket.inet_aton(local_ip))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        sock.setblocking(False)
        return sock

    def _create_ipv6_socket(self, ifindex: int) -> socket.socket:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            with contextlib.suppress(OSError):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        sock.bind(("::", MDNS_PORT))
        mreq = struct.pack("=16sI", socket.inet_pton(socket.AF_INET6, MDNS_IPV6_GROUP), ifindex)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, struct.pack("=I", ifindex))
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 0)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        sock.setblocking(False)
        return sock

    def _is_loop_packet(self, raw_bytes: bytes, src_iface: str, src_ip: str) -> bool:
        clean_ip = src_ip.split("%", 1)[0]
        if clean_ip in self._local_ips:
            return True
        now = time.monotonic()
        cutoff = now - 2.0
        while self._recent_forwarded and next(iter(self._recent_forwarded.values())) < cutoff:
            self._recent_forwarded.popitem(last=False)
        digest = hashlib.sha256(raw_bytes).hexdigest()
        return (digest, src_iface) in self._recent_forwarded

    def _mark_forwarded(self, payload: bytes, dst_iface: str) -> None:
        digest = hashlib.sha256(payload).hexdigest()
        self._recent_forwarded[(digest, dst_iface)] = time.monotonic()
        while len(self._recent_forwarded) > 2048:
            self._recent_forwarded.popitem(last=False)

    async def handle_wire_datagram(self, raw_bytes: bytes, src_iface: str, src_ip: str) -> None:
        if self._is_loop_packet(raw_bytes, src_iface, src_ip):
            return
        try:
            interfaces = await self.network_service.list_interfaces()
            active_ifaces = [i.name for i in interfaces if i.is_usable_for_mdns]
            await self.process_packet(raw_bytes, src_iface, src_ip, active_interfaces=active_ifaces)
        except Exception as exc:
            logger.debug("Failed processing mDNS packet from %s on %s: %s", src_ip, src_iface, exc)

    def _send_to_interface(self, dst_iface: str, payload: bytes, src_ip: str) -> None:
        self._mark_forwarded(payload, dst_iface)
        try:
            is_v6 = ipaddress.ip_address(src_ip.split("%", 1)[0]).version == 6
        except ValueError:
            is_v6 = False

        if not self.enable_sockets:
            self._sent_hook.append((dst_iface, payload))
            return

        if is_v6 and dst_iface in self._transports_v6:
            self._transports_v6[dst_iface].sendto(payload, (MDNS_IPV6_GROUP, MDNS_PORT))
        elif dst_iface in self._transports_v4:
            self._transports_v4[dst_iface].sendto(payload, (MDNS_IPV4_GROUP, MDNS_PORT))

    async def _ingest_mdns_inventory(
        self,
        db: AsyncSession,
        parsed: Any,
        src_iface: str,
        src_ip: str,
    ) -> None:
        now = utcnow()
        if parsed.packet_type == "query":
            for q in parsed.questions[:3]:
                db.add(
                    MdnsEvent(
                        timestamp=now,
                        event_type="QUERY",
                        interface=src_iface,
                        src_ip=src_ip,
                        service_type=q.service_type,
                        instance_name=q.instance_name,
                        hostname=q.hostname,
                        details_json={"record_name": q.record_name, "record_type": q.record_type},
                    )
                )
            await db.commit()
            return

        recorded_svc = False
        for ans in parsed.answers:
            if ans.record_type == "PTR" and ans.service_type and ans.instance_name:
                recorded_svc = True
                try:
                    ip_ver = ipaddress.ip_address(
                        (ans.ip_address or src_ip).split("%", 1)[0]
                    ).version
                except ValueError:
                    ip_ver = 4
                addr = ans.ip_address or src_ip
                await ingest_service_event(
                    db,
                    event_type="DISCOVERED",
                    service_type=ans.service_type,
                    instance_name=ans.instance_name,
                    interface=src_iface,
                    hostname=ans.hostname,
                    ipv4=addr if ip_ver == 4 else None,
                    ipv6=addr if ip_ver == 6 else None,
                    port=ans.port,
                    txt_records=ans.txt_records,
                    src_ip=src_ip,
                    event_bus=self.event_bus,
                )
        if not recorded_svc and parsed.answers:
            first = parsed.answers[0]
            db.add(
                MdnsEvent(
                    timestamp=now,
                    event_type="RESPONSE",
                    interface=src_iface,
                    src_ip=src_ip,
                    service_type=first.service_type,
                    instance_name=first.instance_name,
                    hostname=first.hostname or first.record_name,
                    details_json={
                        "record_name": first.record_name,
                        "record_type": first.record_type,
                    },
                )
            )
            await db.commit()

    async def process_packet(
        self,
        raw_bytes: bytes,
        src_iface: str,
        src_ip: str,
        *,
        active_interfaces: list[str] | None = None,
    ) -> dict[str, Any]:
        """Parse, evaluate rules, log history/rollups, and forward permitted records."""
        if self._is_loop_packet(raw_bytes, src_iface, src_ip):
            return {"ignored_loop": True, "forwarded": {}}

        parsed = parse_mdns_packet(raw_bytes)
        if active_interfaces is None:
            interfaces = await self.network_service.list_interfaces()
            active_interfaces = [i.name for i in interfaces if i.is_usable_for_mdns]

        now = utcnow()
        forwarded: dict[str, bytes] = {}
        decisions_summary: list[dict[str, Any]] = []

        async with self.session_factory() as db:
            filter_mode, default_policy = await self.get_policy_settings(db)
            await self._ingest_mdns_inventory(db, parsed, src_iface, src_ip)

            if filter_mode != "policy_reflector":
                return {
                    "ignored_loop": False,
                    "mode": filter_mode,
                    "forwarded": {},
                    "decisions": [],
                }

            enabled_repeaters = await self.get_enabled_repeaters(db)
            target_interfaces = resolve_repeater_targets(
                enabled_repeaters, src_iface, active_interfaces
            )
            if not target_interfaces:
                return {"ignored_loop": False, "forwarded": {}, "decisions": []}

            retention = await get_retention_settings(db)
            dedup_window = retention["rule_dedup_window_seconds"]
            rules_stmt = select(FilterRule).order_by(
                FilterRule.priority.asc(), FilterRule.id.asc()
            )
            orm_rules = (await db.execute(rules_stmt)).scalars().all()
            rule_specs = [RuleSpec.from_orm(r) for r in orm_rules]

            items = parsed.evaluable_items
            rule_hits: dict[int, int] = {}

            # Group decisions across target interfaces per evaluated item
            allowed_q_by_dst: dict[str, set[int]] = {dst: set() for dst in target_interfaces}
            allowed_a_by_dst: dict[str, set[int]] = {dst: set() for dst in target_interfaces}
            blocked_names_by_dst: dict[str, set[str]] = {dst: set() for dst in target_interfaces}

            for item in items:
                grouped: dict[
                    tuple[int | None, str, str, bool],
                    tuple[list[str], list[RuleSpec]],
                ] = {}

                for dst in target_interfaces:
                    ctx = EvaluationContext(
                        src_interface=src_iface,
                        dst_interface=dst,
                        src_ip=src_ip,
                        service_type=item.service_type,
                        instance_name=item.instance_name,
                        hostname=item.hostname,
                        record_type=item.record_type,
                    )
                    res = RuleEngine.evaluate(rule_specs, default_policy=default_policy, ctx=ctx)

                    if res.final_action == "allowed":
                        if item.section == "question":
                            allowed_q_by_dst[dst].add(item.index)
                        elif item.section == "answer":
                            allowed_a_by_dst[dst].add(item.index)
                    else:
                        blocked_names_by_dst[dst].add(item.record_name)
                        if item.target:
                            blocked_names_by_dst[dst].add(item.target)

                    for log_rule in res.logged_rules:
                        if log_rule.id is not None:
                            rule_hits[log_rule.id] = rule_hits.get(log_rule.id, 0) + 1
                        if log_rule.log_matches:
                            lkey = (log_rule.id, log_rule.name, "logged", False)
                            dst_list, _ = grouped.setdefault(lkey, ([], []))
                            dst_list.append(dst)

                    rule_id = res.matched_rule.id if res.matched_rule else None
                    rule_name = (
                        res.matched_rule.name
                        if res.matched_rule
                        else f"Default Policy ({default_policy.upper()})"
                    )
                    if rule_id is not None:
                        rule_hits[rule_id] = rule_hits.get(rule_id, 0) + 1

                    should_log = (
                        res.matched_rule.log_matches if res.matched_rule is not None else True
                    )
                    if should_log:
                        key = (rule_id, rule_name, res.final_action, res.matched_default_policy)
                        dst_list, _ = grouped.setdefault(key, ([], []))
                        dst_list.append(dst)

                # Persist grouped rule_history & rollups
                for (r_id, r_name, act, is_default), (dst_ifaces, _) in grouped.items():
                    await record_rule_history_coalesced(
                        db,
                        timestamp=now,
                        rule_id=r_id,
                        rule_name=r_name,
                        action=act,
                        matched_default_policy=is_default,
                        src_interface=src_iface,
                        dst_interfaces=dst_ifaces,
                        src_ip=src_ip,
                        packet_type=parsed.packet_type,
                        service_type=item.service_type,
                        record_name=item.record_name,
                        record_type=item.record_type,
                        dedup_window_seconds=dedup_window,
                        details={
                            "instance_name": item.instance_name,
                            "hostname": item.hostname,
                            "port": item.port,
                        },
                    )
                    decisions_summary.append(
                        {
                            "rule_id": r_id,
                            "rule_name": r_name,
                            "action": act,
                            "matched_default_policy": is_default,
                            "src_interface": src_iface,
                            "dst_interfaces": sorted(dst_ifaces),
                            "src_ip": src_ip,
                            "service_type": item.service_type,
                            "record_name": item.record_name,
                            "record_type": item.record_type,
                        }
                    )
                    await upsert_metrics_rollup(
                        db,
                        timestamp=now,
                        interface=src_iface,
                        service_type=item.service_type,
                        packet_type=parsed.packet_type,
                        action=act,
                    )

            for r_id, inc in rule_hits.items():
                await db.execute(
                    update(FilterRule)
                    .where(FilterRule.id == r_id)
                    .values(hit_count=FilterRule.hit_count + inc, last_hit_at=now)
                )

            await db.commit()

        # Forward permitted packets per destination interface
        for dst in target_interfaces:
            payload = build_filtered_packet(
                parsed,
                allowed_question_indices=allowed_q_by_dst[dst],
                allowed_answer_indices=allowed_a_by_dst[dst],
                blocked_names_or_targets=blocked_names_by_dst[dst],
            )
            if payload is not None:
                forwarded[dst] = payload
                self._send_to_interface(dst, payload, src_ip)

        for dec in decisions_summary:
            await self.event_bus.publish(
                {
                    "kind": "rule_decision",
                    "timestamp": now.isoformat(),
                    **dec,
                }
            )

        return {
            "ignored_loop": False,
            "forwarded": forwarded,
            "decisions": decisions_summary,
        }
