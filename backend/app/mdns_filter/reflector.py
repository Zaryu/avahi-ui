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
from collections import OrderedDict, deque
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
from app.mdns_filter.packet import (
    build_filtered_packet,
    compute_packet_signature,
    parse_mdns_packet,
)

logger = logging.getLogger(__name__)

MDNS_IPV4_GROUP = "224.0.0.251"
MDNS_IPV6_GROUP = "ff02::fb"
MDNS_PORT = 5353
_IP_MULTICAST_ALL = getattr(socket, "IP_MULTICAST_ALL", 49)
_IPV6_MULTICAST_ALL = getattr(socket, "IPV6_MULTICAST_ALL", 29)


def _normalize_ip(ip_str: str) -> str:
    """Normalize an IP string and unwrap IPv4-mapped IPv6 addresses (::ffff:x.x.x.x)."""
    clean = ip_str.split("%", 1)[0].strip()
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return clean
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


def _floor_bucket(ts: datetime, granularity: str) -> datetime:
    utc = ts.astimezone(UTC)
    if granularity == "1m":
        return utc.replace(second=0, microsecond=0)
    return utc.replace(minute=0, second=0, microsecond=0)


def _consolidate_stream_decisions(
    decisions: list[dict[str, Any]],
    packet_type: str,
) -> list[dict[str, Any]]:
    """Merge per-record decisions within one packet into a single SSE decision per target/rule."""
    grouped: OrderedDict[tuple[Any, ...], dict[str, Any]] = OrderedDict()
    for dec in decisions:
        key = (
            dec["rule_id"],
            dec["rule_name"],
            dec["action"],
            dec["src_interface"],
            tuple(dec["dst_interfaces"]),
            dec["service_type"],
            dec["record_name"],
        )
        rt = str(dec["record_type"])
        existing = grouped.get(key)
        if existing is None:
            grouped[key] = {
                **dec,
                "packet_type": packet_type,
                "record_types": [rt],
                "record_count": 1,
            }
        else:
            existing["record_count"] += 1
            if rt not in existing["record_types"]:
                existing["record_types"].append(rt)
                existing["record_type"] = ", ".join(existing["record_types"])
    return list(grouped.values())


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
    *,
    packet_type: str = "query",
) -> list[str]:
    """Return active target interfaces allowed to receive mDNS from src_iface.

    For directional repeaters (source -> target, meaning source discovers target):
    - queries flow from source -> target
    - responses/announcements flow back from target -> source
    """
    allowed: set[str] = set()
    is_response = packet_type == "response"
    for rep in repeaters:
        if not rep.enabled:
            continue
        srcs = list(rep.source_interfaces_json or [])
        dsts = list(rep.target_interfaces_json or [])
        if rep.bidirectional:
            if src_iface in srcs:
                allowed.update(dsts)
            if src_iface in dsts:
                allowed.update(srcs)
        elif is_response:
            if src_iface in dsts:
                allowed.update(srcs)
        elif src_iface in srcs:
            allowed.update(dsts)
    allowed.discard(src_iface)
    return [iface for iface in active_interfaces if iface in allowed]


def find_matching_repeater(
    repeaters: list[InterfaceRepeater],
    src_iface: str,
    dst_iface: str,
    *,
    packet_type: str = "query",
) -> InterfaceRepeater | None:
    """Return the first enabled repeater permitting the directed packet flow."""
    if src_iface == dst_iface:
        return None
    is_response = packet_type == "response"
    for rep in repeaters:
        if not rep.enabled:
            continue
        srcs = list(rep.source_interfaces_json or [])
        dsts = list(rep.target_interfaces_json or [])
        if rep.bidirectional:
            if (src_iface in srcs and dst_iface in dsts) or (
                src_iface in dsts and dst_iface in srcs
            ):
                return rep
        elif is_response:
            if src_iface in dsts and dst_iface in srcs:
                return rep
        elif src_iface in srcs and dst_iface in dsts:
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

    def error_received(self, exc: Exception) -> None:
        logger.warning("mDNS UDP socket error on %s: %s", self.iface_name, exc)


class MdnsPolicyReflector:
    """Evaluates and selectively reflects mDNS packets across LXC interfaces."""

    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession],
        network_service: NetworkInterfaceService,
        event_bus: EventBus,
        enable_sockets: bool = True,
        max_packets_per_second: int = 60,
        rate_burst: int = 120,
    ) -> None:
        self.session_factory = session_factory
        self.network_service = network_service
        self.event_bus = event_bus
        self.enable_sockets = enable_sockets
        self._max_packets_per_second = max_packets_per_second
        self._rate_burst = rate_burst
        self.running = False
        self.socket_status = "Stopped"
        self.active_repeater_count: int = 0
        self.repeater_interfaces: list[str] = []
        self._transports_v4: dict[str, asyncio.DatagramTransport] = {}
        self._transports_v6: dict[str, asyncio.DatagramTransport] = {}
        self._local_ips: set[str] = set()
        self._last_discovered_ips: set[str] = set()
        self._recent_forwarded: OrderedDict[tuple[str, str], float] = OrderedDict()
        self._recent_cross_family: OrderedDict[tuple[str, str], tuple[int, float]] = OrderedDict()
        self._process_lock = asyncio.Lock()
        self._sockets_active = False
        self._rate_buckets: dict[str, deque[float]] = {}
        self._last_rate_warn: dict[str, float] = {}
        self._cached_interfaces: list[str] = []
        self._cached_interfaces_at: float = 0.0
        self._sent_hook: list[tuple[str, bytes]] = []  # populated when sockets disabled (tests)

    @property
    def bound_v4_interfaces(self) -> list[str]:
        return sorted(self._transports_v4)

    @property
    def bound_v6_interfaces(self) -> list[str]:
        return sorted(self._transports_v6)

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

    async def _bind_missing_transports(self, usable: list[Any]) -> None:
        loop = asyncio.get_running_loop()
        for iface in usable:
            v4_ip = next((c.split("/", 1)[0] for c in iface.ipv4_addresses), None)
            if v4_ip and iface.name not in self._transports_v4:
                try:
                    sock = self._create_ipv4_socket(iface.name, v4_ip, ifindex=iface.index)
                    transport, _ = await loop.create_datagram_endpoint(
                        lambda name=iface.name: _MulticastInterfaceProtocol(self, name),
                        sock=sock,
                    )
                    self._transports_v4[iface.name] = transport
                except OSError as exc:
                    logger.warning("Failed to bind IPv4 mDNS socket on %s: %s", iface.name, exc)

            if iface.ipv6_addresses and iface.name not in self._transports_v6:
                try:
                    sock6 = self._create_ipv6_socket(iface.name, iface.index)
                    transport6, _ = await loop.create_datagram_endpoint(
                        lambda name=iface.name: _MulticastInterfaceProtocol(self, name),
                        sock=sock6,
                    )
                    self._transports_v6[iface.name] = transport6
                except OSError as exc:
                    logger.debug("Failed to bind IPv6 mDNS socket on %s: %s", iface.name, exc)

    async def _get_active_interfaces_and_refresh_ips(self) -> list[str]:
        now = time.monotonic()
        if (now - self._cached_interfaces_at) < 5.0 and self._cached_interfaces:
            return list(self._cached_interfaces)
        interfaces = await self.network_service.list_interfaces()
        usable = [i for i in interfaces if i.is_usable_for_mdns]
        discovered = {
            _normalize_ip(cidr.split("/", 1)[0])
            for iface in usable
            for cidr in [*iface.ipv4_addresses, *iface.ipv6_addresses]
        }
        if discovered:
            self._local_ips = (self._local_ips - self._last_discovered_ips) | discovered
            self._last_discovered_ips = discovered
        self._cached_interfaces = [i.name for i in usable]
        self._cached_interfaces_at = now
        if self.enable_sockets and self._sockets_active:
            await self._bind_missing_transports(usable)
        return list(self._cached_interfaces)

    async def start(self) -> None:
        await self.stop()
        self._cached_interfaces = []
        self._cached_interfaces_at = 0.0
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

        self._sockets_active = True
        interfaces = await self.network_service.list_interfaces()
        usable = [i for i in interfaces if i.is_usable_for_mdns]
        discovered = {
            _normalize_ip(cidr.split("/", 1)[0])
            for iface in usable
            for cidr in [*iface.ipv4_addresses, *iface.ipv6_addresses]
        }
        self._local_ips = discovered
        self._last_discovered_ips = set(discovered)
        self._cached_interfaces = [i.name for i in usable]
        self._cached_interfaces_at = time.monotonic()

        await self._bind_missing_transports(usable)
        bound_count = len(self._transports_v4) + len(self._transports_v6)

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
        self._sockets_active = False
        for transport in list(self._transports_v4.values()):
            transport.close()
        for transport in list(self._transports_v6.values()):
            transport.close()
        self._transports_v4.clear()
        self._transports_v6.clear()
        self.running = False
        self.socket_status = "Stopped"

    def _create_ipv4_socket(
        self,
        iface_name: str,
        local_ip: str | None = None,
        *,
        ifindex: int = 0,
    ) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface_name.encode("ascii"))
            with contextlib.suppress(OSError):
                sock.setsockopt(socket.IPPROTO_IP, _IP_MULTICAST_ALL, 0)
            sock.bind(("", MDNS_PORT))
            if ifindex > 0:
                mreqn = struct.pack(
                    "=4s4si",
                    socket.inet_aton(MDNS_IPV4_GROUP),
                    socket.inet_aton("0.0.0.0"),  # nosec B104
                    ifindex,
                )
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreqn)
                mreqn_if = struct.pack(
                    "=4s4si", b"\x00\x00\x00\x00", b"\x00\x00\x00\x00", ifindex
                )
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, mreqn_if)
            elif local_ip:
                mreq = struct.pack(
                    "=4s4s", socket.inet_aton(MDNS_IPV4_GROUP), socket.inet_aton(local_ip)
                )
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                sock.setsockopt(
                    socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip)
                )
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
            sock.setblocking(False)
            return sock
        except Exception:
            with contextlib.suppress(OSError):
                sock.close()
            raise

    def _create_ipv6_socket(self, iface_name: str, ifindex: int) -> socket.socket:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface_name.encode("ascii"))
            with contextlib.suppress(OSError):
                sock.setsockopt(socket.IPPROTO_IPV6, _IPV6_MULTICAST_ALL, 0)
            sock.bind(("::", MDNS_PORT))
            mreq = struct.pack(
                "=16sI", socket.inet_pton(socket.AF_INET6, MDNS_IPV6_GROUP), ifindex
            )
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq)
            sock.setsockopt(
                socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, struct.pack("=I", ifindex)
            )
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 0)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
            sock.setblocking(False)
            return sock
        except Exception:
            with contextlib.suppress(OSError):
                sock.close()
            raise

    def _prune_loop_cache(self, now: float) -> None:
        cutoff = now - 2.0
        while self._recent_forwarded and next(iter(self._recent_forwarded.values())) < cutoff:
            self._recent_forwarded.popitem(last=False)

    def _is_loop_packet(
        self,
        raw_bytes: bytes,
        src_iface: str,
        src_ip: str,
        *,
        semantic_sig: str | None = None,
    ) -> bool:
        clean_ip = _normalize_ip(src_ip)
        if clean_ip in self._local_ips:
            return True
        now = time.monotonic()
        self._prune_loop_cache(now)
        digest = hashlib.sha256(raw_bytes).hexdigest()
        if (digest, src_iface) in self._recent_forwarded:
            return True
        if semantic_sig and (semantic_sig, src_iface) in self._recent_forwarded:
            return True
        return False

    def _mark_forwarded(
        self,
        payload: bytes,
        dst_iface: str,
        *,
        raw_bytes: bytes | None = None,
        semantic_sig: str | None = None,
    ) -> None:
        now = time.monotonic()
        self._recent_forwarded[(hashlib.sha256(payload).hexdigest(), dst_iface)] = now
        if raw_bytes is not None:
            self._recent_forwarded[(hashlib.sha256(raw_bytes).hexdigest(), dst_iface)] = now
        if semantic_sig:
            self._recent_forwarded[(semantic_sig, dst_iface)] = now
        while len(self._recent_forwarded) > 4096:
            self._recent_forwarded.popitem(last=False)

    def _check_rate_limit(self, src_iface: str) -> bool:
        now = time.monotonic()
        cutoff = now - 1.0
        bucket = self._rate_buckets.setdefault(src_iface, deque())
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= self._rate_burst:
            last_warn = self._last_rate_warn.get(src_iface, 0.0)
            if now - last_warn >= 10.0:
                self._last_rate_warn[src_iface] = now
                logger.warning(
                    "mDNS flood rate limit reached on %s (%d+ pkts/s); dropping excess packets",
                    src_iface,
                    self._rate_burst,
                )
            return False
        bucket.append(now)
        return True

    async def handle_wire_datagram(self, raw_bytes: bytes, src_iface: str, src_ip: str) -> None:
        if self._is_loop_packet(raw_bytes, src_iface, src_ip):
            return
        try:
            active_ifaces = await self._get_active_interfaces_and_refresh_ips()
            await self.process_packet(
                raw_bytes, src_iface, src_ip, active_interfaces=active_ifaces
            )
        except Exception as exc:
            logger.debug("Failed processing mDNS packet from %s on %s: %s", src_ip, src_iface, exc)

    def _is_cross_family_duplicate(
        self, semantic_sig: str, src_iface: str, src_ip: str
    ) -> bool:
        """Drop rapid IPv4/IPv6 dual-stack duplicate from the same interface within 0.3s."""
        try:
            family = ipaddress.ip_address(_normalize_ip(src_ip)).version
        except ValueError:
            return False

        now = time.monotonic()
        cutoff = now - 0.3
        while (
            self._recent_cross_family
            and next(iter(self._recent_cross_family.values()))[1] < cutoff
        ):
            self._recent_cross_family.popitem(last=False)

        key = (semantic_sig, src_iface)
        prev = self._recent_cross_family.get(key)
        if prev is not None and (now - prev[1]) < 0.3 and prev[0] != family:
            return True
        self._recent_cross_family[key] = (family, now)
        while len(self._recent_cross_family) > 2048:
            self._recent_cross_family.popitem(last=False)
        return False

    def _send_to_interface(
        self,
        dst_iface: str,
        payload: bytes,
        *,
        raw_bytes: bytes | None = None,
        semantic_sig: str | None = None,
    ) -> None:
        self._mark_forwarded(payload, dst_iface, raw_bytes=raw_bytes, semantic_sig=semantic_sig)
        if not self.enable_sockets:
            self._sent_hook.append((dst_iface, payload))
            return

        sent = False
        if dst_iface in self._transports_v4:
            self._transports_v4[dst_iface].sendto(payload, (MDNS_IPV4_GROUP, MDNS_PORT))
            sent = True
        if dst_iface in self._transports_v6:
            self._transports_v6[dst_iface].sendto(payload, (MDNS_IPV6_GROUP, MDNS_PORT))
            sent = True
        if not sent:
            logger.warning(
                "Cannot forward mDNS packet to %s: no bound multicast socket on interface",
                dst_iface,
            )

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
        now = utcnow()
        forwarded: dict[str, bytes] = {}
        decisions_summary: list[dict[str, Any]] = []

        async with self._process_lock:
            if self._is_loop_packet(raw_bytes, src_iface, src_ip):
                return {"ignored_loop": True, "forwarded": {}}

            parsed = parse_mdns_packet(raw_bytes)
            semantic_sig = compute_packet_signature(parsed)
            if self._is_loop_packet(
                raw_bytes, src_iface, src_ip, semantic_sig=semantic_sig
            ):
                return {"ignored_loop": True, "forwarded": {}}

            if semantic_sig and self._is_cross_family_duplicate(semantic_sig, src_iface, src_ip):
                return {"ignored_loop": True, "forwarded": {}}

            if not self._check_rate_limit(src_iface):
                return {
                    "ignored_loop": False,
                    "rate_limited": True,
                    "forwarded": {},
                    "decisions": [],
                }

            if active_interfaces is None:
                active_interfaces = await self._get_active_interfaces_and_refresh_ips()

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
                    enabled_repeaters,
                    src_iface,
                    active_interfaces,
                    packet_type=parsed.packet_type,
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
                allowed_ar_by_dst: dict[str, set[int]] = {dst: set() for dst in target_interfaces}
                blocked_names_by_dst: dict[str, set[str]] = {
                    dst: set() for dst in target_interfaces
                }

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
                        res = RuleEngine.evaluate(
                            rule_specs, default_policy=default_policy, ctx=ctx
                        )

                        if res.final_action == "allowed":
                            if item.section == "question":
                                allowed_q_by_dst[dst].add(item.index)
                            elif item.section == "answer":
                                allowed_a_by_dst[dst].add(item.index)
                            elif item.section == "additional":
                                allowed_ar_by_dst[dst].add(item.index)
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
                            res.matched_rule.log_matches
                            if res.matched_rule is not None
                            else True
                        )
                        if should_log:
                            key = (
                                rule_id,
                                rule_name,
                                res.final_action,
                                res.matched_default_policy,
                            )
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

            # Forward permitted packets per destination interface before releasing lock
            for dst in target_interfaces:
                payload = build_filtered_packet(
                    parsed,
                    allowed_question_indices=allowed_q_by_dst[dst],
                    allowed_answer_indices=allowed_a_by_dst[dst],
                    allowed_additional_indices=allowed_ar_by_dst[dst],
                    blocked_names_or_targets=blocked_names_by_dst[dst],
                    raw_bytes=raw_bytes,
                )
                if payload is not None:
                    forwarded[dst] = payload
                    self._send_to_interface(
                        dst,
                        payload,
                        raw_bytes=raw_bytes,
                        semantic_sig=semantic_sig,
                    )

        consolidated_decisions = _consolidate_stream_decisions(
            decisions_summary, parsed.packet_type
        )
        for dec in consolidated_decisions:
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
            "decisions": consolidated_decisions,
        }
