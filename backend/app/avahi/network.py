"""Network interface and VLAN discovery for Proxmox LXC containers."""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import asdict, dataclass
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class InterfaceInfo:
    name: str
    index: int
    operstate: str
    mac: str | None
    mtu: int
    multicast: bool
    is_loopback: bool
    vlan_id: int | None
    ipv4_addresses: list[str]
    ipv6_addresses: list[str]
    is_usable_for_mdns: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_ip_json(addr_json: str, link_json: str | None = None) -> list[InterfaceInfo]:
    """Parse `ip -j addr` (and optional `ip -j -d link`) into InterfaceInfo records."""
    addr_items = json.loads(addr_json)
    vlan_map: dict[str, int] = {}
    if link_json:
        try:
            for item in json.loads(link_json):
                ifname = item.get("ifname")
                linkinfo = item.get("linkinfo") or {}
                info_data = linkinfo.get("info_data") or {}
                if ifname and linkinfo.get("info_kind") == "vlan" and "id" in info_data:
                    vlan_map[ifname] = int(info_data["id"])
        except Exception as exc:
            logger.debug("Failed to parse ip link JSON for VLAN tags: %s", exc)

    results: list[InterfaceInfo] = []
    for entry in addr_items:
        name = str(entry.get("ifname", ""))
        if not name:
            continue
        flags = set(entry.get("flags") or [])
        is_loopback = ("LOOPBACK" in flags) or (name == "lo")
        multicast = "MULTICAST" in flags
        operstate = str(entry.get("operstate", "UNKNOWN"))
        ipv4s: list[str] = []
        ipv6s: list[str] = []
        for addr in entry.get("addr_info") or []:
            local = addr.get("local")
            prefix = addr.get("prefixlen")
            family = addr.get("family")
            if not local:
                continue
            cidr = f"{local}/{prefix}" if prefix is not None else local
            if family == "inet":
                ipv4s.append(cidr)
            elif family == "inet6":
                ipv6s.append(cidr)

        vlan_id = vlan_map.get(name)
        if vlan_id is None and "." in name:
            suffix = name.rsplit(".", 1)[-1]
            if suffix.isdigit():
                vlan_id = int(suffix)

        usable = (not is_loopback) and multicast and (operstate.upper() in {"UP", "UNKNOWN"})
        results.append(
            InterfaceInfo(
                name=name,
                index=int(entry.get("ifindex", 0)),
                operstate=operstate,
                mac=entry.get("address"),
                mtu=int(entry.get("mtu", 1500)),
                multicast=multicast,
                is_loopback=is_loopback,
                vlan_id=vlan_id,
                ipv4_addresses=ipv4s,
                ipv6_addresses=ipv6s,
                is_usable_for_mdns=usable,
            )
        )
    return results


MOCK_LOOPBACK_INTERFACE = InterfaceInfo(
    name="lo",
    index=1,
    operstate="UNKNOWN",
    mac="00:00:00:00:00:00",
    mtu=65536,
    multicast=False,
    is_loopback=True,
    vlan_id=None,
    ipv4_addresses=["127.0.0.1/8"],
    ipv6_addresses=["::1/128"],
    is_usable_for_mdns=False,
)

MOCK_INTERFACES = [
    InterfaceInfo(
        name="eth0",
        index=2,
        operstate="UP",
        mac="bc:24:11:0a:10:01",
        mtu=1500,
        multicast=True,
        is_loopback=False,
        vlan_id=10,
        ipv4_addresses=["192.168.10.2/24"],
        ipv6_addresses=["fd00:10::2/64", "fe80::be24:11ff:fe0a:1001/64"],
        is_usable_for_mdns=True,
    ),
    InterfaceInfo(
        name="eth1",
        index=3,
        operstate="UP",
        mac="bc:24:11:0a:20:01",
        mtu=1500,
        multicast=True,
        is_loopback=False,
        vlan_id=20,
        ipv4_addresses=["192.168.20.2/24"],
        ipv6_addresses=["fd00:20::2/64", "fe80::be24:11ff:fe0a:2001/64"],
        is_usable_for_mdns=True,
    ),
    InterfaceInfo(
        name="eth2",
        index=4,
        operstate="UP",
        mac="bc:24:11:0a:30:01",
        mtu=1500,
        multicast=True,
        is_loopback=False,
        vlan_id=30,
        ipv4_addresses=["192.168.30.2/24"],
        ipv6_addresses=["fe80::be24:11ff:fe0a:3001/64"],
        is_usable_for_mdns=True,
    ),
]


class NetworkInterfaceService:
    """Discovers LXC network interfaces and IP/VLAN metadata."""

    def __init__(self, *, mock_system: bool = False) -> None:
        self.mock_system = mock_system

    async def _run_ip(self, args: list[str]) -> str:
        proc = await asyncio.create_subprocess_exec(
            "ip",
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5.0)
        return stdout.decode("utf-8", errors="replace")

    async def list_interfaces(self, *, include_loopback: bool = False) -> list[InterfaceInfo]:
        if self.mock_system:
            if include_loopback:
                return [MOCK_LOOPBACK_INTERFACE, *MOCK_INTERFACES]
            return list(MOCK_INTERFACES)

        try:
            addr_raw, link_raw = await asyncio.gather(
                self._run_ip(["-j", "addr"]),
                self._run_ip(["-j", "-d", "link"]),
            )
            interfaces = parse_ip_json(addr_raw, link_raw)
        except Exception:
            return []

        if include_loopback:
            return interfaces
        return [iface for iface in interfaces if not iface.is_loopback]
