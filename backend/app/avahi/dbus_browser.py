"""Live Avahi D-Bus service browser and persistent service inventory ingestion."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.database import utcnow
from app.db.models import MdnsEvent, MdnsService

logger = logging.getLogger(__name__)


async def ingest_service_event(
    db: AsyncSession,
    *,
    event_type: str,
    service_type: str,
    instance_name: str,
    interface: str,
    domain: str = "local",
    hostname: str | None = None,
    ipv4: str | None = None,
    ipv6: str | None = None,
    port: int | None = None,
    txt_records: dict[str, str] | list[str] | None = None,
    src_ip: str | None = None,
    event_bus: Any = None,
) -> MdnsService:
    """Upsert an mDNS service in mdns_services and record an mdns_events row."""
    now = utcnow()
    clean_type = service_type.rstrip(".")
    clean_domain = domain.rstrip(".") or "local"
    clean_host = hostname.rstrip(".") if hostname else None

    stmt = select(MdnsService).where(
        MdnsService.service_type == clean_type,
        MdnsService.instance_name == instance_name,
        MdnsService.domain == clean_domain,
        MdnsService.interface == interface,
    )
    svc = (await db.execute(stmt)).scalar_one_or_none()
    is_removal = event_type.upper() in {"REMOVED", "EXPIRED"}

    if svc is None:
        svc = MdnsService(
            service_type=clean_type,
            instance_name=instance_name,
            domain=clean_domain,
            hostname=clean_host,
            ipv4=ipv4,
            ipv6=ipv6,
            port=port,
            txt_json=txt_records if txt_records is not None else [],
            interface=interface,
            first_seen_at=now,
            last_seen_at=now,
            status="removed" if is_removal else "active",
            announce_count=1,
        )
        db.add(svc)
        resolved_event_type = event_type.upper() if event_type else "DISCOVERED"
    else:
        svc.last_seen_at = now
        if clean_host:
            svc.hostname = clean_host
        if ipv4:
            svc.ipv4 = ipv4
        if ipv6:
            svc.ipv6 = ipv6
        if port is not None:
            svc.port = port
        if txt_records is not None:
            svc.txt_json = txt_records
        svc.status = "removed" if is_removal else "active"
        svc.announce_count += 1
        resolved_event_type = (
            event_type.upper()
            if is_removal
            else ("UPDATED" if event_type == "DISCOVERED" else event_type.upper())
        )

    ev = MdnsEvent(
        timestamp=now,
        event_type=resolved_event_type,
        interface=interface,
        src_ip=src_ip or ipv4 or ipv6,
        service_type=clean_type,
        instance_name=instance_name,
        hostname=clean_host,
        details_json={
            "domain": clean_domain,
            "port": port,
            "ipv4": ipv4,
            "ipv6": ipv6,
        },
    )
    db.add(ev)
    await db.commit()
    await db.refresh(svc)

    if event_bus is not None:
        await event_bus.publish(
            {
                "kind": "mdns_event",
                "timestamp": now.isoformat(),
                "event_type": resolved_event_type,
                "interface": interface,
                "src_ip": ev.src_ip,
                "service_type": clean_type,
                "instance_name": instance_name,
                "hostname": clean_host,
                "port": port,
            }
        )
    return svc


class AvahiLiveBrowser:
    """Background D-Bus browser listening to org.freedesktop.Avahi when available."""

    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession],
        mock_system: bool = False,
        event_bus: Any = None,
    ) -> None:
        self.session_factory = session_factory
        self.mock_system = mock_system
        self.event_bus = event_bus
        self.connected = False
        self.status_message = "Not started"
        self._task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()

    async def start(self) -> None:
        if self.mock_system:
            self.connected = True
            self.status_message = "Mock discovery adapter active"
            return
        if not await asyncio.to_thread(os.path.exists, "/run/dbus/system_bus_socket"):
            self.connected = False
            self.status_message = (
                "System D-Bus socket unavailable; relying on mDNS packet listener"
            )
            return
        self._stop_event.clear()
        self._task = asyncio.create_task(self._run(), name="avahi-dbus-browser")

    async def stop(self) -> None:
        self._stop_event.set()
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
        self.connected = False

    async def _run(self) -> None:
        try:
            from dbus_fast import BusType
            from dbus_fast.aio import MessageBus

            bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
        except Exception as exc:
            self.connected = False
            self.status_message = f"D-Bus Avahi browser offline: {exc}"
            logger.warning("Avahi D-Bus browser unavailable: %s", exc)
            return

        try:
            introspection = await bus.introspect("org.freedesktop.Avahi", "/")
            server_obj = bus.get_proxy_object("org.freedesktop.Avahi", "/", introspection)
            server = server_obj.get_interface("org.freedesktop.Avahi.Server")
            type_browser_path = await server.call_service_type_browser_new(-1, -1, "local", 0)
            tb_intro = await bus.introspect("org.freedesktop.Avahi", type_browser_path)
            tb_obj = bus.get_proxy_object("org.freedesktop.Avahi", type_browser_path, tb_intro)
            tb = tb_obj.get_interface("org.freedesktop.Avahi.ServiceTypeBrowser")

            watched_types: set[str] = set()

            def _on_type_new(
                _iface: int, _proto: int, stype: str, domain: str, _flags: int
            ) -> None:
                if stype in watched_types:
                    return
                watched_types.add(stype)
                asyncio.create_task(self._watch_service_type(bus, server, stype, domain))

            tb.on_item_new(_on_type_new)
            self.connected = True
            self.status_message = "Connected to org.freedesktop.Avahi via D-Bus"
            await self._stop_event.wait()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.connected = False
            self.status_message = f"Avahi D-Bus browser stopped: {exc}"
            logger.warning("Avahi D-Bus browser error: %s", exc)
        finally:
            bus.disconnect()

    async def _watch_service_type(
        self, bus: Any, server: Any, service_type: str, domain: str
    ) -> None:
        try:
            sb_path = await server.call_service_browser_new(-1, -1, service_type, domain, 0)
            sb_intro = await bus.introspect("org.freedesktop.Avahi", sb_path)
            sb_obj = bus.get_proxy_object("org.freedesktop.Avahi", sb_path, sb_intro)
            sb = sb_obj.get_interface("org.freedesktop.Avahi.ServiceBrowser")

            def _on_item_new(
                iface: int, proto: int, name: str, stype: str, dom: str, _flags: int
            ) -> None:
                asyncio.create_task(
                    self._resolve_and_store(server, iface, proto, name, stype, dom)
                )

            def _on_item_remove(
                iface: int, _proto: int, name: str, stype: str, dom: str, _flags: int
            ) -> None:
                asyncio.create_task(self._record_removal(iface, name, stype, dom))

            sb.on_item_new(_on_item_new)
            sb.on_item_remove(_on_item_remove)
        except Exception as exc:
            logger.debug("Failed to attach browser for %s: %s", service_type, exc)

    async def _resolve_and_store(
        self,
        server: Any,
        iface: int,
        proto: int,
        name: str,
        stype: str,
        domain: str,
    ) -> None:
        try:
            resolved = await server.call_resolve_service(
                iface, proto, name, stype, domain, -1, 0
            )
            _i, r_proto, r_name, r_type, r_dom, host, _aprot, addr, port, txt_raw, _flags = resolved
            iface_name = await self._iface_name(server, iface)
            txt_list = [bytes(item).decode("utf-8", errors="replace") for item in txt_raw]
            ipv4 = addr if r_proto == 0 else None
            ipv6 = addr if r_proto == 1 else None
            async with self.session_factory() as db:
                await ingest_service_event(
                    db,
                    event_type="DISCOVERED",
                    service_type=r_type,
                    instance_name=r_name,
                    interface=iface_name,
                    domain=r_dom,
                    hostname=host,
                    ipv4=ipv4,
                    ipv6=ipv6,
                    port=int(port),
                    txt_records=txt_list,
                    event_bus=self.event_bus,
                )
        except Exception as exc:
            logger.debug("Avahi resolve failed for %s (%s): %s", name, stype, exc)

    async def _record_removal(
        self, iface: int, name: str, stype: str, domain: str
    ) -> None:
        try:
            async with self.session_factory() as db:
                await ingest_service_event(
                    db,
                    event_type="REMOVED",
                    service_type=stype,
                    instance_name=name,
                    interface=f"if{iface}",
                    domain=domain,
                    event_bus=self.event_bus,
                )
        except Exception as exc:
            logger.debug("Avahi removal record failed for %s: %s", name, exc)

    async def _iface_name(self, server: Any, iface_index: int) -> str:
        try:
            return str(await server.call_get_network_interface_name_by_index(iface_index))
        except Exception:
            return f"if{iface_index}"
