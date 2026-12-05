"""Avahi management, config editor, interfaces, live services, mDNS history, and static files."""

from __future__ import annotations

import csv
import io
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.schemas import (
    AvahiConfigUpdateRequest,
    StaticHostsUpdateRequest,
    StaticServiceUpsertRequest,
)
from app.auth.dependencies import (
    AuthContext,
    get_db,
    record_audit_log,
    require_admin,
    require_user,
)
from app.auth.sessions import get_client_ip
from app.avahi.config_manager import AvahiConfigError, AvahiConfigManager
from app.avahi.dbus_browser import AvahiLiveBrowser
from app.avahi.network import NetworkInterfaceService
from app.avahi.services_manager import (
    STATIC_SERVICE_PRESETS,
    AvahiStaticManager,
    StaticAvahiError,
)
from app.avahi.systemd_control import ALLOWED_ACTIONS, SystemdAvahiController, SystemdControlError
from app.db.models import InterfaceRepeater, MdnsEvent, MdnsService
from app.mdns_filter.reflector import MdnsPolicyReflector, collect_repeater_interfaces

router = APIRouter(tags=["mdns"])


@router.get("/mdns/status")
async def get_mdns_status(
    request: Request,
    _ctx: AuthContext = Depends(require_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    systemd: SystemdAvahiController = request.app.state.systemd_controller
    browser: AvahiLiveBrowser = request.app.state.avahi_browser
    reflector: MdnsPolicyReflector = request.app.state.reflector

    svc = await systemd.get_status()
    filter_mode, default_policy = await reflector.get_policy_settings(db)
    enabled_repeaters = (
        (
            await db.execute(
                select(InterfaceRepeater)
                .where(InterfaceRepeater.enabled.is_(True))
                .order_by(InterfaceRepeater.id.asc())
            )
        )
        .scalars()
        .all()
    )
    repeater_ifaces = collect_repeater_interfaces(list(enabled_repeaters))
    return {
        "daemon": {
            "active": svc.active,
            "active_state": svc.active_state,
            "sub_state": svc.sub_state,
            "main_pid": svc.main_pid,
            "started_at": svc.started_at,
            "uptime_seconds": svc.uptime_seconds,
            "mock_mode": svc.mock_mode,
        },
        "dbus_browser": {
            "connected": browser.connected,
            "status": browser.status_message,
        },
        "reflector": {
            "filter_mode": filter_mode,
            "default_policy": default_policy,
            "running": reflector.running,
            "status": reflector.socket_status,
            "active_repeaters_count": len(enabled_repeaters),
            "repeater_interfaces": repeater_ifaces,
            "bound_v4_interfaces": reflector.bound_v4_interfaces,
            "bound_v6_interfaces": reflector.bound_v6_interfaces,
        },
    }


@router.post("/mdns/service/{action}")
async def control_avahi_service(
    action: str,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    if action not in ALLOWED_ACTIONS:
        raise HTTPException(status_code=400, detail=f"Unsupported action: {action}")
    systemd: SystemdAvahiController = request.app.state.systemd_controller
    try:
        res = await systemd.control(action)
    except SystemdControlError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    await record_audit_log(
        db,
        event_type=f"avahi_service_{action}",
        target="avahi-daemon",
        actor=ctx.user,
        ip_address=get_client_ip(request, request.app.state.settings),
        details={"ok": res.ok, "stderr": res.stderr},
    )
    if not res.ok:
        raise HTTPException(
            status_code=500, detail=res.stderr or f"avahi-daemon {action} failed."
        )
    return {"ok": res.ok, "action": res.action, "stdout": res.stdout}


@router.get("/mdns/logs")
async def get_avahi_logs(
    request: Request,
    lines: int = Query(default=100, ge=1, le=500),
    _ctx: AuthContext = Depends(require_user),
) -> dict[str, Any]:
    systemd: SystemdAvahiController = request.app.state.systemd_controller
    return {"lines": await systemd.get_logs(lines)}


@router.get("/mdns/interfaces")
async def list_interfaces(
    request: Request,
    include_loopback: bool = False,
    _ctx: AuthContext = Depends(require_user),
) -> list[dict[str, Any]]:
    net_svc: NetworkInterfaceService = request.app.state.network_service
    ifaces = await net_svc.list_interfaces(include_loopback=include_loopback)
    return [i.to_dict() for i in ifaces]


@router.get("/mdns/config")
async def get_avahi_config(
    request: Request,
    _ctx: AuthContext = Depends(require_user),
) -> dict[str, Any]:
    cfg_mgr: AvahiConfigManager = request.app.state.avahi_config_mgr
    return {
        "sections": cfg_mgr.read_structured(),
        "raw": cfg_mgr.read_raw(),
        "path": str(cfg_mgr.conf_path),
    }


@router.post("/mdns/config/diff")
async def diff_avahi_config(
    payload: AvahiConfigUpdateRequest,
    request: Request,
    _ctx: AuthContext = Depends(require_admin),
) -> dict[str, Any]:
    cfg_mgr: AvahiConfigManager = request.app.state.avahi_config_mgr
    try:
        raw, diff = cfg_mgr.preview_diff(payload.sections)
    except AvahiConfigError as exc:
        raise HTTPException(status_code=422, detail=exc.message) from exc
    return {"raw": raw, "diff": diff}


@router.put("/mdns/config")
async def update_avahi_config(
    payload: AvahiConfigUpdateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    cfg_mgr: AvahiConfigManager = request.app.state.avahi_config_mgr
    try:
        res = await cfg_mgr.apply_sections(
            payload.sections, reload_service=payload.reload_service
        )
    except AvahiConfigError as exc:
        await record_audit_log(
            db,
            event_type="avahi_config_failed",
            target=str(cfg_mgr.conf_path),
            actor=ctx.user,
            ip_address=get_client_ip(request, request.app.state.settings),
            details={"message": exc.message, "rolled_back": exc.rolled_back},
        )
        raise HTTPException(
            status_code=422 if not exc.rolled_back else 500, detail=exc.message
        ) from exc

    await record_audit_log(
        db,
        event_type="avahi_config_updated",
        target=str(cfg_mgr.conf_path),
        actor=ctx.user,
        ip_address=get_client_ip(request, request.app.state.settings),
        details={"backup_id": res["backup_id"]},
    )
    return res


@router.get("/mdns/config/backups")
async def list_config_backups(
    request: Request,
    _ctx: AuthContext = Depends(require_user),
) -> list[dict[str, Any]]:
    cfg_mgr: AvahiConfigManager = request.app.state.avahi_config_mgr
    return cfg_mgr.list_backups()


@router.post("/mdns/config/rollback/{backup_id}")
async def rollback_avahi_config(
    backup_id: str,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    cfg_mgr: AvahiConfigManager = request.app.state.avahi_config_mgr
    try:
        res = await cfg_mgr.rollback(backup_id)
    except AvahiConfigError as exc:
        raise HTTPException(status_code=400, detail=exc.message) from exc
    await record_audit_log(
        db,
        event_type="avahi_config_rollback",
        target=backup_id,
        actor=ctx.user,
        ip_address=get_client_ip(request, request.app.state.settings),
    )
    return res


@router.get("/mdns/services/live")
async def list_live_services(
    status_filter: str = Query(default="active", alias="status"),
    interface: str | None = None,
    service_type: str | None = None,
    q: str | None = None,
    limit: int = Query(default=200, ge=1, le=1000),
    _ctx: AuthContext = Depends(require_user),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    stmt = select(MdnsService)
    if status_filter and status_filter != "all":
        stmt = stmt.where(MdnsService.status == status_filter)
    if interface:
        stmt = stmt.where(MdnsService.interface == interface)
    if service_type:
        stmt = stmt.where(MdnsService.service_type == service_type)
    if q:
        like_q = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                MdnsService.instance_name.ilike(like_q),
                MdnsService.service_type.ilike(like_q),
                MdnsService.hostname.ilike(like_q),
                MdnsService.ipv4.ilike(like_q),
                MdnsService.ipv6.ilike(like_q),
            )
        )
    stmt = stmt.order_by(MdnsService.last_seen_at.desc()).limit(limit)
    rows = (await db.execute(stmt)).scalars().all()
    return [
        {
            "id": r.id,
            "service_type": r.service_type,
            "instance_name": r.instance_name,
            "domain": r.domain,
            "hostname": r.hostname,
            "ipv4": r.ipv4,
            "ipv6": r.ipv6,
            "port": r.port,
            "txt_records": r.txt_json,
            "interface": r.interface,
            "first_seen_at": r.first_seen_at.isoformat(),
            "last_seen_at": r.last_seen_at.isoformat(),
            "status": r.status,
            "announce_count": r.announce_count,
        }
        for r in rows
    ]


@router.get("/mdns/history")
async def list_mdns_history(
    event_type: str | None = None,
    interface: str | None = None,
    service_type: str | None = None,
    q: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    export_format: str = Query(default="json", alias="format"),
    _ctx: AuthContext = Depends(require_user),
    db: AsyncSession = Depends(get_db),
) -> Any:
    stmt = select(MdnsEvent)
    count_stmt = select(func.count(MdnsEvent.id))

    filters = []
    if event_type and event_type.lower() != "all":
        filters.append(MdnsEvent.event_type == event_type.upper())
    if interface:
        filters.append(MdnsEvent.interface == interface)
    if service_type:
        filters.append(MdnsEvent.service_type == service_type)
    if since:
        filters.append(MdnsEvent.timestamp >= since)
    if until:
        filters.append(MdnsEvent.timestamp <= until)
    if q:
        like_q = f"%{q.strip()}%"
        filters.append(
            or_(
                MdnsEvent.instance_name.ilike(like_q),
                MdnsEvent.service_type.ilike(like_q),
                MdnsEvent.hostname.ilike(like_q),
                MdnsEvent.src_ip.ilike(like_q),
            )
        )

    for flt in filters:
        stmt = stmt.where(flt)
        count_stmt = count_stmt.where(flt)

    total = (await db.execute(count_stmt)).scalar_one()
    ordered_stmt = stmt.order_by(MdnsEvent.timestamp.desc(), MdnsEvent.id.desc())
    rows = (await db.execute(ordered_stmt.offset(offset).limit(limit))).scalars().all()

    items = [
        {
            "id": r.id,
            "timestamp": r.timestamp.isoformat(),
            "event_type": r.event_type,
            "interface": r.interface,
            "src_ip": r.src_ip,
            "service_type": r.service_type,
            "instance_name": r.instance_name,
            "hostname": r.hostname,
            "details": r.details_json,
        }
        for r in rows
    ]

    if export_format == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "id",
                "timestamp",
                "event_type",
                "interface",
                "src_ip",
                "service_type",
                "instance_name",
                "hostname",
            ]
        )
        for item in items:
            writer.writerow(
                [
                    item["id"],
                    item["timestamp"],
                    item["event_type"],
                    item["interface"],
                    item["src_ip"] or "",
                    item["service_type"] or "",
                    item["instance_name"] or "",
                    item["hostname"] or "",
                ]
            )
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="mdns-history.csv"'},
        )

    return {"total": total, "limit": limit, "offset": offset, "items": items}


@router.get("/mdns/static-services/presets")
async def get_static_service_presets(
    _ctx: AuthContext = Depends(require_user),
) -> list[dict[str, Any]]:
    return STATIC_SERVICE_PRESETS


@router.get("/mdns/static-services")
async def list_static_services(
    request: Request,
    _ctx: AuthContext = Depends(require_user),
) -> list[dict[str, Any]]:
    mgr: AvahiStaticManager = request.app.state.avahi_static_mgr
    return mgr.list_services()


@router.post("/mdns/static-services", status_code=201)
async def create_static_service(
    payload: StaticServiceUpsertRequest,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    mgr: AvahiStaticManager = request.app.state.avahi_static_mgr
    try:
        item = mgr.save_service(
            slug=payload.slug,
            enabled=payload.enabled,
            raw_xml=payload.raw_xml,
            name=payload.name,
            services=payload.services,
            replace_wildcards=payload.replace_wildcards,
        )
    except StaticAvahiError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    await record_audit_log(
        db,
        event_type="static_service_saved",
        target=item["filename"],
        actor=ctx.user,
        ip_address=get_client_ip(request, request.app.state.settings),
    )
    return item


@router.put("/mdns/static-services/{slug}")
async def update_static_service(
    slug: str,
    payload: StaticServiceUpsertRequest,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    mgr: AvahiStaticManager = request.app.state.avahi_static_mgr
    try:
        item = mgr.save_service(
            slug=slug,
            enabled=payload.enabled,
            raw_xml=payload.raw_xml,
            name=payload.name,
            services=payload.services,
            replace_wildcards=payload.replace_wildcards,
        )
    except StaticAvahiError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    await record_audit_log(
        db,
        event_type="static_service_updated",
        target=item["filename"],
        actor=ctx.user,
        ip_address=get_client_ip(request, request.app.state.settings),
    )
    return item


@router.delete("/mdns/static-services/{slug}")
async def delete_static_service(
    slug: str,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict[str, bool]:
    mgr: AvahiStaticManager = request.app.state.avahi_static_mgr
    try:
        deleted = mgr.delete_service(slug)
    except StaticAvahiError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if not deleted:
        raise HTTPException(status_code=404, detail="Static service not found.")
    await record_audit_log(
        db,
        event_type="static_service_deleted",
        target=slug,
        actor=ctx.user,
        ip_address=get_client_ip(request, request.app.state.settings),
    )
    return {"ok": True}


@router.get("/mdns/static-hosts")
async def list_static_hosts(
    request: Request,
    _ctx: AuthContext = Depends(require_user),
) -> list[dict[str, str]]:
    mgr: AvahiStaticManager = request.app.state.avahi_static_mgr
    return mgr.list_hosts()


@router.put("/mdns/static-hosts")
async def replace_static_hosts(
    payload: StaticHostsUpdateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, str]]:
    mgr: AvahiStaticManager = request.app.state.avahi_static_mgr
    try:
        hosts = mgr.save_hosts([h.model_dump() for h in payload.hosts])
    except StaticAvahiError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    await record_audit_log(
        db,
        event_type="static_hosts_updated",
        target=str(mgr.hosts_path),
        actor=ctx.user,
        ip_address=get_client_ip(request, request.app.state.settings),
        details={"count": len(hosts)},
    )
    return hosts
