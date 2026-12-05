"""Dashboard summary, time series, breakdowns, and SSE stream endpoints."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import AuthContext, get_db, require_user
from app.avahi.network import NetworkInterfaceService
from app.avahi.systemd_control import SystemdAvahiController
from app.config import Settings
from app.db.database import utcnow
from app.db.models import InterfaceRepeater, MdnsMetricsRollup, MdnsService, RuleHistory
from app.db.retention import get_db_stats
from app.mdns_filter.event_bus import EventBus
from app.mdns_filter.reflector import MdnsPolicyReflector, collect_repeater_interfaces

router = APIRouter(tags=["dashboard"])

_RANGE_WINDOWS: dict[str, tuple[timedelta, str]] = {
    "1h": (timedelta(hours=1), "1m"),
    "6h": (timedelta(hours=6), "1m"),
    "24h": (timedelta(hours=24), "1h"),
    "7d": (timedelta(days=7), "1h"),
    "30d": (timedelta(days=30), "1h"),
}


def _resolve_window(range_str: str) -> tuple[timedelta, str]:
    return _RANGE_WINDOWS.get(range_str, _RANGE_WINDOWS["24h"])


@router.get("/dashboard/summary")
async def dashboard_summary(
    request: Request,
    range_str: str = Query(default="24h", alias="range"),
    _ctx: AuthContext = Depends(require_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    delta, granularity = _resolve_window(range_str)
    since = utcnow() - delta

    systemd: SystemdAvahiController = request.app.state.systemd_controller
    net_svc: NetworkInterfaceService = request.app.state.network_service
    reflector: MdnsPolicyReflector = request.app.state.reflector
    settings: Settings = request.app.state.settings

    avahi_status = await systemd.get_status()
    interfaces = await net_svc.list_interfaces()
    usable_ifaces = [i for i in interfaces if i.is_usable_for_mdns]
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

    active_services = (
        await db.execute(select(func.count(MdnsService.id)).where(MdnsService.status == "active"))
    ).scalar_one()
    total_services = (await db.execute(select(func.count(MdnsService.id)))).scalar_one()

    agg_row = (
        await db.execute(
            select(
                func.coalesce(func.sum(MdnsMetricsRollup.queries_count), 0),
                func.coalesce(func.sum(MdnsMetricsRollup.responses_count), 0),
                func.coalesce(func.sum(MdnsMetricsRollup.allowed_count), 0),
                func.coalesce(func.sum(MdnsMetricsRollup.blocked_count), 0),
                func.coalesce(func.sum(MdnsMetricsRollup.logged_count), 0),
            ).where(
                MdnsMetricsRollup.granularity == granularity,
                MdnsMetricsRollup.bucket_start >= since,
            )
        )
    ).one()
    queries, responses, allowed, blocked, logged = (int(x or 0) for x in agg_row)
    evaluated_total = allowed + blocked
    block_rate = round((blocked / evaluated_total) * 100.0, 2) if evaluated_total > 0 else 0.0
    db_stats = await get_db_stats(db, settings.resolved_db_path)

    return {
        "range": range_str if range_str in _RANGE_WINDOWS else "24h",
        "avahi": {
            "active": avahi_status.active,
            "active_state": avahi_status.active_state,
            "sub_state": avahi_status.sub_state,
            "uptime_seconds": avahi_status.uptime_seconds,
            "mock_mode": avahi_status.mock_mode,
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
        "interfaces_total": len(interfaces),
        "interfaces_usable": len(usable_ifaces),
        "active_services_count": active_services,
        "total_services_count": total_services,
        "queries_count": queries,
        "responses_count": responses,
        "allowed_count": allowed,
        "blocked_count": blocked,
        "logged_count": logged,
        "block_rate_pct": block_rate,
        "db_size_bytes": db_stats["db_size_bytes"],
    }


@router.get("/dashboard/timeseries")
async def dashboard_timeseries(
    range_str: str = Query(default="24h", alias="range"),
    _ctx: AuthContext = Depends(require_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    delta, granularity = _resolve_window(range_str)
    since = utcnow() - delta

    rows = (
        await db.execute(
            select(
                MdnsMetricsRollup.bucket_start,
                func.sum(MdnsMetricsRollup.queries_count).label("queries"),
                func.sum(MdnsMetricsRollup.responses_count).label("responses"),
                func.sum(MdnsMetricsRollup.allowed_count).label("allowed"),
                func.sum(MdnsMetricsRollup.blocked_count).label("blocked"),
                func.sum(MdnsMetricsRollup.logged_count).label("logged"),
            )
            .where(
                MdnsMetricsRollup.granularity == granularity,
                MdnsMetricsRollup.bucket_start >= since,
            )
            .group_by(MdnsMetricsRollup.bucket_start)
            .order_by(MdnsMetricsRollup.bucket_start.asc())
        )
    ).all()

    return {
        "range": range_str if range_str in _RANGE_WINDOWS else "24h",
        "granularity": granularity,
        "points": [
            {
                "bucket": r.bucket_start.isoformat()
                if hasattr(r.bucket_start, "isoformat")
                else str(r.bucket_start),
                "queries": int(r.queries or 0),
                "responses": int(r.responses or 0),
                "allowed": int(r.allowed or 0),
                "blocked": int(r.blocked or 0),
                "logged": int(r.logged or 0),
            }
            for r in rows
        ],
    }


@router.get("/dashboard/breakdowns")
async def dashboard_breakdowns(
    range_str: str = Query(default="24h", alias="range"),
    _ctx: AuthContext = Depends(require_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    delta, granularity = _resolve_window(range_str)
    since = utcnow() - delta

    svc_rows = (
        await db.execute(
            select(
                MdnsMetricsRollup.service_type,
                func.sum(
                    MdnsMetricsRollup.queries_count + MdnsMetricsRollup.responses_count
                ).label("total"),
                func.sum(MdnsMetricsRollup.allowed_count).label("allowed"),
                func.sum(MdnsMetricsRollup.blocked_count).label("blocked"),
            )
            .where(
                MdnsMetricsRollup.granularity == granularity,
                MdnsMetricsRollup.bucket_start >= since,
                MdnsMetricsRollup.service_type != "*",
            )
            .group_by(MdnsMetricsRollup.service_type)
            .order_by(
                func.sum(
                    MdnsMetricsRollup.queries_count + MdnsMetricsRollup.responses_count
                ).desc()
            )
            .limit(10)
        )
    ).all()

    iface_rows = (
        await db.execute(
            select(
                MdnsMetricsRollup.interface,
                func.sum(MdnsMetricsRollup.queries_count).label("queries"),
                func.sum(MdnsMetricsRollup.responses_count).label("responses"),
                func.sum(MdnsMetricsRollup.allowed_count).label("allowed"),
                func.sum(MdnsMetricsRollup.blocked_count).label("blocked"),
            )
            .where(
                MdnsMetricsRollup.granularity == granularity,
                MdnsMetricsRollup.bucket_start >= since,
            )
            .group_by(MdnsMetricsRollup.interface)
            .order_by(
                func.sum(
                    MdnsMetricsRollup.allowed_count + MdnsMetricsRollup.blocked_count
                ).desc()
            )
        )
    ).all()

    blocked_src_rows = (
        await db.execute(
            select(
                RuleHistory.src_ip,
                RuleHistory.src_interface,
                func.sum(RuleHistory.repeat_count).label("hits"),
            )
            .where(RuleHistory.action == "blocked", RuleHistory.timestamp >= since)
            .group_by(RuleHistory.src_ip, RuleHistory.src_interface)
            .order_by(func.sum(RuleHistory.repeat_count).desc())
            .limit(10)
        )
    ).all()

    blocked_rule_rows = (
        await db.execute(
            select(
                RuleHistory.rule_name_snapshot,
                func.sum(
                    case((RuleHistory.action == "blocked", RuleHistory.repeat_count), else_=0)
                ).label("blocked"),
                func.sum(
                    case((RuleHistory.action == "allowed", RuleHistory.repeat_count), else_=0)
                ).label("allowed"),
            )
            .where(RuleHistory.timestamp >= since)
            .group_by(RuleHistory.rule_name_snapshot)
            .order_by(func.sum(RuleHistory.repeat_count).desc())
            .limit(10)
        )
    ).all()

    return {
        "top_services": [
            {
                "service_type": r.service_type,
                "total": int(r.total or 0),
                "allowed": int(r.allowed or 0),
                "blocked": int(r.blocked or 0),
            }
            for r in svc_rows
        ],
        "by_interface": [
            {
                "interface": r.interface,
                "queries": int(r.queries or 0),
                "responses": int(r.responses or 0),
                "allowed": int(r.allowed or 0),
                "blocked": int(r.blocked or 0),
            }
            for r in iface_rows
        ],
        "top_blocked_sources": [
            {
                "src_ip": r.src_ip,
                "src_interface": r.src_interface,
                "hits": int(r.hits or 0),
            }
            for r in blocked_src_rows
        ],
        "top_rules": [
            {
                "rule_name": r.rule_name_snapshot,
                "blocked": int(r.blocked or 0),
                "allowed": int(r.allowed or 0),
            }
            for r in blocked_rule_rows
        ],
    }


@router.get("/stream")
async def live_stream(
    request: Request,
    _ctx: AuthContext = Depends(require_user),
) -> StreamingResponse:
    event_bus: EventBus = request.app.state.event_bus
    return StreamingResponse(
        event_bus.subscribe(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )
