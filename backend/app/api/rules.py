"""Filter rules CRUD, priority reordering, rule simulator, mode settings, and rule history."""

from __future__ import annotations

import csv
import io
import ipaddress
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.schemas import (
    FilterSettingsUpdateRequest,
    RuleCreateRequest,
    RuleOut,
    RuleReorderRequest,
    RuleSimulateRequest,
    RuleUpdateRequest,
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
from app.db.models import AppSetting, FilterRule, RuleHistory
from app.mdns_filter.engine import (
    RULE_PRESETS,
    EvaluationContext,
    RuleEngine,
    RuleSpec,
    compile_native_avahi_reflect_filters,
)
from app.mdns_filter.reflector import MdnsPolicyReflector

router = APIRouter(tags=["rules"])


def _rule_to_out(rule: FilterRule) -> RuleOut:
    return RuleOut(
        id=rule.id,
        name=rule.name,
        description=rule.description,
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
        ip_version=rule.ip_version,
        log_matches=rule.log_matches,
        hit_count=rule.hit_count,
        last_hit_at=rule.last_hit_at,
        created_at=rule.created_at,
        updated_at=rule.updated_at,
    )


def _validate_cidrs(cidrs: list[str]) -> list[str]:
    cleaned: list[str] = []
    for item in cidrs:
        stripped = item.strip()
        if not stripped:
            continue
        try:
            net = ipaddress.ip_network(stripped, strict=False)
        except ValueError as exc:
            raise HTTPException(
                status_code=422, detail=f"Invalid CIDR '{stripped}': {exc}"
            ) from exc
        cleaned.append(str(net))
    return cleaned


async def _sync_native_filters_if_needed(request: Request, db: AsyncSession) -> list[str]:
    reflector: MdnsPolicyReflector = request.app.state.reflector
    cfg_mgr: AvahiConfigManager = request.app.state.avahi_config_mgr
    mode, _ = await reflector.get_policy_settings(db)
    if mode != "native_avahi":
        return []
    stmt = select(FilterRule).order_by(FilterRule.priority.asc(), FilterRule.id.asc())
    rules = (await db.execute(stmt)).scalars().all()
    compiled = compile_native_avahi_reflect_filters([RuleSpec.from_orm(r) for r in rules])
    try:
        await cfg_mgr.set_reflector_directives(
            enable_reflector=True,
            reflect_filters=compiled["reflect_filters"],
        )
    except AvahiConfigError as exc:
        raise HTTPException(status_code=500, detail=exc.message) from exc
    return list(compiled["warnings"])


@router.get("/rules/presets")
async def get_rule_presets(_ctx: AuthContext = Depends(require_user)) -> list[dict[str, Any]]:
    return RULE_PRESETS


@router.get("/rules/settings")
async def get_filter_settings(
    request: Request,
    _ctx: AuthContext = Depends(require_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    reflector: MdnsPolicyReflector = request.app.state.reflector
    filter_mode, default_policy = await reflector.get_policy_settings(db)
    stmt = select(FilterRule).order_by(FilterRule.priority.asc(), FilterRule.id.asc())
    rules = (await db.execute(stmt)).scalars().all()
    compiled = compile_native_avahi_reflect_filters([RuleSpec.from_orm(r) for r in rules])
    return {
        "filter_mode": filter_mode,
        "default_policy": default_policy,
        "native_reflect_filters": compiled["reflect_filters"],
        "native_warnings": compiled["warnings"],
    }


@router.put("/rules/settings")
async def update_filter_settings(
    payload: FilterSettingsUpdateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    for key, val in (
        ("filter_mode", payload.filter_mode),
        ("default_policy", payload.default_policy),
    ):
        existing = (
            await db.execute(select(AppSetting).where(AppSetting.key == key))
        ).scalar_one_or_none()
        if existing is None:
            db.add(AppSetting(key=key, value_json=val))
        else:
            existing.value_json = val
    await db.commit()

    reflector: MdnsPolicyReflector = request.app.state.reflector
    cfg_mgr: AvahiConfigManager = request.app.state.avahi_config_mgr
    stmt = select(FilterRule).order_by(FilterRule.priority.asc(), FilterRule.id.asc())
    rules = (await db.execute(stmt)).scalars().all()
    compiled = compile_native_avahi_reflect_filters([RuleSpec.from_orm(r) for r in rules])

    if payload.sync_avahi_config:
        try:
            if payload.filter_mode == "policy_reflector":
                await cfg_mgr.set_reflector_directives(enable_reflector=False)
            else:
                await cfg_mgr.set_reflector_directives(
                    enable_reflector=True,
                    reflect_filters=compiled["reflect_filters"],
                )
        except AvahiConfigError as exc:
            raise HTTPException(status_code=500, detail=exc.message) from exc

    await reflector.start()
    await record_audit_log(
        db,
        event_type="filter_settings_updated",
        target="app_settings",
        actor=ctx.user,
        ip_address=get_client_ip(request, request.app.state.settings),
        details={
            "filter_mode": payload.filter_mode,
            "default_policy": payload.default_policy,
        },
    )
    return {
        "filter_mode": payload.filter_mode,
        "default_policy": payload.default_policy,
        "native_reflect_filters": compiled["reflect_filters"],
        "native_warnings": compiled["warnings"],
        "reflector_status": reflector.socket_status,
    }


@router.post("/rules/reorder", response_model=list[RuleOut])
async def reorder_rules(
    payload: RuleReorderRequest,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> list[RuleOut]:
    rules = (await db.execute(select(FilterRule))).scalars().all()
    by_id = {r.id: r for r in rules}
    priority = 10
    for rid in payload.rule_ids:
        if rid in by_id:
            by_id[rid].priority = priority
            priority += 10
    for rule in sorted(rules, key=lambda r: (r.priority, r.id)):
        if rule.id not in payload.rule_ids:
            rule.priority = priority
            priority += 10
    await db.commit()
    await _sync_native_filters_if_needed(request, db)
    await record_audit_log(
        db,
        event_type="rules_reordered",
        target="filter_rules",
        actor=ctx.user,
        ip_address=get_client_ip(request, request.app.state.settings),
        details={"order": payload.rule_ids},
    )
    ordered_stmt = select(FilterRule).order_by(
        FilterRule.priority.asc(), FilterRule.id.asc()
    )
    ordered = (await db.execute(ordered_stmt)).scalars().all()
    return [_rule_to_out(r) for r in ordered]


@router.post("/rules/simulate")
async def simulate_rule_evaluation(
    payload: RuleSimulateRequest,
    request: Request,
    _ctx: AuthContext = Depends(require_user),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    reflector: MdnsPolicyReflector = request.app.state.reflector
    filter_mode, default_policy = await reflector.get_policy_settings(db)
    rules_stmt = select(FilterRule).order_by(
        FilterRule.priority.asc(), FilterRule.id.asc()
    )
    orm_rules = (await db.execute(rules_stmt)).scalars().all()
    specs = [RuleSpec.from_orm(r) for r in orm_rules]

    ctx = EvaluationContext(
        src_interface=payload.src_interface.strip(),
        dst_interface=payload.dst_interface.strip(),
        src_ip=payload.src_ip.strip(),
        service_type=payload.service_type.strip() if payload.service_type else None,
        instance_name=payload.instance_name.strip() if payload.instance_name else None,
        hostname=payload.hostname.strip() if payload.hostname else None,
        record_type=payload.record_type.strip().upper(),
    )
    result = RuleEngine.evaluate(specs, default_policy=default_policy, ctx=ctx)
    return {
        "filter_mode": filter_mode,
        "default_policy": default_policy,
        "final_action": result.final_action,
        "matched_rule_id": result.matched_rule.id if result.matched_rule else None,
        "matched_rule_name": (
            result.matched_rule.name
            if result.matched_rule
            else f"Default Policy ({default_policy.upper()})"
        ),
        "matched_default_policy": result.matched_default_policy,
        "logged_rules": [{"id": r.id, "name": r.name} for r in result.logged_rules],
        "trace": [step.to_dict() for step in result.trace],
    }


@router.get("/rules", response_model=list[RuleOut])
async def list_rules(
    _ctx: AuthContext = Depends(require_user),
    db: AsyncSession = Depends(get_db),
) -> list[RuleOut]:
    stmt = select(FilterRule).order_by(FilterRule.priority.asc(), FilterRule.id.asc())
    rules = (await db.execute(stmt)).scalars().all()
    return [_rule_to_out(r) for r in rules]


@router.post("/rules", response_model=RuleOut, status_code=201)
async def create_rule(
    payload: RuleCreateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> RuleOut:
    cidrs = _validate_cidrs(payload.source_cidrs)
    rule = FilterRule(
        name=payload.name.strip(),
        description=payload.description.strip(),
        enabled=payload.enabled,
        priority=payload.priority,
        action=payload.action,
        source_interfaces_json=[s.strip() for s in payload.source_interfaces if s.strip()],
        target_interfaces_json=[s.strip() for s in payload.target_interfaces if s.strip()],
        source_cidrs_json=cidrs,
        service_types_json=[s.strip() for s in payload.service_types if s.strip()],
        instance_pattern=payload.instance_pattern.strip() if payload.instance_pattern else None,
        hostname_pattern=payload.hostname_pattern.strip() if payload.hostname_pattern else None,
        record_types_json=[s.strip().upper() for s in payload.record_types if s.strip()],
        ip_version=payload.ip_version,
        log_matches=payload.log_matches,
    )
    db.add(rule)
    await db.commit()
    await db.refresh(rule)
    await _sync_native_filters_if_needed(request, db)
    await record_audit_log(
        db,
        event_type="rule_created",
        target=rule.name,
        actor=ctx.user,
        ip_address=get_client_ip(request, request.app.state.settings),
        details={"id": rule.id, "action": rule.action, "priority": rule.priority},
    )
    return _rule_to_out(rule)


@router.put("/rules/{rule_id}", response_model=RuleOut)
async def update_rule(
    rule_id: int,
    payload: RuleUpdateRequest,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> RuleOut:
    rule = (
        await db.execute(select(FilterRule).where(FilterRule.id == rule_id))
    ).scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found.")

    rule.name = payload.name.strip()
    rule.description = payload.description.strip()
    rule.enabled = payload.enabled
    rule.priority = payload.priority
    rule.action = payload.action
    rule.source_interfaces_json = [s.strip() for s in payload.source_interfaces if s.strip()]
    rule.target_interfaces_json = [s.strip() for s in payload.target_interfaces if s.strip()]
    rule.source_cidrs_json = _validate_cidrs(payload.source_cidrs)
    rule.service_types_json = [s.strip() for s in payload.service_types if s.strip()]
    rule.instance_pattern = payload.instance_pattern.strip() if payload.instance_pattern else None
    rule.hostname_pattern = payload.hostname_pattern.strip() if payload.hostname_pattern else None
    rule.record_types_json = [s.strip().upper() for s in payload.record_types if s.strip()]
    rule.ip_version = payload.ip_version
    rule.log_matches = payload.log_matches

    await db.commit()
    await db.refresh(rule)
    await _sync_native_filters_if_needed(request, db)
    await record_audit_log(
        db,
        event_type="rule_updated",
        target=rule.name,
        actor=ctx.user,
        ip_address=get_client_ip(request, request.app.state.settings),
        details={"id": rule.id, "action": rule.action, "enabled": rule.enabled},
    )
    return _rule_to_out(rule)


@router.delete("/rules/{rule_id}")
async def delete_rule(
    rule_id: int,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict[str, bool]:
    rule = (
        await db.execute(select(FilterRule).where(FilterRule.id == rule_id))
    ).scalar_one_or_none()
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found.")
    name = rule.name
    await db.delete(rule)
    await db.commit()
    await _sync_native_filters_if_needed(request, db)
    await record_audit_log(
        db,
        event_type="rule_deleted",
        target=name,
        actor=ctx.user,
        ip_address=get_client_ip(request, request.app.state.settings),
        details={"id": rule_id},
    )
    return {"ok": True}


@router.get("/rule-history")
async def list_rule_history(
    action: str = Query(default="all"),
    rule_id: int | None = None,
    src_interface: str | None = None,
    dst_interface: str | None = None,
    src_ip: str | None = None,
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
    stmt = select(RuleHistory)
    count_stmt = select(func.count(RuleHistory.id))
    filters = []

    if action and action.lower() != "all":
        filters.append(RuleHistory.action == action.lower())
    if rule_id is not None:
        filters.append(RuleHistory.rule_id == rule_id)
    if src_interface:
        filters.append(RuleHistory.src_interface == src_interface)
    if src_ip:
        filters.append(RuleHistory.src_ip == src_ip)
    if service_type:
        filters.append(RuleHistory.service_type == service_type)
    if since:
        filters.append(RuleHistory.timestamp >= since)
    if until:
        filters.append(RuleHistory.timestamp <= until)
    if q:
        like_q = f"%{q.strip()}%"
        filters.append(
            or_(
                RuleHistory.rule_name_snapshot.ilike(like_q),
                RuleHistory.record_name.ilike(like_q),
                RuleHistory.service_type.ilike(like_q),
                RuleHistory.src_ip.ilike(like_q),
            )
        )

    for flt in filters:
        stmt = stmt.where(flt)
        count_stmt = count_stmt.where(flt)

    # Fetch ordered rows; filter dst_interface cleanly in Python if specified
    ordered = stmt.order_by(RuleHistory.timestamp.desc(), RuleHistory.id.desc())
    if dst_interface:
        all_rows = (await db.execute(ordered)).scalars().all()
        filtered_rows = [
            r for r in all_rows if dst_interface in (r.dst_interfaces_json or [])
        ]
        total = len(filtered_rows)
        rows = filtered_rows[offset : offset + limit]
    else:
        total = (await db.execute(count_stmt)).scalar_one()
        rows = (await db.execute(ordered.offset(offset).limit(limit))).scalars().all()

    items = [
        {
            "id": r.id,
            "timestamp": r.timestamp.isoformat(),
            "rule_id": r.rule_id,
            "rule_name": r.rule_name_snapshot,
            "action": r.action,
            "matched_default_policy": r.matched_default_policy,
            "src_interface": r.src_interface,
            "dst_interfaces": list(r.dst_interfaces_json or []),
            "src_ip": r.src_ip,
            "packet_type": r.packet_type,
            "service_type": r.service_type,
            "record_name": r.record_name,
            "record_type": r.record_type,
            "repeat_count": r.repeat_count,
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
                "action",
                "rule_name",
                "matched_default_policy",
                "src_interface",
                "dst_interfaces",
                "src_ip",
                "packet_type",
                "service_type",
                "record_name",
                "record_type",
                "repeat_count",
            ]
        )
        for item in items:
            writer.writerow(
                [
                    item["id"],
                    item["timestamp"],
                    item["action"],
                    item["rule_name"],
                    item["matched_default_policy"],
                    item["src_interface"],
                    ",".join(item["dst_interfaces"]),
                    item["src_ip"],
                    item["packet_type"],
                    item["service_type"] or "",
                    item["record_name"],
                    item["record_type"],
                    item["repeat_count"],
                ]
            )
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="rule-history.csv"'},
        )

    return {"total": total, "limit": limit, "offset": offset, "items": items}
