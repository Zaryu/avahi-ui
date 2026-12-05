"""Data retention, pruning, and database statistics helpers."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.db.database import checkpoint_wal, utcnow
from app.db.models import (
    AppSetting,
    AuditLog,
    MdnsEvent,
    MdnsMetricsRollup,
    RuleHistory,
    Session,
)

DEFAULT_RETENTION: dict[str, int] = {
    "raw_events_days": 14,
    "rollup_1m_days": 7,
    "rollup_1h_days": 365,
    "audit_logs_days": 90,
    "rule_dedup_window_seconds": 5,
}


async def get_retention_settings(db: AsyncSession) -> dict[str, int]:
    """Load retention settings from app_settings merged with defaults."""
    result = await db.execute(select(AppSetting).where(AppSetting.key == "retention"))
    row = result.scalar_one_or_none()
    merged = dict(DEFAULT_RETENTION)
    if row and isinstance(row.value_json, dict):
        for key in DEFAULT_RETENTION:
            val = row.value_json.get(key)
            if isinstance(val, int) and val >= 1:
                merged[key] = val
    return merged


async def prune_old_data(
    db: AsyncSession,
    engine: AsyncEngine | None = None,
    *,
    raw_events_days: int | None = None,
    rollup_1m_days: int | None = None,
    rollup_1h_days: int | None = None,
    audit_logs_days: int | None = None,
) -> dict[str, int]:
    """Delete expired history, rollups, sessions, and audit rows."""
    cfg = await get_retention_settings(db)
    raw_days = raw_events_days if raw_events_days is not None else cfg["raw_events_days"]
    m1_days = rollup_1m_days if rollup_1m_days is not None else cfg["rollup_1m_days"]
    h1_days = rollup_1h_days if rollup_1h_days is not None else cfg["rollup_1h_days"]
    audit_days = audit_logs_days if audit_logs_days is not None else cfg["audit_logs_days"]

    now = utcnow()
    raw_cutoff = now - timedelta(days=raw_days)
    m1_cutoff = now - timedelta(days=m1_days)
    h1_cutoff = now - timedelta(days=h1_days)
    audit_cutoff = now - timedelta(days=audit_days)

    res_events = await db.execute(
        delete(MdnsEvent)
        .where(MdnsEvent.timestamp < raw_cutoff)
        .execution_options(synchronize_session=False)
    )
    res_rule_hist = await db.execute(
        delete(RuleHistory)
        .where(RuleHistory.timestamp < raw_cutoff)
        .execution_options(synchronize_session=False)
    )
    res_m1 = await db.execute(
        delete(MdnsMetricsRollup)
        .where(
            MdnsMetricsRollup.granularity == "1m",
            MdnsMetricsRollup.bucket_start < m1_cutoff,
        )
        .execution_options(synchronize_session=False)
    )
    res_h1 = await db.execute(
        delete(MdnsMetricsRollup)
        .where(
            MdnsMetricsRollup.granularity == "1h",
            MdnsMetricsRollup.bucket_start < h1_cutoff,
        )
        .execution_options(synchronize_session=False)
    )
    res_sessions = await db.execute(
        delete(Session)
        .where(Session.expires_at < now)
        .execution_options(synchronize_session=False)
    )
    res_audit = await db.execute(
        delete(AuditLog)
        .where(AuditLog.timestamp < audit_cutoff)
        .execution_options(synchronize_session=False)
    )
    await db.commit()

    if engine is not None:
        await checkpoint_wal(engine)

    return {
        "mdns_events_deleted": res_events.rowcount or 0,
        "rule_history_deleted": res_rule_hist.rowcount or 0,
        "rollups_1m_deleted": res_m1.rowcount or 0,
        "rollups_1h_deleted": res_h1.rowcount or 0,
        "sessions_deleted": res_sessions.rowcount or 0,
        "audit_logs_deleted": res_audit.rowcount or 0,
    }


def _get_file_size(path: Path) -> int:
    return path.stat().st_size if path.exists() else 0


async def get_db_stats(db: AsyncSession, db_path: Path) -> dict[str, Any]:
    """Return row counts and SQLite file size stats."""
    events_count = (await db.execute(select(func.count(MdnsEvent.id)))).scalar_one()
    rule_history_count = (await db.execute(select(func.count(RuleHistory.id)))).scalar_one()
    rollup_count = (await db.execute(select(func.count(MdnsMetricsRollup.id)))).scalar_one()
    audit_count = (await db.execute(select(func.count(AuditLog.id)))).scalar_one()
    size_bytes = await asyncio.to_thread(_get_file_size, db_path)
    return {
        "db_size_bytes": size_bytes,
        "mdns_events_count": events_count,
        "rule_history_count": rule_history_count,
        "rollup_count": rollup_count,
        "audit_logs_count": audit_count,
    }
