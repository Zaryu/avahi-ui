"""Tests for Dashboard APIs, mDNS history, Rule History filtering/export, and retention."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from httpx import AsyncClient
from sqlalchemy import update

from app.db.database import utcnow
from app.db.models import MdnsEvent, RuleHistory
from tests.test_mdns_filter import _build_airplay_response, _build_chromecast_response


async def test_dashboard_rule_history_export_and_retention(
    app_instance: Any,
    admin_client: tuple[AsyncClient, dict[str, Any]],
) -> None:
    ac, auth = admin_client
    csrf = auth["csrf_token"]

    # Create repeaters so reflector evaluates and forwards across eth0 <-> eth1 and eth2 <-> eth0
    for src_if, dst_if in (("eth1", "eth0"), ("eth2", "eth0")):
        rep = await ac.post(
            "/api/v1/repeaters",
            headers={"X-CSRF-Token": csrf},
            json={
                "source_interface": src_if,
                "target_interface": dst_if,
                "bidirectional": True,
                "enabled": True,
            },
        )
        assert rep.status_code == 201

    # Create allow and block rules
    await ac.post(
        "/api/v1/rules",
        headers={"X-CSRF-Token": csrf},
        json={
            "name": "Allow AirPlay",
            "action": "allow",
            "priority": 10,
            "source_interfaces": ["eth1"],
            "target_interfaces": ["eth0"],
            "service_types": ["_airplay._tcp"],
        },
    )
    await ac.post(
        "/api/v1/rules",
        headers={"X-CSRF-Token": csrf},
        json={
            "name": "Block Chromecast",
            "action": "block",
            "priority": 20,
            "source_interfaces": ["*"],
            "target_interfaces": ["*"],
            "service_types": ["_googlecast._tcp"],
        },
    )

    reflector = app_instance.state.reflector
    await reflector.process_packet(
        _build_airplay_response(),
        "eth1",
        "192.168.20.40",
        active_interfaces=["eth0", "eth1"],
    )
    await reflector.process_packet(
        _build_chromecast_response(),
        "eth2",
        "192.168.30.50",
        active_interfaces=["eth0", "eth1", "eth2"],
    )

    # Dashboard summary
    summary = (await ac.get("/api/v1/dashboard/summary?range=24h")).json()
    assert summary["allowed_count"] >= 1
    assert summary["blocked_count"] >= 1
    assert summary["active_services_count"] >= 2
    assert summary["reflector"]["active_repeaters_count"] == 2

    # Timeseries & breakdowns
    ts = (await ac.get("/api/v1/dashboard/timeseries?range=1h")).json()
    assert len(ts["points"]) >= 1
    bd = (await ac.get("/api/v1/dashboard/breakdowns?range=24h")).json()
    assert len(bd["top_services"]) >= 1
    assert len(bd["top_blocked_sources"]) >= 1

    # Rule history filtering (blocked vs allowed)
    blocked_hist = (await ac.get("/api/v1/rule-history?action=blocked")).json()
    assert blocked_hist["total"] >= 1
    assert all(item["action"] == "blocked" for item in blocked_hist["items"])

    allowed_hist = (await ac.get("/api/v1/rule-history?action=allowed")).json()
    assert allowed_hist["total"] >= 1
    assert all(item["action"] == "allowed" for item in allowed_hist["items"])

    # CSV exports
    csv_rules = await ac.get("/api/v1/rule-history?action=blocked&format=csv")
    assert csv_rules.status_code == 200
    assert "text/csv" in csv_rules.headers["content-type"]
    assert "Block Chromecast" in csv_rules.text

    csv_mdns = await ac.get("/api/v1/mdns/history?format=csv")
    assert csv_mdns.status_code == 200
    assert "_airplay._tcp" in csv_mdns.text

    # Live services list
    live_svcs = (await ac.get("/api/v1/mdns/services/live")).json()
    assert any(s["service_type"] == "_airplay._tcp" for s in live_svcs)

    # Redacted backup export
    export_resp = await ac.get("/api/v1/settings/export")
    assert export_resp.status_code == 200
    assert "rules" in export_resp.json()
    assert len(export_resp.json()["repeaters"]) == 2

    # Retention pruning deletes aged rows
    old_ts = utcnow() - timedelta(days=30)
    async with app_instance.state.session_factory() as db:
        await db.execute(update(RuleHistory).values(timestamp=old_ts))
        await db.execute(update(MdnsEvent).values(timestamp=old_ts))
        await db.commit()

    prune = await ac.post("/api/v1/settings/prune", headers={"X-CSRF-Token": csrf})
    assert prune.status_code == 200
    assert prune.json()["rule_history_deleted"] >= 1
    assert prune.json()["mdns_events_deleted"] >= 1
