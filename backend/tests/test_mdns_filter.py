"""Tests for mDNS packet parsing, rule engine evaluation, policy reflector, and native mode."""

from __future__ import annotations

from typing import Any

from dnslib import PTR, QTYPE, SRV, TXT, A, DNSHeader, DNSQuestion, DNSRecord
from httpx import AsyncClient
from sqlalchemy import select

from app.db.models import RuleHistory
from app.mdns_filter.engine import (
    EvaluationContext,
    RuleEngine,
    RuleSpec,
    compile_native_avahi_reflect_filters,
)
from app.mdns_filter.packet import parse_mdns_packet


def _build_airplay_response() -> bytes:
    from dnslib import RR

    pkt = DNSRecord(header=DNSHeader(id=0, qr=1, aa=1))

    pkt.add_answer(
        RR("_airplay._tcp.local.", QTYPE.PTR, ttl=120, rdata=PTR("LivingRoom._airplay._tcp.local."))
    )
    pkt.add_ar(
        RR(
            "LivingRoom._airplay._tcp.local.",
            QTYPE.SRV,
            ttl=120,
            rdata=SRV(0, 0, 7000, "appletv.local."),
        )
    )
    pkt.add_ar(
        RR("LivingRoom._airplay._tcp.local.", QTYPE.TXT, ttl=120, rdata=TXT(["deviceid=00:11:22"]))
    )
    pkt.add_ar(RR("appletv.local.", QTYPE.A, ttl=120, rdata=A("192.168.20.40")))
    return pkt.pack()


def _build_chromecast_response() -> bytes:
    from dnslib import RR

    pkt = DNSRecord(header=DNSHeader(id=0, qr=1, aa=1))
    pkt.add_answer(
        RR(
            "_googlecast._tcp.local.",
            QTYPE.PTR,
            ttl=120,
            rdata=PTR("GuestTV._googlecast._tcp.local."),
        )
    )
    pkt.add_ar(
        RR(
            "GuestTV._googlecast._tcp.local.",
            QTYPE.SRV,
            ttl=120,
            rdata=SRV(0, 0, 8009, "guesttv.local."),
        )
    )
    pkt.add_ar(RR("guesttv.local.", QTYPE.A, ttl=120, rdata=A("192.168.30.50")))
    return pkt.pack()


def _build_ptr_query(service_type: str) -> bytes:
    pkt = DNSRecord(header=DNSHeader(id=0, qr=0))
    pkt.add_question(DNSQuestion(service_type, QTYPE.PTR))
    return pkt.pack()


def test_rule_engine_directional_cidr_regex_log_only_and_default_policy() -> None:
    rules = [
        RuleSpec(
            id=1,
            name="Audit IoT",
            enabled=True,
            priority=5,
            action="log_only",
            source_interfaces=["eth1"],
        ),
        RuleSpec(
            id=2,
            name="Allow AirPlay IoT->LAN",
            enabled=True,
            priority=10,
            action="allow",
            source_interfaces=["eth1"],
            target_interfaces=["eth0"],
            source_cidrs=["192.168.20.0/24"],
            service_types=["_airplay._tcp"],
            instance_pattern="Living*",
            hostname_pattern="re:^appletv",
            record_types=["PTR", "SRV"],
            ip_version="ipv4",
        ),
        RuleSpec(
            id=3,
            name="Block AirPlay IoT->Guest",
            enabled=True,
            priority=20,
            action="block",
            source_interfaces=["eth1"],
            target_interfaces=["eth2"],
            service_types=["_airplay._tcp.local"],
        ),
    ]

    allow_res = RuleEngine.evaluate(
        rules,
        default_policy="block",
        ctx=EvaluationContext(
            src_interface="eth1",
            dst_interface="eth0",
            src_ip="192.168.20.40",
            service_type="_airplay._tcp",
            instance_name="LivingRoom",
            hostname="appletv.local",
            record_type="PTR",
        ),
    )
    assert allow_res.final_action == "allowed"
    assert allow_res.matched_rule is not None and allow_res.matched_rule.id == 2
    assert len(allow_res.logged_rules) == 1
    assert allow_res.matched_default_policy is False

    block_res = RuleEngine.evaluate(
        rules,
        default_policy="allow",
        ctx=EvaluationContext(
            src_interface="eth1",
            dst_interface="eth2",
            src_ip="192.168.20.40",
            service_type="_airplay._tcp",
            instance_name="LivingRoom",
            hostname="appletv.local",
            record_type="PTR",
        ),
    )
    assert block_res.final_action == "blocked"
    assert block_res.matched_rule is not None and block_res.matched_rule.id == 3

    default_res = RuleEngine.evaluate(
        rules,
        default_policy="block",
        ctx=EvaluationContext(
            src_interface="eth0",
            dst_interface="eth1",
            src_ip="192.168.10.25",
            service_type="_ssh._tcp",
            record_type="PTR",
        ),
    )
    assert default_res.final_action == "blocked"
    assert default_res.matched_default_policy is True


async def test_policy_reflector_packet_filtering_coalescing_and_loop_prevention(
    app_instance: Any,
    admin_client: tuple[AsyncClient, dict[str, Any]],
) -> None:
    ac, auth = admin_client
    csrf = auth["csrf_token"]

    # Create directional allow rule for AirPlay eth1 -> eth0 and block default policy
    r1 = await ac.post(
        "/api/v1/rules",
        headers={"X-CSRF-Token": csrf},
        json={
            "name": "Allow AirPlay IoT to LAN",
            "action": "allow",
            "priority": 10,
            "source_interfaces": ["eth1"],
            "target_interfaces": ["eth0"],
            "service_types": ["_airplay._tcp"],
        },
    )
    assert r1.status_code == 201

    r2 = await ac.post(
        "/api/v1/rules",
        headers={"X-CSRF-Token": csrf},
        json={
            "name": "Block Chromecast everywhere",
            "action": "block",
            "priority": 20,
            "source_interfaces": ["*"],
            "target_interfaces": ["*"],
            "service_types": ["_googlecast._tcp"],
        },
    )
    assert r2.status_code == 201

    # Set default policy to block
    settings_resp = await ac.put(
        "/api/v1/rules/settings",
        headers={"X-CSRF-Token": csrf},
        json={
            "filter_mode": "policy_reflector",
            "default_policy": "block",
            "sync_avahi_config": True,
        },
    )
    assert settings_resp.status_code == 200

    reflector = app_instance.state.reflector
    airplay_raw = _build_airplay_response()

    # AirPlay from eth1 should forward to eth0 (with companion SRV/TXT/A) and block eth2
    result1 = await reflector.process_packet(
        airplay_raw, "eth1", "192.168.20.40", active_interfaces=["eth0", "eth1", "eth2"]
    )
    assert "eth0" in result1["forwarded"]
    assert "eth2" not in result1["forwarded"]
    forwarded_parsed = parse_mdns_packet(result1["forwarded"]["eth0"])
    assert len(forwarded_parsed.answers) == 1
    assert forwarded_parsed.answers[0].service_type == "_airplay._tcp"
    assert len(forwarded_parsed.additionals) == 3  # SRV, TXT, A preserved

    # Loop prevention: feeding forwarded packet back from eth0 is ignored
    loop_res = await reflector.process_packet(
        result1["forwarded"]["eth0"],
        "eth0",
        "192.168.10.99",
        active_interfaces=["eth0", "eth1", "eth2"],
    )
    assert loop_res["ignored_loop"] is True

    # Sending identical AirPlay announcement again within 5s coalesces repeat_count
    await reflector.process_packet(
        airplay_raw, "eth1", "192.168.20.40", active_interfaces=["eth0", "eth1", "eth2"]
    )

    # Chromecast packet from eth2 is blocked for both eth0 and eth1
    cast_res = await reflector.process_packet(
        _build_chromecast_response(),
        "eth2",
        "192.168.30.50",
        active_interfaces=["eth0", "eth1", "eth2"],
    )
    assert cast_res["forwarded"] == {}

    # PTR query for _airplay._tcp from eth0 -> eth1 is blocked by default policy
    query_res = await reflector.process_packet(
        _build_ptr_query("_airplay._tcp.local."),
        "eth0",
        "192.168.10.55",
        active_interfaces=["eth0", "eth1", "eth2"],
    )
    assert query_res["forwarded"] == {}

    async with app_instance.state.session_factory() as db:
        rows = (await db.execute(select(RuleHistory))).scalars().all()
        allowed_rows = [r for r in rows if r.action == "allowed"]
        blocked_rows = [r for r in rows if r.action == "blocked"]
        assert any(r.repeat_count >= 2 for r in allowed_rows)
        assert len(blocked_rows) >= 2

    # Test Rule Simulator endpoint
    sim = await ac.post(
        "/api/v1/rules/simulate",
        headers={"X-CSRF-Token": csrf},
        json={
            "src_interface": "eth1",
            "dst_interface": "eth0",
            "src_ip": "192.168.20.40",
            "service_type": "_airplay._tcp",
            "record_type": "PTR",
        },
    )
    assert sim.status_code == 200
    assert sim.json()["final_action"] == "allowed"
    assert sim.json()["matched_rule_name"] == "Allow AirPlay IoT to LAN"

    # Test switching to Native Avahi mode syncs avahi-daemon.conf
    native_resp = await ac.put(
        "/api/v1/rules/settings",
        headers={"X-CSRF-Token": csrf},
        json={
            "filter_mode": "native_avahi",
            "default_policy": "allow",
            "sync_avahi_config": True,
        },
    )
    assert native_resp.status_code == 200
    assert "_airplay._tcp.local" in native_resp.json()["native_reflect_filters"]
    assert len(native_resp.json()["native_warnings"]) >= 1

    conf_after = (await ac.get("/api/v1/mdns/config")).json()["sections"]["reflector"]
    assert conf_after["enable-reflector"] == "yes"
    assert "_airplay._tcp.local" in conf_after["reflect-filters"]


def test_compile_native_reflect_filters_warnings() -> None:
    compiled = compile_native_avahi_reflect_filters(
        [
            RuleSpec(
                id=1,
                name="Global AirPrint",
                enabled=True,
                priority=10,
                action="allow",
                service_types=["_ipp._tcp"],
            ),
            RuleSpec(
                id=2,
                name="Block Cast",
                enabled=True,
                priority=20,
                action="block",
                service_types=["_googlecast._tcp"],
            ),
        ]
    )
    assert compiled["reflect_filters"] == ["_ipp._tcp.local"]
    assert len(compiled["warnings"]) == 1
