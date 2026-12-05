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


async def test_no_repeating_by_default_and_repeater_crud(
    app_instance: Any,
    admin_client: tuple[AsyncClient, dict[str, Any]],
) -> None:
    ac, auth = admin_client
    csrf = auth["csrf_token"]

    # Fresh app starts with enable-reflector=no, 0 repeaters, and reflector not repeating
    conf = (await ac.get("/api/v1/mdns/config")).json()["sections"]["reflector"]
    assert conf["enable-reflector"] == "no"
    status_data = (await ac.get("/api/v1/mdns/status")).json()
    assert status_data["reflector"]["active_repeaters_count"] == 0
    assert status_data["reflector"]["running"] is False

    # Even with an ALLOW rule and default_policy=allow, nothing forwards with 0 repeaters
    await ac.post(
        "/api/v1/rules",
        headers={"X-CSRF-Token": csrf},
        json={
            "name": "Allow All AirPlay",
            "action": "allow",
            "priority": 10,
            "source_interfaces": ["*"],
            "target_interfaces": ["*"],
            "service_types": ["_airplay._tcp"],
        },
    )
    reflector = app_instance.state.reflector
    airplay_raw = _build_airplay_response()
    res_none = await reflector.process_packet(
        airplay_raw, "eth1", "192.168.20.40", active_interfaces=["eth0", "eth1", "eth2"]
    )
    assert res_none["forwarded"] == {}

    # Simulator reports repeater_configured=False when no repeater links eth1 -> eth0
    sim_missing = await ac.post(
        "/api/v1/rules/simulate",
        headers={"X-CSRF-Token": csrf},
        json={
            "src_interface": "eth1",
            "dst_interface": "eth0",
            "src_ip": "192.168.20.40",
            "service_type": "_airplay._tcp",
        },
    )
    assert sim_missing.status_code == 200
    assert sim_missing.json()["repeater_configured"] is False
    assert sim_missing.json()["final_action"] == "blocked"

    # Reject identical single source/target interface and empty lists
    same_resp = await ac.post(
        "/api/v1/repeaters",
        headers={"X-CSRF-Token": csrf},
        json={
            "source_interfaces": ["eth1"],
            "target_interfaces": ["eth1"],
            "bidirectional": True,
        },
    )
    assert same_resp.status_code == 422

    empty_resp = await ac.post(
        "/api/v1/repeaters",
        headers={"X-CSRF-Token": csrf},
        json={
            "source_interfaces": [],
            "target_interfaces": ["eth0"],
            "bidirectional": True,
        },
    )
    assert empty_resp.status_code == 422

    # Native Avahi mode remains enable-reflector=no when 0 repeaters are configured
    native_empty = await ac.put(
        "/api/v1/rules/settings",
        headers={"X-CSRF-Token": csrf},
        json={"filter_mode": "native_avahi", "default_policy": "allow", "sync_avahi_config": True},
    )
    assert native_empty.status_code == 200
    assert native_empty.json()["active_repeaters_count"] == 0
    conf_native_empty = (await ac.get("/api/v1/mdns/config")).json()["sections"]["reflector"]
    assert conf_native_empty["enable-reflector"] == "no"

    # Switch back to policy_reflector and add a one-way repeater eth1 -> eth0
    await ac.put(
        "/api/v1/rules/settings",
        headers={"X-CSRF-Token": csrf},
        json={
            "filter_mode": "policy_reflector",
            "default_policy": "allow",
            "sync_avahi_config": True,
        },
    )
    rep_resp = await ac.post(
        "/api/v1/repeaters",
        headers={"X-CSRF-Token": csrf},
        json={
            "name": "IoT to LAN one-way",
            "source_interfaces": ["eth1"],
            "target_interfaces": ["eth0"],
            "bidirectional": False,
            "enabled": True,
        },
    )
    assert rep_resp.status_code == 201
    rep_id = rep_resp.json()["id"]

    # Duplicate exact link set rejected with 409
    dup_resp = await ac.post(
        "/api/v1/repeaters",
        headers={"X-CSRF-Token": csrf},
        json={
            "source_interfaces": ["eth1"],
            "target_interfaces": ["eth0"],
            "bidirectional": False,
        },
    )
    assert dup_resp.status_code == 409

    # Forward query direction eth1 -> eth0 works (and never touches unconfigured eth2)
    query_raw = _build_ptr_query("_airplay._tcp.local.")
    fwd_oneway_q = await reflector.process_packet(
        query_raw, "eth1", "192.168.20.41", active_interfaces=["eth0", "eth1", "eth2"]
    )
    assert list(fwd_oneway_q["forwarded"].keys()) == ["eth0"]

    # Reverse query direction eth0 -> eth1 is NOT forwarded while one-way
    rev_query_raw = _build_ptr_query("_raop._tcp.local.")
    rev_oneway = await reflector.process_packet(
        rev_query_raw, "eth0", "192.168.10.41", active_interfaces=["eth0", "eth1", "eth2"]
    )
    assert rev_oneway["forwarded"] == {}

    # Response from eth0 IS forwarded back to eth1 (completing discovery for eth1 -> eth0)
    resp_back = await reflector.process_packet(
        airplay_raw, "eth0", "192.168.10.41", active_interfaces=["eth0", "eth1", "eth2"]
    )
    assert list(resp_back["forwarded"].keys()) == ["eth1"]

    # Update to bidirectional and verify reverse direction works + simulator confirms repeater
    upd_resp = await ac.put(
        f"/api/v1/repeaters/{rep_id}",
        headers={"X-CSRF-Token": csrf},
        json={
            "name": "IoT <-> LAN",
            "source_interfaces": ["eth1"],
            "target_interfaces": ["eth0"],
            "bidirectional": True,
            "enabled": True,
        },
    )
    assert upd_resp.status_code == 200

    # Duplicate bidirectional link in reversed order rejected with 409
    rev_dup_resp = await ac.post(
        "/api/v1/repeaters",
        headers={"X-CSRF-Token": csrf},
        json={
            "source_interfaces": ["eth0"],
            "target_interfaces": ["eth1"],
            "bidirectional": True,
        },
    )
    assert rev_dup_resp.status_code == 409

    sim_ok = await ac.post(
        "/api/v1/rules/simulate",
        headers={"X-CSRF-Token": csrf},
        json={
            "src_interface": "eth0",
            "dst_interface": "eth1",
            "src_ip": "192.168.10.42",
            "service_type": "_airplay._tcp",
        },
    )
    assert sim_ok.status_code == 200
    assert sim_ok.json()["repeater_configured"] is True
    assert sim_ok.json()["final_action"] == "allowed"

    rev_bidir = await reflector.process_packet(
        rev_query_raw, "eth0", "192.168.10.42", active_interfaces=["eth0", "eth1", "eth2"]
    )
    assert list(rev_bidir["forwarded"].keys()) == ["eth1"]

    # Disabling repeater stops forwarding immediately
    disable_resp = await ac.put(
        f"/api/v1/repeaters/{rep_id}",
        headers={"X-CSRF-Token": csrf},
        json={
            "name": "IoT <-> LAN",
            "source_interfaces": ["eth1"],
            "target_interfaces": ["eth0"],
            "bidirectional": True,
            "enabled": False,
        },
    )
    assert disable_resp.status_code == 200
    disabled_fwd = await reflector.process_packet(
        airplay_raw, "eth1", "192.168.20.43", active_interfaces=["eth0", "eth1", "eth2"]
    )
    assert disabled_fwd["forwarded"] == {}

    # Delete and verify list is empty
    del_resp = await ac.delete(f"/api/v1/repeaters/{rep_id}", headers={"X-CSRF-Token": csrf})
    assert del_resp.status_code == 200
    assert (await ac.get("/api/v1/repeaters")).json() == []


async def test_multi_interface_repeaters_mesh_and_directional(
    app_instance: Any,
    admin_client: tuple[AsyncClient, dict[str, Any]],
) -> None:
    ac, auth = admin_client
    csrf = auth["csrf_token"]
    reflector = app_instance.state.reflector
    all_ifaces = ["og", "eg", "ug", "iot"]

    # 1. Mesh bidirectional repeater: og, eg, ug <-> og, eg, ug
    mesh_resp = await ac.post(
        "/api/v1/repeaters",
        headers={"X-CSRF-Token": csrf},
        json={
            "name": "Floors Mesh",
            "source_interfaces": ["og", "eg", "ug"],
            "target_interfaces": ["og", "eg", "ug"],
            "bidirectional": True,
            "enabled": True,
        },
    )
    assert mesh_resp.status_code == 201
    assert mesh_resp.json()["source_interfaces"] == ["og", "eg", "ug"]
    assert mesh_resp.json()["target_interfaces"] == ["og", "eg", "ug"]

    # Packet on og forwards only to eg and ug (no self-loop to og, no leak to iot)
    res_og = await reflector.process_packet(
        _build_ptr_query("_ipp._tcp.local."),
        "og",
        "10.0.1.10",
        active_interfaces=all_ifaces,
    )
    assert sorted(res_og["forwarded"].keys()) == ["eg", "ug"]

    # Packet on eg forwards only to og and ug
    res_eg = await reflector.process_packet(
        _build_ptr_query("_hap._tcp.local."),
        "eg",
        "10.0.2.10",
        active_interfaces=all_ifaces,
    )
    assert sorted(res_eg["forwarded"].keys()) == ["og", "ug"]

    # Replace with directional multi-source repeater: og, eg, ug -> iot
    await ac.delete(f"/api/v1/repeaters/{mesh_resp.json()['id']}", headers={"X-CSRF-Token": csrf})
    dir_resp = await ac.post(
        "/api/v1/repeaters",
        headers={"X-CSRF-Token": csrf},
        json={
            "source_interfaces": ["og", "eg", "ug"],
            "target_interfaces": ["iot"],
            "bidirectional": False,
            "enabled": True,
        },
    )
    assert dir_resp.status_code == 201
    assert dir_resp.json()["name"] == "og, eg, ug → iot"

    # Query from ug goes only to iot (not og/eg); query from iot does not go back
    res_ug = await reflector.process_packet(
        _build_ptr_query("_airplay._tcp.local."),
        "ug",
        "10.0.3.10",
        active_interfaces=all_ifaces,
    )
    assert list(res_ug["forwarded"].keys()) == ["iot"]

    res_iot_q = await reflector.process_packet(
        _build_ptr_query("_googlecast._tcp.local."),
        "iot",
        "10.0.4.10",
        active_interfaces=all_ifaces,
    )
    assert res_iot_q["forwarded"] == {}

    # Response/announcement from iot flows back to og, eg, ug (but never reverse queries)
    res_iot_resp = await reflector.process_packet(
        _build_airplay_response(),
        "iot",
        "10.0.4.20",
        active_interfaces=all_ifaces,
    )
    assert sorted(res_iot_resp["forwarded"].keys()) == ["eg", "og", "ug"]

    sim_dir = await ac.post(
        "/api/v1/rules/simulate",
        headers={"X-CSRF-Token": csrf},
        json={
            "src_interface": "og",
            "dst_interface": "iot",
            "src_ip": "10.0.1.11",
            "packet_type": "query",
            "service_type": "_ipp._tcp",
        },
    )
    assert sim_dir.status_code == 200
    assert sim_dir.json()["repeater_configured"] is True

    sim_rev = await ac.post(
        "/api/v1/rules/simulate",
        headers={"X-CSRF-Token": csrf},
        json={
            "src_interface": "iot",
            "dst_interface": "og",
            "src_ip": "10.0.4.11",
            "packet_type": "query",
            "service_type": "_ipp._tcp",
        },
    )
    assert sim_rev.status_code == 200
    assert sim_rev.json()["repeater_configured"] is False

    sim_rev_resp = await ac.post(
        "/api/v1/rules/simulate",
        headers={"X-CSRF-Token": csrf},
        json={
            "src_interface": "iot",
            "dst_interface": "og",
            "src_ip": "10.0.4.11",
            "packet_type": "response",
            "service_type": "_ipp._tcp",
        },
    )
    assert sim_rev_resp.status_code == 200
    assert sim_rev_resp.json()["repeater_configured"] is True


async def test_policy_reflector_packet_filtering_coalescing_and_loop_prevention(
    app_instance: Any,
    admin_client: tuple[AsyncClient, dict[str, Any]],
) -> None:
    ac, auth = admin_client
    csrf = auth["csrf_token"]

    # Configure explicit interface repeaters across eth0, eth1, eth2 via a single mesh repeater
    rep = await ac.post(
        "/api/v1/repeaters",
        headers={"X-CSRF-Token": csrf},
        json={
            "source_interfaces": ["eth0", "eth1", "eth2"],
            "target_interfaces": ["eth0", "eth1", "eth2"],
            "bidirectional": True,
            "enabled": True,
        },
    )
    assert rep.status_code == 201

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

    conf_after = (await ac.get("/api/v1/mdns/config")).json()["sections"]
    assert conf_after["reflector"]["enable-reflector"] == "yes"
    assert "_airplay._tcp.local" in conf_after["reflector"]["reflect-filters"]
    assert "eth0" in conf_after["server"]["allow-interfaces"]
    assert "eth1" in conf_after["server"]["allow-interfaces"]

    # Removing all repeaters in native_avahi mode automatically turns enable-reflector back to no
    for existing_rep in (await ac.get("/api/v1/repeaters")).json():
        del_r = await ac.delete(
            f"/api/v1/repeaters/{existing_rep['id']}", headers={"X-CSRF-Token": csrf}
        )
        assert del_r.status_code == 200
    conf_cleared = (await ac.get("/api/v1/mdns/config")).json()["sections"]["reflector"]
    assert conf_cleared["enable-reflector"] == "no"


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


def test_ipv6_socket_binds_strictly_to_interface_and_v6only(
    monkeypatch: Any,
    app_instance: Any,
) -> None:
    import socket

    calls: list[tuple[int, int, Any]] = []

    class DummySocket:
        def setsockopt(self, level: int, optname: int, value: Any) -> None:
            calls.append((level, optname, value))

        def bind(self, _addr: Any) -> None:
            pass

        def setblocking(self, _flag: bool) -> None:
            pass

    monkeypatch.setattr("app.mdns_filter.reflector.socket.socket", lambda *_a: DummySocket())
    app_instance.state.reflector._create_ipv6_socket("og", 3)

    assert (socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1) in calls
    assert (socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"og") in calls
    assert (socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 0) in calls


async def test_ipv4_mapped_local_ip_and_semantic_loop_suppression(
    app_instance: Any,
    admin_client: tuple[AsyncClient, dict[str, Any]],
) -> None:
    from dnslib import RR

    ac, auth = admin_client
    csrf = auth["csrf_token"]

    await ac.post(
        "/api/v1/repeaters",
        headers={"X-CSRF-Token": csrf},
        json={
            "source_interfaces": ["og", "eg", "ug"],
            "target_interfaces": ["og", "eg", "ug"],
            "bidirectional": True,
            "enabled": True,
        },
    )

    reflector = app_instance.state.reflector
    reflector._local_ips.add("192.168.10.2")

    # 1. IPv4-mapped IPv6 address matching a local IPv4 interface is dropped as self-traffic
    mapped_res = await reflector.process_packet(
        _build_ptr_query("_lutron._tcp.local."),
        "og",
        "::ffff:192.168.10.2",
        active_interfaces=["og", "eg", "ug"],
    )
    assert mapped_res["ignored_loop"] is True
    assert mapped_res["forwarded"] == {}

    def _lutron_resp(*, ttl: int, pkt_id: int) -> bytes:
        pkt = DNSRecord(header=DNSHeader(id=pkt_id, qr=1, aa=1))
        pkt.add_answer(
            RR("_lutron._tcp.local.", QTYPE.PTR, ttl=ttl, rdata=PTR("Hub._lutron._tcp.local."))
        )
        pkt.add_ar(
            RR(
                "Hub._lutron._tcp.local.",
                QTYPE.SRV,
                ttl=ttl,
                rdata=SRV(0, 0, 8081, "lutron.local."),
            )
        )
        pkt.add_ar(RR("lutron.local.", QTYPE.A, ttl=ttl, rdata=A("10.0.1.50")))
        return pkt.pack()

    # 2. Forward original announcement from og -> eg, ug
    fwd = await reflector.process_packet(
        _lutron_resp(ttl=120, pkt_id=0),
        "og",
        "10.0.1.50",
        active_interfaces=["og", "eg", "ug"],
    )
    assert sorted(fwd["forwarded"].keys()) == ["eg", "ug"]

    # 3. Re-encoded packet (different TTL & ID) coming back on eg is dropped via semantic loop sig
    reencoded_loop = await reflector.process_packet(
        _lutron_resp(ttl=60, pkt_id=42),
        "eg",
        "10.0.2.99",
        active_interfaces=["og", "eg", "ug"],
    )
    assert reencoded_loop["ignored_loop"] is True
    assert reencoded_loop["forwarded"] == {}

    # 4. Repeating from original ingress og still processes normally (not blocked as a loop)
    repeat_orig = await reflector.process_packet(
        _lutron_resp(ttl=60, pkt_id=43),
        "og",
        "10.0.1.50",
        active_interfaces=["og", "eg", "ug"],
    )
    assert repeat_orig["ignored_loop"] is False
    assert sorted(repeat_orig["forwarded"].keys()) == ["eg", "ug"]


async def test_reflector_flood_rate_limiting(
    app_instance: Any,
    admin_client: tuple[AsyncClient, dict[str, Any]],
) -> None:
    from app.mdns_filter.reflector import MdnsPolicyReflector

    ac, auth = admin_client
    csrf = auth["csrf_token"]
    await ac.post(
        "/api/v1/repeaters",
        headers={"X-CSRF-Token": csrf},
        json={
            "source_interfaces": ["og"],
            "target_interfaces": ["eg"],
            "bidirectional": False,
            "enabled": True,
        },
    )

    limited_reflector = MdnsPolicyReflector(
        session_factory=app_instance.state.session_factory,
        network_service=app_instance.state.network_service,
        event_bus=app_instance.state.event_bus,
        enable_sockets=False,
        rate_burst=3,
    )

    results = []
    for idx in range(5):
        res = await limited_reflector.process_packet(
            _build_ptr_query(f"_svc{idx}._tcp.local."),
            "og",
            "10.0.1.75",
            active_interfaces=["og", "eg"],
        )
        results.append(res)

    assert all("eg" in r["forwarded"] for r in results[:3])
    assert all(r.get("rate_limited") is True and r["forwarded"] == {} for r in results[3:])


async def test_single_packet_multi_record_consolidates_stream_decision(
    app_instance: Any,
    admin_client: tuple[AsyncClient, dict[str, Any]],
) -> None:
    from dnslib import AAAA, RR, TXT

    ac, auth = admin_client
    csrf = auth["csrf_token"]
    await ac.post(
        "/api/v1/repeaters",
        headers={"X-CSRF-Token": csrf},
        json={
            "source_interfaces": ["ug"],
            "target_interfaces": ["eg", "iot", "og"],
            "bidirectional": True,
            "enabled": True,
        },
    )

    pkt = DNSRecord(header=DNSHeader(id=0, qr=1, aa=1))
    pkt.add_answer(RR("ecb5fa899f13.local.", QTYPE.A, ttl=120, rdata=A("10.0.3.42")))
    pkt.add_answer(RR("ecb5fa899f13.local.", QTYPE.AAAA, ttl=120, rdata=AAAA("fd00:3::42")))
    pkt.add_answer(RR("ecb5fa899f13.local.", QTYPE.TXT, ttl=120, rdata=TXT(["role=bridge"])))

    res = await app_instance.state.reflector.process_packet(
        pkt.pack(),
        "ug",
        "10.0.3.42",
        active_interfaces=["eg", "iot", "og", "ug"],
    )
    assert len(res["decisions"]) == 1
    dec = res["decisions"][0]
    assert dec["src_interface"] == "ug"
    assert dec["dst_interfaces"] == ["eg", "iot", "og"]
    assert dec["record_name"] == "ecb5fa899f13.local"
    assert dec["packet_type"] == "response"
    assert dec["record_types"] == ["A", "AAAA", "TXT"]
    assert dec["record_type"] == "A, AAAA, TXT"
    assert dec["record_count"] == 3


async def test_reflected_query_clears_rfc6762_qu_bit(
    app_instance: Any,
    admin_client: tuple[AsyncClient, dict[str, Any]],
) -> None:
    ac, auth = admin_client
    csrf = auth["csrf_token"]
    await ac.post(
        "/api/v1/repeaters",
        headers={"X-CSRF-Token": csrf},
        json={
            "source_interfaces": ["og"],
            "target_interfaces": ["iot"],
            "bidirectional": False,
            "enabled": True,
        },
    )

    q_pkt = DNSRecord(header=DNSHeader(id=0, qr=0, aa=0))
    q_pkt.add_question(DNSQuestion("_googlecast._tcp.local.", QTYPE.PTR, qclass=0x8001))

    res = await app_instance.state.reflector.process_packet(
        q_pkt.pack(),
        "og",
        "10.0.1.50",
        active_interfaces=["og", "iot"],
    )
    assert "iot" in res["forwarded"]
    reparsed = DNSRecord.parse(res["forwarded"]["iot"])
    assert len(reparsed.questions) == 1
    assert reparsed.questions[0].qclass == 0x0001
    assert (reparsed.questions[0].qclass & 0x8000) == 0


async def test_directional_repeater_allows_lan_to_discover_iot_without_leaking_lan(
    app_instance: Any,
    admin_client: tuple[AsyncClient, dict[str, Any]],
) -> None:
    ac, auth = admin_client
    csrf = auth["csrf_token"]
    await ac.post(
        "/api/v1/repeaters",
        headers={"X-CSRF-Token": csrf},
        json={
            "source_interfaces": ["eg", "og", "ug"],
            "target_interfaces": ["iot"],
            "bidirectional": False,
            "enabled": True,
        },
    )

    reflector = app_instance.state.reflector
    all_ifaces = ["eg", "og", "ug", "iot"]

    # Phone on og searches for Chromecast on iot -> forwarded to iot
    q_og = await reflector.process_packet(
        _build_ptr_query("_googlecast._tcp.local."),
        "og",
        "10.0.1.30",
        active_interfaces=all_ifaces,
    )
    assert list(q_og["forwarded"].keys()) == ["iot"]

    # Chromecast on iot responds -> forwarded back to all LAN floors (eg, og, ug)
    r_iot = await reflector.process_packet(
        _build_chromecast_response(),
        "iot",
        "10.0.4.30",
        active_interfaces=all_ifaces,
    )
    assert sorted(r_iot["forwarded"].keys()) == ["eg", "og", "ug"]

    # IoT device query does NOT trigger leakage into LAN
    q_iot = await reflector.process_packet(
        _build_ptr_query("_smb._tcp.local."),
        "iot",
        "10.0.4.31",
        active_interfaces=all_ifaces,
    )
    assert q_iot["forwarded"] == {}

    # LAN AirPlay server response on eg does NOT leak into IoT
    r_eg = await reflector.process_packet(
        _build_airplay_response(),
        "eg",
        "10.0.2.30",
        active_interfaces=all_ifaces,
    )
    assert r_eg["forwarded"] == {}


async def test_dual_family_reflection_sends_both_v4_and_v6_with_cross_family_dedup(
    app_instance: Any,
    admin_client: tuple[AsyncClient, dict[str, Any]],
) -> None:
    from app.mdns_filter.reflector import MdnsPolicyReflector

    ac, auth = admin_client
    csrf = auth["csrf_token"]
    await ac.post(
        "/api/v1/repeaters",
        headers={"X-CSRF-Token": csrf},
        json={
            "source_interfaces": ["og"],
            "target_interfaces": ["eg"],
            "bidirectional": True,
            "enabled": True,
        },
    )

    sent_v4: list[tuple[bytes, tuple[str, int]]] = []
    sent_v6: list[tuple[bytes, tuple[str, int]]] = []

    class DummyTransport:
        def __init__(self, sink: list[tuple[bytes, tuple[str, int]]]) -> None:
            self.sink = sink

        def sendto(self, data: bytes, addr: tuple[str, int]) -> None:
            self.sink.append((data, addr))

        def close(self) -> None:
            pass

    reflector = MdnsPolicyReflector(
        session_factory=app_instance.state.session_factory,
        network_service=app_instance.state.network_service,
        event_bus=app_instance.state.event_bus,
        enable_sockets=True,
    )
    reflector._transports_v4["eg"] = DummyTransport(sent_v4)  # type: ignore[assignment]
    reflector._transports_v6["eg"] = DummyTransport(sent_v6)  # type: ignore[assignment]

    q_raw = _build_ptr_query("_hap._tcp.local.")
    # IPv6 query from og must reflect out on BOTH IPv4 and IPv6 sockets on eg
    res_v6 = await reflector.process_packet(
        q_raw,
        "og",
        "fe80::1234",
        active_interfaces=["og", "eg"],
    )
    assert "eg" in res_v6["forwarded"]
    assert len(sent_v4) == 1 and sent_v4[0][1][0] == "224.0.0.251"
    assert len(sent_v6) == 1 and sent_v6[0][1][0] == "ff02::fb"

    # Immediate IPv4 twin from dual-stack host on og is suppressed by cross-family dedup
    res_v4_twin = await reflector.process_packet(
        q_raw,
        "og",
        "10.0.1.25",
        active_interfaces=["og", "eg"],
    )
    assert res_v4_twin["ignored_loop"] is True
    assert len(sent_v4) == 1
    assert len(sent_v6) == 1


async def test_unfiltered_response_forwarded_verbatim_and_additional_only_supported(
    app_instance: Any,
    admin_client: tuple[AsyncClient, dict[str, Any]],
) -> None:
    from dnslib import EDNS0, RD, RR

    ac, auth = admin_client
    csrf = auth["csrf_token"]
    await ac.post(
        "/api/v1/repeaters",
        headers={"X-CSRF-Token": csrf},
        json={
            "source_interfaces": ["og"],
            "target_interfaces": ["eg"],
            "bidirectional": True,
            "enabled": True,
        },
    )

    # Response with NSEC + EDNS0 OPT records should pass through byte-for-byte intact
    resp = DNSRecord(header=DNSHeader(id=0, qr=1, aa=1))
    resp.add_answer(
        RR("_hue._tcp.local.", QTYPE.PTR, ttl=4500, rdata=PTR("Hue._hue._tcp.local."))
    )
    resp.add_ar(RR("hue.local.", 47, rclass=0x8001, ttl=120, rdata=RD(b"\x03hue\x05local\x00")))
    resp.add_ar(EDNS0(udp_len=1440))
    raw_resp = resp.pack()

    res_verbatim = await app_instance.state.reflector.process_packet(
        raw_resp,
        "og",
        "10.0.1.90",
        active_interfaces=["og", "eg"],
    )
    assert res_verbatim["forwarded"]["eg"] == raw_resp

    # Response containing records ONLY in Additional section is also forwarded cleanly
    ar_only = DNSRecord(header=DNSHeader(id=0, qr=1, aa=1))
    ar_only.add_ar(RR("printer.local.", QTYPE.A, rclass=0x8001, ttl=120, rdata=A("10.0.1.91")))
    raw_ar_only = ar_only.pack()
    res_ar_only = await app_instance.state.reflector.process_packet(
        raw_ar_only,
        "og",
        "10.0.1.91",
        active_interfaces=["og", "eg"],
    )
    assert res_ar_only["forwarded"]["eg"] == raw_ar_only


def test_rule_engine_last_match_opnsense_semantics() -> None:
    rules = [
        RuleSpec(
            id=1,
            name="Allow AirPlay Broad (Last Match)",
            enabled=True,
            priority=10,
            action="allow",
            service_types=["_airplay._tcp"],
            last_match=True,
        ),
        RuleSpec(
            id=2,
            name="Log Apple Devices",
            enabled=True,
            priority=20,
            action="log_only",
            service_types=["_airplay._tcp"],
        ),
        RuleSpec(
            id=3,
            name="Block Nobara AirPlay (First Match)",
            enabled=True,
            priority=30,
            action="block",
            hostname_pattern="nobara*",
            service_types=["_airplay._tcp"],
            last_match=False,
        ),
        RuleSpec(
            id=4,
            name="Override Allow Test Host (Last Match)",
            enabled=True,
            priority=40,
            action="allow",
            hostname_pattern="appletv*",
            service_types=["_airplay._tcp"],
            last_match=True,
        ),
        RuleSpec(
            id=5,
            name="Block Everything Else",
            enabled=True,
            priority=50,
            action="block",
            hostname_pattern="never-matches*",
            last_match=False,
        ),
    ]

    # nobara.local matches Rule 1 (last_match -> defer allow), Rule 2 (log), then Rule 3 (block)
    nobara_res = RuleEngine.evaluate(
        rules,
        default_policy="block",
        ctx=EvaluationContext(
            src_interface="eg",
            dst_interface="og",
            src_ip="10.0.2.50",
            service_type="_airplay._tcp",
            hostname="nobara-pc.local",
        ),
    )
    assert nobara_res.final_action == "blocked"
    assert nobara_res.matched_rule is not None
    assert nobara_res.matched_rule.name == "Block Nobara AirPlay (First Match)"
    assert nobara_res.matched_default_policy is False
    assert [r.name for r in nobara_res.logged_rules] == ["Log Apple Devices"]

    # appletv.local matches Rule 1 (last_match) then Rule 4 (later last_match) -> Rule 4 wins
    tv_res = RuleEngine.evaluate(
        rules,
        default_policy="block",
        ctx=EvaluationContext(
            src_interface="eg",
            dst_interface="og",
            src_ip="10.0.2.51",
            service_type="_airplay._tcp",
            hostname="appletv-livingroom.local",
        ),
    )
    assert tv_res.final_action == "allowed"
    assert tv_res.matched_rule is not None
    assert tv_res.matched_rule.name == "Override Allow Test Host (Last Match)"

    # generic.local matches ONLY Rule 1 (last_match) -> Rule 1 wins over default_policy=block
    gen_res = RuleEngine.evaluate(
        rules,
        default_policy="block",
        ctx=EvaluationContext(
            src_interface="eg",
            dst_interface="og",
            src_ip="10.0.2.52",
            service_type="_airplay._tcp",
            hostname="homepod.local",
        ),
    )
    assert gen_res.final_action == "allowed"
    assert gen_res.matched_rule is not None
    assert gen_res.matched_rule.name == "Allow AirPlay Broad (Last Match)"
    assert gen_res.matched_default_policy is False


async def test_rule_auto_order_reorder_and_last_match_api_e2e(
    app_instance: Any,
    admin_client: tuple[AsyncClient, dict[str, Any]],
) -> None:
    from dnslib import RR

    ac, auth = admin_client
    csrf = auth["csrf_token"]

    await ac.post(
        "/api/v1/repeaters",
        headers={"X-CSRF-Token": csrf},
        json={
            "source_interfaces": ["eg"],
            "target_interfaces": ["og"],
            "bidirectional": True,
            "enabled": True,
        },
    )
    await ac.put(
        "/api/v1/rules/settings",
        headers={"X-CSRF-Token": csrf},
        json={"filter_mode": "policy_reflector", "default_policy": "block"},
    )

    # Create without explicit priority -> automatically appends in creation order
    r1 = await ac.post(
        "/api/v1/rules",
        headers={"X-CSRF-Token": csrf},
        json={
            "name": "Block Nobara AirPlay",
            "action": "block",
            "source_interfaces": ["eg"],
            "target_interfaces": ["og"],
            "service_types": ["_airplay._tcp"],
            "hostname_pattern": "nobara*",
            "last_match": False,
        },
    )
    assert r1.status_code == 201
    r2 = await ac.post(
        "/api/v1/rules",
        headers={"X-CSRF-Token": csrf},
        json={
            "name": "Allow AirPlay General",
            "action": "allow",
            "source_interfaces": ["eg"],
            "target_interfaces": ["og"],
            "service_types": ["_airplay._tcp"],
            "last_match": True,
        },
    )
    assert r2.status_code == 201
    assert r2.json()["priority"] > r1.json()["priority"]
    assert r2.json()["last_match"] is True

    # Editing without priority keeps existing order position
    r2_edit = await ac.put(
        f"/api/v1/rules/{r2.json()['id']}",
        headers={"X-CSRF-Token": csrf},
        json={
            "name": "Allow AirPlay General Updated",
            "description": "Broad rule using last_match",
            "action": "allow",
            "source_interfaces": ["eg"],
            "target_interfaces": ["og"],
            "service_types": ["_airplay._tcp"],
            "last_match": True,
        },
    )
    assert r2_edit.status_code == 200
    assert r2_edit.json()["priority"] == r2.json()["priority"]

    # Drag-and-drop reorder puts broad Last-match Allow FIRST and specific Block SECOND
    reorder = await ac.post(
        "/api/v1/rules/reorder",
        headers={"X-CSRF-Token": csrf},
        json={"rule_ids": [r2.json()["id"], r1.json()["id"]]},
    )
    assert reorder.status_code == 200
    assert [r["id"] for r in reorder.json()] == [r2.json()["id"], r1.json()["id"]]

    # Evaluate real packets: Apple TV allowed by Rule 1 (last_match), Nobara blocked by Rule 2!
    def _airplay_for(inst: str, host: str, ip: str) -> bytes:
        p = DNSRecord(header=DNSHeader(id=0, qr=1, aa=1))
        fq_inst = f"{inst}._airplay._tcp.local."
        p.add_answer(RR("_airplay._tcp.local.", QTYPE.PTR, ttl=120, rdata=PTR(fq_inst)))
        p.add_ar(RR(fq_inst, QTYPE.SRV, ttl=120, rdata=SRV(0, 0, 7000, host)))
        p.add_ar(RR(host, QTYPE.A, ttl=120, rdata=A(ip)))
        return p.pack()

    reflector = app_instance.state.reflector
    res_tv = await reflector.process_packet(
        _airplay_for("AppleTV", "appletv.local.", "10.0.2.80"),
        "eg",
        "10.0.2.80",
        active_interfaces=["eg", "og"],
    )
    assert "og" in res_tv["forwarded"]

    res_nobara = await reflector.process_packet(
        _airplay_for("NobaraPipewire", "nobara-pc.local.", "10.0.2.81"),
        "eg",
        "10.0.2.81",
        active_interfaces=["eg", "og"],
    )
    assert res_nobara["forwarded"] == {}
