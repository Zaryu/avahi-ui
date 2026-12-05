"""Tests for Avahi daemon config, diff/rollback, static services XML, hosts, and interfaces."""

from __future__ import annotations

from typing import Any

from httpx import AsyncClient

from app.avahi.network import parse_ip_json


async def test_avahi_config_diff_apply_rollback_and_auto_rollback_on_failure(
    app_instance: Any,
    admin_client: tuple[AsyncClient, dict[str, Any]],
) -> None:
    ac, auth = admin_client
    csrf = auth["csrf_token"]

    # Initial config read
    get_resp = await ac.get("/api/v1/mdns/config")
    assert get_resp.status_code == 200
    sections = get_resp.json()["sections"]
    sections["server"]["host-name"] = "mdns-gateway"

    diff_resp = await ac.post(
        "/api/v1/mdns/config/diff",
        headers={"X-CSRF-Token": csrf},
        json={"sections": sections},
    )
    assert diff_resp.status_code == 200
    assert "+host-name=mdns-gateway" in diff_resp.json()["diff"]

    put_resp = await ac.put(
        "/api/v1/mdns/config",
        headers={"X-CSRF-Token": csrf},
        json={"sections": sections, "reload_service": True},
    )
    assert put_resp.status_code == 200
    backup_id = put_resp.json()["backup_id"]
    assert put_resp.json()["sections"]["server"]["host-name"] == "mdns-gateway"

    # Simulate reload failure -> automatic rollback to previous config
    app_instance.state.systemd_controller.set_mock_reload_failure(True)
    sections_bad = dict(sections)
    sections_bad["server"] = dict(sections["server"], **{"host-name": "broken-host"})
    fail_resp = await ac.put(
        "/api/v1/mdns/config",
        headers={"X-CSRF-Token": csrf},
        json={"sections": sections_bad, "reload_service": True},
    )
    assert fail_resp.status_code == 500
    assert "rolled back" in fail_resp.json()["detail"].lower()

    after_fail = await ac.get("/api/v1/mdns/config")
    assert after_fail.json()["sections"]["server"]["host-name"] == "mdns-gateway"

    # Manual rollback to original backup
    app_instance.state.systemd_controller.set_mock_reload_failure(False)
    rb = await ac.post(
        f"/api/v1/mdns/config/rollback/{backup_id}",
        headers={"X-CSRF-Token": csrf},
    )
    assert rb.status_code == 200
    assert "host-name" not in rb.json()["sections"]["server"]


async def test_static_services_xml_xxe_and_hosts_crud(
    admin_client: tuple[AsyncClient, dict[str, Any]],
) -> None:
    ac, auth = admin_client
    csrf = auth["csrf_token"]

    # Create valid structured static service
    create_svc = await ac.post(
        "/api/v1/mdns/static-services",
        headers={"X-CSRF-Token": csrf},
        json={
            "slug": "office-printer",
            "enabled": True,
            "name": "Office Printer on %h",
            "services": [
                {"type": "_ipp._tcp", "port": 631, "txt_records": ["rp=printers/office"]}
            ],
        },
    )
    assert create_svc.status_code == 201
    assert create_svc.json()["enabled"] is True

    # XXE / Entity injection is rejected
    xxe_xml = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        "<service-group><name>&xxe;</name>"
        "<service><type>_http._tcp</type><port>80</port></service></service-group>"
    )
    bad_svc = await ac.post(
        "/api/v1/mdns/static-services",
        headers={"X-CSRF-Token": csrf},
        json={"slug": "xxe-test", "raw_xml": xxe_xml},
    )
    assert bad_svc.status_code == 422

    # Path traversal slug is rejected
    traversal = await ac.post(
        "/api/v1/mdns/static-services",
        headers={"X-CSRF-Token": csrf},
        json={
            "slug": "../escape",
            "name": "bad",
            "services": [{"type": "_http._tcp", "port": 80}],
        },
    )
    assert traversal.status_code == 422

    # Disable and delete static service
    disable = await ac.put(
        "/api/v1/mdns/static-services/office-printer",
        headers={"X-CSRF-Token": csrf},
        json={
            "slug": "office-printer",
            "enabled": False,
            "name": "Office Printer on %h",
            "services": [{"type": "_ipp._tcp", "port": 631, "txt_records": []}],
        },
    )
    assert disable.status_code == 200
    assert disable.json()["filename"] == "office-printer.service.disabled"

    delete = await ac.delete(
        "/api/v1/mdns/static-services/office-printer",
        headers={"X-CSRF-Token": csrf},
    )
    assert delete.status_code == 200

    # Static hosts CRUD
    hosts_put = await ac.put(
        "/api/v1/mdns/static-hosts",
        headers={"X-CSRF-Token": csrf},
        json={"hosts": [{"ip": "192.168.20.50", "hostname": "nas.local"}]},
    )
    assert hosts_put.status_code == 200
    assert hosts_put.json()[0]["hostname"] == "nas.local"


def test_parse_ip_json_with_vlan_tags() -> None:
    addr_json = (
        '[{"ifindex":2,"ifname":"eth0","flags":["BROADCAST","MULTICAST","UP"],"mtu":1500,'
        '"operstate":"UP","address":"aa:bb:cc:dd:ee:01",'
        '"addr_info":[{"family":"inet","local":"192.168.10.2","prefixlen":24}]},'
        '{"ifindex":3,"ifname":"eth0.20","flags":["BROADCAST","MULTICAST","UP"],"mtu":1500,'
        '"operstate":"UP","address":"aa:bb:cc:dd:ee:01",'
        '"addr_info":[{"family":"inet","local":"192.168.20.2","prefixlen":24}]}]'
    )
    link_json = (
        '[{"ifname":"eth0.20","linkinfo":{"info_kind":"vlan","info_data":{"id":20}}}]'
    )
    parsed = parse_ip_json(addr_json, link_json)
    assert len(parsed) == 2
    assert parsed[1].vlan_id == 20
    assert parsed[1].is_usable_for_mdns is True
