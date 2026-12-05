"""Tests for Web UI interface binding, kernel sockets, SSE shutdown, and CLI recovery."""

from __future__ import annotations

import asyncio
import socket
from types import SimpleNamespace

from httpx import ASGITransport, AsyncClient

from app.avahi.network import MOCK_INTERFACES, MOCK_LOOPBACK_INTERFACE
from app.cli import _cmd_reset_web_interface, _cmd_set_web_interface
from app.config import Settings
from app.mdns_filter.event_bus import EventBus
from app.web_ui import (
    WebUiBindingConfig,
    WebUiServerController,
    bind_web_ui_sockets,
    detect_request_interface,
)
from tests.conftest import make_test_secret


async def test_web_ui_settings_api_and_rbac(
    app_instance: object,
    admin_client: tuple[AsyncClient, dict[str, object]],
) -> None:
    admin_ac, auth_info = admin_client
    csrf = str(auth_info["csrf_token"])

    # Default state listens on all interfaces
    get_resp = await admin_ac.get("/api/v1/settings/web-ui")
    assert get_resp.status_code == 200
    body = get_resp.json()
    assert body["bind_all"] is True
    assert body["interfaces"] == []
    assert body["allow_loopback"] is True
    assert body["active_interfaces"] == ["*"]

    # Viewer cannot read or update Web UI interface settings
    viewer_pw = make_test_secret("Viewer")
    create_resp = await admin_ac.post(
        "/api/v1/users",
        headers={"X-CSRF-Token": csrf},
        json={"username": "viewer1", "password": viewer_pw, "role": "viewer"},
    )
    assert create_resp.status_code == 201

    async with AsyncClient(
        transport=ASGITransport(app=app_instance), base_url="http://testserver"
    ) as viewer_ac:
        login = await viewer_ac.post(
            "/api/v1/auth/login",
            json={"username": "viewer1", "password": viewer_pw},
        )
        assert login.status_code == 200
        v_csrf = login.json()["csrf_token"]

        assert (await viewer_ac.get("/api/v1/settings/web-ui")).status_code == 403
        assert (
            await viewer_ac.put(
                "/api/v1/settings/web-ui",
                headers={"X-CSRF-Token": v_csrf},
                json={"bind_all": False, "interfaces": ["eth0"], "allow_loopback": True},
            )
        ).status_code == 403

    # Empty restricted configuration is rejected (422)
    empty_resp = await admin_ac.put(
        "/api/v1/settings/web-ui",
        headers={"X-CSRF-Token": csrf},
        json={"bind_all": False, "interfaces": [], "allow_loopback": False},
    )
    assert empty_resp.status_code == 422

    # Unknown interface is rejected (422)
    unknown_resp = await admin_ac.put(
        "/api/v1/settings/web-ui",
        headers={"X-CSRF-Token": csrf},
        json={"bind_all": False, "interfaces": ["wlan99"], "allow_loopback": True},
    )
    assert unknown_resp.status_code == 422

    # Invalid interface syntax is rejected (422)
    invalid_resp = await admin_ac.put(
        "/api/v1/settings/web-ui",
        headers={"X-CSRF-Token": csrf},
        json={"bind_all": False, "interfaces": ["bad/iface!"], "allow_loopback": True},
    )
    assert invalid_resp.status_code == 422

    # Restrict to eth0 + loopback and deduplicate explicit "lo"
    put_resp = await admin_ac.put(
        "/api/v1/settings/web-ui",
        headers={"X-CSRF-Token": csrf},
        json={"bind_all": False, "interfaces": ["eth0", "lo", "eth0"], "allow_loopback": False},
    )
    assert put_resp.status_code == 200
    updated = put_resp.json()
    assert updated["bind_all"] is False
    assert updated["interfaces"] == ["eth0"]
    assert updated["allow_loopback"] is True

    # Verify audit log recorded update
    audit_resp = await admin_ac.get("/api/v1/audit-logs?event_type=web_ui_settings_updated")
    assert audit_resp.status_code == 200
    assert audit_resp.json()["total"] >= 1

    # Loopback-only mode succeeds
    lo_only = await admin_ac.put(
        "/api/v1/settings/web-ui",
        headers={"X-CSRF-Token": csrf},
        json={"bind_all": False, "interfaces": [], "allow_loopback": True},
    )
    assert lo_only.status_code == 200
    assert lo_only.json()["interfaces"] == []
    assert lo_only.json()["allow_loopback"] is True


async def test_web_ui_update_triggers_live_rebind_when_managed(
    app_instance: object,
    admin_client: tuple[AsyncClient, dict[str, object]],
    test_settings: Settings,
) -> None:
    admin_ac, auth_info = admin_client
    csrf = str(auth_info["csrf_token"])

    controller = WebUiServerController()
    fake_server = SimpleNamespace(should_exit=False)
    fake_bind = bind_web_ui_sockets(
        test_settings,
        WebUiBindingConfig(bind_all=False, interfaces=[], allow_loopback=True),
        port_override=0,
    )
    closed_called = False

    def _on_before_rebind() -> None:
        nonlocal closed_called
        closed_called = True

    try:
        controller.attach(fake_server, fake_bind, on_before_rebind=_on_before_rebind)
        app_instance.state.web_ui_controller = controller

        resp = await admin_ac.put(
            "/api/v1/settings/web-ui",
            headers={"X-CSRF-Token": csrf},
            json={"bind_all": False, "interfaces": ["eth1"], "allow_loopback": True},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["rebind_scheduled"] is True
        assert data["restart_required"] is False

        await asyncio.sleep(0.5)
        assert controller.rebind_requested is True
        assert closed_called is True
        assert fake_server.should_exit is True
    finally:
        fake_bind.close_all()
        app_instance.state.web_ui_controller = None


def test_detect_request_interface_matching() -> None:
    ifaces = [MOCK_LOOPBACK_INTERFACE, *MOCK_INTERFACES]

    assert detect_request_interface("192.168.10.2", ifaces) == ("192.168.10.2", "eth0")
    assert detect_request_interface("::ffff:192.168.20.2", ifaces) == ("192.168.20.2", "eth1")
    assert detect_request_interface("fd00:10::2", ifaces) == ("fd00:10::2", "eth0")
    assert detect_request_interface("fe80::be24:11ff:fe0a:3001%eth2", ifaces) == (
        "fe80::be24:11ff:fe0a:3001",
        "eth2",
    )
    assert detect_request_interface("127.0.0.1", ifaces) == ("127.0.0.1", "lo")
    assert detect_request_interface("::1", ifaces) == ("::1", "lo")
    assert detect_request_interface("testserver", ifaces) == (None, None)


def test_bind_web_ui_sockets_loopback_and_fail_closed_fallback(test_settings: Settings) -> None:
    # Bind real listening socket(s) on lo with ephemeral port 0 and connect to verify
    lo_cfg = WebUiBindingConfig(bind_all=False, interfaces=[], allow_loopback=True)
    res = bind_web_ui_sockets(test_settings, lo_cfg, port_override=0)
    try:
        assert res.sockets
        assert res.active_interfaces == ["lo"]
        assert res.fallback_to_loopback is False
        port = int(res.sockets[0].getsockname()[1])
        with socket.create_connection(("127.0.0.1", port), timeout=1.0) as client_sock:
            server_conn, _ = res.sockets[0].accept()
            with server_conn:
                client_sock.sendall(b"ping")
                assert server_conn.recv(4) == b"ping"
    finally:
        res.close_all()

    # Nonexistent interface must fail closed to loopback (lo), NEVER 0.0.0.0
    missing_cfg = WebUiBindingConfig(
        bind_all=False, interfaces=["no_such_nic0"], allow_loopback=False
    )
    fb = bind_web_ui_sockets(test_settings, missing_cfg, port_override=0)
    try:
        assert fb.sockets
        assert fb.fallback_to_loopback is True
        assert fb.active_interfaces == ["lo"]
        assert any("reset-web-interface" in w for w in fb.warnings)
    finally:
        fb.close_all()


async def test_event_bus_close_all_unblocks_subscribers() -> None:
    bus = EventBus()
    stream = bus.subscribe()
    first = await anext(stream)
    assert "connected" in first

    bus.close_all()
    try:
        await anext(stream)
        raise AssertionError("Expected StopAsyncIteration after close_all()")
    except StopAsyncIteration:
        pass


async def test_cli_set_and_reset_web_interface(test_settings: Settings) -> None:
    rc_bad = await _cmd_set_web_interface(test_settings, [], bind_all=False, allow_loopback=False)
    assert rc_bad == 1

    rc_set = await _cmd_set_web_interface(
        test_settings, ["eth0"], bind_all=False, allow_loopback=False
    )
    assert rc_set == 0

    rc_reset = await _cmd_reset_web_interface(test_settings)
    assert rc_reset == 0
