"""Tests for first-run setup, Argon2id password auth, RBAC, CSRF, rate limiting, and CLI."""

from __future__ import annotations

from pathlib import Path

from httpx import ASGITransport, AsyncClient

from app.cli import main as cli_main
from app.config import Settings
from tests.conftest import make_test_secret


async def test_setup_bootstrap_and_password_login(
    client: AsyncClient, test_settings: Settings
) -> None:
    status_resp = await client.get("/api/v1/auth/status")
    assert status_resp.status_code == 200
    assert status_resp.json()["setup_required"] is True

    token_path = test_settings.config_dir / "bootstrap.token"
    assert token_path.is_file()
    bootstrap_token = token_path.read_text(encoding="utf-8").strip()
    admin_pw = make_test_secret("Adm")

    # Wrong token is rejected
    bad_setup = await client.post(
        "/api/v1/auth/setup",
        json={
            "bootstrap_token": "wrong-token",
            "username": "admin",
            "password": admin_pw,
        },
    )
    assert bad_setup.status_code == 403

    # Valid token completes setup and removes bootstrap.token
    good_setup = await client.post(
        "/api/v1/auth/setup",
        json={
            "bootstrap_token": bootstrap_token,
            "username": "admin",
            "password": admin_pw,
        },
    )
    assert good_setup.status_code == 200
    assert not token_path.exists()
    csrf = good_setup.json()["csrf_token"]

    # Second setup attempt fails with 409
    repeat_setup = await client.post(
        "/api/v1/auth/setup",
        json={
            "bootstrap_token": bootstrap_token,
            "username": "admin2",
            "password": admin_pw,
        },
    )
    assert repeat_setup.status_code == 409

    # Authenticated /auth/me works
    me = await client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json()["user"]["username"] == "admin"

    # Logout without CSRF fails with 403
    bad_logout = await client.post("/api/v1/auth/logout")
    assert bad_logout.status_code == 403

    # Logout with CSRF revokes session
    ok_logout = await client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
    assert ok_logout.status_code == 200
    assert (await client.get("/api/v1/auth/me")).status_code == 401

    # Login with password works
    login_resp = await client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": admin_pw},
    )
    assert login_resp.status_code == 200
    assert login_resp.json()["user"]["role"] == "admin"


async def test_rbac_viewer_cannot_mutate_and_csrf_enforced(
    app_instance: object,
    admin_client: tuple[AsyncClient, dict[str, object]],
) -> None:
    admin_ac, auth_info = admin_client
    csrf = str(auth_info["csrf_token"])
    viewer_pw = make_test_secret("Viewer")

    create_resp = await admin_ac.post(
        "/api/v1/users",
        headers={"X-CSRF-Token": csrf},
        json={"username": "readonly", "password": viewer_pw, "role": "viewer"},
    )
    assert create_resp.status_code == 201

    # Separate client for viewer
    async with AsyncClient(
        transport=ASGITransport(app=app_instance), base_url="http://testserver"
    ) as viewer_ac:
        login = await viewer_ac.post(
            "/api/v1/auth/login",
            json={"username": "readonly", "password": viewer_pw},
        )
        assert login.status_code == 200
        v_csrf = login.json()["csrf_token"]

        # Viewer can read dashboard and rules
        assert (await viewer_ac.get("/api/v1/dashboard/summary")).status_code == 200
        assert (await viewer_ac.get("/api/v1/rules")).status_code == 200

        # Viewer cannot create rules or control Avahi
        deny_rule = await viewer_ac.post(
            "/api/v1/rules",
            headers={"X-CSRF-Token": v_csrf},
            json={"name": "nope", "action": "allow"},
        )
        assert deny_rule.status_code == 403
        deny_svc = await viewer_ac.post(
            "/api/v1/mdns/service/reload",
            headers={"X-CSRF-Token": v_csrf},
        )
        assert deny_svc.status_code == 403


async def test_login_rate_limiting(admin_client: tuple[AsyncClient, dict[str, object]]) -> None:
    ac, _ = admin_client
    wrong_pw = make_test_secret("Wrong")
    for _ in range(8):
        r = await ac.post("/api/v1/auth/login", json={"username": "admin", "password": wrong_pw})
        assert r.status_code == 401

    blocked = await ac.post("/api/v1/auth/login", json={"username": "admin", "password": wrong_pw})
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers


def test_cli_admin_lifecycle(tmp_path: Path, monkeypatch: object) -> None:
    data_dir = tmp_path / "data"
    config_dir = tmp_path / "config"
    avahi_dir = tmp_path / "avahi"
    monkeypatch.setenv("ZEROGATE_DATA_DIR", str(data_dir))  # type: ignore[attr-defined]
    monkeypatch.setenv("ZEROGATE_CONFIG_DIR", str(config_dir))  # type: ignore[attr-defined]
    monkeypatch.setenv("ZEROGATE_AVAHI_DIR", str(avahi_dir))  # type: ignore[attr-defined]

    pw1 = make_test_secret("Cli1")
    pw2 = make_test_secret("Cli2")
    assert cli_main(["check-config"]) == 0
    assert (config_dir / "master.key").is_file()
    assert cli_main(["create-admin", "--username", "cliadmin", "--password", pw1]) == 0
    assert cli_main(["reset-password", "--username", "cliadmin", "--password", pw2]) == 0
    assert cli_main(["enable-local-auth"]) == 0
    cfg = Settings(data_dir=data_dir, config_dir=config_dir, avahi_dir=avahi_dir)
    assert cfg.resolved_db_path.is_file()


def test_settings_env_prefix_precedence(monkeypatch: object) -> None:
    monkeypatch.delenv("ZEROGATE_PORT", raising=False)  # type: ignore[attr-defined]
    monkeypatch.setenv("AVAHI_UI_PORT", "9090")  # type: ignore[attr-defined]
    assert Settings().port == 9090

    monkeypatch.setenv("ZEROGATE_PORT", "7070")  # type: ignore[attr-defined]
    assert Settings().port == 7070
