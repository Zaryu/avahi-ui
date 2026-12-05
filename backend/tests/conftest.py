"""Shared pytest fixtures for ZeroGate backend tests."""

from __future__ import annotations

import secrets
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

from app.config import Settings
from app.main import create_app


def make_test_secret(prefix: str = "Pass") -> str:
    """Generate an ephemeral test password/secret at runtime (never hardcoded)."""
    return f"{prefix}-{secrets.token_urlsafe(12)}"


@pytest.fixture
def test_settings(tmp_path: Path) -> Settings:
    data_dir = tmp_path / "data"
    config_dir = tmp_path / "config"
    avahi_dir = tmp_path / "avahi"
    (avahi_dir / "services").mkdir(parents=True, exist_ok=True)
    return Settings(
        data_dir=data_dir,
        config_dir=config_dir,
        avahi_dir=avahi_dir,
        mock_system=True,
        enable_reflector_sockets=False,
        cookie_secure="false",
    )


@pytest.fixture
async def app_instance(test_settings: Settings) -> AsyncIterator[Any]:
    app = create_app(test_settings)
    async with app.router.lifespan_context(app):
        yield app


@pytest.fixture
async def client(app_instance: Any) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app_instance)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest.fixture
async def admin_client(
    client: AsyncClient, test_settings: Settings
) -> AsyncIterator[tuple[AsyncClient, dict[str, Any]]]:
    """Bootstrap initial admin user and yield (authenticated_client, auth_info)."""
    token_path = test_settings.config_dir / "bootstrap.token"
    bootstrap_token = token_path.read_text(encoding="utf-8").strip()
    admin_secret = make_test_secret("Admin")

    resp = await client.post(
        "/api/v1/auth/setup",
        json={
            "bootstrap_token": bootstrap_token,
            "username": "admin",
            "password": admin_secret,
            "email": "admin@local.test",
        },
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    yield client, {"user": data["user"], "csrf_token": data["csrf_token"], "secret": admin_secret}
