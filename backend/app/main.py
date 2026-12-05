"""FastAPI application factory, lifespan orchestration, and SPA static serving."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func, select

from app.api import auth as auth_router
from app.api import dashboard as dashboard_router
from app.api import mdns as mdns_router
from app.api import rules as rules_router
from app.api import settings as settings_router
from app.auth.oidc import OidcService
from app.auth.rate_limit import LoginRateLimiter
from app.avahi.config_manager import AvahiConfigManager
from app.avahi.dbus_browser import AvahiLiveBrowser
from app.avahi.network import NetworkInterfaceService
from app.avahi.services_manager import AvahiStaticManager
from app.avahi.systemd_control import SystemdAvahiController
from app.config import BootstrapTokenManager, SecretBox, Settings, get_settings
from app.db.database import create_engine_and_sessionmaker, run_migrations
from app.db.models import AppSetting, OidcProvider, User
from app.db.retention import prune_old_data
from app.mdns_filter.event_bus import EventBus
from app.mdns_filter.nftables import NftablesController
from app.mdns_filter.reflector import MdnsPolicyReflector
from app.security.redaction import SecurityHeadersMiddleware, install_log_redaction
from app.web_ui import WebUiServerController

logger = logging.getLogger(__name__)


async def _seed_defaults(app: FastAPI, settings: Settings, secret_box: SecretBox) -> None:
    async with app.state.session_factory() as db:
        for key, default_val in (
            ("filter_mode", "policy_reflector"),
            ("default_policy", "allow"),
        ):
            existing = (
                await db.execute(select(AppSetting).where(AppSetting.key == key))
            ).scalar_one_or_none()
            if existing is None:
                db.add(AppSetting(key=key, value_json=default_val))

        user_count = (await db.execute(select(func.count(User.id)))).scalar_one()
        if user_count == 0:
            app.state.bootstrap_mgr.ensure_token()

        # Optional initial OIDC seeding from env when no provider row exists
        existing_oidc = (await db.execute(select(OidcProvider))).scalar_one_or_none()
        if existing_oidc is None and settings.oidc_issuer_url and settings.oidc_client_id:
            secret_enc = (
                secret_box.encrypt(settings.oidc_client_secret)
                if settings.oidc_client_secret
                else None
            )
            db.add(
                OidcProvider(
                    enabled=True,
                    display_name=settings.oidc_display_name or "OIDC SSO",
                    issuer_url=settings.oidc_issuer_url.strip().rstrip("/"),
                    client_id=settings.oidc_client_id.strip(),
                    client_secret_enc=secret_enc,
                )
            )
        await db.commit()


async def _retention_loop(app: FastAPI) -> None:
    while True:
        await asyncio.sleep(3600)
        try:
            async with app.state.session_factory() as db:
                await prune_old_data(db, engine=app.state.engine)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Retention pruning tick failed: %s", exc)


def create_app(
    settings: Settings | None = None,
    *,
    oidc_transport: httpx.AsyncBaseTransport | None = None,
    web_ui_controller: WebUiServerController | None = None,
) -> FastAPI:
    """Create and configure the Avahi-UI FastAPI application."""
    cfg = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        install_log_redaction()
        cfg.ensure_directories()
        await run_migrations(cfg.resolved_db_url)
        engine, session_factory = create_engine_and_sessionmaker(cfg.resolved_db_url)

        secret_box = SecretBox(cfg.config_dir / "master.key")
        bootstrap_mgr = BootstrapTokenManager(cfg.config_dir / "bootstrap.token")
        event_bus = EventBus()
        systemd_ctrl = SystemdAvahiController(mock_system=cfg.mock_system)
        network_svc = NetworkInterfaceService(mock_system=cfg.mock_system)
        avahi_cfg_mgr = AvahiConfigManager(
            avahi_dir=cfg.avahi_dir,
            backup_dir=cfg.backup_dir,
            systemd=systemd_ctrl,
        )
        avahi_static_mgr = AvahiStaticManager(avahi_dir=cfg.avahi_dir)
        avahi_browser = AvahiLiveBrowser(
            session_factory=session_factory,
            mock_system=cfg.mock_system,
            event_bus=event_bus,
        )
        reflector = MdnsPolicyReflector(
            session_factory=session_factory,
            network_service=network_svc,
            event_bus=event_bus,
            enable_sockets=cfg.enable_reflector_sockets and not cfg.mock_system,
        )
        oidc_service = OidcService(secret_box=secret_box, transport=oidc_transport)
        nftables = NftablesController(mock_system=cfg.mock_system)

        app.state.settings = cfg
        app.state.engine = engine
        app.state.session_factory = session_factory
        app.state.secret_box = secret_box
        app.state.bootstrap_mgr = bootstrap_mgr
        app.state.rate_limiter = LoginRateLimiter()
        app.state.event_bus = event_bus
        app.state.systemd_controller = systemd_ctrl
        app.state.network_service = network_svc
        app.state.avahi_config_mgr = avahi_cfg_mgr
        app.state.avahi_static_mgr = avahi_static_mgr
        app.state.avahi_browser = avahi_browser
        app.state.reflector = reflector
        app.state.oidc_service = oidc_service
        app.state.nftables = nftables
        app.state.web_ui_controller = web_ui_controller

        await _seed_defaults(app, cfg, secret_box)
        await avahi_browser.start()
        await reflector.start()
        prune_task = asyncio.create_task(_retention_loop(app), name="avahi-ui-retention")

        try:
            yield
        finally:
            prune_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await prune_task
            event_bus.close_all()
            await reflector.stop()
            await avahi_browser.stop()
            await engine.dispose()

    app = FastAPI(
        title="Avahi-UI",
        version="0.1.0",
        lifespan=lifespan,
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )
    app.add_middleware(SecurityHeadersMiddleware)

    @app.get("/healthz", tags=["health"])
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    app.include_router(auth_router.router, prefix="/api/v1")
    app.include_router(dashboard_router.router, prefix="/api/v1")
    app.include_router(mdns_router.router, prefix="/api/v1")
    app.include_router(rules_router.router, prefix="/api/v1")
    app.include_router(settings_router.router, prefix="/api/v1")

    static_dir = cfg.resolved_static_dir
    if static_dir is not None:
        assets_dir = static_dir / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        index_html = static_dir / "index.html"

        static_resolved = static_dir.resolve()

        @app.get("/{full_path:path}", include_in_schema=False)
        async def spa_fallback(full_path: str) -> FileResponse:
            if full_path.startswith("api/") or full_path == "healthz":
                raise HTTPException(status_code=404, detail="Not found")
            candidate: Path = (static_resolved / full_path).resolve()
            is_file = await asyncio.to_thread(candidate.is_file)
            if full_path and is_file and static_resolved in candidate.parents:
                return FileResponse(candidate)
            return FileResponse(index_html)

    return app


app = create_app()
