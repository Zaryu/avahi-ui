"""Uvicorn server runner supporting dynamic Web UI interface rebinding."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import uvicorn

from app.config import Settings, get_settings
from app.db.database import create_engine_and_sessionmaker, run_migrations
from app.main import create_app
from app.web_ui import (
    WebUiServerController,
    bind_web_ui_sockets_with_retry,
    get_web_ui_settings,
)

logger = logging.getLogger(__name__)


async def serve_forever(settings: Settings | None = None) -> None:
    """Start ZeroGate Uvicorn server and rebind sockets dynamically when requested."""
    cfg = settings or get_settings()
    cfg.ensure_directories()
    await run_migrations(cfg.resolved_db_url)

    while True:
        engine, session_factory = create_engine_and_sessionmaker(cfg.resolved_db_url)
        try:
            async with session_factory() as db:
                web_cfg = await get_web_ui_settings(db, cfg)
        finally:
            await engine.dispose()

        bind_result = await bind_web_ui_sockets_with_retry(cfg, web_cfg)
        for warning in bind_result.warnings:
            logger.warning("Web UI listener warning: %s", warning)
        logger.info("Binding ZeroGate Web UI on: %s", ", ".join(bind_result.active_bindings))

        controller = WebUiServerController()
        app = create_app(cfg, web_ui_controller=controller)
        uvicorn_cfg = uvicorn.Config(
            app=app,
            host=cfg.host,
            port=cfg.port,
            log_level=cfg.log_level.lower(),
            timeout_graceful_shutdown=2,
        )
        server = uvicorn.Server(uvicorn_cfg)

        def _before_rebind(target_app: Any = app) -> None:
            event_bus = getattr(target_app.state, "event_bus", None)
            if event_bus is not None:
                event_bus.close_all()

        controller.attach(server, bind_result, on_before_rebind=_before_rebind)
        try:
            await server.serve(sockets=bind_result.sockets)
        finally:
            bind_result.close_all()

        if not controller.rebind_requested:
            break
        logger.info("Rebinding ZeroGate Web UI HTTP listeners with updated interface settings...")


def main() -> int:
    """Entry point for the ZeroGate HTTP server process."""
    logging.basicConfig(level=logging.INFO)
    asyncio.run(serve_forever())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
