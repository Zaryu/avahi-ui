"""Administrative recovery and setup CLI (zerogate-ctl)."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import sys

from sqlalchemy import select, update

from app.auth.passwords import hash_password, validate_password_strength
from app.config import BootstrapTokenManager, SecretBox, Settings
from app.db.database import create_engine_and_sessionmaker, run_migrations
from app.db.models import AuditLog, OidcProvider, User
from app.web_ui import normalize_web_ui_config, save_web_ui_settings


async def _cmd_create_admin(settings: Settings, username: str, password: str | None) -> int:
    if not password:
        password = getpass.getpass("New admin password: ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("Passwords do not match.", file=sys.stderr)
            return 1
    err = validate_password_strength(password)
    if err:
        print(err, file=sys.stderr)
        return 1

    settings.ensure_directories()
    await run_migrations(settings.resolved_db_url)
    engine, session_factory = create_engine_and_sessionmaker(settings.resolved_db_url)
    try:
        async with session_factory() as db:
            existing = (
                await db.execute(select(User).where(User.username == username))
            ).scalar_one_or_none()
            if existing is not None:
                print(f"User '{username}' already exists.", file=sys.stderr)
                return 1
            user = User(
                username=username.strip().lower(),
                password_hash=hash_password(password),
                role="admin",
                auth_source="local",
                is_active=True,
            )
            db.add(user)
            db.add(
                AuditLog(
                    actor_username="cli:zerogate-ctl",
                    event_type="admin_created",
                    target=user.username,
                    details_json={"source": "cli"},
                )
            )
            await db.commit()
        BootstrapTokenManager(settings.config_dir / "bootstrap.token").clear()
        print(f"Created admin user '{username}'.")
        return 0
    finally:
        await engine.dispose()


async def _cmd_reset_password(settings: Settings, username: str, password: str | None) -> int:
    if not password:
        password = getpass.getpass(f"New password for {username}: ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("Passwords do not match.", file=sys.stderr)
            return 1
    err = validate_password_strength(password)
    if err:
        print(err, file=sys.stderr)
        return 1

    settings.ensure_directories()
    await run_migrations(settings.resolved_db_url)
    engine, session_factory = create_engine_and_sessionmaker(settings.resolved_db_url)
    try:
        async with session_factory() as db:
            user = (
                await db.execute(select(User).where(User.username == username))
            ).scalar_one_or_none()
            if user is None:
                print(f"User '{username}' not found.", file=sys.stderr)
                return 1
            user.password_hash = hash_password(password)
            user.auth_source = "local"
            user.is_active = True
            db.add(
                AuditLog(
                    actor_username="cli:zerogate-ctl",
                    event_type="password_reset",
                    target=user.username,
                    details_json={"source": "cli"},
                )
            )
            await db.commit()
        print(f"Updated password for '{username}'.")
        return 0
    finally:
        await engine.dispose()


async def _cmd_enable_local_auth(settings: Settings) -> int:
    settings.ensure_directories()
    await run_migrations(settings.resolved_db_url)
    engine, session_factory = create_engine_and_sessionmaker(settings.resolved_db_url)
    try:
        async with session_factory() as db:
            await db.execute(update(OidcProvider).values(disable_local_login=False))
            db.add(
                AuditLog(
                    actor_username="cli:zerogate-ctl",
                    event_type="enable_local_auth",
                    target="oidc_providers",
                    details_json={"disable_local_login": False},
                )
            )
            await db.commit()
        print("Local password authentication re-enabled.")
        return 0
    finally:
        await engine.dispose()


def _cmd_show_bootstrap_token(settings: Settings) -> int:
    mgr = BootstrapTokenManager(settings.config_dir / "bootstrap.token")
    if not mgr.exists():
        print("No pending bootstrap token (initial setup may already be complete).")
        return 1
    print(mgr.ensure_token())
    return 0


def _cmd_check_config(settings: Settings) -> int:
    settings.ensure_directories()
    SecretBox(settings.config_dir / "master.key")
    print(f"data_dir={settings.data_dir}")
    print(f"config_dir={settings.config_dir}")
    print(f"avahi_dir={settings.avahi_dir}")
    print(f"db_url={settings.resolved_db_url}")
    print("Configuration and master key check OK.")
    return 0


async def _cmd_set_web_interface(
    settings: Settings,
    interfaces: list[str],
    *,
    bind_all: bool,
    allow_loopback: bool,
) -> int:
    try:
        cfg = normalize_web_ui_config(bind_all, interfaces, allow_loopback)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    settings.ensure_directories()
    await run_migrations(settings.resolved_db_url)
    engine, session_factory = create_engine_and_sessionmaker(settings.resolved_db_url)
    try:
        async with session_factory() as db:
            await save_web_ui_settings(db, cfg)
            db.add(
                AuditLog(
                    actor_username="cli:zerogate-ctl",
                    event_type="web_ui_settings_updated",
                    target="app_settings",
                    details_json=cfg.to_dict(),
                )
            )
            await db.commit()
    finally:
        await engine.dispose()

    if cfg.bind_all:
        print("Web UI interface binding reset to All Interfaces (*).")
    else:
        targets = ", ".join([*cfg.interfaces, *(["lo"] if cfg.allow_loopback else [])])
        print(f"Web UI interface binding restricted to: {targets}")
    print("Restart zerogate to apply: systemctl restart zerogate")
    return 0


async def _cmd_reset_web_interface(settings: Settings) -> int:
    return await _cmd_set_web_interface(settings, [], bind_all=True, allow_loopback=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="zerogate-ctl", description="ZeroGate management CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_create = sub.add_parser("create-admin", help="Create a local administrator account")
    p_create.add_argument("--username", required=True)
    p_create.add_argument("--password", default=None)

    p_reset = sub.add_parser("reset-password", help="Reset a local user's password")
    p_reset.add_argument("--username", required=True)
    p_reset.add_argument("--password", default=None)

    sub.add_parser("enable-local-auth", help="Emergency re-enable local password login")
    sub.add_parser("show-bootstrap-token", help="Print the first-run setup bootstrap token")
    sub.add_parser("check-config", help="Validate runtime directories and master key")

    p_web = sub.add_parser(
        "set-web-interface",
        help="Restrict Web UI HTTP listener to specific interface(s)",
    )
    p_web.add_argument("interfaces", nargs="*", help="Interface name(s), e.g. eth0 eth1")
    p_web.add_argument("--all", action="store_true", help="Listen on all interfaces (*)")
    p_web.add_argument(
        "--no-loopback",
        action="store_true",
        help="Do not automatically also bind loopback (lo)",
    )
    sub.add_parser("reset-web-interface", help="Reset Web UI listener to all interfaces (*)")

    args = parser.parse_args(argv)
    settings = Settings()

    if args.command == "create-admin":
        return asyncio.run(_cmd_create_admin(settings, args.username, args.password))
    if args.command == "reset-password":
        return asyncio.run(_cmd_reset_password(settings, args.username, args.password))
    if args.command == "enable-local-auth":
        return asyncio.run(_cmd_enable_local_auth(settings))
    if args.command == "show-bootstrap-token":
        return _cmd_show_bootstrap_token(settings)
    if args.command == "check-config":
        return _cmd_check_config(settings)
    if args.command == "set-web-interface":
        return asyncio.run(
            _cmd_set_web_interface(
                settings,
                list(args.interfaces),
                bind_all=bool(args.all),
                allow_loopback=not bool(args.no_loopback),
            )
        )
    if args.command == "reset-web-interface":
        return asyncio.run(_cmd_reset_web_interface(settings))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
