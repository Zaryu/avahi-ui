"""Allowlisted systemd control and journalctl log viewer for avahi-daemon."""

from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass
from datetime import UTC, datetime


class SystemdControlError(Exception):
    """Raised when an invalid or failed systemd operation occurs."""


ALLOWED_ACTIONS = frozenset({"start", "stop", "restart", "reload"})


@dataclass
class AvahiServiceStatus:
    active: bool
    active_state: str
    sub_state: str
    main_pid: int | None
    started_at: str | None
    uptime_seconds: int | None
    mock_mode: bool


@dataclass
class CommandResult:
    ok: bool
    action: str
    stdout: str
    stderr: str
    return_code: int


class SystemdAvahiController:
    """Safely controls avahi-daemon via allowlisted subprocess invocations."""

    def __init__(self, *, mock_system: bool = False) -> None:
        self.mock_system = mock_system
        self._mock_active = True
        self._mock_started_at = datetime.now(UTC)
        self._mock_reload_should_fail = False
        self._mock_logs: list[str] = [
            "avahi-daemon[1024]: Server startup complete. Host name is avahi-lxc.local.",
            "avahi-daemon[1024]: Joining mDNS multicast group on interface eth0.IPv4.",
            "avahi-daemon[1024]: Joining mDNS multicast group on interface eth1.IPv4.",
        ]

    def set_mock_reload_failure(self, should_fail: bool) -> None:
        """Test helper for simulating reload failure & triggering config rollback."""
        self._mock_reload_should_fail = should_fail

    async def _run_exec(
        self, argv: list[str], timeout_seconds: float = 10.0
    ) -> tuple[int, str, str]:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout_seconds)
        except TimeoutError as exc:
            proc.kill()
            await proc.communicate()
            raise SystemdControlError(f"Command timed out: {argv[0]}") from exc
        return (
            proc.returncode or 0,
            out_b.decode("utf-8", errors="replace"),
            err_b.decode("utf-8", errors="replace"),
        )

    async def get_status(self) -> AvahiServiceStatus:
        if self.mock_system:
            uptime = (
                int((datetime.now(UTC) - self._mock_started_at).total_seconds())
                if self._mock_active
                else 0
            )
            return AvahiServiceStatus(
                active=self._mock_active,
                active_state="active" if self._mock_active else "inactive",
                sub_state="running" if self._mock_active else "dead",
                main_pid=1024 if self._mock_active else None,
                started_at=self._mock_started_at.isoformat() if self._mock_active else None,
                uptime_seconds=uptime if self._mock_active else None,
                mock_mode=True,
            )

        try:
            rc, stdout, _stderr = await self._run_exec(
                [
                    "systemctl",
                    "show",
                    "avahi-daemon",
                    "-p",
                    "ActiveState",
                    "-p",
                    "SubState",
                    "-p",
                    "MainPID",
                    "-p",
                    "ExecMainStartTimestamp",
                    "--no-pager",
                ]
            )
        except FileNotFoundError:
            return AvahiServiceStatus(
                active=False,
                active_state="unavailable",
                sub_state="unknown",
                main_pid=None,
                started_at=None,
                uptime_seconds=None,
                mock_mode=False,
            )

        if rc != 0:
            return AvahiServiceStatus(
                active=False,
                active_state="unknown",
                sub_state="unknown",
                main_pid=None,
                started_at=None,
                uptime_seconds=None,
                mock_mode=False,
            )

        props: dict[str, str] = {}
        for line in stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                props[k.strip()] = v.strip()

        active_state = props.get("ActiveState", "unknown")
        sub_state = props.get("SubState", "unknown")
        pid_raw = props.get("MainPID", "0")
        pid = int(pid_raw) if pid_raw.isdigit() and int(pid_raw) > 0 else None
        started_raw = props.get("ExecMainStartTimestamp") or None
        uptime_seconds: int | None = None
        if started_raw and active_state == "active":
            try:
                # Try parsing systemd timestamp if ISO-ish or standard
                parsed = datetime.strptime(started_raw, "%a %Y-%m-%d %H:%M:%S %Z")
                uptime_seconds = max(0, int((datetime.now() - parsed).total_seconds()))
            except ValueError:
                uptime_seconds = None

        return AvahiServiceStatus(
            active=(active_state == "active"),
            active_state=active_state,
            sub_state=sub_state,
            main_pid=pid,
            started_at=started_raw,
            uptime_seconds=uptime_seconds,
            mock_mode=False,
        )

    async def control(self, action: str) -> CommandResult:
        if action not in ALLOWED_ACTIONS:
            raise SystemdControlError(f"Unsupported action: {action}")

        if self.mock_system:
            if action in {"reload", "restart"} and self._mock_reload_should_fail:
                self._mock_logs.append(f"mock: avahi-daemon {action} failed (simulated).")
                return CommandResult(
                    ok=False,
                    action=action,
                    stdout="",
                    stderr=f"Simulated avahi-daemon {action} failure",
                    return_code=1,
                )
            if action == "stop":
                self._mock_active = False
            elif action in {"start", "restart"}:
                self._mock_active = True
                self._mock_started_at = datetime.now(UTC)
            elif action == "reload":
                self._mock_active = True
            self._mock_logs.append(f"mock: avahi-daemon {action} succeeded.")
            return CommandResult(
                ok=True,
                action=action,
                stdout=f"avahi-daemon {action} ok",
                stderr="",
                return_code=0,
            )

        argv = ["/usr/bin/systemctl", action, "avahi-daemon"]
        rc, stdout, stderr = await self._run_exec(argv, timeout_seconds=15.0)
        if rc != 0 and os.geteuid() != 0:
            # Fallback for setups using sudoers instead of Polkit
            fallback_argv = ["/usr/bin/sudo", "-n", "/usr/bin/systemctl", action, "avahi-daemon"]
            f_rc, f_out, f_err = await self._run_exec(fallback_argv, timeout_seconds=15.0)
            if f_rc == 0:
                rc, stdout, stderr = f_rc, f_out, f_err
        return CommandResult(
            ok=(rc == 0),
            action=action,
            stdout=stdout.strip(),
            stderr=stderr.strip(),
            return_code=rc,
        )

    async def get_logs(self, lines: int = 100) -> list[str]:
        clamped = max(1, min(lines, 500))
        if self.mock_system:
            return self._mock_logs[-clamped:]
        try:
            rc, stdout, stderr = await self._run_exec(
                [
                    "journalctl",
                    "-u",
                    "avahi-daemon",
                    "-n",
                    str(clamped),
                    "--no-pager",
                    "-o",
                    "short-iso",
                ]
            )
        except FileNotFoundError:
            return ["journalctl unavailable on this host."]
        if rc != 0:
            return [stderr.strip() or "Failed to read journalctl logs for avahi-daemon."]
        return stdout.splitlines()
