"""Web UI network interface binding, validation, socket setup, and live rebind control."""

from __future__ import annotations

import asyncio
import errno
import ipaddress
import logging
import re
import socket
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.avahi.network import InterfaceInfo
from app.config import Settings
from app.db.models import AppSetting

logger = logging.getLogger(__name__)

WEB_UI_SETTING_KEY = "web_ui"
_IFACE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$")
SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)
_RETRYABLE_ERRNOS = frozenset({errno.ENODEV, errno.ENXIO, errno.EADDRNOTAVAIL, errno.EADDRINUSE})


def validate_interface_name(name: str) -> str:
    """Validate and normalize a Linux network interface name."""
    cleaned = name.strip()
    if not _IFACE_NAME_RE.match(cleaned):
        raise ValueError(f"Invalid network interface name: {name!r}")
    return cleaned


@dataclass(slots=True)
class WebUiBindingConfig:
    """Persisted setting controlling which interface(s) serve the Web UI."""

    bind_all: bool = True
    interfaces: list[str] = field(default_factory=list)
    allow_loopback: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "bind_all": self.bind_all,
            "interfaces": list(self.interfaces),
            "allow_loopback": self.allow_loopback,
        }

    @classmethod
    def from_dict(cls, raw: Any, settings: Settings) -> WebUiBindingConfig:
        if isinstance(raw, dict):
            bind_all = bool(raw.get("bind_all", True))
            raw_ifaces = [str(item) for item in (raw.get("interfaces") or []) if str(item).strip()]
            allow_loopback = bool(raw.get("allow_loopback", True))
            try:
                return normalize_web_ui_config(bind_all, raw_ifaces, allow_loopback)
            except ValueError:
                return cls(bind_all=True, interfaces=[], allow_loopback=True)

        env_spec = settings.web_interfaces.strip()
        if env_spec:
            env_ifaces = [part.strip() for part in env_spec.split(",") if part.strip()]
            try:
                return normalize_web_ui_config(False, env_ifaces, True)
            except ValueError:
                logger.warning("Ignoring invalid ZEROGATE_WEB_INTERFACES value: %r", env_spec)

        return cls(bind_all=True, interfaces=[], allow_loopback=True)


def normalize_web_ui_config(
    bind_all: bool,
    interfaces: list[str],
    allow_loopback: bool,
) -> WebUiBindingConfig:
    """Validate and deduplicate a Web UI interface binding configuration."""
    if bind_all:
        return WebUiBindingConfig(bind_all=True, interfaces=[], allow_loopback=True)

    normalized: list[str] = []
    seen: set[str] = set()
    effective_loopback = allow_loopback
    for raw in interfaces:
        iface = validate_interface_name(raw)
        if iface == "lo":
            effective_loopback = True
            continue
        if iface not in seen:
            seen.add(iface)
            normalized.append(iface)

    if not normalized and not effective_loopback:
        raise ValueError(
            "Select at least one interface, enable loopback, or choose All Interfaces."
        )

    return WebUiBindingConfig(
        bind_all=False,
        interfaces=normalized,
        allow_loopback=effective_loopback,
    )


async def get_web_ui_settings(db: AsyncSession, settings: Settings) -> WebUiBindingConfig:
    """Load persisted Web UI interface binding settings (or env/default fallback)."""
    row = (
        await db.execute(select(AppSetting).where(AppSetting.key == WEB_UI_SETTING_KEY))
    ).scalar_one_or_none()
    return WebUiBindingConfig.from_dict(row.value_json if row is not None else None, settings)


async def save_web_ui_settings(
    db: AsyncSession, config: WebUiBindingConfig
) -> WebUiBindingConfig:
    """Persist Web UI interface binding settings to app_settings."""
    row = (
        await db.execute(select(AppSetting).where(AppSetting.key == WEB_UI_SETTING_KEY))
    ).scalar_one_or_none()
    payload = config.to_dict()
    if row is None:
        db.add(AppSetting(key=WEB_UI_SETTING_KEY, value_json=payload))
    else:
        row.value_json = payload
    await db.commit()
    return config


def detect_request_interface(
    local_host: str | None, interfaces: list[InterfaceInfo]
) -> tuple[str | None, str | None]:
    """Identify the local IP and matching network interface handling the current request."""
    if not local_host:
        return None, None

    raw = local_host.strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]

    zone: str | None = None
    if "%" in raw:
        raw, zone_part = raw.split("%", 1)
        if zone_part and not zone_part.isdigit():
            zone = zone_part

    try:
        ip_obj = ipaddress.ip_address(raw)
    except ValueError:
        return None, None

    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    normalized = str(ip_obj)
    if zone and any(iface.name == zone for iface in interfaces):
        return normalized, zone

    for iface in interfaces:
        for cidr in (*iface.ipv4_addresses, *iface.ipv6_addresses):
            addr_part = cidr.split("/", 1)[0]
            try:
                if ipaddress.ip_address(addr_part) == ip_obj:
                    return normalized, iface.name
            except ValueError:
                continue

    if ip_obj.is_loopback:
        return normalized, "lo"

    return normalized, None


@dataclass(slots=True)
class BindResult:
    """Outcome of binding TCP listening sockets for the Web UI."""

    sockets: list[socket.socket]
    active_bindings: list[str]
    active_interfaces: list[str]
    warnings: list[str] = field(default_factory=list)
    fallback_to_loopback: bool = False
    retryable_failure: bool = False

    def close_all(self) -> None:
        for sock in self.sockets:
            with suppress(OSError):
                sock.close()
        self.sockets.clear()


def _bind_tcp_socket(
    family: socket.AddressFamily,
    bind_host: str,
    port: int,
    *,
    ifname: str | None = None,
    backlog: int = 2048,
) -> socket.socket:
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        if ifname is not None:
            sock.setsockopt(
                socket.SOL_SOCKET,
                SO_BINDTODEVICE,
                ifname.encode("ascii") + b"\x00",
            )
        sock.bind((bind_host, port))
        sock.listen(backlog)
        sock.setblocking(False)
        return sock
    except Exception:
        with suppress(OSError):
            sock.close()
        raise


def _bind_target_pair(
    port: int,
    *,
    ifname: str | None,
    include_ipv4: bool = True,
    include_ipv6: bool = True,
) -> tuple[list[socket.socket], list[str], int, OSError | None]:
    sockets: list[socket.socket] = []
    labels: list[str] = []
    bound_port = port
    last_err: OSError | None = None
    suffix = f"%{ifname}" if ifname else ""

    if include_ipv4:
        try:
            sock4 = _bind_tcp_socket(
                socket.AF_INET,
                "0.0.0.0",  # nosec B104
                bound_port,
                ifname=ifname,
            )
            bound_port = int(sock4.getsockname()[1])
            sockets.append(sock4)
            labels.append(f"0.0.0.0{suffix}:{bound_port}")  # nosec B104
        except OSError as exc:
            last_err = exc

    if include_ipv6:
        try:
            sock6 = _bind_tcp_socket(
                socket.AF_INET6,
                "::",
                bound_port,
                ifname=ifname,
            )
            bound_port = int(sock6.getsockname()[1])
            sockets.append(sock6)
            labels.append(f"[::]{suffix}:{bound_port}")
        except OSError as exc:
            last_err = exc

    return sockets, labels, bound_port, last_err


def _bind_loopback_fallback(port: int) -> tuple[list[socket.socket], list[str]]:
    sockets, labels, bound_port, _ = _bind_target_pair(port, ifname="lo")
    if sockets:
        return sockets, labels

    # Ultimate safe fallback if SO_BINDTODEVICE is unavailable in a test sandbox
    sock4 = _bind_tcp_socket(socket.AF_INET, "127.0.0.1", port)
    bound_port = int(sock4.getsockname()[1])
    fallback_socks = [sock4]
    fallback_labels = [f"127.0.0.1:{bound_port}"]
    with suppress(OSError):
        sock6 = _bind_tcp_socket(socket.AF_INET6, "::1", bound_port)
        fallback_socks.append(sock6)
        fallback_labels.append(f"[::1]:{bound_port}")
    return fallback_socks, fallback_labels


def bind_web_ui_sockets(
    settings: Settings,
    config: WebUiBindingConfig,
    *,
    port_override: int | None = None,
) -> BindResult:
    """Create non-blocking TCP sockets bound according to the Web UI interface config."""
    port = settings.port if port_override is None else port_override
    host_cfg = settings.host.strip()

    if config.bind_all:
        if host_cfg in {"", "0.0.0.0", "::"}:  # nosec B104
            sockets, labels, _, last_err = _bind_target_pair(
                port,
                ifname=None,
                include_ipv4=(host_cfg != "::"),
                include_ipv6=True,
            )
            if not sockets:
                if last_err is not None:
                    raise last_err
                raise OSError("Failed to bind Web UI listener socket.")
            return BindResult(
                sockets=sockets,
                active_bindings=labels,
                active_interfaces=["*"],
            )

        family = socket.AF_INET
        with suppress(ValueError):
            if isinstance(ipaddress.ip_address(host_cfg), ipaddress.IPv6Address):
                family = socket.AF_INET6
        sock = _bind_tcp_socket(family, host_cfg, port)
        actual_port = int(sock.getsockname()[1])
        is_loopback = False
        with suppress(ValueError):
            is_loopback = ipaddress.ip_address(host_cfg).is_loopback
        label_host = f"[{host_cfg}]" if family == socket.AF_INET6 else host_cfg
        return BindResult(
            sockets=[sock],
            active_bindings=[f"{label_host}:{actual_port}"],
            active_interfaces=["lo" if is_loopback else host_cfg],
        )

    targets = list(config.interfaces)
    if config.allow_loopback and "lo" not in targets:
        targets.append("lo")

    all_sockets: list[socket.socket] = []
    all_labels: list[str] = []
    active_ifaces: list[str] = []
    warnings: list[str] = []
    retryable_failure = False
    current_port = port

    try:
        for ifname in targets:
            target_socks, target_labels, bound_port, err = _bind_target_pair(
                current_port,
                ifname=ifname,
            )
            if target_socks:
                current_port = bound_port
                all_sockets.extend(target_socks)
                all_labels.extend(target_labels)
                active_ifaces.append(ifname)
            else:
                reason = str(err) if err is not None else "bind failed"
                warnings.append(f"Could not bind Web UI to interface '{ifname}': {reason}")
                if err is not None and err.errno in _RETRYABLE_ERRNOS:
                    retryable_failure = True

        if all_sockets:
            return BindResult(
                sockets=all_sockets,
                active_bindings=all_labels,
                active_interfaces=active_ifaces,
                warnings=warnings,
                retryable_failure=retryable_failure,
            )

        # Fail closed: never broaden to 0.0.0.0 when configured interfaces are unavailable.
        fallback_socks, fallback_labels = _bind_loopback_fallback(current_port)
        warnings.append(
            "None of the configured Web UI interfaces could be bound. Falling back to "
            "loopback (lo) only. Run 'zerogate-ctl reset-web-interface && systemctl "
            "restart zerogate' inside the LXC to restore access."
        )
        return BindResult(
            sockets=fallback_socks,
            active_bindings=fallback_labels,
            active_interfaces=["lo"],
            warnings=warnings,
            fallback_to_loopback=True,
            retryable_failure=True,
        )
    except Exception:
        for sock in all_sockets:
            with suppress(OSError):
                sock.close()
        raise


async def bind_web_ui_sockets_with_retry(
    settings: Settings,
    config: WebUiBindingConfig,
    *,
    retries: int = 4,
    delay: float = 0.5,
) -> BindResult:
    """Bind sockets, retrying briefly for interfaces still coming up or shutting down."""
    result = bind_web_ui_sockets(settings, config)
    if config.bind_all or not result.warnings or not result.retryable_failure:
        return result

    for _ in range(retries):
        result.close_all()
        await asyncio.sleep(delay)
        result = bind_web_ui_sockets(settings, config)
        if not result.warnings or not result.retryable_failure:
            return result
    return result


class WebUiServerController:
    """Tracks live Web UI listener state and triggers graceful in-process rebinds."""

    def __init__(self) -> None:
        self.active_bindings: list[str] = []
        self.active_interfaces: list[str] = []
        self.warnings: list[str] = []
        self.fallback_to_loopback: bool = False
        self.rebind_requested: bool = False
        self._server: Any | None = None
        self._on_before_rebind: Callable[[], None] | None = None
        self._rebind_task: asyncio.Task[None] | None = None

    def attach(
        self,
        server: Any,
        bind_result: BindResult,
        *,
        on_before_rebind: Callable[[], None] | None = None,
    ) -> None:
        self._server = server
        self._on_before_rebind = on_before_rebind
        self.active_bindings = list(bind_result.active_bindings)
        self.active_interfaces = list(bind_result.active_interfaces)
        self.warnings = list(bind_result.warnings)
        self.fallback_to_loopback = bind_result.fallback_to_loopback
        self.rebind_requested = False

    def request_rebind(self, *, delay: float = 0.35) -> bool:
        """Schedule a graceful HTTP server exit so the outer launcher rebinds sockets."""
        if self._server is None:
            return False
        self.rebind_requested = True
        if self._rebind_task is not None and not self._rebind_task.done():
            return True

        async def _trigger() -> None:
            await asyncio.sleep(delay)
            if self._on_before_rebind is not None:
                self._on_before_rebind()
            if self._server is not None:
                self._server.should_exit = True

        self._rebind_task = asyncio.create_task(_trigger(), name="zerogate-web-rebind")
        return True
