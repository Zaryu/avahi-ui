"""Parser, validator, diff preview, atomic writer, and rollback for avahi-daemon.conf."""

from __future__ import annotations

import configparser
import difflib
import os
import re
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.avahi.systemd_control import SystemdAvahiController

SECTIONS_SCHEMA: dict[str, dict[str, str]] = {
    "server": {
        "host-name": "str",
        "domain-name": "str",
        "browse-domains": "csv",
        "use-ipv4": "bool",
        "use-ipv6": "bool",
        "allow-interfaces": "iface_csv",
        "deny-interfaces": "iface_csv",
        "check-response-ttl": "bool",
        "use-iff-running": "bool",
        "enable-dbus": "str",
        "disallow-other-stacks": "bool",
        "allow-point-to-point": "bool",
        "cache-entries-max": "int",
        "clients-max": "int",
        "objects-per-client-max": "int",
        "entries-per-entry-group-max": "int",
        "ratelimit-interval-usec": "int",
        "ratelimit-burst": "int",
    },
    "wide-area": {
        "enable-wide-area": "bool",
    },
    "publish": {
        "disable-publishing": "bool",
        "disable-user-service-publishing": "bool",
        "add-service-cookie": "bool",
        "publish-addresses": "bool",
        "publish-hinfo": "bool",
        "publish-workstation": "bool",
        "publish-domain": "bool",
        "publish-dns-servers": "csv",
        "publish-resolv-conf-dns-servers": "bool",
        "publish-aaaa-on-ipv4": "bool",
        "publish-a-on-ipv6": "bool",
    },
    "reflector": {
        "enable-reflector": "bool",
        "reflect-ipv": "bool",
        "reflect-filters": "csv",
    },
    "rlimits": {
        "rlimit-as": "int",
        "rlimit-core": "int",
        "rlimit-data": "int",
        "rlimit-fsize": "int",
        "rlimit-nofile": "int",
        "rlimit-stack": "int",
        "rlimit-nproc": "int",
    },
}

DEFAULT_AVAHI_CONF = """# Managed by Avahi-UI
[server]
use-ipv4=yes
use-ipv6=yes
ratelimit-interval-usec=1000000
ratelimit-burst=1000

[wide-area]
enable-wide-area=yes

[publish]
publish-hinfo=no
publish-workstation=no

[reflector]
enable-reflector=no
reflect-ipv=no

[rlimits]
"""

_IFACE_RE = re.compile(r"^[a-zA-Z0-9_.:-]{1,32}$")
_SAFE_VALUE_RE = re.compile(r"^[^\r\n\x00-\x1f\x7f]+$")


class AvahiConfigError(Exception):
    """Raised on validation failure or failed reload (after rollback)."""

    def __init__(self, message: str, *, rolled_back: bool = False) -> None:
        super().__init__(message)
        self.message = message
        self.rolled_back = rolled_back


class _CaseConfigParser(configparser.ConfigParser):
    def optionxform(self, optionstr: str) -> str:
        return optionstr.lower()


def parse_avahi_conf(raw_text: str) -> dict[str, dict[str, str]]:
    """Parse INI text of avahi-daemon.conf into known sections."""
    parser = _CaseConfigParser(interpolation=None)
    parser.read_string(raw_text)
    sections: dict[str, dict[str, str]] = {name: {} for name in SECTIONS_SCHEMA}
    for section in parser.sections():
        target = sections.setdefault(section, {})
        for key, value in parser.items(section):
            target[key] = value.strip()
    return sections


def validate_avahi_sections(sections: dict[str, dict[str, str]]) -> dict[str, dict[str, str]]:
    """Validate and normalize avahi-daemon.conf section values."""
    normalized: dict[str, dict[str, str]] = {}
    for section, items in sections.items():
        if section not in SECTIONS_SCHEMA:
            raise AvahiConfigError(f"Unknown avahi-daemon.conf section: [{section}]")
        schema = SECTIONS_SCHEMA[section]
        out: dict[str, str] = {}
        for key, raw_val in items.items():
            key_l = key.strip().lower()
            if key_l not in schema:
                raise AvahiConfigError(f"Unknown key '{key_l}' in section [{section}]")
            if raw_val is None:
                continue
            val = str(raw_val).strip()
            if val == "":
                continue
            if not _SAFE_VALUE_RE.match(val):
                raise AvahiConfigError(f"Invalid control characters in [{section}] {key_l}")

            kind = schema[key_l]
            if kind == "bool":
                low = val.lower()
                if low not in {"yes", "no"}:
                    raise AvahiConfigError(f"[{section}] {key_l} must be 'yes' or 'no'")
                out[key_l] = low
            elif kind == "int":
                try:
                    num = int(val)
                except ValueError as exc:
                    raise AvahiConfigError(
                        f"[{section}] {key_l} must be an integer"
                    ) from exc
                if num < 0:
                    raise AvahiConfigError(f"[{section}] {key_l} must be >= 0")
                out[key_l] = str(num)
            elif kind == "iface_csv":
                parts = [p.strip() for p in val.split(",") if p.strip()]
                for iface in parts:
                    if not _IFACE_RE.match(iface):
                        raise AvahiConfigError(f"Invalid interface name '{iface}' in {key_l}")
                out[key_l] = ", ".join(parts)
            elif kind == "csv":
                parts = [p.strip() for p in val.split(",") if p.strip()]
                out[key_l] = ", ".join(parts)
            else:
                if key_l == "enable-dbus" and val.lower() not in {"yes", "no", "warn"}:
                    raise AvahiConfigError("[server] enable-dbus must be 'yes', 'no', or 'warn'")
                out[key_l] = val
        normalized[section] = out

    srv = normalized.get("server", {})
    if srv.get("allow-interfaces") and srv.get("deny-interfaces"):
        raise AvahiConfigError(
            "Cannot set both 'allow-interfaces' and 'deny-interfaces' simultaneously."
        )
    return normalized


def render_avahi_conf(sections: dict[str, dict[str, str]]) -> str:
    """Render normalized sections back into avahi-daemon.conf format."""
    validated = validate_avahi_sections(sections)
    lines = ["# Managed by Avahi-UI", ""]
    for section in SECTIONS_SCHEMA:
        lines.append(f"[{section}]")
        entries = validated.get(section, {})
        for key, value in entries.items():
            lines.append(f"{key}={value}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        os.chmod(fd, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


class AvahiConfigManager:
    """Manages avahi-daemon.conf reads, diffs, backups, reloads, and rollbacks."""

    def __init__(
        self,
        *,
        avahi_dir: Path,
        backup_dir: Path,
        systemd: SystemdAvahiController,
    ) -> None:
        self.conf_path = avahi_dir / "avahi-daemon.conf"
        self.backup_dir = backup_dir
        self.systemd = systemd

    def read_raw(self) -> str:
        if not self.conf_path.is_file():
            return DEFAULT_AVAHI_CONF
        return self.conf_path.read_text(encoding="utf-8")

    def read_structured(self) -> dict[str, dict[str, str]]:
        return parse_avahi_conf(self.read_raw())

    def preview_diff(self, new_sections: dict[str, dict[str, str]]) -> tuple[str, str]:
        current_raw = self.read_raw()
        new_raw = render_avahi_conf(new_sections)
        diff = "".join(
            difflib.unified_diff(
                current_raw.splitlines(keepends=True),
                new_raw.splitlines(keepends=True),
                fromfile="a/avahi-daemon.conf",
                tofile="b/avahi-daemon.conf",
            )
        )
        return new_raw, diff

    def _create_backup(self, content: str) -> str:
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
        backup_id = f"avahi-daemon.conf.{stamp}.bak"
        target = self.backup_dir / backup_id
        _atomic_write_text(target, content)
        return backup_id

    def list_backups(self) -> list[dict[str, Any]]:
        if not self.backup_dir.is_dir():
            return []
        items: list[dict[str, Any]] = []
        for path in sorted(self.backup_dir.glob("avahi-daemon.conf.*.bak"), reverse=True):
            stat = path.stat()
            items.append(
                {
                    "id": path.name,
                    "size_bytes": stat.st_size,
                    "created_at": datetime.fromtimestamp(stat.st_mtime, tz=UTC).isoformat(),
                }
            )
        return items[:50]

    async def apply_sections(
        self,
        new_sections: dict[str, dict[str, str]],
        *,
        reload_service: bool = True,
    ) -> dict[str, Any]:
        old_raw = self.read_raw()
        new_raw, diff = self.preview_diff(new_sections)
        backup_id = self._create_backup(old_raw)

        _atomic_write_text(self.conf_path, new_raw)
        if reload_service:
            cmd = await self.systemd.control("reload")
            if not cmd.ok:
                _atomic_write_text(self.conf_path, old_raw)
                raise AvahiConfigError(
                    f"avahi-daemon reload failed ({cmd.stderr or cmd.stdout}); "
                    "configuration was automatically rolled back.",
                    rolled_back=True,
                )

        return {
            "backup_id": backup_id,
            "diff": diff,
            "raw": new_raw,
            "sections": parse_avahi_conf(new_raw),
        }

    async def rollback(self, backup_id: str) -> dict[str, Any]:
        if not re.match(r"^avahi-daemon\.conf\.[A-Za-z0-9_.-]+\.bak$", backup_id):
            raise AvahiConfigError("Invalid backup identifier.")
        backup_path = self.backup_dir / backup_id
        if not backup_path.is_file():
            raise AvahiConfigError(f"Backup '{backup_id}' not found.")
        target_raw = backup_path.read_text(encoding="utf-8")
        sections = parse_avahi_conf(target_raw)
        return await self.apply_sections(sections, reload_service=True)

    async def set_reflector_directives(
        self,
        *,
        enable_reflector: bool,
        reflect_filters: list[str] | None = None,
        allow_interfaces: list[str] | None = None,
    ) -> dict[str, Any]:
        sections = self.read_structured()
        reflector = sections.setdefault("reflector", {})
        reflector["enable-reflector"] = "yes" if enable_reflector else "no"
        if reflect_filters is not None:
            cleaned = [f.strip() for f in reflect_filters if f.strip()]
            if cleaned:
                reflector["reflect-filters"] = ", ".join(cleaned)
            else:
                reflector.pop("reflect-filters", None)
        if allow_interfaces is not None:
            server = sections.setdefault("server", {})
            cleaned_ifaces = list(dict.fromkeys(i.strip() for i in allow_interfaces if i.strip()))
            if cleaned_ifaces:
                server["allow-interfaces"] = ", ".join(cleaned_ifaces)
                server.pop("deny-interfaces", None)
            else:
                server.pop("allow-interfaces", None)
        return await self.apply_sections(sections, reload_service=True)
