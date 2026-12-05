"""CRUD management for /etc/avahi/services/*.service and /etc/avahi/hosts."""

from __future__ import annotations

import ipaddress
import os
import re
import tempfile
from pathlib import Path
from typing import Any

# ElementTree is used strictly to build output XML; all input parsing uses defusedxml.
from xml.etree import ElementTree as ET  # nosec B405

from defusedxml import ElementTree as SafeET

_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
_SERVICE_TYPE_RE = re.compile(r"^_[a-zA-Z0-9_-]+\._(tcp|udp)$")
_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9-]+)*\.?$")


class StaticAvahiError(Exception):
    """Raised on validation or filesystem errors for static services/hosts."""


STATIC_SERVICE_PRESETS: list[dict[str, Any]] = [
    {
        "id": "airprint",
        "label": "AirPrint Printer",
        "name": "AirPrint %h",
        "services": [
            {
                "type": "_ipp._tcp",
                "port": 631,
                "txt_records": [
                    "txtvers=1",
                    "qtotal=1",
                    "rp=printers/laser",
                    "pdl=application/pdf,image/urf",
                    "URF=W8,SRGB24,CP1,RS600",
                ],
            }
        ],
    },
    {
        "id": "airplay",
        "label": "AirPlay Receiver",
        "name": "AirPlay %h",
        "services": [
            {
                "type": "_airplay._tcp",
                "port": 7000,
                "txt_records": ["deviceid=00:11:22:33:44:55", "features=0x5A7FFFF7"],
            }
        ],
    },
    {
        "id": "smb",
        "label": "SMB / Time Machine Share",
        "name": "SMB File Server on %h",
        "services": [
            {"type": "_smb._tcp", "port": 445, "txt_records": []},
            {
                "type": "_adisk._tcp",
                "port": 9,
                "txt_records": ["sys=waMa=0,adVF=0x100", "dk0=adVN=TimeMachine,adVF=0x82"],
            },
        ],
    },
    {
        "id": "http",
        "label": "HTTP Web Service",
        "name": "Web Service on %h",
        "services": [{"type": "_http._tcp", "port": 80, "txt_records": ["path=/"]}],
    },
    {
        "id": "ssh",
        "label": "SSH Server",
        "name": "SSH on %h",
        "services": [{"type": "_ssh._tcp", "port": 22, "txt_records": []}],
    },
]


def _sanitize_service_slug(name: str) -> str:
    slug = name.removesuffix(".service.disabled").removesuffix(".service")
    if not _NAME_RE.match(slug) or ".." in slug:
        raise StaticAvahiError(
            "Invalid service filename: must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$"
        )
    return slug


def _atomic_write(path: Path, text: str) -> None:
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


def parse_service_xml(xml_text: str) -> dict[str, Any]:
    """Validate and parse an Avahi .service XML file safely (XXE-protected)."""
    if "<!ENTITY" in xml_text.upper():
        raise StaticAvahiError("XML entity declarations are not permitted.")
    try:
        root = SafeET.fromstring(xml_text)
    except Exception as exc:
        raise StaticAvahiError(f"Invalid Avahi service XML: {exc}") from exc

    if root.tag != "service-group":
        raise StaticAvahiError("Root XML tag must be <service-group>.")

    name_el = root.find("name")
    if name_el is None or not (name_el.text or "").strip():
        raise StaticAvahiError("Avahi service XML must include a non-empty <name> element.")

    services_out: list[dict[str, Any]] = []
    for svc_el in root.findall("service"):
        type_el = svc_el.find("type")
        port_el = svc_el.find("port")
        if type_el is None or not (type_el.text or "").strip():
            raise StaticAvahiError("Each <service> must include a <type> element.")
        svc_type = (type_el.text or "").strip()
        if not _SERVICE_TYPE_RE.match(svc_type):
            raise StaticAvahiError(
                f"Invalid service type '{svc_type}': expected _name._tcp or _name._udp."
            )
        if port_el is None or not (port_el.text or "").strip():
            raise StaticAvahiError(f"Service '{svc_type}' must include a <port> element.")
        try:
            port = int((port_el.text or "").strip())
        except ValueError as exc:
            raise StaticAvahiError(f"Invalid port for service '{svc_type}'.") from exc
        if port < 0 or port > 65535:
            raise StaticAvahiError(f"Port {port} out of range (0-65535).")

        txt_records = [
            (el.text or "").strip() for el in svc_el.findall("txt-record") if el.text is not None
        ]
        host_el = svc_el.find("host-name")
        domain_el = svc_el.find("domain-name")
        subtypes = [
            (el.text or "").strip() for el in svc_el.findall("subtype") if (el.text or "").strip()
        ]
        services_out.append(
            {
                "type": svc_type,
                "port": port,
                "host_name": (host_el.text or "").strip() if host_el is not None else None,
                "domain_name": (domain_el.text or "").strip() if domain_el is not None else None,
                "txt_records": txt_records,
                "subtypes": subtypes,
            }
        )

    if not services_out:
        raise StaticAvahiError("Avahi service XML must define at least one <service> element.")

    return {
        "name": (name_el.text or "").strip(),
        "replace_wildcards": name_el.attrib.get("replace-wildcards", "yes"),
        "services": services_out,
    }


def build_service_xml(
    *,
    name: str,
    services: list[dict[str, Any]],
    replace_wildcards: str = "yes",
) -> str:
    """Serialize structured service definition into canonical Avahi .service XML."""
    if not name.strip():
        raise StaticAvahiError("Service group name cannot be empty.")
    if not services:
        raise StaticAvahiError("At least one <service> entry is required.")

    root = ET.Element("service-group")
    name_el = ET.SubElement(root, "name")
    if replace_wildcards in {"yes", "no"}:
        name_el.set("replace-wildcards", replace_wildcards)
    name_el.text = name.strip()

    for svc in services:
        svc_type = str(svc.get("type", "")).strip()
        if not _SERVICE_TYPE_RE.match(svc_type):
            raise StaticAvahiError(f"Invalid service type '{svc_type}'.")
        try:
            port = int(svc["port"])
        except (KeyError, TypeError, ValueError) as exc:
            raise StaticAvahiError("Service port must be an integer 0-65535.") from exc
        if port < 0 or port > 65535:
            raise StaticAvahiError(f"Port {port} out of range (0-65535).")

        svc_el = ET.SubElement(root, "service")
        ET.SubElement(svc_el, "type").text = svc_type
        ET.SubElement(svc_el, "port").text = str(port)
        if svc.get("host_name"):
            ET.SubElement(svc_el, "host-name").text = str(svc["host_name"]).strip()
        if svc.get("domain_name"):
            ET.SubElement(svc_el, "domain-name").text = str(svc["domain_name"]).strip()
        for subtype in svc.get("subtypes") or []:
            if str(subtype).strip():
                ET.SubElement(svc_el, "subtype").text = str(subtype).strip()
        for txt in svc.get("txt_records") or []:
            ET.SubElement(svc_el, "txt-record").text = str(txt)

    ET.indent(root, space="  ")
    xml_body = ET.tostring(root, encoding="unicode")
    rendered = (
        '<?xml version="1.0" standalone="no"?>\n'
        '<!DOCTYPE service-group SYSTEM "avahi-service.dtd">\n'
        f"{xml_body}\n"
    )
    # Re-parse with defusedxml as final sanity gate
    parse_service_xml(rendered)
    return rendered


class AvahiStaticManager:
    """Manages /etc/avahi/services/*.service and /etc/avahi/hosts."""

    def __init__(self, *, avahi_dir: Path) -> None:
        self.avahi_dir = avahi_dir
        self.services_dir = avahi_dir / "services"
        self.hosts_path = avahi_dir / "hosts"

    def list_services(self) -> list[dict[str, Any]]:
        if not self.services_dir.is_dir():
            return []
        entries: list[dict[str, Any]] = []
        for path in sorted(self.services_dir.iterdir()):
            if not path.is_file():
                continue
            if path.name.endswith(".service"):
                enabled = True
                slug = path.name.removesuffix(".service")
            elif path.name.endswith(".service.disabled"):
                enabled = False
                slug = path.name.removesuffix(".service.disabled")
            else:
                continue

            raw_xml = path.read_text(encoding="utf-8", errors="replace")
            try:
                parsed = parse_service_xml(raw_xml)
                valid = True
                parse_error = None
            except StaticAvahiError as exc:
                parsed = {"name": slug, "replace_wildcards": "yes", "services": []}
                valid = False
                parse_error = str(exc)

            entries.append(
                {
                    "id": slug,
                    "filename": path.name,
                    "enabled": enabled,
                    "valid": valid,
                    "parse_error": parse_error,
                    "name": parsed["name"],
                    "replace_wildcards": parsed.get("replace_wildcards", "yes"),
                    "services": parsed["services"],
                    "raw_xml": raw_xml,
                }
            )
        return entries

    def save_service(
        self,
        *,
        slug: str,
        enabled: bool = True,
        raw_xml: str | None = None,
        name: str | None = None,
        services: list[dict[str, Any]] | None = None,
        replace_wildcards: str = "yes",
    ) -> dict[str, Any]:
        clean_slug = _sanitize_service_slug(slug)
        if raw_xml is not None:
            parse_service_xml(raw_xml)
            content = raw_xml if raw_xml.endswith("\n") else raw_xml + "\n"
        else:
            content = build_service_xml(
                name=name or clean_slug,
                services=services or [],
                replace_wildcards=replace_wildcards,
            )

        self.services_dir.mkdir(parents=True, exist_ok=True)
        enabled_path = self.services_dir / f"{clean_slug}.service"
        disabled_path = self.services_dir / f"{clean_slug}.service.disabled"
        target_path = enabled_path if enabled else disabled_path
        other_path = disabled_path if enabled else enabled_path

        _atomic_write(target_path, content)
        if other_path.exists():
            other_path.unlink()

        for item in self.list_services():
            if item["id"] == clean_slug:
                return item
        raise StaticAvahiError("Failed to read back saved service file.")

    def delete_service(self, slug: str) -> bool:
        clean_slug = _sanitize_service_slug(slug)
        deleted = False
        for suffix in (".service", ".service.disabled"):
            candidate = self.services_dir / f"{clean_slug}{suffix}"
            if candidate.is_file():
                candidate.unlink()
                deleted = True
        return deleted

    def list_hosts(self) -> list[dict[str, str]]:
        if not self.hosts_path.is_file():
            return []
        records: list[dict[str, str]] = []
        for idx, line in enumerate(self.hosts_path.read_text(encoding="utf-8").splitlines()):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = stripped.split()
            if len(parts) >= 2:
                records.append({"id": str(idx), "ip": parts[0], "hostname": parts[1]})
        return records

    def save_hosts(self, entries: list[dict[str, str]]) -> list[dict[str, str]]:
        validated_lines = ["# Managed by ZeroGate"]
        for item in entries:
            raw_ip = str(item.get("ip", "")).strip()
            raw_host = str(item.get("hostname", "")).strip()
            try:
                ip_obj = ipaddress.ip_address(raw_ip)
            except ValueError as exc:
                raise StaticAvahiError(f"Invalid IP address: '{raw_ip}'") from exc
            if not _HOSTNAME_RE.match(raw_host) or "." not in raw_host:
                raise StaticAvahiError(
                    f"Invalid static hostname '{raw_host}': expected FQDN such as host.local"
                )
            validated_lines.append(f"{ip_obj} {raw_host.rstrip('.')}")

        _atomic_write(self.hosts_path, "\n".join(validated_lines) + "\n")
        return self.list_hosts()
