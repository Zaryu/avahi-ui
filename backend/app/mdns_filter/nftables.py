"""Optional scoped kernel nftables helper (table inet avahi_ui only)."""

from __future__ import annotations

import asyncio
import ipaddress
import os
import shutil


class NftablesController:
    """Manages an isolated nftables table 'inet avahi_ui' for hard source IP blocking."""

    TABLE_NAME = "avahi_ui"

    def __init__(self, *, mock_system: bool = False) -> None:
        self.mock_system = mock_system
        self._mock_blocked: set[str] = set()

    def is_binary_available(self) -> bool:
        if self.mock_system:
            return True
        return shutil.which("nft") is not None and os.geteuid() == 0

    async def _run_nft(
        self, argv: list[str], stdin_data: str | None = None
    ) -> tuple[int, str, str]:
        proc = await asyncio.create_subprocess_exec(
            "nft",
            *argv,
            stdin=asyncio.subprocess.PIPE if stdin_data else None,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out_b, err_b = await asyncio.wait_for(
            proc.communicate(stdin_data.encode("utf-8") if stdin_data else None),
            timeout=5.0,
        )
        return (
            proc.returncode or 0,
            out_b.decode("utf-8", errors="replace"),
            err_b.decode("utf-8", errors="replace"),
        )

    async def sync_blocked_cidrs(self, cidrs: list[str]) -> dict[str, object]:
        """Replace table inet avahi_ui ingress mDNS drop rules safely."""
        validated: list[str] = []
        for raw in cidrs:
            net = ipaddress.ip_network(raw.strip(), strict=False)
            validated.append(str(net))

        if self.mock_system:
            self._mock_blocked = set(validated)
            return {"available": True, "applied": sorted(self._mock_blocked)}

        if not self.is_binary_available():
            return {"available": False, "applied": [], "reason": "nft unavailable or not root"}

        v4 = [c for c in validated if ":" not in c]
        v6 = [c for c in validated if ":" in c]

        script_lines = [
            f"table inet {self.TABLE_NAME}",
            f"flush table inet {self.TABLE_NAME}",
            f"add table inet {self.TABLE_NAME}",
            f"add chain inet {self.TABLE_NAME} input "
            "{ type filter hook input priority -10; policy accept; }",
        ]
        for cidr in v4:
            script_lines.append(
                f"add rule inet {self.TABLE_NAME} input ip saddr {cidr} udp dport 5353 drop"
            )
        for cidr in v6:
            script_lines.append(
                f"add rule inet {self.TABLE_NAME} input ip6 saddr {cidr} udp dport 5353 drop"
            )

        rc, _out, err = await self._run_nft(["-f", "-"], "\n".join(script_lines) + "\n")
        return {
            "available": rc == 0,
            "applied": validated if rc == 0 else [],
            "error": err.strip() if rc != 0 else None,
        }
