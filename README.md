# ZeroGate

A **cross-VLAN mDNS Repeater Firewall & Service Discovery Console** built with **Python (FastAPI + Uvicorn)** and **React + TypeScript**, purpose-built for **Debian 13 (Trixie) LXC containers on Proxmox VE**.

ZeroGate runs its own IPv4 + IPv6 asyncio **Policy Reflector** (`224.0.0.251:5353` & `[ff02::fb]:5353`) with directional interface repeaters, OPNsense-style top-to-bottom firewall rules (`First match` / `Last match`), live traffic telemetry, and a full **Allowed / Blocked / Logged** audit trail — while optionally managing `avahi-daemon` on the same container.

---

## Screenshots

### Dashboard & Live Telemetry
![ZeroGate Dashboard](docs/screenshots/dashboard.png)

### Interface Repeaters, Drag-and-Drop Firewall Rules & Rule Simulator
![ZeroGate Filter Rules](docs/screenshots/rules.png)

### Rule History (Allowed / Blocked / Logged Audit Trail)
![ZeroGate Rule History](docs/screenshots/rule-history.png)

---

## Proxmox VE LXC Setup (One-Liner)

### Option A: Create a New Debian 13 LXC from Proxmox VE Host Shell

Run this directly in the **Proxmox VE host shell** to create an unprivileged Debian 13 (Trixie) LXC container and install ZeroGate automatically:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/Zaryu/zerogate/main/ct/zerogate.sh)"
```

In **Advanced Install** mode, the script prompts to add multiple network interfaces (`net1`, `net2`, ...) with custom bridges/SDN vnets, VLAN tags (`1-4094`), DHCP/static/manual IPs, and IPv6 settings (or pass `var_extra_nets="name=eth1,bridge=vmbr0,tag=20,ip=192.168.20.2/24;name=eth2,bridge=vmbr0,tag=30,ip=dhcp"`).

### Option B: Install Inside an Existing Debian 13 LXC Container

Run this inside a **Debian 13 (Trixie) LXC container** as `root` (or with `sudo`):

```bash
curl -fsSL https://raw.githubusercontent.com/Zaryu/zerogate/main/deploy/proxmox/install-lxc.sh | sudo bash -s -- --repo https://github.com/Zaryu/zerogate.git
```

Optional flags: append `--with-caddy --domain zerogate.local` for automatic HTTPS, or `--port 8080` to customize the listen port.

### First-Time Setup & Multi-VLAN Notes

- **Web UI**: Open `http://<lxc-ip>:8080/setup` after installation.
- **Bootstrap token**: Retrieve the one-time setup token inside the LXC with `cat /etc/zerogate/bootstrap.token`.
- **No repeating by default**: Both `avahi-daemon` (`enable-reflector=no`) and the Policy Reflector keep cross-interface mDNS repeating **disabled** out of the box. Open **Filter Rules** or **mDNS & Avahi -> Interface Repeaters** to manually add the interface/VLAN pairs you want to bridge.
- **Directional vs. Bidirectional Repeaters**: Use **Bidirectional (Mesh)** (`eg, og, ug ↔ eg, og, ug`) for peer discovery between trusted VLANs, or **Directional** (`eg, og, ug → iot`) so trusted VLANs can discover IoT devices without leaking trusted LAN queries/announcements into IoT.
- **Updates & Avahi-UI Migration**: Run `update` inside the LXC (when created via Option A) or re-run the Option B one-liner. Existing **Avahi-UI** containers migrate config, state, SQLite database, and systemd units to **ZeroGate** automatically on update.

See [docs/proxmox-lxc.md](docs/proxmox-lxc.md) for manual Proxmox VE container creation, multi-VLAN bridges, multicast snooping, firewall rules, Web UI interface binding, Caddy HTTPS setup, and OIDC configuration.

---

## Key Features

- **Cross-VLAN mDNS Policy Reflector (Custom Python Engine)**:
  - Dual-stack IPv4 (`224.0.0.251:5353`) + IPv6 (`[ff02::fb]:5353`) asyncio UDP multicast sockets bound strictly per interface (`ifindex`), with RFC 6762 `QU` unicast-bit normalization, verbatim companion-record forwarding, flood rate limiting, and semantic + cross-family loop suppression.
  - **Interface Repeaters**: Zero reflection by default; supports multi-interface **Bidirectional Mesh** (`eg, og, ug ↔ eg, og, ug`) and **Directional** (`eg, og, ug → iot`) repeaters.
  - **OPNsense-Style Firewall Rules**: Drag-and-drop top-to-bottom ordered `ALLOW` / `BLOCK` / `LOG_ONLY` rules with **First match** or **Last match** evaluation, matching interfaces, source CIDRs, service type globs, instance/hostname patterns (glob or regex), record types (`PTR`, `SRV`, `TXT`, `A`, `AAAA`), and IP version.
  - **Rule Presets & Interactive Rule Simulator**: Dry-run `query` and `response` packets across your rule chain to verify exact matching before deploying.
  - **Native Avahi Reflector Mode (Optional)**: Syncs simple global service-type allow rules directly into Avahi's native `reflect-filters=` configuration.
- **Dashboard, Telemetry & Audit Trails**:
  - Real-time KPIs, time-series charts (`1h` / `6h` / `24h` / `7d` / `30d`), top service types, interface/VLAN traffic breakdowns, top blocked sources, and live SSE event ticker (`/api/v1/stream`).
  - **Rule History**: Searchable decision log showing **Allowed**, **Blocked**, and **Logged** packets, matched rule, burst repeat coalescing (`×N`), one-click *"Allow Exception"*, and CSV/JSON export.
  - **mDNS History**: Chronological discovery/query/response log with search and export.
- **Optional Avahi Daemon & Static Record Management**:
  - Live D-Bus & multicast service browser with TXT record inspection.
  - Structured `avahi-daemon.conf` editor with unified diff preview, timestamped backups, and **automatic rollback** on reload failure.
  - `avahi-daemon` systemd controls and live `journalctl` log viewer, plus CRUD editors for `/etc/avahi/services/*.service` (XXE-safe XML) and `/etc/avahi/hosts`.
- **Security, Web UI Binding & Authentication**:
  - **Web UI Interface Binding**: Restrict HTTP access to specific management interface(s) via Linux `SO_BINDTODEVICE` with fail-closed loopback fallback, live rebinding, lockout warning, and CLI recovery (`zerogate-ctl reset-web-interface`).
  - **Local Auth + OIDC SSO**: Argon2id password auth with token-gated `/setup`, sliding-window rate limiting, revocable sessions, CSRF protection, plus Authorization Code + **PKCE (`S256`)** OIDC SSO with discovery check, JWKS verification, encrypted `client_secret` at rest, and group-to-role mapping (Keycloak, Authentik, Authelia, Pocket ID, etc.).
  - **Responsive Mobile Support**: Mobile-friendly navigation drawer, scrollable tables/tabs, and viewport-safe modals.

---

## Local Development

### 1. Enable Secret Scanning Hooks

```bash
./scripts/setup-dev-security.sh
```

### 2. Backend (FastAPI, Mock System Mode)

```bash
python3 -m venv backend/.venv
backend/.venv/bin/pip install -e "./backend[dev]"

ZEROGATE_MOCK_SYSTEM=true \
ZEROGATE_ENABLE_REFLECTOR_SOCKETS=false \
ZEROGATE_DATA_DIR=/tmp/zerogate-dev/data \
ZEROGATE_CONFIG_DIR=/tmp/zerogate-dev/config \
ZEROGATE_AVAHI_DIR=/tmp/zerogate-dev/avahi \
backend/.venv/bin/uvicorn app.main:app --app-dir backend --reload --port 8080
```

### 3. Frontend (Vite Dev Server)

```bash
cd frontend
npm install
npm run dev
```

### 4. Run Tests & Security Checks

```bash
backend/.venv/bin/pytest backend/tests -v
backend/.venv/bin/ruff check backend/app backend/tests
backend/.venv/bin/bandit -r backend/app -ll
cd frontend && npx tsc --noEmit && npm test -- --run && npm run build && cd ..
./scripts/check-secrets.sh
```
