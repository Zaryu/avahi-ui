# Avahi-UI

A web management console and cross-VLAN **mDNS Policy Reflector** for **Avahi** (`avahi-daemon`), built with **Python (FastAPI + Uvicorn)** and **React + TypeScript**, purpose-built for **Debian 13 (Trixie) LXC containers on Proxmox VE**.

---

## Proxmox VE LXC Setup (One-Liner)

### Option A: Create a New Debian 13 LXC from Proxmox VE Host Shell

Run this directly in the **Proxmox VE host shell** to create an unprivileged Debian 13 (Trixie) LXC container and install Avahi-UI automatically:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/Zaryu/avahi-ui/main/ct/avahi-ui.sh)"
```

In **Advanced Install** mode, the script prompts to add multiple network interfaces (`net1`, `net2`, ...) with custom bridges, VLAN tags (`1-4094`), DHCP/static/manual IPs, and IPv6 settings (or pass `var_extra_nets="name=eth1,bridge=vmbr0,tag=20,ip=192.168.20.2/24;name=eth2,bridge=vmbr0,tag=30,ip=dhcp"`).

### Option B: Install Inside an Existing Debian 13 LXC Container

Run this inside a **Debian 13 (Trixie) LXC container** as `root` (or with `sudo`):

```bash
curl -fsSL https://raw.githubusercontent.com/Zaryu/avahi-ui/main/deploy/proxmox/install-lxc.sh | sudo bash -s -- --repo https://github.com/Zaryu/avahi-ui.git
```

Optional flags: append `--with-caddy --domain avahi-ui.local` for automatic HTTPS, or `--port 8080` to customize the listen port.

### First-Time Setup & Multi-VLAN Notes

- **Web UI**: Open `http://<lxc-ip>:8080/setup` after installation.
- **Bootstrap token**: Retrieve the one-time setup token inside the LXC with `cat /etc/avahi-ui/bootstrap.token`.
- **No repeating by default**: Both `avahi-daemon` (`enable-reflector=no`) and the Policy Reflector keep cross-interface mDNS repeating **disabled** out of the box. Open **Filter Rules** or **mDNS & Avahi -> Interface Repeaters** to manually add the interface/VLAN pairs you want to repeat.
- **Multi-VLAN reflection**: Add additional VLAN interfaces during **Advanced Install** (Option A) or attach `net1`, `net2`, ... in the Proxmox VE Web UI (**Network -> Add**).
- **Updates**: Run `update` inside the LXC (when created via Option A) or re-run the Option B one-liner.

See [docs/proxmox-lxc.md](docs/proxmox-lxc.md) for manual Proxmox VE container creation, multi-VLAN bridges, firewall rules, Caddy HTTPS setup, and OIDC configuration.

---

## Key Features

- **mDNS & Avahi Management**:
  - Live D-Bus & multicast service browser with TXT record inspection.
  - Visual `avahi-daemon.conf` editor with unified diff preview, timestamped backups, and **automatic rollback** if `avahi-daemon` reload fails.
  - `avahi-daemon` systemd controls (`start`, `stop`, `restart`, `reload`) and live `journalctl` viewer.
  - Auto-detected LXC network interfaces & VLAN tags.
  - Guided CRUD & presets for `/etc/avahi/services/*.service` (XXE-safe XML validation) and `/etc/avahi/hosts`.
- **mDNS Filtering & Dual-Mode Reflection**:
  - **Policy Reflector Engine (Default)**: Evaluates ordered `ALLOW` / `BLOCK` / `LOG_ONLY` rules across `(source_interface → target_interface)`, source CIDRs, service types, instance/hostname patterns (glob or regex), record types (`PTR`, `SRV`, `TXT`, `A`, `AAAA`), and IPv4/IPv6, with loop prevention and companion record preservation.
  - **Native Avahi Reflector Mode**: Syncs simple global service-type allow rules directly into Avahi's native `reflect-filters=` configuration.
  - Drag-and-drop rule priority ordering, rule presets, and an interactive **Rule Simulator**.
- **Dashboard & Histories**:
  - Real-time KPIs, time-series charts (`1h` / `6h` / `24h` / `7d` / `30d`), service/interface breakdowns, and live SSE event ticker.
  - **mDNS History**: Chronological discovery/query/response log with search and CSV export.
  - **Rule History**: Filterable audit trail showing **Allowed**, **Blocked**, and **Logged** packets, matched rule, repeat coalescing (`×N`), one-click *"Allow Exception"*, and CSV export.
- **Authentication & Security**:
  - Local **Argon2id** password auth with token-gated first-run `/setup`, sliding-window rate limiting, revocable sessions, and CSRF protection.
  - **OIDC SSO** (Authorization Code + PKCE `S256`, discovery check, JWKS verification, encrypted `client_secret` at rest, group-to-role RBAC).
  - Multi-layer secret protection (`gitleaks`, `detect-secrets`, pre-commit/pre-push hooks, CI scanners, runtime log redaction).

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

AVAHI_UI_MOCK_SYSTEM=true \
AVAHI_UI_ENABLE_REFLECTOR_SOCKETS=false \
AVAHI_UI_DATA_DIR=/tmp/avahi-ui-dev/data \
AVAHI_UI_CONFIG_DIR=/tmp/avahi-ui-dev/config \
AVAHI_UI_AVAHI_DIR=/tmp/avahi-ui-dev/avahi \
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
