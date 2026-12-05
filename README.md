# Avahi-UI

A web management console and cross-VLAN **mDNS Policy Reflector** for **Avahi** (`avahi-daemon`), built with **Python (FastAPI + Uvicorn)** and **React + TypeScript**, purpose-built for **Debian 13 (Trixie) LXC containers on Proxmox VE**.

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

## Proxmox VE Debian 13 LXC Quickstart

### Option A: Proxmox Community-Scripts Style One-Liner (Proxmox VE Host Shell)

Run directly in the **Proxmox VE host shell** to create an unprivileged Debian 13 LXC and install Avahi-UI automatically:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/Zaryu/avahi-ui/main/ct/avahi-ui.sh)"
```

Once created, attach additional VLAN interfaces (`net1`, `net2`, …) to the container in the Proxmox Web UI and run `update` inside the LXC whenever you want to pull updates.

### Option B: Inside an Existing Debian 13 LXC Container

```bash
git clone https://github.com/Zaryu/avahi-ui.git
cd avahi-ui
sudo ./deploy/proxmox/install-lxc.sh
```

See [docs/proxmox-lxc.md](docs/proxmox-lxc.md) for Proxmox VE container creation, multi-VLAN bridges, firewall rules, Caddy HTTPS setup, and OIDC configuration.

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
