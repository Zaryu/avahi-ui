# Avahi-UI — Architecture & Implementation Plan

A lightweight, secure Web UI for managing **Avahi mDNS**, cross-VLAN **mDNS filtering & rules**, **mDNS & rule enforcement history**, and **Password + OIDC authentication**, purpose-built to run inside an unprivileged **Debian 13 (Trixie) LXC container on Proxmox VE**.

---

## 1. Goals & Requirements

- **Target runtime**: Debian 13 (Trixie) LXC container on Proxmox VE (single-container, low RAM/CPU footprint, multi-NIC / multi-VLAN aware).
- **Tech stack**:
  - **Backend**: Python 3.13 + **FastAPI** + Uvicorn (`httptools` / `uvloop`) *(note: `fasthttp` is a Go library; FastAPI + Uvicorn is the high-performance async Python equivalent with OpenAPI, Pydantic v2 validation, and SSE/WebSocket streaming)*.
  - **Frontend**: React + TypeScript (strict mode) + Vite + Tailwind CSS + TanStack Query + Recharts + `@dnd-kit`.
  - **Storage**: Embedded SQLite in WAL mode (`/var/lib/avahi-ui/avahi-ui.db`) — zero external database required inside the LXC.
- **Core features**:
  1. **Manage mDNS** — `avahi-daemon` service control, `avahi-daemon.conf` visual editor with diff & rollback, LXC network interface/VLAN discovery, static `/etc/avahi/services/*.service` & `/etc/avahi/hosts` management, and live mDNS service browser.
  2. **mDNS Filtering & Rule Management** — Ordered allow/block/log rules across interfaces/VLANs, source CIDRs, service types, instance names, hostnames, and record types, plus a Rule Simulator.
  3. **Dashboard with mDNS History** — Real-time metrics, traffic trends, top service types, per-interface breakdowns, live SSE event ticker, and searchable historical inventory/event log.
  4. **Rule History (Allowed vs. Blocked)** — Full audit trail showing whether mDNS queries/announcements were **blocked**, **allowed**, or **logged**, which rule (or default policy) matched, source/destination interfaces, packet details, and repeat coalescing.
  5. **Password Auth & OIDC Auth** — Argon2id local authentication with RBAC + standard OIDC (Authorization Code + PKCE S256, discovery, JWKS validation, group-to-role mapping) usable side-by-side.
  6. **Defense-in-Depth Secret Protection** — Multi-layer leak prevention (`gitleaks`, `detect-secrets`, `pre-commit`, `pre-push` hooks, hardened `.gitignore`, CI scanners `gitleaks` + `trufflehog`, runtime secret encryption & log redaction).

---

## 2. System Architecture

```mermaid
flowchart TB
    Browser["Web Browser (React + TypeScript SPA)"]
    Proxy["Optional Reverse Proxy / TLS (Caddy / Traefik / Nginx)"]

    subgraph LXC["Proxmox VE — Debian 13 (Trixie) LXC Container"]
        API["FastAPI Backend + Static SPA (avahi-ui.service)"]
        Auth["Auth Module (Argon2id + Sessions + OIDC PKCE/JWKS)"]
        AvahiMgr["Avahi Manager (conf, services, hosts, systemd, D-Bus)"]
        FilterEngine["mDNS Policy Reflector & Rule Engine (asyncio UDP 5353)"]
        DB[("SQLite WAL DB\n(rules, mdns_history,\nrule_history, rollups, users)")]
        Secrets["/etc/avahi-ui/master.key (0600)\nRuntime config outside repo"]
        AvahiD["avahi-daemon 0.8-16\n(/etc/avahi/* + D-Bus)"]
        NFT["Optional nftables\n(table inet avahi_ui)"]
    end

    VLANs["Proxmox Bridges / VLAN vNICs\n(eth0: LAN, eth1: IoT, eth2: Guest, ...)"]

    Browser -->|HTTPS / HTTP + SSE| Proxy
    Proxy --> API
    API --> Auth
    API --> AvahiMgr
    API --> FilterEngine
    API --> DB
    Auth --> Secrets
    AvahiMgr -->|D-Bus + Atomic Files + Scoped Reload| AvahiD
    FilterEngine --> DB
    FilterEngine -.->|Optional hard block| NFT
    FilterEngine <-->|Multicast 224.0.0.251:5353 / ff02::fb:5353| VLANs
    AvahiD <-->|Local Discovery & Static Publish| VLANs
```

### Critical Design Decision: Dual-Mode mDNS Filtering

Debian 13 ships `avahi-daemon 0.8-16`, which natively supports `[reflector] reflect-filters=` (a global comma-separated allow-list of service types/names). However, native `avahi-daemon` **cannot**:
- Enforce **deny/block** rules or ordered priority chains,
- Filter **directionally** between VLANs (e.g., *allow AirPrint from `eth1` (IoT) → `eth0` (LAN), block `eth1` → `eth2` (Guest)*),
- Filter by source IP/CIDR, hostname glob/regex, or record type, or
- Emit **per-rule Allowed/Blocked history logs**.

To satisfy all requirements honestly without packet reflection loops, Avahi-UI implements **two mutually exclusive reflection modes**:

1. **Mode A — Policy Reflector Engine (Default, Recommended)**
   - `avahi-daemon` runs with `[reflector] enable-reflector=no` so it continues handling local publishing (`/etc/avahi/services/*.service`, `/etc/avahi/hosts`) and D-Bus browsing without ever double-reflecting packets.
   - Avahi-UI's asyncio **mDNS Policy Reflector** binds per-interface multicast sockets (`224.0.0.251:5353` IPv4 and `[ff02::fb]:5353` IPv6 with `SO_REUSEADDR`/`SO_REUSEPORT` and `IP_MULTICAST_LOOP=0`), parses RFC 6762 DNS wire messages (`dnslib`), evaluates the ordered Rule Chain per `(source_interface → target_interface)`, drops blocked records/queries, forwards permitted records (with companion SRV/TXT/A/AAAA records and a short-window packet-hash loop-prevention cache), and records every decision into `rule_history` and metrics rollups.
   - Optional **kernel `nftables` layer** (`table inet avahi_ui` only, never touching other tables) can hard-drop abusive mDNS flooding IPs/CIDRs at ingress when `CAP_NET_ADMIN` is available in the LXC.

2. **Mode B — Native Avahi Reflector Mode (Simple Passthrough)**
   - Enables `[reflector] enable-reflector=yes` in `/etc/avahi/avahi-daemon.conf` and disables the Python reflector.
   - Syncs simple service-type allow rules to Avahi's native `reflect-filters=` and interface toggles to `allow-interfaces` / `deny-interfaces`.
   - Passive D-Bus + mDNS monitoring still populates the mDNS Dashboard and service history; rules requiring directional/deny/IP filtering are clearly badged in the UI as requiring Mode A.

---

## 3. Defense-in-Depth Secret & Token Leak Prevention (Phase 0)

> **Immediate Workspace Finding**: An untracked `.git-credentials` file (permissions `0644`) currently exists inside the repository root directory, covered by a currently untracked `.gitignore`. Before any application code is written or committed, `.gitignore` must be hardened and committed first, and `.git-credentials` should be moved outside the repository (e.g., `~/.git-credentials` with `chmod 600`) or replaced with SSH/external credential storage.

Every commit, push, PR, and runtime component will be protected by **six layers**:

1. **Hardened `.gitignore` (committed first)**:
   - Permanently ignores `.git-credentials`, `.env`, `.env.*` (except `.env.example`), `*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.crt`, `*.sqlite*`, `*.db*`, `secrets/`, `master.key`, `bootstrap.token`, `.venv/`, `__pycache__/`, `node_modules/`, `dist/`, `.coverage`.
2. **Gitleaks (`.gitleaks.toml`)**:
   - Extends the standard Gitleaks ruleset with custom detectors for `.git-credentials` URLs, OIDC client secrets, Fernet/JWT/session keys, Proxmox API tokens (`PVEAPIToken=`), and committed password hashes outside test fixtures.
3. **Secondary Entropy Scanner (`detect-secrets` + `.secrets.baseline`)**:
   - Independent heuristic and high-entropy string scanner catching secrets that regex rules might miss.
4. **Git Hooks (`.pre-commit-config.yaml` + `.githooks/pre-push` + `scripts/setup-dev-security.sh`)**:
   - `pre-commit`: runs `gitleaks protect --staged --redact --verbose`, `detect-secrets`, `detect-private-key`, `check-added-large-files`, `check-merge-conflict`, YAML/JSON/TOML checks, a custom sensitive-filename denylist hook (hard-blocks staging `.env`, `*.key`, `*credentials*`, `*.db`, etc.), `ruff`, `bandit` (Python SAST), and `shellcheck`.
   - `pre-push`: runs `gitleaks detect` across all unpushed commits before anything leaves the machine.
   - Verified in Phase 0 with a synthetic dummy token test (confirming commit is blocked and never stored).
5. **GitHub Actions CI Security Gate (`.github/workflows/security.yml`)**:
   - Full-history (`fetch-depth: 0`) `gitleaks/gitleaks-action` + `trufflesecurity/trufflehog` on every push and PR.
   - `bandit` + `pip-audit` (Python security & CVE audit), `npm audit` + strict TypeScript check (Frontend), `shellcheck` (LXC scripts).
   - Recommended GitHub repo setting: enable **GitHub Secret Scanning** and **Push Protection** on `Zaryu/avahi-ui`.
6. **Application-Level Secret Hygiene**:
   - Zero hardcoded passwords, tokens, or default signing keys in code or tests (tests generate ephemeral random values at runtime).
   - Runtime secrets live strictly in `/etc/avahi-ui/` (`chmod 600`, root/`avahi-ui` owned).
   - OIDC `client_secret` encrypted at rest with Fernet key (`/etc/avahi-ui/master.key`), write-only in UI/API (GET endpoints return `has_client_secret: boolean`, never plaintext).
   - Structured log redaction middleware stripping `Authorization`, `Cookie`, `Set-Cookie`, `password`, `client_secret`, `id_token`, `access_token`, and `refresh_token`.
   - `.env.example` contains placeholder strings (`CHANGE_ME_*`) only.

---

## 4. Feature Specification

### 4.1 Dashboard & mDNS History
- **KPI Cards**: Avahi daemon status & uptime, active reflector mode, active LXC interfaces, discovered mDNS services count, 24h Allowed vs. Blocked totals & block rate.
- **Interactive Charts** (`1h` / `6h` / `24h` / `7d` / `30d` time ranges):
  - mDNS activity timeline (queries vs. responses / service discoveries).
  - Rule enforcement timeline (Allowed vs. Blocked stacked series).
  - Top discovered service types (`_airplay._tcp`, `_ipp._tcp`, `_googlecast._tcp`, `_hap._tcp`, etc.).
  - Per-interface / VLAN traffic breakdown and top blocked sources/services.
- **Live Event Ticker**: Real-time SSE stream (`/api/v1/stream`) of incoming mDNS discoveries and rule evaluations with pause/filter controls.
- **mDNS History View**: Searchable, paginated log of `DISCOVERED`, `UPDATED`, `EXPIRED`, `REMOVED`, `QUERY`, and `RESPONSE` events with filters (time range, interface, service type, hostname/IP, event type) and CSV/JSON export.

### 4.2 Manage mDNS
- **Live Service Browser**: Real-time table of active & recently seen services (instance name, service type, hostname, IPv4/IPv6, port, interface, TXT records drawer, first/last seen, status) with one-click *"Create Rule from Service"*.
- **Avahi Daemon Control**: Start / Stop / Restart / Reload `avahi-daemon` via allowlisted systemd commands (no `shell=True`), health status, and live `journalctl -u avahi-daemon` viewer.
- **Interface & VLAN Matrix**: Auto-detected LXC interfaces (`ip -j addr`) showing IPv4/IPv6, link state, VLAN tag, `MULTICAST` flag, and `allow-interfaces` / `deny-interfaces` toggles.
- **`avahi-daemon.conf` Editor**: Structured form covering `[server]`, `[wide-area]`, `[publish]`, `[reflector]`, and `[rlimits]` + raw diff preview + atomic write with timestamped backups and automatic rollback if `avahi-daemon` fails to reload.
- **Static Services (`/etc/avahi/services/*.service`)**: Guided CRUD + presets (AirPrint, AirPlay, SMB, HTTP, SSH, HomeKit, Custom) + XML schema validation + enable/disable toggle.
- **Static Hosts (`/etc/avahi/hosts`)**: CRUD editor for static `.local` hostname-to-IP records.

### 4.3 Manage Rules & mDNS Filtering
- **Ordered Rule Chain**: Priority-ordered table with drag-and-drop reordering (`@dnd-kit`), quick enable/disable switch, hit counts, and last-hit timestamp.
- **Rule Schema**:
  - `name`, `description`, `enabled`, `priority`
  - `action`: `ALLOW` | `BLOCK` | `LOG_ONLY`
  - Match criteria (all non-empty criteria ANDed):
    - `source_interfaces` (list or `*`) and `target_interfaces` (list or `*`)
    - `source_cidrs` (IPv4/IPv6 CIDR list)
    - `service_types` (exact or glob, e.g., `_airplay._tcp`, `_*.tcp`, autocomplete from discovered services)
    - `instance_pattern` (glob or regex)
    - `hostname_pattern` (glob or regex)
    - `record_types` (`PTR`, `SRV`, `TXT`, `A`, `AAAA`, `ALL`)
    - `ip_version` (`any` | `ipv4` | `ipv6`)
  - `log_matches` (`true`/`false`) to control per-rule history verbosity while always incrementing hit counters.
- **Default Policy**: Configurable `ALLOW` or `BLOCK` when no rule matches (clearly shown as the final row in the rule table).
- **Rule Templates / Presets**: One-click starter rules (e.g., *Allow AirPrint IoT → LAN*, *Allow AirPlay/RAOP IoT → LAN*, *Block Chromecast from Guest*, *Block mDNS from Guest VLAN*).
- **Rule Simulator ("Test Rule")**: Input a sample mDNS event (or replay one from history) and inspect the step-by-step evaluation trace showing exactly which rule matched and the resulting action.

### 4.4 Rule History (Blocked / Allowed Audit Trail)
- Dedicated view answering **"Was anything blocked or not?"**:
  - Filter by **Action** (`ALL` | `BLOCKED` | `ALLOWED` | `LOGGED`), **Rule** (including Default Policy), **Source Interface**, **Target Interface**, **Source IP**, **Service Type**, free-text search, and time range.
  - Displays timestamp, prominent `BLOCKED` / `ALLOWED` / `LOGGED` badge, matched rule name snapshot, source IP & interface → target interface(s), service type / record name / record type, coalesced repeat count badge (e.g., `×12` within a 5s dedup window to prevent chatty IoT devices from flooding SQLite), and expandable record details.
  - Quick actions: *"Jump to Rule"*, *"Create Exception Rule"*, and CSV/JSON export.

### 4.5 Authentication & Authorization (Password + OIDC)
- **Roles (RBAC)**:
  - `admin`: Full access (Avahi control, config, rules, auth/OIDC, user management, audit logs).
  - `viewer`: Read-only access (dashboard, mDNS browser/history, rules & rule history).
- **Local Password Authentication**:
  - Argon2id password hashing (`argon2-cffi`).
  - Safe first-run `/setup` bootstrap (gated by a random one-time token generated on first boot into `/etc/avahi-ui/bootstrap.token` with `0600` perms, or created via `avahi-ui-ctl create-admin`). No default password ever exists.
  - Sliding-window login rate limiting + lockout against brute force.
  - Server-side revocable sessions (token hashed with SHA-256 in DB), `HttpOnly`, `SameSite=Lax`, `Secure` (auto when behind HTTPS / `TRUST_PROXY_HEADERS`), and CSRF protection.
- **OIDC Authentication** (Authentik, Authelia, Keycloak, Pocket ID, Zitadel, Okta, Entra ID, Google, etc.):
  - Auto-discovery via `.well-known/openid-configuration` + **"Test Discovery"** button in UI.
  - Authorization Code Flow with **PKCE (`S256`)**, cryptographic `state`, and `nonce` validation.
  - ID Token signature & claim verification via cached provider JWKS (`iss`, `aud`, `exp`, `nonce`).
  - Configurable claim-to-role mapping (`admin_groups`, `viewer_groups`), user auto-provisioning, and side-by-side login UI.
  - Safety guard: disabling local password login requires at least one verified OIDC admin login, and emergency CLI recovery (`avahi-ui-ctl enable-local-auth`) guarantees admins cannot permanently lock themselves out.

---

## 5. Database Schema (SQLite WAL)

| Table | Purpose |
| --- | --- |
| `users` | Local & OIDC-provisioned accounts (`id`, `username`, `email`, `password_hash`, `role`, `auth_source`, `oidc_subject`, `is_active`, `created_at`, `last_login_at`) |
| `sessions` | Hashed session tokens (`id`, `user_id`, `token_hash`, `expires_at`, `ip_address`, `user_agent`, `created_at`, `revoked_at`) |
| `oidc_providers` | OIDC config (`id`, `enabled`, `display_name`, `issuer_url`, `client_id`, `client_secret_enc`, `scopes`, `groups_claim`, `admin_groups_json`, `viewer_groups_json`, `auto_provision`, `disable_local_login`) |
| `app_settings` | Key/value settings (filter mode, default policy, retention days, dedup window, proxy trust) |
| `mdns_services` | Current & historical service inventory (`service_type`, `instance_name`, `domain`, `hostname`, `ipv4`, `ipv6`, `port`, `txt_json`, `interface`, `first_seen_at`, `last_seen_at`, `status`, `announce_count`) |
| `mdns_events` | Chronological mDNS activity history (`timestamp`, `event_type`, `interface`, `src_ip`, `service_type`, `instance_name`, `hostname`, `details_json`) |
| `filter_rules` | Priority-ordered filter rules (`priority`, `name`, `description`, `enabled`, `action`, `source_interfaces_json`, `target_interfaces_json`, `source_cidrs_json`, `service_types_json`, `instance_pattern`, `hostname_pattern`, `record_types_json`, `ip_version`, `log_matches`, `hit_count`, `last_hit_at`) |
| `rule_history` | Allowed/Blocked evaluation log (`timestamp`, `rule_id`, `rule_name_snapshot`, `action`, `matched_default_policy`, `src_interface`, `dst_interfaces_json`, `src_ip`, `packet_type`, `service_type`, `record_name`, `record_type`, `repeat_count`, `details_json`) |
| `mdns_metrics_rollup` | Pre-aggregated `1m` and `1h` time buckets for fast dashboard queries |
| `audit_log` | Admin action log (config edits, rule changes, Avahi restarts, auth events — secrets redacted) |

**Retention & Storage Bounds**: Configurable defaults (raw `mdns_events` & `rule_history`: 14 days; `1m` rollups: 7 days; `1h` rollups: 365 days), 5-second burst coalescing on `rule_history`, and scheduled pruning + `PRAGMA wal_checkpoint(TRUNCATE)`.

---

## 6. REST & Streaming API Surface (`/api/v1`)

- **Auth & Setup**:
  - `GET /auth/status`, `POST /auth/setup`, `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`
  - `GET /auth/oidc/login`, `GET /auth/oidc/callback`
  - `GET/POST/PATCH/DELETE /users`, `GET/DELETE /sessions`
- **Dashboard & Live Stream**:
  - `GET /dashboard/summary`, `GET /dashboard/timeseries`, `GET /dashboard/breakdowns`
  - `GET /stream` (SSE live feed for mDNS discoveries & rule allow/block hits)
- **mDNS Management**:
  - `GET /mdns/status`, `POST /mdns/service/{start|stop|restart|reload}`, `GET /mdns/logs`
  - `GET /mdns/interfaces`
  - `GET/PUT /mdns/config`, `POST /mdns/config/diff`, `GET /mdns/config/backups`, `POST /mdns/config/rollback/{backup_id}`
  - `GET /mdns/services/live`, `GET /mdns/history` (+ `format=csv|json`)
  - `GET/POST/PUT/DELETE /mdns/static-services`, `GET/POST/PUT/DELETE /mdns/static-hosts`
- **Rules & Rule History**:
  - `GET/POST/PUT/DELETE /rules`, `POST /rules/reorder`, `POST /rules/simulate`, `GET /rules/presets`
  - `GET/PUT /rules/settings` (filter mode & default policy)
  - `GET /rule-history` (+ filters & CSV/JSON export)
- **Settings & Audit**:
  - `GET/PUT /settings/oidc`, `POST /settings/oidc/test-discovery`
  - `GET/PUT /settings/retention`, `POST /settings/prune`, `GET /settings/export` (redacted backup)
  - `GET /audit-logs`

---

## 7. Repository Structure

```text
Avahi-Ui/
├── .github/workflows/
│   ├── security.yml              # gitleaks + trufflehog + bandit + pip-audit + npm audit + shellcheck
│   └── ci.yml                    # pytest + ruff + mypy + vitest + tsc + vite build
├── .githooks/
│   └── pre-push                  # gitleaks detect on unpushed commits
├── .gitignore                    # Hardened ignore rules (committed first)
├── .gitleaks.toml                # Custom + default secret scanning rules
├── .pre-commit-config.yaml       # Local commit security & lint gates
├── .secrets.baseline             # detect-secrets baseline
├── .env.example                  # Placeholder-only config template
├── PLAN.md                       # This plan
├── README.md                     # Overview, quickstart & screenshots
├── backend/
│   ├── pyproject.toml
│   ├── alembic.ini
│   ├── alembic/versions/
│   ├── app/
│   │   ├── main.py               # FastAPI app, lifespan, security headers, SPA serving
│   │   ├── config.py             # Pydantic settings & /etc/avahi-ui/master.key
│   │   ├── cli.py                # avahi-ui-ctl admin CLI
│   │   ├── db/                   # Async SQLAlchemy models, session, repositories, retention
│   │   ├── auth/                 # Argon2id, sessions, CSRF, rate limiter, OIDC PKCE/JWKS
│   │   ├── avahi/                # avahi-daemon.conf, static services/hosts, D-Bus browser, systemd, interfaces
│   │   ├── mdns_filter/          # RFC 6762 packet parser, rule engine, asyncio reflector, optional nftables, SSE bus
│   │   └── api/                  # /api/v1 routers & Pydantic schemas
│   └── tests/                    # Unit & integration tests (mock Avahi/mDNS + real rule engine + auth/OIDC)
├── frontend/
│   ├── package.json
│   ├── tsconfig.json
│   ├── vite.config.ts
│   └── src/
│       ├── api/                  # Typed API client & SSE hook
│       ├── components/           # Layout, charts, badges, rule builder, diff viewer
│       ├── pages/                # Dashboard, mDNS, Rules, RuleHistory, Settings, Login, Setup
│       └── test/                 # Vitest component & logic tests
├── deploy/
│   ├── proxmox/
│   │   ├── install-lxc.sh        # Idempotent Debian 13 LXC installer
│   │   └── create-ct.sh          # Optional Proxmox host pct create helper
│   ├── systemd/
│   │   └── avahi-ui.service      # Hardened systemd unit
│   ├── sudoers/
│   │   └── avahi-ui              # Least-privilege avahi-daemon reload permissions
│   └── caddy/
│       └── Caddyfile.example     # Optional local HTTPS reverse proxy template
├── scripts/
│   ├── setup-dev-security.sh     # Installs gitleaks, pre-commit & git hooks locally
│   └── check-secrets.sh          # One-command full local secret scan
└── docs/
    └── proxmox-lxc.md            # Proxmox VE LXC multi-VLAN setup, multicast bridge & firewall guide
```

---

## 8. Proxmox VE Debian 13 (Trixie) LXC Deployment Plan

- **Recommended LXC resources**: Unprivileged Debian 13 (`debian-13-standard`) container, 1–2 vCPU, 512 MB RAM, 4 GB disk, `nesting=1` (optional), multiple vNICs (`net0`, `net1`, …) attached to each VLAN bridge to reflect/filter across.
- **Zero Node.js in production**: Frontend builds to static assets served directly by FastAPI/Uvicorn.
- **Least-privilege systemd unit (`avahi-ui.service`)**:
  - Dedicated `avahi-ui` system user/group.
  - `AmbientCapabilities=CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_NET_ADMIN` (for multicast UDP 5353 & optional scoped nftables).
  - `ProtectSystem=strict`, `PrivateTmp=true`, `ReadWritePaths=/var/lib/avahi-ui /etc/avahi /etc/avahi-ui`.
  - Scoped sudoers/polkit rule allowing only `systemctl start|stop|restart|reload|status avahi-daemon`.
- **Installer (`deploy/proxmox/install-lxc.sh`)**:
  - Installs Debian 13 packages (`avahi-daemon`, `avahi-utils`, `dbus`, `python3`, `python3-venv`, `nftables`, optional `caddy`).
  - Creates `/opt/avahi-ui`, `/etc/avahi-ui` (`0750`), `/var/lib/avahi-ui` (`0750`), generates `/etc/avahi-ui/master.key` (`0600`) and first-run `/etc/avahi-ui/bootstrap.token` (`0600`).
  - Installs and enables `avahi-daemon` and `avahi-ui.service`.
- **Documentation (`docs/proxmox-lxc.md`)**:
  - Multi-VLAN LXC NIC configuration, Proxmox Linux bridge multicast snooping / IGMP querier notes, Proxmox firewall rules (`UDP 5353`, UI port), and reverse proxy headers setup.

---

## 9. Phased Implementation & Verification Roadmap

| Phase | Scope | Verification Gate |
| --- | --- | --- |
| **Phase 0: Security Baseline** | Hardened `.gitignore`, `.gitleaks.toml`, `.pre-commit-config.yaml`, `.secrets.baseline`, `.githooks/pre-push`, `scripts/setup-dev-security.sh`, `scripts/check-secrets.sh`, `.github/workflows/security.yml` & `ci.yml`. | Install hooks, verify synthetic secret commit is blocked by `gitleaks` & `detect-secrets`, verify clean `scripts/check-secrets.sh` run. |
| **Phase 1: Backend Core & Auth** | FastAPI skeleton, SQLite WAL + Alembic migrations, Argon2id local auth, first-run `/setup`, sessions/CSRF/rate-limiting, full OIDC (Discovery + PKCE + JWKS + encrypted client secret + group RBAC), log redaction middleware, `avahi-ui-ctl`. | `pytest` covering password auth, RBAC, CSRF, lockout, OIDC PKCE/JWKS mock IdP flow, secret encryption & response masking, `ruff` + `bandit`. |
| **Phase 2: Avahi Management** | `avahi-daemon.conf` parser/writer/diff/backup/rollback, static `/etc/avahi/services/*.service` XML validation, `/etc/avahi/hosts`, `dbus-fast` live browser + mockable dev adapter, LXC interface detection, allowlisted systemd control, `mdns_services` & `mdns_events` persistence. | `pytest` covering conf round-trip/rollback, XML validation, D-Bus/mock ingestion, interface parsing, and API endpoints. |
| **Phase 3: mDNS Filtering, Reflector & History** | RFC 6762 DNS packet parser/builder, priority Rule Engine + Simulator, asyncio multi-interface Policy Reflector with loop prevention, Native `reflect-filters` sync mode, coalesced `rule_history`, `1m`/`1h` metrics rollups, SSE event bus, optional `nftables` module. | `pytest` with crafted mDNS wire packets verifying allow/block/log decisions, directional VLAN isolation, loop prevention, companion RR handling, history coalescing, and rollup queries. |
| **Phase 4: React + TypeScript Web UI** | Vite/TS/Tailwind app: Login & Setup, Dashboard (KPIs, charts, live ticker), mDNS Management (live browser, history, daemon/config diff, static services/hosts), Rules (drag-and-drop builder, presets, simulator), Rule History (blocked/allowed audit + export), Settings (Users, OIDC + Test Discovery, Retention, Audit Log). | `tsc --noEmit`, `npm run build`, Vitest tests, FastAPI serving built SPA, live browser/API smoke verification. |
| **Phase 5: Proxmox Debian 13 LXC Packaging** | `deploy/proxmox/install-lxc.sh`, `create-ct.sh`, `avahi-ui.service`, sudoers, `Caddyfile.example`, `docs/proxmox-lxc.md`, `README.md`. | `shellcheck` passes on all scripts, `systemd-analyze verify` on unit file, dry-run install verification on Debian 13. |
| **Phase 6: Final Verification & Security Audit** | Full test suite (`pytest` + frontend build/tests), end-to-end smoke test (setup → login → add rule → simulate/replay mDNS → inspect blocked/allowed history & dashboard), full `gitleaks` + `detect-secrets` + `bandit` + `npm audit` scan. | Zero test failures, zero secret findings, zero high-severity lint/SAST issues. |

---

## 10. Items to Confirm Before Implementation

1. **Backend Framework**: Confirm **Python 3.13 + FastAPI + Uvicorn (`uvloop`/`httptools`)** for the `python/fasthttp` request.
2. **Dual-Mode mDNS Filtering**: Confirm the **Policy Reflector Engine** as the default mode (enabling directional VLAN rules, deny rules, and exact Allowed/Blocked rule history) alongside optional **Native Avahi Reflector** mode.
3. **TLS / Reverse Proxy**: Confirm default HTTP binding inside the LXC with `TRUST_PROXY_HEADERS` support (for Traefik/Nginx/Caddy) plus an optional local Caddy HTTPS flag in `install-lxc.sh`.
4. **`.git-credentials` Hygiene**: Confirm moving the existing untracked `.git-credentials` out of the repository root (e.g., to `~/.git-credentials` with `chmod 600`) before Phase 0 commits begin.
