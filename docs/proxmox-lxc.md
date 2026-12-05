# Deploying ZeroGate on Proxmox VE (Debian 13 LXC)

This guide covers creating an unprivileged Debian 13 (Trixie) LXC container on Proxmox VE, attaching multiple VLAN bridges, configuring multicast snooping, restricting Web UI interface access, and securing OIDC authentication.

---

## Quick Install (Proxmox Community-Scripts Style)

To create and provision a Debian 13 LXC automatically from the **Proxmox VE host shell** (using the `community-scripts/core` engine with `ct/zerogate.sh` and `install/zerogate-install.sh`):

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/Zaryu/zerogate/main/ct/zerogate.sh)"
```

During **Advanced Install**, the wizard asks if you want to configure additional network interfaces (`net1`, `net2`, ...) with custom bridges/SDN vnets, VLAN tags (`1-4094`), IPv4/IPv6 settings, and optional MAC/MTU/firewall options. For non-interactive multi-NIC provisioning, pass semicolon-separated specs:

```bash
var_extra_nets="name=eth1,bridge=vmbr0,tag=20,ip=192.168.20.2/24;name=eth2,bridge=vmbr0,tag=30,ip=dhcp" \
  bash -c "$(curl -fsSL https://raw.githubusercontent.com/Zaryu/zerogate/main/ct/zerogate.sh)"
```

After installation:
- **No repeating by default**: Both `avahi-daemon` (`enable-reflector=no`) and ZeroGate keep cross-interface mDNS repeating disabled until you explicitly add **Interface Repeaters** in the Web UI (**Filter Rules** or **mDNS & Avahi -> Interface Repeaters**).
- Add or modify extra VLAN vNICs (`net1`, `net2`, …) anytime in the Proxmox Web UI (**Network → Add**).
- Retrieve the first-run bootstrap token inside the LXC via `cat /etc/zerogate/bootstrap.token` and visit `http://<lxc-ip>:8080/setup`.
- Run `update` inside the LXC shell anytime to pull the latest `main` commit and rebuild. Existing **Avahi-UI** installations are automatically migrated to ZeroGate paths, database names, and systemd units during `update`.

---

## 1. Container Sizing & Template

- **OS Template**: Debian 13 (`debian-13-standard`)
- **Type**: Unprivileged LXC (`unprivileged=1`, `nesting=1`)
- **CPU / RAM / Disk**: 1 vCPU, 512 MB–1 GB RAM, 4 GB rootfs (2 vCPU / 1 GB RAM recommended for busy multi-VLAN networks)

Update templates on your Proxmox host:

```bash
pveam update
pveam available --section system | grep debian-13
pveam download local debian-13-standard_13.x-1_amd64.tar.zst
```

---

## 2. Multi-VLAN LXC Network Setup

An mDNS Policy Reflector bridges multicast (`224.0.0.251:5353` IPv4 / `ff02::fb:5353` IPv6) between subnets/VLANs. Attach one vNIC (`net0`, `net1`, `net2`, …) in the LXC for each VLAN you want ZeroGate to observe and filter.

Example using [`create-ct.sh`](../deploy/proxmox/create-ct.sh) on the Proxmox host:

```bash
./deploy/proxmox/create-ct.sh \
  --vmid 120 \
  --hostname zerogate \
  --template local:vztmpl/debian-13-standard_13.0-1_amd64.tar.zst \
  --net "name=eth0,bridge=vmbr0,ip=192.168.10.2/24,gw=192.168.10.1" \
  --net "name=eth1,bridge=vmbr0,tag=20,ip=192.168.20.2/24" \
  --net "name=eth2,bridge=vmbr0,tag=30,ip=192.168.30.2/24"
```

> **Note**: Do **not** configure default gateways on secondary VLAN NICs (`eth1`, `eth2`); only the management/LAN NIC (`eth0`) needs a default route.

---

## 3. Linux Bridge Multicast Snooping & IGMP Querier Notes

If you use VLAN-aware Proxmox Linux bridges (`vmbr0`) with IGMP snooping enabled and mDNS announcements fail to cross physical switch ports or VM bridges:

1. Ensure your router/switch runs an **IGMPv2/v3 Querier** on each VLAN, **or** disable multicast snooping on the Proxmox bridge if needed:
   ```bash
   # Check current setting on Proxmox host:
   cat /sys/class/net/vmbr0/bridge/multicast_snooping
   ```
2. On Proxmox SDN or Open vSwitch setups, verify multicast flooding is permitted on the VLAN bridge ports.

---

## 4. Proxmox VE Firewall & Web UI Interface Binding

If the Proxmox Datacenter / LXC Firewall is enabled:

| Direction | Protocol | Port | Source / Notes |
| --- | --- | --- | --- |
| **IN** | UDP | `5353` | Multicast `224.0.0.251/32` & `ff02::fb/128` on all reflected VLAN NICs |
| **OUT** | UDP | `5353` | Multicast `224.0.0.251/32` & `ff02::fb/128` on all reflected VLAN NICs |
| **IN** | TCP | `8080` (or `443` with Caddy) | Management LAN / Reverse Proxy IP only (block from IoT & Guest VLANs) |

You can also restrict ZeroGate's own HTTP sockets directly in **Settings → Web UI Access** (uses Linux `SO_BINDTODEVICE` so IoT/untrusted VLAN NICs never accept connections). If you ever lock yourself out of the Web UI, recover inside the LXC shell:

```bash
sudo zerogate-ctl reset-web-interface
sudo systemctl restart zerogate
```

---

## 5. Inside the Debian 13 LXC: Manual Install

Enter the container (`pct enter 120`), clone the repository, and run the idempotent installer:

```bash
git clone https://github.com/Zaryu/zerogate.git
cd zerogate
sudo ./deploy/proxmox/install-lxc.sh
```

Or with local HTTPS via Caddy:

```bash
sudo ./deploy/proxmox/install-lxc.sh --with-caddy --domain zerogate.lan.internal
```

### First-Run Administrator Bootstrap

Retrieve the generated one-time setup token inside the LXC:

```bash
sudo cat /etc/zerogate/bootstrap.token
```

Open `http://<lxc-ip>:8080/setup` (or `https://zerogate.lan.internal/setup`), paste the token, and create your administrator account. The bootstrap token file is automatically deleted once setup completes.

---

## 6. Reverse Proxy (Traefik / Nginx / Caddy) & OIDC Notes

When placing ZeroGate behind an external reverse proxy:

1. Set `ZEROGATE_TRUST_PROXY_HEADERS=true` in `/etc/zerogate/config.env` and restart `zerogate`.
2. Ensure your proxy forwards `X-Forwarded-Proto` and `X-Forwarded-For` and disables response buffering for `/api/v1/stream` (SSE). See [`deploy/caddy/Caddyfile.example`](../deploy/caddy/Caddyfile.example).
3. Configure your OIDC provider (Keycloak, Authentik, Authelia, Pocket ID, etc.) redirect URI to:
   `https://<your-zerogate-domain>/api/v1/auth/oidc/callback`
   *(For Keycloak Issuer URL, use the realm root URL such as `https://auth.example.com/realms/myrealm` without `/.well-known/openid-configuration`.)*
4. Keep local login enabled until you verify an OIDC admin login succeeds. If you ever lock yourself out after disabling local login, run inside the LXC:
   ```bash
   sudo zerogate-ctl enable-local-auth
   sudo zerogate-ctl reset-password --username admin
   ```
