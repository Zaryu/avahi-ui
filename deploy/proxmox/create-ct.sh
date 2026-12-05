#!/usr/bin/env bash
set -euo pipefail

# Proxmox VE host helper: create an unprivileged Debian 13 LXC container for Avahi-UI
# Run on the Proxmox VE host as root.
#
# Example:
#   ./create-ct.sh --vmid 120 --hostname avahi-gateway \
#     --template local:vztmpl/debian-13-standard_13.0-1_amd64.tar.zst \
#     --net "name=eth0,bridge=vmbr0,ip=192.168.10.2/24,gw=192.168.10.1" \
#     --net "name=eth1,bridge=vmbr0,tag=20,ip=192.168.20.2/24" \
#     --net "name=eth2,bridge=vmbr0,tag=30,ip=192.168.30.2/24"

VMID=""
HOSTNAME="avahi-ui"
STORAGE="local-lvm"
TEMPLATE=""
CORES="1"
MEMORY="512"
SWAP="256"
DISK="4"
NETS=()
NAMESERVER=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --vmid) VMID="$2"; shift 2 ;;
    --hostname) HOSTNAME="$2"; shift 2 ;;
    --storage) STORAGE="$2"; shift 2 ;;
    --template) TEMPLATE="$2"; shift 2 ;;
    --cores) CORES="$2"; shift 2 ;;
    --memory) MEMORY="$2"; shift 2 ;;
    --disk) DISK="$2"; shift 2 ;;
    --net) NETS+=("$2"); shift 2 ;;
    --nameserver) NAMESERVER="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $0 --vmid ID --template VOLID --net NETSPEC [--net NETSPEC ...] [--hostname NAME] [--storage STORAGE] [--cores 1] [--memory 512] [--disk 4]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if ! command -v pct >/dev/null 2>&1; then
  echo "This script must be run on a Proxmox VE host with 'pct' installed." >&2
  exit 1
fi

if [ -z "$VMID" ] || [ -z "$TEMPLATE" ] || [ "${#NETS[@]}" -eq 0 ]; then
  echo "Error: --vmid, --template, and at least one --net are required." >&2
  exit 2
fi

CMD=(
  pct create "$VMID" "$TEMPLATE"
  --hostname "$HOSTNAME"
  --unprivileged 1
  --ostype debian
  --cores "$CORES"
  --memory "$MEMORY"
  --swap "$SWAP"
  --rootfs "${STORAGE}:${DISK}"
  --features "nesting=1"
  --onboot 1
)

IDX=0
for net_spec in "${NETS[@]}"; do
  CMD+=(--net"${IDX}" "$net_spec")
  IDX=$((IDX + 1))
done

if [ -n "$NAMESERVER" ]; then
  CMD+=(--nameserver "$NAMESERVER")
fi

echo "Creating LXC $VMID ($HOSTNAME)..."
"${CMD[@]}"
pct start "$VMID"

echo "Container $VMID started. Enter it with: pct enter $VMID"
echo "Then clone the repository and run: sudo ./deploy/proxmox/install-lxc.sh"
