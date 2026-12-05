#!/usr/bin/env bash
# Backwards-compatibility shim: Avahi-UI has been renamed to ZeroGate.
# Existing Proxmox LXCs running `update` will automatically migrate to ZeroGate.
set -euo pipefail
exec bash -c "$(curl -fsSL https://raw.githubusercontent.com/Zaryu/zerogate/main/ct/zerogate.sh)"
