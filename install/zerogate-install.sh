#!/usr/bin/env bash
# shellcheck disable=SC1090,SC1091,SC2154

# Copyright (c) 2021-2026 community-scripts ORG & Zaryu
# Adapted from community-scripts/ProxmoxVE (MIT)
# License: MIT | https://github.com/Zaryu/zerogate/blob/main/LICENSE
# Source: https://github.com/Zaryu/zerogate

source /dev/stdin <<<"$FUNCTIONS_FILE_PATH"
color
verb_ip6
catch_errors
setting_up_container
network_check
update_os

msg_info "Installing Dependencies"
$STD apt-get install -y \
  avahi-daemon \
  avahi-utils \
  dbus \
  python3 \
  python3-venv \
  python3-pip \
  nftables \
  polkitd \
  nodejs \
  npm \
  git \
  ca-certificates
msg_ok "Installed Dependencies"

msg_info "Setting up zerogate user and permissions"
if ! id -u zerogate >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/zerogate --shell /usr/sbin/nologin --user-group zerogate
fi
mkdir -p /opt/zerogate /etc/zerogate /var/lib/zerogate/backups /etc/avahi/services
chown -R zerogate:zerogate /etc/zerogate /var/lib/zerogate
chmod 750 /etc/zerogate /var/lib/zerogate /var/lib/zerogate/backups

chgrp -R zerogate /etc/avahi
chmod 775 /etc/avahi /etc/avahi/services
[ -f /etc/avahi/avahi-daemon.conf ] && chmod 664 /etc/avahi/avahi-daemon.conf
[ -f /etc/avahi/hosts ] && chmod 664 /etc/avahi/hosts
msg_ok "Configured user and permissions"

msg_info "Cloning ZeroGate"
rm -rf /opt/zerogate
$STD git clone --depth 1 --branch main https://github.com/Zaryu/zerogate.git /opt/zerogate
msg_ok "Cloned ZeroGate"

msg_info "Building Frontend"
cd /opt/zerogate/frontend || exit 1
$STD npm ci
$STD npm run build
rm -rf /opt/zerogate/backend/app/static
cp -r /opt/zerogate/frontend/dist /opt/zerogate/backend/app/static
rm -rf /opt/zerogate/frontend/node_modules
msg_ok "Built Frontend"

msg_info "Setting up Python Backend"
$STD python3 -m venv /opt/zerogate/venv
$STD /opt/zerogate/venv/bin/pip install --upgrade pip
$STD /opt/zerogate/venv/bin/pip install /opt/zerogate/backend
ln -sf /opt/zerogate/venv/bin/zerogate-ctl /usr/local/bin/zerogate-ctl
chown -R zerogate:zerogate /opt/zerogate
msg_ok "Configured Python Backend"

msg_info "Configuring ZeroGate & Services"
cat <<'EOF' >/etc/zerogate/config.env
ZEROGATE_HOST=0.0.0.0
ZEROGATE_PORT=8080
ZEROGATE_DATA_DIR=/var/lib/zerogate
ZEROGATE_CONFIG_DIR=/etc/zerogate
ZEROGATE_AVAHI_DIR=/etc/avahi
ZEROGATE_TRUST_PROXY_HEADERS=false
ZEROGATE_COOKIE_SECURE=auto
ZEROGATE_ENABLE_REFLECTOR_SOCKETS=true
ZEROGATE_LOG_LEVEL=INFO
EOF
chown zerogate:zerogate /etc/zerogate/config.env
chmod 640 /etc/zerogate/config.env

# Ensure avahi-daemon never reflects mDNS across interfaces by default
python3 - <<'PY'
import configparser
from pathlib import Path

conf_path = Path("/etc/avahi/avahi-daemon.conf")
cp = configparser.ConfigParser(interpolation=None)
cp.optionxform = str.lower
if conf_path.is_file():
    cp.read_string(conf_path.read_text(encoding="utf-8"))
for sec in ("server", "wide-area", "publish", "reflector", "rlimits"):
    if not cp.has_section(sec):
        cp.add_section(sec)
cp.set("reflector", "enable-reflector", "no")
with conf_path.open("w", encoding="utf-8") as handle:
    cp.write(handle, space_around_delimiters=False)
PY
chgrp zerogate /etc/avahi/avahi-daemon.conf
chmod 664 /etc/avahi/avahi-daemon.conf

$STD su -s /bin/sh zerogate -c "set -a; . /etc/zerogate/config.env; set +a; /opt/zerogate/venv/bin/zerogate-ctl check-config"

install -Dm 644 /opt/zerogate/deploy/polkit/50-zerogate.rules /etc/polkit-1/rules.d/50-zerogate.rules
install -Dm 644 /opt/zerogate/deploy/systemd/zerogate.service /etc/systemd/system/zerogate.service
$STD systemctl daemon-reload
$STD systemctl enable --now dbus avahi-daemon zerogate
msg_ok "Created and started ZeroGate Service"

motd_ssh
customize
cleanup_lxc
