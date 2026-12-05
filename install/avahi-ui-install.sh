#!/usr/bin/env bash
# shellcheck disable=SC1090,SC1091,SC2154

# Copyright (c) 2021-2026 community-scripts ORG & Zaryu
# Adapted from community-scripts/ProxmoxVE (MIT)
# License: MIT | https://github.com/Zaryu/avahi-ui/blob/main/LICENSE
# Source: https://github.com/Zaryu/avahi-ui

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

msg_info "Setting up avahi-ui user and permissions"
if ! id -u avahi-ui >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/avahi-ui --shell /usr/sbin/nologin --user-group avahi-ui
fi
mkdir -p /opt/avahi-ui /etc/avahi-ui /var/lib/avahi-ui/backups /etc/avahi/services
chown -R avahi-ui:avahi-ui /etc/avahi-ui /var/lib/avahi-ui
chmod 750 /etc/avahi-ui /var/lib/avahi-ui /var/lib/avahi-ui/backups

chgrp -R avahi-ui /etc/avahi
chmod 775 /etc/avahi /etc/avahi/services
[ -f /etc/avahi/avahi-daemon.conf ] && chmod 664 /etc/avahi/avahi-daemon.conf
[ -f /etc/avahi/hosts ] && chmod 664 /etc/avahi/hosts
msg_ok "Configured user and permissions"

msg_info "Cloning Avahi-UI"
rm -rf /opt/avahi-ui
$STD git clone --depth 1 --branch main https://github.com/Zaryu/avahi-ui.git /opt/avahi-ui
msg_ok "Cloned Avahi-UI"

msg_info "Building Frontend"
cd /opt/avahi-ui/frontend || exit 1
$STD npm ci
$STD npm run build
rm -rf /opt/avahi-ui/backend/app/static
cp -r /opt/avahi-ui/frontend/dist /opt/avahi-ui/backend/app/static
rm -rf /opt/avahi-ui/frontend/node_modules
msg_ok "Built Frontend"

msg_info "Setting up Python Backend"
$STD python3 -m venv /opt/avahi-ui/venv
$STD /opt/avahi-ui/venv/bin/pip install --upgrade pip
$STD /opt/avahi-ui/venv/bin/pip install /opt/avahi-ui/backend
ln -sf /opt/avahi-ui/venv/bin/avahi-ui-ctl /usr/local/bin/avahi-ui-ctl
chown -R avahi-ui:avahi-ui /opt/avahi-ui
msg_ok "Configured Python Backend"

msg_info "Configuring Avahi-UI & Services"
cat <<'EOF' >/etc/avahi-ui/config.env
AVAHI_UI_HOST=0.0.0.0
AVAHI_UI_PORT=8080
AVAHI_UI_DATA_DIR=/var/lib/avahi-ui
AVAHI_UI_CONFIG_DIR=/etc/avahi-ui
AVAHI_UI_AVAHI_DIR=/etc/avahi
AVAHI_UI_TRUST_PROXY_HEADERS=false
AVAHI_UI_COOKIE_SECURE=auto
AVAHI_UI_ENABLE_REFLECTOR_SOCKETS=true
AVAHI_UI_LOG_LEVEL=INFO
EOF
chown avahi-ui:avahi-ui /etc/avahi-ui/config.env
chmod 640 /etc/avahi-ui/config.env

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
chgrp avahi-ui /etc/avahi/avahi-daemon.conf
chmod 664 /etc/avahi/avahi-daemon.conf

$STD su -s /bin/sh avahi-ui -c "set -a; . /etc/avahi-ui/config.env; set +a; /opt/avahi-ui/venv/bin/avahi-ui-ctl check-config"

install -Dm 644 /opt/avahi-ui/deploy/polkit/50-avahi-ui.rules /etc/polkit-1/rules.d/50-avahi-ui.rules
install -Dm 644 /opt/avahi-ui/deploy/systemd/avahi-ui.service /etc/systemd/system/avahi-ui.service
$STD systemctl daemon-reload
$STD systemctl enable --now dbus avahi-daemon avahi-ui
msg_ok "Created and started Avahi-UI Service"

motd_ssh
customize
cleanup_lxc
