#!/usr/bin/env bash
set -euo pipefail

# Idempotent Debian 13 (Trixie) LXC installer for ZeroGate
# Usage: sudo ./deploy/proxmox/install-lxc.sh [--port 8080] [--with-caddy] [--domain zerogate.local] [--source-dir /path/to/repo] [--repo URL]

PORT="8080"
WITH_CADDY=0
DOMAIN="zerogate.local"
if [ -n "${BASH_SOURCE[0]:-}" ]; then
  SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
  DEFAULT_SOURCE=$(cd "$SCRIPT_DIR/../.." && pwd)
else
  DEFAULT_SOURCE=""
fi
SOURCE_DIR="$DEFAULT_SOURCE"
REPO_URL=""
INSTALL_DIR="/opt/zerogate"
CONFIG_DIR="/etc/zerogate"
DATA_DIR="/var/lib/zerogate"
APP_USER="zerogate"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --port)
      PORT="$2"
      shift 2
      ;;
    --with-caddy)
      WITH_CADDY=1
      shift
      ;;
    --domain)
      DOMAIN="$2"
      shift 2
      ;;
    --source-dir)
      SOURCE_DIR="$2"
      shift 2
      ;;
    --repo)
      REPO_URL="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--port 8080] [--with-caddy] [--domain HOST] [--source-dir DIR] [--repo URL]"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run this installer as root (or with sudo)." >&2
  exit 1
fi

echo "[1/7] Installing Debian 13 system packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update
PACKAGES=(
  avahi-daemon
  avahi-utils
  dbus
  python3
  python3-venv
  python3-pip
  nftables
  polkitd
  nodejs
  npm
  git
  rsync
)
if [ "$WITH_CADDY" -eq 1 ]; then
  PACKAGES+=(caddy)
fi
apt-get install -y "${PACKAGES[@]}"

echo "[2/7] Creating system user and directories..."
if ! id -u "$APP_USER" >/dev/null 2>&1; then
  useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin --user-group "$APP_USER"
fi

# Seamless migration from legacy Avahi-UI installation if present
if { [ -d /opt/avahi-ui ] || [ -d /etc/avahi-ui ] || [ -d /var/lib/avahi-ui ]; } && [ ! -d "$INSTALL_DIR" ]; then
  echo "Detected legacy Avahi-UI installation — migrating state and config to ZeroGate..."
  systemctl disable --now avahi-ui >/dev/null 2>&1 || true

  if [ -d /etc/avahi-ui ] && [ ! -e "$CONFIG_DIR" ]; then
    mv /etc/avahi-ui "$CONFIG_DIR"
    if [ -f "$CONFIG_DIR/config.env" ]; then
      sed -i \
        -e 's/^AVAHI_UI_/ZEROGATE_/g' \
        -e 's|/var/lib/avahi-ui|/var/lib/zerogate|g' \
        -e 's|/etc/avahi-ui|/etc/zerogate|g' \
        "$CONFIG_DIR/config.env"
    fi
  fi

  if [ -d /var/lib/avahi-ui ] && [ ! -e "$DATA_DIR" ]; then
    mv /var/lib/avahi-ui "$DATA_DIR"
    for suffix in "" "-wal" "-shm"; do
      if [ -f "$DATA_DIR/avahi-ui.db${suffix}" ] && [ ! -e "$DATA_DIR/zerogate.db${suffix}" ]; then
        mv "$DATA_DIR/avahi-ui.db${suffix}" "$DATA_DIR/zerogate.db${suffix}"
      fi
    done
  fi

  rm -f /etc/systemd/system/avahi-ui.service \
        /etc/polkit-1/rules.d/50-avahi-ui.rules \
        /usr/local/bin/avahi-ui-ctl
  rm -rf /opt/avahi-ui
fi

mkdir -p "$INSTALL_DIR" "$CONFIG_DIR" "$DATA_DIR/backups" /etc/avahi/services
chown -R "$APP_USER:$APP_USER" "$CONFIG_DIR" "$DATA_DIR"
chmod 750 "$CONFIG_DIR" "$DATA_DIR" "$DATA_DIR/backups"

# Allow zerogate user to manage /etc/avahi files atomically while keeping avahi-daemon readable
chgrp -R "$APP_USER" /etc/avahi
chmod 775 /etc/avahi /etc/avahi/services
[ -f /etc/avahi/avahi-daemon.conf ] && chmod 664 /etc/avahi/avahi-daemon.conf
[ -f /etc/avahi/hosts ] && chmod 664 /etc/avahi/hosts

echo "[3/7] Syncing application source into $INSTALL_DIR..."
if [ -z "$REPO_URL" ] && { [ -z "$SOURCE_DIR" ] || [ ! -f "$SOURCE_DIR/backend/app/main.py" ]; }; then
  REPO_URL="https://github.com/Zaryu/zerogate.git"
fi
if [ -n "$REPO_URL" ]; then
  if [ -d "$INSTALL_DIR/.git" ]; then
    git -C "$INSTALL_DIR" remote set-url origin "$REPO_URL"
    git -C "$INSTALL_DIR" pull --ff-only
  else
    rm -rf "$INSTALL_DIR"
    git clone "$REPO_URL" "$INSTALL_DIR"
  fi
else
  rsync -a --delete \
    --exclude '.git' \
    --exclude 'backend/.venv' \
    --exclude 'frontend/node_modules' \
    --exclude 'frontend/dist' \
    --exclude '*.db*' \
    "$SOURCE_DIR/" "$INSTALL_DIR/"
fi

echo "[4/7] Building React/TypeScript frontend..."
cd "$INSTALL_DIR/frontend"
npm ci
npm run build
rm -rf "$INSTALL_DIR/backend/app/static"
cp -r "$INSTALL_DIR/frontend/dist" "$INSTALL_DIR/backend/app/static"

echo "[5/7] Setting up Python virtualenv and backend..."
python3 -m venv "$INSTALL_DIR/venv"
"$INSTALL_DIR/venv/bin/pip" install --upgrade pip
"$INSTALL_DIR/venv/bin/pip" install "$INSTALL_DIR/backend"
ln -sf "$INSTALL_DIR/venv/bin/zerogate-ctl" /usr/local/bin/zerogate-ctl
chown -R "$APP_USER:$APP_USER" "$INSTALL_DIR"

echo "[6/7] Installing config, Polkit rule, and systemd unit..."
if [ ! -f "$CONFIG_DIR/config.env" ]; then
  BIND_HOST="0.0.0.0"
  TRUST_PROXY="false"
  if [ "$WITH_CADDY" -eq 1 ]; then
    BIND_HOST="127.0.0.1"
    TRUST_PROXY="true"
  fi
  cat > "$CONFIG_DIR/config.env" <<EOF
ZEROGATE_HOST=$BIND_HOST
ZEROGATE_PORT=$PORT
ZEROGATE_DATA_DIR=$DATA_DIR
ZEROGATE_CONFIG_DIR=$CONFIG_DIR
ZEROGATE_AVAHI_DIR=/etc/avahi
ZEROGATE_TRUST_PROXY_HEADERS=$TRUST_PROXY
ZEROGATE_COOKIE_SECURE=auto
ZEROGATE_ENABLE_REFLECTOR_SOCKETS=true
ZEROGATE_LOG_LEVEL=INFO
EOF
  chown "$APP_USER:$APP_USER" "$CONFIG_DIR/config.env"
  chmod 640 "$CONFIG_DIR/config.env"
fi

# Run initial config/key check as zerogate user
if [ ! -f "$DATA_DIR/zerogate.db" ]; then
  # Fresh install: ensure avahi-daemon does not reflect mDNS by default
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
  chgrp "$APP_USER" /etc/avahi/avahi-daemon.conf
  chmod 664 /etc/avahi/avahi-daemon.conf
fi
su -s /bin/sh "$APP_USER" -c "set -a; . '$CONFIG_DIR/config.env'; set +a; '$INSTALL_DIR/venv/bin/zerogate-ctl' check-config"

install -Dm 644 "$INSTALL_DIR/deploy/polkit/50-zerogate.rules" /etc/polkit-1/rules.d/50-zerogate.rules
install -Dm 644 "$INSTALL_DIR/deploy/systemd/zerogate.service" /etc/systemd/system/zerogate.service

if [ "$WITH_CADDY" -eq 1 ]; then
  cat > /etc/caddy/Caddyfile <<EOF
$DOMAIN {
    tls internal

    reverse_proxy 127.0.0.1:$PORT {
        flush_interval -1
        header_up X-Forwarded-Proto {scheme}
        header_up X-Forwarded-For {remote_host}
    }
}
EOF
  systemctl enable --now caddy
  systemctl reload caddy
fi

echo "[7/7] Enabling and starting avahi-daemon & zerogate..."
systemctl daemon-reload
systemctl enable --now dbus avahi-daemon zerogate
systemctl restart zerogate

echo ""
echo "============================================================"
echo "ZeroGate installation complete!"
if [ "$WITH_CADDY" -eq 1 ]; then
  echo "Web UI URL: https://$DOMAIN"
else
  echo "Web UI URL: http://<container-ip>:$PORT"
fi
echo ""
echo "To complete initial administrator setup, open /setup and enter:"
echo "  cat $CONFIG_DIR/bootstrap.token"
echo "============================================================"
