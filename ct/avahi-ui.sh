#!/usr/bin/env bash
# shellcheck disable=SC1090,SC1091,SC2034,SC2154
export COMMUNITY_SCRIPTS_URL="${COMMUNITY_SCRIPTS_URL:-https://raw.githubusercontent.com/Zaryu/avahi-ui/main}"
_cs_boot="${COMMUNITY_SCRIPTS_CORE_DIR:-$(dirname "${BASH_SOURCE[0]}")/../../core}/core/build.func"
source "$_cs_boot" 2>/dev/null || source <(curl -fsSL "${COMMUNITY_SCRIPTS_CORE_URL:-https://raw.githubusercontent.com/community-scripts/core/main}/core/build.func")
# Copyright (c) 2021-2026 community-scripts ORG & Zaryu
# Adapted from community-scripts/ProxmoxVE (MIT)
# License: MIT | https://github.com/Zaryu/avahi-ui/blob/main/LICENSE
# Source: https://github.com/Zaryu/avahi-ui

APP="Avahi-UI"
var_tags="${var_tags:-network;mdns;avahi}"
var_cpu="${var_cpu:-1}"
var_ram="${var_ram:-1024}"
var_disk="${var_disk:-4}"
var_os="${var_os:-debian}"
var_version="${var_version:-13}"
var_arm64="${var_arm64:-yes}"
var_unprivileged="${var_unprivileged:-1}"

header_info "$APP"
variables
color
catch_errors

function update_script() {
  header_info
  check_container_storage
  check_container_resources
  if [[ ! -d /opt/avahi-ui ]] || [[ ! -f /etc/systemd/system/avahi-ui.service ]]; then
    msg_error "No ${APP} Installation Found!"
    exit
  fi

  msg_info "Checking for ${APP} updates"
  git -c safe.directory=/opt/avahi-ui -C /opt/avahi-ui fetch --depth 1 origin main &>/dev/null
  local_rev=$(git -c safe.directory=/opt/avahi-ui -C /opt/avahi-ui rev-parse HEAD)
  remote_rev=$(git -c safe.directory=/opt/avahi-ui -C /opt/avahi-ui rev-parse origin/main)
  if [[ "$local_rev" == "$remote_rev" ]]; then
    msg_ok "${APP} is already up to date (${local_rev:0:8})"
    exit 0
  fi
  msg_ok "Update available (${local_rev:0:8} -> ${remote_rev:0:8})"

  msg_info "Stopping ${APP} Service"
  systemctl stop avahi-ui
  msg_ok "Stopped ${APP} Service"

  msg_info "Updating ${APP} source"
  $STD git -c safe.directory=/opt/avahi-ui -C /opt/avahi-ui reset --hard origin/main
  msg_ok "Updated ${APP} source"

  msg_info "Rebuilding Frontend"
  cd /opt/avahi-ui/frontend || exit 1
  $STD npm ci
  $STD npm run build
  rm -rf /opt/avahi-ui/backend/app/static
  cp -r /opt/avahi-ui/frontend/dist /opt/avahi-ui/backend/app/static
  rm -rf /opt/avahi-ui/frontend/node_modules
  msg_ok "Rebuilt Frontend"

  msg_info "Updating Python Backend"
  $STD /opt/avahi-ui/venv/bin/pip install --upgrade /opt/avahi-ui/backend
  install -Dm 644 /opt/avahi-ui/deploy/polkit/50-avahi-ui.rules /etc/polkit-1/rules.d/50-avahi-ui.rules
  install -Dm 644 /opt/avahi-ui/deploy/systemd/avahi-ui.service /etc/systemd/system/avahi-ui.service
  chown -R avahi-ui:avahi-ui /opt/avahi-ui
  $STD systemctl daemon-reload
  msg_ok "Updated Python Backend"

  msg_info "Starting ${APP} Service"
  systemctl start avahi-ui
  msg_ok "Started ${APP} Service"
  msg_ok "Updated successfully!"
  exit
}

start
build_container
description

msg_ok "Completed Successfully!\n"
echo -e "${CREATING}${GN}${APP} setup has been successfully initialized!${CL}"
echo -e "${INFO}${YW} Access it using the following URL:${CL}"
echo -e "${TAB}${GATEWAY}${BGN}http://${IP}:8080${CL}"
echo -e "${INFO}${YW} Initial setup bootstrap token (inside the LXC):${CL}"
echo -e "${TAB}${BGN}cat /etc/avahi-ui/bootstrap.token${CL}"
