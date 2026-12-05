#!/usr/bin/env bash
# shellcheck disable=SC1090,SC1091,SC2034,SC2154
export COMMUNITY_SCRIPTS_URL="${COMMUNITY_SCRIPTS_URL:-https://raw.githubusercontent.com/Zaryu/zerogate/main}"
_cs_boot="${COMMUNITY_SCRIPTS_CORE_DIR:-$(dirname "${BASH_SOURCE[0]}")/../../core}/core/build.func"
source "$_cs_boot" 2>/dev/null || source <(curl -fsSL "${COMMUNITY_SCRIPTS_CORE_URL:-https://raw.githubusercontent.com/community-scripts/core/main}/core/build.func")
# Copyright (c) 2021-2026 community-scripts ORG & Zaryu
# Adapted from community-scripts/ProxmoxVE (MIT)
# License: MIT | https://github.com/Zaryu/zerogate/blob/main/LICENSE
# Source: https://github.com/Zaryu/zerogate

APP="ZeroGate"
var_tags="${var_tags:-network;mdns;firewall}"
var_cpu="${var_cpu:-1}"
var_ram="${var_ram:-1024}"
var_disk="${var_disk:-4}"
var_os="${var_os:-debian}"
var_version="${var_version:-13}"
var_arm64="${var_arm64:-yes}"
var_unprivileged="${var_unprivileged:-1}"
var_extra_nets="${var_extra_nets:-}"

EXTRA_NET_SPECS=()
EXTRA_NET_NAMES=()

_zg_trim() {
  local s="$1"
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

_zg_valid_iface_name() {
  local name="$1" existing
  [[ "$name" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$ ]] || return 1
  [[ "$name" == "eth0" ]] && return 1
  for existing in "${EXTRA_NET_NAMES[@]}"; do
    [[ "$existing" == "$name" ]] && return 1
  done
  return 0
}

_zg_valid_bridge() {
  local brg="$1"
  if declare -F validate_bridge >/dev/null 2>&1; then
    validate_bridge "$brg"
    return $?
  fi
  [[ -d "/sys/class/net/${brg}" ]]
}

_zg_valid_sdn() {
  local vnet="$1"
  if declare -F validate_sdn_vnet >/dev/null 2>&1; then
    validate_sdn_vnet "$vnet"
    return $?
  fi
  [[ -f /etc/pve/sdn/vnets.cfg ]] && grep -qE "^vnet:[[:space:]]*${vnet}([[:space:]]|$)" /etc/pve/sdn/vnets.cfg 2>/dev/null
}

_zg_valid_vlan() {
  local vlan="$1"
  [[ -z "$vlan" ]] && return 0
  if declare -F validate_vlan_tag >/dev/null 2>&1; then
    validate_vlan_tag "$vlan"
    return $?
  fi
  [[ "$vlan" =~ ^[0-9]+$ ]] && ((vlan >= 1 && vlan <= 4094))
}

_zg_valid_ipv4_cidr() {
  local ip="$1"
  if declare -F validate_ip_address >/dev/null 2>&1; then
    validate_ip_address "$ip"
    return $?
  fi
  [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/([1-9]|[12][0-9]|3[0-2])$ ]]
}

_zg_valid_gateway() {
  local gw="$1"
  if declare -F validate_gateway_ip >/dev/null 2>&1; then
    validate_gateway_ip "$gw"
    return $?
  fi
  [[ "$gw" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]
}

_zg_valid_gw_subnet() {
  local cidr="$1" gw="$2"
  if declare -F validate_gateway_in_subnet >/dev/null 2>&1; then
    validate_gateway_in_subnet "$cidr" "$gw"
    return $?
  fi
  return 0
}

_zg_valid_ipv6_cidr() {
  local ip6="$1"
  if declare -F validate_ipv6_address >/dev/null 2>&1; then
    validate_ipv6_address "$ip6"
    return $?
  fi
  [[ "$ip6" == *:* && "$ip6" == */* ]]
}

_zg_valid_mac() {
  local mac="$1"
  [[ -z "$mac" ]] && return 0
  if declare -F validate_mac_address >/dev/null 2>&1; then
    validate_mac_address "$mac"
    return $?
  fi
  [[ "$mac" =~ ^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$ ]]
}

_zg_valid_mtu() {
  local mtu="$1"
  [[ -z "$mtu" ]] && return 0
  if declare -F validate_mtu >/dev/null 2>&1; then
    validate_mtu "$mtu"
    return $?
  fi
  [[ "$mtu" =~ ^[0-9]+$ ]] && ((mtu >= 576 && mtu <= 65535))
}

_load_env_extra_nets() {
  [[ -n "${var_extra_nets:-}" ]] || return 0
  local raw_items=() entry="" cleaned="" name="" next_idx=1
  IFS=';' read -ra raw_items <<<"$var_extra_nets"
  for entry in "${raw_items[@]}"; do
    cleaned="$(_zg_trim "$entry")"
    [[ -n "$cleaned" ]] || continue
    if [[ ",${cleaned}," =~ ,name=([^,]+), ]]; then
      name="${BASH_REMATCH[1]}"
    else
      next_idx=$((${#EXTRA_NET_SPECS[@]} + 1))
      name="eth${next_idx}"
      cleaned="name=${name},${cleaned}"
    fi
    if ! _zg_valid_iface_name "$name"; then
      msg_warn "Skipping invalid or duplicate extra interface '${name}' in var_extra_nets"
      continue
    fi
    EXTRA_NET_SPECS+=("$cleaned")
    EXTRA_NET_NAMES+=("$name")
  done
}

_detect_pve_bridge_menu() {
  EXTRA_BRIDGE_MENU=()
  local -a seen=()
  local b="" vnet="" d=""

  for d in /sys/class/net/*/bridge; do
    [[ -e "$d" ]] || continue
    b="${d#/sys/class/net/}"
    b="${b%/bridge}"
    [[ -n "$b" ]] || continue
    seen+=("$b")
    EXTRA_BRIDGE_MENU+=("$b" "Linux Bridge")
  done

  if [[ -f /etc/network/interfaces ]]; then
    while IFS= read -r b; do
      [[ -n "$b" ]] || continue
      if [[ " ${seen[*]} " != *" ${b} "* ]]; then
        seen+=("$b")
        EXTRA_BRIDGE_MENU+=("$b" "OVS / Bridge")
      fi
    done < <(awk '/^[[:space:]]*iface[[:space:]]+/ { name=$2 } /^[[:space:]]*ovs_type[[:space:]]+OVSBridge/ && name != "" { print name; name="" }' /etc/network/interfaces /etc/network/interfaces.d/* 2>/dev/null || true)
  fi

  if [[ -f /etc/pve/sdn/vnets.cfg ]]; then
    while IFS= read -r vnet; do
      [[ -n "$vnet" ]] || continue
      EXTRA_BRIDGE_MENU+=("sdn:${vnet}" "[SDN] ${vnet}")
    done < <(awk '/^vnet:[[:space:]]*/ { print $2 }' /etc/pve/sdn/vnets.cfg 2>/dev/null || true)
  fi
}

_prompt_single_extra_interface() {
  local net_idx="$1"
  local step=1
  local ifname="eth${net_idx}"
  local brg="${BRG:-${var_brg:-vmbr0}}"
  local vlan_tag=""
  local ipv4_mode="dhcp"
  local ip4_cidr=""
  local gw4=""
  local ipv6_mode="none"
  local ip6_cidr=""
  local gw6=""
  local hwaddr=""
  local mtu_val=""
  local fw_val="0"
  local res=""

  while ((step <= 6)); do
    case $step in
    1)
      if res=$(whiptail --backtitle "Proxmox VE Helper Scripts - Multi-VLAN Setup [net${net_idx}]" \
        --title "INTERFACE NAME (net${net_idx})" \
        --ok-button "Next" --cancel-button "Cancel" \
        --inputbox "\nEnter interface name inside LXC (e.g. eth${net_idx}, vlan20)\nMust be unique (not eth0)." \
        11 60 "$ifname" 3>&1 1>&2 2>&3); then
        res="$(_zg_trim "$res")"
        if _zg_valid_iface_name "$res"; then
          ifname="$res"
          step=$((step + 1))
        else
          whiptail --msgbox "Invalid or duplicate interface name: '${res}'.\nUse 1-15 alphanumeric/._- characters and do not reuse eth0 or an existing interface." 10 62
        fi
      else
        return 1
      fi
      ;;
    2)
      _detect_pve_bridge_menu
      if [[ ${#EXTRA_BRIDGE_MENU[@]} -eq 0 ]]; then
        if res=$(whiptail --backtitle "Proxmox VE Helper Scripts - Multi-VLAN Setup [net${net_idx}]" \
          --title "NETWORK BRIDGE (${ifname})" \
          --ok-button "Next" --cancel-button "Back" \
          --inputbox "\nEnter Proxmox bridge name (e.g. vmbr0, vmbr1)" \
          10 58 "$brg" 3>&1 1>&2 2>&3); then
          res="$(_zg_trim "$res")"
          if _zg_valid_bridge "$res"; then
            brg="$res"
            step=$((step + 1))
          else
            whiptail --msgbox "Bridge '${res}' does not exist on this Proxmox node." 9 58
          fi
        else
          step=$((step - 1))
        fi
      else
        if res=$(whiptail --backtitle "Proxmox VE Helper Scripts - Multi-VLAN Setup [net${net_idx}]" \
          --title "NETWORK BRIDGE (${ifname})" \
          --ok-button "Next" --cancel-button "Back" \
          --menu "\nSelect Proxmox bridge or SDN vnet for ${ifname}:" 16 62 6 \
          "${EXTRA_BRIDGE_MENU[@]}" 3>&1 1>&2 2>&3); then
          if [[ "$res" == sdn:* ]]; then
            local vnet="${res#sdn:}"
            if _zg_valid_sdn "$vnet"; then
              brg="$vnet"
              step=$((step + 1))
            else
              whiptail --msgbox "SDN vnet '${vnet}' is not configured on this cluster." 8 58
            fi
          elif _zg_valid_bridge "$res"; then
            brg="$res"
            step=$((step + 1))
          else
            whiptail --msgbox "Bridge '${res}' is not available on this node." 8 58
          fi
        else
          step=$((step - 1))
        fi
      fi
      ;;
    3)
      if res=$(whiptail --backtitle "Proxmox VE Helper Scripts - Multi-VLAN Setup [net${net_idx}]" \
        --title "VLAN TAG (${ifname})" \
        --ok-button "Next" --cancel-button "Back" \
        --inputbox "\nSet IEEE 802.1Q VLAN Tag for ${ifname} (1-4094)\nLeave blank for untagged bridge traffic:" \
        11 62 "$vlan_tag" 3>&1 1>&2 2>&3); then
        res="$(_zg_trim "$res")"
        if _zg_valid_vlan "$res"; then
          vlan_tag="$res"
          step=$((step + 1))
        else
          whiptail --msgbox "Invalid VLAN tag '${res}'. Enter a number between 1 and 4094, or leave blank." 9 58
        fi
      else
        step=$((step - 1))
      fi
      ;;
    4)
      if res=$(whiptail --backtitle "Proxmox VE Helper Scripts - Multi-VLAN Setup [net${net_idx}]" \
        --title "IPv4 CONFIGURATION (${ifname})" \
        --ok-button "Next" --cancel-button "Back" \
        --menu "\nSelect IPv4 address assignment for ${ifname}:" 15 66 3 \
        "dhcp" "Automatic (DHCP)" \
        "static" "Static IPv4 CIDR (optional gateway)" \
        "manual" "Manual / Disabled (no IPv4 assigned by Proxmox)" \
        3>&1 1>&2 2>&3); then
        if [[ "$res" == "static" ]]; then
          local s_ip="" s_gw=""
          if s_ip=$(whiptail --backtitle "Proxmox VE Helper Scripts - Multi-VLAN Setup [net${net_idx}]" \
            --title "STATIC IPv4 (${ifname})" \
            --ok-button "Next" --cancel-button "Back" \
            --inputbox "\nEnter Static IPv4 CIDR for ${ifname}\n(e.g. 192.168.20.2/24)" 11 58 "$ip4_cidr" 3>&1 1>&2 2>&3); then
            s_ip="$(_zg_trim "$s_ip")"
            if _zg_valid_ipv4_cidr "$s_ip"; then
              if s_gw=$(whiptail --backtitle "Proxmox VE Helper Scripts - Multi-VLAN Setup [net${net_idx}]" \
                --title "IPv4 GATEWAY (${ifname})" \
                --ok-button "Next" --cancel-button "Back" \
                --inputbox "\nOptional IPv4 Gateway for ${ifname}\n(Leave blank for secondary VLANs — recommended to avoid duplicate default routes):" \
                12 64 "$gw4" 3>&1 1>&2 2>&3); then
                s_gw="$(_zg_trim "$s_gw")"
                if [[ -z "$s_gw" ]]; then
                  ipv4_mode="static"
                  ip4_cidr="$s_ip"
                  gw4=""
                  step=$((step + 1))
                elif _zg_valid_gateway "$s_gw" && _zg_valid_gw_subnet "$s_ip" "$s_gw"; then
                  ipv4_mode="static"
                  ip4_cidr="$s_ip"
                  gw4="$s_gw"
                  step=$((step + 1))
                else
                  whiptail --msgbox "Invalid gateway '${s_gw}' or not in subnet '${s_ip}'." 9 60
                fi
              fi
            else
              whiptail --msgbox "Invalid IPv4 CIDR '${s_ip}'. Example: 192.168.20.2/24" 9 58
            fi
          fi
        else
          ipv4_mode="$res"
          ip4_cidr=""
          gw4=""
          step=$((step + 1))
        fi
      else
        step=$((step - 1))
      fi
      ;;
    5)
      if res=$(whiptail --backtitle "Proxmox VE Helper Scripts - Multi-VLAN Setup [net${net_idx}]" \
        --title "IPv6 CONFIGURATION (${ifname})" \
        --ok-button "Next" --cancel-button "Back" \
        --menu "\nSelect IPv6 configuration for ${ifname}:" 16 66 4 \
        "none" "Disabled / None (recommended unless using IPv6)" \
        "auto" "SLAAC (auto)" \
        "dhcp" "DHCPv6" \
        "static" "Static IPv6 CIDR (optional gateway)" \
        3>&1 1>&2 2>&3); then
        if [[ "$res" == "static" ]]; then
          local s_ip6="" s_gw6=""
          if s_ip6=$(whiptail --backtitle "Proxmox VE Helper Scripts - Multi-VLAN Setup [net${net_idx}]" \
            --title "STATIC IPv6 (${ifname})" \
            --ok-button "Next" --cancel-button "Back" \
            --inputbox "\nEnter Static IPv6 CIDR (e.g. fd00:20::2/64)" 11 58 "$ip6_cidr" 3>&1 1>&2 2>&3); then
            s_ip6="$(_zg_trim "$s_ip6")"
            if _zg_valid_ipv6_cidr "$s_ip6"; then
              if s_gw6=$(whiptail --backtitle "Proxmox VE Helper Scripts - Multi-VLAN Setup [net${net_idx}]" \
                --title "IPv6 GATEWAY (${ifname})" \
                --ok-button "Next" --cancel-button "Back" \
                --inputbox "\nOptional IPv6 Gateway (leave blank if none)" 10 58 "$gw6" 3>&1 1>&2 2>&3); then
                ipv6_mode="static"
                ip6_cidr="$s_ip6"
                gw6="$(_zg_trim "$s_gw6")"
                step=$((step + 1))
              fi
            else
              whiptail --msgbox "Invalid IPv6 CIDR '${s_ip6}'." 8 58
            fi
          fi
        else
          ipv6_mode="$res"
          ip6_cidr=""
          gw6=""
          step=$((step + 1))
        fi
      else
        step=$((step - 1))
      fi
      ;;
    6)
      if whiptail --backtitle "Proxmox VE Helper Scripts - Multi-VLAN Setup [net${net_idx}]" \
        --title "OPTIONAL NIC SETTINGS (${ifname})" \
        --defaultno \
        --yesno "Configure optional MAC address, MTU, or Proxmox Firewall for ${ifname}?" 10 62; then
        local m_in="" u_in=""
        if m_in=$(whiptail --backtitle "Proxmox VE Helper Scripts - Multi-VLAN Setup [net${net_idx}]" \
          --title "MAC ADDRESS (${ifname})" \
          --inputbox "\nCustom MAC address (leave blank for automatic)" 10 58 "$hwaddr" 3>&1 1>&2 2>&3); then
          m_in="$(_zg_trim "$m_in")"
          if ! _zg_valid_mac "$m_in"; then
            whiptail --msgbox "Invalid MAC address '${m_in}'." 8 54
            continue
          fi
          hwaddr="$m_in"
        fi
        if u_in=$(whiptail --backtitle "Proxmox VE Helper Scripts - Multi-VLAN Setup [net${net_idx}]" \
          --title "MTU (${ifname})" \
          --inputbox "\nCustom MTU (576-65535, leave blank for bridge default)" 10 58 "$mtu_val" 3>&1 1>&2 2>&3); then
          u_in="$(_zg_trim "$u_in")"
          if ! _zg_valid_mtu "$u_in"; then
            whiptail --msgbox "Invalid MTU '${u_in}'." 8 54
            continue
          fi
          mtu_val="$u_in"
        fi
        if whiptail --backtitle "Proxmox VE Helper Scripts - Multi-VLAN Setup [net${net_idx}]" \
          --title "PROXMOX FIREWALL (${ifname})" \
          --defaultno \
          --yesno "Enable Proxmox VE Firewall on ${ifname}?" 9 56; then
          fw_val="1"
        else
          fw_val="0"
        fi
      else
        hwaddr=""
        mtu_val=""
        fw_val="0"
      fi
      step=$((step + 1))
      ;;
    esac
  done

  local spec="name=${ifname},bridge=${brg}"
  [[ -n "$hwaddr" ]] && spec+=",hwaddr=${hwaddr}"
  case "$ipv4_mode" in
  dhcp) spec+=",ip=dhcp" ;;
  static)
    spec+=",ip=${ip4_cidr}"
    [[ -n "$gw4" ]] && spec+=",gw=${gw4}"
    ;;
  manual) spec+=",ip=manual" ;;
  esac
  case "$ipv6_mode" in
  auto) spec+=",ip6=auto" ;;
  dhcp) spec+=",ip6=dhcp" ;;
  static)
    spec+=",ip6=${ip6_cidr}"
    [[ -n "$gw6" ]] && spec+=",gw6=${gw6}"
    ;;
  none) ;;
  esac
  [[ -n "$vlan_tag" ]] && spec+=",tag=${vlan_tag}"
  [[ -n "$mtu_val" ]] && spec+=",mtu=${mtu_val}"
  [[ "$fw_val" == "1" ]] && spec+=",firewall=1"

  EXTRA_NET_SPECS+=("$spec")
  EXTRA_NET_NAMES+=("$ifname")
  return 0
}

configure_extra_interfaces() {
  _load_env_extra_nets

  if [[ "${METHOD:-}" == "advanced" ]] && [[ "${PHS_SILENT:-0}" != "1" && -t 0 ]] && command -v whiptail &>/dev/null; then
    tput smcup 2>/dev/null || true
    local _run_menu="no"
    if [[ ${#EXTRA_NET_SPECS[@]} -gt 0 ]]; then
      _run_menu="yes"
    elif whiptail --backtitle "Proxmox VE Helper Scripts - Multi-VLAN Setup" \
      --title "ADDITIONAL NETWORK INTERFACES" \
      --yesno "\nZeroGate can bridge and filter mDNS across multiple VLANs using dedicated LXC network interfaces.\n\nWould you like to add additional network interfaces (net1, net2, ...) and configure VLAN tags now?" 13 68; then
      _prompt_single_extra_interface 1 || true
      _run_menu="yes"
    fi

    while [[ "$_run_menu" == "yes" ]]; do
      local next_n=$((${#EXTRA_NET_SPECS[@]} + 1))
      local summary="Primary interface: net0 (eth0 via wizard above)\n\nAdditional interfaces:"
      if [[ ${#EXTRA_NET_SPECS[@]} -eq 0 ]]; then
        summary+="\n  (none configured yet)"
      else
        local idx=0
        while [[ $idx -lt ${#EXTRA_NET_SPECS[@]} ]]; do
          summary+="\n  net$((idx + 1)): ${EXTRA_NET_SPECS[$idx]}"
          idx=$((idx + 1))
        done
      fi

      local -a actions=("add" "Add interface (net${next_n})")
      if [[ ${#EXTRA_NET_SPECS[@]} -gt 0 ]]; then
        actions+=("remove" "Remove an extra interface")
      fi
      actions+=("done" "Finish and create container")

      local choice=""
      if ! choice=$(whiptail --backtitle "Proxmox VE Helper Scripts - Multi-VLAN Setup" \
        --title "MULTI-INTERFACE / VLAN CONFIGURATION" \
        --ok-button "Select" --cancel-button "Done" \
        --menu "\n${summary}\n\nChoose an action:" 20 74 4 \
        "${actions[@]}" 3>&1 1>&2 2>&3); then
        break
      fi

      case "$choice" in
      add)
        _prompt_single_extra_interface "$next_n" || true
        ;;
      remove)
        local -a rm_items=()
        local idx=0
        while [[ $idx -lt ${#EXTRA_NET_SPECS[@]} ]]; do
          rm_items+=("$idx" "net$((idx + 1)): ${EXTRA_NET_SPECS[$idx]}")
          idx=$((idx + 1))
        done
        local rm_idx=""
        if rm_idx=$(whiptail --backtitle "Proxmox VE Helper Scripts - Multi-VLAN Setup" \
          --title "REMOVE INTERFACE" \
          --menu "\nSelect interface to remove:" 16 74 6 \
          "${rm_items[@]}" 3>&1 1>&2 2>&3); then
          local -a new_specs=() new_names=()
          idx=0
          while [[ $idx -lt ${#EXTRA_NET_SPECS[@]} ]]; do
            if [[ "$idx" != "$rm_idx" ]]; then
              new_specs+=("${EXTRA_NET_SPECS[$idx]}")
              new_names+=("${EXTRA_NET_NAMES[$idx]}")
            fi
            idx=$((idx + 1))
          done
          EXTRA_NET_SPECS=("${new_specs[@]}")
          EXTRA_NET_NAMES=("${new_names[@]}")
        fi
        ;;
      done)
        break
        ;;
      esac
    done
    tput rmcup 2>/dev/null || true
  fi

  if [[ ${#EXTRA_NET_SPECS[@]} -gt 0 ]]; then
    local idx=0
    while [[ $idx -lt ${#EXTRA_NET_SPECS[@]} ]]; do
      echo -e "${NETWORK}${BOLD}${DGN}Extra Interface net$((idx + 1)): ${BGN}${EXTRA_NET_SPECS[$idx]}${CL}"
      idx=$((idx + 1))
    done
  fi
}

apply_extra_interfaces() {
  [[ ${#EXTRA_NET_SPECS[@]} -gt 0 ]] || return 0
  command -v pct >/dev/null 2>&1 && [[ -n "${CTID:-}" ]] || return 0

  local protected=""
  if [[ "${PROTECT_CT:-no}" == "yes" || "${PROTECT_CT:-no}" == "1" ]]; then
    protected=1
    pct set "$CTID" --protection 0 >/dev/null 2>&1 || true
  fi

  local idx=0 net_key=""
  while [[ $idx -lt ${#EXTRA_NET_SPECS[@]} ]]; do
    net_key="net$((idx + 1))"
    msg_info "Attaching ${net_key} (${EXTRA_NET_SPECS[$idx]})"
    pct set "$CTID" "-${net_key}" "${EXTRA_NET_SPECS[$idx]}" >/dev/null
    msg_ok "Attached ${net_key}"
    idx=$((idx + 1))
  done

  if [[ -n "$protected" ]]; then
    pct set "$CTID" --protection 1 >/dev/null 2>&1 || true
  fi

  msg_info "Rebooting container to bring up extra interfaces"
  pct reboot "$CTID" >/dev/null
  local _w=0 _ip_up=""
  while [[ $_w -lt 30 ]]; do
    if [[ "$(pct status "$CTID" 2>/dev/null || true)" == "status: running" ]]; then
      _ip_up=$(pct exec "$CTID" -- ip -4 addr show dev eth0 2>/dev/null | awk '/inet / {print $2}' | head -n1 || true)
      if [[ -z "$_ip_up" ]]; then
        _ip_up=$(pct exec "$CTID" -- ip -6 addr show dev eth0 scope global 2>/dev/null | awk '/inet6 / {print $2}' | head -n1 || true)
      fi
      if [[ -n "$_ip_up" ]]; then
        break
      fi
    fi
    sleep 1
    _w=$((_w + 1))
  done
  msg_ok "Extra interfaces active in CT ${CTID}"
}

header_info "$APP"
variables
color
catch_errors

function update_script() {
  header_info
  check_container_storage
  check_container_resources

  local migrated=0
  if [[ ! -d /opt/zerogate ]] && [[ -d /opt/avahi-ui ]]; then
    msg_info "Migrating legacy Avahi-UI installation to ZeroGate"
    systemctl disable --now avahi-ui &>/dev/null || true

    if ! id -u zerogate >/dev/null 2>&1; then
      useradd --system --home-dir /var/lib/zerogate --shell /usr/sbin/nologin --user-group zerogate
    fi

    if [[ -d /etc/avahi-ui ]] && [[ ! -e /etc/zerogate ]]; then
      mv /etc/avahi-ui /etc/zerogate
      if [[ -f /etc/zerogate/config.env ]]; then
        sed -i \
          -e 's/^AVAHI_UI_/ZEROGATE_/g' \
          -e 's|/var/lib/avahi-ui|/var/lib/zerogate|g' \
          -e 's|/etc/avahi-ui|/etc/zerogate|g' \
          /etc/zerogate/config.env
      fi
    fi
    mkdir -p /etc/zerogate

    if [[ -d /var/lib/avahi-ui ]] && [[ ! -e /var/lib/zerogate ]]; then
      mv /var/lib/avahi-ui /var/lib/zerogate
      for suffix in "" "-wal" "-shm"; do
        if [[ -f "/var/lib/zerogate/avahi-ui.db${suffix}" ]] && [[ ! -e "/var/lib/zerogate/zerogate.db${suffix}" ]]; then
          mv "/var/lib/zerogate/avahi-ui.db${suffix}" "/var/lib/zerogate/zerogate.db${suffix}"
        fi
      done
    fi
    mkdir -p /var/lib/zerogate/backups
    chown -R zerogate:zerogate /etc/zerogate /var/lib/zerogate
    chmod 750 /etc/zerogate /var/lib/zerogate /var/lib/zerogate/backups

    chgrp -R zerogate /etc/avahi || true
    chmod 775 /etc/avahi /etc/avahi/services 2>/dev/null || true
    [ -f /etc/avahi/avahi-daemon.conf ] && chmod 664 /etc/avahi/avahi-daemon.conf
    [ -f /etc/avahi/hosts ] && chmod 664 /etc/avahi/hosts

    mv /opt/avahi-ui /opt/zerogate
    git -c safe.directory=/opt/zerogate -C /opt/zerogate remote set-url origin https://github.com/Zaryu/zerogate.git
    rm -rf /opt/zerogate/venv

    rm -f /etc/systemd/system/avahi-ui.service \
          /etc/polkit-1/rules.d/50-avahi-ui.rules \
          /usr/local/bin/avahi-ui-ctl

    if [[ -f /usr/bin/update ]] && grep -q 'avahi-ui' /usr/bin/update 2>/dev/null; then
      sed -i 's|Zaryu/avahi-ui/main/ct/avahi-ui\.sh|Zaryu/zerogate/main/ct/zerogate.sh|g; s/avahi-ui/zerogate/g' /usr/bin/update
    fi

    migrated=1
    msg_ok "Migrated state & config from Avahi-UI to ZeroGate"
  fi

  if [[ ! -d /opt/zerogate ]] || { [[ "$migrated" -eq 0 ]] && [[ ! -f /etc/systemd/system/zerogate.service ]]; }; then
    msg_error "No ${APP} Installation Found!"
    exit
  fi

  msg_info "Checking for ${APP} updates"
  git -c safe.directory=/opt/zerogate -C /opt/zerogate remote set-url origin https://github.com/Zaryu/zerogate.git
  git -c safe.directory=/opt/zerogate -C /opt/zerogate fetch --depth 1 origin main &>/dev/null
  local_rev=$(git -c safe.directory=/opt/zerogate -C /opt/zerogate rev-parse HEAD)
  remote_rev=$(git -c safe.directory=/opt/zerogate -C /opt/zerogate rev-parse origin/main)
  if [[ "$migrated" -eq 0 ]] && [[ "$local_rev" == "$remote_rev" ]]; then
    msg_ok "${APP} is already up to date (${local_rev:0:8})"
    exit 0
  fi
  msg_ok "Update available (${local_rev:0:8} -> ${remote_rev:0:8})"

  msg_info "Stopping ${APP} Service"
  systemctl stop zerogate &>/dev/null || true
  msg_ok "Stopped ${APP} Service"

  msg_info "Updating ${APP} source"
  $STD git -c safe.directory=/opt/zerogate -C /opt/zerogate reset --hard origin/main
  msg_ok "Updated ${APP} source"

  msg_info "Rebuilding Frontend"
  cd /opt/zerogate/frontend || exit 1
  $STD npm ci
  $STD npm run build
  rm -rf /opt/zerogate/backend/app/static
  cp -r /opt/zerogate/frontend/dist /opt/zerogate/backend/app/static
  rm -rf /opt/zerogate/frontend/node_modules
  msg_ok "Rebuilt Frontend"

  msg_info "Updating Python Backend"
  if [[ ! -x /opt/zerogate/venv/bin/pip ]]; then
    $STD python3 -m venv /opt/zerogate/venv
    $STD /opt/zerogate/venv/bin/pip install --upgrade pip
  fi
  $STD /opt/zerogate/venv/bin/pip install --upgrade /opt/zerogate/backend
  ln -sf /opt/zerogate/venv/bin/zerogate-ctl /usr/local/bin/zerogate-ctl
  install -Dm 644 /opt/zerogate/deploy/polkit/50-zerogate.rules /etc/polkit-1/rules.d/50-zerogate.rules
  install -Dm 644 /opt/zerogate/deploy/systemd/zerogate.service /etc/systemd/system/zerogate.service
  chown -R zerogate:zerogate /opt/zerogate
  $STD systemctl daemon-reload
  msg_ok "Updated Python Backend"

  msg_info "Starting ${APP} Service"
  $STD systemctl enable --now zerogate
  msg_ok "Started ${APP} Service"
  msg_ok "Updated successfully!"
  exit
}

start
configure_extra_interfaces
build_container
apply_extra_interfaces
description

msg_ok "Completed Successfully!\n"
echo -e "${CREATING}${GN}${APP} setup has been successfully initialized!${CL}"
if [[ ${#EXTRA_NET_SPECS[@]} -gt 0 ]]; then
  echo -e "${INFO}${YW} Attached additional interfaces:${CL}"
  _i=0
  while [[ $_i -lt ${#EXTRA_NET_SPECS[@]} ]]; do
    echo -e "${TAB}${NETWORK}${BGN}net$((_i + 1)): ${EXTRA_NET_SPECS[$_i]}${CL}"
    _i=$((_i + 1))
  done
fi
echo -e "${INFO}${YW} Note: mDNS repeating is disabled by default — add Interface Repeaters in the Web UI.${CL}"
echo -e "${INFO}${YW} Access it using the following URL:${CL}"
echo -e "${TAB}${GATEWAY}${BGN}http://${IP}:8080${CL}"
echo -e "${INFO}${YW} Initial setup bootstrap token (inside the LXC):${CL}"
echo -e "${TAB}${BGN}cat /etc/zerogate/bootstrap.token${CL}"
