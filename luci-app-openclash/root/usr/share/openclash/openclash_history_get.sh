#!/bin/sh
. /lib/functions.sh
. /usr/share/openclash/openclash_ps.sh
. /usr/share/openclash/uci.sh

set_lock() {
   mkdir -p /tmp/lock
   exec 881>"/tmp/lock/openclash_history_get.lock" 2>/dev/null
   flock -x 881 2>/dev/null
}

del_lock() {
   flock -u 881 2>/dev/null
   exec 881>&- 2>/dev/null
   rm -rf "/tmp/lock/openclash_history_get.lock" 2>/dev/null
}

close_all_conection() {
   SECRET=$(uci_get_config "dashboard_password")
   lan_interface_name=$(uci_get_config "lan_interface_name" || echo "0")
   if [ "$lan_interface_name" = "0" ]; then
      LAN_IP=$(uci -q get network.lan.ipaddr |awk -F '/' '{print $1}' 2>/dev/null || ip address show $(uci -q -p /tmp/state get network.lan.ifname || uci -q -p /tmp/state get network.lan.device) | grep -w "inet"  2>/dev/null |grep -Eo 'inet [0-9\.]+' | awk '{print $2}' |head -1 || ip addr show 2>/dev/null | grep -w 'inet' | grep 'global' | grep 'brd' | grep -Eo 'inet [0-9\.]+' | awk '{print $2}' | head -n 1)
   else
      LAN_IP=$(ip address show $lan_interface_name | grep -w "inet"  2>/dev/null |grep -Eo 'inet [0-9\.]+' | awk '{print $2}' |head -1)
   fi
   PORT=$(uci_get_config "cn_port")
   curl -m 2 -H "Authorization: Bearer ${SECRET}" -H "Content-Type:application/json" -X DELETE http://"$LAN_IP":"$PORT"/connections >/dev/null 2>&1
}

set_lock

uci_cache_openclash

if [ "$1" = "close_all_conection" ]; then
   close_all_conection
   del_lock
   exit 0
fi

if [ "$1" = "after_stop" ]; then
   CONFIG_FILE="$2"
else
   CONFIG_FILE=$(unify_ps_cfgname)
   [ -f "$CONFIG_FILE" ] || CONFIG_FILE=$(uci_get_config "config_path")
fi
CONFIG_NAME="${CONFIG_FILE##*/}"
small_flash_memory=$(uci_get_config "small_flash_memory")
HISTORY_PATH_OLD="/etc/openclash/history/${CONFIG_NAME%.*}"
HISTORY_PATH="/etc/openclash/history/${CONFIG_NAME%.*}.db"
core_version=$(uci_get_config "core_version" || echo 0)
CACHE_PATH_OLD="/etc/openclash/.cache"
[ -f "/etc/openwrt_release" ] && . "/etc/openwrt_release"

is_tmp_cache_arch() {
   [ "$small_flash_memory" = "1" ] && return 0
   case "$core_version $DISTRIB_ARCH" in
      *mips*) return 0 ;;
   esac
   if [ -z "$DISTRIB_ARCH" ]; then
      if [ -f "/usr/lib/opkg/status" ] && grep -q '^Architecture:.*mips' /usr/lib/opkg/status 2>/dev/null; then
         return 0
      fi
      if [ -f "/lib/apk/db/installed" ] && grep -q '^A:.*mips' /lib/apk/db/installed 2>/dev/null; then
         return 0
      fi
   fi
   return 1
}

if [ -f "$CONFIG_FILE" ] && { [ "$1" = "after_stop" ] || pidof clash >/dev/null; }; then
   if is_tmp_cache_arch; then
      CACHE_PATH="/tmp/etc/openclash/cache.db"
      if [ -f "$CACHE_PATH" ]; then
         cmp -s "$CACHE_PATH" "$HISTORY_PATH"
         if [ "$?" -ne "0" ]; then
            cp "$CACHE_PATH" "$HISTORY_PATH" 2>/dev/null
         fi
      fi
   fi
   if [ -f "$CACHE_PATH_OLD" ]; then
      cmp -s "$CACHE_PATH_OLD" "$HISTORY_PATH_OLD"
      if [ "$?" -ne "0" ]; then
         cp "$CACHE_PATH_OLD" "$HISTORY_PATH_OLD" 2>/dev/null
      fi
   fi
fi

del_lock