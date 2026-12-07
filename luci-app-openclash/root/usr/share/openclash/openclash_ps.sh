#!/bin/sh
. $IPKG_INSTROOT/usr/share/openclash/uci.sh

JOB_COUNTER_FILE="/tmp/openclash_jobs"

case "$(ps --version 2>&1)" in
   *procps-ng*) _OC_PS_PROCPS=1 ;;
   *) _OC_PS_PROCPS=0 ;;
esac

unify_ps_status() {
   if [ "$_OC_PS_PROCPS" -eq 1 ]; then
      ps -efw | grep -v grep | grep -c "$1"
   else
      ps -w | grep -v grep | grep -c "$1"
   fi
}

unify_ps_pids() {
   if [ "$_OC_PS_PROCPS" -eq 1 ]; then
      ps -efw | grep "$1" | grep -v grep | awk '{print $2}' 2>/dev/null
   else
      ps -w | grep "$1" | grep -v grep | awk '{print $1}' 2>/dev/null
   fi
}

unify_ps_prevent() {
   if [ "$_OC_PS_PROCPS" -eq 1 ]; then
      ps -efw | grep -v grep | grep -c "/etc/init.d/openclash"
   else
      ps -w | grep -v grep | grep -c "/etc/init.d/openclash"
   fi
}

unify_ps_cfgname() {
   if [ "$_OC_PS_PROCPS" -eq 1 ]; then
      ps -efw | grep /etc/openclash/clash 2>/dev/null | grep -v grep | awk -F '-f ' '{print $2}' 2>/dev/null
   else
      ps -w | grep /etc/openclash/clash 2>/dev/null | grep -v grep | awk -F '-f ' '{print $2}' 2>/dev/null
   fi
}

inc_job_counter() {
   mkdir -p /tmp/lock
   exec 999>"/tmp/lock/openclash_jobs.lock"
   flock -x 999
   local cnt=0
   local restart=0
   if [ -f "$JOB_COUNTER_FILE" ]; then
      read -r cnt restart < "$JOB_COUNTER_FILE" 2>/dev/null
      cnt="${cnt:-0}"
      restart="${restart:-0}"
   fi
   cnt=$((cnt + 1))
   echo "$cnt $restart" > "$JOB_COUNTER_FILE"
   flock -u 999
   exec 999>&-
}

dec_job_counter_and_restart() {
   local restart_flag="$1"
   local suppress_restart="${2:-0}"
   local do_restart=0
   mkdir -p /tmp/lock
   exec 999>"/tmp/lock/openclash_jobs.lock"
   flock -x 999
   local cnt=0
   local restart=0
   if [ -f "$JOB_COUNTER_FILE" ]; then
      read -r cnt restart < "$JOB_COUNTER_FILE" 2>/dev/null
      cnt="${cnt:-0}"
      restart="${restart:-0}"
   fi
   cnt=$((cnt - 1))
   [ "$cnt" -lt 0 ] && cnt=0

   if [ "$restart_flag" -eq 1 ]; then
      restart=1
   fi

   echo "$cnt $restart" > "$JOB_COUNTER_FILE"

   if [ "$suppress_restart" != "1" ] && [ "$cnt" -eq 0 ] && [ "$restart" -eq 1 ] && [ "$(unify_ps_prevent)" -eq 0 ]; then
      rm -rf "$JOB_COUNTER_FILE" >/dev/null 2>&1
      do_restart=1
   fi

   flock -u 999
   exec 999>&-

   if [ "$do_restart" -eq 1 ]; then
      /etc/init.d/openclash restart >/dev/null 2>&1 &
   fi
}
