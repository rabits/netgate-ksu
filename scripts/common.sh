#!/system/bin/sh
# Shared helpers for the netgate-ksu module.

NG_TAG="netgate-ksu"
RUNDIR=/data/adb/netgate_ksu
CTL="$MODDIR/bin/netgated ctl"

ng_log() {
  echo "[$(date '+%Y-%m-%d %H:%M:%S')] $NG_TAG: $*"
}

ng_err() {
  ng_log "ERROR: $*"
}

find_resetprop() {
  if [ -x /data/adb/ksu/bin/resetprop ]; then
    echo /data/adb/ksu/bin/resetprop
    return 0
  fi
  command -v resetprop >/dev/null 2>&1
}

wait_for_kernelsu() {
  i=0
  while [ "$i" -lt 100 ]; do
    if grep -q '^kernelsu ' /proc/modules 2>/dev/null; then
      return 0
    fi
    sleep 0.1
    i=$((i + 1))
  done
  return 1
}

load_module_conf() {
  AUTO_START=1
  AUTO_MOUNT=1
  AUTO_FIREWALL=1
  AUTO_UNLOCK=1
  FORCE_IMS_DISABLE=1
  ALLOW_RESTORE=1
  CONF="$MODDIR/config/module.conf"
  [ -f "$CONF" ] && . "$CONF"
}

conf_is_on() {
  eval "v=\$$1"
  [ "$v" = "1" ] || [ "$v" = "true" ] || [ "$v" = "yes" ]
}

ctl() {
  # ctl <method> [json]
  "$MODDIR/bin/netgated" ctl "$@" 2>/dev/null
}

daemon_running() {
  [ -S "$RUNDIR/api.sock" ] || return 1
  pid=$(cat "$RUNDIR/netgated.pid" 2>/dev/null || true)
  [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null
}
