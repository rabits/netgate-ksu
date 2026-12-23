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

# One mount/unmount at a time: the daemon's watchdog may start this script
# while a manual run is mid-way. mkdir is atomic; a dead owner is evicted.
# (No flock: mksh opens `exec n>` fds close-on-exec, so the tool never sees
# them.) /dev is tmpfs, so a stale lock never outlives a boot.
ng_lock() {
  mkdir -p /dev/netgate && chmod 700 /dev/netgate
  _i=0
  while ! mkdir /dev/netgate/mount.lock 2>/dev/null; do
    _o=$(cat /dev/netgate/mount.lock/pid 2>/dev/null || true)
    if [ -n "$_o" ] && ! kill -0 "$_o" 2>/dev/null; then
      rm -f /dev/netgate/mount.lock/pid
      rmdir /dev/netgate/mount.lock 2>/dev/null || true
      continue
    fi
    _i=$((_i + 1))
    if [ "$_i" -ge 60 ]; then
      ng_err "mount lock held by pid ${_o:-?} for 30 s — giving up"
      exit 1
    fi
    sleep 0.5
  done
  echo $$ >/dev/netgate/mount.lock/pid
  trap 'rm -f /dev/netgate/mount.lock/pid; rmdir /dev/netgate/mount.lock 2>/dev/null' EXIT
}

# SELinux labels. ksud runs module scripts in its busybox ash with
# ASH_STANDALONE=1, where a bare `stat` is the applet: it has no %C and prints
# a literal "C". Always use the system tools by path here.
sectx() { /system/bin/stat -c %C "$1" 2>/dev/null; }

# label_as <reference> <target>: give target the label of reference, verified.
# A tmpfs copy left as tmpfs:s0 is unreadable for system_server: nothing shows
# until the framework restarts (ksud soft-reboot), then the provider takes the
# file for missing, starts from empty settings and the boot never finishes.
label_as() {
  _ctx=$(sectx "$1") || _ctx=
  case "$_ctx" in
    u:object_r:*) ;;
    *) ng_err "no SELinux label for $1 (got '${_ctx}')"; return 1 ;;
  esac
  /system/bin/chcon "$_ctx" "$2" 2>/dev/null || true
  [ "$(sectx "$2")" = "$_ctx" ] && return 0
  ng_err "cannot label $2 as $_ctx (is $(sectx "$2"))"
  return 1
}
