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

# Root manager the module runs under: ksu (KernelSU and its forks: SukiSU,
# BakaSU, KernelSU Next) or magisk. ksud exports KSU=true to the scripts it
# runs; Magisk exports MAGISK_VER_CODE to the installer and keeps its tools
# in /data/adb/magisk.
ng_root_kind() {
  if [ "${KSU:-}" = true ] || [ -d /data/adb/ksu ]; then
    echo ksu
  elif [ -n "${MAGISK_VER_CODE:-}" ] || [ -d /data/adb/magisk ]; then
    echo magisk
  else
    echo unknown
  fi
}

find_resetprop() {
  if [ -x /data/adb/ksu/bin/resetprop ]; then
    echo /data/adb/ksu/bin/resetprop
    return 0
  fi
  command -v resetprop 2>/dev/null # Magisk: /system/bin/resetprop
}

ng_busybox() {
  for _b in /data/adb/ksu/bin/busybox /data/adb/magisk/busybox; do
    [ -x "$_b" ] && { echo "$_b"; return 0; }
  done
  echo busybox
}

# How the boot is guarded (BOOT_MODE in config/module.conf):
#   late   root arrives after the UI (KernelSU late-load: GhostLock + BakaSU).
#          The phone boots in airplane mode, the settings are shadowed, the
#          firewall comes up, then the radios are restored.
#   early  root comes with the boot (Magisk). The firewall starts at once,
#          before apps and radios: nothing is shadowed, the radios stay
#          Android's, settings persist as usual.
#   auto   early on Magisk, late otherwise.
ng_boot_mode() {
  case "${BOOT_MODE:-auto}" in
    early|late) echo "$BOOT_MODE" ;;
    *) [ "$(ng_root_kind)" = magisk ] && echo early || echo late ;;
  esac
}

# Root ready for the pipeline: late-loaded KernelSU shows up as the kernelsu
# module some time after the UI; Magisk is there from the start.
wait_for_root() {
  [ "$(ng_root_kind)" = magisk ] && return 0
  wait_for_kernelsu
}

# Every iptables-restore of netd re-checks the DD chain's `-m bpf` rules with
# netd's credentials; without "allow netd <our domain> bpf prog_run" netd
# exits at start and zygote restarts with it, over and over. sepolicy.rule
# loads the rule at boot. A firewall started before that (manual start right
# after the install) or a manager that did not load the file would arm that
# trap, so the live policy is checked, and patched if needed, before the
# daemon starts. KernelSU: left to ksud, as before.
ng_sepolicy_ensure() {
  [ "$(ng_root_kind)" = magisk ] || return 0
  _mp=/data/adb/magisk/magiskpolicy
  [ -x "$_mp" ] || _mp=$(command -v magiskpolicy 2>/dev/null) || {
    ng_err "sepolicy: magiskpolicy not found"
    return 1
  }
  _rule='^allow netd magisk bpf .*prog_run'
  "$_mp" --print-rules 2>/dev/null | grep -qE "$_rule" && return 0
  ng_log "sepolicy: netd may not run our BPF programs yet: patching the live policy"
  "$_mp" --live 'allow netd magisk bpf prog_run' >/dev/null 2>&1
  "$_mp" --print-rules 2>/dev/null | grep -qE "$_rule" && return 0
  ng_err "sepolicy: cannot allow netd to run our BPF programs"
  return 1
}

# Commands that are `cmd` underneath (settings, svc) hand their stdio fds to
# system_server; a log file there makes the binder transaction fail.
ng_q() { "$@" </dev/null >/dev/null 2>&1 || true; }

# The probes Android makes to validate a network go to one plain-HTTP URL
# (the policy's "portal" rule lets it through); portal detection is off.
ng_captive_quiet() {
  ng_q settings put global captive_portal_mode 0
  ng_q settings put global captive_portal_use_https 0
  ng_q settings put global captive_portal_http_url "http://clients3.google.com/generate_204"
}

# ng_netd_overlay <install|boot>: make $MODDIR/system/bin/netd from the netd
# this phone has (netgated knows the netd builds it can patch), or remove it
# when that netd is not one of them. Prints one line for the user and keeps
# it in $RUNDIR/netd_overlay (status, WebUI). 0 = overlay in place, 1 = no
# overlay (netd not recognized), 2 = no overlay (error).
ng_netd_overlay() {
  _ovl="$MODDIR/system/bin/netd"
  mkdir -p "$MODDIR/system/bin"
  _msg=$("$MODDIR/bin/netgated" netd-patch /system/bin/netd "$_ovl" 2>&1)
  _rc=$?
  if [ "$_rc" = 0 ]; then
    chown 0:2000 "$_ovl" && chmod 0755 "$_ovl"
    /system/bin/chcon u:object_r:netd_exec:s0 "$_ovl" 2>/dev/null
    # init starts netd only from a netd_exec file: a wrong label would keep
    # netd down and zygote with it
    if [ "$(sectx "$_ovl")" != u:object_r:netd_exec:s0 ]; then
      _rc=2
      _msg="the overlay cannot be labeled netd_exec (is $(sectx "$_ovl"))"
    fi
  fi
  if [ "$_rc" != 0 ]; then
    rm -f "$_ovl" "$_ovl.tmp"
    rmdir "$MODDIR/system/bin" "$MODDIR/system" 2>/dev/null
  fi
  case "$_rc" in
    0) _st=overlay ;;
    1) _st=none ;;
    *) _st=error ;;
  esac
  mkdir -p "$RUNDIR" && chmod 700 "$RUNDIR"
  echo "$_st $1 $(date '+%Y-%m-%d %H:%M:%S'): $_msg" >"$RUNDIR/netd_overlay"
  echo "$_st: $_msg"
  return "$_rc"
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
  BOOT_MODE=auto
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
