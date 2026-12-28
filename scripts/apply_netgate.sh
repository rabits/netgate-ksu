#!/system/bin/sh
# Bring the firewall up: force radios off first, then start netgated, wait
# for it to report ready. Zero-egress-window ordering per design.

set -eu

MODDIR="${MODDIR:-$(cd "${0%/*}/.." && pwd)}"
# shellcheck source=common.sh
. "$MODDIR/scripts/common.sh"
load_module_conf

RUNDIR=/data/adb/netgate_ksu
mkdir -p "$RUNDIR"
chmod 700 "$RUNDIR"
[ -f "$RUNDIR/policy.json" ] || cp "$MODDIR/config/policy.json" "$RUNDIR/policy.json"
BOOT=$(ng_boot_mode)
ROOT=$(ng_root_kind)

# 0) netd must be allowed to run our xt_bpf programs before DD holds them
ng_sepolicy_ensure || {
  ng_err "not starting: netd could not re-check the DD chain and would crash"
  exit 1
}

# 1) Late boot only: radios off + relight suppressors (runtime writes; bind
# layer protects /data). ONLY on first apply — a re-fire (ksud boot-completed
# event, repair) must not clobber the unlocked radios. `settings` and `svc`
# are `cmd` underneath: cmd hands its stdio fds to system_server, and the log
# file this script writes to makes the binder transaction fail ("Failed
# transaction"), so every call runs with /dev/null stdio. An early boot has
# nothing to force: the firewall is up before anything can talk.
q() { ng_q "$@"; }
if [ "$BOOT" = early ]; then
  ng_log "early boot: radios are left to Android"
elif ! ctl status | grep -q "\"ok\":true"; then
  ng_log "forcing airplane mode + radios off (pre-firewall)"
  q settings put global airplane_mode_on 1
  q svc wifi disable
  q svc data disable
  ng_captive_quiet
  [ "$(settings get global airplane_mode_on </dev/null 2>/dev/null)" = 1 ] ||
    ng_err "pre-firewall airplane cut did not take"
  RESETPROP=$(find_resetprop || true)
  # Runtime only: -n writes the property area directly instead of asking
  # init, which would persist persist.* to disk (and netgated carries the
  # session's property file to disk). Re-applied on every boot; nothing in
  # init's rc files triggers on them, so the effect is the same.
  if [ -n "${RESETPROP:-}" ]; then
    "$RESETPROP" -n persist.sys.predns false </dev/null >/dev/null 2>&1 || true
    [ "${FORCE_IMS_DISABLE:-1}" = "1" ] && "$RESETPROP" -n persist.vendor.ims.disable 1 </dev/null >/dev/null 2>&1 || true
  fi
else
  ng_log "firewall already serving — skipping radio force (re-apply)"
fi

# 2) Stop any previous instance
if daemon_running; then
  pid=$(cat "$RUNDIR/netgated.pid" 2>/dev/null || true)
  ng_log "stopping old netgated pid=$pid"
  kill "$pid" 2>/dev/null || true
  sleep 1
fi

# 3) Start daemon (it installs BPF + iptables BEFORE anything can talk)
setsid nohup "$MODDIR/bin/netgated" serve \
  --bpf "$MODDIR/bpf/netgate.bpf.o" \
  --bpf2 "$MODDIR/bpf/netgate_obs.bpf.o" \
  --policy "$RUNDIR/policy.json" \
  --desired "$RUNDIR/desired.json" \
  --boot "$BOOT" --root "$ROOT" \
  >>"$RUNDIR/netgated.out" 2>&1 &

# 4) Wait for readiness (mode visible via ctl)
i=0
while [ "$i" -lt 30 ]; do
  if ctl status | grep -q '"ok":true'; then
    ng_log "netgated ready"
    exit 0
  fi
  sleep 0.5
  i=$((i + 1))
done

ng_err "netgated did not become ready; check $RUNDIR/netgated.out"
exit 1
