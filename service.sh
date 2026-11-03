#!/system/bin/sh
# NetGate boot pipeline (runs after GhostLock late-load via autostart.sh or
# manually via action.sh start). Order is the security guarantee:
#   bind /data protection -> radios off -> firewall up -> restore radios.

MODDIR=${0%/*}
LOG="$MODDIR/netgate.log"
# shellcheck source=scripts/common.sh
. "$MODDIR/scripts/common.sh"

exec >>"$LOG" 2>&1

ng_log "service.sh start pid=$$"

[ -f "$MODDIR/disable" ] && {
  ng_log "module disabled ($MODDIR/disable)"
  exit 0
}

load_module_conf

chmod -R 755 "$MODDIR/scripts" "$MODDIR/bin" 2>/dev/null || true
chmod 755 "$MODDIR/service.sh" "$MODDIR/action.sh" "$MODDIR/autostart.sh" 2>/dev/null || true

if ! wait_for_kernelsu; then
  ng_err "kernelsu not loaded — run after GhostLock late-load"
  exit 1
fi

# The framework boot storm (vold checkpoint re-link, ConnectivityService
# init, apexd activation) tears down fresh binds and overrides radio
# changes. Everything below must wait for boot_completed + settle.
i=0
while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ] && [ "$i" -lt 30 ]; do
  sleep 2; i=$((i + 1))
done
service check connectivity >/dev/null 2>&1 || sleep 5
sleep 8

if conf_is_on AUTO_MOUNT; then
  sh "$MODDIR/scripts/mount_netgate.sh" || {
    ng_err "mount_netgate failed — aborting (airplane persistence at risk)"
    exit 1
  }
else
  ng_log "AUTO_MOUNT=0 — skipping bind mounts"
fi

if conf_is_on AUTO_FIREWALL; then
  sh "$MODDIR/scripts/apply_netgate.sh" || {
    ng_log "apply_netgate failed — retry once after 2s"
    sleep 2
    sh "$MODDIR/scripts/apply_netgate.sh" || ng_err "apply_netgate failed twice — NOT unlocking"
    exit 1
  }
else
  ng_log "AUTO_FIREWALL=0 — firewall not started"
  exit 0
fi

if conf_is_on AUTO_UNLOCK; then
  sh "$MODDIR/scripts/restore_network.sh" ||
    ng_log "restore step incomplete — reconciler keeps retrying from its poll loop"
else
  ng_log "AUTO_UNLOCK=0 — keeping airplane mode"
fi

sh "$MODDIR/scripts/status.sh"
ng_log "service.sh done"
