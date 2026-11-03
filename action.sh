#!/system/bin/sh
# Manual control:
#   sh action.sh status|start|mount|unmount|firewall|unlock|reload|stop|ctl <method> [json]

MODDIR=${0%/*}
RUNDIR_LOCK=/data/adb/netgate_ksu/boot-locked
CMD=${1:-status}
. "$MODDIR/scripts/common.sh" 2>/dev/null || true

case "$CMD" in
  status)   sh "$MODDIR/scripts/status.sh" ;;
  mount)    MODDIR="$MODDIR" sh "$MODDIR/scripts/mount_netgate.sh" ;;
  unmount)  MODDIR="$MODDIR" sh "$MODDIR/scripts/unmount_netgate.sh" ;;
  firewall) MODDIR="$MODDIR" sh "$MODDIR/scripts/apply_netgate.sh" ;;
  unlock)   MODDIR="$MODDIR" sh "$MODDIR/scripts/restore_network.sh" ;;
  reload)   "$MODDIR/bin/netgated" ctl reload ;;
  stop)
    pid=$(cat /data/adb/netgate_ksu/netgated.pid 2>/dev/null || true)
    [ -n "$pid" ] && kill "$pid" 2>/dev/null && echo "netgated stopped" || echo "not running"
    ;;
  ctl) shift; exec "$MODDIR/bin/netgated" ctl "$@" ;;
  start)  sh "$MODDIR/service.sh" ;;
  *) echo "usage: $0 {status|start|stop|mount|unmount|firewall|unlock|reload|ctl <method> [json]}"; exit 1 ;;
esac
rm -f /data/adb/netgate_ksu/boot-locked 2>/dev/null || true
