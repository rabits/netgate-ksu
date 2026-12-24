#!/system/bin/sh
# Runs on module uninstall (as root, pre-removal).

MODDIR=${0%/*}

# Tear firewall state down first so the phone is usable after reboot
# without the module: DD chains, cgroup programs, bind layer.
[ -x "$MODDIR/bin/netgated" ] && "$MODDIR/bin/netgated" detach >/dev/null 2>&1 || true
[ -f "$MODDIR/scripts/unmount_netgate.sh" ] && sh "$MODDIR/scripts/unmount_netgate.sh" >>"$MODDIR/netgate.log" 2>&1 || true
rm -rf /data/adb/netgate_ksu

# The companion app. The manager may run this script before the framework is
# up, so wait for it in the background (10 min at most).
(
  i=0
  while [ "$(getprop sys.boot_completed)" != 1 ] && [ "$i" -lt 120 ]; do
    sleep 5; i=$((i + 1))
  done
  pm uninstall io.stateoftheart.netgate
) >/dev/null 2>&1 &
