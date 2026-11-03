#!/system/bin/sh
# Runs on module uninstall (as root, pre-removal).

MODDIR=${0%/*}

# Tear firewall state down first so the phone is usable after reboot
# without the module: DD chains, cgroup programs, bind layer.
[ -x "$MODDIR/bin/netgated" ] && "$MODDIR/bin/netgated" detach >/dev/null 2>&1 || true
[ -f "$MODDIR/scripts/unmount_netgate.sh" ] && sh "$MODDIR/scripts/unmount_netgate.sh" >>"$MODDIR/netgate.log" 2>&1 || true
rm -rf /data/adb/netgate_ksu
