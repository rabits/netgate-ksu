#!/system/bin/sh
# Every boot, before the root manager mounts the modules (Magisk and ksud
# run post-fs-data scripts first): make the netd overlay again from the netd
# this boot has, or drop it when that netd is not one the overlay knows. An
# OTA may have replaced netd; an overlay made from the old one would run in
# its place and could keep netd, and zygote with it, from starting.
MODDIR=${0%/*}
. "$MODDIR/scripts/common.sh"
[ -f "$MODDIR/disable" ] && exit 0
{
  ng_log "post-fs-data: netd overlay"
  ng_netd_overlay boot
} >>"$MODDIR/netgate.log" 2>&1
exit 0
