#!/system/bin/sh
# Print a human-readable status snapshot.

MODDIR="${MODDIR:-$(cd "${0%/*}/.." && pwd)}"
# shellcheck source=common.sh
. "$MODDIR/scripts/common.sh"
load_module_conf

STATE_DIR="$MODDIR/state"
RUNDIR=/data/adb/netgate_ksu

echo "=== netgate-ksu status ==="
ROOT=$(ng_root_kind)
case "$ROOT" in
  ksu) echo "root: KernelSU ($(grep -q '^kernelsu ' /proc/modules 2>/dev/null && echo 'kernelsu module loaded' || echo 'kernelsu module MISSING'))" ;;
  *) echo "root: $ROOT" ;;
esac
echo "boot: $(ng_boot_mode) (BOOT_MODE=$BOOT_MODE)"
echo "netd overlay: $(cat "$RUNDIR/netd_overlay" 2>/dev/null || echo 'not recorded')"
echo "config: AUTO_START=$AUTO_START AUTO_MOUNT=$AUTO_MOUNT AUTO_FIREWALL=$AUTO_FIREWALL AUTO_UNLOCK=$AUTO_UNLOCK"
echo "bind marker: $([ -f "$STATE_DIR/mounted" ] && echo active || echo inactive)"
echo "boot pin (real files, next cold boot): $( [ -s "$STATE_DIR/boot_pin" ] && tr '\n' ';' < "$STATE_DIR/boot_pin" || echo 'not recorded')"
echo "property cover: $(grep -qF ' /data/property tmpfs ' /proc/1/mounts && echo directory || { grep -qF ' /data/property/persistent_properties ' /proc/1/mounts && echo 'file bind (session props not saved)' || echo none; })"
echo "session on disk (next boot promotes): $(cd /data/system/users/0 2>/dev/null && ls settings_*.xml.bak 2>/dev/null | tr '\n' ' ' || true)"
echo "---"
if daemon_running; then
  ctl status | tr ',' '\n' | sed 's/^/  /'
  echo "--- recent events ---"
  ctl monitor 'since=0' | tr '{' '\n{' | grep -o '"pkg":"[^"]*"[^}]*"reason":"[^"]*"' | tail -8
  echo "--- prompts ---"
  ctl prompts
else
  echo "netgated: not running"
  tail -5 "$RUNDIR/netgated.out" 2>/dev/null
fi
