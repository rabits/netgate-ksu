#!/system/bin/sh
# Print a human-readable status snapshot.

MODDIR="${MODDIR:-$(cd "${0%/*}/.." && pwd)}"
# shellcheck source=common.sh
. "$MODDIR/scripts/common.sh"
load_module_conf

STATE_DIR="$MODDIR/state"
RUNDIR=/data/adb/netgate_ksu

echo "=== netgate-ksu status ==="
echo "kernelsu: $(grep -q '^kernelsu ' /proc/modules 2>/dev/null && echo loaded || echo MISSING)"
echo "config: AUTO_START=$AUTO_START AUTO_MOUNT=$AUTO_MOUNT AUTO_FIREWALL=$AUTO_FIREWALL AUTO_UNLOCK=$AUTO_UNLOCK"
echo "bind marker: $([ -f "$STATE_DIR/mounted" ] && echo active || echo inactive)"
echo "real md5 persistent_properties=$([ -f "$STATE_DIR/baseline_md5" ] && head -1 "$STATE_DIR/baseline_md5" | awk '{print $1}' || echo n/a)"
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
