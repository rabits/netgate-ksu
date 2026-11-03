#!/system/bin/sh
# Called by GhostLock root script after ksud/BakaSU late-load (background).
# Also safe to run manually: sh autostart.sh

MODDIR=${0%/*}
# shellcheck source=scripts/common.sh
. "$MODDIR/scripts/common.sh"
load_module_conf

[ -f "$MODDIR/disable" ] && exit 0
conf_is_on AUTO_START || exit 0

mkdir -p "$MODDIR/state"
PIDFILE="$MODDIR/state/autostart.pid"
if [ -f "$PIDFILE" ]; then
  oldpid=$(cat "$PIDFILE" 2>/dev/null || true)
  if [ -n "$oldpid" ] && kill -0 "$oldpid" 2>/dev/null; then
    exit 0
  fi
fi

(
  sh "$MODDIR/service.sh"
) &
echo $! >"$PIDFILE"
