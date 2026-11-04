#!/system/bin/sh

# Module boot runs in ksud's private mount ns; pins must live in the init ns
# to cover framework writes. Re-exec there if needed.
if [ -r /proc/1/ns/mnt ] && [ "$(readlink /proc/self/ns/mnt)" != "$(readlink /proc/1/ns/mnt)" ]; then
  exec nsenter -t 1 -m -- sh "$0" "$@"
fi
set -eu

MODDIR="${MODDIR:-$(cd "${0%/*}/.." && pwd)}"
# shellcheck source=common.sh
. "$MODDIR/scripts/common.sh"

STATE_DIR="$MODDIR/state"
TARGETS="$STATE_DIR/bind_targets"
MARKER="$STATE_DIR/mounted"

if [ -f "$TARGETS" ]; then
  # Unmount in reverse order.
  tac "$TARGETS" 2>/dev/null | while read -r path; do
    [ -n "$path" ] || continue
    if mount | grep -F " on $path " >/dev/null 2>&1; then
      umount "$path" 2>/dev/null && ng_log "umount $path" || ng_err "umount failed $path"
    fi
  done
fi

if [ -d /dev/netgate ]; then
  for d in /dev/netgate/staging_*; do
    [ -d "$d" ] || continue
    umount "$d" 2>/dev/null || true
  done
  rmdir /dev/netgate 2>/dev/null || true
fi

rm -f "$MARKER" "$TARGETS" "$STATE_DIR/baseline_md5"
ng_log "bind mounts cleared"
