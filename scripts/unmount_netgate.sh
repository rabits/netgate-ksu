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

# Hand-off flush: stop-shadowing (disable/unmount/stop) must never drop the
# session's user settings. Copy each bound tmpfs file over its real inode
# (bind down for milliseconds, inode+label preserved by cat>), then re-apply
# the boot radio pins so the NEXT boot still starts airplane-first.
HANDOFF=/data/adb/netgate_ksu
if [ -f "$TARGETS" ]; then
  mkdir -p "$HANDOFF"
  while read -r tp; do
    [ -n "$tp" ] || continue
    mount | grep -qF " on $tp " || continue
    # The provider persists lazily and its renames fail over our bind, so
    # the newest session content may live in a .new/.tmp/<random> sidecar.
    sv="$HANDOFF/handoff_$(basename "$tp")_$$"
    d=$(dirname "$tp"); n=$(basename "$tp"); best=""; src="$tp"
    for c in "$tp" "$d/$n"*; do
      [ -f "$c" ] || continue
      cm=$(stat -c %Y "$c" 2>/dev/null || echo 0)
      if [ -z "$best" ] || [ "$cm" -gt "$best" ]; then best="$cm"; src="$c"; fi
    done
    cp "$src" "$sv" 2>/dev/null || continue
    case "$tp" in *settings_global.xml)
      "$MODDIR/bin/netgated" sanitize "$sv" 2>/dev/null || true;; esac
    umount "$tp" 2>/dev/null || { rm -f "$sv"; continue; }
    cat "$sv" > "$tp" 2>/dev/null || true
    rm -f "$sv"
    case "$tp" in
      *persistent_properties)
        /data/adb/ksu/bin/resetprop -p persist.radio.airplane_mode_on true 2>/dev/null || true;;
    esac
    case "$tp" in /data/system/users/0/settings_*)
      for c in "$d/$n".new "$d/$n".tmp "$d/$n"??????; do
        [ -f "$c" ] && [ "$c" != "$tp" ] && rm -f "$c" 2>/dev/null || true
      done;; esac
    ng_log "handoff flush: $tp"
  done < "$TARGETS"
fi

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
