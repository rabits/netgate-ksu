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
ng_lock

NGD="$MODDIR/bin/netgated"
PDIR=/data/property
ALIAS=/dev/netgate/real_property

# Hand-off: stopping the shadows must keep both the session and the boot
# pins. netgated has been writing every flush to disk behind the binds
# (settings_*.xml.bak with the radios pinned, the real persistent_properties
# through the alias); one last pass, then the binds go and each .bak is
# promoted exactly as AtomicFile would do on the next boot.
if [ -f "$TARGETS" ]; then
  out=$("$NGD" persist-sync </dev/null 2>&1) || ng_err "handoff: persist-sync incomplete: $out"
  tac "$TARGETS" 2>/dev/null | while read -r tp; do
    [ -n "$tp" ] || continue
    case "$tp" in
      "$PDIR")
        if grep -qF " $PDIR tmpfs " /proc/mounts; then
          umount "$PDIR" 2>/dev/null && ng_log "umount $PDIR" || ng_err "umount failed $PDIR"
        fi
        if "$NGD" proppin --check "$PDIR/persistent_properties" </dev/null >/dev/null 2>&1; then
          ng_log "handoff: $PDIR/persistent_properties pinned (airplane_mode_on=true)"
        else
          ng_err "handoff: $PDIR/persistent_properties is NOT pinned — the next cold boot may start with radios on"
        fi ;;
      *)
        if grep -qF " $tp " /proc/mounts; then
          umount "$tp" 2>/dev/null && ng_log "umount $tp" || { ng_err "umount failed $tp"; continue; }
        fi
        if [ -f "$tp.bak" ]; then
          mv -f "$tp.bak" "$tp" && ng_log "handoff: session copy promoted into $tp"
        fi
        case "$tp" in *settings_global.xml)
          if "$NGD" sanitize --check "$tp" </dev/null >/dev/null 2>&1; then
            ng_log "handoff: $tp pinned (airplane=1 wifi=0 mobile=0)"
          else
            ng_err "handoff: $tp is NOT pinned — the next cold boot may start with radios on"
          fi;; esac ;;
    esac
  done
fi
if awk -v m="$ALIAS" '$5 == m { f = 1 } END { exit !f }' /proc/self/mountinfo; then
  umount "$ALIAS" 2>/dev/null || ng_err "umount failed $ALIAS"
fi
rmdir "$ALIAS" 2>/dev/null || true

if [ -d /dev/netgate ]; then
  for d in /dev/netgate/staging_*; do
    [ -d "$d" ] || continue
    umount "$d" 2>/dev/null || true
  done
  rmdir /dev/netgate 2>/dev/null || true
fi

rm -f "$MARKER" "$TARGETS" "$STATE_DIR/baseline_md5" "$STATE_DIR/boot_pin" 2>/dev/null || true
ng_log "bind mounts cleared"
