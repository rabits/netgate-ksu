#!/system/bin/sh

# Module boot runs in ksud's private mount ns; pins must live in the init ns
# to cover framework writes. Re-exec there and report its result.
_self=$(readlink /proc/self/ns/mnt 2>/dev/null); _init=$(readlink /proc/1/ns/mnt 2>/dev/null)
if [ -n "$_init" ] && [ "$_self" != "$_init" ]; then
  echo "[boot] mount_netgate: ns self=${_self#mnt:[} init=${_init#mnt:[} -> nsenter" >&2
  exec nsenter -t 1 -m -- sh "$0" "$@"
fi

# Airplane-first cold boot. Root arrives only after the UI is up, so until
# then nothing guards the radios except what the REAL files on /data say:
#   settings_global.xml        airplane_mode_on=1 wifi_on=0 mobile_data=0,
#                              no wifi/cell in airplane_mode_toggleable_radios
#   persistent_properties      persist.radio.airplane_mode_on=true
#
# The session must not write those values back, yet every other change must
# survive any reboot, a kernel panic included:
#   settings_{global,secure,system}.xml are shadowed by tmpfs file binds.
#     The provider's tmp + rename fails with EBUSY on a mount point and its
#     flush stays in <name>.new; netgated turns each flush into <name>.bak
#     (radios pinned for global), which AtomicFile promotes on the next boot.
#   /data/property is covered by a tmpfs directory, so init persists there
#     normally; netgated copies every write, pinned, into the real directory
#     through a private alias bind ($NET/real_property).
# The pins themselves are written here, straight into the real files: the
# settings file through a descriptor opened before its bind (the only way
# left to reach a file hidden under a mount), the property file through the
# alias. The provider's lazy flush (~200 ms after `settings put`) is not
# relied upon: it raced the bind and lost on 2026-12-08, and that boot came
# up with WiFi on.

set -eu

MODDIR="${MODDIR:-$(cd "${0%/*}/.." && pwd)}"
# shellcheck source=common.sh
. "$MODDIR/scripts/common.sh"

NET=/dev/netgate
STATE_DIR="$MODDIR/state"
TARGETS="$STATE_DIR/bind_targets"
MARKER="$STATE_DIR/mounted"
PINSTATE="$STATE_DIR/boot_pin"
NGD="$MODDIR/bin/netgated"
BB=/data/adb/ksu/bin/busybox
PDIR=/data/property
PROP=$PDIR/persistent_properties
ALIAS=$NET/real_property
USERS=/data/system/users/0
GLOBAL=$USERS/settings_global.xml

mkdir -p "$STATE_DIR" "$NET"
chmod 700 "$NET"
ng_lock
if [ -n "${NG_SINGLE_OK:-}" ]; then
  : # merge mode (watchdog re-bind): keep existing entries, refresh per-bind below
else
  : >"$TARGETS"
  : >"$PINSTATE"
fi
# leftovers of older versions
rm -f "$STATE_DIR/baseline_md5" /data/property/.netgate_base /data/system/users/0/.netgate_base 2>/dev/null || true

is_bound() { grep -qF " $1 " /proc/mounts; }
note_target() {
  { grep -vxF "$1" "$TARGETS" 2>/dev/null || true; echo "$1"; } >"$TARGETS.t" && mv "$TARGETS.t" "$TARGETS"
}

# Once per boot: the first pass cuts the live radios before the firewall
# exists. Later passes (watchdog re-binds) must not touch the radios: by
# then desired.json and the user own them.
SANMARK="/data/adb/netgate_ksu/sanitized_$(cat /proc/sys/kernel/random/boot_id)"
FIRST=0
[ -f "$SANMARK" ] || FIRST=1

if [ "$FIRST" = 1 ]; then
  # Live cut through the provider (runtime only; the files are pinned
  # below). stdio must be /dev/null: `settings` is `cmd`, which hands its
  # fds to system_server, and a log-file fd fails the binder transaction.
  settings put global airplane_mode_on 1 </dev/null >/dev/null 2>&1 || true
  settings put global wifi_on 0 </dev/null >/dev/null 2>&1 || true
  settings put global mobile_data 0 </dev/null >/dev/null 2>&1 || true
  settings put global airplane_mode_toggleable_radios location </dev/null >/dev/null 2>&1 || true
  svc wifi disable </dev/null >/dev/null 2>&1 || true
  svc data disable </dev/null >/dev/null 2>&1 || true
  rm -f /data/adb/netgate_ksu/sanitized_* 2>/dev/null || true
  touch "$SANMARK" 2>/dev/null || true
  if [ "$(settings get global airplane_mode_on </dev/null 2>/dev/null)" = 1 ]; then
    ng_log "boot sanitize: airplane=1 wifi=0 mobile=0 (once per boot)"
  else
    ng_err "boot sanitize: provider did not take airplane_mode_on=1"
  fi
  # Used only if the main file ever fails to parse: pin it too.
  if [ -f "$GLOBAL.fallback" ]; then
    "$NGD" sanitize "$GLOBAL.fallback" </dev/null >/dev/null 2>&1 ||
      ng_log "WARN: could not pin $GLOBAL.fallback"
  fi
fi

pin_note() { # <target> <verdict> -- one line per target in state/boot_pin
  { grep -v "^$1 " "$PINSTATE" 2>/dev/null || true
    echo "$1 $2 $(date '+%F %T')"; } >"$PINSTATE.t" && mv "$PINSTATE.t" "$PINSTATE"
}

# 0 when a cold boot reading this file keeps WiFi and cellular off. Uses the
# platform parser (abx2xml) when present, plus netgated's own check.
global_pinned() {
  if command -v abx2xml >/dev/null 2>&1; then
    x=$(abx2xml "$1" - </dev/null 2>/dev/null) || return 1
    case "$x" in *'name="airplane_mode_on" value="1"'*) ;; *) return 1 ;; esac
    case "$x" in *'name="wifi_on" value="0"'*) ;; *) return 1 ;; esac
    case "$x" in *'name="mobile_data" value="1"'*) return 1 ;; esac
    t=$(printf '%s\n' "$x" | grep -o 'name="airplane_mode_toggleable_radios" value="[^"]*"' || true)
    case "$t" in *wifi* | *cell*) return 1 ;; esac
  fi
  "$NGD" sanitize --check "$1" </dev/null >/dev/null 2>&1
}

pin_global() { # <real file, reached through the held fd>
  out=$("$NGD" sanitize "$1" </dev/null 2>&1) || true
  if global_pinned "$1"; then
    pin_note settings_global ok
    ng_log "boot pin: real $GLOBAL -> airplane=1 wifi=0 mobile=0 (${out##*: })"
  else
    pin_note settings_global FAIL
    ng_err "boot pin FAILED for real $GLOBAL (${out:-no output}) — the next cold boot may start with radios on"
  fi
}

pin_prop() { # <real file> -- pinned atomically (tmp + rename beside it)
  out=$("$NGD" proppin "$1" </dev/null 2>&1) || true
  if "$NGD" proppin --check "$1" </dev/null >/dev/null 2>&1 &&
     grep -a -q 'persist\.radio\.airplane_mode_on..true' "$1"; then
    pin_note persistent_properties ok
    ng_log "boot pin: real $PROP -> persist.radio.airplane_mode_on=true (${out##*: })"
  else
    pin_note persistent_properties FAIL
    ng_err "boot pin FAILED for real $PROP (${out:-no output}) — persist.radio.airplane_mode_on is not true"
  fi
}

pin_prop_check() { # <real file, reached through the held fd>
  if "$NGD" proppin --check "$1" </dev/null >/dev/null 2>&1; then
    pin_note persistent_properties ok
    ng_log "boot pin: real $PROP -> persist.radio.airplane_mode_on=true (file bind)"
  else
    pin_note persistent_properties FAIL
    ng_err "boot pin FAILED for real $PROP — persist.radio.airplane_mode_on is not true"
  fi
}

bind_one() { # <real file> <staging name> [pin function]
  src=$1
  name=$2
  pin=${3:-}

  if [ ! -f "$src" ]; then
    ng_log "skip missing $src"
    return 0
  fi

  # idempotent: already a mountpoint? record and done (marker may be lost)
  if is_bound "$src"; then
    # the real file is hidden, its directory carries the same label
    label_as "$USERS" "$src" || return 1
    note_target "$src"
    ng_log "already bound: $src"
    return 0
  fi

  staging="$NET/staging_$name"
  mkdir -p "$staging"
  if mount | grep -F " on $staging " >/dev/null 2>&1; then
    umount "$staging" 2>/dev/null || true
  fi

  mount -t tmpfs tmpfs "$staging" || {
    ng_err "tmpfs mount failed for $staging"
    return 1
  }

  base=$(basename "$src")
  tries=0
  while :; do
    tries=$((tries + 1))
    # Hold the real inode across the bind: once the bind is up nothing can
    # rename over the path any more, and this fd is the only way left to
    # reach (and pin) the file the next cold boot reads.
    exec 3<"$src"
    cp -a "$src" "$staging/$base"
    owner=$(stat -c '%u:%g' "$src" 2>/dev/null || echo 0:0)
    mode=$(stat -c '%a' "$src" 2>/dev/null || echo 600)
    chown "$owner" "$staging/$base" 2>/dev/null || true
    chmod "$mode" "$staging/$base" 2>/dev/null || true
    # the label the framework expects on its own file (tmpfs:s0 otherwise):
    # without it a restarted system_server cannot read the copy, so no bind
    if ! label_as "$src" "$staging/$base"; then
      exec 3<&-
      umount "$staging" 2>/dev/null || true
      return 1
    fi
    # the shadow reads pinned too (the provider's daily .fallback copy
    # is taken from what the path shows)
    if [ "$pin" = pin_global ]; then
      "$NGD" sanitize "$staging/$base" </dev/null >/dev/null 2>&1 || true
    fi

    if ! mount --bind "$staging/$base" "$src"; then
      exec 3<&-
      ng_err "bind failed: $src"
      umount "$staging" 2>/dev/null || true
      return 1
    fi
    # A provider/init flush renames a fresh file over the path. One that
    # landed between our open and the bind leaves fd 3 on an orphan (no
    # links) and the bind over a file we never held: drop it and retry.
    [ "$(stat -L -c %h "/proc/$$/fd/3" 2>/dev/null)" = 1 ] && break
    umount "$src" 2>/dev/null || true
    exec 3<&-
    if [ "$tries" -ge 3 ]; then
      ng_err "bind kept racing a flush, giving up: $src"
      umount "$staging" 2>/dev/null || true
      return 1
    fi
    ng_log "bind raced a flush of $src — retrying"
  done

  note_target "$src"
  ng_log "bind ok: $src"
  [ -z "$pin" ] || "$pin" "/proc/$$/fd/3"
  exec 3<&-
  # staging tmpfs no longer needed: the bind holds the inode reference
  umount "$staging" 2>/dev/null || true
  rmdir "$staging" 2>/dev/null || true
  return 0
}

mounted_at() { awk -v m="$1" '$5 == m { f = 1 } END { exit !f }' /proc/self/mountinfo; }
# private: no optional fields (field 7 is the "-" separator)
is_private() { awk -v m="$1" '$5 == m { f = ($7 == "-") } END { exit !f }' /proc/self/mountinfo; }
make_private() {
  mount --make-private "$1" 2>/dev/null || "$BB" mount --make-private "$1" 2>/dev/null || true
  is_private "$1"
}
covered() { grep -qF " $PDIR tmpfs " /proc/mounts; }

# /data/property: private alias first (so the cover cannot propagate into
# it), then a pre-filled tmpfs bound over the directory, then the pin.
cover_property() {
  # an older layout (file bind) or a half-built one (cover without alias,
  # alias without cover) is torn down; init's memory keeps the live values
  if is_bound "$PROP"; then
    umount "$PROP" 2>/dev/null || { ng_err "cannot drop the old bind on $PROP"; return 1; }
    { grep -vxF "$PROP" "$TARGETS" 2>/dev/null || true; } >"$TARGETS.t" && mv "$TARGETS.t" "$TARGETS"
    ng_log "property: dropped the old file bind"
  fi
  if covered && mounted_at "$ALIAS" && is_private "$ALIAS"; then
    note_target "$PDIR"
    ng_log "already covered: $PDIR"
    pin_prop "$ALIAS/persistent_properties"
    return 0
  fi
  if covered; then
    umount "$PDIR" 2>/dev/null || { ng_err "cannot rebuild the $PDIR cover"; return 1; }
  fi
  if mounted_at "$ALIAS"; then umount "$ALIAS" 2>/dev/null || true; fi
  [ -f "$PROP" ] || { ng_log "skip missing $PROP"; return 0; }

  mkdir -p "$ALIAS"
  mount --bind "$PDIR" "$ALIAS" || { ng_err "alias bind failed: $ALIAS"; return 1; }
  if ! make_private "$ALIAS"; then
    umount "$ALIAS" 2>/dev/null || true
    ng_err "cannot make $ALIAS private"
    return 1
  fi
  # a write cut short by a crash
  for t in /dev/netgate/real_property/*.ngtmp* /dev/netgate/real_property/persistent_properties.tmp; do
    [ -f "$t" ] && rm -f "$t"
  done

  st="$NET/staging_property"
  mkdir -p "$st"
  if mounted_at "$st"; then umount "$st" 2>/dev/null || true; fi
  mount -t tmpfs -o mode=0700 tmpfs "$st" || { ng_err "tmpfs mount failed for $st"; umount "$ALIAS"; return 1; }
  chown "$(stat -c %u:%g "$ALIAS")" "$st"
  chmod "$(stat -c %a "$ALIAS")" "$st"
  sum0=$(md5sum "$ALIAS/persistent_properties" 2>/dev/null)
  cp -p "$ALIAS/persistent_properties" "$st/persistent_properties"
  if ! label_as "$ALIAS" "$st" ||
     ! label_as "$ALIAS/persistent_properties" "$st/persistent_properties"; then
    umount "$st" 2>/dev/null || true
    umount "$ALIAS" 2>/dev/null || true
    return 1
  fi
  if ! mount --bind "$st" "$PDIR"; then
    ng_err "cover bind failed: $PDIR"
    umount "$st" 2>/dev/null || true
    umount "$ALIAS" 2>/dev/null || true
    return 1
  fi
  umount "$st" 2>/dev/null || true # the bind holds the tmpfs
  rmdir "$st" 2>/dev/null || true
  # init wrote the real file between the copy and the cover: take that
  if [ "$(md5sum "$ALIAS/persistent_properties" 2>/dev/null)" != "$sum0" ]; then
    cp -p "$ALIAS/persistent_properties" "$PDIR/.ng_seed" &&
      mv -f "$PDIR/.ng_seed" "$PROP" && ng_log "property: re-seeded after a racing write"
  fi
  note_target "$PDIR"
  ng_log "cover ok: $PDIR (real directory at $ALIAS)"
  pin_prop "$ALIAS/persistent_properties"
}

if ! cover_property; then
  # fallback: shadow the file alone. The cold boot stays guarded, but
  # session property changes are not carried to disk.
  if [ -f "$PROP" ] && ! is_bound "$PROP"; then
    "$NGD" proppin "$PROP" </dev/null >/dev/null 2>&1 || true
    bind_one "$PROP" prop pin_prop_check || true
  fi
fi
bind_one "$GLOBAL" settings_global.xml pin_global || true
for f in settings_secure.xml settings_system.xml; do
  bind_one "$USERS/$f" "$f" || true
done

# A failed bind must abort the pipeline: without it, framework writes would
# persist airplane-mode changes to real /data and the boot guarantee is gone.
n_bound=$(grep -c . "$TARGETS" 2>/dev/null || echo 0)
if [ -n "${NG_SINGLE_OK:-}" ]; then
  : # sync path: re-seeding already-bound targets is accounted in baseline,
    # partial TARGETS file this run is expected
elif ! grep -q 'settings_global.xml' "$TARGETS" || [ "$n_bound" -lt 2 ]; then
  ng_err "only $n_bound/4 targets bound — refusing to continue"
  exit 1
fi

touch "$MARKER"
ng_log "bind mounts ready ($n_bound/4 targets; missing files are OK if absent by design)"
# The session needs wifi in the toggleable list: without it,
# ConnectivityService clamps the user's first WiFi click under airplane mode
# (observed 2026-11-09). This lands in the provider only; the real file
# keeps the pinned list.
settings put global airplane_mode_toggleable_radios bluetooth,wifi </dev/null >/dev/null 2>&1 || true
