#!/system/bin/sh

# Module boot runs in ksud's private mount ns; pins must live in the init ns
# to cover framework writes. Re-exec there if needed.
_self=$(readlink /proc/self/ns/mnt 2>/dev/null); _init=$(readlink /proc/1/ns/mnt 2>/dev/null)
if [ -n "$_init" ] && [ "$_self" != "$_init" ]; then
  echo "[boot] mount_netgate: ns self=${_self#mnt:[} init=${_init#mnt:[} -> nsenter" >&2
  if ! nsenter -t 1 -m -- sh "$0" "$@"; then
    echo "[boot] nsenter FAILED rc=$? — mounting in current ns" >&2
  fi
  exit 0
fi
# Bind tmpfs copies over persist + settings so runtime writes stay off real
# /data: the phone keeps booting into airplane mode no matter what the
# framework does during the session. (Same proven mechanism as
# netgate-airplane; overlayfs on f2fs /data is not possible.)

set -eu

MODDIR="${MODDIR:-$(cd "${0%/*}/.." && pwd)}"
# shellcheck source=common.sh
. "$MODDIR/scripts/common.sh"

NET=/dev/netgate
STATE_DIR="$MODDIR/state"
TARGETS="$STATE_DIR/bind_targets"
BASELINE="$STATE_DIR/baseline_md5"
MARKER="$STATE_DIR/mounted"

# Prop file: pin the airplane boot guarantee deterministically. ksu's
# resetprop writes init's own TLV serialization (verified on-device:
# type 0x12 + len + "true"), so this both survives and is read back as
# true by init — unlike SystemProperties "1" from framework toggles at
# this early stage and unlike a cmd-connectivity dance that races
# ConnectivityService startup. Runtime state is separately forced ON by
# service.sh before the firewall comes up; the session then restores the
# user's desired radios.
if [ -f /data/property/persistent_properties ]; then
  /data/adb/ksu/bin/resetprop -p persist.radio.airplane_mode_on true 2>/dev/null \
    || resetprop -p persist.radio.airplane_mode_on true 2>/dev/null || true
  if getprop persist.radio.airplane_mode_on | grep -q true; then
    ng_log "re-pin: persist.radio.airplane_mode_on -> true"
  else
    ng_log "WARN: prop re-pin failed (next boot may skip airplane)"
  fi
fi
SG=/data/system/users/0/settings_global.xml
_pinxml() { # file key want-char
  _o=$(grep -abo "$2" "$1" 2>/dev/null | head -1 | cut -d: -f1)
  [ -n "$_o" ] || return 0
  _L=$((O0 + 0)); _l=${#2}
  printf "$3" | dd of="$1" bs=1 seek=$(($_o + _l + 4)) count=1 conv=notrunc status=none 2>/dev/null
}
if [ -f "$SG" ]; then
  _b=$(md5sum "$SG" | cut -c1-32)
  _pinxml "$SG" airplane_mode_on 1
  _pinxml "$SG" wifi_on 0
  _pinxml "$SG" mobile_data 0
  _a=$(md5sum "$SG" | cut -c1-32)
  if [ "$_b" != "$_a" ]; then sync; ng_log "re-pin: real settings radio bytes (airplane=1 wifi=0 mobile=0)"; fi
fi

bind_one() {
  src=$1
  name=$2

  if [ ! -f "$src" ]; then
    ng_log "skip missing $src"
    return 0
  fi

  # idempotent: already a mountpoint? record and done (marker may be lost)
  if grep -qF " $src " /proc/mounts; then
    { grep -v "^$src$" "$TARGETS" 2>/dev/null || true; echo "$src"; } >"$TARGETS.t" && mv "$TARGETS.t" "$TARGETS"
    ng_log "already bound: $src"
    return 0
  fi

  staging="$NET/staging_$name"
  mkdir -p "$staging"

  if mount | grep -F " on $staging " >/dev/null 2>&1; then
    umount "$staging" 2>/dev/null || true
  fi

  { grep -v " $src$" "$BASELINE" 2>/dev/null || true; md5sum "$src"; } >"$BASELINE.tmp" && mv "$BASELINE.tmp" "$BASELINE"

  mount -t tmpfs tmpfs "$staging" || {
    ng_err "tmpfs mount failed for $staging"
    return 1
  }

  base=$(basename "$src")
  cp -a "$src" "$staging/$base"

  owner=$(stat -c '%u:%g' "$src" 2>/dev/null || echo 0:0)
  mode=$(stat -c '%a' "$src" 2>/dev/null || echo 600)
  chown "$owner" "$staging/$base" 2>/dev/null || true
  chmod "$mode" "$staging/$base" 2>/dev/null || true

  if mount --bind "$staging/$base" "$src"; then
    { grep -v "^$src$" "$TARGETS" 2>/dev/null || true; echo "$src"; } >"$TARGETS.t" && mv "$TARGETS.t" "$TARGETS"
    ng_log "bind ok: $src"
    # staging tmpfs no longer needed: the bind holds the inode reference
    umount "$staging" 2>/dev/null || true
    rmdir "$staging" 2>/dev/null || true
    return 0
  fi

  ng_err "bind failed: $src"
  umount "$staging" 2>/dev/null || true
  return 1
}

bind_one /data/property/persistent_properties prop || true
for f in settings_global.xml settings_secure.xml settings_system.xml; do
  bind_one "/data/system/users/0/$f" "$f" || true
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
for tgt in $(cat "$TARGETS" 2>/dev/null); do
  touch -r "$tgt" "$(dirname "$tgt")/.netgate_base" 2>/dev/null || true
done
ng_log "bind mounts ready ($n_bound/4 targets; missing files are OK if absent by design)"
