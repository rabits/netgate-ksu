#!/system/bin/sh
# Unlock network to the DESIRED state (what the user had before the reboot),
# only meaningful after apply_netgate.sh succeeded — the firewall is up,
# so restoring radios leaks nothing.

set -eu

MODDIR="${MODDIR:-$(cd "${0%/*}/.." && pwd)}"
# shellcheck source=common.sh
. "$MODDIR/scripts/common.sh"
load_module_conf

RUNDIR=/data/adb/netgate_ksu
DESIRED="$RUNDIR/desired.json"

NETWORK_ON=0
WIFI=0
MOBILE=0
if [ -f "$DESIRED" ]; then
  grep -q '"network_on":true' "$DESIRED" && NETWORK_ON=1 || true
  grep -q '"wifi":true' "$DESIRED" && WIFI=1 || true
  grep -q '"mobile":true' "$DESIRED" && MOBILE=1 || true
else
  # first boot under netgate: nothing recorded -> honor unlock.conf defaults
  CONF="$MODDIR/config/unlock.conf"
  . "$CONF" 2>/dev/null || true
  NETWORK_ON="${UNLOCK_NETWORK:-1}"
  WIFI="${UNLOCK_WIFI:-1}"
  MOBILE="${UNLOCK_MOBILE:-0}"
fi

if [ "${ALLOW_RESTORE:-1}" != "1" ]; then
  ng_log "ALLOW_RESTORE=0 — staying in airplane mode"
  exit 0
fi

if [ "$NETWORK_ON" = "1" ]; then
  ng_log "restoring pre-reboot state: airplane off (wifi=$WIFI mobile=$MOBILE)"
  # daemon path first: service-context fds poison direct cmd/popen calls
  ctl radio '{"what":"airplane","on":false}' >/dev/null 2>&1 || true
  i=0
  while [ "$(settings get global airplane_mode_on)" != "0" ] && [ "$i" -lt 10 ]; do
    sleep 0.5; i=$((i + 1))
  done
  if [ "$(settings get global airplane_mode_on)" != "0" ]; then
    cmd connectivity airplane-mode disable 2>/dev/null ||
      settings put global airplane_mode_on 0
    sleep 2
  fi
  if [ "$WIFI" = "1" ]; then
    ctl radio '{"what":"wifi","on":true}' >/dev/null 2>&1 ||
      svc wifi enable 2>/dev/null || true
  fi
  if [ "$MOBILE" = "1" ]; then
    ctl radio '{"what":"mobile","on":true}' >/dev/null 2>&1 ||
      svc data enable 2>/dev/null || true
  fi
else
  ng_log "desired state is airplane ON — leaving radios off"
fi

# persist the current view so the daemon keeps it as baseline
ctl save >/dev/null 2>&1 || true
ng_log "unlock step done"
