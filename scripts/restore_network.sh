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
  case "$(cat "$DESIRED")" in
    *'"network_on":true'*)  NETWORK_ON=1 ;;
    *'"network_on":false'*) NETWORK_ON=0 ;;
    *) ng_err "desired.json malformed — defaulting to unlock"; NETWORK_ON=1 ;;
  esac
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
  # The daemon owns the unlock: it is the only context with a clean exec
  # path (service-context fds poison cmd/settings) and it knows `desired`.
  if ! ctl unlock | grep -q '"ok":true'; then
    ng_log "unlock not converged inline — reconciler continues from desired.json"
    daemon_running || {
      ng_err "daemon vanished during unlock — respawning"
      sh "$MODDIR/scripts/apply_netgate.sh" || true
    }
  fi
else
  ng_log "desired state is airplane ON — leaving radios off"
fi

# persist the current view so the daemon keeps it as baseline
ctl save >/dev/null 2>&1 || true
ng_log "unlock step done"
