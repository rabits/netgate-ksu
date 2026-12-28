#!/system/bin/sh
# Open NetGate's page (netgated runs this when the user presses Details).
# Only root may start these activities, they are not exported. Tried in
# turn: WEBUI_ACTIVITY from config/module.conf (an `am start` component, it
# gets the module id as data and as the "id" extra), the root manager's own
# WebUI (BakaSU), a WebUI app for Magisk (KsuWebUI), and at last the
# daemon's loopback page in the browser.
MODDIR="${MODDIR:-$(cd "${0%/*}/.." && pwd)}"
. "$MODDIR/scripts/common.sh" 2>/dev/null && load_module_conf
ID=netgate_ksu

# am start prints errors to stdout and still exits 0
start() {
  out=$(am start "$@" 2>&1)
  case "$out" in *Error*|*Exception*) echo "$out"; return 1 ;; esac
}
installed() { pm path "${1%%/*}" >/dev/null 2>&1; }

cmd statusbar collapse
if [ -n "${WEBUI_ACTIVITY:-}" ] &&
   start -n "$WEBUI_ACTIVITY" -d "kernelsu://webui?id=$ID" -e id "$ID" -e name NetGate; then
  exit 0
fi
A=com.resukisu.resukisu/org.bakasu.bakasu.ui.webui.WebUIActivity
installed "$A" && start -n "$A" -d "kernelsu://webui?id=$ID" && exit 0
A=io.github.a13e300.ksuwebui/.WebUIActivity
installed "$A" && start -n "$A" -d "kernelsu://webui/$ID" -e id "$ID" -e name NetGate && exit 0
TOKEN=$(cat /data/adb/netgate_ksu/api.token 2>/dev/null)
start -a android.intent.action.VIEW -d "http://127.0.0.1:50240/?t=$TOKEN"
