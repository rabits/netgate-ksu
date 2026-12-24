#!/system/bin/sh
# Open NetGate's page in the root manager (netgated runs this when the user
# presses Details). Only root may start this activity, it is not exported.
# BakaSU; for another manager put its WebUI activity here.
ACTIVITY=com.resukisu.resukisu/org.bakasu.bakasu.ui.webui.WebUIActivity

cmd statusbar collapse
out=$(am start -n "$ACTIVITY" -d 'kernelsu://webui?id=netgate_ksu' 2>&1)
case "$out" in *Error*|*Exception*) echo "$out" ;; esac
