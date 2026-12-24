#!/system/bin/sh
# KernelSU module installer for netgate-ksu.

ui_print "- NetGate Firewall v2.0.0"

for f in service.sh autostart.sh action.sh uninstall.sh sepolicy.rule \
  scripts/common.sh scripts/mount_netgate.sh scripts/unmount_netgate.sh \
  scripts/apply_netgate.sh scripts/restore_network.sh scripts/status.sh \
  scripts/open_webui.sh companion/netgate-companion.apk \
  bin/netgated bpf/netgate.bpf.o bpf/netgate_obs.bpf.o config/policy.json config/module.conf \
  config/unlock.conf webroot/index.html webroot/app.js webroot/style.css \
  webroot/config.json webroot/icon.svg; do
  if [ ! -f "$MODPATH/$f" ]; then
    ui_print "! missing $f"
    abort "! incomplete module archive"
  fi
done

set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/autostart.sh" 0 0 0755
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755
for f in common.sh mount_netgate.sh unmount_netgate.sh apply_netgate.sh \
  restore_network.sh status.sh open_webui.sh; do
  set_perm "$MODPATH/scripts/$f" 0 0 0755
done
set_perm "$MODPATH/bin/netgated" 0 0 0755
set_perm "$MODPATH/bpf/netgate.bpf.o" 0 0 0644
set_perm "$MODPATH/bpf/netgate_obs.bpf.o" 0 0 0644

# The patched netd overlay is built from one exact stock binary. A netd
# from another ROM build would be replaced by a mismatched one and break
# networking, so the overlay is dropped unless the hashes agree.
if [ -f "$MODPATH/system/bin/netd" ]; then
  want=$(cat "$MODPATH/config/netd.stock.sha256" 2>/dev/null)
  have=$(sha256sum /system/bin/netd 2>/dev/null | cut -d' ' -f1)
  if [ -z "$want" ] || [ "$want" != "$have" ]; then
    ui_print "! stock netd differs from the build input; netd overlay disabled"
    ui_print "!   expected ${want:-<none>}"
    ui_print "!   found    ${have:-<unreadable>}"
    rm -f "$MODPATH/system/bin/netd"
  else
    set_perm "$MODPATH/system/bin/netd" 0 2000 0755 u:object_r:netd_exec:s0
  fi
fi

# Companion app: the status card and the "app wants network access" questions.
# The firewall does not depend on it, so a failure here is only reported.
# -g only the first time: notifications the user switched off stay off.
COMP=io.stateoftheart.netgate
TMPAPK=/data/local/tmp/netgate-companion.apk # readable for system_server
cp "$MODPATH/companion/netgate-companion.apk" "$TMPAPK" && chmod 0644 "$TMPAPK"
if pm path "$COMP" >/dev/null 2>&1; then
  out=$(pm install -r --user 0 "$TMPAPK" 2>&1)
else
  out=$(pm install -r -g --user 0 "$TMPAPK" 2>&1)
fi
rm -f "$TMPAPK"
case "$out" in
  *Success*) ui_print "- companion app installed ($COMP)" ;;
  *) ui_print "! companion app not installed, there will be no notifications:"
     ui_print "!   $out"
     case "$out" in *UPDATE_INCOMPATIBLE*)
       ui_print "!   signed with another key: uninstall $COMP and flash again" ;;
     esac ;;
esac

ui_print "- netd overlay: $(ls -la "$MODPATH/system/bin/netd" >/dev/null 2>&1 && echo patched || echo absent)"
ui_print "- GhostLock late-load runs autostart.sh when AUTO_START=1"
ui_print "- WebUI: KernelSU Manager -> modules -> NetGate Firewall"
