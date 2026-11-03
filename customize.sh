#!/system/bin/sh
# KernelSU module installer for netgate-ksu.

ui_print "- NetGate Firewall v1.0.0"

for f in service.sh autostart.sh action.sh uninstall.sh \
  scripts/common.sh scripts/mount_netgate.sh scripts/unmount_netgate.sh \
  scripts/apply_netgate.sh scripts/restore_network.sh scripts/status.sh \
  bin/netgated bpf/netgate.bpf.o config/policy.json config/module.conf \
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
  restore_network.sh status.sh; do
  set_perm "$MODPATH/scripts/$f" 0 0 0755
done
set_perm "$MODPATH/bin/netgated" 0 0 0755
set_perm "$MODPATH/bpf/netgate.bpf.o" 0 0 0644

ui_print "- netd overlay: $(ls -la "$MODPATH/system/bin/netd" >/dev/null 2>&1 && echo patched || echo absent)"
ui_print "- GhostLock late-load runs autostart.sh when AUTO_START=1"
ui_print "- WebUI: KernelSU Manager -> modules -> NetGate Firewall"
