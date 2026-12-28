#!/system/bin/sh
# Module installer for netgate-ksu (KernelSU and its forks, or Magisk).

ui_print "- NetGate Firewall $(grep '^version=' "$MODPATH/module.prop" | cut -d= -f2)"

for f in service.sh post-fs-data.sh autostart.sh action.sh uninstall.sh sepolicy.rule \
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

set_perm "$MODPATH/post-fs-data.sh" 0 0 0755

MODDIR=$MODPATH
. "$MODPATH/scripts/common.sh"
load_module_conf
ROOT=$(ng_root_kind)
BOOT=$(ng_boot_mode)
case "$ROOT" in
  ksu) ui_print "- root: KernelSU" ;;
  magisk) ui_print "- root: Magisk ${MAGISK_VER:-}" ;;
  *) abort "! neither KernelSU nor Magisk found" ;;
esac

# netd re-checks the DD chain's xt_bpf programs, which belong to the domain
# the daemon runs in: ksu or magisk (see ng_sepolicy_ensure)
cat >"$MODPATH/sepolicy.rule" <<EOR
# The DD chain matches packets with our pinned BPF programs (-m bpf). Every
# iptables-restore by netd replaces the whole filter table, and the kernel
# re-checks all its rules with netd's credentials. Without this netd gets EPERM,
# exits at start ("Failed to initialize BandwidthController") and takes zygote
# down with it: a framework restart (ksud soft-reboot) never finishes.
allow netd $ROOT bpf prog_run
EOR
ui_print "- sepolicy: netd may run the firewall's BPF programs ($ROOT domain)"

# An early boot starts the firewall before anything can talk: the phone
# does not boot in airplane mode, and persist.radio.airplane_mode_on (kept by
# MagicOS, by nothing on other ROMs) must not be pinned on.
if [ "$BOOT" = early ]; then
  rm -f "$MODPATH/system.prop"
  ui_print "- boot: early (the firewall starts with the system, radios stay as they are)"
else
  ui_print "- boot: late (airplane-first boot, settings shadow, radios restored after the firewall)"
fi

# netd overlay, made here from this phone's own netd: netgated knows the netd
# builds whose chain inserts would get above the firewall's anchor. Any other
# netd gets no overlay; post-fs-data.sh makes it again at every boot, so an
# OTA's netd never runs under an overlay made from the old one.
NETD_MSG=$(ng_netd_overlay install)
case $? in
  0) ui_print "- netd overlay: ${NETD_MSG#*: }" ;;
  1) ui_print "- netd overlay: none, this netd is not one the overlay knows"
     ui_print "  (${NETD_MSG#*: not recognized: })"
     ui_print "  the watchdog keeps the firewall's anchor first in OUTPUT" ;;
  *) ui_print "! netd overlay FAILED, installing without it:"
     ui_print "!   ${NETD_MSG#*: }"
     ui_print "!   the watchdog keeps the firewall's anchor first in OUTPUT" ;;
esac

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

if [ "$ROOT" = magisk ]; then
  ui_print "- starts at every boot; Magisk has no WebUI of its own: KsuWebUI or"
  ui_print "  any browser at http://127.0.0.1:50240/?t=<api.token> (Action: status)"
else
  ui_print "- GhostLock late-load runs autostart.sh when AUTO_START=1"
  ui_print "- WebUI: KernelSU Manager -> modules -> NetGate Firewall"
fi
