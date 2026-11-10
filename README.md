# NetGate (netgate-ksu) — default-deny personal firewall for Honor Magic V5

KernelSU/APatch module for MagicOS 9.0.1.160 (MBH-N49, SM8750). Boots into
airplane mode, keeps runtime `/data` writes off the real settings/prop files,
and enforces a per-app + per-destination firewall with **eBPF as the
authoritative layer** plus an iptables (`DD` chain) fail-closed net. Loaded by
BakaSU after GhostLock late-load (`autostart.sh`), or manually via Module
Action → Start.

## Data-flow guarantee

```
app connect/sendto/egress
  ├─ cgroup/connect4|6, sendmsg4|6   hook: policy, DNS→127.0.0.1:53 redirect,
  │                                  EPERM feedback, monitor events   [BPF #1]
  └─ cgroup/egress                   per-packet decision by SOCKET uid,
                                     mark 0x4Exxxxxx on allow, DNS
                                     src-port→uid attribution         [BPF #2]
netfilter OUTPUT
  ├─ DD anchor (jump, inserted before netd chains, re-inserted by watchdog)
  └─ DD chain: lo | established | mark | sys rules | DROP              [net]
netgated (this module's daemon)
  ├─ DNS gate on 127.0.0.1/:1:53 (udp+tcp): per-query policy, learning,
  │  upstream forwarding (exempt via socket cookie)
  ├─ API: unix socket /data/adb/netgate_ksu/api.sock (netgated ctl) — the
  │  production transport (ksu.exec in the SU app). HTTP fallback at
  │  127.0.0.1:50240/api/<method>?t=<token> for plain browsers: one forked
  │  child per connection forwards every call to the unix socket, so a
  │  stalled browser request can never touch the main loop (the Honor
  │  kernel's event_class_tcp probe busy-spins when a netfilter change and
  │  a TCP send share a process — children therefore proxy, never route).
  └─ watchdog: re-attach, rebuild DD, PANIC→airplane-on after 3 failures
```

Anything the BPF layers don't explicitly allow dies at `DD -j DROP` or the
egress return-0. Modem-side stacks (IMS/OMA-DM) never traverse the HLOS.

## Airplane persistence

`scripts/mount_netgate.sh` bind-mounts tmpfs over
`/data/property/persistent_properties` and the settings XMLs *before* the
framework starts writing, so the real `/data` keeps saying "airplane on" no
matter what happens during the session. A runtime crash/reboot therefore
lands back in airplane mode.

The on-disk guarantee works without any background propagation:
`mount_netgate.sh` sanitizes ONCE PER BOOT, before the binds go up —
`settings put airplane_mode_on=1 / wifi_on=0 / mobile_data=0 /
airplane_mode_toggleable_radios=location` (provider-native serialization;
the toggleable list is what made Honor relight WiFi *under* airplane mode
at boot) plus `resetprop -p persist.radio.airplane_mode_on=true`. From that
moment the REAL files keep the secured snapshot for the whole session:
framework writes land on the tmpfs shadow, and there is deliberately **no
15 s propagation loop** (removed as unreliable — see
firewalls/NETGATE_KSU_FINDINGS.md). When the module is disabled or
unmounted, the hand-off flush writes the session copy to the real files
exactly once, stripping the radio trio via the structural ABX sanitizer
(`netgated sanitize`) so the next boot stays guarded.

**Radio lifecycle (restore-once model):** at boot the daemon applies the saved session state
exactly once — bounded retries for up to 120 s, because ConnectivityService re-asserts airplane
mode early in boot. After that single restore the module never touches the radios again:
you are sovereign. Changes made in the Android UI are monitored, and after 60 s of quiet
(not caused by our own command) adopted into `desired.json` as the state to restore on the
next boot. Buttons in this WebUI act immediately and re-enter the bounded apply loop (and
auto-repair `airplane_mode_toggleable_radios`, without which ConnectivityService clamps WiFi
off within seconds when it rides airplane mode). The only override is PANIC: if the firewall
anchor dies, airplane is forced ON. With `AUTO_UNLOCK=0` the boot restore is skipped (hard
mode: boot completes airplane-ON); user actions are still adopted and persisted.

## Rule statistics

Verdict entries in `map_pol4/6` carry per-rule hit counters that the hooks
increment in-kernel; the daemon folds them into the userspace policy every
5 s (delta-tracking, adopting pre-restart totals). Host-rule hits are also
counted at the DNS gate the moment a covered name is resolved — that is the
rule's actual job, and later connects may legitimately attribute to learned
entries. The monitor's **ⓘ details** modal shows the raw packet sample for
gate-observed queries (`dnsq` events carry up to 76 bytes: hexdump + parsed
qname/class), or states plainly that a connect attempt has no payload.
DNS to the gate is allowed for everyone by default (`dns_open_default`,
Settings tab) — it leaks no data (connections still require rules) and keeps
name resolution working without per-app DNS rules; the gate's own upstream
servers are implicit-allow (uid-wildcard, proto-any map entries), so you
never have to hand-allow 8.8.8.8.

## Factory reset

WebUI → Settings → **Reset everything** (`ctl factory.reset`): replaces the
runtime policy with the shipped minimum (enforce, deny, 3 system hosts),
clears monitor/events/stats/learned-DNS/prompts, switches radios to
airplane-ON + WiFi/LTE-off and records that as the desired state. Bind pins and module flags are kept.
The device comes back boot-in-airplane, protected by default.

## Files

| Path | Purpose |
|---|---|
| `bin/netgated` | daemon (static, aarch64) — loader, gate, API, watchdog |
| `bpf/netgate.bpf.o` | enforcement: connect4/6 + sendmsg4/6 sock_addr hooks |
| `bpf/netgate_obs.bpf.o` | observability + per-packet authority: cgroup/egress |
| `system/bin/netd` | patched netd (same-length `%s`→`%%s` nullify of its iptables jump so the DD anchor survives `iptablesRestore`; built by `tools/patch_netd.py`, verified byte-identical size) |
| `config/policy.json` | policy store (mode, per-app rules, host/IP rules, upstreams) |
| `config/module.conf` | pipeline toggles (AUTO_MOUNT / AUTO_FIREWALL / AUTO_UNLOCK …) |
| `webroot/` | KernelSU WebUI (status, apps, rules, live monitor, prompts, stats) |
| `scripts/apply_netgate.sh` | start daemon (systemctl-ish helper) |
| `action.sh` / `service.sh` / `autostart.sh` | lifecycle |

## Build & install

```sh
./build.sh                # clang → BPF objects + netgated + patched netd + zip
# flash out/netgate-ksu.zip via KernelSU/SukiSU, reboot, let GhostLock+BakaSU
# run autostart.sh, then open the module's WebUI.
```

`build.sh` needs NDK r27+ at `/opt/android/sdk/ndk/...` and the unpacked ROM
(`ROM_NETD=...` env to override the source netd path).

## Device smoke checklist (adb, runtime root)

```sh
adb shell su -c '/data/adb/netgate_ksu/bin/netgated ctl status'
adb shell su -c 'iptables -S OUTPUT | head -2'        # first jump: -A OUTPUT -j DD
adb shell su -c 'ls /sys/fs/bpf/netgate'               # pinned maps + progs
adb shell su -c 'netstat -lnup | grep :53'             # 127.0.0.1:53 == netgated
```

## Known coverage limits (v1)

* Kernel-originated traffic without a socket (e.g. some IPv6 ND) is covered
  only by the `DD` sys-rules, not by eBPF.
* Modem firmware stacks (IMS/VoLTE SIP, OMA-DM, CBS/FOTA) bypass the HLOS
  network stack entirely.
* Honor's `honorshare_*` ACCEPT chains sit after the DD anchor; LAN-only by
  construction (REPORT §1) but re-verify with `scripts/status.sh` after OTAs.

## Boot flow (late-load root)

1. Device always boots in airplane mode: real `/data` settings are bind-pinned,
   so runtime radio changes never persist across reboot.
2. GhostLock + BakaSU late-load starts automatically after the UI comes up;
   the module autostart runs `service.sh`: waits for `sys.boot_completed` +
   settle, mounts bind-pins (validated against `/proc/mounts`, not just the
   marker), starts `netgated` (eBPF + DD mirror + DNS gate), then unlocks
   radios to the desired state (`/data/adb/netgate_ksu/desired.json`).
3. The unlock step runs inside the daemon (`ctl unlock`): it re-issues
   airplane-off + wifi/mobile-enable via radio_set every 6 s for up to 40 s
   because ConnectivityService re-asserts its boot state for a few seconds;
   the `boot-locked` marker freezes desired-tracking until unlock converges.
4. A bind-pin watchdog (20 s cycle) remounts if boot churn steals the pins
   (evidence appended to /data/adb/netgate_ksu/theft.log); desired is then
   enforced by the service pipeline, not by the remount itself.
5. Recommended after late-load: `ksud soft-reboot` — makes the patched netd
   (`system/bin/netd` magic-mount) the *running* binary and removes the
   window where a boot-time netd flush could reorder our chains. The watchdog
   covers that window either way (<=15 s repair, eBPF keeps enforcing).

Note: in enforce mode connectivity *from root itself* is also governed
(ping to the LAN gateway fails until an allow rule exists — that is the
feature working, not a broken association).
