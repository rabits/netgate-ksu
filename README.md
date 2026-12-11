# NetGate (netgate-ksu) — default-deny personal firewall for Honor Magic V5

KernelSU/APatch module for MagicOS 10.0.0.165 (MBH-N49, SM8750). Boots into
airplane mode, keeps runtime `/data` writes off the real settings/prop files,
and enforces a per-app + per-destination firewall with **eBPF as the
authoritative layer** plus an iptables (`DD` chain) fail-closed net. Loaded by
BakaSU after GhostLock late-load (`autostart.sh`), or manually via Module
Action → Start.

![Screenshot WebUI Apps](docs/screenshot_01.jpg)
![Screenshot WebUI Status](docs/screenshot_02.jpg)
![Screenshot WebUI Monitor](docs/screenshot_03.jpg)

## Data-flow guarantee

```
app connect/sendto/recvfrom/egress
  ├─ cgroup/connect4|6, sendmsg4|6   hook: policy, DNS→127.0.0.1:53 redirect,
  │                                  EPERM feedback, monitor events   [BPF #1]
  ├─ cgroup/recvmsg4|6               gate replies carry the server the app
  │                                  asked as source (dnsnat)         [BPF #1]
  ├─ cgroup/egress                   per-packet decision by SOCKET uid,
  │                                  mark 0x4Exxxxxx on allow, DNS
  │                                  src-port→uid attribution, bytes
  │                                  sent/dropped per flow            [BPF #2]
  └─ cgroup/ingress                  bytes received per flow (counts
                                     only, never drops)               [BPF #2]
netfilter OUTPUT
  ├─ DD anchor (jump, inserted before netd chains, re-inserted by watchdog)
  └─ DD chain: lo | killed apps DROP | established | plumbing (dhcp,
     ntp, root DNS) | ip deny rows | -m bpf (pinned ng_xt4/6: the same
     policy maps as the hooks) ACCEPT | DROP                          [net]
     (no xt_bpf: per-rule ACCEPT rows + allowed apps by owner instead)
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

## Policy model

Every app has a **mode** and a list of **destinations** (rules):

| Mode | Meaning |
|---|---|
| default (listed only) | only its rules open anything; the global default (deny) applies elsewhere |
| allow | everything except explicit blocks |
| ask | names are held at the DNS gate and prompted |
| kill | no network at all — rules ignored, established flows cut |

A destination is a host (`=api.example.com` exact, `example.com` = the name
and its subdomains), an address (`203.0.113.5`) or a subnet
(`203.0.113.0/24`, `2001:db8::/48`), optionally with proto/port and a
lifetime. Shared-uid packages are one app to the kernel (the UI warns).
"system" is the bucket for every uid below 10000: listed-only by default,
it takes host rules and allow/deny modes (address rules need a concrete uid).

Decision order, identical in every hook and in the xt_bpf match
(`ng_policy()` in `bpf/netgate_common.h`):

```
kill mode -> deny
pol[uid, ip]      exact address rows of the app (ip rules + learned answers)
cidr[uid, ip]     the app's subnets, longest prefix wins (LPM trie)
pol[ANY, ip]      uid-wildcard rows (ip rules without an app, gate upstreams:53)
cidr[ANY, ip]     uid-wildcard subnets
app mode          allow / deny
global default    apps: policy default; uid < 10000: "system" bucket mode
```

**Host rules work through the DNS gate.** Every lookup is redirected to the
gate; when an allow rule picks the queried name *for that app*, the answer's
addresses become exact `pol[uid, ip]` rows tagged with the rule id
(lifetime = max(TTL, `learn_floor_s`, default 1 h), renewed by every
lookup). Nothing else is opened: an answered lookup with no rule
(`dns_open_default`) opens no address. Adding or re-enabling a host rule
**applies it retroactively** to names the app already resolved (gate cache +
history), so apps that cache DNS work at once; the reply says how many
addresses it opened. Disabling or deleting the rule revokes its rows, and
the egress program cuts flows that were open. A more specific rule keeps its
names (`=ads.example.com deny` stays closed under `example.com allow`).

Policy edits rewrite the maps in place (`pol_apply_bpf()`): changed keys are
overwritten one element at a time and only stale keys are deleted, so an
edit never leaves an instant in which allowed apps lose their rows.

## WebUI: allowing an app to reach a server

1. **Apps** tab → search the app (labels and icons come from the manager) →
   open it. The list shows apps seen on the network, apps with rules, or all
   packages; "System services" aggregates every uid below 10000.
2. **Destinations** lists every name and address the app contacted or
   resolved (persistent history: first/last seen, allowed/blocked counts,
   last address, the rule that covers it).
3. Press **Allow** on a row: exactly this host, the whole domain (and
   subdomains), the host and its subdomains, or 1 hour; for a bare address:
   this address, its network (/24 or /64), or 1 hour. **Block** adds an
   exact deny.
4. Or switch the app's **mode** (listed only / allow everything / ask /
   no network).
5. **Open addresses** shows what the app's rules opened right now;
   **Recent activity** the live events of this app. Monitor prompts and the
   event details link to the same page.

## WebUI: the network map (Monitor → Map)

A picture of what the phone's network is doing: apps on the left, netgate in
the middle (**DNS gate** for lookups, **Firewall** for connections), and on
the right the DNS servers, the gate's cache, the places apps talk to and a
**Blocked** sink. Line thickness grows with bytes (traffic: blue part sent,
orange part received) or with counts (lookups, blocked attempts); in live
mode dots run along the lines in the direction the data goes.

* **Pause** freezes the picture; the **timeline strip** (upload above the
  line, download below, blocked attempts as red marks) moves the window back
  in time — drag or tap it; **Live** returns to now. The window is 10 s,
  1 min, 5 min or the whole history.
* **Tap** an app, a destination, the DNS gate, a DNS server, the cache, the
  firewall or Blocked: the map and the timeline show only its traffic, and
  the tables below list its connections (bytes each way, verdict), its
  lookups (verdict, answered by cache / which server / refused, latency,
  addresses) and what was blocked and by which part. Tap a row for the
  details of one connection or lookup.
* **Keep history in memory** (bottom of the page; policy `viz_retention_s`,
  default 10 min, max 60, 0 = off). History lives only in the daemon's
  memory and is gone after a restart.

How it is measured: the BPF hooks count every non-loopback packet per socket
and remote endpoint in the `flows` LRU map (egress: sent / dropped; ingress:
received; connect/sendmsg: refused attempts). netgated reads the map once a
second (`viz.c`) and keeps per-second deltas in bounded rings (16384 flows,
262144 records, 8192 lookups; when full, the oldest seconds go first). The
DNS gate reports every finished lookup with its route. `netgated ctl viz
'{"t0":-60000,"pkg":"org.fdroid.fdroid","series":true}'` returns the same
data as JSON (`t0`/`t1` wall-clock ms, a negative `t0` is relative to now).

## Airplane persistence

Root arrives only after the UI is up, so until the module runs nothing guards
the radios except what the REAL files on `/data` say. A cold boot must read:

| file | values |
|---|---|
| `/data/system/users/0/settings_global.xml` | `airplane_mode_on=1`, `wifi_on=0`, `mobile_data=0` (and `mobile_data<subId>`), no `wifi`/`cell` in `airplane_mode_toggleable_radios` (Honor relights WiFi *under* airplane mode from that list) |
| `/data/property/persistent_properties` | `persist.radio.airplane_mode_on=true` |

Every other setting changed during a session must survive any reboot, a
kernel panic included. `scripts/mount_netgate.sh` sets up two kinds of
shadow, and `netgated` (`src/persist.c`) carries each session write to disk
behind them as it happens:

| target | shadow | how session writes reach the disk |
|---|---|---|
| `settings_{global,secure,system}.xml` | tmpfs copy bind-mounted over the file | The provider's tmp + rename fails with `EBUSY` on a mount point and its flush stays in `<name>.new`. On every flush (inotify) netgated validates the complete ABX document and writes `<name>.bak` atomically (tmp, fsync, rename, directory fsync), with the radio keys pinned for global. `AtomicFile.openRead()` renames `.bak` over the base before reading at the next boot and deletes the stale `.new` (checked in this ROM's framework.jar), so whatever reboot comes next starts from the latest session with the radios off. The tmpfs copy gets the unpinned content, so a framework restart without a reboot sees the session as it was. |
| `/data/property` (directory) | pre-filled tmpfs bound over the directory | init persists `persist.*` there normally (tmp + rename works inside the tmpfs). netgated copies each write, with `persist.radio.airplane_mode_on=true`, atomically into the real directory through a **private** alias bind at `/dev/netgate/real_property`. The alias is made private before the cover goes up, or the cover would propagate into it. |
| `settings_global.xml.fallback` | — | The provider's daily copy of the (shadowed) base, read only if the base fails to parse: re-pinned whenever it is rewritten. |

A flush caught mid-write (no `END_DOCUMENT`, unbalanced tags) is never
propagated: the previous good `.bak` stays until the write completes. A rescan
every 30 s backs up inotify, the daemon writes everything pending when it
stops, and `netgated persist-sync` does the same once from the shell. The
`persist` object in `ctl status` (and "session saved" in the WebUI) shows the
last write and any error per target.

The pins of the base files are written **into the real files directly**:

1. settings_global: open the real file on fd 3, `cp -a` it to tmpfs (label
   copied from the real file), bind the copy over the path; if the provider
   renamed a fresh flush over the path between the open and the bind, fd 3 now
   has no links (`stat -L -c %h`): unbind and retry. Then `netgated sanitize
   /proc/$$/fd/3` rewrites the radio values in place (Android Binary XML token
   walker with the intern table; every other byte is copied), verified with the
   platform's own `abx2xml` and `netgated sanitize --check`;
2. persistent_properties: `netgated proppin` through the alias (protobuf
   record set or appended, every other record copied byte for byte; written
   with tmp + rename beside it), verified with `proppin --check`. If the
   private alias cannot be made (no `--make-private` in toybox, none in
   busybox), the script falls back to a file bind on `persistent_properties`:
   the cold boot stays guarded but session property changes are not saved.

The verdict is stored in `state/boot_pin`, logged as `boot pin: ...`, shown by
`status.sh` and as `mounts.boot_pin` / "next boot offline" in the WebUI.

The first pass of each boot also cuts the live radios through the provider
(`settings put` / `svc`, always with `/dev/null` stdio: `settings` is `cmd`,
which hands its fds to system_server, and a log-file fd fails the binder
transaction). Older versions relied on that `settings put` reaching the disk
before the bind. The provider flushes lazily (~200 ms after the first change),
the bind won that race, and on 2026-12-08 the next boot came up with WiFi on.

Stopping, disabling or uninstalling the module runs the hand-off: one last
`persist-sync`, the binds go, and each `.bak` is renamed over its base (what
AtomicFile would do at the next boot); the pins are checked once more.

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

The hooks count decisions per rule id in `map_rhits` (separate from the
policy rows, so rebuilds never lose them); the daemon folds them into the
userspace policy every 5 s (delta-tracking, adopting pre-restart totals). Host-rule hits are also
counted at the DNS gate the moment a covered name is resolved — that is the
rule's actual job, and later connects may legitimately attribute to learned
entries. The monitor's **ⓘ details** modal shows the raw packet sample for
gate-observed queries (`dnsq` events carry up to 76 bytes: hexdump + parsed
qname/class), or states plainly that a connect attempt has no payload.
**Replies look like they came from the server the app asked.** The hooks
record, per socket, where a redirected query was going (`dnsnat`, keyed by
socket cookie); the recvmsg hooks put that address back on the gate's
reply. Android's DnsResolver connects its socket to the network's DNS
server and discards any reply from another address (`res_ourserver_p`):
without this every system lookup timed out after 5 s × 2 retries, while the
gate itself answered. `ngprobe dnsc` checks it the way the resolver does.

The resolver also `connect()`s UDP sockets to 8.8.8.8:0 and [2000::]:0 to
learn whether IPv4/IPv6 is routable (AI_ADDRCONFIG); nothing is sent. The
hooks let UDP connects to port 0 through without an event, so no rule for
8.8.8.8 is needed; anything a socket later sends still meets the egress
check and the DD chain.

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
| `bpf/netgate.bpf.o` | enforcement: connect4/6 + sendmsg4/6 sock_addr hooks, recvmsg4/6 reverse translation of DNS replies |
| `bpf/netgate_obs.bpf.o` | observability + per-packet authority: cgroup/egress, byte counting: cgroup/ingress |
| `system/bin/netd` | patched netd (same-length `%s`→`%%s` nullify of its iptables jump so the DD anchor survives `iptablesRestore`; built by `tools/patch_netd.py`, verified byte-identical size) |
| `config/policy.json` | policy store (mode, per-app rules, host/IP rules, upstreams, `upstream_network`) |
| `config/module.conf` | pipeline toggles (AUTO_MOUNT / AUTO_FIREWALL / AUTO_UNLOCK …) |
| `webroot/` | KernelSU WebUI (status, apps, rules, live monitor + network map `viz.js`, prompts, stats) |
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

**Where the gate forwards lookups.** Settings → "Use the network's DNS
servers" (`upstream_network`, on in the shipped policy) sends them to the
servers of the network the phone is on: what its DHCP (or IPv6 RA) handed
out, exactly where the phone would ask without netgate. netgated finds the
default network with a route probe (UDP connect to 8.8.8.8:0, nothing is
sent; the gate's own sockets route the same way) and reads that network's
servers from `dumpsys dnsresolver`, in a child so the gate never waits. It
looks again when the network or its address changes, every 3 s while a new
network has no servers yet, and every 5 min. The `upstream_dns` list is
used when the box is off and as the fallback while the network has none
(airplane mode, still connecting). Status → `dns.source`, `dns.active`,
`dns.net_iface` show what is in use.

Changing `upstream_dns` (Settings, `rules.import`, `reload`, factory reset)
reopens only the upstream sockets — the gate keeps listening, lookups in
flight are re-sent to the new servers and the answer cache is dropped.

`netgated detach` (also run by `uninstall.sh`) removes the DD chains, every
cgroup program named `netgate` (found through the kernel, so it also cleans
sets left by a crashed daemon) and the pins under `/sys/fs/bpf/netgate`.
On start the daemon detaches stale sets the same way after attaching its own.

## Tests

| Suite | Runs on | Command |
|---|---|---|
| unit | build host | `tests/unit/run.sh` — BPF policy logic on emulated maps (incl. LPM), DNS gate with a fake upstream, policy plane, API replies (validated as JSON), ASan+UBSan |
| WebUI | build host | `python3 tests/ui/preview.py check` — real `app.js` against a seeded backend (`tests/ui/uiserve.c`) in headless Chromium; screenshots in `tests/ui/out`. `serve` instead of `check` for a browsable preview |
| device | phone + ESP32 probe | `python3 tests/device/run_tests.py [--stage manual\|installed]` |

The device suite drives the ESP32 from `firewalls/wifi-firewall-probe`
(`/dev/ttyUSB0`, console commands only — nothing is saved on the board): it
brings up a throwaway WPA2 AP whose DNS answers every name with
192.168.4.1 and whose TCP/UDP responders echo a marker, joins the phone to
it and probes from chosen uids with `tests/device/ngprobe` (static aarch64:
socket as root, then setuid to the app uid). Results map to layers: `EPERM
connect` = cgroup hook, `TIMEOUT` = DD/egress drop, `EPERM send` = a packet
of an open UDP flow dropped on egress, `OK` = reached the ESP32.

* `--stage manual` (module not installed): runs a private daemon from
  `/data/local/tmp/ngtest`, then crash/restart (fail-closed, stale-set
  detach) and full detach; removes everything afterwards.
* `--stage installed`: checks the boot pipeline (daemon up, patched netd
  running, bind-pins), exports the policy, imports a test policy (monitor
  for the baselines, then enforce), runs the same suite and restores the
  exported policy.

Android 15 owner-match (`BACKGROUND_MATCH`) drops traffic of background app
uids that are not on its allowlist before our rules matter, so the suite
picks test uids from `dumpsys connectivity trafficcontroller` instead of
assuming any app uid can reach the network.

## Device smoke checklist (adb, runtime root)

```sh
adb shell su -c '/data/adb/netgate_ksu/bin/netgated ctl status'
adb shell su -c 'iptables -S OUTPUT | head -2'        # first jump: -A OUTPUT -j DD
adb shell su -c 'ls /sys/fs/bpf/netgate'               # pinned maps + progs
adb shell su -c 'netstat -lnup | grep :53'             # 127.0.0.1:53 == netgated
```

## Known coverage limits (v1)

* A subnet row whose proto/port does not match ends its scope: the LPM trie
  returns one entry, so a /24 with port 443 does not fall back to a /16
  without port for the same app. Exact rows behave the same per address.

* Kernel-originated traffic without a socket (e.g. some IPv6 ND) is covered
  only by the `DD` sys-rules, not by eBPF.
* Modem firmware stacks (IMS/VoLTE SIP, OMA-DM, CBS/FOTA) bypass the HLOS
  network stack entirely.
* Honor's `honorshare_*` ACCEPT chains sit after the DD anchor; LAN-only by
  construction (REPORT §1) but re-verify with `scripts/status.sh` after OTAs.

## Boot flow (late-load root)

1. Device always boots in airplane mode: the real `/data` settings carry
   airplane on / WiFi off / data off (written and verified under the binds,
   and pinned again in every session write netgated carries to disk), so
   runtime radio changes never persist across reboot while every other
   setting does.
2. GhostLock + BakaSU late-load starts automatically after the UI comes up;
   the module autostart runs `service.sh`: waits for `sys.boot_completed` +
   settle, mounts bind-pins (validated against `/proc/mounts`, not just the
   marker), starts `netgated` (eBPF + DD mirror + DNS gate), then unlocks
   radios to the desired state (`/data/adb/netgate_ksu/desired.json`).
3. The unlock step runs inside the daemon (`ctl unlock`): it re-issues
   airplane-off + wifi/mobile-enable via radio_set every 6 s for up to 40 s
   because ConnectivityService re-asserts its boot state for a few seconds;
   desired-tracking only adopts changes after the restore has converged.
4. A bind-pin watchdog (20 s cycle) re-runs `mount_netgate.sh` in merge mode
   if boot churn steals a bind (evidence appended to
   /data/adb/netgate_ksu/theft.log): only the missing targets are bound and
   their real files re-pinned; the live radios are left alone. A missing
   `/data/property` alias counts as a lost bind.
5. Recommended after late-load: `ksud soft-reboot` — makes the patched netd
   (`system/bin/netd` magic-mount) the *running* binary and removes the
   window where a boot-time netd flush could reorder our chains. The watchdog
   covers that window either way (<=15 s repair, eBPF keeps enforcing).

Note: in enforce mode connectivity *from root itself* is also governed
(ping to the LAN gateway fails until an allow rule exists — that is the
feature working, not a broken association).
