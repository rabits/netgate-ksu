# NetGate (netgate-ksu) — default-deny personal firewall for Honor Magic V5

KernelSU/APatch module for MagicOS 10.0.0.165 (MBH-N49, SM8750). Boots into
airplane mode, keeps runtime `/data` writes off the real settings/prop files,
and enforces a per-app + per-destination firewall with **eBPF as the
authoritative layer** plus an iptables (`DD` chain) fail-closed net. Loaded by
BakaSU after GhostLock late-load (`autostart.sh`), or manually via Module
Action → Start.

The same module also runs under **Magisk** on phones whose root comes with
the boot; there the firewall simply starts before anything can talk (see
[Other phones: Samsung Galaxy S22 with Magisk](#other-phones-samsung-galaxy-s22-with-magisk)).

| Status | Apps | Monitor → Live |
|---|---|---|
| ![WebUI Status](docs/screenshot_02.jpg) | ![WebUI Apps](docs/screenshot_01.jpg) | ![WebUI Monitor, live events](docs/screenshot_03.jpg) |
| **Monitor → Map** | **Map, one app in focus** | **Settings** |
| ![WebUI network map](docs/screenshot_04.jpg) | ![WebUI network map focused on one app](docs/screenshot_05.jpg) | ![WebUI Settings](docs/screenshot_06.jpg) |

All screenshots are of the real phone (v3.0.0, idle, default deny). Apps
comes from the SU app's WebView (app icons and names come from its API); the
others from the daemon's loopback HTTP page in a browser.

## Data-flow guarantee

```
app connect/sendto/recvfrom/egress
  ├─ cgroup/connect4|6, sendmsg4|6   hook: policy, DNS→127.0.0.1:53 redirect,
  │                                  EPERM feedback, monitor events;
  │                                  ::ffff:a.b.c.d judged by IPv4
  │                                  rules (java.net sockets)         [BPF #1]
  ├─ cgroup/recvmsg4|6               gate replies carry the server the app
  │                                  asked as source (dnsnat)         [BPF #1]
  ├─ cgroup/egress                   per-packet decision by SOCKET uid,
  │                                  mark 0x4Exxxxxx on allow, DNS
  │                                  src-port→uid+netId attribution, events
  │                                  for mid-stream drops; bytes sent/
  │                                  dropped per flow while the map
  │                                  records                          [BPF #2]
  └─ cgroup/ingress                  bytes received per flow while the
                                     map records (counts only, never
                                     drops)                           [BPF #2]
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
  └─ watchdog: re-attach hooks (2 s), rebuild DD (15 s), PANIC→airplane-on
     after 3 failed repairs in a row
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

Opened addresses outlive a restart of the daemon (`learned.tsv`, with the
end of life they had): netd and the apps keep their DNS answers and would not
ask the gate again.

**Rules belong to packages, not to uids.** Android gives the uid of a removed
app to the next one it installs. netgated notices a changed `packages.list`
within a second; rules follow their package to its uid and wait while it is
not installed. A rule made for a bare uid ("uid:10267") is stored under the
package that has it. The last owner of every app uid is kept in `owners.tsv`:
when a uid turns up with another app, also after a time the daemon was off,
what was kept for the uid itself (rules without a package, history, open
questions) is dropped, and the log says so (`owners: uid ...`). A policy
exported by a version before that (`"version": 2`) may carry `uid:N` rules;
an import leaves those out and says how many.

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

## Notifications (companion app)

The module installs a small app, `io.stateoftheart.netgate` (`companion/`),
that only draws notifications. It has no internet permission and decides
nothing; `src/comp.c` in the daemon does.

* **Status card** — permanent and silent: state, active rules, allowed and
  blocked connections, bytes through Wi-Fi and mobile data since the daemon
  started. Refreshed every 2 min while the phone is in use, every 10 min
  otherwise. Each update expires by itself, so a daemon that died takes the
  card with it. A tap opens the WebUI.
* **Questions** — when the app **on screen** is refused an address no rule
  covers: *Details*, *Reject*, *Allow*.
  * Allow / Reject make exact rules (`=host`, or the address if no name is
    known) for the listed addresses and this app only. Addresses the app
    asked for after the notification was drawn are asked about separately.
  * More addresses than a notification can show: only *Details*. It opens
    the app's page in the WebUI, where **Waiting for your decision** lists
    them all; the choice there is confirmed once more.
  * No answer: they stay blocked and no rule is made. The notification
    leaves after 10 min, the address is forgotten after 30.
  * An app fails at once when it is refused; after *Allow* it may need to
    retry. In **ask** mode the lookup waits for the answer instead
    (`prompt_timeout_ms`), and an answer given later still makes the rule.
  * Not asked about: apps in the background, system uids, apps set to
    "Allow listed" by hand, "Block all", monitor mode.

Settings: `notify` = `all` (default) | `ask` (only apps in ask mode) | `off`;
`status_card` = `true` | `false`.

How they talk: netgated calls the app's content provider (`content call`,
guarded by a signature permission that only root passes). MagicOS refuses to
start an app for a broadcast, even one from root, but allows a provider call,
so no "App launch" setting is needed. The app answers with an empty file in
its private `files/answers`, watched with inotify. The app on screen is read
from the `top-app` cpuset and `oom_score_adj`. The WebUI is opened by
`scripts/open_webui.sh`, which knows BakaSU's activity; edit it for another
manager.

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
* **Record traffic** (bottom of the page; policy `viz_capture`):
  * `auto` (default) — records only while the map is open: opening it
    starts recording, and it stops one minute after the last look
    (`VIZ_LINGER_MS`). The status line under the timeline says since when.
  * `always` — records with nobody looking, so the history is there when
    you open the map.
  * `off` — never records; the map stays empty.

  Stretches that were not recorded are hatched on the timeline. Recording
  switches byte counting in the BPF programs on and off (`flags.acct`);
  the firewall decisions never read it, so protection is the same in every
  mode.
* **Keep history in memory** (policy `viz_retention_s`, default 10 min,
  max 60, 0 = off). History lives only in the daemon's memory and is gone
  after a restart; with nothing recorded and the history aged out the
  daemon frees it.

How it is measured: while recording, the BPF hooks count every non-loopback
packet per socket and remote endpoint in the `flows` LRU map (egress: sent /
dropped; ingress: received; connect/sendmsg: refused attempts). netgated
reads the map once a second with one `BPF_MAP_LOOKUP_BATCH` call (an entry
walk on kernels without batch ops), deletes idle entries in one batch, and
keeps per-second deltas in bounded rings (16384 flows — when full, the flow
quiet the longest goes; 262144 records — the oldest seconds go first; 8192
lookups). The DNS gate reports every finished lookup with its route. `netgated ctl viz
'{"t0":-60000,"pkg":"org.fdroid.fdroid","series":true}'` returns the same
data as JSON (`t0`/`t1` wall-clock ms, a negative `t0` is relative to now).

## Performance

Measured on the phone (Honor Magic V5, SM8750, 8 cores, kernel 6.6) with
`tests/device/ngbench.c` (static aarch64, developer tool: not in the
module) and a static iperf3 3.18. The test app was an unused uid with
temporary allow rules (expiring, removed afterwards); protection stayed on
the whole time. Phone on 2.4 GHz Wi-Fi, iperf3 server on a PC behind the
router. "v2.0.0" is the previous release, measured the same way the same day.

**Per packet** — `ngbench testrun`: the real egress/ingress code (built
with `skb_load_bytes`, because `BPF_PROG_TEST_RUN` on this kernel gives
cgroup programs no direct packet access) into private maps,
`BPF_PROG_TEST_RUN` 2M × 1514-byte TCP packets, best of 5, minus an empty
program. ns per packet:

| Packet of an app that is … | v2.0.0 | v3.0.0, map closed | v3.0.0, map recording |
|---|---|---|---|
| allowed by a learned DNS answer (exact row) | 156 | **97** | 136 |
| in allow mode (every lookup misses first) | 179 | **115** | 157 |
| denied (packet dropped) | 193 | **150** | — |
| system uid without a rule | 151 | **111** | — |
| allow mode + 1000 subnet rules | 282 | **212** | — |
| allow mode + 30000 rows + 4000 subnets | 291 | **220** | — |
| ingress (any received packet) | 100 | **2** | 102 |

Exact rows are hash lookups: 0, 1000 or 30000 of them cost the same. Subnet
rules use an LPM trie: with a thousand subnet rules in the policy a packet
costs ~0.1 µs more.

**Real traffic** — `ngbench progstats`: kernel run statistics of every
program on netgate's hooks, switched on only for the measurement
(`BPF_ENABLE_STATS`). "BPF" is all of netgate's programs together, in % of
one core:

| Test | v2.0.0 | v3.0.0, map closed | v3.0.0, map recording |
|---|---|---|---|
| idle, 20 s | 0.62 ms BPF | 0.68 ms BPF | — |
| Wi-Fi upload, iperf3 10 s | 29.1 Mbit/s, BPF 0.16 % | 26.0 Mbit/s, BPF 0.09 % | 26.3 Mbit/s, BPF 0.18 % |
| Wi-Fi download | 38.0 Mbit/s, BPF 0.23 % | 42.0 Mbit/s, BPF 0.13 % | 39.7 Mbit/s, BPF 0.26 % |
| TCP to the phone's own IP | 34.4 Gbit/s, BPF 4.8 % | 35.2 Gbit/s, BPF 2.6 % | 34.4 Gbit/s, BPF 4.5 % |
| UDP 64-byte datagrams, own IP | ~90k pkt/s, BPF 3.9 % | 96.6k pkt/s, BPF 2.1 % | 92.6k pkt/s, BPF 3.6 % |
| TCP connect + close loop | 14951/s, p50 28 µs, p99 97 µs | 16040/s, p50 26 µs, p99 96 µs | 15226/s, p50 27 µs, p99 109 µs |
| DNS through the gate, 1 in flight | 19268/s, p50 41 µs | 24763/s, p50 34 µs | 19183/s, p50 40 µs |
| DNS through the gate, 16 in flight | 37725/s, p50 341 µs | 44290/s, p50 298 µs | 42615/s, p50 302 µs |

Wi-Fi throughput differences between runs are radio noise; netgate's
share of it is a fraction of a percent of one core. The loopback TCP and
UDP runs are the worst case: about 100k packets per second through both
hooks (loopback TCP sends 64 KB segments, hence the Gbit/s).

**The daemon** (netgated CPU from `/proc/<pid>/stat`; v2.0.0 always
counted and read the flows map):

| | v2.0.0 | v3.0.0, map closed | v3.0.0, map recording |
|---|---|---|---|
| during 8 s of 15k connections/s | 4200 ms | 20 ms | **70 ms** |
| idle, after such a burst | 690 ms / 10 s | 40 ms / 10 s | 150 ms / 10 s |
| per DNS query | ~13 µs | ~10 µs | ~11 µs |
| reading a full flows map (8192 entries) | 8.3 ms | — | 0.87 ms |

The bottleneck in v2.0.0 was the network map: it read the kernel's flows map
with two syscalls per entry, every second, and evicted flows by scanning the
whole table: during a connection burst that took half a core. v3.0.0
reads it in one batch call, keeps its flows on a recency list (O(1)
eviction), and by default counts nothing while the map is closed.

**DNS rules** — how long the gate takes to check one lookup against the
policy, by apps with host rules × rules each (build host, x86-64; the
daemon now caches each app's uid instead of looking it up per app):

| Apps × hosts | 1 × 3 | 10 × 10 | 50 × 20 | 100 × 50 | 300 × 30 | 300 × 100 |
|---|---|---|---|---|---|---|
| v2.0.0, µs | 0.08 | 0.58 | 6.4 | 27 | 219 | 226 |
| v3.0.0, µs | 0.09 | 0.19 | 0.53 | 1.1 | 2.1 | 2.7 |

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
| `system/bin/netd` | netd overlay, made **on the phone** from its own netd by `netgated netd-patch` (`src/netdpatch.c`) at install and at every boot: same-length neutralization of the templates that link netd's chains above the DD anchor, for the netd builds it has a profile for (Honor). Any other netd gets none. See [The netd overlay](#the-netd-overlay) |
| `post-fs-data.sh` | every boot, before the modules are mounted: makes the netd overlay again from this boot's netd (an OTA's netd never runs under an overlay made from the old one) |
| `META-INF/com/google/android/` | the standard Magisk module installer (KernelSU ignores it) |
| `config/policy.json` | policy store (mode, per-app rules, host/IP rules, upstreams, `upstream_network`) |
| `/data/adb/netgate_ksu/` | what the daemon keeps: `policy.json`, `history.tsv`, `learned.tsv` (opened addresses), `owners.tsv` (which package has which uid), logs |
| `config/module.conf` | pipeline toggles (BOOT_MODE / AUTO_MOUNT / AUTO_FIREWALL / AUTO_UNLOCK …) |
| `webroot/` | KernelSU WebUI (status, apps, rules, live monitor + network map `viz.js`, prompts, stats) |
| `scripts/apply_netgate.sh` | start daemon (systemctl-ish helper) |
| `companion/netgate-companion.apk` | companion app (status card, access questions); sources in `companion/`, installed by `customize.sh` |
| `scripts/open_webui.sh` | opens this module's WebUI in the root manager (Details) |
| `action.sh` / `service.sh` / `autostart.sh` | lifecycle |

## Build & install

```sh
./build.sh                # clang → BPF objects + netgated + zip
# KernelSU/SukiSU: flash the zip, reboot, let GhostLock+BakaSU run
# autostart.sh, then open the module's WebUI.
# Magisk: install the zip from the Magisk app, reboot.
```

`build.sh` needs NDK r27+ at `/opt/android/sdk/ndk/...`. No ROM is needed:
the netd overlay is made on the phone.

The companion app is built by `companion/build.sh` (SDK platform 36 and
build-tools, JDK) and signed with the release keystore: it asks for the
password on the terminal and passes it on through pipes only.
`KEYSTORE`/`KEY_ALIAS` select another key. `build.sh` runs it only when the
sources in `companion/` are newer than `companion/out/netgate-companion.apk`.
An update must be signed with the same key, or Android refuses it.

**Where the gate forwards lookups.** Settings → "Use the network's DNS
servers" (`upstream_network`, on in the shipped policy) sends them to the
servers of the network the phone is on: what its DHCP (or IPv6 RA) handed
out, exactly where the phone would ask without netgate. netgated finds the
default network with a route probe (UDP connect to 8.8.8.8:0, nothing is
sent; the gate's own sockets route the same way) and reads that network's
servers from `dumpsys dnsresolver`, in a child so the gate never waits. It
looks again when the network or its address changes, every 3 s while a new
network has no servers yet, and every 5 min. The `upstream_dns` list is
used when the box is off and as the fallback for a network without servers
of its own. Status → `dns.source`, `dns.active`, `dns.net_iface` show what
is in use.

**Every lookup is answered by its own network.** netd resolves per network
(Wi-Fi, mobile data, IMS each have a netId, their own servers and their own
cache) and marks each resolver socket with the netId. The egress hook stores
that mark next to the uid (`dns_port`), and the gate forwards the lookup to
the servers `dumpsys dnsresolver` lists for that netId, through upstream
sockets marked the way netd marks its own (`0xf0000 | netId`), so they leave
by that network whatever the default route says. Answers are cached per
network. The default network above only serves lookups that name none
(unmarked sockets), networks without servers of their own, and networks
whose servers the gate's sockets have no route to (a VPN's). Status →
`dns.nets` lists the networks and their servers.

The route probe alone is not enough (it was all the gate had at first, and
that was a bug): it is a poll, so for up to 2 s after Wi-Fi came back the
gate still took mobile data for the network in use (it was also seen to name
a mobile network for a few seconds while lookups were still made on Wi-Fi).
A lookup made on Wi-Fi in that time got the carrier's answer, also from the
gate's cache: "no such name" for a name of the home network (`ha.lan`). netd
kept it in Wi-Fi's cache for as long as the carrier's SOA said, and no app
asked the gate again until then; the address was not opened either, since
host rules open what a lookup answers. Only a new Wi-Fi netId (Wi-Fi off and
on with mobile data off) cleared it.

While the servers of a new network are being looked up (well under a second
as a rule), lookups are held, 4 s at most (`dns.held` counts them). The
fallback must not answer them: apps ask the moment a network is up, a public
server says "no such name" for a name of the local network (`ha.lan`), and
netd keeps that answer until the network is left. A "no such name" from the
fallback in that time is passed on as a server failure, which nobody caches.

Changing `upstream_dns` (Settings, `rules.import`, `reload`, factory reset)
reopens only the upstream sockets — the gate keeps listening, lookups in
flight are re-sent to the new servers and the answer cache is dropped.

`netgated detach` (also run by `uninstall.sh`) stops the daemon (its watchdog
would put everything back), then removes the DD chains, every
cgroup program named `netgate` (found through the kernel, so it also cleans
sets left by a crashed daemon) and the pins under `/sys/fs/bpf/netgate`.
On start the daemon detaches stale sets the same way after attaching its own.

## Tests

| Suite | Runs on | Command |
|---|---|---|
| unit | build host | `tests/unit/run.sh` — BPF policy logic on emulated maps (incl. LPM), DNS gate with a fake upstream, policy plane, companion app protocol (who is asked, what an answer covers), uids that change hands and what outlives a restart, API replies (validated as JSON), ASan+UBSan |
| WebUI | build host | `python3 tests/ui/preview.py check` — real `app.js` against a seeded backend (`tests/ui/uiserve.c`) in headless Chromium; screenshots in `tests/ui/out`. `serve` instead of `check` for a browsable preview |
| device | phone + ESP32 probe | `python3 tests/device/run_tests.py [--stage manual\|installed]` |
| performance | phone | `tests/device/ngbench.c` (build it with the NDK like `netgated`; usage at the top of the file) — see [Performance](#performance) |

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
* `--stage installed`: checks the boot pipeline (daemon up, the netd
  overlay running where one was made, none where netd is not one it knows,
  bind-pins on a late boot), exports the policy, imports a test policy (monitor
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
   covers that window either way: a starting netd replaces the cgroup hooks
   (one program per hook, both sides attach with flags 0), they are back
   within 2 s and DD keeps filtering meanwhile; DD itself is repaired within
   15 s. `sepolicy.rule` lets netd reload the filter table while DD holds our
   `-m bpf` programs — without it netd exits at start and zygote loops.

Note: in enforce mode connectivity *from root itself* is also governed
(ping to the LAN gateway fails until an allow rule exists — that is the
feature working, not a broken association).

## Boot flow (boot-time root: Magisk)

`BOOT_MODE` in `config/module.conf` picks the flow: `late` (above), `early`,
or `auto` (early on Magisk, late otherwise).

1. `post-fs-data.sh` makes the netd overlay again from this boot's netd,
   before Magisk mounts the modules (see [The netd overlay](#the-netd-overlay)).
2. Magisk applies `sepolicy.rule` (written by `customize.sh` for the
   `magisk` domain: the daemon and its BPF programs live there).
3. `service.sh` runs at late_start service, while zygote is starting, and
   starts `netgated` at once: no wait for `boot_completed`, no settings
   shadow, no radio forcing (`--boot early`: the daemon tracks the radios but
   never restores them at boot; the WebUI buttons and PANIC still act). Apps
   and the radios come up after the firewall, so there is nothing to boot
   offline for, and `system.prop` is not installed (`persist.radio.airplane_mode_on`
   is kept by MagicOS, by nothing on other ROMs, and would read as airplane
   mode forever).
4. Before the daemon starts, `apply_netgate.sh` checks the live policy for
   `allow netd magisk bpf prog_run` and adds it with `magiskpolicy --live`
   if it is missing (a start right after the install, a phone where Magisk
   found no place for module rules). Without it the start is refused: netd
   would crash on its next `iptables-restore` and take zygote with it.
5. netd starts after the daemon and replaces its egress/ingress programs
   (flags 0, as on Honor): the watchdog puts them back within 2 s, the
   connect/sendmsg hooks (slots netd does not use) and DD filter meanwhile.
6. After `boot_completed` the captive-portal settings are set as in the late
   flow (validation probes go to the URL the "portal" rule allows).

## The netd overlay

A netd that links its chains into filter `OUTPUT` with inserts
(`-I OUTPUT …`) gets them above the DD anchor again on every
`iptablesRestore`. The overlay replaces exactly those templates with
same-length ones that netd's own checked error path refuses, nothing else.

`netgated netd-patch <netd> <overlay>` (`src/netdpatch.c`) knows the netd
builds that need it by profile: every template of a profile must occur
exactly once (Honor MagicOS: `-I OUTPUT -j %s`, `-I OUTPUT -j honor_firewall`,
`%s OUTPUT -j %s`). It writes the overlay atomically, checks that it differs
from stock in exactly those bytes, and leaves an identical file untouched.
An input that already is the overlay (a module update reads
`/system/bin/netd` with the old overlay mounted) is recognized and the
stock bytes are recovered exactly. Exit 0 = overlay made, 1 = this netd is
not one it knows (no overlay), 2 = error (no overlay);
`netgated netd-patch --check <file>` only names what the file is.

`customize.sh` runs it at install and prints the outcome in the manager's
install log; `post-fs-data.sh` runs it again at every boot. Both label the
file `netd_exec` and check the label (init starts netd only from such a
file), remove the overlay on any failure, and record the outcome in
`/data/adb/netgate_ksu/netd_overlay`. `status` reports it with what the
*running* netd is (`/proc/<netd pid>/exe`): `netd.running` = `overlay` /
`stock` / `unknown`, `netd.install` = the record. The WebUI shows it under
Status: green = the overlay runs, yellow = made but netd not restarted yet
(late-load: `ksud soft-reboot`), red = failed, grey = none for this netd.

A netd that only appends its chains (AOSP `-A %s -j %s`, Samsung) needs no
overlay: they stay below DD, and the watchdog keeps DD first in any case.

## Other phones: Samsung Galaxy S22 with Magisk

Checked on an SM-S901B (Exynos 2200, One UI 4 / Android 12, kernel
5.10.66 GKI, Magisk 28.1), 2026-12-27:

* **Kernel 5.10.** It has no atomic fetch-add for BPF (5.12+): the event
  queue is one ring per CPU (`eq_wpos` per-CPU, events carry their ring
  position `seq`; the daemon takes a slot only when `seq` matches and sorts
  each batch by time). The 5.10 verifier also refuses map values with
  uninitialized padding (`ng_port_owner` is zeroed). `netgated verify`
  passes all 10 programs on 5.10 and on Honor's 6.6.
* netd holds ingress/egress/sock_create with flags 0 as on Honor; the
  connect/sendmsg/recvmsg slots are free. SELinux lets netd run only
  bpfloader's programs, hence the `magisk` sepolicy rule.
* netd has none of the Honor templates (1 of 3): no overlay. Samsung inserts
  only its (empty) Knox VPN chains at the top of `OUTPUT`; the watchdog keeps
  DD first.
* **VoLTE / VoWiFi run in Android**, not in the modem: `com.sec.imsservice`
  as uid 1000 (system), over the IMS PDN and the `epdg*` interfaces. With
  the "system" bucket on deny, IMS registration is refused and calls over
  LTE/Wi-Fi may fail: give the system bucket rules for the P-CSCF addresses
  (`dumpsys connectivity` shows them per network) and the ePDG servers.
  `FORCE_IMS_DISABLE` (`persist.vendor.ims.disable`) is Qualcomm-only.
* A VPN firewall (NetGuard) on the same phone re-sends every app's traffic
  from its own uid: turn it off, or give it Allow mode.
* Magisk has no WebUI: use a WebUI app for modules (KsuWebUI) or a browser at
  `http://127.0.0.1:50240/?t=<api.token>`; `scripts/open_webui.sh` tries
  `WEBUI_ACTIVITY` (module.conf), BakaSU, KsuWebUI, then the browser. Without
  the KernelSU package API there are no app icons/labels in Apps.
* While netgate's egress/ingress programs are attached (both phones), netd's
  own (per-app traffic stats, Doze/standby/battery-saver network blocking)
  are not running.
