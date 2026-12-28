#!/usr/bin/env python3
"""NetGate end-to-end tests: the phone (adb + su) against the ESP32 probe AP.

The ESP32 (firewalls/wifi-firewall-probe, console on a serial port) runs a
throwaway WPA2 AP whose DNS answers every name with 192.168.4.1 and whose
TCP/UDP reply rules answer on test ports. The phone joins it; tests/device
ngprobe opens connections as chosen unused uids, and its one-line result
tells the enforcement layers apart:

  EPERM connect / sendto   cgroup connect/sendmsg hook refused
  EPERM send               a packet of an open flow was dropped on the way
                           out (netfilter DD or cgroup egress; the kernel
                           reports local drops of UDP to the sender)
  TIMEOUT                  TCP segments dropped after the socket
  OK ...                   reached the ESP32 (its reply text)

Stages:
  --stage manual     run netgated from /data/local/tmp/ngtest (module not
                     installed; everything is removed afterwards)
  --stage installed  use the installed module's daemon; the policy is
                     exported first and imported back at the end

Only ESP32 console commands are used: nothing is saved to its NVS.
"""
import argparse, json, os, random, re, shlex, string, subprocess, sys, threading, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
PROBE_LIBS = ROOT.parent.parent / "firewalls/wifi-firewall-probe/client/.pylibs"
NDK = os.environ.get("NDK", "/opt/android/sdk/ndk/27.2.12479018/toolchains/llvm/prebuilt/linux-x86_64")
DEV = "/data/local/tmp/ngtest"
ESP_IP = "192.168.4.1"
UA, UB, UC, UD = 19001, 19002, 19003, 19004      # replaced by pick_uids()
HTTP = r"GET / HTTP/1.0\r\n\r\n"


def log(*a):
    print(*a, flush=True)


# ---------------------------------------------------------------- ESP32
class Esp:
    START, END = "--- 8< ---", "--- >8 ---"

    def __init__(self, port):
        sys.path.insert(0, str(PROBE_LIBS))
        import serial
        self.s = serial.Serial()
        self.s.port, self.s.baudrate, self.s.timeout = port, 115200, 0.2
        self.s.dtr = self.s.rts = False          # try not to reset the board
        self.s.open()
        self.raw = bytearray()
        self.lock = threading.Lock()
        self.alive = True
        threading.Thread(target=self._reader, daemon=True).start()

    def _reader(self):
        while self.alive:
            try:
                b = self.s.read(4096)
            except Exception:
                return
            if b:
                with self.lock:
                    self.raw += b

    def mark(self):
        with self.lock:
            return len(self.raw)

    def text(self, start=0):
        with self.lock:
            return bytes(self.raw[start:]).decode("utf-8", "replace")

    def cmd(self, line, timeout=8.0, done=None):
        """Run one console command, return its output. The probe firmware
        sometimes zeroes a 32-byte chunk at the start of an output burst
        (eating the start banner), so completion is the END banner alone;
        the stream is let settle so no late bytes leak into the next one."""
        m = self.mark()
        data = line.encode() + b"\n"
        for i in range(0, len(data), 16):  # paced: the board's rx fifo overflows
            self.s.write(data[i:i + 16])  # while it is busy printing
            self.s.flush()
            time.sleep(0.01)
        end = time.time() + timeout
        while time.time() < end:
            t = self.text(m)
            j = t.find(self.END)
            if j < 0 and done and done in t:
                time.sleep(0.5)          # banner lost, completion text seen
                return t.replace("\x00", "").strip()
            if j >= 0:
                time.sleep(0.25)
                body = t[:j]
                i = body.rfind(self.START)
                body = body[i + len(self.START):] if i >= 0 else body
                return body.replace("\x00", "").strip()
            time.sleep(0.05)
        raise RuntimeError(f"esp32: no answer to {line!r}")

    def ready(self, timeout=20):
        end = time.time() + timeout
        while time.time() < end:
            try:
                self.cmd("ver", timeout=2)
                return
            except RuntimeError:
                pass
        raise RuntimeError("esp32: console not answering")

    def stream(self, start):
        """device stream text since mark, command output cut out"""
        t, out, pos = self.text(start), [], 0
        while True:
            i = t.find(self.START, pos)
            if i < 0:
                out.append(t[pos:])
                return "".join(out).replace("\x00", "")
            out.append(t[pos:i])
            j = t.find(self.END, i)
            if j < 0:
                return "".join(out)
            pos = j + len(self.END)

    def close(self):
        self.alive = False
        time.sleep(0.3)
        self.s.close()


# ---------------------------------------------------------------- phone
def adb(*args, timeout=60, check=True):
    r = subprocess.run(["adb", *args], capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"adb {' '.join(args)}: {r.stderr.strip() or r.stdout.strip()}")
    return r.stdout


def su(cmd, timeout=60):
    return adb("exec-out", "su", "-c", cmd, timeout=timeout, check=False)


def push(local, remote, mode="644"):
    """adb runs as shell and cannot write the root-owned test dir"""
    tmp = f"/data/local/tmp/.ng_{Path(remote).name}"
    adb("push", str(local), tmp)
    su(f"mv {tmp} {remote} && chown root:root {remote} && chmod {mode} {remote}")


class Phone:
    def __init__(self, stage):
        self.stage = stage
        self.bin = f"{DEV}/netgated" if stage == "manual" else "/data/adb/modules/netgate_ksu/bin/netgated"
        self.iface = ""

    def ctl(self, method, body=None):
        arg = "" if body is None else " " + shlex.quote(json.dumps(body) if not isinstance(body, str) else body)
        out = su(f"{self.bin} ctl {method}{arg}")
        try:
            return json.loads(out)
        except ValueError:
            return {"ok": False, "error": "bad reply", "raw": out[:300]}

    def probe(self, *args, uid=None, t=2500, iface=True):
        u = f"-u {uid} " if uid is not None else ""
        i = f"-i {self.iface} " if iface and self.iface else ""
        q = " ".join(shlex.quote(str(a)) for a in args)
        out = su(f"{DEV}/ngprobe {u}-t {t} {i}{q}", timeout=t / 1000 + 20).strip()
        return out.splitlines()[-1] if out else "ERR no output"


# ---------------------------------------------------------------- runner
class Run:
    def __init__(self):
        self.results = []

    def check(self, cond, name, detail=""):
        self.results.append((bool(cond), name))
        log(("  ok   " if cond else "  FAIL ") + name + (f"  [{detail}]" if detail and not cond else ""))
        return cond

    def expect(self, got, prefix, name):
        return self.check(got.startswith(prefix), name, got)


def build_probe():
    out = ROOT / "tests/device/out/ngprobe"
    out.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([f"{NDK}/bin/clang", "--target=aarch64-linux-android33", f"--sysroot={NDK}/sysroot",
                    "-O2", "-Wall", "-static", str(HERE / "ngprobe.c"), "-o", str(out)], check=True)
    subprocess.run([f"{NDK}/bin/llvm-strip", str(out)], check=True)
    return out


def test_policy():
    pol = json.loads((ROOT / "config/policy.json").read_text())
    pol["mode"], pol["default"] = "enforce", "deny"
    pol["upstream_dns"] = [ESP_IP]            # the AP's resolver: names -> 192.168.4.1
    return pol


def pick_uids():
    """Android's own egress firewall (netd BPF owner match) may run an
    allowlist chain (BACKGROUND_MATCH on Android 15+): uids outside it are
    dropped whatever NetGate decides. Use app uids it lets through."""
    global UA, UB, UC, UD
    out = su("dumpsys connectivity trafficcontroller")
    cfg = re.search(r"ownerMatch configuration: (\d+) ?(.*)", out)
    if cfg and "BACKGROUND_MATCH" in cfg.group(2):
        ok = sorted({int(u) for u in re.findall(r"^\s+(1\d{4}) BACKGROUND_MATCH\s*$", out, re.M)})
        if len(ok) >= 4:
            UA, UB, UC, UD = ok[:4]
    log(f"test uids: {UA} {UB} {UC} {UD} (android owner match: {cfg.group(2) if cfg else '?'})")


def setup_esp(esp, ssid, key):
    time.sleep(8)                  # opening the port resets the board: let it boot
    esp.ready()
    for line in ["ap down", f"ssid {ssid}", f"key {key}", "channel 6"]:
        esp.cmd(line)
    # bringing the radio up floods the console with driver logs, which the
    # firmware's output path sometimes garbles: judge by the effect instead
    try:
        esp.cmd("ap up", timeout=12)
    except RuntimeError:
        pass
    for _ in range(20):
        time.sleep(1)
        try:
            if "AP is down" not in esp.cmd("clients", timeout=4):
                break
        except RuntimeError:
            pass
    else:
        raise RuntimeError("esp32: AP did not come up")
    for line in ["dns mode any", "fwdef reject", "rule clear",
                 r'rule add tcp 8080 reply "HTTP/1.0 200 OK\r\n\r\nng-8080"',
                 r'rule add tcp 8081 reply "HTTP/1.0 200 OK\r\n\r\nng-8081"',
                 r'rule add udp 9999 reply "ng-udp"', "monitor on"]:
        for attempt in range(3):
            try:
                out = esp.cmd(line, done="rule added" if line.startswith("rule add") else None)
                break
            except RuntimeError:
                if attempt == 2:
                    raise
                time.sleep(1)
        if line.startswith("rule add"):
            log(f"esp32: {line[:24]:24} -> {out.splitlines()[-1] if out else '?'}")


def join_wifi(ssid, key, timeout=60):
    su(f"cmd wifi connect-network {shlex.quote(ssid)} wpa2 {shlex.quote(key)}")
    end = time.time() + timeout
    while time.time() < end:
        if "inet 192.168.4." in su("ip -4 addr show wlan0"):
            return True
        time.sleep(2)
    return False


def forget_wifi(ssid):
    for line in su("cmd wifi list-networks").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == ssid and parts[0].isdigit():
            su(f"cmd wifi forget-network {parts[0]}")


def start_manual(ph, files):
    for f in files:
        push(f, f"{DEV}/{f.name}", "755" if f.name == "netgated" else "644")
    serve(ph)


def serve(ph):
    # a su session that ends at once takes its fresh children with it: stay
    # until the new daemon answers (a crashed one leaves a dead socket file)
    su(f"rm -f /data/adb/netgate_ksu/api.sock; cd {DEV} && (setsid ./netgated serve --bpf netgate.bpf.o "
       f"--bpf2 netgate_obs.bpf.o --policy {DEV}/policy.json --desired {DEV}/desired.json --no-radio "
       f"</dev/null >>{DEV}/serve.log 2>&1 &); "
       f"for i in $(seq 1 30); do ./netgated ctl status >/dev/null 2>&1 && break; sleep 0.5; done")
    for _ in range(40):
        st = ph.ctl("status")
        if st.get("ok"):
            return st
        time.sleep(0.5)
    raise RuntimeError("daemon did not come up: " + su(f"tail -20 {DEV}/serve.log"))


def stop_daemon(sig="TERM"):
    su(f"pid=$(cat /data/adb/netgate_ksu/netgated.pid 2>/dev/null); [ -n \"$pid\" ] && kill -{sig} $pid; "
       f"for p in $(pidof netgated); do grep -q {DEV} /proc/$p/cmdline && kill -{sig} $p; done; sleep 1")


def tests(r, ph, esp):
    st = ph.ctl("status")
    fw, dns = st.get("fw", {}), st.get("dns", {})
    log("[status]")
    want = st.get("progs_expected", 0)
    r.check(want == 8, "daemon expects 8 cgroup hooks", want)
    r.check(st.get("attach_mask") == (1 << want) - 1, f"all {want} cgroup hooks attached", st.get("attach_mask"))
    r.check(st.get("progs_attached") == want, "exactly one program set attached", st.get("progs_attached"))
    r.check(fw.get("anchor_v4") and fw.get("anchor_v6"), "DD anchored in OUTPUT (v4+v6)", fw)
    r.check(fw.get("xt_bpf"), "DD consults the eBPF policy (xt_bpf)", fw)
    r.check(dns.get("up"), "DNS gate up", dns)
    dd = su("iptables -S DD")
    r.check("--object-pinned /sys/fs/bpf/netgate/prog_ng_xt4" in dd, "DD has the xt_bpf match line", dd[:400])
    r.check(su("iptables -S OUTPUT").splitlines()[1:2] == ["-A OUTPUT -j DD"], "DD jump is first in OUTPUT")

    log("[default deny]")
    r.expect(ph.probe("tcp", ESP_IP, 8080, HTTP, uid=UA), "EPERM", "unruled app: connect refused")
    r.expect(ph.probe("udp", ESP_IP, 9999, "x", uid=UA), "EPERM", "unruled app: UDP send refused")
    r.expect(ph.probe("dns", "open.ngtest", uid=UA), f"DNS rcode=0 an=1 {ESP_IP}", "lookup answered (DNS open)")
    # what the system resolver does: connect() + recvfrom(), and it drops a
    # reply whose source is not the server it asked (recvmsg hooks)
    r.expect(ph.probe("dnsc", "open.ngtest", "192.0.2.53", uid=UA),
             f"DNS rcode=0 an=1 {ESP_IP} from=192.0.2.53:53", "resolver-style lookup: reply from the asked server")
    r.expect(ph.probe("tcp", ESP_IP, 8080, HTTP, uid=UA), "EPERM", "an answered lookup opens nothing")

    log("[allow a domain]")
    add = ph.ctl("rules.add", {"pkg": f"uid:{UA}", "host": "=allowed.ngtest", "action": "allow"})
    rid = add.get("rule_id", 0)
    r.check(add.get("ok") and rid, "rule added", add)
    r.expect(ph.probe("dns", "allowed.ngtest", uid=UA), f"DNS rcode=0 an=1 {ESP_IP}", "allowed name resolves")
    m = esp.mark()
    r.expect(ph.probe("tcp", ESP_IP, 8080, HTTP, uid=UA), "OK HTTP/1.0 200 OK....ng-8080",
             "app reaches the learned address (connect hook, DD/xt_bpf, egress)")
    dd = su("iptables -w -nvL DD")      # before any rebuild zeroes the counters
    line = next((l for l in dd.splitlines() if "bpf pinned" in l), "")
    r.check(line and line.split()[0] != "0", "the flow passed DD through the xt_bpf match", line or dd[:300])
    time.sleep(0.5)
    r.check("8080" in esp.stream(m), "ESP32 saw the request", esp.stream(m)[-300:])
    r.expect(ph.probe("tcp", ESP_IP, 8080, HTTP, uid=UB), "EPERM", "other app still refused")
    ln = ph.ctl("learned", {"pkg": f"uid:{UA}"}).get("learned", [])
    r.check(any(x["ip"] == ESP_IP and x["rule_id"] == rid for x in ln), "learned row listed", ln)
    app = ph.ctl("app.get", {"pkg": f"uid:{UA}"})
    d = {x["dest"]: x for x in app.get("dests", [])}
    r.check(d.get("allowed.ngtest", {}).get("cover", {}).get("rule_id") == rid, "history shows the covering rule", d)

    log("[revocation cuts an established flow]")

    def hold_flow(between):
        """connected UDP flow, opened while allowed, used after `between`"""
        go = f"{DEV}/go"
        su(f"rm -f {go}")
        i = f"-i {ph.iface} " if ph.iface else ""
        p = subprocess.Popen(["adb", "exec-out", "su", "-c",
                              f"{DEV}/ngprobe -u {UA} -t 3000 {i}hold udp {ESP_IP} 9999 hold {go}"],
                             stdout=subprocess.PIPE, text=True)
        prime = p.stdout.readline().strip()
        first = p.stdout.readline().strip() if prime.startswith("PRIME OK") else prime
        between()
        su(f"touch {go}")
        rest = (p.stdout.read() or "").strip().splitlines()
        p.wait(timeout=30)
        return first, rest[-1] if rest else ""

    first, last = hold_flow(lambda: time.sleep(1.5))
    r.check(first == "CONNECTED", "flow opened while allowed", first)
    r.expect(last, "OK ng-udp", "control: the open flow still carries data after 1.5 s")
    first, last = hold_flow(lambda: ph.ctl("rules.set", {"rule_id": rid, "enabled": False}))
    r.check(first == "CONNECTED", "second flow opened", first)
    r.expect(last, "EPERM send", "its data is dropped once the rule goes (egress re-check)")
    for _ in range(6):            # the daemon drains the event ring every 250 ms
        time.sleep(0.5)
        evs = ph.ctl("monitor", {"pkg": f"uid:{UA}", "limit": 100}).get("events", [])
        eg = [e for e in evs if e.get("reason") == "deny" and e.get("port") == 9999 and e.get("pid") == 0]
        if eg:
            break
    r.check(eg, "the drop was reported by the egress program (pid 0)",
            [(e.get("reason"), e.get("port"), e.get("pid")) for e in evs][-8:])
    r.expect(ph.probe("tcp", ESP_IP, 8080, HTTP, uid=UA), "EPERM", "new connections refused again")
    ph.ctl("rules.set", {"rule_id": rid, "enabled": True})
    r.expect(ph.probe("tcp", ESP_IP, 8080, HTTP, uid=UA), "OK", "re-enabling restores access without a lookup")

    log("[retro-apply]")
    r.expect(ph.probe("dns", "retro.ngtest", uid=UB), "DNS rcode=0", "B looks the name up first")
    add = ph.ctl("rules.add", {"pkg": f"uid:{UB}", "host": "=retro.ngtest", "action": "allow"})
    r.check(add.get("applied", 0) >= 1, "rule opens the already-resolved address", add)
    r.expect(ph.probe("tcp", ESP_IP, 8080, HTTP, uid=UB), "OK", "B connects without a new lookup")

    log("[kill switch]")
    ph.ctl("app.mode", {"pkg": f"uid:{UA}", "mode": "kill"})
    r.expect(ph.probe("tcp", ESP_IP, 8080, HTTP, uid=UA), "EPERM", "killed app refused despite its rule")
    r.expect(ph.probe("dns", "allowed.ngtest", uid=UA), "DNS rcode=5", "killed app's lookups refused")
    ph.ctl("app.mode", {"pkg": f"uid:{UA}", "mode": "default"})
    r.expect(ph.probe("tcp", ESP_IP, 8080, HTTP, uid=UA), "OK", "mode back to default: rule works again")

    log("[address rule with port]")
    add = ph.ctl("rules.add", {"uid": UC, "dest": ESP_IP, "proto": 6, "port": 8081, "action": "allow"})
    r.check(add.get("ok"), "ip:port rule added", add)
    r.expect(ph.probe("tcp", ESP_IP, 8081, HTTP, uid=UC), "OK HTTP/1.0 200 OK....ng-8081", "allowed port reachable")
    r.expect(ph.probe("tcp", ESP_IP, 8080, HTTP, uid=UC), "EPERM", "other port refused")
    r.expect(ph.probe("udp", ESP_IP, 9999, "ping", uid=UA), "OK ng-udp", "UDP through a learned row")

    log("[subnet rule]")
    sub = ph.ctl("rules.add", {"uid": UD, "dest": "192.168.4.0/24", "action": "allow"})
    r.check(sub.get("ok"), "subnet rule added", sub)
    r.expect(ph.probe("tcp", ESP_IP, 8080, HTTP, uid=UD), "OK HTTP/1.0 200 OK....ng-8080",
             "address in the subnet reachable (LPM row: connect hook, DD/xt_bpf, egress)")
    r.check("192.168.4.0/24" not in su("iptables -w -S DD"),
            "no per-subnet DD row: the xt_bpf match decided")
    exact = ph.ctl("rules.add", {"uid": UD, "dest": ESP_IP, "action": "deny"})
    r.expect(ph.probe("tcp", ESP_IP, 8080, HTTP, uid=UD), "EPERM",
             "exact deny beats the subnet allow")
    for x in (exact, sub):
        ph.ctl("rules.del", {"rule_id": x.get("rule_id")})
    r.expect(ph.probe("tcp", ESP_IP, 8080, HTTP, uid=UD), "EPERM", "subnet rule gone: refused again")

    log("[privileged uid]")
    r.expect(ph.probe("tcp", ESP_IP, 8080, HTTP, uid=2000), "EPERM", "shell (uid 2000) refused: system bucket listed-only")
    r.expect(ph.probe("dns", "anything.ngtest", uid=2000), "DNS rcode=0", "system lookups stay answered")

    log("[monitor mode]")
    ph.ctl("mode", {"mode": "monitor"})
    r.expect(ph.probe("tcp", ESP_IP, 8080, HTTP, uid=UD), "OK", "monitor: everything passes")
    ph.ctl("mode", {"mode": "enforce"})
    r.expect(ph.probe("tcp", ESP_IP, 8080, HTTP, uid=UD), "EPERM", "enforce again")



def installed_checks(r, ph):
    """the module as the boot pipeline left it (before the test policy)"""
    log("[installed module]")
    st = ph.ctl("status")
    r.check(st.get("ok"), "boot pipeline started netgated", st)
    mod = "/data/adb/modules/netgate_ksu"
    netd = st.get("netd") or {}
    if (netd.get("install") or "").startswith("overlay"):
        pid = su("pidof netd").strip().split()
        run = su(f"sha256sum /proc/{pid[0]}/exe" if pid else "true").split()
        ship = su(f"sha256sum {mod}/system/bin/netd").split()
        r.check(run and ship and run[0] == ship[0], "running netd is the module's patched binary",
                f"running {run[:1]} module {ship[:1]}")
        seen = su("ls /system/bin/netd >/dev/null && sha256sum /system/bin/netd").split()
        r.check(seen and ship and seen[0] == ship[0], "/system/bin/netd resolves to the patched binary",
                seen[:1])
        r.check(netd.get("running") == "overlay", "status sees the overlay running", netd)
    else:
        # a netd the overlay does not know gets none (made on the phone)
        r.check(su(f"[ -e {mod}/system/bin/netd ] || echo none").strip() == "none",
                "no overlay for a netd the overlay does not know", netd)
    if (st.get("boot") or {}).get("mode") == "early":
        # root with the boot (Magisk): nothing is shadowed, nothing pinned
        r.check(su(f"[ -e {mod}/state/mounted ] || echo none").strip() == "none",
                "early boot: no settings shadow", st.get("mounts"))
        return
    mounts = st.get("mounts") or {}
    r.check(mounts.get("all"), "settings + persistent-property bind-pins active", mounts)
    r.check(mounts.get("property_mode") == "dir",
            "/data/property covered as a directory (session props reach the disk)", mounts)
    alias = "/dev/netgate/real_property"
    opt = su(f"awk '$5 == \"{alias}\" {{print $7}}' /proc/1/mountinfo").strip()
    r.check(opt == "-", "real-directory alias is private (the cover cannot leak into it)", opt)
    # the runtime value follows the framework (0 once unlocked); what counts
    # is the real file behind the cover, pinned to true for the next boot
    chk = su(f"{mod}/bin/netgated proppin --check {alias}/persistent_properties")
    r.check(chk.strip().endswith(": pinned"), "real persistent_properties pinned", chk.strip())
    # The next cold boot reads the REAL files under the binds; the mount
    # script pins them through a held fd and verifies with abx2xml. The
    # pins of THIS boot are the ones the next boot will see.
    pins = dict((ln.split() + ["", ""])[:2] for ln in su(f"cat {mod}/state/boot_pin").splitlines() if ln.strip())
    r.check(pins.get("settings_global") == "ok" and pins.get("persistent_properties") == "ok",
            "real settings_global + persistent_properties pinned for a cold boot", pins)
    r.check(mounts.get("boot_pin") is True, "status reports the boot pin", mounts)
    persist_checks(r, ph, mod)


def persist_checks(r, ph, mod):
    """Session changes reach the disk behind the pins (survive any reboot)."""
    users = "/data/system/users/0"
    # The next boot promotes settings_global.xml.bak if it exists: it must
    # carry the pins, decoded by the platform's own parser.
    if su(f"[ -f {users}/settings_global.xml.bak ] && echo y").strip() == "y":
        bak = su(f"abx2xml {users}/settings_global.xml.bak - | "
                 "grep -o -E 'name=\"(airplane_mode_on|wifi_on|mobile_data)\" value=\"[^\"]*\"'")
        r.check('airplane_mode_on" value="1"' in bak and 'wifi_on" value="0"' in bak
                and 'mobile_data" value="1"' not in bak,
                "settings_global.xml.bak decodes as airplane on / WiFi off / data off", bak.split())
        chk = su(f"{mod}/bin/netgated sanitize --check {users}/settings_global.xml.bak")
        r.check(chk.strip().endswith(": pinned"), "netgated agrees with abx2xml", chk.strip())
    # a harmless custom setting and property travel to disk and back out
    tag = str(int(time.time()))
    su(f"settings put system ng_persist_probe {tag} </dev/null >/dev/null 2>&1")
    su(f"setprop persist.netgate.probe {tag}")
    time.sleep(4)
    got = su(f"abx2xml {users}/settings_system.xml.bak - 2>/dev/null | grep -c 'ng_persist_probe\" value=\"{tag}'")
    r.check(got.strip() == "1", "session setting written to settings_system.xml.bak", got.strip())
    got = su(f"grep -a -c 'persist.netgate.probe..{tag}' /dev/netgate/real_property/persistent_properties")
    r.check(got.strip() == "1", "session property written to the real persistent_properties", got.strip())
    chk = su(f"{mod}/bin/netgated proppin --check /dev/netgate/real_property/persistent_properties")
    r.check(chk.strip().endswith(": pinned"), "the airplane property stays pinned", chk.strip())
    su("settings delete system ng_persist_probe </dev/null >/dev/null 2>&1")
    su("resetprop -p -d persist.netgate.probe >/dev/null 2>&1")
    time.sleep(4)
    got = su(f"abx2xml {users}/settings_system.xml.bak - 2>/dev/null | grep -c ng_persist_probe")
    r.check(got.strip() == "0", "deleted setting gone from disk too", got.strip())
    got = su("grep -a -c persist.netgate.probe /dev/netgate/real_property/persistent_properties")
    r.check(got.strip() == "0", "deleted property gone from disk too", got.strip())
    per = ph.ctl("status").get("persist") or {}
    bad = {k: v for k, v in per.items() if v.get("err") or v.get("pending")}
    r.check(per and not bad, "persist: nothing pending, no errors", bad or per)


def crash_restart(r, ph):
    log("[crash + restart]")
    stop_daemon("KILL")
    r.expect(ph.probe("tcp", ESP_IP, 8080, HTTP, uid=UD), "EPERM", "daemon dead: still enforced (fail-closed)")
    st = serve(ph)
    r.check(st.get("progs_attached") == st.get("progs_expected"), "stale set detached on restart", st.get("progs_attached"))
    r.expect(ph.probe("dns", "allowed.ngtest", uid=UA), "DNS rcode=0", "lookup after restart")
    r.expect(ph.probe("tcp", ESP_IP, 8080, HTTP, uid=UA), "OK", "rule from the saved policy works")


def teardown_manual(r, ph):
    log("[detach]")
    stop_daemon("TERM")
    out = su(f"{DEV}/netgated detach")
    r.check("5 program(s) detached" in out, "detach removes all hooks", out.strip())
    r.check("-j DD" not in su("iptables -S OUTPUT"), "DD anchor removed")
    r.check("No such file" in su("ls /sys/fs/bpf/netgate 2>&1"), "pins removed")
    r.expect(ph.probe("tcp", ESP_IP, 8080, HTTP, uid=UD), "OK", "no firewall left: traffic flows")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", choices=["manual", "installed"], default="manual")
    ap.add_argument("--serial", default="/dev/ttyUSB0")
    ap.add_argument("--keep", action="store_true", help="leave daemon, wifi and AP up")
    a = ap.parse_args()

    r, ph = Run(), Phone(a.stage)
    ssid = "ngtest-" + "".join(random.choices("0123456789abcdef", k=4))
    key = "".join(random.choices(string.ascii_letters + string.digits, k=14))
    probe = build_probe()
    esp = Esp(a.serial)
    saved_policy = None
    made_rundir = False
    try:
        log(f"esp32: AP {ssid}")
        setup_esp(esp, ssid, key)
        if a.stage == "manual":
            if (su("pidof netgated").strip() or "No such" not in su("ls /sys/fs/bpf/netgate 2>&1")
                    or "No such" not in su("ls /data/adb/modules/netgate_ksu 2>&1")):
                raise RuntimeError("NetGate is installed or active on the phone: use --stage installed")
            made_rundir = "No such" in su("ls /data/adb/netgate_ksu 2>&1")
        su(f"mkdir -p {DEV} && chmod 755 {DEV}")
        push(probe, f"{DEV}/ngprobe", "755")
        if a.stage == "installed":
            installed_checks(r, ph)
            saved_policy = ph.ctl("rules")
            if not saved_policy.get("ok", True) or "mode" not in saved_policy:
                raise RuntimeError(f"cannot export the installed policy: {saved_policy}")
            Path(ROOT / "tests/device/out/policy.backup.json").write_text(json.dumps(saved_policy, indent=1))
            tp = test_policy()
            tp["mode"] = "monitor"           # baselines first, enforce afterwards
            imp = ph.ctl("rules.import", json.dumps(tp))
            if not r.check(imp.get("ok"), "test policy imported (monitor)", imp):
                raise RuntimeError("test policy import failed")
        log("phone: joining the AP")
        if not join_wifi(ssid, key):
            raise RuntimeError("phone did not get a 192.168.4.x address")
        try:
            log("esp32 clients: " + " | ".join(esp.cmd("clients").splitlines()[1:3]))
        except RuntimeError:
            pass               # informational; the console garbles under load
        base = ph.probe("tcp", ESP_IP, 8080, HTTP, t=3000)
        if not base.startswith("OK"):
            ph.iface = "wlan0"
            base = ph.probe("tcp", ESP_IP, 8080, HTTP, t=3000)
            log("phone: test network is not the default one, probes bind to wlan0")
        if not r.expect(base, "OK", "baseline: root reaches the ESP32 (no firewall / monitor)"):
            raise RuntimeError("no path to the ESP32")
        pick_uids()
        for u in (UA, UD):
            r.expect(ph.probe("tcp", ESP_IP, 8080, HTTP, uid=u, t=3000), "OK",
                     f"baseline: uid {u} reaches the ESP32 (no firewall / monitor)")

        if a.stage == "manual":
            pol = ROOT / "tests/device/out/policy.json"
            pol.write_text(json.dumps(test_policy(), indent=1))
            files = [ROOT / "out/bin/netgated", ROOT / "out/bpf/netgate.bpf.o",
                     ROOT / "out/bpf/netgate_obs.bpf.o", pol]
            start_manual(ph, files)
        else:
            r.check(ph.ctl("mode", {"mode": "enforce"}).get("ok"), "test policy enforced")

        tests(r, ph, esp)
        if a.stage == "manual":
            crash_restart(r, ph)
            if not a.keep:
                teardown_manual(r, ph)
    except Exception as e:
        r.check(False, f"aborted: {e}")
    finally:
        if not a.keep:
            log("[cleanup]")
            if a.stage == "manual":
                stop_daemon("TERM")
                su(f"[ -x {DEV}/netgated ] && {DEV}/netgated detach")
                su(f"rm -rf {DEV}" + (" /data/adb/netgate_ksu" if made_rundir else ""))
            elif saved_policy and saved_policy.get("ok") is not False:
                saved_policy.pop("ok", None)
                imp = ph.ctl("rules.import", json.dumps(saved_policy))
                log("policy restored" if imp.get("ok") else f"POLICY RESTORE FAILED: {imp} "
                    f"(backup: {ROOT / 'tests/device/out/policy.backup.json'})")
                su(f"rm -rf {DEV}")
            forget_wifi(ssid)
            for line in ["monitor off", "rule clear", "ap down"]:
                try:
                    esp.cmd(line)
                except RuntimeError:
                    pass
        esp.close()
    bad = [n for ok, n in r.results if not ok]
    log(f"\n{len(r.results) - len(bad)}/{len(r.results)} passed")
    for n in bad:
        log("  FAILED: " + n)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
