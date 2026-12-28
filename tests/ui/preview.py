#!/usr/bin/env python3
"""WebUI preview and smoke test on the host.

  preview.py serve [--port 8765]   build, seed, serve: open the printed URL
  preview.py check [--out DIR]     headless Chromium walks the UI, asserts,
                                   screenshots every view, fails on any JS error

The backend is the real daemon code (tests/ui/uiserve.c: policy, plane, DNS
verdicts, history, routes) over in-memory BPF maps, so clicks create real
rules and every reply is what the phone would send. Chromium is driven over
--remote-debugging-pipe: no third-party Python packages.
"""
import argparse, base64, json, os, shutil, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
WEB = ROOT / "webroot"


def build(tmp: Path) -> Path:
    exe = tmp / "uiserve"
    src = ["pol", "plane", "dns", "mon", "hist", "fw", "route", "json", "util", "persist", "netdns", "viz", "comp", "netdpatch"]
    cmd = ["cc", "-D_GNU_SOURCE", "-O1", "-g", "-w",
           f"-I{ROOT}/src", f"-I{ROOT}/bpf", f"-I{ROOT}/tests/unit",
           f'-DNG_RUNDIR="{tmp}"', f'-DNG_PACKAGES_LIST="{HERE}/packages.list"',
           f'-DNG_PROC="{tmp}/proc"', f'-DNG_TOPAPP="{tmp}/top-app"', f'-DNG_ANSWERS="{tmp}/answers"', '-DNG_WEBUI_CMD="exit 0"', '-DNG_SH="/bin/sh"',
           str(HERE / "uiserve.c"), str(ROOT / "tests/unit/fake_bp.c"),
           str(ROOT / "tests/unit/stubs.c")] + [str(ROOT / f"src/{s}.c") for s in src] + ["-o", str(exe)]
    subprocess.run(cmd, check=True)
    return exe


class Backend:
    def __init__(self, exe: Path, tmp: Path, env=None):
        pol = tmp / "policy.json"
        shutil.copy(HERE / "policy.json", pol)
        self.p = subprocess.Popen([str(exe), str(pol)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  env={**os.environ, **(env or {})})
        self.lock = threading.Lock()

    def call(self, method: str, body: bytes) -> bytes:
        req = method.encode() + b"\n" + body
        with self.lock:
            self.p.stdin.write(b"%d\n" % len(req) + req)
            self.p.stdin.flush()
            n = int(self.p.stdout.readline())
            return self.p.stdout.read(n)


def serve(backend: Backend, port: int) -> ThreadingHTTPServer:
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def reply(self, code, ctype, data):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def handle_any(self, body=b""):
            path = urlparse(self.path).path
            if path.startswith("/api/"):
                return self.reply(200, "application/json", backend.call(path[5:], body))
            f = (WEB / (path.lstrip("/") or "index.html")).resolve()
            if WEB not in f.parents or not f.is_file():
                return self.reply(404, "text/plain", b"not found")
            ct = {".html": "text/html", ".js": "text/javascript", ".css": "text/css"}.get(f.suffix, "application/octet-stream")
            self.reply(200, ct, f.read_bytes())

        def do_GET(self):
            self.handle_any()

        def do_POST(self):
            self.handle_any(self.rfile.read(int(self.headers.get("Content-Length", 0))))

    httpd = ThreadingHTTPServer(("127.0.0.1", port), H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


class Chrome:
    """Minimal CDP client over --remote-debugging-pipe (fd 3 in, fd 4 out)."""

    def __init__(self, user_dir: Path):
        cmd_r, self.cmd_w = os.pipe()
        self.resp_r, resp_w = os.pipe()

        def fds():
            a, b = os.dup(cmd_r), os.dup(resp_w)
            os.dup2(a, 3)
            os.dup2(b, 4)

        exe = shutil.which("chromium") or shutil.which("google-chrome") or "chromium"
        self.p = subprocess.Popen([exe, "--headless=new", "--remote-debugging-pipe", "--no-first-run",
                                   "--no-default-browser-check", "--disable-gpu", f"--user-data-dir={user_dir}",
                                   "about:blank"], preexec_fn=fds, close_fds=False,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.close(cmd_r)
        os.close(resp_w)
        self.buf = b""
        self.next_id = 0
        self.events = []
        self.session = None

    def _read(self):
        while b"\0" not in self.buf:
            chunk = os.read(self.resp_r, 1 << 16)
            if not chunk:
                raise RuntimeError("chromium closed the pipe")
            self.buf += chunk
        msg, self.buf = self.buf.split(b"\0", 1)
        return json.loads(msg)

    def send(self, method, params=None, session=True):
        self.next_id += 1
        m = {"id": self.next_id, "method": method, "params": params or {}}
        if session and self.session:
            m["sessionId"] = self.session
        os.write(self.cmd_w, json.dumps(m).encode() + b"\0")
        while True:
            r = self._read()
            if r.get("id") == self.next_id:
                if "error" in r:
                    raise RuntimeError(f"{method}: {r['error']}")
                return r.get("result", {})
            self.events.append(r)

    def open(self, url, width=412, height=915):
        t = self.send("Target.createTarget", {"url": "about:blank"}, session=False)
        self.session = self.send("Target.attachToTarget", {"targetId": t["targetId"], "flatten": True},
                                 session=False)["sessionId"]
        for d in ("Runtime.enable", "Page.enable"):
            self.send(d)
        self.resize(width, height)
        self.send("Page.navigate", {"url": url})

    def resize(self, width, height=915):
        self.width = width
        self.send("Emulation.setDeviceMetricsOverride",
                  {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": True})

    def js(self, expr):
        r = self.send("Runtime.evaluate", {"expression": expr, "awaitPromise": True, "returnByValue": True})
        if "exceptionDetails" in r:
            raise RuntimeError(f"eval failed: {expr}: {r['exceptionDetails'].get('text')}")
        return r.get("result", {}).get("value")

    def errors(self):
        out = []
        for e in self.events:
            if e.get("method") == "Runtime.exceptionThrown":
                d = e["params"]["exceptionDetails"]
                out.append(f"exception: {d.get('exception', {}).get('description') or d.get('text')}")
            elif e.get("method") == "Runtime.consoleAPICalled" and e["params"]["type"] == "error":
                out.append("console.error: " + " ".join(str(a.get("value", a.get("description"))) for a in e["params"]["args"]))
        return out

    def shot(self, path: Path):
        h = self.js("document.documentElement.scrollHeight")
        r = self.send("Page.captureScreenshot", {"format": "png", "captureBeyondViewport": True,
                                                 "clip": {"x": 0, "y": 0, "width": self.width, "height": min(h, 4000), "scale": 1}})
        path.write_bytes(base64.b64decode(r["data"]))

    def close(self):
        try:
            self.send("Browser.close", session=False)
        except Exception:
            pass
        self.p.wait(timeout=10)


# what sticks out of its card (or, outside of cards, of the page) on the open tab
OVERFLOW = """(() => {
  const out = [], W = document.documentElement.clientWidth;
  if (document.documentElement.scrollWidth > W) out.push('page ' + document.documentElement.scrollWidth + ' > ' + W);
  for (const e of document.querySelectorAll('header *, nav *, section.on *, #modal:not(.hidden) *')) {
    const r = e.getBoundingClientRect(), c = e.closest('.card, .modal-box');
    if (!r.width || e.closest('svg, .asklist, .vtable-wrap, option')) continue;
    const max = c && c !== e ? c.getBoundingClientRect().right : W;
    if (r.right > max + .5) out.push(`${e.tagName}.${e.className} "${(e.textContent || '').trim().slice(0, 40)}" +${Math.round(r.right - max)}px`);
  }
  return out.slice(0, 6);
})()"""


class Ctx:
    """One flow: a page of its own, with the helpers the checks use."""

    def __init__(self, c, out):
        self.c, self.out, self.lines, self.fails = c, out, [], []

    def print(self, s):
        self.lines.append(s)

    def expect(self, cond, what):
        self.print(("  ok   " if cond else "  FAIL ") + what)
        if not cond:
            self.fails.append(what)

    def wait(self, s=0.7):
        time.sleep(s)

    def text(self, sel):
        return self.c.js(f"(document.querySelector({json.dumps(sel)})||{{}}).innerText||''")

    def click(self, sel):
        return self.c.js(f"(()=>{{const e=document.querySelector({json.dumps(sel)});if(!e)return false;e.click();return true}})()")


def flow_apps(x: Ctx):
    c, out, print, expect, wait, text, click = x.c, x.out, x.print, x.expect, x.wait, x.text, x.click
    print("[status]")
    expect("ENFORCE" in text("#globalBadges"), "status badges render")
    expect("lookups" in text("#statusCard"), "DNS gate line")
    c.shot(out / "1_status.png")

    print("[apps list]")
    click("nav button[data-tab=apps]"); wait()
    lst = text("#appList")
    expect("com.example.weather" in lst and "System services" in lst, "seen apps listed")
    expect("com.example.camera" not in lst, "Seen filter hides silent apps")
    expect(lst.count("uid 1000") == 1, "shared uid 1000 listed once in Seen")
    expect("root (uid 0)" in lst, "fixed uids get names")
    click("#appFltAll"); wait(0.3)
    expect("com.example.camera" in text("#appList"), "All filter shows every package")
    c.js("document.getElementById('appSearch').value='weath';document.getElementById('appSearch').oninput()")
    expect(text("#appList").count("uid ") == 1, "search narrows the list")
    c.js("document.getElementById('appSearch').value='';document.getElementById('appSearch').oninput()")
    click("#appFltSeen"); wait(0.3)
    c.shot(out / "2_apps.png")

    print("[app detail]")
    click('[data-pkg="com.example.weather"]'); wait()
    d = text("#appDests")
    expect("tiles.weather.example" in d and "blocked (no rule)" in d, "destinations with status")
    expect("allowed by r" in d, "covered destination shows its rule")
    expect("198.51.100.20" in text("#appLearned"), "open addresses listed")
    c.shot(out / "3_app_detail.png")
    idx = c.js("[...document.querySelectorAll('#appDests .dest')].findIndex(x=>x.innerText.includes('cdn.weather.example'))")
    click(f"#appDests .dest:nth-child({idx + 1}) [data-allow]"); wait(0.4)
    expect("Allow all of weather.example" in text("#modalBox"), "allow dialog offers the domain")
    c.shot(out / "4_allow_dialog.png")
    click('#modalBox [data-go="domain"]'); wait()
    expect("opened 1 known address" in text("#toast"), f"retro-applied: {text('#toast')!r}")
    d = text("#appDests")
    expect("blocked (no rule)" in d and d.count("allowed by r") >= 3, "domain rule covers its names")
    expect("198.51.100.21" in text("#appLearned"), "cdn address opened at once")
    idx = c.js("[...document.querySelectorAll('#appDests .dest')].findIndex(x=>x.innerText.includes('192.0.2.77'))")
    click(f"#appDests .dest:nth-child({idx + 1}) [data-allow]"); wait(0.4)
    expect("Allow its network 192.0.2.0/24" in text("#modalBox"), "address dialog offers its /24")
    click('#modalBox [data-go="net"]'); wait()
    expect("allowed 192.0.2.0/24" in text("#toast"), f"subnet rule added: {text('#toast')!r}")
    row = c.js("[...document.querySelectorAll('#appDests .dest')].find(x=>x.innerText.includes('192.0.2.77'))?.innerText || ''")
    expect("allowed by r" in row, f"address covered by the subnet rule: {row!r}")
    expect("192.0.2.0/24" in text("#appRules"), "subnet rule listed")
    nets = c.js("['2001:db8:aa:5::1','2001:0db8:0:0:0:0:0:1','fe80::1:2:3:4','::1','a::b::c','10.1.2.3'].map(subnetOf)")
    expect(nets == ["2001:db8:aa:5::/64", "2001:db8:0:0::/64", "fe80:0:0:0::/64", "0:0:0:0::/64", "", "10.1.2.0/24"],
           f"subnetOf: {nets}")
    click('#appModeSeg [data-mode="kill"]'); wait()
    expect("No network at all" in text("#appModeHint"), "Block all mode")
    click('#appModeSeg [data-mode="default"]'); wait()
    c.js("document.getElementById('appRuleDst').value='=maps.weather.example'")
    click("#btnAppRuleDeny"); wait()
    expect("=maps.weather.example" in text("#appRules"), "manual block rule added")
    c.shot(out / "5_app_after.png")

    print("[system bucket]")
    click("#btnAppBack"); wait()
    click('[data-pkg="android"]'); wait()
    expect("Shares uid 1000 with 1 other package" in text("#appShared"), "shared-uid warning in detail")
    click("#btnAppBack"); wait()
    click('[data-pkg="system"]'); wait()
    d = text("#appDests")
    expect("uid 1000" in d and "uid 0" in d and "time.android.com" in d, "bucket aggregates uid<10000")
    expect(c.js("document.querySelector('#appModeSeg [data-mode=kill]').classList.contains('hidden')"),
           "no Block all for system")
    c.shot(out / "6_system.png")


def flow_monitor(x: Ctx):
    c, out, print, expect, wait, text, click = x.c, x.out, x.print, x.expect, x.wait, x.text, x.click
    print("[details of a notification]")
    c.js("fetch('api/test.details').then(r=>r.json())"); wait(3.5)
    expect(text("#appDetPkg") == "org.example.browser", "the open page jumps to the app: " + text("#appDetPkg"))
    a = text("#appAskList")
    expect(a.count("static-assets.shop.example") == 13 and "192.0.2.200" in a and "address without a name" in a,
           "every address is listed")
    expect("203.0.113.101" in a and "port 443" in a, "with what is known about it")
    expect("a notification lets you decide" in text("#appModeHint"), "mode hint mentions the notification")
    c.shot(out / "6_decide.png")
    pick = lambda n: c.js(f"document.querySelectorAll('#appAskList [data-ask]')[{n}].click()")
    pick(0); pick(13)
    expect(not c.js("document.getElementById('askAll').checked"), "not everything is selected")
    click("#btnAskAllow"); wait(0.3)
    m = text("#modalBox")
    expect("Allow 12 addresses?" in m and "cdn2." in m and "cdn1.static" not in m and "192.0.2.200" not in m,
           "the dialog names exactly the selected ones")
    c.shot(out / "6_decide_confirm.png")
    click("#mAskNo"); wait(0.3)
    expect(text("#appAskCount") == "(14)", "cancel decides nothing")
    wait(3)
    expect(c.js("askPicked().length") == 12, "a poll keeps the selection")
    click("#btnAskAllow"); wait(0.3); click("#mAskYes"); wait()
    expect("allowed 12 addresses" in text("#toast"), f"allowed: {text('#toast')!r}")
    expect(text("#appAskCount") == "(2)", "two are left")
    click("#askAll"); wait(0.2); click("#btnAskDeny"); wait(0.3); click("#mAskYes"); wait()
    expect("blocked 2 addresses" in text("#toast"), f"rejected: {text('#toast')!r}")
    expect(c.js("document.getElementById('appAsk').classList.contains('hidden')"), "nothing left to decide")
    r = text("#appRules")
    expect("=cdn2.static-assets.shop.example" in r and "192.0.2.200" in r, "rules are listed")
    click("nav button[data-tab=status]"); wait(3)
    expect(c.js("document.getElementById('tab-status').classList.contains('on')"), "the jump happens once")

    print("[monitor + prompt]")
    click("nav button[data-tab=monitor]"); wait(3)
    expect("sync.notes.example" in text("#promptList"), "prompt shown")
    expect(c.js("!document.getElementById('vizView').classList.contains('hidden')"), "network map is the default view")
    expect("Recording since" in text("#vizRec"), "opening the map starts recording: " + text("#vizRec"))
    c.shot(out / "7_map.png")
    click("#segLive"); wait()
    expect("blocked" in text("#monList") and "DNS" in text("#monList"), "live events")
    c.shot(out / "7_monitor.png")
    click('#promptList [data-r="host"][data-d="allow"]'); wait()
    expect(text("#promptList").strip() == "none", "prompt answered")
    click("#segAgg"); wait()
    expect("com.example.weather" in text("#aggList"), "aggregate view")

    print("[rules + settings]")
    click("nav button[data-tab=rules]"); wait()
    r = text("#ruleList")
    expect("weather.example" in r and "sync.notes.example" in r, "rules list includes new rules")
    c.shot(out / "8_rules.png")
    click("nav button[data-tab=settings]"); wait()
    expect(c.js("document.getElementById('inLearnFloor').value") == "3600", "settings loaded")
    expect(c.js("document.getElementById('selNotify').value") == "all" and c.js("document.getElementById('inCard').checked"),
           "notification settings")
    expect("installed" in text("#compNow"), "companion state: " + text("#compNow"))
    c.shot(out / "9_settings.png")
    c.js("document.getElementById('selNotify').value='ask';document.getElementById('inCard').checked=false"); click("#btnSaveCfg"); wait()
    s = c.js("fetch('api/status').then(r=>r.json()).then(r=>JSON.stringify(r.companion))")
    expect('"notify":"ask"' in s and '"status_card":false' in s, "settings saved: " + s)


def flow_rules(x: Ctx):
    c, out, print, expect, wait, text, click = x.c, x.out, x.print, x.expect, x.wait, x.text, x.click
    print("[rules: long names, search, sorting]")
    c.resize(353)  # the outer screen of a Magic V5
    LONG = "connectivitycheck.platform.with-a-very-long-label.hihonorcloud.example"
    for body in ({"pkg": "io.stateoftheart.companion.android.minimal.nightly.debug", "host": "=" + LONG, "action": "allow", "desc": "<b id=xss>from Apps</b>"},
                 {"pkg": "org.example.browser", "dest": "2001:4860:4860:0:0:0:0:8888", "action": "deny", "port": 443, "proto": 6},
                 {"pkg": "org.example.browser", "host": "a" * 60 + ".example", "action": "deny"},
                 {"pkg": "uid:0", "dest": "8.8.8.8", "action": "allow"},
                 {"pkg": "*", "host": "tracker.example", "action": "deny"},
                 {"dest": "203.0.113.0/24", "action": "deny", "ttl_ms": 7200000}):
        r = c.js(f"ctl('rules.add', {json.dumps(body)})")
        expect(r["ok"], f"rule added: {body.get('host') or body.get('dest')}")
    c.js("loadRules()"); wait()
    total = c.js("ruleRows.length")
    dsts = lambda: c.js("[...document.querySelectorAll('#ruleList .rdst')].map(x=>x.textContent)")
    def find(q):
        c.js(f"document.getElementById('ruleSearch').value={json.dumps(q)};document.getElementById('ruleSearch').oninput()")
        return dsts()
    def order(by):
        c.js(f"(s=>{{s.value={json.dumps(by)};s.onchange({{target:s}})}})(document.getElementById('ruleSort'))")
        return dsts()
    for tab in ("status", "apps", "monitor", "settings", "help", "rules"):
        click(f"nav button[data-tab={tab}]"); wait(0.5)
        o = c.js(OVERFLOW)
        expect(not o, f"nothing leaves its card on {tab}" + (f": {o}" if o else ""))
    expect(len(dsts()) == total and text("#ruleCounts") == f"{total} rules", "every rule is listed: " + text("#ruleCounts"))
    expect("2001:4860:4860::8888" in dsts(), "IPv6 zeros are folded")
    short = c.js("['2001:0db8:0000:0000:0001:0000:0000:0000','10:0:0:5:0:0:0:1/64','0:0:0:0:0:0:0:0','2001:db8::1','1:2:3:4:5:6:7:8','10.0.0.1'].map(ip6Short)")
    expect(short == ["2001:db8:0:0:1::", "10:0:0:5::1/64", "::", "2001:db8::1", "1:2:3:4:5:6:7:8", "10.0.0.1"], f"ip6Short: {short}")
    expect(not c.js("!!document.getElementById('xss')"), "a note is text, not markup")
    groups = c.js("[...document.querySelectorAll('#ruleList .rgroup')].map(g=>[g.querySelector('.rapp .applink').textContent,g.querySelectorAll('.rrow').length])")
    expect(len(groups) == len({g[0] for g in groups}) and ["System services", 1] in groups and ["root (uid 0)", 1] in groups, f"one card per app: {len(groups)}")
    expect([g[0].lower() for g in groups] == sorted(g[0].lower() for g in groups), "apps are in order")
    expect("com.example.chat" in text("#ruleList .rmodes"), "an app with a mode and no rule is shown")
    c.shot(out / "8_rules_apps.png")
    expect(find("hihonor") == ["=" + LONG], "search by destination")
    expect(find("4860:0000:0000") == find("4860::8888 443/tcp") == ["2001:4860:4860::8888"], "IPv6 in both spellings, several words, port")
    expect(len(find("org.example.browser")) >= 2, "search by package")
    expect(find("root") == ["8.8.8.8"], "search by app name")
    expect(find("no such rule") == [] and "no rule matches" in text("#ruleList"), "nothing found")
    click("#ruleReset"); wait(0.2)
    expect(len(dsts()) == total, "show all brings them back")
    click('#ruleFlt [data-f="deny"]'); wait(0.2)
    expect(0 < len(dsts()) < total and c.js("[...document.querySelectorAll('#ruleList .rmeta .badge:first-child')].every(x=>x.textContent==='deny')"), "only deny rules")
    click('#ruleFlt [data-f="all"]'); wait(0.2)
    byname = order("dest")
    key = [d.lstrip("=") for d in byname]
    expect(key.index("8.8.8.8") < key.index("203.0.113.0/24") < key.index("api.weather.example") < key.index("tracker.example"), "sorted by destination, numbers as numbers")
    click("#ruleDir"); wait(0.2)
    expect(dsts() == byname[::-1] and text("#ruleDir") == "Z–A", "and reversed")
    hits = [int(x or 0) for x in (order("hits") and c.js("[...document.querySelectorAll('#ruleList .rrow')].map(x=>(x.textContent.match(/([\\d,]+) hit/)||[0,'0'])[1].replace(',',''))"))]
    expect(hits == sorted(hits, reverse=True), f"sorted by hits: {hits}")
    expect(order("new")[0] == "203.0.113.0/24", "newest first")
    o = c.js(OVERFLOW)
    expect(not o, f"nothing leaves the flat list {o or ''}")
    c.shot(out / "8_rules_new.png")
    c.js("ruleRows=[];ruleOrder={by:'app',rev:false};ruleOrder={...ruleOrder,...JSON.parse(localStorage.getItem('ng_rulesort'))};loadRules()"); wait(0.4)
    expect(c.js("ruleOrder.by") == "new" and dsts()[0] == "203.0.113.0/24", "the order is remembered")
    click("#ruleList .rrow .switch input"); wait(0.4)
    expect("rule off" in text("#toast") and "Off 1" in text("#ruleFlt"), "switched off: " + text("#ruleFlt").replace("\n", " "))
    click("#ruleList .rrow .rdst"); wait(0.3)
    m = text("#modalBox")
    expect("Edit rule" in m and "203.0.113.0/24" in m and "Any app" in m, "a tap opens the editor")
    expect(c.js("+document.getElementById('rfMin').value") in (119, 120), "with the time that is left")
    expect(not c.js(OVERFLOW), "the editor fits")
    c.shot(out / "8_rules_edit.png")
    c.js("document.getElementById('rfDesc').value='lab net'"); click("#rfSave"); wait(0.4)
    expect("lab net" in text("#ruleList .rrow"), "saved")
    click("#ruleList .rrow .rdst"); wait(0.3); click("#rfDel"); wait(0.3)
    expect(c.js("ruleRows.length") == total and "Really delete?" in text("#modalBox"), "delete asks first")
    click("#rfDel"); wait(0.4)
    expect(len(dsts()) == total - 1 and "203.0.113.0/24" not in dsts(), "deleted")
    click("#btnAddRule"); wait(0.4)
    c.js("(p=>{p.value='com.example.notes';p.onchange()})(document.getElementById('rfPkg'));document.getElementById('rfDst').value='new.example'")
    expect(not c.js(OVERFLOW), "the new-rule form fits")
    click("#rfSave"); wait(0.4)
    expect(dsts()[0] == "new.example", "new rule created")
    click("#ruleList .rrow .applink"); wait()
    expect(text("#appDetPkg") == "com.example.notes", "the app's name opens the app")
    c.js("openApp('io.stateoftheart.companion.android.minimal.nightly.debug')"); wait()
    o = c.js(OVERFLOW)
    expect(not o, f"nothing leaves its card on the app page {o or ''}")
    c.shot(out / "8_app_long.png")


def flow_boot(x: Ctx):
    """Boot-time root (Magisk, UI_BOOT_EARLY): the boot card stands where the
    settings shadow is, with what came of the netd overlay"""
    c, out, print, expect, wait, text, click = x.c, x.out, x.print, x.expect, x.wait, x.text, x.click
    rundir = x.rundir
    print("[early boot]")
    expect(text("#shadowTitle") == "Boot", "the shadow card is the boot card")
    expect("magisk" in text("#shadowHint"), "it names the root manager")
    expect("airplane mode" not in text("#radioHint"), "the radios card does not promise an airplane boot")
    dots = lambda: c.js("[...document.querySelectorAll('#bindDots .bdot')].map(e => e.querySelector('.dot').className + '|' + e.innerText)")
    d = dots()
    expect(bool(d) and d[0] == "dot ok|firewall starts with the system", "firewall dot")
    expect(len(d) == 1, "no netd dot before the overlay was tried")
    for rec, want in (("none install 2026-12-27 10:00:00: not recognized: 1 of the 3 templates of profile honor (another netd build)",
                       "dot off|no netd overlay"),
                      ("overlay boot 2026-12-27 10:00:00: patched: profile honor, 3 templates, 3 bytes changed",
                       "dot warn|netd overlay pending"),
                      ("error install 2026-12-27 10:00:00: cannot read /system/bin/netd",
                       "dot err|netd overlay failed")):
        (rundir / "netd_overlay").write_text(rec + "\n")
        c.js("loadStatus()"); wait(0.5)
        d = dots()
        expect(len(d) == 2 and d[1] == want, f"netd record '{rec.split()[0]}' shows {want.split('|')[1]}")
        if want.startswith("dot off"):
            tip = c.js("document.querySelectorAll('#bindDots .dot')[1].title")
            expect("1 of the 3 templates" in tip, "the reason is in its tooltip")
    c.shot(out / "8_boot_early.png")

    print("[BOOT_MODE flag]")
    c.js("""window._sets = []; window._ctl0 = ctl;
      ctl = async (m, b) => m === 'flags' ? {ok: true, flags: {BOOT_MODE: 'auto', AUTO_START: '1', WEBUI_ACTIVITY: 'io.github.a13e300.ksuwebui/.WebUIActivity'}}
        : m === 'flags.set' ? (window._sets.push(b), {ok: true}) : window._ctl0(m, b);""")
    click("nav button[data-tab=settings]"); wait()
    expect(c.js("document.getElementById('selBootMode')?.value") == "auto", "BOOT_MODE is a select at its value")
    expect(c.js("document.querySelectorAll('#confFlags input[type=checkbox]').length") == 1, "only 0/1 flags are switches")
    expect("ksuwebui" in text("#confFlags"), "a value of its own is shown as it is")
    c.js("const s = document.getElementById('selBootMode'); s.value = 'late'; s.onchange()"); wait(0.3)
    expect(c.js("JSON.stringify(window._sets)") == '[{"key":"BOOT_MODE","value":"late"}]', "choosing writes the flag")
    ov = c.js(OVERFLOW)
    expect(not ov, "nothing leaves its card on the settings page " + " ".join(ov or []))


def check(tmp: Path, out: Path) -> int:
    """The flows do not depend on each other: each gets its own backend (the
    run folder is compiled in, so its own build too) and browser, and they run
    side by side."""
    out.mkdir(parents=True, exist_ok=True)

    def run(flow):
        d = tmp / flow.__name__
        d.mkdir()
        be = Backend(build(d), d, {"UI_BOOT_EARLY": "1"} if flow is flow_boot else None)
        httpd = serve(be, 0)
        c = Chrome(d / "chrome")
        x = Ctx(c, out)
        x.rundir = d
        try:
            c.open(f"http://127.0.0.1:{httpd.server_address[1]}/?t=preview")
            x.wait(1.5)
            flow(x)
            errs = c.errors()
            for e in errs:
                x.print("  JS " + e)
            x.expect(not errs, f"no JS errors ({flow.__name__})")
        except Exception as e:
            x.expect(False, f"{flow.__name__} stopped: {e!r}")
        finally:
            c.close()
            httpd.shutdown()
            be.p.stdin.close()
        return x

    with ThreadPoolExecutor() as ex:
        done = list(ex.map(run, (flow_apps, flow_monitor, flow_rules, flow_boot)))
    print("\n".join(l for x in done for l in x.lines))
    fails = [f for x in done for f in x.fails]
    print(f"screenshots: {out}")
    print("UI CHECK " + ("PASSED" if not fails else f"FAILED ({len(fails)})"))
    return 1 if fails else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["serve", "check"])
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--out", default=str(ROOT / "tests/ui/out"))
    a = ap.parse_args()
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        if a.cmd == "check":
            return check(tmp, Path(a.out))
        httpd = serve(Backend(build(tmp), tmp), a.port)
        print(f"http://127.0.0.1:{httpd.server_address[1]}/?t=preview  (Ctrl-C to stop)")
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            return 0


if __name__ == "__main__":
    sys.exit(main())
