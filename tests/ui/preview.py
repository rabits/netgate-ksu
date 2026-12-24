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
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
WEB = ROOT / "webroot"


def build(tmp: Path) -> Path:
    exe = tmp / "uiserve"
    src = ["pol", "plane", "dns", "mon", "hist", "fw", "route", "json", "util", "persist", "netdns", "viz", "comp"]
    cmd = ["cc", "-D_GNU_SOURCE", "-O1", "-g", "-w",
           f"-I{ROOT}/src", f"-I{ROOT}/bpf", f"-I{ROOT}/tests/unit",
           f'-DNG_RUNDIR="{tmp}"', f'-DNG_PACKAGES_LIST="{HERE}/packages.list"',
           f'-DNG_PROC="{tmp}/proc"', f'-DNG_TOPAPP="{tmp}/top-app"', f'-DNG_ANSWERS="{tmp}/answers"', '-DNG_WEBUI_CMD="exit 0"', '-DNG_SH="/bin/sh"',
           str(HERE / "uiserve.c"), str(ROOT / "tests/unit/fake_bp.c"),
           str(ROOT / "tests/unit/stubs.c")] + [str(ROOT / f"src/{s}.c") for s in src] + ["-o", str(exe)]
    subprocess.run(cmd, check=True)
    return exe


class Backend:
    def __init__(self, exe: Path, tmp: Path):
        pol = tmp / "policy.json"
        shutil.copy(HERE / "policy.json", pol)
        self.p = subprocess.Popen([str(exe), str(pol)], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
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
        self.send("Emulation.setDeviceMetricsOverride",
                  {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": True})
        self.send("Page.navigate", {"url": url})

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
                                                 "clip": {"x": 0, "y": 0, "width": 412, "height": min(h, 4000), "scale": 1}})
        path.write_bytes(base64.b64decode(r["data"]))

    def close(self):
        try:
            self.send("Browser.close", session=False)
        except Exception:
            pass
        self.p.wait(timeout=10)


def check(port: int, out: Path) -> int:
    out.mkdir(parents=True, exist_ok=True)
    fails = []

    def expect(cond, what):
        print(("  ok   " if cond else "  FAIL ") + what)
        if not cond:
            fails.append(what)

    with tempfile.TemporaryDirectory() as ud:
        c = Chrome(Path(ud))
        try:
            c.open(f"http://127.0.0.1:{port}/?t=preview")
            wait = lambda s=0.7: time.sleep(s)
            text = lambda sel: c.js(f"(document.querySelector({json.dumps(sel)})||{{}}).innerText||''")
            click = lambda sel: c.js(f"(()=>{{const e=document.querySelector({json.dumps(sel)});if(!e)return false;e.click();return true}})()")
            wait(1.5)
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

            errs = c.errors()
            for e in errs:
                print("  JS " + e)
            expect(not errs, "no JS errors")
        finally:
            c.close()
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
        be = Backend(build(tmp), tmp)
        httpd = serve(be, a.port)
        port = httpd.server_address[1]
        if a.cmd == "serve":
            print(f"http://127.0.0.1:{port}/?t=preview  (Ctrl-C to stop)")
            try:
                while True:
                    time.sleep(3600)
            except KeyboardInterrupt:
                return 0
        rc = check(port, Path(a.out))
        httpd.shutdown()
        be.p.stdin.close()
        return rc


if __name__ == "__main__":
    sys.exit(main())
