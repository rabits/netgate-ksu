/* NetGate WebUI — talks to netgated via ksu.exec (or the loopback HTTP
 * fallback in a browser). Every control carries a tooltip; the Help tab
 * explains the boot/enforcement model. */
const BIN = '/data/adb/modules/netgate_ksu/bin/netgated';
let stStatus = null, monView = 'live', monPaused = false, monSince = 0, monSeen = [];

function shq(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }
function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg; el.style.display = 'block';
  clearTimeout(toast.t);
  toast.t = setTimeout(() => { el.style.display = 'none'; }, 2800);
}
function esc(s) { return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }
const $ = id => document.getElementById(id);
const HTTP = (typeof ksu === 'undefined');
const TOKEN = new URLSearchParams(location.search).get('t') || '';

function exec(cmd) {
  return new Promise((resolve, reject) => {
    if (HTTP) { resolve({ errno: 0, stdout: '', stderr: 'http mode' }); return; }
    const cb = 'cb_' + Date.now() + '_' + Math.random().toString(36).slice(2);
    window[cb] = (errno, stdout, stderr) => { resolve({ errno, stdout, stderr }); delete window[cb]; };
    try { ksu.exec(cmd, '{}', cb); } catch (e) { reject(e); delete window[cb]; }
  });
}
async function ctl(method, body) {
  if (typeof body === 'object' && body !== null) body = JSON.stringify(body);
  if (HTTP) {
    try {
      const r = await fetch(`api/${method}?t=${TOKEN}`, body ? { method: 'POST', body } : undefined);
      return await r.json();
    } catch (e) { return { ok: false, error: 'http: ' + e }; }
  }
  const cmd = body ? `${BIN} ctl ${method} ${shq(body)}` : `${BIN} ctl ${method}`;
  const r = await exec(cmd);
  try { return JSON.parse(r.stdout); }
  catch (e) { return { ok: false, error: 'no-data', raw: (r.stdout || r.stderr || '').slice(0, 200) }; }
}
function badge(cls, txt, title) { return `<span class="badge ${cls}"${title ? ` title="${esc(title)}"` : ''}>${txt}</span>`; }
function relTime(ms) {
  if (!ms) return 'never';
  const d = Math.max(0, (Date.now() - ms) / 1000);
  if (d < 45) return 'now';
  if (d < 3600) return Math.round(d / 60) + 'm ago';
  if (d < 86400) return Math.round(d / 3600) + 'h ago';
  return Math.round(d / 86400) + 'd ago';
}
function fmtUp(ms) { const s = ms / 1000; if (s < 90) return Math.round(s) + 's'; const m = s / 60; if (m < 120) return Math.round(m) + 'm'; return Math.round(m / 60) + 'h'; }
const isIp = s => /^[\d.]+$/.test(s) || /^[0-9a-f:]+$/i.test(s) && s.includes(':');
/* registrable-ish domain: a.b.example.co.uk -> example.co.uk */
function domainOf(h) {
  const p = h.split('.');
  if (p.length < 3) return h;
  const sld = p[p.length - 2], tld = p[p.length - 1];
  const two = tld.length === 2 && ['co', 'com', 'net', 'org', 'gov', 'edu', 'ac'].includes(sld);
  return p.slice(two ? -3 : -2).join('.');
}
function ruleMsg(r, what) {
  if (!r || !r.ok) return 'failed: ' + ((r && r.error) || '?');
  return what + (r.applied ? ` — opened ${r.applied} known address${r.applied > 1 ? 'es' : ''} now` : '');
}

/* ---------- app labels (KernelSU WebUI API, feature-detected) ---------- */
/* Only real names are kept: the manager answers "not found" for an app it has
 * not listed yet (just installed), so a missing one is asked for again. */
const labels = Object.fromEntries(Object.entries(JSON.parse(localStorage.getItem('ng_labels') || '{}')).filter(e => e[1]));
async function fetchLabels(pkgs) {
  if (HTTP || typeof ksu.getPackagesInfo !== 'function') return;
  const want = pkgs.filter(p => p && !p.startsWith('uid:') && p !== 'system' && !(p in labels));
  for (let i = 0; i < want.length; i += 80) {
    try {
      const info = JSON.parse(ksu.getPackagesInfo(JSON.stringify(want.slice(i, i + 80))));
      for (const x of info || []) if (x.appLabel) labels[x.packageName] = x.appLabel;
    } catch (e) { return; }
  }
  try { localStorage.setItem('ng_labels', JSON.stringify(labels)); } catch (e) {}
}
const labelOf = (pkg, fallback) => labels[pkg] || fallback || pkg;
/* AOSP fixed uids (android_filesystem_config.h) for "uid:N" entries */
const AID = { 0: 'root', 1000: 'system', 1001: 'radio', 1002: 'bluetooth', 1010: 'wifi', 1013: 'media',
              1014: 'dhcp', 1019: 'drm', 1021: 'gps', 1027: 'nfc', 1041: 'audioserver', 1047: 'cameraserver',
              1051: 'dns (netd)', 1052: 'dns tether', 1073: 'network stack', 2000: 'shell', 9999: 'nobody' };
const uidName = uid => AID[uid] ? `${AID[uid]} (uid ${uid})` : `uid ${uid}`;
const iconUrl = pkg => (!HTTP && pkg && !pkg.startsWith('uid:') && pkg !== 'system') ? `ksu://icon/${pkg}` : '';
function iconImg(pkg, cls) {
  const u = iconUrl(pkg);
  return u ? `<img class="appicon ${cls || ''}" loading="lazy" src="${esc(u)}" onerror="this.style.visibility='hidden'" alt=""/>`
           : `<span class="appicon ${cls || ''} ph">${pkg === 'system' ? '⚙' : '◇'}</span>`;
}

/* ---------- tabs ---------- */
function showTab(name) {
  document.querySelectorAll('nav button').forEach(x => x.classList.toggle('on', x.dataset.tab === name));
  document.querySelectorAll('main section').forEach(s => s.classList.toggle('on', s.id === 'tab-' + name));
  if (name === 'rules') loadRules();
  if (name === 'apps') { if (curApp) loadAppDetail(); else loadApps(); }
  if (name === 'settings') { loadSettings(); loadFlags(); }
  if (name === 'monitor' && monView === 'agg') refreshAgg();
  if (window.vizShow) window.vizShow(name === 'monitor' && monView === 'map');
}
document.querySelectorAll('nav button').forEach(b => { b.onclick = () => showTab(b.dataset.tab); });

/* ---------- modal ---------- */
function modal(html) { $('modalBox').innerHTML = html; $('modal').classList.remove('hidden'); }
function closeModal() { $('modal').classList.add('hidden'); }
$('modal').onclick = e => { if (e.target.id === 'modal') closeModal(); };

/* ---------- status ---------- */
async function loadStatus() {
  const st = await ctl('status');
  if (!st.ok) return;
  stStatus = st;
  const r = st.radio || {}, m = st.mounts || {}, fw = st.fw || {}, dns = st.dns || {};
  const on = st.mode === 'enforce';
  $('globalBadges').innerHTML =
    badge(on ? 'ok' : 'warn', on ? 'ENFORCE' : 'MONITOR') +
    badge('acc', `${st.rules_active ?? '?'} active / ${st.rules_total ?? '?'} rules`) +
    badge(fw.anchor_v4 && fw.anchor_v6 ? 'ok' : 'err', 'chains' + (fw.xt_bpf ? '' : ' (fallback)'),
          fw.xt_bpf ? 'netfilter asks the eBPF policy (xt_bpf)' : 'xt_bpf unavailable: domain rules only work for apps in Allow-all mode at the netfilter layer') +
    badge(st.attach_mask === (1 << (st.progs_expected ?? 5)) - 1 &&
          st.progs_attached === (st.progs_expected ?? 5) ? 'ok' : 'err', 'eBPF',
          `${st.progs_attached ?? '?'} hook programs attached (expected ${st.progs_expected ?? 5})${st.bpf_err ? ': ' + st.bpf_err : ''}`) +
    badge(dns.up ? 'ok' : 'err', 'DNS gate') +
    (r.sim ? badge(r.sim && !r.sim.startsWith('ABSENT') ? 'acc' : 'muted', esc(r.sim)) : '');
  $('statusCard').innerHTML =
    `<div class="row"><div>Firewall</div><div><b>${on ? 'Enforce' : 'Monitor — everything passes'}</b>, apps without a mode: <b>${esc(st.default)}</b></div></div>
     <div class="row"><div>DNS gate</div><div>${dns.queries ?? 0} lookups · ${dns.learn ?? 0} via allow rules · ${dns.refuse ?? 0} refused · ${st.learned ?? 0} open addresses</div></div>
     <div class="row"><div>Uptime / daemon</div><div>${fmtUp(st.uptime_ms)} · v${esc(st.version)} · history ${st.history ?? 0} destinations</div></div>
     ${st.panic ? badge('err', 'PANIC: firewall went down, airplane forced on — check Help › Tips') : ''}
     ${dns.up === false ? badge('err', 'DNS gate down: ' + esc(dns.error || '?')) : ''}`;
  $('modeNow').textContent = on ? 'Active: traffic without a rule is BLOCKED. You are protected right now.'
                                : 'Active: traffic is only LOGGED. Enable Enforce to block.';
  $('btnEnforce').classList.toggle('on', on);
  $('btnMonitor').classList.toggle('on', !on);
  $('btnApOn').classList.toggle('on', !!r.airplane_on);
  $('btnWifiToggle').classList.toggle('on', !!r.wifi_on);
  $('btnDataToggle').classList.toggle('on', !!r.mobile_on);
  const boot = st.boot || {};
  if (boot.mode === 'early') { /* root with the boot (Magisk): nothing is shadowed */
    $('radioHint').textContent = 'The radios are Android\'s: they come up after the firewall at every boot, as you left them. ' +
      'Airplane ON here is the quick way to cut everything.';
    $('shadowTitle').textContent = 'Boot';
    $('shadowHint').textContent = `Root comes with the system (${boot.root || 'Magisk'}): the firewall starts before apps and radios, ` +
      'so the phone does not boot in airplane mode, the radios stay as Android keeps them and settings are saved as usual.';
    $('bindDots').innerHTML = `<span class="bdot"><span class="dot ok" title="netgated was started at boot, before the framework"></span>firewall starts with the system</span>` +
      netdDot(st.netd);
    return;
  }
  const dots = [['persistent_properties', m.persistent_properties], ['settings_global', m.settings_global],
                ['settings_secure', m.settings_secure], ['settings_system', m.settings_system]];
  /* one unbreakable item per dot, so narrow screens wrap between items */
  $('bindDots').innerHTML = dots.map(([k, v]) =>
    `<span class="bdot"><span class="dot ${v ? 'ok' : 'off'}" title="Shadow of ${k}: ${v ? 'active — framework writes are contained' : 'MISSING — daemon will remount'}"></span>${k.replace('settings_', '')}</span>`).join('') +
    `<span class="bdot"><span class="dot ${m.boot_pin ? 'ok' : 'off'}" title="${m.boot_pin
      ? 'The real files say airplane ON, WiFi and mobile data OFF: a reboot starts offline until the firewall is up'
      : 'NOT verified: the next reboot may start with WiFi/LTE on before the firewall. See netgate.log (boot pin)'}"></span>next boot offline</span>` +
    (() => {
      const p = stStatus?.persist || {};
      const errs = Object.entries(p).filter(([, v]) => v.err).map(([k, v]) => `${k}: ${v.err}`);
      const ok = Object.keys(p).length && !errs.length && m.property_mode === 'dir';
      const title = ok ? 'Settings and properties changed in this session are written to disk as they change (radios pinned): they survive any reboot, a crash included'
        : m.property_mode !== 'dir' ? 'Property directory not covered: session property changes are not saved. See netgate.log'
        : 'Session changes are NOT reaching the disk: ' + errs.join('; ');
      return `<span class="bdot"><span class="dot ${ok ? 'ok' : 'off'}" title="${title}"></span>session saved</span>`;
    })() + netdDot(st.netd);
}

/* the netd overlay: made at install and at every boot from the phone's own
 * netd (netd.install says what came of it), checked on the running netd */
function netdDot(nd) {
  if (!nd) return '';
  const rec = nd.install || '', kind = rec.split(' ')[0], why = rec.replace(/^[^:]*:\s*/, '');
  const dot = (cls, label, title) =>
    `<span class="bdot"><span class="dot ${cls}" title="${esc(title)}"></span>${label}</span>`;
  if (nd.running === 'overlay')
    return dot('ok', 'netd overlay', `The running netd is the overlay (profile ${nd.profile}): its chains cannot get above the firewall's anchor`);
  if (kind === 'overlay')
    return dot('warn', 'netd overlay pending', 'Made, but the running netd is still the stock one: it takes effect when netd restarts (reboot; KernelSU late-load: ksud soft-reboot). ' + why);
  if (kind === 'error')
    return dot('err', 'netd overlay failed', 'No overlay: ' + why + '. The watchdog keeps the anchor first.');
  if (kind === 'none')
    return dot('off', 'no netd overlay', 'This netd is not one the overlay knows (' + why + '); none is needed where netd appends its chains. The watchdog keeps the anchor first.');
  return '';
}

$('btnEnforce').onclick = async () => { await ctl('mode', { mode: 'enforce' }); toast('enforce: traffic without rules is blocked'); loadStatus(); };
$('btnMonitor').onclick = () => {
  modal(`<h3>Switch to Monitor mode?</h3>
  <p>The firewall will still <b>log</b> everything, but <b>allow everything</b> — apps can reach any host, including trackers. Use it to discover which rules you need, then go back to Enforce.</p>
  <div class="row"><button id="mYes">Yes, monitor</button><button id="mNo" class="sec">Cancel</button></div>`);
  $('mYes').onclick = async () => { closeModal(); await ctl('mode', { mode: 'monitor' }); toast('monitor: all traffic passes, logging on'); loadStatus(); };
  $('mNo').onclick = closeModal;
};
$('btnApOn').onclick = async () => { await ctl('radio', { what: 'airplane', on: true }); toast('airplane mode on (desired updated)'); loadStatus(); };
$('btnWifiToggle').onclick = async () => { const on = !(stStatus?.radio?.wifi_on); await ctl('radio', { what: 'wifi', on }); toast('wifi ' + (on ? 'on' : 'off') + ' — remembered across reboots'); loadStatus(); };
$('btnDataToggle').onclick = async () => { const on = !(stStatus?.radio?.mobile_on); await ctl('radio', { what: 'mobile', on }); toast('lte ' + (on ? 'on' : 'off') + ' — remembered across reboots'); loadStatus(); };

/* ---------- apps tab ---------- */
let appRows = [], appFilter = 'seen', curApp = null, curAppData = null;
const MODE_TXT = {
  allow: ['ok', 'allow all'], deny: ['err', 'listed only'], ask: ['warn', 'ask'],
  kill: ['err', 'blocked'],
};
function modeBadge(a) {
  const [cls, txt] = MODE_TXT[a.mode] || ['muted', a.mode];
  return a.explicit ? badge(cls, txt) : badge('muted', 'default: ' + txt, 'follows the global default (Settings)');
}
async function loadApps() {
  const r = await ctl('apps.list', {});
  if (!r.ok) { $('appList').innerHTML = `<div class="card err">${esc(r.error || 'daemon not reachable')}</div>`; return; }
  appRows = r.apps || [];
  renderApps();
  await fetchLabels(appRows.map(a => a.pkg));
  renderApps();
}
function renderApps() {
  const f = ($('appSearch').value || '').toLowerCase().trim();
  let rows = appRows.filter(a => {
    if (f) return a.pkg.toLowerCase().includes(f) || labelOf(a.pkg, a.label).toLowerCase().includes(f) || String(a.uid) === f;
    if (appFilter === 'seen') return a.last_ms;
    if (appFilter === 'rules') return a.explicit || a.rules;
    return true;
  });
  rows.sort((x, y) => (y.last_ms || 0) - (x.last_ms || 0) || labelOf(x.pkg).localeCompare(labelOf(y.pkg)));
  if (!f && appFilter === 'seen') {
    /* packages sharing a uid have one history: show it once */
    const seenUid = new Set();
    rows = rows.filter(a => a.uid < 0 || !a.shared || (!seenUid.has(a.uid) && seenUid.add(a.uid)));
  }
  const total = rows.length;
  rows = rows.slice(0, 150);
  $('appList').innerHTML = rows.map(a => {
    const name = a.pkg === 'system' ? 'System services' : a.pkg.startsWith('uid:') ? uidName(a.uid) : labelOf(a.pkg, a.label);
    const stats = a.last_ms ? `${a.dests} dest · <span class="ok">${a.allowed} ok</span> · <span class="err">${a.blocked} blocked</span> · ${relTime(a.last_ms)}`
                            : '<span class="muted">no network activity seen</span>';
    return `<div class="card approw" data-pkg="${esc(a.pkg)}" title="Open ${esc(a.pkg)}">
      ${iconImg(a.pkg)}<div class="grow"><div class="row tight"><b class="ell">${esc(name)}</b>${modeBadge(a)}</div>
      <div class="muted small ell">${esc(a.pkg)}${a.uid >= 0 ? ' · uid ' + a.uid : ''}${a.shared ? ` · <span class="warn">+${a.shared} sharing</span>` : ''}${a.rules ? ' · ' + a.rules + ' rule' + (a.rules > 1 ? 's' : '') : ''}</div>
      <div class="small">${stats}</div></div></div>`;
  }).join('') + (total > rows.length ? `<div class="card muted small">${total - rows.length} more — refine the search</div>` : '')
    || `<div class="card muted">${f ? 'no app matches' : appFilter === 'seen' ? 'no app used the network yet — try “All”' : 'nothing here'}</div>`;
  document.querySelectorAll('#appList [data-pkg]').forEach(el => el.onclick = () => openApp(el.dataset.pkg));
}
$('appSearch').oninput = renderApps;
for (const [id, f] of [['appFltSeen', 'seen'], ['appFltRules', 'rules'], ['appFltAll', 'all']])
  $(id).onclick = () => { appFilter = f; ['appFltSeen', 'appFltRules', 'appFltAll'].forEach(x => $(x).classList.toggle('on', x === id)); renderApps(); };
$('btnRescan').onclick = async () => { const r = await ctl('rescan'); toast(r.ok ? `${r.packages} packages` : 'rescan failed'); loadApps(); };

function openApp(pkg) {
  curApp = pkg;
  $('appsListView').classList.add('hidden');
  $('appDetailView').classList.remove('hidden');
  $('appDests').innerHTML = '<div class="muted small">loading…</div>';
  $('appEvents').innerHTML = '';
  $('appDestFilter').value = '';
  showTab('apps');
  window.scrollTo(0, 0);
}
$('btnAppBack').onclick = () => {
  curApp = null; curAppData = null;
  $('appDetailView').classList.add('hidden');
  $('appsListView').classList.remove('hidden');
  loadApps();
};

async function loadAppDetail() {
  const pkg = curApp;
  const d = await ctl('app.get', { pkg });
  if (pkg !== curApp) return;
  if (!d.ok) { $('appDests').innerHTML = `<div class="err">${esc(d.error)}</div>`; return; }
  if (d.pkg && d.pkg !== pkg) { curApp = d.pkg; return loadAppDetail(); } /* "uid:N" got its name */
  curAppData = d;
  if (!stStatus) await loadStatus(); /* opened straight from a notification */
  const name = pkg === 'system' ? 'System services (uid < 10000)' : pkg.startsWith('uid:') ? uidName(d.uid) : labelOf(pkg, d.label);
  $('appDetLabel').textContent = name;
  $('appDetPkg').textContent = pkg;
  $('appDetUid').textContent = d.uid >= 0 ? 'uid ' + d.uid : '';
  $('appShared').innerHTML = d.shared ? `Shares uid ${d.uid} with ${d.shared} other package${d.shared > 1 ? 's' : ''}. The firewall sees them as one app: destinations, rules and the mode apply to all of them.` : '';
  $('appShared').classList.toggle('hidden', !d.shared);
  const icon = iconUrl(pkg);
  $('appDetIcon').src = icon || 'data:,';
  $('appDetIcon').style.display = icon ? '' : 'none';
  const cur = d.explicit ? d.mode : 'default';
  const sys = pkg === 'system';
  document.querySelectorAll('#appModeSeg button').forEach(b => {
    b.classList.toggle('on', b.dataset.mode === cur);
    /* privileged uids are either open or rule-listed */
    b.classList.toggle('hidden', sys && (b.dataset.mode === 'ask' || b.dataset.mode === 'kill'));
  });
  const eff = d.mode;
  $('appModeHint').innerHTML = !d.enforce ? '<span class="warn">Monitor mode is on: nothing is blocked right now.</span>'
    : sys ? (eff === 'allow' ? 'Every process below uid 10000 (root, system server, daemons) may connect anywhere.'
                             : 'Privileged processes reach only the domains listed below. Their DNS lookups are answered so the system keeps working; apps with their own entry in this list use their own rules.')
    : eff === 'allow' ? 'Everything is allowed. Use “Block” on destinations you want to cut.'
    : eff === 'kill' ? 'No network at all — rules below are ignored while this is selected.'
    : eff === 'ask' ? 'New domains are held for your answer (Monitor tab › prompts). Listed rules apply first.'
    : 'Only destinations you allow below can be reached.' + (d.explicit ? ' Anything else is refused without asking.' : ` (following the global default “${esc(d.default)}”)`
      + (asksOn() ? ' If it asks for something else while on screen, a notification lets you decide.' : ''));
  renderAppDests();
  renderAppRules();
  loadAsks();
  const ln = d.learned || [];
  $('appLearnCount').textContent = ln.length ? `(${ln.length})` : '';
  $('appLearned').innerHTML = ln.length ? ln.map(l =>
    `<div class="${l.active ? '' : 'muted'}">${esc(l.ip)} ← ${esc(l.host)} · r${l.rule_id} · ${l.ttl_s > 0 ? Math.round(l.ttl_s / 60) + ' min left' : 'expiring'}${l.active ? '' : ' (rule off)'}</div>`).join('')
    : '<span class="muted">none — allowed domains open addresses as the app looks them up</span>';
}

/* addresses waiting for a decision (notification → Details leads here) */
let askList = [], askOver = 0, askOff = new Set(), askFor = null, askBusy = false;
const asksOn = () => { const c = (stStatus || {}).companion; return !!(c && c.installed && c.notify === 'all'); };
async function loadAsks() {
  const pkg = curApp;
  if (!pkg || pkg === 'system' || askBusy) return;
  const r = await ctl('asks', pkg.startsWith('uid:') ? { uid: +pkg.slice(4) } : { pkg });
  if (pkg !== curApp || !r.ok || askBusy) return;
  if (askFor !== pkg) { askOff = new Set(); askFor = pkg; }
  const g = (r.asks || [])[0];
  askList = g ? g.dests.map(x => x.dest) : [];
  askOver = g ? g.over : 0;
  renderAsks();
}
function renderAsks() {
  $('appAsk').classList.toggle('hidden', !askList.length);
  $('appAskCount').textContent = askList.length ? `(${askList.length}${askOver ? '+' : ''})` : '';
  const seen = new Map(((curAppData && curAppData.dests) || []).map(x => [x.dest, x]));
  const html = askList.map((h, i) => {
    const x = seen.get(h) || {};
    const meta = [x.ip && x.ip !== h ? `<span class="mono">${esc(x.ip)}</span>` : '', isIp(h) ? 'address without a name' : '',
                  (x.ports || []).length ? 'port ' + x.ports.join(', ') : ''].filter(Boolean).join(' · ');
    return `<label class="dest ask"><input type="checkbox" data-ask="${i}" ${askOff.has(h) ? '' : 'checked'}/>
      <span><span class="mono">${esc(h)}</span>${meta ? `<br><span class="muted small">${meta}</span>` : ''}</span></label>`;
  }).join('') + (askOver ? '<div class="hint">There were more than fit here: they are asked about again after this answer.</div>' : '');
  if ($('appAskList').dataset.html !== html) { /* do not redraw under the user's finger */
    $('appAskList').innerHTML = html;
    $('appAskList').dataset.html = html;
    document.querySelectorAll('#appAskList [data-ask]').forEach(b => b.onchange = () => {
      const h = askList[+b.dataset.ask];
      if (b.checked) askOff.delete(h); else askOff.add(h);
      askButtons();
    });
  }
  askButtons();
}
const askPicked = () => askList.filter(h => !askOff.has(h));
function askButtons() {
  const n = askPicked().length;
  $('askAll').checked = n === askList.length;
  ['btnAskLater', 'btnAskDeny', 'btnAskAllow'].forEach(b => { $(b).disabled = !n; });
}
$('askAll').onchange = e => { askOff = new Set(e.target.checked ? [] : askList); $('appAskList').dataset.html = ''; renderAsks(); };
async function answerAsks(decision, dests) {
  askBusy = true;
  const r = await ctl('asks.answer', { pkg: curApp, decision, dests });
  askBusy = false;
  toast(!r.ok ? 'failed: ' + r.error : decision === 'later' ? 'not now' :
    ruleMsg(r, `${decision === 'allow' ? 'allowed' : 'blocked'} ${r.rules} address${r.rules === 1 ? '' : 'es'}`));
  loadAppDetail();
}
function confirmAsks(decision) {
  const l = askPicked(), allow = decision === 'allow'; /* exactly what the dialog shows */
  if (!l.length) return;
  modal(`<h3>${allow ? 'Allow' : 'Block'} ${l.length} address${l.length === 1 ? '' : 'es'}?</h3>
    <p class="small">For <b>${esc(labelOf(curApp))}</b> only. ${allow ? 'Subdomains are not included.' : 'You will not be asked about them again.'}</p>
    <div class="asklist mono small">${l.map(esc).join('<br>')}</div>
    <div class="row"><button id="mAskYes" class="${allow ? 'ok' : 'err'}">${allow ? 'Allow' : 'Block'}</button>
    <button id="mAskNo" class="sec">Cancel</button></div>`);
  $('mAskNo').onclick = closeModal;
  $('mAskYes').onclick = () => { closeModal(); answerAsks(decision, l); };
}
$('btnAskAllow').onclick = () => confirmAsks('allow');
$('btnAskDeny').onclick = () => confirmAsks('deny');
$('btnAskLater').onclick = () => answerAsks('later', askPicked());

function destStatus(x, d) {
  if (x.cover) {
    const ok = x.cover.action === 'allow';
    return { ok, txt: `${ok ? 'allowed' : x.cover.action === 'ask' ? 'ask' : 'blocked'} by r${x.cover.rule_id}`, rule: x.cover.rule_id };
  }
  const ok = d.mode === 'allow' || !d.enforce;
  return { ok, txt: ok ? 'allowed (app mode)' : d.mode === 'kill' ? 'blocked (app blocked)' : 'blocked (no rule)', rule: 0 };
}
function renderAppDests() {
  const d = curAppData;
  if (!d) return;
  const f = ($('appDestFilter').value || '').toLowerCase();
  const list = (d.dests || []).filter(x => !f || x.dest.includes(f) || (x.ip || '').includes(f));
  $('appDestCount').textContent = d.dests.length ? `(${d.dests.length})` : '';
  $('appDests').innerHTML = list.slice(0, 300).map((x, i) => {
    const s = destStatus(x, d);
    const ports = (x.ports || []).join(',');
    const proto = [x.tcp ? 'tcp' : '', x.udp ? 'udp' : ''].filter(Boolean).join('/');
    const meta = [curApp === 'system' ? `uid ${x.uid}` : '', x.dns ? `DNS ×${x.dns}` : '', x.allowed ? `<span class="ok">✓${x.allowed}</span>` : '',
                  x.blocked ? `<span class="err">✗${x.blocked}</span>` : '', ports ? `${proto} ${ports}` : '',
                  !x.is_ip && x.ip ? `<span class="mono">${esc(x.ip)}</span>` : '', relTime(x.last_ms)].filter(Boolean).join(' · ');
    const acts = s.rule
      ? `<button class="mini sec" data-unrule="${s.rule}" title="Delete rule r${s.rule}">remove rule</button>`
      : (s.ok ? `<button class="mini err" data-block="${i}" title="Block this destination for this app">Block</button>`
              : `<button class="mini ok" data-allow="${i}" title="Allow this destination for this app">Allow…</button>`);
    return `<div class="dest"><div class="row tight"><span class="mono ell" title="${esc(x.dest)}">${esc(x.dest)}</span>
      ${badge(s.ok ? 'ok' : 'err', s.txt)}</div>
      <div class="row tight"><span class="muted small">${meta}</span><span class="nowrap">${acts}</span></div></div>`;
  }).join('') || '<div class="muted small">no destinations recorded yet</div>';
  document.querySelectorAll('#appDests [data-allow]').forEach(b => b.onclick = () => allowDest(list[+b.dataset.allow]));
  document.querySelectorAll('#appDests [data-block]').forEach(b => b.onclick = () => blockDest(list[+b.dataset.block]));
  document.querySelectorAll('#appDests [data-unrule]').forEach(b => b.onclick = async () => {
    const r = await ctl('rules.del', { rule_id: +b.dataset.unrule });
    toast(r.ok ? 'rule removed' : 'failed: ' + r.error); loadAppDetail();
  });
}
$('appDestFilter').oninput = renderAppDests;

/* the address's network: /24 for IPv4, /64 for IPv6 ('' if unparsable) */
function subnetOf(ip) {
  if (!ip.includes(':')) {
    const p = ip.split('.');
    return p.length === 4 ? `${p[0]}.${p[1]}.${p[2]}.0/24` : '';
  }
  const halves = ip.split('::');
  if (halves.length > 2) return '';
  const head = halves[0] ? halves[0].split(':') : [], tail = halves[1] ? halves[1].split(':') : [];
  const fill = 8 - head.length - tail.length;
  if (halves.length === 1 ? head.length !== 8 : fill < 1) return '';
  const g = [...head, ...Array(halves.length === 1 ? 0 : fill).fill('0'), ...tail];
  return g.slice(0, 4).map(h => parseInt(h, 16).toString(16)).join(':') + '::/64';
}

function allowDest(x) {
  if (!x) return;
  const pkg = curApp;
  if (x.is_ip) {
    modal(`<h3>Allow ${esc(x.dest)}?</h3><p class="small">For <b>${esc(pkg === 'system' ? 'uid ' + x.uid : labelOf(pkg))}</b> only. Direct address — no DNS name was seen for it.</p>
      <div class="col"><button data-go="ip">Allow this address</button>
      ${subnetOf(x.dest) ? `<button data-go="net">Allow its network ${esc(subnetOf(x.dest))} <small>(services often move inside it)</small></button>` : ''}
      <button data-go="ip1h" class="sec">Allow for 1 hour</button>
      <button class="sec" id="mCancel">Cancel</button></div>`);
  } else {
    const dom = domainOf(x.dest);
    modal(`<h3>Allow ${esc(x.dest)}?</h3><p class="small">For <b>${esc(labelOf(pkg))}</b> only. The app's lookups of the name open the
      returned addresses for it; addresses it already looked up are opened right away.</p>
      <div class="col"><button data-go="exact">Allow exactly ${esc(x.dest)}</button>
      ${dom !== x.dest ? `<button data-go="domain">Allow all of ${esc(dom)} <small>(and subdomains)</small></button>` : ''}
      <button data-go="sub">Allow ${esc(x.dest)} and its subdomains</button>
      <button data-go="1h" class="sec">Allow ${esc(x.dest)} for 1 hour</button>
      <button class="sec" id="mCancel">Cancel</button></div>`);
  }
  $('mCancel').onclick = closeModal;
  document.querySelectorAll('#modalBox [data-go]').forEach(b => b.onclick = async () => {
    const g = b.dataset.go, body = { action: 'allow', desc: 'from Apps' };
    /* the system bucket has no uid: an address rule binds to the uid seen */
    if (pkg === 'system' && x.is_ip) body.uid = x.uid; else body.pkg = pkg;
    if (g === 'net') body.dest = subnetOf(x.dest);
    else if (g === 'ip' || g === 'ip1h') body.dest = x.dest; else body.host = g === 'exact' || g === '1h' ? '=' + x.dest : g === 'domain' ? domainOf(x.dest) : x.dest;
    if (g === '1h' || g === 'ip1h') body.ttl_ms = 3600000;
    closeModal();
    const r = await ctl('rules.add', body);
    toast(ruleMsg(r, 'allowed ' + (body.host || body.dest)));
    loadAppDetail();
  });
}
async function blockDest(x) {
  if (!x) return;
  const body = { action: 'deny', desc: 'from Apps' };
  if (curApp === 'system' && x.is_ip) body.uid = x.uid; else body.pkg = curApp;
  if (x.is_ip) body.dest = x.dest; else body.host = '=' + x.dest;
  const r = await ctl('rules.add', body);
  toast(r.ok ? 'blocked ' + x.dest : 'failed: ' + r.error);
  loadAppDetail();
}

function renderAppRules() {
  const d = curAppData;
  const rows = [...(d.hosts || []).map(h => ({ kind: 'host', ...h })), ...(d.ips || []).map(r => ({ kind: 'ip', ...r }))];
  $('appRules').innerHTML = rows.map(r => {
    const life = r.expires_ms ? 'until ' + new Date(r.expires_ms).toLocaleTimeString() : r.once_hits ? `once ${r.hits || 0}/${r.once_hits}` : '';
    return `<div class="row tight rule ${r.enabled === false ? 'dis' : ''}"><span class="grow"><span class="mono">${brk(ruleDst(r))}</span>
      ${badge(r.action === 'allow' ? 'ok' : r.action === 'ask' ? 'warn' : 'err', r.action)}
      <span class="muted small">r${r.rule_id} · ${r.hits || 0} hits${life ? ' · ' + life : ''}</span></span>
      <span class="acts"><label class="sw" title="On / off (keeps statistics)"><input type="checkbox" ${r.enabled !== false ? 'checked' : ''} data-id="${r.rule_id}"/></label>
      <button class="mini err" data-del="${r.rule_id}" title="Delete">✕</button></span></div>`;
  }).join('') || '<div class="muted small">no rules for this app</div>';
  document.querySelectorAll('#appRules input[type=checkbox]').forEach(c => c.onchange = async () => {
    const r = await ctl('rules.set', { rule_id: +c.dataset.id, enabled: c.checked });
    toast(ruleMsg(r, c.checked ? 'rule on' : 'rule off')); loadAppDetail();
  });
  document.querySelectorAll('#appRules [data-del]').forEach(b => b.onclick = async () => {
    await ctl('rules.del', { rule_id: +b.dataset.del }); toast('rule deleted'); loadAppDetail();
  });
}
async function addAppRule(action) {
  const v = $('appRuleDst').value.trim();
  if (!v) return toast('enter a domain or an address');
  const body = { pkg: curApp, action, desc: 'from Apps' };
  if (/^[\d.]+(\/\d+)?$/.test(v) || (v.includes(':') && !v.startsWith('='))) body.dest = v; else body.host = v;
  const r = await ctl('rules.add', body);
  toast(ruleMsg(r, (action === 'allow' ? 'allowed ' : 'blocked ') + v));
  if (r.ok) $('appRuleDst').value = '';
  loadAppDetail();
}
$('btnAppRuleAllow').onclick = () => addAppRule('allow');
$('btnAppRuleDeny').onclick = () => addAppRule('deny');
document.querySelectorAll('#appModeSeg button').forEach(b => b.onclick = async () => {
  const mode = b.dataset.mode;
  const go = async () => {
    const r = await ctl('app.mode', { pkg: curApp, mode });
    toast(r.ok ? 'mode: ' + b.textContent : 'failed: ' + r.error); loadAppDetail();
  };
  if (mode === 'allow' && curApp === 'system') {
    modal(`<h3>Allow all system services?</h3><p>Every privileged process (uid below 10000, including root) gets unrestricted network access.</p>
      <div class="row"><button id="mYes">Allow</button><button id="mNo" class="sec">Cancel</button></div>`);
    $('mYes').onclick = () => { closeModal(); go(); }; $('mNo').onclick = closeModal;
  } else go();
});
$('btnAppClearHist').onclick = async () => {
  const r = await ctl('hist.clear', { pkg: curApp });
  toast(r.ok ? 'history cleared' : 'failed: ' + r.error); loadAppDetail();
};
$('btnAppEvents').onclick = async () => {
  const r = await ctl('monitor', { pkg: curApp, limit: 60 });
  $('appEvents').innerHTML = (r.events || []).reverse().map(evtRow).join('') || '<div class="muted small">no events in the live buffer</div>';
};

/* ---------- monitor ---------- */
$('segMap').onclick = () => setMonView('map');
$('segLive').onclick = () => setMonView('live');
$('segAgg').onclick = () => setMonView('agg');
function setMonView(v) {
  monView = v;
  try { localStorage.setItem('ng_monview', v); } catch (e) {}
  $('segMap').classList.toggle('on', v === 'map');
  $('segLive').classList.toggle('on', v === 'live');
  $('segAgg').classList.toggle('on', v === 'agg');
  $('monTip').style.display = v === 'live' ? '' : 'none';
  $('monList').style.display = v === 'live' ? '' : 'none';
  $('aggList').style.display = v === 'agg' ? '' : 'none';
  $('btnMonPause').style.display = v === 'map' ? 'none' : '';
  $('btnMonClear').style.display = v === 'map' ? 'none' : '';
  $('monCount').style.display = v === 'map' ? 'none' : '';
  $('vizView').classList.toggle('hidden', v !== 'map');
  if (window.vizShow) window.vizShow(v === 'map');
  if (v === 'agg') refreshAgg();
}
async function refreshAgg() {
  const r = await ctl('monitor.agg', {});
  $('aggList').innerHTML = (r.aggs || []).map(a => {
    const act = Date.now() - a.last_ms < 15000;
    const tops = (a.top || []).filter(t => t.c > 0).slice(0, 5).map(t => `<span class="chip">${esc(t.d)} ×${t.c}</span>`).join('');
    return `<div class="card aggrow"><div class="row">
      <div><span class="dot ${act ? 'act' : 'off'}"></span><a class="applink" data-open="${esc(a.pkg)}">${esc(labelOf(a.pkg))}</a>
      <span class="muted small">uid ${a.uid} · ${esc(a.comm)}</span></div>
      <div class="small">${a.n} events · <span class="err">${a.denied} denied</span> · ${a.allowed} ok · ${relTime(a.last_ms)}</div></div>
      <div class="chips">${tops || '<span class=muted>no destination detail</span>'}</div></div>`;
  }).join('') || '<div class="card muted">no activity recorded yet — use the phone a bit</div>';
  document.querySelectorAll('#aggList [data-open]').forEach(b => b.onclick = () => openApp(b.dataset.open));
}
function evtBadge(e) {
  if (e.reason === 'dnsq') {
    const m = { learn: ['ok', 'DNS ✓ rule'], open: ['acc', 'DNS'], app: ['ok', 'DNS'], refuse: ['err', 'DNS refused'], ask: ['warn', 'DNS ask'] }[e.dns] || ['acc', 'DNS'];
    return badge(m[0], m[1]);
  }
  if (e.reason === 'deny') return badge('err', 'blocked');
  if (e.reason === 'allow') return badge('ok', 'allowed');
  if (e.reason === 'monitor') return badge('acc', 'pass');
  return badge('muted', esc(e.reason));
}
function evtRow(e, ei) {
  const dst = e.host || e.ip || '?';
  const proto = e.reason === 'dnsq' ? (e.qtype === 28 ? 'AAAA' : e.qtype === 1 ? 'A' : 'q' + e.qtype)
              : e.proto === 6 ? 'tcp' : e.proto === 17 ? 'udp' : 'p' + e.proto;
  return `<div class="card evrow"><div class="row tight">
      <div class="ell"><a class="applink" data-open="${esc(e.pkg)}">${esc(labelOf(e.pkg) || ('uid:' + e.uid))}</a>
        <span class="muted small">${esc(e.comm || '')}</span></div>
      <div>${evtBadge(e)} ${e.rule_id ? '<span class="muted small">r' + e.rule_id + '</span>' : ''}</div></div>
      <div class="row tight"><span class="mono small ell">${esc(dst)}${e.reason !== 'dnsq' && e.port ? ':' + e.port : ''} <span class="muted">${proto}${e.host && e.ip && e.reason !== 'dnsq' ? ' · ' + esc(e.ip) : ''}</span></span>
      <span class="muted small nowrap">${new Date(e.ts).toLocaleTimeString()}${ei !== undefined ? ` <button class="mini" data-i="${ei}" title="Details">ⓘ</button>` : ''}</span></div></div>`;
}
let lastGoto = 0;
async function pollMonitor() {
  const vis = $('tab-monitor').classList.contains('on');
  const p = await ctl('prompts');
  if (p.prompts) renderPrompts(p.prompts);
  if (p.goto && p.goto.id !== lastGoto) { /* Details in a notification */
    lastGoto = p.goto.id;
    closeModal();
    if (p.goto.pkg) openApp(p.goto.pkg); else showTab('status');
  } else if ($('tab-apps').classList.contains('on') && curApp) {
    loadAsks();
  }
  if (!vis || monPaused || monView !== 'live') return;
  const r = await ctl('monitor', { since: monSince, limit: 150 });
  const evs = r.events || [];
  if (evs.length) {
    monSince = Math.max(...evs.map(e => e.ts));
    monSeen = evs.slice().reverse().concat(monSeen).slice(0, 300);
    renderMonitor();
  }
}
function renderMonitor() {
  $('monCount').textContent = monSeen.length ? `${monSeen.length} shown` : '';
  $('monList').innerHTML = monSeen.map((e, i) => evtRow(e, i)).join('');
  document.querySelectorAll('#monList [data-i]').forEach(b => b.onclick = () => showEventDetails(monSeen[+b.dataset.i]));
  document.querySelectorAll('#monList [data-open]').forEach(b => b.onclick = () => openApp(b.dataset.open));
}
function hexdump(hex) {
  if (!hex) return '<span class="muted">no payload captured</span>';
  const b = [];
  for (let i = 0; i < hex.length; i += 2) b.push(parseInt(hex.substr(i, 2), 16));
  let out = '<table class="hex">';
  for (let o = 0; o < b.length; o += 16) {
    const ch = b.slice(o, o + 16);
    out += `<tr><td class="muted">${o.toString(16).padStart(4, '0')}</td><td>${ch.map(x => x.toString(16).padStart(2, '0')).join(' ')}</td><td>${esc(ch.map(x => x >= 32 && x < 127 ? String.fromCharCode(x) : '.').join(''))}</td></tr>`;
  }
  return out + '</table>';
}
function showEventDetails(e) {
  if (!e) return;
  const why = e.reason === 'deny' ? 'Blocked: no matching allow rule, or an explicit block'
            : e.reason === 'allow' ? 'Allowed' + (e.rule_id ? ' by rule r' + e.rule_id : ' by the app mode')
            : e.reason === 'dnsq' ? `DNS lookup — gate verdict: <b>${esc(e.dns)}</b>` : esc(e.reason);
  modal(`<h3>Event</h3>
    <p class="small">${new Date(e.ts).toLocaleString()} · <b>${esc(e.pkg || ('uid:' + e.uid))}</b> ${e.comm ? `(${esc(e.comm)})` : ''}<br>
    ${esc(e.host || '')} ${e.ip ? esc(e.ip) : ''}${e.port ? ':' + e.port : ''}<br>${why}</p>
    ${e.pay ? '<div class="hint"><b>DNS query bytes</b></div>' + hexdump(e.pay) : ''}
    <div class="row"><button id="mOpen">Open app</button><button class="sec" id="mClose">Close</button></div>`);
  $('mClose').onclick = closeModal;
  $('mOpen').onclick = () => { closeModal(); openApp(e.pkg); };
}
function renderPrompts(list) {
  const el = $('promptList');
  el.innerHTML = list.length ? list.map(p => `<div class="prompt"><div><b>${esc(labelOf(p.pkg))}</b> wants <span class="mono">${esc(p.host)}</span>
    <span class="muted small">${Math.round(p.age_ms / 1000)} s</span></div>
    <div class="chips"><button class="mini ok" data-p="${p.id}" data-d="allow" data-r="host">Allow ${esc(p.host)}</button>
    ${domainOf(p.host) !== p.host ? `<button class="mini ok" data-p="${p.id}" data-d="allow" data-r="domain">Allow *.${esc(domainOf(p.host))}</button>` : ''}
    <button class="mini acc" data-p="${p.id}" data-d="allow" data-r="once">1 hour</button>
    <button class="mini err" data-p="${p.id}" data-d="deny" data-r="host">Block</button>
    <button class="mini sec" data-p="${p.id}" data-d="deny" data-r="once">Not now</button></div></div>`).join('') : 'none';
  el.querySelectorAll('button').forEach(b => b.onclick = async () => {
    const r = await ctl('prompts.answer', { id: +b.dataset.p, decision: b.dataset.d, remember: b.dataset.r });
    toast(r.ok ? (b.dataset.d === 'allow' ? 'allowed' : 'blocked') : 'failed: ' + r.error);
    const q = await ctl('prompts'); renderPrompts(q.prompts || []);
  });
  $('promptBadge').textContent = list.length ? ` (${list.length})` : '';
}
$('btnMonPause').onclick = e => { monPaused = !monPaused; e.target.textContent = monPaused ? 'Resume' : 'Pause'; };
$('btnMonClear').onclick = () => { monSeen = []; renderMonitor(); };
$('btnPromptRefresh').onclick = async () => { const p = await ctl('prompts'); renderPrompts(p.prompts || []); };

/* ---------- rules tab ---------- */
let ruleRows = [], ruleModes = [], ruleFilter = 'all';
let ruleOrder = { by: 'app', rev: false };
try { ruleOrder = { ...ruleOrder, ...JSON.parse(localStorage.getItem('ng_rulesort') || '{}') }; } catch (e) {}
const ruleApp = pkg => pkg === '*' ? 'All apps' : !pkg ? 'Any app' : pkg === 'system' ? 'System services'
  : pkg.startsWith('uid:') ? uidName(+pkg.slice(4)) : labelOf(pkg);
const isOff = r => r.enabled === false;
/* 2001:4860:4860:0000:0000:0000:0000:8888 -> 2001:4860:4860::8888 */
function ip6Short(d) {
  const [a, len] = d.split('/');
  const g = a.split(':').map(x => x.replace(/^0+(?=.)/, '').toLowerCase());
  if (g.length !== 8 || g.includes('')) return d;
  let s = g.join(':');
  const run = [...s.matchAll(/\b0(?::0)+\b/g)].sort((x, y) => y[0].length - x[0].length)[0];
  if (run) s = s.slice(0, run.index).replace(/:$/, '') + '::' + s.slice(run.index + run[0].length).replace(/^:/, '');
  return s + (len ? '/' + len : '');
}
const ruleDst = r => r.kind === 'host' ? r.host : ip6Short(r.dest);
/* a long name wraps after a dot or colon, not inside a word */
const brk = s => esc(s).replace(/[.:/]/g, '$&<wbr>');
const cmpText = (a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' });
const cmpDst = (a, b) => cmpText(ruleDst(a).replace(/^=/, ''), ruleDst(b).replace(/^=/, '')) || a.rule_id - b.rule_id;
const RULE_SORTS = {
  app: { dir: ['A–Z', 'Z–A'], cmp: (a, b) => cmpText(ruleApp(a.pkg), ruleApp(b.pkg)) || cmpText(a.pkg, b.pkg) },
  dest: { dir: ['A–Z', 'Z–A'], cmp: cmpDst },
  used: { dir: ['latest first', 'oldest first'], cmp: (a, b) => (b.last_hit_ms || 0) - (a.last_hit_ms || 0) },
  hits: { dir: ['most first', 'fewest first'], cmp: (a, b) => (b.hits || 0) - (a.hits || 0) },
  new: { dir: ['newest first', 'oldest first'], cmp: (a, b) => b.rule_id - a.rule_id }, /* ids only grow */
};
if (!RULE_SORTS[ruleOrder.by]) ruleOrder.by = 'app';

async function loadRules() {
  const dump = await ctl('rules');
  if (dump.ok === false) {
    if (!ruleRows.length) $('ruleList').innerHTML = `<div class="card err">${esc(dump.error || 'daemon not reachable')}</div>`;
    return;
  }
  const apps = dump.apps || [], mode = {};
  apps.forEach(a => { if (a.action) mode[a.pkg] = a.action; });
  ruleRows = [
    ...apps.flatMap(a => (a.hosts || []).map(h => ({ kind: 'host', pkg: a.pkg, ...h }))),
    ...(dump.ip_rules || []).map(r => ({ kind: 'ip', ...r, pkg: r.pkg || (r.uid !== undefined ? 'uid:' + r.uid : '') })),
  ];
  ruleRows.forEach(r => { r.mode = mode[r.pkg]; });
  const having = new Set(ruleRows.map(r => r.pkg));
  ruleModes = apps.filter(a => a.action && !having.has(a.pkg));
  renderRules();
  await fetchLabels([...having, ...ruleModes.map(a => a.pkg)]);
  renderRules();
}
function rulePort(r) {
  const proto = r.proto ? { 6: 'tcp', 17: 'udp' }[r.proto] || 'proto ' + r.proto : '';
  return r.port ? 'port ' + r.port + (proto ? '/' + proto : '') : proto;
}
function ruleText(r) {
  return [rulePort(r),
          r.expires_ms ? 'until ' + new Date(r.expires_ms).toLocaleString([], { dateStyle: 'short', timeStyle: 'short' }) : '',
          r.once_hits ? `once ${r.hits || 0}/${r.once_hits}` : r.hits ? `${r.hits.toLocaleString()} hit${r.hits > 1 ? 's' : ''}` : '',
          r.last_hit_ms ? relTime(r.last_hit_ms) : 'never used',
          'r' + r.rule_id, r.desc ? `“${r.desc}”` : ''].filter(Boolean);
}
function ruleRow(r, app) {
  return `<div class="rrow ${isOff(r) ? 'off' : ''}">
    <div class="grow">
      <button class="rdst mono" data-edit="${r.rule_id}" title="Edit or delete this rule">${brk(ruleDst(r))}</button>
      ${app}
      <div class="rmeta">${badge(r.action === 'allow' ? 'ok' : r.action === 'deny' ? 'err' : 'warn', esc(r.action))}${
        isOff(r) ? badge('muted', 'off') : ''}<span>${ruleText(r).map(esc).join(' · ')}</span></div>
    </div>
    <label class="switch" title="On / off (keeps statistics)"><input type="checkbox" role="switch" aria-label="${esc(ruleDst(r))}" ${isOff(r) ? '' : 'checked'} data-id="${r.rule_id}"/></label></div>`;
}
const ruleOpen = pkg => pkg && pkg !== '*' ? `data-open="${esc(pkg)}"` : '';
function renderRules() {
  const terms = $('ruleSearch').value.toLowerCase().split(/\s+/).filter(Boolean);
  const hit = (...s) => { const t = s.join('\n').toLowerCase(); return terms.every(w => t.includes(w)); };
  const found = ruleRows.filter(r => hit(ruleApp(r.pkg), r.pkg, r.host || r.dest, ruleDst(r), rulePort(r), 'r' + r.rule_id, r.desc || ''));
  const kinds = { all: () => true, allow: r => !isOff(r) && r.action === 'allow', deny: r => !isOff(r) && r.action === 'deny', off: isOff };
  document.querySelectorAll('#ruleFlt button').forEach(b => {
    b.classList.toggle('on', b.dataset.f === ruleFilter);
    b.textContent = `${b.dataset.f[0].toUpperCase()}${b.dataset.f.slice(1)} ${found.filter(kinds[b.dataset.f]).length}`;
  });
  const { cmp, dir } = RULE_SORTS[ruleOrder.by], sign = ruleOrder.rev ? -1 : 1;
  $('ruleSort').value = ruleOrder.by;
  $('ruleDir').textContent = dir[+ruleOrder.rev];
  const rows = found.filter(kinds[ruleFilter]).sort((a, b) => sign * cmp(a, b) || cmpDst(a, b));
  const total = ruleRows.length;
  $('ruleCounts').textContent = rows.length < total ? `${rows.length} of ${total}` : `${total} rule${total === 1 ? '' : 's'}`;

  let html;
  if (ruleOrder.by === 'app') {
    const groups = new Map();
    rows.forEach(r => groups.set(r.pkg, [...(groups.get(r.pkg) || []), r]));
    html = [...groups].map(([pkg, rs]) => {
      const name = ruleApp(pkg), m = MODE_TXT[rs[0].mode];
      const sub = pkg === '*' ? 'DNS block for every app' : !pkg ? 'address rules for every app' : name === pkg || pkg === 'system' || pkg.startsWith('uid:') ? '' : pkg;
      return `<div class="card rgroup"><div class="rapp">${iconImg(pkg)}<div class="grow">
        <a class="applink" ${ruleOpen(pkg)}>${brk(name)}</a>${sub ? `<div class="muted small">${brk(sub)}</div>` : ''}</div>${m ? badge(m[0], m[1], 'mode of the app') : ''}</div>
        ${rs.map(r => ruleRow(r, '')).join('')}</div>`;
    }).join('');
  } else {
    /* the same name on two apps (a debug build): say which is which */
    const same = {};
    new Set(ruleRows.map(r => r.pkg)).forEach(p => { same[ruleApp(p)] = (same[ruleApp(p)] || 0) + 1; });
    html = rows.length ? `<div class="card rgroup">${rows.map(r => {
      const name = ruleApp(r.pkg);
      return ruleRow(r, `<div class="rby">${iconImg(r.pkg, 'tiny')}<a class="applink" ${ruleOpen(r.pkg)}>${brk(name)}${same[name] > 1 ? ` <span class="muted">${brk(r.pkg)}</span>` : ''}</a></div>`);
    }).join('')}</div>` : '';
  }
  if (!rows.length)
    html = total ? '<div class="card muted">no rule matches <button class="mini sec" id="ruleReset">show all</button></div>'
                 : '<div class="card muted">no rules yet — create them from the Apps tab.</div>';
  /* an app can be open or closed as a whole and have no rule to show above */
  const modes = ruleModes.filter(a => hit(ruleApp(a.pkg), a.pkg) &&
    (ruleFilter === 'all' || (ruleFilter === 'allow' ? a.action === 'allow' : ruleFilter === 'deny' && (a.action === 'deny' || a.action === 'kill'))));
  if (modes.length)
    html += `<div class="card"><b>Apps with a mode and no rules</b>${Object.keys(MODE_TXT).map(k => {
      const as = modes.filter(a => a.action === k).sort((a, b) => cmpText(ruleApp(a.pkg), ruleApp(b.pkg)));
      return as.length ? `<div class="rmodes">${badge(MODE_TXT[k][0], MODE_TXT[k][1])}${as.map(a => `<a class="chip applink" ${ruleOpen(a.pkg)} title="${esc(a.pkg)}">${brk(ruleApp(a.pkg))}</a>`).join('')}</div>` : '';
    }).join('')}</div>`;
  $('ruleList').innerHTML = html;
}
$('ruleSearch').oninput = renderRules;
$('ruleFlt').onclick = e => { const b = e.target.closest('[data-f]'); if (b) { ruleFilter = b.dataset.f; renderRules(); } };
function setRuleOrder(by, rev) {
  ruleOrder = { by, rev };
  try { localStorage.setItem('ng_rulesort', JSON.stringify(ruleOrder)); } catch (e) {}
  renderRules();
}
$('ruleSort').onchange = e => setRuleOrder(e.target.value, false);
$('ruleDir').onclick = () => setRuleOrder(ruleOrder.by, !ruleOrder.rev);
/* app names open the app through the document's own [data-open] handler */
$('ruleList').onclick = e => {
  if (e.target.id === 'ruleReset') { $('ruleSearch').value = ''; ruleFilter = 'all'; return renderRules(); }
  const b = e.target.closest('[data-edit]');
  if (b) ruleForm(ruleRows.find(r => r.rule_id === +b.dataset.edit));
};
$('ruleList').onchange = async e => {
  if (!e.target.dataset.id) return;
  const on = e.target.checked, r = await ctl('rules.set', { rule_id: +e.target.dataset.id, enabled: on });
  toast(ruleMsg(r, on ? 'rule on' : 'rule off')); loadRules();
};
$('btnAddRule').onclick = () => ruleForm(null);
$('btnExport').onclick = async () => {
  const r = await ctl('rules');
  modal(`<h3>Export policy</h3><p class="muted small">Also saved on-device at /data/adb/netgate_ksu/policy.json.</p>
    <textarea id="expTa" readonly rows="12">${esc(JSON.stringify(r, null, 1))}</textarea>
    <div class="row"><button class="sec" id="mCopy">Copy</button><button id="mClose">Close</button></div>`);
  $('mCopy').onclick = () => { navigator.clipboard && navigator.clipboard.writeText($('expTa').value); toast('copied'); };
  $('mClose').onclick = closeModal;
};
$('btnImport').onclick = () => {
  modal(`<h3>Import policy (replaces current)</h3>
    <p class="muted small">Paste an Export-format JSON document. Existing rules are replaced.</p>
    <textarea id="impTa" rows="12" placeholder='{"version":3,...}'></textarea>
    <div class="row"><button id="impGo">Import &amp; apply</button><button class="sec" id="mClose2">Cancel</button></div>`);
  $('mClose2').onclick = closeModal;
  $('impGo').onclick = async () => {
    const r = await ctl('rules.import', $('impTa').value.replace(/\n/g, ' '));
    toast(r.ok ? 'policy imported' + (r.left_out ? ` · ${r.left_out} rule${r.left_out > 1 ? 's' : ''} left out: they name only a uid, which may be another app's now` : '') : 'import failed: ' + (r.error || '?'));
    closeModal(); loadRules();
  };
};

/* rule editor: create (null) or edit (rule row) */
async function ruleForm(existing) {
  let what;
  if (existing) {
    what = `<div class="mono rwhat">${brk(ruleDst(existing))}</div>
    <div class="muted small">${brk(ruleApp(existing.pkg))}${existing.pkg && ruleApp(existing.pkg) !== existing.pkg ? ' · ' + brk(existing.pkg) : ''}</div>
    <div class="muted small">${ruleText(existing).slice(0, existing.desc ? -1 : undefined).map(esc).join(' · ')}</div>`;
  } else {
    const pkgs = await ctl('packages');
    const list = (pkgs.packages || []).slice().sort((a, b) => labelOf(a.pkg).localeCompare(labelOf(b.pkg)));
    const opts = ['system', ...list.map(p => p.pkg)].map(p => `<option value="${esc(p)}">${esc(p === 'system' ? 'System services' : labelOf(p) + (labels[p] ? ' — ' + p : ''))}</option>`).join('');
    what = `<label class="fld">App<select id="rfPkg"><option value="">(any app — address rules only)</option><option value="*">★ All apps — block a domain (DNS)</option>${opts}</select></label>
    <label class="fld">Type<select id="rfKind"><option value="host">domain (via the DNS gate)</option><option value="ip">IP / CIDR</option></select><div class="hint" id="rfKindHint"></div></label>
    <label class="fld">Destination<input id="rfDst" placeholder="example.com, =exact.example.com, 1.2.3.4"/></label>
    <div class="grid2"><label class="fld">Proto (6 tcp, 17 udp)<input id="rfProto" placeholder="any"/></label>
    <label class="fld">Port<input id="rfPort" placeholder="any"/></label></div>`;
  }
  const t = existing ? (existing.expires_ms ? 'window' : (existing.once_hits ? 'once' : 'forever')) : 'forever';
  modal(`<h3>${existing ? 'Edit' : 'New'} rule</h3>${what}
    <label class="fld">Action<select id="rfAct" ${existing && existing.pkg === '*' ? 'disabled' : ''}>${['allow', 'deny', 'ask'].map(a => `<option ${existing && existing.action === a ? 'selected' : ''}>${a}</option>`).join('')}</select></label>
    <label class="fld">Lifetime<select id="rfT"><option value="forever" ${t === 'forever' ? 'selected' : ''}>forever</option><option value="once" ${t === 'once' ? 'selected' : ''}>hit budget</option><option value="window" ${t === 'window' ? 'selected' : ''}>for a time</option></select></label>
    <label class="fld" id="rfOnceBox">Allow N connection(s)<input id="rfOnce" type="number" min="1" value="${existing?.once_hits || 1}"/></label>
    <label class="fld" id="rfWinBox">Valid for (minutes)<input id="rfMin" type="number" min="1" value="${existing?.expires_ms > Date.now() ? Math.ceil((existing.expires_ms - Date.now()) / 60000) : 60}"/></label>
    <label class="fld">Description<input id="rfDesc" placeholder="why this rule exists" value="${esc(existing?.desc || '')}"/></label>
    <div class="hint err" id="rfErr" style="display:none"></div>
    <div class="row"><button id="rfSave">Save</button>${existing ? '<button class="err" id="rfDel">Delete</button>' : ''}<button class="sec" id="mClose3">Cancel</button></div>`);
  const selT = $('rfT');
  const sync = () => { $('rfOnceBox').style.display = selT.value === 'once' ? '' : 'none'; $('rfWinBox').style.display = selT.value === 'window' ? '' : 'none'; };
  selT.onchange = sync; sync();
  /* domain rules are per-app; "any app" can only match by address, so keep the
   * Type select honest instead of letting Save fail with "host rule needs pkg" */
  const selPkg = $('rfPkg'), selKind = $('rfKind'), selAct = $('rfAct');
  const rfErr = msg => { const e = $('rfErr'); e.textContent = msg || ''; e.style.display = msg ? '' : 'none'; };
  let forced = false;
  const syncKind = () => {
    const v = selPkg.value, global = v === '*', anyApp = v === '';
    const hostOpt = selKind.querySelector('option[value="host"]'), ipOpt = selKind.querySelector('option[value="ip"]');
    hostOpt.disabled = anyApp;   /* "any app" = address (IP/CIDR) only */
    ipOpt.disabled = global;     /* "all apps DNS block" = domain only */
    if (anyApp && selKind.value === 'host') { selKind.value = 'ip'; forced = true; }
    else if (!anyApp && forced) { selKind.value = 'host'; forced = false; } /* an app was picked: back to the usual type */
    if (global && selKind.value === 'ip') selKind.value = 'host';
    if (global) { selAct.value = 'deny'; selAct.disabled = true; } else selAct.disabled = false;
    $('rfKindHint').innerHTML = global
      ? '<span class="warn"><b>Blocks the DNS lookup of this domain for every app</b> (it never resolves through the gate).</span> It does NOT stop an app that connects straight to an IP, uses its own DoH/DoQ, or a cached address — for those block the address with an IP / CIDR rule.'
      : anyApp ? 'For “any app” only IP / CIDR rules exist. To block a domain for every app, choose “All apps — block a domain (DNS)”.'
      : selKind.value === 'host' ? 'Matches the name and its subdomains; =name matches exactly.' : '';
  };
  if (!existing) { selPkg.onchange = syncKind; selKind.addEventListener('change', () => { forced = false; syncKind(); }); syncKind(); }
  else $('rfDel').onclick = async e => {
    if (!e.target.dataset.sure) { e.target.dataset.sure = 1; e.target.textContent = 'Really delete?'; return; }
    const r = await ctl('rules.del', { rule_id: existing.rule_id });
    if (!r.ok) return rfErr('Could not delete: ' + (r.error || 'unknown error'));
    toast('rule deleted'); closeModal(); loadRules();
  };
  $('mClose3').onclick = closeModal;
  $('rfSave').onclick = async () => {
    rfErr('');
    const body = { action: $('rfAct').value };
    if ($('rfDesc').value) body.desc = $('rfDesc').value;
    const lt = selT.value;
    body.once_hits = lt === 'once' ? (+$('rfOnce').value || 1) : 0;
    if (lt === 'window') body.ttl_ms = (+$('rfMin').value || 60) * 60000; else body.expires_ms = 0;
    let r;
    if (existing) { body.rule_id = existing.rule_id; r = await ctl('rules.set', body); }
    else {
      const pkg = $('rfPkg').value, dst = $('rfDst').value.trim();
      if (!dst) { rfErr('Enter a destination — a domain, or an IP / CIDR.'); return; }
      if (pkg === '*') {           /* all-apps DNS blocklist: domain + deny */
        body.pkg = '*'; body.action = 'deny'; body.host = dst;
      } else {
        if (!pkg && $('rfKind').value === 'host') {
          rfErr('A domain rule needs an app. To block a domain for every app, choose “All apps — block a domain (DNS)”; “any app” here takes IP / CIDR rules.');
          return;
        }
        if (pkg) body.pkg = pkg;
        if ($('rfProto').value) body.proto = +$('rfProto').value;
        if ($('rfPort').value) body.port = +$('rfPort').value;
        if ($('rfKind').value === 'host') body.host = dst; else body.dest = dst;
      }
      r = await ctl('rules.add', body);
    }
    if (r.ok) { toast(ruleMsg(r, existing ? 'rule updated' : 'rule created')); closeModal(); loadRules(); }
    else { rfErr('Could not save: ' + (r.error || 'unknown error')); toast('failed: ' + (r.error || '?')); }
  };
}

/* ---------- settings tab ---------- */
async function loadSettings() {
  const r = await ctl('rules');
  if (r.ok === false) return;
  $('selDefault').value = r.default;
  $('inUpstream').value = (r.upstream_dns || []).join(', ');
  $('inUpNet').checked = !!r.upstream_network;
  showUpstreamNow();
  $('inDnsOpen').checked = r.dns_open_default !== false;
  $('inTimeout').value = r.prompt_timeout_ms;
  $('inTimeoutAllow').checked = !!r.on_timeout_allow;
  $('inLearnFloor').value = r.learn_floor_s ?? 3600;
  $('selNotify').value = r.notify || 'all';
  $('inCard').checked = r.status_card !== false;
}
async function showUpstreamNow() {
  const s = await ctl('status');
  const d = (s && s.dns) || {};
  const co = (s && s.companion) || {};
  $('compNow').innerHTML = !co.installed ? '<span class="warn">The NetGate companion app is not installed: no notifications. Install the module again to get it back.</span>'
    : co.error ? `<span class="warn">Companion app: ${esc(co.error)}</span>` : 'Companion app: installed';
  const act = (d.active || []).join(', ') || 'none';
  let why = d.source === 'network' ? `from ${d.net_iface || 'the network'}` : 'the list below';
  if (d.upstream_network && d.source !== 'network')
    why += d.net_error ? ` — network DNS not available: ${d.net_error}` : ' — looking up the network\'s servers';
  $('upNow').textContent = `In use now: ${act} (${why})`;
}
$('inUpNet').onchange = () => { $('upNow').textContent = 'Save + apply to switch'; };
$('btnSaveCfg').onclick = async () => {
  const body = { default: $('selDefault').value,
                 prompt_timeout_ms: +$('inTimeout').value || 60000,
                 on_timeout_allow: $('inTimeoutAllow').checked,
                 learn_floor_s: +$('inLearnFloor').value || 0,
                 upstream_dns: $('inUpstream').value.split(',').map(s => s.trim()).filter(Boolean),
                 upstream_network: $('inUpNet').checked,
                 notify: $('selNotify').value, status_card: $('inCard').checked,
                 dns_open_default: $('inDnsOpen').checked };
  const r = await ctl('config.set', body);
  toast(r.ok ? 'config saved + applied' : 'failed: ' + r.error);
  if (r.ok) setTimeout(showUpstreamNow, 2500); /* the network lookup takes a moment */
};
const FLAG_HINTS = {
  WEBUI_ACTIVITY: 'the app that opens this WebUI from Action (an am start component)',
  BOOT_MODE: 'early = the firewall starts with the system (Magisk); late = airplane-first boot for root that arrives after the UI (KernelSU late-load); auto picks by root manager. Next boot.',
  AUTO_START: 'run the whole pipeline when GhostLock/BakaSU finish late-load',
  AUTO_MOUNT: 'establish the tmpfs shadow of settings files (this is what guarantees boot-in-airplane). Late boot only.',
  AUTO_FIREWALL: 'start enforcement (eBPF + chains + DNS gate). Without it the module only mounts the shadow.',
  AUTO_UNLOCK: 'after the firewall is up, restore radios to the desired state. Off = stay in airplane until you toggle in this UI. Late boot only.',
  ALLOW_RESTORE: 'emergency brake: even with AUTO_UNLOCK, next boot stays in airplane. Late boot only.',
  FORCE_IMS_DISABLE: 'keep vendor IMS/data-bearer awake logic quiet while shadowed (recommended)',
};
async function loadFlags() {
  const r = await ctl('flags');
  const f = r.flags || {};
  const head = k => `<div title="${esc(FLAG_HINTS[k] || '')}"><b>${esc(k)}</b>
      <div class="hint">${esc(FLAG_HINTS[k] || 'custom flag')}</div></div>`;
  $('confFlags').innerHTML = Object.keys(f).map(k => k === 'BOOT_MODE'
    ? `<div class="row">${head(k)}<select id="selBootMode">${['auto', 'early', 'late'].map(v =>
        `<option${f[k] === v ? ' selected' : ''}>${v}</option>`).join('')}</select></div>`
    : f[k] !== '0' && f[k] !== '1' /* a value of its own (WEBUI_ACTIVITY): shown, edited in the file */
    ? `<div class="row">${head(k)}<code class="flagval">${esc(f[k])}</code></div>`
    : `<div class="row">${head(k)}
      <label class="sw"><input type="checkbox" data-k="${esc(k)}" ${f[k] === '1' ? 'checked' : ''}/><span>${f[k] === '1' ? 'on' : 'off'}</span></label></div>`).join('')
    + '<div class="hint">Flag changes are written to config/module.conf and take effect on the next autostart.</div>';
  const sb = $('selBootMode');
  if (sb) sb.onchange = async () => {
    await ctl('flags.set', { key: 'BOOT_MODE', value: sb.value });
    toast('BOOT_MODE → ' + sb.value + ' (next boot)');
  };
  document.querySelectorAll('#confFlags input').forEach(c => c.onchange = async () => {
    await ctl('flags.set', { key: c.dataset.k, value: c.checked ? '1' : '0' });
    toast(c.dataset.k + ' → ' + (c.checked ? '1' : '0') + ' (next boot)');
  });
}
$('btnFactory').onclick = () => {
  modal(`<h3>Factory reset</h3>
    <p>This restores the <b>full-protection default</b>:</p>
    <ul class="small">
      <li>policy → shipped minimum (system hosts only, deny default, enforce)</li>
      <li>monitor, history, statistics, open addresses, prompts → cleared</li>
      <li>WiFi + LTE → off, airplane mode → ON (and becomes the saved desired state)</li>
    </ul>
    <div class="row"><button id="mFacYes" class="danger">Yes, reset</button>
    <button id="mFacNo" class="sec">Cancel</button></div>`);
  $('mFacNo').onclick = closeModal;
  $('mFacYes').onclick = async () => {
    closeModal(); toast('factory reset…');
    const r = await ctl('factory.reset');
    toast(r && r.ok ? 'reset done — radios off, airplane on' : 'reset failed: ' + (r && r.error || '?'));
    setTimeout(loadStatus, 800);
  };
};
$('btnLog').onclick = async () => {
  const r = await ctl('log');
  $('logOut').textContent = (r.lines || []).join('\n') || '(empty)';
};

/* ---------- boot ---------- */
document.addEventListener('click', e => {
  const a = e.target.closest('a.applink[data-open]');
  if (a && !a.onclick) openApp(a.dataset.open);
});
if (HTTP && !TOKEN) {
  $('statusCard').innerHTML =
    '<div class="row"><div>Open with the daemon token:<br><code>http://127.0.0.1:50240/?t=$(cat /data/adb/netgate_ksu/api.token)</code></div></div>';
}
loadStatus(); setMonView(localStorage.getItem('ng_monview') || 'map'); pollMonitor();
setInterval(pollMonitor, 2500);
/* back on screen, perhaps through Details: do not wait for the next poll */
document.addEventListener('visibilitychange', () => { if (!document.hidden) pollMonitor(); });
window.addEventListener('focus', pollMonitor);
setInterval(() => {
  const vis = id => $('tab-' + id).classList.contains('on');
  if (vis('status')) loadStatus();
  if (vis('monitor') && monView === 'agg' && !monPaused) refreshAgg();
}, 6000);
