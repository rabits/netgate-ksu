/* NetGate WebUI — talks to netgated via ksu.exec + netgatectl. */
const MOD = '/data/adb/netgate_ksu';
const BIN = '/data/adb/modules/netgate_ksu/bin/netgated';

function shq(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }
function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  setTimeout(() => { el.style.display = 'none'; }, 2600);
}
function exec(cmd) {
  return new Promise((resolve, reject) => {
    if (typeof ksu === 'undefined') { resolve({ errno: 0, stdout: '', stderr: 'no ksu bridge' }); return; }
    const cb = 'cb_' + Date.now() + '_' + Math.random().toString(36).slice(2);
    window[cb] = (errno, stdout, stderr) => { resolve({ errno, stdout, stderr }); delete window[cb]; };
    try { ksu.exec(cmd, '{}', cb); } catch (e) { reject(e); delete window[cb]; }
  });
}
async function ctl(method, body) {
  const cmd = body
    ? `${BIN} ctl ${method} ${shq(body)}`
    : `${BIN} ctl ${method}`;
  const r = await exec(cmd);
  try { return JSON.parse(r.stdout); } catch (e) { return { error: 'no-data', raw: r.stdout || r.stderr }; }
}
function badge(cls, txt) { return `<span class="badge ${cls}">${txt}</span>`; }

/* ---------- tabs ---------- */
document.querySelectorAll('nav button').forEach(b => {
  b.onclick = () => {
    document.querySelectorAll('nav button').forEach(x => x.classList.remove('on'));
    document.querySelectorAll('main section').forEach(x => x.classList.remove('on'));
    b.classList.add('on');
    document.getElementById('tab-' + b.dataset.tab).classList.add('on');
    if (b.dataset.tab === 'apps') loadApps();
    if (b.dataset.tab === 'settings') loadSettings();
    if (b.dataset.tab === 'status') loadStatus();
  };
});

/* ---------- status ---------- */
async function loadStatus() {
  const st = await ctl('status');
  const card = document.getElementById('statusCard');
  const gb = document.getElementById('globalBadges');
  if (st.error) { card.innerHTML = '<span class="muted">netgated not reachable — run action.sh start</span>'; gb.innerHTML = ''; return; }
  const fw = st.fw || {}, rd = st.radio || {}, mt = st.mounts || {};
  const att = st.attach_mask === 31;
  gb.innerHTML =
    badge(st.mode === 'enforce' ? 'ok' : 'warn', st.mode === 'enforce' ? 'ENFORCE' : 'MONITOR') +
    badge(fw.anchor_v4 && fw.anchor_v6 && att ? 'ok' : 'err', 'firewall ' + (fw.anchor_v4 && fw.anchor_v6 && att ? 'armed' : 'DEGRADED')) +
    badge(mt.all ? 'ok' : 'err', 'persist ' + (mt.all ? 'pinned' : 'OFF')) +
    badge(rd.airplane_on ? 'warn' : 'ok', rd.airplane_on ? 'airplane' : 'net on');
  card.innerHTML = `
    <div class="row"><div>Uptime</div><div>${Math.round((st.uptime_ms || 0) / 1000)}s</div></div>
    <div class="row"><div>Default action</div><div>${st.default}</div></div>
    <div class="row"><div>eBPF attach</div><div class="mono">${att ? 'ok (5/5)' : 'mask ' + st.attach_mask}</div></div>
    <div class="row"><div>DD chains v4/v6</div><div>${fw.v4_chain ? '✔' : '✖'} / ${fw.v6_chain ? '✔' : '✖'}</div></div>
    <div class="row"><div>netd overlay</div><div>${fw.foreign_jumps === 0 ? 'linked-out ✔' : 'jumps:' + (fw.foreign_jumps ?? '?')}</div></div>
    <div class="row"><div>Watches</div><div>anchor fails: ${st.anchor_fails}${st.panic ? badge('err', 'PANIC airplane forced') : ''}</div></div>
    <div class="row"><div>Radio desired</div><div>${rd.desired ? `net:${rd.desired.network_on ? 'on' : 'off'} wifi:${rd.desired.wifi ? 'on' : 'off'} lte:${rd.desired.mobile ? 'on' : 'off'}` : '-'}</div></div>
    <div class="row"><div>SIM</div><div>${rd.sim || '-'}</div></div>`;
  setModeButtons(st);
}
function setModeButtons(st) {
  document.getElementById('btnEnforce').classList.toggle('on', st.mode === 'enforce');
  document.getElementById('btnMonitor').classList.toggle('on', st.mode === 'monitor');
}
document.getElementById('btnEnforce').onclick = async () => { await ctl('mode', '{"mode":"enforce"}'); loadStatus(); };
document.getElementById('btnMonitor').onclick = async () => { await ctl('mode', '{"mode":"monitor"}'); loadStatus(); };
document.getElementById('btnApOn').onclick = async () => { await ctl('radio', '{"what":"airplane","on":true}'); toast('airplane on'); loadStatus(); };
document.getElementById('btnWifiToggle').onclick = async () => { await ctl('radio', '{"what":"wifi","on":true}'); toast('wifi on'); loadStatus(); };
document.getElementById('btnDataToggle').onclick = async () => { await ctl('radio', '{"what":"mobile","on":true}'); toast('lte on'); loadStatus(); };

/* ---------- monitor ---------- */
let monSince = 0, monPaused = false, monSeen = [];

async function pollMonitor() {
  if (monPaused) return;
  const m = await ctl('monitor', 'since=' + monSince);
  if (m.events && m.events.length) {
    for (const e of m.events) {
      if (e.ts > monSince) monSince = e.ts;
      monSeen.unshift(e);
    }
    monSeen = monSeen.slice(0, 400);
    renderMonitor();
  }
  const p = await ctl('prompts');
  renderPrompts(p.prompts || []);
}

function evtBadge(e) {
  if (e.reason === 'deny') return badge('err', 'blocked');
  if (e.reason === 'allow') return badge('ok', 'allowed');
  if (e.reason === 'dns') return badge('warn', 'dns→gate');
  if (e.reason === 'watch') return badge('', 'watched');
  return badge('', e.reason);
}

function renderMonitor() {
  const el = document.getElementById('monList');
  document.getElementById('monCount').textContent = '(' + monSeen.length + ')';
  el.innerHTML = monSeen.slice(0, 60).map((e, i) => `
    <div class="evt">
      <div class="head">
        <span class="pkg">${esc(e.pkg || e.comm || '?')} <span class="muted">uid ${e.uid}</span></span>
        <span>${evtBadge(e)}</span>
      </div>
      <div class="dst">
        <span class="host">${esc(e.host || '-')}</span>
        <span class="ip"> ${esc(e.ip)}:${e.port} ${e.proto === 6 ? 'tcp' : e.proto === 17 ? 'udp' : 'p' + e.proto}</span>
        <span class="muted">${new Date(e.ts).toLocaleTimeString()}</span>
      </div>
      <div class="acts">
        <button class="ok" data-a="app" data-i="${i}">allow app</button>
        ${e.host ? `<button class="ok" data-a="host" data-i="${i}">allow ${esc(shortHost(e.host))}</button>`
                 : `<button class="ok" data-a="ip" data-i="${i}">allow ${esc(e.ip)}</button>`}
        <button class="err" data-a="denyhost" data-i="${i}">deny</button>
      </div>
    </div>`).join('');
  el.querySelectorAll('button[data-a]').forEach(b => {
    b.onclick = async () => {
      const e = monSeen[+b.dataset.i];
      if (!e) return;
      let rule = null;
      const pkg = e.pkg && !e.pkg.startsWith('uid:') ? e.pkg : null;
      if (b.dataset.a === 'app') rule = { pkg: pkg || ('uid:' + e.uid), action: 'allow' };
      if (b.dataset.a === 'host') rule = { pkg: pkg || 'system', host: stripLabel(e.host), action: 'allow' };
      if (b.dataset.a === 'ip') rule = { uid: e.uid, dest: e.ip, action: 'allow' };
      if (b.dataset.a === 'denyhost') rule = { pkg: pkg || 'system', host: stripLabel(e.host || '=' + e.ip), action: 'deny' };
      if (b.dataset.a === 'denyhost' && !e.host) rule = { uid: e.uid, dest: e.ip, action: 'deny' };
      if (!rule) return;
      const r = await ctl('rules.add', JSON.stringify(rule));
      toast(r.ok ? 'rule stored' : 'failed: ' + (r.error || '?'));
    };
  });
}
function shortHost(h) { return h.length > 24 ? '…' + h.slice(-23) : h; }
function stripLabel(h) { const i = h.indexOf('→'); return i > 0 ? h.slice(i + 1) : h; }
function esc(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }

function renderPrompts(list) {
  const el = document.getElementById('promptList');
  if (!list.length) { el.innerHTML = 'none'; return; }
  el.innerHTML = list.map(p => `
    <div class="evt">
      <div class="head"><span class="pkg">${esc(p.pkg || 'uid:' + p.uid)}</span>
        <span class="muted">${p.qtype} ${esc(p.host)}</span></div>
      <div class="acts">
        <button class="ok" data-p="${p.id}" data-d="allow">allow once</button>
        <button class="ok" data-p="${p.id}" data-d="always">always allow</button>
        <button class="err" data-p="${p.id}" data-d="deny">deny</button>
      </div>
    </div>`).join('');
  el.querySelectorAll('button[data-p]').forEach(b => {
    b.onclick = async () => {
      const id = +b.dataset.p, d = b.dataset.d;
      const p = list.find(x => x.id === id);
      if (d === 'always' && p)
        await ctl('rules.add', JSON.stringify({ pkg: p.pkg || 'system', host: p.host, action: 'allow' }));
      await ctl('prompts.answer', JSON.stringify({ id, decision: d === 'deny' ? 'deny' : 'allow' }));
      toast('decided');
    };
  });
}

document.getElementById('btnMonPause').onclick = e => {
  monPaused = !monPaused;
  e.target.classList.toggle('on', monPaused);
  e.target.textContent = monPaused ? 'Resume' : 'Pause';
};
document.getElementById('btnMonClear').onclick = () => { monSeen = []; renderMonitor(); };
document.getElementById('btnPromptRefresh').onclick = async () => {
  const p = await ctl('prompts'); renderPrompts(p.prompts || []);
};

/* ---------- apps tab ---------- */
let allApps = [], allPackages = [];

async function loadApps() {
  const [a, p] = await Promise.all([ctl('apps'), ctl('packages')]);
  allApps = a.apps || [];
  allPackages = p.packages || [];
  renderApps();
}

function renderApps() {
  const q = (document.getElementById('appSearch').value || '').toLowerCase();
  const configured = new Map(allApps.map(x => [x.pkg, x]));
  const rows = [];
  for (const [pkg, r] of configured) rows.push({ pkg, label: r.label, uid: r.uid, action: r.action, hosts: r.hosts });
  for (const p of allPackages)
    if (!configured.has(p.pkg) && (!q || p.pkg.toLowerCase().includes(q)))
      rows.push({ pkg: p.pkg, label: '', uid: p.uid, action: null, hosts: [] });
  const filtered = rows.filter(r => !q || r.pkg.toLowerCase().includes(q) || (r.label || '').toLowerCase().includes(q))
                       .slice(0, 300);
  const el = document.getElementById('appList');
  el.innerHTML = filtered.map(r => `
    <div class="card">
      <div class="row approw">
        <div style="flex:1">
          <div class="pkg" style="font-weight:600;font-size:.85rem">${esc(r.label || r.pkg)}</div>
          <div class="muted small">${esc(r.pkg)} · uid ${r.uid ?? '?'}</div>
        </div>
        <span class="seg">
          <button data-pkg="${esc(r.pkg)}" data-act="ask" class="${r.action === 'ask' ? 'on' : ''}">ask</button>
          <button data-pkg="${esc(r.pkg)}" data-act="deny" class="${r.action === 'deny' || r.action === null ? 'on' : ''}">deny</button>
          <button data-pkg="${esc(r.pkg)}" data-act="allow" class="${r.action === 'allow' ? 'on' : ''}">allow</button>
        </span>
      </div>
      ${(r.hosts && r.hosts.length) ? `<div class="_hosts">${r.hosts.map(h => `
        <div class="hostline">
          <code>${esc(h.host)}</code>
          <span class="${h.action === 'allow' ? 'muted' : 'muted'}">${h.action}${h.tmp ? ' · tmp' : ''}${h.hits ? ' · ' + h.hits : ''}</span>
          <button class="x" data-del="host:${esc(r.pkg)}:${h.id}">✕</button>
        </div>`).join('')}</div>` : ''}
    </div>`).join('');
  el.querySelectorAll('.seg button').forEach(b => {
    b.onclick = async () => {
      const r = await ctl('rules.add', JSON.stringify({ pkg: b.dataset.pkg, action: b.dataset.act }));
      toast(r.ok ? 'updated' : 'failed');
      loadApps();
    };
  });
  el.querySelectorAll('button[data-del]').forEach(b => {
    b.onclick = async () => {
      await ctl('rules.del', b.dataset.del);
      loadApps();
    };
  });
}
document.getElementById('appSearch').oninput = renderApps;
document.getElementById('btnRescan').onclick = async () => { await ctl('rescan'); loadApps(); toast('rescanned'); };

/* ---------- settings tab ---------- */
async function loadSettings() {
  const r = await ctl('rules');
  if (r && r.mode) {
    document.getElementById('selDefault').value = r.default || 'deny';
    document.getElementById('inUpstream').value = (r.upstream_dns || []).join(', ');
    document.getElementById('inTimeout').value = r.prompt_timeout_ms || 15000;
  }
  const conf = await exec(`cat ${MOD.replace('/netgate_ksu', '/modules/netgate_ksu')}/config/module.conf`);
  const box = document.getElementById('confFlags');
  box.innerHTML = (conf.stdout || '').split('\n')
    .filter(l => /^[A-Z_]+=[01]/.test(l))
    .map(l => {
      const [k, v] = l.split('=');
      return `<div class="row"><div>${k}</div><label class="switch"><input type="checkbox" data-conf="${k}" ${v === '1' ? 'checked' : ''}/></label></div>`;
    }).join('');
  box.querySelectorAll('input[data-conf]').forEach(inp => {
    inp.onchange = async () => {
      await exec(`sed -i 's/^${inp.dataset.conf}=.*/${inp.dataset.conf}=${inp.checked ? 1 : 0}/' ${MOD.replace('/netgate_ksu', '/modules/netgate_ksu')}/config/module.conf`);
      toast(inp.dataset.conf + ' saved');
    };
  });
}
document.getElementById('btnSaveCfg').onclick = async () => {
  const ups = (document.getElementById('inUpstream').value || '')
    .split(',').map(s => s.trim()).filter(Boolean)
    .map(s => `"${s.replace(/"/g, '')}"`).join(',');
  const body = `{"upstream_dns":[${ups}],"prompt_timeout_ms":${+document.getElementById('inTimeout').value || 15000},"default":"${document.getElementById('selDefault').value}"}`;
  const r = await ctl('config.set', body);
  toast(r.ok ? 'config applied' : 'failed: ' + (r.error || '?'));
};
document.getElementById('btnLog').onclick = async () => {
  const r = await exec(`tail -40 ${MOD}/netgated.out 2>/dev/null; tail -20 ${MOD.replace('/netgate_ksu', '/modules/netgate_ksu')}/netgate.log 2>/dev/null`);
  document.getElementById('logOut').textContent = r.stdout || '(empty)';
};

/* ---------- boot ---------- */
loadStatus();
pollMonitor();
setInterval(pollMonitor, 2000);
setInterval(() => {
  if (document.getElementById('tab-status').classList.contains('on')) loadStatus();
}, 5000);
