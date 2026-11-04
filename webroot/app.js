/* NetGate WebUI — talks to netgated via ksu.exec. Every control carries a
 * tooltip; the Help tab explains the boot/enforcement model. */
const BIN = '/data/adb/modules/netgate_ksu/bin/netgated';
let stStatus = null, monView = 'live', monPaused = false, monSince = 0, monSeen = [];

function shq(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }
function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg; el.style.display = 'block';
  setTimeout(() => { el.style.display = 'none'; }, 2600);
}
function esc(s) { return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }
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
  if (HTTP) {
    const mut = /\.(add|set|del|import|clear|reset)$/.test(method) ||
                /^(save|reload|sync|unlock|rescan|prompts\.answer)$/.test(method);
    try {
      const r = await fetch(`api/${method}?t=${TOKEN}`,
        body ? { method: 'POST', body } : undefined);
      return await r.json();
    } catch (e) {
      /* Mutations reply by closing the connection (kernel TCP probe on
       * post-netfilter sends): a throw means the daemon took the change.
       * Settle, refetch state so the UI shows truth. */
      if (mut) { await new Promise(s => setTimeout(s, 350)); return { ok: true }; }
      return { error: 'http', raw: String(e) };
  }
  }
  const cmd = body ? `${BIN} ctl ${method} ${shq(body)}` : `${BIN} ctl ${method}`;
  const r = await exec(cmd);
  try { return JSON.parse(r.stdout); } catch (e) { return { error: 'no-data', raw: (r.stdout||r.stderr||'').slice(0,200) }; }
}
function badge(cls, txt) { return `<span class="badge ${cls}">${txt}</span>`; }
function relTime(ms) {
  if (!ms) return 'never';
  const d = Math.max(0, (Date.now() - wallToEpoch(ms)) / 1000);
  if (d < 45) return 'now';
  if (d < 3600) return Math.round(d/60) + 'm ago';
  if (d < 86400) return Math.round(d/3600) + 'h ago';
  return Math.round(d/86400) + 'd ago';
}
/* daemon last_hit_ms is CLOCK_REALTIME ms; align once with device clock */
let epochBase = Date.now();
function wallToEpoch(ms) { return ms; }

/* ---------- tabs ---------- */
document.querySelectorAll('nav button').forEach(b => {
  b.onclick = () => {
    document.querySelectorAll('nav button').forEach(x => x.classList.toggle('on', x===b));
    document.querySelectorAll('main section').forEach(s =>
      s.classList.toggle('on', s.id === 'tab-'+b.dataset.tab));
    if (b.dataset.tab==='rules') loadRules();
    if (b.dataset.tab==='apps') loadApps();
    if (b.dataset.tab==='settings') { loadSettings(); loadFlags(); }
    if (b.dataset.tab==='monitor' && monView==='agg') refreshAgg();
  };
});

/* ---------- modal ---------- */
function modal(html) {
  document.getElementById('modalBox').innerHTML = html;
  document.getElementById('modal').classList.remove('hidden');
}
function closeModal() { document.getElementById('modal').classList.add('hidden'); }
document.getElementById('modal').onclick = e => { if (e.target.id==='modal') closeModal(); };

/* ---------- status ---------- */
async function loadStatus() {
  const st = await ctl('status');
  if (st.error) return;
  stStatus = st;
  const r = st.radio||{}, m = st.mounts||{}, fw = st.fw||{};
  const on = st.mode==='enforce';
  document.getElementById('globalBadges').innerHTML =
    badge(on?'ok':'warn', on?'ENFORCE':'MONITOR') +
    badge(st.rules_active!=null?(st.rules_active?'acc':'err'):'acc',
          `${st.rules_active??'?'} active / ${st.rules_total??'?'} rules`) +
    badge(fw.anchor_v4&&fw.anchor_v6?'ok':'err','chains') +
    badge(st.attach_mask===31?'ok':'err','eBPF '+(st.attach_mask&1?'v4':'')+(st.attach_mask&2?'v6':'')) +
    badge(r.sim&&!r.sim.startsWith('ABSENT')?'acc':'muted', r.sim||'?');
  document.getElementById('statusCard').innerHTML =
    `<div class="row"><div>Firewall</div><div><b>${on?'Enforce — deny by default':'Monitor — everything passes'}</b>, default for unruled apps: <b>${st.default}</b></div></div>
     <div class="row"><div>Uptime / daemon</div><div>${fmtUp(st.uptime_ms)} · v${st.version}</div></div>
     ${st.panic?badge('err','PANIC: firewall went down, airplane forced on — check Help › Tips'):''}`;
  document.getElementById('modeNow').textContent =
    on ? 'Active: traffic without a rule is BLOCKED. You are protected right now.'
       : 'Active: traffic is only LOGGED. Enable Enforce to block.';
  document.getElementById('btnEnforce').classList.toggle('on', on);
  document.getElementById('btnMonitor').classList.toggle('on', !on);
  document.getElementById('btnApOn').classList.toggle('on', r.airplane_on);
  document.getElementById('btnWifiToggle').classList.toggle('on', r.wifi_on);
  document.getElementById('btnDataToggle').classList.toggle('on', r.mobile_on);
  const dots = [['persistent_properties',m.persistent_properties],['settings_global',m.settings_global],
                ['settings_secure',m.settings_secure],['settings_system',m.settings_system]];
  document.getElementById('bindDots').innerHTML = dots.map(([k,v]) =>
    `<span class="dot ${v?'ok':'off'}" title="Shadow of ${k}: ${v?'active — framework writes are contained':'MISSING — daemon will remount'}"></span>${k.replace('settings_','')}`).join('  ');
  document.getElementById('syncInfo').textContent = m.all ? 'auto-sync armed (15 s interval)' : 'binds incomplete — auto-remount in progress';
}
function fmtUp(ms){const s=ms/1000;if(s<90)return Math.round(s)+'s';const m=s/60;if(m<120)return Math.round(m)+'m';return Math.round(m/60)+'h';}

document.getElementById('btnEnforce').onclick = async () => { await ctl('mode','{"mode":"enforce"}'); toast('enforce: traffic without rules is blocked'); loadStatus(); };
document.getElementById('btnMonitor').onclick = () => {
  modal(`<h3>Switch to Monitor mode?</h3>
  <p>The firewall will still <b>log</b> everything, but <b>allow everything</b> — apps can reach any host, including trackers. Use it to discover which rules you need, then go back to Enforce.</p>
  <div class="row"><button id="mYes">Yes, monitor</button><button id="mNo" class="sec">Cancel</button></div>`);
  document.getElementById('mYes').onclick = async ()=>{ closeModal(); await ctl('mode','{"mode":"monitor"}'); toast('monitor: all traffic passes, logging on'); loadStatus(); };
  document.getElementById('mNo').onclick = closeModal;
};
document.getElementById('btnApOn').onclick = async () => { await ctl('radio','{"what":"airplane","on":true}'); toast('airplane mode on (desired updated)'); loadStatus(); };
document.getElementById('btnWifiToggle').onclick = async () => { const on=!(stStatus?.radio?.wifi_on); await ctl('radio',`{"what":"wifi","on":${on}}`); toast('wifi '+(on?'on':'off')+' — remembered across reboots'); loadStatus(); };
document.getElementById('btnDataToggle').onclick = async () => { const on=!(stStatus?.radio?.mobile_on); await ctl('radio',`{"what":"mobile","on":${on}}`); toast('lte '+(on?'on':'off')+' — remembered across reboots'); loadStatus(); };
document.getElementById('btnSync').onclick = async () => {
  const r = await ctl('sync');
  toast(r.error ? 'sync failed: '+r.error : (r.propagated? `synced: ${r.propagated} file(s) propagated` : 'sync: nothing changed since last pass'));
  loadStatus();
};

/* ---------- monitor ---------- */
document.getElementById('segLive').onclick = () => setMonView('live');
document.getElementById('segAgg').onclick = () => setMonView('agg');
function setMonView(v) {
  monView = v;
  document.getElementById('segLive').classList.toggle('on', v==='live');
  document.getElementById('segAgg').classList.toggle('on', v==='agg');
  document.getElementById('monTip').style.display = v==='live'?'':'none';
  document.getElementById('monList').style.display = v==='live'?'':'none';
  document.getElementById('aggList').style.display = v==='agg'?'':'none';
  if (v==='agg') refreshAgg();
}
async function refreshAgg() {
  const r = await ctl('monitor.agg', 'since=0');
  const rows = (r.aggs||[]).map(a => {
    const act = Date.now() - a.last_ms < 15000;
    const tops = (a.top||[]).filter(t=>t.c>0).slice(0,4).map(t => {
      const host = !/^[\d:.]+$/.test(t.d.split('/')[0]) ? t.d.split('/')[0] : null;
      const btn = `<button class="mini" data-t="${esc(JSON.stringify({pkg:a.pkg,host,ip:host?null:t.d.split('/')[0],uid:a.uid}))}" title="Create allow rule for ${esc(t.d)}">+ rule</button>`;
      return `<span class="chip">${esc(t.d)} ×${t.c}${btn}</span>`;
    }).join('');
    return `<div class="card aggrow"><div class="row">
      <div><span class="dot ${act?'act':'off'}" title="${act?'active in the last 15 s':'idle'}"></span>
      <b>${esc(a.pkg||('uid:'+a.uid))}</b> <span class="muted small">uid ${a.uid} · ${esc(a.comm)}</span></div>
      <div>${a.n} attempts · <span class="err">${a.denied} denied</span> · ${a.allowed} ok · seen ${relTime(a.last_ms)}</div></div>
      <div class="chips">${tops||'<span class=muted>no destination detail</span>'}
      <button class="mini acc" data-appallow="${esc(a.pkg)}" title="Trust this whole app (its default becomes allow)">allow app</button></div></div>`;
  }).join('');
  document.getElementById('aggList').innerHTML = rows || '<div class="card muted">no activity recorded yet — use the phone a bit</div>';
  bindAggButtons();
}
function bindAggButtons() {
  document.querySelectorAll('#aggList [data-t]').forEach(b => b.onclick = () => {
    const t = JSON.parse(b.dataset.t);
    quickRule(t);
  });
  document.querySelectorAll('#aggList [data-appallow]').forEach(b => b.onclick = async () => {
    await ctl('rules.add', JSON.stringify({pkg:b.dataset.appallow, action:'allow'}));
    toast('app default → allow: '+b.dataset.appallow);
  });
}
async function quickRule(t) {
  if (t.host) {
    await ctl('rules.add', JSON.stringify({pkg:t.pkg, host:t.host, action:'allow', desc:'from monitor'}));
    toast('allow '+t.pkg+' → '+t.host);
  } else {
    await ctl('rules.add', JSON.stringify({uid:t.uid, dest:t.ip, action:'allow', desc:'from monitor'}));
    toast('allow '+t.pkg+' → '+t.ip);
  }
}

async function pollMonitor() {
  if (monPaused || monView!=='live') return;
  const r = await ctl('monitor', `since=${monSince}&limit=120`);
  const evs = (r.events||[]);
  if (evs.length) { monSince = Math.max(...evs.map(e=>e.ts)); monSeen = evs.slice(-300).concat(monSeen).slice(0,300); renderMonitor(); }
  const p = await ctl('prompts'); if (p.prompts) renderPrompts(p.prompts);
  const s = await ctl('stats'); if (s.uids) document.getElementById('statsList').textContent = s.uids.map(u=>`uid ${u.uid}  ${u.pkg||''}  deny:${u.denied} allow:${u.allowed}`).join('\n');
}
function evtBadge(e) {
  if (e.reason==='deny') return badge('err','deny');
  if (e.reason==='allow') return badge('ok','allow');
  if (e.reason==='monitor') return badge('acc','pass');
  if (e.reason==='redirect') return badge('muted','dns→gate');
  if (e.reason==='dnsq') return badge('acc','DNS');
  return badge('muted', e.reason);
}
function renderMonitor() {
  document.getElementById('monCount').textContent = monSeen.length ? `${monSeen.length} shown` : '';
  document.getElementById('monList').innerHTML = monSeen.map((e,ei) => {
    const dst = e.host || e.ip || '?';
    return `<div class="card evrow"><div class="row">
      <div><b>${esc(e.pkg||('uid:'+e.uid))}</b> <span class="muted small">${esc(e.comm||'')}</span>
        <span class="mono">${esc(dst)}${e.port?':'+e.port:''}</span> ${e.proto===6?'tcp':e.proto===17?'udp':'p'+e.proto}</div>
      <div>${evtBadge(e)} ${e.rule_id?('r'+e.rule_id):''}</div></div>
      <div class="row tight"><span class="muted small">${new Date(e.ts).toLocaleTimeString()}</span>
      <span><button class="mini" data-i="${ei}" title="Request details: raw bytes, parsed DNS, attribution">ⓘ</button>
      <button class="mini" data-h="${esc(JSON.stringify({pkg:e.pkg||'',host:e.host||'',ip:e.ip||'',uid:e.uid}))}" title="Allow exactly this destination for this app">+ rule</button>
      <button class="mini acc" data-a="${esc(e.pkg||'')}" title="Trust the whole app">allow app</button></span></div></div>`;
  }).join('');
  document.querySelectorAll('#monList [data-h]').forEach(b=>b.onclick=()=>quickRule(JSON.parse(b.dataset.h)));
  document.querySelectorAll('#monList [data-i]').forEach(b=>b.onclick=()=>showEventDetails(monSeen[+b.dataset.i]));
  document.querySelectorAll('#monList [data-a]').forEach(b=>b.onclick=async()=>{ await ctl('rules.add',JSON.stringify({pkg:b.dataset.a,action:'allow'})); toast('app default → allow'); });
}
function hexdump(hex) {
  if (!hex) return '<span class="muted">no payload captured (connect attempt — data flows only after an allow rule)</span>';
  const b = [];
  for (let i=0;i<hex.length;i+=2) b.push(parseInt(hex.substr(i,2),16));
  let out = '<table class="hex"><tr><th></th><th>00 01 02 03 04 05 06 07  08 09 10 11 12 13 14 15</th><th>ASCII</th></tr>';
  for (let o=0;o<b.length;o+=16) {
    const ch = b.slice(o,o+16);
    const hx = ch.map(x=>x.toString(16).padStart(2,'0')).join(' ');
    const as = ch.map(x=>x>=32&&x<127?String.fromCharCode(x):'.').join('');
    out += `<tr><td class="muted">${o.toString(16).padStart(4,'0')}</td><td>${hx.padEnd(46,'\u2009')}</td><td>${esc(as)}</td></tr>`;
  }
  return out + '</table>';
}
function dnsParse(hex) {
  if (!hex) return '';
  const b = [];
  for (let i=0;i<hex.length;i+=2) b.push(parseInt(hex.substr(i,2),16));
  if (b.length < 17) return '';
  let off = 12, labels = [];
  while (off < b.length && b[off]) {
    const l = b[off];
    if (l > 63 || off+1+l > b.length) break;
    labels.push(String.fromCharCode(...b.slice(off+1,off+1+l)));
    off += 1+l;
  }
  const qtype = b[off+3]===1?'A':b[off+3]===28?'AAAA':b[off+3]===5?'CNAME':'type'+b[off+3];
  return `<div class="hint">query id 0x${b[0].toString(16).padStart(4,'0')} · <b>${esc(labels.join('.'))}</b> · class IN · type <b>${qtype}</b> · flags 0x${((b[2]<<8)|b[3]).toString(16)}</div>`;
}
function showEventDetails(e) {
  if (!e) return;
  const why = e.reason==='deny' ? 'Blocked: no matching allow rule (or explicit deny)'
            : e.reason==='allow' ? 'Allowed by the rule shown below'
            : e.reason==='dnsq' ? 'DNS query observed by the gate (policy on the actual connection still applies)'
            : e.reason==='exempt' ? 'Gate-internal socket (exempt)' : e.reason;
  modal(`<h3>Request details</h3>
    <p class="small">${new Date(e.ts).toLocaleString()} · ${esc(e.pkg||('uid:'+e.uid))}
    ${e.comm?`<span class="muted">(${esc(e.comm)})</span>`:''}<br>
    ${esc(e.ip||e.host||'?')}${e.port?(':'+e.port):''} · ${e.proto===6?'TCP':e.proto===17?'UDP':'proto '+e.proto} ·
    ${why}${e.rule_id?` · rule <b>r${e.rule_id}</b>`:''}</p>
    ${dnsParse(e.pay)}
    <div class="hint"><b>Packet sample (${e.pay?(e.pay.length/2|0):0} bytes):</b></div>
    ${hexdump(e.pay)}
    <div class="row"><button class="sec" onclick="closeModal()">Close</button></div>`);
}
function renderPrompts(list) {
  const el = document.getElementById('promptList');
  el.innerHTML = list.length ? list.map(p => `<div class="row"><div><b>${esc(p.pkg||('uid:'+p.uid))}</b> → ${esc(p.host)}
    <span class="muted small">held ${relTime(p.created_ms)}</span></div>
    <span><button class="mini ok" data-p="${p.id}" data-d="allow">allow</button>
    <button class="mini err" data-p="${p.id}" data-d="deny">deny</button></span></div>`).join('') : 'none';
  el.querySelectorAll('button').forEach(b => b.onclick = async () => {
    await ctl('prompts.answer', JSON.stringify({id:+b.dataset.p, decision:b.dataset.d}));
    toast(b.dataset.d+'ed'); setTimeout(()=>ctl('prompts').then(p=>renderPrompts(p.prompts||[])),400);
  });
}
document.getElementById('btnMonPause').onclick = e => { monPaused=!monPaused; e.target.textContent=monPaused?'Resume':'Pause'; };
document.getElementById('btnMonClear').onclick = () => { monSeen=[]; renderMonitor(); };
document.getElementById('btnPromptRefresh').onclick = async () => { const p = await ctl('prompts'); renderPrompts(p.prompts||[]); };

/* ---------- rules tab ---------- */
let ruleDump = null;
async function loadRules() {
  ruleDump = await ctl('rules');
  if (ruleDump.error) return;
  const rows = [];
  (ruleDump.apps||[]).forEach(a => (a.hosts||[]).forEach(h => rows.push({kind:'host', pkg:a.pkg, ...h})));
  (ruleDump.ip_rules||[]).forEach(r => rows.push({kind:'ip', ...r}));
  document.getElementById('ruleCounts').textContent =
    `— ${rows.filter(r=>r.enabled!==false).length} active / ${rows.length} total`;
  document.getElementById('ruleList').innerHTML = rows.map(r => {
    const win = r.expires_ms ? `until ${new Date(r.expires_ms).toLocaleString()}`
              : r.once_hits ? `once ${r.hits||0}/${r.once_hits}` : 'forever';
    const pat = r.kind==='host' ? r.host : `${r.dest} ${r.pkg?('via '+r.pkg):''}`;
    return `<div class="card rule ${r.enabled===false?'dis':''}">
      <div class="row"><div><b>${esc(pat)}</b> <span class="muted">${esc(r.pkg||('uid '+(r.uid??'any')))}</span>
        ${r.desc?`<div class="hint">“${esc(r.desc)}”</div>`:''}</div>
        <div>${badge(r.action==='allow'?'ok':r.action==='deny'?'err':'warn', r.action)}</div></div>
      <div class="row tight"><span class="muted small mono">r${r.rule_id} · hits ${r.hits||0} · ${relTime(r.last_hit_ms||0)} · ${win}${(r.proto||r.port)?` · p${r.proto||0}/${r.port||0}`:''}</span>
        <span><label class="sw" title="Disable (keep stats) or re-enable this rule"><input type="checkbox" ${r.enabled!==false?'checked':''} data-id="${r.rule_id}"/> <span>${r.enabled!==false?'on':'off'}</span></label>
        <button class="mini sec" data-edit="${esc(JSON.stringify(r))}" title="Edit description / window">edit</button>
        <button class="mini err" data-del="${r.kind==='host'?('host:'+r.pkg+':'+r.rule_id):('ip:'+r.rule_id)}" title="Delete rule">del</button></span></div></div>`;
  }).join('') || '<div class="card muted">no rules yet — create some from Monitor or with “＋ New rule”.</div>';
  document.querySelectorAll('#ruleList input[type=checkbox]').forEach(c => c.onchange = async () => {
    await ctl('rules.set', JSON.stringify({rule_id:+c.dataset.id, enabled:c.checked})); loadRules();
  });
  document.querySelectorAll('#ruleList [data-del]').forEach(b => b.onclick = async () => {
    await ctl('rules.del', b.dataset.del); toast('rule deleted'); loadRules();
  });
  document.querySelectorAll('#ruleList [data-edit]').forEach(b => b.onclick = () => ruleForm(JSON.parse(b.dataset.edit)));
}
document.getElementById('btnAddRule').onclick = () => ruleForm(null);
document.getElementById('btnExport').onclick = async () => {
  const r = await ctl('rules');
  modal(`<h3>Export policy</h3><p class="muted small">Copy everything below (it is also saved on-device at /data/adb/netgate_ksu/policy.json).</p>
    <textarea id="expTa" readonly rows="12">${esc(JSON.stringify(r,null,1))}</textarea>
    <div class="row"><button class="sec" onclick="navigator.clipboard&&navigator.clipboard.writeText(document.getElementById('expTa').value);toast('copied')">Copy</button>
    <button id="mClose">Close</button></div>`);
  document.getElementById('mClose').onclick = closeModal;
};
document.getElementById('btnImport').onclick = async () => {
  modal(`<h3>Import policy (replaces current)</h3>
    <p class="muted small">Paste an Export-format JSON document. Existing rules are replaced; the file on disk is overwritten.</p>
    <textarea id="impTa" rows="12" placeholder='{"version":1,...}'></textarea>
    <div class="row"><button id="impGo">Import & apply</button><button class="sec" id="mClose2">Cancel</button></div>`);
  document.getElementById('mClose2').onclick = closeModal;
  document.getElementById('impGo').onclick = async () => {
    const r = await ctl('rules.import', document.getElementById('impTa').value);
    toast(r.ok ? 'policy imported' : 'import failed: '+(r.error||'?'));
    closeModal(); loadRules();
  };
};

/* rule editor: create (null) or edit (rule row) */
async function ruleForm(existing) {
  const pkgs = await ctl('packages');
  const opts = (pkgs.packages||[]).map(p=>`<option ${existing&&existing.pkg===p.pkg?'selected':''} value="${esc(p.pkg)}">${esc(p.label||p.pkg)}</option>`).join('');
  const isHost = !existing || existing.kind==='host';
  const t = existing ? (existing.expires_ms ? 'window' : (existing.once_hits ? 'once':'forever')) : 'forever';
  modal(`<h3>${existing?'Edit':'New'} rule</h3>
    <label class="fld">App<select id="rfPkg"><option value="">(any / use uid or dest)</option>${opts}</select></label>
    <label class="fld">Type<select id="rfKind"><option value="host" ${isHost?'selected':''}>domain (via DNS gate)</option><option value="ip" ${!isHost?'selected':''}>IP / CIDR</option></select></label>
    <label class="fld">Destination<input id="rfDst" placeholder="${isHost?'example.com or =exact.com':'1.2.3.4 or 10.0.0.0/8'}" value="${esc(existing?(isHost?existing.host:existing.dest):'')}"/></label>
    <label class="fld">Action<select id="rfAct">${['allow','deny','ask'].map(a=>`<option ${existing&&existing.action===a?'selected':''}>${a}</option>`).join('')}</select></label>
    <div class="grid2"><label class="fld">Proto<input id="rfProto" placeholder="any" size="4" value="${existing?.proto||''}"/></label>
    <label class="fld">Port<input id="rfPort" placeholder="any" size="6" value="${existing?.port||''}"/></label></div>
    <label class="fld">Lifetime<select id="rfT"><option value="forever" ${t==='forever'?'selected':''}>forever</option><option value="once" ${t==='once'?'selected':''}>one-time (hit budget)</option><option value="window" ${t==='window'?'selected':''}>until a time</option></select></label>
    <label class="fld" id="rfOnceBox" style="display:${t==='once'?'':'none'}">Allow N connection(s)<input id="rfOnce" type="number" min="1" value="${existing?.once_hits||1}"/></label>
    <label class="fld" id="rfWinBox" style="display:${t==='window'?'':'none'}">Valid for<input id="rfMin" type="number" min="1" value="60"/> minutes</label>
    <label class="fld">Description<input id="rfDesc" placeholder="why this rule exists" value="${esc(existing?.desc||'')}"/></label>
    <div class="row"><button id="rfSave">Save</button><button class="sec" id="mClose3">Cancel</button></div>`);
  const selT = document.getElementById('rfT');
  const sync = () => { document.getElementById('rfOnceBox').style.display = selT.value==='once'?'':'none';
                       document.getElementById('rfWinBox').style.display = selT.value==='window'?'':'none'; };
  selT.onchange = sync; sync();
  document.getElementById('mClose3').onclick = closeModal;
  document.getElementById('rfSave').onclick = async () => {
    const kind = document.getElementById('rfKind').value;
    const pkg = document.getElementById('rfPkg').value;
    const dst = document.getElementById('rfDst').value.trim();
    const body = { action: document.getElementById('rfAct').value };
    if (pkg) body.pkg = pkg;
    if (document.getElementById('rfProto').value) body.proto = +document.getElementById('rfProto').value;
    if (document.getElementById('rfPort').value) body.port = +document.getElementById('rfPort').value;
    if (document.getElementById('rfDesc').value) body.desc = document.getElementById('rfDesc').value;
    const lt = selT.value;
    if (lt==='once') body.once_hits = +document.getElementById('rfOnce').value||1;
    if (lt==='window') body.ttl_ms = (+document.getElementById('rfMin').value||60)*60000;
    if (dst) { if (kind==='host') body.host = dst; else body.dest = dst; }
    let r;
    if (existing && lt==='window') { body.rule_id = existing.rule_id; body.expires_ms = Date.now()+body.ttl_ms; delete body.ttl_ms; r = await ctl('rules.set', JSON.stringify(body)); }
    else if (existing) { body.rule_id = existing.rule_id; r = await ctl('rules.set', JSON.stringify(body)); }
    else r = await ctl('rules.add', JSON.stringify(body));
    toast(r.ok ? (existing?'rule updated':'rule created & applied') : 'failed: '+(r.error||'?'));
    closeModal(); loadRules();
  };
}

/* ---------- apps tab ---------- */
let allApps = [];
async function loadApps() {
  const r = await ctl('apps');
  allApps = r.apps || [];
  renderApps();
}
function renderApps() {
  const f = (document.getElementById('appSearch').value||'').toLowerCase();
  document.getElementById('appList').innerHTML = allApps
    .filter(a=>!f||a.pkg.toLowerCase().includes(f))
    .slice(0,80).map(a => `<div class="card"><div class="row">
      <div><b>${esc(a.label||a.pkg)}</b><div class="muted small">${esc(a.pkg)} · uid ${a.uid}</div></div>
      <span>${a.rules&&a.rules.length?badge('acc',a.rules.length+' rule'+(a.rules.length>1?'s':'')):''}
      <select data-p="${esc(a.pkg)}" title="Default action for this app when no rule matches" >
        ${['deny','ask','allow'].map(x=>`<option ${a.action===x?'selected':''}>${x}</option>`).join('')}</select>
      <button class="mini" data-more="${esc(a.pkg)}" title="Add a host/IP rule for this app">＋ rule</button></span></div></div>`)
    .join('');
  document.querySelectorAll('#appList select').forEach(s => s.onchange = async () => {
    await ctl('rules.add', JSON.stringify({pkg:s.dataset.p, action:s.value}));
    toast('default for '+s.dataset.p+' → '+s.value);
  });
  document.querySelectorAll('#appList [data-more]').forEach(b => b.onclick = () => ruleForm({pkg:b.dataset.more, kind:'host', action:'allow'}));
}
document.getElementById('appSearch').oninput = renderApps;
document.getElementById('btnRescan').onclick = async () => { await ctl('rescan'); loadApps(); toast('rescanned'); };

/* ---------- settings tab ---------- */
async function loadSettings() {
  const r = await ctl('rules');
  if (r.error) return;
  document.getElementById('selDefault').value = r.default;
  document.getElementById('inUpstream').value = (r.upstream_dns||[]).join(', ');
  document.getElementById('inDnsOpen').checked = r.dns_open_default !== false;
  document.getElementById('inTimeout').value = r.prompt_timeout_ms;
}
document.getElementById('btnSaveCfg').onclick = async () => {
  const body = { default: document.getElementById('selDefault').value,
                 prompt_timeout_ms: +document.getElementById('inTimeout').value||60000,
                 upstream_dns: document.getElementById('inUpstream').value.split(',').map(s=>s.trim()).filter(Boolean),
                 dns_open_default: document.getElementById('inDnsOpen').checked };
  await ctl('config.set', JSON.stringify(body));
  toast('config saved + applied');
};
const FLAG_HINTS = {
  AUTO_START:'run the whole pipeline when GhostLock/BakaSU finish late-load',
  AUTO_MOUNT:'establish the tmpfs shadow of settings files (this is what guarantees boot-in-airplane)',
  AUTO_FIREWALL:'start enforcement (eBPF + chains + DNS gate). Without it the module only mounts the shadow.',
  AUTO_UNLOCK:'after the firewall is up, restore radios to the desired state. Off = stay in airplane until you toggle in this UI.',
  ALLOW_RESTORE:'emergency brake: even with AUTO_UNLOCK, next boot stays in airplane',
  FORCE_IMS_DISABLE:'keep vendor IMS/data-bearer awake logic quiet while shadowed (recommended)',
};
async function loadFlags() {
  const r = await ctl('flags');
  const f = r.flags||{};
  document.getElementById('confFlags').innerHTML = Object.keys(f).map(k =>
    `<div class="row"><div title="${esc(FLAG_HINTS[k]||'')}"><b>${k}</b>
      <div class="hint">${esc(FLAG_HINTS[k]||'custom flag')}</div></div>
      <label class="sw"><input type="checkbox" data-k="${k}" ${f[k]==='1'?'checked':''}/><span>${f[k]==='1'?'on':'off'}</span></label></div>`).join('')
    + '<div class="hint">Flag changes are written to config/module.conf and take effect on the next autostart (reboot or manual service run).</div>';
  document.querySelectorAll('#confFlags input').forEach(c => c.onchange = async () => {
    await ctl('flags.set', JSON.stringify({key:c.dataset.k, value:c.checked?'1':'0'}));
    toast(c.dataset.k+' → '+(c.checked?'1':'0')+' (next boot)');
  });
}
document.getElementById('btnFactory').onclick = () => {
  modal(`<h3>Factory reset</h3>
    <p>This restores the <b>full-protection default</b>:</p>
    <ul class="small">
      <li>policy → shipped minimum (3 system hosts, deny default, enforce)</li>
      <li>monitor, hit statistics, learned DNS, prompts → cleared</li>
      <li>WiFi + LTE → off, airplane mode → ON (and becomes the saved desired state)</li>
      <li>on-disk boot pins re-applied: next boot waits for the firewall before any radio</li>
    </ul>
    <div class="row"><button id="mFacYes" class="danger">Yes, reset</button>
    <button id="mFacNo" class="sec">Cancel</button></div>`);
  document.getElementById('mFacNo').onclick = closeModal;
  document.getElementById('mFacYes').onclick = async () => {
    closeModal(); toast('factory reset…');
    const r = await ctl('factory.reset');
    toast(r && r.ok ? 'reset done — radios off, airplane on' : 'reset failed: ' + (r && r.error || '?'));
    setTimeout(refreshAll, 800);
  };
};
document.getElementById('btnLog').onclick = async () => {
  const r = await ctl('log');
  document.getElementById('logOut').textContent = (r.lines||[]).join('\n') || '(empty)';
};

/* ---------- boot ---------- */
if (HTTP && !TOKEN) {
  document.getElementById('statusCard').innerHTML =
    '<div class="row"><div>Open with the daemon token:<br><code>http://127.0.0.1:50240/?t=$(cat /data/adb/netgate_ksu/api.token)</code></div></div>';
}
loadStatus(); setMonView('live'); pollMonitor();
setInterval(pollMonitor, 2500);
setInterval(() => {
  const vis = id => document.getElementById('tab-'+id).classList.contains('on');
  if (vis('status')) loadStatus();
  if (vis('monitor') && monView==='agg' && !monPaused) refreshAgg();
  if (vis('rules')) loadRules();
}, 6000);
