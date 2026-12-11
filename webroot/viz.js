/* viz.js — Monitor → Map: the phone's network as a picture.
 *
 *   apps (left) ──traffic──► Firewall ──► destinations (right)
 *               ──lookups──► DNS gate ──► DNS servers / gate cache
 *               ──refused──► … ──────────► Blocked
 *
 * Data: `ctl viz` (src/viz.c) — per-socket byte counters and every DNS
 * lookup of the last N minutes, kept in the daemon's memory. Live mode
 * polls the last window; Pause freezes it; the timeline strip moves the
 * window back in time. Tapping a node focuses on it: the map shows only
 * its traffic and the tables below list its connections and lookups.
 * Uses app.js helpers (ctl, esc, $, labelOf, uidName, iconImg, openApp,
 * domainOf, modal, closeModal, toast, fetchLabels). */
(() => {
  const NS = 'http://www.w3.org/2000/svg';
  /* validated dark-mode steps (dataviz reference palette, checked on the
   * card surface #171f2b): series 1-3 + status critical */
  const C = { up: '#338ced', down: '#e76624', dns: '#00a888', block: '#dc3c3d',
              node: '#8ea3bd', hub: '#3d8bfd', more: '#56657c', base: '#3a4a63' };
  const V = {
    shown: false, live: true, win: 10000, t1: 0, focus: null, data: null,
    series: null, seriesAt: 0, busy: false, ema: {}, tab: 'conn', dnsFilter: 'all',
    rows: 60, reqSeq: 0,
  };
  const reduceMotion = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* ---------- formatting ---------- */
  function fmtB(b) {
    if (!b) return '0 B';
    const u = ['B', 'kB', 'MB', 'GB', 'TB'];
    let i = 0;
    while (b >= 1000 && i < u.length - 1) { b /= 1000; i++; }
    return (b >= 100 || i === 0 ? Math.round(b) : b.toFixed(1)) + ' ' + u[i];
  }
  const fmtRate = (b, s) => fmtB(s > 0 ? b / s : 0) + '/s';
  const fmtN = n => n >= 10000 ? Math.round(n / 1000) + 'k' : String(n);
  const plural = (n, w) => `${fmtN(n)} ${w}${n === 1 ? '' : 's'}`;
  function fmtAgo(ms) {
    const s = Math.round((daemonNow() - ms) / 1000);
    if (s < 2) return 'now';
    if (s < 90) return s + ' s ago';
    if (s < 5400) return Math.round(s / 60) + ' min ago';
    return Math.round(s / 3600) + ' h ago';
  }
  const fmtTime = ms => new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  const fmtSpan = ms => ms >= 60000 ? Math.round(ms / 60000) + ' min' : Math.round(ms / 1000) + ' s';
  const protoName = p => p === 6 ? 'TCP' : p === 17 ? 'UDP' : p === 1 ? 'ICMP' : p === 58 ? 'ICMPv6' : 'proto ' + p;
  const qtName = t => ({ 1: 'A', 28: 'AAAA', 5: 'CNAME', 65: 'HTTPS', 64: 'SVCB', 12: 'PTR', 16: 'TXT', 33: 'SRV' })[t] || 'type ' + t;
  const rcodeName = r => ['ok', 'format error', 'server failure', 'no such name', 'not implemented', 'refused'][r] || 'rcode ' + r;
  function trunc(s, n) { s = String(s || ''); return s.length > n ? s.slice(0, n - 1) + '…' : s; }

  function appLabel(uid, pkg) {
    if (uid === 4294967295 || pkg === 'unknown') return 'unknown app';
    if (!pkg || pkg.startsWith('uid:')) return uidName(uid);
    return labelOf(pkg);
  }
  const destKey = f => f.host ? domainOf(f.host) : f.ip;
  const srvKey = f => (f.fam === 6 ? (f.port === 53 ? f.ip : `[${f.ip}]:${f.port}`) : (f.port === 53 ? f.ip : `${f.ip}:${f.port}`));
  const verdictText = v => ({ allow: 'allowed', deny: 'blocked', pass: 'passed (monitor mode)', sys: 'system traffic (allowed by the system rules)', none: 'received only' })[v] || v;
  const flowBlocked = f => f.refused + f.drops > 0;

  /* ---------- data ---------- */
  /* live: relative to the daemon's clock (t0 < 0 = that many ms before
   * its now), so a browser on another machine (HTTP mode) still works */
  function windowRange() {
    if (V.live) return V.win ? { t0: -V.win, t1: 0 } : { t0: 1, t1: 0 };
    return V.win ? { t0: V.t1 - V.win, t1: V.t1 } : { t0: 1, t1: V.t1 };
  }
  const daemonNow = () => V.data ? V.data.now + (Date.now() - V.dataAt) : Date.now();

  async function load(force) {
    if (V.busy && !force) return;
    V.busy = true;
    const seq = ++V.reqSeq;
    const focusApp = V.focus && V.focus.kind === 'app';
    const wantSeries = force || !V.series || Date.now() - V.seriesAt > 5000;
    const body = Object.assign({ limit: V.focus && V.focus.kind === 'dest' ? 1500 : 400,
                                 dns_limit: 500, series: wantSeries }, windowRange());
    if (focusApp) body.uid = V.focus.uid;
    try {
      const r = await ctl('viz', body);
      if (seq !== V.reqSeq) return; /* a newer request is under way */
      if (!r || !r.ok) { showOff(r && r.error ? 'error: ' + r.error : 'no data from netgated'); return; }
      syncKeep(r);
      if (!r.on) {
        showOff(r.capture === 'off' || !r.retention_s
          ? 'Recording is off — choose when to record at the bottom of this page.'
          : 'Starting to record…');
        return;
      }
      V.data = r;
      V.dataAt = Date.now();
      if (r.series) { V.series = r.series; V.seriesAt = Date.now(); }
      fetchLabels((r.apps || []).map(a => a.pkg));
      render();
    } finally {
      if (seq === V.reqSeq) V.busy = false;
    }
  }

  function showOff(msg) {
    $('vizTiles').innerHTML = `<div class="card muted small" style="grid-column:1/-1">${esc(msg)}</div>`;
    $('vizSvg').innerHTML = '';
    $('vizTl').innerHTML = '';
    $('vizDetail').innerHTML = '';
    $('vizRec').textContent = '';
  }
  function syncKeep(r) {
    const keep = $('vizKeep'), cap = $('vizCap');
    if (document.activeElement !== keep && r.retention_s) keep.value = String(r.retention_s);
    if (document.activeElement !== cap) cap.value = r.retention_s ? (r.capture || 'auto') : 'off';
    $('vizRec').innerHTML = !r.recording ? ''
      : r.capture === 'always' ? '<span class="vrec-dot">●</span> Recording all the time'
      : `<span class="vrec-dot">●</span> Recording since ${fmtTime(r.rec_since)}, only while this map is open (stops ${fmtSpan((r.linger_s || 60) * 1000)} after you leave it)`;
  }
  /* stretches of the history that were not recorded (the map was closed) */
  function gaps(tmin, tmax) {
    const sp = (V.data && V.data.spans) || [], out = [];
    let t = tmin;
    for (const [a, b] of sp) {
      if (a - t > 2500) out.push([t, a]);
      t = Math.max(t, b);
    }
    if (V.data && !V.data.recording && tmax - t > 2500) out.push([t, tmax]);
    return out.filter(([a, b]) => b > tmin && a < tmax);
  }

  /* ---------- model ---------- */
  function buildModel(d) {
    const fo = V.focus;
    let flows = d.flows || [], dns = d.dns || [];
    if (fo && fo.kind === 'dest') {
      flows = flows.filter(f => destKey(f) === fo.id);
      dns = dns.filter(q => domainOf(q.q) === fo.id || (q.addrs || []).includes(fo.id));
    }
    const apps = new Map();
    const app = (uid, pkg) => {
      let a = apps.get(uid);
      if (!a) apps.set(uid, a = { id: 'a' + uid, uid, pkg, tx: 0, rx: 0, blocked: 0, dns: 0, dnsBlocked: 0, conns: 0 });
      return a;
    };
    if (!fo || fo.kind !== 'dest') {
      for (const a of d.apps || []) {
        const x = app(a.uid, a.pkg);
        x.tx = a.tx; x.rx = a.rx; x.blocked = a.refused + a.drops; x.dns = a.dns; x.dnsBlocked = a.dns_blocked; x.conns = a.flows;
      }
    }
    const dests = new Map(), srvs = new Map();
    const dest = f => {
      const k = destKey(f);
      let x = dests.get(k);
      if (!x) dests.set(k, x = { id: 'd' + k, key: k, tx: 0, rx: 0, blocked: 0, hosts: new Set(), uids: new Set(), conns: 0 });
      return x;
    };
    const srv = k => {
      let x = srvs.get(k);
      if (!x) srvs.set(k, x = { id: 's' + k, key: k, q: 0, fail: 0, tx: 0, rx: 0 });
      return x;
    };
    let fwBlocked = 0;
    for (const f of flows) {
      if (f.gate) { const s = srv(srvKey(f)); s.tx += f.tx; s.rx += f.rx; continue; }
      if (fo && fo.kind === 'dest') {
        const a = app(f.uid, f.pkg);
        a.tx += f.tx; a.rx += f.rx; a.blocked += f.refused + f.drops; a.conns++;
      }
      const x = dest(f);
      x.tx += f.tx; x.rx += f.rx; x.blocked += f.refused + f.drops; x.conns++;
      x.uids.add(f.uid);
      if (f.host) x.hosts.add(f.host);
      fwBlocked += f.refused + f.drops;
    }
    const gate = { q: 0, cache: 0, refused: 0, fail: 0 };
    for (const q of dns) {
      if (fo && fo.kind === 'dest') { const a = app(q.uid, q.pkg); a.dns++; if (q.via === 'refused') a.dnsBlocked++; }
      gate.q++;
      if (q.via === 'refused') gate.refused++;
      else if (q.via === 'cache') gate.cache++;
      else { const s = srv(q.server || 'no server'); s.q++; if (q.via !== 'upstream') s.fail++; }
    }
    if (!fo || fo.kind !== 'dest') { /* the server's per-app sums count every flow, not just the listed ones */
      fwBlocked = 0;
      for (const a of apps.values()) fwBlocked += a.blocked;
    }
    return { apps: [...apps.values()], dests: [...dests.values()], srvs: [...srvs.values()], gate, fwBlocked, flows, dns };
  }

  /* smoothed ordering so nodes do not jump every second */
  function rank(list, wf) {
    for (const x of list) {
      const w = wf(x), e = V.ema[x.id];
      V.ema[x.id] = e === undefined || !V.live ? w : e * 0.6 + w * 0.4;
    }
    return list.sort((a, b) => V.ema[b.id] - V.ema[a.id]);
  }

  /* ---------- layout ---------- */
  function layout(m, W) {
    const narrow = W < 560;
    const maxApps = narrow ? 8 : 14, maxDest = narrow ? 9 : 16;
    const bw = 10, padY = 22, gap = narrow ? 16 : 18;
    const xL = 4, xR = W - 4 - bw, xM = Math.round(W / 2 - bw / 2);
    const byteW = x => x.tx + x.rx;
    /* left: apps */
    let apps = rank(m.apps.filter(a => byteW(a) || a.dns || a.blocked),
                    a => byteW(a) + 600 * a.dns + 2000 * (a.blocked + a.dnsBlocked));
    let moreApps = null;
    if (apps.length > maxApps) {
      const rest = apps.slice(maxApps - 1);
      moreApps = { id: 'a*', more: true, n: rest.length, tx: 0, rx: 0, blocked: 0, dns: 0, dnsBlocked: 0 };
      for (const a of rest) { moreApps.tx += a.tx; moreApps.rx += a.rx; moreApps.blocked += a.blocked; moreApps.dns += a.dns; moreApps.dnsBlocked += a.dnsBlocked; }
      apps = apps.slice(0, maxApps - 1).concat([moreApps]);
    }
    /* right: DNS servers + cache, destinations, Blocked */
    let dests = rank(m.dests.filter(x => byteW(x)), byteW);
    let moreDest = null;
    if (dests.length > maxDest) {
      const rest = dests.slice(maxDest - 1);
      moreDest = { id: 'd*', more: true, n: rest.length, tx: 0, rx: 0 };
      for (const x of rest) { moreDest.tx += x.tx; moreDest.rx += x.rx; }
      dests = dests.slice(0, maxDest - 1).concat([moreDest]);
    }
    const srvs = rank(m.srvs.filter(s => s.q || s.tx + s.rx), s => s.q);
    const cache = m.gate.cache ? { id: 'c', cache: true, q: m.gate.cache } : null;
    const blockedN = m.fwBlocked + m.gate.refused;
    const blocked = blockedN ? { id: 'b', sink: true, n: blockedN } : null;

    /* link widths: sqrt scale per unit, the largest link gets the max */
    const maxBytes = Math.max(1, ...apps.map(byteW), ...dests.map(byteW));
    const maxCnt = Math.max(1, ...apps.map(a => a.dns), m.gate.q, ...apps.map(a => a.blocked), blockedN);
    const wB = b => b > 0 ? Math.max(1.5, (narrow ? 18 : 24) * Math.sqrt(b / maxBytes)) : 0;
    const wC = n => n > 0 ? Math.max(1.5, (narrow ? 10 : 14) * Math.sqrt(n / maxCnt)) : 0;

    const hubs = { gate: { id: 'g', hub: 'gate' }, fw: { id: 'f', hub: 'fw' } };
    const links = [];
    const L = (s, t, kind, w, info) => { if (w > 0) links.push(Object.assign({ s, t, kind, w }, info)); };
    for (const a of apps) {
      const total = byteW(a);
      L(a, hubs.fw, 'traffic', wB(total), { tx: a.tx, rx: a.rx });
      L(a, hubs.fw, 'block', wC(a.blocked), { n: a.blocked });
      L(a, hubs.gate, 'dns', wC(a.dns), { n: a.dns, nb: a.dnsBlocked });
    }
    for (const x of dests) L(hubs.fw, x, 'traffic', wB(byteW(x)), { tx: x.tx, rx: x.rx });
    for (const s of srvs) L(hubs.gate, s, 'dns', wC(s.q || 1), { n: s.q, fail: s.fail, tx: s.tx, rx: s.rx });
    if (cache) L(hubs.gate, cache, 'dns', wC(cache.q), { n: cache.q });
    if (blocked) {
      L(hubs.fw, blocked, 'block', wC(m.fwBlocked), { n: m.fwBlocked });
      L(hubs.gate, blocked, 'block', wC(m.gate.refused), { n: m.gate.refused });
    }

    /* node heights from their links */
    const sumW = (n, dir) => links.filter(l => (dir === 'out' ? l.s : l.t) === n).reduce((s, l) => s + l.w, 0);
    const left = apps, right = [...srvs, ...(cache ? [cache] : []), ...dests, ...(blocked ? [blocked] : [])];
    for (const n of left) n.h = Math.max(4, sumW(n, 'out'));
    for (const n of right) n.h = Math.max(4, sumW(n, 'in'));
    for (const h of [hubs.gate, hubs.fw]) h.h = Math.max(6, sumW(h, 'in'), sumW(h, 'out'));
    const colH = list => list.reduce((s, n) => s + n.h, 0) + gap * 2 * Math.max(0, list.length - 1);
    const H = Math.max(240, padY * 2 + Math.max(colH(left), colH(right), hubs.gate.h + hubs.fw.h + 90));
    const place = (list, x) => {
      const free = H - padY * 2 - list.reduce((s, n) => s + n.h, 0);
      const g = list.length > 1 ? Math.min(free / (list.length - 1), 60) : 0;
      let y = padY + Math.max(0, (free - g * Math.max(0, list.length - 1)) / 2);
      for (const n of list) { n.x = x; n.y = y; y += n.h + g; }
    };
    place(left, xL);
    place(right, xR);
    /* hubs: the gate faces the DNS servers, the firewall the destinations */
    const yOf = list => list.length ? list.reduce((s, n) => s + n.y + n.h / 2, 0) / list.length : H / 2;
    const gy = srvs.length || cache ? yOf([...srvs, ...(cache ? [cache] : [])]) : padY + hubs.gate.h / 2 + 10;
    hubs.gate.x = hubs.fw.x = xM;
    hubs.gate.y = Math.max(padY + 14, gy - hubs.gate.h / 2);
    const fy = dests.length ? yOf(dests) : H / 2;
    hubs.fw.y = Math.max(hubs.gate.y + hubs.gate.h + 56, fy - hubs.fw.h / 2);
    if (hubs.fw.y + hubs.fw.h > H - padY) hubs.fw.y = Math.max(hubs.gate.y + hubs.gate.h + 40, H - padY - hubs.fw.h);
    const H2 = Math.max(H, hubs.fw.y + hubs.fw.h + padY);

    /* stack links on their nodes, ordered by the far end (fewer crossings) */
    const cy = n => n.y + n.h / 2;
    const all = [...left, ...right, hubs.gate, hubs.fw];
    for (const n of all) {
      let o = 0;
      for (const l of links.filter(l => l.s === n).sort((a, b) => cy(a.t) - cy(b.t))) { l.sy = n.y + o; o += l.w; }
      o = 0;
      for (const l of links.filter(l => l.t === n).sort((a, b) => cy(a.s) - cy(b.s))) { l.ty = n.y + o; o += l.w; }
    }
    return { W, H: H2, bw, left, right, hubs, links, narrow, blocked, cache, moreApps, moreDest };
  }

  /* ---------- drawing ---------- */
  function el(tag, attrs, parent) {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }
  function curve(x0, y0, x1, y1) {
    const mx = (x0 + x1) / 2;
    return `M${x0},${y0} C${mx},${y0} ${mx},${y1} ${x1},${y1}`;
  }
  /* more traffic = faster dashes; the negative delay keeps each stream's
   * phase across redraws (the map is rebuilt on every poll) */
  function flowAnim(bytesPerS) {
    const l = Math.log10(Math.max(10, bytesPerS));
    const d = Math.max(0.35, Math.min(4, 6 / l));
    return `animation-duration:${d.toFixed(2)}s;animation-delay:-${((performance.now() / 1000) % d).toFixed(2)}s`;
  }

  function nodeName(n) {
    if (n.hub === 'gate') return 'DNS gate';
    if (n.hub === 'fw') return V.data && V.data.mode === 'monitor' ? 'Firewall (monitor)' : 'Firewall';
    if (n.more) return n.id === 'a*' ? `${n.n} more apps` : `${n.n} more places`;
    if (n.cache) return 'gate cache';
    if (n.sink) return 'Blocked';
    if (n.uid !== undefined) return appLabel(n.uid, n.pkg);
    if (n.key !== undefined && n.q !== undefined) return n.key;
    return n.key;
  }
  function nodeSub(n, secs) {
    if (n.hub === 'gate') return `${plural(V.model.gate.q, 'lookup')}`;
    if (n.hub === 'fw') { const t = V.model.apps.reduce((s, a) => s + a.tx + a.rx, 0); return fmtB(t); }
    if (n.sink) return plural(n.n, 'attempt');
    if (n.cache) return plural(n.q, 'answer');
    if (n.q !== undefined && n.key !== undefined) return plural(n.q, 'lookup') + (n.fail ? ` · ${n.fail} failed` : '');
    const parts = [];
    if (n.tx + n.rx) parts.push(`↑${fmtB(n.tx)} ↓${fmtB(n.rx)}`);
    if (n.dns) parts.push(plural(n.dns, 'lookup'));
    if (n.blocked) parts.push(`${n.blocked} blocked`);
    if (n.hosts && n.hosts.size > 1) parts.push(`${n.hosts.size} hosts`);
    return parts.join(' · ');
  }
  function nodeTip(n) {
    const secs = winSecs();
    const name = nodeName(n);
    if (n.hub === 'gate') {
      const g = V.model.gate;
      return `DNS gate (netgate, 127.0.0.1:53)\n${plural(g.q, 'lookup')}: ${g.cache} from its cache, ${g.refused} refused by your rules, ${g.q - g.cache - g.refused} sent to DNS servers`;
    }
    if (n.hub === 'fw') return `Firewall (eBPF on every connection and packet)\n${V.model.fwBlocked} attempts blocked`;
    if (n.sink) return `Blocked: ${V.model.fwBlocked} connection attempts by the firewall, ${V.model.gate.refused} lookups by the DNS gate`;
    if (n.cache) return `Answered from the DNS gate's cache: ${n.q}`;
    if (n.q !== undefined && n.key !== undefined) return `DNS server ${n.key}\n${plural(n.q, 'lookup')} sent${n.fail ? `, ${n.fail} unanswered` : ''}\n↑${fmtB(n.tx)} ↓${fmtB(n.rx)}`;
    const r = [`${name}`, `↑ ${fmtB(n.tx)} (${fmtRate(n.tx, secs)})  ↓ ${fmtB(n.rx)} (${fmtRate(n.rx, secs)})`];
    if (n.dns) r.push(`${plural(n.dns, 'lookup')}${n.dnsBlocked ? `, ${n.dnsBlocked} refused` : ''}`);
    if (n.blocked) r.push(`${n.blocked} blocked attempts`);
    if (n.hosts && n.hosts.size) r.push([...n.hosts].slice(0, 4).join(', ') + (n.hosts.size > 4 ? ', …' : ''));
    return r.join('\n');
  }
  function linkTip(l) {
    const a = nodeName(l.s), b = nodeName(l.t);
    if (l.kind === 'traffic') return `${a} → ${b}\nsent ↑ ${fmtB(l.tx)}, received ↓ ${fmtB(l.rx)}`;
    if (l.kind === 'dns') return `${a} → ${b}\n${plural(l.n, 'lookup')}${l.nb ? `, ${l.nb} refused` : ''}${l.fail ? `, ${l.fail} unanswered` : ''}`;
    return `${a} → ${b}\n${plural(l.n, 'blocked attempt')}`;
  }

  function drawMap() {
    const wrap = $('vizWrap'), svg = $('vizSvg');
    const W = Math.max(300, wrap.clientWidth || 360);
    const m = V.model, Lo = layout(m, W);
    V.layout = Lo;
    svg.setAttribute('viewBox', `0 0 ${W} ${Lo.H}`);
    svg.setAttribute('width', W);
    svg.setAttribute('height', Lo.H);
    svg.innerHTML = '';
    if (!Lo.left.length && !Lo.right.length) {
      el('text', { x: W / 2, y: 60, 'text-anchor': 'middle', class: 'vt-empty' }, svg).textContent =
        V.live ? 'No traffic in this window yet' : 'No traffic in this window';
      return;
    }
    const secs = winSecs();
    const gL = el('g', {}, svg), gN = el('g', {}, svg), gT = el('g', {}, svg);
    const anim = V.live && !reduceMotion;
    for (const l of Lo.links) {
      const x0 = l.s.x + Lo.bw, x1 = l.t.x;
      const key = linkKey(l);
      if (l.kind === 'traffic') {
        const tot = l.tx + l.rx || 1;
        const wu = l.w * l.tx / tot, wd = l.w - wu;
        const parts = [[wu, C.up, l.tx, 0], [wd, C.down, l.rx, wu]];
        for (const [w, col, bytes, off] of parts) {
          if (w < 0.4) continue;
          const d = curve(x0, l.sy + off + w / 2, x1, l.ty + off + w / 2);
          el('path', { d, stroke: col, 'stroke-width': w, class: 'vl', 'stroke-opacity': 0.55, 'data-k': key, 'data-tip': linkTip(l) }, gL);
          if (anim && bytes > 0)
            el('path', { d, stroke: '#ffffff', 'stroke-width': Math.max(1, Math.min(w * 0.5, 3)), class: 'vl-dash' + (col === C.down ? ' rev' : ''),
                         style: flowAnim(bytes / secs), 'pointer-events': 'none' }, gL);
        }
      } else {
        const col = l.kind === 'dns' ? C.dns : C.block;
        const d = curve(x0, l.sy + l.w / 2, x1, l.ty + l.w / 2);
        el('path', { d, stroke: col, 'stroke-width': l.w, class: 'vl' + (l.kind === 'block' ? ' vl-block' : ''),
                     'stroke-opacity': l.kind === 'block' ? 0.9 : 0.6, 'data-k': key, 'data-tip': linkTip(l) }, gL);
        if (anim && l.kind === 'dns')
          el('path', { d, stroke: '#ffffff', 'stroke-width': Math.max(1, Math.min(l.w * 0.5, 2.5)), class: 'vl-dash',
                       style: flowAnim(l.n * 400 / secs), 'pointer-events': 'none' }, gL);
      }
    }
    const fo = V.focus;
    const nodes = [...Lo.left, ...Lo.right, Lo.hubs.gate, Lo.hubs.fw];
    for (const n of nodes) {
      const col = n.hub === 'gate' || n.cache || (n.q !== undefined && n.key !== undefined) ? C.dns
                : n.hub === 'fw' ? C.hub : n.sink ? C.block : n.more ? C.more : C.node;
      const sel = fo && nodeKey(n) === focusKey(fo);
      el('rect', { x: n.x, y: n.y, width: Lo.bw, height: n.h, rx: 3, fill: col, class: 'vn' + (sel ? ' sel' : ''),
                   'data-k': nodeKey(n), 'data-tip': nodeTip(n) }, gN);
      /* labels: apps right of the bar, destinations left, hubs above */
      const name = nodeName(n), sub = nodeSub(n, secs);
      let tx, anchor, ty = n.y + n.h / 2;
      const maxCh = Lo.narrow ? 17 : 26;
      if (n.hub) { tx = n.x + Lo.bw / 2; anchor = 'middle'; ty = n.y - 16; }
      else if (Lo.left.includes(n)) { tx = n.x + Lo.bw + 5; anchor = 'start'; }
      else { tx = n.x - 5; anchor = 'end'; }
      const t = el('text', { x: tx, y: n.hub ? ty : ty - 2, 'text-anchor': anchor, class: 'vt-name', 'data-k': nodeKey(n), 'data-tip': nodeTip(n) }, gT);
      t.textContent = (n.sink ? '⛔ ' : '') + trunc(name, n.hub ? 22 : maxCh);
      if (sub) {
        const s = el('text', { x: tx, y: n.hub ? ty + 11 : ty + 10, 'text-anchor': anchor, class: 'vt-sub', 'data-k': nodeKey(n), 'data-tip': nodeTip(n) }, gT);
        s.textContent = trunc(sub, n.hub ? 30 : maxCh + 8);
      }
    }
  }
  const nodeKey = n => n.hub ? 'h:' + n.hub : n.more ? 'm:' + n.id : n.cache ? 'c:' : n.sink ? 'b:'
                     : n.uid !== undefined ? 'a:' + n.uid : n.q !== undefined ? 's:' + n.key : 'd:' + n.key;
  /* the map node a focus belongs to (tapping it again returns to everything) */
  const focusKey = f => f.kind === 'app' ? 'a:' + f.uid : f.kind === 'dest' ? 'd:' + f.id : f.kind === 'srv' ? 's:' + f.id
                      : f.kind === 'cache' ? 'c:' : f.kind === 'blocked' ? 'b:' : f.kind === 'gate' ? 'h:gate'
                      : f.kind === 'fw' ? 'h:fw' : f.kind === 'more-dest' ? 'm:d*' : '';
  function linkKey(l) { /* a link focuses on its outer end */
    if (l.s.hub) return nodeKey(l.t);
    return nodeKey(l.s);
  }

  function legend() {
    const sw = (c, dash) => `<svg width="22" height="8" aria-hidden="true"><line x1="1" y1="4" x2="21" y2="4" stroke="${c}" stroke-width="5"${dash ? ' stroke-dasharray="4 3"' : ''}/></svg>`;
    $('vizLegend').innerHTML =
      `<span>${sw(C.up)} sent ↑</span><span>${sw(C.down)} received ↓</span>` +
      `<span>${sw(C.dns)} DNS lookups</span><span>${sw(C.block, 1)} ⛔ blocked</span>`;
  }

  /* ---------- timeline ---------- */
  function drawTimeline() {
    const s = V.series, svg = $('vizTl'), wrap = $('vizTlWrap');
    const W = Math.max(300, wrap.clientWidth || 360), H = 84, mid = 40, amp = 34;
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    svg.setAttribute('width', W);
    svg.setAttribute('height', H);
    svg.innerHTML = '';
    if (!s || !s.tx || !s.tx.length) return;
    const n = s.tx.length, x = i => (i + 0.5) * W / n;
    const now = V.data ? V.data.now : Date.now();
    const tmin = s.t0, tmax = Math.max(now, s.t0 + n * s.step);
    V.tl = { W, tmin, tmax, oldest: V.data ? V.data.oldest : tmin };
    const tx2x = t => (t - tmin) / (tmax - tmin) * W;
    /* one shared scale for both directions, square-root compressed so a
     * trickle of upload stays visible next to a big download */
    const mx = Math.sqrt(Math.max(1, ...s.tx, ...s.rx));
    const up = s.tx.map((v, i) => `${x(i).toFixed(1)},${(mid - amp * Math.sqrt(v) / mx).toFixed(1)}`);
    const dn = s.rx.map((v, i) => `${x(i).toFixed(1)},${(mid + amp * Math.sqrt(v) / mx).toFixed(1)}`);
    const defs = el('defs', {}, svg), pat = el('pattern', { id: 'vizHatch', width: 6, height: 6, patternUnits: 'userSpaceOnUse', patternTransform: 'rotate(45)' }, defs);
    el('line', { x1: 0, y1: 0, x2: 0, y2: 6, stroke: '#3a4658', 'stroke-width': 2 }, pat);
    V.tl.gaps = gaps(tmin, tmax);
    for (const [a, b] of V.tl.gaps)
      el('rect', { x: Math.max(0, tx2x(a)), y: 0, width: Math.max(1, Math.min(W, tx2x(b)) - Math.max(0, tx2x(a))), height: H, fill: 'url(#vizHatch)' }, svg);
    el('line', { x1: 0, y1: mid, x2: W, y2: mid, stroke: '#474747', 'stroke-width': 1 }, svg);
    el('polygon', { points: `${x(0)},${mid} ${up.join(' ')} ${x(n - 1)},${mid}`, fill: C.up, 'fill-opacity': 0.75 }, svg);
    el('polygon', { points: `${x(0)},${mid} ${dn.join(' ')} ${x(n - 1)},${mid}`, fill: C.down, 'fill-opacity': 0.75 }, svg);
    const bmax = Math.max(1, ...s.blocked);
    s.blocked.forEach((v, i) => {
      if (!v) return;
      const h = 2 + 6 * v / bmax;
      el('rect', { x: x(i) - 1, y: H - h, width: 2, height: h, fill: C.block }, svg);
    });
    const t1 = V.live ? now : V.t1, t0 = V.win ? t1 - V.win : V.tl.oldest;
    const wx0 = Math.max(0, tx2x(t0)), wx1 = Math.min(W, tx2x(t1));
    el('rect', { x: wx0, y: 0.5, width: Math.max(3, wx1 - wx0), height: H - 1, fill: 'rgba(61,139,253,.16)', stroke: '#3d8bfd', 'stroke-width': 1, rx: 2 }, svg);
    el('line', { id: 'vizTlCross', x1: -10, x2: -10, y1: 0, y2: H, stroke: '#e7ecf3', 'stroke-width': 1, 'stroke-opacity': 0.6 }, svg);
    $('vizOld').textContent = fmtAgo(V.tl.oldest);
    $('vizWhen').textContent = V.live ? `live · last ${V.win ? fmtSpan(V.win) : 'all'}`
                                      : `${fmtTime(t0)} – ${fmtTime(t1)}`;
  }

  function tlTime(ev) {
    const b = $('vizTl').getBoundingClientRect();
    const f = Math.min(1, Math.max(0, (ev.clientX - b.left) / b.width));
    return V.tl.tmin + f * (V.tl.tmax - V.tl.tmin);
  }
  function tlTip(ev) {
    const s = V.series;
    if (!s || !V.tl) return;
    const t = tlTime(ev), i = Math.min(s.tx.length - 1, Math.max(0, Math.floor((t - s.t0) / s.step)));
    const b = $('vizTl').getBoundingClientRect(), px = ev.clientX - b.left;
    const cross = $('vizTlCross');
    if (cross) { const xx = px * V.tl.W / b.width; cross.setAttribute('x1', xx); cross.setAttribute('x2', xx); }
    const tip = $('vizTlTip');
    const gap = (V.tl.gaps || []).some(([a, b]) => t >= a && t <= b);
    tip.textContent = gap ? `${fmtTime(t)}  not recorded (the map was closed)`
      : `${fmtTime(s.t0 + i * s.step)}  ↑${fmtRate(s.tx[i], s.step / 1000)}  ↓${fmtRate(s.rx[i], s.step / 1000)}` +
        `${s.dns[i] ? `  ${plural(s.dns[i], 'lookup')}` : ''}${s.blocked[i] ? `  ⛔${s.blocked[i]}` : ''}`;
    tip.classList.remove('hidden');
    tip.style.left = Math.min(Math.max(0, px - 90), b.width - 200) + 'px';
  }
  let dragT = null, dragTimer = 0;
  function tlSeek(ev) {
    if (!V.tl) return;
    const lo = V.tl.oldest + (V.win || 0), hi = daemonNow();
    let t = tlTime(ev);
    if (V.win) t += V.win / 2; /* the touch point is the window's centre */
    V.t1 = Math.round(Math.min(hi, Math.max(lo, t)));
    if (V.live) setLive(false);
    drawTimeline();
    clearTimeout(dragTimer);
    dragTimer = setTimeout(() => load(true), 180);
  }

  /* ---------- tiles ---------- */
  function winSecs() {
    const d = V.data;
    return d ? Math.max(1, (d.t1 - Math.max(d.t0, d.oldest - 1000)) / 1000) : 10;
  }
  function drawTiles() {
    const d = V.data, t = d.total, secs = winSecs(), m = V.model;
    const fo = V.focus && V.focus.kind === 'dest';
    const tx = fo ? m.apps.reduce((s, a) => s + a.tx, 0) : t.tx - d.gate.tx;
    const rx = fo ? m.apps.reduce((s, a) => s + a.rx, 0) : t.rx - d.gate.rx;
    const bl = m.fwBlocked + m.gate.refused;
    const tile = (lab, val, sub, cls) => `<div class="vtile ${cls || ''}"><div class="small muted">${lab}</div><div class="vval">${val}</div><div class="small muted">${sub}</div></div>`;
    $('vizTiles').innerHTML =
      tile('<span class="vsw" style="background:' + C.up + '"></span>Sent', fmtRate(tx, secs), fmtB(tx) + ' in ' + fmtSpan(secs * 1000)) +
      tile('<span class="vsw" style="background:' + C.down + '"></span>Received', fmtRate(rx, secs), fmtB(rx) + ' in ' + fmtSpan(secs * 1000)) +
      tile('<span class="vsw" style="background:' + C.dns + '"></span>DNS lookups', fmtN(m.gate.q), m.gate.q ? `${Math.round(100 * m.gate.cache / m.gate.q)}% from cache` : '—') +
      tile('⛔ Blocked', fmtN(bl), `${plural(m.fwBlocked, 'connection')} · ${plural(m.gate.refused, 'lookup')}`, bl ? 'bad' : '');
  }

  /* ---------- details (the table view) ---------- */
  /* compact rows: two lines per cell so a phone needs no sideways scroll */
  const showApp = () => !V.focus || V.focus.kind !== 'app';
  function flowRow(f, i) {
    const dst = f.host || f.ip;
    const bad = flowBlocked(f);
    const verdict = bad ? badge('err', `⛔ ${f.refused ? f.refused + ' refused' : ''}${f.refused && f.drops ? ', ' : ''}${f.drops ? f.drops + ' dropped' : ''}`)
                        : badge(f.v === 'allow' ? 'ok' : 'muted', esc(f.v === 'allow' ? 'allowed' : f.v === 'pass' ? 'passed' : f.v === 'sys' ? 'system' : 'in'));
    return `<tr data-f="${i}"><td class="ell"><span class="mono">${esc(trunc(dst, 48))}</span>
        <div class="muted ell">${showApp() ? esc(appLabel(f.uid, f.pkg)) + ' · ' : ''}<span class="mono">${esc(f.ip)}:${f.port}</span> ${protoName(f.proto)}</div></td>
      <td class="num">↑ ${fmtB(f.tx)}<div>↓ ${fmtB(f.rx)}</div></td><td class="vv">${verdict}</td></tr>`;
  }
  function dnsRow(q, i) {
    const route = q.via === 'refused' ? badge('err', '⛔ refused') : q.via === 'cache' ? badge('acc', 'cache')
                : q.via === 'upstream' ? badge('ok', esc(q.server || 'server')) : badge('warn', esc(q.via) + (q.server ? ' ' + esc(q.server) : ''));
    return `<tr data-q="${i}"><td class="ell"><span class="mono">${esc(trunc(q.q, 48))}</span> <span class="muted">${qtName(q.qtype)}</span>
        <div class="muted ell">${fmtTime(q.ts)}${showApp() ? ' · ' + esc(appLabel(q.uid, q.pkg)) : ''}</div></td>
      <td class="vv">${route}<div class="muted small">${q.via === 'refused' ? '' : q.ms + ' ms'}</div></td></tr>`;
  }
  function table(head, rows, more) {
    if (!rows.length) return '<div class="muted small">nothing in this window</div>';
    return `<div class="vtable-wrap"><table class="vt"><thead><tr>${head.map(h => `<th${h.n ? ' class="num"' : ''}>${h.t}</th>`).join('')}</tr></thead>
      <tbody>${rows.join('')}</tbody></table></div>${more ? `<button class="sec mini vmore">${more}</button>` : ''}`;
  }
  const FLOW_HEAD = [{ t: 'Destination' }, { t: 'Bytes', n: 1 }, { t: 'Verdict' }];
  const DNS_HEAD = [{ t: 'Name' }, { t: 'Answered by' }];

  function drawDetail() {
    const m = V.model, d = V.data, fo = V.focus;
    let flows = m.flows.filter(f => !f.gate), dns = m.dns;
    let title = 'Everything in this window', head = '';
    let tabs = ['apps', 'conn', 'dns', 'block'];
    if (fo) {
      if (fo.kind === 'app') {
        title = esc(fo.label);
        head = `<div class="apphead">${iconImg(fo.pkg, '')}<div class="grow">
          <div class="muted small mono">${esc(fo.pkg || '')}<br>uid ${fo.uid}</div></div>
          ${fo.pkg && !fo.pkg.startsWith('uid:') && fo.pkg !== 'unknown' ? `<button class="mini" id="vizOpenApp">Rules…</button>` : ''}</div>`;
        tabs = ['conn', 'dns', 'block'];
      } else if (fo.kind === 'dest') {
        title = esc(fo.id);
        head = `<div class="small muted">${plural(new Set(flows.map(f => f.uid)).size, 'app')} talked to <b class="mono">${esc(fo.id)}</b> in this window.</div>`;
        tabs = ['conn', 'dns', 'block'];
      } else if (fo.kind === 'gate') {
        title = 'DNS gate'; tabs = ['dns']; flows = [];
        head = `<div class="hint">Every app's lookup goes to netgate's DNS gate first. It refuses names your rules block, answers repeats from its cache and sends the rest to the DNS servers (Settings → Upstream DNS).</div>`;
      } else if (fo.kind === 'srv') {
        title = 'DNS server ' + esc(fo.id); tabs = ['dns'];
        dns = dns.filter(q => (q.server || 'no server') === fo.id && q.via !== 'cache' && q.via !== 'refused');
      } else if (fo.kind === 'cache') {
        title = 'Answered from the gate cache'; tabs = ['dns'];
        dns = dns.filter(q => q.via === 'cache');
      } else if (fo.kind === 'fw') {
        title = 'Firewall'; tabs = ['conn', 'block'];
        head = `<div class="hint">Checks every connection when it starts and every packet it sends, by app (uid) and address. Addresses open only after an allowed lookup, or by your IP rules.</div>`;
      } else if (fo.kind === 'blocked') {
        title = 'Blocked'; tabs = ['block'];
      } else if (fo.kind === 'more-dest') {
        title = 'All destinations'; tabs = ['dests'];
      }
    }
    if (!tabs.includes(V.tab)) V.tab = tabs[0];
    const names = { apps: 'Apps', conn: 'Connections', dns: 'Lookups', block: '⛔ Blocked', dests: 'Destinations' };
    let body = '';
    const n = V.rows;
    if (V.tab === 'apps') {
      const apps = m.apps.slice().sort((a, b) => (b.tx + b.rx) - (a.tx + a.rx) || b.dns - a.dns);
      body = table([{ t: 'App' }, { t: 'Bytes', n: 1 }, { t: 'Lookups', n: 1 }, { t: 'Blocked', n: 1 }],
        apps.slice(0, n).map(a => `<tr data-a="${a.uid}"><td class="ell">${esc(appLabel(a.uid, a.pkg))}<div class="muted ell mono">${esc(a.pkg)}</div></td>
          <td class="num">↑ ${fmtB(a.tx)}<div>↓ ${fmtB(a.rx)}</div></td><td class="num">${a.dns}</td>
          <td class="num">${a.blocked + a.dnsBlocked ? '⛔ ' + (a.blocked + a.dnsBlocked) : ''}</td></tr>`),
        apps.length > n ? `show ${apps.length - n} more` : '');
    } else if (V.tab === 'conn') {
      const list = flows.filter(f => f.tx + f.rx > 0);
      V.rowFlows = list;
      body = table(FLOW_HEAD, list.slice(0, n).map(flowRow), list.length > n ? `show ${list.length - n} more` : '');
      if (d.more_flows && (!fo || fo.kind !== 'dest')) body += `<div class="hint">${d.more_flows} smaller connections not listed.</div>`;
    } else if (V.tab === 'dns') {
      let list = dns;
      if (fo && fo.kind === 'gate') {
        const flt = V.dnsFilter;
        list = flt === 'all' ? dns : dns.filter(q => flt === 'failed' ? (q.via === 'timeout' || q.via === 'failed') : q.via === flt);
        body += `<div class="seg vfilt">${['all', 'upstream', 'cache', 'refused', 'failed'].map(k => `<button data-df="${k}" class="${k === flt ? 'on' : ''}">${k}</button>`).join('')}</div>`;
      }
      V.rowDns = list;
      body += table(DNS_HEAD, list.slice(0, n).map(dnsRow), list.length > n ? `show ${list.length - n} more` : '');
      if (d.more_dns) body += `<div class="hint">${d.more_dns} older lookups in this window not listed — pick a shorter window.</div>`;
    } else if (V.tab === 'block') {
      const bf = flows.filter(flowBlocked);
      const bq = dns.filter(q => q.via === 'refused');
      V.rowFlows = bf;
      V.rowDns = bq;
      body = `<div class="small"><b>Connections</b> <span class="muted">— refused by the firewall (no allow rule for this app and address, or a block rule)</span></div>` +
        table(FLOW_HEAD, bf.slice(0, n).map(flowRow), '') +
        `<div class="small" style="margin-top:10px"><b>Lookups</b> <span class="muted">— refused by the DNS gate (a block rule, or the app has no access)</span></div>` +
        table(DNS_HEAD, bq.slice(0, n).map(dnsRow), '');
    } else if (V.tab === 'dests') {
      const ds = m.dests.slice().sort((a, b) => (b.tx + b.rx) - (a.tx + a.rx));
      body = table([{ t: 'Destination' }, { t: 'Apps', n: 1 }, { t: 'Bytes', n: 1 }],
        ds.slice(0, n).map(x => `<tr data-d="${esc(x.key)}"><td class="ell mono">${esc(x.key)}</td><td class="num">${x.uids.size}</td>
          <td class="num">↑ ${fmtB(x.tx)}<div>↓ ${fmtB(x.rx)}</div></td></tr>`),
        ds.length > n ? `show ${ds.length - n} more` : '');
    }
    $('vizDetail').innerHTML = `<div class="card"><div class="row tight"><b class="ell">${title}</b>
        <span class="small muted nowrap">${fmtSpan(winSecs() * 1000)}${V.live ? ' · live' : ' · paused'}</span>
        ${fo ? '<button class="sec vback-btn" data-back title="Leave the focus and show everything">◀ All traffic</button>' : ''}</div>${head}
      ${tabs.length > 1 ? `<div class="seg wide vtabs">${tabs.map(t => `<button data-tab="${t}" class="${t === V.tab ? 'on' : ''}">${names[t]}</button>`).join('')}</div>` : ''}
      <div class="vbody">${body}</div></div>`;
  }

  /* ---------- focus ---------- */
  function setFocus(f) {
    V.focus = f;
    V.rows = 60;
    if (f && f.kind === 'app') V.tab = 'conn';
    else if (f && (f.kind === 'gate' || f.kind === 'srv' || f.kind === 'cache')) V.tab = 'dns';
    else if (f && f.kind === 'blocked') V.tab = 'block';
    else if (!f) V.tab = 'apps';
    drawFocusChip();
    V.series = null; /* the timeline follows an app focus */
    load(true);
  }
  function drawFocusChip() {
    const f = V.focus;
    $('vizFocus').innerHTML = f ? `<span class="chip">Showing only: <b>${esc(f.label)}</b>
      <button class="mini sec" id="vizUnfocus" title="Show everything again">✕</button></span>` : '';
    const b = $('vizUnfocus');
    if (b) b.onclick = () => setFocus(null);
    /* the same way back right above the map, where the tap happened */
    $('vizBack').classList.toggle('hidden', !f);
    $('vizBackWhat').textContent = f ? f.label : '';
  }
  function focusFromKey(k) {
    const m = V.model;
    if (!k) return;
    const [kind, id] = [k.slice(0, k.indexOf(':')), k.slice(k.indexOf(':') + 1)];
    if (kind === 'a') {
      const uid = +id, a = m.apps.find(x => x.uid === uid) || { pkg: '' };
      setFocus({ kind: 'app', uid, pkg: a.pkg, label: appLabel(uid, a.pkg) });
    } else if (kind === 'd') setFocus({ kind: 'dest', id, label: id });
    else if (kind === 's') setFocus({ kind: 'srv', id, label: 'DNS server ' + id });
    else if (kind === 'c') setFocus({ kind: 'cache', label: 'gate cache' });
    else if (kind === 'b') setFocus({ kind: 'blocked', label: 'blocked' });
    else if (kind === 'h') setFocus(id === 'gate' ? { kind: 'gate', label: 'DNS gate' } : { kind: 'fw', label: 'Firewall' });
    else if (kind === 'm') {
      if (id === 'a*') { setFocus(null); V.tab = 'apps'; }
      else setFocus({ kind: 'more-dest', label: 'all destinations' });
    }
  }

  function flowModal(f) {
    const dst = f.host || f.ip;
    const why = flowBlocked(f) ? `Blocked: ${f.refused ? `${f.refused} connection attempt${f.refused > 1 ? 's' : ''} refused` : ''}${f.refused && f.drops ? ', ' : ''}${f.drops ? `${f.drops} packets dropped` : ''}` +
                (f.rule ? ` by rule r${f.rule}` : ' (no allow rule for this app and address)')
              : verdictText(f.v) + (f.rule ? ` by rule r${f.rule}` : '');
    modal(`<h3>Connection</h3>
      <p class="small"><b>${esc(appLabel(f.uid, f.pkg))}</b> <span class="muted mono">${esc(f.pkg)} · uid ${f.uid}</span><br>
      → <span class="mono">${esc(dst)}</span><br><span class="muted mono">${esc(f.ip)} port ${f.port} ${protoName(f.proto)}${f.lport ? ' · local port ' + f.lport : ''}</span></p>
      <table class="vt"><tbody>
        <tr><td>This window</td><td class="num">↑ ${fmtB(f.tx)} · ${f.txp} pkts</td><td class="num">↓ ${fmtB(f.rx)} · ${f.rxp} pkts</td></tr>
        <tr><td>Since it started</td><td class="num">↑ ${fmtB(f.ttx)}</td><td class="num">↓ ${fmtB(f.trx)}</td></tr>
        <tr><td>Started</td><td colspan="2">${fmtTime(f.first)} (${fmtAgo(f.first)})</td></tr>
        <tr><td>Last activity</td><td colspan="2">${fmtTime(f.last)} (${fmtAgo(f.last)})</td></tr>
        <tr><td>Verdict</td><td colspan="2">${esc(why)}</td></tr>
      </tbody></table>
      <div class="chips"><button id="mfA">Only this app</button><button id="mfD" class="sec">Only ${esc(trunc(destKey(f), 24))}</button>
      ${f.pkg && !f.pkg.startsWith('uid:') ? '<button id="mfO" class="sec">Rules…</button>' : ''}<button id="mfC" class="sec">Close</button></div>`);
    $('mfC').onclick = closeModal;
    $('mfA').onclick = () => { closeModal(); setFocus({ kind: 'app', uid: f.uid, pkg: f.pkg, label: appLabel(f.uid, f.pkg) }); };
    $('mfD').onclick = () => { closeModal(); setFocus({ kind: 'dest', id: destKey(f), label: destKey(f) }); };
    if ($('mfO')) $('mfO').onclick = () => { closeModal(); openApp(f.pkg); };
  }
  function dnsModal(q) {
    const route = q.via === 'refused' ? 'Refused by the DNS gate' + (q.rule ? ` (rule r${q.rule})` : ' (the app may not reach this name)')
                : q.via === 'cache' ? 'Answered from the gate cache'
                : q.via === 'upstream' ? `Sent to DNS server ${q.server}`
                : q.via === 'timeout' ? `No answer from ${q.server || 'the DNS servers'} in time` : 'Could not be sent (no DNS server)';
    modal(`<h3>Lookup</h3>
      <p class="small"><b>${esc(appLabel(q.uid, q.pkg))}</b> <span class="muted mono">${esc(q.pkg)}</span><br>
      asked for <span class="mono">${esc(q.q)}</span> (${qtName(q.qtype)}) at ${fmtTime(q.ts)}</p>
      <table class="vt"><tbody>
        <tr><td>Gate verdict</td><td>${esc(q.v)}${q.asked ? ' (after a prompt)' : ''}</td></tr>
        <tr><td>Route</td><td>${esc(route)}</td></tr>
        <tr><td>Answer</td><td>${rcodeName(q.rcode)}${q.n ? ` · ${q.n} address${q.n === 1 ? '' : 'es'}` : ''}${q.addrs && q.addrs.length ? '<br><span class="mono">' + q.addrs.map(esc).join('<br>') + '</span>' : ''}</td></tr>
        <tr><td>Took</td><td>${q.ms} ms</td></tr>
      </tbody></table>
      <div class="chips"><button id="mqA">Only this app</button><button id="mqD" class="sec">Only ${esc(trunc(domainOf(q.q), 24))}</button><button id="mqC" class="sec">Close</button></div>`);
    $('mqC').onclick = closeModal;
    $('mqA').onclick = () => { closeModal(); setFocus({ kind: 'app', uid: q.uid, pkg: q.pkg, label: appLabel(q.uid, q.pkg) }); };
    $('mqD').onclick = () => { closeModal(); setFocus({ kind: 'dest', id: domainOf(q.q), label: domainOf(q.q) }); };
  }

  /* ---------- render ---------- */
  function render() {
    if (!V.data) return;
    V.model = buildModel(V.data);
    drawTiles();
    drawTimeline();
    drawMap();
    drawDetail();
  }

  function setLive(on) {
    V.live = on;
    if (on) V.t1 = 0;
    $('vizPlay').textContent = on ? '❚❚ Pause' : '▶ Live';
    $('vizPlay').classList.toggle('sec', on);
    if (on) load(true); else if (!V.t1 && V.data) { V.t1 = V.data.t1; render(); }
  }

  /* ---------- events ---------- */
  function tipOn(wrapId, tipId) {
    const wrap = $(wrapId), tip = $(tipId);
    wrap.addEventListener('pointermove', ev => {
      if (ev.pointerType === 'touch') return;
      const t = ev.target.closest('[data-tip]');
      if (!t) { tip.classList.add('hidden'); return; }
      tip.textContent = t.getAttribute('data-tip');
      tip.classList.remove('hidden');
      const b = wrap.getBoundingClientRect();
      tip.style.left = Math.min(ev.clientX - b.left + 12, b.width - 230) + 'px';
      tip.style.top = (ev.clientY - b.top + 14) + 'px';
    });
    wrap.addEventListener('pointerleave', () => tip.classList.add('hidden'));
  }

  function init() {
    legend();
    tipOn('vizWrap', 'vizTip');
    /* tap: focus a node; tap the focused node again or double-tap anywhere
     * on the map: back to everything */
    let lastTap = { t: 0, x: 0, y: 0 };
    $('vizSvg').addEventListener('click', ev => {
      const now = performance.now();
      const dbl = now - lastTap.t < 400 && Math.hypot(ev.clientX - lastTap.x, ev.clientY - lastTap.y) < 40;
      lastTap = dbl ? { t: 0, x: 0, y: 0 } : { t: now, x: ev.clientX, y: ev.clientY };
      if (dbl) { if (V.focus) setFocus(null); return; }
      const t = ev.target.closest('[data-k]');
      if (!t) return;
      const k = t.getAttribute('data-k');
      if (V.focus && k === focusKey(V.focus)) { setFocus(null); return; }
      focusFromKey(k);
    });
    $('vizBackBtn').onclick = () => setFocus(null);
    $('vizWin').querySelectorAll('button').forEach(b => b.onclick = () => {
      V.win = +b.dataset.w;
      $('vizWin').querySelectorAll('button').forEach(x => x.classList.toggle('on', x === b));
      if (!V.live && V.win && V.data && V.t1 - V.win < V.data.oldest) V.t1 = V.data.oldest + V.win;
      load(true);
    });
    $('vizPlay').onclick = () => setLive(!V.live);
    const tl = $('vizTlWrap');
    tl.addEventListener('pointerdown', ev => { dragT = true; tl.setPointerCapture(ev.pointerId); tlSeek(ev); });
    tl.addEventListener('pointermove', ev => { if (dragT) tlSeek(ev); tlTip(ev); });
    tl.addEventListener('pointerup', () => { dragT = null; });
    tl.addEventListener('pointercancel', () => { dragT = null; });
    tl.addEventListener('pointerleave', () => { $('vizTlTip').classList.add('hidden'); });
    $('vizDetail').addEventListener('click', ev => {
      const b = ev.target.closest('button,tr');
      if (!b) return;
      if (b.id === 'vizOpenApp' && V.focus) { openApp(V.focus.pkg); return; }
      if (b.dataset.back !== undefined) { setFocus(null); return; }
      if (b.dataset.tab) { V.tab = b.dataset.tab; V.rows = 60; drawDetail(); return; }
      if (b.dataset.df) { V.dnsFilter = b.dataset.df; drawDetail(); return; }
      if (b.classList.contains('vmore')) { V.rows += 200; drawDetail(); return; }
      if (b.dataset.f !== undefined) { flowModal(V.rowFlows[+b.dataset.f]); return; }
      if (b.dataset.q !== undefined) { dnsModal(V.rowDns[+b.dataset.q]); return; }
      if (b.dataset.a !== undefined) { focusFromKey('a:' + b.dataset.a); return; }
      if (b.dataset.d !== undefined) { focusFromKey('d:' + b.dataset.d); return; }
    });
    $('vizKeep').onchange = async e => {
      const s = +e.target.value;
      const r = await ctl('config.set', { viz_retention_s: s });
      toast(r.ok ? `keeping ${fmtSpan(s * 1000)} of history in memory` : 'failed: ' + r.error);
      V.series = null;
      setTimeout(() => load(true), 1200);
    };
    $('vizCap').onchange = async e => {
      const c = e.target.value;
      /* history length 0 was the old "off": give it a length again */
      const body = { viz_capture: c };
      if (c !== 'off' && !(V.data && V.data.retention_s)) body.viz_retention_s = +$('vizKeep').value || 600;
      const r = await ctl('config.set', body);
      toast(!r.ok ? 'failed: ' + r.error
        : c === 'off' ? 'recording off, history dropped'
        : c === 'always' ? 'recording all the time' : 'recording only while the map is open');
      V.series = null;
      setTimeout(() => load(true), 600);
    };
    let rz = 0;
    window.addEventListener('resize', () => { clearTimeout(rz); rz = setTimeout(() => V.data && render(), 200); });
    setInterval(() => { if (V.shown && V.live && !document.hidden) load(false); }, 1500);
  }

  window.vizShow = on => {
    const was = V.shown;
    V.shown = on;
    if (on && !was) load(true);
  };
  init();
  if (typeof monView !== 'undefined' && monView === 'map' && $('tab-monitor').classList.contains('on')) window.vizShow(true);
})();
