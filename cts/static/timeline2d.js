// Flat timeline: the Timeline view's default mode (the 3D "time tunnel" in timeline3d.js is the other).
// Time runs left to right on a straight axis, one row per host or outside address, so an analyst reads
// it like any incident timeline:
//   * an activity strip over the whole run (flows per stretch of time, split by kind), with a box that
//     marks the stretch shown below; drag on the strip, or across the rows, to zoom into a stretch;
//   * host rows, the ones with alerts, indicator lookups or flagged cloud calls first, in the order they
//     first got involved, then the busiest of the rest; each row shows its traffic as bars (flows per
//     few pixels of time, coloured by the most telling kind) and its events as markers;
//   * Windows event log alerts (Hayabusa, T.windows) as ▲ markers on the row of the host the computer
//     was tied to, or on a row of their own for a computer with no address; each keeps its rule's
//     author, as the rules' licence (DRL 1.1) asks;
//   * an event table under the chart that stays in step with it: it lists the events in the stretch
//     shown, sorts, filters, exports to CSV and, in a case, pins several events at once.
// This file only defines window.VFTimeline2D; timeline3d.js calls it with the data and helpers it
// already has, after vf_data.js has unpacked the data, so nothing here reads the data on its own.
window.VFTimeline2D = function (X) {
'use strict';
const {T, root, COL, hex, esc, hostName, isNode, nodeId, subnetOf, isHub, alertName, alertDst, CALLS, callHost, callText, offerPin, openHost, internalRef} = X;
const HRS = Math.max(T.hours, 1e-3), T0 = Date.parse(T.t0);
const when = h => new Date(T0 + h * 3600e3);
const iso = h => when(h).toISOString();
const clock = (h, sec) => iso(h).slice(11, sec ? 19 : 16);
const day = h => iso(h).slice(5, 10);
const stamp = h => `${day(h)} ${clock(h, true)}Z`;
const dur = h => { const m = Math.abs(h) * 60; return m < 1 ? Math.round(m * 60) + ' s' : m < 120 ? Math.round(m) + ' min' : m < 2880 ? (m / 60).toFixed(m < 600 ? 1 : 0) + ' h' : (m / 1440).toFixed(1) + ' d'; };
const $ = sel => root.querySelector(sel);
const dpr = () => Math.min(2, window.devicePixelRatio || 1);

// ---------------------------------------------------------------- flow kinds
// the most telling kind wins a bar: alert or indicator address, then lateral, outbound, inbound, blocked, internal
const KINDS = [
  {k: 'flag', c: COL.pink, t: 'To/from an alert or indicator address'},
  {k: 'lat', c: COL.orange, t: 'Between subnets'},
  {k: 'out', c: COL.violet, t: 'Outbound to internet'},
  {k: 'in', c: COL.cyan, t: 'Inbound from internet'},
  {k: 'blk', c: COL.blocked, t: 'Blocked or failed'},
  {k: 'int', c: COL.internal, t: 'Within a subnet or to shared services'},
];
const STACK = [5, 4, 3, 2, 1, 0];   // strip: quiet kinds at the bottom, alert traffic on top
function kindOf(s, d, f) {
  if (f & 2) return 0; if (f & 1) return 4;
  if (d < 0) return 2; if (s < 0) return 3;
  return subnetOf(s) !== subnetOf(d) && !isHub(s) && !isHub(d) ? 1 : 5;
}
const FL = T.flows || [], NF = FL.length, fk = new Uint8Array(NF);
for (let i = 0; i < NF; i++) fk[i] = kindOf(FL[i][1], FL[i][2], FL[i][4]);

// ---------------------------------------------------------------- rows (hosts and outside addresses)
const extIdx = new Map((T.ext || []).map((e, i) => [e[0], -(i + 1)]));
const rows = new Map();   // key -> row; key is a host reference (number) or 'x:' + an address with no flows drawn
function row(key) {
  let r = rows.get(key);
  if (!r) {
    const ext = typeof key === 'string' || key < 0;
    const ip = typeof key === 'string' ? key.slice(2) : key < 0 ? T.ext[-key - 1][0] : isNode(key) ? nodeId(key) : hostName(key);
    const name = typeof key === 'string' ? ip : hostName(key);
    const win = typeof key === 'string' && key.startsWith('w:');
    r = {key, ext: ext && !win, ip, name, sub: win ? 'Windows · no address' : typeof key === 'string' ? 'no flows drawn' : ext ? 'internet' : subnetOf(key) || '', flows: [], ev: [], first: Infinity, flagged: typeof key === 'number' && key < 0 && !!T.ext[-key - 1][1]};
    r.label = name === ip ? ip : `${name} · ${ip}`;
    rows.set(key, r);
  }
  return r;
}
const refOfIp = ip => { const i = internalRef(ip); return i != null ? i : extIdx.has(ip) ? extIdx.get(ip) : 'x:' + ip; };
for (let i = 0; i < NF; i++) { const [, s, d] = FL[i]; row(s).flows.push(i); if (d !== s) row(d).flows.push(i); }

// ---------------------------------------------------------------- events
// one list for the chart markers and the table: IPS alerts, indicator lookups, flagged AWS calls
const EV = [];
T.alerts.forEach((a, k) => {
  const [h, hi, src, name, blocked, dstIp] = a;
  const dstKey = hi >= 0 ? hi : refOfIp(dstIp || '?'), srcKey = refOfIp(src);
  EV.push({id: 'a:' + k, kind: 'alert', h, live: !blocked, status: blocked ? 'Blocked' : 'Not blocked', src, dst: alertDst(a),
    what: alertName(name), full: name, rows: [dstKey, srcKey], host: hi >= 0 && isNode(hi) ? nodeId(hi) : null});
});
T.ioc_lookups.forEach((a, k) => {
  const [h, hi, q] = a;
  EV.push({id: 'l:' + k, kind: 'lookup', h, live: true, status: 'Indicator', src: hostName(hi), dst: q,
    what: `Looked up ${q}`, full: `${hostName(hi)} looked up ${q}`, rows: [hi], host: isNode(hi) ? nodeId(hi) : null});
});
CALLS.forEach((c, k) => {
  const hi = callHost(c), f = c.f;
  EV.push({id: 'c:' + k, kind: 'cloud', h: c.h, live: f.severity === 'high', status: 'AWS ' + (f.severity || ''), src: f.identity || '?',
    dst: f.ip || f.caller || '?', what: `${f.title}: ${f.event}${f.count > 1 ? ' ×' + f.count : ''}`, full: 'AWS ' + callText(f),
    rows: [hi >= 0 ? hi : 'cloud'], host: isNode(hi) ? nodeId(hi) : null, sev: f.severity});
});
// Hayabusa level ranks: 0 informational, 1 low, 2 medium, 3 high, 4 critical, 5 emergency
const LEVELS = ['Informational', 'Low', 'Medium', 'High', 'Critical', 'Emergency'];
const LEVEL_COL = [COL.blocked, COL.cyan, 0xffd23f, COL.orange, COL.crit, COL.crit];
const WIN = T.windows || [], computers = new Map();
WIN.forEach((w, k) => {
  const [h, hr, comp, rank, title, author, chan, eid, det, tags] = w;
  const key = hr != null ? hr : 'w:' + (comp || '?');
  if (hr != null && comp) computers.set(hr, comp);
  EV.push({id: 'w:' + k, kind: 'windows', h, live: rank >= 3, rank, status: LEVELS[rank] || 'Informational', src: comp || '?',
    dst: `${chan || '?'}${eid != null ? ' ' + eid : ''}`, what: `${title} (rule by ${author || 'unknown'})`,
    full: `${title} on ${comp || '?'} (${LEVELS[rank] || ''}; rule by ${author || 'unknown'})`, det, tags, author,
    rows: [key], host: typeof hr === 'number' && isNode(hr) ? nodeId(hr) : null});
});
EV.sort((a, b) => a.h - b.h);
EV.forEach((e, i) => { e.i = i; });
if (CALLS.some(c => callHost(c) < 0)) { const r = {key: 'cloud', ext: true, ip: 'AWS', name: 'AWS Cloud API', label: 'AWS Cloud API (no host drawn)', sub: 'cloud', flows: [], ev: [], first: Infinity}; rows.set('cloud', r); }
for (const e of EV) for (const k of new Set(e.rows)) { const r = row(k); r.ev.push(e); r.first = Math.min(r.first, e.h); }
// a host the Windows alerts were tied to is named by its computer name when the network data gave it none
for (const [hr, comp] of computers) { const r = rows.get(hr); if (r && r.name === r.ip) { r.name = comp; r.label = `${comp} · ${r.ip}`; } }
for (const r of rows.values()) { r.flows.sort((a, b) => FL[a][0] - FL[b][0]); r.t = Float64Array.from(r.flows, i => FL[i][0]); r.live = r.ev.some(e => e.live); }
// rows with events first, in the order they first got involved (reads as the story), then by traffic
const ORDER = [...rows.values()].sort((a, b) => (b.ev.length > 0) - (a.ev.length > 0) || a.first - b.first || b.flows.length - a.flows.length || (a.ip < b.ip ? -1 : 1));
const nInvolved = ORDER.filter(r => r.ev.length).length;

// ---------------------------------------------------------------- page
const ICON = {alert: '◆', lookup: '●', cloud: '■', windows: '▲'};
const wMax = WIN.reduce((m, w) => Math.max(m, w[3]), 0);
root.innerHTML = `<div class="t2-bar">
  <input id="t2-q" type="search" placeholder="Filter by host, IP or text" aria-label="Filter rows and events by host, IP or text" autocomplete="off">
  <span class="t2-kinds" role="group" aria-label="Event kinds">
    ${T.alerts.length ? '<label><input type="checkbox" data-k="alert" checked> IPS alerts</label>' : ''}
    ${T.ioc_lookups.length ? '<label><input type="checkbox" data-k="lookup" checked> Indicator lookups</label>' : ''}
    ${CALLS.length ? '<label><input type="checkbox" data-k="cloud" checked> AWS calls</label>' : ''}
    ${WIN.length ? `<label title="Windows event log alerts from Hayabusa"><input type="checkbox" data-k="windows" checked> Windows alerts</label>
      <select id="t2-wlevel" aria-label="Lowest Windows alert level shown">${LEVELS.slice(0, 4).map((l, i) => `<option value="${i}"${i === (wMax >= 1 ? 1 : 0) ? ' selected' : ''}>${i ? l + ' and above' : 'All levels'}</option>`).join('')}</select>` : ''}
    <label title="Hide IPS alerts the firewall or IPS blocked"><input type="checkbox" id="t2-hideblk"> Hide blocked</label>
    <label title="Show only hosts and addresses with an event"><input type="checkbox" id="t2-involved"${nInvolved ? '' : ' disabled'}> Only involved hosts</label>
  </span>
  <span class="t2-zoom" role="group" aria-label="Zoom">
    <button type="button" id="t2-zin" title="Zoom in (+)">+</button><button type="button" id="t2-zout" title="Zoom out (−)">−</button><button type="button" id="t2-reset" title="Show the whole run (0)">Whole run</button>
  </span>
  <span id="t2-span" class="t2-span"></span>
</div>
<div class="t2-strip"><canvas id="t2-strip" aria-label="Flows over the whole run; drag to choose the stretch shown below"></canvas></div>
<div class="t2-axis"><canvas id="t2-axis" aria-hidden="true"></canvas></div>
<div class="t2-rows" id="t2-rows" tabindex="0" aria-label="Hosts over time; drag across to zoom, Ctrl or Alt + scroll to zoom, Shift + scroll to move in time">
  <div id="t2-spacer"></div><canvas id="t2-lanes"></canvas></div>
<div class="t2-more" id="t2-more" hidden></div>
<div class="t2-legend">${(NF ? KINDS : []).map(k => `<span><i style="--c:${hex(k.c)}"></i>${k.t}</span>`).join('')}${T.alerts.length ? `<span><b style="color:${hex(COL.crit)}">◆</b> IPS alert (outline: blocked)</span>` : ''}${T.ioc_lookups.length ? `<span><b style="color:${hex(COL.pink)}">●</b> Indicator lookup</span>` : ''}${CALLS.length ? `<span><b style="color:${hex(COL.orange)}">■</b> Flagged AWS call</span>` : ''}${WIN.length ? `<span><b style="color:${hex(COL.crit)}">▲</b> Windows alert (Hayabusa; colour by level)</span>` : ''}</div>
<section class="t2-table" aria-label="Events">
  <div class="t2-thead"><h3>Events <span id="t2-count"></span></h3>
    <label title="List only the events in the stretch of time shown above"><input type="checkbox" id="t2-inview" checked> Only in the time shown</label>
    <span id="t2-hostf" class="t2-hostf" hidden></span>
    <span class="grow"></span>
    <button type="button" id="t2-pin" hidden>Pin selected to case</button>
    <button type="button" id="t2-csv" title="Download the events listed as a CSV file">Export CSV</button></div>
  <div class="t2-tw"><table><thead><tr><th class="ck"><input type="checkbox" id="t2-all" aria-label="Select all events listed"></th>
    <th data-s="h" aria-sort="ascending">Time (UTC)</th><th data-s="since">Since first</th><th data-s="kind">Kind</th><th data-s="status">Status</th><th data-s="src">Source</th><th data-s="dst">Target</th><th data-s="what">What</th></tr></thead>
    <tbody id="t2-tbody"></tbody></table><p id="t2-empty" hidden></p></div>
</section>
<div id="t2-tip" class="t2-tip" hidden></div>`;

// ---------------------------------------------------------------- state
const S = {v0: 0, v1: HRS, q: '', kinds: new Set(['alert', 'lookup', 'cloud', 'windows']), wmin: wMax >= 1 ? 1 : 0, hideBlk: false, involved: false, inView: true,
  host: null, sel: new Set(), cur: null, hoverH: null, sort: {k: 'h', dir: 1}, show: 60};
const ROWH = 24, LABW = 230;
const minSpan = Math.min(HRS, 1 / 60);   // one minute
function setView(a, b) {
  let span = Math.max(minSpan, Math.min(HRS, b - a));
  a = Math.max(0, Math.min(HRS - span, a)); S.v0 = a; S.v1 = a + span; redraw(); renderTable();
}
const zoom = (f, at) => { const c = at ?? (S.v0 + S.v1) / 2, span = (S.v1 - S.v0) * f; setView(c - (c - S.v0) * f, c - (c - S.v0) * f + span); };
const pan = f => { const span = S.v1 - S.v0; setView(S.v0 + span * f, S.v0 + span * f + span); };

// ---------------------------------------------------------------- filtering
const evShown = e => S.kinds.has(e.kind) && !(S.hideBlk && e.kind === 'alert' && !e.live) && !(e.kind === 'windows' && e.rank < S.wmin);
const qMatch = (txt, q) => txt.toLowerCase().includes(q);
function rowShown(r) {
  if (S.involved && !r.ev.length) return false;
  if (!S.q) return true;
  return qMatch(r.label + ' ' + r.sub, S.q) || r.ev.some(e => evShown(e) && qMatch(`${e.full} ${e.src} ${e.dst} ${e.det || ''} ${e.tags || ''}`, S.q));
}
const rowMatchesHost = (r, host) => r.ip === host || r.name === host;
function evListed(e) {
  if (!evShown(e)) return false;
  if (S.inView && (e.h < S.v0 || e.h > S.v1)) return false;
  if (S.host && !e.rows.some(k => rows.get(k) && rowMatchesHost(rows.get(k), S.host))) return false;
  if (S.q && !qMatch(`${e.full} ${e.src} ${e.dst} ${e.status} ${e.det || ''} ${e.tags || ''}`, S.q)) return false;
  return true;
}
let visRows = [];

// ---------------------------------------------------------------- drawing helpers
function canvasFit(cv, w, h) {
  const r = dpr(); if (cv.width !== Math.round(w * r) || cv.height !== Math.round(h * r)) { cv.width = Math.round(w * r); cv.height = Math.round(h * r); }
  cv.style.width = w + 'px'; cv.style.height = h + 'px';
  const g = cv.getContext('2d'); g.setTransform(r, 0, 0, r, 0, 0); g.clearRect(0, 0, w, h); return g;
}
const css = v => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
const rgba = (c, a) => `rgba(${c >> 16 & 255},${c >> 8 & 255},${c & 255},${a})`;
// tick step for a stretch of time: about one label per 110 px
const STEPS = [1 / 3600, 5 / 3600, 15 / 3600, 30 / 3600, 1 / 60, 2 / 60, 5 / 60, 10 / 60, 15 / 60, .5, 1, 2, 3, 6, 12, 24, 48, 24 * 7];
const tickStep = (span, w) => STEPS.find(s => span / s <= w / 110) || 24 * 7;

// ---------------------------------------------------------------- activity strip (whole run)
const STRIP_BINS = 300;
let stripBins = null, stripMax = 1;
function stripData() {
  stripBins = Array.from({length: STRIP_BINS}, () => new Float32Array(KINDS.length));
  for (let i = 0; i < NF; i++) { const b = Math.min(STRIP_BINS - 1, Math.floor(FL[i][0] / HRS * STRIP_BINS)); stripBins[b][fk[i]]++; }
  stripMax = Math.max(1, ...stripBins.map(b => b.reduce((x, y) => x + y, 0)));
}
stripData();
function drawStrip() {
  const cv = $('#t2-strip'), w = cv.parentElement.clientWidth, h = cv.parentElement.clientHeight, g = canvasFit(cv, w, h);
  const x0 = LABW, W = w - LABW - 8, top = 14, H = h - top - 14, bw = W / STRIP_BINS;
  g.font = '11px system-ui,sans-serif'; g.fillStyle = css('--muted'); g.textBaseline = 'middle';
  g.fillText('Whole run', 8, top + H / 2 - 7); g.fillText(`${NF.toLocaleString()} flows${T.sampled ? ' (sample)' : ''}`, 8, top + H / 2 + 7);
  for (let b = 0; b < STRIP_BINS; b++) {
    let y = top + H;
    for (const k of STACK) { const n = stripBins[b][k]; if (!n) continue; const hh = n / stripMax * H; g.fillStyle = rgba(KINDS[k].c, .85); g.fillRect(x0 + b * bw, y - hh, Math.max(1, bw - .3), hh); y -= hh; }
  }
  // events as ticks along the top
  for (const e of EV) { if (!evShown(e)) continue; g.fillStyle = e.kind === 'alert' ? (e.live ? hex(COL.crit) : rgba(COL.blocked, 1)) : e.kind === 'lookup' ? hex(COL.pink) : e.kind === 'windows' ? hex(LEVEL_COL[e.rank] || COL.blocked) : hex(COL.orange); g.fillRect(x0 + e.h / HRS * W - .75, 2, 1.5, 9); }
  // day labels
  g.fillStyle = css('--muted'); g.textBaseline = 'alphabetic';
  const st = tickStep(HRS, W), first = Math.ceil(T0 / 36e5 / st) * st * 36e5 - T0;
  for (let t = first / 36e5; t <= HRS; t += st) { const x = x0 + t / HRS * W; g.fillRect(x, top + H, 1, 4); g.fillText(st >= 24 ? day(t) : clock(t), x + 3, h - 1); }
  // the stretch shown below
  const bx0 = x0 + S.v0 / HRS * W, bx1 = x0 + S.v1 / HRS * W;
  g.fillStyle = 'rgba(0,0,0,.45)'; g.fillRect(x0, top - 2, bx0 - x0, H + 2); g.fillRect(bx1, top - 2, x0 + W - bx1, H + 2);
  g.strokeStyle = hex(COL.cyan); g.lineWidth = 1.5; g.strokeRect(bx0, top - 2, Math.max(2, bx1 - bx0), H + 2);
  if (S.brush) { g.fillStyle = rgba(COL.cyan, .18); g.fillRect(Math.min(S.brush.a, S.brush.b), top - 2, Math.abs(S.brush.b - S.brush.a), H + 2); }
  cv._geom = {x0, W};
}

// ---------------------------------------------------------------- axis and rows (the stretch shown)
const xOf = (h, x0, W) => x0 + (h - S.v0) / (S.v1 - S.v0) * W;
function drawAxis() {
  const cv = $('#t2-axis'), w = cv.parentElement.clientWidth, h = cv.parentElement.clientHeight, g = canvasFit(cv, w, h);
  const x0 = LABW, W = w - LABW - 8, span = S.v1 - S.v0, st = tickStep(span, W);
  g.font = '11px system-ui,sans-serif'; g.fillStyle = css('--muted'); g.textBaseline = 'middle';
  g.fillText(`${stamp(S.v0)} → ${stamp(S.v1)}`.replace(/:00Z/g, 'Z'), 8, h / 2);
  let lastDay = '';
  const first = Math.ceil((T0 + S.v0 * 36e5) / (st * 36e5)) * st * 36e5 - T0;
  for (let t = first / 36e5; t <= S.v1 + 1e-9; t += st) {
    const x = xOf(t, x0, W), d = day(t); g.fillStyle = css('--muted'); g.fillRect(x, h - 6, 1, 6);
    const txt = st >= 24 ? d : (d !== lastDay ? d + ' ' : '') + clock(t, st < 1 / 60); lastDay = d;
    g.fillStyle = css('--fg'); g.fillText(txt, x + 3, h / 2 - 2);
  }
  cv._geom = {x0, W, st};
}
function drawLanes() {
  const box = $('#t2-rows'), cv = $('#t2-lanes'), w = box.clientWidth, h = box.clientHeight, g = canvasFit(cv, w, h);
  visRows = ORDER.filter(rowShown);
  const limit = Math.min(visRows.length, S.show);
  $('#t2-spacer').style.height = (limit * ROWH) + 'px';
  const more = $('#t2-more'); more.hidden = visRows.length <= limit;
  if (!more.hidden) more.innerHTML = `${limit} of ${visRows.length.toLocaleString()} rows shown · <button type="button" id="t2-showmore">Show ${Math.min(60, visRows.length - limit)} more</button>`;
  const x0 = LABW, W = w - LABW - 8, top = box.scrollTop, r0 = Math.floor(top / ROWH), r1 = Math.min(limit, Math.ceil((top + h) / ROWH));
  const span = S.v1 - S.v0, BIN = 2, nb = Math.max(1, Math.ceil(W / BIN)), bh = span / nb;
  const fg = css('--fg'), muted = css('--muted'), line = css('--line');
  g.font = '12px system-ui,sans-serif'; g.textBaseline = 'middle';
  // grid lines at the axis ticks
  const st = tickStep(span, W), first = Math.ceil((T0 + S.v0 * 36e5) / (st * 36e5)) * st * 36e5 - T0;
  g.fillStyle = line; for (let t = first / 36e5; t <= S.v1; t += st) g.fillRect(xOf(t, x0, W), 0, 1, h);
  // the bars: flows per bin, coloured by the most telling kind, height by log count (shared scale)
  const cnt = new Uint32Array(nb * KINDS.length), tot = new Uint32Array(nb);
  const per = [];
  let peak = 1;
  for (let ri = r0; ri < r1; ri++) {
    const r = visRows[ri]; cnt.fill(0); tot.fill(0);
    let lo = lb(r.t, S.v0); const hi = lb(r.t, S.v1 + 1e-12);
    for (; lo < hi; lo++) { const i = r.flows[lo], b = Math.min(nb - 1, Math.floor((FL[i][0] - S.v0) / bh)); cnt[b * KINDS.length + fk[i]]++; tot[b]++; }
    const bars = [];
    for (let b = 0; b < nb; b++) if (tot[b]) { let k = 0; while (!cnt[b * KINDS.length + k]) k++; bars.push([b, k, tot[b]]); if (tot[b] > peak) peak = tot[b]; }
    per.push([ri, r, bars]);
  }
  const lp = Math.log1p(peak);
  for (const [ri, r, bars] of per) {
    const y = ri * ROWH - top;
    if (S.host && rowMatchesHost(r, S.host)) { g.fillStyle = rgba(COL.cyan, .10); g.fillRect(0, y, w, ROWH); }
    if (ri % 2) { g.fillStyle = 'rgba(127,127,127,.05)'; g.fillRect(0, y, w, ROWH); }
    // label
    g.fillStyle = r.live ? hex(COL.crit) : r.ev.length ? hex(COL.pink) : 'transparent'; g.fillRect(0, y + 4, 3, ROWH - 8);
    g.fillStyle = r.ev.length ? fg : muted; g.font = (r.ev.length ? '600 ' : '') + '12px system-ui,sans-serif';
    g.fillText(clipText(g, r.label, LABW - 70), 8, y + ROWH / 2);
    g.font = '10.5px system-ui,sans-serif'; g.fillStyle = muted; g.textAlign = 'right';
    g.fillText(r.ext ? (r.flagged ? 'internet ⚑' : r.sub) : clipText(g, r.sub, 60), LABW - 8, y + ROWH / 2); g.textAlign = 'left';
    for (const [b, k, n] of bars) {
      const hh = Math.max(2, Math.log1p(n) / lp * (ROWH - 8));
      g.fillStyle = rgba(KINDS[k].c, .9); g.fillRect(x0 + b * BIN, y + ROWH - 4 - hh, BIN - .4, hh);
    }
    for (const e of r.ev) if (evShown(e) && e.h >= S.v0 && e.h <= S.v1) marker(g, e, xOf(e.h, x0, W), y + ROWH / 2);
  }
  g.fillStyle = line; g.fillRect(LABW - 1, 0, 1, h);
  // the time under the pointer, or of the event under the pointer in the table
  if (S.hoverH != null && S.hoverH >= S.v0 && S.hoverH <= S.v1) { const x = xOf(S.hoverH, x0, W); g.fillStyle = rgba(COL.cyan, .8); g.fillRect(x, 0, 1, h); }
  if (S.drag && S.drag.zoom) { g.fillStyle = rgba(COL.cyan, .16); g.fillRect(Math.min(S.drag.a, S.drag.b), 0, Math.abs(S.drag.b - S.drag.a), h); }
  cv._geom = {x0, W, top, nb, bh, r0, r1};
}
function marker(g, e, x, y) {
  const sel = S.cur === e.i, c = e.kind === 'alert' ? COL.crit : e.kind === 'lookup' ? COL.pink : (e.sev === 'high' ? COL.crit : COL.orange);
  g.lineWidth = 1.5;
  if (e.kind === 'alert') { g.beginPath(); g.moveTo(x, y - 6); g.lineTo(x + 5, y); g.lineTo(x, y + 6); g.lineTo(x - 5, y); g.closePath();
    if (e.live) { g.fillStyle = hex(c); g.fill(); g.strokeStyle = 'rgba(0,0,0,.6)'; g.stroke(); } else { g.strokeStyle = rgba(COL.blocked, 1); g.stroke(); } }
  else if (e.kind === 'lookup') { g.beginPath(); g.arc(x, y, 3.8, 0, Math.PI * 2); g.fillStyle = hex(c); g.fill(); }
  else if (e.kind === 'windows') { g.beginPath(); g.moveTo(x, y - 6); g.lineTo(x + 5.5, y + 4.5); g.lineTo(x - 5.5, y + 4.5); g.closePath();
    g.fillStyle = hex(LEVEL_COL[e.rank] || COL.blocked); g.fill(); g.strokeStyle = 'rgba(0,0,0,.6)'; g.lineWidth = 1; g.stroke(); }
  else { g.fillStyle = hex(c); g.fillRect(x - 4, y - 4, 8, 8); }
  if (sel) { g.strokeStyle = hex(COL.cyan); g.lineWidth = 2; g.beginPath(); g.arc(x, y, 9, 0, Math.PI * 2); g.stroke(); }
}
function clipText(g, t, max) { if (g.measureText(t).width <= max) return t; while (t.length > 1 && g.measureText(t + '…').width > max) t = t.slice(0, -1); return t + '…'; }
function lb(a, v) { let lo = 0, hi = a.length; while (lo < hi) { const m = (lo + hi) >> 1; if (a[m] < v) lo = m + 1; else hi = m; } return lo; }
let rq = 0;
function redraw() { if (rq) return; rq = requestAnimationFrame(() => { rq = 0; if (!S.open) return; drawStrip(); drawAxis(); drawLanes(); spanText(); }); }
function spanText() { $('#t2-span').textContent = S.v1 - S.v0 >= HRS - 1e-9 ? `Whole run · ${dur(HRS)}` : `Showing ${dur(S.v1 - S.v0)} of ${dur(HRS)}`; }

// ---------------------------------------------------------------- pointer on the strip: drag to choose, drag the box to move it
(() => {
  const cv = $('#t2-strip'); let d = null;
  const hAt = e => { const {x0, W} = cv._geom, r = cv.getBoundingClientRect(); return Math.max(0, Math.min(HRS, (e.clientX - r.left - x0) / W * HRS)); };
  const xAt = e => e.clientX - cv.getBoundingClientRect().left;
  cv.addEventListener('pointerdown', e => { cv.setPointerCapture(e.pointerId); const h = hAt(e);
    d = h > S.v0 && h < S.v1 && S.v1 - S.v0 < HRS - 1e-9 ? {move: true, h, v0: S.v0} : {move: false, a: xAt(e), ha: h}; });
  cv.addEventListener('pointermove', e => {
    if (!d) { const h = hAt(e); cv.style.cursor = h > S.v0 && h < S.v1 && S.v1 - S.v0 < HRS - 1e-9 ? 'grab' : 'crosshair'; return; }
    if (d.move) { const span = S.v1 - S.v0; setView(d.v0 + hAt(e) - d.h, d.v0 + hAt(e) - d.h + span); }
    else { S.brush = {a: d.a, b: xAt(e)}; d.hb = hAt(e); redraw(); }
  });
  const end = () => { if (d && !d.move) { S.brush = null; if (d.hb != null && Math.abs(d.hb - d.ha) > HRS / 400) setView(Math.min(d.ha, d.hb), Math.max(d.ha, d.hb));
    else { const span = S.v1 - S.v0; setView(d.ha - span / 2, d.ha + span / 2); } } d = null; };
  cv.addEventListener('pointerup', end); cv.addEventListener('pointercancel', () => { d = null; S.brush = null; redraw(); });
  cv.addEventListener('dblclick', () => setView(0, HRS));
})();

// ---------------------------------------------------------------- pointer on the rows: hover, click, drag across to zoom
const tip = $('#t2-tip');
function showTip(html, ev) {
  tip.innerHTML = html; tip.hidden = false;
  const b = root.getBoundingClientRect();
  tip.style.left = Math.min(b.width - tip.offsetWidth - 8, ev.clientX - b.left + 14) + 'px';
  tip.style.top = Math.max(8, Math.min(b.height - tip.offsetHeight - 8, ev.clientY - b.top + 14)) + 'px';
}
function hitLane(e) {
  const box = $('#t2-rows'), cv = $('#t2-lanes'), g = cv._geom; if (!g) return null;
  const r = box.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top + box.scrollTop, ri = Math.floor(y / ROWH);
  const row = ri < Math.min(visRows.length, S.show) ? visRows[ri] : null;
  if (!row) return null;
  const h = S.v0 + (x - g.x0) / g.W * (S.v1 - S.v0);
  if (x < g.x0) return {row, label: true, x, h: null};
  const px = (S.v1 - S.v0) / g.W;   // hours per pixel
  let best = null;
  for (const ev of row.ev) { if (!evShown(ev)) continue; const dx = Math.abs(ev.h - h) / px; if (dx <= 7 && (!best || dx < best.dx)) best = {ev, dx}; }
  return {row, x, h, ev: best && best.ev, b: Math.floor((h - S.v0) / g.bh), g};
}
function binTip(row, h, g) {
  const a = S.v0 + Math.floor((h - S.v0) / g.bh) * g.bh, b = a + g.bh, lo = lb(row.t, a), hi = lb(row.t, b);
  const per = new Array(KINDS.length).fill(0), peers = new Map();
  for (let j = lo; j < hi; j++) { const i = row.flows[j], [, s, d, port] = FL[i]; per[fk[i]]++;
    const p = s === row.key ? d : s, name = hostName(p) + (port ? ':' + port : ''); peers.set(name, (peers.get(name) || 0) + 1); }
  const n = hi - lo; if (!n) return '';
  const top = [...peers].sort((x, y) => y[1] - x[1]).slice(0, 4);
  return `<b>${esc(row.label)}</b><br>${stamp(a)} → ${clock(b, true)}Z · <b>${n.toLocaleString()} flow${n > 1 ? 's' : ''}${T.sampled ? ' drawn' : ''}</b><br>`
    + per.map((k, i) => k ? `<span style="color:${hex(KINDS[i].c)}">■</span> ${k} ${esc(KINDS[i].t.toLowerCase())}` : '').filter(Boolean).join('<br>')
    + `<br><span class="mut">With: ${top.map(([p, k]) => esc(p) + (k > 1 ? ' ×' + k : '')).join(', ')}${peers.size > 4 ? ', …' : ''}</span>`;
}
function evTip(e) {
  if (e.kind === 'windows') return `<b class="${e.rank >= 3 ? 'bad' : ''}">Windows alert · ${esc(e.status)}</b> · ${stamp(e.h)}<br>${esc(e.what)}<br><span class="mono">${esc(e.src)} · ${esc(e.dst)}</span>`
    + (e.det ? `<br><span class="mut">${esc(e.det)}</span>` : '') + (e.tags ? `<br><span class="mut">${esc(e.tags)}</span>` : '') + '<br><span class="mut">Click to find it in the event table</span>';
  return `<b class="${e.live ? 'bad' : ''}">${e.kind === 'alert' ? e.status + ' IPS alert' : e.kind === 'lookup' ? 'Indicator domain lookup' : 'Flagged AWS call · ' + esc(e.sev || '')}</b> · ${stamp(e.h)}<br>${esc(e.full)}`
    + (e.kind === 'alert' ? `<br><span class="mono">${esc(e.src)}</span> → ${esc(e.dst)}` : '') + '<br><span class="mut">Click to find it in the event table</span>';
}
(() => {
  const box = $('#t2-rows');
  box.addEventListener('scroll', redraw);
  box.addEventListener('pointerdown', e => { if (e.button !== 0) return; const r = box.getBoundingClientRect(), x = e.clientX - r.left;
    if (x < LABW) return; box.setPointerCapture(e.pointerId); S.drag = {a: x, b: x, ha: S.v0 + (x - LABW) / ($('#t2-lanes')._geom.W) * (S.v1 - S.v0)}; });
  box.addEventListener('pointermove', e => {
    if (S.drag) { const r = box.getBoundingClientRect(); S.drag.b = e.clientX - r.left; S.drag.zoom = Math.abs(S.drag.b - S.drag.a) > 4; tip.hidden = true; redraw(); return; }
    const hit = hitLane(e);
    if (!hit) { tip.hidden = true; S.hoverH = null; box.style.cursor = ''; redraw(); return; }
    S.hoverH = hit.ev ? hit.ev.h : hit.h; redraw();
    if (hit.label) { box.style.cursor = 'pointer'; showTip(`<b>${esc(hit.row.label)}</b><br>${hit.row.flows.length.toLocaleString()} flows, ${hit.row.ev.length} event${hit.row.ev.length === 1 ? '' : 's'}${hit.row.ev.length ? ', first at ' + stamp(hit.row.first) : ''}<br><span class="mut">Click: list only its events · ${isNode(hit.row.key) ? 'double-click: open the host' : ''}</span>`, e); return; }
    box.style.cursor = hit.ev ? 'pointer' : 'crosshair';
    const html = hit.ev ? evTip(hit.ev) : binTip(hit.row, hit.h, hit.g);
    if (html) showTip(html, e); else tip.hidden = true;
  });
  box.addEventListener('pointerleave', () => { tip.hidden = true; S.hoverH = null; redraw(); });
  box.addEventListener('pointerup', e => {
    const d = S.drag; S.drag = null;
    if (d && d.zoom) { const W = $('#t2-lanes')._geom.W, hb = S.v0 + (d.b - LABW) / W * (S.v1 - S.v0); setView(Math.min(d.ha, hb), Math.max(d.ha, hb)); return; }
    const hit = hitLane(e); if (!hit) { redraw(); return; }
    if (hit.label) { setHost(S.host === hit.row.ip ? null : hit.row.ip); return; }
    if (hit.ev) { select(hit.ev.i, true); pinOne(hit.ev); }
    redraw();
  });
  box.addEventListener('dblclick', e => { const hit = hitLane(e); if (hit && hit.label && isNode(hit.row.key)) openHost(nodeId(hit.row.key)); });
  box.addEventListener('wheel', e => {
    if (e.ctrlKey || e.metaKey || e.altKey) { e.preventDefault(); const g = $('#t2-lanes')._geom, r = box.getBoundingClientRect();
      const at = S.v0 + Math.max(0, e.clientX - r.left - g.x0) / g.W * (S.v1 - S.v0); zoom(Math.exp(e.deltaY * .002), at); }
    else if (e.shiftKey || Math.abs(e.deltaX) > Math.abs(e.deltaY)) { e.preventDefault(); pan((e.deltaX || e.deltaY) * .0015); }
  }, {passive: false});
  root.addEventListener('click', e => { if (e.target.id === 't2-showmore') { S.show += 60; redraw(); } });
})();

// ---------------------------------------------------------------- the event table
const KLABEL = {alert: 'IPS alert', lookup: 'Indicator lookup', cloud: 'AWS call', windows: 'Windows alert'};
const firstH = EV.length ? EV[0].h : 0;
let listed = [];
const sortVal = (e, k) => k === 'h' || k === 'since' ? e.h : k === 'kind' ? KLABEL[e.kind] : String(e[k] || '').toLowerCase();
function renderTable() {
  listed = EV.filter(evListed);
  const {k, dir} = S.sort;
  listed.sort((a, b) => { const x = sortVal(a, k), y = sortVal(b, k); return (x < y ? -1 : x > y ? 1 : a.h - b.h) * dir; });
  const MAX = 1000, shown = listed.slice(0, MAX), tb = $('#t2-tbody');
  tb.innerHTML = shown.map(e => `<tr data-i="${e.i}" class="${e.live ? 'live' : 'blk'}${S.cur === e.i ? ' cur' : ''}" tabindex="-1">`
    + `<td class="ck"><input type="checkbox" aria-label="Select" ${S.sel.has(e.i) ? 'checked' : ''}></td>`
    + `<td class="mono">${stamp(e.h)}</td><td class="mono mut">+${dur(e.h - firstH)}</td>`
    + `<td><span class="k k-${e.kind}"${e.kind === 'windows' ? ` style="color:${hex(LEVEL_COL[e.rank] || COL.blocked)}"` : ''}>${ICON[e.kind]}</span> ${KLABEL[e.kind]}</td><td>${esc(e.status)}</td>`
    + `<td class="mono">${esc(e.src)}</td><td class="mono">${e.host ? `<a href="#" data-host="${esc(e.host)}" title="Open the host">${esc(e.dst)}</a>` : esc(e.dst)}</td><td title="${esc(e.full + (e.det ? '\n' + e.det : ''))}">${esc(e.what)}</td></tr>`).join('');
  const total = EV.filter(evShown).length;
  $('#t2-count').textContent = `${listed.length.toLocaleString()}${listed.length !== total ? ' of ' + total.toLocaleString() : ''}`;
  const empty = $('#t2-empty'); empty.hidden = listed.length > 0;
  if (!listed.length) empty.textContent = EV.length ? 'No events match. Widen the time shown, or clear the filters.' : 'This run has no IPS alerts, indicator lookups, flagged AWS calls or Windows alerts with a time.';
  if (listed.length > MAX) { empty.hidden = false; empty.textContent = `The first ${MAX.toLocaleString()} are listed; narrow the time or filters to see the rest. Export CSV takes all ${listed.length.toLocaleString()}.`; }
  root.querySelectorAll('.t2-table th[data-s]').forEach(th => th.setAttribute('aria-sort', th.dataset.s === k || (k === 'h' && th.dataset.s === 'since' && false) ? (dir > 0 ? 'ascending' : 'descending') : 'none'));
  $('#t2-all').checked = listed.length > 0 && listed.every(e => S.sel.has(e.i));
  pinBtn();
}
function pinBtn() { const b = $('#t2-pin'); b.hidden = !window.VSPin; b.disabled = !S.sel.size; b.textContent = S.sel.size ? `Pin ${S.sel.size} to case` : 'Pin selected to case'; }
function select(i, fromChart) {
  S.cur = i; const e = EV[i];
  if (e.h < S.v0 || e.h > S.v1) { const span = S.v1 - S.v0; setView(e.h - span / 2, e.h + span / 2); } else { renderTable(); redraw(); }
  let tr = $(`#t2-tbody tr[data-i="${i}"]`);
  if (!tr && fromChart) { S.inView = true; $('#t2-inview').checked = true; renderTable(); tr = $(`#t2-tbody tr[data-i="${i}"]`); }
  if (tr) { tr.scrollIntoView({block: 'nearest'}); if (fromChart) { tr.classList.add('flash'); setTimeout(() => tr.classList.remove('flash'), 1400); } }
  // bring the event's row into sight
  const ri = visRows.findIndex(r => r.ev.includes(e));
  if (ri >= 0) { const box = $('#t2-rows'); if (ri >= S.show) { S.show = ri + 10; } const y = ri * ROWH; if (y < box.scrollTop || y > box.scrollTop + box.clientHeight - ROWH) box.scrollTop = y - box.clientHeight / 3; }
}
function setHost(ip) {
  S.host = ip; const f = $('#t2-hostf');
  f.hidden = !ip; if (ip) f.innerHTML = `Host: <b>${esc(ip)}</b> <button type="button" id="t2-hostx" aria-label="Show every host's events">×</button>`;
  renderTable(); redraw();
}
(() => {
  const tb = $('#t2-tbody');
  tb.addEventListener('click', e => {
    const tr = e.target.closest('tr'); if (!tr) return; const i = +tr.dataset.i;
    if (e.target.matches('input[type=checkbox]')) { if (e.target.checked) S.sel.add(i); else S.sel.delete(i); pinBtn(); $('#t2-all').checked = listed.every(x => S.sel.has(x.i)); return; }
    if (e.target.dataset.host) { e.preventDefault(); openHost(e.target.dataset.host); return; }
    select(i, false); pinOne(EV[i]);
    const again = $(`#t2-tbody tr[data-i="${i}"]`); if (again) again.focus({preventScroll: true});
  });
  tb.addEventListener('mouseover', e => { const tr = e.target.closest('tr'); if (tr) { S.hoverH = EV[+tr.dataset.i].h; redraw(); } });
  tb.addEventListener('mouseleave', () => { S.hoverH = null; redraw(); });
  root.querySelectorAll('.t2-table th[data-s]').forEach(th => { th.tabIndex = 0; th.addEventListener('click', () => sortBy(th)); });
  $('#t2-all').addEventListener('change', e => { for (const x of listed) { if (e.target.checked) S.sel.add(x.i); else S.sel.delete(x.i); } renderTable(); });
  $('#t2-inview').addEventListener('change', e => { S.inView = e.target.checked; renderTable(); });
  root.addEventListener('click', e => { if (e.target.id === 't2-hostx') setHost(null); });
  let qt = 0;
  $('#t2-q').addEventListener('input', e => { clearTimeout(qt); qt = setTimeout(() => { S.q = e.target.value.trim().toLowerCase(); $('#t2-rows').scrollTop = 0; renderTable(); redraw(); }, 120); });
  root.querySelectorAll('.t2-kinds [data-k]').forEach(c => c.addEventListener('change', () => { if (c.checked) S.kinds.add(c.dataset.k); else S.kinds.delete(c.dataset.k); renderTable(); redraw(); }));
  if ($('#t2-wlevel')) $('#t2-wlevel').addEventListener('change', e => { S.wmin = +e.target.value; renderTable(); redraw(); });
  $('#t2-hideblk').addEventListener('change', e => { S.hideBlk = e.target.checked; renderTable(); redraw(); });
  $('#t2-involved').addEventListener('change', e => { S.involved = e.target.checked; $('#t2-rows').scrollTop = 0; redraw(); });
  $('#t2-zin').onclick = () => zoom(.5); $('#t2-zout').onclick = () => zoom(2); $('#t2-reset').onclick = () => setView(0, HRS);
  $('#t2-csv').onclick = exportCsv;
  $('#t2-pin').onclick = () => { if (!window.VSPin || !S.sel.size) return; const items = [...S.sel].sort((a, b) => a - b).map(i => pinItem(EV[i]));
    if (VSPin.many) VSPin.many(items); else items.forEach(it => VSPin.offer(it.kind, it.value, it.when)); };
})();
function sortBy(th) { const k = th.dataset.s === 'since' ? 'h' : th.dataset.s; S.sort = {k, dir: S.sort.k === k ? -S.sort.dir : 1}; renderTable(); }
// keys on the table (the view's key handler runs first and passes them here): arrows move through the
// events, Enter selects one (and offers to pin it); Enter or Space on a column title sorts by it
function tableKey(e) {
  const t = e.target, th = t.closest && t.closest('.t2-table th[data-s]'), tr = t.closest && t.closest('#t2-tbody tr');
  if (th && (e.key === 'Enter' || e.key === ' ')) { sortBy(th); return true; }
  if (!tr || t.matches('input')) { if (tr && e.key === 'Enter') return false; return false; }
  const nx = e.key === 'ArrowDown' ? tr.nextElementSibling : e.key === 'ArrowUp' ? tr.previousElementSibling : null;
  if (nx) { select(+nx.dataset.i, false); const again = $(`#t2-tbody tr[data-i="${nx.dataset.i}"]`); if (again) again.focus(); return true; }
  if (e.key === 'Enter') { select(+tr.dataset.i, false); pinOne(EV[+tr.dataset.i]); return true; }
  return false;
}
function pinItem(e) { return {kind: e.kind === 'lookup' ? 'event' : 'alert', value: e.kind === 'alert' ? `${e.full}: ${e.src} → ${e.dst}` : e.kind === 'windows' ? 'Windows ' + e.full : e.full, when: iso(e.h)}; }
// offer to pin the event just clicked: timeline3d.js knows the network ones; Windows alerts are offered here
function pinOne(e) { if (e.kind !== 'windows') { offerPin(e.id); return; } if (window.VSPin) { const it = pinItem(e); VSPin.offer(it.kind, it.value, it.when); } }
function exportCsv() {
  const q = v => { const s = String(v ?? ''); return /[",\n\r]/.test(s) || /^[=+\-@\t]/.test(s) ? '"' + (/^[=+\-@\t]/.test(s) ? "'" : '') + s.replace(/"/g, '""') + '"' : s; };
  const lines = [['time_utc', 'kind', 'status', 'source', 'target', 'what', 'details']].concat(listed.map(e => [iso(e.h).replace(/\.\d{3}Z$/, 'Z'), KLABEL[e.kind], e.status, e.src, e.dst, e.full, [e.det, e.tags].filter(Boolean).join(' · ')]));
  const blob = new Blob([lines.map(l => l.map(q).join(',')).join('\r\n') + '\r\n'], {type: 'text/csv'});
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'timeline-events.csv'; document.body.appendChild(a); a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}

// ---------------------------------------------------------------- keys (timeline3d.js passes them on while this mode shows)
function key(e) {
  if (tableKey(e)) { e.preventDefault(); return true; }
  if (e.key === '+' || e.key === '=') zoom(.5); else if (e.key === '-' || e.key === '_') zoom(2);
  else if (e.key === 'ArrowLeft') pan(-.25); else if (e.key === 'ArrowRight') pan(.25);
  else if (e.key === '0') setView(0, HRS); else return false;
  e.preventDefault(); return true;
}
addEventListener('resize', redraw);
if (window.ResizeObserver) new ResizeObserver(redraw).observe($('#t2-rows'));
function show() { S.open = true; root.hidden = false; renderTable(); redraw(); }
function hide() { S.open = false; root.hidden = true; tip.hidden = true; }
// stats(): for the browser smoke test: every flow lands in the strip and on the rows of both its ends
function stats() {
  let strip = 0; for (const b of stripBins) for (const n of b) strip += n;
  let onRows = 0; for (const r of rows.values()) onRows += r.flows.length;
  const ends = FL.reduce((n, f) => n + (f[1] === f[2] ? 1 : 2), 0);
  return {mode: 'flat', flows: NF, drawn: strip, misplaced: ends - onRows, rows: rows.size, events: EV.length};
}
return {show, hide, key, stats, setView, view: () => [S.v0, S.v1]};
};
