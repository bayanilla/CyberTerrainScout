// Scanners view: outside addresses that touched more than a set number of hosts (aggressive.py builds the
// `aggressive` block of the Explorer data). Three parts, top to bottom:
//   * a world heat map: each country shaded by how many of the listed source addresses the firewall placed there;
//   * the summary: one row per source address, worst first (most hosts touched, then most allowed);
//   * the connections: one row per session of those addresses, in time order, sortable by any column and
//     filtered by the source picked in the summary, the country picked on the map and allowed or blocked.
// The limit ("more than N hosts") can be changed here down to the run's floor; both tables and the map follow.
// Both tables export as CSV with what is shown. A destination that is one of the Explorer's hosts opens it.
vfWhenReady(function (D) {   // starts once vf_data.js has unpacked the data
'use strict';
const A = D.aggressive, root = document.getElementById('scanners-view'), openBtn = document.getElementById('btn-scanners');
if (!root || !openBtn) return;
if (!A) return;   // a page built before this view existed
openBtn.hidden = false;   // shown even with nothing to list, so the view is never a hidden feature
// the switchers inside the other full-page views offer this view too
document.querySelectorAll('#attack-paths [data-view="scanners"], #timeline-view [data-view="scanners"], #investigate-view [data-view="scanners"]').forEach(b => { b.hidden = false; });
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const $ = id => document.getElementById(id);
const num = n => (n ?? 0).toLocaleString();
const bytes = n => n == null ? '' : n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KiB' : n < 1073741824 ? (n / 1048576).toFixed(1) + ' MiB' : (n / 1073741824).toFixed(2) + ' GiB';
const S = A.sources, C = A.connections, DST = A.dst, NAT = A.nat || {}, ACT = A.actions, LOGS = A.log_sources || [];
const T0 = A.t0 ? Date.parse(A.t0) : 0;
const when = t => t == null ? '' : new Date(T0 + t * 1000).toISOString().slice(0, 19).replace('T', ' ');
const shortTime = iso => iso ? iso.slice(0, 19).replace('T', ' ') : '';
const NAMES = D.country_names || {};
const countryName = s => s.country || NAMES[s.cc] || s.cc || '';
const countryFrom = s => s.country_from === 'ipinfo' ? 'from IPinfo Lite' : s.country_from === 'log' ? 'as the firewall logged it' : '';
const IPINFO = D.ipinfo || null;   // the IPinfo Lite copy that filled in countries and network owners
const ownerName = s => s.owner || s.asn || '';
const BRAND = (document.querySelector('meta[name="application-name"]') || {}).content || 'Cyber Terrain Scout';
// a destination opens its host in the network view when the Explorer has a card for it (also through destination NAT)
const hostOf = k => { const ip = NAT[k] || DST[k]; return D.focus && D.focus[ip] ? ip : null; };

const state = {limit: A.min_hosts, sort: {key: 'worst', dir: 1}, csort: {key: 't', dir: 1}, pick: null, country: null, action: 'all', q: '', shown: 1000};
const PAGE = 1000;

root.innerHTML = `<header class="sc-top"><div class="sc-title"><div class="t">${esc(BRAND)} · Aggressive scanners</div><div class="s" id="sc-sub"></div></div>
  <label class="sc-limit" title="List outside addresses that touched more than this many hosts">More than <input id="sc-limit" type="number" min="${A.floor}" step="1" value="${A.min_hosts}" aria-label="Hosts touched, more than"> hosts</label>
  <div class="seg" role="group" aria-label="View"><button type="button" data-view="flat" title="Flat network view (2)">Flat</button><button type="button" data-view="3d" title="3D network view (3)">3D</button><button type="button" data-view="paths" title="Attack paths (P)">Attack paths</button><button type="button" data-view="timeline" title="Flows over time (I)">Timeline</button><button type="button" data-view="investigate" title="Investigate outward from one lead (N)">Investigate</button><button type="button" class="on" aria-current="true" title="Aggressive scanners (Esc to go back)">Scanners</button></div>
  <span class="sc-qwrap"><button type="button" id="sc-about-toggle" aria-controls="sc-about" aria-expanded="false" aria-label="What am I looking at?" title="What am I looking at? (?)">?</button></span></header>
<p id="sc-about" hidden>Outside addresses that touched more than the set number of <b>distinct hosts</b> in the firewall and sensor logs, whatever the outcome. The <b>map</b> shades each country by how many of these addresses are there: the country the firewall logged (Palo Alto Source Country), else IPinfo Lite's. <b>Network</b> is the network that owns the address (IPinfo Lite). Click a country, on the map, in the list or in a connection row, to list only its addresses and their connections. The <b>summary</b> is worst first: most hosts touched, then most connections let through. Click an address, in the summary or in a connection row, to see only its <b>connections</b> below, in time order; click a column heading to sort by it. A destination underlined is one of the Explorer's hosts: click it to open that host. Times are UTC.</p>
<div class="sc-empty" id="sc-empty" hidden></div>
<div class="sc-body" id="sc-body">
  <section class="sc-mapwrap" aria-label="Source addresses by country"><div class="sc-h"><h3>Source addresses by country</h3><span class="hint" id="sc-mapnote"></span></div>
    <div class="sc-map"><svg id="sc-map" role="img" aria-label="World map shaded by scanner source addresses per country"></svg><div id="sc-tip" role="tooltip" hidden></div></div>
    <div class="sc-legend" id="sc-legend"></div></section>
  <section class="sc-countries" aria-label="Countries"><div class="sc-h"><h3>Countries</h3></div><ol id="sc-clist"></ol></section>
  <section class="sc-sum" aria-label="Summary"><div class="sc-h"><h3>Summary</h3><span class="sc-chips" id="sc-chips"></span><button type="button" class="sc-csv" id="sc-sum-csv" title="Download the rows shown as CSV">Export CSV</button></div>
    <div class="sc-tablewrap"><table id="sc-sum"></table></div>${IPINFO ? `<p class="hint sc-credit">Countries the logs lacked and network owners: <a href="${esc(IPINFO.url)}" target="_blank" rel="noopener noreferrer">${esc(IPINFO.credit)}</a> (IPinfo Lite${IPINFO.date ? ', data of ' + esc(IPINFO.date) : ''}).</p>` : ''}</section>
  <section class="sc-con" id="sc-con" aria-label="Connections"><div class="sc-h"><h3 id="sc-con-title">Connections</h3>
    <div class="seg sc-act" role="group" aria-label="Allowed or blocked"><button type="button" data-a="all" class="on">All</button><button type="button" data-a="allowed">Allowed</button><button type="button" data-a="blocked">Blocked</button></div>
    <input id="sc-q" type="search" placeholder="Filter by destination or port" aria-label="Filter connections by destination address or port" autocomplete="off">
    <button type="button" class="sc-csv" id="sc-con-csv" title="Download every connection that matches the filters as CSV">Export CSV</button></div>
    <p class="hint" id="sc-con-note"></p>
    <div class="sc-tablewrap"><table id="sc-conn"></table></div><p id="sc-more-wrap" hidden><button type="button" id="sc-more">Show more</button></p></section>
</div>`;

// nothing above the floor: say why instead of an empty map and tables
if (!S.length) {
  $('sc-empty').innerHTML = `<p><b>No outside address touched more than ${num(A.floor)} hosts</b> in this run's logs, so there are no aggressive scanners to list.</p>
    <p>This view lists outside addresses that touched more than ${num(A.min_hosts)} distinct hosts in the firewall and sensor logs (Palo Alto, Zeek, NetFlow), allowed or blocked. To look at addresses that touched fewer, analyze again with a lower <code>--aggressive-min-hosts</code>.</p>`;
  $('sc-empty').hidden = false; $('sc-body').hidden = true; $('sc-limit').closest('label').hidden = true;
}

// ---------------------------------------------------------------- what the limit, the map and the summary pick
const listed = () => S.filter(s => s.hosts > state.limit);
const inCountry = s => !state.country || s.cc === state.country;
function rowsShown() {
  const out = listed().filter(inCountry);
  const k = state.sort.key, d = state.sort.dir;
  const val = s => k === 'country' ? countryName(s) : k === 'owner' ? ownerName(s).toLowerCase() : k === 'ip' ? s.ip : k === 'first' || k === 'last' ? s[k] : s[k];
  if (k !== 'worst') out.sort((a, b) => { const x = val(a), y = val(b); return (x < y ? -1 : x > y ? 1 : 0) * d || a.ip.localeCompare(b.ip); });
  return out;
}
// connection rows in the scope picked: one source, or every listed source (of the country picked)
function connShown() {
  const want = new Set();
  if (state.pick != null) want.add(state.pick);
  else S.forEach((s, k) => { if (s.hosts > state.limit && inCountry(s)) want.add(k); });
  const q = state.q.trim().toLowerCase();
  const act = state.action;
  let out = C.filter(r => want.has(r[1]) && (act === 'all' || (act === 'allowed' ? r[5] === 0 : r[5] !== 0))
    && (!q || DST[r[2]].toLowerCase().includes(q) || String(r[3] ?? '') === q || (NAT[r[2]] || '').includes(q)));
  const k = state.csort.key, d = state.csort.dir;
  const key = {t: r => r[0] ?? Infinity, src: r => S[r[1]].ip, cc: r => S[r[1]].cc, dst: r => DST[r[2]], port: r => r[3] ?? -1,
    proto: r => r[4], act: r => ACT[r[5]], out: r => r[6] ?? -1, in: r => r[7] ?? -1}[k];
  const ipKey = ip => ip.includes(':') ? ip : ip.split('.').map(x => x.padStart(3, '0')).join('.');
  const cmp = k === 'dst' || k === 'src' ? (a, b) => ipKey(key(a)).localeCompare(ipKey(key(b))) : (a, b) => { const x = key(a), y = key(b); return x < y ? -1 : x > y ? 1 : 0; };
  out = out.map((r, i) => [r, i]).sort((a, b) => cmp(a[0], b[0]) * d || a[1] - b[1]).map(x => x[0]);
  return out;
}

// ---------------------------------------------------------------- the heat map
const SH = A.shapes || null, NS = 'http://www.w3.org/2000/svg';
const html = document.documentElement;
const hexRgb = h => { h = (h || '').replace('#', ''); if (h.length === 3) h = h.split('').map(c => c + c).join(''); const n = parseInt(h, 16); return Number.isFinite(n) && h.length === 6 ? [n >> 16 & 255, n >> 8 & 255, n & 255] : null; };
// One sequential range, pale yellow -> orange -> deep red, with no red-green pair so colour-blind analysts can read it:
// each step is also further from the land colour than the one before, so more addresses always means more contrast.
// Light theme: ColorBrewer YlOrRd, light to dark. Dark themes: their own steps, dim to bright, so the busiest stand out.
const HEAT = {light: ['#fecc5c', '#fd8d3c', '#f03b20', '#bd0026'], dark: ['#5e4816', '#7d5413', '#b0581a', '#e0482c', '#ff4a3d']};
const LAND = {light: '#eeeeec', dark: '#24272c'};
const heat = (n, max) => max > 1 ? Math.sqrt((n - 1) / (max - 1)) : 1;   // 1 address -> first step, the most -> last
function heatColour(t) {   // t 0..1: from the fewest addresses (first step) to the most (last step)
  const ramp = HEAT[html.dataset.theme === 'light' ? 'light' : 'dark'].map(hexRgb);
  const x = Math.max(0, Math.min(1, t)) * (ramp.length - 1), i = Math.min(ramp.length - 2, Math.floor(x)), f = x - i;
  return `rgb(${ramp[i].map((a, k) => Math.round(a + (ramp[i + 1][k] - a) * f)).join(',')})`;
}
function drawMap() {
  const svg = $('sc-map');
  const counts = new Map();
  listed().forEach(s => { if (s.cc) counts.set(s.cc, (counts.get(s.cc) || 0) + 1); });
  const noCountry = listed().filter(s => !s.cc).length;
  $('sc-mapnote').textContent = !SH ? 'No country for these addresses: the map needs Palo Alto logs with Source Country, or IPinfo Lite.' :
    noCountry ? `${num(noCountry)} address${noCountry === 1 ? '' : 'es'} with no known country ${noCountry === 1 ? 'is' : 'are'} not on the map.` : '';
  const max = Math.max(1, ...counts.values());
  const LIGHT = html.dataset.theme === 'light';
  if (!SH) { svg.closest('.sc-mapwrap').classList.add('empty'); $('sc-legend').innerHTML = ''; return; }
  svg.setAttribute('viewBox', `0 0 ${SH.width} ${SH.height}`);
  svg.textContent = '';
  const land = LIGHT ? LAND.light : LAND.dark, edge = LIGHT ? '#ffffff' : '#111214';
  const el = (tag, attrs) => { const e = document.createElementNS(NS, tag); for (const k in attrs) e.setAttribute(k, attrs[k]); return e; };
  for (const [cc, d] of Object.entries(SH.shapes)) {
    const n = counts.get(cc) || 0;
    const p = el('path', {d, fill: n ? heatColour(heat(n, max)) : land, stroke: edge, 'stroke-width': '.5', 'data-cc': cc});
    if (n) p.classList.add('hit');
    if (state.country === cc) p.classList.add('picked');
    svg.appendChild(p);
  }
  // countries too small for the outlines (Singapore, Malta...) are dots, drawn only when they have addresses
  for (const [cc, [x, y]] of Object.entries(SH.points || {})) {
    const n = counts.get(cc) || 0;
    if (!n) continue;
    const c = el('circle', {cx: x, cy: y, r: 4.5, fill: heatColour(heat(n, max)), stroke: edge, 'stroke-width': '1', 'data-cc': cc});
    c.classList.add('hit'); if (state.country === cc) c.classList.add('picked');
    svg.appendChild(c);
  }
  $('sc-legend').innerHTML = counts.size ? `<span>1</span><i style="background:linear-gradient(90deg,${heatColour(0)},${heatColour(.5)},${heatColour(1)})"></i><span>${num(max)}</span><span class="hint">source addresses per country</span>` : '';
  // the country list beside the map, most addresses first
  const list = [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  $('sc-clist').innerHTML = list.length ? list.map(([cc, n]) => `<li><button type="button" data-cc="${esc(cc)}" class="${state.country === cc ? 'on' : ''}" title="List only the addresses from ${esc(NAMES[cc] || cc)}"><span class="cc">${esc(cc)}</span><span class="nm">${esc(NAMES[cc] || cc)}</span><span class="ct">${num(n)}</span></button></li>`).join('')
    + (noCountry ? `<li class="none"><span class="cc">··</span><span class="nm">No country logged</span><span class="ct">${num(noCountry)}</span></li>` : '')
    : '<li class="none">No country logged for these addresses.</li>';
}
const tip = $('sc-tip');
$('sc-map').addEventListener('pointermove', e => {
  const cc = e.target.dataset && e.target.dataset.cc;
  if (!cc) { tip.hidden = true; return; }
  const n = listed().filter(s => s.cc === cc).length;
  tip.innerHTML = `<b>${esc(NAMES[cc] || cc)}</b> (${esc(cc)})<br>${n ? `${num(n)} source address${n === 1 ? '' : 'es'}` : 'none listed'}`;
  const box = e.currentTarget.parentNode.getBoundingClientRect();
  tip.style.left = Math.min(e.clientX - box.left + 14, box.width - 180) + 'px'; tip.style.top = (e.clientY - box.top + 12) + 'px'; tip.hidden = false;
});
$('sc-map').addEventListener('pointerleave', () => { tip.hidden = true; });
$('sc-map').addEventListener('click', e => { const cc = e.target.dataset && e.target.dataset.cc; if (cc && e.target.classList.contains('hit')) pickCountry(cc); });
$('sc-clist').addEventListener('click', e => { const b = e.target.closest('button[data-cc]'); if (b) pickCountry(b.dataset.cc); });
function pickCountry(cc) {
  state.country = state.country === cc ? null : cc;
  if (state.pick != null && state.country && S[state.pick].cc !== state.country) state.pick = null;
  state.shown = PAGE; render();
}

// ---------------------------------------------------------------- the summary table
const SUM_COLS = [['ip', 'Source address'], ['country', 'Country'], ['owner', 'Network'], ['hosts', 'Hosts touched', 1], ['ports', 'Ports tried', 1], ['connections', 'Connections', 1],
  ['allowed', 'Allowed', 1], ['blocked', 'Blocked', 1], ['first', 'First seen (UTC)'], ['last', 'Last seen (UTC)']];
function sortMark(sort, key) { return sort.key === key ? (sort.dir > 0 ? ' ▲' : ' ▼') : ''; }
function drawSummary() {
  const rows = rowsShown();
  const head = '<thead><tr>' + SUM_COLS.map(([k, t, n]) => `<th class="${n ? 'n' : ''}" aria-sort="${state.sort.key === k ? (state.sort.dir > 0 ? 'ascending' : 'descending') : 'none'}"><button type="button" data-k="${k}" title="Sort by ${esc(t.toLowerCase())}">${esc(t)}${sortMark(state.sort, k)}</button></th>`).join('') + '</tr></thead>';
  const body = rows.map(s => {
    const k = S.indexOf(s), pct = s.connections ? Math.round(100 * s.allowed / s.connections) : 0;
    const ports = s.top_ports.join(', ') + (s.ports > s.top_ports.length ? ', …' : '');
    return `<tr data-k="${k}" class="${state.pick === k ? 'on' : ''}${s.allowed ? ' let' : ''}" tabindex="0" title="Show the connections of ${esc(s.ip)}">
      <td class="mono"><span class="sc-ip">${esc(s.ip)}</span></td><td title="${esc(countryFrom(s))}">${s.cc ? `<span class="cc">${esc(s.cc)}</span> ` : ''}${esc(countryName(s))}</td>
      <td title="${esc([s.asn, s.owner, s.domain].filter(Boolean).join(' · '))}">${esc(ownerName(s))}${s.asn && s.owner ? ` <span class="dim">${esc(s.asn)}</span>` : ''}</td><td class="n">${num(s.hosts)}</td>
      <td class="n" title="${esc(s.top_ports.join(', '))}">${num(s.ports)} <span class="dim">${esc(ports)}</span></td><td class="n">${num(s.connections)}</td>
      <td class="n${s.allowed ? ' warn' : ''}">${num(s.allowed)} <span class="dim">${pct}%${s.answered ? ` · ${num(s.answered)} answered` : ''}</span></td><td class="n">${num(s.blocked)}</td>
      <td class="mono">${esc(shortTime(s.first))}</td><td class="mono">${esc(shortTime(s.last))}</td></tr>`;
  }).join('');
  $('sc-sum').innerHTML = head + `<tbody>${body || `<tr><td colspan="${SUM_COLS.length}" class="dim">No outside address touched more than ${num(state.limit)} hosts${state.country ? ' from ' + esc(NAMES[state.country] || state.country) : ''}.</td></tr>`}</tbody>`;
  const chips = [];
  if (state.country) chips.push(`<button type="button" class="chip" data-clear="country" title="Show every country">${esc(NAMES[state.country] || state.country)} ×</button>`);
  if (state.pick != null) chips.push(`<button type="button" class="chip" data-clear="pick" title="Show every listed address">${esc(S[state.pick].ip)} ×</button>`);
  $('sc-chips').innerHTML = chips.join('');
}
$('sc-sum').addEventListener('click', e => {
  const h = e.target.closest('th button[data-k]');
  if (h) { const k = h.dataset.k; state.sort = state.sort.key === k ? {key: k, dir: -state.sort.dir} : {key: k, dir: ['hosts', 'ports', 'connections', 'allowed', 'blocked', 'first', 'last'].includes(k) ? (k === 'first' ? 1 : -1) : 1}; if (k === 'last') state.sort.dir = -1; drawSummary(); return; }
  const tr = e.target.closest('tr[data-k]'); if (tr) pick(+tr.dataset.k);
});
$('sc-sum').addEventListener('keydown', e => { const tr = e.target.closest('tr[data-k]'); if (tr && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); pick(+tr.dataset.k); } });
$('sc-chips').addEventListener('click', e => { const b = e.target.closest('[data-clear]'); if (!b) return; if (b.dataset.clear === 'country') state.country = null; else state.pick = null; state.shown = PAGE; render(); });
function pick(k) {
  state.pick = state.pick === k ? null : k; state.shown = PAGE; render();
  if (state.pick != null) $('sc-con').scrollIntoView({behavior: 'smooth', block: 'start'});
}

// ---------------------------------------------------------------- the connections table
const CON_COLS = [['t', 'Time (UTC)'], ['src', 'Source'], ['cc', 'Country'], ['dst', 'Destination'], ['port', 'Port', 1], ['proto', 'Protocol'],
  ['act', 'Action'], ['out', 'Bytes sent', 1], ['in', 'Bytes received', 1]];
function drawConnections() {
  const rows = connShown();
  const scope = state.pick != null ? S[state.pick].ip : state.country ? `every listed address from ${NAMES[state.country] || state.country}` : 'every listed address';
  $('sc-con-title').textContent = `Connections · ${scope}`;
  const allowed = rows.filter(r => r[5] === 0).length;
  const cut = A.cut ? ` The page carries the first ${num(A.per_source)} connections of each address (${num(C.length)} of ${num(A.connections_total)} in all); Export CSV in the run folder has every one.` : '';
  $('sc-con-note').textContent = `${num(rows.length)} connection${rows.length === 1 ? '' : 's'}, ${num(allowed)} allowed and ${num(rows.length - allowed)} blocked or refused. Allowed ones are marked; sort by a column heading.` + cut;
  const head = '<thead><tr>' + CON_COLS.map(([k, t, n]) => `<th class="${n ? 'n' : ''}" aria-sort="${state.csort.key === k ? (state.csort.dir > 0 ? 'ascending' : 'descending') : 'none'}"><button type="button" data-k="${k}" title="Sort by ${esc(t.toLowerCase())}">${esc(t)}${sortMark(state.csort, k)}</button></th>`).join('') + '</tr></thead>';
  const body = rows.slice(0, state.shown).map(r => {
    const s = S[r[1]], host = hostOf(r[2]), dst = DST[r[2]], a = ACT[r[5]];
    const dcell = host ? `<button type="button" class="link mono" data-host="${esc(host)}" title="Open ${esc(host)} in the Explorer">${esc(dst)}</button>${NAT[r[2]] ? ` <span class="dim">→ ${esc(NAT[r[2]])}</span>` : ''}`
      : `<span class="mono" title="Not one of the Explorer's hosts (no card for this address)">${esc(dst)}</span>`;
    return `<tr class="${a === 'allowed' ? 'let' : ''}"><td class="mono">${esc(when(r[0]))}</td><td>${state.pick === r[1] ? `<span class="mono">${esc(s.ip)}</span>` : `<button type="button" class="link mono" data-src="${r[1]}" title="Show only the connections of ${esc(s.ip)}">${esc(s.ip)}</button>`}</td>
      <td>${s.cc && state.country !== s.cc ? `<button type="button" class="link" data-cc="${esc(s.cc)}" title="Show only addresses from ${esc(NAMES[s.cc] || s.cc)}">${esc(s.cc)}</button>` : esc(s.cc)}</td><td>${dcell}</td>
      <td class="n">${r[3] ?? ''}</td><td>${esc(r[4])}</td><td><span class="act ${a}">${a}</span></td><td class="n" title="${num(r[6])} bytes">${bytes(r[6])}</td><td class="n" title="${num(r[7])} bytes">${bytes(r[7])}</td></tr>`;
  }).join('');
  $('sc-conn').innerHTML = head + `<tbody>${body || `<tr><td colspan="${CON_COLS.length}" class="dim">No connection matches.</td></tr>`}</tbody>`;
  $('sc-more-wrap').hidden = rows.length <= state.shown;
  $('sc-more').textContent = `Show ${num(Math.min(PAGE, rows.length - state.shown))} more (${num(rows.length - state.shown)} not shown)`;
}
$('sc-conn').addEventListener('click', e => {
  const h = e.target.closest('th button[data-k]');
  if (h) { const k = h.dataset.k; state.csort = state.csort.key === k ? {key: k, dir: -state.csort.dir} : {key: k, dir: ['out', 'in'].includes(k) ? -1 : 1}; drawConnections(); return; }
  const b = e.target.closest('button[data-host]'); if (b) { openHost(b.dataset.host); return; }
  // a source or a country in a row narrows the table to it, the same as picking it in the summary or on the map
  const src = e.target.closest('button[data-src]'); if (src) { pick(+src.dataset.src); return; }
  const cc = e.target.closest('button[data-cc]'); if (cc) pickCountry(cc.dataset.cc);
});
$('sc-more').onclick = () => { state.shown += PAGE; drawConnections(); };
root.querySelectorAll('.sc-act [data-a]').forEach(b => { b.onclick = () => {
  state.action = b.dataset.a; root.querySelectorAll('.sc-act [data-a]').forEach(x => { x.classList.toggle('on', x === b); x.setAttribute('aria-pressed', x === b ? 'true' : 'false'); });
  state.shown = PAGE; drawConnections(); }; });
let qTimer = 0;
$('sc-q').addEventListener('input', () => { clearTimeout(qTimer); qTimer = setTimeout(() => { state.q = $('sc-q').value; state.shown = PAGE; drawConnections(); }, 150); });

// ---------------------------------------------------------------- the limit
$('sc-limit').addEventListener('change', () => {
  const v = Math.max(A.floor, Math.round(+$('sc-limit').value || A.min_hosts));
  $('sc-limit').value = v; state.limit = v;
  if (state.pick != null && S[state.pick].hosts <= v) state.pick = null;
  state.shown = PAGE; render();
});

// ---------------------------------------------------------------- CSV export (what is shown, every row)
const cell = v => { let s = v == null ? '' : String(v); if (s.length > 1 && '=+-@\t\r'.includes(s[0])) s = "'" + s; return /[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
function download(name, lines) {
  const blob = new Blob([lines.map(l => l.map(cell).join(',')).join('\r\n') + '\r\n'], {type: 'text/csv'});
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = name;
  document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}
$('sc-sum-csv').onclick = () => download(`aggressive_scanners_over_${state.limit}_hosts.csv`, [['source_ip', 'country_code', 'country', 'country_from', 'asn', 'network_owner', 'network_domain', 'hosts_touched', 'ports_tried', 'top_ports', 'connections', 'allowed', 'allowed_answered', 'blocked', 'bytes_sent', 'bytes_received', 'first_seen_utc', 'last_seen_utc']]
  .concat(rowsShown().map(s => [s.ip, s.cc, countryName(s), s.country_from || '', s.asn || '', s.owner || '', s.domain || '', s.hosts, s.ports, s.top_ports.join(' '), s.connections, s.allowed, s.answered, s.blocked, s.bytes_out, s.bytes_in, s.first, s.last])));
$('sc-con-csv').onclick = () => download(`aggressive_scanner_connections${state.pick != null ? '_' + S[state.pick].ip.replace(/[:.]/g, '-') : '_over_' + state.limit + '_hosts'}.csv`,
  [['time_utc', 'source_ip', 'country_code', 'asn', 'destination_ip', 'destination_port', 'protocol', 'action', 'bytes_sent', 'bytes_received', 'log_source']]
  .concat(connShown().map(r => [r[0] == null ? '' : when(r[0]).replace(' ', 'T') + 'Z', S[r[1]].ip, S[r[1]].cc, S[r[1]].asn || '', DST[r[2]], r[3] ?? '', r[4], ACT[r[5]], r[6] ?? '', r[7] ?? '', LOGS[r[8]] || ''])));

// ---------------------------------------------------------------- page
function render() {
  if (!S.length) { $('sc-sub').textContent = `No outside address touched more than ${num(A.floor)} hosts`; return; }
  const n = listed().length;
  $('sc-sub').textContent = `${num(n)} outside address${n === 1 ? '' : 'es'} touched more than ${num(state.limit)} hosts` + (A.t0 ? ` · from ${shortTime(A.t0)} UTC` : '');
  drawMap(); drawSummary(); drawConnections();
}
let isOpen = false, aboutTimer = 0;
function toggleAbout(force) {
  const a = $('sc-about'), show = force ?? a.hidden; a.hidden = !show; $('sc-about-toggle').setAttribute('aria-expanded', show ? 'true' : 'false');
  clearTimeout(aboutTimer); if (show && force) aboutTimer = setTimeout(() => toggleAbout(false), 15000);
}
$('sc-about-toggle').onclick = () => toggleAbout();
function open(ip) {
  if (window.VFPaths) window.VFPaths.close();
  if (window.VFTimeline) window.VFTimeline.close();
  if (window.VFInvestigate) window.VFInvestigate.close();
  if (ip) { const k = S.findIndex(s => s.ip === ip); if (k >= 0) { state.pick = k; if (S[k].hosts <= state.limit) { state.limit = Math.max(A.floor, S[k].hosts - 1); $('sc-limit').value = state.limit; } } }
  isOpen = true; root.hidden = false; openBtn.setAttribute('aria-expanded', 'true'); syncViewButtons();
  render();
  if (!/[?&#]scanners\b/.test(location.hash)) history.replaceState(null, '', '#scanners');
  if (window.VFExplorer) window.VFExplorer.markSeg();
}
function close() {
  if (!isOpen) return;
  isOpen = false; root.hidden = true; tip.hidden = true; toggleAbout(false); openBtn.setAttribute('aria-expanded', 'false');
  if (/[?&#]scanners\b/.test(location.hash)) history.replaceState(null, '', location.pathname + location.search);
  if (window.VFExplorer) window.VFExplorer.markSeg();
}
function showView(v) {
  close();
  if (v === 'paths') { if (window.VFPaths) window.VFPaths.open(); }
  else if (v === 'timeline') { if (window.VFTimeline) window.VFTimeline.open(); }
  else if (v === 'investigate') { if (window.VFInvestigate) window.VFInvestigate.open(); }
  else if (window.VFExplorer) window.VFExplorer.set3d(v === '3d');
}
function openHost(ip) { close(); if (window.VFExplorer) window.VFExplorer.focus(ip); }
openBtn.onclick = () => { if (!isOpen) open(); };
root.querySelectorAll('.seg [data-view]').forEach(b => { b.onclick = () => showView(b.dataset.view);
  if (b.dataset.view === '3d' && !(window.VFExplorer && window.VFExplorer.can3d)) b.hidden = true; });
function syncViewButtons() {
  for (const [v, id] of [['paths', 'btn-paths'], ['timeline', 'btn-timeline'], ['investigate', 'btn-investigate']]) {
    const b = document.getElementById(id); root.querySelector(`.seg [data-view="${v}"]`).hidden = !b || b.hidden;
  }
}
syncViewButtons(); document.addEventListener('vf-views', syncViewButtons);
// while open, keys belong to this view so the network view underneath does not react
addEventListener('keydown', e => {
  const typing = e.target.tagName === 'INPUT' && !['range', 'checkbox', 'radio', 'button'].includes(e.target.type) || e.target.tagName === 'TEXTAREA' || (e.target.closest && e.target.closest('#analyst-chat'));
  if (!isOpen) { if ((e.key === 's' || e.key === 'S') && !e.metaKey && !e.ctrlKey && !e.altKey && !typing) { e.stopImmediatePropagation(); open(); } return; }
  if (typing) { if (e.key === 'Escape') { e.stopImmediatePropagation(); e.target.blur(); } return; }
  e.stopImmediatePropagation();
  if (e.metaKey || e.ctrlKey || e.altKey) return;
  if (e.key === 'Escape' || e.key === 's' || e.key === 'S') close();
  else if (e.key === '?') toggleAbout();
  else if (e.key === '2') showView('flat');
  else if (e.key === '3' && window.VFExplorer && window.VFExplorer.can3d) showView('3d');
  else if ((e.key === 'p' || e.key === 'P') && !document.getElementById('btn-paths').hidden) showView('paths');
  else if ((e.key === 'i' || e.key === 'I') && !document.getElementById('btn-timeline').hidden) showView('timeline');
  else if ((e.key === 'n' || e.key === 'N') && !document.getElementById('btn-investigate').hidden) showView('investigate');
}, true);
// #scanners or #scanners=<address> opens this view
function fromAddress() {
  const m = /[?&#]scanners(?:=([^&]+))?/.exec(location.search + location.hash);
  if (m && !(isOpen && !m[1])) open(m[1] ? decodeURIComponent(m[1]) : null);
}
addEventListener('hashchange', fromAddress);
fromAddress();
// stats(): read-only counts for tests and the browser smoke test
const stats = () => ({sources: S.length, listed: listed().length, connections: C.length, shown: connShown().length, limit: state.limit});
window.VFScanners = {open, close, isOpen: () => isOpen, stats};
});
