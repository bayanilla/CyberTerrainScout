// The Search page (cts/web/search_page.py): runs searches through search.json and shows the rows.
// Everything from the data is put on the page as text (textContent), never as HTML.
(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const CFG = JSON.parse($('vs-page').textContent);
  const RUN = CFG.run, HOSTS = CFG.hosts || {};
  const q = $('sx-q'), span = $('sx-span'), from = $('sx-from'), to = $('sx-to');
  const IP = /^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:]*:[0-9a-f:]+$/i;
  const NUMERIC = /^(TINYINT|SMALLINT|INTEGER|BIGINT|HUGEINT|U?(TINY|SMALL|BIG)?INT|UINTEGER|FLOAT|DOUBLE|REAL|DECIMAL)/i;
  const KEY_SAVED = 'cts-search-saved', KEY_RECENT = 'cts-search-recent';
  let info = {indexes: {}, missing: {}}, last = null, view = 'main';

  const el = (tag, attrs = {}, ...kids) => {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === 'text') e.textContent = v; else if (k === 'on') for (const [ev, f] of Object.entries(v)) e.addEventListener(ev, f);
      else if (v !== null && v !== undefined && v !== false) e.setAttribute(k, v === true ? '' : v);
    }
    for (const c of kids) if (c !== null && c !== undefined) e.append(c);
    return e;
  };
  const store = {
    get(k) { try { return JSON.parse(localStorage.getItem(k) || '[]'); } catch (_) { return []; } },
    set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (_) { /* private mode */ } },
  };
  const human = n => { const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; let x = Math.abs(n); while (x >= 1000 && i < 4) { x /= 1000; i++; } return (n < 0 ? '-' : '') + (x >= 100 ? x.toFixed(0) : x.toFixed(x >= 10 ? 1 : 2)) + ' ' + u[i]; };
  const fmt = n => typeof n === 'number' ? n.toLocaleString('en-US') : n;

  // -- the search text ------------------------------------------------------------------------
  const indexOf = text => { const m = /(?:^|\s)index\s*=\s*"?([\w-]+)"?/i.exec(text.split('|')[0]); return m ? m[1].toLowerCase() : null; };
  const quote = v => /^[\w.:\/@*-]+$/.test(String(v)) ? String(v) : '"' + String(v).replace(/(["\\])/g, '\\$1') + '"';
  function addFilter(term) {          // add a term to the first part of the search (before the first |)
    const text = q.value, cut = text.indexOf('|');
    const head = (cut < 0 ? text : text.slice(0, cut)).trimEnd(), tail = cut < 0 ? '' : ' ' + text.slice(cut);
    q.value = (head ? head + ' ' : '') + term + tail;
    autosize(); run();
  }
  function setIndex(name) {
    const text = q.value;
    if (/(?:^|\s)index\s*=\s*"?[\w-]+"?/i.test(text.split('|')[0])) q.value = text.replace(/((?:^|\s)index\s*=\s*)"?[\w-]+"?/i, `$1${name}`);
    else q.value = `index=${name} ` + text.trimStart();
    autosize(); showFields(); markChips(); drawStarters(); q.focus();
  }
  function autosize() { q.style.height = 'auto'; q.style.height = Math.min(q.scrollHeight + 2, 240) + 'px'; }

  // -- indexes, fields, starters --------------------------------------------------------------
  const STARTERS = {
    flows: [['Biggest uploads leaving the network', 'index=flows (src_ip=10.0.0.0/8 OR src_ip=172.16.0.0/12 OR src_ip=192.168.0.0/16) NOT dst_ip=10.0.0.0/8 NOT dst_ip=172.16.0.0/12 NOT dst_ip=192.168.0.0/16 | stats sum(bytes_out) as bytes_out count by src_ip dst_ip | sort -bytes_out | head 20'],
      ['Connections by destination port', 'index=flows | stats count dc(src_ip) as sources by dst_port | sort -count | head 25'],
      ['Denied connections by source', 'index=flows action=deny | stats count dc(dst_ip) as targets by src_ip | sort -count'],
      ['Hosts sweeping many addresses', 'index=flows | stats dc(dst_ip) as targets dc(dst_port) as ports by src_ip | where targets > 20 | sort -targets'],
      ['Traffic per hour', 'index=flows | stats count sum(bytes_out) as bytes_out by _time span=1h']],
    alerts: [['Alerts that were not blocked', 'index=alerts NOT action=block* NOT action=drop* NOT action=reset* NOT action=deny* | table _time src_ip dst_ip dst_port signature severity action'],
      ['Alerts by signature', 'index=alerts | stats count dc(src_ip) as sources values(action) as actions by signature | sort -count']],
    findings: [['Critical and high findings by host', 'index=findings severity>=3 | stats count values(plugin_name) as findings by host_ip hostname | sort -count']],
    zeek: [['HTTP user agents seen', 'index=zeek stream=http | stats count dc(src_ip) as hosts by user_agent | sort -count'],
      ['DNS names looked up', 'index=zeek stream=dns | top limit=25 query'],
      ['TLS server names', 'index=zeek stream=ssl | stats count dc(src_ip) as hosts by server_name | sort -count']],
    zeek_conn: [['Connection states', 'index=zeek_conn | stats count by conn_state | sort -count'],
      ['Attempts that got no answer (S0) by source', 'index=zeek_conn conn_state=S0 | stats count dc(dst_ip) as targets by src_ip | sort -count'],
      ['Longest connections', 'index=zeek_conn | sort -duration | head 20 | table _time uid src_ip dst_ip dst_port service duration conn_state']],
    paloalto: [['Traffic by firewall rule', 'index=paloalto | stats count dc(src_ip) as sources by rule action | sort -count'],
      ['Threat log entries', 'index=paloalto type=THREAT | table _time src_ip dst_ip rule application threat_content_name severity action']],
  };
  function loadInfo() {
    return fetch('search-fields.json', {credentials: 'same-origin'}).then(r => r.json()).then(d => {
      if (d.error) throw new Error(d.error);
      info = d; drawChips(); showFields(); drawStarters();
    }).catch(e => showError('The list of indexes could not be loaded: ' + e.message));
  }
  function drawChips() {
    const box = $('sx-chips');
    box.replaceChildren(el('span', {class: 'hint', text: 'Search in:'}));
    for (const [name, d] of Object.entries(info.indexes)) {
      box.append(el('button', {type: 'button', class: 'sx-chip', 'data-index': name, title: d.label, 'aria-pressed': 'false',
        on: {click: () => setIndex(name)}}, name));
    }
    const off = Object.entries(info.missing || {});
    for (const [name, why] of off) box.append(el('span', {class: 'sx-chip off', title: why, text: `${name}: not in this run`}));
    markChips();
  }
  function markChips() {
    const cur = indexOf(q.value) || (info.indexes.flows ? 'flows' : null);
    document.querySelectorAll('.sx-chip[data-index]').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.index === cur)));
  }
  function showFields() {
    const cur = indexOf(q.value) || (info.indexes.flows ? 'flows' : Object.keys(info.indexes)[0]);
    const d = info.indexes[cur], list = $('sx-fields');
    $('sx-fields-title').textContent = d ? `Fields in ${cur}` : 'Fields';
    list.replaceChildren();
    if (!d) return;
    for (const f of d.fields) {
      const li = el('li');
      li.append(el('button', {type: 'button', 'aria-expanded': 'false', on: {click: e => topValues(cur, f.name, li, e.currentTarget)}},
        el('span', {text: f.name}), el('span', {class: 't', text: NUMERIC.test(f.type) ? 'number' : /TIMESTAMP/i.test(f.type) ? 'time' : 'text'})));
      list.append(li);
    }
    if (d.json_fields) list.append(el('li', {class: 'hint', text: 'Each stream\u2019s own fields work too: query, uri, user_agent, server_name, ...'}));
    if (d.first) list.append(el('li', {class: 'hint', text: `Times ${d.first} to ${d.last} UTC`}));
  }
  function topValues(index, field, li, btn) {
    const open = li.querySelector('.sx-vals');
    if (open) { open.remove(); btn.setAttribute('aria-expanded', 'false'); return; }
    const head = q.value.split('|')[0].trim();
    const base = indexOf(head) === index ? head : `index=${index}`;
    const ul = el('ul', {class: 'sx-vals'}, el('li', {class: 'hint', text: 'Counting\u2026'}));
    li.append(ul); btn.setAttribute('aria-expanded', 'true');
    get('search.json', `${base} | top limit=10 ${field}`).then(r => {
      ul.replaceChildren();
      if (r.error) { ul.append(el('li', {class: 'hint', text: r.error})); return; }
      if (!r.rows.length) ul.append(el('li', {class: 'hint', text: 'No values.'}));
      for (const row of r.rows) {
        const v = row[0];
        ul.append(el('li', {}, el('button', {type: 'button', title: `Add ${field}=${v} to the search`,
          on: {click: () => { if (indexOf(q.value) !== index) setIndex(index); addFilter(v === null ? `NOT ${field}=*` : `${field}=${quote(v)}`); }}},
        el('span', {text: v === null ? '(empty)' : String(v)}), el('span', {class: 'c', text: `${fmt(row[1])} \u00b7 ${row[2]}%`}))));
      }
    });
  }
  function link(text, query, extra) {
    const a = el('a', {href: '?q=' + encodeURIComponent(query), title: query, text,
      on: {click: e => { e.preventDefault(); q.value = query; autosize(); markChips(); showFields(); drawStarters(); run(); }}});
    return el('li', {}, a, extra || null);
  }
  function drawStarters() {
    const ul = $('sx-starters'); ul.replaceChildren();
    const cur = indexOf(q.value) || (info.indexes.flows ? 'flows' : Object.keys(info.indexes)[0]);
    for (const [t, s] of STARTERS[cur] || []) ul.append(link(t, s));
    const others = Object.keys(STARTERS).filter(n => n !== cur && info.indexes[n]);
    if (others.length) ul.append(el('li', {class: 'hint', text: `More under ${others.join(', ')}: pick one under Search in.`}));
    if (!ul.children.length) ul.append(el('li', {class: 'hint', text: 'This run has no searchable data.'}));
    drawSaved();
  }
  function drawSaved() {
    for (const [key, id] of [[KEY_SAVED, 'sx-saved'], [KEY_RECENT, 'sx-recent']]) {
      const ul = $(id), items = store.get(key).slice(0, key === KEY_RECENT ? 8 : 50);
      ul.replaceChildren();
      if (!items.length) { ul.append(el('li', {class: 'hint', text: 'None yet.'})); continue; }
      for (const s of items) {
        const x = key === KEY_SAVED ? el('button', {type: 'button', class: 'x', 'aria-label': 'Remove saved search', title: 'Remove',
          on: {click: () => { store.set(KEY_SAVED, store.get(KEY_SAVED).filter(v => v !== s)); drawSaved(); }}}, '\u00d7') : null;
        ul.append(link(s.length > 90 ? s.slice(0, 88) + '\u2026' : s, s, x));
      }
    }
  }

  // -- running ---------------------------------------------------------------------------------
  function range() {
    if (span.value !== 'custom') return {};
    const iso = v => v ? v.replace('T', ' ') + (v.length === 16 ? ':00' : '') : '';
    return {from: iso(from.value), to: iso(to.value)};
  }
  function params(query) {
    const p = new URLSearchParams({q: query}), r = range();
    if (r.from) p.set('from', r.from); if (r.to) p.set('to', r.to);
    return p;
  }
  function get(path, query) {
    return fetch(`${path}?${params(query)}`, {credentials: 'same-origin'})
      .then(r => r.json().catch(() => ({error: `The server answered ${r.status}.`})));
  }
  function run() {
    const text = q.value.trim();
    if (!text) { q.focus(); return; }
    hideMenu();
    $('sx-error').hidden = true; $('sx-status').textContent = 'Searching\u2026'; $('sx-go').disabled = true;
    history.replaceState(null, '', '?' + params(text));
    get('search.json', text).then(r => {
      $('sx-go').disabled = false;
      if (r.error) { last = null; showError(r.error); $('sx-status').textContent = ''; drawTabs(); return; }
      last = r; view = 'main';
      store.set(KEY_RECENT, [text, ...store.get(KEY_RECENT).filter(v => v !== text)].slice(0, 50));
      drawSaved(); draw();
    }).catch(e => { $('sx-go').disabled = false; showError('The search could not be sent: ' + e.message); });
  }
  function showError(msg) {
    const box = $('sx-error'); box.textContent = msg; box.hidden = false;
    $('sx-body').replaceChildren(); $('sx-sql').hidden = true; $('sx-note').hidden = true;
    $('sx-save').disabled = true; $('sx-csv').setAttribute('aria-disabled', 'true');
  }
  function drawTabs() {
    const tabs = $('sx-tabs'); tabs.replaceChildren();
    if (!last) return;
    const list = last.transforming
      ? [['main', `Statistics (${fmt(last.rows.length)}${last.truncated ? '+' : ''})`], ['events', `Events (${fmt(last.matched)})`], ['sql', 'SQL']]
      : [['main', `Events (${fmt(last.matched)})`], ['sql', 'SQL']];
    for (const [k, t] of list) {
      tabs.append(el('button', {type: 'button', role: 'tab', 'aria-selected': String(view === k),
        on: {click: () => { view = k; draw(); }}}, t));
    }
  }
  function draw() {
    const r = last; drawTabs();
    const word = {flows: 'connections', alerts: 'alerts', findings: 'findings'}[r.index] || 'records';
    $('sx-status').textContent = `${fmt(r.matched)} ${word} matched \u00b7 ${r.seconds} s`;
    const note = $('sx-note'); note.textContent = r.note || ''; note.hidden = !r.note;
    $('sx-save').disabled = false;
    const csv = $('sx-csv'); csv.href = 'search.csv?' + params(q.value.trim()); csv.removeAttribute('aria-disabled');
    const body = $('sx-body'), sql = $('sx-sql');
    sql.hidden = view !== 'sql'; sql.textContent = r.sql;
    body.hidden = view === 'sql';
    if (view === 'sql') return;
    const [cols, rows] = view === 'events' ? [r.event_columns, r.events] : [r.columns, r.rows];
    body.replaceChildren(table(cols, rows));
    let foot = '';
    if (!rows.length) foot = 'No rows.';
    else if (view === 'events') foot = `First ${fmt(rows.length)} of ${fmt(r.matched)} matching records.`;
    else if (r.truncated) foot = `Showing the first ${fmt(rows.length)} rows. Export CSV gets up to 100,000, or narrow the search.`;
    if (foot) body.append(el('div', {class: 'sx-foot', text: foot}));
  }
  function table(cols, rows) {
    const t = el('table', {class: 'sx-table'});
    const numeric = cols.map((_, i) => rows.length > 0 && rows.every(r => r[i] === null || typeof r[i] === 'number'));
    t.append(el('thead', {}, el('tr', {}, ...cols.map((c, i) => el('th', {scope: 'col', style: numeric[i] ? 'text-align:right' : null, text: c})))));
    const tb = el('tbody');
    for (const row of rows) {
      tb.append(el('tr', {}, ...row.map((v, i) => cell(cols[i], v, numeric[i]))));
    }
    t.append(tb);
    return t;
  }
  function cell(col, v, numeric) {
    if (v === null || v === '') return el('td', {class: numeric ? 'num' : null}, el('span', {class: 'sx-null', text: v === null ? '\u2013' : '(empty)'}));
    const text = numeric ? fmt(v) : String(v);
    const td = el('td', {class: numeric ? 'num' : (IP.test(text) || col === '_time') ? 'mono' : null});
    const bytes = numeric && /bytes/i.test(col) && Math.abs(v) >= 1000;
    if (col === '_time' || (numeric && (col === 'percent' || col === 'count' || col.includes('(') || bytes))) {
      td.textContent = bytes ? human(v) : text;
      if (bytes) td.append(el('span', {class: 'raw', text}));
      return td;
    }
    td.append(el('button', {type: 'button', class: 'sx-val', 'aria-haspopup': 'menu', text, on: {click: e => menu(e.currentTarget, col, v)}}));
    if (IP.test(text) && HOSTS[text]) td.append(el('span', {class: 'host', text: HOSTS[text]}));
    return td;
  }

  // -- the value menu --------------------------------------------------------------------------
  function hideMenu() { const m = $('sx-menu'); m.hidden = true; m.replaceChildren(); }
  function menu(anchor, col, v) {
    const m = $('sx-menu'), text = String(v), ip = IP.test(text), filterable = !/[()]/.test(col);
    m.replaceChildren(el('div', {class: 'm', text: `${col} = ${text.length > 40 ? text.slice(0, 38) + '\u2026' : text}`}));
    if (filterable) {
      m.append(el('button', {type: 'button', role: 'menuitem', on: {click: () => { hideMenu(); addFilter(`${col}=${quote(v)}`); }}}, 'Add to search'));
      m.append(el('button', {type: 'button', role: 'menuitem', on: {click: () => { hideMenu(); addFilter(`${col}!=${quote(v)}`); }}}, 'Exclude from search'));
    }
    if (ip) {
      m.append(el('button', {type: 'button', role: 'menuitem', on: {click: () => {
        hideMenu(); q.value = `index=${indexOf(q.value) || 'flows'} (src_ip=${text} OR dst_ip=${text})`; autosize(); run(); }}}, 'Search this address'));
      if (CFG.explorer) m.append(el('a', {role: 'menuitem', href: `explorer.html#host=${encodeURIComponent(text)}`}, 'Open in Explorer'));
      if (CFG.pin) m.append(el('button', {type: 'button', role: 'menuitem', on: {click: () => pin(text)}}, `Pin to ${CFG.pin.case}`));
    }
    m.append(el('button', {type: 'button', role: 'menuitem', on: {click: () => {
      hideMenu(); if (navigator.clipboard) navigator.clipboard.writeText(text).catch(() => {}); }}}, 'Copy value'));
    const r = anchor.getBoundingClientRect();
    m.style.left = Math.min(r.left + scrollX, scrollX + innerWidth - 220) + 'px'; m.style.top = (r.bottom + scrollY + 4) + 'px';
    m.hidden = false; m.querySelector('button,a').focus();
  }
  function pin(ip) {
    hideMenu();
    const kind = HOSTS[ip] !== undefined ? 'host' : 'ip';
    fetch(`/cases/${CFG.pin.case}/pin.json`, {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({csrf: CFG.pin.csrf, kind, value: ip, why: `Found by search: ${q.value.trim()}`.slice(0, 500), when: '', source: RUN})})
      .then(r => r.json()).then(d => { $('sx-status').textContent = d.error ? d.error : d.added ? `${ip} pinned to ${CFG.pin.case}.` : `${ip} was already pinned.`; })
      .catch(() => { $('sx-status').textContent = 'The pin could not be sent.'; });
  }
  document.addEventListener('click', e => { if (!e.target.closest('#sx-menu, .sx-val')) hideMenu(); });
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && !$('sx-menu').hidden) hideMenu(); });
  $('sx-body').addEventListener('scroll', () => { if (!$('sx-menu').hidden) hideMenu(); }, { passive: true });

  // -- wiring ----------------------------------------------------------------------------------
  $('sx-form').addEventListener('submit', e => { e.preventDefault(); run(); });
  q.addEventListener('keydown', e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); run(); } });
  q.addEventListener('input', () => { autosize(); markChips(); });
  q.addEventListener('change', () => { showFields(); drawStarters(); });
  span.addEventListener('change', () => { $('sx-custom').hidden = span.value !== 'custom'; });
  $('sx-save').addEventListener('click', () => {
    const text = q.value.trim(); if (!text) return;
    store.set(KEY_SAVED, [text, ...store.get(KEY_SAVED).filter(v => v !== text)].slice(0, 50));
    drawSaved(); $('sx-status').textContent = 'Saved in this browser.';
  });
  if (CFG.from || CFG.to) {
    span.value = 'custom'; $('sx-custom').hidden = false;
    from.value = (CFG.from || '').replace(' ', 'T'); to.value = (CFG.to || '').replace(' ', 'T');
  }
  autosize();
  loadInfo().then(() => { if (q.value.trim()) run(); else q.focus(); });
})();
