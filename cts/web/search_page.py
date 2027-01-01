"""The Search page of a run: a search box over the run's saved logs (cts/search.py), its results,
and the links between the run's pages (Results, Explorer, Search, Investigation).

GET /runs/<id>/search                the page (?q= fills the box and runs it)
GET /runs/<id>/search.json?q=&from=&to=   the rows, as JSON
GET /runs/<id>/search.csv?q=&from=&to=    the rows, as a CSV download
GET /runs/<id>/search-fields.json    the run's indexes, their fields and time ranges
"""
from __future__ import annotations

import html
import json
import os
import time

from .. import cases, saved
from ..branding import brand_html
from ..report import gear_menu
from ..search import SearchError, Searcher
from . import help_text
from .pages import NAV_CSS, asset, page, page_config

ROUTES = ("search", "search.json", "search.csv", "search-fields.json")
MAX_QUERY = 4000


def run_nav(run_id: str, active: str, data_dir: str, has_explorer: bool = True) -> str:
    """The row of links between a run's own pages."""
    case = cases.case_of_run(data_dir, run_id)
    links = [("results", f"/runs/{run_id}/", "Results")]
    if has_explorer:
        links.append(("explorer", f"/runs/{run_id}/explorer.html", "Explorer"))
    links.append(("search", f"/runs/{run_id}/search", "Search"))
    if case:
        links.append(("case", f"/cases/{case['id']}/", f"Investigation {case['id']}"))
    cur = ' aria-current="page"'
    return ('<nav class="topnav runnav" aria-label="This analysis">'
            + "".join(f'<a href="{h}"{cur if k == active else ""}>{html.escape(t)}</a>' for k, h, t in links)
            + "</nav>")


# The Explorer's view buttons (cts/static/explorer.html #viewseg), in its order: from here each opens the
# Explorer at that view (explorer.js and scanners.js read the #2d, #3d, #timeline, #investigate, #scanners hash).
# Attack paths comes after 3D, as in the Explorer, for runs with scored scan findings (the Explorer shows it only
# when it finds likely paths, which needs them).
EXPLORER_VIEWS = (("2d", "Flat"), ("3d", "3D"), ("paths", "Attack paths"), ("timeline", "Timeline"),
                  ("investigate", "Investigate"), ("scanners", "Scanners"))


def search_header(run_id: str, data_dir: str, has_explorer: bool, report_name: str = "", scored: bool = False) -> str:
    """The Search page's top bar in the Explorer's layout, in place of the reports' theme bar: the product, page and
    report names on the left with links to
    the run's other pages under them, and the Explorer's view buttons on the right with Search as the current one."""
    case = cases.case_of_run(data_dir, run_id)
    links = [f'<a href="/runs/{run_id}/">Results</a>']
    if case:
        links.append(f'<a href="/cases/{case["id"]}/">Investigation {html.escape(case["id"])}</a>')
    views = ("".join(f'<a href="/runs/{run_id}/explorer.html#{k}">{t}</a>' for k, t in EXPLORER_VIEWS
                     if k != "paths" or scored) if has_explorer else "")
    name = f'<span class="sx-report">{html.escape(report_name)}</span>' if report_name else ""
    return ('<header class="sx-hud">'
            f'<div><div class="sx-brand"><b>{brand_html()}</b><span class="sx-view">Search</span>{name}</div>'
            f'<nav class="sx-pages" aria-label="This analysis">{" · ".join(links)}</nav></div>'
            f'<div class="sx-right"><nav class="sx-seg" aria-label="View">{views}'
            f'<a href="/runs/{run_id}/search" aria-current="page">Search</a></nav>{gear_menu(help_text.SEARCH)}</div>'
            '</header>')


def finder(run_dir: str, marker):
    """find(relpath) for the run: its own file, or a reopened report's original one."""
    def find(rel: str) -> str | None:
        own = os.path.join(run_dir, rel)
        if os.path.isfile(own):
            return own
        return saved.source_file(marker, rel) if marker is not None else None
    return find


def dispatch(req, run_id: str, run_dir: str, rest: str):
    if not os.path.isdir(run_dir):
        return req.send_text(404, "Not found")
    marker = saved.read_marker(os.path.dirname(run_dir))
    searcher = Searcher(finder(run_dir, marker))
    if rest == "search":
        return _page(req, run_id, run_dir, marker)
    if rest == "search-fields.json":
        try:
            info = searcher.describe()
        except Exception as exc:              # a damaged file
            return req.send_json(500, {"error": f"The run's files could not be read ({type(exc).__name__})."})
        return req.send_json(200, info, {"Cache-Control": "no-store"})
    q = req.query.get("q", [""])[0]
    if len(q) > MAX_QUERY:
        return req.send_json(400, {"error": f"The search is longer than {MAX_QUERY} characters."})
    span = (req.query.get("from", [""])[0][:32] or None, req.query.get("to", [""])[0][:32] or None)
    started = time.monotonic()
    try:
        if rest == "search.csv":
            body = searcher.export_csv(q, span)
            return req.send(200, body, "text/csv; charset=utf-8",
                            {"Content-Disposition": f'attachment; filename="search_{run_id}.csv"', "Cache-Control": "no-store"})
        res = searcher.run(q, span)
    except SearchError as exc:
        if rest == "search.csv":
            return req.send_text(400, str(exc))
        return req.send_json(400, {"error": str(exc)})
    res["seconds"] = round(time.monotonic() - started, 3)
    req.send_json(200, res, {"Cache-Control": "no-store"})


def _results(find) -> tuple[dict[str, str], str, bool]:
    """From the run's results: ip -> host name, to label addresses in the results, the report's name, and whether
    it scored any scan findings."""
    path = find("results.json")
    try:
        if not path or os.path.getsize(path) > saved.MAX_SAVED_FILE:
            return {}, "", False
        with open(path, encoding="utf-8") as fh:
            res = json.load(fh)
        hosts = {h["host"]: (h.get("hostname") or "").split(".")[0] for h in res.get("hosts", [])
                 if isinstance(h, dict) and isinstance(h.get("host"), str)}
        name = (res.get("report") or {}).get("name") or ""
        scored = bool((res.get("summary") or {}).get("findings_scored"))
        return hosts, name if isinstance(name, str) else "", scored
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}, "", False


SEARCH_HTML = """{nav}
<h1 class="sr-only">Search</h1>
<section class="sx-bar" aria-label="Search">
<form id="sx-form" class="sx-row" autocomplete="off">
<label for="sx-q" class="sr-only">Search</label>
<textarea id="sx-q" rows="1" spellcheck="false" placeholder="index=flows dst_port=445 | stats count by src_ip">{q}</textarea>
<div class="sx-time"><label for="sx-span" class="sr-only">Time range</label>
<select id="sx-span"><option value="">Whole run</option><option value="custom">Between… (UTC)</option></select>
<span id="sx-custom" hidden><label>From <input type="datetime-local" id="sx-from" step="1"></label>
<label>to <input type="datetime-local" id="sx-to" step="1"></label></span></div>
<button type="submit" id="sx-go">Search</button>
</form>
<div class="sx-chips" id="sx-chips" aria-label="Indexes"><span class="hint">Search in:</span></div>
</section>
<div class="sx-main">
<aside class="sx-side">
<section class="sx-card"><h2 id="sx-fields-title">Fields</h2><p class="hint">Click a field for its top values; click a value to add it to the search.</p>
<ul id="sx-fields" class="sx-fields"></ul></section>
<section class="sx-card"><h2>Starter searches</h2><ul id="sx-starters" class="sx-links"></ul>
<h2 class="sx-sub">Saved searches</h2><ul id="sx-saved" class="sx-links"><li class="hint">None yet.</li></ul>
<h2 class="sx-sub">Recent</h2><ul id="sx-recent" class="sx-links"><li class="hint">None yet.</li></ul></section>
<section class="sx-card"><h2>How to search</h2><dl class="sx-help">
<dt><code>field=value</code></dt><dd>Filters, with <code>*</code> wildcards, <code>!=</code>, <code>&lt; &gt; &lt;= &gt;=</code>, <code>AND OR NOT</code>, ranges like <code>10.50.0.0/16</code>; a bare word matches any text field</dd>
<dt><code>stats</code></dt><dd><code>count sum avg min max dc values earliest latest</code> … <code>by</code> fields; <code>by _time span=1h</code></dd>
<dt><code>table</code> · <code>fields</code></dt><dd>Pick and order columns</dd>
<dt><code>sort</code> · <code>head</code></dt><dd><code>sort -count</code> for biggest first</dd>
<dt><code>top</code> · <code>rare</code></dt><dd>Most and least common values</dd>
<dt><code>where</code> · <code>rename</code> · <code>dedup</code> · <code>search</code></dt><dd><code>where bytes_out &gt; 100000000</code></dd>
</dl><p class="hint">The syntax follows Splunk's search language where it overlaps; it is a small subset, not Splunk.</p></section>
</aside>
<section class="sx-results" aria-label="Results">
<div class="sx-head"><div role="tablist" aria-label="Result views" id="sx-tabs"></div>
<span id="sx-status" class="hint" role="status" aria-live="polite"></span>
<span class="sx-actions"><button type="button" id="sx-save" class="secondary" disabled>Save search</button>
<a id="sx-csv" class="sx-btn" href="#" aria-disabled="true">Export CSV</a></span></div>
<div id="sx-error" class="sx-error" role="alert" hidden></div>
<div id="sx-note" class="hint sx-note" hidden></div>
<div id="sx-body" class="sx-body"><p class="hint sx-empty">Type a search and press Enter. Results stay on this machine: the search runs on this analysis' saved files.</p></div>
<pre id="sx-sql" class="sx-sql" hidden></pre>
</section>
</div>
<div id="sx-menu" class="sx-menu" role="menu" hidden></div>"""


def _page(req, run_id: str, run_dir: str, marker):
    find = finder(run_dir, marker)
    q = req.query.get("q", [""])[0][:MAX_QUERY]
    case = cases.case_of_run(req.app.data_dir, run_id) if marker is None else None
    pin = ({"case": case["id"], "csrf": req.app.csrf}
           if case and case.get("status") != "closed" else None)
    has_explorer = os.path.isfile(os.path.join(run_dir, "explorer.html")) or bool(marker and marker.get("explorer"))
    hosts, report_name, scored = _results(find)
    cfg = {"run": run_id, "hosts": hosts, "pin": pin, "explorer": has_explorer,
           "from": req.query.get("from", [""])[0][:32], "to": req.query.get("to", [""])[0][:32]}
    body = (SEARCH_HTML.format(nav=search_header(run_id, req.app.data_dir, has_explorer, report_name, scored), q=html.escape(q))
            + page_config(cfg) + f"<script>{asset('search.js')}</script>")
    head = f"<style>{NAV_CSS}{asset('search.css')}</style>"
    req.send(200, page("Search", body, head, theme_bar=False))    # like the Explorer: no theme bar on top
