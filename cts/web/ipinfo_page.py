"""The IPinfo Lite page: which copy gives countries and network owners, how old it is, and the two
ways to update it (a file downloaded elsewhere, or a download with the user's own token)."""
from __future__ import annotations

import html
import os
import tempfile
import time
import traceback

from .. import ipinfo, multipart
from .pages import FORM_PAGE_CSS, error_html, page
from . import help_text

MAX_IPINFO_UPLOAD = 300 * 1024 * 1024        # IPinfo Lite's MMDB is about 30 MB

IPINFO_PAGE = """<style>{css}
.facts{{display:grid;grid-template-columns:max-content 1fr;gap:6px 16px;margin:12px 0;max-width:720px}}
.facts dt{{color:var(--muted)}} .facts dd{{margin:0}}
.old{{color:var(--warn,#ff8a3d);font-weight:700}}
form{{border:1px solid var(--line);border-radius:var(--radius);padding:16px;margin:16px 0;max-width:720px}}
ol li{{margin:4px 0}} code{{font-family:var(--mono)}}</style>
<h1>Country and network data</h1>
<p>Scout shows the country the firewall logged beside an outside address. When the logs give none, it uses
IPinfo Lite, a free database on this computer, which also names the network that owns each outside address.
No address is sent anywhere. <a href="https://ipinfo.io" target="_blank" rel="noopener noreferrer">IP address data powered by IPinfo</a>
(CC BY-SA 4.0).</p>
{note}{error}
<dl class="facts">
<dt>Copy in use</dt><dd>{which}</dd>
<dt>Data from</dt><dd>{date}</dd>
<dt>Updates</dt><dd>{updates}</dd>
</dl>
<p class="hint">New analyses use the copy above. Reports already made keep the data they were made with.</p>

<h2>Update with a file (works without internet)</h2>
<ol>
<li>On any computer with internet access, sign in at <a href="https://ipinfo.io/account" target="_blank" rel="noopener noreferrer">ipinfo.io</a>
(a free account is enough).</li>
<li>Open <b>Downloads</b>, find <b>IPinfo Lite</b> and click <b>MMDB</b>. The file is called <code>ipinfo_lite.mmdb</code>.</li>
<li>Bring the file to this computer (on an air-gapped network, by your approved transfer method).</li>
<li>Click <b>Choose file</b> below, pick <code>ipinfo_lite.mmdb</code>, then click <b>Install this file</b>.</li>
<li>Check that <b>Data from</b> above shows the new date.</li>
</ol>
<form method="post" action="/ipinfo" enctype="multipart/form-data">
<input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="action" value="install">
<label for="db">IPinfo Lite file (.mmdb)</label>
<input id="db" name="db" type="file" accept=".mmdb">
<button type="submit">Install this file</button>
</form>

<h2>Update from IPinfo with your token</h2>
{token_part}
<p><a href="/settings">Settings</a> · <a href="/">Back to the upload page</a></p>"""

TOKEN_ON = """<p>Your token is set, so this server downloads IPinfo Lite once a day. You can also update now.</p>
<form method="post" action="/ipinfo" enctype="multipart/form-data">
<input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="action" value="update">
<button type="submit">Update now</button></form>"""

TOKEN_OFF = """<p>Off. Scout never contacts IPinfo unless you turn this on. To have this server update once a day:</p>
<ol>
<li>Sign in at <a href="https://ipinfo.io/account/token" target="_blank" rel="noopener noreferrer">ipinfo.io</a> and copy your
<b>token</b> from the Token page. Treat it like a password.</li>
<li><b>Docker:</b> open the <code>.env</code> file next to <code>compose.yaml</code> and add the line
<code>IPINFO_TOKEN=your-token</code>. Then run <code>docker compose up -d</code>.<br>
<b>Without Docker:</b> set the environment variable <code>IPINFO_TOKEN</code> before you start <code>cts serve</code>,
or run <code>cts ipinfo update</code> whenever you want a new copy (it asks for the token and doesn't save it).</li>
<li>Come back to this page: <b>Updates</b> shows <i>once a day</i> and an <b>Update now</b> button appears.</li>
</ol>"""


def _which(copy) -> str:
    if copy is None:
        return "None: countries come from the logs only, and no network owners are shown."
    kind = {"shipped": "The copy that came with Scout", "updated": "Updated copy",
            "custom": "Set by CTS_IPINFO_DB"}.get(copy.kind, copy.kind)
    return f"{kind} <span class=\"hint\">({html.escape(copy.path)})</span>"


def view(req, error: str = "", code: int = 200, note: str = ""):
    """GET /ipinfo (and the page again after a refused or finished change)."""
    copy = ipinfo.current()
    age = copy.age_days() if copy else None
    date = "–" if not copy else html.escape(copy.date or "unknown")
    if age is not None:
        date += f" <span class=\"{'old' if age > 60 else 'hint'}\">({age} day{'s' if age != 1 else ''} old)</span>"
    daily = ipinfo.DAILY
    if daily.on:
        updates = "Once a day while this server runs"
        if daily.last:
            updates += f" · last try {time.strftime('%Y-%m-%d %H:%M', time.localtime(daily.last))}: {html.escape(daily.result)}"
    else:
        updates = "Off (Scout doesn't reach out to IPinfo)"
    token = os.environ.get(ipinfo.TOKEN_ENV, "").strip()
    body = IPINFO_PAGE.format(css=FORM_PAGE_CSS, error=error_html(error), csrf=req.app.csrf,
                              note=f'<p class="ok">{html.escape(note)}</p>' if note else "",
                              which=_which(copy), date=date, updates=updates,
                              token_part=(TOKEN_ON if token else TOKEN_OFF).format(csrf=req.app.csrf))
    req.send(code, page("Country and network data", body, help_html=help_text.IPINFO), headers={"Cache-Control": "no-store"})


def save(req):
    """POST /ipinfo: install an uploaded .mmdb, or (with IPINFO_TOKEN set) update now."""
    length = req.length()
    if length <= 0 or length > MAX_IPINFO_UPLOAD:
        req.close_connection = True
        return view(req, f"The file must be {MAX_IPINFO_UPLOAD // (1024 * 1024)} MB or smaller.", 413)
    with tempfile.TemporaryDirectory(prefix="cts-ipinfo-") as tmp:
        try:
            fields, parts = multipart.parse(req.rfile, length, req.headers.get("Content-Type", ""),
                                            tmp, lambda i, _name: f"db{i}.mmdb")
        except multipart.MultipartError as exc:
            req.close_connection = True
            return view(req, str(exc), 400)
        if not req.app.csrf_ok(fields.get("csrf", "")):
            return req.send_text(403, "Forbidden")
        try:
            if fields.get("action") == "update":
                if not os.environ.get(ipinfo.TOKEN_ENV, "").strip():
                    return view(req, "Updates from IPinfo are off: no token is set.", 400)
                result = ipinfo.update_now()
                return view(req, note=result) if result.startswith("Updated") else view(req, result, 502)
            path = next((p for field, p in parts if field == "db" and os.path.getsize(p) > 0), None)
            if not path:
                return view(req, "Choose the ipinfo_lite.mmdb file first.", 400)
            ipinfo.install(path)
        except ipinfo.IPinfoError as exc:
            return view(req, str(exc), 400)
        except OSError:
            traceback.print_exc()
            return view(req, "The file couldn't be saved; see the server console for details.", 500)
    req.redirect("/ipinfo")                 # the page shows the new copy's date
