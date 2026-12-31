"""Country and network owner (ASN) for outside addresses, from a local copy of IPinfo Lite.

The firewall's own answer comes first: a country Palo Alto logged beside an address (countries.py)
is kept. IPinfo Lite fills in the country for outside addresses the logs gave none, and names the
network that owns every outside address (AS number, name and domain). Lookups are made in a file on
this computer; no address ever leaves it.

Which copy is used (``current()``):

* ``$CTS_IPINFO_DB``: a path to an .mmdb file, or ``off`` to use none;
* otherwise the newer of the copy Scout ships with (``cts/vendor/ipinfo_lite.mmdb``: not in git; the
  release workflow copies it into the image from the repository's ipinfo-lite pre-release) and an updated copy in ``$CTS_HOME``
  (``~/.cts/ipinfo_lite.mmdb``), by the date the data was built.

Scout never downloads anything unless told to. An updated copy gets there in one of two ways:

* ``install(file)``: a file someone downloaded elsewhere (the way in on an air-gapped network);
* ``download(token)``: from IPinfo with the user's own free token, on demand (``cts ipinfo update``,
  the "Update now" button) or once a day while the server runs, but only when ``IPINFO_TOKEN`` is
  set (``start_daily_updates``).

IPinfo Lite is © IPinfo, licensed CC BY-SA 4.0; pages that show its data credit it (``CREDIT``).
"""
from __future__ import annotations

import os
import shutil
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .errors import UserError
from .mmdb import MMDBError, Reader

FILE_NAME = "ipinfo_lite.mmdb"
BUNDLED = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor", FILE_NAME)
PATH_ENV = "CTS_IPINFO_DB"
TOKEN_ENV = "IPINFO_TOKEN"
DOWNLOAD_URL = "https://ipinfo.io/data/ipinfo_lite.mmdb"
CREDIT = "IP address data powered by IPinfo"
CREDIT_URL = "https://ipinfo.io"
MAX_LOOKUPS = 100_000            # outside addresses looked up per run (the page carries each answer)
MAX_DOWNLOAD = 512 * 1024 * 1024
DAY = 24 * 3600
# Addresses any IPinfo Lite copy places, so a file that answers none of them is not IPinfo Lite.
_PROBES = ("8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222", "2001:4860:4860::8888")


class IPinfoError(UserError):
    """The database could not be installed or downloaded."""


@dataclass(frozen=True)
class Copy:
    """One IPinfo Lite file: where it is, which kind ("shipped", "updated" or "custom") and when
    its data was built (None when the file does not say)."""
    path: str
    kind: str
    built: datetime | None

    @property
    def date(self) -> str:
        return self.built.strftime("%Y-%m-%d") if self.built else ""

    def age_days(self, now: float | None = None) -> int | None:
        return None if not self.built else max(0, int(((now or time.time()) - self.built.timestamp()) // DAY))


def home_path() -> str:
    home = os.environ.get("CTS_HOME") or os.path.join(os.path.expanduser("~"), ".cts")
    return os.path.join(home, FILE_NAME)


def _copy(path: str, kind: str) -> tuple[Copy, Reader] | None:
    try:
        r = Reader(path)
    except (OSError, MMDBError):
        return None
    epoch = r.metadata.get("build_epoch")
    built = datetime.fromtimestamp(int(epoch), timezone.utc) if isinstance(epoch, int) and epoch > 0 else None
    return Copy(path, kind, built), r


def _open() -> tuple[Copy, Reader] | None:
    forced = os.environ.get(PATH_ENV, "").strip()
    if forced:
        return None if forced.lower() in ("off", "none", "0", "no") else _copy(forced, "custom")
    found = [c for c in (_copy(BUNDLED, "shipped"), _copy(home_path(), "updated")) if c]
    if not found:
        return None
    oldest = datetime.min.replace(tzinfo=timezone.utc)
    return max(found, key=lambda c: c[0].built or oldest)       # the shipped copy wins a tie


def current() -> Copy | None:
    """The copy lookups use, or None when there is none (or it is turned off)."""
    got = _open()
    return got[0] if got else None


@dataclass
class Places:
    """What a run knows about its outside addresses: ``countries`` {address: (code, name)} as
    store.countries gives them, IPinfo filling the gaps; ``looked_up`` the addresses whose country
    came from IPinfo; ``owners`` {address: "AS15169"} and ``networks`` {"AS15169": (name, domain)};
    ``copy`` the IPinfo copy used (None when there was none)."""
    countries: dict
    looked_up: set = field(default_factory=set)
    owners: dict = field(default_factory=dict)
    networks: dict = field(default_factory=dict)
    copy: Copy | None = None

    def owner(self, ip: str) -> tuple[str, str, str]:
        """(AS number, name, domain), empty strings when unknown."""
        asn = self.owners.get(ip, "")
        name, domain = self.networks.get(asn, ("", ""))
        return asn, name, domain

    def page(self) -> dict:
        """The Explorer's data for these addresses ("geo", "country_names", and with IPinfo
        "geo_ipinfo", "asn", "as_names" and "ipinfo": the copy's date and the credit)."""
        out: dict = {}
        if self.countries:
            out["geo"] = {ip: key for ip, (key, _) in sorted(self.countries.items())}
            out["country_names"] = dict(sorted(set(self.countries.values())))
        if self.copy:
            out["ipinfo"] = {"date": self.copy.date, "credit": CREDIT, "url": CREDIT_URL}
            if self.looked_up:
                out["geo_ipinfo"] = sorted(self.looked_up)
            if self.owners:
                out["asn"] = dict(sorted(self.owners.items()))
                out["as_names"] = {k: list(v) for k, v in sorted(self.networks.items())}
        return out


def places(logged: dict, addresses) -> Places:
    """``logged`` (store.countries: the firewall's countries) completed from IPinfo Lite for the
    outside ``addresses`` (at most MAX_LOOKUPS of them)."""
    got = _open()
    if not got:
        return Places(dict(logged))
    copy, reader = got
    out = Places(dict(logged), copy=copy)
    for n, ip in enumerate(addresses):
        if n >= MAX_LOOKUPS:
            break
        rec = reader.get(ip)
        if not isinstance(rec, dict):
            continue
        code = str(rec.get("country_code") or "").upper()
        if ip not in out.countries and len(code) == 2:
            out.countries[ip] = (code, str(rec.get("country") or code))
            out.looked_up.add(ip)
        asn = str(rec.get("asn") or "")
        if asn:
            out.owners[ip] = asn
            out.networks.setdefault(asn, (str(rec.get("as_name") or ""), str(rec.get("as_domain") or "")))
    return out


# --- updating the copy -----------------------------------------------------------------------------

def check(path: str, kind: str = "custom") -> Copy:
    """The Copy for ``path`` when it is an IPinfo Lite .mmdb file; IPinfoError when it is not."""
    got = _copy(path, kind)
    if not got:
        raise IPinfoError("That file isn't an IPinfo Lite database. Download the MMDB format of IPinfo Lite.")
    if not any(isinstance(rec := got[1].get(ip), dict) and rec.get("country_code") for ip in _PROBES):
        raise IPinfoError("That .mmdb file has no IPinfo country data. Download IPinfo Lite in MMDB format.")
    return got[0]


def install(path: str) -> Copy:
    """Check that ``path`` is an IPinfo Lite .mmdb file and make it the updated copy in $CTS_HOME.
    The file is copied first and swapped in whole, so a lookup never sees half a file."""
    built = check(path).built
    dest = home_path()
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    if os.path.abspath(path) != os.path.abspath(dest):
        fd, tmp = tempfile.mkstemp(prefix=".ipinfo-", suffix=".mmdb", dir=os.path.dirname(dest))
        os.close(fd)
        try:
            shutil.copyfile(path, tmp)
            os.chmod(tmp, 0o644)
            os.replace(tmp, dest)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    return Copy(dest, "updated", built)


def download(token: str, url: str = DOWNLOAD_URL, timeout: float = 120) -> Copy:
    """Download IPinfo Lite with ``token`` and install it. The token is sent to IPinfo only, and
    never written to disk, printed or put in an error message."""
    token = (token or "").strip()
    if not token:
        raise IPinfoError(f"No IPinfo token. Set {TOKEN_ENV} to the token from your free IPinfo account.")
    dest_dir = os.path.dirname(home_path())
    os.makedirs(dest_dir, exist_ok=True)
    query = urllib.parse.urlencode({"token": token})       # IPinfo's documented way to send it
    req = urllib.request.Request(f"{url}?{query}", headers={"User-Agent": "CyberTerrainScout"})
    fd, tmp = tempfile.mkstemp(prefix=".ipinfo-dl-", suffix=".mmdb", dir=dest_dir)
    try:
        with os.fdopen(fd, "wb") as fh:
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    total = 0
                    while chunk := resp.read(1 << 20):
                        total += len(chunk)
                        if total > MAX_DOWNLOAD:
                            raise IPinfoError("IPinfo sent more data than an IPinfo Lite file holds; nothing was changed.")
                        fh.write(chunk)
            except urllib.error.HTTPError as exc:
                if exc.code in (401, 403):
                    raise IPinfoError("IPinfo refused the token. Check it on your IPinfo account page.") from None
                raise IPinfoError(f"IPinfo answered HTTP {exc.code}; the current copy is kept.") from None
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                reason = getattr(exc, "reason", exc)
                raise IPinfoError(f"Couldn't reach IPinfo ({reason}); the current copy is kept.") from None
        return install(tmp)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


@dataclass
class _Daily:
    """The server's daily update state, shown on the IPinfo page."""
    on: bool = False
    last: float | None = None
    result: str = ""
    lock: threading.Lock = field(default_factory=threading.Lock)


DAILY = _Daily()


def update_now() -> str:
    """Download with the token in the environment and say what happened, in one line."""
    with DAILY.lock:
        try:
            copy = download(os.environ.get(TOKEN_ENV, ""))
            DAILY.result = f"Updated: data from {copy.date or 'an unknown date'}."
        except IPinfoError as exc:
            DAILY.result = str(exc)
        DAILY.last = time.time()
        return DAILY.result


def _due(now: float) -> bool:
    try:
        return now - os.path.getmtime(home_path()) >= DAY
    except OSError:
        return True


def start_daily_updates(log=print) -> bool:
    """While the server runs, update once a day, only when IPINFO_TOKEN is set. Returns whether
    daily updates are on (never with CTS_OFFLINE=1 or CTS_IPINFO_DB set). A failed try waits a day
    too, so a wrong token isn't retried all day."""
    if (not os.environ.get(TOKEN_ENV, "").strip() or os.environ.get(PATH_ENV, "").strip()
            or os.environ.get("CTS_OFFLINE", "").strip().lower() in ("1", "true", "yes", "on")):
        return False
    DAILY.on = True

    def loop():
        while True:
            now = time.time()
            if _due(now) and (DAILY.last is None or now - DAILY.last >= DAY):
                log(f"IPinfo Lite: {update_now()}")
            time.sleep(3600)

    threading.Thread(target=loop, name="ipinfo-daily", daemon=True).start()
    return True
