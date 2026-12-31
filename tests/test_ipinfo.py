"""IPinfo Lite: the .mmdb reader, country and network owner for outside addresses (the firewall's
country first), which copy is used, and updates that happen only when asked for."""
import http.server
import os
import shutil
import tempfile
import threading
import unittest
from unittest import mock

from cts import aggressive, ipinfo, mmdb
try:
    from tests.test_branding import multipart_body
    from tests.test_security import _Server
except ImportError:                       # run from inside tests/
    from test_branding import multipart_body
    from test_security import _Server

HERE = os.path.dirname(os.path.abspath(__file__))
TEST_DB = os.path.join(HERE, "data", "ipinfo_lite_test.mmdb")      # scripts/build_test_ipinfo_db.py
TEST_DATE = "2026-12-31"


class Reader(unittest.TestCase):
    def setUp(self):
        self.r = mmdb.Reader(TEST_DB)

    def test_records_as_stored(self):
        rec = self.r.get("8.8.8.8")
        self.assertEqual((rec["country_code"], rec["asn"], rec["as_name"], rec["as_domain"]),
                         ("US", "AS15169", "Google LLC", "google.com"))
        self.assertEqual(self.r.get("2001:4860:4860::8888")["asn"], "AS15169")    # IPv6 too
        self.assertEqual(self.r.get(" 1.1.1.1 ")["country"], "Australia")

    def test_no_record(self):
        for ip in ("9.9.9.9", "10.0.0.1", "::1", "not an address", ""):
            self.assertIsNone(self.r.get(ip), ip)

    def test_metadata(self):
        self.assertEqual(self.r.metadata["ip_version"], 6)
        self.assertEqual(self.r.metadata["build_epoch"], 1798704000)

    def test_not_an_mmdb(self):
        with tempfile.NamedTemporaryFile(suffix=".mmdb", delete=False) as fh:
            fh.write(b"PK\x03\x04 not a database" * 100)
        self.addCleanup(os.unlink, fh.name)
        with self.assertRaises(mmdb.MMDBError):
            mmdb.Reader(fh.name)


class _Env(unittest.TestCase):
    """A fresh $CTS_HOME and no shipped copy, unless a test puts one there."""
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = os.path.join(self.tmp, "home")
        self.shipped = os.path.join(self.tmp, "shipped.mmdb")
        for p in (mock.patch.dict(os.environ, {"CTS_HOME": self.home}),
                  mock.patch.object(ipinfo, "BUNDLED", self.shipped)):
            p.start()
            self.addCleanup(p.stop)
        for k in (ipinfo.PATH_ENV, ipinfo.TOKEN_ENV, "CTS_OFFLINE"):
            os.environ.pop(k, None)
        ipinfo.DAILY.on, ipinfo.DAILY.last, ipinfo.DAILY.result = False, None, ""

    def ship(self):
        shutil.copyfile(TEST_DB, self.shipped)


class Places(_Env):
    def test_firewall_country_first_then_ipinfo_and_owner(self):
        self.ship()
        logged = {"203.0.113.45": ("DE", "Germany")}      # the firewall said Germany; IPinfo says Japan
        got = ipinfo.places(logged, ["203.0.113.45", "198.51.100.7", "9.9.9.9", "192.0.2.1"])
        self.assertEqual(got.countries["203.0.113.45"], ("DE", "Germany"))
        self.assertEqual(got.countries["198.51.100.7"], ("NL", "Netherlands"))
        self.assertEqual(got.looked_up, {"198.51.100.7", "192.0.2.1"})
        self.assertNotIn("9.9.9.9", got.countries)
        self.assertEqual(got.owner("203.0.113.45"), ("AS64501", "Example Telecom", "example.jp"))
        self.assertEqual(got.owner("192.0.2.1"), ("", "", ""))          # no AS in the record
        page = got.page()
        self.assertEqual(page["geo"]["198.51.100.7"], "NL")
        self.assertEqual(page["geo_ipinfo"], ["192.0.2.1", "198.51.100.7"])
        self.assertEqual(page["asn"], {"198.51.100.7": "AS64500", "203.0.113.45": "AS64501"})
        self.assertEqual(page["as_names"]["AS64500"], ["Example Hosting B.V.", "example.net"])
        self.assertEqual(page["ipinfo"]["date"], TEST_DATE)
        self.assertIn("ipinfo.io", page["ipinfo"]["url"])

    def test_no_copy_keeps_the_logs_only(self):
        got = ipinfo.places({"203.0.113.45": ("DE", "Germany")}, ["198.51.100.7"])
        self.assertIsNone(got.copy)
        self.assertEqual(got.page(), {"geo": {"203.0.113.45": "DE"}, "country_names": {"DE": "Germany"}})

    def test_turned_off(self):
        self.ship()
        with mock.patch.dict(os.environ, {ipinfo.PATH_ENV: "off"}):
            self.assertIsNone(ipinfo.current())
            self.assertEqual(ipinfo.places({}, ["198.51.100.7"]).page(), {})

    def test_scanners_rows_carry_source_and_owner(self):
        self.ship()
        try:
            from tests.test_aggressive import BIG, _flows
        except ImportError:
            from test_aggressive import BIG, _flows
        from cts.correlate import Config, correlate
        from cts.normalize import Dataset
        ds = Dataset(flows=_flows())
        correlate(ds, Config())
        store = ds.flow_store()
        outside = lambda ip: not ip.startswith("10.")
        places = ipinfo.places({}, aggressive.sources(store.con, outside, 10))
        row = next(s for s in aggressive.page_data(store, outside, places, 50)["sources"] if s["ip"] == BIG)
        self.assertEqual((row["cc"], row["country_from"], row["asn"], row["owner"]),
                         ("JP", "ipinfo", "AS64501", "Example Telecom"))


class ExplorerData(_Env):
    def test_explorer_and_scanners_csv_carry_ipinfo(self):
        self.ship()
        from cts import explore
        from cts.correlate import Config, correlate
        from cts.normalize import load
        from cts.samples import generate
        ds = load(generate(os.path.join(self.tmp, "in")))
        data = explore.build(correlate(ds, Config()), ds)
        self.assertEqual(data["geo"]["203.0.113.45"], "DE")              # the firewall's country stays
        self.assertNotIn("203.0.113.45", data.get("geo_ipinfo", []))
        self.assertEqual(data["asn"]["203.0.113.45"], "AS64501")         # the owner comes from IPinfo
        self.assertEqual(data["as_names"]["AS64501"], ["Example Telecom", "example.jp"])
        self.assertEqual(data["ipinfo"]["date"], TEST_DATE)
        js = explore._read("explorer.js")
        for key in ("D.asn", "D.as_names", "D.geo_ipinfo", "D.ipinfo"):
            self.assertIn(key, js)
        self.assertIn("D.ipinfo", explore._read("scanners.js"))


class Copies(_Env):
    def test_newer_copy_wins(self):
        self.ship()
        self.assertEqual(ipinfo.current().kind, "shipped")
        os.makedirs(self.home)
        shutil.copyfile(TEST_DB, ipinfo.home_path())
        self.assertEqual(ipinfo.current().kind, "shipped")           # same date: the shipped copy
        with mock.patch.object(ipinfo, "_copy", side_effect=lambda p, k: _dated(p, k, 2 if k == "updated" else 1)):
            self.assertEqual(ipinfo.current().kind, "updated")

    def test_install_checks_the_file(self):
        bad = os.path.join(self.tmp, "x.mmdb")
        with open(bad, "wb") as fh:
            fh.write(b"hello")
        with self.assertRaises(ipinfo.IPinfoError):
            ipinfo.install(bad)
        self.assertFalse(os.path.exists(ipinfo.home_path()))
        self.assertEqual(ipinfo.check(TEST_DB).date, TEST_DATE)          # what the release build runs
        copy = ipinfo.install(TEST_DB)
        self.assertEqual((copy.kind, copy.date, copy.path), ("updated", TEST_DATE, ipinfo.home_path()))
        self.assertEqual(ipinfo.current().path, ipinfo.home_path())

    def test_never_updates_on_its_own(self):
        self.assertFalse(ipinfo.start_daily_updates())                  # no token: off
        with mock.patch.dict(os.environ, {ipinfo.TOKEN_ENV: "t", "CTS_OFFLINE": "1"}):
            self.assertFalse(ipinfo.start_daily_updates())              # offline wins
        with mock.patch.dict(os.environ, {ipinfo.TOKEN_ENV: "t", ipinfo.PATH_ENV: TEST_DB}):
            self.assertFalse(ipinfo.start_daily_updates())              # a fixed file is never replaced
        with mock.patch("urllib.request.urlopen") as net:
            ipinfo.places({}, ["8.8.8.8"])
            ipinfo.current()
            net.assert_not_called()


def _dated(path, kind, day):
    from datetime import datetime, timezone
    got = ipinfo.Copy(path, kind, datetime(2026, 12, day, tzinfo=timezone.utc))
    return got, mmdb.Reader(TEST_DB)


class Download(_Env):
    def setUp(self):
        super().setUp()
        seen = self.seen = []
        body = open(TEST_DB, "rb").read()

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                if "token=good" not in self.path:
                    self.send_response(403)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.url = f"http://127.0.0.1:{self.srv.server_port}/data/ipinfo_lite.mmdb"

    def test_download_installs(self):
        copy = ipinfo.download("good", url=self.url)
        self.assertEqual((copy.kind, copy.date), ("updated", TEST_DATE))
        self.assertEqual(self.seen, ["/data/ipinfo_lite.mmdb?token=good"])

    def test_refused_token_keeps_the_copy_and_hides_the_token(self):
        with self.assertRaises(ipinfo.IPinfoError) as e:
            ipinfo.download("secret-token", url=self.url)
        self.assertIn("refused the token", str(e.exception))
        self.assertNotIn("secret-token", str(e.exception))
        self.assertFalse(os.path.exists(ipinfo.home_path()))
        self.assertEqual(os.listdir(self.home), [])                     # no half file left behind

    def test_no_token(self):
        with self.assertRaises(ipinfo.IPinfoError):
            ipinfo.download("  ", url=self.url)
        self.assertEqual(self.seen, [])


class Page(_Env):
    def _server(self):
        s = _Server(self.tmp)
        self.addCleanup(s.close)
        return s

    def test_page_shows_date_and_both_ways_to_update(self):
        self.ship()
        s = self._server()
        status, page, _ = s.request("GET", "/ipinfo")
        self.assertEqual(status, 200)
        self.assertIn(TEST_DATE, page)
        self.assertIn("Install this file", page)
        self.assertIn("IPINFO_TOKEN", page)
        self.assertIn("Off (Scout doesn't reach out to IPinfo)", page)
        self.assertNotIn('value="update"', page)                         # no button without a token
        self.assertIn('href="/ipinfo"', s.request("GET", "/analyze")[1])
        self.assertIn('href="/ipinfo"', s.request("GET", "/")[1])

    def test_upload_installs_and_checks_csrf(self):
        s = self._server()
        data = open(TEST_DB, "rb").read()
        body, headers = multipart_body({"csrf": "wrong", "action": "install"}, [("db", "ipinfo_lite.mmdb", data)])
        self.assertEqual(s.request("POST", "/ipinfo", body, headers)[0], 403)
        body, headers = multipart_body({"csrf": s.token(), "action": "install"}, [("db", "x.mmdb", b"junk")])
        self.assertEqual(s.request("POST", "/ipinfo", body, headers)[0], 400)
        body, headers = multipart_body({"csrf": s.token(), "action": "install"}, [("db", "ipinfo_lite.mmdb", data)])
        self.assertEqual(s.request("POST", "/ipinfo", body, headers)[0], 303)
        self.assertEqual(ipinfo.current().kind, "updated")


if __name__ == "__main__":
    unittest.main()
