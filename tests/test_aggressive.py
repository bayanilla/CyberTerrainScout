"""Aggressive scanners: outside addresses that touched more than N hosts, their summary, every connection,
the Explorer's Scanners view and the CSV files in the run folder."""
import csv
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from cts import aggressive, explore, report
from cts.correlate import Config, correlate
from cts.ipinfo import Places
from cts.normalize import Dataset
from cts.schema import Flow

T0 = datetime(2026, 3, 1, 12, tzinfo=timezone.utc)
BIG, SMALL, TINY, INSIDE = "203.0.113.9", "198.51.100.4", "192.0.2.77", "10.9.0.66"
NAT_PUBLIC = "198.18.0.10"


def _flows():
    out = []
    t = T0
    # BIG touches 80 hosts on two ports; 5 sessions let through (3 answered), one refused by the host
    for i in range(1, 81):
        for port in (22, 3389):
            t += timedelta(seconds=1)
            if i <= 5 and port == 22:
                out.append(Flow(t, BIG, f"10.9.2.{i}", port, "tcp", established=i <= 3, bytes_out=500, bytes_in=900))
            elif i == 6 and port == 22:
                out.append(Flow(t, BIG, f"10.9.2.{i}", port, "tcp", action="reject", established=False))
            else:
                out.append(Flow(t, BIG, f"10.9.2.{i}", port, "tcp", action="deny", established=False, bytes_out=60))
    # SMALL touches 30 hosts: under the default limit of 50, above the page's floor of 10
    for i in range(1, 31):
        t += timedelta(seconds=1)
        out.append(Flow(t, SMALL, f"10.9.3.{i}", 443, "tcp", action="deny", established=False))
    # TINY touches 5 hosts: never listed
    for i in range(1, 6):
        out.append(Flow(t, TINY, f"10.9.3.{i}", 80, "tcp", action="deny", established=False))
    # an inside address sweeping 200 hosts is a scanner (scanners.py), not an outside aggressive scanner
    for i in range(1, 201):
        out.append(Flow(t, INSIDE, f"10.9.4.{i}", 445, "tcp", action="deny", established=False))
    # traffic the inside hosts answered, so they are Explorer hosts
    for i in range(1, 6):
        out.append(Flow(t, f"10.9.2.{i}", "10.9.0.5", 53, "udp", established=True, bytes_out=80, bytes_in=120))
    # one session to a public address that the firewall translated to 10.9.2.1
    out.append(Flow(t, BIG, NAT_PUBLIC, 443, "tcp", action="deny", established=False))
    return out


class AggressiveScanners(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ds = Dataset(flows=_flows())
        cls.res = correlate(cls.ds, Config())
        cls.store = cls.ds.flow_store()
        cls.outside = staticmethod(lambda ip: not ip.startswith("10."))
        cls.geo = Places({BIG: ("RU", "Russia"), SMALL: ("BR", "Brazil")})

    def test_summary_counts_and_order(self):
        data = aggressive.page_data(self.store, self.outside, self.geo, 50)
        self.assertEqual([s["ip"] for s in data["sources"]], [BIG, SMALL])   # TINY is under the floor, INSIDE inside
        s = data["sources"][0]
        self.assertEqual((s["cc"], s["country"], s["hosts"], s["ports"]), ("RU", "Russia", 81, 3))
        self.assertEqual((s["connections"], s["allowed"], s["answered"], s["blocked"]), (161, 5, 3, 156))
        self.assertEqual(s["top_ports"][:2], [22, 3389])
        self.assertEqual(s["first"], "2026-03-01T12:00:01Z")
        self.assertEqual((data["min_hosts"], data["floor"]), (50, 10))
        self.assertEqual(data["sources"][1]["hosts"], 30)

    def test_connections_in_time_order_with_actions(self):
        data = aggressive.page_data(self.store, self.outside, self.geo, 50)
        conns = data["connections"]
        self.assertEqual(len(conns), 161 + 30)
        self.assertFalse(data["cut"])
        times = [c[0] for c in conns]
        self.assertEqual(times, sorted(times))
        acts = {aggressive.ACTIONS[c[5]] for c in conns if data["sources"][c[1]]["ip"] == BIG}
        self.assertEqual(acts, {"allowed", "blocked", "refused"})
        first = conns[0]
        self.assertEqual((data["dst"][first[2]], first[3], first[4], first[6], first[7]), ("10.9.2.1", 22, "tcp", 500, 900))

    def test_floor_follows_a_lower_limit(self):
        data = aggressive.page_data(self.store, self.outside, self.geo, 3)
        self.assertEqual(data["floor"], 3)
        self.assertIn(TINY, [s["ip"] for s in data["sources"]])

    def test_nothing_above_the_floor_gives_an_empty_block(self):
        # the page still offers the view and says why it is empty, so it needs the limit and floor
        data = aggressive.page_data(self.store, lambda ip: ip == TINY, Places({}), 50)
        self.assertEqual((data["min_hosts"], data["floor"], data["sources"], data["connections"]), (50, 10, [], []))

    def test_action_names(self):
        self.assertEqual([aggressive.action_name(a) for a in ("allow", "deny", "reject", "drop", "", None)],
                         ["allowed", "blocked", "refused", "blocked", "allowed", "allowed"])

    def test_explorer_carries_the_view_and_nat(self):
        store = self.store
        old_c, old_p = store.countries, store.published_as
        store.countries = lambda keep=None: dict(self.geo.countries)
        store.published_as = lambda limit=4: {"10.9.2.1": [NAT_PUBLIC]}
        try:
            data = explore.build(self.res, self.ds)
        finally:
            store.countries, store.published_as = old_c, old_p
        agg = data["aggressive"]
        self.assertEqual([s["ip"] for s in agg["sources"]], [BIG, SMALL])
        self.assertIn("RU", agg["shapes"]["shapes"])                  # the heat map's outlines come along
        self.assertIn("SG", agg["shapes"]["points"])                  # small countries are dots
        k = agg["dst"].index(NAT_PUBLIC)
        self.assertEqual(agg["nat"], {k: "10.9.2.1"})

    def test_no_country_no_map(self):
        data = aggressive.page_data(self.store, self.outside, Places({}), 50)
        self.assertFalse(any(s["cc"] for s in data["sources"]))
        built = explore.build(self.res, self.ds)
        self.assertNotIn("shapes", built["aggressive"])

    def test_csv_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = aggressive.write_csv(self.store, self.outside, self.geo, tmp, 50)
            with open(paths[aggressive.SUMMARY_FILE], newline="", encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
            self.assertEqual([r["source_ip"] for r in rows], [BIG])   # SMALL is under 50
            self.assertEqual((rows[0]["country_code"], rows[0]["hosts_touched"], rows[0]["allowed"]), ("RU", "81", "5"))
            with open(paths[aggressive.CONNECTIONS_FILE], newline="", encoding="utf-8") as fh:
                conns = list(csv.DictReader(fh))
            self.assertEqual(len(conns), 161)
            self.assertEqual(list(conns[0]), aggressive.CONNECTION_COLUMNS)
            self.assertEqual((conns[0]["time_utc"], conns[0]["destination_ip"], conns[0]["action"], conns[0]["bytes_sent"]),
                             ("2026-03-01T12:00:01Z", "10.9.2.1", "allowed", "500"))
            paths = aggressive.write_csv(self.store, self.outside, self.geo, tmp, 500)   # nobody: headers only
            with open(paths[aggressive.SUMMARY_FILE], encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), ",".join(aggressive.SUMMARY_COLUMNS))

    def test_run_writes_both_files_and_the_page_has_the_view(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = report.write_all(self.res, self.ds, tmp, copies=False)
            self.assertIn(aggressive.SUMMARY_FILE, paths)
            self.assertIn(aggressive.CONNECTIONS_FILE, paths)
            with open(os.path.join(tmp, "explorer.html"), encoding="utf-8") as fh:
                page = fh.read()
        self.assertIn('id="btn-scanners"', page)
        self.assertIn('id="scanners-view"', page)
        self.assertIn("window.VFScanners", page)

    def test_heat_map_is_one_warm_range(self):
        js = explore._read("scanners.js")
        self.assertIn("const HEAT = {light: ['#fecc5c', '#fd8d3c', '#f03b20', '#bd0026']", js)   # yellow -> deep red
        self.assertNotIn("--accent')) || hexRgb", js)                                        # no longer the theme's cyan

    def test_view_is_offered_from_the_other_views(self):
        for name in ("attackpaths.js", "timeline3d.js", "investigate.js"):
            js = explore._read(name)
            self.assertIn('data-view="scanners"', js, name)
            self.assertIn("VFScanners", js, name)


if __name__ == "__main__":
    unittest.main()
