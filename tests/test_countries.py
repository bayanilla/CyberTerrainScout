"""The country a Palo Alto firewall logs beside an address (Source / Destination Country): read from
CSV exports and syslog lines, turned into a two-letter code and a name, and carried to the Explorer
for outside addresses only."""
import os
import tempfile
import unittest
from unittest import mock

from cts import countries, explore
from cts.correlate import Config, correlate
from cts.normalize import load
from cts.parsers import paloalto
from cts.schema import Flow, GeoTag, ParseStats, ThreatEvent


def _syslog(kind: str, values: dict) -> str:
    """A PAN-OS syslog line: field 0 is FUTURE_USE, Type is field 3 (offsets are from Type)."""
    cells = [""] * 60
    cells[1], cells[2], cells[3] = "2026/10/12 00:00:04", "016401000001", kind
    for off, v in values.items():
        cells[3 + off] = v
    return "<14>Oct 12 00:00:04 fw01 1," + ",".join(cells[1:]) + "\n"


class Codes(unittest.TestCase):
    def test_codes_names_and_private_ranges(self):
        self.assertEqual(countries.code("US"), "US")
        self.assertEqual(countries.code("us"), "US")
        self.assertEqual(countries.code("United States"), "US")
        self.assertEqual(countries.code("Korea, Republic of"), "KR")
        self.assertEqual(countries.code("Russian Federation"), "RU")
        self.assertEqual(countries.code("Côte d’Ivoire"), "CI")
        self.assertEqual(countries.code("St Lucia"), "LC")
        self.assertIsNone(countries.code("10.0.0.0-10.255.255.255"))
        self.assertIsNone(countries.code("192.168.0.0-192.168.255.255"))
        self.assertIsNone(countries.code(""))
        self.assertIsNone(countries.code("ZZ"))

    def test_label_keeps_an_unknown_name_as_written(self):
        self.assertEqual(countries.label("Germany"), ("DE", "Germany"))
        self.assertEqual(countries.label("Atlantis"), ("Atlantis", "Atlantis"))
        self.assertIsNone(countries.label("172.16.0.0-172.31.255.255"))


class Parser(unittest.TestCase):
    def parse(self, text, name="pa.log"):
        d = tempfile.mkdtemp()
        path = os.path.join(d, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return list(paloalto.parse(path, ParseStats(file=name, fmt="paloalto")))

    def test_syslog_traffic_and_threat_fields(self):
        traffic = _syslog("TRAFFIC", {4: "198.51.100.7", 5: "10.10.1.10", 11: "ssl", 21: "1", 22: "443",
                                      26: "tcp", 27: "allow", 29: "5", 30: "9", 38: "NL",
                                      39: "10.0.0.0-10.255.255.255"})
        threat = _syslog("THREAT", {4: "203.0.113.9", 5: "10.10.1.10", 22: "443", 26: "tcp", 27: "alert",
                                    29: "Probe(1)", 31: "high", 35: "CN", 36: "10.0.0.0-10.255.255.255"})
        got = self.parse(traffic + traffic + threat)
        self.assertEqual(sum(isinstance(r, Flow) for r in got), 2)
        self.assertEqual(sum(isinstance(r, ThreatEvent) for r in got), 1)
        geo = [(g.ip, g.country) for g in got if isinstance(g, GeoTag)]
        self.assertEqual(geo, [("198.51.100.7", "NL"), ("10.10.1.10", "10.0.0.0-10.255.255.255"),
                               ("203.0.113.9", "CN")])          # once per address and value

    def test_export_without_country_columns_gives_none(self):
        head = ("Receive Time,Type,Source address,Destination address,Source Port,Destination Port,"
                "IP Protocol,Action,Bytes Sent,Bytes Received\n")
        got = self.parse(head + "2026/10/12 00:00:04,TRAFFIC,10.1.1.1,198.51.100.7,1,443,tcp,allow,5,9\n", "pa.csv")
        self.assertFalse([r for r in got if isinstance(r, GeoTag)])


class Explorer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from cts.samples import generate
        tmp = tempfile.mkdtemp()
        cls.ds = load(generate(os.path.join(tmp, "in")))
        cls.res = correlate(cls.ds, Config())
        cls.data = explore.build(cls.res, cls.ds)

    def test_outside_addresses_get_the_firewalls_country(self):
        geo, names = self.data["geo"], self.data["country_names"]
        self.assertEqual(geo["203.0.113.45"], "DE")            # the sample attacker (made-up country)
        self.assertEqual(names["DE"], "Germany")
        self.assertEqual(names["KR"], "South Korea")
        self.assertFalse([ip for ip in geo if ip.startswith("10.")])   # inside addresses never
        self.assertEqual(set(names), set(geo.values()))

    def test_well_known_addresses_keep_their_true_country(self):
        # only documentation addresses get a made-up country; Google's DNS is never placed in France
        geo = self.data["geo"]
        self.assertEqual(geo.get("8.8.8.8"), "US")
        self.assertFalse([ip for ip in geo if ip.startswith(("142.250.", "13.107.", "140.82.")) and geo[ip] != "US"])
        self.assertFalse([ip for ip in geo if ip.startswith(("93.184.", "198.18."))])   # sample doesn't know: none

    def test_no_country_columns_no_table(self):
        res = dict(self.res)
        store = self.ds.flow_store()
        old = store.countries
        store.countries = lambda keep=None: {}
        try:
            with mock.patch.dict(os.environ, {"CTS_IPINFO_DB": "off"}):     # no IPinfo Lite either
                self.assertNotIn("geo", explore.build(res, self.ds))
        finally:
            store.countries = old

    def test_page_reads_the_table(self):
        js = explore._read("explorer.js")
        self.assertIn("D.geo", js)
        self.assertIn("D.country_names", js)


if __name__ == "__main__":
    unittest.main()
