"""The indicator list that ships with Scout: checked on every run, alongside the analyst's own lists,
unless it is turned off; matches from it alone never fetch the reports' pages."""
import csv
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from cts import cli
from cts.correlate import Config
from cts.ioc_archive import BUILT_IN, BUILT_IN_NAME, read_archives
from cts.pipeline import run


def _built_in_address() -> str:
    """An address on the built-in list that has a source link (so a preview could be fetched for it)."""
    with open(BUILT_IN, newline="", encoding="utf-8") as fh:
        return next(r["indicator"] for r in csv.DictReader(fh) if r["indicatorType"] == "ip" and r["articleUrls"])


LISTED = _built_in_address()


class BuiltInIndicators(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.src = os.path.join(self.tmp, "in")
        os.makedirs(self.src)
        with open(os.path.join(self.src, "flows.csv"), "w") as fh:
            fh.write(f"src_ip,dst_ip,dst_port,proto\n10.0.0.5,{LISTED},443,tcp\n10.0.0.5,203.0.113.66,443,tcp\n")

    def analyze(self, cfg: Config, extra=(), **kw) -> dict:
        files = [os.path.join(self.src, "flows.csv"), *extra]
        res, _ = run(files, os.path.join(self.tmp, "out"), cfg, **kw)
        return res

    def test_the_list_ships_inside_the_package(self):
        archive, stats = read_archives([], built_in=True)
        self.assertGreater(len(archive), 100)
        self.assertEqual(stats[0].file, BUILT_IN_NAME)
        self.assertTrue(all(item["lists"] == [BUILT_IN_NAME] for item in archive.values()))

    def test_every_run_is_checked_without_a_list_of_its_own(self):
        with mock.patch("cts.article_preview.fetch_preview") as fetch:
            res = self.analyze(Config())
        self.assertEqual([m["value"] for m in res["ioc_matches"]], [LISTED])
        self.assertEqual(res["ioc_matches"][0]["lists"], [BUILT_IN_NAME])
        self.assertEqual(res["ioc_archive"]["built_in"]["indicators"], res["ioc_archive"]["indicators"])
        fetch.assert_not_called()                 # the built-in list alone never takes a run online

    def test_an_added_list_is_checked_too_and_its_matches_get_previews(self):
        own = os.path.join(self.tmp, "my_iocs.csv")
        with open(own, "w") as fh:
            fh.write("indicatorType,indicator,articleUrls\n"
                     "ip,203.0.113.66,https://example.org/report\n"
                     f"ip,{LISTED},https://example.org/report\n")
        with mock.patch("cts.article_preview.fetch_preview", return_value={"title": "t", "overview": "o"}) as fetch:
            res = self.analyze(Config(ioc_lists=[own]), [own])
        got = {m["value"]: m for m in res["ioc_matches"]}
        self.assertEqual(got["203.0.113.66"]["lists"], ["my_iocs.csv"])
        self.assertEqual(got[LISTED]["lists"], ["my_iocs.csv", BUILT_IN_NAME])
        self.assertEqual(res["ioc_archive"]["files"], ["my_iocs.csv", BUILT_IN_NAME])
        fetched = {call.args[0] for call in fetch.call_args_list}
        self.assertIn("https://example.org/report", fetched)
        # an indicator the analyst listed gets previews for all its links, the built-in list's included
        self.assertEqual(fetched, set(got[LISTED]["articles"]))

    def test_it_can_be_turned_off(self):
        res = self.analyze(Config(built_in_indicators=False))
        self.assertNotIn("ioc_matches", res)
        self.assertNotIn("ioc_archive", res)

    def test_command_line_and_environment_switch(self):
        def matches(*flags, env=None) -> int:
            out = os.path.join(self.tmp, "cli")
            with mock.patch.dict(os.environ, env or {}), mock.patch("sys.stdout"), mock.patch("sys.stderr"):
                self.assertEqual(cli.main(["analyze", self.src, "-o", out, "--no-article-preview", *flags]), 0)
            with open(os.path.join(out, "results.json"), encoding="utf-8") as fh:
                return len(json.load(fh).get("ioc_matches", []))
        self.assertEqual(matches(), 1)
        self.assertEqual(matches("--no-built-in-indicators"), 0)
        self.assertEqual(matches(env={"CTS_BUILT_IN_INDICATORS": "off"}), 0)

    def test_the_report_names_the_list(self):
        self.analyze(Config())
        with open(os.path.join(self.tmp, "out", "technical_report.md"), encoding="utf-8") as fh:
            report = fh.read()
        self.assertIn(f"| {LISTED} | ip |", report)
        self.assertIn(BUILT_IN_NAME, report)
        with open(os.path.join(self.tmp, "out", "results.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["ioc_archive"]["built_in"]["updated"][:4], "2026")


if __name__ == "__main__":
    unittest.main()
