"""The case page's Start here list: which hosts it ranks, and how it reads with a scan and without one."""
import json
import os
import shutil
import tempfile
import unittest
from types import SimpleNamespace

from cts.web import cases_page

SCORED = {"host": "10.0.0.1", "hostname": "web01", "priority": "P1", "max_score": 9.1, "indicators": 2,
          "internet_exposed": True, "findings": 3}
QUIET = {"host": "10.0.0.2", "hostname": "", "priority": "P2", "max_score": 6.0, "indicators": 1,
         "internet_exposed": False, "findings": 1}


def alert(host, unblocked, blocked=0, role=("target",), scanned=False):
    return {"host": host, "alerts": unblocked + blocked, "unblocked": unblocked, "blocked": blocked,
            "role": list(role), "scanned": scanned, "signatures": ["x"], "note": ""}


class StartHereTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def card(self, res: dict) -> str:
        run = "20261231-000000-test"
        os.makedirs(os.path.join(self.tmp, run))
        with open(os.path.join(self.tmp, run, "results.json"), "w") as fh:
            json.dump(res, fh)
        app = SimpleNamespace(run_out=lambda r: os.path.join(self.tmp, r), csrf="t")
        return cases_page._leads_card(SimpleNamespace(app=app), {"id": "C-1", "analyses": [run], "pins": []})

    def test_with_a_scan_hosts_outside_it_rank_after_p1_and_say_why(self):
        res = {"summary": {"vulnerability_data_available": True}, "hosts": [QUIET, SCORED],
               "telemetry_leads": [alert("10.0.0.9", 4, role=("source",), scanned=True), alert("10.0.0.8", 0, 3)],
               "network_leads": [{"host": "10.0.0.7", "peer": "203.0.113.5", "sessions": 2, "scanned": False}]}
        top = cases_page._ranked(res)
        self.assertEqual([h["host"] for h in top], ["10.0.0.1", "10.0.0.9", "10.0.0.7", "10.0.0.2"],
                         "P1 first, then unknown status by activity, then P2; blocked-only alerts are no lead")
        page = self.card(res)
        self.assertIn("Nothing found in scan", page)
        self.assertIn("Not scanned", page)
        self.assertIn("4 unblocked alerts, as the source", page)
        self.assertIn("connected out to 203.0.113.5 after 203.0.113.5 reached it", page)
        self.assertNotIn("No vulnerability scan was provided", page)

    def test_without_a_scan_hosts_rank_by_what_they_did_and_carry_no_scan_tag(self):
        res = {"summary": {"vulnerability_data_available": False},
               "hosts": [{"host": h, "findings": 0, "indicators": 0, "priority": None} for h in ("10.0.0.5", "10.0.0.6")],
               "telemetry_leads": [alert("10.0.0.5", 2), alert("10.0.0.6", 15, 14)],
               "network_leads": [{"host": "10.0.0.6", "peer": "203.0.113.5", "sessions": 6, "scanned": False}]}
        self.assertEqual([(h["host"], h["indicators"]) for h in cases_page._ranked(res)], [("10.0.0.6", 16), ("10.0.0.5", 2)])
        page = self.card(res)
        self.assertIn("Start here: top leads", page)
        self.assertIn("No vulnerability scan was provided, so vulnerability status is unknown", page)
        self.assertNotIn("Not scanned", page)
        self.assertNotIn("No host stands out", page)

    def test_without_a_scan_or_leads_the_card_still_says_why(self):
        page = self.card({"summary": {"vulnerability_data_available": False}, "hosts": [],
                          "telemetry_leads": [alert("10.0.0.5", 0, 2)], "network_leads": []})
        self.assertIn("No vulnerability scan was provided", page)
        self.assertIn("No host stands out", page)


if __name__ == "__main__":
    unittest.main()
