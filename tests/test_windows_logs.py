"""Windows event logs through Hayabusa: reading its timeline (JSONL, JSON, CSV), Windows triage packages
(Collect-WindowsTriage.ps1) and their address lists, .evtx files skipped with a note, and the normalized/
tables with their links to CTS's hosts. Every record here is made up for the test, in the shape Hayabusa
4.5.2 writes as JSONL with its super-verbose profile and UTC ISO 8601 times."""
import csv
import json
import os
import shutil
import tempfile
import unittest

import duckdb

from cts import evtx, pipeline, triage, winlogs
from cts.correlate import Config
from cts.parsers import detect, hayabusa
from cts.results_schema import problems
from cts.schema import ParseStats


def alert(ts, title, level, computer, channel, eid, details, author="Test Author", tags=(), record=1):
    return {"Timestamp": ts, "RuleTitle": title, "Level": level, "Computer": computer, "Channel": channel,
            "EventID": eid, "RuleAuthor": author, "RuleModifiedDate": "2026-01-01", "Status": "stable",
            "RecordID": record, "Details": details, "ExtraFieldInfo": {"LogonProcessName": "NtLmSsp"},
            "MitreTactics": ["LatMov"] if tags else [], "MitreTags": list(tags), "OtherTags": [],
            "Provider": "Microsoft-Windows-Security-Auditing", "RuleCreationDate": "2026-01-01",
            "RuleFile": "rule.yml", "RuleID": f"id-{title}", "EvtxFile": "C:\\evidence\\Security.evtx"}


ALERTS = [
    alert("2026-12-09T10:00:00.000000Z", "Logon (Network)", "info", "WS01.corp.local", "Sec", 4624,
          {"Type": 3, "TgtUser": "admin", "SrcComp": "ATTACKER", "SrcIP": "10.0.0.66", "LID": "0x1"}, record=10),
    alert("2026-12-09T10:00:05.000000Z", "PsExec Service Installation", "high", "WS01.corp.local", "Sys", 7045,
          {"Svc": "PSEXESVC", "Path": "%SystemRoot%\\PSEXESVC.exe"}, author="Thomas Patzke",
          tags=("attack.t1569.002",), record=11),
    alert("2026-12-09T10:01:00.000000Z", "Net Conn", "info", "DB02", "Sysmon", 3,
          {"Initiated": True, "Proto": "tcp", "SrcIP": "10.0.0.7", "SrcPort": 50000, "TgtIP": "10.0.0.5",
           "TgtPort": 445, "Proc": "C:\\x.exe"}, record=12),
    alert("2026-12-09T10:02:00.000000Z", "Mimikatz Use", "crit", "DB02", "Sec", 4688,
          {"Cmdline": "mimikatz.exe sekurlsa::logonpasswords"}, author="Florian Roth", record=13),
    alert("2026-12-09T10:03:00.000000Z", "Suspicious Thing", "med", "LAPTOP9", "PwSh", 4104,
          {"ScriptBlock": "IEX (New-Object Net.WebClient)"}, record=14),
]
JSONL = "".join("{ " + json.dumps(a)[1:] + "\n" for a in ALERTS)       # Hayabusa writes "{ " at the start
CONN = """\
#separator \\x09
#path\tconn
#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state
#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring
1796810400.0\tC1\t10.0.0.66\t51010\t10.0.0.21\t445\ttcp\tsmb\t5\t500\t900\tSF
1796810460.0\tC2\t10.0.0.7\t50000\t10.0.0.5\t445\ttcp\tsmb\t5\t500\t900\tSF
"""
MANIFEST = {"Version": "1.1", "ScriptSHA256": "AB" * 32, "Computer": "WS01", "Operator": "x",
            "StartedUTC": "2026-12-10T00:00:00Z", "FinishedUTC": "2026-12-10T00:05:00Z", "Profile": "Full",
            "Format": "JSONL", "Results": []}
ADDRESSES = [{"InterfaceIndex": 4, "InterfaceAlias": "Ethernet0", "IPAddress": "10.0.0.21", "PrefixLength": 24},
             {"InterfaceIndex": 4, "InterfaceAlias": "Ethernet0", "IPAddress": "fe80::5%4", "PrefixLength": 64},
             {"InterfaceIndex": 1, "InterfaceAlias": "Loopback", "IPAddress": "127.0.0.1", "PrefixLength": 8}]
EVTX_HEAD = b"ElfFile\x00" + b"\x00" * 120


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb" if isinstance(data, bytes) else "w", encoding=None if isinstance(data, bytes) else "utf-8") as fh:
        fh.write(data)
    return path


def package(root):
    write(os.path.join(root, "Manifest.json"), json.dumps(MANIFEST))
    write(os.path.join(root, "Snapshots", "Addresses.json"), json.dumps(ADDRESSES))
    write(os.path.join(root, "Snapshots", "DNS.json"), "[]")
    write(os.path.join(root, "EventLogs", "00001-Security.evtx"), EVTX_HEAD)
    write(os.path.join(root, "EventLogs", "00001-Security.jsonl"), '{"TimeCreatedUTC": "2026-12-09T10:00:00Z"}\n')
    write(os.path.join(root, "EventLogs", "00002-System.jsonl"), '{"TimeCreatedUTC": "2026-12-09T10:00:00Z"}\n')
    write(os.path.join(root, "Summary.html"), "<h1>Windows triage</h1>")
    return root


class Reader(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def events(self, name, text):
        path = write(os.path.join(self.dir, name), text)
        self.assertEqual(detect(path), "hayabusa")
        st = ParseStats(file=name, fmt="hayabusa")
        return list(hayabusa.parse(path, st)), st

    def test_jsonl(self):
        evs, st = self.events("timeline.jsonl", JSONL)
        self.assertEqual((len(evs), st.read), (5, 5))
        logon = evs[0]
        self.assertEqual((logon.stream, logon.src_ip, logon.dst_ip), ("windows", "10.0.0.66", None))
        self.assertEqual(logon.fields["computer"], "WS01.corp.local")
        self.assertEqual(logon.fields["event_id"], 4624)
        self.assertEqual(logon.fields["level"], "informational")
        self.assertEqual(evs[1].fields["level"], "high")
        self.assertEqual(evs[1].fields["rule_author"], "Thomas Patzke")
        self.assertEqual(evs[1].fields["mitre_tags"], ["attack.t1569.002"])
        conn = evs[2]
        self.assertEqual((conn.src_ip, conn.dst_ip, conn.fields["src_port"], conn.fields["dst_port"]),
                         ("10.0.0.7", "10.0.0.5", 50000, 445))
        self.assertEqual([e.fields["level"] for e in evs[3:]], ["critical", "medium"])
        self.assertEqual(evs[0].ts.isoformat(), "2026-12-09T10:00:00+00:00")

    def test_json_spread_over_lines(self):
        evs, _ = self.events("timeline.json", "\n".join(json.dumps(a, indent=4) for a in ALERTS[:3]))
        self.assertEqual([e.fields["rule_title"] for e in evs], ["Logon (Network)", "PsExec Service Installation", "Net Conn"])

    def test_csv(self):
        header = ["Timestamp", "RuleTitle", "Level", "Computer", "Channel", "EventID", "RuleAuthor", "RecordID",
                  "Details", "ExtraFieldInfo", "MitreTactics", "MitreTags", "RuleID"]
        rows = [["2026-12-09 10:00:00.000 +00:00", "Logon (Network)", "info", "WS01", "Sec", "4624", "Zach Mathis",
                 "10", "Type: 3 ¦ TgtUser: admin ¦ SrcIP: 10.0.0.66", "LogonProcessName: NtLmSsp", "LatMov",
                 "T1021", "abc"]]
        path = os.path.join(self.dir, "timeline.csv")
        with open(path, "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(header)
            w.writerows(rows)
        self.assertEqual(detect(path), "hayabusa")
        evs = list(hayabusa.parse(path, ParseStats(file="t", fmt="hayabusa")))
        self.assertEqual(evs[0].src_ip, "10.0.0.66")
        self.assertEqual(evs[0].fields["details"]["TgtUser"], "admin")
        self.assertEqual(evs[0].fields["mitre_tags"], ["T1021"])

    def test_bad_lines_are_dropped(self):
        evs, st = self.events("timeline.jsonl", JSONL + "{ not json\n" + json.dumps({**ALERTS[0], "Computer": ""}) + "\n")
        self.assertEqual(len(evs), 5)
        self.assertTrue(st.dropped)

    def test_other_json_is_not_hayabusa(self):
        path = write(os.path.join(self.dir, "x.jsonl"), json.dumps({"ts": 1, "uid": "C1", "id.orig_h": "10.0.0.1"}) + "\n")
        self.assertNotEqual(detect(path), "hayabusa")


class TriageAndEvtx(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_package_split(self):
        root = package(os.path.join(self.dir, "WS01-20261210"))
        other = write(os.path.join(self.dir, "conn.log"), CONN)
        files = pipeline.input_files([self.dir], os.path.join(self.dir, "out"))
        keep, pkgs, dropped = triage.split(files)
        self.assertEqual(sorted(keep), sorted([other, os.path.join(root, "EventLogs", "00001-Security.evtx")]))
        self.assertEqual(len(dropped), 6)
        self.assertEqual(pkgs[0].computer, "WS01")
        self.assertEqual([a["ip"] for a in pkgs[0].addresses], ["10.0.0.21"])        # no loopback or link-local
        self.assertEqual(pkgs[0].rendered_only, [os.path.join(root, "EventLogs", "00002-System.jsonl")])
        self.assertEqual(triage.host_addresses(pkgs)[0]["short"], "ws01")

    def test_single_address_object(self):
        root = package(os.path.join(self.dir, "p"))
        write(os.path.join(root, "Snapshots", "Addresses.json"), json.dumps(ADDRESSES[0]))
        pkg = triage.read_package(os.path.join(root, "Manifest.json"), set())
        self.assertEqual([a["ip"] for a in pkg.addresses], ["10.0.0.21"])

    def test_not_a_manifest(self):
        path = write(os.path.join(self.dir, "Manifest.json"), json.dumps({"name": "something else"}))
        self.assertFalse(triage.is_manifest(path))
        self.assertEqual(triage.split([path]), ([path], [], []))

    def test_evtx_recognised(self):
        self.assertTrue(evtx.is_evtx(write(os.path.join(self.dir, "renamed.log"), EVTX_HEAD)))
        self.assertFalse(evtx.is_evtx(write(os.path.join(self.dir, "a.evtx"), b"not an event log")))
        st = evtx.skipped([os.path.join(self.dir, "renamed.log")])[0]
        self.assertEqual(st.fmt, "evtx")
        self.assertIn("does not read .evtx", st.notes[0])
        self.assertNotIn("dfir-timeline", st.notes[0])

    def test_only_evtx_says_how(self):
        write(os.path.join(self.dir, "in", "Security.evtx"), EVTX_HEAD)
        with self.assertRaises(Exception) as ctx:
            pipeline.run([os.path.join(self.dir, "in", "Security.evtx")], os.path.join(self.dir, "out"), Config(),
                         article_previews=False)
        self.assertIn("does not read .evtx", str(ctx.exception))


class Tables(unittest.TestCase):
    """A run with flows, a Hayabusa timeline and a triage package; and a run of the timeline alone."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        inp = os.path.join(cls.dir, "in")
        write(os.path.join(inp, "timeline.jsonl"), JSONL)
        write(os.path.join(inp, "conn.log"), CONN)
        package(os.path.join(inp, "WS01-20261210"))
        cfg = Config(internal_nets=["10.0.0.0/8"])
        files = pipeline.input_files([inp], os.path.join(cls.dir, "out"))
        cls.res, cls.paths = pipeline.run(files, os.path.join(cls.dir, "out"), cfg, article_previews=False)
        only = write(os.path.join(cls.dir, "only", "timeline.jsonl"), JSONL)
        cls.only, cls.only_paths = pipeline.run([only], os.path.join(cls.dir, "only_out"), cfg, article_previews=False)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def q(self, sql, run="out"):
        base = os.path.join(self.dir, run, "normalized")
        con = duckdb.connect()
        for t in winlogs.TABLES:
            con.execute(f"CREATE VIEW {t} AS SELECT * FROM read_parquet('{os.path.join(base, t + '.parquet')}')")
        return con.execute(sql).fetchall()

    def test_results_and_files(self):
        self.assertEqual(problems(self.res), [])
        self.assertEqual(problems(self.only), [])
        summary = self.res["windows_logs"]
        self.assertEqual(summary["alerts"], 5)
        self.assertEqual(summary["levels"], {"critical": 1, "high": 1, "medium": 1, "informational": 2})
        self.assertEqual(summary["window"], ["2026-12-09 10:00:00", "2026-12-09 10:03:00"])
        self.assertEqual([r["rule_title"] for r in summary["top_rules"]],
                         ["Mimikatz Use", "PsExec Service Installation", "Suspicious Thing"])
        self.assertEqual(summary["top_rules"][0]["rule_author"], "Florian Roth")
        for t in winlogs.TABLES:
            self.assertIn(f"normalized/{t}.parquet", self.paths)
        self.assertIn("normalized/WINDOWS_LOGS.md", self.paths)
        with open(self.paths["normalized/win_detections.csv"], encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        self.assertEqual(len(rows), 5)
        self.assertNotIn("ord", rows[0])
        self.assertIn("rule_author", rows[0])
        with open(self.paths["technical_report.md"], encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("## Windows event logs (Hayabusa)", text)
        self.assertIn("Thomas Patzke", text)
        self.assertNotIn("linux_logs", self.res)

    def test_inputs(self):
        inputs = {i["file"]: i for i in self.res["inputs"]}
        self.assertEqual(inputs["timeline.jsonl"]["format"], "hayabusa")
        self.assertEqual(inputs["00001-Security.evtx"]["format"], "evtx")
        self.assertIn("does not read .evtx", inputs["00001-Security.evtx"]["notes"][0])
        for name in ("DNS.json", "Addresses.json", "Manifest.json", "Summary.html", "00002-System.jsonl"):
            self.assertNotIn(name, inputs)

    def test_hosts_linked(self):
        self.assertEqual(self.q("SELECT computer, host_ip, linked_by, alerts, critical, high FROM win_hosts ORDER BY computer"), [
            ("DB02", "10.0.0.7", "its Sysmon network connections (events: 1)", 2, 1, 0),
            ("LAPTOP9", None, "not linked", 1, 0, 0),
            ("WS01.corp.local", "10.0.0.21", "triage package address list", 2, 0, 1),
        ])
        self.assertEqual(self.q("SELECT computer, ip, interface FROM win_addresses"), [("WS01", "10.0.0.21", "Ethernet0")])
        self.assertEqual(self.q("SELECT DISTINCT host_ip FROM win_detections WHERE computer = 'WS01.corp.local'"),
                         [("10.0.0.21",)])
        self.assertTrue(self.q("SELECT bool_and(is_cts_host) FROM win_hosts WHERE host_ip IS NOT NULL")[0][0])

    def test_detail_columns(self):
        self.assertEqual(self.q("SELECT details->>'TgtUser', src_ip, level_rank, mitre_tags FROM win_detections "
                                "WHERE event_id = 4624"), [("admin", "10.0.0.66", 0, [])])
        self.assertEqual(self.q("SELECT max(level_rank) FROM win_detections")[0][0], 4)

    def test_timeline_alone(self):
        self.assertEqual(self.only["windows_logs"]["alerts"], 5)
        self.assertEqual(self.only["windows_logs"]["hosts_linked"], 1)     # DB02, by its Sysmon connections

    def test_explorer_timeline_rows(self):
        # the flat Timeline gets every alert, on the row of the host its computer was tied to, with the rule's
        # author kept (DRL 1.1); a run of the timeline alone still gets a Timeline
        from cts import explore
        for run, flows in (("out", 2), ("only_out", 0)):
            with open(os.path.join(self.dir, run, "explorer.html"), encoding="utf-8") as fh:
                T = explore.read_data(fh.read())["timeline"]
            self.assertEqual(len(T["flows"]), flows, run)
            self.assertEqual(T["windows_total"], 5)
            by_rule = {w[4]: w for w in T["windows"]}
            self.assertEqual(sorted(by_rule), ["Logon (Network)", "Mimikatz Use", "Net Conn", "PsExec Service Installation",
                                               "Suspicious Thing"])
            self.assertEqual(by_rule["Mimikatz Use"][5], "Florian Roth")
            self.assertEqual(by_rule["Mimikatz Use"][3], 4)
            self.assertIn("mimikatz.exe", by_rule["Mimikatz Use"][8])
            self.assertIsNone(by_rule["Suspicious Thing"][1])          # LAPTOP9 has no address: a row of its own
            if run == "out":                                               # WS01, by its triage package
                self.assertIsNotNone(by_rule["PsExec Service Installation"][1])
            self.assertEqual([w[0] for w in T["windows"]], sorted(w[0] for w in T["windows"]))

    def test_guide(self):
        text = winlogs.guide()
        for t in winlogs.TABLES:
            self.assertIn(f"## {t}", text)
        cols = {c for (c,) in self.q("SELECT column_name FROM (DESCRIBE win_detections)")}
        for c in cols:
            self.assertIn(f"| {c}", text.replace("src_ip, src_port", "src_ip | src_port").replace(
                "dst_ip, dst_port", "dst_ip | dst_port").replace("rule_id, rule_file, rule_status",
                "rule_id | rule_file | rule_status").replace("event_id, record_id", "event_id | record_id").replace(
                "mitre_tactics, mitre_tags", "mitre_tactics | mitre_tags"), c)


if __name__ == "__main__":
    unittest.main()
