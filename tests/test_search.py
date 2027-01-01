"""Search over a run's saved logs (cts/search.py), every column of Palo Alto and Zeek conn logs
(cts/rawcopy.py) and the Search page (cts/web/search_page.py)."""
import gzip
import json
import os
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

import duckdb

from cts import rawcopy
from cts.correlate import Config
from cts.search import SearchError, Searcher, compile_search, shown_sql, tokenize

FLOWS = [  # ts, src, sport, dst, dport, proto, action, bytes_out, bytes_in, app
    ("2026-10-19 10:15:00", "10.50.1.10", 50001, "167.88.172.97", 443, "tcp", "allow", 610000000, 1200, "ssl"),
    ("2026-10-19 10:24:00", "10.50.1.10", 50002, "167.88.172.97", 443, "tcp", "allow", 480000000, 1100, "ssl"),
    ("2026-10-19 10:33:00", "10.50.1.10", 50003, "167.88.172.97", 443, "tcp", "allow", 330000000, 900, "ssl"),
    ("2026-10-19 11:00:00", "10.50.40.10", 50004, "10.50.0.45", 8080, "tcp", "allow", 2000, 9000, "http"),
    ("2026-10-19 11:05:00", "10.50.40.10", 50005, "10.50.0.46", 8080, "tcp", "deny", 60, 0, "http"),
    ("2026-10-19 12:00:00", "10.50.0.31", 50006, "198.18.20.57", 22, "tcp", "allow", 81731, 5000, "ssh"),
    ("2026-10-20 09:00:00", "192.0.2.7", 50007, "10.50.1.10", 443, "tcp", "deny", 40, 0, ""),
]


def make_run(root: str):
    """A run folder with the normalized files the search reads."""
    norm = os.path.join(root, "normalized")
    os.makedirs(norm)
    con = duckdb.connect()
    values = ", ".join(
        f"(TIMESTAMP '{t}', '{s}', {sp}, '{d}', {dp}, '{pr}', '{a}', {a == 'allow'}, {bo}, {bi}, '{app}', '', '', 'conn.log')"
        for t, s, sp, d, dp, pr, a, bo, bi, app in FLOWS)
    con.execute(f"""COPY (SELECT * FROM (VALUES {values}) AS v(ts, src_ip, src_port, dst_ip, dst_port, proto, action,
        established, bytes_out, bytes_in, app, src_zone, dst_zone, source)) TO '{norm}/flows.parquet' (FORMAT parquet)""")
    con.close()
    with open(os.path.join(norm, "threats.csv"), "w", encoding="utf-8") as fh:
        fh.write("ts,src_ip,dst_ip,dst_port,name,severity,action,source\n"
                 "2026-10-19T07:33:10+00:00,144.172.64.128,10.50.1.10,443,ET WEB_SERVER JSP Webshell Access,high,allowed,eve.json\n"
                 "2026-10-20T10:00:03+00:00,144.172.64.99,10.50.1.10,443,ET WEB_SERVER JSP Webshell Access,high,blocked,eve.json\n"
                 "2026-10-21T00:00:00+00:00,192.0.2.1,10.50.1.10,80,=1+2 evil,low,x,eve.json\n")
    with open(os.path.join(norm, "findings.csv"), "w", encoding="utf-8") as fh:
        fh.write("host_ip,hostname,os,port,proto,service,plugin_id,plugin_name,severity,cvss,cvss_version,cves,"
                 "exploit_available,exploit_frameworks,source\n"
                 "10.50.1.10,portal01,Linux,443,tcp,www,1,Apache RCE,4,9.8,3,CVE-2021-41773,True,,scan.nessus\n"
                 "10.50.0.45,crm01,Linux,8080,tcp,www,2,Old TLS,2,5.0,3,,False,,scan.nessus\n")
    with open(os.path.join(norm, "zeek_events.jsonl"), "w", encoding="utf-8") as fh:
        for i, (ua, uri) in enumerate([("norma/0.4", "/api/export"), ("Mozilla/5.0", "/"), ("norma/0.4", "/login")]):
            fh.write(json.dumps({"ts": f"2026-10-19T0{i + 3}:12:01+00:00", "stream": "http", "uid": f"C{i}",
                                 "src_ip": "104.194.150.21", "dst_ip": "10.50.1.10", "source": "http.log",
                                 "fields": {"user_agent": ua, "uri": uri, "status_code": 200}}) + "\n")
        fh.write(json.dumps({"ts": "2026-10-19T05:00:00+00:00", "stream": "dns", "uid": "D1", "src_ip": "10.50.1.10",
                             "dst_ip": "10.50.0.53", "source": "dns.log", "fields": {"query": "webhook.site"}}) + "\n")


class SearchLanguageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp()
        make_run(cls.root)
        cls.s = Searcher(lambda rel: os.path.join(cls.root, rel) if os.path.exists(os.path.join(cls.root, rel)) else None)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, True)

    def run_q(self, q, **kw):
        return self.s.run(q, **kw)

    def rows(self, q, **kw):
        return self.run_q(q, **kw)["rows"]

    def test_indexes_found_and_missing_explained(self):
        self.assertEqual(sorted(self.s.available), ["alerts", "findings", "flows", "zeek"])
        self.assertIn("paloalto", self.s.missing)
        self.assertIn("zeek_conn", self.s.missing)

    def test_biggest_upload_with_stats_sort_head(self):
        r = self.run_q("index=flows src_ip=10.* dst_ip!=10.* | stats sum(bytes_out) as bytes_out count by src_ip dst_ip "
                       "| sort -bytes_out | head 2")
        self.assertEqual(r["columns"], ["src_ip", "dst_ip", "bytes_out", "count"])
        self.assertEqual(r["rows"][0], ["10.50.1.10", "167.88.172.97", 1420000000, 3])
        self.assertEqual(len(r["rows"]), 2)
        self.assertTrue(r["transforming"])
        self.assertEqual(r["matched"], 4)          # flows from 10.* to outside, before stats
        self.assertTrue(r["events"])               # a sample of the matching rows comes along

    def test_filters(self):
        count = lambda q: self.run_q(q)["matched"]
        self.assertEqual(count("index=flows action=DENY"), 2)                 # text ignores case
        self.assertEqual(count("index=flows NOT action=deny"), 5)
        self.assertEqual(count("index=flows dst_port>1000"), 2)
        self.assertEqual(count("index=flows dst_port>=443 dst_port<=443"), 4)
        self.assertEqual(count("index=flows src_ip=10.50.0.0/16"), 6)         # an IPv4 range
        self.assertEqual(count("index=flows (app=ssh OR app=http) action=allow"), 2)
        self.assertEqual(count("index=flows app=*"), 6)                       # has a value
        self.assertEqual(count("index=flows 167.88"), 3)                      # a bare word: any text field
        self.assertEqual(count('index=flows app="ss*"'), 4)
        self.assertEqual(count("index=flows established=false"), 2)

    def test_no_index_searches_flows_and_says_so(self):
        r = self.run_q("dst_port=22")
        self.assertEqual((r["index"], r["matched"]), ("flows", 1))
        self.assertIn("No index given", r["note"])

    def test_commands(self):
        self.assertEqual(self.rows("index=flows | top limit=1 dst_port"), [[443, 4, 57.14]])
        self.assertEqual(self.rows("index=flows | rare limit=1 app")[0][0], "")
        self.assertEqual(self.rows("index=flows | stats dc(dst_ip) as peers by src_ip | where peers > 1 | table src_ip"),
                         [["10.50.40.10"]])
        self.assertEqual(self.rows("index=flows | stats count by _time span=1d"),
                         [["2026-10-19 00:00:00", 6], ["2026-10-20 00:00:00", 1]])
        self.assertEqual(self.rows("index=flows src_ip=10.50.1.10 | rename src_ip as source | dedup source | fields source"),
                         [["10.50.1.10"]])
        r = self.run_q("index=flows | fields - _time src_port")
        self.assertNotIn("_time", r["columns"])
        self.assertEqual(self.rows("index=flows | stats values(app) as apps"), [[", http, ssh, ssl"]])
        self.assertEqual(self.rows("index=flows dst_ip=167.88.172.97 | stats earliest(src_port) latest(src_port)"),
                         [[50001, 50003]])
        self.assertEqual(self.rows('index=flows | where like(app, "ss%") AND bytes_out > 100000 | stats count'), [[3]])
        self.assertEqual(self.rows('index=flows | where cidrmatch("10.50.40.0/24", src_ip) | stats count'), [[2]])
        self.assertEqual(self.rows("index=flows | sort 1 bytes_in | table bytes_in"), [[0]])
        self.assertEqual(self.rows("index=flows | search app=ssh | table dst_ip"), [["198.18.20.57"]])

    def test_other_indexes(self):
        self.assertEqual(self.rows("index=alerts action=allowed | table _time signature"),
                         [["2026-10-19 07:33:10", "ET WEB_SERVER JSP Webshell Access"]])
        self.assertEqual(self.rows("index=findings severity>=3 | table hostname cvss"), [["portal01", 9.8]])
        # a Zeek stream's own fields are fields too
        self.assertEqual(self.rows("index=zeek stream=http user_agent=norma* | stats count by user_agent"),
                         [["norma/0.4", 2]])
        self.assertEqual(self.rows("index=zeek | table uri | head 1"), [["/api/export"]])

    def test_time_range(self):
        r = self.run_q("index=flows", time_range=("2026-10-19 10:20:00", "2026-10-19 11:01:00"))
        self.assertEqual(r["matched"], 3)

    def test_values_are_parameters_not_sql(self):
        self.assertEqual(self.run_q("index=flows app=\"x' OR '1'='1\"")["matched"], 0)
        c = compile_search("index=flows app=\"a'b\"", self.s.available, self.s.columns)
        self.assertNotIn("a'b", c.sql)
        self.assertIn("a'b", c.params)
        self.assertIn("'a''b'", shown_sql(c.sql, c.params))
        with self.assertRaises(SearchError):
            self.run_q('index=flows | table "src_ip; DROP"')

    def test_sql_tab_names_files_by_run_path(self):
        sql = self.run_q("index=flows | head 1")["sql"]
        self.assertIn("normalized/flows.parquet", sql)
        self.assertNotIn(self.root, sql)

    def test_errors_are_explained(self):
        cases = {
            "index=flows nosuch=1": "no field “nosuch”",
            "index=nope": "no index “nope”",
            "index=flows | timechart count": "isn't supported yet",
            "index=flows | frobnicate": "not a command",
            "index=flows | stats bogus(x)": "doesn't know “bogus”",
            'index=flows app="open': "quote is not closed",
            "index=flows |": "empty “|”",
            "index=flows | stats count by src_ip span=1h": "span= goes with by _time",
            "index=flows earliest=-24h": "time picker",
            "index=flows index=alerts": "one index",
            "": "Type a search",
        }
        for q, words in cases.items():
            with self.subTest(q=q), self.assertRaises(SearchError) as cm:
                self.run_q(q)
            self.assertIn(words, str(cm.exception))

    def test_tokens(self):
        self.assertEqual([t.text for t in tokenize('a!=b | c="x y"')], ["a", "!=", "b", "|", "c", "=", '"x y"'])

    def test_csv_export_neutralises_formulas(self):
        text = self.s.export_csv("index=alerts action=x | table signature")
        self.assertEqual(text, "signature\r\n'=1+2 evil\r\n")


class RawCopyTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        os.makedirs(os.path.join(self.dir, "out", "normalized"))

    def test_paloalto_export_keeps_every_column(self):
        path = os.path.join(self.dir, "pa.csv.gz")
        with gzip.open(path, "wt", encoding="utf-8") as fh:
            fh.write("Receive Time,Type,Source address,Destination address,Rule,Source User,Category,Session End Reason,Bytes\n"
                     "2026/10/26 23:04:01,THREAT,10.20.10.27,91.215.85.143,allow-web-out,corp\\ana,malware,threat,\n"
                     "2026/10/26 23:05:00,TRAFFIC,10.20.10.27,8.8.8.8,deny-dns,corp\\ana,any,policy-deny,90\n")
        self.assertEqual(rawcopy.keep(path, "pa.csv.gz", "paloalto", self.dir, 0), "paloalto")
        out = rawcopy.write(self.dir, os.path.join(self.dir, "out"))
        p = out["normalized/paloalto.parquet"]
        con = duckdb.connect()
        cols = [r[0] for r in con.execute(f"DESCRIBE SELECT * FROM '{p}'").fetchall()]
        self.assertEqual(cols, ["_time", "receive_time", "type", "src_ip", "dst_ip", "rule", "source_user", "category",
                                "session_end_reason", "bytes", "source"])
        self.assertEqual(con.execute(f"SELECT rule, CAST(_time AS VARCHAR) FROM '{p}' ORDER BY _time").fetchall(),
                         [("allow-web-out", "2026-10-26 23:04:01"), ("deny-dns", "2026-10-26 23:05:00")])

    def test_zeek_conn_keeps_uid_duration_and_state(self):
        path = os.path.join(self.dir, "conn.log")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("#separator \\x09\n#path\tconn\n"
                     "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tduration\tconn_state\n"
                     "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tinterval\tstring\n"
                     "1792368028.164796\tCa1\t10.0.0.5\t5000\t10.0.0.9\t445\ttcp\t0.25\tS0\n"
                     "1792368029.000000\tCa2\t10.0.0.5\t5001\t10.0.0.9\t80\ttcp\t-\tSF\n#close\t2026\n")
        self.assertEqual(rawcopy.keep(path, "conn.log", "zeek", self.dir, 3), "zeek_conn")
        p = rawcopy.write(self.dir, os.path.join(self.dir, "out"))["normalized/zeek_conn.parquet"]
        rows = duckdb.connect().execute(
            f"SELECT CAST(_time AS VARCHAR), uid, src_ip, dst_port, duration, conn_state FROM '{p}' ORDER BY uid").fetchall()
        self.assertEqual(rows, [("2026-10-19 00:00:28.164796", "Ca1", "10.0.0.5", 445, 0.25, "S0"),
                                ("2026-10-19 00:00:29", "Ca2", "10.0.0.5", 80, None, "SF")])

    def test_other_files_are_left_alone(self):
        path = os.path.join(self.dir, "dns.log")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("#path\tdns\n#fields\tts\tquery\n1.0\texample.com\n")
        self.assertIsNone(rawcopy.keep(path, "dns.log", "zeek", self.dir, 1))
        self.assertIsNone(rawcopy.keep(path, "dns.log", "suricata", self.dir, 1))
        self.assertEqual(rawcopy.write(self.dir, os.path.join(self.dir, "out")), {})


class SearchPageTests(unittest.TestCase):
    def setUp(self):
        from cts.web import make_handler
        self.data = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.data, True)
        out = os.path.join(self.data, "run_a", "out")
        os.makedirs(out)
        make_run(out)
        with open(os.path.join(out, "explorer.html"), "w", encoding="utf-8") as fh:
            fh.write("<!doctype html><html><head><title>x</title></head><body>explorer</body></html>")
        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.data, Config()))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.base = f"http://127.0.0.1:{srv.server_port}/runs/run_a/"

    def get(self, path):
        try:
            with urllib.request.urlopen(self.base + path) as resp:
                return resp.status, resp.headers.get("Content-Type", ""), resp.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers.get("Content-Type", ""), exc.read().decode()

    def test_page_and_nav(self):
        code, _, page = self.get("search?q=" + urllib.parse.quote("index=flows <script>"))
        self.assertEqual(code, 200)
        self.assertIn('aria-current="page">Search</a>', page)
        self.assertIn("index=flows &lt;script&gt;", page)       # the query is escaped into the box
        # the Explorer's view buttons, in its order, each opening the Explorer at that view, and the Results link
        views = [page.index(f'explorer.html#{v}"') for v in ("2d", "3d", "timeline", "investigate", "scanners")]
        self.assertEqual(views, sorted(views))
        self.assertIn('<a href="/runs/run_a/">Results</a>', page)
        self.assertNotIn('class="theme-bar"', page)              # no theme bar, like the Explorer
        self.assertIn('id="gear-btn"', page)                      # the gear menu holds Help and the theme
        self.assertIn('id="theme-choice"', page)
        self.assertNotIn('explorer.html#paths', page)             # no scored findings in this run
        _, _, results = self.get("")
        self.assertIn('href="/runs/run_a/search"', results)

    def test_json_csv_and_errors(self):
        code, ctype, body = self.get("search.json?q=" + urllib.parse.quote("index=flows | stats count by action"))
        self.assertEqual((code, ctype), (200, "application/json"))
        self.assertEqual(json.loads(body)["rows"], [["allow", 5], ["deny", 2]])
        code, ctype, body = self.get("search.csv?q=" + urllib.parse.quote("index=flows | stats count by action"))
        self.assertEqual(code, 200)
        self.assertTrue(body.startswith("action,count"))
        code, _, body = self.get("search.json?q=" + urllib.parse.quote("index=flows | eval x=1"))
        self.assertEqual(code, 400)
        self.assertIn("isn't supported yet", json.loads(body)["error"])
        code, _, body = self.get("search-fields.json")
        info = json.loads(body)
        self.assertEqual(info["indexes"]["flows"]["first"], "2026-10-19 10:15:00")
        self.assertIn("paloalto", info["missing"])

    def test_explorer_learns_where_search_is(self):
        _, _, page = self.get("explorer.html")
        self.assertIn('<meta name="cts-search" content="/runs/run_a/search">', page)

    def test_unknown_run(self):
        try:
            urllib.request.urlopen(self.base.replace("run_a", "nope") + "search.json?q=x")
            code = 200
        except urllib.error.HTTPError as exc:
            code = exc.code
        self.assertEqual(code, 404)


if __name__ == "__main__":
    unittest.main()
