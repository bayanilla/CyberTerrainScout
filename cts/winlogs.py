"""Windows event log alerts as plain tables: what parsers/hayabusa.py read, written as Parquet files to
the run's ``normalized/`` folder so an analyst, or an agent with the DuckDB CLI, can query them directly.

Tables (normalized/WINDOWS_LOGS.md describes every column):

* ``win_detections``  every Hayabusa alert: time, computer, level, rule (title, author, ID), MITRE tags,
                      the addresses and ports the event names, and the event's details
* ``win_hosts``       each computer seen in the alerts, the address it has in CTS and how that was found
* ``win_addresses``   the computers' own addresses from Windows triage packages (triage.py)

A computer name is tied to an address, in this order: its triage package's address list (the
collecting script records Get-NetIPAddress next to the name), the vulnerability scanner's host name
for an address, then the local address of its own Sysmon network connections. All the work is DuckDB
SQL over the Parquet spool the parser wrote, so memory stays flat.

The rules behind the alerts are under the Detection Rule License 1.1: every alert keeps its rule's
author (``rule_author``) wherever it is shown.
"""
from __future__ import annotations

import json
import os

from .parsers.hayabusa import LEVEL_RANK, STREAM
from .store import _q

TABLES = ("win_detections", "win_hosts", "win_addresses")
GUIDE = "WINDOWS_LOGS.md"
TOP_RULES = 25


def _rows_view(con, ds) -> bool:
    """A ``wl`` view of the Windows alerts, from the run's Parquet spool or from a plain list (tests)."""
    events = ds.host_events
    path = getattr(events, "path", None)
    if path is not None:
        if not len(events) or not any(n.endswith(".parquet") for n in os.listdir(path)):
            return False
        con.execute(f"CREATE OR REPLACE TEMP VIEW wl AS SELECT ord, ts, uid, src_ip, dst_ip, source, "
                    f"fields::JSON AS fields FROM read_parquet('{_q(os.path.join(path, '*.parquet'))}') "
                    f"WHERE stream = '{STREAM}'")
    else:
        rows = [(i, e) for i, e in enumerate(events or []) if e.stream == STREAM]
        if not rows:
            return False
        from .store import _us
        con.execute("CREATE OR REPLACE TEMP TABLE wl (ord BIGINT, ts BIGINT, uid VARCHAR, src_ip VARCHAR, "
                    "dst_ip VARCHAR, source VARCHAR, fields JSON)")
        _insert(con, "wl", [(i, _us(e.ts), e.uid, e.src_ip, e.dst_ip, e.source, json.dumps(e.fields, default=str))
                            for i, e in rows])
    return bool(con.execute("SELECT count(*) FROM wl").fetchone()[0])


def _insert(con, table: str, rows: list) -> None:
    if rows:
        con.executemany(f"INSERT INTO {table} VALUES ({', '.join('?' * len(rows[0]))})", rows)


def present(ds) -> bool:
    """True when the run read any Windows alerts."""
    events = ds.host_events
    if getattr(events, "path", None) is not None:
        return bool(len(events))          # checked properly in build()
    return any(e.stream == STREAM for e in events or [])


_RANK_SQL = "CASE level " + " ".join(f"WHEN '{k}' THEN {v}" for k, v in LEVEL_RANK.items()) + " ELSE 0 END"


def build(ds, res: dict, addresses: list[dict] | None = None) -> dict | None:
    """Build the tables in the run's DuckDB store (temp tables) and return the results.json summary, or
    None when the run has no Windows alerts. ``addresses`` are triage.host_addresses rows."""
    store = ds.flow_store()
    con = store.con
    if not _rows_view(con, ds):
        return None
    con.execute("""
        CREATE OR REPLACE TEMP TABLE win_detections AS
        SELECT make_timestamp(ts) AS ts, fields->>'computer' AS computer, CAST(NULL AS VARCHAR) AS host_ip,
               fields->>'level' AS level, 0 AS level_rank,
               fields->>'rule_title' AS rule_title, fields->>'rule_author' AS rule_author,
               fields->>'rule_id' AS rule_id, fields->>'rule_file' AS rule_file,
               fields->>'rule_status' AS rule_status,
               fields->>'channel' AS channel, fields->>'provider' AS provider,
               TRY_CAST(fields->>'event_id' AS INTEGER) AS event_id, fields->>'record_id' AS record_id,
               CAST(fields->'mitre_tactics' AS VARCHAR[]) AS mitre_tactics,
               CAST(fields->'mitre_tags' AS VARCHAR[]) AS mitre_tags,
               CAST(fields->'other_tags' AS VARCHAR[]) AS other_tags,
               nullif(src_ip, '') AS src_ip, TRY_CAST(fields->>'src_port' AS INTEGER) AS src_port,
               nullif(dst_ip, '') AS dst_ip, TRY_CAST(fields->>'dst_port' AS INTEGER) AS dst_port,
               fields->'details' AS details, fields->'extra' AS extra,
               fields->>'evtx_file' AS evtx_file, source, uid, ord
        FROM wl""")
    con.execute(f"UPDATE win_detections SET level_rank = {_RANK_SQL}")
    con.execute("CREATE OR REPLACE TEMP TABLE win_addresses (computer VARCHAR, short VARCHAR, ip VARCHAR, "
                "interface VARCHAR, collected VARCHAR, package VARCHAR)")
    _insert(con, "win_addresses", [(a["computer"], a["short"], a["ip"], a.get("interface") or "",
                                    a.get("collected") or "", a.get("package") or "") for a in addresses or []])
    cts_hosts = {h["host"]: h.get("hostname") or "" for h in res.get("hosts", [])}
    names = {ip: (v.get("hostname") or "") for ip, v in (ds.scanned_hosts or {}).items()}
    for ip, name in cts_hosts.items():
        if name and not names.get(ip):
            names[ip] = name
    con.execute("CREATE OR REPLACE TEMP TABLE win_cts_names (host_ip VARCHAR, short VARCHAR)")
    _insert(con, "win_cts_names", [(ip, n.lower().split(".")[0]) for ip, n in names.items() if n])
    con.execute("CREATE OR REPLACE TEMP TABLE win_cts_hosts (host_ip VARCHAR)")
    _insert(con, "win_cts_hosts", [(ip,) for ip in cts_hosts])
    _hosts(con)
    con.execute("UPDATE win_detections SET host_ip = h.host_ip FROM win_hosts h "
                "WHERE win_detections.computer = h.computer AND h.host_ip IS NOT NULL")
    return _summary(con)


def _hosts(con) -> None:
    con.execute("""
        CREATE OR REPLACE TEMP TABLE win_hosts AS
        WITH names AS (
            SELECT computer, lower(split_part(computer, '.', 1)) AS short, count(*) AS alerts,
                   count(*) FILTER (WHERE level_rank >= 4) AS critical,
                   count(*) FILTER (WHERE level_rank = 3) AS high,
                   count(*) FILTER (WHERE level_rank = 2) AS medium,
                   count(*) FILTER (WHERE level_rank = 1) AS low,
                   count(*) FILTER (WHERE level_rank = 0) AS informational,
                   min(ts) AS first_seen, max(ts) AS last_seen
            FROM win_detections WHERE computer <> '' GROUP BY computer),
        -- triage package: prefer the address CTS knows as a host, else the lowest IPv4, else any
        by_package AS (
            SELECT n.computer,
                   arg_min(a.ip, (CASE WHEN a.ip IN (SELECT host_ip FROM win_cts_hosts) THEN 0
                                       WHEN contains(a.ip, '.') THEN 1 ELSE 2 END, a.ip)) AS ip,
                   count(DISTINCT a.ip) AS k, string_agg(DISTINCT a.ip, ' ' ORDER BY a.ip) AS all_ips
            FROM names n JOIN win_addresses a ON a.short = n.short GROUP BY n.computer),
        by_scan AS (
            SELECT n.computer, min(c.host_ip) AS ip, count(DISTINCT c.host_ip) AS k
            FROM names n JOIN win_cts_names c ON c.short = n.short GROUP BY n.computer),
        -- Sysmon network connections the computer started: the source address is its own
        by_sysmon AS (
            SELECT d.computer, mode(d.src_ip) AS ip, count(*) AS k FROM win_detections d
            WHERE d.channel = 'Sysmon' AND d.event_id = 3 AND d.src_ip IS NOT NULL
              AND lower(coalesce(d.details->>'Initiated', '')) = 'true'
              AND NOT (d.src_ip LIKE '127.%' OR d.src_ip = '::1' OR d.src_ip LIKE 'fe80:%' OR d.src_ip LIKE '169.254.%')
            GROUP BY d.computer)
        SELECT n.computer,
               CASE WHEN p.ip IS NOT NULL THEN p.ip WHEN s.k = 1 THEN s.ip ELSE y.ip END AS host_ip,
               CASE WHEN p.ip IS NOT NULL THEN 'triage package address list'
                         || CASE WHEN p.k > 1 THEN ' (' || p.k || ' addresses: ' || p.all_ips || ')' ELSE '' END
                    WHEN s.k = 1 THEN 'scanner host name'
                    WHEN y.ip IS NOT NULL THEN 'its Sysmon network connections (events: ' || y.k || ')'
                    WHEN s.k > 1 THEN 'not linked: ' || s.k || ' scanned hosts share this name'
                    ELSE 'not linked' END AS linked_by,
               false AS is_cts_host, n.first_seen, n.last_seen, n.alerts, n.critical, n.high, n.medium, n.low,
               n.informational
        FROM names n LEFT JOIN by_package p USING (computer) LEFT JOIN by_scan s USING (computer)
        LEFT JOIN by_sysmon y USING (computer)""")
    con.execute("UPDATE win_hosts SET is_cts_host = true WHERE host_ip IN (SELECT host_ip FROM win_cts_hosts)")


def _summary(con) -> dict:
    def one(sql):
        return con.execute(sql).fetchone()[0]

    counts = {t: one(f"SELECT count(*) FROM {t}") for t in TABLES}
    levels = {lv: n for lv, n in con.execute(
        "SELECT level, count(*) FROM win_detections GROUP BY level ORDER BY max(level_rank) DESC").fetchall()}
    hosts = [{"computer": c, "host_ip": ip, "linked_by": by, "alerts": a, "critical": cr, "high": hi, "medium": me}
             for c, ip, by, a, cr, hi, me in con.execute(
                 "SELECT computer, host_ip, linked_by, alerts, critical, high, medium FROM win_hosts "
                 "ORDER BY critical DESC, high DESC, medium DESC, computer").fetchall()]
    rules = [{"rule_title": t, "rule_author": au or "", "level": lv, "alerts": n, "computers": c,
              "first": a, "last": b}
             for t, au, lv, n, c, a, b in con.execute(f"""
                 SELECT rule_title, any_value(rule_author), arg_max(level, level_rank), count(*),
                        string_agg(DISTINCT computer, ' ' ORDER BY computer),
                        strftime(min(ts), '%Y-%m-%d %H:%M:%S'), strftime(max(ts), '%Y-%m-%d %H:%M:%S')
                 FROM win_detections WHERE level_rank >= 2
                 GROUP BY rule_title ORDER BY max(level_rank) DESC, count(*) DESC LIMIT {TOP_RULES}""").fetchall()]
    window = con.execute("SELECT strftime(min(ts), '%Y-%m-%d %H:%M:%S'), strftime(max(ts), '%Y-%m-%d %H:%M:%S') FROM win_detections").fetchone()
    return {
        "tables": {t: counts[t] for t in TABLES},
        "files": [f"normalized/{t}.parquet" for t in TABLES] + ["normalized/win_detections.csv", f"normalized/{GUIDE}"],
        "alerts": counts["win_detections"],
        "levels": levels,
        "window": [window[0], window[1]],
        "hosts": hosts[:200],
        "hosts_linked": one("SELECT count(*) FROM win_hosts WHERE host_ip IS NOT NULL"),
        "alerts_with_addresses": one("SELECT count(*) FROM win_detections WHERE src_ip IS NOT NULL OR dst_ip IS NOT NULL"),
        "top_rules": rules,
    }


def write(ds, outdir: str) -> dict[str, str]:
    """Write the tables built by ``build`` as Parquet (and win_detections as CSV too), plus the guide."""
    con = ds.flow_store().con
    try:
        con.execute("SELECT 1 FROM win_hosts LIMIT 0")
    except Exception:
        return {}
    base = os.path.join(outdir, "normalized")
    os.makedirs(base, mode=0o700, exist_ok=True)
    paths = {}
    order = {"win_detections": "ts, ord", "win_hosts": "computer", "win_addresses": "computer, ip"}
    for t in TABLES:
        cols = ", ".join(c for c in _columns(con, t) if c not in ("ord", "uid", "short"))
        p = os.path.join(base, t + ".parquet")
        con.execute(f"COPY (SELECT {cols} FROM {t} ORDER BY {order[t]}) TO '{_q(p)}' (FORMAT parquet, COMPRESSION zstd)")
        paths[f"normalized/{t}.parquet"] = p
    p = os.path.join(base, "win_detections.csv")
    cols = ", ".join(c for c in _columns(con, "win_detections") if c not in ("ord", "uid"))
    con.execute(f"COPY (SELECT {cols} FROM win_detections ORDER BY ts, ord) TO '{_q(p)}' (FORMAT csv, HEADER)")
    paths["normalized/win_detections.csv"] = p
    p = os.path.join(base, GUIDE)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(guide())
    paths[f"normalized/{GUIDE}"] = p
    return paths


def _columns(con, table: str) -> list[str]:
    return [r[0] for r in con.execute(f"DESCRIBE {table}").fetchall()]


def guide() -> str:
    with open(os.path.join(os.path.dirname(__file__), "windows_logs_guide.md"), encoding="utf-8") as fh:
        return fh.read()


def markdown_section(summary: dict) -> str:
    """The technical report's section on the Windows event logs."""
    lv = summary.get("levels", {})
    order = ("emergency", "critical", "high", "medium", "low", "informational")
    by_level = ", ".join(f"{lv[k]:,} {k}" for k in order if lv.get(k))
    hosts = summary.get("hosts", [])
    window = summary.get("window") or [None, None]
    L = ["## Windows event logs (Hayabusa)", "",
         f"{summary.get('alerts', 0):,} alert(s) from {len(hosts)} computer(s)"
         + (f" ({by_level})" if by_level else "") + (f", {window[0]} to {window[1]} UTC" if window[0] else "")
         + f". {summary.get('hosts_linked', 0)} computer(s) tied to an address in CTS.", ""]
    if hosts:
        L += ["| Computer | Address in CTS | Linked by | Critical | High | Medium | All alerts |",
              "|---|---|---|---|---|---|---|"]
        for h in hosts[:25]:
            L.append(f"| {_cell(h['computer'])} | {_cell(h['host_ip'] or '-')} | {_cell(h['linked_by'])} | "
                     f"{h['critical']} | {h['high']} | {h['medium']} | {h['alerts']} |")
        L.append("")
    if summary.get("top_rules"):
        L += ["**Medium and higher alerts by rule** (rule author as the Detection Rule License asks):", "",
              "| Level | Rule | Author | Alerts | Computers | First | Last |", "|---|---|---|---|---|---|---|"]
        for r in summary["top_rules"]:
            L.append(f"| {r['level']} | {_cell(r['rule_title'])} | {_cell(r['rule_author'] or '-')} | {r['alerts']} | "
                     f"{_cell(r['computers'])} | {r['first']} | {r['last']} |")
        L.append("")
    L += ["Alerts come from [Hayabusa](https://github.com/Yamato-Security/hayabusa) and its rules "
          "([Detection Rule License 1.1](https://github.com/Yamato-Security/hayabusa-rules/blob/main/LICENSE.md)). "
          "The full tables are in `normalized/` (`win_detections`, `win_hosts`, `win_addresses`, as Parquet); "
          "`normalized/WINDOWS_LOGS.md` describes every column and shows DuckDB queries.", ""]
    return "\n".join(L)


def _cell(value) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")
