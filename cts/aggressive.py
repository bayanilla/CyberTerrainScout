"""Aggressive scanners: outside addresses that touched more than a set number of hosts.

The rule is the one many SOCs keep as a SIEM search: count the distinct destination addresses each
outside source reached in the firewall and sensor logs, whatever the outcome (allowed, blocked or
refused), and list every source above the limit, worst first. It is broader than scanner detection
in scanners.py (100+ address/port targets with mostly failed sessions): a source that touched 60
hosts and was let in every time is listed here too, which is the one an analyst most wants to see.

Two reports come out of it, for the Explorer's Scanners view and as CSV files in the run folder:

* the summary, one row per outside address: its country (as the firewall logged it, else from
  IPinfo Lite) and the network that owns it (IPinfo Lite, ipinfo.py), hosts touched,
  ports tried, connections allowed and blocked, bytes, and first and last seen;
* the connections, one row per session of those addresses: time, source, destination and port,
  action, bytes sent and received and the source's country, in time order.

The page carries every source above ``FLOOR`` hosts so the limit can be lowered there to ``FLOOR``
without running the analysis again; the CSV files use the run's limit (``DEFAULT_MIN_HOSTS``
unless changed with --aggressive-min-hosts).
"""
from __future__ import annotations

import csv
import os

DEFAULT_MIN_HOSTS = 50      # listed when an outside address touched more than this many hosts
FLOOR = 10                  # the lowest limit the page offers (sources above it are carried)
MAX_SOURCES = 2000          # sources carried in the page, worst first
MAX_CONNECTIONS = 200_000   # connections carried in the page, all sources together
PER_SOURCE = 25_000         # connections carried per source, earliest first
TOP_PORTS = 12              # ports named per source in the summary (the count covers them all)

SUMMARY_FILE = "aggressive_scanners.csv"
CONNECTIONS_FILE = "aggressive_scanner_connections.csv"
SUMMARY_COLUMNS = ["source_ip", "country_code", "country", "country_from", "asn", "network_owner",
                   "network_domain", "hosts_touched", "ports_tried", "top_ports",
                   "connections", "allowed", "allowed_answered", "blocked", "bytes_sent", "bytes_received",
                   "first_seen_utc", "last_seen_utc"]
CONNECTION_COLUMNS = ["time_utc", "source_ip", "country_code", "asn", "destination_ip", "destination_port", "protocol",
                      "action", "bytes_sent", "bytes_received", "log_source"]

# how a session ended, as the reports word it: allow -> allowed, deny (firewall/IPS) -> blocked,
# reject (the host itself refused, Zeek REJ) -> refused. Refused counts as blocked in the summary.
ACTIONS = ("allowed", "blocked", "refused")


def action_name(action: str | None) -> str:
    a = (action or "").lower()
    if a == "reject":
        return "refused"
    return "allowed" if a in ("allow", "") else "blocked"


def outside_of(internal_nets):
    """callable(ip) -> True for an address outside ``internal_nets`` (False for one that is not an address)."""
    from .correlate import _Net
    net = _Net(internal_nets)

    def outside(ip: str) -> bool:
        try:
            return not net.internal(ip)
        except ValueError:
            return False
    return outside


def sources(con, outside, floor: int) -> list[str]:
    """Outside sources that touched more than ``floor`` distinct hosts, busiest first."""
    rows = con.execute(f"""
        SELECT src_ip, count(DISTINCT dst_ip) AS h FROM flows
        WHERE src_ip <> dst_ip AND src_ip IS NOT NULL AND src_ip <> ''
        GROUP BY src_ip HAVING count(DISTINCT dst_ip) > {int(floor)}
        ORDER BY h DESC, src_ip""").fetchall()
    return [ip for ip, _ in rows if outside(ip)][:MAX_SOURCES]


def _register(con, ips: list[str]) -> None:
    con.execute("CREATE OR REPLACE TEMP TABLE agg_src (ip VARCHAR, k INTEGER)")
    if ips:
        con.executemany("INSERT INTO agg_src VALUES (?, ?)", [(ip, k) for k, ip in enumerate(ips)])


def _iso(ts) -> str:
    return ts.isoformat(timespec="seconds") + "Z" if ts is not None else ""


def summary_rows(con, ips: list[str], places) -> list[dict]:
    """One dict per source in ``ips`` (agg_src must hold them), worst first: most hosts touched,
    then most connections allowed."""
    out = []
    for (ip, hosts, ports, n, allowed, answered, blocked, b_out, b_in, first, last) in con.execute("""
            SELECT f.src_ip, count(DISTINCT f.dst_ip), count(DISTINCT f.dst_port), count(*),
                   count(*) FILTER (lower(coalesce(f.action, '')) IN ('allow', '')),
                   count(*) FILTER (lower(coalesce(f.action, '')) IN ('allow', '') AND f.established),
                   count(*) FILTER (lower(coalesce(f.action, '')) NOT IN ('allow', '')),
                   coalesce(sum(f.bytes_out), 0), coalesce(sum(f.bytes_in), 0), min(f.ts), max(f.ts)
            FROM flows f JOIN agg_src s ON s.ip = f.src_ip WHERE f.src_ip <> f.dst_ip
            GROUP BY f.src_ip""").fetchall():
        code, name = places.countries.get(ip, ("", ""))
        asn, owner, domain = places.owner(ip)
        out.append({"ip": ip, "cc": code if len(code) == 2 else "", "country": name or code,
                    "country_from": "" if not code else "ipinfo" if ip in places.looked_up else "log",
                    "asn": asn, "owner": owner, "domain": domain,
                    "hosts": int(hosts), "ports": int(ports), "top_ports": [], "connections": int(n),
                    "allowed": int(allowed), "answered": int(answered), "blocked": int(blocked),
                    "bytes_out": int(b_out), "bytes_in": int(b_in), "first": _iso(first), "last": _iso(last)})
    top: dict[str, list] = {}
    for ip, port, _n in con.execute("""
            SELECT f.src_ip, f.dst_port, count(*) AS n FROM flows f JOIN agg_src s ON s.ip = f.src_ip
            WHERE f.src_ip <> f.dst_ip AND f.dst_port IS NOT NULL
            GROUP BY ALL ORDER BY f.src_ip, n DESC, f.dst_port""").fetchall():
        lst = top.setdefault(ip, [])
        if len(lst) < TOP_PORTS:
            lst.append(int(port))
    for r in out:
        r["top_ports"] = top.get(r["ip"], [])
    out.sort(key=lambda r: (-r["hosts"], -r["allowed"], -r["connections"], r["ip"]))
    return out


def connection_rows(con, per_source: int | None = None, limit: int | None = None):
    """(ts, src, dst, dst_port, proto, action, bytes_out, bytes_in, log source) for the sources in
    agg_src, in time order. ``per_source`` keeps each source's earliest sessions only."""
    keep = f"QUALIFY row_number() OVER (PARTITION BY f.src_ip ORDER BY f.ts NULLS LAST, f.seq) <= {int(per_source)}" \
        if per_source else ""
    cut = f"LIMIT {int(limit)}" if limit else ""
    return con.execute(f"""
        SELECT * FROM (
            SELECT f.ts, f.src_ip, f.dst_ip, f.dst_port, f.proto, f.action, f.bytes_out, f.bytes_in, f.source, f.seq, s.k
            FROM flows f JOIN agg_src s ON s.ip = f.src_ip WHERE f.src_ip <> f.dst_ip {keep})
        ORDER BY ts NULLS LAST, seq {cut}""").fetchall()


def page_data(store, outside, places, min_hosts: int = DEFAULT_MIN_HOSTS) -> dict:
    """The ``aggressive`` block of the Explorer data. Times in the connection rows are seconds from
    ``t0``; addresses are indexes into ``sources`` (the scanner) and ``dst`` (the hosts touched);
    actions index into ACTIONS. When no outside address touched more than the floor, the lists are
    empty and the view says so, rather than the page hiding the view."""
    con = store.con
    floor = min(FLOOR, int(min_hosts))
    block = {"min_hosts": int(min_hosts), "floor": floor, "sources": [], "t0": None, "dst": [], "log_sources": [],
             "actions": list(ACTIONS), "connections": [], "connections_total": 0, "cut": False,
             "per_source": PER_SOURCE, "max_connections": MAX_CONNECTIONS}
    ips = sources(con, outside, floor)
    if not ips:
        return block
    _register(con, ips)
    rows = summary_rows(con, ips, places)
    order = {r["ip"]: k for k, r in enumerate(rows)}
    total = int(con.execute("SELECT count(*) FROM flows f JOIN agg_src s ON s.ip = f.src_ip "
                            "WHERE f.src_ip <> f.dst_ip").fetchone()[0])
    conns = connection_rows(con, PER_SOURCE, MAX_CONNECTIONS)
    con.execute("DROP TABLE IF EXISTS agg_src")
    t0 = next((r[0] for r in conns if r[0] is not None), None)
    dst_ix: dict[str, int] = {}
    srcs: dict[str, int] = {}
    out = []
    for ts, src, dst, port, proto, action, b_out, b_in, source, _seq, _k in conns:
        out.append([round((ts - t0).total_seconds(), 3) if ts is not None and t0 is not None else None,
                    order[src], dst_ix.setdefault(dst, len(dst_ix)), port, proto or "",
                    ACTIONS.index(action_name(action)), b_out, b_in, srcs.setdefault(source or "", len(srcs))])
    block.update(sources=rows, t0=_iso(t0), dst=list(dst_ix), log_sources=list(srcs), connections=out,
                 connections_total=total, cut=len(out) < total)
    return block


def write_csv(store, outside, places, outdir: str, min_hosts: int = DEFAULT_MIN_HOSTS) -> dict[str, str]:
    """Write the summary and every connection of the sources above ``min_hosts`` to the run folder.
    Both files are written, with a header only, when no source is above the limit."""
    from .report import csv_row
    con = store.con
    ips = sources(con, outside, min_hosts)
    _register(con, ips)
    rows = summary_rows(con, ips, places) if ips else []
    paths = {}
    p = os.path.join(outdir, SUMMARY_FILE)
    with open(p, "w", newline="", encoding="utf-8") as fh:
        cw = csv.writer(fh)
        cw.writerow(SUMMARY_COLUMNS)
        for r in rows:
            cw.writerow(csv_row([r["ip"], r["cc"], r["country"], r["country_from"], r["asn"], r["owner"],
                                 r["domain"], r["hosts"], r["ports"],
                                 " ".join(str(x) for x in r["top_ports"]), r["connections"], r["allowed"],
                                 r["answered"], r["blocked"], r["bytes_out"], r["bytes_in"], r["first"], r["last"]]))
    paths[SUMMARY_FILE] = p
    p = os.path.join(outdir, CONNECTIONS_FILE)
    with open(p, "w", newline="", encoding="utf-8") as fh:
        cw = csv.writer(fh)
        cw.writerow(CONNECTION_COLUMNS)
        if ips:
            for ts, src, dst, port, proto, action, b_out, b_in, source, _seq, _k in connection_rows(con):
                code = places.countries.get(src, ("", ""))[0]
                cw.writerow(csv_row([_iso(ts), src, code if len(code) == 2 else "", places.owners.get(src, ""), dst,
                                     "" if port is None else port, proto or "", action_name(action),
                                     "" if b_out is None else b_out, "" if b_in is None else b_in, source or ""]))
    paths[CONNECTIONS_FILE] = p
    con.execute("DROP TABLE IF EXISTS agg_src")
    return paths
