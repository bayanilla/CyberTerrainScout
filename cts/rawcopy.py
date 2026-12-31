"""Every column of the logs whose readers keep only the main fields, for the Search page.

The readers turn a Palo Alto export or a Zeek conn log into flows with the common fields (addresses,
ports, action, bytes). For search, an analyst also wants the rest: a Palo Alto row's rule, user,
URL category and session end reason; a Zeek connection's uid, duration, conn_state and history.
``keep`` writes each such file, every column as it was logged, to a Parquet part in the run's
working directory while the file is parsed; ``write`` joins the parts into ``normalized/paloalto.parquet``
and ``normalized/zeek_conn.parquet`` with the run's other full copies (so ``--no-normalized-copies``
skips them too).

Column names: a Palo Alto header in lower case with ``_`` for anything that isn't a letter or digit
(``Threat/Content Type`` is ``threat_content_type``); Zeek's own names. The session's addresses and
ports take the names flows use (``src_ip``, ``dst_ip``, ``src_port``, ``dst_port``) and the time is
``_time`` (UTC), so a search reads the same on every index. Palo Alto values stay text; Zeek
values keep Zeek's types. A file that can't be read this way is skipped: its flows are still read.
"""
from __future__ import annotations

import glob
import json
import os
import re

from . import db
from .parsers._util import open_text

KINDS = ("paloalto", "zeek_conn")
PARTS_DIR = "raw_columns"
SHORT = {"source_address": "src_ip", "destination_address": "dst_ip", "source_port": "src_port",
         "destination_port": "dst_port", "id_orig_h": "src_ip", "id_resp_h": "dst_ip", "id_orig_p": "src_port",
         "id_resp_p": "dst_port"}
PA_TIMES = ("receive_time", "generate_time", "generated_time", "start_time", "time_logged")
ZEEK_TYPES = {"time": "DOUBLE", "interval": "DOUBLE", "double": "DOUBLE", "count": "BIGINT", "int": "BIGINT",
              "port": "BIGINT", "bool": "BOOLEAN"}


def _q(s: str) -> str:
    return s.replace("'", "''")


def _ident(s: str) -> str:
    return '"' + s.replace('"', '""') + '"'


def column_names(header: list[str]) -> list[str]:
    """Search-friendly, unique names for a header's columns."""
    out: list[str] = []
    for i, h in enumerate(header):
        name = re.sub(r"[^a-z0-9]+", "_", (h or "").strip().strip('"').lower()).strip("_") or f"column_{i + 1}"
        name = SHORT.get(name, name)
        if name[0].isdigit():
            name = "f_" + name
        base, n = name, 2
        while name in out or name in ("_time", "source"):
            name, n = f"{base}_{n}", n + 1
        out.append(name)
    return out


def _first_line(path: str) -> str:
    with open_text(path, newline="") as fh:
        return fh.readline()


def _is_conn(path: str) -> tuple[str, list[str], list[str]] | None:
    """("tsv", fields, types) or ("json", [], []) for a Zeek conn log; None for anything else."""
    with open_text(path) as fh:
        head = [fh.readline() for _ in range(12)]
    meta = {ln.split(None, 1)[0]: ln.rstrip("\r\n").split("\t")[1:] for ln in head if ln.startswith("#") and "\t" in ln}
    if meta.get("#path") == ["conn"] and meta.get("#fields"):
        return "tsv", meta["#fields"], meta.get("#types", [])
    first = next((ln for ln in head if ln.strip() and not ln.startswith("#")), "")
    if first.lstrip().startswith("{"):
        try:
            rec = json.loads(first)
        except ValueError:
            return None
        if isinstance(rec, dict) and (rec.get("_path") == "conn" or ("conn_state" in rec and "id.orig_h" in rec)):
            return "json", [], []
    return None


def keep(path: str, name: str, fmt: str, workdir: str, fid: int) -> str | None:
    """Write every column of one input file to a Parquet part; returns the kind kept, or None."""
    if fmt not in ("paloalto", "zeek"):
        return None
    from .parsers import native
    try:
        with native._Plain(path, workdir, fid) as plain:
            if fmt == "paloalto":
                return _paloalto(plain, name, workdir, fid)
            conn = _is_conn(plain)
            return _zeek_conn(plain, name, workdir, fid, conn) if conn else None
    except Exception:              # an odd file: its flows are still read, it just isn't in the full copy
        return None


def _out(workdir: str, kind: str, fid: int) -> str:
    d = os.path.join(workdir, PARTS_DIR)
    os.makedirs(d, exist_ok=True)
    return os.path.join(d, f"{kind}_{fid}.parquet")


def _paloalto(path: str, name: str, workdir: str, fid: int) -> str | None:
    from .parsers.paloalto import is_header
    first = _first_line(path)
    if not is_header(first.lower()):
        return None                 # syslog lines (no header): only the main fields are kept
    import csv
    header = next(csv.reader([first]))
    names = column_names(header)
    cols = "{" + ", ".join(f"'{_q(n)}': 'VARCHAR'" for n in names) + "}"
    times = [n for n in PA_TIMES if n in names]
    ts = "coalesce(" + ", ".join(
        [f"try_strptime(nullif(trim({_ident(t)}), ''), ['%Y/%m/%d %H:%M:%S', '%Y-%m-%d %H:%M:%S', '%Y-%m-%dT%H:%M:%S'])"
         for t in times] + ["CAST(NULL AS TIMESTAMP)"]) + ")"
    out = _out(workdir, "paloalto", fid)
    con = db.connect()
    try:
        con.execute("SET threads = 2")
        con.execute(f"""COPY (SELECT {ts} AS _time, * , '{_q(name)}' AS source
            FROM read_csv('{_q(path)}', delim=',', quote='"', escape='"', header=false, skip=1, auto_detect=false,
                          columns={cols}, null_padding=true, ignore_errors=true, encoding='utf-8')
            WHERE NOT ({' AND '.join(f'coalesce({_ident(n)}, {chr(39)}{chr(39)}) = {chr(39)}{chr(39)}' for n in names)}))
            TO '{_q(out)}' (FORMAT parquet, COMPRESSION zstd)""")
    finally:
        con.close()
    return "paloalto"


def _zeek_conn(path: str, name: str, workdir: str, fid: int, conn) -> str | None:
    kind, fields, types = conn
    out = _out(workdir, "zeek_conn", fid)
    con = db.connect()
    try:
        con.execute("SET threads = 2")
        if kind == "tsv":
            names = column_names([f.replace(".", "_") if f.startswith("id.") else f for f in fields])
            raw = "{" + ", ".join(f"'{_q(n)}': 'VARCHAR'" for n in names) + "}"
            sel = []
            for n, f, t in zip(names, fields, types + [""] * len(fields)):
                v = f"CASE WHEN {_ident(n)} = '-' THEN NULL WHEN {_ident(n)} = '(empty)' THEN '' ELSE {_ident(n)} END"
                typ = ZEEK_TYPES.get(t.split("[")[0])
                if f == "ts":
                    sel.insert(0, f"make_timestamp(CAST(try_cast({v} AS DOUBLE) * 1000000 AS BIGINT)) AS _time")
                    continue
                sel.append(f"try_cast({v} AS {typ}) AS {_ident(n)}" if typ else f"{v} AS {_ident(n)}")
            src = (f"read_csv('{_q(path)}', delim='\\t', quote='', escape='', header=false, comment='#', "
                   f"auto_detect=false, columns={raw}, null_padding=true, ignore_errors=true, encoding='utf-8')")
        else:
            cols = [r[0] for r in con.execute(
                f"DESCRIBE SELECT * FROM read_json_auto('{_q(path)}', format='newline_delimited', ignore_errors=true)").fetchall()]
            names = column_names([c.replace(".", "_") if c.startswith("id.") else c for c in cols])
            sel = []
            for c, n in zip(cols, names):
                if c == "ts":
                    sel.insert(0, "coalesce(make_timestamp(CAST(try_cast(ts AS DOUBLE) * 1000000 AS BIGINT)), "
                                  "try_cast(replace(left(CAST(ts AS VARCHAR), 19), 'T', ' ') AS TIMESTAMP)) AS _time")
                elif c != "_path":
                    sel.append(f"{_ident(c)} AS {_ident(n)}")
            src = f"read_json_auto('{_q(path)}', format='newline_delimited', ignore_errors=true)"
        con.execute(f"COPY (SELECT {', '.join(sel)}, '{_q(name)}' AS source FROM {src}) "
                    f"TO '{_q(out)}' (FORMAT parquet, COMPRESSION zstd)")
    finally:
        con.close()
    return "zeek_conn"


def write(workdir: str, outdir: str) -> dict[str, str]:
    """Join the parts into normalized/<kind>.parquet; returns {relative path: path} of what was written."""
    paths = {}
    for kind in KINDS:
        parts = sorted(glob.glob(os.path.join(workdir, PARTS_DIR, f"{kind}_*.parquet")),
                       key=lambda p: int(re.findall(r"_(\d+)\.parquet$", p)[0]))
        if not parts:
            continue
        out = os.path.join(outdir, "normalized", f"{kind}.parquet")
        files = "[" + ", ".join(f"'{_q(p)}'" for p in parts) + "]"
        con = db.connect()
        try:
            con.execute(f"COPY (SELECT * FROM read_parquet({files}, union_by_name=true)) "
                        f"TO '{_q(out)}' (FORMAT parquet, COMPRESSION zstd)")
        finally:
            con.close()
        paths[f"normalized/{kind}.parquet"] = out
    return paths
