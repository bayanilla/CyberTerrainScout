"""Search a run's saved logs with a small pipe language, inspired by Splunk's search language.

A search names one of the run's data sets (``index=flows``), filters it, and pipes the rows through
commands::

    index=flows src_ip=10.* dst_ip!=10.* | stats sum(bytes_out) as bytes_out count by src_ip dst_ip
        | sort -bytes_out | head 5

The search is translated to one DuckDB query over the files the run already wrote in ``normalized/``
(see ``sources``), so nothing is indexed or copied. Values typed by the person are always passed as
query parameters; field names are checked against the data set's columns and quoted.

Supported: filters (``field=value`` with ``*`` wildcards, ``!=``, ``< > <= >=``, ``AND OR NOT``,
parentheses, IPv4 ranges such as ``10.50.0.0/16``, bare words that match any text field) and the
commands ``search where stats table fields sort head top rare rename dedup``. Anything else is
refused with a message that says what is supported (``SearchError``).
"""
from __future__ import annotations

import datetime as dt
import decimal
import ipaddress
import json
import os
import re
import threading
from dataclasses import dataclass, field

from . import db
from .errors import UserError

MAX_ROWS = 1000                 # rows a search shows; the CSV export goes up to MAX_EXPORT
MAX_EXPORT = 100_000
EVENT_SAMPLE = 50               # matching rows shown beside a statistics table
TIMEOUT_S = 60


class SearchError(UserError):
    """A search that can't run as typed. The message is written for the person who typed it."""


# -- the data sets ---------------------------------------------------------------------------
@dataclass
class Source:
    name: str
    label: str                      # what it holds, for the page
    sql: str                        # a SELECT giving its rows, with a _time column when it has times
    json_col: str | None = None     # a JSON column whose keys are fields too (Zeek's per-stream fields)
    path: str = ""                  # the file, and how the run names it (shown in the SQL tab instead)
    rel: str = ""


def _q(path: str) -> str:
    return path.replace("'", "''")


def _iso_time(col: str) -> str:
    """A text column holding an ISO time written by Scout (UTC, ``+00:00``) as a TIMESTAMP."""
    return f"try_cast(replace(left({col}, 19), 'T', ' ') AS TIMESTAMP)"


SOURCE_FILES = {
    "flows": ("normalized/flows.parquet", "normalized/flows.csv"),
    "alerts": ("normalized/threats.csv",),
    "findings": ("normalized/findings.csv",),
    "zeek": ("normalized/zeek_events.jsonl",),
    "ot": ("normalized/ot_events.jsonl",),
    "paloalto": ("normalized/paloalto.parquet",),
    "zeek_conn": ("normalized/zeek_conn.parquet",),
}
LABELS = {
    "flows": "Network connections from every traffic log (Zeek, firewalls, flow logs)",
    "alerts": "IPS/IDS alerts",
    "findings": "Vulnerability scan findings",
    "zeek": "Zeek records other than connections (dns, http, ssl, notice, ...); their own fields are searchable",
    "ot": "Industrial protocol records",
    "paloalto": "Palo Alto logs with every column of the export",
    "zeek_conn": "Zeek connection logs with every field (uid, duration, conn_state, history, ...)",
}
# Host log tables written by linuxlogs.py and winlogs.py, searchable under their own names.
TABLE_INDEXES = ("linux_syslog", "linux_auth", "linux_audit_records", "linux_audit_events", "linux_hosts",
                 "win_detections", "win_hosts", "win_addresses")
WHY_MISSING = {
    "flows": "this run was saved without full copies of the flows",
    "zeek": "this run had no Zeek records other than connections, or was saved without full copies",
    "paloalto": "this run had no Palo Alto CSV export, or was saved without full copies",
    "zeek_conn": "this run had no Zeek connection log, or was saved without full copies",
}


def _source(name: str, path: str) -> Source:
    p = _q(path)
    if name == "flows" and path.endswith(".parquet"):
        sql = f"SELECT ts AS _time, * EXCLUDE (ts) FROM read_parquet('{p}')"
    elif name == "flows":
        sql = (f"SELECT {_iso_time('ts')} AS _time, src_ip, try_cast(src_port AS INTEGER) AS src_port, dst_ip, "
               f"try_cast(dst_port AS INTEGER) AS dst_port, proto, action, try_cast(established AS BOOLEAN) AS established, "
               f"try_cast(bytes_out AS BIGINT) AS bytes_out, try_cast(bytes_in AS BIGINT) AS bytes_in, app, src_zone, "
               f"dst_zone, source FROM read_csv('{p}', header=true, all_varchar=true)")
    elif name == "alerts":
        sql = (f"SELECT {_iso_time('ts')} AS _time, src_ip, dst_ip, try_cast(dst_port AS INTEGER) AS dst_port, "
               f"name AS signature, severity, action, source FROM read_csv('{p}', header=true, all_varchar=true)")
    elif name == "findings":
        sql = (f"SELECT host_ip, hostname, os, try_cast(port AS INTEGER) AS port, proto, service, plugin_id, plugin_name, "
               f"try_cast(severity AS INTEGER) AS severity, try_cast(cvss AS DOUBLE) AS cvss, cvss_version, cves, "
               f"exploit_available, exploit_frameworks, source FROM read_csv('{p}', header=true, all_varchar=true)")
    elif name in ("zeek", "ot"):
        extra = ", protocol, operation, direction" if name == "ot" else ""
        cols = ("{'ts': 'VARCHAR', 'stream': 'VARCHAR', 'uid': 'VARCHAR', 'src_ip': 'VARCHAR', 'dst_ip': 'VARCHAR', "
                "'source': 'VARCHAR', 'fields': 'JSON'"
                + (", 'protocol': 'VARCHAR', 'operation': 'VARCHAR', 'direction': 'VARCHAR'" if name == "ot" else "") + "}")
        sql = (f"SELECT {_iso_time('ts')} AS _time, stream, uid, src_ip, dst_ip, source{extra}, fields "
               f"FROM read_json('{p}', format='newline_delimited', columns={cols})")
        return Source(name, LABELS[name], sql, json_col="fields")
    else:                                   # paloalto, zeek_conn and the host log tables: Parquet as written
        sql = f"SELECT * FROM read_parquet('{p}')"
    return Source(name, LABELS.get(name, f"Host log table {name}"), sql)


def sources(find) -> tuple[dict[str, Source], dict[str, str]]:
    """The data sets a run has, and why each usual one is missing. ``find(relpath)`` gives a file's
    path when the run (or a reopened report's folder) has it, else None."""
    have, missing = {}, {}
    for name, files in SOURCE_FILES.items():
        path = next((p for p in (find(f) for f in files) if p and os.path.getsize(p) > 0), None)
        if path:
            have[name] = _source(name, path)
            have[name].path, have[name].rel = path, next(f for f in files if find(f) == path)
        elif name in WHY_MISSING:
            missing[name] = WHY_MISSING[name]
    for name in TABLE_INDEXES:
        path = find(f"normalized/{name}.parquet")
        if path:
            have[name] = _source(name, path)
            have[name].path, have[name].rel = path, f"normalized/{name}.parquet"
    return have, missing


# -- tokens ----------------------------------------------------------------------------------
TOKEN = re.compile(r'''\s*(?:(?P<str>"(?:[^"\\]|\\.)*")|(?P<op>!=|<=|>=|==|=|<|>)|(?P<sym>[|(),])|(?P<word>[^\s|()=!<>",]+|!))''')


@dataclass
class Tok:
    kind: str           # str, op, sym, word
    text: str
    pos: int

    @property
    def value(self) -> str:
        if self.kind == "str":
            return re.sub(r"\\(.)", r"\1", self.text[1:-1])
        return self.text

    def kw(self, *words: str) -> bool:
        return self.kind == "word" and self.text.lower() in words


def tokenize(text: str) -> list[Tok]:
    out, i = [], 0
    while i < len(text):
        if text[i:].strip() == "":
            break
        m = TOKEN.match(text, i)
        if not m or m.end() == i:
            if text[i:].lstrip().startswith('"'):
                raise SearchError("A quote is not closed.")
            raise SearchError(f"Can't read the search near “{text[i:i + 20].strip()}”.")
        kind = m.lastgroup or "word"
        out.append(Tok(kind, m.group(kind), m.start(kind)))
        i = m.end()
    return out


def split_pipes(toks: list[Tok]) -> list[list[Tok]]:
    parts: list[list[Tok]] = [[]]
    for t in toks:
        if t.kind == "sym" and t.text == "|":
            parts.append([])
        else:
            parts[-1].append(t)
    return parts


# -- columns and SQL pieces ------------------------------------------------------------------
NUMERIC = ("TINYINT", "SMALLINT", "INTEGER", "BIGINT", "HUGEINT", "UTINYINT", "USMALLINT", "UINTEGER", "UBIGINT",
           "FLOAT", "DOUBLE", "REAL", "DECIMAL")
FIELD_NAME = re.compile(r"[A-Za-z_@][\w.:@-]*$")
NUMBER = re.compile(r"-?\d+(?:\.\d+)?$")
CIDR = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}$")
SPAN = re.compile(r"(\d+)(s|sec|secs|m|min|mins|h|hr|hrs|d|day|days)$", re.I)


def ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def is_numeric(t: str) -> bool:
    return t.upper().split("(")[0] in NUMERIC


def is_time(t: str) -> bool:
    return t.upper().startswith("TIMESTAMP") or t.upper() == "DATE"


@dataclass
class Stage:
    cols: dict[str, str]                       # name -> DuckDB type, in order
    json_col: str | None = None                # Zeek's fields: unknown names are looked up there
    wanted_json: dict[str, str] = field(default_factory=dict)

    def col(self, name: str, what: str = "field") -> tuple[str, str]:
        """(SQL for the field, its type). Unknown fields are an error that lists the known ones."""
        if not FIELD_NAME.match(name):
            raise SearchError(f"“{name}” is not a field name.")
        if name in self.cols:
            return ident(name), self.cols[name]
        low = [c for c in self.cols if c.lower() == name.lower()]
        if len(low) == 1:
            return ident(low[0]), self.cols[low[0]]
        if self.json_col:                      # a Zeek stream's own field (query, uri, user_agent, ...)
            self.wanted_json[name] = name
            path = "$." + json.dumps(name)
            return f"json_extract_string({ident(self.json_col)}, '{_q(path)}')", "VARCHAR"
        known = ", ".join(c for c in self.cols if c != self.json_col)
        raise SearchError(f"There's no {what} “{name}” here. Fields: {known}.")

    def name_of(self, name: str) -> str:
        """The column's real name (case as stored)."""
        if name in self.cols:
            return name
        low = [c for c in self.cols if c.lower() == name.lower()]
        if len(low) == 1:
            return low[0]
        self.col(name)          # raises with the list of fields
        return name


class Params:
    def __init__(self):
        self.values: list = []

    def add(self, v) -> str:
        self.values.append(v)
        return "?"


def _like(value: str) -> str:
    """A search value with * wildcards as a LIKE pattern (``\\`` escapes % and _)."""
    v = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return v.replace("*", "%")


def _ipv4_int(expr: str) -> str:
    parts = [f"try_cast(split_part({expr}, '.', {i}) AS BIGINT)" for i in range(1, 5)]
    return f"({parts[0]} * 16777216 + {parts[1]} * 65536 + {parts[2]} * 256 + {parts[3]})"


def _cidr(expr: str, value: str, p: Params) -> str:
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        raise SearchError(f"“{value}” is not an address range.") from None
    lo, hi = int(net.network_address), int(net.broadcast_address)
    return (f"(regexp_full_match(CAST({expr} AS VARCHAR), '\\d+\\.\\d+\\.\\d+\\.\\d+') AND "
            f"{_ipv4_int(f'CAST({expr} AS VARCHAR)')} BETWEEN {p.add(lo)} AND {p.add(hi)})")


def compare(stage: Stage, fname: str, op: str, value: str, quoted: bool, p: Params) -> str:
    """SQL for ``field op value`` in a filter. Text matches ignore case; * is a wildcard."""
    expr, typ = stage.col(fname)
    if op == "==":
        op = "="
    if op in ("=", "!="):
        if value == "*" and not quoted:
            cond = f"{expr} IS NOT NULL AND CAST({expr} AS VARCHAR) <> ''"
            return cond if op == "=" else f"NOT ({cond})"
        if CIDR.match(value) and not quoted:
            cond = _cidr(expr, value, p)
        elif "*" in value:
            cond = f"CAST({expr} AS VARCHAR) ILIKE {p.add(_like(value))} ESCAPE '\\'"
        elif is_numeric(typ) and NUMBER.match(value):
            cond = f"{expr} = {p.add(float(value) if '.' in value else int(value))}"
        elif typ.upper() == "BOOLEAN" and value.lower() in ("true", "false"):
            cond = f"{expr} = {p.add(value.lower() == 'true')}"
        else:
            cond = f"lower(CAST({expr} AS VARCHAR)) = lower({p.add(value)})"
        return cond if op == "=" else f"({expr} IS NOT NULL AND NOT coalesce({cond}, false))"
    # < > <= >=
    if is_time(typ):
        return f"{expr} {op} try_cast({p.add(value.replace('T', ' ').rstrip('Z'))} AS TIMESTAMP)"
    if NUMBER.match(value):
        num = float(value) if "." in value else int(value)
        left = expr if is_numeric(typ) else f"try_cast({expr} AS DOUBLE)"
        return f"{left} {op} {p.add(num)}"
    return f"CAST({expr} AS VARCHAR) {op} {p.add(value)}"


def free_text(stage: Stage, word: str, p: Params) -> str:
    """A bare word: any text field contains it (ignoring case)."""
    texts = [ident(c) for c, t in stage.cols.items() if t.upper() in ("VARCHAR", "JSON")]
    if not texts:
        raise SearchError(f"“{word}” isn't a filter; write field=value.")
    pat = "%" + _like(word.strip("*")) + "%"
    return "(" + " OR ".join(f"CAST({c} AS VARCHAR) ILIKE {p.add(pat)} ESCAPE '\\'" for c in texts) + ")"


# -- filters (the first part of a search, and the search command) -----------------------------
class Reader:
    def __init__(self, toks: list[Tok], what: str):
        self.toks, self.i, self.what = toks, 0, what

    def peek(self, k: int = 0) -> Tok | None:
        j = self.i + k
        return self.toks[j] if j < len(self.toks) else None

    def next(self) -> Tok:
        t = self.peek()
        if t is None:
            raise SearchError(f"The {self.what} ends too soon.")
        self.i += 1
        return t

    def done(self) -> bool:
        return self.i >= len(self.toks)

    def expect_sym(self, s: str):
        t = self.next()
        if t.kind != "sym" or t.text != s:
            raise SearchError(f"Expected “{s}” in the {self.what}, found “{t.text}”.")


def parse_filter(toks: list[Tok], stage: Stage, p: Params, index_terms: list | None = None) -> str | None:
    """SQL WHERE text for a filter. ``index_terms`` collects top-level ``index=`` values (removed)."""
    r = Reader(toks, "search")
    if r.done():
        return None

    def expr():
        parts = [conj()]
        while r.peek() is not None and r.peek().kw("or"):
            r.next()
            parts.append(conj())
        parts = [x for x in parts if x]
        return None if not parts else parts[0] if len(parts) == 1 else "(" + " OR ".join(parts) + ")"

    def conj():
        parts = []
        while not r.done():
            t = r.peek()
            if t.kw("or") or (t.kind == "sym" and t.text == ")"):
                break
            if t.kw("and"):
                r.next()
                continue
            parts.append(neg())
        parts = [x for x in parts if x]
        return None if not parts else parts[0] if len(parts) == 1 else "(" + " AND ".join(parts) + ")"

    def neg():
        if r.peek().kw("not"):
            r.next()
            inner = neg()
            return f"NOT coalesce({inner}, false)" if inner else None
        return atom()

    def atom():
        t = r.next()
        if t.kind == "sym" and t.text == "(":
            inside = expr()
            r.expect_sym(")")
            return inside
        if t.kind == "sym":
            raise SearchError(f"Unexpected “{t.text}” in the search.")
        nxt = r.peek()
        if t.kind == "word" and nxt is not None and nxt.kind == "op":
            r.next()
            v = r.next()
            if v.kind not in ("word", "str"):
                raise SearchError(f"{t.text}{nxt.text} needs a value.")
            if t.text.lower() == "index":
                if index_terms is None or nxt.text != "=" or depth() > 0:
                    raise SearchError("Name one index, as index=flows, at the start of the search.")
                index_terms.append(v.value)
                return None
            if t.text.lower() in ("earliest", "latest"):
                raise SearchError("Use the time picker beside the search box for earliest and latest.")
            return compare(stage, t.text, nxt.text, v.value, v.kind == "str", p)
        if t.kind == "op":
            raise SearchError(f"“{t.text}” needs a field name before it.")
        return free_text(stage, t.value, p)

    def depth():
        d = 0
        for t in r.toks[:r.i]:
            if t.kind == "sym" and t.text == "(":
                d += 1
            elif t.kind == "sym" and t.text == ")":
                d -= 1
        return d

    out = expr()
    if not r.done():
        raise SearchError(f"Unexpected “{r.peek().text}” in the search.")
    return out


# -- where expressions -----------------------------------------------------------------------
def parse_where(toks: list[Tok], stage: Stage, p: Params) -> str:
    r = Reader(toks, "where clause")
    if r.done():
        raise SearchError("where needs a condition, for example: where bytes_out > 100000000")

    def expr():
        parts = [conj()]
        while r.peek() is not None and r.peek().kw("or"):
            r.next()
            parts.append(conj())
        return parts[0] if len(parts) == 1 else "(" + " OR ".join(parts) + ")"

    def conj():
        parts = [neg()]
        while r.peek() is not None and r.peek().kw("and"):
            r.next()
            parts.append(neg())
        return parts[0] if len(parts) == 1 else "(" + " AND ".join(parts) + ")"

    def neg():
        if r.peek() is not None and r.peek().kw("not"):
            r.next()
            return f"NOT coalesce({neg()}, false)"
        return cmp()

    def operand(t: Tok):
        if t.kind == "str":
            return p.add(t.value), "VARCHAR", None
        if NUMBER.match(t.text):
            return p.add(float(t.text) if "." in t.text else int(t.text)), "DOUBLE", None
        e, typ = stage.col(t.text)
        return e, typ, t.text

    def func(name: str):
        r.expect_sym("(")
        args = []
        while True:
            args.append(r.next())
            t = r.next()
            if t.kind == "sym" and t.text == ")":
                break
            if not (t.kind == "sym" and t.text == ","):
                raise SearchError(f"Expected “,” or “)” in {name}().")
        n = name.lower()
        if n in ("isnull", "isnotnull") and len(args) == 1:
            e, _, _ = operand(args[0])
            return f"({e} IS {'NOT ' if n == 'isnotnull' else ''}NULL)"
        if n == "like" and len(args) == 2:
            e, _, _ = operand(args[0])
            return f"CAST({e} AS VARCHAR) ILIKE {p.add(args[1].value)}"
        if n == "cidrmatch" and len(args) == 2:
            e, _, _ = operand(args[1])
            return _cidr(e, args[0].value, p)
        raise SearchError(f"where knows isnull(f), isnotnull(f), like(f, \"%text%\") and cidrmatch(\"10.0.0.0/8\", f); "
                          f"not {name}() with {len(args)} argument(s).")

    def cmp():
        t = r.next()
        if t.kind == "sym" and t.text == "(":
            inside = expr()
            r.expect_sym(")")
            return inside
        nxt = r.peek()
        if t.kind == "word" and nxt is not None and nxt.kind == "sym" and nxt.text == "(":
            return func(t.text)
        if nxt is None or nxt.kind != "op":
            raise SearchError(f"where needs a comparison such as {t.text} > 10 or {t.text}=\"text\".")
        op = r.next().text
        op = "=" if op == "==" else op
        rt = r.next()
        left, _, lname = operand(t)
        right_is_field = rt.kind == "word" and not NUMBER.match(rt.text) and rt.text in stage.cols
        if lname is not None and not right_is_field:
            # field op literal: the same rules as a filter (text ignores case, * is a wildcard)
            return compare(stage, lname, op, rt.value, rt.kind == "str", p)
        right, _, _ = operand(rt)
        return f"{left} {op} {right}"

    out = expr()
    if not r.done():
        raise SearchError(f"Unexpected “{r.peek().text}” in the where clause.")
    return out


# -- commands --------------------------------------------------------------------------------
AGGS = {"count", "c", "dc", "distinct_count", "sum", "avg", "mean", "min", "max", "values", "earliest", "latest"}
NOT_YET = {"eval", "timechart", "chart", "rex", "join", "lookup", "transaction", "append", "spath", "bin", "bucket",
           "eventstats", "streamstats", "tstats", "inputlookup", "outputlookup", "makeresults", "fillnull", "tail",
           "reverse", "regex", "iplocation", "geostats", "convert", "mvexpand", "xyseries", "untable", "collect",
           "delete", "sendemail"}
COMMANDS = ("search", "where", "stats", "table", "fields", "sort", "head", "top", "rare", "rename", "dedup")
HELP = ("Supported commands: " + ", ".join(COMMANDS) + ".")


def _names(toks: list[Tok], what: str) -> list[str]:
    out = []
    for t in toks:
        if t.kind == "sym" and t.text == ",":
            continue
        if t.kind not in ("word", "str"):
            raise SearchError(f"{what} takes field names; found “{t.text}”.")
        out.append(t.value)
    if not out:
        raise SearchError(f"{what} needs at least one field name.")
    return out


def _expand(stage: Stage, names: list[str]) -> list[str]:
    """Field names, with * patterns (src_*) expanded against the stage's columns."""
    out = []
    for n in names:
        if "*" in n:
            pat = re.compile("^" + re.escape(n).replace("\\*", ".*") + "$", re.I)
            hits = [c for c in stage.cols if pat.match(c) and c != stage.json_col]
            if not hits:
                raise SearchError(f"No field matches “{n}”.")
            out += [h for h in hits if h not in out]
        else:
            real = stage.name_of(n) if n in stage.cols or not stage.json_col else n
            if real not in stage.cols:
                stage.col(n)            # a Zeek field: checked, materialised in the first stage
            if real not in out:
                out.append(real)
    return out


def _limit_arg(toks: list[Tok], default: int | None) -> tuple[int | None, list[Tok]]:
    """A leading count (``head 5``, ``top 3 x``) or a ``limit=N`` anywhere."""
    n, rest, i = default, [], 0
    while i < len(toks):
        t = toks[i]
        if t.kw("limit") and i + 1 < len(toks) and toks[i + 1].text == "=":
            if i + 2 >= len(toks) or not toks[i + 2].text.isdigit():
                raise SearchError("limit= needs a number.")
            n, i = int(toks[i + 2].text), i + 3
            continue
        if i == 0 and t.kind == "word" and t.text.isdigit():
            n, i = int(t.text), i + 1
            continue
        rest.append(t)
        i += 1
    return n, rest


def _span_seconds(text: str) -> int:
    m = SPAN.match(text)
    if not m:
        raise SearchError(f"span={text} isn't a time span; use for example span=5m, span=1h or span=1d.")
    n, unit = int(m[1]), m[2].lower()[0]
    return n * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]


@dataclass
class Compiled:
    index: str
    sql: str                       # the whole query (CTEs), final rows last
    params: list
    columns: list[str]             # columns of the final rows
    base_sql: str                  # the filtered data set (first stage) alone, for counts and events
    base_params: list
    transforming: bool             # stats/top/rare: rows are a table, not events
    note: str = ""


def compile_search(text: str, available: dict[str, Source], columns_of, time_range=(None, None),
                   default_index: str = "flows") -> Compiled:
    """Translate a search to SQL. ``columns_of(source)`` gives a source's columns {name: type}."""
    text = (text or "").strip()
    if not text:
        raise SearchError("Type a search, for example: index=flows | stats count by dst_port")
    parts = split_pipes(tokenize(text))
    first = parts[0]
    if first and first[0].kw("search"):
        first = first[1:]
    if not first and len(parts) > 1 and not parts[1]:
        raise SearchError("Remove the empty “|”.")
    # which index: the top-level index= term (default: flows)
    idx_terms: list[str] = []
    try:            # a first pass only to find index=; the filter is compiled against the source below
        parse_filter(first, _Lenient(), Params(), idx_terms)
    except SearchError:
        pass
    note = ""
    if len(idx_terms) > 1:
        raise SearchError("Search one index at a time.")
    if idx_terms:
        index = idx_terms[0].lower()
    elif default_index in available:
        index, note = default_index, f"No index given: searched {default_index}."
    else:
        raise SearchError("Start with index= and one of: " + ", ".join(available) + ".")
    if index not in available:
        raise SearchError(f"This run has no index “{index}”. It has: {', '.join(available) or 'none'}.")
    src = available[index]
    wanted: dict[str, str] = {}             # Zeek fields the search names, made columns of the first stage
    stage = Stage(dict(columns_of(src)), src.json_col, wanted)
    p = Params()
    where = parse_filter(first, stage, p, [])
    conds = [w for w in [where] if w]
    lo, hi = time_range
    if (lo or hi) and "_time" in stage.cols:
        if lo:
            conds.append(f"_time >= try_cast({p.add(lo)} AS TIMESTAMP)")
        if hi:
            conds.append(f"_time < try_cast({p.add(hi)} AS TIMESTAMP)")
    first_params = p.values
    p = Params()
    ctes: list[tuple[str, str, list]] = []
    transforming = False
    order_hint = "_time" if "_time" in stage.cols else None
    for n, seg in enumerate(parts[1:], 1):
        if not seg:
            raise SearchError("There's an empty “|” in the search.")
        cmd, args = seg[0].text.lower(), seg[1:]
        prev = f"s{len(ctes)}"
        p = Params()
        if cmd in NOT_YET:
            hint = {"timechart": " Try stats count by _time span=1h, or the Explorer's Timeline.",
                    "tail": " Try sort -_time | head."}.get(cmd, "")
            raise SearchError(f"“{cmd}” isn't supported yet.{hint} {HELP}")
        if cmd == "search":
            w = parse_filter(args, stage, p)
            body = f"SELECT * FROM {prev}" + (f" WHERE {w}" if w else "")
        elif cmd == "where":
            body = f"SELECT * FROM {prev} WHERE {parse_where(args, stage, p)}"
        elif cmd == "table":
            names = _expand(stage, _names(args, "table"))
            body = f"SELECT {', '.join(ident(x) for x in names)} FROM {prev}"
            stage = Stage({x: stage.cols.get(x, 'VARCHAR') for x in names})
        elif cmd == "fields":
            minus = bool(args) and args[0].kind == "word" and args[0].text == "-"
            if args and args[0].kind == "word" and args[0].text in ("-", "+"):
                args = args[1:]
            names = _expand(stage, _names(args, "fields"))
            keep = [c for c in stage.cols if c not in names] if minus else names
            if not keep:
                raise SearchError("fields would remove every field.")
            body = f"SELECT {', '.join(ident(x) for x in keep)} FROM {prev}"
            stage = Stage({x: stage.cols.get(x, 'VARCHAR') for x in keep}, stage.json_col if minus else None, wanted)
        elif cmd == "rename":
            mapping, i = {}, 0
            while i < len(args):
                if args[i].kind == "sym" and args[i].text == ",":
                    i += 1
                    continue
                if i + 2 >= len(args) or not args[i + 1].kw("as"):
                    raise SearchError("rename takes old as new, for example: rename src_ip as source")
                old, new = stage.name_of(args[i].value), args[i + 2].value
                if not FIELD_NAME.match(new):
                    raise SearchError(f"“{new}” can't be a field name.")
                mapping[old] = new
                i += 3
            if not mapping:
                raise SearchError("rename takes old as new, for example: rename src_ip as source")
            sel = ", ".join(f"{ident(c)} AS {ident(mapping.get(c, c))}" for c in stage.cols)
            body = f"SELECT {sel} FROM {prev}"
            stage = Stage({mapping.get(c, c): t for c, t in stage.cols.items()}, stage.json_col, wanted)
            order_hint = mapping.get(order_hint, order_hint) if order_hint else None
        elif cmd == "dedup":
            n_keep, rest = _limit_arg(args, 1)
            names = _expand(stage, _names(rest, "dedup"))
            order = f" ORDER BY {ident(order_hint)}" if order_hint in stage.cols else ""
            body = (f"SELECT * FROM {prev} QUALIFY row_number() OVER (PARTITION BY "
                    f"{', '.join(ident(x) for x in names)}{order}) <= {int(n_keep or 1)}")
        elif cmd == "head":
            n_rows, rest = _limit_arg(args, 10)
            if rest:
                raise SearchError("head takes a number of rows, for example: head 20")
            body = f"SELECT * FROM {prev} LIMIT {int(n_rows)}"
        elif cmd == "sort":
            n_rows, rest = _limit_arg(args, None)
            keys, i = [], 0
            while i < len(rest):
                t = rest[i]
                if t.kind == "sym" and t.text == ",":
                    i += 1
                    continue
                desc = False
                name = t.value
                if name in ("-", "+") and i + 1 < len(rest):
                    desc, name, i = name == "-", rest[i + 1].value, i + 1
                elif name.startswith(("-", "+")):
                    desc, name = name[0] == "-", name[1:]
                real = stage.name_of(name)
                keys.append(f"{ident(real)} {'DESC' if desc else 'ASC'} NULLS LAST")
                i += 1
            if not keys:
                raise SearchError("sort needs a field, for example: sort -count")
            body = f"SELECT * FROM {prev} ORDER BY {', '.join(keys)}" + (f" LIMIT {int(n_rows)}" if n_rows else "")
        elif cmd in ("top", "rare"):
            n_rows, rest = _limit_arg(args, 10)
            by: list[str] = []
            if any(t.kw("by") for t in rest):
                k = next(i for i, t in enumerate(rest) if t.kw("by"))
                rest, by = rest[:k], _expand(stage, _names(rest[k + 1:], "by"))
            names = _expand(stage, _names(rest, cmd))
            keys = ", ".join(ident(x) for x in by + names)
            part = f"PARTITION BY {', '.join(ident(x) for x in by)}" if by else ""
            way = "DESC" if cmd == "top" else "ASC"
            by_list = ", ".join(ident(x) for x in by)
            body = (f"SELECT {keys}, count, round(100.0 * count / sum(count) OVER ({part}), 2) AS percent "
                    f"FROM (SELECT {keys}, count(*) AS count FROM {prev} GROUP BY {keys}) AS g "
                    f"QUALIFY row_number() OVER ({part} ORDER BY count {way}, {keys}) <= {int(n_rows or 10)} "
                    f"ORDER BY {by_list + ', ' if by else ''}count {way}")
            stage = Stage({**{x: stage.cols.get(x, "VARCHAR") for x in by + names}, "count": "BIGINT", "percent": "DOUBLE"})
            transforming, order_hint = True, None
        elif cmd == "stats":
            body, stage = _stats(args, stage, prev)
            transforming, order_hint = True, None
        else:
            raise SearchError(f"“{cmd}” is not a command here. {HELP}")
        ctes.append((f"s{len(ctes) + 1}", body, p.values))
    # the first stage, with any Zeek fields the search names as columns of their own
    extra = "".join(f", json_extract_string({ident(src.json_col)}, '{_q('$.' + json.dumps(k))}') AS {ident(k)}"
                    for k in wanted if k not in columns_of(src))
    base = f"SELECT *{extra} FROM ({src.sql}) AS src" + (f" WHERE {' AND '.join(conds)}" if conds else "")
    params = list(first_params)
    sql = f"WITH s0 AS ({base})"
    for name, body, ps in ctes:
        sql += f", {name} AS ({body})"
        params += ps
    sql += f" SELECT * FROM s{len(ctes)}"
    return Compiled(index, sql, params, list(stage.cols), base, list(first_params), transforming, note)


class _Lenient(Stage):
    """A stage that accepts any field name: used only to find the index= term before the source is known."""
    def __init__(self):
        super().__init__({"_": "VARCHAR"})

    def col(self, name, what="field"):
        return ident(name), "VARCHAR"


def _stats(args: list[Tok], stage: Stage, prev: str):
    by: list[str] = []
    span = None
    k = next((i for i, t in enumerate(args) if t.kw("by")), None)
    aggs_t = args if k is None else args[:k]
    if k is not None:
        rest, names = args[k + 1:], []
        i = 0
        while i < len(rest):
            t = rest[i]
            if t.kw("span") and i + 2 < len(rest) and rest[i + 1].text == "=":
                span, i = _span_seconds(rest[i + 2].text), i + 3
                continue
            names.append(t)
            i += 1
        by = _expand(stage, _names(names, "by"))
    if not aggs_t:
        raise SearchError("stats needs a function, for example: stats count by dst_port")
    sel, out_cols, i = [], {}, 0
    while i < len(aggs_t):
        t = aggs_t[i]
        if t.kind == "sym" and t.text == ",":
            i += 1
            continue
        fn = t.text.lower()
        if fn not in AGGS:
            raise SearchError(f"stats doesn't know “{t.text}”. It knows count, dc, sum, avg, min, max, values, "
                              f"earliest and latest.")
        arg = None
        if i + 1 < len(aggs_t) and aggs_t[i + 1].kind == "sym" and aggs_t[i + 1].text == "(":
            if i + 3 >= len(aggs_t) or aggs_t[i + 3].text != ")":
                raise SearchError(f"{t.text}( ) takes one field name.")
            arg, i = aggs_t[i + 2].value, i + 4
        else:
            i += 1
        if arg is None and fn not in ("count", "c"):
            raise SearchError(f"{fn} needs a field, for example: {fn}(bytes_out)")
        alias = f"{fn}({arg})" if arg else "count"
        if i + 1 < len(aggs_t) and aggs_t[i].kw("as"):
            alias, i = aggs_t[i + 1].value, i + 2
        expr, typ = stage.col(arg) if arg else ("", "BIGINT")
        num = expr if is_numeric(typ) else f"try_cast({expr} AS DOUBLE)"
        has_time = "_time" in stage.cols
        sql = {
            "count": f"count({expr})" if arg else "count(*)", "c": f"count({expr})" if arg else "count(*)",
            "dc": f"count(DISTINCT {expr})", "distinct_count": f"count(DISTINCT {expr})",
            "sum": f"sum({num})", "avg": f"avg({num})", "mean": f"avg({num})",
            "min": f"min({expr})", "max": f"max({expr})",
            "values": f"array_to_string(list_sort(list_distinct(list(CAST({expr} AS VARCHAR)))), ', ')",
            "earliest": f"arg_min({expr}, _time)" if has_time else f"min({expr})",
            "latest": f"arg_max({expr}, _time)" if has_time else f"max({expr})",
        }[fn]
        rtype = ("BIGINT" if fn in ("count", "c", "dc", "distinct_count") else "DOUBLE" if fn in ("sum", "avg", "mean")
                 else "VARCHAR" if fn == "values" else typ)
        sel.append(f"{sql} AS {ident(alias)}")
        out_cols[alias] = rtype
    keys = []
    for b in by:
        if b == "_time" and span:
            keys.append(f"time_bucket(INTERVAL '{int(span)} seconds', _time) AS _time")
        else:
            keys.append(ident(b))
    if span and "_time" not in by:
        raise SearchError("span= goes with by _time, for example: stats count by _time span=1h")
    group = f" GROUP BY {', '.join(str(n + 1) for n in range(len(keys)))}" if keys else ""
    order = f" ORDER BY {', '.join(str(n + 1) for n in range(len(keys)))}" if keys else ""
    body = f"SELECT {', '.join(keys + sel)} FROM {prev}{group}{order}"
    cols = {b: stage.cols.get(b, "VARCHAR") for b in by}
    cols.update(out_cols)
    return body, Stage(cols)


# -- running ---------------------------------------------------------------------------------
def _jsonable(v):
    if isinstance(v, dt.datetime):
        return v.strftime("%Y-%m-%d %H:%M:%S") + (f".{v.microsecond // 1000:03d}" if v.microsecond else "")
    if isinstance(v, (dt.date, dt.time)):
        return v.isoformat()
    if isinstance(v, decimal.Decimal):
        return float(v)
    if isinstance(v, float):
        return int(v) if v.is_integer() and abs(v) < 2 ** 53 else round(v, 4)
    if isinstance(v, (list, tuple)):
        return ", ".join(str(_jsonable(x)) for x in v)
    if isinstance(v, dict):
        return json.dumps(v, default=str)
    if isinstance(v, bytes):
        return v.decode(errors="replace")
    return v


class Searcher:
    """One run's data sets, searchable. ``find(relpath)`` locates a file of the run."""

    def __init__(self, find):
        self.available, self.missing = sources(find)
        self._cols: dict[str, dict[str, str]] = {}

    def connect(self):
        con = db.connect()
        con.execute("SET threads = 4")
        return con

    def columns(self, src: Source, con=None) -> dict[str, str]:
        if src.name not in self._cols:
            own = con or self.connect()
            try:
                rows = own.execute(f"DESCRIBE {src.sql}").fetchall()
            finally:
                if con is None:
                    own.close()
            self._cols[src.name] = {r[0]: r[1] for r in rows}
        return self._cols[src.name]

    def compile(self, text: str, time_range=(None, None)) -> Compiled:
        con = self.connect()
        try:
            return compile_search(text, self.available, lambda s: self.columns(s, con), time_range)
        finally:
            con.close()

    def run(self, text: str, time_range=(None, None), limit: int = MAX_ROWS, events: bool = True) -> dict:
        c = self.compile(text, time_range)
        con = self.connect()
        timer = threading.Timer(TIMEOUT_S, con.interrupt)
        timer.start()
        try:
            cur = con.execute(c.sql + f" LIMIT {int(limit) + 1}", c.params)
            names = [d[0] for d in cur.description]
            rows = cur.fetchall()
            matched = con.execute(f"SELECT count(*) FROM ({c.base_sql})", c.base_params).fetchone()[0]
            sample, sample_cols = [], []
            if events and c.transforming:
                cur = con.execute(f"SELECT * FROM ({c.base_sql}) LIMIT {EVENT_SAMPLE}", c.base_params)
                sample_cols = [d[0] for d in cur.description]
                sample = cur.fetchall()
        except Exception as exc:
            if "interrupt" in str(exc).lower():
                raise SearchError(f"The search took longer than {TIMEOUT_S} seconds and was stopped. "
                                  "Narrow it with more filters or a shorter time range.") from None
            if isinstance(exc, SearchError):
                raise
            raise SearchError(f"The search could not run: {str(exc).splitlines()[0][:300]}") from None
        finally:
            timer.cancel()
            con.close()
        return {
            "index": c.index, "note": c.note, "transforming": c.transforming,
            "columns": names, "rows": [[_jsonable(v) for v in r] for r in rows[:limit]],
            "truncated": len(rows) > limit, "matched": int(matched),
            "event_columns": sample_cols, "events": [[_jsonable(v) for v in r] for r in sample],
            "sql": self.readable(shown_sql(c.sql, c.params)),
        }

    def export_csv(self, text: str, time_range=(None, None)) -> str:
        import csv
        import io
        res = self.run(text, time_range, limit=MAX_EXPORT, events=False)
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(res["columns"])
        for row in res["rows"]:
            w.writerow(["" if v is None else ("'" + v if isinstance(v, str) and v[:1] in "=+-@\t\r" else v) for v in row])
        return buf.getvalue()

    def readable(self, sql: str) -> str:
        """The SQL with each file named as the run names it, not by its full path on this machine."""
        for src in self.available.values():
            if src.path:
                sql = sql.replace(_q(src.path), src.rel)
        return sql

    def describe(self) -> dict:
        """Each data set's fields and time range, for the page."""
        out = {}
        con = self.connect()
        try:
            for name, src in self.available.items():
                cols = self.columns(src, con)
                lo = hi = None
                if "_time" in cols:
                    try:
                        lo, hi = con.execute(f"SELECT min(_time), max(_time) FROM ({src.sql})").fetchone()
                    except Exception:
                        lo = hi = None
                out[name] = {"label": src.label, "time": "_time" in cols,
                             "fields": [{"name": k, "type": v} for k, v in cols.items() if k != src.json_col],
                             "json_fields": bool(src.json_col),
                             "first": _jsonable(lo), "last": _jsonable(hi)}
        finally:
            con.close()
        return {"indexes": out, "missing": self.missing}


def shown_sql(sql: str, params: list) -> str:
    """The query with its parameters written in, for people to read (never run)."""
    vals = iter(params)

    def lit():
        v = next(vals, None)
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, (int, float)):
            return str(v)
        return "'" + str(v).replace("'", "''") + "'"
    out, quote = [], None
    for ch in sql:          # replace ? outside string literals
        if quote:
            out.append(ch)
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
            out.append(ch)
        elif ch == "?":
            out.append(lit())
        else:
            out.append(ch)
    return "".join(out)
