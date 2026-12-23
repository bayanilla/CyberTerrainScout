"""Hayabusa timelines: the Windows event log alerts that Yamato Security's Hayabusa writes.

Hayabusa (https://github.com/Yamato-Security/hayabusa) reads Windows .evtx files and writes one row per
event that one of its detection rules matched. CTS never runs Hayabusa code in its own process; it
reads the timeline Hayabusa wrote, either by the Hayabusa container next to CTS (cts/evtx.py) or by
an analyst who ran ``hayabusa dfir-timeline`` themselves and added the file.

Inputs recognised (plain or ``.gz``):

* JSONL, one alert per line (``dfir-timeline -t jsonl``), the format the Hayabusa container writes;
* JSON (``-t json``): the same objects, one after another, each spread over several lines;
* CSV (the default ``dfir-timeline`` output), where ``Details`` is ``Key: value ¦ Key: value``.

Any output profile works; ``super-verbose`` is best, since it is the one that carries ``RuleAuthor``.
The detection rules are under the Detection Rule License 1.1, which asks that alerts built from a
rule match keep the rule's author: the author is kept with every alert and shown wherever it is.

Each alert becomes one ``HostEvent`` with stream ``windows``. ``src_ip`` / ``dst_ip`` are the
addresses the event itself names (Sysmon network connections, logons from another machine), so
alerts can be tied to the network flows they describe.
"""
from __future__ import annotations

import csv
import json
import re

from ..schema import HostEvent, ParseStats
from ._util import clean_ip, open_text, parse_ts

STREAM = "windows"
# Hayabusa abbreviates the rule levels in its output.
LEVELS = {"info": "informational", "informational": "informational", "low": "low", "med": "medium",
          "medium": "medium", "high": "high", "crit": "critical", "critical": "critical",
          "emer": "emergency", "emergency": "emergency"}
LEVEL_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4, "emergency": 5}
# Details keys that carry the other end of a network event or a logon, in order of preference.
SRC_KEYS = ("SrcIP", "IpAddress", "SourceIp", "SrcIp", "ClientIP", "SourceAddress")
DST_KEYS = ("TgtIP", "DstIP", "DestinationIp", "DestAddress", "TgtIp")
SRC_PORT_KEYS = ("SrcPort", "IpPort", "SourcePort")
DST_PORT_KEYS = ("TgtPort", "DstPort", "DestinationPort", "DestPort")
MAX_TEXT = 2000           # longest Details / ExtraFieldInfo value kept (command lines can be huge)
MAX_OBJECT_TEXT = 4 * 1024 * 1024   # a JSON object larger than this is not a Hayabusa alert
CHUNK = 1 << 20
# Hayabusa's default time format puts a space before the zone: 2026-12-09 10:00:00.000 +09:00
_TS_SPACE = re.compile(r"\s+([+-]\d{2}:?\d{2})$")
_REQUIRED = ("Timestamp", "RuleTitle", "Computer", "Channel", "EventID")


def looks_like(head: str, first: str) -> bool:
    """True for a Hayabusa timeline in JSONL, JSON or CSV."""
    start = first.lstrip()
    if start.startswith("{"):
        return all(f'"{k}"' in head[:8192] for k in _REQUIRED) and '"Level"' in head[:8192]
    cols = [c.strip().strip('"') for c in first.split(",")]
    return all(k in cols for k in _REQUIRED) and "Level" in cols


def parse(path: str, stats: ParseStats):
    with open_text(path, newline="") as fh:
        head = fh.read(4096)
        fh.seek(0)
        if head.lstrip().startswith("{"):
            records = _json_objects(fh, stats)
        else:
            records = _csv_rows(fh)
        for n, rec in enumerate(records, 1):
            stats.read += 1
            ev = _event(rec, n)
            if ev is None:
                stats.drop("no time or computer")
                continue
            yield ev


def _json_objects(fh, stats: ParseStats):
    """Each object in a JSONL file, or in ``-t json`` output where one object spans several lines
    (a JSON array of objects works too). Read a piece at a time, so a large file is never held whole."""
    decoder = json.JSONDecoder()
    buf = ""
    eof = False
    while True:
        buf = buf.lstrip(" \t\r\n,[]")
        if not buf:
            if eof:
                return
            chunk = fh.read(CHUNK)
            if not chunk:
                return
            buf = chunk
            continue
        try:
            obj, end = decoder.raw_decode(buf)
        except ValueError:
            if not eof and len(buf) <= MAX_OBJECT_TEXT:
                chunk = fh.read(CHUNK)
                if chunk:
                    buf += chunk
                    continue
                eof = True
                continue
            stats.drop("not valid JSON")
            nl = buf.find("\n", 1)            # skip to the next line and try again
            buf = "" if nl < 0 else buf[nl:]
            continue
        yield obj
        buf = buf[end:]


def _csv_rows(fh):
    for row in csv.DictReader(fh):
        details = _split_details(row.get("Details") or "")
        extra = _split_details(row.get("ExtraFieldInfo") or "")
        yield {**row, "Details": details, "ExtraFieldInfo": extra,
               "MitreTactics": _split_list(row.get("MitreTactics")), "MitreTags": _split_list(row.get("MitreTags")),
               "OtherTags": _split_list(row.get("OtherTags"))}


def _split_details(value: str) -> dict:
    """``Key: value ¦ Key: value`` (Hayabusa's CSV Details) as a dict; text without keys is kept whole."""
    value = value.strip()
    if not value or value == "-":
        return {}
    out: dict = {}
    for part in value.split("¦"):
        key, sep, val = part.strip().partition(": ")
        if sep and key and " " not in key:
            out[key] = val.strip()
        elif part.strip():
            out.setdefault("Text", part.strip())
    return out


def _split_list(value) -> list[str]:
    if not value or value == "-":
        return []
    return [v.strip() for v in str(value).replace("¦", ",").split(",") if v.strip()]


def _short(value) -> object:
    if isinstance(value, str) and len(value) > MAX_TEXT:
        return value[:MAX_TEXT] + "…"
    return value


def _plain(d) -> dict:
    if not isinstance(d, dict):
        return {"Text": _short(str(d))} if d not in (None, "", "-") else {}
    return {str(k): _short(v) if not isinstance(v, (dict, list)) else _short(json.dumps(v, ensure_ascii=False))
            for k, v in d.items()}


def _first(d: dict, keys) -> object:
    for k in keys:
        v = d.get(k)
        if v not in (None, "", "-"):
            return v
    return None


def _port(value):
    try:
        p = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return p if 0 <= p <= 65535 else None


def _list(value) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value if v not in (None, "")]
    return _split_list(value)


def level(value) -> str:
    """Hayabusa's level, spelled out (``med`` -> ``medium``)."""
    s = str(value or "").strip().lower()
    return LEVELS.get(s, s or "informational")


def _event(rec: dict, n: int) -> HostEvent | None:
    if not isinstance(rec, dict):
        return None
    ts = parse_ts(_TS_SPACE.sub(r"\1", str(rec.get("Timestamp") or "")))
    computer = str(rec.get("Computer") or "").strip()
    if ts is None or not computer:
        return None
    details = _plain(rec.get("Details"))
    if "AllFieldInfo" in rec:                 # the all-field-info profiles put the fields here instead
        details = {**_plain(rec.get("AllFieldInfo")), **details}
    extra = _plain(rec.get("ExtraFieldInfo"))
    both = {**extra, **details}
    src = clean_ip(_first(both, SRC_KEYS))
    dst = clean_ip(_first(both, DST_KEYS))
    try:
        event_id = int(str(rec.get("EventID")).strip())
    except (TypeError, ValueError):
        event_id = None
    fields = {
        "computer": computer,
        "channel": str(rec.get("Channel") or ""),
        "provider": str(rec.get("Provider") or ""),
        "event_id": event_id,
        "record_id": str(rec.get("RecordID") or ""),
        "level": level(rec.get("Level")),
        "rule_title": str(rec.get("RuleTitle") or ""),
        "rule_author": str(rec.get("RuleAuthor") or ""),
        "rule_id": str(rec.get("RuleID") or ""),
        "rule_file": str(rec.get("RuleFile") or ""),
        "rule_status": str(rec.get("Status") or ""),
        "mitre_tactics": _list(rec.get("MitreTactics")),
        "mitre_tags": _list(rec.get("MitreTags")),
        "other_tags": _list(rec.get("OtherTags")),
        "details": details,
        "extra": extra,
        "evtx_file": str(rec.get("EvtxFile") or ""),
        "src_port": _port(_first(both, SRC_PORT_KEYS)),
        "dst_port": _port(_first(both, DST_PORT_KEYS)),
    }
    uid = f"{computer}:{fields['channel']}:{fields['record_id'] or n}:{fields['rule_id'] or fields['rule_title']}"
    return HostEvent(ts=ts, stream=STREAM, uid=uid, src_ip=src, dst_ip=dst, fields=fields)
