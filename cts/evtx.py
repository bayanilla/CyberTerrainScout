"""Windows event logs (.evtx): recognised and skipped with a note, since CTS reads Hayabusa's timeline instead.

Cyber Terrain Scout does not read .evtx files, and does not run or ship Hayabusa. An analyst who has
Windows event logs runs Hayabusa (https://github.com/Yamato-Security/hayabusa) separately and adds
the timeline it writes; parsers/hayabusa.py reads it. An .evtx file among the inputs (recognised by
its first bytes, ``ElfFile\\0``, not its name) is left out of the analysis with a note that says so,
rather than being read as text by the fallback reader.
"""
from __future__ import annotations

import os

from .schema import ParseStats

MAGIC = b"ElfFile\x00"
COMMAND = "hayabusa dfir-timeline -d <folder of .evtx> -t jsonl -p super-verbose -w -U -O -o timeline.jsonl"
SKIPPED = ("Windows event log not analyzed: Cyber Terrain Scout reads Hayabusa's timeline, not .evtx files. "
           f"Run Hayabusa on the logs (`{COMMAND}`) and add timeline.jsonl to the inputs.")


def is_evtx(path: str) -> bool:
    """True for a Windows event log file (.evtx), judged by its first bytes."""
    try:
        with open(path, "rb") as fh:
            return fh.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


def skipped(paths: list[str], labels: dict[str, str] | None = None) -> list[ParseStats]:
    """One stats row per .evtx file, each with the note that says how to analyze it."""
    labels = labels or {}
    rows = []
    for path in paths:
        st = ParseStats(file=labels.get(path) or os.path.basename(path), fmt="evtx")
        st.note(SKIPPED)
        rows.append(st)
    return rows
