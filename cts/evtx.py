"""Windows event logs (.evtx): recognised and left out with a note, since CTS does not read them.

Cyber Terrain Scout reads Hayabusa's timeline output (parsers/hayabusa.py), not .evtx files. An .evtx
file among the inputs (recognised by its first bytes, ``ElfFile\\0``, not its name) is left out of the
analysis with a note that says so, rather than being read as text by the fallback reader.
"""
from __future__ import annotations

import os

from .schema import ParseStats

MAGIC = b"ElfFile\x00"
SKIPPED = ("Windows event log (.evtx) not analyzed: Cyber Terrain Scout does not read .evtx files. "
           "It reads Hayabusa timeline output (JSONL, JSON or CSV).")


def is_evtx(path: str) -> bool:
    """True for a Windows event log file (.evtx), judged by its first bytes."""
    try:
        with open(path, "rb") as fh:
            return fh.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


def skipped(paths: list[str], labels: dict[str, str] | None = None) -> list[ParseStats]:
    """One stats row per .evtx file, each with the note that says it was not read."""
    labels = labels or {}
    rows = []
    for path in paths:
        st = ParseStats(file=labels.get(path) or os.path.basename(path), fmt="evtx")
        st.note(SKIPPED)
        rows.append(st)
    return rows
