"""Windows triage packages from Collect-WindowsTriage.ps1 (github.com/bayanilla/powershellForensicsScript).

A package is one folder (or the same folder inside a ZIP) per computer:

    Manifest.json              Computer (the NetBIOS name), StartedUTC/FinishedUTC, Profile, ...
    Snapshots/Addresses.json   Get-NetIPAddress: InterfaceIndex, InterfaceAlias, IPAddress, PrefixLength
    Snapshots/*.json           processes, connections, DNS cache, ... (Full profile only)
    EventLogs/00001-Security.evtx   native copies of the event logs (unless -NoEvtx)
    EventLogs/00001-Security.jsonl  the same events rendered as text
    Artifacts/, Summary.html

CTS reads two things from it: the .evtx files, which go to Hayabusa (evtx.py), and the computer's own
addresses, which tie the Windows host names in Hayabusa's alerts to the IP addresses in network
telemetry (winlogs.py). Everything else in the package is evidence for people, not telemetry, and is
left out of the analysis. The addresses are those at collection time; the ``EventLogs`` profile takes
no snapshots, so its packages carry no addresses.
"""
from __future__ import annotations

import ipaddress
import json
import os
from dataclasses import dataclass, field

MANIFEST = "Manifest.json"
ADDRESSES = os.path.join("Snapshots", "Addresses.json")
MAX_JSON = 64 * 1024 * 1024


@dataclass
class Package:
    root: str
    computer: str
    collected: str = ""                      # FinishedUTC (else StartedUTC) of the collection
    profile: str = ""
    addresses: list[dict] = field(default_factory=list)   # {"ip", "interface", "prefix"}
    rendered_only: list[str] = field(default_factory=list)  # rendered event exports with no .evtx copy


def _load_json(path: str):
    try:
        if os.path.getsize(path) > MAX_JSON:
            return None
        with open(path, encoding="utf-8-sig", errors="replace") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def is_manifest(path: str) -> bool:
    if os.path.basename(path) != MANIFEST:
        return False
    data = _load_json(path)
    return isinstance(data, dict) and bool(data.get("Computer")) and "Results" in data and "ScriptSHA256" in data


def _usable(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    return not (a.is_loopback or a.is_link_local or a.is_unspecified or a.is_multicast)


def read_package(manifest_path: str, files: set[str]) -> Package | None:
    data = _load_json(manifest_path)
    if not isinstance(data, dict) or not data.get("Computer"):
        return None
    root = os.path.dirname(manifest_path)
    pkg = Package(root=root, computer=str(data["Computer"]).strip(),
                  collected=str(data.get("FinishedUTC") or data.get("StartedUTC") or ""),
                  profile=str(data.get("Profile") or ""))
    rows = _load_json(os.path.join(root, ADDRESSES))
    if isinstance(rows, dict):
        rows = [rows]                    # ConvertTo-Json writes one row as an object
    seen = set()
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        ip = str(row.get("IPAddress") or "").strip()
        if not ip or ip in seen or not _usable(ip):
            continue
        seen.add(ip)
        pkg.addresses.append({"ip": ip.split("%")[0], "interface": str(row.get("InterfaceAlias") or ""),
                              "prefix": row.get("PrefixLength")})
    logs = os.path.join(root, "EventLogs") + os.sep
    stems_with_evtx = {os.path.splitext(p)[0] for p in files if p.startswith(logs) and p.lower().endswith(".evtx")}
    pkg.rendered_only = sorted(p for p in files if p.startswith(logs) and not p.lower().endswith(".evtx")
                               and os.path.splitext(p)[0] not in stems_with_evtx)
    return pkg


def split(paths: list[str]) -> tuple[list[str], list[Package], list[str]]:
    """``paths`` without the triage packages' non-telemetry files, the packages found, and those files.

    Only a package's ``EventLogs/*.evtx`` stay among the inputs (evtx.py hands them to Hayabusa)."""
    roots = {}
    files = set(paths)
    for p in paths:
        if is_manifest(p):
            pkg = read_package(p, files)
            if pkg:
                roots[pkg.root + os.sep] = pkg
    if not roots:
        return paths, [], []
    keep, dropped = [], []
    for p in paths:
        root = next((r for r in roots if p.startswith(r)), None)
        if root is None:
            keep.append(p)
            continue
        rel = p[len(root):]
        if rel.startswith("EventLogs" + os.sep) and rel.lower().endswith(".evtx"):
            keep.append(p)
        else:
            dropped.append(p)
    return keep, list(roots.values()), dropped


def host_addresses(packages: list[Package]) -> list[dict]:
    """One row per (computer, address) for winlogs.py."""
    return [{"computer": pkg.computer, "short": pkg.computer.lower().split(".")[0], "ip": a["ip"],
             "interface": a["interface"], "collected": pkg.collected, "package": os.path.basename(pkg.root)}
            for pkg in packages for a in pkg.addresses]
