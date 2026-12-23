# Windows event logs (Hayabusa)

CTS does not read Windows `.evtx` files, and does not run or ship any Windows log tool. You run
[Hayabusa](https://github.com/Yamato-Security/hayabusa) (Yamato Security, free, no license key) on the
event logs yourself, on any computer, and add the timeline it writes to the run. CTS reads that
timeline into DuckDB-ready tables, ties each Windows computer to its IP address, and adds a section
to the technical report. Nothing in CTS changes for people who never use it.

## 1. Run Hayabusa on the event logs

Download the release for your system from the
[Hayabusa releases page](https://github.com/Yamato-Security/hayabusa/releases) (it includes the
detection rules), unzip it, and run it on the folder of `.evtx` files:

```sh
hayabusa dfir-timeline -d <folder of .evtx> -t jsonl -p super-verbose -w -U -O -o timeline.jsonl
```

| Option | Why |
|---|---|
| `-t jsonl` | one alert per line (CSV and `-t json` are read too) |
| `-p super-verbose` | the output profile that includes the rule author (`RuleAuthor`), see below |
| `-w` | no interactive rule wizard |
| `-U -O` | UTC times in ISO 8601, like the network logs |

Add `-m low` to leave out informational alerts for a faster, smaller timeline; the default keeps them,
and they include logons and Sysmon network connections, which tie Windows events to network flows.
On a network without internet access, carry the release zip across; its rules are inside, and
`update-rules` is not needed.

## 2. Add the timeline to the run

Put `timeline.jsonl` with the other evidence (network logs, scans, triage packages), on the upload
page or on the command line:

```sh
python -m cts analyze timeline.jsonl conn.log scan.nessus WS01-20261210/ -o out/
```

A run can be a Hayabusa timeline alone. `.evtx` files given to CTS directly are listed in the inputs
table with a note that says to run Hayabusa, and are otherwise left out.

## Windows triage packages

A package from `Collect-WindowsTriage.ps1` ([powershellForensicsScript](https://github.com/bayanilla/powershellForensicsScript))
can be added as it is (the folder, or its ZIP). CTS reads the computer name (`Manifest.json`) and its
addresses (`Snapshots/Addresses.json`, Full profile only) to tie the Windows host names in Hayabusa's
alerts to the IP addresses in network telemetry that has no host names. The rest of the package is
evidence for people and is left out of the analysis; its `EventLogs/*.evtx` copies are the files to
run Hayabusa on.

A computer is tied to an address, in this order: its triage package's address list, the vulnerability
scanner's host name for an address, then the local address of its own Sysmon network connections.
Names are compared without the domain (`WS01.corp.local` = `WS01`). The package's addresses are those
at collection time; a laptop on DHCP may have had another address during the incident.

## What you get

- `normalized/win_detections.parquet` (and `.csv`): every alert, with time, computer, its address in
  CTS, level, rule title and author, MITRE ATT&CK tags, the addresses and ports the event names, and the
  event's details as JSON.
- `normalized/win_hosts.parquet`: each computer, its address and how it was found, alerts per level.
- `normalized/win_addresses.parquet`: the triage packages' address lists.
- `normalized/WINDOWS_LOGS.md`: what every column means, with DuckDB queries.
- A "Windows event logs (Hayabusa)" section in the technical report, and `windows_logs` in `results.json`.

The Explorer does not show Windows alerts yet.

## Licenses

Hayabusa itself (Reciprocal Public License 1.5 from 4.5.2, AGPL-3.0 before) is never part of CTS:
CTS only reads the file it writes. Its detection rules are under the
[Detection Rule License 1.1](https://github.com/Yamato-Security/hayabusa-rules/blob/main/LICENSE.md),
which asks that alerts based on a rule keep the rule's author; CTS keeps `rule_author` with every alert
and shows it in the report. Keep it when you pass alerts on.
