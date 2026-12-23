# Windows event log alerts (Hayabusa output)

CTS reads the timeline file that [Hayabusa](https://github.com/Yamato-Security/hayabusa) (Yamato
Security) writes from Windows event logs. That is the whole integration: CTS does not run, ship, call
or download Hayabusa, and does not read `.evtx` files. If you have a Hayabusa timeline, add it to the
run with your other evidence; if you don't, nothing in CTS changes.

## What CTS reads

| Hayabusa output | Read |
|---|---|
| JSONL (one alert per line) | yes |
| JSON (objects one after another, or an array) | yes |
| CSV (`Details` as `Key: value ¦ Key: value`) | yes |
| any output profile | yes; `RuleAuthor` is kept when the profile includes it |
| plain or `.gz` | yes |

Put the timeline with the other evidence (network logs, scans, triage packages), on the upload page
or on the command line:

```sh
python -m cts analyze timeline.jsonl conn.log scan.nessus WS01-20261210/ -o out/
```

A run can be a Hayabusa timeline alone. `.evtx` files given to CTS are listed in the inputs table
with a note that CTS does not read them, and are otherwise left out.

## Windows triage packages

A package from `Collect-WindowsTriage.ps1` ([powershellForensicsScript](https://github.com/bayanilla/powershellForensicsScript))
can be added as it is (the folder, or its ZIP). CTS reads the computer name (`Manifest.json`) and its
addresses (`Snapshots/Addresses.json`, Full profile only) to tie the Windows host names in the alerts
to the IP addresses in network telemetry that has no host names. The rest of the package is evidence
for people and is left out of the analysis.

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

Hayabusa is not part of CTS in any form; CTS only reads the file it writes. Hayabusa's detection rules
are under the [Detection Rule License 1.1](https://github.com/Yamato-Security/hayabusa-rules/blob/main/LICENSE.md),
which asks that alerts based on a rule keep the rule's author. CTS keeps `rule_author` with every alert
and shows it in the report; keep it when you pass alerts on.
