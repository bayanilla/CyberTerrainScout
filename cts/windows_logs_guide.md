# Windows event logs: table guide

Cyber Terrain Scout (CTS) read Windows event log alerts in this run and wrote them here as Parquet
tables. This file says what each table and column means, so a person, or an agent using the DuckDB
CLI, can query them without guessing.

Open them with DuckDB from this `normalized/` folder:

```sh
duckdb -c "SELECT ts, computer, level, rule_title, rule_author FROM 'win_detections.parquet' WHERE level_rank >= 3 ORDER BY ts"
duckdb          # then: CREATE VIEW win_detections AS SELECT * FROM 'win_detections.parquet'; (and so on)
```

All times are **UTC**, without a zone marker. Empty values are NULL.

## Where the rows come from

CTS does not read `.evtx` files itself. [Hayabusa](https://github.com/Yamato-Security/hayabusa)
(Yamato Security) read them, in its own container next to CTS or as a program on this computer, and
wrote one row per event that one of its detection rules matched:

```sh
hayabusa dfir-timeline -d <folder of .evtx> -t jsonl -p super-verbose -w -U -O -m informational -o timeline.jsonl
```

A Hayabusa timeline made elsewhere (JSONL, JSON or CSV, any output profile) is read the same way.
Only events a rule matched are here, not every event in the logs: Hayabusa's informational rules
cover the common ones (logons, process starts, Sysmon network connections), so a timeline at the
`informational` level is close to complete for the events that matter in an investigation.

The rules are under the [Detection Rule License 1.1](https://github.com/Yamato-Security/hayabusa-rules/blob/main/LICENSE.md),
which asks that alerts based on a rule keep the rule's author: keep `rule_author` with any alert you
pass on.

## win_detections

One row per alert.

| Column | Meaning |
|---|---|
| ts | when the event happened (UTC) |
| computer | the computer that logged the event, as Windows names it (often the full DNS name) |
| host_ip | that computer's address in CTS, when it could be linked (see win_hosts) |
| level | the rule's level: informational, low, medium, high, critical (emergency is rare) |
| level_rank | the level as a number, 0 (informational) to 5 (emergency), for sorting and filtering |
| rule_title | the detection rule's title |
| rule_author | the rule's author(s): keep this with the alert (Detection Rule License 1.1) |
| rule_id, rule_file, rule_status | the rule's ID, file name and status (stable, test, ...) |
| channel | the event log: Security, Sysmon, System, PwSh, ... (Hayabusa's short names) |
| provider | the event's provider |
| event_id, record_id | the Windows event ID and its record number in the log |
| mitre_tactics, mitre_tags | MITRE ATT&CK tactics and tags from the rule (e.g. `attack.t1021.002`) |
| other_tags | the rule's other tags |
| src_ip, src_port | the address and port the event names as the source: the client of a logon (`IpAddress`), the local end of a Sysmon network connection (`SrcIP`) |
| dst_ip, dst_port | the destination the event names (`TgtIP` of a Sysmon network connection) |
| details | the event fields Hayabusa picked for this rule, as JSON (`details->>'Cmdline'`, `details->>'TgtUser'` ...) |
| extra | the event's other fields, as JSON |
| evtx_file | the .evtx file the event came from, as Hayabusa saw it |
| source | the input file CTS read the alert from |

## win_hosts

One row per computer.

| Column | Meaning |
|---|---|
| computer | the computer name in the alerts |
| host_ip | its address in CTS, or NULL |
| linked_by | how the address was found: the Windows triage package's address list (Get-NetIPAddress at collection time), the vulnerability scanner's host name, or the local address of its own Sysmon network connections |
| is_cts_host | the address is one of the hosts in CTS's results |
| first_seen, last_seen | first and last alert |
| alerts | all alerts |
| critical, high, medium, low, informational | alerts per level (critical includes emergency) |

Names are compared without the domain and case (`WS01.corp.local` = `ws01`).

## win_addresses

The computers' own addresses from Windows triage packages (`Collect-WindowsTriage.ps1`, Full profile:
`Manifest.json` and `Snapshots/Addresses.json`). Loopback and link-local addresses are left out.

| Column | Meaning |
|---|---|
| computer | the name in the package's Manifest.json |
| ip | one of its addresses |
| interface | the network adapter |
| collected | when the package was collected (UTC); addresses from DHCP may have been different earlier |
| package | the package's folder |

## Example queries

```sql
-- the worst alerts first, with the computer's address
SELECT ts, computer, host_ip, level, rule_title, rule_author FROM win_detections
WHERE level_rank >= 3 ORDER BY level_rank DESC, ts;

-- logons from another machine (Security 4624 type 3 or 10), by client address
SELECT src_ip, computer, count(*) AS logons, min(ts), max(ts) FROM win_detections
WHERE channel = 'Sec' AND event_id = 4624 AND src_ip IS NOT NULL GROUP BY ALL ORDER BY logons DESC;

-- ATT&CK techniques seen, per computer
SELECT computer, unnest(mitre_tags) AS tag, count(*) FROM win_detections GROUP BY ALL ORDER BY 3 DESC;
```
