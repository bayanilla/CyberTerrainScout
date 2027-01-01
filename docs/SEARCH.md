# Search

Every analysis has a **Search** page: a search box over the logs the run saved, with a pipe syntax
modelled on Splunk's search language where the two overlap. Open it from the row of links at the top
of a run's Results page (Results · Explorer · Search · Investigation), or from the **Search** button
after Scanners in the Explorer, which starts the search with the host you have open. The Search page's top bar matches the Explorer's (no theme bar; it keeps the theme chosen on the other pages):
the Explorer's view buttons (Flat, 3D, Timeline, Investigate, Scanners) each open the Explorer at that view, with
Search as the current one, and links under the page name go back to the Results page and the investigation.

```
index=flows src_ip=10.* dst_ip!=10.* | stats sum(bytes_out) as bytes_out count by src_ip dst_ip | sort -bytes_out | head 5
```

On the ARTEX sample that search puts the 1.42 GB upload from portal01 (10.50.1.10) to 167.88.172.97 at
the top.

Search runs on this machine, on the run's own files in `normalized/`: nothing is indexed, copied or
sent anywhere. It needs Cyber Terrain Scout running (`cts serve`). An `explorer.html` opened straight
from a folder still has every Explorer view, but its Search button is greyed out and says why.

## Indexes

`index=` picks one of the run's data sets. Without it, a search looks in `flows`. The chips under the
search box show which ones this run has, and why a usual one is missing.

| Index | What it holds | From |
| --- | --- | --- |
| `flows` | Connections from every traffic log (Zeek, Palo Alto, Cisco, Juniper, F5, AWS VPC flow logs, Defender, ...), with the common fields: `_time src_ip src_port dst_ip dst_port proto action established bytes_out bytes_in app src_zone dst_zone source` | `normalized/flows.parquet` (or `flows.csv`) |
| `alerts` | IPS/IDS alerts: `_time src_ip dst_ip dst_port signature severity action source` | `normalized/threats.csv` |
| `findings` | Vulnerability scan findings: `host_ip hostname os port proto service plugin_id plugin_name severity cvss cves ...` | `normalized/findings.csv` |
| `zeek` | Zeek records other than connections (dns, http, ssl, files, notice and any custom log): `_time stream uid src_ip dst_ip source` plus every field of the stream, by its Zeek name (`query`, `uri`, `user_agent`, `server_name`, ...) | `normalized/zeek_events.jsonl` |
| `zeek_conn` | Zeek connection logs with every field: `uid`, `duration`, `conn_state` (SF, S0, REJ, ...), `history`, `orig_bytes`, `resp_bytes`, `service`, ... The addresses and ports are `src_ip src_port dst_ip dst_port`. | `normalized/zeek_conn.parquet` |
| `paloalto` | Palo Alto CSV exports with every column, named after the header in lower case with `_` (`rule`, `source_user`, `category`, `session_end_reason`, `threat_content_name`, ...). The addresses and ports are `src_ip src_port dst_ip dst_port`; values are text. | `normalized/paloalto.parquet` |
| `ot` | Industrial protocol records | `normalized/ot_events.jsonl` |
| `linux_syslog`, `linux_auth`, `linux_audit_events`, ... `win_detections`, ... | The Linux and Windows host log tables, when the run read them | `normalized/<name>.parquet` |

`zeek_conn` and `paloalto` are new full copies: the readers keep only the common fields in `flows`, so
these keep the rest for searching. They take extra disk space on large logs, about as much as the
input. They are written with the run's other full copies, so `--no-normalized-copies` (or
`CTS_NORMALIZED_COPIES=0`) leaves them out too. Palo Alto syslog lines (no header row) keep only the
common fields. Other log types (AWS VPC, F5, Cisco, Juniper, ...) are searchable under `flows` with
the common fields.

Times are UTC. The time picker beside the search box limits any index that has times (`_time`).

## Example searches

| To find | Search |
| --- | --- |
| The biggest uploads from your hosts to outside addresses | `index=flows src_ip=10.* dst_ip!=10.* \| stats sum(bytes_out) as bytes_out count by src_ip dst_ip \| sort -bytes_out \| head 5` |
| Traffic to one address, per hour | `index=flows dst_ip=167.88.172.97 \| stats count sum(bytes_out) as bytes_out by _time span=1h` |
| SSH and WinRM between internal hosts | `index=flows src_ip=10.0.0.0/8 (dst_port=22 OR dst_port=5985) \| stats count by src_ip dst_ip dst_port` |
| Hosts that reached many addresses | `index=flows \| stats dc(dst_ip) as targets by src_ip \| where targets > 50 \| sort -targets` |
| Which hosts the alerts were about | `index=alerts \| stats count values(signature) as signatures by dst_ip \| sort -count` |
| The most common web user agents | `index=zeek stream=http \| top limit=10 user_agent` |
| DNS lookups, newest names first | `index=zeek stream=dns query=* \| table _time src_ip query \| sort -_time` |
| Connections refused or never answered | `index=zeek_conn (conn_state=S0 OR conn_state=REJ) \| stats count dc(dst_ip) as hosts by src_ip \| sort -count` |
| Firewall traffic by rule | `index=paloalto \| stats count by rule action \| sort -count` |
| Palo Alto threat entries | `index=paloalto type=THREAT \| table _time src_ip dst_ip rule threat_content_name severity` |
| High and critical scan findings | `index=findings severity>=3 \| table host_ip hostname port plugin_name cves` |

`findings` uses Nessus severity numbers: 0 info, 1 low, 2 medium, 3 high, 4 critical.

## Filters

The part before the first `|`:

- `field=value`, `field!=value`. Text matches ignore case. `*` is a wildcard (`src_ip=10.50.*`,
  `user_agent=*curl*`); `field=*` means the field has a value. Put a value with spaces or symbols in
  double quotes.
- An IPv4 range: `src_ip=10.50.0.0/16`.
- `field>value`, `<`, `>=`, `<=` compare numbers (and times on `_time`).
- `AND` (or nothing), `OR`, `NOT`, parentheses.
- A bare word matches any text field that contains it: `index=flows 167.88.172.97`.

`field!=value` leaves out rows where the field is empty; `NOT field=value` keeps them, as in Splunk.

## Commands

| Command | Example |
| --- | --- |
| `stats` | `stats count by dst_port`; functions `count`, `count(f)`, `dc(f)`, `sum(f)`, `avg(f)`, `min(f)`, `max(f)`, `values(f)`, `earliest(f)`, `latest(f)`, each with an optional `as name`; `by _time span=1h` counts per hour (`s`, `m`, `h`, `d`) |
| `table` | `table _time src_ip dst_ip signature` (wildcards: `table src_*`) |
| `fields` | `fields src_ip dst_ip`, `fields - source` |
| `sort` | `sort -count`, `sort 10 -bytes_out, dst_ip` |
| `head` | `head 20` (10 by default) |
| `top`, `rare` | `top limit=5 dst_port`, `top user_agent by src_ip` (with `count` and `percent`) |
| `where` | `where bytes_out > 100000000`, `where peers > 3 AND app="ssl"`, `where like(uri, "%/admin%")`, `where cidrmatch("10.0.0.0/8", src_ip)`, `isnull(f)`, `isnotnull(f)` |
| `rename` | `rename src_ip as source` |
| `dedup` | `dedup src_ip dst_ip` (the earliest row of each) |
| `search` | a later filter: `... | stats count by src_ip | search count>100` |

Other Splunk commands (`eval`, `timechart`, `rex`, `join`, `lookup`, ...) are refused with a message
that says what is supported. The page shows at most 1,000 rows; **Export CSV** gets up to 100,000.

## The page

- **Search in** chips switch the index. **Fields** lists the index's fields; click one for its top ten
  values, and a value to add it to the search.
- **Starter searches** for the index shown; **Saved searches** and **Recent** are kept in this browser.
- Results: **Statistics** for `stats`, `top` and `rare`, with **Events** showing the first matching
  records; otherwise **Events**. **SQL** shows the DuckDB query the search ran, so you can check it or
  run it yourself with the DuckDB CLI on the files in `normalized/`.
- Click a value for **Add to search** or **Exclude from search**; an address also offers **Search this
  address**, **Open in Explorer** and, for a run in an open investigation, **Pin to** the investigation.
  Addresses of the run's hosts show the host name under them.

## API

`GET /runs/<id>/search.json?q=<search>&from=<UTC time>&to=<UTC time>` answers JSON: `columns`, `rows`,
`truncated`, `matched` (rows the filters matched), `transforming`, `event_columns` and `events` (a
sample of matching rows for `stats`), `sql`, `note`, `seconds`; a search that can't run gets 400 with
`error`. `search.csv` takes the same parameters, and `search-fields.json` lists the indexes, their
fields and time ranges. See [API.md](../API.md).

Splunk is a trademark of Splunk LLC. Cyber Terrain Scout is not affiliated with Splunk; the search
syntax follows the parts of its search language that analysts use most, and is implemented here from
scratch on DuckDB.
