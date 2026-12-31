# Cyber Terrain Scout

[Español](README.es.md)

**Prioritize vulnerabilities using the network activity your sensors actually recorded.**

Cyber Terrain Scout is a local workbench for security analysts and system owners. Give it existing network logs and, optionally, a Nessus export. It brings the evidence together so you can see which vulnerable services were reached, where the traffic came from, and what to investigate next. It does not scan or contact the hosts in your data.

**Example:** Two servers have the same vulnerability. Your sensors recorded a connection reaching the affected service on only one. Start your review there, then check whether the second server was actually covered by your sensors. A connection is not proof of exploitation.

## See an example before installing

The example uses synthetic data. Start with the screenshots or download the repository and open the sample HTML files in your browser. GitHub's file viewer is not the interactive Explorer.

- [Executive summary](example_output/executive_summary.md): priorities and context to share with system owners.
- [Technical report](example_output/technical_report.md): supporting observations and coverage gaps.
- [Explorer screenshot](screenshots/explorer_current_overview.jpg) and [sample Explorer HTML](example_output/explorer.html): inspect hosts, timelines, and evidence. See the [Explorer guide](docs/EXPLORER.md) for what standalone and app-backed views can show.

[![Explorer overview showing the sample network in 3D](screenshots/explorer_current_overview.jpg)](screenshots/explorer_current_overview.jpg)

**Explorer:** review hosts and their connections.

[![Explorer Timeline in the flat layout: an activity strip, host rows and the event table, on the ARTEX sample](screenshots/explorer_timeline_flat.jpg)](screenshots/explorer_timeline_flat.jpg)

**Timeline:** read an incident in time order. An activity strip covers the whole run; drag on it to zoom into a stretch. Below it, each host or outside address has a row, with the ones involved in alerts or indicator lookups first, in the order they got involved. Its traffic shows as bars and its events as markers. Windows event log alerts from Hayabusa output get markers on their host's row too. The event table under the chart follows the time shown and the filters, sorts, exports to CSV and pins events to a case. The 3D time tunnel is still available as a toggle.

**Country codes:** when Palo Alto logs carry the firewall's Source and Destination Country, each outside address shows its two-letter country code on the map and in host lists, and the full name appears in its details. Nothing is looked up online.

[![Explorer Scanners view: a world heat map of scanner source addresses per country, the worst-first summary and the start of one address's connections](screenshots/explorer_scanners.jpg)](screenshots/explorer_scanners.jpg)

**Scanners:** the aggressive scanners report lists every outside address that touched more than 50 hosts, whether its connections were allowed or blocked. A world heat map shades each country by how many of those addresses came from it, and clicking a country narrows the list. The summary puts the worst first, with country, hosts touched, ports tried, allowed and blocked counts, and first and last seen. Click an address to list its connections in time order (time, destination and port, action, bytes sent and received). You can sort them by time, host or action, or show only allowed or only blocked. Click one of your hosts to open it in the Explorer. You can change the limit on the page, and both tables export to CSV. The screenshot uses the telemetry sample with made-up scanners added.

[![Search page: an upload search on the ARTEX sample, with the 1.42 GB upload from portal01 at the top](screenshots/search_page.jpg)](screenshots/search_page.jpg)

**Search:** every analysis has a Search page (Results · Explorer · Search), and the Explorer has a Search button after Scanners that starts with the host you have open. Type searches in a pipe syntax modelled on Splunk's search language: filters with wildcards, `!=`, `AND OR NOT` and address ranges, then `stats`, `table`, `sort`, `head`, `top`, `rare`, `where`, `rename` and `dedup`. `index=` picks the data: `flows` (every traffic log), `alerts`, `findings`, `zeek` (DNS, HTTP, TLS and other Zeek records with their own fields), `zeek_conn` (every Zeek connection field, such as `conn_state`, `duration` and `uid`) and `paloalto` (every column of Palo Alto CSV exports, such as `rule` and `source_user`). The SQL tab shows the DuckDB query that ran, and results export to CSV. Search reads the run's saved files on your machine, so it needs Scout running; an `explorer.html` opened from a folder can't search.

```
index=flows src_ip=10.* dst_ip!=10.* | stats sum(bytes_out) as bytes_out count by src_ip dst_ip | sort -bytes_out | head 5
index=flows src_ip=10.0.0.0/8 (dst_port=22 OR dst_port=5985) | stats count by src_ip dst_ip dst_port
index=alerts | stats count values(signature) as signatures by dst_ip | sort -count
index=zeek stream=http | top limit=10 user_agent
index=zeek_conn (conn_state=S0 OR conn_state=REJ) | stats count dc(dst_ip) as hosts by src_ip | sort -count
index=paloalto type=THREAT | table _time src_ip dst_ip rule threat_content_name severity
```

The first finds the biggest uploads from your `10.x` hosts to outside addresses, the second SSH and WinRM between internal hosts, and the fifth connections that were refused or never answered. More in the [Search guide](docs/SEARCH.md). The full Palo Alto and Zeek connection fields are saved when logs are read, so analyze older runs again to search them; `flows`, `alerts`, `findings` and `zeek` work on earlier runs that kept their normalized copies. Search is on `main` now and comes to the Docker image with the next release.

[![Executive summary with priorities and recommended actions](screenshots/executive_dark.png)](screenshots/executive_dark.png)

**Executive summary:** see what to review first.

## Run a local evaluation

1. [Install from source](docs/GETTING_STARTED.md#start-from-source), then try the bundled synthetic sample.
2. Review the prioritized findings and the supporting records in the technical report or Explorer.
3. [Check what the evidence supports](docs/READING_RESULTS.md) before acting on a finding or treating missing data as reassuring.

Packaged versions are on [GitHub Releases](https://github.com/bayanilla/CyberTerrainScout/releases): a ready-to-run image (`ghcr.io/bayanilla/cyberterrainscout`) and, for disconnected networks, image files with checksums and SBOMs. The [installation guide](docs/GETTING_STARTED.md#packaged-and-disconnected-installs) covers both a source checkout and a packaged release.

> **Local evaluation only.** The upload page has no login and can read files visible to the running process. Team names and case assignments are not authenticated identities. Do not expose the page as a shared service. Read [deployment and data handling](docs/GETTING_STARTED.md#before-you-use-real-evidence) before adding real evidence.

## Inputs and outputs

Supported inputs include Zeek, firewall and IDS logs, AWS flow and audit logs, Microsoft Defender for Endpoint exports, Linux host logs, Windows event log alerts read from [Hayabusa output](docs/WINDOWS_LOGS.md), packet captures processed offline with Zeek, Nessus scans, and supported ZIP/TAR bundles. See [supported input formats](METHODS.md#inputs-and-normalization) for exact exports and limitations. With telemetry alone, vulnerability status remains unknown. Guessed log layouts can contribute to results before review; [confirm the mapping](docs/UNKNOWN_LOGS.md) before relying on those results.

Each run produces an executive summary, a technical report, Explorer HTML, and CSV/JSON results. Optional normalized copies and other artifacts depend on run settings.

**Indicator list:** Scout does not ship an indicator list, because an offline tool can't keep one current and old addresses get reassigned. Bring your own: choose it under **Indicator list** in the options when you analyze files (or `--ioc-csv FILE`). Scout then checks the run against it and shows matches in the reports and the Explorer. A match means the data touched something on your list, not that a host was compromised.

**Internal networks:** Scout treats the usual private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` and others) as yours. If your own machines have public addresses, such as AWS elastic IPs in firewall logs, add them under **Internal networks** in the options (or `--internal-net`, once per range), or they count as outside addresses and can show up as scanners. What you type replaces the defaults, so include your private ranges too, for example `10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 203.0.113.10, 203.0.113.11`. You can paste a list separated by commas or spaces. AWS VPC flow logs usually show a machine's private address, which already counts as internal.

## Documentation

| I want to… | Start here |
| --- | --- |
| Install and run the first sample | [Getting started](docs/GETTING_STARTED.md) |
| Decide what I can conclude from a finding | [Reading results](docs/READING_RESULTS.md), [methods reference](METHODS.md) |
| Work with several sites or investigate a host | [Compare reports](docs/COMPARE.md), [Explorer](docs/EXPLORER.md) |
| Search the logs of an analysis | [Search](docs/SEARCH.md) |
| Check deployment, data handling or limits | [Architecture](ARCHITECTURE.md), [limits](docs/LIMITS.md), [troubleshooting](docs/TROUBLESHOOTING.md) |
| Understand optional assistant features | [Security Assistant](docs/SECURITY_ASSISTANT.md) |
| Check or update country and network data | [IPinfo Lite](docs/IPINFO.md) |
| Contribute or maintain the project | [Development](DEVELOPMENT.md), [local API](API.md), [engine](docs/ENGINE.md), [changelog](CHANGELOG.md) |

## License

Cyber Terrain Scout is available under the [PolyForm Noncommercial License 1.0.0](LICENSE). If you are evaluating it for a business or planning any commercial use, confirm permission with the project owner before proceeding. This summary does not change the license. See [third-party notices](THIRD_PARTY_NOTICES.md) for separately licensed components.

IP address data powered by [IPinfo](https://ipinfo.io). The IPinfo Lite database in the image and release files is licensed
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), not PolyForm. Scout never downloads
updates unless you turn that on; see [country and network data](docs/IPINFO.md).
