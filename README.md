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

**Indicator matches:** every run is checked against Scout's own curated indicator list (IP addresses, domains and file hashes from public threat reports) and any indicator list you add. Matches show in the reports and the Explorer with the list they came from and their sources. A match is a lead to check, not proof of compromise. You can skip the built-in list under Options; see [Indicator list](METHODS.md#indicator-list).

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

## Documentation

| I want to… | Start here |
| --- | --- |
| Install and run the first sample | [Getting started](docs/GETTING_STARTED.md) |
| Decide what I can conclude from a finding | [Reading results](docs/READING_RESULTS.md), [methods reference](METHODS.md) |
| Work with several sites or investigate a host | [Compare reports](docs/COMPARE.md), [Explorer](docs/EXPLORER.md) |
| Check deployment, data handling or limits | [Architecture](ARCHITECTURE.md), [limits](docs/LIMITS.md), [troubleshooting](docs/TROUBLESHOOTING.md) |
| Understand optional assistant features | [Security Assistant](docs/SECURITY_ASSISTANT.md) |
| Check or update country and network data | [IPinfo Lite](docs/IPINFO.md) |
| Contribute or maintain the project | [Development](DEVELOPMENT.md), [local API](API.md), [engine](docs/ENGINE.md), [changelog](CHANGELOG.md) |

## License

Cyber Terrain Scout is available under the [PolyForm Noncommercial License 1.0.0](LICENSE). If you are evaluating it for a business or planning any commercial use, confirm permission with the project owner before proceeding. This summary does not change the license. See [third-party notices](THIRD_PARTY_NOTICES.md) for separately licensed components.

IP address data powered by [IPinfo](https://ipinfo.io). The IPinfo Lite database in the image and release files is licensed
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/), not PolyForm. Scout never downloads
updates unless you turn that on; see [country and network data](docs/IPINFO.md).
