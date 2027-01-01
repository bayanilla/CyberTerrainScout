# Explorer

`explorer.html` is written with every run: a single offline file that opens in Chrome or Edge 80+,
Firefox 113+ or Safari 16.4+. The upload page links it from each results page; you can also open
the file directly.

## Views

The view switcher offers:

- **3D** (the default where WebGL 2 works). Each subnet is a platform and each host a pillar whose
  height is its risk score. Risky paths and the most significant outside addresses, on an arc
  overhead, are drawn. Drag to rotate, right-drag or Shift-drag to pan, middle-drag to move the
  picture up or down, scroll to zoom.
- **Flat** (the 2 key; `explorer.html?2d` always opens flat).
- **Attack paths**, the most likely ways in drawn like a transit map (internet origin, entry, first
  and second pivot). **Simulate fix** shows how much path risk fixing or isolating one host would
  remove; nothing on the network changes.
- **Timeline** (the I key, or `explorer.html#timeline`), in two layouts:
  - **Flat** (the default; F inside the Timeline). An activity strip over the whole run shows flows per
    stretch of time by kind (to/from an alert or indicator address, between subnets, outbound, inbound,
    blocked, internal) with a tick for each event; drag on it, or across the rows, to zoom into a stretch
    (Ctrl or Alt + scroll zooms, Shift + scroll moves in time, + / − / arrow keys, 0 for the whole run).
    Below it each host or outside address has a row: the ones with alerts, indicator lookups or flagged
    AWS calls first, in the order they first got involved, then the busiest of the rest. A row's flows
    are bars coloured by the most telling kind, and its events are markers (◆ IPS alert, outline when
    blocked; ● indicator lookup; ■ flagged AWS call). Hover a bar for its flows and peers; click a row's
    name to list only its events, double-click it to open the host. The filter box narrows rows and
    events to a host, address or text. The **event table** under the chart lists the events in the
    stretch shown (or all of them), with time, time since the first event, kind, status, source,
    target and what happened; it sorts by any column, follows the filters, and **Export CSV** saves
    what it lists. Clicking an event in the table finds it on the chart and the reverse.
    Windows event log alerts read from a Hayabusa timeline ([WINDOWS_LOGS.md](WINDOWS_LOGS.md)) are ▲
    markers coloured by level, on the row of the host the computer was tied to, or on a row of their
    own for a computer with no address; each lists its rule's author. A level menu hides the lower
    levels (informational alerts are hidden at first). A run of Windows logs alone still has a Timeline.
    At most 3,000 Windows alerts are drawn, the highest levels first; the header says when there are more.
  - **3D tunnel** (T inside the Timeline; needs WebGL 2), a tunnel through time where every flow is a
    chord at the moment it happened, with alerts as rings and indicator lookups as dots. Kept as an
    overview. The browser remembers the layout last chosen.
- **Investigate** (the N key, **Investigate from here** on a host's panel, or
  `explorer.html#investigate=10.0.1.10`), an investigation graph that grows outward from one lead.
  Each entity (host, outside address, service, finding, CVE, IPS alert, indicator domain, source article,
  subnet) is an icon and each arrow says how two are connected, such as "IPS alert :443" or "tracked
  as". Click an entity for its properties and the pivots it offers (who reached this host, the hosts
  with this CVE, where an alert came from); double-click runs its next pivot. Pivots are checkboxes:
  unchecking one takes back what it added and whatever was pivoted to from there, while entities a
  still-checked pivot also reached stay. The start host's outside addresses (who reached it from
  outside, where it connects out) and what was pivoted to from them open to its left; everything else
  opens to its right. Tree, Radial and
  Organic layouts; type a host, IP, CVE or domain at the top to start a new case. Pivots read only
  the report's own data; nothing is looked up online.
- **Scanners** (the S key, or `explorer.html#scanners`; `#scanners=203.0.113.9` opens one address), the
  aggressive scanners report: every outside address that touched more than 50 distinct hosts, whatever
  the outcome, the way many SOCs keep it as a SIEM search. The button is always there; when no outside
  address touched more than 10 hosts, the view says so and what the limit is instead of an empty map.
  Three parts:
  - a **world heat map** shading each country, from pale yellow through orange to deep red, by how many of the listed source addresses are there
    (the firewall's Palo Alto Source Country, else [IPinfo Lite](IPINFO.md)), with the countries listed beside it. Countries too small for
    the outlines are dots. Click a country to list only its addresses. Addresses with no country logged
    are counted under the map; with neither Palo Alto country columns nor IPinfo Lite there is no map.
  - the **summary**, one row per address, worst first (most hosts touched, then most connections let
    through): country, network (the owner of the address, from IPinfo Lite), hosts touched, ports tried (the busiest named), connections, allowed (and how many
    were answered), blocked, first and last seen. Click a column heading to sort, a row to see its
    connections.
  - the **connections**, one row per session, in time order: time, source, country, destination, port,
    protocol, action (allowed, blocked, or refused by the host), bytes sent and received. Sort by any
    column heading (time, destination host, action...), show only allowed or blocked, or filter by a
    destination or port. A destination that is one of the Explorer's hosts is a link that opens it; one
    logged under its public address opens the host it is translated to.

  The **More than N hosts** box changes the limit, down to 10, without analyzing again. Both tables
  export as CSV with what is shown. The run folder also has `aggressive_scanners.csv` and
  `aggressive_scanner_connections.csv` (every connection, not only the page's share) at the run's limit,
  50 unless set with `--aggressive-min-hosts`.

**Search** (after Scanners) opens the run's [Search page](SEARCH.md), starting with the host you have open
(`index=flows (src_ip=… OR dst_ip=…)`). It needs Cyber Terrain Scout running; in an `explorer.html` opened
from a folder the button is greyed out and says so.

## Pin to case

Opened through Cyber Terrain Scout for an analysis that belongs to an open investigation, the Explorer can keep
leads on the case. **Pin to case** is on a host's panel and on the selected entity in Investigate
(an outside address, indicator domain, source article, CVE, IPS alert with the first time it was seen, AWS
identity or access key, flagged AWS call). In the Timeline, clicking an alert, an indicator lookup or a
flagged AWS call offers to pin it with its time, so it goes on the case's incident timeline; in the flat
layout, tick events in the event table and **Pin to case** pins them all with one reason. Each pin
asks for an optional reason and says "Pinned to VS-2026-001" when it is kept. Flows are drawn as
lines and can't be pinned one by one. The file opened from disk, a reopened report and a closed case
have no pin controls.

## Hosts and peers

Click a host, or pick it from the host list (grouped by subnet, riskiest first), and the camera
flies to it. The left side shows outside addresses that exchanged traffic with it; the right side
shows internal peers with an estimated likelihood that a compromise could spread there. The panel
lists every recorded IP with session counts and connection tuples. **Focus** pivots to a peer; Esc
or **← All hosts** goes back. The **gear** at the top right (in every view, and on every Scout page) holds **Help**, which explains the current view (the **?** key does too), and the **Theme**. Deep links work:
`explorer.html#host=10.0.1.10`.

**Find host, IP, CVE** (the box above the host list, or `/`) matches a host's name, IP, OS, network,
findings and CVEs. Type an IP and it also finds every host that exchanged traffic with that address,
whether it is outside (north/south) or internal (east/west). A full address matches exactly, a partial
one from its start (`198.51.100.`), and `198.51.100.0/24` matches a range. Hosts found this way show
the address in cyan under their name (for example `↔ N/S 198.51.100.65 +152`, meaning 152 more matches).
Clicking one opens its card with the list already filtered to that address.

On busy hosts the page keeps only the top 2,000 outside addresses and peers per host
(`CTS_EXPLORER_LIST_CAP`). Opened through
Cyber Terrain Scout (a run, or **Open report**), the search also asks Cyber Terrain Scout to search every host's full lists,
so an address in the part left out is still found. Opened straight from disk, the list says when the
search may have missed hosts because of that cut.

## Large runs

On busy networks each host keeps its top 2,000 outside addresses and internal peers in the page
(`CTS_EXPLORER_LIST_CAP`; a lower number, such as 200, makes a smaller file and an analysis that
needs less memory). A host's lists are unpacked when the host is opened, not when the page opens;
counts use the full lists, and the upload page loads a host's full lists when you click it. Very
large reports may need Firefox or Safari; see [Configured limits](LIMITS.md).

Drawing limits keep large runs responsive; [Methods](../METHODS.md#explorer-drawing-and-sampling)
explains what is drawn and how the likelihood is estimated.
