# Configured limits

Numeric bounds in one place. Each row names where the value is set; change it there.

| Boundary | Limit | Meaning | Set in |
| --- | ---: | --- | --- |
| Upload size | 1,024 MB | per upload; `serve --max-upload-mb` | `cts/web/server.py` |
| Upload chunk | 64 KB | uploads stream to disk in chunks | `cts/multipart.py` |
| `.gz` expansion | 200× | of compressed size, minimum 256 MB; `CTS_MAX_GZ_BYTES` | `cts/parsers/_util.py` |
| ZIP/TAR bundles | 4 levels, 10,000 entries, 16 GiB | archives inside archives (the outermost counts as 1); entries read across all bundles in a run (archives inside and folders count); bytes actually unpacked across the run (declared sizes are not trusted). An entry over a limit is skipped and listed in the technical report and results.json; `CTS_ARCHIVE_MAX_DEPTH`, `CTS_ARCHIVE_MAX_MEMBERS`, `CTS_ARCHIVE_MAX_BYTES` change them | `cts/bundle.py` |
| Indicator check of every file | 200×, 4 deep, 10,000 files | what one input file may expand to (the `.gz` allowance, over all its archives and compression), layers of archives, and files read inside it; a zip inside another file is read in memory up to 256 MB | `cts/anyfile.py` |
| Indicator hit lines | 200,000 | matching lines per file read for related hosts (the rest are counted) | `cts/ioc_archive.py` |
| Parser batch | 100,000 | records per Parquet batch | `cts/store.py` |
| Native readers | on | DuckDB parses ordinary Zeek conn logs and Palo Alto CSV; `CTS_NATIVE_READERS=0` uses the Python parsers for everything | `cts/parsers/native.py` |
| Explorer lists | 2,000 | outside addresses and internal peers kept per host in `explorer.html`; counts always use the full lists; `CTS_EXPLORER_LIST_CAP` (200 makes a much smaller file and uses less memory) | `cts/explore.py` |
| Parse workers | 1 per CPU | at most one per input file and one per GiB of the memory ceiling; inputs under 64 MB use one process; `CTS_PARSE_WORKERS` | `cts/normalize.py` |
| De-duplication skew | 2 s | cross-sensor match window; `--dedup-skew` | `cts/store.py` |
| Scan window | 7 days | telemetry before/after a host's scan; `--scan-window-days` | `cts/cli.py` |
| Blast-radius depth | 2 hops | `--hops` | `cts/cli.py` |
| Large upload | 20 MB | upload size counted as a post-contact lead | `cts/correlate.py` |
| DuckDB memory | 60% | of usable RAM, ≤80% of free RAM, keeping 25% (≥1.5 GiB); `CTS_DUCKDB_MEMORY` | `cts/resources.py` |
| DuckDB threads | 1 per GiB | of DuckDB memory, up to usable CPUs; `CTS_DUCKDB_THREADS` | `cts/resources.py` |
| DuckDB spill | 80% | of the working disk's free space; `CTS_DUCKDB_MAX_TEMP` | `cts/resources.py` |
| Concurrent analyses | 1 | per process; `CTS_MAX_JOBS` | `cts/resources.py` |
| Article previews | 60 | pages per run, 800 KB each | `cts/article_preview.py` |
| Article briefs | 20 | articles per run, 18,000 characters each | `cts/article_brief.py` |
| Assistant context | 150 | findings for hosted providers; 10 for `local` | `cts/llm.py` |
| Assistant history | 20 | conversation turns kept | `cts/llm.py` |
| Hostile activity diagram | 40 | nodes | `cts/diagram.py` |
| Explorer focus | 24 / 400 | labeled / drawn peers per side | `cts/static/explorer.js` |
| Explorer IP list | 8 / 20 | preview rows / rows per page | `cts/static/explorer.js` |
| Explorer host lists in the page | 200 / 1,000 / 20 | outside addresses and internal peers kept per host / outside addresses with IPS alerts kept even past 200 / rows with connection examples when a list is cut (counts use the full lists; the upload server sends the full lists from `normalized/explorer_contacts.parquet`) | `cts/explore.py` |
| Address index in the page | 25,000 / 50 / 200 / 2,000 | index rows carried in explorer.html (`CTS_EXPLORER_ADDRESS_ROWS`; more are searched through the upload server) / matches listed under the hosts / matches the server returns / rows on an address's card | `cts/explore.py`, `cts/store.py` |
| Explorer data in the browser | 1 GB / ~512 MB | unpacked report data a page will open / what Chrome and Edge can hold as text (use Firefox or Safari beyond it) | `cts/static/vf_data.js` |
| Explorer data read back | 2 GB | unpacked Explorer data in a saved page (Open report, Compare) | `cts/explore.py` |
| Explorer overview | 2,000 / 200 / 48 | hosts (riskiest) / risky paths / outside addresses drawn | `cts/explore.py`, `cts/static/explorer.js` |
| Attack paths | 9 | ranked lines | `cts/static/attackpaths.js` |
| Timeline | 20,000 | flows drawn; 200 alerts, 400 indicator lookups | `cts/explore.py` |
| Explainer note | 15 s | the Help note (gear menu, or the **?** key) opens by itself when a view opens | `cts/static/explorer.js` |
| Aggressive scanners | 50 / 10 / 2,000 / 200,000 / 25,000 | hosts touched to be listed (`--aggressive-min-hosts`) / lowest limit the Scanners view offers / addresses carried / connections carried in the page, all addresses / per address (the CSV files in the run folder have every connection) | `cts/aggressive.py` |
| Scanner detection | 100 / 70% / 200 | address/port pairs tried / sessions failed / scanners listed | `cts/scanners.py` |
| One-way sensor warning | 2% / 500 | sessions with any answer / minimum sessions | `cts/scanners.py` |
| Packet-loss warning | 1% | Zeek's estimated capture loss | `cts/report.py` |
| Branding name | 40 | characters before "Cyber Terrain Scout" | `cts/branding.py` |
| Branding logo | 512 KB, 2,048 px | file size, longest side | `cts/branding.py` |
| Report network name | 60 | characters | `cts/runname.py` |
| Compare upload | 64 MB | Indicator lists added on the Compare page | `cts/web/compare_page.py` |
| Compare hosts | 12 / 1,000 | related hosts per report drawn on the page / per CSV cell (`comparison.json` has all) | `cts/compare.py` |
| Compare folder search | 4 levels | how deep `cts compare FOLDER` looks for report folders | `cts/compare.py` |
| Earlier comparisons | 12 | listed on the Compare page (all are kept) | `cts/web/compare_page.py` |
| All-networks Explorer | 3,000 / 3,000 / 300 / 80 | hosts / links / risky paths / outside addresses drawn over all compared reports | `cts/combine.py` |
| All-networks host cards | 24 / 24 / 6 / 12 | outside addresses / peers / two-hop hosts per card; hosts beamed per outside address (each report's Explorer has all) | `cts/combine.py` |
