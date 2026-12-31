# Architecture and engineering decisions

This document explains the implementation responsibilities and tradeoffs of a local
telemetry-and-scan correlation proof of concept. It does not claim to meet a production-service
standard.

For a first evaluation, see [Getting started](docs/GETTING_STARTED.md) or [Instalación y primera prueba](docs/es/INICIO.md). This reference is for operators and technical reviewers. The local upload page is not a production multi-user service.

## Diagrams

Two draw.io diagrams in `docs/diagrams/`, each with a PNG of the same drawing in `screenshots/`. Open the `.drawio` file in draw.io
(desktop app or app.diagrams.net) to edit it, then export the PNG again.

- [Architecture](docs/diagrams/cts-architecture.drawio): inputs, the Docker image, the
  analysis chain from parsers to reports, the upload page, the Security Assistant, Compare, the run
  folder and the optional outbound connections.
- [End to end](docs/diagrams/cts-end-to-end.drawio): submitting network telemetry and a
  vulnerability scan, the analysis steps, and the results, including the error path and the
  telemetry-only branch.

![Cyber Terrain Scout architecture](screenshots/diagram_architecture.png)

Solid arrows are the analysis path, which never contacts the hosts or addresses in your data.
Dashed arrows are the only outbound connections, each tied to a feature you turn on or click;
see [outbound network use](METHODS.md#privacy-and-outbound-network-use). In Docker, everything
inside the dashed blue box runs in the container: inputs are mounted read-only, the run folder is
`/runs`, and the page is published on `127.0.0.1` only.

![Cyber Terrain Scout end to end](screenshots/diagram_end_to_end.png)

## Responsibilities

The analysis path at a glance:

```text
Folder path, Browse, upload, or command line
  → format detection by content (PCAP → Zeek logs; Filebeat export → Zeek records)
  → streaming parsers, batches of records; ordinary Zeek conn logs and Palo Alto CSV are read
    by DuckDB directly (native readers), anything unusual by the Python parser
  → Parquet (flows; Zeek/OT events zstd-compressed), one process per input file in parallel,
    in a temporary working directory
  → DuckDB: sort, de-duplicate across sensors, join with scan findings
  → correlation: exposure, blast radius, indicators, score, coverage
  → reports: Markdown / HTML / CSV / JSON / SVG, Explorer HTML
  → optional Security Assistant, article previews and briefs, Radar lookups
```

| Module | Knowledge hidden behind its interface |
| --- | --- |
| `cts/parsers/` | Format detection and per-source field rules: Zeek TSV/JSON and Zui/Brim exports, Palo Alto, Suricata, generic flows, Nessus, Filebeat ECS reversal |
| `cts/parsers/native.py` | DuckDB readers for ordinary Zeek conn TSV and Palo Alto CSV; any file they cannot take whole goes to the Python parser (`CTS_NATIVE_READERS=0` turns them off) |
| `cts/pcap.py` | Finding Zeek, running it on a capture into a temporary folder, reporting unreadable captures |
| `cts/normalize.py`, `schema.py` | Canonical `Flow`, `ThreatEvent`, `Finding` and Zeek/OT event records; IP, protocol and time normalization |
| `cts/db.py` | The one place a DuckDB connection is opened: refuses DuckDB older than 1.2 and 1.3.0, and turns off extension downloads |
| `cts/store.py` | Batched Parquet writing, cross-sensor de-duplication and DuckDB queries |
| `cts/model.sql`, `sqlfile.py` | The correlator's named SQL queries in one file, and the loader for them |
| `cts/resources.py` | DuckDB memory, thread and spill sizing; one-job-at-a-time slot; limit-hit messages |
| `cts/parsers/cloudtrail.py`, `cloudtrail.py` | AWS CloudTrail: reading S3, JSON and console exports into `cloud_events`; the risky-call rules, callers tied to hosts and flow logs, the Explorer's AWS account node and the CloudTrail-only identity view, the report section |
| `cts/parsers/linux.py`, `linux_syscalls.py`, `linuxlogs.py`, `linux_logs_guide.md` | Linux syslog, journal and audit logs: reading lines and audit records into `host_events`; login/sudo/su/account events; the `normalized/linux_*.parquet` tables, their links to hosts and flows, the column guide and the report section |
| `cts/correlate.py` | Exposure, blast radius, behavior-lead grading, scoring weights and coverage |
| `cts/netmap.py` | Optional network map parsing and on-prem/cloud labeling |
| `cts/scanners.py` | Scanner detection from traffic, the optional `known_scanners.csv`, the one-way sensor check |
| `cts/ioc_archive.py`, `article_preview.py`, `article_brief.py` | Indicator list matching (the analyst's lists and the built-in `cts/builtin_indicators.csv`), source previews, optional OpenAI article briefs |
| `cts/results_schema.py` | The declared shape of `results.json` (published as `docs/results.schema.json`); fresh and reopened reports are checked against it |
| `cts/report.py`, `diagram.py`, `visual.py`, `explore.py` | Report shape and wording, themes, the hostile activity diagram, Explorer data |
| `cts/static/` | Explorer, 3D, Attack paths, Timeline and Investigate views (three.js bundled) |
| `cts/llm.py`, `offline_assistant.py` | Provider adapters, grounding, redaction, and the built-in offline assistant |
| `cts/radar.py` | Optional Cloudflare Radar lookups for one selected indicator |
| `cts/branding.py` | Analyst name prefix and logo, logo validation |
| `cts/web/handler.py`, `routes.py`, `multipart.py` | Loopback HTTP server: Host/Origin/CSRF checks, security headers and streamed uploads in one request handler; a route table sends each path to the page module that serves it |
| `cts/web/` page modules | `upload.py` (Analyze), `folders.py` (Browse and folder paths), `runs.py` (results pages, Security Assistant, briefs, Radar), `settings.py`, `branding_page.py`, `compare_page.py` |
| `cts/compare.py` | Compare reports: counts per report and network from saved `results.json` files; looks for indicators again in saved normalized data with the analysis' matcher |
| `cts/combine.py` | All networks on one Explorer map: merges the compared reports' saved Explorer data, one island per report, with the indicators and vulnerabilities each host shares with other reports |
| `cts/sites.py` | A folder with a `sites.csv`: reads the list, analyzes each site into its own named report, then saves a comparison of them |
| `cts/errors.py` | `UserError`: a problem the person can fix, whose message is shown. Any other exception is a bug: the page says the step failed and the traceback goes to the server console |
| `cts/pipeline.py`, `cli.py` | Orchestration and the `cts` command line |
| `docker/`, `Dockerfile`, `compose.yaml` | Container image with Zeek, entry point and folder sharing |

## Large inputs and resource sizing

Inputs are streamed, not loaded into memory. Each parser yields records in batches; network
sessions are written to Parquet files in a temporary working directory, then sorted,
de-duplicated and correlated with DuckDB SQL. Other Zeek streams (DNS, HTTP, ...) and industrial
protocol events go to zstd-compressed Parquet in the same directory, about a third of the space
JSONL took. The working directory is deleted when the run ends.

- Files are parsed in parallel, one worker process per CPU (at most one per file and one per GiB
  of the memory ceiling; inputs under 64 MB stay in one process). Each worker writes its own
  Parquet files; records keep the order the files were given in, so results are identical to a
  one-process run. `CTS_PARSE_WORKERS=N` sets the number (1 = one file at a time). A large
  single file is still parsed by one worker.
- The full normalized copies of the input in the output folder (`normalized/flows.csv`,
  `zeek_events.jsonl`, `ot_events.jsonl`) are about as large as the input. Skip them with the
  upload page's "Skip full copies" box, `--no-normalized-copies`, or
  `CTS_NORMALIZED_COPIES=0` (Docker `.env`). Compare reports then can't search that run's
  domains, URLs and hashes; it says so.

- `--workdir DIR` (or `CTS_WORKDIR`) puts the temporary files on a disk with room for them;
  plan for roughly the size of the uncompressed session logs. The upload page uses its run folder.
- DuckDB gets 60% of the RAM (or of the container's cgroup memory limit, when lower), less if the
  machine is already busy, and never more than a ceiling that keeps 25% (at least 1.5 GiB) for the
  OS and the rest of the app. Threads follow the CPUs the process may use, one per GiB of DuckDB
  memory at most. Beyond its memory limit DuckDB spills to the working directory, capped at 80% of
  that disk's free space. Each run prints the values it chose.
- Overrides, all clamped to those ceilings: `CTS_DUCKDB_MEMORY` (`8GB`, `6GiB`, or `50%` of
  usable RAM), `CTS_DUCKDB_THREADS`, `CTS_DUCKDB_MAX_TEMP` (`200GB` or `50%` of free
  disk). Roughly, de-duplication needs about 1 GB of DuckDB memory per GB of Zeek logs.
- One analysis runs at a time per process; the upload page refuses a second one before reading its
  upload. `CTS_MAX_JOBS=N` allows N at once and splits the budget between them.

Measured results for 10 GB and 50 GB Zeek sets are in
[scripts/bench/RESULTS_DUCKDB.md](scripts/bench/RESULTS_DUCKDB.md).

Tradeoff: DuckDB is the one runtime dependency. It replaces in-memory Python de-duplication, which
needed about ten times the input size in RAM, with a bounded engine that can spill to disk.

## Docker container

The image is built on the official `zeek/zeek` base for linux/amd64 and linux/arm64. DuckDB is
installed in a throwaway build stage, so the final image has no package manager or pip and fetches
nothing at run time. Compose never pulls it from a registry (`pull_policy: never`).

| Mount | Inside the container | Access |
| --- | --- | --- |
| `CTS_DATA` (default `./data`) | `/data` | read-only |
| Your home folder, or `CTS_BROWSE` | same path on macOS/Linux; `/host` on Windows | read-only |
| `CTS_RUNS` (default `./cts-out`) | `/runs` (results, temporary files, settings, branding) | read-write |

Browse starts at the shared home folder; pasted Windows paths (`C:\Users\you\...`) are translated.
A browser can only upload a picked folder's contents, not tell the server its path, so in Docker
**Browse** locates the folder in the shared tree by its name, file names and modification times.
To share an evidence drive, set `CTS_BROWSE` (`/Volumes/Evidence`, `/mnt/evidence`, or `D:\`
with `CTS_BROWSE_AT=/host`). For a **fixed-folder** setup (enclaves, locked-down sites), point
`CTS_BROWSE` at one inbox folder, such as `/Users/you/CyberTerrainScout/inbox`; the container then
sees only that folder and `/data`. On macOS, drives under `/Volumes` must first be added in Docker
Desktop > Settings > Resources > File sharing. On SELinux hosts (Fedora, RHEL), add `:z` to that
volume if Browse shows nothing. Browse hides dot-folders such as `.ssh`, but the container can read
whatever you share.

The command line works the same way, with container paths:

```sh
docker compose run --rm cts analyze /data/case1 -o /runs/case1
docker compose run --rm cts explore /data/case1 -o /runs/case1-explorer
docker compose run --rm cts analyze /opt/cts/samples/gootloader_seo_poisoning -o /runs/demo
docker compose run --rm cts compare-sample        # seven sample reports + a comparison, on the upload page
docker compose run --rm cts analyze-sites /data/two_companies   # a report per site of its sites.csv, compared
docker compose run --rm cts zeek -C -r /data/capture.pcap local     # Zeek by itself
```

Without Compose:
`docker run --rm -p 127.0.0.1:8765:8080 -e CTS_PUBLIC_PORT=8765 -v "$PWD/data:/data:ro" -v "$PWD/out:/runs" cts`
(`CTS_PUBLIC_PORT` must match the port on the left, or the page refuses the browser's address).

**Isolation.** The port is published on the host's `127.0.0.1` only. Inside the container the server
listens on all of the container's interfaces (`CTS_CONTAINER=1`) but still refuses any request
whose Host header is not `localhost`/`127.0.0.1`, so DNS rebinding stays blocked. Always publish with
`127.0.0.1:` in front of the port; `-p 8765:8080` alone would expose the page to your network. The
container runs with a read-only root filesystem and no added privileges; the entry point fixes the
`/runs` owner, then the analysis runs as that owner (uid 1000 if it belongs to root), never as root.

**Memory and disk.** On macOS and Windows, Docker Desktop runs containers in a VM with its own memory
cap (Settings > Resources); raise it for multi-GB inputs, or set `CTS_MEMORY` in `.env`.
Reading large folders through Docker Desktop is slower than a native run; for the biggest jobs on a
Mac, the native Python install is faster.

**Behind a TLS-inspecting proxy**, give the build your proxy's CA so it can download DuckDB:
`docker build --secret id=ca,src=corp-ca.pem -t cts .`

### Air-gapped networks and enclaves

**From a release (nothing to build).** Each [GitHub release](https://github.com/bayanilla/CyberTerrainScout/releases) has the image saved as a file
per architecture, with an SPDX SBOM (package list) per architecture, `compose.yaml`, `env.example`,
`LOAD.txt` and `SHA256SUMS`. Download the image file for the target (`amd64` for Intel/AMD, `arm64`
for Apple silicon and ARM servers) and the small files, carry them across, then:

```sh
sha256sum -c SHA256SUMS --ignore-missing
docker load -i cts-1.2.0-image-amd64.tar.gz
cp env.example .env           # set CTS_DATA, CTS_RUNS, and CTS_OFFLINE=1
docker compose up -d          # the image is already loaded, so nothing is pulled
```

The release workflow pulls these files back from ghcr.io after publishing, so they are exactly the image others
download. The release workflow is `.github/workflows/release.yml`; see
[Releasing](DEVELOPMENT.md#releasing-a-ready-made-image).

**Your own build.** For changes not released yet, or with your own build flags, build a bundle
for the target's architecture on a computer with internet access:

```sh
scripts/docker/offline-bundle.sh linux/amd64     # Intel/AMD PCs and servers
scripts/docker/offline-bundle.sh linux/arm64     # Apple silicon Macs, ARM servers
```

It writes `dist/cts-<version>-<arch>/` with the saved image, this source tree,
`SHA256SUMS` and `LOAD.txt`. Carry that folder across, then on the enclave side:

```sh
sha256sum -c SHA256SUMS
docker load -i cts-image-amd64.tar.gz
mkdir cts && tar -xzf cts-source.tar.gz -C cts && cd cts
cp .env.example .env          # set CTS_DATA, CTS_RUNS, and CTS_OFFLINE=1
docker compose up -d --no-build
```

The container needs no internet to run. `CTS_OFFLINE=1` stops article previews for indicator matches; also keep
the Security Assistant on the built-in offline provider (or a model on your own network via
`local`) and leave `CLOUDFLARE_RADAR_API_TOKEN` unset. See
[outbound network use](METHODS.md#privacy-and-outbound-network-use).

## Upload page security

- The upload page can read any folder your account (or the container) can, so it listens on
  `127.0.0.1` only and answers only requests addressed to `127.0.0.1`, `localhost` or `[::1]`. This
  blocks DNS-rebinding attacks from websites open in the same browser. Every form and API call needs
  the page's CSRF token, and cross-origin posts are refused.
- To reach it from another machine, pass `--host 0.0.0.0 --allow-remote`. The server prints a
  one-time link with a random access token, and every visitor needs that link. Traffic is plain
  HTTP, so prefer an SSH tunnel (`ssh -L 8080:127.0.0.1:8080 host`) or your SSO proxy.
- A saved API key is reused only for the same provider and endpoint URL; changing the endpoint asks
  for the key again. Keys are never sent over plain HTTP to another machine. The settings page
  warns when the endpoint is neither OpenAI's API nor this machine.
- `tests/test_security.py` pins these checks: a foreign Host is refused on every state-changing
  route, a cross-site Origin is refused even with a valid token, posts without a token change
  nothing, and the Docker published port is accepted. CI runs them on every pull request.
- Branding has no password; anyone who can open the upload page can change it (its form needs the
  page's CSRF token like every other post). Logos are checked by content (PNG, JPEG, GIF, WebP; SVG refused) and embedded as `data:` images,
  so they cannot run code.
- Analyst names (Team page) are an honor system, not authentication: the `vs_analyst` cookie
  (HttpOnly, SameSite=Strict) only says who a browser claims to be, for assignment, My cases and
  "who did it" on the timeline. Anyone who can open the upload page can pick any name.
- Run folders and reports are created readable by your account only.
- A `.gz` input may expand to at most 200 times its size (minimum 256 MB). Set
  `CTS_MAX_GZ_BYTES` for unusually compressible logs.

## Evidence integrity and data lifecycle

Malformed rows are dropped and counted, not silently fixed; the technical report shows per-input
counts. A capture Zeek can't read, or a Filebeat row from another module, is reported and skipped
while the run continues. Behavior-lead grading never upgrades a lead to likely exploitation without an
unblocked alert, and reports never state a compromise as confirmed.

Each run lives in its own folder (`cts_runs/<id>/` on the upload page) with its inputs and
reports, kept until you delete it. Temporary Parquet, DuckDB and Zeek files are deleted when the run
ends. Standalone HTML embeds the branding, theme and indicator overviews it was made with, so pages made
before a branding change keep their branding.

In a case, every file an analysis reads is hashed (SHA-256, size, modified time) before it is read,
into `cases/<id>/evidence/<run id>.json`: uploads, folders, each site of a sites folder, and the
files of a reopened report folder (hashed when filed, after they are read). Folders are read in
place, so a file whose hash differs from an earlier analysis is flagged as changed on the case's
Evidence card and timeline. `GET /cases/<id>/evidence.json` downloads every manifest.

Tradeoff: there is no database of past runs, no multi-user store and no crash recovery. A run that
stops partway is started again. Shared deployment needs a separate security design.

**Comparing reports** works on the saved report folders themselves rather than a database:
`results.json` gives each report's vulnerabilities and indicator matches, and the `normalized/` files
are searched again for indicators with the same matcher the analysis uses (`ioc_archive.Matcher`), so a
re-hunt of a report's own indicator list finds what its analysis found. The upload page keeps a small
summary cache (`comparisons/index.json`, checked against each `results.json`'s size and time) so
listing many reports doesn't reread them. A comparison page shows text from the reports, some of
which may be reopened from folders the server doesn't control, so it is served sandboxed like a
reopened report. Tradeoff: a search over saved flows rereads `flows.csv` for every comparison; a
persistent index across reports would be faster but is another store to secure and keep in step.

The comparison's **all-networks Explorer** (`combine.py`) is the ordinary Explorer page drawing
merged data: each report's saved Explorer data (lifted from its `explorer.html` and checked as a
reopened report's is) becomes an island, with internal ids suffixed `@<island>` so that equal
private addresses in two networks stay two hosts, and outside addresses merged. `explorer.js` sees
a `combined` block in the data and switches on what only this map needs (islands, network rings,
dimmed hosts, shared items in the hover and host cards); everything else is the same code as a
single report's Explorer.
Tradeoff: building from the saved Explorer data rather than the flows keeps a comparison quick and
needs no reanalysis, but the map can only show what each report's Explorer kept (its riskiest
2,000 hosts, its cut-down lists), and it is capped and trimmed again (`combine.MAX_NODES`) so that
many networks still load as one page.

## Contracts and limits

- Parsers yield normalized records and never decide scores; correlation consumes only normalized
  records and the scan window.
- The Explorer, Attack paths, Timeline and Investigate read one data blob written with the report
  (gzip in base64 inside `explorer.html`, unpacked by the page); presentation limits draw a subset but never change
  counts or scores. A busy host's lists are cut to their top rows in the blob, with every count
  worked out from the full lists first; the full lists go to `normalized/explorer_contacts.parquet`,
  which the upload server sends the page one host at a time (`/runs/<id>/contacts/<token>/<host>`).
- The Explorer reads flows only through `store.py` (`Store.inner_pairs`, `outside_contacts`,
  `vuln_hits`, `pair_examples`, the timeline queries): a host's contacts with outside addresses
  stream from DuckDB one host at a time, so building the page does not hold every pair in memory.
- The Security Assistant reads correlated results only, never raw logs, and is never on the scoring
  path.
- Local HTTP routes have no authentication beyond loopback, Host and CSRF checks (and the access
  token with `--allow-remote`). See [Local API](API.md).
