# Country and network data (IPinfo Lite)

Cyber Terrain Scout shows two things about each **outside** address:

- **Country.** The country the firewall logged beside the address comes first (Palo Alto Source /
  Destination Country). When the logs give none, Scout uses IPinfo Lite.
- **Network.** The network that owns the address: its AS number, name and domain (for example
  `AS15169 Google LLC · google.com`), from IPinfo Lite.

IPinfo Lite is a free database file that ships in Scout's image and offline release files. Running Scout
from a git clone instead? The file is too large for git, so install it once (see
[Update with a file](#update-with-a-file-works-without-internet)); until then countries come from the logs
only. Lookups happen on your computer; **no address is ever sent anywhere**. Scout does **not** download updates unless you turn that on, so it
works the same on an air-gapped network.

Where you see it:

- **Explorer:** the two-letter code beside an outside address; the country, network and where they
  came from in the address's details, hover card and address card, with the date of the IPinfo data.
- **Scanners view:** the Country and Network columns, the heat map, the CSV exports, and a credit line
  with the date of the IPinfo data under the summary.
- **Run folder:** `aggressive_scanners.csv` has `country_from` (`log` or `ipinfo`), `asn`,
  `network_owner` and `network_domain`; `aggressive_scanner_connections.csv` has `asn`.
- **Upload page:** *Country and network data* (`/ipinfo`) shows which copy is used, the date of its
  data, how old it is and whether updates are on.

Reports keep the data they were made with. After an update, analyze again to use the new copy.

## How old is my copy?

Open the upload page and click **Country and network data** (at the bottom of the Investigations page or
the Analyze page). **Data from** shows the date the copy was built and its age. It turns orange when the
copy is more than 60 days old.

From a terminal: `cts ipinfo` (Docker: `docker compose run --rm cts ipinfo`).

IP address ownership changes a little every day, so a copy a few months old is still useful, but
update it when you can.

## Update with a file (works without internet)

Use this on air-gapped and locked-down networks. You need a free IPinfo account once.

1. On a computer with internet access, go to [ipinfo.io](https://ipinfo.io/signup) and sign up (free), or sign in.
2. In your IPinfo dashboard, open **Downloads**.
3. Find **IPinfo Lite** and click **MMDB**. (Not CSV, JSON or Parquet; not the country-only or ASN-only files.)
   The file is called `ipinfo_lite.mmdb` and is about 25 MB.
4. Bring the file to the computer that runs Scout, by your network's approved transfer method.
5. On Scout's upload page, click **Country and network data** at the bottom of the page.
6. Under **Update with a file**, click **Choose file** and pick `ipinfo_lite.mmdb`.
7. Click **Install this file**.
8. Check that **Data from** now shows the new date.

Scout checks that the file is IPinfo Lite before it uses it; a wrong or damaged file is refused and the
old copy stays.

From a terminal instead of steps 5 to 8: `cts ipinfo install /path/to/ipinfo_lite.mmdb`
(Docker: put the file in your data folder and run `docker compose run --rm cts ipinfo install /data/ipinfo_lite.mmdb`).

## Update from IPinfo with your token (daily)

Only if Scout's computer may reach `ipinfo.io`. Your token is like a password: keep it out of the
repository, tickets and chat.

1. Sign in at [ipinfo.io](https://ipinfo.io/account/token) and copy your **token** from the Token page.
2. **Docker:** open the `.env` file next to `compose.yaml` (copy `.env.example` to `.env` if you have
   none) and set the line `IPINFO_TOKEN=` to your token, for example `IPINFO_TOKEN=1a2b3c4d5e6f7a`.
3. Restart Scout: `docker compose up -d`.
4. Open **Country and network data** on the upload page. **Updates** now says *once a day*, and an
   **Update now** button appears. Click it to update straight away.

Without Docker: set the environment variable `IPINFO_TOKEN` before you run `cts serve`. Or skip the
daily update and run `cts ipinfo update` whenever you want a new copy; it asks for the token and does
not save it.

While the server runs with a token, it downloads a new copy once a day (at most once a day, even after
a failed try). The token is sent only to `ipinfo.io`, and is never written to disk, logs or reports.
`CTS_OFFLINE=1` turns the daily update off.

To turn updates off again, empty the `IPINFO_TOKEN=` line and restart.

## Where the files are

| Copy | Path | Notes |
| --- | --- | --- |
| Shipped with Scout | `/opt/cts/cts/vendor/ipinfo_lite.mmdb` in the image | Copied from the `ipinfo-lite` pre-release by each release build; not in git (`cts/vendor/*.mmdb` is ignored) |
| Updated | `$CTS_HOME/ipinfo_lite.mmdb` (default `~/.cts/`; Docker: `cts-out/.cts/` on your computer) | Written by the steps above |

Scout uses whichever of the two has the newer data. `CTS_IPINFO_DB=/path/to/file.mmdb` makes it use one
file and never replace it; `CTS_IPINFO_DB=off` turns IPinfo Lite off (countries from the logs only, no
networks).

## For maintainers: the copy in releases

No IPinfo token is stored on GitHub. The current `ipinfo_lite.mmdb` is kept as a file on a pre-release
named `ipinfo-lite` in this repository, and the release workflow (`.github/workflows/release.yml`) copies it
into each image. Without it the image is still built, with countries from the logs only, and the workflow
shows a warning.

Once, to set it up:

1. Download IPinfo Lite in MMDB format from your IPinfo account (steps 1 to 3 above).
2. On GitHub, open the repository's **Releases** and click **Draft a new release**.
3. Under **Choose a tag**, type `ipinfo-lite` and click **Create new tag**. Title: `IPinfo Lite data`.
4. Drag `ipinfo_lite.mmdb` into the box for attachments.
5. Tick **Set as a pre-release** (so it never shows as Scout's latest release), then click **Publish release**.

To refresh the data later (whenever you like, not needed for every release): open that release, click
**Edit**, delete the old `ipinfo_lite.mmdb`, attach the new one, and click **Update release**. The next Scout
release picks it up. For a local image with the data, put `ipinfo_lite.mmdb` in `cts/vendor/` before
`docker compose build`.

## Credit and license

IP address data powered by [IPinfo](https://ipinfo.io). IPinfo Lite is © IPinfo and licensed under
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/); see
[third-party notices](../THIRD_PARTY_NOTICES.md). The file is not covered by Scout's PolyForm
Noncommercial license.
