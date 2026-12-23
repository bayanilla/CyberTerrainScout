# Getting started

[Español](es/INICIO.md) · [Project overview](../README.md)

The fastest evaluation is to open a [sample report](../example_output/executive_summary.md) without installing anything. For a hands-on evaluation, use a source checkout and synthetic data first.

## Start from source

Download or clone [this repository](https://github.com/bayanilla/CyberTerrainScout), then open a terminal in the repository folder. Choose one path:

**Docker Compose.** Install Docker with the Compose plugin. Create a dedicated evidence directory and copy `.env.example` to `.env` (on PowerShell: `Copy-Item .env.example .env`; on macOS/Linux: `cp .env.example .env`). Set `CTS_DATA` and `CTS_BROWSE` to that directory in `.env`; otherwise the default Browse mount can include your home folder. Set `CTS_BROWSE_AT=/host` on Windows if the Browse path points to a Windows drive.

```sh
docker compose up -d --build
```

Open <http://127.0.0.1:8765/>. The image includes Zeek for packet captures. The initial build can download dependencies and the base image. Stop with `docker compose down`. To update a checkout, review changes and rebuild with `docker compose up -d --build`; do not use the packaged-image pull instructions against the source Compose file.

**Python.** With Python 3.10 or newer and an active virtual environment, run:

```sh
python -m pip install -r requirements.txt
python -m cts serve
```

Open <http://127.0.0.1:8080/>. For packet captures, install Zeek and make it available on PATH or configure `CTS_ZEEK`. Installing dependencies can require internet access. See [troubleshooting](TROUBLESHOOTING.md) for startup and port issues.

## Run the synthetic sample

Copy `samples/scan_and_telemetry` into your dedicated evidence directory if using Docker, or select that folder in the checkout when using Python. Choose **Analyze files**, select the folder, and run the analysis. Open the technical report and Explorer. See [reading results](READING_RESULTS.md) before moving to real evidence.

## Choose a workflow

Use **Analyze files** for one report. Use **New investigation** to keep evidence, notes, a timeline and a report together. You can add evidence and rerun the case as it develops. See [Explorer](EXPLORER.md) for how to review and pin evidence and [Compare reports](COMPARE.md) to review separate sites without treating them as one network.

## Before you use real evidence

- **Access:** keep the upload page on loopback. It has no login; Team assignments are not authenticated identities. Use a dedicated read-only evidence mount and restrict access to the output location. Do not use this local evaluation setup as a shared or multi-tenant service.
- **Storage:** runs and reports are stored locally and are not encrypted by the application. Decide who can access them and when to delete them. See [evidence integrity and data lifecycle](../ARCHITECTURE.md#evidence-integrity-and-data-lifecycle).
- **Networking:** reading evidence does not contact the hosts in it, but optional article previews, Radar and assistant features can make outbound requests. `CTS_OFFLINE=1` disables article previews only; keep Radar and hosted AI unconfigured, use the built-in offline assistant, and enforce egress restrictions at the environment boundary if required. Check the [outbound data table](../METHODS.md#privacy-and-outbound-network-use) before enabling an external feature.

## Packaged and disconnected installs

Each version on [GitHub Releases](https://github.com/bayanilla/CyberTerrainScout/releases) comes with a ready-to-run image, `ghcr.io/bayanilla/cyberterrainscout:<version>`, and, for disconnected networks, the image saved as a file per architecture with `compose.yaml`, `env.example`, `LOAD.txt`, SPDX SBOMs and `SHA256SUMS`. Use the release's own `compose.yaml` (`docker compose pull`, then `docker compose up -d`), not the source Compose file. Before using an image or archive, have your operator check its version, platform and checksums, and its provenance with `gh attestation verify oci://ghcr.io/bayanilla/cyberterrainscout:<version> --owner bayanilla`. For a disconnected install, follow the [architecture guide](../ARCHITECTURE.md#air-gapped-networks-and-enclaves); test it without network access before bringing in real data.
