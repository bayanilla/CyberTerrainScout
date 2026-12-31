# Third-party data

`ipinfo_lite.mmdb` (not in git): IPinfo Lite, the country and network owner (ASN) of IP addresses.

- IP address data powered by [IPinfo](https://ipinfo.io). © IPinfo.
- License: [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). Not covered by Cyber Terrain
  Scout's PolyForm Noncommercial license.
- Distributed unmodified, exactly as downloaded from IPinfo (MMDB format). The date the data was built is
  in the file (`cts ipinfo` prints it).
- At 23 MB it is too large for git (`scripts/check_repo.py` allows 5 MB). The maintainer keeps it on the
  repository's `ipinfo-lite` pre-release (no token on GitHub), and the release workflow copies it here before
  building the image. To build an image with it locally, put the file here first. See [docs/IPINFO.md](../../docs/IPINFO.md).
