"""Write tests/data/ipinfo_lite_test.mmdb: a tiny made-up IPinfo Lite file for the tests.

Made with an independent writer (pip install mmdb-writer; not needed to run Scout or the tests), so
the tests check cts/mmdb.py against a file it did not write. The records follow IPinfo Lite's
layout; the networks and owners are real public resolvers plus documentation ranges with made-up
values. Run from the repository root: python scripts/build_test_ipinfo_db.py
"""
import os
import sys

from mmdb_writer import MMDBWriter
from netaddr import IPSet

OUT = os.path.join("tests", "data", "ipinfo_lite_test.mmdb")
BUILT = 1798704000          # 2026-12-31 00:00 UTC, so the tests know the data date

RECORDS = [
    (["8.8.8.0/24", "2001:4860::/32"], {"country": "United States", "country_code": "US", "continent": "North America",
                                         "continent_code": "NA", "asn": "AS15169", "as_name": "Google LLC",
                                         "as_domain": "google.com"}),
    (["1.1.1.0/24"], {"country": "Australia", "country_code": "AU", "continent": "Oceania", "continent_code": "OC",
                      "asn": "AS13335", "as_name": "Cloudflare, Inc.", "as_domain": "cloudflare.com"}),
    # documentation ranges with made-up answers, so tests can use the addresses the samples use
    (["198.51.100.0/24"], {"country": "Netherlands", "country_code": "NL", "continent": "Europe",
                           "continent_code": "EU", "asn": "AS64500", "as_name": "Example Hosting B.V.",
                           "as_domain": "example.net"}),
    (["203.0.113.0/24"], {"country": "Japan", "country_code": "JP", "continent": "Asia", "continent_code": "AS",
                          "asn": "AS64501", "as_name": "Example Telecom", "as_domain": "example.jp"}),
    (["192.0.2.0/24"], {"country": "Brazil", "country_code": "BR", "continent": "South America",
                        "continent_code": "SA", "asn": "", "as_name": "", "as_domain": ""}),
]


def main() -> int:
    w = MMDBWriter(ip_version=6, database_type="ipinfo test_lite.mmdb", languages=["en"],
                   description={"en": "made-up IPinfo Lite records for Cyber Terrain Scout's tests"},
                   ipv4_compatible=True)
    for nets, rec in RECORDS:
        w.insert_network(IPSet(nets), rec)
    w.to_db_file(OUT)
    # mmdb-writer stamps the current time; pin it so the tests know the date
    data = open(OUT, "rb").read()
    marker = b"build_epoch"
    at = data.rindex(marker) + len(marker)
    ctrl = data[at]
    assert ctrl >> 5 == 0 and data[at + 1] == 2, "build_epoch is not a uint64"    # extended type 9
    size = ctrl & 0x1F
    data = data[:at + 2] + BUILT.to_bytes(size, "big") + data[at + 2 + size:]
    open(OUT, "wb").write(data)
    print(OUT, len(data), "bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
