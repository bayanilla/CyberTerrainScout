"""Build cts/static/world_countries.json, the country outlines of the Scanners view's heat map.

Usage: python3 scripts/build_country_shapes.py ne_110m_admin_0_countries.geojson [ne_50m_admin_0_tiny_countries.geojson]

Source: Natural Earth 1:110m Admin 0 countries (public domain), for example
https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_110m_admin_0_countries.geojson
Each country is keyed by its two-letter code (ISO_A2_EH, which also codes France and Norway) and drawn
as one SVG path in a plain longitude/latitude projection, 1000 wide, from 85°N to 60°S. Countries too
small for the 1:110m outlines (Singapore, Malta, Bahrain, Hong Kong...) come from the tiny countries
file (same source) as points, drawn as dots.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

WIDTH, TOP, BOTTOM = 1000, 85, -60
SCALE = WIDTH / 360
OUTPUT = Path(__file__).resolve().parents[1] / "cts" / "static" / "world_countries.json"


def rings(geometry):
    if geometry["type"] == "Polygon":
        yield from geometry["coordinates"]
    elif geometry["type"] == "MultiPolygon":
        for polygon in geometry["coordinates"]:
            yield from polygon


def path(geometry) -> str:
    out = []
    for ring in rings(geometry):
        pts, last = [], None
        for lon, lat, *_ in ring:
            lat = max(BOTTOM, min(TOP, lat))
            p = (round((lon + 180) * SCALE, 1), round((TOP - lat) * SCALE, 1))
            if p != last:
                pts.append(f"{p[0]:g},{p[1]:g}")
                last = p
        if len(pts) > 2:
            out.append("M" + "L".join(pts) + "Z")
    return "".join(out)


def xy(lon, lat):
    lat = max(BOTTOM, min(TOP, lat))
    return [round((lon + 180) * SCALE, 1), round((TOP - lat) * SCALE, 1)]


def main(source: str, tiny: str | None = None) -> None:
    data = json.loads(Path(source).read_text(encoding="utf-8"))
    shapes = {}
    for f in data["features"]:
        p = f["properties"]
        code = p.get("ISO_A2_EH") or p.get("ISO_A2")
        if not code or code == "-99" or code == "AQ":
            continue
        d = path(f["geometry"])
        if d:
            shapes[code] = shapes.get(code, "") + d
    points = {}
    if tiny:
        for f in json.loads(Path(tiny).read_text(encoding="utf-8"))["features"]:
            p, g = f["properties"], f["geometry"]
            code = p.get("ISO_A2_EH") or p.get("ISO_A2")
            if code and code != "-99" and code not in shapes and code not in points and g["type"] == "Point":
                points[code] = xy(*g["coordinates"][:2])
    out = {"width": WIDTH, "height": round((TOP - BOTTOM) * SCALE, 1),
           "source": "Natural Earth 1:110m Admin 0 countries; public domain", "shapes": dict(sorted(shapes.items())),
           "points": dict(sorted(points.items()))}
    OUTPUT.write_text(json.dumps(out, separators=(",", ":")) + "\n", encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        raise SystemExit(__doc__)
    main(*sys.argv[1:])
