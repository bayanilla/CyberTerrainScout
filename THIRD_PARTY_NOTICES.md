# Third-party notices

The Olive Drab map at `cts/static/world_map.svg` is derived from
[Natural Earth 1:110m land and country boundaries](https://github.com/nvkelso/natural-earth-vector/tree/master/geojson).
Natural Earth [places its vector map data in the public domain](https://www.naturalearthdata.com/about/terms-of-use/).
The build script is `scripts/build_world_map.py`.

The country outlines of the Explorer's Scanners heat map at `cts/static/world_countries.json` are derived
from Natural Earth 1:110m Admin 0 countries and 1:50m tiny countries (public domain, same source and terms),
built by `scripts/build_country_shapes.py`.

## IPinfo Lite

The country and network owner (ASN) of outside addresses come from IPinfo Lite, shipped in the
image and offline release files as `cts/vendor/ipinfo_lite.mmdb` (downloaded by the release build, not kept
in git; once updated, a copy in `$CTS_HOME`). IP address data powered by
[IPinfo](https://ipinfo.io). IPinfo Lite is © IPinfo and licensed under the
[Creative Commons Attribution-ShareAlike 4.0 International License](https://creativecommons.org/licenses/by-sa/4.0/)
(CC BY-SA 4.0). The file is distributed unmodified, exactly as downloaded from IPinfo; Scout reads it
and does not change it. It is a separate work: the PolyForm Noncommercial license of Cyber Terrain
Scout does **not** apply to it, and you may use, share and adapt the file itself under CC BY-SA 4.0,
including commercially, as long as you credit IPinfo and share adaptations under the same license.
Pages that show its data credit IPinfo with a link. See [docs/IPINFO.md](docs/IPINFO.md).

## Other components

The Múcaro browser tab icon at `cts/static/mucaro-icon.svg`, the article
brief prompt at `cts/mucaro_article_prompt.txt`, and the structured output
schema at `cts/mucaro_article_schema.json` come from
[Múcaro Threat Monitor](https://github.com/b0rik3n/mucaro-threat-monitor),
which is distributed under the MIT License:

> Copyright (c) 2026 b0rik3n
>
> Permission is hereby granted, free of charge, to any person obtaining a copy
> of this software and associated documentation files (the "Software"), to deal
> in the Software without restriction, including without limitation the rights
> to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
> copies of the Software, and to permit persons to whom the Software is
> furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all
> copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
> AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
> LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
> OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
> SOFTWARE.

The Explorer's 3D view and Timeline bundle [three.js](https://github.com/mrdoob/three.js) r187 (only the
classes they use, built by `scripts/vendor/build_three.sh`) at `cts/static/vendor/three.min.js`,
inlined into `explorer.html` so the page works offline.
three.js is distributed under the MIT License; its full text is in `cts/static/vendor/three.LICENSE`:

> Copyright © 2010-2026 three.js authors
