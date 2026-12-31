"""Read MaxMind DB (.mmdb) files: the format IPinfo Lite and other IP databases ship in.

A small, read-only reader of the published format (https://maxmind.github.io/MaxMind-DB/), so Scout
needs no extra package for it. ``Reader(path).get(ip)`` gives the record for an address (a dict, as
stored), or None; ``Reader.metadata`` is the file's own description, with ``build_epoch`` the time
the data was built. The whole file is read into memory once (IPinfo Lite is about 30 MB).
"""
from __future__ import annotations

import ipaddress
import struct

_MARKER = b"\xab\xcd\xefMaxMind.com"
_DATA_GAP = 16          # zero bytes between the search tree and the data section


class MMDBError(ValueError):
    """The file is not a MaxMind DB file this reader understands."""


class Reader:
    def __init__(self, path: str):
        with open(path, "rb") as fh:
            self._buf = fh.read()
        at = self._buf.rfind(_MARKER, max(0, len(self._buf) - 128 * 1024))
        if at < 0:
            raise MMDBError("not a MaxMind DB (.mmdb) file")
        try:
            meta, _ = _Decoder(self._buf, at + len(_MARKER)).decode(at + len(_MARKER))
            self._nodes = int(meta["node_count"])
            self._size = int(meta["record_size"])
            self._v6 = int(meta["ip_version"]) == 6
        except (KeyError, TypeError, ValueError, IndexError, struct.error) as exc:
            raise MMDBError("the .mmdb file's description is damaged") from exc
        if self._size not in (24, 28, 32):
            raise MMDBError(f"unsupported record size {self._size}")
        self.metadata: dict = meta
        self._node_bytes = self._size // 4
        tree = self._node_bytes * self._nodes
        self._data = _Decoder(self._buf, tree + _DATA_GAP)
        self._cache: dict[int, object] = {}
        self._v4_start = 0
        if self._v6:          # IPv4 addresses live under ::/96 in an IPv6 tree
            node = 0
            for _ in range(96):
                if node >= self._nodes:
                    break
                node = self._record(node, 0)
            self._v4_start = node

    def get(self, ip: str):
        """The record stored for ``ip`` (any form ipaddress reads), or None when there is none."""
        try:
            addr = ipaddress.ip_address(ip.strip())
        except (ValueError, AttributeError):
            return None
        if addr.version == 6 and not self._v6:
            return None
        bits = addr.max_prefixlen
        node = self._v4_start if addr.version == 4 else 0
        value = int(addr)
        for i in range(bits):
            if node >= self._nodes:
                break
            node = self._record(node, (value >> (bits - 1 - i)) & 1)
        if node <= self._nodes:          # == node_count: no data for this address
            return None
        offset = node - self._nodes - _DATA_GAP
        if offset not in self._cache:
            self._cache[offset] = self._data.decode(self._data.base + offset)[0]
        return self._cache[offset]

    def _record(self, node: int, right: int) -> int:
        b, at = self._buf, node * self._node_bytes
        if self._size == 24:
            at += 3 * right
            return (b[at] << 16) | (b[at + 1] << 8) | b[at + 2]
        if self._size == 28:
            if right:
                return ((b[at + 3] & 0x0F) << 24) | (b[at + 4] << 16) | (b[at + 5] << 8) | b[at + 6]
            return ((b[at + 3] & 0xF0) << 20) | (b[at] << 16) | (b[at + 1] << 8) | b[at + 2]
        return struct.unpack_from(">I", b, at + 4 * right)[0]


class _Decoder:
    """The data section's types (pointers are offsets from ``base``)."""

    def __init__(self, buf: bytes, base: int):
        self.buf, self.base = buf, base

    def decode(self, at: int):
        """(value, offset just after it)."""
        b = self.buf
        ctrl = b[at]
        at += 1
        kind = ctrl >> 5
        if kind == 1:                                   # pointer: follow it, carry on after it
            ss, v = (ctrl >> 3) & 3, ctrl & 7
            if ss == 0:
                p, at = (v << 8) | b[at], at + 1
            elif ss == 1:
                p, at = ((v << 16) | (b[at] << 8) | b[at + 1]) + 2048, at + 2
            elif ss == 2:
                p, at = ((v << 24) | int.from_bytes(b[at:at + 3], "big")) + 526336, at + 3
            else:
                p, at = int.from_bytes(b[at:at + 4], "big"), at + 4
            return self.decode(self.base + p)[0], at
        if kind == 0:                                   # extended type in the next byte
            kind, at = 7 + b[at], at + 1
        size = ctrl & 0x1F
        if size >= 29:
            n = size - 28
            extra = int.from_bytes(b[at:at + n], "big")
            at += n
            size = 29 + extra if n == 1 else 285 + extra if n == 2 else 65821 + extra
        if kind == 2:                                   # UTF-8 string
            return b[at:at + size].decode("utf-8", "replace"), at + size
        if kind == 7:                                   # map
            out = {}
            for _ in range(size):
                k, at = self.decode(at)
                out[k], at = self.decode(at)
            return out, at
        if kind == 11:                                  # array
            arr = []
            for _ in range(size):
                v, at = self.decode(at)
                arr.append(v)
            return arr, at
        if kind in (5, 6, 9, 10):                       # unsigned integers
            return int.from_bytes(b[at:at + size], "big"), at + size
        if kind == 8:                                   # int32
            return int.from_bytes(b[at:at + size], "big", signed=size == 4), at + size
        if kind == 3:
            return struct.unpack_from(">d", b, at)[0], at + 8
        if kind == 15:
            return struct.unpack_from(">f", b, at)[0], at + 4
        if kind == 14:                                  # boolean: the value is the size
            return bool(size), at
        if kind == 4:
            return bytes(b[at:at + size]), at + size
        raise MMDBError(f"unknown data type {kind} in the .mmdb file")
