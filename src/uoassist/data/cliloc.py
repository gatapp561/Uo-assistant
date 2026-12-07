"""Read the client's localized string table (Cliloc.enu and friends).

Server messages such as "You finish applying the bandages." arrive as cliloc
numbers (packets 0xC1/0xCC). With the player's own Cliloc file the journal
shows real text. Newer clients store the file BWT/MTF-compressed; the
decompressor is ported from ClassicUO's BwtDecompress (BSD-2-Clause).
"""
from __future__ import annotations

import re
import struct
from pathlib import Path


def _bwt_decompress(buf: bytes) -> bytes:
    # Stage 1: move-to-front decode. ClassicUO's 65536-entry table starts as
    # the identity, and only its first 256 slots are ever used.
    table = list(range(256))
    data = memoryview(buf)
    first = data[4]
    out = bytearray(len(buf) - 4)
    i = 0
    for pos in range(5, len(buf)):
        v = table.pop(first)
        table.insert(0, v)
        out[i] = v
        i += 1
        first = data[pos]
    return _internal(bytes(out))


def _internal(inp: bytes) -> bytes:
    counts = list(struct.unpack("<256i", inp[:1024]))
    length = sum(counts)
    if length <= 0:
        return b""
    starts = [0] * 256
    ends = [0] * 256
    order = [s for s in sorted(range(256), key=lambda s: (-counts[s], s)) if counts[s] > 0]
    symbols = list(range(256))
    m = 0
    for i, freq_sym in enumerate(order):
        symbols[inp[m + 1024]] = freq_sym
        starts[freq_sym] = m + 1
        m += counts[freq_sym]
        ends[freq_sym] = m
    nonzero = len(order)
    out = bytearray(length)
    val = symbols[0] & 0xFF
    for count in range(length):
        out[count] = val
        if starts[val] >= ends[val]:
            if nonzero > 0:
                nonzero -= 1
                symbols[0:nonzero] = symbols[1:nonzero + 1]  # ShiftLeft(symbols, nonzero)
                val = symbols[0] & 0xFF
        else:
            idx = inp[starts[val] + 1024]
            starts[val] += 1
            if idx:
                symbols[0:idx] = symbols[1:idx + 1]  # ShiftLeft(symbols, idx)
                symbols[idx] = val
                val = symbols[0] & 0xFF
    return bytes(out)


class Cliloc:
    def __init__(self, entries: dict[int, str] | None = None):
        self.entries = entries or {}

    @classmethod
    def load(cls, path: str | Path) -> "Cliloc":
        raw = Path(path).read_bytes()
        if len(raw) > 3 and raw[3] == 0x8E:
            raw = _bwt_decompress(raw)
        entries: dict[int, str] = {}
        pos = 6
        n = len(raw)
        while pos + 7 <= n:
            number, _flag, length = struct.unpack_from("<iBh", raw, pos)
            pos += 7
            entries[number] = raw[pos:pos + length].decode("utf-8", errors="replace")
            pos += length
        return cls(entries)

    def format(self, number: int, args: str = "") -> str:
        text = self.entries.get(number)
        if text is None:
            return f"#{number}" + (f" {args}" if args else "")
        parts = args.split("\t") if args else []
        for i, a in enumerate(parts):
            if a.startswith("#") and a[1:].isdigit():
                parts[i] = self.entries.get(int(a[1:]), a)

        def sub(m: re.Match) -> str:
            k = int(m.group(1)) - 1
            return parts[k] if 0 <= k < len(parts) else ""
        return re.sub(r"~(\d+)_[^~]*~", sub, text)
