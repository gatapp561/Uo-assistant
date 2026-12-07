"""UO Huffman coding for server-to-client game traffic.

Decoder ported from ClassicUO's Huffman.cs (BSD-2-Clause). The encoder is
derived from the same tree so tests can round-trip, and so a proxy can inject
packets into a compressed stream to the client.
Tree convention: a set bit follows the left slot [pos*2], a clear bit the right
slot [pos*2+1]; a value <= 0 is a leaf holding -symbol; -256 is the flush code.
"""
from __future__ import annotations

from ._tables import HUFFMAN_DEC_TREE as _TREE

FLUSH = 256


def _build_codes() -> list[tuple[int, int]]:
    codes: list[tuple[int, int] | None] = [None] * 257
    stack = [(0, 0, 0)]  # node, code, bit length
    while stack:
        node, code, n = stack.pop()
        for bit, slot in ((1, node * 2), (0, node * 2 + 1)):
            nxt = _TREE[slot]
            c, ln = (code << 1) | bit, n + 1
            if nxt <= 0:
                codes[-nxt] = (c, ln)
            else:
                stack.append((nxt, c, ln))
    missing = [i for i, c in enumerate(codes) if c is None]
    if missing:
        raise RuntimeError(f"huffman tree lacks symbols {missing[:5]}")
    return codes  # type: ignore[return-value]


CODES = _build_codes()


class HuffmanDecoder:
    """Streaming decoder: feed() arbitrary chunks, get decompressed bytes."""

    def __init__(self) -> None:
        self._pos = 0
        self.aligned = True  # True when the last byte fed ended a packet

    def feed(self, data: bytes) -> bytes:
        out = bytearray()
        pos = self._pos
        tree = _TREE
        aligned = self.aligned
        for byte in data:
            aligned = False
            mask = 0x80
            while mask:
                pos = tree[pos * 2] if byte & mask else tree[pos * 2 + 1]
                mask >>= 1
                if pos <= 0:
                    if pos == -256:
                        pos = 0
                        aligned = True
                        break  # rest of this byte is padding
                    out.append(-pos)
                    pos = 0
        self._pos = pos
        self.aligned = aligned
        return bytes(out)


def compress(packet: bytes) -> bytes:
    """Compress one packet as the server would: symbols, flush code, pad to a byte."""
    acc = 0
    nbits = 0
    out = bytearray()
    for sym in list(packet) + [FLUSH]:
        code, ln = CODES[sym]
        acc = (acc << ln) | code
        nbits += ln
        while nbits >= 8:
            nbits -= 8
            out.append((acc >> nbits) & 0xFF)
        acc &= (1 << nbits) - 1
    if nbits:
        out.append((acc << (8 - nbits)) & 0xFF)
    return bytes(out)
