"""Split a decrypted, decompressed byte stream into whole packets."""
from __future__ import annotations

from collections.abc import Iterator

from .lengths import PacketLengths


class FramingError(Exception):
    pass


class PacketSplitter:
    """Accumulates bytes and yields complete packets.

    A length of 0 in the table means the packet id is unknown for this client
    version; the stream cannot be resynchronised after that, so we raise.
    """

    def __init__(self, lengths: PacketLengths):
        self.lengths = lengths
        self._buf = bytearray()

    def feed(self, data: bytes) -> Iterator[bytes]:
        self._buf += data
        buf = self._buf
        while buf:
            pid = buf[0]
            n = self.lengths[pid]
            if n == -1:
                if len(buf) < 3:
                    break
                n = (buf[1] << 8) | buf[2]
                if n < 3:
                    raise FramingError(f"packet 0x{pid:02X} declares length {n}")
            elif n <= 0:
                raise FramingError(f"unknown packet id 0x{pid:02X}")
            if len(buf) < n:
                break
            pkt = bytes(buf[:n])
            del buf[:n]
            yield pkt

    @property
    def pending(self) -> int:
        return len(self._buf)
