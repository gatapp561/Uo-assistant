"""Big-endian packet reader and writer helpers."""
from __future__ import annotations

import struct


class PacketReader:
    def __init__(self, data: bytes, offset: int = 0):
        self.data = data
        self.pos = offset

    @property
    def remaining(self) -> int:
        return len(self.data) - self.pos

    def _take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise EOFError(f"need {n} bytes at {self.pos}, have {self.remaining}")
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    def u8(self) -> int:
        return self._take(1)[0]

    def i8(self) -> int:
        return struct.unpack(">b", self._take(1))[0]

    def u16(self) -> int:
        return struct.unpack(">H", self._take(2))[0]

    def i16(self) -> int:
        return struct.unpack(">h", self._take(2))[0]

    def u32(self) -> int:
        return struct.unpack(">I", self._take(4))[0]

    def bytes(self, n: int) -> bytes:
        return self._take(n)

    def skip(self, n: int) -> None:
        self._take(n)

    def ascii(self, n: int | None = None) -> str:
        """Fixed-length (n) or null-terminated ASCII string."""
        if n is None:
            end = self.data.find(b"\0", self.pos)
            end = len(self.data) if end < 0 else end
            raw = self.data[self.pos:end]
            self.pos = min(end + 1, len(self.data))
        else:
            raw = self._take(n)
        return raw.split(b"\0", 1)[0].decode("latin-1")

    def unicode_be(self) -> str:
        """Null-terminated big-endian UTF-16 string."""
        start = self.pos
        while self.pos + 1 < len(self.data) and self.data[self.pos:self.pos + 2] != b"\0\0":
            self.pos += 2
        raw = self.data[start:self.pos]
        self.pos = min(self.pos + 2, len(self.data))
        return raw.decode("utf-16-be", errors="replace")


class PacketWriter:
    """Builds a packet; variable-length packets get their size patched in build()."""

    def __init__(self, pid: int, variable: bool):
        self.buf = bytearray([pid])
        self.variable = variable
        if variable:
            self.buf += b"\0\0"

    def u8(self, v: int) -> "PacketWriter":
        self.buf += struct.pack(">B", v & 0xFF)
        return self

    def u16(self, v: int) -> "PacketWriter":
        self.buf += struct.pack(">H", v & 0xFFFF)
        return self

    def i16(self, v: int) -> "PacketWriter":
        self.buf += struct.pack(">h", v)
        return self

    def u32(self, v: int) -> "PacketWriter":
        self.buf += struct.pack(">I", v & 0xFFFFFFFF)
        return self

    def raw(self, b: bytes) -> "PacketWriter":
        self.buf += b
        return self

    def ascii_fixed(self, s: str, n: int) -> "PacketWriter":
        b = s.encode("latin-1", errors="replace")[:n]
        self.buf += b + b"\0" * (n - len(b))
        return self

    def unicode_z(self, s: str) -> "PacketWriter":
        self.buf += s.encode("utf-16-be") + b"\0\0"
        return self

    def build(self) -> bytes:
        if self.variable:
            struct.pack_into(">H", self.buf, 1, len(self.buf))
        return bytes(self.buf)
