"""Client version parsing and comparison.

Versions are packed the same way ClassicUO packs them:
(major << 24) | (minor << 16) | (revision << 8) | prototype.
A letter suffix such as "5.0.0a" becomes the prototype byte ('a' & 0xFF),
matching ClassicUO's CV_500A style constants.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True, order=True)
class ClientVersion:
    value: int

    @classmethod
    def parse(cls, text: str) -> "ClientVersion":
        text = text.strip()
        m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:\.(\d+)|([a-zA-Z]))?", text)
        if not m:
            raise ValueError(f"not a UO client version: {text!r}")
        major, minor, rev = (int(m.group(i)) for i in (1, 2, 3))
        if m.group(4) is not None:
            proto = int(m.group(4))
        elif m.group(5) is not None:
            proto = ord(m.group(5).lower()) & 0xFF
        else:
            proto = 0
        for part in (major, minor, rev, proto):
            if not 0 <= part <= 255:
                raise ValueError(f"version component out of range in {text!r}")
        return cls((major << 24) | (minor << 16) | (rev << 8) | proto)

    @classmethod
    def of(cls, major: int, minor: int, rev: int, proto: int | str = 0) -> "ClientVersion":
        if isinstance(proto, str):
            proto = ord(proto) & 0xFF
        return cls((major << 24) | (minor << 16) | (rev << 8) | proto)

    @property
    def parts(self) -> tuple[int, int, int, int]:
        v = self.value
        return (v >> 24) & 0xFF, (v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF

    def __str__(self) -> str:
        return ".".join(str(p) for p in self.parts)


# Thresholds used by the packet length table (names follow ClassicUO).
CV_500A = ClientVersion.of(5, 0, 0, "a")
CV_5090 = ClientVersion.of(5, 0, 9, 0)
CV_6013 = ClientVersion.of(6, 0, 1, 3)
CV_6017 = ClientVersion.of(6, 0, 1, 8)  # ClassicUO uses prototype 8 here
CV_6060 = ClientVersion.of(6, 0, 6, 0)
CV_60142 = ClientVersion.of(6, 0, 14, 2)
CV_7000 = ClientVersion.of(7, 0, 0, 0)
CV_7090 = ClientVersion.of(7, 0, 9, 0)
CV_70180 = ClientVersion.of(7, 0, 18, 0)
CV_706400 = ClientVersion.of(7, 0, 64, 0)
CV_7010400 = ClientVersion.of(7, 0, 104, 0)
