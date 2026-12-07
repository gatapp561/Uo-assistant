"""Packet length table per client version.

-1 means variable length: the length is the big-endian u16 at bytes 1..2.
The base table and the version overrides follow ClassicUO's PacketsTable.
Shard profiles can add further overrides for custom packets.
"""
from __future__ import annotations

from collections.abc import Mapping

from . import version as V
from ._tables import BASE_PACKET_LENGTHS

VARIABLE = -1


def _overrides(ver: V.ClientVersion) -> dict[int, int]:
    o: dict[int, int] = {}
    if ver >= V.CV_500A:
        o.update({0x0B: 0x07, 0x16: -1, 0x31: -1})
    else:
        o.update({0x0B: 0x10A, 0x16: 0x01, 0x31: 0x01})
    o[0xE1] = -1 if ver >= V.CV_5090 else 0x09
    if ver >= V.CV_6013:
        o.update({0xE3: -1, 0xE6: 0x05, 0xE7: 0x0C, 0xE8: 0x0D, 0xE9: 0x4B, 0xEA: 0x03})
    else:
        o.update({0xE3: 0x4D, 0xE6: -1, 0xE7: -1, 0xE8: -1, 0xE9: -1, 0xEA: -1})
    if ver >= V.CV_6017:
        o.update({0x08: 0x0F, 0x25: 0x15})
    else:
        o.update({0x08: 0x0E, 0x25: 0x14})
    if ver >= V.CV_6060:
        o.update({0xEE: 0x2000, 0xEF: 0x2000, 0xF1: 0x09})
    else:
        o.update({0xEE: -1, 0xEF: 0x15, 0xF1: -1})
    o[0xB9] = 0x05 if ver >= V.CV_60142 else 0x03
    if ver >= V.CV_7000:
        o.update({0xEE: 0x0A, 0xEF: 0x15})
    else:
        o.update({0xEE: -1, 0xEF: 0x15})
    if ver >= V.CV_7090:
        o.update({0x24: 0x09, 0x99: 0x1E, 0xBA: 0x0A, 0xF3: 0x1A, 0xF1: 0x09, 0xF2: 0x19})
    else:
        o.update({0x24: 0x07, 0x99: 0x1A, 0xBA: 0x06, 0xF3: 0x18, 0xF1: -1, 0xF2: -1})
    o[0x00] = 0x6A if ver >= V.CV_70180 else 0x68
    if ver >= V.CV_706400:
        o.update({0xFA: 0x01, 0xFB: 0x02})
    if ver >= V.CV_7010400:
        o.update({0xD5: 0x09, 0xFD: 2})
    return o


class PacketLengths:
    """Resolved length table for one client version plus shard overrides."""

    def __init__(self, ver: V.ClientVersion, extra: Mapping[int, int] | None = None):
        table = list(BASE_PACKET_LENGTHS) + [VARIABLE] * (256 - len(BASE_PACKET_LENGTHS))
        for pid, n in _overrides(ver).items():
            table[pid] = n
        for pid, n in (extra or {}).items():
            if not 0 <= pid <= 0xFF:
                raise ValueError(f"packet id out of range: {pid}")
            table[pid] = n
        self.version = ver
        self._table = table

    def __getitem__(self, pid: int) -> int:
        return self._table[pid]

    def is_variable(self, pid: int) -> bool:
        return self._table[pid] == VARIABLE
