"""Minimal, dependency-free parsing of captured frames down to TCP segments,
plus pcap and pcapng file readers. Read-only: nothing here sends anything."""
from __future__ import annotations

import ipaddress
import struct
from collections.abc import Iterator
from dataclasses import dataclass

# pcap link types
LINK_NULL, LINK_ETHERNET, LINK_RAW, LINK_LOOP, LINK_SLL, LINK_SLL2 = 0, 1, 101, 108, 113, 276
LINK_RAW_ALT = 12


@dataclass(frozen=True)
class Segment:
    src: tuple[str, int]
    dst: tuple[str, int]
    seq: int
    flags: int
    payload: bytes

    @property
    def syn(self) -> bool:
        return bool(self.flags & 0x02)

    @property
    def fin(self) -> bool:
        return bool(self.flags & 0x01)

    @property
    def rst(self) -> bool:
        return bool(self.flags & 0x04)


def _ip(data: bytes) -> Segment | None:
    if not data:
        return None
    ver = data[0] >> 4
    if ver == 4:
        ihl = (data[0] & 0x0F) * 4
        total = struct.unpack(">H", data[2:4])[0]
        if data[9] != 6:
            return None
        frag = struct.unpack(">H", data[6:8])[0]
        if frag & 0x1FFF:
            return None  # non-first fragment; UO segments are small enough not to fragment
        src, dst = str(ipaddress.IPv4Address(data[12:16])), str(ipaddress.IPv4Address(data[16:20]))
        tcp = data[ihl:total if total else len(data)]
    elif ver == 6:
        if data[6] != 6:
            return None  # extension headers not handled
        plen = struct.unpack(">H", data[4:6])[0]
        src, dst = str(ipaddress.IPv6Address(data[8:24])), str(ipaddress.IPv6Address(data[24:40]))
        tcp = data[40:40 + plen]
    else:
        return None
    if len(tcp) < 20:
        return None
    sport, dport, seq = struct.unpack(">HHI", tcp[:8])
    off = (tcp[12] >> 4) * 4
    flags = tcp[13]
    return Segment((src, sport), (dst, dport), seq, flags, bytes(tcp[off:]))


def parse_frame(link: int, frame: bytes) -> Segment | None:
    try:
        if link == LINK_ETHERNET:
            etype = struct.unpack(">H", frame[12:14])[0]
            off = 14
            while etype in (0x8100, 0x88A8):  # VLAN tags
                etype = struct.unpack(">H", frame[off + 2:off + 4])[0]
                off += 4
            return _ip(frame[off:]) if etype in (0x0800, 0x86DD) else None
        if link in (LINK_NULL, LINK_LOOP):
            return _ip(frame[4:])
        if link in (LINK_RAW, LINK_RAW_ALT):
            return _ip(frame)
        if link == LINK_SLL:
            return _ip(frame[16:])
        if link == LINK_SLL2:
            return _ip(frame[20:])
    except (struct.error, IndexError, ValueError):
        return None
    return None


def read_pcap(path: str) -> Iterator[tuple[float, int, bytes]]:
    """Yield (timestamp, link type, frame) from a pcap or pcapng file."""
    with open(path, "rb") as f:
        magic = f.read(4)
        if magic == b"\x0a\x0d\x0d\x0a":
            yield from _pcapng(f, magic)
            return
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            e = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            e = ">"
        else:
            raise ValueError(f"{path}: not a pcap or pcapng file")
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        head = f.read(20)
        link = struct.unpack(e + "I", head[16:20])[0] & 0x0FFFFFFF
        rec = struct.Struct(e + "IIII")
        while h := f.read(16):
            if len(h) < 16:
                break
            sec, frac, incl, _ = rec.unpack(h)
            data = f.read(incl)
            yield sec + frac / (1e9 if nano else 1e6), link, data


def _pcapng(f, first: bytes) -> Iterator[tuple[float, int, bytes]]:
    links: list[int] = []
    e = "<"
    buf = first
    while True:
        head = buf + f.read(8 - len(buf))
        buf = b""
        if len(head) < 8:
            return
        btype_raw, blen_raw = head[:4], head[4:8]
        if btype_raw == b"\x0a\x0d\x0d\x0a":
            bom = f.read(4)
            e = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            blen = struct.unpack(e + "I", blen_raw)[0]
            f.read(blen - 12)
            links = []
            continue
        btype, blen = struct.unpack(e + "II", head)
        body = f.read(blen - 8)
        if btype == 1:  # interface description
            links.append(struct.unpack(e + "H", body[:2])[0])
        elif btype == 6:  # enhanced packet
            iface, hi, lo, cap = struct.unpack(e + "IIII", body[:16])
            ts = ((hi << 32) | lo) / 1e6
            yield ts, links[iface] if iface < len(links) else LINK_ETHERNET, body[20:20 + cap]
        elif btype == 3:  # simple packet
            cap = struct.unpack(e + "I", body[:4])[0]
            yield 0.0, links[0] if links else LINK_ETHERNET, body[4:4 + cap]
