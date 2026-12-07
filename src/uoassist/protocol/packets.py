"""Typed decoders for the server-to-client packets the engine cares about.

Layouts follow ClassicUO's PacketHandlers. Anything not listed decodes to
RawPacket and is passed through untouched. Decoders never raise on short or
odd packets from custom shards: they return RawPacket with the error noted.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from . import version as V
from .reader import PacketReader


@dataclass
class RawPacket:
    pid: int
    data: bytes
    error: str | None = None


@dataclass
class LoginConfirm:  # 0x1B
    serial: int
    graphic: int
    x: int
    y: int
    z: int
    direction: int


@dataclass
class MobileUpdate:  # 0x20 (player), 0x77 (moving), 0x78 (incoming)
    pid: int
    serial: int
    graphic: int
    x: int
    y: int
    z: int
    direction: int
    hue: int
    flags: int
    notoriety: int | None = None
    equipment: list["EquipEntry"] = field(default_factory=list)


@dataclass
class EquipEntry:
    serial: int
    graphic: int
    layer: int
    hue: int


@dataclass
class WorldItem:  # 0x1A and 0xF3
    serial: int
    graphic: int
    amount: int
    x: int
    y: int
    z: int
    direction: int
    hue: int
    flags: int


@dataclass
class DeleteObject:  # 0x1D
    serial: int


@dataclass
class EquipItem:  # 0x2E
    serial: int
    graphic: int
    layer: int
    container: int
    hue: int


@dataclass
class ContainedItem:  # 0x25 and each entry of 0x3C
    serial: int
    graphic: int
    amount: int
    x: int
    y: int
    container: int
    hue: int


@dataclass
class ContainerContents:  # 0x3C
    items: list[ContainedItem]


@dataclass
class OpenContainer:  # 0x24
    serial: int
    gump: int


@dataclass
class Status:  # 0x11 (common prefix only, plus player stats when present)
    serial: int
    name: str
    hits: int
    hits_max: int
    stats: dict[str, int] = field(default_factory=dict)


@dataclass
class Vital:  # 0xA1 hits, 0xA2 mana, 0xA3 stamina
    kind: str
    serial: int
    maximum: int
    current: int


@dataclass
class Speech:  # 0x1C ascii, 0xAE unicode
    serial: int
    graphic: int
    msg_type: int
    hue: int
    font: int
    name: str
    text: str
    unicode: bool


@dataclass
class LocalizedMessage:  # 0xC1, and 0xCC with affix
    serial: int
    graphic: int
    msg_type: int
    hue: int
    font: int
    cliloc: int
    name: str
    args: str
    affix: str = ""


@dataclass
class TargetCursor:  # 0x6C from server
    cursor_type: int
    cursor_id: int
    flags: int


@dataclass
class ServerRelay:  # 0x8C
    ip: str
    port: int
    key: int


@dataclass
class RazorNegotiate:  # 0xF0 subcommand 0xFE
    disallowed_bits: int


Decoded = object


def _mobile(pid: int, r: PacketReader, ver: V.ClientVersion) -> MobileUpdate:
    serial = r.u32()
    graphic = r.u16()
    if pid == 0x20:
        r.u8()  # graphic increment
        hue = r.u16()
        flags = r.u8()
        x, y = r.u16(), r.u16()
        r.u16()  # server id
        direction = r.u8()
        z = r.i8()
        return MobileUpdate(pid, serial, graphic, x, y, z, direction, hue, flags)
    x, y = r.u16(), r.u16()
    z = r.i8()
    direction = r.u8()
    hue = r.u16()
    flags = r.u8()
    notoriety = r.u8()
    m = MobileUpdate(pid, serial, graphic, x, y, z, direction, hue, flags, notoriety)
    if pid == 0x78:
        new_hue_format = ver >= V.ClientVersion.of(7, 0, 33, 1)
        while r.remaining >= 4:
            item_serial = r.u32()
            if item_serial == 0:
                break
            g = r.u16()
            layer = r.u8()
            h = 0
            if new_hue_format:
                h = r.u16()
            elif g & 0x8000:
                g &= 0x7FFF
                h = r.u16()
            m.equipment.append(EquipEntry(item_serial, g, layer, h))
    return m


def _world_item(r: PacketReader) -> WorldItem:
    serial = r.u32()
    graphic = r.u16()
    amount = 1
    if serial & 0x80000000:
        serial &= 0x7FFFFFFF
        amount = 0  # placeholder, read below
    if graphic & 0x8000:
        graphic = (graphic & 0x7FFF) + r.u8()
    if amount == 0:
        amount = max(1, r.u16())
    x = r.u16()
    y = r.u16()
    direction = hue = flags = 0
    has_dir = bool(x & 0x8000)
    has_hue, has_flags = bool(y & 0x8000), bool(y & 0x4000)
    x &= 0x7FFF
    y &= 0x3FFF
    if has_dir:
        direction = r.u8()
    z = r.i8()
    if has_hue:
        hue = r.u16()
    if has_flags:
        flags = r.u8()
    return WorldItem(serial, graphic, amount, x, y, z, direction, hue, flags)


def _world_item_sa(r: PacketReader) -> WorldItem:
    r.skip(2)  # unknown
    r.u8()  # data type: 0 item, 1 mobile, 2 multi
    serial = r.u32()
    graphic = r.u16() + r.u8()
    amount = r.u16()
    r.u16()  # amount again
    x, y = r.u16(), r.u16()
    z = r.i8()
    direction = r.u8()
    hue = r.u16()
    flags = r.u8()
    return WorldItem(serial, graphic, max(1, amount), x, y, z, direction, hue, flags)


def _contained(r: PacketReader, ver: V.ClientVersion) -> ContainedItem:
    serial = r.u32()
    graphic = r.u16() + r.u8()
    amount = max(1, r.u16())
    x, y = r.u16(), r.u16()
    if ver >= V.CV_6017:
        r.skip(1)  # grid index
    container = r.u32()
    hue = r.u16()
    return ContainedItem(serial, graphic, amount, x, y, container, hue)


def _status(r: PacketReader) -> Status:
    serial = r.u32()
    name = r.ascii(30)
    hits, hits_max = r.u16(), r.u16()
    st = Status(serial, name, hits, hits_max)
    if r.remaining >= 2:
        r.u8()  # renamable
        kind = r.u8()
        if kind > 0 and r.remaining >= 1 + 2 * 7 + 4:
            r.u8()  # female
            st.stats = {
                "str": r.u16(), "dex": r.u16(), "int": r.u16(),
                "stam": r.u16(), "stam_max": r.u16(),
                "mana": r.u16(), "mana_max": r.u16(),
                "gold": r.u32(),
            }
    return st


def _speech(pid: int, r: PacketReader) -> Speech:
    serial = r.u32()
    graphic = r.u16()
    mtype = r.u8()
    hue = r.u16()
    font = r.u16()
    if pid == 0xAE:
        r.skip(4)  # language
        name = r.ascii(30)
        text = r.unicode_be()
    else:
        name = r.ascii(30)
        text = r.ascii()
    return Speech(serial, graphic, mtype, hue, font, name, text, pid == 0xAE)


def decode(packet: bytes, variable: bool, ver: V.ClientVersion) -> Decoded:
    """Decode one complete server-to-client packet."""
    pid = packet[0]
    r = PacketReader(packet, 3 if variable else 1)
    try:
        if pid == 0x1B:
            serial = r.u32()
            r.skip(4)
            graphic = r.u16()
            x, y = r.u16(), r.u16()
            z = r.u16()
            z = z - 0x10000 if z & 0x8000 else z
            direction = r.u8() & 0x7
            return LoginConfirm(serial, graphic, x, y, z, direction)
        if pid in (0x20, 0x77, 0x78):
            return _mobile(pid, r, ver)
        if pid == 0x1A:
            return _world_item(r)
        if pid == 0xF3:
            return _world_item_sa(r)
        if pid == 0x1D:
            return DeleteObject(r.u32())
        if pid == 0x2E:
            serial = r.u32()
            graphic = r.u16() + r.i8()
            layer = r.u8()
            return EquipItem(serial, graphic, layer, r.u32(), r.u16())
        if pid == 0x25:
            return _contained(r, ver)
        if pid == 0x3C:
            count = r.u16()
            return ContainerContents([_contained(r, ver) for _ in range(count)])
        if pid == 0x24:
            return OpenContainer(r.u32(), r.u16())
        if pid == 0x11:
            return _status(r)
        if pid in (0xA1, 0xA2, 0xA3):
            kind = {0xA1: "hits", 0xA2: "mana", 0xA3: "stam"}[pid]
            serial = r.u32()
            return Vital(kind, serial, r.u16(), r.u16())
        if pid in (0x1C, 0xAE):
            return _speech(pid, r)
        if pid in (0xC1, 0xCC):
            serial, graphic, mtype = r.u32(), r.u16(), r.u8()
            hue, font, number = r.u16(), r.u16(), r.u32()
            if pid == 0xCC:
                r.u8()  # affix flags
            name = r.ascii(30)
            affix = r.ascii() if pid == 0xCC else ""
            raw = r.bytes(r.remaining)
            enc = "utf-16-be" if pid == 0xCC else "utf-16-le"
            args = raw.decode(enc, errors="replace").split("\0", 1)[0]
            return LocalizedMessage(serial, graphic, mtype, hue, font, number, name, args, affix)
        if pid == 0x6C:
            return TargetCursor(r.u8(), r.u32(), r.u8())
        if pid == 0x8C:
            ip = ".".join(str(b) for b in r.bytes(4))
            return ServerRelay(ip, r.u16(), r.u32())
        if pid == 0xF0 and r.remaining >= 9 and r.u8() == 0xFE:
            hi, lo = r.u32(), r.u32()
            return RazorNegotiate((hi << 32) | lo)
    except EOFError as e:
        return RawPacket(pid, packet, f"short packet: {e}")
    return RawPacket(pid, packet)


DecoderFn = Callable[[bytes, bool, V.ClientVersion], Decoded]
