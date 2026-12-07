"""Client-to-server packets the action queue may send.

Only packets a normal client sends during play are here. Movement is
deliberately absent: walking stays with the player and the client.
"""
from __future__ import annotations

from . import version as V
from .reader import PacketWriter


def double_click(serial: int) -> bytes:  # 0x06
    return PacketWriter(0x06, False).u32(serial).build()


def single_click(serial: int) -> bytes:  # 0x09
    return PacketWriter(0x09, False).u32(serial).build()


def attack(serial: int) -> bytes:  # 0x05
    return PacketWriter(0x05, False).u32(serial).build()


def target_object(cursor_id: int, serial: int, x: int, y: int, z: int, graphic: int,
                  cursor_type: int = 0) -> bytes:  # 0x6C, target type 0 = object
    return (PacketWriter(0x6C, False).u8(0).u32(cursor_id).u8(cursor_type)
            .u32(serial).u16(x).u16(y).u8(0).raw(bytes([z & 0xFF])).u16(graphic).build())


def target_cancel(cursor_id: int, cursor_type: int = 0) -> bytes:  # 0x6C with serial 0 and coords 0xFFFF
    return (PacketWriter(0x6C, False).u8(0).u32(cursor_id).u8(cursor_type)
            .u32(0).u16(0xFFFF).u16(0xFFFF).u8(0).u8(0).u16(0).build())


def use_skill(skill_id: int) -> bytes:  # 0x12 type 0x24
    return _text_command(0x24, f"{skill_id} 0")


def cast_spell(spell_id: int, ver: V.ClientVersion) -> bytes:
    """0xBF subcommand 0x1C on 6.0.14.2+, else the older 0x12 type 0x56 text command."""
    if ver >= V.CV_60142:
        return PacketWriter(0xBF, True).u16(0x1C).u16(0x02).u16(spell_id).build()
    return _text_command(0x56, str(spell_id))


def _text_command(kind: int, text: str) -> bytes:
    return PacketWriter(0x12, True).u8(kind).raw(text.encode("ascii") + b"\0").build()


def pick_up(serial: int, amount: int) -> bytes:  # 0x07
    return PacketWriter(0x07, False).u32(serial).u16(amount).build()


def drop(serial: int, x: int, y: int, z: int, container: int, ver: V.ClientVersion) -> bytes:  # 0x08
    w = PacketWriter(0x08, False).u32(serial).u16(x).u16(y).raw(bytes([z & 0xFF]))
    if ver >= V.CV_6017:
        w.u8(0)  # grid index
    return w.u32(container).build()


def equip(serial: int, layer: int, mobile: int) -> bytes:  # 0x13
    return PacketWriter(0x13, False).u32(serial).u8(layer).u32(mobile).build()


def unicode_speech(text: str, hue: int = 0x02B2, font: int = 3, msg_type: int = 0,
                   lang: str = "ENU") -> bytes:  # 0xAD without keyword encoding
    return (PacketWriter(0xAD, True).u8(msg_type).u16(hue).u16(font)
            .ascii_fixed(lang, 4).unicode_z(text).build())


def razor_negotiate_ack() -> bytes:  # 0xF0 subcommand 0xFF: assistant identifies itself
    return PacketWriter(0xF0, True).u8(0xFF).build()
