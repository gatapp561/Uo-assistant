import struct

from uoassist.engine.features import ShardProfile
from uoassist.protocol.reader import PacketWriter


def profile(**kw) -> ShardProfile:
    base = dict(name="Test", min_action_delay_ms=0)
    base.update(kw)
    return ShardProfile(**base)


def login_confirm(serial=0x1234, x=1000, y=2000, z=5) -> bytes:
    return (PacketWriter(0x1B, False).u32(serial).u32(0).u16(0x190).u16(x).u16(y)
            .u16(z & 0xFFFF).u8(3).raw(bytes(37 - 18)).build())


def mobile_incoming(serial, x, y, notoriety=3, equipment=()) -> bytes:
    w = (PacketWriter(0x78, True).u32(serial).u16(0x190).u16(x).u16(y).raw(b"\x00")
         .u8(2).u16(0x83EA).u8(0).u8(notoriety))
    for s, g, layer, hue in equipment:
        w.u32(s).u16(g).u8(layer).u16(hue)
    return w.u32(0).build()


def status(serial, name, hits, hits_max) -> bytes:
    w = PacketWriter(0x11, True).u32(serial).ascii_fixed(name, 30).u16(hits).u16(hits_max)
    w.u8(0).u8(1).u8(0)  # renamable, type, female
    for v in (50, 60, 70, 80, 90, 40, 45):
        w.u16(v)
    return w.u32(1234).build()


def contained(serial, graphic, amount, container, hue=0) -> bytes:
    return (PacketWriter(0x25, False).u32(serial).u16(graphic).u8(0).u16(amount)
            .u16(10).u16(20).u8(0).u32(container).u16(hue).build())


def equip(serial, graphic, layer, container) -> bytes:
    return PacketWriter(0x2E, False).u32(serial).u16(graphic).u8(0).u8(layer).u32(container).u16(0).build()


def target_cursor(cursor_id=77, cursor_type=0, flags=0) -> bytes:
    return (PacketWriter(0x6C, False).u8(cursor_type).u32(cursor_id).u8(flags)
            .raw(bytes(19 - 7)).build())


def razor_negotiate(bits: int) -> bytes:
    return PacketWriter(0xF0, True).u8(0xFE).u32(bits >> 32).u32(bits & 0xFFFFFFFF).build()


def relay(ip=(10, 0, 0, 5), port=2600, key=0xCAFEBABE) -> bytes:
    return bytes([0x8C, *ip]) + struct.pack(">HI", port, key)
