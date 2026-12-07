import random

import pytest

from uoassist.protocol import huffman, packets as P
from uoassist.protocol import version as V
from uoassist.protocol.framing import FramingError, PacketSplitter
from uoassist.protocol.lengths import PacketLengths

from helpers import login_confirm, mobile_incoming, status, contained, relay


def test_version_parse_and_order():
    assert str(V.ClientVersion.parse("7.0.102.3")) == "7.0.102.3"
    assert V.ClientVersion.parse("5.0.0a") == V.CV_500A
    assert V.ClientVersion.parse("7.0.9.0") >= V.CV_7090 > V.ClientVersion.parse("7.0.8.99")
    with pytest.raises(ValueError):
        V.ClientVersion.parse("seven")


def test_length_overrides_follow_version():
    old = PacketLengths(V.ClientVersion.parse("5.0.8.3"))
    new = PacketLengths(V.ClientVersion.parse("7.0.102.3"))
    assert old[0x08] == 0x0E and new[0x08] == 0x0F
    assert old[0xF3] == 0x18 and new[0xF3] == 0x1A
    assert new[0x1B] == 37 and new[0x78] == -1 and new.is_variable(0x78)
    assert PacketLengths(new.version, {0xF5: 9})[0xF5] == 9


def test_huffman_roundtrip_streaming():
    rng = random.Random(1)
    packets = [bytes(rng.randrange(256) for _ in range(rng.randrange(1, 300))) for _ in range(50)]
    stream = b"".join(huffman.compress(p) for p in packets)
    dec = huffman.HuffmanDecoder()
    out = bytearray()
    i = 0
    while i < len(stream):
        n = rng.randrange(1, 40)
        out += dec.feed(stream[i:i + n])
        i += n
    assert bytes(out) == b"".join(packets)
    assert dec.aligned


def test_huffman_alignment_flag_mid_packet():
    c = huffman.compress(bytes(range(64)))
    dec = huffman.HuffmanDecoder()
    dec.feed(c[:-1])
    assert not dec.aligned
    dec.feed(c[-1:])
    assert dec.aligned


def test_splitter_handles_fixed_variable_and_fragments():
    L = PacketLengths(V.ClientVersion.parse("7.0.102.3"))
    pkts = [login_confirm(), mobile_incoming(5, 1, 2), status(5, "Bob", 10, 20), contained(0x40000001, 0xE21, 50, 0x40000000)]
    stream = b"".join(pkts)
    s = PacketSplitter(L)
    got = [p for b in stream for p in s.feed(bytes([b]))]
    assert got == pkts and s.pending == 0


def test_splitter_rejects_bad_variable_length():
    s = PacketSplitter(PacketLengths(V.ClientVersion.parse("7.0.102.3")))
    with pytest.raises(FramingError):
        list(s.feed(b"\x78\x00\x01"))


def test_decoders():
    ver = V.ClientVersion.parse("7.0.102.3")
    ev = P.decode(login_confirm(serial=9, x=100, y=200, z=-3), False, ver)
    assert isinstance(ev, P.LoginConfirm) and (ev.serial, ev.x, ev.y, ev.z) == (9, 100, 200, -3)
    ev = P.decode(mobile_incoming(7, 10, 11, equipment=[(0x40000009, 0x1F03, 0x16, 5)]), True, ver)
    assert isinstance(ev, P.MobileUpdate) and ev.equipment[0].layer == 0x16 and ev.equipment[0].hue == 5
    ev = P.decode(status(7, "Bob", 10, 20), True, ver)
    assert ev.name == "Bob" and ev.hits_max == 20 and ev.stats["mana_max"] == 45
    ev = P.decode(relay(), False, ver)
    assert isinstance(ev, P.ServerRelay) and ev.ip == "10.0.0.5" and ev.port == 2600


def test_short_packet_is_raw_not_exception():
    ev = P.decode(b"\x11\x00\x05\x00\x01", True, V.ClientVersion.parse("7.0.102.3"))
    assert isinstance(ev, P.RawPacket) and ev.error


def test_localized_message_and_cliloc_journal(tmp_path):
    import struct
    from uoassist.data.cliloc import Cliloc
    from uoassist.world.model import World
    from uoassist.protocol.reader import PacketWriter
    ver = V.ClientVersion.parse("7.0.102.3")
    pkt = (PacketWriter(0xC1, True).u32(0xFFFFFFFF).u16(0xFFFF).u8(6).u16(0x3B2).u16(3)
           .u32(500956).ascii_fixed("System", 30).raw("Bob\tsword".encode("utf-16-le") + b"\0\0").build())
    ev = P.decode(pkt, True, ver)
    assert isinstance(ev, P.LocalizedMessage) and ev.cliloc == 500956 and ev.args == "Bob\tsword"
    f = tmp_path / "Cliloc.enu"
    body = b"".join(struct.pack("<iBh", n, 0, len(t.encode())) + t.encode()
                    for n, t in [(500956, "~1_NAME~ hands you ~2_ITEM~."), (1, "x")])
    f.write_bytes(b"\x02\x00\x00\x00\x01\x00" + body)
    w = World(cliloc=Cliloc.load(f))
    w.apply(ev)
    assert w.journal[-1].text == "Bob hands you sword." and w.journal[-1].cliloc == 500956
