"""Live capture on the loopback interface with real TCP sockets.

Skipped unless running on Linux with permission to open raw sockets (root or
CAP_NET_RAW).
"""
import asyncio
import socket
import sys

import pytest

from helpers import login_confirm, profile, relay, status
from uoassist.adapters.live import capture_rawsock
from uoassist.adapters.sniffer import Sniffer
from uoassist.engine.session import PassiveTransport, Session
from uoassist.protocol import huffman
from uoassist.protocol.lengths import PacketLengths
from uoassist.protocol.version import ClientVersion


def _can_raw() -> bool:
    if not sys.platform.startswith("linux"):
        return False
    try:
        socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3)).close()
        return True
    except (PermissionError, OSError):
        return False


async def _main():
    LP, GP = 32593, 32600
    s = Session(profile(), PassiveTransport())
    sn = Sniffer(PacketLengths(ClientVersion.parse("7.0.102.3")), s.on_server_packet, s.on_client_packet,
                 [("127.0.0.1", LP)])
    cap = asyncio.ensure_future(capture_rawsock("lo", sn.feed_frame))
    await asyncio.sleep(0.3)
    async def login(r, w):
        await r.readexactly(4 + 62)
        w.write(relay(ip=(127, 0, 0, 1), port=GP, key=0xAABBCCDD)); await w.drain(); await r.read(10)
    async def game(r, w):
        await r.readexactly(4 + 65)
        w.write(huffman.compress(login_confirm(serial=0x99)) + huffman.compress(status(0x99, "LiveLo", 7, 8)))
        await w.drain(); await r.read(10)
    s1 = await asyncio.start_server(login, "127.0.0.1", LP)
    s2 = await asyncio.start_server(game, "127.0.0.1", GP)
    r, w = await asyncio.open_connection("127.0.0.1", LP)
    w.write(b"\x7f\x00\x00\x01" + b"\x80" + bytes(61)); await w.drain()
    await r.readexactly(11); w.close()
    r, w = await asyncio.open_connection("127.0.0.1", GP)
    w.write((0xAABBCCDD).to_bytes(4, "big") + b"\x91" + bytes(64)); await w.drain()
    await r.read(200)
    await asyncio.sleep(0.5)
    w.close(); cap.cancel()
    me = s.world.player
    return me, sn


@pytest.mark.skipif(not _can_raw(), reason="needs Linux raw socket permission")
def test_live_loopback_capture():
    me, sn = asyncio.run(asyncio.wait_for(_main(), 15))
    assert me is not None and me.name == "LiveLo" and me.hits == 7
    assert not sn.warnings
