import asyncio
import json
import socket

from uoassist.adapters import ipc
from uoassist.adapters.proxy import Proxy, rewrite_relay
from uoassist.engine.features import Feature
from uoassist.engine.session import Session
from uoassist.protocol import builders as B
from uoassist.protocol import huffman
from uoassist.protocol.lengths import PacketLengths
from uoassist.protocol.version import ClientVersion
from uoassist.scripting.api import UO

from helpers import login_confirm, profile, relay, status, target_cursor

VER = ClientVersion.parse("7.0.102.3")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_rewrite_relay_points_at_local_port():
    new, real = rewrite_relay(relay(), 4000)
    assert real == ("10.0.0.5", 2600)
    assert new[1:5] == bytes([127, 0, 0, 1]) and new[5:7] == (4000).to_bytes(2, "big")
    assert new[7:] == relay()[7:]  # the auth key is untouched


def test_proxy_end_to_end_with_fake_shard():
    """Login via proxy, follow 0x8C, observe compressed game traffic, inject both ways."""
    async def run():
        game_port = free_port()
        seen_by_game_server = bytearray()

        async def game_server(r, w):
            seen_by_game_server.extend(await r.readexactly(4))   # key
            w.write(huffman.compress(login_confirm(serial=0x42)))
            w.write(huffman.compress(status(0x42, "Proxied", 5, 9)))
            await w.drain()
            while data := await r.read(1024):
                seen_by_game_server.extend(data)

        async def login_server(r, w):
            await r.readexactly(4)  # seed
            w.write(relay(ip=(127, 0, 0, 1), port=game_port))
            await w.drain()
            await r.read(1024)

        gs = await asyncio.start_server(game_server, "127.0.0.1", game_port)
        lp = free_port()
        ls = await asyncio.start_server(login_server, "127.0.0.1", lp)

        lengths = PacketLengths(VER)
        holder = {}
        proxy = Proxy("127.0.0.1", lp, lengths,
                      lambda p: holder["s"].on_server_packet(p),
                      lambda p: holder["s"].on_client_packet(p),
                      login_port=free_port(), game_port=free_port())
        holder["s"] = Session(profile(), proxy.transport)
        await proxy.start()

        # client: login connection
        r, w = await asyncio.open_connection("127.0.0.1", proxy.login_port)
        w.write(b"\x01\x02\x03\x04")
        await w.drain()
        pkt = await r.readexactly(11)
        assert pkt[1:5] == bytes([127, 0, 0, 1])
        assert int.from_bytes(pkt[5:7], "big") == proxy.game_port
        w.close()

        # client: game connection
        r, w = await asyncio.open_connection("127.0.0.1", proxy.game_port)
        w.write(pkt[7:11])
        w.write(B.double_click(0x42))
        await w.drain()
        dec = huffman.HuffmanDecoder()
        got = b""
        while len(got) < 37 + 62:
            got += dec.feed(await r.read(1024))
        assert got[:37] == login_confirm(serial=0x42)
        assert holder["s"].world.player.name == "Proxied"

        proxy.transport.send_to_client(status(0x42, "Injected", 1, 2))
        proxy.transport.send_to_server(B.single_click(0x42))
        got = b""
        while len(got) < 62:
            got += dec.feed(await r.read(1024))
        assert b"Injected" in got
        for _ in range(50):
            if len(seen_by_game_server) >= 4 + 5 + 5:
                break
            await asyncio.sleep(0.01)
        assert bytes(seen_by_game_server) == pkt[7:11] + B.double_click(0x42) + B.single_click(0x42)
        assert holder["s"].stats["c2s"] == 1
        w.close()
        await proxy.close()
        for s in (gs, ls):
            s.close()
    asyncio.run(asyncio.wait_for(run(), 10))


def test_ipc_shim_protocol_and_script_targeting():
    async def run():
        port = free_port()
        sessions = []

        def make(conn):
            s = Session(profile(), conn, client_version=conn.hello["client_version"])
            sessions.append(s)
            return s

        server = await ipc.serve(make, port=port)
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(ipc.frame(ipc.HELLO, json.dumps({"client_version": "7.0.102.3"}).encode()))
        for p in (login_confirm(serial=0x77), status(0x77, "Shimmed", 3, 4)):
            w.write(ipc.frame(ipc.S2C, p))
        await w.drain()
        for _ in range(100):
            if sessions and sessions[0].world.player and sessions[0].world.player.name:
                break
            await asyncio.sleep(0.01)
        s = sessions[0]
        assert s.world.player.name == "Shimmed"

        uo = UO(s)
        task = asyncio.ensure_future(uo.target_self(timeout=2))
        await asyncio.sleep(0.05)
        w.write(ipc.frame(ipc.S2C, target_cursor(cursor_id=0x1234)))
        await w.drain()
        await task
        kind, payload = await ipc.read_frame(r)
        assert kind == ipc.TO_SERVER and payload[0] == 0x6C
        assert int.from_bytes(payload[2:6], "big") == 0x1234      # cursor id echoed
        assert int.from_bytes(payload[7:11], "big") == 0x77       # target = self
        w.close()
        server.close()
    asyncio.run(asyncio.wait_for(run(), 10))


def test_scripting_can_be_disabled_by_profile():
    import pytest
    from uoassist.engine.capture import NullTransport
    from uoassist.engine.features import FeatureDisabled

    async def run():
        s = Session(profile(disabled={Feature.SCRIPTING}), NullTransport())
        s.actions.start()
        with pytest.raises(FeatureDisabled):
            await UO(s).use(0x40000001)
        await s.actions.stop()
    asyncio.run(run())
