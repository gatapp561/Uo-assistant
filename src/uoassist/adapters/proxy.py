"""Local TCP proxy adapter for clients that cannot load the plugin shim.

The client is pointed at 127.0.0.1:<login_port>. The proxy relays to the
shard, rewrites the 0x8C game-server address so the game connection also
comes through the proxy, and feeds whole packets to the session.

Design rule: the client's and server's bytes are forwarded unchanged and
immediately; the proxy decodes a copy for observation. If decoding fails
(an unknown custom packet, say) the proxy stops observing that stream and
keeps relaying, so the assistant can never break play. The one rewrite is
the 0x8C address on the login connection, which only the local client sees.

Injected packets wait until the stream is at a packet boundary. For the
Huffman-compressed server stream that means the last byte relayed ended
with the flush code.

Only unencrypted shards are supported today. Encrypted shards fail fast.
"""
from __future__ import annotations

import asyncio
import logging
import struct
from collections.abc import Callable

from ..protocol import huffman
from ..protocol.framing import FramingError, PacketSplitter
from ..protocol.lengths import PacketLengths

log = logging.getLogger(__name__)


def rewrite_relay(packet: bytes, local_port: int) -> tuple[bytes, tuple[str, int]]:
    """Point a 0x8C relay at the local game listener; return it and the real address."""
    if packet[0] != 0x8C or len(packet) != 11:
        raise ValueError("not a 0x8C relay packet")
    real_ip = ".".join(str(b) for b in packet[1:5])
    real_port = struct.unpack(">H", packet[5:7])[0]
    new = bytes([0x8C, 127, 0, 0, 1]) + struct.pack(">H", local_port) + packet[7:11]
    return new, (real_ip, real_port)


class _Direction:
    """One relayed direction of the game connection, with boundary-safe injection."""

    def __init__(self, writer: asyncio.StreamWriter, lengths: PacketLengths,
                 on_packet: Callable[[bytes], None], compressed: bool, name: str):
        self.writer = writer
        self.split = PacketSplitter(lengths)
        self.dec = huffman.HuffmanDecoder() if compressed else None
        self.on_packet = on_packet
        self.observing = True
        self.pending: list[bytes] = []
        self.name = name

    def at_boundary(self) -> bool:
        if self.split.pending:
            return False
        return self.dec.aligned if self.dec else True

    def relay(self, data: bytes) -> None:
        self.writer.write(data)
        if self.observing:
            try:
                plain = self.dec.feed(data) if self.dec else data
                for pkt in self.split.feed(plain):
                    self.on_packet(pkt)
            except FramingError as e:
                self.observing = False
                log.warning("proxy %s: stopped observing (%s); still relaying", self.name, e)
        self.flush()

    def inject(self, packet: bytes) -> None:
        self.pending.append(huffman.compress(packet) if self.dec else packet)
        self.flush()

    def flush(self) -> None:
        if self.pending and self.observing and self.at_boundary():
            for p in self.pending:
                self.writer.write(p)
            self.pending.clear()


class ProxyTransport:
    def __init__(self) -> None:
        self.to_client: _Direction | None = None
        self.to_server: _Direction | None = None

    def send_to_client(self, packet: bytes) -> None:
        if self.to_client is None:
            raise RuntimeError("no game connection")
        self.to_client.inject(packet)

    def send_to_server(self, packet: bytes) -> None:
        if self.to_server is None:
            raise RuntimeError("no game connection")
        self.to_server.inject(packet)


class Proxy:
    def __init__(self, shard_host: str, shard_port: int, lengths: PacketLengths,
                 on_server_packet: Callable[[bytes], None],
                 on_client_packet: Callable[[bytes], None],
                 encryption: str = "none",
                 login_port: int = 2593, game_port: int = 2595, bind: str = "127.0.0.1"):
        if encryption != "none":
            raise NotImplementedError(
                f"encryption '{encryption}' is planned for phase 3; use the ClassicUO plugin shim, "
                "or a client configured without encryption if the shard accepts that")
        if bind not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError("the proxy only listens on localhost")
        self.shard = (shard_host, shard_port)
        self.lengths = lengths
        self.on_server_packet = on_server_packet
        self.on_client_packet = on_client_packet
        self.login_port, self.game_port, self.bind = login_port, game_port, bind
        self.transport = ProxyTransport()
        self._game_target: tuple[str, int] | None = None
        self._servers: list = []

    async def start(self) -> None:
        self._servers.append(await asyncio.start_server(self._login, self.bind, self.login_port))
        self._servers.append(await asyncio.start_server(self._game, self.bind, self.game_port))
        log.info("proxy: login %s:%d -> %s:%d", self.bind, self.login_port, *self.shard)

    async def close(self) -> None:
        for s in self._servers:
            s.close()
            await s.wait_closed()

    async def _seed(self, cr: asyncio.StreamReader, sw: asyncio.StreamWriter, login: bool) -> None:
        head = await cr.readexactly(1)
        if login and head[0] == 0xEF:  # 6.0.5+ login seed packet, 21 bytes
            seed = head + await cr.readexactly(20)
        else:
            seed = head + await cr.readexactly(3)
        sw.write(seed)

    async def _login(self, cr: asyncio.StreamReader, cw: asyncio.StreamWriter) -> None:
        sr, sw = await asyncio.open_connection(*self.shard)

        async def c2s() -> None:
            await self._seed(cr, sw, True)
            d = _Direction(sw, self.lengths, self.on_client_packet, False, "login c2s")
            while data := await cr.read(65536):
                d.relay(data)
                await sw.drain()

        async def s2c() -> None:
            split = PacketSplitter(self.lengths)
            observing = True
            while data := await sr.read(65536):
                if not observing:
                    cw.write(data)
                else:
                    try:
                        for pkt in split.feed(data):
                            if pkt[0] == 0x8C:
                                pkt, self._game_target = rewrite_relay(pkt, self.game_port)
                                log.info("proxy: game server %s:%d", *self._game_target)
                            self.on_server_packet(pkt)
                            cw.write(pkt)
                    except FramingError as e:
                        log.warning("proxy login s2c: %s; relaying raw", e)
                        observing = False
                        cw.write(bytes(split._buf))
                        split._buf.clear()
                await cw.drain()

        await self._relay(c2s(), s2c(), cw, sw)

    async def _game(self, cr: asyncio.StreamReader, cw: asyncio.StreamWriter) -> None:
        target = self._game_target or self.shard
        sr, sw = await asyncio.open_connection(*target)
        down = _Direction(cw, self.lengths, self.on_server_packet, True, "game s2c")
        up = _Direction(sw, self.lengths, self.on_client_packet, False, "game c2s")
        self.transport.to_client, self.transport.to_server = down, up

        async def c2s() -> None:
            await self._seed(cr, sw, False)
            while data := await cr.read(65536):
                up.relay(data)
                await sw.drain()

        async def s2c() -> None:
            while data := await sr.read(65536):
                down.relay(data)
                await cw.drain()

        try:
            await self._relay(c2s(), s2c(), cw, sw)
        finally:
            self.transport.to_client = self.transport.to_server = None

    @staticmethod
    async def _relay(a, b, cw: asyncio.StreamWriter, sw: asyncio.StreamWriter) -> None:
        tasks = [asyncio.ensure_future(a), asyncio.ensure_future(b)]
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for t in done:
                if t.exception() and not isinstance(t.exception(), (asyncio.IncompleteReadError, ConnectionError)):
                    log.warning("proxy relay ended: %r", t.exception())
        finally:
            for t in tasks:
                t.cancel()
            for w in (cw, sw):
                w.close()
