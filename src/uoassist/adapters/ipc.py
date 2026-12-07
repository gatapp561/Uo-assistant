"""Engine side of the ClassicUO plugin shim connection.

The C# shim (shim/UOAssistShim) runs inside ClassicUO and connects to this
server on localhost. Frame format, both directions:
    kind: u8 | length: u32 big-endian | payload
Shim -> engine kinds:
    0x01 server-to-client packet   0x02 client-to-server packet
    0x10 hello (UTF-8 JSON: {"client_version": "...", "shim": "..."})
    0x11 game connected            0x12 game disconnected
Engine -> shim kinds:
    0x81 inject packet to client   0x82 inject packet to server
The shim always passes packets through unchanged; the engine only observes
and injects. Nothing here can block or rewrite the client's own traffic.
"""
from __future__ import annotations

import asyncio
import json
import logging
import struct
from collections.abc import Callable

log = logging.getLogger(__name__)

S2C, C2S, HELLO, CONNECTED, DISCONNECTED = 0x01, 0x02, 0x10, 0x11, 0x12
TO_CLIENT, TO_SERVER = 0x81, 0x82
MAX_FRAME = 1 << 20
DEFAULT_PORT = 47593


def frame(kind: int, payload: bytes) -> bytes:
    return struct.pack(">BI", kind, len(payload)) + payload


async def read_frame(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    head = await reader.readexactly(5)
    kind, n = struct.unpack(">BI", head)
    if n > MAX_FRAME:
        raise ValueError(f"frame too large: {n}")
    return kind, await reader.readexactly(n)


class ShimConnection:
    """One connected ClassicUO instance. Implements the session Transport."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.reader = reader
        self.writer = writer
        self.hello: dict = {}

    def send_to_client(self, packet: bytes) -> None:
        self.writer.write(frame(TO_CLIENT, packet))

    def send_to_server(self, packet: bytes) -> None:
        self.writer.write(frame(TO_SERVER, packet))


SessionFactory = Callable[[ShimConnection], object]


async def serve(make_session: SessionFactory, host: str = "127.0.0.1",
                port: int = DEFAULT_PORT) -> asyncio.base_events.Server:
    """Listen for shims. make_session(conn) is called after the hello frame and
    must return an object with on_server_packet / on_client_packet, or raise
    to refuse (the connection is then closed and the shim stays passive)."""
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError("the shim server only listens on localhost")

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = ShimConnection(reader, writer)
        session = None
        try:
            kind, payload = await read_frame(reader)
            if kind != HELLO:
                raise ValueError(f"expected hello, got 0x{kind:02X}")
            conn.hello = json.loads(payload.decode("utf-8"))
            session = make_session(conn)
            starter = getattr(getattr(session, "actions", None), "start", None)
            if starter:
                starter()
            while True:
                kind, payload = await read_frame(reader)
                if kind == S2C and payload:
                    session.on_server_packet(payload)
                elif kind == C2S and payload:
                    session.on_client_packet(payload)
                elif kind in (CONNECTED, DISCONNECTED):
                    log.info("game %s", "connected" if kind == CONNECTED else "disconnected")
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        except Exception as e:  # refuse or protocol error: drop this shim only
            log.warning("shim connection closed: %s", e)
        finally:
            stopper = getattr(getattr(session, "actions", None), "stop", None)
            if stopper:
                await stopper()
            writer.close()

    return await asyncio.start_server(handle, host, port)
