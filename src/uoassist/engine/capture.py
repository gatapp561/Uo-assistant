"""Packet capture files: record a session, replay it offline.

Format: the magic b"UOCAP1\\n", then records of
    timestamp: f64 | direction: u8 (1 = server-to-client, 2 = client-to-server)
    | length: u32 | packet bytes
All integers big-endian. Captures hold decompressed, decrypted whole packets.
They contain whatever the shard sent you (names, chat), so keep them private.
"""
from __future__ import annotations

import struct
import time
from collections.abc import Iterator
from pathlib import Path

MAGIC = b"UOCAP1\n"
S2C, C2S = 1, 2
_HEAD = struct.Struct(">dBI")


class CaptureWriter:
    def __init__(self, path: str | Path):
        self._f = open(path, "wb")
        self._f.write(MAGIC)

    def write(self, direction: int, packet: bytes, ts: float | None = None) -> None:
        self._f.write(_HEAD.pack(time.time() if ts is None else ts, direction, len(packet)))
        self._f.write(packet)

    def close(self) -> None:
        self._f.close()

    def __enter__(self) -> "CaptureWriter":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def read_capture(path: str | Path) -> Iterator[tuple[float, int, bytes]]:
    with open(path, "rb") as f:
        if f.read(len(MAGIC)) != MAGIC:
            raise ValueError(f"{path} is not a UOCAP1 capture")
        while head := f.read(_HEAD.size):
            if len(head) < _HEAD.size:
                raise ValueError("truncated capture record")
            ts, d, n = _HEAD.unpack(head)
            data = f.read(n)
            if len(data) < n:
                raise ValueError("truncated capture packet")
            yield ts, d, data


class NullTransport:
    """Transport for offline replay: records what would have been sent."""

    def __init__(self) -> None:
        self.to_server: list[bytes] = []
        self.to_client: list[bytes] = []

    def send_to_server(self, packet: bytes) -> None:
        self.to_server.append(packet)

    def send_to_client(self, packet: bytes) -> None:
        self.to_client.append(packet)


def replay(path: str | Path, session) -> None:
    for _, d, pkt in read_capture(path):
        if d == S2C:
            session.on_server_packet(pkt)
        else:
            session.on_client_packet(pkt)
